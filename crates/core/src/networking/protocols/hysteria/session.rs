use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderValue, Request};
use tokio::time::Instant;

use super::obfuscation::Obfuscated;
use super::pool::Group;
use super::protocol;
use super::udp::Routes;
use super::{HysteriaCongestionControl, HysteriaObfuscation, error, invalid};
use crate::models::ProxyConfiguration;
use crate::networking::protocols::core::{
    AnyProxyConnection, Handshake, ProxyConnection, ProxyRequest, handshake_timeout,
};
use crate::networking::protocols::http3;
use crate::networking::protocols::quic::{
    QuicConfig, QuicCongestionControl, QuicConnection, QuicStream, QuicTuning, TunneledDatagrams,
};
use crate::networking::transport::{
    AnyByteTransport, BoxFuture, ByteTransport, DatagramTransport, Dialer,
};
use crate::{ProxyError, Result, Traced, Wire};

const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

pub(super) struct Inner {
    pub quic: QuicConnection,
    http: http3::Client,
    pub udp: Arc<Mutex<Routes>>,
    pub udp_supported: bool,
    last_used: Mutex<Instant>,
}

#[derive(Clone)]
pub(in crate::networking::protocols) struct Session(pub(super) Arc<Inner>);

// Requests advertise download speed. Responses limit upload, with zero meaning unlimited.
fn brutal_upload(client: u64, server: &str) -> Option<u64> {
    if server.eq_ignore_ascii_case("auto") || client == 0 {
        return None;
    }
    let rx = server.parse::<u64>().unwrap_or(0);
    Some(if rx == 0 { client } else { client.min(rx) })
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn linux_tuning(tuning: &mut QuicTuning, buffers: Option<&str>) {
    const MIB: u64 = 1024 * 1024;
    let params = &mut tuning.parameters;
    let settings = &mut tuning.settings;
    params.max_ack_delay = Duration::from_millis(5);
    settings.ack_threshold = 2;
    settings.max_stream_send_buffer_size = 4 * MIB as usize;
    if buffers == Some("legacy") {
        settings.max_stream_window = settings.max_stream_window.min(4 * MIB);
        settings.max_connection_window = settings.max_connection_window.min(8 * MIB);
        return;
    }
    params.initial_max_stream_data_bidi_local = MIB;
    params.initial_max_stream_data_bidi_remote = MIB;
    params.initial_max_stream_data_uni = MIB;
    params.initial_max_data = 3 * MIB / 2;
    // quic-go settles its packet size by bisecting up to this limit: 1451 ends at 1440 where the
    // default 1452 ends at 1441. UU splits packets in half, and halves of an odd size differ by a
    // byte, which stops UDP GRO at every pair.
    params.max_udp_payload_size = 1451;
    if buffers == Some("small") {
        settings.max_stream_window = 2 * MIB;
        settings.max_connection_window = 3 * MIB;
        settings.max_stream_send_buffer_size = 2 * MIB as usize;
    } else {
        // Credit updates follow consumption of a quarter window. The remaining 9 MiB covers
        // 7.5 MB at 300 Mbps and 200 ms plus batching delays. Allow two such streams.
        settings.max_stream_window = 12 * MIB;
        settings.max_connection_window = 24 * MIB;
    }
}

fn tuning(control: HysteriaCongestionControl, upload_mbps: i32, limit: usize) -> QuicTuning {
    let mut tuning = QuicTuning::hysteria(control, upload_mbps);
    if let QuicCongestionControl::Brutal { bytes_per_second } = &mut tuning.congestion_control {
        *bytes_per_second /= limit as u64;
    }
    #[cfg(target_os = "linux")]
    linux_tuning(
        &mut tuning,
        std::env::var("ANYWHERE_HY2_BUFFERS").ok().as_deref(),
    );
    tuning
}

impl Session {
    pub(super) async fn start(
        dialer: &Dialer,
        config: &ProxyConfiguration,
        tunnel: Option<AnyProxyConnection>,
        group: Group,
    ) -> Result<Self> {
        let settings = config
            .hysteria()
            .ok_or_else(|| invalid("missing Hysteria configuration"))?
            .runtime(config.connect_address(), config.server_port);
        if settings.password.is_empty() {
            return Err(invalid("empty password"));
        }
        if settings
            .obfuscation
            .as_ref()
            .is_some_and(|mode| mode.password().is_empty())
        {
            return Err(invalid("empty obfuscation password"));
        }
        let mut password = HeaderValue::from_str(&settings.password)
            .map_err(|_| invalid("invalid authentication header"))?;
        password.set_sensitive(true);
        let request = Request::post("https://hysteria/auth")
            .header("hysteria-auth", password)
            .header(
                "hysteria-cc-rx",
                settings.client_rx_bytes_per_sec() / group.limit as u64,
            )
            .header("hysteria-padding", protocol::padding(256, 2047))
            .header("content-length", 0)
            .body(())
            .map_err(|_| invalid("invalid authentication request"))?;
        let server_name = if settings.sni.is_empty() {
            &config.server_address
        } else {
            &settings.sni
        };
        let mut options = QuicConfig::new(server_name, vec!["h3".into()]);
        options.allow_insecure = config
            .hysteria()
            .is_some_and(|config| config.insecure_skip_verify);
        options.datagrams = true;
        options.tuning = tuning(
            settings.congestion_control,
            settings.upload_mbps,
            group.limit,
        );
        let obfuscation = settings.obfuscation.as_ref();
        let quic = if let Some(tunnel) = tunnel {
            connect_over(dialer, TunneledDatagrams(tunnel), options, obfuscation).await?
        } else if let Some(config) = obfuscation {
            QuicConnection::connect_coded(
                dialer,
                &settings.proxy_host,
                settings.proxy_port,
                options,
                super::obfuscation::codec(config)?,
            )
            .await?
        } else {
            QuicConnection::connect(dialer, &settings.proxy_host, settings.proxy_port, options)
                .await?
        };
        let http = http3::Client::connect(quic.clone()).await?;
        let response = http.request(request, true).await?.response().await?;
        if response.status().as_u16() != 233 {
            return Err(error(ProxyError::AuthenticationRejected {
                status: Some(i32::from(response.status().as_u16())),
                detail: None,
            }));
        }
        let header = |name: &str| {
            response
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .unwrap_or("")
        };
        let udp_supported = header("hysteria-udp").eq_ignore_ascii_case("true");
        if settings.congestion_control == HysteriaCongestionControl::Brutal {
            let server = header("hysteria-cc-rx");
            let client = settings.upload_bytes_per_sec() / group.limit as u64;
            if let Some(rate) = brutal_upload(client, server) {
                quic.set_brutal_bandwidth(rate)?;
            } else {
                quic.set_congestion_control(QuicCongestionControl::Cubic)?;
            }
        }
        #[cfg(any(target_os = "linux", test))]
        quic.set_hysteria_pool(group.id, group.limit)?;
        let udp = Arc::new(Mutex::new(Routes::default()));
        if udp_supported {
            tokio::spawn(Routes::dispatch(udp.clone(), quic.clone()));
        }
        Ok(Self(Arc::new(Inner {
            quic,
            http,
            udp,
            udp_supported,
            last_used: Mutex::new(Instant::now()),
        })))
    }

    pub(super) fn is_ready(&self) -> bool {
        self.0.http.is_ready()
    }

    pub(super) fn expired(&self) -> bool {
        Arc::strong_count(&self.0) == 1
            && self
                .0
                .last_used
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .elapsed()
                >= IDLE_TIMEOUT
    }

    pub(super) fn close(&self) {
        self.0.http.cancel();
    }

    pub async fn open(
        &self,
        dialer: &Dialer,
        request: ProxyRequest<'_>,
        fast_open: bool,
    ) -> Result<AnyProxyConnection> {
        let (host, port) = request.destination();
        let subject = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let operation = match request {
            ProxyRequest::Tcp { .. } => "TCP open",
            ProxyRequest::Udp { .. } => "UDP open",
        };
        self.connect(dialer, request, fast_open).await.traced(
            Wire::Hysteria,
            operation,
            Some(subject),
        )
    }

    async fn connect(
        &self,
        dialer: &Dialer,
        request: ProxyRequest<'_>,
        fast_open: bool,
    ) -> Result<AnyProxyConnection> {
        let (host, port) = request.destination();
        let address = protocol::destination(host, port)?;
        match request {
            ProxyRequest::Udp { .. } => self
                .0
                .udp
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .open(self.clone(), address),
            ProxyRequest::Tcp { initial_data, .. } => {
                let deadline = Instant::now() + dialer.connect_timeout();
                handshake_timeout(dialer, Wire::Hysteria, async {
                    let stream = TcpStream {
                        stream: self.0.quic.open_bi().await?,
                        is_closed: AtomicBool::new(false),
                        _session: self.clone(),
                    };
                    let transport = AnyByteTransport::new(stream);
                    transport.send(protocol::tcp_request(&address)).await?;
                    let connection = if fast_open {
                        AnyProxyConnection::new(EarlyStream::new(transport, deadline))
                    } else {
                        confirm(transport).await?
                    };
                    connection.with_initial_data(initial_data).await
                })
                .await
            }
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        *self
            .0
            .last_used
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Instant::now();
    }
}

async fn connect_over(
    dialer: &Dialer,
    transport: impl DatagramTransport,
    options: QuicConfig,
    obfuscation: Option<&HysteriaObfuscation>,
) -> Result<QuicConnection> {
    if let Some(config) = obfuscation {
        QuicConnection::connect_over(dialer, Obfuscated::new(transport, config)?, options).await
    } else {
        QuicConnection::connect_over(dialer, transport, options).await
    }
}

struct TcpStream {
    stream: QuicStream,
    is_closed: AtomicBool,
    _session: Session,
}

impl ByteTransport for TcpStream {
    fn is_ready(&self) -> bool {
        self.stream.is_ready()
    }

    async fn send(&self, data: Bytes) -> Result<()> {
        self.stream.send(data).await
    }

    async fn receive(&self) -> Result<Option<Bytes>> {
        self.stream.receive().await
    }

    fn cancel(&self) {
        if !self.is_closed.load(Ordering::Relaxed) {
            self.stream.reset(0x100);
        }
    }

    fn close(&self) {
        self.is_closed.store(true, Ordering::Relaxed);
        self.stream.close(0x100);
    }
}

async fn confirm(transport: AnyByteTransport) -> Result<AnyProxyConnection> {
    let mut handshake = Handshake::new(Wire::Hysteria, transport);
    protocol::tcp_response(&mut handshake).await?;
    Ok(handshake.finish())
}

enum Response {
    Pending(BoxFuture<'static, Result<AnyProxyConnection>>),
    Done(Result<AnyProxyConnection>),
}

struct EarlyStream {
    transport: AnyByteTransport,
    response: tokio::sync::Mutex<Response>,
}

impl EarlyStream {
    fn new(transport: AnyByteTransport, deadline: Instant) -> Self {
        let reader = transport.clone();
        // Keep partial response fields across cancelled receive calls.
        let response = Box::pin(async move {
            tokio::time::timeout_at(deadline, confirm(reader))
                .await
                .map_err(|_| error(ProxyError::OpenTimeout))?
        });
        Self {
            transport,
            response: tokio::sync::Mutex::new(Response::Pending(response)),
        }
    }
}

impl ProxyConnection for EarlyStream {
    fn is_connected(&self) -> bool {
        self.transport.is_ready()
    }

    async fn send_raw(&self, data: Bytes) -> Result<()> {
        self.transport.send(data).await
    }

    async fn receive_raw(&self) -> Result<Option<Bytes>> {
        let mut response = self.response.lock().await;
        if let Response::Pending(future) = &mut *response {
            let result = future.await;
            if result.is_err() {
                self.transport.cancel();
            }
            *response = Response::Done(result);
        }
        match &*response {
            Response::Done(Ok(connection)) => connection.receive_raw().await,
            Response::Done(Err(failure)) => Err(failure.clone()),
            Response::Pending(_) => unreachable!(),
        }
    }

    fn cancel(&self) {
        self.transport.cancel();
    }

    fn close(&self) {
        self.transport.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    #[test]
    fn cc_rx_keeps_download_advertisement_separate_from_upload_cap() {
        use super::super::HysteriaConfiguration;
        let mut config = HysteriaConfiguration::clamped(
            "pw",
            HysteriaCongestionControl::Brutal,
            500,
            1000,
            None,
            "host",
        )
        .runtime("host", 443);
        assert_eq!(config.client_rx_bytes_per_sec(), 125_000_000);
        let up = config.upload_bytes_per_sec();
        assert_eq!(brutal_upload(up, "0"), Some(62_500_000));
        assert_eq!(brutal_upload(up, "125000000"), Some(62_500_000));
        assert_eq!(brutal_upload(up, "20000000"), Some(20_000_000));
        assert_eq!(brutal_upload(up, "auto"), None);
        assert_eq!(brutal_upload(0, "20000000"), None);
        config.congestion_control = HysteriaCongestionControl::Bbr;
        assert_eq!(config.client_rx_bytes_per_sec(), 0);
    }

    #[test]
    fn brutal_splits_before_negotiation() {
        let brutal = tuning(HysteriaCongestionControl::Brutal, 51, 2);
        assert_eq!(
            brutal.congestion_control,
            QuicCongestionControl::Brutal {
                bytes_per_second: 3_187_500
            }
        );
    }

    #[test]
    fn linux_hy2_window_profiles() {
        use HysteriaCongestionControl::{Bbr, Brutal};
        const MIB: u64 = 1 << 20;
        for control in [Bbr, Brutal] {
            let windows = |profile| {
                let mut t = QuicTuning::hysteria(control, 0);
                linux_tuning(&mut t, profile);
                let p = t.parameters;
                let s = t.settings;
                assert_eq!(
                    p.initial_max_stream_data_bidi_remote,
                    p.initial_max_stream_data_bidi_local
                );
                assert_eq!(
                    p.initial_max_stream_data_uni,
                    p.initial_max_stream_data_bidi_local
                );
                (
                    p.initial_max_stream_data_bidi_local,
                    p.initial_max_data,
                    s.max_stream_window,
                    s.max_connection_window,
                    s.max_stream_send_buffer_size,
                )
            };
            let default = windows(None);
            assert_eq!(default, (MIB, 3 * MIB / 2, 12 * MIB, 24 * MIB, 4 << 20));
            assert_eq!(windows(Some("unknown")), default);
            assert_eq!(
                windows(Some("small")),
                (MIB, 3 * MIB / 2, 2 * MIB, 3 * MIB, 2 << 20)
            );
            let legacy = match control {
                Bbr => (2 * MIB, 8 * MIB, 4 * MIB, 8 * MIB, 4 << 20),
                Brutal => (2 * MIB, 4 * MIB, 2 * MIB, 4 * MIB, 4 << 20),
            };
            assert_eq!(windows(Some("legacy")), legacy);
        }
    }

    struct Mock {
        sent: mpsc::Sender<Bytes>,
        replies: tokio::sync::Mutex<mpsc::Receiver<Bytes>>,
    }

    impl ByteTransport for Mock {
        async fn send(&self, data: Bytes) -> Result<()> {
            self.sent.send(data).await.unwrap();
            Ok(())
        }

        async fn receive(&self) -> Result<Option<Bytes>> {
            Ok(self.replies.lock().await.recv().await)
        }

        fn cancel(&self) {}
    }

    fn pair(deadline: Instant) -> (EarlyStream, mpsc::Receiver<Bytes>, mpsc::Sender<Bytes>) {
        let (sent, requests) = mpsc::channel(2);
        let (server, replies) = mpsc::channel(4);
        let transport = AnyByteTransport::new(Mock {
            sent,
            replies: tokio::sync::Mutex::new(replies),
        });
        (EarlyStream::new(transport, deadline), requests, server)
    }

    #[tokio::test]
    async fn send_before_response_and_resume_partial_header() {
        let (stream, mut requests, server) = pair(Instant::now() + Duration::from_secs(2));
        stream.send_raw(Bytes::from_static(b"GET")).await.unwrap();
        assert_eq!(requests.try_recv().unwrap(), &b"GET"[..]);
        server.send(Bytes::from_static(&[0, 0x40])).await.unwrap();
        tokio::select! {
            biased;
            _ = stream.receive_raw() => panic!("response is incomplete"),
            _ = std::future::ready(()) => {}
        }
        server
            .send(Bytes::from_static(b"\x01x\x02abhello"))
            .await
            .unwrap();
        server.send(Bytes::from_static(b"world")).await.unwrap();
        assert_eq!(stream.receive_raw().await.unwrap().unwrap(), &b"hello"[..]);
        assert_eq!(stream.receive_raw().await.unwrap().unwrap(), &b"world"[..]);
    }

    #[tokio::test]
    async fn rejection_eof_and_timeout_are_not_payload() {
        use crate::AnywhereError;
        let (stream, _, server) = pair(Instant::now() + Duration::from_secs(2));
        server
            .send(Bytes::from_static(b"\x01\x02no\x00hidden"))
            .await
            .unwrap();
        for _ in 0..2 {
            assert!(matches!(stream.receive_raw().await.unwrap_err().root(),
                AnywhereError::Proxy(Wire::Hysteria, ProxyError::TunnelRejected { detail }) if detail == "no"));
        }
        let (stream, _, server) = pair(Instant::now() + Duration::from_secs(2));
        drop(server);
        assert!(stream.receive_raw().await.is_err());
        let (stream, _, _server) = pair(Instant::now());
        assert!(matches!(
            stream.receive_raw().await.unwrap_err().root(),
            AnywhereError::Proxy(Wire::Hysteria, ProxyError::OpenTimeout)
        ));
    }
}
