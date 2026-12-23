//! The server side of Hysteria2.
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use tokio::net::UdpSocket;
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

use super::protocol::{Fragment, Reassembly, datagrams, padding, server_response, server_target};
use super::{HysteriaCongestionControl, error, obfuscation};
use crate::networking::protocols::http3;
use crate::networking::protocols::quic::server::QuicServer;
use crate::networking::protocols::quic::{
    QuicCongestionControl, QuicConnection, QuicServerTls, QuicStream, QuicTuning, varint,
};
use crate::networking::protocols::server::{ServerConfiguration, ServerUsers};
use crate::{ProxyError, Result};

const AUTHENTICATED: u16 = 233;
const TCP_REQUEST: u64 = 0x401;
/// How long a client may take to authenticate, and a stream to name its destination.
const PATIENCE: Duration = Duration::from_secs(10);
const REQUESTS: usize = 16;
const NO_ERROR: u64 = 0x100;

/// What one client asks for. It ends with the client's connection.
pub trait HysteriaHandler: Send {
    fn stream(&mut self, stream: HysteriaServerStream, address: &str);

    fn packet(&mut self, session: u32, address: &str, payload: &[u8]);
}

struct Policy {
    users: ServerUsers,
    /// Bytes per second, zero without a limit.
    up: u64,
    down: u64,
    ignore_client_bandwidth: bool,
}

pub struct HysteriaServer {
    policy: Arc<Policy>,
    quic: QuicServer,
}

impl std::fmt::Debug for HysteriaServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.quic.fmt(f)
    }
}

impl HysteriaServer {
    pub fn new(
        socket: UdpSocket,
        configuration: &ServerConfiguration,
        users: ServerUsers,
    ) -> io::Result<Self> {
        let codec = configuration
            .obfuscation
            .as_ref()
            .map(obfuscation::codec)
            .transpose()
            .map_err(io::Error::other)?;
        let rate = |mbps: Option<u32>| u64::from(mbps.unwrap_or(0)) * 125_000;
        // The real controller follows from the authentication.
        let mut tuning = QuicTuning::hysteria(HysteriaCongestionControl::Bbr, 0);
        #[cfg(target_os = "linux")]
        super::session::linux_tuning(&mut tuning, None);
        // The client keeps the connection alive as long as it needs it.
        tuning.settings.keep_alive_timeout = None;
        tuning.parameters.max_datagram_frame_size = 65535;
        // Official clients can leave the parameter out and take packets of this size.
        tuning.settings.assumed_max_datagram_frame_size = 1200;
        // One download may fill a fast and long path, but many together must not
        // exhaust a small router.
        tuning.settings.max_stream_send_buffer_size = 8 << 20;
        tuning.settings.max_connection_send_buffer_size = 16 << 20;
        Ok(Self {
            policy: Arc::new(Policy {
                users,
                up: rate(configuration.up_mbps),
                down: rate(configuration.down_mbps),
                ignore_client_bandwidth: configuration.ignore_client_bandwidth,
            }),
            quic: QuicServer::new(socket, tuning, codec)?,
        })
    }

    /// `connect` runs for each client.
    pub async fn serve<H: HysteriaHandler + 'static>(
        self,
        tls: impl Fn() -> Arc<QuicServerTls>,
        connect: impl Fn(HysteriaResponder) -> H,
    ) -> io::Result<()> {
        let policy = self.policy;
        self.quic
            .serve(tls, |quic| {
                let handler = connect(HysteriaResponder {
                    quic: quic.clone(),
                    next: Arc::new(AtomicU16::new(1)),
                });
                session(quic, policy.clone(), handler)
            })
            .await
    }
}

/// Sends UDP packets to one client.
#[derive(Clone, Debug)]
pub struct HysteriaResponder {
    quic: QuicConnection,
    next: Arc<AtomicU16>,
}

impl HysteriaResponder {
    /// The current address, or an unspecified one after the end of the connection.
    pub fn remote_addr(&self) -> SocketAddr {
        let address = self.quic.remote_addr();
        address.unwrap_or_else(|_| SocketAddr::from(([0; 4], 0)))
    }

    /// Fails when the connection has ended. Drops packets that do not fit.
    pub fn send(&self, session: u32, address: &str, payload: &[u8]) -> io::Result<()> {
        let limit = self.quic.max_datagram_payload_size();
        if limit == 0 {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let packet = self.next.fetch_add(1, Ordering::Relaxed);
        if let Ok(packets) = datagrams(session, packet, address, payload, limit) {
            let _ = self.quic.queue_datagrams(packets);
        }
        Ok(())
    }
}

struct Client {
    quic: QuicConnection,
    policy: Arc<Policy>,
    is_authenticated: AtomicBool,
    authenticated: Notify,
}

impl Client {
    fn is_authenticated(&self) -> bool {
        self.is_authenticated.load(Ordering::Acquire)
    }

    /// Everything but a valid authentication looks like a web server without content.
    fn answer(&self, request: &Request<()>) -> Response<()> {
        let header = |name| {
            let value = request.headers().get(name);
            value.map_or(&[][..], |value: &HeaderValue| value.as_bytes())
        };
        let mut response = Response::new(());
        *response.status_mut() = StatusCode::NOT_FOUND;
        if request.method() != Method::POST
            || request.uri().host() != Some("hysteria")
            || request.uri().path() != "/auth"
            || !self.is_authenticated()
                && !self.policy.users.has_hysteria_user(header("hysteria-auth"))
        {
            return response;
        }
        if !self.is_authenticated() {
            let receive = std::str::from_utf8(header("hysteria-cc-rx"))
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(0);
            if let Some(bytes_per_second) = self.policy.rate(receive) {
                let control = QuicCongestionControl::Brutal { bytes_per_second };
                let _ = self.quic.set_congestion_control(control);
            }
            self.is_authenticated.store(true, Ordering::Release);
            self.authenticated.notify_one();
        }
        let receive = if self.policy.ignore_client_bandwidth {
            HeaderValue::from_static("auto")
        } else {
            self.policy.down.into()
        };
        let padding = HeaderValue::from_maybe_shared(Bytes::from(padding(256, 2047)));
        *response.status_mut() = StatusCode::from_u16(AUTHENTICATED).expect("a valid status");
        let headers = response.headers_mut();
        headers.insert("hysteria-udp", HeaderValue::from_static("true"));
        headers.insert("hysteria-cc-rx", receive);
        headers.insert("hysteria-padding", padding.expect("letters and digits"));
        response
    }

    /// Reads the request of a TCP stream. Other streams continue as HTTP.
    async fn open(
        self: Arc<Self>,
        stream: QuicStream,
        requests: mpsc::Sender<(QuicStream, Bytes)>,
    ) -> Option<(HysteriaServerStream, String)> {
        let mut data = BytesMut::new();
        loop {
            let received = stream.receive().await.ok()?;
            data.extend_from_slice(received.as_deref().unwrap_or_default());
            let kind = varint::decode(&data);
            if received.is_none() || kind.is_some_and(|(kind, _)| kind != TCP_REQUEST) {
                break;
            }
            if let Some((_, width)) = kind {
                if !self.is_authenticated() {
                    break;
                }
                if let Some((address, length)) = server_target(&data[width..]).ok()? {
                    data.advance(width + length);
                    let stream = HysteriaServerStream {
                        stream,
                        first: Mutex::new(data.freeze()),
                        is_finished: AtomicBool::new(false),
                    };
                    return Some((stream, address));
                }
            }
        }
        // An unfinished frame would end the HTTP connection.
        if varint::decode(&data).is_some_and(|(kind, _)| kind != TCP_REQUEST) {
            let _ = requests.send((stream, data.freeze())).await;
        }
        None
    }
}

impl Policy {
    /// The fixed rate for data to a client, unless BBR finds it.
    fn rate(&self, client: u64) -> Option<u64> {
        if self.ignore_client_bandwidth || client == 0 {
            None
        } else if self.up == 0 {
            Some(client)
        } else {
            Some(client.min(self.up))
        }
    }
}

async fn session(quic: QuicConnection, policy: Arc<Policy>, handler: impl HysteriaHandler) {
    let client = Arc::new(Client {
        quic: quic.clone(),
        policy,
        is_authenticated: AtomicBool::new(false),
        authenticated: Notify::new(),
    });
    let _ = relay(&quic, client, handler).await;
    // Streams in the engine end with the connection.
    quic.close_with_error(NO_ERROR, "");
}

async fn relay(
    quic: &QuicConnection,
    client: Arc<Client>,
    mut handler: impl HysteriaHandler,
) -> Result<()> {
    let (requests, received) = mpsc::channel(REQUESTS);
    let http = timeout(PATIENCE, http3::Server::new(quic.clone(), received))
        .await
        .map_err(|_| error(ProxyError::OpenTimeout))??;
    let answering = client.clone();
    let http = http.serve(move |request| answering.answer(request));
    let deadline = sleep(PATIENCE);
    tokio::pin!(http, deadline);
    let mut streams = JoinSet::new();
    let mut fragments = Reassembly::new(64, PATIENCE);
    loop {
        tokio::select! {
            () = &mut http => return Ok(()),
            // The conditions below have changed.
            () = client.authenticated.notified() => {}
            stream = quic.accept_bi() => {
                let opened = client.clone().open(stream?, requests.clone());
                streams.spawn(timeout(PATIENCE, opened));
            }
            Some(opened) = streams.join_next(), if !streams.is_empty() => {
                if let Ok(Ok(Some((stream, address)))) = opened {
                    handler.stream(stream, &address);
                }
            }
            datagram = quic.receive_datagram(), if client.is_authenticated() => {
                if let Some(Fragment { session, packet, index, count, address, payload }) =
                    Fragment::decode(datagram?)
                    && let Some(payload) =
                        fragments.insert((session, packet, address.clone()), index, count, payload)
                    && let Ok(address) = std::str::from_utf8(&address)
                {
                    handler.packet(session, address, &payload);
                }
            }
            () = &mut deadline, if !client.is_authenticated() => {
                return Err(error(ProxyError::OpenTimeout));
            }
        }
    }
}

/// A TCP stream of a client, which waits for the result of the connection.
pub struct HysteriaServerStream {
    stream: QuicStream,
    /// Data that came with the request.
    first: Mutex<Bytes>,
    is_finished: AtomicBool,
}

impl std::fmt::Debug for HysteriaServerStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HysteriaServerStream")
            .field("id", &self.stream.id())
            .finish_non_exhaustive()
    }
}

impl HysteriaServerStream {
    pub async fn respond(&self, result: io::Result<()>) -> Result<()> {
        let failure = result.err().map(|error| error.to_string());
        self.stream
            .send(server_response(failure.as_deref()))
            .await?;
        if failure.is_some() {
            self.finish().await?;
        }
        Ok(())
    }

    pub async fn receive(&self) -> Result<Option<Bytes>> {
        let first = std::mem::take(&mut *self.first.lock().unwrap_or_else(PoisonError::into_inner));
        if !first.is_empty() {
            return Ok(Some(first));
        }
        self.stream.receive().await
    }

    pub async fn send(&self, data: Bytes) -> Result<()> {
        self.stream.send(data).await
    }

    pub async fn finish(&self) -> Result<()> {
        self.stream.finish().await?;
        self.is_finished.store(true, Ordering::Relaxed);
        Ok(())
    }

    /// Waits until the client accepts no more data.
    pub async fn stopped(&self) {
        self.stream.stopped().await;
    }

    /// Tells the client that data is missing, unless it has everything.
    pub fn abort(&self) {
        if !self.is_finished.load(Ordering::Relaxed) {
            self.stream.reset(NO_ERROR);
        }
    }
}
