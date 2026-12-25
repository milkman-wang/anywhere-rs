mod config;
#[cfg(any(target_os = "linux", test))]
mod diagnostics;
#[cfg(any(target_os = "linux", test))]
pub use diagnostics::connection_snapshots;
mod driver;
mod path;
pub(crate) mod server;
mod stream;
mod tls;
pub(crate) mod varint;

use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use anywhere_quic::{Connection, ConnectionState, Error as EngineError, Path};
use bytes::Bytes;

use self::driver::{Shared, timestamp};
pub use self::path::PacketCodec;
use self::path::{Carrier, Network};
use self::stream::StreamState;
pub(crate) use self::tls::SessionCache;
use self::tls::{HandshakeInfo, QuicTls};
use super::core::{AnyProxyConnection, ProxyConnection};
use crate::networking::transport::{DatagramTransport, Dialer};
use crate::{AnywhereError, Error, QuicError, Result};

pub use self::config::{QuicConfig, QuicCongestionControl, QuicTuning};
pub use self::server::QuicServerTls;
pub use self::stream::QuicStream;
pub use anywhere_quic::{Settings, Statistics, TransportParameters};

const MAX_VARINT: u64 = (1 << 62) - 1;

#[derive(Debug)]
pub(crate) struct TunneledDatagrams(pub AnyProxyConnection);

impl DatagramTransport for TunneledDatagrams {
    fn is_ready(&self) -> bool {
        self.0.is_connected()
    }

    async fn send(&self, data: Bytes) -> Result<()> {
        self.0.send_raw(data).await
    }

    async fn receive(&self) -> Result<Bytes> {
        self.0
            .receive_raw()
            .await?
            .ok_or_else(|| quic_error(QuicError::Closed { graceful: true }))
    }

    fn cancel(&self) {
        self.0.cancel();
    }
}

fn quic_error(error: QuicError) -> Error {
    AnywhereError::Quic(error).into()
}

fn handshake_error(reason: impl fmt::Display) -> Error {
    quic_error(QuicError::HandshakeFailed {
        detail: reason.to_string(),
    })
}

fn connection_error(reason: impl fmt::Display) -> Error {
    quic_error(QuicError::ConnectionFailed {
        detail: reason.to_string(),
    })
}

fn stream_error(reason: impl fmt::Display) -> Error {
    quic_error(QuicError::StreamFailed {
        detail: reason.to_string(),
    })
}

struct Owner(Arc<Shared>);

impl Drop for Owner {
    fn drop(&mut self) {
        self.0.stop(
            quic_error(QuicError::Closed { graceful: true }),
            Some((0, "")),
        );
    }
}

#[derive(Clone)]
pub struct QuicConnection(Arc<Owner>);

impl fmt::Debug for QuicConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicConnection")
            .field("alpn", &self.negotiated_alpn())
            .field("is_ready", &self.is_ready())
            .finish_non_exhaustive()
    }
}

impl QuicConnection {
    pub async fn connect(
        dialer: &Dialer,
        host: &str,
        port: u16,
        config: QuicConfig,
    ) -> Result<Self> {
        Self::connect_direct(dialer, host, port, config, None).await
    }

    pub async fn connect_coded(
        dialer: &Dialer,
        host: &str,
        port: u16,
        config: QuicConfig,
        codec: Arc<dyn PacketCodec>,
    ) -> Result<Self> {
        Self::connect_direct(dialer, host, port, config, Some(codec)).await
    }

    async fn connect_direct(
        dialer: &Dialer,
        host: &str,
        port: u16,
        config: QuicConfig,
        codec: Option<Arc<dyn PacketCodec>>,
    ) -> Result<Self> {
        let udp = path::open_socket(dialer, host, port, &codec).await?;
        let (local, remote) = udp.socket_addrs()?;
        let path = Path::new(local, remote);
        let (network, carrier) = Network::new(udp, path, dialer.clone(), codec);
        Self::start(dialer, carrier, Some(network), path, config).await
    }

    pub async fn connect_over(
        dialer: &Dialer,
        transport: impl DatagramTransport,
        config: QuicConfig,
    ) -> Result<Self> {
        let endpoint = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
        Self::start(
            dialer,
            Carrier::Fixed(transport),
            None,
            Path::new(endpoint, endpoint),
            config,
        )
        .await
    }

    async fn start(
        dialer: &Dialer,
        carrier: Carrier<impl DatagramTransport>,
        network: Option<Network>,
        path: Path,
        config: QuicConfig,
    ) -> Result<Self> {
        let handshake = Arc::new(HandshakeInfo::default());
        let policy = dialer.certificate_policy();
        let tls = QuicTls::new(
            &config,
            handshake.clone(),
            dialer.quic_sessions.clone(),
            policy.allow_insecure(),
            policy.revision(),
        )
        .map_err(handshake_error)?;
        let QuicTuning {
            mut settings,
            mut parameters,
            congestion_control,
        } = config.tuning;
        if config.datagrams && parameters.max_datagram_frame_size == 0 {
            parameters.max_datagram_frame_size = 65535;
        }
        if settings.max_stream_send_buffer_size == 0
            || parameters.initial_max_streams_bidi > (1 << 60)
            || parameters.initial_max_streams_uni > (1 << 60)
            || parameters.ack_delay_exponent > TransportParameters::MAX_ACK_DELAY_EXPONENT
            || parameters.max_ack_delay.as_millis() >= 1 << 14
            || [
                parameters.initial_max_data,
                parameters.initial_max_stream_data_bidi_local,
                parameters.initial_max_stream_data_bidi_remote,
                parameters.initial_max_stream_data_uni,
                parameters.max_udp_payload_size,
                parameters.active_connection_id_limit,
                parameters.max_datagram_frame_size,
            ]
            .into_iter()
            .any(|value| value > MAX_VARINT)
        {
            return Err(connection_error("invalid QUIC settings"));
        }
        let limit = dialer.connect_timeout();
        settings.handshake_timeout = Some(settings.handshake_timeout.unwrap_or(limit).min(limit));
        let engine = Connection::builder(parameters, path, Box::new(tls))
            .settings(settings)
            .congestion_controller(congestion_control.controller())
            .build(timestamp())
            .map_err(connection_error)?;
        let shared = Shared::new(engine, handshake, network, config.server_name.clone());
        let connection = Self(Arc::new(Owner(shared.clone())));
        #[cfg(any(target_os = "linux", test))]
        diagnostics::register(&connection);
        tokio::spawn(
            shared
                .clone()
                .run(carrier, Some((dialer.clone(), config.server_name))),
        );
        shared
            .wait(&shared.status, |session| {
                Ok((session.engine.state() == ConnectionState::Established).then_some(()))
            })
            .await?;
        Ok(connection)
    }

    fn shared(&self) -> &Shared {
        &self.0.0
    }

    pub fn negotiated_alpn(&self) -> Option<&str> {
        self.shared().handshake.alpn.get().map(String::as_str)
    }

    pub fn is_resumed(&self) -> bool {
        self.shared().handshake.resumed.load(Ordering::Relaxed)
    }

    pub fn session_tickets_received(&self) -> u32 {
        self.shared()
            .handshake
            .tickets_received
            .load(Ordering::Relaxed)
    }

    pub fn clear_session_tickets(dialer: &Dialer) {
        dialer.quic_sessions.clear();
    }

    pub fn is_ready(&self) -> bool {
        self.shared()
            .with(|s| Ok(s.engine.state() == ConnectionState::Established))
            .unwrap_or(false)
    }

    pub fn statistics(&self) -> Result<Statistics> {
        self.shared().with(|s| Ok(s.engine.statistics()))
    }

    pub fn export_keying_material(
        &self,
        label: &str,
        context: &[u8],
        length: usize,
    ) -> Result<Vec<u8>> {
        if length > 255 * 48 || label.len() > 249 {
            return Err(connection_error("invalid TLS exporter parameters"));
        }
        self.shared().with(|s| {
            s.engine
                .export_keying_material(label, context, length)
                .map_err(|error| match error {
                    EngineError::ExporterUnavailable => {
                        connection_error("keying material exporter unavailable")
                    }
                    _ => connection_error(error),
                })
        })
    }

    pub fn set_congestion_control(&self, control: QuicCongestionControl) -> Result<()> {
        let shared = self.shared();
        shared.with(|s| {
            s.engine
                .set_congestion_controller(control.controller(), shared.now());
            s.wakeups.flush = true;
            Ok(())
        })
    }

    pub fn set_brutal_bandwidth(&self, bytes_per_second: u64) -> Result<bool> {
        self.shared().with(|s| {
            let updated = s.engine.set_brutal_bandwidth(bytes_per_second);
            s.wakeups.flush = true;
            Ok(updated)
        })
    }

    pub(crate) fn remote_addr(&self) -> Result<SocketAddr> {
        self.shared().with(|s| Ok(s.engine.path().remote))
    }

    pub fn available_bidi_streams(&self) -> u64 {
        self.shared()
            .with(|s| Ok(s.engine.available_bidirectional_streams()))
            .unwrap_or(0)
    }

    pub async fn open_bi(&self) -> Result<QuicStream> {
        self.open(true).await
    }

    pub async fn open_uni(&self) -> Result<QuicStream> {
        self.open(false).await
    }

    async fn open(&self, bidirectional: bool) -> Result<QuicStream> {
        let shared = self.shared();
        shared
            .wait(&shared.credit, |session| {
                let id = match session.engine.open_stream(bidirectional) {
                    Ok(id) => id,
                    Err(EngineError::StreamIdBlocked) => return Ok(None),
                    Err(error) => return Err(stream_error(error)),
                };
                let state = StreamState::new(id, session.engine.is_server());
                let stream = QuicStream::new(self.clone(), id, &state);
                session.streams.insert(id, state);
                Ok(Some(stream))
            })
            .await
    }

    pub async fn accept_bi(&self) -> Result<QuicStream> {
        self.accept(true).await
    }

    pub async fn accept_uni(&self) -> Result<QuicStream> {
        self.accept(false).await
    }

    async fn accept(&self, bidirectional: bool) -> Result<QuicStream> {
        let shared = self.shared();
        shared
            .wait(&shared.accept, |session| {
                let Some(id) = session.incoming[usize::from(bidirectional)].pop_front() else {
                    return Ok(None);
                };
                Ok(Some(QuicStream::new(
                    self.clone(),
                    id,
                    &session.streams[&id],
                )))
            })
            .await
    }

    pub fn max_datagram_payload_size(&self) -> usize {
        self.shared()
            .with(|s| Ok(s.engine.max_datagram_payload_size()))
            .unwrap_or(0)
    }

    pub async fn send_datagram(&self, data: Bytes) -> Result<()> {
        self.send_datagrams(vec![data]).await
    }

    pub async fn send_datagrams(&self, data: Vec<Bytes>) -> Result<()> {
        self.queue_datagrams(data)
    }

    pub(crate) fn queue_datagrams(&self, data: Vec<Bytes>) -> Result<()> {
        let shared = self.shared();
        let result = shared.with(|session| {
            session
                .engine
                .send_datagrams(data)
                .map_err(|error| match error {
                    EngineError::DatagramTooLarge => quic_error(QuicError::DatagramTooLarge {
                        limit: session.engine.max_datagram_payload_size(),
                    }),
                    EngineError::SendBufferFull => quic_error(QuicError::DatagramQueueFull),
                    _ => connection_error(error),
                })?;
            session.wakeups.flush = true;
            Ok(())
        });
        if let Err(error) = &result
            && matches!(
                error.root(),
                AnywhereError::Quic(QuicError::DatagramQueueFull)
            )
        {
            shared.note_datagram_overflow();
        }
        result
    }

    pub async fn receive_datagram(&self) -> Result<Bytes> {
        let shared = self.shared();
        shared
            .wait(&shared.datagram, |s| {
                if s.engine
                    .local_transport_parameters()
                    .max_datagram_frame_size
                    == 0
                {
                    return Err(connection_error("QUIC datagrams are disabled"));
                }
                Ok(s.datagrams.pop_front())
            })
            .await
    }

    pub async fn closed(&self) -> Error {
        let shared = self.shared();
        loop {
            let notified = shared.status.notified();
            if let Err(error) = shared.with(|_| Ok(())) {
                return error;
            }
            notified.await;
        }
    }

    pub fn close(&self) {
        self.close_with_error(0, "");
    }

    pub fn close_with_error(&self, code: u64, reason: &str) {
        self.shared().stop(
            quic_error(QuicError::Closed {
                graceful: code == 0,
            }),
            Some((code.min(MAX_VARINT), reason)),
        );
    }
}

impl DatagramTransport for QuicConnection {
    fn is_ready(&self) -> bool {
        self.is_ready()
    }

    async fn send(&self, datagram: Bytes) -> Result<()> {
        self.send_datagram(datagram).await
    }

    async fn receive(&self) -> Result<Bytes> {
        self.receive_datagram().await
    }

    fn cancel(&self) {
        self.close();
    }
}
