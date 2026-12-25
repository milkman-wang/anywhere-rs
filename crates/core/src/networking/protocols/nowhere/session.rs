use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use bytes::Bytes;
use tokio::task::AbortHandle;
use tokio::time::{Instant, interval};

use super::morph::{MorphCodec, MorphPacket};
use super::protocol::{self, CLOSE_OK, EXPORTER, Request};
use super::udp::{Routes, UdpFlow};
use super::{APPLICATION_PROTOCOL, NowhereConfiguration, error, stream, unnegotiated, violation};
use crate::models::ProxyConfiguration;
use crate::networking::protocols::core::{AnyProxyConnection, ProxyRequest};
use crate::networking::protocols::quic::{
    QuicConfig, QuicConnection, QuicStream, QuicTuning, TunneledDatagrams,
};
use crate::networking::transport::{AnyByteTransport, DatagramTransport, Dialer};
use crate::{ProxyError, Result, Traced, Wire};

struct Carrier<T> {
    inner: T,
    morph: MorphPacket,
}

impl<T: DatagramTransport> DatagramTransport for Carrier<T> {
    fn is_ready(&self) -> bool {
        self.inner.is_ready()
    }

    async fn send(&self, data: Bytes) -> Result<()> {
        self.inner.send(self.morph.seal(data)?).await
    }

    async fn receive(&self) -> Result<Bytes> {
        loop {
            if let Some(data) = self.morph.open(self.inner.receive().await?)? {
                return Ok(data);
            }
        }
    }

    fn cancel(&self) {
        self.inner.cancel();
    }
}

async fn connect(
    dialer: &Dialer,
    config: &ProxyConfiguration,
    settings: &NowhereConfiguration,
    tunnel: Option<AnyProxyConnection>,
) -> Result<QuicConnection> {
    let mut options = QuicConfig::new(&config.server_address, vec![APPLICATION_PROTOCOL.into()]);
    options.tuning = QuicTuning::nowhere();
    options.datagrams = true;
    let host = config.connect_address();
    let port = config.server_port;
    if !settings.morph {
        return match tunnel {
            Some(tunnel) => {
                QuicConnection::connect_over(dialer, TunneledDatagrams(tunnel), options).await
            }
            None => QuicConnection::connect(dialer, host, port, options).await,
        };
    }
    options.tuning.settings.max_send_udp_payload_size = 1440;
    let morph = MorphPacket::new(settings);
    if let Some(tunnel) = tunnel {
        let carrier = Carrier {
            inner: TunneledDatagrams(tunnel),
            morph,
        };
        return QuicConnection::connect_over(dialer, carrier, options).await;
    }
    QuicConnection::connect_coded(
        dialer,
        host,
        port,
        options,
        Arc::new(MorphCodec::new(settings)),
    )
    .await
}

pub(super) struct Session {
    pub connection: QuicConnection,
    routes: Mutex<Routes>,
    usage: Mutex<Usage>,
    worker: AbortHandle,
}

struct Usage {
    count: usize,
    idle_since: Instant,
    draining: bool,
}

impl Session {
    pub async fn new(
        dialer: &Dialer,
        config: &ProxyConfiguration,
        settings: &NowhereConfiguration,
        tunnel: Option<AnyProxyConnection>,
    ) -> Result<Arc<Self>> {
        let connection = connect(dialer, config, settings, tunnel).await?;
        if connection.negotiated_alpn() != Some(APPLICATION_PROTOCOL) {
            return Err(unnegotiated());
        }
        let exporter = connection.export_keying_material(EXPORTER, &[], 32)?;
        let auth = protocol::auth(&settings.key, true, &exporter)?;
        let first = connection.open_bi().await?;
        if first.id() != 0 {
            return Err(violation("invalid authentication stream"));
        }
        first.write(auth, true).await?;
        Ok(Arc::new_cyclic(|weak| {
            let worker =
                tokio::spawn(Self::run(weak.clone(), connection.clone(), first)).abort_handle();
            Self {
                connection,
                routes: Mutex::default(),
                usage: Mutex::new(Usage {
                    count: 0,
                    idle_since: Instant::now(),
                    draining: false,
                }),
                worker,
            }
        }))
    }

    pub fn routes(&self) -> MutexGuard<'_, Routes> {
        self.routes.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn usage(&self) -> MutexGuard<'_, Usage> {
        self.usage.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn is_ready(&self) -> bool {
        self.connection.is_ready() && !self.usage().draining
    }

    pub fn reserve(self: &Arc<Self>) -> Option<Reservation> {
        let mut usage = self.usage();
        if usage.draining || !self.connection.is_ready() {
            return None;
        }
        usage.count += 1;
        Some(Reservation {
            session: self.clone(),
            active: AtomicBool::new(true),
        })
    }

    fn expire(&self) -> bool {
        self.routes().expire();
        let mut usage = self.usage();
        if usage.count == 0 && usage.idle_since.elapsed() >= Duration::from_secs(60) {
            usage.draining = true;
            return true;
        }
        false
    }

    async fn run(session: Weak<Self>, connection: QuicConnection, auth: QuicStream) {
        let mut watch_auth = true;
        let mut tick = interval(Duration::from_secs(5));
        loop {
            tokio::select! {
                result = auth.receive(), if watch_auth => {
                    if !matches!(result, Ok(None)) {
                        connection.close_with_error(0x101, "unexpected authentication response");
                        break;
                    }
                    watch_auth = false;
                }
                result = connection.receive_datagram() => {
                    let Ok(packet) = result else { break };
                    if let Some(current) = session.upgrade() { current.routes().dispatch(packet); }
                }
                _ = tick.tick() => {
                    if session.upgrade().is_some_and(|current| current.expire()) {
                        connection.close_with_error(CLOSE_OK, "idle");
                        break;
                    }
                }
            }
        }
        if let Some(current) = session.upgrade() {
            *current.routes() = Routes::default();
        }
    }
}

pub(crate) struct Reservation {
    pub(super) session: Arc<Session>,
    active: AtomicBool,
}

impl Reservation {
    pub(super) fn release(&self) {
        if self.active.swap(false, Ordering::AcqRel) {
            let mut usage = self.session.usage();
            usage.count -= 1;
            if usage.count == 0 {
                usage.idle_since = Instant::now();
            }
        }
    }

    pub async fn open(self, request: ProxyRequest<'_>) -> Result<AnyProxyConnection> {
        self.start(Request::new(request)?).await
    }

    pub(super) async fn start(self, request: Request) -> Result<AnyProxyConnection> {
        let operation = if request.udp { "UDP open" } else { "TCP open" };
        self.begin(request)
            .await
            .traced(Wire::Nowhere, operation, None)
    }

    async fn begin(self, request: Request) -> Result<AnyProxyConnection> {
        if request.udp && self.session.connection.max_datagram_payload_size() < 4 {
            return Err(violation("QUIC DATAGRAM is unavailable"));
        }
        let stream = self.session.connection.open_bi().await?;
        let flow =
            protocol::flow_id(stream.id()).inspect_err(|_| self.session.usage().draining = true)?;
        stream.send(request.frame(&[])).await?;
        let pending = protocol::ready(stream.receive().await?.ok_or_else(|| {
            error(ProxyError::ConnectionClosed {
                detail: Some(if request.udp {
                    "UDP control stream closed before READY".into()
                } else {
                    "stream closed before complete READY".into()
                }),
            })
        })?)?;
        if request.udp {
            if !pending.is_empty() {
                return Err(violation("unexpected UDP control stream data"));
            }
            Ok(AnyProxyConnection::new(UdpFlow::new(
                self,
                stream,
                flow,
                request.target,
            )?))
        } else {
            stream::open(AnyByteTransport::new(stream), pending, request, Some(self)).await
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.release();
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.worker.abort();
        self.connection.close_with_error(CLOSE_OK, "");
    }
}
