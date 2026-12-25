use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use anywhere_core::models::{Outbound, ProxyConfiguration};
use anywhere_core::networking::protocols::core::{
    AnyProxyConnection, ProxyClient, ProxyConnection, ProxyRequest,
};
use anywhere_core::networking::protocols::shadowsocks::{ShadowsocksUdpCodec, ShadowsocksUdpMode};
use anywhere_core::networking::transport::{
    DatagramTransport, DialResolution, Dialer, UdpTransport,
};
use anywhere_core::{AnywhereError, Error, ProxyError, Result, Traced, Wire};
use bytes::Bytes;
use tokio::sync::{OnceCell, OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinHandle;

const REPLY_QUEUE: usize = 64;
const REPLY_BUDGET: usize = 1024 * 1024;
const MAX_ALIASES: usize = 16;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn closed() -> Error {
    AnywhereError::Proxy(Wire::Shadowsocks, ProxyError::StreamClosed).into()
}

#[derive(Default)]
pub(crate) struct Pool(Mutex<Vec<Weak<Slot>>>);

struct Slot {
    config: ProxyConfiguration,
    routes: Arc<Mutex<Routes>>,
    session: OnceCell<Session>,
}

impl Pool {
    fn reserve(&self, config: &ProxyConfiguration, host: &str, port: u16) -> Registration {
        let mut pool = lock(&self.0);
        pool.retain(|weak| weak.strong_count() != 0);
        let host = canonical(host);
        for slot in pool.iter().filter_map(Weak::upgrade) {
            if slot.config == *config {
                let mut routes = lock(&slot.routes);
                if routes.available(&host, port) {
                    return routes.register(&slot, host, port);
                }
            }
        }
        let slot = Arc::new(Slot {
            config: config.clone(),
            routes: Arc::default(),
            session: OnceCell::new(),
        });
        pool.push(Arc::downgrade(&slot));
        lock(&slot.routes).register(&slot, host, port)
    }

    pub async fn connect(
        &self,
        dialer: &Dialer,
        client: &ProxyClient,
        config: &ProxyConfiguration,
        host: &str,
        port: u16,
    ) -> Result<AnyProxyConnection> {
        let registration = self.reserve(config, host, port);
        let slot = &registration.slot;
        slot.session
            .get_or_try_init(|| Session::connect(dialer, client, config, slot.routes.clone()))
            .await
            .traced(Wire::Shadowsocks, "dial", Some(config.name.clone()))?;
        if !registration.is_connected() {
            return Err(closed());
        }
        Ok(AnyProxyConnection::new(registration))
    }
}

fn canonical(host: &str) -> String {
    host.parse::<IpAddr>()
        .map_or_else(|_| host.to_ascii_lowercase(), |ip| ip.to_string())
}

#[derive(Default)]
struct Routes {
    next: u64,
    by_port: HashMap<u16, Vec<Target>>,
    failure: Option<Error>,
}

struct Target {
    token: u64,
    host: String,
    domain: bool,
    aliases: Vec<String>,
    replies: mpsc::Sender<Reply>,
}

struct Reply {
    data: Bytes,
    _permit: OwnedSemaphorePermit,
}

impl Routes {
    fn available(&self, host: &str, port: u16) -> bool {
        self.failure.is_none()
            && self.by_port.get(&port).is_none_or(|targets| {
                targets.iter().all(|target| {
                    target.host != host && !target.aliases.iter().any(|alias| alias == host)
                })
            })
    }

    fn register(&mut self, slot: &Arc<Slot>, host: String, port: u16) -> Registration {
        let (sender, receiver) = mpsc::channel(REPLY_QUEUE);
        self.next = self.next.wrapping_add(1);
        let token = self.next;
        self.by_port.entry(port).or_default().push(Target {
            token,
            domain: host.parse::<IpAddr>().is_err(),
            host: host.clone(),
            aliases: Vec::new(),
            replies: sender,
        });
        Registration {
            slot: slot.clone(),
            token,
            host,
            port,
            receiver: tokio::sync::Mutex::new(receiver),
        }
    }

    fn recipient(&mut self, host: &str, port: u16) -> Option<&mpsc::Sender<Reply>> {
        let targets = self.by_port.get_mut(&port)?;
        let host = canonical(host);
        if let Some(index) = targets
            .iter()
            .position(|target| target.host == host || target.aliases.contains(&host))
        {
            return Some(&targets[index].replies);
        }
        let index = targets
            .iter()
            .position(|target| target.domain && target.aliases.is_empty())
            .or_else(|| targets.iter().position(|target| target.domain))?;
        let target = &mut targets[index];
        if target.aliases.len() >= MAX_ALIASES {
            return None;
        }
        target.aliases.push(host);
        Some(&target.replies)
    }

    fn remove(&mut self, token: u64, port: u16) {
        if let Some(targets) = self.by_port.get_mut(&port) {
            targets.retain(|target| target.token != token);
            if targets.is_empty() {
                self.by_port.remove(&port);
            }
        }
    }

    fn fail(&mut self, error: Error) {
        self.failure.get_or_insert(error);
        self.by_port.clear();
    }
}

enum Carrier {
    Direct(UdpTransport),
    Chained(AnyProxyConnection),
}

impl Carrier {
    async fn connect(
        dialer: &Dialer,
        client: &ProxyClient,
        config: &ProxyConfiguration,
    ) -> Result<Self> {
        if let Some(chain) = config.chain.as_ref().filter(|chain| !chain.is_empty()) {
            let route = ProxyConfiguration::new(&config.name, "", 0, Outbound::Direct)
                .with_chain(Some(chain.clone()));
            let request = ProxyRequest::udp(&config.server_address, config.server_port);
            client.dial(&route, request).await.map(Self::Chained)
        } else {
            UdpTransport::connect(
                dialer,
                config.connect_address(),
                config.server_port,
                DialResolution::Proxies,
            )
            .await
            .map(Self::Direct)
            .traced(
                Wire::Shadowsocks,
                "UDP connect",
                Some(format!(
                    "{}:{}",
                    config.connect_address(),
                    config.server_port
                )),
            )
        }
    }

    async fn send(&self, data: Bytes) -> Result<()> {
        match self {
            Self::Direct(socket) => socket.send(data).await,
            Self::Chained(tunnel) => tunnel.send_raw(data).await,
        }
    }

    async fn receive(&self, packets: &mut Vec<Bytes>) -> Result<()> {
        match self {
            Self::Direct(socket) => socket.receive_batch(32, packets).await,
            Self::Chained(tunnel) => {
                packets.push(tunnel.receive_raw().await?.ok_or_else(closed)?);
                Ok(())
            }
        }
    }

    fn cancel(&self) {
        match self {
            Self::Direct(socket) => socket.cancel(),
            Self::Chained(tunnel) => tunnel.cancel(),
        }
    }
}

struct Session {
    codec: Arc<Mutex<ShadowsocksUdpCodec>>,
    carrier: Arc<Carrier>,
    worker: JoinHandle<()>,
}

impl Session {
    async fn connect(
        dialer: &Dialer,
        client: &ProxyClient,
        config: &ProxyConfiguration,
        routes: Arc<Mutex<Routes>>,
    ) -> Result<Self> {
        let settings = config.shadowsocks();
        let mode = settings
            .and_then(ShadowsocksUdpMode::for_configuration)
            .ok_or_else(|| {
                let detail = match settings {
                    Some(settings) if settings.cipher().is_none() => {
                        format!("unknown method {}", settings.method)
                    }
                    Some(_) => "malformed Shadowsocks 2022 PSK".into(),
                    None => "invalid UDP method or key".into(),
                };
                AnywhereError::Proxy(
                    Wire::Shadowsocks,
                    ProxyError::InvalidConfiguration { detail },
                )
            })?;
        let codec = Arc::new(Mutex::new(ShadowsocksUdpCodec::new(mode)));
        let carrier = Arc::new(Carrier::connect(dialer, client, config).await?);
        let worker = tokio::spawn(Self::dispatch(routes, carrier.clone(), codec.clone()));
        Ok(Self {
            codec,
            carrier,
            worker,
        })
    }

    async fn dispatch(
        routes: Arc<Mutex<Routes>>,
        carrier: Arc<Carrier>,
        codec: Arc<Mutex<ShadowsocksUdpCodec>>,
    ) {
        let mut packets = Vec::with_capacity(32);
        let mut buffer = Vec::new();
        let budget = Arc::new(Semaphore::new(REPLY_BUDGET));
        loop {
            if let Err(error) = carrier.receive(&mut packets).await {
                lock(&routes).fail(error);
                break;
            }
            for packet in packets.drain(..) {
                let Ok(decoded) = lock(&codec).decrypt(&packet, &mut buffer) else {
                    continue;
                };
                let mut routes = lock(&routes);
                let Some(sender) = routes.recipient(&decoded.host, decoded.port) else {
                    continue;
                };
                let Ok(slot) = sender.try_reserve() else {
                    continue;
                };
                let Ok(permit) = budget
                    .clone()
                    .try_acquire_many_owned(decoded.payload.len() as u32)
                else {
                    continue;
                };
                slot.send(Reply {
                    data: Bytes::copy_from_slice(decoded.payload),
                    _permit: permit,
                });
            }
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.worker.abort();
        self.carrier.cancel();
    }
}

struct Registration {
    slot: Arc<Slot>,
    token: u64,
    host: String,
    port: u16,
    receiver: tokio::sync::Mutex<mpsc::Receiver<Reply>>,
}

impl ProxyConnection for Registration {
    fn is_connected(&self) -> bool {
        lock(&self.slot.routes)
            .by_port
            .get(&self.port)
            .is_some_and(|targets| targets.iter().any(|target| target.token == self.token))
    }

    async fn send_raw(&self, data: Bytes) -> Result<()> {
        let session = self.slot.session.get().ok_or_else(closed)?;
        let packet = lock(&session.codec).encrypt(&data, &self.host, self.port)?;
        if packet.len() > 65507 {
            return Err(AnywhereError::Proxy(Wire::Shadowsocks, ProxyError::PacketTooLarge).into());
        }
        session
            .carrier
            .send(packet.into())
            .await
            .inspect_err(|error| lock(&self.slot.routes).fail(error.clone()))
    }

    async fn receive_raw(&self) -> Result<Option<Bytes>> {
        match self.receiver.lock().await.recv().await {
            Some(reply) => Ok(Some(reply.data)),
            None => match lock(&self.slot.routes).failure.clone() {
                Some(error) => Err(error),
                None => Ok(None),
            },
        }
    }

    fn cancel(&self) {
        lock(&self.slot.routes).remove(self.token, self.port);
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.cancel();
    }
}
