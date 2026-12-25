//! Accepts QUIC connections on one UDP socket.
mod tls;

use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::Arc;

use anywhere_quic::{Connection, ConnectionId, ConnectionState, Invariants, Path};
use bytes::Bytes;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinSet;

pub use self::tls::QuicServerTls;
use super::driver::{Shared, timestamp};
use super::path::{Carrier, Codec, seal};
use super::tls::HandshakeInfo;
use super::{Owner, QuicConnection, QuicTuning, connection_error, quic_error};
use crate::networking::transport::{ReceiveBuffer, UdpListener, UdpTransport};
use crate::{QuicError, Result};

const HANDSHAKES: usize = 256;
/// Packets of one connection during its handshake.
const BACKLOG: usize = 32;
const ID_LENGTH: usize = 8;
const YIELD: usize = 32;

/// All IDs of a connection share it.
type Prefix = [u8; 4];

struct Entry {
    shared: Arc<Shared>,
    /// The client addresses its first packets to an ID of its own.
    original: ConnectionId,
    /// Signing takes milliseconds on small machines. Until the handshake has completed,
    /// the connection's own task processes its packets.
    handshake: Option<mpsc::Sender<(Path, Bytes)>>,
}

pub struct QuicServer {
    listener: Arc<UdpListener>,
    codec: Codec,
    tuning: QuicTuning,
    connections: HashMap<Prefix, Entry>,
    originals: HashMap<ConnectionId, Prefix>,
    handshakes: VecDeque<Prefix>,
    tasks: JoinSet<Prefix>,
}

impl std::fmt::Debug for QuicServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicServer")
            .field("connections", &self.connections.len())
            .finish_non_exhaustive()
    }
}

impl QuicServer {
    pub(crate) fn new(socket: UdpSocket, tuning: QuicTuning, codec: Codec) -> io::Result<Self> {
        Ok(Self {
            listener: Arc::new(UdpListener::new(socket)?),
            codec,
            tuning,
            connections: HashMap::new(),
            originals: HashMap::new(),
            handshakes: VecDeque::new(),
            tasks: JoinSet::new(),
        })
    }

    /// `tls` provides the certificate for each new connection. A connection ends with the
    /// future of its handler.
    pub(crate) async fn serve<F>(
        mut self,
        tls: impl Fn() -> Arc<QuicServerTls>,
        handle: impl Fn(QuicConnection) -> F,
    ) -> io::Result<()>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let listener = self.listener.clone();
        let mut buffer = ReceiveBuffer::new();
        let mut processed = 0;
        loop {
            tokio::select! {
                result = listener.receive(&mut buffer) => if result.is_err() {
                    // Such as a lack of memory.
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                    continue;
                },
                Some(result) = self.tasks.join_next(), if !self.tasks.is_empty() => {
                    if let Ok(prefix) = result {
                        self.remove(prefix);
                    }
                    continue;
                }
            }
            // One batch can hold several new connections.
            while let Some(result) = self.tasks.try_join_next() {
                if let Ok(prefix) = result {
                    self.remove(prefix);
                }
            }
            processed += self.receive(&buffer, &tls, &handle);
            // The connections need a chance to answer before a busy socket is read again.
            if processed >= YIELD {
                processed = 0;
                tokio::task::yield_now().await;
            }
        }
    }

    fn remove(&mut self, prefix: Prefix) {
        if let Some(entry) = self.connections.remove(&prefix)
            && self.originals.get(&entry.original) == Some(&prefix)
        {
            self.originals.remove(&entry.original);
        }
    }

    fn receive<F>(
        &mut self,
        buffer: &ReceiveBuffer,
        tls: &impl Fn() -> Arc<QuicServerTls>,
        handle: &impl Fn(QuicConnection) -> F,
    ) -> usize
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let opened: Vec<(Path, Bytes)>;
        let packets: Vec<(Path, &[u8])> = match &self.codec {
            None => buffer
                .iter()
                .map(|(local, remote, data)| (Path::new(local, remote), data))
                .collect(),
            Some(codec) => {
                opened = buffer
                    .iter()
                    .filter_map(|(local, remote, data)| {
                        let data = Bytes::copy_from_slice(data);
                        let data = codec.open_from(remote, data).ok().flatten()?;
                        Some((Path::new(local, remote), data))
                    })
                    .collect();
                opened
                    .iter()
                    .map(|(path, data)| (*path, &data[..]))
                    .collect()
            }
        };
        let packets: Vec<_> = packets
            .into_iter()
            .filter_map(|(path, data)| Some((Invariants::parse(data, ID_LENGTH)?, path, data)))
            .collect();
        let identify = |invariants: &Invariants| match invariants {
            Invariants::Initial { destination_id, .. }
            | Invariants::Long { destination_id }
            | Invariants::Short { destination_id }
            | Invariants::UnknownVersion { destination_id, .. } => *destination_id,
        };
        // One pass per connection, so that it can answer a batch with one packet.
        for group in packets.chunk_by(|a, b| identify(&a.0) == identify(&b.0)) {
            let id = identify(&group[0].0);
            if self.deliver(&id, group) {
                continue;
            }
            for &(invariants, path, data) in group {
                match invariants {
                    Invariants::Initial { source_id, .. } => {
                        // The first of the group may have created the connection.
                        if self.deliver(&id, &[(invariants, path, data)]) {
                            continue;
                        }
                        if self.accept(id, source_id, path, tls, handle).is_ok() {
                            self.deliver(&id, &[(invariants, path, data)]);
                        }
                    }
                    Invariants::UnknownVersion { source_id, .. } => {
                        self.reply(path, Invariants::version_negotiation(&id, &source_id));
                    }
                    Invariants::Short { .. } => {
                        let token = tls().reset_key.token(&id);
                        if let Some(packet) = Invariants::stateless_reset(data.len(), &token) {
                            self.reply(path, packet);
                        }
                    }
                    Invariants::Long { .. } => {}
                }
            }
        }
        packets.len()
    }

    fn reply(&self, path: Path, packet: Vec<u8>) {
        let packet = match &self.codec {
            None => packet,
            Some(codec) => match seal(&**codec, &[packet.into()]) {
                Ok(sealed) if sealed.len() == 1 => sealed[0].to_vec(),
                _ => return,
            },
        };
        self.listener.send_now(path.local, path.remote, packet);
    }

    /// Whether the connection exists.
    fn deliver(&mut self, id: &ConnectionId, packets: &[(Invariants, Path, &[u8])]) -> bool {
        let prefix = self.originals.get(id).copied().or_else(|| {
            (id.len() == ID_LENGTH)
                .then(|| id.as_bytes().first_chunk::<4>().copied())
                .flatten()
        });
        let Some(entry) = prefix.and_then(|prefix| self.connections.get_mut(&prefix)) else {
            return false;
        };
        if entry.shared.handshake.alpn.get().is_some() {
            entry.handshake = None;
        }
        match &entry.handshake {
            None => entry
                .shared
                .receive(packets.iter().map(|&(_, path, data)| (path, data))),
            Some(queue) => {
                for &(_, path, data) in packets {
                    let _ = queue.try_send((path, Bytes::copy_from_slice(data)));
                }
            }
        }
        true
    }

    fn accept<F>(
        &mut self,
        original: ConnectionId,
        client: ConnectionId,
        path: Path,
        tls: &impl Fn() -> Arc<QuicServerTls>,
        handle: &impl Fn(QuicConnection) -> F,
    ) -> Result<()>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let (id, prefix) = loop {
            let id = ConnectionId::random(ID_LENGTH);
            let prefix = *id.as_bytes().first_chunk().expect("8 bytes");
            if !self.connections.contains_key(&prefix) {
                break (id, prefix);
            }
        };
        let tls = tls();
        let info = Arc::new(HandshakeInfo::default());
        let QuicTuning {
            settings,
            parameters,
            congestion_control,
        } = self.tuning.clone();
        let provider = Box::new(tls.provider(info.clone())?);
        let engine = Connection::builder(parameters, path, provider)
            .accept(original, client)
            .source_id(id)
            .stateless_reset_key(tls.reset_key.clone())
            .settings(settings)
            .congestion_controller(congestion_control.controller())
            .build(timestamp())
            .map_err(connection_error)?;
        self.limit_handshakes();
        let shared = Shared::new(engine, info, None, path.remote.to_string());
        let (queue, packets) = mpsc::channel(BACKLOG);
        let carrier = Carrier::<UdpTransport>::Accepted(Accepted {
            packets: Mutex::new(packets),
            listener: self.listener.clone(),
            codec: self.codec.clone(),
        });
        let connection = QuicConnection(Arc::new(Owner(shared.clone())));
        // It outlives the handler to say goodbye.
        let driver = tokio::spawn(shared.clone().run(carrier, None));
        let established = shared.clone();
        let handler = handle(connection.clone());
        self.tasks.spawn(async move {
            let ready = established
                .wait(&established.status, |session| {
                    let state = session.engine.state();
                    Ok((state == ConnectionState::Established).then_some(()))
                })
                .await;
            if ready.is_ok() {
                handler.await;
            }
            drop(connection);
            let _ = driver.await;
            prefix
        });
        self.originals.insert(original, prefix);
        self.handshakes.push_back(prefix);
        self.connections.insert(
            prefix,
            Entry {
                shared,
                original,
                handshake: Some(queue),
            },
        );
        Ok(())
    }

    fn limit_handshakes(&mut self) {
        if self.handshakes.len() < HANDSHAKES {
            return;
        }
        let connections = &self.connections;
        self.handshakes.retain(|prefix| {
            connections
                .get(prefix)
                .is_some_and(|entry| entry.shared.handshake.alpn.get().is_none())
        });
        // Idle probes must not lock out clients.
        if self.handshakes.len() >= HANDSHAKES
            && let Some(oldest) = self.handshakes.pop_front()
            && let Some(entry) = self.connections.get(&oldest)
        {
            entry.shared.stop(quic_error(QuicError::TimedOut), None);
        }
    }
}

/// How an accepted connection uses the socket.
pub(super) struct Accepted {
    packets: Mutex<mpsc::Receiver<(Path, Bytes)>>,
    listener: Arc<UdpListener>,
    codec: Codec,
}

impl Accepted {
    /// Only for the handshake.
    pub async fn receive(&self) -> (Path, Bytes) {
        match self.packets.lock().await.recv().await {
            Some(packet) => packet,
            None => std::future::pending().await,
        }
    }

    pub async fn send(&self, path: Path, packets: &[Bytes]) -> Result<()> {
        match &self.codec {
            None => self.listener.send(path.local, path.remote, packets).await,
            Some(codec) => {
                let sealed = seal(&**codec, packets)?;
                self.listener.send(path.local, path.remote, &sealed).await;
            }
        }
        Ok(())
    }
}
