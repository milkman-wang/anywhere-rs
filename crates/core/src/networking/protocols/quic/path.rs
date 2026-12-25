use std::net::SocketAddr;
use std::sync::Arc;

use anywhere_quic::{Connection, Instant, Path};
use bytes::Bytes;
use rustix::io::Errno;
use tokio::sync::{oneshot, watch};
use tokio::time::timeout;

use super::driver::Shared;
use super::server::Accepted;
use super::{QuicConnection, connection_error, quic_error};
use crate::networking::transport::{
    DatagramTransport, Dialer, RawBatch, UdpDiagnostics, UdpTransport, socket_host,
};
use crate::{AnywhereError, Error, QuicError, Result, TransportError};

#[derive(Clone)]
struct Socket {
    path: Path,
    udp: Arc<UdpTransport>,
}

#[derive(Clone)]
pub(super) struct Sockets {
    active: Socket,
    candidate: Option<Socket>,
}

impl Sockets {
    fn lookup(&self, path: Path) -> Option<&Socket> {
        if self.active.path == path {
            Some(&self.active)
        } else {
            self.candidate.as_ref().filter(|s| s.path == path)
        }
    }
}

pub trait PacketCodec: Send + Sync + 'static {
    fn prelude(&self) -> Option<Bytes> {
        None
    }

    fn seal(&self, packet: Bytes, sealed: &mut Vec<Bytes>) -> Result<()>;

    fn open(&self, packet: Bytes) -> Result<Option<Bytes>>;

    /// Like `open` for a socket with more than one peer.
    fn open_from(&self, _source: SocketAddr, packet: Bytes) -> Result<Option<Bytes>> {
        self.open(packet)
    }
}

pub(super) type Codec = Option<Arc<dyn PacketCodec>>;

pub(super) async fn open_socket(
    dialer: &Dialer,
    host: &str,
    port: u16,
    codec: &Codec,
) -> Result<UdpTransport> {
    let udp = UdpTransport::connect_quic(dialer, host, port).await?;
    if let Some(prelude) = codec.as_ref().and_then(|codec| codec.prelude()) {
        udp.send(prelude).await?;
    }
    Ok(udp)
}

fn decode(codec: &Codec, start: usize, packets: &mut Vec<Bytes>) -> Result<()> {
    let Some(codec) = codec else {
        return Ok(());
    };
    let raw: Vec<Bytes> = packets.drain(start..).collect();
    for packet in raw {
        if let Some(packet) = codec.open(packet)? {
            packets.push(packet);
        }
    }
    Ok(())
}

pub(super) fn seal(codec: &dyn PacketCodec, packets: &[Bytes]) -> Result<Vec<Bytes>> {
    let mut sealed = Vec::with_capacity(packets.len());
    for packet in packets {
        codec.seal(packet.clone(), &mut sealed)?;
    }
    Ok(sealed)
}

pub(super) enum Carrier<T: DatagramTransport> {
    Fixed(T),
    Direct(watch::Receiver<Sockets>, Codec),
    Accepted(Accepted),
}

impl<T: DatagramTransport> Carrier<T> {
    pub async fn receive(
        &self,
        limit: usize,
        packets: &mut Vec<Bytes>,
        raw: &mut RawBatch,
    ) -> (Option<Path>, Result<()>) {
        let (mut reader, codec) = match self {
            Self::Fixed(transport) => return (None, transport.receive_batch(limit, packets).await),
            Self::Direct(paths, codec) => (paths.clone(), codec),
            Self::Accepted(accepted) => {
                let (path, packet) = accepted.receive().await;
                packets.push(packet);
                return (Some(path), Ok(()));
            }
        };
        let start = packets.len();
        loop {
            let sockets = reader.borrow_and_update().clone();
            let active = &sockets.active;
            let alternate = async {
                if let Some(probe) = &sockets.candidate {
                    (Some(probe.path), probe.udp.receive().await)
                } else {
                    std::future::pending().await
                }
            };
            tokio::select! {
                changed = reader.changed() => {
                    if changed.is_err() {
                        return (None, Err(quic_error(QuicError::Closed { graceful: true })));
                    }
                }
                result = active.udp.receive_into(limit, packets, codec.is_none().then_some(&mut *raw)) => {
                    return (Some(active.path), result.and_then(|()| decode(codec, start, packets)));
                }
                (path, packet) = alternate => {
                    let result = packet.and_then(|packet| {
                        packets.push(packet);
                        decode(codec, start, packets)
                    });
                    return (path, result);
                }
            }
        }
    }

    pub async fn send(&self, path: Path, data: &[Bytes]) -> Result<()> {
        match self {
            Self::Fixed(transport) => transport.send_batch(data).await,
            Self::Accepted(accepted) => accepted.send(path, data).await,
            Self::Direct(paths, codec) => {
                let socket = paths.borrow().lookup(path).cloned();
                let Some(socket) = socket else {
                    return Ok(());
                };
                match codec {
                    Some(codec) => socket.udp.send_batch(&seal(&**codec, data)?).await,
                    None => socket.udp.send_batch(data).await,
                }
            }
        }
    }
}

impl<T: DatagramTransport> Drop for Carrier<T> {
    fn drop(&mut self) {
        if let Self::Fixed(transport) = self {
            transport.cancel();
        }
    }
}

struct Probe {
    path: Path,
    completion: oneshot::Sender<Result<()>>,
}

pub(super) struct Network {
    dialer: Dialer,
    codec: Codec,
    sockets: watch::Sender<Sockets>,
    probe: Option<Probe>,
}

impl Network {
    #[cfg(any(target_os = "linux", test))]
    pub(super) fn udp_sockets(&self) -> (Arc<UdpTransport>, Option<Arc<UdpTransport>>) {
        let sockets = self.sockets.borrow();
        (
            sockets.active.udp.clone(),
            sockets.candidate.as_ref().map(|s| s.udp.clone()),
        )
    }

    pub fn new(
        udp: UdpTransport,
        path: Path,
        dialer: Dialer,
        codec: Codec,
    ) -> (Self, Carrier<UdpTransport>) {
        let (sockets, reader) = watch::channel(Sockets {
            active: Socket {
                path,
                udp: Arc::new(udp),
            },
            candidate: None,
        });
        (
            Self {
                dialer,
                codec: codec.clone(),
                sockets,
                probe: None,
            },
            Carrier::Direct(reader, codec),
        )
    }

    fn start(
        &mut self,
        socket: Socket,
        engine: &mut Connection,
        immediate: bool,
        now: Instant,
    ) -> Result<oneshot::Receiver<Result<()>>> {
        if self.probe.is_some() {
            return Err(connection_error("migration already pending"));
        }
        engine
            .migrate(socket.path, immediate, now)
            .map_err(|error| connection_error(format!("migration rejected ({error})")))?;
        let (completion, received) = oneshot::channel();
        self.probe = Some(Probe {
            path: socket.path,
            completion,
        });
        self.sockets.send_modify(|sockets| {
            if immediate {
                sockets.active = socket;
            } else {
                sockets.candidate = Some(socket);
            }
        });
        Ok(received)
    }

    fn probing(&self, path: Path) -> bool {
        self.probe.as_ref().is_some_and(|probe| probe.path == path)
    }

    pub fn finish(&mut self, path: Path, result: Result<()>) -> Result<()> {
        let Some(probe) = self.probe.take_if(|probe| probe.path == path) else {
            return Ok(());
        };
        let immediate = self.sockets.borrow().active.path == path;
        if !immediate {
            self.sockets.send_modify(|sockets| {
                if let Some(candidate) = sockets.candidate.take()
                    && result.is_ok()
                {
                    sockets.active = candidate;
                }
            });
        }
        let _ = probe.completion.send(result.clone());
        if immediate { result } else { Ok(()) }
    }
}

impl Shared {
    pub(super) async fn migrate_stranded(&self, path: Path, error: &Error) -> bool {
        if !matches!(
            error.root(),
            AnywhereError::Transport(TransportError::Posix(_, code))
                if *code == Errno::ADDRNOTAVAIL.raw_os_error()
        ) {
            return false;
        }
        let Ok((dialer, remote, codec)) = self.with(|session| {
            let network = session
                .network
                .as_ref()
                .ok_or_else(|| connection_error("migration requires direct UDP"))?;
            let disabled = session
                .engine
                .local_transport_parameters()
                .disable_active_migration
                || session
                    .engine
                    .remote_transport_parameters()
                    .is_some_and(|params| params.disable_active_migration);
            if session.engine.path() != path || disabled || !session.engine.is_handshake_confirmed()
            {
                return Err(connection_error("network path lost"));
            }
            Ok((network.dialer.clone(), path.remote, network.codec.clone()))
        }) else {
            return false;
        };
        let Ok(udp) = open_socket(&dialer, &socket_host(remote), remote.port(), &codec).await
        else {
            return false;
        };
        let Ok((local, peer)) = udp.socket_addrs() else {
            return false;
        };
        let socket = Socket {
            path: Path::new(local, peer),
            udp: Arc::new(udp),
        };
        self.with(|session| {
            let network = session
                .network
                .as_mut()
                .ok_or_else(|| connection_error("no UDP path"))?;
            network.start(socket, &mut session.engine, true, self.now())?;
            session.wakeups.flush = true;
            Ok(())
        })
        .is_ok()
    }

    pub(super) fn path_error(&self, path: Path, error: Error) -> Result<()> {
        self.with(|session| {
            if session.engine.path() == path {
                return Err(error);
            }
            if let Some(network) = &mut session.network
                && network.probing(path)
            {
                session.engine.cancel_pending_migration(self.now());
                network.finish(path, Err(error))?;
                self.events(session)?;
                session.wakeups.flush = true;
            }
            Ok(())
        })
    }
}

struct CancelProbe<'a> {
    shared: &'a Shared,
    path: Path,
}

impl Drop for CancelProbe<'_> {
    fn drop(&mut self) {
        let result = self.shared.with(|session| {
            if let Some(network) = &mut session.network
                && network.probing(self.path)
            {
                session.engine.cancel_pending_migration(self.shared.now());
                session.wakeups.flush = true;
                network.finish(self.path, Err(connection_error("migration cancelled")))?;
                self.shared.events(session)?;
            }
            Ok(())
        });
        if let Err(error) = result {
            self.shared.stop(error, None);
        }
    }
}

impl QuicConnection {
    pub fn udp_diagnostics(&self) -> Option<UdpDiagnostics> {
        self.shared()
            .with(|s| {
                Ok(s.network
                    .as_ref()
                    .map(|n| n.sockets.borrow().active.udp.diagnostics()))
            })
            .ok()
            .flatten()
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.udp_diagnostics()
            .map(|diagnostics| diagnostics.local_addr)
    }

    pub async fn migrate(&self) -> Result<()> {
        self.migrate_path(false).await
    }

    pub async fn migrate_immediately(&self) -> Result<()> {
        self.migrate_path(true).await
    }

    async fn migrate_path(&self, immediate: bool) -> Result<()> {
        let shared = self.shared();
        let (dialer, remote, codec) = shared.with(|session| {
            let network = session
                .network
                .as_ref()
                .ok_or_else(|| connection_error("migration requires direct UDP"))?;
            if session
                .engine
                .local_transport_parameters()
                .disable_active_migration
                || session
                    .engine
                    .remote_transport_parameters()
                    .is_some_and(|params| params.disable_active_migration)
            {
                return Err(connection_error("active migration is disabled"));
            }
            Ok((
                network.dialer.clone(),
                session.engine.path().remote,
                network.codec.clone(),
            ))
        })?;
        timeout(dialer.connect_timeout(), async {
            shared
                .wait(&shared.status, |session| {
                    Ok(session.engine.is_handshake_confirmed().then_some(()))
                })
                .await?;
            let udp = open_socket(&dialer, &socket_host(remote), remote.port(), &codec).await?;
            let (local, peer) = udp.socket_addrs()?;
            let path = Path::new(local, peer);
            let socket = Socket {
                path,
                udp: Arc::new(udp),
            };
            let completion = shared.with(|session| {
                let network = session
                    .network
                    .as_mut()
                    .ok_or_else(|| connection_error("no UDP path"))?;
                network.start(socket, &mut session.engine, immediate, shared.now())
            })?;
            let _guard = CancelProbe { shared, path };
            shared.flush.notify_one();
            completion
                .await
                .unwrap_or_else(|_| shared.with(|_| Err(connection_error("migration interrupted"))))
        })
        .await
        .map_err(|_| quic_error(QuicError::TimedOut))?
    }
}
