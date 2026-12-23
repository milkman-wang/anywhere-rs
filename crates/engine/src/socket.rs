//! Socket inputs share the tunnel dispatcher, including its admission and buffer limits.
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use anywhere_core::networking::protocols::shadowsocks::{
    ShadowsocksServerReader, ShadowsocksServerWriter,
};
use tokio::io::Interest;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;

use crate::Origin;
use crate::sealed::Sealed;
use crate::tunnel::Ingress;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Destination {
    Address(SocketAddr),
    Domain(Arc<str>, u16),
}

impl Destination {
    pub(crate) fn address(&self) -> SocketAddr {
        match self {
            Self::Address(addr) => *addr,
            // Flow reports have a separate domain field. Never dial this placeholder.
            Self::Domain(_, port) => SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), *port),
        }
    }

    pub(crate) fn domain(&self) -> Option<&Arc<str>> {
        match self {
            Self::Address(_) => None,
            Self::Domain(host, _) => Some(host),
        }
    }
}

pub type ConnectReply = fn(io::Result<SocketAddr>) -> Vec<u8>;

pub(crate) struct Accepted {
    pub stream: TcpStream,
    pub source: SocketAddr,
    pub destination: Destination,
    pub reply: Option<ConnectReply>,
    pub origin: Origin,
    pub sealed: Option<Box<Sealed>>,
}

/// New requests follow reconfiguration. Existing flows stop with the old dispatcher.
#[derive(Clone, Debug)]
pub struct SocketIngress {
    pub(crate) ingress: watch::Receiver<Option<Arc<Ingress>>>,
    pub(crate) origin: Origin,
}

impl SocketIngress {
    /// Labels new flows for rules that test the listener.
    pub fn with_origin(mut self, origin: Origin) -> Self {
        self.origin = origin;
        self
    }

    pub fn tcp(
        &self,
        stream: TcpStream,
        destination: Destination,
        reply: Option<ConnectReply>,
    ) -> io::Result<()> {
        self.accept(stream, destination, reply, None)
    }

    /// Relays a stream whose Shadowsocks request has been read.
    pub fn shadowsocks(
        &self,
        stream: TcpStream,
        destination: Destination,
        reader: ShadowsocksServerReader,
        writer: ShadowsocksServerWriter,
    ) -> io::Result<()> {
        let sealed = Box::new(Sealed::new(reader, writer));
        self.accept(stream, destination, None, Some(sealed))
    }

    fn accept(
        &self,
        stream: TcpStream,
        destination: Destination,
        reply: Option<ConnectReply>,
        sealed: Option<Box<Sealed>>,
    ) -> io::Result<()> {
        let mut source = stream.peer_addr()?;
        source.set_ip(source.ip().to_canonical());
        stream.set_nodelay(true)?;
        let ingress = self
            .ingress
            .borrow()
            .clone()
            .ok_or(io::ErrorKind::BrokenPipe)?;
        ingress.accept_socket(Accepted {
            stream,
            source,
            destination,
            reply,
            origin: self.origin,
            sealed,
        })
    }

    /// The factory runs once per admitted flow. Its socket and optional reply prefix
    /// live until idle expiry, eviction or the end of the association.
    pub fn associate(
        &self,
        open: impl Fn(&Destination) -> io::Result<(Arc<UdpSocket>, Vec<u8>)> + Send + Sync + 'static,
    ) -> UdpAssociation {
        self.associate_encoded(move |destination| {
            open(destination).map(|(socket, prefix)| Reply::Prefixed(socket, prefix))
        })
    }

    /// Like `associate`, but the encoder builds each reply and chooses its destination.
    pub fn associate_encoded(
        &self,
        open: impl Fn(&Destination) -> io::Result<Reply> + Send + Sync + 'static,
    ) -> UdpAssociation {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let (end, closed) = watch::channel(());
        UdpAssociation {
            ingress: self.clone(),
            _end: end,
            route: Arc::new(ReturnPath {
                id: NEXT.fetch_add(1, Relaxed),
                origin: self.origin,
                closed,
                open: Box::new(open),
            }),
        }
    }
}

type Open = dyn Fn(&Destination) -> io::Result<Reply> + Send + Sync;

pub trait ReplyEncoder: Send + Sync {
    fn socket(&self) -> &UdpSocket;

    fn encode(&self, payload: &[u8], packet: &mut Vec<u8>) -> io::Result<()>;

    /// One nonblocking send of an encoded packet.
    fn try_send(&self, packet: &[u8]) -> io::Result<()>;
}

pub enum Reply {
    Prefixed(Arc<UdpSocket>, Vec<u8>),
    Encoded(Box<dyn ReplyEncoder>),
}

impl std::fmt::Debug for Reply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Reply")
    }
}

impl Reply {
    pub(crate) async fn send(
        &self,
        payload: &[u8],
        source: SocketAddr,
        packet: &mut Vec<u8>,
    ) -> io::Result<()> {
        match self {
            Self::Prefixed(socket, prefix) if prefix.is_empty() => {
                socket.send_to(payload, source).await?;
            }
            Self::Prefixed(socket, prefix) => {
                packet.clear();
                packet.extend_from_slice(prefix);
                packet.extend_from_slice(payload);
                socket.send_to(packet, source).await?;
            }
            Self::Encoded(encoder) => {
                encoder.encode(payload, packet)?;
                encoder
                    .socket()
                    .async_io(Interest::WRITABLE, || encoder.try_send(packet))
                    .await?;
            }
        }
        Ok(())
    }
}

pub(crate) struct ReturnPath {
    pub id: u64,
    pub origin: Origin,
    pub closed: watch::Receiver<()>,
    pub open: Box<Open>,
}

pub struct UdpAssociation {
    ingress: SocketIngress,
    _end: watch::Sender<()>,
    route: Arc<ReturnPath>,
}

impl std::fmt::Debug for UdpAssociation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpAssociation")
            .field("id", &self.route.id)
            .finish()
    }
}

impl UdpAssociation {
    pub fn send(&self, source: SocketAddr, destination: Destination, payload: &[u8]) {
        if let Some(ingress) = self.ingress.ingress.borrow().as_ref() {
            ingress.datagram(source, destination, payload, self.route.clone());
        }
    }
}

impl Accepted {
    pub async fn write(&self, data: &[u8]) -> io::Result<()> {
        match &self.sealed {
            Some(sealed) => sealed.write(&self.stream, data).await,
            None => crate::copy::write(&self.stream, data).await,
        }
    }
}

pub(crate) enum Inbound {
    Tun(Arc<anywhere_ip::TcpStream>),
    Socket(Accepted),
}

impl Inbound {
    pub fn open(&self) -> bool {
        match self {
            Self::Tun(stream) => stream.is_open(),
            Self::Socket(_) => true,
        }
    }

    pub fn abort(&self) {
        if let Self::Tun(stream) = self {
            stream.abort();
        }
    }

    pub fn finish(&self) -> bool {
        match self {
            Self::Tun(stream) => {
                stream.shutdown_write();
                true
            }
            Self::Socket(s) => crate::copy::finish(&s.stream),
        }
    }

    pub async fn respond(&self, result: io::Result<SocketAddr>) -> bool {
        if let Self::Socket(Accepted {
            stream,
            reply: Some(reply),
            ..
        }) = self
        {
            return crate::copy::write(stream, &reply(result)).await.is_ok();
        }
        true
    }

    pub async fn deny(&self) {
        match self {
            Self::Tun(stream) => stream.abandon(),
            Self::Socket(_) => {
                self.respond(Err(io::ErrorKind::PermissionDenied.into()))
                    .await;
            }
        }
    }

    pub async fn receive(&self, buffer: &mut bytes::BytesMut) -> Result<Option<bytes::Bytes>, ()> {
        match self {
            Self::Tun(stream) => stream.receive_bytes().await.map_err(|_| ()),
            Self::Socket(Accepted {
                stream,
                sealed: Some(sealed),
                ..
            }) => sealed.receive(stream).await.map_err(|_| ()),
            Self::Socket(s) => {
                buffer.reserve(64 * 1024);
                loop {
                    s.stream.readable().await.map_err(|_| ())?;
                    match s.stream.try_read_buf(buffer) {
                        Ok(0) => return Ok(None),
                        Ok(_) => return Ok(Some(buffer.split().freeze())),
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                            ) => {}
                        Err(_) => return Err(()),
                    }
                }
            }
        }
    }
}
