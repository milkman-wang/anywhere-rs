//! Socket inputs share the tunnel dispatcher, including its admission and buffer limits.
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};

use anywhere_core::networking::protocols::hysteria::HysteriaServerStream;
use anywhere_core::networking::protocols::server::{StreamReader, StreamWriter};
use bytes::Bytes;
use tokio::io::Interest;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Mutex, mpsc, watch};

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

    /// Relays an encrypted stream whose request has been read.
    pub fn encrypted(
        &self,
        stream: TcpStream,
        destination: Destination,
        reader: StreamReader,
        writer: StreamWriter,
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
        self.current()?.accept_socket(Accepted {
            stream,
            source,
            destination,
            reply,
            origin: self.origin,
            sealed,
        })
    }

    fn current(&self) -> io::Result<Arc<Ingress>> {
        let ingress = self.ingress.borrow().clone();
        ingress.ok_or_else(|| io::ErrorKind::BrokenPipe.into())
    }

    /// Relays one stream of a multiplexed connection.
    pub fn multiplexed(
        &self,
        id: u32,
        source: SocketAddr,
        destination: Destination,
        output: mpsc::Sender<(u32, StreamEvent)>,
    ) -> io::Result<StreamInput> {
        let (end, ended) = watch::channel(());
        let (sender, input) = mpsc::channel(BACKLOG);
        self.current()?.accept_multiplexed(Multiplexed {
            id,
            source,
            destination,
            origin: self.origin,
            input: Mutex::new(input),
            output,
            ended,
            closed: AtomicBool::new(false),
            finished: AtomicBool::new(false),
        })?;
        Ok(StreamInput { sender, end })
    }

    /// Relays one TCP stream of a Hysteria2 connection.
    pub fn hysteria(
        &self,
        stream: HysteriaServerStream,
        source: SocketAddr,
        destination: Destination,
    ) -> io::Result<()> {
        self.current()?.accept_hysteria(HysteriaStream {
            stream,
            source,
            destination,
            origin: self.origin,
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

pub type EncodePacket = dyn Fn(&[u8]) -> io::Result<Bytes> + Send + Sync;

pub enum Reply {
    Prefixed(Arc<UdpSocket>, Vec<u8>),
    Encoded(Box<dyn ReplyEncoder>),
    /// Replies join a stream connection as `StreamEvent::Packet`.
    Stream {
        id: u32,
        output: mpsc::Sender<(u32, StreamEvent)>,
        encode: Box<EncodePacket>,
    },
    /// An error ends the flow.
    Direct(Box<SendPacket>),
}

pub type SendPacket = dyn Fn(&[u8]) -> io::Result<()> + Send + Sync;

/// What a flow sends to a connection it shares with other flows.
#[derive(Debug)]
pub enum StreamEvent {
    Opened(io::Result<()>),
    Data(Bytes),
    /// Already encoded by the reply factory.
    Packet(Bytes),
    Finished,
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
            Self::Stream { id, output, encode } => output
                .send((*id, StreamEvent::Packet(encode(payload)?)))
                .await
                .map_err(|_| io::ErrorKind::BrokenPipe)?,
            Self::Direct(send) => send(payload)?,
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

    pub async fn finish(&self) -> bool {
        if let Some(sealed) = &self.sealed {
            // The payload is complete, even if the client has left and closed the socket.
            let _ = sealed.finish(&self.stream).await;
            crate::copy::finish(&self.stream);
            return true;
        }
        crate::copy::finish(&self.stream)
    }
}

/// Records of up to 16 KiB per stream. One slow stream holds up its connection, as in
/// other implementations, because the protocols have no flow control.
const BACKLOG: usize = 16;

/// The upload of one stream. Dropping it closes the stream in both directions.
#[derive(Debug)]
pub struct StreamInput {
    sender: mpsc::Sender<Bytes>,
    end: watch::Sender<()>,
}

impl StreamInput {
    /// Fails when the stream has ended.
    pub async fn send(&self, data: Bytes) -> io::Result<()> {
        self.sender
            .send(data)
            .await
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }

    pub fn is_closed(&self) -> bool {
        self.sender.is_closed()
    }

    /// Resets the connection instead of delivering an incomplete upload as a complete one.
    pub fn abort(self) {
        let _ = self.end.send(());
    }
}

pub(crate) struct Multiplexed {
    id: u32,
    pub source: SocketAddr,
    pub destination: Destination,
    pub origin: Origin,
    input: Mutex<mpsc::Receiver<Bytes>>,
    output: mpsc::Sender<(u32, StreamEvent)>,
    ended: watch::Receiver<()>,
    closed: AtomicBool,
    finished: AtomicBool,
}

impl Multiplexed {
    async fn send(&self, event: StreamEvent) -> io::Result<()> {
        self.output
            .send((self.id, event))
            .await
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }

    /// These protocols close both directions at once, so nobody reads after the upload ends.
    pub async fn write(&self, data: Bytes) -> io::Result<()> {
        if self.closed.load(Relaxed) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.send(StreamEvent::Data(data)).await
    }
}

impl Drop for Multiplexed {
    fn drop(&mut self) {
        if self.finished.load(Relaxed) {
            return;
        }
        let event = (self.id, StreamEvent::Finished);
        if let Err(mpsc::error::TrySendError::Full(event)) = self.output.try_send(event)
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let output = self.output.clone();
            runtime.spawn(async move { output.send(event).await });
        }
    }
}

pub(crate) struct HysteriaStream {
    pub stream: HysteriaServerStream,
    pub source: SocketAddr,
    pub destination: Destination,
    pub origin: Origin,
}

pub(crate) enum Inbound {
    Tun(Arc<anywhere_ip::TcpStream>),
    Socket(Accepted),
    Multiplexed(Multiplexed),
    Hysteria(Box<HysteriaServerStream>),
}

impl Inbound {
    pub fn open(&self) -> bool {
        match self {
            Self::Tun(stream) => stream.is_open(),
            Self::Socket(_) | Self::Multiplexed(_) | Self::Hysteria(_) => true,
        }
    }

    /// Whether the client sends data before it learns the result of the connection.
    pub fn sends_first(&self) -> bool {
        !matches!(
            self,
            Self::Socket(Accepted { reply: Some(_), .. }) | Self::Hysteria(_)
        )
    }

    /// Whether one direction can continue after the other has ended.
    pub fn half_closes(&self) -> bool {
        !matches!(self, Self::Multiplexed(_))
    }

    /// Waits until the client has closed a stream in both directions, which a blocked upload
    /// or an idle download cannot notice.
    /// Returns whether it was aborted.
    pub async fn ended(&self) -> bool {
        match self {
            Self::Multiplexed(stream) => stream.ended.clone().changed().await.is_ok(),
            Self::Hysteria(stream) => {
                stream.stopped().await;
                false
            }
            _ => std::future::pending().await,
        }
    }

    pub fn abort(&self) {
        match self {
            Self::Tun(stream) => stream.abort(),
            Self::Hysteria(stream) => stream.abort(),
            _ => {}
        }
    }

    pub async fn finish(&self) -> bool {
        match self {
            Self::Tun(stream) => {
                stream.shutdown_write();
                true
            }
            Self::Socket(socket) => socket.finish().await,
            Self::Multiplexed(stream) => {
                stream.finished.store(true, Relaxed);
                // The connection may have ended first, and all its flows with it.
                let _ = stream.send(StreamEvent::Finished).await;
                true
            }
            Self::Hysteria(stream) => {
                // It fails if the client wants no more data, which is as good as delivery.
                let _ = stream.finish().await;
                true
            }
        }
    }

    pub async fn respond(&self, result: io::Result<SocketAddr>) -> bool {
        match self {
            Self::Socket(Accepted {
                stream,
                reply: Some(reply),
                ..
            }) => crate::copy::write(stream, &reply(result)).await.is_ok(),
            Self::Multiplexed(stream) => {
                let result = result.map(drop);
                stream.send(StreamEvent::Opened(result)).await.is_ok()
            }
            Self::Hysteria(stream) => {
                // A client may send a request and close the stream without waiting.
                let _ = stream.respond(result.map(drop)).await;
                true
            }
            _ => true,
        }
    }

    pub async fn deny(&self) {
        match self {
            Self::Tun(stream) => stream.abandon(),
            Self::Socket(_) | Self::Multiplexed(_) | Self::Hysteria(_) => {
                self.respond(Err(io::ErrorKind::PermissionDenied.into()))
                    .await;
            }
        }
    }

    pub async fn receive(&self, buffer: &mut bytes::BytesMut) -> Result<Option<bytes::Bytes>, ()> {
        match self {
            Self::Tun(stream) => stream.receive_bytes().await.map_err(|_| ()),
            Self::Multiplexed(stream) => {
                let data = stream.input.lock().await.recv().await;
                stream.closed.store(data.is_none(), Relaxed);
                Ok(data)
            }
            Self::Hysteria(stream) => stream.receive().await.map_err(|_| ()),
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
