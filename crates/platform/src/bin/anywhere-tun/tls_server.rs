//! Trojan, VLESS and AnyTLS servers over TLS 1.3 or REALITY.
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use anywhere_core::networking::protocols::anytls::{AnyTlsEvent, AnyTlsServerSession};
use anywhere_core::networking::protocols::core::socks_address::{
    self, ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6,
};
use anywhere_core::networking::protocols::quic::QuicServerTls;
use anywhere_core::networking::protocols::server::{
    ServerConfiguration, ServerProtocol, ServerRequest, ServerSecurity, ServerUsers, StreamReader,
    StreamWriter, TlsStreamReader, TlsStreamWriter,
};
use anywhere_core::networking::protocols::tls::{TlsServer, TlsServerReader, TlsServerWriter};
use anywhere_core::networking::protocols::vless::vision_udp::{Frame, Network, Status, Target};
use anywhere_core::networking::transport::Dialer;
use anywhere_engine::{
    Destination, Reply, SocketIngress, StreamEvent, StreamInput, UdpAssociation, receive,
};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use socket2::SockRef;
use tokio::io::Interest;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::sync::watch;
use tokio::time::timeout;

use super::reality_server::{self, Accepted};
use super::socks::destination;
use super::ss_server::{self, HANDSHAKE_TIMEOUT, KEEPALIVE, Shared, is_listener, read};

/// Renewed certificates replace the old ones without a restart.
const CERTIFICATE_CHECK: Duration = Duration::from_secs(600);
/// How long a stream that takes no data may hold up its connection.
const STALL: Duration = Duration::from_secs(60);
const EVENTS: usize = 32;
const BATCH: usize = 64 * 1024;
const IDLE: Duration = Duration::from_secs(1);
const UOT: &[u8] = b"sp.v2.udp-over-tcp.arpa";
const LEGACY_UOT: &[u8] = b"sp.udp-over-tcp.arpa";

type Output = mpsc::Sender<(u32, StreamEvent)>;

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

pub(super) struct Certificate<T> {
    load: fn(&ServerConfiguration) -> io::Result<T>,
    current: Mutex<Current<T>>,
}

struct Current<T> {
    tls: Arc<T>,
    modified: [Option<SystemTime>; 2],
    checked: Instant,
}

pub(super) struct Server<T = ServerSecurity> {
    pub configuration: ServerConfiguration,
    pub users: ServerUsers,
    pub certificate: Certificate<T>,
}

pub(super) enum Loaded {
    Tls(Server),
    Hysteria(Server<QuicServerTls>),
}

pub(super) fn load(path: &Path) -> io::Result<Loaded> {
    let failed = |kind, error: String| io::Error::new(kind, format!("{}: {error}", path.display()));
    let malformed = |error: String| failed(io::ErrorKind::InvalidData, error);
    let data = std::fs::read(path).map_err(|e| super::file_error(path, e))?;
    let configuration: ServerConfiguration =
        serde_json::from_slice(&data).map_err(|e| malformed(e.to_string()))?;
    let users = ServerUsers::new(&configuration).map_err(|e| malformed(e.to_string()))?;
    if configuration.protocol == ServerProtocol::Hysteria2 {
        Server::new(configuration, users, ServerConfiguration::load_quic).map(Loaded::Hysteria)
    } else {
        Server::new(configuration, users, ServerConfiguration::load_security).map(Loaded::Tls)
    }
    .map_err(|e| failed(e.kind(), e.to_string()))
}

impl Loaded {
    pub fn listen(&self) -> SocketAddr {
        match self {
            Self::Tls(server) => server.configuration.listen,
            Self::Hysteria(server) => server.configuration.listen,
        }
    }
}

impl<T> Server<T> {
    fn new(
        configuration: ServerConfiguration,
        users: ServerUsers,
        load: fn(&ServerConfiguration) -> io::Result<T>,
    ) -> io::Result<Self> {
        let modified = modified(&configuration);
        let current = Mutex::new(Current {
            tls: Arc::new(load(&configuration)?),
            modified,
            checked: Instant::now(),
        });
        Ok(Self {
            configuration,
            users,
            certificate: Certificate { load, current },
        })
    }
}

impl<T> Certificate<T> {
    pub fn current(&self, configuration: &ServerConfiguration) -> Arc<T> {
        let mut current = self.current.lock().unwrap_or_else(PoisonError::into_inner);
        if current.checked.elapsed() >= CERTIFICATE_CHECK {
            current.checked = Instant::now();
            let modified = modified(configuration);
            if modified != current.modified {
                match (self.load)(configuration) {
                    Ok(tls) => {
                        current.tls = Arc::new(tls);
                        current.modified = modified;
                    }
                    // The files may be half written. Try again at the next check.
                    Err(error) => eprintln!("Cannot reload the certificate: {error}"),
                }
            }
        }
        current.tls.clone()
    }
}

fn modified(configuration: &ServerConfiguration) -> [Option<SystemTime>; 2] {
    [&configuration.certificate, &configuration.key].map(|path| {
        std::fs::metadata(path.as_ref()?)
            .and_then(|m| m.modified())
            .ok()
    })
}

pub(super) async fn serve(
    listener: TcpListener,
    server: Server,
    dialer: watch::Receiver<Dialer>,
    ingress: SocketIngress,
) -> io::Result<()> {
    let bound = listener.local_addr()?;
    let security = server.certificate.current(&server.configuration);
    let learn = async {
        match &*security {
            ServerSecurity::Reality(reality) => {
                let current = || dialer.borrow().clone();
                let is_own = move |address| is_listener(bound, &Destination::Address(address));
                let target = reality.connect(&current(), is_own).await;
                if reality.is_looped() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "The REALITY target is the server itself",
                    ));
                }
                drop(target);
                reality.clone().learn(current, is_own).await;
            }
            ServerSecurity::Tls(_) => std::future::pending().await,
        }
        Ok(())
    };
    let server = Arc::new(server);
    let serve = ss_server::serve(listener, |stream| {
        let (server, dialer, ingress) = (server.clone(), dialer.borrow().clone(), ingress.clone());
        async move { accept(stream, bound, &server, &dialer, ingress).await }
    });
    tokio::select! {
        result = serve => result,
        result = learn => result,
    }
}

async fn accept(
    stream: TcpStream,
    bound: SocketAddr,
    server: &Server,
    dialer: &Dialer,
    ingress: SocketIngress,
) -> io::Result<Option<Shared>> {
    stream.set_nodelay(true)?;
    let _ = SockRef::from(&stream).set_tcp_keepalive(&KEEPALIVE);
    let security = server.certificate.current(&server.configuration);
    let (reader, writer) = match &*security {
        ServerSecurity::Tls(tls) => timeout(HANDSHAKE_TIMEOUT, handshake(&stream, tls)).await??,
        ServerSecurity::Reality(reality) => {
            match reality_server::accept(&stream, bound, reality, dialer).await? {
                Accepted::Client(reader, writer) => (reader, writer),
                Accepted::Stranger(stranger) => {
                    return Ok(Some(Box::pin(async move {
                        let _ = stranger.relay(stream).await;
                    })));
                }
            }
        }
    };
    let (request, reader, writer) =
        timeout(HANDSHAKE_TIMEOUT, open(&stream, server, reader, writer)).await??;
    let ServerRequest::Tcp(target) = request else {
        let mut source = stream.peer_addr()?;
        source.set_ip(source.ip().to_canonical());
        let context = Context {
            bound,
            source,
            ingress,
        };
        return Ok(Some(Box::pin(async move {
            let _ = session(stream, context, request, reader, writer).await;
        })));
    };
    if !is_listener(bound, &target) {
        ingress.encrypted(
            stream,
            target,
            StreamReader::Tls(reader),
            StreamWriter::Tls(writer),
        )?;
    }
    Ok(None)
}

pub(super) async fn handshake(
    stream: &TcpStream,
    tls: &TlsServer,
) -> io::Result<(TlsServerReader, TlsServerWriter)> {
    let mut handshake = tls.handshake().map_err(io::Error::other)?;
    loop {
        read(stream, &mut handshake.input).await?;
        let progress = handshake.advance();
        write(stream, &std::mem::take(&mut handshake.output)).await?;
        if let Some(streams) = progress.map_err(io::Error::other)? {
            return Ok(streams);
        }
    }
}

/// Reads the client's request.
async fn open(
    stream: &TcpStream,
    server: &Server,
    reader: TlsServerReader,
    writer: TlsServerWriter,
) -> io::Result<(
    ServerRequest<Destination>,
    Box<TlsStreamReader>,
    Box<TlsStreamWriter>,
)> {
    let mut reader = StreamReader::Tls(Box::new(TlsStreamReader::new(reader)));
    let mut writer = Box::new(TlsStreamWriter::new(writer));
    let mut data = BytesMut::new();
    let session = loop {
        let payload = receive(stream, &mut reader)
            .await?
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        data.extend_from_slice(&payload);
        if let Some(session) = server
            .users
            .open(&mut data, destination)
            .map_err(io::Error::other)?
        {
            break session;
        }
    };
    let StreamReader::Tls(mut reader) = reader else {
        unreachable!()
    };
    session.begin(data.freeze(), &mut reader, &mut writer);
    Ok((session.request, reader, writer))
}

pub(super) async fn write(stream: &TcpStream, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        stream.writable().await?;
        match stream.try_write(data) {
            Ok(n) => data = &data[n..],
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

struct Context {
    bound: SocketAddr,
    source: SocketAddr,
    ingress: SocketIngress,
}

impl Context {
    fn send(&self, association: &UdpAssociation, target: Option<Destination>, payload: &[u8]) {
        if let Some(target) = target.filter(|target| !is_listener(self.bound, target)) {
            association.send(self.source, target, payload);
        }
    }

    /// `encode` builds a complete reply packet for the connection.
    fn associate(
        &self,
        id: u32,
        output: &Output,
        encode: impl Fn(&Destination, &[u8]) -> io::Result<Bytes> + Send + Sync + 'static,
    ) -> UdpAssociation {
        let (output, encode) = (output.clone(), Arc::new(encode));
        self.ingress.associate_encoded(move |target| {
            let (target, encode) = (target.clone(), encode.clone());
            Ok(Reply::Stream {
                id,
                output: output.clone(),
                encode: Box::new(move |payload| encode(&target, payload)),
            })
        })
    }

    async fn open(
        &self,
        id: u32,
        target: Option<Destination>,
        output: &Output,
    ) -> io::Result<Option<StreamInput>> {
        if let Some(target) = target.filter(|target| !is_listener(self.bound, target)) {
            let stream = self
                .ingress
                .multiplexed(id, self.source, target, output.clone());
            if let Ok(stream) = stream {
                return Ok(Some(stream));
            }
        }
        let refused = io::ErrorKind::ConnectionRefused.into();
        for event in [StreamEvent::Opened(Err(refused)), StreamEvent::Finished] {
            send(output, id, event).await?;
        }
        Ok(None)
    }
}

/// Clients use one stream at a time, so a slow one only holds up itself.
async fn forward(client: &TcpStream, stream: &StreamInput, data: Bytes) -> io::Result<()> {
    let send = stream.send(data);
    tokio::pin!(send);
    while timeout(STALL, &mut send).await.is_err() {
        // Nothing else notices that the client has left.
        if let Ok(ready) = timeout(Duration::ZERO, client.ready(Interest::READABLE)).await
            && ready?.is_read_closed()
        {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
    }
    // The stream may have ended before the client learns it.
    Ok(())
}

async fn send(output: &Output, id: u32, event: StreamEvent) -> io::Result<()> {
    output
        .send((id, event))
        .await
        .map_err(|_| io::ErrorKind::BrokenPipe.into())
}

#[derive(Clone)]
enum Framing {
    /// Every packet is complete.
    Packets,
    Mux,
    /// Whether the client understands acknowledgements.
    AnyTls(Arc<AtomicBool>),
}

async fn session(
    stream: TcpStream,
    context: Context,
    request: ServerRequest<Destination>,
    reader: Box<TlsStreamReader>,
    writer: Box<TlsStreamWriter>,
) -> io::Result<()> {
    let (output, events) = mpsc::channel(EVENTS);
    let mut input = Input {
        stream: &stream,
        reader: StreamReader::Tls(reader),
        buffer: BytesMut::new(),
    };
    let acknowledges = Arc::new(AtomicBool::new(false));
    let framing = match request {
        ServerRequest::VlessMux => Framing::Mux,
        ServerRequest::AnyTls => Framing::AnyTls(acknowledges.clone()),
        _ => Framing::Packets,
    };
    let receive = async {
        match request {
            ServerRequest::TrojanUdp => trojan(&mut input, &context, &output).await,
            ServerRequest::VlessUdp(target) => vless(&mut input, &context, target, &output).await,
            ServerRequest::VlessMux => mux(&mut input, &context, &output).await,
            _ => anytls(&mut input, &context, &output, &acknowledges).await,
        }
    };
    // Flows end with the connection, so there is nothing to drain.
    tokio::select! {
        result = receive => result,
        result = transmit(&stream, writer, events, framing) => result,
    }
}

async fn transmit(
    stream: &TcpStream,
    mut writer: Box<TlsStreamWriter>,
    mut events: mpsc::Receiver<(u32, StreamEvent)>,
    framing: Framing,
) -> io::Result<()> {
    let mut output = Vec::new();
    loop {
        let next = match timeout(IDLE, events.recv()).await {
            Ok(next) => next,
            Err(_) => {
                output = Vec::new();
                events.recv().await
            }
        };
        let Some(mut event) = next else {
            return Ok(());
        };
        output.clear();
        let mut size = 0;
        loop {
            size += encode(&framing, event, &mut |data| {
                writer.append(data, &mut output).map_err(io::Error::other)
            })?;
            if size >= BATCH {
                break;
            }
            match events.try_recv() {
                Ok(next) => event = next,
                Err(_) => break,
            }
        }
        writer.flush(&mut output).map_err(io::Error::other)?;
        write(stream, &output).await?;
    }
}

fn encode(
    framing: &Framing,
    (id, event): (u32, StreamEvent),
    write: &mut dyn FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<usize> {
    let mut size = 0;
    match (event, framing) {
        (StreamEvent::Packet(packet), _) => {
            write(&packet)?;
            size = packet.len();
        }
        (StreamEvent::Data(data), Framing::AnyTls(_)) => {
            for chunk in data.chunks(usize::from(u16::MAX)) {
                write(&AnyTlsServerSession::data_header(id, chunk.len() as u16))?;
                write(chunk)?;
            }
            size = data.len();
        }
        (StreamEvent::Data(mut data), Framing::Mux) => {
            size = data.len();
            while !data.is_empty() {
                let mut frame = Frame::new(id as u16, Status::Keep);
                frame.payload = Some(data.split_to(data.len().min(usize::from(u16::MAX))));
                write(&frame.encode().map_err(io::Error::other)?)?;
            }
        }
        (StreamEvent::Finished, Framing::AnyTls(_)) => write(&AnyTlsServerSession::finish(id))?,
        (StreamEvent::Finished, Framing::Mux) => {
            let frame = Frame::new(id as u16, Status::End);
            write(&frame.encode().map_err(io::Error::other)?)?;
        }
        (StreamEvent::Opened(result), Framing::AnyTls(acknowledges))
            if acknowledges.load(Relaxed) =>
        {
            let failure = result.err().map(|error| error.to_string());
            write(&AnyTlsServerSession::acknowledgement(
                id,
                failure.as_deref(),
            ))?;
        }
        _ => {}
    }
    Ok(size)
}

struct Input<'a> {
    stream: &'a TcpStream,
    reader: StreamReader,
    buffer: BytesMut,
}

impl Input<'_> {
    /// Appends the next payload to the buffer.
    async fn fill(&mut self) -> io::Result<bool> {
        let Some(data) = receive(self.stream, &mut self.reader).await? else {
            return Ok(false);
        };
        self.buffer.extend_from_slice(&data);
        Ok(true)
    }
}

/// A SOCKS address and its length, once it is complete. Unusable names have no destination.
fn address(data: &[u8]) -> io::Result<Option<(Option<Destination>, usize)>> {
    if data
        .first()
        .is_some_and(|kind| ![ATYP_IPV4, ATYP_IPV6, ATYP_DOMAIN].contains(kind))
    {
        return Err(invalid());
    }
    let address = socks_address::split(data);
    Ok(address
        .map(|(kind, host, port, rest)| (destination(kind, host, port), data.len() - rest.len())))
}

fn encode_address(target: &Destination) -> io::Result<Vec<u8>> {
    match target {
        Destination::Address(address) => {
            socks_address::encode(&address.ip().to_string(), address.port())
        }
        Destination::Domain(name, port) => socks_address::encode(name, *port),
    }
    .ok_or_else(invalid)
}

fn length(payload: &[u8]) -> io::Result<u16> {
    u16::try_from(payload.len()).map_err(|_| invalid())
}

/// Takes a payload with a 16-bit length from the buffer after `offset` bytes.
/// `gap` bytes separate the length from the payload.
fn payload(data: &[u8], offset: usize, gap: usize) -> Option<std::ops::Range<usize>> {
    let &size = data.get(offset..)?.first_chunk::<2>()?;
    let start = offset + 2 + gap;
    let end = start + usize::from(u16::from_be_bytes(size));
    (data.len() >= end).then_some(start..end)
}

async fn trojan(input: &mut Input<'_>, context: &Context, output: &Output) -> io::Result<()> {
    let association = context.associate(0, output, |target, payload| {
        let mut packet = encode_address(target)?;
        packet.put_u16(length(payload)?);
        packet.extend_from_slice(b"\r\n");
        packet.extend_from_slice(payload);
        Ok(packet.into())
    });
    while input.fill().await? {
        while let Some((target, offset)) = address(&input.buffer)?
            && let Some(range) = payload(&input.buffer, offset, 2)
        {
            let packet = input.buffer.split_to(range.end);
            context.send(&association, target, &packet[range]);
        }
    }
    Ok(())
}

async fn vless(
    input: &mut Input<'_>,
    context: &Context,
    target: Destination,
    output: &Output,
) -> io::Result<()> {
    let association = context.associate(0, output, |_, payload| connected_packet(&[], payload));
    while input.fill().await? {
        while let Some(range) = payload(&input.buffer, 0, 0) {
            let packet = input.buffer.split_to(range.end);
            context.send(&association, Some(target.clone()), &packet[range]);
        }
    }
    Ok(())
}

fn connected_packet(head: &[u8], payload: &[u8]) -> io::Result<Bytes> {
    let mut packet = BytesMut::with_capacity(head.len() + 2 + payload.len());
    packet.extend_from_slice(head);
    packet.put_u16(length(payload)?);
    packet.extend_from_slice(payload);
    Ok(packet.freeze())
}

/// Xray ends the connection on a larger packet.
const MUX_PACKET: usize = 8192;

enum MuxStream {
    Tcp(StreamInput),
    Udp(UdpAssociation, Option<Destination>),
}

async fn mux(input: &mut Input<'_>, context: &Context, output: &Output) -> io::Result<()> {
    let resolve = |target: &Target| destination(ATYP_DOMAIN, target.host().as_bytes(), target.port);
    let mut streams = HashMap::<u16, MuxStream>::new();
    while input.fill().await? {
        while let Some(frame) = Frame::decode(&mut input.buffer).map_err(io::Error::other)? {
            let id = frame.session_id;
            match (frame.status, &frame.target) {
                (Status::New, Some(target)) => {
                    // A flow can also end on our side.
                    streams.retain(|_, s| !matches!(s, MuxStream::Tcp(s) if s.is_closed()));
                    streams.remove(&id);
                    let address = resolve(target);
                    let stream = match target.network {
                        Network::Tcp => match context.open(id.into(), address, output).await? {
                            Some(stream) => MuxStream::Tcp(stream),
                            None => continue,
                        },
                        Network::Udp => {
                            let association =
                                context.associate(id.into(), output, move |target, payload| {
                                    if payload.len() > MUX_PACKET {
                                        return Err(invalid());
                                    }
                                    let (host, port) = match target {
                                        Destination::Address(a) => (a.ip().to_string(), a.port()),
                                        Destination::Domain(name, port) => {
                                            (name.to_string(), *port)
                                        }
                                    };
                                    let mut frame = Frame::new(id, Status::Keep);
                                    frame.target = Some(
                                        Target::new(Network::Udp, &host, port)
                                            .map_err(io::Error::other)?,
                                    );
                                    frame.payload = Some(Bytes::copy_from_slice(payload));
                                    frame.encode().map_err(io::Error::other)
                                });
                            MuxStream::Udp(association, address)
                        }
                    };
                    streams.insert(id, stream);
                }
                (Status::End, _) => {
                    streams.remove(&id);
                }
                _ => {}
            }
            let Some(data) = frame.payload.filter(|data| !data.is_empty()) else {
                continue;
            };
            match streams.get(&id) {
                Some(MuxStream::Tcp(stream)) => {
                    if timeout(STALL, stream.send(data)).await.is_err()
                        && let Some(MuxStream::Tcp(stream)) = streams.remove(&id)
                    {
                        stream.abort();
                    }
                }
                Some(MuxStream::Udp(association, first)) => {
                    let target = match &frame.target {
                        Some(target) => resolve(target),
                        None => first.clone(),
                    };
                    context.send(association, target, &data);
                }
                None => {}
            }
        }
    }
    Ok(())
}

enum AnyTlsStream {
    /// The destination has not arrived completely.
    Pending(BytesMut),
    Refused,
    Tcp(StreamInput),
    Udp {
        association: UdpAssociation,
        /// Packets have no address when the client chose one destination.
        connected: Option<Option<Destination>>,
        buffer: BytesMut,
    },
}

async fn anytls(
    input: &mut Input<'_>,
    context: &Context,
    output: &Output,
    acknowledges: &AtomicBool,
) -> io::Result<()> {
    let mut session = AnyTlsServerSession::default();
    let mut streams = HashMap::<u32, AnyTlsStream>::new();
    while let Some(data) = receive(input.stream, &mut input.reader).await? {
        session.push(data);
        while let Some(event) = session.next_event().map_err(io::Error::other)? {
            match event {
                AnyTlsEvent::Reply(data) => {
                    acknowledges.store(session.acknowledges(), Relaxed);
                    send(output, 0, StreamEvent::Packet(data)).await?;
                }
                AnyTlsEvent::Open(id) => {
                    // Clients do not answer when a stream ends on our side.
                    streams.retain(|_, s| !matches!(s, AnyTlsStream::Tcp(s) if s.is_closed()));
                    streams.insert(id, AnyTlsStream::Pending(BytesMut::new()));
                }
                AnyTlsEvent::Close(id) => {
                    streams.remove(&id);
                }
                AnyTlsEvent::Data(id, data) => {
                    if let Some(stream) = streams.get_mut(&id) {
                        let data = stream.receive(id, data, context, output).await?;
                        if let (AnyTlsStream::Tcp(stream), Some(data)) = (stream, data) {
                            forward(input.stream, stream, data).await?;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

impl AnyTlsStream {
    /// Returns data to forward.
    async fn receive(
        &mut self,
        id: u32,
        data: Bytes,
        context: &Context,
        output: &Output,
    ) -> io::Result<Option<Bytes>> {
        match self {
            Self::Refused => return Ok(None),
            Self::Tcp(_) => return Ok(Some(data)),
            Self::Udp { buffer, .. } => buffer.extend_from_slice(&data),
            Self::Pending(buffer) => {
                buffer.extend_from_slice(&data);
                let Some((target, offset)) = address(buffer)? else {
                    return Ok(None);
                };
                let (connected, offset) = match &target {
                    Some(Destination::Domain(name, _)) if name.as_bytes() == LEGACY_UOT => {
                        (None, offset)
                    }
                    Some(Destination::Domain(name, _)) if name.as_bytes() == UOT => {
                        let Some((&connect, rest)) = buffer[offset..].split_first() else {
                            return Ok(None);
                        };
                        let Some((target, length)) = address(rest)? else {
                            return Ok(None);
                        };
                        ((connect != 0).then_some(target), offset + 1 + length)
                    }
                    _ => {
                        let rest = buffer.split_off(offset).freeze();
                        *self = match context.open(id, target, output).await? {
                            Some(stream) => Self::Tcp(stream),
                            None => Self::Refused,
                        };
                        return Ok((!rest.is_empty()).then_some(rest));
                    }
                };
                let addressed = connected.is_none();
                let association = context.associate(id, output, move |target, payload| {
                    let mut packet = Vec::new();
                    if addressed {
                        packet = encode_address(target)?;
                        packet[0] = match packet[0] {
                            ATYP_IPV4 => 0,
                            ATYP_IPV6 => 1,
                            _ => 2,
                        };
                    }
                    let packet = connected_packet(&packet, payload)?;
                    let header = AnyTlsServerSession::data_header(id, length(&packet)?);
                    Ok([&header[..], &packet].concat().into())
                });
                let buffer = buffer.split_off(offset);
                *self = Self::Udp {
                    association,
                    connected,
                    buffer,
                };
                send(output, id, StreamEvent::Opened(Ok(()))).await?;
            }
        }
        let Self::Udp {
            association,
            connected,
            buffer,
        } = self
        else {
            return Ok(None);
        };
        loop {
            let (target, offset) = match connected {
                Some(target) => (target.clone(), 0),
                None => {
                    // Packet addresses use types 0, 1 and 2.
                    let Some(kind) = buffer.first_mut() else {
                        return Ok(None);
                    };
                    let original = *kind;
                    *kind = *[ATYP_IPV4, ATYP_IPV6, ATYP_DOMAIN]
                        .get(usize::from(original))
                        .ok_or_else(invalid)?;
                    let parsed = address(buffer)?;
                    buffer[0] = original;
                    match parsed {
                        Some(parsed) => parsed,
                        None => return Ok(None),
                    }
                }
            };
            let Some(range) = payload(buffer, offset, 0) else {
                return Ok(None);
            };
            context.send(association, target, &buffer[range.clone()]);
            buffer.advance(range.end);
        }
    }
}

#[cfg(test)]
#[path = "tls_server_tests.rs"]
pub(super) mod tests;
