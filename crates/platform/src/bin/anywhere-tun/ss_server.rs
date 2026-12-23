use std::collections::VecDeque;
use std::io;
#[cfg(target_os = "linux")]
use std::net::IpAddr;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anywhere_core::networking::protocols::core::socks_address;
use anywhere_core::networking::protocols::server::{StreamReader, StreamWriter};
use anywhere_core::networking::protocols::shadowsocks::{
    ShadowsocksServer, ShadowsocksServerConfiguration, ShadowsocksServerReader,
    ShadowsocksServerWriter, ShadowsocksUdpSealer, ShadowsocksUdpServer,
};
use anywhere_engine::{Destination, Reply, ReplyEncoder, SocketIngress, UdpAssociation};
use bytes::BytesMut;
use socket2::{Domain, SockRef, Socket, TcpKeepalive, Type};
use tokio::io::Interest;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::{sleep, timeout};

use super::socks::destination;

const HANDSHAKES: usize = 256;
pub(super) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
// Mobile clients often vanish without closing their connections.
pub(super) const KEEPALIVE: TcpKeepalive = TcpKeepalive::new()
    .with_time(Duration::from_secs(60))
    .with_interval(Duration::from_secs(20))
    .with_retries(4);

pub(super) type Loaded = (ShadowsocksServerConfiguration, Arc<ShadowsocksServer>);

pub(super) fn load(path: &Path) -> io::Result<Loaded> {
    let invalid = |error: String| {
        let detail = format!("{}: {error}", path.display());
        io::Error::new(io::ErrorKind::InvalidData, detail)
    };
    let data = std::fs::read(path).map_err(|e| super::file_error(path, e))?;
    let config = serde_json::from_slice(&data).map_err(|e| invalid(e.to_string()))?;
    let server = ShadowsocksServer::new(&config).map_err(|e| invalid(e.to_string()))?;
    Ok((config, Arc::new(server)))
}

fn socket(address: SocketAddr, kind: Type, mark: Option<u32>) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(address), kind, None)?;
    socket.set_nonblocking(true)?;
    if address.is_ipv6() {
        socket.set_only_v6(!address.ip().is_unspecified())?;
    }
    // Accepted connections inherit the mark.
    #[cfg(target_os = "linux")]
    if let Some(mark) = mark {
        socket.set_mark(mark)?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = mark;
    Ok(socket)
}

pub(super) fn bind_tcp(address: SocketAddr, mark: Option<u32>) -> io::Result<TcpListener> {
    let tcp = socket(address, Type::STREAM, mark)?;
    tcp.set_reuse_address(true)?;
    tcp.bind(&address.into())?;
    #[cfg(target_os = "linux")]
    fast_open(&tcp);
    tcp.listen(1024)?;
    TcpListener::from_std(tcp.into())
}

pub(super) fn bind_udp(address: SocketAddr, mark: Option<u32>) -> io::Result<UdpSocket> {
    let udp = socket(address, Type::DGRAM, mark)?;
    // The kernel may cap these.
    let _ = udp.set_recv_buffer_size(1024 * 1024);
    let _ = udp.set_send_buffer_size(1024 * 1024);
    #[cfg(target_os = "linux")]
    packet_info::enable(&udp, address)?;
    udp.bind(&address.into())?;
    // Only after binding, so a second server still fails. TPROXY replies need to bind
    // foreign addresses with this port.
    udp.set_reuse_address(true)?;
    UdpSocket::from_std(udp.into())
}

pub(super) fn is_listener(bound: SocketAddr, target: &Destination) -> bool {
    let Destination::Address(target) = target else {
        return false;
    };
    #[cfg(target_os = "linux")]
    return super::tproxy::is_listener(bound, *target);
    #[cfg(not(target_os = "linux"))]
    return bound.port() == target.port()
        && (bound.ip() == target.ip() || bound.ip().is_unspecified() && target.ip().is_loopback());
}

pub(super) async fn serve_tcp(
    listener: TcpListener,
    server: Arc<ShadowsocksServer>,
    ingress: SocketIngress,
) -> io::Result<()> {
    let bound = listener.local_addr()?;
    serve(listener, move |stream| {
        let (server, ingress) = (server.clone(), ingress.clone());
        async move {
            accept(stream, bound, &server, &ingress)
                .await
                .map(|()| None)
        }
    })
    .await
}

/// What remains of a connection that carries more than one flow.
pub(super) type Shared = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Limits the handshakes in progress, but not the sessions they return.
pub(super) async fn serve<F>(
    listener: TcpListener,
    accept: impl Fn(TcpStream) -> F,
) -> io::Result<()>
where
    F: Future<Output = io::Result<Option<Shared>>> + Send + 'static,
{
    let mut sessions = JoinSet::new();
    let mut tasks = JoinSet::new();
    let mut order = VecDeque::<AbortHandle>::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else {
                    // Out of descriptors, or the client left first.
                    sleep(Duration::from_millis(50)).await;
                    continue;
                };
                if order.len() >= HANDSHAKES {
                    order.retain(|task| !task.is_finished());
                    // Idle probes must not lock out clients.
                    if order.len() >= HANDSHAKES && let Some(oldest) = order.pop_front() {
                        oldest.abort();
                    }
                }
                order.push_back(tasks.spawn(accept(stream)));
            }
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if let Ok(Ok(Some(session))) = result {
                    sessions.spawn(session);
                }
            }
            Some(_) = sessions.join_next(), if !sessions.is_empty() => {}
        }
    }
}

async fn accept(
    stream: TcpStream,
    bound: SocketAddr,
    server: &ShadowsocksServer,
    ingress: &SocketIngress,
) -> io::Result<()> {
    // Every rejection is a reset, so a probe cannot count the bytes read.
    stream.set_zero_linger()?;
    let (target, reader, writer) = timeout(HANDSHAKE_TIMEOUT, handshake(&stream, server)).await??;
    if is_listener(bound, &target) {
        return Ok(());
    }
    let socket = SockRef::from(&stream);
    socket.set_linger(None)?;
    let _ = socket.set_tcp_keepalive(&KEEPALIVE);
    ingress.encrypted(
        stream,
        target,
        StreamReader::Shadowsocks(reader),
        StreamWriter::Shadowsocks(writer),
    )
}

pub(super) async fn read(stream: &TcpStream, buffer: &mut BytesMut) -> io::Result<()> {
    loop {
        stream.readable().await?;
        match stream.try_read_buf(buffer) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(_) => return Ok(()),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e),
        }
    }
}

async fn handshake(
    stream: &TcpStream,
    server: &ShadowsocksServer,
) -> io::Result<(
    Destination,
    ShadowsocksServerReader,
    ShadowsocksServerWriter,
)> {
    stream.readable().await?;
    let mut data = BytesMut::with_capacity(4096);
    // SIP022 allows only one read before authentication.
    read(stream, &mut data).await?;
    let mut request = server.open_request(data).map_err(io::Error::other)?;
    while let Some(buffer) = request.incomplete() {
        read(stream, buffer).await?;
    }
    request.finish(destination).map_err(io::Error::other)
}

#[derive(Clone, Copy)]
struct Peer {
    address: SocketAddr,
    /// The address the client sent to. A multihomed host must reply from it.
    #[cfg(target_os = "linux")]
    local: Option<IpAddr>,
}

struct Session {
    socket: Arc<UdpSocket>,
    sealer: ShadowsocksUdpSealer,
    peer: Mutex<Peer>,
}

impl Session {
    fn peer(&self) -> std::sync::MutexGuard<'_, Peer> {
        self.peer.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct Client {
    session: Arc<Session>,
    /// Identifies the flows in the engine, also after the client moves.
    source: SocketAddr,
    association: UdpAssociation,
}

impl Client {
    fn new(session: Session, ingress: &SocketIngress) -> Self {
        let mut source = session.peer().address;
        source.set_ip(source.ip().to_canonical());
        let session = Arc::new(session);
        let replies = session.clone();
        let association = ingress.associate_encoded(move |target| {
            let address = match target {
                Destination::Address(addr) => {
                    socks_address::encode(&addr.ip().to_string(), addr.port())
                }
                Destination::Domain(name, port) => socks_address::encode(name, *port),
            };
            Ok(Reply::Encoded(Box::new(Encoder {
                session: replies.clone(),
                address: address.ok_or(io::ErrorKind::InvalidData)?,
            })))
        });
        Self {
            session,
            source,
            association,
        }
    }
}

struct Encoder {
    session: Arc<Session>,
    address: Vec<u8>,
}

impl ReplyEncoder for Encoder {
    fn socket(&self) -> &UdpSocket {
        &self.session.socket
    }

    fn encode(&self, payload: &[u8], packet: &mut Vec<u8>) -> io::Result<()> {
        self.session
            .sealer
            .seal(&self.address, payload, packet)
            .map_err(io::Error::other)
    }

    fn try_send(&self, packet: &[u8]) -> io::Result<()> {
        let peer = *self.session.peer();
        #[cfg(target_os = "linux")]
        if let Some(local) = peer.local {
            return packet_info::send(&self.session.socket, packet, peer.address, local);
        }
        SockRef::from(&self.session.socket)
            .send_to(packet, &peer.address.into())
            .map(drop)
    }
}

pub(super) async fn serve_udp(
    socket: UdpSocket,
    server: Arc<ShadowsocksServer>,
    ingress: SocketIngress,
) -> io::Result<()> {
    let socket = Arc::new(socket);
    let bound = socket.local_addr()?;
    let mut server = ShadowsocksUdpServer::new(server).map_err(io::Error::other)?;
    let mut buffer = vec![0; 65535];
    #[cfg(target_os = "linux")]
    let mut control = packet_info::buffer();
    loop {
        let received = socket
            .async_io(Interest::READABLE, || {
                #[cfg(target_os = "linux")]
                return packet_info::receive(&socket, &mut buffer, &mut control);
                #[cfg(not(target_os = "linux"))]
                return socket
                    .try_recv_from(&mut buffer)
                    .map(|(n, address)| (n, Peer { address }));
            })
            .await;
        let Ok((n, peer)) = received else {
            sleep(Duration::from_millis(1)).await;
            continue;
        };
        let opened = server.open(&mut buffer[..n], destination, |sealer| {
            let session = Session {
                socket: socket.clone(),
                sealer,
                peer: Mutex::new(peer),
            };
            Client::new(session, &ingress)
        });
        if let Some((client, target, payload)) = opened {
            *client.session.peer() = peer;
            if !is_listener(bound, &target) {
                client.association.send(client.source, target, payload);
            }
        }
    }
}

/// Accepts data in the SYN, which saves a round trip. The kernel may have this disabled.
#[cfg(target_os = "linux")]
#[allow(unsafe_code, reason = "No safe API for this socket option")]
fn fast_open(tcp: &Socket) {
    use nix::libc;
    use std::os::fd::AsRawFd;

    let queue: libc::c_int = 256;
    // SAFETY: The kernel only reads the integer during the call.
    unsafe {
        libc::setsockopt(
            tcp.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_FASTOPEN,
            (&raw const queue).cast(),
            size_of_val(&queue) as libc::socklen_t,
        );
    }
}

#[cfg(target_os = "linux")]
mod packet_info {
    use std::io::{self, IoSlice, IoSliceMut};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::os::fd::AsRawFd;

    use nix::libc;
    use nix::sys::socket::{
        ControlMessage, ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg, sendmsg,
        setsockopt, sockopt,
    };
    use tokio::net::UdpSocket;

    use super::Peer;

    pub fn enable(socket: &socket2::Socket, address: SocketAddr) -> io::Result<()> {
        // A dual-stack socket reports IPv4 addresses in mapped form.
        if address.is_ipv6() {
            setsockopt(socket, sockopt::Ipv6RecvPacketInfo, &true)?;
        } else {
            setsockopt(socket, sockopt::Ipv4PacketInfo, &true)?;
        }
        Ok(())
    }

    pub fn buffer() -> Vec<u8> {
        nix::cmsg_space!(libc::in6_pktinfo)
    }

    pub fn receive(
        socket: &UdpSocket,
        buffer: &mut [u8],
        control: &mut [u8],
    ) -> io::Result<(usize, Peer)> {
        let mut slices = [IoSliceMut::new(buffer)];
        let message = recvmsg::<SockaddrStorage>(
            socket.as_raw_fd(),
            &mut slices,
            Some(control),
            MsgFlags::MSG_DONTWAIT,
        )?;
        let address = message
            .address
            .and_then(|addr| {
                addr.as_sockaddr_in()
                    .copied()
                    .map(SocketAddr::from)
                    .or_else(|| addr.as_sockaddr_in6().copied().map(SocketAddr::from))
            })
            .ok_or(io::ErrorKind::InvalidData)?;
        let local = message.cmsgs()?.find_map(|message| match message {
            ControlMessageOwned::Ipv4PacketInfo(info) => {
                Some(Ipv4Addr::from(info.ipi_spec_dst.s_addr.to_ne_bytes()).into())
            }
            ControlMessageOwned::Ipv6PacketInfo(info) => {
                Some(Ipv6Addr::from(info.ipi6_addr.s6_addr).into())
            }
            _ => None,
        });
        Ok((message.bytes, Peer { address, local }))
    }

    pub fn send(
        socket: &UdpSocket,
        packet: &[u8],
        address: SocketAddr,
        local: IpAddr,
    ) -> io::Result<()> {
        // Leave the interface to the routing table.
        let (v4, v6);
        let info = match local {
            IpAddr::V4(ip) => {
                v4 = libc::in_pktinfo {
                    ipi_ifindex: 0,
                    ipi_spec_dst: libc::in_addr {
                        s_addr: u32::from_ne_bytes(ip.octets()),
                    },
                    ipi_addr: libc::in_addr { s_addr: 0 },
                };
                ControlMessage::Ipv4PacketInfo(&v4)
            }
            IpAddr::V6(ip) => {
                v6 = libc::in6_pktinfo {
                    ipi6_addr: libc::in6_addr {
                        s6_addr: ip.octets(),
                    },
                    ipi6_ifindex: 0,
                };
                ControlMessage::Ipv6PacketInfo(&v6)
            }
        };
        sendmsg(
            socket.as_raw_fd(),
            &[IoSlice::new(packet)],
            &[info],
            MsgFlags::MSG_DONTWAIT,
            Some(&SockaddrStorage::from(address)),
        )?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "ss_server_tests.rs"]
pub(super) mod tests;
