use std::io::{self, IoSliceMut};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::fd::AsRawFd;
use std::sync::Arc;

use anywhere_engine::{Destination, SocketIngress};
use nix::libc;
use nix::sys::socket::{
    ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg, setsockopt, sockopt,
};
use socket2::{Domain, Socket, Type};
use tokio::io::Interest;
use tokio::net::{TcpListener, UdpSocket};

fn transparent(address: SocketAddr, kind: Type) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(address), kind, None)?;
    socket.set_nonblocking(true)?;
    socket.set_reuse_address(true)?;
    if address.is_ipv6() {
        socket.set_only_v6(!address.ip().is_unspecified())?;
        socket.set_ip_transparent_v6(true)?;
    } else {
        socket.set_ip_transparent_v4(true)?;
    }
    Ok(socket)
}

fn reply(address: SocketAddr, mark: Option<u32>) -> io::Result<UdpSocket> {
    let socket = transparent(address, Type::DGRAM)?;
    if let Some(mark) = mark {
        setsockopt(&socket, sockopt::Mark, &mark)?;
    }
    socket.bind(&address.into())?;
    UdpSocket::from_std(socket.into())
}

pub(super) fn bind(address: SocketAddr) -> io::Result<(TcpListener, UdpSocket)> {
    let tcp = transparent(address, Type::STREAM)?;
    tcp.bind(&address.into())?;
    tcp.listen(1024)?;
    let tcp = TcpListener::from_std(tcp.into())?;
    let address = tcp.local_addr()?;
    let udp = transparent(address, Type::DGRAM)?;
    if address.is_ipv4() || address.ip().is_unspecified() {
        setsockopt(&udp, sockopt::Ipv4OrigDstAddr, &true)?;
    }
    if address.is_ipv6() {
        setsockopt(&udp, sockopt::Ipv6OrigDstAddr, &true)?;
    }
    udp.bind(&address.into())?;
    Ok((tcp, UdpSocket::from_std(udp.into())?))
}

fn canonical(mut address: SocketAddr) -> SocketAddr {
    address.set_ip(address.ip().to_canonical());
    address
}

fn receive(
    socket: &UdpSocket,
    buffer: &mut [u8],
    control: &mut [u8],
) -> io::Result<Option<(usize, SocketAddr, SocketAddr)>> {
    let mut slices = [IoSliceMut::new(buffer)];
    let message = recvmsg::<SockaddrStorage>(
        socket.as_raw_fd(),
        &mut slices,
        Some(control),
        MsgFlags::MSG_DONTWAIT,
    )?;
    if message
        .flags
        .intersects(MsgFlags::MSG_CTRUNC | MsgFlags::MSG_TRUNC)
    {
        return Ok(None);
    }
    let Some(source) = message.address.and_then(|addr| {
        addr.as_sockaddr_in()
            .copied()
            .map(SocketAddr::from)
            .or_else(|| addr.as_sockaddr_in6().copied().map(SocketAddr::from))
    }) else {
        return Ok(None);
    };
    for cmsg in message.cmsgs()? {
        let destination = match cmsg {
            ControlMessageOwned::Ipv4OrigDstAddr(addr) => SocketAddr::new(
                Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes()).into(),
                u16::from_be(addr.sin_port),
            ),
            ControlMessageOwned::Ipv6OrigDstAddr(addr) => SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(addr.sin6_addr.s6_addr),
                u16::from_be(addr.sin6_port),
                0,
                addr.sin6_scope_id,
            )),
            _ => continue,
        };
        return Ok(Some((
            message.bytes,
            canonical(source),
            canonical(destination),
        )));
    }
    Ok(None)
}

// A connection made directly to the TPROXY listener has no intercepted destination.
// In direct mode forwarding it back to ourselves would create a loop.
pub(super) fn is_listener(bound: SocketAddr, target: SocketAddr) -> bool {
    if bound.port() != target.port() {
        return false;
    }
    if !bound.ip().is_unspecified() {
        return bound == target;
    }
    target.ip().is_loopback()
        || nix::ifaddrs::getifaddrs().is_ok_and(|mut interfaces| {
            interfaces.any(|interface| {
                interface.address.is_some_and(|addr| {
                    addr.as_sockaddr_in().is_some_and(|a| a.ip() == target.ip())
                        || addr
                            .as_sockaddr_in6()
                            .is_some_and(|a| a.ip() == target.ip())
                })
            })
        })
}

pub(super) async fn serve(
    tcp: TcpListener,
    udp: UdpSocket,
    ingress: SocketIngress,
    mark: Option<u32>,
) -> io::Result<()> {
    let bound = tcp.local_addr()?;
    let association = ingress.associate(move |target| {
        let Destination::Address(address) = target else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        Ok((Arc::new(reply(*address, mark)?), Vec::new()))
    });
    let mut buffer = vec![0; 65535];
    let mut control = nix::cmsg_space!(libc::sockaddr_in, libc::sockaddr_in6);
    loop {
        tokio::select! {
            result = tcp.accept() => {
                let (stream, _) = result?;
                let target = canonical(stream.local_addr()?);
                if !is_listener(bound, target) {
                    // Admission failures affect one connection, not the UDP listener.
                    let _ = ingress.tcp(stream, Destination::Address(target), None);
                }
            }
            result = udp.async_io(Interest::READABLE, || receive(&udp, &mut buffer, &mut control)) => {
                if let Some((n, source, target)) = result? && !is_listener(bound, target) {
                    association.send(source, Destination::Address(target), &buffer[..n]);
                }
            }
        }
    }
}
