//! One UDP socket for many peers.
use std::io;
use std::net::SocketAddr;
#[cfg(target_os = "linux")]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

use bytes::Bytes;
use socket2::SockRef;
use tokio::net::UdpSocket;

const DATAGRAM: usize = 65535;
const MESSAGES: usize = if cfg!(target_os = "linux") { 16 } else { 1 };
#[cfg(any(target_os = "linux", test))]
const SEGMENTS: usize = 32;

#[derive(Clone, Copy)]
struct Message {
    start: usize,
    length: usize,
    /// The kernel joins datagrams of one peer. All but the last have this size.
    segment: usize,
    local: SocketAddr,
    remote: SocketAddr,
}

pub(crate) struct ReceiveBuffer {
    storage: Vec<u8>,
    messages: Vec<Message>,
}

impl ReceiveBuffer {
    pub fn new() -> Self {
        Self {
            // The kernel provides zeroed pages on first use.
            storage: vec![0; MESSAGES * DATAGRAM],
            messages: Vec::with_capacity(MESSAGES),
        }
    }

    /// The datagrams with their local and remote addresses.
    pub fn iter(&self) -> impl Iterator<Item = (SocketAddr, SocketAddr, &[u8])> {
        self.messages.iter().flat_map(|message| {
            self.storage[message.start..message.start + message.length]
                .chunks(message.segment)
                .map(|data| (message.local, message.remote, data))
        })
    }
}

/// On Linux, replies leave from the address that the peer sent to if the socket
/// reports it with `IP_PKTINFO` or `IPV6_PKTINFO`.
#[derive(Debug)]
pub(crate) struct UdpListener {
    socket: UdpSocket,
    address: SocketAddr,
    segments: AtomicBool,
}

impl UdpListener {
    pub fn new(socket: UdpSocket) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            use nix::sys::socket::{setsockopt, sockopt};
            super::udp_buffers::configure(&SockRef::from(&socket));
            let _ = setsockopt(&socket, sockopt::UdpGroSegment, &true);
            // Path MTU probes must not arrive in fragments.
            use rustix::net::sockopt::{Ipv4PathMtuDiscovery, Ipv6PathMtuDiscovery};
            let _ = rustix::net::sockopt::set_ip_mtu_discover(&socket, Ipv4PathMtuDiscovery::PROBE);
            let _ =
                rustix::net::sockopt::set_ipv6_mtu_discover(&socket, Ipv6PathMtuDiscovery::PROBE);
        }
        #[cfg(not(target_os = "linux"))]
        for size in [2 * 1024 * 1024, 512 * 1024] {
            let _ = SockRef::from(&socket).set_recv_buffer_size(size);
        }
        Ok(Self {
            address: socket.local_addr()?,
            socket,
            segments: AtomicBool::new(cfg!(target_os = "linux")),
        })
    }

    pub async fn receive(&self, buffer: &mut ReceiveBuffer) -> io::Result<()> {
        loop {
            self.socket.readable().await?;
            buffer.messages.clear();
            match self.try_receive(buffer) {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                result => return result,
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn try_receive(&self, buffer: &mut ReceiveBuffer) -> io::Result<()> {
        let (length, remote) = self.socket.try_recv_from(&mut buffer.storage)?;
        if length != 0 {
            buffer.messages.push(Message {
                start: 0,
                length,
                segment: length,
                local: self.address,
                remote,
            });
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn try_receive(&self, buffer: &mut ReceiveBuffer) -> io::Result<()> {
        use std::io::IoSliceMut;
        use std::os::fd::AsRawFd;

        use nix::libc::in6_pktinfo;
        use nix::sys::socket::{
            ControlMessageOwned, MsgFlags, MultiHeaders, SockaddrStorage, recvmmsg,
        };
        use tokio::io::Interest;

        let ReceiveBuffer { storage, messages } = buffer;
        self.socket.try_io(Interest::READABLE, || {
            let mut iov = std::array::from_fn::<_, MESSAGES, _>(|_| [IoSliceMut::new(&mut [])]);
            for (entry, slot) in iov.iter_mut().zip(storage.chunks_exact_mut(DATAGRAM)) {
                entry[0] = IoSliceMut::new(slot);
            }
            // nix 0.32 does not restore the control length of a used header.
            let mut headers = MultiHeaders::<SockaddrStorage>::preallocate(
                MESSAGES,
                Some(nix::cmsg_space!(i32, in6_pktinfo)),
            );
            let received = recvmmsg(
                self.socket.as_raw_fd(),
                &mut headers,
                &mut iov,
                MsgFlags::MSG_DONTWAIT,
                None,
            )?;
            let mut count = 0;
            for (index, message) in received.enumerate() {
                count += 1;
                let remote = message.address.and_then(|address| {
                    address
                        .as_sockaddr_in()
                        .copied()
                        .map(SocketAddr::from)
                        .or_else(|| address.as_sockaddr_in6().copied().map(SocketAddr::from))
                });
                let Some(remote) = remote else { continue };
                if message.bytes == 0 || message.flags.contains(MsgFlags::MSG_TRUNC) {
                    continue;
                }
                let mut segment = message.bytes;
                let mut local = self.address;
                for control in message.cmsgs()? {
                    match control {
                        ControlMessageOwned::UdpGroSegments(size) if size > 0 => {
                            segment = size as usize;
                        }
                        ControlMessageOwned::Ipv4PacketInfo(info) => {
                            let ip = info.ipi_spec_dst.s_addr.to_ne_bytes();
                            local.set_ip(Ipv4Addr::from(ip).into());
                        }
                        ControlMessageOwned::Ipv6PacketInfo(info) => {
                            local.set_ip(Ipv6Addr::from(info.ipi6_addr.s6_addr).into());
                        }
                        _ => {}
                    }
                }
                messages.push(Message {
                    start: index * DATAGRAM,
                    length: message.bytes,
                    segment,
                    local,
                    remote,
                });
            }
            if count == 0 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            Ok(())
        })
    }

    /// Drops what the kernel refuses, for example while the route is missing.
    pub async fn send(&self, local: SocketAddr, remote: SocketAddr, mut datagrams: &[Bytes]) {
        while !datagrams.is_empty() {
            if self.socket.writable().await.is_err() {
                return;
            }
            match self.try_send(local, remote, datagrams) {
                Ok(count) => datagrams = &datagrams[count..],
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => datagrams = &datagrams[1..],
            }
        }
    }

    /// One attempt for a reply outside a connection.
    pub fn send_now(&self, local: SocketAddr, remote: SocketAddr, datagram: Vec<u8>) {
        let _ = self.try_send(local, remote, &[datagram.into()]);
    }

    #[cfg(not(target_os = "linux"))]
    fn try_send(
        &self,
        _: SocketAddr,
        remote: SocketAddr,
        datagrams: &[Bytes],
    ) -> io::Result<usize> {
        debug_assert!(!self.segments.load(Relaxed));
        self.socket.try_send_to(&datagrams[0], remote).map(|_| 1)
    }

    #[cfg(target_os = "linux")]
    fn try_send(
        &self,
        local: SocketAddr,
        remote: SocketAddr,
        datagrams: &[Bytes],
    ) -> io::Result<usize> {
        let count = joined(datagrams);
        if count > 1 && self.segments.load(Relaxed) {
            match self.transmit(local.ip(), remote, &datagrams[..count]) {
                Ok(()) => return Ok(count),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    return Err(error);
                }
                Err(error) => {
                    // Without this success, the size or the route is at fault.
                    self.transmit(local.ip(), remote, &datagrams[..1])?;
                    if matches!(
                        error.raw_os_error(),
                        Some(nix::libc::EIO | nix::libc::EINVAL)
                    ) {
                        self.segments.store(false, Relaxed);
                    }
                    return Ok(1);
                }
            }
        }
        self.transmit(local.ip(), remote, &datagrams[..1])
            .map(|()| 1)
    }

    #[cfg(target_os = "linux")]
    fn transmit(&self, local: IpAddr, remote: SocketAddr, datagrams: &[Bytes]) -> io::Result<()> {
        use std::io::IoSlice;
        use std::os::fd::AsRawFd;

        use nix::libc;
        use nix::sys::socket::{ControlMessage, MsgFlags, SockaddrStorage, sendmsg};
        use tokio::io::Interest;

        let mut slices = [IoSlice::new(&[]); SEGMENTS];
        for (slice, datagram) in slices.iter_mut().zip(datagrams) {
            *slice = IoSlice::new(datagram);
        }
        let size = datagrams[0].len() as u16;
        let (v4, v6);
        // The routing table chooses the interface.
        let source = match local {
            ip if ip.is_unspecified() => None,
            IpAddr::V4(ip) => {
                v4 = libc::in_pktinfo {
                    ipi_ifindex: 0,
                    ipi_spec_dst: libc::in_addr {
                        s_addr: u32::from_ne_bytes(ip.octets()),
                    },
                    ipi_addr: libc::in_addr { s_addr: 0 },
                };
                Some(ControlMessage::Ipv4PacketInfo(&v4))
            }
            IpAddr::V6(ip) => {
                v6 = libc::in6_pktinfo {
                    ipi6_addr: libc::in6_addr {
                        s6_addr: ip.octets(),
                    },
                    ipi6_ifindex: 0,
                };
                Some(ControlMessage::Ipv6PacketInfo(&v6))
            }
        };
        let segments = (datagrams.len() > 1).then_some(ControlMessage::UdpGsoSegments(&size));
        let mut controls = [ControlMessage::UdpGsoSegments(&size); 2];
        let mut count = 0;
        for control in [source, segments].into_iter().flatten() {
            controls[count] = control;
            count += 1;
        }
        self.socket.try_io(Interest::WRITABLE, || {
            sendmsg(
                self.socket.as_raw_fd(),
                &slices[..datagrams.len()],
                &controls[..count],
                MsgFlags::MSG_DONTWAIT,
                Some(&SockaddrStorage::from(remote)),
            )?;
            Ok(())
        })
    }
}

/// How many datagrams the kernel can send as one: equal sizes, then a smaller one.
#[cfg(any(target_os = "linux", test))]
fn joined(datagrams: &[Bytes]) -> usize {
    let size = datagrams[0].len();
    let limit = (65507 / size.max(1)).clamp(1, SEGMENTS);
    let equal = datagrams
        .iter()
        .take(limit)
        .take_while(|datagram| datagram.len() == size)
        .count();
    let tail = equal < limit
        && datagrams
            .get(equal)
            .is_some_and(|datagram| datagram.len() < size && !datagram.is_empty());
    equal + usize::from(tail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joins_equal_sizes_and_a_smaller_tail() {
        let sizes = |sizes: &[usize]| {
            let datagrams: Vec<_> = sizes.iter().map(|&n| Bytes::from(vec![0; n])).collect();
            joined(&datagrams)
        };
        assert_eq!(sizes(&[1200]), 1);
        assert_eq!(sizes(&[1200, 1200, 40]), 3);
        assert_eq!(sizes(&[1200, 1200, 40, 1200]), 3);
        assert_eq!(sizes(&[40, 1200]), 1);
        assert_eq!(sizes(&[1200; 40]), SEGMENTS);
        assert_eq!(sizes(&[30000; 5]), 2);
    }

    #[tokio::test]
    async fn separates_peers_and_replies_from_the_same_address() {
        let listener = UdpListener::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()).unwrap();
        let peers = [
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        ];
        for (index, peer) in peers.iter().enumerate() {
            peer.connect(listener.address).await.unwrap();
            peer.send(&[index as u8; 9]).await.unwrap();
        }
        let mut buffer = ReceiveBuffer::new();
        let mut received = 0;
        while received < 2 {
            listener.receive(&mut buffer).await.unwrap();
            for (local, remote, data) in buffer.iter() {
                let index = usize::from(data[0]);
                assert_eq!(remote, peers[index].local_addr().unwrap());
                let reply: Vec<_> = [700, 700, 700, 5]
                    .iter()
                    .map(|&size| Bytes::from(vec![index as u8; size]))
                    .collect();
                listener.send(local, remote, &reply).await;
                received += 1;
            }
        }
        for (index, peer) in peers.iter().enumerate() {
            let mut data = [0; 2000];
            for size in [700, 700, 700, 5] {
                assert_eq!(peer.recv(&mut data).await.unwrap(), size);
                assert!(data[..size].iter().all(|&byte| byte == index as u8));
            }
        }
    }
}
