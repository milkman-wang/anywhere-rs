use std::cell::RefCell;
use std::io;
use std::net::SocketAddr;

use bytes::Bytes;
use tokio::net::UdpSocket;

use super::udp_transport::UdpDiagnostics;

pub(super) const LIMIT: usize = 32;
const DATAGRAM: usize = 65535;

thread_local! {
    static SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

// Let the QUIC driver borrow recvmmsg storage without allocating Bytes per packet.
// Return it within the same poll so slow readers cannot pin the batch.
#[derive(Default)]
pub(crate) struct RawBatch {
    storage: Vec<u8>,
    slots: [(u32, u16); LIMIT],
    count: usize,
}

impl RawBatch {
    #[cfg(any(target_os = "linux", target_os = "android", test))]
    fn push(&mut self, start: usize, length: usize) {
        self.slots[self.count] = (start as u32, length as u16);
        self.count += 1;
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        self.slots[..self.count].iter().map(|&(index, length)| {
            let start = index as usize;
            &self.storage[start..start + usize::from(length)]
        })
    }
}

impl Drop for RawBatch {
    fn drop(&mut self) {
        if !self.storage.is_empty() {
            SCRATCH.with_borrow_mut(|scratch| *scratch = std::mem::take(&mut self.storage));
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct OffloadStats {
    pub mismatches: u64,
    pub messages: u64,
    pub segments: u64,
    #[cfg(any(target_os = "linux", test))]
    pub gro: bool,
    #[cfg(any(target_os = "linux", test))]
    pub gso: bool,
    #[cfg(any(target_os = "linux", test))]
    pub gso_calls: u64,
    #[cfg(any(target_os = "linux", test))]
    pub gso_segments: u64,
    #[cfg(any(target_os = "linux", test))]
    pub gso_error: Option<i32>,
}

#[derive(Debug, Default)]
pub(super) struct Offload {
    pub stats: OffloadStats,
    #[cfg(any(target_os = "linux", test))]
    pending: std::collections::VecDeque<(Bytes, usize)>,
    #[cfg(any(target_os = "linux", test))]
    group: usize,
    #[cfg(target_os = "linux")]
    batch_capacity: usize,
}

#[cfg(any(target_os = "linux", test))]
impl Offload {
    // Deliver at most limit original datagrams. Keep remaining segments by message
    // so single receives and migration probes cannot lose or misroute a tail.
    pub fn drain(&mut self, limit: usize, output: &mut Vec<Bytes>) -> usize {
        let before = output.len();
        for _ in 0..limit.clamp(1, LIMIT) {
            let Some((data, size)) = self.pending.front_mut() else {
                break;
            };
            output.push(data.split_to((*size).min(data.len())));
            if data.is_empty() {
                self.pending.pop_front();
            }
        }
        output.len() - before
    }

    fn split(&mut self, messages: &[Message], scratch: &[u8], batch: &mut RawBatch, limit: usize) {
        let mut accepted = 0;
        let mut segments = 0;
        for (index, message) in messages.iter().enumerate() {
            let Message {
                length,
                size,
                valid,
            } = *message;
            let n = if length <= size {
                1
            } else {
                length.div_ceil(size)
            };
            if !valid {
                self.stats.mismatches += n as u64;
                continue;
            }
            accepted += 1;
            segments += n;
            let mut start = index * DATAGRAM;
            let end = start + length;
            let take = n.min(limit - batch.count);
            for _ in 0..take {
                let len = size.min(end - start);
                batch.push(start, len);
                start += len;
            }
            if take < n {
                self.pending
                    .push_back((Bytes::copy_from_slice(&scratch[start..end]), size));
            }
        }
        if accepted > 0 {
            self.stats.messages += accepted as u64;
            self.stats.segments += segments as u64;
            self.group = segments.div_ceil(accepted);
        }
    }
}

#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Default)]
struct Message {
    length: usize,
    size: usize,
    valid: bool,
}

pub(super) fn receive(
    socket: &UdpSocket,
    limit: usize,
    output: &mut Vec<Bytes>,
    raw: Option<&mut RawBatch>,
    destination: Option<SocketAddr>,
    diagnostics: &mut UdpDiagnostics,
    offload: &mut Offload,
) -> io::Result<bool> {
    let limit = limit.clamp(1, LIMIT);
    let before = output.len();
    let result: io::Result<Option<RawBatch>> = SCRATCH.with_borrow_mut(|scratch| {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let mut batch = RawBatch::default();
            let multi = limit > 1 && diagnostics.receive_batch_error.is_none();
            let slots = if multi { limit } else { 1 };
            #[cfg(target_os = "linux")]
            // Handshakes and probes need few slots. Grow only after a full batch,
            // up to 32 complete UDP messages per receive.
            let slots = if offload.stats.gro {
                // Estimate slots from the previous batch’s mean segment count.
                (slots / offload.group.max(1)).clamp(1, offload.batch_capacity.max(4))
            } else {
                slots
            };
            let length = slots * DATAGRAM;
            if scratch.len() < length {
                // Allow demand-zero pages through alloc_zeroed.
                *scratch = vec![0; slots.next_power_of_two() * DATAGRAM];
            }
            #[cfg(target_os = "linux")]
            if offload.stats.gro {
                let mut messages = [Message::default(); LIMIT];
                let received = native::gro(
                    socket,
                    &mut scratch[..length],
                    &mut messages,
                    destination,
                    multi,
                );
                let total = match received {
                    Ok(n) => {
                        diagnostics.recvmmsg_calls += u64::from(multi);
                        n
                    }
                    Err(error) if multi && native::unsupported(&error) => {
                        diagnostics.receive_batch_error = error.raw_os_error();
                        native::gro(
                            socket,
                            &mut scratch[..DATAGRAM],
                            &mut messages,
                            destination,
                            false,
                        )?
                    }
                    Err(error) => return Err(error),
                };
                offload.split(&messages[..total], scratch, &mut batch, limit);
                if multi && total == slots && batch.count < limit {
                    offload.batch_capacity = offload.batch_capacity.max((slots * 2).min(LIMIT));
                }
                if batch.count == 0 {
                    return Ok(None);
                }
                batch.storage = std::mem::take(scratch);
                return Ok(Some(batch));
            }
            if multi {
                match native::receive(socket, &mut scratch[..length], &mut batch, destination) {
                    Ok(total) => {
                        offload.stats.mismatches += (total - batch.count) as u64;
                        diagnostics.recvmmsg_calls += 1;
                        if batch.count == 0 {
                            return Ok(None);
                        }
                        offload.stats.messages += batch.count as u64;
                        offload.stats.segments += batch.count as u64;
                        batch.storage = std::mem::take(scratch);
                        return Ok(Some(batch));
                    }
                    Err(error) if native::unsupported(&error) => {
                        diagnostics.receive_batch_error = error.raw_os_error();
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        if scratch.len() < DATAGRAM {
            *scratch = vec![0; DATAGRAM];
        }
        for index in 0..limit {
            let buf = &mut scratch[..DATAGRAM];
            let packet = match destination {
                Some(peer) => match socket.try_recv_from(buf) {
                    Ok((_, addr)) if !same_peer(addr, peer) => {
                        offload.stats.mismatches += 1;
                        continue;
                    }
                    other => other.map(|(n, _)| n),
                },
                None => socket.try_recv(buf),
            };
            match packet {
                Ok(n) => {
                    offload.stats.messages += 1;
                    offload.stats.segments += 1;
                    output.push(Bytes::copy_from_slice(&scratch[..n]));
                }
                Err(err) if index > 0 && err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => return Err(err),
            }
        }
        Ok(None)
    });
    let mut count = output.len() - before;
    let result = result.map(|batch| {
        if let Some(batch) = batch {
            count += batch.count;
            if let Some(raw) = raw {
                *raw = batch;
            } else {
                output.extend(batch.iter().map(Bytes::copy_from_slice));
            }
        }
    });
    diagnostics.received_datagrams += count as u64;
    if limit > 1 && count >= limit {
        super::note_backlog();
    }
    result.map(|()| count != 0)
}

pub(super) fn same_peer(source: SocketAddr, peer: SocketAddr) -> bool {
    match (source, peer) {
        (SocketAddr::V6(a), SocketAddr::V6(b)) => {
            a.ip() == b.ip() && a.port() == b.port() && a.scope_id() == b.scope_id()
        }
        _ => source == peer,
    }
}

// Batch only packets already scheduled on this path. Never delay ACKs or pacing.
#[cfg(any(target_os = "linux", test))]
fn gso_size(packets: &[Bytes]) -> Option<u16> {
    let (tail, rest) = packets.split_last()?;
    let size = rest.first()?.len();
    (size > 0
        && !tail.is_empty()
        && tail.len() <= size
        && rest.iter().all(|packet| packet.len() == size)
        && size * rest.len() + tail.len() <= 65507)
        .then_some(size as u16)
}

pub(super) fn send(
    socket: &UdpSocket,
    datagrams: &[Bytes],
    destination: Option<SocketAddr>,
    diagnostics: &mut UdpDiagnostics,
    #[cfg(target_os = "linux")] offload: &mut Offload,
) -> io::Result<usize> {
    #[cfg(target_os = "linux")]
    if offload.stats.gso && datagrams.len() > 1 {
        let packets = &datagrams[..datagrams.len().min(LIMIT)];
        if let Some(size) = gso_size(packets) {
            match native::gso(socket, packets, destination, size) {
                Ok(()) => {
                    offload.stats.gso_calls += 1;
                    offload.stats.gso_segments += packets.len() as u64;
                    diagnostics.sent_datagrams += packets.len() as u64;
                    return Ok(packets.len());
                }
                Err(error)
                    if native::unsupported(&error)
                        || matches!(
                            error.raw_os_error(),
                            Some(nix::libc::EIO | nix::libc::ENOPROTOOPT | nix::libc::EMSGSIZE)
                        ) =>
                {
                    offload.stats.gso = false;
                    offload.stats.gso_error = error.raw_os_error();
                }
                Err(error) => return Err(error),
            }
        }
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if datagrams.len() > 1 && diagnostics.send_batch_error.is_none() {
        match native::send(
            socket,
            &datagrams[..datagrams.len().min(LIMIT)],
            destination,
        ) {
            Ok(n) => {
                diagnostics.sendmmsg_calls += 1;
                diagnostics.sent_datagrams += n as u64;
                return Ok(n);
            }
            Err(error) if native::unsupported(&error) => {
                diagnostics.send_batch_error = error.raw_os_error();
            }
            Err(error) => return Err(error),
        }
    }
    match destination {
        Some(peer) => socket.try_send_to(&datagrams[0], peer)?,
        None => socket.try_send(&datagrams[0])?,
    };
    diagnostics.sent_datagrams += 1;
    Ok(1)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod native {
    use std::io::{IoSlice, IoSliceMut};
    use std::os::fd::AsRawFd;

    use nix::errno::Errno;
    use nix::sys::socket::{MsgFlags, MultiHeaders, SockaddrLike, recvmmsg, sendmmsg};
    #[cfg(target_os = "linux")]
    use nix::sys::socket::{SockaddrIn, SockaddrIn6};
    use tokio::io::Interest;

    use super::*;

    thread_local! {
        static SEND: RefCell<MultiHeaders<()>> = RefCell::new(MultiHeaders::preallocate(LIMIT, None));
        // nix reuses msg_namelen. Separate address families to avoid truncating IPv6.
        #[cfg(target_os = "linux")]
        static RECV4: RefCell<MultiHeaders<SockaddrIn>> = RefCell::new(MultiHeaders::preallocate(LIMIT, None));
        #[cfg(target_os = "linux")]
        static RECV6: RefCell<MultiHeaders<SockaddrIn6>> = RefCell::new(MultiHeaders::preallocate(LIMIT, None));
        static RECV: RefCell<MultiHeaders<()>> = RefCell::new(MultiHeaders::preallocate(LIMIT, None));
    }

    pub fn unsupported(error: &io::Error) -> bool {
        error.raw_os_error().is_some_and(|code| {
            matches!(
                Errno::from_raw(code),
                Errno::ENOSYS | Errno::EOPNOTSUPP | Errno::EPERM | Errno::EACCES | Errno::EINVAL
            )
        })
    }

    #[cfg(target_os = "linux")]
    pub fn gso(
        socket: &UdpSocket,
        packets: &[Bytes],
        destination: Option<SocketAddr>,
        size: u16,
    ) -> io::Result<()> {
        use nix::sys::socket::{ControlMessage, SockaddrStorage, sendmsg};

        socket.try_io(Interest::WRITABLE, || {
            let mut iov = [IoSlice::new(&[]); LIMIT];
            for (entry, packet) in iov.iter_mut().zip(packets) {
                *entry = IoSlice::new(packet);
            }
            let addr = destination.map(SockaddrStorage::from);
            sendmsg(
                socket.as_raw_fd(),
                &iov[..packets.len()],
                &[ControlMessage::UdpGsoSegments(&size)],
                MsgFlags::MSG_DONTWAIT,
                addr.as_ref(),
            )?;
            Ok(())
        })
    }

    pub fn send(
        socket: &UdpSocket,
        datagrams: &[Bytes],
        destination: Option<SocketAddr>,
    ) -> io::Result<usize> {
        socket.try_io(Interest::WRITABLE, || {
            let mut iov = [[IoSlice::new(&[])]; LIMIT];
            for (slot, packet) in iov.iter_mut().zip(datagrams) {
                slot[0] = IoSlice::new(packet);
            }
            #[cfg(target_os = "linux")]
            if let Some(peer) = destination {
                use rustix::net::{MMsgHdr, SendAncillaryBuffer, SendFlags, SocketAddrAny};
                let addr = SocketAddrAny::from(peer);
                let mut controls =
                    std::array::from_fn::<_, LIMIT, _>(|_| SendAncillaryBuffer::default());
                let mut controls = controls.iter_mut();
                let mut messages = std::array::from_fn::<_, LIMIT, _>(|i| {
                    MMsgHdr::new_with_addr(&addr, &iov[i], controls.next().unwrap())
                });
                return match rustix::net::sendmmsg(
                    socket,
                    &mut messages[..datagrams.len()],
                    SendFlags::DONTWAIT,
                )? {
                    0 => Err(io::ErrorKind::WouldBlock.into()),
                    count => Ok(count),
                };
            }
            debug_assert!(destination.is_none());
            SEND.with_borrow_mut(|headers| {
                let sent = sendmmsg(
                    socket.as_raw_fd(),
                    headers,
                    &iov[..datagrams.len()],
                    [None; LIMIT],
                    [],
                    MsgFlags::MSG_DONTWAIT,
                )?;
                match sent.count() {
                    0 => Err(io::ErrorKind::WouldBlock.into()),
                    count => Ok(count),
                }
            })
        })
    }

    #[cfg(target_os = "linux")]
    pub fn gro(
        socket: &UdpSocket,
        scratch: &mut [u8],
        messages: &mut [Message; LIMIT],
        peer: Option<SocketAddr>,
        multi: bool,
    ) -> io::Result<usize> {
        use nix::sys::socket::{ControlMessageOwned, RecvMsg, SockaddrStorage, recvmsg};

        let parse = |msg: RecvMsg<'_, '_, SockaddrStorage>| -> io::Result<Message> {
            if msg
                .flags
                .intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC)
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let valid = peer.is_none_or(|peer| {
                msg.address
                    .and_then(|addr| {
                        addr.as_sockaddr_in()
                            .copied()
                            .map(SocketAddr::from)
                            .or_else(|| addr.as_sockaddr_in6().copied().map(SocketAddr::from))
                    })
                    .is_some_and(|addr| same_peer(addr, peer))
            });
            let mut size = msg.bytes.max(1);
            for cmsg in msg.cmsgs()? {
                if let ControlMessageOwned::UdpGroSegments(segment) = cmsg {
                    if segment <= 0 || segment as usize > msg.bytes {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    size = segment as usize;
                }
            }
            Ok(Message {
                length: msg.bytes,
                size,
                valid,
            })
        };
        socket.try_io(Interest::READABLE, || {
            let fd = socket.as_raw_fd();
            let mut control = nix::cmsg_space!(i32);
            if !multi {
                messages[0] = parse(recvmsg(
                    fd,
                    &mut [IoSliceMut::new(scratch)],
                    Some(&mut control),
                    MsgFlags::MSG_DONTWAIT,
                )?)?;
                return Ok(1);
            }
            let slots = scratch.as_chunks_mut::<DATAGRAM>().0;
            let count = slots.len();
            let mut iov = std::array::from_fn::<_, LIMIT, _>(|_| [IoSliceMut::new(&mut [])]);
            for (entry, slot) in iov.iter_mut().zip(slots) {
                entry[0] = IoSliceMut::new(slot);
            }
            // nix 0.32 leaves msg_controllen at zero after a message without ancillary data.
            // Reusing that header with GRO would truncate the next control message.
            let mut headers = MultiHeaders::preallocate(count, Some(control));
            let received = recvmmsg(
                fd,
                &mut headers,
                &mut iov[..count],
                MsgFlags::MSG_DONTWAIT,
                None,
            )?;
            let mut total = 0;
            for msg in received {
                messages[total] = parse(msg)?;
                total += 1;
            }
            if total == 0 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            Ok(total)
        })
    }

    pub fn receive(
        socket: &UdpSocket,
        scratch: &mut [u8],
        batch: &mut RawBatch,
        destination: Option<SocketAddr>,
    ) -> io::Result<usize> {
        socket.try_io(Interest::READABLE, || {
            #[cfg(target_os = "linux")]
            if let Some(peer) = destination {
                return match peer {
                    SocketAddr::V4(_) => RECV4.with_borrow_mut(|headers| {
                        receive_with(socket, scratch, batch, headers, |addr| {
                            addr.is_some_and(|a| same_peer(a.into(), peer))
                        })
                    }),
                    SocketAddr::V6(_) => RECV6.with_borrow_mut(|headers| {
                        receive_with(socket, scratch, batch, headers, |addr| {
                            addr.is_some_and(|a| same_peer(a.into(), peer))
                        })
                    }),
                };
            }
            debug_assert!(destination.is_none());
            RECV.with_borrow_mut(|headers| receive_with(socket, scratch, batch, headers, |_| true))
        })
    }

    fn receive_with<S: SockaddrLike + Copy>(
        socket: &UdpSocket,
        scratch: &mut [u8],
        batch: &mut RawBatch,
        headers: &mut MultiHeaders<S>,
        accept: impl Fn(Option<S>) -> bool,
    ) -> io::Result<usize> {
        let slots = scratch.as_chunks_mut::<DATAGRAM>().0;
        let count = slots.len();
        let mut iov = std::array::from_fn::<_, LIMIT, _>(|_| [IoSliceMut::new(&mut [])]);
        for (entry, slot) in iov.iter_mut().zip(slots) {
            entry[0] = IoSliceMut::new(slot);
        }
        let received = recvmmsg(
            socket.as_raw_fd(),
            headers,
            &mut iov[..count],
            MsgFlags::MSG_DONTWAIT,
            None,
        )?;
        let mut total = 0;
        for (index, message) in received.enumerate() {
            total += 1;
            if !accept(message.address) {
                continue;
            }
            if message.flags.contains(MsgFlags::MSG_TRUNC) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            batch.push(index * DATAGRAM, message.bytes);
        }
        if total == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gro_splits_before_delivery_and_keeps_the_tail_per_socket() {
        let mut offload = Offload::default();
        let mut batch = RawBatch::default();
        let mut data = vec![0; 4 * DATAGRAM];
        data[DATAGRAM..DATAGRAM + 8].copy_from_slice(b"aaabbbcc");
        data[3 * DATAGRAM..3 * DATAGRAM + 4].copy_from_slice(b"ddde");
        let messages = [
            Message {
                length: 8,
                size: 4,
                valid: false,
            },
            Message {
                length: 8,
                size: 3,
                valid: true,
            },
            Message {
                length: 0,
                size: 1,
                valid: true,
            },
            Message {
                length: 4,
                size: 3,
                valid: true,
            },
        ];
        offload.split(&messages, &data, &mut batch, 2);
        batch.storage = data;
        assert!(batch.iter().eq([&b"aaa"[..], b"bbb"]));
        drop(batch);
        let mut out = Vec::new();
        assert_eq!(offload.drain(1, &mut out), 1);
        assert_eq!(offload.drain(2, &mut out), 2);
        assert_eq!(offload.drain(32, &mut out), 1);
        assert_eq!(offload.drain(1, &mut out), 0);
        assert!(
            out.iter()
                .map(Bytes::as_ref)
                .eq([&b"cc"[..], b"", b"ddd", b"e"])
        );
        assert_eq!(
            (
                offload.stats.messages,
                offload.stats.segments,
                offload.stats.mismatches
            ),
            (3, 6, 2)
        );
        assert_eq!(offload.group, 2);
    }

    #[test]
    fn gro_super_datagram_can_exceed_the_driver_budget() {
        let mut offload = Offload::default();
        let mut batch = RawBatch::default();
        let data: Vec<_> = (0..48u8).flat_map(|n| [n; 1300]).collect();
        offload.split(
            &[Message {
                length: data.len(),
                size: 1300,
                valid: true,
            }],
            &data,
            &mut batch,
            LIMIT,
        );
        batch.storage = data;
        let mut all = batch.iter().map(Bytes::copy_from_slice).collect::<Vec<_>>();
        assert_eq!(all.len(), LIMIT);
        assert_eq!(offload.drain(LIMIT, &mut all), 16);
        for (index, packet) in all.iter().enumerate() {
            assert_eq!(packet.as_ref(), &[index as u8; 1300]);
        }
    }

    #[test]
    fn gso_requires_equal_segments_except_for_a_short_final_packet() {
        let size = |lengths: &[usize]| {
            gso_size(
                &lengths
                    .iter()
                    .map(|&n| Bytes::from(vec![0; n]))
                    .collect::<Vec<_>>(),
            )
        };
        assert_eq!(size(&[1452, 1452, 17]), Some(1452));
        assert_eq!(size(&[1300, 1300]), Some(1300));
        for lengths in [
            &[40][..],
            &[0, 0],
            &[12, 0],
            &[3, 5],
            &[6, 5, 4],
            &[32768, 32768],
        ] {
            assert_eq!(size(lengths), None);
        }
    }

    #[test]
    fn peer_requires_address_port_and_ipv6_scope() {
        let addr = |s: &str| s.parse().unwrap();
        assert!(!same_peer(addr("127.0.0.2:443"), addr("127.0.0.1:443")));
        assert!(!same_peer(addr("[::1]:444"), addr("[::1]:443")));
        assert!(!same_peer(addr("[fe80::1%1]:443"), addr("[fe80::1%2]:443")));
        assert!(same_peer(addr("[::1]:443"), addr("[::1]:443")));
    }

    #[test]
    fn raw_slots_preserve_boundaries_and_return_storage() {
        let mut batch = RawBatch {
            storage: vec![0; DATAGRAM * 4],
            ..Default::default()
        };
        batch.push(0, 0);
        batch.push(2 * DATAGRAM, 3);
        batch.push(3 * DATAGRAM, DATAGRAM);
        batch.storage[2 * DATAGRAM..2 * DATAGRAM + 3].copy_from_slice(b"abc");
        batch.storage[DATAGRAM * 4 - 1] = 42;
        let ptr = batch.storage.as_ptr();
        {
            let mut slots = batch.iter();
            assert_eq!(slots.next(), Some(&[][..]));
            assert_eq!(slots.next(), Some(&b"abc"[..]));
            let last = slots.next().unwrap();
            assert_eq!((last.len(), last.last()), (DATAGRAM, Some(&42)));
            assert!(slots.next().is_none());
        }
        drop(batch);
        SCRATCH.with_borrow(|scratch| assert_eq!(scratch.as_ptr(), ptr));
    }
}
