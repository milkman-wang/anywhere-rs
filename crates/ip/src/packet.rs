use bytes::Bytes;

use crate::{
    tcp::SendQueue,
    wire::{
        ipv6::{self, FRAGMENT, FRAGMENT_HEADER_LEN},
        write_u16,
    },
};
use std::{
    fmt,
    hash::{BuildHasher, Hasher, RandomState},
    ops::Deref,
    sync::{
        Arc, LazyLock, OnceLock,
        atomic::{AtomicU32, Ordering},
    },
};

#[derive(Clone)]
pub struct OutboundPacket(Storage);

#[derive(Clone)]
enum Storage {
    Packet {
        buffer: Arc<[u8]>,
        offset: usize,
        len: usize,
    },
    Tcp(Arc<Offload>),
}

struct Offload {
    header: [u8; 60],
    header_len: usize,
    data: Bytes,
    mss: u16,
    queue: Option<Arc<SendQueue>>,
    contiguous: OnceLock<Vec<u8>>,
}

impl Drop for Offload {
    fn drop(&mut self) {
        if let Some(queue) = self.queue.take() {
            queue.remove(self.data.len());
        }
    }
}

impl OutboundPacket {
    pub fn as_bytes(&self) -> &[u8] {
        match &self.0 {
            Storage::Packet {
                buffer,
                offset,
                len,
            } => &buffer[*offset..*offset + *len],
            Storage::Tcp(frame) => frame
                .contiguous
                .get_or_init(|| [&frame.header[..frame.header_len], &frame.data[..]].concat()),
        }
    }

    pub fn is_ipv6(&self) -> bool {
        match &self.0 {
            Storage::Packet { .. } => self.as_bytes().first().is_some_and(|byte| byte >> 4 == 6),
            Storage::Tcp(frame) => frame.header_len == 60,
        }
    }

    /// Only available with TCP offload. The header carries a partial checksum and the last value is the MSS.
    pub fn tcp_offload(&self) -> Option<(&[u8], &[u8], u16)> {
        match &self.0 {
            Storage::Tcp(frame) => {
                Some((&frame.header[..frame.header_len], &frame.data, frame.mss))
            }
            Storage::Packet { .. } => None,
        }
    }

    /// Splits an IPv6 packet that exceeds the MTU, which routers do not do. Returns `None` when it
    /// can be sent as it is. IPv4 packets do not need this: they permit fragmentation on the path.
    pub fn ipv6_fragments(&self, mtu: usize) -> Option<Vec<Self>> {
        let Storage::Packet { len, .. } = &self.0 else {
            return None;
        };
        if *len <= mtu.max(ipv6::MINIMUM_MTU) || !self.is_ipv6() {
            return None;
        }
        static NEXT: LazyLock<AtomicU32> =
            LazyLock::new(|| AtomicU32::new(RandomState::new().build_hasher().finish() as u32));
        let identification = NEXT.fetch_add(1, Ordering::Relaxed);
        let (header, payload) = self.as_bytes().split_at(ipv6::HEADER_LEN);
        let room = mtu.max(ipv6::MINIMUM_MTU) - ipv6::HEADER_LEN - FRAGMENT_HEADER_LEN;
        let step = room & !7;
        let count = payload.len().div_ceil(step);
        let fragments = payload.chunks(step).enumerate().map(|(index, chunk)| {
            let start = ipv6::HEADER_LEN + FRAGMENT_HEADER_LEN;
            Self::build(start + chunk.len(), |packet| {
                packet[..ipv6::HEADER_LEN].copy_from_slice(header);
                write_u16(packet, 4, (FRAGMENT_HEADER_LEN + chunk.len()) as u16);
                packet[6] = FRAGMENT;
                packet[ipv6::HEADER_LEN] = header[6];
                let more = u16::from(index + 1 < count);
                write_u16(packet, ipv6::HEADER_LEN + 2, (index * step) as u16 | more);
                packet[ipv6::HEADER_LEN + 4..start].copy_from_slice(&identification.to_be_bytes());
                packet[start..].copy_from_slice(chunk);
            })
        });
        Some(fragments.collect())
    }

    pub fn packet_count(&self) -> usize {
        self.tcp_offload()
            .map_or(1, |(_, data, mss)| data.len().div_ceil(mss.into()))
    }

    /// The connection limits how much of this it queues, so the packet needs no further admission.
    /// Dropping it can send more, so release queue locks first.
    pub fn is_queue_limited(&self) -> bool {
        matches!(&self.0, Storage::Tcp(frame) if frame.queue.is_some())
    }

    pub(crate) fn offload(
        header: [u8; 60],
        header_len: usize,
        data: Bytes,
        mss: u16,
        queue: Option<Arc<SendQueue>>,
    ) -> Self {
        if let Some(queue) = &queue {
            queue.add(data.len());
        }
        Self(Storage::Tcp(Arc::new(Offload {
            header,
            header_len,
            data,
            mss,
            queue,
            contiguous: OnceLock::new(),
        })))
    }

    pub(crate) fn build(len: usize, fill: impl FnOnce(&mut [u8])) -> Self {
        let mut buffer = allocate(len);
        if let Some(bytes) = Arc::get_mut(&mut buffer) {
            fill(bytes);
        }
        Self::from_buffer(buffer, 0, len)
    }

    pub(crate) fn from_buffer(buffer: Arc<[u8]>, offset: usize, len: usize) -> Self {
        Self(Storage::Packet {
            buffer,
            offset,
            len,
        })
    }
}

impl Deref for OutboundPacket {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl AsRef<[u8]> for OutboundPacket {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl fmt::Debug for OutboundPacket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OutboundPacket")
            .field("len", &self.len())
            .field("is_ipv6", &self.is_ipv6())
            .finish()
    }
}

pub(crate) fn allocate(len: usize) -> Arc<[u8]> {
    std::iter::repeat_n(0u8, len).collect()
}
