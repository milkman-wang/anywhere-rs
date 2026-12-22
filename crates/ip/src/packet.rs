use bytes::Bytes;

use crate::tcp::SendQueue;
use std::{
    fmt,
    ops::Deref,
    sync::{Arc, OnceLock},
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
