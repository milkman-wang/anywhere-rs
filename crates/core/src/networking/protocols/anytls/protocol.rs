use std::collections::VecDeque;

use bytes::{Buf, BufMut, Bytes, BytesMut};

use super::{AnyTlsConfiguration, error};
use crate::networking::protocols::core::{ProxyRequest, socks_address};
use crate::{ProxyError, Result};

pub(super) const WASTE: u8 = 0;
pub(super) const SYN: u8 = 1;
pub(super) const PSH: u8 = 2;
pub(super) const FIN: u8 = 3;
pub(super) const SETTINGS: u8 = 4;
pub(super) const ALERT: u8 = 5;
pub(super) const UPDATE_PADDING: u8 = 6;
pub(super) const SYN_ACK: u8 = 7;
pub(super) const HEART_REQUEST: u8 = 8;
pub(super) const HEART_RESPONSE: u8 = 9;
pub(super) const SERVER_SETTINGS: u8 = 10;
pub(super) const HEADER: usize = 7;
pub(super) const MAX_PAYLOAD: usize = u16::MAX as usize;

pub(in crate::networking::protocols) struct Request<'a> {
    pub settings: &'a AnyTlsConfiguration,
    pub bootstrap: Bytes,
    pub initial: Option<Bytes>,
    pub udp: bool,
}

impl<'a> Request<'a> {
    pub fn new(settings: &'a AnyTlsConfiguration, request: ProxyRequest<'_>) -> Result<Self> {
        if settings.password.is_empty() || settings.tls_configuration().is_none() {
            return Err(error(ProxyError::InvalidConfiguration {
                detail: "password and TLS settings are required".into(),
            }));
        }
        let (host, port) = request.destination();
        let address = socks_address::encode(host, port).ok_or_else(|| {
            error(ProxyError::InvalidConfiguration {
                detail: "invalid destination".into(),
            })
        })?;
        let (bootstrap, initial, udp) = match request {
            ProxyRequest::Tcp { initial_data, .. } => (address, initial_data, false),
            ProxyRequest::Udp { .. } => {
                let mut data =
                    socks_address::encode("sp.v2.udp-over-tcp.arpa", 0).expect("UoT address");
                data.push(1);
                data.extend_from_slice(&address);
                (data, None, true)
            }
        };
        Ok(Self {
            settings,
            bootstrap: bootstrap.into(),
            initial,
            udp,
        })
    }
}

pub(super) fn append(buffer: &mut BytesMut, command: u8, id: u32, payload: &[u8]) {
    buffer.put_u8(command);
    buffer.put_u32(id);
    buffer.put_u16(u16::try_from(payload.len()).expect("frame payload length"));
    buffer.extend_from_slice(payload);
}

pub(super) fn frame(command: u8, id: u32, payload: &[u8]) -> BytesMut {
    let mut bytes = BytesMut::with_capacity(HEADER + payload.len());
    append(&mut bytes, command, id, payload);
    bytes
}

#[derive(Default)]
pub(super) struct Frames {
    chunks: VecDeque<Bytes>,
    available: usize,
    pending: Option<(u8, u32, usize)>,
}

impl Frames {
    pub fn push(&mut self, chunk: Bytes) {
        debug_assert!(!chunk.is_empty());
        self.available += chunk.len();
        self.chunks.push_back(chunk);
    }

    // Deliver PSH content in slices across TLS records after framing.
    // Only control payloads and split seven-byte headers need contiguous storage.
    pub fn next(&mut self) -> Option<(u8, u32, Bytes)> {
        if self.pending.is_none() {
            if self.available < HEADER {
                return None;
            }
            let mut head = self.take(HEADER);
            self.pending = Some((head.get_u8(), head.get_u32(), usize::from(head.get_u16())));
        }
        let (command, id, len) = self.pending?;
        if self.available < len {
            return None;
        }
        let count = if command == PSH && len > 0 {
            len.min(self.chunks[0].len())
        } else {
            len
        };
        self.pending = (count < len).then_some((command, id, len - count));
        Some((command, id, self.take(count)))
    }

    fn take(&mut self, count: usize) -> Bytes {
        if count == 0 {
            return Bytes::new();
        }
        self.available -= count;
        if self.chunks[0].len() == count {
            return self.chunks.pop_front().unwrap();
        }
        if self.chunks[0].len() > count {
            return self.chunks[0].split_to(count);
        }
        let mut out = BytesMut::with_capacity(count);
        while out.len() < count {
            let chunk = self.chunks.front_mut().unwrap();
            let len = chunk.len().min(count - out.len());
            out.extend_from_slice(&chunk.split_to(len));
            if chunk.is_empty() {
                self.chunks.pop_front();
            }
        }
        out.freeze()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_header_payload_and_control_keep_frame_boundaries() {
        let mut frames = Frames::default();
        let mut wire = frame(PSH, 17, b"abcdef");
        append(&mut wire, SERVER_SETTINGS, 0, b"v=2");
        append(&mut wire, FIN, 17, &[]);
        let mut wire = wire.freeze();
        let ptr = wire.as_ptr();
        for n in [3, HEADER - 3 + 2] {
            frames.push(wire.split_to(n));
            assert!(frames.next().is_none());
        }
        frames.push(wire.split_to(4 + HEADER + 1));
        for (start, expected) in [(0, &b"ab"[..]), (2, &b"cdef"[..])] {
            let (cmd, id, data) = frames.next().unwrap();
            assert_eq!((cmd, id, &data[..]), (PSH, 17, expected));
            assert_eq!(data.as_ptr(), ptr.wrapping_add(HEADER + start));
        }
        assert!(frames.next().is_none());
        frames.push(wire);
        assert_eq!(
            frames.next(),
            Some((SERVER_SETTINGS, 0, Bytes::from_static(b"v=2")))
        );
        assert_eq!(frames.next(), Some((FIN, 17, Bytes::new())));
        assert!(frames.next().is_none());
    }
}
