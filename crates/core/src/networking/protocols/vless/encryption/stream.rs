use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::{Buf, Bytes, BytesMut};
use tokio::sync::Mutex;

use super::cache::{CacheKey, Ticket};
use super::cipher::{Ctr, RecordCipher};
use super::config::XorMode;
use super::{error, handshake_failed};
use crate::crypto::aead::TAG_LEN;
use crate::networking::transport::{AnyByteTransport, ByteTransport};
use crate::{Error, ProxyError, Result};

const CHUNK: usize = 8192;
const HEADER: usize = 5;
const MAX_ENCRYPTED: usize = 16640;

fn violation(detail: &str) -> Error {
    error(ProxyError::ProtocolViolation {
        detail: detail.into(),
    })
}

fn record_length(header: &[u8]) -> usize {
    if header[..3] == [23, 3, 3] {
        usize::from(u16::from_be_bytes([header[3], header[4]]))
    } else {
        0
    }
}

struct HeaderMask {
    ctr: Ctr,
    skip: usize,
    header: [u8; HEADER],
    filled: usize,
}

impl HeaderMask {
    fn new(key: &[u8], iv: &[u8; 16]) -> Result<Self> {
        Ok(Self {
            ctr: Ctr::new(key, iv)?,
            skip: 0,
            header: [0; HEADER],
            filled: 0,
        })
    }

    fn direct(&mut self, data: Bytes, sending: bool) -> Result<Bytes> {
        if data.len() <= self.skip {
            self.skip -= data.len();
            return Ok(data);
        }
        let mut bytes = BytesMut::from(data);
        let mut rest = &mut bytes[..];
        while !rest.is_empty() {
            let skip = self.skip.min(rest.len());
            self.skip -= skip;
            rest = &mut rest[skip..];
            if rest.is_empty() {
                break;
            }
            let count = rest.len().min(HEADER - self.filled);
            let (part, next) = rest.split_at_mut(count);
            if !sending {
                self.ctr.apply(part)?;
            }
            self.header[self.filled..self.filled + count].copy_from_slice(part);
            if sending {
                self.ctr.apply(part)?;
            }
            self.filled += count;
            if self.filled == HEADER {
                self.skip = record_length(&self.header);
                self.filled = 0;
            }
            rest = next;
        }
        Ok(bytes.freeze())
    }
}

pub(super) struct Direction {
    cipher: RecordCipher,
    mask: Option<HeaderMask>,
}

impl Direction {
    pub(super) fn new(
        cipher: RecordCipher,
        key: &[u8],
        iv: &[u8; 16],
        mode: XorMode,
    ) -> Result<Self> {
        let mask = (mode == XorMode::Random)
            .then(|| HeaderMask::new(key, iv))
            .transpose()?;
        Ok(Self { cipher, mask })
    }

    fn header(&mut self, bytes: &mut [u8]) -> Result<()> {
        if let Some(mask) = &mut self.mask {
            mask.ctr.apply(&mut bytes[..HEADER])?;
        }
        Ok(())
    }

    fn direct(&mut self, data: Bytes, sending: bool) -> Result<Bytes> {
        match &mut self.mask {
            Some(mask) => mask.direct(data, sending),
            None => Ok(data),
        }
    }
}

pub(super) struct Writer {
    pub(super) direction: Direction,
    pub(super) prelude: Vec<u8>,
}

impl Writer {
    fn records(&mut self, data: &[u8], key: &[u8]) -> Result<Bytes> {
        let mut out = std::mem::take(&mut self.prelude);
        out.reserve(data.len() + data.len().div_ceil(CHUNK) * (HEADER + TAG_LEN));
        for chunk in data.chunks(CHUNK) {
            let start = out.len();
            self.direction.cipher.seal_record(chunk, key, &mut out)?;
            self.direction.header(&mut out[start..])?;
        }
        Ok(Bytes::from(out))
    }
}

#[derive(Default)]
pub(super) struct Reader {
    buffer: BytesMut,
    direction: Option<Direction>,
    padding: usize,
    pending: usize,
    resumed: Option<(CacheKey, Arc<Ticket>, XorMode)>,
}

impl Reader {
    pub(super) fn full(direction: Direction, padding: usize, carry: &[u8]) -> Self {
        Self {
            direction: Some(direction),
            padding,
            buffer: BytesMut::from(carry),
            ..Self::default()
        }
    }

    pub(super) fn resumed(cache: CacheKey, ticket: Arc<Ticket>, mode: XorMode) -> Self {
        Self {
            resumed: Some((cache, ticket, mode)),
            ..Self::default()
        }
    }

    fn extract(&mut self, key: &[u8]) -> Result<Option<Bytes>> {
        if self.direction.is_none() {
            let Some(&random) = self.buffer.first_chunk::<16>() else {
                return Ok(None);
            };
            let mode = self
                .resumed
                .as_ref()
                .ok_or_else(|| error(ProxyError::NotReady))?
                .2;
            self.direction = Some(Direction::new(
                RecordCipher::new(&random, key)?,
                key,
                &random,
                mode,
            )?);
            self.buffer.advance(16);
        }
        let direction = self
            .direction
            .as_mut()
            .ok_or_else(|| error(ProxyError::NotReady))?;
        if self.padding > 0 {
            if self.buffer.len() < self.padding {
                return Ok(None);
            }
            direction
                .cipher
                .open_field(&self.buffer.split_to(self.padding))?;
            self.padding = 0;
        }
        if self.pending == 0 {
            if self.buffer.len() < HEADER {
                return Ok(None);
            }
            direction.header(&mut self.buffer)?;
            let length = record_length(&self.buffer);
            if !(TAG_LEN + 1..=MAX_ENCRYPTED).contains(&length) {
                if self.resumed.is_some() {
                    return Err(handshake_failed("new handshake needed"));
                }
                return Err(violation(&if self.buffer[..3] == [23, 3, 3] {
                    format!("record length {length} out of range")
                } else {
                    format!("unexpected record prefix {:?}", &self.buffer[..3])
                }));
            }
            self.pending = HEADER + length;
        }
        if self.buffer.len() < self.pending {
            return Ok(None);
        }
        let mut record = self.buffer.split_to(self.pending);
        self.pending = 0;
        direction.cipher.open_record(&mut record, key)?;
        self.resumed = None;
        record.truncate(record.len() - TAG_LEN);
        record.advance(HEADER);
        Ok(Some(record.freeze()))
    }

    async fn read(&mut self, inner: &AnyByteTransport, key: &[u8]) -> Result<Option<Bytes>> {
        loop {
            if let Some(record) = self.extract(key)? {
                return Ok(Some(record));
            }
            let Some(bytes) = inner.receive().await?.filter(|data| !data.is_empty()) else {
                if self.resumed.is_some() || self.padding > 0 || !self.buffer.is_empty() {
                    return Err(violation("truncated encrypted VLESS stream"));
                }
                return Ok(None);
            };
            if self.buffer.is_empty() {
                self.buffer = BytesMut::from(bytes);
            } else {
                self.buffer.extend_from_slice(&bytes);
            }
        }
    }

    async fn direct(&mut self, inner: &AnyByteTransport) -> Result<Option<Bytes>> {
        if self.padding != 0 || self.pending != 0 || self.resumed.is_some() {
            return Err(violation("direct receive before a VLESS record boundary"));
        }
        let data = if self.buffer.is_empty() {
            let Some(data) = inner.receive().await? else {
                return Ok(None);
            };
            data
        } else {
            self.buffer.split().freeze()
        };
        let direction = self
            .direction
            .as_mut()
            .ok_or_else(|| error(ProxyError::NotReady))?;
        direction.direct(data, false).map(Some)
    }
}

pub(super) struct Stream {
    inner: AnyByteTransport,
    key: [u8; 96],
    reader: Mutex<Reader>,
    writer: Mutex<Writer>,
    closed: AtomicBool,
}

impl Stream {
    pub(super) fn wrap(
        inner: AnyByteTransport,
        key: [u8; 96],
        reader: Reader,
        writer: Writer,
    ) -> AnyByteTransport {
        AnyByteTransport::new(Self {
            inner,
            key,
            reader: Mutex::new(reader),
            writer: Mutex::new(writer),
            closed: AtomicBool::new(false),
        })
    }

    async fn write(&self, data: Bytes, direct: bool) -> Result<()> {
        let mut writer = self.writer.lock().await;
        if self.closed.load(Ordering::Acquire) {
            return Err(error(ProxyError::StreamClosed));
        }
        if data.is_empty() {
            return Ok(());
        }
        let frame = if direct {
            if !writer.prelude.is_empty() {
                return Err(error(ProxyError::NotReady));
            }
            writer.direction.direct(data, true)?
        } else {
            writer.records(&data, &self.key)?
        };
        self.inner.send(frame).await
    }
}

impl ByteTransport for Stream {
    fn is_ready(&self) -> bool {
        !self.closed.load(Ordering::Acquire) && self.inner.is_ready()
    }

    async fn send(&self, data: Bytes) -> Result<()> {
        self.write(data, false).await.inspect_err(|_| self.cancel())
    }

    async fn receive(&self) -> Result<Option<Bytes>> {
        let mut reader = self.reader.lock().await;
        if self.closed.load(Ordering::Acquire) {
            return Err(error(ProxyError::StreamClosed));
        }
        reader.read(&self.inner, &self.key).await.inspect_err(|_| {
            if let Some((cache, ticket, _)) = &reader.resumed {
                cache.invalidate(ticket);
            }
            self.cancel();
        })
    }

    async fn send_direct(&self, data: Bytes) -> Result<()> {
        self.write(data, true).await.inspect_err(|_| self.cancel())
    }

    async fn receive_direct(&self) -> Result<Option<Bytes>> {
        let mut reader = self.reader.lock().await;
        if self.closed.load(Ordering::Acquire) {
            return Err(error(ProxyError::StreamClosed));
        }
        reader
            .direct(&self.inner)
            .await
            .inspect_err(|_| self.cancel())
    }

    fn cancel(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.inner.cancel();
        }
    }
}
