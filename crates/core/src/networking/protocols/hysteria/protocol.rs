use std::collections::HashMap;
use std::hash::Hash;
use std::time::Duration;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::time::Instant;

use super::{error, invalid, violation};
use crate::crypto::random;
use crate::networking::protocols::core::Handshake;
use crate::networking::protocols::quic::varint;
use crate::{Error, ProxyError, Result};

const MAX_ADDRESS: usize = 2048;
const MAX_MESSAGE: usize = 2048;
const MAX_PADDING: usize = 4096;
const UDP_HEADER: usize = 8;
const MAX_PAYLOAD: usize = 65535;

pub(super) fn destination(host: &str, port: u16) -> Result<String> {
    let host = host
        .strip_prefix('[')
        .and_then(|name| name.strip_suffix(']'))
        .unwrap_or(host);
    let address = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    if host.is_empty() || port == 0 || address.len() > MAX_ADDRESS {
        return Err(invalid("invalid destination"));
    }
    Ok(address)
}

pub(super) fn padding(min: u32, max: u32) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut bytes = random::bytes((min + random::below(max - min + 1)) as usize);
    for byte in &mut bytes {
        *byte = ALPHABET[usize::from(*byte) % ALPHABET.len()];
    }
    bytes
}

fn put_field(out: &mut BytesMut, data: &[u8]) {
    varint::encode(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn stream_closed() -> Error {
    error(ProxyError::ConnectionClosed {
        detail: Some("stream closed before response".into()),
    })
}

async fn read_field(handshake: &mut Handshake, limit: usize) -> Result<Bytes> {
    loop {
        if let Some((length, consumed)) = varint::decode(handshake.buffered()) {
            if length > limit as u64 {
                return Err(violation("malformed TCP response"));
            }
            handshake.read_exact_or(consumed, stream_closed).await?;
            return handshake
                .read_exact_or(length as usize, stream_closed)
                .await;
        }
        handshake.read_more_or(stream_closed).await?;
    }
}

pub(super) fn tcp_request(address: &str) -> Bytes {
    let mut frame = BytesMut::new();
    varint::encode(&mut frame, 0x401);
    put_field(&mut frame, address.as_bytes());
    put_field(&mut frame, &padding(64, 511));
    frame.freeze()
}

/// The destination of a TCP request after its type, and the length of the request.
pub(super) fn server_target(data: &[u8]) -> Result<Option<(String, usize)>> {
    let field = |start: usize, limit: usize| {
        let Some((length, width)) = varint::decode(&data[start..]) else {
            return Ok(None);
        };
        if length > limit as u64 {
            return Err(violation("oversized TCP request field"));
        }
        let start = start + width;
        let end = start + length as usize;
        Ok((data.len() >= end).then_some(start..end))
    };
    let Some(address) = field(0, MAX_ADDRESS)? else {
        return Ok(None);
    };
    let Some(padding) = field(address.end, MAX_PADDING)? else {
        return Ok(None);
    };
    let address = std::str::from_utf8(&data[address])
        .ok()
        .filter(|address| !address.is_empty())
        .ok_or_else(|| violation("invalid destination"))?;
    Ok(Some((address.to_owned(), padding.end)))
}

pub(super) fn server_response(failure: Option<&str>) -> Bytes {
    let mut frame = BytesMut::new();
    frame.put_u8(u8::from(failure.is_some()));
    put_field(&mut frame, failure.unwrap_or("Connected").as_bytes());
    put_field(&mut frame, &padding(128, 1023));
    frame.freeze()
}

pub(super) async fn tcp_response(handshake: &mut Handshake) -> Result<()> {
    let status = handshake.read_exact_or(1, stream_closed).await?[0];
    let message = read_field(handshake, MAX_MESSAGE).await?;
    read_field(handshake, MAX_PADDING).await?;
    if status != 0 {
        return Err(error(ProxyError::TunnelRejected {
            detail: String::from_utf8_lossy(&message).into_owned(),
        }));
    }
    Ok(())
}

pub(super) fn datagrams(
    session: u32,
    packet: u16,
    address: &str,
    payload: &[u8],
    limit: usize,
) -> Result<Vec<Bytes>> {
    let header_size = UDP_HEADER + varint::encoded_len(address.len() as u64) + address.len();
    let capacity = limit.saturating_sub(header_size);
    if capacity == 0 {
        return Err(error(ProxyError::DatagramTooLarge {
            max_frame: limit,
            header_size,
        }));
    }
    let count = payload.len().div_ceil(capacity);
    if payload.len() > MAX_PAYLOAD || count > u8::MAX as usize {
        return Err(error(ProxyError::PacketTooLarge));
    }
    Ok(payload
        .chunks(capacity)
        .enumerate()
        .map(|(index, chunk)| {
            let mut data = BytesMut::with_capacity(header_size + chunk.len());
            data.put_u32(session);
            data.put_u16(packet);
            data.put_u8(index as u8);
            data.put_u8(count as u8);
            put_field(&mut data, address.as_bytes());
            data.extend_from_slice(chunk);
            data.freeze()
        })
        .collect())
}

pub(super) struct Fragment {
    pub session: u32,
    pub packet: u16,
    pub index: u8,
    pub count: u8,
    pub address: Bytes,
    pub payload: Bytes,
}

impl Fragment {
    pub fn decode(mut data: Bytes) -> Option<Self> {
        if data.len() <= UDP_HEADER {
            return None;
        }
        let session = data.get_u32();
        let packet = data.get_u16();
        let index = data.get_u8();
        let count = data.get_u8();
        let (length, width) = varint::decode(&data)?;
        if !(1..=MAX_ADDRESS as u64).contains(&length)
            || index >= count
            || length as usize + width >= data.len()
        {
            return None;
        }
        data.advance(width);
        let address = data.split_to(length as usize);
        std::str::from_utf8(&address).ok()?;
        Some(Self {
            session,
            packet,
            index,
            count,
            address,
            payload: data,
        })
    }
}

struct Assembly {
    parts: Vec<Option<Bytes>>,
    received: usize,
    size: usize,
    expires: Instant,
}

pub(super) struct Reassembly<K> {
    pending: HashMap<K, Assembly>,
    capacity: usize,
    lifetime: Duration,
}

impl<K: Hash + Eq + Clone> Reassembly<K> {
    pub fn new(capacity: usize, lifetime: Duration) -> Self {
        Self {
            pending: HashMap::new(),
            capacity,
            lifetime,
        }
    }

    pub fn insert(&mut self, key: K, index: u8, count: u8, part: Bytes) -> Option<Bytes> {
        if index >= count || part.len() > MAX_PAYLOAD {
            return None;
        }
        if count == 1 {
            return Some(part);
        }
        let now = Instant::now();
        self.pending.retain(|_, assembly| assembly.expires > now);
        if self.pending.len() >= self.capacity
            && !self.pending.contains_key(&key)
            && let Some((oldest, _)) = self.pending.iter().min_by_key(|(_, a)| a.expires)
        {
            self.pending.remove(&oldest.clone());
        }
        let assembly = self.pending.entry(key.clone()).or_insert_with(|| Assembly {
            parts: vec![None; usize::from(count)],
            received: 0,
            size: 0,
            expires: now + self.lifetime,
        });
        if assembly.parts.len() != usize::from(count) || assembly.size + part.len() > MAX_PAYLOAD {
            self.pending.remove(&key);
            return None;
        }
        let slot = &mut assembly.parts[usize::from(index)];
        if slot.is_some() {
            return None;
        }
        assembly.size += part.len();
        *slot = Some(part);
        assembly.received += 1;
        if assembly.received != assembly.parts.len() {
            return None;
        }
        let assembly = self.pending.remove(&key)?;
        let mut data = BytesMut::with_capacity(assembly.size);
        for part in assembly.parts {
            data.extend_from_slice(&part?);
        }
        Some(data.freeze())
    }
}
