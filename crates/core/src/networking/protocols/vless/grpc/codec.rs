use bytes::{Buf, BufMut, Bytes, BytesMut};

use super::{error, invalid};
use crate::{ProxyError, Result};

pub(super) const CHUNK: usize = 64 * 1024;
const MAX_MESSAGE: usize = 16 * 1024 * 1024;

pub(super) fn encode(data: &[u8], multi: bool) -> Bytes {
    let mut frame = BytesMut::with_capacity(data.len() + 16);
    frame.put_u8(0);
    frame.put_u32(0);
    for hunk in data.chunks(if multi { 8192 } else { CHUNK }) {
        frame.put_u8(10);
        let mut n = hunk.len();
        while n >= 128 {
            frame.put_u8(n as u8 | 128);
            n >>= 7;
        }
        frame.put_u8(n as u8);
        frame.extend_from_slice(hunk);
    }
    let length = (frame.len() - 5) as u32;
    frame[1..5].copy_from_slice(&length.to_be_bytes());
    frame.freeze()
}

pub(super) fn decode(buffer: &mut BytesMut, multi: bool) -> Result<Option<Bytes>> {
    while buffer.len() >= 5 {
        if buffer[0] != 0 {
            return Err(error(ProxyError::Unsupported {
                feature: "compressed messages".into(),
            }));
        }
        let length = (&buffer[1..5]).get_u32() as usize;
        if length > MAX_MESSAGE {
            return Err(invalid("gRPC frame buffer overflow"));
        }
        if buffer.len() < 5 + length {
            break;
        }
        buffer.advance(5);
        let payload = decode_hunk(buffer.split_to(length).freeze(), multi)?;
        if !payload.is_empty() {
            return Ok(Some(payload));
        }
    }
    Ok(None)
}

fn decode_hunk(mut message: Bytes, multi: bool) -> Result<Bytes> {
    let mut last = Bytes::new();
    let mut combined = BytesMut::new();
    while !message.is_empty() {
        let tag = varint(&mut message, "truncated protobuf tag")?;
        if !(8..=u64::from(u32::MAX)).contains(&tag) || (tag >> 3 == 1 && tag != 10) {
            return Err(invalid("invalid protobuf field"));
        }
        let count = match tag & 7 {
            0 => {
                varint(&mut message, "truncated varint field")?;
                continue;
            }
            1 => 8,
            2 => varint(&mut message, "truncated protobuf length")?,
            5 => 4,
            wire => {
                return Err(invalid(&format!("unknown protobuf wire type {wire}")));
            }
        };
        if count > message.len() as u64 {
            return Err(invalid(match tag & 7 {
                1 => "truncated fixed64 field",
                5 => "truncated fixed32 field",
                _ => "truncated protobuf value",
            }));
        }
        let field = message.split_to(count as usize);
        if tag == 10 {
            if multi && !last.is_empty() {
                combined.extend_from_slice(&last);
            }
            last = field;
        }
    }
    if combined.is_empty() {
        Ok(last)
    } else {
        combined.extend_from_slice(&last);
        Ok(combined.freeze())
    }
}

fn varint(data: &mut Bytes, truncated: &str) -> Result<u64> {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        if data.is_empty() {
            return Err(invalid(truncated));
        }
        let byte = data.get_u8();
        if shift == 63 && byte > 1 {
            break;
        }
        value |= u64::from(byte & 127) << shift;
        if byte < 128 {
            return Ok(value);
        }
    }
    Err(invalid(truncated))
}
