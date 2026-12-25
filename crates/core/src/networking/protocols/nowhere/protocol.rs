use std::net::IpAddr;

use bytes::{BufMut, Bytes, BytesMut};

use super::{error, invalid, violation};
use crate::crypto::digest::{HashAlgorithm::Sha256, digest, hkdf_expand, hkdf_extract, hmac};
use crate::networking::protocols::core::{ProxyRequest, socks_address};
use crate::{ProxyError, Result};

pub(super) const EXPORTER: &str = "EXPORTER-Nowhere-nw3-Auth";
pub(super) const MAX_PACKET: usize = u16::MAX as usize;
pub(super) const MAX_FLOW: u32 = 0x3fff_ffff;
pub(super) const CLOSE_OK: u64 = 0x100;

pub(super) fn auth(key: &str, quic: bool, exporter: &[u8]) -> Result<Bytes> {
    if key.is_empty() || exporter.len() != 32 {
        return Err(error(ProxyError::AuthenticationRejected {
            status: None,
            detail: Some("invalid authentication material".into()),
        }));
    }
    let salt = digest(Sha256, &[b"nowhere/nw3/auth-root"]);
    let root = hkdf_extract(Sha256, &salt, key.as_bytes());
    let mut auth = [0; 32];
    hkdf_expand(Sha256, &root, b"vector-authentication", &mut auth);
    let tag = hmac(Sha256, &auth, &[&[if quic { 2 } else { 1 }], exporter]);
    Ok(Bytes::copy_from_slice(&tag[..16]))
}

pub(super) struct Request {
    pub target: Target,
    pub udp: bool,
    pub initial: Option<Bytes>,
}

impl Request {
    pub fn new(request: ProxyRequest<'_>) -> Result<Self> {
        let (host, port) = request.destination();
        let target = Target::new(host, port)?;
        let (udp, initial) = match request {
            ProxyRequest::Tcp { initial_data, .. } => (false, initial_data),
            ProxyRequest::Udp { .. } => (true, None),
        };
        Ok(Self {
            target,
            udp,
            initial,
        })
    }

    pub fn frame(&self, auth: &[u8]) -> Bytes {
        let mut frame = BytesMut::with_capacity(auth.len() + 1 + self.target.0.len());
        frame.extend_from_slice(auth);
        frame.put_u8(self.udp.into());
        if !self.udp {
            frame.extend_from_slice(&self.target.0);
        }
        frame.freeze()
    }
}

pub(super) struct Target(Bytes);

fn valid_name(host: &[u8]) -> bool {
    host.len() <= 253
        && host.split(|&b| b == b'.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with(b"-")
                && !label.ends_with(b"-")
                && label
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        })
}

impl Target {
    fn new(host: &str, port: u16) -> Result<Self> {
        let host = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        let normalized;
        let host = if host.parse::<IpAddr>().is_ok() {
            host
        } else {
            normalized = if host.is_ascii() {
                host.to_ascii_lowercase()
            } else {
                idna::domain_to_ascii_strict(host)
                    .map_err(|_| invalid("target is not valid IDNA"))?
            };
            if normalized.is_empty() || normalized.len() > 253 {
                return Err(violation(&format!(
                    "invalid target length ({})",
                    normalized.len()
                )));
            }
            if !valid_name(normalized.as_bytes()) {
                return Err(invalid("invalid DNS target"));
            }
            &normalized
        };
        if port == 0 {
            return Err(invalid("invalid zero target port"));
        }
        Ok(Self(
            socks_address::encode(host, port)
                .ok_or_else(|| invalid("invalid target"))?
                .into(),
        ))
    }

    pub fn encode(&self, data: Bytes) -> Option<Bytes> {
        let length = self.0.len() + data.len();
        if length > MAX_PACKET {
            return None;
        }
        let mut frame = BytesMut::with_capacity(length);
        frame.extend_from_slice(&self.0);
        frame.extend_from_slice(&data);
        Some(frame.freeze())
    }

    pub fn decode(&self, data: Bytes) -> Option<Bytes> {
        let size = match *data.first()? {
            1 => 7,
            4 => 19,
            3 => {
                let len = usize::from(*data.get(1)?);
                if !valid_name(data.get(2..2 + len)?) {
                    return None;
                }
                4 + len
            }
            _ => return None,
        };
        let source = data.get(..size)?;
        let accepts = if self.0[0] == 3 {
            source[size - 2..] == self.0[self.0.len() - 2..]
                && (source[0] != 3
                    || source[2..size - 2].eq_ignore_ascii_case(&self.0[2..self.0.len() - 2]))
        } else {
            source == self.0.as_ref()
        };
        accepts.then(|| data.slice(size..))
    }
}

pub(super) fn ready(mut data: Bytes) -> Result<Bytes> {
    match data.first() {
        Some(0) => Ok(data.split_off(1)),
        Some(&code @ 1..=4) => Err(error(ProxyError::FlowRejected { code })),
        _ => Err(violation("invalid flow result")),
    }
}

pub(super) fn flow_id(stream: u64) -> Result<u32> {
    if stream & 3 != 0 {
        return Err(violation("invalid business stream direction"));
    }
    let flow = (stream >> 2) + 1;
    if flow > u64::from(MAX_FLOW) {
        return Err(error(ProxyError::StreamIdsExhausted));
    }
    Ok(flow as u32)
}

pub(super) fn fragments(flow: u32, packet: u32, data: &[u8], max: usize) -> Result<Vec<Bytes>> {
    if !(1..=MAX_FLOW).contains(&flow) {
        return Err(violation("invalid flow ID"));
    }
    if data.len() > MAX_PACKET {
        return Err(error(ProxyError::PacketTooLarge));
    }
    if data.len() + 4 <= max {
        let mut frame = BytesMut::with_capacity(data.len() + 4);
        frame.put_u32(flow);
        frame.extend_from_slice(data);
        return Ok(vec![frame.freeze()]);
    }
    if max <= 12 || packet == 0 {
        return Err(error(ProxyError::DatagramTooLarge {
            max_frame: max,
            header_size: 12,
        }));
    }
    let count = u8::try_from(data.len().div_ceil(max - 12))
        .map_err(|_| error(ProxyError::PacketTooLarge))?;
    Ok(data
        .chunks(max - 12)
        .enumerate()
        .map(|(index, chunk)| {
            let mut frame = BytesMut::with_capacity(chunk.len() + 12);
            frame.put_u32(0x4000_0000 | flow);
            frame.put_u32(packet);
            frame.put_u8(index as u8);
            frame.put_u8(count);
            frame.put_u16(data.len() as u16);
            frame.extend_from_slice(chunk);
            frame.freeze()
        })
        .collect())
}
