use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bytes::{Buf, BufMut, Bytes, BytesMut};

use super::{error, invalid};
use crate::{ProxyError, Result};

const DATA: u8 = 1;
const ERROR: u8 = 2;
const MAX_METADATA: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    New = 1,
    Keep = 2,
    End = 3,
    KeepAlive = 4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Network {
    Tcp = 1,
    Udp = 2,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub network: Network,
    pub port: u16,
    address: Bytes,
}

impl Target {
    pub fn new(network: Network, host: &str, port: u16) -> Result<Self> {
        let bare = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        if host.len() > 255 {
            return Err(invalid("destination host exceeds 255 bytes"));
        }
        if bare.is_empty() || port == 0 {
            return Err(invalid("invalid mux destination"));
        }
        let mut address = BytesMut::with_capacity(host.len() + 2);
        match bare.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => {
                address.put_u8(1);
                address.extend_from_slice(&ip.octets());
            }
            Ok(IpAddr::V6(ip)) => {
                address.put_u8(3);
                address.extend_from_slice(&ip.octets());
            }
            Err(_) => {
                address.put_u8(2);
                address.put_u8(host.len() as u8);
                address.extend_from_slice(host.as_bytes());
            }
        }
        Ok(Self {
            network,
            port,
            address: address.freeze(),
        })
    }

    pub fn host(&self) -> String {
        match self.address[0] {
            1 => Ipv4Addr::from((&self.address[1..]).get_u32()).to_string(),
            3 => Ipv6Addr::from((&self.address[1..]).get_u128()).to_string(),
            _ => String::from_utf8_lossy(&self.address[2..]).into_owned(),
        }
    }

    fn decode(input: &mut Bytes) -> Result<Self> {
        if input.len() < 4 {
            return Err(invalid("truncated mux destination"));
        }
        let network = match input.get_u8() {
            1 => Network::Tcp,
            2 => Network::Udp,
            _ => return Err(invalid("invalid mux network")),
        };
        let port = input.get_u16();
        let length = match input[0] {
            1 => 5,
            3 => 17,
            2 if input.len() >= 2 && input[1] != 0 => 2 + usize::from(input[1]),
            _ => return Err(invalid("invalid mux address")),
        };
        if input.len() < length || port == 0 {
            return Err(invalid("invalid mux destination"));
        }
        let address = input.split_to(length);
        if address[0] == 2 && str::from_utf8(&address[2..]).is_err() {
            return Err(invalid("invalid mux hostname"));
        }
        Ok(Self {
            network,
            port,
            address,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub session_id: u16,
    pub status: Status,
    pub error: bool,
    pub target: Option<Target>,
    pub global_id: Option<[u8; 8]>,
    pub payload: Option<Bytes>,
}

impl Frame {
    pub fn new(session_id: u16, status: Status) -> Self {
        Self {
            session_id,
            status,
            error: false,
            target: None,
            global_id: None,
            payload: None,
        }
    }

    pub fn encode(&self) -> Result<Bytes> {
        let udp = self
            .target
            .as_ref()
            .is_some_and(|target| target.network == Network::Udp);
        match self.status {
            Status::New if self.target.is_some() => {}
            Status::Keep if udp => {}
            Status::Keep | Status::End | Status::KeepAlive if self.target.is_none() => {}
            _ => return Err(invalid("invalid mux frame target")),
        }
        if self.global_id.is_some()
            && !(udp && self.status == Status::New && self.payload.is_some())
        {
            return Err(invalid("XUDP ID requires a new UDP packet"));
        }
        if self.target.as_ref().is_some_and(|target| target.port == 0) {
            return Err(invalid("invalid mux destination port"));
        }
        let metadata = 4
            + self.target.as_ref().map_or(0, |t| 3 + t.address.len())
            + self.global_id.map_or(0, |_| 8);
        let length = u16::try_from(self.payload.as_ref().map_or(0, Bytes::len))
            .map_err(|_| error(ProxyError::PacketTooLarge))?;
        let mut packet = BytesMut::with_capacity(4 + metadata + usize::from(length));
        packet.put_u16(metadata as u16);
        packet.put_u16(self.session_id);
        packet.put_u8(self.status as u8);
        let data = if self.payload.is_some() { DATA } else { 0 };
        packet.put_u8(if self.error { data | ERROR } else { data });
        if let Some(target) = &self.target {
            packet.put_u8(target.network as u8);
            packet.put_u16(target.port);
            packet.extend_from_slice(&target.address);
        }
        if let Some(id) = self.global_id {
            packet.extend_from_slice(&id);
        }
        if let Some(payload) = &self.payload {
            packet.put_u16(length);
            packet.extend_from_slice(payload);
        }
        Ok(packet.freeze())
    }

    pub fn decode(input: &mut BytesMut) -> Result<Option<Self>> {
        let Some(&head) = input.first_chunk::<2>() else {
            return Ok(None);
        };
        let length = usize::from(u16::from_be_bytes(head));
        if !(4..=MAX_METADATA).contains(&length) {
            return Err(invalid("invalid mux metadata length"));
        }
        let end = length + 2;
        if input.len() < end {
            return Ok(None);
        }
        let status = match input[4] {
            1 => Status::New,
            2 => Status::Keep,
            3 => Status::End,
            4 => Status::KeepAlive,
            _ => return Err(invalid("invalid mux status")),
        };
        let options = input[5];
        let data_len = if options & DATA == 0 {
            None
        } else {
            let Some(&header) = input[end..].first_chunk::<2>() else {
                return Ok(None);
            };
            let size = usize::from(u16::from_be_bytes(header));
            if input.len() < end + 2 + size {
                return Ok(None);
            }
            Some(size)
        };
        let mut metadata = input.split_to(end).freeze();
        metadata.advance(2);
        let session_id = metadata.get_u16();
        metadata.advance(2);
        let target = if status == Status::New
            || (status == Status::Keep && metadata.first() == Some(&(Network::Udp as u8)))
        {
            Some(Target::decode(&mut metadata)?)
        } else {
            None
        };
        let global_id = if status == Status::New
            && data_len.is_some()
            && target.as_ref().is_some_and(|t| t.network == Network::Udp)
        {
            metadata.first_chunk::<8>().copied()
        } else {
            None
        };
        let payload = data_len.map(|size| {
            input.advance(2);
            input.split_to(size).freeze()
        });
        Ok(Some(Self {
            session_id,
            status,
            error: options & ERROR != 0,
            target,
            global_id,
            payload,
        }))
    }
}
