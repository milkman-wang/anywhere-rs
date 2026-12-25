use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use super::{failed, malformed, normalized_host, valid_label};
use crate::Result;

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_HTTPS: u16 = 65;
const TYPE_CNAME: u16 = 5;
const TYPE_OPT: u16 = 41;
const CLASS_IN: u16 = 1;
const HEADER: usize = 12;
const UDP_PAYLOAD: u16 = 1232;

pub fn build_query(domain: &str, qtype: u16, id: u16) -> Result<Vec<u8>> {
    let name = normalized_host(domain).ok_or_else(|| failed(domain, "name not encodable"))?;
    let mut packet = Vec::with_capacity(name.len() + 32);
    for field in [id, 0x0100, 1, 0, 0, u16::from(qtype == TYPE_HTTPS)] {
        packet.extend(field.to_be_bytes());
    }
    for label in name.split('.') {
        packet.push(label.len() as u8);
        packet.extend(label.as_bytes());
    }
    packet.push(0);
    packet.extend(qtype.to_be_bytes());
    packet.extend(CLASS_IN.to_be_bytes());
    if qtype == TYPE_HTTPS {
        packet.push(0);
        packet.extend(TYPE_OPT.to_be_bytes());
        packet.extend(UDP_PAYLOAD.to_be_bytes());
        packet.extend([0; 6]);
    }
    Ok(packet)
}

struct Reader<'a> {
    packet: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let bytes = self
            .packet
            .get(self.pos..self.pos + count)
            .ok_or_else(malformed)?;
        self.pos += count;
        Ok(bytes)
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn name(&mut self, compressed: bool) -> Result<String> {
        let mut result = String::new();
        let mut resume = None;
        let mut limit = self.pos;
        let mut jumps = 0;
        loop {
            let len = self.take(1)?[0];
            if len == 0 {
                self.pos = resume.unwrap_or(self.pos);
                return Ok(result);
            }
            if compressed && len & 0xc0 == 0xc0 {
                let target = usize::from(u16::from_be_bytes([len & 0x3f, self.take(1)?[0]]));
                if !(HEADER..limit).contains(&target) || jumps >= 32 {
                    return Err(malformed());
                }
                resume.get_or_insert(self.pos);
                self.pos = target;
                limit = target;
                jumps += 1;
                continue;
            }
            let label = self.take(usize::from(len))?;
            if !valid_label(label) {
                return Err(malformed());
            }
            if !result.is_empty() {
                result.push('.');
            }
            if result.len() + label.len() > 253 {
                return Err(malformed());
            }
            result.extend(label.iter().map(|b| char::from(b.to_ascii_lowercase())));
        }
    }

    fn record(&mut self) -> Result<Record<'a>> {
        let owner = self.name(true)?;
        let kind = self.u16()?;
        let class = self.u16()?;
        let ttl = u32::from_be_bytes(self.take(4)?.try_into().unwrap());
        let length = self.u16()?;
        let start = self.pos;
        let data = self.take(usize::from(length))?;
        Ok(Record {
            owner,
            kind,
            class,
            ttl,
            start,
            data,
        })
    }
}

struct Record<'a> {
    owner: String,
    kind: u16,
    class: u16,
    ttl: u32,
    start: usize,
    data: &'a [u8],
}

#[derive(Debug)]
pub struct DnsQuestion<'a> {
    pub id: u16,
    pub domain: String,
    pub qtype: u16,
    question: &'a [u8],
    limit: usize,
}

impl<'a> DnsQuestion<'a> {
    pub fn parse(packet: &'a [u8]) -> Result<Self> {
        let mut reader = Reader { packet, pos: 0 };
        let id = reader.u16()?;
        let flags = reader.u16()?;
        if flags & !0x0130 != 0 || reader.u16()? != 1 || reader.u16()? != 0 || reader.u16()? != 0 {
            return Err(malformed());
        }
        let extra = reader.u16()?;
        let domain = reader.name(false)?;
        let qtype = reader.u16()?;
        if domain.is_empty() || reader.u16()? != CLASS_IN {
            return Err(malformed());
        }
        let question = &packet[..reader.pos];
        let mut limit = 512;
        for _ in 0..extra {
            let record = reader.record()?;
            if record.kind == TYPE_OPT && record.owner.is_empty() {
                limit = usize::from(record.class.clamp(512, UDP_PAYLOAD));
            }
        }
        if reader.pos != packet.len() {
            return Err(malformed());
        }
        Ok(Self {
            id,
            domain,
            qtype,
            question,
            limit,
        })
    }

    pub fn answer(&self, addresses: &[IpAddr], ttl: u32) -> Vec<u8> {
        let mut packet = self.question.to_vec();
        packet[2] = 0x80 | (packet[2] & 1);
        packet[3] = 0x80;
        packet[10..12].fill(0);
        let mut count = 0u16;
        for ip in addresses {
            let size = match (ip, self.qtype) {
                (IpAddr::V4(_), TYPE_A) => 4u16,
                (IpAddr::V6(_), TYPE_AAAA) => 16,
                _ => continue,
            };
            if packet.len() + 12 + usize::from(size) > self.limit {
                packet[2] |= 2;
                break;
            }
            packet.extend([0xc0, 0x0c]);
            packet.extend(self.qtype.to_be_bytes());
            packet.extend(CLASS_IN.to_be_bytes());
            packet.extend(ttl.to_be_bytes());
            packet.extend(size.to_be_bytes());
            match ip {
                IpAddr::V4(ip) => packet.extend(ip.octets()),
                IpAddr::V6(ip) => packet.extend(ip.octets()),
            }
            count += 1;
        }
        packet[6..8].copy_from_slice(&count.to_be_bytes());
        packet
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsAnswer {
    pub addresses: Vec<IpAddr>,
    pub ech_config_list: Option<Vec<u8>>,
    pub ttl: u32,
}

pub fn parse_response(packet: &[u8], query: &DnsQuestion<'_>) -> Result<DnsAnswer> {
    let mut reader = Reader { packet, pos: 0 };
    let id = reader.u16()?;
    let flags = reader.u16()?;
    if id != query.id || flags & 0xfa40 != 0x8000 || reader.u16()? != 1 {
        return Err(malformed());
    }
    let count = reader.u16()?;
    let authority = reader.u16()?;
    let extra = reader.u16()?;
    if reader.name(false)? != query.domain
        || reader.u16()? != query.qtype
        || reader.u16()? != CLASS_IN
    {
        return Err(malformed());
    }
    if flags & 15 != 0 {
        return Err(failed(
            &query.domain,
            format!("DNS response code {}", flags & 15),
        ));
    }
    let mut aliases = HashMap::new();
    let mut records = Vec::new();
    for _ in 0..count {
        let record = reader.record()?;
        if record.class != CLASS_IN {
            continue;
        }
        if record.kind == TYPE_CNAME {
            let mut cname = Reader {
                packet,
                pos: record.start,
            };
            let target = cname.name(true)?;
            if cname.pos != reader.pos
                || target.is_empty()
                || aliases.insert(record.owner, (target, record.ttl)).is_some()
            {
                return Err(malformed());
            }
        } else if record.kind == query.qtype {
            records.push(record);
        }
    }
    for _ in 0..usize::from(authority) + usize::from(extra) {
        reader.record()?;
    }
    if reader.pos != packet.len() {
        return Err(malformed());
    }
    let mut ttl = u32::MAX;
    let mut name = query.domain.as_str();
    let mut seen = HashSet::new();
    while let Some((target, lifetime)) = aliases.get(name) {
        if !seen.insert(name) {
            return Err(malformed());
        }
        ttl = ttl.min(*lifetime);
        name = target;
    }
    let mut addresses = Vec::new();
    let mut ech_config_list = None;
    for record in records.into_iter().filter(|rr| rr.owner == name) {
        ttl = ttl.min(record.ttl);
        match record.kind {
            TYPE_A => addresses.push(IpAddr::from(
                <[u8; 4]>::try_from(record.data).map_err(|_| malformed())?,
            )),
            TYPE_AAAA => addresses.push(IpAddr::from(
                <[u8; 16]>::try_from(record.data).map_err(|_| malformed())?,
            )),
            TYPE_HTTPS if ech_config_list.is_none() => ech_config_list = parse_ech(record.data)?,
            _ => {}
        }
    }
    if addresses.is_empty() && ech_config_list.is_none() {
        ttl = 0;
    }
    Ok(DnsAnswer {
        addresses,
        ech_config_list,
        ttl,
    })
}

fn parse_ech(packet: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut reader = Reader { packet, pos: 0 };
    let priority = reader.u16()?;
    reader.name(false)?;
    let mut config = None;
    let mut previous = None;
    while reader.pos < packet.len() {
        let key = reader.u16()?;
        if previous.is_some_and(|last| last >= key) {
            return Err(malformed());
        }
        previous = Some(key);
        let size = reader.u16()?;
        let value = reader.take(usize::from(size))?;
        if key == 5 && !value.is_empty() && priority != 0 {
            config = Some(value.to_vec());
        }
    }
    Ok(config)
}
