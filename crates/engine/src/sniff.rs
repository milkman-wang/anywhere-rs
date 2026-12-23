use std::time::Duration;

use anywhere_core::networking::dns::normalized_host;
use anywhere_quic::{ConnectionId, InitialPeek};
use tokio::time::{Instant, timeout_at};

use crate::socket::Inbound;

pub(crate) const LIMIT: usize = 8192;
pub(crate) const DEADLINE: Duration = Duration::from_millis(500);
// Protocols where the server speaks first wait this long for nothing.
const SILENCE: Duration = Duration::from_millis(200);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protocol {
    Tcp,
    Udp,
    Dns,
    Http,
    Tls,
    Quic,
    Stun,
    BitTorrent,
}

pub(crate) struct Detection {
    pub protocol: Protocol,
    pub host: Option<String>,
}

impl Detection {
    pub fn new(protocol: Protocol) -> Self {
        Self {
            protocol,
            host: None,
        }
    }
}

pub(crate) async fn tcp(stream: &Inbound, seed: &mut Vec<u8>) -> Detection {
    let start = Instant::now();
    let mut buffer = bytes::BytesMut::new();
    let mut limit = SILENCE;
    while let Ok(Ok(Some(bytes))) = timeout_at(start + limit, stream.receive(&mut buffer)).await {
        limit = DEADLINE;
        if seed.is_empty() {
            *seed = bytes.into();
        } else {
            seed.extend(bytes);
        }
        let probe = &seed[..seed.len().min(LIMIT)];
        if let Some(result) = inspect(probe) {
            return result;
        }
        if seed.len() >= LIMIT {
            break;
        }
    }
    Detection::new(Protocol::Tcp)
}

fn inspect(mut bytes: &[u8]) -> Option<Detection> {
    const PEER: &[u8] = b"\x13BitTorrent protocol";
    if bytes.starts_with(PEER) {
        return Some(Detection::new(Protocol::BitTorrent));
    }
    if PEER.starts_with(bytes) {
        return None;
    }
    if bytes.first() != Some(&0x16) {
        return http(bytes);
    }
    let mut hello = Vec::new();
    loop {
        let [kind, major, _, high, low] = take(&mut bytes)?;
        let len = usize::from(u16::from_be_bytes([high, low]));
        if kind != 22 || major != 3 || !(1..=LIMIT).contains(&len) {
            return Some(Detection::new(Protocol::Tcp));
        }
        hello.extend_from_slice(bytes.split_off(..len)?);
        if let Some(name) = client_hello(&hello) {
            return Some(Detection {
                protocol: Protocol::Tls,
                host: name,
            });
        }
    }
}

fn http(bytes: &[u8]) -> Option<Detection> {
    let methods: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
        b"TRACE ",
    ];
    if !methods
        .iter()
        .any(|method| method.starts_with(bytes) || bytes.starts_with(method))
    {
        return Some(Detection::new(Protocol::Tcp));
    }
    let end = bytes.windows(4).position(|window| window == b"\r\n\r\n")?;
    let mut lines = bytes[..end].split(|b| *b == b'\n');
    let request = lines.next()?;
    if !request.ends_with(b" HTTP/1.1\r") && !request.ends_with(b" HTTP/1.0\r") {
        return Some(Detection::new(Protocol::Tcp));
    }
    let mut result = Detection::new(Protocol::Http);
    for line in lines {
        if line
            .get(..5)
            .is_some_and(|start| start.eq_ignore_ascii_case(b"Host:"))
        {
            if result.host.is_some() {
                return Some(Detection::new(Protocol::Http));
            }
            let value = std::str::from_utf8(&line[5..]).unwrap_or_default().trim();
            let host = match value.rsplit_once(':') {
                Some((host, port)) if port.parse::<u16>().is_ok() => host,
                _ => value,
            };
            result.host = normalized_host(host);
        }
    }
    Some(result)
}

fn client_hello(data: &[u8]) -> Option<Option<String>> {
    let [kind, a, b, c] = *data.first_chunk()?;
    let size = u32::from_be_bytes([0, a, b, c]) as usize;
    if kind != 1 || size > LIMIT - 4 {
        return Some(None);
    }
    Some(server_name(data.get(4..4 + size)?))
}

fn take<const N: usize>(data: &mut &[u8]) -> Option<[u8; N]> {
    let (head, tail) = data.split_first_chunk()?;
    *data = tail;
    Some(*head)
}

fn vector<'a>(data: &mut &'a [u8], wide: bool) -> Option<&'a [u8]> {
    let len = if wide {
        usize::from(u16::from_be_bytes(take(data)?))
    } else {
        usize::from(*data.split_off_first()?)
    };
    data.split_off(..len)
}

fn server_name(mut body: &[u8]) -> Option<String> {
    body.split_off(..34)?;
    vector(&mut body, false)?;
    vector(&mut body, true)?;
    vector(&mut body, false)?;
    let mut extensions = vector(&mut body, true)?;
    while !extensions.is_empty() {
        let kind = u16::from_be_bytes(take(&mut extensions)?);
        let mut extension = vector(&mut extensions, true)?;
        if kind == 0 {
            let mut names = vector(&mut extension, true)?;
            while let Some(kind) = names.split_off_first() {
                let name = vector(&mut names, true)?;
                if *kind == 0 {
                    return normalized_host(std::str::from_utf8(name).ok()?);
                }
            }
        }
    }
    None
}

pub(crate) fn udp(payload: &[u8]) -> Protocol {
    if payload.len() >= 20
        && payload[0] & 0xc0 == 0
        && payload[4..8] == [0x21, 0x12, 0xa4, 0x42]
        && payload.len().is_multiple_of(4)
        && usize::from(u16::from_be_bytes([payload[2], payload[3]])) == payload.len() - 20
    {
        Protocol::Stun
    } else if InitialPeek::has_supported_long_header(payload) {
        Protocol::Quic
    } else if [&b"d1:ad2:id20:"[..], b"d1:rd2:id20:"]
        .iter()
        .any(|dht| payload.starts_with(dht))
    {
        Protocol::BitTorrent
    } else {
        Protocol::Udp
    }
}

#[derive(Default)]
pub(crate) struct QuicProbe {
    connection: Option<(u32, ConnectionId)>,
    fragments: Vec<(usize, Vec<u8>)>,
}

impl QuicProbe {
    pub fn feed(&mut self, packet: &[u8]) -> Option<Option<String>> {
        let Ok(peek) = InitialPeek::parse(packet) else {
            return Some(None);
        };
        let key = (peek.version, peek.destination_id);
        if self.connection.get_or_insert(key) != &key {
            return Some(None);
        }
        for fragment in peek.crypto_fragments {
            if fragment.offset + fragment.data.len() > LIMIT || self.fragments.len() >= 64 {
                return Some(None);
            }
            self.fragments.push((fragment.offset, fragment.data));
        }
        self.fragments.sort_by_key(|(offset, _)| *offset);
        let mut hello = Vec::new();
        for (offset, data) in &self.fragments {
            let overlap = hello.len().checked_sub(*offset)?.min(data.len());
            if hello[*offset..*offset + overlap] != data[..overlap] {
                return Some(None);
            }
            hello.extend_from_slice(&data[overlap..]);
        }
        client_hello(&hello)
    }
}
