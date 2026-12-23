use std::net::{Ipv4Addr, Ipv6Addr};

pub const ATYP_IPV4: u8 = 1;
pub const ATYP_DOMAIN: u8 = 3;
pub const ATYP_IPV6: u8 = 4;

pub fn encode(host: &str, port: u16) -> Option<Vec<u8>> {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let mut header = Vec::with_capacity(4 + host.len());
    if let Ok(address) = host.parse::<Ipv4Addr>() {
        header.push(ATYP_IPV4);
        header.extend_from_slice(&address.octets());
    } else if let Ok(address) = bare.parse::<Ipv6Addr>() {
        header.push(ATYP_IPV6);
        header.extend_from_slice(&address.octets());
    } else {
        header.extend_from_slice(&[ATYP_DOMAIN, u8::try_from(host.len()).ok()?]);
        header.extend_from_slice(host.as_bytes());
    }
    header.extend_from_slice(&port.to_be_bytes());
    Some(header)
}

/// Splits data that starts with an address into its type, host bytes, port and the rest.
pub fn split(data: &[u8]) -> Option<(u8, &[u8], u16, &[u8])> {
    let (&kind, rest) = data.split_first()?;
    let (len, rest) = match kind {
        ATYP_IPV4 => (4, rest),
        ATYP_IPV6 => (16, rest),
        ATYP_DOMAIN => {
            let (&len, rest) = rest.split_first()?;
            (usize::from(len), rest)
        }
        _ => return None,
    };
    let (host, rest) = rest.split_at_checked(len)?;
    let (port, rest) = rest.split_first_chunk()?;
    Some((kind, host, u16::from_be_bytes(*port), rest))
}
