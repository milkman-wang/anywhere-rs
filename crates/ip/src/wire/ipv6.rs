use std::net::Ipv6Addr;

use super::{HOP_LIMIT, read_u16, write_u16};

pub(crate) const HEADER_LEN: usize = 40;
pub(crate) const MINIMUM_MTU: usize = 1280;

const HOP_BY_HOP: u8 = 0;
const ROUTING: u8 = 43;
pub(crate) const FRAGMENT: u8 = 44;
pub(crate) const FRAGMENT_HEADER_LEN: usize = 8;
const DESTINATION_OPTIONS: u8 = 60;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Ipv6Header {
    pub(crate) payload_len: usize,
    pub(crate) next_header: u8,
    pub(crate) hop_limit: u8,
    pub(crate) source: Ipv6Addr,
    pub(crate) destination: Ipv6Addr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PayloadLocation {
    Found {
        next_header: u8,
        offset: usize,
        next_header_field_offset: usize,
    },
    Fragment {
        next_header: u8,
        identification: u32,
        fragment_offset: usize,
        more: bool,
        offset: usize,
    },
    Dropped,
    ParameterProblem {
        code: u8,
        pointer: u32,
    },
}

impl Ipv6Header {
    pub(crate) fn new(
        payload_len: usize,
        next_header: u8,
        source: Ipv6Addr,
        destination: Ipv6Addr,
    ) -> Self {
        Self {
            payload_len,
            next_header,
            hop_limit: HOP_LIMIT,
            source,
            destination,
        }
    }

    pub(crate) fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < HEADER_LEN || bytes[0] >> 4 != 6 {
            return None;
        }
        let payload_len = usize::from(read_u16(bytes, 4));
        if payload_len > bytes.len() - HEADER_LEN {
            return None;
        }
        Some(Self {
            payload_len,
            next_header: bytes[6],
            hop_limit: bytes[7],
            source: address(&bytes[8..24]),
            destination: address(&bytes[24..40]),
        })
    }

    pub(crate) fn total_len(&self) -> usize {
        HEADER_LEN + self.payload_len
    }

    pub(crate) fn write(&self, bytes: &mut [u8]) {
        let header = &mut bytes[..HEADER_LEN];
        header[..4].copy_from_slice(&[0x60, 0, 0, 0]);
        write_u16(header, 4, self.payload_len as u16);
        header[6] = self.next_header;
        header[7] = self.hop_limit;
        header[8..24].copy_from_slice(&self.source.octets());
        header[24..40].copy_from_slice(&self.destination.octets());
    }

    pub(crate) fn locate_payload(&self, packet: &[u8]) -> PayloadLocation {
        let mut next_header = self.next_header;
        let mut next_header_field_offset = 6;
        let mut offset = HEADER_LEN;
        loop {
            match next_header {
                HOP_BY_HOP | DESTINATION_OPTIONS => {
                    let Some(end) = extension_end(packet, offset) else {
                        return PayloadLocation::Dropped;
                    };
                    let mut option = offset + 2;
                    while option < end {
                        let kind = packet[option];
                        if kind == 0 {
                            option += 1;
                            continue;
                        }
                        if option + 1 >= end {
                            return PayloadLocation::Dropped;
                        }
                        match kind {
                            1 | 5 | 194 => {}
                            201 if next_header == DESTINATION_OPTIONS => {}
                            _ => match kind >> 6 {
                                0 => {}
                                1 => return PayloadLocation::Dropped,
                                _ => {
                                    return PayloadLocation::ParameterProblem {
                                        code: 2,
                                        pointer: option as u32,
                                    };
                                }
                            },
                        }
                        option += 2 + usize::from(packet[option + 1]);
                    }
                    next_header = packet[offset];
                    next_header_field_offset = offset;
                    offset = end;
                }
                ROUTING => {
                    let Some(end) = extension_end(packet, offset) else {
                        return PayloadLocation::Dropped;
                    };
                    if packet[offset + 3] != 0 {
                        if packet[offset + 1] & 1 != 0 {
                            return PayloadLocation::ParameterProblem {
                                code: 0,
                                pointer: (offset + 1) as u32,
                            };
                        }
                        if !matches!(packet[offset + 2], 2 | 3) {
                            return PayloadLocation::ParameterProblem {
                                code: 0,
                                pointer: (offset + 2) as u32,
                            };
                        }
                    }
                    next_header = packet[offset];
                    next_header_field_offset = offset;
                    offset = end;
                }
                FRAGMENT => {
                    if packet.len() - offset < FRAGMENT_HEADER_LEN {
                        return PayloadLocation::Dropped;
                    }
                    let fragment_field = read_u16(packet, offset + 2);
                    if fragment_field & 1 != 0 && self.payload_len & 7 != 0 {
                        return PayloadLocation::ParameterProblem {
                            code: 0,
                            pointer: 4,
                        };
                    }
                    if fragment_field & 0xFFF9 != 0 {
                        return PayloadLocation::Fragment {
                            next_header: packet[offset],
                            identification: u32::from(read_u16(packet, offset + 4)) << 16
                                | u32::from(read_u16(packet, offset + 6)),
                            fragment_offset: usize::from(fragment_field & 0xFFF8),
                            more: fragment_field & 1 != 0,
                            offset: offset + FRAGMENT_HEADER_LEN,
                        };
                    }
                    next_header = packet[offset];
                    next_header_field_offset = offset;
                    offset += FRAGMENT_HEADER_LEN;
                }
                _ => {
                    return PayloadLocation::Found {
                        next_header,
                        offset,
                        next_header_field_offset,
                    };
                }
            }
            if next_header == HOP_BY_HOP {
                return PayloadLocation::ParameterProblem {
                    code: 1,
                    pointer: next_header_field_offset as u32,
                };
            }
        }
    }
}

fn address(bytes: &[u8]) -> Ipv6Addr {
    let mut octets = [0u8; 16];
    octets.copy_from_slice(bytes);
    Ipv6Addr::from(octets)
}

fn extension_end(packet: &[u8], offset: usize) -> Option<usize> {
    if packet.len() - offset < 8 {
        return None;
    }
    let header_len = 8 * (1 + usize::from(packet[offset + 1]));
    (header_len <= packet.len() - offset).then_some(offset + header_len)
}
