use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::{
    packet::OutboundPacket,
    reassembly::{Fragment, Key},
    tcp::{ConnectionKey, ConnectionMap},
    udp::InboundDatagram,
    wire::{
        HOP_LIMIT,
        icmp::{self, Message},
        ipv4::{self, Ipv4Header},
        ipv6::{self, Ipv6Header, PayloadLocation},
        protocol,
        tcp::{self, TcpHeader},
        udp::{self, UdpHeader},
    },
};

#[derive(Clone, Copy, Debug)]
pub(crate) struct InboundSegment<'a> {
    pub(crate) key: ConnectionKey,
    pub(crate) header: TcpHeader,
    pub(crate) options: &'a [u8],
    pub(crate) payload: &'a [u8],
    pub(crate) storage: Option<&'a bytes::Bytes>,
}

#[derive(Debug)]
pub(crate) enum Decoded<'a> {
    Segment(InboundSegment<'a>),
    Datagram(InboundDatagram),
    Fragment(Fragment<'a>),
    Reply(OutboundPacket),
    Dropped,
}

pub(crate) fn decode(packet: &[u8]) -> Decoded<'_> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => decode_v4(packet),
        Some(6) => decode_v6(packet),
        _ => Decoded::Dropped,
    }
}

fn decode_v4(packet: &[u8]) -> Decoded<'_> {
    let Some(header) = Ipv4Header::parse(packet) else {
        return Decoded::Dropped;
    };
    if header.has_options() || !is_routable(header.source) || !is_routable(header.destination) {
        return Decoded::Dropped;
    }
    let datagram = &packet[..header.total_len];
    let payload = &datagram[ipv4::HEADER_LEN..];
    let source = IpAddr::V4(header.source);
    let destination = IpAddr::V4(header.destination);
    if header.is_fragment() {
        return Decoded::Fragment(Fragment {
            key: Key {
                source,
                destination,
                identification: header.identification.into(),
                protocol: header.protocol,
            },
            next_header: header.protocol,
            offset: usize::from(header.fragment_field & 0x1FFF) * 8,
            more: header.fragment_field & 0x2000 != 0,
            payload,
        });
    }
    match header.protocol {
        protocol::TCP => segment(payload, source, destination),
        protocol::UDP => self::datagram(datagram, ipv4::HEADER_LEN, source, destination),
        protocol::ICMP => echo_reply_v4(datagram, &header),
        _ => Decoded::Reply(
            Message {
                kind: icmp::v4::UNREACHABLE,
                code: icmp::v4::PROTOCOL_UNREACHABLE,
                parameter: 0,
            }
            .error_v4(datagram, header.destination, header.source),
        ),
    }
}

fn decode_v6(packet: &[u8]) -> Decoded<'_> {
    let Some(header) = Ipv6Header::parse(packet) else {
        return Decoded::Dropped;
    };
    if header.source.is_unspecified()
        || header.source.is_multicast()
        || is_ipv4_mapped(header.source)
        || header.destination.is_multicast()
        || is_ipv4_mapped(header.destination)
    {
        return Decoded::Dropped;
    }
    let datagram = &packet[..header.total_len()];
    let parameter_problem = |code: u8, pointer: u32| {
        Decoded::Reply(
            Message {
                kind: icmp::v6::PARAMETER_PROBLEM,
                code,
                parameter: pointer,
            }
            .error_v6(datagram, header.destination, header.source),
        )
    };
    match header.locate_payload(datagram) {
        PayloadLocation::Dropped => Decoded::Dropped,
        PayloadLocation::Fragment {
            next_header,
            identification,
            fragment_offset,
            more,
            offset,
        } => Decoded::Fragment(Fragment {
            key: Key {
                source: header.source.into(),
                destination: header.destination.into(),
                identification,
                protocol: 0,
            },
            next_header,
            offset: fragment_offset,
            more,
            payload: &datagram[offset..],
        }),
        PayloadLocation::ParameterProblem { code, pointer } => parameter_problem(code, pointer),
        PayloadLocation::Found {
            next_header,
            offset,
            next_header_field_offset,
        } => {
            let source = IpAddr::V6(header.source);
            let destination = IpAddr::V6(header.destination);
            match next_header {
                protocol::TCP => segment(&datagram[offset..], source, destination),
                protocol::UDP => self::datagram(datagram, offset, source, destination),
                protocol::ICMPV6 => echo_reply_v6(&datagram[offset..], &header),
                protocol::NO_NEXT_HEADER => Decoded::Dropped,
                _ => parameter_problem(
                    icmp::v6::UNRECOGNIZED_NEXT_HEADER,
                    next_header_field_offset as u32,
                ),
            }
        }
    }
}

fn is_routable(address: Ipv4Addr) -> bool {
    !address.is_unspecified()
        && !address.is_broadcast()
        && !address.is_multicast()
        && !address.is_loopback()
}

fn is_ipv4_mapped(address: Ipv6Addr) -> bool {
    address.to_ipv4_mapped().is_some()
}

fn segment(bytes: &[u8], source: IpAddr, destination: IpAddr) -> Decoded<'_> {
    let Some(header) = TcpHeader::parse(bytes) else {
        return Decoded::Dropped;
    };
    Decoded::Segment(InboundSegment {
        key: ConnectionKey::new(
            SocketAddr::new(source, header.source_port),
            SocketAddr::new(destination, header.destination_port),
        ),
        header,
        options: &bytes[tcp::HEADER_LEN..header.data_offset],
        payload: &bytes[header.data_offset..],
        storage: None,
    })
}

fn datagram(packet: &[u8], offset: usize, source: IpAddr, destination: IpAddr) -> Decoded<'_> {
    let Some(header) = UdpHeader::parse(&packet[offset..]) else {
        return Decoded::Dropped;
    };
    Decoded::Datagram(InboundDatagram::new(
        SocketAddr::new(source, header.source_port),
        SocketAddr::new(destination, header.destination_port),
        packet,
        offset + udp::HEADER_LEN..offset + header.total_len,
    ))
}

fn echo_reply_v4<'a>(datagram: &[u8], header: &Ipv4Header) -> Decoded<'a> {
    let message = &datagram[ipv4::HEADER_LEN..];
    if message.len() < icmp::HEADER_LEN || message[0] != icmp::v4::ECHO_REQUEST {
        return Decoded::Dropped;
    }
    Decoded::Reply(OutboundPacket::build(datagram.len(), |reply| {
        reply.copy_from_slice(datagram);
        Ipv4Header {
            source: header.destination,
            destination: header.source,
            time_to_live: HOP_LIMIT,
            ..*header
        }
        .write(reply);
        reply[ipv4::HEADER_LEN] = icmp::v4::ECHO_REPLY;
        icmp::store_checksum(reply, ipv4::HEADER_LEN, 0);
    }))
}

fn echo_reply_v6<'a>(message: &[u8], header: &Ipv6Header) -> Decoded<'a> {
    if message.len() < icmp::HEADER_LEN || message[0] != icmp::v6::ECHO_REQUEST {
        return Decoded::Dropped;
    }
    Decoded::Reply(OutboundPacket::build(
        ipv6::HEADER_LEN + message.len(),
        |reply| {
            Ipv6Header::new(
                message.len(),
                protocol::ICMPV6,
                header.destination,
                header.source,
            )
            .write(reply);
            reply[ipv6::HEADER_LEN..].copy_from_slice(message);
            reply[ipv6::HEADER_LEN] = icmp::v6::ECHO_REPLY;
            icmp::store_checksum_v6(reply, header.destination, header.source);
        },
    ))
}

#[derive(Debug, Default)]
pub(crate) struct InboundBatch<'a> {
    pub(crate) replies: Vec<OutboundPacket>,
    pub(crate) datagrams: Vec<InboundDatagram>,
    pub(crate) groups: Vec<Vec<InboundSegment<'a>>>,
    index: ConnectionMap<usize>,
}

impl<'a> InboundBatch<'a> {
    const LINEAR_GROUP_LIMIT: usize = 8;

    pub(crate) fn push(&mut self, decoded: Decoded<'a>) {
        match decoded {
            Decoded::Segment(segment) => self.add(segment),
            Decoded::Datagram(datagram) => self.datagrams.push(datagram),
            Decoded::Reply(reply) => self.replies.push(reply),
            Decoded::Fragment(_) | Decoded::Dropped => {}
        }
    }

    fn add(&mut self, segment: InboundSegment<'a>) {
        if let Some(last) = self.groups.last_mut()
            && last[0].key == segment.key
        {
            last.push(segment);
        } else if let Some(existing) = self.group(&segment.key) {
            self.groups[existing].push(segment);
        } else {
            if self.groups.len() >= Self::LINEAR_GROUP_LIMIT {
                if self.index.is_empty() {
                    self.index.extend(
                        self.groups
                            .iter()
                            .enumerate()
                            .map(|(position, group)| (group[0].key, position)),
                    );
                }
                self.index.insert(segment.key, self.groups.len());
            }
            self.groups.push(vec![segment]);
        }
    }

    fn group(&self, key: &ConnectionKey) -> Option<usize> {
        if self.groups.len() > Self::LINEAR_GROUP_LIMIT {
            self.index.get(key).copied()
        } else {
            self.groups.iter().position(|group| group[0].key == *key)
        }
    }
}
