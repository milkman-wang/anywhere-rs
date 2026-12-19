use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use crate::{
    checksum,
    packet::OutboundPacket,
    wire::{
        HOP_LIMIT, ipv4, ipv6, protocol,
        tcp::{self, Flags, Options},
        write_u16, write_u32,
    },
};

#[derive(Clone, Copy, Debug)]
pub(crate) struct Fields<'a> {
    pub(crate) sequence: u32,
    pub(crate) acknowledgment: u32,
    pub(crate) flags: Flags,
    pub(crate) window: u16,
    pub(crate) options: Options<'a>,
}

#[derive(Clone, Debug)]
pub(crate) struct PacketTemplate {
    header: [u8; ipv6::HEADER_LEN],
    header_len: usize,
    header_sum: u64,
    pseudo_sum: u64,
    ports: [u8; 4],
}

impl PacketTemplate {
    pub(crate) fn new(local: SocketAddr, remote: SocketAddr) -> Self {
        let mut header = [0u8; ipv6::HEADER_LEN];
        let (header_len, header_sum, addresses) = match (local.ip(), remote.ip()) {
            (IpAddr::V4(source), IpAddr::V4(destination)) => {
                header[0] = 0x45;
                write_u16(&mut header, 6, 0x4000);
                header[8] = HOP_LIMIT;
                header[9] = protocol::TCP;
                header[12..16].copy_from_slice(&source.octets());
                header[16..20].copy_from_slice(&destination.octets());
                (
                    ipv4::HEADER_LEN,
                    u64::from(checksum::sum(&header[..ipv4::HEADER_LEN])),
                    12..20,
                )
            }
            (source, destination) => {
                header[0] = 0x60;
                header[6] = protocol::TCP;
                header[7] = HOP_LIMIT;
                header[8..24].copy_from_slice(&mapped(source).octets());
                header[24..40].copy_from_slice(&mapped(destination).octets());
                (ipv6::HEADER_LEN, 0, 8..40)
            }
        };
        let pseudo_sum =
            u64::from(checksum::sum(&header[addresses])) + checksum::word(u16::from(protocol::TCP));
        let mut ports = [0u8; 4];
        write_u16(&mut ports, 0, local.port());
        write_u16(&mut ports, 2, remote.port());
        Self {
            header,
            header_len,
            header_sum,
            pseudo_sum,
            ports,
        }
    }

    pub(crate) fn header_len(&self) -> usize {
        self.header_len
    }

    pub(crate) fn control(&self, fields: &Fields<'_>) -> OutboundPacket {
        let length = self.header_len + tcp::HEADER_LEN + fields.options.encoded_len();
        OutboundPacket::build(length, |packet| self.encode(packet, fields, 0, Some(0)))
    }

    pub(crate) fn encode(
        &self,
        packet: &mut [u8],
        fields: &Fields<'_>,
        payload_len: usize,
        payload_sum: Option<u16>,
    ) {
        let header_len = self.header_len;
        let tcp_header_len = tcp::HEADER_LEN + fields.options.encoded_len();
        let tcp_len = (tcp_header_len + payload_len) as u16;
        packet[..header_len].copy_from_slice(&self.header[..header_len]);
        if header_len == ipv6::HEADER_LEN {
            write_u16(packet, 4, tcp_len);
        } else {
            let total_len = tcp_len + ipv4::HEADER_LEN as u16;
            write_u16(packet, 2, total_len);
            let checksum = checksum::finish(self.header_sum + checksum::word(total_len));
            packet[10..12].copy_from_slice(&checksum);
        }
        let segment = &mut packet[header_len..];
        segment[..4].copy_from_slice(&self.ports);
        write_u32(segment, 4, fields.sequence);
        write_u32(segment, 8, fields.acknowledgment);
        segment[12] = ((tcp_header_len / 4) as u8) << 4;
        segment[13] = fields.flags.bits();
        write_u16(segment, 14, fields.window);
        segment[16..20].fill(0);
        if tcp_header_len > tcp::HEADER_LEN {
            fields
                .options
                .write(&mut segment[tcp::HEADER_LEN..tcp_header_len]);
        }
        let Some(payload_sum) = payload_sum else {
            let seed = checksum::fold(self.pseudo_sum + checksum::word(tcp_len));
            segment[16..18].copy_from_slice(&seed.to_ne_bytes());
            return;
        };
        let header_sum = u64::from(checksum::sum(&segment[..tcp_header_len]));
        let checksum = checksum::finish(
            self.pseudo_sum + checksum::word(tcp_len) + header_sum + u64::from(payload_sum),
        );
        segment[16..18].copy_from_slice(&checksum);
    }
}

fn mapped(address: IpAddr) -> Ipv6Addr {
    match address {
        IpAddr::V4(address) => address.to_ipv6_mapped(),
        IpAddr::V6(address) => address,
    }
}
