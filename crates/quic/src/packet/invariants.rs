use super::{
    header::{FIXED_BIT, FORM_BIT, PacketHeader, PacketType, Version},
    retry::MIN_STATELESS_RESET_LEN,
};
use crate::{
    id::{ConnectionId, StatelessResetToken},
    random,
    settings::Settings,
};

/// The unprotected part of a datagram's first packet, which routes it to a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invariants {
    /// A client's first packet, or a later one of the same kind.
    Initial {
        destination_id: ConnectionId,
        source_id: ConnectionId,
    },
    Long {
        destination_id: ConnectionId,
    },
    Short {
        destination_id: ConnectionId,
    },
    /// A packet of another version that asks for a list of versions.
    UnknownVersion {
        destination_id: ConnectionId,
        source_id: ConnectionId,
    },
}

impl Invariants {
    /// `id_length` is the length of the endpoint's own connection IDs.
    pub fn parse(datagram: &[u8], id_length: usize) -> Option<Self> {
        let is_long = datagram.first()? & FORM_BIT != 0;
        let is_full = datagram.len() >= Settings::MIN_UDP_PAYLOAD_SIZE;
        let field = |start: usize| {
            let length = usize::from(*datagram.get(start)?);
            ConnectionId::new(datagram.get(start + 1..start + 1 + length)?)
        };
        if !is_long {
            let destination_id = ConnectionId::new(datagram.get(1..1 + id_length)?)?;
            return Some(Self::Short { destination_id });
        }
        let version = u32::from_be_bytes(datagram.get(1..5)?.try_into().ok()?);
        if version != Version::V1.0 {
            if version == Version::NEGOTIATION.0 || !is_full {
                return None;
            }
            let destination_id = field(5)?;
            let source_id = field(6 + destination_id.len())?;
            return Some(Self::UnknownVersion {
                destination_id,
                source_id,
            });
        }
        let header = PacketHeader::parse(datagram, id_length)?;
        let destination_id = header.destination_id;
        Some(match header.packet_type {
            PacketType::Initial if is_full && header.has_fixed_bit() => Self::Initial {
                destination_id,
                source_id: header.source_id,
            },
            PacketType::Initial => return None,
            _ => Self::Long { destination_id },
        })
    }

    /// Answers `UnknownVersion`.
    pub fn version_negotiation(destination_id: &ConnectionId, source_id: &ConnectionId) -> Vec<u8> {
        let mut packet = vec![0; 5];
        random::fill(&mut packet[..1]);
        packet[0] |= FORM_BIT | FIXED_BIT;
        for id in [source_id, destination_id] {
            packet.push(id.len() as u8);
            packet.extend_from_slice(id.as_bytes());
        }
        packet.extend_from_slice(&Version::V1.0.to_be_bytes());
        packet
    }

    /// Answers a packet with a short header for an unknown connection. The answer is
    /// smaller, so that two endpoints without state cannot keep exchanging resets.
    pub fn stateless_reset(received: usize, token: &StatelessResetToken) -> Option<Vec<u8>> {
        const LENGTH: usize = MIN_STATELESS_RESET_LEN * 2;
        let length = LENGTH.min(received.saturating_sub(1));
        if length < MIN_STATELESS_RESET_LEN {
            return None;
        }
        let mut packet = vec![0; length];
        let start = length - StatelessResetToken::LEN;
        random::fill(&mut packet[..start]);
        packet[0] = packet[0] & !FORM_BIT | FIXED_BIT;
        packet[start..].copy_from_slice(token.as_bytes());
        Some(packet)
    }
}
