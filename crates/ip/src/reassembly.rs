use std::{collections::HashMap, net::IpAddr, time::Duration};

use crate::wire::{
    ipv4::{self, Ipv4Header},
    ipv6::{self, Ipv6Header},
};

const TIMEOUT: Duration = Duration::from_secs(30);
const MEMORY_LIMIT: usize = 1024 * 1024;
/// Also bounds the work for each fragment.
const PARTIAL_LIMIT: usize = 256;
/// Charged for each fragment so that tiny ones cannot exceed the limit through bookkeeping.
const OVERHEAD: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Key {
    pub(crate) source: IpAddr,
    pub(crate) destination: IpAddr,
    pub(crate) identification: u32,
    /// Zero for IPv6, where only the first fragment is authoritative.
    pub(crate) protocol: u8,
}

#[derive(Debug)]
pub(crate) struct Fragment<'a> {
    pub(crate) key: Key,
    pub(crate) next_header: u8,
    pub(crate) offset: usize,
    pub(crate) more: bool,
    pub(crate) payload: &'a [u8],
}

struct Partial {
    started: Duration,
    next_header: u8,
    total: Option<usize>,
    received: usize,
    memory: usize,
    /// Sorted by offset, without overlaps.
    pieces: Vec<(usize, Box<[u8]>)>,
}

#[derive(Default)]
pub(crate) struct Reassembler {
    partials: HashMap<Key, Partial>,
    memory: usize,
}

impl Reassembler {
    /// Returns the whole packet, without a fragment header, once its last piece arrives.
    pub(crate) fn insert(&mut self, fragment: &Fragment<'_>, now: Duration) -> Option<Vec<u8>> {
        self.expire(now);
        let header_len = match fragment.key.source {
            IpAddr::V4(_) => ipv4::HEADER_LEN,
            IpAddr::V6(_) => ipv6::HEADER_LEN,
        };
        // An IPv4 length includes its header and an IPv6 length does not.
        let limit = usize::from(u16::MAX) - (ipv6::HEADER_LEN - header_len);
        let end = fragment.offset + fragment.payload.len();
        if fragment.payload.is_empty()
            || end > limit
            || fragment.more && !fragment.payload.len().is_multiple_of(8)
        {
            return None;
        }
        let partial = self.partials.entry(fragment.key).or_insert(Partial {
            started: now,
            next_header: fragment.next_header,
            total: None,
            received: 0,
            memory: 0,
            pieces: Vec::new(),
        });
        let position = partial
            .pieces
            .partition_point(|(offset, _)| *offset < fragment.offset);
        if let Some((offset, piece)) = partial.pieces.get(position)
            && *offset == fragment.offset
            && piece[..] == *fragment.payload
            && (partial.total == Some(end)) != fragment.more
        {
            return None;
        }
        let overlaps = position > 0 && {
            let (offset, piece) = &partial.pieces[position - 1];
            offset + piece.len() > fragment.offset
        } || partial
            .pieces
            .get(position)
            .is_some_and(|(offset, _)| *offset < end);
        let last = partial
            .pieces
            .last()
            .map_or(0, |(offset, piece)| offset + piece.len());
        let inconsistent = if fragment.more {
            partial.total.is_some_and(|total| end >= total)
        } else {
            partial.total.is_some() || last > end
        };
        if overlaps || inconsistent {
            self.remove(&fragment.key);
            return None;
        }
        if fragment.offset == 0 {
            partial.next_header = fragment.next_header;
        }
        if !fragment.more {
            partial.total = Some(end);
        }
        let memory = fragment.payload.len() + OVERHEAD;
        partial.received += fragment.payload.len();
        partial.memory += memory;
        partial
            .pieces
            .insert(position, (fragment.offset, fragment.payload.into()));
        self.memory += memory;
        if partial.total == Some(partial.received) {
            return self
                .remove(&fragment.key)
                .map(|partial| assemble(&fragment.key, &partial));
        }
        while self.memory > MEMORY_LIMIT || self.partials.len() > PARTIAL_LIMIT {
            let oldest = self
                .partials
                .iter()
                .min_by_key(|(_, partial)| partial.started)
                .map(|(key, _)| *key)?;
            self.remove(&oldest);
        }
        None
    }

    fn remove(&mut self, key: &Key) -> Option<Partial> {
        let partial = self.partials.remove(key)?;
        self.memory -= partial.memory;
        Some(partial)
    }

    fn expire(&mut self, now: Duration) {
        let memory = &mut self.memory;
        self.partials.retain(|_, partial| {
            let keep = now.saturating_sub(partial.started) < TIMEOUT;
            if !keep {
                *memory -= partial.memory;
            }
            keep
        });
    }
}

fn assemble(key: &Key, partial: &Partial) -> Vec<u8> {
    let header_len = match key.source {
        IpAddr::V4(_) => ipv4::HEADER_LEN,
        IpAddr::V6(_) => ipv6::HEADER_LEN,
    };
    let mut packet = Vec::with_capacity(header_len + partial.received);
    packet.resize(header_len, 0);
    for (_, piece) in &partial.pieces {
        packet.extend_from_slice(piece);
    }
    match (key.source, key.destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            Ipv4Header::new(packet.len(), partial.next_header, source, destination)
                .write(&mut packet);
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            Ipv6Header::new(partial.received, partial.next_header, source, destination)
                .write(&mut packet);
        }
        _ => packet.clear(),
    }
    packet
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        OutboundPacket,
        decode::{Decoded, decode},
    };

    const SOURCE: &str = "[fd00::1]:4000";
    const DESTINATION: &str = "[2001:db8::2]:53";

    fn fragments(len: usize, mtu: usize) -> (Vec<u8>, Vec<OutboundPacket>) {
        let payload: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
        let packet = OutboundPacket::datagram(
            &payload,
            SOURCE.parse().unwrap(),
            DESTINATION.parse().unwrap(),
        )
        .unwrap();
        (packet.to_vec(), packet.ipv6_fragments(mtu).unwrap())
    }

    fn insert(reassembler: &mut Reassembler, packet: &[u8], now: u64) -> Option<Vec<u8>> {
        let Decoded::Fragment(fragment) = decode(packet) else {
            panic!("not a fragment");
        };
        reassembler.insert(&fragment, Duration::from_secs(now))
    }

    #[test]
    fn ipv6_datagrams_survive_fragmentation_in_any_order() {
        for (len, mtu) in [(1445, 1492), (1453, 1500), (4000, 1280), (65487, 1492)] {
            let (whole, mut pieces) = fragments(len, mtu);
            assert!(pieces.len() > 1 && pieces.iter().all(|piece| piece.len() <= mtu));
            for reverse in [false, true] {
                if reverse {
                    pieces.reverse();
                }
                let mut reassembler = Reassembler::default();
                let (last, rest) = pieces.split_last().unwrap();
                for piece in rest {
                    assert!(insert(&mut reassembler, piece, 0).is_none());
                    assert!(insert(&mut reassembler, piece, 0).is_none(), "duplicate");
                }
                assert_eq!(insert(&mut reassembler, last, 0).unwrap(), whole);
                assert_eq!((reassembler.memory, reassembler.partials.len()), (0, 0));
            }
        }
    }

    #[test]
    fn ipv4_fragments_are_joined() {
        let source = "10.0.0.2:4000".parse().unwrap();
        let destination = "10.0.0.3:53".parse().unwrap();
        let payload: Vec<u8> = (0..3000).map(|i| (i * 7) as u8).collect();
        let whole = OutboundPacket::datagram(&payload, source, destination).unwrap();
        let mut reassembler = Reassembler::default();
        let mut result = None;
        for start in [1480, 0, 2960] {
            let data = &whole[20..];
            let end = data.len().min(start + 1480);
            let mut packet = whole[..20].to_vec();
            packet.extend_from_slice(&data[start..end]);
            let len = packet.len() as u16;
            packet[2..4].copy_from_slice(&len.to_be_bytes());
            let field = (start / 8) as u16 | if end < data.len() { 0x2000 } else { 0 };
            packet[6..8].copy_from_slice(&field.to_be_bytes());
            assert!(result.is_none());
            result = insert(&mut reassembler, &packet, 0);
        }
        let result = result.unwrap();
        let Decoded::Datagram(datagram) = decode(&result) else {
            panic!("not a datagram");
        };
        assert_eq!(datagram.payload(), payload);
        assert_eq!(
            (datagram.source(), datagram.destination()),
            (source, destination)
        );
    }

    #[test]
    fn overlaps_and_stale_pieces_are_discarded() {
        let (_, pieces) = fragments(4000, 1492);
        let mut reassembler = Reassembler::default();
        assert!(insert(&mut reassembler, &pieces[0], 0).is_none());
        let mut overlap = pieces[1].to_vec();
        let field = u16::from_be_bytes([overlap[42], overlap[43]]) - 8;
        overlap[42..44].copy_from_slice(&field.to_be_bytes());
        assert!(insert(&mut reassembler, &overlap, 0).is_none());
        assert_eq!((reassembler.memory, reassembler.partials.len()), (0, 0));

        let mut conflict = pieces[0].to_vec();
        conflict[100] ^= 1;
        assert!(insert(&mut reassembler, &pieces[0], 0).is_none());
        assert!(insert(&mut reassembler, &conflict, 0).is_none());
        assert!(reassembler.partials.is_empty());

        assert!(insert(&mut reassembler, &pieces[0], 0).is_none());
        assert!(insert(&mut reassembler, &pieces[1], 0).is_none());
        assert!(insert(&mut reassembler, &pieces[2], 31).is_none());
        assert_eq!(reassembler.partials.len(), 1);
    }

    #[test]
    fn memory_stays_bounded() {
        let mut reassembler = Reassembler::default();
        for _ in 0..100 {
            let (_, pieces) = fragments(60000, 1492);
            for piece in &pieces[1..] {
                assert!(insert(&mut reassembler, piece, 0).is_none());
                assert!(reassembler.memory <= MEMORY_LIMIT);
            }
        }
        for _ in 0..1000 {
            let (_, pieces) = fragments(4000, 1492);
            assert!(insert(&mut reassembler, &pieces[0], 0).is_none());
            assert!(reassembler.partials.len() <= PARTIAL_LIMIT);
        }
        let charged: usize = reassembler.partials.values().map(|p| p.memory).sum();
        assert_eq!(charged, reassembler.memory);
    }
}
