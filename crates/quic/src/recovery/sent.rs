use std::{collections::VecDeque, ops::Range};

use super::{
    DeliverySnapshot, MAX_PACKET_THRESHOLD, PACKET_THRESHOLD, PERSISTENT_CONGESTION_THRESHOLD,
};
use crate::{
    congestion::{SentPacketInfo, State},
    packet::AckFrame,
    time::{self, Instant, Nanos},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SentFrame {
    Ack,
    Ping,
    Crypto {
        offset: u64,
        length: usize,
    },
    Stream {
        id: u64,
        offset: u64,
        length: usize,
        fin: bool,
    },
    ResetStream {
        id: u64,
    },
    StopSending {
        id: u64,
    },
    MaxData(u64),
    MaxStreamData {
        id: u64,
        maximum: u64,
    },
    MaxStreams {
        bidirectional: bool,
        maximum: u64,
    },
    DataBlocked(u64),
    StreamDataBlocked {
        id: u64,
        limit: u64,
    },
    NewConnectionId {
        sequence: u64,
    },
    RetireConnectionId {
        sequence: u64,
    },
    HandshakeDone,
    PathChallenge,
    PathResponse,
}

impl SentFrame {
    pub(crate) fn is_retransmittable(&self) -> bool {
        !matches!(
            self,
            Self::Ack | Self::Ping | Self::PathChallenge | Self::PathResponse
        )
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct SentFrames {
    first: Option<SentFrame>,
    second: Option<SentFrame>,
    rest: Vec<SentFrame>,
}

impl SentFrames {
    pub(crate) const fn new() -> Self {
        Self {
            first: None,
            second: None,
            rest: Vec::new(),
        }
    }

    pub(crate) fn one(frame: SentFrame) -> Self {
        Self {
            first: Some(frame),
            ..Self::new()
        }
    }

    pub(crate) fn push(&mut self, frame: SentFrame) {
        if self.first.is_none() {
            self.first = Some(frame);
        } else if self.second.is_none() {
            self.second = Some(frame);
        } else {
            self.rest.push(frame);
        }
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &SentFrame> {
        self.first.iter().chain(&self.second).chain(&self.rest)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct SentPacket {
    pub(crate) packet_number: u64,
    pub(crate) sent_at: Nanos,
    pub(crate) size: usize,
    pub(crate) frames: SentFrames,
    pub(crate) is_ack_eliciting: bool,
    pub(crate) is_pto_eliciting: bool,
    pub(crate) is_retransmittable: bool,
    pub(crate) is_probe: bool,
    pub(crate) is_pmtud_probe: bool,
    pub(crate) is_pto_reclaimed: bool,
    pub(crate) counts_toward_congestion: bool,
    pub(crate) delivery_snapshot: Option<DeliverySnapshot>,
}

impl SentPacket {
    const VACATED: Self = Self {
        packet_number: 0,
        sent_at: 0,
        size: 0,
        frames: SentFrames::new(),
        is_ack_eliciting: false,
        is_pto_eliciting: false,
        is_retransmittable: false,
        is_probe: false,
        is_pmtud_probe: false,
        is_pto_reclaimed: false,
        counts_toward_congestion: false,
        delivery_snapshot: None,
    };

    pub(crate) fn info(&self) -> SentPacketInfo {
        SentPacketInfo {
            packet_number: self.packet_number,
            size: self.size,
            sent_at: Instant::from_nanos(self.sent_at),
            is_ack_eliciting: self.is_ack_eliciting,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct AckProcessingResult {
    pub(crate) has_acknowledged_ack_eliciting_packet: bool,
    pub(crate) largest_acknowledged_sent_at: Nanos,
}

#[derive(Debug)]
pub(crate) struct LossDetectionResult {
    pub(crate) lost: Vec<SentPacket>,
    pub(crate) bytes_lost: u64,
    pub(crate) latest_lost_sent_at: Nanos,
    pub(crate) has_persistent_congestion: bool,
}

#[derive(Debug)]
pub(crate) struct SentPacketTracker {
    packets: VecDeque<SentPacket>,
    largest_acknowledged: Option<u64>,
    ack_eliciting_count: usize,
    retransmittable_count: usize,
    pto_eliciting_count: usize,
    congestion_bytes_in_flight: u64,
    congestion_packet_number: u64,
    pub(crate) loss_time: Nanos,
    pub(crate) probe_packets_left: u32,
}

impl Default for SentPacketTracker {
    fn default() -> Self {
        Self {
            packets: VecDeque::new(),
            largest_acknowledged: None,
            ack_eliciting_count: 0,
            retransmittable_count: 0,
            pto_eliciting_count: 0,
            congestion_bytes_in_flight: 0,
            congestion_packet_number: 0,
            loss_time: time::NEVER,
            probe_packets_left: 0,
        }
    }
}

impl SentPacketTracker {
    pub(crate) fn largest_acknowledged(&self) -> Option<u64> {
        self.largest_acknowledged
    }

    pub(crate) fn retransmittable_count(&self) -> usize {
        self.retransmittable_count
    }

    pub(crate) fn pto_eliciting_count(&self) -> usize {
        self.pto_eliciting_count
    }

    pub(crate) fn add(&mut self, mut packet: SentPacket, state: &mut State) {
        packet.counts_toward_congestion = packet.packet_number >= self.congestion_packet_number;
        debug_assert!(
            self.packets
                .back()
                .is_none_or(|last| last.packet_number < packet.packet_number)
        );
        if packet.counts_toward_congestion {
            state.bytes_in_flight += packet.size as u64;
            self.congestion_bytes_in_flight += packet.size as u64;
        }
        self.ack_eliciting_count += usize::from(packet.is_ack_eliciting);
        self.retransmittable_count += usize::from(packet.is_retransmittable);
        self.pto_eliciting_count += usize::from(packet.is_pto_eliciting);
        self.packets.push_back(packet);
    }

    fn account_removal(&mut self, index: usize, state: &mut State) -> (SentPacket, u64) {
        let packet = std::mem::replace(&mut self.packets[index], SentPacket::VACATED);
        self.ack_eliciting_count -= usize::from(packet.is_ack_eliciting);
        self.retransmittable_count -=
            usize::from(packet.is_retransmittable && !packet.is_pto_reclaimed);
        self.pto_eliciting_count -= usize::from(packet.is_pto_eliciting);
        if !packet.counts_toward_congestion {
            return (packet, 0);
        }
        let size = packet.size as u64;
        state.bytes_in_flight -= size;
        self.congestion_bytes_in_flight -= size;
        let counted = if packet.is_pmtud_probe { 0 } else { size };
        (packet, counted)
    }

    fn first_index_at_or_above(&self, packet_number: u64) -> usize {
        self.packets
            .partition_point(|packet| packet.packet_number < packet_number)
    }

    fn index_range(&self, smallest: u64, largest: u64) -> Range<usize> {
        let start = self.first_index_at_or_above(smallest);
        let end = match largest.checked_add(1) {
            Some(next) => self.first_index_at_or_above(next),
            None => self.packets.len(),
        };
        start..end.max(start)
    }

    fn remove_vacated(&mut self, ranges: &[Range<usize>]) {
        let (Some(first), Some(last)) = (ranges.first(), ranges.last()) else {
            return;
        };
        let removed: usize = ranges.iter().map(ExactSizeIterator::len).sum();
        if removed == 0 {
            return;
        }
        let kept_before = last.end - removed;
        let kept_after = self.packets.len() - first.start - removed;
        if kept_before <= kept_after {
            let mut write = last.end;
            let mut pending = ranges.iter().rev().peekable();
            for index in (0..last.end).rev() {
                while pending.peek().is_some_and(|range| range.start > index) {
                    pending.next();
                }
                if pending.peek().is_some_and(|range| range.contains(&index)) {
                    continue;
                }
                write -= 1;
                self.packets.swap(write, index);
            }
            self.packets.drain(..write);
        } else {
            let mut write = first.start;
            let mut pending = ranges.iter().peekable();
            for index in first.start..self.packets.len() {
                while pending.peek().is_some_and(|range| range.end <= index) {
                    pending.next();
                }
                if pending.peek().is_some_and(|range| range.contains(&index)) {
                    continue;
                }
                self.packets.swap(write, index);
                write += 1;
            }
            self.packets.truncate(write);
        }
    }

    pub(crate) fn process_ack(
        &mut self,
        ack: &AckFrame,
        state: &mut State,
        acknowledged: &mut Vec<SentPacket>,
    ) -> AckProcessingResult {
        let mut result = AckProcessingResult {
            has_acknowledged_ack_eliciting_packet: false,
            largest_acknowledged_sent_at: time::NEVER,
        };
        if self
            .largest_acknowledged
            .is_none_or(|largest| largest < ack.largest_acknowledged)
        {
            self.largest_acknowledged = Some(ack.largest_acknowledged);
        }
        if ack.additional_ranges.is_empty() {
            let smallest = ack.largest_acknowledged - ack.first_range;
            let range = self.index_range(smallest, ack.largest_acknowledged);
            self.take_acknowledged(
                std::slice::from_ref(&range),
                ack,
                state,
                acknowledged,
                &mut result,
            );
            return result;
        }
        let mut ranges: Vec<Range<usize>> = ack
            .ranges()
            .map(|range| self.index_range(*range.start(), *range.end()))
            .filter(|range| !range.is_empty())
            .collect();
        ranges.sort_unstable_by_key(|range| range.start);
        ranges.dedup_by(|next, previous| {
            let overlaps = next.start <= previous.end;
            if overlaps {
                previous.end = previous.end.max(next.end);
            }
            overlaps
        });
        self.take_acknowledged(&ranges, ack, state, acknowledged, &mut result);
        result
    }

    fn take_acknowledged(
        &mut self,
        ranges: &[Range<usize>],
        ack: &AckFrame,
        state: &mut State,
        acknowledged: &mut Vec<SentPacket>,
        result: &mut AckProcessingResult,
    ) {
        acknowledged.reserve(ranges.iter().map(ExactSizeIterator::len).sum());
        for index in ranges.iter().cloned().flatten() {
            let (packet, _) = self.account_removal(index, state);
            if packet.packet_number == ack.largest_acknowledged {
                result.largest_acknowledged_sent_at = packet.sent_at;
            }
            result.has_acknowledged_ack_eliciting_packet |= packet.is_ack_eliciting;
            acknowledged.push(packet);
        }
        self.remove_vacated(ranges);
    }

    pub(crate) fn detect_lost(
        &mut self,
        now: Nanos,
        state: &mut State,
        peer_max_ack_delay: Nanos,
        persistent_congestion_start: Nanos,
        is_application_space: bool,
    ) -> LossDetectionResult {
        let mut result = LossDetectionResult {
            lost: Vec::new(),
            bytes_lost: 0,
            latest_lost_sent_at: time::NEVER,
            has_persistent_congestion: false,
        };
        self.loss_time = time::NEVER;
        let Some(largest_acknowledged) = self.largest_acknowledged else {
            return result;
        };
        let segment = state.max_send_udp_payload_size.max(1) as u64;
        let threshold = (self.congestion_bytes_in_flight / segment / 2)
            .clamp(PACKET_THRESHOLD, MAX_PACKET_THRESHOLD);
        let loss_delay = state.loss_delay();
        let mut lost_ranges: Vec<Range<usize>> = Vec::new();
        for (index, packet) in self.packets.iter().enumerate() {
            if packet.packet_number > largest_acknowledged {
                break;
            }
            let is_lost_by_time = time::elapsed(packet.sent_at, loss_delay, now);
            let is_lost_by_packets = largest_acknowledged >= packet.packet_number + threshold;
            if !is_lost_by_time && !is_lost_by_packets {
                self.loss_time = self
                    .loss_time
                    .min(packet.sent_at.saturating_add(loss_delay));
                continue;
            }
            match lost_ranges.last_mut() {
                Some(range) if range.end == index => range.end += 1,
                _ => lost_ranges.push(index..index + 1),
            }
        }
        if lost_ranges.is_empty() {
            return result;
        }
        let mut last_lost_packet_number = None;
        let mut contiguous: Option<(Nanos, Nanos)> = None;
        let mut latest_lost_sent_at = 0;
        result
            .lost
            .reserve(lost_ranges.iter().map(ExactSizeIterator::len).sum());
        for index in lost_ranges.iter().cloned().flatten() {
            let (packet, bytes) = self.account_removal(index, state);
            result.bytes_lost += bytes;
            latest_lost_sent_at = latest_lost_sent_at.max(packet.sent_at);
            if packet.sent_at >= persistent_congestion_start {
                contiguous = match contiguous {
                    Some((oldest, _))
                        if last_lost_packet_number.map(|last: u64| last + 1)
                            == Some(packet.packet_number) =>
                    {
                        Some((oldest, packet.sent_at))
                    }
                    _ => Some((packet.sent_at, packet.sent_at)),
                };
                last_lost_packet_number = Some(packet.packet_number);
            } else {
                contiguous = None;
                last_lost_packet_number = None;
            }
            result.lost.push(packet);
        }
        result.latest_lost_sent_at = latest_lost_sent_at;
        self.remove_vacated(&lost_ranges);
        if is_application_space
            && result.bytes_lost > 0
            && let Some((oldest, latest)) = contiguous
            && latest > oldest
        {
            let period = state
                .pto(peer_max_ack_delay)
                .saturating_mul(PERSISTENT_CONGESTION_THRESHOLD);
            result.has_persistent_congestion = latest - oldest >= period;
        }
        result
    }

    pub(crate) fn reclaim_on_pto(&mut self, count: usize) -> Vec<SentFrame> {
        let mut reclaimed = Vec::new();
        let mut remaining = count;
        for packet in self.packets.iter_mut().rev() {
            if remaining == 0 {
                break;
            }
            if !packet.is_retransmittable || packet.is_pto_reclaimed {
                continue;
            }
            packet.is_pto_reclaimed = true;
            self.retransmittable_count -= 1;
            if packet.is_pto_eliciting {
                packet.is_pto_eliciting = false;
                self.pto_eliciting_count -= 1;
            }
            let before = reclaimed.len();
            reclaimed.extend(
                packet
                    .frames
                    .iter()
                    .copied()
                    .filter(SentFrame::is_retransmittable),
            );
            if reclaimed.len() > before {
                remaining -= 1;
            }
        }
        reclaimed
    }

    pub(crate) fn remove_all(&mut self, state: &mut State) -> Vec<SentPacket> {
        let removed = (0..self.packets.len())
            .map(|index| self.account_removal(index, state).0)
            .collect();
        self.packets.clear();
        self.loss_time = time::NEVER;
        removed
    }

    pub(crate) fn reset_congestion_state(&mut self, next_packet_number: u64) {
        self.congestion_packet_number = next_packet_number;
        self.congestion_bytes_in_flight = 0;
        for packet in &mut self.packets {
            packet.counts_toward_congestion = false;
        }
    }
}
