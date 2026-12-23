use std::{borrow::Cow, collections::VecDeque, ops::Range};

use crate::range_set::RangeSet;

const MAX_IDLE_CAPACITY: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Segment {
    pub(crate) offset: u64,
    pub(crate) length: usize,
    pub(crate) fin: bool,
}

impl Segment {
    fn range(&self) -> Range<u64> {
        self.offset..self.offset + self.length as u64
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct SendBuffer {
    storage: VecDeque<u8>,
    base_offset: u64,
    sent_offset: u64,
    acknowledged: RangeSet,
    lost: RangeSet,
    fin_offset: Option<u64>,
    is_fin_sent: bool,
    is_fin_acknowledged: bool,
    is_fin_lost: bool,
}

impl SendBuffer {
    pub(crate) fn sent_offset(&self) -> u64 {
        self.sent_offset
    }

    pub(crate) fn end_offset(&self) -> u64 {
        self.base_offset + self.buffered_bytes() as u64
    }

    pub(crate) fn buffered_bytes(&self) -> usize {
        self.storage.len()
    }

    pub(crate) fn has_fin(&self) -> bool {
        self.fin_offset.is_some()
    }

    pub(crate) fn has_pending_data(&self) -> bool {
        !self.lost.is_empty()
            || self.sent_offset < self.end_offset()
            || (self.fin_offset.is_some() && (!self.is_fin_sent || self.is_fin_lost))
    }

    pub(crate) fn is_all_acknowledged(&self) -> bool {
        self.is_fin_acknowledged && self.buffered_bytes() == 0
    }

    pub(crate) fn append(&mut self, bytes: &[u8]) {
        debug_assert!(self.fin_offset.is_none());
        // Grow geometrically so a small first write does not force a resize at the credit limit.
        let needed = self.storage.len() + bytes.len();
        if needed > self.storage.capacity() {
            self.storage
                .reserve_exact(needed.next_power_of_two() - self.storage.len());
        }
        self.storage.extend(bytes.iter().copied());
    }

    pub(crate) fn mark_fin(&mut self) {
        if self.fin_offset.is_none() {
            self.fin_offset = Some(self.end_offset());
        }
    }

    pub(crate) fn next_segment(&self) -> Option<Segment> {
        if let Some(range) = self.lost.first() {
            return Some(Segment {
                offset: range.start,
                length: (range.end - range.start) as usize,
                fin: self.is_fin_lost && self.fin_offset == Some(range.end),
            });
        }
        if self.is_fin_lost
            && let Some(offset) = self.fin_offset
        {
            return Some(Segment {
                offset,
                length: 0,
                fin: true,
            });
        }
        let end_offset = self.end_offset();
        if self.sent_offset < end_offset {
            return Some(Segment {
                offset: self.sent_offset,
                length: (end_offset - self.sent_offset) as usize,
                fin: self.fin_offset == Some(end_offset),
            });
        }
        match self.fin_offset {
            Some(offset) if !self.is_fin_sent && self.sent_offset == offset => Some(Segment {
                offset,
                length: 0,
                fin: true,
            }),
            _ => None,
        }
    }

    pub(crate) fn first_pending_run(&self) -> Option<(Range<u64>, bool)> {
        let end_offset = self.end_offset();
        let has_unsent_data = self.sent_offset < end_offset;
        let Some(first) = self.lost.first() else {
            return has_unsent_data.then_some((self.sent_offset..end_offset, false));
        };
        let end = if has_unsent_data && first.end == self.sent_offset {
            end_offset
        } else {
            first.end
        };
        let is_followed = self.lost.len() > 1 || (has_unsent_data && end != end_offset);
        Some((first.start..end, is_followed))
    }

    pub(crate) fn bytes(&self, offset: u64, length: usize) -> Cow<'_, [u8]> {
        debug_assert!(offset >= self.base_offset && offset + length as u64 <= self.end_offset());
        let start = (offset - self.base_offset) as usize;
        let (left, right) = self.storage.as_slices();
        if start >= left.len() {
            let start = start - left.len();
            return Cow::Borrowed(&right[start..start + length]);
        }
        if start + length <= left.len() {
            return Cow::Borrowed(&left[start..start + length]);
        }
        // Only frames crossing the ring boundary need a copy. ACKs never move outstanding bytes.
        Cow::Owned([&left[start..], &right[..start + length - left.len()]].concat())
    }

    pub(crate) fn mark_sent(&mut self, segment: Segment) {
        let range = segment.range();
        self.sent_offset = self.sent_offset.max(range.end);
        self.lost.remove(range);
        if segment.fin {
            self.is_fin_sent = true;
            self.is_fin_lost = false;
        }
    }

    fn retained(&self, offset: u64, length: usize) -> Range<u64> {
        offset.max(self.base_offset)..(offset + length as u64).max(self.base_offset)
    }

    fn acknowledged_prefix(&self) -> u64 {
        match self.acknowledged.first() {
            Some(first) if first.start <= self.base_offset => first.end.max(self.base_offset),
            _ => self.base_offset,
        }
    }

    pub(crate) fn mark_acknowledged(&mut self, offset: u64, length: usize, fin: bool) {
        if fin {
            self.is_fin_acknowledged = true;
            self.is_fin_lost = false;
        }
        let range = self.retained(offset, length);
        if !range.is_empty() {
            self.lost.remove(range.clone());
            self.acknowledged.insert(range);
        }
        let prefix = self.acknowledged_prefix();
        if prefix == self.base_offset {
            return;
        }
        self.storage.drain(..(prefix - self.base_offset) as usize);
        self.base_offset = prefix;
        self.acknowledged.remove_below(prefix);
        // An idle stream must not keep the memory of its busiest moment.
        let capacity = self.storage.capacity();
        if capacity > MAX_IDLE_CAPACITY && self.storage.len() < capacity / 4 {
            self.storage
                .shrink_to((2 * self.storage.len()).max(MAX_IDLE_CAPACITY));
        }
    }

    pub(crate) fn mark_lost(&mut self, offset: u64, length: usize, fin: bool) {
        let range = self.retained(offset, length);
        if !range.is_empty() {
            let mut pending = RangeSet::from_range(range);
            for acknowledged in self.acknowledged.ranges() {
                pending.remove(acknowledged.clone());
            }
            for piece in pending.ranges() {
                self.lost.insert(piece.clone());
            }
        }
        if fin && !self.is_fin_acknowledged {
            self.is_fin_lost = true;
        }
    }

    pub(crate) fn discard_all(&mut self) {
        self.storage = VecDeque::new();
        self.base_offset = self.sent_offset;
        self.lost.clear();
        self.is_fin_lost = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapped_retransmission_and_out_of_order_ack() {
        let mut send = SendBuffer::default();
        send.append(b"abcdefgh");
        send.mark_sent(send.next_segment().unwrap());
        send.mark_acknowledged(4, 2, false);
        assert_eq!(send.buffered_bytes(), 8);
        send.mark_acknowledged(0, 4, false);
        send.append(b"ijklmn");
        send.mark_fin();
        send.mark_sent(send.next_segment().unwrap());
        send.mark_lost(6, 8, true);
        let lost = send.next_segment().unwrap();
        assert_eq!((lost.offset, lost.length, lost.fin), (6, 8, true));
        assert_eq!(&*send.bytes(6, 8), b"ghijklmn");
        assert_eq!(&*send.bytes(9, 3), b"jkl");
        send.mark_sent(lost);
        send.mark_acknowledged(6, 8, true);
        assert!(send.is_all_acknowledged());
    }

    #[test]
    fn sustained_upload_reuses_the_same_capacity() {
        let mut send = SendBuffer::default();
        let limit = 4 * 1024 * 1024;
        let chunk = vec![42; 60000];
        send.append(b"header");
        for _ in 0..512 {
            let room = limit - send.buffered_bytes();
            send.append(&chunk[..room.min(chunk.len())]);
            let next = send.next_segment().unwrap();
            send.mark_sent(next);
            if send.buffered_bytes() == limit {
                send.mark_acknowledged(send.base_offset, 48000, false);
            }
            assert!(send.storage.capacity() <= limit);
        }
        assert!(send.base_offset > 4 * limit as u64);
        let end = send.end_offset();
        send.mark_acknowledged(0, end as usize - 1, false);
        assert!(send.storage.capacity() <= MAX_IDLE_CAPACITY);
        send.discard_all();
        assert_eq!(send.storage.capacity(), 0);
    }
}
