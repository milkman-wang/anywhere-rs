use std::collections::VecDeque;

use bytes::{Bytes, BytesMut};

use crate::range_set::RangeSet;

fn bounded(length: usize, limit: u64) -> usize {
    usize::try_from(limit).map_or(length, |limit| length.min(limit))
}

#[derive(Clone, Debug)]
struct Chunk {
    offset: u64,
    data: Box<[u8]>,
}

impl Chunk {
    fn end(&self) -> u64 {
        self.offset + self.data.len() as u64
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ReceiveBuffer {
    read_offset: u64,
    pending: VecDeque<Chunk>,
    discarded: RangeSet,
    is_buffering: bool,
}

impl Default for ReceiveBuffer {
    fn default() -> Self {
        Self {
            read_offset: 0,
            pending: VecDeque::new(),
            discarded: RangeSet::default(),
            is_buffering: true,
        }
    }
}

impl ReceiveBuffer {
    pub(crate) fn read_offset(&self) -> u64 {
        self.read_offset
    }

    pub(crate) fn receive(&mut self, offset: u64, data: &[u8], source: &Bytes) -> Option<Bytes> {
        let end = offset + data.len() as u64;
        if end <= self.read_offset {
            return None;
        }
        let skipped = self.read_offset.saturating_sub(offset) as usize;
        let (start, data) = (offset + skipped as u64, &data[skipped..]);
        if start > self.read_offset {
            if self.is_buffering {
                self.insert_pending(start, data);
            } else {
                self.discarded.insert(start..end);
            }
            return None;
        }
        self.read_offset = end;
        if self.pending.front().is_none_or(|chunk| chunk.offset > end) {
            return Some(source.slice_ref(data));
        }
        let mut delivered = BytesMut::with_capacity(data.len() + self.deliverable_pending_bytes());
        delivered.extend_from_slice(data);
        self.drain_pending(Some(&mut delivered));
        Some(delivered.freeze())
    }

    fn deliverable_pending_bytes(&self) -> usize {
        let mut cursor = self.read_offset;
        let mut count = 0;
        for chunk in &self.pending {
            if chunk.offset > cursor {
                break;
            }
            if chunk.end() > cursor {
                count += (chunk.end() - cursor) as usize;
                cursor = chunk.end();
            }
        }
        count
    }

    fn drain_pending(&mut self, mut delivered: Option<&mut BytesMut>) {
        while let Some(chunk) = self.pending.front() {
            if chunk.offset > self.read_offset {
                break;
            }
            let end = chunk.end();
            if end > self.read_offset {
                if let Some(delivered) = delivered.as_deref_mut() {
                    delivered.extend_from_slice(
                        &chunk.data[(self.read_offset - chunk.offset) as usize..],
                    );
                }
                self.read_offset = end;
            }
            self.pending.pop_front();
        }
    }

    fn insert_pending(&mut self, offset: u64, data: &[u8]) {
        let mut start = offset;
        let mut remaining = data;
        // After a gap, offsets usually still increase. Search only for overlaps or gap fills.
        let mut index = if self.pending.back().is_none_or(|last| last.end() <= start) {
            self.pending.len()
        } else {
            self.pending.partition_point(|chunk| chunk.end() <= start)
        };
        while !remaining.is_empty() {
            let Some(existing) = self.pending.get(index) else {
                break;
            };
            let covered = if existing.offset > start {
                let gap = bounded(remaining.len(), existing.offset - start);
                self.pending.insert(
                    index,
                    Chunk {
                        offset: start,
                        data: remaining[..gap].into(),
                    },
                );
                gap
            } else {
                bounded(remaining.len(), existing.end() - start)
            };
            remaining = &remaining[covered..];
            start += covered as u64;
            index += 1;
        }
        if !remaining.is_empty() {
            self.pending.push_back(Chunk {
                offset: start,
                data: remaining.into(),
            });
        }
    }

    pub(crate) fn stop_buffering(&mut self) {
        self.is_buffering = false;
        for chunk in self.pending.drain(..) {
            self.discarded.insert(chunk.offset..chunk.end());
        }
    }

    pub(crate) fn discard_ordered_data(&mut self, up_to: u64) -> u64 {
        if up_to <= self.read_offset {
            return 0;
        }
        let previous = self.read_offset;
        self.read_offset = up_to;
        self.drain_pending(None);
        self.read_offset = self.discarded.first_missing_from(self.read_offset);
        self.discarded.remove_below(self.read_offset);
        self.read_offset - previous
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retransmission_overlaps_multiple_runs_and_delivers_once() {
        let source = Bytes::from((0..200_000).map(|i| (i % 251) as u8).collect::<Vec<_>>());
        let mut buffer = ReceiveBuffer::default();
        let mut feed =
            |start: usize, end: usize| buffer.receive(start as u64, &source[start..end], &source);
        assert!(feed(8192, 9000).is_none());
        assert!(feed(12000, 16000).is_none());
        assert!(feed(8500, 13500).is_none());
        assert!(feed(8200, 8700).is_none());
        for start in (16000..source.len()).step_by(1300) {
            assert!(feed(start, (start + 1300).min(source.len())).is_none());
        }
        assert_eq!(feed(0, 4000).unwrap(), source.slice(..4000));
        assert_eq!(feed(3500, 10000).unwrap(), source.slice(4000..));
        assert!(feed(0, 8192).is_none());
        assert_eq!(buffer.read_offset(), source.len() as u64);
        assert!(buffer.pending.is_empty());
    }
}
