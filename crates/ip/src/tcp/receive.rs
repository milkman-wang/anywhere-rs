use bytes::Bytes;
use std::{collections::VecDeque, mem};

#[derive(Debug, Default)]
pub(crate) struct ReceiveBuffer {
    sealed: VecDeque<Bytes>,
    tail: Vec<u8>,
    unsealed_since: Option<u32>,
}

impl ReceiveBuffer {
    pub(crate) fn unsealed_since(&self) -> Option<u32> {
        self.unsealed_since
    }

    pub(crate) fn unread_len(&self) -> usize {
        self.sealed.iter().map(Bytes::len).sum::<usize>() + self.tail.len()
    }

    pub(crate) fn has_readable(&self, flushing: bool) -> bool {
        !self.sealed.is_empty() || (flushing && !self.tail.is_empty())
    }

    pub(crate) fn append(
        &mut self,
        bytes: &[u8],
        push: bool,
        ticks: u32,
        limit: usize,
        segment_size: usize,
    ) {
        if bytes.is_empty() {
            return;
        }
        let limit = limit.max(segment_size * 2);
        if !self.tail.is_empty() && self.tail.len() + bytes.len() > limit {
            self.seal();
        }
        if self.tail.capacity() == 0 {
            self.tail.reserve_exact(if push {
                bytes.len()
            } else {
                limit.max(bytes.len())
            });
        }
        self.tail.extend_from_slice(bytes);
        if push || self.tail.len() + segment_size > limit {
            self.seal();
        } else if self.unsealed_since.is_none() {
            self.unsealed_since = Some(ticks);
        }
    }

    pub(crate) fn append_shared(&mut self, data: Bytes) {
        self.seal();
        self.sealed.push_back(data);
    }

    pub(crate) fn seal(&mut self) {
        if !self.tail.is_empty() {
            self.sealed.push_back(mem::take(&mut self.tail).into());
        }
        self.unsealed_since = None;
    }

    pub(crate) fn next(&mut self, flushing: bool) -> Option<Bytes> {
        if let Some(chunk) = self.sealed.pop_front() {
            return Some(chunk);
        }
        if !flushing || self.tail.is_empty() {
            return None;
        }
        self.unsealed_since = None;
        Some(mem::take(&mut self.tail).into())
    }

    pub(crate) fn clear(&mut self) {
        *self = Self::default();
    }
}
