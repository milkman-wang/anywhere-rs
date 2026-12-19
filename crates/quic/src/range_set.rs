use std::ops::Range;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RangeSet {
    ranges: Vec<Range<u64>>,
}

impl RangeSet {
    pub(crate) fn from_range(range: Range<u64>) -> Self {
        let mut set = Self::default();
        set.insert(range);
        set
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    pub(crate) fn len(&self) -> usize {
        self.ranges.len()
    }

    pub(crate) fn first(&self) -> Option<&Range<u64>> {
        self.ranges.first()
    }

    pub(crate) fn ranges(&self) -> &[Range<u64>] {
        &self.ranges
    }

    pub(crate) fn total_len(&self) -> u64 {
        self.ranges
            .iter()
            .map(|range| range.end - range.start)
            .sum()
    }

    fn first_ending_after(&self, value: u64) -> usize {
        self.ranges.partition_point(|range| range.end <= value)
    }

    pub(crate) fn contains(&self, value: u64) -> bool {
        self.ranges
            .get(self.first_ending_after(value))
            .is_some_and(|range| range.start <= value)
    }

    pub(crate) fn insert(&mut self, range: Range<u64>) {
        if range.is_empty() {
            return;
        }
        let mut merged = range.clone();
        let mut start = self.first_ending_after(range.start);
        if start > 0 && self.ranges[start - 1].end == range.start {
            start -= 1;
        }
        let mut end = start;
        while let Some(existing) = self.ranges.get(end) {
            if existing.start > merged.end {
                break;
            }
            merged = merged.start.min(existing.start)..merged.end.max(existing.end);
            end += 1;
        }
        self.ranges.splice(start..end, [merged]);
    }

    pub(crate) fn insert_value(&mut self, value: u64) {
        // In-order packets extend the last range in both the duplicate and ACK sets.
        if let Some(last) = self.ranges.last_mut()
            && last.end == value
        {
            last.end = value.saturating_add(1);
            return;
        }
        self.insert(value..value.saturating_add(1));
    }

    pub(crate) fn remove(&mut self, range: Range<u64>) {
        if range.is_empty() || self.ranges.is_empty() {
            return;
        }
        let start = self.first_ending_after(range.start);
        let mut replacement = [None, None];
        let mut end = start;
        while let Some(existing) = self.ranges.get(end) {
            if existing.start >= range.end {
                break;
            }
            if existing.start < range.start {
                replacement[0] = Some(existing.start..range.start);
            }
            if existing.end > range.end {
                replacement[1] = Some(range.end..existing.end);
            }
            end += 1;
        }
        if start < end {
            self.ranges
                .splice(start..end, replacement.into_iter().flatten());
        }
    }

    pub(crate) fn remove_below(&mut self, value: u64) {
        self.remove(0..value);
    }

    pub(crate) fn remove_first(&mut self) {
        if !self.ranges.is_empty() {
            self.ranges.remove(0);
        }
    }

    pub(crate) fn clear(&mut self) {
        self.ranges.clear();
    }

    pub(crate) fn fill_first_gap(&mut self) {
        let start = self.first_missing_from(0);
        let end = self
            .ranges
            .get(self.first_ending_after(start))
            .map_or(u64::MAX, |range| range.start);
        self.insert(start..end);
    }

    pub(crate) fn first_missing_from(&self, value: u64) -> u64 {
        match self.ranges.get(self.first_ending_after(value)) {
            Some(range) if range.start <= value => range.end,
            _ => value,
        }
    }
}
