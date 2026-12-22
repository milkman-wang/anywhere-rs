use std::time::{Duration, Instant};

use super::sequence::{at_or_before, before};

const INITIAL_SEGMENTS: u32 = 10;
const MAX_WINDOW: u32 = 1 << 30;
const MAX_RANGES: usize = 128;
const SETTLED_SAMPLES: u8 = 8;
const DUPLICATE_SEGMENTS: u32 = 3;
const MAX_REORDERING: u32 = 300;
const MIN_DRAIN_TIME: Duration = Duration::from_micros(500);
const BETA: f32 = 0.7;
const CUBIC: f32 = 0.4;
const FRIENDLY_GAIN: f32 = 3.0 * (1.0 - BETA) / (1.0 + BETA);

/// CUBIC window and SACK scoreboard (RFC 9438, RFC 6675) for peers across a real network.
#[derive(Debug)]
pub(crate) struct Congestion {
    window: u32,
    threshold: u32,
    peak: f32,
    epoch: Option<Epoch>,
    /// Recovery ends when this sequence is acknowledged.
    recovery: Option<u32>,
    /// The timer has requeued everything, so selective blocks no longer describe the queue.
    timed_out: bool,
    sacked: Vec<(u32, u32)>,
    sacked_bytes: u32,
    /// Lost ranges below this sequence have been sent again.
    resent: u32,
    /// Selective blocks beyond this sequence mean that the repeated front was lost as well.
    resent_edge: u32,
    /// Segments that may arrive after later ones without being lost.
    reordering: u32,
    /// Selective data that marks an earlier gap as lost, in bytes.
    needed: u32,
    undo: Option<Undo>,
    delivered: u32,
    drained: Option<(Instant, u32)>,
    sample: Option<(Instant, u32)>,
    round_trip: Duration,
    /// Round trips measured since the send buffer last grew, and the rate it had reached.
    samples: u8,
    rate: f32,
}

/// The window before recovery, restored if every repeated byte turns out to be a duplicate.
#[derive(Debug)]
struct Undo {
    window: u32,
    threshold: u32,
    /// Repeated ranges that the peer has not reported as duplicates.
    repeated: Vec<(u32, u32)>,
    /// Reports about the repeats have arrived once this sequence is acknowledged.
    expiry: Option<u32>,
}

#[derive(Debug)]
struct Epoch {
    start: Instant,
    inflection: f32,
    estimate: f32,
}

impl Congestion {
    pub(crate) fn new(mss: usize) -> Self {
        Self {
            window: INITIAL_SEGMENTS * mss as u32,
            threshold: MAX_WINDOW,
            peak: 0.0,
            epoch: None,
            recovery: None,
            timed_out: false,
            sacked: Vec::new(),
            sacked_bytes: 0,
            resent: 0,
            resent_edge: 0,
            reordering: DUPLICATE_SEGMENTS,
            needed: 0,
            undo: None,
            delivered: 0,
            drained: None,
            sample: None,
            round_trip: Duration::ZERO,
            samples: 0,
            rate: 0.0,
        }
    }

    pub(crate) fn window(&self) -> u32 {
        self.window
    }

    /// Whether the last growth of the send buffer raised the rate rather than the queueing delay.
    pub(crate) fn benefits(&self, buffer: u32) -> bool {
        self.samples >= SETTLED_SAMPLES && self.rate_with(buffer) >= self.rate * 1.5
    }

    pub(crate) fn grown(&mut self, buffer: u32) {
        self.rate = self.rate_with(buffer);
        self.samples = 0;
    }

    fn rate_with(&self, buffer: u32) -> f32 {
        buffer as f32 / self.round_trip.as_secs_f32().max(1e-6)
    }

    pub(crate) fn in_recovery(&self) -> bool {
        self.recovery.is_some()
    }

    /// Sequence space that may be outstanding past the cumulative acknowledgment.
    pub(crate) fn allowance(&self, acknowledged: u32, mss: u32) -> u32 {
        self.window.max(mss) + self.sacked_bytes + self.pending_loss(acknowledged)
    }

    pub(crate) fn sent(&mut self, end: u32) {
        if self.sample.is_none() && self.recovery.is_none() {
            self.sample = Some((Instant::now(), end));
        }
    }

    pub(crate) fn acknowledge(&mut self, from: u32, to: u32, send_next: u32, mss: u32) {
        let acked = to.wrapping_sub(from);
        let flight = send_next.wrapping_sub(from);
        self.delivered = self.delivered.saturating_add(acked);
        // The gap closed without a repeat, so the segment was late rather than lost.
        let closed = self
            .sacked
            .first()
            .is_some_and(|range| at_or_before(range.0, to));
        let unrepeated = self.recovery.is_none()
            || self
                .undo
                .as_ref()
                .is_some_and(|undo| undo.expiry.is_none() && undo.repeated.is_empty());
        if closed && unrepeated {
            self.reordering = self
                .reordering
                .max(self.sacked_bytes / mss + 1)
                .min(MAX_REORDERING);
            if self.recovery.is_some() {
                self.revert();
            }
        }
        while let Some(first) = self.sacked.first_mut() {
            if before(to, first.0) {
                break;
            }
            let covered = earlier(to, first.1).wrapping_sub(first.0);
            self.sacked_bytes -= covered;
            first.0 = first.0.wrapping_add(covered);
            if first.0 != first.1 {
                break;
            }
            self.sacked.remove(0);
        }
        if let Some((start, end)) = self.sample
            && at_or_before(end, to)
        {
            let sample = start.elapsed();
            self.round_trip = if self.round_trip.is_zero() {
                sample
            } else {
                (self.round_trip * 7 + sample) / 8
            };
            self.sample = None;
            self.samples = self.samples.saturating_add(1);
        }
        if self
            .undo
            .as_ref()
            .and_then(|undo| undo.expiry)
            .is_some_and(|expiry| before(expiry, to))
        {
            self.undo = None;
        }
        if let Some(point) = self.recovery {
            if before(to, point) {
                self.resent_edge = send_next;
                if self.timed_out {
                    self.grow(acked, mss);
                }
                return;
            }
            self.recovery = None;
            if let Some(undo) = &mut self.undo {
                undo.expiry = Some(send_next);
            }
            if !self.timed_out {
                self.window = self.threshold;
            }
            self.timed_out = false;
        }
        // A window the application does not fill says nothing about the path.
        let limited = if self.window < self.threshold {
            self.window / 2 < flight
        } else {
            self.window / 3 * 2 < flight
        };
        if limited {
            self.grow(acked, mss);
        }
    }

    pub(crate) fn select(
        &mut self,
        blocks: impl Iterator<Item = (u32, u32)> + Clone,
        reported: u32,
        acknowledged: u32,
        send_next: u32,
    ) {
        let mut blocks = blocks.peekable();
        // RFC 2883: a duplicate comes first, below the acknowledgment or inside the next block.
        if let Some(&(left, right)) = blocks.peek() {
            let mut rest = blocks.clone();
            rest.next();
            let inside =
                |next: (u32, u32)| at_or_before(next.0, left) && at_or_before(right, next.1);
            if at_or_before(right, reported) || rest.next().is_some_and(inside) {
                self.repeated_needlessly(left, right);
                blocks.next();
            }
        }
        if self.timed_out {
            return;
        }
        let known = self.sacked_bytes;
        let flight = send_next.wrapping_sub(acknowledged);
        for (left, right) in blocks {
            let start = left.wrapping_sub(acknowledged);
            let end = right.wrapping_sub(acknowledged);
            if 0 < start && start < end && end <= flight {
                self.insert(left, right);
            }
        }
        self.delivered = self
            .delivered
            .saturating_add(self.sacked_bytes.saturating_sub(known));
    }

    fn repeated_needlessly(&mut self, left: u32, right: u32) {
        self.reordering = (self.reordering * 2).min(MAX_REORDERING);
        let Some(undo) = &mut self.undo else {
            return;
        };
        if undo.repeated.is_empty() {
            return;
        }
        undo.repeated = undo
            .repeated
            .iter()
            .flat_map(|&(start, end)| {
                [
                    (start, earlier(end, later(start, left))),
                    (later(start, earlier(end, right)), end),
                ]
            })
            .filter(|(start, end)| before(*start, *end))
            .collect();
        if undo.repeated.is_empty() {
            self.revert();
        }
    }

    fn revert(&mut self) {
        if let Some(undo) = self.undo.take() {
            self.window = self.window.max(undo.window);
            self.threshold = self.threshold.max(undo.threshold);
            self.epoch = None;
            self.recovery = None;
        }
    }

    /// Enters recovery once enough data beyond the first gap has arrived.
    pub(crate) fn detect(&mut self, acknowledged: u32, send_next: u32, mss: u32) {
        let flight = send_next.wrapping_sub(acknowledged);
        self.needed = (self.reordering * mss)
            .min(flight / 4 * 3)
            .max(DUPLICATE_SEGMENTS * mss);
        let needed = self.needed;
        if self.sacked_bytes < needed || self.timed_out {
            return;
        }
        if self.recovery.is_none() {
            self.enter(acknowledged, send_next, mss);
        } else if before(acknowledged, self.resent) {
            let beyond: u32 = self
                .sacked
                .iter()
                .rev()
                .take_while(|range| before(self.resent_edge, range.1))
                .map(|range| range.1.wrapping_sub(later(range.0, self.resent_edge)))
                .sum();
            if beyond >= needed {
                self.enter(acknowledged, send_next, mss);
            }
        }
    }

    pub(crate) fn enter(&mut self, acknowledged: u32, send_next: u32, mss: u32) {
        self.undo = self.recovery.is_none().then_some(Undo {
            window: self.window,
            threshold: self.threshold,
            repeated: Vec::new(),
            expiry: None,
        });
        self.reduce(send_next.wrapping_sub(acknowledged), mss);
        self.window = self.threshold;
        self.recovery = Some(send_next);
        self.resent = acknowledged;
        self.resent_edge = send_next;
        self.sample = None;
    }

    pub(crate) fn time_out(&mut self, acknowledged: u32, send_next: u32, mss: u32) {
        if !self.timed_out {
            self.reduce(send_next.wrapping_sub(acknowledged), mss);
        }
        self.window = mss;
        self.undo = None;
        self.timed_out = true;
        self.recovery = Some(send_next);
        self.sacked.clear();
        self.sacked_bytes = 0;
        self.sample = None;
    }

    /// The next lost range to repeat now, bounded by the window and by what has been delivered.
    pub(crate) fn next_loss(
        &self,
        acknowledged: u32,
        send_next: u32,
        mss: u32,
    ) -> Option<(u32, u32)> {
        if self.recovery.is_none() || self.timed_out {
            return None;
        }
        let (start, end) = self
            .losses(acknowledged)
            .map(|(start, end)| (later(start, self.resent), end))
            .find(|(start, end)| before(*start, *end))?;
        let flight = send_next
            .wrapping_sub(acknowledged)
            .saturating_sub(self.sacked_bytes + self.pending_loss(acknowledged));
        // The front always goes out. Everything else waits for room.
        let mut room = self.window.saturating_sub(flight).min(self.delivered * 2);
        if self.resent == acknowledged {
            room = room.max(mss);
        }
        let room = room / mss * mss;
        (room > 0).then(|| (start, start.wrapping_add(end.wrapping_sub(start).min(room))))
    }

    /// Whether the application reads more than half of the window in one round trip.
    pub(crate) fn drained(&mut self, bytes: u32, window: u32) -> bool {
        let (start, total) = self.drained.get_or_insert_with(|| (Instant::now(), 0));
        *total = total.saturating_add(bytes);
        if start.elapsed() < self.round_trip.max(MIN_DRAIN_TIME) {
            return false;
        }
        let limited = *total > window / 2;
        self.drained = None;
        limited
    }

    pub(crate) fn round_trip(&self) -> Duration {
        self.round_trip
    }

    pub(crate) fn repeated(&mut self, start: u32, end: u32) {
        if let Some(undo) = &mut self.undo {
            match undo.repeated.last_mut() {
                Some(last) if last.1 == start => last.1 = end,
                _ => undo.repeated.push((start, end)),
            }
        }
        self.delivered = self
            .delivered
            .saturating_sub(end.wrapping_sub(self.resent) / 2);
        self.resent = end;
    }

    /// Call after each output pass. Unused credit does not accumulate into a burst.
    pub(crate) fn settle(&mut self) {
        self.delivered = 0;
    }

    fn losses(&self, acknowledged: u32) -> impl Iterator<Item = (u32, u32)> {
        let mut above = self.sacked_bytes;
        let mut start = acknowledged;
        self.sacked.iter().map_while(move |&(left, right)| {
            let hole = (start, left);
            let lost = above >= self.needed;
            above -= right.wrapping_sub(left);
            start = right;
            lost.then_some(hole)
        })
    }

    fn pending_loss(&self, acknowledged: u32) -> u32 {
        if self.recovery.is_none() || self.timed_out {
            return 0;
        }
        self.losses(acknowledged)
            .map(|(start, end)| {
                let start = later(start, self.resent);
                if before(start, end) {
                    end.wrapping_sub(start)
                } else {
                    0
                }
            })
            .sum()
    }

    fn insert(&mut self, mut left: u32, mut right: u32) {
        let first = self.sacked.partition_point(|range| before(range.1, left));
        let last = self
            .sacked
            .partition_point(|range| at_or_before(range.0, right));
        if first == last && self.sacked.len() == MAX_RANGES {
            return;
        }
        for range in &self.sacked[first..last] {
            self.sacked_bytes -= range.1.wrapping_sub(range.0);
            left = earlier(left, range.0);
            right = later(right, range.1);
        }
        self.sacked_bytes += right.wrapping_sub(left);
        self.sacked.splice(first..last, [(left, right)]);
    }

    fn reduce(&mut self, flight: u32, mss: u32) {
        let window = self.window.min(flight) as f32 / mss as f32;
        // Release bandwidth faster while another flow is taking it.
        self.peak = if window < self.peak {
            window * (1.0 + BETA) / 2.0
        } else {
            window
        };
        self.threshold = ((window * BETA) as u32).max(2) * mss;
        self.epoch = None;
    }

    fn grow(&mut self, acked: u32, mss: u32) {
        if self.window < self.threshold {
            self.window = self.window.saturating_add(acked).min(self.threshold);
            return;
        }
        let unit = mss as f32;
        let window = self.window as f32 / unit;
        let acked = acked as f32 / unit;
        let epoch = self.epoch.get_or_insert_with(|| {
            self.peak = self.peak.max(window);
            Epoch {
                start: Instant::now(),
                inflection: ((self.peak - window) / CUBIC).cbrt(),
                estimate: window,
            }
        });
        let elapsed = (epoch.start.elapsed() + self.round_trip).as_secs_f32();
        let target =
            (self.peak + CUBIC * (elapsed - epoch.inflection).powi(3)).clamp(window, window * 1.5);
        epoch.estimate += FRIENDLY_GAIN * acked / window;
        let next = (window + (target - window) / window * acked).max(epoch.estimate);
        self.window = ((next * unit) as u32).clamp(self.window, MAX_WINDOW);
    }
}

fn earlier(a: u32, b: u32) -> u32 {
    if before(a, b) { a } else { b }
}

fn later(a: u32, b: u32) -> u32 {
    if before(a, b) { b } else { a }
}
