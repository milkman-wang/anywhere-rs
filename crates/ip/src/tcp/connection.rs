use std::{
    fmt, mem,
    net::SocketAddr,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError, Weak,
        atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
};

use super::{
    control::{ControlBlock, Effect, TcpState},
    key::ConnectionKey,
    segment::Segment,
    sequence::{before, earliest},
    stream::PendingConnection,
    tuning::{QUEUE_LIMIT, RECEIVE_SEAL_DELAY, SYN_RECEIVED_TIMEOUT, TIME_WAIT_TIMEOUT},
};
use crate::{
    clock::TickClock,
    decode::InboundSegment,
    error::ConnectionError,
    handler::Verdict,
    packet::OutboundPacket,
    stack::Shared,
    wire::{
        ipv6,
        tcp::{self, Flags},
    },
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Admission {
    Handshake,
    Pending,
    Accepted,
    Rejected,
}

#[derive(Debug)]
enum Publication {
    Output(OutboundPacket),
    Ready,
    Remove,
    DelayAcknowledgment,
    Wake(Waker),
}

#[derive(Debug)]
pub(crate) struct Grant {
    pub(crate) bytes: usize,
    pub(crate) segment_size: usize,
    pub(crate) buffers: Vec<Arc<[u8]>>,
    segments: usize,
}

#[derive(Debug)]
struct State {
    core: ControlBlock,
    started: bool,
    admission: Admission,
    admission_tick: u32,
    deferred_acknowledgment: Option<OutboundPacket>,
    delivered: usize,
    received_fin: bool,
    failure: Option<ConnectionError>,
    ended: bool,
    send_finished: bool,
    capacity_demand: usize,
    reader: Option<Waker>,
    writer: Option<Waker>,
    acknowledger: Option<Waker>,
    acknowledgment_queued: bool,
    publications: Vec<Publication>,
    draining: bool,
}

/// Offloaded payload handed to the device queue and not yet written, like TCP small queues.
pub(crate) struct SendQueue {
    bytes: AtomicUsize,
    waiting: AtomicBool,
    connection: Weak<Connection>,
}

impl SendQueue {
    #[cfg(test)]
    pub(crate) fn detached() -> Arc<Self> {
        Arc::new(Self {
            bytes: AtomicUsize::new(0),
            waiting: AtomicBool::new(false),
            connection: Weak::new(),
        })
    }

    pub(crate) fn add(&self, bytes: usize) {
        self.bytes.fetch_add(bytes, Ordering::SeqCst);
    }

    pub(crate) fn remove(&self, bytes: usize) {
        let left = self.bytes.fetch_sub(bytes, Ordering::SeqCst) - bytes;
        if left <= QUEUE_LIMIT / 2
            && self.waiting.load(Ordering::SeqCst)
            && self.waiting.swap(false, Ordering::SeqCst)
            && let Some(connection) = self.connection.upgrade()
        {
            connection.update(State::flush);
        }
    }

    pub(crate) fn is_full(&self) -> bool {
        if self.bytes.load(Ordering::SeqCst) < QUEUE_LIMIT {
            return false;
        }
        self.waiting.store(true, Ordering::SeqCst);
        // The writer may have caught up before it could see the flag.
        self.bytes.load(Ordering::SeqCst) >= QUEUE_LIMIT
    }
}

impl fmt::Debug for SendQueue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("SendQueue")
            .field(&self.bytes)
            .finish()
    }
}

pub(crate) struct Connection {
    key: ConnectionKey,
    generation: u64,
    stack: Arc<Shared>,
    state: Mutex<State>,
    scheduled: AtomicU32,
    lingering: AtomicBool,
}

impl fmt::Debug for Connection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Connection")
            .field("source", &self.key.remote)
            .field("destination", &self.key.local)
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl Connection {
    pub(crate) fn new(
        stack: Arc<Shared>,
        segment: &InboundSegment<'_>,
        initial_sequence: u32,
        generation: u64,
    ) -> Arc<Self> {
        let mut core = ControlBlock::new(
            segment,
            initial_sequence,
            stack.clock().now(),
            stack.delays_acknowledgment(),
            stack.growth(),
        );
        if segment.key.local.is_ipv6() {
            core.limit_segments(stack.ipv6_mtu() - ipv6::HEADER_LEN - tcp::HEADER_LEN);
        }
        let controlled = stack.controls_congestion();
        Arc::new_cyclic(|connection| {
            if controlled {
                core.control_congestion(Arc::new(SendQueue {
                    bytes: AtomicUsize::new(0),
                    waiting: AtomicBool::new(false),
                    connection: connection.clone(),
                }));
            }
            Self {
                key: segment.key,
                generation,
                stack,
                state: Mutex::new(State {
                    core,
                    started: false,
                    admission: Admission::Handshake,
                    admission_tick: 0,
                    deferred_acknowledgment: None,
                    delivered: 0,
                    received_fin: false,
                    failure: None,
                    ended: false,
                    send_finished: false,
                    capacity_demand: 0,
                    reader: None,
                    writer: None,
                    acknowledger: None,
                    acknowledgment_queued: false,
                    publications: Vec::new(),
                    draining: false,
                }),
                scheduled: AtomicU32::new(0),
                lingering: AtomicBool::new(false),
            }
        })
    }

    pub(crate) fn key(&self) -> &ConnectionKey {
        &self.key
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn source(&self) -> SocketAddr {
        self.key.remote
    }

    pub(crate) fn destination(&self) -> SocketAddr {
        self.key.local
    }

    pub(crate) fn is_open(&self) -> bool {
        !self.lock().ended
    }

    pub(crate) fn send_buffer_space(&self) -> usize {
        self.lock().core.send_buffer_space()
    }

    pub(crate) fn send_buffer_used(&self) -> usize {
        self.lock().core.send_buffer_used()
    }

    pub(crate) fn is_time_wait(&self) -> bool {
        self.lock().core.state() == TcpState::TimeWait
    }

    pub(crate) fn is_lingering(&self) -> bool {
        self.lingering.load(Ordering::Relaxed)
    }

    pub(crate) fn scheduled_deadline(&self) -> u32 {
        self.scheduled.load(Ordering::SeqCst)
    }

    pub(crate) fn input(self: &Arc<Self>, segments: &[InboundSegment<'_>]) -> usize {
        self.update(|state| {
            state.core.batching = true;
            let mut processed = 0;
            for segment in segments {
                if state.core.state() == TcpState::Closed {
                    break;
                }
                processed += 1;
                if !state.started {
                    state.started = true;
                    state.core.send_syn_ack();
                    if segment.header.flags.contains(Flags::SYN) {
                        continue;
                    }
                }
                if state.core.state() == TcpState::TimeWait {
                    state
                        .core
                        .time_wait_input(&segment.header, segment.payload.len());
                } else {
                    state.core.input(
                        &segment.header,
                        segment.options,
                        segment.payload,
                        segment.storage,
                    );
                }
                state.harvest();
            }
            state.core.batching = false;
            state.flush();
            processed
        })
    }

    pub(crate) fn flush_acknowledgment(self: &Arc<Self>) {
        self.update(|state| {
            state.acknowledgment_queued = false;
            state.core.flush_held_acknowledgment();
        });
    }

    pub(crate) fn expire(self: &Arc<Self>) -> u32 {
        self.update(|state| {
            let ticks = state.core.ticks();
            if let Some(since) = state.core.received.unsealed_since()
                && ticks.wrapping_sub(since) >= RECEIVE_SEAL_DELAY
            {
                state.core.received.seal();
                state.wake_reader();
            }
            match state.core.state() {
                TcpState::Closed => {}
                TcpState::TimeWait => {
                    if ticks.wrapping_sub(state.core.idle_since()) > TIME_WAIT_TIMEOUT {
                        state.core.terminate(false, None);
                        state.harvest();
                        state.finish(None);
                    }
                }
                _ if state.admission == Admission::Pending
                    && ticks.wrapping_sub(state.admission_tick) > SYN_RECEIVED_TIMEOUT =>
                {
                    state.core.terminate(true, Some(ConnectionError::Aborted));
                }
                _ => {
                    state.core.slow_tick();
                    state.flush();
                }
            }
        });
        self.scheduled_deadline()
    }

    pub(crate) fn resolve(self: &Arc<Self>, verdict: Verdict) -> bool {
        self.update(|state| {
            if state.admission != Admission::Pending || state.ended {
                return false;
            }
            match verdict {
                Verdict::Accept => {
                    state.admission = Admission::Accepted;
                    if let Some(packet) = state.deferred_acknowledgment.take() {
                        state.publications.push(Publication::Output(packet));
                    }
                    state.wake_reader();
                }
                Verdict::Reset | Verdict::Drop => {
                    state.admission = Admission::Rejected;
                    state.abort(verdict == Verdict::Reset);
                }
            }
            true
        })
    }

    pub(crate) fn reclaim_if_closing(self: &Arc<Self>) -> bool {
        self.update(|state| {
            let closing = matches!(
                state.core.state(),
                TcpState::TimeWait | TcpState::LastAck | TcpState::Closing
            );
            if closing {
                state.abort(false);
            }
            closing
        })
    }

    pub(crate) fn poll_receive(
        self: &Arc<Self>,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<bytes::Bytes>, ConnectionError>> {
        self.update(|state| {
            if state.admission == Admission::Accepted
                && let Some(chunk) = state.core.received.next(state.received_fin || state.ended)
            {
                state.delivered += chunk.len();
                return Poll::Ready(Ok(Some(chunk)));
            }
            if let Some(failure) = state.failure {
                return Poll::Ready(Err(failure));
            }
            if state.ended || state.received_fin {
                return Poll::Ready(Ok(None));
            }
            park(&mut state.reader, context);
            Poll::Pending
        })
    }

    pub(crate) fn consume(self: &Arc<Self>, count: usize) -> bool {
        if count == 0 {
            return false;
        }
        self.update(|state| {
            let consumed = count.min(state.delivered);
            state.delivered -= consumed;
            let waited = state.core.consume(consumed);
            state.core.output();
            waited
        })
    }

    pub(crate) fn send(
        self: &Arc<Self>,
        context: Option<&mut Context<'_>>,
        data: &[u8],
    ) -> Poll<Result<usize, ConnectionError>> {
        self.send_with(context, data.len(), |core| core.write(data))
    }

    pub(crate) fn send_with(
        self: &Arc<Self>,
        context: Option<&mut Context<'_>>,
        demand: usize,
        write: impl FnOnce(&mut ControlBlock) -> usize,
    ) -> Poll<Result<usize, ConnectionError>> {
        if demand == 0 {
            return Poll::Ready(Ok(0));
        }
        self.update(|state| {
            if !state.is_writable() {
                return Poll::Ready(Err(state.error()));
            }
            let capacity = state.core.send_capacity(demand);
            let written = if context.is_none() || capacity.bytes >= capacity.threshold {
                write(&mut state.core)
            } else {
                0
            };
            if written > 0 {
                state.capacity_demand = 0;
                state.core.output();
                return Poll::Ready(Ok(written));
            }
            match context {
                Some(context) => {
                    state.capacity_demand = capacity.threshold;
                    park(&mut state.writer, context);
                    Poll::Pending
                }
                None => Poll::Ready(Ok(0)),
            }
        })
    }

    pub(crate) fn poll_grant(
        self: &Arc<Self>,
        context: &mut Context<'_>,
        limit: usize,
    ) -> Poll<Result<Grant, ConnectionError>> {
        self.update(|state| {
            if !state.is_writable() {
                return Poll::Ready(Err(state.error()));
            }
            let capacity = state.core.send_capacity(limit);
            if capacity.bytes < capacity.threshold {
                state.capacity_demand = capacity.threshold;
                park(&mut state.writer, context);
                return Poll::Pending;
            }
            state.capacity_demand = 0;
            let mut bytes = limit.min(capacity.bytes);
            if bytes > capacity.segment_size {
                bytes -= bytes % capacity.segment_size;
            }
            let segments = bytes.div_ceil(capacity.segment_size);
            state.core.reserve(bytes, segments);
            Poll::Ready(Ok(Grant {
                bytes,
                segment_size: capacity.segment_size,
                buffers: state
                    .core
                    .buffers
                    .take_batch(capacity.segment_size, segments),
                segments,
            }))
        })
    }

    pub(crate) fn commit(
        self: &Arc<Self>,
        grant: Grant,
        segments: Vec<Segment>,
    ) -> Result<(), ConnectionError> {
        self.update(|state| {
            state.core.release(grant.bytes, grant.segments);
            if segments.is_empty() {
                state.wake_writers();
                return Ok(());
            }
            if !state.is_writable() || !state.core.enqueue(segments) {
                return Err(state.error());
            }
            state.core.output();
            state.harvest();
            state.wake_writers();
            Ok(())
        })
    }

    pub(crate) fn shutdown_write(self: &Arc<Self>) {
        self.update(|state| {
            if state.ended {
                return;
            }
            state.send_finished = true;
            state.core.shutdown_send();
            state.flush();
        });
    }

    pub(crate) fn poll_acknowledged(
        self: &Arc<Self>,
        context: &mut Context<'_>,
    ) -> Poll<Result<(), ConnectionError>> {
        self.update(|state| {
            if let Some(failure) = state.failure {
                return Poll::Ready(Err(failure));
            }
            if state.core.is_drained() {
                return Poll::Ready(Ok(()));
            }
            if state.ended {
                return Poll::Ready(Err(ConnectionError::Closed));
            }
            park(&mut state.acknowledger, context);
            Poll::Pending
        })
    }

    pub(crate) fn close(self: &Arc<Self>, discarding_received: bool) {
        self.update(|state| {
            if state.ended {
                return;
            }
            if discarding_received {
                let unconsumed = state.core.unconsumed(mem::take(&mut state.delivered));
                state.core.consume(unconsumed);
            }
            state.core.received.clear();
            state.core.close();
            state.finish(None);
            state.core.output();
        });
    }

    pub(crate) fn terminate(self: &Arc<Self>, reset: bool) {
        self.update(|state| state.abort(reset));
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn update<T>(self: &Arc<Self>, body: impl FnOnce(&mut State) -> T) -> T {
        let now = self.stack.clock().now();
        let (result, drain, previous, deadline) = {
            let mut state = self.lock();
            state.core.advance(now);
            let result = body(&mut state);
            state.harvest();
            if state.core.acknowledgment_held() && !state.acknowledgment_queued {
                state.acknowledgment_queued = true;
                state.publications.push(Publication::DelayAcknowledgment);
            }
            let drain = !state.draining && !state.publications.is_empty();
            state.draining |= drain;
            let deadline = state.deadline().map_or(0, |deadline| deadline.max(1));
            let previous = self.scheduled.swap(deadline, Ordering::SeqCst);
            self.lingering.store(
                matches!(state.core.state(), TcpState::TimeWait | TcpState::Closed),
                Ordering::Relaxed,
            );
            (result, drain, previous, deadline)
        };
        if drain {
            self.drain();
        }
        if deadline != 0 && (previous == 0 || before(deadline, previous)) {
            self.stack.schedule(deadline);
        }
        result
    }

    fn drain(self: &Arc<Self>) {
        let mut batch = Vec::new();
        loop {
            {
                let mut state = self.lock();
                mem::swap(&mut batch, &mut state.publications);
                if batch.is_empty() {
                    state.draining = false;
                    return;
                }
            }
            if matches!(&batch[..], [Publication::Output(_)]) {
                if let Some(Publication::Output(packet)) = batch.pop() {
                    self.stack.output_tcp_packet(&self.key, packet);
                }
                continue;
            }
            let mut packets = Vec::new();
            for publication in batch.drain(..) {
                if let Publication::Output(packet) = publication {
                    packets.push(packet);
                    continue;
                }
                if !packets.is_empty() {
                    self.stack.output_tcp(&self.key, mem::take(&mut packets));
                }
                match publication {
                    Publication::Output(_) => {}
                    Publication::Ready => {
                        self.stack.accept(PendingConnection::new(Arc::clone(self)))
                    }
                    Publication::Remove => self.stack.remove(self),
                    Publication::DelayAcknowledgment => {
                        self.stack.delay_acknowledgment(Arc::clone(self))
                    }
                    Publication::Wake(waker) => waker.wake(),
                }
            }
            if !packets.is_empty() {
                self.stack.output_tcp(&self.key, packets);
            }
        }
    }
}

impl State {
    fn is_writable(&self) -> bool {
        !self.ended && !self.send_finished
    }

    fn error(&self) -> ConnectionError {
        self.failure.unwrap_or(ConnectionError::Closed)
    }

    fn deadline(&self) -> Option<u32> {
        let mut deadline = self.core.next_deadline();
        if self.admission == Admission::Pending && self.core.state() < TcpState::TimeWait {
            let expiry = TickClock::align(self.admission_tick, SYN_RECEIVED_TIMEOUT + 1);
            deadline = earliest(deadline, expiry);
        }
        if let Some(since) = self.core.received.unsealed_since() {
            deadline = earliest(deadline, TickClock::align(since, RECEIVE_SEAL_DELAY));
        }
        let now = self.core.ticks();
        deadline.map(|deadline| {
            if before(now, deadline) {
                deadline
            } else {
                now.wrapping_add(1)
            }
        })
    }

    fn harvest(&mut self) {
        if self.core.effects.is_empty() {
            return;
        }
        let mut effects = mem::take(&mut self.core.effects);
        for effect in effects.drain(..) {
            match effect {
                Effect::Packet(packet) if self.admission == Admission::Pending => {
                    self.deferred_acknowledgment = Some(packet);
                }
                Effect::Packet(packet) | Effect::Reset(packet) => {
                    self.publications.push(Publication::Output(packet));
                }
                Effect::Readable => self.wake_reader(),
                Effect::Acknowledged => self.wake_writers(),
                Effect::Ready => {
                    if self.admission == Admission::Handshake {
                        self.admission = Admission::Pending;
                        self.admission_tick = self.core.ticks();
                        self.publications.push(Publication::Ready);
                    }
                }
                Effect::Fin => {
                    self.received_fin = true;
                    self.wake_reader();
                }
                Effect::Failed(error) => self.finish(Some(error)),
                Effect::Ended => self.finish(None),
                Effect::Removed => self.publications.push(Publication::Remove),
            }
        }
        if self.core.effects.is_empty() {
            self.core.effects = effects;
        }
    }

    fn flush(&mut self) {
        self.core.output();
        self.harvest();
        self.wake_writers();
    }

    fn abort(&mut self, reset: bool) {
        self.core.terminate(reset, Some(ConnectionError::Aborted));
        self.harvest();
        self.finish(Some(ConnectionError::Aborted));
    }

    fn finish(&mut self, error: Option<ConnectionError>) {
        if !self.ended {
            self.failure = error;
        }
        self.ended = true;
        // Normal close can leave unacknowledged data. Purge or Drop returns its growth budget.
        if error.is_some() {
            self.admission = Admission::Rejected;
            self.core.received.clear();
        }
        self.deferred_acknowledgment = None;
        self.wake_reader();
        self.wake_writers();
    }

    fn wake_reader(&mut self) {
        if let Some(waker) = self.reader.take() {
            self.publications.push(Publication::Wake(waker));
        }
    }

    fn wake_writers(&mut self) {
        let closed = self.ended || self.send_finished;
        if self.writer.is_some() && (closed || self.core.fillable() >= self.capacity_demand.max(1))
        {
            self.publications
                .extend(self.writer.take().map(Publication::Wake));
        }
        if self.acknowledger.is_some() && (self.ended || self.core.is_drained()) {
            self.publications
                .extend(self.acknowledger.take().map(Publication::Wake));
        }
    }
}

fn park(slot: &mut Option<Waker>, context: &mut Context<'_>) {
    match slot {
        Some(waker) if waker.will_wake(context.waker()) => {}
        _ => *slot = Some(context.waker().clone()),
    }
}
