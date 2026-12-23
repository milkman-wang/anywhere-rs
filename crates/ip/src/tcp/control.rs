use std::{collections::VecDeque, mem, ops::Range, sync::Arc, time::Instant};

use super::{
    congestion::Congestion,
    connection::SendQueue,
    growth::Growth,
    receive::ReceiveBuffer,
    segment::{self, Buffers, Segment},
    sequence::{at_or_before, before, between, earliest},
    template::{Fields, PacketTemplate},
    tuning::{
        FAST_TURNOVER_MICROS, FIN_WAIT_2_TIMEOUT, INITIAL_MSS, INITIAL_RTO, LAST_ACK_TIMEOUT,
        MAX_OFFLOAD_LEN, MAX_PACKET_LEN, MAX_RETRANSMISSIONS, MAX_SEND_SCALE,
        MIN_RECEIVE_CHUNK_SIZE, PERSIST_BACKOFF, RECEIVE_CHUNK_SIZE, RECEIVE_SCALE, RESET_WINDOW,
        RETRANSMISSION_BACKOFF, SEND_BUFFER, SEND_QUEUE_LIMIT, SYN_RECEIVED_TIMEOUT,
        TIME_WAIT_TIMEOUT, TURNOVERS_BEFORE_GROWTH, WINDOW,
    },
};
use crate::{
    clock::TickClock,
    decode::InboundSegment,
    error::ConnectionError,
    packet::OutboundPacket,
    wire::{
        ipv4, ipv6,
        tcp::{self, Flags, MAX_SELECTIVE_BLOCKS, Options, SelectiveBlock, TcpHeader},
    },
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum TcpState {
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    Closed,
}

#[derive(Debug)]
pub(crate) enum Effect {
    Packet(OutboundPacket),
    Reset(OutboundPacket),
    Readable,
    Acknowledged,
    Ready,
    Fin,
    Ended,
    Removed,
    Failed(ConnectionError),
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct SendCapacity {
    pub(crate) bytes: usize,
    pub(crate) segment_size: usize,
    pub(crate) threshold: usize,
}

#[derive(Debug)]
struct OutOfOrderSegment {
    sequence: u32,
    payload: Vec<u8>,
    fin: bool,
    push: bool,
}

impl OutOfOrderSegment {
    fn sequence_len(&self) -> u32 {
        self.payload.len() as u32 + u32::from(self.fin)
    }

    fn data_end(&self) -> u32 {
        self.sequence.wrapping_add(self.payload.len() as u32)
    }
}

#[derive(Debug, Default)]
struct Arrival {
    acknowledged: u32,
    data: Option<Range<usize>>,
    push: bool,
    fin: bool,
    closed: bool,
}

#[derive(Debug)]
pub(crate) struct ControlBlock {
    template: PacketTemplate,
    growth: Arc<Growth>,
    delays_acknowledgment: bool,
    max_segment_size: u16,
    ticks: u32,
    state: TcpState,
    attached: bool,
    pub(crate) batching: bool,
    pub(crate) effects: Vec<Effect>,
    pub(crate) received: ReceiveBuffer,

    acknowledge_now: bool,
    acknowledgment_held: bool,
    in_fast_recovery: bool,
    receive_closed: bool,
    window_scaling: bool,
    selective_acknowledgment: bool,
    idle_since: u32,

    receive_next: u32,
    receive_window: u32,
    announced_window: u32,
    announced_edge: u32,
    receive_scale: u8,
    observed_segment_size: usize,
    out_of_order: VecDeque<OutOfOrderSegment>,
    out_of_order_bytes: usize,
    selective_blocks: Vec<SelectiveBlock>,
    contiguous: Vec<(Vec<u8>, bool)>,

    mss: u16,
    send_scale: u8,
    send_next: u32,
    send_buffered: u32,
    send_window: u32,
    max_send_window: u32,
    window_update_sequence: u32,
    window_update_acknowledgment: u32,
    send_buffer: u32,
    acknowledged: u32,
    unsent: VecDeque<Segment>,
    unacked: VecDeque<Segment>,
    pub(crate) buffers: Buffers,
    unsent_oversize: usize,
    reserved_segments: usize,
    congestion: Option<Box<Congestion>>,
    queue: Option<Arc<SendQueue>>,

    retransmission_start: Option<u32>,
    retransmission_timeout: i16,
    smoothed_round_trip: i16,
    round_trip_variance: i16,
    retransmissions: u8,
    duplicate_acknowledgments: u8,
    round_trip_start: Option<u32>,
    round_trip_sequence: u32,
    persist_start: u32,
    persist_backoff: u8,
    persist_probes: u8,

    window_limit: u32,
    send_buffer_limit: u32,
    reserved_growth: usize,
    window_exhausted_at: Option<Instant>,
    fast_window_turnovers: u8,
}

impl ControlBlock {
    pub(crate) fn new(
        segment: &InboundSegment<'_>,
        initial_sequence: u32,
        ticks: u32,
        delays_acknowledgment: bool,
        growth: Arc<Growth>,
    ) -> Self {
        let key = segment.key;
        let peer_sequence = segment.header.sequence;
        let peer_window = u32::from(segment.header.window);
        let network_header = if key.local.is_ipv6() {
            ipv6::HEADER_LEN
        } else {
            ipv4::HEADER_LEN
        };
        let mut block = Self {
            template: PacketTemplate::new(key.local, key.remote),
            growth,
            delays_acknowledgment,
            max_segment_size: (MAX_PACKET_LEN - network_header - tcp::HEADER_LEN) as u16,
            ticks,
            state: TcpState::SynReceived,
            attached: true,
            batching: false,
            effects: Vec::new(),
            received: ReceiveBuffer::default(),

            acknowledge_now: false,
            acknowledgment_held: false,
            in_fast_recovery: false,
            receive_closed: false,
            window_scaling: false,
            selective_acknowledgment: false,
            idle_since: ticks,

            receive_next: peer_sequence.wrapping_add(1),
            receive_window: 0xFFFF,
            announced_window: 0xFFFF,
            announced_edge: peer_sequence.wrapping_add(1),
            receive_scale: 0,
            observed_segment_size: 0,
            out_of_order: VecDeque::new(),
            out_of_order_bytes: 0,
            selective_blocks: Vec::new(),
            contiguous: Vec::new(),

            mss: INITIAL_MSS,
            send_scale: 0,
            send_next: initial_sequence,
            send_buffered: initial_sequence,
            send_window: peer_window,
            max_send_window: peer_window,
            window_update_sequence: peer_sequence.wrapping_sub(1),
            window_update_acknowledgment: initial_sequence,
            send_buffer: SEND_BUFFER,
            acknowledged: initial_sequence,
            unsent: VecDeque::new(),
            unacked: VecDeque::new(),
            buffers: Buffers::default(),
            unsent_oversize: 0,
            reserved_segments: 0,
            congestion: None,
            queue: None,

            retransmission_start: None,
            retransmission_timeout: INITIAL_RTO,
            smoothed_round_trip: 0,
            round_trip_variance: INITIAL_RTO,
            retransmissions: 0,
            duplicate_acknowledgments: 0,
            round_trip_start: None,
            round_trip_sequence: 0,
            persist_start: 0,
            persist_backoff: 0,
            persist_probes: 0,

            window_limit: WINDOW,
            send_buffer_limit: SEND_BUFFER,
            reserved_growth: 0,
            window_exhausted_at: None,
            fast_window_turnovers: 0,
        };
        block.parse_options(segment.options);
        block.mss = block.mss.min(block.max_segment_size);
        block
    }

    pub(crate) fn limit_segments(&mut self, limit: usize) {
        self.max_segment_size = usize::from(self.max_segment_size).min(limit) as u16;
        self.mss = self.mss.min(self.max_segment_size);
    }

    pub(crate) fn control_congestion(&mut self, queue: Arc<SendQueue>) {
        self.congestion = Some(Box::new(Congestion::new(usize::from(self.mss))));
        self.queue = Some(queue);
    }

    pub(crate) fn state(&self) -> TcpState {
        self.state
    }

    pub(crate) fn ticks(&self) -> u32 {
        self.ticks
    }

    pub(crate) fn idle_since(&self) -> u32 {
        self.idle_since
    }

    pub(crate) fn advance(&mut self, ticks: u32) {
        if before(self.ticks, ticks) {
            self.ticks = ticks;
        }
    }

    pub(crate) fn acknowledgment_held(&self) -> bool {
        self.acknowledgment_held
    }

    pub(crate) fn send_buffer_space(&self) -> usize {
        self.send_buffer as usize
    }

    pub(crate) fn send_buffer_used(&self) -> usize {
        (self.send_buffer_limit - self.send_buffer) as usize
    }

    pub(crate) fn is_drained(&self) -> bool {
        self.unsent.is_empty() && self.unacked.is_empty()
    }

    pub(crate) fn unconsumed(&self, delivered: usize) -> usize {
        self.received.unread_len() + delivered
    }

    pub(crate) fn fillable(&self) -> usize {
        if !self.attached || !self.accepts_data() {
            return 0;
        }
        let free_segments = self
            .send_queue_limit()
            .saturating_sub(self.send_queue_len());
        (self.send_buffer as usize).min(free_segments * self.send_segment_size())
    }

    pub(crate) fn send_capacity(&mut self, demand: usize) -> SendCapacity {
        let mut capacity = self.measure_capacity(demand);
        if capacity.bytes < capacity.threshold
            && self.attached
            && self.accepts_data()
            && self.grow_send_buffer()
        {
            capacity = self.measure_capacity(demand);
        }
        capacity
    }

    pub(crate) fn write(&mut self, bytes: &[u8]) -> usize {
        if !self.attached {
            return 0;
        }
        let mut count = self.writable_len(bytes.len());
        if count == 0 && !bytes.is_empty() && self.grow_send_buffer() {
            count = self.writable_len(bytes.len());
        }
        if count == 0 || !self.enqueue_bytes(&bytes[..count]) {
            return 0;
        }
        count
    }

    // Charge shared offload buffers by payload length until acknowledged.
    pub(crate) fn write_offloaded(&mut self, data: &mut bytes::Bytes, limit: usize) -> usize {
        let count = limit.min(data.len()).min(self.fillable());
        if count == 0 {
            return 0;
        }
        let max_payload = MAX_OFFLOAD_LEN - self.template.header_len() - tcp::HEADER_LEN;
        let mss = self.send_segment_size().min(max_payload);
        let block = (max_payload / mss).min(64) * mss;
        let mut remaining = count;
        while remaining > 0 {
            let len = remaining.min(block);
            let mut segment = Segment::offload(self.send_buffered, data.split_to(len), mss as u16);
            remaining -= len;
            if remaining == 0 {
                segment.flags.insert(Flags::PSH);
            }
            self.unsent.push_back(segment);
            self.send_buffered = self.send_buffered.wrapping_add(len as u32);
        }
        self.unsent_oversize = 0;
        self.send_buffer -= count as u32;
        count
    }

    pub(crate) fn reserve(&mut self, bytes: usize, segments: usize) {
        self.send_buffer = self.send_buffer.saturating_sub(bytes as u32);
        self.reserved_segments += segments;
    }

    pub(crate) fn release(&mut self, bytes: usize, segments: usize) {
        self.send_buffer += bytes as u32;
        self.reserved_segments = self.reserved_segments.saturating_sub(segments);
    }

    pub(crate) fn enqueue(&mut self, segments: Vec<Segment>) -> bool {
        if !self.attached || !self.accepts_data() {
            return false;
        }
        let length: usize = segments.iter().map(Segment::len).sum();
        if length == 0 {
            return true;
        }
        if length > self.send_buffer as usize
            || self.send_queue_len() + segments.len() > self.send_queue_limit()
        {
            return false;
        }
        let mut sequence = self.send_buffered;
        for mut segment in segments {
            segment.sequence = sequence;
            sequence = sequence.wrapping_add(segment.len() as u32);
            self.unsent.push_back(segment);
        }
        if let Some(last) = self.unsent.back_mut() {
            last.flags.insert(Flags::PSH);
            self.unsent_oversize = last.spare();
        }
        self.send_buffered = sequence;
        self.send_buffer -= length as u32;
        true
    }

    pub(crate) fn consume(&mut self, count: usize) -> bool {
        if !self.attached
            || matches!(self.state, TcpState::TimeWait | TcpState::Closed)
            || count == 0
        {
            return false;
        }
        let exhausted = self.window_exhausted_at.is_some();
        let announced = self.peer_visible_window();
        let window_max = self.window_max();
        self.receive_window =
            (u64::from(self.receive_window) + count as u64).min(u64::from(window_max)) as u32;
        self.note_window_refilled();
        let limit = self.window_limit;
        if self
            .congestion
            .as_mut()
            .is_some_and(|congestion| congestion.drained(count as u32, limit))
        {
            self.grow_receive_window();
        }
        self.update_announced_window();
        if announced <= window_max / 2
            && self.announced_window > 0
            && u64::from(self.announced_window) >= u64::from(announced) * 2
        {
            self.acknowledge_now = true;
            self.output();
        }
        exhausted
    }

    pub(crate) fn flush_held_acknowledgment(&mut self) {
        if !self.acknowledgment_held {
            return;
        }
        self.acknowledgment_held = false;
        self.acknowledge_now = true;
        self.output();
    }

    pub(crate) fn shutdown_send(&mut self) {
        if self.attached && self.accepts_data() {
            self.close_send_side(false);
        }
    }

    pub(crate) fn close(&mut self) {
        if !self.attached {
            return;
        }
        self.attached = false;
        self.receive_closed = true;
        self.close_send_side(true);
    }

    pub(crate) fn terminate(&mut self, reset: bool, error: Option<ConnectionError>) {
        if self.state == TcpState::Closed {
            return;
        }
        if reset && self.state != TcpState::TimeWait {
            self.send_reset(self.send_next, self.receive_next);
        }
        self.purge();
        self.state = TcpState::Closed;
        self.effects.push(Effect::Removed);
        if let Some(error) = error
            && self.attached
        {
            self.attached = false;
            self.effects.push(Effect::Failed(error));
        }
    }

    fn release_growth(&mut self) {
        if self.reserved_growth > 0 {
            self.growth.release(mem::take(&mut self.reserved_growth));
        }
    }

    pub(crate) fn send_syn_ack(&mut self) {
        self.enqueue_control(Flags::SYN | Flags::ACK);
        self.output();
    }

    pub(crate) fn output(&mut self) {
        if self.state == TcpState::Closed {
            return;
        }
        let blocked = self.repeat_losses();
        let window = self.usable_window(blocked);
        if self.unsent.is_empty() {
            if self.acknowledge_now {
                self.send_empty_acknowledgment();
            }
            return;
        }
        if !self.prepare_front(window) {
            if self.unacked.is_empty() && self.persist_backoff == 0 {
                self.persist_start = self.ticks;
                self.persist_backoff = 1;
                self.persist_probes = 0;
            }
            if self.acknowledge_now {
                self.send_empty_acknowledgment();
            }
            return;
        }
        self.persist_backoff = 0;
        while !self.queue.as_ref().is_some_and(|queue| queue.is_full())
            && self.prepare_front(window)
        {
            let Some(mut segment) = self.unsent.pop_front() else {
                break;
            };
            segment.flags.insert(Flags::ACK);
            self.transmit(&mut segment);
            self.acknowledge_now = false;
            let next = segment.end();
            if before(self.send_next, next) {
                self.send_next = next;
            }
            if segment.sequence_len() > 0 {
                self.insert_unacked(segment);
            }
        }
        if self.unsent.is_empty() {
            self.unsent_oversize = 0;
        }
    }

    pub(crate) fn slow_tick(&mut self) {
        let ticks = self.ticks;
        let mut remove = false;
        if self.retransmissions >= MAX_RETRANSMISSIONS {
            remove = true;
        } else if self.persist_backoff > 0 {
            if self.persist_probes >= MAX_RETRANSMISSIONS {
                remove = true;
            } else if ticks.wrapping_sub(self.persist_start) >= self.persist_interval() {
                let mut next_slot = true;
                if self.send_window == 0 {
                    self.zero_window_probe();
                } else if self.split_first_unsent(self.send_window.min(0xFFFF) as usize) {
                    self.output();
                    next_slot = false;
                }
                if next_slot {
                    self.persist_start = ticks;
                    if usize::from(self.persist_backoff) < PERSIST_BACKOFF.len() {
                        self.persist_backoff += 1;
                    }
                }
            }
        } else if let Some(start) = self.retransmission_start
            && i64::from(ticks.wrapping_sub(start)) >= i64::from(self.retransmission_timeout)
            && (self.requeue_unacked() || (self.unacked.is_empty() && !self.unsent.is_empty()))
        {
            let slot = usize::from(self.retransmissions).min(RETRANSMISSION_BACKOFF.len() - 1);
            let backed_off = i32::from(self.base_timeout()) << RETRANSMISSION_BACKOFF[slot];
            self.retransmission_timeout = backed_off.min(i32::from(i16::MAX)) as i16;
            self.retransmission_start = Some(ticks);
            self.retransmissions = self.retransmissions.saturating_add(1);
            let mss = self.send_segment_size() as u32;
            if let Some(congestion) = &mut self.congestion {
                congestion.time_out(self.acknowledged, self.send_next, mss);
            }
            self.output();
        }
        let idle = ticks.wrapping_sub(self.idle_since);
        remove |= match self.state {
            TcpState::FinWait2 => self.receive_closed && idle > FIN_WAIT_2_TIMEOUT,
            TcpState::SynReceived => idle > SYN_RECEIVED_TIMEOUT,
            TcpState::LastAck => idle > LAST_ACK_TIMEOUT,
            _ => false,
        };
        if remove {
            self.terminate(false, Some(ConnectionError::Aborted));
        } else {
            self.output();
        }
    }

    pub(crate) fn next_deadline(&self) -> Option<u32> {
        let after = |start: u32, interval: u32| TickClock::align(start, interval);
        let mut deadline = match self.state {
            TcpState::Closed => return None,
            TcpState::TimeWait => return Some(after(self.idle_since, TIME_WAIT_TIMEOUT + 1)),
            TcpState::SynReceived => Some(after(self.idle_since, SYN_RECEIVED_TIMEOUT + 1)),
            TcpState::FinWait2 if self.receive_closed => {
                Some(after(self.idle_since, FIN_WAIT_2_TIMEOUT + 1))
            }
            TcpState::LastAck => Some(after(self.idle_since, LAST_ACK_TIMEOUT + 1)),
            _ => None,
        };
        if self.retransmissions >= MAX_RETRANSMISSIONS {
            deadline = earliest(deadline, self.ticks);
        } else if self.persist_backoff > 0 {
            deadline = earliest(
                deadline,
                if self.persist_probes >= MAX_RETRANSMISSIONS {
                    self.ticks
                } else {
                    after(self.persist_start, self.persist_interval())
                },
            );
        } else if let Some(start) = self.retransmission_start
            && !self.is_drained()
        {
            deadline = earliest(
                deadline,
                after(start, self.retransmission_timeout.max(0) as u32),
            );
        }
        deadline
    }

    pub(crate) fn time_wait_input(&mut self, header: &TcpHeader, payload_len: usize) {
        let flags = header.flags;
        if flags.contains(Flags::RST) {
            return;
        }
        let sequence_len =
            payload_len as u32 + u32::from(flags.intersects(Flags::SYN | Flags::FIN));
        if flags.contains(Flags::SYN) {
            if between(
                header.sequence,
                self.receive_next,
                self.receive_next.wrapping_add(self.receive_window),
            ) {
                self.send_reset(
                    header.acknowledgment,
                    header.sequence.wrapping_add(sequence_len),
                );
                return;
            }
        } else if flags.contains(Flags::FIN) {
            self.idle_since = self.ticks;
        }
        if sequence_len > 0 {
            self.send_empty_acknowledgment();
        }
    }

    pub(crate) fn input(
        &mut self,
        header: &TcpHeader,
        options: &[u8],
        payload: &[u8],
        storage: Option<&bytes::Bytes>,
    ) {
        let sequence = header.sequence;
        let acknowledgment = header.acknowledgment;
        let flags = header.flags;
        let mut sequence_len =
            payload.len() as u32 + u32::from(flags.intersects(Flags::SYN | Flags::FIN));
        let mut arrival = Arrival::default();
        self.contiguous.clear();

        if flags.contains(Flags::RST) {
            if sequence == self.receive_next {
                self.purge();
                self.state = TcpState::Closed;
                self.effects.push(Effect::Removed);
                self.attached = false;
                self.effects.push(Effect::Failed(ConnectionError::Reset));
                return;
            }
            if between(
                sequence,
                self.receive_next,
                self.receive_next.wrapping_add(self.receive_window),
            ) {
                self.acknowledge_now = true;
            }
            self.finish_input();
            return;
        }
        if flags.contains(Flags::SYN) && self.state != TcpState::SynReceived {
            self.acknowledge_now = true;
            self.finish_input();
            return;
        }
        if !self.receive_closed {
            self.idle_since = self.ticks;
        }
        self.persist_probes = 0;
        if flags.contains(Flags::SYN) {
            self.parse_options(options);
        }

        let acknowledges_everything = |block: &Self| {
            flags.contains(Flags::ACK)
                && acknowledgment == block.send_next
                && block.unsent.is_empty()
        };
        match self.state {
            TcpState::SynReceived => {
                if flags.contains(Flags::SYN) {
                    if sequence == self.receive_next.wrapping_sub(1) {
                        self.requeue_first_unacked();
                    }
                } else if flags.contains(Flags::ACK) {
                    if between(
                        acknowledgment,
                        self.acknowledged.wrapping_add(1),
                        self.send_next,
                    ) {
                        self.state = TcpState::Established;
                        self.effects.push(Effect::Ready);
                        self.receive(header, options, payload, &mut sequence_len, &mut arrival);
                        arrival.acknowledged = arrival.acknowledged.saturating_sub(1);
                        if arrival.fin {
                            self.acknowledge_now = true;
                            self.state = TcpState::CloseWait;
                        }
                    } else {
                        self.send_reset(acknowledgment, sequence.wrapping_add(sequence_len));
                    }
                }
            }
            TcpState::Established | TcpState::CloseWait => {
                self.receive(header, options, payload, &mut sequence_len, &mut arrival);
                if arrival.fin {
                    self.acknowledge_now = true;
                    self.state = TcpState::CloseWait;
                }
            }
            TcpState::FinWait1 => {
                self.receive(header, options, payload, &mut sequence_len, &mut arrival);
                if arrival.fin {
                    self.acknowledge_now = true;
                    if acknowledges_everything(self) {
                        self.enter_time_wait();
                    } else {
                        self.state = TcpState::Closing;
                    }
                } else if acknowledges_everything(self) {
                    self.state = TcpState::FinWait2;
                }
            }
            TcpState::FinWait2 => {
                self.receive(header, options, payload, &mut sequence_len, &mut arrival);
                if arrival.fin {
                    self.acknowledge_now = true;
                    self.enter_time_wait();
                }
            }
            TcpState::Closing => {
                self.receive(header, options, payload, &mut sequence_len, &mut arrival);
                if acknowledges_everything(self) {
                    self.enter_time_wait();
                }
            }
            TcpState::LastAck => {
                self.receive(header, options, payload, &mut sequence_len, &mut arrival);
                if acknowledges_everything(self) {
                    arrival.closed = true;
                }
            }
            TcpState::TimeWait | TcpState::Closed => {}
        }

        if arrival.acknowledged > 0 && !self.batching {
            self.effects.push(Effect::Acknowledged);
        }
        if arrival.closed {
            self.purge();
            self.state = TcpState::Closed;
            self.effects.push(Effect::Removed);
            if self.attached && !self.receive_closed {
                self.attached = false;
                self.effects.push(Effect::Ended);
            }
            return;
        }
        if arrival.data.is_some() || !self.contiguous.is_empty() {
            if self.receive_closed {
                self.terminate(true, None);
                return;
            }
            if let Some(range) = arrival.data {
                let data = &payload[range];
                if let Some(owner) = storage
                    && data.len() >= 32 * 1024
                    && self.attached
                {
                    self.received.append_shared(owner.slice_ref(data));
                    self.effects.push(Effect::Readable);
                } else {
                    self.deliver(data, arrival.push);
                }
            }
            let mut contiguous = mem::take(&mut self.contiguous);
            for (bytes, push) in contiguous.drain(..) {
                self.deliver(&bytes, push);
            }
            self.contiguous = contiguous;
        }
        if arrival.fin {
            if self.receive_window != self.window_max() {
                self.receive_window += 1;
            }
            self.effects.push(Effect::Fin);
        }
        self.finish_input();
    }

    fn finish_input(&mut self) {
        if self.state == TcpState::TimeWait {
            if self.acknowledge_now {
                self.send_empty_acknowledgment();
            }
        } else if !self.batching {
            self.output();
        }
    }

    fn receive(
        &mut self,
        header: &TcpHeader,
        options: &[u8],
        payload: &[u8],
        sequence_len: &mut u32,
        arrival: &mut Arrival,
    ) {
        let mut sequence = header.sequence;
        let mut flags = header.flags;
        let mut data_offset = 0;
        let mut data_len = payload.len();

        if flags.contains(Flags::ACK) {
            self.process_acknowledgment(header, *sequence_len, options, arrival);
        }

        if *sequence_len == 0 || self.state >= TcpState::CloseWait {
            if !self.is_in_window(sequence) {
                self.acknowledge_now = true;
            }
            return;
        }
        if between(
            self.receive_next,
            sequence.wrapping_add(1),
            sequence.wrapping_add(*sequence_len).wrapping_sub(1),
        ) {
            let offset = self.receive_next.wrapping_sub(sequence) as usize;
            data_offset += offset;
            data_len -= offset;
            sequence = self.receive_next;
        } else if before(sequence, self.receive_next) {
            self.acknowledge_now = true;
        }
        if !self.is_in_window(sequence) {
            self.send_empty_acknowledgment();
            return;
        }
        if sequence != self.receive_next {
            self.buffer_out_of_order(
                sequence,
                &payload[data_offset..data_offset + data_len],
                flags,
            );
            self.send_empty_acknowledgment();
            return;
        }

        *sequence_len = data_len as u32 + u32::from(flags.intersects(Flags::SYN | Flags::FIN));
        if *sequence_len > self.receive_window {
            flags.remove(Flags::FIN);
            flags.remove(Flags::PSH);
            data_len = self.receive_window as usize;
            *sequence_len = data_len as u32;
        }
        self.receive_next = sequence.wrapping_add(*sequence_len);
        self.receive_window -= *sequence_len;
        self.update_announced_window();
        let low_water = self.observed_segment_size.max(1) as u64 * 2;
        if u64::from(self.receive_window.min(self.peer_visible_window())) < low_water
            && self.window_exhausted_at.is_none()
        {
            self.window_exhausted_at = Some(Instant::now());
        }
        if data_len > 0 {
            self.observed_segment_size = self.observed_segment_size.max(data_len);
            arrival.data = Some(data_offset..data_offset + data_len);
            arrival.push |= flags.contains(Flags::PSH);
        }
        arrival.fin |= flags.contains(Flags::FIN);
        if self.delays_acknowledgment
            && !self.acknowledgment_held
            && self.state == TcpState::Established
            && data_len >= self.observed_segment_size
            && !flags.intersects(Flags::PSH | Flags::FIN)
            && self.receive_window >= self.window_max() / 2
            && self.out_of_order.is_empty()
        {
            self.acknowledgment_held = true;
        } else {
            self.acknowledge_now = true;
        }
        if flags.contains(Flags::FIN) {
            self.discard_out_of_order();
        } else if !self.out_of_order.is_empty() {
            self.deliver_contiguous(arrival);
        }
    }

    fn process_acknowledgment(
        &mut self,
        header: &TcpHeader,
        sequence_len: u32,
        options: &[u8],
        arrival: &mut Arrival,
    ) {
        let mut selective = self.selective_acknowledgment && !options.is_empty();
        let sequence = header.sequence;
        let acknowledgment = header.acknowledgment;
        let right_edge = self
            .send_window
            .wrapping_add(self.window_update_acknowledgment);
        let window = u32::from(header.window) << self.send_scale;
        if before(self.window_update_sequence, sequence)
            || (self.window_update_sequence == sequence
                && before(self.window_update_acknowledgment, acknowledgment))
            || (self.window_update_acknowledgment == acknowledgment && window > self.send_window)
        {
            self.send_window = window;
            self.max_send_window = self.max_send_window.max(window);
            self.window_update_sequence = sequence;
            self.window_update_acknowledgment = acknowledgment;
        }
        if at_or_before(acknowledgment, self.acknowledged) {
            if sequence_len == 0
                && self
                    .window_update_acknowledgment
                    .wrapping_add(self.send_window)
                    == right_edge
                && self.retransmission_start.is_some()
                && self.acknowledged == acknowledgment
                && !(self.selective_acknowledgment && self.congestion.is_some())
            {
                self.duplicate_acknowledgments = self.duplicate_acknowledgments.saturating_add(1);
                if self.duplicate_acknowledgments >= 3 {
                    self.fast_retransmit();
                }
            }
        } else if between(
            acknowledgment,
            self.acknowledged.wrapping_add(1),
            self.send_next,
        ) {
            let duplicate_recovery = mem::take(&mut self.in_fast_recovery);
            self.retransmissions = 0;
            self.retransmission_timeout = self.base_timeout();
            self.duplicate_acknowledgments = 0;
            let mss = self.send_segment_size() as u32;
            if let Some(congestion) = &mut self.congestion {
                congestion.acknowledge(self.acknowledged, acknowledgment, self.send_next, mss);
            }
            self.acknowledged = acknowledgment;
            let freed = free_acknowledged(&mut self.unacked, acknowledgment, &mut self.buffers)
                + free_acknowledged(&mut self.unsent, acknowledgment, &mut self.buffers)
                + release_prefix(self.unacked.front_mut(), acknowledgment)
                + release_prefix(self.unsent.front_mut(), acknowledgment);
            if self.unsent.is_empty() {
                self.unsent_oversize = 0;
            }
            self.retransmission_start = (!self.unacked.is_empty()).then_some(self.ticks);
            self.send_buffer += freed;
            arrival.acknowledged += freed;
            if !self.selective_acknowledgment
                && duplicate_recovery
                && self.congestion.as_ref().is_some_and(|c| c.in_recovery())
            {
                self.in_fast_recovery = self.requeue_first_unacked();
            }
        } else {
            self.send_empty_acknowledgment();
            selective = false;
        }
        if selective && let Some(congestion) = &mut self.congestion {
            congestion.select(
                tcp::selective_blocks(options),
                acknowledgment,
                self.acknowledged,
                self.send_next,
            );
        }
        if let Some(start) = self.round_trip_start
            && before(self.round_trip_sequence, acknowledgment)
        {
            let mut sample =
                (self.ticks.wrapping_sub(start) as i16).wrapping_sub(self.smoothed_round_trip >> 3);
            self.smoothed_round_trip = self.smoothed_round_trip.wrapping_add(sample);
            sample = sample
                .wrapping_abs()
                .wrapping_sub(self.round_trip_variance >> 2);
            self.round_trip_variance = self.round_trip_variance.wrapping_add(sample);
            self.retransmission_timeout = self.base_timeout();
            self.round_trip_start = None;
        }
    }

    fn deliver(&mut self, bytes: &[u8], push: bool) {
        if bytes.is_empty() || !self.attached {
            return;
        }
        let limit =
            RECEIVE_CHUNK_SIZE.min(MIN_RECEIVE_CHUNK_SIZE.max(self.window_limit as usize / 4));
        self.received
            .append(bytes, push, self.ticks, limit, usize::from(self.mss));
        if self.received.has_readable(false) {
            self.effects.push(Effect::Readable);
        }
    }

    fn buffer_out_of_order(&mut self, sequence: u32, payload: &[u8], flags: Flags) {
        let receive_next = self.receive_next;
        let window_end = self.receive_window;
        let mut start = sequence.wrapping_sub(receive_next);
        if start >= window_end {
            return;
        }
        let mut bytes = payload;
        let mut fin = flags.contains(Flags::FIN);
        let mut end = start
            .wrapping_add(bytes.len() as u32)
            .wrapping_add(u32::from(fin));
        if end > window_end {
            fin = false;
            bytes = &bytes[..(window_end - start) as usize];
            end = window_end;
        }
        if end <= start {
            return;
        }

        let index = self
            .out_of_order
            .iter()
            .position(|queued| queued.sequence.wrapping_sub(receive_next) > start)
            .unwrap_or(self.out_of_order.len());
        if let Some(previous) = index
            .checked_sub(1)
            .and_then(|index| self.out_of_order.get(index))
        {
            let previous_end =
                previous.sequence.wrapping_sub(receive_next) + previous.sequence_len();
            if previous_end >= end {
                if !bytes.is_empty() {
                    self.record_selective_block(index - 1);
                }
                return;
            }
            if previous.fin {
                return;
            }
            if previous_end > start {
                bytes = &bytes[(previous_end - start) as usize..];
                start = previous_end;
            }
        }
        while let Some(next) = self.out_of_order.get(index) {
            let next_start = next.sequence.wrapping_sub(receive_next);
            if end <= next_start {
                break;
            }
            if next_start + next.sequence_len() <= end {
                self.out_of_order_bytes -= next.payload.len();
                self.out_of_order.remove(index);
                continue;
            }
            fin = false;
            bytes = &bytes[..(next_start - start) as usize];
            end = next_start;
            break;
        }
        if end <= start {
            if let Some(previous) = index.checked_sub(1) {
                self.record_selective_block(previous);
            }
            return;
        }
        if self.out_of_order_bytes + bytes.len() > self.window_limit as usize {
            return;
        }
        self.out_of_order.insert(
            index,
            OutOfOrderSegment {
                sequence: receive_next.wrapping_add(start),
                payload: bytes.to_vec(),
                fin,
                push: flags.contains(Flags::PSH),
            },
        );
        self.out_of_order_bytes += bytes.len();
        self.record_selective_block(index);
    }

    fn deliver_contiguous(&mut self, arrival: &mut Arrival) {
        let mut delivered = false;
        while let Some(head) = self.out_of_order.front_mut() {
            if before(head.sequence, self.receive_next) {
                let stale = self.receive_next.wrapping_sub(head.sequence);
                if stale >= head.sequence_len() {
                    self.out_of_order_bytes -= head.payload.len();
                    self.out_of_order.pop_front();
                    continue;
                }
                let dropped = (stale as usize).min(head.payload.len());
                self.out_of_order_bytes -= dropped;
                head.payload.drain(..dropped);
                head.sequence = self.receive_next;
            } else if head.sequence != self.receive_next {
                break;
            }
            if head.sequence_len() > self.receive_window {
                break;
            }
            let Some(head) = self.out_of_order.pop_front() else {
                break;
            };
            self.out_of_order_bytes -= head.payload.len();
            self.receive_next = self.receive_next.wrapping_add(head.sequence_len());
            self.receive_window -= head.sequence_len();
            delivered = true;
            let fin = head.fin;
            if !head.payload.is_empty() {
                self.contiguous.push((head.payload, head.push));
            }
            if fin {
                arrival.fin = true;
                self.discard_out_of_order();
                break;
            }
        }
        let receive_next = self.receive_next;
        self.selective_blocks
            .retain(|block| before(receive_next, block.right));
        for block in &mut self.selective_blocks {
            if before(block.left, receive_next) {
                block.left = receive_next;
            }
        }
        if delivered {
            self.update_announced_window();
            self.acknowledgment_held = false;
            self.acknowledge_now = true;
        }
    }

    fn record_selective_block(&mut self, index: usize) {
        if !self.selective_acknowledgment {
            return;
        }
        let queue = &self.out_of_order;
        let mut first = index;
        while first > 0 && queue[first - 1].data_end() == queue[first].sequence {
            first -= 1;
        }
        let mut last = index;
        while last + 1 < queue.len() && queue[last].data_end() == queue[last + 1].sequence {
            last += 1;
        }
        let block = SelectiveBlock {
            left: queue[first].sequence,
            right: queue[last].data_end(),
        };
        if !before(block.left, block.right) {
            return;
        }
        self.selective_blocks
            .retain(|other| !(before(other.left, block.right) && before(block.left, other.right)));
        self.selective_blocks.insert(0, block);
        self.selective_blocks.truncate(MAX_SELECTIVE_BLOCKS);
    }

    fn discard_out_of_order(&mut self) {
        self.out_of_order.clear();
        self.out_of_order_bytes = 0;
        self.selective_blocks.clear();
    }

    fn parse_options(&mut self, bytes: &[u8]) {
        let options = Options::parse(bytes);
        if let Some(value) = options.max_segment_size {
            self.mss = if value == 0 || value > self.max_segment_size {
                self.max_segment_size
            } else {
                value
            };
        }
        if let Some(scale) = options.window_scale
            && !self.window_scaling
        {
            self.send_scale = scale.min(MAX_SEND_SCALE);
            self.receive_scale = RECEIVE_SCALE;
            self.window_scaling = true;
            self.receive_window = self.window_limit;
            self.announced_window = self.window_limit;
        }
        if options.sack_permitted {
            self.selective_acknowledgment = true;
        }
    }

    fn synchronize_options(&self) -> Options<'static> {
        Options {
            max_segment_size: Some(self.max_segment_size),
            window_scale: self.window_scaling.then_some(RECEIVE_SCALE),
            sack_permitted: self.selective_acknowledgment,
            selective_blocks: &[],
        }
    }

    fn accepts_data(&self) -> bool {
        matches!(
            self.state,
            TcpState::SynReceived | TcpState::Established | TcpState::CloseWait
        )
    }

    fn send_queue_len(&self) -> usize {
        self.unsent.len() + self.unacked.len() + self.reserved_segments
    }

    fn send_queue_limit(&self) -> usize {
        SEND_QUEUE_LIMIT.max(self.send_buffer_limit as usize / usize::from(self.mss.max(1)) * 2)
    }

    fn send_segment_size(&self) -> usize {
        match u32::from(self.mss).min(self.max_send_window / 2) {
            0 => usize::from(self.mss.max(1)),
            limited => limited as usize,
        }
    }

    fn measure_capacity(&self, demand: usize) -> SendCapacity {
        let segment_size = self.send_segment_size();
        let ceiling = (self.send_buffer_limit as usize).min(self.send_queue_limit() * segment_size);
        SendCapacity {
            bytes: self.fillable(),
            segment_size,
            threshold: demand.min(ceiling / 2).max(1),
        }
    }

    fn writable_len(&self, len: usize) -> usize {
        let segment_size = self.send_segment_size();
        let tail_len = self.unsent.back().map_or(segment_size, Segment::len);
        let tail_room = self
            .unsent_oversize
            .min(segment_size.saturating_sub(tail_len));
        let free_segments = self
            .send_queue_limit()
            .saturating_sub(self.send_queue_len());
        len.min(self.send_buffer as usize)
            .min(free_segments * segment_size + tail_room)
    }

    fn enqueue_bytes(&mut self, bytes: &[u8]) -> bool {
        if !self.accepts_data() {
            return false;
        }
        let length = bytes.len();
        if length == 0 {
            return true;
        }
        if length > self.send_buffer as usize {
            return false;
        }
        let segment_size = self.send_segment_size();
        let mut oversize = self.unsent_oversize;
        let mut position = self.unsent.back().map_or(0, |last| {
            oversize
                .min(segment_size.saturating_sub(last.len()))
                .min(length)
        });
        oversize -= position;
        let added = (length - position).div_ceil(segment_size);
        if self.send_queue_len() + added > self.send_queue_limit() {
            return false;
        }
        if position > 0
            && let Some(last) = self.unsent.back_mut()
        {
            last.append(&bytes[..position]);
        }
        while position < length {
            let count = (length - position).min(segment_size);
            self.unsent.push_back(Segment::with_payload(
                self.send_buffered.wrapping_add(position as u32),
                Flags::NONE,
                &bytes[position..position + count],
                self.buffers.take(segment_size),
            ));
            oversize = segment_size - count;
            position += count;
        }
        if let Some(last) = self.unsent.back_mut() {
            last.flags.insert(Flags::PSH);
        }
        self.unsent_oversize = oversize;
        self.send_buffered = self.send_buffered.wrapping_add(length as u32);
        self.send_buffer -= length as u32;
        true
    }

    fn enqueue_control(&mut self, flags: Flags) {
        self.unsent
            .push_back(Segment::control(self.send_buffered, flags));
        self.unsent_oversize = 0;
        self.send_buffered = self.send_buffered.wrapping_add(1);
    }

    fn enqueue_fin(&mut self) {
        if let Some(last) = self.unsent.back_mut()
            && !last.flags.intersects(Flags::SYN | Flags::FIN | Flags::RST)
        {
            last.flags.insert(Flags::FIN);
        } else {
            self.enqueue_control(Flags::FIN);
        }
    }

    fn close_send_side(&mut self, reset_on_unread: bool) {
        if reset_on_unread
            && matches!(self.state, TcpState::Established | TcpState::CloseWait)
            && self.receive_window != self.window_max()
        {
            self.terminate(true, None);
            return;
        }
        self.state = match self.state {
            TcpState::SynReceived | TcpState::Established => TcpState::FinWait1,
            TcpState::CloseWait => TcpState::LastAck,
            _ => return,
        };
        self.enqueue_fin();
        self.output();
    }

    fn enter_time_wait(&mut self) {
        self.purge();
        self.state = TcpState::TimeWait;
    }

    fn purge(&mut self) {
        self.unsent.clear();
        self.unacked.clear();
        self.buffers = Buffers::default();
        self.unsent_oversize = 0;
        self.retransmission_start = None;
        self.discard_out_of_order();
        self.contiguous.clear();
        self.release_growth();
    }

    fn note_window_refilled(&mut self) {
        let Some(exhausted_at) = self.window_exhausted_at.take() else {
            return;
        };
        if exhausted_at.elapsed().as_micros() > FAST_TURNOVER_MICROS {
            self.fast_window_turnovers = 0;
            return;
        }
        self.fast_window_turnovers += 1;
        if self.fast_window_turnovers >= TURNOVERS_BEFORE_GROWTH {
            self.fast_window_turnovers = 0;
            self.grow_receive_window();
        }
    }

    fn grow_receive_window(&mut self) {
        if !self.window_scaling {
            return;
        }
        let delta = self
            .window_limit
            .min(self.growth.max_window.saturating_sub(self.window_limit));
        if delta == 0 || !self.growth.reserve(delta as usize) {
            return;
        }
        self.reserved_growth += delta as usize;
        self.window_limit += delta;
        self.receive_window += delta;
    }

    fn grow_send_buffer(&mut self) -> bool {
        // A buffer beyond what the path needs only adds delay and pushes data out of the CPU cache.
        if let Some(congestion) = &self.congestion
            && !(self.unsent.is_empty() && congestion.benefits(self.send_buffer_limit))
        {
            return false;
        }
        if self.send_window <= self.send_buffer_limit {
            return false;
        }
        let delta = self.send_buffer_limit.min(
            self.growth
                .max_send_buffer
                .saturating_sub(self.send_buffer_limit),
        );
        let cost = (delta as usize).saturating_mul(2);
        if delta == 0 || !self.growth.reserve(cost) {
            return false;
        }
        self.reserved_growth += cost;
        if let Some(congestion) = &mut self.congestion {
            congestion.grown(self.send_buffer_limit);
        }
        self.send_buffer_limit += delta;
        self.send_buffer += delta;
        true
    }

    fn window_max(&self) -> u32 {
        if self.window_scaling {
            self.window_limit
        } else {
            0xFFFF
        }
    }

    fn peer_visible_window(&self) -> u32 {
        if before(self.receive_next, self.announced_edge) {
            self.announced_edge.wrapping_sub(self.receive_next)
        } else {
            0
        }
    }

    fn is_in_window(&self, sequence: u32) -> bool {
        between(
            sequence,
            self.receive_next,
            self.receive_next
                .wrapping_add(self.receive_window)
                .wrapping_sub(1),
        )
    }

    fn update_announced_window(&mut self) {
        let step = (WINDOW / 2).min(u32::from(self.mss));
        if at_or_before(
            self.announced_edge.wrapping_add(step),
            self.receive_next.wrapping_add(self.receive_window),
        ) {
            self.announced_window = self.receive_window;
        } else {
            self.announced_window = self.peer_visible_window();
        }
    }

    fn scaled_window(&self) -> u16 {
        (self.announced_window >> self.receive_scale).min(0xFFFF) as u16
    }

    fn base_timeout(&self) -> i16 {
        if let Some(congestion) = &self.congestion
            && !congestion.round_trip().is_zero()
        {
            // Two ticks last between 200 and 400 ms, the usual minimum.
            let ticks = congestion.round_trip().as_millis() * 4 / TickClock::INTERVAL.as_millis();
            return ticks.min(50) as i16 + 2;
        }
        (self.smoothed_round_trip >> 3).wrapping_add(self.round_trip_variance)
    }

    fn persist_interval(&self) -> u32 {
        let slot = usize::from(self.persist_backoff).clamp(1, PERSIST_BACKOFF.len()) - 1;
        u32::from(PERSIST_BACKOFF[slot])
    }

    fn prepare_front(&mut self, window: u32) -> bool {
        let Some(head) = self.unsent.front() else {
            return false;
        };
        if self.fits_window(head, window) {
            return true;
        }
        let Some(mss) = head.offload_mss() else {
            return false;
        };
        let room = window.saturating_sub(head.sequence.wrapping_sub(self.acknowledged)) as usize;
        let count = room / mss * mss;
        // The next acknowledgment opens more of the congestion window. Prefer larger frames.
        if let Some(congestion) = &self.congestion
            && window < self.send_window
            && !self.unacked.is_empty()
            && count < head.len().min(congestion.window() as usize / 3)
        {
            return false;
        }
        // Avoid waiting for the entire window. Keep the persist timer for sub-MSS windows.
        self.split_first_unsent(count)
    }

    fn usable_window(&mut self, blocked: bool) -> u32 {
        let mss = self.send_segment_size() as u32;
        let Some(congestion) = &mut self.congestion else {
            return self.send_window;
        };
        if !blocked {
            congestion.settle();
        }
        self.send_window
            .min(congestion.allowance(self.acknowledged, mss))
    }

    /// Returns whether the device queue stopped it.
    fn repeat_losses(&mut self) -> bool {
        let mss = self.send_segment_size() as u32;
        let Some(mut congestion) = self.congestion.take() else {
            return false;
        };
        congestion.detect(self.acknowledged, self.send_next, mss);
        let mut blocked = false;
        while let Some((start, end)) = congestion.next_loss(self.acknowledged, self.send_next, mss)
        {
            if self.queue.as_ref().is_some_and(|queue| queue.is_full()) {
                blocked = true;
                break;
            }
            let index = self
                .unacked
                .partition_point(|segment| at_or_before(segment.end(), start));
            let mut fields = self.fields(start, Flags::ACK);
            let Some(segment) = self.unacked.get_mut(index) else {
                break;
            };
            if before(start, segment.sequence) {
                break;
            }
            fields.flags = segment.flags;
            let length = end.wrapping_sub(start) as usize;
            let (packet, end) =
                segment.repeat(&self.template, &mut fields, length, self.queue.as_ref());
            self.mark_acknowledgment_sent();
            self.effects.push(Effect::Packet(packet));
            congestion.repeated(start, end);
            self.acknowledge_now = false;
            self.round_trip_start = None;
            if start == self.acknowledged {
                self.retransmission_start = Some(self.ticks);
            }
        }
        self.congestion = Some(congestion);
        blocked
    }

    fn fits_window(&self, segment: &Segment, window: u32) -> bool {
        segment
            .sequence
            .wrapping_sub(self.acknowledged)
            .wrapping_add(segment.len() as u32)
            <= window
    }

    fn fields(&self, sequence: u32, flags: Flags) -> Fields<'static> {
        Fields {
            sequence,
            acknowledgment: self.receive_next,
            flags,
            window: self.scaled_window(),
            options: Options::default(),
        }
    }

    fn mark_acknowledgment_sent(&mut self) {
        self.announced_edge = self.receive_next.wrapping_add(self.announced_window);
        self.acknowledgment_held = false;
    }

    fn send_reset(&mut self, sequence: u32, acknowledgment: u32) {
        let packet = self.template.control(&Fields {
            sequence,
            acknowledgment,
            flags: Flags::RST | Flags::ACK,
            window: RESET_WINDOW,
            options: Options::default(),
        });
        self.effects.push(Effect::Reset(packet));
    }

    fn send_empty_acknowledgment(&mut self) {
        self.mark_acknowledgment_sent();
        let packet = self.template.control(&Fields {
            options: Options {
                selective_blocks: &self.selective_blocks,
                ..Options::default()
            },
            ..self.fields(self.send_next, Flags::ACK)
        });
        self.effects.push(Effect::Packet(packet));
        self.acknowledge_now = false;
    }

    fn transmit(&mut self, segment: &mut Segment) {
        if self.retransmission_start.is_none() {
            self.retransmission_start = Some(self.ticks);
        }
        if self.round_trip_start.is_none() && at_or_before(self.send_next, segment.sequence) {
            self.round_trip_start = Some(self.ticks);
            self.round_trip_sequence = segment.sequence;
        }
        let mut fields = self.fields(segment.sequence, segment.flags);
        if segment.flags.contains(Flags::SYN) {
            fields.window = self.announced_window.min(0xFFFF) as u16;
            fields.options = self.synchronize_options();
        }
        self.mark_acknowledgment_sent();
        if let Some(congestion) = &mut self.congestion {
            congestion.sent(segment.end());
        }
        let packet = segment.packet(&self.template, &fields, self.queue.as_ref());
        self.effects.push(Effect::Packet(packet));
    }

    fn insert_unacked(&mut self, segment: Segment) {
        match self.unacked.back() {
            Some(last) if before(segment.sequence, last.sequence) => {
                insert_ordered(&mut self.unacked, segment);
            }
            _ => self.unacked.push_back(segment),
        }
    }

    fn requeue_first_unacked(&mut self) -> bool {
        let Some(mut segment) = self.unacked.pop_front() else {
            return false;
        };
        // Fast retransmit sends one MSS. The remaining data is still outstanding.
        if let Some(mss) = segment.offload_mss()
            && segment.len() > mss
        {
            self.unacked.push_front(segment.split_off(mss));
        }
        if insert_ordered(&mut self.unsent, segment) + 1 == self.unsent.len() {
            self.unsent_oversize = 0;
        }
        self.retransmissions = self.retransmissions.saturating_add(1);
        self.round_trip_start = None;
        true
    }

    fn requeue_unacked(&mut self) -> bool {
        if self.unacked.is_empty() {
            return false;
        }
        while let Some(segment) = self.unacked.pop_back() {
            // A fast retransmission may still wait for room in the device queue.
            match self.unsent.front() {
                Some(first) if before(first.sequence, segment.sequence) => {
                    insert_ordered(&mut self.unsent, segment);
                }
                _ => self.unsent.push_front(segment),
            }
        }
        self.round_trip_start = None;
        true
    }

    fn fast_retransmit(&mut self) {
        if !self.in_fast_recovery && self.requeue_first_unacked() {
            self.in_fast_recovery = true;
            self.retransmission_start = Some(self.ticks);
            let mss = self.send_segment_size() as u32;
            if let Some(congestion) = &mut self.congestion
                && !congestion.in_recovery()
            {
                congestion.enter(self.acknowledged, self.send_next, mss);
            }
        }
    }

    fn split_first_unsent(&mut self, at: usize) -> bool {
        let Some(head) = self.unsent.front_mut() else {
            return false;
        };
        if at == 0 {
            return false;
        }
        if head.len() <= at {
            return true;
        }
        let tail = head.split_off(at);
        self.unsent.insert(1, tail);
        if self.unsent.len() == 2 {
            self.unsent_oversize = 0;
        }
        true
    }

    fn zero_window_probe(&mut self) {
        let Some(head) = self.unsent.front() else {
            return;
        };
        self.persist_probes = self.persist_probes.saturating_add(1);
        let offset = self.acknowledged.wrapping_sub(head.sequence) as usize;
        let mut probe = if offset < head.len() {
            Segment::with_payload(
                self.acknowledged,
                Flags::ACK,
                &head.payload()[offset..=offset],
                segment::buffer(1),
            )
        } else if offset == head.len() && head.flags.contains(Flags::FIN) {
            Segment::control(self.acknowledged, Flags::ACK | Flags::FIN)
        } else {
            return;
        };
        let next = self.acknowledged.wrapping_add(1);
        if before(self.send_next, next) {
            self.send_next = next;
        }
        self.mark_acknowledgment_sent();
        let packet = probe.packet(
            &self.template,
            &self.fields(probe.sequence, probe.flags),
            None,
        );
        self.effects.push(Effect::Packet(packet));
    }
}

impl Drop for ControlBlock {
    fn drop(&mut self) {
        self.release_growth();
    }
}

fn insert_ordered(queue: &mut VecDeque<Segment>, segment: Segment) -> usize {
    let index = queue
        .iter()
        .position(|queued| !before(queued.sequence, segment.sequence))
        .unwrap_or(queue.len());
    queue.insert(index, segment);
    index
}

fn free_acknowledged(
    queue: &mut VecDeque<Segment>,
    acknowledged: u32,
    buffers: &mut Buffers,
) -> u32 {
    let mut freed = 0;
    while let Some(first) = queue.front()
        && at_or_before(first.end(), acknowledged)
    {
        freed += first.len() as u32;
        buffers.recycle(queue.pop_front().unwrap());
    }
    freed
}

fn release_prefix(segment: Option<&mut Segment>, acknowledged: u32) -> u32 {
    let Some(segment) = segment else {
        return 0;
    };
    if !before(segment.sequence, acknowledged) {
        return 0;
    }
    let count = acknowledged.wrapping_sub(segment.sequence) as usize;
    if count > segment.len() {
        return 0;
    }
    segment.drop_prefix(count);
    count as u32
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcp::ConnectionKey;

    fn established(ipv6: bool, mss: u16) -> (ControlBlock, TcpHeader) {
        let key = if ipv6 {
            ConnectionKey::new(
                "[fd00::1]:1000".parse().unwrap(),
                "[fd00::2]:443".parse().unwrap(),
            )
        } else {
            ConnectionKey::new(([10, 0, 0, 1], 1000).into(), ([10, 0, 0, 2], 443).into())
        };
        let initial = u32::MAX - 2000;
        let syn = InboundSegment {
            key,
            header: TcpHeader {
                source_port: 1000,
                destination_port: 443,
                sequence: 1,
                acknowledgment: 0,
                data_offset: 20,
                flags: Flags::SYN,
                window: u16::MAX,
            },
            options: if mss == 0 {
                &[]
            } else {
                &[2, 4, (mss >> 8) as u8, mss as u8]
            },
            payload: &[],
            storage: None,
        };
        let mut core = ControlBlock::new(
            &syn,
            initial,
            0,
            false,
            Arc::new(Growth::new(0, WINDOW, WINDOW)),
        );
        core.send_syn_ack();
        let ack = TcpHeader {
            sequence: 2,
            acknowledgment: initial + 1,
            flags: Flags::ACK,
            ..syn.header
        };
        core.input(&ack, &[], &[], None);
        core.effects.clear();
        (core, ack)
    }

    #[test]
    fn segments_fit_a_smaller_interface_than_the_peer_announces() {
        let (mut core, _) = established(true, 1440);
        core.limit_segments(1432);
        assert_eq!((core.mss, core.max_segment_size), (1432, 1432));
        core.parse_options(&[2, 4, 5, 160]);
        assert_eq!(core.mss, 1432);
    }

    #[test]
    fn ipv6_mss_without_option_and_with_small_peer_limit() {
        // Keep the conservative fallback and account for options in the path limit.
        for (v6, offered, expected) in [
            (true, 0, 536),
            (true, 1220, 1220),
            (true, 1440, 1440),
            (false, 0, 536),
        ] {
            let (core, _) = established(v6, offered);
            assert_eq!(core.send_segment_size(), expected);
        }
    }

    #[test]
    fn large_upload_shares_only_the_accepted_range_after_a_small_tail() {
        let (mut core, mut ack) = established(false, 1460);
        core.input(&ack, &[], b"abc", None);
        ack.sequence += 3;
        let storage = bytes::Bytes::from(vec![7; 65000]);
        core.input(&ack, &[], &storage[50..], Some(&storage));
        assert_eq!(&core.received.next(false).unwrap()[..], b"abc");
        let data = core.received.next(false).unwrap();
        assert_eq!(data.as_ptr(), storage[50..].as_ptr());
        assert_eq!(data.len(), storage.len() - 50);
        assert_eq!(core.received.unread_len(), 0);
        core.consume(data.len() + 3);
        assert_eq!(core.receive_window, core.window_max());
    }

    #[test]
    fn shared_offload_headers_and_window_boundaries() {
        for (v6, mss, ip) in [(false, 1460, 20), (true, 1440, 40)] {
            let (mut core, mut ack) = established(v6, mss);
            let mut data = bytes::Bytes::from(vec![37; 80_000]);
            let original = data.clone();
            assert_eq!(core.write_offloaded(&mut data, 80_000), 80_000);
            assert!(data.is_empty());
            core.output();
            let mut offset = 0;
            while !core.is_drained() {
                let before = offset;
                for effect in core.effects.drain(..) {
                    let Effect::Packet(packet) = effect else {
                        continue;
                    };
                    let (header, payload, size) = packet.tcp_offload().unwrap();
                    assert_eq!(size, mss);
                    assert_eq!(payload.as_ptr(), original[offset..].as_ptr());
                    assert_eq!(packet.packet_count(), payload.len().div_ceil(mss as usize));
                    let len = header.len() + payload.len();
                    assert!(len <= 65535);
                    let seq = u32::from_be_bytes(header[ip + 4..ip + 8].try_into().unwrap());
                    assert_eq!(seq, (u32::MAX - 1999).wrapping_add(offset as u32));
                    let addresses = if v6 {
                        assert_eq!(&header[4..6], &((len - ip) as u16).to_be_bytes());
                        &header[8..40]
                    } else {
                        assert_eq!(&header[2..4], &(len as u16).to_be_bytes());
                        assert_eq!(crate::checksum::sum(&header[..ip]), 0xffff);
                        &header[12..20]
                    };
                    let seed = addresses
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
                        .sum::<u32>()
                        + 6
                        + (len - ip) as u32;
                    assert_eq!(
                        &header[ip + 16..ip + 18],
                        &crate::checksum::fold(u64::from(seed)).to_be_bytes()
                    );
                    offset += payload.len();
                    assert_eq!(header[ip + 13] & 8 != 0, offset == original.len());
                }
                assert!(offset > before && offset - before <= u16::MAX as usize);
                ack.acknowledgment = core.send_next;
                core.input(&ack, &[], &[], None);
            }
            assert_eq!(offset, original.len());
            assert_eq!(core.send_buffer_used(), 0);
        }
    }

    /// A receiver behind a link that loses segments. Returns the timeouts and the largest flight.
    fn transfer(selective: bool, loss: u32, late: u32, total: usize) -> (u32, u32) {
        const MSS: usize = 1460;
        let (mut core, mut ack) = established(false, MSS as u16);
        core.selective_acknowledgment = selective;
        core.send_window = 1 << 20;
        core.max_send_window = 1 << 20;
        core.send_scale = 7;
        ack.window = 1 << 13;
        core.control_congestion(SendQueue::detached());
        let original =
            bytes::Bytes::from((0..total).map(|i| (i * 7 / 3) as u8).collect::<Vec<_>>());
        let mut data = original.clone();
        let base = core.send_next;
        let mut received = vec![false; total];
        let mut output = vec![0; total];
        let (mut next, mut random, mut ticks) = (0, 0x9E37_79B9_u32, 0);
        let mut highest = 0;
        let (mut timeouts, mut flight) = (0, 0);
        while next < total {
            core.write_offloaded(&mut data, usize::MAX);
            core.output();
            flight = flight.max(core.send_next.wrapping_sub(core.acknowledged));
            let mut effects = mem::take(&mut core.effects);
            random ^= random << 13;
            random ^= random >> 17;
            random ^= random << 5;
            if random % 1000 < late && effects.len() > 1 {
                effects.rotate_left(1);
            }
            let mut sent = false;
            for effect in effects {
                let Effect::Packet(packet) = effect else {
                    continue;
                };
                let (header, payload, _) = packet.tcp_offload().unwrap();
                let start = read_sequence(header).wrapping_sub(base) as usize;
                let mut recent = None;
                for (index, chunk) in payload.chunks(MSS).enumerate() {
                    random ^= random << 13;
                    random ^= random >> 17;
                    random ^= random << 5;
                    if random % 1000 < loss {
                        continue;
                    }
                    let at = start + index * MSS;
                    output[at..at + chunk.len()].copy_from_slice(chunk);
                    received[at..at + chunk.len()].fill(true);
                    recent = Some(at);
                    highest = highest.max(at + chunk.len());
                    while next < total && received[next] {
                        next += 1;
                    }
                }
                let Some(recent) = recent else { continue };
                sent = true;
                ack.acknowledgment = base.wrapping_add(next as u32);
                let mut options = vec![1, 1, 5, 2];
                for from in [recent, next + 1, next + 40 * MSS] {
                    let Some(inside) = (from..highest).find(|at| *at >= next && received[*at])
                    else {
                        continue;
                    };
                    let left = (0..inside)
                        .rev()
                        .find(|at| !received[*at])
                        .map_or(0, |at| at + 1);
                    let right = (inside..total).find(|at| !received[*at]).unwrap_or(total);
                    options.extend(base.wrapping_add(left as u32).to_be_bytes());
                    options.extend(base.wrapping_add(right as u32).to_be_bytes());
                    options[3] += 8;
                }
                if !selective || options.len() == 4 {
                    options.clear();
                }
                core.input(&ack, &options, &[], None);
            }
            if !sent {
                ticks += 1;
                core.advance(ticks);
                let before = core.retransmissions;
                core.slow_tick();
                timeouts += u32::from(core.retransmissions > before);
                assert!(ticks < 100_000, "stalled at {next}");
            }
        }
        assert!(output == original);
        (timeouts, flight)
    }

    fn read_sequence(header: &[u8]) -> u32 {
        u32::from_be_bytes(header[24..28].try_into().unwrap())
    }

    #[test]
    fn lossy_paths_recover_without_waiting_for_the_timer() {
        const TOTAL: usize = 1 << 20;
        let (timeouts, flight) = transfer(true, 0, 0, TOTAL);
        assert_eq!(timeouts, 0);
        assert!(flight >= SEND_BUFFER / 2);
        let (light, _) = transfer(true, 5, 0, TOTAL);
        assert!(light <= 2, "{light} timeouts");
        let (reordered, _) = transfer(true, 0, 300, TOTAL);
        assert_eq!(reordered, 0);
        let (heavy, _) = transfer(true, 50, 0, TOTAL);
        let (plain, _) = transfer(false, 5, 0, TOTAL);
        assert!(heavy < 20 && plain < 20, "{heavy} {plain}");
    }

    fn controlled(mss: u16, window: u32) -> (ControlBlock, TcpHeader) {
        let (mut core, mut ack) = established(false, mss);
        core.selective_acknowledgment = true;
        core.send_window = window;
        core.max_send_window = window;
        core.send_scale = 7;
        ack.window = (window >> 7) as u16;
        core.control_congestion(SendQueue::detached());
        (core, ack)
    }

    #[test]
    fn segments_larger_than_an_offload_frame_are_split() {
        let (mut core, _) = controlled(65495, 1 << 20);
        core.send_buffer = 1 << 20;
        core.send_buffer_limit = 1 << 20;
        let mut data = bytes::Bytes::from(vec![1; 200_000]);
        assert_eq!(core.write_offloaded(&mut data, 200_000), 200_000);
        assert!(core.unsent.iter().all(|segment| segment.len() > 0));
    }

    #[test]
    fn malformed_selective_blocks_are_ignored() {
        let (mut core, ack) = controlled(1460, 1 << 20);
        let mut data = bytes::Bytes::from(vec![1; 14600]);
        core.write_offloaded(&mut data, 14600);
        core.output();
        let base = core.acknowledged;
        for blocks in [
            [(1460, 2920), (0x7000_0000, 0x9000_0000)],
            [(2920, 1460), (0, 1460)],
            [(1460, 20_000), (u32::MAX - 5, 3000)],
        ] {
            let mut options = vec![1, 1, 5, 18];
            for (left, right) in blocks {
                options.extend(base.wrapping_add(left).to_be_bytes());
                options.extend(base.wrapping_add(right).to_be_bytes());
            }
            core.input(&ack, &options, &[], None);
        }
        assert_eq!(core.send_next.wrapping_sub(core.acknowledged), 14600);
    }

    #[test]
    fn a_timeout_keeps_a_waiting_fast_retransmission_first() {
        let (mut core, mut ack) = controlled(1460, 1 << 20);
        core.selective_acknowledgment = false;
        let mut data = bytes::Bytes::from(vec![1; 14600]);
        core.write_offloaded(&mut data, 14600);
        core.output();
        let queue = SendQueue::detached();
        queue.add(1 << 20);
        core.queue = Some(queue.clone());
        for _ in 0..4 {
            core.input(&ack, &[], &[], None);
        }
        assert_eq!(core.unsent.front().unwrap().sequence, core.acknowledged);
        core.advance(100);
        core.slow_tick();
        queue.remove(1 << 20);
        core.effects.clear();
        core.output();
        assert!(!core.effects.is_empty());
        assert_eq!(core.unacked.front().unwrap().sequence, core.acknowledged);
        ack.acknowledgment = core.send_next;
        core.input(&ack, &[], &[], None);
        assert_eq!(core.send_buffer_used(), 0);
    }

    #[test]
    fn a_small_first_window_does_not_block_later_data() {
        let (mut core, _) = established(false, 1460);
        core.max_send_window = 128;
        core.control_congestion(SendQueue::detached());
        core.max_send_window = 65535;
        core.send_window = 65535;
        let mut data = bytes::Bytes::from(vec![1; 1460]);
        core.write_offloaded(&mut data, 1460);
        core.output();
        assert!(core.unsent.is_empty());
    }

    #[test]
    fn partial_ack_fast_retransmit_and_fin_preserve_shared_data() {
        let (mut core, mut ack) = established(false, 1460);
        core.send_window = 3 * 1460 + 100;
        let mut data = bytes::Bytes::from((0..9000).map(|i| i as u8).collect::<Vec<_>>());
        let original = data.clone();
        core.write_offloaded(&mut data, 9000);
        core.enqueue_fin();
        core.output();
        assert_eq!(core.unacked[0].len(), 3 * 1460);
        assert!(!core.unacked[0].flags.intersects(Flags::FIN | Flags::PSH));
        assert!(core.unsent[0].flags.contains(Flags::FIN | Flags::PSH));
        let Effect::Packet(first) = core.effects.pop().unwrap() else {
            panic!()
        };
        ack.acknowledgment = ack.acknowledgment.wrapping_add(511);
        ack.window = 3 * 1460;
        for _ in 0..4 {
            core.input(&ack, &[], &[], None);
        }
        assert!(core.in_fast_recovery);
        assert_eq!(core.unacked[0].payload(), &original[511..511 + 1460]);
        assert_eq!(first.tcp_offload().unwrap().1, &original[..3 * 1460]);
        assert_eq!(core.send_buffer_used(), 9000 - 511);
        ack.acknowledgment = core.send_next;
        ack.window = u16::MAX;
        core.input(&ack, &[], &[], None);
        assert!(
            core.unacked
                .back()
                .unwrap()
                .flags
                .contains(Flags::FIN | Flags::PSH)
        );
        ack.acknowledgment = core.send_next.wrapping_sub(1);
        core.input(&ack, &[], &[], None);
        assert_eq!(core.send_buffer_used(), 0);
        assert_eq!(core.unacked[0].sequence_len(), 1);
        ack.acknowledgment = core.send_next;
        core.input(&ack, &[], &[], None);
        assert!(core.is_drained());
    }

    #[test]
    fn four_downloads_stop_at_the_limit_and_resume_after_ack() {
        let limit = 512 * 1024;
        let growth = Arc::new(Growth::new(32 * 1024 * 1024, WINDOW, limit));
        let mut ack = TcpHeader {
            source_port: 1000,
            destination_port: 443,
            sequence: 1,
            acknowledgment: 0,
            data_offset: 20,
            flags: Flags::SYN,
            window: u16::MAX,
        };
        let mut streams: Vec<_> = (1000..1004)
            .map(|port| {
                let syn = InboundSegment {
                    key: ConnectionKey::new(
                        ([10, 0, 0, 1], port).into(),
                        ([10, 0, 0, 2], 443).into(),
                    ),
                    header: TcpHeader {
                        source_port: port,
                        ..ack
                    },
                    options: &[2, 4, 5, 180, 1, 3, 3, 14],
                    payload: &[],
                    storage: None,
                };
                let mut core = ControlBlock::new(&syn, 10, 0, false, growth.clone());
                core.send_syn_ack();
                core.input(
                    &TcpHeader {
                        sequence: 2,
                        acknowledgment: 11,
                        flags: Flags::ACK,
                        ..syn.header
                    },
                    &[],
                    &[],
                    None,
                );
                core.effects.clear();
                core
            })
            .collect();
        ack.flags = Flags::ACK;
        ack.sequence = 2;
        let data = vec![42; 128 * 1024];
        for round in 0..8 {
            for core in &mut streams {
                let mut sent = 0;
                loop {
                    let written = if round % 2 == 0 {
                        core.write(&data)
                    } else {
                        core.send_capacity(data.len());
                        core.write_offloaded(&mut bytes::Bytes::copy_from_slice(&data), data.len())
                    };
                    if written == 0 {
                        break;
                    }
                    sent += written;
                    core.output();
                    core.effects.clear();
                }
                assert_eq!(sent, limit as usize);
                assert_eq!(core.fillable(), 0);
                assert_eq!(core.send_buffer_used(), limit as usize);
                assert_eq!(core.write(&data), 0);
                ack.acknowledgment = core.send_next;
                core.input(&ack, &[], &[], None);
                assert!(core.is_drained());
                assert_eq!(core.send_buffer_used(), 0);
                assert_eq!(core.fillable(), limit as usize);
            }
        }
    }
}
