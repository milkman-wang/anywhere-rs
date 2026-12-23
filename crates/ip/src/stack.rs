use std::{
    collections::hash_map::RandomState,
    fmt,
    hash::{BuildHasher, Hasher},
    mem, slice,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use crate::{
    clock::{Alarm, TickClock},
    config::Config,
    decode::{Decoded, InboundBatch, InboundSegment, decode},
    handler::{Handler, Verdict},
    packet::OutboundPacket,
    reassembly::{Fragment, Reassembler},
    tcp::{
        Connection, ConnectionKey, ConnectionMap, Fields, Growth, PacketTemplate,
        PendingConnection, before,
        tuning::{INPUT_BATCH_LIMIT, RESET_WINDOW},
    },
    wire::tcp::{Flags, Options},
};

pub(crate) const SHARD_COUNT: usize = 16;
const TIMER_SLACK: Duration = Duration::from_millis(50);
const INITIAL_SEQUENCE_STEP: u32 = 64001;

pub struct Stack {
    shared: Arc<Shared>,
}

pub(crate) struct Shared {
    handler: Box<dyn Handler>,
    config: Config,
    clock: TickClock,
    growth: Arc<Growth>,
    admission: Mutex<Admission>,
    shards: [Mutex<ConnectionMap<Arc<Connection>>>; SHARD_COUNT],
    initial_sequence: AtomicU32,
    reassembler: Mutex<Reassembler>,
    timer: Mutex<Timer>,
    alarm: Alarm,
}

#[derive(Default)]
struct Admission {
    closed: bool,
    count: usize,
    generation: u64,
}

#[derive(Default)]
struct Timer {
    running: bool,
    finished: bool,
    pending: bool,
    sleeping: bool,
    armed: Option<u32>,
    delayed: Vec<Arc<Connection>>,
    delayed_due: Option<Duration>,
}

fn for_each_flow<'a>(
    segments: &[InboundSegment<'a>],
    mut deliver: impl FnMut(&[InboundSegment<'a>]),
) {
    let mut group = arrayvec::ArrayVec::<_, INPUT_BATCH_LIMIT>::new();
    let mut pending = (1u64 << segments.len()) - 1;
    while pending != 0 {
        let key = segments[pending.trailing_zeros() as usize].key;
        let mut candidates = pending;
        while candidates != 0 {
            let index = candidates.trailing_zeros() as usize;
            candidates &= candidates - 1;
            if segments[index].key == key {
                group.push(segments[index]);
                pending &= !(1 << index);
            }
        }
        deliver(&group);
        group.clear();
    }
}

impl Stack {
    pub const TICK_INTERVAL: Duration = TickClock::INTERVAL;

    pub fn new(config: Config, handler: impl Handler) -> Self {
        Self::build(config, handler, TickClock::continuous())
    }

    pub fn with_clock(
        config: Config,
        handler: impl Handler,
        clock: impl Fn() -> Duration + Send + Sync + 'static,
    ) -> Self {
        Self::build(config, handler, TickClock::new(clock))
    }

    fn build(config: Config, handler: impl Handler, clock: TickClock) -> Self {
        let config = config.normalized();
        let growth = Growth::new(
            config.buffer_growth_budget,
            config.max_window,
            config.max_send_buffer,
        );
        Self {
            shared: Arc::new(Shared {
                handler: Box::new(handler),
                config,
                clock,
                growth: Arc::new(growth),
                admission: Mutex::default(),
                shards: Default::default(),
                initial_sequence: AtomicU32::new(RandomState::new().build_hasher().finish() as u32),
                reassembler: Mutex::default(),
                timer: Mutex::default(),
                alarm: Alarm::new(),
            }),
        }
    }

    pub fn input(&self, packet: &[u8]) {
        self.dispatch(decode(packet));
    }

    fn dispatch(&self, packet: Decoded<'_>) {
        let Some(generation) = self.shared.live_generation() else {
            return;
        };
        match packet {
            Decoded::Segment(segment) => self
                .shared
                .deliver_group(slice::from_ref(&segment), generation),
            Decoded::Datagram(datagram) => self.shared.handler.datagrams(vec![datagram]),
            Decoded::Reply(reply) => self.shared.handler.output(vec![reply]),
            Decoded::Fragment(fragment) => self.input_fragment(&fragment),
            Decoded::Dropped => {}
        }
    }

    fn input_fragment(&self, fragment: &Fragment<'_>) {
        let now = self.shared.clock.elapsed();
        let packet = lock(&self.shared.reassembler).insert(fragment, now);
        if let Some(packet) = packet {
            let decoded = decode(&packet);
            // A fragment within a fragment would recurse.
            if !matches!(decoded, Decoded::Fragment(_)) {
                self.dispatch(decoded);
            }
        }
    }

    pub fn input_batch<'a>(&self, packets: impl IntoIterator<Item = &'a [u8]>) {
        self.input_decoded(packets.into_iter().map(decode));
    }

    /// Large in-order TCP payloads can share storage. Ordering matches input_batch.
    pub fn input_owned_batch(
        &self,
        data: bytes::Bytes,
        ranges: impl IntoIterator<Item = std::ops::Range<usize>>,
    ) {
        self.input_decoded(ranges.into_iter().map(|range| {
            let mut packet = decode(&data[range]);
            if let Decoded::Segment(segment) = &mut packet {
                segment.storage = Some(&data);
            }
            packet
        }));
    }

    fn input_decoded<'a>(&self, packets: impl Iterator<Item = Decoded<'a>>) {
        let Some(generation) = self.shared.live_generation() else {
            return;
        };
        let mut packets = packets.filter(|packet| {
            if let Decoded::Fragment(fragment) = packet {
                self.input_fragment(fragment);
                return false;
            }
            true
        });
        // Keep up to 32 TCP packets on the stack. Dispatch flows in first-seen order
        // and preserve packet order within each flow. Use general grouping for other batches.
        let mut tcp = arrayvec::ArrayVec::<InboundSegment<'_>, INPUT_BATCH_LIMIT>::new();
        let mut batch = InboundBatch::default();
        for packet in packets.by_ref() {
            match packet {
                Decoded::Segment(segment) if !tcp.is_full() => tcp.push(segment),
                other => {
                    for segment in tcp.drain(..) {
                        batch.push(Decoded::Segment(segment));
                    }
                    batch.push(other);
                    for rest in packets {
                        batch.push(rest);
                    }
                    break;
                }
            }
        }
        if let Some(first) = tcp.first() {
            if tcp.iter().all(|s| s.key == first.key) {
                self.shared.deliver_group(&tcp, generation);
            } else {
                for_each_flow(&tcp, |group| self.shared.deliver_group(group, generation));
            }
            return;
        }
        if !self.shared.is_live(generation) {
            return;
        }
        if !batch.replies.is_empty() {
            self.shared.handler.output(mem::take(&mut batch.replies));
        }
        if !batch.datagrams.is_empty() {
            self.shared
                .handler
                .datagrams(mem::take(&mut batch.datagrams));
        }
        for group in &batch.groups {
            self.shared.deliver_group(group, generation);
        }
    }

    pub fn tick(&self) {
        self.shared.expire();
        self.shared.flush_delayed_acknowledgments();
    }

    pub fn run_timer(&self) {
        let shared = &self.shared;
        {
            let mut timer = lock(&shared.timer);
            if timer.running || timer.finished {
                return;
            }
            timer.running = true;
        }
        while shared.live_generation().is_some() {
            let deadline = shared.expire();
            shared.flush_delayed_acknowledgments();
            let mut timer = lock(&shared.timer);
            if timer.finished {
                break;
            }
            if mem::take(&mut timer.pending) {
                continue;
            }
            let elapsed = shared.clock.elapsed();
            let tick = deadline.map(|tick| shared.clock.until(tick));
            let acknowledgment = timer.delayed_due.map(|due| due.saturating_sub(elapsed));
            let timeout = tick.into_iter().chain(acknowledgment).min();
            let slack = match (acknowledgment, shared.config.ack_delay) {
                (Some(due), Some(delay)) if timeout == Some(due) => delay / 2,
                _ => TIMER_SLACK,
            };
            timer.armed = deadline;
            timer.sleeping = true;
            timer = shared.alarm.wait(&shared.timer, timer, timeout, slack);
            timer.sleeping = false;
            timer.armed = None;
            timer.pending = false;
        }
        let mut timer = lock(&shared.timer);
        timer.running = false;
        timer.sleeping = false;
        timer.armed = None;
    }

    pub fn abort_all_connections(&self) {
        let generation = {
            let mut admission = lock(&self.shared.admission);
            admission.generation = admission.generation.wrapping_add(1);
            admission.generation
        };
        for connection in self.shared.connections() {
            let age = generation.wrapping_sub(connection.generation());
            if age > 0 && age < 1 << 63 {
                connection.terminate(true);
            }
        }
    }

    pub fn shutdown(&self) {
        {
            let mut admission = lock(&self.shared.admission);
            admission.closed = true;
            admission.generation = admission.generation.wrapping_add(1);
        }
        {
            let mut timer = lock(&self.shared.timer);
            timer.finished = true;
            timer.delayed.clear();
            timer.delayed_due = None;
        }
        self.shared.alarm.wake();
        for connection in self.shared.connections() {
            connection.terminate(true);
        }
    }

    pub fn connection_count(&self) -> usize {
        self.shared.connection_count()
    }

    pub fn active_connection_count(&self) -> usize {
        self.shared
            .connections()
            .iter()
            .filter(|connection| !connection.is_lingering())
            .count()
    }

    /// Payload bytes in TCP send buffers, including reserved space being filled.
    pub fn tcp_buffered_bytes(&self) -> usize {
        self.shared
            .connections()
            .iter()
            .map(|c| c.send_buffer_used())
            .sum()
    }

    pub fn is_idle(&self) -> bool {
        self.connection_count() == 0
    }
}

impl Drop for Stack {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl fmt::Debug for Stack {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Stack")
            .field("config", &self.shared.config)
            .field("connection_count", &self.connection_count())
            .finish_non_exhaustive()
    }
}

impl Shared {
    pub(crate) fn clock(&self) -> &TickClock {
        &self.clock
    }

    pub(crate) fn growth(&self) -> Arc<Growth> {
        Arc::clone(&self.growth)
    }

    pub(crate) fn ipv6_mtu(&self) -> usize {
        self.config.ipv6_mtu
    }

    pub(crate) fn controls_congestion(&self) -> bool {
        self.config.congestion_control
    }

    pub(crate) fn delays_acknowledgment(&self) -> bool {
        self.config.ack_delay.is_some()
    }

    pub(crate) fn output_tcp_packet(&self, key: &ConnectionKey, packet: OutboundPacket) {
        self.handler
            .output_tcp_packet(key.shard(SHARD_COUNT), packet);
    }

    pub(crate) fn output_tcp(&self, key: &ConnectionKey, packets: Vec<OutboundPacket>) {
        self.handler.output_tcp(key.shard(SHARD_COUNT), packets);
    }

    pub(crate) fn accept(&self, connection: PendingConnection) {
        self.handler.accept(connection);
    }

    pub(crate) fn remove(&self, connection: &Arc<Connection>) {
        let removed = {
            let mut entries = lock(self.shard(connection.key()));
            let present = entries
                .get(connection.key())
                .is_some_and(|existing| Arc::ptr_eq(existing, connection));
            present && entries.remove(connection.key()).is_some()
        };
        if removed {
            let mut admission = lock(&self.admission);
            admission.count = admission.count.saturating_sub(1);
        }
    }

    pub(crate) fn schedule(&self, deadline: u32) {
        let mut timer = lock(&self.timer);
        if timer.armed.is_some_and(|armed| !before(deadline, armed)) {
            return;
        }
        timer.pending = true;
        if timer.sleeping {
            self.alarm.wake();
        }
    }

    pub(crate) fn delay_acknowledgment(&self, connection: Arc<Connection>) {
        let Some(delay) = self.config.ack_delay else {
            return;
        };
        let mut timer = lock(&self.timer);
        if timer.finished {
            return;
        }
        timer.delayed.push(connection);
        if timer.delayed_due.is_none() {
            timer.delayed_due = Some(self.clock.elapsed() + delay);
            timer.pending = true;
            if timer.sleeping {
                self.alarm.wake();
            }
        }
    }

    fn flush_delayed_acknowledgments(&self) {
        let due = {
            let mut timer = lock(&self.timer);
            let elapsed = self.clock.elapsed();
            if timer.delayed_due.is_none_or(|due| elapsed < due) {
                return;
            }
            timer.delayed_due = None;
            mem::take(&mut timer.delayed)
        };
        for connection in due {
            connection.flush_acknowledgment();
        }
    }

    fn expire(&self) -> Option<u32> {
        let now = self.clock.now();
        let mut next = None;
        for connection in self.connections() {
            let mut deadline = connection.scheduled_deadline();
            if deadline != 0 && !before(now, deadline) {
                deadline = connection.expire();
            }
            if deadline != 0 && next.is_none_or(|next| before(deadline, next)) {
                next = Some(deadline);
            }
        }
        next
    }

    fn live_generation(&self) -> Option<u64> {
        let admission = lock(&self.admission);
        (!admission.closed).then_some(admission.generation)
    }

    fn is_live(&self, generation: u64) -> bool {
        self.live_generation() == Some(generation)
    }

    fn connection_count(&self) -> usize {
        lock(&self.admission).count
    }

    fn reserve(&self, generation: u64) -> bool {
        let mut admission = lock(&self.admission);
        let admitted = !admission.closed
            && admission.generation == generation
            && admission.count < self.config.max_connections;
        if admitted {
            admission.count += 1;
        }
        admitted
    }

    fn shard(&self, key: &ConnectionKey) -> &Mutex<ConnectionMap<Arc<Connection>>> {
        &self.shards[key.shard(SHARD_COUNT)]
    }

    fn lookup(&self, key: &ConnectionKey) -> Option<Arc<Connection>> {
        lock(self.shard(key)).get(key).cloned()
    }

    fn connections(&self) -> Vec<Arc<Connection>> {
        self.shards
            .iter()
            .flat_map(|shard| lock(shard).values().cloned().collect::<Vec<_>>())
            .collect()
    }

    fn deliver_group(self: &Arc<Self>, segments: &[InboundSegment<'_>], generation: u64) {
        let Some(first) = segments.first() else {
            return;
        };
        let mut position = 0;
        while position < segments.len() {
            if !self.is_live(generation) {
                return;
            }
            let existing = self
                .lookup(&first.key)
                .filter(|connection| connection.generation() == generation);
            match existing {
                Some(connection) => {
                    let end = segments.len().min(position + INPUT_BATCH_LIMIT);
                    let processed = connection.input(&segments[position..end]);
                    if processed == 0 {
                        self.remove(&connection);
                    }
                    position += processed;
                }
                None => {
                    self.deliver(&segments[position], generation);
                    position += 1;
                }
            }
        }
    }

    fn deliver(self: &Arc<Self>, segment: &InboundSegment<'_>, generation: u64) {
        let key = segment.key;
        if let Some(connection) = self.lookup(&key) {
            if connection.generation() == generation {
                connection.input(slice::from_ref(segment));
            }
            return;
        }
        let flags = segment.header.flags;
        if flags.contains(Flags::RST) {
            return;
        }
        if flags.contains(Flags::ACK) {
            if self.handler.resets_stray(key.remote, key.local) && self.is_live(generation) {
                self.reset(segment, segment.header.acknowledgment);
            }
            return;
        }
        if !flags.contains(Flags::SYN) {
            return;
        }
        match self.handler.filter(key.remote, key.local) {
            Verdict::Accept => {}
            Verdict::Drop => return,
            Verdict::Reset => {
                if self.is_live(generation) {
                    self.reset(segment, 0);
                }
                return;
            }
        }
        if self.connection_count() >= self.config.max_connections {
            self.reclaim();
        }
        let connection = {
            let mut entries = lock(self.shard(&key));
            match entries.get(&key) {
                Some(existing) => Some(Arc::clone(existing)),
                None if self.reserve(generation) => {
                    let initial_sequence = self
                        .initial_sequence
                        .fetch_add(INITIAL_SEQUENCE_STEP, Ordering::Relaxed);
                    let connection =
                        Connection::new(Arc::clone(self), segment, initial_sequence, generation);
                    entries.insert(key, Arc::clone(&connection));
                    Some(connection)
                }
                None => None,
            }
        };
        if let Some(connection) = connection {
            connection.input(slice::from_ref(segment));
        }
    }

    fn reclaim(&self) {
        let candidates = self.connections();
        match candidates
            .iter()
            .find(|connection| connection.is_time_wait())
        {
            Some(connection) => {
                connection.reclaim_if_closing();
            }
            None => {
                candidates
                    .iter()
                    .any(|connection| connection.reclaim_if_closing());
            }
        }
    }

    fn reset(&self, segment: &InboundSegment<'_>, sequence: u32) {
        let header = &segment.header;
        let length = segment.payload.len() as u32
            + u32::from(header.flags.intersects(Flags::SYN | Flags::FIN));
        let packet = PacketTemplate::new(segment.key.local, segment.key.remote).control(&Fields {
            sequence,
            acknowledgment: header.sequence.wrapping_add(length),
            flags: Flags::RST | Flags::ACK,
            window: RESET_WINDOW,
            options: Options::default(),
        });
        self.handler.output(vec![packet]);
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::tcp::TcpHeader;

    #[test]
    fn mixed_batch_preserves_flow_and_duplicate_ack_order() {
        let segments: [_; INPUT_BATCH_LIMIT] = std::array::from_fn(|i| {
            let port = [1003, 1001, 1004, 1002][i % 4];
            InboundSegment {
                key: ConnectionKey::new(([10, 0, 0, 1], port).into(), ([10, 0, 0, 2], 443).into()),
                header: TcpHeader {
                    source_port: port,
                    destination_port: 443,
                    sequence: i as u32,
                    acknowledgment: (i / 8) as u32,
                    data_offset: 20,
                    flags: Flags::ACK,
                    window: u16::MAX,
                },
                options: &[],
                payload: &[],
                storage: None,
            }
        });
        let mut order = Vec::new();
        for_each_flow(&segments, |group| {
            let index = order.len();
            order.push(group[0].key.remote.port());
            assert_eq!(group.len(), 8);
            for (i, segment) in group.iter().enumerate() {
                assert_eq!(segment.key, group[0].key);
                assert_eq!(segment.header.sequence as usize, index + i * 4);
                assert_eq!(segment.header.acknowledgment as usize, i / 2);
            }
        });
        assert_eq!(order, [1003, 1001, 1004, 1002]);
    }
}
