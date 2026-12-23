use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};

use anywhere_core::networking::transport::{ConnectionMetrics, TrafficLedger};
use anywhere_core::utilities::log_buffer::LogBuffer;
use tokio::sync::Notify;

use crate::OutboundPacket;
use crate::journal::Journal;
use crate::stats::Counters;
use crate::throughput_test::ThroughputTest;

/// Writes packets from the front of the queue for one lane until the device would block.
pub type DirectWriter = dyn Fn(usize, &mut VecDeque<OutboundPacket>) + Send + Sync;

const DIRECT_BATCH: usize = 32;
const DIRECT_ROUNDS: usize = 4;

#[derive(Default)]
struct Direct(RwLock<Option<Arc<DirectWriter>>>);

impl std::fmt::Debug for Direct {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Direct")
    }
}

impl Direct {
    fn get(&self) -> Option<Arc<DirectWriter>> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set(&self, writer: Option<Arc<DirectWriter>>) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = writer;
    }
}

#[derive(Debug)]
struct Queue {
    /// Packets taken from this queue are being written. Later ones must wait.
    busy: bool,
    generation: u64,
    packets: VecDeque<OutboundPacket>,
    capacity: usize,
    used: usize,
    closed: bool,
}

#[derive(Debug)]
pub(crate) struct Output {
    generation: u64,
    shared: Arc<Channel>,
}

impl std::ops::Deref for Output {
    type Target = Channel;

    fn deref(&self) -> &Channel {
        &self.shared
    }
}

#[derive(Debug)]
struct Lane {
    queue: Mutex<Queue>,
    ready: Notify,
    space: Notify,
}

#[derive(Debug)]
pub(crate) struct Channel {
    pub tcp_offload: bool,
    lanes: Vec<Lane>,
    direct: Direct,
    ipv6_mtu: AtomicUsize,
    pub stats: Counters,
    pub journal: Journal,
    pub metrics: ConnectionMetrics,
    pub traffic: TrafficLedger,
    pub logs: LogBuffer,
    pub throughput_test: ThroughputTest,
}

impl Output {
    pub fn new(capacity: usize, writers: usize, tcp_offload: bool) -> Arc<Self> {
        Arc::new(Self {
            generation: 0,
            shared: Arc::new(Channel {
                tcp_offload,
                lanes: (0..writers)
                    .map(|index| Lane {
                        queue: Mutex::new(Queue {
                            busy: false,
                            generation: 0,
                            packets: VecDeque::new(),
                            used: 0,
                            capacity: capacity / writers + usize::from(index < capacity % writers),
                            closed: false,
                        }),
                        ready: Notify::new(),
                        space: Notify::new(),
                    })
                    .collect(),
                direct: Direct::default(),
                ipv6_mtu: AtomicUsize::new(usize::MAX),
                stats: Counters::default(),
                journal: Journal::default(),
                metrics: ConnectionMetrics::default(),
                traffic: TrafficLedger::default(),
                logs: LogBuffer::default(),
                throughput_test: ThroughputTest::default(),
            }),
        })
    }

    pub fn next(&self) -> Arc<Self> {
        Arc::new(Self {
            generation: self.generation.wrapping_add(1),
            shared: self.shared.clone(),
        })
    }

    pub fn writer_count(&self) -> usize {
        self.lanes.len()
    }

    fn lane(&self, shard: usize) -> &Lane {
        &self.lanes[shard % self.lanes.len()]
    }

    pub fn backlog(&self) -> usize {
        self.lanes.iter().map(|lane| lane.lock().used).sum()
    }

    pub fn reset(&self, capacity: usize) {
        let writers = self.lanes.len();
        for (index, lane) in self.lanes.iter().enumerate() {
            let mut queue = lane.lock();
            let stale = std::mem::take(&mut queue.packets);
            queue.used = 0;
            queue.generation = self.generation;
            queue.capacity = capacity / writers + usize::from(index < capacity % writers);
            drop(queue);
            drop(stale);
            lane.space.notify_waiters();
        }
    }

    pub fn set_direct(&self, writer: Arc<DirectWriter>) {
        self.direct.set(Some(writer));
    }

    pub fn close(&self) {
        self.direct.set(None);
        for lane in &self.lanes {
            let mut queue = lane.lock();
            queue.closed = true;
            let stale = std::mem::take(&mut queue.packets);
            queue.used = 0;
            drop(queue);
            drop(stale);
            lane.ready.notify_one();
            lane.space.notify_waiters();
        }
    }

    pub fn set_ipv6_mtu(&self, mtu: usize) {
        self.ipv6_mtu.store(mtu, Relaxed);
    }

    fn fragments(&self, packet: &OutboundPacket) -> Option<Vec<OutboundPacket>> {
        packet.ipv6_fragments(self.ipv6_mtu.load(Relaxed))
    }

    pub fn push(&self, mut packets: Vec<OutboundPacket>) {
        let mut index = 0;
        while index < packets.len() {
            match self.fragments(&packets[index]) {
                Some(fragments) => {
                    let count = fragments.len();
                    packets.splice(index..=index, fragments);
                    index += count;
                }
                None => index += 1,
            }
        }
        self.push_to(0, packets);
    }

    pub fn push_to(&self, shard: usize, packets: impl IntoIterator<Item = OutboundPacket>) {
        let lane = self.lane(shard);
        let mut queue = lane.lock();
        if queue.closed || queue.generation != self.generation {
            return;
        }
        let empty = queue.packets.is_empty();
        if empty
            && !queue.busy
            && let Some(writer) = self.direct.get()
        {
            queue.busy = true;
            drop(queue);
            self.write_direct(shard, &*writer, packets.into_iter().collect());
            return;
        }
        let mut dropped = 0;
        for packet in packets {
            let count = packet.packet_count();
            if !packet.is_queue_limited()
                && (dropped != 0 || count > queue.capacity.saturating_sub(queue.used))
            {
                dropped += count;
                continue;
            }
            queue.used += count;
            queue.packets.push_back(packet);
        }
        if dropped != 0 {
            self.stats.dropped_output.fetch_add(dropped as u64, Relaxed);
        }
        drop(queue);
        if empty {
            lane.ready.notify_one();
        }
    }

    fn write_direct(
        &self,
        shard: usize,
        writer: &DirectWriter,
        mut pending: VecDeque<OutboundPacket>,
    ) {
        let lane = self.lane(shard);
        for round in 1.. {
            writer(shard % self.lanes.len(), &mut pending);
            let mut queue = lane.lock();
            let current = !queue.closed && queue.generation == self.generation;
            if current && pending.is_empty() && !queue.packets.is_empty() && round < DIRECT_ROUNDS {
                let wake = queue.take(&mut pending, DIRECT_BATCH);
                drop(queue);
                if wake {
                    lane.space.notify_waiters();
                }
                continue;
            }
            if current {
                while let Some(packet) = pending.pop_back() {
                    queue.used += packet.packet_count();
                    queue.packets.push_front(packet);
                }
            }
            queue.busy = false;
            let ready = !queue.packets.is_empty();
            drop(queue);
            if ready {
                lane.ready.notify_one();
            }
            return;
        }
    }

    pub async fn room(&self, shard: usize) -> usize {
        let lane = self.lane(shard);
        loop {
            let space = lane.space.notified();
            {
                let queue = lane.lock();
                if queue.closed || queue.generation != self.generation {
                    return 0;
                }
                let room = queue.capacity.saturating_sub(queue.used);
                if room > 0 {
                    return room;
                }
            }
            self.stats.output_stalls.fetch_add(1, Relaxed);
            space.await;
        }
    }

    pub async fn send(&self, packet: OutboundPacket) -> bool {
        let Some(fragments) = self.fragments(&packet) else {
            return self.send_whole(packet).await;
        };
        for fragment in fragments {
            if !self.send_whole(fragment).await {
                return false;
            }
        }
        true
    }

    async fn send_whole(&self, packet: OutboundPacket) -> bool {
        let lane = self.lane(0);
        loop {
            let space = lane.space.notified();
            {
                let mut queue = lane.lock();
                if queue.closed || queue.generation != self.generation {
                    return false;
                }
                if packet.packet_count() <= queue.capacity.saturating_sub(queue.used) {
                    queue.used += packet.packet_count();
                    let empty = queue.packets.is_empty();
                    queue.packets.push_back(packet);
                    drop(queue);
                    if empty {
                        lane.ready.notify_one();
                    }
                    return true;
                }
            }
            self.stats.output_stalls.fetch_add(1, Relaxed);
            space.await;
        }
    }
}

impl Queue {
    /// Returns whether waiting senders have room again.
    fn take(&mut self, pending: &mut VecDeque<OutboundPacket>, limit: usize) -> bool {
        let before = self.used;
        pending.extend(std::iter::from_fn(|| self.pop()).take(limit));
        before > self.capacity / 2 && self.used <= self.capacity / 2
    }

    fn pop(&mut self) -> Option<OutboundPacket> {
        let packet = self.packets.pop_front()?;
        self.used -= packet.packet_count();
        Some(packet)
    }
}

impl Lane {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Debug)]
pub struct PacketReceiver(pub(crate) Arc<Output>, pub(crate) usize, pub(crate) bool);

impl PacketReceiver {
    pub async fn recv(&mut self) -> Option<OutboundPacket> {
        self.drain(Queue::pop).await.flatten()
    }

    pub async fn recv_batch(&mut self, limit: usize) -> Vec<OutboundPacket> {
        self.drain(|queue| {
            std::iter::from_fn(|| queue.pop())
                .take(limit.max(1))
                .collect()
        })
        .await
        .unwrap_or_default()
    }

    pub async fn recv_into(
        &mut self,
        pending: &mut VecDeque<OutboundPacket>,
        limit: usize,
    ) -> bool {
        self.drain(|queue| {
            pending.extend(std::iter::from_fn(|| queue.pop()).take(limit.max(1)));
        })
        .await
        .is_some()
    }

    async fn drain<T>(&mut self, take: impl FnOnce(&mut Queue) -> T) -> Option<T> {
        let lane = &self.0.lanes[self.1];
        // The caller has written what it took before.
        if std::mem::take(&mut self.2) {
            lane.lock().busy = false;
        }
        loop {
            {
                let mut queue = lane.lock();
                let before = queue.used;
                if before != 0 && !queue.busy {
                    queue.busy = true;
                    self.2 = true;
                    let result = take(&mut queue);
                    let wake = before > queue.capacity / 2 && queue.used <= queue.capacity / 2;
                    drop(queue);
                    if wake {
                        lane.space.notify_waiters();
                    }
                    return Some(result);
                }
                if queue.closed {
                    return None;
                }
            }
            lane.ready.notified().await;
        }
    }
}

impl Drop for PacketReceiver {
    fn drop(&mut self) {
        self.0.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(value: u8) -> OutboundPacket {
        OutboundPacket::datagram(
            &[value],
            "10.0.0.1:53".parse().unwrap(),
            "10.0.0.2:1000".parse().unwrap(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn offload_charges_wire_segments_and_shares_upload() {
        use anywhere_ip::{Config, Handler, InboundDatagram, PendingConnection, Stack};
        use std::sync::mpsc;

        struct Sink(Arc<Output>, mpsc::Sender<PendingConnection>);
        impl Handler for Sink {
            fn output(&self, packets: Vec<OutboundPacket>) {
                self.0.push(packets);
            }
            fn accept(&self, connection: PendingConnection) {
                self.1.send(connection).unwrap();
            }
            fn datagrams(&self, _: Vec<InboundDatagram>) {
                unreachable!()
            }
        }

        let out = Output::new(4, 1, true);
        let mut rx = PacketReceiver(out.clone(), 0, false);
        let (tx, accepted) = mpsc::channel();
        let stack = Stack::new(Config::default(), Sink(out.clone(), tx));
        let mut packet = vec![0; 44];
        packet[0] = 0x45;
        packet[3] = 44;
        packet[8] = 64;
        packet[9] = 6;
        packet[12..20].copy_from_slice(&[10, 0, 0, 2, 10, 0, 0, 3]);
        packet[20..24].copy_from_slice(&[4, 0, 0, 80]);
        packet[32..36].copy_from_slice(&[0x60, 2, 0xff, 0xff]);
        packet[40..44].copy_from_slice(&[2, 4, 5, 180]);
        stack.input(&packet);
        let reply = rx.recv().await.unwrap();
        let seq = u32::from_be_bytes(reply[24..28].try_into().unwrap()).wrapping_add(1);
        packet.truncate(40);
        packet[3] = 40;
        packet[27] = 1;
        packet[28..32].copy_from_slice(&seq.to_be_bytes());
        packet[32..34].copy_from_slice(&[0x50, 0x10]);
        stack.input(&packet);
        let stream = accepted.try_recv().unwrap().accept().unwrap();
        let mut data = bytes::Bytes::from(vec![8; 3 * 1460 + 1]);
        let len = data.len();
        assert_eq!(stream.send_offloaded(&mut data, len).await.unwrap(), len);
        assert_eq!(out.backlog(), 4);
        assert!(
            tokio::time::timeout(std::time::Duration::ZERO, out.room(0))
                .await
                .is_err()
        );
        let frame = rx.recv().await.unwrap();
        assert_eq!(frame.tcp_offload().unwrap().1.len(), len);
        assert_eq!(out.room(0).await, 4);
        let mut batch = packet.clone();
        packet[28..32].copy_from_slice(&seq.wrapping_add(len as u32).to_be_bytes());
        packet[2..4].copy_from_slice(&40040u16.to_be_bytes());
        batch.extend_from_slice(&packet);
        batch.resize(40080, 9);
        let ptr = batch[80..].as_ptr();
        stack.input_owned_batch(batch.into(), [0..40, 40..40080]);
        let upload = stream.receive_bytes().await.unwrap().unwrap();
        assert_eq!(upload.len(), 40000);
        assert_eq!(upload.as_ptr(), ptr);
        assert_eq!(stack.tcp_buffered_bytes(), 0);
        stack.shutdown();
    }

    #[tokio::test]
    async fn queues_share_capacity_preserve_order_and_reset_together() {
        let out = Output::new(5, 2, false);
        let mut left = PacketReceiver(out.clone(), 0, false);
        let mut right = PacketReceiver(out.clone(), 1, false);
        out.push_to(3, vec![packet(1), packet(2), packet(3)]);
        assert_eq!(out.stats.dropped_output.load(Relaxed), 1);
        assert_eq!(out.room(2).await, 3);
        out.push_to(2, vec![packet(4)]);
        assert_eq!(left.recv().await.unwrap().last(), Some(&4));
        let mut batch = VecDeque::new();
        assert!(right.recv_into(&mut batch, 32).await);
        assert_eq!(
            batch.iter().map(|p| *p.last().unwrap()).collect::<Vec<_>>(),
            [1, 2]
        );
        out.push_to(3, vec![packet(5)]);
        let next = out.next();
        next.reset(4);
        out.push_to(0, vec![packet(6)]);
        assert_eq!(next.backlog(), 0);
        assert_eq!(out.room(3).await, 0);
        next.push_to(3, vec![packet(7)]);
        assert_eq!(right.recv().await.unwrap().last(), Some(&7));
        next.close();
        assert!(left.recv().await.is_none());
        assert!(right.recv().await.is_none());
    }
}
