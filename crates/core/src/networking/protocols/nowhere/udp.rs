use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::time::Instant;

use super::protocol::{CLOSE_OK, MAX_FLOW, MAX_PACKET, Target, fragments};
use super::session::Reservation;
use super::{closed, error, violation};
use crate::networking::protocols::core::ProxyConnection;
use crate::networking::protocols::quic::QuicStream;
use crate::{AnywhereError, ProxyError, QuicError, Result};

const MAX_SLOTS: usize = 64;
const MAX_FLOWS: usize = 256;
const SLOT_TTL: Duration = Duration::from_secs(10);

struct Packet {
    data: Bytes,
    _budget: OwnedSemaphorePermit,
}

struct Slot {
    expires: Instant,
    pieces: Vec<Option<Bytes>>,
    received: usize,
    bytes: usize,
    budget: OwnedSemaphorePermit,
}

pub(super) struct Routes {
    flows: HashMap<u32, mpsc::Sender<Packet>>,
    slots: HashMap<(u32, u32), Slot>,
    budget: Arc<Semaphore>,
}

impl Default for Routes {
    fn default() -> Self {
        Self {
            flows: HashMap::new(),
            slots: HashMap::new(),
            budget: Arc::new(Semaphore::new(4 * 1024 * 1024)),
        }
    }
}

impl Routes {
    fn register(&mut self, flow: u32) -> Result<mpsc::Receiver<Packet>> {
        if self.flows.len() >= MAX_FLOWS || self.flows.contains_key(&flow) {
            return Err(error(ProxyError::FlowRejected { code: 2 }));
        }
        let (tx, rx) = mpsc::channel(64);
        self.flows.insert(flow, tx);
        Ok(rx)
    }

    pub fn expire(&mut self) {
        let now = Instant::now();
        self.slots.retain(|_, slot| slot.expires > now);
    }

    fn remove(&mut self, flow: u32) {
        self.flows.remove(&flow);
        self.slots.retain(|(id, _), _| *id != flow);
    }

    pub fn dispatch(&mut self, mut data: Bytes) {
        if data.len() < 4 {
            return;
        }
        let header = data.get_u32();
        let flow = header & MAX_FLOW;
        if !self.flows.contains_key(&flow) {
            return;
        }
        let packet = match header >> 30 {
            0 if data.len() <= MAX_PACKET => {
                let Ok(budget) = self
                    .budget
                    .clone()
                    .try_acquire_many_owned(data.len() as u32)
                else {
                    return;
                };
                Packet {
                    data,
                    _budget: budget,
                }
            }
            1 if data.len() > 8 => match self.fragment(flow, data) {
                Some(packet) => packet,
                None => return,
            },
            2 if data.is_empty() => return self.remove(flow),
            _ => return,
        };
        let _ = self.flows[&flow].try_send(packet);
    }

    fn fragment(&mut self, flow: u32, mut data: Bytes) -> Option<Packet> {
        self.expire();
        let packet = data.get_u32();
        let index = data.get_u8() as usize;
        let count = data.get_u8() as usize;
        let total = data.get_u16() as usize;
        if packet == 0 || count < 2 || index >= count || data.len() + count - 1 > total {
            return None;
        }
        let key = (flow, packet);
        if !self.slots.contains_key(&key) {
            if self.slots.len() == MAX_SLOTS {
                return None;
            }
            self.slots.insert(
                key,
                Slot {
                    expires: Instant::now() + SLOT_TTL,
                    pieces: vec![None; count],
                    received: 0,
                    bytes: 0,
                    budget: self
                        .budget
                        .clone()
                        .try_acquire_many_owned(total as u32)
                        .ok()?,
                },
            );
        }
        let slot = self.slots.get_mut(&key)?;
        if slot.pieces.len() != count || slot.budget.num_permits() != total {
            self.slots.remove(&key);
            return None;
        }
        if let Some(duplicate) = &slot.pieces[index] {
            if duplicate != &data {
                self.slots.remove(&key);
            }
            return None;
        }
        slot.bytes += data.len();
        if slot.bytes > total {
            self.slots.remove(&key);
            return None;
        }
        slot.pieces[index] = Some(data);
        slot.received += 1;
        if slot.received != count {
            return None;
        }
        let slot = self.slots.remove(&key)?;
        if slot.bytes != total {
            return None;
        }
        let mut payload = BytesMut::with_capacity(total);
        for fragment in slot.pieces {
            payload.extend_from_slice(&fragment?);
        }
        Some(Packet {
            data: payload.freeze(),
            _budget: slot.budget,
        })
    }
}

pub(super) struct UdpFlow {
    reservation: Reservation,
    stream: QuicStream,
    flow: u32,
    target: Target,
    next: AtomicU32,
    inbox: Mutex<mpsc::Receiver<Packet>>,
}

impl UdpFlow {
    pub fn new(
        reservation: Reservation,
        stream: QuicStream,
        flow: u32,
        target: Target,
    ) -> Result<Self> {
        let inbox = reservation.session.routes().register(flow)?;
        Ok(Self {
            reservation,
            stream,
            flow,
            target,
            next: AtomicU32::new(1),
            inbox: Mutex::new(inbox),
        })
    }
}

impl Drop for UdpFlow {
    fn drop(&mut self) {
        self.cancel();
    }
}

impl ProxyConnection for UdpFlow {
    fn is_connected(&self) -> bool {
        self.stream.is_ready()
            && self
                .reservation
                .session
                .routes()
                .flows
                .contains_key(&self.flow)
    }

    async fn send_raw(&self, data: Bytes) -> Result<()> {
        if !self.is_connected() {
            return Err(closed());
        }
        let Some(packet) = self.target.encode(data) else {
            return Ok(());
        };
        let connection = &self.reservation.session.connection;
        let mut max = connection.max_datagram_payload_size();
        for attempt in 0..2 {
            let mut id = self.next.fetch_add(1, Ordering::Relaxed);
            if id == 0 {
                id = self.next.fetch_add(1, Ordering::Relaxed);
            }
            let datagrams = match fragments(self.flow, id, &packet, max) {
                Err(error)
                    if matches!(
                        error.root(),
                        AnywhereError::Proxy(_, ProxyError::PacketTooLarge)
                    ) =>
                {
                    return Ok(());
                }
                result => result?,
            };
            match connection.send_datagrams(datagrams).await {
                Ok(()) => return Ok(()),
                Err(error) => match error.root() {
                    AnywhereError::Quic(QuicError::DatagramTooLarge { limit })
                        if attempt == 0 && *limit < max =>
                    {
                        max = *limit
                    }
                    AnywhereError::Quic(
                        QuicError::DatagramQueueFull | QuicError::DatagramTooLarge { .. },
                    ) => return Ok(()),
                    _ => return Err(error),
                },
            }
        }
        Ok(())
    }

    async fn receive_raw(&self) -> Result<Option<Bytes>> {
        let mut inbox = self.inbox.lock().await;
        loop {
            tokio::select! {
                result = self.stream.receive() => {
                    self.cancel();
                    return match result? {
                        None => Ok(None),
                        Some(_) => Err(violation("unexpected UDP control stream data")),
                    };
                }
                packet = inbox.recv() => {
                    let Some(packet) = packet else { self.cancel(); return Ok(None) };
                    if let Some(data) = self.target.decode(packet.data) { return Ok(Some(data)); }
                }
            }
        }
    }

    fn cancel(&self) {
        self.reservation.session.routes().remove(self.flow);
        self.reservation.release();
        self.stream.reset(CLOSE_OK);
        if let Ok(mut inbox) = self.inbox.try_lock() {
            inbox.close();
            while inbox.try_recv().is_ok() {}
        }
    }
}
