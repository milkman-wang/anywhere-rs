use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{Mutex as AsyncMutex, mpsc};

use super::protocol::{Fragment, Reassembly, datagrams};
use super::{Session, error};
use crate::networking::protocols::core::{AnyProxyConnection, ProxyConnection};
use crate::networking::protocols::quic::QuicConnection;
use crate::{ProxyError, Result};

#[derive(Default)]
pub(super) struct Routes {
    next_id: u32,
    senders: HashMap<u32, mpsc::Sender<Fragment>>,
}

impl Routes {
    pub async fn dispatch(routes: Arc<Mutex<Self>>, quic: QuicConnection) {
        while let Ok(datagram) = quic.receive_datagram().await {
            if let Some(fragment) = Fragment::decode(datagram) {
                let routes = routes.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(sender) = routes.senders.get(&fragment.session) {
                    let _ = sender.try_send(fragment);
                }
            }
        }
        routes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .senders
            .clear();
    }

    pub fn open(&mut self, session: Session, address: String) -> Result<AnyProxyConnection> {
        if !session.0.quic.is_ready() {
            return Err(error(ProxyError::StreamClosed));
        }
        if !session.0.udp_supported || session.0.quic.max_datagram_payload_size() == 0 {
            return Err(error(ProxyError::Unsupported {
                feature: "UDP".into(),
            }));
        }
        if self.senders.len() >= 1024 {
            return Err(error(ProxyError::StreamIdsExhausted));
        }
        let (sender, receiver) = mpsc::channel(256);
        loop {
            self.next_id = self.next_id.wrapping_add(1).max(1);
            if !self.senders.contains_key(&self.next_id) {
                break;
            }
        }
        self.senders.insert(self.next_id, sender);
        Ok(AnyProxyConnection::new(UdpConnection {
            address,
            session,
            id: self.next_id,
            packet: AtomicU16::new(1),
            closed: AtomicBool::new(false),
            incoming: AsyncMutex::new(Incoming {
                receiver,
                fragments: Reassembly::new(32, Duration::from_secs(10)),
            }),
        }))
    }
}

struct Incoming {
    receiver: mpsc::Receiver<Fragment>,
    fragments: Reassembly<(u16, Bytes)>,
}

struct UdpConnection {
    address: String,
    session: Session,
    id: u32,
    packet: AtomicU16,
    closed: AtomicBool,
    incoming: AsyncMutex<Incoming>,
}

impl ProxyConnection for UdpConnection {
    fn is_connected(&self) -> bool {
        !self.closed.load(Ordering::Acquire) && self.session.0.quic.is_ready()
    }

    async fn send_raw(&self, data: Bytes) -> Result<()> {
        if !self.is_connected() {
            return Err(error(ProxyError::StreamClosed));
        }
        if data.is_empty() {
            return Ok(());
        }
        let quic = &self.session.0.quic;
        let packet = self.packet.fetch_add(1, Ordering::Relaxed);
        let packets = datagrams(
            self.id,
            packet,
            &self.address,
            &data,
            quic.max_datagram_payload_size().min(1452),
        )?;
        quic.send_datagrams(packets).await
    }

    async fn receive_raw(&self) -> Result<Option<Bytes>> {
        let mut incoming = self.incoming.lock().await;
        while !self.closed.load(Ordering::Acquire) {
            let Some(fragment) = incoming.receiver.recv().await else {
                if !self.session.0.quic.is_ready() {
                    return Err(self.session.0.quic.closed().await);
                }
                return Ok(None);
            };
            if let Some(data) = incoming.fragments.insert(
                (fragment.packet, fragment.address),
                fragment.index,
                fragment.count,
                fragment.payload,
            ) {
                return Ok(Some(data));
            }
        }
        Ok(None)
    }

    fn cancel(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.session
                .0
                .udp
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .senders
                .remove(&self.id);
        }
    }
}

impl Drop for UdpConnection {
    fn drop(&mut self) {
        self.cancel();
    }
}
