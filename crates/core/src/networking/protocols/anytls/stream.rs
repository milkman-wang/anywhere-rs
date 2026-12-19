use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::sync::{Mutex as AsyncMutex, Notify};

use super::protocol::{HEADER, MAX_PAYLOAD, PSH, Request, SETTINGS, SYN, append, frame};
use super::session::Session;
use super::{closed, error};
use crate::networking::protocols::core::{AnyProxyConnection, ProxyConnection};
use crate::{ProxyError, Result};

const HIGH_WATER: usize = 64 * 1024;

#[derive(Default)]
struct Queue {
    data: VecDeque<Bytes>,
    buffered: usize,
    blocked: bool,
    end: Option<Result<()>>,
}

#[derive(Default)]
pub(super) struct Inbox {
    queue: Mutex<Queue>,
    readable: Notify,
    writable: Notify,
}

impl Inbox {
    pub fn finish(&self, result: Result<()>) {
        let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        queue.end.get_or_insert(result);
        self.readable.notify_one();
        self.writable.notify_one();
    }

    pub async fn deliver(&self, bytes: Bytes) {
        if bytes.is_empty() {
            return;
        }
        loop {
            {
                let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
                if queue.end.is_some() {
                    return;
                }
                if queue.buffered + bytes.len() <= HIGH_WATER && queue.data.len() < 128 {
                    let empty = queue.data.is_empty();
                    queue.buffered += bytes.len();
                    queue.data.push_back(bytes);
                    if empty {
                        self.readable.notify_one();
                    }
                    return;
                }
                queue.blocked = true;
            }
            self.writable.notified().await;
        }
    }

    async fn receive(&self) -> Result<Option<Bytes>> {
        loop {
            {
                let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(data) = queue.data.pop_front() {
                    queue.buffered -= data.len();
                    if std::mem::take(&mut queue.blocked) {
                        self.writable.notify_one();
                    }
                    return Ok(Some(data));
                }
                if let Some(result) = &queue.end {
                    return result.clone().map(|()| None);
                }
            }
            self.readable.notified().await;
        }
    }
}

pub(in crate::networking::protocols) struct Stream {
    session: Arc<Session>,
    id: u32,
    inbox: Arc<Inbox>,
    sending: AsyncMutex<()>,
    receiving: AsyncMutex<BytesMut>,
    cancelled: AtomicBool,
    udp: bool,
    opened: bool,
}

impl Stream {
    pub(super) fn new(session: Arc<Session>, id: u32, inbox: Arc<Inbox>) -> Self {
        Self {
            session,
            id,
            inbox,
            sending: AsyncMutex::new(()),
            receiving: AsyncMutex::new(BytesMut::new()),
            cancelled: AtomicBool::new(false),
            udp: false,
            opened: false,
        }
    }

    pub async fn open(mut self, request: Request<'_>) -> Result<AnyProxyConnection> {
        self.udp = request.udp;
        let mut packet = BytesMut::new();
        if self.id == 1 {
            append(&mut packet, SETTINGS, 0, self.session.settings.as_bytes());
        }
        append(&mut packet, SYN, self.id, &[]);
        let mut initial = request.initial.unwrap_or_default();
        let sent = initial.len();
        let first = initial.split_to(initial.len().min(MAX_PAYLOAD - request.bootstrap.len()));
        let mut bootstrap = BytesMut::with_capacity(request.bootstrap.len() + first.len());
        bootstrap.extend_from_slice(&request.bootstrap);
        bootstrap.extend_from_slice(&first);
        append(&mut packet, PSH, self.id, &bootstrap);
        self.session.write(self.id, packet).await?;
        self.write_data(&initial).await?;
        self.opened = true;
        Ok(AnyProxyConnection::with_bytes_sent(self, sent))
    }

    async fn write_data(&self, bytes: &[u8]) -> Result<()> {
        for chunk in bytes.chunks(MAX_PAYLOAD) {
            self.session
                .write(self.id, frame(PSH, self.id, chunk))
                .await?;
        }
        Ok(())
    }
}

impl ProxyConnection for Stream {
    fn is_connected(&self) -> bool {
        !self.cancelled.load(Ordering::Acquire) && self.session.active(self.id)
    }

    async fn send_raw(&self, data: Bytes) -> Result<()> {
        let _turn = self.sending.lock().await;
        if !self.is_connected() {
            return Err(closed());
        }
        if !self.udp {
            return self.write_data(&data).await;
        }
        let len = u16::try_from(data.len()).map_err(|_| error(ProxyError::PacketTooLarge))?;
        let mut packet = BytesMut::with_capacity(2 * HEADER + 2 + data.len());
        let first = data.len().min(MAX_PAYLOAD - 2);
        packet.put_u8(PSH);
        packet.put_u32(self.id);
        packet.put_u16((first + 2) as u16);
        packet.put_u16(len);
        packet.extend_from_slice(&data[..first]);
        if first < data.len() {
            append(&mut packet, PSH, self.id, &data[first..]);
        }
        self.session.write(self.id, packet).await
    }

    async fn receive_raw(&self) -> Result<Option<Bytes>> {
        let mut pending = self.receiving.lock().await;
        loop {
            if self.cancelled.load(Ordering::Acquire) {
                return Ok(None);
            }
            if let Some(header) = pending.first_chunk::<2>() {
                let len = usize::from(u16::from_be_bytes(*header));
                if pending.len() >= len + 2 {
                    pending.advance(2);
                    return Ok(Some(pending.split_to(len).freeze()));
                }
            }
            let Some(data) = self.inbox.receive().await? else {
                if !pending.is_empty() && !self.cancelled.load(Ordering::Acquire) {
                    return Err(error(ProxyError::ProtocolViolation {
                        detail: "truncated UoT datagram".into(),
                    }));
                }
                return Ok(None);
            };
            if !self.udp {
                return Ok(Some(data));
            }
            pending.extend_from_slice(&data);
        }
    }

    fn cancel(&self) {
        if !self.cancelled.swap(true, Ordering::AcqRel) {
            self.session.finish(self.id, Ok(()), true);
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        if !self.opened && self.session.active(self.id) {
            self.session.fail(closed());
        } else {
            self.cancel();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn inbox_shares_payload_and_releases_credit_before_eof() {
        let inbox = Inbox::default();
        let block = Bytes::from(vec![1; HIGH_WATER - 1]);
        inbox.deliver(block.clone()).await;
        let pending = inbox.deliver(Bytes::from_static(b"ab"));
        tokio::pin!(pending);
        assert!(
            tokio::time::timeout(std::time::Duration::ZERO, &mut pending)
                .await
                .is_err()
        );
        assert_eq!(
            inbox.receive().await.unwrap().unwrap().as_ptr(),
            block.as_ptr()
        );
        pending.await;
        inbox.finish(Ok(()));
        assert_eq!(inbox.receive().await.unwrap().unwrap(), &b"ab"[..]);
        assert!(inbox.receive().await.unwrap().is_none());
    }
}
