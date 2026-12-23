use std::{collections::VecDeque, sync::Arc};

use anywhere_quic::StreamId;
use bytes::{Bytes, BytesMut};
use tokio::sync::{Mutex, Notify};

use super::driver::Session;
use super::{MAX_VARINT, QuicConnection, quic_error, stream_error};
use crate::networking::transport::{ByteTransport, MAX_RECEIVE_LEN};
use crate::{QuicError, Result};

// Bound each allocation so small slices cannot pin a multi-megabyte receive window.
#[derive(Default)]
pub(super) struct Inbox {
    chunks: VecDeque<Bytes>,
    tail: BytesMut,
    len: usize,
}

impl Inbox {
    pub fn push(&mut self, data: Bytes) {
        self.len += data.len();
        // Gap fills may deliver large contiguous chunks ready for queuing.
        // Split larger chunks at the delivery limit to release storage promptly.
        if (16 * 1024..=MAX_RECEIVE_LEN).contains(&data.len()) {
            if !self.tail.is_empty() {
                self.chunks
                    .push_back(std::mem::take(&mut self.tail).freeze());
            }
            self.chunks.push_back(data);
            return;
        }
        let mut data = &data[..];
        while !data.is_empty() {
            if self.tail.is_empty() {
                self.tail = BytesMut::with_capacity(data.len().clamp(4096, MAX_RECEIVE_LEN));
            }
            let take = data.len().min(MAX_RECEIVE_LEN - self.tail.len());
            // A full batch of 32 packets is about 40–46 KiB. Skip smaller growth steps
            // only when the current batch already needs more room.
            if cfg!(target_os = "linux") && self.tail.len() + take > self.tail.capacity() {
                let target = (self.tail.capacity() * 4).min(MAX_RECEIVE_LEN);
                self.tail.reserve(target - self.tail.len());
            }
            self.tail.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.tail.len() == MAX_RECEIVE_LEN {
                self.chunks
                    .push_back(std::mem::take(&mut self.tail).freeze());
            }
        }
    }

    fn pop(&mut self) -> Option<Bytes> {
        let chunk = self
            .chunks
            .pop_front()
            .or_else(|| (!self.tail.is_empty()).then(|| std::mem::take(&mut self.tail).freeze()))?;
        self.len -= chunk.len();
        Some(chunk)
    }
}

pub(super) struct StreamState {
    pub changed: Arc<Notify>,
    pub buffer: Inbox,
    pub eof: bool,
    pub finished: bool,
    pub read_error: Option<QuicError>,
    pub write_error: Option<QuicError>,
}

impl StreamState {
    pub fn new(id: StreamId, is_server: bool) -> Self {
        let is_local = id.is_server_initiated() == is_server;
        Self {
            changed: Arc::new(Notify::new()),
            buffer: Inbox::default(),
            eof: id.is_unidirectional() && is_local,
            finished: id.is_unidirectional() && !is_local,
            read_error: None,
            write_error: None,
        }
    }
}

#[derive(Debug)]
pub struct QuicStream {
    connection: QuicConnection,
    id: StreamId,
    changed: Arc<Notify>,
    writer: Mutex<()>,
}

struct PendingWrite<'a> {
    stream: &'a QuicStream,
    partial: bool,
}

impl Drop for PendingWrite<'_> {
    fn drop(&mut self) {
        if self.partial {
            self.stream.cancel();
        }
    }
}

impl QuicStream {
    pub(super) fn new(connection: QuicConnection, id: StreamId, state: &StreamState) -> Self {
        Self {
            connection,
            id,
            changed: state.changed.clone(),
            writer: Mutex::new(()),
        }
    }

    pub fn id(&self) -> u64 {
        self.id.0
    }

    pub fn is_bidirectional(&self) -> bool {
        self.id.is_bidirectional()
    }

    pub fn is_ready(&self) -> bool {
        self.connection
            .shared()
            .with(|session| {
                let stream = self.state(session)?;
                Ok((!stream.finished && stream.write_error.is_none())
                    || ((!stream.eof || stream.buffer.len != 0) && stream.read_error.is_none()))
            })
            .unwrap_or(false)
    }

    fn state<'a>(&self, session: &'a mut Session) -> Result<&'a mut StreamState> {
        session
            .streams
            .get_mut(&self.id)
            .ok_or_else(|| stream_error("stream is closed"))
    }

    pub async fn send(&self, data: Bytes) -> Result<()> {
        self.write(data, false).await
    }

    pub async fn finish(&self) -> Result<()> {
        self.write(Bytes::new(), true).await
    }

    pub async fn write(&self, data: Bytes, fin: bool) -> Result<()> {
        let _writer = self.writer.lock().await;
        let shared = self.connection.shared();
        let mut offset = 0;
        let mut pending = PendingWrite {
            stream: self,
            partial: false,
        };
        let result = shared
            .wait(&self.changed, |session| {
                let stream = self.state(session)?;
                if let Some(error) = &stream.write_error {
                    return Err(quic_error(error.clone()));
                }
                if stream.finished {
                    return Err(stream_error("stream send side is closed"));
                }
                let sent = session
                    .engine
                    .send(self.id, &data[offset..], fin)
                    .map_err(stream_error)?;
                offset += sent;
                session.wakeups.flush = true;
                if offset < data.len() {
                    pending.partial = offset != 0;
                    return Ok(None);
                }
                self.state(session)?.finished = fin;
                Ok(Some(()))
            })
            .await;
        pending.partial = false;
        result
    }

    pub async fn receive(&self) -> Result<Option<Bytes>> {
        let shared = self.connection.shared();
        shared
            .wait(&self.changed, |session| {
                if self.id.is_unidirectional()
                    && self.id.is_server_initiated() == session.engine.is_server()
                {
                    return Err(stream_error("cannot read a send-only stream"));
                }
                let stream = self.state(session)?;
                if let Some(data) = stream.buffer.pop() {
                    let length = data.len();
                    if session.engine.extend_receive_window(self.id, length) {
                        session.wakeups.flush = true;
                    }
                    return Ok(Some(Some(data)));
                }
                if let Some(error) = &stream.read_error {
                    return Err(quic_error(error.clone()));
                }
                Ok(stream.eof.then_some(None))
            })
            .await
    }

    /// Waits until the peer accepts no more data.
    pub async fn stopped(&self) {
        let shared = self.connection.shared();
        let _ = shared
            .wait(&self.changed, |session| {
                Ok(self.state(session)?.write_error.is_some().then_some(()))
            })
            .await;
    }

    /// Delivers what was sent and refuses further data, like closing a socket.
    /// An incomplete write resets the stream instead.
    pub fn close(&self, code: u64) {
        let Ok(_writer) = self.writer.try_lock() else {
            return self.reset(code);
        };
        let _ = self.connection.shared().with(|session| {
            let stream = self.state(session)?;
            let unread = std::mem::take(&mut stream.buffer).len;
            let finishes = !stream.finished && stream.write_error.is_none();
            let stops = !stream.eof && stream.read_error.is_none();
            stream.finished = true;
            stream.read_error.get_or_insert(QuicError::StreamReset {
                application_code: code,
            });
            session.wakeups.stream(&self.changed);
            session.wakeups.flush = true;
            session.engine.extend_receive_window(self.id, unread);
            if finishes {
                let _ = session.engine.send(self.id, &[], true);
            }
            if stops {
                let _ = session.engine.stop_sending(self.id, code);
            }
            Ok(())
        });
    }

    pub fn reset(&self, code: u64) {
        let shared = self.connection.shared();
        let code = code.min(MAX_VARINT);
        let _ = shared.with(|session| {
            let stream = self.state(session)?;
            let unread = stream.buffer.len;
            stream.buffer = Inbox::default();
            let reset = QuicError::StreamReset {
                application_code: code,
            };
            stream.read_error = Some(reset.clone());
            stream.write_error = Some(reset);
            session.wakeups.stream(&self.changed);
            session.wakeups.flush = true;
            session.engine.extend_receive_window(self.id, unread);
            session.engine.shutdown_stream(self.id, code);
            Ok(())
        });
    }

    pub fn cancel(&self) {
        self.reset(0);
    }
}

impl Drop for QuicStream {
    fn drop(&mut self) {
        let shared = self.connection.shared();
        let _ = shared.with(|session| {
            if let Some(stream) = session.streams.remove(&self.id) {
                session
                    .engine
                    .extend_receive_window(self.id, stream.buffer.len);
                if !stream.finished && stream.write_error.is_none() {
                    let _ = session.engine.reset_stream(self.id, 0);
                }
                if !stream.eof && stream.read_error.is_none() {
                    let _ = session.engine.stop_sending(self.id, 0);
                }
                session.wakeups.flush = true;
            }
            Ok(())
        });
    }
}

impl ByteTransport for QuicStream {
    fn is_ready(&self) -> bool {
        self.is_ready()
    }

    async fn send(&self, data: Bytes) -> Result<()> {
        self.send(data).await
    }

    async fn receive(&self) -> Result<Option<Bytes>> {
        self.receive().await
    }

    fn cancel(&self) {
        self.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_batch_coalesces_without_reserving_a_window() {
        let mut inbox = Inbox::default();
        let mut grows = 0;
        for i in 0..32 {
            let before = inbox.tail.capacity();
            inbox.push(Bytes::from(vec![i; 1400]));
            grows += usize::from(inbox.tail.capacity() != before);
            if i == 0 {
                assert_eq!(inbox.tail.capacity(), 4096);
            }
        }
        if cfg!(target_os = "linux") {
            assert_eq!(grows, 3);
        }
        let data = inbox.pop().unwrap();
        assert_eq!(data.len(), 32 * 1400);
        for (i, packet) in data.as_chunks::<1400>().0.iter().enumerate() {
            assert!(packet.iter().all(|&byte| byte == i as u8));
        }
        assert_eq!(inbox.len, 0);
    }

    #[test]
    fn reassembled_block_keeps_its_storage_between_short_reads() {
        let mut inbox = Inbox::default();
        let block = Bytes::from(vec![9; 32 * 1024]);
        let start = block.as_ptr();
        inbox.push(Bytes::from_static(b"ab"));
        inbox.push(block);
        inbox.push(Bytes::from_static(b"cd"));
        assert_eq!(inbox.pop().unwrap(), &b"ab"[..]);
        assert_eq!(inbox.pop().unwrap().as_ptr(), start);
        assert_eq!(inbox.len, 2);
        assert_eq!(inbox.pop().unwrap(), &b"cd"[..]);
        assert!(inbox.pop().is_none());
    }

    #[test]
    fn receive_chunks_keep_order_and_unread_credit() {
        let mut inbox = Inbox::default();
        inbox.push(Bytes::from_static(b"abc"));
        inbox.push(vec![7; 2 * MAX_RECEIVE_LEN].into());
        inbox.push(Bytes::new());
        let first = inbox.pop().unwrap();
        assert_eq!(&first[..3], b"abc");
        assert_eq!(first.len(), MAX_RECEIVE_LEN);
        assert_eq!(inbox.len, MAX_RECEIVE_LEN + 3);
        assert_eq!(inbox.pop().unwrap().len(), MAX_RECEIVE_LEN);
        assert_eq!(&inbox.pop().unwrap()[..], &[7; 3]);
        assert_eq!(inbox.len, 0);
        assert!(inbox.pop().is_none());
    }
}
