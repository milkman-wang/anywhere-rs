use std::{
    fmt,
    future::poll_fn,
    io::IoSliceMut,
    net::SocketAddr,
    sync::Arc,
    task::{Context, Poll, ready},
};

use super::{
    connection::{Connection, Grant},
    segment::{self, HEADROOM, Segment},
};
use crate::{error::ConnectionError, handler::Verdict};

pub struct PendingConnection {
    connection: Arc<Connection>,
}

impl PendingConnection {
    pub(crate) fn new(connection: Arc<Connection>) -> Self {
        Self { connection }
    }

    pub fn source(&self) -> SocketAddr {
        self.connection.source()
    }

    pub fn destination(&self) -> SocketAddr {
        self.connection.destination()
    }

    pub fn accept(self) -> Option<TcpStream> {
        self.connection.resolve(Verdict::Accept).then(|| TcpStream {
            connection: Arc::clone(&self.connection),
        })
    }

    pub fn reject(self, reset: bool) {
        self.connection
            .resolve(if reset { Verdict::Reset } else { Verdict::Drop });
    }
}

impl Drop for PendingConnection {
    fn drop(&mut self) {
        self.connection.resolve(Verdict::Reset);
    }
}

impl fmt::Debug for PendingConnection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PendingConnection")
            .field("source", &self.source())
            .field("destination", &self.destination())
            .finish()
    }
}

pub struct TcpStream {
    connection: Arc<Connection>,
}

impl TcpStream {
    pub fn source(&self) -> SocketAddr {
        self.connection.source()
    }

    pub fn destination(&self) -> SocketAddr {
        self.connection.destination()
    }

    pub fn is_open(&self) -> bool {
        self.connection.is_open()
    }

    pub fn output_shard(&self) -> usize {
        self.connection.key().shard(crate::stack::SHARD_COUNT)
    }

    pub fn send_buffer_space(&self) -> usize {
        self.connection.send_buffer_space()
    }

    pub fn poll_receive(
        &self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<Vec<u8>>, ConnectionError>> {
        self.connection
            .poll_receive(context)
            .map_ok(|chunk| chunk.map(Vec::from))
    }

    pub async fn receive(&self) -> Result<Option<Vec<u8>>, ConnectionError> {
        poll_fn(|context| self.poll_receive(context)).await
    }

    pub async fn receive_bytes(&self) -> Result<Option<bytes::Bytes>, ConnectionError> {
        poll_fn(|context| self.connection.poll_receive(context)).await
    }

    pub fn consume(&self, count: usize) -> bool {
        self.connection.consume(count)
    }

    pub fn poll_send(
        &self,
        context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<Result<usize, ConnectionError>> {
        self.connection.send(Some(context), data)
    }

    pub fn try_send(&self, data: &[u8]) -> Result<usize, ConnectionError> {
        match self.connection.send(None, data) {
            Poll::Ready(result) => result,
            Poll::Pending => Ok(0),
        }
    }

    pub async fn send(&self, mut data: &[u8]) -> Result<(), ConnectionError> {
        while !data.is_empty() {
            let written = poll_fn(|context| self.poll_send(context, data)).await?;
            data = &data[written..];
        }
        Ok(())
    }

    /// Requires an output supporting OutboundPacket::tcp_offload. Removes the queued prefix on success.
    pub async fn send_offloaded(
        &self,
        data: &mut bytes::Bytes,
        limit: usize,
    ) -> Result<usize, ConnectionError> {
        let demand = data.len().min(limit);
        poll_fn(|context| {
            self.connection.send_with(Some(context), demand, |core| {
                core.write_offloaded(data, demand)
            })
        })
        .await
    }

    pub fn poll_send_with<E, F>(
        &self,
        context: &mut Context<'_>,
        limit: usize,
        fill: F,
    ) -> Poll<Result<usize, E>>
    where
        E: From<ConnectionError>,
        F: FnOnce(&mut [IoSliceMut<'_>]) -> Result<usize, E>,
    {
        if limit == 0 {
            return Poll::Ready(Ok(0));
        }
        let grant = ready!(self.connection.poll_grant(context, limit))?;
        Poll::Ready(self.fill_segments(grant, fill))
    }

    pub async fn send_with<E, F>(&self, limit: usize, fill: F) -> Result<usize, E>
    where
        E: From<ConnectionError>,
        F: FnOnce(&mut [IoSliceMut<'_>]) -> Result<usize, E>,
    {
        if limit == 0 {
            return Ok(0);
        }
        let grant = poll_fn(|context| self.connection.poll_grant(context, limit)).await?;
        self.fill_segments(grant, fill)
    }

    pub fn shutdown_write(&self) {
        self.connection.shutdown_write();
    }

    pub fn poll_acknowledged(
        &self,
        context: &mut Context<'_>,
    ) -> Poll<Result<(), ConnectionError>> {
        self.connection.poll_acknowledged(context)
    }

    pub async fn acknowledged(&self) -> Result<(), ConnectionError> {
        poll_fn(|context| self.poll_acknowledged(context)).await
    }

    pub fn close(&self) {
        self.connection.close(false);
    }

    pub fn close_discarding_received(&self) {
        self.connection.close(true);
    }

    pub fn abort(&self) {
        self.connection.terminate(true);
    }

    pub fn abandon(&self) {
        self.connection.terminate(false);
    }

    fn fill_segments<E, F>(&self, mut grant: Grant, fill: F) -> Result<usize, E>
    where
        E: From<ConnectionError>,
        F: FnOnce(&mut [IoSliceMut<'_>]) -> Result<usize, E>,
    {
        let (limit, segment_size) = (grant.bytes, grant.segment_size);
        let mut buffers = std::mem::take(&mut grant.buffers);
        let mut reservation = Reservation {
            connection: &self.connection,
            grant: Some(grant),
        };
        buffers.resize_with(limit.div_ceil(segment_size), || {
            segment::buffer(segment_size)
        });
        let filled = {
            let mut remaining = limit;
            let mut slices: Vec<IoSliceMut<'_>> = buffers
                .iter_mut()
                .map(Arc::make_mut)
                .map(|bytes| {
                    let length = remaining.min(segment_size);
                    remaining -= length;
                    IoSliceMut::new(&mut bytes[HEADROOM..HEADROOM + length])
                })
                .collect();
            fill(&mut slices)?.min(limit)
        };
        let mut remaining = filled;
        let segments = buffers
            .into_iter()
            .map_while(|buffer| {
                let length = remaining.min(segment_size);
                remaining -= length;
                (length > 0).then(|| Segment::filled(buffer, length))
            })
            .collect();
        if let Some(grant) = reservation.grant.take() {
            self.connection.commit(grant, segments)?;
        }
        Ok(filled)
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        self.connection.close(false);
    }
}

impl fmt::Debug for TcpStream {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TcpStream")
            .field("source", &self.source())
            .field("destination", &self.destination())
            .finish()
    }
}

struct Reservation<'a> {
    connection: &'a Arc<Connection>,
    grant: Option<Grant>,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if let Some(grant) = self.grant.take() {
            let _ = self.connection.commit(grant, Vec::new());
        }
    }
}
