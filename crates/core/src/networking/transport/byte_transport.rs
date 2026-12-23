use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use bytes::{Bytes, BytesMut};

use super::TcpTransport;
use crate::Result;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpDirection {
    Upload,
    Download,
}

pub trait ByteTransport: Send + Sync + 'static {
    /// Socket used by send_direct or receive_direct once any buffered input is drained.
    fn direct_tcp(&self, _direction: TcpDirection) -> Option<&TcpTransport> {
        None
    }

    fn is_ready(&self) -> bool {
        true
    }

    fn send(&self, data: Bytes) -> impl Future<Output = Result<()>> + Send;

    fn receive(&self) -> impl Future<Output = Result<Option<Bytes>>> + Send;

    /// Append one read. needed is the full record length, reserve the tail allowance (zero for raw data).
    /// Layered transports may return any chunk size. TCP can fill the unshared tail directly.
    fn receive_buffered(
        &self,
        buffer: &mut BytesMut,
        _needed: usize,
        _reserve: usize,
    ) -> impl Future<Output = Result<bool>> + Send {
        async move {
            let Some(data) = self.receive().await? else {
                return Ok(false);
            };
            if data.is_empty() {
                return Ok(false);
            }
            if buffer.is_empty() {
                *buffer = BytesMut::from(data);
            } else {
                buffer.extend_from_slice(&data);
            }
            Ok(true)
        }
    }

    fn send_direct(&self, data: Bytes) -> impl Future<Output = Result<()>> + Send {
        self.send(data)
    }

    fn receive_direct(&self) -> impl Future<Output = Result<Option<Bytes>>> + Send {
        self.receive()
    }

    fn send_now(&self, _data: &[u8]) -> bool {
        false
    }

    fn cancel(&self);

    /// Ends the connection, but delivers what was sent.
    fn close(&self) {
        self.cancel();
    }
}

trait ErasedByteTransport: Send + Sync {
    fn direct_tcp(&self, direction: TcpDirection) -> Option<&TcpTransport>;

    fn is_ready(&self) -> bool;
    fn send_now(&self, data: &[u8]) -> bool;
    fn send(&self, data: Bytes) -> BoxFuture<'_, Result<()>>;
    fn receive(&self) -> BoxFuture<'_, Result<Option<Bytes>>>;
    fn receive_buffered<'a>(
        &'a self,
        buffer: &'a mut BytesMut,
        needed: usize,
        reserve: usize,
    ) -> BoxFuture<'a, Result<bool>>;
    fn send_direct(&self, data: Bytes) -> BoxFuture<'_, Result<()>>;
    fn receive_direct(&self) -> BoxFuture<'_, Result<Option<Bytes>>>;
    fn cancel(&self);
    fn close(&self);
}

impl<T: ByteTransport> ErasedByteTransport for T {
    fn direct_tcp(&self, direction: TcpDirection) -> Option<&TcpTransport> {
        ByteTransport::direct_tcp(self, direction)
    }

    fn is_ready(&self) -> bool {
        ByteTransport::is_ready(self)
    }

    fn send(&self, data: Bytes) -> BoxFuture<'_, Result<()>> {
        Box::pin(ByteTransport::send(self, data))
    }

    fn receive(&self) -> BoxFuture<'_, Result<Option<Bytes>>> {
        Box::pin(ByteTransport::receive(self))
    }

    fn receive_buffered<'a>(
        &'a self,
        buffer: &'a mut BytesMut,
        needed: usize,
        reserve: usize,
    ) -> BoxFuture<'a, Result<bool>> {
        Box::pin(ByteTransport::receive_buffered(
            self, buffer, needed, reserve,
        ))
    }

    fn send_direct(&self, data: Bytes) -> BoxFuture<'_, Result<()>> {
        Box::pin(ByteTransport::send_direct(self, data))
    }

    fn receive_direct(&self) -> BoxFuture<'_, Result<Option<Bytes>>> {
        Box::pin(ByteTransport::receive_direct(self))
    }

    fn send_now(&self, data: &[u8]) -> bool {
        ByteTransport::send_now(self, data)
    }

    fn cancel(&self) {
        ByteTransport::cancel(self);
    }

    fn close(&self) {
        ByteTransport::close(self);
    }
}

#[derive(Clone)]
pub struct AnyByteTransport(Arc<dyn ErasedByteTransport>);

impl AnyByteTransport {
    pub fn new(transport: impl ByteTransport) -> Self {
        Self(Arc::new(transport))
    }
}

impl ByteTransport for AnyByteTransport {
    fn direct_tcp(&self, direction: TcpDirection) -> Option<&TcpTransport> {
        self.0.direct_tcp(direction)
    }

    fn is_ready(&self) -> bool {
        self.0.is_ready()
    }

    fn send(&self, data: Bytes) -> impl Future<Output = Result<()>> + Send {
        self.0.send(data)
    }

    fn receive(&self) -> impl Future<Output = Result<Option<Bytes>>> + Send {
        self.0.receive()
    }

    async fn receive_buffered(
        &self,
        buffer: &mut BytesMut,
        needed: usize,
        reserve: usize,
    ) -> Result<bool> {
        self.0.receive_buffered(buffer, needed, reserve).await
    }

    fn send_direct(&self, data: Bytes) -> impl Future<Output = Result<()>> + Send {
        self.0.send_direct(data)
    }

    fn receive_direct(&self) -> impl Future<Output = Result<Option<Bytes>>> + Send {
        self.0.receive_direct()
    }

    fn send_now(&self, data: &[u8]) -> bool {
        self.0.send_now(data)
    }

    fn cancel(&self) {
        self.0.cancel();
    }

    fn close(&self) {
        self.0.close();
    }
}

impl fmt::Debug for AnyByteTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AnyByteTransport")
            .field("is_ready", &self.0.is_ready())
            .finish()
    }
}
