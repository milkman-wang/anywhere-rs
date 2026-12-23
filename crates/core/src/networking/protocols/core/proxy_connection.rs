use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;

use crate::Result;
use crate::networking::transport::{BoxFuture, ConnectionAttempt, TcpDirection, TcpTransport};

pub trait ProxyConnection: Send + Sync + 'static {
    /// Return a TCP transport only when this direction can bypass all framing.
    fn direct_tcp(&self, _direction: TcpDirection) -> Option<&TcpTransport> {
        None
    }

    fn is_connected(&self) -> bool;

    fn send_raw(&self, data: Bytes) -> impl Future<Output = Result<()>> + Send;

    fn receive_raw(&self) -> impl Future<Output = Result<Option<Bytes>>> + Send;

    fn send_direct_raw(&self, data: Bytes) -> impl Future<Output = Result<()>> + Send {
        self.send_raw(data)
    }

    fn receive_direct_raw(&self) -> impl Future<Output = Result<Option<Bytes>>> + Send {
        self.receive_raw()
    }

    fn cancel(&self);

    /// Ends the connection, but delivers what was sent.
    fn close(&self) {
        self.cancel();
    }
}

trait ErasedProxyConnection: Send + Sync {
    fn direct_tcp(&self, direction: TcpDirection) -> Option<&TcpTransport>;

    fn is_connected(&self) -> bool;
    fn send_raw(&self, data: Bytes) -> BoxFuture<'_, Result<()>>;
    fn receive_raw(&self) -> BoxFuture<'_, Result<Option<Bytes>>>;
    fn send_direct_raw(&self, data: Bytes) -> BoxFuture<'_, Result<()>>;
    fn receive_direct_raw(&self) -> BoxFuture<'_, Result<Option<Bytes>>>;
    fn cancel(&self);
    fn close(&self);
}

impl<T: ProxyConnection> ErasedProxyConnection for T {
    fn direct_tcp(&self, direction: TcpDirection) -> Option<&TcpTransport> {
        ProxyConnection::direct_tcp(self, direction)
    }

    fn is_connected(&self) -> bool {
        ProxyConnection::is_connected(self)
    }

    fn send_raw(&self, data: Bytes) -> BoxFuture<'_, Result<()>> {
        Box::pin(ProxyConnection::send_raw(self, data))
    }

    fn receive_raw(&self) -> BoxFuture<'_, Result<Option<Bytes>>> {
        Box::pin(ProxyConnection::receive_raw(self))
    }

    fn send_direct_raw(&self, data: Bytes) -> BoxFuture<'_, Result<()>> {
        Box::pin(ProxyConnection::send_direct_raw(self, data))
    }

    fn receive_direct_raw(&self) -> BoxFuture<'_, Result<Option<Bytes>>> {
        Box::pin(ProxyConnection::receive_direct_raw(self))
    }

    fn cancel(&self) {
        ProxyConnection::cancel(self);
    }

    fn close(&self) {
        ProxyConnection::close(self);
    }
}

struct Shared {
    connection: Box<dyn ErasedProxyConnection>,
    bytes_sent: AtomicU64,
    bytes_received: AtomicU64,
}

#[derive(Clone)]
pub struct AnyProxyConnection(Arc<Shared>, Option<ConnectionAttempt>);

impl AnyProxyConnection {
    pub fn new(connection: impl ProxyConnection) -> Self {
        Self::with_bytes_sent(connection, 0)
    }

    pub(in crate::networking::protocols) fn with_bytes_sent(
        connection: impl ProxyConnection,
        bytes_sent: usize,
    ) -> Self {
        Self(
            Arc::new(Shared {
                connection: Box::new(connection),
                bytes_sent: AtomicU64::new(bytes_sent as u64),
                bytes_received: AtomicU64::new(0),
            }),
            None,
        )
    }

    pub(super) fn with_attempt(mut self, attempt: Option<ConnectionAttempt>) -> Self {
        self.1 = attempt;
        self
    }

    pub fn bytes_sent(&self) -> u64 {
        self.0.bytes_sent.load(Ordering::Relaxed)
    }

    pub fn bytes_received(&self) -> u64 {
        self.0.bytes_received.load(Ordering::Relaxed)
    }

    pub(in crate::networking::protocols) async fn with_initial_data(
        self,
        initial_data: Option<Bytes>,
    ) -> Result<Self> {
        if let Some(data) = initial_data.filter(|data| !data.is_empty())
            && let Err(error) = self.send(data).await
        {
            ProxyConnection::cancel(&self);
            return Err(error);
        }
        Ok(self)
    }

    pub(in crate::networking::protocols) async fn with_opening_write(
        self,
        initial_data: Option<Bytes>,
    ) -> Result<Self> {
        if let Err(error) = self.send(initial_data.unwrap_or_default()).await {
            ProxyConnection::cancel(&self);
            return Err(error);
        }
        Ok(self)
    }

    pub fn record_transfer(&self, direction: TcpDirection, len: usize) {
        let counter = match direction {
            TcpDirection::Upload => &self.0.bytes_sent,
            TcpDirection::Download => {
                if len != 0
                    && let Some(attempt) = &self.1
                {
                    attempt.note_payload();
                }
                &self.0.bytes_received
            }
        };
        counter.fetch_add(len as u64, Ordering::Relaxed);
    }

    pub async fn send(&self, data: Bytes) -> Result<()> {
        self.record_transfer(TcpDirection::Upload, data.len());
        self.0.connection.send_raw(data).await
    }

    pub async fn receive(&self) -> Result<Option<Bytes>> {
        let received = self.0.connection.receive_raw().await?;
        if let Some(data) = &received {
            self.record_transfer(TcpDirection::Download, data.len());
        }
        Ok(received)
    }
}

impl ProxyConnection for AnyProxyConnection {
    fn direct_tcp(&self, direction: TcpDirection) -> Option<&TcpTransport> {
        self.0.connection.direct_tcp(direction)
    }

    fn is_connected(&self) -> bool {
        self.0.connection.is_connected()
    }

    fn send_raw(&self, data: Bytes) -> impl Future<Output = Result<()>> + Send {
        self.0.connection.send_raw(data)
    }

    fn receive_raw(&self) -> impl Future<Output = Result<Option<Bytes>>> + Send {
        self.0.connection.receive_raw()
    }

    fn send_direct_raw(&self, data: Bytes) -> impl Future<Output = Result<()>> + Send {
        self.0.connection.send_direct_raw(data)
    }

    fn receive_direct_raw(&self) -> impl Future<Output = Result<Option<Bytes>>> + Send {
        self.0.connection.receive_direct_raw()
    }

    fn cancel(&self) {
        self.0.connection.cancel();
    }

    fn close(&self) {
        self.0.connection.close();
    }
}

impl fmt::Debug for AnyProxyConnection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AnyProxyConnection")
            .field("is_connected", &self.0.connection.is_connected())
            .field("bytes_sent", &self.bytes_sent())
            .field("bytes_received", &self.bytes_received())
            .finish()
    }
}
