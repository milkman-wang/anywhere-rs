use std::sync::{Mutex, PoisonError};

use bytes::{Bytes, BytesMut};
use tokio::time::timeout;

use super::{AnyProxyConnection, ProxyConnection};
use crate::networking::protocols::direct::DirectProxyConnection;
use crate::networking::transport::{AnyByteTransport, ByteTransport, Dialer};
use crate::{AnywhereError, ProxyError, Result, Traced, Wire};

pub(in crate::networking::protocols) async fn handshake_timeout<T>(
    dialer: &Dialer,
    wire: Wire,
    handshake: impl Future<Output = Result<T>>,
) -> Result<T> {
    timeout(dialer.connect_timeout(), handshake)
        .await
        .map_err(|_| AnywhereError::Proxy(wire, ProxyError::OpenTimeout))?
}

pub(in crate::networking::protocols) struct Handshake {
    wire: Wire,
    transport: AnyByteTransport,
    buffer: BytesMut,
}

impl Handshake {
    pub fn new(wire: Wire, transport: AnyByteTransport) -> Self {
        Self {
            wire,
            transport,
            buffer: BytesMut::new(),
        }
    }

    pub async fn send(&self, bytes: Bytes) -> Result<()> {
        self.transport.send(bytes).await
    }

    pub fn buffered(&self) -> &[u8] {
        &self.buffer
    }

    pub async fn read_more(&mut self) -> Result<()> {
        let chunk = self.transport.receive().await?;
        self.append(chunk)
    }

    pub async fn read_more_traced(&mut self, operation: &str) -> Result<()> {
        let chunk = self
            .transport
            .receive()
            .await
            .traced(self.wire, operation, None)?;
        self.append(chunk)
    }

    fn append(&mut self, chunk: Option<Bytes>) -> Result<()> {
        let chunk = chunk.filter(|chunk| !chunk.is_empty()).ok_or_else(|| {
            AnywhereError::Proxy(
                self.wire,
                ProxyError::HandshakeFailed {
                    detail: "connection closed during handshake".into(),
                },
            )
        })?;
        self.buffer.extend_from_slice(&chunk);
        Ok(())
    }

    pub async fn read_exact(&mut self, count: usize) -> Result<Bytes> {
        while self.buffer.len() < count {
            self.read_more().await?;
        }
        Ok(self.buffer.split_to(count).freeze())
    }

    pub fn finish(self) -> AnyProxyConnection {
        if self.buffer.is_empty() {
            return AnyProxyConnection::new(DirectProxyConnection::new(self.transport));
        }
        AnyProxyConnection::new(PrefixedConnection {
            transport: self.transport,
            prefix: Mutex::new(Some(self.buffer.freeze())),
        })
    }
}

struct PrefixedConnection {
    transport: AnyByteTransport,
    prefix: Mutex<Option<Bytes>>,
}

impl ProxyConnection for PrefixedConnection {
    fn is_connected(&self) -> bool {
        self.transport.is_ready()
    }

    async fn send_raw(&self, data: Bytes) -> Result<()> {
        self.transport.send(data).await
    }

    async fn receive_raw(&self) -> Result<Option<Bytes>> {
        if let Some(prefix) = self
            .prefix
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            return Ok(Some(prefix));
        }
        self.transport.receive().await
    }

    fn cancel(&self) {
        self.prefix
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        self.transport.cancel();
    }

    fn close(&self) {
        self.transport.close();
    }
}
