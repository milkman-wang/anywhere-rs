use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::sync::Mutex;

use super::error;
use crate::networking::protocols::core::{AnyProxyConnection, ProxyConnection};
use crate::networking::transport::ByteTransport;
use crate::{Error, ProxyError, Result};

fn violation(detail: &str) -> Error {
    error(ProxyError::ProtocolViolation {
        detail: detail.into(),
    })
}

#[derive(Default)]
struct Response {
    header_received: bool,
    buffer: Bytes,
}

impl Response {
    fn extract(&mut self, udp: bool) -> Result<Option<Bytes>> {
        if !self.header_received {
            let Some(&[version, length]) = self.buffer.first_chunk::<2>() else {
                return Ok(None);
            };
            if version != 0 {
                return Err(violation("unexpected VLESS response version"));
            }
            let size = 2 + usize::from(length);
            if self.buffer.len() < size {
                return Ok(None);
            }
            self.buffer.advance(size);
            self.header_received = true;
        }
        if !udp {
            return Ok((!self.buffer.is_empty()).then(|| std::mem::take(&mut self.buffer)));
        }
        let Some(header) = self.buffer.first_chunk::<2>() else {
            return Ok(None);
        };
        let length = usize::from(u16::from_be_bytes(*header));
        if self.buffer.len() < 2 + length {
            return Ok(None);
        }
        self.buffer.advance(2);
        Ok(Some(self.buffer.split_to(length)))
    }
}

pub(super) struct VlessConnection<T> {
    pub(super) transport: T,
    udp: bool,
    response: Mutex<Response>,
}

impl<T: ByteTransport> VlessConnection<T> {
    pub fn new(transport: T, udp: bool) -> Self {
        Self {
            transport,
            udp,
            response: Mutex::default(),
        }
    }

    pub fn established(transport: T, initial_len: usize, udp: bool) -> AnyProxyConnection {
        AnyProxyConnection::with_bytes_sent(Self::new(transport, udp), initial_len)
    }
}

impl<T: ByteTransport> ProxyConnection for VlessConnection<T> {
    async fn send_direct_raw(&self, data: Bytes) -> Result<()> {
        self.transport.send_direct(data).await
    }

    async fn receive_direct_raw(&self) -> Result<Option<Bytes>> {
        self.transport.receive_direct().await
    }

    fn is_connected(&self) -> bool {
        self.transport.is_ready()
    }

    async fn send_raw(&self, data: Bytes) -> Result<()> {
        if !self.udp {
            return self.transport.send(data).await;
        }
        let len = u16::try_from(data.len()).map_err(|_| error(ProxyError::PacketTooLarge))?;
        let mut packet = BytesMut::with_capacity(data.len() + 2);
        packet.put_u16(len);
        packet.extend_from_slice(&data);
        self.transport.send(packet.freeze()).await
    }

    async fn receive_raw(&self) -> Result<Option<Bytes>> {
        let mut response = self.response.lock().await;
        loop {
            match response.extract(self.udp) {
                Ok(Some(bytes)) => return Ok(Some(bytes)),
                Ok(None) => {}
                Err(failure) => {
                    self.transport.cancel();
                    return Err(failure);
                }
            }
            let Some(chunk) = self.transport.receive().await? else {
                if !response.header_received || !response.buffer.is_empty() {
                    return Err(violation("truncated VLESS response"));
                }
                return Ok(None);
            };
            if !self.udp && response.header_received {
                return Ok(Some(chunk));
            }
            if response.buffer.is_empty() {
                response.buffer = chunk;
            } else {
                let mut buffer = BytesMut::from(std::mem::take(&mut response.buffer));
                buffer.extend_from_slice(&chunk);
                response.buffer = buffer.freeze();
            }
        }
    }

    fn cancel(&self) {
        self.transport.cancel();
    }
}
