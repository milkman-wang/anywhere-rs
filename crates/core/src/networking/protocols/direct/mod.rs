use bytes::Bytes;

use crate::Result;
use crate::networking::protocols::core::{AnyProxyConnection, ProxyConnection};
use crate::networking::transport::{ByteTransport, DialResolution, Dialer, TcpTransport};

pub(super) async fn connect(
    dialer: &Dialer,
    host: &str,
    port: u16,
    initial_data: Option<Bytes>,
) -> Result<AnyProxyConnection> {
    let transport =
        TcpTransport::connect(dialer, host, port, DialResolution::LocalRequests).await?;
    AnyProxyConnection::new(DirectProxyConnection::new(transport))
        .with_initial_data(initial_data)
        .await
}

#[derive(Debug)]
pub struct DirectProxyConnection<T> {
    transport: T,
}

impl<T: ByteTransport> DirectProxyConnection<T> {
    pub fn new(transport: T) -> Self {
        Self { transport }
    }
}

impl<T: ByteTransport> ProxyConnection for DirectProxyConnection<T> {
    fn is_connected(&self) -> bool {
        self.transport.is_ready()
    }

    async fn send_raw(&self, data: Bytes) -> Result<()> {
        self.transport.send(data).await
    }

    async fn receive_raw(&self) -> Result<Option<Bytes>> {
        self.transport.receive().await
    }

    fn cancel(&self) {
        self.transport.cancel();
    }

    fn close(&self) {
        self.transport.close();
    }
}
