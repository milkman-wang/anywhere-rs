use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::sync::Mutex;

use super::morph::MorphStream;
use super::protocol::{self, EXPORTER, Request, Target};
use super::session::Reservation;
use super::{APPLICATION_PROTOCOL, NowhereConfiguration, error, unnegotiated, violation};
use crate::models::ProxyConfiguration;
use crate::networking::protocols::core::{AnyProxyConnection, ProxyConnection, TunneledTransport};
use crate::networking::protocols::tls::TlsClient;
use crate::networking::transport::{
    AnyByteTransport, ByteTransport, DialResolution, Dialer, TcpTransport,
};
use crate::{LogScope, ProxyError, Result};

pub(super) async fn connect(
    dialer: &Dialer,
    config: &ProxyConfiguration,
    settings: &NowhereConfiguration,
    tunnel: Option<AnyProxyConnection>,
    request: Request,
) -> Result<AnyProxyConnection> {
    let endpoint = (tunnel.is_none() && !settings.morph)
        .then(|| format!("{}:{}", config.connect_address(), config.server_port));
    let mut base = match tunnel {
        Some(connection) => AnyByteTransport::new(TunneledTransport::new(connection)),
        None => AnyByteTransport::new(
            TcpTransport::connect(
                dialer,
                config.connect_address(),
                config.server_port,
                DialResolution::Proxies,
            )
            .await
            .map_err(|error| match &endpoint {
                Some(_) => error.traced(LogScope::TLS, "handshake", endpoint.clone()),
                None => error,
            })?,
        ),
    };
    if settings.morph {
        base = AnyByteTransport::new(MorphStream::bootstrap(base, settings).await?);
    }
    let tls = TlsClient::new(
        NowhereConfiguration::tls_configuration(&config.server_address),
        dialer.clone(),
    )
    .handshake_to(base, endpoint)
    .await?;
    if tls.negotiated_alpn() != Some(APPLICATION_PROTOCOL) {
        tls.cancel();
        return Err(unnegotiated());
    }
    let auth = protocol::auth(
        &settings.key,
        false,
        &tls.export_keying_material(EXPORTER, &[], 32),
    )?;
    tls.send(request.frame(&auth)).await?;
    let pending = protocol::ready(tls.receive().await?.ok_or_else(|| {
        error(ProxyError::ConnectionClosed {
            detail: Some("TLS carrier closed before complete READY".into()),
        })
    })?)?;
    open(AnyByteTransport::new(tls), pending, request, None).await
}

pub(super) async fn open(
    transport: AnyByteTransport,
    pending: Bytes,
    request: Request,
    reservation: Option<Reservation>,
) -> Result<AnyProxyConnection> {
    AnyProxyConnection::new(Stream {
        transport,
        pending: Mutex::new(BytesMut::from(pending)),
        target: request.udp.then_some(request.target),
        reservation,
    })
    .with_initial_data(request.initial)
    .await
}

struct Stream {
    transport: AnyByteTransport,
    pending: Mutex<BytesMut>,
    target: Option<Target>,
    reservation: Option<Reservation>,
}

impl ProxyConnection for Stream {
    fn is_connected(&self) -> bool {
        self.transport.is_ready()
    }

    async fn send_raw(&self, data: Bytes) -> Result<()> {
        let Some(target) = &self.target else {
            return self.transport.send(data).await;
        };
        let Some(packet) = target.encode(data) else {
            return Ok(());
        };
        let mut buffer = BytesMut::with_capacity(packet.len() + 2);
        buffer.put_u16(packet.len() as u16);
        buffer.extend_from_slice(&packet);
        self.transport.send(buffer.freeze()).await
    }

    async fn receive_raw(&self) -> Result<Option<Bytes>> {
        let mut pending = self.pending.lock().await;
        let Some(target) = &self.target else {
            if !pending.is_empty() {
                return Ok(Some(pending.split().freeze()));
            }
            return self.transport.receive().await;
        };
        loop {
            while pending.len() >= 2 {
                let length = u16::from_be_bytes([pending[0], pending[1]]) as usize;
                if pending.len() < length + 2 {
                    break;
                }
                pending.advance(2);
                if let Some(payload) = target.decode(pending.split_to(length).freeze()) {
                    return Ok(Some(payload));
                }
            }
            match self.transport.receive().await? {
                Some(chunk) => pending.extend_from_slice(&chunk),
                None if pending.is_empty() => return Ok(None),
                None => {
                    self.transport.cancel();
                    return Err(violation("truncated UoT packet"));
                }
            }
        }
    }

    fn cancel(&self) {
        self.transport.cancel();
        if let Some(reservation) = &self.reservation {
            reservation.release();
        }
        if let Ok(mut pending) = self.pending.try_lock() {
            pending.clear();
        }
    }
}
