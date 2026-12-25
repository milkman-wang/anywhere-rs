use std::net::{Ipv4Addr, Ipv6Addr};

use bytes::{BufMut, Bytes, BytesMut};

use super::VISION_FLOW;
use super::connection::VlessConnection;
use super::encryption::Encryption;
use super::vision::Vision;
use super::{
    VlessConfiguration, XraySecurityLayer, XrayTransportLayer, error, grpc, http_upgrade,
    security_failure, websocket, xhttp,
};
use crate::models::ProxyConfiguration;
use crate::networking::protocols::core::{
    AnyProxyConnection, ProxyRequest, TunneledTransport, handshake_timeout,
};
use crate::networking::protocols::tls::{RealityClient, TlsClient};
use crate::networking::transport::{
    AnyByteTransport, ByteTransport, DialResolution, Dialer, TcpTransport,
};
use crate::{ProxyError, Result, Traced, Wire};

pub(in crate::networking::protocols) struct VlessClient<'a> {
    settings: &'a VlessConfiguration,
    reality: Option<RealityClient>,
    encryption: Option<Encryption>,
    request: Bytes,
    initial_len: usize,
    vision_initial: Option<Bytes>,
    udp: bool,
}

fn alpn(transport: &XrayTransportLayer) -> Option<&'static str> {
    match transport {
        XrayTransportLayer::Grpc(_) => Some("h2"),
        XrayTransportLayer::Ws(_) | XrayTransportLayer::HttpUpgrade(_) => Some("http/1.1"),
        _ => None,
    }
}

fn destination(data: &mut BytesMut, host: &str, port: u16) -> Result<()> {
    data.put_u16(port);
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        data.put_u8(1);
        data.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = bare.parse::<Ipv6Addr>() {
        data.put_u8(3);
        data.extend_from_slice(&ip.octets());
    } else {
        data.put_u8(2);
        data.put_u8(u8::try_from(host.len()).map_err(|_| {
            error(ProxyError::ProtocolViolation {
                detail: "destination host exceeds 255 bytes".into(),
            })
        })?);
        data.extend_from_slice(host.as_bytes());
    }
    Ok(())
}

impl<'a> VlessClient<'a> {
    pub fn new(
        settings: &'a VlessConfiguration,
        request: ProxyRequest<'_>,
        carrier: bool,
    ) -> Result<Self> {
        let encryption = settings
            .has_encryption()
            .then(|| Encryption::new(&settings.encryption))
            .transpose()?;
        if let Some(flow) = settings
            .flow
            .as_deref()
            .filter(|flow| !flow.is_empty() && *flow != VISION_FLOW)
        {
            return Err(error(ProxyError::Unsupported {
                feature: flow.into(),
            }));
        }
        if settings.is_vision_flow()
            && (!settings.transport_supports_vision()
                || (encryption.is_none() && matches!(settings.security, XraySecurityLayer::None)))
        {
            return Err(error(ProxyError::InvalidConfiguration {
                detail: if settings.transport_supports_vision() {
                    "Vision requires outer TLS or REALITY transport"
                } else {
                    "Vision requires RAW with TLS 1.3 or Reality, or VLESS encryption"
                }
                .into(),
            }));
        }
        let required = alpn(&settings.transport);
        let reality = match &settings.security {
            XraySecurityLayer::Reality(reality) => {
                Some(RealityClient::new(reality)?.with_alpn(required))
            }
            XraySecurityLayer::Tls(tls)
                if required.is_some_and(|protocol| {
                    tls.alpn
                        .as_ref()
                        .is_some_and(|list| !list.is_empty() && !list.iter().any(|p| p == protocol))
                }) =>
            {
                return Err(error(ProxyError::Unsupported {
                    feature: "ALPN incompatible with transport".into(),
                }));
            }
            _ => None,
        };
        let (host, port) = request.destination();
        let (udp, initial) = match request {
            ProxyRequest::Tcp { initial_data, .. } => (false, initial_data.unwrap_or_default()),
            ProxyRequest::Udp { .. } => (true, Bytes::new()),
        };
        if udp && port == 443 && settings.is_vision_flow() {
            return Err(error(ProxyError::Unsupported {
                feature: "native UDP port 443 with Vision".into(),
            }));
        }
        let vision = settings.is_vision_flow() && !udp;
        let mut data = BytesMut::with_capacity(
            23 + host.len()
                + if vision {
                    VISION_FLOW.len() + 2
                } else {
                    initial.len()
                },
        );
        data.put_u8(0);
        data.extend_from_slice(settings.uuid.as_bytes());
        if vision {
            data.put_u8((VISION_FLOW.len() + 2) as u8);
            data.put_u8(0x0a);
            data.put_u8(VISION_FLOW.len() as u8);
            data.extend_from_slice(VISION_FLOW.as_bytes());
        } else {
            data.put_u8(0);
        }
        if carrier {
            data.put_u8(3);
        } else {
            data.put_u8(if udp { 2 } else { 1 });
            destination(&mut data, host, port)?;
        }
        let initial_len = initial.len();
        if !vision {
            data.extend_from_slice(&initial);
        }
        Ok(Self {
            settings,
            reality,
            encryption,
            request: data.freeze(),
            initial_len,
            vision_initial: vision.then_some(initial),
            udp,
        })
    }

    pub async fn connect(
        self,
        dialer: &Dialer,
        config: &ProxyConfiguration,
        tunnel: Option<AnyProxyConnection>,
        pool: &xhttp::Pool,
        redial: Option<xhttp::Redial>,
    ) -> Result<AnyProxyConnection> {
        handshake_timeout(
            dialer,
            Wire::Vless,
            self.establish(dialer, config, tunnel, pool, redial),
        )
        .await
    }

    async fn establish(
        mut self,
        dialer: &Dialer,
        config: &ProxyConfiguration,
        tunnel: Option<AnyProxyConnection>,
        pool: &xhttp::Pool,
        redial: Option<xhttp::Redial>,
    ) -> Result<AnyProxyConnection> {
        let fallback = self.settings.security.server_name(&config.server_address);
        let early = if self.encryption.is_none() {
            std::mem::take(&mut self.request)
        } else {
            Bytes::new()
        };
        let transport = if matches!(self.settings.transport, XrayTransportLayer::XHttp(_)) {
            pool.connect(dialer, config, tunnel, redial, early).await?
        } else {
            let endpoint = tunnel
                .is_none()
                .then(|| format!("{}:{}", config.connect_address(), config.server_port));
            let transport = match tunnel {
                Some(tunnel) => AnyByteTransport::new(TunneledTransport::new(tunnel)),
                None => AnyByteTransport::new(
                    TcpTransport::connect(
                        dialer,
                        config.connect_address(),
                        config.server_port,
                        DialResolution::Proxies,
                    )
                    .await
                    .map_err(|error| {
                        security_failure(&self.settings.security, error, endpoint.clone())
                    })?,
                ),
            };
            let transport = self.secure(dialer, transport, endpoint).await?;
            match &self.settings.transport {
                XrayTransportLayer::Raw => {
                    if !early.is_empty() {
                        transport
                            .send(early)
                            .await
                            .inspect_err(|_| transport.cancel())
                            .traced(Wire::Vless, "handshake", None)?;
                    }
                    transport
                }
                XrayTransportLayer::Ws(settings) => {
                    websocket::connect(transport, settings, fallback, early).await?
                }
                XrayTransportLayer::HttpUpgrade(settings) => {
                    http_upgrade::connect(transport, settings, fallback, early).await?
                }
                XrayTransportLayer::Grpc(settings) => {
                    grpc::connect(transport, settings, fallback, early).await?
                }
                XrayTransportLayer::XHttp(_) => unreachable!(),
            }
        };
        let transport = if let Some(encryption) = self.encryption {
            let transport = encryption.handshake(transport, config).await?;
            transport
                .send(self.request)
                .await
                .inspect_err(|_| transport.cancel())
                .traced(Wire::Vless, "handshake", None)?;
            transport
        } else {
            transport
        };
        if let Some(initial) = self.vision_initial {
            let inner = VlessConnection::new(transport, false);
            Vision::open(inner, self.settings.uuid, initial)
                .await
                .traced(Wire::Vless, "Vision intro", None)
        } else {
            Ok(VlessConnection::established(
                transport,
                self.initial_len,
                self.udp,
            ))
        }
    }

    async fn secure(
        &self,
        dialer: &Dialer,
        transport: AnyByteTransport,
        endpoint: Option<String>,
    ) -> Result<AnyByteTransport> {
        let record = match &self.settings.security {
            XraySecurityLayer::None => return Ok(transport),
            XraySecurityLayer::Tls(tls) => {
                let mut tls = tls.clone();
                if let Some(protocol) = alpn(&self.settings.transport) {
                    tls.alpn = Some(vec![protocol.into()]);
                }
                TlsClient::new(tls, dialer.clone())
                    .handshake_to(transport, endpoint)
                    .await?
            }
            XraySecurityLayer::Reality(_) => {
                self.reality
                    .as_ref()
                    .ok_or_else(|| error(ProxyError::NotReady))?
                    .handshake(dialer, transport, endpoint)
                    .await?
            }
        };
        if let (Some(required), Some(actual)) =
            (alpn(&self.settings.transport), record.negotiated_alpn())
            && required != actual
        {
            record.cancel();
            return Err(error(ProxyError::HandshakeFailed {
                detail: "negotiated ALPN incompatible with transport".into(),
            }));
        }
        if self.vision_initial.is_some() && self.encryption.is_none() && !record.is_tls13() {
            record.cancel();
            return Err(error(ProxyError::ProtocolViolation {
                detail: "Vision requires outer TLS 1.3, found tls12".into(),
            }));
        }
        Ok(AnyByteTransport::new(record))
    }
}
