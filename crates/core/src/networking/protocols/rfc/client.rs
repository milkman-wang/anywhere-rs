use std::net::Ipv6Addr;

use bytes::Bytes;
use http::{Request, StatusCode, header};

use super::{Pool, RfcConfiguration, error, http11};
use crate::models::ProxyConfiguration;
use crate::networking::protocols::core::{
    AnyProxyConnection, Handshake, TunneledTransport, handshake_timeout,
};
use crate::networking::protocols::direct::DirectProxyConnection;
use crate::networking::protocols::http2::Client;
use crate::networking::protocols::tls::TlsClient;
use crate::networking::transport::{AnyByteTransport, DialResolution, Dialer, TcpTransport};
use crate::{AnywhereError, LogScope, ProxyError, Result, Traced, Wire};

const HTTP11: &str = "http/1.1";
const HTTP2: &str = "h2";

pub(in crate::networking::protocols) struct RfcClient<'a> {
    settings: &'a RfcConfiguration,
    authority: String,
}

impl<'a> RfcClient<'a> {
    pub fn new(settings: &'a RfcConfiguration, host: &str, port: u16) -> Result<Self> {
        if let Some(protocols) = settings
            .tls_configuration()
            .and_then(|tls| tls.alpn.as_ref())
            && !protocols.is_empty()
            && !protocols
                .iter()
                .any(|p| matches!(p.as_str(), HTTP11 | HTTP2))
        {
            return Err(error(ProxyError::Unsupported {
                feature: "CONNECT without HTTP/1.1 or HTTP/2".into(),
            }));
        }
        let bare = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        let authority = if let Ok(address) = bare.parse::<Ipv6Addr>() {
            format!("[{address}]:{port}")
        } else if !host.is_empty()
            && host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
        {
            format!("{host}:{port}")
        } else {
            return Err(error(ProxyError::InvalidConfiguration {
                detail: "invalid CONNECT authority".into(),
            }));
        };
        Ok(Self {
            settings,
            authority,
        })
    }

    pub async fn connect(
        self,
        dialer: &Dialer,
        config: &ProxyConfiguration,
        tunnel: Option<AnyProxyConnection>,
        initial_data: Option<Bytes>,
        pool: &Pool,
    ) -> Result<AnyProxyConnection> {
        let tls = self.settings.tls_configuration();
        let revision = dialer.certificate_policy().revision();
        let generation = if tunnel.is_none() && tls.is_some() {
            let (generation, client) = pool.checkout(config, revision);
            if let Some(client) = client {
                match handshake_timeout(dialer, Wire::Rfc, self.open_http2(&client)).await {
                    Ok(connection) => return connection.with_initial_data(initial_data).await,
                    Err(err)
                        if matches!(
                            err.root(),
                            AnywhereError::Proxy(
                                Wire::Http2,
                                ProxyError::Goaway
                                    | ProxyError::ConnectionClosed { .. }
                                    | ProxyError::StreamReset { code: 7 }
                            )
                        ) => {}
                    Err(err) => return Err(err),
                }
            }
            Some(generation)
        } else {
            None
        };
        let chained = tunnel.is_some();
        let server = format!("{}:{}", config.connect_address(), config.server_port);
        let endpoint = (!chained).then(|| server.clone());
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
                .map_err(|error| match tls {
                    Some(_) => error.traced(LogScope::TLS, "handshake", endpoint.clone()),
                    None => error,
                })?,
            ),
        };
        let connection = handshake_timeout(dialer, Wire::Rfc, async {
            let transport = if let Some(tls) = tls {
                let mut tls = tls.clone();
                let mut protocols = tls.alpn.take().unwrap_or_default();
                if protocols.is_empty() {
                    protocols = vec![HTTP2.into(), HTTP11.into()];
                }
                protocols.retain(|p| matches!(p.as_str(), HTTP11 | HTTP2));
                let allow_http11 = protocols.iter().any(|p| p == HTTP11);
                let allow_http2 = protocols.iter().any(|p| p == HTTP2);
                tls.alpn = Some(protocols);
                let record = TlsClient::new(tls, dialer.clone())
                    .handshake_to(transport, endpoint)
                    .await?;
                match record.negotiated_alpn() {
                    Some(HTTP2) if allow_http2 => {
                        let client = Client::connect(AnyByteTransport::new(record)).await;
                        let client = if chained {
                            client.traced(Wire::Http2, "session start", Some(server))?
                        } else {
                            client?
                        };
                        let stream = self.open_http2(&client).await?;
                        if let Some(generation) = generation
                            && (revision != dialer.certificate_policy().revision()
                                || !pool.adopt(client, config, revision, generation))
                        {
                            return Err(error(ProxyError::StreamClosed));
                        }
                        return Ok(stream);
                    }
                    Some(HTTP11) | None if allow_http11 => AnyByteTransport::new(record),
                    _ => {
                        return Err(error(ProxyError::HandshakeFailed {
                            detail: "CONNECT ALPN mismatch".into(),
                        }));
                    }
                }
            } else {
                transport
            };
            let request = http11::request(self.settings, &self.authority);
            http11::establish(Handshake::new(Wire::Http11, transport), request)
                .await
                .traced(Wire::HttpConnect, "CONNECT", Some(self.authority.clone()))
        })
        .await?;
        connection.with_initial_data(initial_data).await
    }

    async fn open_http2(&self, client: &Client) -> Result<AnyProxyConnection> {
        self.connect_http2(client).await.traced(
            Wire::HttpConnect,
            "CONNECT",
            Some(self.authority.clone()),
        )
    }

    async fn connect_http2(&self, client: &Client) -> Result<AnyProxyConnection> {
        let mut request = Request::connect(self.authority.as_str());
        if let Some(credentials) = self.settings.basic_credentials() {
            request = request.header(header::PROXY_AUTHORIZATION, credentials);
        }
        let mut request = request.body(()).map_err(|e| {
            error(ProxyError::InvalidConfiguration {
                detail: e.to_string(),
            })
        })?;
        if let Some(value) = request.headers_mut().get_mut(header::PROXY_AUTHORIZATION) {
            value.set_sensitive(true);
        }
        let stream = client.request(request, false).await?;
        let status = stream.response().await?.status();
        if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
            return Err(AnywhereError::Proxy(
                Wire::Http2,
                ProxyError::AuthenticationRejected {
                    status: Some(407),
                    detail: None,
                },
            )
            .into());
        }
        if !status.is_success() {
            return Err(AnywhereError::Proxy(
                Wire::Http2,
                ProxyError::TunnelRejected {
                    detail: format!("CONNECT rejected: {}", status.as_u16()),
                },
            )
            .into());
        }
        Ok(AnyProxyConnection::new(DirectProxyConnection::new(stream)))
    }
}
