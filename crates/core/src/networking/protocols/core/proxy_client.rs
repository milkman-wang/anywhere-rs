use std::sync::Arc;

use bytes::Bytes;

use super::{AnyProxyConnection, ProxyRequest, handshake_timeout};
use crate::models::{Outbound, ProxyConfiguration, ProxyEndpointCommand};
use crate::networking::protocols::anytls;
use crate::networking::protocols::direct;
use crate::networking::protocols::rfc::{self, RfcClient};
use crate::networking::protocols::shadowsocks::{ShadowsocksClient, ShadowsocksConfiguration};
use crate::networking::protocols::socks5::Socks5Client;
use crate::networking::protocols::trojan::TrojanClient;
use crate::networking::protocols::vless::{VlessClient, vision_udp, xhttp};
use crate::networking::protocols::{hysteria, nowhere};
use crate::networking::transport::{BoxFuture, Dialer};
use crate::{AnywhereError, Error, ProxyError, Result, Traced, TransportError, Wire};

#[derive(Clone, Debug)]
pub struct ProxyClient {
    dialer: Dialer,
    anytls: anytls::Pool,
    rfc: rfc::Pool,
    xhttp: xhttp::Pool,
    vision_udp: vision_udp::Pool,
    hysteria: hysteria::Pool,
    hysteria_fast_open: bool,
    nowhere: nowhere::Pool,
}

impl ProxyClient {
    pub fn new(dialer: Dialer) -> Self {
        Self {
            dialer,
            anytls: anytls::Pool::default(),
            rfc: rfc::Pool::default(),
            xhttp: xhttp::Pool::default(),
            vision_udp: vision_udp::Pool::default(),
            hysteria: hysteria::Pool::default(),
            hysteria_fast_open: false,
            nowhere: nowhere::Pool::default(),
        }
    }

    /// For concurrent readers and writers only. The first read reports HY2 refusal or timeout.
    pub fn with_hysteria_fast_open(mut self) -> Self {
        self.hysteria_fast_open = true;
        self
    }

    pub fn close_sessions(&self) {
        self.anytls.clear();
        self.rfc.clear();
        self.xhttp.clear();
        self.vision_udp.clear();
        self.hysteria.clear();
        self.nowhere.clear();
    }

    pub(in crate::networking::protocols) fn dialer(&self) -> &Dialer {
        &self.dialer
    }

    pub fn with_attempt(
        &self,
        attempt: Option<crate::networking::transport::ConnectionAttempt>,
    ) -> Self {
        Self {
            dialer: self.dialer.clone().with_attempt(attempt),
            ..self.clone()
        }
    }

    pub async fn dial_vless_udp(
        &self,
        config: &ProxyConfiguration,
        host: &str,
        port: u16,
        source_address: Option<&str>,
    ) -> Result<AnyProxyConnection> {
        self.vision_udp
            .connect(self, config, host, port, source_address)
            .await
            .map(|connection| connection.with_attempt(self.dialer.attempt().cloned()))
            .map_err(|err| trace(config, err))
    }

    pub async fn dial(
        &self,
        configuration: &ProxyConfiguration,
        request: ProxyRequest<'_>,
    ) -> Result<AnyProxyConnection> {
        self.dial_chain(configuration, request)
            .await
            .map(|connection| connection.with_attempt(self.dialer.attempt().cloned()))
            .map_err(|error| trace(configuration, error))
    }

    async fn dial_chain(
        &self,
        configuration: &ProxyConfiguration,
        request: ProxyRequest<'_>,
    ) -> Result<AnyProxyConnection> {
        let chain = configuration.chain.as_deref().unwrap_or_default();
        for hop in chain {
            if hop.chain.as_ref().is_some_and(|nested| !nested.is_empty()) {
                return Err(trace(hop, invalid(hop, "nested proxy chain")));
            }
        }
        let (exit, prefix) = configuration.route();
        if request.command() == ProxyEndpointCommand::Udp
            && let Some(hop) = configuration.unsupported_udp_hop()
        {
            return Err(trace(hop, unsupported(hop, ProxyEndpointCommand::Udp)));
        }
        self.dial_route(prefix, exit, request, false).await
    }

    pub(in crate::networking::protocols) async fn dial_vless_carrier(
        &self,
        config: &ProxyConfiguration,
    ) -> Result<AnyProxyConnection> {
        let (exit, prefix) = config.route();
        if exit.vless().is_none()
            || prefix
                .iter()
                .any(|hop| hop.chain.as_ref().is_some_and(|chain| !chain.is_empty()))
        {
            return Err(invalid(config, "invalid VLESS multiplexer route"));
        }
        self.dial_route(
            prefix,
            exit,
            ProxyRequest::tcp("v1.mux.cool", 666, None),
            true,
        )
        .await
    }

    fn redial(&self, prefix: &[ProxyConfiguration]) -> Option<xhttp::Redial> {
        let (exit, hops) = prefix.split_last()?;
        let exit = Arc::new(exit.clone());
        let hops: Arc<[ProxyConfiguration]> = hops.into();
        let client = self.clone();
        Some(Arc::new(move |host, port, udp| {
            let (client, hops, exit) = (client.clone(), hops.clone(), exit.clone());
            Box::pin(async move {
                let request = if udp {
                    ProxyRequest::udp(&host, port)
                } else {
                    ProxyRequest::tcp(&host, port, None)
                };
                client.dial_route(&hops, &exit, request, false).await
            })
        }))
    }

    fn dial_route<'a>(
        &'a self,
        prefix: &'a [ProxyConfiguration],
        exit: &'a ProxyConfiguration,
        request: ProxyRequest<'a>,
        carrier: bool,
    ) -> BoxFuture<'a, Result<AnyProxyConnection>> {
        Box::pin(async move {
            let command = request.command();
            let last = Hop::new(exit, request, prefix.is_empty(), carrier)?;
            let upstream = exit
                .upstream_command(command)
                .ok_or_else(|| unsupported(exit, command))?;
            let commands = ProxyConfiguration::chain_hop_commands(prefix, upstream)?;
            let mut hops = Vec::with_capacity(prefix.len() + 1);
            for (index, (hop, command)) in prefix.iter().zip(commands).enumerate() {
                let next = prefix.get(index + 1).unwrap_or(exit);
                let host = next.server_address.as_str();
                let port = next.server_port;
                let target = match command {
                    ProxyEndpointCommand::Tcp => ProxyRequest::tcp(host, port, None),
                    ProxyEndpointCommand::Udp => ProxyRequest::udp(host, port),
                };
                hops.push(Hop::new(hop, target, index == 0, false)?);
            }
            hops.push(last);
            let mut start = 0;
            for (index, hop) in hops.iter_mut().enumerate().rev() {
                let path = &prefix[..index];
                let reused = match &mut hop.connector {
                    Connector::AnyTls(_, slot) => {
                        *slot = self.anytls.reserve(hop.configuration, path, &self.dialer);
                        slot.is_some()
                    }
                    Connector::Hysteria(_, slot) => {
                        *slot = self.hysteria.reserve(hop.configuration, path, &self.dialer);
                        slot.is_some()
                    }
                    Connector::Nowhere(_, slot) => {
                        *slot = self.nowhere.reserve(hop.configuration, path, &self.dialer);
                        slot.is_some()
                    }
                    _ => false,
                };
                if reused {
                    start = index;
                    break;
                }
            }
            let mut tunnel = None;
            for (index, hop) in hops.into_iter().enumerate().skip(start) {
                tunnel = Some(
                    hop.open(
                        self,
                        &prefix[..index],
                        tunnel,
                        self.hysteria_fast_open && index == prefix.len(),
                    )
                    .await?,
                );
            }
            tunnel.ok_or_else(|| {
                AnywhereError::Transport(TransportError::ConnectionFailed {
                    endpoint: None,
                    detail: "empty proxy chain".into(),
                })
                .into()
            })
        })
    }

    async fn socks5_udp(
        &self,
        socks: Socks5Client,
        config: &ProxyConfiguration,
        prefix: &[ProxyConfiguration],
        tunnel: Option<AnyProxyConnection>,
    ) -> Result<AnyProxyConnection> {
        let association = socks.associate(&self.dialer, config, tunnel).await?;
        let port = association.port;
        let relay = async {
            let relay = if let Some((exit, hops)) = prefix.split_last() {
                let request = ProxyRequest::udp(&config.server_address, port);
                Some(self.dial_route(hops, exit, request, false).await?)
            } else {
                None
            };
            association.bind(&self.dialer, relay).await
        };
        relay.await.traced(
            Wire::Socks5,
            "UDP relay",
            Some(format!("{}:{port}", config.server_address)),
        )
    }
}

struct Hop<'a> {
    configuration: &'a ProxyConfiguration,
    host: &'a str,
    port: u16,
    connector: Connector<'a>,
}

enum Connector<'a> {
    AnyTls(anytls::Request<'a>, Option<anytls::Stream>),
    Direct(Option<Bytes>),
    Hysteria(ProxyRequest<'a>, Option<hysteria::Session>),
    Nowhere(ProxyRequest<'a>, Option<nowhere::Reservation>),
    Rfc(RfcClient<'a>, Option<Bytes>),
    Shadowsocks(&'a ShadowsocksConfiguration, Option<Bytes>),
    Socks5(Socks5Client, Option<Bytes>),
    Socks5Udp(Socks5Client),
    Trojan(Option<Bytes>),
    TrojanUdp,
    Vless(Box<VlessClient<'a>>),
}

impl<'a> Hop<'a> {
    fn new(
        config: &'a ProxyConfiguration,
        request: ProxyRequest<'a>,
        first: bool,
        carrier: bool,
    ) -> Result<Self> {
        Self::prepare(config, request, first, carrier).map_err(|error| trace(config, error))
    }

    fn prepare(
        config: &'a ProxyConfiguration,
        request: ProxyRequest<'a>,
        first: bool,
        carrier: bool,
    ) -> Result<Self> {
        let (host, port) = request.destination();
        if host.is_empty() || host.len() > 255 || port == 0 {
            return Err(invalid(config, "invalid destination"));
        }
        if !config.is_direct() && (config.server_address.is_empty() || config.server_port == 0) {
            return Err(invalid(config, "invalid proxy endpoint"));
        }
        let connector = match (&config.outbound, request) {
            (Outbound::AnyTls(settings), request) => {
                Connector::AnyTls(anytls::Request::new(settings, request)?, None)
            }
            (Outbound::Direct, _) if !first => {
                return Err(invalid(config, "Direct has no server for the previous hop"));
            }
            (Outbound::Direct, ProxyRequest::Tcp { initial_data, .. }) => {
                Connector::Direct(initial_data)
            }
            (Outbound::Hysteria(_), request) => Connector::Hysteria(request, None),
            (Outbound::Nowhere(_), request) => Connector::Nowhere(request, None),
            (Outbound::Rfc(settings), ProxyRequest::Tcp { initial_data, .. }) => {
                Connector::Rfc(RfcClient::new(settings, host, port)?, initial_data)
            }
            (Outbound::Socks5(settings), request) => {
                let client = Socks5Client::new(settings, host, port)?;
                match request {
                    ProxyRequest::Tcp { initial_data, .. } => {
                        Connector::Socks5(client, initial_data)
                    }
                    ProxyRequest::Udp { .. } => Connector::Socks5Udp(client),
                }
            }
            (Outbound::Shadowsocks(settings), ProxyRequest::Tcp { initial_data, .. }) => {
                if !first {
                    settings.validate()?;
                }
                Connector::Shadowsocks(settings, initial_data)
            }
            (Outbound::Trojan(settings), request) => {
                settings.client_settings()?;
                match request {
                    ProxyRequest::Tcp { initial_data, .. } => Connector::Trojan(initial_data),
                    ProxyRequest::Udp { .. } => Connector::TrojanUdp,
                }
            }
            (Outbound::Vless(settings), request) => {
                Connector::Vless(Box::new(VlessClient::new(settings, request, carrier)?))
            }
            (_, request) => return Err(unsupported(config, request.command())),
        };
        Ok(Self {
            configuration: config,
            host,
            port,
            connector,
        })
    }

    async fn open(
        self,
        client: &ProxyClient,
        prefix: &[ProxyConfiguration],
        tunnel: Option<AnyProxyConnection>,
        fast_open: bool,
    ) -> Result<AnyProxyConnection> {
        let dialer = &client.dialer;
        let Self {
            configuration: config,
            host,
            port,
            connector,
        } = self;
        let result = match connector {
            Connector::AnyTls(request, Some(stream)) => {
                handshake_timeout(dialer, Wire::AnyTls, stream.open(request))
                    .await
                    .traced(Wire::AnyTls, "request", None)
            }
            Connector::AnyTls(request, None) => {
                client
                    .anytls
                    .connect(dialer, config, prefix, tunnel, request)
                    .await
            }
            Connector::Direct(initial_data) => {
                direct::connect(dialer, host, port, initial_data).await
            }
            Connector::Hysteria(request, reserved) => {
                let session = match reserved {
                    Some(session) => session,
                    None => client
                        .hysteria
                        .session(dialer, config, prefix, tunnel)
                        .await
                        .traced(
                            Wire::Hysteria,
                            "session",
                            Some(format!("{}:{}", config.server_address, config.server_port)),
                        )?,
                };
                session.open(dialer, request, fast_open).await
            }
            Connector::Nowhere(request, Some(reservation)) => {
                handshake_timeout(dialer, Wire::Nowhere, reservation.open(request)).await
            }
            Connector::Nowhere(request, None) => {
                client
                    .nowhere
                    .connect(dialer, config, prefix, tunnel, request)
                    .await
            }
            Connector::Rfc(rfc, initial_data) => {
                rfc.connect(dialer, config, tunnel, initial_data, &client.rfc)
                    .await
            }
            Connector::Socks5(socks, initial_data) => {
                socks.connect(dialer, config, tunnel, initial_data).await
            }
            Connector::Socks5Udp(socks) => client.socks5_udp(socks, config, prefix, tunnel).await,
            Connector::Shadowsocks(settings, initial_data) => {
                ShadowsocksClient::new(
                    dialer.clone(),
                    config.connect_address(),
                    config.server_port,
                    settings.clone(),
                    tunnel,
                )
                .connect(host, port, initial_data)
                .await
            }
            Connector::Trojan(initial_data) => {
                TrojanClient::new(dialer.clone(), config, tunnel)
                    .connect(host, port, initial_data)
                    .await
            }
            Connector::TrojanUdp => {
                TrojanClient::new(dialer.clone(), config, tunnel)
                    .connect_udp(host, port)
                    .await
            }
            Connector::Vless(vless) => {
                let redial = if matches!(
                    config.xray_transport_layer(),
                    crate::networking::protocols::vless::XrayTransportLayer::XHttp(_)
                ) {
                    client.redial(prefix)
                } else {
                    None
                };
                vless
                    .connect(dialer, config, tunnel, &client.xhttp, redial)
                    .await
            }
        };
        result.map_err(|error| trace(config, error))
    }
}

fn trace(config: &ProxyConfiguration, error: Error) -> Error {
    error.traced(
        config.outbound_protocol().wire(),
        "dial",
        Some(config.name.clone()),
    )
}

fn invalid(config: &ProxyConfiguration, detail: &str) -> Error {
    AnywhereError::Proxy(
        config.outbound_protocol().wire(),
        ProxyError::InvalidConfiguration {
            detail: detail.into(),
        },
    )
    .into()
}

fn unsupported(config: &ProxyConfiguration, command: ProxyEndpointCommand) -> Error {
    AnywhereError::Proxy(
        config.outbound_protocol().wire(),
        ProxyError::Unsupported {
            feature: format!("{} dial", command.name()),
        },
    )
    .into()
}
