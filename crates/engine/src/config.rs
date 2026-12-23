use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anywhere_core::models::{ProxyConfiguration, ProxyEndpointCommand};
use anywhere_core::networking::dns::{Interception, SyntheticAddressPool};
use anywhere_core::networking::routing::RouteMatch;
use anywhere_core::settings::QuicPolicy;
use anywhere_core::utilities::uuid::Uuid;

use crate::{Protocol, StackConfig};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Flow {
    pub command: ProxyEndpointCommand,
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VlessUdpMode {
    #[default]
    Automatic,
    Xudp,
    Multiplexed,
    Native,
}

#[derive(Clone)]
pub enum Route {
    Direct,
    Proxy(Arc<ProxyConfiguration>),
    Reject,
}

impl fmt::Debug for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Direct => f.write_str("Direct"),
            Self::Proxy(config) => f.debug_tuple("Proxy").field(&config.id).finish(),
            Self::Reject => f.write_str("Reject"),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Decision {
    pub route: Route,
    pub rule_set: Option<Arc<str>>,
}

impl Decision {
    pub fn new(route: Route) -> Self {
        Self {
            route,
            rule_set: None,
        }
    }
}

/// Where a flow entered the engine.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Origin {
    #[default]
    Transparent,
    Socks,
    Server,
}

/// Everything an ordered rule can test. A flow opened by IP may gain a sniffed `domain`.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    pub flow: Flow,
    pub origin: Origin,
    pub protocol: Protocol,
    pub domain: Option<&'a str>,
    pub address: Option<IpAddr>,
}

/// When a flow opened by domain is resolved for address rules.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AddressLookup {
    #[default]
    Never,
    Unmatched,
    Always,
}

pub trait Router: Send + Sync + 'static {
    fn default_decision(&self) -> Decision;

    /// Ordered rules replace the domain and address tables below. `None` means default.
    fn select(&self, _request: &Request<'_>) -> Option<Decision> {
        None
    }

    fn ordered(&self) -> Option<AddressLookup> {
        None
    }

    fn version(&self) -> u64 {
        0
    }

    fn match_domain(&self, _domain: &str) -> Option<RouteMatch> {
        None
    }

    fn match_ip(&self, _ip: IpAddr) -> Option<RouteMatch> {
        None
    }

    fn decide(&self, _matched: RouteMatch) -> Option<Decision> {
        None
    }

    fn rule_set(&self, _matched: RouteMatch) -> Option<Arc<str>> {
        None
    }

    fn falls_back_to_ip(&self) -> bool {
        false
    }

    fn unresolved_rule_sets(&self) -> Vec<String> {
        Vec::new()
    }

    fn default_proxy_id(&self) -> Option<Uuid> {
        None
    }

    fn is_default_proxy(&self, id: Uuid) -> bool {
        self.default_proxy_id() == Some(id)
    }
}

impl Router for Route {
    fn default_decision(&self) -> Decision {
        Decision::new(self.clone())
    }

    fn default_proxy_id(&self) -> Option<Uuid> {
        match self {
            Self::Proxy(proxy) => Some(proxy.id),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resolver {
    pub address: IpAddr,
    pub upstream: IpAddr,
}

pub trait DnsService: Send + Sync + 'static {
    fn intercept(
        &self,
        server: IpAddr,
        payload: &[u8],
        router: &dyn Router,
    ) -> Option<Interception>;

    fn resolver(&self) -> Option<Resolver> {
        None
    }

    fn pool(&self) -> Option<&SyntheticAddressPool>;

    fn with_synthetic_pool(&self, _pool: SyntheticAddressPool) -> Option<Arc<dyn DnsService>> {
        None
    }
}

#[derive(Clone)]
pub struct TunnelConfig {
    pub stack: StackConfig,
    pub router: Arc<dyn Router>,
    pub dns: Option<Arc<dyn DnsService>>,
    pub block_udp: bool,
    pub block_stun: bool,
    pub quic_policy: QuicPolicy,
    pub vless_udp: VlessUdpMode,
    pub sniffing: bool,
    pub flow_log_capacity: usize,
    pub max_udp_flows: usize,
    pub udp_buffer_budget: usize,
    pub output_capacity: usize,
    pub handshake_timeout: Duration,
    pub tcp_idle_timeout: Duration,
    pub udp_idle_timeout: Duration,
    pub udp_stream_timeout: Duration,
}

impl TunnelConfig {
    pub fn proxy(configuration: ProxyConfiguration) -> Self {
        Self::default().with_router(Route::Proxy(Arc::new(configuration)))
    }

    pub fn with_router(mut self, router: impl Router) -> Self {
        self.router = Arc::new(router);
        self
    }

    pub fn with_dns(mut self, dns: impl DnsService) -> Self {
        self.dns = Some(Arc::new(dns));
        self
    }
}

impl Default for TunnelConfig {
    fn default() -> Self {
        Self {
            stack: StackConfig {
                ack_delay: Some(Duration::from_millis(5)),
                max_window: 768 * 1024,
                max_send_buffer: u32::MAX,
                buffer_growth_budget: usize::MAX,
                ..StackConfig::default()
            },
            router: Arc::new(Route::Direct),
            dns: None,
            block_udp: false,
            block_stun: false,
            quic_policy: QuicPolicy::Unblocked,
            vless_udp: VlessUdpMode::Automatic,
            sniffing: false,
            flow_log_capacity: 0,
            max_udp_flows: 1024,
            udp_buffer_budget: 128 * 1024 * 1024,
            output_capacity: 4096,
            handshake_timeout: Duration::from_secs(10),
            tcp_idle_timeout: Duration::from_secs(7440),
            udp_idle_timeout: Duration::from_secs(30),
            udp_stream_timeout: Duration::from_secs(120),
        }
    }
}

impl fmt::Debug for TunnelConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelConfig")
            .field("stack", &self.stack)
            .field("dns", &self.dns.is_some())
            .field("block_udp", &self.block_udp)
            .field("max_udp_flows", &self.max_udp_flows)
            .field("udp_buffer_budget", &self.udp_buffer_budget)
            .field("output_capacity", &self.output_capacity)
            .finish_non_exhaustive()
    }
}
