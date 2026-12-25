use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};
use std::time::Duration;

use anywhere_core::models::{Outbound, ProxyConfiguration, ProxyEndpointCommand};
use anywhere_core::networking::dns::{DomainVerdict, SyntheticAddressPool};
use anywhere_core::networking::protocols::core::{
    AnyProxyConnection, ProxyClient, ProxyConnection, ProxyRequest,
};
use anywhere_core::networking::routing::{RouteMatch, RouteTarget};
use anywhere_core::networking::transport::{
    ByteTransport, DatagramTransport, DialResolution, Dialer, TcpDirection, TcpTransport,
    UdpSourcePort, UdpTransport,
};
use anywhere_core::settings::QuicPolicy;
use anywhere_core::utilities::log_buffer::{LogEntry, LogLevel};
use anywhere_core::{
    AnywhereError, DnsError, Error, LogScope, Result, TransportError, TransportOperation,
};
use anywhere_ip::{
    ConnectionError, PendingConnection, TcpStream, Unreachable, Verdict as Admission,
};
use bytes::Bytes;
use tokio::time::timeout;

use crate::journal::{Meter, now};
use crate::output::Output;
use crate::sniff::{self, Detection};
use crate::socket::{Accepted, Destination, HysteriaStream, Inbound, Multiplexed};
use crate::throughput_test::{THROUGHPUT_TEST_HOST, ThroughputTest};
use crate::{
    AddressLookup, Decision, Flow, FlowState, Origin, Protocol, Request, Route, Router,
    TunnelConfig, VlessUdpMode, shadowsocks,
};

const REJECTED_IP_LIMIT: usize = 4096;
pub(crate) const PRESSURE_LOG_INTERVAL: Duration = Duration::from_secs(5);
const TLS_ALERT: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x31];
const DOWNLOAD_FILL_LIMIT: usize = 128 * 1024;

pub(crate) enum Action {
    Route(Decision),
    Reject(Option<Arc<str>>),
    Unreachable,
}

pub(crate) struct Target {
    pub host: String,
    pub domain: bool,
    pub pinned: bool,
    pub action: Action,
    pub lookup: bool,
    pub origin: Origin,
}

impl Target {
    pub fn pinned(host: &str, route: Route) -> Self {
        Self {
            host: host.to_owned(),
            domain: false,
            pinned: true,
            action: Action::Route(Decision::new(route)),
            lookup: false,
            origin: Origin::default(),
        }
    }

    pub fn domain(&self) -> Option<String> {
        self.domain.then(|| self.host.clone())
    }
}

pub(crate) struct Plan {
    pub decision: Decision,
    pub host: String,
    pub protocol: Protocol,
    pub policy_host: Option<String>,
    pub pinned: bool,
}

#[derive(Default)]
struct RejectedIps {
    version: u64,
    addresses: HashSet<IpAddr>,
}

#[derive(Debug, Default)]
pub(crate) struct Throttle(Mutex<Option<Duration>>);

impl Throttle {
    pub fn note(&self, interval: Duration) -> bool {
        let now = now();
        let mut last = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if last.is_some_and(|last| now.saturating_sub(last) < interval) {
            return false;
        }
        *last = Some(now);
        true
    }
}

pub(crate) struct Relay {
    pub revalidate: tokio::sync::Notify,
    dialer: Dialer,
    direct: Arc<ProxyConfiguration>,
    pub client: ProxyClient,
    config: RwLock<Arc<TunnelConfig>>,
    pub output: Arc<Output>,
    fallback: Mutex<HashMap<(String, u16), Probe>>,
    source_ports: Mutex<HashMap<SocketAddr, Weak<UdpSourcePort>>>,
    shadowsocks: shadowsocks::Pool,
    rejected: Mutex<RejectedIps>,
    socket_connections: AtomicUsize,
    tcp_connections: AtomicUsize,
    tcp_pressure: Throttle,
}

impl std::fmt::Debug for Relay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Relay").finish_non_exhaustive()
    }
}

struct Probe {
    updated: Duration,
    state: Verdict,
}

enum Verdict {
    Tcp,
    Probing,
    Quic,
    Fallback,
}

struct Counted<'a>(&'a AtomicUsize);

impl<'a> Counted<'a> {
    fn new(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Relaxed);
        Self(counter)
    }
}

impl Drop for Counted<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

impl Relay {
    pub fn new(dialer: Dialer, config: TunnelConfig, output: Arc<Output>) -> Self {
        let client = ProxyClient::new(dialer.clone());
        #[cfg(target_os = "linux")]
        let client = client.with_hysteria_fast_open();
        Self {
            revalidate: tokio::sync::Notify::new(),
            client,
            dialer,
            direct: Arc::new(ProxyConfiguration::new("Direct", "", 0, Outbound::Direct)),
            config: RwLock::new(Arc::new(config)),
            output,
            fallback: Mutex::default(),
            source_ports: Mutex::default(),
            shadowsocks: shadowsocks::Pool::default(),
            rejected: Mutex::default(),
            socket_connections: AtomicUsize::new(0),
            tcp_connections: AtomicUsize::new(0),
            tcp_pressure: Throttle::default(),
        }
    }

    pub fn config(&self) -> Arc<TunnelConfig> {
        self.config
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn replace_config(&self, config: TunnelConfig) {
        let policy = config.quic_policy;
        let previous = std::mem::replace(
            &mut *self.config.write().unwrap_or_else(PoisonError::into_inner),
            Arc::new(config),
        );
        if previous.quic_policy != policy {
            self.revalidate.notify_one();
        }
    }

    pub fn log(&self, entry: LogEntry) {
        self.output.logs.append(entry);
    }

    pub fn is_quic_only(&self, host: &str, port: u16) -> bool {
        self.fallback
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(host.to_owned(), port))
            .is_some_and(|probe| matches!(probe.state, Verdict::Quic))
    }

    pub fn admits(&self, protocol: Protocol, host: &str, port: u16, direct: bool) -> bool {
        let quic = protocol == Protocol::Quic;
        match self.config().quic_policy {
            QuicPolicy::Unblocked => return true,
            QuicPolicy::Blocked => return !quic,
            QuicPolicy::Automatic if quic && direct => return true,
            QuicPolicy::Automatic
                if !matches!(
                    protocol,
                    Protocol::Quic | Protocol::Tls | Protocol::Http | Protocol::Tcp
                ) =>
            {
                return true;
            }
            QuicPolicy::Automatic => (),
        }
        let key = (host.to_owned(), port);
        let mut entries = self.fallback.lock().unwrap_or_else(PoisonError::into_inner);
        if entries.len() >= 1024
            && !entries.contains_key(&key)
            && let Some(oldest) = entries
                .iter()
                .min_by_key(|(_, value)| value.updated)
                .map(|(key, _)| key.clone())
        {
            entries.remove(&oldest);
        }
        let now = now();
        let probe = entries.entry(key).or_insert(Probe {
            updated: now,
            state: if quic { Verdict::Probing } else { Verdict::Tcp },
        });
        let age = now.saturating_sub(probe.updated);
        if !quic {
            probe.state = match probe.state {
                Verdict::Fallback => Verdict::Fallback,
                Verdict::Probing | Verdict::Quic if age <= Duration::from_secs(3) => {
                    Verdict::Fallback
                }
                _ => Verdict::Tcp,
            };
            probe.updated = now;
            return true;
        }
        match probe.state {
            Verdict::Tcp | Verdict::Probing if age > Duration::from_secs(3) => {
                probe.updated = now;
                probe.state = Verdict::Probing;
            }
            Verdict::Tcp => probe.state = Verdict::Fallback,
            Verdict::Probing if age >= Duration::from_millis(500) => probe.state = Verdict::Quic,
            _ => (),
        }
        matches!(probe.state, Verdict::Quic)
    }

    pub fn action(&self, router: &dyn Router, matched: Option<RouteMatch>) -> Action {
        let decision = match matched {
            None => router.default_decision(),
            Some(matched) => router.decide(matched).unwrap_or_else(|| Decision {
                rule_set: router.rule_set(matched),
                ..router.default_decision()
            }),
        };
        match decision.route {
            Route::Reject => Action::Reject(decision.rule_set),
            _ => Action::Route(decision),
        }
    }

    pub fn override_for(&self, router: &dyn Router, matched: Option<RouteMatch>) -> Option<Action> {
        let decision = router.decide(matched?)?;
        Some(match decision.route {
            Route::Reject => Action::Reject(decision.rule_set),
            _ => Action::Route(decision),
        })
    }

    pub fn target(&self, config: &TunnelConfig, ip: IpAddr) -> Target {
        let router = config.router.as_ref();
        let version = router.version();
        if SyntheticAddressPool::is_synthetic(ip)
            && let Some(pool) = config.dns.as_deref().and_then(|dns| dns.pool())
        {
            let Some(entry) = pool.entry(ip) else {
                return Target {
                    host: ip.to_string(),
                    domain: false,
                    pinned: false,
                    action: Action::Unreachable,
                    lookup: false,
                    origin: Origin::default(),
                };
            };
            let matched = match entry.verdict {
                Some(verdict) if verdict.version == version => verdict.matched,
                _ => {
                    let matched = router.match_domain(&entry.domain);
                    pool.cache_verdict(ip, DomainVerdict { matched, version });
                    matched
                }
            };
            let action = self.action(router, matched);
            if matches!(action, Action::Reject(_)) {
                pool.mark_rejected(ip, version);
            }
            return Target {
                host: entry.domain,
                domain: true,
                pinned: false,
                action,
                lookup: matched.is_none() && router.falls_back_to_ip(),
                origin: Origin::default(),
            };
        }
        self.ip_target(router, ip)
    }

    fn ip_target(&self, router: &dyn Router, ip: IpAddr) -> Target {
        let version = router.version();
        let action = self.action(router, router.match_ip(ip));
        if matches!(action, Action::Reject(_)) {
            let mut rejected = self.rejected.lock().unwrap_or_else(PoisonError::into_inner);
            if rejected.version != version || rejected.addresses.len() >= REJECTED_IP_LIMIT {
                *rejected = RejectedIps {
                    version,
                    addresses: HashSet::new(),
                };
            }
            rejected.addresses.insert(ip);
        }
        Target {
            host: ip.to_string(),
            domain: false,
            pinned: false,
            action,
            lookup: false,
            origin: Origin::default(),
        }
    }

    pub fn rejects(&self, config: &TunnelConfig, ip: IpAddr) -> bool {
        let version = config.router.version();
        if SyntheticAddressPool::is_synthetic(ip) {
            return config
                .dns
                .as_deref()
                .and_then(|dns| dns.pool())
                .is_some_and(|pool| pool.is_reject_marked(ip, version));
        }
        let rejected = self.rejected.lock().unwrap_or_else(PoisonError::into_inner);
        rejected.version == version && rejected.addresses.contains(&ip)
    }

    pub fn domain_of(&self, config: &TunnelConfig, ip: IpAddr) -> Option<String> {
        if !SyntheticAddressPool::is_synthetic(ip) {
            return None;
        }
        config.dns.as_deref()?.pool()?.lookup(ip)
    }

    async fn resolve_address(&self, host: &str) -> Option<IpAddr> {
        let addresses = self
            .dialer
            .addresses(host, DialResolution::LocalRequests)
            .await
            .ok()?;
        let ip = addresses
            .iter()
            .find(|ip| ip.is_ipv4())
            .or_else(|| addresses.first())?;
        Some(*ip)
    }

    pub async fn resolve_ip_rule(&self, router: &dyn Router, host: &str) -> Option<RouteMatch> {
        router.match_ip(self.resolve_address(host).await?)
    }

    /// Applies ordered rules, once sniffing has had its chance.
    pub async fn select(
        &self,
        router: &dyn Router,
        flow: Flow,
        target: &Target,
        protocol: Protocol,
        sniffed: Option<&str>,
    ) -> Option<Action> {
        let lookup = router.ordered().filter(|_| !target.pinned)?;
        let mut request = Request {
            flow,
            origin: target.origin,
            protocol,
            domain: if target.domain {
                Some(&target.host)
            } else {
                sniffed
            },
            address: (!target.domain).then(|| flow.destination.ip()),
        };
        if target.domain && lookup == AddressLookup::Always {
            request.address = self.resolve_address(&target.host).await;
        }
        let mut selected = router.select(&request);
        if selected.is_none() && target.domain && lookup == AddressLookup::Unmatched {
            request.address = self.resolve_address(&target.host).await;
            if request.address.is_some() {
                selected = router.select(&request);
            }
        }
        let decision = selected?;
        Some(match decision.route {
            Route::Reject => Action::Reject(decision.rule_set),
            _ => Action::Route(decision),
        })
    }

    pub fn admit_syn(&self, source: SocketAddr, destination: SocketAddr) -> Admission {
        let config = self.config();
        let ip = destination.ip();
        if config
            .dns
            .as_deref()
            .and_then(|dns| dns.resolver())
            .is_some_and(|resolver| resolver.address == ip)
        {
            return Admission::Reset;
        }
        if !ThroughputTest::intercepts(destination, &config) && self.rejects(&config, ip) {
            let flow = Flow {
                command: ProxyEndpointCommand::Tcp,
                source,
                destination,
            };
            self.output.stats.rejected.fetch_add(1, Relaxed);
            self.output.journal.record(
                flow,
                Protocol::Tcp,
                self.domain_of(&config, ip),
                RouteTarget::Reject,
                None,
                FlowState::Rejected,
            );
            return Admission::Drop;
        }
        if self.tcp_connections.load(Relaxed) >= config.stack.max_connections
            && self
                .output
                .journal
                .evict(ProxyEndpointCommand::Tcp)
                .is_none()
        {
            if self.tcp_pressure.note(PRESSURE_LOG_INTERVAL) {
                self.log(LogEntry::new(
                    LogLevel::Error,
                    LogScope::TCP,
                    "Connection table full",
                ));
            }
            return Admission::Drop;
        }
        Admission::Accept
    }

    pub fn accept(&self, pending: PendingConnection) -> Option<(TcpStream, Target)> {
        let destination = pending.destination();
        let ip = destination.ip();
        let config = self.config();
        if ThroughputTest::intercepts(destination, &config) {
            if !self.output.throughput_test.is_armed() {
                pending.reject(true);
                return None;
            }
            let stream = pending.accept()?;
            return Some((stream, Target::pinned(THROUGHPUT_TEST_HOST, Route::Direct)));
        }
        let target = self.target(&config, ip);
        match &target.action {
            Action::Reject(rule_set) => {
                let flow = Flow {
                    command: ProxyEndpointCommand::Tcp,
                    source: pending.source(),
                    destination,
                };
                self.output.stats.rejected.fetch_add(1, Relaxed);
                self.output.journal.record(
                    flow,
                    Protocol::Tcp,
                    target.domain(),
                    RouteTarget::Reject,
                    rule_set.clone(),
                    FlowState::Rejected,
                );
                pending.reject(false);
                None
            }
            Action::Unreachable => {
                pending.reject(true);
                None
            }
            Action::Route(_) => pending.accept().map(|stream| (stream, target)),
        }
    }

    pub fn reject(
        &self,
        meter: &Meter<'_>,
        protocol: Protocol,
        host: Option<String>,
        rule_set: Option<Arc<str>>,
    ) {
        meter.classify(protocol, host, RouteTarget::Reject, rule_set);
        meter.finish(FlowState::Rejected);
        self.output.stats.rejected.fetch_add(1, Relaxed);
    }

    fn report(
        &self,
        scope: LogScope,
        level: LogLevel,
        message: &str,
        endpoint: &str,
        error: &Error,
        meter: &Meter<'_>,
    ) {
        if let Some(entry) = LogEntry::failure(
            scope,
            message,
            Some(endpoint.to_owned()),
            error,
            Some(meter.id()),
        ) {
            self.log(LogEntry {
                level: entry.level.min(level),
                ..entry
            });
        }
    }

    pub fn report_failure(
        &self,
        scope: LogScope,
        message: &str,
        endpoint: &str,
        error: &Error,
        meter: &Meter<'_>,
    ) {
        self.report(scope, LogLevel::Error, message, endpoint, error, meter);
    }

    /// Reports what ended a connection, unless its peer closed it.
    pub fn report_broken(
        &self,
        scope: LogScope,
        message: &str,
        endpoint: &str,
        error: &Error,
        meter: &Meter<'_>,
    ) {
        if !error.root().is_peer_close() {
            self.report_failure(scope, message, endpoint, error, meter);
        }
    }

    pub fn warn_unanswered(&self, scope: LogScope, endpoint: &str, meter: &Meter<'_>) {
        self.log(LogEntry {
            subject: Some(endpoint.to_owned()),
            request: Some(meter.id()),
            ..LogEntry::new(
                LogLevel::Warning,
                scope,
                "Proxy closed the connection without a reply",
            )
        });
    }

    pub fn warn_failure(
        &self,
        scope: LogScope,
        message: &str,
        endpoint: &str,
        error: &Error,
        meter: &Meter<'_>,
    ) {
        self.report(scope, LogLevel::Warning, message, endpoint, error, meter);
    }

    pub async fn connect(
        &self,
        flow: Flow,
        plan: Plan,
        meter: &Meter<'_>,
    ) -> std::result::Result<Connection, (Unreachable, Option<Error>)> {
        let current = self.config();
        let mut measurement = None;
        let port = flow.destination.port();
        let host = plan.host;
        let endpoint = format!("{host}:{port}");
        let mut failure = None;
        let config = match plan.decision.route {
            Route::Direct => self.direct.clone(),
            Route::Proxy(config) => config,
            Route::Reject => {
                self.reject(
                    meter,
                    plan.protocol,
                    plan.policy_host,
                    plan.decision.rule_set,
                );
                return Err((Unreachable::Port, None));
            }
        };
        let direct = config.is_direct() && config.chain.as_ref().is_none_or(Vec::is_empty);
        let stage = if direct { "direct dial" } else { "proxy dial" };
        if port == 0
            || (!plan.pinned
                && flow.command == ProxyEndpointCommand::Tcp
                && !self.admits(
                    plan.protocol,
                    plan.policy_host.as_deref().unwrap_or(&host),
                    port,
                    direct,
                ))
        {
            self.reject(meter, plan.protocol, plan.policy_host, None);
            return Err((Unreachable::Port, None));
        }
        meter.classify(
            plan.protocol,
            plan.policy_host,
            if direct {
                RouteTarget::Direct
            } else {
                RouteTarget::Proxy(config.id)
            },
            plan.decision.rule_set,
        );
        let router = &current.router;
        let attempt = async {
            let proxy = if !direct && router.is_default_proxy(config.id) {
                measurement = self.output.metrics.begin_attempt();
                Some(self.client.with_attempt(measurement.clone()))
            } else {
                None
            };
            let client = proxy.as_ref().unwrap_or(&self.client);
            let connection = match flow.command {
                ProxyEndpointCommand::Tcp if direct => {
                    TcpTransport::connect(&self.dialer, &host, port, DialResolution::LocalRequests)
                        .await
                        .map(|socket| Connection::Tcp(Box::new(socket)))
                }
                ProxyEndpointCommand::Tcp => client
                    .dial(&config, ProxyRequest::tcp(&host, port, None))
                    .await
                    .map(Connection::Proxy),
                ProxyEndpointCommand::Udp => {
                    return self
                        .dial_udp(client, &config, &host, flow, &mut failure)
                        .await;
                }
            };
            connection.map_err(|error| {
                failure = Some(error);
                Unreachable::Host
            })
        };
        let result = timeout(current.handshake_timeout, Box::pin(attempt))
            .await
            .unwrap_or(Err(Unreachable::Network));
        let scope = match flow.command {
            ProxyEndpointCommand::Tcp => LogScope::TCP,
            ProxyEndpointCommand::Udp => LogScope::UDP,
        };
        match &result {
            Err(Unreachable::Network) => self.report_failure(
                scope,
                "Handshake failed",
                &endpoint,
                &AnywhereError::Transport(TransportError::TimedOut {
                    operation: TransportOperation::Connect,
                    endpoint: None,
                    detail: Some(stage.into()),
                })
                .into(),
                meter,
            ),
            Err(Unreachable::Host) => {
                if let Some(error) = &failure {
                    self.report_failure(scope, "Connect failed", &endpoint, error, meter);
                }
            }
            _ => {}
        }
        match result {
            Err(reason) => {
                meter.finish(match reason {
                    Unreachable::Port => FlowState::Rejected,
                    Unreachable::Network => FlowState::DialTimeout,
                    Unreachable::Host => FlowState::Unreachable,
                });
                if reason == Unreachable::Port {
                    self.output.stats.rejected.fetch_add(1, Relaxed);
                } else {
                    self.output.stats.failed.fetch_add(1, Relaxed);
                }
                Err((reason, failure))
            }
            Ok(connection) => {
                meter.established(&self.output.traffic, measurement);
                Ok(connection)
            }
        }
    }

    fn source_port(&self, source: SocketAddr) -> Arc<UdpSourcePort> {
        let mut ports = self
            .source_ports
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(port) = ports.get(&source).and_then(Weak::upgrade) {
            return port;
        }
        if ports.len() >= self.config().max_udp_flows {
            ports.retain(|_, port| port.strong_count() > 0);
        }
        let port = Arc::new(UdpSourcePort::default());
        ports.insert(source, Arc::downgrade(&port));
        port
    }

    async fn dial_udp(
        &self,
        client: &ProxyClient,
        config: &ProxyConfiguration,
        host: &str,
        flow: Flow,
        failure: &mut Option<Error>,
    ) -> std::result::Result<Connection, Unreachable> {
        let chain = config.chain.as_deref().unwrap_or_default();
        let port = flow.destination.port();
        let (exit, prefix) = if config.is_direct() {
            let Some(route) = chain.split_last() else {
                let source = self.source_port(flow.source);
                return UdpTransport::connect_with_source_port(
                    &self.dialer,
                    host,
                    port,
                    DialResolution::LocalRequests,
                    &source,
                )
                .await
                .map(|socket| Connection::Udp {
                    socket: Box::new(socket),
                    _source: source,
                })
                .map_err(|error| {
                    *failure = Some(error);
                    Unreachable::Host
                });
            };
            route
        } else {
            (config, chain)
        };
        let native = || client.dial(config, ProxyRequest::udp(host, port));
        let connected = if let Some(vless) = exit.vless() {
            let mode = match self.config().vless_udp {
                VlessUdpMode::Automatic
                    if chain.is_empty()
                        && (self.config().router.ordered().is_some()
                            || self.config().router.is_default_proxy(config.id)) =>
                {
                    VlessUdpMode::Xudp
                }
                VlessUdpMode::Automatic => VlessUdpMode::Native,
                mode => mode,
            };
            if mode == VlessUdpMode::Native {
                if port == 443 && vless.is_vision_flow() {
                    return Err(Unreachable::Port);
                }
                native().await
            } else {
                let source = (mode == VlessUdpMode::Xudp)
                    .then(|| format!("udp:{}:{}", flow.source.ip(), flow.source.port()));
                client
                    .dial_vless_udp(config, host, port, source.as_deref())
                    .await
            }
        } else if exit.shadowsocks().is_some() {
            let routed;
            let target = if config.is_direct() {
                routed = exit.clone().with_chain(Some(prefix.to_vec()));
                &routed
            } else {
                exit
            };
            self.shadowsocks
                .connect(&self.dialer, client, target, host, port)
                .await
        } else {
            native().await
        };
        connected.map(Connection::Proxy).map_err(|error| {
            *failure = Some(error);
            Unreachable::Host
        })
    }

    pub fn socket_count(&self) -> usize {
        self.socket_connections.load(Relaxed)
    }

    pub fn socket_target(
        &self,
        config: &TunnelConfig,
        address: SocketAddr,
        domain: Option<&str>,
    ) -> Target {
        let Some(domain) = domain else {
            return self.ip_target(config.router.as_ref(), address.ip());
        };
        let router = config.router.as_ref();
        let matched = router.match_domain(domain);
        Target {
            host: domain.to_owned(),
            domain: true,
            pinned: false,
            action: self.action(router, matched),
            lookup: matched.is_none() && router.falls_back_to_ip(),
            origin: Origin::default(),
        }
    }

    pub async fn socket_tcp(&self, socket: Accepted) {
        let (flow, target) = self.requested(socket.source, &socket.destination, socket.origin);
        let _counted = Counted::new(&self.socket_connections);
        self.forward_tcp(Inbound::Socket(socket), flow, target)
            .await;
    }

    pub async fn multiplexed_tcp(&self, stream: Multiplexed) {
        let (flow, target) = self.requested(stream.source, &stream.destination, stream.origin);
        let _counted = Counted::new(&self.socket_connections);
        self.forward_tcp(Inbound::Multiplexed(stream), flow, target)
            .await;
    }

    pub async fn hysteria_tcp(&self, request: HysteriaStream) {
        let (flow, target) = self.requested(request.source, &request.destination, request.origin);
        let _counted = Counted::new(&self.socket_connections);
        self.forward_tcp(Inbound::Hysteria(Box::new(request.stream)), flow, target)
            .await;
    }

    fn requested(
        &self,
        source: SocketAddr,
        destination: &Destination,
        origin: crate::Origin,
    ) -> (Flow, Target) {
        let flow = Flow {
            command: ProxyEndpointCommand::Tcp,
            source,
            destination: destination.address(),
        };
        let mut target = self.socket_target(
            &self.config(),
            flow.destination,
            destination.domain().map(AsRef::as_ref),
        );
        target.origin = origin;
        (flow, target)
    }

    pub async fn tcp(&self, stream: TcpStream, target: Target) {
        let flow = Flow {
            command: ProxyEndpointCommand::Tcp,
            source: stream.source(),
            destination: stream.destination(),
        };
        self.forward_tcp(Inbound::Tun(Arc::new(stream)), flow, target)
            .await;
    }

    async fn forward_tcp(&self, stream: Inbound, flow: Flow, target: Target) {
        let _counted = Counted::new(&self.tcp_connections);
        let meter = self
            .output
            .journal
            .start(flow, Protocol::Tcp, self.config().tcp_idle_timeout);
        if let Inbound::Tun(tun) = &stream {
            meter.attach(tun);
        }
        tokio::select! {
            () = meter.cancelled() => stream.abort(),
            () = self.tcp_inner(&stream, flow, target, &meter) => (),
        }
    }

    async fn tcp_inner(&self, stream: &Inbound, flow: Flow, target: Target, meter: &Meter<'_>) {
        let mut seed = Vec::new();
        // A CONNECT client waits for the dial result before sending its first payload.
        let detection =
            if stream.sends_first() && self.config().sniffing && !target.domain && !target.pinned {
                sniff::tcp(stream, &mut seed).await
            } else {
                Detection::new(Protocol::Tcp)
            };
        if !stream.open() {
            return;
        }
        let router = self.config().router.clone();
        let selected = self
            .select(
                router.as_ref(),
                flow,
                &target,
                detection.protocol,
                detection.host.as_deref(),
            )
            .await;
        if !stream.open() {
            return;
        }
        let domain = target.domain();
        let mut decision = match selected.unwrap_or(target.action) {
            Action::Route(decision) => decision,
            Action::Reject(rule) => {
                self.reject(meter, detection.protocol, domain.or(detection.host), rule);
                stream.deny().await;
                return;
            }
            Action::Unreachable => {
                meter.finish(FlowState::Unreachable);
                stream
                    .respond(Err(io::ErrorKind::HostUnreachable.into()))
                    .await;
                return;
            }
        };
        let mut overridden = false;
        if !target.pinned
            && let Some(host) = detection.host.as_deref()
        {
            match self.override_for(router.as_ref(), router.match_domain(host)) {
                Some(Action::Reject(rule_set)) => {
                    self.reject(meter, detection.protocol, detection.host, rule_set);
                    stream.deny().await;
                    return;
                }
                Some(Action::Route(sniffed)) => {
                    decision = sniffed;
                    overridden = true;
                }
                _ => {}
            }
        }
        if target.lookup && !overridden {
            let matched = self.resolve_ip_rule(router.as_ref(), &target.host).await;
            if !stream.open() {
                return;
            }
            match self.override_for(router.as_ref(), matched) {
                Some(Action::Reject(rule_set)) => {
                    self.reject(meter, detection.protocol, domain, rule_set);
                    stream.deny().await;
                    return;
                }
                Some(Action::Route(resolved)) => decision = resolved,
                _ => {}
            }
        }
        let policy_host = domain.or(detection.host);
        let endpoint = format!("{}:{}", target.host, flow.destination.port());
        let plan = Plan {
            decision,
            host: target.host,
            protocol: detection.protocol,
            policy_host,
            pinned: target.pinned,
        };
        let remote = match self.connect(flow, plan, meter).await {
            Ok(remote) => remote,
            Err((Unreachable::Host, Some(error)))
                if matches!(
                    error.root(),
                    AnywhereError::Dns(DnsError::ResolutionFailed { .. })
                ) =>
            {
                if let Inbound::Tun(tun) = stream {
                    if seed.starts_with(&[0x16, 0x03]) {
                        let _ = tun.try_send(&TLS_ALERT);
                    }
                    tun.close_discarding_received();
                } else {
                    stream
                        .respond(Err(io::ErrorKind::HostUnreachable.into()))
                        .await;
                }
                return;
            }
            Err((reason, error)) => {
                let kind = match reason {
                    Unreachable::Port => io::ErrorKind::PermissionDenied,
                    Unreachable::Host => error
                        .as_ref()
                        .and_then(|e| e.root().posix_errno())
                        .map(|code| io::Error::from_raw_os_error(code).kind())
                        .unwrap_or(io::ErrorKind::HostUnreachable),
                    Unreachable::Network => io::ErrorKind::NetworkUnreachable,
                };
                stream.respond(Err(kind.into())).await;
                stream.abort();
                return;
            }
        };
        if !matches!(stream, Inbound::Tun(_)) {
            let bound = match &remote {
                Connection::Tcp(tcp) => tcp.stream().ok().and_then(|s| s.local_addr().ok()),
                _ => None,
            };
            if !stream
                .respond(Ok(bound.unwrap_or_else(|| SocketAddr::from(([0; 4], 0)))))
                .await
            {
                meter.finish(FlowState::RelayError);
                return;
            }
        }
        let closed = AtomicBool::new(false);
        let upload = async {
            let mut buffer = bytes::BytesMut::new();
            loop {
                if seed.is_empty()
                    && let Inbound::Socket(socket) = stream
                    && let Some(tcp) = remote.direct_tcp(TcpDirection::Upload)
                {
                    return self
                        .copy_tcp(socket, tcp, &remote, TcpDirection::Upload, meter)
                        .await;
                }
                let data = if !seed.is_empty() {
                    Bytes::from(std::mem::take(&mut seed))
                } else {
                    match stream.receive(&mut buffer).await {
                        Ok(Some(data)) => data,
                        Ok(None) => return remote.shutdown_write(),
                        Err(_) => return false,
                    }
                };
                let len = data.len();
                if let Err(error) = remote.send(data).await {
                    closed.store(error.root().is_peer_close(), Relaxed);
                    self.report_broken(LogScope::TCP, "Send failed", &endpoint, &error, meter);
                    return false;
                }
                if let Inbound::Tun(tun) = stream {
                    tun.consume(len);
                }
                self.output.stats.uploaded.fetch_add(len as u64, Relaxed);
                meter.upload(len);
            }
        };
        let download = async {
            if let Inbound::Tun(stream) = stream
                && !self.output.tcp_offload
                && let Connection::Tcp(socket) = &remote
            {
                return self.fill_download(socket, stream, &endpoint, meter).await;
            }
            loop {
                if let Inbound::Socket(socket) = stream
                    && let Some(tcp) = remote.direct_tcp(TcpDirection::Download)
                {
                    return self
                        .copy_tcp(socket, tcp, &remote, TcpDirection::Download, meter)
                        .await;
                }
                let data = match remote.receive().await {
                    Ok(Some(data)) => data,
                    Ok(None) => {
                        closed.store(true, Relaxed);
                        return stream.finish().await;
                    }
                    Err(error) => {
                        closed.store(error.root().is_peer_close(), Relaxed);
                        self.report_broken(
                            LogScope::TCP,
                            "Receive failed",
                            &endpoint,
                            &error,
                            meter,
                        );
                        return false;
                    }
                };
                let stream = match stream {
                    Inbound::Socket(s) => {
                        if s.write(&data).await.is_err() {
                            return false;
                        }
                        self.output
                            .stats
                            .downloaded
                            .fetch_add(data.len() as u64, Relaxed);
                        meter.download(data.len());
                        continue;
                    }
                    Inbound::Multiplexed(stream) => {
                        let len = data.len();
                        if stream.write(data).await.is_err() {
                            return false;
                        }
                        self.output.stats.downloaded.fetch_add(len as u64, Relaxed);
                        meter.download(len);
                        continue;
                    }
                    Inbound::Hysteria(stream) => {
                        let len = data.len();
                        if stream.send(data).await.is_err() {
                            // The upload may still have data to deliver.
                            return std::future::pending().await;
                        }
                        self.output.stats.downloaded.fetch_add(len as u64, Relaxed);
                        meter.download(len);
                        continue;
                    }
                    Inbound::Tun(stream) => stream,
                };
                let mut remaining = data;
                while !remaining.is_empty() {
                    let room = self.output.room(stream.output_shard()).await;
                    let limit = remaining.len().min(room.saturating_mul(536));
                    if limit == 0 {
                        return false;
                    }
                    let size = if self.output.tcp_offload {
                        match stream.send_offloaded(&mut remaining, limit).await {
                            Ok(size) => size,
                            Err(_) => return false,
                        }
                    } else {
                        if stream.send(&remaining[..limit]).await.is_err() {
                            return false;
                        }
                        bytes::Buf::advance(&mut remaining, limit);
                        limit
                    };
                    self.output.stats.downloaded.fetch_add(size as u64, Relaxed);
                    meter.download(size);
                }
            }
        };
        tokio::pin!(upload, download);
        let mut closing = false;
        let first = loop {
            tokio::select! {
                ended = &mut upload => break Some((true, ended)),
                ended = &mut download => break Some((false, ended)),
                () = meter.expired() => break None,
                aborted = stream.ended(), if !closing => {
                    if aborted {
                        remote.reset_on_drop();
                        break Some((true, false));
                    }
                    closing = true;
                    meter.set_limit(DRAIN);
                }
            }
        };
        if closing && first.is_none() {
            remote.reset_on_drop();
        }
        let clean = match first {
            None => {
                stream.abort();
                meter.finish(FlowState::IdleTimeout);
                return;
            }
            Some((_, false)) => {
                if let Inbound::Hysteria(_) = stream {
                    remote.reset_on_drop();
                }
                false
            }
            Some((uploaded, true)) => {
                // Framed proxies may have no half-close. Once Vision is direct,
                // keep the same idle timeout as a plain TCP connection.
                let ended = if uploaded {
                    TcpDirection::Upload
                } else {
                    TcpDirection::Download
                };
                if !stream.half_closes()
                    || matches!(remote, Connection::Proxy(_))
                        && (matches!(stream, Inbound::Tun(_)) || remote.direct_tcp(ended).is_none())
                {
                    meter.set_limit(Duration::from_secs(1));
                }
                let (ended, delivered) = tokio::select! {
                    ended = &mut upload, if !uploaded => (ended, ended),
                    ended = &mut download, if uploaded => (ended, true),
                    () = meter.expired() => (true, uploaded),
                    _ = stream.ended(), if uploaded && stream.half_closes() => (true, true),
                };
                if delivered {
                    remote.close();
                } else if let Inbound::Hysteria(_) = stream {
                    remote.reset_on_drop();
                }
                ended
            }
        };
        // Servers such as Trojan's answer a wrong password like this. A client may also leave a
        // connection that it never used.
        let unused = matches!(first, Some((true, true)));
        if closed.load(Relaxed)
            && matches!(remote, Connection::Proxy(_))
            && meter
                .unanswered()
                .is_some_and(|uploaded| uploaded > 0 || !unused)
        {
            self.warn_unanswered(LogScope::TCP, &endpoint, meter);
        }
        if clean {
            if let Inbound::Tun(tun) = stream {
                tun.shutdown_write();
            }
            meter.finish(FlowState::Closed);
        } else {
            stream.abort();
            self.output.stats.failed.fetch_add(1, Relaxed);
            meter.finish(FlowState::RelayError);
        }
    }
}

enum Fill {
    Stack,
    Remote(Error),
}

impl From<ConnectionError> for Fill {
    fn from(_: ConnectionError) -> Self {
        Self::Stack
    }
}

impl Relay {
    async fn copy_tcp(
        &self,
        local: &Accepted,
        tcp: &TcpTransport,
        remote: &Connection,
        direction: TcpDirection,
        meter: &Meter<'_>,
    ) -> bool {
        let Ok(peer) = tcp.stream() else {
            return false;
        };
        let (source, destination) = match direction {
            TcpDirection::Upload => (&local.stream, &*peer),
            TcpDirection::Download => (&*peer, &local.stream),
        };
        let stats = &self.output.stats;
        let progress = |n: usize, spliced: bool| {
            if spliced {
                stats.spliced.fetch_add(n as u64, Relaxed);
            }
            if let Connection::Proxy(proxy) = remote {
                proxy.record_transfer(direction, n);
            }
            match direction {
                TcpDirection::Upload => {
                    stats.uploaded.fetch_add(n as u64, Relaxed);
                    meter.upload(n);
                }
                TcpDirection::Download => {
                    stats.downloaded.fetch_add(n as u64, Relaxed);
                    meter.download(n);
                }
            }
        };
        tokio::select! {
            () = tcp.cancelled() => false,
            result = async {
                match &local.sealed {
                    None => crate::copy::copy(source, destination, progress).await,
                    Some(sealed) => sealed.copy(direction, source, destination, progress).await,
                }
            } => result.is_ok() && match direction {
                TcpDirection::Upload => crate::copy::finish(destination),
                TcpDirection::Download => local.finish().await,
            },
        }
    }

    async fn fill_download(
        &self,
        socket: &TcpTransport,
        stream: &TcpStream,
        endpoint: &str,
        meter: &Meter<'_>,
    ) -> bool {
        loop {
            let available = match socket.readable().await {
                Ok(0) => {
                    stream.shutdown_write();
                    return true;
                }
                Ok(available) => available,
                Err(error) => {
                    self.report_broken(LogScope::TCP, "Receive failed", endpoint, &error, meter);
                    return false;
                }
            };
            let room = self.output.room(stream.output_shard()).await;
            let limit = available
                .min(DOWNLOAD_FILL_LIMIT)
                .min(room.saturating_mul(536));
            if limit == 0 {
                return false;
            }
            let filled = stream
                .send_with(limit, |buffers| {
                    socket.read_vectored(buffers).map_err(Fill::Remote)
                })
                .await;
            match filled {
                Ok(count) => {
                    if count > 0 {
                        self.output
                            .stats
                            .downloaded
                            .fetch_add(count as u64, Relaxed);
                        meter.download(count);
                    }
                }
                Err(Fill::Stack) => return false,
                Err(Fill::Remote(error)) => {
                    self.report_broken(LogScope::TCP, "Receive failed", endpoint, &error, meter);
                    return false;
                }
            }
        }
    }
}

pub(crate) enum Connection {
    Tcp(Box<TcpTransport>),
    Udp {
        socket: Box<UdpTransport>,
        _source: Arc<UdpSourcePort>,
    },
    Proxy(AnyProxyConnection),
}

/// How long a closed stream may keep trying to deliver its remaining upload.
const DRAIN: Duration = Duration::from_secs(30);

impl Connection {
    /// The peer must not take an incomplete upload for a complete one.
    fn reset_on_drop(&self) {
        if let Some(tcp) = self.direct_tcp(TcpDirection::Upload)
            && let Ok(stream) = tcp.stream()
        {
            let _ = socket2::SockRef::from(&*stream).set_linger(Some(Duration::ZERO));
        }
    }

    /// Dropping a proxy connection discards data that is still on its way.
    fn close(&self) {
        if let Self::Proxy(proxy) = self {
            proxy.close();
        }
    }

    fn direct_tcp(&self, direction: TcpDirection) -> Option<&TcpTransport> {
        match self {
            Self::Tcp(socket) => Some(socket),
            Self::Proxy(proxy) => proxy.direct_tcp(direction),
            Self::Udp { .. } => None,
        }
    }

    pub async fn send_datagram(&self, data: &[u8]) -> Result<()> {
        if let Self::Udp { socket, .. } = self
            && socket.try_send(data)?
        {
            return Ok(());
        }
        self.send(Bytes::copy_from_slice(data)).await
    }

    pub async fn send(&self, data: Bytes) -> Result<()> {
        match self {
            Self::Tcp(socket) => socket.send(data).await,
            Self::Udp { socket, .. } => socket.send(data).await,
            Self::Proxy(proxy) => proxy.send(data).await,
        }
    }

    pub async fn receive(&self) -> Result<Option<Bytes>> {
        match self {
            Self::Tcp(socket) => socket.receive().await,
            Self::Udp { socket, .. } => socket.receive().await.map(Some),
            Self::Proxy(proxy) => proxy.receive().await,
        }
    }

    fn shutdown_write(&self) -> bool {
        match self {
            Self::Tcp(socket) => socket.shutdown_write().is_ok(),
            _ => true,
        }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        match self {
            Self::Tcp(socket) => socket.cancel(),
            Self::Udp { socket, .. } => socket.cancel(),
            Self::Proxy(proxy) => proxy.cancel(),
        }
    }
}
