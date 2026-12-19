use std::io;
use std::net::IpAddr;
use std::sync::{Arc, PoisonError, RwLock};

use anywhere_core::models::ProxyConfiguration;
use anywhere_core::networking::dns::{DnsHosts, DnsResolver, DnsUpstream};
use anywhere_core::networking::routing::{RoutingPayload, RoutingVersion};
use anywhere_core::networking::transport::{BoxFuture, DialResolution, Dialer, Platform};
use anywhere_core::settings::{NetworkContext, TunnelSettings};
use anywhere_engine::{Route, TunnelConfig};
use rustix::fd::BorrowedFd;

pub struct TunnelProfile {
    pub proxy: Option<ProxyConfiguration>,
    pub settings: TunnelSettings,
    pub network: NetworkContext,
    pub routing: RoutingPayload,
}

impl std::fmt::Debug for TunnelProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelProfile")
            .field("proxy_id", &self.proxy.as_ref().map(|proxy| proxy.id))
            .field("rule_sets", &self.routing.entries.len())
            .finish_non_exhaustive()
    }
}

impl TunnelProfile {
    pub fn from_json(
        proxy: Option<&str>,
        settings: &str,
        network: &str,
        routing: &[u8],
    ) -> io::Result<Self> {
        let proxy = proxy
            .map(ProxyConfiguration::from_json)
            .transpose()
            .map_err(invalid_json)?;
        let settings = if settings.trim().is_empty() {
            TunnelSettings::default()
        } else {
            TunnelSettings::from_json(settings).map_err(invalid_json)?
        };
        let network = if network.trim().is_empty() {
            NetworkContext::default()
        } else {
            serde_json::from_str(network).map_err(invalid_json)?
        };
        let routing = if routing.is_empty() {
            RoutingPayload {
                version: RoutingVersion::Arb2,
                configuration_json: b"{}".to_vec(),
                entries: Vec::new(),
            }
        } else {
            RoutingPayload::decode_with_legacy_default(routing, settings.legacy_default_target_id)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.failure_description()))?
        };
        Ok(Self {
            proxy,
            settings,
            network,
            routing,
        })
    }

    pub fn config(&self) -> TunnelConfig {
        let default = match &self.proxy {
            Some(proxy)
                if !proxy.is_direct()
                    || proxy.chain.as_ref().is_some_and(|chain| !chain.is_empty()) =>
            {
                Route::Proxy(Arc::new(
                    self.settings.apply_global_allow_insecure(proxy.clone()),
                ))
            }
            _ => Route::Direct,
        };
        TunnelConfig::from_settings(&self.settings, &self.network, &self.routing, default)
    }

    pub fn restarts(&self, previous: &Self) -> bool {
        self.proxy != previous.proxy
            || self.settings.effective_proxy_mode(&self.network)
                != previous.settings.effective_proxy_mode(&previous.network)
    }

    pub fn dialer(&self, platform: impl Platform) -> Dialer {
        self.tunnel_dialer(platform).0
    }

    pub fn tunnel_dialer(&self, platform: impl Platform) -> (Dialer, ResolverHandle) {
        let base = Dialer::new(platform);
        let handle = ResolverHandle {
            set: Arc::new(RwLock::new(Arc::new(ResolverSet::new(
                &base,
                &self.settings,
            )))),
            base,
        };
        let dialer = Dialer::new(Resolvers(handle.clone()));
        self.settings
            .apply_certificate_policy(dialer.certificate_policy());
        (dialer, handle)
    }
}

#[derive(Clone)]
pub struct ResolverHandle {
    base: Dialer,
    set: Arc<RwLock<Arc<ResolverSet>>>,
}

impl std::fmt::Debug for ResolverHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolverHandle").finish_non_exhaustive()
    }
}

impl ResolverHandle {
    fn current(&self) -> Arc<ResolverSet> {
        self.set
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn apply(&self, profile: &TunnelProfile) {
        let key = ResolverKey::of(&profile.settings);
        if self.current().key == key {
            return;
        }
        *self.set.write().unwrap_or_else(PoisonError::into_inner) =
            Arc::new(ResolverSet::new(&self.base, &profile.settings));
    }
}

#[derive(PartialEq)]
struct ResolverKey {
    proxies: DnsUpstream,
    local: DnsUpstream,
    ech: DnsUpstream,
    hosts: DnsHosts,
}

impl ResolverKey {
    fn of(settings: &TunnelSettings) -> Self {
        Self {
            proxies: settings.proxy_dns_upstream(),
            local: settings.local_request_dns_upstream(),
            ech: settings.ech_dns_upstream(),
            hosts: settings.dns_hosts(),
        }
    }
}

struct ResolverSet {
    key: ResolverKey,
    proxies: DnsResolver,
    local: DnsResolver,
    ech: DnsResolver,
}

impl ResolverSet {
    fn new(base: &Dialer, settings: &TunnelSettings) -> Self {
        let key = ResolverKey::of(settings);
        Self {
            proxies: DnsResolver::for_proxies(base.clone(), key.proxies.clone())
                .with_hosts(key.hosts.clone()),
            local: DnsResolver::new(base.clone(), key.local.clone()).with_hosts(key.hosts.clone()),
            ech: DnsResolver::new(base.clone(), key.ech.clone()).with_hosts(key.hosts.clone()),
            key,
        }
    }
}

fn invalid_json(error: serde_json::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

struct Resolvers(ResolverHandle);

impl Platform for Resolvers {
    fn network_changed(&self) {
        let set = self.0.current();
        self.0.base.network_changed();
        set.proxies.network_changed();
        set.local.network_changed();
        set.ech.network_changed();
    }

    fn protect(&self, socket: BorrowedFd<'_>) -> io::Result<()> {
        self.0.current().proxies.protect(socket)
    }

    fn resolve<'a>(
        &'a self,
        host: &'a str,
        resolution: DialResolution,
    ) -> BoxFuture<'a, anywhere_core::Result<Vec<IpAddr>>> {
        let set = self.0.current();
        Box::pin(async move {
            let resolver = match resolution {
                DialResolution::Proxies => &set.proxies,
                DialResolution::LocalRequests | DialResolution::System => &set.local,
            };
            Platform::resolve(resolver, host, resolution).await
        })
    }

    fn verify_certificate_chain(&self, chain: &[Vec<u8>], server_name: &str) -> Result<(), String> {
        self.0
            .current()
            .proxies
            .verify_certificate_chain(chain, server_name)
    }

    fn ech_config_list<'a>(&'a self, server_name: &'a str) -> BoxFuture<'a, Option<Vec<u8>>> {
        let set = self.0.current();
        Box::pin(async move { Platform::ech_config_list(&set.ech, server_name).await })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use anywhere_core::networking::dns::TYPE_A;
    use anywhere_core::networking::transport::{TcpTransport, UdpSourcePort, UdpTransport};
    use rustix::net::{SocketType, sockopt::socket_type};
    use std::sync::Mutex;

    struct Deny(Arc<Mutex<Vec<SocketType>>>);

    impl Platform for Deny {
        fn protect(&self, socket: BorrowedFd<'_>) -> io::Result<()> {
            self.0.lock().unwrap().push(socket_type(socket).unwrap());
            Err(rustix::io::Errno::PERM.into())
        }

        fn resolve<'a>(
            &'a self,
            _: &'a str,
            _: DialResolution,
        ) -> BoxFuture<'a, anywhere_core::Result<Vec<IpAddr>>> {
            panic!("numeric upstream must bypass system resolution")
        }
    }

    #[tokio::test]
    async fn protection_failure_stops_tcp_udp_shared_and_dns_before_io() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let profile = TunnelProfile::from_json(None, "", "", &[]).unwrap();
        let (dialer, handle) = profile.tunnel_dialer(Deny(calls.clone()));
        let purpose = DialResolution::Proxies;
        for ip in ["192.0.2.1", "[2001:db8::1]"] {
            assert!(
                TcpTransport::connect(&dialer, ip, 443, purpose)
                    .await
                    .is_err()
            );
            assert!(
                UdpTransport::connect(&dialer, ip, 443, purpose)
                    .await
                    .is_err()
            );
            assert!(
                UdpTransport::connect_with_source_port(
                    &dialer,
                    ip,
                    443,
                    purpose,
                    &UdpSourcePort::default()
                )
                .await
                .is_err()
            );
            for server in [
                "udp://[2001:db8::1]",
                "dot://[2001:db8::1]",
                "https://[2001:db8::1]/dns-query",
            ] {
                let server: DnsUpstream = server.parse().unwrap();
                assert!(
                    server
                        .query(&handle.base, "example.org", TYPE_A)
                        .await
                        .is_err()
                );
            }
            use SocketType as S;
            assert_eq!(
                std::mem::take(&mut *calls.lock().unwrap()),
                [
                    S::STREAM,
                    S::DGRAM,
                    S::DGRAM,
                    S::DGRAM,
                    S::STREAM,
                    S::STREAM
                ]
            );
        }
    }
}
