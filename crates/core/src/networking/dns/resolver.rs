use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rustix::fd::BorrowedFd;
use tokio::runtime::Handle;
use tokio::sync::{OnceCell, watch};
use tokio::time::Instant;

pub use super::policy::DnsFamily;
use super::policy::{Lookup, no_addresses};
use super::{DnsAnswer, DnsHosts, DnsPolicy, DnsUpstream, bare, failed, normalized_host};
use crate::Result;
use crate::networking::transport::{BoxFuture, DialResolution, Dialer, Platform};

const MAX_ENTRIES: usize = 1024;
const ADDRESS_LIFETIME: Duration = Duration::from_secs(120);
const ECH_MIN_LIFETIME: Duration = Duration::from_secs(60);
const ECH_MAX_LIFETIME: Duration = Duration::from_secs(86_400);
const ECH_NEGATIVE_LIFETIME: Duration = Duration::from_secs(30);

#[derive(Debug)]
struct Entry {
    answer: Result<DnsAnswer>,
    expires: Instant,
}

type Cache = HashMap<(String, Lookup), Arc<OnceCell<Entry>>>;

#[derive(Debug)]
struct Generation {
    policy: DnsPolicy,
    cache: Mutex<Cache>,
    invalidated: watch::Sender<bool>,
}

impl Generation {
    fn new(policy: DnsPolicy) -> Self {
        Self {
            policy: policy.normalized(),
            cache: Mutex::default(),
            invalidated: watch::Sender::new(false),
        }
    }

    fn cache(&self) -> MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn cached_ips(&self, host: &str, family: DnsFamily) -> Option<Vec<IpAddr>> {
        if let Some(addresses) = self.policy.local(host, family) {
            return Some(addresses);
        }
        let key = (normalized_host(bare(host))?, Lookup::Addresses(family));
        let cache = self.cache();
        let entry = cache.get(&key)?.get()?;
        if entry.expires <= Instant::now() {
            return None;
        }
        Some(entry.answer.as_ref().ok()?.addresses.clone())
    }

    fn is_cold(&self, host: &str, family: DnsFamily) -> bool {
        let Some(name) = normalized_host(bare(host)) else {
            return false;
        };
        let now = Instant::now();
        self.cache()
            .get(&(name, Lookup::Addresses(family)))
            .is_none_or(|slot| slot.get().is_some_and(|entry| entry.expires <= now))
    }

    async fn resolve(&self, dialer: &Dialer, host: &str, family: DnsFamily) -> Result<Vec<IpAddr>> {
        if let Some(addresses) = self.policy.local(host, family) {
            return if addresses.is_empty() {
                Err(no_addresses(host))
            } else {
                Ok(addresses)
            };
        }
        Ok(self
            .lookup(dialer, host, Lookup::Addresses(family))
            .await?
            .addresses)
    }

    async fn lookup(&self, dialer: &Dialer, host: &str, lookup: Lookup) -> Result<DnsAnswer> {
        let host = normalized_host(bare(host)).ok_or_else(|| failed(host, "name not encodable"))?;
        let key = (host.clone(), lookup);
        let (slot, stale) = {
            let mut cache = self.cache();
            let mut stale = None;
            if let Some(entry) = cache.get(&key).and_then(|slot| slot.get()) {
                if entry.expires > Instant::now() {
                    return entry.answer.clone();
                }
                if self.policy.serve_stale && matches!(lookup, Lookup::Addresses(_)) {
                    stale = entry.answer.as_ref().ok().cloned();
                }
                cache.remove(&key);
            }
            (cache.entry(key).or_default().clone(), stale)
        };
        let mut cancelled = self.invalidated.subscribe();
        let result = slot.get_or_init(|| async {
            let answer = self.policy.query(dialer, &host, lookup).await;
            let (answer, lifetime) = settle(lookup, answer, stale);
            let now = Instant::now();
            if !lifetime.is_zero() {
                self.compact(now);
            }
            Entry {
                answer,
                expires: now + lifetime,
            }
        });
        tokio::select! {
            biased;
            _ = cancelled.wait_for(|&invalid| invalid) => Err(failed(&host, "DNS network or policy changed")),
            entry = result => entry.answer.clone(),
        }
    }

    fn compact(&self, now: Instant) {
        let mut cache = self.cache();
        cache.retain(|_, slot| slot.get().is_none_or(|entry| entry.expires > now));
        let mut stored = cache.values().filter(|slot| slot.initialized()).count();
        while stored >= MAX_ENTRIES {
            let Some(coldest) = cache
                .iter()
                .filter_map(|(key, slot)| Some((slot.get()?.expires, key)))
                .min_by_key(|&(expires, _)| expires)
                .map(|(_, key)| key.clone())
            else {
                break;
            };
            cache.remove(&coldest);
            stored -= 1;
        }
    }
}

fn settle(
    lookup: Lookup,
    answer: Result<DnsAnswer>,
    stale: Option<DnsAnswer>,
) -> (Result<DnsAnswer>, Duration) {
    match (lookup, answer) {
        (Lookup::Addresses(_), Ok(answer)) => (Ok(answer), ADDRESS_LIFETIME),
        (Lookup::Addresses(_), Err(error)) => (stale.ok_or(error), Duration::ZERO),
        (Lookup::Ech, Ok(answer)) if answer.ech_config_list.is_some() => {
            let lifetime = Duration::from_secs(u64::from(answer.ttl))
                .clamp(ECH_MIN_LIFETIME, ECH_MAX_LIFETIME);
            (Ok(answer), lifetime)
        }
        (Lookup::Ech, Ok(answer)) => (Ok(answer), ECH_NEGATIVE_LIFETIME),
        (Lookup::Ech, Err(_)) => (
            Ok(DnsAnswer {
                addresses: Vec::new(),
                ech_config_list: None,
                ttl: 0,
            }),
            ECH_NEGATIVE_LIFETIME,
        ),
    }
}

#[derive(Debug)]
struct State {
    current: Arc<Generation>,
}

impl State {
    fn replace(&mut self, policy: DnsPolicy) {
        self.current.invalidated.send_replace(true);
        self.current = Arc::new(Generation::new(policy));
    }
}

#[derive(Clone, Debug)]
pub struct DnsResolver {
    dialer: Dialer,
    state: Arc<Mutex<State>>,
}

impl DnsResolver {
    pub fn new(dialer: Dialer, upstream: DnsUpstream) -> Self {
        Self::with_policy(dialer, DnsPolicy::new([upstream]))
    }

    pub fn for_proxies(dialer: Dialer, upstream: DnsUpstream) -> Self {
        let mut policy = DnsPolicy::new([upstream, DnsUpstream::System]);
        policy.serve_stale = true;
        Self::with_policy(dialer, policy)
    }

    pub fn with_policy(dialer: Dialer, policy: DnsPolicy) -> Self {
        Self {
            dialer,
            state: Arc::new(Mutex::new(State {
                current: Arc::new(Generation::new(policy)),
            })),
        }
    }

    pub fn with_hosts(self, hosts: DnsHosts) -> Self {
        let mut policy = self.policy();
        policy.hosts = hosts;
        Self::with_policy(self.dialer, policy)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn current(&self) -> Arc<Generation> {
        self.lock().current.clone()
    }

    pub fn policy(&self) -> DnsPolicy {
        self.current().policy.clone()
    }

    pub fn update_policy(&self, policy: DnsPolicy) -> bool {
        let policy = policy.normalized();
        let mut state = self.lock();
        if state.current.policy == policy {
            return false;
        }
        state.replace(policy);
        true
    }

    pub fn network_changed(&self) {
        let mut state = self.lock();
        let policy = state.current.policy.clone();
        state.replace(policy);
    }

    pub fn flush(&self) {
        let mut state = self.lock();
        state.current = Arc::new(Generation {
            policy: state.current.policy.clone(),
            cache: Mutex::default(),
            invalidated: state.current.invalidated.clone(),
        });
    }

    pub fn prewarm(&self, host: &str, family: DnsFamily) {
        let Ok(runtime) = Handle::try_current() else {
            return;
        };
        let current = self.current();
        if current.policy.local(host, family).is_some() || !current.is_cold(host, family) {
            return;
        }
        let dialer = self.dialer.clone();
        let host = host.to_owned();
        runtime.spawn(async move {
            let _ = current
                .lookup(&dialer, &host, Lookup::Addresses(family))
                .await;
        });
    }

    pub fn cached_ips(&self, host: &str, family: DnsFamily) -> Option<Vec<IpAddr>> {
        self.current().cached_ips(host, family)
    }

    pub async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
        self.resolve_family(host, DnsFamily::Both).await
    }

    pub async fn resolve_family(&self, host: &str, family: DnsFamily) -> Result<Vec<IpAddr>> {
        self.current().resolve(&self.dialer, host, family).await
    }

    pub async fn ech_config_list(&self, host: &str) -> Result<Option<Vec<u8>>> {
        Ok(self
            .current()
            .lookup(&self.dialer, host, Lookup::Ech)
            .await?
            .ech_config_list)
    }
}

impl Platform for DnsResolver {
    fn network_changed(&self) {
        self.dialer.network_changed();
        DnsResolver::network_changed(self);
    }

    fn protect(&self, socket: BorrowedFd<'_>) -> io::Result<()> {
        self.dialer.platform().protect(socket)
    }

    fn resolve<'a>(
        &'a self,
        host: &'a str,
        resolution: DialResolution,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>>> {
        match resolution {
            DialResolution::System => Box::pin(self.dialer.addresses(host, DialResolution::System)),
            DialResolution::Proxies | DialResolution::LocalRequests => Box::pin(self.resolve(host)),
        }
    }

    fn verify_certificate_chain(
        &self,
        chain: &[Vec<u8>],
        server_name: &str,
    ) -> std::result::Result<(), String> {
        self.dialer
            .platform()
            .verify_certificate_chain(chain, server_name)
    }

    fn ech_config_list<'a>(&'a self, server_name: &'a str) -> BoxFuture<'a, Option<Vec<u8>>> {
        Box::pin(async move { self.ech_config_list(server_name).await.ok().flatten() })
    }
}
