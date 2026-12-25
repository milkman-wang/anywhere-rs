use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};

use tokio::time::timeout;

use super::upstream::QUERY_TIMEOUT;
use super::{
    DnsAnswer, DnsHosts, DnsUpstream, SyntheticAddressPool, TYPE_A, TYPE_AAAA, TYPE_HTTPS, bare,
};
use crate::networking::transport::{DialResolution, Dialer};
use crate::utilities::log_buffer;
use crate::{AnywhereError, DnsError, Error, LogScope, Result};

const MAX_BOOTSTRAP_SERVERS: usize = 3;

#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq)]
pub enum DnsFamily {
    Ipv4,
    Ipv6,
    #[default]
    Both,
}

impl DnsFamily {
    fn allows(self, address: IpAddr) -> bool {
        match self {
            Self::Ipv4 => address.is_ipv4(),
            Self::Ipv6 => address.is_ipv6(),
            Self::Both => true,
        }
    }
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub(super) enum Lookup {
    Addresses(DnsFamily),
    Ech,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DnsPolicy {
    pub upstreams: Vec<DnsUpstream>,
    pub bootstrap: Vec<SocketAddr>,
    pub hosts: DnsHosts,
    pub serve_stale: bool,
}

impl DnsPolicy {
    pub fn new(upstreams: impl IntoIterator<Item = DnsUpstream>) -> Self {
        Self {
            upstreams: upstreams.into_iter().collect(),
            ..Self::default()
        }
    }

    pub(super) fn normalized(mut self) -> Self {
        let mut seen = HashSet::new();
        self.upstreams.retain(|server| seen.insert(server.clone()));
        let mut unique = HashSet::new();
        self.bootstrap.retain(|server| unique.insert(*server));
        self.bootstrap.truncate(MAX_BOOTSTRAP_SERVERS);
        self
    }

    pub(super) fn local(&self, host: &str, family: DnsFamily) -> Option<Vec<IpAddr>> {
        if let Ok(ip) = bare(host).parse() {
            return Some(family.allows(ip).then_some(ip).into_iter().collect());
        }
        Some(
            self.hosts
                .addresses(host)?
                .iter()
                .copied()
                .filter(|ip| family.allows(*ip))
                .collect(),
        )
    }

    pub(super) async fn query(
        &self,
        dialer: &Dialer,
        host: &str,
        lookup: Lookup,
    ) -> Result<DnsAnswer> {
        let mut last = None;
        let mut empty = None;
        for upstream in &self.upstreams {
            let result = self.attempt(dialer, host, lookup, upstream).await;
            match result {
                Ok(answer) if lookup == Lookup::Ech && answer.ech_config_list.is_none() => {
                    empty = Some(answer)
                }
                Ok(answer) => return Ok(answer),
                Err(error) => last = Some(error),
            }
        }
        empty.ok_or_else(|| last.unwrap_or_else(|| no_addresses(host)))
    }

    async fn attempt(
        &self,
        dialer: &Dialer,
        host: &str,
        lookup: Lookup,
        upstream: &DnsUpstream,
    ) -> Result<DnsAnswer> {
        if upstream == &DnsUpstream::System {
            return self.system(dialer, host, lookup).await;
        }
        let result = self.attempt_upstream(dialer, host, lookup, upstream).await;
        if let Err(error) = &result
            && !matches!(
                error.root(),
                AnywhereError::Dns(DnsError::NoAddresses { .. })
            )
        {
            let subject = match lookup {
                Lookup::Addresses(_) => format!("{host} via {}", upstream.description()),
                Lookup::Ech => format!("{host} type {TYPE_HTTPS} via {}", upstream.description()),
            };
            log_buffer::report(LogScope::DNS, "", Some(subject), error);
        }
        result
    }

    async fn attempt_upstream(
        &self,
        dialer: &Dialer,
        host: &str,
        lookup: Lookup,
        upstream: &DnsUpstream,
    ) -> Result<DnsAnswer> {
        let endpoint = upstream.endpoint_name();
        let endpoints = if let Some(name) = endpoint.as_deref() {
            if name == host && matches!(lookup, Lookup::Addresses(_)) {
                return self.system(dialer, host, lookup).await;
            }
            if let Some(mapped) = self.hosts.addresses(name) {
                Some(mapped.to_vec())
            } else {
                Some(
                    self.system(dialer, name, Lookup::Addresses(DnsFamily::Both))
                        .await?
                        .addresses,
                )
            }
        } else {
            None
        };
        exchange(dialer, host, lookup, upstream, endpoints.as_deref()).await
    }

    async fn system(&self, dialer: &Dialer, host: &str, lookup: Lookup) -> Result<DnsAnswer> {
        if !self.bootstrap.is_empty() {
            let mut last = None;
            for &addr in &self.bootstrap {
                match exchange(dialer, host, lookup, &DnsUpstream::Udp(addr), None).await {
                    Ok(answer) => return Ok(answer),
                    Err(error) => last = Some(error),
                }
            }
            return Err(last.unwrap_or_else(|| no_addresses(host)));
        }
        let operation = async {
            match lookup {
                Lookup::Ech => Ok(DnsAnswer {
                    addresses: Vec::new(),
                    ttl: 0,
                    ech_config_list: dialer.ech_config_list(host).await,
                }),
                Lookup::Addresses(family) => {
                    let addresses = dialer.addresses(host, DialResolution::System).await?;
                    address_answer(host, family, addresses, 0)
                }
            }
        };
        timeout(QUERY_TIMEOUT.min(dialer.connect_timeout()), operation)
            .await
            .map_err(|_| AnywhereError::Dns(DnsError::TimedOut { host: host.into() }))?
    }
}

async fn exchange(
    dialer: &Dialer,
    host: &str,
    lookup: Lookup,
    upstream: &DnsUpstream,
    endpoints: Option<&[IpAddr]>,
) -> Result<DnsAnswer> {
    let query = |kind| upstream.query_at(dialer, host, kind, endpoints);
    let Lookup::Addresses(family) = lookup else {
        return query(TYPE_HTTPS).await;
    };
    let answer = match family {
        DnsFamily::Ipv4 => query(TYPE_A).await?,
        DnsFamily::Ipv6 => query(TYPE_AAAA).await?,
        DnsFamily::Both => match tokio::join!(query(TYPE_A), query(TYPE_AAAA)) {
            (Ok(mut v4), Ok(v6)) if !v4.addresses.is_empty() && !v6.addresses.is_empty() => {
                v4.addresses.extend(v6.addresses);
                v4.ttl = v4.ttl.min(v6.ttl);
                v4
            }
            (Ok(v4), _) if !v4.addresses.is_empty() => v4,
            (_, Ok(v6)) if !v6.addresses.is_empty() => v6,
            (Err(error), _) | (_, Err(error)) => return Err(error),
            _ => return Err(no_addresses(host)),
        },
    };
    address_answer(host, family, answer.addresses, answer.ttl)
}

pub async fn query_server(dialer: &Dialer, host: &str, server: SocketAddr) -> Result<Vec<IpAddr>> {
    let upstream = DnsUpstream::Udp(server);
    let lookup = Lookup::Addresses(DnsFamily::Both);
    let exchange = exchange(dialer, host, lookup, &upstream, None);
    let answer = timeout(QUERY_TIMEOUT.min(dialer.connect_timeout()), exchange)
        .await
        .map_err(|_| AnywhereError::Dns(DnsError::TimedOut { host: host.into() }))??;
    Ok(answer.addresses)
}

pub async fn query_server_ech(dialer: &Dialer, host: &str, server: SocketAddr) -> Option<Vec<u8>> {
    let upstream = DnsUpstream::Udp(server);
    let exchange = exchange(dialer, host, Lookup::Ech, &upstream, None);
    timeout(QUERY_TIMEOUT.min(dialer.connect_timeout()), exchange)
        .await
        .ok()?
        .ok()?
        .ech_config_list
}

pub(super) fn no_addresses(host: &str) -> Error {
    AnywhereError::Dns(DnsError::NoAddresses { host: host.into() }).into()
}

fn address_answer(
    host: &str,
    family: DnsFamily,
    mut addresses: Vec<IpAddr>,
    ttl: u32,
) -> Result<DnsAnswer> {
    let mut seen = HashSet::new();
    addresses.retain(|&ip| {
        family.allows(ip) && !SyntheticAddressPool::is_synthetic(ip) && seen.insert(ip)
    });
    if addresses.is_empty() {
        return Err(no_addresses(host));
    }
    addresses.sort_by_key(IpAddr::is_ipv6);
    Ok(DnsAnswer {
        addresses,
        ttl,
        ech_config_list: None,
    })
}
