use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rustix::fd::BorrowedFd;
use rustix::io::Errno;

use super::{BoxFuture, CONNECT_TIMEOUT, ConnectionAttempt};
use crate::networking::protocols::tls::{CertificatePolicy, verify_chain_against_system_roots};
use crate::{AnywhereError, DnsError, Result};

const MAX_DIAL_CANDIDATES: usize = 4;
const UNROUTABLE: [Errno; 5] = [
    Errno::NETUNREACH,
    Errno::HOSTUNREACH,
    Errno::NETDOWN,
    Errno::HOSTDOWN,
    Errno::ADDRNOTAVAIL,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DialResolution {
    System,
    Proxies,
    LocalRequests,
}

pub trait Platform: Send + Sync + 'static {
    fn network_changed(&self) {}

    fn protect(&self, _socket: BorrowedFd<'_>) -> io::Result<()> {
        Ok(())
    }

    fn resolve<'a>(
        &'a self,
        host: &'a str,
        resolution: DialResolution,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>>>;

    fn verify_certificate_chain(
        &self,
        chain: &[Vec<u8>],
        _server_name: &str,
    ) -> std::result::Result<(), String> {
        verify_chain_against_system_roots(chain)
    }

    fn ech_config_list<'a>(&'a self, _server_name: &'a str) -> BoxFuture<'a, Option<Vec<u8>>> {
        Box::pin(async { None })
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemPlatform;

impl Platform for SystemPlatform {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        _resolution: DialResolution,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>>> {
        Box::pin(async move {
            let found = tokio::net::lookup_host((host, 0)).await.map_err(|error| {
                AnywhereError::Dns(DnsError::ResolutionFailed {
                    host: Some(host.into()),
                    detail: Some(error.to_string()),
                })
            })?;
            Ok(found.map(|address| address.ip()).collect())
        })
    }
}

#[derive(Clone)]
pub struct Dialer {
    pub(crate) quic_sessions: Arc<crate::networking::protocols::quic::SessionCache>,
    attempt: Option<ConnectionAttempt>,
    platform: Arc<dyn Platform>,
    certificate_policy: Arc<CertificatePolicy>,
    connect_timeout: Duration,
}

impl Dialer {
    pub fn new(platform: impl Platform) -> Self {
        Self {
            quic_sessions: Arc::default(),
            attempt: None,
            platform: Arc::new(platform),
            certificate_policy: Arc::new(CertificatePolicy::new()),
            connect_timeout: CONNECT_TIMEOUT,
        }
    }

    pub fn system() -> Self {
        Self::new(SystemPlatform)
    }

    pub fn network_changed(&self) {
        self.platform.network_changed();
    }

    pub fn with_attempt(mut self, attempt: Option<ConnectionAttempt>) -> Self {
        self.attempt = attempt;
        self
    }

    pub fn attempt(&self) -> Option<&ConnectionAttempt> {
        self.attempt.as_ref()
    }

    pub fn with_connect_timeout(mut self, connect_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self
    }

    pub fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    pub fn certificate_policy(&self) -> &CertificatePolicy {
        &self.certificate_policy
    }

    pub fn verify_certificate_chain(
        &self,
        chain: &[Vec<u8>],
        server_name: &str,
    ) -> std::result::Result<(), String> {
        self.certificate_policy
            .verify(chain, server_name, self.platform.as_ref())
    }

    pub async fn ech_config_list(&self, server_name: &str) -> Option<Vec<u8>> {
        self.platform.ech_config_list(server_name).await
    }

    pub(crate) fn platform(&self) -> &dyn Platform {
        self.platform.as_ref()
    }

    pub(crate) fn protect(&self, socket: BorrowedFd<'_>, peer: IpAddr) -> io::Result<()> {
        // Linux uses this hook for SO_MARK, including local DNS forwarders.
        if !cfg!(target_os = "linux") && peer.is_loopback() {
            return Ok(());
        }
        self.platform.protect(socket)
    }

    pub async fn addresses(&self, host: &str, resolution: DialResolution) -> Result<Vec<IpAddr>> {
        let bare = strip_brackets(host);
        let mut addresses = match bare.parse::<IpAddr>() {
            Ok(address) => vec![address],
            Err(_) => self.platform.resolve(bare, resolution).await?,
        };
        if addresses.is_empty() {
            return Err(AnywhereError::Dns(DnsError::NoAddresses { host: bare.into() }).into());
        }
        addresses.sort_by_key(|address| address.is_ipv6());
        Ok(addresses)
    }

    pub(crate) async fn candidates(
        &self,
        host: &str,
        port: u16,
        resolution: DialResolution,
    ) -> Result<DialCandidates> {
        // Preserve the link-local scope before resolving to an IpAddr, which has no scope field.
        #[cfg(any(target_os = "linux", test))]
        if let Some((ip, zone)) = strip_brackets(host).rsplit_once('%')
            && let Ok(ip) = ip.parse::<std::net::Ipv6Addr>()
        {
            let scope = zone.parse::<u32>().ok();
            #[cfg(target_os = "linux")]
            let scope = scope.or_else(|| nix::net::if_::if_nametoindex(zone).ok());
            let scope = scope.filter(|&id| id != 0).ok_or_else(|| {
                AnywhereError::Dns(DnsError::ResolutionFailed {
                    host: Some(host.into()),
                    detail: Some("invalid IPv6 interface".into()),
                })
            })?;
            let address = std::net::SocketAddrV6::new(ip, port, 0, scope);
            return Ok(DialCandidates {
                pending: vec![SocketAddr::V6(address)].into_iter(),
                fallback: Vec::new(),
                served: 0,
            });
        }
        Ok(DialCandidates::new(
            self.addresses(host, resolution).await?,
            port,
        ))
    }
}

#[derive(Debug)]
pub(crate) struct DialCandidates {
    pending: std::vec::IntoIter<SocketAddr>,
    fallback: Vec<SocketAddr>,
    served: usize,
}

impl DialCandidates {
    pub(crate) fn new(addresses: impl IntoIterator<Item = IpAddr>, port: u16) -> Self {
        let (ipv4, ipv6): (Vec<_>, Vec<_>) = addresses.into_iter().partition(IpAddr::is_ipv4);
        let endpoints = |addresses: Vec<IpAddr>| -> Vec<SocketAddr> {
            addresses
                .into_iter()
                .take(MAX_DIAL_CANDIDATES)
                .map(|address| SocketAddr::new(address, port))
                .collect()
        };
        let (primary, fallback) = if ipv4.is_empty() {
            (ipv6, Vec::new())
        } else {
            (ipv4, ipv6)
        };
        Self {
            pending: endpoints(primary).into_iter(),
            fallback: endpoints(fallback),
            served: 0,
        }
    }

    pub(crate) fn has_next(&self) -> bool {
        !self.pending.as_slice().is_empty()
    }

    pub(crate) fn refused(&mut self, error: &io::Error) {
        if self.served == 1
            && !self.fallback.is_empty()
            && Errno::from_io_error(error).is_some_and(|code| UNROUTABLE.contains(&code))
        {
            self.pending = std::mem::take(&mut self.fallback).into_iter();
        }
    }
}

impl Iterator for DialCandidates {
    type Item = SocketAddr;

    fn next(&mut self) -> Option<SocketAddr> {
        let next = self.pending.next()?;
        self.served += 1;
        Some(next)
    }
}

impl fmt::Debug for Dialer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Dialer")
            .field("connect_timeout", &self.connect_timeout)
            .finish_non_exhaustive()
    }
}

pub(super) fn strip_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host)
}

// Keep the scope across QUIC path changes and DNS fallback from UDP to TCP.
pub(crate) fn socket_host(address: SocketAddr) -> String {
    #[cfg(any(target_os = "linux", test))]
    if let SocketAddr::V6(v6) = address
        && v6.scope_id() != 0
    {
        return format!("{}%{}", v6.ip(), v6.scope_id());
    }
    address.ip().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ipv6_candidates_preserve_scope_when_redialing() {
        let dialer = Dialer::system();
        for host in [
            "[fe80::abcd%7]",
            "fe80::abcd%7",
            "[2001:db8::1]",
            "2001:db8::1",
        ] {
            let mut candidates = dialer
                .candidates(host, 443, DialResolution::Proxies)
                .await
                .unwrap();
            let peer = candidates.next().unwrap();
            assert_eq!(socket_host(peer), strip_brackets(host));
            assert_eq!(peer.port(), 443);
            assert!(!candidates.has_next());
        }
    }
}
