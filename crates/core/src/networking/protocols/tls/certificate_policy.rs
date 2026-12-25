use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use boring::asn1::Asn1Time;
use boring::stack::Stack;
use boring::x509::store::{X509Store, X509StoreBuilder};
use boring::x509::{X509, X509StoreContext};

use crate::crypto::digest::{HashAlgorithm, constant_time_eq, digest};
use crate::networking::transport::Platform;
use crate::utilities::hex;

const VERIFIED_CHAIN_TTL: Duration = Duration::from_secs(10 * 60);
const MAX_VERIFIED_CHAINS: usize = 256;

#[derive(Clone, PartialEq, Eq, Hash)]
struct VerifiedChainKey {
    server_name: String,
    digest: Vec<u8>,
}

#[derive(Clone, Copy)]
struct VerifiedChain {
    cached_at: Instant,
    expires_at: Instant,
}

#[derive(Default)]
pub struct CertificatePolicy {
    allow_insecure: AtomicBool,
    revision: AtomicU64,
    trusted_fingerprints: Mutex<Vec<String>>,
    verified_chains: Mutex<HashMap<VerifiedChainKey, VerifiedChain>>,
}

impl std::fmt::Debug for CertificatePolicy {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CertificatePolicy")
            .field("allow_insecure", &self.allow_insecure())
            .field("trusted_fingerprints", &self.trusted_fingerprints().len())
            .finish()
    }
}

impl CertificatePolicy {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn allow_insecure(&self) -> bool {
        self.allow_insecure.load(Ordering::SeqCst)
    }

    pub(crate) fn revision(&self) -> u64 {
        self.revision.load(Ordering::SeqCst)
    }

    pub fn trusted_fingerprints(&self) -> Vec<String> {
        self.trusted_fingerprints
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn apply(&self, allow_insecure: bool, fingerprints: Vec<String>) {
        self.set_allow_insecure(allow_insecure);
        self.set_trusted_fingerprints(fingerprints);
    }

    pub fn set_allow_insecure(&self, value: bool) {
        if self.allow_insecure.swap(value, Ordering::SeqCst) != value {
            self.clear_verified_chains();
        }
    }

    pub fn set_trusted_fingerprints(&self, fingerprints: Vec<String>) {
        {
            let mut trusted = self
                .trusted_fingerprints
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if *trusted == fingerprints {
                return;
            }
            *trusted = fingerprints;
        }
        self.clear_verified_chains();
    }

    pub fn verify(
        &self,
        chain: &[Vec<u8>],
        server_name: &str,
        platform: &dyn Platform,
    ) -> Result<(), String> {
        if self.allow_insecure() {
            return Ok(());
        }
        let leaf_der = chain.first().ok_or("no server certificates received")?;
        if self.is_pinned(leaf_der) {
            return Ok(());
        }
        let key = VerifiedChainKey::new(chain, server_name);
        if self.is_recently_trusted(&key) {
            return Ok(());
        }
        let remaining = evaluate(chain, leaf_der, server_name, platform)?;
        self.remember_trusted(key, remaining);
        Ok(())
    }

    fn clear_verified_chains(&self) {
        self.revision.fetch_add(1, Ordering::SeqCst);
        self.verified_chains
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    fn is_pinned(&self, leaf_der: &[u8]) -> bool {
        let trusted = self
            .trusted_fingerprints
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if trusted.is_empty() {
            return false;
        }
        let candidate = hex::encode(&digest(HashAlgorithm::Sha256, &[leaf_der]));
        trusted.iter().fold(false, |matched, entry| {
            matched | constant_time_eq(candidate.as_bytes(), entry.as_bytes())
        })
    }

    fn is_recently_trusted(&self, key: &VerifiedChainKey) -> bool {
        let mut chains = self
            .verified_chains
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match chains.get(key) {
            Some(entry) if Instant::now() < entry.expires_at => true,
            Some(_) => {
                chains.remove(key);
                false
            }
            None => false,
        }
    }

    fn remember_trusted(&self, key: VerifiedChainKey, remaining: Duration) {
        let now = Instant::now();
        let mut chains = self
            .verified_chains
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        chains.insert(
            key,
            VerifiedChain {
                cached_at: now,
                expires_at: now + remaining.min(VERIFIED_CHAIN_TTL),
            },
        );
        if chains.len() <= MAX_VERIFIED_CHAINS {
            return;
        }
        chains.retain(|_, entry| entry.expires_at > now);
        while chains.len() > MAX_VERIFIED_CHAINS {
            let Some(oldest) = chains
                .iter()
                .min_by_key(|(_, entry)| entry.cached_at)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            chains.remove(&oldest);
        }
    }
}

impl VerifiedChainKey {
    fn new(chain: &[Vec<u8>], server_name: &str) -> Self {
        let mut parts: Vec<Vec<u8>> = Vec::with_capacity(chain.len() * 2);
        for certificate in chain {
            parts.push((certificate.len() as u32).to_be_bytes().to_vec());
            parts.push(certificate.clone());
        }
        let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        Self {
            server_name: server_name.to_lowercase(),
            digest: digest(HashAlgorithm::Sha256, &parts),
        }
    }
}

fn evaluate(
    chain: &[Vec<u8>],
    leaf_der: &[u8],
    server_name: &str,
    platform: &dyn Platform,
) -> Result<Duration, String> {
    let leaf = X509::from_der(leaf_der).map_err(|_| "Server certificate could not be read")?;
    let now = Asn1Time::days_from_now(0).map_err(|error| error.to_string())?;
    if leaf.not_before() > now {
        return Err("Certificate is not yet valid".into());
    }
    let mut remaining = Duration::MAX;
    for der in chain {
        let Ok(certificate) = X509::from_der(der) else {
            continue;
        };
        let left = now
            .diff(certificate.not_after())
            .map_err(|error| error.to_string())?;
        let seconds = i64::from(left.days) * 86_400 + i64::from(left.secs);
        remaining = remaining.min(Duration::from_secs(seconds.max(0).unsigned_abs()));
    }
    if leaf.not_after() < now {
        return Err("Certificate has expired".into());
    }
    platform.verify_certificate_chain(chain, server_name)?;
    verify_hostname(&leaf, server_name)?;
    Ok(remaining)
}

fn verify_hostname(certificate: &X509, server_name: &str) -> Result<(), String> {
    if server_name.is_empty() {
        return Ok(());
    }
    let address = server_name
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .ok();
    let mut saw_compatible_type = false;
    for name in certificate.subject_alt_names().iter().flatten() {
        match address {
            None => {
                if let Some(pattern) = name.dnsname() {
                    saw_compatible_type = true;
                    if matches_dns_name(server_name, pattern) {
                        return Ok(());
                    }
                }
            }
            Some(address) => {
                if let Some(octets) = name.ipaddress() {
                    saw_compatible_type = true;
                    let listed = match *octets {
                        [a, b, c, d] => Some(IpAddr::from([a, b, c, d])),
                        _ => <[u8; 16]>::try_from(octets).ok().map(IpAddr::from),
                    };
                    if listed == Some(address) {
                        return Ok(());
                    }
                }
            }
        }
    }
    Err(format!(
        "Certificate SAN does not match server name '{server_name}'{}",
        if saw_compatible_type {
            ""
        } else {
            " (no compatible SAN entries)"
        }
    ))
}

fn matches_dns_name(host: &str, pattern: &str) -> bool {
    let host = host.to_lowercase();
    let host = host.trim_end_matches('.');
    let pattern = pattern.to_lowercase();
    let pattern = pattern.trim_end_matches('.');
    if pattern == host {
        return true;
    }
    let Some(rest) = pattern.strip_prefix("*.") else {
        return false;
    };
    if !rest.contains('.') {
        return false;
    }
    host.split_once('.')
        .is_some_and(|(_, parent)| parent == rest)
}

fn system_store() -> Result<&'static X509Store, String> {
    static STORE: OnceLock<Result<X509Store, String>> = OnceLock::new();
    STORE
        .get_or_init(|| {
            let mut builder = X509StoreBuilder::new().map_err(|error| error.to_string())?;
            builder
                .set_default_paths()
                .map_err(|error| error.to_string())?;
            Ok(builder.build())
        })
        .as_ref()
        .map_err(Clone::clone)
}

pub fn verify_chain_against_system_roots(chain: &[Vec<u8>]) -> Result<(), String> {
    verify_chain_against_store(chain, system_store()?)
}

pub fn verify_chain_against_roots(chain: &[Vec<u8>], roots: &[Vec<u8>]) -> Result<(), String> {
    let mut builder = X509StoreBuilder::new().map_err(|error| error.to_string())?;
    for root in roots {
        let root = X509::from_der(root).map_err(|error| error.to_string())?;
        builder.add_cert(root).map_err(|error| error.to_string())?;
    }
    verify_chain_against_store(chain, &builder.build())
}

fn verify_chain_against_store(chain: &[Vec<u8>], store: &X509Store) -> Result<(), String> {
    let (leaf, rest) = chain
        .split_first()
        .ok_or("no server certificates received")?;
    let leaf = X509::from_der(leaf).map_err(|error| error.to_string())?;
    let mut intermediates = Stack::new().map_err(|error| error.to_string())?;
    for der in rest {
        if let Ok(certificate) = X509::from_der(der) {
            intermediates
                .push(certificate)
                .map_err(|error| error.to_string())?;
        }
    }
    let mut context = X509StoreContext::new().map_err(|error| error.to_string())?;
    let outcome = context
        .init(store, &leaf, &intermediates, |context| {
            let trusted = context.verify_cert()?;
            Ok((trusted, context.verify_result()))
        })
        .map_err(|error| error.to_string())?;
    match outcome {
        (true, _) => Ok(()),
        (false, result) => Err(result.map_or_else(
            |error| error.to_string(),
            |()| "certificate evaluation failed".into(),
        )),
    }
}
