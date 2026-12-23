//! Ordered routing rules: the first rule whose conditions all hold picks the outbound.
use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::sync::Arc;
use std::{fmt, io};

use anywhere_core::models::{ProxyConfiguration, ProxyEndpointCommand};
use anywhere_core::utilities::uuid::Uuid;
use anywhere_engine::{AddressLookup, Decision, Origin, Protocol, Request, Route, Router};
use regex_lite::Regex;
use serde::Deserialize;

use crate::geo::{self, DomainKind};

fn invalid(detail: impl fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, detail.to_string())
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
enum Strategy {
    #[default]
    AsIs,
    #[serde(rename = "IPIfNonMatch")]
    IpIfNonMatch,
    #[serde(rename = "IPOnDemand")]
    IpOnDemand,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct File {
    geosite: Option<PathBuf>,
    geoip: Option<PathBuf>,
    #[serde(default)]
    domain_strategy: Strategy,
    #[serde(default)]
    outbounds: BTreeMap<String, ProxyConfiguration>,
    #[serde(default)]
    rules: Vec<Entry>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Entry {
    name: String,
    outbound: String,
    network: Option<String>,
    inbound: Vec<Listener>,
    protocol: Vec<Sniffed>,
    source: Vec<String>,
    port: Option<String>,
    domain: Vec<String>,
    ip: Vec<String>,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Listener {
    Tproxy,
    Socks,
    Server,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Sniffed {
    Http,
    Tls,
    Quic,
    Bittorrent,
}

/// The literal text a pattern like `(^|\.)x[0-9]+\.com$` requires at the end, or nothing.
/// Lists hold hundreds of patterns, and comparing this first skips nearly all of them.
fn ending(pattern: &str) -> String {
    let mut depth = 0;
    let alternatives = pattern.bytes().any(|b| {
        depth += i32::from(b == b'(') - i32::from(b == b')');
        b == b'|' && depth <= 0
    });
    let Some(mut rest) = pattern.strip_suffix('$') else {
        return String::new();
    };
    let special = [r"\x", r"\u", r"\U", r"\p", r"\P", "(?"];
    if alternatives || special.iter().any(|s| pattern.contains(s)) {
        return String::new();
    }
    let mut literal = Vec::new();
    while let Some(b) = rest.bytes().next_back().filter(u8::is_ascii) {
        let escaped = rest[..rest.len() - 1].ends_with('\\');
        match b {
            b'.' if escaped => rest = &rest[..rest.len() - 2],
            b'a'..=b'z' | b'0'..=b'9' | b'-' if !escaped => rest = &rest[..rest.len() - 1],
            _ => break,
        }
        literal.push(b as char);
    }
    literal.iter().rev().collect()
}

/// Exact and suffix domains are kept as keyed 64-bit hashes: 8 bytes each instead of a
/// trie, which matters for lists of 100,000 entries on a router.
#[derive(Default)]
struct Domains {
    hasher: RandomState,
    full: Vec<u64>,
    suffix: Vec<u64>,
    keywords: Vec<Box<str>>,
    regexes: Vec<(Box<str>, Regex)>,
}

impl Domains {
    fn insert(&mut self, kind: DomainKind, value: &str) -> io::Result<()> {
        let lower = value.trim_matches('.').to_ascii_lowercase();
        match kind {
            DomainKind::Full => self.full.push(self.hasher.hash_one(lower.as_bytes())),
            DomainKind::Suffix => self.suffix.push(self.hasher.hash_one(lower.as_bytes())),
            DomainKind::Keyword => self.keywords.push(value.to_ascii_lowercase().into()),
            DomainKind::Regex => {
                let regex = Regex::new(value).map_err(|e| invalid(format!("{value}: {e}")))?;
                self.regexes.push((ending(value).into(), regex));
            }
        }
        Ok(())
    }

    fn finish(&mut self) {
        for hashes in [&mut self.full, &mut self.suffix] {
            hashes.sort_unstable();
            hashes.dedup();
            hashes.shrink_to_fit();
        }
    }

    fn contains(&self, host: &str) -> bool {
        let has = |hashes: &[u64], name: &str| {
            !hashes.is_empty()
                && hashes
                    .binary_search(&self.hasher.hash_one(name.as_bytes()))
                    .is_ok()
        };
        let suffixes = std::iter::successors(Some(host), |name| {
            name.split_once('.').map(|(_, parent)| parent)
        });
        has(&self.full, host)
            || (!self.suffix.is_empty() && { suffixes }.any(|name| has(&self.suffix, name)))
            || self.keywords.iter().any(|word| host.contains(&**word))
            || self
                .regexes
                .iter()
                .any(|(ending, regex)| host.ends_with(&**ending) && regex.is_match(host))
    }
}

#[derive(Default)]
struct Ranges {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

fn merge<T: Copy + Ord>(ranges: &mut Vec<(T, T)>) {
    ranges.sort_unstable();
    ranges.dedup_by(|next, kept| {
        let overlaps = next.0 <= kept.1;
        if overlaps {
            kept.1 = kept.1.max(next.1);
        }
        overlaps
    });
    ranges.shrink_to_fit();
}

fn within<T: Copy + Ord>(ranges: &[(T, T)], value: T) -> bool {
    let index = ranges.partition_point(|range| range.0 <= value);
    index > 0 && ranges[index - 1].1 >= value
}

impl Ranges {
    fn insert(&mut self, address: IpAddr, prefix: u32) -> bool {
        match address {
            IpAddr::V4(ip) if prefix <= 32 => {
                let host = u32::MAX.checked_shr(prefix).unwrap_or(0);
                self.v4.push((ip.to_bits() & !host, ip.to_bits() | host));
            }
            IpAddr::V6(ip) if prefix <= 128 => {
                let host = u128::MAX.checked_shr(prefix).unwrap_or(0);
                self.v6.push((ip.to_bits() & !host, ip.to_bits() | host));
            }
            _ => return false,
        }
        true
    }

    fn parse(&mut self, value: &str) -> io::Result<()> {
        let bad = || invalid(format!("invalid address {value}"));
        if let Some((first, last)) = value.split_once('-') {
            match (first.trim().parse(), last.trim().parse()) {
                (Ok(IpAddr::V4(a)), Ok(IpAddr::V4(b))) if a <= b => {
                    self.v4.push((a.to_bits(), b.to_bits()));
                }
                (Ok(IpAddr::V6(a)), Ok(IpAddr::V6(b))) if a <= b => {
                    self.v6.push((a.to_bits(), b.to_bits()));
                }
                _ => return Err(bad()),
            }
            return Ok(());
        }
        let (address, prefix) = match value.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix.parse().map_err(|_| bad())?)),
            None => (value, None),
        };
        let address: IpAddr = address.parse().map_err(|_| bad())?;
        let width = if address.is_ipv4() { 32 } else { 128 };
        self.insert(address, prefix.unwrap_or(width))
            .then_some(())
            .ok_or_else(bad)
    }

    fn contains(&self, address: IpAddr) -> bool {
        match address {
            IpAddr::V4(ip) => within(&self.v4, Ipv4Addr::to_bits(ip)),
            IpAddr::V6(ip) => within(&self.v6, Ipv6Addr::to_bits(ip)),
        }
    }
}

/// `geoip:!cn` matches every address outside the category.
#[derive(Default)]
struct Addresses {
    any: Ranges,
    outside: Vec<Ranges>,
}

impl Addresses {
    fn contains(&self, address: IpAddr) -> bool {
        self.any.contains(address) || self.outside.iter().any(|set| !set.contains(address))
    }

    fn finish(&mut self) {
        for set in std::iter::once(&mut self.any).chain(&mut self.outside) {
            merge(&mut set.v4);
            merge(&mut set.v6);
        }
    }
}

struct Rule {
    name: Arc<str>,
    outbound: Route,
    tcp: bool,
    udp: bool,
    inbound: Vec<Listener>,
    protocol: Vec<Sniffed>,
    source: Option<Addresses>,
    port: Vec<RangeInclusive<u16>>,
    domain: Option<Domains>,
    ip: Option<Addresses>,
}

impl Rule {
    fn matches(&self, request: &Request<'_>, domain: Option<&str>) -> bool {
        let flow = &request.flow;
        let port = flow.destination.port();
        (match flow.command {
            ProxyEndpointCommand::Tcp => self.tcp,
            ProxyEndpointCommand::Udp => self.udp,
        }) && (self.port.is_empty() || self.port.iter().any(|range| range.contains(&port)))
            && (self.inbound.is_empty()
                || self.inbound.iter().any(|listener| {
                    request.origin
                        == match listener {
                            Listener::Tproxy => Origin::Transparent,
                            Listener::Socks => Origin::Socks,
                            Listener::Server => Origin::Server,
                        }
                }))
            && (self.protocol.is_empty()
                || self.protocol.iter().any(|sniffed| {
                    request.protocol
                        == match sniffed {
                            Sniffed::Http => Protocol::Http,
                            Sniffed::Tls => Protocol::Tls,
                            Sniffed::Quic => Protocol::Quic,
                            Sniffed::Bittorrent => Protocol::BitTorrent,
                        }
                }))
            && self
                .source
                .as_ref()
                .is_none_or(|set| set.contains(flow.source.ip().to_canonical()))
            && ((self.domain.is_none() && self.ip.is_none())
                || self
                    .ip
                    .as_ref()
                    .zip(request.address)
                    .is_some_and(|(set, ip)| set.contains(ip.to_canonical()))
                || self
                    .domain
                    .as_ref()
                    .zip(domain)
                    .is_some_and(|(set, host)| set.contains(host)))
    }
}

#[derive(Clone, Copy)]
enum Set {
    Source,
    Ip,
}

#[derive(Default)]
struct Wanted {
    sites: HashMap<String, Vec<(usize, Vec<String>)>>,
    addresses: HashMap<String, Vec<(usize, Set, Option<usize>)>>,
}

fn addresses(
    values: &[String],
    rule: usize,
    kind: Set,
    wanted: &mut Wanted,
) -> io::Result<Option<Addresses>> {
    let mut set = Addresses::default();
    for value in values {
        if let Some(category) = value.strip_prefix("geoip:") {
            let (name, slot) = match category.strip_prefix('!') {
                Some(name) => {
                    set.outside.push(Ranges::default());
                    (name, Some(set.outside.len() - 1))
                }
                None => (category, None),
            };
            wanted
                .addresses
                .entry(name.to_lowercase())
                .or_default()
                .push((rule, kind, slot));
        } else {
            set.any.parse(value)?;
        }
    }
    Ok((!values.is_empty()).then_some(set))
}

fn networks(value: &str) -> io::Result<(bool, bool)> {
    let (mut tcp, mut udp) = (false, false);
    for name in value.split(',') {
        match name.trim() {
            "tcp" => tcp = true,
            "udp" => udp = true,
            name => return Err(invalid(format!("unknown network {name:?}"))),
        }
    }
    Ok((tcp, udp))
}

fn ports(value: &str) -> io::Result<Vec<RangeInclusive<u16>>> {
    value
        .split(',')
        .map(str::trim)
        .map(|part| {
            let (first, last) = part.split_once(['-', ':']).unwrap_or((part, part));
            match (first.trim().parse(), last.trim().parse()) {
                (Ok(first), Ok(last)) if first <= last => Ok(first..=last),
                _ => Err(invalid(format!("invalid port {part}"))),
            }
        })
        .collect()
}

pub struct RuleList {
    rules: Vec<Rule>,
    default: Route,
    lookup: AddressLookup,
    sniffs: bool,
}

impl fmt::Debug for RuleList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuleList")
            .field("rules", &self.rules.len())
            .finish_non_exhaustive()
    }
}

impl RuleList {
    pub fn from_json(json: &str, default: Route) -> io::Result<Self> {
        let file: File = serde_json::from_str(json).map_err(invalid)?;
        let outbounds: HashMap<_, _> = file
            .outbounds
            .into_iter()
            .map(|(tag, mut proxy)| {
                // A stable identity keeps sessions and statistics across reloads.
                proxy.id = Uuid::name_based(Uuid::from_bytes([0; 16]), &tag);
                (tag, Route::Proxy(Arc::new(proxy)))
            })
            .collect();
        for reserved in ["direct", "block", "default"] {
            if outbounds.contains_key(reserved) {
                return Err(invalid(format!("outbound {reserved:?} is built in")));
            }
        }
        let mut wanted = Wanted::default();
        let mut rules = Vec::with_capacity(file.rules.len());
        for (index, entry) in file.rules.into_iter().enumerate() {
            let context = |e: io::Error| invalid(format!("rule {}: {e}", entry.name));
            let outbound = match entry.outbound.as_str() {
                "direct" => Route::Direct,
                "block" => Route::Reject,
                "default" => default.clone(),
                tag => outbounds
                    .get(tag)
                    .cloned()
                    .ok_or_else(|| context(invalid(format!("unknown outbound {tag:?}"))))?,
            };
            let network = entry.network.as_deref().unwrap_or("tcp,udp");
            let (tcp, udp) = networks(network).map_err(context)?;
            let mut domains = Domains::default();
            for value in &entry.domain {
                let (kind, value) = match value.split_once(':') {
                    Some(("geosite", category)) => {
                        let mut parts = category.split('@').map(str::to_lowercase);
                        let name = parts.next().unwrap_or_default();
                        wanted
                            .sites
                            .entry(name)
                            .or_default()
                            .push((index, parts.collect()));
                        continue;
                    }
                    Some(("domain", value)) => (DomainKind::Suffix, value),
                    Some(("full", value)) => (DomainKind::Full, value),
                    Some(("regexp", value)) => (DomainKind::Regex, value),
                    Some(("keyword", value)) => (DomainKind::Keyword, value),
                    Some((kind, _)) => {
                        return Err(context(invalid(format!("unsupported domain type {kind}"))));
                    }
                    None => (DomainKind::Keyword, value.as_str()),
                };
                if value.is_empty() {
                    return Err(context(invalid("empty domain")));
                }
                domains.insert(kind, value).map_err(context)?;
            }
            rules.push(Rule {
                name: entry.name.as_str().into(),
                outbound,
                tcp,
                udp,
                source: addresses(&entry.source, index, Set::Source, &mut wanted)
                    .map_err(context)?,
                ip: addresses(&entry.ip, index, Set::Ip, &mut wanted).map_err(context)?,
                port: entry
                    .port
                    .as_deref()
                    .map(ports)
                    .transpose()
                    .map_err(context)?
                    .unwrap_or_default(),
                domain: (!entry.domain.is_empty()).then_some(domains),
                inbound: entry.inbound,
                protocol: entry.protocol,
            });
        }
        let missing = |name| invalid(format!("{name} rules need the {name} file path"));
        if !wanted.sites.is_empty() {
            let path = file.geosite.ok_or_else(|| missing("geosite"))?;
            geo::sites(&path, &wanted.sites, |targets, kind, value, attributes| {
                for (index, required) in targets {
                    if required.iter().all(|a| attributes.contains(&a.as_str()))
                        && let Some(domains) = &mut rules[*index].domain
                    {
                        domains.insert(kind, value)?;
                    }
                }
                Ok(())
            })?;
        }
        if !wanted.addresses.is_empty() {
            let path = file.geoip.ok_or_else(|| missing("geoip"))?;
            geo::addresses(&path, &wanted.addresses, |targets, address, prefix| {
                for &(index, kind, slot) in targets {
                    let rule = &mut rules[index];
                    let set = match kind {
                        Set::Source => &mut rule.source,
                        Set::Ip => &mut rule.ip,
                    };
                    if let Some(set) = set {
                        let ranges = match slot {
                            Some(slot) => &mut set.outside[slot],
                            None => &mut set.any,
                        };
                        ranges.insert(address, prefix);
                    }
                }
            })?;
        }
        for rule in &mut rules {
            if let Some(domains) = &mut rule.domain {
                domains.finish();
            }
            for set in [&mut rule.source, &mut rule.ip].into_iter().flatten() {
                set.finish();
            }
        }
        Ok(Self {
            sniffs: rules
                .iter()
                .any(|rule| rule.domain.is_some() || !rule.protocol.is_empty()),
            lookup: match file.domain_strategy {
                _ if rules.iter().all(|rule| rule.ip.is_none()) => AddressLookup::Never,
                Strategy::AsIs => AddressLookup::Never,
                Strategy::IpIfNonMatch => AddressLookup::Unmatched,
                Strategy::IpOnDemand => AddressLookup::Always,
            },
            rules,
            default,
        })
    }

    /// Whether any rule depends on what the first packets contain.
    pub fn sniffs(&self) -> bool {
        self.sniffs
    }
}

impl Router for RuleList {
    fn default_decision(&self) -> Decision {
        Decision::new(self.default.clone())
    }

    fn ordered(&self) -> Option<AddressLookup> {
        Some(self.lookup)
    }

    fn select(&self, request: &Request<'_>) -> Option<Decision> {
        let domain = request
            .domain
            .map(|host| host.trim_end_matches('.').to_ascii_lowercase());
        let rule = self
            .rules
            .iter()
            .find(|rule| rule.matches(request, domain.as_deref()))?;
        Some(Decision {
            route: rule.outbound.clone(),
            rule_set: Some(rule.name.clone()),
        })
    }

    fn default_proxy_id(&self) -> Option<Uuid> {
        self.default.default_proxy_id()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anywhere_engine::Flow;

    fn field(tag: u8, bytes: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let mut len = bytes.len();
        while len >= 0x80 {
            out.push(len as u8 | 0x80);
            len >>= 7;
        }
        out.push(len as u8);
        out.extend_from_slice(bytes);
        out
    }

    fn site(kind: u8, value: &str, attribute: Option<&str>) -> Vec<u8> {
        let mut body = if kind == 0 { vec![] } else { vec![8, kind] };
        body.extend(field(0x12, value.as_bytes()));
        if let Some(key) = attribute {
            let mut inner = field(0x0a, key.as_bytes());
            inner.extend([0x10, 1]);
            body.extend(field(0x1a, &inner));
        }
        field(0x12, &body)
    }

    fn category(name: &str, items: &[Vec<u8>]) -> Vec<u8> {
        let mut body = field(0x0a, name.as_bytes());
        body.extend(items.concat());
        field(0x0a, &body)
    }

    struct Files(PathBuf);

    impl Files {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("anywhere-rules-{}", Uuid::random()));
            std::fs::create_dir_all(&dir).unwrap();
            let filler: Vec<_> = (0..200)
                .map(|i| site(2, &format!("{i}.skip"), None))
                .collect();
            let sites = [
                category("SKIPPED", &filler),
                category(
                    "GAMES",
                    &[
                        site(2, "steam.example", Some("cn")),
                        site(3, "exact.example", None),
                        site(0, "keyword", None),
                        site(1, r"^cdn\d+\.example$", None),
                    ],
                ),
                category("TAIL", &filler),
            ];
            std::fs::write(dir.join("site"), sites.concat()).unwrap();
            let v4 = field(
                0x12,
                &[field(0x0a, &[203, 0, 113, 0]), vec![0x10, 24]].concat(),
            );
            let v6 = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            let v6 = field(0x12, &[field(0x0a, &v6), vec![0x10, 32]].concat());
            std::fs::write(dir.join("ip"), category("CN", &[v4, v6])).unwrap();
            Self(dir)
        }

        fn load(&self, strategy: &str, rules: &str) -> io::Result<RuleList> {
            let dir = self.0.display();
            RuleList::from_json(
                &format!(
                    r#"{{"geosite":"{dir}/site","geoip":"{dir}/ip","domainStrategy":"{strategy}",
                    "outbounds":{{"jp":{{"serverAddress":"192.0.2.1","serverPort":1,"outbound":{{"protocol":"shadowsocks","shadowsocks":{{"password":"x","method":"aes-128-gcm"}}}}}}}},
                    "rules":[{rules}]}}"#
                ),
                Route::Direct,
            )
        }
    }

    impl Drop for Files {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn pick(
        list: &RuleList,
        network: ProxyEndpointCommand,
        source: &str,
        destination: &str,
        domain: Option<&str>,
        protocol: Protocol,
        origin: Origin,
    ) -> Option<String> {
        let destination: std::net::SocketAddr = destination.parse().unwrap();
        list.select(&Request {
            flow: Flow {
                command: network,
                source: source.parse().unwrap(),
                destination,
            },
            origin,
            protocol,
            domain,
            address: (!destination.ip().is_unspecified()).then_some(destination.ip()),
        })
        .map(|decision| decision.rule_set.unwrap().to_string())
    }

    fn tcp(list: &RuleList, destination: &str, domain: Option<&str>) -> Option<String> {
        pick(
            list,
            ProxyEndpointCommand::Tcp,
            "192.168.1.9:4000",
            destination,
            domain,
            Protocol::Tls,
            Origin::Transparent,
        )
    }

    #[test]
    fn domains_follow_xray_semantics() {
        let files = Files::new();
        let list = files
            .load(
                "AsIs",
                r#"{"name":"cn","outbound":"direct","domain":["geosite:games@cn"]},
                {"name":"games","outbound":"jp","domain":["geosite:GAMES"]},
                {"name":"own","outbound":"jp","domain":["domain:Own.test","full:one.test","regexp:^r[0-9]+\\.x$","plain"]}"#,
            )
            .unwrap();
        for (host, expected) in [
            ("steam.example", Some("cn")),
            ("a.b.steam.example.", Some("cn")),
            ("notsteam.example", None),
            ("exact.example", Some("games")),
            ("www.exact.example", None),
            ("my-keyword-host.net", Some("games")),
            ("CDN42.example", Some("games")),
            ("own.test", Some("own")),
            ("deep.OWN.test", Some("own")),
            ("a.one.test", None),
            ("r12.x", Some("own")),
            ("plan.net", None),
            ("explain.net", Some("own")),
            ("199.skip", None),
        ] {
            assert_eq!(
                tcp(&list, "198.51.100.1:443", Some(host)).as_deref(),
                expected,
                "{host}"
            );
        }
        assert_eq!(tcp(&list, "198.51.100.1:443", None), None);
        assert!(list.sniffs() && list.lookup == AddressLookup::Never);
    }

    #[test]
    fn addresses_ports_sources_and_order() {
        let files = Files::new();
        let list = files
            .load(
                "IPIfNonMatch",
                r#"{"name":"src","outbound":"block","source":["192.168.1.8/32","192.168.1.20-192.168.1.30"]},
                {"name":"udp","outbound":"jp","network":"udp","port":"53,1000-2000"},
                {"name":"bt","outbound":"direct","protocol":["bittorrent"]},
                {"name":"socks","outbound":"jp","inbound":["socks"],"port":"81"},
                {"name":"cn","outbound":"direct","ip":["geoip:cn","10.0.0.0/8","2001:db9::1"]},
                {"name":"abroad","outbound":"jp","ip":["geoip:!cn"],"port":"443"}"#,
            )
            .unwrap();
        let go = |network, source: &str, destination: &str, protocol, origin| {
            pick(&list, network, source, destination, None, protocol, origin)
        };
        use ProxyEndpointCommand::{Tcp, Udp};
        let lan = "192.168.1.9:4000";
        for (network, source, destination, protocol, origin, expected) in [
            (
                Tcp,
                "192.168.1.8:1",
                "10.1.1.1:1",
                Protocol::Tls,
                Origin::Transparent,
                Some("src"),
            ),
            (
                Tcp,
                "[::ffff:192.168.1.25]:1",
                "10.1.1.1:1",
                Protocol::Tls,
                Origin::Transparent,
                Some("src"),
            ),
            (
                Tcp,
                "192.168.1.31:1",
                "10.1.1.1:1",
                Protocol::Tls,
                Origin::Transparent,
                Some("cn"),
            ),
            (
                Udp,
                lan,
                "198.51.100.1:1500",
                Protocol::Udp,
                Origin::Transparent,
                Some("udp"),
            ),
            (
                Tcp,
                lan,
                "198.51.100.1:1500",
                Protocol::Tcp,
                Origin::Transparent,
                None,
            ),
            (
                Tcp,
                lan,
                "198.51.100.1:1500",
                Protocol::BitTorrent,
                Origin::Transparent,
                Some("bt"),
            ),
            (
                Tcp,
                lan,
                "198.51.100.1:81",
                Protocol::Tcp,
                Origin::Socks,
                Some("socks"),
            ),
            (
                Tcp,
                lan,
                "198.51.100.1:81",
                Protocol::Tcp,
                Origin::Transparent,
                None,
            ),
            (
                Tcp,
                lan,
                "203.0.113.255:80",
                Protocol::Tcp,
                Origin::Transparent,
                Some("cn"),
            ),
            (
                Tcp,
                lan,
                "[2001:db8:ffff::1]:80",
                Protocol::Tcp,
                Origin::Transparent,
                Some("cn"),
            ),
            (
                Tcp,
                lan,
                "[2001:db9::1]:80",
                Protocol::Tcp,
                Origin::Transparent,
                Some("cn"),
            ),
            (
                Tcp,
                lan,
                "203.0.114.0:443",
                Protocol::Tcp,
                Origin::Transparent,
                Some("abroad"),
            ),
            (
                Tcp,
                lan,
                "[2001:db9::2]:443",
                Protocol::Tcp,
                Origin::Transparent,
                Some("abroad"),
            ),
            // An unresolved domain has no address, so no address rule may claim it.
            (Tcp, lan, "0.0.0.0:443", Protocol::Tcp, Origin::Socks, None),
        ] {
            assert_eq!(
                go(network, source, destination, protocol, origin).as_deref(),
                expected,
                "{destination}"
            );
        }
        assert_eq!(list.lookup, AddressLookup::Unmatched);
    }

    #[test]
    fn regex_endings_are_literal() {
        for (pattern, expected) in [
            (r"(^|\.)13mei[5-7]\.buzz$", ".buzz"),
            (
                r"^r+(---|\.)sn-(2x3|j5o)\w{5}\.xn--ngstr-lra8j\.com$",
                ".xn--ngstr-lra8j.com",
            ),
            (r".+\.(biz|com)$", ""),
            (r"^a\.com$|b", ""),
            (r"a\.com$|b\.net$", ""),
            (r"x\d$", ""),
            (r"x\dcom$", "com"),
            (r"a.com$", "com"),
            (r"\x63om$", ""),
            (r"[a-z]$", ""),
            (r"\.com", ""),
            (r"^café$", ""),
            (r"^é\.com$", ".com"),
        ] {
            assert_eq!(ending(pattern), expected, "{pattern}");
        }
    }

    #[test]
    fn mistakes_are_refused() {
        let files = Files::new();
        for (rule, message) in [
            (r#"{"name":"a","outbound":"us"}"#, "unknown outbound"),
            (
                r#"{"name":"a","outbound":"jp","domain":["geosite:none"]}"#,
                "none",
            ),
            (
                r#"{"name":"a","outbound":"jp","domain":["geosite:tail","geosite:lost"]}"#,
                "no category lost",
            ),
            (
                r#"{"name":"a","outbound":"jp","ip":["10.0.0.0/33"]}"#,
                "10.0.0.0/33",
            ),
            (r#"{"name":"a","outbound":"jp","port":"9-1"}"#, "9-1"),
            (
                r#"{"name":"a","outbound":"jp","domain":["rule-set:x"]}"#,
                "rule-set",
            ),
            (r#"{"name":"a","outbound":"jp","domain":["regexp:("]}"#, "("),
            (r#"{"name":"a","outbound":"jp","colour":1}"#, "colour"),
            (r#"{"name":"a","outbound":"jp","network":"tcp,upd"}"#, "upd"),
            (r#"{"name":"a","outbound":"jp","port":" "}"#, "invalid port"),
        ] {
            let error = files.load("AsIs", rule).unwrap_err().to_string();
            assert!(error.contains(message), "{error}");
        }
    }

    // GEO_DIR=/path cargo test -p anywhere-platform --release real_files -- --ignored --nocapture
    #[test]
    #[ignore = "needs real geosite.dat and geoip.dat"]
    fn real_files() {
        let dir = std::env::var("GEO_DIR").unwrap();
        let started = std::time::Instant::now();
        let list = RuleList::from_json(
            &format!(
                r#"{{"geosite":"{dir}/geosite.dat","geoip":"{dir}/geoip.dat","rules":[
                {{"name":"DirectGame","outbound":"direct","domain":["geosite:category-games@cn"]}},
                {{"name":"AIGC","outbound":"block","domain":["geosite:category-ai-!cn","geosite:apple-intelligence"]}},
                {{"name":"Streaming","outbound":"block","domain":["geosite:netflix","geosite:disney"]}},
                {{"name":"Proxy","outbound":"block","domain":["geosite:geolocation-!cn"]}},
                {{"name":"Direct","outbound":"direct","domain":["geosite:cn"]}},
                {{"name":"DirectIP","outbound":"direct","ip":["geoip:cn","geoip:private"]}}]}}"#
            ),
            Route::Reject,
        )
        .unwrap();
        println!("loaded in {:?}", started.elapsed());
        let started = std::time::Instant::now();
        for _ in 0..1000 {
            tcp(
                &list,
                "8.8.8.8:443",
                Some("a.long.unmatched.example-host.invalid"),
            );
        }
        println!("miss costs {:?}", started.elapsed() / 1000);
        for (host, ip, expected) in [
            ("chatgpt.com", "8.8.8.8", Some("AIGC")),
            ("www.netflix.com", "8.8.8.8", Some("Streaming")),
            ("www.google.com", "8.8.8.8", Some("Proxy")),
            ("www.baidu.com", "8.8.8.8", Some("Direct")),
            ("unknown.invalid", "114.114.114.114", Some("DirectIP")),
            ("unknown.invalid", "8.8.8.8", None),
        ] {
            assert_eq!(
                tcp(&list, &format!("{ip}:443"), Some(host)).as_deref(),
                expected,
                "{host}"
            );
        }
    }
}
