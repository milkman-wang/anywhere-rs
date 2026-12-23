use std::ffi::OsString;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;
use std::{fs, io};

use anywhere_core::models::Outbound;
use anywhere_engine::TunnelConfig;
use anywhere_platform::TunnelProfile;
use tokio::time::{Instant, Interval, MissedTickBehavior, interval_at};

#[derive(Clone, Default)]
pub(super) struct Options {
    pub tun: Option<String>,
    pub tproxy: Option<SocketAddr>,
    pub vnet: bool,
    pub writers: Option<usize>,
    pub fwmark: Option<u32>,
    ipv6_mtu: Option<usize>,
    pub stats_file: Option<PathBuf>,
    stats_interval: Option<u32>,
    no_dns_intercept: bool,
    pub check: bool,
}

impl Options {
    pub fn parse(
        &mut self,
        option: &str,
        args: &mut impl Iterator<Item = OsString>,
    ) -> io::Result<bool> {
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{option} is invalid or repeated"),
            )
        };
        let mut value = || args.next().filter(|s| !s.is_empty()).ok_or_else(invalid);
        match option {
            "--vnet-hdr" if !self.vnet => self.vnet = true,
            "--tun-writers" if self.writers.is_none() => {
                self.writers = Some(
                    value()?
                        .to_str()
                        .and_then(|s| s.parse().ok())
                        .filter(|&n| n <= 4)
                        .ok_or_else(invalid)?,
                );
            }
            "--tproxy" if self.tproxy.is_none() => {
                let arg = value()?;
                self.tproxy = Some(
                    super::listener(
                        arg.to_str().ok_or_else(invalid)?,
                        std::net::Ipv6Addr::UNSPECIFIED.into(),
                    )
                    .ok_or_else(invalid)?,
                );
            }
            "--tun" if self.tun.is_none() => {
                let name = value()?.into_string().map_err(|_| invalid())?;
                if name.len() >= 16 || name.contains('/') {
                    return Err(invalid());
                }
                self.tun = Some(name);
            }
            "--fwmark" if self.fwmark.is_none() => {
                let raw = value()?;
                let s = raw.to_str().ok_or_else(invalid)?;
                self.fwmark = Some(
                    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                        Some(hex) => u32::from_str_radix(hex, 16),
                        None => s.parse(),
                    }
                    .map_err(|_| invalid())?,
                );
            }
            "--ipv6-mtu" if self.ipv6_mtu.is_none() => {
                self.ipv6_mtu = Some(
                    value()?
                        .to_str()
                        .and_then(|s| s.parse().ok())
                        .filter(|n| (1280..=65535).contains(n))
                        .ok_or_else(invalid)?,
                );
            }
            "--stats-file" if self.stats_file.is_none() => self.stats_file = Some(value()?.into()),
            "--stats-interval" if self.stats_interval.is_none() => {
                self.stats_interval = Some(
                    value()?
                        .to_str()
                        .and_then(|s| s.parse().ok())
                        .filter(|&n| n != 0)
                        .ok_or_else(invalid)?,
                );
            }
            "--no-dns-intercept" if !self.no_dns_intercept => self.no_dns_intercept = true,
            "--check" if !self.check => self.check = true,
            "--vnet-hdr" | "--tun-writers" | "--tun" | "--fwmark" | "--stats-file"
            | "--stats-interval" | "--no-dns-intercept" | "--ipv6-mtu" | "--check" => {
                return Err(invalid());
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    pub fn validate(&self, files: &super::Files) -> io::Result<()> {
        if self.tun.is_some() && files.stdin_tun {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "choose either --tun or --stdin-tun",
            ));
        }
        if !files.use_tun() && (self.vnet || self.writers.is_some()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN options require --tun or --stdin-tun with listeners",
            ));
        }
        if self.stats_interval.is_some() && self.stats_file.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--stats-interval requires --stats-file",
            ));
        }
        // Passwall may use anywhere.json for either a node or a snapshot.
        if let Some(stats) = &self.stats_file {
            let existing = stats.canonicalize().ok();
            for input in [
                &files.proxy,
                &files.settings,
                &files.network,
                &files.routing,
                &files.rules,
                &files.ss_server,
                &files.server,
            ]
            .into_iter()
            .flatten()
            {
                if stats == input
                    || existing
                        .as_ref()
                        .is_some_and(|dest| input.canonicalize().as_ref().ok() == Some(dest))
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "--stats-file cannot overwrite configuration file {}",
                            input.display()
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn configure(&self, mut config: TunnelConfig) -> TunnelConfig {
        // The TCP peer is on the LAN. The growth budget excludes baseline windows.
        config.stack.max_send_buffer = 4 * 1024 * 1024;
        config.stack.buffer_growth_budget = 32 * 1024 * 1024;
        config.stack.congestion_control = true;
        config.udp_buffer_budget = 16 * 1024 * 1024;
        config.stack.ipv6_mtu = self.ipv6_mtu.unwrap_or(1500);
        if self.no_dns_intercept {
            config.dns = None;
        }
        config
    }

    pub fn timer(&self) -> Option<Interval> {
        self.stats_file.as_ref()?;
        let period = Duration::from_secs(self.stats_interval.unwrap_or(5).into());
        let mut timer = interval_at(Instant::now() + period, period);
        timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
        Some(timer)
    }
}

pub(super) fn publish(path: &Path, snapshot: &serde_json::Value) -> io::Result<()> {
    let mut temp = path.as_os_str().to_owned();
    temp.push(format!(".{}.tmp", std::process::id()));
    let result = fs::write(&temp, format!("{snapshot}\n")).and_then(|()| fs::rename(&temp, path));
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

pub(super) fn summary(profile: &TunnelProfile) -> serde_json::Value {
    let Some(proxy) = &profile.proxy else {
        return serde_json::json!({"protocol":"direct", "server":null, "port":null, "transport":"TCP/UDP", "security":"none"});
    };
    let network = proxy.display_network_tag();
    let transport = match &proxy.outbound {
        Outbound::Hysteria(_) => "QUIC",
        Outbound::Socks5(_) => "TCP",
        _ => proxy
            .display_transport_layer_tag()
            .or(network.as_deref())
            .unwrap_or("TCP/UDP"),
    };
    let security = match &proxy.outbound {
        Outbound::Shadowsocks(ss) => &ss.method,
        _ => proxy.display_security_layer_tag().unwrap_or("none"),
    };
    serde_json::json!({
        "protocol": proxy.outbound_protocol(), "server": proxy.server_address,
        "port": proxy.server_port, "transport": transport, "security": security,
    })
}

fn fields(line: &str) -> impl Iterator<Item = &str> {
    line.split(['#', ';'])
        .next()
        .unwrap_or_default()
        .split_whitespace()
}

pub(super) fn hosts(text: &str, host: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|line| {
            let mut parts = fields(line);
            let ip = parts.next()?.parse().ok()?;
            parts
                .any(|name| name.eq_ignore_ascii_case(host.trim_end_matches('.')))
                .then_some(ip)
        })
        .collect()
}

pub(super) fn nameservers(text: &str) -> Vec<SocketAddr> {
    text.lines()
        .filter_map(|line| {
            let mut parts = fields(line);
            if parts.next()? != "nameserver" {
                return None;
            }
            let host = parts.next()?;
            if let Some((ip, zone)) = host.rsplit_once('%') {
                let scope = zone.parse::<u32>().ok();
                #[cfg(target_os = "linux")]
                let scope = scope.or_else(|| nix::net::if_::if_nametoindex(zone).ok());
                return Some(SocketAddr::V6(std::net::SocketAddrV6::new(
                    ip.parse().ok()?,
                    53,
                    0,
                    scope?,
                )));
            }
            Some(SocketAddr::new(host.parse().ok()?, 53))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::Files;
    use super::*;
    use anywhere_core::networking::{dns, routing};
    use anywhere_engine::Route;

    fn parse(args: &str) -> io::Result<Files> {
        Files::parse(args.split_whitespace().map(Into::into)).map(Option::unwrap)
    }

    #[test]
    fn linux_arguments_and_defaults() {
        let files = parse("--direct").unwrap();
        assert!(files.router.tun.is_none() && files.router.fwmark.is_none());
        assert!(files.router.timer().is_none());
        assert!(files.load().unwrap().1.dns.is_some());
        assert!(parse("--proxy anywhere.json --stats-file anywhere.json").is_err());
        for mark in ["0xff", "255", "0XFF"] {
            let files = parse(&format!(
                "--direct --tun psw-tun --vnet-hdr --tun-writers 2 --ipv6-mtu 1492 --fwmark {mark} --check"
            ))
            .unwrap();
            assert_eq!(files.router.tun.as_deref(), Some("psw-tun"));
            assert!(files.router.vnet && files.router.writers == Some(2));
            assert_eq!(files.router.fwmark, Some(255));
            assert!(files.router.check);
            assert_eq!(files.load().unwrap().1.stack.ipv6_mtu, 1492);
            assert_eq!(summary(&files.load().unwrap().0)["protocol"], "direct");
        }
        for args in [
            "--tun",
            "--tun 1234567890123456",
            "--tun a --tun b",
            "--fwmark -1",
            "--fwmark 0x100000000",
            "--fwmark 0x",
            "--stats-interval 1",
            "--ipv6-mtu 1279",
            "--ipv6-mtu 1500 --ipv6-mtu 1500",
            "--settings settings.json --stats-file settings.json",
            "--stats-file x --stats-interval 0",
            "--check --check",
            "--no-dns-intercept --no-dns-intercept",
        ] {
            assert!(parse(&format!("--direct {args}")).is_err(), "{args}");
        }
    }

    #[test]
    fn check_and_reload_use_the_same_four_files_and_dns_policy() {
        let dir = std::env::temp_dir().join(format!("anywhere-config-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let mut files =
            parse("--check --proxy p --settings s --network n --routing r --no-dns-intercept")
                .unwrap();
        let proxy = br#"{"serverAddress":"2001:db8::1","serverPort":8388,"outbound":{"protocol":"shadowsocks","shadowsocks":{"password":"secret","method":"aes-128-gcm"}}}"#;
        let rules = routing::encode(b"{}", &[]).unwrap();
        let data: [&[u8]; 4] = [proxy, br#"{"proxyMode":"strictGlobal"}"#, b"{}", &rules];
        for (path, content) in [
            &mut files.proxy,
            &mut files.settings,
            &mut files.network,
            &mut files.routing,
        ]
        .into_iter()
        .zip(data)
        {
            let path = path.as_mut().unwrap();
            *path = dir.join(&*path);
            fs::write(path, content).unwrap();
        }
        let (profile, config) = files.load().unwrap();
        assert_eq!(
            summary(&profile),
            serde_json::json!({"protocol":"shadowsocks","server":"2001:db8::1","port":8388,"transport":"TCP/UDP","security":"aes-128-gcm"})
        );
        assert!(!config.sniffing && !config.block_udp && config.dns.is_none());
        assert!(matches!(
            config.router.default_decision().route,
            Route::Proxy(_)
        ));
        let query = dns::build_query("example.org", dns::TYPE_A, 41).unwrap();
        let default = profile.config();
        let dns = default.dns.as_ref().unwrap();
        for addr in [
            "10.8.0.1",
            "8.8.4.4",
            "8.8.8.8",
            "2001:4860:4860::8888",
            "2001:4860:4860::8844",
        ] {
            assert!(
                dns.intercept(addr.parse().unwrap(), &query, default.router.as_ref())
                    .is_some()
            );
        }
        for (name, content) in ["p", "s", "n", "r"].into_iter().zip(data) {
            fs::write(dir.join(name), b"{").unwrap();
            assert!(files.load().is_err(), "{name}");
            fs::write(dir.join(name), content).unwrap();
        }
        files.router.check = false;
        assert!(files.load().unwrap().1.dns.is_none());
        fs::write(dir.join("r"), []).unwrap();
        assert!(files.load().is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn stats_replaces_the_inode_and_leaves_the_old_reader_intact() {
        let mut files = parse("--direct --stats-file x").unwrap();
        assert_eq!(
            files.router.timer().unwrap().period(),
            Duration::from_secs(5)
        );
        files.router.stats_interval = Some(1);
        assert_eq!(
            files.router.timer().unwrap().period(),
            Duration::from_secs(1)
        );
        let path = std::env::temp_dir().join(format!("anywhere-stats-{}.json", std::process::id()));
        let first = serde_json::json!({"tcpConnections": 1});
        let next = serde_json::json!({"tcpConnections": 12});
        publish(&path, &first).unwrap();
        let old = fs::File::open(&path).unwrap();
        publish(&path, &next).unwrap();
        assert_eq!(
            serde_json::from_reader::<_, serde_json::Value>(old).unwrap(),
            first
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), format!("{next}\n"));
        assert!(publish(&path.join("absent"), &first).is_err());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn system_resolver_uses_hosts_aliases_and_numeric_nameservers() {
        assert_eq!(
            nameservers("nameserver fe80::1%2"),
            ["[fe80::1%2]:53".parse::<SocketAddr>().unwrap()]
        );
        let local = "# comment\n::1 host ALIAS # local\n192.0.2.1 alias\n";
        assert_eq!(
            hosts(local, "alias."),
            ["::1", "192.0.2.1"].map(|s| s.parse::<IpAddr>().unwrap())
        );
        assert!(hosts(local, "local").is_empty());
        assert_eq!(
            nameservers(
                "search test\nnameserver ::1\nnameserver example.org\n nameserver 127.0.0.1 # dnsmasq"
            ),
            ["[::1]:53", "127.0.0.1:53"].map(|s| s.parse::<SocketAddr>().unwrap())
        );
    }
}
