#[path = "hysteria_server.rs"]
mod hysteria_server;
#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod linux;
#[path = "log.rs"]
mod log;
#[cfg(all(target_os = "linux", target_env = "musl"))]
#[path = "madvise.rs"]
#[allow(unsafe_code, reason = "The allocator calls this C function")]
mod madvise;
#[path = "reality_server.rs"]
mod reality_server;
#[cfg(any(target_os = "linux", test))]
#[path = "router.rs"]
mod router;
#[path = "socks.rs"]
mod socks;
#[path = "ss_server.rs"]
mod ss_server;
#[path = "tls_server.rs"]
mod tls_server;
#[cfg(target_os = "linux")]
#[path = "tproxy.rs"]
mod tproxy;

use std::env;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::os::fd::AsFd;
use std::path::PathBuf;
use std::sync::Arc;

#[cfg(not(target_os = "linux"))]
use anywhere_core::networking::transport::SystemPlatform;
use anywhere_engine::{Origin, TunnelConfig};
use anywhere_platform::{RuleList, TunDevice, TunnelProfile};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tokio::task::JoinSet;

#[cfg(all(target_os = "linux", target_env = "musl"))]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

const USAGE: &str = "Usage: anywhere-tun (--direct | --proxy FILE) [--settings FILE] [--network FILE] [--routing FILE | --rules FILE]
    With no listener, provide a bidirectional TUN descriptor on stdin (raw IP, no PI).
    --stdin-tun                   Include stdin TUN alongside socket listeners
    --socks [ADDR:]PORT           SOCKS5 CONNECT and UDP ASSOCIATE (default 127.0.0.1)
    --socks-auth USER:PASS        Require username/password authentication
    --ss-server FILE              Shadowsocks 2022 TCP/UDP server, configured in JSON:
                                  listen, method, password, users, tcp, udp
    --server FILE                 Trojan, VLESS, AnyTLS or Hysteria2 server, configured in JSON:
                                  protocol, listen, users, certificate, key, alpn,
                                  up_mbps, down_mbps, ignore_client_bandwidth, obfuscation
    --proxy, --settings and --network read JSON. --routing accepts ARB1 or ARB2.
    --rules reads ordered JSON rules with their outbounds, geosite and geoip (see README).
    --log-level LEVEL             Log to standard error: error, warn, info or off (default warn)
    Configure routes and exclude outbound sockets before starting.
    Linux options:
      --tproxy [ADDR:]PORT       Transparent TCP/UDP (default [::], dual stack)
      --tun NAME                 Attach an existing persistent interface
      --vnet-hdr                 Use 10-byte virtio headers and TCP offload
      --tun-writers 0..4         Use separate writers (0 shares the reader task)
      --ipv6-mtu BYTES           Largest IPv6 packet the LAN takes (default 1500)
      --fwmark VALUE             Mark outbound sockets (decimal or 0x hexadecimal)
      --no-dns-intercept         Disable TUN DNS interception and synthetic addresses
      --stats-file PATH          Replace the JSON snapshot periodically and on SIGUSR1
      --stats-interval SECONDS   Snapshot interval (default 5)
      --check                    Validate configuration without opening devices or sockets
    SIGHUP reloads configuration, SIGUSR1 prints stats, SIGUSR2 refreshes paths and DNS.
    SIGINT and SIGTERM stop the process.";

#[derive(Clone, Default)]
struct Files {
    #[cfg(any(target_os = "linux", test))]
    router: router::Options,
    socks: Option<SocketAddr>,
    auth: Option<Arc<socks::Credentials>>,
    ss_server: Option<PathBuf>,
    server: Option<PathBuf>,
    stdin_tun: bool,
    log: Option<log::Threshold>,
    proxy: Option<PathBuf>,
    settings: Option<PathBuf>,
    network: Option<PathBuf>,
    routing: Option<PathBuf>,
    rules: Option<PathBuf>,
}

fn listener(value: &str, default: std::net::IpAddr) -> Option<SocketAddr> {
    value
        .parse::<u16>()
        .map(|port| SocketAddr::new(default, port))
        .ok()
        .or_else(|| value.parse().ok())
        .filter(|addr| addr.port() != 0)
}

impl Files {
    fn use_tun(&self) -> bool {
        #[cfg(any(target_os = "linux", test))]
        if self.router.tun.is_some() || self.router.tproxy.is_some() {
            return self.router.tun.is_some() || self.stdin_tun;
        }
        self.stdin_tun
            || (self.socks.is_none() && self.ss_server.is_none() && self.server.is_none())
    }

    fn parse(mut args: impl Iterator<Item = std::ffi::OsString>) -> io::Result<Option<Self>> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidInput, USAGE);
        let mut files = Self::default();
        let mut direct = false;
        while let Some(arg) = args.next() {
            let field = match arg.to_str() {
                Some("--help" | "-h") => return Ok(None),
                Some("--stdin-tun") if !files.stdin_tun => {
                    files.stdin_tun = true;
                    continue;
                }
                Some("--socks") if files.socks.is_none() => {
                    files.socks = Some(
                        args.next()
                            .and_then(|arg| {
                                listener(arg.to_str()?, std::net::Ipv4Addr::LOCALHOST.into())
                            })
                            .ok_or_else(invalid)?,
                    );
                    continue;
                }
                Some("--socks-auth") if files.auth.is_none() => {
                    files.auth = Some(Arc::new(
                        args.next()
                            .and_then(|arg| socks::Credentials::parse(arg.to_str()?))
                            .ok_or_else(invalid)?,
                    ));
                    continue;
                }
                Some("--log-level") if files.log.is_none() => {
                    files.log = Some(
                        args.next()
                            .and_then(|arg| log::Threshold::parse(arg.to_str()?))
                            .ok_or_else(invalid)?,
                    );
                    continue;
                }
                Some("--direct") if !direct => {
                    direct = true;
                    continue;
                }
                #[cfg(any(target_os = "linux", test))]
                Some(option) if files.router.parse(option, &mut args)? => continue,
                Some("--ss-server") => &mut files.ss_server,
                Some("--server") => &mut files.server,
                Some("--proxy") => &mut files.proxy,
                Some("--settings") => &mut files.settings,
                Some("--network") => &mut files.network,
                Some("--routing") => &mut files.routing,
                Some("--rules") => &mut files.rules,
                _ => return Err(invalid()),
            };
            if field.is_some() {
                return Err(invalid());
            }
            *field = Some(args.next().ok_or_else(invalid)?.into());
        }
        if direct == files.proxy.is_some()
            || (files.auth.is_some() && files.socks.is_none())
            || (files.routing.is_some() && files.rules.is_some())
        {
            return Err(invalid());
        }
        #[cfg(any(target_os = "linux", test))]
        files.router.validate(&files)?;
        Ok(Some(files))
    }

    fn load_ss_server(&self) -> io::Result<Option<ss_server::Loaded>> {
        self.ss_server.as_deref().map(ss_server::load).transpose()
    }

    fn load_server(&self) -> io::Result<Option<tls_server::Loaded>> {
        self.server.as_deref().map(tls_server::load).transpose()
    }

    fn load(&self) -> io::Result<(TunnelProfile, TunnelConfig)> {
        let proxy = read_json(self.proxy.as_deref())?;
        let settings = read_json(self.settings.as_deref())?.unwrap_or_default();
        let network = read_json(self.network.as_deref())?.unwrap_or_default();
        let routing = self
            .routing
            .as_ref()
            .map(|p| fs::read(p).map_err(|e| file_error(p, e)))
            .transpose()?;
        if routing.as_ref().is_some_and(Vec::is_empty) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "empty routing file",
            ));
        }
        let profile = TunnelProfile::from_json(
            proxy.as_deref(),
            &settings,
            &network,
            routing.as_deref().unwrap_or_default(),
        )?;
        let mut config = profile.config();
        if let Some(path) = &self.rules {
            let json = fs::read_to_string(path).map_err(|e| file_error(path, e))?;
            let rules = RuleList::from_json(&json, config.router.default_decision().route)
                .map_err(|e| file_error(path, e))?;
            config.sniffing |= rules.sniffs();
            config.router = Arc::new(rules);
        }
        #[cfg(any(target_os = "linux", test))]
        let config = self.router.configure(config);
        Ok((profile, config))
    }
}

fn file_error(path: &std::path::Path, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{}: {error}", path.display()))
}

fn read_json(path: Option<&std::path::Path>) -> io::Result<Option<String>> {
    path.map(|p| fs::read_to_string(p).map_err(|e| file_error(p, e)))
        .transpose()
}

pub(super) fn main() -> io::Result<()> {
    let Some(files) = Files::parse(env::args_os().skip(1))? else {
        println!("{USAGE}");
        return Ok(());
    };
    #[cfg(target_os = "linux")]
    if files.router.check {
        let (profile, _) = files.load()?;
        files.load_ss_server()?;
        files.load_server()?;
        println!("{}", router::summary(&profile));
        return Ok(());
    }
    let workers = if cfg!(target_os = "linux") {
        std::thread::available_parallelism()
            .map_or(1, usize::from)
            .min(4)
    } else {
        4
    };
    // On one CPU, avoid thread migration and keep a single thread-local UDP batch buffer.
    let mut runtime = if workers == 1 {
        tokio::runtime::Builder::new_current_thread()
    } else {
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder.worker_threads(workers);
        builder
    };
    runtime.enable_all().build()?.block_on(run(files, workers))
}

async fn run(files: Files, _workers: usize) -> io::Result<()> {
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut reload = signal(SignalKind::hangup())?;
    let mut report = signal(SignalKind::user_defined1())?;
    let mut network = signal(SignalKind::user_defined2())?;
    let (mut profile, config) = files.load()?;
    let ss_server = files.load_ss_server()?;
    let server = files.load_server()?;
    #[cfg(target_os = "linux")]
    let platform = linux::RouterPlatform::new(files.router.fwmark)?;
    #[cfg(not(target_os = "linux"))]
    let platform = SystemPlatform;
    let (mut dialer, mut resolvers) = profile.tunnel_dialer(platform);
    let (dialers, _) = watch::channel(dialer.clone());
    let device = if files.use_tun() {
        #[cfg(target_os = "linux")]
        let device = TunDevice::start_linux(
            match &files.router.tun {
                Some(name) => linux::attach(name, files.router.vnet)?,
                None => io::stdin().as_fd().try_clone_to_owned()?,
            },
            dialer.clone(),
            config,
            files.router.vnet,
            files.router.writers.unwrap_or(match _workers {
                1 => 0,
                2 if !files.router.vnet => 1,
                _ => 2,
            }),
        )?;
        #[cfg(not(target_os = "linux"))]
        let device = TunDevice::start_borrowed(io::stdin().as_fd(), dialer.clone(), config)?;
        device
    } else {
        TunDevice::start_sockets(dialer.clone(), config)?
    };
    let mut printer = log::Printer::new(device.logs().clone(), files.log.unwrap_or_default());
    let mut listeners = JoinSet::new();
    if let Some(address) = files.socks {
        let listener = tokio::net::TcpListener::bind(address).await.map_err(|e| {
            io::Error::new(e.kind(), format!("Cannot bind SOCKS5 on {address}: {e}"))
        })?;
        listeners.spawn(socks::serve(
            listener,
            device.sockets().with_origin(Origin::Socks),
            files.auth.clone(),
        ));
    }
    #[cfg(target_os = "linux")]
    let mark = files.router.fwmark;
    #[cfg(not(target_os = "linux"))]
    let mark = None;
    if let Some(server) = server {
        let address = server.listen();
        let failed = |e: io::Error| {
            io::Error::new(
                e.kind(),
                format!("Cannot bind the server on {address}: {e}"),
            )
        };
        let sockets = device.sockets().with_origin(Origin::Server);
        match server {
            tls_server::Loaded::Tls(server) => {
                let tcp = ss_server::bind_tcp(address, mark).map_err(failed)?;
                listeners.spawn(tls_server::serve(tcp, server, dialers.subscribe(), sockets));
            }
            tls_server::Loaded::Hysteria(server) => {
                let udp = ss_server::bind_udp(address, mark).map_err(failed)?;
                listeners.spawn(hysteria_server::serve(udp, server, sockets));
            }
        }
    }
    if let Some((config, server)) = ss_server {
        let address = config.listen;
        let failed = |e: io::Error| {
            io::Error::new(
                e.kind(),
                format!("Cannot bind Shadowsocks on {address}: {e}"),
            )
        };
        if config.tcp {
            let tcp = ss_server::bind_tcp(address, mark).map_err(failed)?;
            listeners.spawn(ss_server::serve_tcp(
                tcp,
                server.clone(),
                device.sockets().with_origin(Origin::Server),
            ));
        }
        if config.udp {
            let udp = ss_server::bind_udp(address, mark).map_err(failed)?;
            listeners.spawn(ss_server::serve_udp(
                udp,
                server,
                device.sockets().with_origin(Origin::Server),
            ));
        }
    }
    #[cfg(target_os = "linux")]
    if let Some(address) = files.router.tproxy {
        let (tcp, udp) = tproxy::bind(address).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("Cannot bind TPROXY on {address} (requires CAP_NET_ADMIN): {e}"),
            )
        })?;
        listeners.spawn(tproxy::serve(
            tcp,
            udp,
            device.sockets(),
            files.router.fwmark,
        ));
    }
    #[cfg(target_os = "linux")]
    let mut timer = files.router.timer();
    loop {
        tokio::select! {
            () = printer.run() => {}
            Some(result) = listeners.join_next(), if !listeners.is_empty() => return result?,
            result = device.wait() => return result,
            _ = interrupt.recv() => break,
            _ = terminate.recv() => break,
            print = async {
                #[cfg(target_os = "linux")]
                if let Some(timer) = &mut timer {
                    return tokio::select! {
                        _ = report.recv() => true,
                        _ = timer.tick() => false,
                    };
                }
                report.recv().await;
                true
            } => {
                let snapshot = snapshot(&device).await?;
                if print {
                    println!("{snapshot}");
                }
                #[cfg(target_os = "linux")]
                if let Some(path) = &files.router.stats_file {
                    let dest = path.clone();
                    let result = tokio::task::spawn_blocking(move || router::publish(&dest, &snapshot)).await?;
                    if let Err(error) = result {
                        eprintln!("Cannot write stats to {}: {error}", path.display());
                    }
                }
            }
            _ = network.recv() => {
                if let Err(error) = device.path_changed().await {
                    eprintln!("Cannot refresh tunnel network: {error}");
                }
            }
            _ = reload.recv() => {
                let paths = files.clone();
                let result = match tokio::task::spawn_blocking(move || paths.load()).await? {
                    Ok((next, config)) if next.restarts(&profile) => {
                        let (next_dialer, next_resolvers) = next.tunnel_dialer(platform);
                        let result = device.reconfigure(next_dialer.clone(), config).await;
                        if result.is_ok() {
                            dialers.send_replace(next_dialer.clone());
                            (profile, dialer, resolvers) = (next, next_dialer, next_resolvers);
                        }
                        result
                    }
                    Ok((next, config)) => {
                        resolvers.apply(&next);
                        next.settings.apply_certificate_policy(dialer.certificate_policy());
                        let result = device.update(config).await;
                        if result.is_ok() {
                            profile = next;
                        }
                        result
                    }
                    Err(error) => Err(error),
                };
                if let Err(error) = result {
                    eprintln!("Cannot reload tunnel profile: {error}");
                }
            }
        }
    }
    listeners.shutdown().await;
    device.shutdown().await
}

async fn snapshot(device: &TunDevice) -> io::Result<serde_json::Value> {
    let stats = device.stats().await?;
    let snapshot = serde_json::json!({
        "tcpBufferedBytes": device.tcp_buffered_bytes().await?,
        "tcpConnections": stats.tcp_connections,
        "udpFlows": stats.udp_flows,
        "uploadedBytes": stats.uploaded_bytes,
        "downloadedBytes": stats.downloaded_bytes,
        "splicedBytes": stats.spliced_bytes,
        "failedFlows": stats.failed_flows,
        "droppedUdp": stats.dropped_udp,
        "tcpWriters": device.tcp_write_stats().into_iter().map(|(frames, chunks, bytes)| serde_json::json!({
            "frames": frames, "chunks": chunks, "bytes": bytes,
        })).collect::<Vec<_>>(),
        "outputBacklog": stats.output_backlog,
        "outputStalls": stats.output_stalls,
        "droppedOutput": stats.dropped_output,
        "connectionMetrics": device.connection_metrics().snapshot(),
        "trafficByteCounts": device.traffic_ledger().snapshot(),
    });
    #[cfg(target_os = "linux")]
    let snapshot = {
        let mut snapshot = snapshot;
        snapshot["udpBuffers"] = anywhere_core::networking::transport::udp_buffer_stats();
        let connections = anywhere_core::networking::protocols::quic::connection_snapshots();
        snapshot["hy2Connections"] = connections
            .iter()
            .filter(|c| c["hy2PoolId"].is_u64())
            .count()
            .into();
        snapshot["quic"] = connections.into();
        snapshot
    };
    Ok(snapshot)
}

#[cfg(test)]
#[path = "inbound_tests.rs"]
mod inbound_tests;
