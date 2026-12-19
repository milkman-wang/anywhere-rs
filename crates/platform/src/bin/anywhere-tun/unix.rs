#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod linux;
#[cfg(any(target_os = "linux", test))]
#[path = "router.rs"]
mod router;

use std::env;
use std::fs;
use std::io;
use std::os::fd::AsFd;
use std::path::PathBuf;

#[cfg(not(target_os = "linux"))]
use anywhere_core::networking::transport::SystemPlatform;
use anywhere_engine::TunnelConfig;
use anywhere_platform::{TunDevice, TunnelProfile};
use tokio::signal::unix::{SignalKind, signal};

#[cfg(all(target_os = "linux", target_env = "musl"))]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

const USAGE: &str = "Usage: anywhere-tun (--direct | --proxy FILE) [--settings FILE] [--network FILE] [--routing FILE]
    Read raw IP packets from a bidirectional TUN descriptor on standard input (no PI).
    --proxy, --settings and --network read JSON. --routing accepts ARB1 or ARB2.
    Configure routes and exclude outbound sockets before starting.
    Linux options:
      --tun NAME                 Attach an existing persistent interface
      --vnet-hdr                 Use 10-byte virtio headers and TCP offload
      --tun-writers 0..4         Use separate writers (0 shares the reader task)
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
    proxy: Option<PathBuf>,
    settings: Option<PathBuf>,
    network: Option<PathBuf>,
    routing: Option<PathBuf>,
}

impl Files {
    fn parse(mut args: impl Iterator<Item = std::ffi::OsString>) -> io::Result<Option<Self>> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidInput, USAGE);
        let mut files = Self::default();
        let mut direct = false;
        while let Some(arg) = args.next() {
            let field = match arg.to_str() {
                Some("--help" | "-h") => return Ok(None),
                Some("--direct") if !direct => {
                    direct = true;
                    continue;
                }
                #[cfg(any(target_os = "linux", test))]
                Some(option) if files.router.parse(option, &mut args)? => continue,
                Some("--proxy") => &mut files.proxy,
                Some("--settings") => &mut files.settings,
                Some("--network") => &mut files.network,
                Some("--routing") => &mut files.routing,
                _ => return Err(invalid()),
            };
            if field.is_some() {
                return Err(invalid());
            }
            *field = Some(args.next().ok_or_else(invalid)?.into());
        }
        if direct == files.proxy.is_some() {
            return Err(invalid());
        }
        #[cfg(any(target_os = "linux", test))]
        files.router.validate(&files)?;
        Ok(Some(files))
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
        let config = profile.config();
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
    #[cfg(target_os = "linux")]
    let platform = linux::RouterPlatform::new(files.router.fwmark)?;
    #[cfg(not(target_os = "linux"))]
    let platform = SystemPlatform;
    let (mut dialer, mut resolvers) = profile.tunnel_dialer(platform);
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
    #[cfg(target_os = "linux")]
    let mut timer = files.router.timer();
    loop {
        tokio::select! {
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
    device.shutdown().await
}

async fn snapshot(device: &TunDevice) -> io::Result<serde_json::Value> {
    let stats = device.stats().await?;
    let snapshot = serde_json::json!({
        "tcpBufferedBytes": device.tcp_buffered_bytes().await?,
        "tcpConnections": stats.tcp_connections,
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
