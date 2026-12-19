#![forbid(unsafe_code)]

mod device;
mod profile;
#[cfg(any(target_os = "linux", test))]
mod vnet;

use std::collections::VecDeque;
use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::sync::Arc;
use std::time::Duration;

use anywhere_core::networking::transport::{ConnectionMetrics, Dialer, TrafficLedger};
use anywhere_core::utilities::log_buffer::LogBuffer;
use anywhere_engine::{
    FlowReport, PacketReceiver, ThroughputTest, Tunnel, TunnelConfig, TunnelStats,
};
use tokio::io::unix::AsyncFd;
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until};

pub use profile::{ResolverHandle, TunnelProfile};

const RESTART_INTERVAL: Duration = Duration::from_secs(2);

type Reply<T> = oneshot::Sender<io::Result<T>>;
type Completion = Option<Result<(), Arc<io::Error>>>;

enum Command {
    Switch(Option<Dialer>, Box<TunnelConfig>, Reply<()>),
    Update(Box<TunnelConfig>, Reply<()>),
    Adopt(OwnedFd, Reply<()>),
    PathChanged(Reply<()>),
    Stats(Reply<TunnelStats>),
    TcpBuffered(Reply<usize>),
    ResetStats(Reply<()>),
    Active(Reply<Vec<FlowReport>>),
    Recent(Reply<Vec<FlowReport>>),
    Trim(bool, Reply<usize>),
}

#[derive(Clone, Debug)]
pub struct TunDevice {
    commands: mpsc::Sender<Command>,
    cancel: watch::Sender<bool>,
    completion: watch::Receiver<Completion>,
    metrics: ConnectionMetrics,
    traffic: TrafficLedger,
    logs: LogBuffer,
    throughput_test: ThroughputTest,
    writes: Arc<[device::WriteStats]>,
}

impl TunDevice {
    pub fn start(fd: OwnedFd, dialer: Dialer, config: TunnelConfig) -> io::Result<Self> {
        Self::start_driver(fd, dialer, config, device::Format::Raw, 0)
    }

    #[cfg(target_os = "linux")]
    pub fn start_linux(
        fd: OwnedFd,
        dialer: Dialer,
        config: TunnelConfig,
        vnet: bool,
        writers: usize,
    ) -> io::Result<Self> {
        let format = if vnet {
            device::Format::Vnet
        } else {
            device::Format::Raw
        };
        Self::start_driver(fd, dialer, config, format, writers)
    }

    fn start_driver(
        fd: OwnedFd,
        dialer: Dialer,
        config: TunnelConfig,
        format: device::Format,
        writers: usize,
    ) -> io::Result<Self> {
        let runtime = Handle::try_current().map_err(io::Error::other)?;
        let device = device::register(fd)?;
        let (mut tunnel, mut outputs) = Tunnel::start_with_offload(
            dialer,
            config,
            writers.max(1),
            !matches!(format, device::Format::Raw),
        )?;
        let output = if writers == 0 { outputs.pop() } else { None };
        let metrics = tunnel.connection_metrics().clone();
        let traffic = tunnel.traffic_ledger().clone();
        let logs = tunnel.logs().clone();
        let throughput_test = tunnel.throughput_test().clone();
        let (commands, receiver) = mpsc::channel(32);
        let (cancel, cancelled) = watch::channel(false);
        let (done, completion) = watch::channel(None);
        let writes: Arc<[_]> = (0..writers.max(1))
            .map(|_| device::WriteStats::default())
            .collect();
        let counters = writes.clone();
        runtime.spawn(async move {
            let driver = Driver::new(device, format, outputs, counters);
            let result = run(driver, &mut tunnel, output, receiver, cancelled).await;
            tunnel.shutdown().await;
            done.send_replace(Some(result.map_err(Arc::new)));
        });
        Ok(Self {
            commands,
            cancel,
            completion,
            metrics,
            traffic,
            logs,
            throughput_test,
            writes,
        })
    }

    pub fn start_borrowed(
        fd: BorrowedFd<'_>,
        dialer: Dialer,
        config: TunnelConfig,
    ) -> io::Result<Self> {
        Self::start(fd.try_clone_to_owned()?, dialer, config)
    }

    pub fn is_closed(&self) -> bool {
        *self.cancel.borrow() || self.commands.is_closed()
    }

    pub fn cancel(&self) {
        self.cancel.send_replace(true);
    }

    pub async fn wait(&self) -> io::Result<()> {
        let mut completion = self.completion.clone();
        let result = completion
            .wait_for(Option::is_some)
            .await
            .map_err(|_| closed())?;
        match result.as_ref() {
            Some(Ok(())) => Ok(()),
            Some(Err(error)) => Err(io::Error::new(error.kind(), error.clone())),
            None => Err(closed()),
        }
    }

    pub async fn shutdown(&self) -> io::Result<()> {
        self.cancel();
        self.wait().await
    }

    async fn request<T>(&self, command: impl FnOnce(Reply<T>) -> Command) -> io::Result<T> {
        if self.is_closed() {
            return Err(closed());
        }
        let (reply, response) = oneshot::channel();
        self.commands
            .send(command(reply))
            .await
            .map_err(|_| closed())?;
        response.await.map_err(|_| closed())?
    }

    pub async fn switch(&self, config: TunnelConfig) -> io::Result<()> {
        self.request(|reply| Command::Switch(None, Box::new(config), reply))
            .await
    }

    pub async fn update(&self, config: TunnelConfig) -> io::Result<()> {
        self.request(|reply| Command::Update(Box::new(config), reply))
            .await
    }

    pub async fn reconfigure(&self, dialer: Dialer, config: TunnelConfig) -> io::Result<()> {
        self.request(|reply| Command::Switch(Some(dialer), Box::new(config), reply))
            .await
    }

    pub async fn adopt(&self, fd: OwnedFd) -> io::Result<()> {
        self.request(|reply| Command::Adopt(fd, reply)).await
    }

    pub async fn path_changed(&self) -> io::Result<()> {
        self.request(Command::PathChanged).await
    }

    pub async fn trim_memory(&self, critical: bool) -> io::Result<usize> {
        self.request(|reply| Command::Trim(critical, reply)).await
    }

    pub async fn stats(&self) -> io::Result<TunnelStats> {
        self.request(Command::Stats).await
    }

    pub async fn tcp_buffered_bytes(&self) -> io::Result<usize> {
        self.request(Command::TcpBuffered).await
    }

    /// 自设备启动以来各写任务成功提交的 TCP 卸载帧、载荷切片和载荷字节数。
    pub fn tcp_write_stats(&self) -> Vec<(u64, u64, u64)> {
        use std::sync::atomic::Ordering::Relaxed;
        self.writes
            .iter()
            .map(|stats| {
                (
                    stats.frames.load(Relaxed),
                    stats.chunks.load(Relaxed),
                    stats.bytes.load(Relaxed),
                )
            })
            .collect()
    }

    pub async fn reset_stats(&self) -> io::Result<()> {
        self.request(Command::ResetStats).await
    }

    pub fn connection_metrics(&self) -> &ConnectionMetrics {
        &self.metrics
    }

    pub fn traffic_ledger(&self) -> &TrafficLedger {
        &self.traffic
    }

    pub fn logs(&self) -> &LogBuffer {
        &self.logs
    }

    pub fn throughput_test(&self) -> &ThroughputTest {
        &self.throughput_test
    }

    pub async fn active_flows(&self) -> io::Result<Vec<FlowReport>> {
        self.request(Command::Active).await
    }

    pub async fn recent_flows(&self) -> io::Result<Vec<FlowReport>> {
        self.request(Command::Recent).await
    }
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "TUN device has stopped")
}

async fn restart(
    tunnel: &mut Tunnel,
    dialer: Option<Dialer>,
    config: Box<TunnelConfig>,
) -> io::Result<()> {
    match dialer {
        Some(dialer) => tunnel.reconfigure(dialer, *config).await,
        None => tunnel.switch(*config).await,
    }
}

type Device = Arc<AsyncFd<OwnedFd>>;

struct Driver {
    fd: Device,
    format: device::Format,
    changes: watch::Sender<(Device, u64)>,
    writers: JoinSet<io::Result<()>>,
    writes: Arc<[device::WriteStats]>,
}

impl Driver {
    fn new(
        fd: AsyncFd<OwnedFd>,
        format: device::Format,
        outputs: Vec<PacketReceiver>,
        writes: Arc<[device::WriteStats]>,
    ) -> Self {
        let fd = Arc::new(fd);
        let (changes, _) = watch::channel((fd.clone(), 0));
        let mut writers = JoinSet::new();
        for (index, output) in outputs.into_iter().enumerate() {
            writers.spawn(write_loop(
                changes.subscribe(),
                output,
                format,
                writes.clone(),
                index,
            ));
        }
        Self {
            fd,
            format,
            changes,
            writers,
            writes,
        }
    }

    fn reset(&self) {
        self.changes
            .send_modify(|(_, generation)| *generation = generation.wrapping_add(1));
    }
}

async fn write_loop(
    mut changes: watch::Receiver<(Device, u64)>,
    mut output: PacketReceiver,
    format: device::Format,
    writes: Arc<[device::WriteStats]>,
    index: usize,
) -> io::Result<()> {
    let mut pending = VecDeque::with_capacity(device::BATCH);
    let (mut fd, mut generation) = changes.borrow_and_update().clone();
    loop {
        tokio::select! {
            biased;
            changed = changes.changed() => {
                if changed.is_err() { return Ok(()); }
                let next = changes.borrow_and_update();
                if next.1 != generation {
                    pending.clear();
                }
                (fd, generation) = next.clone();
            }
            available = output.recv_into(&mut pending, device::BATCH), if pending.is_empty() => {
                if !available { return Ok(()); }
            }
            ready = fd.writable(), if !pending.is_empty() => device::write_batch(ready?, &mut pending, format, &writes[index])?,
        }
    }
}

async fn run(
    mut driver: Driver,
    tunnel: &mut Tunnel,
    mut output: Option<PacketReceiver>,
    mut commands: mpsc::Receiver<Command>,
    mut cancel: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut input = device::Ingress::new(driver.format);
    let mut pending = VecDeque::new();
    let mut replacement = None;
    let mut restarted: Option<Instant> = None;
    let mut deferred: Option<(Option<Dialer>, Box<TunnelConfig>)> = None;
    let mut due = Instant::now();
    while !*cancel.borrow() {
        if let Some(adopted) = replacement.take() {
            driver.fd = Arc::new(adopted);
            driver
                .changes
                .send_modify(|(fd, _)| *fd = driver.fd.clone());
        }
        tokio::select! {
            _ = cancel.changed() => break,
            () = sleep_until(due), if deferred.is_some() => {
                if let Some((dialer, config)) = deferred.take() {
                    restarted = Some(Instant::now());
                    if restart(tunnel, dialer, config).await.is_ok() { pending.clear(); driver.reset(); }
                }
            }
            command = commands.recv() => match command {
                Some(Command::Switch(dialer, config, reply)) => {
                    let next = restarted.map(|at| at + RESTART_INTERVAL);
                    if let Some(next) = next.filter(|next| *next > Instant::now()) {
                        let dialer = dialer.or_else(|| deferred.take().and_then(|(dialer, _)| dialer));
                        deferred = Some((dialer, config));
                        due = next;
                        let _ = reply.send(Ok(()));
                    } else {
                        deferred = None;
                        restarted = Some(Instant::now());
                        let result = restart(tunnel, dialer, config).await;
                        if result.is_ok() { pending.clear(); driver.reset(); }
                        let _ = reply.send(result);
                    }
                }
                Some(Command::Update(config, reply)) => {
                    let result = match &mut deferred {
                        Some((_, waiting)) => {
                            *waiting = config;
                            Ok(())
                        }
                        None => tunnel.update(*config),
                    };
                    let _ = reply.send(result);
                }
                Some(Command::Adopt(adopted, reply)) => {
                    let result = device::register(adopted).map(|registered| {
                        replacement = Some(registered);
                    });
                    let _ = reply.send(result);
                }
                Some(Command::PathChanged(reply)) => {
                    let _ = reply.send(tunnel.path_changed().await);
                }
                Some(Command::Stats(reply)) => { let _ = reply.send(Ok(tunnel.stats())); }
                Some(Command::TcpBuffered(reply)) => { let _ = reply.send(Ok(tunnel.tcp_buffered_bytes())); }
                Some(Command::ResetStats(reply)) => {
                    tunnel.reset_stats();
                    let _ = reply.send(Ok(()));
                }
                Some(Command::Active(reply)) => { let _ = reply.send(Ok(tunnel.active_flows())); }
                Some(Command::Recent(reply)) => { let _ = reply.send(Ok(tunnel.recent_flows())); }
                Some(Command::Trim(critical, reply)) => { let _ = reply.send(Ok(tunnel.trim_memory(critical))); }
                None => break,
            },
            result = driver.writers.join_next(), if !driver.writers.is_empty() => {
                return result.unwrap()?;
            }
            ready = driver.fd.readable() => input.read_batch(ready?, tunnel)?,
            available = async { output.as_mut().unwrap().recv_into(&mut pending, device::BATCH).await },
                if output.is_some() && pending.is_empty() => {
                if !available { break; }
            }
            ready = driver.fd.writable(), if !pending.is_empty() => device::write_batch(ready?, &mut pending, driver.format, &driver.writes[0])?,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use anywhere_core::networking::transport::SystemPlatform;
    use std::os::unix::net::UnixDatagram;
    use tokio::time::timeout;

    // 用保留包边界的本地描述符验证读写、换代和关闭，不需要 TUN 权限或外部端口。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn raw_and_parallel_vnet_round_trip() {
        for (format, writers, prefix) in
            [(device::Format::Raw, 0, 0), (device::Format::Vnet, 2, 10)]
        {
            let (tun, peer) = UnixDatagram::pair().unwrap();
            peer.set_nonblocking(true).unwrap();
            let peer = tokio::net::UnixDatagram::from_std(peer).unwrap();
            let device = TunDevice::start_driver(
                tun.into(),
                Dialer::new(SystemPlatform),
                TunnelConfig::default(),
                format,
                writers,
            )
            .unwrap();
            for port in 5000u16..5008 {
                let mut packet = vec![0; prefix + 40];
                let ip = &mut packet[prefix..];
                ip[0] = 0x45;
                ip[3] = 40;
                ip[8] = 64;
                ip[9] = 6;
                ip[12..20].copy_from_slice(&[10, 0, 0, 2, 10, 0, 0, 3]);
                ip[20..22].copy_from_slice(&port.to_be_bytes());
                ip[23] = 80;
                ip[32..36].copy_from_slice(&[0x50, 2, 0xff, 0xff]);
                peer.send(&packet).await.unwrap();
                let mut reply = [0; 128];
                let len = timeout(Duration::from_secs(2), peer.recv(&mut reply))
                    .await
                    .unwrap()
                    .unwrap();
                assert!(len >= prefix + 40);
                assert_eq!(&reply[..prefix], &packet[..prefix]);
                assert_eq!(reply[prefix + 33], 0x12);
                assert_eq!(&reply[prefix + 22..prefix + 24], &port.to_be_bytes());
                if port == 5003 {
                    device.switch(TunnelConfig::default()).await.unwrap();
                }
            }
            device.shutdown().await.unwrap();
        }
    }
}

#[cfg(test)]
mod ipv6_tests;
