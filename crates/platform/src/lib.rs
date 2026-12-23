#![forbid(unsafe_code)]

#[cfg(unix)]
mod device;
mod geo;
mod port;
mod profile;
mod rules;
#[cfg(any(target_os = "linux", all(test, unix)))]
mod vnet;

use std::collections::VecDeque;
use std::io;
#[cfg(unix)]
use std::os::fd::{BorrowedFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use anywhere_core::networking::transport::{ConnectionMetrics, Dialer, TrafficLedger};
use anywhere_core::utilities::log_buffer::LogBuffer;
use anywhere_engine::{
    FlowReport, OutboundPacket, PacketReceiver, ThroughputTest, Tunnel, TunnelConfig, TunnelStats,
};
#[cfg(unix)]
use tokio::io::unix::AsyncFd;
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until};

pub use port::PacketPort;
pub use profile::{ResolverHandle, TunnelProfile};
pub use rules::RuleList;

#[derive(Clone, Copy, Default)]
enum Format {
    #[default]
    Raw,
    #[cfg(any(target_os = "linux", all(test, unix)))]
    Vnet,
}

// One writer per slot publishes totals at batch boundaries without locking the queue.
#[derive(Debug, Default)]
#[repr(align(64))]
struct WriteStats {
    pub frames: AtomicU64,
    pub chunks: AtomicU64,
    pub bytes: AtomicU64,
}

impl WriteStats {
    /// A lane has one writer at a time.
    #[cfg(unix)]
    fn add(&self, frames: u64, chunks: u64, bytes: u64) {
        use std::sync::atomic::Ordering::Relaxed;
        if frames == 0 {
            return;
        }
        for (counter, delta) in [
            (&self.frames, frames),
            (&self.chunks, chunks),
            (&self.bytes, bytes),
        ] {
            counter.store(counter.load(Relaxed) + delta, Relaxed);
        }
    }
}

const RESTART_INTERVAL: Duration = Duration::from_secs(2);
const BATCH: usize = 32;

type Reply<T> = oneshot::Sender<io::Result<T>>;
type Completion = Option<Result<(), Arc<io::Error>>>;

enum Command {
    Switch(Option<Dialer>, Box<TunnelConfig>, Reply<()>),
    Update(Box<TunnelConfig>, Reply<()>),
    Adopt(Link, Reply<()>),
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
    writes: Arc<[WriteStats]>,
    sockets: anywhere_engine::SocketIngress,
}

enum Link {
    Sockets,
    #[cfg(unix)]
    Fd(OwnedFd),
    Port(Arc<dyn PacketPort>),
}

impl Link {
    fn register(self, _format: Format) -> io::Result<(Reader, Writer)> {
        match self {
            #[cfg(unix)]
            Self::Fd(fd) => {
                let fd = Arc::new(device::register(fd)?);
                Ok((
                    Reader::Fd(fd.clone(), device::Ingress::new(_format)),
                    Writer::Fd(fd),
                ))
            }
            Self::Sockets => Ok((Reader::Sockets, Writer::Sockets)),
            Self::Port(port) => {
                let (reader, writer) = port::register(port)?;
                Ok((Reader::Port(reader), Writer::Port(writer)))
            }
        }
    }
}

enum Reader {
    Sockets,
    #[cfg(unix)]
    Fd(Arc<AsyncFd<OwnedFd>>, device::Ingress),
    Port(port::Reader),
}

impl Reader {
    fn reads(&self, link: &Link) -> bool {
        matches!((self, link), (Self::Port(reader), Link::Port(port)) if reader.reads(port))
    }

    async fn receive(&mut self, tunnel: &Tunnel) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::Fd(fd, ingress) => ingress.read_batch(fd.readable().await?, tunnel),
            Self::Sockets => std::future::pending().await,
            Self::Port(reader) => reader.receive(tunnel).await,
        }
    }

    async fn close(self) {
        match self {
            #[cfg(unix)]
            Self::Fd(..) => {}
            Self::Sockets => (),
            Self::Port(reader) => reader.close().await,
        }
    }
}

enum Writer {
    Sockets,
    #[cfg(unix)]
    Fd(Arc<AsyncFd<OwnedFd>>),
    Port(port::Writer),
}

impl Writer {
    async fn step(
        &self,
        output: &mut PacketReceiver,
        _format: Format,
        _stats: &WriteStats,
        pending: &mut VecDeque<OutboundPacket>,
    ) -> io::Result<bool> {
        if pending.is_empty() {
            return Ok(output.recv_into(pending, BATCH).await);
        }
        match self {
            #[cfg(unix)]
            Self::Fd(fd) => device::write_batch(fd.writable().await?, pending, _format, _stats),
            Self::Sockets => unreachable!(),
            Self::Port(writer) => writer.send(pending).await,
        }?;
        Ok(true)
    }
}

impl TunDevice {
    #[cfg(unix)]
    pub fn start(fd: OwnedFd, dialer: Dialer, config: TunnelConfig) -> io::Result<Self> {
        Self::start_driver(fd, dialer, config, Format::Raw, 0)
    }

    #[cfg(target_os = "linux")]
    pub fn start_linux(
        fd: OwnedFd,
        dialer: Dialer,
        config: TunnelConfig,
        vnet: bool,
        writers: usize,
    ) -> io::Result<Self> {
        let format = if vnet { Format::Vnet } else { Format::Raw };
        Self::start_driver(fd, dialer, config, format, writers)
    }

    #[cfg(unix)]
    fn start_driver(
        fd: OwnedFd,
        dialer: Dialer,
        config: TunnelConfig,
        format: Format,
        writers: usize,
    ) -> io::Result<Self> {
        Self::launch(Link::Fd(fd), dialer, config, format, writers)
    }

    pub fn start_sockets(dialer: Dialer, config: TunnelConfig) -> io::Result<Self> {
        Self::launch(Link::Sockets, dialer, config, Format::Raw, 0)
    }

    pub fn sockets(&self) -> anywhere_engine::SocketIngress {
        self.sockets.clone()
    }

    pub fn start_port(
        port: Arc<dyn PacketPort>,
        dialer: Dialer,
        config: TunnelConfig,
    ) -> io::Result<Self> {
        Self::launch(Link::Port(port), dialer, config, Format::Raw, 0)
    }

    fn launch(
        link: Link,
        dialer: Dialer,
        config: TunnelConfig,
        format: Format,
        writers: usize,
    ) -> io::Result<Self> {
        let runtime = Handle::try_current().map_err(io::Error::other)?;
        let (mut reader, writer) = link.register(format)?;
        let (mut tunnel, mut outputs) = if matches!(reader, Reader::Sockets) {
            (Tunnel::start_sockets(dialer, config)?, Vec::new())
        } else {
            Tunnel::start_with_offload(
                dialer,
                config,
                writers.max(1),
                !matches!(format, Format::Raw),
            )?
        };
        let sockets = tunnel.sockets();
        let output = if writers == 0 { outputs.pop() } else { None };
        let metrics = tunnel.connection_metrics().clone();
        let traffic = tunnel.traffic_ledger().clone();
        let logs = tunnel.logs().clone();
        let throughput_test = tunnel.throughput_test().clone();
        let (commands, receiver) = mpsc::channel(32);
        let (cancel, cancelled) = watch::channel(false);
        let (done, completion) = watch::channel(None);
        let lanes = if matches!(reader, Reader::Sockets) {
            0
        } else {
            writers.max(1)
        };
        let writes: Arc<[_]> = (0..lanes).map(|_| WriteStats::default()).collect();
        let counters = writes.clone();
        runtime.spawn(async move {
            let driver = Driver::new(writer, format, outputs, counters);
            #[cfg(target_os = "linux")]
            if matches!(format, Format::Vnet) {
                driver.write_directly(&tunnel);
            }
            let result = run(
                &mut reader,
                driver,
                &mut tunnel,
                output,
                receiver,
                cancelled,
            )
            .await;
            reader.close().await;
            tunnel.shutdown().await;
            done.send_replace(Some(result.map_err(Arc::new)));
        });
        Ok(Self {
            commands,
            sockets,
            cancel,
            completion,
            metrics,
            traffic,
            logs,
            throughput_test,
            writes,
        })
    }

    #[cfg(unix)]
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

    #[cfg(unix)]
    pub async fn adopt(&self, fd: OwnedFd) -> io::Result<()> {
        self.request(|reply| Command::Adopt(Link::Fd(fd), reply))
            .await
    }

    pub async fn adopt_port(&self, port: Arc<dyn PacketPort>) -> io::Result<()> {
        self.request(|reply| Command::Adopt(Link::Port(port), reply))
            .await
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

    /// TCP offload frames, payload slices and payload bytes submitted by each writer since startup.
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

struct Driver {
    writer: Arc<Writer>,
    format: Format,
    changes: watch::Sender<(Arc<Writer>, u64)>,
    writers: JoinSet<io::Result<()>>,
    writes: Arc<[WriteStats]>,
}

impl Driver {
    fn new(
        writer: Writer,
        format: Format,
        outputs: Vec<PacketReceiver>,
        writes: Arc<[WriteStats]>,
    ) -> Self {
        let writer = Arc::new(writer);
        let (changes, _) = watch::channel((writer.clone(), 0));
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
            writer,
            format,
            changes,
            writers,
            writes,
        }
    }

    #[cfg(target_os = "linux")]
    fn write_directly(&self, tunnel: &Tunnel) {
        let changes = self.changes.subscribe();
        let writes = self.writes.clone();
        tunnel.set_direct_writer(Arc::new(move |lane, pending| {
            let writer = changes.borrow().0.clone();
            if let Writer::Fd(fd) = &*writer {
                device::write_now(fd, pending, &writes[lane]);
            }
        }));
    }

    fn reset(&self) {
        self.changes
            .send_modify(|(_, generation)| *generation = generation.wrapping_add(1));
    }
}

async fn write_loop(
    mut changes: watch::Receiver<(Arc<Writer>, u64)>,
    mut output: PacketReceiver,
    format: Format,
    writes: Arc<[WriteStats]>,
    index: usize,
) -> io::Result<()> {
    let mut pending = VecDeque::with_capacity(BATCH);
    let (mut writer, mut generation) = changes.borrow_and_update().clone();
    loop {
        tokio::select! {
            biased;
            changed = changes.changed() => {
                if changed.is_err() { return Ok(()); }
                let next = changes.borrow_and_update();
                if next.1 != generation {
                    pending.clear();
                }
                (writer, generation) = next.clone();
            }
            result = writer.step(&mut output, format, &writes[index], &mut pending) => {
                if !result? { return Ok(()); }
            }
        }
    }
}

async fn run(
    reader: &mut Reader,
    mut driver: Driver,
    tunnel: &mut Tunnel,
    mut output: Option<PacketReceiver>,
    mut commands: mpsc::Receiver<Command>,
    mut cancel: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut pending = VecDeque::new();
    let mut replacement = None;
    let mut restarted: Option<Instant> = None;
    let mut deferred: Option<(Option<Dialer>, Box<TunnelConfig>)> = None;
    let mut due = Instant::now();
    while !*cancel.borrow() {
        if let Some(adopted) = replacement.take() {
            let (next, writer) = adopted;
            *reader = next;
            driver.writer = Arc::new(writer);
            driver
                .changes
                .send_modify(|(fd, _)| *fd = driver.writer.clone());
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
                Some(Command::Adopt(link, reply)) => {
                    let result = if matches!(reader, Reader::Sockets) {
                        Err(io::Error::new(io::ErrorKind::InvalidInput, "no packet stack"))
                    } else if matches!(link, Link::Port(_))
                        && (!driver.writers.is_empty() || !matches!(driver.format, Format::Raw)) {
                        Err(io::Error::new(io::ErrorKind::InvalidInput, "packet ports require a single raw packet queue"))
                    } else if reader.reads(&link) {
                        Ok(())
                    } else {
                        link.register(driver.format).map(|registered| {
                            replacement = Some(registered);
                        })
                    };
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
            result = reader.receive(tunnel) => result?,
            result = async {
                driver.writer.step(output.as_mut().unwrap(), driver.format, &driver.writes[0], &mut pending).await
            }, if output.is_some() => {
                if !result? { break; }
            }
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use anywhere_core::networking::transport::SystemPlatform;
    use std::os::unix::net::UnixDatagram;
    use tokio::time::timeout;

    // A local datagram pair preserves packet boundaries across reconfiguration and shutdown.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn raw_and_parallel_vnet_round_trip() {
        for (format, writers, prefix) in [(Format::Raw, 0, 0), (Format::Vnet, 2, 10)] {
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

#[cfg(all(test, unix))]
mod ipv6_tests;
