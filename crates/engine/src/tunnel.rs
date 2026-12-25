use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::thread;

use anywhere_core::LogScope;
use anywhere_core::networking::dns::SyntheticAddressPool;
use anywhere_core::networking::protocols::core::ProxyClient;
use anywhere_core::networking::transport::{
    ConnectionMetrics, Dialer, TrafficLedger, abandon_stranded,
};
use anywhere_core::utilities::log_buffer::{LogBuffer, LogEntry, LogLevel};
use anywhere_ip::{Handler, InboundDatagram, PendingConnection, Stack, Verdict};
use tokio::runtime::Handle;
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::task::{self, JoinHandle, JoinSet};

use crate::journal::{FlowReport, now};
use crate::output::Output;
use crate::relay::{PRESSURE_LOG_INTERVAL, Relay, Throttle};
use crate::socket::{
    Accepted, Destination, HysteriaStream, Multiplexed, ReturnPath, SocketIngress,
};
use crate::udp::{Datagram, Key, UdpPlane};
use crate::{Origin, OutboundPacket, PacketReceiver, ThroughputTest, TunnelConfig, TunnelStats};

#[derive(Debug)]
pub struct Tunnel {
    dialer: Dialer,
    output: Arc<Output>,
    run: Option<Run>,
    synthetic: Option<SyntheticAddressPool>,
    ingress: watch::Sender<Option<Arc<Ingress>>>,
}

impl Tunnel {
    pub fn sockets(&self) -> SocketIngress {
        SocketIngress {
            ingress: self.ingress.subscribe(),
            origin: Origin::default(),
        }
    }

    pub fn start_sockets(dialer: Dialer, config: TunnelConfig) -> io::Result<Self> {
        Self::build(dialer, config, 1, false, false)
    }

    pub fn start(dialer: Dialer, config: TunnelConfig) -> io::Result<(Self, PacketReceiver)> {
        let tunnel = Self::build(dialer, config, 1, false, true)?;
        let receiver = PacketReceiver(tunnel.output.clone(), 0, false);
        Ok((tunnel, receiver))
    }

    pub fn start_parallel(
        dialer: Dialer,
        config: TunnelConfig,
        writers: usize,
    ) -> io::Result<(Self, Vec<PacketReceiver>)> {
        Self::start_with_offload(dialer, config, writers, false)
    }

    /// With offload enabled, receivers must handle OutboundPacket::tcp_offload.
    pub fn start_with_offload(
        dialer: Dialer,
        config: TunnelConfig,
        writers: usize,
        tcp_offload: bool,
    ) -> io::Result<(Self, Vec<PacketReceiver>)> {
        if !(1..=16).contains(&writers) || writers > config.output_capacity {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid TUN writer count",
            ));
        }
        let tunnel = Self::build(dialer, config, writers, tcp_offload, true)?;
        let receivers = (0..writers)
            .map(|index| PacketReceiver(tunnel.output.clone(), index, false))
            .collect();
        Ok((tunnel, receivers))
    }

    fn build(
        dialer: Dialer,
        config: TunnelConfig,
        writers: usize,
        tcp_offload: bool,
        packets: bool,
    ) -> io::Result<Self> {
        let output = Output::new(config.output_capacity, writers, tcp_offload);
        output.logs.install_as_sink();
        let mut tunnel = Self {
            dialer,
            output: output.clone(),
            run: None,
            synthetic: None,
            ingress: watch::channel(None).0,
        };
        let config = tunnel.adopt_synthetic_pool(config);
        output.set_ipv6_mtu(config.stack.ipv6_mtu);
        output.journal.configure(config.flow_log_capacity);
        output
            .metrics
            .set_default_server(config.router.default_proxy_id());
        let run = Run::start(tunnel.dialer.clone(), config, output.clone(), packets)?;
        tunnel.ingress.send_replace(Some(run.ingress.clone()));
        tunnel.run = Some(run);
        Ok(tunnel)
    }

    fn adopt_synthetic_pool(&mut self, mut config: TunnelConfig) -> TunnelConfig {
        if let Some(dns) = &config.dns {
            match &self.synthetic {
                Some(pool) => {
                    if let Some(adopted) = dns.with_synthetic_pool(pool.clone()) {
                        config.dns = Some(adopted);
                    }
                }
                None => self.synthetic = dns.pool().cloned(),
            }
        }
        config
    }

    pub fn input(&self, packet: &[u8]) {
        if let Some(stack) = self.run.as_ref().and_then(|run| run.stack.as_ref()) {
            stack.input(packet);
        }
    }

    /// Each range contains an IP packet without its device prefix in the shared read buffer.
    pub fn input_owned_batch(
        &self,
        data: Vec<u8>,
        ranges: impl IntoIterator<Item = std::ops::Range<usize>>,
    ) {
        if let Some(stack) = self.run.as_ref().and_then(|run| run.stack.as_ref()) {
            stack.input_owned_batch(data.into(), ranges);
        }
    }

    /// Lets connections write to the device themselves while their lane is idle.
    pub fn set_direct_writer(&self, writer: Arc<crate::DirectWriter>) {
        self.output.set_direct(writer);
    }

    pub fn input_batch<'a>(&self, packets: impl IntoIterator<Item = &'a [u8]>) {
        if let Some(stack) = self.run.as_ref().and_then(|run| run.stack.as_ref()) {
            stack.input_batch(packets);
        }
    }

    pub fn stats(&self) -> TunnelStats {
        self.output.stats.snapshot(
            self.run.as_ref().map_or(0, |run| {
                run.stack
                    .as_ref()
                    .map_or(0, |s| s.active_connection_count())
                    + run.relay.socket_count()
            }),
            self.output.backlog(),
        )
    }

    pub fn tcp_buffered_bytes(&self) -> usize {
        self.run.as_ref().map_or(0, |run| {
            run.stack.as_ref().map_or(0, |s| s.tcp_buffered_bytes())
        })
    }

    pub fn reset_stats(&self) {
        self.output.stats.reset();
    }

    pub fn active_flows(&self) -> Vec<FlowReport> {
        self.output.journal.active()
    }

    pub fn traffic_ledger(&self) -> &TrafficLedger {
        &self.output.traffic
    }

    pub fn connection_metrics(&self) -> &ConnectionMetrics {
        &self.output.metrics
    }

    pub fn logs(&self) -> &LogBuffer {
        &self.output.logs
    }

    pub fn throughput_test(&self) -> &ThroughputTest {
        &self.output.throughput_test
    }

    pub fn recent_flows(&self) -> Vec<FlowReport> {
        self.output.journal.recent()
    }

    pub fn trim_memory(&self, critical: bool) -> usize {
        if let Some(run) = &self.run {
            run.client.close_sessions();
        }
        self.output.journal.trim(critical)
    }

    pub async fn path_changed(&mut self) -> io::Result<()> {
        if self.run.is_none() {
            return Err(closed());
        }
        let stranded = task::spawn_blocking(abandon_stranded)
            .await
            .map_err(io::Error::other)?;
        if stranded > 0 {
            self.output.logs.append(LogEntry::new(
                LogLevel::Info,
                LogScope::TRANSPORT,
                format!(
                    "Network path changed, resetting {stranded} connections left on the old path"
                ),
            ));
        }
        Ok(())
    }

    pub async fn switch(&mut self, config: TunnelConfig) -> io::Result<()> {
        self.reconfigure(self.dialer.clone(), config).await
    }

    pub fn update(&mut self, config: TunnelConfig) -> io::Result<()> {
        if self.run.is_none() {
            return Err(closed());
        }
        let config = self.adopt_synthetic_pool(config);
        let run = self.run.as_mut().ok_or_else(closed)?;
        let config = TunnelConfig {
            stack: run.config.stack.clone(),
            udp_buffer_budget: run.config.udp_buffer_budget,
            output_capacity: run.config.output_capacity,
            ..config
        };
        self.output.set_ipv6_mtu(config.stack.ipv6_mtu);
        self.output.journal.configure(config.flow_log_capacity);
        self.output
            .metrics
            .set_default_server(config.router.default_proxy_id());
        log_unresolved(&self.output, &config);
        run.relay.replace_config(config.clone());
        run.config = config;
        Ok(())
    }

    pub async fn reconfigure(&mut self, dialer: Dialer, config: TunnelConfig) -> io::Result<()> {
        if self.run.is_none() {
            return Err(closed());
        }
        let config = self.adopt_synthetic_pool(config);
        let run = self.run.as_mut().ok_or_else(closed)?;
        let capacity = config.output_capacity;
        let output = self.output.next();
        let replacement = Run::start(dialer.clone(), config, output.clone(), run.stack.is_some())?;
        output.reset(capacity);
        output.set_ipv6_mtu(replacement.config.stack.ipv6_mtu);
        output
            .metrics
            .set_default_server(replacement.config.router.default_proxy_id());
        output
            .journal
            .configure(replacement.config.flow_log_capacity);
        self.output = output;
        self.dialer = dialer;
        let previous = std::mem::replace(run, replacement);
        previous.stop().await;
        self.ingress.send_replace(Some(run.ingress.clone()));
        Ok(())
    }

    pub async fn shutdown(&mut self) {
        self.ingress.send_replace(None);
        self.output.close();
        if let Some(run) = self.run.take() {
            run.stop().await;
        }
        if let Some(pool) = self.synthetic.take() {
            pool.reset();
        }
    }
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "tunnel is closed")
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.output.logs.remove_as_sink();
        self.ingress.send_replace(None);
        self.output.close();
    }
}

#[derive(Debug)]
struct Run {
    config: TunnelConfig,
    relay: Arc<Relay>,
    client: ProxyClient,
    stack: Option<Arc<Stack>>,
    ingress: Arc<Ingress>,
    timer: Option<thread::JoinHandle<()>>,
    worker: Option<JoinHandle<()>>,
    stop: Option<oneshot::Sender<()>>,
}

impl Run {
    fn start(
        dialer: Dialer,
        config: TunnelConfig,
        output: Arc<Output>,
        packets: bool,
    ) -> io::Result<Self> {
        let runtime = Handle::try_current().map_err(io::Error::other)?;
        if config.output_capacity < output.writer_count()
            || config.udp_buffer_budget > Semaphore::MAX_PERMITS
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid tunnel capacity",
            ));
        }
        let (tcp, accepts) = mpsc::channel(config.stack.max_connections.clamp(1, 1024));
        let (udp, datagrams) = mpsc::channel(256);
        let relay = Arc::new(Relay::new(dialer, config.clone(), output.clone()));
        log_unresolved(&output, &config);
        let ingress = Arc::new(Ingress {
            relay: relay.clone(),
            budget: Arc::new(Semaphore::new(config.udp_buffer_budget)),
            budget_warning: Throttle::default(),
            tcp,
            udp,
        });
        let (stack, timer) = if packets {
            let stack = Arc::new(Stack::with_clock(
                config.stack.clone(),
                ingress.clone(),
                now,
            ));
            let timer_stack = stack.clone();
            let timer = thread::Builder::new()
                .name("anywhere-ip".into())
                .spawn(move || timer_stack.run_timer())?;
            (Some(stack), Some(timer))
        } else {
            (None, None)
        };
        let (stop, stopped) = oneshot::channel();
        let client = relay.client.clone();
        let worker = runtime.spawn(dispatch(relay.clone(), accepts, datagrams, stopped));
        Ok(Self {
            config,
            relay,
            client,
            stack,
            ingress,
            timer,
            worker: Some(worker),
            stop: Some(stop),
        })
    }

    fn cancel(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
            if let Some(stack) = &self.stack {
                stack.shutdown();
            }
        }
    }

    async fn stop(mut self) {
        self.cancel();
        if let Some(worker) = self.worker.take() {
            let _ = worker.await;
        }
        if let Some(timer) = self.timer.take() {
            let _ = task::spawn_blocking(move || timer.join()).await;
        }
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        self.cancel();
    }
}

enum Incoming {
    Tun(PendingConnection),
    Socket(Accepted),
    Multiplexed(Multiplexed),
    Hysteria(Box<HysteriaStream>),
}

#[derive(Debug)]
pub(crate) struct Ingress {
    relay: Arc<Relay>,
    budget: Arc<Semaphore>,
    budget_warning: Throttle,
    tcp: mpsc::Sender<Incoming>,
    udp: mpsc::Sender<Vec<Datagram>>,
}

impl Ingress {
    pub(crate) fn accept_socket(&self, socket: Accepted) -> io::Result<()> {
        self.accept_stream(Incoming::Socket(socket))
    }

    pub(crate) fn accept_multiplexed(&self, stream: Multiplexed) -> io::Result<()> {
        self.accept_stream(Incoming::Multiplexed(stream))
    }

    pub(crate) fn accept_hysteria(&self, stream: HysteriaStream) -> io::Result<()> {
        self.accept_stream(Incoming::Hysteria(Box::new(stream)))
    }

    fn accept_stream(&self, stream: Incoming) -> io::Result<()> {
        self.tcp.try_send(stream).map_err(|error| {
            self.relay.output.stats.failed.fetch_add(1, Relaxed);
            match error {
                mpsc::error::TrySendError::Closed(_) => closed(),
                mpsc::error::TrySendError::Full(_) => io::ErrorKind::WouldBlock.into(),
            }
        })
    }

    pub(crate) fn datagram(
        &self,
        source: SocketAddr,
        destination: Destination,
        payload: &[u8],
        route: Arc<ReturnPath>,
    ) {
        if let Ok(slot) = self.udp.try_reserve()
            && let Some(data) = Datagram::socket(source, destination, payload, route, &self.budget)
        {
            slot.send(vec![data]);
        } else {
            self.relay.output.stats.dropped_udp.fetch_add(1, Relaxed);
        }
    }
}

impl Handler for Ingress {
    fn filter(&self, source: SocketAddr, destination: SocketAddr) -> Verdict {
        self.relay.admit_syn(source, destination)
    }

    fn output(&self, packets: Vec<OutboundPacket>) {
        self.relay.output.push(packets);
    }

    fn output_tcp(&self, shard: usize, packets: Vec<OutboundPacket>) {
        self.relay.output.push_to(shard, packets);
    }

    fn output_tcp_packet(&self, shard: usize, packet: OutboundPacket) {
        self.relay.output.push_to(shard, [packet]);
    }

    fn accept(&self, connection: PendingConnection) {
        if self.tcp.try_send(Incoming::Tun(connection)).is_err() {
            self.relay.output.stats.failed.fetch_add(1, Relaxed);
        }
    }

    fn datagrams(&self, batch: Vec<InboundDatagram>) {
        let output = &self.relay.output;
        let count = batch.len();
        let Ok(slot) = self.udp.try_reserve() else {
            output.stats.dropped_udp.fetch_add(count as u64, Relaxed);
            return;
        };
        let admitted: Vec<_> = batch
            .into_iter()
            .filter_map(|datagram| Datagram::new(datagram, &self.budget))
            .collect();
        let dropped = count - admitted.len();
        if dropped > 0 {
            output.stats.dropped_udp.fetch_add(dropped as u64, Relaxed);
            if self.budget_warning.note(PRESSURE_LOG_INTERVAL) {
                self.relay.log(LogEntry::new(
                    LogLevel::Warning,
                    LogScope::UDP,
                    "Uplink buffer full",
                ));
            }
        }
        if !admitted.is_empty() {
            slot.send(admitted);
        }
    }
}

fn log_unresolved(output: &Output, config: &TunnelConfig) {
    for name in config.router.unresolved_rule_sets() {
        let mut entry = LogEntry::new(LogLevel::Warning, LogScope::ROUTING, "Proxy not found");
        entry.subject = Some(name);
        output.logs.append(entry);
    }
}

async fn dispatch(
    relay: Arc<Relay>,
    mut accepts: mpsc::Receiver<Incoming>,
    mut datagrams: mpsc::Receiver<Vec<Datagram>>,
    mut stopped: oneshot::Receiver<()>,
) {
    let mut tcp = JoinSet::new();
    let mut flows = JoinSet::<Key>::new();
    let mut udp = UdpPlane::new(relay.clone());
    let max_connections = relay.config().stack.max_connections.max(1);
    loop {
        tokio::select! {
            _ = &mut stopped => break,
            () = relay.revalidate.notified() => udp.revalidate(),
            Some(connection) = accepts.recv(), if tcp.len() < max_connections => {
                let relay = relay.clone();
                match connection {
                    Incoming::Tun(pending) => if let Some((stream, target)) = relay.accept(pending) {
                        tcp.spawn(async move { relay.tcp(stream, target).await; });
                    },
                    Incoming::Socket(socket) => {
                        tcp.spawn(async move { relay.socket_tcp(socket).await; });
                    }
                    Incoming::Multiplexed(stream) => {
                        tcp.spawn(async move { relay.multiplexed_tcp(stream).await; });
                    }
                    Incoming::Hysteria(stream) => {
                        tcp.spawn(async move { relay.hysteria_tcp(*stream).await; });
                    }
                }
            }
            Some(batch) = datagrams.recv() => {
                for datagram in batch {
                    udp.accept(datagram, &mut flows);
                }
            }
            Some(result) = tcp.join_next(), if !tcp.is_empty() => {
                if result.is_err() {
                    relay.output.stats.failed.fetch_add(1, Relaxed);
                }
            }
            Some(result) = flows.join_next_with_id(), if !flows.is_empty() => {
                match result {
                    Ok((id, key)) => udp.remove(key, id),
                    Err(error) => {
                        udp.remove_failed(error.id());
                        if !error.is_cancelled() {
                            relay.output.stats.failed.fetch_add(1, Relaxed);
                        }
                    }
                }
            }
        }
    }
    tokio::join!(tcp.shutdown(), flows.shutdown());
    relay.client.close_sessions();
    relay.output.stats.udp_flows.store(0, Relaxed);
}
