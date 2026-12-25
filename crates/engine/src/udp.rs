use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use anywhere_core::LogScope;
use anywhere_core::models::ProxyEndpointCommand;
use anywhere_core::networking::dns::DnsQuestion;
use anywhere_core::networking::routing::{RouteMatch, RouteTarget};
use anywhere_core::settings::QuicPolicy;
use anywhere_core::utilities::log_buffer::{LogEntry, LogLevel};
use anywhere_ip::{InboundDatagram, Unreachable};
use bytes::Bytes;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::task::{AbortHandle, Id, JoinSet};
use tokio::time::{Instant, timeout};

use crate::journal::{Meter, now};
use crate::relay::{Action, Connection, PRESSURE_LOG_INTERVAL, Plan, Relay, Target, Throttle};
use crate::sniff::{self, QuicProbe};
use crate::socket::{Destination, Reply, ReturnPath};
use crate::throughput_test::{THROUGHPUT_TEST_HOST, ThroughputTest};
use crate::{Flow, FlowState, OutboundPacket, Protocol, Route, TunnelConfig};

const PENDING_LIMIT: usize = 64 * 1024;
const QUEUE_LIMIT: usize = 1024 * 1024;
const DATAGRAM_LIMIT: usize = 1024;
const MAX_AGE: Duration = Duration::from_millis(200);
const BATCH_LIMIT: usize = 32;
const PENDING_SNIFFS: usize = 256;
const PENDING_RESOLUTIONS: usize = 256;
const QUIC_BLOCKS: usize = 1024;
const QUIC_BLOCK_IDLE: Duration = Duration::from_secs(30);
const LOGGED_BLOCKS: usize = 4096;
const LOGGED_DNS_REJECTS: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Key {
    flow: Flow,
    association: u64,
    domain: Option<Arc<str>>,
}

enum Packet {
    Tun(InboundDatagram),
    Socket {
        source: SocketAddr,
        destination: Destination,
        payload: Bytes,
        route: Arc<ReturnPath>,
    },
}

impl Packet {
    fn payload(&self) -> &[u8] {
        match self {
            Self::Tun(packet) => packet.payload(),
            Self::Socket { payload, .. } => payload,
        }
    }

    fn key(&self) -> Key {
        let (source, destination, association, domain) = match self {
            Self::Tun(packet) => (packet.source(), packet.destination(), 0, None),
            Self::Socket {
                source,
                destination,
                route,
                ..
            } => (
                *source,
                destination.address(),
                route.id,
                destination.domain().cloned(),
            ),
        };
        Key {
            flow: Flow {
                command: ProxyEndpointCommand::Udp,
                source,
                destination,
            },
            association,
            domain,
        }
    }

    fn unreachable(&self, reason: Unreachable) -> Option<OutboundPacket> {
        match self {
            Self::Tun(packet) => OutboundPacket::unreachable(reason, packet),
            Self::Socket { .. } => None,
        }
    }
}

pub(crate) struct Datagram {
    packet: Packet,
    _permit: OwnedSemaphorePermit,
    queued: Option<Instant>,
}

impl Datagram {
    pub fn socket(
        source: SocketAddr,
        destination: Destination,
        payload: &[u8],
        route: Arc<ReturnPath>,
        budget: &Arc<Semaphore>,
    ) -> Option<Self> {
        let permit = budget
            .clone()
            .try_acquire_many_owned((payload.len() + 48) as u32)
            .ok()?;
        Some(Self {
            packet: Packet::Socket {
                source,
                destination,
                payload: Bytes::copy_from_slice(payload),
                route,
            },
            _permit: permit,
            queued: None,
        })
    }

    pub fn new(packet: InboundDatagram, budget: &Arc<Semaphore>) -> Option<Self> {
        let cost = packet.payload().len() + 48;
        let permit = budget.clone().try_acquire_many_owned(cost as u32).ok()?;
        Some(Self {
            packet: Packet::Tun(packet),
            _permit: permit,
            queued: None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Cause {
    Policy,
    Proxied(Option<String>),
    Rejected,
}

struct Block {
    cause: Cause,
    deadline: Duration,
}

#[derive(Default)]
struct Gauge {
    count: AtomicUsize,
    warned: AtomicBool,
}

struct Slot<'a>(&'a Gauge, usize);

impl Gauge {
    fn enter(&self, limit: usize, relay: &Relay, message: &'static str) -> Option<Slot<'_>> {
        if self.count.fetch_add(1, Relaxed) >= limit {
            self.count.fetch_sub(1, Relaxed);
            if !self.warned.swap(true, Relaxed) {
                relay.log(LogEntry::new(LogLevel::Warning, LogScope::UDP, message));
            }
            return None;
        }
        Some(Slot(self, limit))
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        if self.0.count.fetch_sub(1, Relaxed) - 1 <= self.1 / 2 {
            self.0.warned.store(false, Relaxed);
        }
    }
}

#[derive(Default)]
pub(crate) struct Shared {
    blocks: Mutex<HashMap<Key, Block>>,
    sniffs: Gauge,
    resolutions: Gauge,
}

impl Shared {
    fn blocks(&self) -> MutexGuard<'_, HashMap<Key, Block>> {
        self.blocks.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn block(&self, flow: Key, cause: Cause) {
        let mut blocks = self.blocks();
        if !blocks.contains_key(&flow)
            && blocks.len() >= QUIC_BLOCKS
            && let Some(oldest) = blocks
                .iter()
                .min_by_key(|(_, block)| block.deadline)
                .map(|(flow, _)| flow.clone())
        {
            blocks.remove(&oldest);
        }
        blocks.insert(
            flow,
            Block {
                cause,
                deadline: now() + QUIC_BLOCK_IDLE,
            },
        );
    }
}

struct Entry {
    handle: AbortHandle,
    uplink: Arc<Uplink>,
    quic: bool,
}

pub(crate) struct UdpPlane {
    relay: Arc<Relay>,
    shared: Arc<Shared>,
    flows: HashMap<Key, Entry>,
    logged_blocks: HashSet<Flow>,
    logged_rejects: (u64, HashSet<String>),
    pressure: Throttle,
}

impl UdpPlane {
    pub fn new(relay: Arc<Relay>) -> Self {
        Self {
            relay,
            shared: Arc::default(),
            flows: HashMap::new(),
            logged_blocks: HashSet::new(),
            logged_rejects: (0, HashSet::new()),
            pressure: Throttle::default(),
        }
    }

    fn publish(&self) {
        self.relay
            .output
            .stats
            .udp_flows
            .store(self.flows.len(), Relaxed);
    }

    fn reply(&self, data: &Datagram, reason: Unreachable) {
        if let Some(reply) = data.packet.unreachable(reason) {
            self.relay.output.push(vec![reply]);
        }
    }

    fn reply_empty(&self, data: &Datagram) {
        let Packet::Tun(packet) = &data.packet else {
            return;
        };
        if let Ok(query) = DnsQuestion::parse(packet.payload())
            && let Some(response) = OutboundPacket::datagram(
                &query.answer(&[], 0),
                packet.destination(),
                packet.source(),
            )
        {
            self.relay.output.push(vec![response]);
        }
    }

    fn forward_query(
        &mut self,
        config: &TunnelConfig,
        key: Key,
        data: Datagram,
        upstream: IpAddr,
        tasks: &mut JoinSet<Key>,
    ) {
        let flow = key.flow;
        if let Some(entry) = self.flows.get(&key) {
            entry.push(data, &self.relay);
            return;
        }
        let mut target = self.relay.target(config, upstream);
        if let Action::Reject(rule_set) = &target.action {
            let output = &self.relay.output;
            output.stats.rejected.fetch_add(1, Relaxed);
            output.journal.record(
                flow,
                Protocol::Dns,
                Some(target.host.clone()),
                RouteTarget::Reject,
                rule_set.clone(),
                FlowState::Rejected,
            );
        }
        if !matches!(target.action, Action::Route(_)) {
            self.reply_empty(&data);
            return;
        }
        if !self.make_room(config) {
            self.relay.output.stats.dropped_udp.fetch_add(1, Relaxed);
            return;
        }
        target.domain = true;
        target.pinned = true;
        self.spawn(key, data, Protocol::Dns, false, target, tasks);
    }

    fn log_block(
        &mut self,
        config: &TunnelConfig,
        flow: Flow,
        protocol: Protocol,
        host: Option<String>,
    ) {
        self.relay.output.stats.rejected.fetch_add(1, Relaxed);
        if self.logged_blocks.len() >= LOGGED_BLOCKS {
            self.logged_blocks.clear();
        }
        if !self.logged_blocks.insert(flow) {
            return;
        }
        let host = host.or_else(|| self.relay.domain_of(config, flow.destination.ip()));
        self.relay.output.journal.record(
            flow,
            protocol,
            host,
            RouteTarget::Reject,
            None,
            FlowState::Rejected,
        );
    }

    fn block(&mut self, config: &TunnelConfig, flow: Flow, data: &Datagram, protocol: Protocol) {
        self.log_block(config, flow, protocol, None);
        self.reply(data, Unreachable::Port);
    }

    fn record_dns_reject(
        &mut self,
        config: &TunnelConfig,
        flow: Flow,
        domain: String,
        matched: RouteMatch,
    ) {
        let version = config.router.version();
        let (logged, rejects) = &mut self.logged_rejects;
        if *logged != version || rejects.len() >= LOGGED_DNS_REJECTS {
            *logged = version;
            rejects.clear();
        }
        if !rejects.insert(domain.clone()) {
            return;
        }
        self.relay.output.journal.record(
            flow,
            Protocol::Dns,
            Some(domain),
            RouteTarget::Reject,
            config.router.rule_set(matched),
            FlowState::Rejected,
        );
    }

    fn reply_to_blocked(&self, key: &Key, data: &Datagram, protocol: Protocol) -> bool {
        let mut blocks = self.shared.blocks();
        let Some(block) = blocks.get_mut(key) else {
            return false;
        };
        let now = now();
        if now > block.deadline {
            blocks.remove(key);
            return false;
        }
        if let Cause::Proxied(Some(host)) = &block.cause {
            let port = key.flow.destination.port();
            let admitted = if protocol == Protocol::Quic {
                self.relay.admits(Protocol::Quic, host, port, false)
            } else {
                self.relay.is_quic_only(host, port)
            };
            if admitted {
                blocks.remove(key);
                return false;
            }
        }
        block.deadline = now + QUIC_BLOCK_IDLE;
        let silent = block.cause == Cause::Rejected;
        drop(blocks);
        if !silent {
            self.reply(data, Unreachable::Port);
        }
        true
    }

    fn make_room(&mut self, config: &TunnelConfig) -> bool {
        if self.flows.len() < config.max_udp_flows {
            return true;
        }
        if let Some(victim) = self.relay.output.journal.evict(ProxyEndpointCommand::Udp) {
            // The journal cancelled the exact task. Multiple associations or
            // hostnames can share the same address pair.
            self.flows
                .retain(|_, entry| entry.uplink.id.load(Relaxed) != victim);
            return true;
        }
        if self.pressure.note(PRESSURE_LOG_INTERVAL) {
            self.relay.log(LogEntry::new(
                LogLevel::Error,
                LogScope::UDP,
                "Flow table full",
            ));
        }
        false
    }

    pub fn accept(&mut self, data: Datagram, tasks: &mut JoinSet<Key>) {
        let config = self.relay.config();
        let relay = self.relay.clone();
        let output = &relay.output;
        let packet = &data.packet;
        let key = packet.key();
        let flow = key.flow;
        let destination = flow.destination;
        if matches!(packet, Packet::Tun(_)) {
            if ThroughputTest::intercepts(destination, &config) {
                if let Some(entry) = self.flows.get(&key) {
                    entry.push(data, &self.relay);
                } else if output.throughput_test.is_armed() && self.make_room(&config) {
                    let target = Target::pinned(THROUGHPUT_TEST_HOST, Route::Direct);
                    self.spawn(key, data, Protocol::Udp, false, target, tasks);
                } else {
                    self.reply(&data, Unreachable::Port);
                }
                return;
            }
            let resolver = config
                .dns
                .as_deref()
                .and_then(|dns| dns.resolver())
                .filter(|resolver| resolver.address == destination.ip());
            if resolver.is_some() && destination.port() != 53 {
                self.reply(&data, Unreachable::Port);
                return;
            }
            if destination.port() == 53
                && let Some(dns) = &config.dns
                && let Some(intercepted) =
                    dns.intercept(destination.ip(), packet.payload(), config.router.as_ref())
                && let Some(response) =
                    OutboundPacket::datagram(&intercepted.answer, destination, flow.source)
            {
                output.stats.dns_answers.fetch_add(1, Relaxed);
                if let Some((domain, matched)) = intercepted.rejected {
                    self.record_dns_reject(&config, flow, domain, matched);
                }
                output.push(vec![response]);
                return;
            }
            if let Some(resolver) = resolver {
                self.forward_query(&config, key, data, resolver.upstream, tasks);
                return;
            }
        }
        let protocol = if destination.port() == 53 {
            Protocol::Dns
        } else {
            sniff::udp(packet.payload())
        };
        let quic = self
            .flows
            .get(&key)
            .map_or(protocol == Protocol::Quic, |entry| entry.quic);
        if config.block_udp && destination.port() != 53 {
            self.block(&config, flow, &data, protocol);
            return;
        }
        if quic && config.quic_policy == QuicPolicy::Blocked {
            self.shared.block(key, Cause::Policy);
            self.block(&config, flow, &data, Protocol::Quic);
            return;
        }
        if config.block_stun && protocol == Protocol::Stun {
            self.block(&config, flow, &data, protocol);
            return;
        }
        if let Some(entry) = self.flows.get(&key) {
            entry.push(data, &self.relay);
            return;
        }
        if self.reply_to_blocked(&key, &data, protocol) {
            return;
        }
        let target = match packet {
            Packet::Tun(_) => {
                if self.relay.rejects(&config, destination.ip()) {
                    return;
                }
                self.relay.target(&config, destination.ip())
            }
            Packet::Socket { route, .. } => {
                let mut target =
                    self.relay
                        .socket_target(&config, destination, key.domain.as_deref());
                target.origin = route.origin;
                target
            }
        };
        match &target.action {
            Action::Reject(rule_set) => {
                output.stats.rejected.fetch_add(1, Relaxed);
                output.journal.record(
                    flow,
                    protocol,
                    target.domain(),
                    RouteTarget::Reject,
                    rule_set.clone(),
                    FlowState::Rejected,
                );
                return;
            }
            Action::Unreachable => {
                self.reply(&data, Unreachable::Port);
                return;
            }
            Action::Route(_) => {}
        }
        if !self.make_room(&config) {
            output.stats.dropped_udp.fetch_add(1, Relaxed);
            return;
        }
        self.spawn(key, data, protocol, quic, target, tasks);
    }

    fn spawn(
        &mut self,
        key: Key,
        data: Datagram,
        protocol: Protocol,
        quic: bool,
        target: Target,
        tasks: &mut JoinSet<Key>,
    ) {
        let relay = self.relay.clone();
        let shared = self.shared.clone();
        let flow = key.flow;
        let (reply, mut closed) = match &data.packet {
            Packet::Tun(_) => (None, None),
            Packet::Socket {
                route, destination, ..
            } => {
                let Ok(reply) = (route.open)(destination) else {
                    relay.output.stats.failed.fetch_add(1, Relaxed);
                    return;
                };
                (Some(reply), Some(route.closed.clone()))
            }
        };
        let uplink = Arc::new(Uplink {
            reply,
            ..Uplink::default()
        });
        uplink.push(data, &relay);
        let receiver = uplink.clone();
        let task_key = key.clone();
        let handle = tasks.spawn(async move {
            let meter = relay
                .output
                .journal
                .start(flow, protocol, relay.config().udp_idle_timeout);
            receiver.id.store(meter.id(), Relaxed);
            tokio::select! {
                () = meter.cancelled() => (),
                _ = async { closed.as_mut().unwrap().changed().await }, if closed.is_some() => (),
                () = forward(&relay, &shared, &task_key, receiver, protocol, target, &meter) => (),
            }
            task_key
        });
        self.flows.insert(
            key,
            Entry {
                handle,
                uplink,
                quic,
            },
        );
        self.publish();
    }

    pub fn revalidate(&mut self) {
        let config = self.relay.config();
        let policy = config.quic_policy;
        self.shared.blocks().retain(|_, block| match block.cause {
            Cause::Policy => policy == QuicPolicy::Blocked,
            Cause::Proxied(_) => policy == QuicPolicy::Automatic,
            Cause::Rejected => true,
        });
        let mut closing = Vec::new();
        for (key, entry) in &self.flows {
            if !entry.quic {
                continue;
            }
            let routed = entry.uplink.routed();
            let cause = match (policy, routed) {
                (QuicPolicy::Blocked, _) => Cause::Policy,
                (QuicPolicy::Automatic, Some((true, host)))
                    if !self.relay.is_quic_only(&host, key.flow.destination.port()) =>
                {
                    Cause::Proxied(Some(host))
                }
                _ => continue,
            };
            closing.push((key.clone(), cause));
        }
        for (flow, cause) in closing {
            if let Some(entry) = self.flows.remove(&flow) {
                entry.handle.abort();
            }
            self.shared.block(flow, cause);
        }
        self.publish();
    }

    pub fn remove(&mut self, flow: Key, id: Id) {
        if self
            .flows
            .get(&flow)
            .is_some_and(|entry| entry.handle.id() == id)
        {
            self.flows.remove(&flow);
            self.publish();
        }
    }

    pub fn remove_failed(&mut self, id: Id) {
        self.flows.retain(|_, entry| entry.handle.id() != id);
        self.publish();
    }
}

impl Entry {
    fn push(&self, data: Datagram, relay: &Relay) {
        self.uplink.push(data, relay);
    }
}

#[derive(Default)]
struct Uplink {
    reply: Option<Reply>,
    id: std::sync::atomic::AtomicU64,
    queue: Mutex<Queue>,
    ready: Notify,
    routed: Mutex<Option<(bool, String)>>,
    warned: AtomicBool,
}

#[derive(Default)]
struct Queue {
    packets: VecDeque<Datagram>,
    bytes: usize,
    connected: bool,
}

impl Queue {
    fn pop(&mut self) -> Option<Datagram> {
        let data = self.packets.pop_front()?;
        self.bytes -= data.packet.payload().len();
        Some(data)
    }
}

impl Uplink {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn routed(&self) -> Option<(bool, String)> {
        self.routed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn note_drop(&self, relay: &Relay, flow: Option<Flow>, count: u64) {
        if count == 0 {
            return;
        }
        relay.output.stats.dropped_udp.fetch_add(count, Relaxed);
        if !self.warned.swap(true, Relaxed) {
            let mut entry = LogEntry::new(LogLevel::Warning, LogScope::UDP, "Uplink buffer full");
            entry.subject = flow.map(|flow| format!("{} -> {}", flow.source, flow.destination));
            relay.log(entry);
        }
    }

    fn push(&self, mut data: Datagram, relay: &Relay) {
        let flow = data.packet.key().flow;
        let mut queue = self.lock();
        let bytes = data.packet.payload().len();
        let mut lost = 0;
        if queue.connected {
            data.queued = Some(Instant::now());
            while queue.bytes + bytes > QUEUE_LIMIT || queue.packets.len() >= DATAGRAM_LIMIT {
                queue.pop();
                lost += 1;
            }
        } else if queue.bytes + bytes > PENDING_LIMIT || queue.packets.len() >= DATAGRAM_LIMIT {
            drop(queue);
            self.note_drop(relay, Some(flow), 1);
            return;
        }
        queue.bytes += bytes;
        let wake = queue.packets.is_empty() || !queue.connected;
        queue.packets.push_back(data);
        drop(queue);
        if wake {
            self.ready.notify_one();
        }
        self.note_drop(relay, Some(flow), lost);
    }

    async fn next(&self) -> Datagram {
        loop {
            if let Some(data) = self.lock().pop() {
                return data;
            }
            self.ready.notified().await;
        }
    }

    fn fill_batch(&self, batch: &mut Vec<Datagram>, mut size: usize) {
        let mut queue = self.lock();
        while batch.len() < BATCH_LIMIT {
            let Some(next) = queue.packets.front() else {
                break;
            };
            size += next.packet.payload().len();
            if size > PENDING_LIMIT {
                break;
            }
            if let Some(next) = queue.pop() {
                batch.push(next);
            }
        }
    }

    async fn quic_host(&self) -> Option<String> {
        let mut probe = QuicProbe::default();
        let mut total = 0;
        for index in 0..4 {
            let packet = loop {
                if let Some(data) = self.lock().packets.get(index) {
                    let payload = data.packet.payload();
                    total += payload.len();
                    if total > sniff::LIMIT {
                        return None;
                    }
                    break payload.to_vec();
                }
                self.ready.notified().await;
            };
            if let Some(host) = probe.feed(&packet) {
                return host;
            }
        }
        None
    }

    fn reply_first(&self, relay: &Relay, reason: Unreachable) {
        if let Some(data) = self.lock().pop()
            && let Some(reply) = data.packet.unreachable(reason)
        {
            relay.output.push(vec![reply]);
        }
    }
}

async fn forward(
    relay: &Relay,
    shared: &Shared,
    key: &Key,
    queue: Arc<Uplink>,
    protocol: Protocol,
    target: Target,
    meter: &Meter<'_>,
) {
    let flow = key.flow;
    let output = &relay.output;
    let config = relay.config();
    let mut sniffed = None;
    if protocol == Protocol::Quic
        && config.sniffing
        && !target.domain
        && !target.pinned
        && let Some(_slot) = shared
            .sniffs
            .enter(PENDING_SNIFFS, relay, "Pending-sniff table full")
    {
        sniffed = timeout(sniff::DEADLINE, queue.quic_host())
            .await
            .unwrap_or(None);
    }
    let router = relay.config().router.clone();
    let selected = relay
        .select(router.as_ref(), flow, &target, protocol, sniffed.as_deref())
        .await;
    let domain = target.domain();
    let mut decision = match selected.unwrap_or(target.action) {
        Action::Route(decision) => decision,
        Action::Reject(rule_set) => {
            shared.block(key.clone(), Cause::Rejected);
            relay.reject(meter, protocol, domain.or(sniffed), rule_set);
            return;
        }
        Action::Unreachable => return,
    };
    let mut overridden = false;
    if !target.pinned
        && let Some(host) = sniffed.as_deref()
    {
        match relay.override_for(router.as_ref(), router.match_domain(host)) {
            Some(Action::Reject(rule_set)) => {
                shared.block(key.clone(), Cause::Rejected);
                relay.reject(meter, protocol, sniffed, rule_set);
                return;
            }
            Some(Action::Route(routed)) => {
                decision = routed;
                overridden = true;
            }
            _ => {}
        }
    }
    if target.lookup
        && !overridden
        && let Some(_slot) =
            shared
                .resolutions
                .enter(PENDING_RESOLUTIONS, relay, "Pending-resolution table full")
    {
        let matched = relay.resolve_ip_rule(router.as_ref(), &target.host).await;
        match relay.override_for(router.as_ref(), matched) {
            Some(Action::Reject(rule_set)) => {
                relay.reject(meter, protocol, domain.clone(), rule_set);
                return;
            }
            Some(Action::Route(resolved)) => decision = resolved,
            _ => {}
        }
    }
    let policy_host = domain.or(sniffed);
    let host = policy_host.clone().unwrap_or_else(|| target.host.clone());
    let proxied = match &decision.route {
        Route::Proxy(config) => {
            !config.is_direct() || config.chain.as_ref().is_some_and(|chain| !chain.is_empty())
        }
        _ => false,
    };
    if !target.pinned
        && protocol == Protocol::Quic
        && proxied
        && relay.config().quic_policy == QuicPolicy::Automatic
    {
        let relays = matches!(&decision.route, Route::Proxy(config) if config.relays_udp());
        if !relays || !relay.admits(Protocol::Quic, &host, flow.destination.port(), false) {
            shared.block(key.clone(), Cause::Proxied(relays.then(|| host.clone())));
            relay.reject(meter, protocol, policy_host, None);
            queue.reply_first(relay, Unreachable::Port);
            return;
        }
    }
    *queue.routed.lock().unwrap_or_else(PoisonError::into_inner) = Some((proxied, host));
    let plan = Plan {
        decision,
        host: target.host,
        protocol,
        policy_host,
        pinned: target.pinned,
    };
    let endpoint = format!("{}:{}", plan.host, flow.destination.port());
    let remote = match relay.connect(flow, plan, meter).await {
        Ok(remote) => remote,
        Err((reason, _)) => {
            queue.reply_first(relay, reason);
            return;
        }
    };
    queue.lock().connected = true;
    let direct = match &remote {
        Connection::Udp { socket, .. } => {
            meter.diagnostics(socket.diagnostics());
            Some(socket)
        }
        _ => None,
    };
    let closed_by_proxy = || {
        if meter.unanswered().is_some() {
            relay.warn_unanswered(LogScope::UDP, &endpoint, meter);
        }
    };
    let upload = async {
        let mut batch = Vec::new();
        let mut payloads = Vec::new();
        let mut warned = false;
        loop {
            let data = queue.next().await;
            if data.queued.is_some_and(|time| time.elapsed() > MAX_AGE) {
                queue.note_drop(relay, Some(flow), 1);
                continue;
            }
            let mut size = data.packet.payload().len();
            if let Some(socket) = direct {
                batch.push(data);
                queue.fill_batch(&mut batch, size);
                let result = if batch.len() == 1 {
                    remote.send_datagram(batch[0].packet.payload()).await
                } else {
                    size = 0;
                    for item in &batch {
                        if item.queued.is_some_and(|time| time.elapsed() > MAX_AGE) {
                            queue.note_drop(relay, Some(flow), 1);
                            continue;
                        }
                        let bytes = item.packet.payload();
                        size += bytes.len();
                        payloads.push(Bytes::copy_from_slice(bytes));
                    }
                    let result = socket.send_batch(&payloads).await;
                    payloads.clear();
                    result
                };
                batch.clear();
                meter.diagnostics(socket.diagnostics());
                if let Err(error) = result {
                    if !warned {
                        warned = true;
                        relay.warn_failure(LogScope::UDP, "Send failed", &endpoint, &error, meter);
                    }
                    continue;
                }
            } else if let Err(error) = remote.send_datagram(data.packet.payload()).await {
                relay.report_broken(LogScope::UDP, "Send failed", &endpoint, &error, meter);
                if error.root().is_peer_close() {
                    closed_by_proxy();
                }
                return;
            }
            output.stats.uploaded.fetch_add(size as u64, Relaxed);
            meter.upload(size);
        }
    };
    let download = async {
        let mut batch = Vec::new();
        let mut framed = Vec::new();
        loop {
            if let Some(socket) = direct {
                let room = if queue.reply.is_some() {
                    BATCH_LIMIT
                } else {
                    output.room(0).await
                };
                if room == 0 {
                    return FlowState::Cancelled;
                }
                let result = socket
                    .receive_batch(BATCH_LIMIT.min(room), &mut batch)
                    .await;
                meter.diagnostics(socket.diagnostics());
                if let Err(error) = result {
                    relay.report_broken(LogScope::UDP, "Receive failed", &endpoint, &error, meter);
                    return FlowState::RelayError;
                }
            } else {
                match remote.receive().await {
                    Ok(Some(data)) => batch.push(data),
                    Ok(None) => {
                        closed_by_proxy();
                        return FlowState::Closed;
                    }
                    Err(error) => {
                        if error.root().is_peer_close() {
                            closed_by_proxy();
                        }
                        relay.report_broken(
                            LogScope::UDP,
                            "Receive failed",
                            &endpoint,
                            &error,
                            meter,
                        );
                        return FlowState::RelayError;
                    }
                }
            }
            for bytes in batch.drain(..) {
                if let Some(reply) = &queue.reply {
                    if reply.send(&bytes, flow.source, &mut framed).await.is_err() {
                        output.stats.dropped_udp.fetch_add(1, Relaxed);
                        continue;
                    }
                } else {
                    let Some(packet) =
                        OutboundPacket::datagram(&bytes, flow.destination, flow.source)
                    else {
                        output.stats.dropped_udp.fetch_add(1, Relaxed);
                        continue;
                    };
                    if !output.send(packet).await {
                        return FlowState::Cancelled;
                    }
                }
                if meter.download(bytes.len()) == 4 {
                    meter.set_limit(relay.config().udp_stream_timeout);
                }
                output
                    .stats
                    .downloaded
                    .fetch_add(bytes.len() as u64, Relaxed);
            }
        }
    };
    let state = tokio::select! {
        () = upload => FlowState::RelayError,
        state = download => state,
        () = meter.expired() => FlowState::IdleTimeout,
    };
    if state == FlowState::RelayError {
        output.stats.failed.fetch_add(1, Relaxed);
    }
    meter.finish(state);
}
