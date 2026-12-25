use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use anywhere_core::models::ProxyEndpointCommand;
use anywhere_core::networking::routing::RouteTarget;
use anywhere_core::networking::transport::{
    ConnectionAttempt, TrafficLedger, TrafficMeter, UdpDiagnostics,
};
use anywhere_core::utilities::timing::{DeadlineRegistration, DeadlineSource, TickScheduler};
use anywhere_ip::TcpStream;
use tokio::sync::Notify;
use tokio::time::sleep;

use crate::{Flow, Protocol};

const PRESSURE_IDLE: Duration = Duration::from_secs(10);
const STREAM_REPLIES: u64 = 4;

pub(crate) use anywhere_core::utilities::monotonic_clock::now;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FlowState {
    Connecting,
    Established,
    Closed,
    Rejected,
    Unreachable,
    DialTimeout,
    IdleTimeout,
    RelayError,
    ResourceLimit,
    Cancelled,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FlowReport {
    pub id: u64,
    pub flow: Flow,
    pub protocol: Protocol,
    pub domain: Option<String>,
    pub route: RouteTarget,
    pub rule_set: Option<Arc<str>>,
    pub state: FlowState,
    pub started_at: Duration,
    pub elapsed: Duration,
    pub idle: Duration,
    pub connect_time: Option<Duration>,
    pub first_reply: Option<Duration>,
    pub uploaded_bytes: u64,
    pub downloaded_bytes: u64,
    pub replies: u64,
    pub udp_diagnostics: Option<UdpDiagnostics>,
}

#[derive(Debug, Default)]
pub(crate) struct Journal(Mutex<Entries>);

#[derive(Debug, Default)]
struct Entries {
    next: u64,
    active: HashMap<u64, Arc<Track>>,
    history: VecDeque<FlowReport>,
    capacity: usize,
}

#[derive(Debug)]
struct Track {
    state: Mutex<State>,
    cancel: Notify,
    expiry: Notify,
    registration: Mutex<Option<DeadlineRegistration>>,
    stream: Mutex<Option<Weak<TcpStream>>>,
}

impl Track {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn registration(&self) -> MutexGuard<'_, Option<DeadlineRegistration>> {
        self.registration
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl DeadlineSource for Track {
    fn next_deadline(&self) -> Option<Duration> {
        let state = self.lock();
        Some(state.last.saturating_add(state.limit))
    }

    fn fire(&self) {
        self.expiry.notify_waiters();
    }
}

#[derive(Debug)]
struct State {
    report: FlowReport,
    traffic: Option<TrafficMeter>,
    attempt: Option<ConnectionAttempt>,
    last: Duration,
    limit: Duration,
}

impl State {
    fn snapshot(&self) -> FlowReport {
        let now = now();
        FlowReport {
            elapsed: now.saturating_sub(self.report.started_at),
            idle: now.saturating_sub(self.last),
            ..self.report.clone()
        }
    }
}

impl Journal {
    fn lock(&self) -> MutexGuard<'_, Entries> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn configure(&self, capacity: usize) {
        let mut entries = self.lock();
        entries.capacity = capacity;
        while entries.history.len() > capacity {
            entries.history.pop_front();
        }
    }

    pub fn start(&self, flow: Flow, protocol: Protocol, limit: Duration) -> Meter<'_> {
        let mut entries = self.lock();
        entries.next = entries.next.wrapping_add(1);
        let id = entries.next;
        let started_at = now();
        let report = FlowReport {
            id,
            flow,
            protocol,
            domain: None,
            route: RouteTarget::Default,
            rule_set: None,
            state: FlowState::Connecting,
            started_at,
            elapsed: Duration::ZERO,
            idle: Duration::ZERO,
            connect_time: None,
            first_reply: None,
            uploaded_bytes: 0,
            downloaded_bytes: 0,
            replies: 0,
            udp_diagnostics: None,
        };
        let track = Arc::new(Track {
            state: Mutex::new(State {
                report,
                traffic: None,
                attempt: None,
                last: started_at,
                limit,
            }),
            cancel: Notify::new(),
            expiry: Notify::new(),
            registration: Mutex::new(None),
            stream: Mutex::new(None),
        });
        entries.active.insert(id, track.clone());
        Meter {
            journal: self,
            track,
        }
    }

    pub fn record(
        &self,
        flow: Flow,
        protocol: Protocol,
        domain: Option<String>,
        route: RouteTarget,
        rule_set: Option<Arc<str>>,
        state: FlowState,
    ) {
        if self.lock().capacity == 0 {
            return;
        }
        let meter = self.start(flow, protocol, Duration::ZERO);
        meter.classify(protocol, domain, route, rule_set);
        meter.finish(state);
    }

    pub fn evict(&self, command: ProxyEndpointCommand) -> Option<u64> {
        let tracks: Vec<_> = self.lock().active.values().cloned().collect();
        let now = now();
        let mut preferred: Option<(Duration, Arc<Track>)> = None;
        let mut fallback: Option<(Duration, Arc<Track>)> = None;
        for track in tracks {
            let state = track.state.lock().unwrap_or_else(PoisonError::into_inner);
            let report = &state.report;
            if report.flow.command != command
                || report.protocol == Protocol::Dns
                || !matches!(report.state, FlowState::Connecting | FlowState::Established)
            {
                continue;
            }
            let idle = now.saturating_sub(state.last);
            let first = match command {
                ProxyEndpointCommand::Tcp => report.state == FlowState::Connecting,
                ProxyEndpointCommand::Udp => report.replies < STREAM_REPLIES,
            };
            drop(state);
            let slot = if first {
                &mut preferred
            } else if idle >= PRESSURE_IDLE {
                &mut fallback
            } else {
                continue;
            };
            if slot.as_ref().is_none_or(|(longest, _)| idle > *longest) {
                *slot = Some((idle, track));
            }
        }
        let (_, victim) = preferred.or(fallback)?;
        let id = {
            let mut state = victim.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.report.state = FlowState::ResourceLimit;
            state.report.id
        };
        let stream = victim
            .stream
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .and_then(|stream| stream.upgrade());
        victim.cancel.notify_one();
        if let Some(stream) = stream {
            stream.abort();
        }
        Some(id)
    }

    pub fn active(&self) -> Vec<FlowReport> {
        let tracks: Vec<_> = self.lock().active.values().cloned().collect();
        let mut reports: Vec<_> = tracks
            .iter()
            .map(|track| {
                track
                    .state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .snapshot()
            })
            .collect();
        reports.sort_by_key(|report| report.id);
        reports
    }

    pub fn recent(&self) -> Vec<FlowReport> {
        self.lock().history.iter().cloned().collect()
    }

    pub fn trim(&self, critical: bool) -> usize {
        let tracks: Vec<_> = self.lock().active.values().cloned().collect();
        let mut count = 0;
        for track in tracks {
            let state = track.state.lock().unwrap_or_else(PoisonError::into_inner);
            let idle = now().saturating_sub(state.last);
            let udp = state.report.flow.command == ProxyEndpointCommand::Udp;
            let stale = (udp && state.report.replies < STREAM_REPLIES)
                || (critical && idle >= PRESSURE_IDLE);
            if stale {
                track.cancel.notify_one();
                count += 1;
            }
        }
        count
    }
}

pub(crate) struct Meter<'a> {
    journal: &'a Journal,
    track: Arc<Track>,
}

impl Meter<'_> {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.track
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub fn id(&self) -> u64 {
        self.lock().report.id
    }

    pub fn classify(
        &self,
        protocol: Protocol,
        domain: Option<String>,
        route: RouteTarget,
        rule_set: Option<Arc<str>>,
    ) {
        let mut state = self.lock();
        state.report.protocol = protocol;
        state.report.domain = domain;
        state.report.route = route;
        state.report.rule_set = rule_set;
    }

    pub fn established(&self, ledger: &TrafficLedger, attempt: Option<ConnectionAttempt>) {
        let mut state = self.lock();
        state.traffic = Some(ledger.open(state.report.route));
        state.attempt = attempt;
        state.last = now();
        state.report.connect_time = Some(state.last.saturating_sub(state.report.started_at));
        state.report.state = FlowState::Established;
    }

    pub fn finish(&self, status: FlowState) {
        let mut state = self.lock();
        if state.report.state != FlowState::ResourceLimit {
            state.report.state = status;
        }
    }

    pub fn attach(&self, stream: &Arc<TcpStream>) {
        *self
            .track
            .stream
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::downgrade(stream));
    }

    pub fn diagnostics(&self, diagnostics: UdpDiagnostics) {
        self.lock().report.udp_diagnostics = Some(diagnostics);
    }

    /// The bytes uploaded, unless something came back.
    pub fn unanswered(&self) -> Option<u64> {
        let state = self.lock();
        (state.report.replies == 0).then_some(state.report.uploaded_bytes)
    }

    pub fn upload(&self, bytes: usize) {
        let mut state = self.lock();
        state.last = now();
        state.report.uploaded_bytes += bytes as u64;
        if let Some(traffic) = &state.traffic {
            traffic.add_bytes_out(bytes as u64);
        }
    }

    pub fn download(&self, bytes: usize) -> u64 {
        let mut state = self.lock();
        state.last = now();
        if state.report.replies == 0 {
            state.report.first_reply = Some(state.last.saturating_sub(state.report.started_at));
            if let Some(attempt) = state.attempt.take() {
                attempt.note_payload();
            }
        }
        if let Some(traffic) = &state.traffic {
            traffic.add_bytes_in(bytes as u64);
        }
        state.report.replies += 1;
        state.report.downloaded_bytes += bytes as u64;
        state.report.replies
    }

    pub fn set_limit(&self, limit: Duration) {
        {
            let mut state = self.lock();
            state.last = now();
            state.limit = limit;
        }
        if let Some(registration) = self.track.registration().as_ref() {
            registration.poke();
        }
    }

    pub async fn cancelled(&self) {
        self.track.cancel.notified().await;
    }

    fn schedule(&self) -> bool {
        let mut registration = self.track.registration();
        if registration.is_none()
            && let Some(scheduler) = TickScheduler::shared()
        {
            let track: Arc<dyn DeadlineSource> = self.track.clone();
            *registration = Some(scheduler.register(Arc::downgrade(&track)));
        }
        registration.is_some()
    }

    pub async fn expired(&self) {
        let scheduled = self.schedule();
        loop {
            let notified = self.track.expiry.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let remaining = {
                let state = self.lock();
                state.limit.saturating_sub(now().saturating_sub(state.last))
            };
            if remaining.is_zero() {
                return;
            }
            if scheduled {
                notified.await;
            } else {
                sleep(remaining).await;
            }
        }
    }
}

impl Drop for Meter<'_> {
    fn drop(&mut self) {
        let mut report = self.lock().snapshot();
        if matches!(report.state, FlowState::Connecting | FlowState::Established) {
            report.state = FlowState::Cancelled;
        }
        let mut entries = self.journal.lock();
        entries.active.remove(&report.id);
        if entries.capacity != 0 {
            if entries.history.len() == entries.capacity {
                entries.history.pop_front();
            }
            entries.history.push_back(report);
        }
    }
}
