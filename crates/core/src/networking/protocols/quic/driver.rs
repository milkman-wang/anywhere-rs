use std::collections::{HashMap, VecDeque};
use std::mem;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use anywhere_quic::{
    CloseReason, Connection, ConnectionState, Event, Instant, Path, StreamId, TlsAlert, TlsError,
    TransportErrorCode,
};
use bytes::Bytes;
use tokio::sync::Notify;
use tokio::time;

use super::path::{Carrier, Network};
use super::stream::StreamState;
use super::tls::HandshakeInfo;
use super::{connection_error, handshake_error, quic_error};
use crate::networking::transport::{DatagramTransport, Dialer, RawBatch};
use crate::utilities::timing::{
    DeadlineRegistration, DeadlineSource, DeadlineTimer, TickScheduler,
};
use crate::utilities::{log_buffer, monotonic_clock};
use crate::{AnywhereError, Error, LogScope, QuicError, Result};

const MAX_UNACCEPTED: usize = 1024;
const MAX_RECEIVED_DATAGRAMS: usize = 256;
const BATCH_SIZE: usize = 32;
const COARSE_TIMEOUT_HORIZON: u64 = 5_000_000_000;

pub(super) struct Session {
    pub engine: Connection,
    pub network: Option<Network>,
    pub streams: HashMap<StreamId, StreamState>,
    pub incoming: [VecDeque<StreamId>; 2],
    pub datagrams: VecDeque<Bytes>,
    pub wakeups: Wakeups,
    pub receive_batches: u64,
    pub full_batches: u64,
    #[cfg(any(target_os = "linux", test))]
    pub hysteria_pool: Option<(u64, usize)>,
    certificates: Option<Vec<Vec<u8>>>,
    armed_expiry: u64,
    coarse_expiry: Option<u64>,
    coarse_queued_expiry: u64,
}

#[derive(Default)]
pub(super) struct Wakeups {
    pub status: bool,
    pub credit: bool,
    pub accept: bool,
    pub datagram: bool,
    pub flush: bool,
    streams: Vec<Arc<Notify>>,
}

impl Wakeups {
    pub fn stream(&mut self, changed: &Arc<Notify>) {
        if !self
            .streams
            .iter()
            .rev()
            .take(if cfg!(target_os = "linux") { 4 } else { 1 })
            .any(|queued| Arc::ptr_eq(queued, changed))
        {
            self.streams.push(changed.clone());
        }
    }
}

struct State {
    session: Result<Session>,
    close_packet: Option<(Path, Bytes)>,
}

pub(super) struct Shared {
    state: Mutex<State>,
    pub handshake: Arc<HandshakeInfo>,
    pub status: Notify,
    pub credit: Notify,
    pub accept: Notify,
    pub datagram: Notify,
    pub flush: Notify,
    timer: DeadlineTimer,
    coarse: Option<DeadlineRegistration>,
    shutdown: Notify,
    server_name: String,
    datagram_overflow: AtomicBool,
}

pub(super) fn timestamp() -> Instant {
    Instant::from_nanos(monotonic_clock::nanoseconds())
}

impl Shared {
    pub fn new(
        engine: Connection,
        handshake: Arc<HandshakeInfo>,
        network: Option<Network>,
        server_name: String,
    ) -> Arc<Self> {
        Arc::new_cyclic(|shared: &Weak<Self>| Self {
            state: Mutex::new(State {
                session: Ok(Session {
                    engine,
                    network,
                    streams: HashMap::new(),
                    incoming: Default::default(),
                    datagrams: VecDeque::new(),
                    wakeups: Wakeups::default(),
                    receive_batches: 0,
                    full_batches: 0,
                    #[cfg(any(target_os = "linux", test))]
                    hysteria_pool: None,
                    certificates: None,
                    armed_expiry: u64::MAX,
                    coarse_expiry: None,
                    coarse_queued_expiry: u64::MAX,
                }),
                close_packet: None,
            }),
            handshake,
            status: Notify::new(),
            credit: Notify::new(),
            accept: Notify::new(),
            datagram: Notify::new(),
            flush: Notify::new(),
            timer: DeadlineTimer::new(),
            coarse: TickScheduler::shared().map(|scheduler| scheduler.register(shared.clone())),
            shutdown: Notify::new(),
            server_name,
            datagram_overflow: AtomicBool::new(false),
        })
    }

    pub fn note_datagram_overflow(&self) {
        if !self.datagram_overflow.swap(true, Ordering::Relaxed) {
            log_buffer::warning(
                LogScope::QUIC,
                "Datagram queue full",
                Some(self.server_name.clone()),
            );
        }
    }

    pub fn now(&self) -> Instant {
        timestamp()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn with<T>(&self, operation: impl FnOnce(&mut Session) -> Result<T>) -> Result<T> {
        let mut state = self.lock();
        let session = match &mut state.session {
            Ok(session) => session,
            Err(error) => return Err(error.clone()),
        };
        let result = operation(session);
        let wakeups = mem::take(&mut session.wakeups);
        drop(state);
        self.publish(wakeups);
        result
    }

    fn publish(&self, wakeups: Wakeups) {
        if wakeups.status {
            self.status.notify_waiters();
        }
        if wakeups.credit {
            self.credit.notify_waiters();
        }
        if wakeups.accept {
            self.accept.notify_waiters();
        }
        if wakeups.datagram {
            self.datagram.notify_waiters();
        }
        if wakeups.flush {
            self.flush.notify_one();
        }
        for changed in wakeups.streams {
            changed.notify_waiters();
        }
    }

    pub async fn wait<T>(
        &self,
        notify: &Notify,
        mut operation: impl FnMut(&mut Session) -> Result<Option<T>>,
    ) -> Result<T> {
        loop {
            let notified = notify.notified();
            if let Some(value) = self.with(&mut operation)? {
                return Ok(value);
            }
            notified.await;
        }
    }

    pub fn stop(&self, error: Error, close: Option<(u64, &str)>) {
        let mut state = self.lock();
        if state.session.is_err() {
            return;
        }
        let Ok(mut session) = std::mem::replace(&mut state.session, Err(error)) else {
            return;
        };
        let engine = &mut session.engine;
        if let Some((code, reason)) = close {
            engine.close(code, reason, self.now());
        }
        if engine.state() == ConnectionState::Closing {
            let mut packet = vec![0; engine.settings().max_send_udp_payload_size];
            if let Some(tx) = engine.write(&mut packet, self.now()) {
                packet.truncate(tx.len);
                state.close_packet = Some((tx.path, packet.into()));
            }
        }
        drop(state);
        if let Some(coarse) = &self.coarse {
            coarse.cancel();
        }
        self.shutdown.notify_one();
        self.status.notify_waiters();
        self.credit.notify_waiters();
        self.accept.notify_waiters();
        self.datagram.notify_waiters();
        for stream in session.streams.values() {
            stream.changed.notify_waiters();
        }
    }

    pub(super) fn events(&self, session: &mut Session) -> Result<()> {
        while let Some(event) = session.engine.poll_event() {
            match event {
                Event::HandshakeCompleted | Event::HandshakeConfirmed => {
                    session.wakeups.status = true;
                }
                Event::PeerVerificationRequested { certificates } => {
                    session.certificates = Some(certificates);
                }
                Event::StreamLimitUpdated { .. } => session.wakeups.credit = true,
                Event::StreamOpened(id) => {
                    let queue = &mut session.incoming[usize::from(id.is_bidirectional())];
                    if queue.len() >= MAX_UNACCEPTED {
                        session.engine.shutdown_stream(id, 0);
                    } else {
                        let is_server = session.engine.is_server();
                        session.streams.insert(id, StreamState::new(id, is_server));
                        queue.push_back(id);
                        session.wakeups.accept = true;
                    }
                }
                Event::StreamData { id, data, fin } => {
                    if let Some(stream) = session.streams.get_mut(&id) {
                        stream.buffer.push(data);
                        stream.eof |= fin;
                        session.wakeups.stream(&stream.changed);
                    } else {
                        session.engine.extend_receive_window(id, data.len());
                    }
                }
                Event::StreamWritable(id) => {
                    if let Some(stream) = session.streams.get(&id) {
                        session.wakeups.stream(&stream.changed);
                    }
                }
                Event::StreamReset { id, error_code, .. } => {
                    if let Some(stream) = session.streams.get_mut(&id) {
                        stream.read_error = Some(QuicError::StreamReset {
                            application_code: error_code,
                        });
                        session.wakeups.stream(&stream.changed);
                    }
                }
                Event::StreamSendingStopped { id, error_code } => {
                    if let Some(stream) = session.streams.get_mut(&id) {
                        stream.write_error = Some(QuicError::StreamClosedWithError {
                            application_code: error_code,
                        });
                        session.wakeups.stream(&stream.changed);
                    }
                }
                Event::StreamClosed { id, .. } => {
                    if let Some(stream) = session.streams.get_mut(&id) {
                        stream.finished = true;
                        stream.eof = true;
                        session.wakeups.stream(&stream.changed);
                    }
                }
                Event::DatagramReceived(data) => {
                    if session.datagrams.len() == MAX_RECEIVED_DATAGRAMS {
                        session.datagrams.pop_front();
                    }
                    session.datagrams.push_back(data);
                    session.wakeups.datagram = true;
                }
                Event::ConnectionClosed(reason) => {
                    return Err(closed(reason, session.engine.is_handshake_complete()));
                }
                // Packets already carry the new path.
                Event::PeerMoved(_) => {}
                Event::PathValidated(path) => {
                    if let Some(network) = &mut session.network {
                        network.finish(path, Ok(()))?;
                    }
                }
                Event::PathValidationFailed(path) | Event::PathValidationAborted(path) => {
                    if let Some(network) = &mut session.network {
                        network.finish(
                            path,
                            Err(connection_error("migration path validation failed")),
                        )?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Processes packets that another task has read.
    pub fn receive<'a>(&self, packets: impl Iterator<Item = (Path, &'a [u8])>) {
        let result = self.with(|session| {
            let now = self.now();
            for (path, packet) in packets {
                session.engine.receive(packet, path, now);
                self.events(session)?;
            }
            session.wakeups.flush = true;
            Ok(())
        });
        if let Err(error) = result {
            self.stop(error, None);
        }
    }

    async fn read(
        self: &Arc<Self>,
        transport: &Carrier<impl DatagramTransport>,
        peer: Option<&(Dialer, String)>,
    ) -> Result<()> {
        let mut packets = Vec::with_capacity(BATCH_SIZE);
        let mut processed = 0;
        loop {
            tokio::task::consume_budget().await;
            packets.clear();
            let mut raw = RawBatch::default();
            let (path, result) = transport.receive(BATCH_SIZE, &mut packets, &mut raw).await;
            if let Err(error) = result {
                if let Some(path) = path {
                    if !self.migrate_stranded(path, &error).await {
                        self.path_error(path, error)?;
                    }
                    continue;
                }
                return Err(error);
            }
            let count = raw.iter().len() + packets.len();
            let certificates = self.with(|session| {
                let path = path.unwrap_or_else(|| session.engine.path());
                let now = self.now();
                session.receive_batches += 1;
                session.full_batches += u64::from(count == BATCH_SIZE);
                for packet in raw.iter().chain(packets.iter().map(Bytes::as_ref)) {
                    session.engine.receive(packet, path, now);
                    self.events(session)?;
                }
                session.wakeups.flush = true;
                Ok(session.certificates.take())
            })?;
            drop(raw);
            if let Some(chain) = certificates
                && let Some((dialer, name)) = peer
            {
                self.verify_peer(chain, dialer.clone(), name.clone());
            }
            // Reads, writes and timers share a select loop. Give ACKs and MAX_STREAM_DATA
            // a chance to run before a busy socket exhausts the cooperative budget.
            processed += count.max(1);
            if processed >= BATCH_SIZE {
                processed = 0;
                tokio::task::yield_now().await;
            }
        }
    }

    fn verify_peer(self: &Arc<Self>, chain: Vec<Vec<u8>>, dialer: Dialer, name: String) {
        let shared = Arc::downgrade(self);
        tokio::spawn(async move {
            let verification =
                tokio::task::spawn_blocking(move || dialer.verify_certificate_chain(&chain, &name))
                    .await;
            let Some(shared) = shared.upgrade() else {
                return;
            };
            let outcome = verification.map_err(handshake_error).and_then(|result| {
                let result =
                    result.map_err(|error| TlsError::new(TlsAlert::BAD_CERTIFICATE, error));
                shared.with(|session| {
                    session
                        .engine
                        .complete_peer_verification(result, shared.now())
                        .map_err(handshake_error)?;
                    session.wakeups.flush = true;
                    shared.events(session)
                })
            });
            if let Err(error) = outcome {
                shared.stop(error, None);
            }
        });
    }

    async fn write(&self, transport: &Carrier<impl DatagramTransport>) -> Result<()> {
        let size = self.with(|s| Ok(s.engine.settings().max_send_udp_payload_size))?;
        let mut buffer = vec![0; size];
        let mut packets = Vec::with_capacity(BATCH_SIZE);
        let mut destinations = Vec::with_capacity(BATCH_SIZE);
        let mut sent = 0;
        loop {
            tokio::task::consume_budget().await;
            packets.clear();
            destinations.clear();
            let poke = self.with(|session| {
                let engine = &mut session.engine;
                let before = engine.state();
                let now = self.now();
                while packets.len() < BATCH_SIZE {
                    let Some(tx) = engine.write(&mut buffer, now) else {
                        break;
                    };
                    packets.push(Bytes::copy_from_slice(&buffer[..tx.len]));
                    destinations.push(tx.path);
                }
                engine.finish_writing(now);
                session.wakeups.status |= before != engine.state();
                self.events(session)?;
                Ok(self.reschedule_timer(session))
            })?;
            if poke && let Some(coarse) = &self.coarse {
                coarse.poke();
            }
            if packets.is_empty() {
                self.flush.notified().await;
                continue;
            }
            let mut offset = 0;
            for paths in destinations.chunk_by(|a, b| a == b) {
                let path = paths[0];
                let end = offset + paths.len();
                if let Err(error) = transport.send(path, &packets[offset..end]).await {
                    // The writer may observe a lost local address before the reader.
                    #[cfg(target_os = "linux")]
                    if self.migrate_stranded(path, &error).await {
                        break;
                    }
                    self.path_error(path, error)?;
                }
                offset = end;
            }
            sent += packets.len();
            if sent >= BATCH_SIZE {
                sent = 0;
                tokio::task::yield_now().await;
            }
        }
    }

    fn reschedule_timer(&self, session: &mut Session) -> bool {
        let expiry = session
            .engine
            .next_timeout()
            .map_or(u64::MAX, Instant::as_nanos);
        if expiry >= session.armed_expiry {
            return false;
        }
        session.armed_expiry = expiry;
        let remaining = expiry.saturating_sub(self.now().as_nanos());
        if remaining >= COARSE_TIMEOUT_HORIZON && self.coarse.is_some() {
            session.coarse_expiry = Some(expiry);
            if expiry < session.coarse_queued_expiry {
                session.coarse_queued_expiry = expiry;
                return true;
            }
        } else {
            session.coarse_expiry = None;
            self.timer.arm(Duration::from_nanos(expiry));
        }
        false
    }

    fn handle_timer_fired(&self, session: &mut Session) -> Result<()> {
        session.armed_expiry = u64::MAX;
        session.engine.handle_timeout(self.now());
        session.wakeups.flush = true;
        self.events(session)
    }

    async fn timers(&self) -> Result<()> {
        loop {
            self.timer.expired().await;
            self.with(|session| self.handle_timer_fired(session))?;
        }
    }

    pub async fn run(
        self: Arc<Self>,
        carrier: Carrier<impl DatagramTransport>,
        // Only a client verifies its peer.
        peer: Option<(Dialer, String)>,
    ) {
        // Random polling may process two full batches before sending an ACK.
        // On Linux, service expired timers and pending feedback first.
        // Both I/O branches yield after each batch.
        #[cfg(target_os = "linux")]
        let outcome = tokio::select! {
            biased;
            () = self.shutdown.notified() => Ok(()),
            result = self.timers() => result,
            result = self.write(&carrier) => result,
            result = self.read(&carrier, peer.as_ref()) => result,
        };
        #[cfg(not(target_os = "linux"))]
        let outcome = tokio::select! {
            () = self.shutdown.notified() => Ok(()),
            result = self.read(&carrier, peer.as_ref()) => result,
            result = self.write(&carrier) => result,
            result = self.timers() => result,
        };
        if let Err(error) = outcome {
            self.stop(error, None);
        }
        let packet = self.lock().close_packet.take();
        if let Some((path, packet)) = packet {
            let _ = time::timeout(Duration::from_millis(100), carrier.send(path, &[packet])).await;
        }
    }
}

impl DeadlineSource for Shared {
    fn next_deadline(&self) -> Option<Duration> {
        self.with(|session| {
            session.coarse_queued_expiry = session.coarse_expiry.unwrap_or(u64::MAX);
            Ok(session.coarse_expiry.map(Duration::from_nanos))
        })
        .ok()
        .flatten()
    }

    fn fire(&self) {
        let result = self.with(|session| {
            if session.coarse_expiry.take().is_none() {
                return Ok(());
            }
            self.handle_timer_fired(session)
        });
        if let Err(error) = result {
            self.stop(error, None);
        }
    }
}

fn closed(reason: CloseReason, established: bool) -> Error {
    match reason {
        CloseReason::HandshakeTimeout | CloseReason::IdleTimeout => quic_error(QuicError::TimedOut),
        CloseReason::Tls(error) => tls_failure(&error),
        _ if !established => handshake_error(reason),
        CloseReason::PeerApplicationError { code: 0, .. }
        | CloseReason::PeerTransportError {
            code: TransportErrorCode::NO_ERROR,
            ..
        } => quic_error(QuicError::Closed { graceful: true }),
        _ => connection_error(reason),
    }
}

fn tls_failure(error: &TlsError) -> Error {
    let detail =
        std::error::Error::source(error).map_or_else(|| error.to_string(), ToString::to_string);
    AnywhereError::Tls(crate::TlsError::HandshakeFailed { detail }).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::networking::protocols::quic::{QuicConfig, QuicTls};
    use crate::networking::transport::SystemPlatform;

    #[test]
    #[cfg(target_os = "linux")]
    fn interleaved_streams_wake_once_per_batch() {
        let mut wakeups = Wakeups::default();
        let streams = std::array::from_fn::<_, 4, _>(|_| Arc::new(Notify::new()));
        for i in 0..BATCH_SIZE {
            wakeups.stream(&streams[i % streams.len()]);
        }
        assert_eq!(wakeups.streams.len(), 4);
    }

    struct Busy;

    impl DatagramTransport for Busy {
        fn is_ready(&self) -> bool {
            true
        }
        fn cancel(&self) {}
        async fn send(&self, _: Bytes) -> Result<()> {
            unreachable!()
        }
        async fn receive(&self) -> Result<Bytes> {
            unreachable!()
        }
        async fn receive_batch(&self, limit: usize, packets: &mut Vec<Bytes>) -> Result<()> {
            packets.resize(limit, Bytes::new());
            Ok(())
        }
    }

    #[tokio::test]
    async fn always_ready_reader_yields_to_flush_after_one_full_batch() {
        let dialer = Dialer::new(SystemPlatform);
        let config = QuicConfig::new("localhost", vec!["h3".into()]);
        let info = Arc::new(HandshakeInfo::default());
        let tls = QuicTls::new(
            &config,
            info.clone(),
            dialer.quic_sessions.clone(),
            false,
            0,
        )
        .unwrap();
        let addr = "127.0.0.1:443".parse().unwrap();
        let engine = Connection::new(
            config.tuning.parameters,
            Path::new(addr, addr),
            Box::new(tls),
            timestamp(),
        );
        let shared = Shared::new(engine, info, None, "localhost".into());
        let carrier = Carrier::Fixed(Busy);
        tokio::select! {
            biased;
            result = shared.read(&carrier, None) => panic!("{result:?}"),
            () = shared.flush.notified() => {}
        }
        let connection = super::super::QuicConnection(Arc::new(super::super::Owner(shared)));
        super::super::diagnostics::register(&connection);
        connection.set_hysteria_pool(42, 2).unwrap();
        let snapshot = super::super::connection_snapshots();
        assert_eq!(snapshot[0]["hy2PoolId"], 42);
        assert_eq!(snapshot[0]["hy2PoolLimit"], 2);
        assert_eq!(snapshot[0]["hy2PoolSize"], 1);
        assert_eq!(snapshot[0]["fullBatches"], 1);
        assert!(snapshot[0]["udp"].is_null());
        drop(connection);
        assert!(super::super::connection_snapshots().is_empty());
    }
}
