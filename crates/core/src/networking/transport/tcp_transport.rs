use std::future::poll_fn;
use std::io::{self, IoSliceMut};
use std::mem::MaybeUninit;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use rustix::fd::AsFd;
use rustix::io::Errno;
use socket2::{Domain, Protocol, SockRef, Socket, TcpKeepalive, Type};
use tokio::io::Interest;
use tokio::net::TcpStream;
use tokio::time::{Instant, sleep_until};

use super::cancellation::Cancellation;
use super::dial::{DialCandidates, DialResolution, Dialer};
use super::path_ledger::Enrollment;
use super::{ByteTransport, ConnectionAttempt, MAX_RECEIVE_LEN, posix, transport_error};
use crate::{Result, TransportError, TransportOperation};

const ATTEMPT_STAGGER: Duration = Duration::from_millis(250);
const KEEPALIVE: TcpKeepalive = TcpKeepalive::new()
    .with_time(Duration::from_secs(30))
    .with_interval(Duration::from_secs(10))
    .with_retries(3);
const BULK_READ: usize = 1024;
const SPARSE_READ: usize = 8 * 1024;
const DENSE_READ: usize = 64 * 1024;
const BURST_GAP: Duration = Duration::from_micros(250);
const MIN_INTERVAL: Duration = Duration::from_micros(250);
const MAX_INTERVAL: Duration = Duration::from_millis(1);
const LIMIT_LIFETIME: Duration = Duration::from_secs(1);
const ROUND_TRIP_DIVISOR: u32 = 8;
const MIN_PENALTY: Duration = Duration::from_millis(4);
const MAX_PENALTY: Duration = Duration::from_secs(1);
const PRODUCTIVE_STREAK: u8 = 2;

#[derive(Debug, Default)]
struct ReceiveCoalescing {
    last_bulk: Option<Instant>,
    suppressed_until: Option<Instant>,
    interval: Duration,
    limit: Duration,
    limit_measured: Option<Instant>,
    penalty: Duration,
    hits: u8,
}

impl ReceiveCoalescing {
    fn bursting(&self, now: Instant) -> bool {
        self.last_bulk
            .is_some_and(|last| now.duration_since(last) < BURST_GAP)
            && self.suppressed_until.is_none_or(|until| now >= until)
    }

    fn deferral(
        &mut self,
        now: Instant,
        round_trip: impl FnOnce() -> Duration,
    ) -> Option<Duration> {
        if self
            .last_bulk
            .is_none_or(|last| now.duration_since(last) >= BURST_GAP)
            || self.suppressed_until.is_some_and(|until| now < until)
        {
            self.interval = Duration::ZERO;
            return None;
        }
        if self
            .limit_measured
            .is_none_or(|measured| now.duration_since(measured) >= LIMIT_LIFETIME)
        {
            self.limit = (round_trip() / ROUND_TRIP_DIVISOR).clamp(MIN_INTERVAL, MAX_INTERVAL);
            self.limit_measured = Some(now);
        }
        self.interval = self.interval.clamp(MIN_INTERVAL, self.limit);
        Some(self.interval)
    }

    fn read(&mut self, count: usize, deferred: bool) {
        self.last_bulk = (count >= BULK_READ).then(Instant::now);
        if !deferred {
            return;
        }
        if count >= 2 * BULK_READ {
            self.hits = self.hits.saturating_add(1);
            if self.hits >= PRODUCTIVE_STREAK {
                self.penalty = Duration::ZERO;
            }
        }
        if count >= DENSE_READ {
            self.interval /= 2;
        } else if count < SPARSE_READ {
            self.interval *= 2;
        }
    }

    fn miss(&mut self, now: Instant) {
        if self.hits < PRODUCTIVE_STREAK {
            self.penalty = (self.penalty * 2).clamp(MIN_PENALTY, MAX_PENALTY);
            self.suppressed_until = Some(now + self.penalty);
        }
        self.hits = 0;
        self.interval = Duration::ZERO;
        self.last_bulk = None;
    }
}

#[derive(Debug)]
struct State {
    stream: Option<Arc<TcpStream>>,
    failure: Option<TransportError>,
    reached_end: bool,
    attempt: Option<ConnectionAttempt>,
}

#[derive(Debug)]
pub struct TcpTransport {
    endpoint: String,
    state: Mutex<State>,
    send_turn: tokio::sync::Mutex<()>,
    reader: tokio::sync::Mutex<ReceiveCoalescing>,
    handshake_rtt: Duration,
    cancellation: Arc<Cancellation>,
    _path: Option<Enrollment>,
}

impl TcpTransport {
    pub async fn connect(
        dialer: &Dialer,
        host: &str,
        port: u16,
        resolution: DialResolution,
    ) -> Result<Self> {
        let candidates = dialer.candidates(host, port, resolution).await?;
        Self::race(dialer, format!("{host}:{port}"), candidates).await
    }

    pub(crate) async fn connect_addresses(
        dialer: &Dialer,
        host: &str,
        addresses: &[IpAddr],
        port: u16,
    ) -> Result<Self> {
        let candidates = DialCandidates::new(addresses.iter().copied(), port);
        Self::race(dialer, format!("{host}:{port}"), candidates).await
    }

    async fn race(dialer: &Dialer, endpoint: String, candidates: DialCandidates) -> Result<Self> {
        let (stream, handshake_rtt) = Race::new(dialer, candidates)
            .run()
            .await
            .map_err(|error| transport_error(posix(TransportOperation::Connect, &error)))?;
        let mut transport = Self::new(stream, endpoint);
        transport.handshake_rtt = handshake_rtt;
        transport.lock().attempt = dialer.attempt().cloned();
        Ok(transport)
    }

    pub fn new(stream: TcpStream, endpoint: String) -> Self {
        let cancellation = Arc::new(Cancellation::default());
        let path = Enrollment::new(stream.local_addr(), &cancellation);
        Self {
            endpoint,
            state: Mutex::new(State {
                stream: Some(Arc::new(stream)),
                failure: None,
                reached_end: false,
                attempt: None,
            }),
            send_turn: tokio::sync::Mutex::new(()),
            reader: tokio::sync::Mutex::default(),
            handshake_rtt: Duration::ZERO,
            cancellation,
            _path: path,
        }
    }

    pub fn endpoint_description(&self) -> &str {
        &self.endpoint
    }

    pub fn shutdown_write(&self) -> Result<()> {
        socket2::SockRef::from(&*self.active()?)
            .shutdown(std::net::Shutdown::Write)
            .map_err(|error| transport_error(posix(TransportOperation::Close, &error)))
    }

    pub(crate) fn peer_addr(&self) -> Result<SocketAddr> {
        self.active()?
            .peer_addr()
            .map_err(|error| transport_error(posix(TransportOperation::Connect, &error)))
    }

    pub fn failure(&self) -> Option<TransportError> {
        self.lock().failure.clone()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Borrow the socket for an exclusive relay in a direction with no pending framing.
    pub fn stream(&self) -> Result<Arc<TcpStream>> {
        self.active()
    }

    pub async fn cancelled(&self) {
        self.cancellation.cancelled().await;
    }

    fn active(&self) -> Result<Arc<TcpStream>> {
        if self.cancellation.is_lost() {
            return Err(self.stranded());
        }
        let state = self.lock();
        if let Some(failure) = &state.failure {
            return Err(transport_error(failure.clone()));
        }
        state
            .stream
            .clone()
            .ok_or_else(|| transport_error(TransportError::NotConnected))
    }

    fn stranded(&self) -> crate::Error {
        self.fail(
            TransportOperation::Receive,
            &io::Error::from_raw_os_error(Errno::ADDRNOTAVAIL.raw_os_error()),
        )
    }

    fn latched(&self) -> crate::Error {
        if self.cancellation.is_lost() {
            return self.stranded();
        }
        transport_error(
            self.lock()
                .failure
                .clone()
                .unwrap_or(TransportError::Terminated),
        )
    }

    fn fail(&self, operation: TransportOperation, error: &io::Error) -> crate::Error {
        let dropped;
        let failure = {
            let mut state = self.lock();
            dropped = state.stream.take();
            state
                .failure
                .get_or_insert_with(|| posix(operation, error))
                .clone()
        };
        drop(dropped);
        self.cancellation.cancel();
        transport_error(failure)
    }

    pub async fn receive_into(&self, buffer: &mut [u8]) -> Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let cap = buffer.len().min(MAX_RECEIVE_LEN);
        let count = self
            .read_with(|stream| {
                let count = stream.try_read(&mut buffer[..cap])?;
                if count == cap {
                    super::note_backlog();
                }
                Ok((count, count))
            })
            .await?;
        Ok(count.unwrap_or_default())
    }

    pub async fn readable(&self) -> Result<usize> {
        Ok(self.read_with(available_bytes).await?.unwrap_or(0))
    }

    pub fn read_vectored(&self, buffers: &mut [IoSliceMut<'_>]) -> Result<usize> {
        let stream = self.active()?;
        loop {
            match stream.try_read_vectored(buffers) {
                Ok(count) => {
                    if count >= MAX_RECEIVE_LEN {
                        super::note_backlog();
                    }
                    if count > 0 {
                        let attempt = self.lock().attempt.take();
                        if let Some(attempt) = attempt {
                            attempt.note_server_response();
                        }
                    }
                    return Ok(count);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(0),
                Err(error) => return Err(self.fail(TransportOperation::Receive, &error)),
            }
        }
    }

    pub async fn receive_at_most(&self, limit: usize) -> Result<Option<Bytes>> {
        let cap = limit.clamp(1, MAX_RECEIVE_LEN);
        if cfg!(target_os = "linux") {
            // Probe and read in one call, reusing the allocation on WouldBlock.
            // 60 KiB fits in one GSO frame at typical MSS values.
            let capacity = cap.min(60 * 1024);
            let mut buffer = BytesMut::with_capacity(capacity);
            return self
                .read_with(|stream| {
                    let count = stream.try_read_buf(&mut (&mut buffer).limit(capacity))?;
                    if count == capacity {
                        super::note_backlog();
                    }
                    let data = if count < capacity / 4 {
                        Bytes::copy_from_slice(&buffer)
                    } else {
                        std::mem::take(&mut buffer).freeze()
                    };
                    Ok((count, data))
                })
                .await;
        }
        self.read_with(|stream| read_chunk(stream, cap)).await
    }

    async fn read_with<T>(
        &self,
        mut read: impl FnMut(&TcpStream) -> io::Result<(usize, T)>,
    ) -> Result<Option<T>> {
        let mut reader = self.reader.lock().await;
        if self.lock().reached_end {
            return Ok(None);
        }
        let stream = self.active()?;
        let mut deferred = false;
        // Read available data on Linux without registering a timer for each short read.
        if !cfg!(target_os = "linux") {
            let now = Instant::now();
            let available = rustix::io::ioctl_fionread(&*stream).map_or(0, |count| count as usize);
            if !(available >= DENSE_READ || (available > 0 && !reader.bursting(now)))
                && let Some(delay) = reader.deferral(now, || self.handshake_rtt)
            {
                tokio::select! {
                    biased;
                    () = self.cancellation.cancelled() => return Err(self.latched()),
                    () = coalescing_delay(delay) => {}
                }
                deferred = true;
            }
        }
        loop {
            match read(&stream) {
                Ok((0, _)) => {
                    self.lock().reached_end = true;
                    return Ok(None);
                }
                Ok((count, value)) => {
                    if !cfg!(target_os = "linux") {
                        reader.read(count, deferred);
                    }
                    let attempt = self.lock().attempt.take();
                    if let Some(attempt) = attempt {
                        attempt.note_server_response();
                    }
                    return Ok(Some(value));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(self.fail(TransportOperation::Receive, &e)),
            }
            if deferred {
                reader.miss(Instant::now());
                deferred = false;
            }
            tokio::select! {
                biased;
                () = self.cancellation.cancelled() => return Err(self.latched()),
                ready = stream.readable() => {
                    ready.map_err(|error| self.fail(TransportOperation::Receive, &error))?;
                }
            }
        }
    }
}

async fn coalescing_delay(delay: Duration) {
    #[cfg(target_os = "android")]
    if let Ok(timer) = burst_timer(delay)
        && timer.readable().await.is_ok()
    {
        return;
    }
    tokio::time::sleep(delay).await;
}

#[cfg(target_os = "android")]
#[allow(
    deprecated,
    reason = "Private OwnedFd remains fixed until the timer registration is dropped"
)]
fn burst_timer(delay: Duration) -> io::Result<tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>> {
    use rustix::time::{
        Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec, timerfd_create,
        timerfd_settime,
    };
    use tokio::io::{Interest, unix::AsyncFd};

    let timer = timerfd_create(
        TimerfdClockId::Monotonic,
        TimerfdFlags::CLOEXEC | TimerfdFlags::NONBLOCK,
    )?;
    let spec = Itimerspec {
        it_interval: Timespec::default(),
        it_value: Timespec::try_from(delay).map_err(io::Error::other)?,
    };
    timerfd_settime(&timer, TimerfdTimerFlags::empty(), &spec)?;
    AsyncFd::with_interest(timer, Interest::READABLE)
}

fn available_bytes(stream: &TcpStream) -> io::Result<(usize, usize)> {
    let available = rustix::io::ioctl_fionread(stream).map_or(0, |count| count as usize);
    if available > 0 {
        return Ok((available, available));
    }
    let mut probe = [MaybeUninit::uninit(); 1];
    let count = stream.try_io(Interest::READABLE, || {
        SockRef::from(stream).peek(&mut probe)
    })?;
    Ok((count, count))
}

fn read_chunk(stream: &TcpStream, cap: usize) -> io::Result<(usize, Bytes)> {
    let available = rustix::io::ioctl_fionread(stream).unwrap_or(16 * 1024);
    let capacity = available.min(cap as u64) as usize;
    if capacity == 0 {
        let mut probe = [0; 256];
        let count = stream.try_read(&mut probe[..cap.min(256)])?;
        return Ok((count, Bytes::copy_from_slice(&probe[..count])));
    }
    let mut buffer = BytesMut::with_capacity(capacity);
    let count = stream.try_read_buf(&mut (&mut buffer).limit(capacity))?;
    if count == cap {
        super::note_backlog();
    }
    let data = if count * 2 < capacity {
        Bytes::copy_from_slice(&buffer)
    } else {
        buffer.freeze()
    };
    Ok((count, data))
}

#[derive(Debug)]
struct Attempt {
    stream: TcpStream,
    started: Instant,
}

#[derive(Debug)]
struct Race<'a> {
    dialer: &'a Dialer,
    candidates: DialCandidates,
    attempts: Vec<Attempt>,
    stagger: Option<Instant>,
    failure: io::Error,
}

impl<'a> Race<'a> {
    fn new(dialer: &'a Dialer, candidates: DialCandidates) -> Self {
        Self {
            dialer,
            candidates,
            attempts: Vec::new(),
            stagger: None,
            failure: Errno::HOSTUNREACH.into(),
        }
    }

    async fn run(mut self) -> io::Result<(TcpStream, Duration)> {
        if let Some(established) = self.start() {
            return Ok(established);
        }
        let timeout = self.dialer.connect_timeout();
        loop {
            let Some(deadline) = self
                .attempts
                .iter()
                .map(|attempt| attempt.started + timeout)
                .min()
            else {
                return Err(self.failure);
            };
            let stagger = self.stagger;
            let advance = tokio::select! {
                biased;
                (index, outcome) = poll_fn(|context| self.poll_settled(context)) => {
                    let attempt = self.attempts.remove(index);
                    match outcome {
                        Ok(()) => return Ok((attempt.stream, attempt.started.elapsed())),
                        Err(error) => self.failure = error,
                    }
                    self.attempts.is_empty()
                }
                () = sleep_until(deadline) => {
                    let now = Instant::now();
                    self.attempts.retain(|attempt| attempt.started + timeout > now);
                    self.failure = Errno::TIMEDOUT.into();
                    self.attempts.is_empty()
                }
                () = sleep_until(stagger.unwrap_or(deadline)), if stagger.is_some() => {
                    self.stagger = None;
                    true
                }
            };
            if advance && let Some(established) = self.start() {
                return Ok(established);
            }
        }
    }

    fn start(&mut self) -> Option<(TcpStream, Duration)> {
        while let Some(address) = self.candidates.next() {
            let started = Instant::now();
            match open(self.dialer, address) {
                Ok((stream, true)) => return Some((stream, started.elapsed())),
                Ok((stream, false)) => {
                    self.attempts.push(Attempt { stream, started });
                    self.stagger = self
                        .candidates
                        .has_next()
                        .then_some(started + ATTEMPT_STAGGER);
                    return None;
                }
                Err(error) => {
                    self.candidates.refused(&error);
                    self.failure = error;
                }
            }
        }
        None
    }

    fn poll_settled(&self, context: &mut Context<'_>) -> Poll<(usize, io::Result<()>)> {
        for (index, attempt) in self.attempts.iter().enumerate() {
            if let Poll::Ready(ready) = attempt.stream.poll_write_ready(context) {
                let outcome = ready.and_then(|()| match attempt.stream.take_error()? {
                    Some(error) => Err(error),
                    None => Ok(()),
                });
                return Poll::Ready((index, outcome));
            }
        }
        Poll::Pending
    }
}

fn open(dialer: &Dialer, address: SocketAddr) -> io::Result<(TcpStream, bool)> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    socket.set_nonblocking(true)?;
    socket.set_tcp_nodelay(true)?;
    let _ = socket.set_tcp_keepalive(&KEEPALIVE);
    dialer.protect(socket.as_fd(), address.ip())?;
    let connected = match socket.connect(&address.into()) {
        Ok(()) => true,
        Err(error) if connect_in_progress(&error) => false,
        Err(error) => return Err(error),
    };
    Ok((TcpStream::from_std(socket.into())?, connected))
}

// Leave room to finish a partial record after reading across boundaries.
// In that tail, stop at the current boundary. Earlier slices may still be queued for retransmission.
#[cfg(any(target_os = "linux", test))]
fn record_read_limit(buffer: &mut BytesMut, needed: usize, reserve: usize) -> usize {
    debug_assert!(buffer.len() < needed && needed <= reserve.max(1));
    // SS2022 permits full 16-bit lengths. Reserve another 64 KiB to avoid
    // a short read for a split record after almost every full read.
    let capacity = if reserve == 0 {
        60 * 1024
    } else if reserve > DENSE_READ {
        MAX_RECEIVE_LEN + DENSE_READ
    } else {
        MAX_RECEIVE_LEN
    };
    if buffer.is_empty() && buffer.capacity() < reserve + 16 * 1024 {
        if !buffer.try_reclaim(capacity) {
            *buffer = BytesMut::with_capacity(capacity);
        }
    } else if buffer.capacity() < needed {
        // A handshake can leave a tail in a smaller allocation.
        buffer.reserve(capacity - buffer.len());
    }
    (needed.max(buffer.capacity().saturating_sub(reserve)) - buffer.len()).min(MAX_RECEIVE_LEN)
}

fn connect_in_progress(error: &io::Error) -> bool {
    let errno = Errno::from_io_error(error);
    errno == Some(Errno::INPROGRESS) || (cfg!(windows) && errno == Some(Errno::WOULDBLOCK))
}

impl ByteTransport for TcpTransport {
    fn direct_tcp(&self, _: super::TcpDirection) -> Option<&TcpTransport> {
        Some(self)
    }

    fn is_ready(&self) -> bool {
        let state = self.lock();
        state.stream.is_some() && state.failure.is_none()
    }

    async fn send(&self, data: Bytes) -> Result<()> {
        let _turn = self.send_turn.lock().await;
        let stream = self.active()?;
        let mut remaining = &data[..];
        while !remaining.is_empty() {
            match stream.try_write(remaining) {
                Ok(0) => {
                    return Err(
                        self.fail(TransportOperation::Send, &io::ErrorKind::WriteZero.into())
                    );
                }
                Ok(count) => remaining = &remaining[count..],
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    tokio::select! {
                        biased;
                        () = self.cancellation.cancelled() => return Err(self.latched()),
                        ready = stream.writable() => {
                            ready.map_err(|error| self.fail(TransportOperation::Send, &error))?;
                        }
                    }
                }
                Err(error) => return Err(self.fail(TransportOperation::Send, &error)),
            }
        }
        Ok(())
    }

    async fn receive(&self) -> Result<Option<Bytes>> {
        self.receive_at_most(MAX_RECEIVE_LEN).await
    }

    #[cfg(target_os = "linux")]
    async fn receive_buffered(
        &self,
        buffer: &mut BytesMut,
        needed: usize,
        reserve: usize,
    ) -> Result<bool> {
        let limit = record_read_limit(buffer, needed, reserve);
        self.read_with(|stream| {
            let count = stream.try_read_buf(&mut (&mut *buffer).limit(limit))?;
            if count == limit && limit >= DENSE_READ {
                super::note_backlog();
            }
            Ok((count, ()))
        })
        .await
        .map(|read| read.is_some())
    }

    fn send_now(&self, data: &[u8]) -> bool {
        let Ok(_turn) = self.send_turn.try_lock() else {
            return false;
        };
        self.active().is_ok_and(|stream| {
            stream
                .try_write(data)
                .is_ok_and(|count| count == data.len())
        })
    }

    fn cancel(&self) {
        let dropped = {
            let mut state = self.lock();
            state.failure.get_or_insert(TransportError::Terminated);
            state.stream.take()
        };
        drop(dropped);
        self.cancellation.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Buf;
    use std::collections::VecDeque;

    // Simulate short reads at record boundaries while retaining unacknowledged slices.
    #[test]
    fn fragmented_records_never_move_a_live_prefix() {
        for (reserve, header, sizes) in [
            (65569, 0, &[18, 32784, 18, 65551, 18, 1516, 18, 16][..]),
            (
                MAX_RECEIVE_LEN - 6 * 16406,
                5,
                &[16406, 16645, 151, 16406][..],
            ),
        ] {
            let mut buffer = BytesMut::new();
            let mut held = VecDeque::new();
            let mut fills = [1, 17000, 300, 131072, 32768].into_iter().cycle();
            for &size in sizes.iter().cycle().take(512) {
                while buffer.len() < size {
                    let start = buffer.as_ptr();
                    let had_prefix = !buffer.is_empty();
                    let needed = if buffer.len() < header { header } else { size };
                    let limit = record_read_limit(&mut buffer, needed, reserve);
                    assert!(limit > 0 && buffer.len() + limit <= buffer.capacity());
                    buffer.resize(buffer.len() + limit.min(fills.next().unwrap()), 13);
                    if had_prefix {
                        assert_eq!(start, buffer.as_ptr());
                    }
                }
                if size == 18 {
                    buffer.advance(size);
                } else {
                    held.push_back(buffer.split_to(size).freeze());
                    if held.len() > 16 {
                        let prefix = held.pop_front().unwrap();
                        assert!(prefix.iter().all(|&b| b == 13));
                    }
                }
            }
        }
    }
}
