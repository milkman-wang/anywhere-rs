use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::AbortHandle;
use tokio::time::Instant;

use super::padding::Scheme;
use super::protocol::{
    ALERT, FIN, Frames, HEART_REQUEST, HEART_RESPONSE, PSH, SERVER_SETTINGS, SYN_ACK,
    UPDATE_PADDING, WASTE, frame,
};
use super::stream::{Inbox, Stream};
use super::{closed, error};
use crate::networking::transport::{AnyByteTransport, ByteTransport};
use crate::utilities::log_buffer;
use crate::{Error, LogScope, ProxyError, Result};

enum Write {
    Packet(BytesMut, Option<oneshot::Sender<Result<()>>>),
    Update(Scheme),
}

struct State {
    id: u32,
    pending_writes: usize,
    current: Option<Arc<Inbox>>,
    idle_since: Instant,
    failure: Option<Error>,
    version: u8,
    watchdog: Option<AbortHandle>,
}

impl State {
    fn disarm(&mut self) {
        if let Some(task) = self.watchdog.take() {
            task.abort();
        }
    }
}

pub(super) struct Session {
    transport: AnyByteTransport,
    pub settings: String,
    state: Mutex<State>,
    outbound: mpsc::Sender<Write>,
    stopped: Arc<Notify>,
}

impl Session {
    pub async fn start(transport: AnyByteTransport, password: &str) -> Result<Arc<Self>> {
        let scheme = Scheme::default();
        transport.send(scheme.prologue(password)).await?;
        let (outbound, receiver) = mpsc::channel(16);
        let stopped = Arc::new(Notify::new());
        let session = Arc::new(Self {
            transport: transport.clone(),
            settings: format!("client=Anywhere/3.0\npadding-md5={}\nv=2", scheme.md5),
            state: Mutex::new(State {
                id: 0,
                pending_writes: 0,
                current: None,
                idle_since: Instant::now(),
                failure: None,
                version: 0,
                watchdog: None,
            }),
            outbound,
            stopped: stopped.clone(),
        });
        let weak = Arc::downgrade(&session);
        tokio::spawn(async move {
            let failure = tokio::select! {
                biased;
                () = stopped.notified() => return,
                failure = write_loop(&weak, &transport, receiver, scheme) => failure,
                failure = read_loop(&weak, &transport) => failure,
            };
            if let Some(session) = weak.upgrade() {
                session.fail(failure);
            }
        });
        Ok(session)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn reserve(self: &Arc<Self>) -> Option<Stream> {
        let mut state = self.lock();
        if state.current.is_some() || state.failure.is_some() || self.outbound.is_closed() {
            return None;
        }
        let id = state.id.checked_add(1)?;
        let inbox = Arc::new(Inbox::default());
        state.id = id;
        state.current = Some(inbox.clone());
        if id > 1 && state.version >= 2 {
            let weak = Arc::downgrade(self);
            state.watchdog = Some(
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    if let Some(session) = weak.upgrade() {
                        let mut state = session.lock();
                        if state.id == id && state.watchdog.is_some() {
                            session.fail_locked(&mut state, error(ProxyError::OpenTimeout));
                        }
                    }
                })
                .abort_handle(),
            );
        }
        Some(Stream::new(self.clone(), id, inbox))
    }

    pub fn active(&self, id: u32) -> bool {
        let state = self.lock();
        state.id == id && state.current.is_some()
    }

    pub fn is_closed(&self) -> bool {
        let state = self.lock();
        state.failure.is_some()
            || self.outbound.is_closed()
            || (state.id == u32::MAX && state.current.is_none())
    }

    pub fn idle_since(&self) -> Option<Instant> {
        let state = self.lock();
        state.current.is_none().then_some(state.idle_since)
    }

    pub async fn write(&self, id: u32, packet: BytesMut) -> Result<()> {
        let permit = self.outbound.reserve().await.map_err(|_| {
            error(ProxyError::ConnectionClosed {
                detail: Some("multiplexer closed".into()),
            })
        })?;
        let (sent, receipt) = oneshot::channel();
        {
            let mut state = self.lock();
            if state.id != id || state.current.is_none() {
                return Err(state.failure.clone().unwrap_or_else(closed));
            }
            state.pending_writes += 1;
            permit.send(Write::Packet(packet, Some(sent)));
        }
        receipt
            .await
            .unwrap_or_else(|_| Err(self.lock().failure.clone().unwrap_or_else(closed)))
    }

    pub fn finish(&self, id: u32, result: Result<()>, local: bool) {
        let mut state = self.lock();
        if state.id != id {
            return;
        }
        let Some(inbox) = state.current.take() else {
            return;
        };
        state.disarm();
        inbox.finish(result);
        if state.pending_writes != 0
            || (local
                && self
                    .outbound
                    .try_send(Write::Packet(frame(FIN, id, &[]), None))
                    .is_err())
        {
            self.fail_locked(&mut state, closed());
        }
        state.idle_since = Instant::now();
    }

    pub fn fail(&self, failure: Error) {
        self.fail_locked(&mut self.lock(), failure);
    }

    fn fail_locked(&self, state: &mut State, failure: Error) {
        if state.failure.is_some() {
            return;
        }
        state.disarm();
        if let Some(inbox) = state.current.take() {
            inbox.finish(Err(failure.clone()));
        }
        state.failure = Some(failure);
        self.stopped.notify_one();
        self.transport.cancel();
    }

    async fn dispatch(&self, command: u8, id: u32, data: Bytes) -> Result<()> {
        match command {
            PSH => {
                let inbox = {
                    let state = self.lock();
                    if state.id != id {
                        return Ok(());
                    }
                    state.current.clone()
                };
                if let Some(inbox) = inbox {
                    inbox.deliver(data).await;
                }
            }
            FIN => self.finish(id, Ok(()), false),
            SYN_ACK if !data.is_empty() => {
                self.finish(
                    id,
                    Err(error(ProxyError::TunnelRejected {
                        detail: message(&data).into(),
                    })),
                    false,
                );
            }
            SYN_ACK => {
                let mut state = self.lock();
                if state.id == id {
                    state.disarm();
                }
            }
            SERVER_SETTINGS => {
                let settings = string_map(&data);
                match settings.get("v").and_then(|value| value.parse::<u8>().ok()) {
                    Some(version) => self.lock().version = version,
                    None => log_buffer::warning(
                        LogScope::ANY_TLS,
                        format!("Invalid server settings {}", describe_map(&settings)),
                        None,
                    ),
                }
            }
            ALERT => {
                return Err(error(ProxyError::ProtocolViolation {
                    detail: format!("server alert ({})", message(&data)),
                }));
            }
            HEART_REQUEST => self
                .outbound
                .send(Write::Packet(frame(HEART_RESPONSE, id, &[]), None))
                .await
                .map_err(|_| closed())?,
            UPDATE_PADDING => match Scheme::parse(&data) {
                Some(scheme) => self
                    .outbound
                    .send(Write::Update(scheme))
                    .await
                    .map_err(|_| closed())?,
                None => log_buffer::warning(LogScope::ANY_TLS, "Invalid padding scheme", None),
            },
            WASTE | HEART_RESPONSE => {}
            _ => log_buffer::warning(
                LogScope::ANY_TLS,
                format!("Unknown command {command}"),
                None,
            ),
        }
        Ok(())
    }
}

fn message(data: &[u8]) -> &str {
    std::str::from_utf8(data).unwrap_or("<binary>")
}

fn string_map(data: &[u8]) -> BTreeMap<String, String> {
    std::str::from_utf8(data)
        .map(|text| {
            text.lines()
                .filter_map(|line| line.split_once('='))
                .map(|(key, value)| (key.to_owned(), value.to_owned()))
                .collect()
        })
        .unwrap_or_default()
}

fn describe_map(map: &BTreeMap<String, String>) -> String {
    if map.is_empty() {
        return "[:]".into();
    }
    let pairs: Vec<_> = map
        .iter()
        .map(|(key, value)| format!("{key:?}: {value:?}"))
        .collect();
    format!("[{}]", pairs.join(", "))
}

impl Drop for Session {
    fn drop(&mut self) {
        self.fail(closed());
    }
}

async fn read_loop(session: &Weak<Session>, transport: &AnyByteTransport) -> Error {
    let mut frames = Frames::default();
    loop {
        match transport.receive().await {
            Ok(Some(chunk)) if !chunk.is_empty() => frames.push(chunk),
            Ok(_) => {
                return error(ProxyError::ConnectionClosed {
                    detail: Some("session closed by peer".into()),
                });
            }
            Err(failure) => return failure,
        }
        while let Some((command, id, data)) = frames.next() {
            let Some(session) = session.upgrade() else {
                return closed();
            };
            if let Err(failure) = session.dispatch(command, id, data).await {
                return failure;
            }
        }
    }
}

async fn write_loop(
    session: &Weak<Session>,
    transport: &AnyByteTransport,
    mut receiver: mpsc::Receiver<Write>,
    mut scheme: Scheme,
) -> Error {
    let mut sequence = 0u32;
    let mut padding = true;
    while let Some(write) = receiver.recv().await {
        match write {
            Write::Update(update) => scheme = update,
            Write::Packet(mut packet, sent) => {
                if padding {
                    sequence += 1;
                    padding = scheme.apply(sequence, &mut packet);
                }
                let result = transport.send(packet.freeze()).await;
                if let Some(sent) = sent {
                    if let Some(session) = session.upgrade() {
                        session.lock().pending_writes -= 1;
                    }
                    let _ = sent.send(result.clone());
                }
                if let Err(failure) = result {
                    return failure;
                }
            }
        }
    }
    closed()
}
