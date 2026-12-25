use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::sync::{
    Mutex as AsyncMutex, OnceCell, OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch,
};
use tokio::task::AbortHandle;

use super::{Frame, Status, Target, closed, error, invalid};
use crate::models::ProxyConfiguration;
use crate::networking::protocols::core::{AnyProxyConnection, ProxyClient, ProxyConnection};
use crate::networking::transport::Dialer;
use crate::{ProxyError, Result};

const MAX_STREAMS: usize = 128;
const MAX_DATAGRAM: usize = 8192;
const IDLE_TIMEOUT: Duration = Duration::from_secs(16);

struct Write {
    packet: Bytes,
    receipt: Option<oneshot::Sender<Result<()>>>,
    _permit: Option<OwnedSemaphorePermit>,
}

struct Slot {
    opened: bool,
    inbox: mpsc::Sender<Bytes>,
    finished: watch::Sender<Option<Result<()>>>,
}

#[derive(Default)]
struct State {
    streams: HashMap<u16, Slot>,
    last_id: u16,
    closed: bool,
    idle: Option<AbortHandle>,
}

impl State {
    fn cancel_idle(&mut self) {
        if let Some(timer) = self.idle.take() {
            timer.abort();
        }
    }
}

impl Drop for State {
    fn drop(&mut self) {
        self.cancel_idle();
    }
}

pub(super) type Carriers = Mutex<Vec<Arc<Carrier>>>;

pub(super) struct Carrier {
    owner: Weak<Carriers>,
    config: ProxyConfiguration,
    dialer: Dialer,
    revision: u64,
    exclusive: bool,
    state: Mutex<State>,
    writer: OnceCell<mpsc::UnboundedSender<Write>>,
    writable: Arc<Semaphore>,
    stopped: watch::Sender<bool>,
}

impl Carrier {
    pub(super) fn new(
        owner: Weak<Carriers>,
        config: &ProxyConfiguration,
        dialer: &Dialer,
        exclusive: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            owner,
            config: config.clone(),
            dialer: dialer.clone(),
            revision: dialer.certificate_policy().revision(),
            exclusive,
            state: Mutex::default(),
            writer: OnceCell::new(),
            writable: Arc::new(Semaphore::new(128)),
            stopped: watch::Sender::new(false),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn reusable(&self, config: &ProxyConfiguration, dialer: &Dialer) -> bool {
        !self.exclusive
            && self.config == *config
            && std::ptr::eq(
                self.dialer.certificate_policy(),
                dialer.certificate_policy(),
            )
            && self.revision == dialer.certificate_policy().revision()
    }

    pub(super) fn reserve(
        self: &Arc<Self>,
        target: &Target,
        global_id: Option<[u8; 8]>,
    ) -> Option<Stream> {
        let mut state = self.state();
        if state.closed || state.streams.len() >= MAX_STREAMS {
            return None;
        }
        let id = if self.exclusive {
            0
        } else {
            state.last_id.checked_add(1)?
        };
        state.cancel_idle();
        state.last_id = id;
        let (inbox, receiver) = mpsc::channel(64);
        let (finished, status) = watch::channel(None);
        state.streams.insert(
            id,
            Slot {
                opened: false,
                inbox,
                finished,
            },
        );
        Some(Stream {
            carrier: self.clone(),
            id,
            target: target.clone(),
            global_id,
            status,
            receiver: AsyncMutex::new(receiver),
            cancelled: AtomicBool::new(false),
        })
    }

    async fn ready(self: &Arc<Self>, client: &ProxyClient) -> Result<()> {
        let mut stopped = self.stopped.subscribe();
        tokio::select! {
            biased;
            _ = stopped.wait_for(|stopped| *stopped) => Err(closed("mux client closed")),
            result = self.writer.get_or_try_init(|| async {
                let connection = Box::pin(client.dial_vless_carrier(&self.config)).await.inspect_err(|e| self.shutdown(Err(e.clone()), None))?;
                if self.state().closed || self.revision != self.dialer.certificate_policy().revision() {
                    connection.cancel();
                    return Err(closed("mux client closed"));
                }
                let (writer, outbound) = mpsc::unbounded_channel();
                tokio::spawn(run(Arc::downgrade(self), connection, outbound, self.stopped.subscribe()));
                Ok(writer)
            }) => result.map(|_| ()),
        }
    }

    fn receive(self: &Arc<Self>, frame: Frame) {
        match frame.status {
            Status::Keep => {
                if let Some(payload) = frame.payload
                    && let Some(slot) = self.state().streams.get(&frame.session_id)
                {
                    let _ = slot.inbox.try_send(payload);
                }
            }
            Status::End => {
                let outcome = if frame.error {
                    Err(error(ProxyError::StreamReset { code: 2 }))
                } else {
                    Ok(())
                };
                self.finish(frame.session_id, outcome, false);
            }
            Status::New | Status::KeepAlive => {}
        }
    }

    fn finish(self: &Arc<Self>, id: u16, outcome: Result<()>, local: bool) {
        let mut state = self.state();
        let Some(slot) = state.streams.remove(&id) else {
            return;
        };
        slot.finished.send_replace(Some(outcome));
        if local
            && slot.opened
            && let Some(writer) = self.writer.get()
        {
            let packet = Frame::new(id, Status::End)
                .encode()
                .expect("fixed mux end frame");
            let _ = writer.send(Write {
                packet,
                receipt: None,
                _permit: None,
            });
        }
        if !state.streams.is_empty() {
            return;
        }
        let last_id = state.last_id;
        if self.writer.initialized()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let weak = Arc::downgrade(self);
            let deadline = tokio::time::Instant::now() + IDLE_TIMEOUT;
            state.idle = Some(
                handle
                    .spawn(async move {
                        tokio::time::sleep_until(deadline).await;
                        if let Some(carrier) = weak.upgrade() {
                            carrier.shutdown(Ok(()), Some(last_id));
                        }
                    })
                    .abort_handle(),
            );
        } else {
            drop(state);
            self.shutdown(Ok(()), Some(last_id));
        }
    }

    pub(super) fn shutdown(self: &Arc<Self>, outcome: Result<()>, idle: Option<u16>) {
        let streams = {
            let mut state = self.state();
            if state.closed
                || idle.is_some_and(|last| state.last_id != last || !state.streams.is_empty())
            {
                return;
            }
            state.closed = true;
            state.cancel_idle();
            std::mem::take(&mut state.streams)
        };
        for (_, slot) in streams {
            slot.finished.send_replace(Some(outcome.clone()));
        }
        self.writable.close();
        self.stopped.send_replace(true);
        if let Some(owner) = self.owner.upgrade() {
            owner
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .retain(|other| !Arc::ptr_eq(other, self));
        }
    }
}

async fn run(
    weak: Weak<Carrier>,
    connection: AnyProxyConnection,
    mut outbound: mpsc::UnboundedReceiver<Write>,
    mut stopped: watch::Receiver<bool>,
) {
    let reader = async {
        let mut bytes = BytesMut::new();
        while let Some(data) = connection.receive_raw().await? {
            bytes.extend_from_slice(&data);
            while let Some(frame) = Frame::decode(&mut bytes)? {
                let Some(carrier) = weak.upgrade() else {
                    return Ok(());
                };
                carrier.receive(frame);
            }
        }
        if bytes.is_empty() {
            Ok(())
        } else {
            Err(invalid("truncated mux frame"))
        }
    };
    let writer = async {
        while let Some(write) = outbound.recv().await {
            let result = connection.send_raw(write.packet).await;
            if let Some(receipt) = write.receipt {
                let _ = receipt.send(result.clone());
            }
            result?;
        }
        Ok(())
    };
    let outcome = tokio::select! {
        _ = stopped.wait_for(|stopped| *stopped) => Ok(()),
        result = reader => result,
        result = writer => result,
    };
    connection.cancel();
    if let Some(carrier) = weak.upgrade() {
        carrier.shutdown(outcome, None);
    }
}

pub(super) struct Stream {
    carrier: Arc<Carrier>,
    id: u16,
    target: Target,
    global_id: Option<[u8; 8]>,
    status: watch::Receiver<Option<Result<()>>>,
    receiver: AsyncMutex<mpsc::Receiver<Bytes>>,
    cancelled: AtomicBool,
}

impl Stream {
    pub(super) async fn open(self, client: &ProxyClient) -> Result<AnyProxyConnection> {
        self.carrier.ready(client).await?;
        if self.global_id.is_none() {
            self.write(None).await?;
        }
        if !self.is_connected() {
            return Err(closed("mux stream closed"));
        }
        Ok(AnyProxyConnection::new(self))
    }

    async fn write(&self, payload: Option<Bytes>) -> Result<()> {
        let mut status = self.status.clone();
        tokio::select! {
            biased;
            _ = status.wait_for(Option::is_some) => Err(self.failure()),
            result = self.enqueue(payload) => result,
        }
    }

    fn failure(&self) -> crate::Error {
        self.status
            .borrow()
            .clone()
            .and_then(Result::err)
            .unwrap_or_else(|| closed("mux stream closed"))
    }

    async fn enqueue(&self, payload: Option<Bytes>) -> Result<()> {
        let permit = self
            .carrier
            .writable
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| closed("mux client closed"))?;
        let (sent, receipt) = oneshot::channel();
        {
            let mut state = self.carrier.state();
            let slot = state
                .streams
                .get_mut(&self.id)
                .ok_or_else(|| closed("mux stream closed"))?;
            let mut frame = Frame::new(
                self.id,
                if slot.opened {
                    Status::Keep
                } else {
                    Status::New
                },
            );
            frame.target = Some(self.target.clone());
            if !slot.opened {
                frame.global_id = self.global_id;
            }
            frame.payload = payload;
            let packet = frame.encode()?;
            self.carrier
                .writer
                .get()
                .ok_or_else(|| closed("mux client closed"))?
                .send(Write {
                    packet,
                    receipt: Some(sent),
                    _permit: Some(permit),
                })
                .map_err(|_| closed("mux client closed"))?;
            slot.opened = true;
        }
        receipt.await.unwrap_or_else(|_| Err(self.failure()))
    }
}

impl ProxyConnection for Stream {
    fn is_connected(&self) -> bool {
        self.status.borrow().is_none() && !self.cancelled.load(Ordering::Acquire)
    }

    async fn send_raw(&self, data: Bytes) -> Result<()> {
        if data.len() > MAX_DATAGRAM {
            return Err(error(ProxyError::PacketTooLarge));
        }
        self.write(Some(data)).await
    }

    async fn receive_raw(&self) -> Result<Option<Bytes>> {
        let mut receiver = self.receiver.lock().await;
        if self.cancelled.load(Ordering::Acquire) {
            return Ok(None);
        }
        if let Some(data) = receiver.recv().await {
            return Ok(Some(data));
        }
        self.status.borrow().clone().unwrap_or(Ok(())).map(|_| None)
    }

    fn cancel(&self) {
        if !self.cancelled.swap(true, Ordering::AcqRel) {
            self.carrier.finish(self.id, Ok(()), true);
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.cancel();
    }
}
