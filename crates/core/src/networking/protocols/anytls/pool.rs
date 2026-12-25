use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::task::AbortHandle;
use tokio::time::{Instant, sleep_until, timeout};

use super::protocol::Request;
use super::session::Session;
use super::stream::Stream;
use super::{AnyTlsConfiguration, closed, error};
use crate::models::ProxyConfiguration;
use crate::networking::protocols::core::{
    AnyProxyConnection, TunneledTransport, handshake_timeout, retry_with_fast_stop,
};
use crate::networking::protocols::tls::TlsClient;
use crate::networking::transport::{AnyByteTransport, Dialer};
use crate::{AnywhereError, ProxyError, Result, Traced, TransportError, TransportOperation, Wire};

const MAX_SESSIONS: usize = 128;

struct Route {
    config: ProxyConfiguration,
    prefix: Vec<ProxyConfiguration>,
    trust_revision: u64,
    sessions: Vec<Arc<Session>>,
    next_check: Instant,
    interval: Duration,
    timeout: Duration,
    keep: usize,
}

impl Route {
    fn new(
        config: &ProxyConfiguration,
        prefix: &[ProxyConfiguration],
        trust_revision: u64,
        settings: &AnyTlsConfiguration,
    ) -> Self {
        let interval = Duration::from_secs(settings.idle_check_interval.max(5) as u64);
        Self {
            config: config.clone(),
            prefix: prefix.to_vec(),
            trust_revision,
            sessions: Vec::new(),
            next_check: Instant::now() + interval,
            interval,
            timeout: Duration::from_secs(settings.idle_timeout.max(5) as u64),
            keep: settings.min_idle_session.max(0) as usize,
        }
    }

    fn matches(
        &self,
        config: &ProxyConfiguration,
        prefix: &[ProxyConfiguration],
        revision: u64,
    ) -> bool {
        self.trust_revision == revision && self.config == *config && self.prefix == prefix
    }

    fn sweep(&mut self, now: Instant, retired: &mut Vec<Arc<Session>>) {
        if now < self.next_check {
            return;
        }
        self.next_check = now + self.interval;
        self.sessions.retain(|session| !session.is_closed());
        self.sessions
            .sort_by_cached_key(|session| std::cmp::Reverse(session.idle_since()));
        let mut kept = 0;
        self.sessions.retain(|session| {
            let Some(since) = session.idle_since() else {
                return true;
            };
            if kept >= self.keep.max(4)
                || (kept >= self.keep && now.duration_since(since) >= self.timeout)
            {
                retired.push(session.clone());
                false
            } else {
                kept += 1;
                true
            }
        });
    }
}

#[derive(Default)]
struct State {
    routes: Vec<Route>,
    generation: u64,
    cleanup: Option<AbortHandle>,
}

impl Drop for State {
    fn drop(&mut self) {
        if let Some(task) = self.cleanup.take() {
            task.abort();
        }
    }
}

#[derive(Clone, Default)]
pub(in crate::networking::protocols) struct Pool {
    state: Arc<Mutex<State>>,
    changed: Arc<Notify>,
}

impl fmt::Debug for Pool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnyTlsPool").finish_non_exhaustive()
    }
}

impl Pool {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn reserve(
        &self,
        config: &ProxyConfiguration,
        prefix: &[ProxyConfiguration],
        dialer: &Dialer,
    ) -> Option<Stream> {
        let revision = dialer.certificate_policy().revision();
        self.lock()
            .routes
            .iter()
            .find(|route| route.matches(config, prefix, revision))?
            .sessions
            .iter()
            .find_map(Session::reserve)
    }

    pub async fn connect(
        &self,
        dialer: &Dialer,
        config: &ProxyConfiguration,
        prefix: &[ProxyConfiguration],
        tunnel: Option<AnyProxyConnection>,
        request: Request<'_>,
    ) -> Result<AnyProxyConnection> {
        let generation = self.lock().generation;
        let revision = dialer.certificate_policy().revision();
        let settings = request.settings;
        let tls = settings
            .tls_configuration()
            .ok_or_else(|| error(ProxyError::NotReady))?;
        let client = TlsClient::new(tls.clone(), dialer.clone());
        let opened = async {
            let session = timeout(dialer.connect_timeout(), async {
                let transport = if let Some(tunnel) = tunnel {
                    AnyByteTransport::new(
                        client
                            .handshake_to(TunneledTransport::new(tunnel), None)
                            .await?,
                    )
                } else {
                    AnyByteTransport::new(
                        retry_with_fast_stop(5, Duration::from_millis(200), |_| {
                            client.connect(config.connect_address(), config.server_port)
                        })
                        .await?,
                    )
                };
                Session::start(transport, &settings.password).await
            })
            .await
            .map_err(|_| {
                AnywhereError::Transport(TransportError::TimedOut {
                    operation: TransportOperation::Connect,
                    endpoint: None,
                    detail: Some("AnyTLS session dial".into()),
                })
            })??;
            let stream = session.reserve().ok_or_else(|| {
                error(ProxyError::ConnectionClosed {
                    detail: Some("failed to open a stream".into()),
                })
            })?;
            Ok::<_, crate::Error>((session, stream))
        };
        let (session, stream) = opened.await.traced(Wire::AnyTls, "stream open", None)?;
        let connection = handshake_timeout(dialer, Wire::AnyTls, stream.open(request))
            .await
            .traced(Wire::AnyTls, "request", None)?;
        let mut state = self.lock();
        if generation != state.generation || revision != dialer.certificate_policy().revision() {
            return Err(closed());
        }
        state.routes.retain_mut(|route| {
            route.sessions.retain(|session| !session.is_closed());
            !route.sessions.is_empty()
        });
        let count: usize = state.routes.iter().map(|route| route.sessions.len()).sum();
        if count < MAX_SESSIONS && !session.is_closed() {
            if let Some(route) = state
                .routes
                .iter_mut()
                .find(|route| route.matches(config, prefix, revision))
            {
                route.sessions.push(session);
            } else {
                let mut route = Route::new(config, prefix, revision, settings);
                route.sessions.push(session);
                state.routes.push(route);
                self.changed.notify_one();
            }
            if state.cleanup.as_ref().is_none_or(AbortHandle::is_finished) {
                state.cleanup = Some(self.start_cleanup());
            }
        }
        Ok(connection)
    }

    fn start_cleanup(&self) -> AbortHandle {
        let weak = Arc::downgrade(&self.state);
        let changed = self.changed.clone();
        tokio::spawn(async move {
            loop {
                let mut retired = Vec::new();
                let deadline = {
                    let Some(pool) = weak.upgrade() else { break };
                    let mut state = pool.lock().unwrap_or_else(PoisonError::into_inner);
                    let now = Instant::now();
                    state.routes.retain_mut(|route| {
                        route.sweep(now, &mut retired);
                        !route.sessions.is_empty()
                    });
                    let next = state.routes.iter().map(|route| route.next_check).min();
                    if next.is_none() {
                        state.cleanup = None;
                    }
                    next
                };
                for session in retired {
                    session.fail(closed());
                }
                let Some(deadline) = deadline else { break };
                tokio::select! {
                    () = sleep_until(deadline) => {},
                    () = changed.notified() => {},
                }
            }
        })
        .abort_handle()
    }

    pub fn clear(&self) {
        let routes = {
            let mut state = self.lock();
            state.generation = state.generation.wrapping_add(1);
            if let Some(task) = state.cleanup.take() {
                task.abort();
            }
            std::mem::take(&mut state.routes)
        };
        for route in routes {
            for session in route.sessions {
                session.fail(closed());
            }
        }
    }
}
