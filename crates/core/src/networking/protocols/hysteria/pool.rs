use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::{Notify, OnceCell};
use tokio::task::AbortHandle;

use super::{Session, error};
use crate::models::ProxyConfiguration;
use crate::networking::protocols::core::{AnyProxyConnection, ProxyConnection, handshake_timeout};
use crate::networking::transport::Dialer;
use crate::{ProxyError, Result, Wire};

const MAX_ROUTES: usize = 128;

type Slot = Arc<OnceCell<Session>>;

#[derive(Clone, Copy)]
pub(super) struct Group {
    #[cfg(any(target_os = "linux", test))]
    pub id: u64,
    pub limit: usize,
}

impl Group {
    fn new(limit: usize) -> Self {
        #[cfg(any(target_os = "linux", test))]
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        Self {
            #[cfg(any(target_os = "linux", test))]
            id: NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            limit,
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn width(configured: Option<usize>, cores: usize, brutal: bool) -> usize {
    configured
        .filter(|k| (1..=8).contains(k))
        .unwrap_or(if !brutal && cores >= 2 { 2 } else { 1 })
}

fn pool_size(_config: &ProxyConfiguration) -> usize {
    #[cfg(target_os = "linux")]
    {
        use std::sync::LazyLock;
        static CONFIG: LazyLock<(Option<usize>, usize)> = LazyLock::new(|| {
            (
                std::env::var("ANYWHERE_HY2_CONNECTIONS")
                    .ok()
                    .and_then(|s| s.parse().ok()),
                std::thread::available_parallelism().map_or(1, usize::from),
            )
        });
        let brutal = _config
            .hysteria()
            .is_some_and(|h| h.congestion_control == super::HysteriaCongestionControl::Brutal);
        width(CONFIG.0, CONFIG.1, brutal)
    }
    #[cfg(not(target_os = "linux"))]
    {
        1
    }
}

struct Route {
    config: ProxyConfiguration,
    prefix: Vec<ProxyConfiguration>,
    revision: u64,
    group: Group,
    slots: Vec<Slot>,
}

impl Route {
    fn matches(
        &self,
        config: &ProxyConfiguration,
        prefix: &[ProxyConfiguration],
        revision: u64,
    ) -> bool {
        self.revision == revision && self.config == *config && self.prefix == prefix
    }

    fn live(&mut self) -> bool {
        self.slots.retain(|slot| match slot.get() {
            Some(session) => session.is_ready() && !session.expired(),
            None => Arc::strong_count(slot) > 1,
        });
        !self.slots.is_empty()
    }

    // Streams and associations hold a Session. Pending requests hold a Slot.
    // Reuse idle connections before expanding the pool. Each flow stays on one connection.
    fn select(&self) -> Option<&Slot> {
        let load = |slot: &Slot| {
            Arc::strong_count(slot) - 1
                + slot
                    .get()
                    .map_or(0, |session| Arc::strong_count(&session.0) - 1)
        };
        let best = self.slots.iter().min_by_key(|slot| load(slot))?;
        (self.slots.len() >= self.group.limit || load(best) == 0).then_some(best)
    }

    fn acquire(&mut self) -> Slot {
        if let Some(slot) = self.select() {
            return slot.clone();
        }
        let slot = Arc::new(OnceCell::new());
        self.slots.push(slot.clone());
        slot
    }
}

#[derive(Default)]
struct State {
    routes: Vec<Route>,
    cleanup: Option<AbortHandle>,
}

impl Drop for State {
    fn drop(&mut self) {
        if let Some(task) = self.cleanup.take() {
            task.abort();
        }
    }
}

#[derive(Default, Clone)]
pub(in crate::networking::protocols) struct Pool {
    state: Arc<Mutex<State>>,
    cleared: Arc<Notify>,
}

impl fmt::Debug for Pool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HysteriaPool").finish_non_exhaustive()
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
    ) -> Option<Session> {
        let revision = dialer.certificate_policy().revision();
        let mut state = self.lock();
        let route = state
            .routes
            .iter_mut()
            .find(|route| route.matches(config, prefix, revision))?;
        route.live();
        route.select()?.get().cloned()
    }

    fn slot(
        &self,
        config: &ProxyConfiguration,
        prefix: &[ProxyConfiguration],
        revision: u64,
    ) -> Result<(Slot, Group)> {
        let mut state = self.lock();
        state.routes.retain_mut(Route::live);
        if let Some(route) = state
            .routes
            .iter_mut()
            .find(|route| route.matches(config, prefix, revision))
        {
            return Ok((route.acquire(), route.group));
        }
        if state.routes.len() >= MAX_ROUTES {
            return Err(error(ProxyError::NotReady));
        }
        let slot = Arc::new(OnceCell::new());
        let group = Group::new(pool_size(config));
        state.routes.push(Route {
            config: config.clone(),
            prefix: prefix.to_vec(),
            revision,
            group,
            slots: vec![slot.clone()],
        });
        if state.cleanup.is_none() {
            let pool = Arc::downgrade(&self.state);
            state.cleanup = Some(
                tokio::spawn(async move {
                    loop {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                        let Some(pool) = pool.upgrade() else { return };
                        let mut state = pool.lock().unwrap_or_else(PoisonError::into_inner);
                        state.routes.retain_mut(Route::live);
                        if state.routes.is_empty() {
                            state.cleanup = None;
                            return;
                        }
                    }
                })
                .abort_handle(),
            );
        }
        Ok((slot, group))
    }

    pub async fn session(
        &self,
        dialer: &Dialer,
        config: &ProxyConfiguration,
        prefix: &[ProxyConfiguration],
        mut tunnel: Option<AnyProxyConnection>,
    ) -> Result<Session> {
        let cleared = self.cleared.notified();
        let revision = dialer.certificate_policy().revision();
        let (slot, group) = self.slot(config, prefix, revision)?;
        let session = tokio::select! {
            biased;
            () = cleared => return Err(error(ProxyError::StreamClosed)),
            result = handshake_timeout(dialer, Wire::Hysteria, slot.get_or_try_init(|| {
                Session::start(dialer, config, tunnel.take(), group)
            })) => result?,
        };
        if let Some(unused) = tunnel {
            unused.cancel();
        }
        if dialer.certificate_policy().revision() != revision
            || !self
                .lock()
                .routes
                .iter()
                .flat_map(|route| &route.slots)
                .any(|candidate| Arc::ptr_eq(candidate, &slot))
        {
            session.close();
            return Err(error(ProxyError::StreamClosed));
        }
        Ok(session.clone())
    }

    pub fn clear(&self) {
        let routes = {
            let mut state = self.lock();
            self.cleared.notify_waiters();
            if let Some(task) = state.cleanup.take() {
                task.abort();
            }
            std::mem::take(&mut state.routes)
        };
        for slot in routes.into_iter().flat_map(|r| r.slots) {
            if let Some(session) = slot.get() {
                session.close();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Outbound;

    #[test]
    fn defaults_preserve_single_core_and_brutal_rates() {
        assert_eq!(width(None, 1, false), 1);
        assert_eq!(width(None, 4, false), 2);
        assert_eq!(width(None, 4, true), 1);
        assert_eq!(width(Some(4), 4, true), 4);
        assert_eq!(width(Some(0), 4, false), 2);
        assert_eq!(width(Some(9), 1, false), 1);
    }

    #[test]
    fn concurrent_handshakes_share_bounded_slots_and_cancel_independently() {
        let mut route = Route {
            config: ProxyConfiguration::new("test", "localhost", 443, Outbound::Direct),
            prefix: vec![],
            revision: 1,
            group: Group::new(2),
            slots: vec![],
        };
        let first = route.acquire();
        let second = route.acquire();
        assert!(!Arc::ptr_eq(&first, &second));
        let third = route.acquire();
        let fourth = route.acquire();
        assert!(Arc::ptr_eq(&first, &third));
        assert!(Arc::ptr_eq(&second, &fourth));
        drop((first, third));
        assert!(route.live());
        assert_eq!(route.slots.len(), 1);
        assert!(Arc::ptr_eq(&second, &route.slots[0]));
        drop((second, fourth));
        assert!(!route.live());
    }
}
