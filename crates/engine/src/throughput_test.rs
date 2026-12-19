use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;

use crate::journal::now;

pub const THROUGHPUT_TEST_ADDRESS: Ipv4Addr = Ipv4Addr::new(198, 19, 16, 1);
pub(crate) const THROUGHPUT_TEST_HOST: &str = "127.0.0.1";
const MAXIMUM_DURATION: Duration = Duration::from_secs(120);

#[derive(Clone, Debug, Default)]
pub struct ThroughputTest(Arc<AtomicU64>);

fn nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

impl ThroughputTest {
    pub fn serves(ip: IpAddr) -> bool {
        ip.to_canonical() == IpAddr::V4(THROUGHPUT_TEST_ADDRESS)
    }

    pub(crate) fn intercepts(
        destination: std::net::SocketAddr,
        config: &crate::TunnelConfig,
    ) -> bool {
        // With interception disabled, forward port 53 even at the reserved test address.
        Self::serves(destination.ip())
            && !(cfg!(target_os = "linux") && destination.port() == 53 && config.dns.is_none())
    }

    pub fn arm(&self, duration: Duration) {
        let deadline = now().saturating_add(duration.min(MAXIMUM_DURATION));
        self.0.store(nanos(deadline), Relaxed);
    }

    pub fn disarm(&self) {
        self.0.store(0, Relaxed);
    }

    pub fn is_armed(&self) -> bool {
        nanos(now()) < self.0.load(Relaxed)
    }
}
