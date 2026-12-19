use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::time::Duration;

use crate::journal::now;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TunnelStats {
    pub sampled_at: Duration,
    pub tcp_connections: usize,
    pub udp_flows: usize,
    pub spliced_bytes: u64,
    pub uploaded_bytes: u64,
    pub downloaded_bytes: u64,
    pub dns_answers: u64,
    pub rejected_flows: u64,
    pub failed_flows: u64,
    pub dropped_udp: u64,
    pub dropped_output: u64,
    pub output_backlog: usize,
    pub output_stalls: u64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Throughput {
    pub elapsed: Duration,
    pub upload_bytes_per_second: f64,
    pub download_bytes_per_second: f64,
}

impl TunnelStats {
    pub fn throughput_since(&self, earlier: &Self) -> Option<Throughput> {
        let elapsed = self.sampled_at.checked_sub(earlier.sampled_at)?;
        if elapsed.is_zero() {
            return None;
        }
        Some(Throughput {
            elapsed,
            upload_bytes_per_second: self.uploaded_bytes.checked_sub(earlier.uploaded_bytes)?
                as f64
                / elapsed.as_secs_f64(),
            download_bytes_per_second: self
                .downloaded_bytes
                .checked_sub(earlier.downloaded_bytes)?
                as f64
                / elapsed.as_secs_f64(),
        })
    }
}

#[derive(Debug, Default)]
pub(crate) struct Counters {
    pub udp_flows: AtomicUsize,
    pub spliced: AtomicU64,
    pub uploaded: AtomicU64,
    pub downloaded: AtomicU64,
    pub dns_answers: AtomicU64,
    pub rejected: AtomicU64,
    pub failed: AtomicU64,
    pub dropped_udp: AtomicU64,
    pub dropped_output: AtomicU64,
    pub output_stalls: AtomicU64,
}

impl Counters {
    pub fn reset(&self) {
        for counter in [
            &self.spliced,
            &self.uploaded,
            &self.downloaded,
            &self.dns_answers,
            &self.rejected,
            &self.failed,
            &self.dropped_udp,
            &self.dropped_output,
            &self.output_stalls,
        ] {
            counter.store(0, Relaxed);
        }
    }

    pub fn snapshot(&self, tcp_connections: usize, output_backlog: usize) -> TunnelStats {
        TunnelStats {
            sampled_at: now(),
            tcp_connections,
            udp_flows: self.udp_flows.load(Relaxed),
            spliced_bytes: self.spliced.load(Relaxed),
            uploaded_bytes: self.uploaded.load(Relaxed),
            downloaded_bytes: self.downloaded.load(Relaxed),
            dns_answers: self.dns_answers.load(Relaxed),
            rejected_flows: self.rejected.load(Relaxed),
            failed_flows: self.failed.load(Relaxed),
            dropped_udp: self.dropped_udp.load(Relaxed),
            dropped_output: self.dropped_output.load(Relaxed),
            output_backlog,
            output_stalls: self.output_stalls.load(Relaxed),
        }
    }
}
