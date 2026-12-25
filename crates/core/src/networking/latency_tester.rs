use std::future::poll_fn;
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use tokio::time::{Instant, timeout};

use super::protocols::core::{AnyProxyConnection, ProxyClient, ProxyConnection, ProxyRequest};
use super::transport::Dialer;
use crate::models::{LatencyResult, ProxyConfiguration};
use crate::utilities::log_buffer::{self, LogEntry, LogLevel};
use crate::utilities::uuid::Uuid;
use crate::{AnywhereError, LogScope, RealityError, Result, TlsError};

const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_TESTS: usize = 6;
const MAX_HEADER_LEN: usize = 32 * 1024;
const HOST: &str = "captive.apple.com";
const WARMUP: &[u8] = b"HEAD / HTTP/1.1\r\nHost: captive.apple.com\r\n\r\n";
const MEASUREMENT: &[u8] =
    b"HEAD / HTTP/1.1\r\nHost: captive.apple.com\r\nConnection: close\r\n\r\n";

#[derive(Clone, Debug)]
pub struct LatencyTester {
    client: ProxyClient,
}

impl LatencyTester {
    pub fn new(dialer: Dialer) -> Self {
        Self {
            client: ProxyClient::new(dialer),
        }
    }

    pub async fn test(&self, configuration: &ProxyConfiguration) -> LatencyResult {
        match timeout(PROBE_TIMEOUT, self.probe(configuration)).await {
            Ok(Ok(Some(elapsed))) => LatencyResult::measured(elapsed),
            Ok(Ok(None)) => LatencyResult::Failed,
            Ok(Err(error)) => {
                log_buffer::report(
                    LogScope::LATENCY,
                    "",
                    Some(configuration.name.clone()),
                    &error,
                );
                if matches!(
                    error.root(),
                    AnywhereError::Tls(
                        TlsError::CertificateValidationFailed { .. }
                            | TlsError::Reality(RealityError::AuthenticationFailed)
                    )
                ) {
                    LatencyResult::Insecure
                } else {
                    LatencyResult::Failed
                }
            }
            Err(_) => {
                log_buffer::log(LogEntry {
                    subject: Some(configuration.name.clone()),
                    ..LogEntry::new(LogLevel::Error, LogScope::LATENCY, "Timed out")
                });
                LatencyResult::Failed
            }
        }
    }

    pub async fn test_all(
        &self,
        configurations: &[ProxyConfiguration],
        mut report: impl FnMut(Uuid, LatencyResult),
    ) {
        let mut pending = configurations
            .iter()
            .map(|config| Box::pin(async move { (config.id, self.test(config).await) }));
        let mut active: Vec<_> = pending.by_ref().take(MAX_CONCURRENT_TESTS).collect();
        while !active.is_empty() {
            let (index, id, result) = poll_fn(|cx| {
                for (index, probe) in active.iter_mut().enumerate() {
                    if let Poll::Ready((id, result)) = probe.as_mut().poll(cx) {
                        return Poll::Ready((index, id, result));
                    }
                }
                Poll::Pending
            })
            .await;
            drop(active.swap_remove(index));
            report(id, result);
            if let Some(next) = pending.next() {
                active.push(next);
            }
        }
    }

    async fn probe(&self, configuration: &ProxyConfiguration) -> Result<Option<Duration>> {
        let request = ProxyRequest::tcp(HOST, 80, None);
        Probe(self.client.dial(configuration, request).await?)
            .measure()
            .await
    }
}

struct Probe(AnyProxyConnection);

impl Drop for Probe {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

impl Probe {
    async fn measure(&self) -> Result<Option<Duration>> {
        if self.head(WARMUP).await?.is_none() {
            return Ok(None);
        }
        self.head(MEASUREMENT).await
    }

    async fn head(&self, request: &'static [u8]) -> Result<Option<Duration>> {
        self.0.send(Bytes::from_static(request)).await?;
        let start = Instant::now();
        let mut first_byte = None;
        let mut header = Vec::new();
        while let Some(chunk) = self.0.receive().await? {
            if chunk.is_empty() || chunk.len() > MAX_HEADER_LEN - header.len() {
                return Ok(None);
            }
            first_byte.get_or_insert_with(|| start.elapsed());
            let scan_from = header.len().saturating_sub(3);
            header.extend_from_slice(&chunk);
            if let Some(end) = header[scan_from..]
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
            {
                if scan_from + end + 4 != header.len() || !is_ok(&header) {
                    return Ok(None);
                }
                return Ok(first_byte);
            }
            if header.len() == MAX_HEADER_LEN {
                return Ok(None);
            }
        }
        Ok(None)
    }
}

fn is_ok(header: &[u8]) -> bool {
    let Some(status) = header
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| header.strip_prefix(b"HTTP/1.0 "))
    else {
        return false;
    };
    status.starts_with(b"200 ") || status.starts_with(b"200\r\n")
}
