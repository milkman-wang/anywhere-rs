mod descriptor;
mod fast_cores;
mod metrics;
mod network;
mod records;
mod tunnel;

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};

use anywhere_core::models::{LatencyResult, ProxyConfiguration};
use anywhere_core::networking::LatencyTester;
use anywhere_core::networking::transport::{Dialer, set_backlog_hook};
use anywhere_core::settings::SettingsSnapshot;
use anywhere_data::{HttpClient, MAX_BODY_BYTES, UpdateError, parse_subscription};
use network::AndroidPlatform;
use tokio::runtime::{Builder, Handle, Runtime};

pub use descriptor::TunProvider;
pub use metrics::{ConnectionMetrics, TrafficCounts, TrafficLedger};
pub use network::{AndroidNetwork, Resolution};
pub use records::{FlowProtocol, FlowRecord, FlowState, LogFrame, LogLevel, LogRecord};
pub use tunnel::{AndroidTunnel, TunnelProfile, TunnelStats, start_tunnel};

uniffi::setup_scaffolding!();

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum AndroidError {
    #[error("invalid input: {reason}")]
    InvalidInput { reason: String },
    #[error("Android callback failed: {reason}")]
    Callback { reason: String },
    #[error("tunnel failure: {reason}")]
    Tunnel { reason: String },
    #[error("{reason}")]
    Network { reason: String },
}

impl From<uniffi::UnexpectedUniFFICallbackError> for AndroidError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Callback {
            reason: "unexpected exception".into(),
        }
    }
}

impl From<std::io::Error> for AndroidError {
    fn from(error: std::io::Error) -> Self {
        Self::Tunnel {
            reason: error.to_string(),
        }
    }
}

const WORKER_THREADS: usize = 4;

fn runtime() -> Result<Handle, AndroidError> {
    static RUNTIME: Mutex<Option<Runtime>> = Mutex::new(None);
    let mut runtime = RUNTIME.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(runtime) = runtime.as_ref() {
        return Ok(runtime.handle().clone());
    }
    let created = Builder::new_multi_thread()
        .worker_threads(WORKER_THREADS)
        .thread_name("anywhere-worker")
        .on_thread_start(fast_cores::enroll)
        .on_thread_stop(fast_cores::withdraw)
        .enable_all()
        .build()?;
    set_backlog_hook(Some(Arc::new(fast_cores::note_behind)));
    raise_file_limit();
    let handle = created.handle().clone();
    *runtime = Some(created);
    Ok(handle)
}

fn raise_file_limit() {
    use rustix::process::{Resource, getrlimit, setrlimit};
    let limit = getrlimit(Resource::Nofile);
    if let Some(maximum) = limit.maximum
        && limit.current.is_some_and(|current| current < maximum)
    {
        let _ = setrlimit(
            Resource::Nofile,
            rustix::process::Rlimit {
                current: Some(maximum),
                maximum: Some(maximum),
            },
        );
    }
}

async fn on_runtime<T: Send + 'static>(
    task: impl Future<Output = Result<T, AndroidError>> + Send + 'static,
) -> Result<T, AndroidError> {
    runtime()?
        .spawn(task)
        .await
        .map_err(|_| AndroidError::Tunnel {
            reason: "native task stopped".into(),
        })?
}

fn invalid(error: impl std::fmt::Display) -> AndroidError {
    AndroidError::InvalidInput {
        reason: error.to_string(),
    }
}

#[derive(uniffi::Record)]
pub struct ImportedProfiles {
    pub name: Option<String>,
    pub configurations: Vec<String>,
    pub skipped_count: u64,
}

impl std::fmt::Debug for ImportedProfiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportedProfiles")
            .field("configurations", &self.configurations.len())
            .field("skipped_count", &self.skipped_count)
            .finish_non_exhaustive()
    }
}

#[uniffi::export]
pub fn import_profiles(body: Vec<u8>) -> Result<ImportedProfiles, AndroidError> {
    if body.len() > MAX_BODY_BYTES {
        return Err(invalid("subscription body too large"));
    }
    let mut document = parse_subscription(&body, []).map_err(invalid)?;
    let name = document.name.take();
    let skipped_count = document.skipped_count as u64;
    let configurations = document
        .into_file_configurations()
        .iter()
        .map(serde_json::to_string)
        .collect::<Result<_, _>>()
        .map_err(invalid)?;
    Ok(ImportedProfiles {
        name,
        configurations,
        skipped_count,
    })
}

#[uniffi::export]
pub fn import_share_link(link: String) -> Result<String, AndroidError> {
    let proxy = ProxyConfiguration::from_share_link(&link).map_err(invalid)?;
    serde_json::to_string(&proxy).map_err(invalid)
}

#[uniffi::export]
pub fn export_share_link(configuration: String) -> Result<String, AndroidError> {
    ProxyConfiguration::from_json(&configuration)
        .map_err(invalid)?
        .to_share_link()
        .map_err(invalid)
}

#[uniffi::export(async_runtime = "tokio")]
pub async fn probe_gateway(network: Arc<dyn AndroidNetwork>) -> Result<bool, AndroidError> {
    on_runtime(async move {
        let dialer = Dialer::new(AndroidPlatform::new(network));
        Ok(anywhere_core::networking::probe_gateway(&dialer).await)
    })
    .await
}

#[uniffi::export]
pub fn throughput_test_address() -> String {
    anywhere_engine::THROUGHPUT_TEST_ADDRESS.to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum Latency {
    Measured { milliseconds: u32 },
    Insecure,
    Failed,
}

#[uniffi::export(async_runtime = "tokio")]
pub async fn test_latency(
    network: Arc<dyn AndroidNetwork>,
    configuration: String,
    settings: String,
) -> Result<Latency, AndroidError> {
    let config = ProxyConfiguration::from_json(&configuration).map_err(invalid)?;
    on_runtime(async move {
        let profile = anywhere_platform::TunnelProfile::from_json(None, &settings, "", &[])
            .map_err(invalid)?;
        let config = profile.settings.apply_global_allow_insecure(config);
        let tester = LatencyTester::new(profile.dialer(AndroidPlatform::new(network)));
        Ok(match tester.test(&config).await {
            LatencyResult::Success(milliseconds) => Latency::Measured { milliseconds },
            LatencyResult::Insecure => Latency::Insecure,
            LatencyResult::Failed | LatencyResult::Testing => Latency::Failed,
        })
    })
    .await
}

#[derive(uniffi::Record)]
pub struct FetchedSubscription {
    pub name: Option<String>,
    pub configurations: Vec<String>,
    pub stable_keys: HashMap<String, String>,
    pub skipped_count: u64,
    pub upload: Option<i64>,
    pub download: Option<i64>,
    pub total: Option<i64>,
    pub expire: Option<f64>,
    pub icon_light: Option<Vec<u8>>,
    pub icon_dark: Option<Vec<u8>>,
}

impl std::fmt::Debug for FetchedSubscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FetchedSubscription")
            .field("configurations", &self.configurations.len())
            .field("skipped_count", &self.skipped_count)
            .finish_non_exhaustive()
    }
}

fn fetch_failed(error: UpdateError) -> AndroidError {
    match error {
        UpdateError::Import(_) | UpdateError::InvalidUrl => invalid(error),
        error => AndroidError::Network {
            reason: error.to_string(),
        },
    }
}

#[uniffi::export(async_runtime = "tokio")]
pub async fn fetch_subscription(
    network: Arc<dyn AndroidNetwork>,
    url: String,
    settings: String,
) -> Result<FetchedSubscription, AndroidError> {
    let settings = if settings.trim().is_empty() {
        SettingsSnapshot::default()
    } else {
        SettingsSnapshot::from_json(&settings).map_err(invalid)?
    };
    on_runtime(async move {
        let client = HttpClient::new(Dialer::new(AndroidPlatform::new(network)));
        let document = anywhere_data::fetch_subscription(&client, &url, &settings)
            .await
            .map_err(fetch_failed)?;
        let configurations = document
            .configurations
            .iter()
            .map(serde_json::to_string)
            .collect::<Result<_, _>>()
            .map_err(invalid)?;
        let metadata = document.metadata;
        Ok(FetchedSubscription {
            name: document.name,
            configurations,
            stable_keys: document
                .stable_keys
                .into_iter()
                .map(|(id, key)| (id.to_string(), key))
                .collect(),
            skipped_count: document.skipped_count as u64,
            upload: metadata.upload,
            download: metadata.download,
            total: metadata.total,
            expire: metadata
                .expire
                .map(|expire| expire.time_interval_since_reference_date()),
            icon_light: metadata.icon_light,
            icon_dark: metadata.icon_dark,
        })
    })
    .await
}
