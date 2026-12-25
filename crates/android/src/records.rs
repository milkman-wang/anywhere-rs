use std::time::{Duration, UNIX_EPOCH};

use anywhere_core::utilities::log_buffer::{LogEntry, LogLevel as Level};
use anywhere_core::utilities::traced_error::Frame;
use anywhere_engine::{FlowReport, FlowState as State, Protocol};

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FlowProtocol {
    Tcp,
    Udp,
    Dns,
    Http,
    Tls,
    Quic,
    Stun,
}

impl From<Protocol> for FlowProtocol {
    fn from(protocol: Protocol) -> Self {
        match protocol {
            Protocol::Tcp => Self::Tcp,
            Protocol::Udp => Self::Udp,
            Protocol::Dns => Self::Dns,
            Protocol::Http => Self::Http,
            Protocol::Tls => Self::Tls,
            Protocol::Quic => Self::Quic,
            Protocol::Stun => Self::Stun,
            Protocol::BitTorrent => Self::Tcp,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FlowState {
    Connecting,
    Established,
    Closed,
    Rejected,
    Unreachable,
    DialTimeout,
    IdleTimeout,
    RelayError,
    ResourceLimit,
    Cancelled,
}

impl From<State> for FlowState {
    fn from(state: State) -> Self {
        match state {
            State::Connecting => Self::Connecting,
            State::Established => Self::Established,
            State::Closed => Self::Closed,
            State::Rejected => Self::Rejected,
            State::Unreachable => Self::Unreachable,
            State::DialTimeout => Self::DialTimeout,
            State::IdleTimeout => Self::IdleTimeout,
            State::RelayError => Self::RelayError,
            State::ResourceLimit => Self::ResourceLimit,
            State::Cancelled => Self::Cancelled,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FlowRecord {
    pub id: u64,
    pub protocol: FlowProtocol,
    pub source: String,
    pub destination: String,
    pub domain: Option<String>,
    pub route: String,
    pub rule_set_name: Option<String>,
    pub state: FlowState,
    pub started_at_ms: u64,
    pub elapsed_ms: u64,
    pub idle_ms: u64,
    pub connect_ms: Option<u64>,
    pub first_reply_ms: Option<u64>,
    pub uploaded_bytes: u64,
    pub downloaded_bytes: u64,
    pub replies: u64,
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

impl From<FlowReport> for FlowRecord {
    fn from(report: FlowReport) -> Self {
        Self {
            id: report.id,
            protocol: report.protocol.into(),
            source: report.flow.source.to_string(),
            destination: report.flow.destination.to_string(),
            domain: report.domain,
            route: report.route.storage_key(),
            rule_set_name: report.rule_set.map(|name| name.to_string()),
            state: report.state.into(),
            started_at_ms: millis(report.started_at),
            elapsed_ms: millis(report.elapsed),
            idle_ms: millis(report.idle),
            connect_ms: report.connect_time.map(millis),
            first_reply_ms: report.first_reply.map(millis),
            uploaded_bytes: report.uploaded_bytes,
            downloaded_bytes: report.downloaded_bytes,
            replies: report.replies,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum LogLevel {
    Info,
    Warning,
    Error,
}

impl From<Level> for LogLevel {
    fn from(level: Level) -> Self {
        match level {
            Level::Info => Self::Info,
            Level::Warning => Self::Warning,
            Level::Error => Self::Error,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct LogFrame {
    pub layer: String,
    pub operation: String,
    pub subject: Option<String>,
}

impl From<&Frame> for LogFrame {
    fn from(frame: &Frame) -> Self {
        Self {
            layer: frame.layer.raw_value().to_owned(),
            operation: frame.operation.clone(),
            subject: frame.subject.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct LogRecord {
    pub timestamp_ms: u64,
    pub level: LogLevel,
    pub scope: String,
    pub subject: Option<String>,
    pub message: String,
    pub cause: Option<String>,
    pub layer: Option<String>,
    pub trace: Vec<LogFrame>,
    pub request_id: Option<u64>,
    pub headline: String,
    pub report: String,
}

impl From<LogEntry> for LogRecord {
    fn from(entry: LogEntry) -> Self {
        Self {
            timestamp_ms: entry.timestamp.duration_since(UNIX_EPOCH).map_or(0, millis),
            level: entry.level.into(),
            headline: entry.headline().to_owned(),
            report: entry.report(),
            scope: entry.scope.raw_value().to_owned(),
            subject: entry.subject,
            message: entry.message,
            cause: entry.cause,
            layer: entry.layer.map(|layer| layer.raw_value().to_owned()),
            trace: entry.trace.iter().map(LogFrame::from).collect(),
            request_id: entry.request,
        }
    }
}
