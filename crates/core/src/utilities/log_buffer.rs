use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use super::log_scope::LogScope;
use super::traced_error::{Error, Frame};

const RETENTION: Duration = Duration::from_secs(300);
const MAX_ENTRIES: usize = 200;

static SINK: Mutex<Option<LogBuffer>> = Mutex::new(None);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LogLevel {
    Info,
    Warning,
    Error,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    pub timestamp: SystemTime,
    pub level: LogLevel,
    pub scope: LogScope,
    pub subject: Option<String>,
    pub message: String,
    pub cause: Option<String>,
    pub layer: Option<LogScope>,
    pub trace: Vec<Frame>,
    pub request: Option<u64>,
    /// How many entries this one stands for.
    pub count: usize,
}

impl LogEntry {
    pub fn new(level: LogLevel, scope: LogScope, message: impl Into<String>) -> Self {
        Self {
            timestamp: SystemTime::now(),
            level,
            scope,
            subject: None,
            message: message.into(),
            cause: None,
            layer: None,
            trace: Vec::new(),
            request: None,
            count: 1,
        }
    }

    pub fn failure(
        scope: LogScope,
        message: impl Into<String>,
        subject: Option<String>,
        error: &Error,
        request: Option<u64>,
    ) -> Option<Self> {
        let root = error.root();
        root.is_logged().then(|| Self {
            subject,
            cause: Some(root.concise_description()),
            layer: Some(root.scope()),
            trace: error.frames().to_vec(),
            request,
            ..Self::new(LogLevel::Error, scope, message)
        })
    }

    pub fn headline(&self) -> &str {
        self.cause.as_deref().unwrap_or(&self.message)
    }

    pub fn report(&self) -> String {
        let Some(cause) = &self.cause else {
            let text = Frame {
                layer: LogScope::new(""),
                operation: self.message.clone(),
                subject: self.subject.clone(),
            }
            .description();
            return format!("{}: {text}", self.scope.raw_value());
        };
        let origin = Frame {
            layer: self.scope.clone(),
            operation: self.message.clone(),
            subject: self.subject.clone(),
        };
        let root = match &self.layer {
            Some(layer) => format!("{}: {cause}", layer.raw_value()),
            None => cause.clone(),
        };
        std::iter::once(root)
            .chain(
                self.trace
                    .iter()
                    .chain(std::iter::once(&origin))
                    .map(|frame| format!("    at {}", frame.description())),
            )
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn repeats(&self, other: &Self) -> bool {
        self.level == other.level
            && self.scope == other.scope
            && self.subject == other.subject
            && self.message == other.message
            && self.cause == other.cause
            && self.layer == other.layer
            && self.trace == other.trace
    }
}

#[derive(Clone, Debug, Default)]
pub struct LogBuffer(Arc<Mutex<VecDeque<LogEntry>>>);

impl LogBuffer {
    fn lock(&self) -> MutexGuard<'_, VecDeque<LogEntry>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn append(&self, mut entry: LogEntry) {
        let mut entries = self.lock();
        if let Some(index) = entries.iter().rposition(|logged| logged.repeats(&entry))
            && let Some(repeated) = entries.remove(index)
        {
            entry.count += repeated.count;
        }
        entries.push_back(entry);
        compact(&mut entries);
    }

    pub fn entries(&self) -> Vec<LogEntry> {
        let mut entries = self.lock();
        compact(&mut entries);
        entries.iter().cloned().collect()
    }

    /// Removes and returns the entries.
    pub fn drain(&self) -> Vec<LogEntry> {
        self.lock().drain(..).collect()
    }

    pub fn clear(&self) {
        self.lock().clear();
    }

    pub fn install_as_sink(&self) {
        *sink() = Some(self.clone());
    }

    pub fn remove_as_sink(&self) {
        let mut sink = sink();
        if sink
            .as_ref()
            .is_some_and(|installed| Arc::ptr_eq(&installed.0, &self.0))
        {
            *sink = None;
        }
    }
}

fn sink() -> MutexGuard<'static, Option<LogBuffer>> {
    SINK.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn log(entry: LogEntry) {
    let installed = sink().clone();
    if let Some(buffer) = installed {
        buffer.append(entry);
    }
}

pub fn warning(scope: LogScope, message: impl Into<String>, subject: Option<String>) {
    log(LogEntry {
        subject,
        ..LogEntry::new(LogLevel::Warning, scope, message)
    });
}

pub fn report(scope: LogScope, message: impl Into<String>, subject: Option<String>, error: &Error) {
    if let Some(entry) = LogEntry::failure(scope, message, subject, error, None) {
        log(entry);
    }
}

fn compact(entries: &mut VecDeque<LogEntry>) {
    let now = SystemTime::now();
    entries.retain(|entry| {
        now.duration_since(entry.timestamp)
            .is_ok_and(|age| age <= RETENTION)
            || entry.timestamp > now
    });
    while entries.len() > MAX_ENTRIES {
        entries.pop_front();
    }
}
