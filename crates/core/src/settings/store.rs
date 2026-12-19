use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, PoisonError, Weak};

use serde::{Serialize, de::DeserializeOwned};
use tokio::sync::watch;

use super::{SettingsSnapshot, TunnelSettings};
use crate::utilities::uuid::Uuid;

pub trait Snapshot: Clone + Default + PartialEq + Serialize + DeserializeOwned {
    fn decode(text: &str) -> serde_json::Result<Self> {
        serde_json::from_str(text)
    }

    fn validate(&self) -> io::Result<()> {
        Ok(())
    }
}

impl Snapshot for SettingsSnapshot {
    fn decode(text: &str) -> serde_json::Result<Self> {
        Self::from_json(text)
    }
}

impl Snapshot for TunnelSettings {
    fn decode(text: &str) -> serde_json::Result<Self> {
        Self::from_json(text)
    }
}

type LockFile = fn(&Path) -> io::Result<File>;
pub type SettingsStore = SnapshotStore<SettingsSnapshot>;

#[derive(Clone, Debug)]
pub struct SnapshotStore<T> {
    path: Option<PathBuf>,
    lock_file: Option<LockFile>,
    writer: Arc<Mutex<()>>,
    snapshots: watch::Sender<Arc<T>>,
}

fn writer_for(path: &Path) -> Arc<Mutex<()>> {
    type Writers = HashMap<PathBuf, Weak<Mutex<()>>>;
    static WRITERS: LazyLock<Mutex<Writers>> = LazyLock::new(Mutex::default);
    let mut writers = WRITERS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(writer) = writers.get(path).and_then(Weak::upgrade) {
        return writer;
    }
    writers.retain(|_, writer| writer.strong_count() != 0);
    let writer = Arc::new(Mutex::new(()));
    writers.insert(path.to_owned(), Arc::downgrade(&writer));
    writer
}

impl<T: Snapshot> SnapshotStore<T> {
    pub fn memory(initial: T) -> Self {
        Self {
            path: None,
            lock_file: None,
            writer: Arc::default(),
            snapshots: watch::channel(Arc::new(initial)).0,
        }
    }

    pub fn open(path: impl Into<PathBuf>) -> io::Result<Self> {
        let path = std::path::absolute(path.into())?;
        let initial = read_snapshot(&path)?;
        Ok(Self {
            writer: writer_for(&path),
            path: Some(path),
            lock_file: None,
            snapshots: watch::channel(Arc::new(initial)).0,
        })
    }

    pub fn open_with_lock(path: impl Into<PathBuf>, lock_file: LockFile) -> io::Result<Self> {
        Ok(Self {
            lock_file: Some(lock_file),
            ..Self::open(path)?
        })
    }

    pub fn snapshot(&self) -> Arc<T> {
        self.snapshots.borrow().clone()
    }

    pub fn subscribe(&self) -> watch::Receiver<Arc<T>> {
        self.snapshots.subscribe()
    }

    pub fn reload(&self) -> io::Result<bool> {
        let Some(path) = &self.path else {
            return Ok(false);
        };
        let _writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(self.publish(read_snapshot(path)?))
    }

    pub fn replace(&self, snapshot: T) -> io::Result<()> {
        self.update(|current| *current = snapshot)
    }

    pub fn update<R>(&self, apply: impl FnOnce(&mut T) -> R) -> io::Result<R> {
        self.try_update(|next| Ok(apply(next)))
    }

    pub fn try_update<R, E: From<io::Error>>(
        &self,
        apply: impl FnOnce(&mut T) -> Result<R, E>,
    ) -> Result<R, E> {
        let _writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let _file = match (&self.path, self.lock_file) {
            (Some(path), Some(lock)) => Some(lock(path)?),
            _ => None,
        };
        let mut next = match &self.path {
            Some(path) => read_snapshot(path)?,
            None => (*self.snapshot()).clone(),
        };
        let result = apply(&mut next)?;
        next.validate()?;
        if let Some(path) = &self.path {
            let bytes = serde_json::to_vec(&next).map_err(io::Error::other)?;
            write_atomic(path, &bytes)?;
        }
        self.publish(next);
        Ok(result)
    }

    fn publish(&self, next: T) -> bool {
        if *self.snapshots.borrow().as_ref() == next {
            return false;
        }
        self.snapshots.send_replace(Arc::new(next));
        true
    }
}

fn read_snapshot<T: Snapshot>(path: &Path) -> io::Result<T> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(T::default()),
        Err(error) => return Err(error),
    };
    let snapshot =
        T::decode(&text).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    snapshot.validate()?;
    Ok(snapshot)
}

pub fn owner_only(options: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(options, 0o600);
    options
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(".{}.tmp", Uuid::random()));
    let mut file = owner_only(OpenOptions::new().write(true).create_new(true)).open(&temporary)?;
    let result = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&temporary, path));
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    } else if let Ok(directory) = File::open(parent) {
        let _ = directory.sync_all();
    }
    result
}
