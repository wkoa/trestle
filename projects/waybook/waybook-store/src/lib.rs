//! Waybook Store: durable pure-Rust persistence traits and backends
//! ([`InMemoryStore`] and crash-safe atomic [`FsStore`]) for
//! [`waybook_runtime::RunCheckpoint`] and [`waybook_runtime::ExecutionTrace`].
//!
//! # Example
//!
//! ```rust
//! use serde_json::json;
//! use uuid::Uuid;
//! use waybook_runtime::RunCheckpoint;
//! use waybook_store::{CheckpointStore, InMemoryStore};
//!
//! let store = InMemoryStore::new();
//! let cp = RunCheckpoint {
//!     run_id: Uuid::new_v4(),
//!     sop_id: "sop-dns-check".into(),
//!     sop_version: "1.0.0".into(),
//!     spec_digest: "a".repeat(64),
//!     suspended_step_id: "confirm".into(),
//!     next_step_index: 1,
//!     context: json!({}),
//!     steps: Vec::new(),
//! };
//!
//! store.save_checkpoint(&cp).expect("save");
//! // Atomic claim guarantees at most one worker resumes a suspended checkpoint.
//! let claimed = store.claim_checkpoint(cp.run_id).expect("claim");
//! assert_eq!(claimed, Some(cp.clone()));
//! assert_eq!(store.claim_checkpoint(cp.run_id).expect("second claim"), None);
//! ```

pub mod recovery;

pub use recovery::StepRecoveryStore;

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;
use waybook_runtime::{ExecutionTrace, RunCheckpoint};

const MAX_SOP_ID_LEN: usize = 64;
const LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(5);
const LOCK_TIMEOUT: Duration = Duration::from_secs(15);
const STALE_LOCK_AGE: Duration = Duration::from_secs(30);

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// Errors produced by Waybook checkpoint and trace persistence backends.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("invalid storage identifier '{0}'")]
    InvalidIdentifier(String),
    #[error("storage I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("storage serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("checkpoint id mismatch: requested '{expected}', file contained '{found}'")]
    CheckpointIdMismatch { expected: Uuid, found: Uuid },
    #[error("corrupt record in '{}' (line {}): {detail}", path.display(), format_opt_line(*line))]
    CorruptRecord {
        path: PathBuf,
        line: Option<usize>,
        detail: String,
    },
    #[error("store was opened read-only; mutating operations are forbidden")]
    ReadOnlyStore,
    #[error("timed out waiting for lockfile '{}'", path.display())]
    LockTimeout { path: PathBuf },
    #[error("internal store lock poisoned")]
    LockPoisoned,
}

fn format_opt_line(line: Option<usize>) -> String {
    match line {
        Some(n) => n.to_string(),
        None => "n/a".into(),
    }
}

/// Diagnostic describing a corrupt JSONL line skipped during lossy trace loading.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorruptTraceLine {
    pub path: PathBuf,
    pub line: usize,
    pub detail: String,
}

/// Result of [`FsStore::load_traces_lossy`], returning intact traces alongside
/// line-numbered diagnostics for any corrupted records.
#[derive(Debug, Clone, PartialEq)]
pub struct LossyTraceLoad {
    pub traces: Vec<ExecutionTrace>,
    pub skipped: Vec<CorruptTraceLine>,
}

/// Persistence contract for suspended [`RunCheckpoint`] state.
pub trait CheckpointStore: Send + Sync {
    /// Atomically persists or replaces a checkpoint.
    fn save_checkpoint(&self, checkpoint: &RunCheckpoint) -> Result<(), StoreError>;
    /// Loads a checkpoint by `run_id` without consuming it.
    fn load_checkpoint(&self, run_id: Uuid) -> Result<Option<RunCheckpoint>, StoreError>;
    /// Atomically claims and removes a pending checkpoint so concurrent resume
    /// attempts cannot double-execute post-gate side effects.
    fn claim_checkpoint(&self, run_id: Uuid) -> Result<Option<RunCheckpoint>, StoreError>;
    /// Deletes a checkpoint by `run_id`, returning `true` if one existed.
    fn delete_checkpoint(&self, run_id: Uuid) -> Result<bool, StoreError>;
    /// Lists all currently persisted pending checkpoints sorted by `run_id`.
    fn list_checkpoints(&self) -> Result<Vec<RunCheckpoint>, StoreError>;
}

/// Persistence contract for historical [`ExecutionTrace`] logs.
pub trait TraceStore: Send + Sync {
    /// Appends one completed/escalated trace atomically to the SOP's trace log.
    fn append_trace(&self, trace: &ExecutionTrace) -> Result<(), StoreError>;
    /// Loads all traces for `sop_id`, failing with [`StoreError::CorruptRecord`]
    /// if any JSONL line is malformed.
    fn load_traces(&self, sop_id: &str) -> Result<Vec<ExecutionTrace>, StoreError>;
}

/// Thread-safe in-memory checkpoint, trace, and step-recovery store for unit tests and embedded apps.
#[derive(Debug, Default)]
pub struct InMemoryStore {
    checkpoints: Mutex<BTreeMap<Uuid, RunCheckpoint>>,
    traces: Mutex<BTreeMap<String, Vec<ExecutionTrace>>>,
    pub(crate) recovery: recovery::MemoryRecovery,
}

impl InMemoryStore {
    /// Creates an empty [`InMemoryStore`].
    pub fn new() -> Self {
        Self::default()
    }
}

impl CheckpointStore for InMemoryStore {
    fn save_checkpoint(&self, checkpoint: &RunCheckpoint) -> Result<(), StoreError> {
        validate_sop_id(&checkpoint.sop_id)?;
        let mut map = self
            .checkpoints
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        map.insert(checkpoint.run_id, checkpoint.clone());
        Ok(())
    }

    fn load_checkpoint(&self, run_id: Uuid) -> Result<Option<RunCheckpoint>, StoreError> {
        let map = self
            .checkpoints
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        Ok(map.get(&run_id).cloned())
    }

    fn claim_checkpoint(&self, run_id: Uuid) -> Result<Option<RunCheckpoint>, StoreError> {
        let mut map = self
            .checkpoints
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        Ok(map.remove(&run_id))
    }

    fn delete_checkpoint(&self, run_id: Uuid) -> Result<bool, StoreError> {
        let mut map = self
            .checkpoints
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        Ok(map.remove(&run_id).is_some())
    }

    fn list_checkpoints(&self) -> Result<Vec<RunCheckpoint>, StoreError> {
        let map = self
            .checkpoints
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        Ok(map.values().cloned().collect())
    }
}

impl TraceStore for InMemoryStore {
    fn append_trace(&self, trace: &ExecutionTrace) -> Result<(), StoreError> {
        validate_sop_id(&trace.sop_id)?;
        let mut map = self.traces.lock().map_err(|_| StoreError::LockPoisoned)?;
        map.entry(trace.sop_id.clone())
            .or_default()
            .push(trace.clone());
        Ok(())
    }

    fn load_traces(&self, sop_id: &str) -> Result<Vec<ExecutionTrace>, StoreError> {
        validate_sop_id(sop_id)?;
        let map = self.traces.lock().map_err(|_| StoreError::LockPoisoned)?;
        Ok(map.get(sop_id).cloned().unwrap_or_default())
    }
}

/// Filesystem-backed durable store using atomic JSON checkpoint files and
/// lockfile-guarded append-only JSONL execution trace logs
/// (`<root>/checkpoints/`, `<root>/traces/`).
#[derive(Debug, Clone)]
pub struct FsStore {
    root: PathBuf,
    read_only: bool,
}

impl FsStore {
    /// Opens or initializes a writable filesystem store rooted at `root`.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let root = root.into();
        ensure_private_dir(&root.join("checkpoints"))?;
        ensure_private_dir(&root.join("traces"))?;
        Ok(Self {
            root,
            read_only: false,
        })
    }

    /// Opens an existing (or not-yet-created) store directory in read-only mode
    /// without creating any directories or files on disk.
    pub fn open_readonly(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            read_only: true,
        }
    }

    /// Returns `true` if this handle was opened via [`FsStore::open_readonly`].
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Returns the root directory managed by this store.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Loads intact traces for `sop_id` while collecting line-numbered
    /// diagnostics for any corrupted JSONL records instead of aborting on the
    /// first bad line.
    pub fn load_traces_lossy(&self, sop_id: &str) -> Result<LossyTraceLoad, StoreError> {
        let path = self.trace_path(sop_id)?;
        let file = match fs::File::open(&path) {
            Ok(f) => f,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(LossyTraceLoad {
                    traces: Vec::new(),
                    skipped: Vec::new(),
                });
            }
            Err(err) => return Err(StoreError::Io(err)),
        };

        let reader = BufReader::new(file);
        let mut traces = Vec::new();
        let mut skipped = Vec::new();
        for (idx, line_res) in reader.lines().enumerate() {
            let line_num = idx + 1;
            let line = line_res?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            match serde_json::from_str::<ExecutionTrace>(trimmed) {
                Ok(trace) => traces.push(trace),
                Err(err) => skipped.push(CorruptTraceLine {
                    path: path.clone(),
                    line: line_num,
                    detail: err.to_string(),
                }),
            }
        }
        Ok(LossyTraceLoad { traces, skipped })
    }

    fn ensure_writable(&self) -> Result<(), StoreError> {
        if self.read_only {
            return Err(StoreError::ReadOnlyStore);
        }
        Ok(())
    }

    fn checkpoints_dir(&self) -> PathBuf {
        self.root.join("checkpoints")
    }

    fn traces_dir(&self) -> PathBuf {
        self.root.join("traces")
    }

    fn checkpoint_path(&self, run_id: Uuid) -> PathBuf {
        self.checkpoints_dir().join(format!("{run_id}.json"))
    }

    fn checkpoint_lock_path(&self, run_id: Uuid) -> PathBuf {
        self.checkpoints_dir().join(format!("{run_id}.lock"))
    }

    fn trace_path(&self, sop_id: &str) -> Result<PathBuf, StoreError> {
        validate_sop_id(sop_id)?;
        Ok(self.traces_dir().join(format!("{sop_id}.jsonl")))
    }

    fn trace_lock_path(&self, sop_id: &str) -> Result<PathBuf, StoreError> {
        validate_sop_id(sop_id)?;
        Ok(self.traces_dir().join(format!("{sop_id}.lock")))
    }
}

impl CheckpointStore for FsStore {
    fn save_checkpoint(&self, checkpoint: &RunCheckpoint) -> Result<(), StoreError> {
        self.ensure_writable()?;
        validate_sop_id(&checkpoint.sop_id)?;
        let dir = self.checkpoints_dir();
        ensure_private_dir(&dir)?;

        let _lock = FileLockGuard::acquire(self.checkpoint_lock_path(checkpoint.run_id))?;
        let target = self.checkpoint_path(checkpoint.run_id);
        let tmp_name = format!("{}.{}.tmp", checkpoint.run_id, Uuid::new_v4());
        let tmp_path = dir.join(tmp_name);
        let payload = serde_json::to_vec_pretty(checkpoint)?;

        let mut tmp_guard = CleanupGuard::new(tmp_path.clone());
        {
            let mut file = open_private_new(&tmp_path)?;
            file.write_all(&payload)?;
            file.sync_all()?;
        }

        atomic_replace_file(&tmp_path, &target)?;
        tmp_guard.disarm();
        sync_directory(&dir)?;
        Ok(())
    }

    fn load_checkpoint(&self, run_id: Uuid) -> Result<Option<RunCheckpoint>, StoreError> {
        let path = self.checkpoint_path(run_id);
        let raw = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(StoreError::Io(err)),
        };
        let cp = parse_checkpoint_bytes(&path, &raw)?;
        if cp.run_id != run_id {
            return Err(StoreError::CheckpointIdMismatch {
                expected: run_id,
                found: cp.run_id,
            });
        }
        Ok(Some(cp))
    }

    fn claim_checkpoint(&self, run_id: Uuid) -> Result<Option<RunCheckpoint>, StoreError> {
        self.ensure_writable()?;
        let dir = self.checkpoints_dir();
        if !dir.exists() {
            return Ok(None);
        }
        let _lock = FileLockGuard::acquire(self.checkpoint_lock_path(run_id))?;
        let path = self.checkpoint_path(run_id);
        let raw = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(StoreError::Io(err)),
        };
        let cp = parse_checkpoint_bytes(&path, &raw)?;
        if cp.run_id != run_id {
            return Err(StoreError::CheckpointIdMismatch {
                expected: run_id,
                found: cp.run_id,
            });
        }
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(StoreError::Io(err)),
        }
        sync_directory(&dir)?;
        Ok(Some(cp))
    }

    fn delete_checkpoint(&self, run_id: Uuid) -> Result<bool, StoreError> {
        self.ensure_writable()?;
        let dir = self.checkpoints_dir();
        if !dir.exists() {
            return Ok(false);
        }
        let _lock = FileLockGuard::acquire(self.checkpoint_lock_path(run_id))?;
        let path = self.checkpoint_path(run_id);
        match fs::remove_file(&path) {
            Ok(()) => {
                sync_directory(&dir)?;
                Ok(true)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(StoreError::Io(err)),
        }
    }

    fn list_checkpoints(&self) -> Result<Vec<RunCheckpoint>, StoreError> {
        let dir = self.checkpoints_dir();
        let entries = match fs::read_dir(&dir) {
            Ok(iter) => iter,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(StoreError::Io(err)),
        };

        let mut checkpoints = Vec::new();
        for entry_res in entries {
            let entry = entry_res?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let raw = match fs::read(&path) {
                Ok(bytes) => bytes,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(StoreError::Io(err)),
            };
            let cp = parse_checkpoint_bytes(&path, &raw)?;
            if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                if let Ok(file_uuid) = Uuid::parse_str(stem) {
                    if cp.run_id != file_uuid {
                        return Err(StoreError::CheckpointIdMismatch {
                            expected: file_uuid,
                            found: cp.run_id,
                        });
                    }
                }
            }
            checkpoints.push(cp);
        }
        checkpoints.sort_by_key(|cp| cp.run_id);
        Ok(checkpoints)
    }
}

impl TraceStore for FsStore {
    fn append_trace(&self, trace: &ExecutionTrace) -> Result<(), StoreError> {
        self.ensure_writable()?;
        let path = self.trace_path(&trace.sop_id)?;
        let lock_path = self.trace_lock_path(&trace.sop_id)?;
        let traces_dir = self.traces_dir();
        ensure_private_dir(&traces_dir)?;

        let mut line = serde_json::to_string(trace)?;
        line.push('\n');

        let _lock = FileLockGuard::acquire(lock_path)?;
        let mut file = open_private_append(&path)?;
        file.write_all(line.as_bytes())?;
        file.sync_all()?;
        Ok(())
    }

    fn load_traces(&self, sop_id: &str) -> Result<Vec<ExecutionTrace>, StoreError> {
        let path = self.trace_path(sop_id)?;
        let file = match fs::File::open(&path) {
            Ok(f) => f,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(StoreError::Io(err)),
        };

        let reader = BufReader::new(file);
        let mut traces = Vec::new();
        for (idx, line_res) in reader.lines().enumerate() {
            let line_num = idx + 1;
            let line = line_res?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let trace: ExecutionTrace =
                serde_json::from_str(trimmed).map_err(|err| StoreError::CorruptRecord {
                    path: path.clone(),
                    line: Some(line_num),
                    detail: err.to_string(),
                })?;
            traces.push(trace);
        }
        Ok(traces)
    }
}

/// Validates a canonical lowercase SOP identifier safe for cross-platform
/// filesystem storage (`[a-z0-9][a-z0-9_-]{0,63}`, excluding Windows device names).
pub fn validate_sop_id(sop_id: &str) -> Result<(), StoreError> {
    let bytes = sop_id.as_bytes();
    let valid_chars = !bytes.is_empty()
        && bytes.len() <= MAX_SOP_ID_LEN
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if !valid_chars || WINDOWS_RESERVED_NAMES.contains(&sop_id) {
        return Err(StoreError::InvalidIdentifier(sop_id.to_string()));
    }
    Ok(())
}

fn parse_checkpoint_bytes(path: &Path, raw: &[u8]) -> Result<RunCheckpoint, StoreError> {
    serde_json::from_slice(raw).map_err(|err| StoreError::CorruptRecord {
        path: path.to_path_buf(),
        line: None,
        detail: err.to_string(),
    })
}

fn ensure_private_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        builder.mode(0o700);
    }
    builder.create(path)
}

fn open_private_new(path: &Path) -> io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
    }
    opts.open(path)
}

fn open_private_append(path: &Path) -> io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
    }
    opts.open(path)
}

#[cfg(unix)]
fn atomic_replace_file(tmp_path: &Path, target: &Path) -> io::Result<()> {
    fs::rename(tmp_path, target)
}

#[cfg(not(unix))]
fn atomic_replace_file(tmp_path: &Path, target: &Path) -> io::Result<()> {
    match fs::rename(tmp_path, target) {
        Ok(()) => Ok(()),
        Err(first_err) => {
            // Avoid blind delete-before-rename data loss: move existing target to a
            // unique backup path, rename tmp -> target, then remove backup (or
            // restore backup on failure).
            let backup_name = format!(
                "{}.{}.bak",
                target
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("checkpoint"),
                Uuid::new_v4()
            );
            let backup_path = target.with_file_name(backup_name);
            if fs::rename(target, &backup_path).is_err() {
                return Err(first_err);
            }
            match fs::rename(tmp_path, target) {
                Ok(()) => {
                    let _ = fs::remove_file(&backup_path);
                    Ok(())
                }
                Err(replace_err) => {
                    let _ = fs::rename(&backup_path, target);
                    Err(replace_err)
                }
            }
        }
    }
}

#[cfg(unix)]
fn sync_directory(dir: &Path) -> io::Result<()> {
    let handle = fs::File::open(dir)?;
    handle.sync_all()
}

#[cfg(not(unix))]
fn sync_directory(_dir: &Path) -> io::Result<()> {
    Ok(())
}

struct CleanupGuard {
    path: Option<PathBuf>,
}

impl CleanupGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

struct FileLockGuard {
    path: PathBuf,
}

impl FileLockGuard {
    fn acquire(path: PathBuf) -> Result<Self, StoreError> {
        let deadline = Instant::now() + LOCK_TIMEOUT;
        loop {
            match open_private_new(&path) {
                Ok(mut file) => {
                    let _ = writeln!(file, "pid={}", std::process::id());
                    drop(file);
                    return Ok(Self { path });
                }
                Err(err) if is_lock_contention(&err) => {
                    if is_stale_lock(&path) {
                        let _ = fs::remove_file(&path);
                        continue;
                    }
                    if Instant::now() >= deadline {
                        return Err(StoreError::LockTimeout { path });
                    }
                    thread::sleep(LOCK_RETRY_INTERVAL);
                }
                Err(err) => return Err(StoreError::Io(err)),
            }
        }
    }
}

fn is_lock_contention(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::AlreadyExists
        || (cfg!(windows) && err.kind() == io::ErrorKind::PermissionDenied)
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            // Rename away from the lockfile name first so NTFS delete-pending
            // state does not stall the next contender's `create_new` call.
            let tombstone = self.path.with_extension(format!("{}.del", Uuid::new_v4()));
            if fs::rename(&self.path, &tombstone).is_ok() {
                let _ = fs::remove_file(&tombstone);
                return;
            }
        }
        let _ = fs::remove_file(&self.path);
    }
}

fn is_stale_lock(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    let Ok(modified) = meta.modified() else {
        return false;
    };
    SystemTime::now()
        .duration_since(modified)
        .map(|age| age >= STALE_LOCK_AGE)
        .unwrap_or(false)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Arc;

    use chrono::Utc;
    use serde_json::json;
    use waybook_runtime::{RunState, StepOutcome, StepTrace};
    use waybook_spec::StepKind;

    use super::*;

    fn sample_checkpoint(sop_id: &str) -> RunCheckpoint {
        RunCheckpoint {
            run_id: Uuid::new_v4(),
            sop_id: sop_id.into(),
            sop_version: "1.0.0".into(),
            spec_digest: "a".repeat(64),
            suspended_step_id: "confirm".into(),
            next_step_index: 2,
            context: json!({ "target": "198.51.100.0/24" }),
            steps: Vec::new(),
        }
    }

    fn sample_trace(sop_id: &str, run_id: Uuid) -> ExecutionTrace {
        ExecutionTrace {
            run_id,
            sop_id: sop_id.into(),
            sop_version: "1.0.0".into(),
            state: RunState::Completed,
            steps: vec![StepTrace {
                step_id: "check".into(),
                kind: StepKind::Deterministic,
                tool: Some("local.net.inspect".into()),
                started_at: Utc::now(),
                finished_at: Utc::now(),
                outcome: StepOutcome::Succeeded,
                output: json!({ "ok": true }),
                human_intervened: false,
                intervention_note: None,
                audit_seq: None,
                audit_hash: None,
                consent_nonce: None,
            }],
        }
    }

    #[test]
    fn in_memory_store_round_trips_and_atomically_claims() {
        let store = InMemoryStore::new();
        let cp = sample_checkpoint("sop-net-diag");
        store.save_checkpoint(&cp).unwrap();

        let loaded = store.load_checkpoint(cp.run_id).unwrap().unwrap();
        assert_eq!(loaded, cp);
        assert_eq!(store.list_checkpoints().unwrap().len(), 1);

        let claimed = store.claim_checkpoint(cp.run_id).unwrap();
        assert_eq!(claimed, Some(cp.clone()));
        assert_eq!(store.claim_checkpoint(cp.run_id).unwrap(), None);

        let trace = sample_trace("sop-net-diag", cp.run_id);
        store.append_trace(&trace).unwrap();
        assert_eq!(store.load_traces("sop-net-diag").unwrap(), vec![trace]);
    }

    #[test]
    fn fs_store_readonly_does_not_create_dirs_and_forbids_writes() {
        let dir = std::env::temp_dir().join(format!("waybook-ro-test-{}", Uuid::new_v4()));
        let ro = FsStore::open_readonly(&dir);
        assert!(ro.is_read_only());
        assert!(ro.list_checkpoints().unwrap().is_empty());
        assert!(ro.load_traces("sop-demo").unwrap().is_empty());
        assert!(ro.load_checkpoint(Uuid::new_v4()).unwrap().is_none());
        assert!(!dir.exists());

        let cp = sample_checkpoint("sop-demo");
        assert!(matches!(
            ro.save_checkpoint(&cp),
            Err(StoreError::ReadOnlyStore)
        ));
        assert!(matches!(
            ro.claim_checkpoint(cp.run_id),
            Err(StoreError::ReadOnlyStore)
        ));
        assert!(matches!(
            ro.append_trace(&sample_trace("sop-demo", cp.run_id)),
            Err(StoreError::ReadOnlyStore)
        ));
        assert!(!dir.exists());
    }

    #[test]
    fn fs_reopen_distinguishes_suspension_from_a_consumed_claim() -> Result<(), StoreError> {
        let dir = std::env::temp_dir().join(format!("waybook-reopen-{}", Uuid::new_v4()));
        let cp = sample_checkpoint("sop-reopen");
        FsStore::open(&dir)?.save_checkpoint(&cp)?;

        // Simulate a fresh worker, then lose its claimed value before recording an outcome.
        {
            let worker = FsStore::open(&dir)?;
            assert_eq!(worker.load_checkpoint(cp.run_id)?.as_ref(), Some(&cp));
            assert_eq!(worker.claim_checkpoint(cp.run_id)?.as_ref(), Some(&cp));
        }

        // A consumed checkpoint is neither a lease nor proof that an effect succeeded.
        let observer = FsStore::open(&dir)?;
        assert!(observer.load_checkpoint(cp.run_id)?.is_none());
        assert!(observer.claim_checkpoint(cp.run_id)?.is_none());
        assert!(observer.list_checkpoints()?.is_empty());
        assert!(observer.load_traces(&cp.sop_id)?.is_empty());
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn fs_store_atomic_claim_prevents_concurrent_double_resume() {
        let dir = std::env::temp_dir().join(format!("waybook-claim-test-{}", Uuid::new_v4()));
        let store = Arc::new(FsStore::open(&dir).unwrap());
        let cp = sample_checkpoint("sop-concurrent-claim");
        store.save_checkpoint(&cp).unwrap();

        let mut handles = Vec::new();
        for _ in 0..8 {
            let s = Arc::clone(&store);
            let id = cp.run_id;
            handles.push(thread::spawn(move || s.claim_checkpoint(id).unwrap()));
        }

        let winners: Vec<_> = handles
            .into_iter()
            .filter_map(|h| h.join().unwrap())
            .collect();
        assert_eq!(winners.len(), 1);
        assert_eq!(winners[0].run_id, cp.run_id);
        assert!(store.list_checkpoints().unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fs_store_concurrent_append_trace_produces_valid_jsonl() {
        let dir = std::env::temp_dir().join(format!("waybook-trace-lock-{}", Uuid::new_v4()));
        let store = Arc::new(FsStore::open(&dir).unwrap());

        let mut handles = Vec::new();
        for _ in 0..8 {
            let s = Arc::clone(&store);
            handles.push(thread::spawn(move || {
                for _ in 0..5 {
                    let trace = sample_trace("sop-locked-log", Uuid::new_v4());
                    s.append_trace(&trace).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        let loaded = store.load_traces("sop-locked-log").unwrap();
        assert_eq!(loaded.len(), 40);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fs_store_detects_mismatched_run_id_and_corrupt_trace_lines() {
        let dir = std::env::temp_dir().join(format!("waybook-corrupt-test-{}", Uuid::new_v4()));
        let store = FsStore::open(&dir).unwrap();

        // Write checkpoint under wrong filename UUID.
        let cp = sample_checkpoint("sop-mismatch");
        let wrong_id = Uuid::new_v4();
        let wrong_path = dir.join("checkpoints").join(format!("{wrong_id}.json"));
        fs::write(&wrong_path, serde_json::to_vec(&cp).unwrap()).unwrap();
        let err = store.load_checkpoint(wrong_id).unwrap_err();
        assert!(matches!(
            err,
            StoreError::CheckpointIdMismatch { expected, found }
                if expected == wrong_id && found == cp.run_id
        ));

        // Write 1 valid trace, 1 corrupt line, 1 valid trace.
        let t1 = sample_trace("sop-corrupt", Uuid::new_v4());
        let t2 = sample_trace("sop-corrupt", Uuid::new_v4());
        store.append_trace(&t1).unwrap();
        let trace_file = dir.join("traces").join("sop-corrupt.jsonl");
        let mut f = OpenOptions::new().append(true).open(&trace_file).unwrap();
        writeln!(f, "{{truncated json").unwrap();
        drop(f);
        store.append_trace(&t2).unwrap();

        let err = store.load_traces("sop-corrupt").unwrap_err();
        assert!(matches!(
            err,
            StoreError::CorruptRecord { line: Some(2), .. }
        ));

        let lossy = store.load_traces_lossy("sop-corrupt").unwrap();
        assert_eq!(lossy.traces.len(), 2);
        assert_eq!(lossy.skipped.len(), 1);
        assert_eq!(lossy.skipped[0].line, 2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_invalid_and_reserved_sop_ids() {
        for bad in [
            "",
            ".",
            "..",
            "../escape",
            "sop.dot",
            ".hidden",
            "SOP-Upper",
            "-leading",
            "con",
            "nul",
            "prn",
            "com1",
            "lpt1",
        ] {
            assert!(
                matches!(validate_sop_id(bad), Err(StoreError::InvalidIdentifier(_))),
                "expected invalid sop_id: '{bad}'"
            );
        }
        assert!(validate_sop_id("sop-network-split-diagnose").is_ok());
        assert!(validate_sop_id("sop_v2_01").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn unix_checkpoint_file_has_0600_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("waybook-perm-test-{}", Uuid::new_v4()));
        let store = FsStore::open(&dir).unwrap();
        let cp = sample_checkpoint("sop-perms");
        store.save_checkpoint(&cp).unwrap();

        let path = dir.join("checkpoints").join(format!("{}.json", cp.run_id));
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fs_store_ignores_non_json_auxiliary_files_when_listing() {
        let dir = std::env::temp_dir().join(format!("waybook-list-aux-{}", Uuid::new_v4()));
        let store = FsStore::open(&dir).unwrap();
        let cp = sample_checkpoint("sop-aux");
        store.save_checkpoint(&cp).unwrap();

        let cp_dir = dir.join("checkpoints");
        fs::write(cp_dir.join("stale.tmp"), b"{broken").unwrap();
        fs::write(cp_dir.join("inprogress.claimed"), b"{broken").unwrap();
        fs::write(cp_dir.join("backup.bak"), b"{broken").unwrap();

        let listed = store.list_checkpoints().unwrap();
        assert_eq!(listed, vec![cp]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fs_store_delete_missing_and_overwrite_update_cleanly() {
        let dir = std::env::temp_dir().join(format!("waybook-del-upd-{}", Uuid::new_v4()));
        let store = FsStore::open(&dir).unwrap();
        assert!(!store.delete_checkpoint(Uuid::new_v4()).unwrap());

        let mut cp = sample_checkpoint("sop-overwrite");
        store.save_checkpoint(&cp).unwrap();
        cp.next_step_index = 4;
        cp.suspended_step_id = "second_gate".into();
        store.save_checkpoint(&cp).unwrap();

        let reloaded = store.load_checkpoint(cp.run_id).unwrap().unwrap();
        assert_eq!(reloaded.next_step_index, 4);
        assert_eq!(reloaded.suspended_step_id, "second_gate");
        assert!(store.delete_checkpoint(cp.run_id).unwrap());
        assert!(!store.delete_checkpoint(cp.run_id).unwrap());

        let _ = fs::remove_dir_all(&dir);
    }
}
