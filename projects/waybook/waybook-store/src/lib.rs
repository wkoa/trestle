//! Waybook Store: durable pure-Rust persistence traits and backends
//! (`InMemoryStore` and atomic file / append-only JSONL `FsStore`) for
//! [`waybook_runtime::RunCheckpoint`] and [`waybook_runtime::ExecutionTrace`].

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use thiserror::Error;
use uuid::Uuid;
use waybook_runtime::{ExecutionTrace, RunCheckpoint};

/// Errors produced by Waybook checkpoint and trace persistence backends.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("invalid storage identifier '{0}'")]
    InvalidIdentifier(String),
    #[error("storage I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("storage serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("internal store lock poisoned")]
    LockPoisoned,
}

/// Persistence contract for suspended [`RunCheckpoint`] state.
pub trait CheckpointStore: Send + Sync {
    fn save_checkpoint(&self, checkpoint: &RunCheckpoint) -> Result<(), StoreError>;
    fn load_checkpoint(&self, run_id: Uuid) -> Result<Option<RunCheckpoint>, StoreError>;
    fn delete_checkpoint(&self, run_id: Uuid) -> Result<bool, StoreError>;
    fn list_checkpoints(&self) -> Result<Vec<RunCheckpoint>, StoreError>;
}

/// Persistence contract for historical [`ExecutionTrace`] logs.
pub trait TraceStore: Send + Sync {
    fn append_trace(&self, trace: &ExecutionTrace) -> Result<(), StoreError>;
    fn load_traces(&self, sop_id: &str) -> Result<Vec<ExecutionTrace>, StoreError>;
}

/// Thread-safe in-memory checkpoint and trace store for unit tests and embedded apps.
#[derive(Debug, Default)]
pub struct InMemoryStore {
    checkpoints: Mutex<BTreeMap<Uuid, RunCheckpoint>>,
    traces: Mutex<BTreeMap<String, Vec<ExecutionTrace>>>,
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
/// append-only JSONL execution trace logs (`<root>/checkpoints/`, `<root>/traces/`).
#[derive(Debug, Clone)]
pub struct FsStore {
    root: PathBuf,
}

impl FsStore {
    /// Opens or initializes a filesystem store rooted at `root`.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let root = root.into();
        fs::create_dir_all(root.join("checkpoints"))?;
        fs::create_dir_all(root.join("traces"))?;
        Ok(Self { root })
    }

    /// Returns the root directory managed by this store.
    pub fn root(&self) -> &Path {
        &self.root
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

    fn trace_path(&self, sop_id: &str) -> Result<PathBuf, StoreError> {
        validate_sop_id(sop_id)?;
        Ok(self.traces_dir().join(format!("{sop_id}.jsonl")))
    }
}

impl CheckpointStore for FsStore {
    fn save_checkpoint(&self, checkpoint: &RunCheckpoint) -> Result<(), StoreError> {
        validate_sop_id(&checkpoint.sop_id)?;
        let dir = self.checkpoints_dir();
        fs::create_dir_all(&dir)?;

        let target = self.checkpoint_path(checkpoint.run_id);
        let tmp_name = format!("{}.{}.tmp", checkpoint.run_id, Uuid::new_v4());
        let tmp_path = dir.join(tmp_name);
        let payload = serde_json::to_vec_pretty(checkpoint)?;

        {
            let mut opts = OpenOptions::new();
            let mut file = opts.write(true).create_new(true).open(&tmp_path)?;
            file.write_all(&payload)?;
            file.sync_all()?;
        }

        if let Err(err) = fs::rename(&tmp_path, &target) {
            if target.exists() {
                let _ = fs::remove_file(&target);
                if let Err(retry_err) = fs::rename(&tmp_path, &target) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(StoreError::Io(retry_err));
                }
            } else {
                let _ = fs::remove_file(&tmp_path);
                return Err(StoreError::Io(err));
            }
        }
        Ok(())
    }

    fn load_checkpoint(&self, run_id: Uuid) -> Result<Option<RunCheckpoint>, StoreError> {
        let path = self.checkpoint_path(run_id);
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read(&path)?;
        let cp: RunCheckpoint = serde_json::from_slice(&raw)?;
        Ok(Some(cp))
    }

    fn delete_checkpoint(&self, run_id: Uuid) -> Result<bool, StoreError> {
        let path = self.checkpoint_path(run_id);
        if !path.exists() {
            return Ok(false);
        }
        fs::remove_file(path)?;
        Ok(true)
    }

    fn list_checkpoints(&self) -> Result<Vec<RunCheckpoint>, StoreError> {
        let dir = self.checkpoints_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut checkpoints = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let raw = fs::read(&path)?;
            let cp: RunCheckpoint = serde_json::from_slice(&raw)?;
            checkpoints.push(cp);
        }
        checkpoints.sort_by_key(|cp| cp.run_id);
        Ok(checkpoints)
    }
}

impl TraceStore for FsStore {
    fn append_trace(&self, trace: &ExecutionTrace) -> Result<(), StoreError> {
        let path = self.trace_path(&trace.sop_id)?;
        fs::create_dir_all(self.traces_dir())?;
        let mut line = serde_json::to_string(trace)?;
        line.push('\n');
        let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
        file.write_all(line.as_bytes())?;
        file.sync_all()?;
        Ok(())
    }

    fn load_traces(&self, sop_id: &str) -> Result<Vec<ExecutionTrace>, StoreError> {
        let path = self.trace_path(sop_id)?;
        if !path.exists() {
            return Ok(Vec::new());
        }
        let file = fs::File::open(&path)?;
        let reader = BufReader::new(file);
        let mut traces = Vec::new();
        for line_res in reader.lines() {
            let line = line_res?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let trace: ExecutionTrace = serde_json::from_str(trimmed)?;
            traces.push(trace);
        }
        Ok(traces)
    }
}

fn validate_sop_id(sop_id: &str) -> Result<(), StoreError> {
    let valid = !sop_id.is_empty()
        && sop_id.len() <= 128
        && !sop_id.contains("..")
        && sop_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !valid {
        return Err(StoreError::InvalidIdentifier(sop_id.to_string()));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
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
            }],
        }
    }

    #[test]
    fn in_memory_store_round_trips_checkpoints_and_traces() {
        let store = InMemoryStore::new();
        let cp = sample_checkpoint("sop-net-diag");
        store.save_checkpoint(&cp).unwrap();

        let loaded = store.load_checkpoint(cp.run_id).unwrap().unwrap();
        assert_eq!(loaded, cp);
        assert_eq!(store.list_checkpoints().unwrap().len(), 1);

        let trace = sample_trace("sop-net-diag", cp.run_id);
        store.append_trace(&trace).unwrap();
        let traces = store.load_traces("sop-net-diag").unwrap();
        assert_eq!(traces, vec![trace]);

        assert!(store.delete_checkpoint(cp.run_id).unwrap());
        assert!(store.load_checkpoint(cp.run_id).unwrap().is_none());
    }

    #[test]
    fn fs_store_persists_atomically_and_rejects_path_traversal() {
        let dir = std::env::temp_dir().join(format!("waybook-store-test-{}", Uuid::new_v4()));
        let store = FsStore::open(&dir).unwrap();

        let mut cp = sample_checkpoint("sop-fs-demo");
        store.save_checkpoint(&cp).unwrap();
        cp.next_step_index = 3;
        store.save_checkpoint(&cp).unwrap();

        let reloaded = store.load_checkpoint(cp.run_id).unwrap().unwrap();
        assert_eq!(reloaded.next_step_index, 3);
        assert_eq!(store.list_checkpoints().unwrap().len(), 1);

        let t1 = sample_trace("sop-fs-demo", cp.run_id);
        let t2 = sample_trace("sop-fs-demo", Uuid::new_v4());
        store.append_trace(&t1).unwrap();
        store.append_trace(&t2).unwrap();
        let loaded_traces = store.load_traces("sop-fs-demo").unwrap();
        assert_eq!(loaded_traces.len(), 2);
        assert_eq!(loaded_traces[0].run_id, t1.run_id);
        assert_eq!(loaded_traces[1].run_id, t2.run_id);

        let bad_id = store.load_traces("../escape");
        assert!(matches!(bad_id, Err(StoreError::InvalidIdentifier(_))));

        assert!(store.delete_checkpoint(cp.run_id).unwrap());
        assert!(!store.delete_checkpoint(cp.run_id).unwrap());

        let _ = fs::remove_dir_all(&dir);
    }
}
