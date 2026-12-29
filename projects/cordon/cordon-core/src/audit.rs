//! Tamper-evident SHA-256 hash-chained audit trail with pluggable [`AuditSink`]
//! abstraction and JSONL export/verification.

use std::collections::VecDeque;
use std::fmt;
use std::sync::Mutex;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::canonical::canonical_json_bytes;
use crate::error::CordonError;
use crate::identity::{format_actor_label, RiskTier};

/// Domain separator committed into every [`AuditEntry::compute_hash`] calculation.
pub const AUDIT_HASH_DOMAIN: &str = "cordon-audit-v1";

/// Genesis previous-hash anchor (64 ASCII zero hex characters) used for sequence 1.
pub const AUDIT_GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Outcome recorded in the tamper-evident audit log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    /// Action passed policy/consent checks and executed successfully.
    Allowed,
    /// Action requires human approval; a consent challenge was issued.
    ConsentRequired,
    /// Action or approval was denied (for example, L3, missing scopes, unknown action, bad consent).
    Denied {
        /// Human-readable denial reason.
        reason: String,
    },
    /// Action passed authorization but the handler returned an execution error.
    Failed {
        /// Handler error string.
        error: String,
    },
}

/// Unchained event payload submitted to [`AuditSink::append`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    /// Structured originating principal identifier (hashed separately from `agent_id`).
    pub principal_id: String,
    /// Structured optional delegated agent identifier (hashed separately from `principal_id`).
    pub agent_id: Option<String>,
    /// Target action name.
    pub action: String,
    /// Action risk tier, or `None` when auditing an unregistered action probe.
    pub risk_tier: Option<RiskTier>,
    /// Canonical SHA-256 digest of the action parameters.
    pub params_digest: String,
    /// Nonce of the [`crate::ConsentTicket`] presented, if any.
    pub consent_nonce: Option<Uuid>,
    /// Authorization or execution outcome.
    pub outcome: AuditOutcome,
}

/// Single hash-chained audit record.
///
/// Both structured identity fields (`principal_id` and `agent_id`) are stored and hashed
/// independently so a principal containing `@via:` can never spoof a delegated agent record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Monotonically increasing 1-based sequence number.
    pub seq: u64,
    /// UTC timestamp when this entry was appended.
    pub timestamp: DateTime<Utc>,
    /// Human-readable actor display label (`principal` or `principal@via:agent`).
    pub actor: String,
    /// Structured principal identifier.
    pub principal_id: String,
    /// Structured optional agent identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    /// Action name that was invoked or probed.
    pub action: String,
    /// Declared risk tier of the action, or `None` for unregistered action probes.
    pub risk_tier: Option<RiskTier>,
    /// Hex-encoded SHA-256 digest of the canonicalized parameters.
    pub params_digest: String,
    /// Single-use consent ticket nonce, if a consent ticket was evaluated.
    pub consent_nonce: Option<Uuid>,
    /// Recorded outcome.
    pub outcome: AuditOutcome,
    /// `entry_hash` of the preceding record (or [`AUDIT_GENESIS_HASH`] for `seq == 1`).
    pub prev_hash: String,
    /// Domain-separated SHA-256 hash committing all fields above.
    pub entry_hash: String,
}

impl AuditEntry {
    /// Recomputes the domain-separated SHA-256 hash (`"cordon-audit-v1"`) for this entry.
    ///
    /// Uses [`canonical_json_bytes`] over deterministically sorted keys so the hash is
    /// invariant even when `serde_json/preserve_order` is enabled across the workspace.
    pub fn compute_hash(&self) -> Result<String, CordonError> {
        let risk_tier = serde_json::to_value(self.risk_tier).map_err(|err| {
            CordonError::Internal(format!("failed to serialize audit risk_tier: {err}"))
        })?;
        let consent_nonce = serde_json::to_value(self.consent_nonce).map_err(|err| {
            CordonError::Internal(format!("failed to serialize audit consent_nonce: {err}"))
        })?;
        let outcome = serde_json::to_value(&self.outcome).map_err(|err| {
            CordonError::Internal(format!("failed to serialize audit outcome: {err}"))
        })?;
        let agent_id = match &self.agent_id {
            Some(id) => Value::String(id.clone()),
            None => Value::Null,
        };

        let mut map = Map::with_capacity(12);
        map.insert("action".into(), Value::String(self.action.clone()));
        map.insert("actor".into(), Value::String(self.actor.clone()));
        map.insert("agent_id".into(), agent_id);
        map.insert("consent_nonce".into(), consent_nonce);
        map.insert("domain".into(), Value::String(AUDIT_HASH_DOMAIN.into()));
        map.insert("outcome".into(), outcome);
        map.insert(
            "params_digest".into(),
            Value::String(self.params_digest.clone()),
        );
        map.insert("prev_hash".into(), Value::String(self.prev_hash.clone()));
        map.insert(
            "principal_id".into(),
            Value::String(self.principal_id.clone()),
        );
        map.insert("risk_tier".into(), risk_tier);
        map.insert("seq".into(), Value::from(self.seq));
        map.insert(
            "timestamp".into(),
            Value::String(self.timestamp.to_rfc3339_opts(SecondsFormat::Nanos, true)),
        );

        let canonical_bytes = canonical_json_bytes(&Value::Object(map))?;
        Ok(hex::encode(Sha256::digest(canonical_bytes)))
    }
}

/// Pluggable sink interface for tamper-evident Cordon audit logs.
///
/// Implement this trait to persist hash-chained audit records into SQLite, append-only files,
/// or an external SIEM while reusing [`verify_audit_entries`] and [`verify_audit_jsonl`].
pub trait AuditSink: fmt::Debug + Send + Sync {
    /// Appends a new hash-chained record and returns the finalized [`AuditEntry`].
    fn append(&self, event: AuditEvent) -> Result<AuditEntry, CordonError>;

    /// Returns a snapshot of retained [`AuditEntry`] records in sequence order.
    fn entries(&self) -> Result<Vec<AuditEntry>, CordonError>;

    /// Verifies hash-chain integrity across all retained records without mutating state.
    fn verify_chain(&self) -> Result<bool, CordonError>;

    /// Exports retained audit entries as newline-delimited JSON (JSONL).
    fn export_jsonl(&self) -> Result<String, CordonError> {
        let entries = self.entries()?;
        entries_to_jsonl(&entries)
    }

    /// Parses and verifies a complete JSONL audit export starting from genesis (`seq == 1`).
    fn verify_jsonl(&self, jsonl: &str) -> Result<bool, CordonError> {
        verify_audit_jsonl(jsonl)
    }
}

#[derive(Debug)]
struct AuditLogState {
    entries: VecDeque<AuditEntry>,
    next_seq: u64,
    last_hash: String,
    anchor_seq: u64,
    anchor_prev_hash: String,
    max_entries: Option<usize>,
}

impl Default for AuditLogState {
    fn default() -> Self {
        Self {
            entries: VecDeque::new(),
            next_seq: 1,
            last_hash: AUDIT_GENESIS_HASH.to_string(),
            anchor_seq: 1,
            anchor_prev_hash: AUDIT_GENESIS_HASH.to_string(),
            max_entries: None,
        }
    }
}

/// In-memory hash-chained [`AuditSink`] supporting unbounded or bounded FIFO retention.
///
/// Tracks `next_seq`, `last_hash`, and the oldest retained anchor so hash-chain verification
/// operates directly in place without cloning the entire log and remains accurate even when
/// `max_entries` evicts older entries.
///
/// # Examples
///
/// ```
/// use cordon_core::{verify_audit_jsonl, AuditEvent, AuditLog, AuditOutcome, RiskTier};
///
/// let log = AuditLog::new();
/// log.record_event(AuditEvent {
///     principal_id: "alice@example.com".into(),
///     agent_id: Some("ops-assistant".into()),
///     action: "net.inspect".into(),
///     risk_tier: Some(RiskTier::L0ReadOnly),
///     params_digest: "0".repeat(64),
///     consent_nonce: None,
///     outcome: AuditOutcome::Allowed,
/// })
/// .unwrap();
///
/// assert!(log.verify_chain().unwrap());
/// let jsonl = log.export_jsonl().unwrap();
/// assert!(verify_audit_jsonl(&jsonl).unwrap());
/// ```
#[derive(Debug, Default)]
pub struct AuditLog {
    state: Mutex<AuditLogState>,
}

impl AuditLog {
    /// Creates an unbounded in-memory hash-chained audit log.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an in-memory audit log retaining at most `max_entries` most-recent entries.
    ///
    /// A value of `0` is clamped to `1` so at least the latest entry is retained.
    pub fn with_max_entries(max_entries: usize) -> Self {
        let cap = max_entries.max(1);
        Self {
            state: Mutex::new(AuditLogState {
                entries: VecDeque::with_capacity(cap.min(1024)),
                max_entries: Some(cap),
                ..AuditLogState::default()
            }),
        }
    }

    /// Creates an in-memory audit log anchored to a persisted chain head so newly appended
    /// entries continue seamlessly from `(next_seq, last_hash)`.
    ///
    /// Requires `next_seq >= 1` and a 64-character lowercase hexadecimal SHA-256 `last_hash`
    /// (which must equal [`AUDIT_GENESIS_HASH`] when `next_seq == 1`).
    pub fn from_anchor(next_seq: u64, last_hash: impl Into<String>) -> Result<Self, CordonError> {
        let last_hash = last_hash.into();
        validate_anchor(next_seq, &last_hash)?;
        Ok(Self {
            state: Mutex::new(AuditLogState {
                entries: VecDeque::new(),
                next_seq,
                last_hash: last_hash.clone(),
                anchor_seq: next_seq,
                anchor_prev_hash: last_hash,
                max_entries: None,
            }),
        })
    }

    /// Creates a bounded in-memory audit log anchored to `(next_seq, last_hash)` retaining
    /// at most `max_entries` most-recent entries (clamped to at least `1`).
    pub fn from_anchor_with_max_entries(
        next_seq: u64,
        last_hash: impl Into<String>,
        max_entries: usize,
    ) -> Result<Self, CordonError> {
        let last_hash = last_hash.into();
        validate_anchor(next_seq, &last_hash)?;
        let cap = max_entries.max(1);
        Ok(Self {
            state: Mutex::new(AuditLogState {
                entries: VecDeque::with_capacity(cap.min(1024)),
                next_seq,
                last_hash: last_hash.clone(),
                anchor_seq: next_seq,
                anchor_prev_hash: last_hash,
                max_entries: Some(cap),
            }),
        })
    }

    /// Appends a structured [`AuditEvent`] to the hash chain.
    pub fn record_event(&self, event: AuditEvent) -> Result<AuditEntry, CordonError> {
        <Self as AuditSink>::append(self, event)
    }

    /// Convenience helper for recording external denials (such as Tauri approver mismatch,
    /// consent expiration, or explicit human rejection) into the shared hash chain.
    #[allow(clippy::too_many_arguments)]
    pub fn record_external_denial(
        &self,
        principal_id: impl Into<String>,
        agent_id: Option<String>,
        action: impl Into<String>,
        risk_tier: Option<RiskTier>,
        params_digest: impl Into<String>,
        consent_nonce: Option<Uuid>,
        reason: impl Into<String>,
    ) -> Result<AuditEntry, CordonError> {
        self.record_event(AuditEvent {
            principal_id: principal_id.into(),
            agent_id,
            action: action.into(),
            risk_tier,
            params_digest: params_digest.into(),
            consent_nonce,
            outcome: AuditOutcome::Denied {
                reason: reason.into(),
            },
        })
    }

    /// Appends an [`AuditEvent`] (inherent delegate to [`AuditSink::append`]).
    pub fn append(&self, event: AuditEvent) -> Result<AuditEntry, CordonError> {
        <Self as AuditSink>::append(self, event)
    }

    /// Returns a snapshot of retained entries (inherent delegate to [`AuditSink::entries`]).
    pub fn entries(&self) -> Result<Vec<AuditEntry>, CordonError> {
        <Self as AuditSink>::entries(self)
    }

    /// Returns the number of currently retained entries.
    pub fn len(&self) -> Result<usize, CordonError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| CordonError::Internal("audit log lock poisoned".into()))?;
        Ok(guard.entries.len())
    }

    /// Returns `true` if no entries have been recorded yet.
    pub fn is_empty(&self) -> Result<bool, CordonError> {
        Ok(self.len()? == 0)
    }

    /// Verifies every retained link in place without cloning the entry buffer.
    pub fn verify_chain(&self) -> Result<bool, CordonError> {
        <Self as AuditSink>::verify_chain(self)
    }

    /// Exports retained audit entries as JSONL.
    pub fn export_jsonl(&self) -> Result<String, CordonError> {
        <Self as AuditSink>::export_jsonl(self)
    }

    /// Verifies a JSONL audit export starting from genesis (`seq == 1`).
    pub fn verify_jsonl(&self, jsonl: &str) -> Result<bool, CordonError> {
        <Self as AuditSink>::verify_jsonl(self, jsonl)
    }
}

impl AuditSink for AuditLog {
    fn append(&self, event: AuditEvent) -> Result<AuditEntry, CordonError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CordonError::Internal("audit log lock poisoned".into()))?;

        let seq = guard.next_seq;
        let next_seq = seq
            .checked_add(1)
            .ok_or_else(|| CordonError::Internal("audit sequence counter overflow".into()))?;
        let prev_hash = guard.last_hash.clone();
        let actor = format_actor_label(&event.principal_id, event.agent_id.as_deref());
        let timestamp = Utc::now();

        let mut entry = AuditEntry {
            seq,
            timestamp,
            actor,
            principal_id: event.principal_id,
            agent_id: event.agent_id,
            action: event.action,
            risk_tier: event.risk_tier,
            params_digest: event.params_digest,
            consent_nonce: event.consent_nonce,
            outcome: event.outcome,
            prev_hash,
            entry_hash: String::new(),
        };
        entry.entry_hash = entry.compute_hash()?;

        guard.next_seq = next_seq;
        guard.last_hash = entry.entry_hash.clone();
        guard.entries.push_back(entry.clone());

        if let Some(max) = guard.max_entries {
            while guard.entries.len() > max {
                if let Some(evicted) = guard.entries.pop_front() {
                    guard.anchor_seq = evicted.seq.saturating_add(1);
                    guard.anchor_prev_hash = evicted.entry_hash;
                }
            }
        }

        Ok(entry)
    }

    fn entries(&self) -> Result<Vec<AuditEntry>, CordonError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| CordonError::Internal("audit log lock poisoned".into()))?;
        Ok(guard.entries.iter().cloned().collect())
    }

    fn verify_chain(&self) -> Result<bool, CordonError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| CordonError::Internal("audit log lock poisoned".into()))?;

        let mut expected_seq = guard.anchor_seq;
        let mut expected_prev = guard.anchor_prev_hash.as_str();

        for entry in &guard.entries {
            if entry.seq != expected_seq || entry.prev_hash != expected_prev {
                return Ok(false);
            }
            let computed = entry.compute_hash()?;
            if computed != entry.entry_hash {
                return Ok(false);
            }
            expected_seq = match expected_seq.checked_add(1) {
                Some(n) => n,
                None => return Ok(false),
            };
            expected_prev = entry.entry_hash.as_str();
        }

        Ok(expected_seq == guard.next_seq && expected_prev == guard.last_hash)
    }
}

/// Serializes an [`AuditEntry`] slice into newline-delimited JSON (JSONL).
pub fn entries_to_jsonl(entries: &[AuditEntry]) -> Result<String, CordonError> {
    let mut out = String::new();
    for entry in entries {
        let line = serde_json::to_string(entry)
            .map_err(|err| CordonError::Internal(format!("failed to encode audit JSONL: {err}")))?;
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out)
}

/// Parses and verifies a complete JSONL audit log starting from genesis (`seq == 1`).
///
/// Returns `Err` if a non-empty line is not valid [`AuditEntry`] JSON, or `Ok(false)` if any
/// entry has a broken sequence number, broken `prev_hash` link, or mismatched `entry_hash`.
pub fn verify_audit_jsonl(jsonl: &str) -> Result<bool, CordonError> {
    let mut entries = Vec::new();
    for (idx, line) in jsonl.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let entry: AuditEntry = serde_json::from_str(trimmed).map_err(|err| {
            CordonError::InvalidParams(format!("invalid audit JSONL on line {}: {err}", idx + 1))
        })?;
        entries.push(entry);
    }
    Ok(verify_audit_entries(&entries))
}

fn validate_anchor(next_seq: u64, last_hash: &str) -> Result<(), CordonError> {
    if next_seq == 0 {
        return Err(CordonError::InvalidParams(
            "audit anchor next_seq must be >= 1".into(),
        ));
    }
    if last_hash.len() != 64
        || !last_hash
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(CordonError::InvalidParams(
            "audit anchor last_hash must be 64 lowercase hex characters".into(),
        ));
    }
    if next_seq == 1 && last_hash != AUDIT_GENESIS_HASH {
        return Err(CordonError::InvalidParams(
            "audit anchor next_seq == 1 requires AUDIT_GENESIS_HASH".into(),
        ));
    }
    Ok(())
}

/// Pure function verifying an external slice of [`AuditEntry`] records starting from genesis (`seq == 1`).
pub fn verify_audit_entries(entries: &[AuditEntry]) -> bool {
    verify_audit_entries_from(entries, 1, AUDIT_GENESIS_HASH)
}

/// Pure function verifying an external slice of [`AuditEntry`] records starting from an explicit anchor.
pub fn verify_audit_entries_from(
    entries: &[AuditEntry],
    expected_start_seq: u64,
    expected_prev_hash: &str,
) -> bool {
    let mut expected_seq = expected_start_seq;
    let mut expected_prev = expected_prev_hash;

    for entry in entries {
        if entry.seq != expected_seq || entry.prev_hash != expected_prev {
            return false;
        }
        let Ok(computed) = entry.compute_hash() else {
            return false;
        };
        if computed != entry.entry_hash {
            return false;
        }
        expected_seq = match expected_seq.checked_add(1) {
            Some(next) => next,
            None => return false,
        };
        expected_prev = entry.entry_hash.as_str();
    }
    true
}
