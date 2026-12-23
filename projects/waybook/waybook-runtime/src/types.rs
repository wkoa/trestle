//! Execution trace, checkpoint, human decision, and error types for Waybook Runtime.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;
use waybook_spec::{SpecError, StepKind};

/// Execution status of an individual SOP step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepOutcome {
    /// Step completed without error.
    Succeeded,
    /// Step was skipped because its `- when:` guard condition evaluated to `false`.
    Skipped { condition: String },
    /// Mandatory (`MUST`) step failed and escalated the run.
    Failed { error: String },
    /// Non-mandatory (`SHOULD` / `MAY`) step failed; execution continued.
    SoftFailed { error: String },
    /// Downstream policy engine rejected execution pending cryptographic consent.
    ConsentRequired {
        action: String,
        summary: String,
        params_digest: String,
        principal_id: String,
    },
    /// Human operator explicitly approved a `human_gate` step.
    ApprovedByHuman { approver: String },
    /// Human operator explicitly rejected a `human_gate` step.
    RejectedByHuman { approver: String, reason: String },
}

/// Recorded execution record for one step — feeds Waybook's drift detector
/// and optionally links cryptographically to Cordon's audit hash chain.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepTrace {
    pub step_id: String,
    pub kind: StepKind,
    pub tool: Option<String>,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub outcome: StepOutcome,
    pub output: Value,
    pub human_intervened: bool,
    pub intervention_note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent_nonce: Option<String>,
}

/// Complete trace emitted by a single SOP execution run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExecutionTrace {
    pub run_id: Uuid,
    pub sop_id: String,
    pub sop_version: String,
    pub state: RunState,
    pub steps: Vec<StepTrace>,
}

/// High-level lifecycle state of an SOP run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunState {
    Completed,
    Suspended { step_id: String, prompt: String },
    Escalated { step_id: String, reason: String },
}

/// Serializable checkpoint persisted while awaiting a human decision.
///
/// Cryptographically bound to the exact SOP definition via `spec_digest`
/// and to the suspended `human_gate` step via `suspended_step_id`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunCheckpoint {
    pub run_id: Uuid,
    pub sop_id: String,
    pub sop_version: String,
    pub spec_digest: String,
    pub suspended_step_id: String,
    pub next_step_index: usize,
    pub context: Value,
    pub steps: Vec<StepTrace>,
}

/// Human decision submitted to resume a suspended `human_gate` step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanDecision {
    pub approver: String,
    pub approved: bool,
    pub note: Option<String>,
    /// Indicates whether the human had to apply a manual workaround or override
    /// (counted as drift intervention). Routine approval notes leave this `false`.
    #[serde(default)]
    pub override_applied: bool,
}

impl HumanDecision {
    /// Creates an explicit approval decision with no manual override.
    pub fn approve(approver: impl Into<String>) -> Self {
        Self {
            approver: approver.into(),
            approved: true,
            note: None,
            override_applied: false,
        }
    }

    /// Creates an explicit rejection decision with a human-readable reason.
    pub fn reject(approver: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            approver: approver.into(),
            approved: false,
            note: Some(reason.into()),
            override_applied: false,
        }
    }

    /// Attaches an informational operator note to this decision.
    pub fn with_note(mut self, note: impl Into<String>) -> Self {
        self.note = Some(note.into());
        self
    }

    /// Marks whether a manual override/workaround was required during approval.
    pub fn with_override(mut self, override_applied: bool) -> Self {
        self.override_applied = override_applied;
        self
    }
}

/// Errors produced by [`crate::SopRunner`] when starting or resuming an SOP run.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum RuntimeError {
    #[error("invalid SOP specification: {0}")]
    InvalidSpec(#[from] SpecError),
    #[error("execution context must be a JSON object")]
    InvalidInitialContext,
    #[error("step '{step_id}' attempted to invoke non-allowlisted tool '{tool}'")]
    ToolNotAllowlisted { step_id: String, tool: String },
    #[error("checkpoint belongs to SOP '{found}', expected '{expected}'")]
    SopMismatch { expected: String, found: String },
    #[error("checkpoint belongs to SOP version '{found}', expected '{expected}'")]
    VersionMismatch { expected: String, found: String },
    #[error("checkpoint SOP digest mismatch (expected '{expected}', found '{found}'); SOP changed since suspension")]
    SpecDigestMismatch { expected: String, found: String },
    #[error("checkpoint step index {0} is out of bounds")]
    InvalidCheckpoint(usize),
    #[error("checkpoint suspended step mismatch: expected '{expected}', found '{found}'")]
    StepMismatch { expected: String, found: String },
    #[error("checkpoint step '{step_id}' has kind '{actual_kind}', expected 'human_gate'")]
    CheckpointNotHumanGate {
        step_id: String,
        actual_kind: StepKind,
    },
    #[error("human decision must specify a non-empty approver identity")]
    MissingApprover,
}
