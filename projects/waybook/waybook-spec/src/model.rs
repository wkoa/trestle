//! Data model, error types, and deterministic SHA-256 digest calculation for Waybook SOPs.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// RFC 2119 requirement level for an SOP step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Obligation {
    /// Failure escalates the SOP run immediately.
    Must,
    /// Failure is recorded as a soft failure and execution continues.
    Should,
    /// Optional step; failure is recorded as a soft failure and execution continues.
    May,
}

impl Obligation {
    /// Returns the canonical uppercase RFC 2119 keyword.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Must => "MUST",
            Self::Should => "SHOULD",
            Self::May => "MAY",
        }
    }
}

impl fmt::Display for Obligation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Governance risk classification for an SOP document.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub enum RiskTier {
    /// Read-only inspection and telemetry gathering.
    #[default]
    #[serde(rename = "l0_read_only")]
    L0ReadOnly,
    /// Reversible drafts or non-destructive local staging.
    #[serde(rename = "l1_reversible_draft")]
    L1ReversibleDraft,
    /// State-mutating operations requiring explicit human consent.
    #[serde(rename = "l2_human_consent")]
    L2HumanConsent,
    /// Prohibited operations that policy engines must always deny.
    #[serde(rename = "l3_forbidden")]
    L3Forbidden,
}

impl RiskTier {
    /// Parses a canonical snake_case risk tier identifier.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "l0_read_only" => Some(Self::L0ReadOnly),
            "l1_reversible_draft" => Some(Self::L1ReversibleDraft),
            "l2_human_consent" => Some(Self::L2HumanConsent),
            "l3_forbidden" => Some(Self::L3Forbidden),
            _ => None,
        }
    }

    /// Returns the canonical snake_case string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::L0ReadOnly => "l0_read_only",
            Self::L1ReversibleDraft => "l1_reversible_draft",
            Self::L2HumanConsent => "l2_human_consent",
            Self::L3Forbidden => "l3_forbidden",
        }
    }
}

impl fmt::Display for RiskTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RiskTier {
    type Err = SpecError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| SpecError::InvalidField {
            field: "risk_tier",
            detail: format!(
                "unknown risk tier '{s}'; expected one of: \
                 l0_read_only, l1_reversible_draft, l2_human_consent, l3_forbidden"
            ),
        })
    }
}

/// Execution mode of an SOP step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepKind {
    /// Fixed deterministic tool call executed directly without LLM improvisation.
    Deterministic,
    /// Bounded LLM reasoning/synthesis step constrained by allowed tools and instructions.
    Agentic,
    /// Mandatory human approval / decision checkpoint that suspends execution.
    HumanGate,
}

impl StepKind {
    /// Returns the canonical snake_case step kind keyword.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Deterministic => "deterministic",
            Self::Agentic => "agentic",
            Self::HumanGate => "human_gate",
        }
    }
}

impl fmt::Display for StepKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// Parsed step definition from a `## Step <id>: <title>` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SopStep {
    pub id: String,
    pub title: String,
    pub kind: StepKind,
    pub obligation: Obligation,
    pub tool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub retry_max: u32,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub retry_backoff_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    pub instructions: String,
}

/// Validated executable SOP specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SopSpec {
    pub id: String,
    pub title: String,
    pub version: String,
    pub owner: String,
    pub review_cycle_days: u32,
    pub risk_tier: RiskTier,
    pub allowed_tools: Vec<String>,
    pub triggers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<String>,
    pub escalation: Option<String>,
    pub steps: Vec<SopStep>,
}

impl SopSpec {
    /// Computes a deterministic, length-prefixed SHA-256 hex digest over the
    /// normalized execution-relevant structure of this SOP (`id`, `version`,
    /// `risk_tier`, deduplicated sorted `allowed_tools`, and each step's `id`,
    /// `kind`, `obligation`, `tool`, and `instructions`).
    ///
    /// Runtime checkpoints embed this digest so resuming a suspended run fails
    /// closed if the SOP file was modified between suspension and approval.
    pub fn digest(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"waybook.sop.digest.v1\0");
        feed_str(&mut hasher, &self.id);
        feed_str(&mut hasher, &self.version);
        feed_str(&mut hasher, self.risk_tier.as_str());
        if let Some(schedule) = &self.schedule {
            hasher.update([1u8]);
            feed_str(&mut hasher, schedule);
        } else {
            hasher.update([0u8]);
        }

        let normalized_tools: BTreeSet<&str> =
            self.allowed_tools.iter().map(String::as_str).collect();
        feed_u64(&mut hasher, normalized_tools.len() as u64);
        for tool in normalized_tools {
            feed_str(&mut hasher, tool);
        }

        feed_u64(&mut hasher, self.steps.len() as u64);
        for step in &self.steps {
            feed_str(&mut hasher, &step.id);
            feed_str(&mut hasher, step.kind.as_str());
            feed_str(&mut hasher, step.obligation.as_str());
            match &step.tool {
                Some(tool) => {
                    hasher.update([1u8]);
                    feed_str(&mut hasher, tool);
                }
                None => {
                    hasher.update([0u8]);
                }
            }
            if let Some(when) = &step.when {
                hasher.update([1u8]);
                feed_str(&mut hasher, when);
            } else {
                hasher.update([0u8]);
            }
            feed_u64(&mut hasher, u64::from(step.retry_max));
            feed_u64(&mut hasher, step.retry_backoff_ms);
            match step.timeout_ms {
                Some(ms) => {
                    hasher.update([1u8]);
                    feed_u64(&mut hasher, ms);
                }
                None => hasher.update([0u8]),
            }
            feed_str(&mut hasher, &step.instructions);
        }

        hex::encode(hasher.finalize())
    }
}

fn feed_u64(hasher: &mut Sha256, value: u64) {
    hasher.update(value.to_be_bytes());
}

fn feed_str(hasher: &mut Sha256, value: &str) {
    feed_u64(hasher, value.len() as u64);
    hasher.update(value.as_bytes());
}

/// Errors produced when parsing or statically validating an SOP specification.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum SpecError {
    #[error("missing YAML frontmatter delimited by '---' lines")]
    MissingFrontmatter,
    #[error("missing required frontmatter field: '{0}'")]
    MissingField(&'static str),
    #[error("duplicate frontmatter field: '{0}'")]
    DuplicateField(String),
    #[error("unknown frontmatter field: '{0}'")]
    UnknownField(String),
    #[error("invalid frontmatter value for '{field}': {detail}")]
    InvalidField { field: &'static str, detail: String },
    #[error("SOP must contain at least one '## Step <id>: <title>' section")]
    NoSteps,
    #[error("duplicate step id: '{0}'")]
    DuplicateStepId(String),
    #[error("step '{step_id}' has invalid field '{field}': {detail}")]
    InvalidStep {
        step_id: String,
        field: &'static str,
        detail: String,
    },
    #[error("step '{step_id}' has malformed metadata directive '{line}': {detail}")]
    InvalidStepMetadata {
        step_id: String,
        line: String,
        detail: String,
    },
    #[error("step '{step_id}' invokes tool '{tool}' which is not in allowed_tools")]
    ToolNotAllowlisted { step_id: String, tool: String },
}
