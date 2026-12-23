//! Typed [`StepExecutor`] contract for decoupling Waybook execution from tool backends.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;
use waybook_spec::SopStep;

/// Execution context passed to [`StepExecutor`] on every tool or agent invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepInvocation {
    pub run_id: Uuid,
    pub sop_id: String,
    pub sop_version: String,
    pub step_id: String,
    pub allowed_tools: Vec<String>,
}

/// Structured output returned by a [`StepExecutor`], optionally carrying
/// cryptographic audit-log linkage metadata (such as Cordon's SHA-256 chain).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepExecutionOutput {
    pub value: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent_nonce: Option<String>,
}

impl StepExecutionOutput {
    /// Creates an output wrapping a plain JSON value with no external audit metadata.
    pub fn new(value: Value) -> Self {
        Self {
            value,
            audit_seq: None,
            audit_hash: None,
            consent_nonce: None,
        }
    }
}

impl From<Value> for StepExecutionOutput {
    fn from(value: Value) -> Self {
        Self::new(value)
    }
}

/// Typed failure returned by a [`StepExecutor`].
#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StepExecutionError {
    /// Downstream authorization engine requires explicit cryptographic consent
    /// before executing `action` for `principal_id` with `params_digest`.
    #[error("consent_required: {action}: {summary}")]
    ConsentRequired {
        action: String,
        summary: String,
        params_digest: String,
        principal_id: String,
    },
    /// Tool or agent step execution failed.
    #[error("{0}")]
    ToolFailed(String),
}

impl From<String> for StepExecutionError {
    fn from(msg: String) -> Self {
        Self::ToolFailed(msg)
    }
}

/// Decoupled execution port implemented by Cordon adapters, MCP clients, or mock harnesses.
#[async_trait]
pub trait StepExecutor: Send + Sync {
    /// Executes a deterministic allowlisted tool with the current workflow context.
    async fn run_tool(
        &self,
        invocation: &StepInvocation,
        tool: &str,
        input: &Value,
    ) -> Result<StepExecutionOutput, StepExecutionError>;

    /// Executes a bounded agentic reasoning step constrained by `invocation.allowed_tools`.
    async fn run_agent(
        &self,
        invocation: &StepInvocation,
        step: &SopStep,
        context: &Value,
    ) -> Result<StepExecutionOutput, StepExecutionError>;
}
