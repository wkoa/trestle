//! Waybook Runtime: executes [`waybook_spec::SopSpec`] workflows with
//! deterministic tools, bounded agentic reasoning hooks, serializable
//! human-gate suspend/resume checkpoints, and structured execution traces.

use std::collections::BTreeSet;
use std::fmt;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;
use uuid::Uuid;
use waybook_spec::{SopSpec, SopStep, StepKind};

/// Execution status of an individual SOP step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepOutcome {
    Succeeded,
    Failed { error: String },
    ApprovedByHuman { approver: String },
    RejectedByHuman { approver: String, reason: String },
}

/// Recorded execution record for one step — feeds Waybook's drift detector.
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
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunCheckpoint {
    pub run_id: Uuid,
    pub sop_id: String,
    pub sop_version: String,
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
}

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("step '{step_id}' attempted to invoke non-allowlisted tool '{tool}'")]
    ToolNotAllowlisted { step_id: String, tool: String },
    #[error("checkpoint belongs to SOP '{found}', expected '{expected}'")]
    SopMismatch { expected: String, found: String },
    #[error("checkpoint step index {0} is out of bounds")]
    InvalidCheckpoint(usize),
}

/// Decoupled execution port implemented by Cordon, MCP clients, or mock harnesses.
#[async_trait]
pub trait StepExecutor: Send + Sync {
    async fn run_tool(&self, tool: &str, input: &Value) -> Result<Value, String>;
    async fn run_agent(&self, step: &SopStep, context: &Value) -> Result<Value, String>;
}

/// Hybrid SOP execution engine supporting suspend/resume on human gates.
pub struct SopRunner<E> {
    executor: E,
}

impl<E> fmt::Debug for SopRunner<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SopRunner").finish_non_exhaustive()
    }
}

impl<E: StepExecutor> SopRunner<E> {
    pub fn new(executor: E) -> Self {
        Self { executor }
    }

    pub async fn start(
        &self,
        spec: &SopSpec,
        initial_context: Value,
    ) -> Result<(ExecutionTrace, Option<RunCheckpoint>), RuntimeError> {
        let checkpoint = RunCheckpoint {
            run_id: Uuid::new_v4(),
            sop_id: spec.id.clone(),
            sop_version: spec.version.clone(),
            next_step_index: 0,
            context: initial_context,
            steps: Vec::new(),
        };
        self.drive(spec, checkpoint).await
    }

    pub async fn resume(
        &self,
        spec: &SopSpec,
        mut checkpoint: RunCheckpoint,
        decision: HumanDecision,
    ) -> Result<(ExecutionTrace, Option<RunCheckpoint>), RuntimeError> {
        if checkpoint.sop_id != spec.id {
            return Err(RuntimeError::SopMismatch {
                expected: spec.id.clone(),
                found: checkpoint.sop_id,
            });
        }
        let step = spec
            .steps
            .get(checkpoint.next_step_index)
            .ok_or(RuntimeError::InvalidCheckpoint(checkpoint.next_step_index))?;
        let now = Utc::now();

        if !decision.approved {
            let reason = decision
                .note
                .clone()
                .unwrap_or_else(|| "rejected at human gate".into());
            checkpoint.steps.push(StepTrace {
                step_id: step.id.clone(),
                kind: step.kind,
                tool: None,
                started_at: now,
                finished_at: now,
                outcome: StepOutcome::RejectedByHuman {
                    approver: decision.approver,
                    reason: reason.clone(),
                },
                output: json!({ "approved": false }),
                human_intervened: true,
                intervention_note: decision.note,
            });
            let trace = ExecutionTrace {
                run_id: checkpoint.run_id,
                sop_id: spec.id.clone(),
                sop_version: spec.version.clone(),
                state: RunState::Escalated {
                    step_id: step.id.clone(),
                    reason,
                },
                steps: checkpoint.steps,
            };
            return Ok((trace, None));
        }

        checkpoint.steps.push(StepTrace {
            step_id: step.id.clone(),
            kind: step.kind,
            tool: None,
            started_at: now,
            finished_at: now,
            outcome: StepOutcome::ApprovedByHuman {
                approver: decision.approver,
            },
            output: json!({ "approved": true }),
            human_intervened: decision.note.is_some(),
            intervention_note: decision.note,
        });
        checkpoint.next_step_index += 1;
        self.drive(spec, checkpoint).await
    }

    async fn drive(
        &self,
        spec: &SopSpec,
        mut cp: RunCheckpoint,
    ) -> Result<(ExecutionTrace, Option<RunCheckpoint>), RuntimeError> {
        let allowed: BTreeSet<&str> = spec.allowed_tools.iter().map(String::as_str).collect();

        while cp.next_step_index < spec.steps.len() {
            let step = &spec.steps[cp.next_step_index];
            match step.kind {
                StepKind::HumanGate => {
                    let trace = ExecutionTrace {
                        run_id: cp.run_id,
                        sop_id: spec.id.clone(),
                        sop_version: spec.version.clone(),
                        state: RunState::Suspended {
                            step_id: step.id.clone(),
                            prompt: step.instructions.clone(),
                        },
                        steps: cp.steps.clone(),
                    };
                    return Ok((trace, Some(cp)));
                }
                StepKind::Deterministic => {
                    let tool = step.tool.as_deref().unwrap_or_default();
                    if !allowed.contains(tool) {
                        return Err(RuntimeError::ToolNotAllowlisted {
                            step_id: step.id.clone(),
                            tool: tool.to_string(),
                        });
                    }
                    let started_at = Utc::now();
                    let result = self.executor.run_tool(tool, &cp.context).await;
                    let finished_at = Utc::now();
                    match result {
                        Ok(out) => {
                            merge_output(&mut cp.context, &step.id, out.clone());
                            cp.steps.push(StepTrace {
                                step_id: step.id.clone(),
                                kind: step.kind,
                                tool: Some(tool.to_string()),
                                started_at,
                                finished_at,
                                outcome: StepOutcome::Succeeded,
                                output: out,
                                human_intervened: false,
                                intervention_note: None,
                            });
                        }
                        Err(error) => {
                            cp.steps.push(StepTrace {
                                step_id: step.id.clone(),
                                kind: step.kind,
                                tool: Some(tool.to_string()),
                                started_at,
                                finished_at,
                                outcome: StepOutcome::Failed {
                                    error: error.clone(),
                                },
                                output: Value::Null,
                                human_intervened: false,
                                intervention_note: None,
                            });
                            return Ok((
                                ExecutionTrace {
                                    run_id: cp.run_id,
                                    sop_id: spec.id.clone(),
                                    sop_version: spec.version.clone(),
                                    state: RunState::Escalated {
                                        step_id: step.id.clone(),
                                        reason: error,
                                    },
                                    steps: cp.steps,
                                },
                                None,
                            ));
                        }
                    }
                }
                StepKind::Agentic => {
                    let started_at = Utc::now();
                    let result = self.executor.run_agent(step, &cp.context).await;
                    let finished_at = Utc::now();
                    match result {
                        Ok(out) => {
                            merge_output(&mut cp.context, &step.id, out.clone());
                            cp.steps.push(StepTrace {
                                step_id: step.id.clone(),
                                kind: step.kind,
                                tool: step.tool.clone(),
                                started_at,
                                finished_at,
                                outcome: StepOutcome::Succeeded,
                                output: out,
                                human_intervened: false,
                                intervention_note: None,
                            });
                        }
                        Err(error) => {
                            cp.steps.push(StepTrace {
                                step_id: step.id.clone(),
                                kind: step.kind,
                                tool: step.tool.clone(),
                                started_at,
                                finished_at,
                                outcome: StepOutcome::Failed {
                                    error: error.clone(),
                                },
                                output: Value::Null,
                                human_intervened: false,
                                intervention_note: None,
                            });
                            return Ok((
                                ExecutionTrace {
                                    run_id: cp.run_id,
                                    sop_id: spec.id.clone(),
                                    sop_version: spec.version.clone(),
                                    state: RunState::Escalated {
                                        step_id: step.id.clone(),
                                        reason: error,
                                    },
                                    steps: cp.steps,
                                },
                                None,
                            ));
                        }
                    }
                }
            }
            cp.next_step_index += 1;
        }

        Ok((
            ExecutionTrace {
                run_id: cp.run_id,
                sop_id: spec.id.clone(),
                sop_version: spec.version.clone(),
                state: RunState::Completed,
                steps: cp.steps,
            },
            None,
        ))
    }
}

fn merge_output(context: &mut Value, step_id: &str, output: Value) {
    if let Some(obj) = context.as_object_mut() {
        obj.insert(step_id.to_string(), output);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use waybook_spec::parse_sop;

    use super::*;

    struct MockExecutor;

    #[async_trait]
    impl StepExecutor for MockExecutor {
        async fn run_tool(&self, tool: &str, _input: &Value) -> Result<Value, String> {
            Ok(json!({ "tool": tool, "status": "ok" }))
        }

        async fn run_agent(&self, step: &SopStep, _context: &Value) -> Result<Value, String> {
            Ok(json!({ "summary": format!("analyzed {}", step.id) }))
        }
    }

    const SOP_MD: &str = r#"---
id: sop-demo
title: "Demo SOP"
version: "1.0.0"
owner: "@ops"
allowed_tools: [diag.check, diag.fix]
---

## Step check: Check State
- kind: deterministic
- tool: diag.check

Run diagnostics.

## Step confirm: Confirm Fix
- kind: human_gate

Approve applying fix.

## Step fix: Apply Fix
- kind: deterministic
- tool: diag.fix

Apply fix.
"#;

    #[tokio::test]
    async fn suspends_at_human_gate_and_resumes_to_completion() {
        let spec = parse_sop(SOP_MD).unwrap();
        let runner = SopRunner::new(MockExecutor);

        let (paused, cp) = runner.start(&spec, json!({})).await.unwrap();
        let expected_state = RunState::Suspended {
            step_id: "confirm".into(),
            prompt: "Approve applying fix.".into(),
        };
        assert_eq!(paused.state, expected_state);
        let serialized = serde_json::to_string(&cp.unwrap()).unwrap();
        let restored: RunCheckpoint = serde_json::from_str(&serialized).unwrap();

        let (done, next_cp) = runner
            .resume(
                &spec,
                restored,
                HumanDecision {
                    approver: "alice@example.com".into(),
                    approved: true,
                    note: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(done.state, RunState::Completed);
        assert!(next_cp.is_none());
        assert_eq!(done.steps.len(), 3);
    }
}
