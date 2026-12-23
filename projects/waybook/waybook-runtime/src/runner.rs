//! Hybrid SOP runner implementing suspend/resume checkpoints, obligation handling,
//! and strict runtime allowlist enforcement.

use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;
use std::time::Duration;

use chrono::{DateTime, Datelike, Timelike, Utc};
use serde_json::{json, Value};
use uuid::Uuid;
use waybook_spec::{
    validate_sop, ConditionLiteral, ConditionOp, CronSchedule, Obligation, SopSpec, SopStep,
    SpecError, StepCondition, StepKind,
};

use crate::executor::{StepExecutionError, StepExecutionOutput, StepExecutor, StepInvocation};
use crate::types::{
    ExecutionTrace, HumanDecision, RunCheckpoint, RunState, RuntimeError, StepOutcome, StepTrace,
};

/// Returns `true` if `schedule` matches the UTC date/time `dt`.
pub fn schedule_matches_utc(schedule: &CronSchedule, dt: DateTime<Utc>) -> bool {
    schedule.matches_fields(
        dt.minute(),
        dt.hour(),
        dt.day(),
        dt.month(),
        dt.weekday().num_days_from_sunday(),
    )
}

/// Evaluates a parsed [`StepCondition`] against the current JSON execution `context`.
pub fn evaluate_condition(cond: &StepCondition, context: &Value) -> bool {
    let mut cursor = Some(context);
    for segment in &cond.path {
        cursor = cursor
            .and_then(Value::as_object)
            .and_then(|obj| obj.get(segment));
    }

    match cond.op {
        ConditionOp::Exists => {
            matches!(cursor, Some(val) if !val.is_null() && *val != Value::Bool(false))
        }
        ConditionOp::Eq | ConditionOp::Ne => {
            let Some(lit) = &cond.literal else {
                return false;
            };
            let eq = match (cursor, lit) {
                (None | Some(Value::Null), ConditionLiteral::Null) => true,
                (Some(Value::String(s)), ConditionLiteral::Str(exp)) => s == exp,
                (Some(Value::Bool(b)), ConditionLiteral::Bool(exp)) => b == exp,
                (Some(Value::Number(n)), ConditionLiteral::Int(exp)) => n.as_i64() == Some(*exp),
                _ => false,
            };
            if cond.op == ConditionOp::Eq {
                eq
            } else {
                !eq
            }
        }
        ConditionOp::Gt | ConditionOp::Ge | ConditionOp::Lt | ConditionOp::Le => {
            let Some(ConditionLiteral::Int(rhs)) = cond.literal else {
                return false;
            };
            let Some(lhs) = cursor.and_then(Value::as_i64) else {
                return false;
            };
            match cond.op {
                ConditionOp::Gt => lhs > rhs,
                ConditionOp::Ge => lhs >= rhs,
                ConditionOp::Lt => lhs < rhs,
                ConditionOp::Le => lhs <= rhs,
                _ => false,
            }
        }
    }
}

/// Hybrid SOP execution engine supporting serializable suspend/resume checkpoints
/// on `human_gate` steps.
pub struct SopRunner<E> {
    executor: E,
}

impl<E> fmt::Debug for SopRunner<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SopRunner").finish_non_exhaustive()
    }
}

impl<E: StepExecutor> SopRunner<E> {
    /// Creates a new [`SopRunner`] backed by `executor`.
    pub fn new(executor: E) -> Self {
        Self { executor }
    }

    /// Validates `spec` and starts a fresh execution run from step 0.
    ///
    /// Returns `(trace, Some(checkpoint))` if execution suspended at a `human_gate`,
    /// or `(trace, None)` if the run reached `Completed` or `Escalated`.
    pub async fn start(
        &self,
        spec: &SopSpec,
        initial_context: Value,
    ) -> Result<(ExecutionTrace, Option<RunCheckpoint>), RuntimeError> {
        validate_for_runtime(spec)?;
        if !initial_context.is_object() {
            return Err(RuntimeError::InvalidInitialContext);
        }

        let checkpoint = RunCheckpoint {
            run_id: Uuid::new_v4(),
            sop_id: spec.id.clone(),
            sop_version: spec.version.clone(),
            spec_digest: spec.digest(),
            suspended_step_id: String::new(),
            next_step_index: 0,
            context: initial_context,
            steps: Vec::new(),
        };
        self.drive(spec, checkpoint).await
    }

    /// Verifies checkpoint cryptographic binding (`sop_id`, `sop_version`,
    /// `spec_digest`, `suspended_step_id`, and `StepKind::HumanGate`) and resumes
    /// execution using `decision`.
    pub async fn resume(
        &self,
        spec: &SopSpec,
        mut checkpoint: RunCheckpoint,
        decision: HumanDecision,
    ) -> Result<(ExecutionTrace, Option<RunCheckpoint>), RuntimeError> {
        validate_for_runtime(spec)?;

        if checkpoint.sop_id != spec.id {
            return Err(RuntimeError::SopMismatch {
                expected: spec.id.clone(),
                found: checkpoint.sop_id,
            });
        }
        if checkpoint.sop_version != spec.version {
            return Err(RuntimeError::VersionMismatch {
                expected: spec.version.clone(),
                found: checkpoint.sop_version,
            });
        }
        let expected_digest = spec.digest();
        if checkpoint.spec_digest != expected_digest {
            return Err(RuntimeError::SpecDigestMismatch {
                expected: expected_digest,
                found: checkpoint.spec_digest,
            });
        }
        if !checkpoint.context.is_object() {
            return Err(RuntimeError::InvalidInitialContext);
        }

        let step = spec
            .steps
            .get(checkpoint.next_step_index)
            .ok_or(RuntimeError::InvalidCheckpoint(checkpoint.next_step_index))?;

        if step.id != checkpoint.suspended_step_id {
            return Err(RuntimeError::StepMismatch {
                expected: step.id.clone(),
                found: checkpoint.suspended_step_id,
            });
        }
        if step.kind != StepKind::HumanGate {
            return Err(RuntimeError::CheckpointNotHumanGate {
                step_id: step.id.clone(),
                actual_kind: step.kind,
            });
        }

        let approver = decision.approver.trim().to_string();
        if approver.is_empty() {
            return Err(RuntimeError::MissingApprover);
        }

        let now = Utc::now();
        if !decision.approved {
            let reason = decision
                .note
                .clone()
                .filter(|n| !n.trim().is_empty())
                .unwrap_or_else(|| "rejected at human gate".into());
            checkpoint.steps.push(StepTrace {
                step_id: step.id.clone(),
                kind: step.kind,
                tool: None,
                started_at: now,
                finished_at: now,
                outcome: StepOutcome::RejectedByHuman {
                    approver,
                    reason: reason.clone(),
                },
                output: json!({ "approved": false }),
                human_intervened: true,
                intervention_note: decision.note,
                audit_seq: None,
                audit_hash: None,
                consent_nonce: None,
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
            outcome: StepOutcome::ApprovedByHuman { approver },
            output: json!({ "approved": true }),
            human_intervened: decision.override_applied,
            intervention_note: decision.note,
            audit_seq: None,
            audit_hash: None,
            consent_nonce: None,
        });
        checkpoint.next_step_index += 1;
        checkpoint.suspended_step_id.clear();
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
            if let Some(when_expr) = &step.when {
                let cond = StepCondition::parse(&step.id, when_expr)?;
                if !evaluate_condition(&cond, &cp.context) {
                    let now = Utc::now();
                    cp.steps.push(StepTrace {
                        step_id: step.id.clone(),
                        kind: step.kind,
                        tool: step.tool.clone(),
                        started_at: now,
                        finished_at: now,
                        outcome: StepOutcome::Skipped {
                            condition: when_expr.clone(),
                        },
                        output: json!({ "skipped": true, "condition": when_expr }),
                        human_intervened: false,
                        intervention_note: None,
                        audit_seq: None,
                        audit_hash: None,
                        consent_nonce: None,
                    });
                    cp.next_step_index += 1;
                    continue;
                }
            }
            match step.kind {
                StepKind::HumanGate => {
                    cp.suspended_step_id = step.id.clone();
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
                    if tool.is_empty() || !allowed.contains(tool) {
                        return Err(RuntimeError::ToolNotAllowlisted {
                            step_id: step.id.clone(),
                            tool: tool.to_string(),
                        });
                    }
                    let invocation = build_invocation(spec, &cp, step);
                    let started_at = Utc::now();
                    let result = execute_with_retry_and_timeout(step, || {
                        self.executor.run_tool(&invocation, tool, &cp.context)
                    })
                    .await;
                    let finished_at = Utc::now();
                    if let Some(escalated) = record_step_result(
                        spec,
                        &mut cp,
                        step,
                        Some(tool.to_string()),
                        started_at,
                        finished_at,
                        result,
                    ) {
                        return Ok((escalated, None));
                    }
                }
                StepKind::Agentic => {
                    if let Some(tool) = step.tool.as_deref() {
                        if !allowed.contains(tool) {
                            return Err(RuntimeError::ToolNotAllowlisted {
                                step_id: step.id.clone(),
                                tool: tool.to_string(),
                            });
                        }
                    }
                    let invocation = build_invocation(spec, &cp, step);
                    let started_at = Utc::now();
                    let result = execute_with_retry_and_timeout(step, || {
                        self.executor.run_agent(&invocation, step, &cp.context)
                    })
                    .await;
                    let finished_at = Utc::now();
                    if let Some(escalated) = record_step_result(
                        spec,
                        &mut cp,
                        step,
                        step.tool.clone(),
                        started_at,
                        finished_at,
                        result,
                    ) {
                        return Ok((escalated, None));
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

async fn execute_with_retry_and_timeout<F, Fut>(
    step: &SopStep,
    mut run_once: F,
) -> Result<StepExecutionOutput, StepExecutionError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<StepExecutionOutput, StepExecutionError>>,
{
    let mut attempt: u32 = 0;
    loop {
        let outcome = match step.timeout_ms {
            Some(ms) => match tokio::time::timeout(Duration::from_millis(ms), run_once()).await {
                Ok(res) => res,
                Err(_) => Err(StepExecutionError::ToolFailed(format!(
                    "step '{}' timed out after {ms}ms",
                    step.id
                ))),
            },
            None => run_once().await,
        };

        match outcome {
            Ok(out) => return Ok(out),
            Err(err @ StepExecutionError::ConsentRequired { .. }) => return Err(err),
            Err(err) if attempt < step.retry_max => {
                attempt += 1;
                if step.retry_backoff_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(step.retry_backoff_ms)).await;
                }
                let _ = err;
            }
            Err(err) => return Err(err),
        }
    }
}

fn validate_for_runtime(spec: &SopSpec) -> Result<(), RuntimeError> {
    validate_sop(spec).map_err(|err| match err {
        SpecError::ToolNotAllowlisted { step_id, tool } => {
            RuntimeError::ToolNotAllowlisted { step_id, tool }
        }
        other => RuntimeError::InvalidSpec(other),
    })
}

fn build_invocation(spec: &SopSpec, cp: &RunCheckpoint, step: &SopStep) -> StepInvocation {
    StepInvocation {
        run_id: cp.run_id,
        sop_id: spec.id.clone(),
        sop_version: spec.version.clone(),
        step_id: step.id.clone(),
        allowed_tools: spec.allowed_tools.clone(),
    }
}

fn record_step_result(
    spec: &SopSpec,
    cp: &mut RunCheckpoint,
    step: &SopStep,
    tool: Option<String>,
    started_at: chrono::DateTime<Utc>,
    finished_at: chrono::DateTime<Utc>,
    result: Result<StepExecutionOutput, StepExecutionError>,
) -> Option<ExecutionTrace> {
    match result {
        Ok(exec_out) => {
            merge_output(&mut cp.context, &step.id, exec_out.value.clone());
            cp.steps.push(StepTrace {
                step_id: step.id.clone(),
                kind: step.kind,
                tool,
                started_at,
                finished_at,
                outcome: StepOutcome::Succeeded,
                output: exec_out.value,
                human_intervened: false,
                intervention_note: None,
                audit_seq: exec_out.audit_seq,
                audit_hash: exec_out.audit_hash,
                consent_nonce: exec_out.consent_nonce,
            });
            None
        }
        Err(StepExecutionError::ConsentRequired {
            action,
            summary,
            params_digest,
            principal_id,
        }) => {
            let reason = format!("consent_required: {action}: {summary}");
            let output = json!({
                "consent_required": true,
                "action": action,
                "summary": summary,
                "params_digest": params_digest,
                "principal_id": principal_id,
            });
            cp.steps.push(StepTrace {
                step_id: step.id.clone(),
                kind: step.kind,
                tool,
                started_at,
                finished_at,
                outcome: StepOutcome::ConsentRequired {
                    action,
                    summary,
                    params_digest,
                    principal_id,
                },
                output,
                human_intervened: false,
                intervention_note: None,
                audit_seq: None,
                audit_hash: None,
                consent_nonce: None,
            });
            Some(ExecutionTrace {
                run_id: cp.run_id,
                sop_id: spec.id.clone(),
                sop_version: spec.version.clone(),
                state: RunState::Escalated {
                    step_id: step.id.clone(),
                    reason,
                },
                steps: std::mem::take(&mut cp.steps),
            })
        }
        Err(StepExecutionError::ToolFailed(error)) => match step.obligation {
            Obligation::Must => {
                let output = json!({
                    "error": error,
                    "obligation": step.obligation.as_str(),
                });
                cp.steps.push(StepTrace {
                    step_id: step.id.clone(),
                    kind: step.kind,
                    tool,
                    started_at,
                    finished_at,
                    outcome: StepOutcome::Failed {
                        error: error.clone(),
                    },
                    output,
                    human_intervened: false,
                    intervention_note: None,
                    audit_seq: None,
                    audit_hash: None,
                    consent_nonce: None,
                });
                Some(ExecutionTrace {
                    run_id: cp.run_id,
                    sop_id: spec.id.clone(),
                    sop_version: spec.version.clone(),
                    state: RunState::Escalated {
                        step_id: step.id.clone(),
                        reason: error,
                    },
                    steps: std::mem::take(&mut cp.steps),
                })
            }
            Obligation::Should | Obligation::May => {
                let output = json!({
                    "soft_failed": true,
                    "obligation": step.obligation.as_str(),
                    "error": error,
                });
                merge_output(&mut cp.context, &step.id, output.clone());
                cp.steps.push(StepTrace {
                    step_id: step.id.clone(),
                    kind: step.kind,
                    tool,
                    started_at,
                    finished_at,
                    outcome: StepOutcome::SoftFailed { error },
                    output,
                    human_intervened: false,
                    intervention_note: None,
                    audit_seq: None,
                    audit_hash: None,
                    consent_nonce: None,
                });
                None
            }
        },
    }
}

fn merge_output(context: &mut Value, step_id: &str, output: Value) {
    if let Some(obj) = context.as_object_mut() {
        obj.insert(step_id.to_string(), output);
    }
}
