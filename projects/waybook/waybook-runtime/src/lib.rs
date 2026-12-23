//! Waybook Runtime: executes [`waybook_spec::SopSpec`] workflows with
//! deterministic tools, bounded agentic reasoning hooks, cryptographically bound
//! human-gate suspend/resume checkpoints, and structured execution traces.
//!
//! # Example
//!
//! ```rust
//! use async_trait::async_trait;
//! use serde_json::{json, Value};
//! use waybook_runtime::{
//!     HumanDecision, RunState, SopRunner, StepExecutionError, StepExecutionOutput,
//!     StepExecutor, StepInvocation,
//! };
//! use waybook_spec::{parse_sop, SopStep};
//!
//! struct DemoExecutor;
//!
//! #[async_trait]
//! impl StepExecutor for DemoExecutor {
//!     async fn run_tool(
//!         &self,
//!         _invocation: &StepInvocation,
//!         tool: &str,
//!         _input: &Value,
//!     ) -> Result<StepExecutionOutput, StepExecutionError> {
//!         Ok(json!({ "tool": tool, "ok": true }).into())
//!     }
//!
//!     async fn run_agent(
//!         &self,
//!         _invocation: &StepInvocation,
//!         step: &SopStep,
//!         _context: &Value,
//!     ) -> Result<StepExecutionOutput, StepExecutionError> {
//!         Ok(json!({ "summary": step.id }).into())
//!     }
//! }
//!
//! let sop_md = concat!(
//!     "---\n",
//!     "id: sop-doc-demo\n",
//!     "title: \"Doc Demo\"\n",
//!     "version: \"1.0.0\"\n",
//!     "owner: \"@ops\"\n",
//!     "review_cycle_days: 30\n",
//!     "allowed_tools: [diag.check]\n",
//!     "---\n\n",
//!     "## Step check: Check\n",
//!     "- kind: deterministic\n",
//!     "- tool: diag.check\n\n",
//!     "Run check.\n\n",
//!     "## Step confirm: Confirm\n",
//!     "- kind: human_gate\n\n",
//!     "Approve.\n",
//! );
//! let spec = parse_sop(sop_md).expect("valid SOP");
//! let runner = SopRunner::new(DemoExecutor);
//!
//! let rt = tokio::runtime::Builder::new_current_thread()
//!     .enable_all()
//!     .build()
//!     .expect("runtime");
//! rt.block_on(async {
//!     let (paused, cp) = runner.start(&spec, json!({})).await.expect("start");
//!     assert!(matches!(paused.state, RunState::Suspended { .. }));
//!     let (done, next_cp) = runner
//!         .resume(&spec, cp.expect("checkpoint"), HumanDecision::approve("alice@example.com"))
//!         .await
//!         .expect("resume");
//!     assert_eq!(done.state, RunState::Completed);
//!     assert!(next_cp.is_none());
//! });
//! ```

pub mod executor;
pub mod runner;
pub mod types;

pub use executor::{StepExecutionError, StepExecutionOutput, StepExecutor, StepInvocation};
pub use runner::{evaluate_condition, schedule_matches_utc, SopRunner};
pub use types::{
    ExecutionTrace, HumanDecision, RunCheckpoint, RunState, RuntimeError, StepOutcome, StepTrace,
};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use async_trait::async_trait;
    use serde_json::{json, Value};
    use waybook_spec::{parse_sop, Obligation, RiskTier, SopSpec, SopStep, StepKind};

    use super::*;

    struct MockExecutor {
        fail_tool: Option<String>,
        consent_tool: Option<String>,
    }

    impl MockExecutor {
        fn ok() -> Self {
            Self {
                fail_tool: None,
                consent_tool: None,
            }
        }
    }

    #[async_trait]
    impl StepExecutor for MockExecutor {
        async fn run_tool(
            &self,
            invocation: &StepInvocation,
            tool: &str,
            _input: &Value,
        ) -> Result<StepExecutionOutput, StepExecutionError> {
            if self.consent_tool.as_deref() == Some(tool) {
                return Err(StepExecutionError::ConsentRequired {
                    action: tool.to_string(),
                    summary: format!("approve {tool}"),
                    params_digest: "deadbeef".into(),
                    principal_id: "alice@example.com".into(),
                });
            }
            if self.fail_tool.as_deref() == Some(tool) {
                return Err(StepExecutionError::ToolFailed(format!("{tool} timed out")));
            }
            Ok(StepExecutionOutput {
                value: json!({
                    "tool": tool,
                    "step_id": invocation.step_id,
                    "status": "ok"
                }),
                audit_seq: Some(42),
                audit_hash: Some("0123456789abcdef".into()),
                consent_nonce: Some("nonce-123".into()),
            })
        }

        async fn run_agent(
            &self,
            invocation: &StepInvocation,
            step: &SopStep,
            _context: &Value,
        ) -> Result<StepExecutionOutput, StepExecutionError> {
            Ok(json!({
                "summary": format!("analyzed {}", step.id),
                "allowed_count": invocation.allowed_tools.len(),
            })
            .into())
        }
    }

    const SOP_MD: &str = r#"---
id: sop-demo
title: "Demo SOP"
version: "1.0.0"
owner: "@ops"
review_cycle_days: 30
risk_tier: l2_human_consent
allowed_tools: [diag.check, diag.optional, diag.fix]
---

## Step check: Check State
- kind: deterministic
- obligation: MUST
- tool: diag.check

Run diagnostics.

## Step optional_probe: Optional Telemetry
- kind: deterministic
- obligation: SHOULD
- tool: diag.optional

Collect optional extra metrics.

## Step confirm: Confirm Fix
- kind: human_gate
- obligation: MUST

Approve applying fix.

## Step fix: Apply Fix
- kind: deterministic
- obligation: MUST
- tool: diag.fix

Apply fix.
"#;

    #[tokio::test]
    async fn suspends_at_human_gate_and_resumes_with_audit_linkage() {
        let spec = parse_sop(SOP_MD).unwrap();
        let runner = SopRunner::new(MockExecutor::ok());

        let (paused, cp) = runner.start(&spec, json!({})).await.unwrap();
        assert_eq!(
            paused.state,
            RunState::Suspended {
                step_id: "confirm".into(),
                prompt: "Approve applying fix.".into(),
            }
        );
        let cp = cp.unwrap();
        assert_eq!(cp.suspended_step_id, "confirm");
        assert_eq!(cp.spec_digest, spec.digest());

        let serialized = serde_json::to_string(&cp).unwrap();
        let restored: RunCheckpoint = serde_json::from_str(&serialized).unwrap();

        // Routine approval note MUST NOT set human_intervened = true.
        let decision =
            HumanDecision::approve("alice@example.com").with_note("looks good per change ticket");
        let (done, next_cp) = runner.resume(&spec, restored, decision).await.unwrap();
        assert_eq!(done.state, RunState::Completed);
        assert!(next_cp.is_none());
        assert_eq!(done.steps.len(), 4);
        assert_eq!(done.steps[0].audit_seq, Some(42));
        assert_eq!(
            done.steps[0].audit_hash.as_deref(),
            Some("0123456789abcdef")
        );
        assert_eq!(done.steps[0].consent_nonce.as_deref(), Some("nonce-123"));
        assert!(!done.steps[2].human_intervened);
        assert_eq!(
            done.steps[2].intervention_note.as_deref(),
            Some("looks good per change ticket")
        );
    }

    #[tokio::test]
    async fn human_override_and_rejection_set_human_intervened() {
        let spec = parse_sop(SOP_MD).unwrap();
        let runner = SopRunner::new(MockExecutor::ok());

        let (_, cp) = runner.start(&spec, json!({})).await.unwrap();
        let cp = cp.unwrap();
        let (override_done, _) = runner
            .resume(
                &spec,
                cp.clone(),
                HumanDecision::approve("alice@example.com")
                    .with_note("manually flushed cache first")
                    .with_override(true),
            )
            .await
            .unwrap();
        assert!(override_done.steps[2].human_intervened);

        let (rejected, next_cp) = runner
            .resume(
                &spec,
                cp,
                HumanDecision::reject("bob@example.com", "maintenance window closed"),
            )
            .await
            .unwrap();
        assert!(next_cp.is_none());
        assert!(
            matches!(rejected.state, RunState::Escalated { ref step_id, .. } if step_id == "confirm")
        );
        assert!(rejected.steps[2].human_intervened);
        assert!(matches!(
            rejected.steps[2].outcome,
            StepOutcome::RejectedByHuman { .. }
        ));
    }

    #[tokio::test]
    async fn rejects_tampered_checkpoint_digest_version_step_kind_and_empty_approver() {
        let spec = parse_sop(SOP_MD).unwrap();
        let runner = SopRunner::new(MockExecutor::ok());
        let (_, cp) = runner.start(&spec, json!({})).await.unwrap();
        let cp = cp.unwrap();

        // Modified SOP (TOCTOU edit between suspend and resume).
        let edited_spec =
            parse_sop(&SOP_MD.replace("Apply fix.", "Apply unrestricted fix.")).unwrap();
        let err = runner
            .resume(
                &edited_spec,
                cp.clone(),
                HumanDecision::approve("alice@example.com"),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, RuntimeError::SpecDigestMismatch { .. }));

        // Version mismatch.
        let mut wrong_ver = cp.clone();
        wrong_ver.sop_version = "2.0.0".into();
        assert!(matches!(
            runner
                .resume(
                    &spec,
                    wrong_ver,
                    HumanDecision::approve("alice@example.com")
                )
                .await
                .unwrap_err(),
            RuntimeError::VersionMismatch { .. }
        ));

        // Wrong suspended_step_id.
        let mut wrong_step = cp.clone();
        wrong_step.suspended_step_id = "fix".into();
        assert!(matches!(
            runner
                .resume(
                    &spec,
                    wrong_step,
                    HumanDecision::approve("alice@example.com")
                )
                .await
                .unwrap_err(),
            RuntimeError::StepMismatch { .. }
        ));

        // Pointing checkpoint at a non-human-gate step.
        let mut not_gate = cp.clone();
        not_gate.next_step_index = 3;
        not_gate.suspended_step_id = "fix".into();
        assert!(matches!(
            runner
                .resume(&spec, not_gate, HumanDecision::approve("alice@example.com"))
                .await
                .unwrap_err(),
            RuntimeError::CheckpointNotHumanGate { step_id, actual_kind: StepKind::Deterministic }
                if step_id == "fix"
        ));

        // Blank approver rejected.
        assert_eq!(
            runner
                .resume(&spec, cp, HumanDecision::approve("   "))
                .await
                .unwrap_err(),
            RuntimeError::MissingApprover
        );
    }

    #[tokio::test]
    async fn rejects_non_object_initial_context() {
        let spec = parse_sop(SOP_MD).unwrap();
        let runner = SopRunner::new(MockExecutor::ok());
        let err = runner
            .start(&spec, json!(["not", "an", "object"]))
            .await
            .unwrap_err();
        assert_eq!(err, RuntimeError::InvalidInitialContext);
    }

    #[tokio::test]
    async fn enforces_allowed_tools_on_both_deterministic_and_agentic_steps() {
        let runner = SopRunner::new(MockExecutor::ok());

        let det_spec = SopSpec {
            id: "sop-det-escape".into(),
            title: "Det Escape".into(),
            version: "1.0.0".into(),
            owner: "@ops".into(),
            review_cycle_days: 30,
            risk_tier: RiskTier::L0ReadOnly,
            allowed_tools: vec!["diag.check".into()],
            triggers: vec![],
            schedule: None,
            escalation: None,
            steps: vec![SopStep {
                id: "bad_det".into(),
                title: "Bad Det".into(),
                kind: StepKind::Deterministic,
                obligation: Obligation::Must,
                tool: Some("shell.exec".into()),
                when: None,
                retry_max: 0,
                retry_backoff_ms: 0,
                timeout_ms: None,
                instructions: "Attempt unallowlisted deterministic tool.".into(),
            }],
        };
        assert_eq!(
            runner.start(&det_spec, json!({})).await.unwrap_err(),
            RuntimeError::ToolNotAllowlisted {
                step_id: "bad_det".into(),
                tool: "shell.exec".into(),
            }
        );

        let agentic_spec = SopSpec {
            id: "sop-agent-escape".into(),
            title: "Agent Escape".into(),
            version: "1.0.0".into(),
            owner: "@ops".into(),
            review_cycle_days: 30,
            risk_tier: RiskTier::L0ReadOnly,
            allowed_tools: vec!["diag.check".into()],
            triggers: vec![],
            schedule: None,
            escalation: None,
            steps: vec![SopStep {
                id: "bad_agent".into(),
                title: "Bad Agent".into(),
                kind: StepKind::Agentic,
                obligation: Obligation::Must,
                tool: Some("shell.exec".into()),
                when: None,
                retry_max: 0,
                retry_backoff_ms: 0,
                timeout_ms: None,
                instructions: "Attempt unallowlisted agentic tool.".into(),
            }],
        };
        assert_eq!(
            runner.start(&agentic_spec, json!({})).await.unwrap_err(),
            RuntimeError::ToolNotAllowlisted {
                step_id: "bad_agent".into(),
                tool: "shell.exec".into(),
            }
        );
    }

    #[tokio::test]
    async fn respects_obligation_soft_fail_and_must_escalation_and_consent_required() {
        let spec = parse_sop(SOP_MD).unwrap();

        // SHOULD step fails -> soft_failed, continues to human_gate!
        let soft_runner = SopRunner::new(MockExecutor {
            fail_tool: Some("diag.optional".into()),
            consent_tool: None,
        });
        let (paused, cp) = soft_runner.start(&spec, json!({})).await.unwrap();
        assert!(
            matches!(paused.state, RunState::Suspended { ref step_id, .. } if step_id == "confirm")
        );
        assert!(matches!(
            paused.steps[1].outcome,
            StepOutcome::SoftFailed { .. }
        ));
        assert!(cp.is_some());

        // MUST step fails -> escalates with preserved failure context.
        let must_runner = SopRunner::new(MockExecutor {
            fail_tool: Some("diag.check".into()),
            consent_tool: None,
        });
        let (escalated, cp) = must_runner.start(&spec, json!({})).await.unwrap();
        assert!(cp.is_none());
        assert!(
            matches!(escalated.state, RunState::Escalated { ref step_id, .. } if step_id == "check")
        );
        assert_eq!(escalated.steps[0].output["error"], "diag.check timed out");

        // ConsentRequired preserves typed challenge fields on StepTrace and escalates.
        let consent_runner = SopRunner::new(MockExecutor {
            fail_tool: None,
            consent_tool: Some("diag.fix".into()),
        });
        let (_, cp) = consent_runner.start(&spec, json!({})).await.unwrap();
        let (escalated, next_cp) = consent_runner
            .resume(
                &spec,
                cp.unwrap(),
                HumanDecision::approve("alice@example.com"),
            )
            .await
            .unwrap();
        assert!(next_cp.is_none());
        assert!(matches!(
            escalated.steps[3].outcome,
            StepOutcome::ConsentRequired {
                ref action,
                ref params_digest,
                ref principal_id,
                ..
            } if action == "diag.fix" && params_digest == "deadbeef" && principal_id == "alice@example.com"
        ));
    }

    #[tokio::test]
    async fn handles_multiple_sequential_human_gates_with_checkpoint_chaining() {
        let multi_gate_md = r#"---
id: sop-two-gates
title: "Two Gate Workflow"
version: "1.0.0"
owner: "@ops"
review_cycle_days: 30
risk_tier: l2_human_consent
allowed_tools: [stage.run, activate.run]
---

## Step gate_one: Approve Staging
- kind: human_gate
- obligation: MUST

Approve staging.

## Step stage: Stage Change
- kind: deterministic
- obligation: MUST
- tool: stage.run

Stage change.

## Step gate_two: Approve Activation
- kind: human_gate
- obligation: MUST

Approve activation.

## Step activate: Activate Change
- kind: deterministic
- obligation: MUST
- tool: activate.run

Activate change.
"#;
        let spec = parse_sop(multi_gate_md).unwrap();
        let runner = SopRunner::new(MockExecutor::ok());

        let (p1, cp1) = runner
            .start(&spec, json!({ "env": "canary" }))
            .await
            .unwrap();
        assert!(
            matches!(p1.state, RunState::Suspended { ref step_id, .. } if step_id == "gate_one")
        );
        let cp1 = cp1.unwrap();
        assert_eq!(cp1.suspended_step_id, "gate_one");

        let (p2, cp2) = runner
            .resume(&spec, cp1, HumanDecision::approve("alice@example.com"))
            .await
            .unwrap();
        assert!(
            matches!(p2.state, RunState::Suspended { ref step_id, .. } if step_id == "gate_two")
        );
        let cp2 = cp2.unwrap();
        assert_eq!(cp2.suspended_step_id, "gate_two");
        assert!(cp2.context.get("stage").is_some());

        let (done, cp3) = runner
            .resume(&spec, cp2, HumanDecision::approve("bob@example.com"))
            .await
            .unwrap();
        assert_eq!(done.state, RunState::Completed);
        assert!(cp3.is_none());
        assert_eq!(done.steps.len(), 4);
    }

    #[tokio::test]
    async fn may_obligation_soft_fails_and_passes_failure_context_to_downstream_agent() {
        let md = r#"---
id: sop-may-step
title: "May Obligation Test"
version: "1.0.0"
owner: "@ops"
review_cycle_days: 30
allowed_tools: [diag.optional]
---

## Step opt: Optional Telemetry
- kind: deterministic
- obligation: MAY
- tool: diag.optional

Fetch optional telemetry.

## Step summarize: Summarize
- kind: agentic
- obligation: MUST

Summarize run.
"#;
        let spec = parse_sop(md).unwrap();
        let runner = SopRunner::new(MockExecutor {
            fail_tool: Some("diag.optional".into()),
            consent_tool: None,
        });
        let (done, cp) = runner.start(&spec, json!({})).await.unwrap();
        assert_eq!(done.state, RunState::Completed);
        assert!(cp.is_none());
        assert!(matches!(
            done.steps[0].outcome,
            StepOutcome::SoftFailed { .. }
        ));
        assert_eq!(done.steps[0].output["soft_failed"], true);
        assert_eq!(done.steps[0].output["obligation"], "MAY");
        assert_eq!(done.steps[1].outcome, StepOutcome::Succeeded);
    }

    #[tokio::test]
    async fn resume_rejects_sop_mismatch_and_out_of_bounds_index() {
        let spec = parse_sop(SOP_MD).unwrap();
        let runner = SopRunner::new(MockExecutor::ok());
        let (_, cp) = runner.start(&spec, json!({})).await.unwrap();
        let cp = cp.unwrap();

        let mut wrong_sop = cp.clone();
        wrong_sop.sop_id = "sop-other".into();
        assert!(matches!(
            runner
                .resume(
                    &spec,
                    wrong_sop,
                    HumanDecision::approve("alice@example.com")
                )
                .await
                .unwrap_err(),
            RuntimeError::SopMismatch { .. }
        ));

        let mut oob = cp;
        oob.next_step_index = 99;
        assert_eq!(
            runner
                .resume(&spec, oob, HumanDecision::approve("alice@example.com"))
                .await
                .unwrap_err(),
            RuntimeError::InvalidCheckpoint(99)
        );
    }

    #[tokio::test]
    async fn evaluates_when_conditions_retries_and_timeouts() {
        use std::sync::atomic::{AtomicU32, Ordering};
        use std::time::Duration;

        use chrono::TimeZone;
        use waybook_spec::CronSchedule;

        struct FlakyExecutor {
            attempts: AtomicU32,
            shortfall: i64,
            sleep_ms: u64,
        }

        #[async_trait]
        impl StepExecutor for FlakyExecutor {
            async fn run_tool(
                &self,
                _invocation: &StepInvocation,
                tool: &str,
                _input: &Value,
            ) -> Result<StepExecutionOutput, StepExecutionError> {
                if self.sleep_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(self.sleep_ms)).await;
                }
                if tool == "tallier.scan" {
                    let prev = self.attempts.fetch_add(1, Ordering::SeqCst);
                    if prev == 0 {
                        return Err(StepExecutionError::ToolFailed("transient bus error".into()));
                    }
                    return Ok(json!({ "shortfall_count": self.shortfall }).into());
                }
                Ok(json!({ "drafted": true }).into())
            }

            async fn run_agent(
                &self,
                _invocation: &StepInvocation,
                _step: &SopStep,
                _context: &Value,
            ) -> Result<StepExecutionOutput, StepExecutionError> {
                Ok(json!({ "ok": true }).into())
            }
        }

        let sop_md = r#"---
id: sop-opc-watch
title: "OPC Stock Watch"
version: "1.0.0"
owner: "@ops"
review_cycle_days: 30
schedule: "0 9 * * 1-5"
allowed_tools: [tallier.scan, tallier.draft_po]
---

## Step scan: Scan Warehouse
- kind: deterministic
- obligation: MUST
- tool: tallier.scan
- retry_max: 2
- retry_backoff_ms: 5
- timeout_ms: 500

Scan stock bins.

## Step draft: Draft Purchase Order
- kind: deterministic
- obligation: MUST
- tool: tallier.draft_po
- when: scan.shortfall_count > 0

Draft purchase order if any component is short.
"#;
        let spec = parse_sop(sop_md).unwrap();
        let cron = CronSchedule::parse(spec.schedule.as_deref().unwrap()).unwrap();
        let monday_9am = chrono::Utc.with_ymd_and_hms(2026, 12, 21, 9, 0, 0).unwrap();
        let sunday_9am = chrono::Utc.with_ymd_and_hms(2026, 12, 20, 9, 0, 0).unwrap();
        assert!(schedule_matches_utc(&cron, monday_9am));
        assert!(!schedule_matches_utc(&cron, sunday_9am));

        // Shortfall == 0: retry recovers on 2nd attempt, draft step is skipped!
        let runner_zero = SopRunner::new(FlakyExecutor {
            attempts: AtomicU32::new(0),
            shortfall: 0,
            sleep_ms: 0,
        });
        let (trace_zero, _) = runner_zero.start(&spec, json!({})).await.unwrap();
        assert_eq!(trace_zero.state, RunState::Completed);
        assert_eq!(trace_zero.steps[0].outcome, StepOutcome::Succeeded);
        assert!(matches!(
            trace_zero.steps[1].outcome,
            StepOutcome::Skipped { .. }
        ));

        // Shortfall == 3: draft step executes!
        let runner_short = SopRunner::new(FlakyExecutor {
            attempts: AtomicU32::new(0),
            shortfall: 3,
            sleep_ms: 0,
        });
        let (trace_short, _) = runner_short.start(&spec, json!({})).await.unwrap();
        assert_eq!(trace_short.state, RunState::Completed);
        assert_eq!(trace_short.steps[1].outcome, StepOutcome::Succeeded);

        // Timeout triggers failure and escalates.
        let fast_timeout_md = sop_md.replace("timeout_ms: 500", "timeout_ms: 15");
        let fast_spec = parse_sop(&fast_timeout_md).unwrap();
        let slow_runner = SopRunner::new(FlakyExecutor {
            attempts: AtomicU32::new(1),
            shortfall: 0,
            sleep_ms: 80,
        });
        let (timed_out, _) = slow_runner.start(&fast_spec, json!({})).await.unwrap();
        assert!(matches!(timed_out.state, RunState::Escalated { .. }));
    }
}
