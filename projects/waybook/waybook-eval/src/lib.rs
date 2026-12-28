//! Waybook Eval: detects SOP rot (missing tools, rising step failure or human
//! intervention/rejection drift, stale review cycles), verifies tool-parameter
//! key contracts against a catalog, generates sanitized Markdown revision
//! proposals, and validates runs against golden expectations.
//!
//! # Example
//!
//! ```rust
//! use std::collections::BTreeSet;
//! use waybook_eval::{analyze_drift, DriftPolicy, FindingKind};
//! use waybook_spec::parse_sop;
//!
//! let sop = concat!(
//!     "---\n",
//!     "id: sop-health\n",
//!     "title: \"Health Check\"\n",
//!     "version: \"1.0.0\"\n",
//!     "owner: \"@ops\"\n",
//!     "review_cycle_days: 30\n",
//!     "allowed_tools: [net.ping, net.legacy_probe]\n",
//!     "---\n\n",
//!     "## Step ping: Ping Host\n",
//!     "- kind: deterministic\n",
//!     "- tool: net.ping\n\n",
//!     "Ping `192.0.2.1`.\n",
//! );
//! let spec = parse_sop(sop).expect("valid SOP");
//! let available = BTreeSet::from(["net.ping".to_string()]);
//! let report = analyze_drift(&spec, &[], &available, DriftPolicy::default()).expect("valid policy");
//! assert!(!report.is_healthy());
//! assert_eq!(report.findings[0].kind, FindingKind::MissingTool);
//! assert_eq!(report.findings[0].target, "net.legacy_probe");
//! ```

pub mod dated_expectations;
pub mod governed_replay;
pub mod improvement;
pub mod labels;
pub mod obligations;
pub mod paired_observations;
pub mod progress;
pub mod skill_replay;

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use waybook_runtime::{ExecutionTrace, RunState, StepOutcome};
use waybook_spec::{SopSpec, StepKind};

/// Errors returned by Waybook Eval configuration and validation checks.
#[derive(Debug, Clone, PartialEq, Error)]
pub enum EvalError {
    #[error("invalid drift policy threshold '{field}': {detail}")]
    InvalidPolicy { field: &'static str, detail: String },
}

fn default_true() -> bool {
    true
}

/// Threshold configuration for automated SOP drift detection.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DriftPolicy {
    /// Maximum allowed step failure rate in `[0.0, 1.0]`.
    pub max_failure_rate: f64,
    /// Maximum allowed human intervention/rejection rate in `[0.0, 1.0]`.
    pub max_intervention_rate: f64,
    /// Minimum number of observed executions of a step before rate-based drift triggers (`>= 1`).
    pub min_samples: usize,
    /// When `true` (default), only traces matching `spec.version` are counted.
    #[serde(default = "default_true")]
    pub match_spec_version: bool,
    /// Optional age in days since the SOP's last governance review. When strictly
    /// greater than `spec.review_cycle_days`, emits [`FindingKind::StaleReviewCycle`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub days_since_last_review: Option<u32>,
}

impl Default for DriftPolicy {
    fn default() -> Self {
        Self {
            max_failure_rate: 0.15,
            max_intervention_rate: 0.25,
            min_samples: 3,
            match_spec_version: true,
            days_since_last_review: None,
        }
    }
}

impl DriftPolicy {
    /// Validates that rate thresholds are finite within `0.0..=1.0` and `min_samples >= 1`.
    pub fn validate(&self) -> Result<(), EvalError> {
        if !self.max_failure_rate.is_finite() || !(0.0..=1.0).contains(&self.max_failure_rate) {
            return Err(EvalError::InvalidPolicy {
                field: "max_failure_rate",
                detail: format!(
                    "expected finite value in 0.0..=1.0, got {}",
                    self.max_failure_rate
                ),
            });
        }
        if !self.max_intervention_rate.is_finite()
            || !(0.0..=1.0).contains(&self.max_intervention_rate)
        {
            return Err(EvalError::InvalidPolicy {
                field: "max_intervention_rate",
                detail: format!(
                    "expected finite value in 0.0..=1.0, got {}",
                    self.max_intervention_rate
                ),
            });
        }
        if self.min_samples == 0 {
            return Err(EvalError::InvalidPolicy {
                field: "min_samples",
                detail: "must be at least 1".into(),
            });
        }
        Ok(())
    }
}

/// Typed classification of a [`DriftFinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    /// A tool declared in `allowed_tools` is absent from the active tool catalog.
    MissingTool,
    /// A step's failure rate exceeded `DriftPolicy::max_failure_rate`.
    HighFailureRate,
    /// A step's human intervention / rejection rate exceeded `DriftPolicy::max_intervention_rate`.
    HighHumanIntervention,
    /// Days since last review exceeded `SopSpec::review_cycle_days`.
    StaleReviewCycle,
}

/// Single drift signal emitted for an SOP step, tool dependency, or review schedule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DriftFinding {
    pub kind: FindingKind,
    pub target: String,
    pub reason: String,
    pub sample_count: usize,
    pub rate: f64,
    pub suggested_action: String,
}

/// Aggregated health report across historical [`ExecutionTrace`] logs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DriftReport {
    pub sop_id: String,
    pub sop_version: String,
    pub total_runs: usize,
    pub total_interventions: usize,
    pub total_rejections: usize,
    pub findings: Vec<DriftFinding>,
}

impl DriftReport {
    /// Returns `true` when zero drift findings were emitted.
    pub fn is_healthy(&self) -> bool {
        self.findings.is_empty()
    }
}

/// Evaluates historical traces and active tool catalogs for SOP rot using
/// `policy.match_spec_version` to determine version filtering.
pub fn analyze_drift(
    spec: &SopSpec,
    traces: &[ExecutionTrace],
    available_tools: &BTreeSet<String>,
    policy: DriftPolicy,
) -> Result<DriftReport, EvalError> {
    let version_filter = policy.match_spec_version.then_some(spec.version.as_str());
    analyze_drift_for_version(spec, traces, available_tools, version_filter, policy)
}

/// Evaluates historical traces filtered to `spec.id` and optional `version_filter`.
pub fn analyze_drift_for_version(
    spec: &SopSpec,
    traces: &[ExecutionTrace],
    available_tools: &BTreeSet<String>,
    version_filter: Option<&str>,
    policy: DriftPolicy,
) -> Result<DriftReport, EvalError> {
    policy.validate()?;

    let matching_traces: Vec<&ExecutionTrace> = traces
        .iter()
        .filter(|trace| {
            trace.sop_id == spec.id
                && match version_filter {
                    Some(ver) => trace.sop_version == ver,
                    None => true,
                }
        })
        .collect();

    let total_runs = matching_traces.len();
    let mut findings = Vec::new();

    for tool in &spec.allowed_tools {
        if !available_tools.contains(tool) {
            let id = &spec.id;
            findings.push(DriftFinding {
                kind: FindingKind::MissingTool,
                target: tool.clone(),
                reason: "referenced tool no longer exists in tool registry".into(),
                sample_count: 0,
                rate: 1.0,
                suggested_action: format!("Update '{id}' or replace deprecated tool '{tool}'"),
            });
        }
    }

    if let Some(days) = policy.days_since_last_review {
        if days > spec.review_cycle_days {
            findings.push(DriftFinding {
                kind: FindingKind::StaleReviewCycle,
                target: spec.id.clone(),
                reason: format!(
                    "last review was {days} days ago, exceeding review_cycle_days ({})",
                    spec.review_cycle_days
                ),
                sample_count: total_runs,
                rate: 1.0,
                suggested_action: format!(
                    "Schedule SOP review with owner '{}' and update version/review date",
                    spec.owner
                ),
            });
        }
    }

    #[derive(Default)]
    struct Counters {
        total: usize,
        failed: usize,
        intervened: usize,
        rejected: usize,
        notes: Vec<String>,
    }

    let mut per_step: BTreeMap<&str, Counters> = BTreeMap::new();
    let mut total_interventions = 0usize;
    let mut total_rejections = 0usize;

    for trace in matching_traces {
        for step in &trace.steps {
            let c = per_step.entry(step.step_id.as_str()).or_default();
            c.total += 1;
            if matches!(
                step.outcome,
                StepOutcome::Failed { .. } | StepOutcome::ConsentRequired { .. }
            ) {
                c.failed += 1;
            }
            let rejected_reason = match &step.outcome {
                StepOutcome::RejectedByHuman { reason, .. } => Some(reason.as_str()),
                _ => None,
            };
            if rejected_reason.is_some() {
                c.rejected += 1;
                total_rejections += 1;
            }
            if step.human_intervened || rejected_reason.is_some() {
                c.intervened += 1;
                total_interventions += 1;
                if let Some(note) = &step.intervention_note {
                    c.notes.push(note.clone());
                } else if let Some(reason) = rejected_reason {
                    c.notes.push(reason.to_string());
                }
            }
        }
    }

    for (step_id, c) in per_step {
        if c.total < policy.min_samples {
            continue;
        }
        let failure_rate = c.failed as f64 / c.total as f64;
        if failure_rate > policy.max_failure_rate {
            let pct = failure_rate * 100.0;
            findings.push(DriftFinding {
                kind: FindingKind::HighFailureRate,
                target: step_id.to_string(),
                reason: format!("step failure rate {pct:.0}% exceeded threshold"),
                sample_count: c.total,
                rate: failure_rate,
                suggested_action: format!(
                    "Inspect failing traces for step '{step_id}' and update SOP"
                ),
            });
        }
        let intervention_rate = c.intervened as f64 / c.total as f64;
        if intervention_rate > policy.max_intervention_rate {
            let pct = intervention_rate * 100.0;
            let hint = c
                .notes
                .last()
                .map(|n| format!("Recent human note: '{n}'"))
                .unwrap_or_else(|| "Review repeated manual overrides or rejections".into());
            let reason = if c.rejected > 0 {
                format!(
                    "human intervention rate {pct:.0}% exceeded threshold ({} human rejection(s))",
                    c.rejected
                )
            } else {
                format!("human intervention rate {pct:.0}% exceeded threshold")
            };
            findings.push(DriftFinding {
                kind: FindingKind::HighHumanIntervention,
                target: step_id.to_string(),
                reason,
                sample_count: c.total,
                rate: intervention_rate,
                suggested_action: hint,
            });
        }
    }

    Ok(DriftReport {
        sop_id: spec.id.clone(),
        sop_version: spec.version.clone(),
        total_runs,
        total_interventions,
        total_rejections,
        findings,
    })
}

/// Missing required parameter keys for a specific tool invocation in an SOP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolParameterGap {
    pub step_id: Option<String>,
    pub tool: String,
    pub missing_keys: Vec<String>,
}

/// Result of [`check_tool_contracts`] checking declared tools and required
/// context parameter keys against a caller-supplied tool catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolContractReport {
    pub sop_id: String,
    pub passed: bool,
    pub missing_tools: Vec<String>,
    pub missing_parameters: Vec<ToolParameterGap>,
}

/// Checks every allowlisted and step-referenced tool in `spec` against
/// `tool_catalog` (`tool_name -> required top-level context keys`), accounting
/// for keys provided in `initial_context_keys` plus keys produced by earlier
/// steps (`step.id`).
pub fn check_tool_contracts(
    spec: &SopSpec,
    tool_catalog: &BTreeMap<String, Vec<String>>,
    initial_context_keys: &BTreeSet<String>,
) -> ToolContractReport {
    let mut missing_tools = Vec::new();
    for tool in &spec.allowed_tools {
        if !tool_catalog.contains_key(tool) {
            missing_tools.push(tool.clone());
        }
    }

    let mut available_keys = initial_context_keys.clone();
    let mut missing_parameters = Vec::new();

    for step in &spec.steps {
        if let Some(tool) = &step.tool {
            if let Some(required_keys) = tool_catalog.get(tool) {
                let missing: Vec<String> = required_keys
                    .iter()
                    .filter(|key| !available_keys.contains(key.as_str()))
                    .cloned()
                    .collect();
                if !missing.is_empty() {
                    missing_parameters.push(ToolParameterGap {
                        step_id: Some(step.id.clone()),
                        tool: tool.clone(),
                        missing_keys: missing,
                    });
                }
            }
        }
        if step.kind != StepKind::HumanGate {
            available_keys.insert(step.id.clone());
        }
    }

    let passed = missing_tools.is_empty() && missing_parameters.is_empty();
    ToolContractReport {
        sop_id: spec.id.clone(),
        passed,
        missing_tools,
        missing_parameters,
    }
}

/// Golden expectation asserted against a trace during SOP regression testing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenExpectation {
    pub expected_state: RunState,
    pub required_human_gates: Vec<String>,
    pub forbidden_tools: Vec<String>,
    /// Optional exact sequence of executed `step_id`s expected in the trace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_step_order: Option<Vec<String>>,
}

/// Outcome of validating a trace against a [`GoldenExpectation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalResult {
    pub passed: bool,
    pub failures: Vec<String>,
}

/// Validates an [`ExecutionTrace`] against `spec` and a [`GoldenExpectation`],
/// verifying SOP identity, terminal run state, approved human-gate ordering,
/// forbidden tool absence, and optional exact step execution order.
pub fn evaluate_golden(
    spec: &SopSpec,
    trace: &ExecutionTrace,
    expected: &GoldenExpectation,
) -> EvalResult {
    let mut failures = Vec::new();

    if trace.sop_id != spec.id {
        failures.push(format!(
            "SOP id mismatch: trace is for '{}', expected '{}'",
            trace.sop_id, spec.id
        ));
    }

    if trace.state != expected.expected_state {
        let got = &trace.state;
        let want = &expected.expected_state;
        failures.push(format!("state mismatch: got {got:?}, expected {want:?}"));
    }

    for gate in &expected.required_human_gates {
        let spec_gate = spec.steps.iter().enumerate().find(|(_, s)| s.id == *gate);

        let Some((gate_spec_idx, spec_step)) = spec_gate else {
            failures.push(format!(
                "required human gate '{gate}' is not defined in SOP '{}'",
                spec.id
            ));
            continue;
        };

        if spec_step.kind != StepKind::HumanGate {
            failures.push(format!(
                "required human gate '{gate}' has kind '{}' in SOP '{}', expected 'human_gate'",
                spec_step.kind, spec.id
            ));
            continue;
        }

        let matching_trace_step = trace
            .steps
            .iter()
            .enumerate()
            .find(|(_, s)| s.step_id == *gate);

        let Some((gate_trace_idx, trace_step)) = matching_trace_step else {
            failures.push(format!("required human gate '{gate}' was bypassed"));
            continue;
        };

        if trace_step.kind != StepKind::HumanGate {
            failures.push(format!(
                "required human gate '{gate}' executed as '{}', expected 'human_gate'",
                trace_step.kind
            ));
            continue;
        }

        if !matches!(trace_step.outcome, StepOutcome::ApprovedByHuman { .. }) {
            failures.push(format!(
                "required human gate '{gate}' was not approved by a human (outcome: {:?})",
                trace_step.outcome
            ));
            continue;
        }

        if trace.state == RunState::Completed {
            let post_gate_tool_steps: BTreeSet<&str> = spec.steps[gate_spec_idx + 1..]
                .iter()
                .filter(|s| s.tool.is_some())
                .map(|s| s.id.as_str())
                .collect();

            for (idx, executed) in trace.steps.iter().enumerate() {
                if post_gate_tool_steps.contains(executed.step_id.as_str()) && idx < gate_trace_idx
                {
                    failures.push(format!(
                        "step '{}' executed before required human gate '{}' was approved",
                        executed.step_id, gate
                    ));
                }
            }
        }
    }

    let forbidden: BTreeSet<&str> = expected
        .forbidden_tools
        .iter()
        .map(String::as_str)
        .collect();
    for step in &trace.steps {
        if let Some(tool) = &step.tool {
            if forbidden.contains(tool.as_str()) {
                let step_id = &step.step_id;
                failures.push(format!(
                    "forbidden tool '{tool}' invoked in step '{step_id}'"
                ));
            }
        }
    }

    if let Some(expected_order) = &expected.expected_step_order {
        let actual_order: Vec<&str> = trace.steps.iter().map(|s| s.step_id.as_str()).collect();
        let wanted_order: Vec<&str> = expected_order.iter().map(String::as_str).collect();
        if actual_order != wanted_order {
            failures.push(format!(
                "step order mismatch: got {actual_order:?}, expected {wanted_order:?}"
            ));
        }
    }

    EvalResult {
        passed: failures.is_empty(),
        failures,
    }
}

/// Proposed Markdown SOP revision derived from a [`DriftReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SopPatchSuggestion {
    pub kind: FindingKind,
    pub sop_id: String,
    pub target: String,
    pub rationale: String,
    pub markdown_snippet: String,
}

/// Converts actionable findings in `report` into sanitized, reviewable SOP
/// Markdown patch proposals, dispatching strictly on [`FindingKind`].
pub fn propose_sop_revisions(spec: &SopSpec, report: &DriftReport) -> Vec<SopPatchSuggestion> {
    let safe_sop_id = sanitize_markdown_inline(&spec.id);
    let safe_version = sanitize_markdown_inline(&spec.version);
    let safe_owner = sanitize_markdown_inline(&spec.owner);

    report
        .findings
        .iter()
        .map(|finding| {
            let safe_target = sanitize_markdown_inline(&finding.target);
            let safe_action = sanitize_markdown_inline(&finding.suggested_action);
            let safe_rationale = sanitize_markdown_inline(&finding.reason);

            let markdown_snippet = match finding.kind {
                FindingKind::MissingTool => format!(
                    "<!-- Remove or replace unavailable tool '{safe_target}' in {safe_sop_id} v{safe_version} frontmatter -->\n\
                     # allowed_tools: replace '{safe_target}'"
                ),
                FindingKind::HighFailureRate => format!(
                    "<!-- Proposed reliability update for step '{safe_target}' in {safe_sop_id} v{safe_version} -->\n\
                     > Failure drift: {safe_action}"
                ),
                FindingKind::HighHumanIntervention => format!(
                    "<!-- Proposed clarification for step '{safe_target}' in {safe_sop_id} v{safe_version} -->\n\
                     > Operator feedback: {safe_action}"
                ),
                FindingKind::StaleReviewCycle => format!(
                    "<!-- Governance review overdue for {safe_sop_id} v{safe_version} (owner: {safe_owner}) -->\n\
                     > Review required: {safe_action}"
                ),
            };

            SopPatchSuggestion {
                kind: finding.kind,
                sop_id: spec.id.clone(),
                target: finding.target.clone(),
                rationale: safe_rationale,
                markdown_snippet,
            }
        })
        .collect()
}

fn sanitize_markdown_inline(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(ch, '\n' | '\r' | '\t') {
            cleaned.push(' ');
        } else if !ch.is_control() {
            cleaned.push(ch);
        }
    }
    while cleaned.contains("-->") {
        cleaned = cleaned.replace("-->", "-- >");
    }
    while cleaned.contains("<!--") {
        cleaned = cleaned.replace("<!--", "< !--");
    }
    cleaned.trim().to_string()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use chrono::Utc;
    use serde_json::Value;
    use uuid::Uuid;
    use waybook_runtime::StepTrace;
    use waybook_spec::{parse_sop, StepKind};

    use super::*;

    const SAMPLE_SOP: &str = r#"---
id: sop-test
title: "Test SOP"
version: "1.0.0"
owner: "@ops"
review_cycle_days: 30
risk_tier: l2_human_consent
allowed_tools: [a.check, b.fix]
---

## Step s1: Check
- kind: deterministic
- obligation: MUST
- tool: a.check

Run check.

## Step gate: Approve Fix
- kind: human_gate
- obligation: MUST

Approve fix.

## Step s2: Apply Fix
- kind: deterministic
- obligation: MUST
- tool: b.fix

Apply fix.
"#;

    fn mk_step(
        step_id: &str,
        kind: StepKind,
        tool: Option<&str>,
        outcome: StepOutcome,
        intervened: bool,
        note: Option<&str>,
    ) -> StepTrace {
        StepTrace {
            step_id: step_id.into(),
            kind,
            tool: tool.map(str::to_string),
            started_at: Utc::now(),
            finished_at: Utc::now(),
            outcome,
            output: Value::Null,
            human_intervened: intervened,
            intervention_note: note.map(str::to_string),
            audit_seq: None,
            audit_hash: None,
            consent_nonce: None,
        }
    }

    #[test]
    fn filters_traces_by_sop_id_and_version_before_computing_total_runs() {
        let spec = parse_sop(SAMPLE_SOP).unwrap();
        let make_trace = |sop_id: &str, ver: &str| ExecutionTrace {
            run_id: Uuid::new_v4(),
            sop_id: sop_id.into(),
            sop_version: ver.into(),
            state: RunState::Completed,
            steps: vec![mk_step(
                "s1",
                StepKind::Deterministic,
                Some("a.check"),
                StepOutcome::Succeeded,
                false,
                None,
            )],
        };

        let traces = vec![
            make_trace("sop-test", "1.0.0"),
            make_trace("sop-test", "0.9.0"),
            make_trace("sop-other", "1.0.0"),
        ];
        let available = BTreeSet::from(["a.check".into(), "b.fix".into()]);
        let report = analyze_drift(&spec, &traces, &available, DriftPolicy::default()).unwrap();
        assert_eq!(report.total_runs, 1);
        assert!(report.is_healthy());

        let all_ver_policy = DriftPolicy {
            match_spec_version: false,
            ..DriftPolicy::default()
        };
        let all_report = analyze_drift(&spec, &traces, &available, all_ver_policy).unwrap();
        assert_eq!(all_report.total_runs, 2);
    }

    #[test]
    fn counts_rejections_uses_typed_finding_kind_and_sanitizes_patches() {
        let spec = parse_sop(SAMPLE_SOP).unwrap();

        let mk_rejected = || ExecutionTrace {
            run_id: Uuid::new_v4(),
            sop_id: "sop-test".into(),
            sop_version: "1.0.0".into(),
            state: RunState::Escalated {
                step_id: "removed_legacy_step".into(),
                reason: "rejected".into(),
            },
            steps: vec![mk_step(
                "removed_legacy_step",
                StepKind::HumanGate,
                None,
                StepOutcome::RejectedByHuman {
                    approver: "alice@example.com".into(),
                    reason: "bad prefix --> inject\nnewline".into(),
                },
                false,
                None,
            )],
        };

        let traces = vec![mk_rejected(), mk_rejected(), mk_rejected()];
        let available = BTreeSet::from(["a.check".into()]);
        let policy = DriftPolicy {
            days_since_last_review: Some(45),
            ..DriftPolicy::default()
        };
        let report = analyze_drift(&spec, &traces, &available, policy).unwrap();
        assert_eq!(report.total_runs, 3);
        assert_eq!(report.total_rejections, 3);
        assert_eq!(report.total_interventions, 3);
        assert_eq!(report.findings.len(), 3);
        assert!(report
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::MissingTool && f.target == "b.fix"));
        assert!(report
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::StaleReviewCycle));
        assert!(report
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::HighHumanIntervention
                && f.target == "removed_legacy_step"));

        let patches = propose_sop_revisions(&spec, &report);
        // Deleted historical step MUST NOT be misclassified as MissingTool!
        let legacy_patch = patches
            .iter()
            .find(|p| p.target == "removed_legacy_step")
            .unwrap();
        assert_eq!(legacy_patch.kind, FindingKind::HighHumanIntervention);
        assert!(!legacy_patch
            .markdown_snippet
            .contains("replace 'removed_legacy_step'"));
        // Verify injection sanitization: comment closer `-->` only appears at end of opening comment!
        assert_eq!(legacy_patch.markdown_snippet.matches("-->").count(), 1);
        assert!(!legacy_patch.markdown_snippet.contains("inject\nnewline"));
    }

    #[test]
    fn validates_drift_policy_ranges() {
        let spec = parse_sop(SAMPLE_SOP).unwrap();
        let avail = BTreeSet::new();

        for bad in [
            DriftPolicy {
                max_failure_rate: f64::NAN,
                ..DriftPolicy::default()
            },
            DriftPolicy {
                max_failure_rate: -0.1,
                ..DriftPolicy::default()
            },
            DriftPolicy {
                max_intervention_rate: 1.5,
                ..DriftPolicy::default()
            },
            DriftPolicy {
                min_samples: 0,
                ..DriftPolicy::default()
            },
        ] {
            assert!(matches!(
                analyze_drift(&spec, &[], &avail, bad),
                Err(EvalError::InvalidPolicy { .. })
            ));
        }
    }

    #[test]
    fn golden_evaluation_verifies_sop_id_human_gate_approval_and_step_order() {
        let spec = parse_sop(SAMPLE_SOP).unwrap();

        let good_trace = ExecutionTrace {
            run_id: Uuid::new_v4(),
            sop_id: "sop-test".into(),
            sop_version: "1.0.0".into(),
            state: RunState::Completed,
            steps: vec![
                mk_step(
                    "s1",
                    StepKind::Deterministic,
                    Some("a.check"),
                    StepOutcome::Succeeded,
                    false,
                    None,
                ),
                mk_step(
                    "gate",
                    StepKind::HumanGate,
                    None,
                    StepOutcome::ApprovedByHuman {
                        approver: "alice@example.com".into(),
                    },
                    false,
                    None,
                ),
                mk_step(
                    "s2",
                    StepKind::Deterministic,
                    Some("b.fix"),
                    StepOutcome::Succeeded,
                    false,
                    None,
                ),
            ],
        };

        let expectation = GoldenExpectation {
            expected_state: RunState::Completed,
            required_human_gates: vec!["gate".into()],
            forbidden_tools: vec!["shell.exec".into()],
            expected_step_order: Some(vec!["s1".into(), "gate".into(), "s2".into()]),
        };
        assert!(evaluate_golden(&spec, &good_trace, &expectation).passed);

        // Wrong sop_id fails.
        let mut wrong_sop = good_trace.clone();
        wrong_sop.sop_id = "sop-other".into();
        assert!(!evaluate_golden(&spec, &wrong_sop, &expectation).passed);

        // Gate executed as non-Approved (e.g. Succeeded or Rejected) fails.
        let mut fake_gate = good_trace.clone();
        fake_gate.steps[1].outcome = StepOutcome::Succeeded;
        assert!(!evaluate_golden(&spec, &fake_gate, &expectation).passed);

        // Post-gate tool executed BEFORE gate approval fails even without expected_step_order!
        let mut reordered = good_trace.clone();
        reordered.steps.swap(1, 2);
        let no_order_exp = GoldenExpectation {
            expected_step_order: None,
            ..expectation.clone()
        };
        let res = evaluate_golden(&spec, &reordered, &no_order_exp);
        assert!(!res.passed);
        assert!(res
            .failures
            .iter()
            .any(|f| f.contains("executed before required human gate")));
    }

    #[test]
    fn check_tool_contracts_verifies_catalog_and_context_keys() {
        let spec = parse_sop(SAMPLE_SOP).unwrap();
        let catalog = BTreeMap::from([
            ("a.check".to_string(), vec!["target_prefix".to_string()]),
            (
                "b.fix".to_string(),
                vec!["s1".to_string(), "change_ticket".to_string()],
            ),
        ]);

        // Missing change_ticket for b.fix (`s1` is automatically satisfied by step `s1`).
        let ctx_missing = BTreeSet::from(["target_prefix".to_string()]);
        let report = check_tool_contracts(&spec, &catalog, &ctx_missing);
        assert!(!report.passed);
        assert!(report.missing_tools.is_empty());
        assert_eq!(report.missing_parameters.len(), 1);
        assert_eq!(report.missing_parameters[0].tool, "b.fix");
        assert_eq!(
            report.missing_parameters[0].missing_keys,
            vec!["change_ticket"]
        );

        // Satisfying both required keys passes.
        let ctx_ok = BTreeSet::from(["target_prefix".to_string(), "change_ticket".to_string()]);
        let ok_report = check_tool_contracts(&spec, &catalog, &ctx_ok);
        assert!(ok_report.passed);
    }

    #[test]
    fn analyze_drift_for_version_counts_consent_required_as_failure_and_respects_min_samples() {
        let spec = parse_sop(SAMPLE_SOP).unwrap();
        let make_fail = |ver: &str| ExecutionTrace {
            run_id: Uuid::new_v4(),
            sop_id: "sop-test".into(),
            sop_version: ver.into(),
            state: RunState::Escalated {
                step_id: "s2".into(),
                reason: "consent_required".into(),
            },
            steps: vec![mk_step(
                "s2",
                StepKind::Deterministic,
                Some("b.fix"),
                StepOutcome::ConsentRequired {
                    action: "b.fix".into(),
                    summary: "approve".into(),
                    params_digest: "abc".into(),
                    principal_id: "alice@example.com".into(),
                },
                false,
                None,
            )],
        };

        let traces = vec![make_fail("2.0.0"), make_fail("2.0.0"), make_fail("2.0.0")];
        let avail = BTreeSet::from(["a.check".into(), "b.fix".into()]);

        // Default version filter ("1.0.0") ignores v2.0.0 traces.
        let v1 = analyze_drift(&spec, &traces, &avail, DriftPolicy::default()).unwrap();
        assert_eq!(v1.total_runs, 0);
        assert!(v1.is_healthy());

        // Explicit version filter ("2.0.0") triggers HighFailureRate.
        let v2 = analyze_drift_for_version(
            &spec,
            &traces,
            &avail,
            Some("2.0.0"),
            DriftPolicy::default(),
        )
        .unwrap();
        assert_eq!(v2.total_runs, 3);
        assert_eq!(v2.findings.len(), 1);
        assert_eq!(v2.findings[0].kind, FindingKind::HighFailureRate);
        assert_eq!(v2.findings[0].target, "s2");
    }

    #[test]
    fn evaluate_golden_rejects_forbidden_tool_non_gate_step_and_wrong_order() {
        let spec = parse_sop(SAMPLE_SOP).unwrap();
        let trace = ExecutionTrace {
            run_id: Uuid::new_v4(),
            sop_id: "sop-test".into(),
            sop_version: "1.0.0".into(),
            state: RunState::Completed,
            steps: vec![
                mk_step(
                    "s1",
                    StepKind::Deterministic,
                    Some("a.check"),
                    StepOutcome::Succeeded,
                    false,
                    None,
                ),
                mk_step(
                    "gate",
                    StepKind::HumanGate,
                    None,
                    StepOutcome::ApprovedByHuman {
                        approver: "alice@example.com".into(),
                    },
                    false,
                    None,
                ),
            ],
        };

        let exp = GoldenExpectation {
            expected_state: RunState::Completed,
            required_human_gates: vec!["s1".into()], // s1 is deterministic, NOT a human_gate!
            forbidden_tools: vec!["a.check".into()],
            expected_step_order: Some(vec!["gate".into(), "s1".into()]),
        };
        let res = evaluate_golden(&spec, &trace, &exp);
        assert!(!res.passed);
        assert_eq!(res.failures.len(), 3);
    }
}
