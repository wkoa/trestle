//! Waybook Eval: detects SOP rot (rising failure or human-intervention drift,
//! broken tool contracts) and validates SOP runs against golden expectations.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use waybook_runtime::{ExecutionTrace, RunState, StepOutcome};
use waybook_spec::SopSpec;

/// Threshold configuration for automated SOP drift detection.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DriftPolicy {
    pub max_failure_rate: f64,
    pub max_intervention_rate: f64,
    pub min_samples: usize,
}

impl Default for DriftPolicy {
    fn default() -> Self {
        Self {
            max_failure_rate: 0.15,
            max_intervention_rate: 0.25,
            min_samples: 3,
        }
    }
}

/// Single drift signal emitted for an SOP step or tool dependency.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DriftFinding {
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
    pub findings: Vec<DriftFinding>,
}

impl DriftReport {
    pub fn is_healthy(&self) -> bool {
        self.findings.is_empty()
    }
}

/// Evaluates historical traces and active tool catalogs for SOP rot.
pub fn analyze_drift(
    spec: &SopSpec,
    traces: &[ExecutionTrace],
    available_tools: &BTreeSet<String>,
    policy: DriftPolicy,
) -> DriftReport {
    let mut findings = Vec::new();

    for tool in &spec.allowed_tools {
        if !available_tools.contains(tool) {
            let id = &spec.id;
            findings.push(DriftFinding {
                target: tool.clone(),
                reason: "referenced tool no longer exists in tool registry".into(),
                sample_count: 0,
                rate: 1.0,
                suggested_action: format!("Update '{id}' or replace deprecated tool '{tool}'"),
            });
        }
    }

    #[derive(Default)]
    struct Counters {
        total: usize,
        failed: usize,
        intervened: usize,
        notes: Vec<String>,
    }

    let mut per_step: BTreeMap<&str, Counters> = BTreeMap::new();
    for trace in traces {
        if trace.sop_id != spec.id {
            continue;
        }
        for step in &trace.steps {
            let c = per_step.entry(step.step_id.as_str()).or_default();
            c.total += 1;
            if matches!(step.outcome, StepOutcome::Failed { .. }) {
                c.failed += 1;
            }
            if step.human_intervened {
                c.intervened += 1;
                if let Some(note) = &step.intervention_note {
                    c.notes.push(note.clone());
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
            let action = format!("Inspect failing traces for step '{step_id}' and update SOP");
            findings.push(DriftFinding {
                target: step_id.to_string(),
                reason: format!("step failure rate {pct:.0}% exceeded threshold"),
                sample_count: c.total,
                rate: failure_rate,
                suggested_action: action,
            });
        }
        let intervention_rate = c.intervened as f64 / c.total as f64;
        if intervention_rate > policy.max_intervention_rate {
            let pct = intervention_rate * 100.0;
            let hint = c
                .notes
                .last()
                .map(|n| format!("Recent human note: '{n}'"))
                .unwrap_or_else(|| "Review repeated manual overrides".into());
            findings.push(DriftFinding {
                target: step_id.to_string(),
                reason: format!("human intervention rate {pct:.0}% exceeded threshold"),
                sample_count: c.total,
                rate: intervention_rate,
                suggested_action: hint,
            });
        }
    }

    DriftReport {
        sop_id: spec.id.clone(),
        sop_version: spec.version.clone(),
        total_runs: traces.len(),
        findings,
    }
}

/// Golden expectation asserted against a trace during SOP regression testing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenExpectation {
    pub expected_state: RunState,
    pub required_human_gates: Vec<String>,
    pub forbidden_tools: Vec<String>,
}

/// Outcome of validating a trace against a [`GoldenExpectation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalResult {
    pub passed: bool,
    pub failures: Vec<String>,
}

pub fn evaluate_golden(trace: &ExecutionTrace, expected: &GoldenExpectation) -> EvalResult {
    let mut failures = Vec::new();
    if trace.state != expected.expected_state {
        let got = &trace.state;
        let want = &expected.expected_state;
        failures.push(format!("state mismatch: got {got:?}, expected {want:?}"));
    }
    let executed_steps: BTreeSet<&str> = trace.steps.iter().map(|s| s.step_id.as_str()).collect();
    for gate in &expected.required_human_gates {
        if !executed_steps.contains(gate.as_str()) {
            failures.push(format!("required human gate '{gate}' was bypassed"));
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
    EvalResult {
        passed: failures.is_empty(),
        failures,
    }
}

/// Proposed Markdown SOP revision derived from a [`DriftReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SopPatchSuggestion {
    pub sop_id: String,
    pub target: String,
    pub rationale: String,
    pub markdown_snippet: String,
}

/// Converts actionable findings in `report` into reviewable SOP patch proposals.
pub fn propose_sop_revisions(spec: &SopSpec, report: &DriftReport) -> Vec<SopPatchSuggestion> {
    let mut proposals = Vec::new();
    for finding in &report.findings {
        let target = &finding.target;
        let is_step = spec.steps.iter().any(|s| s.id == *target);
        let markdown_snippet = if is_step {
            let note = &finding.suggested_action;
            format!(
                "<!-- Proposed update for step '{target}' in {} v{} -->\n> Note: {note}",
                spec.id, spec.version
            )
        } else {
            format!(
                "<!-- Remove or replace unavailable tool '{target}' in frontmatter -->\n# allowed_tools: replace '{target}'"
            )
        };
        proposals.push(SopPatchSuggestion {
            sop_id: spec.id.clone(),
            target: finding.target.clone(),
            rationale: finding.reason.clone(),
            markdown_snippet,
        });
    }
    proposals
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

    #[test]
    fn detects_removed_tool_and_intervention_drift() {
        let spec = parse_sop(
            r#"---
id: sop-test
title: "Test"
version: "1.0.0"
owner: "@ops"
allowed_tools: [a.check, b.fix]
---
## Step s1: Check
- kind: deterministic
- tool: a.check
Check.
"#,
        )
        .unwrap();

        let mk_trace = |intervened: bool| ExecutionTrace {
            run_id: Uuid::new_v4(),
            sop_id: "sop-test".into(),
            sop_version: "1.0.0".into(),
            state: RunState::Completed,
            steps: vec![StepTrace {
                step_id: "s1".into(),
                kind: StepKind::Deterministic,
                tool: Some("a.check".into()),
                started_at: Utc::now(),
                finished_at: Utc::now(),
                outcome: StepOutcome::Succeeded,
                output: Value::Null,
                human_intervened: intervened,
                intervention_note: intervened.then(|| "had to flush cache first".into()),
            }],
        };

        let traces = vec![mk_trace(true), mk_trace(true), mk_trace(false)];
        let available = BTreeSet::from(["a.check".to_string()]);
        let report = analyze_drift(&spec, &traces, &available, DriftPolicy::default());
        assert!(!report.is_healthy());
        assert_eq!(report.findings.len(), 2);

        let patches = propose_sop_revisions(&spec, &report);
        assert_eq!(patches.len(), 2);
        let has_tool = patches
            .iter()
            .any(|p| p.target == "b.fix" && p.markdown_snippet.contains("replace 'b.fix'"));
        let has_step = patches
            .iter()
            .any(|p| p.target == "s1" && p.markdown_snippet.contains("had to flush cache first"));
        assert!(has_tool);
        assert!(has_step);

        let eval = evaluate_golden(
            &traces[0],
            &GoldenExpectation {
                expected_state: RunState::Completed,
                required_human_gates: vec![],
                forbidden_tools: vec!["shell.exec".into()],
            },
        );
        assert!(eval.passed);
    }
}
