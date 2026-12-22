//! Waybook CLI: validate, inspect, and dry-run executable SOP files in CI or locally.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use async_trait::async_trait;
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use waybook_eval::{analyze_drift, DriftPolicy, DriftReport};
use waybook_runtime::{
    ExecutionTrace, HumanDecision, RunCheckpoint, RunState, SopRunner, StepExecutor,
};
use waybook_spec::{parse_sop, SopSpec, SopStep};

const CLI_DEMO_APPROVER: &str = "cli-demo@example.com";

#[derive(Debug, Parser)]
#[command(name = "waybook", version)]
#[command(about = "Executable Living SOP validator & runner")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Parse and statically validate an SOP markdown file.
    Check {
        /// Path to the SOP markdown file.
        path: PathBuf,
    },
    /// Print the parsed SOP specification as normalized JSON.
    Inspect {
        /// Path to the SOP markdown file.
        path: PathBuf,
    },
    /// Execute an SOP locally (pass --mock for simulated execution).
    Run {
        /// Path to the SOP markdown file.
        path: PathBuf,
        /// Run with a built-in local mock StepExecutor instead of a live backend.
        #[arg(long)]
        mock: bool,
        /// Simulate explicit human approval at suspended human_gate checkpoints.
        #[arg(long)]
        approve: bool,
    },
}

#[derive(Debug)]
struct MockStepExecutor;

#[async_trait]
impl StepExecutor for MockStepExecutor {
    async fn run_tool(&self, tool: &str, _input: &Value) -> Result<Value, String> {
        Ok(json!({
            "mode": "mock",
            "tool": tool,
            "status": "simulated_ok",
        }))
    }

    async fn run_agent(&self, step: &SopStep, _context: &Value) -> Result<Value, String> {
        let step_id = &step.id;
        Ok(json!({
            "mode": "mock",
            "step_id": step_id,
            "summary": format!("simulated analysis for '{step_id}'"),
        }))
    }
}

#[derive(Debug)]
enum MockRunOutcome {
    Suspended {
        step_id: String,
        prompt: String,
        checkpoint: RunCheckpoint,
    },
    Finished {
        trace: ExecutionTrace,
        drift: DriftReport,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Check { path } => check_command(&path),
        Command::Inspect { path } => inspect_command(&path),
        Command::Run {
            path,
            mock,
            approve,
        } => run_command(&path, mock, approve),
    }
}

fn check_command(path: &Path) -> ExitCode {
    match read_and_parse(path) {
        Ok(spec) => {
            let id = &spec.id;
            let v = &spec.version;
            let owner = &spec.owner;
            let n = spec.steps.len();
            let t = spec.allowed_tools.len();
            println!("OK: {id} v{v} (owner: {owner}, steps: {n}, allowed_tools: {t})");
            ExitCode::SUCCESS
        }
        Err(msg) => {
            eprintln!("ERROR: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn inspect_command(path: &Path) -> ExitCode {
    match read_and_parse(path) {
        Ok(spec) => match serde_json::to_string_pretty(&spec) {
            Ok(json) => {
                println!("{json}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("ERROR: failed to serialize SOP: {err}");
                ExitCode::FAILURE
            }
        },
        Err(msg) => {
            eprintln!("ERROR: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run_command(path: &Path, mock: bool, approve: bool) -> ExitCode {
    if !mock {
        eprintln!("ERROR: live run requires a StepExecutor backend (such as waybook-cordon).");
        eprintln!("Hint: pass --mock to run a local simulated dry-run.");
        return ExitCode::FAILURE;
    }

    let spec = match read_and_parse(path) {
        Ok(spec) => spec,
        Err(msg) => {
            eprintln!("ERROR: {msg}");
            return ExitCode::FAILURE;
        }
    };

    let rt_result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let rt = match rt_result {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("ERROR: failed to build async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    match rt.block_on(execute_mock_sop(&spec, approve)) {
        Ok(MockRunOutcome::Suspended {
            step_id,
            prompt,
            checkpoint,
        }) => {
            if let Err(msg) = print_checkpoint(&checkpoint, &step_id, &prompt) {
                eprintln!("ERROR: {msg}");
                return ExitCode::FAILURE;
            }
            println!("SUSPENDED at human_gate '{step_id}': {prompt}");
            println!("Re-run with --mock --approve to simulate approval and continue.");
            ExitCode::SUCCESS
        }
        Ok(MockRunOutcome::Finished { trace, drift }) => match &trace.state {
            RunState::Completed => {
                let id = &trace.sop_id;
                let n = trace.steps.len();
                let ok = drift.is_healthy();
                let f = drift.findings.len();
                println!("COMPLETED: {id} (steps: {n}, drift_healthy: {ok}, findings: {f})");
                ExitCode::SUCCESS
            }
            RunState::Escalated { step_id, reason } => {
                eprintln!("ESCALATED at step '{step_id}': {reason}");
                ExitCode::FAILURE
            }
            RunState::Suspended { step_id, prompt } => {
                println!("SUSPENDED at human_gate '{step_id}': {prompt}");
                ExitCode::SUCCESS
            }
        },
        Err(msg) => {
            eprintln!("ERROR: {msg}");
            ExitCode::FAILURE
        }
    }
}

async fn execute_mock_sop(spec: &SopSpec, approve: bool) -> Result<MockRunOutcome, String> {
    let runner = SopRunner::new(MockStepExecutor);
    let initial_ctx = json!({
        "sop_id": spec.id,
        "mode": "mock",
    });

    let (mut trace, mut checkpoint) = runner
        .start(spec, initial_ctx)
        .await
        .map_err(|err| err.to_string())?;

    while let RunState::Suspended { step_id, prompt } = trace.state.clone() {
        let Some(cp) = checkpoint.take() else {
            return Err("runtime suspended without a checkpoint".into());
        };
        if !approve {
            return Ok(MockRunOutcome::Suspended {
                step_id,
                prompt,
                checkpoint: cp,
            });
        }
        print_checkpoint(&cp, &step_id, &prompt)?;
        println!("APPROVE: simulating approval by {CLI_DEMO_APPROVER} for step '{step_id}'");
        let decision = HumanDecision {
            approver: CLI_DEMO_APPROVER.into(),
            approved: true,
            note: None,
        };
        let (next_trace, next_cp) = runner
            .resume(spec, cp, decision)
            .await
            .map_err(|err| err.to_string())?;
        trace = next_trace;
        checkpoint = next_cp;
    }

    let available: BTreeSet<String> = spec.allowed_tools.iter().cloned().collect();
    let traces = std::slice::from_ref(&trace);
    let drift = analyze_drift(spec, traces, &available, DriftPolicy::default());
    Ok(MockRunOutcome::Finished { trace, drift })
}

fn print_checkpoint(cp: &RunCheckpoint, step_id: &str, prompt: &str) -> Result<(), String> {
    let summary = json!({
        "run_id": cp.run_id,
        "sop_id": cp.sop_id,
        "sop_version": cp.sop_version,
        "next_step_index": cp.next_step_index,
        "suspended_step": step_id,
        "prompt": prompt,
        "completed_steps": cp.steps.len(),
    });
    let pretty = serde_json::to_string_pretty(&summary)
        .map_err(|err| format!("failed to serialize checkpoint: {err}"))?;
    println!("CHECKPOINT:\n{pretty}");
    Ok(())
}

fn read_and_parse(path: &Path) -> Result<SopSpec, String> {
    let content = fs::read_to_string(path)
        .map_err(|err| format!("failed to read '{}': {err}", path.display()))?;
    parse_sop(&content).map_err(|err| format!("invalid SOP '{}': {err}", path.display()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use waybook_runtime::StepOutcome;

    use super::*;

    const SAMPLE_SOP: &str = include_str!("../../examples/network-diagnose.sop.md");

    impl MockRunOutcome {
        fn into_suspended(self) -> Option<(String, String, RunCheckpoint)> {
            match self {
                Self::Suspended {
                    step_id,
                    prompt,
                    checkpoint,
                } => Some((step_id, prompt, checkpoint)),
                Self::Finished { .. } => None,
            }
        }

        fn into_finished(self) -> Option<(ExecutionTrace, DriftReport)> {
            match self {
                Self::Finished { trace, drift } => Some((trace, drift)),
                Self::Suspended { .. } => None,
            }
        }
    }

    #[tokio::test]
    async fn mock_run_suspends_at_human_gate_without_approve() {
        let spec = parse_sop(SAMPLE_SOP).unwrap();
        let outcome = execute_mock_sop(&spec, false).await.unwrap();
        let (step_id, prompt, checkpoint) = outcome.into_suspended().unwrap();
        assert_eq!(step_id, "human_confirm");
        assert!(prompt.contains("198.51.100.0/24"));
        assert_eq!(checkpoint.next_step_index, 3);
        assert_eq!(checkpoint.steps.len(), 3);
    }

    #[tokio::test]
    async fn mock_run_completes_with_approve_and_healthy_drift() {
        let spec = parse_sop(SAMPLE_SOP).unwrap();
        let outcome = execute_mock_sop(&spec, true).await.unwrap();
        let (trace, drift) = outcome.into_finished().unwrap();
        assert_eq!(trace.state, RunState::Completed);
        assert_eq!(trace.steps.len(), 5);
        let expected_approval = StepOutcome::ApprovedByHuman {
            approver: CLI_DEMO_APPROVER.into(),
        };
        assert_eq!(trace.steps[3].outcome, expected_approval);
        assert!(drift.is_healthy());
        assert_eq!(drift.total_runs, 1);
    }

    #[test]
    fn live_run_without_mock_returns_failure() {
        let code = run_command(Path::new("unused.sop.md"), false, false);
        assert_eq!(code, ExitCode::FAILURE);
    }
}
