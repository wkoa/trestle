//! Waybook CLI: validate, inspect, dry-run, persist checkpoints, resume human gates,
//! and analyze SOP drift from stored execution traces.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use async_trait::async_trait;
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use uuid::Uuid;
use waybook_eval::{analyze_drift, propose_sop_revisions, DriftPolicy, DriftReport};
use waybook_runtime::{
    ExecutionTrace, HumanDecision, RunCheckpoint, RunState, SopRunner, StepExecutor,
};
use waybook_spec::{parse_sop, SopSpec, SopStep};
use waybook_store::{CheckpointStore, FsStore, TraceStore};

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
        /// Optional state directory for persisting checkpoints and JSONL traces.
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// List suspended checkpoints stored inside --state-dir.
    Pending {
        /// Directory managed by waybook-store.
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// Resume a persisted suspended checkpoint with an explicit approve/reject decision.
    Resume {
        /// Path to the SOP markdown file.
        path: PathBuf,
        /// Directory managed by waybook-store.
        #[arg(long)]
        state_dir: PathBuf,
        /// Checkpoint run UUID returned when the SOP suspended.
        #[arg(long)]
        run_id: String,
        /// Resume with the built-in local mock StepExecutor.
        #[arg(long)]
        mock: bool,
        /// Approve the human_gate step (omit to reject).
        #[arg(long)]
        approve: bool,
        /// Optional operator note recorded into the execution trace.
        #[arg(long)]
        note: Option<String>,
    },
    /// Analyze stored execution traces for SOP drift and print patch proposals.
    Drift {
        /// Path to the SOP markdown file.
        path: PathBuf,
        /// Directory managed by waybook-store.
        #[arg(long)]
        state_dir: PathBuf,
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
            state_dir,
        } => run_command(&path, mock, approve, state_dir.as_deref()),
        Command::Pending { state_dir } => pending_command(&state_dir),
        Command::Resume {
            path,
            state_dir,
            run_id,
            mock,
            approve,
            note,
        } => resume_command(&path, &state_dir, &run_id, mock, approve, note),
        Command::Drift { path, state_dir } => drift_command(&path, &state_dir),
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

fn run_command(path: &Path, mock: bool, approve: bool, state_dir: Option<&Path>) -> ExitCode {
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

    let rt = match build_runtime() {
        Ok(rt) => rt,
        Err(msg) => {
            eprintln!("ERROR: {msg}");
            return ExitCode::FAILURE;
        }
    };

    match rt.block_on(execute_mock_sop(&spec, approve)) {
        Ok(MockRunOutcome::Suspended {
            step_id,
            prompt,
            checkpoint,
        }) => {
            if let Some(dir) = state_dir {
                match FsStore::open(dir).and_then(|store| store.save_checkpoint(&checkpoint)) {
                    Ok(()) => println!("PERSISTED CHECKPOINT: {}", checkpoint.run_id),
                    Err(err) => {
                        eprintln!("ERROR: failed to save checkpoint: {err}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            if let Err(msg) = print_checkpoint(&checkpoint, &step_id, &prompt) {
                eprintln!("ERROR: {msg}");
                return ExitCode::FAILURE;
            }
            println!("SUSPENDED at human_gate '{step_id}': {prompt}");
            println!("Re-run with --mock --approve to simulate approval and continue.");
            ExitCode::SUCCESS
        }
        Ok(MockRunOutcome::Finished { trace, drift }) => {
            if let Some(dir) = state_dir {
                if let Err(err) = FsStore::open(dir).and_then(|store| store.append_trace(&trace)) {
                    eprintln!("ERROR: failed to append trace: {err}");
                    return ExitCode::FAILURE;
                }
            }
            report_finished(&trace, &drift)
        }
        Err(msg) => {
            eprintln!("ERROR: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn pending_command(state_dir: &Path) -> ExitCode {
    let store = match FsStore::open(state_dir) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("ERROR: failed to open state dir: {err}");
            return ExitCode::FAILURE;
        }
    };
    let checkpoints = match store.list_checkpoints() {
        Ok(list) => list,
        Err(err) => {
            eprintln!("ERROR: failed to list checkpoints: {err}");
            return ExitCode::FAILURE;
        }
    };
    if checkpoints.is_empty() {
        println!("No pending checkpoints.");
        return ExitCode::SUCCESS;
    }
    for cp in checkpoints {
        println!(
            "PENDING: run_id={} sop_id={} version={} next_step_index={}",
            cp.run_id, cp.sop_id, cp.sop_version, cp.next_step_index
        );
    }
    ExitCode::SUCCESS
}

fn resume_command(
    path: &Path,
    state_dir: &Path,
    run_id_raw: &str,
    mock: bool,
    approve: bool,
    note: Option<String>,
) -> ExitCode {
    if !mock {
        eprintln!("ERROR: live resume requires a StepExecutor backend (such as waybook-cordon).");
        return ExitCode::FAILURE;
    }
    let run_id = match Uuid::parse_str(run_id_raw) {
        Ok(id) => id,
        Err(err) => {
            eprintln!("ERROR: invalid run_id '{run_id_raw}': {err}");
            return ExitCode::FAILURE;
        }
    };
    let spec = match read_and_parse(path) {
        Ok(spec) => spec,
        Err(msg) => {
            eprintln!("ERROR: {msg}");
            return ExitCode::FAILURE;
        }
    };
    let store = match FsStore::open(state_dir) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("ERROR: failed to open state dir: {err}");
            return ExitCode::FAILURE;
        }
    };
    let checkpoint = match store.load_checkpoint(run_id) {
        Ok(Some(cp)) => cp,
        Ok(None) => {
            eprintln!("ERROR: checkpoint '{run_id}' not found");
            return ExitCode::FAILURE;
        }
        Err(err) => {
            eprintln!("ERROR: failed to load checkpoint: {err}");
            return ExitCode::FAILURE;
        }
    };
    let rt = match build_runtime() {
        Ok(rt) => rt,
        Err(msg) => {
            eprintln!("ERROR: {msg}");
            return ExitCode::FAILURE;
        }
    };

    let decision = HumanDecision {
        approver: CLI_DEMO_APPROVER.into(),
        approved: approve,
        note,
    };
    let runner = SopRunner::new(MockStepExecutor);
    let (trace, next_cp) = match rt.block_on(runner.resume(&spec, checkpoint, decision)) {
        Ok(pair) => pair,
        Err(err) => {
            eprintln!("ERROR: failed to resume SOP: {err}");
            return ExitCode::FAILURE;
        }
    };

    if let Some(cp) = next_cp {
        if let Err(err) = store.save_checkpoint(&cp) {
            eprintln!("ERROR: failed to save updated checkpoint: {err}");
            return ExitCode::FAILURE;
        }
        if let RunState::Suspended { step_id, prompt } = &trace.state {
            println!("SUSPENDED at human_gate '{step_id}': {prompt}");
        }
        return ExitCode::SUCCESS;
    }

    let _ = store.delete_checkpoint(run_id);
    if let Err(err) = store.append_trace(&trace) {
        eprintln!("ERROR: failed to persist trace: {err}");
        return ExitCode::FAILURE;
    }
    let traces = store
        .load_traces(&spec.id)
        .unwrap_or_else(|_| vec![trace.clone()]);
    let available: BTreeSet<String> = spec.allowed_tools.iter().cloned().collect();
    let drift = analyze_drift(&spec, &traces, &available, DriftPolicy::default());
    report_finished(&trace, &drift)
}

fn drift_command(path: &Path, state_dir: &Path) -> ExitCode {
    let spec = match read_and_parse(path) {
        Ok(spec) => spec,
        Err(msg) => {
            eprintln!("ERROR: {msg}");
            return ExitCode::FAILURE;
        }
    };
    let store = match FsStore::open(state_dir) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("ERROR: failed to open state dir: {err}");
            return ExitCode::FAILURE;
        }
    };
    let traces = match store.load_traces(&spec.id) {
        Ok(t) => t,
        Err(err) => {
            eprintln!("ERROR: failed to load traces: {err}");
            return ExitCode::FAILURE;
        }
    };
    let available: BTreeSet<String> = spec.allowed_tools.iter().cloned().collect();
    let report = analyze_drift(&spec, &traces, &available, DriftPolicy::default());
    let patches = propose_sop_revisions(&spec, &report);
    let summary = json!({
        "report": report,
        "patch_proposals": patches,
    });
    match serde_json::to_string_pretty(&summary) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("ERROR: failed to serialize drift report: {err}");
            ExitCode::FAILURE
        }
    }
}

fn build_runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("failed to build async runtime: {err}"))
}

fn report_finished(trace: &ExecutionTrace, drift: &DriftReport) -> ExitCode {
    match &trace.state {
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
        let code = run_command(Path::new("unused.sop.md"), false, false, None);
        assert_eq!(code, ExitCode::FAILURE);
    }

    #[test]
    fn persisted_suspend_and_resume_round_trip() {
        let tmp = std::env::temp_dir().join(format!("waybook-cli-test-{}", Uuid::new_v4()));
        let sop_path = tmp.join("demo.sop.md");
        let state_dir = tmp.join("state");
        fs::create_dir_all(&tmp).unwrap();
        fs::write(&sop_path, SAMPLE_SOP).unwrap();

        let suspend_code = run_command(&sop_path, true, false, Some(&state_dir));
        assert_eq!(suspend_code, ExitCode::SUCCESS);

        let store = FsStore::open(&state_dir).unwrap();
        let pending = store.list_checkpoints().unwrap();
        assert_eq!(pending.len(), 1);
        let run_id = pending[0].run_id.to_string();

        let resume_code = resume_command(&sop_path, &state_dir, &run_id, true, true, None);
        assert_eq!(resume_code, ExitCode::SUCCESS);
        assert!(store.list_checkpoints().unwrap().is_empty());
        assert_eq!(
            store
                .load_traces("sop-network-split-diagnose")
                .unwrap()
                .len(),
            1
        );
        assert_eq!(drift_command(&sop_path, &state_dir), ExitCode::SUCCESS);

        let _ = fs::remove_dir_all(&tmp);
    }
}
