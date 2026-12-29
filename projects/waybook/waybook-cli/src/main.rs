//! Waybook CLI: validate, inspect, dry-run, persist checkpoints, resume human gates,
//! analyze SOP drift, and evaluate golden execution traces.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use clap::{ArgGroup, Parser, Subcommand, ValueEnum};
use serde_json::{json, Value};
use uuid::Uuid;
use waybook_eval::{
    analyze_drift, evaluate_golden, propose_sop_revisions, DriftPolicy, DriftReport,
    GoldenExpectation,
};
use waybook_runtime::{
    ExecutionTrace, HumanDecision, RunCheckpoint, RunState, SopRunner, StepExecutionError,
    StepExecutionOutput, StepExecutor, StepInvocation,
};
use waybook_spec::{parse_sop, SopSpec, SopStep};
use waybook_store::{
    recovery::{Effect, ReviewOutcome, StepFilter, StepState, StepStatus},
    CheckpointStore, FsStore, TraceStore,
};

const DEFAULT_APPROVER: &str = "operator@example.com";

#[derive(Debug, Parser)]
#[command(name = "waybook", version)]
#[command(about = "Executable Living SOP validator, runner, drift analyzer & evaluator")]
struct Cli {
    /// Emit structured JSON output instead of human-readable text.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Parse and statically validate one or more SOP markdown files.
    Check {
        /// Paths to SOP markdown files.
        #[arg(required = true)]
        paths: Vec<PathBuf>,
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
        /// Operator identity recorded when simulating --approve.
        #[arg(long, default_value = DEFAULT_APPROVER)]
        approver: String,
        /// Optional initial JSON object context passed into step 0.
        #[arg(long)]
        context: Option<String>,
        /// Optional state directory for persisting checkpoints and JSONL traces.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Available tool names for post-run drift evaluation (repeatable).
        #[arg(long = "available-tool")]
        available_tools: Vec<String>,
        /// Treat the available tool catalog as explicitly empty.
        #[arg(long, conflicts_with = "available_tools")]
        no_available_tools: bool,
        /// Exit with non-zero status if post-run drift report is unhealthy.
        #[arg(long)]
        fail_on_drift: bool,
    },
    /// List suspended checkpoints stored inside --state-dir (read-only).
    Pending {
        /// Directory managed by waybook-store.
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// Resume a persisted suspended checkpoint with an explicit --approve or --reject decision.
    #[command(group(
        ArgGroup::new("decision")
            .required(true)
            .args(["approve", "reject"])
    ))]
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
        /// Explicitly approve the suspended human_gate step.
        #[arg(long, conflicts_with = "reject")]
        approve: bool,
        /// Explicitly reject the suspended human_gate step.
        #[arg(long, conflicts_with = "approve")]
        reject: bool,
        /// Operator identity recorded into the execution trace.
        #[arg(long, default_value = DEFAULT_APPROVER)]
        approver: String,
        /// Optional operator note recorded into the execution trace.
        #[arg(long)]
        note: Option<String>,
        /// Mark that the operator applied a manual override/workaround (counted in drift).
        #[arg(long)]
        override_applied: bool,
        /// Available tool names for post-run drift evaluation (repeatable).
        #[arg(long = "available-tool")]
        available_tools: Vec<String>,
        /// Treat the available tool catalog as explicitly empty.
        #[arg(long, conflicts_with = "available_tools")]
        no_available_tools: bool,
        /// Exit with non-zero status if post-run drift report is unhealthy.
        #[arg(long)]
        fail_on_drift: bool,
    },
    /// Analyze stored execution traces for SOP drift and print patch proposals (read-only).
    Drift {
        /// Path to the SOP markdown file.
        path: PathBuf,
        /// Directory managed by waybook-store.
        #[arg(long)]
        state_dir: PathBuf,
        /// Active tool catalog names to check against allowed_tools (repeatable).
        #[arg(long = "available-tool")]
        available_tools: Vec<String>,
        /// Treat the active tool catalog as explicitly empty.
        #[arg(long, conflicts_with = "available_tools")]
        no_available_tools: bool,
        /// Optional age in days since last SOP review (checks against review_cycle_days).
        #[arg(long)]
        days_since_review: Option<u32>,
        /// Include historical traces across all SOP versions instead of only spec.version.
        #[arg(long)]
        all_versions: bool,
        /// Exit with non-zero status when any drift findings are present.
        #[arg(long)]
        fail_on_drift: bool,
    },
    /// Verify an execution trace (from --trace or --mock run) against a golden expectation JSON file.
    #[command(group(
        ArgGroup::new("trace_source")
            .required(true)
            .args(["trace", "mock"])
    ))]
    Eval {
        /// Path to the SOP markdown file.
        path: PathBuf,
        /// Path to a JSON file containing a GoldenExpectation.
        #[arg(long)]
        expectation: PathBuf,
        /// Path to a JSON file containing a recorded ExecutionTrace.
        #[arg(long, conflicts_with = "mock")]
        trace: Option<PathBuf>,
        /// Execute the SOP in local mock mode and evaluate the resulting trace.
        #[arg(long, conflicts_with = "trace")]
        mock: bool,
        /// Simulate explicit human approval when running with --mock.
        #[arg(long)]
        approve: bool,
        /// Operator identity recorded when running with --mock --approve.
        #[arg(long, default_value = DEFAULT_APPROVER)]
        approver: String,
        /// Optional initial JSON object context for --mock evaluation.
        #[arg(long)]
        context: Option<String>,
    },
    /// Inspect and resolve fenced step-recovery records inside --state-dir.
    Recovery {
        #[command(subcommand)]
        action: RecoveryCommand,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliStepFilter {
    All,
    Active,
    NeedsReview,
    Reopened,
    Completed,
    Abandoned,
}

impl From<CliStepFilter> for StepFilter {
    fn from(value: CliStepFilter) -> Self {
        match value {
            CliStepFilter::All => Self::All,
            CliStepFilter::Active => Self::Active,
            CliStepFilter::NeedsReview => Self::NeedsReview,
            CliStepFilter::Reopened => Self::Reopened,
            CliStepFilter::Completed => Self::Completed,
            CliStepFilter::Abandoned => Self::Abandoned,
        }
    }
}

#[derive(Debug, Subcommand)]
enum RecoveryCommand {
    /// List tracked step-recovery records inside --state-dir (read-only).
    List {
        /// Directory managed by waybook-store.
        #[arg(long)]
        state_dir: PathBuf,
        /// Optional lifecycle state filter.
        #[arg(long, value_enum, default_value_t = CliStepFilter::All)]
        filter: CliStepFilter,
    },
    /// Inspect a single step-recovery record by step UUID (read-only).
    Inspect {
        /// Directory managed by waybook-store.
        #[arg(long)]
        state_dir: PathBuf,
        /// Step UUID to inspect.
        #[arg(long)]
        step: String,
    },
    /// Resolve a step currently awaiting external review.
    #[command(group(
        ArgGroup::new("resolution")
            .required(true)
            .args(["complete", "retry", "abandon"])
    ))]
    Resolve {
        /// Directory managed by waybook-store.
        #[arg(long)]
        state_dir: PathBuf,
        /// Step UUID awaiting review.
        #[arg(long)]
        step: String,
        /// Confirm the step completed externally and record its durable receipt UUID.
        #[arg(long, value_name = "RECEIPT_UUID", conflicts_with_all = ["retry", "abandon"])]
        complete: Option<String>,
        /// Confirm no external side effect occurred and reopen the step for a fresh claim.
        #[arg(long, conflicts_with_all = ["complete", "abandon"])]
        retry: bool,
        /// Permanently abandon the step with a recorded reason.
        #[arg(long, value_name = "REASON", conflicts_with_all = ["complete", "retry"])]
        abandon: Option<String>,
        /// Optional monotonic timestamp (defaults to current Unix epoch seconds).
        #[arg(long)]
        now: Option<u64>,
    },
}

#[derive(Debug)]
struct MockStepExecutor;

#[async_trait]
impl StepExecutor for MockStepExecutor {
    async fn run_tool(
        &self,
        invocation: &StepInvocation,
        tool: &str,
        _input: &Value,
    ) -> Result<StepExecutionOutput, StepExecutionError> {
        Ok(json!({
            "mode": "mock",
            "run_id": invocation.run_id,
            "step_id": invocation.step_id,
            "tool": tool,
            "status": "simulated_ok",
        })
        .into())
    }

    async fn run_agent(
        &self,
        invocation: &StepInvocation,
        step: &SopStep,
        _context: &Value,
    ) -> Result<StepExecutionOutput, StepExecutionError> {
        let step_id = &step.id;
        Ok(json!({
            "mode": "mock",
            "run_id": invocation.run_id,
            "step_id": step_id,
            "summary": format!("simulated analysis for '{step_id}'"),
        })
        .into())
    }
}

#[derive(Debug)]
struct RunArgs<'a> {
    path: &'a Path,
    mock: bool,
    approve: bool,
    approver: &'a str,
    context_json: Option<&'a str>,
    state_dir: Option<&'a Path>,
    available_tools: &'a [String],
    no_available_tools: bool,
    fail_on_drift: bool,
    json_output: bool,
}

#[derive(Debug)]
struct ResumeArgs<'a> {
    path: &'a Path,
    state_dir: &'a Path,
    run_id_raw: &'a str,
    mock: bool,
    approve: bool,
    approver: &'a str,
    note: Option<String>,
    override_applied: bool,
    available_tools: &'a [String],
    no_available_tools: bool,
    fail_on_drift: bool,
    json_output: bool,
}

#[derive(Debug)]
struct DriftArgs<'a> {
    path: &'a Path,
    state_dir: &'a Path,
    available_tools: &'a [String],
    no_available_tools: bool,
    days_since_review: Option<u32>,
    all_versions: bool,
    fail_on_drift: bool,
    json_output: bool,
}

#[derive(Debug)]
struct EvalArgs<'a> {
    path: &'a Path,
    expectation_path: &'a Path,
    trace_path: Option<&'a Path>,
    mock: bool,
    approve: bool,
    approver: &'a str,
    context_json: Option<&'a str>,
    json_output: bool,
}

#[derive(Debug)]
enum MockRunOutcome {
    Suspended {
        step_id: String,
        prompt: String,
        trace: ExecutionTrace,
        checkpoint: RunCheckpoint,
    },
    Finished {
        trace: ExecutionTrace,
        drift: DriftReport,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let json_output = cli.json;
    match cli.command {
        Command::Check { paths } => check_command(&paths, json_output),
        Command::Inspect { path } => inspect_command(&path),
        Command::Run {
            path,
            mock,
            approve,
            approver,
            context,
            state_dir,
            available_tools,
            no_available_tools,
            fail_on_drift,
        } => run_command(&RunArgs {
            path: &path,
            mock,
            approve,
            approver: &approver,
            context_json: context.as_deref(),
            state_dir: state_dir.as_deref(),
            available_tools: &available_tools,
            no_available_tools,
            fail_on_drift,
            json_output,
        }),
        Command::Pending { state_dir } => pending_command(&state_dir, json_output),
        Command::Resume {
            path,
            state_dir,
            run_id,
            mock,
            approve,
            reject: _,
            approver,
            note,
            override_applied,
            available_tools,
            no_available_tools,
            fail_on_drift,
        } => resume_command(&ResumeArgs {
            path: &path,
            state_dir: &state_dir,
            run_id_raw: &run_id,
            mock,
            approve,
            approver: &approver,
            note,
            override_applied,
            available_tools: &available_tools,
            no_available_tools,
            fail_on_drift,
            json_output,
        }),
        Command::Drift {
            path,
            state_dir,
            available_tools,
            no_available_tools,
            days_since_review,
            all_versions,
            fail_on_drift,
        } => drift_command(&DriftArgs {
            path: &path,
            state_dir: &state_dir,
            available_tools: &available_tools,
            no_available_tools,
            days_since_review,
            all_versions,
            fail_on_drift,
            json_output,
        }),
        Command::Eval {
            path,
            expectation,
            trace,
            mock,
            approve,
            approver,
            context,
        } => eval_command(&EvalArgs {
            path: &path,
            expectation_path: &expectation,
            trace_path: trace.as_deref(),
            mock,
            approve,
            approver: &approver,
            context_json: context.as_deref(),
            json_output,
        }),
        Command::Recovery { action } => recovery_command(action, json_output),
    }
}

fn check_command(paths: &[PathBuf], json_output: bool) -> ExitCode {
    let mut results = Vec::with_capacity(paths.len());
    let mut all_ok = true;

    for path in paths {
        match read_and_parse(path) {
            Ok(spec) => {
                if !json_output {
                    println!(
                        "OK: {} v{} (owner: {}, risk: {}, steps: {}, allowed_tools: {}, digest: {})",
                        spec.id,
                        spec.version,
                        spec.owner,
                        spec.risk_tier,
                        spec.steps.len(),
                        spec.allowed_tools.len(),
                        &spec.digest()[..12]
                    );
                }
                results.push(json!({
                    "path": path.display().to_string(),
                    "ok": true,
                    "id": spec.id,
                    "version": spec.version,
                    "owner": spec.owner,
                    "risk_tier": spec.risk_tier,
                    "steps": spec.steps.len(),
                    "allowed_tools": spec.allowed_tools.len(),
                    "digest": spec.digest(),
                }));
            }
            Err(msg) => {
                all_ok = false;
                if !json_output {
                    eprintln!("ERROR: {msg}");
                }
                results.push(json!({
                    "path": path.display().to_string(),
                    "ok": false,
                    "error": msg,
                }));
            }
        }
    }

    if json_output {
        let payload = json!({
            "ok": all_ok,
            "checked": results,
        });
        if let Err(err) = print_json(&payload) {
            eprintln!("ERROR: {err}");
            return ExitCode::FAILURE;
        }
    }

    if all_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn inspect_command(path: &Path) -> ExitCode {
    match read_and_parse(path) {
        Ok(spec) => match serde_json::to_string_pretty(&spec) {
            Ok(pretty) => {
                println!("{pretty}");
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

fn run_command(args: &RunArgs<'_>) -> ExitCode {
    if !args.mock {
        eprintln!("ERROR: live run requires a StepExecutor backend (such as waybook-cordon).");
        eprintln!("Hint: pass --mock to run a local simulated dry-run.");
        return ExitCode::FAILURE;
    }

    let spec = match read_and_parse(args.path) {
        Ok(spec) => spec,
        Err(msg) => {
            eprintln!("ERROR: {msg}");
            return ExitCode::FAILURE;
        }
    };

    let initial_ctx = match parse_initial_context(&spec, args.context_json) {
        Ok(ctx) => ctx,
        Err(msg) => {
            eprintln!("ERROR: {msg}");
            return ExitCode::FAILURE;
        }
    };

    let available = resolve_available_tools(&spec, args.available_tools, args.no_available_tools);

    let rt = match build_runtime() {
        Ok(rt) => rt,
        Err(msg) => {
            eprintln!("ERROR: {msg}");
            return ExitCode::FAILURE;
        }
    };

    match rt.block_on(execute_mock_sop(
        &spec,
        initial_ctx,
        args.approve,
        args.approver,
        &available,
        args.json_output,
    )) {
        Ok(MockRunOutcome::Suspended {
            step_id,
            prompt,
            trace: _,
            checkpoint,
        }) => {
            let mut persisted = false;
            if let Some(dir) = args.state_dir {
                match FsStore::open(dir).and_then(|store| store.save_checkpoint(&checkpoint)) {
                    Ok(()) => {
                        persisted = true;
                        if !args.json_output {
                            println!("PERSISTED CHECKPOINT: {}", checkpoint.run_id);
                        }
                    }
                    Err(err) => {
                        eprintln!("ERROR: failed to save checkpoint: {err}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            if args.json_output {
                let payload = json!({
                    "status": "suspended",
                    "persisted": persisted,
                    "run_id": checkpoint.run_id,
                    "sop_id": checkpoint.sop_id,
                    "sop_version": checkpoint.sop_version,
                    "spec_digest": checkpoint.spec_digest,
                    "suspended_step_id": step_id,
                    "next_step_index": checkpoint.next_step_index,
                    "prompt": prompt,
                    "completed_steps": checkpoint.steps.len(),
                });
                if let Err(err) = print_json(&payload) {
                    eprintln!("ERROR: {err}");
                    return ExitCode::FAILURE;
                }
                return ExitCode::SUCCESS;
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
            if let Some(dir) = args.state_dir {
                if let Err(err) = FsStore::open(dir).and_then(|store| store.append_trace(&trace)) {
                    eprintln!("ERROR: failed to append trace: {err}");
                    return ExitCode::FAILURE;
                }
            }
            report_finished(&trace, &drift, args.fail_on_drift, args.json_output)
        }
        Err(msg) => {
            eprintln!("ERROR: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn pending_command(state_dir: &Path, json_output: bool) -> ExitCode {
    let store = FsStore::open_readonly(state_dir);
    let checkpoints = match store.list_checkpoints() {
        Ok(list) => list,
        Err(err) => {
            eprintln!("ERROR: failed to list checkpoints: {err}");
            return ExitCode::FAILURE;
        }
    };

    if json_output {
        let items: Vec<Value> = checkpoints
            .iter()
            .map(|cp| {
                json!({
                    "run_id": cp.run_id,
                    "sop_id": cp.sop_id,
                    "sop_version": cp.sop_version,
                    "suspended_step_id": cp.suspended_step_id,
                    "next_step_index": cp.next_step_index,
                    "spec_digest": cp.spec_digest,
                })
            })
            .collect();
        if let Err(err) = print_json(&json!({ "pending": items })) {
            eprintln!("ERROR: {err}");
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }

    if checkpoints.is_empty() {
        println!("No pending checkpoints.");
        return ExitCode::SUCCESS;
    }
    for cp in checkpoints {
        println!(
            "PENDING: run_id={} sop_id={} version={} step={} next_step_index={}",
            cp.run_id, cp.sop_id, cp.sop_version, cp.suspended_step_id, cp.next_step_index
        );
    }
    ExitCode::SUCCESS
}

fn resume_command(args: &ResumeArgs<'_>) -> ExitCode {
    if !args.mock {
        eprintln!("ERROR: live resume requires a StepExecutor backend (such as waybook-cordon).");
        return ExitCode::FAILURE;
    }
    let run_id = match Uuid::parse_str(args.run_id_raw) {
        Ok(id) => id,
        Err(err) => {
            eprintln!("ERROR: invalid run_id '{}': {err}", args.run_id_raw);
            return ExitCode::FAILURE;
        }
    };
    let spec = match read_and_parse(args.path) {
        Ok(spec) => spec,
        Err(msg) => {
            eprintln!("ERROR: {msg}");
            return ExitCode::FAILURE;
        }
    };
    let store = match FsStore::open(args.state_dir) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("ERROR: failed to open state dir: {err}");
            return ExitCode::FAILURE;
        }
    };

    // Atomically claim the checkpoint so concurrent resume calls cannot double-execute.
    let checkpoint = match store.claim_checkpoint(run_id) {
        Ok(Some(cp)) => cp,
        Ok(None) => {
            eprintln!("ERROR: checkpoint '{run_id}' not found or already claimed");
            return ExitCode::FAILURE;
        }
        Err(err) => {
            eprintln!("ERROR: failed to claim checkpoint: {err}");
            return ExitCode::FAILURE;
        }
    };

    let rt = match build_runtime() {
        Ok(rt) => rt,
        Err(msg) => {
            restore_claimed_checkpoint(&store, &checkpoint);
            eprintln!("ERROR: {msg}");
            return ExitCode::FAILURE;
        }
    };

    let decision = HumanDecision {
        approver: args.approver.to_string(),
        approved: args.approve,
        note: args.note.clone(),
        override_applied: args.override_applied,
    };
    let runner = SopRunner::new(MockStepExecutor);
    let backup = checkpoint.clone();
    let (trace, next_cp) = match rt.block_on(runner.resume(&spec, checkpoint, decision)) {
        Ok(pair) => pair,
        Err(err) => {
            // RuntimeError occurs before any post-gate step executes, so restoring is safe.
            restore_claimed_checkpoint(&store, &backup);
            eprintln!("ERROR: failed to resume SOP: {err}");
            return ExitCode::FAILURE;
        }
    };

    if let Some(cp) = next_cp {
        if let Err(err) = store.save_checkpoint(&cp) {
            eprintln!("ERROR: failed to save next checkpoint: {err}");
            return ExitCode::FAILURE;
        }
        if args.json_output {
            let (step_id, prompt) = match &trace.state {
                RunState::Suspended { step_id, prompt } => (step_id.as_str(), prompt.as_str()),
                _ => (cp.suspended_step_id.as_str(), ""),
            };
            let payload = json!({
                "status": "suspended",
                "run_id": cp.run_id,
                "sop_id": cp.sop_id,
                "sop_version": cp.sop_version,
                "suspended_step_id": step_id,
                "next_step_index": cp.next_step_index,
                "prompt": prompt,
            });
            if let Err(err) = print_json(&payload) {
                eprintln!("ERROR: {err}");
                return ExitCode::FAILURE;
            }
            return ExitCode::SUCCESS;
        }
        if let RunState::Suspended { step_id, prompt } = &trace.state {
            println!("SUSPENDED at human_gate '{step_id}': {prompt}");
        }
        return ExitCode::SUCCESS;
    }

    if let Err(err) = store.append_trace(&trace) {
        eprintln!("ERROR: failed to persist trace: {err}");
        return ExitCode::FAILURE;
    }
    let traces = match store.load_traces(&spec.id) {
        Ok(traces) => traces,
        Err(err) => {
            eprintln!("ERROR: failed to reload stored traces for drift analysis: {err}");
            return ExitCode::FAILURE;
        }
    };
    let available = resolve_available_tools(&spec, args.available_tools, args.no_available_tools);
    let drift = match analyze_drift(&spec, &traces, &available, DriftPolicy::default()) {
        Ok(report) => report,
        Err(err) => {
            eprintln!("ERROR: drift analysis failed: {err}");
            return ExitCode::FAILURE;
        }
    };
    report_finished(&trace, &drift, args.fail_on_drift, args.json_output)
}

fn restore_claimed_checkpoint(store: &FsStore, cp: &RunCheckpoint) {
    if let Err(err) = store.save_checkpoint(cp) {
        eprintln!(
            "WARNING: failed to restore checkpoint '{}' after validation error: {err}",
            cp.run_id
        );
    }
}

fn drift_command(args: &DriftArgs<'_>) -> ExitCode {
    let spec = match read_and_parse(args.path) {
        Ok(spec) => spec,
        Err(msg) => {
            eprintln!("ERROR: {msg}");
            return ExitCode::FAILURE;
        }
    };
    let store = FsStore::open_readonly(args.state_dir);
    let traces = match store.load_traces(&spec.id) {
        Ok(t) => t,
        Err(err) => {
            eprintln!("ERROR: failed to load traces: {err}");
            return ExitCode::FAILURE;
        }
    };

    let explicit_catalog = !args.available_tools.is_empty() || args.no_available_tools;
    let available = resolve_available_tools(&spec, args.available_tools, args.no_available_tools);
    let policy = DriftPolicy {
        match_spec_version: !args.all_versions,
        days_since_last_review: args.days_since_review,
        ..DriftPolicy::default()
    };

    let report = match analyze_drift(&spec, &traces, &available, policy) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("ERROR: drift analysis failed: {err}");
            return ExitCode::FAILURE;
        }
    };
    let patches = propose_sop_revisions(&spec, &report);
    let healthy = report.is_healthy();

    if args.json_output {
        let summary = json!({
            "healthy": healthy,
            "tool_catalog_mode": if explicit_catalog { "explicit" } else { "assumed_from_spec" },
            "report": report,
            "patch_proposals": patches,
        });
        if let Err(err) = print_json(&summary) {
            eprintln!("ERROR: {err}");
            return ExitCode::FAILURE;
        }
    } else {
        println!(
            "DRIFT: {} v{} (runs: {}, interventions: {}, rejections: {}, healthy: {}, findings: {})",
            report.sop_id,
            report.sop_version,
            report.total_runs,
            report.total_interventions,
            report.total_rejections,
            healthy,
            report.findings.len()
        );
        for finding in &report.findings {
            println!(
                "  - [{:?}] target='{}' rate={:.0}% samples={} reason={}",
                finding.kind,
                finding.target,
                finding.rate * 100.0,
                finding.sample_count,
                finding.reason
            );
        }
        if !patches.is_empty() {
            println!("PATCH PROPOSALS:");
            for patch in &patches {
                println!("{}", patch.markdown_snippet);
            }
        }
    }

    if args.fail_on_drift && !healthy {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn eval_command(args: &EvalArgs<'_>) -> ExitCode {
    let spec = match read_and_parse(args.path) {
        Ok(spec) => spec,
        Err(msg) => {
            eprintln!("ERROR: {msg}");
            return ExitCode::FAILURE;
        }
    };
    let expectation_raw = match fs::read_to_string(args.expectation_path) {
        Ok(raw) => raw,
        Err(err) => {
            eprintln!(
                "ERROR: failed to read expectation '{}': {err}",
                args.expectation_path.display()
            );
            return ExitCode::FAILURE;
        }
    };
    let expectation: GoldenExpectation = match serde_json::from_str(&expectation_raw) {
        Ok(exp) => exp,
        Err(err) => {
            eprintln!("ERROR: invalid GoldenExpectation JSON: {err}");
            return ExitCode::FAILURE;
        }
    };

    let trace = if let Some(trace_path) = args.trace_path {
        let trace_raw = match fs::read_to_string(trace_path) {
            Ok(raw) => raw,
            Err(err) => {
                eprintln!(
                    "ERROR: failed to read trace '{}': {err}",
                    trace_path.display()
                );
                return ExitCode::FAILURE;
            }
        };
        match serde_json::from_str::<ExecutionTrace>(&trace_raw) {
            Ok(t) => t,
            Err(err) => {
                eprintln!("ERROR: invalid ExecutionTrace JSON: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else if args.mock {
        let initial_ctx = match parse_initial_context(&spec, args.context_json) {
            Ok(ctx) => ctx,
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
        let available: BTreeSet<String> = spec.allowed_tools.iter().cloned().collect();
        match rt.block_on(execute_mock_sop(
            &spec,
            initial_ctx,
            args.approve,
            args.approver,
            &available,
            true,
        )) {
            Ok(MockRunOutcome::Finished { trace, .. }) => trace,
            Ok(MockRunOutcome::Suspended { trace, .. }) => trace,
            Err(msg) => {
                eprintln!("ERROR: {msg}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        eprintln!("ERROR: specify either --trace <FILE> or --mock");
        return ExitCode::FAILURE;
    };

    let result = evaluate_golden(&spec, &trace, &expectation);
    if args.json_output {
        let payload = json!({
            "sop_id": spec.id,
            "run_id": trace.run_id,
            "result": result,
        });
        if let Err(err) = print_json(&payload) {
            eprintln!("ERROR: {err}");
            return ExitCode::FAILURE;
        }
    } else if result.passed {
        println!("EVAL PASSED: {} (run_id: {})", spec.id, trace.run_id);
    } else {
        eprintln!("EVAL FAILED: {} (run_id: {})", spec.id, trace.run_id);
        for failure in &result.failures {
            eprintln!("  - {failure}");
        }
    }

    if result.passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn resolve_available_tools(
    spec: &SopSpec,
    explicit: &[String],
    no_available_tools: bool,
) -> BTreeSet<String> {
    if no_available_tools {
        BTreeSet::new()
    } else if !explicit.is_empty() {
        explicit.iter().cloned().collect()
    } else {
        spec.allowed_tools.iter().cloned().collect()
    }
}

fn parse_initial_context(spec: &SopSpec, context_json: Option<&str>) -> Result<Value, String> {
    match context_json {
        Some(raw) => {
            let parsed: Value = serde_json::from_str(raw)
                .map_err(|err| format!("invalid --context JSON: {err}"))?;
            if !parsed.is_object() {
                return Err(
                    "--context must be a JSON object (e.g. '{\"target\":\"198.51.100.0/24\"}')"
                        .into(),
                );
            }
            Ok(parsed)
        }
        None => Ok(json!({
            "sop_id": spec.id,
            "mode": "mock",
        })),
    }
}

fn build_runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("failed to build async runtime: {err}"))
}

fn print_json(value: &Value) -> Result<(), String> {
    let pretty = serde_json::to_string_pretty(value)
        .map_err(|err| format!("failed to serialize JSON output: {err}"))?;
    println!("{pretty}");
    Ok(())
}

fn report_finished(
    trace: &ExecutionTrace,
    drift: &DriftReport,
    fail_on_drift: bool,
    json_output: bool,
) -> ExitCode {
    if json_output {
        let payload = json!({
            "trace": trace,
            "drift": drift,
            "drift_healthy": drift.is_healthy(),
        });
        if let Err(err) = print_json(&payload) {
            eprintln!("ERROR: {err}");
            return ExitCode::FAILURE;
        }
    } else {
        match &trace.state {
            RunState::Completed => {
                println!(
                    "COMPLETED: {} (steps: {}, drift_healthy: {}, findings: {})",
                    trace.sop_id,
                    trace.steps.len(),
                    drift.is_healthy(),
                    drift.findings.len()
                );
            }
            RunState::Escalated { step_id, reason } => {
                eprintln!("ESCALATED at step '{step_id}': {reason}");
            }
            RunState::Suspended { step_id, prompt } => {
                println!("SUSPENDED at human_gate '{step_id}': {prompt}");
            }
        }
    }

    match &trace.state {
        RunState::Escalated { .. } => ExitCode::FAILURE,
        RunState::Completed => {
            if fail_on_drift && !drift.is_healthy() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        RunState::Suspended { .. } => ExitCode::SUCCESS,
    }
}

async fn execute_mock_sop(
    spec: &SopSpec,
    initial_ctx: Value,
    approve: bool,
    approver: &str,
    available_tools: &BTreeSet<String>,
    quiet: bool,
) -> Result<MockRunOutcome, String> {
    let runner = SopRunner::new(MockStepExecutor);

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
                trace,
                checkpoint: cp,
            });
        }
        if !quiet {
            print_checkpoint(&cp, &step_id, &prompt)?;
            println!("APPROVE: simulating approval by {approver} for step '{step_id}'");
        }
        let decision = HumanDecision::approve(approver);
        let (next_trace, next_cp) = runner
            .resume(spec, cp, decision)
            .await
            .map_err(|err| err.to_string())?;
        trace = next_trace;
        checkpoint = next_cp;
    }

    let traces = std::slice::from_ref(&trace);
    let drift = analyze_drift(spec, traces, available_tools, DriftPolicy::default())
        .map_err(|err| err.to_string())?;
    Ok(MockRunOutcome::Finished { trace, drift })
}

fn print_checkpoint(cp: &RunCheckpoint, step_id: &str, prompt: &str) -> Result<(), String> {
    let summary = json!({
        "run_id": cp.run_id,
        "sop_id": cp.sop_id,
        "sop_version": cp.sop_version,
        "spec_digest": cp.spec_digest,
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

fn recovery_command(action: RecoveryCommand, json_output: bool) -> ExitCode {
    match action {
        RecoveryCommand::List { state_dir, filter } => {
            recovery_list_command(&state_dir, filter.into(), json_output)
        }
        RecoveryCommand::Inspect { state_dir, step } => {
            recovery_inspect_command(&state_dir, &step, json_output)
        }
        RecoveryCommand::Resolve {
            state_dir,
            step,
            complete,
            retry,
            abandon,
            now,
        } => {
            let outcome = if let Some(receipt_raw) = complete {
                match Uuid::parse_str(&receipt_raw) {
                    Ok(receipt) => ReviewOutcome::ConfirmCompleted { receipt },
                    Err(err) => {
                        eprintln!("ERROR: invalid receipt UUID '{receipt_raw}': {err}");
                        return ExitCode::FAILURE;
                    }
                }
            } else if retry {
                ReviewOutcome::AllowRetry
            } else if let Some(reason) = abandon {
                ReviewOutcome::Abandon { reason }
            } else {
                eprintln!(
                    "ERROR: specify --complete <RECEIPT_UUID>, --retry, or --abandon <REASON>"
                );
                return ExitCode::FAILURE;
            };
            recovery_resolve_command(&state_dir, &step, outcome, now, json_output)
        }
    }
}

fn recovery_list_command(state_dir: &Path, filter: StepFilter, json_output: bool) -> ExitCode {
    let store = FsStore::open_readonly(state_dir);
    let steps = match store.list_steps(filter) {
        Ok(list) => list,
        Err(err) => {
            eprintln!("ERROR: failed to list recovery steps: {err}");
            return ExitCode::FAILURE;
        }
    };

    if json_output {
        if let Err(err) = print_json(&json!({ "steps": steps })) {
            eprintln!("ERROR: {err}");
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }

    if steps.is_empty() {
        println!("No matching recovery steps.");
        return ExitCode::SUCCESS;
    }
    for status in &steps {
        println!("{}", format_step_status(status));
    }
    ExitCode::SUCCESS
}

fn recovery_inspect_command(state_dir: &Path, step_raw: &str, json_output: bool) -> ExitCode {
    let step = match Uuid::parse_str(step_raw) {
        Ok(id) => id,
        Err(err) => {
            eprintln!("ERROR: invalid step UUID '{step_raw}': {err}");
            return ExitCode::FAILURE;
        }
    };
    let store = FsStore::open_readonly(state_dir);
    let status = match store.step_status(step) {
        Ok(Some(status)) => status,
        Ok(None) => {
            eprintln!("ERROR: recovery step '{step}' not found");
            return ExitCode::FAILURE;
        }
        Err(err) => {
            eprintln!("ERROR: failed to inspect recovery step '{step}': {err}");
            return ExitCode::FAILURE;
        }
    };

    if json_output {
        let payload = match serde_json::to_value(&status) {
            Ok(v) => v,
            Err(err) => {
                eprintln!("ERROR: failed to serialize step status: {err}");
                return ExitCode::FAILURE;
            }
        };
        if let Err(err) = print_json(&payload) {
            eprintln!("ERROR: {err}");
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }

    println!("{}", format_step_status(&status));
    ExitCode::SUCCESS
}

fn recovery_resolve_command(
    state_dir: &Path,
    step_raw: &str,
    outcome: ReviewOutcome,
    now_override: Option<u64>,
    json_output: bool,
) -> ExitCode {
    let step = match Uuid::parse_str(step_raw) {
        Ok(id) => id,
        Err(err) => {
            eprintln!("ERROR: invalid step UUID '{step_raw}': {err}");
            return ExitCode::FAILURE;
        }
    };
    let now = match now_override {
        Some(ts) => ts,
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    };
    let store = match FsStore::open(state_dir) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("ERROR: failed to open state dir: {err}");
            return ExitCode::FAILURE;
        }
    };

    let status = match store.resolve_review(step, now, outcome) {
        Ok(status) => status,
        Err(err) => {
            eprintln!("ERROR: failed to resolve recovery step '{step}': {err}");
            return ExitCode::FAILURE;
        }
    };

    if json_output {
        let payload = match serde_json::to_value(&status) {
            Ok(v) => v,
            Err(err) => {
                eprintln!("ERROR: failed to serialize step status: {err}");
                return ExitCode::FAILURE;
            }
        };
        if let Err(err) = print_json(&payload) {
            eprintln!("ERROR: {err}");
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }

    println!("RESOLVED: {}", format_step_status(&status));
    ExitCode::SUCCESS
}

fn format_step_status(status: &StepStatus) -> String {
    let effect = match status.effect {
        Effect::ReadOnly => "read_only",
        Effect::Write => "write",
    };
    let state_desc = match &status.state {
        StepState::Active { expires } => format!("active(expires={expires})"),
        StepState::NeedsReview => "needs_review".into(),
        StepState::Reopened => "reopened".into(),
        StepState::Completed { receipt } => format!("completed(receipt={receipt})"),
        StepState::Abandoned { reason } => format!("abandoned(reason={reason})"),
    };
    format!(
        "STEP: id={} effect={} state={} updated_at={} transitions={}",
        status.step, effect, state_desc, status.updated_at, status.transitions
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use waybook_runtime::StepOutcome;

    use super::*;

    const SAMPLE_SOP: &str = r#"---
id: sop-network-split-diagnose
title: "Diagnose Split-Tunnel Reachability (Example)"
version: "0.1.0"
owner: "@netops-maintainers"
review_cycle_days: 90
risk_tier: l2_human_consent
allowed_tools:
  - local.net.inspect_links
  - local.net.probe_endpoint
  - local.net.apply_split_route
triggers:
  - "protected subnet unreachable"
escalation: "@netops-oncall"
---

# Split-Tunnel Reachability Triage

Sanitized reference SOP using RFC 5737 prefixes (`198.51.100.0/24`).

## Step inspect_links: Collect Active Physical Adapters
- kind: deterministic
- obligation: MUST
- tool: local.net.inspect_links

Read active hardware network adapters without modifying system routing.

## Step probe_office: Verify Direct Office Path
- kind: deterministic
- obligation: MUST
- tool: local.net.probe_endpoint

Probe `verify.example.com:443`.

## Step summarize: Produce Diagnosis
- kind: agentic
- obligation: MUST

Summarize reachability findings.

## Step human_confirm: Confirm Route Repair
- kind: human_gate
- obligation: MUST

Present the exact target prefix (`198.51.100.0/24`) and request explicit consent.

## Step apply_route: Apply Minimal Split Route
- kind: deterministic
- obligation: MUST
- tool: local.net.apply_split_route

Apply only the configured split prefixes.
"#;

    impl MockRunOutcome {
        fn into_suspended(self) -> Option<(String, String, RunCheckpoint)> {
            match self {
                Self::Suspended {
                    step_id,
                    prompt,
                    checkpoint,
                    ..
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
        let avail: BTreeSet<String> = spec.allowed_tools.iter().cloned().collect();
        let outcome = execute_mock_sop(&spec, json!({}), false, DEFAULT_APPROVER, &avail, true)
            .await
            .unwrap();
        let (step_id, prompt, checkpoint) = outcome.into_suspended().unwrap();
        assert_eq!(step_id, "human_confirm");
        assert!(prompt.contains("198.51.100.0/24"));
        assert_eq!(checkpoint.next_step_index, 3);
        assert_eq!(checkpoint.suspended_step_id, "human_confirm");
        assert_eq!(checkpoint.steps.len(), 3);
    }

    #[tokio::test]
    async fn mock_run_completes_with_approve_and_healthy_drift() {
        let spec = parse_sop(SAMPLE_SOP).unwrap();
        let avail: BTreeSet<String> = spec.allowed_tools.iter().cloned().collect();
        let outcome = execute_mock_sop(&spec, json!({}), true, "alice@example.com", &avail, true)
            .await
            .unwrap();
        let (trace, drift) = outcome.into_finished().unwrap();
        assert_eq!(trace.state, RunState::Completed);
        assert_eq!(trace.steps.len(), 5);
        assert_eq!(
            trace.steps[3].outcome,
            StepOutcome::ApprovedByHuman {
                approver: "alice@example.com".into()
            }
        );
        assert!(drift.is_healthy());
        assert_eq!(drift.total_runs, 1);
    }

    #[test]
    fn resume_cli_requires_explicit_approve_or_reject_flag() {
        let missing_decision = Cli::try_parse_from([
            "waybook",
            "resume",
            "sop.md",
            "--state-dir",
            "/tmp/s",
            "--run-id",
            "00000000-0000-0000-0000-000000000000",
            "--mock",
        ]);
        assert!(missing_decision.is_err());

        let conflicting = Cli::try_parse_from([
            "waybook",
            "resume",
            "sop.md",
            "--state-dir",
            "/tmp/s",
            "--run-id",
            "00000000-0000-0000-0000-000000000000",
            "--mock",
            "--approve",
            "--reject",
        ]);
        assert!(conflicting.is_err());

        let ok = Cli::try_parse_from([
            "waybook",
            "resume",
            "sop.md",
            "--state-dir",
            "/tmp/s",
            "--run-id",
            "00000000-0000-0000-0000-000000000000",
            "--mock",
            "--approve",
            "--approver",
            "alice@example.com",
        ]);
        assert!(ok.is_ok());
    }

    #[test]
    fn live_run_without_mock_returns_failure() {
        let code = run_command(&RunArgs {
            path: Path::new("unused.sop.md"),
            mock: false,
            approve: false,
            approver: DEFAULT_APPROVER,
            context_json: None,
            state_dir: None,
            available_tools: &[],
            no_available_tools: false,
            fail_on_drift: false,
            json_output: false,
        });
        assert_eq!(code, ExitCode::FAILURE);
    }

    #[test]
    fn persisted_suspend_resume_drift_and_eval_round_trip() {
        let tmp = std::env::temp_dir().join(format!("waybook-cli-test-{}", Uuid::new_v4()));
        let sop_path = tmp.join("demo.sop.md");
        let state_dir = tmp.join("state");
        fs::create_dir_all(&tmp).unwrap();
        fs::write(&sop_path, SAMPLE_SOP).unwrap();

        // Pending on nonexistent dir is read-only and does NOT create state_dir.
        assert_eq!(pending_command(&state_dir, true), ExitCode::SUCCESS);
        assert!(!state_dir.exists());

        // Run suspends and saves checkpoint.
        let suspend_code = run_command(&RunArgs {
            path: &sop_path,
            mock: true,
            approve: false,
            approver: DEFAULT_APPROVER,
            context_json: Some(r#"{"target":"198.51.100.0/24"}"#),
            state_dir: Some(&state_dir),
            available_tools: &[],
            no_available_tools: false,
            fail_on_drift: false,
            json_output: false,
        });
        assert_eq!(suspend_code, ExitCode::SUCCESS);

        let store = FsStore::open_readonly(&state_dir);
        let pending = store.list_checkpoints().unwrap();
        assert_eq!(pending.len(), 1);
        let run_id = pending[0].run_id.to_string();

        // Resume approves and finishes run.
        let resume_code = resume_command(&ResumeArgs {
            path: &sop_path,
            state_dir: &state_dir,
            run_id_raw: &run_id,
            mock: true,
            approve: true,
            approver: "alice@example.com",
            note: Some("verified target prefix".into()),
            override_applied: false,
            available_tools: &[],
            no_available_tools: false,
            fail_on_drift: true,
            json_output: false,
        });
        assert_eq!(resume_code, ExitCode::SUCCESS);
        assert!(store.list_checkpoints().unwrap().is_empty());

        // Double resume fails because checkpoint was atomically claimed.
        let double_resume = resume_command(&ResumeArgs {
            path: &sop_path,
            state_dir: &state_dir,
            run_id_raw: &run_id,
            mock: true,
            approve: true,
            approver: "alice@example.com",
            note: None,
            override_applied: false,
            available_tools: &[],
            no_available_tools: false,
            fail_on_drift: false,
            json_output: false,
        });
        assert_eq!(double_resume, ExitCode::FAILURE);

        // Drift with explicit subset of available tools detects MissingTool and fails under --fail-on-drift.
        let missing_tool_drift = drift_command(&DriftArgs {
            path: &sop_path,
            state_dir: &state_dir,
            available_tools: &["local.net.inspect_links".into()],
            no_available_tools: false,
            days_since_review: None,
            all_versions: false,
            fail_on_drift: true,
            json_output: true,
        });
        assert_eq!(missing_tool_drift, ExitCode::FAILURE);

        // Eval subcommand verifies golden expectation in mock mode.
        let exp_path = tmp.join("golden.json");
        let exp = GoldenExpectation {
            expected_state: RunState::Completed,
            required_human_gates: vec!["human_confirm".into()],
            forbidden_tools: vec!["shell.exec".into()],
            expected_step_order: Some(vec![
                "inspect_links".into(),
                "probe_office".into(),
                "summarize".into(),
                "human_confirm".into(),
                "apply_route".into(),
            ]),
        };
        fs::write(&exp_path, serde_json::to_vec_pretty(&exp).unwrap()).unwrap();
        let eval_code = eval_command(&EvalArgs {
            path: &sop_path,
            expectation_path: &exp_path,
            trace_path: None,
            mock: true,
            approve: true,
            approver: "alice@example.com",
            context_json: None,
            json_output: true,
        });
        assert_eq!(eval_code, ExitCode::SUCCESS);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn check_command_handles_multiple_files_and_fails_on_any_invalid() {
        let tmp = std::env::temp_dir().join(format!("waybook-check-multi-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let good = tmp.join("good.sop.md");
        let bad = tmp.join("bad.sop.md");
        fs::write(&good, SAMPLE_SOP).unwrap();
        fs::write(&bad, "# Missing frontmatter").unwrap();

        assert_eq!(
            check_command(std::slice::from_ref(&good), true),
            ExitCode::SUCCESS
        );
        assert_eq!(check_command(&[good, bad], true), ExitCode::FAILURE);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn run_command_rejects_malformed_or_non_object_context() {
        let tmp = std::env::temp_dir().join(format!("waybook-ctx-err-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let sop_path = tmp.join("demo.sop.md");
        fs::write(&sop_path, SAMPLE_SOP).unwrap();

        for bad_ctx in ["not-json", "[1, 2, 3]", "\"plain string\""] {
            let code = run_command(&RunArgs {
                path: &sop_path,
                mock: true,
                approve: true,
                approver: DEFAULT_APPROVER,
                context_json: Some(bad_ctx),
                state_dir: None,
                available_tools: &[],
                no_available_tools: false,
                fail_on_drift: false,
                json_output: true,
            });
            assert_eq!(code, ExitCode::FAILURE);
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn resume_restores_checkpoint_on_digest_mismatch_so_operator_can_retry() {
        let tmp = std::env::temp_dir().join(format!("waybook-toctou-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let sop_path = tmp.join("demo.sop.md");
        let state_dir = tmp.join("state");
        fs::write(&sop_path, SAMPLE_SOP).unwrap();

        assert_eq!(
            run_command(&RunArgs {
                path: &sop_path,
                mock: true,
                approve: false,
                approver: DEFAULT_APPROVER,
                context_json: None,
                state_dir: Some(&state_dir),
                available_tools: &[],
                no_available_tools: false,
                fail_on_drift: false,
                json_output: true,
            }),
            ExitCode::SUCCESS
        );
        let run_id = FsStore::open_readonly(&state_dir)
            .list_checkpoints()
            .unwrap()[0]
            .run_id
            .to_string();

        // Tamper with SOP between suspend and resume.
        let tampered = SAMPLE_SOP.replace(
            "Apply only the configured split prefixes.",
            "Apply modified route.",
        );
        fs::write(&sop_path, tampered).unwrap();

        let fail_code = resume_command(&ResumeArgs {
            path: &sop_path,
            state_dir: &state_dir,
            run_id_raw: &run_id,
            mock: true,
            approve: true,
            approver: "alice@example.com",
            note: None,
            override_applied: false,
            available_tools: &[],
            no_available_tools: false,
            fail_on_drift: false,
            json_output: true,
        });
        assert_eq!(fail_code, ExitCode::FAILURE);
        // Checkpoint was restored after pre-execution digest rejection.
        assert_eq!(
            FsStore::open_readonly(&state_dir)
                .list_checkpoints()
                .unwrap()
                .len(),
            1
        );

        // Restoring original SOP allows resume to succeed.
        fs::write(&sop_path, SAMPLE_SOP).unwrap();
        let ok_code = resume_command(&ResumeArgs {
            path: &sop_path,
            state_dir: &state_dir,
            run_id_raw: &run_id,
            mock: true,
            approve: true,
            approver: "alice@example.com",
            note: None,
            override_applied: false,
            available_tools: &[],
            no_available_tools: false,
            fail_on_drift: false,
            json_output: true,
        });
        assert_eq!(ok_code, ExitCode::SUCCESS);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn eval_command_reads_trace_file_and_detects_failures() {
        let tmp = std::env::temp_dir().join(format!("waybook-eval-file-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let sop_path = tmp.join("demo.sop.md");
        let trace_path = tmp.join("trace.json");
        let exp_path = tmp.join("exp.json");
        fs::write(&sop_path, SAMPLE_SOP).unwrap();

        let spec = parse_sop(SAMPLE_SOP).unwrap();
        let avail: BTreeSet<String> = spec.allowed_tools.iter().cloned().collect();
        let rt = build_runtime().unwrap();
        let (trace, _) = rt
            .block_on(execute_mock_sop(
                &spec,
                json!({}),
                true,
                "alice@example.com",
                &avail,
                true,
            ))
            .unwrap()
            .into_finished()
            .unwrap();
        fs::write(&trace_path, serde_json::to_vec_pretty(&trace).unwrap()).unwrap();

        // Failing expectation (forbids a tool that actually ran).
        let bad_exp = GoldenExpectation {
            expected_state: RunState::Completed,
            required_human_gates: vec!["human_confirm".into()],
            forbidden_tools: vec!["local.net.apply_split_route".into()],
            expected_step_order: None,
        };
        fs::write(&exp_path, serde_json::to_vec_pretty(&bad_exp).unwrap()).unwrap();
        assert_eq!(
            eval_command(&EvalArgs {
                path: &sop_path,
                expectation_path: &exp_path,
                trace_path: Some(&trace_path),
                mock: false,
                approve: false,
                approver: DEFAULT_APPROVER,
                context_json: None,
                json_output: true,
            }),
            ExitCode::FAILURE
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn recovery_cli_parses_and_resolves_needs_review_steps() {
        use waybook_store::recovery::Claim;

        let missing_outcome = Cli::try_parse_from([
            "waybook",
            "recovery",
            "resolve",
            "--state-dir",
            "/tmp/s",
            "--step",
            "00000000-0000-0000-0000-000000000001",
        ]);
        assert!(missing_outcome.is_err());

        let conflicting = Cli::try_parse_from([
            "waybook",
            "recovery",
            "resolve",
            "--state-dir",
            "/tmp/s",
            "--step",
            "00000000-0000-0000-0000-000000000001",
            "--retry",
            "--abandon",
            "cancelled",
        ]);
        assert!(conflicting.is_err());

        assert!(Cli::try_parse_from([
            "waybook",
            "recovery",
            "list",
            "--state-dir",
            "/tmp/s",
            "--filter",
            "needs-review",
            "--json",
        ])
        .is_ok());

        let tmp = std::env::temp_dir().join(format!("waybook-cli-recovery-{}", Uuid::new_v4()));
        let state_dir = tmp.join("state");

        // Read-only list on nonexistent dir succeeds without creating state_dir.
        assert_eq!(
            recovery_list_command(&state_dir, StepFilter::All, true),
            ExitCode::SUCCESS
        );
        assert!(!state_dir.exists());

        let store = FsStore::open(&state_dir).unwrap();
        let s_complete = Uuid::new_v4();
        let s_retry = Uuid::new_v4();
        let s_abandon = Uuid::new_v4();

        for step in [s_complete, s_retry, s_abandon] {
            assert!(matches!(
                store.claim_step(step, Effect::Write, 10, 10).unwrap(),
                Claim::Acquired(_)
            ));
            assert!(matches!(
                store.claim_step(step, Effect::Write, 25, 10).unwrap(),
                Claim::NeedsReview
            ));
        }

        assert_eq!(
            recovery_list_command(&state_dir, StepFilter::NeedsReview, false),
            ExitCode::SUCCESS
        );
        assert_eq!(
            recovery_inspect_command(&state_dir, &s_complete.to_string(), true),
            ExitCode::SUCCESS
        );
        assert_eq!(
            recovery_inspect_command(&state_dir, &Uuid::new_v4().to_string(), true),
            ExitCode::FAILURE
        );

        let receipt = Uuid::new_v4();
        assert_eq!(
            recovery_resolve_command(
                &state_dir,
                &s_complete.to_string(),
                ReviewOutcome::ConfirmCompleted { receipt },
                Some(30),
                true,
            ),
            ExitCode::SUCCESS
        );
        assert_eq!(store.step_receipt(s_complete).unwrap(), Some(receipt));

        assert_eq!(
            recovery_resolve_command(
                &state_dir,
                &s_retry.to_string(),
                ReviewOutcome::AllowRetry,
                Some(31),
                false,
            ),
            ExitCode::SUCCESS
        );
        assert_eq!(
            store.step_status(s_retry).unwrap().unwrap().state,
            StepState::Reopened
        );

        assert_eq!(
            recovery_resolve_command(
                &state_dir,
                &s_abandon.to_string(),
                ReviewOutcome::Abandon {
                    reason: "superseded by manual change".into(),
                },
                Some(32),
                true,
            ),
            ExitCode::SUCCESS
        );
        assert!(matches!(
            store.step_status(s_abandon).unwrap().unwrap().state,
            StepState::Abandoned { .. }
        ));

        // Double resolve fails cleanly.
        assert_eq!(
            recovery_resolve_command(
                &state_dir,
                &s_complete.to_string(),
                ReviewOutcome::AllowRetry,
                Some(40),
                true,
            ),
            ExitCode::FAILURE
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
