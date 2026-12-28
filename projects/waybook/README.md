# Waybook

An independent, human-and-agent-shared **Executable Living SOP Engine** (`MIT OR Apache-2.0`, Maturity: **Stable `1.0.0 GA`**).

## Core Principles

- **One source of truth**: SOPs are plain version-controlled Markdown with YAML-subset frontmatter — readable by humans in any repository viewer and parsed deterministically by the Waybook runtime.
- **Hybrid execution**: Separates deterministic tool calls (`deterministic`), bounded agentic synthesis steps (`agentic`), and mandatory human approval checkpoints (`human_gate`).
- **Cryptographic checkpoint binding**: Suspended checkpoints embed a deterministic SHA-256 `spec_digest` and `suspended_step_id`, failing closed if the SOP changes between suspension and human approval.
- **Anti-rot feedback loop**: Collects structured `ExecutionTrace` logs, detects missing tools, rising failure/intervention/rejection drift, and overdue review cycles (`waybook-eval`), and validates changes against golden expectations before rollout.

## Crates

| Crate | Status | Responsibility |
| --- | --- | --- |
| `waybook-spec` | Implemented | Pure-Rust Markdown + YAML-subset SOP parser (`serde`, `thiserror`, `sha2`, `hex`), fenced-code-block-aware step parser, strict governance/SemVer/identifier linter, and deterministic `SopSpec::digest()`. |
| `waybook-runtime` | Implemented | Hybrid `SopRunner` with typed `StepExecutor` (`StepInvocation`, `StepExecutionOutput`, `StepExecutionError`), RFC 2119 `MUST`/`SHOULD`/`MAY` obligation semantics, `allowed_tools` enforcement on deterministic and agentic steps, and serializable suspend/resume checkpoints. Zero Cordon coupling. |
| `waybook-store` | Implemented | Crash-safe pure-Rust persistence (`CheckpointStore`, `TraceStore`, `InMemoryStore`, `FsStore`) with read-only inspection (`FsStore::open_readonly`), `0600` Unix permissions, atomic `claim_checkpoint`, lockfile-guarded JSONL trace appends, and lossy trace recovery diagnostics. |
| `waybook-eval` | Implemented | Version-filtered drift analysis (`FindingKind::{MissingTool, HighFailureRate, HighHumanIntervention, StaleReviewCycle}`), tool-parameter key-presence contract checking (`check_tool_contracts`), sanitized Markdown patch proposals (`propose_sop_revisions`), and golden-trace regression verification (`evaluate_golden`). |
| `waybook-cordon` | Implemented | Optional adapter bridging `waybook_runtime::StepExecutor` onto `cordon_core::ActionRegistry` with pluggable `AgentReasoner` hooks and single-use Ed25519 `ConsentTicket` enforcement for `L2HumanConsent` tools. |
| `waybook-cli` | Implemented | `waybook` binary (`check`, `inspect`, `run`, `pending`, `resume`, `drift`, `eval`, plus `--json`) for CI linting, local dry-run demos, checkpoint management, and golden-trace checks. |

### Implemented vs Planned

- **Implemented in `1.0.0 GA`**: Strict SOP parser & static validator, hybrid async runtime with human-gate checkpointing and audit-metadata pass-through, atomic single-host filesystem store, drift analyzer & key-presence tool contract checker, golden-trace evaluator, governed replay & dated-expectation reconciliation, Cordon adapter crate, and CLI.
- **Planned / Host-Provided**: Live LLM provider adapters for `AgentReasoner` / `StepExecutor::run_agent`, distributed multi-host store backends (e.g. PostgreSQL / object store), interactive approval UI inbox, and full JSON Schema parameter validation beyond key-presence checks.

## SOP Document Format

Every SOP is a UTF-8 Markdown file with strict YAML-subset frontmatter bounded by standalone `---` lines:

```markdown
---
id: sop-dns-readonly-triage        # required: [a-z0-9][a-z0-9_-]{0,63}
title: "Read-Only DNS Triage"      # required: non-empty string
version: "0.1.0"                   # required: SemVer MAJOR.MINOR.PATCH
owner: "@sre-triage"               # required: non-empty owner handle
review_cycle_days: 60              # required: integer > 0
risk_tier: l0_read_only            # optional (default l0_read_only): l0_read_only | l1_reversible_draft | l2_human_consent | l3_forbidden
allowed_tools:                     # required key (may be `[]` for manual/agentic SOPs)
  - dns.query_records
triggers:                          # optional list
  - "synthetic check timeout"
escalation: "@sre-oncall"          # optional scalar
---

## Step query_dns: Inspect DNS Records
- kind: deterministic              # required: deterministic | agentic | human_gate
- obligation: MUST                 # optional (default MUST): MUST | SHOULD | MAY
- tool: dns.query_records          # required on deterministic, forbidden on human_gate, allowlisted everywhere

Query `api.example.com` and verify A/AAAA records.
```

Parser safety guarantees:
- Unknown or duplicate frontmatter keys fail loudly (`allowed_tool:` typos are never ignored).
- Step metadata directives are parsed **only** in the contiguous top metadata block of a step; malformed directives (`* kind: human_gate`, `- Kind: human_gate`, `- kind : human_gate`, `- unknown_meta: foo`) fail with `SpecError::InvalidStepMetadata` instead of silently downgrading a `human_gate`.
- Markdown fenced code blocks (```` ``` ```` and `~~~`) never create phantom steps or alter step metadata.
- Trailing non-step H1/H2 sections (such as `## Rollback Notes` or `## Appendix`) terminate the preceding step cleanly instead of leaking into its instructions.

## Reference Examples

All checked-in examples use RFC 5737 / RFC 2606 placeholders only:

- `projects/waybook/examples/network-diagnose.sop.md`: Hybrid split-tunnel triage (`l2_human_consent`, 1 `human_gate`).
- `projects/waybook/examples/readonly-triage.sop.md`: Pure read-only DNS/HTTPS triage (`l0_read_only`, deterministic + agentic, no human gate).
- `projects/waybook/examples/multi-gate-remediation.sop.md`: Two-stage certificate rotation (`l2_human_consent`, `SHOULD` telemetry step + 2 `human_gate` checkpoints + trailing `## Rollback Notes`).

## Quick Start

```bash
# Statically validate all checked-in reference SOPs (supports --json)
cargo run -p waybook-cli -- check \
  projects/waybook/examples/network-diagnose.sop.md \
  projects/waybook/examples/readonly-triage.sop.md \
  projects/waybook/examples/multi-gate-remediation.sop.md

# Print the normalized JSON specification
cargo run -p waybook-cli -- inspect projects/waybook/examples/network-diagnose.sop.md

# Dry-run in mock mode and persist a suspended checkpoint
cargo run -p waybook-cli -- run projects/waybook/examples/network-diagnose.sop.md \
  --mock --state-dir /tmp/waybook-demo --context '{"target_prefix":"198.51.100.0/24"}'

# Inspect pending checkpoints without mutating or creating directories
cargo run -p waybook-cli -- pending --state-dir /tmp/waybook-demo --json

# Resume a suspended checkpoint (requires explicit --approve or --reject)
cargo run -p waybook-cli -- resume projects/waybook/examples/network-diagnose.sop.md \
  --state-dir /tmp/waybook-demo --run-id <RUN_UUID> \
  --mock --approve --approver alice@example.com --note "verified target prefix"

# Analyze historical drift against an explicit available tool catalog (CI-friendly exit code)
cargo run -p waybook-cli -- drift projects/waybook/examples/network-diagnose.sop.md \
  --state-dir /tmp/waybook-demo \
  --available-tool local.net.inspect_links \
  --available-tool local.net.probe_endpoint \
  --available-tool local.net.apply_split_route \
  --fail-on-drift

# Dry-run with simulated human approval across all human_gate checkpoints
cargo run -p waybook-cli -- run projects/waybook/examples/multi-gate-remediation.sop.md --mock --approve

# Verify a golden expectation against a recorded trace or simulated --mock run
cargo run -p waybook-cli -- eval projects/waybook/examples/network-diagnose.sop.md \
  --expectation golden.json --mock --approve --json
```

Live execution (without `--mock`) requires wiring a concrete `StepExecutor` backend such as `waybook-cordon` in your host application.

## Recursive improvement experiments

Use `waybook_eval::improvement::compare_replays` with an immutable host
rubric and paired results from a correction, independent holdouts, and
previously accepted cases. The candidate must improve on both a correction
and a holdout. Regressions, missing checks and required failures are
blocking even when the aggregate improves. This evaluator cannot execute
tools or publish a version. The host retains project isolation, version
pinning, real-world outcomes, human review, and rollback.

`waybook_eval::obligations::reconcile` compares a non-empty frozen list of
expected identifiers against host-inspected records. It reports missing,
failed, duplicate and unexpected output, including omissions when nothing was
returned. This mechanical check never authenticates the producer or approves
the result on a person's behalf.

## Local step recovery (1.2.0)

Use `FsStore::claim_step` for **new** operations on a trusted local filesystem. The host must durably bind a unique step UUID to one immutable request, requester and effect before dispatch. A workflow ID alone cannot distinguish its steps. Reuse that same UUID for retries. Choose `Write` for any operation with potential side effects. The store checks effect consistency, not the request contents.

1. Provide a consistent nondecreasing clock across workers and restarts. Use one unit for `now` and the positive TTL. Only the holder of `Claim::Acquired` may proceed. Recheck host authorization and `lease_is_current` with fresh time before dispatch.
2. A live lease yields `Busy`. An expired read can be reclaimed once. Further loss or any expired write yields `NeedsReview`. Never automatically repeat an uncertain write. Reconcile against the destination using its own idempotency key and receipts.
3. Save the outcome durably in the host before calling `finish_step`. Only the current lease may record a non-nil receipt UUID. Repeating that receipt with the same lease returns `Duplicate`. Inspect the reference via `step_receipt` even on a read-only handle. A missing reference cannot prove that a write failed.

A private `recovery-v1` directory holds at most three immutable records per step. Publishing a synced temporary file via an atomic hard link arbitrates completion and takeover. Unsupported filesystems must fail closed. Directory sync is Unix-only. The host must provision a durable root. Preserve the journal, including when reverting the consumer. Do not remove records or run legacy checkpoint consumption for the same operation. This mechanism fences local receipts only. External writes still need destination-side protection. The tests model process exits, not power loss.

## Held-out skill comparisons (1.5.0)

`governed_replay::preview` checks a paired submission. Use `skill_replay::FrozenSkill` when several candidates must instead share one independently measured baseline. The host freezes the rubric, correction, holdout and history inventory plus the baseline's checks and evidence before evaluating candidates. Supply a later revision of the same skill, the actual bounded edit, the unchanged contract, and candidate-only observations. Resolve currently valid references for **both** skill revisions, authorization, budget, goals, inputs, evidence and edit before each assessment.

`Gap` identifies missing or invalid evidence, inconsistent context and malformed case sets without assigning them a score. Each observation must identify the skill revision actually measured. A holdout input cannot serve as evidence in another partition even under a different revision. Shared reference material is allowed. Before deployment, regressions, required failures and insufficient gains yield `KeepBaseline`. Passing all checks yields at most `HumanReview`. Call `advice_for` with the current deployed revision. Only a failing or regressing candidate already in use can yield `ConsiderRollback`. A historical replay cannot establish which revision is currently eligible for deployment. Recheck the intended release target and evidence independently. No result activates a change, updates a permission or rolls back a skill. Hosts must verify how each revision was produced, protect the frozen data from candidates and obtain independent approval. Run `cargo test -p waybook-eval skill_replay` for synthetic comparisons.
