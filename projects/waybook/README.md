# Waybook

An independent, human-and-agent-shared **Executable Living SOP Engine** (`MIT OR Apache-2.0`, Maturity: **Alpha `v0.1.0`**).

## Core Principles

- **One source of truth**: SOPs are plain version-controlled Markdown with YAML frontmatter — readable in any docs UI by humans and parsed deterministically by the Waybook runtime.
- **Hybrid execution**: Separates deterministic tool steps (`deterministic`), bounded LLM reasoning steps (`agentic`), and mandatory human approval checkpoints (`human_gate`).
- **Anti-rot feedback loop**: Collects structured `ExecutionTrace` logs, detects rising failure or human-intervention drift (`waybook-eval`), and validates changes against golden traces before rollout.

## Crates

- `waybook-spec`: Zero-dependency Markdown + YAML frontmatter SOP parser and static policy linter.
- `waybook-runtime`: Hybrid step runner with serializable suspend/resume checkpoints (`StepExecutor` trait only; zero Cordon coupling).
- `waybook-eval`: Drift detection, tool-schema impact checks, Markdown SOP patch proposals (`propose_sop_revisions`), and golden-trace regression evaluator.
- `waybook-store`: Pure-Rust durable checkpoint & append-only JSONL execution trace storage (`CheckpointStore`, `TraceStore`, `InMemoryStore`, `FsStore`).
- `waybook-cordon`: Optional adapter bridging `waybook_runtime::StepExecutor` onto `cordon_core::ActionRegistry` with pluggable `AgentReasoner` hooks and single-use Ed25519 `ConsentTicket` enforcement for `L2HumanConsent` tools.
- `waybook-cli`: CLI (`waybook check`, `waybook inspect`, `waybook run --mock [--approve] [--state-dir]`, `waybook pending`, `waybook resume`, `waybook drift`) for CI validation and local dry-run demos.

## Quick Start

```bash
# Statically validate the reference RFC 5737 split-tunnel SOP
cargo run -p waybook-cli -- check projects/waybook/examples/network-diagnose.sop.md

# Print the normalized JSON specification
cargo run -p waybook-cli -- inspect projects/waybook/examples/network-diagnose.sop.md

# Dry-run in mock mode (suspends cleanly at the human_confirm gate)
cargo run -p waybook-cli -- run projects/waybook/examples/network-diagnose.sop.md --mock

# Dry-run with simulated human approval + post-run drift evaluation
cargo run -p waybook-cli -- run projects/waybook/examples/network-diagnose.sop.md --mock --approve

# Run the end-to-end Waybook + Cordon Ed25519 consent & audit-chain integration tests
cargo test -p waybook-cordon
```

Live execution (without `--mock`) requires wiring a concrete `StepExecutor` backend such as `waybook-cordon` in your host application.
