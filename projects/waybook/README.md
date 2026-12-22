# Waybook

An independent, human-and-agent-shared **Executable Living SOP Engine** (`MIT OR Apache-2.0`).

## Core Principles

- **One source of truth**: SOPs are plain version-controlled Markdown with YAML frontmatter — readable in any docs UI by humans and parsed deterministically by the Waybook runtime.
- **Hybrid execution**: Separates deterministic tool steps (`deterministic`), bounded LLM reasoning steps (`agentic`), and mandatory human approval checkpoints (`human_gate`).
- **Anti-rot feedback loop**: Collects structured `ExecutionTrace` logs, detects rising failure or human-intervention drift (`waybook-eval`), and validates changes against golden traces before rollout.

## Crates

- `waybook-spec`: Zero-dependency Markdown + YAML frontmatter SOP parser and static policy linter.
- `waybook-runtime`: Hybrid step runner with serializable suspend/resume checkpoints.
- `waybook-eval`: Drift detection, tool-schema impact checks, and golden-trace regression evaluator.
- `waybook-cli`: CLI (`waybook check`, `waybook inspect`) for CI and local validation.
