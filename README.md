# Trestle

An independent, clean-room Rust monorepo hosting modular, permissive (`MIT OR Apache-2.0`) building blocks for **Agent-Native desktop workspaces, executable SOPs, zero-trust split-tunnel networking, and lightweight remote assistance**.

Each sub-project under `projects/` is designed with a standalone identity, an independent README, and a strictly acyclic dependency boundary so it can be consumed on its own or split into its own repository without friction.

## Independent Projects

| Project | Path | Purpose | Status |
| --- | --- | --- | --- |
| **Cordon** | `projects/cordon` | Unified Action Bus + MCP bridge + `L0–L3` risk-tiered zero-trust authorization + signed HITL consent tickets + tamper-evident audit chain | Alpha (`v0.1.0`) |
| **Waybook** | `projects/waybook` | Human-and-agent-shared executable Living SOP engine (`Markdown + YAML`), durable suspend/resume checkpoints (`waybook-store`), execution trace drift detection & patch proposals, and CLI | Alpha (`v0.1.0`) |
| **Weir** | `projects/weir` | Clean-room zero-trust split-tunnel routing policy, HPKE device challenge-response authentication, Ed25519 signed release manifest verifier, and least-privilege helper IPC contract | Alpha (`v0.1.0`) |
| **Telepane** | `projects/telepane` | Permissively licensed (`MIT OR Apache-2.0`) lightweight remote assistance core traits, protocol, and consent-first host session engine (capture, desktop-guarded input, WebRTC DataChannel, clipboard loop guard) | Alpha (`v0.1.0`) |
| **Workgraph** | `projects/workgraph` | Agent-Native workspace collaboration schema (`workgraph://<kind>/<id>` entity URIs, dual-representation Markdown/Block document patching, and interactive IM cards) | Alpha (`v0.1.0`) |

## Architecture & Dependency DAG

```text
cordon    (zero internal deps — standalone action bus & HITL gate)
weir      (zero internal deps — standalone split-tunnel policy, HPKE auth & release verifier)
telepane  (zero internal deps — standalone remote assistance protocol & session engine)
workgraph (zero internal deps — standalone Agent-Native workspace entity & card schemas)
waybook   (depends only on abstract StepExecutor; optional adapter for cordon)
```

## Quick Start

```bash
# Run clean-room & public-readiness guards
python3 scripts/check_leaks.py
python3 scripts/check_public_readiness.py

# Build and test all 19 workspace crates
cargo test --workspace

# Run end-to-end developer demos (zero external services required)
cargo run -p cordon-mcp --example stdio_demo -- --self-test
cargo run -p waybook-cli -- run projects/waybook/examples/network-diagnose.sop.md --mock --approve
cargo run -p weir-hpke --example handshake_demo
cargo run -p weir-policy --example policy_sim
cargo run -p weir-manifest --example verify_release
cargo run -p telepane-rtc --example loopback_session
cargo run -p telepane-session --example attended_session
cargo run -p workgraph-schema --example workspace_flow
```

See [docs/TAURI-INTEGRATION.md](docs/TAURI-INTEGRATION.md) for wiring `cordon-tauri-bridge` into a Tauri 2 desktop shell, and [AGENTS.md](AGENTS.md) for the repository's clean-room Agent Constitution.

## Licensing & Governance

- Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
- CI enforces `deny.toml` to prevent strong copyleft (`AGPL` / `GPL` / `LGPL`) contamination.
- See [SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md).
