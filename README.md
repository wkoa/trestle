# Trestle

An independent, clean-room Rust monorepo hosting modular, permissive (`MIT OR Apache-2.0`) building blocks for **Agent-Native desktop workspaces, executable SOPs, zero-trust split-tunnel networking, and lightweight remote assistance**.

Each sub-project under `projects/` is designed with a standalone identity, an independent README, and a strictly acyclic dependency boundary so it can be consumed on its own or split into its own repository without friction.

## Independent Projects

| Project | Path | Purpose | Status |
| --- | --- | --- | --- |
| **Cordon** | `projects/cordon` | Unified Action Bus + MCP bridge + `L0–L3` risk-tiered zero-trust authorization + signed HITL consent tickets + tamper-evident audit chain | Alpha (`v0.1.0`) |
| **Waybook** | `projects/waybook` | Human-and-agent-shared executable Living SOP engine (`Markdown + YAML`), suspend/resume checkpoints, execution trace drift detection, and golden-trace regression CLI | Alpha (`v0.1.0`) |
| **Weir** | `projects/weir` | Clean-room zero-trust split-tunnel routing policy, HPKE device challenge-response authentication, and least-privilege helper IPC contract | Alpha (`v0.1.0`) |
| **Telepane** | `projects/telepane` | Permissively licensed (`MIT OR Apache-2.0`) lightweight remote assistance core traits & protocol (screen capture, input injection, WebRTC media/DataChannel abstraction) | Alpha (`v0.1.0`) |

## Architecture & Dependency DAG

```text
cordon   (zero internal deps — standalone action bus & HITL gate)
weir     (zero internal deps — standalone split-tunnel policy & HPKE auth)
telepane (zero internal deps — standalone remote assistance protocol & traits)
waybook  (depends only on abstract ActionExecutor; optional adapter for cordon)
```

## Quick Start

```bash
# Run clean-room & leak guard
python3 scripts/check_leaks.py

# Build and test all workspace crates
cargo test --workspace

# Validate a sample executable SOP with Waybook CLI
cargo run -p waybook-cli -- check projects/waybook/examples/network-diagnose.sop.md
```

## Licensing & Governance

- Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
- CI enforces `deny.toml` to prevent strong copyleft (`AGPL` / `GPL` / `LGPL`) contamination.
- See [SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md).
