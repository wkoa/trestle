# Trestle

An independent, clean-room Rust monorepo hosting modular, permissive (`MIT OR Apache-2.0`) building blocks for **Agent-Native desktop workspaces, executable Living SOPs, zero-trust split-tunnel networking, and lightweight attended remote assistance**.

Each sub-project under `projects/` is designed with a standalone identity, an independent README, runnable examples, and a strictly acyclic dependency boundary so it can be consumed on its own or split into its own repository without friction.

[Roadmap for reusable execution and review contracts](docs/ROADMAP.md) · [Architecture](docs/ARCHITECTURE.md)

The 1.6.0 source tree hardens operator recovery, incremental projections, streaming subprocess diagnostics, recursive schema checks, and async LAN transfer timeouts across Waybook, Workgraph, Agent Runtime, Cordon, and Ferry (MSRV 1.89). See [the changelog](CHANGELOG.md) for all increments since `1.0.0 GA`. The table records the initial GA baseline.

## Independent Projects

| Project | Path | Purpose | Status |
| --- | --- | --- | --- |
| **Cordon** | [`projects/cordon`](projects/cordon/README.md) | Unified Action Bus + MCP bridge + `L0–L3` risk-tiered zero-trust authorization + privilege-separated Ed25519 HITL consent + tamper-evident SHA-256 audit chain + Tauri 2 bridge | **1.0.0 GA** |
| **Waybook** | [`projects/waybook`](projects/waybook/README.md) | Human-and-agent-shared executable Living SOP engine (`Markdown + YAML`), crash-safe suspend/resume checkpoints (`waybook-store`), execution trace drift detection, golden evaluation, governed replay & dated-expectation reconciliation (`waybook-eval`), optional Cordon adapter, and `waybook` CLI | **1.0.0 GA** |
| **Weir** | [`projects/weir`](projects/weir/README.md) | Clean-room zero-trust split-tunnel routing policy, `weir-hpke-v1` X25519 device challenge-response authentication with replay protection, Ed25519 signed release manifest verifier, and least-privilege helper IPC contract | **1.0.0 GA** |
| **Telepane** | [`projects/telepane`](projects/telepane/README.md) | Permissively licensed (`MIT OR Apache-2.0`) lightweight attended remote assistance: bounded protocol framing, capture/input/RTC traits, async WebSocket transport (`telepane-ws`), consent-first Host/Controller session engine, and attended macOS/Windows desktop adapter (`telepane-desktop`) with Noise `NNpsk0` one-use invitations | **1.0.0 GA** |
| **Workgraph** | [`projects/workgraph`](projects/workgraph/README.md) | Agent-Native workspace collaboration schema (`workgraph://<kind>/<id>` entity URIs, bidirectional Markdown/Block document patching with optimistic concurrency, interactive IM cards, in-memory backlink graph, scoped provenance/intent, revocation & goal-chain projection, and `workgraph-schema::authority_log` detached cryptographic anti-rollback log) | **1.0.0 GA** |
| **Ferry** | [`projects/ferry`](projects/ferry/README.md) | Clean-room LocalSend Protocol v2 compatible LAN drop core (UDP discovery, TOFU fingerprint pinning, constant-time PIN lockout, safe filename sanitization, consent-first streaming HTTP/1.1 transfer) | **1.0.0 GA** |
| **Agent Runtime** | [`projects/agent-runtime`](projects/agent-runtime/README.md) | Isolated executor contracts (`agent-runtime-core`: attempt-scoped cancellable lifecycles, deterministic event replay, bounded local inference tickets) and optional bounded JSONL subprocess adapter (`trestle-agent-cli`) | **1.0.0 GA** |
| **Tallier** | [`projects/tallier`](projects/tallier/README.md) | Fixed-point double-entry ledger unifying cash/project P&L and physical inventory conservation, SHA-256 hash chain, versioned `ProductionArchive` capture/restore, hardware serial lineage, multi-level BOM/CSV importer, MRP-lite shortage planner, and light manufacturing work orders | **1.0.0 GA** |

## Architecture & Dependency DAG

```text
cordon    (zero internal deps — standalone action bus, MCP server & Tauri bridge)
weir      (zero internal deps — standalone split-tunnel policy, HPKE auth, helper IPC & release verifier)
telepane      (zero internal deps — standalone remote assistance protocol, capture/input/RTC/WS traits, session engine & attended desktop adapter)
workgraph     (zero internal deps — standalone Agent-Native workspace entity, document, card, graph, revocation, goal-chain & authority_log schemas)
ferry         (zero internal deps — standalone LocalSend v2 compatible LAN discovery & streaming drop engine)
agent-runtime (zero internal deps — standalone executor contracts in agent-runtime-core & optional JSONL subprocess adapter in trestle-agent-cli)
tallier   (zero internal deps — standalone double-entry ledger, inventory conservation, BOM/MRP & work orders)
waybook   (depends only on abstract StepExecutor; optional waybook-cordon adapter bridges to cordon-core)
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full dependency diagram, security invariants, and an honest breakdown of `1.0.0 GA` implemented crates vs planned OS/runtime leaf crates.

## Quick Start

```bash
# Run clean-room, DAG boundary, and public-readiness guards
python3 scripts/check_leaks.py
python3 scripts/check_dag.py
python3 scripts/check_public_readiness.py

# Build, lint, test (unit + doc-tests), and check rustdoc across all 27 crates
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

# Run end-to-end developer demos (zero external services required)
cargo run -p cordon-mcp --example stdio_demo -- --self-test
cargo run -p cordon-tauri-bridge --example tauri_bridge_demo
cargo run -p waybook-cli -- check projects/waybook/examples/network-diagnose.sop.md projects/waybook/examples/readonly-triage.sop.md projects/waybook/examples/multi-gate-remediation.sop.md projects/waybook/examples/android-panel-triage.sop.md projects/waybook/examples/android-panel-ota.sop.md
cargo run -p waybook-cli -- run projects/waybook/examples/network-diagnose.sop.md --mock --approve
cargo run -p waybook-cordon --example network_sop_cordon
cargo run -p weir-hpke --example handshake_demo
cargo run -p weir-policy --example policy_sim
cargo run -p weir-helper-proto --example helper_ipc_demo
cargo run -p weir-manifest --example verify_release
cargo run -p telepane-rtc --example loopback_session
cargo run -p telepane-ws --example ws_loopback_session
cargo run -p telepane-session --example attended_session
cargo run -p workgraph-schema --example workspace_flow
cargo run -p ferry-lan --example lan_drop_demo
cargo run -p tallier-bom --example opc_hardware_flow
```

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Monorepo DAG, threat invariants, and `1.0.0 GA` vs planned OS crate scope
- [docs/TAURI-INTEGRATION.md](docs/TAURI-INTEGRATION.md) — Wiring `cordon-tauri-bridge` into a Tauri 2 desktop shell
- [AGENTS.md](AGENTS.md) — Clean-room Agent Constitution and Go-Public Gate
- [CHANGELOG.md](CHANGELOG.md) — Release history

## Licensing & Governance

- Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
- All 27 workspace crates forbid `unsafe` (`unsafe_code = "forbid"`) and forbid `.unwrap()` / `.expect()` / `panic!` in production code.
- CI enforces [`deny.toml`](deny.toml) to prevent strong copyleft (`AGPL` / `GPL` / `LGPL`) contamination.
- See [SECURITY.md](SECURITY.md) for Private Vulnerability Reporting and [CONTRIBUTING.md](CONTRIBUTING.md) for contribution rules.
