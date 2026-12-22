# Cordon

An independent, zero-trust **Action Bus, Risk-Tiered Policy Gate (`L0–L3`), Signed Human-in-the-Loop (HITL) Consent Authority, and MCP Bridge** written in pure Rust (`MIT OR Apache-2.0`).

## Why Cordon?

Agent-native applications should never maintain separate authorization logic for human UI clicks and AI agent tool calls. Cordon provides one capability bus where:

- **Every action declares a risk tier**:
  - `L0ReadOnly`: Read-only queries and diagnostics (auto-allowed within scope).
  - `L1ReversibleDraft`: Reversible local writes or drafts (auto-allowed + audited).
  - `L2HumanConsent`: Sensitive or externally visible operations (requires a one-time Ed25519-signed `ConsentTicket` bound to exact parameters).
  - `L3Forbidden`: Hard-denied actions that can never be delegated to agents.
- **On-Behalf-Of scope intersection**: Effective authority is always `principal.scopes ∩ agent.allowed_scopes`.
- **Replay-proof HITL consent**: Tickets bind `(action, sha256(params), principal, nonce, expiry)` and cannot be reused or replayed with altered arguments.
- **Tamper-evident audit chain**: Every allow and deny decision is appended to a SHA-256 hash-chained `AuditLog`.

## Crates

- `cordon-core`: Action registry, risk policy, Ed25519 consent authority, and hash-chained audit log.
- `cordon-mcp`: JSON-RPC 2.0 Model Context Protocol (MCP) dispatcher and newline-delimited async `stdio` transport over `cordon-core`.
- `cordon-tauri-bridge`: Framework-agnostic Tauri 2 IPC bridge (`TauriCordonBridge`) exposing camelCase pending-consent DTOs while keeping Ed25519 signing keys and original request parameters strictly inside Rust (see [docs/TAURI-INTEGRATION.md](../../docs/TAURI-INTEGRATION.md)).

## Quickstart

Run the self-contained MCP `stdio` walkthrough (`L0` allow -> `L2` challenge -> Ed25519 ticket sign -> `L2` allow -> `L3` hard-deny -> SHA-256 audit chain verification):

```bash
cargo run -p cordon-mcp --example stdio_demo -- --self-test
```

Launch the demo server in live MCP `stdio` mode for MCP clients (newline-delimited JSON-RPC 2.0 on `stdin`/`stdout`, diagnostic output on `stderr`):

```bash
cargo run -p cordon-mcp --example stdio_demo
```

Run Cordon unit tests:

```bash
cargo test -p cordon-core -p cordon-mcp
```
