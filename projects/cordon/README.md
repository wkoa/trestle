# Cordon

**Maturity**: `Stable (1.0.0 GA)` · **License**: `MIT OR Apache-2.0` · **Safety**: `unsafe_code = "forbid"`

An independent, zero-trust **Action Bus, Risk-Tiered Policy Gate (`L0–L3`), Privilege-Separated Ed25519 HITL Consent Authority, MCP Server Bridge, and Tauri 2 IPC Bridge** written in pure Rust.

## Why Cordon?

Agent-native applications should never maintain separate authorization logic for human UI clicks and AI agent tool calls. Cordon provides one capability bus where:

- **Every action declares a risk tier** (cached immutably at registration time):
  - `L0ReadOnly`: Read-only queries and diagnostics (auto-allowed within effective scope).
  - `L1ReversibleDraft`: Reversible local writes or drafts (auto-allowed within effective scope + audited).
  - `L2HumanConsent`: Sensitive or externally visible operations (requires a single-use Ed25519-signed `ConsentTicket` bound to exact canonical parameters, principal, optional agent, nonce, and bounded TTL).
  - `L3Forbidden`: Hard-denied actions that are **always denied unconditionally** on the Cordon bus for both human principals and AI agents, and excluded from authorized discovery (`tools/list` / `list_actions_for`).
- **On-Behalf-Of scope intersection**: Effective authority is always `principal.scopes ∩ agent.allowed_scopes`.
- **Privilege-separated, replay-proof HITL consent**:
  - `ConsentSigner` holds the 32-byte Ed25519 seed with `Zeroize` + `ZeroizeOnDrop` and redacts secrets/signatures in `fmt::Debug`.
  - `ConsentVerifier` holds only pinned public keys (`BTreeMap<key_id, VerifyingKey>` for multi-key rotation), uses strict Ed25519 verification (`verify_strict`), validates length-prefixed `cordon-hitl-v2` payloads, rejects expired and post-dated tickets, and tracks single-use nonces in a bounded TTL-pruning `NonceStore` (`InMemoryNonceStore` by default).
  - `ActionRegistry` retains only `Arc<ConsentVerifier>` (never signing keys) and validates parameters against `ActionDescriptor.input_schema` before policy/consent challenges.
- **Tamper-evident audit trail**:
  - Every allow, consent challenge, failure, unknown-action probe, and denial (with structured `principal_id` and `agent_id` hashed independently under domain `"cordon-audit-v1"`) is appended to a pluggable `AuditSink`.
  - `AuditLog` provides an in-memory SHA-256 hash-chained `AuditSink` (unbounded or bounded FIFO retention) with JSONL export and offline chain verification (`export_jsonl` / `verify_audit_jsonl`). Durable storage (for example, SQLite or an append-only file) is plugged in by implementing the `AuditSink` trait.

## Crates

- `cordon-core`: Action registry, schema validation, L0–L3 risk policy, privilege-separated Ed25519 `ConsentSigner` / `ConsentVerifier` / `ConsentAuthority`, bounded `NonceStore`, and tamper-evident `AuditSink` / `AuditLog`.
- `cordon-mcp`: JSON-RPC 2.0 Model Context Protocol (MCP) server (`initialize` version negotiation, `ping`, `notifications/initialized` lifecycle tracking, zero-disclosure `tools/list` with MCP `ToolAnnotations` + `_meta.cordon`, `tools/call` supporting `params._meta.cordon_consent` and legacy fallback, and bounded async `stdio` framing).
- `cordon-tauri-bridge`: Pure-Rust Tauri 2 IPC bridge (`TauriCordonBridge`) exposing camelCase pending-consent DTOs, TOCTOU-safe current-context consent resolution, bounded per-principal pending queues, and startup key-pinning verification (see the [Tauri 2 Integration Guide](https://github.com/wkoa/trestle/blob/main/docs/TAURI-INTEGRATION.md)).

## Quickstart

Run the self-contained MCP `stdio` walkthrough (`initialize` + `ping` -> zero-disclosure `tools/list` -> `L0` allow -> `L2` challenge -> Ed25519 ticket via `_meta.cordon_consent` -> `L2` allow -> `L3` hard-deny -> SHA-256 audit chain verification):

```bash
cargo run -p cordon-mcp --example stdio_demo -- --self-test
```

Launch the demo server in live MCP `stdio` mode for MCP clients (newline-delimited JSON-RPC 2.0 on `stdin`/`stdout`, diagnostics on `stderr`):

```bash
cargo run -p cordon-mcp --example stdio_demo
```

Run the headless Tauri 2 bridge walkthrough (L0 direct execution -> L2 pending prompt -> cross-principal block -> TOCTOU scope revocation block -> L2 approval -> L3 hard-deny -> JSONL audit verification):

```bash
cargo run -p cordon-tauri-bridge --example tauri_bridge_demo
```

Run all Cordon unit tests and doctests:

```bash
cargo test -p cordon-core -p cordon-mcp -p cordon-tauri-bridge
```
