# Trestle Architecture

Trestle is a clean-room Rust monorepo (`MIT OR Apache-2.0`, MSRV `1.89`, `1.6.0`) composed of **eight independent sub-projects** (`27` workspace crates) designed for Agent-Native desktop workspaces, executable Living SOPs, zero-trust split-tunnel networking, lightweight attended remote assistance, LAN peer file drop, isolated agent execution, and fixed-point ledger/BOM operations.

Every sub-project is built to stand alone — with its own brand-neutral identity, README, tests, and runnable examples — so downstream products can consume individual crates or split a sub-project into its own repository via `git subtree split` without refactoring.

---

## Workspace Dependency DAG

The workspace dependency graph is enforced by [`scripts/check_dag.py`](../scripts/check_dag.py) in CI (`AGENTS.md` Article III.3):

```mermaid
flowchart TB
  subgraph Cordon["Cordon (Action Bus & HITL)"]
    cordon_core["cordon-core"]
    cordon_mcp["cordon-mcp"] --> cordon_core
    cordon_tauri["cordon-tauri-bridge"] --> cordon_core
  end

  subgraph Waybook["Waybook (Executable SOP Engine)"]
    waybook_spec["waybook-spec"]
    waybook_runtime["waybook-runtime"] --> waybook_spec
    waybook_eval["waybook-eval"] --> waybook_runtime
    waybook_eval --> waybook_spec
    waybook_store["waybook-store"] --> waybook_runtime
    waybook_cli["waybook-cli"] --> waybook_spec
    waybook_cli --> waybook_runtime
    waybook_cli --> waybook_eval
    waybook_cli --> waybook_store
    waybook_cordon["waybook-cordon (optional adapter)"] --> waybook_runtime
    waybook_cordon --> waybook_spec
    waybook_cordon --> cordon_core
  end

  subgraph Weir["Weir (Zero-Trust Split-Tunnel)"]
    weir_hpke["weir-hpke"]
    weir_policy["weir-policy"]
    weir_helper["weir-helper-proto"]
    weir_manifest["weir-manifest"] --> weir_policy
  end

  subgraph Telepane["Telepane (Attended Remote Assistance)"]
    telepane_proto["telepane-proto"]
    telepane_capture["telepane-capture"] --> telepane_proto
    telepane_input["telepane-input"] --> telepane_proto
    telepane_rtc["telepane-rtc"] --> telepane_proto
    telepane_ws["telepane-ws"] --> telepane_proto
    telepane_ws --> telepane_rtc
    telepane_session["telepane-session"] --> telepane_proto
    telepane_session --> telepane_input
    telepane_desktop["telepane-desktop"] --> telepane_proto
    telepane_desktop --> telepane_input
    telepane_desktop --> telepane_session
  end

  subgraph Workgraph["Workgraph (Workspace Schema)"]
    workgraph_schema["workgraph-schema"]
  end

  subgraph Ferry["Ferry (LocalSend v2 LAN Drop)"]
    ferry_proto["ferry-proto"]
    ferry_lan["ferry-lan"] --> ferry_proto
  end

  subgraph Executors["Agent Runtime"]
    agent_cli["trestle-agent-cli"] --> agent_core["agent-runtime-core"]
  end

  subgraph Tallier["Tallier (Ledger, Inventory & BOM)"]
    tallier_core["tallier-core"]
    tallier_bom["tallier-bom"] --> tallier_core
  end
```

### Isolation Guarantees

- `cordon`, `weir`, `telepane`, `workgraph`, `ferry`, `tallier`, and `agent-runtime` have **zero** dependencies on each other or on `waybook`.
- Core `waybook` crates (`waybook-spec`, `waybook-runtime`, `waybook-eval`, `waybook-store`, `waybook-cli`) interact with tools exclusively through the abstract `StepExecutor` trait and have **zero** dependency on `cordon`.
- Only the optional `waybook-cordon` adapter crate bridges `waybook-runtime` onto `cordon-core`.

---

## Security & Safety Invariants

All 27 crates inherit workspace lints (`unsafe_code = "forbid"`, `missing_debug_implementations = "warn"`, `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`, `clippy::panic = "deny"`) and permissive license enforcement via [`deny.toml`](../deny.toml).

| Project | Core Security Invariants |
| --- | --- |
| **Cordon** | `L3Forbidden` always denied; effective scopes = `principal ∩ agent`; privilege-separated `ConsentSigner` (`Zeroize` + `ZeroizeOnDrop`) vs public-key-only `ConsentVerifier`; Ed25519 `.verify_strict()` on length-prefixed `cordon-hitl-v2` payloads bound to `(key_id, nonce, action, params_digest, principal_id, optional agent_id, iat, exp)`; bounded TTL-pruning nonce replay store; recursive depth-capped JSON Schema validation (nested objects, array `items`, `enum`, numeric/string/count bounds); `preserve_order`-invariant SHA-256 hash-chained `AuditLog` with `from_anchor` restart resumption; TOCTOU-free `TauriCordonBridge` re-validating live `ExecutionContext` on approval; zero-disclosure MCP `tools/list`. |
| **Waybook** | Code-fence-aware Markdown/YAML parser rejecting malformed step metadata to prevent silent `human_gate` downgrades; tool allowlist enforced at parse time and runtime for both `Deterministic` and `Agentic` steps; `RunCheckpoint` bound to `(sop_id, sop_version, spec_digest, suspended_step_id)` verified on `resume()`; crash-safe atomic checkpoint writes + single-winner `claim_checkpoint`; lockfile-guarded JSONL trace appends; `StepRecoveryStore` (both `FsStore` and `InMemoryStore`) with fenced leases, lease extension, operator review resolution (`ConfirmCompleted`, `AllowRetry`, `Abandon`), completed-step pruning, and `waybook recovery list\|inspect\|resolve` CLI; dual-indexed consent vault in `waybook-cordon` linking `StepTrace` to Cordon's `audit_seq` and `audit_hash`; non-activating `waybook-eval` governed replay, paired observations, serializable `skill_replay`, obligation checks, and explicitly dated expectation reconciliation. |
| **Weir** | Ephemeral-static `X25519 + HKDF-SHA256 + AES-256-GCM` challenge sealing (`weir-hpke-v1`, explicitly distinct from RFC 9180 wire format) with low-order point rejection, `Zeroize` key hygiene, and bounded `ChallengeReplayGuard`; `SplitPolicy` rejects `0.0.0.0/0`, non-canonical prefixes, overlapping allowed prefixes, special-use/reserved CIDRs, and tunnel-pool overlaps; `HelperCommand` / `HelperEvent` bounded (`4096` B) validated IPC with fixed lifecycle surface; `ManifestVerifier` enforces Ed25519 `.verify_strict()`, `key_id` binding, channel pinning, key revocation, future-skew bounds, anti-downgrade SemVer checks, and streaming SHA-256 verification. |
| **Telepane** | Bounded length-prefixed control frames (`MAX_FRAME_BYTES = 64 KiB`); `SafeInputDispatcher` enforces `DesktopContextGuard` before every pointer/key/text event, caps concurrent held keys and touch pointers, rejects display mismatches, and retains un-released keys on partial disconnect errors for retry; `HostSession` blocks input prior to explicit consent (manual or constant-time `SessionPasscode` with lockout), enforces consent/keepalive timeouts, and suppresses clipboard echo loops; `IceServerConfig` zeroizes and redacts TURN credentials; `telepane-desktop` binds single-use 2-minute invitations over Noise `NNpsk0` on private interfaces with 1-hour session caps and per-frame/per-injection permission probes. |
| **Workgraph** | Strict `workgraph://<kind>/<id>` URI validation rejecting path traversal, trailing dots, and Windows reserved device names; bidirectional `Document::from_markdown` / `render_markdown` with dynamic code-fence sizing and link-injection escaping; atomic `Document::apply_patch` with optimistic revision concurrency and checked overflow; `WorkspaceGraph` backlink index across documents and validated `InteractiveCard` payloads; fail-closed scoped `provenance::Pointer` reads, non-executing `intent::IntentDraft`, authenticated `revocation_graph` dependent availability projection with atomic incremental `apply_entry` and `head()` inspection, versioned `goal_chain` review, and `workgraph-schema::authority_log` detached cryptographic anti-rollback log. |
| **Ferry** | LocalSend v2 camelCase protocol validation; strict filename hygiene rejecting path traversal, control characters, trailing dots, and Windows reserved names; non-clobbering atomic file commits via async `tokio::fs` / `spawn_blocking`; salted constant-time `PinVerifier` (`Zeroize` + `ZeroizeOnDrop`) with brute-force lockout; TOFU peer fingerprint pinning; RFC 3986 percent-encoded query parameters; configurable per-operation HTTP connect/read/write timeouts; consent-first single-use upload tokens and streaming SHA-256 verification. |
| **Agent Runtime** | `agent-runtime-core` enforces attempt-scoped event ordering, hierarchical sticky `Cancellation::child()` tokens, quarantine of stale/post-terminal events, bounded `Delegations` with isolated per-child cancellation, non-blocking pause/finish draining, drop-guarded `Ticket` pending counts, and snapshot-checked `local::LocalTicket` delivery; `trestle-agent-cli` requires host-configured absolute executable and root paths, clears child env by default, bounds stdin (`256 KiB`), streaming line-by-line stdout (`2 MiB`, `4096` events, `256 KiB`/record), and concurrent stderr diagnostics (`64 KiB` default), preserves exit code/line context in `CliExecutionError`, and kills/reaps the direct child on timeout or cancellation while keeping OS sandboxing in the host. |
| **Tallier** | Checked fixed-point integer accounting and inventory math (zero floating-point calculations); strict per-unit zero-sum conservation invariant across money and physical stock bins; non-negative bin guards; immutable SHA-256 hash-chained journal (`tallier-ledger-v1`) with reversing-entry corrections and checksum-verified `ProductionArchive` capture/restore; cycle-checked multi-level BOM explosion, MRP-lite shortage planning, and hardware serial-number lineage. |

---

## Implemented Scope vs Planned OS Leaf Crates (`1.0.0 GA`)

Trestle `1.0.0 GA` ships **27 zero-`unsafe` crates** across 8 independent sub-projects, building and testing cleanly in headless Linux, macOS, and Windows CI without native kernel drivers, WebKit, or privileged daemons:

| Project | Implemented in `1.0.0 GA` (Zero-`unsafe` Rust) | Planned Separate OS / Runtime Leaf Crates |
| --- | --- | --- |
| **Cordon** | `cordon-core`, `cordon-mcp` (JSON-RPC 2.0 + stdio), `cordon-tauri-bridge` (pure-Rust DTO/state bridge) | Optional persistent SQLite/WAL `AuditSink` & `NonceStore` backends; Streamable HTTP MCP transport |
| **Waybook** | `waybook-spec`, `waybook-runtime`, `waybook-eval` (drift, golden eval, `governed_replay`, `paired_observations`, `dated_expectations`, `obligations`, `progress`, `improvement`, `labels`), `waybook-store` (in-memory + FS), `waybook-cordon`, `waybook-cli` | Pluggable LLM `AgentReasoner` provider adapters; distributed store backends |
| **Weir** | `weir-hpke`, `weir-policy`, `weir-helper-proto`, `weir-manifest` | OS-specific TUN/routing leaf crates (Windows Wintun/IPHelper, macOS `utun`/NetworkExtension, Linux `netlink`) and privileged helper daemon |
| **Telepane** | `telepane-proto`, `telepane-capture` (traits + `SyntheticCapturer`), `telepane-input` (traits + `SafeInputDispatcher` + `keyboard` negotiation), `telepane-rtc` (traits + `InMemoryLoopbackChannel`), `telepane-ws` (async TCP/WebSocket `DataChannelTransport` & signaling), `telepane-session` (`HostSession` + `ControllerSession`), `telepane-desktop` (Noise `NNpsk0` attended macOS/Windows primary-display JPEG + guarded input adapter) | Additional OS capture backends (DXGI/WGC, ScreenCaptureKit, PipeWire, Android MediaProjection), Android AccessibilityService input injector, live WebRTC peer transport, GPU viewer |
| **Workgraph** | `workgraph-schema` (URIs, bidirectional Markdown/Block docs, interactive cards, `WorkspaceGraph`, `provenance`, `intent`, `revocation_graph`, `goal_chain`, `authority_log` detached cryptographic anti-rollback log) | Persistent graph/document sync backends and CRDT/realtime collaboration adapters |
| **Ferry** | `ferry-proto` (LocalSend v2 wire types, filename/PIN/TOFU guards, consent session state machine), `ferry-lan` (UDP discovery, peer registry, streaming HTTP/1.1 transfer server & client) | Optional `rustls` + `rcgen` self-signed TLS wrapper crate for HTTPS LocalSend v2 interoperability; WebRTC DataChannel P2P fallback adapter for browser PWAs |
| **Agent Runtime** | `agent-runtime-core` (`Attempt`, `Cancellation`, `Lifecycle`, `ReplayExecutor`, `local::LocalProfile` / `LocalTicket`), `trestle-agent-cli` (bounded JSONL subprocess adapter) | ACP client transport and distributed attempt leasing |
| **Tallier** | `tallier-core` (fixed-point double-entry ledger, project P&L, SHA-256 journal chain, `SerialRegistry`), `tallier-bom` (multi-level BOM, KiCad/EDA CSV parser, `ProductionArchive`, `assess_inventory`, MRP-lite shortage planner, `WorkOrder`) | Persistent WAL/SQLite ledger backend; accountant export templates (Excel/CSV voucher bundles) |

Any future OS FFI leaf crate requiring `unsafe` will remain strictly isolated per [`AGENTS.md`](../AGENTS.md) Article IV.2 with narrow safe wrappers and `// SAFETY:` proofs on every block.
