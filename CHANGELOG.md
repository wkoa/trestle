# Changelog

All notable changes to the Trestle monorepo are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and all crates adhere to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.6.0] - 2026-12-29

### Toolchain & Dependency Upgrades
- Raised workspace MSRV (`rust-version`) from `1.82` to `1.89` and merged cryptographic dependency upgrades (`aes-gcm` `0.11`, `hkdf` `0.13`, `sha2` `0.11`, `x25519-dalek` `3.0` with `zeroize`) while preserving `v1` archive and erasure contracts in `tallier-bom` and `weir-hpke`.

### Waybook (`waybook-store`, `waybook-cli`, `waybook-eval`)
- Added the `StepRecoveryStore` trait implemented on both `FsStore` and `InMemoryStore`, eliminating the `Claim::NeedsReview` dead-end with `step_status`, `list_steps`, `resolve_review` (`ConfirmCompleted`, `AllowRetry`, `Abandon`), `extend_lease`, and `prune_completed` while retaining full backwards compatibility for existing `FsStore` methods and `recovery-v1` on-disk journals.
- Added operator CLI subcommands `waybook recovery list|inspect|resolve` (with `--json` and read-only list/inspect guarantees) in `waybook-cli`.
- Derived `Serialize` and `Deserialize` on `waybook_eval::skill_replay::{Observation, Gap, Advice, Assessment, FrozenSkill}` and added public getters (`baseline`, `contract`, `observations`) plus `FrozenSkill::validate` for trusted host persistence.

### Workgraph (`workgraph-schema`)
- Derived `Serialize` and `Deserialize` (`rename_all = "snake_case"`) on `revocation_graph::EvidenceState`.
- Added `RevocationGraph::head(&self) -> &JournalHead` and atomic incremental `RevocationGraph::apply_entry(&mut self, entry: &JournalEntry)` maintaining full topological-state parity with `RevocationGraph::restore`.

### Agent Runtime (`agent-runtime-core`, `trestle-agent-cli`)
- Added hierarchical `Cancellation::child()` tokens so cancelling a single delegated child `Ticket` cancels only its own subtree without poisoning parent or sibling tickets.
- Updated `Delegations::finish` to drain already-running tickets cleanly while paused (while `pause()` continues blocking new `delegate()` dispatches), and added a `Drop` guard on `Ticket` so dropped tickets release pending active/child counts cleanly without refunding call budget.
- Upgraded `trestle-agent-cli::JsonlExecutor` with streaming line-by-line `BufReader` reading (`execute_streaming`), bounded concurrent `stderr` capture (`DEFAULT_MAX_STDERR = 64 KiB`), and `execute_with_diagnostics` / `CliExecutionError` preserving exit codes and 1-based line context while keeping the existing `Executor` trait implementation backwards-compatible.

### Cordon & Ferry Hardening (`cordon-core`, `ferry-lan`)
- Added `AuditLog::from_anchor(next_seq, last_hash)` and `AuditLog::from_anchor_with_max_entries` in `cordon-core` for resuming tamper-evident hash chains across process restarts.
- Upgraded `cordon-core` JSON Schema validation (`validate_params_against_schema`) to recurse depth-capped (`MAX_CANONICAL_JSON_DEPTH`) across nested object `properties`, `additionalProperties` schemas, array `items`, `enum`/`const`, numeric bounds (`minimum`/`maximum`/`exclusiveMinimum`/`exclusiveMaximum`), string length bounds, and item/property count bounds.
- Hardened `ferry-lan` HTTP/1.1 client and server with configurable per-operation connect/read/write timeouts (`DEFAULT_IO_TIMEOUT`, `.with_io_timeout`), RFC 3986 percent-encoding on all client query parameters, and non-blocking `tokio::fs` / `spawn_blocking` file I/O while keeping existing public signatures backwards-compatible.

## [1.5.0] - 2026-12-28

- Waybook Eval. Compare candidate skills on fixed observations against a frozen baseline and distinguish regressions from incomplete evidence.
- Assessment remains advisory. Neither replay nor a favorable comparison approves a change or applies a rollback.
- Existing persisted formats are unchanged. Roll back the host and its dependency lock together, retaining records and receipts.

## [1.4.0] - 2026-12-28

- Workgraph. Recheck frozen evidence against the current journal generation, scoped revisions and dependencies.
- Revoked sources cannot support a current result. Unavailable information cannot establish validity.
- Existing persisted formats are unchanged. Roll back the host and its dependency lock together, retaining records and receipts.

## [1.3.0] - 2026-12-28

- Agent Runtime. Bound delegation by a shared allowance, depth and parent capabilities. Pause new dispatch, resume and cancel outstanding attempts.
- A worker cannot complete another group’s ticket. Cancellation is cooperative and does not undo an external effect.
- Existing persisted formats are unchanged. Roll back the host and its dependency lock together, retaining records and receipts.

## [1.2.0] - 2026-12-28

- Waybook Store adds an opt-in local step journal, expiring claims, one read retry and fenced receipt references.
- Uncertain writes require external review. Existing checkpoint and trace APIs retain their semantics.
- Rollback requires stopping consumers and retaining the journal and downstream receipts. Never replay an unfinished operation with the legacy path.

## [1.1.0] - 2026-12-28

- Agent Runtime adds scoped attempt registration with duplicate rejection, signal isolation and safe key reuse.
- CallBudget shares one attempt count across primary and fallback dispatch. Hosts retain policy, authorization and durable records.
- The workspace advances together. Existing interfaces, persisted events and checkpoint formats remain compatible. To roll back, restore the prior consumer and its pinned lockfile together.

## [1.0.0] - 2026-12-25

First General Availability (GA) release of the Trestle monorepo across all **8 independent sub-projects** and **27 zero-`unsafe` workspace crates** (`MIT OR Apache-2.0`).

### SemVer 1.0.0 Stability & Workspace Packaging
- Promoted the entire workspace (`[workspace.package]` and all internal path dependencies) from `0.1.0` to `1.0.0`, committing to SemVer `1.x` backwards compatibility across public Rust APIs and canonical wire/serialization formats.
- Renamed `agent-runtime-cli` to `trestle-agent-cli` to resolve a crates.io package name collision; updated `scripts/publish_crates.py` topological wave order (all 27 crates, placing `telepane-ws` after `telepane-session` to satisfy `dev-dependencies` during clean crates.io publishing).
- Maintained strict clean-room & safety invariants across all 27 crates (`unsafe_code = "forbid"`, `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`, `clippy::panic = "deny"`, permissive `MIT OR Apache-2.0` licensing verified by `cargo-deny`).

### Telepane (`telepane-proto`, `telepane-capture`, `telepane-input`, `telepane-rtc`, `telepane-ws`, `telepane-session`, `telepane-desktop`)
- Added `telepane-desktop`: attended single-display remote assistance leaf crate for macOS and Windows using Noise `NNpsk0` one-use invitations (2-minute invitation expiry, 1-hour session cap, private-interface binding, primary-display JPEG encoding, and per-frame/per-injection OS permission probes).
- Added `telepane-ws`: async TCP/WebSocket `WsDataChannel` transport implementing `DataChannelTransport` alongside bounded JSON `SignalingEnvelope` and binary `EncodedVideoFrame` helpers.
- Added `telepane_input::keyboard` cross-platform Control/Command shortcut negotiation alongside multi-touch pointer caps and Android system-action support.

### Agent Runtime (`agent-runtime-core`, `trestle-agent-cli`)
- Added `agent-runtime-core`: transport-neutral contracts for bounded, cancellable draft-producing attempts (`Attempt`, `Capability`, `Request`, sticky `Cancellation`, deterministic `Lifecycle` event reducer with gap/duplicate/quarantine detection, `ReplayExecutor`, and bounded advisory local inference via `local::LocalProfile` and `local::LocalTicket`).
- Added `trestle-agent-cli`: bounded JSON Lines subprocess adapter (`JsonlExecutor`) for host-configured absolute executable and root paths, empty default child environment, strict stdin (`256 KiB`) and stdout (`2 MiB`, `4096` records, `256 KiB`/record) caps, and direct-child kill/reap on timeout or cancellation.

### Workgraph (`workgraph-schema`)
- Added `project`, `artifact`, and `mail` entity URI kinds alongside scoped `provenance::Pointer` references and read-only, non-executing `intent::IntentDraft` candidates.
- Added `revocation_graph` for projecting authenticated source revocations and dependent item availability without silent fallback.
- Added `goal_chain` for explicit versioned owner goal-chain review.
- Added `authority_log`: detached cryptographic anti-rollback log for verifying monotonic, tamper-evident authority state transitions.

### Waybook (`waybook-spec`, `waybook-runtime`, `waybook-eval`, `waybook-store`, `waybook-cordon`, `waybook-cli`)
- Extended `waybook-eval` with non-activating `governed_replay` and `paired_observations` previews, explicitly `dated_expectations` reconciliation from admitted evidence, frozen `obligations` reconciliation, evidence `progress` prerequisite & bounded-resource checks, paired `improvement` replay comparisons, and `labels` correction comparisons.

### Ferry (`ferry-proto`, `ferry-lan`) & Tallier (`tallier-core`, `tallier-bom`)
- Included `ferry-proto` and `ferry-lan` in the `1.0.0` GA workspace release (clean-room LocalSend v2 wire types, strict filename/PIN/TOFU guards, consent-first receiving, UDP discovery, and streaming HTTP/1.1 transfer).
- Included `tallier-core` and `tallier-bom` in the `1.0.0` GA workspace release (checked fixed-point double-entry ledger, SHA-256 hash-chained journal, `SerialRegistry` staged before stock commits, versioned `ProductionArchive` capture/restore, read-only `assess_inventory`, multi-level BOM/CSV importer, MRP-lite shortage planner, and `WorkOrder`).

## [0.1.0] - 2026-12-23

Initial public-ready Alpha release of all five clean-room Rust sub-projects (`19` workspace crates, `MIT OR Apache-2.0`, `unsafe_code = "forbid"`).

### Cordon (`cordon-core`, `cordon-mcp`, `cordon-tauri-bridge`)
- Implemented zero-trust `ActionRegistry` with `L0ReadOnly`–`L3Forbidden` risk tiers, `principal ∩ agent` scope intersection, and cached JSON Schema parameter validation.
- Split private `ConsentSigner` (`Zeroize` + `ZeroizeOnDrop`) from public-key-only `ConsentVerifier` (multi-key rotation, `.verify_strict()`, length-prefixed `cordon-hitl-v2` payloads, optional `agent_id` binding, bounded TTL-pruning `NonceStore`).
- Added `preserve_order`-invariant `"cordon-audit-v1"` SHA-256 hash-chained `AuditLog` with pluggable `AuditSink` trait, JSONL export/verification, structured `principal_id`/`agent_id` fields, and `ActionNotFound` probe auditing.
- Hardened `cordon-mcp` with MCP `ping`, `initialize` version negotiation (`2025-03-26` & `2024-11-05`), strict lifecycle option, JSON-RPC 2.0 error codes (`-32700`/`-32600`/`-32602`), zero-disclosure `tools/list`, `_meta.cordon_consent` transport, and `isError: true` tool failure reporting.
- Hardened `cordon-tauri-bridge` with TOCTOU-free live `ExecutionContext` re-validation on `resolve_consent`, startup key pinning verification, bounded pending prompt capacity, principal isolation, audit logging of mismatches/expiries/rejections, and a runnable `tauri_bridge_demo`.

### Waybook (`waybook-spec`, `waybook-runtime`, `waybook-eval`, `waybook-store`, `waybook-cordon`, `waybook-cli`)
- Built code-fence-aware Markdown + YAML frontmatter SOP parser (`waybook-spec`) with typed `RiskTier`, deterministic `SopSpec::digest()`, strict metadata validation (blocking silent `human_gate` downgrades), and RFC 5737/2606 example SOPs.
- Hardened `waybook-runtime` with `spec_digest` + `suspended_step_id` checkpoint verification on `resume()`, runtime `allowed_tools` checks for both `Deterministic` and `Agentic` steps, `Obligation` (`MUST`/`SHOULD`/`MAY`) semantics, and typed `StepInvocation` / `StepExecutionOutput` / `StepExecutionError` carrying audit references.
- Hardened `waybook-store` with crash-safe atomic checkpoint writes (`0600` perms on Unix, parent-dir `fsync`), single-winner `claim_checkpoint`, lockfile-guarded JSONL trace appends, `FsStore::open_readonly`, and line-numbered corruption diagnostics.
- Fixed `waybook-eval` drift filtering, typed `FindingKind`, `RejectedByHuman` accounting, parameter contract checking, sanitized revision proposals, and strict `evaluate_golden` gate verification.
- Updated `waybook-cordon` with dual-indexed consent storage (`(run_id, step_id)` + `(action, params_digest)`), full `ConsentChallenge` + audit hash propagation, audited `AgentReasoner`, and runnable `network_sop_cordon` example.
- Upgraded `waybook-cli` (`waybook` binary) with `--json`, multi-file `check`, explicit `--approve`/`--reject`, `--available-tool`, `--fail-on-drift`, and `waybook eval`.

### Weir (`weir-hpke`, `weir-policy`, `weir-helper-proto`, `weir-manifest`)
- Implemented `weir-hpke` (`weir-hpke-v1:x25519-hkdf-sha256-aes256gcm`, explicitly documented as distinct from RFC 9180 wire format) with `Zeroize` keypairs, low-order point rejection, `open_challenge_zeroizing`, and bounded anti-poisoning `ChallengeReplayGuard`.
- Hardened `weir-policy` split-tunnel decision state machine to reject `0.0.0.0/0`, non-canonical prefixes, overlapping allowed prefixes, special-use/reserved IPv4 CIDRs, and unusable adapters.
- Hardened `weir-helper-proto` with `4096`-byte bounded framing, strict `HelperCommand`/`HelperEvent` stream validators (`read_command`, `write_command`, `read_event`, `write_event`), Windows reserved filename protection, and runnable `helper_ipc_demo`.
- Hardened `weir-manifest` with Ed25519 `.verify_strict()`, weak-key rejection, v2 `key_id`-bound signing payloads, update channel pinning, key revocation, future-skew enforcement, anti-downgrade SemVer checks, and streaming `verify_artifact_reader`.

### Telepane (`telepane-proto`, `telepane-capture`, `telepane-input`, `telepane-rtc`, `telepane-session`)
- Hardened `telepane-proto` framing (`MAX_FRAME_BYTES = 64 KiB`), message/display validation, and wire-level consent/keepalive reply messages.
- Hardened `telepane-capture` with validated `VideoFrame::new` and `SyntheticCapturer::try_new`.
- Hardened `telepane-input` with desktop-context guard enforcement, `MAX_CONCURRENT_PRESSED_KEYS` DoS cap, modifier key-up desync fix, display-mismatch rejection, and retry-safe partial disconnect cleanup.
- Hardened `telepane-rtc` with `Zeroize` + `ZeroizeOnDrop` on `IceServerConfig` credentials and strict ICE/relay/frame-size validation.
- Hardened `telepane-session` with constant-time `SessionPasscode` (`PasswordOrManual`) + brute-force lockout, consent/keepalive timeouts, clipboard size limits + echo-loop guard, symmetric `ControllerSession`, and full loopback `attended_session` demo.

### Workgraph (`workgraph-schema`)
- Hardened `workgraph://<kind>/<id>` entity URI validation (including `EntityKind::Card` and Windows reserved-name protection).
- Implemented bidirectional `Document::from_markdown` / `render_markdown` with dynamic code-fence sizing, callout multi-line formatting, embed link escaping, and optimistic-concurrency atomic patching.
- Added pure-Rust `WorkspaceGraph` entity backlink index across documents and validated `InteractiveCard` payloads.

### Governance, Security & CI
- Added clean-room leak guard (`scripts/check_leaks.py`), workspace DAG enforcer (`scripts/check_dag.py`), full-history public-readiness verifier (`scripts/check_public_readiness.py`), `deny.toml` license firewall, `AGENTS.md` Constitution, `docs/ARCHITECTURE.md`, and GitHub Actions CI across Linux, Windows, and macOS.
