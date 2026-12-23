# Changelog

All notable changes to the Trestle monorepo are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and all crates adhere to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
