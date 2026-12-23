# AGENTS.md — Trestle Agent Constitution

This repository is developed privately today with the explicit goal of being **open-sourced publicly under `MIT OR Apache-2.0`**. Every human contributor and AI coding agent MUST treat every commit, comment, test fixture, issue, pull request, and CI log as **public-by-default**.

These articles are binding across all crates and sub-projects (`Cordon`, `Waybook`, `Weir`, `Telepane`, `Workgraph`, `Ferry`, `Tallier`, and any future project under `projects/`).

---

## Article I — Clean-Room & License Firewall (Non-Negotiable)

1. **Strict Clean-Room Rule**: Never copy, paste, translate line-by-line, or import source code, comments, assets, configs, or Git history from any copyleft (`AGPL` / `GPL` / `LGPL`) or proprietary downstream repository. Implement from clean specifications and permissive libraries only.
2. **Permissive Dependency Allowlist**: Every direct and transitive crate MUST pass `deny.toml` (`cargo deny check licenses bans sources`). Strong copyleft licenses (`AGPL-*`, `GPL-*`, `LGPL-*`), unknown registries, raw Git dependencies, and wildcard versions are forbidden.
3. **Dual-License Integrity**: Every workspace crate MUST inherit `license.workspace = true` (`MIT OR Apache-2.0`). Never weaken or alter `LICENSE-MIT`, `LICENSE-APACHE`, or `deny.toml` without explicit maintainer approval.

## Article II — Public-by-Default Zero-Leak Discipline

1. **Zero Private Artifacts**: Never commit or mention in code, docs, tests, commit messages, PR descriptions, or issues:
   - Private organization names, internal domains, or internal service URLs;
   - RFC 1918 private IPv4 ranges (`10/8`, `172.16/12`, `192.168/16`) or real production gateway IPs;
   - Real hostnames, employee names, personal/internal email addresses, or proprietary business SOPs;
   - Private keys, API tokens, certificates, signing credentials, or production public keys.
2. **Documentation Placeholders Only**: All examples, fixtures, and unit tests MUST use RFC 5737 / RFC 2606 reserved values (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `example.com`, `alice@example.com`) and freshly generated ephemeral test keys.
3. **Clean Git Identity**: Configure repository commits with a public handle and a GitHub `noreply` email (`<id>+<user>@users.noreply.github.com`).
4. **No Accidental Leaks in Metadata**: Remember that flipping a private GitHub repository to public exposes existing Issues, PR threads, and Actions logs. Never paste internal screenshots, logs, or downstream business context into this repo's Issues or PRs.

## Article III — Independent Sub-Project Boundaries & Acyclic DAG

1. **Standalone Identity**: Every directory under `projects/<name>/` is an independent open-source project with its own brand-neutral name, `README.md`, maturity badge (`Experimental` / `Alpha` / `Beta` / `Stable`), and runnable example/tests. Never prefix project names or public types with a downstream company brand.
2. **Split-Ready Hygiene**: Keep each sub-project cleanly self-contained so it can be published independently to `crates.io` or split into its own GitHub repository via `git subtree split` without code rewrites.
3. **Strictly Acyclic Dependency Graph**:
   - `cordon`, `weir`, `telepane`, `workgraph`, `ferry`, and `tallier` MUST have **zero** dependencies on one another or on `waybook`.
   - `waybook` core crates (`waybook-spec`, `waybook-runtime`, `waybook-eval`, `waybook-store`) interact with tools only through abstract traits (`StepExecutor`); any `cordon` bridge lives in an optional adapter crate or feature.
4. **One-Way Downstream Flow**: Downstream products consume Trestle crates via pinned release tags or commit SHAs. Trestle MUST NEVER depend on or reference any private repository, private package registry, or internal runner.

## Article IV — Rust Safety, Security & Cryptographic Invariants

1. **Workspace Lints Are Hard Gates**: Every crate inherits `[workspace.lints]`:
   - `unsafe_code = "forbid"`
   - `missing_debug_implementations = "warn"` (fails CI under `-D warnings`)
   - `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`, `clippy::panic = "deny"` (allowed only inside `#[cfg(test)]` via explicit module-level `#[allow(clippy::unwrap_used, clippy::expect_used)]`; avoid `panic!` even in tests).
2. **Isolating Future OS FFI**: Core protocol, policy, and cryptographic crates MUST remain `unsafe_code = "forbid"` permanently. If a future OS driver crate (e.g., native screen capture or TUN binding) strictly requires `unsafe`, isolate it in a dedicated leaf crate with narrow safe wrappers, `// SAFETY:` proofs on every block, and explicit security review.
3. **Secret Handling**: Secret key types MUST derive/implement `Zeroize` + `ZeroizeOnDrop` and redact secrets in `fmt::Debug`. Never log private keys, raw tokens, consent signatures, or passwords.
4. **Non-Negotiable Domain Invariants** (must always be pinned by regression tests):
   - **Cordon**: `L3Forbidden` is always denied; effective scopes are always `principal ∩ agent`; `L2HumanConsent` tickets are single-use, expiry-checked, and cryptographically bound to canonicalized parameters; audit log hash chain verifies end-to-end.
   - **Waybook**: Tool calls outside `allowed_tools` are rejected at both parse time and runtime; `human_gate` steps MUST suspend with serializable checkpoints and never auto-approve.
   - **Weir**: `SplitPolicy` MUST reject default routes (`0.0.0.0/0`), non-canonical prefixes, and tunnel-pool overlaps; `HelperCommand` MUST remain a fixed minimal surface with no arbitrary route/DNS/proxy mutation commands; `ManifestVerifier` MUST reject untrusted keys, tampered payloads, expired manifests, and SemVer downgrades.
   - **Telepane**: `SafeInputDispatcher` MUST ensure active desktop context before every pointer/key/text injection and release all tracked held keys/modifiers on disconnect; `HostSession` MUST reject control input prior to explicit consent; frame decoding MUST enforce strict byte limits.
   - **Workgraph**: `EntityRef` URIs MUST reject malformed schemes and path traversal; `Document::apply_patch` MUST enforce optimistic revision checks atomically.
   - **Ferry**: Inbound LAN uploads MUST enforce explicit consent and constant-time single-use tokens; filenames MUST block path traversal and Windows reserved names; PIN verification MUST use constant-time comparison with lockout and zeroize secret state.
   - **Tallier**: All currency and stock arithmetic MUST use checked fixed-point integers (never floating point); every journal entry MUST balance to zero per unit; historical entries are immutable and verified by SHA-256 hash chain; BOM explosion MUST reject cycles.

## Article V — Agent-Native & Living-SOP Design Rules

1. **Action-First Parity**: Any new workspace capability exposed to a UI should first be modeled as a typed, risk-tiered `Cordon` action (`L0`–`L3`) so humans and agents share identical validation, authorization, and audit trails.
2. **Executable SOP Standard**: Any sample SOP checked into `projects/waybook/examples/` MUST declare `owner`, `review_cycle_days`, and `allowed_tools`, use only RFC 5737 / RFC 2606 placeholders, and pass `cargo run -p waybook-cli -- check <file>`.
3. **Honest Documentation**: Never overstate implemented capabilities in READMEs. Clearly distinguish implemented protocol/core crates from planned OS backend adapters.

## Article VI — Minimal Diff, Formatting & Verification Discipline

1. **Smallest Valid Diff**: Change only what is needed for the task. Do not bundle unrelated refactors or formatting churn.
2. **Line Endings & Formatting**: Maintain LF line endings (`.gitattributes`), UTF-8 without BOM, single trailing newline, and exact `cargo fmt --all -- --check` compliance.
3. **Required Checks Before Commit / Push**:
   ```bash
   python3 scripts/check_leaks.py
   python3 scripts/check_dag.py
   python3 scripts/check_public_readiness.py
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
   cargo deny check licenses bans sources
   ```
   When developing on a host without local `cargo`/`rustc`, carefully audit types, imports, lints, and `rustfmt` boundaries manually, then verify the GitHub Actions CI run turns green after push.
4. **Conventional Commits**: Use scoped Conventional Commits (e.g., `feat(cordon): ...`, `fix(weir): ...`, `docs(waybook): ...`, `chore(ci): ...`).

## Article VII — Signing, Releases & Vulnerability Handling

1. **No Distribution Secrets in CI**: This repository publishes source crates, protocol specs, and developer examples only. Never store production code-signing certificates, Apple notarization credentials, or update-signing private keys in this repository or its GitHub Actions secrets.
2. **Private Vulnerability Disclosure**: Handle security bugs via GitHub Security Advisories (Private Vulnerability Reporting) so downstream consumers can patch before public disclosure.

## Article VIII — Go-Public Gate

Before changing repository visibility from **Private** to **Public** (or splitting any `projects/<name>` into a public repo):

1. Run `python3 scripts/check_public_readiness.py` with any organization-specific regexes supplied via `TRESTLE_EXTRA_DENY_PATTERNS` (scans the **entire** `git log --all -p` history and all commit author emails).
2. Manually audit GitHub Issues, PR comments, and Actions logs — if any private context was discussed during private development, clean or export a fresh public repository from the verified Git history instead of flipping visibility in place.
3. Enable GitHub **Private Vulnerability Reporting**, **Secret Scanning + Push Protection**, and `main` branch protection requiring CI checks.
4. Re-enable `macos-latest` on routine `push` in `.github/workflows/ci.yml` once the repository is public.
