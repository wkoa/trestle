# Contributing to Trestle

Thank you for your interest in contributing to the independent open-source projects hosted in this monorepo (`Cordon`, `Waybook`, `Weir`, `Telepane`, and `Workgraph`).

See [AGENTS.md](AGENTS.md) for the full clean-room constitution and security invariants, and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the workspace dependency DAG.

## License & Clean-Room Rule

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this work is dual-licensed under **MIT OR Apache-2.0**, without any additional terms or conditions.

All contributions must be clean-room original work or depend solely on permissively licensed crates approved by `deny.toml`. Copyleft (`AGPL`/`GPL`/`LGPL`) source snippets or dependencies are strictly prohibited.

## Local Checks

Before opening a pull request, verify:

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

## Independence Rules

- Keep inter-project dependencies strictly acyclic (enforced in CI by `scripts/check_dag.py`):
  - `cordon`, `weir`, `telepane`, and `workgraph` have zero dependencies on each other or on `waybook`.
  - Core `waybook` crates interact with tools strictly through the abstract `StepExecutor` trait; only the optional `waybook-cordon` adapter crate bridges `waybook-runtime` onto `cordon-core`.
- Use only RFC 5737 / RFC 2606 placeholders (`example.com`, `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and freshly generated ephemeral test keys.
- Never hardcode organization-specific domains, private subnets, keys, or proprietary business SOPs.
- Use scoped Conventional Commits (e.g., `feat(cordon): ...`, `fix(weir): ...`, `docs(waybook): ...`).
