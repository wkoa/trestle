## Summary

<!-- Describe what this PR changes and which sub-project(s) it affects. -->

## Checklist

- [ ] Clean-room original work under `MIT OR Apache-2.0`; no copyleft (`AGPL`/`GPL`/`LGPL`) snippets or dependencies
- [ ] Zero private artifacts (RFC 5737 / RFC 2606 placeholders and ephemeral test keys only)
- [ ] Preserves strictly acyclic inter-project boundaries (`python3 scripts/check_dag.py`)
- [ ] Passes local verification:
  - `python3 scripts/check_leaks.py`
  - `python3 scripts/check_dag.py`
  - `python3 scripts/check_public_readiness.py`
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test --workspace`
  - `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`
  - `cargo deny check licenses bans sources`
- [ ] Updated README / rustdoc / tests where applicable
