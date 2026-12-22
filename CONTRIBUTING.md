# Contributing to Trestle

Thank you for your interest in contributing to the independent core projects hosted in this monorepo (`Cordon`, `Waybook`, `Weir`, and `Telepane`).

## License & Clean-Room Rule

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this work is dual-licensed under **MIT OR Apache-2.0**, without any additional terms or conditions.

All contributions must be clean-room original work or depend solely on permissively licensed crates approved by `deny.toml`. Copyleft (AGPL/GPL/LGPL) source snippets or dependencies are strictly prohibited.

## Local Checks

Before opening a pull request, verify:

```bash
python3 scripts/check_leaks.py
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check licenses bans sources
```

## Independence Rules

- Keep inter-project dependencies strictly acyclic:
  - `cordon` has zero dependencies on `waybook`, `weir`, or `telepane`.
  - `weir` and `telepane` have zero dependencies on `cordon` or `waybook`.
  - `waybook` interacts with tools strictly through its abstract `ActionExecutor` trait (with an optional adapter for `cordon`).
- Never hardcode organization-specific domains, private subnets, keys, or proprietary business SOPs.
