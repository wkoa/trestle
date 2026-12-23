# Security Policy

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, use GitHub's **Private Vulnerability Reporting** (Security Advisories) on this repository so maintainers can reproduce, patch, and coordinate downstream updates prior to public disclosure.

## Scope & Design Principles

- All crates in this monorepo are developed clean-room under `MIT OR Apache-2.0`.
- Production code forbids `unsafe` at the workspace level (`unsafe_code = "forbid"`); any future OS FFI adapter requiring `unsafe` must be isolated in a dedicated OS FFI leaf crate with narrow safe wrappers and `// SAFETY:` proofs.
- In `Cordon` and `Waybook`, `L2` (`L2HumanConsent`) operations require explicit single-use Ed25519 human consent tickets bound to canonical parameter digests, while `L3` (`L3Forbidden`) operations are unconditionally hard-denied.
- Examples and tests must exclusively use RFC 5737 / RFC 2606 documentation addresses (`example.com`, `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and ephemeral test keys.
