# Weir

> **Status**: Alpha (`v0.1.0`) — Pure-Rust HPKE authentication, split-tunnel policy engine, and helper IPC protocol crates are implemented and tested; OS-specific TUN/privileged helper daemon adapters are planned as separate leaf crates.

An independent, clean-room **Zero-Trust Split-Tunnel Networking** toolkit written in pure Rust (`MIT OR Apache-2.0`).

## Architecture

Weir separates cryptographic device authentication, pure split-tunnel routing decisions, and least-privilege helper IPC into three zero-`unsafe` crates with no cross-project dependencies:

- **Device Challenge-Response (`weir-hpke`)**: Ephemeral-static `X25519 + HKDF-SHA256 + AES-256-GCM` authenticated sealing and opening bound to canonical AAD (`domain || challenge_id || request_digest`), with `Zeroize` / `ZeroizeOnDrop` key hygiene and non-contributory shared-secret rejection.
- **Pure Split-Tunnel Policy Engine (`weir-policy`)**: IO-free `Ipv4Net` routing state machine (`DirectOffice`, `SplitTunnelVpn`, `Conflict`, `DirectError`, `Offline`) that strictly forbids default-route hijacking (`0.0.0.0/0`), enforces tunnel-pool isolation, and orders physical uplinks deterministically.
- **Least-Privilege Helper Contract (`weir-helper-proto`)**: Fixed-surface, newline-delimited JSON IPC protocol (`Start`, `Stop`, `Status` commands and typed lifecycle events) with strict `4096`-byte framing bounds and zero arbitrary route, DNS, or proxy mutation primitives.

## Crates

- `weir-hpke`: X25519 device keypairs and authenticated challenge sealing/opening.
- `weir-policy`: Pure split-tunnel policy validation, deterministic physical adapter selection, and routing decision state machine.
- `weir-helper-proto`: Bounded JSON-over-pipe/UDS IPC contract between an unprivileged UI client and an on-demand elevated network helper.
- `weir-manifest`: External JSON deployment profile loader (`DeploymentProfile`) and Ed25519-signed release manifest verifier with anti-downgrade SemVer checks and SHA-256 artifact verification.

## Quickstart

Run either self-contained example in a single command (uses RFC 5737 / RFC 2606 documentation placeholders and freshly generated ephemeral keys):

```bash
# 1. X25519 + HKDF-SHA256 + AES-256-GCM challenge sealing, opening, and AAD tamper rejection
cargo run -p weir-hpke --example handshake_demo

# 2. Split-tunnel policy validation and 3-scenario routing simulation (DirectOffice, SplitTunnelVpn, Conflict)
cargo run -p weir-policy --example policy_sim

# 3. Deployment profile validation, Ed25519 release signing/verification, and downgrade/tamper rejection
cargo run -p weir-manifest --example verify_release
```

## Testing

```bash
cargo test -p weir-hpke -p weir-policy -p weir-helper-proto -p weir-manifest
```
