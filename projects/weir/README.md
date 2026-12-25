# Weir

> **Status**: Stable (`1.0.0 GA`) — Pure-Rust device challenge-response cryptography, split-tunnel policy engine, least-privilege helper IPC contract, and Ed25519 release manifest verifier crates are implemented and tested; OS-specific TUN/privileged helper daemon adapters are planned as separate leaf crates.

An independent, clean-room **Zero-Trust Split-Tunnel Networking** toolkit written in pure Rust (`MIT OR Apache-2.0`).

## Architecture

Weir separates cryptographic device authentication, pure split-tunnel routing decisions, least-privilege helper IPC, and signed update verification into **four** zero-`unsafe` crates with no cross-project dependencies:

- **Device Challenge-Response (`weir-hpke`)**: Clean-room single-shot ephemeral-static `X25519 + HKDF-SHA256 + AES-256-GCM` authenticated sealing and opening (`weir-hpke-v1:x25519-hkdf-sha256-aes256gcm` — **not** wire-format RFC 9180 HPKE) bound to length-prefixed canonical AAD (`domain || challenge_id || request_digest`), with `Zeroize` / `ZeroizeOnDrop` key hygiene, zeroizing plaintext opening, low-order Curve25519 point rejection, and a bounded single-use `ChallengeReplayGuard`.
- **Pure Split-Tunnel Policy Engine (`weir-policy`)**: IO-free `Ipv4Net` routing state machine (`DirectOffice`, `SplitTunnelVpn`, `Conflict`, `DirectError`, `Offline`) that strictly forbids default-route hijacking (`0.0.0.0/0`), non-canonical prefixes, special-use/reserved IPv4 CIDRs (`0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/4`, `240.0.0.0/4`, `255.255.255.255/32`), overlapping allowed prefixes, and tunnel-pool overlaps, while ordering usable physical uplinks deterministically.
- **Least-Privilege Helper Contract (`weir-helper-proto`)**: Fixed-surface, newline-delimited JSON IPC protocol (`Start`, `Stop`, `Status` commands and typed lifecycle events) with strict `4096`-byte framing bounds, mandatory validation on stream reads/writes (`read_command`, `write_command`, `read_event`, `write_event`), path-traversal/Windows-reserved-name blocking, and zero arbitrary route, DNS, or proxy mutation primitives.
- **Deployment Profile & Signed Release Verifier (`weir-manifest`)**: External JSON deployment profile loader (`DeploymentProfile`) and strict Ed25519 (`verify_strict`) release manifest verifier (`weir-release-manifest-v2`, binding `key_id` into canonical signed bytes) with channel pinning, key rotation/revocation, future-skew and expiry checks, anti-downgrade SemVer enforcement, Android APK OTA verification (`AndroidApkMetadata`, `verify_android_upgrade` enforcing application ID, monotonic `versionCode`, `min_sdk`, and constant-time signing certificate SHA-256 pinning), and bounded streaming SHA-256 artifact verification.

## Crates

- `weir-hpke`: X25519 device keypairs, single-shot `X25519 + HKDF-SHA256 + AES-256-GCM` challenge sealing/opening (not RFC 9180 wire format), and bounded replay protection.
- `weir-policy`: Pure split-tunnel policy validation, special-use CIDR blocking, deterministic physical adapter selection, and routing decision state machine.
- `weir-helper-proto`: Validated, bounded JSON-over-pipe/UDS IPC contract between an unprivileged UI client and an on-demand elevated network helper.
- `weir-manifest`: External JSON deployment profile loader and strict Ed25519-signed release manifest verifier with channel pinning, key revocation, anti-downgrade SemVer checks, Android APK OTA verification (`versionCode`, package name, `min_sdk`, signing certificate SHA-256 pinning), and streaming SHA-256 artifact verification.

## Quickstart

Run any self-contained example in a single command (uses RFC 5737 / RFC 2606 documentation placeholders and freshly generated ephemeral keys):

```bash
# 1. Single-shot X25519 + HKDF-SHA256 + AES-256-GCM sealing, zeroizing open, replay & AAD tamper rejection
cargo run -p weir-hpke --example handshake_demo

# 2. Split-tunnel policy validation, reserved-CIDR blocking, and 3-scenario routing simulation
cargo run -p weir-policy --example policy_sim

# 3. Bounded duplex client <-> helper IPC session rejecting injected/traversal/reserved-name frames
cargo run -p weir-helper-proto --example helper_ipc_demo

# 4. Deployment profile validation, strict Ed25519 v2 signing/verification, Android APK OTA checks, channel pinning, revocation & streaming SHA-256
cargo run -p weir-manifest --example verify_release
```

## Testing

```bash
cargo test -p weir-hpke -p weir-policy -p weir-helper-proto -p weir-manifest
```
