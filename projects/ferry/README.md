# Ferry

> **Status**: Stable (`1.0.0 GA`) — Pure-Rust LocalSend Protocol v2 wire types, strict filename/path sanitization, constant-time PIN + TOFU fingerprint verification, consent-first transfer session state machine, async UDP discovery, and streaming HTTP/1.1 transfer client/server are implemented and tested; TLS certificate wrapper leaf crates (`rustls` + `rcgen`) are planned as an optional adapter.

An independent, clean-room **LocalSend v2 Compatible LAN Drop Core** written in pure Rust (`MIT OR Apache-2.0`, `unsafe_code = "forbid"`) with zero dependencies on other Trestle sub-projects.

## Design Principles

- **LocalSend Protocol v2 interoperability**: Implements canonical camelCase v2 wire messages (`DeviceAnnouncement`, `DeviceInfo`, `PrepareUploadRequest`, `PrepareUploadResponse`) and REST paths (`/api/localsend/v2/{info,register,prepare-upload,upload,cancel}`) alongside UDP multicast discovery (`224.0.0.167:53317`).
- **Consent-first receiving**: Inbound uploads are never accepted or written before explicit approval; upload tokens are single-use and verified in constant time via `subtle::ConstantTimeEq`.
- **Filesystem & identity safety**: Rejects path traversal, control bytes, trailing dots, and Windows reserved filenames (`CON`, `NUL`, `COM1`, ...); prevents silent overwrites; enforces salted constant-time PIN verification with brute-force lockout and Trust-On-First-Use (TOFU) peer fingerprint pinning.
- **Zero-copy streaming & transport-agnostic I/O**: Streams file payloads directly to crash-safe temporary files with incremental SHA-256 verification over any `tokio::io::AsyncRead + AsyncWrite` stream (allowing downstream apps to wrap streams with TLS).

## Crates

```text
ferry-proto (zero internal deps — LocalSend v2 wire types, PIN/TOFU guards, ReceiveSessionManager)
ferry-lan   (depends on ferry-proto — async UDP discovery, PeerRegistry, streaming HTTP/1.1 server & client)
```

## Quickstart

```bash
# Run the end-to-end loopback UDP discovery + PIN-gated streaming LAN drop demo
cargo run -p ferry-lan --example lan_drop_demo

# Run all Ferry protocol and transport tests
cargo test -p ferry-proto -p ferry-lan
```
