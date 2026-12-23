# Telepane

> **Status**: Alpha (`v0.1.0`) — Pure-Rust protocol framing & message validation (`telepane-proto`), screen-capture traits + validated `VideoFrame`/`SyntheticCapturer` (`telepane-capture`), desktop-guarded input dispatcher with key-cap & partial-failure recovery (`telepane-input`), zeroized ICE config + `InMemoryLoopbackChannel` transport (`telepane-rtc`), and consent-first `HostSession`/`ControllerSession` state machines with salted constant-time `PasswordOrManual` verification (`telepane-session`) are implemented and tested. Native OS screen capture, OS input injection, live WebRTC peer connections, and GPU viewer adapters are planned as separate leaf crates.

A clean-room, permissively dual-licensed (`MIT OR Apache-2.0`) Rust core for lightweight attended remote assistance built around WebRTC media/DataChannels and native GPU windowing.

## Design Principles

- **Consent-first attended sessions**: Explicit role (`Controller` vs `Host`) and consent mode (`ManualApproveOnly` or `PasswordOrManual`) negotiation before control traffic begins. `PasswordOrManual` is backed by `SessionPasscode` (random 16-byte salt, SHA-256 digest, constant-time `subtle::ConstantTimeEq` verification, brute-force lockout, and `ZeroizeOnDrop`). Both `HostSession` and `ControllerSession` reject control traffic prior to consent and automatically close unattended pending prompts on `consent_timeout_ms`.
- **Desktop-context-safe input injection**: Every pointer, key, and text sequence event passes through a `DesktopContextGuard` before reaching the OS `InputInjector`, guaranteeing active desktop attachment, keyboard layout refresh across user/secure desktop transitions, and strict display-ID matching.
- **Bounded state & resilient stuck-key cleanup**: Concurrently held keys are capped (`MAX_CONCURRENT_PRESSED_KEYS = 256`), key-up releases clear both regular and modifier sets regardless of flag toggles, and `on_disconnect()` retains any failed OS release so retries complete cleanup cleanly.
- **Zero-copy-ready frame abstractions**: Capture backends emit validated `VideoFrame` payloads backed by `Arc<[u8]>` with `DirtyRect` damage metadata and deterministic `SyntheticCapturer` backends for headless CI.
- **Transport-agnostic RTC framing**: Length-prefixed control frames (`MAX_FRAME_BYTES = 64 KiB`) with semantic message validation run over an async `DataChannelTransport` trait, with zeroized ICE credentials (`IceServerConfig: Zeroize + ZeroizeOnDrop`) and an in-memory loopback pair for deterministic end-to-end tests.

## Crates

```text
telepane-proto    (zero internal deps — protocol messages, ValidationError, length-prefixed framing codec)
telepane-capture  (depends on telepane-proto — capture traits, validated VideoFrame, SyntheticCapturer)
telepane-input    (depends on telepane-proto — DesktopContextGuard, InputInjector, SafeInputDispatcher)
telepane-rtc      (depends on telepane-proto — zeroized IceServerConfig, RtcSessionConfig, DataChannelTransport, InMemoryLoopbackChannel)
telepane-session  (depends on telepane-proto & telepane-input — HostSession, ControllerSession, SessionPasscode, ClipboardGuard, FramePacer)
```

Planned leaf crates (not yet implemented):
- Native OS screen capture backends (Windows DXGI/WGC, macOS ScreenCaptureKit, Linux PipeWire/Portal)
- Native OS input injection & desktop-context guards
- Live WebRTC peer-connection adapter implementing `DataChannelTransport`
- Native GPU remote viewer client

## Quickstart

Run either self-contained end-to-end async remote assistance session demo:

```bash
# 1. Low-level DataChannel loopback + SafeInputDispatcher demo
cargo run -p telepane-rtc --example loopback_session

# 2. Full ControllerSession <-> InMemoryLoopbackChannel <-> HostSession walkthrough
#    (pre-consent block, explicit consent, display switch, clipboard loop guard, frame pacing, revocation cleanup)
cargo run -p telepane-session --example attended_session
```

## Quick Verification

```bash
cargo test -p telepane-proto -p telepane-capture -p telepane-input -p telepane-rtc -p telepane-session
```
