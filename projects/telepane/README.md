# Telepane

> **Status**: Alpha (`v0.1.0`) — Pure-Rust protocol framing, screen-capture traits + `SyntheticCapturer`, desktop-guarded input dispatcher, and `InMemoryLoopbackChannel` transport are implemented and tested; native OS screen capture, OS input injection, live WebRTC peer connections, and GPU viewer adapters are planned as separate leaf crates.

A clean-room, permissively dual-licensed (`MIT OR Apache-2.0`) Rust core for lightweight attended remote assistance built around WebRTC media/DataChannels and native GPU windowing.

## Design Principles

- **Consent-first attended sessions**: Explicit role (`Controller` vs `Host`) and consent mode (`ManualApproveOnly` or `PasswordOrManual`) negotiation before control traffic begins.
- **Desktop-context-safe input injection**: Every pointer, key, and text sequence event passes through a `DesktopContextGuard` before reaching the OS `InputInjector`, guaranteeing active desktop attachment and keyboard layout refresh across user/secure desktop transitions.
- **Automatic stuck-key cleanup**: Pressed modifiers, keys, and pointer buttons are tracked centrally and released automatically on session disconnect.
- **Zero-copy-ready frame abstractions**: Capture backends emit `VideoFrame` payloads backed by `Arc<[u8]>` with `DirtyRect` damage metadata and deterministic in-memory test backends for headless CI.
- **Transport-agnostic RTC framing**: Length-prefixed control frames (`MAX_FRAME_BYTES = 64 KiB`) run over an async `DataChannelTransport` trait with an in-memory loopback pair for deterministic end-to-end tests.

## Crates

```text
telepane-proto    (zero internal deps — protocol messages & length-prefixed framing codec)
telepane-capture  (depends on telepane-proto — capture traits, VideoFrame, SyntheticCapturer)
telepane-input    (depends on telepane-proto — DesktopContextGuard, InputInjector, SafeInputDispatcher)
telepane-rtc      (depends on telepane-proto — ICE/RTC config, DataChannelTransport, InMemoryLoopbackChannel)
```

## Quickstart

Run the end-to-end async in-memory controller <-> host remote assistance session in a single command (negotiates `ManualApproveOnly`, captures a frame from `SyntheticCapturer`, streams framed control messages over `InMemoryLoopbackChannel`, demonstrates desktop-switch-before-text-sequence, and releases held modifiers automatically on `SessionClose`):

```bash
cargo run -p telepane-rtc --example loopback_session
```

## Quick Verification

```bash
cargo test -p telepane-proto -p telepane-capture -p telepane-input -p telepane-rtc
```
