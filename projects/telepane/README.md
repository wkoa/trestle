# Telepane

> **Status**: Stable (`1.0.0 GA`) — Pure-Rust protocol framing, touch/system-action messages, JSON signaling envelopes & compact binary `EncodedVideoFrame` wire framing (`telepane-proto`), screen-capture traits + validated `VideoFrame`/`SyntheticCapturer` (`telepane-capture`), desktop-guarded input dispatcher with key-cap, multi-touch pointer cap & partial-failure recovery (`telepane-input`), zeroized ICE config + `InMemoryLoopbackChannel` transport (`telepane-rtc`), async TCP/WebSocket `WsDataChannel` + signaling/video helpers (`telepane-ws`), consent-first `HostSession`/`ControllerSession` state machines with salted constant-time `PasswordOrManual` verification (`telepane-session`), and the attended desktop adapter (`telepane-desktop`, Noise `NNpsk0` one-use invitations, primary-display JPEG encoding, and guarded macOS/Windows input) are implemented and tested. Android injection, live WebRTC and GPU viewer adapters are not included.

A clean-room, permissively dual-licensed (`MIT OR Apache-2.0`) Rust core for lightweight attended remote assistance across desktops and touch-first Android conference panels, built around WebRTC/WebSocket DataChannels and native GPU windowing.

## Attended desktop adapter

`telepane-desktop` is a leaf crate for Windows and macOS. Call `Invitation::bind` on a private interface and share the single-use secret privately. Never log an invitation. Run `host` on a dedicated thread and show the authenticated connection request to the person at the computer. Require explicit local approval. Keep a visible stop control and set the cancellation flag if the UI disconnects. The `controller` accepts only foreground keyboard and pointer events supplied by the viewing UI. Network access and OS screen sharing and accessibility permissions are required.

Transport uses the snow Noise NNpsk0 suite and a fresh random 32-byte invitation key. Invitations expire after two minutes. Active sessions are limited to one hour. The protocol supports primary-display JPEG frames only, with no relay, unattended access or remote shell. Callers must verify the recipient of the invitation independently. The host application supplies its OS permission probe and capture function. The adapter checks permission before each injection and frame. Review platform permissions and test on both real desktops before distribution.

### JPEG attribution

This software is based in part on the work of the Independent JPEG Group.
See the [jpeg-encoder 0.6.1 notices and license texts](telepane-desktop/THIRD_PARTY_NOTICES.txt).

## Keyboard interoperability

The `telepane_input::keyboard` module negotiates Control and Command mapping after peer discovery. It preserves left and right modifiers and separates physical shortcuts from composed text. Session adapters supply the negotiated conventions and route events through the guarded dispatcher. The native adapter maps USB keyboard positions to the receiving system.

## Design Principles

- **Consent-first attended sessions**: Explicit role (`Controller` vs `Host`) and consent mode (`ManualApproveOnly` or `PasswordOrManual`) negotiation before control traffic begins. `PasswordOrManual` is backed by `SessionPasscode` (random 16-byte salt, SHA-256 digest, constant-time `subtle::ConstantTimeEq` verification, brute-force lockout, and `ZeroizeOnDrop`). Both `HostSession` and `ControllerSession` reject pointer, keyboard, touch, and system-action traffic prior to consent and automatically close unattended pending prompts on `consent_timeout_ms`.
- **Desktop- & touch-safe input injection**: Every pointer, key, text sequence, multi-touch (`TouchEvent`), and Android/panel hardware navigation (`SystemAction`: `Home`, `Back`, `Recents`, `PowerToggle`, `WakeScreen`, `VolumeUp`, `VolumeDown`, `VolumeMute`, `SwitchInputSource`) event passes through a `DesktopContextGuard` before reaching the `InputInjector`, guaranteeing active context attachment, finite/clamped coordinates, validated touch pressure (`[0.0, 1.0]`), and strict display-ID matching.
- **Bounded state & resilient disconnect cleanup**: Concurrently held keys (`MAX_CONCURRENT_PRESSED_KEYS = 256`) and active multi-touch pointers (`MAX_CONCURRENT_TOUCH_POINTERS = 16`) are strictly capped, key-up releases clear both regular and modifier sets regardless of flag toggles, and `on_disconnect()` emits releases plus `TouchPhase::Cancel` for every active pointer while retaining any failed OS release so retries complete cleanup cleanly.
- **Zero-copy-ready capture & compact binary video framing**: Capture backends emit validated `VideoFrame` payloads backed by `Arc<[u8]>` with `DirtyRect` damage metadata and deterministic `SyntheticCapturer` backends for headless CI. Compressed video packets (`EncodedVideoFrame`: H.264 / VP8 / JPEG, bounded at `MAX_VIDEO_PACKET_BYTES = 512 KiB`, carrying `DisplayRotation`) serialize via a 40-byte big-endian binary header + raw payload (`encode_video_frame` / `decode_video_frame`) with zero base64 overhead and redacted `Debug` output.
- **Transport-agnostic DataChannel & real WebSocket transport**: Length-prefixed control frames (`MAX_FRAME_BYTES = 64 KiB`) and binary video packets run over an async `DataChannelTransport` trait, implemented by both `InMemoryLoopbackChannel` (`telepane-rtc`, with zeroized `IceServerConfig`) and `WsDataChannel` (`telepane-ws`, over `tokio-tungstenite` with split lock-free-concurrency sink/stream halves, bidirectional size enforcement, `Ping`/`Pong`/`Close` handling, and bounded JSON `SignalingEnvelope` helpers).

## Crates

```text
telepane-proto    (zero internal deps — protocol messages, touch/system-action types, DisplayRotation, SignalingEnvelope, compact binary EncodedVideoFrame codec, length-prefixed JSON framing)
telepane-capture  (depends on telepane-proto — capture traits, validated VideoFrame, SyntheticCapturer)
telepane-input    (depends on telepane-proto — DesktopContextGuard, InputInjector, SafeInputDispatcher with key & multi-touch caps + disconnect cancel cleanup)
telepane-rtc      (depends on telepane-proto — zeroized IceServerConfig, RtcSessionConfig, DataChannelTransport, InMemoryLoopbackChannel)
telepane-ws       (depends on telepane-proto & telepane-rtc — async TCP/WebSocket WsDataChannel, WsConfig, send_signaling/recv_signaling, send_video_frame/recv_video_frame)
telepane-session  (depends on telepane-proto & telepane-input — HostSession, ControllerSession with touch/system-action builders, SessionPasscode, ClipboardGuard, FramePacer)
telepane-desktop  (depends on telepane-proto, and telepane-input/telepane-session on macOS/Windows — Noise NNpsk0 one-use invitations, primary-display JPEG encoding, guarded desktop input)
```

Planned leaf crates (not yet implemented):
- Native OS screen capture backends (Windows DXGI/WGC, macOS ScreenCaptureKit, Linux PipeWire/Portal, Android MediaProjection)
- Native OS & Android AccessibilityService input injection adapters
- Live WebRTC peer-connection adapter implementing `DataChannelTransport`
- Native GPU remote viewer client

## Quickstart

Run any of the self-contained end-to-end async remote assistance session demos:

```bash
# 1. Low-level DataChannel loopback + SafeInputDispatcher demo
cargo run -p telepane-rtc --example loopback_session

# 2. Full ControllerSession <-> InMemoryLoopbackChannel <-> HostSession walkthrough
#    (pre-consent block, explicit consent, display switch, clipboard loop guard, frame pacing, revocation cleanup)
cargo run -p telepane-session --example attended_session

# 3. Real localhost TCP/WebSocket (127.0.0.1:0) Android panel session walkthrough
#    (JSON SignalingEnvelope, rotated DisplayDescriptor, pre-consent block, explicit consent,
#     binary EncodedVideoFrame transfer, TouchEvent + SystemAction::Home, disconnect touch-cancel cleanup)
cargo run -p telepane-ws --example ws_loopback_session
```

## Quick Verification

```bash
cargo test -p telepane-proto -p telepane-capture -p telepane-input -p telepane-rtc -p telepane-ws -p telepane-session
```
