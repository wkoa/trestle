//! End-to-end async Telepane attended remote assistance walkthrough:
//! `ControllerSession` <-> `InMemoryLoopbackChannel` <-> `HostSession` +
//! `SyntheticCapturer` + `SafeInputDispatcher`.
//!
//! Demonstrates:
//! 1. Validated display setup and protocol negotiation over a framed loopback channel.
//! 2. Pre-consent input rejection on both controller and host.
//! 3. Explicit `ManualApproveOnly` approval + wire `ConsentApproved` signaling.
//! 4. Deterministic frame capture (`SyntheticCapturer`) + `FramePacer` gating.
//! 5. Multi-display switch, bounded pointer/key dispatch, and `KeepAlive`/`KeepAliveAck`.
//! 6. Bidirectional `ClipboardGuard` echo-loop suppression.
//! 7. Clean host revocation with automatic stuck-key/modifier cleanup.
//!
//! Run with:
//! `cargo run -p telepane-session --example attended_session`

use std::process::ExitCode;

use telepane_capture::{CaptureBackend, PixelFormat, SyntheticCapturer};
use telepane_input::{DesktopContextGuard, InputError, InputInjector, SafeInputDispatcher};
use telepane_proto::{
    ButtonState, ControlMessage, DesktopContext, DisplayDescriptor, KeyMode, KeyState, MouseButton,
    SessionNegotiation, MAX_WIRE_FRAME_BYTES,
};
use telepane_rtc::{
    recv_framed, send_framed, DataChannelTransport, IceServerConfig, InMemoryLoopbackChannel,
    RtcSessionConfig,
};
use telepane_session::{
    ControllerEvent, ControllerPhase, ControllerPolicy, ControllerSession, FramePacer, HostEvent,
    HostPolicy, HostSession, SessionError, SessionPhase,
};

struct DemoDesktopGuard;

impl DesktopContextGuard for DemoDesktopGuard {
    fn ensure_active_desktop(&mut self) -> Result<DesktopContext, InputError> {
        Ok(DesktopContext::SecureDesktop)
    }
}

struct DemoInjector;

impl InputInjector for DemoInjector {
    fn inject_pointer_move(&mut self, display_id: u32, x: u32, y: u32) -> Result<(), InputError> {
        println!("  [host-input] pointer move -> display={display_id} ({x}, {y})");
        Ok(())
    }

    fn inject_pointer_button(
        &mut self,
        button: MouseButton,
        state: ButtonState,
    ) -> Result<(), InputError> {
        println!("  [host-input] button {button:?} -> {state:?}");
        Ok(())
    }

    fn inject_key(&mut self, code: u32, mode: KeyMode, state: KeyState) -> Result<(), InputError> {
        println!("  [host-input] key 0x{code:02X} ({mode:?}) -> {state:?}");
        Ok(())
    }

    fn inject_text_sequence(&mut self, text: &str) -> Result<(), InputError> {
        println!("  [host-input] text sequence -> '{text}'");
        Ok(())
    }

    fn release_all_modifiers(&mut self) -> Result<(), InputError> {
        println!("  [host-input] released all held modifiers safely");
        Ok(())
    }
}

fn main() -> ExitCode {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    let rt = match builder.enable_all().build() {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("ERROR: failed to build async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(run_demo()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ERROR: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run_demo() -> Result<(), String> {
    let rtc_cfg = RtcSessionConfig {
        ice_servers: vec![IceServerConfig {
            urls: vec![
                "stun:stun.example.com:3478".to_string(),
                "turns:192.0.2.10:5349".to_string(),
            ],
            username: Some("demo-user".to_string()),
            credential: Some("ephemeral-demo-token".to_string()),
        }],
        force_relay: false,
        data_channel_label: "telepane-attended".to_string(),
        max_message_bytes: MAX_WIRE_FRAME_BYTES,
    };
    let (controller_ch, host_ch) =
        InMemoryLoopbackChannel::pair_with_config(&rtc_cfg, 16).map_err(|e| e.to_string())?;

    let displays = vec![
        DisplayDescriptor {
            id: 0,
            width: 1920,
            height: 1080,
            scale_factor: 1.0,
            is_primary: true,
        },
        DisplayDescriptor {
            id: 1,
            width: 2560,
            height: 1440,
            scale_factor: 1.5,
            is_primary: false,
        },
    ];
    let capturer = SyntheticCapturer::try_new(displays.clone(), PixelFormat::Bgra8)
        .map_err(|e| e.to_string())?;
    let dispatcher = SafeInputDispatcher::new(DemoDesktopGuard, DemoInjector);
    let mut host = HostSession::new(HostPolicy::default(), displays, dispatcher, 1_000)
        .map_err(|e| e.to_string())?;
    let mut controller =
        ControllerSession::new(ControllerPolicy::default(), 1_000).map_err(|e| e.to_string())?;

    // 1. Handshake negotiation over framed DataChannel loopback.
    let controller_hello = controller.build_negotiation();
    send_framed(&controller_ch, &controller_hello)
        .await
        .map_err(|e| e.to_string())?;
    let hello: SessionNegotiation = recv_framed(&host_ch).await.map_err(|e| e.to_string())?;
    let host_reply = host
        .handle_negotiation(&hello, 1_010)
        .map_err(|e| e.to_string())?;
    send_framed(&host_ch, &host_reply)
        .await
        .map_err(|e| e.to_string())?;
    let received_reply: SessionNegotiation = recv_framed(&controller_ch)
        .await
        .map_err(|e| e.to_string())?;
    controller
        .handle_host_negotiation(&received_reply, 1_020)
        .map_err(|e| e.to_string())?;
    println!(
        "1. Negotiated session: host={:?}, controller={:?}, displays={}",
        host.phase(),
        controller.phase(),
        controller.displays().len()
    );

    // 2. Pre-consent rejection on both controller and host.
    let early_text = ControlMessage::TextSequence {
        text: "unauthorized".into(),
    };
    if !matches!(
        controller.prepare_outbound(early_text.clone()),
        Err(SessionError::ConsentPending)
    ) {
        return Err("controller should have blocked pre-consent outbound input".into());
    }
    send_framed(&controller_ch, &early_text)
        .await
        .map_err(|e| e.to_string())?;
    let early_wire: ControlMessage = recv_framed(&host_ch).await.map_err(|e| e.to_string())?;
    match host.handle_control_message(&early_wire, 1_030) {
        Err(SessionError::ConsentPending) => {
            println!("2. Pre-consent guards passed on both controller and host.");
        }
        other => return Err(format!("expected ConsentPending, got {other:?}")),
    }

    // 3. Explicit host consent + wire ConsentApproved activation.
    host.approve_consent(1_050).map_err(|e| e.to_string())?;
    send_framed(&host_ch, &ControlMessage::ConsentApproved)
        .await
        .map_err(|e| e.to_string())?;
    let approval_msg: ControlMessage = recv_framed(&controller_ch)
        .await
        .map_err(|e| e.to_string())?;
    let ctrl_approval = controller
        .handle_control_message(&approval_msg, 1_060)
        .map_err(|e| e.to_string())?;
    if ctrl_approval != ControllerEvent::ConsentApproved
        || host.phase() != &SessionPhase::Active
        || controller.phase() != &ControllerPhase::Active
    {
        return Err("session failed to activate cleanly after ConsentApproved".into());
    }
    println!("3. Explicit ManualApproveOnly consent granted; both peers Active.");

    // 4. Synthetic screen capture + deterministic frame pacing.
    let frame = capturer.capture_frame(0).map_err(|e| e.to_string())?;
    let mut pacer = FramePacer::new(30, 1_000);
    let emit_first = pacer.should_emit(1_070, !frame.dirty_rects.is_empty());
    let emit_burst = pacer.should_emit(1_080, true);
    println!(
        "4. Captured frame @{}us ({}x{}, emit_first={emit_first}, emit_burst={emit_burst})",
        frame.timestamp_us, frame.width, frame.height
    );

    // 5. Display switch, bounded input, clipboard sync, and keepalive ack round-trip.
    let switch_msg = controller.switch_display(1).map_err(|e| e.to_string())?;
    let move_msg = controller
        .prepare_outbound(ControlMessage::PointerMove {
            display_id: 1,
            x_norm: 0.5,
            y_norm: 0.5,
        })
        .map_err(|e| e.to_string())?;
    let clip_msg = controller
        .prepare_local_clipboard("ticket-2026-example.com")
        .ok_or_else(|| "expected controller clipboard update".to_string())?;
    let key_msg = controller
        .prepare_outbound(ControlMessage::KeyEvent {
            code: 0x2A,
            mode: KeyMode::ScancodeMap,
            state: KeyState::Down,
            is_modifier: true,
        })
        .map_err(|e| e.to_string())?;
    let ping_msg = controller
        .poll_keepalive(6_100)
        .ok_or_else(|| "expected controller keepalive probe".to_string())?;

    let outbound = [switch_msg, move_msg, clip_msg, key_msg, ping_msg];
    println!("5. Controller -> Host control frames:");
    for (idx, msg) in outbound.iter().enumerate() {
        send_framed(&controller_ch, msg)
            .await
            .map_err(|e| e.to_string())?;
        let inbound: ControlMessage = recv_framed(&host_ch).await.map_err(|e| e.to_string())?;
        let ts = 6_110 + u64::try_from(idx).unwrap_or(0) * 10;
        let event = host
            .handle_control_message(&inbound, ts)
            .map_err(|e| e.to_string())?;
        println!("  [host-event] {event:?}");
        if let HostEvent::KeepAliveAck { timestamp_ms } = event {
            let ack = ControlMessage::KeepAliveAck { timestamp_ms };
            send_framed(&host_ch, &ack)
                .await
                .map_err(|e| e.to_string())?;
            let recv_ack: ControlMessage = recv_framed(&controller_ch)
                .await
                .map_err(|e| e.to_string())?;
            let ack_ev = controller
                .handle_control_message(&recv_ack, ts + 5)
                .map_err(|e| e.to_string())?;
            println!("  [ctrl-event] {ack_ev:?}");
        }
    }

    // 6. Bidirectional clipboard echo suppression.
    let host_echo = host.prepare_local_clipboard("ticket-2026-example.com");
    let host_fresh = host
        .prepare_local_clipboard("host-diag-ready")
        .ok_or_else(|| "expected fresh host clipboard outbound".to_string())?;
    send_framed(&host_ch, &host_fresh)
        .await
        .map_err(|e| e.to_string())?;
    let ctrl_clip_in: ControlMessage = recv_framed(&controller_ch)
        .await
        .map_err(|e| e.to_string())?;
    let ctrl_clip_ev = controller
        .handle_control_message(&ctrl_clip_in, 6_200)
        .map_err(|e| e.to_string())?;
    let ctrl_echo = controller.prepare_local_clipboard("host-diag-ready");
    println!(
        "6. Clipboard guard ok: host_echo_suppressed={}, ctrl_received={ctrl_clip_ev:?}, ctrl_echo_suppressed={}",
        host_echo.is_none(),
        ctrl_echo.is_none()
    );

    // 7. Clean host revocation releases held modifiers and closes controller cleanly.
    let reason = "operator clicked disconnect";
    let closed = host.revoke(reason).map_err(|e| e.to_string())?;
    if host.dispatcher().has_pressed_state() {
        return Err("host dispatcher still held pressed state after revoke".into());
    }
    send_framed(
        &host_ch,
        &ControlMessage::SessionClose {
            reason: reason.to_string(),
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    let close_wire: ControlMessage = recv_framed(&controller_ch)
        .await
        .map_err(|e| e.to_string())?;
    let ctrl_closed = controller
        .handle_control_message(&close_wire, 6_250)
        .map_err(|e| e.to_string())?;
    println!(
        "7. Session revoked -> host={closed:?} (held_state={}), controller={ctrl_closed:?}",
        host.dispatcher().has_pressed_state()
    );

    host_ch.close().await.map_err(|e| e.to_string())?;
    controller_ch.close().await.map_err(|e| e.to_string())?;
    Ok(())
}
