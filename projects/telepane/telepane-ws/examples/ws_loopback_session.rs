//! End-to-end async Telepane WebSocket remote assistance session over a real
//! localhost TCP socket (`127.0.0.1:0`):
//! `ControllerSession` <-> `WsDataChannel::connect` <-> `WsDataChannel::accept` <-> `HostSession`.
//!
//! Demonstrates:
//! 1. Real TCP listener binding (`127.0.0.1:0`) and WebSocket client/server upgrade.
//! 2. JSON `SignalingEnvelope` registration & session join over text WebSocket frames.
//! 3. `SessionNegotiation` exchange for a rotated Android conference panel (`DisplayRotation::Deg90`).
//! 4. Pre-consent touch rejection followed by explicit local consent (`ConsentApproved`).
//! 5. Zero-base64 binary `EncodedVideoFrame` transfer (`encode_video_frame` / `decode_video_frame`).
//! 6. Android multi-touch (`TouchEvent::Down` + `Move`) and `SystemAction::Home` dispatch.
//! 7. Clean `SessionClose` + WebSocket close triggering automatic stuck-touch `TouchPhase::Cancel` cleanup.
//!
//! Run with:
//! `cargo run -p telepane-ws --example ws_loopback_session`

use std::error::Error;
use std::sync::{Arc, Mutex};

use telepane_input::{DesktopContextGuard, InputError, InputInjector, SafeInputDispatcher};
use telepane_proto::{
    ButtonState, ControlMessage, DesktopContext, DisplayDescriptor, DisplayRotation,
    EncodedVideoFrame, KeyMode, KeyState, MouseButton, SessionNegotiation, SignalingEnvelope,
    SystemActionKind, TouchPhase, VideoCodec,
};
use telepane_rtc::{recv_framed, send_framed, ConnectionState, DataChannelTransport, RtcError};
use telepane_session::{
    ControllerEvent, ControllerPhase, ControllerPolicy, ControllerSession, HostEvent, HostPolicy,
    HostSession, SessionError, SessionPhase,
};
use telepane_ws::{
    recv_signaling, recv_video_frame, send_signaling, send_video_frame, WsConfig, WsDataChannel,
};
use tokio::net::TcpListener;

type DemoError = Box<dyn Error + Send + Sync>;

#[derive(Debug)]
struct AndroidPanelGuard;

impl DesktopContextGuard for AndroidPanelGuard {
    fn ensure_active_desktop(&mut self) -> Result<DesktopContext, InputError> {
        Ok(DesktopContext::UserDesktop)
    }
}

#[derive(Debug, Default)]
struct TouchLog {
    cancelled_pointers: Vec<u32>,
    system_actions: Vec<SystemActionKind>,
}

#[derive(Debug, Clone, Default)]
struct AndroidPanelInjector {
    log: Arc<Mutex<TouchLog>>,
}

impl InputInjector for AndroidPanelInjector {
    fn inject_pointer_move(&mut self, display_id: u32, x: u32, y: u32) -> Result<(), InputError> {
        println!("  [panel/input] pointer_move display={display_id} ({x}, {y})");
        Ok(())
    }

    fn inject_pointer_button(
        &mut self,
        button: MouseButton,
        state: ButtonState,
    ) -> Result<(), InputError> {
        println!("  [panel/input] pointer_button {button:?} {state:?}");
        Ok(())
    }

    fn inject_key(&mut self, code: u32, mode: KeyMode, state: KeyState) -> Result<(), InputError> {
        println!("  [panel/input] key 0x{code:02x} ({mode:?}, {state:?})");
        Ok(())
    }

    fn inject_text_sequence(&mut self, text: &str) -> Result<(), InputError> {
        println!("  [panel/input] text_sequence {text:?}");
        Ok(())
    }

    fn release_all_modifiers(&mut self) -> Result<(), InputError> {
        println!("  [panel/input] release_all_modifiers");
        Ok(())
    }

    fn inject_touch(
        &mut self,
        display_id: u32,
        pointer_id: u32,
        phase: TouchPhase,
        x: u32,
        y: u32,
        pressure: f32,
    ) -> Result<(), InputError> {
        println!(
            "  [panel/touch] display={display_id} pointer={pointer_id} phase={phase:?} pos=({x}, {y}) pressure={pressure:.2}"
        );
        if phase == TouchPhase::Cancel {
            if let Ok(mut guard) = self.log.lock() {
                guard.cancelled_pointers.push(pointer_id);
            }
        }
        Ok(())
    }

    fn inject_system_action(&mut self, action: SystemActionKind) -> Result<(), InputError> {
        println!("  [panel/sys]   system_action={action:?}");
        if let Ok(mut guard) = self.log.lock() {
            guard.system_actions.push(action);
        }
        Ok(())
    }
}

async fn run_host(listener: TcpListener, config: WsConfig) -> Result<(), DemoError> {
    let (tcp_stream, peer_addr) = listener.accept().await?;
    let ws = WsDataChannel::accept(tcp_stream, &config).await?;
    println!(
        "2. Host accepted WebSocket from {peer_addr} (label='{}', state={:?})",
        ws.label(),
        ws.state()
    );

    let panel_display =
        DisplayDescriptor::new(0, 1920, 1200, 2.0, true).with_rotation(DisplayRotation::Deg90);
    let injector = AndroidPanelInjector::default();
    let touch_log = Arc::clone(&injector.log);
    let dispatcher = SafeInputDispatcher::new(AndroidPanelGuard, injector);
    let mut host = HostSession::new(
        HostPolicy::default(),
        vec![panel_display],
        dispatcher,
        1_000,
    )?;

    // Receive JSON signaling JoinSession envelope.
    let join = recv_signaling(&ws).await?;
    let SignalingEnvelope::JoinSession { panel_id, .. } = join else {
        return Err("expected JoinSession signaling envelope".into());
    };
    println!("3. Signaling joined panel '{panel_id}'");

    // Framed binary SessionNegotiation handshake.
    let controller_hello: SessionNegotiation = recv_framed(&ws).await?;
    let host_reply = host.handle_negotiation(&controller_hello, 1_010)?;
    send_framed(&ws, &host_reply).await?;

    // Verify pre-consent touch event is rejected.
    let early_touch: ControlMessage = recv_framed(&ws).await?;
    match host.handle_control_message(&early_touch, 1_020) {
        Err(SessionError::ConsentPending) => {
            println!("4. Host rejected pre-consent TouchEvent cleanly (ConsentPending)");
        }
        other => return Err(format!("expected ConsentPending, got {other:?}").into()),
    }

    // Explicit local consent approval on the conference tablet.
    host.approve_consent(1_050)?;
    send_framed(&ws, &ControlMessage::ConsentApproved).await?;
    println!(
        "5. Panel operator approved consent; host phase={:?}",
        host.phase()
    );

    // Stream a compact binary EncodedVideoFrame (zero base64 overhead).
    let keyframe = EncodedVideoFrame {
        display_id: panel_display.id,
        sequence: 1,
        timestamp_us: 16_666,
        width: panel_display.width,
        height: panel_display.height,
        rotation: panel_display.rotation,
        codec: VideoCodec::H264,
        keyframe: true,
        payload: vec![0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xE0, 0x28, 0xDE, 0xAD],
    };
    send_video_frame(&ws, &keyframe).await?;
    println!("6. Host sent binary EncodedVideoFrame ({keyframe:?})");

    // Dispatch TouchEvent (Down + Move) + SystemAction::Home + SessionClose.
    println!("7. Host dispatching live WebSocket touch & system actions:");
    loop {
        let msg: ControlMessage = recv_framed(&ws).await?;
        let event = host.handle_control_message(&msg, 1_100)?;
        println!("  [host/event]  {event:?}");
        if matches!(event, HostEvent::Closed { .. }) {
            break;
        }
    }

    if host.phase()
        != &(SessionPhase::Closed {
            reason: "operator finished panel assistance".to_string(),
        })
    {
        return Err("host did not reach Closed phase cleanly".into());
    }
    if host.dispatcher().has_pressed_state() || host.dispatcher().active_touch_count() != 0 {
        return Err("host still had active touch pointers after SessionClose".into());
    }
    {
        let summary = touch_log.lock().map_err(|_| "touch log mutex poisoned")?;
        if summary.cancelled_pointers != vec![1]
            || summary.system_actions != vec![SystemActionKind::Home]
        {
            return Err(format!("unexpected touch/action log: {summary:?}").into());
        }
        println!(
            "8. Stuck-touch cleanup verified: cancelled_pointers={:?}, system_actions={:?}",
            summary.cancelled_pointers, summary.system_actions
        );
    }

    ws.close().await?;
    Ok(())
}

async fn run_controller(url: String, config: WsConfig) -> Result<(), DemoError> {
    let ws = WsDataChannel::connect(&url, &config).await?;
    let mut controller = ControllerSession::new(ControllerPolicy::default(), 1_000)?;

    // Send JSON JoinSession signaling envelope over text WebSocket frame.
    let hello = controller.build_negotiation();
    send_signaling(
        &ws,
        &SignalingEnvelope::JoinSession {
            panel_id: "panel-room-402".to_string(),
            negotiation: hello.clone(),
        },
    )
    .await?;

    // Send framed SessionNegotiation over binary DataChannel.
    send_framed(&ws, &hello).await?;
    let host_reply: SessionNegotiation = recv_framed(&ws).await?;
    controller.handle_host_negotiation(&host_reply, 1_015)?;

    // Confirm ControllerSession blocks pre-consent touch locally, and also verify host guard.
    if controller
        .build_touch_event(1, TouchPhase::Down, 0.5, 0.5, 0.8)
        .is_ok()
    {
        return Err("controller should reject pre-consent touch build".into());
    }
    send_framed(
        &ws,
        &ControlMessage::TouchEvent {
            display_id: 0,
            pointer_id: 1,
            phase: TouchPhase::Down,
            x_norm: 0.5,
            y_norm: 0.5,
            pressure: 0.8,
        },
    )
    .await?;

    // Wait for ConsentApproved from host.
    let approval: ControlMessage = recv_framed(&ws).await?;
    let ev = controller.handle_control_message(&approval, 1_055)?;
    if ev != ControllerEvent::ConsentApproved || controller.phase() != &ControllerPhase::Active {
        return Err("controller did not activate on ConsentApproved".into());
    }

    // Receive compact binary EncodedVideoFrame from host.
    let video = recv_video_frame(&ws).await?;
    if video.codec != VideoCodec::H264
        || video.rotation != DisplayRotation::Deg90
        || !video.keyframe
    {
        return Err(format!("unexpected decoded video frame: {video:?}").into());
    }
    println!(
        "   [ctrl/video] received seq={} {}x{} rot={:?} codec={:?} bytes={}",
        video.sequence,
        video.width,
        video.height,
        video.rotation,
        video.codec,
        video.payload.len()
    );

    // Send Android TouchEvent (Down + Move, intentionally leaving pointer 1 down to test cancel
    // cleanup on disconnect) + SystemAction::Home + SessionClose.
    let touch_down = controller.build_touch_event(1, TouchPhase::Down, 0.25, 0.50, 0.75)?;
    let touch_move = controller.build_touch_event(1, TouchPhase::Move, 0.75, 0.50, 0.80)?;
    let go_home = controller.build_system_action(SystemActionKind::Home)?;
    let close_msg = controller.close("operator finished panel assistance")?;

    for msg in [&touch_down, &touch_move, &go_home, &close_msg] {
        send_framed(&ws, msg).await?;
    }

    // Observe clean remote WebSocket close.
    match ws.recv_bytes().await {
        Err(RtcError::ChannelClosed) => {
            if ws.state() != ConnectionState::Closed {
                return Err("expected controller WebSocket state to be Closed".into());
            }
            println!(
                "9. Controller observed clean WebSocket close (state={:?})",
                ws.state()
            );
            Ok(())
        }
        other => Err(format!("expected ChannelClosed, got {other:?}").into()),
    }
}

async fn run_demo() -> Result<(), DemoError> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let url = format!("ws://{addr}");
    println!("1. Listening for Telepane WebSocket session on {url}");

    let config = WsConfig::for_media("telepane-android-ws");
    let host_task = tokio::spawn(run_host(listener, config.clone()));
    let controller_task = tokio::spawn(run_controller(url, config));

    host_task.await??;
    controller_task.await??;
    Ok(())
}

fn main() -> Result<(), DemoError> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(run_demo())
}
