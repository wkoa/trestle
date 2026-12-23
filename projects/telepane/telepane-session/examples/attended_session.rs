//! Runnable Telepane Session demo: runs a consent-first attended remote
//! assistance host over an in-memory WebRTC DataChannel loopback, rejecting
//! pre-consent input, suppressing clipboard echoes, and releasing stuck modifiers
//! automatically when the host revokes the session.

use std::process::ExitCode;

use telepane_capture::{CaptureBackend, PixelFormat, SyntheticCapturer};
use telepane_input::{DesktopContextGuard, InputError, InputInjector, SafeInputDispatcher};
use telepane_proto::{
    ButtonState, ConsentMode, ControlMessage, DesktopContext, DisplayDescriptor, KeyMode, KeyState,
    MouseButton, SessionNegotiation, SessionRole, PROTOCOL_VERSION,
};
use telepane_rtc::{recv_framed, send_framed, InMemoryLoopbackChannel};
use telepane_session::{FramePacer, HostPolicy, HostSession};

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
    let (controller_ch, host_ch) = InMemoryLoopbackChannel::pair("telepane-attended", 16);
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
    let dispatcher = SafeInputDispatcher::new(DemoDesktopGuard, DemoInjector);
    let policy = HostPolicy::default();
    let mut host =
        HostSession::new(policy, displays, dispatcher, 1_000).map_err(|e| e.to_string())?;

    let controller_hello = SessionNegotiation {
        protocol_version: PROTOCOL_VERSION,
        role: SessionRole::Controller,
        consent_mode: ConsentMode::ManualApproveOnly,
        displays: Vec::new(),
        supports_clipboard: true,
    };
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
    let _: SessionNegotiation = recv_framed(&controller_ch)
        .await
        .map_err(|e| e.to_string())?;

    let early = host.handle_control_message(
        &ControlMessage::TextSequence {
            text: "unauthorized".into(),
        },
        1_020,
    );
    match early {
        Err(err) => println!("Pre-consent guard passed (rejected): {err}"),
        Ok(_) => return Err("input before consent should have failed".into()),
    }

    host.approve_consent(1_050).map_err(|e| e.to_string())?;
    println!("Host granted explicit ManualApproveOnly consent.");

    let capturer = SyntheticCapturer::single_display(1920, 1080, PixelFormat::Bgra8);
    let frame = capturer.capture_frame(0).map_err(|e| e.to_string())?;
    let mut pacer = FramePacer::new(30, 1_000);
    let emit = pacer.should_emit(1_060, !frame.dirty_rects.is_empty());
    println!(
        "Captured frame @{}us ({}x{}, emit={emit})",
        frame.timestamp_us, frame.width, frame.height
    );

    let messages = [
        ControlMessage::DisplaySwitch { display_id: 1 },
        ControlMessage::PointerMove {
            display_id: 1,
            x_norm: 0.5,
            y_norm: 0.5,
        },
        ControlMessage::ClipboardText {
            text: "ticket-2026-demo".into(),
        },
        ControlMessage::KeyEvent {
            code: 0x2A,
            mode: KeyMode::ScancodeMap,
            state: KeyState::Down,
            is_modifier: true,
        },
    ];
    for (idx, msg) in messages.iter().enumerate() {
        send_framed(&controller_ch, msg)
            .await
            .map_err(|e| e.to_string())?;
        let inbound: ControlMessage = recv_framed(&host_ch).await.map_err(|e| e.to_string())?;
        let ts = 1_100 + u64::try_from(idx).unwrap_or(0) * 50;
        let event = host
            .handle_control_message(&inbound, ts)
            .map_err(|e| e.to_string())?;
        println!("Processed message -> {event:?}");
    }

    let echo = host.prepare_local_clipboard("ticket-2026-demo");
    println!("Clipboard echo suppressed: {}", echo.is_none());

    let closed = host
        .revoke("operator clicked disconnect")
        .map_err(|e| e.to_string())?;
    println!(
        "Session revoked -> {closed:?} (held_state={})",
        host.dispatcher().has_pressed_state()
    );
    Ok(())
}
