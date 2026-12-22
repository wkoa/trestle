//! End-to-end async Telepane controller <-> host loopback session demo.
//!
//! Run with:
//! `cargo run -p telepane-rtc --example loopback_session`

use std::error::Error;

use telepane_capture::{CaptureBackend, PixelFormat, SyntheticCapturer};
use telepane_input::{DesktopContextGuard, InputError, InputInjector, SafeInputDispatcher};
use telepane_proto::{ButtonState, ConsentMode, ControlMessage, DesktopContext};
use telepane_proto::{KeyMode, KeyState, MouseButton, SessionNegotiation, SessionRole};
use telepane_proto::{MAX_WIRE_FRAME_BYTES, PROTOCOL_VERSION};
use telepane_rtc::{recv_framed, send_framed, ConnectionState, DataChannelTransport};
use telepane_rtc::{IceServerConfig, InMemoryLoopbackChannel, RtcError, RtcSessionConfig};

type DemoError = Box<dyn Error + Send + Sync>;

#[derive(Debug)]
struct DemoDesktopGuard {
    active_context: DesktopContext,
    ensure_calls: usize,
}

impl DemoDesktopGuard {
    fn new() -> Self {
        Self {
            active_context: DesktopContext::UserDesktop,
            ensure_calls: 0,
        }
    }

    fn ensure_calls(&self) -> usize {
        self.ensure_calls
    }
}

impl DesktopContextGuard for DemoDesktopGuard {
    fn ensure_active_desktop(&mut self) -> Result<DesktopContext, InputError> {
        self.ensure_calls += 1;
        if self.ensure_calls == 3 && self.active_context == DesktopContext::UserDesktop {
            println!("  [host/guard]    desktop switch: UserDesktop -> SecureDesktop");
            self.active_context = DesktopContext::SecureDesktop;
        }
        let call_no = self.ensure_calls;
        let ctx = self.active_context;
        println!("  [host/guard]    ensure_active_desktop #{call_no} -> {ctx:?}");
        Ok(ctx)
    }
}

#[derive(Debug, Default)]
struct DemoInputInjector {
    modifiers_released_count: usize,
}

impl DemoInputInjector {
    fn modifiers_released_count(&self) -> usize {
        self.modifiers_released_count
    }
}

impl InputInjector for DemoInputInjector {
    fn inject_pointer_move(&mut self, display: u32, x: u32, y: u32) -> Result<(), InputError> {
        println!("  [host/injector] pointer_move display={display} -> ({x}, {y})");
        Ok(())
    }

    fn inject_pointer_button(
        &mut self,
        button: MouseButton,
        state: ButtonState,
    ) -> Result<(), InputError> {
        println!("  [host/injector] pointer_button {button:?} {state:?}");
        Ok(())
    }

    fn inject_key(
        &mut self,
        key_code: u32,
        key_mode: KeyMode,
        state: KeyState,
    ) -> Result<(), InputError> {
        println!("  [host/injector] key 0x{key_code:02x} ({key_mode:?}, {state:?})");
        Ok(())
    }

    fn inject_text_sequence(&mut self, text: &str) -> Result<(), InputError> {
        println!("  [host/injector] text_sequence -> {text:?}");
        Ok(())
    }

    fn release_all_modifiers(&mut self) -> Result<(), InputError> {
        self.modifiers_released_count += 1;
        println!("  [host/injector] release_all_modifiers (stuck-key cleanup)");
        Ok(())
    }
}

async fn run_host(channel: InMemoryLoopbackChannel) -> Result<(), DemoError> {
    let capturer = SyntheticCapturer::single_display(1920, 1080, PixelFormat::Bgra8);
    let displays = capturer.displays()?;
    let Some(active_display) = displays.first().copied() else {
        let msg = "synthetic capturer exposed no displays";
        return Err(msg.into());
    };

    let frame = capturer.capture_frame(active_display.id)?;
    if !frame.is_valid() {
        let msg = "captured synthetic frame failed validation";
        return Err(msg.into());
    }
    let w = frame.width;
    let h = frame.height;
    let fmt = frame.format;
    let bytes = frame.data.len();
    let dirty = frame.dirty_rects.len();
    println!("2. Host captured frame: {w}x{h} {fmt:?} ({bytes} bytes, {dirty} dirty)");

    let host_offer = SessionNegotiation {
        protocol_version: PROTOCOL_VERSION,
        role: SessionRole::Host,
        consent_mode: ConsentMode::ManualApproveOnly,
        displays,
        supports_clipboard: true,
    };
    send_framed(&channel, &host_offer).await?;

    let controller_ack: SessionNegotiation = recv_framed(&channel).await?;
    if controller_ack.protocol_version != PROTOCOL_VERSION
        || controller_ack.role != SessionRole::Controller
        || controller_ack.consent_mode != ConsentMode::ManualApproveOnly
    {
        let msg = "controller negotiation did not match ManualApproveOnly";
        return Err(msg.into());
    }

    let guard = DemoDesktopGuard::new();
    let injector = DemoInputInjector::default();
    let mut dispatcher = SafeInputDispatcher::new(guard, injector);

    println!("4. Host dispatching framed control messages via SafeInputDispatcher:");
    loop {
        let msg: ControlMessage = recv_framed(&channel).await?;
        let is_close = matches!(msg, ControlMessage::SessionClose { .. });
        println!("  [host/recv]     {msg:?}");
        dispatcher.dispatch_control_message(&msg, &active_display)?;
        if is_close {
            break;
        }
    }

    if dispatcher.has_pressed_state() || dispatcher.pressed_modifier_count() != 0 {
        let msg = "dispatcher still had pressed state after SessionClose";
        return Err(msg.into());
    }
    if dispatcher.last_context() != Some(DesktopContext::SecureDesktop) {
        let msg = "expected final desktop context to be SecureDesktop";
        return Err(msg.into());
    }
    let ensure_calls = dispatcher.guard().ensure_calls();
    let released = dispatcher.injector().modifiers_released_count();
    if ensure_calls != 4 || released != 1 {
        let msg = format!("unexpected counts: guard={ensure_calls}, released={released}");
        return Err(msg.into());
    }

    println!("5. Host invariants ok: guard={ensure_calls}, modifiers_released={released}");
    channel.close().await?;
    Ok(())
}

async fn run_controller(channel: InMemoryLoopbackChannel) -> Result<(), DemoError> {
    let host_offer: SessionNegotiation = recv_framed(&channel).await?;
    if host_offer.protocol_version != PROTOCOL_VERSION
        || host_offer.role != SessionRole::Host
        || host_offer.consent_mode != ConsentMode::ManualApproveOnly
    {
        let msg = "unexpected host negotiation parameters";
        return Err(msg.into());
    }
    let Some(primary) = host_offer.displays.first().copied() else {
        let msg = "host advertised zero displays";
        return Err(msg.into());
    };
    let mode = host_offer.consent_mode;
    let id = primary.id;
    let w = primary.width;
    let h = primary.height;
    println!("3. Negotiated session: consent={mode:?}, primary_display=#{id} ({w}x{h})");

    let controller_ack = SessionNegotiation {
        protocol_version: PROTOCOL_VERSION,
        role: SessionRole::Controller,
        consent_mode: ConsentMode::ManualApproveOnly,
        displays: Vec::new(),
        supports_clipboard: true,
    };
    send_framed(&channel, &controller_ack).await?;

    let outbound = [
        ControlMessage::PointerMove {
            display_id: primary.id,
            x_norm: 0.5,
            y_norm: 0.5,
        },
        ControlMessage::KeyEvent {
            code: 0x2A,
            mode: KeyMode::ScancodeMap,
            state: KeyState::Down,
            is_modifier: true,
        },
        ControlMessage::TextSequence {
            text: "diag verify.example.com".to_string(),
        },
        ControlMessage::SessionClose {
            reason: "controller ended demo session".to_string(),
        },
    ];
    for msg in &outbound {
        send_framed(&channel, msg).await?;
    }

    match channel.recv_bytes().await {
        Err(RtcError::ChannelClosed) => {
            if channel.state() != ConnectionState::Closed {
                let msg = "expected controller channel state to be Closed";
                return Err(msg.into());
            }
            println!("6. Controller observed clean DataChannel close");
            Ok(())
        }
        Err(err) => Err(err.into()),
        Ok(_) => {
            let msg = "unexpected trailing frame after SessionClose";
            Err(msg.into())
        }
    }
}

async fn run_session() -> Result<(), DemoError> {
    let config = RtcSessionConfig {
        ice_servers: vec![IceServerConfig {
            urls: vec![
                "stun:stun.example.com:3478".to_string(),
                "turn:192.0.2.10:3478".to_string(),
            ],
            username: Some("demo-user".to_string()),
            credential: Some("ephemeral-demo-token".to_string()),
        }],
        force_relay: false,
        data_channel_label: "telepane-control".to_string(),
        max_message_bytes: MAX_WIRE_FRAME_BYTES,
    };
    let (controller, host) = InMemoryLoopbackChannel::pair_with_config(&config, 16)?;
    let label = controller.label();
    let state = controller.state();
    println!("1. Loopback DataChannel ready: label='{label}', state={state:?}");

    let host_task = tokio::spawn(run_host(host));
    let controller_task = tokio::spawn(run_controller(controller));

    host_task.await??;
    controller_task.await??;
    Ok(())
}

fn main() -> Result<(), DemoError> {
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    let rt = builder.enable_all().build()?;
    rt.block_on(run_session())
}
