//! Telepane Session: consent-first attended remote assistance host state machine
//! coordinating negotiation, explicit local consent, multi-display switching,
//! clipboard echo-loop suppression, keepalive timeout cleanup, and frame pacing.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use telepane_input::{DesktopContextGuard, InputError, InputInjector, SafeInputDispatcher};
use telepane_proto::{
    ConsentMode, ControlMessage, DisplayDescriptor, SessionNegotiation, SessionRole,
    PROTOCOL_VERSION,
};
use thiserror::Error;

/// Lifecycle phase of an attended Telepane host session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum SessionPhase {
    AwaitingNegotiation,
    AwaitingConsent,
    Active,
    Closed { reason: String },
}

/// Host-side policy enforced throughout an attended remote assistance session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostPolicy {
    pub consent_mode: ConsentMode,
    pub keepalive_timeout_ms: u64,
    pub allow_clipboard: bool,
}

impl Default for HostPolicy {
    fn default() -> Self {
        Self {
            consent_mode: ConsentMode::ManualApproveOnly,
            keepalive_timeout_ms: 15_000,
            allow_clipboard: true,
        }
    }
}

/// Events emitted by [`HostSession`] while processing inbound control messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostEvent {
    InputApplied,
    ActiveDisplayChanged { display_id: u32 },
    ClipboardUpdated(String),
    KeepAliveAck { timestamp_ms: u64 },
    Ignored,
    Closed { reason: String },
}

/// Errors produced by [`HostSession`] validation, negotiation, or input dispatch.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SessionError {
    #[error("host session requires at least one display")]
    NoDisplays,
    #[error("duplicate display id {0}")]
    DuplicateDisplayId(u32),
    #[error("keepalive_timeout_ms must be greater than zero")]
    InvalidKeepaliveTimeout,
    #[error("unsupported protocol version {got}, expected {expected}")]
    UnsupportedProtocolVersion { expected: u16, got: u16 },
    #[error("unexpected peer role: expected controller")]
    UnexpectedPeerRole,
    #[error("invalid state transition: {0}")]
    InvalidState(String),
    #[error("control message rejected before explicit local consent was granted")]
    ConsentPending,
    #[error("session is already closed: {0}")]
    SessionClosed(String),
    #[error("unknown display id {0}")]
    UnknownDisplay(u32),
    #[error("input dispatch failed: {0}")]
    Input(#[from] InputError),
}

/// SHA-256 hash guard preventing bidirectional clipboard sync echo loops.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ClipboardGuard {
    last_remote_digest: Option<[u8; 32]>,
    last_local_digest: Option<[u8; 32]>,
}

impl ClipboardGuard {
    /// Creates an empty [`ClipboardGuard`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if `text` is a new remote update that should be applied locally.
    pub fn accept_remote(&mut self, text: &str) -> bool {
        let digest = hash_text(text);
        if self.last_local_digest == Some(digest) || self.last_remote_digest == Some(digest) {
            return false;
        }
        self.last_remote_digest = Some(digest);
        true
    }

    /// Returns `true` if local `text` is fresh and should be forwarded to the remote peer.
    pub fn prepare_local_outbound(&mut self, text: &str) -> bool {
        let digest = hash_text(text);
        if self.last_remote_digest == Some(digest) || self.last_local_digest == Some(digest) {
            return false;
        }
        self.last_local_digest = Some(digest);
        true
    }
}

fn hash_text(text: &str) -> [u8; 32] {
    Sha256::digest(text.as_bytes()).into()
}

/// Deterministic frame pacing controller balancing responsiveness and idle bandwidth.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FramePacer {
    min_interval_ms: u64,
    max_idle_interval_ms: u64,
    last_emitted_ms: Option<u64>,
}

impl FramePacer {
    /// Creates a pacer targeting `target_fps` (clamped to `1..=240`) with an idle refresh cap.
    pub fn new(target_fps: u32, max_idle_interval_ms: u64) -> Self {
        let fps = target_fps.clamp(1, 240);
        let min_interval_ms = (1_000 / u64::from(fps)).max(1);
        Self {
            min_interval_ms,
            max_idle_interval_ms: max_idle_interval_ms.max(min_interval_ms),
            last_emitted_ms: None,
        }
    }

    /// Returns `true` if a captured frame should be encoded and transmitted at `now_ms`.
    pub fn should_emit(&mut self, now_ms: u64, has_dirty_rects: bool) -> bool {
        let Some(last) = self.last_emitted_ms else {
            self.last_emitted_ms = Some(now_ms);
            return true;
        };
        let elapsed = now_ms.saturating_sub(last);
        let due = (has_dirty_rects && elapsed >= self.min_interval_ms)
            || elapsed >= self.max_idle_interval_ms;
        if due {
            self.last_emitted_ms = Some(now_ms);
        }
        due
    }
}

/// Attended remote assistance host session enforcing consent, display bounds,
/// clipboard echo suppression, and guaranteed stuck-key cleanup on disconnect.
pub struct HostSession<G, I> {
    policy: HostPolicy,
    displays: Vec<DisplayDescriptor>,
    active_display_id: u32,
    phase: SessionPhase,
    dispatcher: SafeInputDispatcher<G, I>,
    clipboard: ClipboardGuard,
    last_activity_ms: u64,
    peer_supports_clipboard: bool,
}

impl<G, I> fmt::Debug for HostSession<G, I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostSession")
            .field("policy", &self.policy)
            .field("active_display_id", &self.active_display_id)
            .field("phase", &self.phase)
            .field("peer_supports_clipboard", &self.peer_supports_clipboard)
            .finish_non_exhaustive()
    }
}

impl<G, I> HostSession<G, I>
where
    G: DesktopContextGuard,
    I: InputInjector,
{
    /// Creates a new host session in [`SessionPhase::AwaitingNegotiation`].
    pub fn new(
        policy: HostPolicy,
        displays: Vec<DisplayDescriptor>,
        dispatcher: SafeInputDispatcher<G, I>,
        now_ms: u64,
    ) -> Result<Self, SessionError> {
        if displays.is_empty() {
            return Err(SessionError::NoDisplays);
        }
        if policy.keepalive_timeout_ms == 0 {
            return Err(SessionError::InvalidKeepaliveTimeout);
        }
        let mut seen = BTreeSet::new();
        for display in &displays {
            if !seen.insert(display.id) {
                return Err(SessionError::DuplicateDisplayId(display.id));
            }
        }
        let active_display_id = displays
            .iter()
            .find(|d| d.is_primary)
            .map_or(displays[0].id, |d| d.id);

        Ok(Self {
            policy,
            displays,
            active_display_id,
            phase: SessionPhase::AwaitingNegotiation,
            dispatcher,
            clipboard: ClipboardGuard::new(),
            last_activity_ms: now_ms,
            peer_supports_clipboard: false,
        })
    }

    /// Returns the current lifecycle phase.
    pub fn phase(&self) -> &SessionPhase {
        &self.phase
    }

    /// Returns the currently selected display descriptor.
    pub fn active_display(&self) -> Option<&DisplayDescriptor> {
        self.displays
            .iter()
            .find(|d| d.id == self.active_display_id)
    }

    /// Borrows the underlying desktop-safe input dispatcher.
    pub fn dispatcher(&self) -> &SafeInputDispatcher<G, I> {
        &self.dispatcher
    }

    /// Validates an incoming controller [`SessionNegotiation`] and returns the host reply.
    pub fn handle_negotiation(
        &mut self,
        peer: &SessionNegotiation,
        now_ms: u64,
    ) -> Result<SessionNegotiation, SessionError> {
        if self.phase != SessionPhase::AwaitingNegotiation {
            return Err(SessionError::InvalidState(
                "negotiation is only permitted before session activation".into(),
            ));
        }
        if peer.protocol_version != PROTOCOL_VERSION {
            return Err(SessionError::UnsupportedProtocolVersion {
                expected: PROTOCOL_VERSION,
                got: peer.protocol_version,
            });
        }
        if peer.role != SessionRole::Controller {
            return Err(SessionError::UnexpectedPeerRole);
        }
        self.peer_supports_clipboard = self.policy.allow_clipboard && peer.supports_clipboard;
        self.last_activity_ms = now_ms;
        self.phase = SessionPhase::AwaitingConsent;

        Ok(SessionNegotiation {
            protocol_version: PROTOCOL_VERSION,
            role: SessionRole::Host,
            consent_mode: self.policy.consent_mode,
            displays: self.displays.clone(),
            supports_clipboard: self.peer_supports_clipboard,
        })
    }

    /// Grants explicit local host consent and activates input dispatch.
    pub fn approve_consent(&mut self, now_ms: u64) -> Result<(), SessionError> {
        if self.phase != SessionPhase::AwaitingConsent {
            return Err(SessionError::InvalidState(
                "cannot approve consent unless awaiting consent".into(),
            ));
        }
        self.last_activity_ms = now_ms;
        self.phase = SessionPhase::Active;
        Ok(())
    }

    /// Rejects a pending session request before any remote input is permitted.
    pub fn reject_consent(&mut self, reason: impl Into<String>) -> Result<(), SessionError> {
        if self.phase != SessionPhase::AwaitingConsent {
            return Err(SessionError::InvalidState(
                "cannot reject consent unless awaiting consent".into(),
            ));
        }
        self.phase = SessionPhase::Closed {
            reason: reason.into(),
        };
        Ok(())
    }

    /// Processes a single inbound [`ControlMessage`] under strict consent and bounds enforcement.
    pub fn handle_control_message(
        &mut self,
        message: &ControlMessage,
        now_ms: u64,
    ) -> Result<HostEvent, SessionError> {
        if let ControlMessage::SessionClose { reason } = message {
            return self.close_and_release(reason.clone());
        }

        match &self.phase {
            SessionPhase::AwaitingNegotiation => {
                return Err(SessionError::InvalidState(
                    "session has not completed negotiation".into(),
                ));
            }
            SessionPhase::AwaitingConsent => return Err(SessionError::ConsentPending),
            SessionPhase::Closed { reason } => {
                return Err(SessionError::SessionClosed(reason.clone()));
            }
            SessionPhase::Active => {}
        }

        self.last_activity_ms = now_ms;

        match message {
            ControlMessage::KeepAlive { timestamp_ms } => Ok(HostEvent::KeepAliveAck {
                timestamp_ms: *timestamp_ms,
            }),
            ControlMessage::DisplaySwitch { display_id } => {
                if !self.displays.iter().any(|d| d.id == *display_id) {
                    return Err(SessionError::UnknownDisplay(*display_id));
                }
                self.active_display_id = *display_id;
                Ok(HostEvent::ActiveDisplayChanged {
                    display_id: *display_id,
                })
            }
            ControlMessage::ClipboardText { text } => {
                if !self.peer_supports_clipboard {
                    return Ok(HostEvent::Ignored);
                }
                if self.clipboard.accept_remote(text) {
                    Ok(HostEvent::ClipboardUpdated(text.clone()))
                } else {
                    Ok(HostEvent::Ignored)
                }
            }
            ControlMessage::PointerMove { display_id, .. } => {
                let Some(target) = self.displays.iter().find(|d| d.id == *display_id).copied()
                else {
                    return Err(SessionError::UnknownDisplay(*display_id));
                };
                self.dispatcher.dispatch_control_message(message, &target)?;
                Ok(HostEvent::InputApplied)
            }
            ControlMessage::PointerButton { .. }
            | ControlMessage::PointerScroll { .. }
            | ControlMessage::KeyEvent { .. }
            | ControlMessage::TextSequence { .. } => {
                let Some(active) = self.active_display().copied() else {
                    return Err(SessionError::UnknownDisplay(self.active_display_id));
                };
                self.dispatcher.dispatch_control_message(message, &active)?;
                Ok(HostEvent::InputApplied)
            }
            ControlMessage::SessionClose { reason } => self.close_and_release(reason.clone()),
        }
    }

    /// Checks whether a local clipboard update should be forwarded to the controller without echo.
    pub fn prepare_local_clipboard(&mut self, text: &str) -> Option<ControlMessage> {
        if self.phase != SessionPhase::Active || !self.peer_supports_clipboard {
            return None;
        }
        if self.clipboard.prepare_local_outbound(text) {
            Some(ControlMessage::ClipboardText {
                text: text.to_string(),
            })
        } else {
            None
        }
    }

    /// Revokes an active session immediately and guarantees all held keys/modifiers are released.
    pub fn revoke(&mut self, reason: impl Into<String>) -> Result<HostEvent, SessionError> {
        self.close_and_release(reason.into())
    }

    /// Checks keepalive liveness at `now_ms`; closes and releases held input on timeout.
    pub fn check_liveness(&mut self, now_ms: u64) -> Result<bool, SessionError> {
        if self.phase != SessionPhase::Active {
            return Ok(false);
        }
        let elapsed = now_ms.saturating_sub(self.last_activity_ms);
        if elapsed >= self.policy.keepalive_timeout_ms {
            let _ = self.close_and_release("keepalive timeout".into())?;
            return Ok(false);
        }
        Ok(true)
    }

    fn close_and_release(&mut self, reason: String) -> Result<HostEvent, SessionError> {
        let release_result = self.dispatcher.on_disconnect();
        self.phase = SessionPhase::Closed {
            reason: reason.clone(),
        };
        release_result?;
        Ok(HostEvent::Closed { reason })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use telepane_proto::{ButtonState, DesktopContext, KeyMode, KeyState, MouseButton};

    use super::*;

    struct MockGuard {
        context: DesktopContext,
    }

    impl DesktopContextGuard for MockGuard {
        fn ensure_active_desktop(&mut self) -> Result<DesktopContext, InputError> {
            Ok(self.context)
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Op {
        Move(u32, u32, u32),
        Key(u32, KeyState),
        Text(String),
        ReleaseModifiers,
    }

    struct RecordingInjector {
        ops: Rc<RefCell<Vec<Op>>>,
    }

    impl InputInjector for RecordingInjector {
        fn inject_pointer_move(
            &mut self,
            display_id: u32,
            x: u32,
            y: u32,
        ) -> Result<(), InputError> {
            self.ops.borrow_mut().push(Op::Move(display_id, x, y));
            Ok(())
        }

        fn inject_pointer_button(
            &mut self,
            _button: MouseButton,
            _state: ButtonState,
        ) -> Result<(), InputError> {
            Ok(())
        }

        fn inject_key(
            &mut self,
            code: u32,
            _mode: KeyMode,
            state: KeyState,
        ) -> Result<(), InputError> {
            self.ops.borrow_mut().push(Op::Key(code, state));
            Ok(())
        }

        fn inject_text_sequence(&mut self, text: &str) -> Result<(), InputError> {
            self.ops.borrow_mut().push(Op::Text(text.to_string()));
            Ok(())
        }

        fn release_all_modifiers(&mut self) -> Result<(), InputError> {
            self.ops.borrow_mut().push(Op::ReleaseModifiers);
            Ok(())
        }
    }

    fn make_session() -> (
        HostSession<MockGuard, RecordingInjector>,
        Rc<RefCell<Vec<Op>>>,
    ) {
        let ops = Rc::new(RefCell::new(Vec::new()));
        let guard = MockGuard {
            context: DesktopContext::SecureDesktop,
        };
        let injector = RecordingInjector {
            ops: Rc::clone(&ops),
        };
        let dispatcher = SafeInputDispatcher::new(guard, injector);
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
        let policy = HostPolicy {
            consent_mode: ConsentMode::ManualApproveOnly,
            keepalive_timeout_ms: 5_000,
            allow_clipboard: true,
        };
        let session = HostSession::new(policy, displays, dispatcher, 1_000).unwrap();
        (session, ops)
    }

    fn controller_handshake() -> SessionNegotiation {
        SessionNegotiation {
            protocol_version: PROTOCOL_VERSION,
            role: SessionRole::Controller,
            consent_mode: ConsentMode::ManualApproveOnly,
            displays: Vec::new(),
            supports_clipboard: true,
        }
    }

    #[test]
    fn blocks_input_until_consent_switches_displays_and_releases_keys_on_timeout() {
        let (mut session, ops) = make_session();
        let hello = controller_handshake();
        let reply = session.handle_negotiation(&hello, 1_000).unwrap();
        assert_eq!(reply.role, SessionRole::Host);
        assert_eq!(session.phase(), &SessionPhase::AwaitingConsent);

        // Unauthorized input prior to consent must be rejected.
        let early_msg = ControlMessage::TextSequence {
            text: "blocked".into(),
        };
        let early = session.handle_control_message(&early_msg, 1_050);
        assert_eq!(early, Err(SessionError::ConsentPending));
        assert!(ops.borrow().is_empty());

        session.approve_consent(1_100).unwrap();
        assert_eq!(session.phase(), &SessionPhase::Active);

        // Switch active display and move pointer on display 1.
        let switch_msg = ControlMessage::DisplaySwitch { display_id: 1 };
        let switched = session.handle_control_message(&switch_msg, 1_200).unwrap();
        assert_eq!(switched, HostEvent::ActiveDisplayChanged { display_id: 1 });

        let move_msg = ControlMessage::PointerMove {
            display_id: 1,
            x_norm: 0.5,
            y_norm: 0.5,
        };
        let moved = session.handle_control_message(&move_msg, 1_250).unwrap();
        assert_eq!(moved, HostEvent::InputApplied);

        // Hold modifier key, then trigger keepalive timeout.
        let key_msg = ControlMessage::KeyEvent {
            code: 0x2A,
            mode: KeyMode::ScancodeMap,
            state: KeyState::Down,
            is_modifier: true,
        };
        session.handle_control_message(&key_msg, 1_300).unwrap();
        assert!(session.dispatcher().has_pressed_state());

        assert!(session.check_liveness(6_200).unwrap());
        assert!(!session.check_liveness(6_300).unwrap());
        assert!(!session.dispatcher().has_pressed_state());
        let expected_phase = SessionPhase::Closed {
            reason: "keepalive timeout".into(),
        };
        assert_eq!(session.phase(), &expected_phase);
        assert_eq!(ops.borrow().last(), Some(&Op::ReleaseModifiers));
    }

    #[test]
    fn clipboard_guard_and_frame_pacer_prevent_loops_and_bursts() {
        let (mut session, _) = make_session();
        let hello = controller_handshake();
        session.handle_negotiation(&hello, 0).unwrap();
        session.approve_consent(10).unwrap();

        let clip = ControlMessage::ClipboardText {
            text: "diagnostic-code-42".into(),
        };
        let applied = session.handle_control_message(&clip, 20).unwrap();
        assert_eq!(
            applied,
            HostEvent::ClipboardUpdated("diagnostic-code-42".into())
        );

        // Echoing the exact same text back out must be suppressed.
        assert!(session
            .prepare_local_clipboard("diagnostic-code-42")
            .is_none());

        // Fresh local text is emitted once, and its remote echo is suppressed.
        let outbound = session.prepare_local_clipboard("host-reply-99").unwrap();
        assert_eq!(
            outbound,
            ControlMessage::ClipboardText {
                text: "host-reply-99".into(),
            }
        );
        let echo = session.handle_control_message(&outbound, 30).unwrap();
        assert_eq!(echo, HostEvent::Ignored);

        let mut pacer = FramePacer::new(30, 1_000);
        assert!(pacer.should_emit(0, false));
        assert!(!pacer.should_emit(10, true));
        assert!(pacer.should_emit(35, true));
        assert!(!pacer.should_emit(200, false));
        assert!(pacer.should_emit(1_040, false));
    }
}
