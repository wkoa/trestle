//! Telepane Session: consent-first attended remote assistance host and controller
//! state machines coordinating negotiation, explicit local consent and salted
//! constant-time passcode verification, multi-display switching, clipboard
//! echo-loop suppression, keepalive/consent timeout cleanup, and frame pacing.
//!
//! # Host & Controller Handshake Example
//!
//! ```
//! use telepane_input::{DesktopContextGuard, InputError, InputInjector, SafeInputDispatcher};
//! use telepane_proto::{
//!     ButtonState, ControlMessage, DesktopContext, DisplayDescriptor, KeyMode, KeyState,
//!     MouseButton,
//! };
//! use telepane_session::{
//!     ControllerEvent, ControllerPhase, ControllerPolicy, ControllerSession, HostEvent, HostPolicy,
//!     HostSession, SessionPhase,
//! };
//!
//! struct Guard;
//! impl DesktopContextGuard for Guard {
//!     fn ensure_active_desktop(&mut self) -> Result<DesktopContext, InputError> {
//!         Ok(DesktopContext::UserDesktop)
//!     }
//! }
//! struct Injector;
//! impl InputInjector for Injector {
//!     fn inject_pointer_move(&mut self, _: u32, _: u32, _: u32) -> Result<(), InputError> { Ok(()) }
//!     fn inject_pointer_button(&mut self, _: MouseButton, _: ButtonState) -> Result<(), InputError> { Ok(()) }
//!     fn inject_key(&mut self, _: u32, _: KeyMode, _: KeyState) -> Result<(), InputError> { Ok(()) }
//!     fn inject_text_sequence(&mut self, _: &str) -> Result<(), InputError> { Ok(()) }
//!     fn release_all_modifiers(&mut self) -> Result<(), InputError> { Ok(()) }
//! }
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let displays = vec![DisplayDescriptor::new(0, 1920, 1080, 1.0, true)];
//! let mut host = HostSession::new(
//!     HostPolicy::default(),
//!     displays,
//!     SafeInputDispatcher::new(Guard, Injector),
//!     1_000,
//! )?;
//! let mut controller = ControllerSession::new(ControllerPolicy::default(), 1_000)?;
//!
//! let hello = controller.build_negotiation();
//! let host_reply = host.handle_negotiation(&hello, 1_010)?;
//! controller.handle_host_negotiation(&host_reply, 1_020)?;
//!
//! host.approve_consent(1_050)?;
//! assert_eq!(host.phase(), &SessionPhase::Active);
//! let ev = controller.handle_control_message(&ControlMessage::ConsentApproved, 1_060)?;
//! assert_eq!(ev, ControllerEvent::ConsentApproved);
//! assert_eq!(controller.phase(), &ControllerPhase::Active);
//!
//! let move_msg = controller.prepare_outbound(ControlMessage::PointerMove {
//!     display_id: 0,
//!     x_norm: 0.5,
//!     y_norm: 0.5,
//! })?;
//! assert_eq!(host.handle_control_message(&move_msg, 1_070)?, HostEvent::InputApplied);
//! # Ok(())
//! # }
//! ```

mod controller;
mod passcode;

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use telepane_input::{DesktopContextGuard, InputError, InputInjector, SafeInputDispatcher};
use telepane_proto::{
    ConsentMode, ControlMessage, DisplayDescriptor, SessionNegotiation, SessionRole,
    ValidationError, MAX_CLIPBOARD_BYTES, PROTOCOL_VERSION,
};
use thiserror::Error;

pub use crate::controller::{
    ControllerEvent, ControllerPhase, ControllerPolicy, ControllerSession,
};
pub use crate::passcode::SessionPasscode;

/// Default timeout for unanswered consent prompts (60 seconds).
pub const DEFAULT_CONSENT_TIMEOUT_MS: u64 = 60_000;

/// Default maximum failed passcode verification attempts before lockout.
pub const DEFAULT_MAX_PASSCODE_ATTEMPTS: u32 = 5;

/// Lifecycle phase of an attended Telepane host session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum SessionPhase {
    /// Waiting to receive and validate the controller's [`SessionNegotiation`].
    AwaitingNegotiation,
    /// Negotiation succeeded; waiting for explicit local consent or passcode verification.
    AwaitingConsent,
    /// Consent granted; interactive remote input and clipboard sync are enabled.
    Active,
    /// Session terminated with an immutable close reason.
    Closed {
        /// Human-readable reason describing why the session ended.
        reason: String,
    },
}

/// Host-side policy enforced throughout an attended remote assistance session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostPolicy {
    /// Consent policy required before granting interactive remote control.
    pub consent_mode: ConsentMode,
    /// Maximum silence while [`SessionPhase::Active`] before auto-closing (milliseconds).
    pub keepalive_timeout_ms: u64,
    /// Maximum time a pending consent prompt may stay open before closing (milliseconds).
    pub consent_timeout_ms: u64,
    /// Whether clipboard synchronization is permitted during the session.
    pub allow_clipboard: bool,
    /// Maximum clipboard payload size in bytes accepted or emitted by the host.
    pub max_clipboard_bytes: usize,
    /// Maximum failed passcode attempts permitted under [`ConsentMode::PasswordOrManual`].
    pub max_passcode_attempts: u32,
}

impl Default for HostPolicy {
    fn default() -> Self {
        Self {
            consent_mode: ConsentMode::ManualApproveOnly,
            keepalive_timeout_ms: 15_000,
            consent_timeout_ms: DEFAULT_CONSENT_TIMEOUT_MS,
            allow_clipboard: true,
            max_clipboard_bytes: MAX_CLIPBOARD_BYTES,
            max_passcode_attempts: DEFAULT_MAX_PASSCODE_ATTEMPTS,
        }
    }
}

impl HostPolicy {
    /// Validates timeout, clipboard size, and passcode lockout bounds.
    pub fn validate(&self) -> Result<(), SessionError> {
        if self.keepalive_timeout_ms == 0 {
            return Err(SessionError::InvalidKeepaliveTimeout);
        }
        if self.consent_timeout_ms == 0 {
            return Err(SessionError::InvalidConsentTimeout);
        }
        if self.max_clipboard_bytes == 0 || self.max_clipboard_bytes > MAX_CLIPBOARD_BYTES {
            return Err(SessionError::InvalidPolicy(format!(
                "max_clipboard_bytes ({}) must be in 1..={MAX_CLIPBOARD_BYTES}",
                self.max_clipboard_bytes
            )));
        }
        if self.max_passcode_attempts == 0 {
            return Err(SessionError::InvalidPolicy(
                "max_passcode_attempts must be greater than zero".into(),
            ));
        }
        Ok(())
    }
}

/// Events emitted by [`HostSession`] while processing inbound control messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostEvent {
    /// Input event passed desktop guard checks and was injected on the host.
    InputApplied,
    /// Active host display switched to `display_id`.
    ActiveDisplayChanged {
        /// Newly selected display identifier.
        display_id: u32,
    },
    /// Fresh non-echo clipboard text arrived from the controller.
    ClipboardUpdated(String),
    /// Controller sent a keepalive probe that should be answered with [`ControlMessage::KeepAliveAck`].
    KeepAliveAck {
        /// Timestamp echoed from the controller's keepalive probe.
        timestamp_ms: u64,
    },
    /// Valid message required no host action (for example, suppressed clipboard echo).
    Ignored,
    /// Session transitioned to [`SessionPhase::Closed`] and released held inputs.
    Closed {
        /// Human-readable reason the session closed.
        reason: String,
    },
}

/// Errors produced by [`HostSession`] or [`ControllerSession`] validation,
/// negotiation, passcode verification, or input dispatch.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SessionError {
    /// Host session was constructed with an empty display list.
    #[error("host session requires at least one display")]
    NoDisplays,
    /// Two or more configured host displays shared the same ID.
    #[error("duplicate display id {0}")]
    DuplicateDisplayId(u32),
    /// Configured `keepalive_timeout_ms` was zero.
    #[error("keepalive_timeout_ms must be greater than zero")]
    InvalidKeepaliveTimeout,
    /// Configured `consent_timeout_ms` was zero.
    #[error("consent_timeout_ms must be greater than zero")]
    InvalidConsentTimeout,
    /// Policy parameter violated safety or protocol invariants.
    #[error("invalid session policy: {0}")]
    InvalidPolicy(String),
    /// Peer advertised an unsupported protocol version.
    #[error("unsupported protocol version {got}, expected {expected}")]
    UnsupportedProtocolVersion {
        /// Protocol version required by this peer.
        expected: u16,
        /// Protocol version advertised by the remote peer.
        got: u16,
    },
    /// Peer advertised the wrong [`SessionRole`] for this endpoint.
    #[error("unexpected peer role: expected {expected:?}, got {got:?}")]
    UnexpectedPeerRole {
        /// Role required from the remote peer.
        expected: SessionRole,
        /// Role actually received.
        got: SessionRole,
    },
    /// Operation is invalid in the current session lifecycle state.
    #[error("invalid state transition: {0}")]
    InvalidState(String),
    /// Control message was rejected before explicit consent was granted.
    #[error("control message rejected before explicit local consent was granted")]
    ConsentPending,
    /// Operation attempted against an already-closed session.
    #[error("session is already closed: {0}")]
    SessionClosed(String),
    /// Message targeted a display ID not present in the negotiated display set.
    #[error("unknown display id {0}")]
    UnknownDisplay(u32),
    /// Clipboard text exceeded the configured session byte cap.
    #[error("clipboard payload exceeds maximum allowed size ({size} > {max} bytes)")]
    ClipboardTooLarge {
        /// Actual UTF-8 byte length of the clipboard text.
        size: usize,
        /// Configured maximum clipboard size in bytes.
        max: usize,
    },
    /// Candidate session passcode failed construction rules (e.g., empty).
    #[error("invalid session passcode: {0}")]
    InvalidPasscode(String),
    /// Passcode authentication was attempted under [`ConsentMode::ManualApproveOnly`].
    #[error("passcode authentication is not enabled under ManualApproveOnly consent mode")]
    PasscodeAuthNotAllowed,
    /// Passcode authentication was attempted without a configured [`SessionPasscode`].
    #[error("no session passcode is configured on this host session")]
    PasscodeNotConfigured,
    /// Supplied passcode did not match, with `remaining` attempts left before lockout.
    #[error("invalid session passcode ({remaining} attempt(s) remaining)")]
    InvalidPasscodeAttempt {
        /// Remaining failed attempts allowed before the session locks out and closes.
        remaining: u32,
    },
    /// Passcode attempt limit was exhausted and the session was closed.
    #[error("passcode authentication locked out after maximum failed attempts")]
    PasscodeLockedOut,
    /// Protocol descriptor, negotiation, or control message failed validation.
    #[error("protocol validation failed: {0}")]
    Validation(#[from] ValidationError),
    /// Desktop guard or OS input injector failed.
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
    ///
    /// # Examples
    ///
    /// ```
    /// use telepane_session::FramePacer;
    ///
    /// let mut pacer = FramePacer::new(30, 1_000);
    /// assert!(pacer.should_emit(0, false));
    /// assert!(!pacer.should_emit(10, true));
    /// assert!(pacer.should_emit(35, true));
    /// ```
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

/// Attended remote assistance host session enforcing consent, salted passcode
/// verification, display bounds, clipboard size & echo suppression, monotonic
/// timeouts, and guaranteed stuck-key cleanup on disconnect.
pub struct HostSession<G, I> {
    policy: HostPolicy,
    displays: Vec<DisplayDescriptor>,
    active_display_id: u32,
    phase: SessionPhase,
    dispatcher: SafeInputDispatcher<G, I>,
    clipboard: ClipboardGuard,
    last_activity_ms: u64,
    consent_requested_at_ms: Option<u64>,
    peer_supports_clipboard: bool,
    passcode: Option<SessionPasscode>,
    failed_passcode_attempts: u32,
}

impl<G, I> fmt::Debug for HostSession<G, I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostSession")
            .field("policy", &self.policy)
            .field("active_display_id", &self.active_display_id)
            .field("phase", &self.phase)
            .field("peer_supports_clipboard", &self.peer_supports_clipboard)
            .field("has_passcode", &self.passcode.is_some())
            .field("failed_passcode_attempts", &self.failed_passcode_attempts)
            .finish_non_exhaustive()
    }
}

impl<G, I> HostSession<G, I>
where
    G: DesktopContextGuard,
    I: InputInjector,
{
    /// Creates a new host session in [`SessionPhase::AwaitingNegotiation`].
    ///
    /// Validates `policy` and every [`DisplayDescriptor`] before initializing state.
    pub fn new(
        policy: HostPolicy,
        displays: Vec<DisplayDescriptor>,
        dispatcher: SafeInputDispatcher<G, I>,
        now_ms: u64,
    ) -> Result<Self, SessionError> {
        policy.validate()?;
        if displays.is_empty() {
            return Err(SessionError::NoDisplays);
        }
        let mut seen = BTreeSet::new();
        for display in &displays {
            display.validate()?;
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
            consent_requested_at_ms: None,
            peer_supports_clipboard: false,
            passcode: None,
            failed_passcode_attempts: 0,
        })
    }

    /// Creates a new host session configured with a [`SessionPasscode`] verifier for
    /// [`ConsentMode::PasswordOrManual`].
    ///
    /// Rejects construction with [`SessionError::PasscodeAuthNotAllowed`] if
    /// `policy.consent_mode != ConsentMode::PasswordOrManual`.
    pub fn with_passcode(
        policy: HostPolicy,
        displays: Vec<DisplayDescriptor>,
        dispatcher: SafeInputDispatcher<G, I>,
        passcode: SessionPasscode,
        now_ms: u64,
    ) -> Result<Self, SessionError> {
        if policy.consent_mode != ConsentMode::PasswordOrManual {
            return Err(SessionError::PasscodeAuthNotAllowed);
        }
        let mut session = Self::new(policy, displays, dispatcher, now_ms)?;
        session.passcode = Some(passcode);
        Ok(session)
    }

    /// Returns the current lifecycle phase.
    pub fn phase(&self) -> &SessionPhase {
        &self.phase
    }

    /// Returns the active [`HostPolicy`].
    pub fn policy(&self) -> &HostPolicy {
        &self.policy
    }

    /// Returns all host display descriptors exposed by this session.
    pub fn displays(&self) -> &[DisplayDescriptor] {
        &self.displays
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

    /// Returns the remaining passcode verification attempts before lockout.
    pub fn remaining_passcode_attempts(&self) -> u32 {
        self.policy
            .max_passcode_attempts
            .saturating_sub(self.failed_passcode_attempts)
    }

    /// Validates an incoming controller [`SessionNegotiation`] and returns the host reply.
    pub fn handle_negotiation(
        &mut self,
        peer: &SessionNegotiation,
        now_ms: u64,
    ) -> Result<SessionNegotiation, SessionError> {
        match &self.phase {
            SessionPhase::Closed { reason } => {
                return Err(SessionError::SessionClosed(reason.clone()));
            }
            SessionPhase::AwaitingNegotiation => {}
            SessionPhase::AwaitingConsent | SessionPhase::Active => {
                return Err(SessionError::InvalidState(
                    "negotiation is only permitted before session activation".into(),
                ));
            }
        }
        if peer.protocol_version != PROTOCOL_VERSION {
            return Err(SessionError::UnsupportedProtocolVersion {
                expected: PROTOCOL_VERSION,
                got: peer.protocol_version,
            });
        }
        if peer.role != SessionRole::Controller {
            return Err(SessionError::UnexpectedPeerRole {
                expected: SessionRole::Controller,
                got: peer.role,
            });
        }
        peer.validate()?;

        self.peer_supports_clipboard = self.policy.allow_clipboard && peer.supports_clipboard;
        self.last_activity_ms = self.last_activity_ms.max(now_ms);
        self.consent_requested_at_ms = Some(self.last_activity_ms);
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
        if let SessionPhase::Closed { reason } = &self.phase {
            return Err(SessionError::SessionClosed(reason.clone()));
        }
        if self.phase != SessionPhase::AwaitingConsent {
            return Err(SessionError::InvalidState(
                "cannot approve consent unless awaiting consent".into(),
            ));
        }
        self.last_activity_ms = self.last_activity_ms.max(now_ms);
        self.phase = SessionPhase::Active;
        Ok(())
    }

    /// Rejects a pending session request before any remote input is permitted.
    pub fn reject_consent(&mut self, reason: impl Into<String>) -> Result<(), SessionError> {
        if let SessionPhase::Closed { reason: existing } = &self.phase {
            return Err(SessionError::SessionClosed(existing.clone()));
        }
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

    /// Verifies `candidate` against the configured [`SessionPasscode`] in constant time
    /// and transitions `AwaitingConsent -> Active` on success.
    ///
    /// Requires `policy.consent_mode == ConsentMode::PasswordOrManual` and a configured
    /// [`SessionPasscode`]. Exhausting [`HostPolicy::max_passcode_attempts`] immediately
    /// closes the session and returns [`SessionError::PasscodeLockedOut`].
    pub fn authenticate_passcode(
        &mut self,
        candidate: &str,
        now_ms: u64,
    ) -> Result<(), SessionError> {
        if let SessionPhase::Closed { reason } = &self.phase {
            return Err(SessionError::SessionClosed(reason.clone()));
        }
        if self.phase != SessionPhase::AwaitingConsent {
            return Err(SessionError::InvalidState(
                "cannot authenticate passcode unless awaiting consent".into(),
            ));
        }
        if self.policy.consent_mode != ConsentMode::PasswordOrManual {
            return Err(SessionError::PasscodeAuthNotAllowed);
        }
        if let Some(started) = self.consent_requested_at_ms {
            if now_ms.saturating_sub(started) >= self.policy.consent_timeout_ms {
                let _ = self.close_and_release("consent timeout".into())?;
                return Err(SessionError::SessionClosed("consent timeout".into()));
            }
        }
        let Some(passcode) = &self.passcode else {
            return Err(SessionError::PasscodeNotConfigured);
        };
        if self.failed_passcode_attempts >= self.policy.max_passcode_attempts {
            let _ = self.close_and_release("passcode authentication locked out".into())?;
            return Err(SessionError::PasscodeLockedOut);
        }

        if passcode.verify(candidate) {
            self.last_activity_ms = self.last_activity_ms.max(now_ms);
            self.phase = SessionPhase::Active;
            Ok(())
        } else {
            self.failed_passcode_attempts = self.failed_passcode_attempts.saturating_add(1);
            if self.failed_passcode_attempts >= self.policy.max_passcode_attempts {
                let _ = self.close_and_release("passcode authentication locked out".into())?;
                Err(SessionError::PasscodeLockedOut)
            } else {
                let remaining = self.remaining_passcode_attempts();
                Err(SessionError::InvalidPasscodeAttempt { remaining })
            }
        }
    }

    /// Processes a single inbound [`ControlMessage`] under strict validation, consent,
    /// clipboard size, and display bounds enforcement.
    ///
    /// If the session is already [`SessionPhase::Closed`], returns
    /// `Err(SessionError::SessionClosed(existing_reason))` without overwriting
    /// the original close reason—even when `message` is [`ControlMessage::SessionClose`].
    pub fn handle_control_message(
        &mut self,
        message: &ControlMessage,
        now_ms: u64,
    ) -> Result<HostEvent, SessionError> {
        if let SessionPhase::Closed { reason } = &self.phase {
            return Err(SessionError::SessionClosed(reason.clone()));
        }

        message.validate()?;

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

        self.last_activity_ms = self.last_activity_ms.max(now_ms);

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
                if text.len() > self.policy.max_clipboard_bytes {
                    return Err(SessionError::ClipboardTooLarge {
                        size: text.len(),
                        max: self.policy.max_clipboard_bytes,
                    });
                }
                if self.clipboard.accept_remote(text) {
                    Ok(HostEvent::ClipboardUpdated(text.clone()))
                } else {
                    Ok(HostEvent::Ignored)
                }
            }
            ControlMessage::PointerMove { display_id, .. }
            | ControlMessage::TouchEvent { display_id, .. } => {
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
            | ControlMessage::TextSequence { .. }
            | ControlMessage::SystemAction { .. } => {
                let Some(active) = self.active_display().copied() else {
                    return Err(SessionError::UnknownDisplay(self.active_display_id));
                };
                self.dispatcher.dispatch_control_message(message, &active)?;
                Ok(HostEvent::InputApplied)
            }
            ControlMessage::ConsentApproved
            | ControlMessage::ConsentRejected { .. }
            | ControlMessage::KeepAliveAck { .. } => Ok(HostEvent::Ignored),
            ControlMessage::SessionClose { reason } => self.close_and_release(reason.clone()),
        }
    }

    /// Validates and echo-filters a local clipboard update for transmission to the controller.
    ///
    /// Returns `Err(SessionError::ClipboardTooLarge)` if `text` exceeds
    /// [`HostPolicy::max_clipboard_bytes`].
    pub fn try_prepare_local_clipboard(
        &mut self,
        text: &str,
    ) -> Result<Option<ControlMessage>, SessionError> {
        if self.phase != SessionPhase::Active || !self.peer_supports_clipboard {
            return Ok(None);
        }
        if text.len() > self.policy.max_clipboard_bytes {
            return Err(SessionError::ClipboardTooLarge {
                size: text.len(),
                max: self.policy.max_clipboard_bytes,
            });
        }
        if self.clipboard.prepare_local_outbound(text) {
            Ok(Some(ControlMessage::ClipboardText {
                text: text.to_string(),
            }))
        } else {
            Ok(None)
        }
    }

    /// Checks whether a local clipboard update should be forwarded to the controller without echo.
    ///
    /// Returns `None` if inactive, clipboard sync is disabled, `text` exceeds
    /// [`HostPolicy::max_clipboard_bytes`], or the digest matches the most recent sync.
    pub fn prepare_local_clipboard(&mut self, text: &str) -> Option<ControlMessage> {
        self.try_prepare_local_clipboard(text).ok().flatten()
    }

    /// Revokes an active or pending session immediately and releases all held keys/modifiers.
    ///
    /// If the session is already closed, preserves the original close reason and
    /// returns [`SessionError::SessionClosed`] after attempting cleanup of any
    /// remaining held inputs.
    pub fn revoke(&mut self, reason: impl Into<String>) -> Result<HostEvent, SessionError> {
        if let SessionPhase::Closed { reason: existing } = &self.phase {
            let existing = existing.clone();
            if self.dispatcher.has_pressed_state() {
                self.dispatcher.on_disconnect()?;
            }
            return Err(SessionError::SessionClosed(existing));
        }
        self.close_and_release(reason.into())
    }

    /// Retries releasing any tracked held keys, buttons, or modifiers after a
    /// transient OS injection error during disconnect.
    pub fn release_held_input(&mut self) -> Result<(), SessionError> {
        self.dispatcher.on_disconnect()?;
        Ok(())
    }

    /// Enforces consent and keepalive liveness deadlines at `now_ms`.
    ///
    /// - While [`SessionPhase::AwaitingConsent`], closes unattended consent prompts
    ///   once [`HostPolicy::consent_timeout_ms`] elapses.
    /// - While [`SessionPhase::Active`], closes and releases all held inputs once
    ///   [`HostPolicy::keepalive_timeout_ms`] elapses without peer activity.
    pub fn check_liveness(&mut self, now_ms: u64) -> Result<bool, SessionError> {
        match &self.phase {
            SessionPhase::AwaitingConsent => {
                let start = self
                    .consent_requested_at_ms
                    .unwrap_or(self.last_activity_ms);
                let elapsed = now_ms.saturating_sub(start);
                if elapsed >= self.policy.consent_timeout_ms {
                    let _ = self.close_and_release("consent timeout".into())?;
                    return Ok(false);
                }
                Ok(true)
            }
            SessionPhase::Active => {
                let elapsed = now_ms.saturating_sub(self.last_activity_ms);
                if elapsed >= self.policy.keepalive_timeout_ms {
                    let _ = self.close_and_release("keepalive timeout".into())?;
                    return Ok(false);
                }
                Ok(true)
            }
            SessionPhase::AwaitingNegotiation | SessionPhase::Closed { .. } => Ok(false),
        }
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

    use telepane_proto::{
        ButtonState, DesktopContext, KeyMode, KeyState, MouseButton, SystemActionKind, TouchPhase,
        ValidationError,
    };
    use zeroize::{Zeroize, ZeroizeOnDrop};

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
        Touch(u32, u32, TouchPhase, u32, u32),
        SystemAction(SystemActionKind),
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

        fn inject_touch(
            &mut self,
            display_id: u32,
            pointer_id: u32,
            phase: TouchPhase,
            x: u32,
            y: u32,
            _pressure: f32,
        ) -> Result<(), InputError> {
            self.ops
                .borrow_mut()
                .push(Op::Touch(display_id, pointer_id, phase, x, y));
            Ok(())
        }

        fn inject_system_action(&mut self, action: SystemActionKind) -> Result<(), InputError> {
            self.ops.borrow_mut().push(Op::SystemAction(action));
            Ok(())
        }
    }

    fn sample_displays() -> Vec<DisplayDescriptor> {
        vec![
            DisplayDescriptor::new(0, 1920, 1080, 1.0, true),
            DisplayDescriptor::new(1, 2560, 1440, 1.5, false),
        ]
    }

    fn make_session_with_policy(
        policy: HostPolicy,
    ) -> (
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
        let session = HostSession::new(policy, sample_displays(), dispatcher, 1_000).unwrap();
        (session, ops)
    }

    fn make_session() -> (
        HostSession<MockGuard, RecordingInjector>,
        Rc<RefCell<Vec<Op>>>,
    ) {
        let policy = HostPolicy {
            consent_mode: ConsentMode::ManualApproveOnly,
            keepalive_timeout_ms: 5_000,
            consent_timeout_ms: 10_000,
            allow_clipboard: true,
            max_clipboard_bytes: MAX_CLIPBOARD_BYTES,
            max_passcode_attempts: DEFAULT_MAX_PASSCODE_ATTEMPTS,
        };
        make_session_with_policy(policy)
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

    fn assert_zeroize_traits<T: Zeroize + ZeroizeOnDrop>() {}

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
    fn passcode_verification_supports_salted_constant_time_auth_and_lockout() {
        assert_zeroize_traits::<SessionPasscode>();

        assert!(matches!(
            SessionPasscode::new("   "),
            Err(SessionError::InvalidPasscode(_))
        ));

        let passcode = SessionPasscode::new("842916-ephemeral").unwrap();
        let dbg = format!("{passcode:?}");
        assert!(!dbg.contains("842916-ephemeral"));
        assert!(dbg.contains("<redacted>"));
        assert!(passcode.verify("842916-ephemeral"));
        assert!(!passcode.verify("842916-wrong"));

        // ManualApproveOnly rejects passcode construction and auth.
        let ops = Rc::new(RefCell::new(Vec::new()));
        let manual_dispatcher = SafeInputDispatcher::new(
            MockGuard {
                context: DesktopContext::UserDesktop,
            },
            RecordingInjector {
                ops: Rc::clone(&ops),
            },
        );
        let err = HostSession::with_passcode(
            HostPolicy::default(),
            sample_displays(),
            manual_dispatcher,
            SessionPasscode::new("secret-a").unwrap(),
            1_000,
        )
        .unwrap_err();
        assert_eq!(err, SessionError::PasscodeAuthNotAllowed);

        // PasswordOrManual succeeds after non-exhausting failures.
        let pw_policy = HostPolicy {
            consent_mode: ConsentMode::PasswordOrManual,
            max_passcode_attempts: 3,
            ..HostPolicy::default()
        };
        let mut session = HostSession::with_passcode(
            pw_policy.clone(),
            sample_displays(),
            SafeInputDispatcher::new(
                MockGuard {
                    context: DesktopContext::UserDesktop,
                },
                RecordingInjector {
                    ops: Rc::clone(&ops),
                },
            ),
            SessionPasscode::new("correct-horse-demo").unwrap(),
            1_000,
        )
        .unwrap();
        session
            .handle_negotiation(&controller_handshake(), 1_000)
            .unwrap();

        assert_eq!(
            session.authenticate_passcode("wrong-1", 1_050),
            Err(SessionError::InvalidPasscodeAttempt { remaining: 2 })
        );
        assert_eq!(session.remaining_passcode_attempts(), 2);
        assert_eq!(session.phase(), &SessionPhase::AwaitingConsent);

        session
            .authenticate_passcode("correct-horse-demo", 1_100)
            .unwrap();
        assert_eq!(session.phase(), &SessionPhase::Active);

        // Exhausting attempts locks out and closes the session.
        let mut lockout_session = HostSession::with_passcode(
            pw_policy,
            sample_displays(),
            SafeInputDispatcher::new(
                MockGuard {
                    context: DesktopContext::UserDesktop,
                },
                RecordingInjector { ops },
            ),
            SessionPasscode::new("correct-horse-demo").unwrap(),
            1_000,
        )
        .unwrap();
        lockout_session
            .handle_negotiation(&controller_handshake(), 1_000)
            .unwrap();

        assert_eq!(
            lockout_session.authenticate_passcode("bad-1", 1_010),
            Err(SessionError::InvalidPasscodeAttempt { remaining: 2 })
        );
        assert_eq!(
            lockout_session.authenticate_passcode("bad-2", 1_020),
            Err(SessionError::InvalidPasscodeAttempt { remaining: 1 })
        );
        assert_eq!(
            lockout_session.authenticate_passcode("bad-3", 1_030),
            Err(SessionError::PasscodeLockedOut)
        );
        assert_eq!(
            lockout_session.phase(),
            &SessionPhase::Closed {
                reason: "passcode authentication locked out".into()
            }
        );
        // Subsequent right passcode cannot reopen a locked-out session.
        assert!(matches!(
            lockout_session.authenticate_passcode("correct-horse-demo", 1_040),
            Err(SessionError::SessionClosed(_))
        ));
    }

    #[test]
    fn host_validates_policy_displays_messages_and_preserves_close_reason() {
        let make_disp = || {
            SafeInputDispatcher::new(
                MockGuard {
                    context: DesktopContext::UserDesktop,
                },
                RecordingInjector {
                    ops: Rc::new(RefCell::new(Vec::new())),
                },
            )
        };

        // Zero consent timeout rejected.
        let bad_consent_timeout = HostPolicy {
            consent_timeout_ms: 0,
            ..HostPolicy::default()
        };
        assert_eq!(
            HostSession::new(bad_consent_timeout, sample_displays(), make_disp(), 0).unwrap_err(),
            SessionError::InvalidConsentTimeout
        );

        // Zero clipboard limit rejected.
        let bad_clip = HostPolicy {
            max_clipboard_bytes: 0,
            ..HostPolicy::default()
        };
        assert!(matches!(
            HostSession::new(bad_clip, sample_displays(), make_disp(), 0),
            Err(SessionError::InvalidPolicy(_))
        ));

        // Invalid DisplayDescriptor rejected during construction.
        let bad_displays = vec![DisplayDescriptor::new(0, 0, 1080, 1.0, true)];
        assert!(matches!(
            HostSession::new(HostPolicy::default(), bad_displays, make_disp(), 0),
            Err(SessionError::Validation(
                ValidationError::InvalidDisplayDimensions { .. }
            ))
        ));

        // Invalid incoming ControlMessage rejected before dispatch.
        let (mut session, ops) = make_session();
        session
            .handle_negotiation(&controller_handshake(), 1_000)
            .unwrap();
        session.approve_consent(1_050).unwrap();

        let nan_move = ControlMessage::PointerMove {
            display_id: 0,
            x_norm: f64::NAN,
            y_norm: 0.5,
        };
        assert!(matches!(
            session.handle_control_message(&nan_move, 1_100),
            Err(SessionError::Validation(ValidationError::NonFiniteFloat {
                field: "x_norm"
            }))
        ));
        assert!(ops.borrow().is_empty());

        // SessionClose arriving after already closed must NOT overwrite original reason.
        session.revoke("operator revoked session").unwrap();
        let late_close = ControlMessage::SessionClose {
            reason: "attacker spoofed reason".into(),
        };
        assert_eq!(
            session.handle_control_message(&late_close, 1_200),
            Err(SessionError::SessionClosed(
                "operator revoked session".into()
            ))
        );
        assert_eq!(
            session.phase(),
            &SessionPhase::Closed {
                reason: "operator revoked session".into()
            }
        );
    }

    #[test]
    fn consent_timeout_and_monotonic_clock_jitter_protection() {
        // Unattended AwaitingConsent prompt closes after consent_timeout_ms.
        let (mut pending, _) = make_session();
        pending
            .handle_negotiation(&controller_handshake(), 1_000)
            .unwrap();
        assert!(pending.check_liveness(10_999).unwrap());
        assert_eq!(pending.phase(), &SessionPhase::AwaitingConsent);
        assert!(!pending.check_liveness(11_000).unwrap());
        assert_eq!(
            pending.phase(),
            &SessionPhase::Closed {
                reason: "consent timeout".into()
            }
        );

        // Clock jitter backward during Active must not pull last_activity_ms backward.
        let (mut active, _) = make_session();
        active
            .handle_negotiation(&controller_handshake(), 1_000)
            .unwrap();
        active.approve_consent(5_000).unwrap();
        // Jittered backward timestamp (2_000 < 5_000) must leave last_activity_ms at 5_000.
        active
            .handle_control_message(&ControlMessage::KeepAlive { timestamp_ms: 1 }, 2_000)
            .unwrap();
        // keepalive_timeout_ms is 5_000 -> at 9_999 elapsed from 5_000 is 4_999 (still alive!).
        assert!(active.check_liveness(9_999).unwrap());
        // At 10_000 elapsed from 5_000 is 5_000 (timed out!).
        assert!(!active.check_liveness(10_000).unwrap());
    }

    #[test]
    fn clipboard_size_caps_and_echo_guard_enforced_both_directions() {
        let policy = HostPolicy {
            max_clipboard_bytes: 16,
            ..HostPolicy::default()
        };
        let (mut session, _) = make_session_with_policy(policy);
        session
            .handle_negotiation(&controller_handshake(), 1_000)
            .unwrap();
        session.approve_consent(1_010).unwrap();

        // Oversized inbound clipboard rejected.
        let too_big_in = ControlMessage::ClipboardText {
            text: "a".repeat(17),
        };
        assert_eq!(
            session.handle_control_message(&too_big_in, 1_020),
            Err(SessionError::ClipboardTooLarge { size: 17, max: 16 })
        );

        // Oversized outbound clipboard rejected via both helpers.
        let big_local = "b".repeat(17);
        assert_eq!(
            session.try_prepare_local_clipboard(&big_local),
            Err(SessionError::ClipboardTooLarge { size: 17, max: 16 })
        );
        assert!(session.prepare_local_clipboard(&big_local).is_none());

        // Normal bidirectional clipboard sync still suppresses echoes.
        let clip = ControlMessage::ClipboardText {
            text: "diag-code-42".into(),
        };
        let applied = session.handle_control_message(&clip, 1_030).unwrap();
        assert_eq!(applied, HostEvent::ClipboardUpdated("diag-code-42".into()));
        assert!(session.prepare_local_clipboard("diag-code-42").is_none());

        let outbound = session.prepare_local_clipboard("host-reply-99").unwrap();
        assert_eq!(
            outbound,
            ControlMessage::ClipboardText {
                text: "host-reply-99".into(),
            }
        );
        let echo = session.handle_control_message(&outbound, 1_040).unwrap();
        assert_eq!(echo, HostEvent::Ignored);

        let mut pacer = FramePacer::new(30, 1_000);
        assert!(pacer.should_emit(0, false));
        assert!(!pacer.should_emit(10, true));
        assert!(pacer.should_emit(35, true));
        assert!(!pacer.should_emit(200, false));
        assert!(pacer.should_emit(1_040, false));
    }

    #[test]
    fn controller_session_lifecycle_bounds_keepalive_and_rejection() {
        let controller_policy = ControllerPolicy {
            preferred_consent_mode: ConsentMode::ManualApproveOnly,
            keepalive_interval_ms: 2_000,
            keepalive_timeout_ms: 5_000,
            consent_timeout_ms: 8_000,
            allow_clipboard: true,
            max_clipboard_bytes: 32,
        };
        let mut controller = ControllerSession::new(controller_policy, 1_000).unwrap();
        let (mut host, _) = make_session();

        // Handshake exchange.
        let hello = controller.build_negotiation();
        let host_reply = host.handle_negotiation(&hello, 1_010).unwrap();
        controller
            .handle_host_negotiation(&host_reply, 1_020)
            .unwrap();
        assert_eq!(controller.phase(), &ControllerPhase::AwaitingConsent);
        assert_eq!(controller.displays().len(), 2);
        assert_eq!(controller.active_display().map(|d| d.id), Some(0));

        // Controller cannot send input prior to ConsentApproved.
        let pre_consent_err = controller
            .prepare_outbound(ControlMessage::TextSequence {
                text: "early".into(),
            })
            .unwrap_err();
        assert_eq!(pre_consent_err, SessionError::ConsentPending);

        // Host approves consent; controller activates on ConsentApproved.
        host.approve_consent(1_050).unwrap();
        let approved = controller
            .handle_control_message(&ControlMessage::ConsentApproved, 1_060)
            .unwrap();
        assert_eq!(approved, ControllerEvent::ConsentApproved);
        assert_eq!(controller.phase(), &ControllerPhase::Active);

        // Outbound bounds enforced: unknown display, non-finite coords, oversized clipboard, host-only msg.
        assert_eq!(
            controller.switch_display(99),
            Err(SessionError::UnknownDisplay(99))
        );
        assert!(matches!(
            controller.prepare_outbound(ControlMessage::PointerMove {
                display_id: 0,
                x_norm: f64::INFINITY,
                y_norm: 0.5,
            }),
            Err(SessionError::Validation(ValidationError::NonFiniteFloat {
                field: "x_norm"
            }))
        ));
        assert_eq!(
            controller.try_prepare_local_clipboard(&"z".repeat(33)),
            Err(SessionError::ClipboardTooLarge { size: 33, max: 32 })
        );
        assert!(matches!(
            controller.prepare_outbound(ControlMessage::ConsentApproved),
            Err(SessionError::InvalidState(_))
        ));

        // Display switch updates active display.
        let switch = controller.switch_display(1).unwrap();
        assert_eq!(switch, ControlMessage::DisplaySwitch { display_id: 1 });
        assert_eq!(controller.active_display().map(|d| d.id), Some(1));

        // KeepAlive probe generation and KeepAliveAck liveness refresh.
        assert!(controller.poll_keepalive(3_059).is_none());
        let ping = controller.poll_keepalive(3_060).unwrap();
        assert_eq!(
            ping,
            ControlMessage::KeepAlive {
                timestamp_ms: 3_060
            }
        );
        let host_ev = host.handle_control_message(&ping, 3_070).unwrap();
        assert_eq!(
            host_ev,
            HostEvent::KeepAliveAck {
                timestamp_ms: 3_060
            }
        );
        let ack_msg = ControlMessage::KeepAliveAck {
            timestamp_ms: 3_060,
        };
        let ctrl_ev = controller.handle_control_message(&ack_msg, 3_080).unwrap();
        assert_eq!(
            ctrl_ev,
            ControllerEvent::KeepAliveAck {
                timestamp_ms: 3_060
            }
        );

        // Liveness survives up to 3_080 + 4_999, times out at 3_080 + 5_000.
        assert!(controller.check_liveness(8_079).unwrap());
        assert!(!controller.check_liveness(8_080).unwrap());
        assert_eq!(
            controller.phase(),
            &ControllerPhase::Closed {
                reason: "keepalive timeout".into()
            }
        );

        // Late SessionClose does not overwrite original timeout reason.
        assert_eq!(
            controller.handle_control_message(
                &ControlMessage::SessionClose {
                    reason: "late".into()
                },
                8_100
            ),
            Err(SessionError::SessionClosed("keepalive timeout".into()))
        );

        // Verify ConsentRejected path on a fresh controller session.
        let mut rejected_ctrl = ControllerSession::new(ControllerPolicy::default(), 1_000).unwrap();
        rejected_ctrl
            .handle_host_negotiation(&host_reply, 1_010)
            .unwrap();
        let rej_ev = rejected_ctrl
            .handle_control_message(
                &ControlMessage::ConsentRejected {
                    reason: "operator busy".into(),
                },
                1_050,
            )
            .unwrap();
        assert_eq!(
            rej_ev,
            ControllerEvent::ConsentRejected {
                reason: "operator busy".into()
            }
        );
        assert_eq!(
            rejected_ctrl.phase(),
            &ControllerPhase::Closed {
                reason: "operator busy".into()
            }
        );
    }

    #[test]
    fn android_touch_events_pre_consent_rejection_system_actions_and_disconnect_cancel() {
        let (mut host, ops) = make_session();
        let mut controller = ControllerSession::new(ControllerPolicy::default(), 1_000).unwrap();

        let hello = controller.build_negotiation();
        let reply = host.handle_negotiation(&hello, 1_010).unwrap();
        controller.handle_host_negotiation(&reply, 1_020).unwrap();

        // Pre-consent rejection for both touch events and system actions on controller & host.
        assert_eq!(
            controller.build_touch_event(0, TouchPhase::Down, 0.5, 0.5, 0.8),
            Err(SessionError::ConsentPending)
        );
        assert_eq!(
            controller.build_system_action(SystemActionKind::Home),
            Err(SessionError::ConsentPending)
        );
        let early_touch = ControlMessage::TouchEvent {
            display_id: 0,
            pointer_id: 0,
            phase: TouchPhase::Down,
            x_norm: 0.5,
            y_norm: 0.5,
            pressure: 0.7,
        };
        assert_eq!(
            host.handle_control_message(&early_touch, 1_030),
            Err(SessionError::ConsentPending)
        );
        let early_action = ControlMessage::SystemAction {
            action: SystemActionKind::Back,
        };
        assert_eq!(
            host.handle_control_message(&early_action, 1_040),
            Err(SessionError::ConsentPending)
        );
        assert!(ops.borrow().is_empty());

        // Approve consent and activate both peers.
        host.approve_consent(1_050).unwrap();
        controller
            .handle_control_message(&ControlMessage::ConsentApproved, 1_060)
            .unwrap();

        // Invalid touch pressure rejected by ControllerSession builder.
        assert!(matches!(
            controller.build_touch_event(0, TouchPhase::Down, 0.5, 0.5, 1.5),
            Err(SessionError::Validation(
                ValidationError::InvalidPressure { .. }
            ))
        ));

        // Unknown display rejected by HostSession.
        let unknown_display_touch = ControlMessage::TouchEvent {
            display_id: 42,
            pointer_id: 0,
            phase: TouchPhase::Down,
            x_norm: 0.5,
            y_norm: 0.5,
            pressure: 0.5,
        };
        assert_eq!(
            host.handle_control_message(&unknown_display_touch, 1_070),
            Err(SessionError::UnknownDisplay(42))
        );

        // Switch active display to display 1 and build/dispatch multi-touch events.
        let switch = controller.switch_display(1).unwrap();
        assert_eq!(
            host.handle_control_message(&switch, 1_080).unwrap(),
            HostEvent::ActiveDisplayChanged { display_id: 1 }
        );

        let touch_down = controller
            .build_touch_event(7, TouchPhase::Down, 0.5, 0.5, 0.85)
            .unwrap();
        assert_eq!(
            host.handle_control_message(&touch_down, 1_090).unwrap(),
            HostEvent::InputApplied
        );
        assert_eq!(host.dispatcher().active_touch_count(), 1);
        assert!(host.dispatcher().has_pressed_state());

        let touch_move = controller
            .build_touch_event(7, TouchPhase::Move, 0.75, 0.25, 0.9)
            .unwrap();
        assert_eq!(
            host.handle_control_message(&touch_move, 1_100).unwrap(),
            HostEvent::InputApplied
        );

        // Android system actions: Home, Back, Recents, VolumeUp.
        for (idx, action) in [
            SystemActionKind::Home,
            SystemActionKind::Back,
            SystemActionKind::Recents,
            SystemActionKind::VolumeUp,
        ]
        .into_iter()
        .enumerate()
        {
            let msg = controller.build_system_action(action).unwrap();
            let ts = 1_110 + u64::try_from(idx).unwrap() * 10;
            assert_eq!(
                host.handle_control_message(&msg, ts).unwrap(),
                HostEvent::InputApplied
            );
        }

        // Revoking the session while pointer 7 is still down must emit TouchPhase::Cancel.
        let closed = host.revoke("panel operator disconnected").unwrap();
        assert_eq!(
            closed,
            HostEvent::Closed {
                reason: "panel operator disconnected".into()
            }
        );
        assert_eq!(host.dispatcher().active_touch_count(), 0);
        assert!(!host.dispatcher().has_pressed_state());

        let recorded = ops.borrow().clone();
        assert!(recorded.contains(&Op::SystemAction(SystemActionKind::Home)));
        assert!(recorded.contains(&Op::SystemAction(SystemActionKind::Back)));
        assert!(recorded.contains(&Op::SystemAction(SystemActionKind::Recents)));
        assert!(recorded.contains(&Op::SystemAction(SystemActionKind::VolumeUp)));
        assert!(matches!(
            recorded.last(),
            Some(Op::Touch(1, 7, TouchPhase::Cancel, _, _))
        ));
    }
}
