use serde::{Deserialize, Serialize};
use telepane_proto::{
    ConsentMode, ControlMessage, DisplayDescriptor, SessionNegotiation, SessionRole,
    SystemActionKind, TouchPhase, MAX_CLIPBOARD_BYTES, PROTOCOL_VERSION,
};

use crate::{ClipboardGuard, SessionError, DEFAULT_CONSENT_TIMEOUT_MS};

/// Lifecycle phase of an attended Telepane controller session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum ControllerPhase {
    /// Waiting to receive and validate the host's [`SessionNegotiation`].
    AwaitingHostNegotiation,
    /// Host negotiation succeeded; waiting for explicit consent approval.
    AwaitingConsent,
    /// Host granted consent; interactive remote control is active.
    Active,
    /// Session terminated with an immutable close reason.
    Closed {
        /// Human-readable reason describing why the session ended.
        reason: String,
    },
}

/// Controller-side policy enforced throughout an attended remote assistance session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerPolicy {
    /// Preferred consent policy advertised during negotiation.
    pub preferred_consent_mode: ConsentMode,
    /// Interval between outbound [`ControlMessage::KeepAlive`] probes (milliseconds).
    pub keepalive_interval_ms: u64,
    /// Maximum silence from the host while active before closing (milliseconds).
    pub keepalive_timeout_ms: u64,
    /// Maximum time to wait for host consent before timing out (milliseconds).
    pub consent_timeout_ms: u64,
    /// Whether this controller offers bidirectional clipboard synchronization.
    pub allow_clipboard: bool,
    /// Maximum clipboard payload size in bytes accepted or emitted by this controller.
    pub max_clipboard_bytes: usize,
}

impl Default for ControllerPolicy {
    fn default() -> Self {
        Self {
            preferred_consent_mode: ConsentMode::ManualApproveOnly,
            keepalive_interval_ms: 5_000,
            keepalive_timeout_ms: 15_000,
            consent_timeout_ms: DEFAULT_CONSENT_TIMEOUT_MS,
            allow_clipboard: true,
            max_clipboard_bytes: MAX_CLIPBOARD_BYTES,
        }
    }
}

impl ControllerPolicy {
    /// Validates keepalive interval/timeout, consent timeout, and clipboard bounds.
    pub fn validate(&self) -> Result<(), SessionError> {
        if self.keepalive_interval_ms == 0 {
            return Err(SessionError::InvalidPolicy(
                "keepalive_interval_ms must be greater than zero".into(),
            ));
        }
        if self.keepalive_timeout_ms == 0 {
            return Err(SessionError::InvalidKeepaliveTimeout);
        }
        if self.keepalive_interval_ms > self.keepalive_timeout_ms {
            return Err(SessionError::InvalidPolicy(format!(
                "keepalive_interval_ms ({}) must not exceed keepalive_timeout_ms ({})",
                self.keepalive_interval_ms, self.keepalive_timeout_ms
            )));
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
        Ok(())
    }
}

/// Events emitted by [`ControllerSession`] while processing inbound host messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControllerEvent {
    /// Host confirmed consent and activated interactive control.
    ConsentApproved,
    /// Host rejected the session request before activation.
    ConsentRejected {
        /// Human-readable reason provided by the host.
        reason: String,
    },
    /// Fresh non-echo clipboard text arrived from the host.
    ClipboardUpdated(String),
    /// Host acknowledged a keepalive probe with its echoed timestamp.
    KeepAliveAck {
        /// Echoed millisecond timestamp.
        timestamp_ms: u64,
    },
    /// Valid message that required no controller-side action.
    Ignored,
    /// Session closed with a human-readable reason.
    Closed {
        /// Reason the session closed.
        reason: String,
    },
}

/// Attended remote assistance controller state machine symmetric to [`crate::HostSession`].
///
/// Tracks `AwaitingHostNegotiation -> AwaitingConsent -> Active -> Closed`,
/// validates host negotiation and displays, tracks the active display, guards
/// against clipboard echo loops, drives keepalive probe generation and ack
/// liveness, and enforces [`ControlMessage::validate`] before any outbound send.
///
/// # Examples
///
/// ```
/// use telepane_proto::{
///     ConsentMode, ControlMessage, DisplayDescriptor, SessionNegotiation, SessionRole,
///     PROTOCOL_VERSION,
/// };
/// use telepane_session::{ControllerEvent, ControllerPhase, ControllerPolicy, ControllerSession};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut controller = ControllerSession::new(ControllerPolicy::default(), 1_000)?;
/// let hello = controller.build_negotiation();
/// assert_eq!(hello.role, SessionRole::Controller);
///
/// let host_reply = SessionNegotiation {
///     protocol_version: PROTOCOL_VERSION,
///     role: SessionRole::Host,
///     consent_mode: ConsentMode::ManualApproveOnly,
///     displays: vec![DisplayDescriptor::new(0, 1920, 1080, 1.0, true)],
///     supports_clipboard: true,
/// };
/// controller.handle_host_negotiation(&host_reply, 1_010)?;
/// assert_eq!(controller.phase(), &ControllerPhase::AwaitingConsent);
///
/// let ev = controller.handle_control_message(&ControlMessage::ConsentApproved, 1_050)?;
/// assert_eq!(ev, ControllerEvent::ConsentApproved);
/// assert_eq!(controller.phase(), &ControllerPhase::Active);
///
/// let move_msg = controller.prepare_outbound(ControlMessage::PointerMove {
///     display_id: 0,
///     x_norm: 0.5,
///     y_norm: 0.5,
/// })?;
/// assert!(matches!(move_msg, ControlMessage::PointerMove { .. }));
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct ControllerSession {
    policy: ControllerPolicy,
    phase: ControllerPhase,
    host_consent_mode: Option<ConsentMode>,
    displays: Vec<DisplayDescriptor>,
    active_display_id: Option<u32>,
    clipboard: ClipboardGuard,
    clipboard_enabled: bool,
    last_host_activity_ms: u64,
    consent_requested_at_ms: Option<u64>,
    last_keepalive_sent_ms: Option<u64>,
    pending_keepalive_ts: Option<u64>,
}

impl ControllerSession {
    /// Creates a new controller session in [`ControllerPhase::AwaitingHostNegotiation`].
    pub fn new(policy: ControllerPolicy, now_ms: u64) -> Result<Self, SessionError> {
        policy.validate()?;
        Ok(Self {
            policy,
            phase: ControllerPhase::AwaitingHostNegotiation,
            host_consent_mode: None,
            displays: Vec::new(),
            active_display_id: None,
            clipboard: ClipboardGuard::new(),
            clipboard_enabled: false,
            last_host_activity_ms: now_ms,
            consent_requested_at_ms: None,
            last_keepalive_sent_ms: None,
            pending_keepalive_ts: None,
        })
    }

    /// Returns the current controller lifecycle phase.
    pub fn phase(&self) -> &ControllerPhase {
        &self.phase
    }

    /// Returns the active [`ControllerPolicy`].
    pub fn policy(&self) -> &ControllerPolicy {
        &self.policy
    }

    /// Returns the host displays advertised during negotiation.
    pub fn displays(&self) -> &[DisplayDescriptor] {
        &self.displays
    }

    /// Returns the currently selected host display descriptor, if negotiated.
    pub fn active_display(&self) -> Option<&DisplayDescriptor> {
        let active_id = self.active_display_id?;
        self.displays.iter().find(|d| d.id == active_id)
    }

    /// Returns the host's negotiated [`ConsentMode`], once negotiation completes.
    pub fn negotiated_consent_mode(&self) -> Option<ConsentMode> {
        self.host_consent_mode
    }

    /// Returns `true` if bidirectional clipboard sync was negotiated by both peers.
    pub fn clipboard_enabled(&self) -> bool {
        self.clipboard_enabled
    }

    /// Builds the controller's initial [`SessionNegotiation`] handshake message.
    pub fn build_negotiation(&self) -> SessionNegotiation {
        SessionNegotiation {
            protocol_version: PROTOCOL_VERSION,
            role: SessionRole::Controller,
            consent_mode: self.policy.preferred_consent_mode,
            displays: Vec::new(),
            supports_clipboard: self.policy.allow_clipboard,
        }
    }

    /// Validates the host's [`SessionNegotiation`] reply and transitions to
    /// [`ControllerPhase::AwaitingConsent`].
    pub fn handle_host_negotiation(
        &mut self,
        host: &SessionNegotiation,
        now_ms: u64,
    ) -> Result<(), SessionError> {
        match &self.phase {
            ControllerPhase::Closed { reason } => {
                return Err(SessionError::SessionClosed(reason.clone()));
            }
            ControllerPhase::AwaitingHostNegotiation => {}
            ControllerPhase::AwaitingConsent | ControllerPhase::Active => {
                return Err(SessionError::InvalidState(
                    "host negotiation already completed".into(),
                ));
            }
        }
        if host.protocol_version != PROTOCOL_VERSION {
            return Err(SessionError::UnsupportedProtocolVersion {
                expected: PROTOCOL_VERSION,
                got: host.protocol_version,
            });
        }
        if host.role != SessionRole::Host {
            return Err(SessionError::UnexpectedPeerRole {
                expected: SessionRole::Host,
                got: host.role,
            });
        }
        host.validate()?;

        let active_id = host
            .displays
            .iter()
            .find(|d| d.is_primary)
            .map_or(host.displays[0].id, |d| d.id);

        self.displays = host.displays.clone();
        self.active_display_id = Some(active_id);
        self.host_consent_mode = Some(host.consent_mode);
        self.clipboard_enabled = self.policy.allow_clipboard && host.supports_clipboard;
        self.last_host_activity_ms = self.last_host_activity_ms.max(now_ms);
        self.consent_requested_at_ms = Some(self.last_host_activity_ms);
        self.phase = ControllerPhase::AwaitingConsent;
        Ok(())
    }

    /// Processes an inbound host [`ControlMessage`] after semantic validation.
    ///
    /// Preserves the original close reason if the session is already closed.
    pub fn handle_control_message(
        &mut self,
        message: &ControlMessage,
        now_ms: u64,
    ) -> Result<ControllerEvent, SessionError> {
        if let ControllerPhase::Closed { reason } = &self.phase {
            return Err(SessionError::SessionClosed(reason.clone()));
        }
        message.validate()?;

        if let ControlMessage::SessionClose { reason } = message {
            self.phase = ControllerPhase::Closed {
                reason: reason.clone(),
            };
            return Ok(ControllerEvent::Closed {
                reason: reason.clone(),
            });
        }

        match &self.phase {
            ControllerPhase::AwaitingHostNegotiation => {
                return Err(SessionError::InvalidState(
                    "session has not completed host negotiation".into(),
                ));
            }
            ControllerPhase::AwaitingConsent => {
                return match message {
                    ControlMessage::ConsentApproved => {
                        self.last_host_activity_ms = self.last_host_activity_ms.max(now_ms);
                        self.phase = ControllerPhase::Active;
                        Ok(ControllerEvent::ConsentApproved)
                    }
                    ControlMessage::ConsentRejected { reason } => {
                        self.phase = ControllerPhase::Closed {
                            reason: reason.clone(),
                        };
                        Ok(ControllerEvent::ConsentRejected {
                            reason: reason.clone(),
                        })
                    }
                    _ => Err(SessionError::ConsentPending),
                };
            }
            ControllerPhase::Closed { reason } => {
                return Err(SessionError::SessionClosed(reason.clone()));
            }
            ControllerPhase::Active => {}
        }

        self.last_host_activity_ms = self.last_host_activity_ms.max(now_ms);

        match message {
            ControlMessage::KeepAliveAck { timestamp_ms } => {
                if self.pending_keepalive_ts == Some(*timestamp_ms) {
                    self.pending_keepalive_ts = None;
                }
                Ok(ControllerEvent::KeepAliveAck {
                    timestamp_ms: *timestamp_ms,
                })
            }
            ControlMessage::ClipboardText { text } => {
                if !self.clipboard_enabled {
                    return Ok(ControllerEvent::Ignored);
                }
                if text.len() > self.policy.max_clipboard_bytes {
                    return Err(SessionError::ClipboardTooLarge {
                        size: text.len(),
                        max: self.policy.max_clipboard_bytes,
                    });
                }
                if self.clipboard.accept_remote(text) {
                    Ok(ControllerEvent::ClipboardUpdated(text.clone()))
                } else {
                    Ok(ControllerEvent::Ignored)
                }
            }
            ControlMessage::ConsentApproved
            | ControlMessage::ConsentRejected { .. }
            | ControlMessage::KeepAlive { .. }
            | ControlMessage::PointerMove { .. }
            | ControlMessage::PointerButton { .. }
            | ControlMessage::PointerScroll { .. }
            | ControlMessage::KeyEvent { .. }
            | ControlMessage::TextSequence { .. }
            | ControlMessage::TouchEvent { .. }
            | ControlMessage::SystemAction { .. }
            | ControlMessage::DisplaySwitch { .. } => Ok(ControllerEvent::Ignored),
            ControlMessage::SessionClose { reason } => {
                self.phase = ControllerPhase::Closed {
                    reason: reason.clone(),
                };
                Ok(ControllerEvent::Closed {
                    reason: reason.clone(),
                })
            }
        }
    }

    /// Validates an outbound [`ControlMessage`] against protocol bounds, current
    /// session phase, negotiated displays, and clipboard policy prior to sending.
    pub fn prepare_outbound(
        &mut self,
        message: ControlMessage,
    ) -> Result<ControlMessage, SessionError> {
        if let ControllerPhase::Closed { reason } = &self.phase {
            return Err(SessionError::SessionClosed(reason.clone()));
        }
        message.validate()?;

        if let ControlMessage::SessionClose { ref reason } = message {
            self.phase = ControllerPhase::Closed {
                reason: reason.clone(),
            };
            return Ok(message);
        }

        match &self.phase {
            ControllerPhase::AwaitingHostNegotiation => {
                return Err(SessionError::InvalidState(
                    "cannot send control messages before host negotiation".into(),
                ));
            }
            ControllerPhase::AwaitingConsent => return Err(SessionError::ConsentPending),
            ControllerPhase::Closed { reason } => {
                return Err(SessionError::SessionClosed(reason.clone()));
            }
            ControllerPhase::Active => {}
        }

        match &message {
            ControlMessage::DisplaySwitch { display_id } => {
                if !self.displays.iter().any(|d| d.id == *display_id) {
                    return Err(SessionError::UnknownDisplay(*display_id));
                }
                self.active_display_id = Some(*display_id);
            }
            ControlMessage::PointerMove { display_id, .. }
            | ControlMessage::TouchEvent { display_id, .. } => {
                if !self.displays.iter().any(|d| d.id == *display_id) {
                    return Err(SessionError::UnknownDisplay(*display_id));
                }
            }
            ControlMessage::ClipboardText { text } => {
                if !self.clipboard_enabled {
                    return Err(SessionError::InvalidState(
                        "clipboard synchronization is disabled for this session".into(),
                    ));
                }
                if text.len() > self.policy.max_clipboard_bytes {
                    return Err(SessionError::ClipboardTooLarge {
                        size: text.len(),
                        max: self.policy.max_clipboard_bytes,
                    });
                }
            }
            ControlMessage::ConsentApproved
            | ControlMessage::ConsentRejected { .. }
            | ControlMessage::KeepAliveAck { .. } => {
                return Err(SessionError::InvalidState(
                    "controller cannot emit host-only signaling messages".into(),
                ));
            }
            ControlMessage::PointerButton { .. }
            | ControlMessage::PointerScroll { .. }
            | ControlMessage::KeyEvent { .. }
            | ControlMessage::TextSequence { .. }
            | ControlMessage::SystemAction { .. }
            | ControlMessage::KeepAlive { .. }
            | ControlMessage::SessionClose { .. } => {}
        }

        Ok(message)
    }

    fn ensure_active_phase(&self) -> Result<(), SessionError> {
        match &self.phase {
            ControllerPhase::AwaitingHostNegotiation => Err(SessionError::InvalidState(
                "cannot build control messages before host negotiation".into(),
            )),
            ControllerPhase::AwaitingConsent => Err(SessionError::ConsentPending),
            ControllerPhase::Closed { reason } => Err(SessionError::SessionClosed(reason.clone())),
            ControllerPhase::Active => Ok(()),
        }
    }

    /// Builds and validates a [`ControlMessage::TouchEvent`] targeting the currently
    /// active negotiated display.
    ///
    /// Requires [`ControllerPhase::Active`] and enforces [`ControlMessage::validate`].
    pub fn build_touch_event(
        &self,
        pointer_id: u32,
        phase: TouchPhase,
        x_norm: f64,
        y_norm: f64,
        pressure: f32,
    ) -> Result<ControlMessage, SessionError> {
        self.ensure_active_phase()?;
        let Some(display_id) = self.active_display_id else {
            return Err(SessionError::InvalidState(
                "no active display negotiated for touch event".into(),
            ));
        };
        let message = ControlMessage::TouchEvent {
            display_id,
            pointer_id,
            phase,
            x_norm,
            y_norm,
            pressure,
        };
        message.validate()?;
        Ok(message)
    }

    /// Builds and validates a [`ControlMessage::SystemAction`] for touch-first / Android hosts.
    ///
    /// Requires [`ControllerPhase::Active`] and enforces [`ControlMessage::validate`].
    pub fn build_system_action(
        &self,
        action: SystemActionKind,
    ) -> Result<ControlMessage, SessionError> {
        self.ensure_active_phase()?;
        let message = ControlMessage::SystemAction { action };
        message.validate()?;
        Ok(message)
    }

    /// Switches the controller's active target display and returns the validated wire message.
    pub fn switch_display(&mut self, display_id: u32) -> Result<ControlMessage, SessionError> {
        self.prepare_outbound(ControlMessage::DisplaySwitch { display_id })
    }

    /// Validates and echo-filters a local clipboard update for transmission to the host.
    ///
    /// Returns `Err(SessionError::ClipboardTooLarge)` if `text` exceeds
    /// [`ControllerPolicy::max_clipboard_bytes`].
    pub fn try_prepare_local_clipboard(
        &mut self,
        text: &str,
    ) -> Result<Option<ControlMessage>, SessionError> {
        if self.phase != ControllerPhase::Active || !self.clipboard_enabled {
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

    /// Checks whether a local clipboard update should be sent to the host without echo.
    ///
    /// Returns `None` if inactive, clipboard sync is disabled, `text` exceeds
    /// [`ControllerPolicy::max_clipboard_bytes`], or the digest matches the last synced value.
    pub fn prepare_local_clipboard(&mut self, text: &str) -> Option<ControlMessage> {
        self.try_prepare_local_clipboard(text).ok().flatten()
    }

    /// Emits a [`ControlMessage::KeepAlive`] probe if [`ControllerPolicy::keepalive_interval_ms`]
    /// has elapsed while [`ControllerPhase::Active`].
    pub fn poll_keepalive(&mut self, now_ms: u64) -> Option<ControlMessage> {
        if self.phase != ControllerPhase::Active {
            return None;
        }
        let baseline = self
            .last_keepalive_sent_ms
            .unwrap_or(self.last_host_activity_ms);
        if now_ms.saturating_sub(baseline) >= self.policy.keepalive_interval_ms {
            self.last_keepalive_sent_ms = Some(now_ms);
            self.pending_keepalive_ts = Some(now_ms);
            return Some(ControlMessage::KeepAlive {
                timestamp_ms: now_ms,
            });
        }
        None
    }

    /// Enforces consent and keepalive liveness deadlines at `now_ms`.
    ///
    /// Returns `Ok(true)` while healthy in `AwaitingConsent` or `Active`, and
    /// transitions to [`ControllerPhase::Closed`] returning `Ok(false)` on expiry.
    pub fn check_liveness(&mut self, now_ms: u64) -> Result<bool, SessionError> {
        match &self.phase {
            ControllerPhase::AwaitingConsent => {
                let start = self
                    .consent_requested_at_ms
                    .unwrap_or(self.last_host_activity_ms);
                if now_ms.saturating_sub(start) >= self.policy.consent_timeout_ms {
                    self.phase = ControllerPhase::Closed {
                        reason: "consent timeout".into(),
                    };
                    return Ok(false);
                }
                Ok(true)
            }
            ControllerPhase::Active => {
                if now_ms.saturating_sub(self.last_host_activity_ms)
                    >= self.policy.keepalive_timeout_ms
                {
                    self.phase = ControllerPhase::Closed {
                        reason: "keepalive timeout".into(),
                    };
                    return Ok(false);
                }
                Ok(true)
            }
            ControllerPhase::AwaitingHostNegotiation | ControllerPhase::Closed { .. } => Ok(false),
        }
    }

    /// Closes the controller session cleanly and returns the validated [`ControlMessage::SessionClose`].
    pub fn close(&mut self, reason: impl Into<String>) -> Result<ControlMessage, SessionError> {
        self.prepare_outbound(ControlMessage::SessionClose {
            reason: reason.into(),
        })
    }
}
