//! Telepane Proto: wire-level session negotiation, input/control message types,
//! semantic validation, and a bounded length-prefixed framing codec for remote
//! assistance channels.
//!
//! # Framing & Validation Example
//!
//! ```
//! use telepane_proto::{
//!     decode_frame, encode_frame, ConsentMode, ControlMessage, DisplayDescriptor,
//!     SessionNegotiation, SessionRole, PROTOCOL_VERSION,
//! };
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let offer = SessionNegotiation {
//!     protocol_version: PROTOCOL_VERSION,
//!     role: SessionRole::Host,
//!     consent_mode: ConsentMode::ManualApproveOnly,
//!     displays: vec![DisplayDescriptor {
//!         id: 0,
//!         width: 1920,
//!         height: 1080,
//!         scale_factor: 1.0,
//!         is_primary: true,
//!     }],
//!     supports_clipboard: true,
//! };
//! offer.validate()?;
//!
//! let wire = encode_frame(&offer)?;
//! let decoded: SessionNegotiation = decode_frame(&wire)?;
//! decoded.validate()?;
//! assert_eq!(decoded, offer);
//!
//! let ack = ControlMessage::KeepAliveAck { timestamp_ms: 42 };
//! ack.validate()?;
//! let ack_wire = encode_frame(&ack)?;
//! let ack_decoded: ControlMessage = decode_frame(&ack_wire)?;
//! assert_eq!(ack_decoded, ack);
//! # Ok(())
//! # }
//! ```

use std::collections::BTreeSet;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Current Telepane control protocol version.
pub const PROTOCOL_VERSION: u16 = 1;

/// Length of the big-endian frame payload size header in bytes.
pub const FRAME_HEADER_LEN: usize = 4;

/// Maximum serialized payload size accepted by the framing codec (64 KiB).
pub const MAX_FRAME_BYTES: usize = 64 * 1024;

/// Maximum total wire size of a single encoded frame (header + payload).
pub const MAX_WIRE_FRAME_BYTES: usize = FRAME_HEADER_LEN + MAX_FRAME_BYTES;

/// Maximum supported DPI scale factor for a [`DisplayDescriptor`].
pub const MAX_DISPLAY_SCALE_FACTOR: f32 = 16.0;

/// Maximum UTF-8 byte length permitted for [`ControlMessage::TextSequence`].
pub const MAX_TEXT_BYTES: usize = 4096;

/// Maximum UTF-8 byte length permitted for [`ControlMessage::ClipboardText`].
pub const MAX_CLIPBOARD_BYTES: usize = 32 * 1024;

/// Maximum UTF-8 byte length permitted for close or rejection reason strings.
pub const MAX_REASON_BYTES: usize = 512;

/// Errors returned when validating Telepane protocol structures against safety bounds.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ValidationError {
    /// Display reported zero width or height.
    #[error("display {id} has invalid dimensions {width}x{height} (must be non-zero)")]
    InvalidDisplayDimensions {
        /// Identifier of the invalid display.
        id: u32,
        /// Reported display width in pixels.
        width: u32,
        /// Reported display height in pixels.
        height: u32,
    },
    /// Display reported a non-finite, non-positive, or excessively large DPI scale factor.
    #[error(
        "display {id} has invalid scale factor {value} (must be finite and in (0.0, {MAX_DISPLAY_SCALE_FACTOR}])"
    )]
    InvalidScaleFactor {
        /// Identifier of the invalid display.
        id: u32,
        /// String representation of the rejected scale factor.
        value: String,
    },
    /// Handshake reported `protocol_version == 0`.
    #[error("protocol_version must be non-zero")]
    InvalidProtocolVersion,
    /// Two or more displays in a negotiation shared the same `id`.
    #[error("duplicate display id {0}")]
    DuplicateDisplayId(u32),
    /// Host negotiation advertised zero displays.
    #[error("host negotiation must advertise at least one display")]
    EmptyHostDisplays,
    /// Floating-point coordinate or scroll delta was NaN or infinite.
    #[error("non-finite floating-point value in `{field}`")]
    NonFiniteFloat {
        /// Name of the invalid field.
        field: &'static str,
    },
    /// String payload exceeded its protocol-defined byte limit.
    #[error("`{field}` exceeds maximum length ({size} > {max} bytes)")]
    PayloadTooLong {
        /// Name of the oversized field.
        field: &'static str,
        /// Actual length in UTF-8 bytes.
        size: usize,
        /// Maximum allowed length in UTF-8 bytes.
        max: usize,
    },
    /// Required human-readable string field was empty or whitespace-only.
    #[error("`{field}` must not be empty or whitespace-only")]
    EmptyField {
        /// Name of the empty field.
        field: &'static str,
    },
}

/// Peer role negotiated during session establishment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionRole {
    /// Initiates remote input and views the shared display stream.
    Controller,
    /// Shares one or more local displays and accepts authorized input.
    Host,
}

/// Consent policy required before a host grants interactive control.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsentMode {
    /// Every session requires an explicit local confirmation click.
    ManualApproveOnly,
    /// Accepts either a pre-shared session secret or manual local confirmation.
    PasswordOrManual,
}

/// Geometry and DPI metadata for a single host display surface.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DisplayDescriptor {
    /// Stable display identifier unique within a session.
    pub id: u32,
    /// Display width in physical pixels (must be non-zero).
    pub width: u32,
    /// Display height in physical pixels (must be non-zero).
    pub height: u32,
    /// DPI scaling factor (must be finite and within `(0.0, 16.0]`).
    pub scale_factor: f32,
    /// Whether this surface is the host's primary display.
    pub is_primary: bool,
}

impl DisplayDescriptor {
    /// Validates display dimensions and DPI scale factor against protocol bounds.
    ///
    /// # Examples
    ///
    /// ```
    /// use telepane_proto::DisplayDescriptor;
    ///
    /// let valid = DisplayDescriptor {
    ///     id: 0,
    ///     width: 1920,
    ///     height: 1080,
    ///     scale_factor: 1.5,
    ///     is_primary: true,
    /// };
    /// assert!(valid.validate().is_ok());
    ///
    /// let zero_width = DisplayDescriptor { width: 0, ..valid };
    /// assert!(zero_width.validate().is_err());
    /// ```
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.width == 0 || self.height == 0 {
            return Err(ValidationError::InvalidDisplayDimensions {
                id: self.id,
                width: self.width,
                height: self.height,
            });
        }
        if !self.scale_factor.is_finite()
            || self.scale_factor <= 0.0
            || self.scale_factor > MAX_DISPLAY_SCALE_FACTOR
        {
            return Err(ValidationError::InvalidScaleFactor {
                id: self.id,
                value: format!("{}", self.scale_factor),
            });
        }
        Ok(())
    }
}

/// Initial handshake payload exchanged over the control channel.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionNegotiation {
    /// Control protocol version spoken by the sender (must be non-zero).
    pub protocol_version: u16,
    /// Role played by the sender ([`SessionRole::Host`] or [`SessionRole::Controller`]).
    pub role: SessionRole,
    /// Consent policy requested or enforced for the session.
    pub consent_mode: ConsentMode,
    /// Host display surfaces advertised by the sender (must be non-empty for hosts).
    pub displays: Vec<DisplayDescriptor>,
    /// Whether the sender supports bidirectional clipboard synchronization.
    pub supports_clipboard: bool,
}

impl SessionNegotiation {
    /// Validates protocol version, host display presence, display uniqueness, and geometry.
    ///
    /// # Examples
    ///
    /// ```
    /// use telepane_proto::{
    ///     ConsentMode, DisplayDescriptor, SessionNegotiation, SessionRole, PROTOCOL_VERSION,
    /// };
    ///
    /// let controller_hello = SessionNegotiation {
    ///     protocol_version: PROTOCOL_VERSION,
    ///     role: SessionRole::Controller,
    ///     consent_mode: ConsentMode::ManualApproveOnly,
    ///     displays: Vec::new(),
    ///     supports_clipboard: true,
    /// };
    /// assert!(controller_hello.validate().is_ok());
    ///
    /// let bad_host = SessionNegotiation {
    ///     role: SessionRole::Host,
    ///     ..controller_hello
    /// };
    /// assert!(bad_host.validate().is_err());
    /// ```
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.protocol_version == 0 {
            return Err(ValidationError::InvalidProtocolVersion);
        }
        if self.role == SessionRole::Host && self.displays.is_empty() {
            return Err(ValidationError::EmptyHostDisplays);
        }
        let mut seen = BTreeSet::new();
        for display in &self.displays {
            display.validate()?;
            if !seen.insert(display.id) {
                return Err(ValidationError::DuplicateDisplayId(display.id));
            }
        }
        Ok(())
    }
}

/// Strategy used to interpret keyboard events across host layouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyMode {
    /// Physical hardware scancode mapping (layout-independent).
    ScancodeMap,
    /// Logical key translation against the active host keyboard layout.
    LayoutTranslate,
}

/// Operating system desktop context currently hosting input focus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopContext {
    /// Standard interactive user desktop session.
    UserDesktop,
    /// Elevated or isolated system desktop (such as lock or consent prompts).
    SecureDesktop,
}

/// Pointer button identifier for mouse input events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MouseButton {
    /// Primary mouse button.
    Left,
    /// Secondary (context) mouse button.
    Right,
    /// Middle (wheel click) mouse button.
    Middle,
    /// Auxiliary browser-back mouse button.
    Back,
    /// Auxiliary browser-forward mouse button.
    Forward,
}

/// Transition state for pointer button events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ButtonState {
    /// Button transitioned to pressed.
    Pressed,
    /// Button transitioned to released.
    Released,
}

/// Transition state for keyboard events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyState {
    /// Key transitioned to pressed.
    Down,
    /// Key transitioned to released.
    Up,
}

/// Control messages exchanged over a framed Telepane DataChannel.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlMessage {
    /// Moves the pointer to normalized coordinates on `display_id`.
    PointerMove {
        /// Target display identifier.
        display_id: u32,
        /// Normalized horizontal coordinate (typically `[0.0, 1.0]`; must be finite).
        x_norm: f64,
        /// Normalized vertical coordinate (typically `[0.0, 1.0]`; must be finite).
        y_norm: f64,
    },
    /// Presses or releases a pointer button.
    PointerButton {
        /// Pointer button identifier.
        button: MouseButton,
        /// Pressed or released transition state.
        state: ButtonState,
    },
    /// Emits a relative scroll wheel delta.
    PointerScroll {
        /// Horizontal scroll delta (must be finite).
        delta_x: f32,
        /// Vertical scroll delta (must be finite).
        delta_y: f32,
    },
    /// Emits a single key press or release event.
    KeyEvent {
        /// Scancode or virtual key code interpreted according to `mode`.
        code: u32,
        /// Keyboard translation mode.
        mode: KeyMode,
        /// Key down or up transition.
        state: KeyState,
        /// Hint indicating whether this key acts as a modifier (Ctrl, Shift, Alt, Meta).
        is_modifier: bool,
    },
    /// Injects a Unicode text sequence capped at [`MAX_TEXT_BYTES`].
    TextSequence {
        /// UTF-8 text to inject on the active host desktop.
        text: String,
    },
    /// Synchronizes clipboard text capped at [`MAX_CLIPBOARD_BYTES`].
    ClipboardText {
        /// UTF-8 clipboard text payload.
        text: String,
    },
    /// Switches the active host display surface.
    DisplaySwitch {
        /// Target display identifier advertised during negotiation.
        display_id: u32,
    },
    /// Terminates the session with a required non-empty reason capped at [`MAX_REASON_BYTES`].
    SessionClose {
        /// Human-readable reason explaining why the session closed.
        reason: String,
    },
    /// Liveness probe carrying the sender's monotonic millisecond timestamp.
    KeepAlive {
        /// Sender timestamp in milliseconds.
        timestamp_ms: u64,
    },
    /// Host signal confirming explicit consent was granted and input is now active.
    ConsentApproved,
    /// Host signal rejecting a pending session request before activation.
    ConsentRejected {
        /// Human-readable reason explaining why consent was rejected.
        reason: String,
    },
    /// Liveness acknowledgement echoing the peer's [`ControlMessage::KeepAlive`] timestamp.
    KeepAliveAck {
        /// Echoed timestamp in milliseconds.
        timestamp_ms: u64,
    },
}

impl ControlMessage {
    /// Validates numeric finiteness, payload byte limits, and required reason strings.
    ///
    /// # Examples
    ///
    /// ```
    /// use telepane_proto::{ControlMessage, ValidationError};
    ///
    /// let ok = ControlMessage::PointerMove {
    ///     display_id: 0,
    ///     x_norm: 0.5,
    ///     y_norm: 0.5,
    /// };
    /// assert!(ok.validate().is_ok());
    ///
    /// let bad_close = ControlMessage::SessionClose {
    ///     reason: "   ".to_string(),
    /// };
    /// assert_eq!(
    ///     bad_close.validate(),
    ///     Err(ValidationError::EmptyField { field: "reason" })
    /// );
    /// ```
    pub fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::PointerMove { x_norm, y_norm, .. } => {
                if !x_norm.is_finite() {
                    return Err(ValidationError::NonFiniteFloat { field: "x_norm" });
                }
                if !y_norm.is_finite() {
                    return Err(ValidationError::NonFiniteFloat { field: "y_norm" });
                }
                Ok(())
            }
            Self::PointerScroll { delta_x, delta_y } => {
                if !delta_x.is_finite() {
                    return Err(ValidationError::NonFiniteFloat { field: "delta_x" });
                }
                if !delta_y.is_finite() {
                    return Err(ValidationError::NonFiniteFloat { field: "delta_y" });
                }
                Ok(())
            }
            Self::TextSequence { text } => {
                if text.len() > MAX_TEXT_BYTES {
                    return Err(ValidationError::PayloadTooLong {
                        field: "text",
                        size: text.len(),
                        max: MAX_TEXT_BYTES,
                    });
                }
                Ok(())
            }
            Self::ClipboardText { text } => {
                if text.len() > MAX_CLIPBOARD_BYTES {
                    return Err(ValidationError::PayloadTooLong {
                        field: "text",
                        size: text.len(),
                        max: MAX_CLIPBOARD_BYTES,
                    });
                }
                Ok(())
            }
            Self::SessionClose { reason } | Self::ConsentRejected { reason } => {
                if reason.trim().is_empty() {
                    return Err(ValidationError::EmptyField { field: "reason" });
                }
                if reason.len() > MAX_REASON_BYTES {
                    return Err(ValidationError::PayloadTooLong {
                        field: "reason",
                        size: reason.len(),
                        max: MAX_REASON_BYTES,
                    });
                }
                Ok(())
            }
            Self::PointerButton { .. }
            | Self::KeyEvent { .. }
            | Self::DisplaySwitch { .. }
            | Self::KeepAlive { .. }
            | Self::ConsentApproved
            | Self::KeepAliveAck { .. } => Ok(()),
        }
    }
}

/// Errors returned by [`encode_frame`], [`decode_frame`], and [`decode_frame_prefix`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CodecError {
    /// Serialized or declared payload length exceeds [`MAX_FRAME_BYTES`].
    #[error("frame payload size {size} exceeds maximum {max} bytes")]
    FrameTooLarge {
        /// Actual or declared payload size in bytes.
        size: usize,
        /// Maximum permitted payload size in bytes.
        max: usize,
    },
    /// Buffer did not contain a full 4-byte frame length prefix.
    #[error("truncated frame header: expected 4 bytes, got {got}")]
    TruncatedHeader {
        /// Number of header bytes available.
        got: usize,
    },
    /// Buffer ended before the declared payload length was fully available.
    #[error("truncated frame payload: expected {expected} bytes, got {got}")]
    TruncatedPayload {
        /// Declared payload length in bytes.
        expected: usize,
        /// Available payload bytes following the header.
        got: usize,
    },
    /// Frame declared or encoded a zero-byte payload.
    #[error("empty frame payload is not allowed")]
    EmptyFrame,
    /// Extra bytes remained after decoding a single frame via [`decode_frame`].
    #[error("trailing bytes after decoded frame: {remaining} byte(s)")]
    TrailingBytes {
        /// Count of unconsumed trailing bytes.
        remaining: usize,
    },
    /// JSON serialization failed.
    #[error("frame serialization failed: {0}")]
    Serialization(String),
    /// JSON deserialization failed.
    #[error("frame deserialization failed: {0}")]
    Deserialization(String),
}

/// Encodes a serializable message into a 4-byte big-endian length-prefixed JSON frame.
///
/// Rejects payloads larger than [`MAX_FRAME_BYTES`].
pub fn encode_frame<T: Serialize>(message: &T) -> Result<Vec<u8>, CodecError> {
    let payload = match serde_json::to_vec(message) {
        Ok(bytes) => bytes,
        Err(err) => return Err(CodecError::Serialization(err.to_string())),
    };
    if payload.is_empty() {
        return Err(CodecError::EmptyFrame);
    }
    if payload.len() > MAX_FRAME_BYTES {
        return Err(CodecError::FrameTooLarge {
            size: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let len_u32 = match u32::try_from(payload.len()) {
        Ok(len) => len,
        Err(_) => {
            return Err(CodecError::FrameTooLarge {
                size: payload.len(),
                max: MAX_FRAME_BYTES,
            });
        }
    };

    let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    frame.extend_from_slice(&len_u32.to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Decodes the first length-prefixed frame from `buf`, returning `(message, bytes_consumed)`.
///
/// Enforces [`MAX_FRAME_BYTES`] before attempting JSON deserialization.
pub fn decode_frame_prefix<T: DeserializeOwned>(buf: &[u8]) -> Result<(T, usize), CodecError> {
    if buf.len() < FRAME_HEADER_LEN {
        return Err(CodecError::TruncatedHeader { got: buf.len() });
    }
    let mut header = [0_u8; FRAME_HEADER_LEN];
    header.copy_from_slice(&buf[..FRAME_HEADER_LEN]);
    let raw_len = u32::from_be_bytes(header);
    let payload_len = match usize::try_from(raw_len) {
        Ok(len) => len,
        Err(_) => {
            return Err(CodecError::FrameTooLarge {
                size: usize::MAX,
                max: MAX_FRAME_BYTES,
            });
        }
    };
    if payload_len == 0 {
        return Err(CodecError::EmptyFrame);
    }
    if payload_len > MAX_FRAME_BYTES {
        return Err(CodecError::FrameTooLarge {
            size: payload_len,
            max: MAX_FRAME_BYTES,
        });
    }
    let available = buf.len() - FRAME_HEADER_LEN;
    if available < payload_len {
        return Err(CodecError::TruncatedPayload {
            expected: payload_len,
            got: available,
        });
    }
    let total_len = FRAME_HEADER_LEN + payload_len;
    let payload = &buf[FRAME_HEADER_LEN..total_len];
    let message = match serde_json::from_slice(payload) {
        Ok(msg) => msg,
        Err(err) => return Err(CodecError::Deserialization(err.to_string())),
    };
    Ok((message, total_len))
}

/// Decodes a single length-prefixed frame, rejecting trailing or truncated bytes.
pub fn decode_frame<T: DeserializeOwned>(frame: &[u8]) -> Result<T, CodecError> {
    let (message, consumed) = decode_frame_prefix(frame)?;
    if consumed != frame.len() {
        return Err(CodecError::TrailingBytes {
            remaining: frame.len() - consumed,
        });
    }
    Ok(message)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn valid_display(id: u32) -> DisplayDescriptor {
        DisplayDescriptor {
            id,
            width: 1920,
            height: 1080,
            scale_factor: 1.0,
            is_primary: id == 0,
        }
    }

    #[test]
    fn negotiation_round_trip() {
        let negotiation = SessionNegotiation {
            protocol_version: PROTOCOL_VERSION,
            role: SessionRole::Host,
            consent_mode: ConsentMode::ManualApproveOnly,
            displays: vec![
                valid_display(0),
                DisplayDescriptor {
                    id: 1,
                    width: 2560,
                    height: 1440,
                    scale_factor: 1.5,
                    is_primary: false,
                },
            ],
            supports_clipboard: true,
        };
        negotiation.validate().unwrap();

        let encoded = encode_frame(&negotiation).unwrap();
        let decoded: SessionNegotiation = decode_frame(&encoded).unwrap();
        decoded.validate().unwrap();
        assert_eq!(decoded, negotiation);
    }

    #[test]
    fn control_messages_round_trip_all_variants() {
        let messages = [
            ControlMessage::PointerMove {
                display_id: 0,
                x_norm: 0.25,
                y_norm: 0.75,
            },
            ControlMessage::PointerButton {
                button: MouseButton::Left,
                state: ButtonState::Pressed,
            },
            ControlMessage::PointerScroll {
                delta_x: 0.0,
                delta_y: -120.0,
            },
            ControlMessage::KeyEvent {
                code: 0x1E,
                mode: KeyMode::ScancodeMap,
                state: KeyState::Down,
                is_modifier: false,
            },
            ControlMessage::KeyEvent {
                code: 0x2A,
                mode: KeyMode::LayoutTranslate,
                state: KeyState::Up,
                is_modifier: true,
            },
            ControlMessage::TextSequence {
                text: "hello telepane".into(),
            },
            ControlMessage::ClipboardText {
                text: "example.com".into(),
            },
            ControlMessage::DisplaySwitch { display_id: 1 },
            ControlMessage::SessionClose {
                reason: "user ended session".into(),
            },
            ControlMessage::KeepAlive {
                timestamp_ms: 123_456_789,
            },
            ControlMessage::ConsentApproved,
            ControlMessage::ConsentRejected {
                reason: "operator declined request".into(),
            },
            ControlMessage::KeepAliveAck {
                timestamp_ms: 123_456_789,
            },
        ];

        for msg in &messages {
            msg.validate().unwrap();
            let wire = encode_frame(msg).unwrap();
            let decoded: ControlMessage = decode_frame(&wire).unwrap();
            decoded.validate().unwrap();
            assert_eq!(&decoded, msg);
        }

        // Verify expected wire tags for the signaling variants.
        let approved_json = serde_json::to_string(&ControlMessage::ConsentApproved).unwrap();
        assert_eq!(approved_json, r#"{"type":"consent_approved"}"#);

        let rejected_json = serde_json::to_string(&ControlMessage::ConsentRejected {
            reason: "busy".into(),
        })
        .unwrap();
        assert_eq!(
            rejected_json,
            r#"{"type":"consent_rejected","reason":"busy"}"#
        );

        let ack_json =
            serde_json::to_string(&ControlMessage::KeepAliveAck { timestamp_ms: 77 }).unwrap();
        assert_eq!(ack_json, r#"{"type":"keep_alive_ack","timestamp_ms":77}"#);

        let ctx_wire = encode_frame(&DesktopContext::SecureDesktop).unwrap();
        let ctx: DesktopContext = decode_frame(&ctx_wire).unwrap();
        assert_eq!(ctx, DesktopContext::SecureDesktop);
    }

    #[test]
    fn display_descriptor_validation_rejects_bad_geometry_and_scale() {
        let base = valid_display(0);
        assert!(base.validate().is_ok());

        let max_scale = DisplayDescriptor {
            scale_factor: MAX_DISPLAY_SCALE_FACTOR,
            ..base
        };
        assert!(max_scale.validate().is_ok());

        let zero_w = DisplayDescriptor { width: 0, ..base };
        assert_eq!(
            zero_w.validate(),
            Err(ValidationError::InvalidDisplayDimensions {
                id: 0,
                width: 0,
                height: 1080,
            })
        );

        let zero_h = DisplayDescriptor { height: 0, ..base };
        assert_eq!(
            zero_h.validate(),
            Err(ValidationError::InvalidDisplayDimensions {
                id: 0,
                width: 1920,
                height: 0,
            })
        );

        for bad_scale in [
            0.0_f32,
            -1.0,
            16.01,
            f32::NAN,
            f32::INFINITY,
            f32::NEG_INFINITY,
        ] {
            let bad = DisplayDescriptor {
                scale_factor: bad_scale,
                ..base
            };
            assert!(matches!(
                bad.validate(),
                Err(ValidationError::InvalidScaleFactor { id: 0, .. })
            ));
        }
    }

    #[test]
    fn session_negotiation_validation_enforces_version_role_and_displays() {
        let controller = SessionNegotiation {
            protocol_version: PROTOCOL_VERSION,
            role: SessionRole::Controller,
            consent_mode: ConsentMode::ManualApproveOnly,
            displays: Vec::new(),
            supports_clipboard: true,
        };
        assert!(controller.validate().is_ok());

        let zero_ver = SessionNegotiation {
            protocol_version: 0,
            ..controller.clone()
        };
        assert_eq!(
            zero_ver.validate(),
            Err(ValidationError::InvalidProtocolVersion)
        );

        let empty_host = SessionNegotiation {
            role: SessionRole::Host,
            ..controller.clone()
        };
        assert_eq!(
            empty_host.validate(),
            Err(ValidationError::EmptyHostDisplays)
        );

        let dup_displays = SessionNegotiation {
            role: SessionRole::Host,
            displays: vec![valid_display(3), valid_display(3)],
            ..controller.clone()
        };
        assert_eq!(
            dup_displays.validate(),
            Err(ValidationError::DuplicateDisplayId(3))
        );

        let bad_display = SessionNegotiation {
            role: SessionRole::Host,
            displays: vec![DisplayDescriptor {
                width: 0,
                ..valid_display(1)
            }],
            ..controller
        };
        assert!(matches!(
            bad_display.validate(),
            Err(ValidationError::InvalidDisplayDimensions { id: 1, .. })
        ));
    }

    #[test]
    fn control_message_validation_rejects_non_finite_oversized_and_empty_reasons() {
        let bad_x = ControlMessage::PointerMove {
            display_id: 0,
            x_norm: f64::NAN,
            y_norm: 0.5,
        };
        assert_eq!(
            bad_x.validate(),
            Err(ValidationError::NonFiniteFloat { field: "x_norm" })
        );

        let bad_y = ControlMessage::PointerMove {
            display_id: 0,
            x_norm: 0.5,
            y_norm: f64::INFINITY,
        };
        assert_eq!(
            bad_y.validate(),
            Err(ValidationError::NonFiniteFloat { field: "y_norm" })
        );

        let bad_dx = ControlMessage::PointerScroll {
            delta_x: f32::NEG_INFINITY,
            delta_y: 1.0,
        };
        assert_eq!(
            bad_dx.validate(),
            Err(ValidationError::NonFiniteFloat { field: "delta_x" })
        );

        let bad_dy = ControlMessage::PointerScroll {
            delta_x: 0.0,
            delta_y: f32::NAN,
        };
        assert_eq!(
            bad_dy.validate(),
            Err(ValidationError::NonFiniteFloat { field: "delta_y" })
        );

        // Text sequence limit: exact boundary allowed, +1 rejected.
        let ok_text = ControlMessage::TextSequence {
            text: "x".repeat(MAX_TEXT_BYTES),
        };
        assert!(ok_text.validate().is_ok());

        let big_text = ControlMessage::TextSequence {
            text: "x".repeat(MAX_TEXT_BYTES + 1),
        };
        assert_eq!(
            big_text.validate(),
            Err(ValidationError::PayloadTooLong {
                field: "text",
                size: MAX_TEXT_BYTES + 1,
                max: MAX_TEXT_BYTES,
            })
        );

        // Clipboard limit: exact boundary allowed, +1 rejected.
        let ok_clip = ControlMessage::ClipboardText {
            text: "c".repeat(MAX_CLIPBOARD_BYTES),
        };
        assert!(ok_clip.validate().is_ok());

        let big_clip = ControlMessage::ClipboardText {
            text: "c".repeat(MAX_CLIPBOARD_BYTES + 1),
        };
        assert_eq!(
            big_clip.validate(),
            Err(ValidationError::PayloadTooLong {
                field: "text",
                size: MAX_CLIPBOARD_BYTES + 1,
                max: MAX_CLIPBOARD_BYTES,
            })
        );

        // SessionClose and ConsentRejected require non-empty reasons <= MAX_REASON_BYTES.
        for empty in ["", "   ", "\t\n"] {
            let close = ControlMessage::SessionClose {
                reason: empty.into(),
            };
            assert_eq!(
                close.validate(),
                Err(ValidationError::EmptyField { field: "reason" })
            );

            let reject = ControlMessage::ConsentRejected {
                reason: empty.into(),
            };
            assert_eq!(
                reject.validate(),
                Err(ValidationError::EmptyField { field: "reason" })
            );
        }

        let ok_reason = ControlMessage::SessionClose {
            reason: "r".repeat(MAX_REASON_BYTES),
        };
        assert!(ok_reason.validate().is_ok());

        let long_close = ControlMessage::SessionClose {
            reason: "r".repeat(MAX_REASON_BYTES + 1),
        };
        assert_eq!(
            long_close.validate(),
            Err(ValidationError::PayloadTooLong {
                field: "reason",
                size: MAX_REASON_BYTES + 1,
                max: MAX_REASON_BYTES,
            })
        );

        let long_reject = ControlMessage::ConsentRejected {
            reason: "r".repeat(MAX_REASON_BYTES + 1),
        };
        assert_eq!(
            long_reject.validate(),
            Err(ValidationError::PayloadTooLong {
                field: "reason",
                size: MAX_REASON_BYTES + 1,
                max: MAX_REASON_BYTES,
            })
        );
    }

    #[test]
    fn rejects_oversized_frame_on_encode_and_decode() {
        let huge = ControlMessage::TextSequence {
            text: "a".repeat(MAX_FRAME_BYTES + 1),
        };
        let err = encode_frame(&huge).unwrap_err();
        let max_ok = match err {
            CodecError::FrameTooLarge { size, max } => {
                assert!(size > MAX_FRAME_BYTES);
                max == MAX_FRAME_BYTES
            }
            _ => false,
        };
        assert!(max_ok);

        let mut bad_header = Vec::new();
        let oversized_len = u32::try_from(MAX_FRAME_BYTES + 1).unwrap();
        bad_header.extend_from_slice(&oversized_len.to_be_bytes());
        bad_header.extend_from_slice(b"{}");
        let decode_err = decode_frame::<ControlMessage>(&bad_header).unwrap_err();
        let expected = CodecError::FrameTooLarge {
            size: MAX_FRAME_BYTES + 1,
            max: MAX_FRAME_BYTES,
        };
        assert_eq!(decode_err, expected);
    }

    #[test]
    fn rejects_truncated_empty_and_trailing_frames() {
        let short_err = decode_frame::<ControlMessage>(&[0, 1]).unwrap_err();
        assert_eq!(short_err, CodecError::TruncatedHeader { got: 2 });

        let empty_buf = [0_u8; 4];
        let empty_err = decode_frame::<ControlMessage>(&empty_buf).unwrap_err();
        assert_eq!(empty_err, CodecError::EmptyFrame);

        let ping = ControlMessage::KeepAlive { timestamp_ms: 7 };
        let mut valid = encode_frame(&ping).unwrap();
        let truncated = &valid[..valid.len() - 2];
        let trunc_err = decode_frame::<ControlMessage>(truncated).unwrap_err();
        assert!(matches!(trunc_err, CodecError::TruncatedPayload { .. }));

        valid.push(b'!');
        let trail_err = decode_frame::<ControlMessage>(&valid).unwrap_err();
        assert_eq!(trail_err, CodecError::TrailingBytes { remaining: 1 });
    }

    #[test]
    fn decode_frame_prefix_handles_back_to_back_frames() {
        let first = ControlMessage::DisplaySwitch { display_id: 2 };
        let second = ControlMessage::KeepAlive { timestamp_ms: 99 };
        let mut stream = encode_frame(&first).unwrap();
        stream.extend_from_slice(&encode_frame(&second).unwrap());

        let (m1, used1): (ControlMessage, usize) = decode_frame_prefix(&stream).unwrap();
        let rest = &stream[used1..];
        let (m2, used2): (ControlMessage, usize) = decode_frame_prefix(rest).unwrap();
        assert_eq!(m1, first);
        assert_eq!(m2, second);
        assert_eq!(used1 + used2, stream.len());
    }
}
