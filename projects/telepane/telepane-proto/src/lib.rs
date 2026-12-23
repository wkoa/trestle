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
//!     displays: vec![DisplayDescriptor::new(0, 1920, 1080, 1.0, true)],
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
use std::fmt;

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

/// Maximum raw encoded video payload size accepted in an [`EncodedVideoFrame`] (512 KiB).
pub const MAX_VIDEO_PACKET_BYTES: usize = 512 * 1024;

/// Magic bytes identifying a binary-framed Telepane [`EncodedVideoFrame`].
pub const VIDEO_FRAME_MAGIC: [u8; 4] = *b"TPVF";

/// Current binary wire format version for [`encode_video_frame`] / [`decode_video_frame`].
pub const VIDEO_FRAME_FORMAT_VERSION: u8 = 1;

/// Fixed byte length of the compact binary header produced by [`encode_video_frame`].
pub const VIDEO_FRAME_HEADER_LEN: usize = 40;

/// Maximum total wire size of a binary-framed [`EncodedVideoFrame`] (header + payload).
pub const MAX_WIRE_VIDEO_FRAME_BYTES: usize = VIDEO_FRAME_HEADER_LEN + MAX_VIDEO_PACKET_BYTES;

/// Maximum UTF-8 byte length permitted for SDP strings and relayed control payloads (64 KiB).
pub const MAX_SDP_BYTES: usize = 64 * 1024;

/// Maximum UTF-8 byte length permitted for signaling identifiers (`panel_id`, `session_id`, `code`, `sdp_mid`).
pub const MAX_SIGNALING_ID_BYTES: usize = 128;

/// Maximum UTF-8 byte length permitted for an ICE candidate string.
pub const MAX_ICE_CANDIDATE_BYTES: usize = 4096;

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
    /// Touch contact pressure was non-finite or outside `[0.0, 1.0]`.
    #[error("invalid touch pressure {value} (must be finite and in [0.0, 1.0])")]
    InvalidPressure {
        /// String representation of the rejected pressure value.
        value: String,
    },
    /// Encoded video frame reported zero width or height.
    #[error("encoded video frame has invalid dimensions {width}x{height} (must be non-zero)")]
    InvalidVideoDimensions {
        /// Reported video frame width in pixels.
        width: u32,
        /// Reported video frame height in pixels.
        height: u32,
    },
    /// Required binary payload field was empty.
    #[error("`{field}` must not be empty")]
    EmptyPayload {
        /// Name of the empty payload field.
        field: &'static str,
    },
    /// String field contained forbidden ASCII/Unicode control characters.
    #[error("`{field}` must not contain control characters")]
    ControlCharacters {
        /// Name of the invalid field.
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

/// Clockwise screen orientation reported by a host display or touch panel.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisplayRotation {
    /// Upright natural orientation (0 degrees).
    #[default]
    Deg0,
    /// Rotated 90 degrees clockwise.
    Deg90,
    /// Rotated 180 degrees (inverted).
    Deg180,
    /// Rotated 270 degrees clockwise.
    Deg270,
}

/// Geometry, DPI, and rotation metadata for a single host display surface.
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
    /// Clockwise screen rotation (defaults to [`DisplayRotation::Deg0`] for backward compatibility).
    #[serde(default)]
    pub rotation: DisplayRotation,
}

impl DisplayDescriptor {
    /// Creates a [`DisplayDescriptor`] with upright ([`DisplayRotation::Deg0`]) orientation.
    pub const fn new(
        id: u32,
        width: u32,
        height: u32,
        scale_factor: f32,
        is_primary: bool,
    ) -> Self {
        Self {
            id,
            width,
            height,
            scale_factor,
            is_primary,
            rotation: DisplayRotation::Deg0,
        }
    }

    /// Returns a copy of this descriptor with the given [`DisplayRotation`].
    pub const fn with_rotation(mut self, rotation: DisplayRotation) -> Self {
        self.rotation = rotation;
        self
    }

    /// Validates display dimensions and DPI scale factor against protocol bounds.
    ///
    /// # Examples
    ///
    /// ```
    /// use telepane_proto::DisplayDescriptor;
    ///
    /// let valid = DisplayDescriptor::new(0, 1920, 1080, 1.5, true);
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

/// Lifecycle phase of a multi-touch pointer contact on touch-first hosts (such as Android panels).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TouchPhase {
    /// Finger or stylus contacted the touch surface.
    Down,
    /// Active touch pointer moved across the surface.
    Move,
    /// Touch pointer lifted cleanly from the surface.
    Up,
    /// Touch pointer gesture was cancelled (for example, on disconnect cleanup).
    Cancel,
}

/// High-level system or hardware navigation action for Android and conference-panel hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemActionKind {
    /// Return to the home screen or launcher.
    Home,
    /// Trigger system back navigation.
    Back,
    /// Open recent applications overview.
    Recents,
    /// Toggle display power / sleep state.
    PowerToggle,
    /// Wake the display if sleeping without toggling off if awake.
    WakeScreen,
    /// Increase system volume.
    VolumeUp,
    /// Decrease system volume.
    VolumeDown,
    /// Toggle system audio mute.
    VolumeMute,
    /// Cycle or switch external display/HDMI input source on a conference panel.
    SwitchInputSource,
}

/// Video codec used to encode an [`EncodedVideoFrame`] payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VideoCodec {
    /// Annex-B H.264 / AVC elementary bitstream.
    H264,
    /// VP8 compressed video frame.
    Vp8,
    /// Single JPEG compressed still/MJPEG frame.
    Jpeg,
}

/// Bounded compressed video packet carrying display metadata and raw encoded bytes.
///
/// Implements a custom [`fmt::Debug`] that prints `payload_len` instead of dumping
/// raw encoded frame bytes into logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncodedVideoFrame {
    /// Source display identifier on the host.
    pub display_id: u32,
    /// Monotonic frame sequence number.
    pub sequence: u64,
    /// Capture or encode timestamp in microseconds.
    pub timestamp_us: u64,
    /// Encoded frame width in pixels (must be non-zero).
    pub width: u32,
    /// Encoded frame height in pixels (must be non-zero).
    pub height: u32,
    /// Display orientation metadata associated with this frame.
    pub rotation: DisplayRotation,
    /// Codec format of `payload`.
    pub codec: VideoCodec,
    /// Whether this packet is an independently decodable keyframe (IDR / I-frame).
    pub keyframe: bool,
    /// Raw encoded video bitstream bytes (must be non-empty and `<= MAX_VIDEO_PACKET_BYTES`).
    pub payload: Vec<u8>,
}

impl fmt::Debug for EncodedVideoFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncodedVideoFrame")
            .field("display_id", &self.display_id)
            .field("sequence", &self.sequence)
            .field("timestamp_us", &self.timestamp_us)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("rotation", &self.rotation)
            .field("codec", &self.codec)
            .field("keyframe", &self.keyframe)
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

impl EncodedVideoFrame {
    /// Validates video dimensions and payload bounds against [`MAX_VIDEO_PACKET_BYTES`].
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.width == 0 || self.height == 0 {
            return Err(ValidationError::InvalidVideoDimensions {
                width: self.width,
                height: self.height,
            });
        }
        if self.payload.is_empty() {
            return Err(ValidationError::EmptyPayload { field: "payload" });
        }
        if self.payload.len() > MAX_VIDEO_PACKET_BYTES {
            return Err(ValidationError::PayloadTooLong {
                field: "payload",
                size: self.payload.len(),
                max: MAX_VIDEO_PACKET_BYTES,
            });
        }
        Ok(())
    }
}

/// JSON signaling and relay envelope exchanged between touch panels, signaling servers,
/// and remote assistance operators.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SignalingEnvelope {
    /// Registers an Android conference tablet or host endpoint under `panel_id`.
    RegisterHost {
        /// Unique panel or host endpoint identifier.
        panel_id: String,
        /// Host capability and display negotiation payload.
        negotiation: SessionNegotiation,
    },
    /// Requests to join an active host panel session as an operator controller.
    JoinSession {
        /// Target panel identifier to join.
        panel_id: String,
        /// Controller capability negotiation payload.
        negotiation: SessionNegotiation,
    },
    /// WebRTC SDP offer carrying session media/DataChannel parameters.
    SdpOffer {
        /// Signaling session identifier.
        session_id: String,
        /// Raw SDP offer text (capped at [`MAX_SDP_BYTES`]).
        sdp: String,
    },
    /// WebRTC SDP answer responding to an offer.
    SdpAnswer {
        /// Signaling session identifier.
        session_id: String,
        /// Raw SDP answer text (capped at [`MAX_SDP_BYTES`]).
        sdp: String,
    },
    /// Trickle-ICE candidate exchange for WebRTC peer connectivity.
    IceCandidate {
        /// Signaling session identifier.
        session_id: String,
        /// ICE candidate attribute string (capped at [`MAX_ICE_CANDIDATE_BYTES`]).
        candidate: String,
        /// Optional media stream identification tag (`sdpMid`).
        sdp_mid: Option<String>,
        /// Optional zero-based media description index (`sdpMLineIndex`).
        sdp_mline_index: Option<u16>,
    },
    /// Base64-encoded control frame relayed through a signaling server fallback.
    RelayControlFrame {
        /// Signaling session identifier.
        session_id: String,
        /// Base64-encoded framed control payload (capped at [`MAX_SDP_BYTES`]).
        frame_b64: String,
    },
    /// Relayed encoded video frame envelope.
    ///
    /// For high-throughput media streaming without JSON encoding overhead, prefer
    /// sending binary WebSocket frames via [`encode_video_frame`] and [`decode_video_frame`].
    RelayVideoFrame {
        /// Signaling session identifier.
        session_id: String,
        /// Validated encoded video packet.
        frame: EncodedVideoFrame,
    },
    /// Signals clean or abnormal closure of a signaling session.
    SessionClosed {
        /// Signaling session identifier.
        session_id: String,
        /// Human-readable reason explaining closure (capped at [`MAX_REASON_BYTES`]).
        reason: String,
    },
    /// Signaling channel liveness heartbeat carrying monotonic milliseconds.
    Heartbeat {
        /// Sender timestamp in milliseconds.
        timestamp_ms: u64,
    },
    /// Structured signaling protocol error reported by a server or peer.
    Error {
        /// Stable machine-readable error code.
        code: String,
        /// Human-readable diagnostic message (capped at [`MAX_REASON_BYTES`]).
        message: String,
    },
}

fn validate_signaling_id(field: &'static str, value: &str) -> Result<(), ValidationError> {
    if value.trim().is_empty() {
        return Err(ValidationError::EmptyField { field });
    }
    if value.len() > MAX_SIGNALING_ID_BYTES {
        return Err(ValidationError::PayloadTooLong {
            field,
            size: value.len(),
            max: MAX_SIGNALING_ID_BYTES,
        });
    }
    if value.chars().any(char::is_control) {
        return Err(ValidationError::ControlCharacters { field });
    }
    Ok(())
}

fn validate_single_line_text(
    field: &'static str,
    value: &str,
    max: usize,
) -> Result<(), ValidationError> {
    if value.trim().is_empty() {
        return Err(ValidationError::EmptyField { field });
    }
    if value.len() > max {
        return Err(ValidationError::PayloadTooLong {
            field,
            size: value.len(),
            max,
        });
    }
    if value.chars().any(char::is_control) {
        return Err(ValidationError::ControlCharacters { field });
    }
    Ok(())
}

fn validate_sdp_text(sdp: &str) -> Result<(), ValidationError> {
    if sdp.trim().is_empty() {
        return Err(ValidationError::EmptyField { field: "sdp" });
    }
    if sdp.len() > MAX_SDP_BYTES {
        return Err(ValidationError::PayloadTooLong {
            field: "sdp",
            size: sdp.len(),
            max: MAX_SDP_BYTES,
        });
    }
    // SDP lines are delimited by CRLF/LF; forbid NUL and all other control characters.
    if sdp
        .chars()
        .any(|c| c.is_control() && c != '\r' && c != '\n')
    {
        return Err(ValidationError::ControlCharacters { field: "sdp" });
    }
    Ok(())
}

impl SignalingEnvelope {
    /// Validates identifiers, byte length caps, control-character restrictions, and
    /// nested protocol structures.
    pub fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::RegisterHost {
                panel_id,
                negotiation,
            }
            | Self::JoinSession {
                panel_id,
                negotiation,
            } => {
                validate_signaling_id("panel_id", panel_id)?;
                negotiation.validate()
            }
            Self::SdpOffer { session_id, sdp } | Self::SdpAnswer { session_id, sdp } => {
                validate_signaling_id("session_id", session_id)?;
                validate_sdp_text(sdp)
            }
            Self::IceCandidate {
                session_id,
                candidate,
                sdp_mid,
                sdp_mline_index: _,
            } => {
                validate_signaling_id("session_id", session_id)?;
                validate_single_line_text("candidate", candidate, MAX_ICE_CANDIDATE_BYTES)?;
                if let Some(mid) = sdp_mid {
                    validate_signaling_id("sdp_mid", mid)?;
                }
                Ok(())
            }
            Self::RelayControlFrame {
                session_id,
                frame_b64,
            } => {
                validate_signaling_id("session_id", session_id)?;
                validate_single_line_text("frame_b64", frame_b64, MAX_SDP_BYTES)
            }
            Self::RelayVideoFrame { session_id, frame } => {
                validate_signaling_id("session_id", session_id)?;
                frame.validate()
            }
            Self::SessionClosed { session_id, reason } => {
                validate_signaling_id("session_id", session_id)?;
                validate_single_line_text("reason", reason, MAX_REASON_BYTES)
            }
            Self::Heartbeat { .. } => Ok(()),
            Self::Error { code, message } => {
                validate_signaling_id("code", code)?;
                validate_single_line_text("message", message, MAX_REASON_BYTES)
            }
        }
    }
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
    /// Emits a normalized multi-touch pointer contact event on `display_id`.
    TouchEvent {
        /// Target display identifier.
        display_id: u32,
        /// Stable pointer identifier for concurrent multi-touch tracking.
        pointer_id: u32,
        /// Touch contact lifecycle phase (`down`, `move`, `up`, `cancel`).
        phase: TouchPhase,
        /// Normalized horizontal coordinate (typically `[0.0, 1.0]`; must be finite).
        x_norm: f64,
        /// Normalized vertical coordinate (typically `[0.0, 1.0]`; must be finite).
        y_norm: f64,
        /// Normalized contact pressure in `[0.0, 1.0]` (must be finite).
        pressure: f32,
    },
    /// Triggers a high-level system or hardware navigation action (e.g., Android Home/Back).
    SystemAction {
        /// System action to execute on the host.
        action: SystemActionKind,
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
            Self::TouchEvent {
                x_norm,
                y_norm,
                pressure,
                ..
            } => {
                if !x_norm.is_finite() {
                    return Err(ValidationError::NonFiniteFloat { field: "x_norm" });
                }
                if !y_norm.is_finite() {
                    return Err(ValidationError::NonFiniteFloat { field: "y_norm" });
                }
                if !pressure.is_finite() || !(0.0..=1.0).contains(pressure) {
                    return Err(ValidationError::InvalidPressure {
                        value: format!("{pressure}"),
                    });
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
            | Self::KeepAliveAck { .. }
            | Self::SystemAction { .. } => Ok(()),
        }
    }
}

/// Errors returned by [`encode_frame`], [`decode_frame`], [`decode_frame_prefix`],
/// [`encode_video_frame`], and [`decode_video_frame`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CodecError {
    /// Serialized or declared payload length exceeds the protocol frame limit.
    #[error("frame payload size {size} exceeds maximum {max} bytes")]
    FrameTooLarge {
        /// Actual or declared payload size in bytes.
        size: usize,
        /// Maximum permitted payload size in bytes.
        max: usize,
    },
    /// Buffer did not contain a complete frame header.
    #[error("truncated frame header: got {got} byte(s)")]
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
    /// Extra bytes remained after decoding a single frame.
    #[error("trailing bytes after decoded frame: {remaining} byte(s)")]
    TrailingBytes {
        /// Count of unconsumed trailing bytes.
        remaining: usize,
    },
    /// Binary video frame header contained invalid magic, version, codec, rotation, flags, or dimensions.
    #[error("invalid video frame header: {0}")]
    InvalidVideoHeader(String),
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

fn encode_codec_byte(codec: VideoCodec) -> u8 {
    match codec {
        VideoCodec::H264 => 0,
        VideoCodec::Vp8 => 1,
        VideoCodec::Jpeg => 2,
    }
}

fn decode_codec_byte(raw: u8) -> Result<VideoCodec, CodecError> {
    match raw {
        0 => Ok(VideoCodec::H264),
        1 => Ok(VideoCodec::Vp8),
        2 => Ok(VideoCodec::Jpeg),
        other => Err(CodecError::InvalidVideoHeader(format!(
            "unknown video codec tag {other}"
        ))),
    }
}

fn encode_rotation_byte(rotation: DisplayRotation) -> u8 {
    match rotation {
        DisplayRotation::Deg0 => 0,
        DisplayRotation::Deg90 => 1,
        DisplayRotation::Deg180 => 2,
        DisplayRotation::Deg270 => 3,
    }
}

fn decode_rotation_byte(raw: u8) -> Result<DisplayRotation, CodecError> {
    match raw {
        0 => Ok(DisplayRotation::Deg0),
        1 => Ok(DisplayRotation::Deg90),
        2 => Ok(DisplayRotation::Deg180),
        3 => Ok(DisplayRotation::Deg270),
        other => Err(CodecError::InvalidVideoHeader(format!(
            "unknown display rotation tag {other}"
        ))),
    }
}

/// Encodes an [`EncodedVideoFrame`] into a compact 40-byte big-endian binary header
/// followed by the raw encoded payload bytes (zero base64 overhead).
///
/// Wire layout (`VIDEO_FRAME_HEADER_LEN = 40` bytes + raw payload):
/// - `[0..4]`   magic (`b"TPVF"`)
/// - `[4]`      format version (`1`)
/// - `[5]`      codec tag (`0=H264`, `1=Vp8`, `2=Jpeg`)
/// - `[6]`      rotation tag (`0=Deg0`, `1=Deg90`, `2=Deg180`, `3=Deg270`)
/// - `[7]`      flags (`0x01` = keyframe; upper bits reserved and must be `0`)
/// - `[8..12]`  `display_id` (`u32` big-endian)
/// - `[12..20]` `sequence` (`u64` big-endian)
/// - `[20..28]` `timestamp_us` (`u64` big-endian)
/// - `[28..32]` `width` (`u32` big-endian)
/// - `[32..36]` `height` (`u32` big-endian)
/// - `[36..40]` `payload_len` (`u32` big-endian)
/// - `[40..]`   raw `payload` bytes
pub fn encode_video_frame(frame: &EncodedVideoFrame) -> Result<Vec<u8>, CodecError> {
    if frame.width == 0 || frame.height == 0 {
        return Err(CodecError::InvalidVideoHeader(format!(
            "video frame dimensions must be non-zero, got {}x{}",
            frame.width, frame.height
        )));
    }
    if frame.payload.is_empty() {
        return Err(CodecError::EmptyFrame);
    }
    if frame.payload.len() > MAX_VIDEO_PACKET_BYTES {
        return Err(CodecError::FrameTooLarge {
            size: frame.payload.len(),
            max: MAX_VIDEO_PACKET_BYTES,
        });
    }
    let payload_len = match u32::try_from(frame.payload.len()) {
        Ok(len) => len,
        Err(_) => {
            return Err(CodecError::FrameTooLarge {
                size: frame.payload.len(),
                max: MAX_VIDEO_PACKET_BYTES,
            });
        }
    };

    let mut out = Vec::with_capacity(VIDEO_FRAME_HEADER_LEN + frame.payload.len());
    out.extend_from_slice(&VIDEO_FRAME_MAGIC);
    out.push(VIDEO_FRAME_FORMAT_VERSION);
    out.push(encode_codec_byte(frame.codec));
    out.push(encode_rotation_byte(frame.rotation));
    out.push(u8::from(frame.keyframe));
    out.extend_from_slice(&frame.display_id.to_be_bytes());
    out.extend_from_slice(&frame.sequence.to_be_bytes());
    out.extend_from_slice(&frame.timestamp_us.to_be_bytes());
    out.extend_from_slice(&frame.width.to_be_bytes());
    out.extend_from_slice(&frame.height.to_be_bytes());
    out.extend_from_slice(&payload_len.to_be_bytes());
    out.extend_from_slice(&frame.payload);
    Ok(out)
}

/// Decodes a compact binary-framed [`EncodedVideoFrame`] produced by [`encode_video_frame`].
///
/// Enforces magic, version, codec/rotation/flag tags, non-zero dimensions,
/// [`MAX_VIDEO_PACKET_BYTES`], and exact length matching (no truncation or trailing bytes).
pub fn decode_video_frame(bytes: &[u8]) -> Result<EncodedVideoFrame, CodecError> {
    if bytes.len() < VIDEO_FRAME_HEADER_LEN {
        return Err(CodecError::TruncatedHeader { got: bytes.len() });
    }
    if bytes[0..4] != VIDEO_FRAME_MAGIC {
        return Err(CodecError::InvalidVideoHeader(
            "unexpected video frame magic bytes".into(),
        ));
    }
    let version = bytes[4];
    if version != VIDEO_FRAME_FORMAT_VERSION {
        return Err(CodecError::InvalidVideoHeader(format!(
            "unsupported video frame version {version}"
        )));
    }
    let codec = decode_codec_byte(bytes[5])?;
    let rotation = decode_rotation_byte(bytes[6])?;
    let flags = bytes[7];
    if (flags & !0x01) != 0 {
        return Err(CodecError::InvalidVideoHeader(format!(
            "unsupported reserved video frame flags 0x{flags:02x}"
        )));
    }
    let keyframe = (flags & 0x01) != 0;

    let read_u32 = |offset: usize| -> u32 {
        let mut arr = [0_u8; 4];
        arr.copy_from_slice(&bytes[offset..offset + 4]);
        u32::from_be_bytes(arr)
    };
    let read_u64 = |offset: usize| -> u64 {
        let mut arr = [0_u8; 8];
        arr.copy_from_slice(&bytes[offset..offset + 8]);
        u64::from_be_bytes(arr)
    };

    let display_id = read_u32(8);
    let sequence = read_u64(12);
    let timestamp_us = read_u64(20);
    let width = read_u32(28);
    let height = read_u32(32);
    let raw_payload_len = read_u32(36);

    if width == 0 || height == 0 {
        return Err(CodecError::InvalidVideoHeader(format!(
            "video frame dimensions must be non-zero, got {width}x{height}"
        )));
    }
    let payload_len = match usize::try_from(raw_payload_len) {
        Ok(len) => len,
        Err(_) => {
            return Err(CodecError::FrameTooLarge {
                size: usize::MAX,
                max: MAX_VIDEO_PACKET_BYTES,
            });
        }
    };
    if payload_len == 0 {
        return Err(CodecError::EmptyFrame);
    }
    if payload_len > MAX_VIDEO_PACKET_BYTES {
        return Err(CodecError::FrameTooLarge {
            size: payload_len,
            max: MAX_VIDEO_PACKET_BYTES,
        });
    }
    let available = bytes.len() - VIDEO_FRAME_HEADER_LEN;
    if available < payload_len {
        return Err(CodecError::TruncatedPayload {
            expected: payload_len,
            got: available,
        });
    }
    if available > payload_len {
        return Err(CodecError::TrailingBytes {
            remaining: available - payload_len,
        });
    }

    let payload = bytes[VIDEO_FRAME_HEADER_LEN..VIDEO_FRAME_HEADER_LEN + payload_len].to_vec();
    Ok(EncodedVideoFrame {
        display_id,
        sequence,
        timestamp_us,
        width,
        height,
        rotation,
        codec,
        keyframe,
        payload,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn valid_display(id: u32) -> DisplayDescriptor {
        DisplayDescriptor::new(id, 1920, 1080, 1.0, id == 0)
    }

    #[test]
    fn negotiation_round_trip() {
        let negotiation = SessionNegotiation {
            protocol_version: PROTOCOL_VERSION,
            role: SessionRole::Host,
            consent_mode: ConsentMode::ManualApproveOnly,
            displays: vec![
                valid_display(0),
                DisplayDescriptor::new(1, 2560, 1440, 1.5, false)
                    .with_rotation(DisplayRotation::Deg90),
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
            ControlMessage::TouchEvent {
                display_id: 0,
                pointer_id: 1,
                phase: TouchPhase::Down,
                x_norm: 0.35,
                y_norm: 0.65,
                pressure: 0.8,
            },
            ControlMessage::SystemAction {
                action: SystemActionKind::Home,
            },
            ControlMessage::SystemAction {
                action: SystemActionKind::SwitchInputSource,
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

    #[test]
    fn display_descriptor_rotation_defaults_to_deg0_for_legacy_json() {
        let legacy_json =
            r#"{"id":0,"width":1920,"height":1080,"scale_factor":1.0,"is_primary":true}"#;
        let decoded: DisplayDescriptor = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(decoded, DisplayDescriptor::new(0, 1920, 1080, 1.0, true));
        assert_eq!(decoded.rotation, DisplayRotation::Deg0);

        for rotation in [
            DisplayRotation::Deg0,
            DisplayRotation::Deg90,
            DisplayRotation::Deg180,
            DisplayRotation::Deg270,
        ] {
            let desc = DisplayDescriptor::new(2, 1280, 800, 2.0, false).with_rotation(rotation);
            let wire = serde_json::to_string(&desc).unwrap();
            let round_tripped: DisplayDescriptor = serde_json::from_str(&wire).unwrap();
            assert_eq!(round_tripped, desc);
        }
    }

    #[test]
    fn touch_event_and_system_action_validation_and_wire_tags() {
        let valid_min = ControlMessage::TouchEvent {
            display_id: 0,
            pointer_id: 0,
            phase: TouchPhase::Up,
            x_norm: 0.0,
            y_norm: 1.0,
            pressure: 0.0,
        };
        assert!(valid_min.validate().is_ok());

        let valid_max = ControlMessage::TouchEvent {
            display_id: 0,
            pointer_id: 3,
            phase: TouchPhase::Move,
            x_norm: 0.5,
            y_norm: 0.5,
            pressure: 1.0,
        };
        assert!(valid_max.validate().is_ok());

        let bad_x = ControlMessage::TouchEvent {
            display_id: 0,
            pointer_id: 3,
            phase: TouchPhase::Move,
            x_norm: f64::NAN,
            y_norm: 0.5,
            pressure: 1.0,
        };
        assert_eq!(
            bad_x.validate(),
            Err(ValidationError::NonFiniteFloat { field: "x_norm" })
        );

        let bad_y = ControlMessage::TouchEvent {
            display_id: 0,
            pointer_id: 3,
            phase: TouchPhase::Move,
            x_norm: 0.5,
            y_norm: f64::NEG_INFINITY,
            pressure: 1.0,
        };
        assert_eq!(
            bad_y.validate(),
            Err(ValidationError::NonFiniteFloat { field: "y_norm" })
        );

        for bad_pressure in [-0.01_f32, 1.01, f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            let bad = ControlMessage::TouchEvent {
                display_id: 0,
                pointer_id: 3,
                phase: TouchPhase::Move,
                x_norm: 0.5,
                y_norm: 0.5,
                pressure: bad_pressure,
            };
            assert!(matches!(
                bad.validate(),
                Err(ValidationError::InvalidPressure { .. })
            ));
        }

        let touch_json = serde_json::to_string(&ControlMessage::TouchEvent {
            display_id: 0,
            pointer_id: 2,
            phase: TouchPhase::Cancel,
            x_norm: 0.25,
            y_norm: 0.75,
            pressure: 0.5,
        })
        .unwrap();
        assert!(touch_json.contains(r#""type":"touch_event""#));
        assert!(touch_json.contains(r#""phase":"cancel""#));

        for action in [
            SystemActionKind::Home,
            SystemActionKind::Back,
            SystemActionKind::Recents,
            SystemActionKind::PowerToggle,
            SystemActionKind::WakeScreen,
            SystemActionKind::VolumeUp,
            SystemActionKind::VolumeDown,
            SystemActionKind::VolumeMute,
            SystemActionKind::SwitchInputSource,
        ] {
            let msg = ControlMessage::SystemAction { action };
            msg.validate().unwrap();
            let wire = encode_frame(&msg).unwrap();
            let decoded: ControlMessage = decode_frame(&wire).unwrap();
            assert_eq!(decoded, msg);
        }
        let home_json = serde_json::to_string(&ControlMessage::SystemAction {
            action: SystemActionKind::Home,
        })
        .unwrap();
        assert_eq!(home_json, r#"{"type":"system_action","action":"home"}"#);
    }

    #[test]
    fn encoded_video_frame_binary_codec_validation_and_redacted_debug() {
        let sample = EncodedVideoFrame {
            display_id: 0,
            sequence: 42,
            timestamp_us: 1_234_567,
            width: 1920,
            height: 1080,
            rotation: DisplayRotation::Deg270,
            codec: VideoCodec::H264,
            keyframe: true,
            payload: vec![0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xE0, 0x28],
        };
        sample.validate().unwrap();

        // Debug prints payload_len rather than raw bitstream bytes.
        let dbg = format!("{sample:?}");
        assert!(dbg.contains("payload_len: 8"));
        assert!(!dbg.contains("103, 66"));

        // Round-trip across all codecs, rotations, and keyframe flags.
        for codec in [VideoCodec::H264, VideoCodec::Vp8, VideoCodec::Jpeg] {
            for rotation in [
                DisplayRotation::Deg0,
                DisplayRotation::Deg90,
                DisplayRotation::Deg180,
                DisplayRotation::Deg270,
            ] {
                for keyframe in [false, true] {
                    let frame = EncodedVideoFrame {
                        codec,
                        rotation,
                        keyframe,
                        ..sample.clone()
                    };
                    let wire = encode_video_frame(&frame).unwrap();
                    assert_eq!(wire.len(), VIDEO_FRAME_HEADER_LEN + frame.payload.len());
                    let decoded = decode_video_frame(&wire).unwrap();
                    assert_eq!(decoded, frame);
                }
            }
        }

        // Validation rejects zero dimensions, empty payload, and oversized payload.
        let zero_dim = EncodedVideoFrame {
            width: 0,
            ..sample.clone()
        };
        assert_eq!(
            zero_dim.validate(),
            Err(ValidationError::InvalidVideoDimensions {
                width: 0,
                height: 1080,
            })
        );
        assert!(matches!(
            encode_video_frame(&zero_dim),
            Err(CodecError::InvalidVideoHeader(_))
        ));

        let empty_payload = EncodedVideoFrame {
            payload: Vec::new(),
            ..sample.clone()
        };
        assert_eq!(
            empty_payload.validate(),
            Err(ValidationError::EmptyPayload { field: "payload" })
        );
        assert_eq!(
            encode_video_frame(&empty_payload),
            Err(CodecError::EmptyFrame)
        );

        let max_ok = EncodedVideoFrame {
            payload: vec![0xAB; MAX_VIDEO_PACKET_BYTES],
            ..sample.clone()
        };
        assert!(max_ok.validate().is_ok());
        assert_eq!(
            encode_video_frame(&max_ok).unwrap().len(),
            MAX_WIRE_VIDEO_FRAME_BYTES
        );

        let too_big = EncodedVideoFrame {
            payload: vec![0xAB; MAX_VIDEO_PACKET_BYTES + 1],
            ..sample.clone()
        };
        assert_eq!(
            too_big.validate(),
            Err(ValidationError::PayloadTooLong {
                field: "payload",
                size: MAX_VIDEO_PACKET_BYTES + 1,
                max: MAX_VIDEO_PACKET_BYTES,
            })
        );
        assert_eq!(
            encode_video_frame(&too_big),
            Err(CodecError::FrameTooLarge {
                size: MAX_VIDEO_PACKET_BYTES + 1,
                max: MAX_VIDEO_PACKET_BYTES,
            })
        );

        // Decode error cases: truncated header, bad magic, bad version, bad codec/rotation/flags,
        // oversized declared length, truncated payload, trailing bytes.
        let valid_wire = encode_video_frame(&sample).unwrap();
        assert_eq!(
            decode_video_frame(&valid_wire[..10]),
            Err(CodecError::TruncatedHeader { got: 10 })
        );

        let mut bad_magic = valid_wire.clone();
        bad_magic[0] = b'X';
        assert!(matches!(
            decode_video_frame(&bad_magic),
            Err(CodecError::InvalidVideoHeader(_))
        ));

        let mut bad_ver = valid_wire.clone();
        bad_ver[4] = 99;
        assert!(matches!(
            decode_video_frame(&bad_ver),
            Err(CodecError::InvalidVideoHeader(_))
        ));

        let mut bad_codec = valid_wire.clone();
        bad_codec[5] = 7;
        assert!(matches!(
            decode_video_frame(&bad_codec),
            Err(CodecError::InvalidVideoHeader(_))
        ));

        let mut bad_rot = valid_wire.clone();
        bad_rot[6] = 9;
        assert!(matches!(
            decode_video_frame(&bad_rot),
            Err(CodecError::InvalidVideoHeader(_))
        ));

        let mut bad_flags = valid_wire.clone();
        bad_flags[7] = 0x02;
        assert!(matches!(
            decode_video_frame(&bad_flags),
            Err(CodecError::InvalidVideoHeader(_))
        ));

        let mut huge_len = valid_wire.clone();
        let over = u32::try_from(MAX_VIDEO_PACKET_BYTES + 1).unwrap();
        huge_len[36..40].copy_from_slice(&over.to_be_bytes());
        assert_eq!(
            decode_video_frame(&huge_len),
            Err(CodecError::FrameTooLarge {
                size: MAX_VIDEO_PACKET_BYTES + 1,
                max: MAX_VIDEO_PACKET_BYTES,
            })
        );

        assert_eq!(
            decode_video_frame(&valid_wire[..valid_wire.len() - 1]),
            Err(CodecError::TruncatedPayload {
                expected: sample.payload.len(),
                got: sample.payload.len() - 1,
            })
        );

        let mut trailing = valid_wire;
        trailing.push(0xFF);
        assert_eq!(
            decode_video_frame(&trailing),
            Err(CodecError::TrailingBytes { remaining: 1 })
        );
    }

    #[test]
    fn signaling_envelope_round_trip_and_validation() {
        let host_neg = SessionNegotiation {
            protocol_version: PROTOCOL_VERSION,
            role: SessionRole::Host,
            consent_mode: ConsentMode::ManualApproveOnly,
            displays: vec![valid_display(0)],
            supports_clipboard: true,
        };
        let ctrl_neg = SessionNegotiation {
            protocol_version: PROTOCOL_VERSION,
            role: SessionRole::Controller,
            consent_mode: ConsentMode::ManualApproveOnly,
            displays: Vec::new(),
            supports_clipboard: true,
        };
        let video = EncodedVideoFrame {
            display_id: 0,
            sequence: 1,
            timestamp_us: 16_666,
            width: 1280,
            height: 800,
            rotation: DisplayRotation::Deg0,
            codec: VideoCodec::Jpeg,
            keyframe: true,
            payload: vec![0xFF, 0xD8, 0xFF, 0xD9],
        };

        let envelopes = [
            SignalingEnvelope::RegisterHost {
                panel_id: "panel-room-a".into(),
                negotiation: host_neg,
            },
            SignalingEnvelope::JoinSession {
                panel_id: "panel-room-a".into(),
                negotiation: ctrl_neg,
            },
            SignalingEnvelope::SdpOffer {
                session_id: "sess-001".into(),
                sdp: "v=0\r\no=- 1 2 IN IP4 192.0.2.10\r\ns=telepane\r\nt=0 0\r\n".into(),
            },
            SignalingEnvelope::SdpAnswer {
                session_id: "sess-001".into(),
                sdp: "v=0\r\no=- 2 2 IN IP4 198.51.100.20\r\ns=telepane\r\nt=0 0\r\n".into(),
            },
            SignalingEnvelope::IceCandidate {
                session_id: "sess-001".into(),
                candidate: "candidate:1 1 UDP 2122252543 192.0.2.10 54321 typ host".into(),
                sdp_mid: Some("0".into()),
                sdp_mline_index: Some(0),
            },
            SignalingEnvelope::RelayControlFrame {
                session_id: "sess-001".into(),
                frame_b64: "AAAAD3sidHlwZSI6ImtlZXAifQ==".into(),
            },
            SignalingEnvelope::RelayVideoFrame {
                session_id: "sess-001".into(),
                frame: video,
            },
            SignalingEnvelope::SessionClosed {
                session_id: "sess-001".into(),
                reason: "operator disconnected".into(),
            },
            SignalingEnvelope::Heartbeat {
                timestamp_ms: 9_876_543,
            },
            SignalingEnvelope::Error {
                code: "PANEL_OFFLINE".into(),
                message: "target conference panel is not connected".into(),
            },
        ];

        for env in &envelopes {
            env.validate().unwrap();
            let json = serde_json::to_string(env).unwrap();
            let decoded: SignalingEnvelope = serde_json::from_str(&json).unwrap();
            decoded.validate().unwrap();
            assert_eq!(&decoded, env);
        }

        // Reject empty IDs.
        let empty_id = SignalingEnvelope::SessionClosed {
            session_id: "   ".into(),
            reason: "closed".into(),
        };
        assert_eq!(
            empty_id.validate(),
            Err(ValidationError::EmptyField {
                field: "session_id"
            })
        );

        // Reject oversized SDP (> MAX_SDP_BYTES).
        let huge_sdp = SignalingEnvelope::SdpOffer {
            session_id: "sess-001".into(),
            sdp: "a".repeat(MAX_SDP_BYTES + 1),
        };
        assert_eq!(
            huge_sdp.validate(),
            Err(ValidationError::PayloadTooLong {
                field: "sdp",
                size: MAX_SDP_BYTES + 1,
                max: MAX_SDP_BYTES,
            })
        );

        // Reject NUL/control characters in SDP and IDs (while CRLF in SDP is accepted above).
        let nul_sdp = SignalingEnvelope::SdpAnswer {
            session_id: "sess-001".into(),
            sdp: "v=0\0bad".into(),
        };
        assert_eq!(
            nul_sdp.validate(),
            Err(ValidationError::ControlCharacters { field: "sdp" })
        );

        let ctrl_id = SignalingEnvelope::Error {
            code: "BAD\nCODE".into(),
            message: "msg".into(),
        };
        assert_eq!(
            ctrl_id.validate(),
            Err(ValidationError::ControlCharacters { field: "code" })
        );

        let ctrl_cand = SignalingEnvelope::IceCandidate {
            session_id: "sess-001".into(),
            candidate: "candidate:1\r\ninjected".into(),
            sdp_mid: None,
            sdp_mline_index: None,
        };
        assert_eq!(
            ctrl_cand.validate(),
            Err(ValidationError::ControlCharacters { field: "candidate" })
        );
    }
}
