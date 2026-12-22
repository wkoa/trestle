//! Telepane Proto: wire-level session negotiation, input/control message types,
//! and a bounded length-prefixed framing codec for remote assistance channels.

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
    pub id: u32,
    pub width: u32,
    pub height: u32,
    pub scale_factor: f32,
    pub is_primary: bool,
}

/// Initial handshake payload exchanged over the control channel.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionNegotiation {
    pub protocol_version: u16,
    pub role: SessionRole,
    pub consent_mode: ConsentMode,
    pub displays: Vec<DisplayDescriptor>,
    pub supports_clipboard: bool,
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
    Left,
    Right,
    Middle,
    Back,
    Forward,
}

/// Transition state for pointer button events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ButtonState {
    Pressed,
    Released,
}

/// Transition state for keyboard events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyState {
    Down,
    Up,
}

/// Control messages exchanged over a framed Telepane DataChannel.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlMessage {
    PointerMove {
        display_id: u32,
        x_norm: f64,
        y_norm: f64,
    },
    PointerButton {
        button: MouseButton,
        state: ButtonState,
    },
    PointerScroll {
        delta_x: f32,
        delta_y: f32,
    },
    KeyEvent {
        code: u32,
        mode: KeyMode,
        state: KeyState,
        is_modifier: bool,
    },
    TextSequence {
        text: String,
    },
    ClipboardText {
        text: String,
    },
    DisplaySwitch {
        display_id: u32,
    },
    SessionClose {
        reason: String,
    },
    KeepAlive {
        timestamp_ms: u64,
    },
}

/// Errors returned by [`encode_frame`], [`decode_frame`], and [`decode_frame_prefix`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CodecError {
    #[error("frame payload size {size} exceeds maximum {max} bytes")]
    FrameTooLarge { size: usize, max: usize },
    #[error("truncated frame header: expected 4 bytes, got {got}")]
    TruncatedHeader { got: usize },
    #[error("truncated frame payload: expected {expected} bytes, got {got}")]
    TruncatedPayload { expected: usize, got: usize },
    #[error("empty frame payload is not allowed")]
    EmptyFrame,
    #[error("trailing bytes after decoded frame: {remaining} byte(s)")]
    TrailingBytes { remaining: usize },
    #[error("frame serialization failed: {0}")]
    Serialization(String),
    #[error("frame deserialization failed: {0}")]
    Deserialization(String),
}

/// Encodes a serializable message into a 4-byte big-endian length-prefixed JSON frame.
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

    #[test]
    fn negotiation_round_trip() {
        let negotiation = SessionNegotiation {
            protocol_version: PROTOCOL_VERSION,
            role: SessionRole::Host,
            consent_mode: ConsentMode::ManualApproveOnly,
            displays: vec![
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
            ],
            supports_clipboard: true,
        };

        let encoded = encode_frame(&negotiation).unwrap();
        let decoded: SessionNegotiation = decode_frame(&encoded).unwrap();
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
        ];

        for msg in &messages {
            let wire = encode_frame(msg).unwrap();
            let decoded: ControlMessage = decode_frame(&wire).unwrap();
            assert_eq!(&decoded, msg);
        }

        let ctx_wire = encode_frame(&DesktopContext::SecureDesktop).unwrap();
        let ctx: DesktopContext = decode_frame(&ctx_wire).unwrap();
        assert_eq!(ctx, DesktopContext::SecureDesktop);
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
