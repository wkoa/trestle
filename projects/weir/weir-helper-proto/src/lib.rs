//! Weir Helper Protocol: fixed-surface newline-delimited JSON IPC contract
//! between an unprivileged UI client and an on-demand elevated network helper.
//!
//! By design, [`HelperCommand`] exposes only high-level lifecycle operations
//! (`Start`, `Stop`, `Status`) and rejects unknown fields or arbitrary route,
//! DNS, or proxy mutation requests. Both commands and [`HelperEvent`]s are
//! bounded by [`MAX_MESSAGE_BYTES`] and strictly validated on encode, decode,
//! and stream I/O via [`write_command`], [`read_command`], [`write_event`], and
//! [`read_event`].
//!
//! # Example
//!
//! ```
//! use std::io::Cursor;
//! use std::net::Ipv4Addr;
//! use weir_helper_proto::{
//!     read_command, read_event, write_command, write_event, HelperCommand, HelperEvent,
//! };
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mut client_to_helper = Vec::new();
//! let start = HelperCommand::Start {
//!     session_id: "sess-doc-001".to_string(),
//!     profile: "corp-split.v1".to_string(),
//! };
//! write_command(&mut client_to_helper, &start)?;
//!
//! let mut helper_rx = Cursor::new(client_to_helper);
//! assert_eq!(read_command(&mut helper_rx)?, Some(start));
//! assert_eq!(read_command(&mut helper_rx)?, None);
//!
//! let mut helper_to_client = Vec::new();
//! let active = HelperEvent::TunnelActive {
//!     assigned_ip: Ipv4Addr::new(192, 0, 2, 10),
//! };
//! write_event(&mut helper_to_client, &active)?;
//!
//! let mut client_rx = Cursor::new(helper_to_client);
//! assert_eq!(read_event(&mut client_rx)?, Some(active));
//! # Ok(())
//! # }
//! ```

use std::io::{BufRead, Read, Write};
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Strict upper bound (in bytes, including the trailing `\n`) on any IPC frame.
pub const MAX_MESSAGE_BYTES: usize = 4096;

/// Maximum allowed byte length of a `session_id` identifier.
pub const MAX_SESSION_ID_LEN: usize = 128;

/// Maximum allowed byte length of a `profile` identifier.
pub const MAX_PROFILE_LEN: usize = 64;

/// Maximum allowed byte length of [`HelperEvent::Conflict::reason`].
pub const MAX_REASON_LEN: usize = 512;

/// Maximum allowed byte length of [`HelperEvent::Error::code`].
pub const MAX_ERROR_CODE_LEN: usize = 64;

/// Maximum allowed byte length of [`HelperEvent::Error::message`].
pub const MAX_ERROR_MESSAGE_LEN: usize = 512;

/// Errors returned when validating, encoding, decoding, or framing helper IPC messages.
#[derive(Debug, Error)]
pub enum ProtoError {
    /// Received an empty frame or bare line terminator.
    #[error("IPC frame is empty")]
    EmptyFrame,
    /// Frame exceeded [`MAX_MESSAGE_BYTES`].
    #[error("IPC frame exceeds maximum size ({len} > {max} bytes)")]
    MessageTooLarge {
        /// Observed frame length in bytes.
        len: usize,
        /// Configured upper bound in bytes.
        max: usize,
    },
    /// Frame lacked a trailing `\n` delimiter.
    #[error("IPC frame must end with a newline delimiter")]
    MissingNewline,
    /// Frame contained an embedded `\n` or `\r` character inside the JSON payload.
    #[error("IPC frame must not contain embedded newline characters")]
    EmbeddedNewline,
    /// [`HelperCommand`] failed domain validation.
    #[error("invalid helper command: {0}")]
    InvalidCommand(&'static str),
    /// [`HelperEvent`] failed domain validation.
    #[error("invalid helper event: {0}")]
    InvalidEvent(&'static str),
    /// JSON serialization or deserialization failed (including unknown commands/fields).
    #[error("JSON codec error: {0}")]
    Json(#[from] serde_json::Error),
    /// Underlying stream I/O failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Fixed-surface commands accepted by the elevated network helper.
///
/// Intentionally exposes only lifecycle and status operations; arbitrary route,
/// DNS, firewall, or proxy mutations are not part of the IPC contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum HelperCommand {
    /// Starts or reconciles a session using a host-installed named policy profile.
    Start {
        /// Client-assigned session identifier.
        session_id: String,
        /// Name of a pre-registered split-tunnel profile on the host.
        profile: String,
    },
    /// Stops the active tunnel and restores host routing state.
    Stop,
    /// Requests the current helper lifecycle state.
    Status,
}

impl HelperCommand {
    /// Validates command fields against length, character-set, traversal, and
    /// reserved-filename invariants.
    pub fn validate(&self) -> Result<(), ProtoError> {
        match self {
            Self::Start {
                session_id,
                profile,
            } => {
                validate_session_id(session_id)?;
                validate_profile_name(profile)?;
                Ok(())
            }
            Self::Stop | Self::Status => Ok(()),
        }
    }
}

/// Lifecycle events emitted by the elevated network helper back to the UI client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum HelperEvent {
    /// Helper accepted a start request and is probing or configuring the tunnel.
    Starting,
    /// Verified direct office connectivity; split tunnel is not required.
    OfficeDirect,
    /// Split tunnel is active with the assigned virtual IPv4 address.
    TunnelActive {
        /// Virtual tunnel interface IPv4 address assigned to this device.
        assigned_ip: Ipv4Addr,
    },
    /// Helper refused to modify routing due to a conflicting tunnel or subnet overlap.
    Conflict {
        /// Human-readable description of the detected conflict.
        reason: String,
    },
    /// Tunnel is torn down and helper is idle.
    Stopped,
    /// Helper encountered a structured error.
    Error {
        /// Machine-readable error code.
        code: String,
        /// Human-readable error summary.
        message: String,
    },
}

impl HelperEvent {
    /// Validates event fields against IP safety, non-emptiness, length, and
    /// control-character invariants.
    pub fn validate(&self) -> Result<(), ProtoError> {
        match self {
            Self::Starting | Self::OfficeDirect | Self::Stopped => Ok(()),
            Self::TunnelActive { assigned_ip } => validate_assigned_ip(*assigned_ip),
            Self::Conflict { reason } => validate_event_text(
                reason,
                MAX_REASON_LEN,
                "conflict reason must not be empty",
                "conflict reason exceeds max length",
                "conflict reason contains control chars",
            ),
            Self::Error { code, message } => {
                validate_error_code(code)?;
                validate_event_text(
                    message,
                    MAX_ERROR_MESSAGE_LEN,
                    "error message must not be empty",
                    "error message exceeds max length",
                    "error message contains control chars",
                )
            }
        }
    }
}

/// Encodes a message as a single newline-delimited JSON frame bounded by [`MAX_MESSAGE_BYTES`].
///
/// Low-level framing helper. Prefer [`encode_command`] or [`encode_event`] so
/// domain validation is enforced automatically.
pub fn encode_line<T: Serialize>(msg: &T) -> Result<Vec<u8>, ProtoError> {
    let mut bytes = serde_json::to_vec(msg)?;
    if bytes.contains(&b'\n') || bytes.contains(&b'\r') {
        return Err(ProtoError::EmbeddedNewline);
    }
    bytes.push(b'\n');
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(ProtoError::MessageTooLarge {
            len: bytes.len(),
            max: MAX_MESSAGE_BYTES,
        });
    }
    Ok(bytes)
}

/// Decodes a single newline-delimited JSON frame enforcing [`MAX_MESSAGE_BYTES`].
///
/// Low-level framing helper. Prefer [`decode_command`] or [`decode_event`] so
/// domain validation is enforced automatically.
pub fn decode_line<T: serde::de::DeserializeOwned>(frame: &[u8]) -> Result<T, ProtoError> {
    if frame.is_empty() {
        return Err(ProtoError::EmptyFrame);
    }
    if frame.len() > MAX_MESSAGE_BYTES {
        return Err(ProtoError::MessageTooLarge {
            len: frame.len(),
            max: MAX_MESSAGE_BYTES,
        });
    }
    let Some(without_lf) = frame.strip_suffix(b"\n") else {
        return Err(ProtoError::MissingNewline);
    };
    let body = without_lf.strip_suffix(b"\r").unwrap_or(without_lf);
    if body.is_empty() {
        return Err(ProtoError::EmptyFrame);
    }
    if body.contains(&b'\n') || body.contains(&b'\r') {
        return Err(ProtoError::EmbeddedNewline);
    }
    Ok(serde_json::from_slice(body)?)
}

/// Validates and encodes a [`HelperCommand`] into a framed JSON line.
pub fn encode_command(command: &HelperCommand) -> Result<Vec<u8>, ProtoError> {
    command.validate()?;
    encode_line(command)
}

/// Decodes and validates a [`HelperCommand`] from a framed JSON line.
pub fn decode_command(frame: &[u8]) -> Result<HelperCommand, ProtoError> {
    let command: HelperCommand = decode_line(frame)?;
    command.validate()?;
    Ok(command)
}

/// Validates and encodes a [`HelperEvent`] into a framed JSON line.
pub fn encode_event(event: &HelperEvent) -> Result<Vec<u8>, ProtoError> {
    event.validate()?;
    encode_line(event)
}

/// Decodes and validates a [`HelperEvent`] from a framed JSON line.
pub fn decode_event(frame: &[u8]) -> Result<HelperEvent, ProtoError> {
    let event: HelperEvent = decode_line(frame)?;
    event.validate()?;
    Ok(event)
}

/// Writes a single framed JSON message to a pipe, Unix domain socket, or byte stream.
///
/// Low-level framing helper that does **not** run domain validation on `msg`.
/// Always prefer [`write_command`] or [`write_event`] for helper IPC.
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, msg: &T) -> Result<(), ProtoError> {
    let bytes = encode_line(msg)?;
    writer.write_all(&bytes)?;
    writer.flush()?;
    Ok(())
}

/// Reads one bounded newline-delimited JSON frame from a buffered stream.
///
/// Returns `Ok(None)` on clean EOF. Reads at most `MAX_MESSAGE_BYTES + 1` bytes so an
/// untrusted peer cannot force unbounded memory allocation by omitting `\n`.
///
/// Low-level framing helper that does **not** run domain validation on the decoded value.
/// Always prefer [`read_command`] or [`read_event`] for helper IPC.
pub fn read_frame<R: BufRead, T: serde::de::DeserializeOwned>(
    reader: &mut R,
) -> Result<Option<T>, ProtoError> {
    let mut buf = Vec::new();
    let limit = (MAX_MESSAGE_BYTES + 1) as u64;
    let mut limited = reader.by_ref().take(limit);
    let bytes_read = limited.read_until(b'\n', &mut buf)?;
    if bytes_read == 0 {
        return Ok(None);
    }
    if buf.len() > MAX_MESSAGE_BYTES {
        return Err(ProtoError::MessageTooLarge {
            len: buf.len(),
            max: MAX_MESSAGE_BYTES,
        });
    }
    decode_line(&buf).map(Some)
}

/// Validates and writes a single [`HelperCommand`] frame to `writer`.
pub fn write_command<W: Write>(writer: &mut W, command: &HelperCommand) -> Result<(), ProtoError> {
    let bytes = encode_command(command)?;
    writer.write_all(&bytes)?;
    writer.flush()?;
    Ok(())
}

/// Reads and validates a single [`HelperCommand`] frame from `reader`.
///
/// Returns `Ok(None)` on clean EOF. Rejects oversized frames, unknown commands/fields,
/// and any command failing [`HelperCommand::validate`].
pub fn read_command<R: BufRead>(reader: &mut R) -> Result<Option<HelperCommand>, ProtoError> {
    let Some(command) = read_frame::<_, HelperCommand>(reader)? else {
        return Ok(None);
    };
    command.validate()?;
    Ok(Some(command))
}

/// Validates and writes a single [`HelperEvent`] frame to `writer`.
pub fn write_event<W: Write>(writer: &mut W, event: &HelperEvent) -> Result<(), ProtoError> {
    let bytes = encode_event(event)?;
    writer.write_all(&bytes)?;
    writer.flush()?;
    Ok(())
}

/// Reads and validates a single [`HelperEvent`] frame from `reader`.
///
/// Returns `Ok(None)` on clean EOF. Rejects oversized frames, unknown events/fields,
/// and any event failing [`HelperEvent::validate`].
pub fn read_event<R: BufRead>(reader: &mut R) -> Result<Option<HelperEvent>, ProtoError> {
    let Some(event) = read_frame::<_, HelperEvent>(reader)? else {
        return Ok(None);
    };
    event.validate()?;
    Ok(Some(event))
}

fn validate_session_id(session_id: &str) -> Result<(), ProtoError> {
    if session_id.trim().is_empty() {
        return Err(ProtoError::InvalidCommand("session_id must not be empty"));
    }
    if session_id.len() > MAX_SESSION_ID_LEN {
        return Err(ProtoError::InvalidCommand("session_id exceeds max length"));
    }
    if session_id.chars().any(char::is_control) {
        return Err(ProtoError::InvalidCommand("session_id has control chars"));
    }
    Ok(())
}

fn validate_profile_name(profile: &str) -> Result<(), ProtoError> {
    if profile.is_empty() {
        return Err(ProtoError::InvalidCommand("profile must not be empty"));
    }
    if profile.len() > MAX_PROFILE_LEN {
        return Err(ProtoError::InvalidCommand("profile exceeds max length"));
    }
    let Some(&first) = profile.as_bytes().first() else {
        return Err(ProtoError::InvalidCommand("profile must not be empty"));
    };
    if !first.is_ascii_alphanumeric() {
        return Err(ProtoError::InvalidCommand(
            "profile must start with an ASCII alphanumeric character",
        ));
    }
    if profile.ends_with('.') {
        return Err(ProtoError::InvalidCommand(
            "profile must not end with a dot",
        ));
    }
    if !profile.bytes().all(is_profile_byte) || profile.contains("..") {
        return Err(ProtoError::InvalidCommand("profile contains invalid chars"));
    }
    let stem = profile.split('.').next().unwrap_or(profile);
    if is_windows_reserved_device_name(stem) {
        return Err(ProtoError::InvalidCommand(
            "profile must not use a Windows reserved device name",
        ));
    }
    Ok(())
}

fn is_profile_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
}

fn is_windows_reserved_device_name(stem: &str) -> bool {
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn validate_assigned_ip(ip: Ipv4Addr) -> Result<(), ProtoError> {
    if ip.is_unspecified()
        || ip.octets()[0] == 0
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.octets()[0] >= 240
    {
        return Err(ProtoError::InvalidEvent(
            "assigned_ip must be a usable unicast IPv4 address",
        ));
    }
    Ok(())
}

fn validate_error_code(code: &str) -> Result<(), ProtoError> {
    if code.trim().is_empty() {
        return Err(ProtoError::InvalidEvent("error code must not be empty"));
    }
    if code.len() > MAX_ERROR_CODE_LEN {
        return Err(ProtoError::InvalidEvent("error code exceeds max length"));
    }
    if code.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(ProtoError::InvalidEvent(
            "error code must not contain whitespace or control chars",
        ));
    }
    Ok(())
}

fn validate_event_text(
    text: &str,
    max_len: usize,
    empty_err: &'static str,
    len_err: &'static str,
    ctrl_err: &'static str,
) -> Result<(), ProtoError> {
    if text.trim().is_empty() {
        return Err(ProtoError::InvalidEvent(empty_err));
    }
    if text.len() > max_len {
        return Err(ProtoError::InvalidEvent(len_err));
    }
    if text.chars().any(char::is_control) {
        return Err(ProtoError::InvalidEvent(ctrl_err));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn command_round_trip() {
        let commands = [
            HelperCommand::Start {
                session_id: "sess-0194".to_string(),
                profile: "corp-split.v1".to_string(),
            },
            HelperCommand::Stop,
            HelperCommand::Status,
        ];

        for cmd in &commands {
            let encoded = encode_command(cmd).unwrap();
            assert!(encoded.ends_with(b"\n"));
            assert!(encoded.len() <= MAX_MESSAGE_BYTES);
            let decoded = decode_command(&encoded).unwrap();
            assert_eq!(&decoded, cmd);
        }
    }

    #[test]
    fn event_round_trip() {
        let events = [
            HelperEvent::Starting,
            HelperEvent::OfficeDirect,
            HelperEvent::TunnelActive {
                assigned_ip: Ipv4Addr::new(192, 0, 2, 10),
            },
            HelperEvent::Conflict {
                reason: "conflicting tunnel active".to_string(),
            },
            HelperEvent::Stopped,
            HelperEvent::Error {
                code: "policy_denied".to_string(),
                message: "profile failed validation".to_string(),
            },
        ];

        for event in &events {
            let encoded = encode_event(event).unwrap();
            let decoded = decode_event(&encoded).unwrap();
            assert_eq!(&decoded, event);
        }
    }

    #[test]
    fn rejects_unknown_commands_injected_fields_and_invalid_profile_names() {
        let raw_route = r#"{"type":"add_route","cidr":"0.0.0.0/0"}"#;
        let framed_route = format!("{raw_route}\n");
        let res = decode_command(framed_route.as_bytes());
        assert!(matches!(res, Err(ProtoError::Json(_))));

        let raw_dns = r#"{"type":"start","session_id":"s1","profile":"p1","dns":"192.0.2.53"}"#;
        let framed_dns = format!("{raw_dns}\n");
        let res = decode_command(framed_dns.as_bytes());
        assert!(matches!(res, Err(ProtoError::Json(_))));

        let bad_profiles = [
            "",
            ".",
            "..",
            ".hidden",
            "profile.",
            "-leading-dash",
            "_leading_underscore",
            "../etc/policy",
            "dir/profile",
            "dir\\profile",
            "a..b",
            "CON",
            "con",
            "Prn.json",
            "aux.v1",
            "NUL",
            "nul.cfg",
            "COM1",
            "com9.profile",
            "LPT1",
            "lpt9.v1",
        ];
        for bad in bad_profiles {
            let cmd = HelperCommand::Start {
                session_id: "s1".to_string(),
                profile: bad.to_string(),
            };
            assert!(
                matches!(encode_command(&cmd), Err(ProtoError::InvalidCommand(_))),
                "profile {bad:?} should be rejected"
            );
        }

        // Names merely starting with reserved prefixes remain valid.
        for good in ["console", "com10", "lpt10", "corp-split.v1", "0default"] {
            let cmd = HelperCommand::Start {
                session_id: "s1".to_string(),
                profile: good.to_string(),
            };
            assert!(
                encode_command(&cmd).is_ok(),
                "profile {good:?} should be accepted"
            );
        }

        let bad_session = HelperCommand::Start {
            session_id: "sess\n1".to_string(),
            profile: "default".to_string(),
        };
        assert!(matches!(
            encode_command(&bad_session),
            Err(ProtoError::InvalidCommand(_))
        ));
    }

    #[test]
    fn validates_helper_events_on_encode_decode_and_streams() {
        let invalid_ips = [
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::new(0, 1, 2, 3),
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(169, 254, 1, 1),
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::new(240, 0, 0, 1),
            Ipv4Addr::new(255, 255, 255, 255),
        ];
        for ip in invalid_ips {
            let ev = HelperEvent::TunnelActive { assigned_ip: ip };
            assert!(
                matches!(encode_event(&ev), Err(ProtoError::InvalidEvent(_))),
                "assigned_ip {ip} should be rejected"
            );
            let raw = format!("{{\"type\":\"tunnel_active\",\"assigned_ip\":\"{ip}\"}}\n");
            assert!(matches!(
                decode_event(raw.as_bytes()),
                Err(ProtoError::InvalidEvent(_))
            ));
            let mut reader = Cursor::new(raw.into_bytes());
            assert!(matches!(
                read_event(&mut reader),
                Err(ProtoError::InvalidEvent(_))
            ));
        }

        let invalid_events = [
            HelperEvent::Conflict {
                reason: "   ".to_string(),
            },
            HelperEvent::Conflict {
                reason: "line1\nline2".to_string(),
            },
            HelperEvent::Conflict {
                reason: "x".repeat(MAX_REASON_LEN + 1),
            },
            HelperEvent::Error {
                code: "".to_string(),
                message: "valid".to_string(),
            },
            HelperEvent::Error {
                code: "bad code".to_string(),
                message: "valid".to_string(),
            },
            HelperEvent::Error {
                code: "err\0code".to_string(),
                message: "valid".to_string(),
            },
            HelperEvent::Error {
                code: "c".repeat(MAX_ERROR_CODE_LEN + 1),
                message: "valid".to_string(),
            },
            HelperEvent::Error {
                code: "err".to_string(),
                message: "   ".to_string(),
            },
            HelperEvent::Error {
                code: "err".to_string(),
                message: "bad\rmsg".to_string(),
            },
            HelperEvent::Error {
                code: "err".to_string(),
                message: "m".repeat(MAX_ERROR_MESSAGE_LEN + 1),
            },
        ];

        for ev in invalid_events {
            assert!(
                matches!(encode_event(&ev), Err(ProtoError::InvalidEvent(_))),
                "expected InvalidEvent for {ev:?}"
            );
            let mut sink = Vec::new();
            assert!(matches!(
                write_event(&mut sink, &ev),
                Err(ProtoError::InvalidEvent(_))
            ));
            // Also verify wire bytes bypassing write_event are still caught by read_event!
            let raw = encode_line(&ev).unwrap();
            assert!(matches!(
                decode_event(&raw),
                Err(ProtoError::InvalidEvent(_))
            ));
            let mut reader = Cursor::new(raw);
            assert!(matches!(
                read_event(&mut reader),
                Err(ProtoError::InvalidEvent(_))
            ));
        }
    }

    #[test]
    fn enforces_max_message_size_and_line_framing() {
        let oversized_event = HelperEvent::Error {
            code: "err".to_string(),
            message: "x".repeat(MAX_MESSAGE_BYTES),
        };
        // Domain validation rejects oversized message strings before framing.
        assert!(matches!(
            encode_event(&oversized_event),
            Err(ProtoError::InvalidEvent(_))
        ));
        // Raw framing layer independently enforces MAX_MESSAGE_BYTES.
        assert!(matches!(
            encode_line(&oversized_event),
            Err(ProtoError::MessageTooLarge { .. })
        ));

        let mut oversized_raw = vec![b' '; MAX_MESSAGE_BYTES];
        oversized_raw.push(b'\n');
        let res = decode_event(&oversized_raw);
        assert!(matches!(res, Err(ProtoError::MessageTooLarge { .. })));

        let res = decode_command(b"{\"type\":\"status\"}");
        assert!(matches!(res, Err(ProtoError::MissingNewline)));

        let smuggled = b"{\"type\":\"stop\"}\n{\"type\":\"status\"}\n";
        let res = decode_command(smuggled);
        assert!(matches!(res, Err(ProtoError::EmbeddedNewline)));

        let res = decode_command(b"");
        assert!(matches!(res, Err(ProtoError::EmptyFrame)));

        let res = decode_command(b"\n");
        assert!(matches!(res, Err(ProtoError::EmptyFrame)));

        let crlf_cmd = decode_command(b"{\"type\":\"status\"}\r\n").unwrap();
        assert_eq!(crlf_cmd, HelperCommand::Status);
    }

    #[test]
    fn validated_stream_helpers_prevent_validation_bypass() {
        let mut wire = Vec::new();
        let start = HelperCommand::Start {
            session_id: "sess-1".to_string(),
            profile: "default".to_string(),
        };
        write_command(&mut wire, &start).unwrap();
        write_command(&mut wire, &HelperCommand::Status).unwrap();

        let mut reader = Cursor::new(wire);
        assert_eq!(read_command(&mut reader).unwrap(), Some(start));
        assert_eq!(
            read_command(&mut reader).unwrap(),
            Some(HelperCommand::Status)
        );
        assert_eq!(read_command(&mut reader).unwrap(), None);

        // Regression test: an untrusted peer crafting a raw traversal frame on the wire
        // MUST be rejected by read_command (fixing the bypass when using raw read_frame).
        let malicious_wire =
            b"{\"type\":\"start\",\"session_id\":\"s1\",\"profile\":\"../etc/policy\"}\n";
        let mut malicious_reader = Cursor::new(&malicious_wire[..]);
        assert!(matches!(
            read_command(&mut malicious_reader),
            Err(ProtoError::InvalidCommand(_))
        ));

        let reserved_wire =
            b"{\"type\":\"start\",\"session_id\":\"s1\",\"profile\":\"CON.json\"}\n";
        let mut reserved_reader = Cursor::new(&reserved_wire[..]);
        assert!(matches!(
            read_command(&mut reserved_reader),
            Err(ProtoError::InvalidCommand(_))
        ));

        // Write side rejects invalid commands before touching the underlying stream.
        let mut sink = Vec::new();
        let bad_cmd = HelperCommand::Start {
            session_id: "s1".to_string(),
            profile: ".hidden".to_string(),
        };
        assert!(matches!(
            write_command(&mut sink, &bad_cmd),
            Err(ProtoError::InvalidCommand(_))
        ));
        assert!(sink.is_empty());

        // Validated event stream round-trip.
        let mut ev_wire = Vec::new();
        let active = HelperEvent::TunnelActive {
            assigned_ip: Ipv4Addr::new(192, 0, 2, 10),
        };
        write_event(&mut ev_wire, &HelperEvent::Starting).unwrap();
        write_event(&mut ev_wire, &active).unwrap();
        write_event(&mut ev_wire, &HelperEvent::Stopped).unwrap();

        let mut ev_reader = Cursor::new(ev_wire);
        assert_eq!(
            read_event(&mut ev_reader).unwrap(),
            Some(HelperEvent::Starting)
        );
        assert_eq!(read_event(&mut ev_reader).unwrap(), Some(active));
        assert_eq!(
            read_event(&mut ev_reader).unwrap(),
            Some(HelperEvent::Stopped)
        );
        assert_eq!(read_event(&mut ev_reader).unwrap(), None);

        let huge_without_newline = vec![b'a'; MAX_MESSAGE_BYTES + 64];
        let mut bounded_reader = Cursor::new(huge_without_newline);
        assert!(matches!(
            read_command(&mut bounded_reader),
            Err(ProtoError::MessageTooLarge { .. })
        ));
    }
}
