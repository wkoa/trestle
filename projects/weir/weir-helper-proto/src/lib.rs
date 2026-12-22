//! Weir Helper Protocol: fixed-surface newline-delimited JSON IPC contract
//! between an unprivileged UI client and an on-demand elevated network helper.
//!
//! By design, [`HelperCommand`] exposes only high-level lifecycle operations
//! (`Start`, `Stop`, `Status`) and rejects unknown fields or arbitrary route,
//! DNS, or proxy mutation requests.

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

/// Errors returned when validating, encoding, decoding, or framing helper IPC messages.
#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("IPC frame is empty")]
    EmptyFrame,
    #[error("IPC frame exceeds maximum size ({len} > {max} bytes)")]
    MessageTooLarge { len: usize, max: usize },
    #[error("IPC frame must end with a newline delimiter")]
    MissingNewline,
    #[error("IPC frame must not contain embedded newline characters")]
    EmbeddedNewline,
    #[error("invalid helper command: {0}")]
    InvalidCommand(&'static str),
    #[error("JSON codec error: {0}")]
    Json(#[from] serde_json::Error),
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
    /// Validates command fields against length and character-set invariants.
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
    TunnelActive { assigned_ip: Ipv4Addr },
    /// Helper refused to modify routing due to a conflicting tunnel or subnet overlap.
    Conflict { reason: String },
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

/// Encodes a message as a single newline-delimited JSON frame bounded by [`MAX_MESSAGE_BYTES`].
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

/// Encodes a [`HelperEvent`] into a framed JSON line.
pub fn encode_event(event: &HelperEvent) -> Result<Vec<u8>, ProtoError> {
    encode_line(event)
}

/// Decodes a [`HelperEvent`] from a framed JSON line.
pub fn decode_event(frame: &[u8]) -> Result<HelperEvent, ProtoError> {
    decode_line(frame)
}

/// Writes a single framed JSON message to a pipe, Unix domain socket, or byte stream.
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

fn validate_session_id(session_id: &str) -> Result<(), ProtoError> {
    if session_id.trim().is_empty() {
        return Err(ProtoError::InvalidCommand("session_id must not be empty"));
    }
    if session_id.len() > MAX_SESSION_ID_LEN {
        return Err(ProtoError::InvalidCommand("session_id exceeds max length"));
    }
    if session_id.bytes().any(|b| b.is_ascii_control()) {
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
    if !profile.bytes().all(is_profile_byte) || profile == "." || profile.contains("..") {
        return Err(ProtoError::InvalidCommand("profile contains invalid chars"));
    }
    Ok(())
}

fn is_profile_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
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
    fn rejects_unknown_commands_and_injected_fields() {
        let raw_route = r#"{"type":"add_route","cidr":"0.0.0.0/0"}"#;
        let framed_route = format!("{raw_route}\n");
        let res = decode_command(framed_route.as_bytes());
        assert!(matches!(res, Err(ProtoError::Json(_))));

        let raw_dns = r#"{"type":"start","session_id":"s1","profile":"p1","dns":"192.0.2.53"}"#;
        let framed_dns = format!("{raw_dns}\n");
        let res = decode_command(framed_dns.as_bytes());
        assert!(matches!(res, Err(ProtoError::Json(_))));

        let traversal = HelperCommand::Start {
            session_id: "s1".to_string(),
            profile: "../etc/policy".to_string(),
        };
        let res = encode_command(&traversal);
        assert!(matches!(res, Err(ProtoError::InvalidCommand(_))));

        let bad_session = HelperCommand::Start {
            session_id: "sess\n1".to_string(),
            profile: "default".to_string(),
        };
        let res = encode_command(&bad_session);
        assert!(matches!(res, Err(ProtoError::InvalidCommand(_))));
    }

    #[test]
    fn enforces_max_message_size_and_line_framing() {
        let oversized_event = HelperEvent::Error {
            code: "err".to_string(),
            message: "x".repeat(MAX_MESSAGE_BYTES),
        };
        let res = encode_event(&oversized_event);
        assert!(matches!(res, Err(ProtoError::MessageTooLarge { .. })));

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
    fn stream_read_write_handles_multiple_frames_and_oversized_input() {
        let mut wire = Vec::new();
        let start = HelperCommand::Start {
            session_id: "sess-1".to_string(),
            profile: "default".to_string(),
        };
        write_frame(&mut wire, &start).unwrap();
        write_frame(&mut wire, &HelperCommand::Status).unwrap();

        let mut reader = Cursor::new(wire);
        let first: Option<HelperCommand> = read_frame(&mut reader).unwrap();
        let second: Option<HelperCommand> = read_frame(&mut reader).unwrap();
        let eof: Option<HelperCommand> = read_frame(&mut reader).unwrap();
        assert_eq!(first, Some(start));
        assert_eq!(second, Some(HelperCommand::Status));
        assert_eq!(eof, None);

        let huge_without_newline = vec![b'a'; MAX_MESSAGE_BYTES + 64];
        let mut bounded_reader = Cursor::new(huge_without_newline);
        let err: Result<Option<HelperCommand>, ProtoError> = read_frame(&mut bounded_reader);
        assert!(matches!(err, Err(ProtoError::MessageTooLarge { .. })));
    }
}
