//! Telepane RTC: transport-agnostic WebRTC session configuration, secret-safe
//! ICE credentials, DataChannel abstraction, and an in-memory bidirectional
//! loopback transport for deterministic end-to-end protocol testing without
//! live STUN/TURN servers.
//!
//! # Example
//!
//! ```
//! use telepane_proto::{ControlMessage, MAX_WIRE_FRAME_BYTES};
//! use telepane_rtc::{
//!     recv_framed, send_framed, IceServerConfig, InMemoryLoopbackChannel, RtcSessionConfig,
//! };
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
//! rt.block_on(async {
//!     let config = RtcSessionConfig {
//!         ice_servers: vec![IceServerConfig {
//!             urls: vec!["turns:turn.example.com:5349".to_string()],
//!             username: Some("demo".to_string()),
//!             credential: Some("ephemeral-token".to_string()),
//!         }],
//!         force_relay: true,
//!         data_channel_label: "telepane-control".to_string(),
//!         max_message_bytes: MAX_WIRE_FRAME_BYTES,
//!     };
//!     let (controller, host) = InMemoryLoopbackChannel::pair_with_config(&config, 8)?;
//!     let ping = ControlMessage::KeepAlive { timestamp_ms: 100 };
//!     send_framed(&controller, &ping).await?;
//!     let received: ControlMessage = recv_framed(&host).await?;
//!     assert_eq!(received, ping);
//!     Ok::<(), Box<dyn std::error::Error>>(())
//! })?;
//! # Ok(())
//! # }
//! ```

use std::fmt;
use std::sync::atomic::{AtomicU8, Ordering};

use async_trait::async_trait;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use telepane_proto::{
    decode_frame, encode_frame, CodecError, FRAME_HEADER_LEN, MAX_WIRE_FRAME_BYTES,
};
use thiserror::Error;
use tokio::sync::{mpsc, Mutex};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Minimum valid `max_message_bytes` setting (4-byte frame header + minimum 2-byte JSON payload).
pub const MIN_MESSAGE_BYTES: usize = FRAME_HEADER_LEN + 2;

/// ICE server endpoint (STUN or TURN) used during WebRTC peer negotiation.
///
/// Implements [`Zeroize`] and [`ZeroizeOnDrop`] so any configured TURN
/// `credential` is scrubbed from memory on drop, and redacts `credential` in
/// [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IceServerConfig {
    /// One or more `stun:`, `stuns:`, `turn:`, or `turns:` server URLs.
    pub urls: Vec<String>,
    /// Optional TURN authentication username.
    pub username: Option<String>,
    /// Optional TURN authentication credential (redacted in `Debug`, zeroized on drop).
    pub credential: Option<String>,
}

impl Zeroize for IceServerConfig {
    fn zeroize(&mut self) {
        if let Some(mut secret) = self.credential.take() {
            secret.zeroize();
        }
    }
}

impl Drop for IceServerConfig {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for IceServerConfig {}

impl fmt::Debug for IceServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted = self.credential.as_ref().map(|_| "<redacted>");
        f.debug_struct("IceServerConfig")
            .field("urls", &self.urls)
            .field("username", &self.username)
            .field("credential", &redacted)
            .finish()
    }
}

/// Configuration for establishing a Telepane RTC peer connection and control DataChannel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RtcSessionConfig {
    /// Configured STUN/TURN ICE servers.
    pub ice_servers: Vec<IceServerConfig>,
    /// When `true`, forces all media and control traffic through a TURN relay server.
    pub force_relay: bool,
    /// DataChannel label used for framed Telepane control messages.
    pub data_channel_label: String,
    /// Maximum single wire frame size accepted on the DataChannel.
    pub max_message_bytes: usize,
}

impl Default for RtcSessionConfig {
    fn default() -> Self {
        Self {
            ice_servers: Vec::new(),
            force_relay: false,
            data_channel_label: "telepane-control".to_string(),
            max_message_bytes: MAX_WIRE_FRAME_BYTES,
        }
    }
}

fn validate_ice_url(url: &str) -> Result<bool, RtcError> {
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(RtcError::InvalidConfig(format!(
            "ICE server URL must not contain whitespace or control characters: {url:?}"
        )));
    }
    let (rest, is_relay) = if let Some(rest) = url.strip_prefix("stun:") {
        (rest, false)
    } else if let Some(rest) = url.strip_prefix("stuns:") {
        (rest, false)
    } else if let Some(rest) = url.strip_prefix("turn:") {
        (rest, true)
    } else if let Some(rest) = url.strip_prefix("turns:") {
        (rest, true)
    } else {
        return Err(RtcError::InvalidConfig(format!(
            "unsupported ICE server URL scheme: {url}"
        )));
    };

    let authority = rest.split('?').next().unwrap_or("");
    let (host, port_opt) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, trailing)) = after_open.split_once(']') else {
            return Err(RtcError::InvalidConfig(format!(
                "ICE server URL has malformed IPv6 host: {url}"
            )));
        };
        if trailing.is_empty() {
            (ipv6, None)
        } else if let Some(port) = trailing.strip_prefix(':') {
            (ipv6, Some(port))
        } else {
            return Err(RtcError::InvalidConfig(format!(
                "ICE server URL has invalid characters after IPv6 host: {url}"
            )));
        }
    } else if let Some((host, port)) = authority.split_once(':') {
        (host, Some(port))
    } else {
        (authority, None)
    };

    if host.is_empty() {
        return Err(RtcError::InvalidConfig(format!(
            "ICE server URL must specify a non-empty host: {url}"
        )));
    }
    if let Some(port) = port_opt {
        let valid_port = port.parse::<u16>().is_ok_and(|p| p > 0);
        if !valid_port {
            return Err(RtcError::InvalidConfig(format!(
                "ICE server URL has invalid port `{port}`: {url}"
            )));
        }
    }
    Ok(is_relay)
}

impl RtcSessionConfig {
    /// Validates DataChannel label, wire frame size bounds, ICE server URLs, and
    /// relay configuration consistency.
    ///
    /// # Examples
    ///
    /// ```
    /// use telepane_rtc::{IceServerConfig, RtcError, RtcSessionConfig};
    ///
    /// let relay_without_turn = RtcSessionConfig {
    ///     ice_servers: vec![IceServerConfig {
    ///         urls: vec!["stun:stun.example.com:3478".to_string()],
    ///         username: None,
    ///         credential: None,
    ///     }],
    ///     force_relay: true,
    ///     ..RtcSessionConfig::default()
    /// };
    /// assert!(matches!(
    ///     relay_without_turn.validate(),
    ///     Err(RtcError::InvalidConfig(_))
    /// ));
    /// ```
    pub fn validate(&self) -> Result<(), RtcError> {
        if self.data_channel_label.trim().is_empty() {
            let msg = "data_channel_label must not be empty".to_string();
            return Err(RtcError::InvalidConfig(msg));
        }
        if self.max_message_bytes < MIN_MESSAGE_BYTES {
            let msg = format!(
                "max_message_bytes ({}) must be at least {MIN_MESSAGE_BYTES}",
                self.max_message_bytes
            );
            return Err(RtcError::InvalidConfig(msg));
        }
        if self.max_message_bytes > MAX_WIRE_FRAME_BYTES {
            let msg = format!(
                "max_message_bytes ({}) must not exceed {MAX_WIRE_FRAME_BYTES}",
                self.max_message_bytes
            );
            return Err(RtcError::InvalidConfig(msg));
        }

        let mut has_relay_server = false;
        for server in &self.ice_servers {
            if server.urls.is_empty() {
                let msg = "each ICE server must declare at least one URL".to_string();
                return Err(RtcError::InvalidConfig(msg));
            }
            for url in &server.urls {
                if validate_ice_url(url)? {
                    has_relay_server = true;
                }
            }
        }
        if self.force_relay && !has_relay_server {
            let msg =
                "force_relay requires at least one turn: or turns: ICE server URL".to_string();
            return Err(RtcError::InvalidConfig(msg));
        }
        Ok(())
    }
}

/// Lifecycle state of an RTC transport or DataChannel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    /// Transport has been created but not yet started connecting.
    New,
    /// ICE/DTLS/SCTP handshake is currently in progress.
    Connecting,
    /// DataChannel is open and ready for bidirectional framed traffic.
    Connected,
    /// Peer connectivity dropped temporarily and may attempt recovery.
    Disconnected,
    /// Transport encountered an unrecoverable ICE or DTLS failure.
    Failed,
    /// Transport was explicitly closed and will no longer transfer data.
    Closed,
}

fn encode_state(state: ConnectionState) -> u8 {
    match state {
        ConnectionState::New => 0,
        ConnectionState::Connecting => 1,
        ConnectionState::Connected => 2,
        ConnectionState::Disconnected => 3,
        ConnectionState::Failed => 4,
        ConnectionState::Closed => 5,
    }
}

fn decode_state(raw: u8) -> ConnectionState {
    match raw {
        0 => ConnectionState::New,
        1 => ConnectionState::Connecting,
        2 => ConnectionState::Connected,
        3 => ConnectionState::Disconnected,
        4 => ConnectionState::Failed,
        _ => ConnectionState::Closed,
    }
}

/// Errors produced by RTC session setup or DataChannel I/O.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RtcError {
    /// Configuration failed validation checks.
    #[error("invalid RTC session configuration: {0}")]
    InvalidConfig(String),
    /// Attempted to send or receive on a closed DataChannel.
    #[error("data channel is closed")]
    ChannelClosed,
    /// Outbound payload exceeded the configured `max_message_bytes` limit.
    #[error("message payload exceeds maximum allowed size ({size} > {max})")]
    MessageTooLarge {
        /// Actual payload size in bytes.
        size: usize,
        /// Configured maximum wire message size in bytes.
        max: usize,
    },
    /// Protocol frame encoding or decoding failed.
    #[error("protocol codec error: {0}")]
    Codec(#[from] CodecError),
    /// Underlying transport backend error.
    #[error("transport error: {0}")]
    Transport(String),
}

/// Transport-agnostic asynchronous binary DataChannel contract.
#[async_trait]
pub trait DataChannelTransport: Send + Sync {
    /// Returns the negotiated DataChannel label.
    fn label(&self) -> &str;

    /// Returns the current connection lifecycle state.
    fn state(&self) -> ConnectionState;

    /// Sends a single framed binary message over the DataChannel.
    async fn send_bytes(&self, payload: Vec<u8>) -> Result<(), RtcError>;

    /// Receives the next binary message from the DataChannel.
    async fn recv_bytes(&self) -> Result<Vec<u8>, RtcError>;

    /// Closes the DataChannel and transitions it to [`ConnectionState::Closed`].
    async fn close(&self) -> Result<(), RtcError>;
}

/// Encodes `message` with [`telepane_proto::encode_frame`] and sends it over `channel`.
pub async fn send_framed<T, M>(channel: &T, message: &M) -> Result<(), RtcError>
where
    T: DataChannelTransport + ?Sized,
    M: Serialize,
{
    let frame = encode_frame(message)?;
    channel.send_bytes(frame).await
}

/// Receives a single binary frame from `channel` and decodes it via
/// [`telepane_proto::decode_frame`].
pub async fn recv_framed<T, M>(channel: &T) -> Result<M, RtcError>
where
    T: DataChannelTransport + ?Sized,
    M: DeserializeOwned,
{
    let frame = channel.recv_bytes().await?;
    Ok(decode_frame(&frame)?)
}

/// Bidirectional in-memory [`DataChannelTransport`] backed by `tokio::sync::mpsc`
/// for deterministic end-to-end testing without live STUN/TURN infrastructure.
pub struct InMemoryLoopbackChannel {
    label: String,
    max_message_bytes: usize,
    tx: Mutex<Option<mpsc::Sender<Vec<u8>>>>,
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    state: AtomicU8,
}

impl fmt::Debug for InMemoryLoopbackChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryLoopbackChannel")
            .field("label", &self.label)
            .field("max_message_bytes", &self.max_message_bytes)
            .field("state", &self.state())
            .finish_non_exhaustive()
    }
}

impl InMemoryLoopbackChannel {
    /// Creates a connected pair of in-memory bidirectional channels with bounded `capacity`.
    pub fn pair(label: impl Into<String>, capacity: usize) -> (Self, Self) {
        Self::build_pair(label.into(), MAX_WIRE_FRAME_BYTES, capacity)
    }

    /// Validates `config` and creates a connected pair of loopback channels using its settings.
    pub fn pair_with_config(
        config: &RtcSessionConfig,
        capacity: usize,
    ) -> Result<(Self, Self), RtcError> {
        config.validate()?;
        let label = config.data_channel_label.clone();
        let max_bytes = config.max_message_bytes;
        Ok(Self::build_pair(label, max_bytes, capacity))
    }

    fn build_pair(label: String, max_message_bytes: usize, capacity: usize) -> (Self, Self) {
        let cap = capacity.max(1);
        let (a_tx, b_rx) = mpsc::channel(cap);
        let (b_tx, a_rx) = mpsc::channel(cap);
        let side_a = Self {
            label: label.clone(),
            max_message_bytes,
            tx: Mutex::new(Some(a_tx)),
            rx: Mutex::new(a_rx),
            state: AtomicU8::new(encode_state(ConnectionState::Connected)),
        };
        let side_b = Self {
            label,
            max_message_bytes,
            tx: Mutex::new(Some(b_tx)),
            rx: Mutex::new(b_rx),
            state: AtomicU8::new(encode_state(ConnectionState::Connected)),
        };
        (side_a, side_b)
    }

    fn set_state(&self, state: ConnectionState) {
        self.state.store(encode_state(state), Ordering::SeqCst);
    }
}

#[async_trait]
impl DataChannelTransport for InMemoryLoopbackChannel {
    fn label(&self) -> &str {
        &self.label
    }

    fn state(&self) -> ConnectionState {
        decode_state(self.state.load(Ordering::SeqCst))
    }

    async fn send_bytes(&self, payload: Vec<u8>) -> Result<(), RtcError> {
        if self.state() == ConnectionState::Closed {
            return Err(RtcError::ChannelClosed);
        }
        if payload.len() > self.max_message_bytes {
            return Err(RtcError::MessageTooLarge {
                size: payload.len(),
                max: self.max_message_bytes,
            });
        }
        let sender = {
            let guard = self.tx.lock().await;
            guard.clone().ok_or(RtcError::ChannelClosed)?
        };
        match sender.send(payload).await {
            Ok(()) => Ok(()),
            Err(_) => {
                self.set_state(ConnectionState::Closed);
                Err(RtcError::ChannelClosed)
            }
        }
    }

    async fn recv_bytes(&self) -> Result<Vec<u8>, RtcError> {
        let mut rx = self.rx.lock().await;
        match rx.recv().await {
            Some(bytes) => Ok(bytes),
            None => {
                self.set_state(ConnectionState::Closed);
                Err(RtcError::ChannelClosed)
            }
        }
    }

    async fn close(&self) -> Result<(), RtcError> {
        self.set_state(ConnectionState::Closed);
        {
            let mut tx = self.tx.lock().await;
            let _ = tx.take();
        }
        let mut rx = self.rx.lock().await;
        rx.close();
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use telepane_proto::{ButtonState, ConsentMode, ControlMessage, DisplayDescriptor, KeyMode};
    use telepane_proto::{
        KeyState, MouseButton, SessionNegotiation, SessionRole, PROTOCOL_VERSION,
    };

    fn assert_zeroize_traits<T: Zeroize + ZeroizeOnDrop>() {}

    #[tokio::test]
    async fn loopback_transfers_framed_negotiation_and_control_messages_end_to_end() {
        let config = RtcSessionConfig {
            ice_servers: vec![IceServerConfig {
                urls: vec![
                    "stun:stun.example.com:3478".into(),
                    "turn:192.0.2.1:3478".into(),
                ],
                username: Some("demo".into()),
                credential: Some("ephemeral-token".into()),
            }],
            force_relay: false,
            data_channel_label: "telepane-control".into(),
            max_message_bytes: MAX_WIRE_FRAME_BYTES,
        };

        let pair = InMemoryLoopbackChannel::pair_with_config(&config, 16);
        let (controller, host) = pair.unwrap();
        assert_eq!(controller.label(), "telepane-control");
        assert_eq!(controller.state(), ConnectionState::Connected);
        assert_eq!(host.state(), ConnectionState::Connected);

        let handshake = SessionNegotiation {
            protocol_version: PROTOCOL_VERSION,
            role: SessionRole::Host,
            consent_mode: ConsentMode::PasswordOrManual,
            displays: vec![DisplayDescriptor {
                id: 0,
                width: 1920,
                height: 1080,
                scale_factor: 1.0,
                is_primary: true,
            }],
            supports_clipboard: true,
        };
        send_framed(&host, &handshake).await.unwrap();
        let recv_handshake: SessionNegotiation = recv_framed(&controller).await.unwrap();
        assert_eq!(recv_handshake, handshake);

        let outbound = [
            ControlMessage::PointerMove {
                display_id: 0,
                x_norm: 0.4,
                y_norm: 0.6,
            },
            ControlMessage::PointerButton {
                button: MouseButton::Left,
                state: ButtonState::Pressed,
            },
            ControlMessage::KeyEvent {
                code: 0x1E,
                mode: KeyMode::ScancodeMap,
                state: KeyState::Down,
                is_modifier: false,
            },
            ControlMessage::TextSequence {
                text: "status check".into(),
            },
            ControlMessage::KeepAlive {
                timestamp_ms: 1_234_567,
            },
        ];

        for msg in &outbound {
            send_framed(&controller, msg).await.unwrap();
        }
        for expected in &outbound {
            let received: ControlMessage = recv_framed(&host).await.unwrap();
            assert_eq!(&received, expected);
        }

        let reply = ControlMessage::SessionClose {
            reason: "completed".into(),
        };
        send_framed(&host, &reply).await.unwrap();
        let received_reply: ControlMessage = recv_framed(&controller).await.unwrap();
        assert_eq!(received_reply, reply);
    }

    #[tokio::test]
    async fn loopback_rejects_oversized_messages_and_handles_close() {
        let config = RtcSessionConfig {
            max_message_bytes: 1024,
            ..RtcSessionConfig::default()
        };
        let pair = InMemoryLoopbackChannel::pair_with_config(&config, 4);
        let (a, b) = pair.unwrap();

        let err = a.send_bytes(vec![0_u8; 1025]).await.unwrap_err();
        let expected = RtcError::MessageTooLarge {
            size: 1025,
            max: 1024,
        };
        assert_eq!(err, expected);

        a.close().await.unwrap();
        assert_eq!(a.state(), ConnectionState::Closed);

        let a_send_err = a.send_bytes(vec![1, 2, 3]).await.unwrap_err();
        assert_eq!(a_send_err, RtcError::ChannelClosed);

        let b_recv_err = b.recv_bytes().await.unwrap_err();
        assert_eq!(b_recv_err, RtcError::ChannelClosed);
        assert_eq!(b.state(), ConnectionState::Closed);

        let b_send_err = b.send_bytes(vec![4, 5]).await.unwrap_err();
        assert_eq!(b_send_err, RtcError::ChannelClosed);
    }

    #[test]
    fn ice_server_config_implements_zeroize_and_redacts_debug() {
        assert_zeroize_traits::<IceServerConfig>();

        let mut server = IceServerConfig {
            urls: vec!["turns:turn.example.com:5349".into()],
            username: Some("alice".into()),
            credential: Some("super-secret-value".into()),
        };
        let debug_repr = format!("{server:?}");
        assert!(!debug_repr.contains("super-secret-value"));
        assert!(debug_repr.contains("<redacted>"));

        server.zeroize();
        assert!(server.credential.is_none());
    }

    #[test]
    fn config_validation_enforces_message_bounds_ice_urls_and_force_relay() {
        let valid = RtcSessionConfig {
            ice_servers: vec![IceServerConfig {
                urls: vec![
                    "turns:turn.example.com:5349".into(),
                    "turn:[2001:db8::1]:3478?transport=tcp".into(),
                ],
                username: Some("alice".into()),
                credential: Some("ephemeral-credential".into()),
            }],
            force_relay: true,
            ..RtcSessionConfig::default()
        };
        assert!(valid.validate().is_ok());

        // max_message_bytes bounds.
        let too_small = RtcSessionConfig {
            max_message_bytes: MIN_MESSAGE_BYTES - 1,
            ..RtcSessionConfig::default()
        };
        assert!(matches!(
            too_small.validate(),
            Err(RtcError::InvalidConfig(_))
        ));

        let min_exact = RtcSessionConfig {
            max_message_bytes: MIN_MESSAGE_BYTES,
            ..RtcSessionConfig::default()
        };
        assert!(min_exact.validate().is_ok());

        let too_large = RtcSessionConfig {
            max_message_bytes: MAX_WIRE_FRAME_BYTES + 1,
            ..RtcSessionConfig::default()
        };
        assert!(matches!(
            too_large.validate(),
            Err(RtcError::InvalidConfig(_))
        ));

        // force_relay requires at least one turn: or turns: server.
        let relay_empty = RtcSessionConfig {
            force_relay: true,
            ..RtcSessionConfig::default()
        };
        assert!(matches!(
            relay_empty.validate(),
            Err(RtcError::InvalidConfig(_))
        ));

        let relay_stun_only = RtcSessionConfig {
            ice_servers: vec![IceServerConfig {
                urls: vec!["stun:stun.example.com:3478".into()],
                username: None,
                credential: None,
            }],
            force_relay: true,
            ..RtcSessionConfig::default()
        };
        assert!(matches!(
            relay_stun_only.validate(),
            Err(RtcError::InvalidConfig(_))
        ));

        // Reject bad ICE URLs: bad scheme, empty host, whitespace, control chars, bad port.
        let bad_urls = [
            "http://example.com",
            "stun:",
            "turns:   ",
            "stun:stun.example.com:3478 ",
            "turn:192.0.2.1\n:3478",
            "stun::3478",
            "turn:?transport=udp",
            "turns:[]:5349",
            "turns:[2001:db8::1:5349",
            "stun:stun.example.com:0",
            "stun:stun.example.com:abc",
        ];
        for bad in bad_urls {
            let cfg = RtcSessionConfig {
                ice_servers: vec![IceServerConfig {
                    urls: vec![bad.into()],
                    username: None,
                    credential: None,
                }],
                ..RtcSessionConfig::default()
            };
            assert!(
                matches!(cfg.validate(), Err(RtcError::InvalidConfig(_))),
                "expected invalid ICE URL to be rejected: {bad:?}"
            );
        }

        let empty_label = RtcSessionConfig {
            data_channel_label: "   ".into(),
            ..RtcSessionConfig::default()
        };
        assert!(matches!(
            empty_label.validate(),
            Err(RtcError::InvalidConfig(_))
        ));
    }
}
