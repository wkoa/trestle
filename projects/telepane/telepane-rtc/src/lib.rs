//! Telepane RTC: transport-agnostic WebRTC session configuration, DataChannel
//! abstraction, and an in-memory bidirectional loopback transport for
//! deterministic end-to-end protocol testing without live STUN/TURN servers.

use std::fmt;
use std::sync::atomic::{AtomicU8, Ordering};

use async_trait::async_trait;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use telepane_proto::{decode_frame, encode_frame, CodecError, MAX_WIRE_FRAME_BYTES};
use thiserror::Error;
use tokio::sync::{mpsc, Mutex};

/// ICE server endpoint (STUN or TURN) used during WebRTC peer negotiation.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IceServerConfig {
    pub urls: Vec<String>,
    pub username: Option<String>,
    pub credential: Option<String>,
}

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
    pub ice_servers: Vec<IceServerConfig>,
    pub force_relay: bool,
    pub data_channel_label: String,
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

impl RtcSessionConfig {
    /// Validates DataChannel label, maximum message size, and ICE server URL schemes.
    pub fn validate(&self) -> Result<(), RtcError> {
        if self.data_channel_label.trim().is_empty() {
            let msg = "data_channel_label must not be empty".to_string();
            return Err(RtcError::InvalidConfig(msg));
        }
        if self.max_message_bytes == 0 {
            let msg = "max_message_bytes must be greater than zero".to_string();
            return Err(RtcError::InvalidConfig(msg));
        }
        for server in &self.ice_servers {
            if server.urls.is_empty() {
                let msg = "each ICE server must declare at least one URL".to_string();
                return Err(RtcError::InvalidConfig(msg));
            }
            for url in &server.urls {
                let valid_scheme = url.starts_with("stun:")
                    || url.starts_with("stuns:")
                    || url.starts_with("turn:")
                    || url.starts_with("turns:");
                if !valid_scheme {
                    let msg = format!("unsupported ICE server URL scheme: {url}");
                    return Err(RtcError::InvalidConfig(msg));
                }
            }
        }
        Ok(())
    }
}

/// Lifecycle state of an RTC transport or DataChannel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    New,
    Connecting,
    Connected,
    Disconnected,
    Failed,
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
    #[error("invalid RTC session configuration: {0}")]
    InvalidConfig(String),
    #[error("data channel is closed")]
    ChannelClosed,
    #[error("message payload exceeds maximum allowed size ({size} > {max})")]
    MessageTooLarge { size: usize, max: usize },
    #[error("protocol codec error: {0}")]
    Codec(#[from] CodecError),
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
    fn config_validation_and_credential_redaction() {
        let valid = RtcSessionConfig {
            ice_servers: vec![IceServerConfig {
                urls: vec!["turns:turn.example.com:5349".into()],
                username: Some("alice".into()),
                credential: Some("super-secret-value".into()),
            }],
            ..RtcSessionConfig::default()
        };
        assert!(valid.validate().is_ok());
        let debug_repr = format!("{valid:?}");
        assert!(!debug_repr.contains("super-secret-value"));
        assert!(debug_repr.contains("<redacted>"));

        let bad_scheme = RtcSessionConfig {
            ice_servers: vec![IceServerConfig {
                urls: vec!["http://example.com".into()],
                username: None,
                credential: None,
            }],
            ..RtcSessionConfig::default()
        };
        let scheme_err = bad_scheme.validate().unwrap_err();
        assert!(matches!(scheme_err, RtcError::InvalidConfig(_)));

        let empty_label = RtcSessionConfig {
            data_channel_label: "   ".into(),
            ..RtcSessionConfig::default()
        };
        let label_err = empty_label.validate().unwrap_err();
        assert!(matches!(label_err, RtcError::InvalidConfig(_)));
    }
}
