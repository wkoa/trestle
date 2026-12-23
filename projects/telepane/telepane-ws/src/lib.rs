//! Telepane WS: asynchronous TCP/WebSocket [`DataChannelTransport`] and bounded
//! JSON signaling + binary video framing helpers built on `tokio-tungstenite`.
//!
//! [`WsDataChannel`] splits each upgraded [`WebSocketStream`] into independent
//! send and receive halves (`Mutex<Sink>` + `Mutex<Stream>`) so concurrent
//! bidirectional [`DataChannelTransport::send_bytes`] and
//! [`DataChannelTransport::recv_bytes`] calls cannot deadlock. Both send and
//! receive paths enforce configured `max_message_bytes` limits, handle WebSocket
//! `Ping`/`Pong`/`Close` control frames cleanly, and transition
//! [`ConnectionState`] atomically.
//!
//! # Localhost WebSocket Example
//!
//! ```
//! use telepane_proto::{ControlMessage, SystemActionKind};
//! use telepane_rtc::{recv_framed, send_framed, ConnectionState, DataChannelTransport};
//! use telepane_ws::{WsConfig, WsDataChannel};
//! use tokio::net::TcpListener;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
//! let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
//! rt.block_on(async {
//!     let listener = TcpListener::bind("127.0.0.1:0").await?;
//!     let addr = listener.local_addr()?;
//!     let cfg = WsConfig::default();
//!
//!     let server_cfg = cfg.clone();
//!     let server_task = tokio::spawn(async move {
//!         let (tcp, _) = listener.accept().await?;
//!         let ch = WsDataChannel::accept(tcp, &server_cfg).await?;
//!         Ok::<WsDataChannel, Box<dyn std::error::Error + Send + Sync>>(ch)
//!     });
//!
//!     let client = WsDataChannel::connect(&format!("ws://{addr}"), &cfg).await?;
//!     let server = server_task.await??;
//!     assert_eq!(client.state(), ConnectionState::Connected);
//!     assert_eq!(server.state(), ConnectionState::Connected);
//!
//!     let action = ControlMessage::SystemAction {
//!         action: SystemActionKind::Home,
//!     };
//!     send_framed(&client, &action).await?;
//!     let received: ControlMessage = recv_framed(&server).await?;
//!     assert_eq!(received, action);
//!
//!     client.close().await?;
//!     assert_eq!(client.state(), ConnectionState::Closed);
//!     Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
//! })?;
//! # Ok(())
//! # }
//! ```

use std::fmt;
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, Ordering};

use async_trait::async_trait;
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use serde::{Deserialize, Serialize};
use telepane_proto::{
    decode_video_frame, encode_video_frame, CodecError, EncodedVideoFrame, SignalingEnvelope,
    MAX_FRAME_BYTES, MAX_WIRE_FRAME_BYTES, MAX_WIRE_VIDEO_FRAME_BYTES,
};
use telepane_rtc::{
    ConnectionState, DataChannelTransport, RtcError, RtcSessionConfig, MIN_MESSAGE_BYTES,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::error::{CapacityError, Error as WsError, ProtocolError};
use tokio_tungstenite::tungstenite::protocol::{Message, WebSocketConfig};
use tokio_tungstenite::tungstenite::Bytes;
use tokio_tungstenite::{accept_async_with_config, connect_async_with_config, WebSocketStream};

/// Maximum single binary WebSocket message permitted by [`WsConfig`]
/// (40-byte video frame header + 512 KiB encoded video payload).
pub const MAX_WS_MESSAGE_BYTES: usize = MAX_WIRE_VIDEO_FRAME_BYTES;

/// Maximum serialized UTF-8 byte length permitted for JSON text [`SignalingEnvelope`] frames.
pub const MAX_SIGNALING_FRAME_BYTES: usize = MAX_FRAME_BYTES;

/// Maximum RFC 6455 WebSocket `Ping` / `Pong` control frame payload length in bytes.
const MAX_WS_CONTROL_PAYLOAD_BYTES: usize = 125;

type WsSink = Pin<Box<dyn Sink<Message, Error = WsError> + Send>>;
type WsStream = Pin<Box<dyn Stream<Item = Result<Message, WsError>> + Send>>;

/// Configuration for establishing a Telepane [`WsDataChannel`] connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsConfig {
    /// Logical channel label returned by [`DataChannelTransport::label`].
    pub label: String,
    /// Maximum single binary message size permitted on both send and receive.
    ///
    /// Must fall within `MIN_MESSAGE_BYTES..=MAX_WS_MESSAGE_BYTES`.
    pub max_message_bytes: usize,
}

impl Default for WsConfig {
    fn default() -> Self {
        Self {
            label: "telepane-control".to_string(),
            max_message_bytes: MAX_WIRE_FRAME_BYTES,
        }
    }
}

impl WsConfig {
    /// Creates a [`WsConfig`] with an explicit label and binary payload cap.
    pub fn new(label: impl Into<String>, max_message_bytes: usize) -> Self {
        Self {
            label: label.into(),
            max_message_bytes,
        }
    }

    /// Creates a [`WsConfig`] sized to carry both control frames and full binary
    /// [`EncodedVideoFrame`] packets up to [`MAX_WS_MESSAGE_BYTES`].
    pub fn for_media(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            max_message_bytes: MAX_WS_MESSAGE_BYTES,
        }
    }

    /// Converts a validated [`RtcSessionConfig`] into a matching [`WsConfig`].
    pub fn from_rtc_config(config: &RtcSessionConfig) -> Result<Self, RtcError> {
        config.validate()?;
        let ws_cfg = Self {
            label: config.data_channel_label.clone(),
            max_message_bytes: config.max_message_bytes,
        };
        ws_cfg.validate()?;
        Ok(ws_cfg)
    }

    /// Validates channel label and binary payload bounds.
    ///
    /// # Examples
    ///
    /// ```
    /// use telepane_rtc::RtcError;
    /// use telepane_ws::WsConfig;
    ///
    /// assert!(WsConfig::default().validate().is_ok());
    /// assert!(matches!(
    ///     WsConfig::new("   ", 1024).validate(),
    ///     Err(RtcError::InvalidConfig(_))
    /// ));
    /// ```
    pub fn validate(&self) -> Result<(), RtcError> {
        if self.label.trim().is_empty() {
            return Err(RtcError::InvalidConfig(
                "WebSocket channel label must not be empty".into(),
            ));
        }
        if self.label.chars().any(char::is_control) {
            return Err(RtcError::InvalidConfig(
                "WebSocket channel label must not contain control characters".into(),
            ));
        }
        if self.max_message_bytes < MIN_MESSAGE_BYTES {
            return Err(RtcError::InvalidConfig(format!(
                "max_message_bytes ({}) must be at least {MIN_MESSAGE_BYTES}",
                self.max_message_bytes
            )));
        }
        if self.max_message_bytes > MAX_WS_MESSAGE_BYTES {
            return Err(RtcError::InvalidConfig(format!(
                "max_message_bytes ({}) must not exceed {MAX_WS_MESSAGE_BYTES}",
                self.max_message_bytes
            )));
        }
        Ok(())
    }

    fn to_tungstenite_config(&self) -> WebSocketConfig {
        let wire_cap = self.max_message_bytes.max(MAX_SIGNALING_FRAME_BYTES);
        WebSocketConfig::default()
            .max_message_size(Some(wire_cap))
            .max_frame_size(Some(wire_cap))
    }
}

fn validate_ws_url(url: &str) -> Result<(), RtcError> {
    if url.trim().is_empty() {
        return Err(RtcError::InvalidConfig(
            "WebSocket URL must not be empty".into(),
        ));
    }
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(RtcError::InvalidConfig(
            "WebSocket URL must not contain whitespace or control characters".into(),
        ));
    }
    let rest = if let Some(r) = url.strip_prefix("ws://") {
        r
    } else if let Some(r) = url.strip_prefix("wss://") {
        r
    } else {
        return Err(RtcError::InvalidConfig(format!(
            "WebSocket URL must use ws:// or wss:// scheme: {url}"
        )));
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err(RtcError::InvalidConfig(format!(
            "WebSocket URL must include a host: {url}"
        )));
    }
    Ok(())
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

/// Asynchronous WebSocket transport implementing [`DataChannelTransport`].
///
/// Wraps a split `tokio-tungstenite` [`WebSocketStream`] with separate send and
/// receive mutexes so concurrent `send_bytes` and `recv_bytes` operations never
/// contend or deadlock.
pub struct WsDataChannel {
    label: String,
    max_message_bytes: usize,
    tx: Mutex<Option<WsSink>>,
    rx: Mutex<WsStream>,
    state: AtomicU8,
}

impl fmt::Debug for WsDataChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WsDataChannel")
            .field("label", &self.label)
            .field("max_message_bytes", &self.max_message_bytes)
            .field("state", &self.state())
            .finish_non_exhaustive()
    }
}

impl WsDataChannel {
    /// Wraps an already-upgraded `tokio-tungstenite` [`WebSocketStream`] as a [`WsDataChannel`].
    ///
    /// Splits `ws_stream` using [`futures_util::StreamExt::split`] into independent
    /// locked sink and stream halves so concurrent sends and receives never deadlock.
    pub fn from_stream<S>(
        label: impl Into<String>,
        max_message_bytes: usize,
        ws_stream: WebSocketStream<S>,
    ) -> Result<Self, RtcError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let label = label.into();
        let cfg = WsConfig {
            label: label.clone(),
            max_message_bytes,
        };
        cfg.validate()?;

        let (sink, stream) = ws_stream.split();
        Ok(Self {
            label,
            max_message_bytes,
            tx: Mutex::new(Some(Box::pin(sink))),
            rx: Mutex::new(Box::pin(stream)),
            state: AtomicU8::new(encode_state(ConnectionState::Connected)),
        })
    }

    /// Connects a client [`WsDataChannel`] to `url` (`ws://` or `wss://`) using `config`.
    ///
    /// Disables Nagle's algorithm (`TCP_NODELAY`) for low-latency interactive input
    /// and configures bounded frame/message sizes on the WebSocket parser.
    pub async fn connect(url: &str, config: &WsConfig) -> Result<Self, RtcError> {
        config.validate()?;
        validate_ws_url(url)?;

        let ws_cfg = config.to_tungstenite_config();
        let (ws_stream, _response) = connect_async_with_config(url, Some(ws_cfg), true)
            .await
            .map_err(|err| RtcError::Transport(format!("WebSocket connect failed: {err}")))?;
        Self::from_stream(config.label.clone(), config.max_message_bytes, ws_stream)
    }

    /// Performs a server-side WebSocket handshake over an accepted [`TcpStream`].
    ///
    /// Sets `TCP_NODELAY` on a best-effort basis and applies bounded frame/message
    /// limits from `config`.
    pub async fn accept(tcp_stream: TcpStream, config: &WsConfig) -> Result<Self, RtcError> {
        config.validate()?;
        let _ = tcp_stream.set_nodelay(true);
        Self::accept_stream(tcp_stream, config).await
    }

    /// Performs a server-side WebSocket handshake over any async byte stream `S`.
    pub async fn accept_stream<S>(stream: S, config: &WsConfig) -> Result<Self, RtcError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        config.validate()?;
        let ws_cfg = config.to_tungstenite_config();
        let ws_stream = accept_async_with_config(stream, Some(ws_cfg))
            .await
            .map_err(|err| RtcError::Transport(format!("WebSocket accept failed: {err}")))?;
        Self::from_stream(config.label.clone(), config.max_message_bytes, ws_stream)
    }

    /// Returns the configured maximum binary payload size enforced on send and receive.
    pub fn max_message_bytes(&self) -> usize {
        self.max_message_bytes
    }

    /// Sends an RFC 6455 WebSocket `Ping` frame (payload capped at 125 bytes).
    pub async fn send_ping(&self, payload: Vec<u8>) -> Result<(), RtcError> {
        if payload.len() > MAX_WS_CONTROL_PAYLOAD_BYTES {
            return Err(RtcError::MessageTooLarge {
                size: payload.len(),
                max: MAX_WS_CONTROL_PAYLOAD_BYTES,
            });
        }
        self.send_ws_message(Message::Ping(payload.into())).await
    }

    fn set_state(&self, state: ConnectionState) {
        self.state.store(encode_state(state), Ordering::SeqCst);
    }

    fn map_ws_error(&self, err: WsError) -> RtcError {
        match err {
            WsError::ConnectionClosed | WsError::AlreadyClosed => {
                self.set_state(ConnectionState::Closed);
                RtcError::ChannelClosed
            }
            WsError::Capacity(CapacityError::MessageTooLong { size, max_size }) => {
                RtcError::MessageTooLarge {
                    size,
                    max: max_size,
                }
            }
            WsError::Protocol(ProtocolError::ResetWithoutClosingHandshake) => {
                self.set_state(ConnectionState::Disconnected);
                RtcError::ChannelClosed
            }
            other => {
                self.set_state(ConnectionState::Failed);
                RtcError::Transport(other.to_string())
            }
        }
    }

    async fn send_ws_message(&self, message: Message) -> Result<(), RtcError> {
        if self.state() == ConnectionState::Closed {
            return Err(RtcError::ChannelClosed);
        }
        let mut tx_guard = self.tx.lock().await;
        let Some(sink) = tx_guard.as_mut() else {
            self.set_state(ConnectionState::Closed);
            return Err(RtcError::ChannelClosed);
        };
        if let Err(err) = sink.send(message).await {
            let mapped = self.map_ws_error(err);
            if matches!(mapped, RtcError::ChannelClosed) {
                let _ = tx_guard.take();
            }
            return Err(mapped);
        }
        Ok(())
    }

    async fn handle_ping(&self, payload: Bytes) {
        if self.state() == ConnectionState::Closed {
            return;
        }
        let mut tx_guard = self.tx.lock().await;
        if let Some(sink) = tx_guard.as_mut() {
            let _ = sink.send(Message::Pong(payload)).await;
        }
    }

    async fn handle_remote_close(&self) {
        self.set_state(ConnectionState::Closed);
        let mut tx_guard = self.tx.lock().await;
        if let Some(mut sink) = tx_guard.take() {
            let _ = sink.close().await;
        }
    }

    async fn send_text_frame(&self, text: String) -> Result<(), RtcError> {
        if text.len() > MAX_SIGNALING_FRAME_BYTES {
            return Err(RtcError::MessageTooLarge {
                size: text.len(),
                max: MAX_SIGNALING_FRAME_BYTES,
            });
        }
        self.send_ws_message(Message::Text(text.into())).await
    }

    async fn recv_text_frame(&self) -> Result<String, RtcError> {
        if self.state() == ConnectionState::Closed {
            return Err(RtcError::ChannelClosed);
        }
        let mut rx_guard = self.rx.lock().await;
        loop {
            match rx_guard.next().await {
                Some(Ok(Message::Text(text))) => {
                    if text.len() > MAX_SIGNALING_FRAME_BYTES {
                        return Err(RtcError::MessageTooLarge {
                            size: text.len(),
                            max: MAX_SIGNALING_FRAME_BYTES,
                        });
                    }
                    return Ok(text.to_string());
                }
                Some(Ok(Message::Ping(payload))) => {
                    self.handle_ping(payload).await;
                }
                Some(Ok(Message::Pong(_))) | Some(Ok(Message::Frame(_))) => {}
                Some(Ok(Message::Close(_))) | None => {
                    self.handle_remote_close().await;
                    return Err(RtcError::ChannelClosed);
                }
                Some(Ok(Message::Binary(_))) => {
                    return Err(RtcError::Transport(
                        "unexpected binary WebSocket frame while awaiting JSON signaling envelope"
                            .into(),
                    ));
                }
                Some(Err(err)) => return Err(self.map_ws_error(err)),
            }
        }
    }
}

#[async_trait]
impl DataChannelTransport for WsDataChannel {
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
        self.send_ws_message(Message::Binary(payload.into())).await
    }

    async fn recv_bytes(&self) -> Result<Vec<u8>, RtcError> {
        if self.state() == ConnectionState::Closed {
            return Err(RtcError::ChannelClosed);
        }
        let mut rx_guard = self.rx.lock().await;
        loop {
            match rx_guard.next().await {
                Some(Ok(Message::Binary(data))) => {
                    if data.len() > self.max_message_bytes {
                        return Err(RtcError::MessageTooLarge {
                            size: data.len(),
                            max: self.max_message_bytes,
                        });
                    }
                    return Ok(data.to_vec());
                }
                Some(Ok(Message::Ping(payload))) => {
                    self.handle_ping(payload).await;
                }
                Some(Ok(Message::Pong(_))) | Some(Ok(Message::Frame(_))) => {}
                Some(Ok(Message::Close(_))) | None => {
                    self.handle_remote_close().await;
                    return Err(RtcError::ChannelClosed);
                }
                Some(Ok(Message::Text(_))) => {
                    return Err(RtcError::Transport(
                        "unexpected text WebSocket frame on binary data channel".into(),
                    ));
                }
                Some(Err(err)) => return Err(self.map_ws_error(err)),
            }
        }
    }

    async fn close(&self) -> Result<(), RtcError> {
        let prev = self.state();
        self.set_state(ConnectionState::Closed);
        if prev == ConnectionState::Closed {
            return Ok(());
        }
        let mut tx_guard = self.tx.lock().await;
        if let Some(mut sink) = tx_guard.take() {
            let _ = sink.send(Message::Close(None)).await;
            let _ = sink.close().await;
        }
        Ok(())
    }
}

/// Validates and sends a [`SignalingEnvelope`] over `channel` as a bounded JSON
/// UTF-8 WebSocket text frame (capped at [`MAX_SIGNALING_FRAME_BYTES`] = [`MAX_FRAME_BYTES`]).
///
/// Binary [`DataChannelTransport`] frames (such as control messages sent with
/// [`telepane_rtc::send_framed`] or video packets sent with [`send_video_frame`])
/// use WebSocket binary frames, keeping JSON signaling traffic cleanly separated.
pub async fn send_signaling(
    channel: &WsDataChannel,
    envelope: &SignalingEnvelope,
) -> Result<(), RtcError> {
    envelope
        .validate()
        .map_err(|err| RtcError::Codec(CodecError::Serialization(err.to_string())))?;
    let json = serde_json::to_string(envelope)
        .map_err(|err| RtcError::Codec(CodecError::Serialization(err.to_string())))?;
    channel.send_text_frame(json).await
}

/// Receives and validates a JSON UTF-8 [`SignalingEnvelope`] text frame from `channel`.
///
/// Rejects text frames larger than [`MAX_SIGNALING_FRAME_BYTES`] ([`MAX_FRAME_BYTES`])
/// with [`RtcError::MessageTooLarge`] before JSON deserialization, then runs
/// [`SignalingEnvelope::validate`].
pub async fn recv_signaling(channel: &WsDataChannel) -> Result<SignalingEnvelope, RtcError> {
    let json = channel.recv_text_frame().await?;
    let envelope: SignalingEnvelope = serde_json::from_str(&json)
        .map_err(|err| RtcError::Codec(CodecError::Deserialization(err.to_string())))?;
    envelope
        .validate()
        .map_err(|err| RtcError::Codec(CodecError::Deserialization(err.to_string())))?;
    Ok(envelope)
}

/// Encodes an [`EncodedVideoFrame`] into Telepane's compact binary video wire format
/// (zero base64 overhead) and sends it over any [`DataChannelTransport`].
pub async fn send_video_frame<T>(channel: &T, frame: &EncodedVideoFrame) -> Result<(), RtcError>
where
    T: DataChannelTransport + ?Sized,
{
    let wire = encode_video_frame(frame)?;
    channel.send_bytes(wire).await
}

/// Receives a binary frame from any [`DataChannelTransport`] and decodes it as a
/// validated [`EncodedVideoFrame`].
pub async fn recv_video_frame<T>(channel: &T) -> Result<EncodedVideoFrame, RtcError>
where
    T: DataChannelTransport + ?Sized,
{
    let wire = channel.recv_bytes().await?;
    Ok(decode_video_frame(&wire)?)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Arc;

    use telepane_proto::{
        ConsentMode, ControlMessage, DisplayDescriptor, DisplayRotation, SessionNegotiation,
        SessionRole, SystemActionKind, TouchPhase, VideoCodec, PROTOCOL_VERSION,
    };
    use telepane_rtc::{recv_framed, send_framed};
    use tokio::net::TcpListener;
    use tokio_tungstenite::{accept_async, client_async};

    use super::*;

    async fn connected_ws_pair(
        client_cfg: WsConfig,
        server_cfg: WsConfig,
    ) -> (WsDataChannel, WsDataChannel) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let accept_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            WsDataChannel::accept(tcp, &server_cfg).await.unwrap()
        });

        let url = format!("ws://{addr}");
        let client = WsDataChannel::connect(&url, &client_cfg).await.unwrap();
        let server = accept_task.await.unwrap();
        (client, server)
    }

    #[tokio::test]
    async fn config_validation_and_url_rejection() {
        let default_cfg = WsConfig::default();
        assert!(default_cfg.validate().is_ok());

        let media_cfg = WsConfig::for_media("telepane-media");
        assert!(media_cfg.validate().is_ok());
        assert_eq!(media_cfg.max_message_bytes, MAX_WS_MESSAGE_BYTES);

        let from_rtc = WsConfig::from_rtc_config(&RtcSessionConfig::default()).unwrap();
        assert_eq!(from_rtc.label, "telepane-control");

        // Invalid label and message size bounds.
        assert!(matches!(
            WsConfig::new("   ", 1024).validate(),
            Err(RtcError::InvalidConfig(_))
        ));
        assert!(matches!(
            WsConfig::new("bad\nlabel", 1024).validate(),
            Err(RtcError::InvalidConfig(_))
        ));
        assert!(matches!(
            WsConfig::new("ok", MIN_MESSAGE_BYTES - 1).validate(),
            Err(RtcError::InvalidConfig(_))
        ));
        assert!(matches!(
            WsConfig::new("ok", MAX_WS_MESSAGE_BYTES + 1).validate(),
            Err(RtcError::InvalidConfig(_))
        ));

        // Invalid URLs rejected before connecting.
        for bad_url in [
            "",
            "http://127.0.0.1:8080",
            "ws://",
            "ws://127.0.0.1:8080/a b",
        ] {
            assert!(matches!(
                WsDataChannel::connect(bad_url, &default_cfg).await,
                Err(RtcError::InvalidConfig(_))
            ));
        }
    }

    #[tokio::test]
    async fn ws_connect_and_accept_transfers_framed_control_and_video_over_tcp() {
        let cfg = WsConfig::for_media("telepane-android-panel");
        let (client, server) = connected_ws_pair(cfg.clone(), cfg).await;

        assert_eq!(client.label(), "telepane-android-panel");
        assert_eq!(client.state(), ConnectionState::Connected);
        assert_eq!(server.state(), ConnectionState::Connected);
        assert!(format!("{client:?}").contains("WsDataChannel"));

        // Framed SessionNegotiation.
        let host_neg = SessionNegotiation {
            protocol_version: PROTOCOL_VERSION,
            role: SessionRole::Host,
            consent_mode: ConsentMode::ManualApproveOnly,
            displays: vec![DisplayDescriptor::new(0, 1920, 1200, 2.0, true)
                .with_rotation(DisplayRotation::Deg90)],
            supports_clipboard: true,
        };
        send_framed(&server, &host_neg).await.unwrap();
        let recv_neg: SessionNegotiation = recv_framed(&client).await.unwrap();
        assert_eq!(recv_neg, host_neg);

        // Android TouchEvent + SystemAction over binary framed DataChannel.
        let touch = ControlMessage::TouchEvent {
            display_id: 0,
            pointer_id: 1,
            phase: TouchPhase::Down,
            x_norm: 0.42,
            y_norm: 0.58,
            pressure: 0.85,
        };
        let home = ControlMessage::SystemAction {
            action: SystemActionKind::Home,
        };
        send_framed(&client, &touch).await.unwrap();
        send_framed(&client, &home).await.unwrap();
        assert_eq!(
            recv_framed::<_, ControlMessage>(&server).await.unwrap(),
            touch
        );
        assert_eq!(
            recv_framed::<_, ControlMessage>(&server).await.unwrap(),
            home
        );

        // Compact binary EncodedVideoFrame (zero base64 bloat, > 64 KiB payload).
        let video = EncodedVideoFrame {
            display_id: 0,
            sequence: 7,
            timestamp_us: 116_662,
            width: 1920,
            height: 1200,
            rotation: DisplayRotation::Deg90,
            codec: VideoCodec::H264,
            keyframe: true,
            payload: vec![0x5A; 96 * 1024],
        };
        send_video_frame(&server, &video).await.unwrap();
        let decoded_video = recv_video_frame(&client).await.unwrap();
        assert_eq!(decoded_video, video);

        client.close().await.unwrap();
        server.close().await.unwrap();
    }

    #[tokio::test]
    async fn ws_signaling_envelope_round_trip_and_oversized_rejection() {
        let cfg = WsConfig::default();
        let (client, server) = connected_ws_pair(cfg.clone(), cfg).await;

        let host_reg = SignalingEnvelope::RegisterHost {
            panel_id: "panel-conf-01".into(),
            negotiation: SessionNegotiation {
                protocol_version: PROTOCOL_VERSION,
                role: SessionRole::Host,
                consent_mode: ConsentMode::ManualApproveOnly,
                displays: vec![DisplayDescriptor::new(0, 1920, 1200, 2.0, true)],
                supports_clipboard: false,
            },
        };
        let offer = SignalingEnvelope::SdpOffer {
            session_id: "sess-100".into(),
            sdp: "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=telepane\r\nt=0 0\r\n".into(),
        };
        let ice = SignalingEnvelope::IceCandidate {
            session_id: "sess-100".into(),
            candidate: "candidate:1 1 UDP 2122252543 198.51.100.10 50000 typ host".into(),
            sdp_mid: Some("0".into()),
            sdp_mline_index: Some(0),
        };
        let hb = SignalingEnvelope::Heartbeat {
            timestamp_ms: 42_000,
        };

        for env in [&host_reg, &offer, &ice, &hb] {
            send_signaling(&client, env).await.unwrap();
            let got = recv_signaling(&server).await.unwrap();
            assert_eq!(&got, env);
        }

        // Oversized JSON text signaling envelope (> MAX_FRAME_BYTES) rejected on send.
        let near_max_sdp = SignalingEnvelope::SdpOffer {
            session_id: "sess-100".into(),
            sdp: "a".repeat(MAX_FRAME_BYTES),
        };
        assert!(matches!(
            send_signaling(&client, &near_max_sdp).await,
            Err(RtcError::MessageTooLarge {
                max: MAX_SIGNALING_FRAME_BYTES,
                ..
            })
        ));

        // Invalid signaling envelope (empty ID) rejected before sending.
        let invalid = SignalingEnvelope::SessionClosed {
            session_id: "   ".into(),
            reason: "done".into(),
        };
        assert!(matches!(
            send_signaling(&client, &invalid).await,
            Err(RtcError::Codec(CodecError::Serialization(_)))
        ));

        client.close().await.unwrap();
        server.close().await.unwrap();
    }

    #[tokio::test]
    async fn ws_enforces_max_message_bytes_on_both_send_and_receive() {
        // Client allows sending up to 2048 bytes; server enforces a stricter 512-byte cap.
        let client_cfg = WsConfig::new("strict-test", 2048);
        let server_cfg = WsConfig::new("strict-test", 512);
        let (client, server) = connected_ws_pair(client_cfg, server_cfg).await;

        // 1. Client enforces its own send limit locally.
        let send_err = client.send_bytes(vec![0xAA; 2049]).await.unwrap_err();
        assert_eq!(
            send_err,
            RtcError::MessageTooLarge {
                size: 2049,
                max: 2048,
            }
        );

        // 2. Client sends 600 bytes (legal for client, exceeds server's 512-byte receive cap).
        client.send_bytes(vec![0xBB; 600]).await.unwrap();
        let recv_err = server.recv_bytes().await.unwrap_err();
        assert_eq!(
            recv_err,
            RtcError::MessageTooLarge {
                size: 600,
                max: 512,
            }
        );

        // 3. Subsequent within-limit message still delivers cleanly.
        let ok_payload = vec![0xCC; 256];
        client.send_bytes(ok_payload.clone()).await.unwrap();
        assert_eq!(server.recv_bytes().await.unwrap(), ok_payload);

        client.close().await.unwrap();
        server.close().await.unwrap();
    }

    #[tokio::test]
    async fn ws_handles_ping_pong_and_clean_close_state_transitions() {
        let cfg = WsConfig::default();
        let (client, server) = connected_ws_pair(cfg.clone(), cfg).await;

        // Oversized RFC 6455 Ping (> 125 bytes) rejected.
        assert_eq!(
            client.send_ping(vec![1_u8; 126]).await,
            Err(RtcError::MessageTooLarge {
                size: 126,
                max: 125,
            })
        );

        // Interleave Ping frames with a binary payload; recv_bytes handles Ping transparently.
        client.send_ping(b"liveness-probe".to_vec()).await.unwrap();
        client.send_bytes(b"after-ping".to_vec()).await.unwrap();
        let received = server.recv_bytes().await.unwrap();
        assert_eq!(received, b"after-ping");

        // Server responds to Ping automatically; send another message back to confirm Pong
        // frames on client side are also skipped transparently.
        server
            .send_bytes(b"reply-after-pong".to_vec())
            .await
            .unwrap();
        assert_eq!(client.recv_bytes().await.unwrap(), b"reply-after-pong");

        // Clean close transitions both ends to Closed and returns ChannelClosed.
        client.close().await.unwrap();
        assert_eq!(client.state(), ConnectionState::Closed);
        assert_eq!(
            client.send_bytes(vec![1, 2, 3]).await,
            Err(RtcError::ChannelClosed)
        );
        assert_eq!(server.recv_bytes().await, Err(RtcError::ChannelClosed));
        assert_eq!(server.state(), ConnectionState::Closed);
    }

    #[tokio::test]
    async fn ws_concurrent_bidirectional_send_and_recv_never_deadlocks() {
        let cfg = WsConfig::default();
        let (client, server) = connected_ws_pair(cfg.clone(), cfg).await;
        let client = Arc::new(client);
        let server = Arc::new(server);
        let count: usize = 64;

        let c_send = Arc::clone(&client);
        let c_recv = Arc::clone(&client);
        let s_send = Arc::clone(&server);
        let s_recv = Arc::clone(&server);

        let t_c_send = tokio::spawn(async move {
            for i in 0..count {
                c_send.send_bytes(vec![(i % 251) as u8; 512]).await.unwrap();
            }
        });
        let t_s_send = tokio::spawn(async move {
            for i in 0..count {
                s_send
                    .send_bytes(vec![((i + 7) % 251) as u8; 512])
                    .await
                    .unwrap();
            }
        });
        let t_c_recv = tokio::spawn(async move {
            for i in 0..count {
                let got = c_recv.recv_bytes().await.unwrap();
                assert_eq!(got, vec![((i + 7) % 251) as u8; 512]);
            }
        });
        let t_s_recv = tokio::spawn(async move {
            for i in 0..count {
                let got = s_recv.recv_bytes().await.unwrap();
                assert_eq!(got, vec![(i % 251) as u8; 512]);
            }
        });

        let (r1, r2, r3, r4) = tokio::join!(t_c_send, t_s_send, t_c_recv, t_s_recv);
        r1.unwrap();
        r2.unwrap();
        r3.unwrap();
        r4.unwrap();

        client.close().await.unwrap();
        server.close().await.unwrap();
    }

    #[tokio::test]
    async fn ws_from_stream_works_with_custom_duplex_stream() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let server_task = tokio::spawn(async move {
            let ws = accept_async(server_io).await.unwrap();
            WsDataChannel::from_stream("duplex-channel", MAX_WIRE_FRAME_BYTES, ws).unwrap()
        });
        let (client_ws, _) = client_async("ws://example.com/telepane", client_io)
            .await
            .unwrap();
        let client =
            WsDataChannel::from_stream("duplex-channel", MAX_WIRE_FRAME_BYTES, client_ws).unwrap();
        let server = server_task.await.unwrap();

        let ping = ControlMessage::KeepAlive {
            timestamp_ms: 99_999,
        };
        send_framed(&client, &ping).await.unwrap();
        let got: ControlMessage = recv_framed(&server).await.unwrap();
        assert_eq!(got, ping);

        client.close().await.unwrap();
        assert_eq!(server.recv_bytes().await, Err(RtcError::ChannelClosed));
    }
}
