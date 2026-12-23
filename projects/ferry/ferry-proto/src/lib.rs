//! Ferry Proto: clean-room LocalSend Protocol v2 wire types, strict filename
//! hygiene, constant-time PIN verification with lockout, TOFU peer fingerprint
//! pinning, and a consent-first receive session state machine.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use chrono::{DateTime, Duration, Utc};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// LocalSend v2 protocol version announced on discovery and info endpoints.
pub const LOCALSEND_PROTOCOL_VERSION: &str = "2.1";

/// Default IPv4 multicast address for LocalSend v2 UDP discovery.
pub const DEFAULT_MULTICAST_ADDR: &str = "224.0.0.167";

/// Default TCP and UDP port for LocalSend v2 discovery and transfers.
pub const DEFAULT_PORT: u16 = 53317;

/// Maximum serialized UDP announcement datagram size in bytes.
pub const MAX_ANNOUNCEMENT_BYTES: usize = 4096;

/// Maximum number of files permitted in a single transfer session.
pub const MAX_FILES_PER_SESSION: usize = 512;

/// Maximum byte length of a sanitized filename.
pub const MAX_FILE_NAME_BYTES: usize = 255;

/// Maximum length of an inline text preview payload (16 KiB).
pub const MAX_PREVIEW_BYTES: usize = 16 * 1024;

const PIN_DOMAIN_TAG: &[u8] = b"ferry-pin-v1:";

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Errors returned by Ferry protocol validation, PIN checks, and session handling.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FerryError {
    #[error("invalid device announcement: {0}")]
    InvalidAnnouncement(String),
    #[error("invalid filename '{0}'")]
    InvalidFileName(String),
    #[error("invalid file identifier '{0}'")]
    InvalidFileId(String),
    #[error("invalid file metadata: {0}")]
    InvalidMetadata(String),
    #[error("invalid PIN configuration: {0}")]
    InvalidPin(String),
    #[error("PIN verification failed")]
    PinRejected,
    #[error("PIN verification locked after too many failed attempts")]
    PinLockedOut,
    #[error("peer fingerprint mismatch for '{peer_id}': expected '{expected}', got '{actual}'")]
    FingerprintMismatch {
        peer_id: String,
        expected: String,
        actual: String,
    },
    #[error("transfer rejected by policy: {0}")]
    PolicyRejected(String),
    #[error("session '{0}' was not found")]
    SessionNotFound(String),
    #[error("session '{0}' has expired")]
    SessionExpired(String),
    #[error("invalid session state: {0}")]
    InvalidSessionState(String),
    #[error("invalid or already consumed upload token")]
    InvalidUploadToken,
    #[error("payload size mismatch: expected {expected} bytes, got {actual}")]
    SizeMismatch { expected: u64, actual: u64 },
    #[error("SHA-256 checksum mismatch: expected '{expected}', got '{actual}'")]
    ChecksumMismatch { expected: String, actual: String },
}

/// Device category reported in LocalSend v2 discovery and info payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceType {
    Mobile,
    Desktop,
    Web,
    Headless,
    Server,
}

/// Transport scheme advertised by a LocalSend v2 peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportProtocol {
    Http,
    Https,
}

/// LocalSend v2 UDP multicast announcement and `/api/localsend/v2/register` payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceAnnouncement {
    pub alias: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_type: Option<DeviceType>,
    pub fingerprint: String,
    pub port: u16,
    pub protocol: TransportProtocol,
    #[serde(default)]
    pub download: bool,
    #[serde(default)]
    pub announce: bool,
}

impl DeviceAnnouncement {
    /// Validates required LocalSend v2 announcement fields.
    pub fn validate(&self) -> Result<(), FerryError> {
        if self.alias.trim().is_empty() || self.alias.len() > 128 {
            return Err(FerryError::InvalidAnnouncement(
                "alias must be 1..=128 non-whitespace bytes".into(),
            ));
        }
        if self.version.trim().is_empty() || self.version.len() > 32 {
            return Err(FerryError::InvalidAnnouncement(
                "version must be 1..=32 non-whitespace bytes".into(),
            ));
        }
        validate_fingerprint(&self.fingerprint)?;
        if self.port == 0 {
            return Err(FerryError::InvalidAnnouncement(
                "port must be non-zero".into(),
            ));
        }
        Ok(())
    }
}

/// LocalSend v2 `/api/localsend/v2/info` response payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceInfo {
    pub alias: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_type: Option<DeviceType>,
    pub fingerprint: String,
    #[serde(default)]
    pub download: bool,
}

impl From<&DeviceAnnouncement> for DeviceInfo {
    fn from(value: &DeviceAnnouncement) -> Self {
        Self {
            alias: value.alias.clone(),
            version: value.version.clone(),
            device_model: value.device_model.clone(),
            device_type: value.device_type,
            fingerprint: value.fingerprint.clone(),
            download: value.download,
        }
    }
}

/// Optional timestamp metadata attached to a [`FileMetadata`] entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileTimestamps {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accessed: Option<DateTime<Utc>>,
}

/// LocalSend v2 per-file descriptor exchanged during `prepare-upload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileMetadata {
    pub id: String,
    pub file_name: String,
    pub size: u64,
    pub file_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<FileTimestamps>,
}

impl FileMetadata {
    /// Validates identifier, filename hygiene, MIME string, optional SHA-256, and preview cap.
    pub fn validate(&self) -> Result<String, FerryError> {
        validate_file_id(&self.id)?;
        let safe_name = sanitize_file_name(&self.file_name)?;
        if self.file_type.trim().is_empty() || self.file_type.len() > 128 {
            return Err(FerryError::InvalidMetadata(
                "fileType must be 1..=128 non-whitespace bytes".into(),
            ));
        }
        if let Some(hash) = &self.sha256 {
            if !is_valid_sha256_hex(hash) {
                return Err(FerryError::InvalidMetadata(
                    "sha256 must be 64 lowercase hexadecimal characters".into(),
                ));
            }
        }
        if let Some(preview) = &self.preview {
            if preview.len() > MAX_PREVIEW_BYTES {
                return Err(FerryError::InvalidMetadata(
                    "preview exceeds maximum allowed length".into(),
                ));
            }
        }
        Ok(safe_name)
    }
}

/// LocalSend v2 `POST /api/localsend/v2/prepare-upload` request body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrepareUploadRequest {
    pub info: DeviceAnnouncement,
    pub files: BTreeMap<String, FileMetadata>,
}

/// LocalSend v2 `POST /api/localsend/v2/prepare-upload` response body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrepareUploadResponse {
    pub session_id: String,
    pub files: BTreeMap<String, String>,
}

/// Validates and normalizes an untrusted filename for cross-platform local saving.
///
/// Rejects path separators, parent-directory segments (`..`), NUL/control bytes,
/// leading/trailing whitespace or trailing dots, oversized names, and Windows
/// reserved device names (`CON`, `NUL`, `COM1`, etc.).
///
/// # Examples
///
/// ```
/// use ferry_proto::sanitize_file_name;
///
/// assert_eq!(sanitize_file_name("report-2026.pdf").ok().as_deref(), Some("report-2026.pdf"));
/// assert!(sanitize_file_name("../secret.txt").is_err());
/// assert!(sanitize_file_name("CON.txt").is_err());
/// ```
pub fn sanitize_file_name(raw: &str) -> Result<String, FerryError> {
    if raw.is_empty() || raw.len() > MAX_FILE_NAME_BYTES {
        return Err(FerryError::InvalidFileName(raw.to_string()));
    }
    if raw != raw.trim() || raw.ends_with('.') {
        return Err(FerryError::InvalidFileName(raw.to_string()));
    }
    if raw == "." || raw == ".." || raw.contains("..") {
        return Err(FerryError::InvalidFileName(raw.to_string()));
    }
    if raw.chars().any(is_forbidden_filename_char) {
        return Err(FerryError::InvalidFileName(raw.to_string()));
    }
    let stem = raw.split('.').next().unwrap_or(raw).to_ascii_uppercase();
    if WINDOWS_RESERVED_NAMES.contains(&stem.as_str()) {
        return Err(FerryError::InvalidFileName(raw.to_string()));
    }
    Ok(raw.to_string())
}

fn is_forbidden_filename_char(c: char) -> bool {
    c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
}

/// Validates a transfer file identifier (safe for query strings and map keys).
pub fn validate_file_id(id: &str) -> Result<(), FerryError> {
    let ok = !id.is_empty()
        && id.len() <= 64
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !ok {
        return Err(FerryError::InvalidFileId(id.to_string()));
    }
    Ok(())
}

/// Validates a peer fingerprint string.
pub fn validate_fingerprint(fingerprint: &str) -> Result<(), FerryError> {
    let ok = fingerprint.len() >= 16
        && fingerprint.len() <= 128
        && fingerprint
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':'));
    if !ok {
        return Err(FerryError::InvalidAnnouncement(
            "fingerprint must be 16..=128 safe identifier bytes".into(),
        ));
    }
    Ok(())
}

/// Returns `true` if `value` is a 64-character lowercase hexadecimal SHA-256 string.
pub fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Generates a random 64-char lowercase hex peer fingerprint using OS entropy.
pub fn generate_fingerprint() -> String {
    let mut bytes = [0_u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Generates a random 256-bit single-use upload token encoded as lowercase hex.
pub fn generate_upload_token() -> String {
    let mut bytes = [0_u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Salted SHA-256 PIN verifier with constant-time comparison, secret zeroization,
/// and brute-force lockout protection.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PinVerifier {
    salt: [u8; 16],
    digest: [u8; 32],
    #[zeroize(skip)]
    max_failures: u32,
    #[zeroize(skip)]
    failed_attempts: u32,
}

impl fmt::Debug for PinVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinVerifier")
            .field("salt", &"<redacted>")
            .field("digest", &"<redacted>")
            .field("max_failures", &self.max_failures)
            .field("failed_attempts", &self.failed_attempts)
            .finish()
    }
}

impl PinVerifier {
    /// Creates a salted PIN verifier that locks out after `max_failures` consecutive wrong attempts.
    pub fn new(pin: &str, max_failures: u32) -> Result<Self, FerryError> {
        if pin.trim().is_empty() || pin.len() > 64 {
            return Err(FerryError::InvalidPin(
                "PIN must be 1..=64 non-whitespace bytes".into(),
            ));
        }
        if max_failures == 0 {
            return Err(FerryError::InvalidPin(
                "max_failures must be greater than zero".into(),
            ));
        }
        let mut salt = [0_u8; 16];
        OsRng.fill_bytes(&mut salt);
        let digest = hash_pin(&salt, pin);
        Ok(Self {
            salt,
            digest,
            max_failures,
            failed_attempts: 0,
        })
    }

    /// Returns `true` if the verifier has locked out further attempts.
    pub fn is_locked_out(&self) -> bool {
        self.failed_attempts >= self.max_failures
    }

    /// Verifies `candidate` in constant time, tracking consecutive failed attempts.
    pub fn verify(&mut self, candidate: &str) -> Result<(), FerryError> {
        if self.is_locked_out() {
            return Err(FerryError::PinLockedOut);
        }
        let mut computed = hash_pin(&self.salt, candidate);
        let matched = bool::from(self.digest.ct_eq(&computed));
        computed.zeroize();
        if matched {
            self.failed_attempts = 0;
            Ok(())
        } else {
            self.failed_attempts = self.failed_attempts.saturating_add(1);
            if self.is_locked_out() {
                Err(FerryError::PinLockedOut)
            } else {
                Err(FerryError::PinRejected)
            }
        }
    }
}

fn hash_pin(salt: &[u8; 16], candidate: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(PIN_DOMAIN_TAG);
    hasher.update(salt);
    hasher.update(b":");
    hasher.update(candidate.as_bytes());
    hasher.finalize().into()
}

/// Trust-On-First-Use (TOFU) peer fingerprint store detecting identity substitution.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FingerprintTrustStore {
    pinned: BTreeMap<String, String>,
}

impl FingerprintTrustStore {
    /// Creates an empty trust store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Pins `fingerprint` on first observation for `peer_id`, or verifies an exact match.
    pub fn observe_or_verify(
        &mut self,
        peer_id: &str,
        fingerprint: &str,
    ) -> Result<bool, FerryError> {
        validate_fingerprint(fingerprint)?;
        match self.pinned.get(peer_id) {
            None => {
                self.pinned
                    .insert(peer_id.to_string(), fingerprint.to_string());
                Ok(true)
            }
            Some(existing) if existing == fingerprint => Ok(false),
            Some(existing) => Err(FerryError::FingerprintMismatch {
                peer_id: peer_id.to_string(),
                expected: existing.clone(),
                actual: fingerprint.to_string(),
            }),
        }
    }

    /// Explicitly replaces the pinned fingerprint for `peer_id` after operator review.
    pub fn repin(&mut self, peer_id: &str, fingerprint: &str) -> Result<(), FerryError> {
        validate_fingerprint(fingerprint)?;
        self.pinned
            .insert(peer_id.to_string(), fingerprint.to_string());
        Ok(())
    }

    /// Returns the currently pinned fingerprint for `peer_id`, if any.
    pub fn pinned_fingerprint(&self, peer_id: &str) -> Option<&str> {
        self.pinned.get(peer_id).map(String::as_str)
    }
}

/// Policy limits enforced on every inbound receive session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivePolicy {
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    pub max_files_per_session: usize,
    pub session_ttl_secs: i64,
}

impl Default for ReceivePolicy {
    fn default() -> Self {
        Self {
            max_file_bytes: 4 * 1024 * 1024 * 1024,
            max_total_bytes: 16 * 1024 * 1024 * 1024,
            max_files_per_session: MAX_FILES_PER_SESSION,
            session_ttl_secs: 300,
        }
    }
}

/// Lifecycle status of a single inbound transfer session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    PendingConsent,
    Transferring,
    Completed,
    Cancelled,
}

/// Per-file tracking state inside an approved receive session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedFilePlan {
    pub file_id: String,
    pub safe_file_name: String,
    pub expected_size: u64,
    pub expected_sha256: Option<String>,
    pub file_type: String,
    pub completed: bool,
}

struct TokenRecord {
    token: String,
    consumed: bool,
    plan: AcceptedFilePlan,
}

impl fmt::Debug for TokenRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenRecord")
            .field("token", &"<redacted>")
            .field("consumed", &self.consumed)
            .field("plan", &self.plan)
            .finish()
    }
}

/// Public summary of a pending or active inbound session shown in consent UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSummary {
    pub session_id: String,
    pub sender_alias: String,
    pub sender_fingerprint: String,
    pub status: SessionStatus,
    pub total_bytes: u64,
    pub file_names: Vec<String>,
    pub expires_at: DateTime<Utc>,
}

struct SessionRecord {
    session_id: String,
    sender: DeviceAnnouncement,
    status: SessionStatus,
    total_bytes: u64,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    requested_files: BTreeMap<String, (FileMetadata, String)>,
    tokens: BTreeMap<String, TokenRecord>,
}

impl fmt::Debug for SessionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionRecord")
            .field("session_id", &self.session_id)
            .field("status", &self.status)
            .field("total_bytes", &self.total_bytes)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Consent-first LocalSend v2 receive session coordinator.
#[derive(Debug)]
pub struct ReceiveSessionManager {
    policy: ReceivePolicy,
    pin: Option<PinVerifier>,
    sessions: BTreeMap<String, SessionRecord>,
}

impl ReceiveSessionManager {
    /// Creates a new session manager with `policy` and an optional [`PinVerifier`].
    pub fn new(policy: ReceivePolicy, pin: Option<PinVerifier>) -> Self {
        Self {
            policy,
            pin,
            sessions: BTreeMap::new(),
        }
    }

    /// Validates an incoming `prepare-upload` request and queues it in `PendingConsent`.
    pub fn prepare_upload(
        &mut self,
        request: PrepareUploadRequest,
        pin_candidate: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<SessionSummary, FerryError> {
        request.info.validate()?;
        if let Some(verifier) = &mut self.pin {
            let supplied = pin_candidate.ok_or(FerryError::PinRejected)?;
            verifier.verify(supplied)?;
        }

        if request.files.is_empty() {
            return Err(FerryError::PolicyRejected(
                "prepare-upload must include at least one file".into(),
            ));
        }
        if request.files.len() > self.policy.max_files_per_session {
            return Err(FerryError::PolicyRejected(
                "file count exceeds session limit".into(),
            ));
        }

        let mut total_bytes: u64 = 0;
        let mut requested_files = BTreeMap::new();
        let mut file_names = Vec::with_capacity(request.files.len());
        for (map_key, meta) in request.files {
            if map_key != meta.id {
                return Err(FerryError::InvalidMetadata(
                    "files map key must match FileMetadata.id".into(),
                ));
            }
            let safe_name = meta.validate()?;
            if meta.size > self.policy.max_file_bytes {
                return Err(FerryError::PolicyRejected(format!(
                    "file '{safe_name}' exceeds max_file_bytes"
                )));
            }
            total_bytes = total_bytes
                .checked_add(meta.size)
                .ok_or_else(|| FerryError::PolicyRejected("total size overflow".into()))?;
            if total_bytes > self.policy.max_total_bytes {
                return Err(FerryError::PolicyRejected(
                    "total transfer size exceeds max_total_bytes".into(),
                ));
            }
            file_names.push(safe_name.clone());
            requested_files.insert(map_key, (meta, safe_name));
        }

        let session_id = Uuid::new_v4().to_string();
        let expires_at = now + Duration::seconds(self.policy.session_ttl_secs.max(1));
        let summary = SessionSummary {
            session_id: session_id.clone(),
            sender_alias: request.info.alias.clone(),
            sender_fingerprint: request.info.fingerprint.clone(),
            status: SessionStatus::PendingConsent,
            total_bytes,
            file_names,
            expires_at,
        };

        self.sessions.insert(
            session_id.clone(),
            SessionRecord {
                session_id,
                sender: request.info,
                status: SessionStatus::PendingConsent,
                total_bytes,
                created_at: now,
                expires_at,
                requested_files,
                tokens: BTreeMap::new(),
            },
        );
        Ok(summary)
    }

    /// Explicitly approves a pending session (optionally filtering accepted file IDs)
    /// and mints single-use per-file upload tokens.
    pub fn approve_session(
        &mut self,
        session_id: &str,
        selected_file_ids: Option<&BTreeSet<String>>,
        now: DateTime<Utc>,
    ) -> Result<PrepareUploadResponse, FerryError> {
        let session = self
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| FerryError::SessionNotFound(session_id.to_string()))?;
        if now > session.expires_at {
            session.status = SessionStatus::Cancelled;
            return Err(FerryError::SessionExpired(session_id.to_string()));
        }
        if session.status != SessionStatus::PendingConsent {
            return Err(FerryError::InvalidSessionState(
                "only PendingConsent sessions may be approved".into(),
            ));
        }

        let mut token_map = BTreeMap::new();
        for (file_id, (meta, safe_name)) in &session.requested_files {
            if let Some(filter) = selected_file_ids {
                if !filter.contains(file_id) {
                    continue;
                }
            }
            let token = generate_upload_token();
            let plan = AcceptedFilePlan {
                file_id: file_id.clone(),
                safe_file_name: safe_name.clone(),
                expected_size: meta.size,
                expected_sha256: meta.sha256.clone(),
                file_type: meta.file_type.clone(),
                completed: false,
            };
            token_map.insert(file_id.clone(), token.clone());
            session.tokens.insert(
                file_id.clone(),
                TokenRecord {
                    token,
                    consumed: false,
                    plan,
                },
            );
        }

        if token_map.is_empty() {
            session.status = SessionStatus::Cancelled;
            return Err(FerryError::PolicyRejected(
                "no files were approved for transfer".into(),
            ));
        }

        session.status = SessionStatus::Transferring;
        Ok(PrepareUploadResponse {
            session_id: session.session_id.clone(),
            files: token_map,
        })
    }

    /// Cancels or rejects a session and revokes all remaining upload tokens.
    pub fn cancel_session(&mut self, session_id: &str) -> Result<(), FerryError> {
        let session = self
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| FerryError::SessionNotFound(session_id.to_string()))?;
        session.status = SessionStatus::Cancelled;
        for record in session.tokens.values_mut() {
            record.consumed = true;
        }
        Ok(())
    }

    /// Authorizes and consumes the single-use upload token for `(session_id, file_id)`.
    pub fn authorize_upload(
        &mut self,
        session_id: &str,
        file_id: &str,
        token: &str,
        now: DateTime<Utc>,
    ) -> Result<AcceptedFilePlan, FerryError> {
        let session = self
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| FerryError::SessionNotFound(session_id.to_string()))?;
        if now > session.expires_at {
            session.status = SessionStatus::Cancelled;
            return Err(FerryError::SessionExpired(session_id.to_string()));
        }
        if session.status != SessionStatus::Transferring {
            return Err(FerryError::InvalidSessionState(
                "session is not active for uploads".into(),
            ));
        }
        let record = session
            .tokens
            .get_mut(file_id)
            .ok_or(FerryError::InvalidUploadToken)?;
        if record.consumed {
            return Err(FerryError::InvalidUploadToken);
        }
        let matches_token = bool::from(record.token.as_bytes().ct_eq(token.as_bytes()));
        if !matches_token {
            return Err(FerryError::InvalidUploadToken);
        }
        record.consumed = true;
        Ok(record.plan.clone())
    }

    /// Verifies received byte count and optional SHA-256 digest and marks the file completed.
    pub fn mark_file_completed(
        &mut self,
        session_id: &str,
        file_id: &str,
        actual_size: u64,
        actual_sha256: &str,
    ) -> Result<SessionStatus, FerryError> {
        let session = self
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| FerryError::SessionNotFound(session_id.to_string()))?;
        let record = session
            .tokens
            .get_mut(file_id)
            .ok_or(FerryError::InvalidUploadToken)?;
        if actual_size != record.plan.expected_size {
            return Err(FerryError::SizeMismatch {
                expected: record.plan.expected_size,
                actual: actual_size,
            });
        }
        if let Some(expected_hash) = &record.plan.expected_sha256 {
            if expected_hash != actual_sha256 {
                return Err(FerryError::ChecksumMismatch {
                    expected: expected_hash.clone(),
                    actual: actual_sha256.to_string(),
                });
            }
        }
        record.plan.completed = true;
        let all_done = session.tokens.values().all(|r| r.plan.completed);
        if all_done {
            session.status = SessionStatus::Completed;
        }
        Ok(session.status)
    }

    /// Returns a summary of `session_id`, if present.
    pub fn session_summary(&self, session_id: &str) -> Option<SessionSummary> {
        self.sessions.get(session_id).map(|s| SessionSummary {
            session_id: s.session_id.clone(),
            sender_alias: s.sender.alias.clone(),
            sender_fingerprint: s.sender.fingerprint.clone(),
            status: s.status,
            total_bytes: s.total_bytes,
            file_names: s
                .requested_files
                .values()
                .map(|(_, name)| name.clone())
                .collect(),
            expires_at: s.expires_at,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn sample_peer() -> DeviceAnnouncement {
        DeviceAnnouncement {
            alias: "Workstation Alpha".into(),
            version: LOCALSEND_PROTOCOL_VERSION.into(),
            device_model: Some("Desktop".into()),
            device_type: Some(DeviceType::Desktop),
            fingerprint: generate_fingerprint(),
            port: DEFAULT_PORT,
            protocol: TransportProtocol::Https,
            download: false,
            announce: true,
        }
    }

    #[test]
    fn localsend_v2_json_uses_camel_case_wire_names() {
        let ann = sample_peer();
        let json = serde_json::to_string(&ann).unwrap();
        assert!(json.contains("\"deviceModel\""));
        assert!(json.contains("\"deviceType\""));
        let decoded: DeviceAnnouncement = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, ann);
    }

    #[test]
    fn sanitize_file_name_blocks_traversal_and_windows_reserved_names() {
        assert_eq!(
            sanitize_file_name("slides-v2.pdf").unwrap(),
            "slides-v2.pdf"
        );
        assert!(sanitize_file_name("../escape.txt").is_err());
        assert!(sanitize_file_name("dir/file.bin").is_err());
        assert!(sanitize_file_name("dir\\file.bin").is_err());
        assert!(sanitize_file_name("trailing.").is_err());
        assert!(sanitize_file_name("CON").is_err());
        assert!(sanitize_file_name("nul.txt").is_err());
        assert!(sanitize_file_name("COM9.log").is_err());
        assert!(sanitize_file_name("bad\0name").is_err());
    }

    #[test]
    fn pin_verifier_redacts_debug_and_locks_out_after_failures() {
        let mut pin = PinVerifier::new("482910", 2).unwrap();
        let dbg = format!("{pin:?}");
        assert!(!dbg.contains("482910"));
        assert!(dbg.contains("<redacted>"));

        assert_eq!(pin.verify("000000"), Err(FerryError::PinRejected));
        assert_eq!(pin.verify("111111"), Err(FerryError::PinLockedOut));
        assert_eq!(pin.verify("482910"), Err(FerryError::PinLockedOut));
    }

    #[test]
    fn tofu_trust_store_detects_fingerprint_substitution() {
        let mut store = FingerprintTrustStore::new();
        let fp1 = generate_fingerprint();
        let fp2 = generate_fingerprint();

        assert!(store.observe_or_verify("panel-301", &fp1).unwrap());
        assert!(!store.observe_or_verify("panel-301", &fp1).unwrap());
        let err = store.observe_or_verify("panel-301", &fp2).unwrap_err();
        assert!(matches!(err, FerryError::FingerprintMismatch { .. }));

        store.repin("panel-301", &fp2).unwrap();
        assert!(!store.observe_or_verify("panel-301", &fp2).unwrap());
    }

    #[test]
    fn receive_session_enforces_consent_single_use_tokens_and_checksum() {
        let pin = PinVerifier::new("654321", 3).unwrap();
        let mut mgr = ReceiveSessionManager::new(ReceivePolicy::default(), Some(pin));
        let now = Utc::now();

        let digest = hex::encode(Sha256::digest(b"hello lan"));
        let mut files = BTreeMap::new();
        files.insert(
            "f1".into(),
            FileMetadata {
                id: "f1".into(),
                file_name: "note.txt".into(),
                size: 9,
                file_type: "text/plain".into(),
                sha256: Some(digest.clone()),
                preview: Some("hello lan".into()),
                metadata: None,
            },
        );
        let req = PrepareUploadRequest {
            info: sample_peer(),
            files,
        };

        let no_pin = mgr.prepare_upload(req.clone(), None, now);
        assert_eq!(no_pin, Err(FerryError::PinRejected));

        let summary = mgr.prepare_upload(req, Some("654321"), now).unwrap();
        assert_eq!(summary.status, SessionStatus::PendingConsent);

        // Upload before approval must be denied.
        let early = mgr.authorize_upload(&summary.session_id, "f1", "fake", now);
        assert!(matches!(early, Err(FerryError::InvalidSessionState(_))));

        let approved = mgr.approve_session(&summary.session_id, None, now).unwrap();
        let token = approved.files.get("f1").unwrap();

        let bad_tok = mgr.authorize_upload(&summary.session_id, "f1", "wrong", now);
        assert_eq!(bad_tok, Err(FerryError::InvalidUploadToken));

        let plan = mgr
            .authorize_upload(&summary.session_id, "f1", token, now)
            .unwrap();
        assert_eq!(plan.safe_file_name, "note.txt");

        // Replaying the same single-use token must fail.
        let replay = mgr.authorize_upload(&summary.session_id, "f1", token, now);
        assert_eq!(replay, Err(FerryError::InvalidUploadToken));

        let bad_hash = mgr.mark_file_completed(&summary.session_id, "f1", 9, &"0".repeat(64));
        assert!(matches!(bad_hash, Err(FerryError::ChecksumMismatch { .. })));

        let final_status = mgr
            .mark_file_completed(&summary.session_id, "f1", 9, &digest)
            .unwrap();
        assert_eq!(final_status, SessionStatus::Completed);
    }
}
