//! Privilege-separated Ed25519 HITL consent signing, strict verification,
//! multi-key rotation, and bounded replay-protected nonce storage.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex, RwLock};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::canonical::canonical_json_digest;
use crate::error::CordonError;
use crate::identity::{validate_action_name, validate_identifier};

/// Default key identifier assigned by [`ConsentAuthority::generate`] and [`ConsentAuthority::from_seed`].
pub const DEFAULT_KEY_ID: &str = "default";

/// Minimum allowed consent ticket TTL in seconds (1 second).
pub const MIN_CONSENT_TTL_SECS: i64 = 1;

/// Maximum allowed consent ticket TTL in seconds (24 hours).
pub const MAX_CONSENT_TTL_SECS: i64 = 86_400;

/// Default maximum permitted forward clock skew (in seconds) for `issued_at` validation.
pub const DEFAULT_MAX_CLOCK_SKEW_SECS: i64 = 5;

/// Default maximum capacity of [`InMemoryNonceStore`] to prevent unbounded memory growth.
pub const DEFAULT_MAX_NONCE_ENTRIES: usize = 65_536;

const CONSENT_DOMAIN_V2: &[u8] = b"cordon-hitl-v2";

/// Challenge returned when an `L2HumanConsent` action lacks a valid consent ticket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentChallenge {
    /// Registered action name requiring approval.
    pub action: String,
    /// Hex-encoded SHA-256 digest of the canonicalized JSON parameters.
    pub params_digest: String,
    /// Requesting principal identifier.
    pub principal_id: String,
    /// Optional delegated agent identifier, when invoked via an agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    /// Human-readable description of the action requiring approval.
    pub summary: String,
}

/// One-time Ed25519-signed authorization ticket issued after explicit user approval.
///
/// Its [`fmt::Debug`] implementation redacts `signature_b64` to prevent accidental
/// leakage of raw cryptographic tickets into diagnostic logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentTicket {
    /// Identifier of the signing key used to issue this ticket (supports multi-key rotation).
    pub key_id: String,
    /// Globally unique single-use nonce enforced by the verifier's [`NonceStore`].
    pub nonce: Uuid,
    /// Exact action name bound by this ticket.
    pub action: String,
    /// Canonical SHA-256 digest of the exact JSON parameters bound by this ticket.
    pub params_digest: String,
    /// Exact principal identifier authorized by this ticket.
    pub principal_id: String,
    /// Optional agent identifier binding; when `Some`, the invoking context MUST match this agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    /// UTC timestamp when this ticket was issued.
    pub issued_at: DateTime<Utc>,
    /// UTC timestamp after which this ticket is invalid.
    pub expires_at: DateTime<Utc>,
    /// Standard Base64-encoded 64-byte Ed25519 signature over the canonical `cordon-hitl-v2` payload.
    pub signature_b64: String,
}

impl fmt::Debug for ConsentTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsentTicket")
            .field("key_id", &self.key_id)
            .field("nonce", &self.nonce)
            .field("action", &self.action)
            .field("params_digest", &self.params_digest)
            .field("principal_id", &self.principal_id)
            .field("agent_id", &self.agent_id)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("signature_b64", &"[REDACTED]")
            .finish()
    }
}

impl ConsentTicket {
    /// Constructs the canonical, unambiguous length-prefixed binary payload signed by Ed25519.
    ///
    /// Wire format (`cordon-hitl-v2`):
    /// - Domain prefix: `b"cordon-hitl-v2"`
    /// - `u32` BE length + `key_id` UTF-8 bytes
    /// - `u32` BE length (`16`) + `nonce` raw 16 bytes
    /// - `u32` BE length + `action` UTF-8 bytes
    /// - `u32` BE length + `params_digest` UTF-8 bytes
    /// - `u32` BE length + `principal_id` UTF-8 bytes
    /// - Optional `agent_id`: `0u8` if `None`, or `1u8` + `u32` BE length + UTF-8 bytes if `Some`
    /// - `issued_at`: `i64` BE unix seconds + `u32` BE subsecond nanoseconds
    /// - `expires_at`: `i64` BE unix seconds + `u32` BE subsecond nanoseconds
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn signing_payload(
        key_id: &str,
        nonce: Uuid,
        action: &str,
        params_digest: &str,
        principal_id: &str,
        agent_id: Option<&str>,
        issued_at: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Result<Vec<u8>, CordonError> {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(CONSENT_DOMAIN_V2);
        write_len_prefixed(&mut buf, key_id.as_bytes())?;
        write_len_prefixed(&mut buf, nonce.as_bytes())?;
        write_len_prefixed(&mut buf, action.as_bytes())?;
        write_len_prefixed(&mut buf, params_digest.as_bytes())?;
        write_len_prefixed(&mut buf, principal_id.as_bytes())?;
        match agent_id {
            None => buf.push(0u8),
            Some(agent) => {
                buf.push(1u8);
                write_len_prefixed(&mut buf, agent.as_bytes())?;
            }
        }
        buf.extend_from_slice(&issued_at.timestamp().to_be_bytes());
        buf.extend_from_slice(&issued_at.timestamp_subsec_nanos().to_be_bytes());
        buf.extend_from_slice(&expires_at.timestamp().to_be_bytes());
        buf.extend_from_slice(&expires_at.timestamp_subsec_nanos().to_be_bytes());
        Ok(buf)
    }
}

fn write_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) -> Result<(), CordonError> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| CordonError::InvalidConsent("signed field exceeds u32 length".into()))?;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
    Ok(())
}

/// Privilege-separated Ed25519 signer for issuing single-use [`ConsentTicket`]s.
///
/// The 32-byte Ed25519 seed is zeroized on drop via [`Zeroize`] + [`ZeroizeOnDrop`],
/// redacted in [`fmt::Debug`], and never exposed to [`crate::ActionRegistry`].
///
/// # Examples
///
/// ```
/// use chrono::Duration;
/// use cordon_core::{ConsentSigner, ConsentVerifier};
/// use serde_json::json;
///
/// let signer = ConsentSigner::generate("key-2026-01").unwrap();
/// let verifier = ConsentVerifier::new(signer.key_id(), signer.verifying_key()).unwrap();
///
/// let params = json!({ "prefix": "198.51.100.0/24" });
/// let ticket = signer
///     .issue("net.apply_split_route", &params, "alice@example.com", Duration::seconds(60))
///     .unwrap();
///
/// verifier
///     .verify_and_consume(&ticket, "net.apply_split_route", &params, "alice@example.com", None)
///     .unwrap();
/// ```
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ConsentSigner {
    seed: [u8; 32],
    #[zeroize(skip)]
    key_id: String,
    #[zeroize(skip)]
    verifying_key: VerifyingKey,
}

impl fmt::Debug for ConsentSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsentSigner")
            .field("key_id", &self.key_id)
            .field("verifying_key", &self.verifying_key_hex())
            .field("seed", &"[REDACTED]")
            .finish()
    }
}

impl ConsentSigner {
    /// Generates a fresh Ed25519 consent signing key using OS entropy under `key_id`.
    pub fn generate(key_id: impl Into<String>) -> Result<Self, CordonError> {
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        let result = Self::from_seed(key_id, seed);
        seed.zeroize();
        result
    }

    /// Creates a signer from an explicit 32-byte Ed25519 seed and scrubs the stack copy.
    pub fn from_seed(key_id: impl Into<String>, mut seed: [u8; 32]) -> Result<Self, CordonError> {
        let key_id = key_id.into();
        if let Err(err) = validate_identifier("key_id", &key_id) {
            seed.zeroize();
            return Err(err);
        }
        let signer = Self::from_seed_validated(key_id, &mut seed);
        Ok(signer)
    }

    pub(crate) fn from_seed_default(mut seed: [u8; 32]) -> Self {
        Self::from_seed_validated(DEFAULT_KEY_ID.to_string(), &mut seed)
    }

    fn from_seed_validated(key_id: String, seed: &mut [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(seed);
        let verifying_key = signing_key.verifying_key();
        let stored_seed = *seed;
        seed.zeroize();
        Self {
            seed: stored_seed,
            key_id,
            verifying_key,
        }
    }

    /// Returns the key identifier attached to tickets issued by this signer.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Returns the Ed25519 public verifying key corresponding to this signer.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.verifying_key
    }

    /// Returns the lowercase hex-encoded 32-byte Ed25519 public verifying key.
    pub fn verifying_key_hex(&self) -> String {
        hex::encode(self.verifying_key.as_bytes())
    }

    /// Issues a single-use consent ticket bound to `(action, params, principal_id)` using current UTC time.
    ///
    /// Enforces TTL bounds of `1s..=86400s`.
    pub fn issue(
        &self,
        action: impl Into<String>,
        params: &Value,
        principal_id: impl Into<String>,
        ttl: Duration,
    ) -> Result<ConsentTicket, CordonError> {
        self.issue_at(action, params, principal_id, None, Utc::now(), ttl)
    }

    /// Issues a single-use consent ticket optionally bound to a specific delegated `agent_id`.
    pub fn issue_for_agent(
        &self,
        action: impl Into<String>,
        params: &Value,
        principal_id: impl Into<String>,
        agent_id: Option<String>,
        ttl: Duration,
    ) -> Result<ConsentTicket, CordonError> {
        self.issue_at(action, params, principal_id, agent_id, Utc::now(), ttl)
    }

    /// Issues a single-use consent ticket at an explicit `issued_at` timestamp (useful for deterministic testing).
    pub fn issue_at(
        &self,
        action: impl Into<String>,
        params: &Value,
        principal_id: impl Into<String>,
        agent_id: Option<String>,
        issued_at: DateTime<Utc>,
        ttl: Duration,
    ) -> Result<ConsentTicket, CordonError> {
        let action = action.into();
        let principal_id = principal_id.into();

        validate_action_name(&action)?;
        validate_identifier("principal_id", &principal_id)?;
        if let Some(ref aid) = agent_id {
            validate_identifier("agent_id", aid)?;
        }
        validate_ttl(ttl)?;

        let params_digest = canonical_json_digest(params)?;
        let expires_at = issued_at
            .checked_add_signed(ttl)
            .ok_or_else(|| CordonError::InvalidTtl("consent ticket expiry overflow".into()))?;
        let nonce = Uuid::new_v4();

        let payload = ConsentTicket::signing_payload(
            &self.key_id,
            nonce,
            &action,
            &params_digest,
            &principal_id,
            agent_id.as_deref(),
            issued_at,
            expires_at,
        )?;

        let signing_key = SigningKey::from_bytes(&self.seed);
        let signature = signing_key.sign(&payload);

        Ok(ConsentTicket {
            key_id: self.key_id.clone(),
            nonce,
            action,
            params_digest,
            principal_id,
            agent_id,
            issued_at,
            expires_at,
            signature_b64: BASE64.encode(signature.to_bytes()),
        })
    }
}

fn validate_ttl(ttl: Duration) -> Result<(), CordonError> {
    let min = Duration::seconds(MIN_CONSENT_TTL_SECS);
    let max = Duration::seconds(MAX_CONSENT_TTL_SECS);
    if ttl < min || ttl > max {
        return Err(CordonError::InvalidTtl(format!(
            "TTL must be between {MIN_CONSENT_TTL_SECS}s and {MAX_CONSENT_TTL_SECS}s"
        )));
    }
    Ok(())
}

/// Pluggable replay-protection store tracking consumed [`ConsentTicket`] nonces until expiry.
pub trait NonceStore: fmt::Debug + Send + Sync {
    /// Atomically checks and records `nonce` until `expires_at` relative to `now`.
    ///
    /// Returns `Ok(true)` if the nonce was newly recorded, `Ok(false)` if it was already
    /// consumed, or `Err(CordonError)` if the store rejected the write (for example, capacity limit).
    fn consume(
        &self,
        nonce: Uuid,
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<bool, CordonError>;

    /// Removes all consumed nonces whose `expires_at < now`, returning the pruned count.
    fn prune_expired(&self, now: DateTime<Utc>) -> Result<usize, CordonError>;
}

#[derive(Debug, Default)]
struct NonceStoreState {
    nonces: HashMap<Uuid, DateTime<Utc>>,
    expirations: BinaryHeap<Reverse<(DateTime<Utc>, Uuid)>>,
}

impl NonceStoreState {
    fn prune_expired(&mut self, now: DateTime<Utc>) -> usize {
        let mut pruned = 0;
        while let Some(&Reverse((exp, id))) = self.expirations.peek() {
            if now > exp {
                self.expirations.pop();
                if self.nonces.get(&id).copied() == Some(exp) {
                    self.nonces.remove(&id);
                    pruned += 1;
                }
            } else {
                break;
            }
        }
        pruned
    }
}

/// Bounded, TTL-pruning in-memory [`NonceStore`] preventing both replay attacks and OOM DoS.
///
/// Expired nonces (`expires_at < now`) are pruned automatically on every write in amortized
/// `O(log n)` time using a min-heap indexed by expiration timestamp.
pub struct InMemoryNonceStore {
    state: Mutex<NonceStoreState>,
    max_capacity: usize,
}

impl fmt::Debug for InMemoryNonceStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let active = self.state.lock().map(|g| g.nonces.len()).ok();
        f.debug_struct("InMemoryNonceStore")
            .field("active_nonces", &active)
            .field("max_capacity", &self.max_capacity)
            .finish()
    }
}

impl Default for InMemoryNonceStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryNonceStore {
    /// Creates an in-memory nonce store with [`DEFAULT_MAX_NONCE_ENTRIES`] capacity.
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_MAX_NONCE_ENTRIES)
    }

    /// Creates an in-memory nonce store capped at `max_capacity` simultaneously active nonces.
    pub fn with_capacity(max_capacity: usize) -> Self {
        Self {
            state: Mutex::new(NonceStoreState::default()),
            max_capacity,
        }
    }

    /// Returns the number of currently tracked nonces (before any additional pruning).
    pub fn len(&self) -> Result<usize, CordonError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| CordonError::Internal("consent nonce store lock poisoned".into()))?;
        Ok(guard.nonces.len())
    }

    /// Returns `true` if no nonces are currently stored.
    pub fn is_empty(&self) -> Result<bool, CordonError> {
        Ok(self.len()? == 0)
    }

    /// Returns the configured maximum active nonce capacity.
    pub fn max_capacity(&self) -> usize {
        self.max_capacity
    }
}

impl NonceStore for InMemoryNonceStore {
    fn consume(
        &self,
        nonce: Uuid,
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<bool, CordonError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CordonError::Internal("consent nonce store lock poisoned".into()))?;
        guard.prune_expired(now);

        if guard.nonces.contains_key(&nonce) {
            return Ok(false);
        }
        if guard.nonces.len() >= self.max_capacity {
            return Err(CordonError::Internal(format!(
                "consent nonce store capacity ({}) exceeded",
                self.max_capacity
            )));
        }

        guard.nonces.insert(nonce, expires_at);
        guard.expirations.push(Reverse((expires_at, nonce)));
        Ok(true)
    }

    fn prune_expired(&self, now: DateTime<Utc>) -> Result<usize, CordonError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CordonError::Internal("consent nonce store lock poisoned".into()))?;
        Ok(guard.prune_expired(now))
    }
}

/// Privilege-separated Ed25519 consent verifier supporting multi-key rotation,
/// strict signature verification, temporal skew checks, agent binding, and pluggable
/// replay protection via [`NonceStore`].
pub struct ConsentVerifier {
    keys: RwLock<BTreeMap<String, VerifyingKey>>,
    nonce_store: Arc<dyn NonceStore>,
    max_clock_skew: Duration,
}

impl fmt::Debug for ConsentVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let key_hexes = self.keys.read().ok().map(|guard| {
            guard
                .iter()
                .map(|(id, vk)| (id.clone(), hex::encode(vk.as_bytes())))
                .collect::<BTreeMap<String, String>>()
        });
        f.debug_struct("ConsentVerifier")
            .field("keys", &key_hexes)
            .field("max_clock_skew", &self.max_clock_skew)
            .field("nonce_store", &self.nonce_store)
            .finish()
    }
}

impl ConsentVerifier {
    /// Creates a verifier pinned to a single initial `(key_id, verifying_key)` pair.
    pub fn new(
        key_id: impl Into<String>,
        verifying_key: VerifyingKey,
    ) -> Result<Self, CordonError> {
        let key_id = key_id.into();
        validate_identifier("key_id", &key_id)?;
        let mut keys = BTreeMap::new();
        keys.insert(key_id, verifying_key);
        Ok(Self {
            keys: RwLock::new(keys),
            nonce_store: Arc::new(InMemoryNonceStore::new()),
            max_clock_skew: Duration::seconds(DEFAULT_MAX_CLOCK_SKEW_SECS),
        })
    }

    /// Creates a verifier from an explicit map of pinned `(key_id -> VerifyingKey)` entries.
    pub fn from_keys(keys: BTreeMap<String, VerifyingKey>) -> Result<Self, CordonError> {
        for key_id in keys.keys() {
            validate_identifier("key_id", key_id)?;
        }
        Ok(Self {
            keys: RwLock::new(keys),
            nonce_store: Arc::new(InMemoryNonceStore::new()),
            max_clock_skew: Duration::seconds(DEFAULT_MAX_CLOCK_SKEW_SECS),
        })
    }

    pub(crate) fn from_default_key(verifying_key: VerifyingKey) -> Self {
        let mut keys = BTreeMap::new();
        keys.insert(DEFAULT_KEY_ID.to_string(), verifying_key);
        Self {
            keys: RwLock::new(keys),
            nonce_store: Arc::new(InMemoryNonceStore::new()),
            max_clock_skew: Duration::seconds(DEFAULT_MAX_CLOCK_SKEW_SECS),
        }
    }

    /// Adds an additional pinned public verifying key during construction.
    pub fn with_additional_key(
        self,
        key_id: impl Into<String>,
        verifying_key: VerifyingKey,
    ) -> Result<Self, CordonError> {
        self.add_key(key_id, verifying_key)?;
        Ok(self)
    }

    /// Replaces the default [`InMemoryNonceStore`] with a custom [`NonceStore`] implementation.
    pub fn with_nonce_store<N: NonceStore + 'static>(mut self, nonce_store: Arc<N>) -> Self {
        self.nonce_store = nonce_store;
        self
    }

    /// Replaces the default [`InMemoryNonceStore`] with a type-erased [`NonceStore`] trait object.
    pub fn with_dyn_nonce_store(mut self, nonce_store: Arc<dyn NonceStore>) -> Self {
        self.nonce_store = nonce_store;
        self
    }

    /// Sets the maximum tolerated forward clock skew when validating `ticket.issued_at`.
    pub fn with_max_clock_skew(mut self, max_clock_skew: Duration) -> Result<Self, CordonError> {
        if max_clock_skew < Duration::zero() {
            return Err(CordonError::InvalidTtl(
                "max_clock_skew must not be negative".into(),
            ));
        }
        self.max_clock_skew = max_clock_skew;
        Ok(self)
    }

    /// Registers or rotates a trusted verifying key under `key_id`.
    pub fn add_key(
        &self,
        key_id: impl Into<String>,
        verifying_key: VerifyingKey,
    ) -> Result<(), CordonError> {
        let key_id = key_id.into();
        validate_identifier("key_id", &key_id)?;
        let mut guard = self
            .keys
            .write()
            .map_err(|_| CordonError::Internal("verifier key lock poisoned".into()))?;
        guard.insert(key_id, verifying_key);
        Ok(())
    }

    /// Removes a previously registered verifying key, returning `true` if it existed.
    pub fn remove_key(&self, key_id: &str) -> Result<bool, CordonError> {
        let mut guard = self
            .keys
            .write()
            .map_err(|_| CordonError::Internal("verifier key lock poisoned".into()))?;
        Ok(guard.remove(key_id).is_some())
    }

    /// Looks up a pinned verifying key by `key_id`.
    pub fn verifying_key(&self, key_id: &str) -> Result<Option<VerifyingKey>, CordonError> {
        let guard = self
            .keys
            .read()
            .map_err(|_| CordonError::Internal("verifier key lock poisoned".into()))?;
        Ok(guard.get(key_id).copied())
    }

    /// Returns a snapshot of all currently pinned `(key_id -> VerifyingKey)` pairs.
    pub fn verifying_keys(&self) -> Result<BTreeMap<String, VerifyingKey>, CordonError> {
        let guard = self
            .keys
            .read()
            .map_err(|_| CordonError::Internal("verifier key lock poisoned".into()))?;
        Ok(guard.clone())
    }

    /// Returns `true` iff `key_id` is pinned and matches `expected` byte-for-byte.
    pub fn has_key(&self, key_id: &str, expected: &VerifyingKey) -> Result<bool, CordonError> {
        let guard = self
            .keys
            .read()
            .map_err(|_| CordonError::Internal("verifier key lock poisoned".into()))?;
        Ok(guard
            .get(key_id)
            .is_some_and(|vk| vk.as_bytes() == expected.as_bytes()))
    }

    /// Prunes expired nonces from the underlying [`NonceStore`] relative to current UTC time.
    pub fn prune_expired_nonces(&self) -> Result<usize, CordonError> {
        self.nonce_store.prune_expired(Utc::now())
    }

    /// Prunes expired nonces from the underlying [`NonceStore`] relative to `now`.
    pub fn prune_expired_nonces_at(&self, now: DateTime<Utc>) -> Result<usize, CordonError> {
        self.nonce_store.prune_expired(now)
    }

    /// Verifies a [`ConsentTicket`] against expected invocation parameters and consumes its nonce.
    pub fn verify_and_consume(
        &self,
        ticket: &ConsentTicket,
        expected_action: &str,
        expected_params: &Value,
        expected_principal: &str,
        expected_agent: Option<&str>,
    ) -> Result<(), CordonError> {
        self.verify_and_consume_at(
            ticket,
            expected_action,
            expected_params,
            expected_principal,
            expected_agent,
            Utc::now(),
        )
    }

    /// Verifies a [`ConsentTicket`] at an explicit UTC timestamp `now` and consumes its nonce.
    ///
    /// Enforces:
    /// 1. Valid non-empty, control-char-free identifiers on the ticket.
    /// 2. Exact match on `action`, `principal_id`, optional `agent_id`, and canonical `params_digest`.
    /// 3. Temporal validity: `issued_at < expires_at`, `issued_at <= now + max_clock_skew`, and `now <= expires_at`.
    /// 4. Strict Ed25519 signature verification (`verify_strict`) against the pinned key for `ticket.key_id`.
    /// 5. Single-use replay protection via [`NonceStore::consume`] ONLY after all checks succeed.
    pub fn verify_and_consume_at(
        &self,
        ticket: &ConsentTicket,
        expected_action: &str,
        expected_params: &Value,
        expected_principal: &str,
        expected_agent: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<(), CordonError> {
        validate_identifier("key_id", &ticket.key_id)
            .map_err(|e| CordonError::InvalidConsent(e.to_string()))?;
        validate_action_name(&ticket.action)
            .map_err(|e| CordonError::InvalidConsent(e.to_string()))?;
        validate_identifier("principal_id", &ticket.principal_id)
            .map_err(|e| CordonError::InvalidConsent(e.to_string()))?;
        if let Some(ref aid) = ticket.agent_id {
            validate_identifier("agent_id", aid)
                .map_err(|e| CordonError::InvalidConsent(e.to_string()))?;
        }

        if ticket.action != expected_action {
            return Err(CordonError::InvalidConsent("action mismatch".into()));
        }
        if ticket.principal_id != expected_principal {
            return Err(CordonError::InvalidConsent("principal mismatch".into()));
        }
        if let Some(ref bound_agent) = ticket.agent_id {
            if expected_agent != Some(bound_agent.as_str()) {
                return Err(CordonError::InvalidConsent("agent mismatch".into()));
            }
        }

        let expected_digest = canonical_json_digest(expected_params)?;
        if ticket.params_digest != expected_digest {
            return Err(CordonError::InvalidConsent(
                "parameter digest mismatch".into(),
            ));
        }

        if ticket.expires_at <= ticket.issued_at {
            return Err(CordonError::InvalidConsent(
                "ticket expiry must be after issued_at".into(),
            ));
        }
        let max_issued_at = now
            .checked_add_signed(self.max_clock_skew)
            .ok_or_else(|| CordonError::Internal("clock skew timestamp overflow".into()))?;
        if ticket.issued_at > max_issued_at {
            return Err(CordonError::InvalidConsent(
                "ticket issued_at is in the future".into(),
            ));
        }
        if now > ticket.expires_at {
            return Err(CordonError::InvalidConsent("ticket expired".into()));
        }

        let verifying_key = self.verifying_key(&ticket.key_id)?.ok_or_else(|| {
            CordonError::InvalidConsent(format!("unknown signing key_id '{}'", ticket.key_id))
        })?;

        let raw_sig = BASE64
            .decode(&ticket.signature_b64)
            .map_err(|_| CordonError::InvalidConsent("malformed base64 signature".into()))?;
        let sig_bytes: [u8; 64] = raw_sig
            .try_into()
            .map_err(|_| CordonError::InvalidConsent("invalid signature length".into()))?;
        let signature = Signature::from_bytes(&sig_bytes);

        let payload = ConsentTicket::signing_payload(
            &ticket.key_id,
            ticket.nonce,
            &ticket.action,
            &ticket.params_digest,
            &ticket.principal_id,
            ticket.agent_id.as_deref(),
            ticket.issued_at,
            ticket.expires_at,
        )?;
        verifying_key
            .verify_strict(&payload, &signature)
            .map_err(|_| CordonError::InvalidConsent("signature verification failed".into()))?;

        let inserted = self
            .nonce_store
            .consume(ticket.nonce, ticket.expires_at, now)?;
        if !inserted {
            return Err(CordonError::InvalidConsent(
                "ticket already consumed".into(),
            ));
        }

        Ok(())
    }
}

/// Convenience facade pairing a [`ConsentSigner`] with a pinned [`ConsentVerifier`].
///
/// For strict privilege separation in multi-process or sandboxed deployments, prefer
/// constructing [`ConsentSigner`] in the trusted approver process and passing only
/// [`ConsentVerifier`] into [`crate::ActionRegistry::with_verifier`].
pub struct ConsentAuthority {
    signer: ConsentSigner,
    verifier: Arc<ConsentVerifier>,
}

impl fmt::Debug for ConsentAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsentAuthority")
            .field("key_id", &self.signer.key_id())
            .field("verifying_key", &self.signer.verifying_key_hex())
            .finish_non_exhaustive()
    }
}

impl ConsentAuthority {
    /// Generates a new ephemeral Ed25519 consent authority under [`DEFAULT_KEY_ID`].
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        let authority = Self::from_seed(seed);
        seed.zeroize();
        authority
    }

    /// Creates a consent authority from a 32-byte seed under [`DEFAULT_KEY_ID`], scrubbing the stack seed.
    pub fn from_seed(mut seed: [u8; 32]) -> Self {
        let signer = ConsentSigner::from_seed_default(seed);
        seed.zeroize();
        let verifier = Arc::new(ConsentVerifier::from_default_key(signer.verifying_key()));
        Self { signer, verifier }
    }

    /// Generates a new ephemeral Ed25519 consent authority with a custom `key_id`.
    pub fn generate_with_key_id(key_id: impl Into<String>) -> Result<Self, CordonError> {
        let signer = ConsentSigner::generate(key_id)?;
        let verifier = Arc::new(ConsentVerifier::new(
            signer.key_id(),
            signer.verifying_key(),
        )?);
        Ok(Self { signer, verifier })
    }

    /// Creates a consent authority from a 32-byte seed and custom `key_id`, scrubbing the stack seed.
    pub fn from_seed_with_key_id(
        key_id: impl Into<String>,
        mut seed: [u8; 32],
    ) -> Result<Self, CordonError> {
        let signer = ConsentSigner::from_seed(key_id, seed)?;
        seed.zeroize();
        let verifier = Arc::new(ConsentVerifier::new(
            signer.key_id(),
            signer.verifying_key(),
        )?);
        Ok(Self { signer, verifier })
    }

    /// Returns the active signing key identifier.
    pub fn key_id(&self) -> &str {
        self.signer.key_id()
    }

    /// Borrows the underlying [`ConsentSigner`].
    pub fn signer(&self) -> &ConsentSigner {
        &self.signer
    }

    /// Clones the `Arc` handle to the underlying public-key [`ConsentVerifier`].
    pub fn verifier(&self) -> Arc<ConsentVerifier> {
        Arc::clone(&self.verifier)
    }

    /// Returns the Ed25519 public verifying key.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signer.verifying_key()
    }

    /// Returns the lowercase hex-encoded Ed25519 public verifying key.
    pub fn verifying_key_hex(&self) -> String {
        self.signer.verifying_key_hex()
    }

    /// Issues a single-use consent ticket bound to `(action, params, principal_id)`.
    pub fn issue(
        &self,
        action: impl Into<String>,
        params: &Value,
        principal_id: impl Into<String>,
        ttl: Duration,
    ) -> Result<ConsentTicket, CordonError> {
        self.signer.issue(action, params, principal_id, ttl)
    }

    /// Issues a single-use consent ticket optionally bound to a delegated `agent_id`.
    pub fn issue_for_agent(
        &self,
        action: impl Into<String>,
        params: &Value,
        principal_id: impl Into<String>,
        agent_id: Option<String>,
        ttl: Duration,
    ) -> Result<ConsentTicket, CordonError> {
        self.signer
            .issue_for_agent(action, params, principal_id, agent_id, ttl)
    }

    /// Issues a single-use consent ticket at an explicit `issued_at` timestamp.
    pub fn issue_at(
        &self,
        action: impl Into<String>,
        params: &Value,
        principal_id: impl Into<String>,
        agent_id: Option<String>,
        issued_at: DateTime<Utc>,
        ttl: Duration,
    ) -> Result<ConsentTicket, CordonError> {
        self.signer
            .issue_at(action, params, principal_id, agent_id, issued_at, ttl)
    }

    /// Verifies and consumes a [`ConsentTicket`] via the paired [`ConsentVerifier`].
    pub fn verify(
        &self,
        ticket: &ConsentTicket,
        expected_action: &str,
        expected_params: &Value,
        expected_principal: &str,
        expected_agent: Option<&str>,
    ) -> Result<(), CordonError> {
        self.verifier.verify_and_consume(
            ticket,
            expected_action,
            expected_params,
            expected_principal,
            expected_agent,
        )
    }

    /// Alias for [`Self::verify`].
    pub fn verify_and_consume(
        &self,
        ticket: &ConsentTicket,
        expected_action: &str,
        expected_params: &Value,
        expected_principal: &str,
        expected_agent: Option<&str>,
    ) -> Result<(), CordonError> {
        self.verify(
            ticket,
            expected_action,
            expected_params,
            expected_principal,
            expected_agent,
        )
    }
}
