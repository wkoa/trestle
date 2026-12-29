//! Weir HPKE: clean-room single-shot ephemeral-static `X25519 + HKDF-SHA256 + AES-256-GCM`
//! authenticated challenge-response construction bound to canonical AAD context.
//!
//! # Cryptographic Specification Notice
//!
//! **This crate does NOT implement wire-format [RFC 9180] HPKE.** It implements Weir's
//! purpose-built, single-shot ephemeral-static authenticated encryption scheme identified by
//! [`SUITE_ID`] (`"weir-hpke-v1:x25519-hkdf-sha256-aes256gcm"`):
//!
//! 1. **Key Agreement**: Each [`seal_challenge`] call draws a fresh 32-byte ephemeral X25519
//!    secret scalar `sk_e` (`pk_e = X25519_base(sk_e)`) and computes
//!    `shared = X25519(sk_e, pk_r)`. Both sealing and opening reject non-contributory
//!    (low-order) Curve25519 points via `SharedSecret::was_contributory()`.
//! 2. **Key & Nonce Derivation**:
//!    `HKDF-SHA256(salt = pk_e || pk_r, ikm = shared, info = SUITE_ID)` expands 44 bytes of
//!    output key material (`key = okm[0..32]`, `nonce = okm[32..44]`). Because `sk_e` is fresh
//!    per seal, every encryption uses a unique single-use key/nonce pair.
//! 3. **Canonical AAD**:
//!    `b"weir-aad-v1" || be32(domain.len()) || domain || be32(challenge_id.len()) || challenge_id || request_digest`.
//! 4. **Authenticated Encryption**: `AES-256-GCM(key, nonce, plaintext, aad)`.
//!
//! Secret scalars and derived key material are zeroized on drop, [`DeviceKeypair`] redacts
//! secrets in [`fmt::Debug`], [`open_challenge_zeroizing`] returns a [`Zeroizing`] plaintext
//! buffer, and [`ChallengeReplayGuard`] provides bounded, timestamp-pruned single-use replay
//! defense.
//!
//! [RFC 9180]: https://www.rfc-editor.org/rfc/rfc9180
//!
//! # Example
//!
//! ```
//! use weir_hpke::{
//!     digest_request, seal_challenge, ChallengeContext, ChallengeReplayGuard, DeviceKeypair,
//! };
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let device = DeviceKeypair::generate();
//! let digest = digest_request(b"POST /v1/device/attest host=vpn.example.com");
//! let ctx = ChallengeContext::new("vpn.example.com", "chg-doc-001", digest)?;
//!
//! let sealed = seal_challenge(&device.public_key(), &ctx, b"ephemeral-challenge-nonce")?;
//!
//! let mut guard = ChallengeReplayGuard::new(1024)?;
//! let now = 1_700_000_000;
//! let expires_at = now + 60;
//!
//! let opened = guard.open_challenge_zeroizing(&device, &ctx, &sealed, expires_at, now)?;
//! assert_eq!(&opened[..], b"ephemeral-challenge-nonce");
//!
//! // Replaying the same challenge_id is rejected immediately.
//! assert!(guard
//!     .open_challenge_zeroizing(&device, &ctx, &sealed, expires_at, now + 1)
//!     .is_err());
//! # Ok(())
//! # }
//! ```

use std::collections::BTreeMap;
use std::fmt;

use aes_gcm::aead::{Aead, KeyInit, Nonce, Payload};
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use x25519_dalek::StaticSecret;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use x25519_dalek::PublicKey;
pub use zeroize::Zeroizing;

/// Byte length of an X25519 key and an AES-256 symmetric key.
pub const KEY_LEN: usize = 32;

/// Byte length of an AES-256-GCM nonce.
pub const NONCE_LEN: usize = 12;

/// Maximum allowed byte length of [`ChallengeContext::domain`].
pub const MAX_DOMAIN_LEN: usize = 255;

/// Maximum allowed byte length of [`ChallengeContext::challenge_id`].
pub const MAX_CHALLENGE_ID_LEN: usize = 128;

/// Protocol suite identifier used as the HKDF-SHA256 `info` string.
///
/// Explicitly distinguishes Weir's clean-room single-shot construction from wire-format RFC 9180.
pub const SUITE_ID: &str = "weir-hpke-v1:x25519-hkdf-sha256-aes256gcm";

/// HKDF expansion context identifying Weir's cipher suite.
const HPKE_INFO: &[u8] = SUITE_ID.as_bytes();

/// Domain prefix prepended to canonical AAD buffers.
const AAD_PREFIX: &[u8] = b"weir-aad-v1";

/// Errors returned by Weir HPKE key handling, challenge sealing/opening, and replay defense.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum HpkeError {
    /// Supplied raw key material did not match [`KEY_LEN`] bytes.
    #[error("invalid key length: expected {expected} bytes, got {actual}")]
    InvalidKeyLength {
        /// Expected key length in bytes.
        expected: usize,
        /// Actual supplied slice length in bytes.
        actual: usize,
    },
    /// One or more [`ChallengeContext`] fields failed validation.
    #[error("invalid challenge context: {0}")]
    InvalidContext(&'static str),
    /// X25519 Diffie-Hellman produced an all-zero (non-contributory) shared secret.
    #[error("non-contributory X25519 shared secret rejected")]
    LowOrderSharedSecret,
    /// HKDF expansion or AEAD cipher initialization failed.
    #[error("HKDF key derivation failed")]
    KeyDerivation,
    /// AES-256-GCM encryption failed.
    #[error("AEAD encryption failed")]
    SealFailed,
    /// AES-256-GCM authentication or decryption failed.
    #[error("AEAD authentication or decryption failed")]
    OpenFailed,
    /// Invalid configuration parameter passed to [`ChallengeReplayGuard`].
    #[error("invalid replay guard configuration: {0}")]
    InvalidReplayGuard(&'static str),
    /// Challenge timestamp is at or past its expiry deadline.
    #[error("challenge '{challenge_id}' expired at unix timestamp {expires_at_unix_secs}")]
    ChallengeExpired {
        /// Identifier of the expired challenge.
        challenge_id: String,
        /// Expiry deadline in Unix seconds.
        expires_at_unix_secs: u64,
    },
    /// Challenge identifier was already consumed and cannot be replayed.
    #[error("challenge replay detected for '{challenge_id}'")]
    ReplayDetected {
        /// Replayed challenge identifier.
        challenge_id: String,
    },
    /// Replay guard reached its configured `max_entries` cap after pruning expired entries.
    #[error("replay guard capacity ({max_entries}) reached")]
    ReplayGuardFull {
        /// Configured upper bound on active tracked challenges.
        max_entries: usize,
    },
}

/// Long-term X25519 device keypair whose secret scalar is zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DeviceKeypair {
    // dalek 3 clears StaticSecret on drop but no longer supports explicit wiping.
    // Keep the long-lived bytes in a type that supports both operations.
    secret: Zeroizing<[u8; KEY_LEN]>,
    #[zeroize(skip)]
    public: PublicKey,
}

impl fmt::Debug for DeviceKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceKeypair")
            .field("public", &self.public_key_hex())
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl DeviceKeypair {
    /// Generates a fresh device keypair using OS cryptographic randomness.
    pub fn generate() -> Self {
        let mut rng = rand::rngs::OsRng;
        Self::generate_with_rng(&mut rng)
    }

    /// Generates a device keypair from any [`RngCore`] source via raw secret bytes.
    pub fn generate_with_rng<R: RngCore>(rng: &mut R) -> Self {
        let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
        rng.fill_bytes(&mut bytes[..]);
        Self::from_secret_bytes(*bytes)
    }

    /// Constructs a device keypair from a 32-byte X25519 secret scalar.
    pub fn from_secret_bytes(mut bytes: [u8; KEY_LEN]) -> Self {
        let secret = Zeroizing::new(bytes);
        bytes.zeroize();
        let public = PublicKey::from(&StaticSecret::from(*secret));
        Self { secret, public }
    }

    /// Parses a 32-byte slice into a device keypair.
    pub fn from_secret_slice(slice: &[u8]) -> Result<Self, HpkeError> {
        let Ok(mut bytes) = <[u8; KEY_LEN]>::try_from(slice) else {
            return Err(HpkeError::InvalidKeyLength {
                expected: KEY_LEN,
                actual: slice.len(),
            });
        };
        let keypair = Self::from_secret_bytes(bytes);
        bytes.zeroize();
        Ok(keypair)
    }

    /// Returns the device's X25519 public key.
    pub fn public_key(&self) -> PublicKey {
        self.public
    }

    /// Returns the 32-byte encoding of the device's public key.
    pub fn public_key_bytes(&self) -> [u8; KEY_LEN] {
        self.public.to_bytes()
    }

    /// Returns the lowercase hexadecimal encoding of the device's public key.
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.public.as_bytes())
    }
}

/// Authenticated context bound to every sealed challenge as AEAD AAD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChallengeContext {
    /// Relying-party domain separator (e.g. `vpn.example.com`).
    pub domain: String,
    /// Unique server-issued challenge identifier.
    pub challenge_id: String,
    /// SHA-256 digest of the canonical request payload bound to this challenge.
    pub request_digest: [u8; 32],
}

impl ChallengeContext {
    /// Creates and validates a [`ChallengeContext`].
    pub fn new(
        domain: impl Into<String>,
        challenge_id: impl Into<String>,
        request_digest: [u8; 32],
    ) -> Result<Self, HpkeError> {
        let ctx = Self {
            domain: domain.into(),
            challenge_id: challenge_id.into(),
            request_digest,
        };
        ctx.validate()?;
        Ok(ctx)
    }

    /// Validates that context fields are non-empty, bounded, and free of control characters.
    pub fn validate(&self) -> Result<(), HpkeError> {
        validate_domain(&self.domain)?;
        validate_challenge_id(&self.challenge_id)?;
        Ok(())
    }

    /// Encodes `domain || challenge_id || request_digest` with unambiguous length prefixes.
    pub fn to_aad_bytes(&self) -> Result<Vec<u8>, HpkeError> {
        self.validate()?;
        let Ok(domain_len) = u32::try_from(self.domain.len()) else {
            return Err(HpkeError::InvalidContext("domain too large"));
        };
        let Ok(challenge_len) = u32::try_from(self.challenge_id.len()) else {
            return Err(HpkeError::InvalidContext("challenge_id too large"));
        };

        let capacity = AAD_PREFIX.len()
            + 4
            + self.domain.len()
            + 4
            + self.challenge_id.len()
            + self.request_digest.len();
        let mut out = Vec::with_capacity(capacity);
        out.extend_from_slice(AAD_PREFIX);
        out.extend_from_slice(&domain_len.to_be_bytes());
        out.extend_from_slice(self.domain.as_bytes());
        out.extend_from_slice(&challenge_len.to_be_bytes());
        out.extend_from_slice(self.challenge_id.as_bytes());
        out.extend_from_slice(&self.request_digest);
        Ok(out)
    }
}

fn validate_domain(domain: &str) -> Result<(), HpkeError> {
    if domain.trim().is_empty() {
        return Err(HpkeError::InvalidContext("domain must not be empty"));
    }
    if domain.len() > MAX_DOMAIN_LEN {
        return Err(HpkeError::InvalidContext(
            "domain exceeds maximum length (255 bytes)",
        ));
    }
    if domain.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(HpkeError::InvalidContext(
            "domain must not contain whitespace or control characters",
        ));
    }
    Ok(())
}

fn validate_challenge_id(challenge_id: &str) -> Result<(), HpkeError> {
    if challenge_id.trim().is_empty() {
        return Err(HpkeError::InvalidContext("challenge_id must not be empty"));
    }
    if challenge_id.len() > MAX_CHALLENGE_ID_LEN {
        return Err(HpkeError::InvalidContext(
            "challenge_id exceeds maximum length (128 bytes)",
        ));
    }
    if challenge_id.chars().any(char::is_control) {
        return Err(HpkeError::InvalidContext(
            "challenge_id must not contain control characters",
        ));
    }
    Ok(())
}

/// Computes the SHA-256 digest of a canonical request body for [`ChallengeContext`].
pub fn digest_request(request_bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(request_bytes).into()
}

/// Ephemeral-static X25519 + HKDF-SHA256 + AES-256-GCM sealed challenge envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedChallenge {
    /// Ephemeral X25519 public key generated for this single seal operation.
    pub ephemeral_public: [u8; KEY_LEN],
    /// AES-256-GCM ciphertext with appended 16-byte authentication tag.
    pub ciphertext: Vec<u8>,
}

/// Seals a challenge payload to a device's static X25519 public key using OS randomness.
///
/// # Example
///
/// ```
/// use weir_hpke::{digest_request, open_challenge_zeroizing, seal_challenge};
/// use weir_hpke::{ChallengeContext, DeviceKeypair};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let device = DeviceKeypair::generate();
/// let ctx = ChallengeContext::new("vpn.example.com", "chg-1", digest_request(b"req"))?;
/// let sealed = seal_challenge(&device.public_key(), &ctx, b"secret-nonce")?;
/// let opened = open_challenge_zeroizing(&device, &ctx, &sealed)?;
/// assert_eq!(&opened[..], b"secret-nonce");
/// # Ok(())
/// # }
/// ```
pub fn seal_challenge(
    recipient_public: &PublicKey,
    context: &ChallengeContext,
    plaintext: &[u8],
) -> Result<SealedChallenge, HpkeError> {
    let mut rng = rand::rngs::OsRng;
    seal_challenge_with_rng(recipient_public, context, plaintext, &mut rng)
}

/// Seals a challenge payload to a device's static X25519 public key using a caller-supplied RNG.
///
/// This function is primarily intended for deterministic test vectors and custom CSPRNG
/// plumbing. Production callers should prefer [`seal_challenge`].
pub fn seal_challenge_with_rng<R: RngCore>(
    recipient_public: &PublicKey,
    context: &ChallengeContext,
    plaintext: &[u8],
    rng: &mut R,
) -> Result<SealedChallenge, HpkeError> {
    let aad = context.to_aad_bytes()?;

    let mut ephemeral_bytes = Zeroizing::new([0u8; KEY_LEN]);
    rng.fill_bytes(&mut ephemeral_bytes[..]);
    let ephemeral_secret = StaticSecret::from(*ephemeral_bytes);
    let ephemeral_public = PublicKey::from(&ephemeral_secret);

    let shared = ephemeral_secret.diffie_hellman(recipient_public);
    if !shared.was_contributory() {
        return Err(HpkeError::LowOrderSharedSecret);
    }

    let (key, nonce_bytes) = derive_key_and_nonce(
        shared.as_bytes(),
        ephemeral_public.as_bytes(),
        recipient_public.as_bytes(),
    )?;

    let Ok(cipher) = aes_gcm::Aes256Gcm::new_from_slice(&key[..]) else {
        return Err(HpkeError::KeyDerivation);
    };
    let nonce = Nonce::<aes_gcm::Aes256Gcm>::from(*nonce_bytes);
    let payload = Payload {
        msg: plaintext,
        aad: &aad,
    };
    let Ok(ciphertext) = cipher.encrypt(&nonce, payload) else {
        return Err(HpkeError::SealFailed);
    };

    Ok(SealedChallenge {
        ephemeral_public: ephemeral_public.to_bytes(),
        ciphertext,
    })
}

/// Opens and authenticates a [`SealedChallenge`], returning a zeroizing plaintext buffer.
///
/// Prefer this over [`open_challenge`] when the decrypted challenge contains sensitive session
/// nonces or tokens that should be scrubbed from memory on drop.
pub fn open_challenge_zeroizing(
    recipient: &DeviceKeypair,
    context: &ChallengeContext,
    sealed: &SealedChallenge,
) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
    let aad = context.to_aad_bytes()?;
    let ephemeral_public = PublicKey::from(sealed.ephemeral_public);

    let shared = StaticSecret::from(*recipient.secret).diffie_hellman(&ephemeral_public);
    if !shared.was_contributory() {
        return Err(HpkeError::LowOrderSharedSecret);
    }

    let (key, nonce_bytes) = derive_key_and_nonce(
        shared.as_bytes(),
        &sealed.ephemeral_public,
        recipient.public.as_bytes(),
    )?;

    let Ok(cipher) = aes_gcm::Aes256Gcm::new_from_slice(&key[..]) else {
        return Err(HpkeError::KeyDerivation);
    };
    let nonce = Nonce::<aes_gcm::Aes256Gcm>::from(*nonce_bytes);
    let payload = Payload {
        msg: &sealed.ciphertext,
        aad: &aad,
    };
    let Ok(plaintext) = cipher.decrypt(&nonce, payload) else {
        return Err(HpkeError::OpenFailed);
    };

    Ok(Zeroizing::new(plaintext))
}

/// Opens and authenticates a [`SealedChallenge`] using the recipient device keypair.
///
/// For automatic plaintext zeroization on drop, prefer [`open_challenge_zeroizing`].
pub fn open_challenge(
    recipient: &DeviceKeypair,
    context: &ChallengeContext,
    sealed: &SealedChallenge,
) -> Result<Vec<u8>, HpkeError> {
    let mut plaintext = open_challenge_zeroizing(recipient, context, sealed)?;
    Ok(std::mem::take(&mut *plaintext))
}

/// Bounded, pure-Rust single-use replay guard for `challenge_id` values.
///
/// Tracks consumed `challenge_id` identifiers alongside their Unix-second expiry deadlines,
/// automatically pruning expired entries before evaluating new challenges and enforcing a strict
/// `max_entries` memory ceiling.
///
/// # Example
///
/// ```
/// use weir_hpke::{ChallengeReplayGuard, HpkeError};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut guard = ChallengeReplayGuard::new(2)?;
/// guard.check_and_record("chg-1", 1060, 1000)?;
/// assert_eq!(
///     guard.check_and_record("chg-1", 1060, 1010),
///     Err(HpkeError::ReplayDetected {
///         challenge_id: "chg-1".to_string(),
///     })
/// );
///
/// // Once expired, entries are automatically pruned on subsequent operations.
/// guard.check_and_record("chg-2", 1120, 1060)?;
/// assert_eq!(guard.len(), 1);
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChallengeReplayGuard {
    max_entries: usize,
    entries: BTreeMap<String, u64>,
}

impl ChallengeReplayGuard {
    /// Creates a new replay guard capped at `max_entries` active (unexpired) challenge IDs.
    pub fn new(max_entries: usize) -> Result<Self, HpkeError> {
        if max_entries == 0 {
            return Err(HpkeError::InvalidReplayGuard(
                "max_entries must be greater than zero",
            ));
        }
        Ok(Self {
            max_entries,
            entries: BTreeMap::new(),
        })
    }

    /// Returns the configured maximum number of active tracked entries.
    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Returns the number of entries currently stored (including not-yet-pruned expired entries).
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no entries are currently stored.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Removes all entries whose `expires_at_unix_secs <= now_unix_secs` and returns how many
    /// entries were pruned.
    pub fn prune_expired(&mut self, now_unix_secs: u64) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|_, &mut expires_at| expires_at > now_unix_secs);
        before.saturating_sub(self.entries.len())
    }

    /// Returns `true` if `challenge_id` is currently recorded and has not yet expired at
    /// `now_unix_secs`.
    pub fn contains_active(&self, challenge_id: &str, now_unix_secs: u64) -> bool {
        self.entries
            .get(challenge_id)
            .is_some_and(|&expires_at| expires_at > now_unix_secs)
    }

    /// Prunes expired entries and checks whether `challenge_id` is valid, unexpired, unseen, and
    /// fits within capacity without recording it yet.
    pub fn ensure_fresh(
        &mut self,
        challenge_id: &str,
        expires_at_unix_secs: u64,
        now_unix_secs: u64,
    ) -> Result<(), HpkeError> {
        validate_challenge_id(challenge_id)?;
        let _ = self.prune_expired(now_unix_secs);
        if expires_at_unix_secs <= now_unix_secs {
            return Err(HpkeError::ChallengeExpired {
                challenge_id: challenge_id.to_string(),
                expires_at_unix_secs,
            });
        }
        if self.entries.contains_key(challenge_id) {
            return Err(HpkeError::ReplayDetected {
                challenge_id: challenge_id.to_string(),
            });
        }
        if self.entries.len() >= self.max_entries {
            return Err(HpkeError::ReplayGuardFull {
                max_entries: self.max_entries,
            });
        }
        Ok(())
    }

    /// Atomically prunes expired entries, verifies `challenge_id` is fresh and unexpired, and
    /// records it until `expires_at_unix_secs`.
    pub fn check_and_record(
        &mut self,
        challenge_id: &str,
        expires_at_unix_secs: u64,
        now_unix_secs: u64,
    ) -> Result<(), HpkeError> {
        self.ensure_fresh(challenge_id, expires_at_unix_secs, now_unix_secs)?;
        self.entries
            .insert(challenge_id.to_string(), expires_at_unix_secs);
        Ok(())
    }

    /// Validates `context` and records its `challenge_id` as consumed until `expires_at_unix_secs`.
    pub fn check_and_record_context(
        &mut self,
        context: &ChallengeContext,
        expires_at_unix_secs: u64,
        now_unix_secs: u64,
    ) -> Result<(), HpkeError> {
        context.validate()?;
        self.check_and_record(&context.challenge_id, expires_at_unix_secs, now_unix_secs)
    }

    /// Opens and authenticates a [`SealedChallenge`] with built-in single-use replay protection.
    ///
    /// Expired or already-consumed challenges are rejected prior to decryption, and
    /// `challenge_id` is recorded **only after** AEAD authentication succeeds so unauthenticated
    /// forged ciphertexts cannot burn valid challenge identifiers or exhaust guard capacity.
    pub fn open_challenge_zeroizing(
        &mut self,
        recipient: &DeviceKeypair,
        context: &ChallengeContext,
        sealed: &SealedChallenge,
        expires_at_unix_secs: u64,
        now_unix_secs: u64,
    ) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
        context.validate()?;
        self.ensure_fresh(&context.challenge_id, expires_at_unix_secs, now_unix_secs)?;
        let plaintext = open_challenge_zeroizing(recipient, context, sealed)?;
        self.entries
            .insert(context.challenge_id.clone(), expires_at_unix_secs);
        Ok(plaintext)
    }
}

type KeyAndNonce = (Zeroizing<[u8; KEY_LEN]>, Zeroizing<[u8; NONCE_LEN]>);

fn derive_key_and_nonce(
    shared_secret: &[u8; KEY_LEN],
    ephemeral_public: &[u8; KEY_LEN],
    recipient_public: &[u8; KEY_LEN],
) -> Result<KeyAndNonce, HpkeError> {
    let mut salt = [0u8; KEY_LEN * 2];
    salt[..KEY_LEN].copy_from_slice(ephemeral_public);
    salt[KEY_LEN..].copy_from_slice(recipient_public);

    let hkdf = Hkdf::<Sha256>::new(Some(&salt), shared_secret);
    let mut okm = Zeroizing::new([0u8; KEY_LEN + NONCE_LEN]);
    if hkdf.expand(HPKE_INFO, &mut okm[..]).is_err() {
        return Err(HpkeError::KeyDerivation);
    }

    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&okm[..KEY_LEN]);

    let mut nonce = Zeroizing::new([0u8; NONCE_LEN]);
    nonce.copy_from_slice(&okm[KEY_LEN..]);

    Ok((key, nonce))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// Deterministic SplitMix64 PRNG strictly for reproducible cryptographic test vectors.
    struct FixedSeedRng(u64);

    impl FixedSeedRng {
        const fn new(seed: u64) -> Self {
            Self(seed)
        }
    }

    impl RngCore for FixedSeedRng {
        fn next_u32(&mut self) -> u32 {
            self.next_u64() as u32
        }

        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn fill_bytes(&mut self, dest: &mut [u8]) {
            let mut offset = 0;
            while offset < dest.len() {
                let word = self.next_u64().to_le_bytes();
                let take = (dest.len() - offset).min(word.len());
                dest[offset..offset + take].copy_from_slice(&word[..take]);
                offset += take;
            }
        }

        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    fn assert_zeroize_traits<T: Zeroize + ZeroizeOnDrop>() {}

    fn sample_context() -> ChallengeContext {
        let digest = digest_request(b"POST /v1/device/attest example.com");
        let ctx = ChallengeContext::new("auth.example.com", "chg-0194-test", digest);
        ctx.unwrap()
    }

    #[test]
    fn keypair_supports_explicit_zeroization() {
        fn wipes_on_drop<T: ZeroizeOnDrop>() {}
        wipes_on_drop::<StaticSecret>();
        let mut keypair = DeviceKeypair::from_secret_bytes([42; KEY_LEN]);
        keypair.zeroize();
        assert!(keypair.secret.iter().all(|&byte| byte == 0));
    }

    #[test]
    fn valid_round_trip_and_randomized_ephemeral_keys() {
        let device = DeviceKeypair::generate();
        let pk = device.public_key();
        let ctx = sample_context();
        let secret_challenge = b"weir-session-nonce-9f4e2a";

        let first = seal_challenge(&pk, &ctx, secret_challenge).unwrap();
        let second = seal_challenge(&pk, &ctx, secret_challenge).unwrap();

        assert_ne!(first.ephemeral_public, second.ephemeral_public);
        assert_ne!(first.ciphertext, second.ciphertext);

        let opened_first = open_challenge(&device, &ctx, &first).unwrap();
        let opened_second = open_challenge_zeroizing(&device, &ctx, &second).unwrap();
        assert_eq!(opened_first, secret_challenge);
        assert_eq!(&opened_second[..], secret_challenge);
    }

    #[test]
    fn deterministic_test_vector_is_stable() {
        let mut device_rng = FixedSeedRng::new(0x5745_4952_0000_0001);
        let device = DeviceKeypair::generate_with_rng(&mut device_rng);
        let mut seal_rng = FixedSeedRng::new(0x5745_4952_0000_0002);

        let digest = digest_request(b"POST /v1/attest host=vpn.example.com");
        let ctx = ChallengeContext::new("vpn.example.com", "chg-vec-0001", digest).unwrap();
        let plaintext = b"weir-deterministic-test-vector-v1";

        let sealed =
            seal_challenge_with_rng(&device.public_key(), &ctx, plaintext, &mut seal_rng).unwrap();

        // Re-running with identical RNG seeds must produce identical wire envelopes.
        let mut device_rng_2 = FixedSeedRng::new(0x5745_4952_0000_0001);
        let device_2 = DeviceKeypair::generate_with_rng(&mut device_rng_2);
        let mut seal_rng_2 = FixedSeedRng::new(0x5745_4952_0000_0002);
        let sealed_2 =
            seal_challenge_with_rng(&device_2.public_key(), &ctx, plaintext, &mut seal_rng_2)
                .unwrap();

        assert_eq!(device.public_key_bytes(), device_2.public_key_bytes());
        assert_eq!(sealed, sealed_2);

        // Pin exact golden test vector hex outputs to detect accidental wire/KDF drift.
        assert_eq!(
            device.public_key_hex(),
            "346c83d810aa374ff271f039175d79887f3347b3e1ed1be2e7496938be2c0f64"
        );
        assert_eq!(
            hex::encode(sealed.ephemeral_public),
            "9a6c83121411b693359d95724877b03871ce4bc0cc994ca16e5fe9852784fb4b"
        );
        assert_eq!(
            hex::encode(ctx.to_aad_bytes().unwrap()),
            "776569722d6161642d76310000000f76706e2e6578616d706c652e636f6d0000000c6368672d7665632d30303031242e24dead0c35a60ec0796db05fe5b9ce74a46ad15ae75ff6e31412262d530a"
        );
        assert_eq!(
            hex::encode(&sealed.ciphertext),
            "97192c77d8ffc89b2a9c677b0281dad325efe164900dfe97fa7116ff0f7f3fe992ddf37913fe31e03fdfcdee300b8191be"
        );

        let opened = open_challenge_zeroizing(&device, &ctx, &sealed).unwrap();
        assert_eq!(&opened[..], plaintext);
    }

    #[test]
    fn wrong_recipient_key_fails() {
        let target_device = DeviceKeypair::generate();
        let wrong_device = DeviceKeypair::generate();
        let pk = target_device.public_key();
        let ctx = sample_context();

        let sealed = seal_challenge(&pk, &ctx, b"secret-token").unwrap();
        let res = open_challenge(&wrong_device, &ctx, &sealed);
        assert_eq!(res, Err(HpkeError::OpenFailed));
    }

    #[test]
    fn tampered_aad_fails_and_length_prefix_prevents_ambiguity() {
        let device = DeviceKeypair::generate();
        let pk = device.public_key();
        let ctx = sample_context();
        let sealed = seal_challenge(&pk, &ctx, b"attestation-body").unwrap();

        let mut wrong_domain = ctx.clone();
        wrong_domain.domain = "other.example.com".to_string();
        let res = open_challenge(&device, &wrong_domain, &sealed);
        assert_eq!(res, Err(HpkeError::OpenFailed));

        let mut wrong_id = ctx.clone();
        wrong_id.challenge_id = "chg-0194-tampered".to_string();
        let res = open_challenge(&device, &wrong_id, &sealed);
        assert_eq!(res, Err(HpkeError::OpenFailed));

        let mut wrong_digest = ctx;
        wrong_digest.request_digest[0] ^= 0x01;
        let res = open_challenge(&device, &wrong_digest, &sealed);
        assert_eq!(res, Err(HpkeError::OpenFailed));

        // Length-prefix non-ambiguity: ("a", "bc") must produce distinct AAD from ("ab", "c").
        let digest = digest_request(b"same-body");
        let ctx_a_bc = ChallengeContext::new("a", "bc", digest).unwrap();
        let ctx_ab_c = ChallengeContext::new("ab", "c", digest).unwrap();
        assert_ne!(
            ctx_a_bc.to_aad_bytes().unwrap(),
            ctx_ab_c.to_aad_bytes().unwrap()
        );

        let sealed_a_bc = seal_challenge(&pk, &ctx_a_bc, b"bound-payload").unwrap();
        assert_eq!(
            open_challenge_zeroizing(&device, &ctx_ab_c, &sealed_a_bc),
            Err(HpkeError::OpenFailed)
        );
        assert_eq!(
            &open_challenge_zeroizing(&device, &ctx_a_bc, &sealed_a_bc).unwrap()[..],
            b"bound-payload"
        );
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let device = DeviceKeypair::generate();
        let pk = device.public_key();
        let ctx = sample_context();
        let sealed = seal_challenge(&pk, &ctx, b"device-challenge").unwrap();

        let mut flipped_body = sealed.clone();
        flipped_body.ciphertext[0] ^= 0x80;
        let res = open_challenge(&device, &ctx, &flipped_body);
        assert_eq!(res, Err(HpkeError::OpenFailed));

        let mut flipped_tag = sealed.clone();
        let last = flipped_tag.ciphertext.len() - 1;
        flipped_tag.ciphertext[last] ^= 0x01;
        let res = open_challenge(&device, &ctx, &flipped_tag);
        assert_eq!(res, Err(HpkeError::OpenFailed));

        let mut truncated = sealed;
        truncated.ciphertext.truncate(8);
        let res = open_challenge(&device, &ctx, &truncated);
        assert_eq!(res, Err(HpkeError::OpenFailed));
    }

    #[test]
    fn low_order_points_are_rejected_on_seal_and_open() {
        // Known small-order Curve25519 u-coordinates (RFC 7748 / curve25519 low-order points).
        let low_order_points: [[u8; KEY_LEN]; 7] = [
            [0u8; KEY_LEN],
            [
                1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0,
            ],
            [
                0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
                0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
                0x5f, 0x49, 0xb8, 0x00,
            ],
            [
                0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
                0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
                0xd0, 0x9f, 0x11, 0x57,
            ],
            [
                0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0x7f,
            ],
            [
                0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0x7f,
            ],
            [
                0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0x7f,
            ],
        ];

        let device = DeviceKeypair::generate();
        let ctx = sample_context();
        let valid_sealed = seal_challenge(&device.public_key(), &ctx, b"payload").unwrap();

        for point in low_order_points {
            let bad_pk = PublicKey::from(point);
            assert_eq!(
                seal_challenge(&bad_pk, &ctx, b"payload"),
                Err(HpkeError::LowOrderSharedSecret)
            );

            let mut bad_sealed = valid_sealed.clone();
            bad_sealed.ephemeral_public = point;
            assert_eq!(
                open_challenge_zeroizing(&device, &ctx, &bad_sealed),
                Err(HpkeError::LowOrderSharedSecret)
            );
        }
    }

    #[test]
    fn keypair_debug_redacts_secret_and_context_validates_control_chars_and_lengths() {
        assert_zeroize_traits::<DeviceKeypair>();

        let raw_secret = [0x42u8; KEY_LEN];
        let raw_secret_hex = hex::encode(raw_secret);
        let device = DeviceKeypair::from_secret_bytes(raw_secret);
        let debug_repr = format!("{device:?}");
        assert!(debug_repr.contains("[REDACTED]"));
        assert!(debug_repr.contains(&device.public_key_hex()));
        assert!(!debug_repr.contains(&raw_secret_hex));

        let res = DeviceKeypair::from_secret_slice(&[1u8; 16]);
        let expected = HpkeError::InvalidKeyLength {
            expected: KEY_LEN,
            actual: 16,
        };
        assert_eq!(res.unwrap_err(), expected);

        let digest = digest_request(b"body");
        assert!(ChallengeContext::new("", "chg-1", digest).is_err());
        assert!(ChallengeContext::new("vpn.example.com", "   ", digest).is_err());

        // Control characters and whitespace in domain / control chars in challenge_id rejected.
        for bad_domain in [
            "vpn.example.com\n",
            "vpn.example.com\r",
            "vpn.example.com\0",
            "vpn.example.com\t",
            "vpn example.com",
            " vpn.example.com",
        ] {
            assert!(
                matches!(
                    ChallengeContext::new(bad_domain, "chg-1", digest),
                    Err(HpkeError::InvalidContext(_))
                ),
                "expected invalid domain for {bad_domain:?}"
            );
        }
        for bad_id in ["chg\n1", "chg\r1", "chg\0a", "chg\t1"] {
            assert!(
                matches!(
                    ChallengeContext::new("vpn.example.com", bad_id, digest),
                    Err(HpkeError::InvalidContext(_))
                ),
                "expected invalid challenge_id for {bad_id:?}"
            );
        }

        // Exact max lengths succeed; max + 1 fails.
        let max_domain = "a".repeat(MAX_DOMAIN_LEN);
        let too_long_domain = "a".repeat(MAX_DOMAIN_LEN + 1);
        let max_id = "c".repeat(MAX_CHALLENGE_ID_LEN);
        let too_long_id = "c".repeat(MAX_CHALLENGE_ID_LEN + 1);
        assert!(ChallengeContext::new(max_domain, &max_id, digest).is_ok());
        assert!(matches!(
            ChallengeContext::new(too_long_domain, &max_id, digest),
            Err(HpkeError::InvalidContext(_))
        ));
        assert!(matches!(
            ChallengeContext::new("vpn.example.com", too_long_id, digest),
            Err(HpkeError::InvalidContext(_))
        ));
    }

    #[test]
    fn replay_guard_enforces_single_use_expiry_pruning_and_capacity_bounds() {
        assert!(matches!(
            ChallengeReplayGuard::new(0),
            Err(HpkeError::InvalidReplayGuard(_))
        ));

        let mut guard = ChallengeReplayGuard::new(2).unwrap();
        assert_eq!(guard.max_entries(), 2);
        assert!(guard.is_empty());

        // Expired incoming challenge is rejected without consuming capacity.
        assert_eq!(
            guard.check_and_record("chg-old", 1000, 1000),
            Err(HpkeError::ChallengeExpired {
                challenge_id: "chg-old".to_string(),
                expires_at_unix_secs: 1000,
            })
        );
        assert!(guard.is_empty());

        // First two valid challenges fit inside capacity = 2.
        guard.check_and_record("chg-1", 1050, 1000).unwrap();
        guard.check_and_record("chg-2", 1100, 1000).unwrap();
        assert_eq!(guard.len(), 2);
        assert!(guard.contains_active("chg-1", 1049));
        assert!(!guard.contains_active("chg-1", 1050));

        // Replaying an active challenge fails.
        assert_eq!(
            guard.check_and_record("chg-1", 1050, 1010),
            Err(HpkeError::ReplayDetected {
                challenge_id: "chg-1".to_string(),
            })
        );

        // Third unexpired challenge while guard is full fails.
        assert_eq!(
            guard.check_and_record("chg-3", 1200, 1010),
            Err(HpkeError::ReplayGuardFull { max_entries: 2 })
        );

        // Advancing time to 1050 automatically prunes chg-1, freeing a slot for chg-3.
        guard.check_and_record("chg-3", 1200, 1050).unwrap();
        assert_eq!(guard.len(), 2);
        assert!(!guard.contains_active("chg-1", 1050));
        assert!(guard.contains_active("chg-2", 1050));
        assert!(guard.contains_active("chg-3", 1050));

        // Explicit pruning removes all remaining expired entries.
        let pruned = guard.prune_expired(1200);
        assert_eq!(pruned, 2);
        assert!(guard.is_empty());
    }

    #[test]
    fn replay_guard_open_does_not_poison_cache_on_forged_ciphertext() {
        let device = DeviceKeypair::generate();
        let ctx = sample_context();
        let valid_sealed = seal_challenge(&device.public_key(), &ctx, b"real-nonce").unwrap();

        let mut forged = valid_sealed.clone();
        forged.ciphertext[0] ^= 0xff;

        let mut guard = ChallengeReplayGuard::new(4).unwrap();
        let now = 2_000_000;
        let expires_at = now + 60;

        // Forged ciphertext fails authentication and MUST NOT burn the challenge_id.
        assert_eq!(
            guard.open_challenge_zeroizing(&device, &ctx, &forged, expires_at, now),
            Err(HpkeError::OpenFailed)
        );
        assert!(guard.is_empty());

        // Legitimate sealed challenge still opens cleanly.
        let opened = guard
            .open_challenge_zeroizing(&device, &ctx, &valid_sealed, expires_at, now)
            .unwrap();
        assert_eq!(&opened[..], b"real-nonce");
        assert_eq!(guard.len(), 1);

        // Second attempt with the same challenge_id is now blocked as a replay.
        assert_eq!(
            guard.open_challenge_zeroizing(&device, &ctx, &valid_sealed, expires_at, now + 5),
            Err(HpkeError::ReplayDetected {
                challenge_id: ctx.challenge_id,
            })
        );
    }
}
