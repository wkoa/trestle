//! Weir HPKE: X25519 device keypairs with zeroization on drop and
//! ephemeral-static X25519 + HKDF-SHA256 + AES-256-GCM authenticated challenge
//! sealing/opening bound to canonical AAD context.

use std::fmt;

use aes_gcm::aead::{Aead, KeyInit, Nonce, Payload};
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use x25519_dalek::StaticSecret;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub use x25519_dalek::PublicKey;

/// Byte length of an X25519 key and an AES-256 symmetric key.
pub const KEY_LEN: usize = 32;

/// Byte length of an AES-256-GCM nonce.
pub const NONCE_LEN: usize = 12;

/// HKDF expansion context identifying Weir's cipher suite.
const HPKE_INFO: &[u8] = b"weir-hpke-v1:x25519-hkdf-sha256-aes256gcm";

/// Domain prefix prepended to canonical AAD buffers.
const AAD_PREFIX: &[u8] = b"weir-aad-v1";

/// Errors returned by Weir HPKE key handling and challenge sealing/opening.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum HpkeError {
    #[error("invalid key length: expected {expected} bytes, got {actual}")]
    InvalidKeyLength { expected: usize, actual: usize },
    #[error("invalid challenge context: {0}")]
    InvalidContext(&'static str),
    #[error("non-contributory X25519 shared secret rejected")]
    LowOrderSharedSecret,
    #[error("HKDF key derivation failed")]
    KeyDerivation,
    #[error("AEAD encryption failed")]
    SealFailed,
    #[error("AEAD authentication or decryption failed")]
    OpenFailed,
}

/// Long-term X25519 device keypair whose secret scalar is zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DeviceKeypair {
    secret: StaticSecret,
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
        let secret = StaticSecret::from(bytes);
        bytes.zeroize();
        let public = PublicKey::from(&secret);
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

    /// Validates that context fields are non-empty and safely frameable.
    pub fn validate(&self) -> Result<(), HpkeError> {
        if self.domain.trim().is_empty() {
            return Err(HpkeError::InvalidContext("domain must not be empty"));
        }
        if self.challenge_id.trim().is_empty() {
            return Err(HpkeError::InvalidContext("challenge_id must not be empty"));
        }
        if u32::try_from(self.domain.len()).is_err() {
            return Err(HpkeError::InvalidContext("domain too large"));
        }
        if u32::try_from(self.challenge_id.len()).is_err() {
            return Err(HpkeError::InvalidContext("challenge_id too large"));
        }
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
pub fn seal_challenge(
    recipient_public: &PublicKey,
    context: &ChallengeContext,
    plaintext: &[u8],
) -> Result<SealedChallenge, HpkeError> {
    let mut rng = rand::rngs::OsRng;
    seal_challenge_with_rng(recipient_public, context, plaintext, &mut rng)
}

/// Seals a challenge payload to a device's static X25519 public key using a caller-supplied RNG.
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

/// Opens and authenticates a [`SealedChallenge`] using the recipient device keypair.
pub fn open_challenge(
    recipient: &DeviceKeypair,
    context: &ChallengeContext,
    sealed: &SealedChallenge,
) -> Result<Vec<u8>, HpkeError> {
    let aad = context.to_aad_bytes()?;
    let ephemeral_public = PublicKey::from(sealed.ephemeral_public);

    let shared = recipient.secret.diffie_hellman(&ephemeral_public);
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

    Ok(plaintext)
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

    fn assert_zeroize_traits<T: Zeroize + ZeroizeOnDrop>() {}

    fn sample_context() -> ChallengeContext {
        let digest = digest_request(b"POST /v1/device/attest example.com");
        let ctx = ChallengeContext::new("auth.example.com", "chg-0194-test", digest);
        ctx.unwrap()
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
        let opened_second = open_challenge(&device, &ctx, &second).unwrap();
        assert_eq!(opened_first, secret_challenge);
        assert_eq!(opened_second, secret_challenge);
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
    fn tampered_aad_fails() {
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
    fn low_order_ephemeral_public_key_is_rejected() {
        let device = DeviceKeypair::generate();
        let pk = device.public_key();
        let ctx = sample_context();
        let mut sealed = seal_challenge(&pk, &ctx, b"payload").unwrap();
        sealed.ephemeral_public = [0u8; KEY_LEN];

        let res = open_challenge(&device, &ctx, &sealed);
        assert_eq!(res, Err(HpkeError::LowOrderSharedSecret));
    }

    #[test]
    fn keypair_debug_redacts_secret_and_validates_inputs() {
        assert_zeroize_traits::<DeviceKeypair>();

        let device = DeviceKeypair::generate();
        let debug_repr = format!("{device:?}");
        assert!(debug_repr.contains("[REDACTED]"));
        assert!(debug_repr.contains(&device.public_key_hex()));

        let res = DeviceKeypair::from_secret_slice(&[1u8; 16]);
        let expected = HpkeError::InvalidKeyLength {
            expected: KEY_LEN,
            actual: 16,
        };
        assert_eq!(res.unwrap_err(), expected);

        let digest = digest_request(b"body");
        let empty_domain = ChallengeContext::new("", "chg-1", digest);
        let empty_id = ChallengeContext::new("vpn.example.com", "   ", digest);
        assert!(empty_domain.is_err());
        assert!(empty_id.is_err());
    }
}
