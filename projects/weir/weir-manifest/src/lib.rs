//! Weir Manifest: clean-room external deployment profile loader and
//! Ed25519-signed release manifest verifier with anti-downgrade SemVer checks
//! and SHA-256 artifact verification.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;
use weir_policy::{PolicyError, SplitPolicy};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Domain separation prefix bound into every signed release manifest payload.
const MANIFEST_DOMAIN_PREFIX: &[u8] = b"weir-release-manifest-v1\n";

/// Errors produced by profile parsing, manifest signing, or update verification.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ManifestError {
    #[error("JSON parsing error: {0}")]
    Json(String),
    #[error("split-tunnel policy validation failed: {0}")]
    Policy(#[from] PolicyError),
    #[error("invalid profile field: {0}")]
    InvalidProfile(String),
    #[error("invalid semantic version '{0}' (expected MAJOR.MINOR.PATCH)")]
    InvalidSemVer(String),
    #[error("invalid verifying key '{key_id}': {reason}")]
    InvalidVerifyingKey { key_id: String, reason: String },
    #[error("invalid manifest: {0}")]
    InvalidManifest(String),
    #[error("manifest key_id '{0}' is not in the pinned trust store")]
    UnknownKeyId(String),
    #[error("manifest signature verification failed: {0}")]
    InvalidSignature(String),
    #[error("release manifest expired at {expired_at}")]
    ManifestExpired { expired_at: String },
    #[error("downgrade rejected: candidate {candidate} is older than current {current}")]
    DowngradeRejected { current: SemVer, candidate: SemVer },
    #[error("current version {current} is below minimum compatible version {required}")]
    BelowMinimumCompatibleVersion { current: SemVer, required: SemVer },
    #[error("artifact size mismatch for '{filename}': expected {expected} bytes, got {actual}")]
    ArtifactSizeMismatch {
        filename: String,
        expected: u64,
        actual: u64,
    },
    #[error("artifact SHA-256 mismatch for '{filename}': expected {expected}, got {actual}")]
    ArtifactDigestMismatch {
        filename: String,
        expected: String,
        actual: String,
    },
}

/// Strict three-part semantic version (`MAJOR.MINOR.PATCH`) for monotonic upgrades.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl SemVer {
    /// Creates a new [`SemVer`].
    pub const fn new(major: u64, minor: u64, patch: u64) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    /// Parses a strict `MAJOR.MINOR.PATCH` version string.
    pub fn parse(raw: &str) -> Result<Self, ManifestError> {
        let mut parts = raw.split('.');
        let (Some(a), Some(b), Some(c), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(ManifestError::InvalidSemVer(raw.to_string()));
        };
        let major = parse_semver_part(a, raw)?;
        let minor = parse_semver_part(b, raw)?;
        let patch = parse_semver_part(c, raw)?;
        Ok(Self {
            major,
            minor,
            patch,
        })
    }
}

fn parse_semver_part(part: &str, full: &str) -> Result<u64, ManifestError> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ManifestError::InvalidSemVer(full.to_string()));
    }
    if part.len() > 1 && part.starts_with('0') {
        return Err(ManifestError::InvalidSemVer(full.to_string()));
    }
    part.parse::<u64>()
        .map_err(|_| ManifestError::InvalidSemVer(full.to_string()))
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl FromStr for SemVer {
    type Err = ManifestError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Externalized deployment profile separating org infrastructure from binaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentProfile {
    pub profile_id: String,
    pub gateway_host: String,
    pub gateway_port: u16,
    pub split_policy: SplitPolicy,
    /// Map of `key_id -> 64-char hex Ed25519 verifying key` trusted for release updates.
    pub pinned_update_keys: BTreeMap<String, String>,
}

impl DeploymentProfile {
    /// Parses and validates a [`DeploymentProfile`] from JSON text.
    pub fn from_json_str(raw: &str) -> Result<Self, ManifestError> {
        let profile: Self =
            serde_json::from_str(raw).map_err(|err| ManifestError::Json(err.to_string()))?;
        profile.validate()?;
        Ok(profile)
    }

    /// Validates gateway metadata, split-tunnel policy invariants, and pinned keys.
    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.profile_id.trim().is_empty() {
            return Err(ManifestError::InvalidProfile(
                "profile_id must not be empty".into(),
            ));
        }
        if self.gateway_host.trim().is_empty() {
            return Err(ManifestError::InvalidProfile(
                "gateway_host must not be empty".into(),
            ));
        }
        if self.gateway_port == 0 {
            return Err(ManifestError::InvalidProfile(
                "gateway_port must be non-zero".into(),
            ));
        }
        self.split_policy.validate()?;
        if self.pinned_update_keys.is_empty() {
            return Err(ManifestError::InvalidProfile(
                "pinned_update_keys must contain at least one verifying key".into(),
            ));
        }
        for (key_id, key_hex) in &self.pinned_update_keys {
            let _ = parse_verifying_key(key_id, key_hex)?;
        }
        Ok(())
    }

    /// Builds a [`ManifestVerifier`] trusting only this profile's pinned Ed25519 keys.
    pub fn build_manifest_verifier(&self) -> Result<ManifestVerifier, ManifestError> {
        self.validate()?;
        ManifestVerifier::from_pinned_keys_hex(&self.pinned_update_keys)
    }
}

/// Downloadable binary artifact entry covered by a signed [`ReleaseManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactEntry {
    pub target_os: String,
    pub target_arch: String,
    pub filename: String,
    pub sha256_hex: String,
    pub size_bytes: u64,
}

impl ArtifactEntry {
    /// Validates filename safety, target labels, size, and SHA-256 hex formatting.
    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.target_os.trim().is_empty() || self.target_arch.trim().is_empty() {
            return Err(ManifestError::InvalidManifest(
                "artifact target_os and target_arch must not be empty".into(),
            ));
        }
        let safe_name = !self.filename.is_empty()
            && !self.filename.contains("..")
            && !self.filename.contains('/')
            && !self.filename.contains('\\');
        if !safe_name {
            let name = &self.filename;
            return Err(ManifestError::InvalidManifest(format!(
                "unsafe artifact filename '{name}'"
            )));
        }
        if self.size_bytes == 0 {
            return Err(ManifestError::InvalidManifest(
                "artifact size_bytes must be greater than zero".into(),
            ));
        }
        let valid_sha = self.sha256_hex.len() == 64
            && self
                .sha256_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !valid_sha {
            return Err(ManifestError::InvalidManifest(
                "artifact sha256_hex must be 64 lowercase hex characters".into(),
            ));
        }
        Ok(())
    }
}

/// Unsigned release manifest payload before Ed25519 signing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub channel: String,
    pub version: String,
    pub published_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub min_compatible_version: Option<String>,
    pub artifacts: Vec<ArtifactEntry>,
}

impl ReleaseManifest {
    /// Validates semantic versions, timestamps, and artifact entries.
    pub fn validate(&self) -> Result<SemVer, ManifestError> {
        if self.channel.trim().is_empty() {
            return Err(ManifestError::InvalidManifest(
                "channel must not be empty".into(),
            ));
        }
        let ver = SemVer::parse(&self.version)?;
        if let Some(min_raw) = &self.min_compatible_version {
            let min_ver = SemVer::parse(min_raw)?;
            if min_ver > ver {
                return Err(ManifestError::InvalidManifest(
                    "min_compatible_version cannot exceed manifest version".into(),
                ));
            }
        }
        if self.expires_at <= self.published_at {
            return Err(ManifestError::InvalidManifest(
                "expires_at must be later than published_at".into(),
            ));
        }
        if self.artifacts.is_empty() {
            return Err(ManifestError::InvalidManifest(
                "manifest must declare at least one artifact".into(),
            ));
        }
        let mut seen_targets = BTreeSet::new();
        for artifact in &self.artifacts {
            artifact.validate()?;
            let key = (artifact.target_os.as_str(), artifact.target_arch.as_str());
            if !seen_targets.insert(key) {
                let os = &artifact.target_os;
                let arch = &artifact.target_arch;
                return Err(ManifestError::InvalidManifest(format!(
                    "duplicate artifact target '{os}/{arch}'"
                )));
            }
        }
        Ok(ver)
    }

    /// Finds the artifact matching `(target_os, target_arch)`, if declared.
    pub fn artifact_for(&self, target_os: &str, target_arch: &str) -> Option<&ArtifactEntry> {
        self.artifacts
            .iter()
            .find(|a| a.target_os == target_os && a.target_arch == target_arch)
    }

    fn canonical_signing_bytes(&self) -> Result<Vec<u8>, ManifestError> {
        let map_json_err = |err: serde_json::Error| ManifestError::Json(err.to_string());
        let value = serde_json::to_value(self).map_err(map_json_err)?;
        let canonical = canonicalize_json(&value);
        let json_bytes = serde_json::to_vec(&canonical).map_err(map_json_err)?;
        let mut payload = Vec::with_capacity(MANIFEST_DOMAIN_PREFIX.len() + json_bytes.len());
        payload.extend_from_slice(MANIFEST_DOMAIN_PREFIX);
        payload.extend_from_slice(&json_bytes);
        Ok(payload)
    }
}

/// Signed envelope pairing a [`ReleaseManifest`] with its key identifier and Ed25519 signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedReleaseManifest {
    pub manifest: ReleaseManifest,
    pub key_id: String,
    pub signature_b64: String,
}

/// Ephemeral or offline Ed25519 release manifest signer whose secret seed is zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ManifestSigner {
    seed: [u8; 32],
    #[zeroize(skip)]
    key_id: String,
    #[zeroize(skip)]
    verifying_key: VerifyingKey,
}

impl fmt::Debug for ManifestSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManifestSigner")
            .field("key_id", &self.key_id)
            .field("verifying_key_hex", &self.verifying_key_hex())
            .field("seed", &"[REDACTED]")
            .finish()
    }
}

impl ManifestSigner {
    /// Generates a fresh Ed25519 signer using OS cryptographic randomness.
    pub fn generate(key_id: impl Into<String>) -> Result<Self, ManifestError> {
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        let signer = Self::from_seed(key_id, seed);
        seed.zeroize();
        signer
    }

    /// Constructs a signer from a 32-byte Ed25519 seed.
    pub fn from_seed(key_id: impl Into<String>, seed: [u8; 32]) -> Result<Self, ManifestError> {
        let key_id = key_id.into();
        if key_id.trim().is_empty() {
            return Err(ManifestError::InvalidProfile(
                "signer key_id must not be empty".into(),
            ));
        }
        let signing_key = SigningKey::from_bytes(&seed);
        let verifying_key = signing_key.verifying_key();
        Ok(Self {
            seed,
            key_id,
            verifying_key,
        })
    }

    /// Returns this signer's key identifier.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Returns the lowercase hexadecimal encoding of the Ed25519 verifying key.
    pub fn verifying_key_hex(&self) -> String {
        hex::encode(self.verifying_key.as_bytes())
    }

    /// Validates and signs `manifest` using domain-separated canonical JSON bytes.
    pub fn sign(&self, manifest: ReleaseManifest) -> Result<SignedReleaseManifest, ManifestError> {
        let _ = manifest.validate()?;
        let payload = manifest.canonical_signing_bytes()?;
        let signing_key = SigningKey::from_bytes(&self.seed);
        let signature = signing_key.sign(&payload);
        Ok(SignedReleaseManifest {
            manifest,
            key_id: self.key_id.clone(),
            signature_b64: BASE64.encode(signature.to_bytes()),
        })
    }
}

/// Pinned Ed25519 trust store that verifies signed manifests and blocks downgrades.
#[derive(Clone)]
pub struct ManifestVerifier {
    pinned_keys: BTreeMap<String, VerifyingKey>,
}

impl fmt::Debug for ManifestVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let key_ids: Vec<&String> = self.pinned_keys.keys().collect();
        f.debug_struct("ManifestVerifier")
            .field("pinned_key_ids", &key_ids)
            .finish()
    }
}

impl ManifestVerifier {
    /// Constructs a verifier from a map of `key_id -> 64-char hex Ed25519 verifying key`.
    pub fn from_pinned_keys_hex(keys: &BTreeMap<String, String>) -> Result<Self, ManifestError> {
        if keys.is_empty() {
            return Err(ManifestError::InvalidProfile(
                "at least one pinned verifying key is required".into(),
            ));
        }
        let mut pinned_keys = BTreeMap::new();
        for (key_id, key_hex) in keys {
            let vk = parse_verifying_key(key_id, key_hex)?;
            pinned_keys.insert(key_id.clone(), vk);
        }
        Ok(Self { pinned_keys })
    }

    /// Verifies cryptographic signature, expiry, compatibility floor, and monotonic upgrade order.
    pub fn verify_upgrade(
        &self,
        signed: &SignedReleaseManifest,
        current_version: SemVer,
        now: DateTime<Utc>,
    ) -> Result<SemVer, ManifestError> {
        let candidate = signed.manifest.validate()?;
        if now > signed.manifest.expires_at {
            return Err(ManifestError::ManifestExpired {
                expired_at: signed.manifest.expires_at.to_rfc3339(),
            });
        }

        let Some(verifying_key) = self.pinned_keys.get(&signed.key_id) else {
            return Err(ManifestError::UnknownKeyId(signed.key_id.clone()));
        };

        let raw_sig = BASE64
            .decode(&signed.signature_b64)
            .map_err(|_| ManifestError::InvalidSignature("malformed base64 signature".into()))?;
        let sig_bytes: [u8; 64] = raw_sig
            .try_into()
            .map_err(|_| ManifestError::InvalidSignature("invalid signature byte length".into()))?;
        let signature = Signature::from_bytes(&sig_bytes);
        let payload = signed.manifest.canonical_signing_bytes()?;
        verifying_key
            .verify(&payload, &signature)
            .map_err(|_| ManifestError::InvalidSignature("ed25519 verification failed".into()))?;

        if candidate < current_version {
            return Err(ManifestError::DowngradeRejected {
                current: current_version,
                candidate,
            });
        }
        if let Some(min_raw) = &signed.manifest.min_compatible_version {
            let required = SemVer::parse(min_raw)?;
            if current_version < required {
                return Err(ManifestError::BelowMinimumCompatibleVersion {
                    current: current_version,
                    required,
                });
            }
        }
        Ok(candidate)
    }
}

/// Computes the lowercase hexadecimal SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Verifies an artifact payload's exact byte size and SHA-256 checksum against `entry`.
pub fn verify_artifact_bytes(entry: &ArtifactEntry, bytes: &[u8]) -> Result<(), ManifestError> {
    entry.validate()?;
    let actual_size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if actual_size != entry.size_bytes {
        return Err(ManifestError::ArtifactSizeMismatch {
            filename: entry.filename.clone(),
            expected: entry.size_bytes,
            actual: actual_size,
        });
    }
    let actual_digest = sha256_hex(bytes);
    if actual_digest != entry.sha256_hex {
        return Err(ManifestError::ArtifactDigestMismatch {
            filename: entry.filename.clone(),
            expected: entry.sha256_hex.clone(),
            actual: actual_digest,
        });
    }
    Ok(())
}

fn parse_verifying_key(key_id: &str, key_hex: &str) -> Result<VerifyingKey, ManifestError> {
    if key_id.trim().is_empty() {
        return Err(ManifestError::InvalidVerifyingKey {
            key_id: key_id.to_string(),
            reason: "key_id must not be empty".into(),
        });
    }
    let decoded = hex::decode(key_hex).map_err(|_| ManifestError::InvalidVerifyingKey {
        key_id: key_id.to_string(),
        reason: "invalid hex encoding".into(),
    })?;
    let bytes: [u8; 32] = decoded
        .try_into()
        .map_err(|_| ManifestError::InvalidVerifyingKey {
            key_id: key_id.to_string(),
            reason: "expected 32-byte Ed25519 public key".into(),
        })?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| ManifestError::InvalidVerifyingKey {
        key_id: key_id.to_string(),
        reason: "invalid Ed25519 curve point".into(),
    })
}

fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_json(v));
            }
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use chrono::Duration;
    use ipnet::Ipv4Net;

    use super::*;

    fn assert_zeroize_traits<T: Zeroize + ZeroizeOnDrop>() {}

    fn sample_profile(signer: &ManifestSigner) -> DeploymentProfile {
        let allowed = vec![
            "198.51.100.0/24".parse::<Ipv4Net>().unwrap(),
            "203.0.113.0/24".parse::<Ipv4Net>().unwrap(),
        ];
        let pool = "192.0.2.0/24".parse::<Ipv4Net>().unwrap();
        let split_policy = SplitPolicy::new(allowed, pool, "probe.example.com", 443).unwrap();
        let mut pinned_update_keys = BTreeMap::new();
        pinned_update_keys.insert(signer.key_id().to_string(), signer.verifying_key_hex());
        DeploymentProfile {
            profile_id: "example-corp-split".into(),
            gateway_host: "vpn.example.com".into(),
            gateway_port: 51820,
            split_policy,
            pinned_update_keys,
        }
    }

    fn sample_manifest(now: DateTime<Utc>, version: &str, payload: &[u8]) -> ReleaseManifest {
        ReleaseManifest {
            channel: "stable".into(),
            version: version.into(),
            published_at: now - Duration::minutes(5),
            expires_at: now + Duration::days(7),
            min_compatible_version: Some("1.0.0".into()),
            artifacts: vec![ArtifactEntry {
                target_os: "windows".into(),
                target_arch: "x86_64".into(),
                filename: "weir-client-1.2.0.msi".into(),
                sha256_hex: sha256_hex(payload),
                size_bytes: u64::try_from(payload.len()).unwrap(),
            }],
        }
    }

    #[test]
    fn signs_verifies_upgrade_and_blocks_tampering_or_downgrade() {
        assert_zeroize_traits::<ManifestSigner>();

        let signer = ManifestSigner::generate("rel-key-2026").unwrap();
        let debug_repr = format!("{signer:?}");
        assert!(debug_repr.contains("[REDACTED]"));
        assert!(debug_repr.contains("rel-key-2026"));

        let profile = sample_profile(&signer);
        let profile_json = serde_json::to_string_pretty(&profile).unwrap();
        let loaded = DeploymentProfile::from_json_str(&profile_json).unwrap();
        let verifier = loaded.build_manifest_verifier().unwrap();

        let now = Utc::now();
        let artifact_bytes = b"clean-room binary payload bytes";
        let manifest = sample_manifest(now, "1.2.0", artifact_bytes);
        let signed = signer.sign(manifest).unwrap();

        let cur = SemVer::new(1, 1, 0);
        let verified = verifier.verify_upgrade(&signed, cur, now).unwrap();
        assert_eq!(verified, SemVer::new(1, 2, 0));

        let entry = signed.manifest.artifact_for("windows", "x86_64").unwrap();
        assert!(verify_artifact_bytes(entry, artifact_bytes).is_ok());

        let bad_bytes = verify_artifact_bytes(entry, b"tampered binary payload bytes!");
        assert!(matches!(
            bad_bytes,
            Err(ManifestError::ArtifactSizeMismatch { .. })
        ));
        let same_len_bad = verify_artifact_bytes(entry, b"clean-room binary payload byte!");
        assert!(matches!(
            same_len_bad,
            Err(ManifestError::ArtifactDigestMismatch { .. })
        ));

        // Tampering with signed manifest fails signature check.
        let mut tampered = signed.clone();
        tampered.manifest.channel = "nightly".into();
        let tamper_err = verifier.verify_upgrade(&tampered, cur, now).unwrap_err();
        assert!(matches!(tamper_err, ManifestError::InvalidSignature(_)));

        // Downgrade from 1.3.0 -> 1.2.0 is rejected.
        let newer = SemVer::new(1, 3, 0);
        let downgrade_err = verifier.verify_upgrade(&signed, newer, now).unwrap_err();
        assert_eq!(
            downgrade_err,
            ManifestError::DowngradeRejected {
                current: newer,
                candidate: SemVer::new(1, 2, 0),
            }
        );

        // Expired manifest is rejected.
        let later = now + Duration::days(8);
        let expired_err = verifier.verify_upgrade(&signed, cur, later).unwrap_err();
        assert!(matches!(expired_err, ManifestError::ManifestExpired { .. }));

        // Unpinned key is rejected.
        let rogue = ManifestSigner::generate("rogue-key").unwrap();
        let rogue_signed = rogue.sign(signed.manifest).unwrap();
        let rogue_err = verifier
            .verify_upgrade(&rogue_signed, cur, now)
            .unwrap_err();
        assert_eq!(rogue_err, ManifestError::UnknownKeyId("rogue-key".into()));
    }

    #[test]
    fn profile_rejects_default_route_and_invalid_semver() {
        let signer = ManifestSigner::generate("k1").unwrap();
        let bad_json = format!(
            r#"{{
              "profile_id": "bad",
              "gateway_host": "vpn.example.com",
              "gateway_port": 51820,
              "split_policy": {{
                "allowed_prefixes": ["0.0.0.0/0"],
                "tunnel_pool": "192.0.2.0/24",
                "probe_host": "probe.example.com",
                "probe_port": 443
              }},
              "pinned_update_keys": {{ "k1": "{}" }}
            }}"#,
            signer.verifying_key_hex()
        );
        let err = DeploymentProfile::from_json_str(&bad_json).unwrap_err();
        assert_eq!(
            err,
            ManifestError::Policy(PolicyError::DefaultRouteForbidden)
        );

        assert!(SemVer::parse("1.2.3").is_ok());
        assert!(SemVer::parse("v1.2.3").is_err());
        assert!(SemVer::parse("01.2.3").is_err());
        assert!(SemVer::parse("1.2").is_err());
    }
}
