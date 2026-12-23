//! Weir Manifest: clean-room external deployment profile loader and
//! Ed25519-signed release manifest verifier with strict signature checking,
//! channel pinning, key revocation, anti-downgrade SemVer enforcement,
//! Android APK OTA verification (application ID, `versionCode`, `min_sdk`,
//! and release signing certificate SHA-256 pinning), and streaming SHA-256
//! artifact verification.
//!
//! # Signing Format (`weir-release-manifest-v2`)
//!
//! Every [`SignedReleaseManifest`] is signed over:
//! ```text
//! b"weir-release-manifest-v2\n" || be32(key_id.len()) || key_id || canonical_json(manifest)
//! ```
//! Binding `key_id` into the signed bytes prevents cross-key-ID metadata tampering
//! even if the same underlying Ed25519 key is ever associated with multiple key IDs.
//! Signatures are verified strictly via `ed25519_dalek::VerifyingKey::verify_strict`,
//! and weak/small-order Ed25519 verifying keys are rejected at trust-store load time.
//!
//! # Example
//!
//! ```
//! use std::collections::BTreeMap;
//! use std::io::Cursor;
//! use chrono::{Duration, Utc};
//! use weir_manifest::{
//!     sha256_hex, verify_artifact_reader, ArtifactEntry, ManifestSigner, ManifestVerifier,
//!     ReleaseManifest, SemVer,
//! };
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let signer = ManifestSigner::generate("rel-key-2026")?;
//! let mut pinned = BTreeMap::new();
//! pinned.insert(signer.key_id().to_string(), signer.verifying_key_hex());
//! let verifier = ManifestVerifier::from_pinned_keys_hex(&pinned)?;
//!
//! let now = Utc::now();
//! let payload = b"weir-release-binary-bytes";
//! let manifest = ReleaseManifest {
//!     channel: "stable".into(),
//!     version: "1.2.0".into(),
//!     published_at: now - Duration::minutes(1),
//!     expires_at: now + Duration::days(7),
//!     min_compatible_version: Some("1.0.0".into()),
//!     artifacts: vec![ArtifactEntry {
//!         target_os: "linux".into(),
//!         target_arch: "x86_64".into(),
//!         filename: "weir-1.2.0-linux-x86_64.tar.gz".into(),
//!         sha256_hex: sha256_hex(payload),
//!         size_bytes: u64::try_from(payload.len())?,
//!         android: None,
//!     }],
//! };
//! let signed = signer.sign(manifest)?;
//!
//! let next = verifier.verify_upgrade_for_channel(&signed, "stable", SemVer::new(1, 1, 0), now)?;
//! assert_eq!(next, SemVer::new(1, 2, 0));
//!
//! let entry = signed.manifest.artifact_for("linux", "x86_64").ok_or("missing artifact")?;
//! verify_artifact_reader(entry, Cursor::new(payload))?;
//! # Ok(())
//! # }
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{ErrorKind, Read};
use std::str::FromStr;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use weir_policy::{PolicyError, SplitPolicy};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Domain separation prefix bound into every signed release manifest payload (v2 binds `key_id`).
const MANIFEST_DOMAIN_PREFIX: &[u8] = b"weir-release-manifest-v2\n";

/// Maximum permitted length (in bytes) of [`DeploymentProfile::profile_id`].
pub const MAX_PROFILE_ID_LEN: usize = 64;

/// Maximum permitted length (in bytes) of [`DeploymentProfile::gateway_host`].
pub const MAX_GATEWAY_HOST_LEN: usize = 253;

/// Maximum permitted length (in bytes) of [`ArtifactEntry::filename`].
pub const MAX_FILENAME_LEN: usize = 255;

/// Maximum permitted length (in bytes) of a signing `key_id`.
pub const MAX_KEY_ID_LEN: usize = 128;

/// Maximum permitted length (in bytes) of [`ReleaseManifest::channel`].
pub const MAX_CHANNEL_LEN: usize = 64;

/// Maximum permitted length (in bytes) of [`ArtifactEntry::target_os`] and `target_arch`.
pub const MAX_TARGET_LABEL_LEN: usize = 64;

/// Maximum permitted length (in bytes) of [`AndroidApkMetadata::package_name`].
pub const MAX_ANDROID_PACKAGE_NAME_LEN: usize = 128;

/// Minimum supported Android API level for [`AndroidApkMetadata::min_sdk`].
pub const MIN_ANDROID_SDK: u32 = 21;

/// Maximum supported Android API level for [`AndroidApkMetadata::min_sdk`].
pub const MAX_ANDROID_SDK: u32 = 64;

/// Default maximum allowed future clock skew (5 minutes) for `published_at > now`.
pub const DEFAULT_MAX_FUTURE_SKEW_SECS: u32 = 300;

/// Fixed chunk size (8 KiB) used by [`verify_artifact_reader`] to stream artifact digests.
const STREAM_CHUNK_BYTES: usize = 8192;

/// Errors produced by profile parsing, manifest signing, or update verification.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ManifestError {
    /// JSON serialization or deserialization failed.
    #[error("JSON parsing error: {0}")]
    Json(String),
    /// Embedded split-tunnel policy failed validation.
    #[error("split-tunnel policy validation failed: {0}")]
    Policy(#[from] PolicyError),
    /// One or more deployment profile or key-management fields are invalid.
    #[error("invalid profile field: {0}")]
    InvalidProfile(String),
    /// Version string is not a strict `MAJOR.MINOR.PATCH` semantic version.
    #[error("invalid semantic version '{0}' (expected MAJOR.MINOR.PATCH)")]
    InvalidSemVer(String),
    /// Ed25519 verifying key entry is malformed, weak, or has an invalid `key_id`.
    #[error("invalid verifying key '{key_id}': {reason}")]
    InvalidVerifyingKey {
        /// Key identifier associated with the invalid key.
        key_id: String,
        /// Human-readable validation failure reason.
        reason: String,
    },
    /// Release manifest metadata or artifact entry failed structural validation.
    #[error("invalid manifest: {0}")]
    InvalidManifest(String),
    /// Manifest `key_id` is not present in the verifier's pinned trust store.
    #[error("manifest key_id '{0}' is not in the pinned trust store")]
    UnknownKeyId(String),
    /// Manifest `key_id` has been explicitly revoked by the verifier.
    #[error("manifest key_id '{0}' has been revoked")]
    RevokedKeyId(String),
    /// Strict Ed25519 signature verification failed.
    #[error("manifest signature verification failed: {0}")]
    InvalidSignature(String),
    /// Release manifest is past its `expires_at` timestamp.
    #[error("release manifest expired at {expired_at}")]
    ManifestExpired {
        /// RFC 3339 expiry timestamp from the manifest.
        expired_at: String,
    },
    /// Release manifest `published_at` exceeds `now` beyond the permitted clock-skew window.
    #[error("release manifest published_at {published_at} is in the future relative to {now}")]
    ManifestNotYetValid {
        /// RFC 3339 publication timestamp from the manifest.
        published_at: String,
        /// RFC 3339 verification clock timestamp.
        now: String,
    },
    /// Manifest release channel did not match the caller's pinned expected channel.
    #[error("channel mismatch: expected '{expected}', got '{actual}'")]
    ChannelMismatch {
        /// Expected pinned release channel (e.g., `"stable"`).
        expected: String,
        /// Actual channel declared in the signed manifest (e.g., `"nightly"`).
        actual: String,
    },
    /// Candidate release version is older than the currently installed version.
    #[error("downgrade rejected: candidate {candidate} is older than current {current}")]
    DowngradeRejected {
        /// Currently installed version.
        current: SemVer,
        /// Candidate manifest version.
        candidate: SemVer,
    },
    /// Currently installed version is below the manifest's `min_compatible_version`.
    #[error("current version {current} is below minimum compatible version {required}")]
    BelowMinimumCompatibleVersion {
        /// Currently installed version.
        current: SemVer,
        /// Minimum compatible version required by the manifest.
        required: SemVer,
    },
    /// Downloaded artifact length did not match the manifest's `size_bytes`.
    #[error("artifact size mismatch for '{filename}': expected {expected} bytes, got {actual}")]
    ArtifactSizeMismatch {
        /// Artifact filename from the manifest.
        filename: String,
        /// Expected byte length from the manifest.
        expected: u64,
        /// Observed byte length.
        actual: u64,
    },
    /// Downloaded artifact SHA-256 digest did not match the manifest's `sha256_hex`.
    #[error("artifact SHA-256 mismatch for '{filename}': expected {expected}, got {actual}")]
    ArtifactDigestMismatch {
        /// Artifact filename from the manifest.
        filename: String,
        /// Expected lowercase SHA-256 hex digest.
        expected: String,
        /// Actual computed lowercase SHA-256 hex digest.
        actual: String,
    },
    /// I/O error encountered while streaming an artifact reader.
    #[error("artifact I/O error: {0}")]
    Io(String),
    /// Matched Android artifact entry does not include required [`AndroidApkMetadata`].
    #[error("artifact '{target_os}/{target_arch}' is missing required Android APK metadata")]
    MissingAndroidMetadata {
        /// Artifact target operating system label.
        target_os: String,
        /// Artifact target architecture label.
        target_arch: String,
    },
    /// Android APK package name did not match the device's expected application ID.
    #[error("Android package mismatch: expected '{expected}', got '{actual}'")]
    AndroidPackageMismatch {
        /// Expected Android application ID.
        expected: String,
        /// Actual Android application ID declared in the signed manifest.
        actual: String,
    },
    /// Candidate Android `versionCode` is older than the currently installed `versionCode`.
    #[error(
        "Android versionCode downgrade rejected: candidate {candidate} is older than current {current}"
    )]
    AndroidVersionCodeDowngrade {
        /// Currently installed Android `versionCode`.
        current: u64,
        /// Candidate Android `versionCode` from the signed manifest.
        candidate: u64,
    },
    /// Android APK signing certificate SHA-256 fingerprint did not match the pinned fingerprint.
    #[error("Android signing certificate SHA-256 mismatch: expected {expected}, got {actual}")]
    AndroidSigningCertMismatch {
        /// Expected pinned 64-character lowercase SHA-256 certificate fingerprint.
        expected: String,
        /// Actual signing certificate SHA-256 fingerprint declared in the signed manifest.
        actual: String,
    },
    /// No Android artifact matching the requested architecture was present in the manifest.
    #[error("no Android artifact found for target architecture '{target_arch}'")]
    AndroidArtifactNotFound {
        /// Requested Android ABI / CPU architecture label.
        target_arch: String,
    },
    /// Target Android device API level is below the APK's required `min_sdk`.
    #[error("device Android API level {device_sdk} is below required min_sdk {required_min_sdk}")]
    AndroidSdkUnsupported {
        /// Android API level reported by the target device.
        device_sdk: u32,
        /// Minimum Android API level required by the APK.
        required_min_sdk: u32,
    },
}

/// Strict three-part semantic version (`MAJOR.MINOR.PATCH`) for monotonic upgrades.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SemVer {
    /// Major version number.
    pub major: u64,
    /// Minor version number.
    pub minor: u64,
    /// Patch version number.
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

    /// Parses a strict `MAJOR.MINOR.PATCH` version string (rejecting leading zeros or prefixes).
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
    /// Safe profile identifier (alphanumeric-leading, no traversal or reserved device names).
    pub profile_id: String,
    /// Gateway hostname (`<= 253` bytes, no whitespace or control characters).
    pub gateway_host: String,
    /// Non-zero gateway transport port.
    pub gateway_port: u16,
    /// Split-tunnel routing policy enforced for this deployment.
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

    /// Validates profile identifier, gateway metadata, split-tunnel policy invariants, and
    /// pinned Ed25519 verifying keys.
    pub fn validate(&self) -> Result<(), ManifestError> {
        validate_profile_id(&self.profile_id)?;
        validate_gateway_host(&self.gateway_host)?;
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

/// Android APK-specific metadata covered by a signed [`ReleaseManifest`] artifact entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AndroidApkMetadata {
    /// Validated Android application ID (e.g., `"org.trestle.panelagent"`).
    pub package_name: String,
    /// Monotonic Android `versionCode` (`>= 1`).
    pub version_code: u64,
    /// Minimum Android API level (`21..=64`, e.g., `26` for Android 8.0+).
    pub min_sdk: u32,
    /// Expected 64-character lowercase hexadecimal SHA-256 fingerprint of the APK release signing certificate.
    pub signing_cert_sha256: String,
}

impl AndroidApkMetadata {
    /// Validates Android application ID syntax, monotonic `version_code`, `min_sdk` bounds,
    /// and 64-character lowercase SHA-256 signing certificate fingerprint formatting.
    pub fn validate(&self) -> Result<(), ManifestError> {
        validate_android_package_name(&self.package_name)?;
        if self.version_code == 0 {
            return Err(ManifestError::InvalidManifest(
                "android version_code must be >= 1".into(),
            ));
        }
        if !(MIN_ANDROID_SDK..=MAX_ANDROID_SDK).contains(&self.min_sdk) {
            return Err(ManifestError::InvalidManifest(format!(
                "android min_sdk {} must be within {MIN_ANDROID_SDK}..={MAX_ANDROID_SDK}",
                self.min_sdk
            )));
        }
        if !is_valid_sha256_hex(&self.signing_cert_sha256) {
            return Err(ManifestError::InvalidManifest(
                "android signing_cert_sha256 must be 64 lowercase hex characters".into(),
            ));
        }
        Ok(())
    }
}

/// Downloadable binary artifact entry covered by a signed [`ReleaseManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactEntry {
    /// Target operating system label (e.g., `"linux"`, `"macos"`, `"windows"`, `"android"`).
    pub target_os: String,
    /// Target CPU architecture label (e.g., `"x86_64"`, `"aarch64"`, `"arm64-v8a"`).
    pub target_arch: String,
    /// Safe single-component artifact filename (no separators, traversal, colons, or reserved names).
    pub filename: String,
    /// Expected 64-character lowercase hexadecimal SHA-256 digest.
    pub sha256_hex: String,
    /// Expected exact byte size of the artifact (`> 0`).
    pub size_bytes: u64,
    /// Optional Android APK metadata (only permitted for `target_os == "android"` `.apk` entries).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub android: Option<AndroidApkMetadata>,
}

impl ArtifactEntry {
    /// Validates filename safety, target labels, size, SHA-256 hex formatting, and optional
    /// Android APK metadata invariants.
    pub fn validate(&self) -> Result<(), ManifestError> {
        validate_target_label("target_os", &self.target_os)?;
        validate_target_label("target_arch", &self.target_arch)?;
        validate_artifact_filename(&self.filename)?;
        if self.size_bytes == 0 {
            return Err(ManifestError::InvalidManifest(
                "artifact size_bytes must be greater than zero".into(),
            ));
        }
        if !is_valid_sha256_hex(&self.sha256_hex) {
            return Err(ManifestError::InvalidManifest(
                "artifact sha256_hex must be 64 lowercase hex characters".into(),
            ));
        }
        if let Some(android) = &self.android {
            if self.target_os != "android" {
                return Err(ManifestError::InvalidManifest(
                    "android metadata is only valid when target_os is 'android'".into(),
                ));
            }
            if !self.filename.ends_with(".apk") {
                return Err(ManifestError::InvalidManifest(
                    "android artifact filename must end with '.apk'".into(),
                ));
            }
            android.validate()?;
        }
        Ok(())
    }
}

/// Caller-supplied device state and policy pins for Android APK OTA verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidUpgradeContext {
    /// Expected pinned release channel (e.g., `"stable"`).
    pub expected_channel: String,
    /// Target Android ABI / CPU architecture label (e.g., `"arm64-v8a"`).
    pub target_arch: String,
    /// Expected Android application ID (e.g., `"org.trestle.panelagent"`).
    pub expected_package_name: String,
    /// Expected 64-character lowercase hexadecimal SHA-256 fingerprint of the APK signing certificate.
    pub pinned_signing_cert_sha256: String,
    /// Currently installed semantic version on the device.
    pub current_version: SemVer,
    /// Currently installed Android monotonic `versionCode` on the device.
    pub current_version_code: u64,
    /// Android API level reported by the target device.
    pub device_sdk: u32,
}

/// Result of a verified Android APK OTA upgrade check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAndroidUpgrade {
    /// Verified candidate semantic version from the signed manifest.
    pub version: SemVer,
    /// Matched signed Android artifact entry (ready for [`verify_artifact_reader`]).
    pub artifact: ArtifactEntry,
    /// Validated Android APK metadata extracted from `artifact`.
    pub android: AndroidApkMetadata,
}

/// Unsigned release manifest payload before Ed25519 signing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    /// Release channel name (e.g., `"stable"`, `"beta"`, `"nightly"`).
    pub channel: String,
    /// Strict semantic version string (`MAJOR.MINOR.PATCH`).
    pub version: String,
    /// UTC timestamp when this release manifest was published.
    pub published_at: DateTime<Utc>,
    /// UTC timestamp after which this release manifest must no longer be accepted.
    pub expires_at: DateTime<Utc>,
    /// Optional minimum installed version compatible with this upgrade.
    pub min_compatible_version: Option<String>,
    /// Non-empty list of per-target downloadable artifacts.
    pub artifacts: Vec<ArtifactEntry>,
}

impl ReleaseManifest {
    /// Validates channel label, semantic versions, timestamps, and artifact entries.
    pub fn validate(&self) -> Result<SemVer, ManifestError> {
        validate_channel(&self.channel)?;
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
}

/// Signed envelope pairing a [`ReleaseManifest`] with its key identifier and Ed25519 signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedReleaseManifest {
    /// Release manifest payload covered by `signature_b64`.
    pub manifest: ReleaseManifest,
    /// Signing key identifier bound cryptographically into the v2 signing payload.
    pub key_id: String,
    /// Standard Base64-encoded 64-byte Ed25519 signature.
    pub signature_b64: String,
}

impl SignedReleaseManifest {
    /// Computes the canonical `weir-release-manifest-v2` byte sequence bound to `self.key_id`
    /// and `self.manifest`.
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, ManifestError> {
        canonical_signing_bytes(&self.key_id, &self.manifest)
    }
}

fn canonical_signing_bytes(
    key_id: &str,
    manifest: &ReleaseManifest,
) -> Result<Vec<u8>, ManifestError> {
    validate_key_id(key_id)?;
    let key_id_len = u32::try_from(key_id.len())
        .map_err(|_| ManifestError::InvalidManifest("key_id exceeds u32 byte length".into()))?;
    let map_json_err = |err: serde_json::Error| ManifestError::Json(err.to_string());
    let value = serde_json::to_value(manifest).map_err(map_json_err)?;
    let canonical = canonicalize_json(&value);
    let json_bytes = serde_json::to_vec(&canonical).map_err(map_json_err)?;

    let mut payload =
        Vec::with_capacity(MANIFEST_DOMAIN_PREFIX.len() + 4 + key_id.len() + json_bytes.len());
    payload.extend_from_slice(MANIFEST_DOMAIN_PREFIX);
    payload.extend_from_slice(&key_id_len.to_be_bytes());
    payload.extend_from_slice(key_id.as_bytes());
    payload.extend_from_slice(&json_bytes);
    Ok(payload)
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
        validate_key_id(&key_id)?;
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

    /// Validates and signs `manifest` using v2 domain-separated canonical bytes binding `key_id`.
    pub fn sign(&self, manifest: ReleaseManifest) -> Result<SignedReleaseManifest, ManifestError> {
        let _ = manifest.validate()?;
        let payload = canonical_signing_bytes(&self.key_id, &manifest)?;
        let signing_key = SigningKey::from_bytes(&self.seed);
        let signature = signing_key.sign(&payload);
        Ok(SignedReleaseManifest {
            manifest,
            key_id: self.key_id.clone(),
            signature_b64: BASE64.encode(signature.to_bytes()),
        })
    }
}

/// Pinned Ed25519 trust store that strictly verifies signed manifests, supports key
/// rotation/revocation, enforces channel pinning, and blocks SemVer downgrades.
#[derive(Clone)]
pub struct ManifestVerifier {
    pinned_keys: BTreeMap<String, VerifyingKey>,
    revoked_keys: BTreeSet<String>,
}

impl fmt::Debug for ManifestVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let key_ids: Vec<&String> = self.pinned_keys.keys().collect();
        let revoked: Vec<&String> = self.revoked_keys.iter().collect();
        f.debug_struct("ManifestVerifier")
            .field("pinned_key_ids", &key_ids)
            .field("revoked_key_ids", &revoked)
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
        Ok(Self {
            pinned_keys,
            revoked_keys: BTreeSet::new(),
        })
    }

    /// Adds or rotates a trusted Ed25519 verifying key into the pinned trust store.
    ///
    /// Refuses to re-trust a `key_id` that was previously revoked via [`Self::revoke_key`].
    pub fn add_pinned_key(
        &mut self,
        key_id: impl Into<String>,
        key_hex: &str,
    ) -> Result<(), ManifestError> {
        let key_id = key_id.into();
        let vk = parse_verifying_key(&key_id, key_hex)?;
        if self.revoked_keys.contains(&key_id) {
            return Err(ManifestError::RevokedKeyId(key_id));
        }
        self.pinned_keys.insert(key_id, vk);
        Ok(())
    }

    /// Revokes `key_id`, removing it from active pinned keys and permanently rejecting
    /// subsequent manifests referencing it with [`ManifestError::RevokedKeyId`].
    ///
    /// Returns `true` if `key_id` was newly added to the revocation set.
    pub fn revoke_key(&mut self, key_id: impl Into<String>) -> bool {
        let key_id = key_id.into();
        self.pinned_keys.remove(&key_id);
        self.revoked_keys.insert(key_id)
    }

    /// Returns `true` if `key_id` has been revoked.
    pub fn is_revoked(&self, key_id: &str) -> bool {
        self.revoked_keys.contains(key_id)
    }

    /// Returns `true` if `key_id` is currently pinned and not revoked.
    pub fn is_pinned(&self, key_id: &str) -> bool {
        self.pinned_keys.contains_key(key_id) && !self.revoked_keys.contains(key_id)
    }

    /// Verifies cryptographic signature (strict Ed25519), key trust/revocation,
    /// publication/expiry timestamps (default [`DEFAULT_MAX_FUTURE_SKEW_SECS`] = 300s),
    /// compatibility floor, and monotonic upgrade order without pinning a channel.
    ///
    /// Production updaters SHOULD prefer [`Self::verify_upgrade_for_channel`] to prevent
    /// cross-channel substitution (e.g., substituting a signed `nightly` manifest into a
    /// `stable` client).
    pub fn verify_upgrade(
        &self,
        signed: &SignedReleaseManifest,
        current_version: SemVer,
        now: DateTime<Utc>,
    ) -> Result<SemVer, ManifestError> {
        self.verify_upgrade_inner(
            signed,
            None,
            current_version,
            now,
            DEFAULT_MAX_FUTURE_SKEW_SECS,
        )
    }

    /// Same as [`Self::verify_upgrade`], allowing a custom maximum future clock skew in seconds.
    pub fn verify_upgrade_with_skew(
        &self,
        signed: &SignedReleaseManifest,
        current_version: SemVer,
        now: DateTime<Utc>,
        max_future_skew_secs: u32,
    ) -> Result<SemVer, ManifestError> {
        self.verify_upgrade_inner(signed, None, current_version, now, max_future_skew_secs)
    }

    /// Channel-pinned upgrade verification using default future clock skew
    /// ([`DEFAULT_MAX_FUTURE_SKEW_SECS`] = 300s).
    ///
    /// Rejects manifests whose authenticated `channel` does not exactly match
    /// `expected_channel` with [`ManifestError::ChannelMismatch`].
    pub fn verify_upgrade_for_channel(
        &self,
        signed: &SignedReleaseManifest,
        expected_channel: &str,
        current_version: SemVer,
        now: DateTime<Utc>,
    ) -> Result<SemVer, ManifestError> {
        self.verify_upgrade_for_channel_with_skew(
            signed,
            expected_channel,
            current_version,
            now,
            DEFAULT_MAX_FUTURE_SKEW_SECS,
        )
    }

    /// Channel-pinned upgrade verification with an explicit future clock-skew allowance.
    pub fn verify_upgrade_for_channel_with_skew(
        &self,
        signed: &SignedReleaseManifest,
        expected_channel: &str,
        current_version: SemVer,
        now: DateTime<Utc>,
        max_future_skew_secs: u32,
    ) -> Result<SemVer, ManifestError> {
        validate_channel(expected_channel)?;
        self.verify_upgrade_inner(
            signed,
            Some(expected_channel),
            current_version,
            now,
            max_future_skew_secs,
        )
    }

    /// Verifies an Android APK OTA upgrade for unattended Device Owner MDM rollouts using
    /// default future clock skew ([`DEFAULT_MAX_FUTURE_SKEW_SECS`] = 300s).
    ///
    /// Enforces all channel-pinned Ed25519 manifest checks via
    /// [`Self::verify_upgrade_for_channel`], then verifies the target `"android"` artifact
    /// presence, [`AndroidApkMetadata`] presence, application ID pinning, monotonic
    /// `versionCode` anti-downgrade, `device_sdk >= min_sdk` compatibility, and
    /// constant-time release signing certificate SHA-256 pinning.
    ///
    /// # Example
    ///
    /// ```
    /// use std::collections::BTreeMap;
    /// use chrono::{Duration, Utc};
    /// use weir_manifest::{
    ///     sha256_hex, AndroidApkMetadata, AndroidUpgradeContext, ArtifactEntry,
    ///     ManifestSigner, ManifestVerifier, ReleaseManifest, SemVer,
    /// };
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let signer = ManifestSigner::generate("panel-ota-2026")?;
    /// let mut pinned = BTreeMap::new();
    /// pinned.insert(signer.key_id().to_string(), signer.verifying_key_hex());
    /// let verifier = ManifestVerifier::from_pinned_keys_hex(&pinned)?;
    ///
    /// let now = Utc::now();
    /// let apk_bytes = b"example-android-panel-apk-payload";
    /// let cert_sha256 = sha256_hex(b"example-release-signing-cert-der");
    /// let manifest = ReleaseManifest {
    ///     channel: "stable".into(),
    ///     version: "2.1.0".into(),
    ///     published_at: now - Duration::minutes(1),
    ///     expires_at: now + Duration::days(7),
    ///     min_compatible_version: Some("2.0.0".into()),
    ///     artifacts: vec![ArtifactEntry {
    ///         target_os: "android".into(),
    ///         target_arch: "arm64-v8a".into(),
    ///         filename: "panel-agent-2.1.0-arm64-v8a.apk".into(),
    ///         sha256_hex: sha256_hex(apk_bytes),
    ///         size_bytes: u64::try_from(apk_bytes.len())?,
    ///         android: Some(AndroidApkMetadata {
    ///             package_name: "org.trestle.panelagent".into(),
    ///             version_code: 20100,
    ///             min_sdk: 26,
    ///             signing_cert_sha256: cert_sha256.clone(),
    ///         }),
    ///     }],
    /// };
    /// let signed = signer.sign(manifest)?;
    ///
    /// let ctx = AndroidUpgradeContext {
    ///     expected_channel: "stable".into(),
    ///     target_arch: "arm64-v8a".into(),
    ///     expected_package_name: "org.trestle.panelagent".into(),
    ///     pinned_signing_cert_sha256: cert_sha256,
    ///     current_version: SemVer::new(2, 0, 0),
    ///     current_version_code: 20000,
    ///     device_sdk: 31,
    /// };
    /// let verified = verifier.verify_android_upgrade(&signed, &ctx, now)?;
    /// assert_eq!(verified.version, SemVer::new(2, 1, 0));
    /// assert_eq!(verified.android.version_code, 20100);
    /// # Ok(())
    /// # }
    /// ```
    pub fn verify_android_upgrade(
        &self,
        signed: &SignedReleaseManifest,
        ctx: &AndroidUpgradeContext,
        now: DateTime<Utc>,
    ) -> Result<VerifiedAndroidUpgrade, ManifestError> {
        self.verify_android_upgrade_with_skew(signed, ctx, now, DEFAULT_MAX_FUTURE_SKEW_SECS)
    }

    /// Same as [`Self::verify_android_upgrade`], allowing a custom maximum future clock skew
    /// in seconds.
    pub fn verify_android_upgrade_with_skew(
        &self,
        signed: &SignedReleaseManifest,
        ctx: &AndroidUpgradeContext,
        now: DateTime<Utc>,
        max_future_skew_secs: u32,
    ) -> Result<VerifiedAndroidUpgrade, ManifestError> {
        let version = self.verify_upgrade_for_channel_with_skew(
            signed,
            &ctx.expected_channel,
            ctx.current_version,
            now,
            max_future_skew_secs,
        )?;
        let Some(artifact) = signed.manifest.artifact_for("android", &ctx.target_arch) else {
            return Err(ManifestError::AndroidArtifactNotFound {
                target_arch: ctx.target_arch.clone(),
            });
        };
        let Some(android) = &artifact.android else {
            return Err(ManifestError::MissingAndroidMetadata {
                target_os: artifact.target_os.clone(),
                target_arch: artifact.target_arch.clone(),
            });
        };
        if android.package_name != ctx.expected_package_name {
            return Err(ManifestError::AndroidPackageMismatch {
                expected: ctx.expected_package_name.clone(),
                actual: android.package_name.clone(),
            });
        }
        if android.version_code < ctx.current_version_code {
            return Err(ManifestError::AndroidVersionCodeDowngrade {
                current: ctx.current_version_code,
                candidate: android.version_code,
            });
        }
        if ctx.device_sdk < android.min_sdk {
            return Err(ManifestError::AndroidSdkUnsupported {
                device_sdk: ctx.device_sdk,
                required_min_sdk: android.min_sdk,
            });
        }
        let cert_matches = bool::from(
            android
                .signing_cert_sha256
                .as_bytes()
                .ct_eq(ctx.pinned_signing_cert_sha256.as_bytes()),
        );
        if !cert_matches {
            return Err(ManifestError::AndroidSigningCertMismatch {
                expected: ctx.pinned_signing_cert_sha256.clone(),
                actual: android.signing_cert_sha256.clone(),
            });
        }
        Ok(VerifiedAndroidUpgrade {
            version,
            artifact: artifact.clone(),
            android: android.clone(),
        })
    }

    fn verify_upgrade_inner(
        &self,
        signed: &SignedReleaseManifest,
        expected_channel: Option<&str>,
        current_version: SemVer,
        now: DateTime<Utc>,
        max_future_skew_secs: u32,
    ) -> Result<SemVer, ManifestError> {
        validate_key_id(&signed.key_id)?;
        let candidate = signed.manifest.validate()?;

        if self.revoked_keys.contains(&signed.key_id) {
            return Err(ManifestError::RevokedKeyId(signed.key_id.clone()));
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
        let payload = signed.canonical_signing_bytes()?;
        verifying_key
            .verify_strict(&payload, &signature)
            .map_err(|_| {
                ManifestError::InvalidSignature("strict ed25519 verification failed".into())
            })?;

        let max_published_at = now + Duration::seconds(i64::from(max_future_skew_secs));
        if signed.manifest.published_at > max_published_at {
            return Err(ManifestError::ManifestNotYetValid {
                published_at: signed.manifest.published_at.to_rfc3339(),
                now: now.to_rfc3339(),
            });
        }
        if now > signed.manifest.expires_at {
            return Err(ManifestError::ManifestExpired {
                expired_at: signed.manifest.expires_at.to_rfc3339(),
            });
        }

        if let Some(expected) = expected_channel {
            if signed.manifest.channel != expected {
                return Err(ManifestError::ChannelMismatch {
                    expected: expected.to_string(),
                    actual: signed.manifest.channel.clone(),
                });
            }
        }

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

/// Verifies an in-memory artifact payload's exact byte size and SHA-256 checksum against `entry`.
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

/// Verifies an artifact's byte size and SHA-256 checksum by streaming from `reader` in fixed
/// 8 KiB chunks without buffering the entire artifact in memory.
///
/// Stops reading immediately if the stream exceeds `entry.size_bytes` to prevent unbounded
/// reads from an untrusted source.
pub fn verify_artifact_reader<R: Read>(
    entry: &ArtifactEntry,
    mut reader: R,
) -> Result<(), ManifestError> {
    entry.validate()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; STREAM_CHUNK_BYTES];
    let mut actual_size: u64 = 0;

    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let chunk_len = u64::try_from(n).unwrap_or(u64::MAX);
                actual_size = actual_size.saturating_add(chunk_len);
                if actual_size > entry.size_bytes {
                    return Err(ManifestError::ArtifactSizeMismatch {
                        filename: entry.filename.clone(),
                        expected: entry.size_bytes,
                        actual: actual_size,
                    });
                }
                hasher.update(&buf[..n]);
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(ManifestError::Io(err.to_string())),
        }
    }

    if actual_size != entry.size_bytes {
        return Err(ManifestError::ArtifactSizeMismatch {
            filename: entry.filename.clone(),
            expected: entry.size_bytes,
            actual: actual_size,
        });
    }
    let actual_digest = hex::encode(hasher.finalize());
    if actual_digest != entry.sha256_hex {
        return Err(ManifestError::ArtifactDigestMismatch {
            filename: entry.filename.clone(),
            expected: entry.sha256_hex.clone(),
            actual: actual_digest,
        });
    }
    Ok(())
}

fn validate_key_id(key_id: &str) -> Result<(), ManifestError> {
    if key_id.trim().is_empty() {
        return Err(ManifestError::InvalidProfile(
            "key_id must not be empty".into(),
        ));
    }
    if key_id.len() > MAX_KEY_ID_LEN {
        return Err(ManifestError::InvalidProfile(
            "key_id exceeds maximum length (128 bytes)".into(),
        ));
    }
    let Some(&first) = key_id.as_bytes().first() else {
        return Err(ManifestError::InvalidProfile(
            "key_id must not be empty".into(),
        ));
    };
    if !first.is_ascii_alphanumeric()
        || key_id.ends_with('.')
        || key_id.contains("..")
        || !key_id.bytes().all(is_safe_identifier_byte)
    {
        return Err(ManifestError::InvalidProfile(format!(
            "key_id '{key_id}' contains disallowed characters"
        )));
    }
    Ok(())
}

fn validate_profile_id(profile_id: &str) -> Result<(), ManifestError> {
    if profile_id.trim().is_empty() {
        return Err(ManifestError::InvalidProfile(
            "profile_id must not be empty".into(),
        ));
    }
    if profile_id.len() > MAX_PROFILE_ID_LEN {
        return Err(ManifestError::InvalidProfile(
            "profile_id exceeds maximum length (64 bytes)".into(),
        ));
    }
    if profile_id
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
        || profile_id.starts_with('.')
        || profile_id.ends_with('.')
        || profile_id.contains("..")
        || profile_id.contains('/')
        || profile_id.contains('\\')
        || profile_id.contains(':')
    {
        return Err(ManifestError::InvalidProfile(format!(
            "unsafe profile_id '{profile_id}'"
        )));
    }
    let Some(&first) = profile_id.as_bytes().first() else {
        return Err(ManifestError::InvalidProfile(
            "profile_id must not be empty".into(),
        ));
    };
    if !first.is_ascii_alphanumeric() || !profile_id.bytes().all(is_safe_identifier_byte) {
        return Err(ManifestError::InvalidProfile(format!(
            "profile_id '{profile_id}' contains disallowed characters"
        )));
    }
    let stem = profile_id.split('.').next().unwrap_or(profile_id);
    if is_windows_reserved_device_name(stem) {
        return Err(ManifestError::InvalidProfile(format!(
            "profile_id '{profile_id}' uses a Windows reserved device name"
        )));
    }
    Ok(())
}

fn validate_gateway_host(gateway_host: &str) -> Result<(), ManifestError> {
    if gateway_host.trim().is_empty() {
        return Err(ManifestError::InvalidProfile(
            "gateway_host must not be empty".into(),
        ));
    }
    if gateway_host.len() > MAX_GATEWAY_HOST_LEN {
        return Err(ManifestError::InvalidProfile(
            "gateway_host exceeds maximum DNS length (253 bytes)".into(),
        ));
    }
    if gateway_host
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ManifestError::InvalidProfile(
            "gateway_host must not contain whitespace or control characters".into(),
        ));
    }
    Ok(())
}

fn validate_channel(channel: &str) -> Result<(), ManifestError> {
    if channel.trim().is_empty() {
        return Err(ManifestError::InvalidManifest(
            "channel must not be empty".into(),
        ));
    }
    if channel.len() > MAX_CHANNEL_LEN {
        return Err(ManifestError::InvalidManifest(
            "channel exceeds maximum length (64 bytes)".into(),
        ));
    }
    let Some(&first) = channel.as_bytes().first() else {
        return Err(ManifestError::InvalidManifest(
            "channel must not be empty".into(),
        ));
    };
    if !first.is_ascii_alphanumeric()
        || channel.ends_with('.')
        || channel.contains("..")
        || !channel.bytes().all(is_safe_identifier_byte)
    {
        return Err(ManifestError::InvalidManifest(format!(
            "invalid channel label '{channel}'"
        )));
    }
    Ok(())
}

fn validate_target_label(field: &str, value: &str) -> Result<(), ManifestError> {
    if value.trim().is_empty() {
        return Err(ManifestError::InvalidManifest(format!(
            "artifact {field} must not be empty"
        )));
    }
    if value.len() > MAX_TARGET_LABEL_LEN {
        return Err(ManifestError::InvalidManifest(format!(
            "artifact {field} exceeds maximum length (64 bytes)"
        )));
    }
    if value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(ManifestError::InvalidManifest(format!(
            "artifact {field} must not contain whitespace or control characters"
        )));
    }
    Ok(())
}

fn validate_artifact_filename(filename: &str) -> Result<(), ManifestError> {
    if filename.is_empty() || filename.len() > MAX_FILENAME_LEN {
        return Err(ManifestError::InvalidManifest(format!(
            "unsafe artifact filename '{filename}'"
        )));
    }
    let unsafe_syntax = filename.starts_with('.')
        || filename.ends_with('.')
        || filename.contains("..")
        || filename.contains('/')
        || filename.contains('\\')
        || filename.contains(':')
        || filename
            .chars()
            .any(|c| c.is_control() || c.is_whitespace());
    if unsafe_syntax {
        return Err(ManifestError::InvalidManifest(format!(
            "unsafe artifact filename '{filename}'"
        )));
    }
    let stem = filename.split('.').next().unwrap_or(filename);
    if is_windows_reserved_device_name(stem) {
        return Err(ManifestError::InvalidManifest(format!(
            "artifact filename '{filename}' uses a Windows reserved device name"
        )));
    }
    Ok(())
}

fn is_valid_sha256_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_android_package_name(package_name: &str) -> Result<(), ManifestError> {
    if package_name.is_empty() || package_name.len() > MAX_ANDROID_PACKAGE_NAME_LEN {
        return Err(ManifestError::InvalidManifest(format!(
            "android package_name '{package_name}' must be 1..={MAX_ANDROID_PACKAGE_NAME_LEN} bytes"
        )));
    }
    if package_name.starts_with('.') || package_name.ends_with('.') || package_name.contains("..") {
        return Err(ManifestError::InvalidManifest(format!(
            "android package_name '{package_name}' must not have leading, trailing, or consecutive dots"
        )));
    }
    let mut segment_count: usize = 0;
    for segment in package_name.split('.') {
        segment_count += 1;
        let Some(&first) = segment.as_bytes().first() else {
            return Err(ManifestError::InvalidManifest(format!(
                "android package_name '{package_name}' contains an empty segment"
            )));
        };
        if !first.is_ascii_alphabetic()
            || !segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(ManifestError::InvalidManifest(format!(
                "android package_name '{package_name}' contains an invalid segment '{segment}'"
            )));
        }
    }
    if segment_count < 2 {
        return Err(ManifestError::InvalidManifest(format!(
            "android package_name '{package_name}' must contain at least 2 dot-separated segments"
        )));
    }
    Ok(())
}

fn is_safe_identifier_byte(b: u8) -> bool {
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

fn parse_verifying_key(key_id: &str, key_hex: &str) -> Result<VerifyingKey, ManifestError> {
    if validate_key_id(key_id).is_err() {
        return Err(ManifestError::InvalidVerifyingKey {
            key_id: key_id.to_string(),
            reason: "invalid key_id format".into(),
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
    let vk = VerifyingKey::from_bytes(&bytes).map_err(|_| ManifestError::InvalidVerifyingKey {
        key_id: key_id.to_string(),
        reason: "invalid Ed25519 curve point".into(),
    })?;
    if vk.is_weak() {
        return Err(ManifestError::InvalidVerifyingKey {
            key_id: key_id.to_string(),
            reason: "weak small-order Ed25519 public key rejected".into(),
        });
    }
    Ok(vk)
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
    use std::io::Cursor;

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
                android: None,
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
        assert!(verify_artifact_reader(entry, Cursor::new(artifact_bytes)).is_ok());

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
    fn channel_pinning_blocks_nightly_to_stable_substitution() {
        let signer = ManifestSigner::generate("rel-key-2026").unwrap();
        let mut pinned = BTreeMap::new();
        pinned.insert(signer.key_id().to_string(), signer.verifying_key_hex());
        let verifier = ManifestVerifier::from_pinned_keys_hex(&pinned).unwrap();

        let now = Utc::now();
        let payload = b"nightly-build-artifact";
        let mut nightly = sample_manifest(now, "1.3.0", payload);
        nightly.channel = "nightly".into();
        let signed_nightly = signer.sign(nightly).unwrap();

        // Verifier expecting "stable" rejects validly signed "nightly" manifest.
        let err = verifier
            .verify_upgrade_for_channel(&signed_nightly, "stable", SemVer::new(1, 2, 0), now)
            .unwrap_err();
        assert_eq!(
            err,
            ManifestError::ChannelMismatch {
                expected: "stable".into(),
                actual: "nightly".into(),
            }
        );

        // Verifier expecting "nightly" accepts it cleanly.
        let ver = verifier
            .verify_upgrade_for_channel(&signed_nightly, "nightly", SemVer::new(1, 2, 0), now)
            .unwrap();
        assert_eq!(ver, SemVer::new(1, 3, 0));
    }

    #[test]
    fn key_id_binding_prevents_cross_key_id_metadata_tampering() {
        let seed = [0x33u8; 32];
        let signer_a = ManifestSigner::from_seed("key-a", seed).unwrap();
        let signer_b = ManifestSigner::from_seed("key-b", seed).unwrap();
        assert_eq!(signer_a.verifying_key_hex(), signer_b.verifying_key_hex());

        let mut pinned = BTreeMap::new();
        pinned.insert("key-a".to_string(), signer_a.verifying_key_hex());
        pinned.insert("key-b".to_string(), signer_b.verifying_key_hex());
        let verifier = ManifestVerifier::from_pinned_keys_hex(&pinned).unwrap();

        let now = Utc::now();
        let signed_a = signer_a
            .sign(sample_manifest(now, "1.2.0", b"payload"))
            .unwrap();
        assert!(verifier
            .verify_upgrade_for_channel(&signed_a, "stable", SemVer::new(1, 1, 0), now)
            .is_ok());

        // Swapping key_id to "key-b" (even with the exact same Ed25519 key!) MUST fail
        // because v2 signing bytes cryptographically bind `key_id`.
        let mut swapped = signed_a;
        swapped.key_id = "key-b".to_string();
        assert!(matches!(
            verifier.verify_upgrade_for_channel(&swapped, "stable", SemVer::new(1, 1, 0), now),
            Err(ManifestError::InvalidSignature(_))
        ));
    }

    #[test]
    fn key_rotation_and_revocation_block_revoked_signers() {
        let key_old = ManifestSigner::generate("rel-key-2025").unwrap();
        let key_new = ManifestSigner::generate("rel-key-2026").unwrap();

        let mut pinned = BTreeMap::new();
        pinned.insert(key_old.key_id().to_string(), key_old.verifying_key_hex());
        let mut verifier = ManifestVerifier::from_pinned_keys_hex(&pinned).unwrap();

        verifier
            .add_pinned_key(key_new.key_id(), &key_new.verifying_key_hex())
            .unwrap();
        assert!(verifier.is_pinned("rel-key-2025"));
        assert!(verifier.is_pinned("rel-key-2026"));
        assert!(!verifier.is_revoked("rel-key-2025"));

        let now = Utc::now();
        let manifest = sample_manifest(now, "1.2.0", b"binary");
        let signed_old = key_old.sign(manifest.clone()).unwrap();
        let signed_new = key_new.sign(manifest).unwrap();

        assert!(verifier.revoke_key("rel-key-2025"));
        assert!(!verifier.revoke_key("rel-key-2025"));
        assert!(verifier.is_revoked("rel-key-2025"));
        assert!(!verifier.is_pinned("rel-key-2025"));

        // Revoked key is rejected with RevokedKeyId.
        let err = verifier
            .verify_upgrade_for_channel(&signed_old, "stable", SemVer::new(1, 1, 0), now)
            .unwrap_err();
        assert_eq!(err, ManifestError::RevokedKeyId("rel-key-2025".into()));

        // Re-adding a revoked key_id is forbidden.
        let readd = verifier.add_pinned_key("rel-key-2025", &key_old.verifying_key_hex());
        assert_eq!(
            readd,
            Err(ManifestError::RevokedKeyId("rel-key-2025".into()))
        );

        // Rotated replacement key verifies cleanly.
        assert_eq!(
            verifier
                .verify_upgrade_for_channel(&signed_new, "stable", SemVer::new(1, 1, 0), now)
                .unwrap(),
            SemVer::new(1, 2, 0)
        );
    }

    #[test]
    fn future_published_at_beyond_skew_is_rejected() {
        let signer = ManifestSigner::generate("rel-key-2026").unwrap();
        let mut pinned = BTreeMap::new();
        pinned.insert(signer.key_id().to_string(), signer.verifying_key_hex());
        let verifier = ManifestVerifier::from_pinned_keys_hex(&pinned).unwrap();

        let now = Utc::now();
        let mut within_skew = sample_manifest(now, "1.2.0", b"bin");
        within_skew.published_at = now + Duration::seconds(120);
        within_skew.expires_at = now + Duration::days(7);
        let signed_within = signer.sign(within_skew).unwrap();
        assert!(verifier
            .verify_upgrade_for_channel(&signed_within, "stable", SemVer::new(1, 1, 0), now)
            .is_ok());

        let mut far_future = sample_manifest(now, "1.2.0", b"bin");
        far_future.published_at = now + Duration::seconds(600);
        far_future.expires_at = now + Duration::days(7);
        let signed_future = signer.sign(far_future).unwrap();
        assert!(matches!(
            verifier.verify_upgrade_for_channel(
                &signed_future,
                "stable",
                SemVer::new(1, 1, 0),
                now
            ),
            Err(ManifestError::ManifestNotYetValid { .. })
        ));

        // Zero skew rejects even +1 second into the future.
        assert!(matches!(
            verifier.verify_upgrade_for_channel_with_skew(
                &signed_within,
                "stable",
                SemVer::new(1, 1, 0),
                now,
                0
            ),
            Err(ManifestError::ManifestNotYetValid { .. })
        ));
    }

    #[test]
    fn strict_ed25519_rejects_weak_keys_and_non_canonical_signatures() {
        // Weak small-order Ed25519 identity point must be rejected at key-parse time.
        let mut identity_point = [0u8; 32];
        identity_point[0] = 1;
        let mut weak_map = BTreeMap::new();
        weak_map.insert("weak-key".to_string(), hex::encode(identity_point));
        assert!(matches!(
            ManifestVerifier::from_pinned_keys_hex(&weak_map),
            Err(ManifestError::InvalidVerifyingKey { .. })
        ));

        // Non-canonical / malleable signature (S >= L, or small-order R) is rejected by verify_strict.
        let signer = ManifestSigner::generate("rel-key-2026").unwrap();
        let mut pinned = BTreeMap::new();
        pinned.insert(signer.key_id().to_string(), signer.verifying_key_hex());
        let verifier = ManifestVerifier::from_pinned_keys_hex(&pinned).unwrap();

        let now = Utc::now();
        let signed = signer.sign(sample_manifest(now, "1.2.0", b"bin")).unwrap();

        // Replace R with identity point and S with 0 (classic small-order forgery vector).
        let mut bad_sig_bytes = [0u8; 64];
        bad_sig_bytes[0] = 1;
        let mut forged = signed.clone();
        forged.signature_b64 = BASE64.encode(bad_sig_bytes);
        assert!(matches!(
            verifier.verify_upgrade_for_channel(&forged, "stable", SemVer::new(1, 1, 0), now),
            Err(ManifestError::InvalidSignature(_))
        ));

        // Flip high bits of S so S >= L (non-canonical scalar).
        let mut non_canonical = BASE64.decode(&signed.signature_b64).unwrap();
        non_canonical[63] |= 0xf0;
        let mut malleable = signed;
        malleable.signature_b64 = BASE64.encode(non_canonical);
        assert!(matches!(
            verifier.verify_upgrade_for_channel(&malleable, "stable", SemVer::new(1, 1, 0), now),
            Err(ManifestError::InvalidSignature(_))
        ));
    }

    #[test]
    fn streaming_artifact_reader_handles_multi_chunk_and_bounded_oversized_streams() {
        // Multi-chunk payload (> 3x STREAM_CHUNK_BYTES) streams without loading full file into RAM.
        let payload: Vec<u8> = (0..(STREAM_CHUNK_BYTES * 3 + 137))
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let entry = ArtifactEntry {
            target_os: "linux".into(),
            target_arch: "x86_64".into(),
            filename: "weir-1.2.0-linux-x86_64.tar.gz".into(),
            sha256_hex: sha256_hex(&payload),
            size_bytes: u64::try_from(payload.len()).unwrap(),
            android: None,
        };

        assert!(verify_artifact_reader(&entry, Cursor::new(&payload)).is_ok());

        // Truncated stream fails with ArtifactSizeMismatch.
        assert!(matches!(
            verify_artifact_reader(&entry, Cursor::new(&payload[..payload.len() - 1])),
            Err(ManifestError::ArtifactSizeMismatch { .. })
        ));

        // Infinite stream fails promptly with ArtifactSizeMismatch instead of reading forever.
        struct InfiniteZeroReader;
        impl Read for InfiniteZeroReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                buf.fill(0);
                Ok(buf.len())
            }
        }
        assert!(matches!(
            verify_artifact_reader(&entry, InfiniteZeroReader),
            Err(ManifestError::ArtifactSizeMismatch { .. })
        ));

        // Same-size flipped byte fails with ArtifactDigestMismatch.
        let mut corrupted = payload;
        corrupted[STREAM_CHUNK_BYTES + 5] ^= 0x01;
        assert!(matches!(
            verify_artifact_reader(&entry, Cursor::new(&corrupted)),
            Err(ManifestError::ArtifactDigestMismatch { .. })
        ));

        // Underlying I/O error surfaces as ManifestError::Io.
        struct FailingReader;
        impl Read for FailingReader {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(ErrorKind::BrokenPipe, "stream broken"))
            }
        }
        assert!(matches!(
            verify_artifact_reader(&entry, FailingReader),
            Err(ManifestError::Io(_))
        ));
    }

    #[test]
    fn rejects_unsafe_filenames_profile_ids_gateway_hosts_and_key_ids() {
        let valid_sha = sha256_hex(b"ok");
        for bad_name in [
            "",
            ".hidden",
            "installer.msi.",
            "../evil.msi",
            "dir/evil.msi",
            "dir\\evil.msi",
            "C:evil.msi",
            "evil.msi:ads",
            "evil name.msi",
            "evil\n.msi",
            "CON",
            "con.msi",
            "PRN.tar.gz",
            "aux",
            "NUL.zip",
            "COM1",
            "com9.bin",
            "LPT1.exe",
            "lpt9",
        ] {
            let entry = ArtifactEntry {
                target_os: "windows".into(),
                target_arch: "x86_64".into(),
                filename: bad_name.into(),
                sha256_hex: valid_sha.clone(),
                size_bytes: 2,
                android: None,
            };
            assert!(
                matches!(entry.validate(), Err(ManifestError::InvalidManifest(_))),
                "filename {bad_name:?} should be rejected"
            );
        }

        let signer = ManifestSigner::generate("rel-key-2026").unwrap();
        let base = sample_profile(&signer);

        for bad_profile_id in [
            "",
            ".hidden",
            "profile.",
            "../escape",
            "C:profile",
            "bad profile",
            "bad\nprofile",
            "CON",
            "nul.v1",
            "COM4.cfg",
            "LPT2",
        ] {
            let mut p = base.clone();
            p.profile_id = bad_profile_id.into();
            assert!(
                matches!(p.validate(), Err(ManifestError::InvalidProfile(_))),
                "profile_id {bad_profile_id:?} should be rejected"
            );
        }

        for bad_host in [
            "",
            "   ",
            "vpn example.com",
            "vpn.example.com\n",
            "vpn.example.com\0",
            &"a".repeat(MAX_GATEWAY_HOST_LEN + 1),
        ] {
            let mut p = base.clone();
            p.gateway_host = bad_host.into();
            assert!(
                matches!(p.validate(), Err(ManifestError::InvalidProfile(_))),
                "gateway_host {bad_host:?} should be rejected"
            );
        }

        for bad_key_id in [
            "",
            "   ",
            ".hidden",
            "key.",
            "key..id",
            "key\nid",
            "key id",
            "../key",
            "key:1",
            &"k".repeat(MAX_KEY_ID_LEN + 1),
        ] {
            assert!(
                ManifestSigner::generate(bad_key_id).is_err(),
                "key_id {bad_key_id:?} should be rejected"
            );
        }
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

    fn sample_android_metadata(cert_sha256: &str) -> AndroidApkMetadata {
        AndroidApkMetadata {
            package_name: "org.trestle.panelagent".into(),
            version_code: 20100,
            min_sdk: 26,
            signing_cert_sha256: cert_sha256.into(),
        }
    }

    fn sample_android_manifest(
        now: DateTime<Utc>,
        version: &str,
        apk_payload: &[u8],
        android: Option<AndroidApkMetadata>,
    ) -> ReleaseManifest {
        ReleaseManifest {
            channel: "stable".into(),
            version: version.into(),
            published_at: now - Duration::minutes(5),
            expires_at: now + Duration::days(7),
            min_compatible_version: Some("2.0.0".into()),
            artifacts: vec![ArtifactEntry {
                target_os: "android".into(),
                target_arch: "arm64-v8a".into(),
                filename: format!("panel-agent-{version}-arm64-v8a.apk"),
                sha256_hex: sha256_hex(apk_payload),
                size_bytes: u64::try_from(apk_payload.len()).unwrap(),
                android,
            }],
        }
    }

    #[test]
    fn android_apk_metadata_validation_and_artifact_invariants() {
        let cert_sha = sha256_hex(b"example-android-release-cert");

        // Valid package names and boundary values.
        for good_pkg in [
            "org.trestle.panelagent",
            "com.example.panel_ops2",
            "a.b",
            &format!("a.{}", "b".repeat(MAX_ANDROID_PACKAGE_NAME_LEN - 2)),
        ] {
            let meta = AndroidApkMetadata {
                package_name: good_pkg.into(),
                version_code: 1,
                min_sdk: MIN_ANDROID_SDK,
                signing_cert_sha256: cert_sha.clone(),
            };
            assert!(meta.validate().is_ok(), "expected valid pkg {good_pkg:?}");
        }

        let max_sdk_meta = AndroidApkMetadata {
            min_sdk: MAX_ANDROID_SDK,
            ..sample_android_metadata(&cert_sha)
        };
        assert!(max_sdk_meta.validate().is_ok());

        // Invalid package names.
        let too_long_pkg = format!("a.{}", "b".repeat(MAX_ANDROID_PACKAGE_NAME_LEN - 1));
        for bad_pkg in [
            "",
            "single",
            ".org.trestle",
            "org.trestle.",
            "org..trestle",
            "org.1panel",
            "org._panel",
            "org.trestle-panel",
            "org.trestle.panel app",
            "org.trestle.panel\n",
            "org.tréstle.panel",
            too_long_pkg.as_str(),
        ] {
            let meta = AndroidApkMetadata {
                package_name: bad_pkg.into(),
                ..sample_android_metadata(&cert_sha)
            };
            assert!(
                matches!(meta.validate(), Err(ManifestError::InvalidManifest(_))),
                "package_name {bad_pkg:?} should be rejected"
            );
        }

        // Invalid version_code (0).
        let zero_vc = AndroidApkMetadata {
            version_code: 0,
            ..sample_android_metadata(&cert_sha)
        };
        assert!(matches!(
            zero_vc.validate(),
            Err(ManifestError::InvalidManifest(_))
        ));

        // Invalid min_sdk outside 21..=64.
        for bad_sdk in [0, 19, 20, 65, 100] {
            let bad = AndroidApkMetadata {
                min_sdk: bad_sdk,
                ..sample_android_metadata(&cert_sha)
            };
            assert!(
                matches!(bad.validate(), Err(ManifestError::InvalidManifest(_))),
                "min_sdk {bad_sdk} should be rejected"
            );
        }

        // Invalid signing_cert_sha256.
        for bad_cert in [
            "",
            &cert_sha.to_ascii_uppercase(),
            &cert_sha[..63],
            &format!("{cert_sha}0"),
            &format!("{}g", &cert_sha[..63]),
            "aa:bb:cc:dd",
        ] {
            let bad = AndroidApkMetadata {
                signing_cert_sha256: bad_cert.into(),
                ..sample_android_metadata(&cert_sha)
            };
            assert!(
                matches!(bad.validate(), Err(ManifestError::InvalidManifest(_))),
                "signing_cert_sha256 {bad_cert:?} should be rejected"
            );
        }

        // ArtifactEntry with Android metadata requires target_os == "android" and `.apk` suffix.
        let payload = b"demo-apk-bytes";
        let wrong_os = ArtifactEntry {
            target_os: "linux".into(),
            target_arch: "arm64-v8a".into(),
            filename: "panel-agent-2.1.0.apk".into(),
            sha256_hex: sha256_hex(payload),
            size_bytes: u64::try_from(payload.len()).unwrap(),
            android: Some(sample_android_metadata(&cert_sha)),
        };
        assert!(matches!(
            wrong_os.validate(),
            Err(ManifestError::InvalidManifest(_))
        ));

        let wrong_ext = ArtifactEntry {
            target_os: "android".into(),
            target_arch: "arm64-v8a".into(),
            filename: "panel-agent-2.1.0.tar.gz".into(),
            sha256_hex: sha256_hex(payload),
            size_bytes: u64::try_from(payload.len()).unwrap(),
            android: Some(sample_android_metadata(&cert_sha)),
        };
        assert!(matches!(
            wrong_ext.validate(),
            Err(ManifestError::InvalidManifest(_))
        ));
    }

    #[test]
    fn artifact_entry_preserves_non_android_json_backward_compatibility() {
        let sha = sha256_hex(b"desktop-binary");
        let legacy_json = format!(
            r#"{{
              "target_os": "linux",
              "target_arch": "x86_64",
              "filename": "weir-1.2.0-linux-x86_64.tar.gz",
              "sha256_hex": "{sha}",
              "size_bytes": 14
            }}"#
        );
        let parsed: ArtifactEntry = serde_json::from_str(&legacy_json).unwrap();
        assert!(parsed.android.is_none());
        assert!(parsed.validate().is_ok());

        // Serializing a non-Android entry must omit the "android" key.
        let serialized = serde_json::to_value(&parsed).unwrap();
        assert!(serialized.get("android").is_none());

        // Android entry round-trips cleanly with nested metadata.
        let cert_sha = sha256_hex(b"example-release-cert");
        let apk_entry = ArtifactEntry {
            target_os: "android".into(),
            target_arch: "arm64-v8a".into(),
            filename: "panel-agent-2.1.0-arm64-v8a.apk".into(),
            sha256_hex: sha,
            size_bytes: 14,
            android: Some(sample_android_metadata(&cert_sha)),
        };
        let apk_json = serde_json::to_string(&apk_entry).unwrap();
        let decoded: ArtifactEntry = serde_json::from_str(&apk_json).unwrap();
        assert_eq!(decoded, apk_entry);
    }

    #[test]
    fn verify_android_upgrade_enforces_happy_path_and_all_six_error_paths() {
        let signer = ManifestSigner::generate("panel-ota-2026").unwrap();
        let mut pinned = BTreeMap::new();
        pinned.insert(signer.key_id().to_string(), signer.verifying_key_hex());
        let verifier = ManifestVerifier::from_pinned_keys_hex(&pinned).unwrap();

        let now = Utc::now();
        let apk_bytes = b"clean-room-signed-android-apk-bytes";
        let cert_sha = sha256_hex(b"example-panel-release-cert-der");
        let meta = sample_android_metadata(&cert_sha);
        let manifest = sample_android_manifest(now, "2.1.0", apk_bytes, Some(meta.clone()));
        let signed = signer.sign(manifest).unwrap();

        let base_ctx = AndroidUpgradeContext {
            expected_channel: "stable".into(),
            target_arch: "arm64-v8a".into(),
            expected_package_name: "org.trestle.panelagent".into(),
            pinned_signing_cert_sha256: cert_sha.clone(),
            current_version: SemVer::new(2, 0, 0),
            current_version_code: 20000,
            device_sdk: 31,
        };

        // Happy path (strict upgrade + streaming APK digest check).
        let verified = verifier
            .verify_android_upgrade(&signed, &base_ctx, now)
            .unwrap();
        assert_eq!(verified.version, SemVer::new(2, 1, 0));
        assert_eq!(verified.android, meta);
        assert!(verify_artifact_reader(&verified.artifact, Cursor::new(apk_bytes)).is_ok());

        // Equal versionCode (same build re-verification) is permitted.
        let mut same_vc_ctx = base_ctx.clone();
        same_vc_ctx.current_version = SemVer::new(2, 1, 0);
        same_vc_ctx.current_version_code = 20100;
        assert!(verifier
            .verify_android_upgrade(&signed, &same_vc_ctx, now)
            .is_ok());

        // 1. AndroidArtifactNotFound (missing target architecture).
        let mut wrong_arch_ctx = base_ctx.clone();
        wrong_arch_ctx.target_arch = "armeabi-v7a".into();
        assert_eq!(
            verifier
                .verify_android_upgrade(&signed, &wrong_arch_ctx, now)
                .unwrap_err(),
            ManifestError::AndroidArtifactNotFound {
                target_arch: "armeabi-v7a".into(),
            }
        );

        // 2. MissingAndroidMetadata (signed android artifact omits `android` block).
        let missing_meta_manifest = sample_android_manifest(now, "2.1.0", apk_bytes, None);
        let signed_missing_meta = signer.sign(missing_meta_manifest).unwrap();
        assert_eq!(
            verifier
                .verify_android_upgrade(&signed_missing_meta, &base_ctx, now)
                .unwrap_err(),
            ManifestError::MissingAndroidMetadata {
                target_os: "android".into(),
                target_arch: "arm64-v8a".into(),
            }
        );

        // 3. AndroidPackageMismatch.
        let mut wrong_pkg_ctx = base_ctx.clone();
        wrong_pkg_ctx.expected_package_name = "com.example.otherpanel".into();
        assert_eq!(
            verifier
                .verify_android_upgrade(&signed, &wrong_pkg_ctx, now)
                .unwrap_err(),
            ManifestError::AndroidPackageMismatch {
                expected: "com.example.otherpanel".into(),
                actual: "org.trestle.panelagent".into(),
            }
        );

        // 4. AndroidVersionCodeDowngrade (even when SemVer advances 2.0.0 -> 2.1.0!).
        let mut vc_downgrade_ctx = base_ctx.clone();
        vc_downgrade_ctx.current_version_code = 20200;
        assert_eq!(
            verifier
                .verify_android_upgrade(&signed, &vc_downgrade_ctx, now)
                .unwrap_err(),
            ManifestError::AndroidVersionCodeDowngrade {
                current: 20200,
                candidate: 20100,
            }
        );

        // 5. AndroidSdkUnsupported (device_sdk < min_sdk).
        let mut old_sdk_ctx = base_ctx.clone();
        old_sdk_ctx.device_sdk = 25;
        assert_eq!(
            verifier
                .verify_android_upgrade(&signed, &old_sdk_ctx, now)
                .unwrap_err(),
            ManifestError::AndroidSdkUnsupported {
                device_sdk: 25,
                required_min_sdk: 26,
            }
        );

        // 6. AndroidSigningCertMismatch.
        let other_cert = sha256_hex(b"example-rogue-signing-cert-der");
        let mut wrong_cert_ctx = base_ctx.clone();
        wrong_cert_ctx.pinned_signing_cert_sha256 = other_cert.clone();
        assert_eq!(
            verifier
                .verify_android_upgrade(&signed, &wrong_cert_ctx, now)
                .unwrap_err(),
            ManifestError::AndroidSigningCertMismatch {
                expected: other_cert,
                actual: cert_sha,
            }
        );

        // Upstream cryptographic tamper check: mutating AndroidApkMetadata invalidates Ed25519 signature.
        let mut tampered_android = signed.clone();
        if let Some(android) = tampered_android.manifest.artifacts[0].android.as_mut() {
            android.version_code = 99999;
        }
        assert!(matches!(
            verifier.verify_android_upgrade(&tampered_android, &base_ctx, now),
            Err(ManifestError::InvalidSignature(_))
        ));

        // Upstream channel pin check is enforced before Android checks.
        let mut beta_ctx = base_ctx;
        beta_ctx.expected_channel = "beta".into();
        assert_eq!(
            verifier
                .verify_android_upgrade(&signed, &beta_ctx, now)
                .unwrap_err(),
            ManifestError::ChannelMismatch {
                expected: "beta".into(),
                actual: "stable".into(),
            }
        );
    }
}
