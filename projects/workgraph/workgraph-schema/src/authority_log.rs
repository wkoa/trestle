//! Cryptographic detached anti-rollback authority log for Workgraph workspaces.
//!
//! This module closes the trust-anchor gap for [`crate::revocation_graph::RevocationGraph`]
//! and [`crate::goal_chain::inspect_chain`] by binding source-lifecycle mutations and
//! owner goal decisions into a single tamper-evident, SHA-256 hash-chained log whose
//! latest head is signed with a domain-separated Ed25519 signature.
//!
//! # Security Model
//!
//! - **Detached trust anchor:** Persist [`SignedAuthorityHead`] in a rollback-resistant
//!   location (or pin it in a separate authority store) independently from the workspace
//!   snapshot. On load, [`AuthorityLog::verify_and_load`] verifies the strict Ed25519
//!   signature (`verify_strict`), validates the pinned [`VerifyingKey`] and derived
//!   [`authority_key_id`], checks sequence contiguity `1..=head.sequence`, and recomputes
//!   every SHA-256 hash link from [`GENESIS_HASH`] to `head.head_hash`.
//! - **Anti-rollback enforcement:** [`AuthorityLog::check_anti_rollback`] fails closed
//!   with [`AuthorityLogError::RollbackDetected`] whenever a candidate workspace snapshot
//!   has a mismatched generation or lags behind the trusted sequence.
//! - **Domain separation & canonical hashing:** Record hashes commit
//!   [`RECORD_HASH_DOMAIN`], length-prefixed fields, nanosecond UTC RFC 3339 timestamps,
//!   and recursively key-sorted canonical payload JSON. Head signatures commit
//!   [`DOMAIN_PREFIX`] and all head fields (including `key_id`, `public_key_hex`, and
//!   `signed_at`) using strict Ed25519 verification with weak-key rejection.
//! - **Non-deserializable verified views:** Neither [`AuthorityLog`] nor
//!   [`LatestGoalDecision`] implements [`serde::Deserialize`]; callers can only obtain
//!   them by constructing an empty log or passing [`AuthorityLog::verify_and_load`].
//!
//! # Quick Example
//!
//! ```
//! use chrono::Utc;
//! use workgraph_schema::authority_log::{
//!     generate_signing_key, AuthorityLog, AuthorityPayload, GoalDecisionKind,
//! };
//! use workgraph_schema::goal_chain::GoalKey;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let signing_key = generate_signing_key();
//! let verifying_key = signing_key.verifying_key();
//! let now = Utc::now();
//!
//! let mut log = AuthorityLog::empty("ws-demo", 1)?;
//! let (_, head) = log.append(
//!     AuthorityPayload::GoalDecision {
//!         key: GoalKey {
//!             scope: "ws-demo".into(),
//!             id: "goal-0".into(),
//!             revision: 1,
//!         },
//!         decision: GoalDecisionKind::Approved,
//!         actor: "owner@example.com".into(),
//!     },
//!     now,
//!     &signing_key,
//! )?;
//!
//! let reloaded = AuthorityLog::verify_and_load(&head, &verifying_key, log.records())?;
//! assert_eq!(reloaded.sequence(), 1);
//! reloaded.check_anti_rollback(1, 1)?;
//! # Ok(())
//! # }
//! ```

use std::collections::BTreeMap;

use chrono::{DateTime, SecondsFormat, Utc};
use ed25519_dalek::{Signature, Signer};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

pub use ed25519_dalek::{SigningKey, VerifyingKey};

use crate::goal_chain::{GoalKey, GoalWatermark};
use crate::revocation_graph::{Change, JournalEntry, JournalHead, RestoreError, RevocationGraph};

/// Domain separation prefix committed into every [`SignedAuthorityHead`] Ed25519 signature.
pub const DOMAIN_PREFIX: &[u8] = b"workgraph-authority-head-v1:";

/// Domain separation prefix committed into every [`AuthorityRecord`] SHA-256 hash.
pub const RECORD_HASH_DOMAIN: &[u8] = b"workgraph-authority-record-v1:";

/// Genesis hash anchor (64 lowercase ASCII `'0'` characters) for an empty log (`sequence == 0`)
/// and as `prev_hash` for sequence `1`.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const MAX_SCOPE_LEN: usize = 128;
const MAX_ACTOR_LEN: usize = 256;
const MAX_CANONICAL_JSON_DEPTH: usize = 64;

/// Generates a fresh Ed25519 [`SigningKey`] using OS cryptographic randomness.
pub fn generate_signing_key() -> SigningKey {
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    SigningKey::from_bytes(&seed)
}

/// Computes the deterministic 16-character lowercase hexadecimal key identifier
/// (first 8 bytes of the SHA-256 digest of the verifying key bytes).
pub fn authority_key_id(verifying_key: &VerifyingKey) -> String {
    let digest = Sha256::digest(verifying_key.as_bytes());
    hex::encode(&digest[..8])
}

/// Encodes an Ed25519 [`VerifyingKey`] as 64 lowercase hexadecimal characters.
pub fn verifying_key_to_hex(verifying_key: &VerifyingKey) -> String {
    hex::encode(verifying_key.as_bytes())
}

/// Decodes a 64-character hexadecimal Ed25519 verifying key and rejects malformed
/// encodings or weak/small-order curve points.
pub fn verifying_key_from_hex(hex_str: &str) -> Result<VerifyingKey, AuthorityLogError> {
    if !is_lowercase_hex_len(hex_str, 64) {
        return Err(AuthorityLogError::InvalidKey);
    }
    let bytes = hex::decode(hex_str).map_err(|_| AuthorityLogError::InvalidKey)?;
    let raw: [u8; 32] = bytes
        .try_into()
        .map_err(|_| AuthorityLogError::InvalidKey)?;
    let key = VerifyingKey::from_bytes(&raw).map_err(|_| AuthorityLogError::InvalidKey)?;
    if key.is_weak() {
        return Err(AuthorityLogError::InvalidKey);
    }
    Ok(key)
}

/// Owner goal decision recorded in the authority log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoalDecisionKind {
    /// Owner approved the exact goal revision.
    Approved,
    /// Owner withdrew approval for the goal revision.
    Withdrawn,
}

/// Authoritative event payload stored inside an [`AuthorityRecord`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuthorityPayload {
    /// Source registration, supersession, or invalidation event for [`RevocationGraph`].
    SourceChange {
        /// Source-lifecycle mutation.
        change: Change,
    },
    /// Owner approval or withdrawal for a versioned [`GoalKey`].
    GoalDecision {
        /// Versioned goal identifier.
        key: GoalKey,
        /// Recorded approval or withdrawal.
        decision: GoalDecisionKind,
        /// Authenticated owner/actor identifier.
        actor: String,
    },
}

/// Single tamper-evident, hash-chained entry in an [`AuthorityLog`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityRecord {
    /// Workspace scope identifier.
    pub scope: String,
    /// Monotonic authority generation (`>= 1`).
    pub generation: u64,
    /// 1-based contiguous sequence number within this generation.
    pub sequence: u64,
    /// UTC timestamp when the record was appended.
    pub recorded_at: DateTime<Utc>,
    /// Previous record's `record_hash`, or [`GENESIS_HASH`] when `sequence == 1`.
    pub prev_hash: String,
    /// Canonical SHA-256 hash committing this record and its chain link.
    pub record_hash: String,
    /// Authoritative payload for this sequence step.
    pub payload: AuthorityPayload,
}

impl AuthorityRecord {
    /// Recomputes this record's deterministic canonical SHA-256 hash.
    pub fn compute_hash(&self) -> Result<String, AuthorityLogError> {
        compute_record_hash(
            &self.scope,
            self.generation,
            self.sequence,
            self.recorded_at,
            &self.prev_hash,
            &self.payload,
        )
    }
}

/// Computes the deterministic canonical SHA-256 hash linking `prev_hash`, `scope`,
/// `generation`, `sequence`, nanosecond UTC RFC 3339 `recorded_at`, and canonical
/// key-sorted JSON of `payload`.
pub fn compute_record_hash(
    scope: &str,
    generation: u64,
    sequence: u64,
    recorded_at: DateTime<Utc>,
    prev_hash: &str,
    payload: &AuthorityPayload,
) -> Result<String, AuthorityLogError> {
    let payload_value = serde_json::to_value(payload)
        .map_err(|err| AuthorityLogError::Serialization(err.to_string()))?;
    let canonical_payload = canonical_json_bytes(&payload_value)?;
    let recorded_rfc3339 = recorded_at.to_rfc3339_opts(SecondsFormat::Nanos, true);

    let mut hasher = Sha256::new();
    hasher.update(RECORD_HASH_DOMAIN);
    hash_len_prefixed(&mut hasher, prev_hash.as_bytes())?;
    hash_len_prefixed(&mut hasher, scope.as_bytes())?;
    hasher.update(generation.to_be_bytes());
    hasher.update(sequence.to_be_bytes());
    hash_len_prefixed(&mut hasher, recorded_rfc3339.as_bytes())?;
    hash_len_prefixed(&mut hasher, &canonical_payload)?;
    Ok(hex::encode(hasher.finalize()))
}

/// Detached Ed25519-signed authority head acting as an independent anti-rollback trust anchor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedAuthorityHead {
    /// Workspace scope identifier bound into the signature.
    pub scope: String,
    /// Authority generation (`>= 1`) bound into the signature.
    pub generation: u64,
    /// Highest committed sequence number (`0` for an empty log).
    pub sequence: u64,
    /// SHA-256 hash of record `sequence`, or [`GENESIS_HASH`] when `sequence == 0`.
    pub head_hash: String,
    /// 16-char lowercase hex key identifier derived via [`authority_key_id`].
    pub key_id: String,
    /// 64-char lowercase hex Ed25519 verifying key bytes.
    pub public_key_hex: String,
    /// 128-char lowercase hex Ed25519 signature over the domain-separated head payload.
    pub signature_hex: String,
    /// UTC timestamp when this head was signed.
    pub signed_at: DateTime<Utc>,
}

impl SignedAuthorityHead {
    /// Signs a detached authority head using `signing_key` with [`DOMAIN_PREFIX`].
    pub fn sign(
        scope: impl Into<String>,
        generation: u64,
        sequence: u64,
        head_hash: impl Into<String>,
        signed_at: DateTime<Utc>,
        signing_key: &SigningKey,
    ) -> Result<Self, AuthorityLogError> {
        let scope = scope.into();
        let head_hash = head_hash.into();
        validate_scope(&scope)?;
        validate_generation(generation)?;
        validate_head_hash(sequence, &head_hash)?;

        let verifying_key = signing_key.verifying_key();
        if verifying_key.is_weak() {
            return Err(AuthorityLogError::InvalidKey);
        }

        let key_id = authority_key_id(&verifying_key);
        let public_key_hex = verifying_key_to_hex(&verifying_key);
        let payload = head_signing_payload(
            &scope,
            generation,
            sequence,
            &head_hash,
            &key_id,
            &public_key_hex,
            signed_at,
        )?;
        let signature = signing_key.sign(&payload);

        Ok(Self {
            scope,
            generation,
            sequence,
            head_hash,
            key_id,
            public_key_hex,
            signature_hex: hex::encode(signature.to_bytes()),
            signed_at,
        })
    }

    /// Strictly verifies this detached head against an independently pinned [`VerifyingKey`].
    ///
    /// Checks that:
    /// 1. `pinned_verifying_key` is not a weak/small-order Ed25519 key.
    /// 2. `scope`, `generation`, and `head_hash` satisfy structural invariants.
    /// 3. `public_key_hex` matches `pinned_verifying_key` and `key_id` matches [`authority_key_id`].
    /// 4. `signature_hex` is a valid 64-byte Ed25519 signature verified via `verify_strict`.
    pub fn verify(&self, pinned_verifying_key: &VerifyingKey) -> Result<(), AuthorityLogError> {
        if pinned_verifying_key.is_weak() {
            return Err(AuthorityLogError::InvalidKey);
        }
        validate_scope(&self.scope)?;
        validate_generation(self.generation)?;
        validate_head_hash(self.sequence, &self.head_hash)?;

        let expected_pk_hex = verifying_key_to_hex(pinned_verifying_key);
        let expected_key_id = authority_key_id(pinned_verifying_key);
        if self.public_key_hex != expected_pk_hex || self.key_id != expected_key_id {
            return Err(AuthorityLogError::InvalidKey);
        }

        if !is_lowercase_hex_len(&self.signature_hex, 128) {
            return Err(AuthorityLogError::InvalidSignature);
        }
        let sig_bytes =
            hex::decode(&self.signature_hex).map_err(|_| AuthorityLogError::InvalidSignature)?;
        let sig_raw: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| AuthorityLogError::InvalidSignature)?;
        let signature = Signature::from_bytes(&sig_raw);

        let payload = head_signing_payload(
            &self.scope,
            self.generation,
            self.sequence,
            &self.head_hash,
            &self.key_id,
            &self.public_key_hex,
            self.signed_at,
        )?;
        pinned_verifying_key
            .verify_strict(&payload, &signature)
            .map_err(|_| AuthorityLogError::InvalidSignature)
    }

    /// Fails closed with [`AuthorityLogError::RollbackDetected`] if a workspace snapshot
    /// reports a mismatched generation or a sequence older than this signed head.
    pub fn check_anti_rollback(
        &self,
        snapshot_generation: u64,
        snapshot_sequence: u64,
    ) -> Result<(), AuthorityLogError> {
        if snapshot_generation != self.generation || snapshot_sequence < self.sequence {
            return Err(AuthorityLogError::RollbackDetected {
                snapshot_generation,
                snapshot_sequence,
                trusted_generation: self.generation,
                trusted_sequence: self.sequence,
            });
        }
        Ok(())
    }
}

/// Errors emitted when constructing, signing, verifying, or projecting an [`AuthorityLog`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AuthorityLogError {
    /// Scope string was empty, had leading/trailing whitespace, control chars, or exceeded 128 bytes.
    #[error("invalid authority log scope")]
    InvalidScope,
    /// Actor identifier in a goal decision was empty, wildcard (`*`), malformed, or exceeded 256 bytes.
    #[error("invalid authority log actor")]
    InvalidActor,
    /// Goal key in a goal decision had an invalid entity ID or zero revision.
    #[error("invalid goal key in authority payload")]
    InvalidGoalKey,
    /// Ed25519 verifying key was malformed, weak, or did not match the pinned key / key ID.
    #[error("invalid or mismatched authority verifying key")]
    InvalidKey,
    /// Ed25519 signature failed strict verification or had an invalid encoding.
    #[error("invalid authority head signature")]
    InvalidSignature,
    /// Hash-chain verification failed at the specified sequence number.
    #[error("authority hash-chain mismatch at sequence {sequence}")]
    HashChainMismatch {
        /// Sequence number where hash linkage or digest verification failed.
        sequence: u64,
    },
    /// Sequence numbering had a gap, truncation, or extra trailing record.
    #[error("authority sequence gap: expected {expected}, actual {actual}")]
    SequenceGap {
        /// Expected sequence number or total count.
        expected: u64,
        /// Actual sequence number or total count observed.
        actual: u64,
    },
    /// Authority generation was zero or disagreed with the signed head.
    #[error("authority generation mismatch: expected {expected}, actual {actual}")]
    GenerationMismatch {
        /// Expected generation (`>= 1`).
        expected: u64,
        /// Observed generation.
        actual: u64,
    },
    /// Record or payload referenced a scope different from the log's scope.
    #[error("authority scope mismatch")]
    ScopeMismatch,
    /// Candidate snapshot lagged behind or forked from the trusted authority watermark.
    #[error(
        "rollback detected: snapshot ({snapshot_generation}, {snapshot_sequence}) < trusted ({trusted_generation}, {trusted_sequence})"
    )]
    RollbackDetected {
        /// Generation claimed by the candidate workspace snapshot.
        snapshot_generation: u64,
        /// Sequence claimed by the candidate workspace snapshot.
        snapshot_sequence: u64,
        /// Trusted authority log generation.
        trusted_generation: u64,
        /// Trusted authority log sequence.
        trusted_sequence: u64,
    },
    /// Advancing the authority sequence counter would overflow `u64::MAX`.
    #[error("authority sequence counter overflow")]
    SequenceOverflow,
    /// Deterministic serialization of a record payload failed.
    #[error("authority serialization error: {0}")]
    Serialization(String),
    /// Projecting source changes into a [`RevocationGraph`] failed validation.
    #[error("revocation graph restore error: {0}")]
    RevocationRestore(#[from] RestoreError),
}

/// Latest verified decision for a [`GoalKey`] projected from an [`AuthorityLog`].
///
/// Deliberately does not implement [`serde::Deserialize`]; decisions must be derived
/// from a verified [`AuthorityLog`], never deserialized from untrusted wire input.
///
/// ```compile_fail
/// use workgraph_schema::authority_log::LatestGoalDecision;
/// let _ = serde_json::from_str::<LatestGoalDecision>("{}");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LatestGoalDecision {
    /// Latest recorded approval or withdrawal decision.
    pub decision: GoalDecisionKind,
    /// Authenticated actor who recorded the decision.
    pub actor: String,
    /// Unified authority log sequence number at which this decision was committed.
    pub sequence: u64,
    /// UTC timestamp recorded on this decision entry.
    pub recorded_at: DateTime<Utc>,
}

/// Verified, tamper-evident, anti-rollback authority log for a single workspace scope.
///
/// Deliberately does not implement [`serde::Deserialize`]; instances can only be obtained
/// via [`AuthorityLog::empty`] or [`AuthorityLog::verify_and_load`].
///
/// ```compile_fail
/// use workgraph_schema::authority_log::AuthorityLog;
/// let _ = serde_json::from_str::<AuthorityLog>("{}");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityLog {
    scope: String,
    generation: u64,
    sequence: u64,
    head_hash: String,
    source_change_count: u64,
    records: Vec<AuthorityRecord>,
}

impl AuthorityLog {
    /// Creates an empty authority log for `scope` at `generation` (`>= 1`).
    pub fn empty(scope: impl Into<String>, generation: u64) -> Result<Self, AuthorityLogError> {
        let scope = scope.into();
        validate_scope(&scope)?;
        validate_generation(generation)?;
        Ok(Self {
            scope,
            generation,
            sequence: 0,
            head_hash: GENESIS_HASH.to_string(),
            source_change_count: 0,
            records: Vec::new(),
        })
    }

    /// Cryptographically verifies a detached [`SignedAuthorityHead`] against
    /// `pinned_verifying_key`, validates every record in `records` across contiguous
    /// sequences `1..=head.sequence`, checks every SHA-256 link from [`GENESIS_HASH`]
    /// to `head.head_hash`, and returns a verified [`AuthorityLog`].
    pub fn verify_and_load(
        head: &SignedAuthorityHead,
        pinned_verifying_key: &VerifyingKey,
        records: &[AuthorityRecord],
    ) -> Result<Self, AuthorityLogError> {
        head.verify(pinned_verifying_key)?;

        if head.sequence == 0 {
            if !records.is_empty() {
                let actual = u64::try_from(records.len()).unwrap_or(u64::MAX);
                return Err(AuthorityLogError::SequenceGap {
                    expected: 0,
                    actual,
                });
            }
            if head.head_hash != GENESIS_HASH {
                return Err(AuthorityLogError::HashChainMismatch { sequence: 0 });
            }
            return Ok(Self {
                scope: head.scope.clone(),
                generation: head.generation,
                sequence: 0,
                head_hash: GENESIS_HASH.to_string(),
                source_change_count: 0,
                records: Vec::new(),
            });
        }

        let mut expected_seq: u64 = 1;
        let mut last_seq: u64 = 0;
        let mut expected_prev_hash: &str = GENESIS_HASH;
        let mut source_change_count: u64 = 0;

        for record in records {
            if expected_seq > head.sequence {
                return Err(AuthorityLogError::SequenceGap {
                    expected: head.sequence,
                    actual: record.sequence,
                });
            }
            if record.scope != head.scope {
                return Err(AuthorityLogError::ScopeMismatch);
            }
            if record.generation != head.generation {
                return Err(AuthorityLogError::GenerationMismatch {
                    expected: head.generation,
                    actual: record.generation,
                });
            }
            if record.sequence != expected_seq {
                return Err(AuthorityLogError::SequenceGap {
                    expected: expected_seq,
                    actual: record.sequence,
                });
            }
            if record.prev_hash != expected_prev_hash {
                return Err(AuthorityLogError::HashChainMismatch {
                    sequence: record.sequence,
                });
            }
            let computed_hash = record.compute_hash()?;
            if record.record_hash != computed_hash {
                return Err(AuthorityLogError::HashChainMismatch {
                    sequence: record.sequence,
                });
            }
            validate_payload(&head.scope, &record.payload)?;

            if matches!(record.payload, AuthorityPayload::SourceChange { .. }) {
                source_change_count = source_change_count
                    .checked_add(1)
                    .ok_or(AuthorityLogError::SequenceOverflow)?;
            }

            expected_prev_hash = record.record_hash.as_str();
            last_seq = expected_seq;
            expected_seq = expected_seq
                .checked_add(1)
                .ok_or(AuthorityLogError::SequenceOverflow)?;
        }

        if last_seq != head.sequence {
            return Err(AuthorityLogError::SequenceGap {
                expected: head.sequence,
                actual: last_seq,
            });
        }
        if expected_prev_hash != head.head_hash {
            return Err(AuthorityLogError::HashChainMismatch {
                sequence: head.sequence,
            });
        }

        Ok(Self {
            scope: head.scope.clone(),
            generation: head.generation,
            sequence: head.sequence,
            head_hash: head.head_hash.clone(),
            source_change_count,
            records: records.to_vec(),
        })
    }

    /// Validates `payload`, computes the next hash-chained [`AuthorityRecord`], signs
    /// a new detached [`SignedAuthorityHead`], and advances internal state atomically
    /// only if all validation and signing steps succeed.
    pub fn append(
        &mut self,
        payload: AuthorityPayload,
        recorded_at: DateTime<Utc>,
        signing_key: &SigningKey,
    ) -> Result<(AuthorityRecord, SignedAuthorityHead), AuthorityLogError> {
        validate_payload(&self.scope, &payload)?;

        let next_seq = self
            .sequence
            .checked_add(1)
            .ok_or(AuthorityLogError::SequenceOverflow)?;
        let is_source_change = matches!(payload, AuthorityPayload::SourceChange { .. });
        let next_source_count = if is_source_change {
            self.source_change_count
                .checked_add(1)
                .ok_or(AuthorityLogError::SequenceOverflow)?
        } else {
            self.source_change_count
        };

        let prev_hash = self.head_hash.clone();
        let record_hash = compute_record_hash(
            &self.scope,
            self.generation,
            next_seq,
            recorded_at,
            &prev_hash,
            &payload,
        )?;
        let head = SignedAuthorityHead::sign(
            self.scope.clone(),
            self.generation,
            next_seq,
            record_hash.clone(),
            recorded_at,
            signing_key,
        )?;

        let record = AuthorityRecord {
            scope: self.scope.clone(),
            generation: self.generation,
            sequence: next_seq,
            recorded_at,
            prev_hash,
            record_hash: record_hash.clone(),
            payload,
        };

        self.sequence = next_seq;
        self.head_hash = record_hash;
        self.source_change_count = next_source_count;
        self.records.push(record.clone());

        Ok((record, head))
    }

    /// Signs a detached [`SignedAuthorityHead`] for this log's current state.
    pub fn sign_head(
        &self,
        signed_at: DateTime<Utc>,
        signing_key: &SigningKey,
    ) -> Result<SignedAuthorityHead, AuthorityLogError> {
        SignedAuthorityHead::sign(
            self.scope.clone(),
            self.generation,
            self.sequence,
            self.head_hash.clone(),
            signed_at,
            signing_key,
        )
    }

    /// Enforces anti-rollback against a candidate workspace snapshot's `(generation, sequence)`.
    ///
    /// Fails closed with [`AuthorityLogError::RollbackDetected`] whenever
    /// `snapshot_generation != self.generation || snapshot_sequence < self.sequence`.
    pub fn check_anti_rollback(
        &self,
        snapshot_generation: u64,
        snapshot_sequence: u64,
    ) -> Result<(), AuthorityLogError> {
        if snapshot_generation != self.generation || snapshot_sequence < self.sequence {
            return Err(AuthorityLogError::RollbackDetected {
                snapshot_generation,
                snapshot_sequence,
                trusted_generation: self.generation,
                trusted_sequence: self.sequence,
            });
        }
        Ok(())
    }

    /// Returns the projected [`JournalHead`] matching [`Self::build_revocation_graph`].
    ///
    /// Because an [`AuthorityLog`] interleaves [`AuthorityPayload::SourceChange`] and
    /// [`AuthorityPayload::GoalDecision`] entries while [`RevocationGraph::restore`]
    /// requires a dense `1..=k` source journal, `sequence` equals the exact count `k` of
    /// `SourceChange` entries in this log (whereas [`Self::sequence`] and
    /// [`Self::goal_watermark`] reflect the unified authority log sequence).
    pub fn journal_head(&self) -> JournalHead {
        JournalHead {
            scope: self.scope.clone(),
            generation: self.generation,
            sequence: self.source_change_count,
        }
    }

    /// Projects all [`AuthorityPayload::SourceChange`] entries into a dense contiguous
    /// source journal (`1..=k`) and builds a verified [`RevocationGraph`] against
    /// [`Self::journal_head`].
    pub fn build_revocation_graph(&self) -> Result<RevocationGraph, AuthorityLogError> {
        let cap = usize::try_from(self.source_change_count).unwrap_or(0);
        let mut entries = Vec::with_capacity(cap);
        let mut next_source_seq: u64 = 1;

        for record in &self.records {
            if let AuthorityPayload::SourceChange { change } = &record.payload {
                entries.push(JournalEntry {
                    generation: self.generation,
                    sequence: next_source_seq,
                    action: change.clone(),
                });
                next_source_seq = next_source_seq
                    .checked_add(1)
                    .ok_or(AuthorityLogError::SequenceOverflow)?;
            }
        }

        let head = self.journal_head();
        RevocationGraph::restore(&head, Some(&entries), |_| true)
            .map_err(AuthorityLogError::RevocationRestore)
    }

    /// Produces an authoritative [`GoalWatermark`] bound to this log's generation and
    /// unified sequence for use with [`crate::goal_chain::inspect_chain`].
    ///
    /// [`GoalWatermark`] is deliberately non-deserializable so callers cannot forge watermarks
    /// from wire JSON:
    ///
    /// ```compile_fail
    /// use workgraph_schema::goal_chain::GoalWatermark;
    /// let _ = serde_json::from_str::<GoalWatermark>("{}");
    /// ```
    pub fn goal_watermark(&self) -> Result<GoalWatermark, AuthorityLogError> {
        validate_scope(&self.scope)?;
        validate_generation(self.generation)?;
        Ok(GoalWatermark {
            generation: self.generation.to_string(),
            sequence: self.sequence,
        })
    }

    /// Projects the latest [`GoalDecisionKind`] per [`GoalKey`] across the entire verified log.
    ///
    /// Later decisions (for example, [`GoalDecisionKind::Withdrawn`]) overwrite earlier
    /// approvals for the same [`GoalKey`], ensuring stale positive approvals are never replayed.
    pub fn latest_goal_decisions(&self) -> BTreeMap<GoalKey, LatestGoalDecision> {
        let mut latest = BTreeMap::new();
        for record in &self.records {
            if let AuthorityPayload::GoalDecision {
                key,
                decision,
                actor,
            } = &record.payload
            {
                latest.insert(
                    key.clone(),
                    LatestGoalDecision {
                        decision: *decision,
                        actor: actor.clone(),
                        sequence: record.sequence,
                        recorded_at: record.recorded_at,
                    },
                );
            }
        }
        latest
    }

    /// Returns this log's workspace scope.
    pub fn scope(&self) -> &str {
        &self.scope
    }

    /// Returns this log's authority generation (`>= 1`).
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns this log's unified sequence height (`0` when empty).
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Returns the SHA-256 hash of the latest record (or [`GENESIS_HASH`] when empty).
    pub fn head_hash(&self) -> &str {
        &self.head_hash
    }

    /// Returns a read-only slice of all verified records in ascending sequence order.
    pub fn records(&self) -> &[AuthorityRecord] {
        &self.records
    }
}

fn validate_scope(scope: &str) -> Result<(), AuthorityLogError> {
    if scope.is_empty()
        || scope.len() > MAX_SCOPE_LEN
        || scope.trim() != scope
        || scope.chars().any(char::is_control)
    {
        return Err(AuthorityLogError::InvalidScope);
    }
    Ok(())
}

fn validate_actor(actor: &str) -> Result<(), AuthorityLogError> {
    if actor.is_empty()
        || actor.len() > MAX_ACTOR_LEN
        || actor.trim() != actor
        || actor.chars().any(char::is_control)
        || actor == "*"
    {
        return Err(AuthorityLogError::InvalidActor);
    }
    Ok(())
}

fn validate_generation(generation: u64) -> Result<(), AuthorityLogError> {
    if generation == 0 {
        return Err(AuthorityLogError::GenerationMismatch {
            expected: 1,
            actual: 0,
        });
    }
    Ok(())
}

fn validate_head_hash(sequence: u64, head_hash: &str) -> Result<(), AuthorityLogError> {
    if !is_lowercase_hex_len(head_hash, 64) {
        return Err(AuthorityLogError::HashChainMismatch { sequence });
    }
    if sequence == 0 && head_hash != GENESIS_HASH {
        return Err(AuthorityLogError::HashChainMismatch { sequence: 0 });
    }
    Ok(())
}

fn validate_payload(
    expected_scope: &str,
    payload: &AuthorityPayload,
) -> Result<(), AuthorityLogError> {
    match payload {
        AuthorityPayload::SourceChange { change } => match change {
            Change::Register {
                reference,
                derives_from,
                replaces,
            } => {
                if reference.scope != expected_scope
                    || derives_from.iter().any(|r| r.scope != expected_scope)
                    || replaces.as_ref().is_some_and(|r| r.scope != expected_scope)
                {
                    return Err(AuthorityLogError::ScopeMismatch);
                }
                Ok(())
            }
            Change::Invalidate { reference, .. } => {
                if reference.scope != expected_scope {
                    return Err(AuthorityLogError::ScopeMismatch);
                }
                Ok(())
            }
        },
        AuthorityPayload::GoalDecision { key, actor, .. } => {
            if key.scope != expected_scope {
                return Err(AuthorityLogError::ScopeMismatch);
            }
            if !key.valid() {
                return Err(AuthorityLogError::InvalidGoalKey);
            }
            validate_actor(actor)?;
            Ok(())
        }
    }
}

fn is_lowercase_hex_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn hash_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) -> Result<(), AuthorityLogError> {
    let len = u32::try_from(bytes.len()).map_err(|_| {
        AuthorityLogError::Serialization("hashed field exceeds u32 byte length".into())
    })?;
    hasher.update(len.to_be_bytes());
    hasher.update(bytes);
    Ok(())
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) -> Result<(), AuthorityLogError> {
    let len = u32::try_from(bytes.len()).map_err(|_| {
        AuthorityLogError::Serialization("signed field exceeds u32 byte length".into())
    })?;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
    Ok(())
}

fn head_signing_payload(
    scope: &str,
    generation: u64,
    sequence: u64,
    head_hash: &str,
    key_id: &str,
    public_key_hex: &str,
    signed_at: DateTime<Utc>,
) -> Result<Vec<u8>, AuthorityLogError> {
    let signed_rfc3339 = signed_at.to_rfc3339_opts(SecondsFormat::Nanos, true);
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(DOMAIN_PREFIX);
    push_len_prefixed(&mut buf, scope.as_bytes())?;
    buf.extend_from_slice(&generation.to_be_bytes());
    buf.extend_from_slice(&sequence.to_be_bytes());
    push_len_prefixed(&mut buf, head_hash.as_bytes())?;
    push_len_prefixed(&mut buf, key_id.as_bytes())?;
    push_len_prefixed(&mut buf, public_key_hex.as_bytes())?;
    push_len_prefixed(&mut buf, signed_rfc3339.as_bytes())?;
    Ok(buf)
}

fn canonical_json_bytes(value: &Value) -> Result<Vec<u8>, AuthorityLogError> {
    let mut out = Vec::new();
    write_canonical_json(value, &mut out, 0)?;
    Ok(out)
}

fn write_canonical_json(
    value: &Value,
    out: &mut Vec<u8>,
    depth: usize,
) -> Result<(), AuthorityLogError> {
    if depth > MAX_CANONICAL_JSON_DEPTH {
        return Err(AuthorityLogError::Serialization(format!(
            "JSON nesting depth exceeds maximum of {MAX_CANONICAL_JSON_DEPTH}"
        )));
    }

    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            serde_json::to_writer(&mut *out, value)
                .map_err(|err| AuthorityLogError::Serialization(err.to_string()))?;
        }
        Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out, depth + 1)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.as_bytes().cmp(b.as_bytes()));
            out.push(b'{');
            for (idx, (key, val)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                serde_json::to_writer(&mut *out, key)
                    .map_err(|err| AuthorityLogError::Serialization(err.to_string()))?;
                out.push(b':');
                write_canonical_json(val, out, depth + 1)?;
            }
            out.push(b'}');
        }
    }

    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use chrono::Duration;

    use super::*;
    use crate::goal_chain::{
        inspect_chain, ApprovalValidity, BlockReason, ChainReport, ConfirmationActor,
        ConfirmationChannel, CurrentGoal, DefinitionOrigin, GoalBoundary, GoalChainHost,
        GoalCriterion, GoalDecision, GoalEffect, GoalLevel, GoalRecordState, GoalSpec, HostLookup,
        Observed, OwnerGoalDecision, OwnerGoalHead,
    };
    use crate::provenance::{ScopedReference, Visible};
    use crate::revocation_graph::{Invalidated, SourceState};
    use crate::{EntityKind, EntityRef};

    const TEST_SCOPE: &str = "ws-alpha";
    const TEST_OWNER: &str = "owner@example.com";

    fn base_time() -> DateTime<Utc> {
        DateTime::from_timestamp(1_760_000_000, 123_456_789).unwrap()
    }

    fn scoped_ref(kind: EntityKind, id: &str, rev: u64) -> ScopedReference {
        ScopedReference {
            entity: EntityRef::new(kind, id).unwrap(),
            scope: TEST_SCOPE.into(),
            revision: rev,
            deleted: false,
        }
    }

    fn goal_key(id: &str, revision: u64) -> GoalKey {
        GoalKey {
            scope: TEST_SCOPE.into(),
            id: id.into(),
            revision,
        }
    }

    #[test]
    fn empty_log_head_signing_verification_and_validation() {
        assert_eq!(
            AuthorityLog::empty("", 1),
            Err(AuthorityLogError::InvalidScope)
        );
        assert_eq!(
            AuthorityLog::empty(" ws-alpha ", 1),
            Err(AuthorityLogError::InvalidScope)
        );
        assert_eq!(
            AuthorityLog::empty("ws\nalpha", 1),
            Err(AuthorityLogError::InvalidScope)
        );
        assert_eq!(
            AuthorityLog::empty(TEST_SCOPE, 0),
            Err(AuthorityLogError::GenerationMismatch {
                expected: 1,
                actual: 0,
            })
        );

        let sk = generate_signing_key();
        let vk = sk.verifying_key();
        assert_eq!(authority_key_id(&vk).len(), 16);
        assert_eq!(verifying_key_from_hex(&verifying_key_to_hex(&vk)), Ok(vk));
        assert_eq!(
            verifying_key_from_hex(&"00".repeat(32)),
            Err(AuthorityLogError::InvalidKey)
        );

        let log = AuthorityLog::empty(TEST_SCOPE, 2).unwrap();
        assert_eq!(log.scope(), TEST_SCOPE);
        assert_eq!(log.generation(), 2);
        assert_eq!(log.sequence(), 0);
        assert_eq!(log.head_hash(), GENESIS_HASH);
        assert!(log.records().is_empty());

        let head = log.sign_head(base_time(), &sk).unwrap();
        assert_eq!(head.key_id, authority_key_id(&vk));
        assert_eq!(head.public_key_hex, verifying_key_to_hex(&vk));
        head.verify(&vk).unwrap();

        let reloaded = AuthorityLog::verify_and_load(&head, &vk, &[]).unwrap();
        assert_eq!(reloaded, log);
        assert_eq!(
            reloaded.journal_head(),
            JournalHead {
                scope: TEST_SCOPE.into(),
                generation: 2,
                sequence: 0,
            }
        );
        assert!(reloaded.build_revocation_graph().is_ok());
        assert_eq!(
            reloaded.goal_watermark().unwrap(),
            GoalWatermark {
                generation: "2".into(),
                sequence: 0,
            }
        );
        assert!(reloaded.latest_goal_decisions().is_empty());
    }

    #[test]
    fn mixed_source_and_goal_records_roundtrip_over_json() {
        let sk = generate_signing_key();
        let vk = sk.verifying_key();
        let t0 = base_time();

        let src_a = scoped_ref(EntityKind::Artifact, "src-a", 1);
        let src_b = scoped_ref(EntityKind::Artifact, "src-b", 1);
        let g0 = goal_key("goal-0", 1);

        let mut log = AuthorityLog::empty(TEST_SCOPE, 1).unwrap();
        let (r1, _h1) = log
            .append(
                AuthorityPayload::SourceChange {
                    change: Change::Register {
                        reference: src_a.clone(),
                        derives_from: vec![],
                        replaces: None,
                    },
                },
                t0,
                &sk,
            )
            .unwrap();
        let (r2, _h2) = log
            .append(
                AuthorityPayload::GoalDecision {
                    key: g0.clone(),
                    decision: GoalDecisionKind::Approved,
                    actor: TEST_OWNER.into(),
                },
                t0 + Duration::seconds(5),
                &sk,
            )
            .unwrap();
        let (r3, head) = log
            .append(
                AuthorityPayload::SourceChange {
                    change: Change::Register {
                        reference: src_b.clone(),
                        derives_from: vec![src_a.clone()],
                        replaces: None,
                    },
                },
                t0 + Duration::seconds(10),
                &sk,
            )
            .unwrap();

        assert_eq!(r1.prev_hash, GENESIS_HASH);
        assert_eq!(r2.prev_hash, r1.record_hash);
        assert_eq!(r3.prev_hash, r2.record_hash);
        assert_eq!(head.head_hash, r3.record_hash);
        assert_eq!(head.sequence, 3);
        assert_eq!(log.sequence(), 3);
        assert_eq!(log.journal_head().sequence, 2);

        // Full JSON round-trip of detached head and records.
        let head_json = serde_json::to_string(&head).unwrap();
        let records_json = serde_json::to_string(log.records()).unwrap();
        let decoded_head: SignedAuthorityHead = serde_json::from_str(&head_json).unwrap();
        let decoded_records: Vec<AuthorityRecord> = serde_json::from_str(&records_json).unwrap();

        let reloaded = AuthorityLog::verify_and_load(&decoded_head, &vk, &decoded_records).unwrap();
        assert_eq!(reloaded, log);
        assert_eq!(
            reloaded.latest_goal_decisions().get(&g0),
            Some(&LatestGoalDecision {
                decision: GoalDecisionKind::Approved,
                actor: TEST_OWNER.into(),
                sequence: 2,
                recorded_at: t0 + Duration::seconds(5),
            })
        );
    }

    #[test]
    fn append_validation_is_atomic_on_failure() {
        let sk = generate_signing_key();
        let t0 = base_time();
        let mut log = AuthorityLog::empty(TEST_SCOPE, 1).unwrap();

        let foreign_ref = ScopedReference {
            scope: "ws-other".into(),
            ..scoped_ref(EntityKind::Artifact, "a", 1)
        };
        assert_eq!(
            log.append(
                AuthorityPayload::SourceChange {
                    change: Change::Register {
                        reference: foreign_ref,
                        derives_from: vec![],
                        replaces: None,
                    },
                },
                t0,
                &sk,
            ),
            Err(AuthorityLogError::ScopeMismatch)
        );
        assert_eq!(
            log.append(
                AuthorityPayload::GoalDecision {
                    key: goal_key("g0", 1),
                    decision: GoalDecisionKind::Approved,
                    actor: "*".into(),
                },
                t0,
                &sk,
            ),
            Err(AuthorityLogError::InvalidActor)
        );
        assert_eq!(
            log.append(
                AuthorityPayload::GoalDecision {
                    key: goal_key("g0", 0),
                    decision: GoalDecisionKind::Approved,
                    actor: TEST_OWNER.into(),
                },
                t0,
                &sk,
            ),
            Err(AuthorityLogError::InvalidGoalKey)
        );

        // Failed appends must never mutate sequence, head_hash, or records.
        assert_eq!(log.sequence(), 0);
        assert_eq!(log.head_hash(), GENESIS_HASH);
        assert!(log.records().is_empty());
    }

    #[test]
    fn tamper_detection_covers_payload_chain_gaps_truncation_key_and_signature() {
        let sk = generate_signing_key();
        let vk = sk.verifying_key();
        let other_sk = generate_signing_key();
        let other_vk = other_sk.verifying_key();
        let t0 = base_time();

        let mut log = AuthorityLog::empty(TEST_SCOPE, 3).unwrap();
        let (_, _) = log
            .append(
                AuthorityPayload::GoalDecision {
                    key: goal_key("goal-0", 1),
                    decision: GoalDecisionKind::Approved,
                    actor: TEST_OWNER.into(),
                },
                t0,
                &sk,
            )
            .unwrap();
        let (_, _) = log
            .append(
                AuthorityPayload::GoalDecision {
                    key: goal_key("goal-1", 1),
                    decision: GoalDecisionKind::Approved,
                    actor: TEST_OWNER.into(),
                },
                t0 + Duration::seconds(1),
                &sk,
            )
            .unwrap();
        let (_, head) = log
            .append(
                AuthorityPayload::GoalDecision {
                    key: goal_key("goal-2", 1),
                    decision: GoalDecisionKind::Approved,
                    actor: TEST_OWNER.into(),
                },
                t0 + Duration::seconds(2),
                &sk,
            )
            .unwrap();

        let records = log.records().to_vec();

        // 1. Modified payload detected via hash chain mismatch.
        let mut bad_payload = records.clone();
        bad_payload[1].payload = AuthorityPayload::GoalDecision {
            key: goal_key("goal-1", 1),
            decision: GoalDecisionKind::Withdrawn,
            actor: TEST_OWNER.into(),
        };
        assert_eq!(
            AuthorityLog::verify_and_load(&head, &vk, &bad_payload),
            Err(AuthorityLogError::HashChainMismatch { sequence: 2 })
        );

        // 2. Broken prev_hash detected.
        let mut bad_prev = records.clone();
        bad_prev[2].prev_hash = "f".repeat(64);
        assert_eq!(
            AuthorityLog::verify_and_load(&head, &vk, &bad_prev),
            Err(AuthorityLogError::HashChainMismatch { sequence: 3 })
        );

        // 3. Sequence gap detected.
        let mut gap = vec![records[0].clone(), records[2].clone()];
        assert_eq!(
            AuthorityLog::verify_and_load(&head, &vk, &gap),
            Err(AuthorityLogError::SequenceGap {
                expected: 2,
                actual: 3,
            })
        );
        gap[1].sequence = 2;
        assert_eq!(
            AuthorityLog::verify_and_load(&head, &vk, &gap),
            Err(AuthorityLogError::HashChainMismatch { sequence: 2 })
        );

        // 4. Truncated log detected.
        assert_eq!(
            AuthorityLog::verify_and_load(&head, &vk, &records[..2]),
            Err(AuthorityLogError::SequenceGap {
                expected: 3,
                actual: 2,
            })
        );

        // 5. Wrong verifying key rejected.
        assert_eq!(
            AuthorityLog::verify_and_load(&head, &other_vk, &records),
            Err(AuthorityLogError::InvalidKey)
        );

        // 6. Altered signature rejected.
        let mut bad_sig = head.clone();
        let replacement = if bad_sig.signature_hex.starts_with('a') {
            'b'
        } else {
            'a'
        };
        bad_sig
            .signature_hex
            .replace_range(0..1, &replacement.to_string());
        assert_eq!(
            AuthorityLog::verify_and_load(&bad_sig, &vk, &records),
            Err(AuthorityLogError::InvalidSignature)
        );

        // 7. Mismatched key_id on head rejected even if public_key_hex matches.
        let mut bad_key_id = head.clone();
        bad_key_id.key_id = "0".repeat(16);
        assert_eq!(bad_key_id.verify(&vk), Err(AuthorityLogError::InvalidKey));

        // 8. Altered signed_at invalidates signature.
        let mut bad_signed_at = head.clone();
        bad_signed_at.signed_at = head.signed_at + Duration::seconds(1);
        assert_eq!(
            bad_signed_at.verify(&vk),
            Err(AuthorityLogError::InvalidSignature)
        );

        // 9. Generation mismatch inside record rejected.
        let mut bad_gen = records.clone();
        bad_gen[1].generation = 99;
        assert_eq!(
            AuthorityLog::verify_and_load(&head, &vk, &bad_gen),
            Err(AuthorityLogError::GenerationMismatch {
                expected: 3,
                actual: 99,
            })
        );

        // 10. Swapping key metadata on the head to match pinned key while keeping old signature fails.
        let mut swapped_meta = head.clone();
        swapped_meta.public_key_hex = verifying_key_to_hex(&other_vk);
        swapped_meta.key_id = authority_key_id(&other_vk);
        assert_eq!(
            AuthorityLog::verify_and_load(&swapped_meta, &other_vk, &records),
            Err(AuthorityLogError::InvalidSignature)
        );

        // 11. Uppercase hex in signature or head_hash is rejected.
        let mut upper_sig = head.clone();
        upper_sig.signature_hex = upper_sig.signature_hex.to_uppercase();
        assert_eq!(
            upper_sig.verify(&vk),
            Err(AuthorityLogError::InvalidSignature)
        );

        let mut upper_hash = head.clone();
        upper_hash.head_hash = "A".repeat(64);
        assert_eq!(
            upper_hash.verify(&vk),
            Err(AuthorityLogError::HashChainMismatch { sequence: 3 })
        );

        // 12. Extra trailing records, empty records against non-zero head, and non-empty records
        // against zero head are all rejected as SequenceGap.
        assert_eq!(
            AuthorityLog::verify_and_load(&head, &vk, &[]),
            Err(AuthorityLogError::SequenceGap {
                expected: 3,
                actual: 0,
            })
        );
        let empty_head = AuthorityLog::empty(TEST_SCOPE, 3)
            .unwrap()
            .sign_head(t0, &sk)
            .unwrap();
        assert_eq!(
            AuthorityLog::verify_and_load(&empty_head, &vk, &records[..1]),
            Err(AuthorityLogError::SequenceGap {
                expected: 0,
                actual: 1,
            })
        );
        let head_at_2 = SignedAuthorityHead::sign(
            TEST_SCOPE,
            3,
            2,
            records[1].record_hash.clone(),
            t0 + Duration::seconds(1),
            &sk,
        )
        .unwrap();
        assert_eq!(
            AuthorityLog::verify_and_load(&head_at_2, &vk, &records),
            Err(AuthorityLogError::SequenceGap {
                expected: 2,
                actual: 3,
            })
        );
    }

    #[test]
    fn canonical_json_unknown_fields_and_revocation_restore_errors() {
        let sk = generate_signing_key();
        let t0 = base_time();

        // Canonical JSON sorts nested keys identically regardless of insertion order.
        let a = serde_json::json!({ "z": 1, "a": { "d": true, "b": [2, 1] } });
        let b = serde_json::json!({ "a": { "b": [2, 1], "d": true }, "z": 1 });
        assert_eq!(
            canonical_json_bytes(&a).unwrap(),
            canonical_json_bytes(&b).unwrap()
        );

        // Excessive nesting depth fails closed.
        let mut deep = serde_json::json!(1);
        for _ in 0..=MAX_CANONICAL_JSON_DEPTH {
            deep = serde_json::json!([deep]);
        }
        assert!(matches!(
            canonical_json_bytes(&deep),
            Err(AuthorityLogError::Serialization(_))
        ));

        // SignedAuthorityHead::sign rejects non-genesis hash at sequence 0.
        assert_eq!(
            SignedAuthorityHead::sign(TEST_SCOPE, 1, 0, "a".repeat(64), t0, &sk),
            Err(AuthorityLogError::HashChainMismatch { sequence: 0 })
        );

        // Unknown JSON fields are rejected by deny_unknown_fields.
        let mut log = AuthorityLog::empty(TEST_SCOPE, 1).unwrap();
        let (rec, head) = log
            .append(
                AuthorityPayload::SourceChange {
                    change: Change::Invalidate {
                        reference: scoped_ref(EntityKind::Artifact, "unregistered", 1),
                        reason: Invalidated::Withdrawn,
                    },
                },
                t0,
                &sk,
            )
            .unwrap();
        let mut head_val = serde_json::to_value(&head).unwrap();
        head_val["extra"] = serde_json::json!("disallowed");
        assert!(serde_json::from_value::<SignedAuthorityHead>(head_val).is_err());

        let mut rec_val = serde_json::to_value(&rec).unwrap();
        rec_val["extra"] = serde_json::json!("disallowed");
        assert!(serde_json::from_value::<AuthorityRecord>(rec_val).is_err());

        // Invalidating an unregistered source fails RevocationGraph restoration cleanly.
        assert_eq!(
            log.build_revocation_graph().err(),
            Some(AuthorityLogError::RevocationRestore(
                RestoreError::Reference
            ))
        );
    }

    #[test]
    fn anti_rollback_rejects_stale_sequence_and_wrong_generation() {
        let sk = generate_signing_key();
        let t0 = base_time();
        let mut log = AuthorityLog::empty(TEST_SCOPE, 4).unwrap();
        let (_, _) = log
            .append(
                AuthorityPayload::GoalDecision {
                    key: goal_key("goal-0", 1),
                    decision: GoalDecisionKind::Approved,
                    actor: TEST_OWNER.into(),
                },
                t0,
                &sk,
            )
            .unwrap();
        let (_, head) = log
            .append(
                AuthorityPayload::GoalDecision {
                    key: goal_key("goal-1", 1),
                    decision: GoalDecisionKind::Approved,
                    actor: TEST_OWNER.into(),
                },
                t0 + Duration::seconds(1),
                &sk,
            )
            .unwrap();

        assert_eq!(log.check_anti_rollback(4, 2), Ok(()));
        assert_eq!(log.check_anti_rollback(4, 3), Ok(()));
        assert_eq!(head.check_anti_rollback(4, 2), Ok(()));

        assert_eq!(
            log.check_anti_rollback(4, 1),
            Err(AuthorityLogError::RollbackDetected {
                snapshot_generation: 4,
                snapshot_sequence: 1,
                trusted_generation: 4,
                trusted_sequence: 2,
            })
        );
        assert_eq!(
            log.check_anti_rollback(3, 99),
            Err(AuthorityLogError::RollbackDetected {
                snapshot_generation: 3,
                snapshot_sequence: 99,
                trusted_generation: 4,
                trusted_sequence: 2,
            })
        );
        assert_eq!(
            head.check_anti_rollback(5, 2),
            Err(AuthorityLogError::RollbackDetected {
                snapshot_generation: 5,
                snapshot_sequence: 2,
                trusted_generation: 4,
                trusted_sequence: 2,
            })
        );
    }

    #[test]
    fn build_revocation_graph_propagates_withdrawal_across_interleaved_log() {
        let sk = generate_signing_key();
        let vk = sk.verifying_key();
        let t0 = base_time();

        let src_root = scoped_ref(EntityKind::Document, "root-spec", 1);
        let derived = scoped_ref(EntityKind::Artifact, "derived-brief", 1);
        let independent = scoped_ref(EntityKind::Note, "unrelated-note", 1);

        let mut log = AuthorityLog::empty(TEST_SCOPE, 1).unwrap();
        log.append(
            AuthorityPayload::SourceChange {
                change: Change::Register {
                    reference: src_root.clone(),
                    derives_from: vec![],
                    replaces: None,
                },
            },
            t0,
            &sk,
        )
        .unwrap();
        // Interleave a GoalDecision between SourceChange records to prove dense 1..=k projection.
        log.append(
            AuthorityPayload::GoalDecision {
                key: goal_key("goal-0", 1),
                decision: GoalDecisionKind::Approved,
                actor: TEST_OWNER.into(),
            },
            t0 + Duration::seconds(1),
            &sk,
        )
        .unwrap();
        log.append(
            AuthorityPayload::SourceChange {
                change: Change::Register {
                    reference: derived.clone(),
                    derives_from: vec![src_root.clone()],
                    replaces: None,
                },
            },
            t0 + Duration::seconds(2),
            &sk,
        )
        .unwrap();
        let (_, head_before) = log
            .append(
                AuthorityPayload::SourceChange {
                    change: Change::Register {
                        reference: independent.clone(),
                        derives_from: vec![],
                        replaces: None,
                    },
                },
                t0 + Duration::seconds(3),
                &sk,
            )
            .unwrap();

        let verified_before =
            AuthorityLog::verify_and_load(&head_before, &vk, log.records()).unwrap();
        let graph_before = verified_before.build_revocation_graph().unwrap();
        let jhead_before = verified_before.journal_head();
        assert_eq!(jhead_before.sequence, 3);
        assert_eq!(
            graph_before
                .audit(&jhead_before, &derived, |_| true)
                .map(|a| a.state),
            Some(SourceState::Current)
        );
        assert!(graph_before
            .resolve_current(
                &jhead_before,
                &derived,
                |_| true,
                |_| Some(Visible {
                    origin: derived.clone(),
                    value: "derived-ok",
                }),
            )
            .is_some());

        // Withdraw root source; derived artifact must become DependencyUnavailable,
        // while independent note stays Current.
        let (_, head_after) = log
            .append(
                AuthorityPayload::SourceChange {
                    change: Change::Invalidate {
                        reference: src_root.clone(),
                        reason: Invalidated::Withdrawn,
                    },
                },
                t0 + Duration::seconds(4),
                &sk,
            )
            .unwrap();

        let verified_after =
            AuthorityLog::verify_and_load(&head_after, &vk, log.records()).unwrap();
        let graph_after = verified_after.build_revocation_graph().unwrap();
        let jhead_after = verified_after.journal_head();
        assert_eq!(jhead_after.sequence, 4);

        // Stale pre-withdrawal graph fails closed against the new journal head.
        assert!(graph_before
            .audit(&jhead_after, &derived, |_| true)
            .is_none());

        assert_eq!(
            graph_after
                .audit(&jhead_after, &src_root, |_| true)
                .map(|a| a.state),
            Some(SourceState::Invalidated {
                reason: Invalidated::Withdrawn,
                sequence: 4,
            })
        );
        assert_eq!(
            graph_after
                .audit(&jhead_after, &derived, |_| true)
                .map(|a| a.state),
            Some(SourceState::DependencyUnavailable)
        );
        assert!(graph_after
            .resolve_current(
                &jhead_after,
                &derived,
                |_| true,
                |_| Some(Visible {
                    origin: derived.clone(),
                    value: "must-not-resolve",
                }),
            )
            .is_none());
        assert_eq!(
            graph_after
                .audit(&jhead_after, &independent, |_| true)
                .map(|a| a.state),
            Some(SourceState::Current)
        );
    }

    struct AuthorityBackedGoalHost {
        head: OwnerGoalHead,
        goals: BTreeMap<String, CurrentGoal>,
        decisions: BTreeMap<GoalKey, OwnerGoalDecision>,
        revocation: RevocationGraph,
        journal_head: JournalHead,
        data_refs: BTreeMap<EntityRef, ScopedReference>,
    }

    impl AuthorityBackedGoalHost {
        fn build(
            log: &AuthorityLog,
            as_of: DateTime<Utc>,
            specs: &[GoalSpec],
            published_sequences: &[u64],
            data_refs: &[ScopedReference],
        ) -> Self {
            let watermark = log.goal_watermark().unwrap();
            let head = OwnerGoalHead {
                scope: log.scope().to_string(),
                owner: TEST_OWNER.into(),
                watermark,
                as_of,
            };

            let latest = log.latest_goal_decisions();
            let mut goals = BTreeMap::new();
            let mut decisions = BTreeMap::new();
            let mut ancestors = Vec::new();

            for (idx, spec) in specs.iter().enumerate() {
                goals.insert(
                    spec.key.id.clone(),
                    CurrentGoal {
                        spec: spec.clone(),
                        state: GoalRecordState::Current,
                        origin: if idx < 3 {
                            DefinitionOrigin::OwnerDefined {
                                principal: TEST_OWNER.into(),
                            }
                        } else {
                            DefinitionOrigin::AgentProposal
                        },
                        published_sequence: published_sequences[idx],
                    },
                );

                if let Some(entry) = latest.get(&spec.key) {
                    let mapped_decision = match entry.decision {
                        GoalDecisionKind::Approved => {
                            GoalDecision::Approved(ApprovalValidity::UntilWithdrawn)
                        }
                        GoalDecisionKind::Withdrawn => GoalDecision::Withdrawn,
                    };
                    decisions.insert(
                        spec.key.clone(),
                        OwnerGoalDecision {
                            event: scoped_ref(
                                EntityKind::Approval,
                                &format!("auth-event-{}", entry.sequence),
                                1,
                            ),
                            event_sequence: entry.sequence,
                            confirmed_at: entry.recorded_at,
                            actor: ConfirmationActor::AuthenticatedDirectHuman {
                                principal: entry.actor.clone(),
                            },
                            channel: ConfirmationChannel::GoalReviewL2,
                            decision: mapped_decision,
                            frozen_spec: spec.clone(),
                            frozen_ancestors: ancestors.clone(),
                        },
                    );
                }

                ancestors.push(spec.key.clone());
            }

            let revocation = log.build_revocation_graph().unwrap();
            let journal_head = log.journal_head();
            let data_map = data_refs
                .iter()
                .map(|r| (r.entity.clone(), r.clone()))
                .collect();

            Self {
                head,
                goals,
                decisions,
                revocation,
                journal_head,
                data_refs: data_map,
            }
        }
    }

    impl GoalChainHost for AuthorityBackedGoalHost {
        fn head(&self) -> Option<OwnerGoalHead> {
            Some(self.head.clone())
        }

        fn current_goal(&self, head: &OwnerGoalHead, id: &str) -> HostLookup<CurrentGoal> {
            match self.goals.get(id) {
                Some(goal) => HostLookup::Found(Observed {
                    watermark: head.watermark.clone(),
                    value: goal.clone(),
                }),
                None => HostLookup::Absent,
            }
        }

        fn latest_decision(
            &self,
            head: &OwnerGoalHead,
            key: &GoalKey,
        ) -> HostLookup<OwnerGoalDecision> {
            match self.decisions.get(key) {
                Some(decision) => HostLookup::Found(Observed {
                    watermark: head.watermark.clone(),
                    value: decision.clone(),
                }),
                None => HostLookup::Absent,
            }
        }

        fn current_visible_data(
            &self,
            head: &OwnerGoalHead,
            entity: &EntityRef,
        ) -> HostLookup<ScopedReference> {
            let Some(reference) = self.data_refs.get(entity) else {
                return HostLookup::Absent;
            };
            match self
                .revocation
                .audit(&self.journal_head, reference, |_| true)
            {
                Some(audit) if audit.state == SourceState::Current => HostLookup::Found(Observed {
                    watermark: head.watermark.clone(),
                    value: audit.reference,
                }),
                _ => HostLookup::Absent,
            }
        }
    }

    #[test]
    fn goal_watermark_and_latest_decisions_drive_full_g0_to_g5_chain_and_ancestor_withdrawal() {
        let sk = generate_signing_key();
        let vk = sk.verifying_key();
        let t0 = base_time();

        let data_a = scoped_ref(EntityKind::Note, "brief-a", 1);
        let data_b = scoped_ref(EntityKind::Document, "spec-b", 2);

        let mut log = AuthorityLog::empty(TEST_SCOPE, 1).unwrap();
        // Register both data refs in the authority log first (sequences 1..=2).
        log.append(
            AuthorityPayload::SourceChange {
                change: Change::Register {
                    reference: data_a.clone(),
                    derives_from: vec![],
                    replaces: None,
                },
            },
            t0,
            &sk,
        )
        .unwrap();
        log.append(
            AuthorityPayload::SourceChange {
                change: Change::Register {
                    reference: data_b.clone(),
                    derives_from: vec![data_a.clone()],
                    replaces: None,
                },
            },
            t0 + Duration::seconds(1),
            &sk,
        )
        .unwrap();

        let levels = [
            GoalLevel::G0,
            GoalLevel::G1,
            GoalLevel::G2,
            GoalLevel::G3,
            GoalLevel::G4,
            GoalLevel::G5,
        ];
        let mut specs = Vec::with_capacity(6);
        let mut published_sequences = Vec::with_capacity(6);
        let mut parent: Option<GoalKey> = None;

        for (idx, level) in levels.iter().copied().enumerate() {
            let key = goal_key(&format!("goal-g{idx}"), 1);
            let spec = GoalSpec {
                key: key.clone(),
                level,
                parent: parent.clone(),
                purpose: format!("Verified workspace objective at level G{idx}"),
                beneficiaries: if idx == 0 {
                    BTreeSet::from([TEST_OWNER.into(), "team@example.com".into()])
                } else {
                    BTreeSet::from([TEST_OWNER.into()])
                },
                criteria: vec![GoalCriterion {
                    id: format!("crit-g{idx}"),
                    statement: format!("Deterministic check for G{idx}"),
                }],
                boundary: Some(GoalBoundary {
                    effects: if idx == 0 {
                        BTreeSet::from([
                            GoalEffect::InternalRead,
                            GoalEffect::OfflineDraft,
                            GoalEffect::DeterministicCheck,
                        ])
                    } else {
                        BTreeSet::from([GoalEffect::InternalRead, GoalEffect::OfflineDraft])
                    },
                    data_refs: if idx == 0 {
                        vec![data_a.clone(), data_b.clone()]
                    } else {
                        vec![data_b.clone()]
                    },
                    max_starts: u64::try_from(6 - idx).unwrap(),
                    human_plan_minutes: Some(15),
                    cost_owner: TEST_OWNER.into(),
                }),
            };
            let (rec, _) = log
                .append(
                    AuthorityPayload::GoalDecision {
                        key: key.clone(),
                        decision: GoalDecisionKind::Approved,
                        actor: TEST_OWNER.into(),
                    },
                    t0 + Duration::seconds(10 + i64::try_from(idx).unwrap()),
                    &sk,
                )
                .unwrap();
            published_sequences.push(rec.sequence);
            specs.push(spec);
            parent = Some(key);
        }

        let head_approved = log.sign_head(t0 + Duration::seconds(30), &sk).unwrap();
        let verified_log =
            AuthorityLog::verify_and_load(&head_approved, &vk, log.records()).unwrap();
        let leaf_key = specs[5].key.clone();

        // Complete G0 -> G1 -> G2 -> G3 -> G4 -> G5 chain reviews cleanly.
        let host = AuthorityBackedGoalHost::build(
            &verified_log,
            t0 + Duration::seconds(60),
            &specs,
            &published_sequences,
            &[data_a.clone(), data_b.clone()],
        );
        let report = inspect_chain(Some(&leaf_key), &host);
        assert_eq!(
            report,
            ChainReport::ReviewedReadOnly {
                path: specs.clone()
            }
        );
        assert!(!report.execution_authorization_issued());

        // Withdraw ancestor G2 -> evaluating descendant leaf G5 MUST fail closed.
        let (_, head_withdrawn) = log
            .append(
                AuthorityPayload::GoalDecision {
                    key: specs[2].key.clone(),
                    decision: GoalDecisionKind::Withdrawn,
                    actor: TEST_OWNER.into(),
                },
                t0 + Duration::seconds(40),
                &sk,
            )
            .unwrap();
        let verified_after_withdrawal =
            AuthorityLog::verify_and_load(&head_withdrawn, &vk, log.records()).unwrap();
        let host_after_withdrawal = AuthorityBackedGoalHost::build(
            &verified_after_withdrawal,
            t0 + Duration::seconds(60),
            &specs,
            &published_sequences,
            &[data_a.clone(), data_b.clone()],
        );
        assert_eq!(
            inspect_chain(Some(&leaf_key), &host_after_withdrawal),
            ChainReport::Blocked {
                reason: BlockReason::RejectedOrWithdrawnDecision,
            }
        );

        // Separately verify that withdrawing underlying source data (data_a) propagates
        // through RevocationGraph to invalidate data_b and block the goal chain too.
        let mut source_revoked_log = verified_log;
        let (_, head_source_revoked) = source_revoked_log
            .append(
                AuthorityPayload::SourceChange {
                    change: Change::Invalidate {
                        reference: data_a.clone(),
                        reason: Invalidated::Withdrawn,
                    },
                },
                t0 + Duration::seconds(45),
                &sk,
            )
            .unwrap();
        let verified_source_revoked =
            AuthorityLog::verify_and_load(&head_source_revoked, &vk, source_revoked_log.records())
                .unwrap();
        let host_source_revoked = AuthorityBackedGoalHost::build(
            &verified_source_revoked,
            t0 + Duration::seconds(60),
            &specs,
            &published_sequences,
            &[data_a, data_b],
        );
        assert_eq!(
            inspect_chain(Some(&leaf_key), &host_source_revoked),
            ChainReport::Blocked {
                reason: BlockReason::UnavailableData,
            }
        );
    }
}
