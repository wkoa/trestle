//! Cordon Tauri Bridge: pure-Rust Tauri 2 IPC DTOs and server-side HITL consent
//! state over [`cordon_core`], keeping Ed25519 signing keys and authoritative
//! action parameters strictly inside Rust.
//!
//! # Security Properties
//!
//! - **Zero WebView key exposure**: Ed25519 signing material stays exclusively inside Rust.
//! - **No TOCTOU scope bypass**: [`TauriCordonBridge::resolve_consent`] takes the caller's
//!   *current* [`ExecutionContext`], verifies `current_ctx.principal.id` matches the stored
//!   request, and re-executes against [`ActionRegistry`] using `current_ctx` (never stale
//!   cached scopes).
//! - **Startup key pinning**: Construction verifies that the signer's public key is pinned in
//!   `registry.verifier()` so mismatched keys fail immediately at startup.
//! - **Bounded pending storage & principal isolation**: Enforces global and per-principal
//!   pending consent caps (`256` / `32` by default) and isolates listing/cancellation/clearing
//!   per principal.
//!
//! # Quick Example
//!
//! ```
//! use std::collections::BTreeSet;
//! use std::sync::Arc;
//!
//! use async_trait::async_trait;
//! use cordon_core::{
//!     ActionDescriptor, ActionHandler, ActionRegistry, AuditLog, ConsentAuthority,
//!     ExecutionContext, Principal, RiskTier,
//! };
//! use cordon_tauri_bridge::{ConsentDecisionRequest, InvokeOutcome, TauriCordonBridge};
//! use serde_json::{json, Value};
//!
//! struct RouteRepair;
//!
//! #[async_trait]
//! impl ActionHandler for RouteRepair {
//!     fn descriptor(&self) -> ActionDescriptor {
//!         ActionDescriptor {
//!             name: "net.repair".into(),
//!             description: "Apply split-tunnel route repair".into(),
//!             risk_tier: RiskTier::L2HumanConsent,
//!             required_scopes: vec!["net:write".into()],
//!             input_schema: json!({ "type": "object" }),
//!         }
//!     }
//!
//!     async fn execute(&self, _ctx: &ExecutionContext, params: Value) -> Result<Value, String> {
//!         Ok(json!({ "repaired": params["target"] }))
//!     }
//! }
//!
//! # tokio::runtime::Runtime::new().unwrap().block_on(async {
//! let consent = Arc::new(ConsentAuthority::generate());
//! let audit = Arc::new(AuditLog::new());
//! let mut registry = ActionRegistry::new(Arc::clone(&consent), Arc::clone(&audit));
//! registry.register(Arc::new(RouteRepair)).unwrap();
//!
//! let bridge = TauriCordonBridge::try_new(Arc::new(registry), consent).unwrap();
//! let ctx = ExecutionContext {
//!     principal: Principal {
//!         id: "alice@example.com".into(),
//!         scopes: BTreeSet::from(["net:write".into()]),
//!         device_fingerprint: None,
//!     },
//!     agent: None,
//! };
//!
//! let outcome = bridge
//!     .invoke(&ctx, "net.repair".into(), json!({ "target": "198.51.100.10" }))
//!     .await
//!     .unwrap();
//! let InvokeOutcome::ConsentRequired { prompt } = outcome else {
//!     return;
//! };
//!
//! let executed = bridge
//!     .resolve_consent(
//!         &ctx,
//!         ConsentDecisionRequest {
//!             request_id: prompt.request_id,
//!             approved: true,
//!         },
//!     )
//!     .await
//!     .unwrap()
//!     .unwrap();
//! assert_eq!(executed.output["repaired"], json!("198.51.100.10"));
//! assert!(bridge.verify_audit_chain().unwrap());
//! # });
//! ```

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use chrono::{DateTime, Duration, Utc};
use cordon_core::{
    ActionDescriptor, ActionRegistry, ActionRequest, ActionResponse, AuditEntry, AuditEvent,
    AuditOutcome, ConsentAuthority, ConsentSigner, ConsentTicket, CordonError, ExecutionContext,
    RiskTier,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;

/// Default lifetime (in seconds) for a pending HITL consent prompt.
pub const DEFAULT_CONSENT_TTL_SECS: i64 = 120;

/// Minimum allowed lifetime (in seconds) for a pending HITL consent prompt.
pub const MIN_CONSENT_TTL_SECS: i64 = 1;

/// Maximum allowed lifetime (in seconds) for a pending HITL consent prompt (1 hour).
pub const MAX_CONSENT_TTL_SECS: i64 = 3_600;

/// Default maximum total pending consent prompts retained simultaneously across all principals.
pub const DEFAULT_MAX_PENDING_TOTAL: usize = 256;

/// Default maximum pending consent prompts retained simultaneously for a single principal.
pub const DEFAULT_MAX_PENDING_PER_PRINCIPAL: usize = 32;

/// Tauri event name emitted when an action suspends awaiting human consent.
pub const CONSENT_REQUESTED_EVENT: &str = "cordon://consent-requested";

const INTERNAL_TICKET_TTL_SECS: i64 = 30;

/// Frontend-facing HITL consent prompt describing a pending `L2HumanConsent` action.
///
/// The authoritative action name and JSON parameters remain inside Rust so a WebView
/// cannot tamper with arguments between prompt and approval.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingConsent {
    /// Unique identifier for this pending consent prompt.
    pub request_id: Uuid,
    /// Action name awaiting human approval.
    pub action: String,
    /// Human-readable description of the action.
    pub summary: String,
    /// Read-only preview of the parameters stored inside Rust.
    pub params_preview: Value,
    /// Hex-encoded SHA-256 canonical digest of the stored parameters.
    pub params_digest: String,
    /// Principal identifier that originated the request and must approve it.
    pub principal_id: String,
    /// Optional delegated agent identifier that initiated the request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    /// UTC timestamp when the prompt was created.
    pub created_at: DateTime<Utc>,
    /// UTC timestamp when the prompt expires.
    pub expires_at: DateTime<Utc>,
}

/// Tagged IPC outcome returned after invoking an action through [`TauriCordonBridge`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum InvokeOutcome {
    /// Action executed immediately and appended an entry to the audit chain.
    #[serde(rename_all = "camelCase")]
    Completed {
        /// Handler output payload.
        output: Value,
        /// Sequence number in the audit hash chain.
        audit_seq: u64,
        /// SHA-256 hash of the audit entry.
        audit_hash: String,
    },
    /// Action requires explicit human consent before Rust will sign and run it.
    #[serde(rename_all = "camelCase")]
    ConsentRequired {
        /// Prompt metadata for display in the desktop approval dialog.
        prompt: PendingConsent,
    },
}

/// User approval or rejection payload sent from the WebView to resolve a pending consent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsentDecisionRequest {
    /// Identifier of the pending consent prompt being resolved.
    pub request_id: Uuid,
    /// `true` to mint a single-use Ed25519 ticket and execute; `false` to reject and audit denial.
    pub approved: bool,
}

/// Errors returned by [`TauriCordonBridge`].
#[derive(Debug, Error)]
pub enum BridgeError {
    /// No pending consent prompt exists for the supplied `request_id`.
    #[error("pending consent request not found: {0}")]
    ConsentNotFound(Uuid),
    /// The pending consent prompt expired before resolution.
    #[error("pending consent request expired: {0}")]
    ConsentExpired(Uuid),
    /// The resolving principal does not match the requesting principal.
    #[error("approver '{actual}' does not match requesting principal '{expected}'")]
    ApproverMismatch {
        /// Principal who originally requested the action.
        expected: String,
        /// Principal who attempted to resolve or cancel the request.
        actual: String,
    },
    /// Pending consent capacity limit (global or per-principal) was reached.
    #[error("pending consent capacity exceeded: {0}")]
    PendingCapacityExceeded(String),
    /// Supplied consent TTL was outside `1s..=3600s`.
    #[error("invalid consent TTL: {0}")]
    InvalidTtl(String),
    /// The signer's public key is not pinned in the registry's `ConsentVerifier`.
    #[error("signing key '{key_id}' is not registered with the registry verifier")]
    UntrustedSignerKey {
        /// Key identifier reported by the signer.
        key_id: String,
    },
    /// Error propagated from `cordon-core`.
    #[error(transparent)]
    Cordon(#[from] CordonError),
    /// Internal bridge synchronization error.
    #[error("internal bridge error: {0}")]
    Internal(String),
}

impl Serialize for BridgeError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

enum ConsentIssuer {
    Authority(Arc<ConsentAuthority>),
    Signer(Arc<ConsentSigner>),
}

impl fmt::Debug for ConsentIssuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Authority(a) => fmt::Debug::fmt(a, f),
            Self::Signer(s) => fmt::Debug::fmt(s, f),
        }
    }
}

impl ConsentIssuer {
    fn key_id(&self) -> &str {
        match self {
            Self::Authority(a) => a.key_id(),
            Self::Signer(s) => s.key_id(),
        }
    }

    fn verifying_key(&self) -> cordon_core::VerifyingKey {
        match self {
            Self::Authority(a) => a.verifying_key(),
            Self::Signer(s) => s.verifying_key(),
        }
    }

    fn issue_for_agent(
        &self,
        action: &str,
        params: &Value,
        principal_id: &str,
        agent_id: Option<String>,
        ttl: Duration,
    ) -> Result<ConsentTicket, CordonError> {
        match self {
            Self::Authority(a) => a.issue_for_agent(action, params, principal_id, agent_id, ttl),
            Self::Signer(s) => s.issue_for_agent(action, params, principal_id, agent_id, ttl),
        }
    }
}

struct StoredPending {
    prompt: PendingConsent,
    principal_id: String,
    action: String,
    params: Value,
}

/// Pure-Rust bridge wiring [`ActionRegistry`] and a pinned consent signer into a Tauri 2 app.
///
/// Ed25519 signing keys stay strictly inside Rust. When an `L2HumanConsent` action is
/// invoked, the bridge stores the authoritative `(principal_id, action, params)` server-side
/// and returns a [`PendingConsent`] preview to the WebView. Approval validates the caller's
/// *current* [`ExecutionContext`], mints a fresh single-use [`ConsentTicket`] inside Rust,
/// and executes through [`ActionRegistry`] using current scopes (preventing TOCTOU scope bypass).
pub struct TauriCordonBridge {
    registry: Arc<ActionRegistry>,
    issuer: ConsentIssuer,
    consent_ttl: Duration,
    max_pending_total: usize,
    max_pending_per_principal: usize,
    pending: Mutex<HashMap<Uuid, StoredPending>>,
}

impl fmt::Debug for TauriCordonBridge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pending_count = self.pending.lock().map(|g| g.len()).ok();
        f.debug_struct("TauriCordonBridge")
            .field("registry", &self.registry)
            .field("issuer", &self.issuer)
            .field("consent_ttl", &self.consent_ttl)
            .field("max_pending_total", &self.max_pending_total)
            .field("max_pending_per_principal", &self.max_pending_per_principal)
            .field("pending_count", &pending_count)
            .finish()
    }
}

impl TauriCordonBridge {
    /// Creates a bridge using [`DEFAULT_CONSENT_TTL_SECS`] and verifies at startup that
    /// `consent`'s verifying key is pinned in `registry.verifier()`.
    pub fn try_new(
        registry: Arc<ActionRegistry>,
        consent: Arc<ConsentAuthority>,
    ) -> Result<Self, BridgeError> {
        Self::try_with_ttl(
            registry,
            consent,
            Duration::seconds(DEFAULT_CONSENT_TTL_SECS),
        )
    }

    /// Creates a bridge with a validated TTL (`1s..=3600s`) and startup key-pinning check.
    pub fn try_with_ttl(
        registry: Arc<ActionRegistry>,
        consent: Arc<ConsentAuthority>,
        consent_ttl: Duration,
    ) -> Result<Self, BridgeError> {
        Self::build(registry, ConsentIssuer::Authority(consent), consent_ttl)
    }

    /// Creates a privilege-separated bridge using a standalone [`ConsentSigner`], verifying
    /// TTL bounds (`1s..=3600s`) and startup key pinning against `registry.verifier()`.
    pub fn try_with_signer(
        registry: Arc<ActionRegistry>,
        signer: Arc<ConsentSigner>,
        consent_ttl: Duration,
    ) -> Result<Self, BridgeError> {
        Self::build(registry, ConsentIssuer::Signer(signer), consent_ttl)
    }

    fn build(
        registry: Arc<ActionRegistry>,
        issuer: ConsentIssuer,
        consent_ttl: Duration,
    ) -> Result<Self, BridgeError> {
        validate_bridge_ttl(consent_ttl)?;
        let key_id = issuer.key_id();
        let vk = issuer.verifying_key();
        if !registry.verifier().has_key(key_id, &vk)? {
            return Err(BridgeError::UntrustedSignerKey {
                key_id: key_id.to_string(),
            });
        }
        Ok(Self {
            registry,
            issuer,
            consent_ttl,
            max_pending_total: DEFAULT_MAX_PENDING_TOTAL,
            max_pending_per_principal: DEFAULT_MAX_PENDING_PER_PRINCIPAL,
            pending: Mutex::new(HashMap::new()),
        })
    }

    /// Overrides the global and per-principal pending consent capacity bounds.
    ///
    /// Both limits must be at least `1` and `max_pending_per_principal <= max_pending_total`.
    pub fn with_pending_limits(
        mut self,
        max_pending_total: usize,
        max_pending_per_principal: usize,
    ) -> Result<Self, BridgeError> {
        if max_pending_total == 0 || max_pending_per_principal == 0 {
            return Err(BridgeError::PendingCapacityExceeded(
                "pending capacity limits must be at least 1".into(),
            ));
        }
        if max_pending_per_principal > max_pending_total {
            return Err(BridgeError::PendingCapacityExceeded(
                "per-principal limit cannot exceed global pending limit".into(),
            ));
        }
        self.max_pending_total = max_pending_total;
        self.max_pending_per_principal = max_pending_per_principal;
        Ok(self)
    }

    /// Lists all registered actions sorted deterministically by name.
    pub fn list_actions(&self) -> Vec<ActionDescriptor> {
        self.registry.list()
    }

    /// Lists only non-`L3Forbidden` actions authorized for `ctx`, sorted deterministically by name.
    pub fn list_actions_for(&self, ctx: &ExecutionContext) -> Vec<ActionDescriptor> {
        self.registry.list_authorized(ctx)
    }

    /// Returns all currently active pending consent prompts across all principals after pruning expired entries.
    pub fn pending_consents(&self) -> Result<Vec<PendingConsent>, BridgeError> {
        let mut guard = self.lock_pending()?;
        let now = Utc::now();
        guard.retain(|_, e| now <= e.prompt.expires_at);
        let mut prompts: Vec<_> = guard.values().map(|e| e.prompt.clone()).collect();
        prompts.sort_by_key(|p| (p.created_at, p.request_id));
        Ok(prompts)
    }

    /// Returns only the currently active pending consent prompts belonging to `principal_id`.
    pub fn pending_consents_for(
        &self,
        principal_id: &str,
    ) -> Result<Vec<PendingConsent>, BridgeError> {
        let mut guard = self.lock_pending()?;
        let now = Utc::now();
        guard.retain(|_, e| now <= e.prompt.expires_at);
        let mut prompts: Vec<_> = guard
            .values()
            .filter(|e| e.principal_id == principal_id)
            .map(|e| e.prompt.clone())
            .collect();
        prompts.sort_by_key(|p| (p.created_at, p.request_id));
        Ok(prompts)
    }

    /// Cancels a pending consent prompt owned by `principal_id` (for example, if UI event
    /// delivery fails or the user dismisses the dialog).
    ///
    /// Returns `Ok(true)` if removed, `Ok(false)` if not found, or
    /// [`BridgeError::ApproverMismatch`] (audited) if another principal owns the prompt.
    pub fn cancel_consent(
        &self,
        principal_id: &str,
        request_id: Uuid,
    ) -> Result<bool, BridgeError> {
        let outcome = {
            let mut guard = self.lock_pending()?;
            match guard.get(&request_id) {
                None => CancelLookup::NotFound,
                Some(entry) if entry.principal_id != principal_id => CancelLookup::Mismatch {
                    expected: entry.principal_id.clone(),
                    action: entry.action.clone(),
                    params_digest: entry.prompt.params_digest.clone(),
                },
                Some(_) => match guard.remove(&request_id) {
                    Some(removed) => CancelLookup::Removed(removed),
                    None => CancelLookup::NotFound,
                },
            }
        };

        match outcome {
            CancelLookup::NotFound => Ok(false),
            CancelLookup::Mismatch {
                expected,
                action,
                params_digest,
            } => {
                self.registry.audit_log().append(AuditEvent {
                    principal_id: principal_id.to_string(),
                    agent_id: None,
                    action,
                    risk_tier: Some(RiskTier::L2HumanConsent),
                    params_digest,
                    consent_nonce: None,
                    outcome: AuditOutcome::Denied {
                        reason: format!(
                            "approver mismatch on cancel: expected '{expected}', got '{principal_id}'"
                        ),
                    },
                })?;
                Err(BridgeError::ApproverMismatch {
                    expected,
                    actual: principal_id.to_string(),
                })
            }
            CancelLookup::Removed(removed) => {
                self.registry.audit_log().append(AuditEvent {
                    principal_id: removed.principal_id,
                    agent_id: removed.prompt.agent_id,
                    action: removed.action,
                    risk_tier: Some(RiskTier::L2HumanConsent),
                    params_digest: removed.prompt.params_digest,
                    consent_nonce: None,
                    outcome: AuditOutcome::Denied {
                        reason: "pending consent cancelled".into(),
                    },
                })?;
                Ok(true)
            }
        }
    }

    /// Removes all pending consent prompts belonging to `principal_id` (for example, on
    /// logout or session switch), returning the number of entries cleared.
    pub fn clear_principal_consents(&self, principal_id: &str) -> Result<usize, BridgeError> {
        let mut guard = self.lock_pending()?;
        let before = guard.len();
        guard.retain(|_, e| e.principal_id != principal_id);
        Ok(before.saturating_sub(guard.len()))
    }

    /// Prunes all expired pending consent prompts relative to current UTC time,
    /// returning the number of removed entries.
    pub fn prune_expired(&self) -> usize {
        self.prune_expired_at(Utc::now())
    }

    /// Prunes all expired pending consent prompts relative to `now`,
    /// returning the number of removed entries.
    pub fn prune_expired_at(&self, now: DateTime<Utc>) -> usize {
        self.try_prune_expired_at(now).unwrap_or(0)
    }

    /// Fallible version of [`Self::prune_expired_at`] surfacing lock-poison errors.
    pub fn try_prune_expired_at(&self, now: DateTime<Utc>) -> Result<usize, BridgeError> {
        let mut guard = self.lock_pending()?;
        let before = guard.len();
        guard.retain(|_, e| now <= e.prompt.expires_at);
        Ok(before.saturating_sub(guard.len()))
    }

    /// Invokes an action through the underlying [`ActionRegistry`].
    ///
    /// On [`CordonError::ConsentRequired`], registers the authoritative `(principal_id, action, params)`
    /// inside Rust under configured capacity bounds and returns [`InvokeOutcome::ConsentRequired`].
    pub async fn invoke(
        &self,
        ctx: &ExecutionContext,
        action: String,
        params: Value,
    ) -> Result<InvokeOutcome, BridgeError> {
        self.invoke_at(ctx, action, params, Utc::now()).await
    }

    /// Invokes an action using an explicit `now` timestamp for pending prompt creation/expiry.
    pub async fn invoke_at(
        &self,
        ctx: &ExecutionContext,
        action: String,
        params: Value,
        now: DateTime<Utc>,
    ) -> Result<InvokeOutcome, BridgeError> {
        let request = ActionRequest {
            action: action.clone(),
            params: params.clone(),
            consent: None,
        };

        match self.registry.invoke(ctx, request).await {
            Ok(resp) => Ok(InvokeOutcome::Completed {
                output: resp.output,
                audit_seq: resp.audit_seq,
                audit_hash: resp.audit_hash,
            }),
            Err(CordonError::ConsentRequired(challenge)) => {
                let expires_at = now
                    .checked_add_signed(self.consent_ttl)
                    .ok_or_else(|| BridgeError::InvalidTtl("consent expiry overflow".into()))?;
                let request_id = Uuid::new_v4();
                let prompt = PendingConsent {
                    request_id,
                    action: challenge.action,
                    summary: challenge.summary,
                    params_preview: params.clone(),
                    params_digest: challenge.params_digest,
                    principal_id: challenge.principal_id.clone(),
                    agent_id: challenge.agent_id,
                    created_at: now,
                    expires_at,
                };
                let stored = StoredPending {
                    prompt: prompt.clone(),
                    principal_id: challenge.principal_id,
                    action,
                    params,
                };
                {
                    let mut guard = self.lock_pending()?;
                    guard.retain(|_, e| now <= e.prompt.expires_at);
                    if guard.len() >= self.max_pending_total {
                        return Err(BridgeError::PendingCapacityExceeded(format!(
                            "global pending consent limit ({}) reached",
                            self.max_pending_total
                        )));
                    }
                    let principal_count = guard
                        .values()
                        .filter(|e| e.principal_id == stored.principal_id)
                        .count();
                    if principal_count >= self.max_pending_per_principal {
                        return Err(BridgeError::PendingCapacityExceeded(format!(
                            "per-principal pending consent limit ({}) reached for '{}'",
                            self.max_pending_per_principal, stored.principal_id
                        )));
                    }
                    guard.insert(request_id, stored);
                }
                Ok(InvokeOutcome::ConsentRequired { prompt })
            }
            Err(err) => Err(BridgeError::Cordon(err)),
        }
    }

    /// Resolves a pending HITL consent prompt using the caller's **current** [`ExecutionContext`].
    ///
    /// Security guarantees:
    /// 1. Verifies `current_ctx.validate()` and that `current_ctx.principal.id` matches the
    ///    requesting principal (logging `ApproverMismatch` without consuming the entry).
    /// 2. Checks expiry relative to current UTC time (logging `ConsentExpired` on expiry).
    /// 3. On rejection, consumes the entry, logs an audited denial, and returns `Ok(None)`.
    /// 4. On approval, consumes the entry, mints a fresh single-use Ed25519 ticket inside Rust,
    ///    and executes against [`ActionRegistry`] using `current_ctx` so revoked scopes fail closed
    ///    (eliminating TOCTOU scope bypass).
    pub async fn resolve_consent(
        &self,
        current_ctx: &ExecutionContext,
        decision: ConsentDecisionRequest,
    ) -> Result<Option<ActionResponse>, BridgeError> {
        self.resolve_consent_at(current_ctx, decision, Utc::now())
            .await
    }

    /// Deterministic clock variant of [`Self::resolve_consent`] for testing expiry behavior.
    pub async fn resolve_consent_at(
        &self,
        current_ctx: &ExecutionContext,
        decision: ConsentDecisionRequest,
        now: DateTime<Utc>,
    ) -> Result<Option<ActionResponse>, BridgeError> {
        current_ctx.validate()?;

        let lookup = {
            let mut guard = self.lock_pending()?;
            match guard.get(&decision.request_id) {
                None => ResolveLookup::NotFound,
                Some(entry) if now > entry.prompt.expires_at => {
                    match guard.remove(&decision.request_id) {
                        Some(expired) => ResolveLookup::Expired(expired),
                        None => ResolveLookup::NotFound,
                    }
                }
                Some(entry) if entry.principal_id != current_ctx.principal.id => {
                    ResolveLookup::Mismatch {
                        expected: entry.principal_id.clone(),
                        action: entry.action.clone(),
                        params_digest: entry.prompt.params_digest.clone(),
                    }
                }
                Some(_) => match guard.remove(&decision.request_id) {
                    Some(stored) => ResolveLookup::Ready(stored),
                    None => ResolveLookup::NotFound,
                },
            }
        };

        let stored = match lookup {
            ResolveLookup::NotFound => {
                return Err(BridgeError::ConsentNotFound(decision.request_id))
            }
            ResolveLookup::Expired(expired) => {
                self.registry.audit_log().append(AuditEvent {
                    principal_id: current_ctx.principal.id.clone(),
                    agent_id: current_ctx.agent_id().map(str::to_string),
                    action: expired.action,
                    risk_tier: Some(RiskTier::L2HumanConsent),
                    params_digest: expired.prompt.params_digest,
                    consent_nonce: None,
                    outcome: AuditOutcome::Denied {
                        reason: "pending consent request expired".into(),
                    },
                })?;
                return Err(BridgeError::ConsentExpired(decision.request_id));
            }
            ResolveLookup::Mismatch {
                expected,
                action,
                params_digest,
            } => {
                self.registry.audit_log().append(AuditEvent {
                    principal_id: current_ctx.principal.id.clone(),
                    agent_id: current_ctx.agent_id().map(str::to_string),
                    action,
                    risk_tier: Some(RiskTier::L2HumanConsent),
                    params_digest,
                    consent_nonce: None,
                    outcome: AuditOutcome::Denied {
                        reason: format!(
                            "approver mismatch: expected '{expected}', got '{}'",
                            current_ctx.principal.id
                        ),
                    },
                })?;
                return Err(BridgeError::ApproverMismatch {
                    expected,
                    actual: current_ctx.principal.id.clone(),
                });
            }
            ResolveLookup::Ready(stored) => stored,
        };

        if !decision.approved {
            self.registry.audit_log().append(AuditEvent {
                principal_id: current_ctx.principal.id.clone(),
                agent_id: current_ctx.agent_id().map(str::to_string),
                action: stored.action,
                risk_tier: Some(RiskTier::L2HumanConsent),
                params_digest: stored.prompt.params_digest,
                consent_nonce: None,
                outcome: AuditOutcome::Denied {
                    reason: "rejected by human approver".into(),
                },
            })?;
            return Ok(None);
        }

        let ticket = self.issuer.issue_for_agent(
            stored.action.as_str(),
            &stored.params,
            current_ctx.principal.id.as_str(),
            current_ctx.agent_id().map(str::to_string),
            Duration::seconds(INTERNAL_TICKET_TTL_SECS),
        )?;
        let request = ActionRequest {
            action: stored.action,
            params: stored.params,
            consent: Some(ticket),
        };
        let response = self.registry.invoke(current_ctx, request).await?;
        Ok(Some(response))
    }

    /// Returns a snapshot of all hash-chained audit entries recorded so far.
    pub fn audit_entries(&self) -> Result<Vec<AuditEntry>, BridgeError> {
        self.registry
            .audit_log()
            .entries()
            .map_err(BridgeError::from)
    }

    /// Recomputes every link in the audit log hash chain and returns `true` iff intact.
    pub fn verify_audit_chain(&self) -> Result<bool, BridgeError> {
        self.registry
            .audit_log()
            .verify_chain()
            .map_err(BridgeError::from)
    }

    /// Exports all retained audit entries as newline-delimited JSON (JSONL).
    pub fn export_audit_jsonl(&self) -> Result<String, BridgeError> {
        self.registry
            .audit_log()
            .export_jsonl()
            .map_err(BridgeError::from)
    }

    fn lock_pending(&self) -> Result<MutexGuard<'_, HashMap<Uuid, StoredPending>>, BridgeError> {
        self.pending
            .lock()
            .map_err(|_| BridgeError::Internal("pending lock poisoned".into()))
    }
}

enum CancelLookup {
    NotFound,
    Mismatch {
        expected: String,
        action: String,
        params_digest: String,
    },
    Removed(StoredPending),
}

enum ResolveLookup {
    NotFound,
    Expired(StoredPending),
    Mismatch {
        expected: String,
        action: String,
        params_digest: String,
    },
    Ready(StoredPending),
}

fn validate_bridge_ttl(ttl: Duration) -> Result<(), BridgeError> {
    let min = Duration::seconds(MIN_CONSENT_TTL_SECS);
    let max = Duration::seconds(MAX_CONSENT_TTL_SECS);
    if ttl < min || ttl > max {
        return Err(BridgeError::InvalidTtl(format!(
            "consent TTL must be between {MIN_CONSENT_TTL_SECS}s and {MAX_CONSENT_TTL_SECS}s"
        )));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeSet;

    use async_trait::async_trait;
    use cordon_core::{ActionHandler, AgentIdentity, AuditLog, ConsentVerifier, Principal};
    use serde_json::json;

    use super::*;

    struct EchoAction {
        desc: ActionDescriptor,
    }

    #[async_trait]
    impl ActionHandler for EchoAction {
        fn descriptor(&self) -> ActionDescriptor {
            self.desc.clone()
        }

        async fn execute(&self, _ctx: &ExecutionContext, params: Value) -> Result<Value, String> {
            Ok(json!({ "ok": true, "echo": params }))
        }
    }

    fn assert_send_sync<T: Send + Sync>() {}

    fn into_completed(outcome: InvokeOutcome) -> Option<(Value, u64, String)> {
        match outcome {
            InvokeOutcome::Completed {
                output,
                audit_seq,
                audit_hash,
            } => Some((output, audit_seq, audit_hash)),
            InvokeOutcome::ConsentRequired { .. } => None,
        }
    }

    fn into_pending(outcome: InvokeOutcome) -> Option<PendingConsent> {
        match outcome {
            InvokeOutcome::ConsentRequired { prompt } => Some(prompt),
            InvokeOutcome::Completed { .. } => None,
        }
    }

    fn make_ctx(principal_id: &str, scopes: &[&str]) -> ExecutionContext {
        let scope_set: BTreeSet<String> = scopes.iter().map(|s| (*s).to_string()).collect();
        ExecutionContext {
            principal: Principal {
                id: principal_id.into(),
                scopes: scope_set.clone(),
                device_fingerprint: Some("dev-01".into()),
            },
            agent: Some(AgentIdentity {
                id: "desktop-assistant".into(),
                allowed_scopes: scope_set,
            }),
        }
    }

    fn make_bridge(ttl: Duration) -> TauriCordonBridge {
        let consent = Arc::new(ConsentAuthority::generate());
        let audit = Arc::new(AuditLog::new());
        let mut registry = ActionRegistry::new(Arc::clone(&consent), audit);

        registry
            .register(Arc::new(EchoAction {
                desc: ActionDescriptor {
                    name: "net.inspect".into(),
                    description: "Inspect active network interfaces".into(),
                    risk_tier: RiskTier::L0ReadOnly,
                    required_scopes: vec!["net:read".into()],
                    input_schema: json!({ "type": "object" }),
                },
            }))
            .unwrap();
        registry
            .register(Arc::new(EchoAction {
                desc: ActionDescriptor {
                    name: "net.repair".into(),
                    description: "Apply split-tunnel route repair".into(),
                    risk_tier: RiskTier::L2HumanConsent,
                    required_scopes: vec!["net:write".into()],
                    input_schema: json!({ "type": "object" }),
                },
            }))
            .unwrap();
        registry
            .register(Arc::new(EchoAction {
                desc: ActionDescriptor {
                    name: "keys.export".into(),
                    description: "Export raw signing key material".into(),
                    risk_tier: RiskTier::L3Forbidden,
                    required_scopes: vec![],
                    input_schema: json!({ "type": "object" }),
                },
            }))
            .unwrap();

        TauriCordonBridge::try_with_ttl(Arc::new(registry), consent, ttl).unwrap()
    }

    #[test]
    fn startup_rejects_mismatched_keys_and_out_of_bounds_ttl() {
        let authority_a = Arc::new(ConsentAuthority::generate());
        let authority_b = Arc::new(ConsentAuthority::generate());
        let audit = Arc::new(AuditLog::new());
        let registry = Arc::new(ActionRegistry::new(authority_a, audit));

        // Mismatched signing key fails immediately at startup!
        let err = TauriCordonBridge::try_new(Arc::clone(&registry), Arc::clone(&authority_b));
        assert!(matches!(err, Err(BridgeError::UntrustedSignerKey { .. })));

        // TTL bounds 1s..=3600s enforced at construction.
        let signer = Arc::new(ConsentSigner::generate("k1").unwrap());
        let verifier = Arc::new(ConsentVerifier::new("k1", signer.verifying_key()).unwrap());
        let reg2 = Arc::new(ActionRegistry::with_verifier(
            verifier,
            Arc::new(AuditLog::new()),
        ));

        assert!(matches!(
            TauriCordonBridge::try_with_signer(
                Arc::clone(&reg2),
                Arc::clone(&signer),
                Duration::seconds(0)
            ),
            Err(BridgeError::InvalidTtl(_))
        ));
        assert!(matches!(
            TauriCordonBridge::try_with_signer(
                Arc::clone(&reg2),
                Arc::clone(&signer),
                Duration::seconds(-5)
            ),
            Err(BridgeError::InvalidTtl(_))
        ));
        assert!(matches!(
            TauriCordonBridge::try_with_signer(
                Arc::clone(&reg2),
                Arc::clone(&signer),
                Duration::seconds(MAX_CONSENT_TTL_SECS + 1)
            ),
            Err(BridgeError::InvalidTtl(_))
        ));
        assert!(TauriCordonBridge::try_with_signer(reg2, signer, Duration::seconds(60)).is_ok());
    }

    #[tokio::test]
    async fn l0_direct_l2_approval_wrong_approver_and_duplicate_resolution() {
        assert_send_sync::<TauriCordonBridge>();
        let bridge = make_bridge(Duration::seconds(DEFAULT_CONSENT_TTL_SECS));
        let alice = make_ctx("alice@example.com", &["net:read", "net:write"]);
        let bob = make_ctx("bob@example.com", &["net:read", "net:write"]);

        let actions = bridge.list_actions();
        let names: Vec<&str> = actions.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["keys.export", "net.inspect", "net.repair"]);

        let authorized = bridge.list_actions_for(&alice);
        let auth_names: Vec<&str> = authorized.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(auth_names, ["net.inspect", "net.repair"]);

        // L0 executes directly without creating a pending consent prompt.
        let l0_params = json!({ "target": "198.51.100.10" });
        let l0 = bridge
            .invoke(&alice, "net.inspect".into(), l0_params.clone())
            .await
            .unwrap();
        let (output, audit_seq, audit_hash) = into_completed(l0).unwrap();
        assert_eq!(audit_seq, 1);
        assert_eq!(output["echo"], l0_params);
        assert!(!audit_hash.is_empty());
        assert!(bridge.pending_consents().unwrap().is_empty());

        // L3 remains hard-forbidden.
        let l3 = bridge.invoke(&alice, "keys.export".into(), json!({})).await;
        assert!(matches!(
            l3,
            Err(BridgeError::Cordon(CordonError::ForbiddenAction(_)))
        ));

        // L2 registers a server-side pending consent and returns a preview prompt.
        let l2_params = json!({ "target": "203.0.113.20", "mode": "split" });
        let outcome = bridge
            .invoke(&alice, "net.repair".into(), l2_params.clone())
            .await
            .unwrap();
        let prompt = into_pending(outcome).unwrap();
        assert_eq!(prompt.action, "net.repair");
        assert_eq!(prompt.principal_id, "alice@example.com");
        assert_eq!(prompt.agent_id.as_deref(), Some("desktop-assistant"));
        assert_eq!(prompt.params_preview, l2_params);
        assert!(prompt.expires_at > prompt.created_at);
        assert_eq!(
            bridge
                .pending_consents_for("alice@example.com")
                .unwrap()
                .len(),
            1
        );
        assert!(bridge
            .pending_consents_for("bob@example.com")
            .unwrap()
            .is_empty());

        // Wrong approver is rejected AND audited without consuming the pending request.
        let req = ConsentDecisionRequest {
            request_id: prompt.request_id,
            approved: true,
        };
        let err = bridge.resolve_consent(&bob, req).await;
        assert!(matches!(err, Err(BridgeError::ApproverMismatch { .. })));
        assert_eq!(
            bridge
                .pending_consents_for("alice@example.com")
                .unwrap()
                .len(),
            1
        );

        // Valid approver signs inside Rust, executes exact original params, and consumes entry.
        let executed = bridge.resolve_consent(&alice, req).await.unwrap().unwrap();
        assert_eq!(executed.output["ok"], json!(true));
        assert_eq!(executed.output["echo"], l2_params);
        assert!(bridge.pending_consents().unwrap().is_empty());

        // Duplicate resolution must fail because pending entries are single-use.
        let dup = bridge.resolve_consent(&alice, req).await;
        assert!(matches!(
            dup,
            Err(BridgeError::ConsentNotFound(id)) if id == prompt.request_id
        ));

        // Audit log chain must verify end-to-end and include the ApproverMismatch denial.
        assert!(bridge.verify_audit_chain().unwrap());
        let entries = bridge.audit_entries().unwrap();
        assert_eq!(entries.len(), 5);
        assert!(matches!(
            &entries[3].outcome,
            AuditOutcome::Denied { reason } if reason.contains("approver mismatch")
        ));
        assert_eq!(entries[4].outcome, AuditOutcome::Allowed);
        assert!(entries[4].consent_nonce.is_some());
    }

    #[tokio::test]
    async fn prevents_toctou_scope_bypass_when_scopes_revoked_before_approval() {
        let bridge = make_bridge(Duration::seconds(DEFAULT_CONSENT_TTL_SECS));
        let initial_ctx = make_ctx("alice@example.com", &["net:read", "net:write"]);

        let outcome = bridge
            .invoke(
                &initial_ctx,
                "net.repair".into(),
                json!({ "target": "198.51.100.77" }),
            )
            .await
            .unwrap();
        let prompt = into_pending(outcome).unwrap();

        // Simulate scope revocation between invoke() and resolve_consent():
        // Alice loses `net:write` in her current session context.
        let revoked_ctx = make_ctx("alice@example.com", &["net:read"]);
        let res = bridge
            .resolve_consent(
                &revoked_ctx,
                ConsentDecisionRequest {
                    request_id: prompt.request_id,
                    approved: true,
                },
            )
            .await;

        assert!(matches!(
            res,
            Err(BridgeError::Cordon(CordonError::InsufficientScopes { .. }))
        ));
        assert!(bridge.pending_consents().unwrap().is_empty());
        assert!(bridge.verify_audit_chain().unwrap());
    }

    #[tokio::test]
    async fn rejection_returns_none_consumes_entry_and_audits_denial() {
        let bridge = make_bridge(Duration::seconds(DEFAULT_CONSENT_TTL_SECS));
        let ctx = make_ctx("alice@example.com", &["net:write"]);

        let outcome = bridge
            .invoke(&ctx, "net.repair".into(), json!({ "target": "192.0.2.42" }))
            .await
            .unwrap();
        let prompt = into_pending(outcome).unwrap();

        let req = ConsentDecisionRequest {
            request_id: prompt.request_id,
            approved: false,
        };
        assert!(bridge.resolve_consent(&ctx, req).await.unwrap().is_none());
        assert!(bridge.pending_consents().unwrap().is_empty());

        let again = bridge.resolve_consent(&ctx, req).await;
        assert!(matches!(again, Err(BridgeError::ConsentNotFound(_))));

        assert!(bridge.verify_audit_chain().unwrap());
        let entries = bridge.audit_entries().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].outcome, AuditOutcome::ConsentRequired);
        assert!(matches!(entries[1].outcome, AuditOutcome::Denied { .. }));
    }

    #[tokio::test]
    async fn expired_consents_are_rejected_audited_and_pruned() {
        let bridge = make_bridge(Duration::seconds(5));
        let ctx = make_ctx("alice@example.com", &["net:write"]);
        let t0 = Utc::now();

        let first = bridge
            .invoke_at(
                &ctx,
                "net.repair".into(),
                json!({ "target": "192.0.2.1" }),
                t0,
            )
            .await
            .unwrap();
        let first_id = into_pending(first).unwrap().request_id;

        let expired = bridge
            .resolve_consent_at(
                &ctx,
                ConsentDecisionRequest {
                    request_id: first_id,
                    approved: true,
                },
                t0 + Duration::seconds(10),
            )
            .await;
        assert!(matches!(
            expired,
            Err(BridgeError::ConsentExpired(id)) if id == first_id
        ));

        // Verify expiration was audited!
        let entries = bridge.audit_entries().unwrap();
        assert!(matches!(
            &entries.last().unwrap().outcome,
            AuditOutcome::Denied { reason } if reason.contains("expired")
        ));

        // Explicit prune_expired_at removes stale entries and returns count.
        let second = bridge
            .invoke_at(
                &ctx,
                "net.repair".into(),
                json!({ "target": "192.0.2.2" }),
                t0,
            )
            .await
            .unwrap();
        assert!(into_pending(second).is_some());
        assert_eq!(bridge.prune_expired_at(t0 + Duration::seconds(10)), 1);
        assert!(bridge.pending_consents().unwrap().is_empty());
        assert!(bridge.verify_audit_chain().unwrap());
    }

    #[tokio::test]
    async fn enforces_pending_capacity_limits_and_principal_isolation() {
        let bridge = make_bridge(Duration::seconds(60))
            .with_pending_limits(3, 2)
            .unwrap();
        let alice = make_ctx("alice@example.com", &["net:write"]);
        let bob = make_ctx("bob@example.com", &["net:write"]);

        let a1 = into_pending(
            bridge
                .invoke(&alice, "net.repair".into(), json!({ "n": 1 }))
                .await
                .unwrap(),
        )
        .unwrap();
        let _a2 = into_pending(
            bridge
                .invoke(&alice, "net.repair".into(), json!({ "n": 2 }))
                .await
                .unwrap(),
        )
        .unwrap();

        // Alice hits per-principal limit (2).
        let a3 = bridge
            .invoke(&alice, "net.repair".into(), json!({ "n": 3 }))
            .await;
        assert!(matches!(a3, Err(BridgeError::PendingCapacityExceeded(_))));

        // Bob can still enqueue 1 (bringing global total to 3).
        let b1 = into_pending(
            bridge
                .invoke(&bob, "net.repair".into(), json!({ "n": 10 }))
                .await
                .unwrap(),
        )
        .unwrap();

        // Next prompt from Bob hits global limit (3).
        let b2 = bridge
            .invoke(&bob, "net.repair".into(), json!({ "n": 11 }))
            .await;
        assert!(matches!(b2, Err(BridgeError::PendingCapacityExceeded(_))));

        // Principal isolation: Bob cannot cancel Alice's prompt!
        let cross_cancel = bridge.cancel_consent("bob@example.com", a1.request_id);
        assert!(matches!(
            cross_cancel,
            Err(BridgeError::ApproverMismatch { .. })
        ));
        assert_eq!(
            bridge
                .pending_consents_for("alice@example.com")
                .unwrap()
                .len(),
            2
        );

        // Alice can cancel her own prompt.
        assert!(bridge
            .cancel_consent("alice@example.com", a1.request_id)
            .unwrap());
        assert_eq!(
            bridge
                .pending_consents_for("alice@example.com")
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            bridge
                .pending_consents_for("bob@example.com")
                .unwrap()
                .len(),
            1
        );

        // Clearing Alice's prompts leaves Bob's intact.
        assert_eq!(
            bridge
                .clear_principal_consents("alice@example.com")
                .unwrap(),
            1
        );
        assert!(bridge
            .pending_consents_for("alice@example.com")
            .unwrap()
            .is_empty());
        assert_eq!(
            bridge.pending_consents_for("bob@example.com").unwrap()[0].request_id,
            b1.request_id
        );
        assert!(bridge.verify_audit_chain().unwrap());
    }

    #[test]
    fn dtos_round_trip_with_camel_case_ipc_json() {
        let request_id = Uuid::new_v4();
        let now = Utc::now();
        let prompt = PendingConsent {
            request_id,
            action: "net.repair".into(),
            summary: "Apply route repair".into(),
            params_preview: json!({ "target": "198.51.100.5" }),
            params_digest: "deadbeef".into(),
            principal_id: "alice@example.com".into(),
            agent_id: Some("desktop-assistant".into()),
            created_at: now,
            expires_at: now + Duration::seconds(60),
        };

        let consent_outcome = InvokeOutcome::ConsentRequired {
            prompt: prompt.clone(),
        };
        let consent_json = serde_json::to_value(&consent_outcome).unwrap();
        let prompt_json = &consent_json["prompt"];
        assert_eq!(consent_json["status"], json!("consentRequired"));
        assert_eq!(prompt_json["requestId"], json!(request_id));
        assert_eq!(prompt_json["paramsDigest"], json!("deadbeef"));
        assert_eq!(prompt_json["principalId"], json!("alice@example.com"));
        assert_eq!(prompt_json["agentId"], json!("desktop-assistant"));
        assert_eq!(prompt_json["paramsPreview"], prompt.params_preview);
        let decoded: InvokeOutcome = serde_json::from_value(consent_json).unwrap();
        assert_eq!(decoded, consent_outcome);

        let done_outcome = InvokeOutcome::Completed {
            output: json!({ "ok": true }),
            audit_seq: 7,
            audit_hash: "abc123".into(),
        };
        let done_json = serde_json::to_value(&done_outcome).unwrap();
        assert_eq!(done_json["status"], json!("completed"));
        assert_eq!(done_json["auditSeq"], json!(7));
        assert_eq!(done_json["auditHash"], json!("abc123"));
        let decoded_done: InvokeOutcome = serde_json::from_value(done_json).unwrap();
        assert_eq!(decoded_done, done_outcome);

        let decision_json = json!({
            "requestId": request_id,
            "approved": true
        });
        let decision: ConsentDecisionRequest = serde_json::from_value(decision_json).unwrap();
        assert_eq!(decision.request_id, request_id);
        assert!(decision.approved);

        let err = BridgeError::ConsentNotFound(request_id);
        let err_json = serde_json::to_value(err).unwrap();
        assert!(err_json.is_string());
    }

    #[tokio::test]
    async fn privilege_separated_signer_bridge_executes_and_exports_verified_jsonl() {
        let signer = Arc::new(ConsentSigner::generate("tauri-k1").unwrap());
        let verifier = Arc::new(ConsentVerifier::new("tauri-k1", signer.verifying_key()).unwrap());
        let audit = Arc::new(AuditLog::new());
        let mut registry = ActionRegistry::with_verifier(verifier, Arc::clone(&audit));
        registry
            .register(Arc::new(EchoAction {
                desc: ActionDescriptor {
                    name: "net.repair".into(),
                    description: "Apply route repair".into(),
                    risk_tier: RiskTier::L2HumanConsent,
                    required_scopes: vec!["net:write".into()],
                    input_schema: json!({ "type": "object" }),
                },
            }))
            .unwrap();

        let bridge =
            TauriCordonBridge::try_with_signer(Arc::new(registry), signer, Duration::seconds(60))
                .unwrap();
        let ctx = make_ctx("alice@example.com", &["net:write"]);

        let prompt = into_pending(
            bridge
                .invoke(
                    &ctx,
                    "net.repair".into(),
                    json!({ "target": "198.51.100.9" }),
                )
                .await
                .unwrap(),
        )
        .unwrap();
        let resp = bridge
            .resolve_consent(
                &ctx,
                ConsentDecisionRequest {
                    request_id: prompt.request_id,
                    approved: true,
                },
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resp.output["echo"]["target"], json!("198.51.100.9"));

        let jsonl = bridge.export_audit_jsonl().unwrap();
        assert!(cordon_core::verify_audit_jsonl(&jsonl).unwrap());
        let tampered = jsonl.replace("net.repair", "net.evil");
        assert!(!cordon_core::verify_audit_jsonl(&tampered).unwrap());
    }

    #[tokio::test]
    async fn agent_scope_revocation_blocks_toctou_even_when_principal_retains_scope() {
        let bridge = make_bridge(Duration::seconds(60));
        let initial_ctx = make_ctx("alice@example.com", &["net:read", "net:write"]);
        let prompt = into_pending(
            bridge
                .invoke(
                    &initial_ctx,
                    "net.repair".into(),
                    json!({ "target": "203.0.113.5" }),
                )
                .await
                .unwrap(),
        )
        .unwrap();

        // Principal still holds net:write, but delegated agent's allowed_scopes was narrowed!
        let narrowed_agent_ctx = ExecutionContext {
            principal: initial_ctx.principal.clone(),
            agent: Some(AgentIdentity {
                id: "desktop-assistant".into(),
                allowed_scopes: BTreeSet::from(["net:read".to_string()]),
            }),
        };

        let res = bridge
            .resolve_consent(
                &narrowed_agent_ctx,
                ConsentDecisionRequest {
                    request_id: prompt.request_id,
                    approved: true,
                },
            )
            .await;
        assert!(matches!(
            res,
            Err(BridgeError::Cordon(CordonError::InsufficientScopes { .. }))
        ));
        assert!(bridge.verify_audit_chain().unwrap());
    }

    #[tokio::test]
    async fn cancel_consent_handles_missing_id_and_pending_limit_validation() {
        let bridge = make_bridge(Duration::seconds(60));
        assert!(!bridge
            .cancel_consent("alice@example.com", Uuid::new_v4())
            .unwrap());

        assert!(matches!(
            make_bridge(Duration::seconds(60)).with_pending_limits(0, 1),
            Err(BridgeError::PendingCapacityExceeded(_))
        ));
        assert!(matches!(
            make_bridge(Duration::seconds(60)).with_pending_limits(10, 0),
            Err(BridgeError::PendingCapacityExceeded(_))
        ));
        assert!(matches!(
            make_bridge(Duration::seconds(60)).with_pending_limits(2, 5),
            Err(BridgeError::PendingCapacityExceeded(_))
        ));
    }
}
