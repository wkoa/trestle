//! Cordon Tauri Bridge: pure-Rust Tauri 2 IPC DTOs and server-side HITL consent
//! state over [`cordon_core`], keeping Ed25519 signing keys and authoritative
//! action parameters strictly inside Rust.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use chrono::{DateTime, Duration, Utc};
use cordon_core::{
    ActionDescriptor, ActionRegistry, ActionRequest, ActionResponse, AuditEntry, AuditOutcome,
    ConsentAuthority, CordonError, ExecutionContext, RiskTier,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;

/// Default lifetime (in seconds) for a pending HITL consent prompt.
pub const DEFAULT_CONSENT_TTL_SECS: i64 = 120;

/// Tauri event name emitted when an action suspends awaiting human consent.
pub const CONSENT_REQUESTED_EVENT: &str = "cordon://consent-requested";

const INTERNAL_TICKET_TTL_SECS: i64 = 30;

/// Frontend-facing HITL consent prompt describing a pending `L2HumanConsent` action.
///
/// The authoritative [`ExecutionContext`], action name, and JSON parameters remain
/// inside Rust so a WebView cannot tamper with arguments between prompt and approval.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingConsent {
    pub request_id: Uuid,
    pub action: String,
    pub summary: String,
    pub params_preview: Value,
    pub params_digest: String,
    pub principal_id: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// Tagged IPC outcome returned after invoking an action through [`TauriCordonBridge`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum InvokeOutcome {
    /// Action executed immediately and appended an entry to the audit chain.
    #[serde(rename_all = "camelCase")]
    Completed {
        output: Value,
        audit_seq: u64,
        audit_hash: String,
    },
    /// Action requires explicit human consent before Rust will sign and run it.
    #[serde(rename_all = "camelCase")]
    ConsentRequired { prompt: PendingConsent },
}

/// User approval or rejection payload sent from the WebView to resolve a pending consent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsentDecisionRequest {
    pub request_id: Uuid,
    pub approved: bool,
}

/// Errors returned by [`TauriCordonBridge`].
#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("pending consent request not found: {0}")]
    ConsentNotFound(Uuid),
    #[error("pending consent request expired: {0}")]
    ConsentExpired(Uuid),
    #[error("approver '{actual}' does not match requesting principal '{expected}'")]
    ApproverMismatch { expected: String, actual: String },
    #[error(transparent)]
    Cordon(#[from] CordonError),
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

struct StoredPending {
    prompt: PendingConsent,
    ctx: ExecutionContext,
    action: String,
    params: Value,
}

/// Pure-Rust bridge wiring [`ActionRegistry`] and [`ConsentAuthority`] into a Tauri 2 app.
///
/// Ed25519 signing keys stay strictly inside Rust. When an `L2HumanConsent` action is
/// invoked, the bridge stores the exact original `(ctx, action, params)` server-side and
/// returns a [`PendingConsent`] preview to the WebView. Approval mints a fresh single-use
/// [`cordon_core::ConsentTicket`] in Rust and immediately executes the stored payload.
pub struct TauriCordonBridge {
    registry: Arc<ActionRegistry>,
    consent: Arc<ConsentAuthority>,
    consent_ttl: Duration,
    pending: Mutex<HashMap<Uuid, StoredPending>>,
}

impl fmt::Debug for TauriCordonBridge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pending_count = self.pending.lock().map(|g| g.len()).ok();
        f.debug_struct("TauriCordonBridge")
            .field("registry", &self.registry)
            .field("consent", &self.consent)
            .field("consent_ttl", &self.consent_ttl)
            .field("pending_count", &pending_count)
            .finish()
    }
}

impl TauriCordonBridge {
    /// Creates a bridge using [`DEFAULT_CONSENT_TTL_SECS`] for pending HITL prompts.
    pub fn new(registry: Arc<ActionRegistry>, consent: Arc<ConsentAuthority>) -> Self {
        let ttl = Duration::seconds(DEFAULT_CONSENT_TTL_SECS);
        Self::with_ttl(registry, consent, ttl)
    }

    /// Creates a bridge with a custom TTL for pending HITL consent prompts.
    pub fn with_ttl(
        registry: Arc<ActionRegistry>,
        consent: Arc<ConsentAuthority>,
        consent_ttl: Duration,
    ) -> Self {
        Self {
            registry,
            consent,
            consent_ttl,
            pending: Mutex::new(HashMap::new()),
        }
    }

    /// Lists all registered actions sorted deterministically by name.
    pub fn list_actions(&self) -> Vec<ActionDescriptor> {
        self.registry.list()
    }

    /// Returns all currently active pending consent prompts after pruning expired entries.
    pub fn pending_consents(&self) -> Result<Vec<PendingConsent>, BridgeError> {
        let mut guard = self.lock_pending()?;
        let now = Utc::now();
        guard.retain(|_, e| now <= e.prompt.expires_at);
        let mut prompts: Vec<_> = guard.values().map(|e| e.prompt.clone()).collect();
        prompts.sort_by_key(|p| (p.created_at, p.request_id));
        Ok(prompts)
    }

    /// Invokes an action through the underlying [`ActionRegistry`].
    ///
    /// On [`CordonError::ConsentRequired`], registers the authoritative request context and
    /// parameters inside Rust and returns [`InvokeOutcome::ConsentRequired`].
    pub async fn invoke(
        &self,
        ctx: &ExecutionContext,
        action: String,
        params: Value,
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
                let created_at = Utc::now();
                let expires_at = created_at + self.consent_ttl;
                let request_id = Uuid::new_v4();
                let prompt = PendingConsent {
                    request_id,
                    action: challenge.action,
                    summary: challenge.summary,
                    params_preview: params.clone(),
                    params_digest: challenge.params_digest,
                    principal_id: challenge.principal_id,
                    created_at,
                    expires_at,
                };
                let stored = StoredPending {
                    prompt: prompt.clone(),
                    ctx: ctx.clone(),
                    action,
                    params,
                };
                {
                    let mut guard = self.lock_pending()?;
                    guard.retain(|_, e| created_at <= e.prompt.expires_at);
                    guard.insert(request_id, stored);
                }
                Ok(InvokeOutcome::ConsentRequired { prompt })
            }
            Err(err) => Err(BridgeError::Cordon(err)),
        }
    }

    /// Resolves a pending HITL consent prompt on behalf of `approver_id`.
    ///
    /// Verifies expiry and that `approver_id` matches the original requesting principal before
    /// consuming the single-use entry. Rejections return `Ok(None)` and append a denial record;
    /// approvals sign a fresh single-use ticket inside Rust and immediately execute the stored
    /// `(action, params)` pair via [`ActionRegistry`].
    pub async fn resolve_consent(
        &self,
        decision: ConsentDecisionRequest,
        approver_id: &str,
    ) -> Result<Option<ActionResponse>, BridgeError> {
        let stored = {
            let mut guard = self.lock_pending()?;
            let now = Utc::now();
            let expired = {
                let entry = guard
                    .get(&decision.request_id)
                    .ok_or(BridgeError::ConsentNotFound(decision.request_id))?;
                if now > entry.prompt.expires_at {
                    true
                } else if entry.ctx.principal.id != approver_id {
                    return Err(BridgeError::ApproverMismatch {
                        expected: entry.ctx.principal.id.clone(),
                        actual: approver_id.to_string(),
                    });
                } else {
                    false
                }
            };
            if expired {
                guard.remove(&decision.request_id);
                return Err(BridgeError::ConsentExpired(decision.request_id));
            }
            guard
                .remove(&decision.request_id)
                .ok_or(BridgeError::ConsentNotFound(decision.request_id))?
        };

        if !decision.approved {
            let audit = self.registry.audit_log();
            audit.append(
                stored.ctx.actor_label(),
                stored.action,
                RiskTier::L2HumanConsent,
                stored.prompt.params_digest,
                None,
                AuditOutcome::Denied {
                    reason: "rejected by human approver".into(),
                },
            )?;
            return Ok(None);
        }

        let ticket = self.consent.issue(
            stored.action.as_str(),
            &stored.params,
            stored.ctx.principal.id.as_str(),
            Duration::seconds(INTERNAL_TICKET_TTL_SECS),
        );
        let request = ActionRequest {
            action: stored.action,
            params: stored.params,
            consent: Some(ticket),
        };
        let response = self.registry.invoke(&stored.ctx, request).await?;
        Ok(Some(response))
    }

    /// Returns a snapshot of all hash-chained audit entries recorded so far.
    pub fn audit_entries(&self) -> Result<Vec<AuditEntry>, BridgeError> {
        let audit = self.registry.audit_log();
        audit.entries().map_err(BridgeError::from)
    }

    /// Recomputes every link in the audit log hash chain and returns `true` iff intact.
    pub fn verify_audit_chain(&self) -> Result<bool, BridgeError> {
        let audit = self.registry.audit_log();
        audit.verify_chain().map_err(BridgeError::from)
    }

    fn lock_pending(&self) -> Result<MutexGuard<'_, HashMap<Uuid, StoredPending>>, BridgeError> {
        self.pending
            .lock()
            .map_err(|_| BridgeError::Internal("pending lock poisoned".into()))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeSet;

    use async_trait::async_trait;
    use cordon_core::{ActionHandler, AgentIdentity, AuditLog, Principal};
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

        registry.register(Arc::new(EchoAction {
            desc: ActionDescriptor {
                name: "net.inspect".into(),
                description: "Inspect active network interfaces".into(),
                risk_tier: RiskTier::L0ReadOnly,
                required_scopes: vec!["net:read".into()],
                input_schema: json!({ "type": "object" }),
            },
        }));
        registry.register(Arc::new(EchoAction {
            desc: ActionDescriptor {
                name: "net.repair".into(),
                description: "Apply split-tunnel route repair".into(),
                risk_tier: RiskTier::L2HumanConsent,
                required_scopes: vec!["net:write".into()],
                input_schema: json!({ "type": "object" }),
            },
        }));
        registry.register(Arc::new(EchoAction {
            desc: ActionDescriptor {
                name: "keys.export".into(),
                description: "Export raw signing key material".into(),
                risk_tier: RiskTier::L3Forbidden,
                required_scopes: vec![],
                input_schema: json!({ "type": "object" }),
            },
        }));

        TauriCordonBridge::with_ttl(Arc::new(registry), consent, ttl)
    }

    #[tokio::test]
    async fn l0_direct_l2_approval_wrong_approver_and_duplicate_resolution() {
        assert_send_sync::<TauriCordonBridge>();
        let bridge = make_bridge(Duration::seconds(DEFAULT_CONSENT_TTL_SECS));
        let ctx = make_ctx("alice@example.com", &["net:read", "net:write"]);

        let actions = bridge.list_actions();
        let names: Vec<&str> = actions.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["keys.export", "net.inspect", "net.repair"]);

        // L0 executes directly without creating a pending consent prompt.
        let l0_params = json!({ "target": "198.51.100.10" });
        let l0 = bridge
            .invoke(&ctx, "net.inspect".into(), l0_params.clone())
            .await
            .unwrap();
        let (output, audit_seq, audit_hash) = into_completed(l0).unwrap();
        assert_eq!(audit_seq, 1);
        assert_eq!(output["echo"], l0_params);
        assert!(!audit_hash.is_empty());
        assert!(bridge.pending_consents().unwrap().is_empty());

        // L3 remains hard-forbidden.
        let empty = json!({});
        let l3 = bridge.invoke(&ctx, "keys.export".into(), empty).await;
        assert!(matches!(
            l3,
            Err(BridgeError::Cordon(CordonError::ForbiddenAction(_)))
        ));

        // L2 registers a server-side pending consent and returns a preview prompt.
        let l2_params = json!({ "target": "203.0.113.20", "mode": "split" });
        let outcome = bridge
            .invoke(&ctx, "net.repair".into(), l2_params.clone())
            .await
            .unwrap();
        let prompt = into_pending(outcome).unwrap();
        assert_eq!(prompt.action, "net.repair");
        assert_eq!(prompt.principal_id, "alice@example.com");
        assert_eq!(prompt.params_preview, l2_params);
        assert!(prompt.expires_at > prompt.created_at);
        assert_eq!(bridge.pending_consents().unwrap().len(), 1);

        // Wrong approver is rejected without consuming the pending request.
        let req = ConsentDecisionRequest {
            request_id: prompt.request_id,
            approved: true,
        };
        let err = bridge.resolve_consent(req, "bob@example.com").await;
        assert!(matches!(err, Err(BridgeError::ApproverMismatch { .. })));
        assert_eq!(bridge.pending_consents().unwrap().len(), 1);

        // Valid approver signs inside Rust, executes exact original params, and consumes entry.
        let executed = bridge
            .resolve_consent(req, "alice@example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(executed.output["ok"], json!(true));
        assert_eq!(executed.output["echo"], l2_params);
        assert!(bridge.pending_consents().unwrap().is_empty());

        // Duplicate resolution must fail because pending entries are single-use.
        let dup = bridge.resolve_consent(req, "alice@example.com").await;
        let missing_id = match dup {
            Err(BridgeError::ConsentNotFound(id)) => Some(id),
            _ => None,
        };
        assert_eq!(missing_id, Some(prompt.request_id));

        // Audit log chain must verify end-to-end.
        assert!(bridge.verify_audit_chain().unwrap());
        let entries = bridge.audit_entries().unwrap();
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[3].outcome, AuditOutcome::Allowed);
        assert!(entries[3].consent_nonce.is_some());
    }

    #[tokio::test]
    async fn rejection_returns_none_consumes_entry_and_audits_denial() {
        let bridge = make_bridge(Duration::seconds(DEFAULT_CONSENT_TTL_SECS));
        let ctx = make_ctx("alice@example.com", &["net:write"]);

        let params = json!({ "target": "192.0.2.42" });
        let outcome = bridge.invoke(&ctx, "net.repair".into(), params).await;
        let prompt = into_pending(outcome.unwrap()).unwrap();

        let req = ConsentDecisionRequest {
            request_id: prompt.request_id,
            approved: false,
        };
        let res = bridge.resolve_consent(req, "alice@example.com").await;
        assert!(res.unwrap().is_none());
        assert!(bridge.pending_consents().unwrap().is_empty());

        // Second attempt fails as not found.
        let again = bridge.resolve_consent(req, "alice@example.com").await;
        assert!(matches!(again, Err(BridgeError::ConsentNotFound(_))));

        assert!(bridge.verify_audit_chain().unwrap());
        let entries = bridge.audit_entries().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].outcome, AuditOutcome::ConsentRequired);
        assert!(matches!(entries[1].outcome, AuditOutcome::Denied { .. }));
    }

    #[tokio::test]
    async fn expired_consents_are_rejected_and_pruned() {
        let bridge = make_bridge(Duration::seconds(-1));
        let ctx = make_ctx("alice@example.com", &["net:write"]);

        let params = json!({ "target": "192.0.2.1" });
        let first = bridge.invoke(&ctx, "net.repair".into(), params).await;
        let first_id = into_pending(first.unwrap()).unwrap().request_id;

        let req = ConsentDecisionRequest {
            request_id: first_id,
            approved: true,
        };
        let expired = bridge.resolve_consent(req, "alice@example.com").await;
        let expired_id = match expired {
            Err(BridgeError::ConsentExpired(id)) => Some(id),
            _ => None,
        };
        assert_eq!(expired_id, Some(first_id));

        // Listing pending consents automatically prunes expired entries.
        let params2 = json!({ "target": "192.0.2.2" });
        let second = bridge.invoke(&ctx, "net.repair".into(), params2).await;
        assert!(into_pending(second.unwrap()).is_some());
        assert!(bridge.pending_consents().unwrap().is_empty());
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
}
