//! Cordon Core: unified action bus with L0-L3 risk tiers, On-Behalf-Of scope
//! intersection, Ed25519-signed one-time HITL consent tickets, and a
//! tamper-evident SHA-256 audit log.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

/// Risk classification assigned to every registered action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    /// Read-only inspection or query. Allowed automatically within effective scope.
    L0ReadOnly,
    /// Reversible write or draft generation. Allowed automatically and audited.
    L1ReversibleDraft,
    /// Sensitive or side-effecting action requiring an explicit signed HITL ticket.
    L2HumanConsent,
    /// Hard-denied action that may never be executed through the agent bus.
    L3Forbidden,
}

/// Human or service principal initiating a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    pub id: String,
    pub scopes: BTreeSet<String>,
    pub device_fingerprint: Option<String>,
}

/// Optional agent identity acting on behalf of a [`Principal`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentIdentity {
    pub id: String,
    pub allowed_scopes: BTreeSet<String>,
}

/// Effective authorization context computed via On-Behalf-Of scope intersection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionContext {
    pub principal: Principal,
    pub agent: Option<AgentIdentity>,
}

impl ExecutionContext {
    /// Returns the minimal scope intersection when an agent acts on behalf of a principal.
    pub fn effective_scopes(&self) -> BTreeSet<String> {
        match &self.agent {
            Some(agent) => self
                .principal
                .scopes
                .intersection(&agent.allowed_scopes)
                .cloned()
                .collect(),
            None => self.principal.scopes.clone(),
        }
    }

    pub fn has_all_scopes(&self, required: &[String]) -> bool {
        let effective = self.effective_scopes();
        required.iter().all(|scope| effective.contains(scope))
    }

    pub fn actor_label(&self) -> String {
        match &self.agent {
            Some(agent) => format!("{}@via:{}", self.principal.id, agent.id),
            None => self.principal.id.clone(),
        }
    }
}

/// Challenge returned when an `L2HumanConsent` action lacks a valid ticket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentChallenge {
    pub action: String,
    pub params_digest: String,
    pub principal_id: String,
    pub summary: String,
}

/// One-time Ed25519-signed authorization ticket issued after explicit user approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentTicket {
    pub nonce: Uuid,
    pub action: String,
    pub params_digest: String,
    pub principal_id: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub signature_b64: String,
}

impl ConsentTicket {
    fn signing_payload(
        nonce: Uuid,
        action: &str,
        params_digest: &str,
        principal_id: &str,
        issued_at: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Vec<u8> {
        let iat = issued_at.to_rfc3339();
        let exp = expires_at.to_rfc3339();
        let payload = format!(
            "cordon-hitl-v1\n{nonce}\n{action}\n{params_digest}\n{principal_id}\n{iat}\n{exp}"
        );
        payload.into_bytes()
    }
}

/// Issues and verifies single-use Ed25519 consent tickets with replay protection.
pub struct ConsentAuthority {
    signing_key: SigningKey,
    consumed_nonces: Mutex<HashSet<Uuid>>,
}

impl fmt::Debug for ConsentAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsentAuthority")
            .field("verifying_key", &self.verifying_key_hex())
            .finish_non_exhaustive()
    }
}

impl ConsentAuthority {
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        Self::from_seed(seed)
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(&seed),
            consumed_nonces: Mutex::new(HashSet::new()),
        }
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn verifying_key_hex(&self) -> String {
        hex::encode(self.signing_key.verifying_key().as_bytes())
    }

    pub fn issue(
        &self,
        action: impl Into<String>,
        params: &Value,
        principal_id: impl Into<String>,
        ttl: Duration,
    ) -> ConsentTicket {
        let nonce = Uuid::new_v4();
        let action = action.into();
        let principal_id = principal_id.into();
        let params_digest = canonical_json_digest(params);
        let issued_at = Utc::now();
        let expires_at = issued_at + ttl;
        let payload = ConsentTicket::signing_payload(
            nonce,
            &action,
            &params_digest,
            &principal_id,
            issued_at,
            expires_at,
        );
        let sig = self.signing_key.sign(&payload);
        ConsentTicket {
            nonce,
            action,
            params_digest,
            principal_id,
            issued_at,
            expires_at,
            signature_b64: BASE64.encode(sig.to_bytes()),
        }
    }

    pub fn verify_and_consume(
        &self,
        ticket: &ConsentTicket,
        expected_action: &str,
        expected_params: &Value,
        expected_principal: &str,
    ) -> Result<(), CordonError> {
        if ticket.action != expected_action {
            return Err(CordonError::InvalidConsent("action mismatch".into()));
        }
        if ticket.principal_id != expected_principal {
            return Err(CordonError::InvalidConsent("principal mismatch".into()));
        }
        let expected_digest = canonical_json_digest(expected_params);
        if ticket.params_digest != expected_digest {
            return Err(CordonError::InvalidConsent(
                "parameter digest mismatch".into(),
            ));
        }
        if Utc::now() > ticket.expires_at {
            return Err(CordonError::InvalidConsent("ticket expired".into()));
        }

        let raw_sig = BASE64
            .decode(&ticket.signature_b64)
            .map_err(|_| CordonError::InvalidConsent("malformed base64 signature".into()))?;
        let sig_bytes: [u8; 64] = raw_sig
            .try_into()
            .map_err(|_| CordonError::InvalidConsent("invalid signature length".into()))?;
        let signature = Signature::from_bytes(&sig_bytes);
        let payload = ConsentTicket::signing_payload(
            ticket.nonce,
            &ticket.action,
            &ticket.params_digest,
            &ticket.principal_id,
            ticket.issued_at,
            ticket.expires_at,
        );
        self.signing_key
            .verifying_key()
            .verify(&payload, &signature)
            .map_err(|_| CordonError::InvalidConsent("signature verification failed".into()))?;

        let mut nonces = self
            .consumed_nonces
            .lock()
            .map_err(|_| CordonError::Internal("consent nonce lock poisoned".into()))?;
        if !nonces.insert(ticket.nonce) {
            return Err(CordonError::InvalidConsent(
                "ticket already consumed".into(),
            ));
        }
        Ok(())
    }
}

/// Computes a stable SHA-256 digest of a JSON value after canonicalizing object key order.
pub fn canonical_json_digest(value: &Value) -> String {
    let canonical = canonicalize_json(value);
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    hex::encode(Sha256::digest(bytes))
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

/// Outcome recorded in the tamper-evident audit log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Allowed,
    ConsentRequired,
    Denied { reason: String },
    Failed { error: String },
}

/// Single hash-chained audit record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp: DateTime<Utc>,
    pub actor: String,
    pub action: String,
    pub risk_tier: RiskTier,
    pub params_digest: String,
    pub consent_nonce: Option<Uuid>,
    pub outcome: AuditOutcome,
    pub prev_hash: String,
    pub entry_hash: String,
}

impl AuditEntry {
    fn compute_hash(&self) -> String {
        let mut hasher = Sha256::new();
        let serialized = serde_json::json!({
            "seq": self.seq,
            "timestamp": self.timestamp.to_rfc3339(),
            "actor": self.actor,
            "action": self.action,
            "risk_tier": self.risk_tier,
            "params_digest": self.params_digest,
            "consent_nonce": self.consent_nonce,
            "outcome": self.outcome,
            "prev_hash": self.prev_hash,
        });
        let bytes = serde_json::to_vec(&serialized).unwrap_or_default();
        hasher.update(bytes);
        hex::encode(hasher.finalize())
    }
}

/// In-memory hash-chained audit sink with full chain verification.
#[derive(Debug, Default)]
pub struct AuditLog {
    entries: Mutex<Vec<AuditEntry>>,
}

impl AuditLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn append(
        &self,
        actor: String,
        action: String,
        risk_tier: RiskTier,
        params_digest: String,
        consent_nonce: Option<Uuid>,
        outcome: AuditOutcome,
    ) -> Result<AuditEntry, CordonError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| CordonError::Internal("audit log lock poisoned".into()))?;
        let seq = guard.len() as u64 + 1;
        let prev_hash = guard
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| "0".repeat(64));
        let timestamp = Utc::now();
        let mut entry = AuditEntry {
            seq,
            timestamp,
            actor,
            action,
            risk_tier,
            params_digest,
            consent_nonce,
            outcome,
            prev_hash,
            entry_hash: String::new(),
        };
        entry.entry_hash = entry.compute_hash();
        guard.push(entry.clone());
        Ok(entry)
    }

    pub fn entries(&self) -> Result<Vec<AuditEntry>, CordonError> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| CordonError::Internal("audit log lock poisoned".into()))?;
        Ok(guard.clone())
    }

    /// Recomputes every link in the chain and returns `true` iff no entry was altered.
    pub fn verify_chain(&self) -> Result<bool, CordonError> {
        let entries = self.entries()?;
        Ok(verify_audit_entries(&entries))
    }
}

/// Pure function verifying an external slice of [`AuditEntry`] records.
pub fn verify_audit_entries(entries: &[AuditEntry]) -> bool {
    let mut expected_prev = "0".repeat(64);
    for (idx, entry) in entries.iter().enumerate() {
        if entry.seq != idx as u64 + 1 || entry.prev_hash != expected_prev {
            return false;
        }
        if entry.compute_hash() != entry.entry_hash {
            return false;
        }
        expected_prev.clone_from(&entry.entry_hash);
    }
    true
}

/// Static metadata describing a registered action.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionDescriptor {
    pub name: String,
    pub description: String,
    pub risk_tier: RiskTier,
    pub required_scopes: Vec<String>,
    pub input_schema: Value,
}

/// Error returned by the Cordon action bus.
#[derive(Debug, Error)]
pub enum CordonError {
    #[error("action not found: {0}")]
    ActionNotFound(String),
    #[error("action '{0}' is hard-forbidden (L3)")]
    ForbiddenAction(String),
    #[error("insufficient scopes for action '{action}'; required: {required:?}")]
    InsufficientScopes {
        action: String,
        required: Vec<String>,
    },
    #[error("human consent required for action '{}'", .0.action)]
    ConsentRequired(ConsentChallenge),
    #[error("invalid consent ticket: {0}")]
    InvalidConsent(String),
    #[error("handler execution failed: {0}")]
    ExecutionFailed(String),
    #[error("internal error: {0}")]
    Internal(String),
}

/// Invocation request submitted by either human UI or an AI agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionRequest {
    pub action: String,
    pub params: Value,
    pub consent: Option<ConsentTicket>,
}

/// Successful execution response carrying both payload and audit hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionResponse {
    pub output: Value,
    pub audit_seq: u64,
    pub audit_hash: String,
}

/// Trait implemented by concrete capability handlers registered into [`ActionRegistry`].
#[async_trait]
pub trait ActionHandler: Send + Sync {
    fn descriptor(&self) -> ActionDescriptor;
    async fn execute(&self, ctx: &ExecutionContext, params: Value) -> Result<Value, String>;
}

/// Unified zero-trust capability bus shared by UI clients and AI agents.
pub struct ActionRegistry {
    handlers: HashMap<String, Arc<dyn ActionHandler>>,
    consent: Arc<ConsentAuthority>,
    audit: Arc<AuditLog>,
}

impl fmt::Debug for ActionRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut names: Vec<&String> = self.handlers.keys().collect();
        names.sort();
        f.debug_struct("ActionRegistry")
            .field("actions", &names)
            .field("consent", &self.consent)
            .finish_non_exhaustive()
    }
}

impl ActionRegistry {
    pub fn new(consent: Arc<ConsentAuthority>, audit: Arc<AuditLog>) -> Self {
        Self {
            handlers: HashMap::new(),
            consent,
            audit,
        }
    }

    pub fn register(&mut self, handler: Arc<dyn ActionHandler>) {
        let name = handler.descriptor().name;
        self.handlers.insert(name, handler);
    }

    pub fn list(&self) -> Vec<ActionDescriptor> {
        let mut items: Vec<ActionDescriptor> =
            self.handlers.values().map(|h| h.descriptor()).collect();
        items.sort_by(|a, b| a.name.cmp(&b.name));
        items
    }

    pub fn audit_log(&self) -> &Arc<AuditLog> {
        &self.audit
    }

    pub async fn invoke(
        &self,
        ctx: &ExecutionContext,
        req: ActionRequest,
    ) -> Result<ActionResponse, CordonError> {
        let handler = self
            .handlers
            .get(&req.action)
            .ok_or_else(|| CordonError::ActionNotFound(req.action.clone()))?;
        let desc = handler.descriptor();
        let digest = canonical_json_digest(&req.params);
        let actor = ctx.actor_label();

        if desc.risk_tier == RiskTier::L3Forbidden {
            self.audit.append(
                actor,
                desc.name.clone(),
                desc.risk_tier,
                digest,
                None,
                AuditOutcome::Denied {
                    reason: "L3 forbidden action".into(),
                },
            )?;
            return Err(CordonError::ForbiddenAction(desc.name));
        }

        if !ctx.has_all_scopes(&desc.required_scopes) {
            self.audit.append(
                actor,
                desc.name.clone(),
                desc.risk_tier,
                digest,
                None,
                AuditOutcome::Denied {
                    reason: "insufficient effective scopes".into(),
                },
            )?;
            return Err(CordonError::InsufficientScopes {
                action: desc.name,
                required: desc.required_scopes,
            });
        }

        let mut used_nonce = None;
        if desc.risk_tier == RiskTier::L2HumanConsent {
            match &req.consent {
                None => {
                    self.audit.append(
                        actor,
                        desc.name.clone(),
                        desc.risk_tier,
                        digest.clone(),
                        None,
                        AuditOutcome::ConsentRequired,
                    )?;
                    return Err(CordonError::ConsentRequired(ConsentChallenge {
                        action: desc.name,
                        params_digest: digest,
                        principal_id: ctx.principal.id.clone(),
                        summary: desc.description,
                    }));
                }
                Some(ticket) => {
                    if let Err(err) = self.consent.verify_and_consume(
                        ticket,
                        &desc.name,
                        &req.params,
                        &ctx.principal.id,
                    ) {
                        self.audit.append(
                            actor,
                            desc.name.clone(),
                            desc.risk_tier,
                            digest,
                            Some(ticket.nonce),
                            AuditOutcome::Denied {
                                reason: err.to_string(),
                            },
                        )?;
                        return Err(err);
                    }
                    used_nonce = Some(ticket.nonce);
                }
            }
        }

        match handler.execute(ctx, req.params).await {
            Ok(output) => {
                let entry = self.audit.append(
                    actor,
                    desc.name,
                    desc.risk_tier,
                    digest,
                    used_nonce,
                    AuditOutcome::Allowed,
                )?;
                Ok(ActionResponse {
                    output,
                    audit_seq: entry.seq,
                    audit_hash: entry.entry_hash,
                })
            }
            Err(error) => {
                self.audit.append(
                    actor,
                    desc.name,
                    desc.risk_tier,
                    digest,
                    used_nonce,
                    AuditOutcome::Failed {
                        error: error.clone(),
                    },
                )?;
                Err(CordonError::ExecutionFailed(error))
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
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

    fn make_ctx(user_scopes: &[&str], agent_scopes: Option<&[&str]>) -> ExecutionContext {
        ExecutionContext {
            principal: Principal {
                id: "alice@example.com".into(),
                scopes: user_scopes.iter().map(|s| (*s).to_string()).collect(),
                device_fingerprint: Some("dev-01".into()),
            },
            agent: agent_scopes.map(|scopes| AgentIdentity {
                id: "ops-agent".into(),
                allowed_scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
            }),
        }
    }

    #[tokio::test]
    async fn enforces_risk_tiers_scope_intersection_and_single_use_consent() {
        let consent = Arc::new(ConsentAuthority::generate());
        let audit = Arc::new(AuditLog::new());
        let mut bus = ActionRegistry::new(Arc::clone(&consent), Arc::clone(&audit));

        bus.register(Arc::new(EchoAction {
            desc: ActionDescriptor {
                name: "net.inspect".into(),
                description: "Read-only adapter inspection".into(),
                risk_tier: RiskTier::L0ReadOnly,
                required_scopes: vec!["net:read".into()],
                input_schema: json!({ "type": "object" }),
            },
        }));
        bus.register(Arc::new(EchoAction {
            desc: ActionDescriptor {
                name: "net.repair".into(),
                description: "Apply route repair".into(),
                risk_tier: RiskTier::L2HumanConsent,
                required_scopes: vec!["net:write".into()],
                input_schema: json!({ "type": "object" }),
            },
        }));
        bus.register(Arc::new(EchoAction {
            desc: ActionDescriptor {
                name: "keys.export".into(),
                description: "Export raw device keys".into(),
                risk_tier: RiskTier::L3Forbidden,
                required_scopes: vec![],
                input_schema: json!({ "type": "object" }),
            },
        }));

        // L0 succeeds with intersected scope.
        let both = &["net:read", "net:write"];
        let ctx = make_ctx(both, Some(both));
        let ok = bus
            .invoke(
                &ctx,
                ActionRequest {
                    action: "net.inspect".into(),
                    params: json!({ "b": 2, "a": 1 }),
                    consent: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(ok.audit_seq, 1);

        // Agent without net:write cannot invoke net.repair even though user has net:write.
        let narrow_ctx = make_ctx(both, Some(&["net:read"]));
        let denied = bus
            .invoke(
                &narrow_ctx,
                ActionRequest {
                    action: "net.repair".into(),
                    params: json!({ "target": "198.51.100.10" }),
                    consent: None,
                },
            )
            .await;
        assert!(matches!(
            denied,
            Err(CordonError::InsufficientScopes { .. })
        ));

        // L2 without ticket yields a ConsentRequired challenge.
        let params = json!({ "target": "198.51.100.10", "mode": "split" });
        let challenged = bus
            .invoke(
                &ctx,
                ActionRequest {
                    action: "net.repair".into(),
                    params: params.clone(),
                    consent: None,
                },
            )
            .await;
        assert!(matches!(challenged, Err(CordonError::ConsentRequired(_))));

        // Issue signed ticket with differently ordered keys — canonical digest still matches.
        let ticket = consent.issue(
            "net.repair",
            &json!({ "mode": "split", "target": "198.51.100.10" }),
            "alice@example.com",
            Duration::seconds(60),
        );

        // Tampered parameters must be rejected without consuming valid ticket on mismatch.
        let tampered = bus
            .invoke(
                &ctx,
                ActionRequest {
                    action: "net.repair".into(),
                    params: json!({ "target": "203.0.113.99", "mode": "split" }),
                    consent: Some(ticket.clone()),
                },
            )
            .await;
        assert!(matches!(tampered, Err(CordonError::InvalidConsent(_))));

        // Exact parameters succeed once.
        let allowed = bus
            .invoke(
                &ctx,
                ActionRequest {
                    action: "net.repair".into(),
                    params: params.clone(),
                    consent: Some(ticket.clone()),
                },
            )
            .await
            .unwrap();
        assert_eq!(allowed.output["ok"], json!(true));

        // Replaying the same ticket must fail.
        let replay = bus
            .invoke(
                &ctx,
                ActionRequest {
                    action: "net.repair".into(),
                    params,
                    consent: Some(ticket),
                },
            )
            .await;
        assert!(matches!(replay, Err(CordonError::InvalidConsent(_))));

        // L3 is always hard-forbidden.
        let l3 = bus
            .invoke(
                &ctx,
                ActionRequest {
                    action: "keys.export".into(),
                    params: json!({}),
                    consent: None,
                },
            )
            .await;
        assert!(matches!(l3, Err(CordonError::ForbiddenAction(_))));

        // Hash chain must validate cleanly and detect tampering.
        assert!(audit.verify_chain().unwrap());
        let mut tampered_log = audit.entries().unwrap();
        tampered_log[0].action = "tampered".into();
        assert!(!verify_audit_entries(&tampered_log));
    }
}
