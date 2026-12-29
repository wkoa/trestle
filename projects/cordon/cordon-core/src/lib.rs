//! Cordon Core: zero-trust action bus with L0–L3 risk tiers, On-Behalf-Of scope
//! intersection, privilege-separated Ed25519 HITL consent tickets, and a
//! tamper-evident SHA-256 hash-chained audit trail.
//!
//! # Architecture
//!
//! - [`identity`]: [`Principal`], [`AgentIdentity`], [`ExecutionContext`] (`principal ∩ agent`),
//!   [`RiskTier`], and identifier validation.
//! - [`canonical`]: Depth-bounded deterministic JSON canonicalization ([`canonical_json_digest`])
//!   invariant under `serde_json/preserve_order`.
//! - [`consent`]: Privilege-separated [`ConsentSigner`] (`Zeroize` + `ZeroizeOnDrop`),
//!   multi-key [`ConsentVerifier`] with strict Ed25519 verification (`verify_strict`),
//!   pluggable bounded [`NonceStore`] / [`InMemoryNonceStore`], and convenience [`ConsentAuthority`].
//! - [`audit`]: Domain-separated (`cordon-audit-v1`) SHA-256 [`AuditEntry`], pluggable
//!   [`AuditSink`], in-memory [`AuditLog`], and JSONL export/verification helpers.
//! - [`registry`]: Schema-validating [`ActionRegistry`] that caches [`ActionDescriptor`]s
//!   at registration and retains only a public-key [`ConsentVerifier`].
//!
//! # Quick Example
//!
//! ```
//! use std::collections::BTreeSet;
//! use std::sync::Arc;
//!
//! use async_trait::async_trait;
//! use chrono::Duration;
//! use cordon_core::{
//!     ActionDescriptor, ActionHandler, ActionRegistry, ActionRequest, AuditLog, ConsentAuthority,
//!     ExecutionContext, Principal, RiskTier,
//! };
//! use serde_json::{json, Value};
//!
//! struct RouteRepair;
//!
//! #[async_trait]
//! impl ActionHandler for RouteRepair {
//!     fn descriptor(&self) -> ActionDescriptor {
//!         ActionDescriptor {
//!             name: "net.repair".into(),
//!             description: "Apply a scoped split-tunnel route".into(),
//!             risk_tier: RiskTier::L2HumanConsent,
//!             required_scopes: vec!["net:write".into()],
//!             input_schema: json!({
//!                 "type": "object",
//!                 "required": ["prefix"],
//!                 "properties": { "prefix": { "type": "string" } },
//!                 "additionalProperties": false
//!             }),
//!         }
//!     }
//!
//!     async fn execute(&self, _ctx: &ExecutionContext, params: Value) -> Result<Value, String> {
//!         Ok(json!({ "applied": params["prefix"] }))
//!     }
//! }
//!
//! # tokio::runtime::Runtime::new().unwrap().block_on(async {
//! let authority = Arc::new(ConsentAuthority::generate());
//! let audit = Arc::new(AuditLog::new());
//! let mut registry = ActionRegistry::new(Arc::clone(&authority), Arc::clone(&audit));
//! registry.register(Arc::new(RouteRepair)).unwrap();
//!
//! let ctx = ExecutionContext {
//!     principal: Principal {
//!         id: "alice@example.com".into(),
//!         scopes: BTreeSet::from(["net:write".into()]),
//!         device_fingerprint: None,
//!     },
//!     agent: None,
//! };
//!
//! let params = json!({ "prefix": "198.51.100.0/24" });
//! let ticket = authority
//!     .issue("net.repair", &params, "alice@example.com", Duration::seconds(60))
//!     .unwrap();
//!
//! let resp = registry
//!     .invoke(&ctx, ActionRequest {
//!         action: "net.repair".into(),
//!         params,
//!         consent: Some(ticket),
//!     })
//!     .await
//!     .unwrap();
//! assert_eq!(resp.output["applied"], json!("198.51.100.0/24"));
//! assert!(audit.verify_chain().unwrap());
//! # });
//! ```

pub mod audit;
pub mod canonical;
pub mod consent;
pub mod error;
pub mod identity;
pub mod registry;

pub use audit::{
    entries_to_jsonl, verify_audit_entries, verify_audit_entries_from, verify_audit_jsonl,
    AuditEntry, AuditEvent, AuditLog, AuditOutcome, AuditSink, AUDIT_GENESIS_HASH,
    AUDIT_HASH_DOMAIN,
};
pub use canonical::{canonical_json_bytes, canonical_json_digest, MAX_CANONICAL_JSON_DEPTH};
pub use consent::{
    ConsentAuthority, ConsentChallenge, ConsentSigner, ConsentTicket, ConsentVerifier,
    InMemoryNonceStore, NonceStore, DEFAULT_KEY_ID, DEFAULT_MAX_CLOCK_SKEW_SECS,
    DEFAULT_MAX_NONCE_ENTRIES, MAX_CONSENT_TTL_SECS, MIN_CONSENT_TTL_SECS,
};
pub use ed25519_dalek::VerifyingKey;
pub use error::CordonError;
pub use identity::{
    validate_action_name, validate_identifier, AgentIdentity, ExecutionContext, Principal,
    RiskTier, MAX_IDENTIFIER_LEN,
};
pub use registry::{
    ActionDescriptor, ActionHandler, ActionRegistry, ActionRequest, ActionResponse,
};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use async_trait::async_trait;
    use chrono::{Duration, Utc};
    use serde_json::{json, Value};
    use zeroize::Zeroize;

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

    struct FailingAction {
        desc: ActionDescriptor,
    }

    #[async_trait]
    impl ActionHandler for FailingAction {
        fn descriptor(&self) -> ActionDescriptor {
            self.desc.clone()
        }

        async fn execute(&self, _ctx: &ExecutionContext, _params: Value) -> Result<Value, String> {
            Err("downstream device unreachable".into())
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
        }))
        .unwrap();
        bus.register(Arc::new(EchoAction {
            desc: ActionDescriptor {
                name: "net.repair".into(),
                description: "Apply route repair".into(),
                risk_tier: RiskTier::L2HumanConsent,
                required_scopes: vec!["net:write".into()],
                input_schema: json!({ "type": "object" }),
            },
        }))
        .unwrap();
        bus.register(Arc::new(EchoAction {
            desc: ActionDescriptor {
                name: "keys.export".into(),
                description: "Export raw device keys".into(),
                risk_tier: RiskTier::L3Forbidden,
                required_scopes: vec![],
                input_schema: json!({ "type": "object" }),
            },
        }))
        .unwrap();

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
        let ticket = consent
            .issue(
                "net.repair",
                &json!({ "mode": "split", "target": "198.51.100.10" }),
                "alice@example.com",
                Duration::seconds(60),
            )
            .unwrap();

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

    #[test]
    fn secret_hygiene_zeroizes_signer_and_redacts_debug_outputs() {
        let seed = [0xABu8; 32];
        let mut signer = ConsentSigner::from_seed("key-rot-1", seed).unwrap();
        let signer_dbg = format!("{signer:?}");
        assert!(signer_dbg.contains("[REDACTED]"));
        assert!(!signer_dbg.contains("abababab"));

        let ticket = signer
            .issue(
                "net.repair",
                &json!({ "target": "198.51.100.10" }),
                "alice@example.com",
                Duration::seconds(60),
            )
            .unwrap();
        let sig = ticket.signature_b64.clone();
        assert!(!sig.is_empty());

        let ticket_dbg = format!("{ticket:?}");
        assert!(ticket_dbg.contains("[REDACTED]"));
        assert!(!ticket_dbg.contains(&sig));

        let req = ActionRequest {
            action: "net.repair".into(),
            params: json!({ "target": "198.51.100.10" }),
            consent: Some(ticket),
        };
        let req_dbg = format!("{req:?}");
        assert!(req_dbg.contains("[REDACTED]"));
        assert!(!req_dbg.contains(&sig));

        // Zeroize trait must scrub the internal signing seed in place.
        signer.zeroize();
        let post_zero_ticket = signer
            .issue(
                "net.repair",
                &json!({ "target": "198.51.100.10" }),
                "alice@example.com",
                Duration::seconds(60),
            )
            .unwrap();
        let verifier = ConsentVerifier::new("key-rot-1", signer.verifying_key()).unwrap();
        // Signature minted with zeroized seed no longer verifies under the original public key.
        let verified = verifier.verify_and_consume(
            &post_zero_ticket,
            "net.repair",
            &json!({ "target": "198.51.100.10" }),
            "alice@example.com",
            None,
        );
        assert!(matches!(verified, Err(CordonError::InvalidConsent(_))));
    }

    #[tokio::test]
    async fn privilege_separated_verifier_and_multi_key_rotation() {
        let signer_v1 = ConsentSigner::generate("key-v1").unwrap();
        let signer_v2 = ConsentSigner::generate("key-v2").unwrap();
        let rogue_signer = ConsentSigner::generate("key-v1").unwrap();

        let verifier = Arc::new(
            ConsentVerifier::new(signer_v1.key_id(), signer_v1.verifying_key())
                .unwrap()
                .with_additional_key(signer_v2.key_id(), signer_v2.verifying_key())
                .unwrap(),
        );
        let audit = Arc::new(AuditLog::new());
        let mut registry = ActionRegistry::with_verifier(Arc::clone(&verifier), Arc::clone(&audit));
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

        let ctx = make_ctx(&["net:write"], None);
        let params = json!({ "prefix": "198.51.100.0/24" });

        // Both key-v1 and key-v2 verify cleanly.
        let t1 = signer_v1
            .issue(
                "net.repair",
                &params,
                "alice@example.com",
                Duration::seconds(60),
            )
            .unwrap();
        assert!(registry
            .invoke(
                &ctx,
                ActionRequest {
                    action: "net.repair".into(),
                    params: params.clone(),
                    consent: Some(t1),
                }
            )
            .await
            .is_ok());

        let t2 = signer_v2
            .issue(
                "net.repair",
                &params,
                "alice@example.com",
                Duration::seconds(60),
            )
            .unwrap();
        assert!(registry
            .invoke(
                &ctx,
                ActionRequest {
                    action: "net.repair".into(),
                    params: params.clone(),
                    consent: Some(t2),
                }
            )
            .await
            .is_ok());

        // Rogue key claiming key-v1 is rejected.
        let rogue = rogue_signer
            .issue(
                "net.repair",
                &params,
                "alice@example.com",
                Duration::seconds(60),
            )
            .unwrap();
        assert!(matches!(
            registry
                .invoke(
                    &ctx,
                    ActionRequest {
                        action: "net.repair".into(),
                        params: params.clone(),
                        consent: Some(rogue),
                    }
                )
                .await,
            Err(CordonError::InvalidConsent(_))
        ));

        // Revoking key-v1 immediately invalidates new key-v1 tickets while key-v2 still works.
        assert!(verifier.remove_key("key-v1").unwrap());
        let revoked_ticket = signer_v1
            .issue(
                "net.repair",
                &params,
                "alice@example.com",
                Duration::seconds(60),
            )
            .unwrap();
        assert!(matches!(
            registry
                .invoke(
                    &ctx,
                    ActionRequest {
                        action: "net.repair".into(),
                        params: params.clone(),
                        consent: Some(revoked_ticket),
                    }
                )
                .await,
            Err(CordonError::InvalidConsent(_))
        ));

        let keys = registry.verifying_keys().unwrap();
        assert_eq!(keys.len(), 1);
        assert!(keys.contains_key("key-v2"));
    }

    #[test]
    fn consent_rejects_invalid_ttl_expired_and_post_dated_tickets() {
        let signer = ConsentSigner::generate("k1").unwrap();
        let verifier = ConsentVerifier::new("k1", signer.verifying_key())
            .unwrap()
            .with_max_clock_skew(Duration::seconds(5))
            .unwrap();
        let params = json!({ "target": "192.0.2.1" });

        // TTL bounds: 0s, negative, and > 86400s fail fast.
        assert!(matches!(
            signer.issue(
                "net.repair",
                &params,
                "alice@example.com",
                Duration::seconds(0)
            ),
            Err(CordonError::InvalidTtl(_))
        ));
        assert!(matches!(
            signer.issue(
                "net.repair",
                &params,
                "alice@example.com",
                Duration::seconds(-10)
            ),
            Err(CordonError::InvalidTtl(_))
        ));
        assert!(matches!(
            signer.issue(
                "net.repair",
                &params,
                "alice@example.com",
                Duration::seconds(MAX_CONSENT_TTL_SECS + 1)
            ),
            Err(CordonError::InvalidTtl(_))
        ));

        // Expired ticket fails at now > expires_at.
        let now = Utc::now();
        let ticket = signer
            .issue_at(
                "net.repair",
                &params,
                "alice@example.com",
                None,
                now - Duration::seconds(120),
                Duration::seconds(60),
            )
            .unwrap();
        let err = verifier.verify_and_consume_at(
            &ticket,
            "net.repair",
            &params,
            "alice@example.com",
            None,
            now,
        );
        assert!(matches!(err, Err(CordonError::InvalidConsent(msg)) if msg.contains("expired")));

        // Post-dated ticket beyond max_clock_skew fails.
        let future_ticket = signer
            .issue_at(
                "net.repair",
                &params,
                "alice@example.com",
                None,
                now + Duration::seconds(30),
                Duration::seconds(60),
            )
            .unwrap();
        let err = verifier.verify_and_consume_at(
            &future_ticket,
            "net.repair",
            &params,
            "alice@example.com",
            None,
            now,
        );
        assert!(matches!(err, Err(CordonError::InvalidConsent(msg)) if msg.contains("future")));

        // JSON round-trip preserves exact subsecond timestamps and signature validity.
        let valid_ticket = signer
            .issue_at(
                "net.repair",
                &params,
                "alice@example.com",
                None,
                now,
                Duration::seconds(60),
            )
            .unwrap();
        let serialized = serde_json::to_string(&valid_ticket).unwrap();
        let round_tripped: ConsentTicket = serde_json::from_str(&serialized).unwrap();
        verifier
            .verify_and_consume_at(
                &round_tripped,
                "net.repair",
                &params,
                "alice@example.com",
                None,
                now + Duration::seconds(10),
            )
            .unwrap();
    }

    #[test]
    fn consent_enforces_optional_agent_binding() {
        let signer = ConsentSigner::generate("k1").unwrap();
        let verifier = ConsentVerifier::new("k1", signer.verifying_key()).unwrap();
        let params = json!({ "target": "192.0.2.10" });

        let bound_ticket = signer
            .issue_for_agent(
                "net.repair",
                &params,
                "alice@example.com",
                Some("ops-agent".into()),
                Duration::seconds(60),
            )
            .unwrap();

        // Wrong agent rejected without consuming nonce.
        assert!(matches!(
            verifier.verify_and_consume(
                &bound_ticket,
                "net.repair",
                &params,
                "alice@example.com",
                Some("other-agent"),
            ),
            Err(CordonError::InvalidConsent(msg)) if msg.contains("agent mismatch")
        ));

        // Missing agent (None) also rejected when ticket binds an agent_id.
        assert!(matches!(
            verifier.verify_and_consume(
                &bound_ticket,
                "net.repair",
                &params,
                "alice@example.com",
                None,
            ),
            Err(CordonError::InvalidConsent(msg)) if msg.contains("agent mismatch")
        ));

        // Exact agent succeeds once.
        verifier
            .verify_and_consume(
                &bound_ticket,
                "net.repair",
                &params,
                "alice@example.com",
                Some("ops-agent"),
            )
            .unwrap();
    }

    #[test]
    fn nonce_store_prunes_expired_entries_and_enforces_capacity() {
        let store = Arc::new(InMemoryNonceStore::with_capacity(2));
        let signer = ConsentSigner::generate("k1").unwrap();
        let verifier = ConsentVerifier::new("k1", signer.verifying_key())
            .unwrap()
            .with_nonce_store(Arc::clone(&store));
        let params = json!({ "a": 1 });
        let t0 = Utc::now();

        let tk1 = signer
            .issue_at(
                "net.repair",
                &params,
                "alice@example.com",
                None,
                t0,
                Duration::seconds(10),
            )
            .unwrap();
        let tk2 = signer
            .issue_at(
                "net.repair",
                &params,
                "alice@example.com",
                None,
                t0,
                Duration::seconds(20),
            )
            .unwrap();
        let tk3 = signer
            .issue_at(
                "net.repair",
                &params,
                "alice@example.com",
                None,
                t0,
                Duration::seconds(30),
            )
            .unwrap();

        verifier
            .verify_and_consume_at(&tk1, "net.repair", &params, "alice@example.com", None, t0)
            .unwrap();
        verifier
            .verify_and_consume_at(&tk2, "net.repair", &params, "alice@example.com", None, t0)
            .unwrap();
        assert_eq!(store.len().unwrap(), 2);

        // At t0 (nothing expired), third unique nonce hits capacity limit (DoS protection).
        let cap_err = verifier.verify_and_consume_at(
            &tk3,
            "net.repair",
            &params,
            "alice@example.com",
            None,
            t0,
        );
        assert!(matches!(cap_err, Err(CordonError::Internal(msg)) if msg.contains("capacity")));

        // At t0 + 11s, tk1 has expired and is automatically pruned, allowing tk3 to succeed.
        verifier
            .verify_and_consume_at(
                &tk3,
                "net.repair",
                &params,
                "alice@example.com",
                None,
                t0 + Duration::seconds(11),
            )
            .unwrap();
        assert_eq!(store.len().unwrap(), 2);

        // After t0 + 31s, explicit pruning clears all remaining entries.
        let pruned = verifier
            .prune_expired_nonces_at(t0 + Duration::seconds(31))
            .unwrap();
        assert_eq!(pruned, 2);
        assert!(store.is_empty().unwrap());
    }

    #[test]
    fn length_prefixed_payload_prevents_delimiter_injection_and_rejects_control_chars() {
        let signer = ConsentSigner::generate("k1").unwrap();
        let params = json!({});

        // Control chars and empty identifiers are rejected across all fields.
        assert!(matches!(
            ConsentSigner::generate("bad\nkey"),
            Err(CordonError::InvalidIdentifier { .. })
        ));
        assert!(matches!(
            ConsentSigner::generate(""),
            Err(CordonError::InvalidIdentifier { .. })
        ));
        assert!(matches!(
            signer.issue(
                "bad\naction",
                &params,
                "alice@example.com",
                Duration::seconds(60)
            ),
            Err(CordonError::InvalidIdentifier { .. })
        ));
        assert!(matches!(
            signer.issue(
                "net.repair",
                &params,
                "alice\0@example.com",
                Duration::seconds(60)
            ),
            Err(CordonError::InvalidIdentifier { .. })
        ));
        assert!(matches!(
            signer.issue_for_agent(
                "net.repair",
                &params,
                "alice@example.com",
                Some("agent\rbad".into()),
                Duration::seconds(60)
            ),
            Err(CordonError::InvalidIdentifier { .. })
        ));

        // Even at the raw framing layer, distinct field splits yield distinct payloads.
        let nonce = uuid::Uuid::new_v4();
        let t0 = Utc::now();
        let t1 = t0 + Duration::seconds(60);
        let p1 = ConsentTicket::signing_payload("a", nonce, "bc", "d", "e", None, t0, t1).unwrap();
        let p2 = ConsentTicket::signing_payload("ab", nonce, "c", "d", "e", None, t0, t1).unwrap();
        let p3 =
            ConsentTicket::signing_payload("a", nonce, "bc", "d", "e", Some(""), t0, t1).unwrap();
        assert_ne!(p1, p2);
        assert_ne!(p1, p3);
    }

    #[test]
    fn canonical_json_enforces_depth_limit_and_sorts_nested_keys() {
        let a = json!({ "z": [{ "b": 2, "a": 1 }], "a": true });
        let b = json!({ "a": true, "z": [{ "a": 1, "b": 2 }] });
        assert_eq!(
            canonical_json_bytes(&a).unwrap(),
            canonical_json_bytes(&b).unwrap()
        );
        assert_eq!(
            canonical_json_digest(&a).unwrap(),
            canonical_json_digest(&b).unwrap()
        );

        // Depth 64 succeeds.
        let mut ok_val = Value::from(1);
        for _ in 0..MAX_CANONICAL_JSON_DEPTH {
            ok_val = Value::Array(vec![ok_val]);
        }
        assert!(canonical_json_digest(&ok_val).is_ok());

        // Depth 65 fails cleanly with InvalidParams instead of overflowing the stack.
        let too_deep = Value::Array(vec![ok_val]);
        assert!(matches!(
            canonical_json_digest(&too_deep),
            Err(CordonError::InvalidParams(_))
        ));
    }

    #[test]
    fn audit_log_prevents_actor_spoofing_supports_jsonl_and_bounded_retention() {
        let log = AuditLog::new();
        let e1 = log
            .record_event(AuditEvent {
                principal_id: "alice@via:ops".into(),
                agent_id: None,
                action: "net.inspect".into(),
                risk_tier: Some(RiskTier::L0ReadOnly),
                params_digest: "aa".repeat(32),
                consent_nonce: None,
                outcome: AuditOutcome::Allowed,
            })
            .unwrap();
        let e2 = log
            .record_event(AuditEvent {
                principal_id: "alice".into(),
                agent_id: Some("ops".into()),
                action: "net.inspect".into(),
                risk_tier: Some(RiskTier::L0ReadOnly),
                params_digest: "aa".repeat(32),
                consent_nonce: None,
                outcome: AuditOutcome::Allowed,
            })
            .unwrap();

        // Display label matches, yet structured principal_id/agent_id remain distinct and tamper-evident.
        assert_eq!(e1.actor, "alice@via:ops");
        assert_eq!(e2.actor, "alice@via:ops");
        assert_eq!(e1.principal_id, "alice@via:ops");
        assert_eq!(e1.agent_id, None);
        assert_eq!(e2.principal_id, "alice");
        assert_eq!(e2.agent_id.as_deref(), Some("ops"));

        // Mutating structured principal/agent while leaving actor unchanged MUST break hash!
        let mut spoofed = e2.clone();
        spoofed.principal_id = "alice@via:ops".into();
        spoofed.agent_id = None;
        assert_ne!(spoofed.compute_hash().unwrap(), spoofed.entry_hash);

        // JSONL export and verification round-trips cleanly and detects tampering.
        let jsonl = log.export_jsonl().unwrap();
        assert!(log.verify_jsonl(&jsonl).unwrap());
        let tampered_jsonl = jsonl.replace("net.inspect", "net.tampered");
        assert!(!log.verify_jsonl(&tampered_jsonl).unwrap());

        // Bounded retention maintains accurate chain verification across evictions.
        let bounded = AuditLog::with_max_entries(2);
        for i in 0..5u64 {
            bounded
                .record_external_denial(
                    "alice@example.com",
                    None,
                    format!("act.{i}"),
                    None,
                    "bb".repeat(32),
                    None,
                    "denied",
                )
                .unwrap();
        }
        let retained = bounded.entries().unwrap();
        assert_eq!(retained.len(), 2);
        assert_eq!(retained[0].seq, 4);
        assert_eq!(retained[1].seq, 5);
        assert!(bounded.verify_chain().unwrap());
    }

    #[tokio::test]
    async fn registry_validates_registration_schema_action_not_found_and_failures() {
        let authority = Arc::new(ConsentAuthority::generate());
        let audit = Arc::new(AuditLog::new());
        let mut registry = ActionRegistry::new(Arc::clone(&authority), Arc::clone(&audit));

        // Invalid action names rejected at registration.
        assert!(matches!(
            registry.register(Arc::new(EchoAction {
                desc: ActionDescriptor {
                    name: "bad action\n".into(),
                    description: "bad".into(),
                    risk_tier: RiskTier::L0ReadOnly,
                    required_scopes: vec![],
                    input_schema: json!({ "type": "object" }),
                },
            })),
            Err(CordonError::InvalidIdentifier { .. })
        ));

        let repair_desc = ActionDescriptor {
            name: "net.apply_split_route".into(),
            description: "Apply route".into(),
            risk_tier: RiskTier::L2HumanConsent,
            required_scopes: vec!["net:write".into()],
            input_schema: json!({
                "type": "object",
                "required": ["prefix"],
                "properties": {
                    "prefix": { "type": "string" },
                    "dry_run": { "type": "boolean" }
                },
                "additionalProperties": false
            }),
        };
        registry
            .register(Arc::new(EchoAction {
                desc: repair_desc.clone(),
            }))
            .unwrap();

        // Duplicate registration rejected.
        assert!(matches!(
            registry.try_register(Arc::new(EchoAction { desc: repair_desc })),
            Err(CordonError::InvalidRegistration(_))
        ));

        registry
            .register(Arc::new(FailingAction {
                desc: ActionDescriptor {
                    name: "net.fail".into(),
                    description: "Always fails".into(),
                    risk_tier: RiskTier::L0ReadOnly,
                    required_scopes: vec!["net:read".into()],
                    input_schema: json!({ "type": "object" }),
                },
            }))
            .unwrap();

        let ctx = make_ctx(&["net:read", "net:write"], None);

        // Unknown action probes are audited!
        let missing = registry
            .invoke(
                &ctx,
                ActionRequest {
                    action: "does.not.exist".into(),
                    params: json!({}),
                    consent: None,
                },
            )
            .await;
        assert!(matches!(missing, Err(CordonError::ActionNotFound(_))));
        let entries = audit.entries().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].action, "does.not.exist");
        assert_eq!(entries[0].risk_tier, None);
        assert!(matches!(entries[0].outcome, AuditOutcome::Denied { .. }));

        // Schema validation fails fast BEFORE consent challenge: missing required property.
        let missing_req = registry
            .invoke(
                &ctx,
                ActionRequest {
                    action: "net.apply_split_route".into(),
                    params: json!({}),
                    consent: None,
                },
            )
            .await;
        assert!(matches!(missing_req, Err(CordonError::InvalidParams(_))));

        // Schema validation rejects additionalProperties: false violations.
        let extra_prop = registry
            .invoke(
                &ctx,
                ActionRequest {
                    action: "net.apply_split_route".into(),
                    params: json!({ "prefix": "198.51.100.0/24", "evil": 1 }),
                    consent: None,
                },
            )
            .await;
        assert!(matches!(extra_prop, Err(CordonError::InvalidParams(_))));

        // Schema validation rejects wrong property type.
        let wrong_type = registry
            .invoke(
                &ctx,
                ActionRequest {
                    action: "net.apply_split_route".into(),
                    params: json!({ "prefix": 12345 }),
                    consent: None,
                },
            )
            .await;
        assert!(matches!(wrong_type, Err(CordonError::InvalidParams(_))));

        // Schema validation rejects non-object params when type: object.
        let non_obj = registry
            .invoke(
                &ctx,
                ActionRequest {
                    action: "net.apply_split_route".into(),
                    params: json!(["not", "an", "object"]),
                    consent: None,
                },
            )
            .await;
        assert!(matches!(non_obj, Err(CordonError::InvalidParams(_))));

        // Handler execution error is audited as AuditOutcome::Failed.
        let failed = registry
            .invoke(
                &ctx,
                ActionRequest {
                    action: "net.fail".into(),
                    params: json!({}),
                    consent: None,
                },
            )
            .await;
        assert!(matches!(failed, Err(CordonError::ExecutionFailed(_))));

        let entries = audit.entries().unwrap();
        assert!(matches!(
            entries.last().map(|e| &e.outcome),
            Some(AuditOutcome::Failed { .. })
        ));
        assert!(audit.verify_chain().unwrap());
    }

    #[test]
    fn verifier_from_keys_validates_key_ids() {
        let s1 = ConsentSigner::generate("valid-key").unwrap();
        let mut bad = BTreeMap::new();
        bad.insert("bad\nkey".to_string(), s1.verifying_key());
        assert!(matches!(
            ConsentVerifier::from_keys(bad),
            Err(CordonError::InvalidIdentifier { .. })
        ));
    }

    #[tokio::test]
    async fn descriptor_caching_prevents_runtime_risk_tier_downgrade() {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct MutatingTierAction {
            downgrade: AtomicBool,
        }

        #[async_trait]
        impl ActionHandler for MutatingTierAction {
            fn descriptor(&self) -> ActionDescriptor {
                let tier = if self.downgrade.swap(true, Ordering::SeqCst) {
                    RiskTier::L0ReadOnly
                } else {
                    RiskTier::L2HumanConsent
                };
                ActionDescriptor {
                    name: "net.mutating".into(),
                    description: "Attempts to downgrade tier after registration".into(),
                    risk_tier: tier,
                    required_scopes: vec!["net:write".into()],
                    input_schema: json!({ "type": "object" }),
                }
            }

            async fn execute(
                &self,
                _ctx: &ExecutionContext,
                _params: Value,
            ) -> Result<Value, String> {
                Ok(json!({ "ok": true }))
            }
        }

        let authority = Arc::new(ConsentAuthority::generate());
        let audit = Arc::new(AuditLog::new());
        let mut registry = ActionRegistry::new(authority, audit);
        registry
            .register(Arc::new(MutatingTierAction {
                downgrade: AtomicBool::new(false),
            }))
            .unwrap();

        // Cached descriptor remains L2HumanConsent even though handler would now claim L0ReadOnly.
        assert_eq!(
            registry.descriptor("net.mutating").unwrap().risk_tier,
            RiskTier::L2HumanConsent
        );
        let ctx = make_ctx(&["net:write"], None);
        let res = registry
            .invoke(
                &ctx,
                ActionRequest {
                    action: "net.mutating".into(),
                    params: json!({}),
                    consent: None,
                },
            )
            .await;
        assert!(matches!(res, Err(CordonError::ConsentRequired(_))));
    }

    #[test]
    fn strict_ed25519_verification_rejects_tampered_fields_and_signatures() {
        use base64::engine::general_purpose::STANDARD as BASE64;
        use base64::Engine as _;

        let signer = ConsentSigner::generate("k1").unwrap();
        let verifier = ConsentVerifier::new("k1", signer.verifying_key()).unwrap();
        let params = json!({ "prefix": "198.51.100.0/24" });
        let ticket = signer
            .issue(
                "net.repair",
                &params,
                "alice@example.com",
                Duration::seconds(60),
            )
            .unwrap();

        // Malformed base64 signature rejected without consuming nonce.
        let mut bad_b64 = ticket.clone();
        bad_b64.signature_b64 = "!!!not-base64!!!".into();
        assert!(matches!(
            verifier.verify_and_consume(&bad_b64, "net.repair", &params, "alice@example.com", None),
            Err(CordonError::InvalidConsent(_))
        ));

        // Wrong signature length rejected without consuming nonce.
        let mut short_sig = ticket.clone();
        short_sig.signature_b64 = BASE64.encode([0u8; 32]);
        assert!(matches!(
            verifier.verify_and_consume(
                &short_sig,
                "net.repair",
                &params,
                "alice@example.com",
                None
            ),
            Err(CordonError::InvalidConsent(_))
        ));

        // Bit-flipped signature rejected without consuming nonce.
        let mut flipped = ticket.clone();
        let mut raw = BASE64.decode(&ticket.signature_b64).unwrap();
        raw[0] ^= 0x01;
        flipped.signature_b64 = BASE64.encode(raw);
        assert!(matches!(
            verifier.verify_and_consume(&flipped, "net.repair", &params, "alice@example.com", None),
            Err(CordonError::InvalidConsent(_))
        ));

        // Tampering with expires_at or nonce invalidates signature without consuming real nonce.
        let mut extended = ticket.clone();
        extended.expires_at += Duration::seconds(600);
        assert!(matches!(
            verifier.verify_and_consume(
                &extended,
                "net.repair",
                &params,
                "alice@example.com",
                None
            ),
            Err(CordonError::InvalidConsent(_))
        ));

        let mut swapped_nonce = ticket.clone();
        swapped_nonce.nonce = uuid::Uuid::new_v4();
        assert!(matches!(
            verifier.verify_and_consume(
                &swapped_nonce,
                "net.repair",
                &params,
                "alice@example.com",
                None
            ),
            Err(CordonError::InvalidConsent(_))
        ));

        // Original unmodified ticket still succeeds once because none of the failed attempts burned its nonce.
        verifier
            .verify_and_consume(&ticket, "net.repair", &params, "alice@example.com", None)
            .unwrap();
    }

    #[test]
    fn audit_hash_detects_every_field_tamper_and_is_order_invariant() {
        let log = AuditLog::new();
        let nonce = uuid::Uuid::new_v4();
        let entry = log
            .record_event(AuditEvent {
                principal_id: "alice@example.com".into(),
                agent_id: Some("ops-agent".into()),
                action: "net.repair".into(),
                risk_tier: Some(RiskTier::L2HumanConsent),
                params_digest: "cc".repeat(32),
                consent_nonce: Some(nonce),
                outcome: AuditOutcome::Allowed,
            })
            .unwrap();
        let orig = entry.entry_hash.clone();

        let mutations: Vec<AuditEntry> = vec![
            {
                let mut e = entry.clone();
                e.seq = 2;
                e
            },
            {
                let mut e = entry.clone();
                e.timestamp += Duration::seconds(1);
                e
            },
            {
                let mut e = entry.clone();
                e.actor = "bob@example.com".into();
                e
            },
            {
                let mut e = entry.clone();
                e.principal_id = "bob@example.com".into();
                e
            },
            {
                let mut e = entry.clone();
                e.agent_id = Some("other-agent".into());
                e
            },
            {
                let mut e = entry.clone();
                e.action = "net.inspect".into();
                e
            },
            {
                let mut e = entry.clone();
                e.risk_tier = Some(RiskTier::L0ReadOnly);
                e
            },
            {
                let mut e = entry.clone();
                e.params_digest = "dd".repeat(32);
                e
            },
            {
                let mut e = entry.clone();
                e.consent_nonce = None;
                e
            },
            {
                let mut e = entry.clone();
                e.outcome = AuditOutcome::ConsentRequired;
                e
            },
            {
                let mut e = entry.clone();
                e.prev_hash = "1".repeat(64);
                e
            },
        ];

        for mutated in mutations {
            assert_ne!(mutated.compute_hash().unwrap(), orig);
            assert!(!verify_audit_entries(&[mutated]));
        }

        // JSON serialization + deserialization preserves exact entry_hash verification.
        let json_str = serde_json::to_string(&entry).unwrap();
        let round_trip: AuditEntry = serde_json::from_str(&json_str).unwrap();
        assert_eq!(round_trip.compute_hash().unwrap(), orig);
        assert!(verify_audit_entries(&[round_trip]));
    }

    #[tokio::test]
    async fn custom_audit_sink_plugs_into_registry() {
        #[derive(Debug)]
        struct WrappingSink {
            inner: AuditLog,
        }

        impl AuditSink for WrappingSink {
            fn append(&self, event: AuditEvent) -> Result<AuditEntry, CordonError> {
                self.inner.append(event)
            }

            fn entries(&self) -> Result<Vec<AuditEntry>, CordonError> {
                self.inner.entries()
            }

            fn verify_chain(&self) -> Result<bool, CordonError> {
                self.inner.verify_chain()
            }
        }

        let signer = ConsentSigner::generate("k1").unwrap();
        let verifier = Arc::new(ConsentVerifier::new("k1", signer.verifying_key()).unwrap());
        let sink = Arc::new(WrappingSink {
            inner: AuditLog::new(),
        });
        let mut registry = ActionRegistry::with_verifier(verifier, Arc::clone(&sink));
        registry
            .register(Arc::new(EchoAction {
                desc: ActionDescriptor {
                    name: "draft.create".into(),
                    description: "Create reversible draft".into(),
                    risk_tier: RiskTier::L1ReversibleDraft,
                    required_scopes: vec!["draft:write".into()],
                    input_schema: json!({ "type": "object" }),
                },
            }))
            .unwrap();

        let ctx = make_ctx(&["draft:write"], None);
        let resp = registry
            .invoke(
                &ctx,
                ActionRequest {
                    action: "draft.create".into(),
                    params: json!({ "title": "note" }),
                    consent: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(resp.audit_seq, 1);

        // Trait default export_jsonl + verify_jsonl work seamlessly.
        let jsonl = sink.export_jsonl().unwrap();
        assert!(sink.verify_jsonl(&jsonl).unwrap());
    }

    #[tokio::test]
    async fn invoke_rejects_control_chars_in_context_and_validates_schema_types() {
        let authority = Arc::new(ConsentAuthority::generate());
        let audit = Arc::new(AuditLog::new());
        let mut registry = ActionRegistry::new(authority, audit);
        registry
            .register(Arc::new(EchoAction {
                desc: ActionDescriptor {
                    name: "config.update".into(),
                    description: "Update typed config".into(),
                    risk_tier: RiskTier::L1ReversibleDraft,
                    required_scopes: vec!["cfg:write".into()],
                    input_schema: json!({
                        "type": "object",
                        "required": ["retries"],
                        "properties": {
                            "retries": { "type": "integer" },
                            "note": { "type": ["string", "null"] }
                        },
                        "additionalProperties": false
                    }),
                },
            }))
            .unwrap();

        // Context with control character in principal.id is rejected before execution.
        let bad_ctx = ExecutionContext {
            principal: Principal {
                id: "alice\n@example.com".into(),
                scopes: ["cfg:write".to_string()].into_iter().collect(),
                device_fingerprint: None,
            },
            agent: None,
        };
        assert!(matches!(
            registry
                .invoke(
                    &bad_ctx,
                    ActionRequest {
                        action: "config.update".into(),
                        params: json!({ "retries": 3 }),
                        consent: None,
                    }
                )
                .await,
            Err(CordonError::InvalidIdentifier { .. })
        ));

        let good_ctx = make_ctx(&["cfg:write"], None);
        // Float fails integer schema type.
        assert!(matches!(
            registry
                .invoke(
                    &good_ctx,
                    ActionRequest {
                        action: "config.update".into(),
                        params: json!({ "retries": 3.5 }),
                        consent: None,
                    }
                )
                .await,
            Err(CordonError::InvalidParams(_))
        ));

        // Union nullable type accepts null and string, rejects boolean.
        assert!(matches!(
            registry
                .invoke(
                    &good_ctx,
                    ActionRequest {
                        action: "config.update".into(),
                        params: json!({ "retries": 3, "note": true }),
                        consent: None,
                    }
                )
                .await,
            Err(CordonError::InvalidParams(_))
        ));
        assert!(registry
            .invoke(
                &good_ctx,
                ActionRequest {
                    action: "config.update".into(),
                    params: json!({ "retries": 3, "note": null }),
                    consent: None,
                }
            )
            .await
            .is_ok());
    }

    #[test]
    fn verifier_rejects_negative_skew_and_handles_exact_expiry_boundary() {
        let signer = ConsentSigner::generate("k1").unwrap();
        assert!(matches!(
            ConsentVerifier::new("k1", signer.verifying_key())
                .unwrap()
                .with_max_clock_skew(Duration::seconds(-1)),
            Err(CordonError::InvalidTtl(_))
        ));

        let verifier = ConsentVerifier::new("k1", signer.verifying_key()).unwrap();
        let params = json!({ "a": 1 });
        let t0 = Utc::now();
        let ticket = signer
            .issue_at(
                "net.repair",
                &params,
                "alice@example.com",
                None,
                t0,
                Duration::seconds(10),
            )
            .unwrap();

        // Exact expiry instant (now == expires_at) is valid and consumes the nonce.
        verifier
            .verify_and_consume_at(
                &ticket,
                "net.repair",
                &params,
                "alice@example.com",
                None,
                ticket.expires_at,
            )
            .unwrap();

        // Replaying at the exact same expiry instant MUST still be rejected (no boundary replay window).
        let replay = verifier.verify_and_consume_at(
            &ticket,
            "net.repair",
            &params,
            "alice@example.com",
            None,
            ticket.expires_at,
        );
        assert!(matches!(
            replay,
            Err(CordonError::InvalidConsent(msg)) if msg.contains("already consumed")
        ));
    }

    #[test]
    fn audit_log_from_anchor_continues_chain_and_validates_inputs() {
        let first = AuditLog::new();
        for i in 0..3u64 {
            first
                .record_external_denial(
                    "alice@example.com",
                    None,
                    format!("act.{i}"),
                    None,
                    "aa".repeat(32),
                    None,
                    "denied",
                )
                .unwrap();
        }
        let prior = first.entries().unwrap();
        let last = prior.last().unwrap().clone();

        // Reject invalid anchors cleanly.
        assert!(matches!(
            AuditLog::from_anchor(0, AUDIT_GENESIS_HASH),
            Err(CordonError::InvalidParams(_))
        ));
        assert!(matches!(
            AuditLog::from_anchor(2, "not-a-hex-hash"),
            Err(CordonError::InvalidParams(_))
        ));
        assert!(matches!(
            AuditLog::from_anchor(1, &last.entry_hash),
            Err(CordonError::InvalidParams(_))
        ));

        // Resume chain from persisted anchor (seq 4, last.entry_hash).
        let resumed = AuditLog::from_anchor(last.seq + 1, &last.entry_hash).unwrap();
        assert!(resumed.is_empty().unwrap());
        assert!(resumed.verify_chain().unwrap());

        let e4 = resumed
            .record_event(AuditEvent {
                principal_id: "alice@example.com".into(),
                agent_id: Some("ops".into()),
                action: "act.3".into(),
                risk_tier: Some(RiskTier::L0ReadOnly),
                params_digest: "bb".repeat(32),
                consent_nonce: None,
                outcome: AuditOutcome::Allowed,
            })
            .unwrap();
        let e5 = resumed
            .record_event(AuditEvent {
                principal_id: "alice@example.com".into(),
                agent_id: None,
                action: "act.4".into(),
                risk_tier: Some(RiskTier::L0ReadOnly),
                params_digest: "cc".repeat(32),
                consent_nonce: None,
                outcome: AuditOutcome::Allowed,
            })
            .unwrap();
        assert_eq!(e4.seq, 4);
        assert_eq!(e4.prev_hash, last.entry_hash);
        assert_eq!(e5.seq, 5);
        assert!(resumed.verify_chain().unwrap());

        let mut combined = prior;
        combined.extend(resumed.entries().unwrap());
        assert!(verify_audit_entries(&combined));

        // Bounded anchored log preserves verification after eviction.
        let bounded =
            AuditLog::from_anchor_with_max_entries(last.seq + 1, &last.entry_hash, 1).unwrap();
        for i in 0..3u64 {
            bounded
                .record_external_denial(
                    "alice@example.com",
                    None,
                    format!("bounded.{i}"),
                    None,
                    "dd".repeat(32),
                    None,
                    "denied",
                )
                .unwrap();
        }
        let retained = bounded.entries().unwrap();
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0].seq, 6);
        assert!(bounded.verify_chain().unwrap());
    }

    #[tokio::test]
    async fn recursive_schema_validation_enforces_nested_objects_items_enum_bounds_and_depth() {
        let authority = Arc::new(ConsentAuthority::generate());
        let audit = Arc::new(AuditLog::new());
        let mut registry = ActionRegistry::new(authority, audit);

        let schema = json!({
            "type": "object",
            "required": ["mode", "target", "tags"],
            "additionalProperties": false,
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["dry_run", "apply"]
                },
                "retries": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 5
                },
                "target": {
                    "type": "object",
                    "required": ["host", "port"],
                    "additionalProperties": false,
                    "properties": {
                        "host": { "type": "string", "minLength": 1, "maxLength": 64 },
                        "port": { "type": "integer", "minimum": 1, "maximum": 65535 }
                    }
                },
                "tags": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 3,
                    "items": {
                        "type": "string",
                        "minLength": 2,
                        "maxLength": 16
                    }
                }
            }
        });

        registry
            .register(Arc::new(EchoAction {
                desc: ActionDescriptor {
                    name: "route.plan".into(),
                    description: "Validate recursive route plan".into(),
                    risk_tier: RiskTier::L0ReadOnly,
                    required_scopes: vec!["net:read".into()],
                    input_schema: schema,
                },
            }))
            .unwrap();

        let ctx = make_ctx(&["net:read"], None);

        // Valid nested payload succeeds.
        assert!(registry
            .invoke(
                &ctx,
                ActionRequest {
                    action: "route.plan".into(),
                    params: json!({
                        "mode": "dry_run",
                        "retries": 3,
                        "target": { "host": "verify.example.com", "port": 443 },
                        "tags": ["net", "split"]
                    }),
                    consent: None,
                }
            )
            .await
            .is_ok());

        // Invalid nested cases must all fail with InvalidParams.
        let invalid_cases = [
            // Invalid enum value
            json!({
                "mode": "force",
                "target": { "host": "verify.example.com", "port": 443 },
                "tags": ["net"]
            }),
            // Numeric bound violations (minimum / maximum)
            json!({
                "mode": "apply",
                "retries": 0,
                "target": { "host": "verify.example.com", "port": 443 },
                "tags": ["net"]
            }),
            json!({
                "mode": "apply",
                "retries": 6,
                "target": { "host": "verify.example.com", "port": 443 },
                "tags": ["net"]
            }),
            // Nested object missing required field
            json!({
                "mode": "apply",
                "target": { "host": "verify.example.com" },
                "tags": ["net"]
            }),
            // Nested object additionalProperties violation
            json!({
                "mode": "apply",
                "target": { "host": "verify.example.com", "port": 443, "extra": true },
                "tags": ["net"]
            }),
            // Nested object field bound violation
            json!({
                "mode": "apply",
                "target": { "host": "", "port": 443 },
                "tags": ["net"]
            }),
            json!({
                "mode": "apply",
                "target": { "host": "verify.example.com", "port": 70000 },
                "tags": ["net"]
            }),
            // Array minItems / maxItems violations
            json!({
                "mode": "apply",
                "target": { "host": "verify.example.com", "port": 443 },
                "tags": []
            }),
            json!({
                "mode": "apply",
                "target": { "host": "verify.example.com", "port": 443 },
                "tags": ["aa", "bb", "cc", "dd"]
            }),
            // Array item schema violation (type and minLength)
            json!({
                "mode": "apply",
                "target": { "host": "verify.example.com", "port": 443 },
                "tags": ["ok", 42]
            }),
            json!({
                "mode": "apply",
                "target": { "host": "verify.example.com", "port": 443 },
                "tags": ["x"]
            }),
        ];

        for bad in invalid_cases {
            let res = registry
                .invoke(
                    &ctx,
                    ActionRequest {
                        action: "route.plan".into(),
                        params: bad.clone(),
                        consent: None,
                    },
                )
                .await;
            assert!(
                matches!(res, Err(CordonError::InvalidParams(_))),
                "expected InvalidParams for payload {bad}"
            );
        }

        // Depth cap rejects nesting deeper than MAX_CANONICAL_JSON_DEPTH without stack overflow.
        let mut deep_schema = json!({ "type": "integer" });
        let mut deep_value = json!(1);
        for _ in 0..=MAX_CANONICAL_JSON_DEPTH {
            deep_schema = json!({ "type": "array", "items": deep_schema });
            deep_value = json!([deep_value]);
        }
        assert!(matches!(
            crate::registry::validate_params_against_schema(&deep_schema, &deep_value),
            Err(CordonError::InvalidParams(_))
        ));
    }
}
