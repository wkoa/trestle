//! Runnable headless Tauri 2 Cordon bridge walkthrough.
//!
//! Demonstrates server-side HITL consent holding, principal isolation, TOCTOU scope
//! revocation enforcement, rejection auditing, L3 hard-deny, and SHA-256 audit JSONL
//! verification without requiring GTK, WebKit, or Tauri runtime binaries.
//!
//! Run with:
//! `cargo run -p cordon-tauri-bridge --example tauri_bridge_demo`

use std::collections::BTreeSet;
use std::error::Error;
use std::sync::Arc;

use async_trait::async_trait;
use cordon_core::{
    verify_audit_jsonl, ActionDescriptor, ActionHandler, ActionRegistry, AgentIdentity, AuditLog,
    ConsentAuthority, CordonError, ExecutionContext, Principal, RiskTier,
};
use cordon_tauri_bridge::{BridgeError, ConsentDecisionRequest, InvokeOutcome, TauriCordonBridge};
use serde_json::{json, Value};

struct InspectAdapterAction;

#[async_trait]
impl ActionHandler for InspectAdapterAction {
    fn descriptor(&self) -> ActionDescriptor {
        ActionDescriptor {
            name: "net.inspect".into(),
            description: "Inspect active workstation network adapters".into(),
            risk_tier: RiskTier::L0ReadOnly,
            required_scopes: vec!["net:read".into()],
            input_schema: json!({ "type": "object" }),
        }
    }

    async fn execute(&self, _ctx: &ExecutionContext, _params: Value) -> Result<Value, String> {
        Ok(json!({
            "adapter": "en0",
            "address": "192.0.2.25",
            "gateway": "192.0.2.1",
            "probe": "verify.example.com"
        }))
    }
}

struct RepairSplitRouteAction;

#[async_trait]
impl ActionHandler for RepairSplitRouteAction {
    fn descriptor(&self) -> ActionDescriptor {
        ActionDescriptor {
            name: "net.repair".into(),
            description: "Apply a scoped split-tunnel route repair".into(),
            risk_tier: RiskTier::L2HumanConsent,
            required_scopes: vec!["net:write".into()],
            input_schema: json!({
                "type": "object",
                "required": ["prefix", "next_hop"],
                "properties": {
                    "prefix": { "type": "string" },
                    "next_hop": { "type": "string" }
                },
                "additionalProperties": false
            }),
        }
    }

    async fn execute(&self, _ctx: &ExecutionContext, params: Value) -> Result<Value, String> {
        Ok(json!({
            "applied": true,
            "prefix": params["prefix"],
            "next_hop": params["next_hop"]
        }))
    }
}

struct ExportKeysAction;

#[async_trait]
impl ActionHandler for ExportKeysAction {
    fn descriptor(&self) -> ActionDescriptor {
        ActionDescriptor {
            name: "keys.export".into(),
            description: "Export raw signing keys (hard-forbidden)".into(),
            risk_tier: RiskTier::L3Forbidden,
            required_scopes: vec![],
            input_schema: json!({ "type": "object" }),
        }
    }

    async fn execute(&self, _ctx: &ExecutionContext, _params: Value) -> Result<Value, String> {
        Err("L3 action must never execute".into())
    }
}

fn make_ctx(principal_id: &str, scopes: &[&str]) -> ExecutionContext {
    let scope_set: BTreeSet<String> = scopes.iter().map(|s| (*s).to_string()).collect();
    ExecutionContext {
        principal: Principal {
            id: principal_id.into(),
            scopes: scope_set.clone(),
            device_fingerprint: Some("demo-workstation-01".into()),
        },
        agent: Some(AgentIdentity {
            id: "desktop-assistant".into(),
            allowed_scopes: scope_set,
        }),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let consent = Arc::new(ConsentAuthority::generate());
    let audit = Arc::new(AuditLog::new());
    let mut registry = ActionRegistry::new(Arc::clone(&consent), Arc::clone(&audit));
    registry.register(Arc::new(InspectAdapterAction))?;
    registry.register(Arc::new(RepairSplitRouteAction))?;
    registry.register(Arc::new(ExportKeysAction))?;

    let bridge = TauriCordonBridge::try_new(Arc::new(registry), consent)?;
    let alice = make_ctx("alice@example.com", &["net:read", "net:write"]);
    let bob = make_ctx("bob@example.com", &["net:read", "net:write"]);

    // 1. L0 executes directly.
    let l0 = bridge
        .invoke(&alice, "net.inspect".into(), json!({}))
        .await?;
    let InvokeOutcome::Completed { audit_seq, .. } = l0 else {
        return Err("expected L0 action to complete immediately".into());
    };
    println!("[1/6] L0 net.inspect -> completed (audit_seq={audit_seq})");

    // 2. L2 creates a server-side pending consent prompt.
    let repair_params = json!({
        "prefix": "198.51.100.0/24",
        "next_hop": "192.0.2.1"
    });
    let pending_outcome = bridge
        .invoke(&alice, "net.repair".into(), repair_params.clone())
        .await?;
    let InvokeOutcome::ConsentRequired { prompt } = pending_outcome else {
        return Err("expected L2 action to request consent".into());
    };
    let digest_prefix: String = prompt.params_digest.chars().take(16).collect();
    println!(
        "[2/6] L2 net.repair -> pending prompt {} (sha256={digest_prefix}...)",
        prompt.request_id
    );

    // 3. Cross-principal approval attempt fails closed without consuming the prompt.
    let wrong_approver = bridge
        .resolve_consent(
            &bob,
            ConsentDecisionRequest {
                request_id: prompt.request_id,
                approved: true,
            },
        )
        .await;
    if !matches!(wrong_approver, Err(BridgeError::ApproverMismatch { .. })) {
        return Err("expected ApproverMismatch for bob@example.com".into());
    }
    println!("[3/6] Cross-principal approval by bob@example.com -> blocked & audited");

    // 4. TOCTOU scope revocation check: if Alice loses net:write before approving, execution fails closed.
    let revoked_alice = make_ctx("alice@example.com", &["net:read"]);
    let toctou = bridge
        .resolve_consent(
            &revoked_alice,
            ConsentDecisionRequest {
                request_id: prompt.request_id,
                approved: true,
            },
        )
        .await;
    if !matches!(
        toctou,
        Err(BridgeError::Cordon(CordonError::InsufficientScopes { .. }))
    ) {
        return Err("expected InsufficientScopes after TOCTOU scope revocation".into());
    }
    println!("[4/6] TOCTOU scope revocation -> blocked at execution time");

    // 5. Fresh L2 prompt approved by Alice with valid scopes executes cleanly via Rust-minted ticket.
    let second_outcome = bridge
        .invoke(&alice, "net.repair".into(), repair_params)
        .await?;
    let InvokeOutcome::ConsentRequired { prompt: p2 } = second_outcome else {
        return Err("expected second L2 prompt".into());
    };
    let approved = bridge
        .resolve_consent(
            &alice,
            ConsentDecisionRequest {
                request_id: p2.request_id,
                approved: true,
            },
        )
        .await?
        .ok_or("expected approved action response")?;
    println!(
        "[5/6] L2 approved by alice@example.com -> applied={} (audit_seq={})",
        approved.output["applied"], approved.audit_seq
    );

    // 6. L3 hard-deny + audit chain & JSONL export verification.
    let l3 = bridge.invoke(&alice, "keys.export".into(), json!({})).await;
    if !matches!(
        l3,
        Err(BridgeError::Cordon(CordonError::ForbiddenAction(_)))
    ) {
        return Err("expected L3 ForbiddenAction".into());
    }
    let intact = bridge.verify_audit_chain()?;
    let jsonl = bridge.export_audit_jsonl()?;
    let jsonl_intact = verify_audit_jsonl(&jsonl)?;
    if !intact || !jsonl_intact {
        return Err("audit chain or JSONL verification failed".into());
    }
    println!(
        "[6/6] L3 keys.export -> hard-denied; audit chain verified ({} entries, jsonl_intact={jsonl_intact})",
        bridge.audit_entries()?.len()
    );
    Ok(())
}
