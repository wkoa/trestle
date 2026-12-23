//! Runnable end-to-end Waybook + Cordon example:
//! parses a sanitized RFC 5737 network diagnostic SOP, executes L0 read-only steps
//! and audited agentic reasoning, suspends at a `human_gate`, demonstrates fail-closed
//! `ConsentRequired` without an Ed25519 ticket, issues a single-use agent-bound
//! `ConsentTicket`, resumes cleanly with cryptographic `StepTrace` -> `AuditLog` linkage,
//! proves replay rejection, and verifies the full SHA-256 audit hash chain.

use std::collections::BTreeSet;
use std::process::ExitCode;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Duration;
use cordon_core::{
    ActionDescriptor, ActionHandler, ActionRegistry, AgentIdentity, AuditLog, ConsentAuthority,
    ExecutionContext, Principal, RiskTier,
};
use serde_json::{json, Value};
use waybook_cordon::{CordonStepExecutor, DeterministicEchoReasoner};
use waybook_runtime::{RunCheckpoint, RunState, SopRunner, StepOutcome};
use waybook_spec::parse_sop;

const NETWORK_SOP_MD: &str = r#"---
id: sop-network-split-diagnose
title: "Diagnose Split-Tunnel Reachability (RFC 5737 Demo)"
version: "0.1.0"
owner: "@netops-maintainers"
review_cycle_days: 90
risk_tier: l2_human_consent
allowed_tools:
  - local.net.inspect_links
  - local.net.probe_endpoint
  - local.net.apply_split_route
triggers:
  - "protected subnet unreachable"
escalation: "@netops-oncall"
---

# Split-Tunnel Reachability Triage

Sanitized reference SOP using RFC 5737 documentation prefixes (`198.51.100.0/24`, `192.0.2.1`).

## Step inspect_links: Collect Active Physical Adapters
- kind: deterministic
- obligation: MUST
- tool: local.net.inspect_links

Read active hardware network adapters, metrics, and gateway addresses without mutating routes.

## Step probe_office: Verify Direct Office Path
- kind: deterministic
- obligation: MUST
- tool: local.net.probe_endpoint

Probe the configured office TLS verifier endpoint (`verify.example.com:443`).

## Step summarize: Produce Diagnosis
- kind: agentic
- obligation: MUST

Summarize reachability findings and recommend whether split-route repair is required.

## Step human_confirm: Confirm Route Repair
- kind: human_gate
- obligation: MUST

Present target prefix `198.51.100.0/24` and require explicit operator consent before applying route changes.

## Step apply_route: Apply Minimal Split Route
- kind: deterministic
- obligation: MUST
- tool: local.net.apply_split_route

Apply only the approved split-tunnel prefix without altering the default gateway.
"#;

struct DemoToolHandler {
    desc: ActionDescriptor,
    response: Value,
}

#[async_trait]
impl ActionHandler for DemoToolHandler {
    fn descriptor(&self) -> ActionDescriptor {
        self.desc.clone()
    }

    async fn execute(&self, _ctx: &ExecutionContext, _params: Value) -> Result<Value, String> {
        Ok(self.response.clone())
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    match run_demo().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ERROR: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run_demo() -> Result<(), String> {
    let spec = parse_sop(NETWORK_SOP_MD).map_err(|e| e.to_string())?;

    let authority = Arc::new(ConsentAuthority::generate());
    let audit = Arc::new(AuditLog::new());
    let mut registry = ActionRegistry::new(Arc::clone(&authority), Arc::clone(&audit));

    registry
        .register(Arc::new(DemoToolHandler {
            desc: ActionDescriptor {
                name: "local.net.inspect_links".into(),
                description: "Inspect active physical network adapters".into(),
                risk_tier: RiskTier::L0ReadOnly,
                required_scopes: vec!["net:read".into()],
                input_schema: json!({ "type": "object" }),
            },
            response: json!({
                "adapter": "eth0",
                "gateway": "192.0.2.1",
                "metric": 10,
            }),
        }))
        .map_err(|e| e.to_string())?;

    registry
        .register(Arc::new(DemoToolHandler {
            desc: ActionDescriptor {
                name: "local.net.probe_endpoint".into(),
                description: "Probe office TLS verifier endpoint".into(),
                risk_tier: RiskTier::L0ReadOnly,
                required_scopes: vec!["net:read".into()],
                input_schema: json!({ "type": "object" }),
            },
            response: json!({
                "endpoint": "verify.example.com:443",
                "direct_reachable": false,
            }),
        }))
        .map_err(|e| e.to_string())?;

    registry
        .register(Arc::new(DemoToolHandler {
            desc: ActionDescriptor {
                name: "local.net.apply_split_route".into(),
                description: "Apply minimal split-tunnel prefix route".into(),
                risk_tier: RiskTier::L2HumanConsent,
                required_scopes: vec!["net:write".into()],
                input_schema: json!({ "type": "object" }),
            },
            response: json!({
                "applied_prefix": "198.51.100.0/24",
                "status": "applied",
            }),
        }))
        .map_err(|e| e.to_string())?;

    let scopes = BTreeSet::from(["net:read".to_string(), "net:write".to_string()]);
    let ctx = ExecutionContext {
        principal: Principal {
            id: "alice@example.com".into(),
            scopes: scopes.clone(),
            device_fingerprint: Some("edge-host-01".into()),
        },
        agent: Some(AgentIdentity {
            id: "waybook-runner".into(),
            allowed_scopes: scopes,
        }),
    };

    let executor = CordonStepExecutor::new(Arc::new(registry), ctx, DeterministicEchoReasoner);
    let runner = SopRunner::new(executor.clone());

    // 1. Start SOP: L0 read-only steps + audited agentic diagnosis -> suspends at human_gate.
    let initial_ctx = json!({
        "target_prefix": "198.51.100.0/24",
        "verifier": "verify.example.com:443",
    });
    let (paused, checkpoint) = runner
        .start(&spec, initial_ctx)
        .await
        .map_err(|e| e.to_string())?;
    let checkpoint = checkpoint.ok_or("expected checkpoint at human_gate")?;
    println!(
        "1. Run {} suspended at step '{}' after {} completed steps.",
        paused.run_id,
        checkpoint.suspended_step_id,
        paused.steps.len()
    );

    // Round-trip checkpoint through JSON to simulate durable persistence across pause/resume.
    let checkpoint_json = serde_json::to_string(&checkpoint).map_err(|e| e.to_string())?;
    let persisted_cp: RunCheckpoint =
        serde_json::from_str(&checkpoint_json).map_err(|e| e.to_string())?;

    // 2. Fail-closed proof: resuming into L2 tool WITHOUT an Ed25519 ticket emits ConsentRequired.
    let decision = executor.approved_decision();
    executor
        .verify_human_decision(&decision)
        .map_err(|e| e.to_string())?;

    let (without_ticket, _) = runner
        .resume(&spec, persisted_cp.clone(), decision.clone())
        .await
        .map_err(|e| e.to_string())?;
    let l2_missing = without_ticket
        .steps
        .last()
        .ok_or("expected L2 step trace on missing consent")?;
    match &l2_missing.outcome {
        StepOutcome::ConsentRequired {
            action,
            params_digest,
            principal_id,
            ..
        } => {
            println!(
                "2. Fail-closed verified: '{action}' blocked with ConsentRequired for '{principal_id}' (digest={}..).",
                &params_digest[..16.min(params_digest.len())]
            );
        }
        other => {
            return Err(format!(
                "expected StepOutcome::ConsentRequired without ticket, got {other:?}"
            ));
        }
    }

    // 3. Issue a single-use Ed25519 ticket bound to (action, params, principal, agent).
    let ticket = authority
        .issue_for_agent(
            "local.net.apply_split_route",
            &persisted_cp.context,
            "alice@example.com",
            Some("waybook-runner".into()),
            Duration::seconds(60),
        )
        .map_err(|e| e.to_string())?;
    let issued_nonce = ticket.nonce.to_string();

    // Attach strictly scoped to (run_id, "apply_route") so no other run can consume it.
    executor
        .attach_consent_for_step(persisted_cp.run_id, "apply_route", ticket.clone())
        .map_err(|e| e.to_string())?;

    // 4. Resume cleanly with Ed25519 consent attached.
    let (completed, next_cp) = runner
        .resume(&spec, persisted_cp.clone(), decision.clone())
        .await
        .map_err(|e| e.to_string())?;
    if completed.state != RunState::Completed || next_cp.is_some() {
        return Err(format!("expected Completed run, got {:?}", completed.state));
    }
    let apply_trace = completed
        .steps
        .last()
        .ok_or("missing apply_route step trace")?;
    println!(
        "3. Run completed with L2 audit linkage: seq={:?}, hash={:?}, consent_nonce={:?}.",
        apply_trace.audit_seq,
        apply_trace
            .audit_hash
            .as_deref()
            .map(|h| &h[..16.min(h.len())]),
        apply_trace.consent_nonce
    );
    if apply_trace.consent_nonce.as_deref() != Some(issued_nonce.as_str()) {
        return Err("L2 step trace consent_nonce did not match issued ticket".into());
    }

    // 5. Prove single-use replay rejection using the already-consumed ticket.
    executor
        .attach_consent_for_step(persisted_cp.run_id, "apply_route", ticket)
        .map_err(|e| e.to_string())?;
    let (replayed, _) = runner
        .resume(&spec, persisted_cp, decision)
        .await
        .map_err(|e| e.to_string())?;
    match &replayed.state {
        RunState::Escalated { step_id, reason } if reason.contains("already consumed") => {
            println!("4. Replay rejection verified at step '{step_id}': {reason}");
        }
        other => {
            return Err(format!(
                "expected replay rejection escalation, got {other:?}"
            ));
        }
    }

    // 6. Verify the entire SHA-256 hash-chained Cordon audit log.
    let chain_ok = audit.verify_chain().map_err(|e| e.to_string())?;
    let entries = audit.entries().map_err(|e| e.to_string())?;
    if !chain_ok {
        return Err("Cordon audit hash chain verification failed".into());
    }
    println!(
        "5. Cordon SHA-256 audit chain verified cleanly across {} entries.",
        entries.len()
    );
    Ok(())
}
