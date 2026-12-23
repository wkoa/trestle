//! Waybook Cordon: optional adapter implementing [`waybook_runtime::StepExecutor`]
//! on top of [`cordon_core::ActionRegistry`] with pluggable [`AgentReasoner`] hooks,
//! cross-run isolated single-use Ed25519 [`ConsentTicket`] attachment, structured
//! consent challenges, and cryptographic SHA-256 audit-log linkage on every executed step.
//!
//! # Security Properties
//!
//! - **Cross-Run & Per-Parameter Ticket Isolation**: Attached Ed25519 consent tickets are
//!   keyed either strictly by `(run_id, step_id)` via [`CordonStepExecutor::attach_consent_for_step`]
//!   or content-addressed by `(action, params_digest)` via [`CordonStepExecutor::attach_consent`],
//!   preventing concurrent SOP runs or distinct parameter payloads from stealing or clobbering
//!   one another's single-use tickets.
//! - **No Silent Overwrites**: Attempting to attach a second ticket into an already-occupied
//!   slot fails closed with [`CordonExecutorError::DuplicateTicket`].
//! - **L2-Only Consumption**: Attached consent tickets are only looked up and consumed when
//!   invoking an action whose cached descriptor has [`RiskTier::L2HumanConsent`].
//! - **Structured Challenge & Audit Linkage**: Missing consent returns a typed
//!   [`StepExecutionError::ConsentRequired`] preserving `action`, `summary`, `params_digest`,
//!   and `principal_id`; every executed tool and agentic step records `audit_seq`, `audit_hash`,
//!   and (for L2 actions) `consent_nonce` on [`StepExecutionOutput`].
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
//!     ActionDescriptor, ActionHandler, ActionRegistry, AuditLog, ConsentAuthority,
//!     ExecutionContext, Principal, RiskTier,
//! };
//! use serde_json::{json, Value};
//! use waybook_cordon::{CordonStepExecutor, DeterministicEchoReasoner};
//! use waybook_runtime::{RunState, SopRunner};
//! use waybook_spec::parse_sop;
//!
//! struct RouteRepair;
//!
//! #[async_trait]
//! impl ActionHandler for RouteRepair {
//!     fn descriptor(&self) -> ActionDescriptor {
//!         ActionDescriptor {
//!             name: "local.net.apply_split_route".into(),
//!             description: "Apply minimal split-tunnel prefix route".into(),
//!             risk_tier: RiskTier::L2HumanConsent,
//!             required_scopes: vec!["net:write".into()],
//!             input_schema: json!({ "type": "object" }),
//!         }
//!     }
//!
//!     async fn execute(&self, _ctx: &ExecutionContext, _params: Value) -> Result<Value, String> {
//!         Ok(json!({ "status": "applied", "prefix": "198.51.100.0/24" }))
//!     }
//! }
//!
//! let sop_md = concat!(
//!     "---\n",
//!     "id: sop-doc-cordon\n",
//!     "title: \"Doc Cordon Example\"\n",
//!     "version: \"1.0.0\"\n",
//!     "owner: \"@ops\"\n",
//!     "review_cycle_days: 30\n",
//!     "risk_tier: l2_human_consent\n",
//!     "allowed_tools: [local.net.apply_split_route]\n",
//!     "---\n\n",
//!     "## Step confirm: Confirm Route Repair\n",
//!     "- kind: human_gate\n\n",
//!     "Approve applying prefix 198.51.100.0/24.\n\n",
//!     "## Step apply: Apply Split Route\n",
//!     "- kind: deterministic\n",
//!     "- tool: local.net.apply_split_route\n\n",
//!     "Apply route.\n",
//! );
//! let spec = parse_sop(sop_md).unwrap();
//!
//! let rt = tokio::runtime::Builder::new_current_thread()
//!     .enable_all()
//!     .build()
//!     .unwrap();
//! rt.block_on(async {
//!     let authority = Arc::new(ConsentAuthority::generate());
//!     let audit = Arc::new(AuditLog::new());
//!     let mut registry = ActionRegistry::new(Arc::clone(&authority), Arc::clone(&audit));
//!     registry.register(Arc::new(RouteRepair)).unwrap();
//!
//!     let ctx = ExecutionContext {
//!         principal: Principal {
//!             id: "alice@example.com".into(),
//!             scopes: BTreeSet::from(["net:write".into()]),
//!             device_fingerprint: None,
//!         },
//!         agent: None,
//!     };
//!
//!     let executor = CordonStepExecutor::new(Arc::new(registry), ctx, DeterministicEchoReasoner);
//!     let runner = SopRunner::new(executor.clone());
//!
//!     let (_paused, cp) = runner
//!         .start(&spec, json!({ "prefix": "198.51.100.0/24" }))
//!         .await
//!         .unwrap();
//!     let cp = cp.unwrap();
//!
//!     let ticket = authority
//!         .issue(
//!             "local.net.apply_split_route",
//!             &cp.context,
//!             "alice@example.com",
//!             Duration::seconds(60),
//!         )
//!         .unwrap();
//!     executor
//!         .attach_consent_for_step(cp.run_id, "apply", ticket)
//!         .unwrap();
//!
//!     let decision = executor.approved_decision();
//!     executor.verify_human_decision(&decision).unwrap();
//!
//!     let (done, _) = runner.resume(&spec, cp, decision).await.unwrap();
//!     assert_eq!(done.state, RunState::Completed);
//!     assert!(done.steps[1].audit_hash.is_some());
//!     assert!(done.steps[1].consent_nonce.is_some());
//!     assert!(audit.verify_chain().unwrap());
//! });
//! ```

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use cordon_core::{
    canonical_json_digest, ActionRegistry, ActionRequest, AuditEvent, AuditOutcome, ConsentTicket,
    CordonError, ExecutionContext, RiskTier,
};
use serde_json::{json, Value};
use thiserror::Error;
use uuid::Uuid;
use waybook_runtime::{
    HumanDecision, StepExecutionError, StepExecutionOutput, StepExecutor, StepInvocation,
};
use waybook_spec::SopStep;

/// Errors returned by [`CordonStepExecutor`] consent management and approver validation helpers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CordonExecutorError {
    /// Internal consent vault mutex was poisoned.
    #[error("consent store lock poisoned")]
    LockPoisoned,
    /// An unused consent ticket is already stored in the target slot.
    #[error("a consent ticket is already attached for {slot}")]
    DuplicateTicket {
        /// Human-readable description of the occupied consent slot.
        slot: String,
    },
    /// Supplied step identifier was empty or whitespace-only.
    #[error("step identifier must not be empty")]
    InvalidStepId,
    /// Supplied consent ticket metadata was incomplete.
    #[error("invalid consent ticket metadata: {0}")]
    InvalidTicket(String),
    /// Human decision did not specify an approver identity.
    #[error("human decision must specify a non-empty approver identity")]
    MissingApprover,
    /// Human decision approver did not match the executor's authenticated principal.
    #[error("approver '{approver}' does not match authenticated principal '{expected_principal}'")]
    ApproverMismatch {
        /// Approver supplied in [`HumanDecision`].
        approver: String,
        /// Authenticated principal bound to the [`CordonStepExecutor`].
        expected_principal: String,
    },
}

/// Pluggable reasoning backend for `StepKind::Agentic` SOP steps.
#[async_trait]
pub trait AgentReasoner: Send + Sync {
    /// Produces structured JSON output for an agentic SOP step given its
    /// [`StepInvocation`] metadata (`run_id`, `sop_id`, `sop_version`, `step_id`,
    /// `allowed_tools`), step definition, and accumulated workflow context.
    async fn reason(
        &self,
        invocation: &StepInvocation,
        step: &SopStep,
        context: &Value,
    ) -> Result<Value, String>;
}

/// Deterministic built-in [`AgentReasoner`] for tests, dry-runs, and offline mocks.
#[derive(Debug, Clone, Copy, Default)]
pub struct DeterministicEchoReasoner;

#[async_trait]
impl AgentReasoner for DeterministicEchoReasoner {
    async fn reason(
        &self,
        invocation: &StepInvocation,
        step: &SopStep,
        context: &Value,
    ) -> Result<Value, String> {
        let mut keys = Vec::new();
        if let Some(obj) = context.as_object() {
            keys.extend(obj.keys().cloned());
            keys.sort();
        }
        let step_id = &step.id;
        Ok(json!({
            "run_id": invocation.run_id.to_string(),
            "sop_id": invocation.sop_id,
            "step_id": step_id,
            "title": step.title,
            "summary": format!("deterministic analysis for '{step_id}'"),
            "allowed_tools": invocation.allowed_tools,
            "observed_keys": keys,
        }))
    }
}

#[derive(Default)]
struct ConsentVault {
    /// Strict per-run, per-step consent tickets keyed by `(run_id, step_id)`.
    by_step: HashMap<(Uuid, String), ConsentTicket>,
    /// Content-addressed consent tickets keyed by `(action, params_digest)`.
    by_action_digest: HashMap<(String, String), ConsentTicket>,
}

/// Bridges [`waybook_runtime::StepExecutor`] tool and agent invocations onto a
/// Cordon [`ActionRegistry`] with isolated single-use Ed25519 [`ConsentTicket`]
/// attachment and SHA-256 audit-chain linkage.
pub struct CordonStepExecutor<R> {
    registry: Arc<ActionRegistry>,
    context: ExecutionContext,
    reasoner: Arc<R>,
    consents: Arc<Mutex<ConsentVault>>,
}

impl<R> Clone for CordonStepExecutor<R> {
    fn clone(&self) -> Self {
        Self {
            registry: Arc::clone(&self.registry),
            context: self.context.clone(),
            reasoner: Arc::clone(&self.reasoner),
            consents: Arc::clone(&self.consents),
        }
    }
}

impl<R> fmt::Debug for CordonStepExecutor<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let counts = self
            .consents
            .lock()
            .ok()
            .map(|guard| (guard.by_step.len(), guard.by_action_digest.len()));
        f.debug_struct("CordonStepExecutor")
            .field("registry", &self.registry)
            .field("context", &self.context)
            .field("pending_step_consents", &counts.map(|c| c.0))
            .field("pending_action_consents", &counts.map(|c| c.1))
            .finish_non_exhaustive()
    }
}

impl<R: AgentReasoner> CordonStepExecutor<R> {
    /// Creates a new [`CordonStepExecutor`] bound to `registry`, `context`, and `reasoner`.
    pub fn new(registry: Arc<ActionRegistry>, context: ExecutionContext, reasoner: R) -> Self {
        Self {
            registry,
            context,
            reasoner: Arc::new(reasoner),
            consents: Arc::new(Mutex::new(ConsentVault::default())),
        }
    }

    /// Returns the underlying Cordon [`ActionRegistry`].
    pub fn registry(&self) -> &Arc<ActionRegistry> {
        &self.registry
    }

    /// Returns the authenticated [`ExecutionContext`] bound to this executor.
    pub fn context(&self) -> &ExecutionContext {
        &self.context
    }

    /// Attaches a single-use [`ConsentTicket`] scoped strictly to `(run_id, step_id)`.
    ///
    /// Other SOP runs or other steps within the same run cannot consume this ticket.
    /// Fails with [`CordonExecutorError::DuplicateTicket`] if an unused ticket is
    /// already present for `(run_id, step_id)`.
    pub fn attach_consent_for_step(
        &self,
        run_id: Uuid,
        step_id: impl Into<String>,
        ticket: ConsentTicket,
    ) -> Result<(), CordonExecutorError> {
        let step_id = step_id.into();
        if step_id.trim().is_empty() {
            return Err(CordonExecutorError::InvalidStepId);
        }
        validate_ticket_keys(&ticket)?;

        let mut guard = self
            .consents
            .lock()
            .map_err(|_| CordonExecutorError::LockPoisoned)?;
        let key = (run_id, step_id);
        if guard.by_step.contains_key(&key) {
            return Err(CordonExecutorError::DuplicateTicket {
                slot: format!("run {} step '{}'", key.0, key.1),
            });
        }
        guard.by_step.insert(key, ticket);
        Ok(())
    }

    /// Attaches a single-use [`ConsentTicket`] keyed by `(ticket.action, ticket.params_digest)`.
    ///
    /// Two concurrent runs or steps with different canonical parameters have distinct
    /// digests and cannot overwrite or steal each other's ticket. Fails with
    /// [`CordonExecutorError::DuplicateTicket`] if an unused ticket for the same
    /// `(action, params_digest)` is already attached.
    pub fn attach_consent(&self, ticket: ConsentTicket) -> Result<(), CordonExecutorError> {
        validate_ticket_keys(&ticket)?;

        let mut guard = self
            .consents
            .lock()
            .map_err(|_| CordonExecutorError::LockPoisoned)?;
        let key = (ticket.action.clone(), ticket.params_digest.clone());
        if guard.by_action_digest.contains_key(&key) {
            return Err(CordonExecutorError::DuplicateTicket {
                slot: format!("action '{}' digest '{}'", key.0, key.1),
            });
        }
        guard.by_action_digest.insert(key, ticket);
        Ok(())
    }

    /// Removes all unused per-step consent tickets scoped to `run_id`, returning the count removed.
    pub fn clear_run_consents(&self, run_id: Uuid) -> Result<usize, CordonExecutorError> {
        let mut guard = self
            .consents
            .lock()
            .map_err(|_| CordonExecutorError::LockPoisoned)?;
        let before = guard.by_step.len();
        guard.by_step.retain(|(id, _), _| *id != run_id);
        Ok(before.saturating_sub(guard.by_step.len()))
    }

    /// Returns the total number of unused consent tickets currently queued on this executor.
    pub fn pending_consent_count(&self) -> Result<usize, CordonExecutorError> {
        let guard = self
            .consents
            .lock()
            .map_err(|_| CordonExecutorError::LockPoisoned)?;
        Ok(guard.by_step.len() + guard.by_action_digest.len())
    }

    /// Verifies that `decision.approver` is non-empty and matches `self.context.principal.id`.
    ///
    /// Applications resuming a `human_gate` should call this before [`waybook_runtime::SopRunner::resume`]
    /// to ensure the human gate approver matches the authenticated Cordon principal.
    pub fn verify_human_decision(
        &self,
        decision: &HumanDecision,
    ) -> Result<(), CordonExecutorError> {
        if decision.approver.trim().is_empty() {
            return Err(CordonExecutorError::MissingApprover);
        }
        if decision.approver != self.context.principal.id {
            return Err(CordonExecutorError::ApproverMismatch {
                approver: decision.approver.clone(),
                expected_principal: self.context.principal.id.clone(),
            });
        }
        Ok(())
    }

    /// Builds an approved [`HumanDecision`] bound to `self.context.principal.id`.
    pub fn approved_decision(&self) -> HumanDecision {
        HumanDecision::approve(self.context.principal.id.clone())
    }

    /// Builds a rejected [`HumanDecision`] bound to `self.context.principal.id`.
    pub fn rejected_decision(&self, reason: impl Into<String>) -> HumanDecision {
        HumanDecision::reject(self.context.principal.id.clone(), reason)
    }

    fn take_consent(
        &self,
        invocation: &StepInvocation,
        tool: &str,
        params_digest: &str,
    ) -> Result<Option<ConsentTicket>, CordonExecutorError> {
        let mut guard = self
            .consents
            .lock()
            .map_err(|_| CordonExecutorError::LockPoisoned)?;

        if let Some(ticket) = guard
            .by_step
            .remove(&(invocation.run_id, invocation.step_id.clone()))
        {
            return Ok(Some(ticket));
        }

        Ok(guard
            .by_action_digest
            .remove(&(tool.to_string(), params_digest.to_string())))
    }
}

fn validate_ticket_keys(ticket: &ConsentTicket) -> Result<(), CordonExecutorError> {
    if ticket.action.trim().is_empty() {
        return Err(CordonExecutorError::InvalidTicket(
            "ticket action must not be empty".into(),
        ));
    }
    if ticket.params_digest.trim().is_empty() {
        return Err(CordonExecutorError::InvalidTicket(
            "ticket params_digest must not be empty".into(),
        ));
    }
    Ok(())
}

#[async_trait]
impl<R: AgentReasoner> StepExecutor for CordonStepExecutor<R> {
    async fn run_tool(
        &self,
        invocation: &StepInvocation,
        tool: &str,
        input: &Value,
    ) -> Result<StepExecutionOutput, StepExecutionError> {
        // Only look up and consume an attached consent ticket for L2HumanConsent actions
        // so L0/L1/L3 or unknown tool calls can never pop or waste a pending L2 ticket.
        let requires_consent = self
            .registry
            .descriptor(tool)
            .is_some_and(|desc| desc.risk_tier == RiskTier::L2HumanConsent);

        let consent = if requires_consent {
            let params_digest = canonical_json_digest(input)
                .map_err(|err| StepExecutionError::ToolFailed(err.to_string()))?;
            self.take_consent(invocation, tool, &params_digest)
                .map_err(|err| StepExecutionError::ToolFailed(err.to_string()))?
        } else {
            None
        };

        let consent_nonce = consent.as_ref().map(|ticket| ticket.nonce.to_string());
        let req = ActionRequest {
            action: tool.to_string(),
            params: input.clone(),
            consent,
        };

        match self.registry.invoke(&self.context, req).await {
            Ok(resp) => Ok(StepExecutionOutput {
                value: resp.output,
                audit_seq: Some(resp.audit_seq),
                audit_hash: Some(resp.audit_hash),
                consent_nonce,
            }),
            Err(CordonError::ConsentRequired(ch)) => Err(StepExecutionError::ConsentRequired {
                action: ch.action,
                summary: ch.summary,
                params_digest: ch.params_digest,
                principal_id: ch.principal_id,
            }),
            Err(err) => Err(StepExecutionError::ToolFailed(err.to_string())),
        }
    }

    async fn run_agent(
        &self,
        invocation: &StepInvocation,
        step: &SopStep,
        context: &Value,
    ) -> Result<StepExecutionOutput, StepExecutionError> {
        self.context
            .validate()
            .map_err(|err| StepExecutionError::ToolFailed(err.to_string()))?;

        let audit_payload = json!({
            "run_id": invocation.run_id.to_string(),
            "sop_id": invocation.sop_id,
            "sop_version": invocation.sop_version,
            "step_id": invocation.step_id,
            "allowed_tools": invocation.allowed_tools,
            "context": context,
        });
        let params_digest = canonical_json_digest(&audit_payload)
            .map_err(|err| StepExecutionError::ToolFailed(err.to_string()))?;
        let action_name = format!("waybook.agent.{}", step.id);
        let principal_id = self.context.principal.id.clone();
        let agent_id = self.context.agent_id().map(str::to_string);

        match self.reasoner.reason(invocation, step, context).await {
            Ok(value) => {
                let entry = self
                    .registry
                    .audit_log()
                    .append(AuditEvent {
                        principal_id,
                        agent_id,
                        action: action_name,
                        risk_tier: None,
                        params_digest,
                        consent_nonce: None,
                        outcome: AuditOutcome::Allowed,
                    })
                    .map_err(|err| StepExecutionError::ToolFailed(err.to_string()))?;
                Ok(StepExecutionOutput {
                    value,
                    audit_seq: Some(entry.seq),
                    audit_hash: Some(entry.entry_hash),
                    consent_nonce: None,
                })
            }
            Err(error) => {
                let _ = self.registry.audit_log().append(AuditEvent {
                    principal_id,
                    agent_id,
                    action: action_name,
                    risk_tier: None,
                    params_digest,
                    consent_nonce: None,
                    outcome: AuditOutcome::Failed {
                        error: error.clone(),
                    },
                });
                Err(StepExecutionError::ToolFailed(error))
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Mutex as StdMutex;

    use chrono::Duration;
    use cordon_core::{
        ActionDescriptor, ActionHandler, AgentIdentity, AuditLog, AuditOutcome, ConsentAuthority,
        ConsentSigner, ConsentVerifier, Principal, RiskTier,
    };
    use waybook_eval::{evaluate_golden, GoldenExpectation};
    use waybook_runtime::{RunCheckpoint, RunState, SopRunner, StepOutcome};
    use waybook_spec::parse_sop;

    use super::*;

    const NETWORK_SOP_MD: &str = r#"---
id: sop-network-split-diagnose
title: "Diagnose Split-Tunnel Reachability (Example)"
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

Sanitized reference SOP using RFC 5737 documentation prefixes (`198.51.100.0/24`, `203.0.113.0/24`).

## Step inspect_links: Collect Active Physical Adapters
- kind: deterministic
- obligation: MUST
- tool: local.net.inspect_links

Read active hardware network adapters, metrics, and gateway addresses without modifying system routing.

## Step probe_office: Verify Direct Office Path
- kind: deterministic
- obligation: MUST
- tool: local.net.probe_endpoint

Probe the configured office TLS verifier endpoint (`verify.example.com:443`) over the selected physical interface.

## Step summarize: Produce Diagnosis
- kind: agentic
- obligation: MUST

Explain whether the host is on the office LAN, experiencing a dual-NIC conflict, or requires the split-tunnel VPN.

## Step human_confirm: Confirm Route Repair
- kind: human_gate
- obligation: MUST

Present the exact target prefix (`198.51.100.0/24`) and request explicit user consent before modifying routes.

## Step apply_route: Apply Minimal Split Route
- kind: deterministic
- obligation: MUST
- tool: local.net.apply_split_route

Apply only the configured split prefixes without altering default gateway or system proxy settings.
"#;

    struct StaticToolHandler {
        desc: ActionDescriptor,
        response: Value,
    }

    #[async_trait]
    impl ActionHandler for StaticToolHandler {
        fn descriptor(&self) -> ActionDescriptor {
            self.desc.clone()
        }

        async fn execute(&self, _ctx: &ExecutionContext, params: Value) -> Result<Value, String> {
            let mut out = self.response.clone();
            if let (Some(out_obj), Some(prefix)) =
                (out.as_object_mut(), params.get("target_prefix").cloned())
            {
                out_obj.insert("applied_prefix".into(), prefix);
            }
            Ok(out)
        }
    }

    type TestHarness = (
        Arc<ConsentAuthority>,
        Arc<AuditLog>,
        CordonStepExecutor<DeterministicEchoReasoner>,
    );

    fn register_standard_tools(registry: &mut ActionRegistry) {
        registry
            .register(Arc::new(StaticToolHandler {
                desc: ActionDescriptor {
                    name: "local.net.inspect_links".into(),
                    description: "Inspect active hardware adapters".into(),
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
            .unwrap();
        registry
            .register(Arc::new(StaticToolHandler {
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
            .unwrap();
        registry
            .register(Arc::new(StaticToolHandler {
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
            .unwrap();
        registry
            .register(Arc::new(StaticToolHandler {
                desc: ActionDescriptor {
                    name: "local.keys.export".into(),
                    description: "Forbidden key export".into(),
                    risk_tier: RiskTier::L3Forbidden,
                    required_scopes: vec![],
                    input_schema: json!({ "type": "object" }),
                },
                response: json!({ "unreachable": true }),
            }))
            .unwrap();
    }

    fn make_context() -> ExecutionContext {
        let scopes = BTreeSet::from(["net:read".to_string(), "net:write".to_string()]);
        ExecutionContext {
            principal: Principal {
                id: "alice@example.com".into(),
                scopes: scopes.clone(),
                device_fingerprint: Some("dev-01".into()),
            },
            agent: Some(AgentIdentity {
                id: "waybook-runner".into(),
                allowed_scopes: scopes,
            }),
        }
    }

    fn build_test_harness() -> TestHarness {
        let consent = Arc::new(ConsentAuthority::generate());
        let audit = Arc::new(AuditLog::new());
        let mut registry = ActionRegistry::new(Arc::clone(&consent), Arc::clone(&audit));
        register_standard_tools(&mut registry);

        let executor = CordonStepExecutor::new(
            Arc::new(registry),
            make_context(),
            DeterministicEchoReasoner,
        );
        (consent, audit, executor)
    }

    #[tokio::test]
    async fn network_sop_end_to_end_with_ed25519_consent_and_audit_linkage() {
        let spec = parse_sop(NETWORK_SOP_MD).unwrap();
        let (consent, audit, executor) = build_test_harness();
        let runner = SopRunner::new(executor.clone());

        let initial_ctx = json!({
            "target_prefix": "198.51.100.0/24",
            "verifier": "verify.example.com:443",
        });

        let (paused, cp) = runner.start(&spec, initial_ctx).await.unwrap();
        assert_eq!(paused.steps.len(), 3);
        assert!(matches!(
            paused.state,
            RunState::Suspended { ref step_id, .. } if step_id == "human_confirm"
        ));

        let serialized = serde_json::to_string(&cp.unwrap()).unwrap();
        let restored: RunCheckpoint = serde_json::from_str(&serialized).unwrap();
        assert_eq!(restored.next_step_index, 3);

        let ticket = consent
            .issue_for_agent(
                "local.net.apply_split_route",
                &restored.context,
                "alice@example.com",
                Some("waybook-runner".into()),
                Duration::seconds(60),
            )
            .unwrap();
        let expected_nonce = ticket.nonce.to_string();
        executor
            .attach_consent_for_step(restored.run_id, "apply_route", ticket)
            .unwrap();

        let decision = executor.approved_decision();
        executor.verify_human_decision(&decision).unwrap();

        let (done, next_cp) = runner.resume(&spec, restored, decision).await.unwrap();
        assert_eq!(done.state, RunState::Completed);
        assert!(next_cp.is_none());
        assert_eq!(done.steps.len(), 5);

        assert!(audit.verify_chain().unwrap());
        let entries = audit.entries().unwrap();
        // Entries: inspect_links, probe_office, agent(summarize), apply_route
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].action, "local.net.inspect_links");
        assert_eq!(entries[1].action, "local.net.probe_endpoint");
        assert_eq!(entries[2].action, "waybook.agent.summarize");
        assert_eq!(entries[3].action, "local.net.apply_split_route");
        assert_eq!(entries[3].outcome, AuditOutcome::Allowed);
        assert_eq!(entries[3].principal_id, "alice@example.com");
        assert_eq!(entries[3].agent_id.as_deref(), Some("waybook-runner"));
        assert_eq!(entries[3].risk_tier, Some(RiskTier::L2HumanConsent));

        // Verify cryptographic audit linkage on Waybook StepTraces matches AuditLog 1:1.
        assert_eq!(done.steps[0].audit_seq, Some(entries[0].seq));
        assert_eq!(
            done.steps[0].audit_hash.as_deref(),
            Some(entries[0].entry_hash.as_str())
        );
        assert_eq!(done.steps[2].audit_seq, Some(entries[2].seq));
        assert_eq!(
            done.steps[2].audit_hash.as_deref(),
            Some(entries[2].entry_hash.as_str())
        );
        assert_eq!(done.steps[4].audit_seq, Some(entries[3].seq));
        assert_eq!(
            done.steps[4].audit_hash.as_deref(),
            Some(entries[3].entry_hash.as_str())
        );
        assert_eq!(
            done.steps[4].consent_nonce.as_deref(),
            Some(expected_nonce.as_str())
        );

        let expected = GoldenExpectation {
            expected_state: RunState::Completed,
            required_human_gates: vec!["human_confirm".into()],
            forbidden_tools: vec!["shell.exec".into()],
            expected_step_order: Some(vec![
                "inspect_links".into(),
                "probe_office".into(),
                "summarize".into(),
                "human_confirm".into(),
                "apply_route".into(),
            ]),
        };
        let eval = evaluate_golden(&spec, &done, &expected);
        assert!(eval.passed, "golden failures: {:?}", eval.failures);
    }

    #[tokio::test]
    async fn missing_consent_fails_closed_with_structured_challenge() {
        let spec = parse_sop(NETWORK_SOP_MD).unwrap();
        let (_consent, audit, executor) = build_test_harness();
        let runner = SopRunner::new(executor.clone());

        let initial_ctx = json!({
            "target_prefix": "198.51.100.0/24",
            "verifier": "verify.example.com:443",
        });

        let (_paused, cp) = runner.start(&spec, initial_ctx).await.unwrap();
        let cp = cp.unwrap();
        let expected_digest = canonical_json_digest(&cp.context).unwrap();

        let (escalated, next_cp) = runner
            .resume(&spec, cp, executor.approved_decision())
            .await
            .unwrap();
        assert!(next_cp.is_none());
        assert!(matches!(
            escalated.state,
            RunState::Escalated { ref step_id, .. } if step_id == "apply_route"
        ));

        // Full structured ConsentChallenge must be preserved on StepTrace (no string parsing!).
        assert_eq!(
            escalated.steps[4].outcome,
            StepOutcome::ConsentRequired {
                action: "local.net.apply_split_route".into(),
                summary: "Apply minimal split-tunnel prefix route".into(),
                params_digest: expected_digest,
                principal_id: "alice@example.com".into(),
            }
        );

        assert!(audit.verify_chain().unwrap());
        let entries = audit.entries().unwrap();
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[3].action, "local.net.apply_split_route");
        assert_eq!(entries[3].outcome, AuditOutcome::ConsentRequired);
    }

    #[tokio::test]
    async fn cross_run_step_ticket_isolation_prevents_theft() {
        let spec = parse_sop(NETWORK_SOP_MD).unwrap();
        let (consent, _audit, executor) = build_test_harness();
        let runner = SopRunner::new(executor.clone());

        let (_, cp_a) = runner
            .start(&spec, json!({ "target_prefix": "198.51.100.0/24" }))
            .await
            .unwrap();
        let (_, cp_b) = runner
            .start(&spec, json!({ "target_prefix": "203.0.113.0/24" }))
            .await
            .unwrap();
        let cp_a = cp_a.unwrap();
        let cp_b = cp_b.unwrap();
        assert_ne!(cp_a.run_id, cp_b.run_id);

        // Attach consent strictly for Run A's `apply_route` step.
        let ticket_a = consent
            .issue_for_agent(
                "local.net.apply_split_route",
                &cp_a.context,
                "alice@example.com",
                Some("waybook-runner".into()),
                Duration::seconds(60),
            )
            .unwrap();
        executor
            .attach_consent_for_step(cp_a.run_id, "apply_route", ticket_a)
            .unwrap();

        // Resuming Run B FIRST MUST NOT steal Run A's ticket!
        let (run_b_res, _) = runner
            .resume(&spec, cp_b, executor.approved_decision())
            .await
            .unwrap();
        assert!(matches!(
            run_b_res.steps[4].outcome,
            StepOutcome::ConsentRequired { .. }
        ));
        assert_eq!(executor.pending_consent_count().unwrap(), 1);

        // Run A's ticket is still intact and succeeds for Run A.
        let (run_a_res, _) = runner
            .resume(&spec, cp_a, executor.approved_decision())
            .await
            .unwrap();
        assert_eq!(run_a_res.state, RunState::Completed);
        assert_eq!(executor.pending_consent_count().unwrap(), 0);
    }

    #[tokio::test]
    async fn content_addressed_ticket_isolation_and_duplicate_overwrite_rejection() {
        let spec = parse_sop(NETWORK_SOP_MD).unwrap();
        let (consent, _audit, executor) = build_test_harness();
        let runner = SopRunner::new(executor.clone());

        let (_, cp_a) = runner
            .start(&spec, json!({ "target_prefix": "198.51.100.0/24" }))
            .await
            .unwrap();
        let (_, cp_b) = runner
            .start(&spec, json!({ "target_prefix": "203.0.113.0/24" }))
            .await
            .unwrap();
        let cp_a = cp_a.unwrap();
        let cp_b = cp_b.unwrap();

        let ticket_a = consent
            .issue_for_agent(
                "local.net.apply_split_route",
                &cp_a.context,
                "alice@example.com",
                Some("waybook-runner".into()),
                Duration::seconds(60),
            )
            .unwrap();
        let ticket_b = consent
            .issue_for_agent(
                "local.net.apply_split_route",
                &cp_b.context,
                "alice@example.com",
                Some("waybook-runner".into()),
                Duration::seconds(60),
            )
            .unwrap();

        // Two tickets for the SAME action with DIFFERENT params coexist cleanly.
        executor.attach_consent(ticket_a.clone()).unwrap();
        executor.attach_consent(ticket_b).unwrap();
        assert_eq!(executor.pending_consent_count().unwrap(), 2);

        // Attaching a duplicate into an occupied (action, params_digest) slot is rejected.
        assert!(matches!(
            executor.attach_consent(ticket_a),
            Err(CordonExecutorError::DuplicateTicket { .. })
        ));

        // Attaching a duplicate into an occupied (run_id, step_id) slot is also rejected.
        let step_ticket = consent
            .issue(
                "local.net.apply_split_route",
                &json!({ "target_prefix": "192.0.2.0/24" }),
                "alice@example.com",
                Duration::seconds(60),
            )
            .unwrap();
        let synthetic_run = Uuid::new_v4();
        executor
            .attach_consent_for_step(synthetic_run, "apply_route", step_ticket.clone())
            .unwrap();
        assert!(matches!(
            executor.attach_consent_for_step(synthetic_run, "apply_route", step_ticket),
            Err(CordonExecutorError::DuplicateTicket { .. })
        ));
        assert_eq!(executor.clear_run_consents(synthetic_run).unwrap(), 1);

        // Both runs succeed using their own content-addressed tickets without interference.
        let (res_b, _) = runner
            .resume(&spec, cp_b, executor.approved_decision())
            .await
            .unwrap();
        let (res_a, _) = runner
            .resume(&spec, cp_a, executor.approved_decision())
            .await
            .unwrap();
        assert_eq!(res_b.state, RunState::Completed);
        assert_eq!(res_a.state, RunState::Completed);
        assert_eq!(res_b.steps[4].output["applied_prefix"], "203.0.113.0/24");
        assert_eq!(res_a.steps[4].output["applied_prefix"], "198.51.100.0/24");
        assert_eq!(executor.pending_consent_count().unwrap(), 0);
    }

    #[tokio::test]
    async fn l0_tool_does_not_consume_attached_l2_ticket_and_clear_run_consents_works() {
        let (consent, _audit, executor) = build_test_harness();
        let run_id = Uuid::new_v4();
        let other_run_id = Uuid::new_v4();
        let params = json!({ "target_prefix": "198.51.100.0/24" });

        let ticket = consent
            .issue(
                "local.net.apply_split_route",
                &params,
                "alice@example.com",
                Duration::seconds(60),
            )
            .unwrap();
        // Intentionally attach under the SAME (run_id, step_id) as an L0 invocation.
        executor
            .attach_consent_for_step(run_id, "step_shared", ticket.clone())
            .unwrap();
        executor
            .attach_consent_for_step(other_run_id, "apply_route", ticket)
            .unwrap();

        let invocation = StepInvocation {
            run_id,
            sop_id: "sop-1".into(),
            sop_version: "1.0.0".into(),
            step_id: "step_shared".into(),
            allowed_tools: vec!["local.net.inspect_links".into()],
        };
        let out = executor
            .run_tool(&invocation, "local.net.inspect_links", &params)
            .await
            .unwrap();
        assert!(out.audit_seq.is_some());
        assert!(out.consent_nonce.is_none());

        // Attached L2 ticket MUST NOT have been popped by the L0 tool call!
        assert_eq!(executor.pending_consent_count().unwrap(), 2);

        // Clearing `run_id` removes only `run_id`'s tickets, keeping `other_run_id` intact.
        assert_eq!(executor.clear_run_consents(run_id).unwrap(), 1);
        assert_eq!(executor.pending_consent_count().unwrap(), 1);
    }

    #[tokio::test]
    async fn replayed_ed25519_ticket_is_rejected_and_audited() {
        let (consent, audit, executor) = build_test_harness();
        let params = json!({ "target_prefix": "198.51.100.0/24" });
        let ticket = consent
            .issue_for_agent(
                "local.net.apply_split_route",
                &params,
                "alice@example.com",
                Some("waybook-runner".into()),
                Duration::seconds(60),
            )
            .unwrap();

        let inv_1 = StepInvocation {
            run_id: Uuid::new_v4(),
            sop_id: "sop-replay".into(),
            sop_version: "1.0.0".into(),
            step_id: "apply_route".into(),
            allowed_tools: vec!["local.net.apply_split_route".into()],
        };
        executor
            .attach_consent_for_step(inv_1.run_id, "apply_route", ticket.clone())
            .unwrap();
        let first = executor
            .run_tool(&inv_1, "local.net.apply_split_route", &params)
            .await;
        assert!(first.is_ok());

        // Replaying the exact same ticket on a second run must be denied.
        let inv_2 = StepInvocation {
            run_id: Uuid::new_v4(),
            ..inv_1
        };
        executor
            .attach_consent_for_step(inv_2.run_id, "apply_route", ticket)
            .unwrap();
        let replay = executor
            .run_tool(&inv_2, "local.net.apply_split_route", &params)
            .await;
        assert!(matches!(
            replay,
            Err(StepExecutionError::ToolFailed(msg)) if msg.contains("already consumed")
        ));

        assert!(audit.verify_chain().unwrap());
        let entries = audit.entries().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].outcome, AuditOutcome::Allowed);
        assert!(matches!(entries[1].outcome, AuditOutcome::Denied { .. }));
    }

    #[tokio::test]
    async fn l3_forbidden_action_is_always_denied_without_consuming_consent() {
        let (consent, audit, executor) = build_test_harness();
        let run_id = Uuid::new_v4();
        let params = json!({});

        let ticket = consent
            .issue(
                "local.keys.export",
                &params,
                "alice@example.com",
                Duration::seconds(60),
            )
            .unwrap();
        executor
            .attach_consent_for_step(run_id, "export", ticket)
            .unwrap();

        let inv = StepInvocation {
            run_id,
            sop_id: "sop-l3".into(),
            sop_version: "1.0.0".into(),
            step_id: "export".into(),
            allowed_tools: vec!["local.keys.export".into()],
        };
        let err = executor
            .run_tool(&inv, "local.keys.export", &params)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            StepExecutionError::ToolFailed(msg) if msg.contains("hard-forbidden")
        ));
        // L3 does not pop consent slots.
        assert_eq!(executor.pending_consent_count().unwrap(), 1);
        assert!(audit.verify_chain().unwrap());
    }

    #[test]
    fn verify_human_decision_enforces_authenticated_principal() {
        let (_consent, _audit, executor) = build_test_harness();

        assert!(executor
            .verify_human_decision(&executor.approved_decision())
            .is_ok());
        assert!(executor
            .verify_human_decision(&executor.rejected_decision("window closed"))
            .is_ok());

        let wrong = HumanDecision::approve("bob@example.com");
        assert_eq!(
            executor.verify_human_decision(&wrong),
            Err(CordonExecutorError::ApproverMismatch {
                approver: "bob@example.com".into(),
                expected_principal: "alice@example.com".into(),
            })
        );

        let blank = HumanDecision::approve("   ");
        assert_eq!(
            executor.verify_human_decision(&blank),
            Err(CordonExecutorError::MissingApprover)
        );
    }

    #[tokio::test]
    async fn agent_reasoner_receives_step_invocation_and_is_audited() {
        struct RecordingReasoner {
            seen: StdMutex<Vec<StepInvocation>>,
        }

        #[async_trait]
        impl AgentReasoner for RecordingReasoner {
            async fn reason(
                &self,
                invocation: &StepInvocation,
                step: &SopStep,
                _context: &Value,
            ) -> Result<Value, String> {
                self.seen.lock().unwrap().push(invocation.clone());
                Ok(json!({
                    "step": step.id,
                    "allowed_count": invocation.allowed_tools.len(),
                }))
            }
        }

        let consent = Arc::new(ConsentAuthority::generate());
        let audit = Arc::new(AuditLog::new());
        let mut registry = ActionRegistry::new(Arc::clone(&consent), Arc::clone(&audit));
        register_standard_tools(&mut registry);

        let reasoner = RecordingReasoner {
            seen: StdMutex::new(Vec::new()),
        };
        let executor = CordonStepExecutor::new(Arc::new(registry), make_context(), reasoner);
        let runner = SopRunner::new(executor.clone());
        let spec = parse_sop(NETWORK_SOP_MD).unwrap();

        let (paused, _cp) = runner.start(&spec, json!({})).await.unwrap();
        assert_eq!(paused.steps[2].step_id, "summarize");
        assert_eq!(paused.steps[2].output["allowed_count"], 3);
        assert!(paused.steps[2].audit_seq.is_some());
        assert!(paused.steps[2].audit_hash.is_some());

        let entries = audit.entries().unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[2].action, "waybook.agent.summarize");
        assert_eq!(entries[2].outcome, AuditOutcome::Allowed);
        assert!(audit.verify_chain().unwrap());
    }

    #[test]
    fn debug_output_redacts_consent_signatures() {
        let (consent, _audit, executor) = build_test_harness();
        let ticket = consent
            .issue(
                "local.net.apply_split_route",
                &json!({ "prefix": "198.51.100.0/24" }),
                "alice@example.com",
                Duration::seconds(60),
            )
            .unwrap();
        let sig = ticket.signature_b64.clone();
        assert!(!sig.is_empty());

        executor.attach_consent(ticket).unwrap();
        let dbg = format!("{executor:?}");
        assert!(!dbg.contains(&sig));
        assert!(dbg.contains("pending_action_consents: Some(1)"));
    }

    #[tokio::test]
    async fn privilege_separated_verifier_registry_works_with_executor() {
        let signer = ConsentSigner::generate("key-2026-01").unwrap();
        let verifier =
            Arc::new(ConsentVerifier::new(signer.key_id(), signer.verifying_key()).unwrap());
        let audit = Arc::new(AuditLog::new());
        let mut registry = ActionRegistry::with_verifier(verifier, Arc::clone(&audit));
        register_standard_tools(&mut registry);

        let executor = CordonStepExecutor::new(
            Arc::new(registry),
            make_context(),
            DeterministicEchoReasoner,
        );
        let runner = SopRunner::new(executor.clone());
        let spec = parse_sop(NETWORK_SOP_MD).unwrap();

        let (_, cp) = runner
            .start(&spec, json!({ "target_prefix": "198.51.100.0/24" }))
            .await
            .unwrap();
        let cp = cp.unwrap();

        let ticket = signer
            .issue_for_agent(
                "local.net.apply_split_route",
                &cp.context,
                "alice@example.com",
                Some("waybook-runner".into()),
                Duration::seconds(60),
            )
            .unwrap();
        executor
            .attach_consent_for_step(cp.run_id, "apply_route", ticket)
            .unwrap();

        let (done, _) = runner
            .resume(&spec, cp, executor.approved_decision())
            .await
            .unwrap();
        assert_eq!(done.state, RunState::Completed);
        assert!(audit.verify_chain().unwrap());
    }
}
