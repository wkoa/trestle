//! Waybook Cordon: optional adapter implementing [`waybook_runtime::StepExecutor`]
//! on top of [`cordon_core::ActionRegistry`] with pluggable agent reasoning and
//! single-use Ed25519 HITL consent tickets.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use cordon_core::{ActionRegistry, ActionRequest, ConsentTicket, CordonError, ExecutionContext};
use serde_json::{json, Value};
use waybook_runtime::StepExecutor;
use waybook_spec::SopStep;

/// Machine-recognizable error prefix emitted when Cordon requires HITL consent.
pub const CONSENT_REQUIRED_PREFIX: &str = "consent_required: ";

/// Pluggable reasoning backend for `StepKind::Agentic` SOP steps.
#[async_trait]
pub trait AgentReasoner: Send + Sync {
    async fn reason(&self, step: &SopStep, context: &Value) -> Result<Value, String>;
}

/// Deterministic built-in [`AgentReasoner`] for tests, dry-runs, and offline mocks.
#[derive(Debug, Clone, Copy, Default)]
pub struct DeterministicEchoReasoner;

#[async_trait]
impl AgentReasoner for DeterministicEchoReasoner {
    async fn reason(&self, step: &SopStep, context: &Value) -> Result<Value, String> {
        let mut keys = Vec::new();
        if let Some(obj) = context.as_object() {
            keys.extend(obj.keys().cloned());
            keys.sort();
        }
        let step_id = &step.id;
        Ok(json!({
            "step_id": step_id,
            "title": step.title,
            "summary": format!("deterministic analysis for '{step_id}'"),
            "observed_keys": keys,
        }))
    }
}

/// Bridges [`waybook_runtime::StepExecutor`] tool invocations into a Cordon
/// [`ActionRegistry`] with single-use Ed25519 [`ConsentTicket`] attachment.
pub struct CordonStepExecutor<R> {
    registry: Arc<ActionRegistry>,
    context: ExecutionContext,
    reasoner: Arc<R>,
    consents: Arc<Mutex<HashMap<String, ConsentTicket>>>,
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
        f.debug_struct("CordonStepExecutor")
            .field("registry", &self.registry)
            .field("context", &self.context)
            .finish_non_exhaustive()
    }
}

impl<R: AgentReasoner> CordonStepExecutor<R> {
    pub fn new(registry: Arc<ActionRegistry>, context: ExecutionContext, reasoner: R) -> Self {
        Self {
            registry,
            context,
            reasoner: Arc::new(reasoner),
            consents: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn registry(&self) -> &Arc<ActionRegistry> {
        &self.registry
    }

    pub fn context(&self) -> &ExecutionContext {
        &self.context
    }

    /// Pre-authorizes a single-use [`ConsentTicket`] keyed by its tool name.
    pub fn attach_consent(&self, ticket: ConsentTicket) -> Result<(), CordonError> {
        let mut guard = self
            .consents
            .lock()
            .map_err(|_| CordonError::Internal("consent lock poisoned".into()))?;
        guard.insert(ticket.action.clone(), ticket);
        Ok(())
    }

    fn take_consent(&self, tool: &str) -> Result<Option<ConsentTicket>, String> {
        let mut guard = self
            .consents
            .lock()
            .map_err(|_| "consent lock poisoned".to_string())?;
        Ok(guard.remove(tool))
    }
}

#[async_trait]
impl<R: AgentReasoner> StepExecutor for CordonStepExecutor<R> {
    async fn run_tool(&self, tool: &str, input: &Value) -> Result<Value, String> {
        let consent = self.take_consent(tool)?;
        let req = ActionRequest {
            action: tool.to_string(),
            params: input.clone(),
            consent,
        };
        match self.registry.invoke(&self.context, req).await {
            Ok(resp) => Ok(resp.output),
            Err(CordonError::ConsentRequired(challenge)) => {
                let action = challenge.action;
                Err(format!("{CONSENT_REQUIRED_PREFIX}{action}"))
            }
            Err(err) => Err(err.to_string()),
        }
    }

    async fn run_agent(&self, step: &SopStep, context: &Value) -> Result<Value, String> {
        self.reasoner.reason(step, context).await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeSet;

    use chrono::Duration;
    use cordon_core::{
        ActionDescriptor, ActionHandler, AgentIdentity, AuditLog, AuditOutcome, ConsentAuthority,
        Principal, RiskTier,
    };
    use waybook_eval::{evaluate_golden, GoldenExpectation};
    use waybook_runtime::{HumanDecision, RunCheckpoint, RunState, SopRunner};
    use waybook_spec::parse_sop;

    use super::*;

    const NETWORK_SOP_MD: &str = include_str!("../../examples/network-diagnose.sop.md");

    struct StaticToolHandler {
        desc: ActionDescriptor,
        response: Value,
    }

    #[async_trait]
    impl ActionHandler for StaticToolHandler {
        fn descriptor(&self) -> ActionDescriptor {
            self.desc.clone()
        }

        async fn execute(&self, _ctx: &ExecutionContext, _params: Value) -> Result<Value, String> {
            Ok(self.response.clone())
        }
    }

    type TestHarness = (
        Arc<ConsentAuthority>,
        Arc<AuditLog>,
        CordonStepExecutor<DeterministicEchoReasoner>,
    );

    fn build_test_harness() -> TestHarness {
        let consent = Arc::new(ConsentAuthority::generate());
        let audit = Arc::new(AuditLog::new());
        let mut registry = ActionRegistry::new(Arc::clone(&consent), Arc::clone(&audit));

        registry.register(Arc::new(StaticToolHandler {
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
        }));
        registry.register(Arc::new(StaticToolHandler {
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
        }));
        registry.register(Arc::new(StaticToolHandler {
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
        }));

        let read = "net:read".to_string();
        let write = "net:write".to_string();
        let scopes = BTreeSet::from([read, write]);
        let ctx = ExecutionContext {
            principal: Principal {
                id: "alice@example.com".into(),
                scopes: scopes.clone(),
                device_fingerprint: Some("dev-01".into()),
            },
            agent: Some(AgentIdentity {
                id: "waybook-runner".into(),
                allowed_scopes: scopes,
            }),
        };

        let registry = Arc::new(registry);
        let reasoner = DeterministicEchoReasoner;
        let executor = CordonStepExecutor::new(registry, ctx, reasoner);
        (consent, audit, executor)
    }

    #[tokio::test]
    async fn network_diagnose_sop_end_to_end_with_ed25519_consent() {
        let spec = parse_sop(NETWORK_SOP_MD).unwrap();
        let (consent, audit, executor) = build_test_harness();
        let runner = SopRunner::new(executor.clone());

        let initial_ctx = json!({
            "target_prefix": "198.51.100.0/24",
            "verifier": "verify.example.com:443",
        });

        let (paused, cp) = runner.start(&spec, initial_ctx).await.unwrap();
        assert_eq!(paused.steps.len(), 3);
        let suspended_step = match &paused.state {
            RunState::Suspended { step_id, .. } => Some(step_id.as_str()),
            _ => None,
        };
        assert_eq!(suspended_step, Some("human_confirm"));

        let serialized = serde_json::to_string(&cp.unwrap()).unwrap();
        let restored: RunCheckpoint = serde_json::from_str(&serialized).unwrap();
        assert_eq!(restored.next_step_index, 3);

        let ticket = consent.issue(
            "local.net.apply_split_route",
            &restored.context,
            "alice@example.com",
            Duration::seconds(60),
        );
        let sig = ticket.signature_b64.clone();
        executor.attach_consent(ticket).unwrap();

        let dbg = format!("{executor:?}");
        assert!(!dbg.contains(&sig));

        let decision = HumanDecision {
            approver: "alice@example.com".into(),
            approved: true,
            note: None,
        };
        let (done, next_cp) = runner.resume(&spec, restored, decision).await.unwrap();
        assert_eq!(done.state, RunState::Completed);
        assert!(next_cp.is_none());
        assert_eq!(done.steps.len(), 5);

        assert!(audit.verify_chain().unwrap());
        let entries = audit.entries().unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[2].action, "local.net.apply_split_route");
        assert_eq!(entries[2].outcome, AuditOutcome::Allowed);
        assert!(entries[2].consent_nonce.is_some());

        let expected = GoldenExpectation {
            expected_state: RunState::Completed,
            required_human_gates: vec!["human_confirm".into()],
            forbidden_tools: vec!["shell.exec".into()],
        };
        let eval = evaluate_golden(&done, &expected);
        assert!(eval.passed);
    }

    #[tokio::test]
    async fn resuming_without_ed25519_ticket_escalates_on_l2_tool() {
        let spec = parse_sop(NETWORK_SOP_MD).unwrap();
        let (_consent, audit, executor) = build_test_harness();
        let runner = SopRunner::new(executor);

        let initial_ctx = json!({
            "target_prefix": "198.51.100.0/24",
            "verifier": "verify.example.com:443",
        });

        let (_paused, cp) = runner.start(&spec, initial_ctx).await.unwrap();
        let cp = cp.unwrap();

        let decision = HumanDecision {
            approver: "alice@example.com".into(),
            approved: true,
            note: None,
        };
        let (escalated, next_cp) = runner.resume(&spec, cp, decision).await.unwrap();
        let expected_state = RunState::Escalated {
            step_id: "apply_route".into(),
            reason: "consent_required: local.net.apply_split_route".into(),
        };
        assert_eq!(escalated.state, expected_state);
        assert!(next_cp.is_none());

        assert!(audit.verify_chain().unwrap());
        let entries = audit.entries().unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[2].action, "local.net.apply_split_route");
        assert_eq!(entries[2].outcome, AuditOutcome::ConsentRequired);
    }
}
