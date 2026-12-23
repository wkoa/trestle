//! Agent-Native interactive collaboration cards for approvals, live SOP progress,
//! and structured agent document proposals.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::entity::{validate_entity_id, EntityKind, EntityRef};
use crate::error::SchemaError;

/// Valid risk-tier labels accepted on [`CardPayload::ApprovalRequest`].
pub const VALID_RISK_TIERS: [&str; 4] = [
    "l0_read_only",
    "l1_reversible_draft",
    "l2_human_consent",
    "l3_forbidden",
];

/// Visual priority for an interactive card action button.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionStyle {
    /// Primary call-to-action button.
    Primary,
    /// Secondary neutral action button.
    Secondary,
    /// Destructive or rejection action button.
    Danger,
}

/// Structured action button attached to an interactive IM/workspace card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardAction {
    /// Stable button identifier unique within its parent card.
    pub id: String,
    /// Human-readable button label.
    pub label: String,
    /// Visual emphasis style.
    pub style: ActionStyle,
    /// Action bus name dispatched when clicked.
    pub action_name: String,
    /// Whether the client UI should show an explicit confirmation step before dispatch.
    pub requires_confirmation: bool,
}

/// Domain-specific payload for an Agent-Native interactive card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CardPayload {
    /// Human-in-the-loop cryptographic approval request.
    ApprovalRequest {
        /// Reference to the `workgraph://approval/<id>` record.
        approval_ref: EntityRef,
        /// Action name requesting consent.
        action: String,
        /// Risk tier (`l0_read_only | l1_reversible_draft | l2_human_consent | l3_forbidden`).
        risk_tier: String,
        /// Hex-encoded canonical parameter digest.
        params_digest: String,
        /// Principal identifier expected to authorize the action.
        principal_id: String,
        /// UTC expiration timestamp (must be strictly after `InteractiveCard::created_at`).
        expires_at: DateTime<Utc>,
    },
    /// Live execution progress for a running or suspended SOP.
    SopProgress {
        /// Reference to the `workgraph://sop_run/<id>` execution.
        run_ref: EntityRef,
        /// Reference to the `workgraph://sop/<id>` specification.
        sop_ref: EntityRef,
        /// Number of completed steps (`<= total_steps`).
        completed_steps: u32,
        /// Total steps in the SOP (`>= 1`).
        total_steps: u32,
        /// Step identifier where execution is currently paused, if suspended.
        suspended_step: Option<String>,
    },
    /// Structured document edit proposal submitted by an AI agent.
    AgentProposal {
        /// Target `workgraph://document/<id>` entity.
        target_doc: EntityRef,
        /// Base document revision the proposed patch targets (`>= 1`).
        base_revision: u64,
        /// Number of operations in the proposed patch (`>= 1`).
        op_count: usize,
        /// Human-readable explanation of why the edit is proposed.
        rationale: String,
    },
}

/// Typed interactive card exchanged in chat streams and desktop workspace feeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractiveCard {
    /// Unique identifier for this card (validated via [`validate_entity_id`]).
    pub card_id: String,
    /// Single-line non-empty card heading.
    pub title: String,
    /// Summary text displayed in the card body.
    pub summary: String,
    /// UTC timestamp when the card was created.
    pub created_at: DateTime<Utc>,
    /// Typed domain payload.
    pub payload: CardPayload,
    /// Interactive action buttons rendered on the card.
    pub actions: Vec<CardAction>,
}

impl InteractiveCard {
    /// Returns the canonical `workgraph://card/<card_id>` [`EntityRef`] for this card.
    pub fn entity_ref(&self) -> Result<EntityRef, SchemaError> {
        EntityRef::new(EntityKind::Card, &self.card_id)
    }

    /// Returns all workspace [`EntityRef`]s referenced by this card's payload.
    pub fn referenced_entities(&self) -> Vec<EntityRef> {
        match &self.payload {
            CardPayload::ApprovalRequest { approval_ref, .. } => vec![approval_ref.clone()],
            CardPayload::SopProgress {
                run_ref, sop_ref, ..
            } => vec![run_ref.clone(), sop_ref.clone()],
            CardPayload::AgentProposal { target_doc, .. } => vec![target_doc.clone()],
        }
    }

    /// Validates card metadata, unique action identifiers, and domain payload invariants.
    pub fn validate(&self) -> Result<(), SchemaError> {
        validate_entity_id(&self.card_id)?;
        if self.title.trim().is_empty() || self.title.contains(['\n', '\r']) {
            return Err(SchemaError::InvalidCard(
                "title must be non-empty and single-line".into(),
            ));
        }

        let mut action_ids = BTreeSet::new();
        for action in &self.actions {
            validate_entity_id(&action.id)?;
            if action.label.trim().is_empty() || action.action_name.trim().is_empty() {
                return Err(SchemaError::InvalidCard(
                    "card action label and action_name must not be empty".into(),
                ));
            }
            if !action_ids.insert(action.id.as_str()) {
                let id = &action.id;
                return Err(SchemaError::InvalidCard(format!(
                    "duplicate card action id '{id}'"
                )));
            }
        }

        match &self.payload {
            CardPayload::ApprovalRequest {
                approval_ref,
                action,
                risk_tier,
                params_digest,
                principal_id,
                expires_at,
            } => {
                if approval_ref.kind != EntityKind::Approval {
                    return Err(SchemaError::InvalidCard(
                        "approval_ref must have entity kind 'approval'".into(),
                    ));
                }
                validate_entity_id(&approval_ref.id)?;
                if action.trim().is_empty() || principal_id.trim().is_empty() {
                    return Err(SchemaError::InvalidCard(
                        "approval card action and principal_id must not be empty".into(),
                    ));
                }
                if !VALID_RISK_TIERS.contains(&risk_tier.as_str()) {
                    return Err(SchemaError::InvalidCard(format!(
                        "invalid risk_tier '{risk_tier}'; expected one of {}",
                        VALID_RISK_TIERS.join(", ")
                    )));
                }
                if params_digest.is_empty() || !params_digest.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return Err(SchemaError::InvalidCard(
                        "params_digest must be a non-empty hexadecimal string".into(),
                    ));
                }
                if *expires_at <= self.created_at {
                    return Err(SchemaError::InvalidCard(
                        "approval card expires_at must be strictly after created_at".into(),
                    ));
                }
            }
            CardPayload::SopProgress {
                run_ref,
                sop_ref,
                completed_steps,
                total_steps,
                suspended_step,
            } => {
                if run_ref.kind != EntityKind::SopRun || sop_ref.kind != EntityKind::Sop {
                    return Err(SchemaError::InvalidCard(
                        "sop progress card must reference sop_run and sop entities".into(),
                    ));
                }
                validate_entity_id(&run_ref.id)?;
                validate_entity_id(&sop_ref.id)?;
                if *total_steps == 0 || completed_steps > total_steps {
                    return Err(SchemaError::InvalidCard(
                        "completed_steps must not exceed non-zero total_steps".into(),
                    ));
                }
                if let Some(step) = suspended_step {
                    if step.trim().is_empty() || step.contains(['\n', '\r']) {
                        return Err(SchemaError::InvalidCard(
                            "suspended_step must be non-empty and single-line when present".into(),
                        ));
                    }
                }
            }
            CardPayload::AgentProposal {
                target_doc,
                base_revision,
                op_count,
                rationale,
            } => {
                if target_doc.kind != EntityKind::Document {
                    return Err(SchemaError::InvalidCard(
                        "target_doc must have entity kind 'document'".into(),
                    ));
                }
                validate_entity_id(&target_doc.id)?;
                if *base_revision == 0 {
                    return Err(SchemaError::InvalidCard(
                        "agent proposal base_revision must be at least 1".into(),
                    ));
                }
                if *op_count == 0 || rationale.trim().is_empty() {
                    return Err(SchemaError::InvalidCard(
                        "agent proposal must include at least one op and a rationale".into(),
                    ));
                }
            }
        }
        Ok(())
    }
}
