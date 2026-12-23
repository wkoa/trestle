//! Principals, optional agent identities, On-Behalf-Of scope intersection,
//! risk tiers, and identifier validation.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::CordonError;

/// Maximum permitted UTF-8 byte length for Cordon identifiers (`action`, `principal.id`,
/// `agent.id`, `key_id`, and scope names).
pub const MAX_IDENTIFIER_LEN: usize = 256;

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
    /// Hard-denied action that may never be executed through the Cordon bus.
    L3Forbidden,
}

/// Human or service principal initiating a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    /// Stable principal identifier (for example, `alice@example.com`).
    pub id: String,
    /// Scopes granted to this principal.
    pub scopes: BTreeSet<String>,
    /// Optional device attestation or workstation fingerprint.
    pub device_fingerprint: Option<String>,
}

/// Optional agent identity acting on behalf of a [`Principal`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentIdentity {
    /// Stable agent identifier (for example, `ops-assistant`).
    pub id: String,
    /// Maximum scopes this agent is allowed to exercise on behalf of a principal.
    pub allowed_scopes: BTreeSet<String>,
}

/// Effective authorization context computed via On-Behalf-Of scope intersection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionContext {
    /// Originating human or service principal.
    pub principal: Principal,
    /// Optional delegated AI agent identity.
    pub agent: Option<AgentIdentity>,
}

impl ExecutionContext {
    /// Validates `principal.id` and optional `agent.id`, rejecting empty strings and control characters.
    pub fn validate(&self) -> Result<(), CordonError> {
        validate_identifier("principal.id", &self.principal.id)?;
        if let Some(agent) = &self.agent {
            validate_identifier("agent.id", &agent.id)?;
        }
        Ok(())
    }

    /// Returns the delegated agent identifier, if an agent is acting on behalf of the principal.
    pub fn agent_id(&self) -> Option<&str> {
        self.agent.as_ref().map(|a| a.id.as_str())
    }

    /// Returns the minimal scope intersection when an agent acts on behalf of a principal.
    ///
    /// When `agent` is `Some`, effective scopes are always `principal.scopes ∩ agent.allowed_scopes`.
    /// When `agent` is `None`, effective scopes equal `principal.scopes`.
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

    /// Returns `true` iff every required scope is present in [`Self::effective_scopes`].
    pub fn has_all_scopes(&self, required: &[String]) -> bool {
        let effective = self.effective_scopes();
        required.iter().all(|scope| effective.contains(scope))
    }

    /// Formats a human-readable actor label (`principal` or `principal@via:agent`).
    ///
    /// This string is intended for display only; security checks and audit hashing MUST
    /// use the structured `principal.id` and `agent_id()` fields separately.
    pub fn actor_label(&self) -> String {
        format_actor_label(&self.principal.id, self.agent_id())
    }
}

/// Formats a human-readable actor display label from structured principal and optional agent IDs.
pub(crate) fn format_actor_label(principal_id: &str, agent_id: Option<&str>) -> String {
    match agent_id {
        Some(agent) => format!("{principal_id}@via:{agent}"),
        None => principal_id.to_string(),
    }
}

/// Validates a generic Cordon identifier (`principal.id`, `agent.id`, `key_id`, scope).
///
/// Rejects empty or whitespace-only values, strings exceeding [`MAX_IDENTIFIER_LEN`] bytes,
/// and any Unicode or ASCII control character (including `\n`, `\r`, `\0`, and `\t`).
pub fn validate_identifier(field: &'static str, value: &str) -> Result<(), CordonError> {
    if value.is_empty() {
        return Err(CordonError::InvalidIdentifier {
            field,
            reason: "must not be empty".into(),
        });
    }
    if value.trim().is_empty() {
        return Err(CordonError::InvalidIdentifier {
            field,
            reason: "must not be whitespace-only".into(),
        });
    }
    if value.len() > MAX_IDENTIFIER_LEN {
        return Err(CordonError::InvalidIdentifier {
            field,
            reason: format!("exceeds maximum length of {MAX_IDENTIFIER_LEN} bytes"),
        });
    }
    if value.chars().any(char::is_control) {
        return Err(CordonError::InvalidIdentifier {
            field,
            reason: "must not contain control characters".into(),
        });
    }
    Ok(())
}

/// Validates a Cordon action name.
///
/// Action names must be non-empty, at most [`MAX_IDENTIFIER_LEN`] bytes, begin with an ASCII
/// alphanumeric character, contain only ASCII alphanumeric characters or `.`, `_`, `-`, `:`,
/// and must not end with `.` or contain consecutive dots (`..`).
pub fn validate_action_name(name: &str) -> Result<(), CordonError> {
    validate_identifier("action", name)?;
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return Err(CordonError::InvalidIdentifier {
            field: "action",
            reason: "must not be empty".into(),
        });
    };
    if !first.is_ascii_alphanumeric() {
        return Err(CordonError::InvalidIdentifier {
            field: "action",
            reason: "must start with an ASCII alphanumeric character".into(),
        });
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'))
    {
        return Err(CordonError::InvalidIdentifier {
            field: "action",
            reason: "contains disallowed characters (permitted: A-Z, a-z, 0-9, '.', '_', '-', ':')"
                .into(),
        });
    }
    if name.ends_with('.') || name.contains("..") {
        return Err(CordonError::InvalidIdentifier {
            field: "action",
            reason: "must not end with '.' or contain '..'".into(),
        });
    }
    Ok(())
}
