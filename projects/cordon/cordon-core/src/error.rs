//! Error types returned by the Cordon action bus and consent subsystem.

use thiserror::Error;

use crate::consent::ConsentChallenge;

/// Error returned by Cordon identity, policy, consent, audit, and registry operations.
#[derive(Debug, Error)]
pub enum CordonError {
    /// No handler is registered under the requested action name.
    #[error("action not found: {0}")]
    ActionNotFound(String),
    /// The action is classified as `L3Forbidden` and can never be executed on the bus.
    #[error("action '{0}' is hard-forbidden (L3)")]
    ForbiddenAction(String),
    /// Effective `principal ∩ agent` scopes do not satisfy the action's required scopes.
    #[error("insufficient scopes for action '{action}'; required: {required:?}")]
    InsufficientScopes {
        /// Registered action name.
        action: String,
        /// Required scopes declared by the action descriptor.
        required: Vec<String>,
    },
    /// Supplied JSON parameters failed schema validation or canonicalization bounds.
    #[error("invalid parameters: {0}")]
    InvalidParams(String),
    /// An identifier (`action`, `principal_id`, `agent_id`, `key_id`, scope) failed validation.
    #[error("invalid identifier for {field}: {reason}")]
    InvalidIdentifier {
        /// Name of the field that failed validation.
        field: &'static str,
        /// Human-readable validation failure reason.
        reason: String,
    },
    /// Action registration failed due to a duplicate name or invalid descriptor.
    #[error("invalid action registration: {0}")]
    InvalidRegistration(String),
    /// Requested consent TTL or clock skew fell outside permitted safety bounds.
    #[error("invalid consent TTL: {0}")]
    InvalidTtl(String),
    /// An `L2HumanConsent` action was invoked without an attached signed consent ticket.
    #[error("human consent required for action '{}'", .0.action)]
    ConsentRequired(ConsentChallenge),
    /// An attached `ConsentTicket` failed cryptographic, temporal, replay, or binding checks.
    #[error("invalid consent ticket: {0}")]
    InvalidConsent(String),
    /// The registered [`crate::ActionHandler`] returned an execution error.
    #[error("handler execution failed: {0}")]
    ExecutionFailed(String),
    /// An unexpected internal synchronization or serialization error occurred.
    #[error("internal error: {0}")]
    Internal(String),
}
