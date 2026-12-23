//! Error types emitted by Workgraph schema validation, patching, parsing, and indexing.

use thiserror::Error;

use crate::entity::ENTITY_URI_SCHEME;

/// Validation, Markdown parsing, patching, and graph errors emitted by Workgraph schemas.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SchemaError {
    /// Entity URI did not begin with [`ENTITY_URI_SCHEME`].
    #[error("entity URI must start with '{ENTITY_URI_SCHEME}'")]
    InvalidScheme,
    /// Entity URI did not match the `workgraph://<kind>/<id>` structure.
    #[error("malformed entity URI: expected 'workgraph://<kind>/<id>'")]
    MalformedUri,
    /// Entity URI specified an unrecognized [`crate::EntityKind`] path segment.
    #[error("unknown entity kind '{0}'")]
    UnknownEntityKind(String),
    /// Identifier violated length, character, dot, traversal, or reserved-name rules.
    #[error("invalid entity identifier '{0}'")]
    InvalidEntityId(String),
    /// Document title was empty, whitespace-only, or contained line breaks / control chars.
    #[error("invalid document title: {0}")]
    InvalidTitle(String),
    /// Block content violated structural or rendering safety invariants.
    #[error("invalid block: {0}")]
    InvalidBlock(String),
    /// Document metadata violated structural invariants (e.g., non-document ref or revision 0).
    #[error("invalid document: {0}")]
    InvalidDocument(String),
    /// Requested document was not found in a [`crate::WorkspaceGraph`].
    #[error("document '{0}' was not found in workspace graph")]
    DocumentNotFound(String),
    /// Two blocks within the same document shared an identifier.
    #[error("duplicate block identifier '{0}'")]
    DuplicateBlockId(String),
    /// Patch operation referenced a block identifier absent from the document.
    #[error("block '{0}' was not found in document")]
    BlockNotFound(String),
    /// Optimistic concurrency revision check failed during patching.
    #[error("revision conflict: expected {expected}, actual {actual}")]
    RevisionConflict {
        /// Revision expected by the caller.
        expected: u64,
        /// Current document revision.
        actual: u64,
    },
    /// Incrementing the document revision would overflow `u64::MAX`.
    #[error("document revision overflow")]
    RevisionOverflow,
    /// Patch contained zero operations.
    #[error("document patch must contain at least one operation")]
    EmptyPatch,
    /// Patch metadata (`author` or `summary`) failed validation.
    #[error("invalid document patch: {0}")]
    InvalidPatch(String),
    /// Heading block specified a level outside `1..=6`.
    #[error("invalid heading level {0} (must be between 1 and 6)")]
    InvalidHeadingLevel(u8),
    /// `ToggleChecklist` targeted a block whose kind is not `BlockKind::ChecklistItem`.
    #[error("block '{0}' is not a checklist item")]
    NotChecklistBlock(String),
    /// Interactive card metadata, actions, or domain payload failed validation.
    #[error("invalid card: {0}")]
    InvalidCard(String),
    /// Markdown input could not be parsed into a valid [`crate::Document`].
    #[error("invalid markdown: {0}")]
    InvalidMarkdown(String),
}
