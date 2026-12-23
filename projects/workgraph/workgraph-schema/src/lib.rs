//! Workgraph Schema: clean-room entity graph URIs (`workgraph://<kind>/<id>`),
//! dual-representation Markdown/Block documents with optimistic revision locking,
//! and Agent-Native interactive collaboration card payloads.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical URI scheme prefix for Workgraph entities.
pub const ENTITY_URI_SCHEME: &str = "workgraph://";

/// Maximum permitted length of an entity identifier segment.
pub const MAX_ENTITY_ID_LEN: usize = 128;

/// Validation and patching errors emitted by Workgraph schemas.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SchemaError {
    #[error("entity URI must start with '{ENTITY_URI_SCHEME}'")]
    InvalidScheme,
    #[error("malformed entity URI: expected 'workgraph://<kind>/<id>'")]
    MalformedUri,
    #[error("unknown entity kind '{0}'")]
    UnknownEntityKind(String),
    #[error("invalid entity identifier '{0}'")]
    InvalidEntityId(String),
    #[error("duplicate block identifier '{0}'")]
    DuplicateBlockId(String),
    #[error("block '{0}' was not found in document")]
    BlockNotFound(String),
    #[error("revision conflict: expected {expected}, actual {actual}")]
    RevisionConflict { expected: u64, actual: u64 },
    #[error("invalid heading level {0} (must be between 1 and 6)")]
    InvalidHeadingLevel(u8),
    #[error("block '{0}' is not a checklist item")]
    NotChecklistBlock(String),
    #[error("invalid card: {0}")]
    InvalidCard(String),
}

/// First-class object kinds addressable across an Agent-Native workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntityKind {
    Message,
    Thread,
    Document,
    Block,
    Task,
    Sop,
    SopRun,
    Approval,
    Endpoint,
}

impl EntityKind {
    /// Returns the canonical lowercase path segment for this entity kind.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Message => "message",
            Self::Thread => "thread",
            Self::Document => "document",
            Self::Block => "block",
            Self::Task => "task",
            Self::Sop => "sop",
            Self::SopRun => "sop_run",
            Self::Approval => "approval",
            Self::Endpoint => "endpoint",
        }
    }
}

impl fmt::Display for EntityKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EntityKind {
    type Err = SchemaError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "message" => Ok(Self::Message),
            "thread" => Ok(Self::Thread),
            "document" => Ok(Self::Document),
            "block" => Ok(Self::Block),
            "task" => Ok(Self::Task),
            "sop" => Ok(Self::Sop),
            "sop_run" => Ok(Self::SopRun),
            "approval" => Ok(Self::Approval),
            "endpoint" => Ok(Self::Endpoint),
            other => Err(SchemaError::UnknownEntityKind(other.to_string())),
        }
    }
}

/// Typed reference to any workspace entity (`workgraph://<kind>/<id>`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EntityRef {
    pub kind: EntityKind,
    pub id: String,
}

impl EntityRef {
    /// Creates and validates an [`EntityRef`].
    pub fn new(kind: EntityKind, id: impl Into<String>) -> Result<Self, SchemaError> {
        let id = id.into();
        validate_entity_id(&id)?;
        Ok(Self { kind, id })
    }

    /// Parses a `workgraph://<kind>/<id>` URI string into a validated [`EntityRef`].
    pub fn parse_uri(uri: &str) -> Result<Self, SchemaError> {
        let Some(rest) = uri.strip_prefix(ENTITY_URI_SCHEME) else {
            return Err(SchemaError::InvalidScheme);
        };
        let Some((raw_kind, raw_id)) = rest.split_once('/') else {
            return Err(SchemaError::MalformedUri);
        };
        if raw_id.contains('/') {
            return Err(SchemaError::MalformedUri);
        }
        let kind = EntityKind::from_str(raw_kind)?;
        Self::new(kind, raw_id)
    }

    /// Formats this reference as a canonical `workgraph://<kind>/<id>` URI.
    pub fn to_uri(&self) -> String {
        format!("{ENTITY_URI_SCHEME}{}/{}", self.kind.as_str(), self.id)
    }
}

impl fmt::Display for EntityRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{ENTITY_URI_SCHEME}{}/{}", self.kind.as_str(), self.id)
    }
}

impl FromStr for EntityRef {
    type Err = SchemaError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_uri(s)
    }
}

fn validate_entity_id(id: &str) -> Result<(), SchemaError> {
    if id.is_empty() || id.len() > MAX_ENTITY_ID_LEN || id.contains("..") {
        return Err(SchemaError::InvalidEntityId(id.to_string()));
    }
    let valid_chars = id
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'));
    let starts_alnum = id
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    if !valid_chars || !starts_alnum {
        return Err(SchemaError::InvalidEntityId(id.to_string()));
    }
    Ok(())
}

/// Visual tone for structured callout blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CalloutTone {
    Info,
    Warning,
    Critical,
}

impl CalloutTone {
    fn label(&self) -> &'static str {
        match self {
            Self::Info => "NOTE",
            Self::Warning => "WARNING",
            Self::Critical => "CAUTION",
        }
    }
}

/// Typed content variant of a single dual-representation document block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BlockKind {
    Heading { level: u8, text: String },
    Paragraph { text: String },
    ChecklistItem { checked: bool, text: String },
    CodeFence { language: String, code: String },
    Callout { tone: CalloutTone, text: String },
    EntityEmbed { target: EntityRef, caption: String },
}

impl BlockKind {
    fn validate(&self) -> Result<(), SchemaError> {
        match self {
            Self::Heading { level, .. } if !(1..=6).contains(level) => {
                Err(SchemaError::InvalidHeadingLevel(*level))
            }
            Self::EntityEmbed { target, .. } => validate_entity_id(&target.id),
            _ => Ok(()),
        }
    }

    fn render_markdown(&self) -> String {
        match self {
            Self::Heading { level, text } => {
                let hashes = "#".repeat(usize::from(*level));
                format!("{hashes} {text}")
            }
            Self::Paragraph { text } => text.clone(),
            Self::ChecklistItem { checked, text } => {
                let mark = if *checked { "x" } else { " " };
                format!("- [{mark}] {text}")
            }
            Self::CodeFence { language, code } => format!("```{language}\n{code}\n```"),
            Self::Callout { tone, text } => {
                let label = tone.label();
                format!("> [!{label}] {text}")
            }
            Self::EntityEmbed { target, caption } => {
                let uri = target.to_uri();
                format!("> Embedded [{caption}]({uri})")
            }
        }
    }
}

/// Single addressable block inside a dual-representation [`Document`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub id: String,
    pub kind: BlockKind,
}

impl Block {
    /// Creates and validates a block with a stable identifier.
    pub fn new(id: impl Into<String>, kind: BlockKind) -> Result<Self, SchemaError> {
        let id = id.into();
        validate_entity_id(&id)?;
        kind.validate()?;
        Ok(Self { id, kind })
    }
}

/// Single surgical block-level edit operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PatchOp {
    InsertAfter {
        after_block_id: Option<String>,
        block: Block,
    },
    ReplaceBlock {
        block_id: String,
        kind: BlockKind,
    },
    ToggleChecklist {
        block_id: String,
        checked: bool,
    },
    DeleteBlock {
        block_id: String,
    },
}

/// Optimistic-concurrency batch of block operations proposed by a human or agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentPatch {
    pub expected_revision: u64,
    pub author: String,
    pub summary: String,
    pub ops: Vec<PatchOp>,
}

/// Dual-representation workspace document (structured blocks + deterministic Markdown view).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Document {
    pub doc_ref: EntityRef,
    pub title: String,
    pub revision: u64,
    pub blocks: Vec<Block>,
}

impl Document {
    /// Creates a validated revision-1 document.
    pub fn new(
        id: impl Into<String>,
        title: impl Into<String>,
        blocks: Vec<Block>,
    ) -> Result<Self, SchemaError> {
        let doc_ref = EntityRef::new(EntityKind::Document, id)?;
        let mut seen = BTreeSet::new();
        for block in &blocks {
            validate_entity_id(&block.id)?;
            block.kind.validate()?;
            if !seen.insert(block.id.clone()) {
                return Err(SchemaError::DuplicateBlockId(block.id.clone()));
            }
        }
        Ok(Self {
            doc_ref,
            title: title.into(),
            revision: 1,
            blocks,
        })
    }

    /// Atomically validates and applies `patch` against this document, bumping `revision` on success.
    pub fn apply_patch(&mut self, patch: &DocumentPatch) -> Result<u64, SchemaError> {
        if patch.expected_revision != self.revision {
            return Err(SchemaError::RevisionConflict {
                expected: patch.expected_revision,
                actual: self.revision,
            });
        }

        let mut staged = self.blocks.clone();
        for op in &patch.ops {
            apply_single_op(&mut staged, op)?;
        }

        self.blocks = staged;
        self.revision = self.revision.saturating_add(1);
        Ok(self.revision)
    }

    /// Extracts every embedded [`EntityRef`] referenced by `EntityEmbed` blocks in document order.
    pub fn embedded_entities(&self) -> Vec<EntityRef> {
        let mut refs = Vec::new();
        for block in &self.blocks {
            if let BlockKind::EntityEmbed { target, .. } = &block.kind {
                refs.push(target.clone());
            }
        }
        refs
    }

    /// Deterministically renders the structured document into human-readable Markdown.
    pub fn render_markdown(&self) -> String {
        let mut sections = Vec::with_capacity(self.blocks.len() + 1);
        sections.push(format!("# {}", self.title));
        for block in &self.blocks {
            sections.push(block.kind.render_markdown());
        }
        sections.join("\n\n")
    }
}

fn apply_single_op(blocks: &mut Vec<Block>, op: &PatchOp) -> Result<(), SchemaError> {
    match op {
        PatchOp::InsertAfter {
            after_block_id,
            block,
        } => {
            validate_entity_id(&block.id)?;
            block.kind.validate()?;
            if blocks.iter().any(|existing| existing.id == block.id) {
                return Err(SchemaError::DuplicateBlockId(block.id.clone()));
            }
            match after_block_id {
                None => blocks.insert(0, block.clone()),
                Some(anchor) => {
                    let Some(pos) = blocks.iter().position(|b| &b.id == anchor) else {
                        return Err(SchemaError::BlockNotFound(anchor.clone()));
                    };
                    blocks.insert(pos + 1, block.clone());
                }
            }
            Ok(())
        }
        PatchOp::ReplaceBlock { block_id, kind } => {
            kind.validate()?;
            let Some(slot) = blocks.iter_mut().find(|b| &b.id == block_id) else {
                return Err(SchemaError::BlockNotFound(block_id.clone()));
            };
            slot.kind = kind.clone();
            Ok(())
        }
        PatchOp::ToggleChecklist { block_id, checked } => {
            let Some(slot) = blocks.iter_mut().find(|b| &b.id == block_id) else {
                return Err(SchemaError::BlockNotFound(block_id.clone()));
            };
            match &mut slot.kind {
                BlockKind::ChecklistItem { checked: flag, .. } => {
                    *flag = *checked;
                    Ok(())
                }
                _ => Err(SchemaError::NotChecklistBlock(block_id.clone())),
            }
        }
        PatchOp::DeleteBlock { block_id } => {
            let Some(pos) = blocks.iter().position(|b| &b.id == block_id) else {
                return Err(SchemaError::BlockNotFound(block_id.clone()));
            };
            blocks.remove(pos);
            Ok(())
        }
    }
}

/// Visual priority for an interactive card action button.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionStyle {
    Primary,
    Secondary,
    Danger,
}

/// Structured action button attached to an interactive IM/workspace card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardAction {
    pub id: String,
    pub label: String,
    pub style: ActionStyle,
    pub action_name: String,
    pub requires_confirmation: bool,
}

/// Domain-specific payload for an Agent-Native interactive card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CardPayload {
    ApprovalRequest {
        approval_ref: EntityRef,
        action: String,
        risk_tier: String,
        params_digest: String,
        principal_id: String,
        expires_at: DateTime<Utc>,
    },
    SopProgress {
        run_ref: EntityRef,
        sop_ref: EntityRef,
        completed_steps: u32,
        total_steps: u32,
        suspended_step: Option<String>,
    },
    AgentProposal {
        target_doc: EntityRef,
        base_revision: u64,
        op_count: usize,
        rationale: String,
    },
}

/// Typed interactive card exchanged in chat streams and desktop workspace feeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractiveCard {
    pub card_id: String,
    pub title: String,
    pub summary: String,
    pub created_at: DateTime<Utc>,
    pub payload: CardPayload,
    pub actions: Vec<CardAction>,
}

impl InteractiveCard {
    /// Validates card metadata, unique action identifiers, and payload invariants.
    pub fn validate(&self) -> Result<(), SchemaError> {
        validate_entity_id(&self.card_id)?;
        if self.title.trim().is_empty() {
            return Err(SchemaError::InvalidCard("title must not be empty".into()));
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
                params_digest,
                principal_id,
                ..
            } => {
                if approval_ref.kind != EntityKind::Approval {
                    return Err(SchemaError::InvalidCard(
                        "approval_ref must have entity kind 'approval'".into(),
                    ));
                }
                validate_entity_id(&approval_ref.id)?;
                if action.trim().is_empty()
                    || params_digest.trim().is_empty()
                    || principal_id.trim().is_empty()
                {
                    return Err(SchemaError::InvalidCard(
                        "approval card fields must not be empty".into(),
                    ));
                }
            }
            CardPayload::SopProgress {
                run_ref,
                sop_ref,
                completed_steps,
                total_steps,
                ..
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
            }
            CardPayload::AgentProposal {
                target_doc,
                op_count,
                rationale,
                ..
            } => {
                if target_doc.kind != EntityKind::Document {
                    return Err(SchemaError::InvalidCard(
                        "target_doc must have entity kind 'document'".into(),
                    ));
                }
                validate_entity_id(&target_doc.id)?;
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use chrono::Duration;

    use super::*;

    #[test]
    fn entity_ref_parses_formats_and_rejects_traversal() {
        let parsed: EntityRef = "workgraph://sop_run/run-2026-001".parse().unwrap();
        assert_eq!(parsed.kind, EntityKind::SopRun);
        assert_eq!(parsed.id, "run-2026-001");
        assert_eq!(parsed.to_uri(), "workgraph://sop_run/run-2026-001");

        let bad_scheme = EntityRef::parse_uri("https://example.com/doc/1");
        assert_eq!(bad_scheme, Err(SchemaError::InvalidScheme));

        let bad_kind = EntityRef::parse_uri("workgraph://unknown/abc");
        let expected_kind = Err(SchemaError::UnknownEntityKind("unknown".into()));
        assert_eq!(bad_kind, expected_kind);

        let traversal = EntityRef::parse_uri("workgraph://document/a..b");
        assert!(matches!(traversal, Err(SchemaError::InvalidEntityId(_))));

        let extra_slash = EntityRef::parse_uri("workgraph://document/a/b");
        assert_eq!(extra_slash, Err(SchemaError::MalformedUri));
    }

    #[test]
    fn dual_representation_document_patches_atomically_and_renders_markdown() {
        let run_ref = EntityRef::new(EntityKind::SopRun, "run-101").unwrap();
        let mut doc = Document::new(
            "inc-42",
            "Split-Tunnel Triage",
            vec![
                Block::new(
                    "b1",
                    BlockKind::Heading {
                        level: 2,
                        text: "Summary".into(),
                    },
                )
                .unwrap(),
                Block::new(
                    "b2",
                    BlockKind::ChecklistItem {
                        checked: false,
                        text: "Verify probe endpoint 198.51.100.10".into(),
                    },
                )
                .unwrap(),
                Block::new(
                    "b3",
                    BlockKind::EntityEmbed {
                        target: run_ref.clone(),
                        caption: "Live Diagnostic Trace".into(),
                    },
                )
                .unwrap(),
            ],
        )
        .unwrap();

        let patch = DocumentPatch {
            expected_revision: 1,
            author: "ops-agent".into(),
            summary: "Check off probe item and append resolution note".into(),
            ops: vec![
                PatchOp::ToggleChecklist {
                    block_id: "b2".into(),
                    checked: true,
                },
                PatchOp::InsertAfter {
                    after_block_id: Some("b3".into()),
                    block: Block::new(
                        "b4",
                        BlockKind::Callout {
                            tone: CalloutTone::Info,
                            text: "Route prefix 198.51.100.0/24 healthy.".into(),
                        },
                    )
                    .unwrap(),
                },
            ],
        };

        let next_rev = doc.apply_patch(&patch).unwrap();
        assert_eq!(next_rev, 2);
        assert_eq!(doc.embedded_entities(), vec![run_ref]);

        let md = doc.render_markdown();
        assert!(md.contains("# Split-Tunnel Triage"));
        assert!(md.contains("- [x] Verify probe endpoint 198.51.100.10"));
        assert!(md.contains("workgraph://sop_run/run-101"));
        assert!(md.contains("> [!NOTE] Route prefix 198.51.100.0/24 healthy."));

        // Stale revision must be rejected without mutating state.
        let stale = doc.apply_patch(&patch);
        assert_eq!(
            stale,
            Err(SchemaError::RevisionConflict {
                expected: 1,
                actual: 2,
            })
        );

        // Atomic rollback if a later operation in a batch fails.
        let failing_batch = DocumentPatch {
            expected_revision: 2,
            author: "ops-agent".into(),
            summary: "Bad batch".into(),
            ops: vec![
                PatchOp::DeleteBlock {
                    block_id: "b4".into(),
                },
                PatchOp::DeleteBlock {
                    block_id: "missing-block".into(),
                },
            ],
        };
        let err = doc.apply_patch(&failing_batch);
        assert_eq!(err, Err(SchemaError::BlockNotFound("missing-block".into())));
        assert_eq!(doc.revision, 2);
        assert_eq!(doc.blocks.len(), 4);
    }

    #[test]
    fn validates_interactive_cards_and_rejects_inconsistent_payloads() {
        let now = Utc::now();
        let card = InteractiveCard {
            card_id: "card-approval-1".into(),
            title: "Approve Split-Tunnel Repair".into(),
            summary: "Agent requested L2 action local.net.repair".into(),
            created_at: now,
            payload: CardPayload::ApprovalRequest {
                approval_ref: EntityRef::new(EntityKind::Approval, "req-9").unwrap(),
                action: "local.net.repair".into(),
                risk_tier: "l2_human_consent".into(),
                params_digest: "abc123def456".into(),
                principal_id: "alice@example.com".into(),
                expires_at: now + Duration::seconds(120),
            },
            actions: vec![
                CardAction {
                    id: "approve".into(),
                    label: "Approve Once".into(),
                    style: ActionStyle::Primary,
                    action_name: "cordon.consent.approve".into(),
                    requires_confirmation: true,
                },
                CardAction {
                    id: "reject".into(),
                    label: "Reject".into(),
                    style: ActionStyle::Danger,
                    action_name: "cordon.consent.reject".into(),
                    requires_confirmation: false,
                },
            ],
        };
        assert!(card.validate().is_ok());

        let json = serde_json::to_string(&card).unwrap();
        let restored: InteractiveCard = serde_json::from_str(&json).unwrap();
        assert_eq!(restored, card);

        let bad_progress = InteractiveCard {
            card_id: "card-progress-bad".into(),
            title: "SOP Progress".into(),
            summary: "Invalid step counts".into(),
            created_at: now,
            payload: CardPayload::SopProgress {
                run_ref: EntityRef::new(EntityKind::SopRun, "run-1").unwrap(),
                sop_ref: EntityRef::new(EntityKind::Sop, "sop-net").unwrap(),
                completed_steps: 5,
                total_steps: 3,
                suspended_step: None,
            },
            actions: Vec::new(),
        };
        let bad_progress_res = bad_progress.validate();
        assert!(matches!(bad_progress_res, Err(SchemaError::InvalidCard(_))));
    }
}
