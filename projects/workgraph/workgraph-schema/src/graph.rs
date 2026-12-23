//! Pure-Rust in-memory [`WorkspaceGraph`] indexing dual-representation documents,
//! interactive cards, and bidirectional entity backlinks.

use std::collections::{BTreeMap, BTreeSet};

use crate::card::InteractiveCard;
use crate::document::{Document, DocumentPatch};
use crate::entity::{EntityKind, EntityRef};
use crate::error::SchemaError;

/// In-memory workspace entity store and bidirectional reference index.
///
/// Tracks [`Document`]s, [`InteractiveCard`]s, and directed entity references across
/// both embedded document entities (`BlockKind::EntityEmbed`) and interactive card
/// payloads (`ApprovalRequest`, `SopProgress`, `AgentProposal`).
///
/// # Examples
///
/// ```
/// use workgraph_schema::{Block, BlockKind, Document, EntityKind, EntityRef, WorkspaceGraph};
///
/// let run_ref = EntityRef::new(EntityKind::SopRun, "run-101").unwrap();
/// let doc = Document::new(
///     "inc-42",
///     "Incident 42",
///     vec![Block::new(
///         "b1",
///         BlockKind::EntityEmbed {
///             target: run_ref.clone(),
///             caption: "Diagnostic Run".into(),
///         },
///     )
///     .unwrap()],
/// )
/// .unwrap();
///
/// let mut graph = WorkspaceGraph::new();
/// let doc_ref = graph.insert_document(doc).unwrap();
/// assert!(graph.outgoing_refs(&doc_ref).contains(&run_ref));
/// assert!(graph.incoming_refs(&run_ref).contains(&doc_ref));
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspaceGraph {
    documents: BTreeMap<EntityRef, Document>,
    cards: BTreeMap<String, InteractiveCard>,
    outgoing: BTreeMap<EntityRef, BTreeSet<EntityRef>>,
    incoming: BTreeMap<EntityRef, BTreeSet<EntityRef>>,
}

impl WorkspaceGraph {
    /// Creates an empty [`WorkspaceGraph`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Validates and inserts (or replaces) a [`Document`], refreshing its entity reference index.
    pub fn insert_document(&mut self, doc: Document) -> Result<EntityRef, SchemaError> {
        doc.validate()?;
        let doc_ref = doc.doc_ref.clone();
        let targets: BTreeSet<EntityRef> = doc.embedded_entities().into_iter().collect();
        self.update_edges(&doc_ref, targets);
        self.documents.insert(doc_ref.clone(), doc);
        Ok(doc_ref)
    }

    /// Looks up a stored [`Document`] by its canonical [`EntityRef`].
    pub fn get_document(&self, doc_ref: &EntityRef) -> Option<&Document> {
        self.documents.get(doc_ref)
    }

    /// Removes a [`Document`] and all of its indexed outgoing/incoming reference edges.
    pub fn remove_document(&mut self, doc_ref: &EntityRef) -> Option<Document> {
        let removed = self.documents.remove(doc_ref)?;
        self.update_edges(doc_ref, BTreeSet::new());
        Some(removed)
    }

    /// Atomically applies `patch` to the indexed document at `doc_ref` and refreshes
    /// all outgoing/incoming backlink edges on success.
    ///
    /// If validation or optimistic-revision checks fail, neither the document nor the
    /// reference index is mutated.
    pub fn apply_document_patch(
        &mut self,
        doc_ref: &EntityRef,
        patch: &DocumentPatch,
    ) -> Result<u64, SchemaError> {
        let Some(doc) = self.documents.get_mut(doc_ref) else {
            return Err(SchemaError::DocumentNotFound(doc_ref.to_uri()));
        };
        let next_rev = doc.apply_patch(patch)?;
        let targets: BTreeSet<EntityRef> = doc.embedded_entities().into_iter().collect();
        self.update_edges(doc_ref, targets);
        Ok(next_rev)
    }

    /// Validates and inserts (or replaces) an [`InteractiveCard`], refreshing its
    /// reference edges under `workgraph://card/<card_id>`.
    pub fn insert_card(&mut self, card: InteractiveCard) -> Result<EntityRef, SchemaError> {
        card.validate()?;
        let card_ref = card.entity_ref()?;
        let targets: BTreeSet<EntityRef> = card.referenced_entities().into_iter().collect();
        self.update_edges(&card_ref, targets);
        self.cards.insert(card.card_id.clone(), card);
        Ok(card_ref)
    }

    /// Looks up a stored [`InteractiveCard`] by its `card_id`.
    pub fn get_card(&self, card_id: &str) -> Option<&InteractiveCard> {
        self.cards.get(card_id)
    }

    /// Removes an [`InteractiveCard`] by `card_id` and cleans up its indexed reference edges.
    pub fn remove_card(&mut self, card_id: &str) -> Option<InteractiveCard> {
        let removed = self.cards.remove(card_id)?;
        if let Ok(card_ref) = EntityRef::new(EntityKind::Card, &removed.card_id) {
            self.update_edges(&card_ref, BTreeSet::new());
        }
        Some(removed)
    }

    /// Returns all entities directly referenced by `source` (embedded entities or card links).
    pub fn outgoing_refs(&self, source: &EntityRef) -> BTreeSet<EntityRef> {
        self.outgoing.get(source).cloned().unwrap_or_default()
    }

    /// Returns all workspace entities (documents and interactive cards) linking to `target`.
    pub fn incoming_refs(&self, target: &EntityRef) -> BTreeSet<EntityRef> {
        self.incoming.get(target).cloned().unwrap_or_default()
    }

    /// Returns the number of indexed documents.
    pub fn document_count(&self) -> usize {
        self.documents.len()
    }

    /// Returns the number of indexed interactive cards.
    pub fn card_count(&self) -> usize {
        self.cards.len()
    }

    fn update_edges(&mut self, source: &EntityRef, new_targets: BTreeSet<EntityRef>) {
        if let Some(old_targets) = self.outgoing.remove(source) {
            for old_target in old_targets {
                let remove_key = if let Some(backlinks) = self.incoming.get_mut(&old_target) {
                    backlinks.remove(source);
                    backlinks.is_empty()
                } else {
                    false
                };
                if remove_key {
                    self.incoming.remove(&old_target);
                }
            }
        }

        if !new_targets.is_empty() {
            for target in &new_targets {
                self.incoming
                    .entry(target.clone())
                    .or_default()
                    .insert(source.clone());
            }
            self.outgoing.insert(source.clone(), new_targets);
        }
    }
}
