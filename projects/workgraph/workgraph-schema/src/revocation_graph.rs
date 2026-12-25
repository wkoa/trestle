//! Read-only, metadata-only projection of a trusted workspace's source history.
//!
//! Restore a complete, contiguous journal against an **independently trusted**
//! current head. The host authenticates every entry, supplies opaque IDs and
//! must check the live head and object visibility again on each read. Scope
//! labels, a saved cache, and a historically accepted result are not authority.
//! This module stores neither bodies nor snippets and does not erase storage.

use crate::provenance::{Pointer, ScopedReference, Visible};
use crate::EntityRef;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Scope + generation + last committed sequence from a rollback-resistant
/// store outside the snapshot being restored. Generation changes on reset.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalHead {
    pub scope: String,
    pub generation: u64,
    pub sequence: u64,
}

/// Source history normally comes from the application's authorised transaction
/// boundary; do not accept these records as user-asserted access grants.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalEntry {
    pub generation: u64,
    pub sequence: u64,
    pub action: Change,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Invalidated {
    Withdrawn,
    Expired,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Change {
    /// Declare exactly one immutable version. All parents must already exist.
    /// A new version of the same entity must name its prior current version.
    Register {
        reference: ScopedReference,
        derives_from: Vec<ScopedReference>,
        replaces: Option<ScopedReference>,
    },
    /// A terminal mark. Repeated marks have no further effect; the earliest
    /// mark on that version remains the reason reported for its audit record.
    Invalidate {
        reference: ScopedReference,
        reason: Invalidated,
    },
}

/// No error includes identifiers, payloads, or labels from another workspace.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RestoreError {
    #[error("invalid trusted head")]
    Head,
    #[error("journal missing, stale, reordered, or not independently verified")]
    Journal,
    #[error("invalid reference, duplicate version, or wrong workspace")]
    Reference,
    #[error("invalid ancestry, dependency, or replacement order")]
    Ancestry,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SourceState {
    Current,
    Superseded,
    Invalidated { reason: Invalidated, sequence: u64 },
    DependencyUnavailable,
}

/// Only opaque, host-approved source metadata is suitable for audit display.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Audit {
    pub reference: ScopedReference,
    pub state: SourceState,
    pub observed_at: u64,
}

#[derive(Debug)]
struct Node {
    reference: ScopedReference,
    parents: Vec<usize>,
    replaces: Option<usize>,
    superseded: bool,
    terminal: Option<(Invalidated, u64)>,
    // A superseded version is not directly usable, but replacement ancestry
    // may still be intact. A later withdrawal on that old version blocks
    // descendants reached via either edge type.
    lineage_live: bool,
    state: SourceState,
}

type Key = (EntityRef, u64);

#[derive(Debug)]
pub struct RevocationGraph {
    head: JournalHead,
    nodes: Vec<Node>,
    keys: BTreeMap<Key, usize>,
}

impl RevocationGraph {
    /// Reject an absent log, any gap/truncation, a different generation or an
    /// entry whose contents cannot be vouched for by the authoritative host.
    /// A zero watermark only denotes a genuinely empty registered workspace.
    pub fn restore(
        head: &JournalHead,
        entries: Option<&[JournalEntry]>,
        mut authentic_entry: impl FnMut(&JournalEntry) -> bool,
    ) -> Result<Self, RestoreError> {
        if head.generation == 0
            || head.scope.is_empty()
            || head.scope.trim() != head.scope
            || head.scope.len() > 128
            || head.scope.chars().any(char::is_control)
        {
            return Err(RestoreError::Head);
        }
        let entries = entries.ok_or(RestoreError::Journal)?;
        if u64::try_from(entries.len()).ok() != Some(head.sequence) {
            return Err(RestoreError::Journal);
        }
        let mut projected = Self {
            head: head.clone(),
            nodes: Vec::new(),
            keys: BTreeMap::new(),
        };
        let mut latest = BTreeMap::<EntityRef, usize>::new();
        for (i, entry) in entries.iter().enumerate() {
            if entry.generation != head.generation
                || u64::try_from(i).ok().and_then(|n| n.checked_add(1)) != Some(entry.sequence)
                || !authentic_entry(entry)
            {
                return Err(RestoreError::Journal);
            }
            match &entry.action {
                Change::Register {
                    reference,
                    derives_from,
                    replaces,
                } => {
                    if !projected.in_scope(reference)
                        || projected.keys.contains_key(&Self::key(reference))
                    {
                        return Err(RestoreError::Reference);
                    }
                    let previous = match (latest.get(&reference.entity), replaces) {
                        (None, None) => None,
                        (Some(&idx), Some(old))
                            if projected.position(old) == Some(idx)
                                && old.revision < reference.revision =>
                        {
                            Some(idx)
                        }
                        _ => return Err(RestoreError::Ancestry),
                    };
                    let mut parents = BTreeSet::new();
                    for parent in derives_from {
                        // Inserting the new node only after resolving parents
                        // rules out self, forward reference and cyclic edges.
                        let parent = projected.position(parent).ok_or(RestoreError::Ancestry)?;
                        if Some(parent) == previous || !parents.insert(parent) {
                            return Err(RestoreError::Ancestry);
                        }
                    }
                    if let Some(idx) = previous {
                        projected.nodes[idx].superseded = true;
                    }
                    let idx = projected.nodes.len();
                    latest.insert(reference.entity.clone(), idx);
                    projected.keys.insert(Self::key(reference), idx);
                    projected.nodes.push(Node {
                        reference: reference.clone(),
                        parents: parents.into_iter().collect(),
                        replaces: previous,
                        superseded: false,
                        terminal: None,
                        lineage_live: false,
                        state: SourceState::DependencyUnavailable,
                    });
                }
                Change::Invalidate { reference, reason } => {
                    let idx = projected
                        .position(reference)
                        .ok_or(RestoreError::Reference)?;
                    projected.nodes[idx]
                        .terminal
                        .get_or_insert((*reason, entry.sequence));
                }
            }
        }
        for idx in 0..projected.nodes.len() {
            let (earlier, remaining) = projected.nodes.split_at_mut(idx);
            let node = &mut remaining[0];
            let dependencies_live = node
                .parents
                .iter()
                .all(|&p| earlier[p].state == SourceState::Current)
                && node.replaces.is_none_or(|p| earlier[p].lineage_live);
            node.lineage_live = node.terminal.is_none() && dependencies_live;
            node.state = if let Some((reason, sequence)) = node.terminal {
                SourceState::Invalidated { reason, sequence }
            } else if !dependencies_live {
                SourceState::DependencyUnavailable
            } else if node.superseded {
                SourceState::Superseded
            } else {
                SourceState::Current
            };
        }
        Ok(projected)
    }

    fn key(reference: &ScopedReference) -> Key {
        (reference.entity.clone(), reference.revision)
    }

    fn in_scope(&self, reference: &ScopedReference) -> bool {
        reference.valid() && !reference.deleted && reference.scope == self.head.scope
    }

    fn position(&self, reference: &ScopedReference) -> Option<usize> {
        self.in_scope(reference)
            .then(|| self.keys.get(&Self::key(reference)).copied())
            .flatten()
    }

    fn visible_path(
        &self,
        idx: usize,
        may_inspect: &mut impl FnMut(&ScopedReference) -> bool,
    ) -> bool {
        let mut seen = BTreeSet::new();
        let mut pending = vec![idx];
        while let Some(current) = pending.pop() {
            if seen.insert(current) {
                let node = &self.nodes[current];
                if !may_inspect(&node.reference) {
                    return false;
                }
                pending.extend(node.parents.iter().copied());
                pending.extend(node.replaces);
            }
        }
        true
    }

    /// Current assessment, not a re-issued historical approval. The authenticated
    /// caller must be allowed to inspect the object's and all ancestors' metadata;
    /// denial, missing references and stale projections are indistinguishable.
    pub fn audit(
        &self,
        current_head: &JournalHead,
        reference: &ScopedReference,
        mut may_inspect: impl FnMut(&ScopedReference) -> bool,
    ) -> Option<Audit> {
        if current_head != &self.head {
            return None;
        }
        let idx = self.position(reference)?;
        self.visible_path(idx, &mut may_inspect).then(|| Audit {
            reference: reference.clone(),
            state: self.nodes[idx].state,
            observed_at: self.head.sequence,
        })
    }

    /// Materialize a body only when this precise version is currently usable.
    /// Lookup performs *its own* authenticated payload-level access check.
    /// Host must observe head, metadata visibility and body under a consistent
    /// read or recheck the head and access before presenting the result.
    pub fn resolve_current<T>(
        &self,
        current_head: &JournalHead,
        reference: &ScopedReference,
        may_inspect: impl FnMut(&ScopedReference) -> bool,
        lookup: impl FnOnce(&EntityRef) -> Option<Visible<T>>,
    ) -> Option<Visible<T>> {
        let audit = self.audit(current_head, reference, may_inspect)?;
        if audit.state != SourceState::Current {
            return None;
        }
        Pointer::Scoped(audit.reference).resolve(&current_head.scope, None, lookup)
    }

    /// Visible, currently usable versions that would become unavailable on
    /// withdrawal, including the target if current. Hidden items are omitted
    /// without a count; this is not an authoritative global deletion report.
    pub fn withdrawal_preview(
        &self,
        current_head: &JournalHead,
        reference: &ScopedReference,
        mut may_inspect: impl FnMut(&ScopedReference) -> bool,
    ) -> Option<Vec<ScopedReference>> {
        if current_head != &self.head {
            return None;
        }
        let target = self.position(reference)?;
        let mut touched = vec![false; self.nodes.len()];
        let mut required = vec![false; self.nodes.len()];
        for (idx, node) in self.nodes.iter().enumerate() {
            touched[idx] = idx == target
                || node.parents.iter().any(|&p| touched[p])
                || node.replaces.is_some_and(|p| touched[p]);
            required[idx] = idx == target || (touched[idx] && node.state == SourceState::Current);
        }
        // Only check ACLs for candidate results and their ancestry. Reusing
        // topological order prevents quadratic rechecks across a long chain.
        for (idx, node) in self.nodes.iter().enumerate().rev() {
            if required[idx] {
                for p in node.parents.iter().copied().chain(node.replaces) {
                    required[p] = true;
                }
            }
        }
        let mut accessible = vec![false; self.nodes.len()];
        let mut visible = Vec::new();
        for (idx, node) in self.nodes.iter().enumerate() {
            accessible[idx] = required[idx]
                && node.parents.iter().all(|&p| accessible[p])
                && node.replaces.is_none_or(|p| accessible[p])
                && may_inspect(&node.reference);
            if touched[idx] && accessible[idx] && node.state == SourceState::Current {
                visible.push(node.reference.clone());
            }
        }
        accessible[target].then_some(visible)
    }
}
