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

/// Result of checking a whole independently required inventory. No identifiers,
/// missing counts or intermediate decisions are disclosed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[must_use]
pub enum EvidenceState {
    /// Exact revision coverage with live and visible lineage in this snapshot.
    Current,
    /// The complete visible inventory contains unusable evidence.
    Unavailable,
    /// Missing, mismatched, hidden or untrusted evidence cannot be verified.
    Unknown,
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
    latest: BTreeMap<EntityRef, usize>,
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
            head: JournalHead {
                sequence: 0,
                ..head.clone()
            },
            nodes: Vec::new(),
            keys: BTreeMap::new(),
            latest: BTreeMap::new(),
        };
        for entry in entries {
            if !authentic_entry(entry) {
                return Err(RestoreError::Journal);
            }
            projected.apply_entry_without_recompute(entry)?;
        }
        projected.recompute_from(0);
        Ok(projected)
    }

    /// Returns the trusted [`JournalHead`] reflected by this projection.
    pub fn head(&self) -> &JournalHead {
        &self.head
    }

    /// Incrementally applies the next contiguous, host-authenticated [`JournalEntry`],
    /// advancing [`Self::head`] and recomputing affected lineage states in topological order.
    ///
    /// On error, internal state is left completely unchanged.
    pub fn apply_entry(&mut self, entry: &JournalEntry) -> Result<(), RestoreError> {
        if let Some(start_idx) = self.apply_entry_without_recompute(entry)? {
            self.recompute_from(start_idx);
        }
        Ok(())
    }

    fn apply_entry_without_recompute(
        &mut self,
        entry: &JournalEntry,
    ) -> Result<Option<usize>, RestoreError> {
        let expected_seq = self.head.sequence.checked_add(1);
        if entry.generation != self.head.generation || expected_seq != Some(entry.sequence) {
            return Err(RestoreError::Journal);
        }
        let dirty_from = match &entry.action {
            Change::Register {
                reference,
                derives_from,
                replaces,
            } => {
                if !self.in_scope(reference) || self.keys.contains_key(&Self::key(reference)) {
                    return Err(RestoreError::Reference);
                }
                let previous = match (self.latest.get(&reference.entity), replaces) {
                    (None, None) => None,
                    (Some(&idx), Some(old))
                        if self.position(old) == Some(idx) && old.revision < reference.revision =>
                    {
                        Some(idx)
                    }
                    _ => return Err(RestoreError::Ancestry),
                };
                let mut parents = BTreeSet::new();
                for parent in derives_from {
                    // Inserting the new node only after resolving parents
                    // rules out self, forward reference and cyclic edges.
                    let parent = self.position(parent).ok_or(RestoreError::Ancestry)?;
                    if Some(parent) == previous || !parents.insert(parent) {
                        return Err(RestoreError::Ancestry);
                    }
                }
                if let Some(idx) = previous {
                    self.nodes[idx].superseded = true;
                }
                let idx = self.nodes.len();
                self.latest.insert(reference.entity.clone(), idx);
                self.keys.insert(Self::key(reference), idx);
                self.nodes.push(Node {
                    reference: reference.clone(),
                    parents: parents.into_iter().collect(),
                    replaces: previous,
                    superseded: false,
                    terminal: None,
                    lineage_live: false,
                    state: SourceState::DependencyUnavailable,
                });
                Some(previous.unwrap_or(idx))
            }
            Change::Invalidate { reference, reason } => {
                let idx = self.position(reference).ok_or(RestoreError::Reference)?;
                let changed = self.nodes[idx].terminal.is_none();
                self.nodes[idx]
                    .terminal
                    .get_or_insert((*reason, entry.sequence));
                changed.then_some(idx)
            }
        };
        self.head.sequence = entry.sequence;
        Ok(dirty_from)
    }

    fn recompute_from(&mut self, start_idx: usize) {
        for idx in start_idx..self.nodes.len() {
            let (earlier, remaining) = self.nodes.split_at_mut(idx);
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

    fn visible_paths(
        &self,
        mut pending: Vec<usize>,
        may_inspect: &mut impl FnMut(&ScopedReference) -> bool,
    ) -> bool {
        let mut seen = BTreeSet::new();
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
        self.visible_paths(vec![idx], &mut may_inspect)
            .then(|| Audit {
                reference: reference.clone(),
                state: self.nodes[idx].state,
                observed_at: self.head.sequence,
            })
    }

    /// Compare proposed citations with a nonempty, independently frozen set of
    /// exact versions. The host pins the generation and required references from
    /// an authenticated snapshot before asking a producer to supply citations.
    /// A single source audit cannot detect omitted required inputs.
    ///
    /// Order is immaterial. Duplicates, substitutions and extra citations fail
    /// closed. Check each shared ancestor once, including replacement lineage.
    /// Insufficient visibility takes precedence over any withdrawal reason.
    /// Run under a consistent host snapshot. Recheck on delivery and enforce
    /// body access separately. This result neither grants access nor evaluates
    /// whether the sources support a claim.
    pub fn review_evidence(
        &self,
        current_head: &JournalHead,
        frozen_generation: u64,
        required: &[ScopedReference],
        cited: &[ScopedReference],
        mut may_inspect: impl FnMut(&ScopedReference) -> bool,
    ) -> EvidenceState {
        if current_head != &self.head
            || frozen_generation != self.head.generation
            || required.is_empty()
            || required.len() > self.nodes.len()
        {
            return EvidenceState::Unknown;
        }
        let mut expected = BTreeSet::new();
        let mut roots = Vec::with_capacity(required.len());
        for item in required {
            let Some(idx) = self.position(item) else {
                return EvidenceState::Unknown;
            };
            if !expected.insert(idx) {
                return EvidenceState::Unknown;
            }
            roots.push(idx);
        }
        // Only trusted roots influence the ACL call sequence. Do not let a
        // proposed citation probe a hidden inventory through callback counts.
        if !self.visible_paths(roots.clone(), &mut may_inspect) || required.len() != cited.len() {
            return EvidenceState::Unknown;
        }
        for item in cited {
            if !self.position(item).is_some_and(|idx| expected.remove(&idx)) {
                return EvidenceState::Unknown;
            }
        }
        let live = roots
            .iter()
            .all(|&idx| self.nodes[idx].state == SourceState::Current);
        if live {
            EvidenceState::Current
        } else {
            EvidenceState::Unavailable
        }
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

#[cfg(test)]
mod evidence_tests {
    use super::*;
    use crate::EntityKind;
    type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

    fn source(id: &str) -> Result<ScopedReference> {
        Ok(ScopedReference {
            scope: "sample".into(),
            entity: EntityRef::new(EntityKind::Document, id)?,
            revision: 1,
            deleted: false,
        })
    }

    fn add(reference: &ScopedReference, parents: &[ScopedReference]) -> Change {
        Change::Register {
            reference: reference.clone(),
            derives_from: parents.to_vec(),
            replaces: None,
        }
    }

    fn restore(changes: Vec<Change>) -> Result<(RevocationGraph, JournalHead)> {
        let entries: Vec<_> = changes
            .into_iter()
            .enumerate()
            .map(|(index, action)| JournalEntry {
                action,
                generation: 2,
                sequence: index as u64 + 1,
            })
            .collect();
        let head = JournalHead {
            scope: "sample".into(),
            generation: 2,
            sequence: entries.len() as u64,
        };
        Ok((
            RevocationGraph::restore(&head, Some(&entries), |_| true)?,
            head,
        ))
    }

    #[test]
    fn valid_individual_audits_cannot_establish_complete_coverage() -> Result {
        let (a, b, c) = (source("a")?, source("b")?, source("c")?);
        let (graph, head) = restore(vec![add(&a, &[]), add(&b, &[]), add(&c, &[])])?;
        let required = [a.clone(), b.clone()];
        assert_eq!(
            graph.audit(&head, &a, |_| true).map(|a| a.state),
            Some(SourceState::Current)
        );
        let review =
            |items: &[ScopedReference]| graph.review_evidence(&head, 2, &required, items, |_| true);
        assert_eq!(review(&[b.clone(), a.clone()]), EvidenceState::Current);
        assert_eq!(review(&required[..1]), EvidenceState::Unknown);
        assert_eq!(review(&[a.clone(), c.clone()]), EvidenceState::Unknown);
        assert_eq!(review(&[a.clone(), b.clone(), c]), EvidenceState::Unknown);
        let duplicate = [a.clone(), a.clone()];
        assert_eq!(review(&duplicate), EvidenceState::Unknown);
        assert_eq!(
            graph.review_evidence(&head, 2, &duplicate, &duplicate, |_| true),
            EvidenceState::Unknown
        );
        assert_eq!(
            graph.review_evidence(&head, 2, &[], &[], |_| true),
            EvidenceState::Unknown
        );
        for bad in [
            ScopedReference {
                revision: 2,
                ..a.clone()
            },
            ScopedReference {
                scope: "another".into(),
                ..a.clone()
            },
            ScopedReference { deleted: true, ..a },
        ] {
            assert_eq!(review(&[bad, b.clone()]), EvidenceState::Unknown);
        }
        assert_eq!(
            graph.review_evidence(&head, 1, &required, &required, |_| true),
            EvidenceState::Unknown
        );
        let advanced = JournalHead {
            sequence: 4,
            ..head
        };
        assert_eq!(
            graph.review_evidence(&advanced, 2, &required, &required, |_| true),
            EvidenceState::Unknown
        );
        Ok(())
    }

    #[test]
    fn shared_upstream_visibility_and_withdrawal_are_rechecked() -> Result {
        let root = source("root")?;
        let middle = source("middle")?;
        let pair = [source("first")?, source("second")?];
        let changes = vec![
            add(&root, &[]),
            add(&middle, std::slice::from_ref(&root)),
            add(&pair[0], std::slice::from_ref(&middle)),
            add(&pair[1], std::slice::from_ref(&middle)),
        ];
        let (graph, head) = restore(changes.clone())?;
        let mut visits = 0;
        assert_eq!(
            graph.review_evidence(&head, 2, &pair, &pair, |_| {
                visits += 1;
                true
            }),
            EvidenceState::Current
        );
        assert_eq!(visits, 4);
        assert_eq!(
            graph.review_evidence(&head, 2, &pair, &pair, |r| r != &root),
            EvidenceState::Unknown
        );
        for target in [&root, &pair[0]] {
            let mut journal = changes.clone();
            journal.push(Change::Invalidate {
                reference: target.clone(),
                reason: Invalidated::Withdrawn,
            });
            let (withdrawn, current) = restore(journal)?;
            assert_eq!(
                withdrawn.review_evidence(&current, 2, &pair, &pair, |_| true),
                EvidenceState::Unavailable
            );
            assert_eq!(
                withdrawn.review_evidence(&current, 2, &pair, &pair, |r| r != &pair[1]),
                EvidenceState::Unknown
            );
        }
        Ok(())
    }

    #[test]
    fn candidate_cannot_change_acl_visits_on_a_hidden_replacement_path() -> Result {
        let original = source("sample")?;
        let latest = ScopedReference {
            revision: 2,
            ..original.clone()
        };
        let (graph, head) = restore(vec![
            add(&original, &[]),
            Change::Register {
                reference: latest.clone(),
                derives_from: vec![],
                replaces: Some(original.clone()),
            },
        ])?;
        let required = std::slice::from_ref(&latest);
        let unknown = source("unregistered")?;
        for cited in [
            required,
            std::slice::from_ref(&original),
            std::slice::from_ref(&unknown),
            &[],
        ] {
            let mut visited = Vec::new();
            let outcome = graph.review_evidence(&head, 2, required, cited, |r| {
                visited.push(r.revision);
                r != &original
            });
            assert_eq!(outcome, EvidenceState::Unknown);
            assert_eq!(visited, [2, 1]);
        }
        Ok(())
    }

    #[test]
    fn replacement_scope_and_ancestry_are_preserved() -> Result {
        let first = source("revision")?;
        let next = ScopedReference {
            revision: 2,
            ..first.clone()
        };
        let (graph, head) = restore(vec![
            add(&first, &[]),
            Change::Register {
                reference: next.clone(),
                derives_from: vec![],
                replaces: Some(first.clone()),
            },
        ])?;
        let prior = std::slice::from_ref(&first);
        let latest = std::slice::from_ref(&next);
        assert_eq!(
            graph.review_evidence(&head, 2, prior, prior, |_| true),
            EvidenceState::Unavailable
        );
        assert_eq!(
            graph.review_evidence(&head, 2, latest, latest, |r| r != &first),
            EvidenceState::Unknown
        );
        assert_eq!(
            graph.review_evidence(&head, 2, latest, latest, |_| true),
            EvidenceState::Current
        );
        assert!(restore(vec![add(&first, prior)]).is_err());
        Ok(())
    }

    #[test]
    fn evidence_state_serializes_as_snake_case_and_round_trips() -> Result {
        for (state, expected) in [
            (EvidenceState::Current, "\"current\""),
            (EvidenceState::Unavailable, "\"unavailable\""),
            (EvidenceState::Unknown, "\"unknown\""),
        ] {
            let encoded = serde_json::to_string(&state)?;
            assert_eq!(encoded, expected);
            assert_eq!(serde_json::from_str::<EvidenceState>(&encoded)?, state);
        }
        Ok(())
    }

    #[test]
    fn incremental_apply_entry_matches_full_restore_and_rejects_bad_entries_atomically() -> Result {
        let a1 = source("a")?;
        let a2 = ScopedReference {
            revision: 2,
            ..a1.clone()
        };
        let b = source("b")?;
        let c = source("c")?;
        let d = source("d")?;

        let changes = vec![
            add(&a1, &[]),
            add(&b, std::slice::from_ref(&a1)),
            Change::Register {
                reference: a2.clone(),
                derives_from: vec![],
                replaces: Some(a1.clone()),
            },
            add(&c, std::slice::from_ref(&a2)),
            add(&d, &[]),
            Change::Invalidate {
                reference: a1.clone(),
                reason: Invalidated::Expired,
            },
            Change::Invalidate {
                reference: a1.clone(),
                reason: Invalidated::Withdrawn,
            },
        ];

        let initial_head = JournalHead {
            scope: "sample".into(),
            generation: 2,
            sequence: 0,
        };
        let mut inc = RevocationGraph::restore(&initial_head, Some(&[]), |_| true)?;
        assert_eq!(inc.head(), &initial_head);

        let all_refs = [&a1, &a2, &b, &c, &d];
        let mut prefix = Vec::new();
        for (idx, change) in changes.into_iter().enumerate() {
            let entry = JournalEntry {
                generation: 2,
                sequence: idx as u64 + 1,
                action: change.clone(),
            };
            inc.apply_entry(&entry)?;
            prefix.push(change);
            let (full, full_head) = restore(prefix.clone())?;
            assert_eq!(inc.head(), &full_head);

            for item in all_refs {
                assert_eq!(
                    inc.audit(&full_head, item, |_| true),
                    full.audit(&full_head, item, |_| true)
                );
                assert_eq!(
                    inc.withdrawal_preview(&full_head, item, |_| true),
                    full.withdrawal_preview(&full_head, item, |_| true)
                );
                let single = std::slice::from_ref(item);
                assert_eq!(
                    inc.review_evidence(&full_head, 2, single, single, |_| true),
                    full.review_evidence(&full_head, 2, single, single, |_| true)
                );
            }
        }

        // Rejecting invalid entries must leave head and states completely untouched.
        let saved_head = inc.head().clone();
        let wrong_seq = JournalEntry {
            generation: 2,
            sequence: saved_head.sequence + 2,
            action: add(&source("e")?, &[]),
        };
        assert_eq!(inc.apply_entry(&wrong_seq), Err(RestoreError::Journal));
        assert_eq!(inc.head(), &saved_head);

        let wrong_gen = JournalEntry {
            generation: 3,
            sequence: saved_head.sequence + 1,
            action: add(&source("e")?, &[]),
        };
        assert_eq!(inc.apply_entry(&wrong_gen), Err(RestoreError::Journal));
        assert_eq!(inc.head(), &saved_head);

        let bad_ref = JournalEntry {
            generation: 2,
            sequence: saved_head.sequence + 1,
            action: add(&d, &[]),
        };
        assert_eq!(inc.apply_entry(&bad_ref), Err(RestoreError::Reference));
        assert_eq!(inc.head(), &saved_head);
        assert_eq!(
            inc.audit(&saved_head, &d, |_| true).map(|a| a.state),
            Some(SourceState::Current)
        );
        Ok(())
    }
}
