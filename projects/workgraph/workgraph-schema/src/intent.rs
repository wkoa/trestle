//! A read-only plan vocabulary. An intent is a proposed interpretation, not
//! a registered action, consent, time, target, or grant.
use crate::provenance::ScopedReference;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentKind {
    Note,
    Remind,
    Check,
    Delegate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unresolved {
    Intent,
    Time,
    Object,
    Criteria,
    Authority,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IntentDraft {
    pub source: ScopedReference,
    pub parent: Option<ScopedReference>,
    pub desk_revision: u64,
    pub candidates: BTreeSet<IntentKind>,
    pub preferred: Option<IntentKind>,
    pub unresolved: BTreeSet<Unresolved>,
    /// Cannot be dispatched; the type has no action/tool/consent payload.
    pub read_only: bool,
}
impl IntentDraft {
    pub fn preview(
        source: ScopedReference,
        parent: Option<ScopedReference>,
        desk_revision: u64,
        candidates: BTreeSet<IntentKind>,
    ) -> Option<Self> {
        if !source.valid()
            || source.deleted
            || source.revision > desk_revision
            || candidates.is_empty()
            || parent.as_ref().is_some_and(|p| {
                !p.valid() || p.deleted || p.scope != source.scope || p.revision > desk_revision
            })
        {
            return None;
        }
        let preferred = (candidates.len() == 1)
            .then(|| candidates.first().copied())
            .flatten();
        let mut unresolved = BTreeSet::new();
        if preferred.is_none() {
            unresolved.insert(Unresolved::Intent);
        }
        if candidates.contains(&IntentKind::Remind) {
            unresolved.insert(Unresolved::Time);
        }
        if candidates.iter().any(|k| *k != IntentKind::Note) {
            unresolved.extend([Unresolved::Object, Unresolved::Authority]);
        }
        if candidates.contains(&IntentKind::Check) || candidates.contains(&IntentKind::Delegate) {
            unresolved.insert(Unresolved::Criteria);
        }
        Some(Self {
            source,
            parent,
            desk_revision,
            candidates,
            preferred,
            unresolved,
            read_only: true,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EntityKind, EntityRef};
    #[test]
    fn candidates_do_not_authorize_or_resolve_uncertainty() -> Result<(), Box<dyn std::error::Error>>
    {
        let source = ScopedReference {
            entity: EntityRef::new(EntityKind::Note, "sample")?,
            scope: "owner".into(),
            revision: 2,
            deleted: false,
        };
        let draft = IntentDraft::preview(
            source.clone(),
            None,
            3,
            BTreeSet::from([IntentKind::Check, IntentKind::Remind]),
        )
        .ok_or("valid")?;
        assert_eq!(draft.preferred, None);
        assert!(draft.read_only);
        assert_eq!(
            draft.unresolved,
            BTreeSet::from([
                Unresolved::Intent,
                Unresolved::Time,
                Unresolved::Object,
                Unresolved::Criteria,
                Unresolved::Authority
            ])
        );
        assert!(
            IntentDraft::preview(source.clone(), None, 1, BTreeSet::from([IntentKind::Note]))
                .is_none()
        );
        assert!(IntentDraft::preview(
            source.clone(),
            Some(ScopedReference {
                scope: "other".into(),
                ..source
            }),
            3,
            BTreeSet::from([IntentKind::Note])
        )
        .is_none());
        Ok(())
    }
}
