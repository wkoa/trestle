//! An entity pointer with origin and revision. The scope is a label, never a
//! credential. Hosts must supply the authenticated scope and check access to
//! the actual entity in the lookup (membership cannot be inferred here).
use crate::entity::{validate_entity_id, EntityRef};
use serde::{Deserialize, Deserializer, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedReference {
    pub entity: EntityRef,
    pub scope: String,
    pub revision: u64,
    pub deleted: bool,
}

impl ScopedReference {
    pub fn valid(&self) -> bool {
        self.revision > 0
            && self.scope.len() <= 128
            && !self.scope.trim().is_empty()
            && self.scope.trim() == self.scope
            && !self.scope.chars().any(char::is_control)
            && validate_entity_id(&self.entity.id).is_ok()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Pointer {
    Scoped(ScopedReference),
    Legacy(EntityRef),
}

impl<'de> Deserialize<'de> for Pointer {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct LegacyWire {
            kind: crate::EntityKind,
            id: String,
        }
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Wire {
            Scoped(ScopedReference),
            Legacy(LegacyWire),
        }
        match Wire::deserialize(d)? {
            Wire::Scoped(r) if r.valid() => Ok(Self::Scoped(r)),
            Wire::Scoped(_) => Err(serde::de::Error::custom("invalid scoped reference")),
            Wire::Legacy(r) => EntityRef::new(r.kind, r.id)
                .map(Self::Legacy)
                .map_err(serde::de::Error::custom),
        }
    }
}

/// Trusted metadata and summary supplied only by an authorized host lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Visible<T> {
    pub origin: ScopedReference,
    pub value: T,
}

impl Pointer {
    /// Only return a summary for a live, exact-version reference in the
    /// authenticated scope. Legacy pointers require a trusted origin supplied
    /// by the host (e.g. the containing document's workspace). The lookup must
    /// independently enforce object-level visibility, even within one scope.
    /// Denial, missing data, deletion and stale versions return no summary.
    pub fn resolve<T>(
        &self,
        authenticated_scope: &str,
        legacy_origin: Option<&str>,
        lookup: impl FnOnce(&EntityRef) -> Option<Visible<T>>,
    ) -> Option<Visible<T>> {
        let (entity, requested) = match self {
            Self::Scoped(origin)
                if origin.valid() && !origin.deleted && origin.scope == authenticated_scope =>
            {
                (&origin.entity, Some(origin))
            }
            Self::Legacy(entity)
                if legacy_origin == Some(authenticated_scope)
                    && validate_entity_id(&entity.id).is_ok() =>
            {
                (entity, None)
            }
            _ => return None,
        };
        let record = lookup(entity)?;
        (record.origin.valid()
            && !record.origin.deleted
            && record.origin.scope == authenticated_scope
            && record.origin.entity == *entity
            && requested.is_none_or(|r| r == &record.origin))
        .then_some(record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EntityKind;
    #[test]
    fn access_and_version_are_checked_before_returning_content(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let r = ScopedReference {
            entity: EntityRef::new(EntityKind::Task, "sample")?,
            scope: "scope-a".into(),
            revision: 2,
            deleted: false,
        };
        let visible = || {
            Some(Visible {
                origin: r.clone(),
                value: "summary",
            })
        };
        let p = Pointer::Scoped(r.clone());
        assert!(p.resolve("scope-a", None, |_| visible()).is_some());
        assert!(p.resolve("scope-b", None, |_| visible()).is_none());
        assert!(p.resolve::<&str>("scope-a", None, |_| None).is_none());
        assert!(serde_json::from_value::<Pointer>(serde_json::json!({"kind":"task","id":"sample","scope":"other","revision":2,"deleted":true})).is_err());
        assert!(serde_json::from_value::<Pointer>(serde_json::json!({"entity":{"kind":"task","id":"sample"},"scope":"scope-a","revision":0,"deleted":false})).is_err());
        let legacy = Pointer::Legacy(r.entity.clone());
        assert!(legacy
            .resolve("scope-a", Some("scope-a"), |_| visible())
            .is_some());
        assert!(legacy.resolve::<&str>("scope-a", None, |_| None).is_none());
        assert!(legacy
            .resolve("scope-b", Some("scope-a"), |_| visible())
            .is_none());
        for changed in [
            ScopedReference {
                revision: 3,
                ..r.clone()
            },
            ScopedReference {
                deleted: true,
                ..r.clone()
            },
        ] {
            assert!(p
                .resolve("scope-a", None, |_| Some(Visible {
                    origin: changed.clone(),
                    value: "hidden"
                }))
                .is_none());
            let wire = serde_json::to_value(&changed)?;
            assert_eq!(serde_json::from_value::<ScopedReference>(wire)?, changed);
        }
        Ok(())
    }
}
