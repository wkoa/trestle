//! Compare independently frozen expectations with host-inspected outputs.
//! This is a structural receipt, not a grant or a claim that a human reviewed
//! the content. Consumers must establish provenance outside this function.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("expected at least one nonblank, distinct obligation key")]
pub struct InvalidExpectations;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Finding {
    Matched,
    Missing,
    Failed,
    Duplicate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reconciliation {
    pub obligations: BTreeMap<String, Finding>,
    pub unexpected: BTreeSet<String>,
}

impl Reconciliation {
    pub fn satisfied(&self) -> bool {
        !self.obligations.is_empty()
            && self.unexpected.is_empty()
            && self.obligations.values().all(|r| *r == Finding::Matched)
    }
}

/// Output order is irrelevant; repeats (even of a passing result) are never
/// additional evidence. False means the observed output failed a host check.
pub fn reconcile<'a, 'b>(
    expected: impl IntoIterator<Item = &'a str>,
    inspected: impl IntoIterator<Item = (&'b str, bool)>,
) -> Result<Reconciliation, InvalidExpectations> {
    let mut obligations = BTreeMap::new();
    for key in expected {
        if key.trim().is_empty()
            || key != key.trim()
            || obligations
                .insert(key.to_owned(), Finding::Missing)
                .is_some()
        {
            return Err(InvalidExpectations);
        }
    }
    if obligations.is_empty() {
        return Err(InvalidExpectations);
    }
    let mut unexpected = BTreeSet::new();
    for (key, valid) in inspected {
        if let Some(finding) = obligations.get_mut(key) {
            *finding = match (*finding, valid) {
                (Finding::Missing, true) => Finding::Matched,
                (Finding::Missing, false) => Finding::Failed,
                _ => Finding::Duplicate,
            };
        } else {
            unexpected.insert(key.to_owned());
        }
    }
    Ok(Reconciliation {
        obligations,
        unexpected,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covers_expected_not_just_returned_outputs() -> Result<(), InvalidExpectations> {
        let result = reconcile(
            ["a", "b", "c", "d"],
            [
                ("d", true),
                ("a", true),
                ("a", false),
                ("b", false),
                ("extra", true),
            ],
        )?;
        assert_eq!(result.obligations["a"], Finding::Duplicate);
        assert_eq!(result.obligations["b"], Finding::Failed);
        assert_eq!(result.obligations["c"], Finding::Missing);
        assert_eq!(result.obligations["d"], Finding::Matched);
        assert!(result.unexpected.contains("extra"));
        assert!(!result.satisfied());
        assert!(!reconcile(["a"], [])?.satisfied());
        assert!(reconcile(["a", "b"], [("b", true), ("a", true)])?.satisfied());
        Ok(())
    }

    #[test]
    fn empty_ambiguous_or_blank_expectation_is_rejected() {
        for keys in [vec![], vec!["a", "a"], vec!["  "], vec![" a"]] {
            assert_eq!(reconcile(keys, []), Err(InvalidExpectations));
        }
    }
}
