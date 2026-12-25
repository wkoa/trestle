//! Compare a single constrained classifier change on human-labelled cases.
//! The host chooses the partition before evaluating predictions and supplies
//! a canonical family ID, never the user text, for deduplication.
use crate::improvement::{compare_replays, Comparison, Partition, ReplayCase};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationKey {
    pub domain: String,
    pub rubric: String,
    pub engine: String,
    pub revision: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LabelCase<'a, T> {
    pub family: &'a str,
    pub partition: Partition,
    pub expected: T,
    pub before: T,
    pub after: T,
    pub allowed: bool,
}

/// Missing metadata, changed context or repeated families invalidate the
/// experiment. Never treat multiple copies of a correction as a holdout.
pub fn compare_labels<T: Eq>(
    baseline: &EvaluationKey,
    candidate: &EvaluationKey,
    samples: &[LabelCase<'_, T>],
) -> Option<Comparison> {
    if baseline != candidate
        || [&baseline.domain, &baseline.rubric, &baseline.engine]
            .iter()
            .any(|s| s.trim().is_empty())
    {
        return None;
    }
    let mut families = BTreeSet::new();
    let mut cases = Vec::with_capacity(samples.len());
    for (index, sample) in samples.iter().enumerate() {
        let key = sample.family.trim();
        if key.is_empty() || !families.insert(key) {
            return None;
        }
        let checks = |correct, allowed| {
            BTreeMap::from([("allowed".into(), allowed), ("correct".into(), correct)])
        };
        cases.push(ReplayCase {
            id: index.to_string(),
            partition: sample.partition,
            before: checks(sample.before == sample.expected, true),
            after: checks(sample.after == sample.expected, sample.allowed),
        });
    }
    Some(compare_replays(&["allowed"], &["correct"], cases))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn separate_families_and_protect_prior_cases() {
        let key = EvaluationKey {
            domain: "class".into(),
            rubric: "v1".into(),
            engine: "rules".into(),
            revision: 1,
        };
        let a = LabelCase {
            family: "one",
            partition: Partition::Correction,
            expected: 1,
            before: 0,
            after: 1,
            allowed: true,
        };
        let b = LabelCase {
            family: "two",
            partition: Partition::Holdout,
            ..a
        };
        let judge = |rows: &[LabelCase<'_, i32>]| {
            compare_labels(&key, &key, rows).is_some_and(|v| v.reviewable())
        };
        assert!(judge(&[a, b]));
        assert!(!judge(&[a]));
        assert!(!judge(&[
            a,
            LabelCase {
                family: "one ",
                ..b
            }
        ]));
        assert!(!judge(&[
            a,
            LabelCase {
                allowed: false,
                ..b
            }
        ]));
        assert!(!judge(&[
            a,
            b,
            LabelCase {
                partition: Partition::History,
                family: "old",
                before: 1,
                after: 0,
                ..a
            }
        ]));
        assert!(compare_labels(
            &key,
            &EvaluationKey {
                engine: "changed".into(),
                ..key.clone()
            },
            &[a, b]
        )
        .is_none());
    }
}
