//! Paired, side-effect-free evaluation for recursive workflow improvement.
//!
//! The host owns the rubric, inputs and expected answers. It evaluates the
//! existing workflow and a bounded candidate on identical inputs. Passing
//! the comparison permits human review only. It never changes a live policy.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The example that motivated the change, independent checks for transfer,
/// and older cases that should continue working.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Partition {
    Correction,
    Holdout,
    History,
}

/// Every case must have an ID and precisely the same rubric on both sides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayCase {
    pub id: String,
    pub partition: Partition,
    pub before: BTreeMap<String, bool>,
    pub after: BTreeMap<String, bool>,
}

/// A single defect blocks promotion even when total pass counts increase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Blocker {
    InvalidRubric,
    IncompleteOrDuplicateCase,
    MissingCheck,
    RequiredFailure,
    Regression,
    NoCorrectionGain,
    NoHoldoutGain,
}

/// A reproducible comparison with no raw prompts, credentials, or grants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Comparison {
    pub cases: Vec<ReplayCase>,
    pub blockers: Vec<Blocker>,
    pub passed_before: usize,
    pub passed_after: usize,
    pub checks: usize,
}

impl Comparison {
    /// Never trust a stored or client-supplied result for publishing. Rebuild
    /// with the current baseline and the host's frozen holdout set first.
    pub fn reviewable(&self) -> bool {
        self.blockers.is_empty() && !self.cases.is_empty()
    }
}

/// Evaluate without changing, persisting or invoking the workflow. Every
/// required check must pass on the candidate, including on historical cases.
/// No metric may regress, and the proposed change must improve both a
/// correction case and a separate holdout case.
pub fn compare_replays(
    required: &[&str],
    objectives: &[&str],
    cases: Vec<ReplayCase>,
) -> Comparison {
    let keys: BTreeSet<_> = required.iter().chain(objectives).copied().collect();
    let mut blockers = Vec::new();
    let mut block = |reason| {
        if !blockers.contains(&reason) {
            blockers.push(reason)
        }
    };
    if required.is_empty()
        || objectives.is_empty()
        || keys.len() != required.len() + objectives.len()
        || keys.iter().any(|name| name.trim().is_empty())
    {
        block(Blocker::InvalidRubric);
    }
    let mut ids = BTreeSet::new();
    let (mut corrected, mut transfer) = (false, false);
    let (mut passed_before, mut passed_after) = (0, 0);
    for case in &cases {
        if case.id.trim().is_empty() || !ids.insert(case.id.trim()) {
            block(Blocker::IncompleteOrDuplicateCase)
        }
        if case.before.len() != keys.len() || case.after.len() != keys.len() {
            block(Blocker::MissingCheck)
        }
        for &key in &keys {
            let (Some(&before), Some(&after)) = (case.before.get(key), case.after.get(key)) else {
                block(Blocker::MissingCheck);
                continue;
            };
            passed_before += usize::from(before);
            passed_after += usize::from(after);
            if !after && required.contains(&key) {
                block(Blocker::RequiredFailure)
            }
            if before && !after {
                block(Blocker::Regression)
            }
            if !before && after && objectives.contains(&key) {
                match case.partition {
                    Partition::Correction => corrected = true,
                    Partition::Holdout => transfer = true,
                    Partition::History => {}
                }
            }
        }
    }
    if !corrected {
        block(Blocker::NoCorrectionGain)
    }
    if !transfer {
        block(Blocker::NoHoldoutGain)
    }
    Comparison {
        checks: cases.len().saturating_mul(keys.len()),
        cases,
        blockers,
        passed_before,
        passed_after,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn case(id: &str, partition: Partition) -> ReplayCase {
        let base = BTreeMap::from([("approval".into(), true), ("quality".into(), false)]);
        let mut after = base.clone();
        after.insert("quality".into(), true);
        ReplayCase {
            id: id.to_owned(),
            partition,
            before: base,
            after,
        }
    }
    fn compare(cases: Vec<ReplayCase>) -> Comparison {
        compare_replays(&["approval"], &["quality"], cases)
    }
    #[test]
    fn requires_evidence_of_transfer_under_an_unchanged_rubric() {
        let correction = case("submitted", Partition::Correction);
        let mut holdout = case("other", Partition::Holdout);
        assert!(!compare(vec![]).reviewable());
        assert!(!compare(vec![correction.clone()]).reviewable());
        let valid = compare(vec![correction.clone(), holdout.clone()]);
        assert!(valid.reviewable());
        assert_eq!(
            (valid.passed_before, valid.passed_after, valid.checks),
            (2, 4, 4)
        );
        holdout.after.remove("approval");
        assert!(!compare(vec![correction.clone(), holdout]).reviewable());
        assert!(!compare(vec![correction, case("submitted", Partition::Holdout)]).reviewable());
    }
    #[test]
    fn positive_total_does_not_mask_an_older_failure() {
        let mut old = case("older", Partition::History);
        old.after.insert("approval".into(), false);
        let result = compare(vec![
            case("input", Partition::Correction),
            case("fixture", Partition::Holdout),
            old,
        ]);
        assert!(result.passed_after > result.passed_before);
        assert!(result.blockers.contains(&Blocker::RequiredFailure));
        assert!(result.blockers.contains(&Blocker::Regression));
        assert!(!result.reviewable());
    }
}

/// Count only the first human verdict on a distinct piece of new work.
/// Replays, revisions and cancellations do not create extra observations.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirstReviews {
    pub accepted: u32,
    pub returned: u32,
}

impl FirstReviews {
    pub fn count(self) -> u64 {
        u64::from(self.accepted) + u64::from(self.returned)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Observation {
    /// No conclusion until both windows contain enough evidence.
    Collecting,
    /// No observed increase. This does not imply causal improvement.
    NoIncrease,
    /// Require human review before proceeding.
    ReviewRegression,
}

/// Compare live return proportions without rounding. This warning is not a
/// statistical test and does not grant permission to roll back a version.
pub fn observe_returns(
    previous: FirstReviews,
    current: FirstReviews,
    min_per_version: std::num::NonZeroU32,
) -> Observation {
    let min = u64::from(min_per_version.get());
    if previous.count() < min || current.count() < min {
        return Observation::Collecting;
    }
    let lhs = u128::from(current.returned) * u128::from(previous.count());
    let rhs = u128::from(previous.returned) * u128::from(current.count());
    if lhs > rhs {
        Observation::ReviewRegression
    } else {
        Observation::NoIncrease
    }
}

#[cfg(test)]
mod observation_tests {
    use super::*;
    use std::num::NonZeroU32;
    #[test]
    fn compare_first_reviews_with_unequal_denominators() {
        let min = NonZeroU32::MIN.saturating_add(2);
        let base = FirstReviews {
            accepted: 3,
            returned: 1,
        };
        assert_eq!(
            observe_returns(
                base,
                FirstReviews {
                    accepted: 0,
                    returned: 2
                },
                min
            ),
            Observation::Collecting
        );
        assert_eq!(
            observe_returns(
                base,
                FirstReviews {
                    accepted: 6,
                    returned: 2
                },
                min
            ),
            Observation::NoIncrease
        );
        assert_eq!(
            observe_returns(
                base,
                FirstReviews {
                    accepted: 5,
                    returned: 2
                },
                min
            ),
            Observation::ReviewRegression
        );
        assert_eq!(
            observe_returns(
                base,
                FirstReviews {
                    accepted: u32::MAX,
                    returned: u32::MAX
                },
                min
            ),
            Observation::ReviewRegression
        );
    }
}
