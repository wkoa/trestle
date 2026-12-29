//! Compare skill revisions against an independently frozen set of observations.
//! The trusted host supplies current source visibility and evaluator readings.
//! Advice has no activation, rollback, or authorization side effects.

use crate::{
    governed_replay::{
        independent_samples, preview, valid_context, BoundedEdit, FrozenContract, Reason, Ref,
        RunObservation,
    },
    improvement::{Blocker, Comparison, Partition},
    paired_observations::valid,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// A single side of one replay. Candidate submissions cannot supply baseline scores.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    /// Set by the trusted evaluator from the artifact actually run.
    pub measured_skill: Ref,
    pub case_id: String,
    pub input: Ref,
    pub evidence: BTreeSet<Ref>,
    pub checks: BTreeMap<String, bool>,
}

/// A missing or invalid observation never contributes an inferred zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Gap {
    InvalidFreeze,
    InvalidRevision,
    DuplicateCase,
    UnknownCase,
    MissingCase,
    MissingCheck,
    UnexpectedCheck,
    InputMismatch,
    EvidenceUnavailable,
    EvidenceOutOfScope,
    ContractDrift,
    EditNotAllowed,
}

impl std::fmt::Display for Gap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "skill comparison unavailable: {self:?}")
    }
}

impl std::error::Error for Gap {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Advice {
    HumanReview,
    KeepBaseline,
    ConsiderRollback,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assessment {
    pub baseline: Ref,
    pub candidate: Ref,
    /// Conservative pre-deployment guidance. Consult `advice_for` with fresh
    /// host state if the candidate might already have been deployed.
    pub advice: Advice,
    pub comparison: Comparison,
}

impl Assessment {
    /// Historical results are advisory. Independently recheck the intended
    /// release target, current authorization and evidence before any action.
    pub fn advice_for(&self, active_revision: &Ref) -> Result<Advice, Gap> {
        if active_revision == &self.baseline {
            return Ok(self.advice);
        }
        if active_revision != &self.candidate {
            return Err(Gap::InvalidRevision);
        }
        if self
            .comparison
            .blockers
            .iter()
            .any(|b| matches!(b, Blocker::Regression | Blocker::RequiredFailure))
        {
            return Ok(Advice::ConsiderRollback);
        }
        Ok(Advice::HumanReview)
    }
}

// References to common sources are allowed. No revision of a sample input
// may be used as supporting evidence in a different partition.
fn separate_partitions(contract: &FrozenContract) -> bool {
    let inputs: BTreeMap<_, _> = contract
        .samples
        .values()
        .map(|sample| {
            (
                (&sample.input.workspace, &sample.input.id),
                sample.partition,
            )
        })
        .collect();
    contract.samples.values().all(|sample| {
        sample.allowed_evidence.iter().all(|r| {
            inputs
                .get(&(&r.workspace, &r.id))
                .is_none_or(|p| *p == sample.partition)
        })
    })
}

/// Owns the inventory, case assignments, rubric and baseline measurements.
/// Never reconstruct this from candidate-controlled data; serialization is
/// intended solely for trusted host persistence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrozenSkill {
    baseline: Ref,
    contract: FrozenContract,
    rows: BTreeMap<String, Observation>,
}

fn checked<'a>(
    measured_skill: &Ref,
    contract: &FrozenContract,
    rows: &'a [Observation],
) -> Result<BTreeMap<&'a str, &'a Observation>, Gap> {
    let mut unique = BTreeMap::new();
    for row in rows {
        if &row.measured_skill != measured_skill {
            return Err(Gap::InvalidRevision);
        }
        if unique.insert(row.case_id.as_str(), row).is_some() {
            return Err(Gap::DuplicateCase);
        }
        let sample = contract.samples.get(&row.case_id).ok_or(Gap::UnknownCase)?;
        if sample.input != row.input {
            return Err(Gap::InputMismatch);
        }
        if row.evidence.is_empty() {
            return Err(Gap::EvidenceUnavailable);
        }
        if !row.evidence.is_subset(&sample.allowed_evidence) {
            return Err(Gap::EvidenceOutOfScope);
        }
        if contract
            .required
            .iter()
            .chain(&contract.objectives)
            .any(|key| !row.checks.contains_key(key))
        {
            return Err(Gap::MissingCheck);
        }
        if row.checks.len() != contract.required.len() + contract.objectives.len() {
            return Err(Gap::UnexpectedCheck);
        }
    }
    if unique.len() != contract.samples.len() {
        return Err(Gap::MissingCase);
    }
    Ok(unique)
}

impl FrozenSkill {
    /// Capture all three independent partitions before running a candidate.
    pub fn freeze(
        baseline: Ref,
        contract: FrozenContract,
        observations: Vec<Observation>,
    ) -> Result<Self, Gap> {
        if baseline.workspace != contract.workspace
            || !valid(&baseline.id)
            || !valid_context(&contract)
            || !independent_samples(&contract)
            || !separate_partitions(&contract)
            || ![
                Partition::Correction,
                Partition::Holdout,
                Partition::History,
            ]
            .iter()
            .all(|p| contract.samples.values().any(|s| s.partition == *p))
        {
            return Err(Gap::InvalidFreeze);
        }
        checked(&baseline, &contract, &observations)?;
        let rows = observations
            .into_iter()
            .map(|row| (row.case_id.clone(), row))
            .collect();
        Ok(Self {
            baseline,
            contract,
            rows,
        })
    }

    /// Returns the frozen baseline skill revision reference.
    pub fn baseline(&self) -> &Ref {
        &self.baseline
    }

    /// Returns the frozen governance contract bound to this baseline.
    pub fn contract(&self) -> &FrozenContract {
        &self.contract
    }

    /// Returns the frozen baseline observations keyed by `case_id`.
    pub fn observations(&self) -> &BTreeMap<String, Observation> {
        &self.rows
    }

    /// Revalidates all freeze invariants (for example after loading from trusted persistence).
    pub fn validate(&self) -> Result<(), Gap> {
        let rows: Vec<Observation> = self.rows.values().cloned().collect();
        if self.rows.iter().any(|(key, obs)| key != &obs.case_id) {
            return Err(Gap::InvalidFreeze);
        }
        let _ = Self::freeze(self.baseline.clone(), self.contract.clone(), rows)?;
        Ok(())
    }

    /// Compare a later revision of the same skill. Revalidate the frozen
    /// contract, both skill revisions and current evidence on every call.
    pub fn assess(
        &self,
        candidate: &Ref,
        current: &FrozenContract,
        edit: &BoundedEdit,
        current_refs: &BTreeSet<Ref>,
        observations: &[Observation],
    ) -> Result<Assessment, Gap> {
        if current != &self.contract {
            return Err(Gap::ContractDrift);
        }
        if candidate.workspace != self.baseline.workspace
            || candidate.id != self.baseline.id
            || candidate.revision <= self.baseline.revision
        {
            return Err(Gap::InvalidRevision);
        }
        if !current_refs.contains(candidate) || !current_refs.contains(&self.baseline) {
            return Err(Gap::EvidenceUnavailable);
        }
        let after = checked(candidate, current, observations)?;
        // Both maps have exactly the frozen case IDs, in the same order.
        let paired = self
            .rows
            .values()
            .zip(after.into_values())
            .map(|(before, observation)| RunObservation {
                case_id: before.case_id.clone(),
                input: before.input.clone(),
                before_evidence: before.evidence.clone(),
                after_evidence: observation.evidence.clone(),
                before: before.checks.clone(),
                after: observation.checks.clone(),
            })
            .collect::<Vec<_>>();
        let result = preview(&self.contract, current, edit, current_refs, &paired);
        let comparison = result.comparison.ok_or(match result.reason {
            Some(Reason::EvidenceUnavailable) => Gap::EvidenceUnavailable,
            Some(Reason::EditNotAllowed) => Gap::EditNotAllowed,
            _ => Gap::InvalidFreeze,
        })?;
        let advice = if comparison.reviewable() {
            Advice::HumanReview
        } else {
            Advice::KeepBaseline
        };
        Ok(Assessment {
            baseline: self.baseline.clone(),
            candidate: candidate.clone(),
            advice,
            comparison,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    type Test = Result<(), Box<dyn std::error::Error>>;

    #[derive(Deserialize)]
    struct Fixture {
        contract: FrozenContract,
        edit: BoundedEdit,
        available: BTreeSet<Ref>,
        observations: Vec<RunObservation>,
    }

    fn fixture() -> serde_json::Result<Fixture> {
        serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/examples/fixtures/replay-fixture.json"
        )))
    }

    impl Fixture {
        fn revision(&self, revision: u64) -> Ref {
            Ref {
                workspace: self.contract.workspace.clone(),
                id: "draft-order".into(),
                revision,
            }
        }
        fn rows(&self, revision: u64, before: bool) -> Vec<Observation> {
            self.observations
                .iter()
                .map(|r| Observation {
                    measured_skill: self.revision(revision),
                    case_id: r.case_id.clone(),
                    input: r.input.clone(),
                    checks: if before {
                        r.before.clone()
                    } else {
                        r.after.clone()
                    },
                    evidence: if before {
                        r.before_evidence.clone()
                    } else {
                        r.after_evidence.clone()
                    },
                })
                .collect()
        }
    }

    #[test]
    fn aggregate_gain_cannot_mask_history_regression_or_change_frozen_rows() -> Test {
        let mut f = fixture()?;
        let baseline = f.revision(1);
        let frozen = FrozenSkill::freeze(baseline.clone(), f.contract.clone(), f.rows(1, true))?;
        f.available.extend([
            baseline.clone(),
            f.revision(2),
            f.revision(3),
            f.revision(4),
        ]);
        let evaluate = |rev, rows: &[Observation]| {
            frozen.assess(&f.revision(rev), &f.contract, &f.edit, &f.available, rows)
        };
        let mut rows = f.rows(2, false);
        rows.reverse();
        let expected = evaluate(2, &rows)?;
        assert_eq!(expected.advice, Advice::HumanReview);
        assert_eq!(expected.baseline, baseline);
        assert!(matches!(evaluate(3, &rows), Err(Gap::InvalidRevision)));
        let mut mixed = f.rows(3, false);
        mixed[0].measured_skill = f.revision(2);
        assert!(matches!(evaluate(3, &mixed), Err(Gap::InvalidRevision)));
        assert!(matches!(
            FrozenSkill::freeze(baseline.clone(), f.contract.clone(), rows.clone()),
            Err(Gap::InvalidRevision)
        ));
        assert_eq!(evaluate(4, &f.rows(4, true))?.advice, Advice::KeepBaseline);
        let mut regressed = f.rows(3, false);
        regressed
            .iter_mut()
            .find(|row| row.case_id == "history")
            .ok_or("missing history")?
            .checks
            .insert("quality".into(), false);
        let report = evaluate(3, &regressed)?;
        assert_eq!(report.advice, Advice::KeepBaseline);
        assert_eq!(report.advice_for(&baseline)?, Advice::KeepBaseline);
        assert_eq!(report.advice_for(&f.revision(3))?, Advice::ConsiderRollback);
        assert_eq!(report.advice_for(&f.revision(4)), Err(Gap::InvalidRevision));
        assert!(report.comparison.passed_after > report.comparison.passed_before);
        assert!(report.comparison.blockers.contains(&Blocker::Regression));
        assert_eq!(evaluate(2, &rows)?.comparison, expected.comparison);
        assert!(matches!(evaluate(1, &rows), Err(Gap::InvalidRevision)));
        Ok(())
    }

    #[test]
    fn shared_sources_are_valid_but_cross_partition_input_revisions_are_not() -> Test {
        let mut f = fixture()?;
        let baseline = f.revision(1);
        let shared = Ref {
            workspace: f.contract.workspace.clone(),
            id: "common-reference".into(),
            revision: 1,
        };
        f.contract.data_scope.insert(shared.clone());
        for sample in f.contract.samples.values_mut() {
            sample.allowed_evidence.insert(shared.clone());
        }
        FrozenSkill::freeze(baseline.clone(), f.contract.clone(), f.rows(1, true))?;
        let input = f.contract.samples["holdout"].input.clone();
        for revision in [input.revision, input.revision + 1] {
            let leaked = Ref {
                revision,
                ..input.clone()
            };
            let mut contract = f.contract.clone();
            contract.data_scope.insert(leaked.clone());
            contract
                .samples
                .get_mut("correction")
                .ok_or("missing case")?
                .allowed_evidence
                .insert(leaked);
            assert!(matches!(
                FrozenSkill::freeze(baseline.clone(), contract, f.rows(1, true)),
                Err(Gap::InvalidFreeze)
            ));
        }
        Ok(())
    }

    #[test]
    fn holdouts_must_be_complete_independent_and_still_visible() -> Test {
        let mut f = fixture()?;
        let candidate = f.revision(2);
        let baseline = f.revision(1);
        f.available.extend([baseline.clone(), candidate.clone()]);
        let frozen = FrozenSkill::freeze(baseline.clone(), f.contract.clone(), f.rows(1, true))?;
        let rows = f.rows(2, false);
        let assess =
            |r: &[Observation]| frozen.assess(&candidate, &f.contract, &f.edit, &f.available, r);
        assert!(matches!(assess(&rows[..2]), Err(Gap::MissingCase)));
        let mut duplicate = rows.clone();
        duplicate.push(rows[0].clone());
        assert!(matches!(assess(&duplicate), Err(Gap::DuplicateCase)));
        let mut missing = rows.clone();
        missing[1].checks.clear();
        assert!(matches!(assess(&missing), Err(Gap::MissingCheck)));
        let mut substituted = rows.clone();
        substituted[1].evidence = rows[0].evidence.clone();
        assert!(matches!(assess(&substituted), Err(Gap::EvidenceOutOfScope)));
        let mut drift = f.contract.clone();
        drift.reviewer.push_str("-changed");
        assert!(matches!(
            frozen.assess(&candidate, &drift, &f.edit, &f.available, &rows),
            Err(Gap::ContractDrift)
        ));
        f.available.remove(&rows[1].input);
        assert!(matches!(
            frozen.assess(&candidate, &f.contract, &f.edit, &f.available, &rows),
            Err(Gap::EvidenceUnavailable)
        ));
        let family = f.contract.samples["correction"].family.clone();
        f.contract
            .samples
            .get_mut("holdout")
            .ok_or("missing holdout")?
            .family = family;
        assert!(matches!(
            FrozenSkill::freeze(baseline, f.contract.clone(), f.rows(1, true)),
            Err(Gap::InvalidFreeze)
        ));
        Ok(())
    }

    #[test]
    fn serde_round_trip_and_getters_preserve_assessment_semantics() -> Test {
        let mut f = fixture()?;
        let baseline = f.revision(1);
        let candidate = f.revision(2);
        f.available.extend([baseline.clone(), candidate.clone()]);

        let before_rows = f.rows(1, true);
        let obs_json = serde_json::to_string(&before_rows[0])?;
        let obs_back: Observation = serde_json::from_str(&obs_json)?;
        assert_eq!(obs_back, before_rows[0]);

        let gap_json = serde_json::to_string(&Gap::ContractDrift)?;
        assert_eq!(gap_json, "\"contract_drift\"");
        assert_eq!(serde_json::from_str::<Gap>(&gap_json)?, Gap::ContractDrift);

        let advice_json = serde_json::to_string(&Advice::ConsiderRollback)?;
        assert_eq!(advice_json, "\"consider_rollback\"");
        assert_eq!(
            serde_json::from_str::<Advice>(&advice_json)?,
            Advice::ConsiderRollback
        );

        let frozen = FrozenSkill::freeze(baseline.clone(), f.contract.clone(), before_rows)?;
        assert_eq!(frozen.baseline(), &baseline);
        assert_eq!(frozen.contract(), &f.contract);
        assert_eq!(frozen.observations().len(), f.contract.samples.len());
        frozen.validate()?;

        let frozen_json = serde_json::to_string(&frozen)?;
        let restored: FrozenSkill = serde_json::from_str(&frozen_json)?;
        assert_eq!(restored, frozen);
        restored.validate()?;

        let after_rows = f.rows(2, false);
        let assessment =
            restored.assess(&candidate, &f.contract, &f.edit, &f.available, &after_rows)?;
        assert_eq!(assessment.advice, Advice::HumanReview);

        let assessment_json = serde_json::to_string(&assessment)?;
        let assessment_back: Assessment = serde_json::from_str(&assessment_json)?;
        assert_eq!(assessment_back, assessment);
        Ok(())
    }
}
