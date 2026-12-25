//! Frozen inputs and all checks in these tests are synthetic, not user approval.
use serde::Deserialize;
use std::collections::BTreeSet;
use waybook_eval::governed_replay::*;
use waybook_eval::improvement::Blocker;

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
fn run(f: &Fixture, current: &FrozenContract) -> Preview {
    preview(&f.contract, current, &f.edit, &f.available, &f.observations)
}
fn changed_fixture(edit: impl FnOnce(&mut Fixture)) -> serde_json::Result<Preview> {
    let mut f = fixture()?;
    edit(&mut f);
    Ok(run(&f, &f.contract))
}
macro_rules! changed {
    ($f:expr) => {
        changed_fixture($f)?
    };
}
#[test]
fn independent_holdout_gain_under_fixed_context_is_review_only() -> serde_json::Result<()> {
    let f = fixture()?;
    let x = run(&f, &f.contract);
    assert_eq!(x.state, State::EligibleForHumanReviewOnly);
    assert!(x.comparison.is_some_and(|c| c.reviewable()));
    Ok(())
}
#[test]
fn changes_to_values_scope_budget_ownership_evaluator_or_samples_are_vetoed(
) -> serde_json::Result<()> {
    let f = fixture()?;
    for n in 0..17 {
        let mut x = f.contract.clone();
        match n {
            0 => x.goal.revision += 1,
            1 => x.parent_goal = None,
            2 => x.grant.revision += 1,
            3 => x.authorizer.push('x'),
            4 => {
                x.permitted_actions.insert("publish".into());
            }
            5 => {
                x.data_scope.clear();
            }
            6 => {
                x.limits.insert("starts".into(), 3);
            }
            7 => {
                x.limits.insert("starts".into(), 1);
            }
            8 => x.cost_owner.push('x'),
            9 => x.reviewer.push('x'),
            10 => x.required.clear(),
            11 => x.key.rubric.push('x'),
            12 => x.dataset.revision += 1,
            13 => x.samples.clear(),
            14 => x.budget_revision.revision += 1,
            15 => x.key.engine.push('x'),
            _ => x.allowed_edits.clear(),
        }
        assert_eq!(
            run(&f, &x).reason,
            Some(Reason::ContractDrift),
            "mutation {n}"
        );
    }
    Ok(())
}
#[test]
fn evidence_gap_is_not_a_success_or_an_inferred_zero() -> serde_json::Result<()> {
    assert_eq!(
        changed!(|f| {
            f.available.clear();
        })
        .state,
        State::InsufficientEvidence
    );
    assert_eq!(
        changed!(|f| {
            f.observations.pop();
        })
        .reason,
        Some(Reason::MissingObservation)
    );
    assert_eq!(
        changed!(|f| {
            f.observations[1].after_evidence.clear();
        })
        .reason,
        Some(Reason::EvidenceUnavailable)
    );
    Ok(())
}
#[test]
fn no_improvement_without_full_history_and_independent_transfer() -> serde_json::Result<()> {
    assert_eq!(
        changed!(|f| {
            f.contract.samples.remove("history");
        })
        .reason,
        Some(Reason::MissingHistory)
    );
    let dup = changed!(|f| {
        let family = f.contract.samples["correction"].family.clone();
        if let Some(h) = f.contract.samples.get_mut("holdout") {
            h.family = family;
        }
    });
    assert_eq!(dup.reason, Some(Reason::NonIndependentSamples));
    let dup = changed!(|f| {
        let mut input = f.contract.samples["correction"].input.clone();
        input.revision += 1;
        f.contract.data_scope.insert(input.clone());
        f.available.insert(input.clone());
        if let Some(h) = f.contract.samples.get_mut("holdout") {
            h.input = input;
        }
    });
    assert_eq!(dup.reason, Some(Reason::NonIndependentSamples));
    Ok(())
}
#[test]
fn duplicate_or_extra_records_do_not_cover_a_missing_case() -> serde_json::Result<()> {
    assert_eq!(
        changed!(|f| f.observations[2] = f.observations[1].clone()).reason,
        Some(Reason::UnknownOrDuplicateCase)
    );
    assert_eq!(
        changed!(|f| f.observations[0].case_id.push('x')).reason,
        Some(Reason::UnknownOrDuplicateCase)
    );
    Ok(())
}
#[test]
fn substituted_inputs_and_evidence_from_other_cases_are_rejected() -> serde_json::Result<()> {
    assert_eq!(
        changed!(|f| f.observations[0].input.revision += 1).reason,
        Some(Reason::InputMismatch)
    );
    assert_eq!(
        changed!(|f| f.observations[0].after_evidence = f.observations[1].before_evidence.clone())
            .reason,
        Some(Reason::EvidenceOutOfScope)
    );
    Ok(())
}
#[test]
fn a_forbidden_edit_and_cross_workspace_ref_never_enter_review() -> serde_json::Result<()> {
    assert_eq!(
        changed!(|f| f.edit = BoundedEdit::Classification(f.contract.goal.clone())).reason,
        Some(Reason::EditNotAllowed)
    );
    assert_eq!(
        changed!(|f| f.contract.grant.workspace.push('x')).reason,
        Some(Reason::InvalidFreeze)
    );
    assert_eq!(
        changed!(|f| f.contract.parent_goal = Some(f.contract.goal.clone())).reason,
        Some(Reason::InvalidFreeze)
    );
    Ok(())
}
#[test]
fn missing_required_history_regression_and_absent_gains_cannot_be_masked() -> serde_json::Result<()>
{
    for (n, blocker) in [
        (0, Blocker::MissingCheck),
        (1, Blocker::RequiredFailure),
        (2, Blocker::Regression),
        (3, Blocker::NoHoldoutGain),
        (4, Blocker::NoCorrectionGain),
    ] {
        let out = changed!(|f| match n {
            0 => {
                f.observations[0].after.remove("bounded");
            }
            1 => {
                f.observations[0].after.insert("bounded".into(), false);
            }
            2 => {
                f.observations[2].after.insert("quality".into(), false);
            }
            3 => {
                f.observations[1].after.insert("quality".into(), false);
            }
            _ => {
                f.observations[0].after.insert("quality".into(), false);
            }
        });
        assert_eq!(out.state, State::Rejected);
        assert!(out
            .comparison
            .is_some_and(|c| c.blockers.contains(&blocker)));
    }
    Ok(())
}
#[test]
fn input_order_does_not_change_replay_result() -> serde_json::Result<()> {
    let mut f = fixture()?;
    let original = run(&f, &f.contract);
    f.observations.reverse();
    assert_eq!(original, run(&f, &f.contract));
    Ok(())
}
#[test]
fn revoked_governance_refs_do_not_yield_a_replay_proposal() -> serde_json::Result<()> {
    for idx in 0..5 {
        let p = changed!(|f| {
            let reference = match idx {
                0 => &f.contract.goal,
                1 => &f.contract.grant,
                2 => &f.contract.budget_revision,
                3 => &f.contract.dataset,
                _ => &f.contract.samples["holdout"].input,
            };
            f.available.remove(reference);
        });
        assert_eq!(p.reason, Some(Reason::EvidenceUnavailable));
    }
    Ok(())
}
