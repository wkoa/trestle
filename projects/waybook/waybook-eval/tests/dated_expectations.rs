//! All events, actors, reference IDs and dates in these cases are synthetic.
use std::collections::BTreeSet;
use waybook_eval::dated_expectations::{
    evaluate, Claim, Deadline, EventInterval, EvidenceEvent, FrozenExpectation, Issue, Phase,
    RecordRef, Scope, SourceRef, State,
};

const DUE: &str = "2030-01-01T12:00:00Z";
const BEFORE: &str = "2030-01-01T11:59:59.999999999Z";
const AFTER: &str = "2030-01-01T12:00:00.000000001Z";
const LATER: &str = "2030-01-01T13:00:00Z";
const AT_11: &str = "2030-01-01T11:00:00Z";
const AT_10: &str = "2030-01-01T10:00:00Z";

fn source(id: &str) -> SourceRef {
    SourceRef {
        id: id.into(),
        revision: 1,
    }
}
fn fixture() -> FrozenExpectation {
    FrozenExpectation {
        scope: Scope {
            workspace: "fixture-workspace".into(),
            contract_id: "fixture-contract".into(),
            contract_revision: 3,
            obligation_id: "fixture-obligation".into(),
        },
        deadline: Deadline::At {
            rfc3339: DUE.into(),
        },
        evidence_type: "fixture-reviewed-report".into(),
        allowed_sources: BTreeSet::from([source("fixture-source-a"), source("fixture-source-b")]),
    }
}
fn bounds(earliest: &str, latest: &str) -> EventInterval {
    EventInterval {
        earliest: earliest.into(),
        latest: latest.into(),
    }
}
fn event(
    key: &FrozenExpectation,
    id: &str,
    at: &str,
    admitted: &str,
    claim: Claim,
) -> EvidenceEvent {
    EvidenceEvent {
        scope: key.scope.clone(),
        record: RecordRef {
            source: source("fixture-source-a"),
            id: id.into(),
            revision: 1,
        },
        evidence_type: key.evidence_type.clone(),
        recorded_at: admitted.into(),
        occurred: Some(bounds(at, at)),
        claim,
    }
}

#[test]
fn no_evidence_is_not_due_or_due_missing_never_proof_of_noncompletion() {
    let f = fixture();
    for (as_of, phase, state) in [
        (BEFORE, Phase::BeforeDeadline, State::NotDue),
        (DUE, Phase::AtDeadline, State::DueMissingEvidence),
        (AFTER, Phase::AfterDeadline, State::DueMissingEvidence),
    ] {
        let result = evaluate(&f, as_of, &[]);
        assert_eq!(result.phase, Some(phase));
        assert_eq!(result.state, state);
        assert!(result.completion_records.is_empty());
        assert!(result.incomplete_records.is_empty());
    }
}

#[test]
fn exact_deadline_and_nanosecond_late_distinguished_from_admission() {
    let f = fixture();
    for (occurred, state) in [
        (BEFORE, State::OnTime),
        (DUE, State::OnTime),
        (AFTER, State::LateCompletion),
    ] {
        let result = evaluate(
            &f,
            LATER,
            &[event(&f, "fixture-c", occurred, LATER, Claim::Completion)],
        );
        assert_eq!(result.state, state);
        assert_eq!(result.completion_records_received_after_deadline.len(), 1);
        assert_eq!(result.completion_utc, Some(bounds(occurred, occurred)));
    }
    let at = event(&f, "fixture-at", DUE, DUE, Claim::Completion);
    let result = evaluate(&f, DUE, &[at]);
    assert_eq!(result.state, State::OnTime);
    assert!(result.completion_records_received_after_deadline.is_empty());
}

#[test]
fn late_admission_preserves_prior_as_of_and_is_not_late_completion() {
    let f = fixture();
    let later = event(&f, "fixture-later", AT_11, LATER, Claim::Completion);
    let prior = evaluate(&f, DUE, &[]);
    assert_eq!(prior, evaluate(&f, DUE, std::slice::from_ref(&later)));
    let valid = evaluate(&f, LATER, &[later]);
    assert_eq!(valid.state, State::OnTime);
    assert_eq!(valid.completion_records_received_after_deadline.len(), 1);
    assert_eq!(valid.completion_utc, Some(bounds(AT_11, AT_11)));
}

#[test]
fn pending_is_not_verified_and_historical_pending_survives_later_correction() {
    let f = fixture();
    let mut pending = event(
        &f,
        "fixture-pending",
        BEFORE,
        BEFORE,
        Claim::PendingVerification,
    );
    pending.occurred = None;
    let old = evaluate(&f, DUE, std::slice::from_ref(&pending));
    assert_eq!(old.state, State::PendingVerification);
    assert_eq!(old.phase, Some(Phase::AtDeadline));
    assert!(old.completion_records.is_empty());
    let complete = event(&f, "fixture-corrected", BEFORE, LATER, Claim::Completion);
    let withdraw = event(
        &f,
        "fixture-withdraw",
        LATER,
        LATER,
        Claim::Withdraw {
            target: pending.record.clone(),
        },
    );
    let ledger = [pending, complete, withdraw];
    assert_eq!(evaluate(&f, DUE, &ledger), old);
    let new = evaluate(&f, LATER, &ledger);
    assert_eq!(new.state, State::OnTime);
    assert!(new.pending_records.is_empty());
    assert_eq!(new.withdrawn_records.len(), 1);
}

#[test]
fn explicit_offsets_normalize_same_instant_without_dst_guessing() {
    let mut f = fixture();
    // Two explicit offsets during a synthetic autumn repeated civil hour are
    // two different instants. No IANA/DST lookup is attempted by the kernel.
    f.deadline = Deadline::At {
        rfc3339: "2030-11-03T01:30:00-04:00".into(),
    };
    let earlier = event(
        &f,
        "fixture-early-dst",
        "2030-11-03T05:30:00Z",
        "2030-11-03T05:30:00Z",
        Claim::Completion,
    );
    assert_eq!(
        evaluate(
            &f,
            "2030-11-03T01:30:00-04:00",
            std::slice::from_ref(&earlier)
        ),
        evaluate(&f, "2030-11-03T05:30:00Z", &[earlier])
    );
    let later = event(
        &f,
        "fixture-later-dst",
        "2030-11-03T01:30:00-05:00",
        "2030-11-03T06:30:00Z",
        Claim::Completion,
    );
    assert_eq!(
        evaluate(&f, "2030-11-03T06:30:00Z", &[later]).state,
        State::LateCompletion
    );
    // Date rollovers and a positive non-hour offset.
    f.deadline = Deadline::At {
        rfc3339: "2030-01-02T01:45:00+05:45".into(),
    };
    let result = evaluate(&f, "2030-01-01T20:00:00Z", &[]);
    assert_eq!(result.phase, Some(Phase::AtDeadline));
    assert_eq!(result.deadline_utc.as_deref(), Some("2030-01-01T20:00:00Z"));
}

#[test]
fn unresolved_local_relative_and_imprecise_deadlines_are_never_inferred() {
    let mut f = fixture();
    for bad in [
        "2030-11-03T01:30:00",
        "2030-03-10T02:30:00 America/New_York",
        "2030-01-01",
        "tomorrow",
        "48 hours",
        "2030-01-01T12:00:00-00:00",
        "2030-01-01T12:00:00+0800",
        "2030-01-01 12:00:00Z",
        " 2030-01-01T12:00:00Z",
        "2030-02-30T12:00:00Z",
        "2030-01-01T12:00:60Z",
        "2030-01-01T12:00:00.0000000001Z",
        "2030-01-01T12:00:00+99:99",
        "2030-01-01T12:00:00.00000000000000000000000000Z",
        "2030-01-01T12:00:00.✓Z",
    ] {
        f.deadline = Deadline::At {
            rfc3339: bad.into(),
        };
        let r = evaluate(&f, LATER, &[]);
        assert_eq!(r.state, State::UnresolvedDeadline, "{bad}");
        assert!(r.phase.is_none());
        assert!(r.issues.contains(&Issue::UnresolvedDeadline));
    }
    f.deadline = Deadline::Unresolved;
    assert_eq!(evaluate(&f, LATER, &[]).state, State::UnresolvedDeadline);
    f.deadline = Deadline::NoDeadline;
    assert_eq!(evaluate(&f, LATER, &[]).state, State::NoDeadline);
    f.deadline = Deadline::At {
        rfc3339: DUE.into(),
    };
    let r = evaluate(&f, "2030-01-01T12:00:00", &[]);
    assert_eq!(r.state, State::Unknown);
    assert!(r.issues.contains(&Issue::UnresolvedAsOf));
}

#[test]
fn intervals_straddling_deadline_and_missing_occurrence_do_not_claim_timing() {
    let f = fixture();
    let mut claim = event(&f, "fixture-range", AT_11, LATER, Claim::Completion);
    claim.occurred = Some(bounds(BEFORE, AFTER));
    let report = evaluate(&f, LATER, std::slice::from_ref(&claim));
    assert_eq!(report.state, State::CompletionTimeUnknown);
    assert_eq!(report.completion_utc, Some(bounds(BEFORE, AFTER)));
    claim.occurred = None;
    claim.recorded_at = BEFORE.into();
    let report = evaluate(&f, LATER, &[claim]);
    assert_eq!(report.state, State::CompletionTimeUnknown);
    assert_eq!(report.completion_records.len(), 1);
    assert!(report.completion_utc.is_none());
}

#[test]
fn wrong_workspace_contract_version_obligation_source_and_type_cannot_satisfy() {
    let f = fixture();
    let valid = event(&f, "fixture-c", DUE, DUE, Claim::Completion);
    let mut wrong: Vec<(EvidenceEvent, Issue)> = Vec::new();
    let mut c = valid.clone();
    c.scope.workspace = "fixture-other-workspace".into();
    wrong.push((c, Issue::WrongScope));
    let mut c = valid.clone();
    c.scope.contract_id = "fixture-other-contract".into();
    wrong.push((c, Issue::WrongScope));
    let mut c = valid.clone();
    c.scope.contract_revision -= 1;
    wrong.push((c, Issue::WrongScope));
    let mut c = valid.clone();
    c.scope.obligation_id = "fixture-other-obligation".into();
    wrong.push((c, Issue::WrongScope));
    let mut c = valid.clone();
    c.record.source.revision += 1;
    wrong.push((c, Issue::SourceNotAllowed));
    let mut c = valid.clone();
    c.record.source.id = "fixture-unregistered-source".into();
    wrong.push((c, Issue::SourceNotAllowed));
    let mut c = valid.clone();
    c.evidence_type = "fixture-other-type".into();
    wrong.push((c, Issue::WrongEvidenceType));
    for (c, issue) in wrong {
        let report = evaluate(&f, LATER, &[c]);
        assert_eq!(report.state, State::DueMissingEvidence);
        assert!(report.issues.contains(&issue));
        assert!(report.completion_records.is_empty());
    }
}

#[test]
fn duplicates_do_not_count_twice_and_divergent_payloads_conflict() {
    let f = fixture();
    let claim = event(&f, "fixture-c", AT_11, DUE, Claim::Completion);
    let replay = evaluate(&f, DUE, &[claim.clone(), claim.clone()]);
    assert_eq!(replay.state, State::OnTime);
    assert!(replay.issues.contains(&Issue::DuplicateRecord));
    assert_eq!(replay.completion_records.len(), 1);
    let mut wrong = claim.clone();
    wrong.scope.workspace = "fixture-other".into();
    let mut divergent = claim.clone();
    divergent.occurred = Some(bounds(AT_10, AT_10));
    let mut invalid = claim.clone();
    invalid.occurred = Some(bounds("invalid", "invalid"));
    for c in [wrong, divergent, invalid] {
        let r = evaluate(&f, DUE, &[c.clone(), claim.clone()]);
        assert_eq!(r, evaluate(&f, DUE, &[claim.clone(), c]));
        assert_eq!(r.state, State::Conflict);
        assert!(r.issues.contains(&Issue::ConflictingRecord));
    }
    let mut revision = claim.clone();
    revision.record.revision = 2;
    let r = evaluate(&f, DUE, &[claim, revision]);
    assert_eq!(r.state, State::Conflict);
    assert!(r.issues.contains(&Issue::MultipleActiveRevisions));
}

#[test]
fn future_reversed_unresolved_or_pre_admitted_events_never_supply_completion() {
    let f = fixture();
    let mut c = event(&f, "fixture-c", AFTER, DUE, Claim::Completion);
    let r = evaluate(&f, DUE, std::slice::from_ref(&c));
    assert_eq!(r.state, State::Unknown);
    assert!(r.issues.contains(&Issue::FutureEvent));
    let r = evaluate(&f, LATER, std::slice::from_ref(&c));
    assert_eq!(r.state, State::Unknown);
    assert!(r.issues.contains(&Issue::EventAfterAdmission));
    for (interval, issue) in [
        (bounds(DUE, AT_11), Issue::ReversedEventInterval),
        (bounds("tomorrow", DUE), Issue::UnresolvedEventTime),
    ] {
        c.occurred = Some(interval);
        let r = evaluate(&f, LATER, std::slice::from_ref(&c));
        assert_eq!(r.state, State::Unknown);
        assert!(r.issues.contains(&issue));
        assert!(r.completion_records.is_empty());
    }
    c.recorded_at = "2030-01-01T12:00:00-00:00".into();
    let r = evaluate(&f, LATER, &[c]);
    assert_eq!(r.state, State::Unknown);
    assert!(r.issues.contains(&Issue::UnresolvedRecordedAt));
}

#[test]
fn incompatible_sources_conflict_and_compatible_timing_intersects() {
    let f = fixture();
    let mut a = event(&f, "fixture-a", AT_11, LATER, Claim::Completion);
    let mut b = event(&f, "fixture-b", AFTER, LATER, Claim::Completion);
    b.record.source = source("fixture-source-b");
    let r = evaluate(&f, LATER, &[a.clone(), b.clone()]);
    assert_eq!(r.state, State::Conflict);
    assert!(r.issues.contains(&Issue::IncompatibleCompletionIntervals));
    a.occurred = Some(bounds(AT_11, AFTER));
    b.occurred = Some(bounds(BEFORE, DUE));
    let r = evaluate(&f, LATER, &[a.clone(), b.clone()]);
    assert_eq!(r.state, State::OnTime);
    assert_eq!(r.completion_utc, Some(bounds(BEFORE, DUE)));
    assert_eq!(r, evaluate(&f, LATER, &[b, a]));
}

#[test]
fn incomplete_observations_are_not_silently_promoted_and_conflicts_block() {
    let f = fixture();
    let complete = event(&f, "fixture-complete", AT_11, DUE, Claim::Completion);
    let mut incomplete = event(&f, "fixture-incomplete", DUE, DUE, Claim::Incomplete);
    incomplete.record.source = source("fixture-source-b");
    let r = evaluate(&f, DUE, std::slice::from_ref(&incomplete));
    assert_eq!(r.state, State::DueMissingEvidence);
    assert_eq!(r.incomplete_records.len(), 1);
    let r = evaluate(&f, DUE, &[complete.clone(), incomplete.clone()]);
    assert_eq!(r.state, State::Conflict);
    incomplete.occurred = Some(bounds(AT_10, AT_10));
    assert_eq!(
        evaluate(&f, DUE, &[complete.clone(), incomplete.clone()]).state,
        State::OnTime
    );
    incomplete.occurred = Some(bounds(AT_10, DUE));
    assert_eq!(
        evaluate(&f, DUE, &[complete, incomplete]).state,
        State::Unknown
    );
    let mut unknown = event(
        &f,
        "fixture-unknown-completion",
        AT_11,
        DUE,
        Claim::Completion,
    );
    unknown.occurred = None;
    let contradiction = event(&f, "fixture-not-complete", DUE, DUE, Claim::Incomplete);
    assert_eq!(
        evaluate(&f, DUE, &[unknown, contradiction]).state,
        State::Conflict
    );
}

#[test]
fn withdrawals_are_version_exact_append_only_and_recovery_is_new_record() {
    let f = fixture();
    let complete = event(&f, "fixture-c", AT_11, DUE, Claim::Completion);
    let withdrawal = event(
        &f,
        "fixture-withdraw",
        AFTER,
        AFTER,
        Claim::Withdraw {
            target: complete.record.clone(),
        },
    );
    let prior = evaluate(&f, DUE, std::slice::from_ref(&complete));
    let ledger = [complete.clone(), withdrawal.clone()];
    assert_eq!(evaluate(&f, DUE, &ledger), prior);
    let r = evaluate(&f, AFTER, &ledger);
    assert_eq!(r.state, State::DueMissingEvidence);
    assert!(r.completion_records.is_empty());
    assert!(r.withdrawn_records.contains(&complete.record));
    let mut new = complete.clone();
    new.record.revision = 2;
    new.recorded_at = LATER.into();
    let restored = evaluate(&f, LATER, &[new, withdrawal.clone(), complete.clone()]);
    assert_eq!(restored.state, State::OnTime);
    assert_eq!(restored.completion_records.len(), 1);
    assert!(restored.withdrawn_records.contains(&complete.record));
    // Invalid source, target revision, reverse ordering and a withdrawal of a
    // withdrawal cannot be used to manufacture a current valid finding.
    let mut wrong_source = withdrawal.clone();
    wrong_source.record.source = source("fixture-source-b");
    let mut wrong_target = withdrawal.clone();
    let mut target = complete.record.clone();
    target.revision += 1;
    wrong_target.claim = Claim::Withdraw { target };
    let mut reverse = withdrawal.clone();
    reverse.occurred = Some(bounds(AT_10, AT_10));
    let undo = event(
        &f,
        "fixture-undo",
        LATER,
        LATER,
        Claim::Withdraw {
            target: withdrawal.record.clone(),
        },
    );
    for bad in [wrong_source, wrong_target, reverse, undo] {
        let r = evaluate(&f, LATER, &[complete.clone(), withdrawal.clone(), bad]);
        assert!(matches!(r.state, State::Conflict | State::Unknown));
        assert!(
            r.issues.contains(&Issue::InvalidWithdrawal)
                || r.issues.contains(&Issue::ConflictingRecord)
        );
    }
}

#[test]
fn future_appends_are_invisible_even_if_conflicting_or_wrong_scope() {
    let f = fixture();
    let complete = event(&f, "fixture-c", AT_11, DUE, Claim::Completion);
    let prior = evaluate(&f, DUE, std::slice::from_ref(&complete));
    let mut divergent = complete.clone();
    divergent.recorded_at = LATER.into();
    divergent.scope.workspace = "other".into();
    divergent.occurred = None;
    let mut malformed = event(
        &f,
        "fixture-malformed",
        "unresolved",
        LATER,
        Claim::Completion,
    );
    malformed.record.source.revision = 999;
    assert_eq!(prior, evaluate(&f, DUE, &[malformed, divergent, complete]));
}

#[test]
fn malformed_frozen_metadata_blocks_even_valid_looking_completion_and_wire_rejects_extras(
) -> Result<(), serde_json::Error> {
    let mut f = fixture();
    let c = event(&f, "fixture-c", DUE, DUE, Claim::Completion);
    f.allowed_sources.clear();
    let r = evaluate(&f, DUE, std::slice::from_ref(&c));
    assert_eq!(r.state, State::Unknown);
    assert!(r.issues.contains(&Issue::MissingEvidenceProtocol));
    f = fixture();
    f.scope.contract_revision = 0;
    assert!(evaluate(&f, DUE, &[c])
        .issues
        .contains(&Issue::InvalidFrozenScope));
    let mut encoded = serde_json::to_value(fixture())?;
    encoded["deadline"]["guessed"] = serde_json::json!(true);
    assert!(serde_json::from_value::<FrozenExpectation>(encoded).is_err());
    Ok(())
}

#[test]
fn synthetic_wire_fixture_reconciles_every_frozen_obligation() -> Result<(), serde_json::Error> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Fixture {
        population: String,
        as_of: String,
        cases: Vec<Case>,
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Case {
        expectation: FrozenExpectation,
        events: Vec<EvidenceEvent>,
        expected_state: String,
    }
    let fixture: Fixture = serde_json::from_str(include_str!("fixtures/dated-expectations.json"))?;
    assert_eq!(fixture.population, "synthetic_fixture_only");
    let mut reports = Vec::new();
    for case in fixture.cases {
        let result = evaluate(&case.expectation, &fixture.as_of, &case.events);
        assert_eq!(serde_json::to_value(result.state)?, case.expected_state);
        reports.push(result);
    }
    assert_eq!(reports.len(), 8);
    assert_eq!(
        reports.iter().filter(|r| r.state == State::OnTime).count(),
        1
    );
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "population": fixture.population,
            "action_taken": false,
            "reports": reports,
        }))?
    );
    Ok(())
}
