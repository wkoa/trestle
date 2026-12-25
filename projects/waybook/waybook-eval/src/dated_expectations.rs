//! Read-only evaluation of a single, explicitly dated, frozen obligation.
//!
//! The host must authenticate the contract, canonical source/record identities,
//! evidence review and immutable admission timestamps before constructing input.
//! No wall clock, calendar inference, external evidence discovery or scheduling
//! occurs here. A missing record is not a claim that an event did not happen.

use chrono::{DateTime, Datelike, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Exact identity of one frozen, one-time obligation, not an authorization grant.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub workspace: String,
    pub contract_id: String,
    pub contract_revision: u64,
    pub obligation_id: String,
}

/// Exact permissible evidence protocol or source version, resolved by the host.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceRef {
    pub id: String,
    pub revision: u64,
}

/// Immutable origin record, not a self-issued evaluation ID.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordRef {
    pub source: SourceRef,
    pub id: String,
    pub revision: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrozenExpectation {
    pub scope: Scope,
    pub deadline: Deadline,
    pub evidence_type: String,
    pub allowed_sources: BTreeSet<SourceRef>,
}

/// An explicitly registered deadline. Neither an absent deadline nor unresolved
/// civil/relative time is substituted with the current date or machine zone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Deadline {
    At { rfc3339: String },
    Unresolved,
    NoDeadline,
}

/// Inclusive bounds on when the claimed event actually occurred, not the time
/// the record was received. Equal bounds express an exact instant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventInterval {
    pub earliest: String,
    pub latest: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Claim {
    /// The permitted host evaluator independently verified a unique completion.
    Completion,
    /// The permitted host evaluator verified the obligation still incomplete at
    /// the stated observation instant (with the stated uncertainty interval).
    Incomplete,
    /// A record was received, but its completion claim is not independently verified.
    PendingVerification,
    /// Append-only withdrawal; only the same source version can withdraw its
    /// prior, exact record. A withdrawal itself cannot be withdrawn.
    Withdraw { target: RecordRef },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceEvent {
    pub scope: Scope,
    pub record: RecordRef,
    pub evidence_type: String,
    /// Trusted ledger admission time (not a timestamp the claimant can backdate).
    /// Records admitted after as_of are invisible to that historical view.
    pub recorded_at: String,
    /// None explicitly represents unknown occurrence time, allowed only for a
    /// reviewed completion or pending claim; it never supplies timely evidence.
    pub occurred: Option<EventInterval>,
    pub claim: Claim,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    BeforeDeadline,
    AtDeadline,
    AfterDeadline,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    NotDue,
    PendingVerification,
    DueMissingEvidence,
    OnTime,
    LateCompletion,
    Conflict,
    CompletionTimeUnknown,
    UnresolvedDeadline,
    NoDeadline,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Issue {
    InvalidFrozenScope,
    MissingEvidenceProtocol,
    UnresolvedDeadline,
    UnresolvedAsOf,
    InvalidRecordRef,
    WrongScope,
    WrongEvidenceType,
    SourceNotAllowed,
    UnresolvedRecordedAt,
    UnresolvedEventTime,
    ReversedEventInterval,
    FutureEvent,
    EventAfterAdmission,
    DuplicateRecord,
    ConflictingRecord,
    MultipleActiveRevisions,
    InvalidWithdrawal,
    RepeatedWithdrawal,
    WithdrawnRecord,
    PendingReview,
    IncompatibleCompletionIntervals,
    ConflictingIncompleteObservation,
    CompletionTimeUncertain,
    IncompleteTimingUncertain,
}

/// Preview-only facts, all normalized to UTC. No action, alarm or permission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Report {
    pub scope: Scope,
    pub state: State,
    pub phase: Option<Phase>,
    pub deadline_utc: Option<String>,
    pub as_of_utc: Option<String>,
    /// Intersection of compatible, active, verified completion intervals only.
    /// Never comes from evidence receipt times.
    pub completion_utc: Option<EventInterval>,
    pub completion_records: BTreeSet<RecordRef>,
    /// Active verified completion records admitted strictly after the deadline.
    /// This is not evidence of late completion.
    pub completion_records_received_after_deadline: BTreeSet<RecordRef>,
    pub incomplete_records: BTreeSet<RecordRef>,
    pub pending_records: BTreeSet<RecordRef>,
    pub withdrawn_records: BTreeSet<RecordRef>,
    pub issues: BTreeSet<Issue>,
}

fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.trim() == s && !s.chars().any(char::is_control)
}

fn valid_source(s: &SourceRef) -> bool {
    valid_id(&s.id) && s.revision > 0
}

fn valid_record(r: &RecordRef) -> bool {
    valid_source(&r.source) && valid_id(&r.id) && r.revision > 0
}

fn valid_scope(s: &Scope) -> bool {
    [&s.workspace, &s.contract_id, &s.obligation_id]
        .into_iter()
        .all(|id| valid_id(id))
        && s.contract_revision > 0
}

/// Strictly explicit RFC3339 date-time with a known offset, to nanoseconds.
/// The RFC3339 unknown-offset marker -00:00, implicit local time, relative
/// descriptions, IANA zone labels and unsupported leap seconds are unresolved.
/// The host can explicitly resolve ambiguous local dates to a known offset.
fn instant(s: &str) -> Option<DateTime<Utc>> {
    let b = s.as_bytes();
    if b.len() < 20 || !b.is_ascii() {
        return None;
    }
    if b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't')
        || b[13] != b':'
        || b[16] != b':'
        || [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]
            .into_iter()
            .any(|i| !b[i].is_ascii_digit())
        || &b[17..19] == b"60"
    {
        return None;
    }
    let mut offset_index = 19;
    if b[offset_index] == b'.' {
        offset_index += 1;
        let start = offset_index;
        while b.get(offset_index).is_some_and(u8::is_ascii_digit) {
            offset_index += 1;
        }
        if !(1..=9).contains(&(offset_index - start)) {
            return None;
        }
    }
    match &b[offset_index..] {
        [b'Z' | b'z'] => {}
        [sign, h1, h2, b':', m1, m2]
            if matches!(sign, b'+' | b'-')
                && [h1, h2, m1, m2].into_iter().all(u8::is_ascii_digit)
                && &b[offset_index..] != b"-00:00" => {}
        _ => return None,
    }
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|t| t.with_timezone(&Utc))
        .filter(|t| (0..=9999).contains(&t.year()))
}

fn utc(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::AutoSi, true)
}

#[derive(Clone, Debug)]
struct Visible<'a> {
    event: &'a EvidenceEvent,
    admitted: DateTime<Utc>,
    interval: Option<(DateTime<Utc>, DateTime<Utc>)>,
}

/// Evaluate one frozen obligation as known at the explicitly supplied instant.
/// This is deterministic under a permuted input slice. Entries admitted after
/// the cutoff are not inspected for scope/identity/claim and do not appear in
/// the report, so an append-only ledger can reproduce prior output exactly.
///
/// The host must preserve the immutable contract, historical evidence and
/// trusted admission timestamps, and must not reinterpret client-supplied labels
/// as verified records or mutate the old rows. This cannot detect undeclared
/// obligations, hidden evidence, forged timestamps or an altered ledger.
#[must_use]
pub fn evaluate(expectation: &FrozenExpectation, as_of: &str, events: &[EvidenceEvent]) -> Report {
    let deadline = match &expectation.deadline {
        Deadline::At { rfc3339 } => instant(rfc3339),
        Deadline::Unresolved | Deadline::NoDeadline => None,
    };
    let cutoff = instant(as_of);
    let mut report = Report {
        scope: expectation.scope.clone(),
        state: State::Unknown,
        phase: cutoff.zip(deadline).map(|(a, d)| match a.cmp(&d) {
            std::cmp::Ordering::Less => Phase::BeforeDeadline,
            std::cmp::Ordering::Equal => Phase::AtDeadline,
            std::cmp::Ordering::Greater => Phase::AfterDeadline,
        }),
        deadline_utc: deadline.map(utc),
        as_of_utc: cutoff.map(utc),
        completion_utc: None,
        completion_records: BTreeSet::new(),
        completion_records_received_after_deadline: BTreeSet::new(),
        incomplete_records: BTreeSet::new(),
        pending_records: BTreeSet::new(),
        withdrawn_records: BTreeSet::new(),
        issues: BTreeSet::new(),
    };
    if !valid_scope(&expectation.scope) {
        report.issues.insert(Issue::InvalidFrozenScope);
    }
    if !valid_id(&expectation.evidence_type)
        || expectation.allowed_sources.is_empty()
        || !expectation.allowed_sources.iter().all(valid_source)
    {
        report.issues.insert(Issue::MissingEvidenceProtocol);
    }
    if cutoff.is_none() {
        report.issues.insert(Issue::UnresolvedAsOf);
    }
    let valid_configuration = report.issues.is_empty();
    if deadline.is_none() {
        if expectation.deadline == Deadline::NoDeadline {
            if valid_configuration {
                report.state = State::NoDeadline;
            }
        } else {
            if valid_configuration {
                report.state = State::UnresolvedDeadline;
            }
            report.issues.insert(Issue::UnresolvedDeadline);
        }
    }
    let (Some(cutoff), Some(deadline)) = (cutoff, deadline) else {
        return report;
    };
    if !valid_configuration {
        return report;
    }

    // Group admitted records by immutable reference before evaluating any
    // payload. Identical transport replays are reported once; divergent payloads
    // (even a conflicting scope or evidence type) cannot choose a preferred copy.
    let mut grouped = BTreeMap::<&RecordRef, Vec<(&EvidenceEvent, Option<DateTime<Utc>>)>>::new();
    for event in events {
        let admission = instant(&event.recorded_at);
        if admission.is_some_and(|t| t > cutoff) {
            continue;
        }
        if event.scope != expectation.scope {
            report.issues.insert(Issue::WrongScope);
        }
        if event.scope == expectation.scope && event.evidence_type != expectation.evidence_type {
            report.issues.insert(Issue::WrongEvidenceType);
        }
        if !valid_record(&event.record) {
            if event.scope == expectation.scope && event.evidence_type == expectation.evidence_type
            {
                report.issues.insert(Issue::InvalidRecordRef);
            }
            continue;
        }
        if !expectation.allowed_sources.contains(&event.record.source) {
            if event.scope == expectation.scope && event.evidence_type == expectation.evidence_type
            {
                report.issues.insert(Issue::SourceNotAllowed);
            }
            continue;
        }
        grouped
            .entry(&event.record)
            .or_default()
            .push((event, admission));
    }
    let mut visible = BTreeMap::<&RecordRef, Visible<'_>>::new();
    for (reference, group) in grouped {
        if !group.iter().any(|(e, _)| {
            e.scope == expectation.scope && e.evidence_type == expectation.evidence_type
        }) {
            continue;
        }
        let Some((event, admission)) = group.first().copied() else {
            continue;
        };
        if group.iter().any(|(e, _)| *e != event) {
            report.issues.insert(Issue::ConflictingRecord);
            continue;
        }
        if group.len() > 1 {
            report.issues.insert(Issue::DuplicateRecord);
        }
        let Some(admitted) = admission else {
            report.issues.insert(Issue::UnresolvedRecordedAt);
            continue;
        };
        let interval = if let Some(occurred) = &event.occurred {
            let (Some(earliest), Some(latest)) =
                (instant(&occurred.earliest), instant(&occurred.latest))
            else {
                report.issues.insert(Issue::UnresolvedEventTime);
                continue;
            };
            if earliest > latest {
                report.issues.insert(Issue::ReversedEventInterval);
                continue;
            }
            if latest > cutoff {
                report.issues.insert(Issue::FutureEvent);
                continue;
            }
            if latest > admitted {
                report.issues.insert(Issue::EventAfterAdmission);
                continue;
            }
            Some((earliest, latest))
        } else if matches!(event.claim, Claim::Completion | Claim::PendingVerification) {
            None
        } else {
            report.issues.insert(Issue::UnresolvedEventTime);
            continue;
        };
        visible.insert(
            reference,
            Visible {
                event,
                admitted,
                interval,
            },
        );
    }

    // Withdrawal is append-only and only the exact prior record from the same
    // allowed source may be retired. No implicit latest-version-wins rule.
    for record in visible.values() {
        if let Claim::Withdraw { target } = &record.event.claim {
            let valid = visible.get(target).is_some_and(|prior| {
                target.source == record.event.record.source
                    && !matches!(prior.event.claim, Claim::Withdraw { .. })
                    && record
                        .interval
                        .is_some_and(|(earliest, _)| prior.admitted <= earliest)
                    && prior.admitted < record.admitted
            });
            if valid {
                if !report.withdrawn_records.insert(target.clone()) {
                    report.issues.insert(Issue::RepeatedWithdrawal);
                }
                report.issues.insert(Issue::WithdrawnRecord);
            } else {
                report.issues.insert(Issue::InvalidWithdrawal);
            }
        }
    }

    let mut active_revisions = BTreeSet::new();
    let mut completions = Vec::new();
    let mut incomplete = Vec::new();
    for record in visible.values() {
        let r = &record.event.record;
        if report.withdrawn_records.contains(r) {
            continue;
        }
        if !active_revisions.insert((&r.source, &r.id)) {
            report.issues.insert(Issue::MultipleActiveRevisions);
        }
        match record.event.claim {
            Claim::Completion => completions.push(record),
            Claim::Incomplete => incomplete.push(record),
            Claim::PendingVerification => {
                report.pending_records.insert(r.clone());
                report.issues.insert(Issue::PendingReview);
            }
            Claim::Withdraw { .. } => {}
        }
    }

    // Any ambiguous duplicate or simultaneous record revision prevents a clean
    // decision for this obligation, not just a larger evidence count.
    if report.issues.contains(&Issue::ConflictingRecord)
        || report.issues.contains(&Issue::MultipleActiveRevisions)
    {
        report.state = State::Conflict;
        return report;
    }
    // A malformed in-scope record cannot prove completion and cannot erase
    // the uncertainty it introduced. Other-scope or disallowed evidence is
    // rejected, never an input to the decision.
    if report.issues.iter().any(|issue| {
        matches!(
            issue,
            Issue::InvalidRecordRef
                | Issue::UnresolvedRecordedAt
                | Issue::UnresolvedEventTime
                | Issue::ReversedEventInterval
                | Issue::FutureEvent
                | Issue::EventAfterAdmission
                | Issue::InvalidWithdrawal
        )
    }) {
        return report;
    }
    report.incomplete_records = incomplete.iter().map(|v| v.event.record.clone()).collect();
    if !completions.is_empty() {
        for v in &completions {
            report.completion_records.insert(v.event.record.clone());
            if v.admitted > deadline {
                report
                    .completion_records_received_after_deadline
                    .insert(v.event.record.clone());
            }
        }
        // Verified completion at an unknown time must nevertheless predate its
        // admission. Use the bound only to detect a definite contradiction, never
        // to classify timeliness or substitute admission for actual occurrence.
        if incomplete.iter().any(|negative| {
            negative
                .interval
                .is_some_and(|(a, _)| completions.iter().any(|v| v.admitted <= a))
        }) {
            report
                .issues
                .insert(Issue::ConflictingIncompleteObservation);
            report.state = State::Conflict;
            return report;
        }
        let (Some(earliest), Some(latest)) = (
            completions
                .iter()
                .filter_map(|v| v.interval.map(|(a, _)| a))
                .max(),
            completions
                .iter()
                .filter_map(|v| v.interval.map(|(_, b)| b))
                .min(),
        ) else {
            // A reviewed statement of completion without timing is not evidence
            // of when completion occurred, even if admitted before the deadline.
            report.issues.insert(Issue::CompletionTimeUncertain);
            report.state = State::CompletionTimeUnknown;
            return report;
        };
        if earliest > latest || completions.iter().any(|v| earliest > v.admitted) {
            report.issues.insert(Issue::IncompatibleCompletionIntervals);
            report.state = State::Conflict;
            return report;
        }
        for negative in incomplete {
            // A unique completion cannot occur at or before an independently
            // observed incomplete state. If possibly later, do not claim a
            // contradictory timing is settled by a less precise observation.
            let Some((negative_earliest, negative_latest)) = negative.interval else {
                // Incomplete observations were required to have explicit time.
                report.issues.insert(Issue::UnresolvedEventTime);
                return report;
            };
            if latest <= negative_earliest {
                report
                    .issues
                    .insert(Issue::ConflictingIncompleteObservation);
                report.state = State::Conflict;
                return report;
            }
            if earliest <= negative_latest {
                report.issues.insert(Issue::IncompleteTimingUncertain);
            }
        }
        if report.issues.contains(&Issue::IncompleteTimingUncertain) {
            return report;
        }
        // Preserve the actual evidence interval; never substitute admission date.
        // (No arithmetic or timezone conversion is inferred from the deadline.)
        report.completion_utc = Some(EventInterval {
            earliest: utc(earliest),
            latest: utc(latest),
        });
        report.state = if latest <= deadline {
            State::OnTime
        } else if earliest > deadline {
            State::LateCompletion
        } else {
            report.issues.insert(Issue::CompletionTimeUncertain);
            State::CompletionTimeUnknown
        };
    } else if !report.pending_records.is_empty() {
        report.state = State::PendingVerification;
    } else if cutoff < deadline {
        report.state = State::NotDue;
    } else {
        report.state = State::DueMissingEvidence;
    }
    report
}
