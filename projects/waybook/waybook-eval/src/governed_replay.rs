//! Preview a bounded candidate against a host-owned frozen replay manifest.
//!
//! No policy-writing or approval API exists here. The host resolves identity, source
//! availability, canonical sample families and the actual edit independently of the
//! candidate. Client-supplied labels or copies of a result must never grant permission.
use crate::{
    improvement::{compare_replays, Comparison, Partition, ReplayCase},
    labels::EvaluationKey,
    paired_observations::valid,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Stable reference in one workspace. A reference is not an access grant.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ref {
    pub workspace: String,
    pub id: String,
    pub revision: u64,
}

impl Ref {
    fn in_workspace(&self, workspace: &str) -> bool {
        self.workspace == workspace && valid(&self.id)
    }
}

/// A reference to an independently classified, pre-approved option, not executable code.
/// The host maps one concrete change to a member of this list or refuses it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BoundedEdit {
    Presentation(Ref),
    Classification(Ref),
    ClarificationOrder(Ref),
}

impl BoundedEdit {
    fn option(&self) -> &Ref {
        match self {
            Self::Presentation(r) | Self::Classification(r) | Self::ClarificationOrder(r) => r,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sample {
    /// Canonical origin family, not the wording of the sample.
    pub family: String,
    pub partition: Partition,
    pub input: Ref,
    /// Output evidence is restricted per case, not merely per workspace.
    pub allowed_evidence: BTreeSet<Ref>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrozenContract {
    pub key: EvaluationKey,
    pub workspace: String,
    pub goal: Ref,
    pub parent_goal: Option<Ref>,
    pub grant: Ref,
    pub authorizer: String,
    pub permitted_actions: BTreeSet<String>,
    pub data_scope: BTreeSet<Ref>,
    pub budget_revision: Ref,
    /// Caps paired with explicit unit identifiers; no pricing or payments.
    pub limits: BTreeMap<String, u64>,
    pub cost_owner: String,
    pub reviewer: String,
    pub required: BTreeSet<String>,
    pub objectives: BTreeSet<String>,
    pub dataset: Ref,
    pub samples: BTreeMap<String, Sample>,
    pub allowed_edits: BTreeSet<BoundedEdit>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunObservation {
    pub case_id: String,
    pub input: Ref,
    pub before_evidence: BTreeSet<Ref>,
    pub after_evidence: BTreeSet<Ref>,
    /// Trusted evaluator results, never prediction-generated judgments.
    pub before: BTreeMap<String, bool>,
    pub after: BTreeMap<String, bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    ContractDrift,
    InvalidFreeze,
    EditNotAllowed,
    MissingHistory,
    NonIndependentSamples,
    UnknownOrDuplicateCase,
    MissingObservation,
    InputMismatch,
    EvidenceUnavailable,
    EvidenceOutOfScope,
    ReplayFailed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    InsufficientEvidence,
    Rejected,
    /// At most a preview for separate human review, never an authorized change.
    EligibleForHumanReviewOnly,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Preview {
    pub state: State,
    pub reason: Option<Reason>,
    pub comparison: Option<Comparison>,
}

fn stop(state: State, reason: Reason) -> Preview {
    Preview {
        state,
        reason: Some(reason),
        comparison: None,
    }
}

pub(crate) fn valid_context(f: &FrozenContract) -> bool {
    let scope = &f.workspace;
    [
        &f.workspace,
        &f.authorizer,
        &f.cost_owner,
        &f.reviewer,
        &f.key.domain,
        &f.key.rubric,
        &f.key.engine,
    ]
    .into_iter()
    .all(|s| valid(s))
        && [&f.goal, &f.grant, &f.budget_revision, &f.dataset]
            .into_iter()
            .all(|r| r.in_workspace(scope))
        && f.parent_goal
            .as_ref()
            .is_none_or(|r| r.in_workspace(scope) && r.id != f.goal.id)
        && !f.required.is_empty()
        && !f.objectives.is_empty()
        && f.required.is_disjoint(&f.objectives)
        && f.required
            .iter()
            .chain(&f.objectives)
            .chain(&f.permitted_actions)
            .all(|s| valid(s))
        && !f.limits.is_empty()
        && f.limits.keys().all(|s| valid(s))
        && !f.data_scope.is_empty()
        && f.data_scope.iter().all(|r| r.in_workspace(scope))
        && !f.allowed_edits.is_empty()
        && f.allowed_edits
            .iter()
            .all(|e| e.option().in_workspace(scope))
        && !f.samples.is_empty()
        && f.samples.iter().all(|(k, s)| {
            valid(k)
                && valid(&s.family)
                && f.data_scope.contains(&s.input)
                && !s.allowed_evidence.is_empty()
                && s.allowed_evidence.is_subset(&f.data_scope)
        })
}

pub(crate) fn independent_samples(frozen: &FrozenContract) -> bool {
    let mut families = BTreeSet::new();
    let mut inputs = BTreeSet::new();
    for sample in frozen.samples.values() {
        // Different revisions of the same input document are not independent holdouts.
        if !families.insert(&sample.family)
            || !inputs.insert((&sample.input.workspace, &sample.input.id))
        {
            return false;
        }
    }
    true
}

/// Rebuild a correction/holdout/history result under an identical governance contract.
/// The trusted host provides the current set of visible, valid and non-revoked data and governance references.
/// No calls to clocks, inference, storage, networks or policy activation.
pub fn preview(
    frozen: &FrozenContract,
    observed_context: &FrozenContract,
    change: &BoundedEdit,
    current_refs: &BTreeSet<Ref>,
    observations: &[RunObservation],
) -> Preview {
    use State::{InsufficientEvidence as Gap, Rejected};
    if !valid_context(frozen) {
        return stop(Gap, Reason::InvalidFreeze);
    }
    if frozen != observed_context {
        return stop(Rejected, Reason::ContractDrift);
    }
    if !frozen.allowed_edits.contains(change) {
        return stop(Rejected, Reason::EditNotAllowed);
    }
    if !frozen.data_scope.is_subset(current_refs)
        || ![
            &frozen.goal,
            &frozen.grant,
            &frozen.budget_revision,
            &frozen.dataset,
            change.option(),
        ]
        .into_iter()
        .chain(frozen.parent_goal.iter())
        .all(|r| current_refs.contains(r))
    {
        return stop(Gap, Reason::EvidenceUnavailable);
    }
    if !independent_samples(frozen) {
        return stop(Rejected, Reason::NonIndependentSamples);
    }
    if !frozen
        .samples
        .values()
        .any(|s| s.partition == Partition::History)
    {
        return stop(Gap, Reason::MissingHistory);
    }
    let mut items = BTreeMap::new();
    for item in observations {
        let Some(s) = frozen.samples.get(&item.case_id) else {
            return stop(Rejected, Reason::UnknownOrDuplicateCase);
        };
        if items.contains_key(&item.case_id) {
            return stop(Rejected, Reason::UnknownOrDuplicateCase);
        }
        if s.input != item.input {
            return stop(Rejected, Reason::InputMismatch);
        }
        for evidence in [&item.before_evidence, &item.after_evidence] {
            if evidence.is_empty() {
                return stop(Gap, Reason::EvidenceUnavailable);
            }
            if !evidence.is_subset(&s.allowed_evidence) {
                return stop(Rejected, Reason::EvidenceOutOfScope);
            }
        }
        items.insert(
            item.case_id.clone(),
            ReplayCase {
                id: item.case_id.clone(),
                partition: s.partition,
                before: item.before.clone(),
                after: item.after.clone(),
            },
        );
    }
    if items.len() != frozen.samples.len() {
        return stop(Gap, Reason::MissingObservation);
    }
    let required: Vec<_> = frozen.required.iter().map(String::as_str).collect();
    let objectives: Vec<_> = frozen.objectives.iter().map(String::as_str).collect();
    let comparison = compare_replays(&required, &objectives, items.into_values().collect());
    let (state, reason) = if comparison.reviewable() {
        (State::EligibleForHumanReviewOnly, None)
    } else {
        (Rejected, Some(Reason::ReplayFailed))
    };
    Preview {
        state,
        reason,
        comparison: Some(comparison),
    }
}
