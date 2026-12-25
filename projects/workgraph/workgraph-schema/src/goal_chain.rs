//! Read-only review of an explicitly defined, versioned G0–G5 goal chain.
//!
//! **Trust boundary:** only the application's authenticated server may implement
//! [`GoalChainHost`]. It resolves actual current records and the *latest* direct
//! owner L2 goal-review event from its independent authority store. Wire goals
//! are declarations, never authority. The host-only types are deliberately not
//! deserializable; this crate does not authenticate users, verify signatures,
//! consume consent tickets or grant actions. G0–G2 require an actual owner
//! definition; G3–G5 can be owner-confirmed agent proposals. A malicious host or a rollback of
//! both the records and their independent trust anchor is outside this kernel.
use crate::entity::{validate_entity_id, EntityKind, EntityRef};
use crate::provenance::ScopedReference;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const MAX_CHAIN_LENGTH: usize = 6;
const MAX_TEXT_BYTES: usize = 4096;
const MAX_ITEMS: usize = 256;

/// Goal identity is not an existing Project, Task, URI or credential.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoalKey {
    pub scope: String,
    pub id: String,
    pub revision: u64,
}
impl GoalKey {
    pub fn valid(&self) -> bool {
        valid_scope(&self.scope) && validate_entity_id(&self.id).is_ok() && self.revision > 0
    }
}

/// Goal level, independently of Cordon's L0–L3 action risk classifications.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoalLevel {
    G0,
    G1,
    G2,
    G3,
    G4,
    G5,
}
impl GoalLevel {
    fn parent(self) -> Option<Self> {
        match self {
            Self::G0 => None,
            Self::G1 => Some(Self::G0),
            Self::G2 => Some(Self::G1),
            Self::G3 => Some(Self::G2),
            Self::G4 => Some(Self::G3),
            Self::G5 => Some(Self::G4),
        }
    }
}

/// Closed offline review vocabulary. No arbitrary tool names, money, network,
/// external mutation, execution dispatch, or escalation can be modeled here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoalEffect {
    InternalRead,
    OfflineDraft,
    DeterministicCheck,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoalCriterion {
    pub id: String,
    pub statement: String,
}

/// Proposed maximum boundaries, not executable grants. An empty effects or
/// data list and zero starts are explicitly restrictive, not wildcards. The
/// start cap is per goal; siblings' caps cannot be added into a parent grant.
/// The optional human-time plan is soft information, not a hard reservation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoalBoundary {
    pub effects: BTreeSet<GoalEffect>,
    pub data_refs: Vec<ScopedReference>,
    pub max_starts: u64,
    pub human_plan_minutes: Option<u64>,
    pub cost_owner: String,
}

/// Untrusted declarative wire type. No actor, approved flag, role, signature,
/// execution token or receipt field exists here. Missing business purpose,
/// beneficiaries, criteria or boundary cannot yield a reviewed chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoalSpec {
    pub key: GoalKey,
    pub level: GoalLevel,
    pub parent: Option<GoalKey>,
    pub purpose: String,
    pub beneficiaries: BTreeSet<String>,
    pub criteria: Vec<GoalCriterion>,
    pub boundary: Option<GoalBoundary>,
}

fn valid_atom(value: &str, max_bytes: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_bytes
        && value.trim() == value
        && !value.chars().any(char::is_control)
}
fn valid_scope(value: &str) -> bool {
    valid_atom(value, 128)
}
fn valid_principal(value: &str) -> bool {
    valid_atom(value, 256) && value != "*"
}

/// An independently authoritative, monotone generation and event sequence.
/// It must not be derived from the goal payload or restored candidate copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoalWatermark {
    pub generation: String,
    pub sequence: u64,
}

/// Host-only request context; `owner` is from the authenticated, direct owner
/// session, never a client argument. `as_of` is a trusted request-fixed clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerGoalHead {
    pub scope: String,
    pub owner: String,
    pub watermark: GoalWatermark,
    pub as_of: DateTime<Utc>,
}
impl OwnerGoalHead {
    fn valid(&self) -> bool {
        valid_scope(&self.scope)
            && valid_principal(&self.owner)
            && valid_atom(&self.watermark.generation, 128)
    }
}

/// Host-observed object metadata in the same coherent current snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observed<T> {
    pub watermark: GoalWatermark,
    pub value: T,
}
/// `Absent` means absent or not visible to this caller in a trusted snapshot;
/// `Unavailable` means the host cannot attest that the lookup is current.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostLookup<T> {
    Found(Observed<T>),
    Absent,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DefinitionOrigin {
    /// Host-verified human definition/adoption event, not a draft claim.
    OwnerDefined {
        principal: String,
    },
    AgentProposal,
    Unknown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoalRecordState {
    Current,
    Withdrawn,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurrentGoal {
    pub spec: GoalSpec,
    pub state: GoalRecordState,
    pub origin: DefinitionOrigin,
    /// Sequence that published this immutable revision in the host journal.
    pub published_sequence: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmationActor {
    AuthenticatedDirectHuman { principal: String },
    Other,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmationChannel {
    /// The host has authenticated, verified and resolved an actually consumed
    /// L2 goal-specific event, never an ordinary round/open receipt or a card.
    GoalReviewL2,
    Other,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalValidity {
    UntilWithdrawn,
    Until(DateTime<Utc>),
    Unknown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoalDecision {
    Approved(ApprovalValidity),
    Rejected,
    Withdrawn,
}

/// Trusted server's resolved latest decision; not a raw receipt, token or
/// signature. The frozen spec and all ancestor keys are those actually bound
/// by the independently verified, consumed event. A reused ID is disallowed.
/// This is not a wire type; a JSON document cannot be deserialized into it.
///
/// ```compile_fail
/// use workgraph_schema::goal_chain::OwnerGoalDecision;
/// let _ = serde_json::from_str::<OwnerGoalDecision>("{}");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerGoalDecision {
    pub event: ScopedReference,
    pub event_sequence: u64,
    pub confirmed_at: DateTime<Utc>,
    pub actor: ConfirmationActor,
    pub channel: ConfirmationChannel,
    pub decision: GoalDecision,
    pub frozen_spec: GoalSpec,
    /// Root to immediate parent, with exact revisions at approval time.
    pub frozen_ancestors: Vec<GoalKey>,
}

/// Trusted host adapter. Implement only behind authentication and object ACLs.
/// In one read transaction (or equivalent consistent snapshot), each lookup
/// must resolve the current object by stable ID, including withdrawals, not
/// merely return the exact historical revision requested by the client.
/// The decision lookup must actually resolve the latest decision for this goal
/// revision; a missing withdrawal log, unverifiable source, non-owner session,
/// unverifiable signature/consumption or unavailable fresh head returns
/// `Unavailable` (or no head), not an archived positive receipt. `head` is
/// called twice: returns the current independently trusted watermark plus the
/// same request-fixed trusted clock or the review is not current.
/// Data lookup is metadata-only and independently enforces object visibility,
/// live current revision and source/derived revocation; no payload is needed.
pub trait GoalChainHost {
    fn head(&self) -> Option<OwnerGoalHead>;
    fn current_goal(&self, head: &OwnerGoalHead, id: &str) -> HostLookup<CurrentGoal>;
    fn latest_decision(&self, head: &OwnerGoalHead, key: &GoalKey)
        -> HostLookup<OwnerGoalDecision>;
    fn current_visible_data(
        &self,
        head: &OwnerGoalHead,
        entity: &EntityRef,
    ) -> HostLookup<ScopedReference>;
}

/// Deliberately bounded diagnostics; no inaccessible key, content, beneficiary,
/// actor ID or hidden counts are returned on failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingReason {
    IncompleteLevels,
    MissingDefinitionFields,
    HumanDefinitionRequired,
    NoOwnerDecision,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockReason {
    InvalidKey,
    CrossScope,
    UnavailableGoal,
    StaleVersion,
    WithdrawnGoal,
    InvalidHierarchy,
    Cycle,
    InvalidDefinition,
    BoundaryExpansion,
    CriteriaConflict,
    UnavailableData,
    InvalidDecision,
    RejectedOrWithdrawnDecision,
    ExpiredDecision,
}

/// Diagnostic display only. No variant can authorize dispatch, reserve
/// resources, confer access or mint a consent ticket. Even a reviewed chain
/// needs separate application/Cordon checks and an execution-specific approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ChainReport {
    /// No explicit goal selected/configured. Never infer one from a project,
    /// inbox expression, previous round, or a synthetic fixture.
    Unmodeled,
    Pending {
        reason: PendingReason,
    },
    Blocked {
        reason: BlockReason,
    },
    CurrentnessUnknown,
    /// Complete, verified *declaration* path, root to leaf; all entries have
    /// been checked for current version, owner review and declared boundaries.
    ReviewedReadOnly {
        path: Vec<GoalSpec>,
    },
}
impl ChainReport {
    /// A chain review cannot return execution authorization, even when valid.
    pub const fn execution_authorization_issued(&self) -> bool {
        false
    }
}

fn blocked(reason: BlockReason) -> ChainReport {
    ChainReport::Blocked { reason }
}
fn pending(reason: PendingReason) -> ChainReport {
    ChainReport::Pending { reason }
}

fn visible_at<T>(
    head: &OwnerGoalHead,
    lookup: HostLookup<T>,
    missing: ChainReport,
) -> Result<T, ChainReport> {
    match lookup {
        HostLookup::Found(record) if record.watermark == head.watermark => Ok(record.value),
        HostLookup::Absent => Err(missing),
        HostLookup::Unavailable | HostLookup::Found(_) => Err(ChainReport::CurrentnessUnknown),
    }
}

fn validate_definition(spec: &GoalSpec, head: &OwnerGoalHead) -> Result<(), ChainReport> {
    if spec.purpose.is_empty()
        || spec.beneficiaries.is_empty()
        || spec.criteria.is_empty()
        || spec.boundary.is_none()
    {
        return Err(pending(PendingReason::MissingDefinitionFields));
    }
    if !valid_atom(&spec.purpose, MAX_TEXT_BYTES)
        || spec.beneficiaries.len() > MAX_ITEMS
        || spec.beneficiaries.iter().any(|id| !valid_principal(id))
        || spec.criteria.len() > MAX_ITEMS
    {
        return Err(blocked(BlockReason::InvalidDefinition));
    }
    let mut criterion_ids = BTreeSet::new();
    if spec.criteria.iter().any(|criterion| {
        validate_entity_id(&criterion.id).is_err()
            || !valid_atom(&criterion.statement, MAX_TEXT_BYTES)
            || !criterion_ids.insert(&criterion.id)
    }) {
        return Err(blocked(BlockReason::InvalidDefinition));
    }
    let boundary = spec
        .boundary
        .as_ref()
        .ok_or_else(|| pending(PendingReason::MissingDefinitionFields))?;
    if boundary.cost_owner != head.owner || boundary.data_refs.len() > MAX_ITEMS {
        return Err(blocked(BlockReason::InvalidDefinition));
    }
    let mut data_ids = BTreeSet::new();
    for reference in &boundary.data_refs {
        if reference.scope != spec.key.scope {
            return Err(blocked(BlockReason::CrossScope));
        }
        if !reference.valid() || reference.deleted || !data_ids.insert(&reference.entity) {
            return Err(blocked(BlockReason::InvalidDefinition));
        }
    }
    Ok(())
}

fn contained(child: &GoalSpec, parent: &GoalSpec) -> bool {
    let (Some(child_boundary), Some(parent_boundary)) = (&child.boundary, &parent.boundary) else {
        return false;
    };
    child.beneficiaries.is_subset(&parent.beneficiaries)
        && child_boundary.cost_owner == parent_boundary.cost_owner
        && child_boundary.effects.is_subset(&parent_boundary.effects)
        && child_boundary.max_starts <= parent_boundary.max_starts
        && child_boundary
            .data_refs
            .iter()
            .all(|reference| parent_boundary.data_refs.contains(reference))
}

fn inspect_inner(
    leaf: &GoalKey,
    head: &OwnerGoalHead,
    host: &impl GoalChainHost,
) -> Result<Vec<GoalSpec>, ChainReport> {
    let mut path = Vec::with_capacity(MAX_CHAIN_LENGTH);
    let mut seen_ids = BTreeSet::new();
    let mut key = leaf.clone();
    let mut expected = GoalLevel::G5;
    loop {
        if !key.valid() {
            return Err(blocked(BlockReason::InvalidKey));
        }
        if key.scope != head.scope {
            return Err(blocked(BlockReason::CrossScope));
        }
        if !seen_ids.insert(key.id.clone()) || path.len() >= MAX_CHAIN_LENGTH {
            return Err(blocked(BlockReason::Cycle));
        }
        let record = visible_at(
            head,
            host.current_goal(head, &key.id),
            blocked(BlockReason::UnavailableGoal),
        )?;
        if record.spec.key.scope != head.scope || record.spec.key.id != key.id {
            return Err(blocked(BlockReason::UnavailableGoal));
        }
        if record.spec.key.revision != key.revision {
            return Err(blocked(BlockReason::StaleVersion));
        }
        if record.state == GoalRecordState::Withdrawn {
            return Err(blocked(BlockReason::WithdrawnGoal));
        }
        if record.published_sequence == 0 || record.published_sequence > head.watermark.sequence {
            return Err(ChainReport::CurrentnessUnknown);
        }
        if record.spec.level != expected {
            return Err(if path.is_empty() {
                pending(PendingReason::IncompleteLevels)
            } else {
                blocked(BlockReason::InvalidHierarchy)
            });
        }
        if matches!(
            record.spec.level,
            GoalLevel::G0 | GoalLevel::G1 | GoalLevel::G2
        ) && record.origin
            != (DefinitionOrigin::OwnerDefined {
                principal: head.owner.clone(),
            })
        {
            return Err(pending(PendingReason::HumanDefinitionRequired));
        }
        if let DefinitionOrigin::OwnerDefined { principal } = &record.origin {
            if principal != &head.owner {
                return Err(blocked(BlockReason::InvalidDefinition));
            }
        }
        if record.origin == DefinitionOrigin::Unknown {
            return Err(pending(PendingReason::MissingDefinitionFields));
        }
        validate_definition(&record.spec, head)?;
        let parent = record.spec.parent.clone();
        let predecessor = expected.parent();
        path.push(record);
        if let Some(ref p) = parent {
            if p.scope != head.scope {
                return Err(blocked(BlockReason::CrossScope));
            }
            if seen_ids.contains(&p.id) {
                return Err(blocked(BlockReason::Cycle));
            }
        }
        match (predecessor, parent) {
            (None, None) => break,
            (Some(level), Some(parent_key)) => {
                expected = level;
                key = parent_key;
            }
            _ => return Err(blocked(BlockReason::InvalidHierarchy)),
        }
    }
    if path.len() != MAX_CHAIN_LENGTH {
        return Err(pending(PendingReason::IncompleteLevels));
    }
    path.reverse();
    for pair in path.windows(2) {
        let [parent, child] = pair else {
            return Err(blocked(BlockReason::InvalidHierarchy));
        };
        if !contained(&child.spec, &parent.spec) {
            return Err(blocked(BlockReason::BoundaryExpansion));
        }
    }
    // Criteria are inherited along the path. A repeated criterion ID cannot
    // change its statement; additional criteria may be defined separately.
    let mut criteria = BTreeMap::new();
    for record in &path {
        for criterion in &record.spec.criteria {
            if criteria
                .insert(&criterion.id, &criterion.statement)
                .is_some_and(|prior| prior != &criterion.statement)
            {
                return Err(blocked(BlockReason::CriteriaConflict));
            }
        }
    }
    let mut ancestors = Vec::with_capacity(MAX_CHAIN_LENGTH);
    let mut event_ids = BTreeSet::new();
    let mut previous_event_sequence = 0;
    for record in &path {
        let decision = visible_at(
            head,
            host.latest_decision(head, &record.spec.key),
            pending(PendingReason::NoOwnerDecision),
        )?;
        if !decision.event.valid()
            || decision.event.deleted
            || decision.event.scope != head.scope
            || decision.event.entity.kind != EntityKind::Approval
            || !event_ids.insert(decision.event.entity.clone())
            || decision.event_sequence < record.published_sequence
            || decision.event_sequence <= previous_event_sequence
            || decision.event_sequence > head.watermark.sequence
            || decision.confirmed_at > head.as_of
            || decision.channel != ConfirmationChannel::GoalReviewL2
            || decision.actor
                != (ConfirmationActor::AuthenticatedDirectHuman {
                    principal: head.owner.clone(),
                })
            || decision.frozen_spec != record.spec
            || decision.frozen_ancestors != ancestors
        {
            return Err(blocked(BlockReason::InvalidDecision));
        }
        match decision.decision {
            GoalDecision::Rejected | GoalDecision::Withdrawn => {
                return Err(blocked(BlockReason::RejectedOrWithdrawnDecision));
            }
            GoalDecision::Approved(ApprovalValidity::Unknown) => {
                return Err(ChainReport::CurrentnessUnknown);
            }
            GoalDecision::Approved(ApprovalValidity::Until(expiry))
                if expiry <= head.as_of || expiry <= decision.confirmed_at =>
            {
                return Err(blocked(BlockReason::ExpiredDecision));
            }
            GoalDecision::Approved(_) => {}
        }
        previous_event_sequence = decision.event_sequence;
        ancestors.push(record.spec.key.clone());
    }
    // The root has the superset of the exact data refs of all descendants. Only
    // after structural and owner review checks resolve current metadata/ACLs;
    // no application content is ever requested or returned by this kernel.
    let root = path
        .first()
        .and_then(|record| record.spec.boundary.as_ref())
        .ok_or_else(|| pending(PendingReason::MissingDefinitionFields))?;
    for reference in &root.data_refs {
        let actual = visible_at(
            head,
            host.current_visible_data(head, &reference.entity),
            blocked(BlockReason::UnavailableData),
        )?;
        if !actual.valid() || actual.deleted || actual != *reference {
            return Err(blocked(BlockReason::UnavailableData));
        }
    }
    Ok(path.into_iter().map(|record| record.spec).collect())
}

/// Review a complete G0–G5 declaration, without issuing execution authority.
/// Failure results contain no goal/receipt content. A trusted current head is
/// rechecked before releasing any result; a changed snapshot fails closed.
pub fn inspect_chain(leaf: Option<&GoalKey>, host: &impl GoalChainHost) -> ChainReport {
    let Some(leaf) = leaf else {
        return ChainReport::Unmodeled;
    };
    let Some(head) = host.head().filter(OwnerGoalHead::valid) else {
        return ChainReport::CurrentnessUnknown;
    };
    let report = match inspect_inner(leaf, &head, host) {
        Ok(path) => ChainReport::ReviewedReadOnly { path },
        Err(report) => report,
    };
    if host.head().as_ref() != Some(&head) {
        ChainReport::CurrentnessUnknown
    } else {
        report
    }
}
