//! Entirely synthetic, isolated fixtures. `FixtureHost` is a test double for
//! an independently authenticated host; it is not a production L2 verifier.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use chrono::{DateTime, Duration, Utc};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use workgraph_schema::goal_chain::*;
use workgraph_schema::provenance::ScopedReference;
use workgraph_schema::{EntityKind, EntityRef};

const SCOPE: &str = "synthetic-space";
const OWNER: &str = "synthetic-owner";
const LEVELS: [GoalLevel; 6] = [
    GoalLevel::G0,
    GoalLevel::G1,
    GoalLevel::G2,
    GoalLevel::G3,
    GoalLevel::G4,
    GoalLevel::G5,
];

fn key(index: usize) -> GoalKey {
    GoalKey {
        scope: SCOPE.into(),
        id: format!("synthetic-g{index}"),
        revision: 1,
    }
}
fn reference(kind: EntityKind, id: &str, revision: u64) -> ScopedReference {
    ScopedReference {
        entity: EntityRef::new(kind, id).unwrap(),
        scope: SCOPE.into(),
        revision,
        deleted: false,
    }
}
fn synthetic_data_a() -> ScopedReference {
    reference(EntityKind::Note, "synthetic-note-a", 3)
}
fn synthetic_data_b() -> ScopedReference {
    reference(EntityKind::Document, "synthetic-document-b", 8)
}
fn all_effects() -> BTreeSet<GoalEffect> {
    BTreeSet::from([
        GoalEffect::InternalRead,
        GoalEffect::OfflineDraft,
        GoalEffect::DeterministicCheck,
    ])
}
fn fixture_time() -> DateTime<Utc> {
    DateTime::from_timestamp(1_700_000_000, 0).unwrap()
}
fn observed<T>(head: &OwnerGoalHead, value: T) -> HostLookup<T> {
    HostLookup::Found(Observed {
        watermark: head.watermark.clone(),
        value,
    })
}
fn found_mut<T>(lookup: &mut HostLookup<T>) -> &mut T {
    match lookup {
        HostLookup::Found(observed) => &mut observed.value,
        _ => panic!("fixture lookup unexpectedly absent"),
    }
}

struct FixtureHost {
    head: Option<OwnerGoalHead>,
    second_head: Option<Option<OwnerGoalHead>>,
    goals: BTreeMap<String, HostLookup<CurrentGoal>>,
    decisions: BTreeMap<GoalKey, HostLookup<OwnerGoalDecision>>,
    data: BTreeMap<EntityRef, HostLookup<ScopedReference>>,
    head_calls: Cell<usize>,
    goal_calls: Cell<usize>,
    decision_calls: Cell<usize>,
    data_calls: Cell<usize>,
}
impl FixtureHost {
    fn new() -> Self {
        let head = OwnerGoalHead {
            scope: SCOPE.into(),
            owner: OWNER.into(),
            watermark: GoalWatermark {
                generation: "synthetic-generation".into(),
                sequence: 100,
            },
            as_of: fixture_time(),
        };
        let mut goals = BTreeMap::new();
        let mut decisions = BTreeMap::new();
        let mut ancestor_keys = Vec::new();
        for (index, level) in LEVELS.iter().copied().enumerate() {
            let current_key = key(index);
            let spec = GoalSpec {
                key: current_key.clone(),
                level,
                parent: ancestor_keys.last().cloned(),
                purpose: format!("Synthetic purpose at level {index}"),
                beneficiaries: if index == 0 {
                    BTreeSet::from(["synthetic-beneficiary".into(), "synthetic-owner".into()])
                } else {
                    BTreeSet::from(["synthetic-owner".into()])
                },
                criteria: vec![GoalCriterion {
                    id: format!("criterion-{index}"),
                    statement: format!("Synthetic criterion for level {index}"),
                }],
                boundary: Some(GoalBoundary {
                    effects: if index == 0 {
                        all_effects()
                    } else {
                        BTreeSet::from([GoalEffect::InternalRead, GoalEffect::OfflineDraft])
                    },
                    data_refs: if index == 0 {
                        vec![synthetic_data_a(), synthetic_data_b()]
                    } else {
                        vec![synthetic_data_a()]
                    },
                    max_starts: (6 - index) as u64,
                    human_plan_minutes: None,
                    cost_owner: OWNER.into(),
                }),
            };
            goals.insert(
                current_key.id.clone(),
                observed(
                    &head,
                    CurrentGoal {
                        spec: spec.clone(),
                        state: GoalRecordState::Current,
                        origin: if index < 3 {
                            DefinitionOrigin::OwnerDefined {
                                principal: OWNER.into(),
                            }
                        } else {
                            DefinitionOrigin::AgentProposal
                        },
                        published_sequence: (index * 2 + 1) as u64,
                    },
                ),
            );
            decisions.insert(
                current_key.clone(),
                observed(
                    &head,
                    OwnerGoalDecision {
                        event: reference(
                            EntityKind::Approval,
                            &format!("synthetic-owner-review-{index}"),
                            1,
                        ),
                        event_sequence: (index * 2 + 2) as u64,
                        confirmed_at: fixture_time() - Duration::seconds(30 - index as i64),
                        actor: ConfirmationActor::AuthenticatedDirectHuman {
                            principal: OWNER.into(),
                        },
                        channel: ConfirmationChannel::GoalReviewL2,
                        decision: GoalDecision::Approved(ApprovalValidity::UntilWithdrawn),
                        frozen_spec: spec,
                        frozen_ancestors: ancestor_keys.clone(),
                    },
                ),
            );
            ancestor_keys.push(current_key);
        }
        let data = [synthetic_data_a(), synthetic_data_b()]
            .into_iter()
            .map(|reference| (reference.entity.clone(), observed(&head, reference)))
            .collect();
        Self {
            head: Some(head),
            second_head: None,
            goals,
            decisions,
            data,
            head_calls: Cell::new(0),
            goal_calls: Cell::new(0),
            decision_calls: Cell::new(0),
            data_calls: Cell::new(0),
        }
    }
    fn goal(&mut self, index: usize) -> &mut CurrentGoal {
        found_mut(self.goals.get_mut(&key(index).id).unwrap())
    }
    fn boundary(&mut self, index: usize) -> &mut GoalBoundary {
        self.goal(index).spec.boundary.as_mut().unwrap()
    }
    fn decision(&mut self, index: usize) -> &mut OwnerGoalDecision {
        found_mut(self.decisions.get_mut(&key(index)).unwrap())
    }
    fn refreeze(&mut self, index: usize) {
        // For structural limit tests only: a distinct synthetic owner event
        // is presumed verified as fixture setup, not simulated production L2.
        self.decision(index).frozen_spec = self.goal(index).spec.clone();
    }
    fn check(&self) -> ChainReport {
        let report = inspect_chain(Some(&key(5)), self);
        assert!(!report.execution_authorization_issued());
        report
    }
    fn assert_blocked(&self, expected: BlockReason) {
        assert_eq!(self.check(), ChainReport::Blocked { reason: expected });
    }
    fn assert_pending(&self, expected: PendingReason) {
        assert_eq!(self.check(), ChainReport::Pending { reason: expected });
    }
}
impl GoalChainHost for FixtureHost {
    fn head(&self) -> Option<OwnerGoalHead> {
        let call = self.head_calls.get();
        self.head_calls.set(call + 1);
        if call > 0 {
            if let Some(second) = &self.second_head {
                return second.clone();
            }
        }
        self.head.clone()
    }
    fn current_goal(&self, head: &OwnerGoalHead, id: &str) -> HostLookup<CurrentGoal> {
        assert_eq!(Some(head), self.head.as_ref());
        self.goal_calls.set(self.goal_calls.get() + 1);
        self.goals.get(id).cloned().unwrap_or(HostLookup::Absent)
    }
    fn latest_decision(
        &self,
        head: &OwnerGoalHead,
        requested: &GoalKey,
    ) -> HostLookup<OwnerGoalDecision> {
        assert_eq!(Some(head), self.head.as_ref());
        self.decision_calls.set(self.decision_calls.get() + 1);
        self.decisions
            .get(requested)
            .cloned()
            .unwrap_or(HostLookup::Absent)
    }
    fn current_visible_data(
        &self,
        head: &OwnerGoalHead,
        entity: &EntityRef,
    ) -> HostLookup<ScopedReference> {
        assert_eq!(Some(head), self.head.as_ref());
        self.data_calls.set(self.data_calls.get() + 1);
        self.data.get(entity).cloned().unwrap_or(HostLookup::Absent)
    }
}

#[test]
fn complete_synthetic_chain_is_reviewed_read_only_and_root_ordered() {
    let host = FixtureHost::new();
    let report = host.check();
    let ChainReport::ReviewedReadOnly { path } = &report else {
        panic!("unexpected {report:?}");
    };
    assert_eq!(path.len(), 6);
    assert_eq!(path.iter().map(|s| s.level).collect::<Vec<_>>(), LEVELS);
    for (index, spec) in path.iter().enumerate() {
        assert_eq!(spec.key, key(index));
        assert_eq!(spec.parent, index.checked_sub(1).map(key));
    }
    assert_eq!(host.head_calls.get(), 2);
    assert_eq!(host.goal_calls.get(), 6);
    assert_eq!(host.decision_calls.get(), 6);
    assert_eq!(host.data_calls.get(), 2);
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["status"], "reviewed_read_only");
    assert!(!json.to_string().contains("synthetic-owner-review"));
    assert!(!json.to_string().contains("execution_token"));
}

#[test]
fn unmodeled_partial_missing_fields_and_absent_owner_review_are_not_defined() {
    let host = FixtureHost::new();
    assert_eq!(inspect_chain(None, &host), ChainReport::Unmodeled);
    assert_eq!(host.head_calls.get(), 0);
    assert_eq!(
        inspect_chain(Some(&key(3)), &host),
        ChainReport::Pending {
            reason: PendingReason::IncompleteLevels
        }
    );
    for index in 0..6 {
        let mut host = FixtureHost::new();
        host.decisions.remove(&key(index));
        host.assert_pending(PendingReason::NoOwnerDecision);
        assert_eq!(host.data_calls.get(), 0);
    }
    for missing in 0..4 {
        let mut host = FixtureHost::new();
        let spec = &mut host.goal(0).spec;
        match missing {
            0 => spec.purpose.clear(),
            1 => spec.beneficiaries.clear(),
            2 => spec.criteria.clear(),
            3 => spec.boundary = None,
            _ => unreachable!(),
        }
        host.assert_pending(PendingReason::MissingDefinitionFields);
        assert_eq!(host.decision_calls.get(), 0);
        assert_eq!(host.data_calls.get(), 0);
    }
}

#[test]
fn hierarchy_checks_orphan_level_skip_cycle_scope_and_malformed_keys() {
    let mut host = FixtureHost::new();
    host.goals.remove(&key(2).id);
    host.assert_blocked(BlockReason::UnavailableGoal);
    let mut host = FixtureHost::new();
    host.goal(3).spec.parent = None;
    host.assert_blocked(BlockReason::InvalidHierarchy);
    let mut host = FixtureHost::new();
    host.goal(4).spec.parent = Some(key(2));
    host.assert_blocked(BlockReason::InvalidHierarchy);
    let mut host = FixtureHost::new();
    host.goal(4).spec.parent = Some(key(5));
    host.assert_blocked(BlockReason::Cycle);
    let mut host = FixtureHost::new();
    host.goal(0).spec.parent = Some(key(0));
    host.assert_blocked(BlockReason::Cycle);
    let mut host = FixtureHost::new();
    host.goal(0).spec.parent = Some(GoalKey {
        id: "synthetic-other-root".into(),
        ..key(0)
    });
    host.assert_blocked(BlockReason::InvalidHierarchy);
    let mut host = FixtureHost::new();
    host.goal(5).spec.parent = Some(GoalKey {
        scope: "different-space".into(),
        ..key(4)
    });
    host.assert_blocked(BlockReason::CrossScope);
    // No foreign lookup and no decision/data access.
    assert_eq!(host.goal_calls.get(), 1);
    assert_eq!(host.decision_calls.get(), 0);
    assert_eq!(host.data_calls.get(), 0);
    for bad_key in [
        GoalKey {
            revision: 0,
            ..key(5)
        },
        GoalKey {
            id: "../hidden".into(),
            ..key(5)
        },
    ] {
        let host = FixtureHost::new();
        assert_eq!(
            inspect_chain(Some(&bad_key), &host),
            ChainReport::Blocked {
                reason: BlockReason::InvalidKey
            }
        );
        assert_eq!(host.goal_calls.get(), 0);
    }
    let host = FixtureHost::new();
    assert_eq!(
        inspect_chain(
            Some(&GoalKey {
                scope: "foreign-space".into(),
                ..key(5)
            }),
            &host
        ),
        ChainReport::Blocked {
            reason: BlockReason::CrossScope
        }
    );
    assert_eq!(host.goal_calls.get(), 0);
}

#[test]
fn current_parent_revision_withdrawal_and_stale_frozen_ancestors_fail_closed() {
    for index in 0..5 {
        let mut host = FixtureHost::new();
        host.goal(index).spec.key.revision = 2;
        host.assert_blocked(BlockReason::StaleVersion);
        assert_eq!(host.data_calls.get(), 0);
        let mut host = FixtureHost::new();
        host.goal(index).state = GoalRecordState::Withdrawn;
        host.assert_blocked(BlockReason::WithdrawnGoal);
        let mut host = FixtureHost::new();
        host.decision(index).decision = GoalDecision::Withdrawn;
        host.assert_blocked(BlockReason::RejectedOrWithdrawnDecision);
    }
    let mut host = FixtureHost::new();
    host.decision(5).frozen_ancestors[0].revision = 2;
    host.assert_blocked(BlockReason::InvalidDecision);
    let mut host = FixtureHost::new();
    host.decision(5).frozen_ancestors.swap(0, 1);
    host.assert_blocked(BlockReason::InvalidDecision);
    let mut host = FixtureHost::new();
    host.decision(5).frozen_ancestors.pop();
    host.assert_blocked(BlockReason::InvalidDecision);
    let mut host = FixtureHost::new();
    host.decision(5).frozen_spec.key.revision = 0;
    host.assert_blocked(BlockReason::InvalidDecision);
}

#[test]
fn owner_identity_human_definition_and_genuine_goal_l2_source_are_required() {
    for index in 0..3 {
        let mut host = FixtureHost::new();
        host.goal(index).origin = DefinitionOrigin::AgentProposal;
        host.assert_pending(PendingReason::HumanDefinitionRequired);
        let mut host = FixtureHost::new();
        host.goal(index).origin = DefinitionOrigin::OwnerDefined {
            principal: "synthetic-impostor".into(),
        };
        host.assert_pending(PendingReason::HumanDefinitionRequired);
    }
    for bad in 0..6 {
        let mut host = FixtureHost::new();
        let decision = host.decision(4);
        match bad {
            0 => decision.actor = ConfirmationActor::Other,
            1 => {
                decision.actor = ConfirmationActor::AuthenticatedDirectHuman {
                    principal: "synthetic-impostor".into(),
                }
            }
            2 => decision.channel = ConfirmationChannel::Other,
            3 => decision.event.scope = "different-space".into(),
            4 => decision.event.entity.kind = EntityKind::Note,
            5 => decision.event.deleted = true,
            _ => unreachable!(),
        }
        host.assert_blocked(BlockReason::InvalidDecision);
        assert_eq!(host.data_calls.get(), 0);
    }
    let mut host = FixtureHost::new();
    host.goal(3).origin = DefinitionOrigin::Unknown;
    host.assert_pending(PendingReason::MissingDefinitionFields);
    let mut host = FixtureHost::new();
    host.decision(3).decision = GoalDecision::Rejected;
    host.assert_blocked(BlockReason::RejectedOrWithdrawnDecision);
}

#[test]
fn changes_to_exact_frozen_terms_and_old_replayed_receipts_are_invalid() {
    for change in 0..6 {
        let mut host = FixtureHost::new();
        let spec = &mut host.goal(5).spec;
        match change {
            0 => spec.purpose.push_str(" changed"),
            1 => spec.criteria[0].statement.push_str(" changed"),
            2 => spec.boundary.as_mut().unwrap().max_starts = 0,
            3 => spec.boundary.as_mut().unwrap().effects.clear(),
            4 => spec.boundary.as_mut().unwrap().human_plan_minutes = Some(4),
            5 => spec.boundary.as_mut().unwrap().data_refs.clear(),
            _ => unreachable!(),
        }
        host.assert_blocked(BlockReason::InvalidDecision);
        assert_eq!(host.data_calls.get(), 0);
    }
    let mut host = FixtureHost::new();
    host.goal(0)
        .spec
        .beneficiaries
        .remove("synthetic-beneficiary");
    host.assert_blocked(BlockReason::InvalidDecision);
    // Parent is verified more recently than its child. The old child review
    // cannot be reused, even if the parent still has the same version/content.
    let mut host = FixtureHost::new();
    host.decision(0).event_sequence = 70;
    host.assert_blocked(BlockReason::InvalidDecision);
    let mut host = FixtureHost::new();
    host.goal(5).published_sequence = 50;
    host.assert_blocked(BlockReason::InvalidDecision);
    let mut host = FixtureHost::new();
    host.decision(5).event = host.decision(4).event.clone();
    host.assert_blocked(BlockReason::InvalidDecision);
    let mut host = FixtureHost::new();
    host.decision(5).event_sequence = 101;
    host.assert_blocked(BlockReason::InvalidDecision);
    let mut host = FixtureHost::new();
    host.decision(5).confirmed_at = fixture_time() + Duration::seconds(1);
    host.assert_blocked(BlockReason::InvalidDecision);
    for expiry in [fixture_time() - Duration::seconds(1), fixture_time()] {
        let mut host = FixtureHost::new();
        host.decision(3).decision = GoalDecision::Approved(ApprovalValidity::Until(expiry));
        host.assert_blocked(BlockReason::ExpiredDecision);
    }
    let mut host = FixtureHost::new();
    host.decision(3).decision = GoalDecision::Approved(ApprovalValidity::Unknown);
    assert_eq!(host.check(), ChainReport::CurrentnessUnknown);
}

#[test]
fn child_scope_effect_start_cap_beneficiaries_and_cost_owner_cannot_expand() {
    for expansion in 0..4 {
        let mut host = FixtureHost::new();
        match expansion {
            0 => host.boundary(5).max_starts = 3, // G4 cap is 2.
            1 => {
                host.boundary(5)
                    .effects
                    .insert(GoalEffect::DeterministicCheck);
            }
            2 => host.boundary(5).data_refs.push(synthetic_data_b()),
            3 => {
                host.goal(5)
                    .spec
                    .beneficiaries
                    .insert("synthetic-beneficiary".into());
            }
            _ => unreachable!(),
        }
        // Even a matching synthetic receipt cannot expand the parent boundary.
        host.refreeze(5);
        host.assert_blocked(BlockReason::BoundaryExpansion);
        assert_eq!(host.decision_calls.get(), 0);
    }
    let mut host = FixtureHost::new();
    host.boundary(5).cost_owner = "other-payer".into();
    host.refreeze(5);
    host.assert_blocked(BlockReason::InvalidDefinition);
    let mut host = FixtureHost::new();
    host.boundary(5).data_refs[0].scope = "different-space".into();
    host.refreeze(5);
    host.assert_blocked(BlockReason::CrossScope);
    let mut host = FixtureHost::new();
    host.boundary(5).data_refs[0].revision += 1;
    host.refreeze(5);
    host.assert_blocked(BlockReason::BoundaryExpansion);
    let mut host = FixtureHost::new();
    host.boundary(5).data_refs.push(synthetic_data_a());
    host.assert_blocked(BlockReason::InvalidDefinition);
    let mut host = FixtureHost::new();
    host.boundary(5).max_starts = 0;
    host.boundary(5).effects.clear();
    host.boundary(5).data_refs.clear();
    host.refreeze(5);
    assert!(matches!(host.check(), ChainReport::ReviewedReadOnly { .. }));
}

#[test]
fn criteria_are_inherited_and_cannot_redefine_the_same_criterion_id() {
    let mut host = FixtureHost::new();
    let inherited = host.goal(0).spec.criteria[0].clone();
    host.goal(5).spec.criteria.push(inherited.clone());
    host.refreeze(5);
    assert!(matches!(host.check(), ChainReport::ReviewedReadOnly { .. }));
    host.goal(5).spec.criteria[1].statement.push_str(" weaker");
    host.refreeze(5);
    host.assert_blocked(BlockReason::CriteriaConflict);
    let mut host = FixtureHost::new();
    let repeated = host.goal(5).spec.criteria[0].clone();
    host.goal(5).spec.criteria.push(repeated);
    host.assert_blocked(BlockReason::InvalidDefinition);
}

#[test]
fn unavailable_or_rolled_back_authority_and_data_fail_closed_without_content() {
    let mut host = FixtureHost::new();
    host.head = None;
    assert_eq!(host.check(), ChainReport::CurrentnessUnknown);
    assert_eq!(host.goal_calls.get(), 0);
    let mut host = FixtureHost::new();
    let mut changed = host.head.clone().unwrap();
    changed.watermark.sequence += 1;
    host.second_head = Some(Some(changed));
    assert_eq!(host.check(), ChainReport::CurrentnessUnknown);
    let mut host = FixtureHost::new();
    host.second_head = Some(None);
    assert_eq!(host.check(), ChainReport::CurrentnessUnknown);
    let mut host = FixtureHost::new();
    if let HostLookup::Found(observed) = host.goals.get_mut(&key(3).id).unwrap() {
        observed.watermark.sequence -= 1;
    }
    assert_eq!(host.check(), ChainReport::CurrentnessUnknown);
    let mut host = FixtureHost::new();
    if let HostLookup::Found(observed) = host.decisions.get_mut(&key(3)).unwrap() {
        observed.watermark.generation = "synthetic-old-generation".into();
    }
    assert_eq!(host.check(), ChainReport::CurrentnessUnknown);
    let mut host = FixtureHost::new();
    host.decisions.insert(key(3), HostLookup::Unavailable);
    assert_eq!(host.check(), ChainReport::CurrentnessUnknown);
    assert_eq!(host.data_calls.get(), 0);
    let mut host = FixtureHost::new();
    host.goals.insert(key(2).id, HostLookup::Unavailable);
    assert_eq!(host.check(), ChainReport::CurrentnessUnknown);
    for change in 0..4 {
        let mut host = FixtureHost::new();
        let data = host.data.get_mut(&synthetic_data_a().entity).unwrap();
        match change {
            0 => *data = HostLookup::Absent,
            1 => found_mut(data).deleted = true,
            2 => found_mut(data).revision += 1,
            3 => found_mut(data).scope = "different-space".into(),
            _ => unreachable!(),
        }
        let report = host.check();
        assert_eq!(
            report,
            ChainReport::Blocked {
                reason: BlockReason::UnavailableData
            }
        );
        let wire = serde_json::to_string(&report).unwrap();
        assert!(!wire.contains("synthetic-note-a"));
        assert!(!wire.contains("Synthetic purpose"));
    }
    let mut host = FixtureHost::new();
    host.data
        .insert(synthetic_data_a().entity, HostLookup::Unavailable);
    assert_eq!(host.check(), ChainReport::CurrentnessUnknown);
}

#[test]
fn wire_draft_cannot_claim_approval_or_add_arbitrary_actions_or_budgets() {
    let mut host = FixtureHost::new();
    let spec = host.goal(5).spec.clone();
    let wire = serde_json::to_value(&spec).unwrap();
    assert_eq!(
        serde_json::from_value::<GoalSpec>(wire.clone()).unwrap(),
        spec
    );
    for (field, value) in [
        ("owner", serde_json::json!(OWNER)),
        ("approved", serde_json::json!(true)),
        ("receipt", serde_json::json!("invented")),
        ("actor", serde_json::json!(OWNER)),
        ("execution_token", serde_json::json!("invented")),
    ] {
        let mut tampered = wire.clone();
        tampered[field] = value;
        assert!(serde_json::from_value::<GoalSpec>(tampered).is_err());
    }
    for effect in ["send", "network", "pay", "shell", "l2_human_consent", "*"] {
        let mut tampered = wire.clone();
        tampered["boundary"]["effects"] = serde_json::json!([effect]);
        assert!(serde_json::from_value::<GoalSpec>(tampered).is_err());
    }
    let mut tampered = wire.clone();
    tampered["boundary"]["max_starts"] = serde_json::json!(-1);
    assert!(serde_json::from_value::<GoalSpec>(tampered).is_err());
    let mut tampered = wire;
    tampered["boundary"]["usd"] = serde_json::json!(123);
    assert!(serde_json::from_value::<GoalSpec>(tampered).is_err());
}

#[test]
fn exhaustive_leaf_limits_are_only_the_parent_subset_even_with_matching_fixture_review() {
    let candidate_effects = [
        GoalEffect::InternalRead,
        GoalEffect::OfflineDraft,
        GoalEffect::DeterministicCheck,
    ];
    let candidate_data = [synthetic_data_a(), synthetic_data_b()];
    let mut checks = 0;
    for effect_mask in 0..8 {
        for data_mask in 0..4 {
            for max_starts in 0..4 {
                let mut host = FixtureHost::new();
                let boundary = host.boundary(5);
                boundary.effects = candidate_effects
                    .iter()
                    .enumerate()
                    .filter_map(|(i, effect)| (effect_mask & (1 << i) != 0).then_some(*effect))
                    .collect();
                boundary.data_refs = candidate_data
                    .iter()
                    .enumerate()
                    .filter_map(|(i, datum)| (data_mask & (1 << i) != 0).then_some(datum.clone()))
                    .collect();
                boundary.max_starts = max_starts;
                host.refreeze(5);
                let expected = effect_mask & 4 == 0 && data_mask & 2 == 0 && max_starts <= 2;
                let report = host.check();
                assert_eq!(
                    matches!(report, ChainReport::ReviewedReadOnly { .. }),
                    expected,
                    "effect={effect_mask}, data={data_mask}, cap={max_starts}"
                );
                if !expected {
                    assert_eq!(
                        report,
                        ChainReport::Blocked {
                            reason: BlockReason::BoundaryExpansion
                        }
                    );
                }
                checks += 1;
            }
        }
    }
    assert_eq!(checks, 128);
}

#[test]
fn new_ancestor_versions_require_fresh_explicit_descendants_and_owner_events() {
    let mut host = FixtureHost::new();
    // Root is changed. Every old descendant pins its original exact parent.
    host.goal(0).spec.key.revision = 2;
    host.goal(0).published_sequence = 50;
    host.goal(0).spec.purpose.push_str(" revised");
    host.assert_blocked(BlockReason::StaleVersion);

    // Construct a new explicit chain with new versions, never retarget the old
    // confirmation or infer that existing descendants still apply.
    let mut ancestor_keys = Vec::new();
    for index in 0..6 {
        let mut record = host.goal(index).clone();
        record.spec.key.revision = 2;
        record.spec.parent = ancestor_keys.last().cloned();
        record.published_sequence = (50 + index * 2) as u64;
        let mut decision = host.decision(index).clone();
        decision.event.entity = EntityRef::new(
            EntityKind::Approval,
            format!("synthetic-new-review-{index}"),
        )
        .unwrap();
        decision.event_sequence = record.published_sequence + 1;
        decision.frozen_spec = record.spec.clone();
        decision.frozen_ancestors = ancestor_keys.clone();
        let head = host.head.as_ref().unwrap();
        host.goals
            .insert(record.spec.key.id.clone(), observed(head, record.clone()));
        host.decisions
            .insert(record.spec.key.clone(), observed(head, decision));
        ancestor_keys.push(record.spec.key);
    }
    host.assert_blocked(BlockReason::StaleVersion);
    let new_leaf = ancestor_keys.last().unwrap();
    let report = inspect_chain(Some(new_leaf), &host);
    assert!(!report.execution_authorization_issued());
    let ChainReport::ReviewedReadOnly { path } = report else {
        panic!("expected newly reviewed declarations")
    };
    assert!(path.iter().all(|spec| spec.key.revision == 2));
}
