//! Synthetic-only acceptance cases: no real identities or user records.
use std::cell::Cell;
use workgraph_schema::{
    provenance::{ScopedReference, Visible},
    revocation_graph::{
        Change, Invalidated, JournalEntry, JournalHead, RestoreError, RevocationGraph, SourceState,
    },
    EntityKind, EntityRef,
};
fn source(id: &str, rev: u64) -> ScopedReference {
    ScopedReference {
        entity: EntityRef {
            kind: EntityKind::Artifact,
            id: id.into(),
        },
        scope: "test-space".into(),
        revision: rev,
        deleted: false,
    }
}
fn reg(r: &ScopedReference, parents: &[&ScopedReference], old: Option<&ScopedReference>) -> Change {
    Change::Register {
        reference: r.clone(),
        derives_from: parents.iter().map(|x| (*x).clone()).collect(),
        replaces: old.cloned(),
    }
}
fn withdraw(r: &ScopedReference, reason: Invalidated) -> Change {
    Change::Invalidate {
        reference: r.clone(),
        reason,
    }
}
fn journal(changes: Vec<Change>) -> (JournalHead, Vec<JournalEntry>) {
    let h = JournalHead {
        scope: "test-space".into(),
        generation: 3,
        sequence: changes.len() as u64,
    };
    let entries = changes
        .into_iter()
        .enumerate()
        .map(|(i, action)| JournalEntry {
            generation: h.generation,
            sequence: (i + 1) as u64,
            action,
        })
        .collect();
    (h, entries)
}
fn replay(changes: Vec<Change>) -> Result<(JournalHead, RevocationGraph), RestoreError> {
    let (h, entries) = journal(changes);
    let g = RevocationGraph::restore(&h, Some(&entries), |e| entries.contains(e))?;
    Ok((h, g))
}
fn state(g: &RevocationGraph, h: &JournalHead, r: &ScopedReference) -> Option<SourceState> {
    g.audit(h, r, |_| true).map(|a| a.state)
}

#[test]
fn independent_sources_remain_live_after_transitive_withdrawal() -> Result<(), RestoreError> {
    let (a, b, c, d) = (
        source("a", 1),
        source("b", 3),
        source("c", 2),
        source("d", 1),
    );
    let mut actions = vec![
        reg(&a, &[], None),
        reg(&b, &[&a], None),
        reg(&c, &[&a, &b], None),
        reg(&d, &[], None),
    ];
    let (before, g) = replay(actions.clone())?;
    assert_eq!(
        g.withdrawal_preview(&before, &a, |_| true),
        Some(vec![a.clone(), b.clone(), c.clone()])
    );
    assert_eq!(
        g.withdrawal_preview(&before, &a, |p| p != &b),
        Some(vec![a.clone()])
    );
    actions.push(withdraw(&a, Invalidated::Withdrawn));
    let (after, g) = replay(actions)?;
    for p in [&a, &b, &c] {
        let seen = Cell::new(false);
        let val = g.resolve_current(
            &after,
            p,
            |_| true,
            |_| {
                seen.set(true);
                Some(Visible {
                    origin: p.clone(),
                    value: "synthetic body",
                })
            },
        );
        assert!(val.is_none());
        assert!(!seen.get());
    }
    assert_eq!(
        state(&g, &after, &a),
        Some(SourceState::Invalidated {
            reason: Invalidated::Withdrawn,
            sequence: 5
        })
    );
    assert_eq!(
        state(&g, &after, &c),
        Some(SourceState::DependencyUnavailable)
    );
    assert_eq!(state(&g, &after, &d), Some(SourceState::Current));
    Ok(())
}

#[test]
fn supersession_is_not_a_revocation_escape_hatch() -> Result<(), RestoreError> {
    let (a1, a2, a3, b, c) = (
        source("a", 1),
        source("a", 2),
        source("a", 6),
        source("b", 1),
        source("c", 1),
    );
    let mut actions = vec![
        reg(&a1, &[], None),
        reg(&b, &[&a1], None),
        reg(&a2, &[], Some(&a1)),
        reg(&a3, &[], Some(&a2)),
        reg(&c, &[&a3], None),
    ];
    let (h, g) = replay(actions.clone())?;
    assert_eq!(state(&g, &h, &b), Some(SourceState::DependencyUnavailable));
    assert_eq!(state(&g, &h, &a1), Some(SourceState::Superseded));
    assert_eq!(state(&g, &h, &a3), Some(SourceState::Current));
    assert_eq!(
        g.withdrawal_preview(&h, &a1, |_| true),
        Some(vec![a3.clone(), c.clone()])
    );
    actions.push(withdraw(&a1, Invalidated::Expired));
    actions.push(withdraw(&a1, Invalidated::Withdrawn));
    let (h, g) = replay(actions)?;
    assert_eq!(
        state(&g, &h, &a1),
        Some(SourceState::Invalidated {
            reason: Invalidated::Expired,
            sequence: 6
        })
    );
    assert_eq!(state(&g, &h, &a3), Some(SourceState::DependencyUnavailable));
    assert_eq!(state(&g, &h, &c), Some(SourceState::DependencyUnavailable));
    assert_eq!(g.withdrawal_preview(&h, &a1, |_| true), Some(vec![]));
    Ok(())
}

#[test]
fn ordinary_lookup_requires_live_exact_visible_version() -> Result<(), RestoreError> {
    let a = source("a", 1);
    let b = source("b", 3);
    let (h, g) = replay(vec![reg(&a, &[], None), reg(&b, &[&a], None)])?;
    let lookup = |r: &ScopedReference| {
        Some(Visible {
            origin: r.clone(),
            value: "synthetic",
        })
    };
    assert!(g
        .resolve_current(&h, &b, |_| true, |_| lookup(&b))
        .is_some());
    for r in [
        source("b", 4),
        source("c", 3),
        ScopedReference {
            scope: "private".into(),
            ..b.clone()
        },
        ScopedReference {
            deleted: true,
            ..b.clone()
        },
    ] {
        assert!(g
            .resolve_current(&h, &b, |_| true, |_| lookup(&r))
            .is_none());
        assert!(g.audit(&h, &r, |_| true).is_none());
    }
    assert!(g
        .resolve_current::<String>(&h, &b, |_| true, |_| None)
        .is_none());
    let called = Cell::new(false);
    assert!(g
        .resolve_current(
            &h,
            &b,
            |p| p != &a,
            |_| {
                called.set(true);
                lookup(&b)
            }
        )
        .is_none());
    assert!(!called.get());
    assert!(g.audit(&h, &b, |p| p != &a).is_none());
    assert!(g.withdrawal_preview(&h, &b, |p| p != &a).is_none());
    Ok(())
}

#[test]
fn stale_snapshot_or_missing_tombstone_cannot_return_old_body() -> Result<(), RestoreError> {
    let a = source("a", 1);
    let b = source("b", 1);
    let (old, entries) = journal(vec![reg(&a, &[], None), reg(&b, &[], None)]);
    let cached = RevocationGraph::restore(&old, Some(&entries), |_| true)?;
    let (live, ledger) = journal(vec![
        reg(&a, &[], None),
        reg(&b, &[], None),
        withdraw(&a, Invalidated::Withdrawn),
    ]);
    assert_eq!(
        RevocationGraph::restore(&live, Some(&entries), |_| true).err(),
        Some(RestoreError::Journal)
    );
    assert_eq!(
        RevocationGraph::restore(&live, None, |_| true).err(),
        Some(RestoreError::Journal)
    );
    let mut corrupt = ledger.clone();
    corrupt[2].action = withdraw(&b, Invalidated::Withdrawn);
    assert_eq!(
        RevocationGraph::restore(&live, Some(&corrupt), |e| ledger.contains(e)).err(),
        Some(RestoreError::Journal)
    );
    let calls = Cell::new(0);
    assert!(cached
        .resolve_current(
            &live,
            &a,
            |_| true,
            |_| {
                calls.set(calls.get() + 1);
                Some(Visible {
                    origin: a.clone(),
                    value: "no",
                })
            }
        )
        .is_none());
    assert_eq!(calls.get(), 0);
    let changed_gen = JournalHead {
        generation: old.generation + 1,
        ..old.clone()
    };
    assert_eq!(
        RevocationGraph::restore(&changed_gen, Some(&entries), |_| true).err(),
        Some(RestoreError::Journal)
    );
    assert!(cached.audit(&changed_gen, &a, |_| true).is_none());
    Ok(())
}

#[test]
fn reject_gaps_reordering_bad_origins_and_ambiguous_versions() {
    let a = source("a", 1);
    let a2 = source("a", 2);
    let b = source("b", 1);
    let foreign = ScopedReference {
        scope: "b".into(),
        ..a.clone()
    };
    for changes in [
        vec![reg(&a, &[&a], None)],
        vec![reg(&a, &[&b], None), reg(&b, &[&a], None)],
        vec![reg(&foreign, &[], None)],
        vec![reg(&a, &[], None), reg(&b, &[&foreign], None)],
        vec![reg(&a, &[], None), reg(&a, &[], None)],
        vec![reg(&a, &[], None), reg(&a2, &[], None)],
        vec![reg(&a, &[], None), reg(&a2, &[&a], Some(&a))],
        vec![reg(&a, &[], None), reg(&b, &[&a, &a], None)],
        vec![reg(&a2, &[], None), reg(&a, &[], Some(&a2))],
        vec![reg(&a, &[], None), reg(&b, &[], Some(&a))],
        vec![
            reg(&a, &[], None),
            withdraw(&foreign, Invalidated::Withdrawn),
        ],
        vec![withdraw(&b, Invalidated::Expired)],
        vec![reg(
            &ScopedReference {
                deleted: true,
                ..a.clone()
            },
            &[],
            None,
        )],
        vec![reg(&source("a", 0), &[], None)],
    ] {
        assert!(replay(changes).is_err());
    }
    let (h, mut es) = journal(vec![reg(&a, &[], None), reg(&b, &[], None)]);
    es.swap(0, 1);
    assert_eq!(
        RevocationGraph::restore(&h, Some(&es), |_| true).err(),
        Some(RestoreError::Journal)
    );
    es[0].sequence = 1;
    es[1].sequence = 1;
    assert_eq!(
        RevocationGraph::restore(&h, Some(&es), |_| true).err(),
        Some(RestoreError::Journal)
    );
    for h in [
        JournalHead {
            scope: " ".into(),
            ..h.clone()
        },
        JournalHead { generation: 0, ..h },
    ] {
        assert_eq!(
            RevocationGraph::restore(&h, Some(&es), |_| true).err(),
            Some(RestoreError::Head)
        );
    }
}

#[test]
fn audit_is_metadata_only_and_never_reissues_historical_acceptance(
) -> Result<(), Box<dyn std::error::Error>> {
    let a = source("a", 1);
    let (h, es) = journal(vec![
        reg(&a, &[], None),
        withdraw(&a, Invalidated::Withdrawn),
    ]);
    let json = serde_json::to_string(&es)?;
    let reloaded: Vec<JournalEntry> = serde_json::from_str(&json)?;
    let g = RevocationGraph::restore(&h, Some(&reloaded), |e| es.contains(e))?;
    let audit = g.audit(&h, &a, |_| true);
    assert_eq!(
        serde_json::to_value(audit)?,
        serde_json::json!({"reference":{"entity":{"kind":"artifact","id":"a"},"scope":"test-space","revision":1,"deleted":false},"state":{"state":"invalidated","reason":"withdrawn","sequence":2},"observed_at":2})
    );
    let mut wire = serde_json::to_value(&es[0])?;
    wire["action"]["snippet"] = serde_json::json!("disallowed synthetic body");
    assert!(serde_json::from_value::<JournalEntry>(wire).is_err());
    Ok(())
}

#[test]
fn preview_matches_replay_oracle_for_branching_dags() -> Result<(), RestoreError> {
    // Every four-node forward DAG, 16 distinct ACL masks and four targets.
    let r: Vec<_> = (0..4).map(|i| source(&format!("n{i}"), 1)).collect();
    for edges in 0..64u8 {
        let mut bit = 0;
        let mut actions = Vec::new();
        for i in 0..4 {
            let mut ps = vec![];
            for item in &r[..i] {
                if edges & (1 << bit) != 0 {
                    ps.push(item);
                }
                bit += 1;
            }
            actions.push(reg(&r[i], &ps, None));
        }
        let (h, g) = replay(actions.clone())?;
        for (target_idx, target) in r.iter().enumerate() {
            let mut after = actions.clone();
            after.push(withdraw(target, Invalidated::Withdrawn));
            let (new_h, new) = replay(after)?;
            for mask in 0..16u8 {
                let allow = |p: &ScopedReference| {
                    r.iter()
                        .enumerate()
                        .any(|(i, k)| k == p && mask & (1 << i) != 0)
                };
                let preview = g.withdrawal_preview(&h, target, allow);
                if g.audit(&h, target, allow).is_none() {
                    assert!(preview.is_none());
                    continue;
                }
                let expected = r
                    .iter()
                    .filter(|p| {
                        g.audit(&h, p, allow)
                            .is_some_and(|a| a.state == SourceState::Current)
                            && new
                                .audit(&new_h, p, allow)
                                .is_some_and(|a| a.state != SourceState::Current)
                    })
                    .cloned()
                    .collect::<Vec<_>>();
                assert_eq!(
                    preview,
                    Some(expected),
                    "edges={edges} target={target_idx} mask={mask}"
                );
            }
        }
    }
    Ok(())
}
