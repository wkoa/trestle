// SPDX-License-Identifier: MIT OR Apache-2.0
use std::{fs, path::PathBuf, sync::Barrier, thread};
use uuid::Uuid;
use waybook_store::{
    recovery::{
        Claim, Effect, ExtendLease, Finish, Lease, ReviewOutcome, StepFilter, StepRecoveryStore,
        StepState,
    },
    CheckpointStore, FsStore, InMemoryStore, StoreError,
};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("leases-{}", Uuid::new_v4())))
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn winner(store: &FsStore, id: Uuid, at: u64) -> Result<Lease> {
    let start = Barrier::new(8);
    let results = thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    store.claim_step(id, Effect::ReadOnly, at, 10)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join()).collect::<Vec<_>>()
    });
    let mut lease = None;
    for result in results {
        match result.map_err(|_| "worker exited")?? {
            Claim::Acquired(next) if lease.is_none() => lease = Some(next),
            Claim::Busy => {}
            _ => return Err("expected exactly one winner".into()),
        }
    }
    lease.ok_or_else(|| "no winner".into())
}

#[test]
fn concurrent_claim_and_reclaim_fence_old_worker() -> Result {
    let root = Scratch::new();
    let store = FsStore::open(&root.0)?;
    let id = Uuid::new_v4();
    let first = winner(&store, id, 0)?;
    let receipt = Uuid::new_v4();
    assert_eq!(store.finish_step(&first, 10, receipt)?, Finish::Rejected);
    assert!(store.lease_is_current(&first, 9)?);
    assert!(!store.lease_is_current(&first, 10)?);
    let next = winner(&store, id, 10)?;
    assert!(!store.lease_is_current(&first, 11)?);
    assert!(store.lease_is_current(&next, 11)?);
    assert_eq!(store.finish_step(&first, 9, receipt)?, Finish::Rejected);
    assert_eq!(store.finish_step(&next, 9, receipt)?, Finish::Rejected);
    assert_eq!(store.finish_step(&next, 12, receipt)?, Finish::Recorded);
    assert!(!store.lease_is_current(&next, 13)?);
    assert_eq!(store.finish_step(&next, 100, receipt)?, Finish::Duplicate);
    assert_eq!(
        store.finish_step(&next, 15, Uuid::new_v4())?,
        Finish::Rejected
    );
    assert_eq!(store.finish_step(&first, 15, receipt)?, Finish::Rejected);
    assert_eq!(
        FsStore::open_readonly(&root.0).step_receipt(id)?,
        Some(receipt)
    );
    assert!(store.list_checkpoints()?.is_empty());
    Ok(())
}

#[test]
fn effect_cannot_change_or_be_replayed_after_expiry() -> Result {
    let root = Scratch::new();
    let id = Uuid::new_v4();
    let view = FsStore::open_readonly(&root.0);
    assert_eq!(view.step_receipt(id)?, None);
    assert!(view.claim_step(id, Effect::Write, 1, 1).is_err());
    assert!(!root.0.exists());
    let store = FsStore::open(&root.0)?;
    assert!(store.claim_step(id, Effect::Write, 0, 0).is_err());
    assert!(store.claim_step(id, Effect::Write, u64::MAX, 1).is_err());
    let Claim::Acquired(lease) = store.claim_step(id, Effect::Write, 10, 10)? else {
        return Err("missing claim".into());
    };
    assert!(view.finish_step(&lease, 11, Uuid::new_v4()).is_err());
    assert!(store.claim_step(id, Effect::ReadOnly, 21, 10).is_err());
    assert!(matches!(
        store.claim_step(id, Effect::Write, 20, 10)?,
        Claim::NeedsReview
    ));
    assert_eq!(
        store.finish_step(&lease, 12, Uuid::new_v4())?,
        Finish::Rejected
    );
    assert!(matches!(
        store.claim_step(id, Effect::Write, 11, 10)?,
        Claim::NeedsReview
    ));
    assert_eq!(view.step_receipt(id)?, None);
    let other = Uuid::new_v4();
    let Claim::Acquired(next) = store.claim_step(other, Effect::Write, 10, 10)? else {
        return Err("second step blocked".into());
    };
    let receipt = Uuid::new_v4();
    assert_eq!(store.finish_step(&next, 12, receipt)?, Finish::Recorded);
    assert!(
        matches!(store.claim_step(other,Effect::Write,20,10)?,Claim::Completed(r) if r==receipt)
    );
    Ok(())
}

#[test]
fn corrupt_or_missing_prefix_does_not_issue_a_lease() -> Result {
    let root = Scratch::new();
    let store = FsStore::open(&root.0)?;
    let id = Uuid::new_v4();
    let Claim::Acquired(lease) = store.claim_step(id, Effect::Write, 5, 10)? else {
        return Err("missing claim".into());
    };
    assert_eq!(
        store.finish_step(&lease, 6, Uuid::new_v4())?,
        Finish::Recorded
    );
    let path = root.0.join("recovery-v1").join(format!("{id}-0.json"));
    fs::write(&path, b"{")?;
    assert!(store.step_receipt(id).is_err());
    fs::remove_file(path)?;
    assert!(store.claim_step(id, Effect::Write, 50, 5).is_err());
    Ok(())
}

fn exercise_recovery_lifecycle<S: StepRecoveryStore>(store: &S) -> Result {
    // 1. Write step: claim -> extend -> expire -> NeedsReview -> inspect -> AllowRetry -> reclaim -> finish.
    let step_retry = Uuid::new_v4();
    assert_eq!(store.step_status(step_retry)?, None);
    let Claim::Acquired(lease1) = store.claim_step(step_retry, Effect::Write, 100, 10)? else {
        return Err("expected initial lease".into());
    };
    assert_eq!(lease1.step(), step_retry);
    assert_eq!(
        store.step_status(step_retry)?.map(|s| s.state),
        Some(StepState::Active { expires: 110 })
    );

    // Extend while current extends deadline; shorter candidate never shrinks deadline.
    assert_eq!(
        store.extend_lease(&lease1, 105, 15)?,
        ExtendLease::Extended { expires: 120 }
    );
    assert_eq!(
        store.extend_lease(&lease1, 106, 2)?,
        ExtendLease::Extended { expires: 120 }
    );
    assert!(store.lease_is_current(&lease1, 119)?);
    assert!(!store.lease_is_current(&lease1, 120)?);

    // Expired lease cannot be extended.
    assert_eq!(store.extend_lease(&lease1, 120, 10)?, ExtendLease::Rejected);
    assert!(store.extend_lease(&lease1, 105, 0).is_err());

    // Claim after extended expiry transitions Write step to NeedsReview.
    assert!(matches!(
        store.claim_step(step_retry, Effect::Write, 125, 10)?,
        Claim::NeedsReview
    ));
    let review_status = store
        .step_status(step_retry)?
        .ok_or("missing review status")?;
    assert_eq!(review_status.state, StepState::NeedsReview);
    assert_eq!(review_status.effect, Effect::Write);
    assert_eq!(review_status.updated_at, 125);
    assert_eq!(store.list_steps(StepFilter::NeedsReview)?.len(), 1);

    // Resolution timestamp before last transition fails.
    assert!(store
        .resolve_review(step_retry, 124, ReviewOutcome::AllowRetry)
        .is_err());

    // Operator verifies no side effect happened and reopens step for retry.
    let reopened = store.resolve_review(step_retry, 130, ReviewOutcome::AllowRetry)?;
    assert_eq!(reopened.state, StepState::Reopened);
    assert_eq!(store.list_steps(StepFilter::Reopened)?.len(), 1);
    assert_eq!(store.list_steps(StepFilter::NeedsReview)?.len(), 0);

    // Fresh claim succeeds; old lease stays permanently fenced.
    let Claim::Acquired(lease2) = store.claim_step(step_retry, Effect::Write, 131, 10)? else {
        return Err("expected reopened claim".into());
    };
    assert!(!store.lease_is_current(&lease1, 132)?);
    assert!(store.lease_is_current(&lease2, 132)?);
    assert_eq!(store.extend_lease(&lease1, 132, 10)?, ExtendLease::Rejected);
    let receipt_retry = Uuid::new_v4();
    assert_eq!(
        store.finish_step(&lease1, 132, receipt_retry)?,
        Finish::Rejected
    );
    assert_eq!(
        store.finish_step(&lease2, 135, receipt_retry)?,
        Finish::Recorded
    );
    assert_eq!(store.step_receipt(step_retry)?, Some(receipt_retry));

    // 2. Write step: expire -> NeedsReview -> ConfirmCompleted { receipt }.
    let step_confirm = Uuid::new_v4();
    let Claim::Acquired(stale_lease) = store.claim_step(step_confirm, Effect::Write, 200, 10)?
    else {
        return Err("expected confirm claim".into());
    };
    assert!(matches!(
        store.claim_step(step_confirm, Effect::Write, 215, 10)?,
        Claim::NeedsReview
    ));
    let confirmed_receipt = Uuid::new_v4();
    assert!(store
        .resolve_review(
            step_confirm,
            220,
            ReviewOutcome::ConfirmCompleted {
                receipt: Uuid::nil()
            }
        )
        .is_err());
    let confirmed = store.resolve_review(
        step_confirm,
        220,
        ReviewOutcome::ConfirmCompleted {
            receipt: confirmed_receipt,
        },
    )?;
    assert_eq!(
        confirmed.state,
        StepState::Completed {
            receipt: confirmed_receipt
        }
    );
    assert_eq!(store.step_receipt(step_confirm)?, Some(confirmed_receipt));
    assert!(matches!(
        store.claim_step(step_confirm, Effect::Write, 225, 10)?,
        Claim::Completed(r) if r == confirmed_receipt
    ));
    // Old lease holder cannot get Finish::Duplicate after operator resolution.
    assert_eq!(
        store.finish_step(&stale_lease, 225, confirmed_receipt)?,
        Finish::Rejected
    );

    // 3. Write step: expire -> NeedsReview -> Abandon { reason }.
    let step_abandon = Uuid::new_v4();
    let Claim::Acquired(_) = store.claim_step(step_abandon, Effect::Write, 300, 10)? else {
        return Err("expected abandon claim".into());
    };
    assert!(matches!(
        store.claim_step(step_abandon, Effect::Write, 315, 10)?,
        Claim::NeedsReview
    ));
    assert!(store
        .resolve_review(
            step_abandon,
            320,
            ReviewOutcome::Abandon {
                reason: "   ".into()
            }
        )
        .is_err());
    let abandoned = store.resolve_review(
        step_abandon,
        320,
        ReviewOutcome::Abandon {
            reason: "replaced by newer workflow".into(),
        },
    )?;
    assert_eq!(
        abandoned.state,
        StepState::Abandoned {
            reason: "replaced by newer workflow".into()
        }
    );
    assert!(store
        .claim_step(step_abandon, Effect::Write, 325, 10)
        .is_err());

    // 4. ReadOnly step: extend_lease preserves its single retry allowance after expiry.
    let step_read = Uuid::new_v4();
    let Claim::Acquired(read1) = store.claim_step(step_read, Effect::ReadOnly, 400, 10)? else {
        return Err("expected read claim".into());
    };
    assert_eq!(
        store.extend_lease(&read1, 405, 10)?,
        ExtendLease::Extended { expires: 415 }
    );
    // After expiry at 415, single ReadOnly retry still succeeds!
    let Claim::Acquired(read2) = store.claim_step(step_read, Effect::ReadOnly, 415, 10)? else {
        return Err("expected read retry after extended lease expiry".into());
    };
    assert!(store.lease_is_current(&read2, 420)?);
    // Second expiry moves ReadOnly into NeedsReview.
    assert!(matches!(
        store.claim_step(step_read, Effect::ReadOnly, 425, 10)?,
        Claim::NeedsReview
    ));

    // Active step for list_steps + prune protection.
    let step_active = Uuid::new_v4();
    let Claim::Acquired(_) = store.claim_step(step_active, Effect::ReadOnly, 500, 50)? else {
        return Err("expected active claim".into());
    };

    assert_eq!(store.list_steps(StepFilter::All)?.len(), 5);
    assert_eq!(store.list_steps(StepFilter::Completed)?.len(), 2);
    assert_eq!(store.list_steps(StepFilter::Abandoned)?.len(), 1);
    assert_eq!(store.list_steps(StepFilter::NeedsReview)?.len(), 1);
    assert_eq!(store.list_steps(StepFilter::Active)?.len(), 1);

    // Prune completed steps strictly older than 200 -> prunes step_retry (at 135), keeps step_confirm (at 220).
    assert_eq!(store.prune_completed(200)?, 1);
    assert_eq!(store.step_status(step_retry)?, None);
    assert_eq!(store.step_receipt(step_confirm)?, Some(confirmed_receipt));
    assert_eq!(store.list_steps(StepFilter::All)?.len(), 4);

    // Prune completed steps strictly older than 1000 -> prunes step_confirm, preserves active/review/abandoned.
    assert_eq!(store.prune_completed(1000)?, 1);
    assert_eq!(store.step_status(step_confirm)?, None);
    assert_eq!(store.list_steps(StepFilter::Completed)?.len(), 0);
    assert_eq!(store.list_steps(StepFilter::All)?.len(), 3);
    Ok(())
}

#[test]
fn step_recovery_store_full_lifecycle_on_fs_and_in_memory() -> Result {
    let mem = InMemoryStore::new();
    exercise_recovery_lifecycle(&mem)?;

    let root = Scratch::new();
    let fs_store = FsStore::open(&root.0)?;
    exercise_recovery_lifecycle(&fs_store)?;

    // Read-only FsStore inspects without mutating and rejects mutating recovery operations.
    let ro = FsStore::open_readonly(&root.0);
    assert_eq!(ro.list_steps(StepFilter::All)?.len(), 3);
    assert!(matches!(
        ro.prune_completed(9999),
        Err(StoreError::ReadOnlyStore)
    ));
    let review_id = ro.list_steps(StepFilter::NeedsReview)?[0].step;
    assert!(matches!(
        ro.resolve_review(review_id, 999, ReviewOutcome::AllowRetry),
        Err(StoreError::ReadOnlyStore)
    ));

    let empty_root = Scratch::new();
    let empty_ro = FsStore::open_readonly(&empty_root.0);
    assert!(empty_ro.list_steps(StepFilter::All)?.is_empty());
    assert_eq!(empty_ro.step_status(Uuid::new_v4())?, None);
    assert!(!empty_root.0.exists());
    Ok(())
}
