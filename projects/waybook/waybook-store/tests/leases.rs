// SPDX-License-Identifier: MIT OR Apache-2.0
use std::{fs, path::PathBuf, sync::Barrier, thread};
use uuid::Uuid;
use waybook_store::{
    recovery::{Claim, Effect, Finish, Lease},
    CheckpointStore, FsStore,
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
