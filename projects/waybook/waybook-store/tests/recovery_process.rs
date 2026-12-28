// SPDX-License-Identifier: MIT OR Apache-2.0
//! Exit while holding a lease, bypassing Rust destructors and receipt recording.

use std::{env, fs, process};
use uuid::Uuid;
use waybook_store::{
    recovery::{Claim, Effect, Finish},
    FsStore,
};

#[test]
fn worker_loss() -> Result<(), Box<dyn std::error::Error>> {
    const CHILD: &str = "WAYBOOK_TEST_CRASH_STEP";
    const EXIT: i32 = 42;
    if let Ok(step) = env::var(CHILD) {
        let id = Uuid::parse_str(&step)?;
        let store = FsStore::open(env::temp_dir().join(format!("waybook-loss-{id}")))?;
        let write = env::var_os("WAYBOOK_TEST_WRITE_EFFECT").is_some();
        let effect = if write {
            Effect::Write
        } else {
            Effect::ReadOnly
        };
        let Claim::Acquired(_lease) = store.claim_step(id, effect, 110, 10)? else {
            return Err("worker could not acquire lease".into());
        };
        if write {
            fs::write(store.root().join("effect"), b"applied")?;
        }
        process::exit(EXIT);
    }

    for write in [false, true] {
        let id = Uuid::new_v4();
        let root = env::temp_dir().join(format!("waybook-loss-{id}"));
        let store = FsStore::open(&root)?;
        let mut child = process::Command::new(env::current_exe()?);
        child
            .args(["--exact", "worker_loss"])
            .env(CHILD, id.to_string());
        let original = if write {
            child.env("WAYBOOK_TEST_WRITE_EFFECT", "1");
            None
        } else {
            child.env_remove("WAYBOOK_TEST_WRITE_EFFECT");
            let Claim::Acquired(lease) = store.claim_step(id, Effect::ReadOnly, 100, 10)? else {
                return Err("initial lease unavailable".into());
            };
            Some(lease)
        };
        assert_eq!(child.status()?.code(), Some(EXIT));
        let reopened = FsStore::open(&root)?;
        let effect = if let Some(lease) = original {
            // The child consumed the only read retry. The first worker resumes late.
            assert!(matches!(
                store.finish_step(&lease, 111, Uuid::new_v4())?,
                Finish::Rejected
            ));
            Effect::ReadOnly
        } else {
            assert_eq!(fs::read(root.join("effect"))?, b"applied");
            Effect::Write
        };
        assert!(matches!(
            reopened.claim_step(id, effect, 111, 10)?,
            Claim::Busy
        ));
        assert!(matches!(
            reopened.claim_step(id, effect, 121, 10)?,
            Claim::NeedsReview
        ));
        fs::remove_dir_all(root)?;
    }
    Ok(())
}
