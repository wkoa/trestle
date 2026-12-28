// SPDX-License-Identifier: MIT OR Apache-2.0
//! Opt-in leases for new work, independent of the consuming checkpoint API.
//! Use a trusted local directory supporting atomic hard links. The host assigns
//! each immutable operation a distinct, stable ID (not just a workflow ID),
//! provides a common nondecreasing clock and rechecks authorization on dispatch.
//! Losing a lease fences receipt submission, not an external side effect.

use super::{
    ensure_private_dir, open_private_new, sync_directory, CleanupGuard, FsStore, StoreError,
};
use serde::{Deserialize, Serialize};
use std::{
    fmt, fs,
    io::{self, Write},
    path::{Path, PathBuf},
};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    ReadOnly,
    /// Any step which might produce a side effect, including unknown operations.
    Write,
}

/// Capability held only by the successful claimant. Do not log or persist it.
pub struct Lease {
    step: Uuid,
    token: Uuid,
}

impl fmt::Debug for Lease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Lease").finish_non_exhaustive()
    }
}

#[derive(Debug)]
#[must_use]
pub enum Claim {
    Acquired(Lease),
    Busy,
    NeedsReview,
    Completed(Uuid),
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub enum Finish {
    Recorded,
    Duplicate,
    Rejected,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    step: Uuid,
    effect: Effect,
    token: Uuid,
    at: u64,
    state: State,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum State {
    Active { expires: u64 },
    Review,
    Done { receipt: Uuid },
}

fn invalid(message: &'static str) -> StoreError {
    io::Error::new(io::ErrorKind::InvalidData, message).into()
}

// Only three slots are possible: initial lease, optional read retry, terminal.
// Appending a terminal record and reclaiming a lease contend for the SAME slot.
// A paused writer can never replace a winner or remove its locks.
struct Journal {
    dir: PathBuf,
    id: Uuid,
}

impl Journal {
    fn path(&self, slot: u8) -> PathBuf {
        self.dir.join(format!("{}-{slot}.json", self.id))
    }

    fn load(&self) -> Result<(u8, Option<Record>), StoreError> {
        let mut last: Option<Record> = None;
        let mut count = 0;
        // Discover the highest published slot first. Earlier slots must
        // already exist. A later append races only via hard_link below.
        let mut entries = Vec::with_capacity(3);
        for slot in (0..3).rev() {
            let path = self.path(slot);
            let meta = match fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            if !meta.is_file() || meta.len() > 1024 {
                return Err(invalid("invalid recovery slot"));
            }
            entries.push((slot, path));
        }
        for (slot, path) in entries.into_iter().rev() {
            if slot != count {
                return Err(invalid("incomplete recovery history"));
            }
            let item: Record = serde_json::from_slice(&fs::read(path)?)?;
            let valid = match (&last, &item.state) {
                (None, State::Active { expires }) => *expires > item.at,
                (Some(prev), state) if prev.effect == item.effect && item.at >= prev.at => {
                    let State::Active { expires } = prev.state else {
                        return Err(invalid("step already closed"));
                    };
                    match state {
                        State::Active { expires: end } => {
                            slot == 1
                                && item.effect == Effect::ReadOnly
                                && item.token != prev.token
                                && item.at >= expires
                                && *end > item.at
                        }
                        State::Review => {
                            item.token == prev.token
                                && item.at >= expires
                                && (item.effect == Effect::Write || slot == 2)
                        }
                        State::Done { receipt } => {
                            item.token == prev.token && item.at < expires && !receipt.is_nil()
                        }
                    }
                }
                _ => false,
            };
            if !valid || item.step != self.id || item.token.is_nil() {
                return Err(invalid("invalid recovery history"));
            }
            last = Some(item);
            count += 1;
        }
        Ok((count, last))
    }

    fn append(&self, slot: u8, next: &Record) -> Result<bool, StoreError> {
        if slot >= 3 {
            return Err(invalid("step exhausted"));
        }
        let tmp = self.dir.join(format!("{}.tmp", Uuid::new_v4()));
        let mut file = open_private_new(&tmp)?;
        let cleanup = CleanupGuard::new(tmp.clone());
        file.write_all(&serde_json::to_vec(next)?)?;
        file.sync_all()?;
        drop(file);
        let result = fs::hard_link(&tmp, self.path(slot));
        drop(cleanup);
        match result {
            Ok(()) => {
                sync_directory(&self.dir)?;
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
}

fn journal(root: &Path, step: Uuid) -> Result<Journal, StoreError> {
    if step.is_nil() {
        return Err(invalid("missing step id"));
    }
    let dir = root.join("recovery-v1");
    ensure_private_dir(&dir)?;
    if !fs::symlink_metadata(&dir)?.is_dir() {
        return Err(invalid("invalid recovery directory"));
    }
    sync_directory(root)?;
    Ok(Journal { dir, id: step })
}

impl FsStore {
    /// Inspect an existing receipt without dispatching, advancing a lease,
    /// creating a directory or inferring that a missing receipt means failure.
    pub fn step_receipt(&self, step: Uuid) -> Result<Option<Uuid>, StoreError> {
        if step.is_nil() {
            return Err(invalid("missing step id"));
        }
        let dir = self.root().join("recovery-v1");
        match fs::symlink_metadata(&dir) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => return Err(invalid("invalid recovery directory")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        }
        let log = Journal { dir, id: step };
        Ok(match log.load()?.1.map(|item| item.state) {
            Some(State::Done { receipt }) => Some(receipt),
            _ => None,
        })
    }

    /// Check immediately before dispatch using a fresh time sample. This
    /// snapshot is not a replacement for authorization or downstream fencing.
    pub fn lease_is_current(&self, lease: &Lease, now: u64) -> Result<bool, StoreError> {
        self.ensure_writable()?;
        let log = journal(self.root(), lease.step)?;
        let (_, last) = log.load()?;
        Ok(
            matches!(last,Some(Record{at,token,state:State::Active{expires},..})
            if token==lease.token && at<=now && now<expires),
        )
    }

    /// Acquire one step. Recheck the lease before dispatch. An expired read
    /// may be reclaimed once. An expired write requires external review.
    /// Reusing an ID with a different effect is an error. Times share one unit.
    pub fn claim_step(
        &self,
        step: Uuid,
        effect: Effect,
        now: u64,
        ttl: u64,
    ) -> Result<Claim, StoreError> {
        self.ensure_writable()?;
        let expires = now
            .checked_add(ttl)
            .filter(|end| *end > now)
            .ok_or_else(|| invalid("invalid lease interval"))?;
        let log = journal(self.root(), step)?;
        for _ in 0..=3 {
            let (slot, last) = log.load()?;
            if let Some(prev) = last {
                if prev.effect != effect {
                    return Err(invalid("step effect changed"));
                }
                match prev.state {
                    State::Done { receipt } => {
                        sync_directory(&log.dir)?;
                        return Ok(Claim::Completed(receipt));
                    }
                    State::Review => {
                        sync_directory(&log.dir)?;
                        return Ok(Claim::NeedsReview);
                    }
                    State::Active { expires: end } if now < end => return Ok(Claim::Busy),
                    State::Active { .. } if effect == Effect::Write || slot == 2 => {
                        let review = Record {
                            state: State::Review,
                            at: now,
                            ..prev
                        };
                        if log.append(slot, &review)? {
                            return Ok(Claim::NeedsReview);
                        }
                        continue;
                    }
                    State::Active { .. } => {}
                }
            }
            let token = Uuid::new_v4();
            let next = Record {
                step,
                effect,
                token,
                at: now,
                state: State::Active { expires },
            };
            if log.append(slot, &next)? {
                return Ok(Claim::Acquired(Lease { step, token }));
            }
        }
        Err(invalid("recovery history did not converge"))
    }

    /// Record the reference of an already durable outcome. Exact repeats
    /// acknowledge the original result. This never executes an operation.
    pub fn finish_step(
        &self,
        lease: &Lease,
        now: u64,
        receipt: Uuid,
    ) -> Result<Finish, StoreError> {
        self.ensure_writable()?;
        if receipt.is_nil() {
            return Err(invalid("missing receipt id"));
        }
        let log = journal(self.root(), lease.step)?;
        for _ in 0..=3 {
            let (slot, last) = log.load()?;
            let Some(prev) = last else {
                return Ok(Finish::Rejected);
            };
            if prev.token != lease.token {
                return Ok(Finish::Rejected);
            }
            match prev.state {
                State::Done { receipt: old } if old == receipt => {
                    sync_directory(&log.dir)?;
                    return Ok(Finish::Duplicate);
                }
                State::Active { expires } if prev.at <= now && now < expires => {
                    let done = Record {
                        at: now,
                        state: State::Done { receipt },
                        ..prev
                    };
                    if log.append(slot, &done)? {
                        return Ok(Finish::Recorded);
                    }
                }
                _ => return Ok(Finish::Rejected),
            }
        }
        Err(invalid("recovery history did not converge"))
    }
}
