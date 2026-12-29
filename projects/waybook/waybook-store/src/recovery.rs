// SPDX-License-Identifier: MIT OR Apache-2.0
//! Opt-in leases for new work, independent of the consuming checkpoint API.
//! Use a trusted local directory supporting atomic hard links. The host assigns
//! each immutable operation a distinct, stable ID (not just a workflow ID),
//! provides a common nondecreasing clock and rechecks authorization on dispatch.
//! Losing a lease fences receipt submission, not an external side effect.

use super::{
    ensure_private_dir, open_private_new, sync_directory, CleanupGuard, FsStore, InMemoryStore,
    StoreError,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};
use uuid::Uuid;

const MAX_SLOTS: u32 = 1024;
const MAX_RECORD_BYTES: u64 = 4096;
const MAX_ABANDON_REASON_BYTES: usize = 512;
const CAS_RETRIES: usize = 16;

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

impl Lease {
    /// Returns the step identifier associated with this lease without exposing its fencing token.
    pub fn step(&self) -> Uuid {
        self.step
    }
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

/// Result of attempting to renew an active [`Lease`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum ExtendLease {
    /// Lease expiry was extended (never shortened) to `expires`.
    Extended { expires: u64 },
    /// Lease is no longer active, expired, or superseded by another holder.
    Rejected,
}

/// Public, token-free snapshot of a tracked step's current lifecycle state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum StepState {
    Active { expires: u64 },
    NeedsReview,
    Reopened,
    Completed { receipt: Uuid },
    Abandoned { reason: String },
}

/// Public inspection record returned by [`StepRecoveryStore::step_status`] and
/// [`StepRecoveryStore::list_steps`]. Never exposes internal fencing tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepStatus {
    pub step: Uuid,
    pub effect: Effect,
    pub updated_at: u64,
    pub transitions: u32,
    pub state: StepState,
}

/// Filter predicate for [`StepRecoveryStore::list_steps`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepFilter {
    #[default]
    All,
    Active,
    NeedsReview,
    Reopened,
    Completed,
    Abandoned,
}

impl StepFilter {
    /// Returns `true` if `state` satisfies this filter.
    pub fn matches(&self, state: &StepState) -> bool {
        match self {
            Self::All => true,
            Self::Active => matches!(state, StepState::Active { .. }),
            Self::NeedsReview => matches!(state, StepState::NeedsReview),
            Self::Reopened => matches!(state, StepState::Reopened),
            Self::Completed => matches!(state, StepState::Completed { .. }),
            Self::Abandoned => matches!(state, StepState::Abandoned { .. }),
        }
    }
}

/// Operator decision applied via [`StepRecoveryStore::resolve_review`] to exit
/// [`Claim::NeedsReview`] safely after external verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ReviewOutcome {
    /// Confirm that the external operation already succeeded with durable `receipt`.
    ConfirmCompleted { receipt: Uuid },
    /// Confirm that no external side effect occurred and allow a fresh claim.
    AllowRetry,
    /// Permanently close the step without completion or retry.
    Abandon { reason: String },
}

/// Persistence contract for fenced step leases, operator review resolution,
/// lease extension, status inspection, and completed-step pruning.
pub trait StepRecoveryStore: Send + Sync {
    /// Inspect an existing receipt without dispatching, advancing a lease,
    /// creating a directory, or inferring that a missing receipt means failure.
    fn step_receipt(&self, step: Uuid) -> Result<Option<Uuid>, StoreError>;

    /// Inspect the current token-free status of `step` without mutating state.
    fn step_status(&self, step: Uuid) -> Result<Option<StepStatus>, StoreError>;

    /// List tracked recovery steps matching `filter`, sorted deterministically by `step` UUID.
    fn list_steps(&self, filter: StepFilter) -> Result<Vec<StepStatus>, StoreError>;

    /// Check immediately before dispatch using a fresh time sample.
    fn lease_is_current(&self, lease: &Lease, now: u64) -> Result<bool, StoreError>;

    /// Acquire one step. An expired read may be reclaimed once per cycle.
    /// An expired write requires external review. Reusing an ID with a different effect is an error.
    fn claim_step(
        &self,
        step: Uuid,
        effect: Effect,
        now: u64,
        ttl: u64,
    ) -> Result<Claim, StoreError>;

    /// Extend an active, un-expired lease held by the same claimant.
    fn extend_lease(&self, lease: &Lease, now: u64, ttl: u64) -> Result<ExtendLease, StoreError>;

    /// Record the reference of an already durable outcome. Exact repeats acknowledge
    /// the original result.
    fn finish_step(&self, lease: &Lease, now: u64, receipt: Uuid) -> Result<Finish, StoreError>;

    /// Resolve a step currently in [`StepState::NeedsReview`] with an explicit operator outcome.
    fn resolve_review(
        &self,
        step: Uuid,
        now: u64,
        outcome: ReviewOutcome,
    ) -> Result<StepStatus, StoreError>;

    /// Prune completed steps whose last transition timestamp is strictly earlier than `before`.
    /// Active, review, reopened, and abandoned steps are preserved.
    fn prune_completed(&self, before: u64) -> Result<usize, StoreError>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    step: Uuid,
    effect: Effect,
    token: Uuid,
    at: u64,
    state: State,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum State {
    Active { expires: u64 },
    Review,
    Reopened,
    Done { receipt: Uuid },
    Abandoned { reason: String },
}

impl From<&State> for StepState {
    fn from(state: &State) -> Self {
        match state {
            State::Active { expires } => Self::Active { expires: *expires },
            State::Review => Self::NeedsReview,
            State::Reopened => Self::Reopened,
            State::Done { receipt } => Self::Completed { receipt: *receipt },
            State::Abandoned { reason } => Self::Abandoned {
                reason: reason.clone(),
            },
        }
    }
}

/// Thread-safe in-memory recovery journal backing [`InMemoryStore`].
#[derive(Debug, Default)]
pub(crate) struct MemoryRecovery {
    steps: Mutex<BTreeMap<Uuid, Vec<Record>>>,
}

struct HistorySummary {
    count: u32,
    last: Option<Record>,
    read_retries_used: u8,
}

impl HistorySummary {
    fn status(&self) -> Option<StepStatus> {
        self.last.as_ref().map(|item| StepStatus {
            step: item.step,
            effect: item.effect,
            updated_at: item.at,
            transitions: self.count,
            state: StepState::from(&item.state),
        })
    }
}

fn invalid(message: &'static str) -> StoreError {
    io::Error::new(io::ErrorKind::InvalidData, message).into()
}

fn validate_interval(now: u64, ttl: u64) -> Result<u64, StoreError> {
    now.checked_add(ttl)
        .filter(|end| *end > now)
        .ok_or_else(|| invalid("invalid lease interval"))
}

fn validate_abandon_reason(reason: &str) -> Result<(), StoreError> {
    if reason.trim().is_empty()
        || reason.len() > MAX_ABANDON_REASON_BYTES
        || reason.chars().any(char::is_control)
    {
        return Err(invalid("invalid abandon reason"));
    }
    Ok(())
}

fn validate_history(step_id: Uuid, items: &[(u32, Record)]) -> Result<HistorySummary, StoreError> {
    let mut last: Option<Record> = None;
    let mut count: u32 = 0;
    let mut read_retries_used: u8 = 0;

    for (slot, item) in items {
        if *slot != count || count >= MAX_SLOTS {
            return Err(invalid("incomplete recovery history"));
        }
        if item.step != step_id || item.token.is_nil() {
            return Err(invalid("invalid recovery history"));
        }

        let valid = match (&last, &item.state) {
            (None, State::Active { expires }) => {
                read_retries_used = 0;
                *expires > item.at
            }
            (Some(prev), next_state) if prev.effect == item.effect && item.at >= prev.at => {
                match (&prev.state, next_state) {
                    (State::Active { expires }, State::Active { expires: end })
                        if item.token == prev.token =>
                    {
                        // Lease extension by the same claimant while still current.
                        item.at < *expires && *end >= *expires && *end > item.at
                    }
                    (State::Active { expires }, State::Active { expires: end }) => {
                        // Single ReadOnly retry after expiry by a fresh claimant.
                        if read_retries_used == 0
                            && item.effect == Effect::ReadOnly
                            && item.at >= *expires
                            && *end > item.at
                        {
                            read_retries_used = 1;
                            true
                        } else {
                            false
                        }
                    }
                    (State::Active { expires }, State::Review) => {
                        item.token == prev.token
                            && item.at >= *expires
                            && (item.effect == Effect::Write || read_retries_used >= 1)
                    }
                    (State::Active { expires }, State::Done { receipt }) => {
                        item.token == prev.token && item.at < *expires && !receipt.is_nil()
                    }
                    (State::Review, State::Done { receipt }) => !receipt.is_nil(),
                    (State::Review, State::Reopened) => {
                        read_retries_used = 0;
                        true
                    }
                    (State::Review, State::Abandoned { reason }) => {
                        validate_abandon_reason(reason).is_ok()
                    }
                    (State::Reopened, State::Active { expires: end }) => {
                        read_retries_used = 0;
                        item.token != prev.token && *end > item.at
                    }
                    (State::Done { .. } | State::Abandoned { .. }, _) => {
                        return Err(invalid("step already closed"));
                    }
                    _ => false,
                }
            }
            _ => false,
        };

        if !valid {
            return Err(invalid("invalid recovery history"));
        }

        last = Some(item.clone());
        count += 1;
    }

    Ok(HistorySummary {
        count,
        last,
        read_retries_used,
    })
}

enum ClaimDecision {
    Return(Claim),
    Append {
        record: Record,
        lease: Option<Lease>,
    },
}

fn decide_claim(
    summary: &HistorySummary,
    step: Uuid,
    effect: Effect,
    now: u64,
    expires: u64,
) -> Result<ClaimDecision, StoreError> {
    if let Some(prev) = &summary.last {
        if prev.effect != effect {
            return Err(invalid("step effect changed"));
        }
        match &prev.state {
            State::Done { receipt } => {
                return Ok(ClaimDecision::Return(Claim::Completed(*receipt)))
            }
            State::Review => return Ok(ClaimDecision::Return(Claim::NeedsReview)),
            State::Abandoned { .. } => return Err(invalid("step was abandoned")),
            State::Active { expires: end } if now < *end => {
                return Ok(ClaimDecision::Return(Claim::Busy));
            }
            State::Active { .. } if effect == Effect::Write || summary.read_retries_used >= 1 => {
                if now < prev.at {
                    return Err(invalid("claim timestamp precedes last transition"));
                }
                let review = Record {
                    state: State::Review,
                    at: now,
                    ..prev.clone()
                };
                return Ok(ClaimDecision::Append {
                    record: review,
                    lease: None,
                });
            }
            State::Active { .. } | State::Reopened => {
                if now < prev.at {
                    return Err(invalid("claim timestamp precedes last transition"));
                }
            }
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
    Ok(ClaimDecision::Append {
        record: next,
        lease: Some(Lease { step, token }),
    })
}

enum ExtendDecision {
    Rejected,
    Append { record: Record, expires: u64 },
}

fn decide_extend(
    summary: &HistorySummary,
    lease: &Lease,
    now: u64,
    candidate_expires: u64,
) -> ExtendDecision {
    let Some(prev) = &summary.last else {
        return ExtendDecision::Rejected;
    };
    if prev.token != lease.token {
        return ExtendDecision::Rejected;
    }
    match prev.state {
        State::Active { expires } if prev.at <= now && now < expires => {
            let new_expires = candidate_expires.max(expires);
            let record = Record {
                at: now,
                state: State::Active {
                    expires: new_expires,
                },
                ..prev.clone()
            };
            ExtendDecision::Append {
                record,
                expires: new_expires,
            }
        }
        _ => ExtendDecision::Rejected,
    }
}

enum FinishDecision {
    Return(Finish),
    Append(Record),
}

fn decide_finish(
    summary: &HistorySummary,
    lease: &Lease,
    now: u64,
    receipt: Uuid,
) -> FinishDecision {
    let Some(prev) = &summary.last else {
        return FinishDecision::Return(Finish::Rejected);
    };
    if prev.token != lease.token {
        return FinishDecision::Return(Finish::Rejected);
    }
    match prev.state {
        State::Done { receipt: old } if old == receipt => FinishDecision::Return(Finish::Duplicate),
        State::Active { expires } if prev.at <= now && now < expires => {
            let done = Record {
                at: now,
                state: State::Done { receipt },
                ..prev.clone()
            };
            FinishDecision::Append(done)
        }
        _ => FinishDecision::Return(Finish::Rejected),
    }
}

fn decide_resolve(
    summary: &HistorySummary,
    now: u64,
    outcome: &ReviewOutcome,
) -> Result<Record, StoreError> {
    let Some(prev) = &summary.last else {
        return Err(invalid("step not found"));
    };
    if !matches!(prev.state, State::Review) {
        return Err(invalid("step is not awaiting review"));
    }
    if now < prev.at {
        return Err(invalid("resolution timestamp precedes last transition"));
    }

    let next_state = match outcome {
        ReviewOutcome::ConfirmCompleted { receipt } => {
            if receipt.is_nil() {
                return Err(invalid("missing receipt id"));
            }
            State::Done { receipt: *receipt }
        }
        ReviewOutcome::AllowRetry => State::Reopened,
        ReviewOutcome::Abandon { reason } => {
            validate_abandon_reason(reason)?;
            State::Abandoned {
                reason: reason.clone(),
            }
        }
    };

    Ok(Record {
        step: prev.step,
        effect: prev.effect,
        token: Uuid::new_v4(),
        at: now,
        state: next_state,
    })
}

fn parse_slot_filename(file_name: &str) -> Option<(Uuid, u32)> {
    let stem = file_name.strip_suffix(".json")?;
    let (id_part, slot_part) = stem.rsplit_once('-')?;
    let step = Uuid::parse_str(id_part).ok()?;
    if slot_part.is_empty()
        || !slot_part.bytes().all(|b| b.is_ascii_digit())
        || (slot_part.len() > 1 && slot_part.starts_with('0'))
    {
        return None;
    }
    let slot = slot_part.parse::<u32>().ok()?;
    Some((step, slot))
}

// Appending a transition and reclaiming a lease contend for the SAME slot via
// atomic hard_link. A paused writer can never replace a winner or remove slots.
struct Journal {
    dir: PathBuf,
    id: Uuid,
}

impl Journal {
    fn path(&self, slot: u32) -> PathBuf {
        self.dir.join(format!("{}-{slot}.json", self.id))
    }

    fn load(&self) -> Result<HistorySummary, StoreError> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(iter) => iter,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(HistorySummary {
                    count: 0,
                    last: None,
                    read_retries_used: 0,
                });
            }
            Err(e) => return Err(e.into()),
        };

        let prefix = format!("{}-", self.id);
        let mut slots: Vec<(u32, PathBuf)> = Vec::new();
        for entry_res in entries {
            let entry = entry_res?;
            let os_name = entry.file_name();
            let Some(name) = os_name.to_str() else {
                continue;
            };
            if !name.starts_with(&prefix) || !name.ends_with(".json") {
                continue;
            }
            let Some((step, slot)) = parse_slot_filename(name) else {
                return Err(invalid("invalid recovery slot"));
            };
            if step != self.id {
                continue;
            }
            let path = entry.path();
            let meta = match fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            if !meta.is_file() || meta.len() > MAX_RECORD_BYTES {
                return Err(invalid("invalid recovery slot"));
            }
            slots.push((slot, path));
        }

        slots.sort_by_key(|(slot, _)| *slot);
        let mut records = Vec::with_capacity(slots.len());
        for (slot, path) in slots {
            let item: Record = serde_json::from_slice(&fs::read(path)?)?;
            records.push((slot, item));
        }

        validate_history(self.id, &records)
    }

    fn append(&self, slot: u32, next: &Record) -> Result<bool, StoreError> {
        if slot >= MAX_SLOTS {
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

fn recovery_dir_if_exists(root: &Path) -> Result<Option<PathBuf>, StoreError> {
    let dir = root.join("recovery-v1");
    match fs::symlink_metadata(&dir) {
        Ok(meta) if meta.is_dir() => Ok(Some(dir)),
        Ok(_) => Err(invalid("invalid recovery directory")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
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

fn collect_step_ids(dir: &Path) -> Result<BTreeSet<Uuid>, StoreError> {
    let mut ids = BTreeSet::new();
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let os_name = entry.file_name();
        let Some(name) = os_name.to_str() else {
            continue;
        };
        if !name.ends_with(".json") {
            continue;
        }
        let Some((step, _)) = parse_slot_filename(name) else {
            return Err(invalid("invalid recovery slot"));
        };
        ids.insert(step);
    }
    Ok(ids)
}

impl StepRecoveryStore for FsStore {
    fn step_receipt(&self, step: Uuid) -> Result<Option<Uuid>, StoreError> {
        if step.is_nil() {
            return Err(invalid("missing step id"));
        }
        let Some(dir) = recovery_dir_if_exists(self.root())? else {
            return Ok(None);
        };
        let log = Journal { dir, id: step };
        Ok(match log.load()?.last.map(|item| item.state) {
            Some(State::Done { receipt }) => Some(receipt),
            _ => None,
        })
    }

    fn step_status(&self, step: Uuid) -> Result<Option<StepStatus>, StoreError> {
        if step.is_nil() {
            return Err(invalid("missing step id"));
        }
        let Some(dir) = recovery_dir_if_exists(self.root())? else {
            return Ok(None);
        };
        let log = Journal { dir, id: step };
        Ok(log.load()?.status())
    }

    fn list_steps(&self, filter: StepFilter) -> Result<Vec<StepStatus>, StoreError> {
        let Some(dir) = recovery_dir_if_exists(self.root())? else {
            return Ok(Vec::new());
        };
        let ids = collect_step_ids(&dir)?;
        let mut out = Vec::new();
        for id in ids {
            let log = Journal {
                dir: dir.clone(),
                id,
            };
            if let Some(status) = log.load()?.status() {
                if filter.matches(&status.state) {
                    out.push(status);
                }
            }
        }
        Ok(out)
    }

    fn lease_is_current(&self, lease: &Lease, now: u64) -> Result<bool, StoreError> {
        self.ensure_writable()?;
        let log = journal(self.root(), lease.step)?;
        let summary = log.load()?;
        Ok(matches!(
            summary.last,
            Some(Record {
                at,
                token,
                state: State::Active { expires },
                ..
            }) if token == lease.token && at <= now && now < expires
        ))
    }

    fn claim_step(
        &self,
        step: Uuid,
        effect: Effect,
        now: u64,
        ttl: u64,
    ) -> Result<Claim, StoreError> {
        self.ensure_writable()?;
        let expires = validate_interval(now, ttl)?;
        let log = journal(self.root(), step)?;
        for _ in 0..=CAS_RETRIES {
            let summary = log.load()?;
            match decide_claim(&summary, step, effect, now, expires)? {
                ClaimDecision::Return(claim) => {
                    if matches!(claim, Claim::Completed(_) | Claim::NeedsReview) {
                        sync_directory(&log.dir)?;
                    }
                    return Ok(claim);
                }
                ClaimDecision::Append { record, lease } => {
                    if log.append(summary.count, &record)? {
                        return Ok(match lease {
                            Some(acquired) => Claim::Acquired(acquired),
                            None => Claim::NeedsReview,
                        });
                    }
                }
            }
        }
        Err(invalid("recovery history did not converge"))
    }

    fn extend_lease(&self, lease: &Lease, now: u64, ttl: u64) -> Result<ExtendLease, StoreError> {
        self.ensure_writable()?;
        let candidate_expires = validate_interval(now, ttl)?;
        let log = journal(self.root(), lease.step)?;
        for _ in 0..=CAS_RETRIES {
            let summary = log.load()?;
            match decide_extend(&summary, lease, now, candidate_expires) {
                ExtendDecision::Rejected => return Ok(ExtendLease::Rejected),
                ExtendDecision::Append { record, expires } => {
                    if log.append(summary.count, &record)? {
                        return Ok(ExtendLease::Extended { expires });
                    }
                }
            }
        }
        Err(invalid("recovery history did not converge"))
    }

    fn finish_step(&self, lease: &Lease, now: u64, receipt: Uuid) -> Result<Finish, StoreError> {
        self.ensure_writable()?;
        if receipt.is_nil() {
            return Err(invalid("missing receipt id"));
        }
        let log = journal(self.root(), lease.step)?;
        for _ in 0..=CAS_RETRIES {
            let summary = log.load()?;
            match decide_finish(&summary, lease, now, receipt) {
                FinishDecision::Return(result) => {
                    if result == Finish::Duplicate {
                        sync_directory(&log.dir)?;
                    }
                    return Ok(result);
                }
                FinishDecision::Append(record) => {
                    if log.append(summary.count, &record)? {
                        return Ok(Finish::Recorded);
                    }
                }
            }
        }
        Err(invalid("recovery history did not converge"))
    }

    fn resolve_review(
        &self,
        step: Uuid,
        now: u64,
        outcome: ReviewOutcome,
    ) -> Result<StepStatus, StoreError> {
        self.ensure_writable()?;
        let log = journal(self.root(), step)?;
        for _ in 0..=CAS_RETRIES {
            let summary = log.load()?;
            let record = decide_resolve(&summary, now, &outcome)?;
            if log.append(summary.count, &record)? {
                return Ok(StepStatus {
                    step: record.step,
                    effect: record.effect,
                    updated_at: record.at,
                    transitions: summary.count + 1,
                    state: StepState::from(&record.state),
                });
            }
        }
        Err(invalid("recovery history did not converge"))
    }

    fn prune_completed(&self, before: u64) -> Result<usize, StoreError> {
        self.ensure_writable()?;
        let Some(dir) = recovery_dir_if_exists(self.root())? else {
            return Ok(0);
        };
        let ids = collect_step_ids(&dir)?;
        let mut pruned = 0usize;
        for id in ids {
            let log = Journal {
                dir: dir.clone(),
                id,
            };
            let summary = log.load()?;
            let should_prune = matches!(
                summary.last,
                Some(Record {
                    at,
                    state: State::Done { .. },
                    ..
                }) if at < before
            );
            if should_prune {
                // Remove from slot 0 upward so a crash mid-prune fails closed
                // ("incomplete recovery history") rather than resurrecting an Active slot.
                for slot in 0..summary.count {
                    match fs::remove_file(log.path(slot)) {
                        Ok(()) => {}
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                        Err(e) => return Err(e.into()),
                    }
                }
                pruned += 1;
            }
        }
        if pruned > 0 {
            sync_directory(&dir)?;
        }
        Ok(pruned)
    }
}

impl FsStore {
    /// Inspect an existing receipt without dispatching, advancing a lease,
    /// creating a directory or inferring that a missing receipt means failure.
    pub fn step_receipt(&self, step: Uuid) -> Result<Option<Uuid>, StoreError> {
        <Self as StepRecoveryStore>::step_receipt(self, step)
    }

    /// Inspect the current token-free status of `step` without mutating state.
    pub fn step_status(&self, step: Uuid) -> Result<Option<StepStatus>, StoreError> {
        <Self as StepRecoveryStore>::step_status(self, step)
    }

    /// List tracked recovery steps matching `filter`, sorted by step UUID.
    pub fn list_steps(&self, filter: StepFilter) -> Result<Vec<StepStatus>, StoreError> {
        <Self as StepRecoveryStore>::list_steps(self, filter)
    }

    /// Check immediately before dispatch using a fresh time sample. This
    /// snapshot is not a replacement for authorization or downstream fencing.
    pub fn lease_is_current(&self, lease: &Lease, now: u64) -> Result<bool, StoreError> {
        <Self as StepRecoveryStore>::lease_is_current(self, lease, now)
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
        <Self as StepRecoveryStore>::claim_step(self, step, effect, now, ttl)
    }

    /// Extend an active, un-expired lease held by the same claimant.
    pub fn extend_lease(
        &self,
        lease: &Lease,
        now: u64,
        ttl: u64,
    ) -> Result<ExtendLease, StoreError> {
        <Self as StepRecoveryStore>::extend_lease(self, lease, now, ttl)
    }

    /// Record the reference of an already durable outcome. Exact repeats
    /// acknowledge the original result. This never executes an operation.
    pub fn finish_step(
        &self,
        lease: &Lease,
        now: u64,
        receipt: Uuid,
    ) -> Result<Finish, StoreError> {
        <Self as StepRecoveryStore>::finish_step(self, lease, now, receipt)
    }

    /// Resolve a step currently in [`StepState::NeedsReview`] with an explicit operator outcome.
    pub fn resolve_review(
        &self,
        step: Uuid,
        now: u64,
        outcome: ReviewOutcome,
    ) -> Result<StepStatus, StoreError> {
        <Self as StepRecoveryStore>::resolve_review(self, step, now, outcome)
    }

    /// Prune completed steps whose last transition timestamp is strictly earlier than `before`.
    pub fn prune_completed(&self, before: u64) -> Result<usize, StoreError> {
        <Self as StepRecoveryStore>::prune_completed(self, before)
    }
}

fn memory_summary(step: Uuid, records: &[Record]) -> Result<HistorySummary, StoreError> {
    let numbered: Vec<(u32, Record)> = records
        .iter()
        .enumerate()
        .map(|(idx, rec)| {
            let slot = u32::try_from(idx).map_err(|_| invalid("step exhausted"))?;
            Ok((slot, rec.clone()))
        })
        .collect::<Result<_, StoreError>>()?;
    validate_history(step, &numbered)
}

impl StepRecoveryStore for InMemoryStore {
    fn step_receipt(&self, step: Uuid) -> Result<Option<Uuid>, StoreError> {
        if step.is_nil() {
            return Err(invalid("missing step id"));
        }
        let map = self
            .recovery
            .steps
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let Some(records) = map.get(&step) else {
            return Ok(None);
        };
        let summary = memory_summary(step, records)?;
        Ok(match summary.last.map(|item| item.state) {
            Some(State::Done { receipt }) => Some(receipt),
            _ => None,
        })
    }

    fn step_status(&self, step: Uuid) -> Result<Option<StepStatus>, StoreError> {
        if step.is_nil() {
            return Err(invalid("missing step id"));
        }
        let map = self
            .recovery
            .steps
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let Some(records) = map.get(&step) else {
            return Ok(None);
        };
        Ok(memory_summary(step, records)?.status())
    }

    fn list_steps(&self, filter: StepFilter) -> Result<Vec<StepStatus>, StoreError> {
        let map = self
            .recovery
            .steps
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let mut out = Vec::new();
        for (&step, records) in map.iter() {
            if let Some(status) = memory_summary(step, records)?.status() {
                if filter.matches(&status.state) {
                    out.push(status);
                }
            }
        }
        Ok(out)
    }

    fn lease_is_current(&self, lease: &Lease, now: u64) -> Result<bool, StoreError> {
        if lease.step.is_nil() {
            return Err(invalid("missing step id"));
        }
        let map = self
            .recovery
            .steps
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let Some(records) = map.get(&lease.step) else {
            return Ok(false);
        };
        let summary = memory_summary(lease.step, records)?;
        Ok(matches!(
            summary.last,
            Some(Record {
                at,
                token,
                state: State::Active { expires },
                ..
            }) if token == lease.token && at <= now && now < expires
        ))
    }

    fn claim_step(
        &self,
        step: Uuid,
        effect: Effect,
        now: u64,
        ttl: u64,
    ) -> Result<Claim, StoreError> {
        if step.is_nil() {
            return Err(invalid("missing step id"));
        }
        let expires = validate_interval(now, ttl)?;
        let mut map = self
            .recovery
            .steps
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let records = map.get(&step).map(Vec::as_slice).unwrap_or(&[]);
        let summary = memory_summary(step, records)?;
        match decide_claim(&summary, step, effect, now, expires)? {
            ClaimDecision::Return(claim) => Ok(claim),
            ClaimDecision::Append { record, lease } => {
                if summary.count >= MAX_SLOTS {
                    return Err(invalid("step exhausted"));
                }
                map.entry(step).or_default().push(record);
                Ok(match lease {
                    Some(acquired) => Claim::Acquired(acquired),
                    None => Claim::NeedsReview,
                })
            }
        }
    }

    fn extend_lease(&self, lease: &Lease, now: u64, ttl: u64) -> Result<ExtendLease, StoreError> {
        if lease.step.is_nil() {
            return Err(invalid("missing step id"));
        }
        let candidate_expires = validate_interval(now, ttl)?;
        let mut map = self
            .recovery
            .steps
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let Some(records) = map.get(&lease.step) else {
            return Ok(ExtendLease::Rejected);
        };
        let summary = memory_summary(lease.step, records)?;
        match decide_extend(&summary, lease, now, candidate_expires) {
            ExtendDecision::Rejected => Ok(ExtendLease::Rejected),
            ExtendDecision::Append { record, expires } => {
                if summary.count >= MAX_SLOTS {
                    return Err(invalid("step exhausted"));
                }
                map.entry(lease.step).or_default().push(record);
                Ok(ExtendLease::Extended { expires })
            }
        }
    }

    fn finish_step(&self, lease: &Lease, now: u64, receipt: Uuid) -> Result<Finish, StoreError> {
        if lease.step.is_nil() {
            return Err(invalid("missing step id"));
        }
        if receipt.is_nil() {
            return Err(invalid("missing receipt id"));
        }
        let mut map = self
            .recovery
            .steps
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let Some(records) = map.get(&lease.step) else {
            return Ok(Finish::Rejected);
        };
        let summary = memory_summary(lease.step, records)?;
        match decide_finish(&summary, lease, now, receipt) {
            FinishDecision::Return(result) => Ok(result),
            FinishDecision::Append(record) => {
                if summary.count >= MAX_SLOTS {
                    return Err(invalid("step exhausted"));
                }
                map.entry(lease.step).or_default().push(record);
                Ok(Finish::Recorded)
            }
        }
    }

    fn resolve_review(
        &self,
        step: Uuid,
        now: u64,
        outcome: ReviewOutcome,
    ) -> Result<StepStatus, StoreError> {
        if step.is_nil() {
            return Err(invalid("missing step id"));
        }
        let mut map = self
            .recovery
            .steps
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let records = map.get(&step).map(Vec::as_slice).unwrap_or(&[]);
        let summary = memory_summary(step, records)?;
        let record = decide_resolve(&summary, now, &outcome)?;
        if summary.count >= MAX_SLOTS {
            return Err(invalid("step exhausted"));
        }
        let status = StepStatus {
            step: record.step,
            effect: record.effect,
            updated_at: record.at,
            transitions: summary.count + 1,
            state: StepState::from(&record.state),
        };
        map.entry(step).or_default().push(record);
        Ok(status)
    }

    fn prune_completed(&self, before: u64) -> Result<usize, StoreError> {
        let mut map = self
            .recovery
            .steps
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let mut to_remove = Vec::new();
        for (&step, records) in map.iter() {
            let summary = memory_summary(step, records)?;
            if matches!(
                summary.last,
                Some(Record {
                    at,
                    state: State::Done { .. },
                    ..
                }) if at < before
            ) {
                to_remove.push(step);
            }
        }
        for step in &to_remove {
            map.remove(step);
        }
        Ok(to_remove.len())
    }
}
