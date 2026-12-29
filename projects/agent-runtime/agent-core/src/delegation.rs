// SPDX-License-Identifier: MIT OR Apache-2.0
//! Host-side dispatch and completion gates for a bounded group of workers.
//! Tickets identify attempts, not users or permissions to execute actions.

use crate::{Attempt, CallBudget, Cancellation, Capability};
use std::{
    collections::BTreeMap,
    fmt,
    num::NonZeroU32,
    sync::{Arc, Mutex},
};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DelegateError {
    #[error("group is paused")]
    Paused,
    #[error("group was cancelled")]
    Cancelled,
    #[error("attempt budget exhausted")]
    Exhausted,
    #[error("delegation depth exceeded")]
    Depth,
    #[error("empty or expanded capability set")]
    Scope,
    #[error("unknown or completed attempt")]
    Stale,
    #[error("children are still active")]
    PendingChildren,
    #[error("already in the requested state")]
    InvalidTransition,
}

#[derive(Debug)]
struct Active {
    parent: Option<NonZeroU32>,
    children: u16,
    dropped: bool,
}

type ActiveTable = Arc<Mutex<BTreeMap<NonZeroU32, Active>>>;

fn remove_and_cascade(active: &mut BTreeMap<NonZeroU32, Active>, mut number: NonZeroU32) {
    while let Some(node) = active.remove(&number) {
        let Some(parent_id) = node.parent else {
            break;
        };
        let should_cascade = match active.get_mut(&parent_id) {
            Some(parent) => {
                parent.children = parent.children.saturating_sub(1);
                parent.dropped && parent.children == 0
            }
            None => false,
        };
        if should_cascade {
            number = parent_id;
        } else {
            break;
        }
    }
}

/// Keep this opaque ticket at the host. Give the worker only the attempt
/// identity, selected input and signal. Dropping a ticket releases its
/// pending count cleanly (allowing its parent to finish) without refunding budget.
#[must_use]
pub struct Ticket {
    attempt: Attempt,
    scope: Vec<Capability>,
    depth: u8,
    stop: Cancellation,
    active: ActiveTable,
}

impl fmt::Debug for Ticket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ticket")
            .field("attempt", &self.attempt)
            .field("scope", &self.scope)
            .field("depth", &self.depth)
            .finish_non_exhaustive()
    }
}

impl Ticket {
    pub fn attempt(&self) -> Attempt {
        self.attempt
    }

    pub fn capabilities(&self) -> &[Capability] {
        &self.scope
    }

    /// Cooperative stop signal scoped to this ticket and its descendants.
    ///
    /// Cancelling this ticket cancels its own children without poisoning
    /// parent or sibling tickets. Cancelling an ancestor or the group
    /// propagates downward into this token.
    pub fn cancellation(&self) -> Cancellation {
        self.stop.clone()
    }

    /// Cancels only this ticket and any children delegated beneath it.
    pub fn cancel(&self) {
        self.stop.cancel();
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        let should_remove = match active.get_mut(&self.attempt.number) {
            Some(node) => {
                node.dropped = true;
                node.children == 0
            }
            None => false,
        };
        if should_remove {
            remove_and_cascade(&mut active, self.attempt.number);
        }
    }
}

fn distinct(scope: &[Capability]) -> Vec<Capability> {
    let mut unique = Vec::new();
    for &cap in scope {
        if !unique.contains(&cap) {
            unique.push(cap);
        }
    }
    unique
}

/// In-process coordinator. The host serializes transitions and independently
/// verifies the worker, resource access and evidence before using a result.
#[derive(Debug)]
pub struct Delegations {
    id: Uuid,
    budget: CallBudget,
    max_depth: u8,
    scope: Vec<Capability>,
    active: ActiveTable,
    paused: bool,
    stop: Cancellation,
}

impl Delegations {
    /// Top-level assignments have depth one. Zero limits disable dispatch.
    pub fn new(max_attempts: u16, max_depth: u8, root: &[Capability]) -> Self {
        Self {
            id: Uuid::new_v4(),
            budget: CallBudget::new(max_attempts, max_attempts),
            max_depth,
            scope: distinct(root),
            active: Arc::new(Mutex::new(BTreeMap::new())),
            paused: false,
            stop: Cancellation::default(),
        }
    }

    pub fn remaining(&self) -> u16 {
        self.budget.remaining()
    }

    /// Returns the number of currently live (un-finished, un-dropped) tickets in this group.
    pub fn active_count(&self) -> usize {
        let active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        active.values().filter(|node| !node.dropped).count()
    }

    fn ready_for_dispatch(&self) -> Result<(), DelegateError> {
        if self.stop.is_cancelled() {
            return Err(DelegateError::Cancelled);
        }
        if self.paused {
            return Err(DelegateError::Paused);
        }
        Ok(())
    }

    fn check_active<'a>(
        &self,
        active: &'a BTreeMap<NonZeroU32, Active>,
        ticket: &Ticket,
    ) -> Result<&'a Active, DelegateError> {
        if ticket.attempt.run_id != self.id {
            return Err(DelegateError::Stale);
        }
        active
            .get(&ticket.attempt.number)
            .filter(|node| !node.dropped)
            .ok_or(DelegateError::Stale)
    }

    /// Charge each admitted assignment once, even on worker failure.
    /// Children must name an active, uncancelled parent in this group and narrow
    /// or preserve its scope. Only the host may create top-level assignments.
    pub fn delegate(
        &mut self,
        parent: Option<&Ticket>,
        requested: &[Capability],
    ) -> Result<Ticket, DelegateError> {
        self.ready_for_dispatch()?;
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        let (depth, scope, child_stop) = if let Some(p) = parent {
            self.check_active(&active, p)?;
            if p.cancellation().is_cancelled() {
                return Err(DelegateError::Cancelled);
            }
            (p.depth, p.capabilities(), p.stop.child())
        } else {
            (0, self.scope.as_slice(), self.stop.child())
        };
        if depth >= self.max_depth {
            return Err(DelegateError::Depth);
        }
        if requested.is_empty() || !requested.iter().all(|cap| scope.contains(cap)) {
            return Err(DelegateError::Scope);
        }
        if !self.budget.try_charge() {
            return Err(DelegateError::Exhausted);
        }
        // The total number of admitted nodes is bounded by u16::MAX.
        let number =
            NonZeroU32::new(u32::from(self.budget.used())).ok_or(DelegateError::Exhausted)?;
        let parent_num = parent.map(|p| p.attempt.number);
        if let Some(key) = parent_num {
            active.get_mut(&key).ok_or(DelegateError::Stale)?.children += 1;
        }
        active.insert(
            number,
            Active {
                parent: parent_num,
                children: 0,
                dropped: false,
            },
        );
        Ok(Ticket {
            attempt: Attempt {
                run_id: self.id,
                number,
            },
            scope: distinct(requested),
            depth: depth + 1,
            stop: child_stop,
            active: Arc::clone(&self.active),
        })
    }

    /// Retire an assignment on success or failure. Allowed even while the group
    /// is paused so already-running work drains cleanly without deadlocking.
    /// A successful transition does not endorse the content of a draft or
    /// authorize a side effect.
    pub fn finish(&mut self, ticket: &Ticket) -> Result<(), DelegateError> {
        if self.stop.is_cancelled() {
            return Err(DelegateError::Cancelled);
        }
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        let node = self.check_active(&active, ticket)?;
        if node.children != 0 {
            return Err(DelegateError::PendingChildren);
        }
        remove_and_cascade(&mut active, ticket.attempt.number);
        Ok(())
    }

    /// Hold new dispatch via [`Self::delegate`] while allowing already-running
    /// tickets to complete cleanly via [`Self::finish`].
    pub fn pause(&mut self) -> Result<(), DelegateError> {
        self.set_paused(true)
    }

    pub fn resume(&mut self) -> Result<(), DelegateError> {
        self.set_paused(false)
    }

    fn set_paused(&mut self, value: bool) -> Result<(), DelegateError> {
        if self.stop.is_cancelled() {
            return Err(DelegateError::Cancelled);
        }
        if self.paused == value {
            return Err(DelegateError::InvalidTransition);
        }
        self.paused = value;
        Ok(())
    }

    /// Permanently fence this group's tickets and signal running workers.
    pub fn cancel(&mut self) {
        self.stop.cancel();
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        active.clear();
    }
}

impl Drop for Delegations {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Executor, ReplayExecutor, Request};
    use std::time::Duration;
    use Capability::{Draft, ReadSelectedSources};

    #[tokio::test]
    async fn two_workers_share_budget_and_pause_holds_dispatch_without_blocking_finish(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut group = Delegations::new(2, 2, &[Draft, ReadSelectedSources]);
        let author = ReplayExecutor(Ok("candidate".into()));
        let reviewer = ReplayExecutor(Ok("feedback".into()));
        let first = group.delegate(None, author.capabilities())?;
        let request = |ticket: &Ticket, input| Request {
            attempt: ticket.attempt(),
            input,
            timeout: Duration::from_secs(1),
        };
        let draft = author
            .execute(&request(&first, "summarize".into()), first.cancellation())
            .await?;
        assert!(matches!(
            group.delegate(Some(&first), &[ReadSelectedSources]),
            Err(DelegateError::Scope)
        ));
        group.pause()?;
        assert!(matches!(
            group.delegate(Some(&first), &[Draft]),
            Err(DelegateError::Paused)
        ));
        assert_eq!(group.remaining(), 1);
        group.resume()?;
        let second = group.delegate(Some(&first), reviewer.capabilities())?;
        assert_ne!(first.attempt(), second.attempt());
        assert_eq!(group.finish(&first), Err(DelegateError::PendingChildren));
        assert_eq!(
            reviewer
                .execute(&request(&second, draft), second.cancellation())
                .await?,
            "feedback"
        );
        // Pause holds new dispatches while allowing already-running work to finish cleanly.
        group.pause()?;
        assert!(matches!(
            group.delegate(None, &[Draft]),
            Err(DelegateError::Paused)
        ));
        group.finish(&second)?;
        assert_eq!(group.finish(&second), Err(DelegateError::Stale));
        group.finish(&first)?;
        group.resume()?;
        assert!(matches!(
            group.delegate(None, &[Draft]),
            Err(DelegateError::Exhausted)
        ));
        Ok(())
    }

    #[test]
    fn sticky_stop_rejects_late_results_and_foreign_tickets() -> Result<(), DelegateError> {
        let mut a = Delegations::new(3, 1, &[Draft]);
        let mut b = Delegations::new(2, 2, &[Draft]);
        let old = a.delegate(None, &[Draft])?;
        let live = b.delegate(None, &[Draft])?;
        assert!(matches!(
            a.delegate(Some(&old), &[Draft]),
            Err(DelegateError::Depth)
        ));
        assert!(matches!(
            b.delegate(Some(&old), &[Draft]),
            Err(DelegateError::Stale)
        ));
        assert_eq!(b.finish(&old), Err(DelegateError::Stale));
        a.pause()?;
        a.cancel();
        assert!(old.cancellation().is_cancelled());
        assert!(!live.cancellation().is_cancelled());
        assert_eq!(a.resume(), Err(DelegateError::Cancelled));
        assert_eq!(a.finish(&old), Err(DelegateError::Cancelled));
        assert!(matches!(
            a.delegate(None, &[Draft]),
            Err(DelegateError::Cancelled)
        ));
        b.finish(&live)?;
        assert!(matches!(
            b.delegate(Some(&live), &[Draft]),
            Err(DelegateError::Stale)
        ));
        assert!(matches!(b.delegate(None, &[]), Err(DelegateError::Scope)));
        assert_eq!(b.remaining(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn cancelling_one_child_does_not_poison_siblings_or_parent(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut group = Delegations::new(5, 3, &[Draft, ReadSelectedSources]);
        let parent = group.delegate(None, &[Draft, ReadSelectedSources])?;
        let child_a = group.delegate(Some(&parent), &[Draft])?;
        let child_b = group.delegate(Some(&parent), &[Draft])?;
        let grandchild_a = group.delegate(Some(&child_a), &[Draft])?;

        let grandchild_waiter = grandchild_a.cancellation();
        let wait_handle = tokio::spawn(async move { grandchild_waiter.cancelled().await });

        // Cancelling child_a cancels child_a and grandchild_a, NOT parent or child_b!
        child_a.cancellation().cancel();
        assert!(child_a.cancellation().is_cancelled());
        assert!(grandchild_a.cancellation().is_cancelled());
        assert!(wait_handle.await.is_ok());
        assert!(!parent.cancellation().is_cancelled());
        assert!(!child_b.cancellation().is_cancelled());

        // Cancelled parent cannot delegate new children.
        assert!(matches!(
            group.delegate(Some(&child_a), &[Draft]),
            Err(DelegateError::Cancelled)
        ));

        // Sibling child_b continues executing and finishes cleanly.
        let sibling_exec = ReplayExecutor(Ok("sibling-ok".into()));
        let req = Request {
            attempt: child_b.attempt(),
            input: "work".into(),
            timeout: Duration::from_secs(1),
        };
        assert_eq!(
            sibling_exec.execute(&req, child_b.cancellation()).await?,
            "sibling-ok"
        );
        group.finish(&grandchild_a)?;
        group.finish(&child_a)?;
        group.finish(&child_b)?;
        group.finish(&parent)?;
        assert_eq!(group.active_count(), 0);
        Ok(())
    }

    #[test]
    fn dropped_tickets_release_pending_counts_without_refunding_budget() -> Result<(), DelegateError>
    {
        let mut group = Delegations::new(4, 3, &[Draft]);
        let parent = group.delegate(None, &[Draft])?;
        {
            let child = group.delegate(Some(&parent), &[Draft])?;
            assert_eq!(group.active_count(), 2);
            assert_eq!(group.finish(&parent), Err(DelegateError::PendingChildren));
            drop(child);
        }
        // Dropping child released parent's pending child count without refunding budget.
        assert_eq!(group.remaining(), 2);
        assert_eq!(group.active_count(), 1);
        group.finish(&parent)?;
        assert_eq!(group.active_count(), 0);

        // Parent dropped before child finishes cascades cleanup when child completes.
        let outer = group.delegate(None, &[Draft])?;
        let inner = group.delegate(Some(&outer), &[Draft])?;
        assert_eq!(group.active_count(), 2);
        drop(outer);
        assert_eq!(group.active_count(), 1);
        group.finish(&inner)?;
        assert_eq!(group.active_count(), 0);
        assert!(group
            .active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty());
        Ok(())
    }
}
