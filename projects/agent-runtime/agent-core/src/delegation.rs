// SPDX-License-Identifier: MIT OR Apache-2.0
//! Host-side dispatch and completion gates for a bounded group of workers.
//! Tickets identify attempts, not users or permissions to execute actions.

use crate::{Attempt, CallBudget, Cancellation, Capability};
use std::{collections::BTreeMap, num::NonZeroU32};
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

/// Keep this opaque ticket at the host. Give the worker only the attempt
/// identity, selected input and signal. Dropping a ticket refunds no budget.
#[derive(Debug)]
#[must_use]
pub struct Ticket {
    attempt: Attempt,
    scope: Vec<Capability>,
    depth: u8,
    stop: Cancellation,
}

impl Ticket {
    pub fn attempt(&self) -> Attempt {
        self.attempt
    }

    pub fn capabilities(&self) -> &[Capability] {
        &self.scope
    }

    /// Shared cooperative stop signal. Cancelling it stops the entire group.
    pub fn cancellation(&self) -> Cancellation {
        self.stop.clone()
    }
}

#[derive(Debug)]
struct Active {
    parent: Option<NonZeroU32>,
    children: u16,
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
    active: BTreeMap<NonZeroU32, Active>,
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
            active: BTreeMap::new(),
            paused: false,
            stop: Cancellation::default(),
        }
    }

    pub fn remaining(&self) -> u16 {
        self.budget.remaining()
    }

    fn ready(&self) -> Result<(), DelegateError> {
        if self.stop.is_cancelled() {
            return Err(DelegateError::Cancelled);
        }
        if self.paused {
            return Err(DelegateError::Paused);
        }
        Ok(())
    }

    fn check(&self, ticket: &Ticket) -> Result<&Active, DelegateError> {
        if ticket.attempt.run_id != self.id {
            return Err(DelegateError::Stale);
        }
        self.active
            .get(&ticket.attempt.number)
            .ok_or(DelegateError::Stale)
    }

    /// Charge each admitted assignment once, even on worker failure.
    /// Children must name an active parent in this group and narrow or
    /// preserve its scope. Only the host may create top-level assignments.
    pub fn delegate(
        &mut self,
        parent: Option<&Ticket>,
        requested: &[Capability],
    ) -> Result<Ticket, DelegateError> {
        self.ready()?;
        let (depth, scope) = if let Some(p) = parent {
            self.check(p)?;
            (p.depth, p.capabilities())
        } else {
            (0, self.scope.as_slice())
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
        let parent = parent.map(|p| p.attempt.number);
        if let Some(key) = parent {
            self.active
                .get_mut(&key)
                .ok_or(DelegateError::Stale)?
                .children += 1;
        }
        self.active.insert(
            number,
            Active {
                parent,
                children: 0,
            },
        );
        Ok(Ticket {
            attempt: Attempt {
                run_id: self.id,
                number,
            },
            scope: distinct(requested),
            depth: depth + 1,
            stop: self.stop.clone(),
        })
    }

    /// Retire an assignment on success or failure. A successful transition
    /// does not endorse the content of a draft or authorize a side effect.
    pub fn finish(&mut self, ticket: &Ticket) -> Result<(), DelegateError> {
        self.ready()?;
        let node = self.check(ticket)?;
        if node.children != 0 {
            return Err(DelegateError::PendingChildren);
        }
        if let Some(parent) = node.parent {
            self.active
                .get_mut(&parent)
                .ok_or(DelegateError::Stale)?
                .children -= 1;
        }
        self.active.remove(&ticket.attempt.number);
        Ok(())
    }

    /// Hold both dispatch and completion. Already running work may continue.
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
        self.active.clear();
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
    async fn two_workers_share_budget_and_pause_holds_delivery(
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
        group.pause()?;
        assert_eq!(group.finish(&second), Err(DelegateError::Paused));
        group.resume()?;
        group.finish(&second)?;
        assert_eq!(group.finish(&second), Err(DelegateError::Stale));
        group.finish(&first)?;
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
}
