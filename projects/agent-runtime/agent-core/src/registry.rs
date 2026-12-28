//! In-process attempt ownership. No persistence, leases or authorization.

use crate::Cancellation;
use std::{
    collections::{btree_map::Entry, BTreeMap},
    fmt,
    sync::{Arc, Mutex},
};
use thiserror::Error;

type Group<K> = BTreeMap<K, Arc<Cancellation>>;

/// Clones share the same live attempts. The host supplies both the cancellation
/// scope and the unique key within it. Keys must have stable, consistent ordering.
pub struct AttemptRegistry<S, K>(Arc<Mutex<BTreeMap<S, Group<K>>>>);

impl<S, K> Clone for AttemptRegistry<S, K> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<S, K> Default for AttemptRegistry<S, K> {
    fn default() -> Self {
        Self(Arc::default())
    }
}

impl<S, K> fmt::Debug for AttemptRegistry<S, K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttemptRegistry").finish_non_exhaustive()
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RegistrationError {
    #[error("attempt already active")]
    Duplicate,
    #[error("registry unavailable")]
    Unavailable,
}

/// Hold this guard for the entire attempt. Dropping it retires only its own
/// registration and does not signal cancellation or attest to completion.
#[must_use = "dropping the guard retires this attempt"]
pub struct Registration<S: Ord, K: Ord> {
    registry: AttemptRegistry<S, K>,
    scope: S,
    key: K,
    token: Arc<Cancellation>,
}

impl<S: Ord, K: Ord> fmt::Debug for Registration<S, K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Registration").finish_non_exhaustive()
    }
}

impl<S: Ord, K: Ord> Registration<S, K> {
    pub fn cancellation(&self) -> &Cancellation {
        &self.token
    }
}

impl<S: Ord + Clone, K: Ord + Clone> AttemptRegistry<S, K> {
    /// Reject duplicates without changing the original worker's signal.
    pub fn register(&self, scope: S, key: K) -> Result<Registration<S, K>, RegistrationError> {
        let mut groups = self.0.lock().map_err(|_| RegistrationError::Unavailable)?;
        let group = groups.entry(scope.clone()).or_default();
        let Entry::Vacant(slot) = group.entry(key.clone()) else {
            return Err(RegistrationError::Duplicate);
        };
        let token = Arc::new(Cancellation::default());
        slot.insert(Arc::clone(&token));
        Ok(Registration {
            registry: self.clone(),
            scope,
            key,
            token,
        })
    }
}

impl<S: Ord, K> AttemptRegistry<S, K> {
    /// Detach all current attempts in the scope, then wake them outside the lock.
    /// New registrations are independent. Signals are cooperative, not a join.
    pub fn cancel_scope(&self, scope: &S) {
        let group = self
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(scope);
        if let Some(group) = group {
            for token in group.into_values() {
                token.cancel();
            }
        }
    }

    /// Signal every attempt present at the snapshot, keeping the registry reusable.
    pub fn cancel_all(&self) {
        let groups = std::mem::take(&mut *self.0.lock().unwrap_or_else(|e| e.into_inner()));
        for group in groups.into_values() {
            for token in group.into_values() {
                token.cancel();
            }
        }
    }
}

impl<S: Ord, K: Ord> Drop for Registration<S, K> {
    fn drop(&mut self) {
        let Ok(mut groups) = self.registry.0.lock() else {
            return;
        };
        if let Some(group) = groups.get_mut(&self.scope) {
            if group
                .get(&self.key)
                .is_some_and(|now| Arc::ptr_eq(now, &self.token))
            {
                group.remove(&self.key);
                if group.is_empty() {
                    groups.remove(&self.scope);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_drop_does_not_retire_successor() -> Result<(), RegistrationError> {
        let jobs = AttemptRegistry::default();
        let old = jobs.register("scope-a", "alpha")?;
        let sibling = jobs.register("scope-a", "beta")?;
        let other = jobs.register("scope-b", "alpha")?;
        let printed = format!("{jobs:?} {old:?}");
        assert!(!printed.contains("scope-a") && !printed.contains("alpha"));
        jobs.clone().cancel_scope(&"scope-a");
        assert!(old.cancellation().is_cancelled() && sibling.cancellation().is_cancelled());
        assert!(!other.cancellation().is_cancelled());
        let next = jobs.register("scope-a", "alpha")?;
        drop(old);
        assert!(matches!(
            jobs.register("scope-a", "alpha"),
            Err(RegistrationError::Duplicate)
        ));
        assert!(!next.cancellation().is_cancelled());
        jobs.cancel_all();
        assert!(other.cancellation().is_cancelled() && next.cancellation().is_cancelled());
        Ok(())
    }

    #[test]
    fn concurrent_workers_have_one_winner() -> Result<(), RegistrationError> {
        let jobs = AttemptRegistry::default();
        let start = std::sync::Barrier::new(8);
        std::thread::scope(|threads| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    threads.spawn(|| {
                        start.wait();
                        jobs.register(7, 11)
                    })
                })
                .collect();
            let results: Vec<_> = handles.into_iter().map(|h| h.join()).collect();
            assert_eq!(results.iter().filter(|r| matches!(r, Ok(Ok(_)))).count(), 1);
            assert_eq!(
                results
                    .iter()
                    .filter(|r| matches!(r, Ok(Err(RegistrationError::Duplicate))))
                    .count(),
                7
            );
        });
        let again = jobs.register(7, 11)?;
        assert!(!again.cancellation().is_cancelled());
        Ok(())
    }
}
