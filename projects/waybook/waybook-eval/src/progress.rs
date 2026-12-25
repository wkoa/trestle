//! Evidence-gated milestones and bounded resource consumption.
//! The host supplies current observations. Rebuild the projection after
//! revocation; a milestone is not authority to execute an action.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ProgressError {
    #[error("invalid or duplicate milestone")]
    InvalidNode,
    #[error("unknown or repeated prerequisite")]
    InvalidDependency,
    #[error("cyclic prerequisites")]
    Cycle,
    #[error("insufficient capacity")]
    Exhausted,
}

/// A count must come from the host's eligible, distinct evidence.
#[derive(Debug, Clone)]
pub struct Milestone<'a> {
    pub key: &'a str,
    pub requires: &'a [&'a str],
    pub observed: u32,
    pub target: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Locked,
    Available,
    Proven,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Progress<'a> {
    pub key: &'a str,
    pub phase: Phase,
    pub missing: Vec<&'a str>,
    pub observed: u32,
    pub target: u32,
}

/// Evaluate in topological order, return the caller's display order.
/// A partial graph never returns partial unlocks.
pub fn evaluate<'a>(nodes: &[Milestone<'a>]) -> Result<Vec<Progress<'a>>, ProgressError> {
    let mut indices = BTreeMap::new();
    let mut pending = Vec::new();
    for (i, n) in nodes.iter().enumerate() {
        if n.key.trim().is_empty()
            || n.key != n.key.trim()
            || n.target == 0
            || indices.insert(n.key, i).is_some()
        {
            return Err(ProgressError::InvalidNode);
        }
        pending.push(n.requires.len());
    }
    let mut children = vec![Vec::new(); nodes.len()];
    let mut ready = Vec::new();
    for (i, n) in nodes.iter().enumerate() {
        let mut seen = BTreeSet::new();
        for k in n.requires {
            if !seen.insert(k) {
                return Err(ProgressError::InvalidDependency);
            }
            children[*indices.get(k).ok_or(ProgressError::InvalidDependency)?].push(i);
        }
        if pending[i] == 0 {
            ready.push(i)
        }
    }
    let mut proven = BTreeSet::new();
    let mut results = vec![None; nodes.len()];
    while let Some(i) = ready.pop() {
        let n = &nodes[i];
        let missing: Vec<_> = n
            .requires
            .iter()
            .copied()
            .filter(|k| !proven.contains(k))
            .collect();
        let phase = if !missing.is_empty() {
            Phase::Locked
        } else if n.observed < n.target {
            Phase::Available
        } else {
            proven.insert(n.key);
            Phase::Proven
        };
        results[i] = Some(Progress {
            key: n.key,
            phase,
            missing,
            observed: n.observed,
            target: n.target,
        });
        for &j in &children[i] {
            pending[j] -= 1;
            if pending[j] == 0 {
                ready.push(j)
            }
        }
    }
    results
        .into_iter()
        .map(|v| v.ok_or(ProgressError::Cycle))
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Allowance {
    pub limit: u32,
    pub used: u32,
}

impl Allowance {
    /// A failed reservation leaves the previous balance unchanged.
    pub fn reserve(&mut self, quantity: u32) -> Result<(), ProgressError> {
        let total = self
            .used
            .checked_add(quantity)
            .filter(|v| *v <= self.limit)
            .ok_or(ProgressError::Exhausted)?;
        self.used = total;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn node(key: &'static str, requires: &'static [&'static str]) -> Milestone<'static> {
        Milestone {
            key,
            requires,
            observed: 1,
            target: 1,
        }
    }
    #[test]
    fn revoke_propagates_even_in_reverse_order() -> Result<(), ProgressError> {
        let mut graph = [
            node("last", &["mid", "root"]),
            node("root", &[]),
            node("mid", &["root"]),
        ];
        assert_eq!(evaluate(&graph)?[0].phase, Phase::Proven);
        graph[1].observed = 0;
        let state = evaluate(&graph)?;
        assert_eq!(state[0].missing, ["mid", "root"]);
        assert_eq!(state[1].phase, Phase::Available);
        assert_eq!(state[2].phase, Phase::Locked);
        Ok(())
    }
    #[test]
    fn rejects_malformed_graph() {
        assert_eq!(
            evaluate(&[node("a", &["b"]), node("b", &["a"])]),
            Err(ProgressError::Cycle)
        );
        assert_eq!(
            evaluate(&[node("a", &["unknown"])]),
            Err(ProgressError::InvalidDependency)
        );
        assert_eq!(
            evaluate(&[node("a", &[]), node("a", &[])]),
            Err(ProgressError::InvalidNode)
        );
    }
    #[test]
    fn no_overdraft_or_wraparound() {
        let mut budget = Allowance { limit: 2, used: 1 };
        assert!(budget.reserve(1).is_ok());
        assert_eq!(budget.reserve(u32::MAX), Err(ProgressError::Exhausted));
        assert_eq!(budget.reserve(1), Err(ProgressError::Exhausted));
        assert_eq!(budget.used, 2);
    }
}
