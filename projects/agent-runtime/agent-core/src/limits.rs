//! Per-turn accounting shared by all execution paths.

/// A non-cloneable count of attempts. Use one value for both primary and
/// fallback execution. Authorization and durable accounting belong to the host.
#[derive(Debug)]
pub struct CallBudget {
    limit: u16,
    used: u16,
}

impl CallBudget {
    /// Bound this turn by both the host limit and the remaining session quota.
    pub fn new(turn_limit: u16, session_remaining: u16) -> Self {
        Self {
            limit: turn_limit.min(session_remaining),
            used: 0,
        }
    }

    pub fn used(&self) -> u16 {
        self.used
    }

    pub fn remaining(&self) -> u16 {
        self.limit - self.used
    }

    /// Charge before dispatch. A failed attempt still consumes one call.
    #[must_use]
    pub fn try_charge(&mut self) -> bool {
        if self.remaining() == 0 {
            return false;
        }
        self.used += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_and_fallback_share_one_limit() {
        let mut budget = CallBudget::new(2, 24);
        assert!(budget.try_charge()); // unsuccessful attempt
        assert!(budget.try_charge()); // second entry in same batch
        assert_eq!(budget.remaining(), 0);
        assert!(!budget.try_charge()); // fallback
        assert_eq!(budget.used(), 2);
    }

    #[test]
    fn session_clamps_and_exhaustion_is_sticky() {
        for left in [0, 1, 3, u16::MAX] {
            let mut budget = CallBudget::new(u16::MAX, left);
            for _ in 0..left {
                assert!(budget.try_charge());
            }
            assert!(!budget.try_charge());
            assert_eq!(budget.used(), left);
            assert_eq!(budget.remaining(), 0);
        }
        assert!(!CallBudget::new(0, u16::MAX).try_charge());
    }
}
