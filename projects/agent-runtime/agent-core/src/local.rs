//! Bounded, advisory local inference. A loopback socket establishes only the
//! first hop. Hosts must not infer process isolation from this descriptor.
use super::{Attempt, Cancellation, ExecutionError};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct LocalProfile {
    pub model: String,
    pub max_input_bytes: usize,
    pub output_tokens: u32,
}

impl LocalProfile {
    pub fn check(&self, text: &str) -> Result<(), ExecutionError> {
        if self.model.trim().is_empty()
            || self.model.len() > 180
            || self.model.chars().any(char::is_control)
            || self.output_tokens == 0
            || self.max_input_bytes == 0
        {
            return Err(ExecutionError::Unavailable);
        }
        if text.len() > self.max_input_bytes {
            return Err(ExecutionError::TooLarge);
        }
        if text.trim().is_empty() {
            return Err(ExecutionError::Failed);
        }
        Ok(())
    }
}

/// Recheck both the attempt and the snapshot at delivery, including after
/// cancellation. A cancelled or stale result cannot become a new suggestion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalTicket {
    pub attempt: Attempt,
    pub revision: u64,
}

impl LocalTicket {
    pub fn deliver<T>(
        &self,
        current: Self,
        stop: &Cancellation,
        candidate: T,
    ) -> Result<T, ExecutionError> {
        if self != &current || stop.is_cancelled() {
            return Err(ExecutionError::Cancelled);
        }
        Ok(candidate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_overflow_and_late_results() {
        let profile = LocalProfile {
            model: "local".into(),
            max_input_bytes: 3,
            output_tokens: 32,
        };
        assert_eq!(profile.check("中文"), Err(ExecutionError::TooLarge));
        assert!(profile.check("中").is_ok());
        let first = LocalTicket {
            attempt: Attempt {
                run_id: uuid::Uuid::new_v4(),
                number: std::num::NonZeroU32::MIN,
            },
            revision: 3,
        };
        let stop = Cancellation::default();
        assert_eq!(first.deliver(first, &stop, 1), Ok(1));
        let late = LocalTicket {
            revision: 4,
            ..first
        };
        assert_eq!(
            first.deliver(late, &stop, 1),
            Err(ExecutionError::Cancelled)
        );
        stop.cancel();
        assert_eq!(
            first.deliver(first, &stop, 1),
            Err(ExecutionError::Cancelled)
        );
    }
}
