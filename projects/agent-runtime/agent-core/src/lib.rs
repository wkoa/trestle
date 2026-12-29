//! Transport-neutral contracts for a bounded, cancellable task. A result is a
//! candidate artifact. Deciding whether to accept it belongs to the host.

pub mod delegation;
mod limits;
pub mod local;
mod registry;

pub use limits::CallBudget;
pub use registry::{AttemptRegistry, Registration, RegistrationError};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::{fmt, future::Future, num::NonZeroU32, pin::Pin, sync::Arc};
use thiserror::Error;
use tokio::sync::watch;
use uuid::Uuid;

/// Each new assignment gets a distinct attempt, even when the run stays the same.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Attempt {
    pub run_id: Uuid,
    pub number: NonZeroU32,
}

/// Descriptive only. The host still has to authorize each invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    Draft,
    ReadSelectedSources,
    RequestTool,
}

/// A single bounded unit. The host chooses the allowed data, never the executor.
#[derive(Clone)]
pub struct Request {
    pub attempt: Attempt,
    pub input: String,
    pub timeout: std::time::Duration,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("attempt", &self.attempt)
            .field("input_bytes", &self.input.len())
            .field("timeout", &self.timeout)
            .finish()
    }
}

#[derive(Debug)]
struct CancellationNode {
    parent: Option<Arc<CancellationNode>>,
    tx: watch::Sender<bool>,
}

/// Both the initiating task and the worker may hold a handle.
/// Cancellation is sticky, including before a worker subscribes.
/// Child tokens created via [`Cancellation::child`] observe ancestor cancellation
/// without cancelling their parent or sibling tokens.
#[derive(Clone, Debug)]
pub struct Cancellation {
    inner: Arc<CancellationNode>,
}

impl Default for Cancellation {
    fn default() -> Self {
        let (tx, _) = watch::channel(false);
        Self {
            inner: Arc::new(CancellationNode { parent: None, tx }),
        }
    }
}

fn wait_any_true<'a>(
    receivers: &'a mut [watch::Receiver<bool>],
) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
    Box::pin(async move {
        match receivers {
            [] => {}
            [single] => {
                let _ = single.wait_for(|flag| *flag).await;
            }
            [first, rest @ ..] => {
                tokio::select! {
                    _ = first.wait_for(|flag| *flag) => {}
                    () = wait_any_true(rest) => {}
                }
            }
        }
    })
}

impl Cancellation {
    /// Derives an independent child cancellation token linked to this token.
    ///
    /// Cancelling the parent immediately cancels the child; cancelling the child
    /// never affects the parent or sibling child tokens.
    pub fn child(&self) -> Self {
        let (tx, _) = watch::channel(self.is_cancelled());
        Self {
            inner: Arc::new(CancellationNode {
                parent: Some(Arc::clone(&self.inner)),
                tx,
            }),
        }
    }

    pub fn cancel(&self) {
        self.inner.tx.send_replace(true);
    }

    pub fn is_cancelled(&self) -> bool {
        let mut current = Some(&self.inner);
        while let Some(node) = current {
            if *node.tx.borrow() {
                return true;
            }
            current = node.parent.as_ref();
        }
        false
    }

    pub async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        let mut receivers = Vec::new();
        let mut current = Some(&self.inner);
        while let Some(node) = current {
            let rx = node.tx.subscribe();
            if *rx.borrow() {
                return;
            }
            receivers.push(rx);
            current = node.parent.as_ref();
        }
        wait_any_true(&mut receivers).await;
    }
}

/// Do not put raw process output, prompts or provider credentials into this enum.
#[derive(Debug, Error, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionError {
    #[error("cancelled")]
    Cancelled,
    #[error("deadline exceeded")]
    Timeout,
    #[error("executor not available")]
    Unavailable,
    #[error("executor failed")]
    Failed,
    #[error("invalid response")]
    InvalidResult,
    #[error("result exceeds configured limit")]
    TooLarge,
}

/// Executor for a single attempt. The string contains a private draft, never
/// an instruction to perform an external action.
#[async_trait]
pub trait Executor: Send + Sync {
    fn capabilities(&self) -> &[Capability];
    async fn execute(
        &self,
        request: &Request,
        stop: Cancellation,
    ) -> Result<String, ExecutionError>;
}

/// State changes are scoped to one attempt. The content itself is stored by
/// the host, which can quarantine late outputs separately.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EventKind {
    Started,
    Progress { completed: u32, total: NonZeroU32 },
    DraftReady { artifact_id: Uuid },
    Failed { reason: ExecutionError },
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub attempt: Attempt,
    pub seq: u64,
    pub kind: EventKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    Applied,
    Duplicate,
    /// A stale lease or an output after a terminal event.
    Quarantine,
    /// An event was missed. Fetch the missing prefix before proceeding.
    Gap,
    Invalid,
}

/// Deterministic event reducer. Hosts should persist the accepted event prefix
/// alongside the attempt. Replaying it does not call the executor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lifecycle {
    attempt: Attempt,
    seq: u64,
    last: Option<EventKind>,
}

impl Lifecycle {
    pub fn new(attempt: Attempt) -> Self {
        Self {
            attempt,
            seq: 0,
            last: None,
        }
    }
    pub fn last(&self) -> Option<&EventKind> {
        self.last.as_ref()
    }
    pub fn seq(&self) -> u64 {
        self.seq
    }
    pub fn is_terminal(&self) -> bool {
        matches!(
            self.last,
            Some(EventKind::DraftReady { .. } | EventKind::Failed { .. } | EventKind::Cancelled)
        )
    }
    pub fn apply(&mut self, event: &Event) -> Disposition {
        if self.attempt != event.attempt {
            return Disposition::Quarantine;
        }
        if event.seq == 0 {
            return Disposition::Invalid;
        }
        if event.seq == self.seq && self.last.as_ref() != Some(&event.kind) {
            return Disposition::Quarantine;
        }
        if event.seq <= self.seq {
            return Disposition::Duplicate;
        }
        if self.is_terminal() {
            return Disposition::Quarantine;
        }
        if Some(event.seq) != self.seq.checked_add(1) {
            return Disposition::Gap;
        }
        match &event.kind {
            EventKind::Cancelled => {}
            EventKind::Started if self.last.is_none() => {}
            EventKind::Started => return Disposition::Invalid,
            _ if self.last.is_none() => return Disposition::Invalid,
            EventKind::Progress { completed, total } if *completed > total.get() => {
                return Disposition::Invalid
            }
            EventKind::DraftReady { artifact_id } if artifact_id.is_nil() => {
                return Disposition::Invalid
            }
            _ => {}
        }
        self.seq = event.seq;
        self.last = Some(event.kind.clone());
        Disposition::Applied
    }
}

/// Minimal deterministic fake for hosts exercising success and failure paths.
#[derive(Clone)]
pub struct ReplayExecutor(pub Result<String, ExecutionError>);
impl fmt::Debug for ReplayExecutor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReplayExecutor(..)")
    }
}

#[async_trait]
impl Executor for ReplayExecutor {
    fn capabilities(&self) -> &[Capability] {
        &[Capability::Draft]
    }
    async fn execute(
        &self,
        request: &Request,
        stop: Cancellation,
    ) -> Result<String, ExecutionError> {
        if stop.is_cancelled() {
            return Err(ExecutionError::Cancelled);
        }
        if request.timeout.is_zero() {
            return Err(ExecutionError::Timeout);
        }
        self.0.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attempt() -> Attempt {
        Attempt {
            run_id: Uuid::new_v4(),
            number: NonZeroU32::MIN,
        }
    }

    #[tokio::test]
    async fn cancellation_is_observable_before_and_during_execution() {
        let req = Request {
            attempt: attempt(),
            input: "private".into(),
            timeout: std::time::Duration::from_secs(1),
        };
        let c = Cancellation::default();
        let listener = c.clone();
        let wait = tokio::spawn(async move { listener.cancelled().await });
        let ok = ReplayExecutor(Ok("draft".into()));
        assert_eq!(ok.execute(&req, c.clone()).await, Ok("draft".into()));
        assert_eq!(
            ReplayExecutor(Err(ExecutionError::Failed))
                .execute(&req, c.clone())
                .await,
            Err(ExecutionError::Failed)
        );
        c.cancel();
        c.cancel();
        assert!(wait.await.is_ok());
        c.cancelled().await;
        assert_eq!(ok.execute(&req, c).await, Err(ExecutionError::Cancelled));
        assert!(!format!("{req:?}").contains("private"));
    }

    #[test]
    fn terminal_state_rejects_late_updates_and_old_attempts() -> Result<(), serde_json::Error> {
        let attempt = attempt();
        let mut state = Lifecycle::new(attempt);
        let event = |seq, kind| Event { attempt, seq, kind };
        let start = event(1, EventKind::Started);
        assert_eq!(state.apply(&start), Disposition::Applied);
        assert_eq!(state.apply(&start), Disposition::Duplicate);
        let late = event(
            3,
            EventKind::DraftReady {
                artifact_id: Uuid::new_v4(),
            },
        );
        assert_eq!(state.apply(&late), Disposition::Gap);
        let stop = event(2, EventKind::Cancelled);
        assert_eq!(state.apply(&stop), Disposition::Applied);
        let wire = serde_json::to_vec(&late)?;
        assert_eq!(
            state.apply(&serde_json::from_slice(&wire)?),
            Disposition::Quarantine
        );
        assert_eq!(state.last(), Some(&EventKind::Cancelled));
        let mut next = Lifecycle::new(Attempt {
            number: NonZeroU32::MIN.saturating_add(1),
            ..attempt
        });
        assert_eq!(next.apply(&start), Disposition::Quarantine);
        assert_eq!(next.seq(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn child_cancellation_is_isolated_from_parent_and_siblings() {
        let root = Cancellation::default();
        let child_a = root.child();
        let child_b = root.child();
        let grandchild_b = child_b.child();

        let waiter_b = grandchild_b.clone();
        let handle = tokio::spawn(async move { waiter_b.cancelled().await });

        // Cancelling child_a does not affect root, child_b, or grandchild_b.
        child_a.cancel();
        assert!(child_a.is_cancelled());
        assert!(!root.is_cancelled());
        assert!(!child_b.is_cancelled());
        assert!(!grandchild_b.is_cancelled());

        // Cancelling root propagates synchronously and wakes async waiters on descendants.
        root.cancel();
        assert!(root.is_cancelled());
        assert!(child_b.is_cancelled());
        assert!(grandchild_b.is_cancelled());
        assert!(handle.await.is_ok());

        // A child created from an already-cancelled parent starts cancelled.
        assert!(root.child().is_cancelled());
    }
}
