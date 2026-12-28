# Reusable execution and review contracts

These proposals are open for evaluation after the 1.0.0 baseline. None changes a published API or release commitment. See the [dependency graph](ARCHITECTURE.md) and [workspace checks](../AGENTS.md).

## What belongs here

An application decides which roles participate, who owns a source, which model to use, what counts as an acceptable report, and when to notify someone. A reusable library should be able to exercise its contract with synthetic data, a fake clock and a local test executor. It should have no knowledge of accounts, classroom workflows, household records or provider credentials.

| Candidate | Existing capability | Proposed increment | Acceptance test |
| --- | --- | --- | --- |
| TR-A1 · Bounded attempts | [Agent Runtime](../projects/agent-runtime/README.md) scopes execution, events and cancellation to an attempt. | Evaluate a caller-supplied turn budget with explicit stop, wait and resume events. The caller chooses roles and tools. | Use two independent executors. Exhausting the budget starts no more work. A late event from a cancelled attempt cannot complete its successor. Replay accepts only valid ordering. |
| TR-A2 · Recoverable steps | [Waybook](../projects/waybook/README.md) runs steps with retries, trace and checkpoint storage. | Explore expiring claims, fenced completion and durable receipts for restartable work. Keep the executor abstract. A checkpoint alone does not guarantee safe redelivery. | Kill a worker after claim and again after a side effect but before receipt. Reclaim read-only work once. Reject a stale claim. Require reconciliation for an uncertain write. Never infer that an external write failed solely from a timeout. |
| TR-A3 · Evidence and evaluation | [Workgraph](../projects/workgraph/README.md) represents versioned entities and provenance. [Waybook Eval](../projects/waybook/waybook-eval/) supports governed replay. | First test whether the existing types suffice for revision references and held-out comparisons. Add fields only where a fixture demonstrates a gap. | Revoking a source invalidates its use. Changing the candidate leaves the frozen baseline intact. Missing evidence stays unknown. Replay cannot approve a change. |

## Admission and release

1. Demonstrate an unmet need with two independent callers or stand-alone fixtures. If the existing API suffices, keep the integration downstream.
2. Extend the smallest relevant project. Keep Workgraph, Cordon and Agent Runtime independent. Waybook core uses an executor trait. Only the optional [Waybook–Cordon adapter](../projects/waybook/waybook-cordon/) may bridge the two. A host composes the pieces.
3. Test cancellation, duplicate delivery, conflict, and compatibility with persisted records. Run the workspace checks including the dependency DAG. Document migration and rollback before accepting an incompatible change.
4. Review and publish the library independently. Consumers opt into an immutable revision, update their own lockfiles, and run integration tests. Reverting a consumer pin must leave durable receipts intact.

No new service, database, mandatory dependency or model is selected by this plan.
