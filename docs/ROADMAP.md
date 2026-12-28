# Reusable execution and review contracts

TR-A1 has a first implementation in the 1.1.0 source tree. TR-A2 has an opt-in local step journal in 1.2.0. Distributed scheduling and automatic reconciliation remain out of scope. See the [dependency graph](ARCHITECTURE.md) and [workspace checks](../AGENTS.md).

### 1.3.0 · Agent Runtime

Bound delegation by a shared allowance, depth and parent capabilities. Pause new dispatch, resume and cancel outstanding attempts. A worker cannot complete another group’s ticket. Cancellation is cooperative and does not undo an external effect.

Run `cargo test -p agent-runtime-core delegation` with synthetic data. See [the component documentation](../projects/agent-runtime/README.md).

### 1.4.0 · Workgraph

Recheck frozen evidence against the current journal generation, scoped revisions and dependencies. Revoked sources cannot support a current result. Unavailable information cannot establish validity.

Run `cargo test -p workgraph-schema revocation_graph` with synthetic data. See [the component documentation](../projects/workgraph/README.md).

### 1.5.0 · Waybook Eval

Compare candidate skills on fixed observations against a frozen baseline and distinguish regressions from incomplete evidence. Assessment remains advisory. Neither replay nor a favorable comparison approves a change or applies a rollback.

Run `cargo test -p waybook-eval skill_replay` with synthetic data. See [the component documentation](../projects/waybook/README.md).

## What belongs here

An application decides which roles participate, who owns a source, which model to use, what counts as an acceptable report, and when to notify someone. A reusable library should be able to exercise its contract with synthetic data, a fake clock and a local test executor. It should have no knowledge of accounts, classroom workflows, household records or provider credentials.

| Candidate | Existing capability | Proposed increment | Acceptance test |
| --- | --- | --- | --- |
| TR-A1 · Bounded attempts | [Agent Runtime](../projects/agent-runtime/README.md) scopes execution, events and cancellation to an attempt. | Scoped registrations and shared call limits are implemented. In-memory delegation supports pause and resume. Durable wait events remain open. The caller chooses roles and tools. | Use two independent executors. Exhausting the budget starts no more work. A late event from a cancelled attempt cannot complete its successor. Replay accepts only valid ordering. |
| TR-A2 · Recoverable steps | [Waybook](../projects/waybook/README.md) runs steps with retries, trace and checkpoint storage. | Local expiring claims, fenced completion and durable receipt references are available for new operations. Keep the executor abstract. A checkpoint alone does not guarantee safe redelivery. | Kill a worker after claim and again after a side effect but before receipt. Reclaim read-only work once. Reject a stale claim. Require reconciliation for an uncertain write. Never infer that an external write failed solely from a timeout. |
| TR-A3 · Evidence and evaluation | [Workgraph](../projects/workgraph/README.md) represents versioned entities and provenance. [Waybook Eval](../projects/waybook/waybook-eval/) supports governed replay. | Use the existing revocation journal to recheck versioned evidence and its ancestors. Waybook Eval separately compares frozen observations and rejects incomplete inputs. | Revoking a source invalidates its use. Changing the candidate leaves the frozen baseline intact. Missing evidence stays unknown. Replay cannot approve a change. |

## Admission and release

1. Demonstrate an unmet need with two independent callers or stand-alone fixtures. If the existing API suffices, keep the integration downstream.
2. Extend the smallest relevant project. Keep Workgraph, Cordon and Agent Runtime independent. Waybook core uses an executor trait. Only the optional [Waybook–Cordon adapter](../projects/waybook/waybook-cordon/) may bridge the two. A host composes the pieces.
3. Test cancellation, duplicate delivery, conflict, and compatibility with persisted records. Run the workspace checks including the dependency DAG. Document migration and rollback before accepting an incompatible change.
4. Review and publish the library independently. Consumers opt into an immutable revision, update their own lockfiles, and run integration tests. Reverting a consumer pin must leave durable receipts intact.

No new service, database, mandatory dependency or model is selected by this plan.

## Contract baseline for TR-A1 to TR-A3

The checks below exercise existing boundaries. For local step leases, run `cargo test -p waybook-store --tests` including the child-process loss fixtures. Legacy checkpoints still use the consuming API.

| Contract | Reproduce from the repository root | What a passing check establishes |
| --- | --- | --- |
| Delegated authority | `cargo test -p cordon-core enforces_risk_tiers_scope_intersection_and_single_use_consent` | Effective scopes and consent remain mandatory even when a caller has a separate resource policy engine. |
| Attempt control | `cargo test -p agent-runtime-core terminal_state_rejects_late_updates_and_old_attempts` | A duplicate event, a sequence gap, or an event from an older attempt cannot silently advance the active attempt. |
| Claim exclusivity | `cargo test -p waybook-store fs_store_atomic_claim_prevents_concurrent_double_resume` | Only one of eight concurrent claimants receives the checkpoint. |
| Recovery gap | `cargo test -p waybook-store fs_reopen_distinguishes_suspension_from_a_consumed_claim` | Reopening storage recovers an unclaimed suspension. After claim, reopening without a recorded outcome finds neither a pending checkpoint nor a trace. No process kill or power failure is simulated. |

A host may supply an external policy engine or scheduler. Treat a policy evaluation error as a reason to stop sensitive operations. Recheck identity and authorization before a resumed effect. Assign retry ownership to one layer. Keep execution attempts distinct from durable business receipts. Use synthetic event categories and outcomes for evaluation, with no caller payloads in spans. If the host already provides leases and replay, test that adapter before proposing another scheduler.
