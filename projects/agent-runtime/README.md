# Agent Runtime

**Stable (`1.0.0 GA`)** · MIT OR Apache-2.0

Use `agent-runtime-core` to model a draft-producing executor with explicit
attempt identity, bounded time, cooperative cancellation and replayable
progress events. A lifecycle can reject an old attempt, report a sequence
gap or quarantine output arriving after cancellation. The host retains the
accepted event prefix, governs data access and decides whether to accept a draft.

`trestle-agent-cli` is an optional subprocess adapter. Construct it with a
trusted absolute executable path, fixed arguments, a host-owned working
directory and a decoder for that executable's JSON Lines protocol. Only the
selected input travels over stdin. Child environment is empty by default.
Input is limited to 256 KiB and stdout to 2 MiB, 4096 events and 256 KiB per
event. Cancellation and timeout target the direct child. Isolate descendants,
files and network with a host policy before enabling a real executable.

The adapter provides neither a general command interface for end users nor
an OS sandbox. There is no provider dependency. ACP transport is pending.

## Scoped execution in 1.1.0

A host creates one `AttemptRegistry<Scope, Key>` and keeps the returned guard alive while a worker runs. Scope cancellation targets all current attempts in that group. Dropping an old guard cannot retire a replacement even when the key is reused. Cancellation is cooperative. Wait for quiescence separately when required. A registry is process-local and carries no authority to retry an external write.

Create a single `CallBudget` for primary, batched and fallback execution. Offer tools only while capacity remains. Check `try_charge()` before each dispatch, including retries, and persist usage at the host boundary. A final text-only response consumes no tool call. The host still decides which work is allowed.

## Bounded delegation in 1.3.0

A host keeps one `delegation::Delegations` per group and stores its opaque
tickets locally. Every assignment spends one slot from the same budget.
Children inherit at most their active parent's capabilities. The first
assignment has depth one. A parent cannot finish before its children.
Pass the attempt ID and cooperative stop signal to the chosen executor.
Retire each assignment once with `finish`, including failed work.

Pause holds new assignments and completion without interrupting running
workers. Resume requires fresh host authorization before any delivery or
further dispatch. Cancellation fences the entire group permanently. An
executor receiving the group's shared signal can also cancel that group.
The host controls every dispatch, checks resource permissions, matches
results to their intended workers and retains responsibility for approval.
This in-memory coordinator does not restore tickets across a restart.

## Offline checks

Run `cargo test -p agent-runtime-core -p trestle-agent-cli` from the workspace.
The deterministic replay tests need no external service. Process tests on
Unix use a local fixture for cancellation, failure and invalid records.
