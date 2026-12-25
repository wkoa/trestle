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

## Offline checks

Run `cargo test -p agent-runtime-core -p trestle-agent-cli` from the workspace.
The deterministic replay tests need no external service. Process tests on
Unix use a local fixture for cancellation, failure and invalid records.
