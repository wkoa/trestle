# Workgraph

> **Status**: Stable (`1.0.0 GA`) — Pure-Rust typed entity URIs (`workgraph://<kind>/<id>`), bidirectional dual-representation Markdown/Block documents with atomic optimistic-concurrency patching, validated Agent-Native interactive IM cards, in-memory `WorkspaceGraph` backlink index, scoped provenance pointers, non-executing intent drafts, authenticated source revocation projection, versioned owner goal-chain review, and detached cryptographic `authority_log` anti-rollback verification are implemented and tested.

An independent, clean-room **Agent-Native Workspace Collaboration Schema** written in pure Rust (`MIT OR Apache-2.0`) with zero dependencies on other Trestle sub-projects.

## Core Concepts

- **Unified Entity Graph (`EntityRef`, `EntityKind`)**: Every workspace object — messages, threads, documents, blocks, tasks, SOPs, SOP runs, approvals, managed endpoints, and interactive cards — shares a canonical URI (`workgraph://<kind>/<id>`) with strict character, length, traversal (`..`), leading/trailing dot, and Windows reserved device-name validation.
- **Bidirectional Dual-Representation Documents (`Document`, `Block`, `DocumentPatch`)**:
  - Documents store typed blocks (`Heading`, `Paragraph`, `ChecklistItem`, `CodeFence`, `Callout`, `EntityEmbed`) with stable block IDs for atomic, optimistic-concurrency agent patches (`expected_revision`, checked revision increments, non-empty patch validation).
  - Safe Markdown rendering computes dynamic backtick fence lengths for nested code blocks, prefixes every line of multi-line GFM callouts (`> [!NOTE]` / `> [!WARNING]` / `> [!CAUTION]`), and escapes link delimiters in embedded captions.
  - Deterministic `Document::from_markdown` parses Markdown back into validated blocks with stable sequential IDs (`b1`, `b2`, ...) or preserves exact block IDs via optional `<!-- wg:block:<id> -->` anchor comments (`render_markdown_with_anchors`).
- **Interactive Collaboration Cards (`InteractiveCard`)**: Strictly validated IM card payloads for HITL approval requests (canonical risk tiers, hex digests, positive expiry), live SOP progress (step bounds and non-empty suspended steps), and structured agent edit proposals (`base_revision >= 1`).
- **Pure-Rust Entity Index (`WorkspaceGraph`)**: In-memory document and card store supporting atomic `apply_document_patch` updates and bidirectional `outgoing_refs` / `incoming_refs` backlink queries across embedded document entities and interactive cards.

## Crates

- `workgraph-schema`: Entity URI parser/validator (`entity`), bidirectional Markdown/Block document engine (`document`), interactive IM card validator (`card`), error types (`error`), and pure-Rust entity backlink index (`graph`).

## Quickstart

```bash
# Run the end-to-end Agent-Native workspace collaboration flow
cargo run -p workgraph-schema --example workspace_flow

# Run all schema, Markdown round-trip, patch, card, and graph tests
cargo test -p workgraph-schema

# Verify rustdoc and doctests
RUSTDOCFLAGS="-D warnings" cargo doc -p workgraph-schema --no-deps
```

## Entity compatibility

Projects, immutable deliverables and email use `project`, `artifact` and
`mail` URI segments. Existing segments, including chat `message`, are
unchanged. Clients matching `EntityKind` exhaustively must handle these
three new variants before adopting this revision.

The optional `provenance::Pointer` wrapper retains origin scope, revision,
and deletion metadata without changing existing entity URIs. Reads require an
authenticated scope and a host that checks object access independently; a
legacy pointer requires trusted containing scope. The wrapper does not grant
permission. Stale, deleted and unauthorized pointers return no content.

`intent::IntentDraft` distinguishes note, reminder, check and delegation
candidates with unresolved fields. It is a read-only interpretation, not
consent or an executable tool call.

## Evidence review in 1.4.0

An individual source audit cannot detect a citation omitted from a report.
Before composition the host independently freezes a nonempty set of scoped,
versioned references and the journal generation. At each delivery, use
`RevocationGraph::review_evidence` with that inventory, the proposed citations,
the independently trusted current head and a fresh visibility check.
Only `EvidenceState::Current` has exact coverage and usable, visible ancestry.
`Unavailable` indicates a fully visible set with a withdrawn, expired,
superseded or otherwise unusable dependency. Missing, hidden and inconsistent
inputs yield `Unknown`. Both outcomes block use without identifying hidden
sources. A new journal generation requires a new inventory.

The review shares the existing projection and requires no stored schema change.
It checks citation coverage and lineage only. Hosts separately verify payload
access and substantive support for claims. Recheck on changes to access or data.
