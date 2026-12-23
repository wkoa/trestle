# Workgraph

> **Status**: Alpha (`v0.1.0`) — Pure-Rust typed entity URI (`workgraph://<kind>/<id>`), dual-representation Markdown/Block document patching with optimistic revision concurrency, and Agent-Native interactive IM card schemas are implemented and tested.

An independent, clean-room **Agent-Native Workspace Collaboration Schema** written in pure Rust (`MIT OR Apache-2.0`) with zero dependencies on other Trestle sub-projects.

## Core Concepts

- **Unified Entity Graph (`EntityRef`)**: Every workspace object — messages, threads, documents, blocks, tasks, SOPs, SOP runs, approvals, and managed endpoints — shares a canonical URI (`workgraph://<kind>/<id>`) with strict character and length validation.
- **Dual-Representation Documents (`Document`, `Block`, `DocumentPatch`)**: Documents are stored as typed blocks with stable IDs for surgical, optimistic-concurrency agent patches (`expected_revision`) while rendering deterministically to clean human-readable Markdown.
- **Interactive Collaboration Cards (`InteractiveCard`)**: Typed IM card payloads for human-in-the-loop approval requests, live SOP run progress, and structured agent edit proposals.

## Crates

- `workgraph-schema`: Core entity URI parser/validator, dual-representation block document patch engine, and interactive IM card schema validator.

## Quickstart

```bash
# Run the end-to-end Agent-Native workspace collaboration flow
cargo run -p workgraph-schema --example workspace_flow

# Run all schema and patch invariant tests
cargo test -p workgraph-schema
```
