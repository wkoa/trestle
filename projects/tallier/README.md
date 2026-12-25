# Tallier

> **Status**: Stable (`1.0.0 GA`) — Pure-Rust fixed-point double-entry ledger (unifying cash/P&L and physical inventory conservation), SHA-256 tamper-evident journal chain, versioned `ProductionArchive` capture/restore, hardware serial-number lineage registry, multi-level BOM explosion/cost rollup, KiCad/EDA CSV importer, MRP-lite shortage planner, and lightweight manufacturing work orders are implemented and tested.

An independent, clean-room **Double-Entry Ledger, Inventory & Hardware BOM Engine** written in pure Rust (`MIT OR Apache-2.0`, `unsafe_code = "forbid"`) with zero dependencies on other Trestle sub-projects. Designed for hardware + algorithm one-person companies (OPCs) and lean engineering teams that want audit-grade accounting and stock traceability without a heavyweight ERP.

## Design Principles

- **Zero floating-point accounting**: All currency amounts and stock quantities use exact checked `i64` integer minor units — overflow is rejected explicitly and rounding errors cannot accumulate.
- **Unified double-entry conservation**: Both financial flows (`asset:bank ↔ revenue / expense / payable`) and physical stock movements (`bin:raw → bin:smt-vendor → bin:finished → bin:shipped`) obey the same per-unit zero-sum invariant (`sum(postings) == 0`), with optional non-negative guards on physical bins.
- **Immutable hash-chained audit trail**: Historical journal entries cannot be edited or deleted; corrections are recorded as explicit reversing entries linked into a verifiable SHA-256 hash chain (`tallier-ledger-v1`).
- **Hardware + algorithm lineage**: `SerialRegistry` binds every physical device serial number to its `sku`, hardware revision, BOM revision, firmware version, algorithm model version, and optional `workgraph://endpoint/<id>` URI.

## Crates

```text
tallier-core (zero internal deps — fixed-point units, double-entry Ledger, project P&L, SerialRegistry)
tallier-bom  (depends on tallier-core — multi-level BOM explosion, CSV import, MRP-lite shortage planner, WorkOrder)
```

## Quickstart

```bash
# Run the end-to-end hardware + algorithm OPC manufacturing & project P&L demo
cargo run -p tallier-bom --example opc_hardware_flow

# Run all Tallier ledger, BOM, MRP, and work-order tests
cargo test -p tallier-core -p tallier-bom
```

## Recovery and read-only estimates

`ProductionArchive::capture` produces a versioned export (v1) of the chart,
ordered journal, items, assemblies, serial histories and work orders.
Serialize it with Serde. Use `ProductionArchive::restore` on a candidate
and install the returned state only after success. The importer checks the
archive checksum and journal links, replays balanced postings with their
original IDs, rebuilds reversal indices, and rejects unresolved or cyclic
assemblies, nesting over 64 levels and inconsistent serial lineage.
A checksum detects corruption. The host must authenticate sources and guard
against stale backups.

Use `assess_inventory` with a host-supplied read-only view of available
quantities. A missing inventory row fails, a missing price on a short line
returns no monetary total, and an explicitly free item costs zero.
`plan_material_shortages` retains its original ledger and catalog interface.
