---
id: sop-opc-inventory-watch
title: "Daily OPC Hardware Stock & Receivable Patrol"
version: "0.1.0"
owner: "@ops-maintainers"
review_cycle_days: 90
risk_tier: l2_human_consent
schedule: "0 9 * * 1-5"
allowed_tools:
  - tallier.bom.plan_shortages
  - tallier.po.draft
  - tallier.po.submit
triggers:
  - "schedule:weekday_0900"
  - "tallier.inventory.below_safety_stock"
escalation: "@ops-owner"
---

# Daily OPC Hardware Stock & Receivable Patrol

Scheduled weekday SOP combining deterministic BOM shortage checks, conditional draft purchase order generation, and mandatory human approval before committing supplier spend.

## Step scan_shortages: Evaluate Active BOM Shortages
- kind: deterministic
- obligation: MUST
- tool: tallier.bom.plan_shortages
- retry_max: 2
- retry_backoff_ms: 250
- timeout_ms: 10000

Evaluate live warehouse bin balances against the active hardware pilot batch BOM and output `shortfall_count`.

## Step draft_po: Stage Supplier Purchase Order Draft
- kind: deterministic
- obligation: MUST
- tool: tallier.po.draft
- when: scan_shortages.shortfall_count > 0
- timeout_ms: 10000

Generate a reversible L1 purchase order draft covering missing SKUs using approved catalog unit prices.

## Step approve_spend: Operator Spend Approval
- kind: human_gate
- obligation: MUST
- when: scan_shortages.shortfall_count > 0

Present the drafted component purchase order and total estimated cost for explicit owner confirmation.

## Step submit_po: Commit Approved Purchase Order
- kind: deterministic
- obligation: MUST
- tool: tallier.po.submit
- when: scan_shortages.shortfall_count > 0
- retry_max: 1
- retry_backoff_ms: 500
- timeout_ms: 15000

Submit the approved purchase order and record the audit reference in the ledger.
