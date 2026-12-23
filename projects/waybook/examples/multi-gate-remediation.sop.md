---
id: sop-edge-cert-rotation
title: "Staged Edge TLS Certificate Rotation (Example)"
version: "0.1.0"
owner: "@edge-platform"
review_cycle_days: 90
risk_tier: l2_human_consent
allowed_tools:
  - tls.inspect_cert
  - metrics.snapshot_baseline
  - tls.stage_cert
  - tls.activate_cert
triggers:
  - "certificate expires in < 14 days"
escalation: "@edge-oncall"
---

# Staged Edge TLS Certificate Rotation

Two-stage human-gated certificate rotation workflow using RFC 2606 / RFC 5737
documentation endpoints (`edge.example.com`, `198.51.100.44`).

## Step inspect_current: Inspect Active Edge Certificate
- kind: deterministic
- obligation: MUST
- tool: tls.inspect_cert

Inspect the currently served leaf and intermediate certificate chain on
`edge.example.com:443` (`198.51.100.44`).

## Step snapshot_baseline: Capture Optional Baseline Telemetry
- kind: deterministic
- obligation: SHOULD
- tool: metrics.snapshot_baseline

Capture pre-change handshake error rate and p99 latency. Because this step has
`SHOULD` obligation, temporary telemetry unavailability records a soft failure
without blocking urgent certificate rotation.

## Step plan_rotation: Draft Staged Rollout Plan
- kind: agentic
- obligation: MUST

Compare active certificate serial, SAN coverage (`edge.example.com`), and baseline
metrics, then summarize staging risks for the approving operator.

## Step confirm_staging: Approve Non-Production Staging
- kind: human_gate
- obligation: MUST

Verify the replacement certificate chain fingerprint and approve staging on
canary node `198.51.100.44` before live traffic cutover.

## Step stage_cert: Stage Replacement Certificate
- kind: deterministic
- obligation: MUST
- tool: tls.stage_cert

Stage the verified certificate bundle to the canary slot without activating it
for production traffic.

## Step confirm_activation: Approve Live Traffic Cutover
- kind: human_gate
- obligation: MUST

Confirm canary staging checks passed for `edge.example.com` and explicitly
authorize switching active edge listeners to the staged certificate.

## Step activate_cert: Activate Staged Certificate
- kind: deterministic
- obligation: MUST
- tool: tls.activate_cert

Promote the staged certificate bundle to active service on `edge.example.com`.

## Rollback Notes

Trailing documentation sections (`## Rollback Notes`, `## Appendix`) are kept
for human readers and are not concatenated into the preceding step's instructions.
