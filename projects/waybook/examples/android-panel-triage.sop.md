---
id: android-panel-triage
title: "Android Conference Panel Health and Casting Triage (Example)"
version: "1.0.0"
owner: "ops-platform@example.com"
review_cycle_days: 90
risk_tier: l2_human_consent
allowed_tools:
  - panel.health.inspect
  - panel.casting.diagnose
  - panel.cache.clear
  - panel.app.restart
triggers:
  - "conference panel casting session failed"
  - "panel heartbeat degraded"
escalation: "panel-oncall@example.com"
---

# Android Conference Panel Health and Casting Triage

Sanitized Device Owner MDM conference panel runbook using RFC 2606 / RFC 5737
documentation placeholders (`panel-01.example.com`, `198.51.100.25`, `cast.example.com`).

## Step inspect_panel: Inspect Panel Health and Foreground State
- kind: deterministic
- obligation: MUST
- tool: panel.health.inspect

Collect CPU thermal headroom, free storage, active meeting status, and foreground
package telemetry (`org.trestle.panelagent`) from `panel-01.example.com` (`198.51.100.25`)
without interrupting any ongoing session.

## Step diagnose_casting: Diagnose Wireless Casting Receiver
- kind: deterministic
- obligation: SHOULD
- tool: panel.casting.diagnose

Probe local mDNS/TLS receiver reachability to `cast.example.com:443` and inspect recent
casting decoder errors. Because this step has `SHOULD` obligation, a transient casting
telemetry timeout records a soft failure without blocking incident triage.

## Step triage_summary: Synthesize Root-Cause Triage Summary
- kind: agentic
- obligation: MUST

Correlate panel health and casting diagnostics into a concise operator summary identifying
whether the fault is stale application cache, decoder hang, or upstream network loss.

## Step clear_stale_cache: Clear Stale Meeting App Cache
- kind: deterministic
- obligation: SHOULD
- tool: panel.cache.clear

Purge temporary media and thumbnail cache directories for `org.trestle.panelagent`
without resetting device enrollment or saved room configuration.

## Step operator_confirm: Confirm Meeting App Restart
- kind: human_gate
- obligation: MUST

Confirm the conference room is currently idle (no active call in progress) and authorize
restarting `org.trestle.panelagent` on `panel-01.example.com` (`198.51.100.25`).

## Step restart_meeting_app: Restart Meeting Application
- kind: deterministic
- obligation: MUST
- tool: panel.app.restart

Perform a graceful Device Owner restart of `org.trestle.panelagent` and confirm the
kiosk foreground activity recovers cleanly within 30 seconds.
