---
id: sop-network-split-diagnose
title: "Diagnose Split-Tunnel Reachability (Example)"
version: "0.1.0"
owner: "@netops-maintainers"
review_cycle_days: 90
risk_tier: l2_human_consent
allowed_tools:
  - local.net.inspect_links
  - local.net.probe_endpoint
  - local.net.apply_split_route
triggers:
  - "protected subnet unreachable"
  - "network.state == direct_error"
escalation: "@netops-oncall"
---

# Split-Tunnel Reachability Triage

Sanitized reference SOP using RFC 5737 documentation prefixes (`198.51.100.0/24`, `203.0.113.0/24`).

## Step inspect_links: Collect Active Physical Adapters
- kind: deterministic
- obligation: MUST
- tool: local.net.inspect_links

Read active hardware network adapters, metrics, and gateway addresses without modifying system routing.

## Step probe_office: Verify Direct Office Path
- kind: deterministic
- obligation: MUST
- tool: local.net.probe_endpoint

Probe the configured office TLS verifier endpoint (`verify.example.com:443`) over the selected physical interface.

## Step summarize: Produce Diagnosis
- kind: agentic
- obligation: MUST

Explain whether the host is on the office LAN, experiencing a dual-NIC conflict, or requires the split-tunnel VPN.

## Step human_confirm: Confirm Route Repair
- kind: human_gate
- obligation: MUST

Present the exact target prefix (`198.51.100.0/24`) and request explicit user consent before modifying routes.

## Step apply_route: Apply Minimal Split Route
- kind: deterministic
- obligation: MUST
- tool: local.net.apply_split_route

Apply only the configured split prefixes without altering default gateway or system proxy settings.
