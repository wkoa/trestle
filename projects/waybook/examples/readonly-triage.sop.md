---
id: sop-dns-readonly-triage
title: "Read-Only DNS and HTTPS Endpoint Triage (Example)"
version: "0.1.0"
owner: "@sre-triage"
review_cycle_days: 60
risk_tier: l0_read_only
allowed_tools:
  - dns.query_records
  - net.http_head
triggers:
  - "api.example.com elevated 5xx rate"
  - "synthetic check timeout"
escalation: "@sre-oncall"
---

# Read-Only DNS and HTTPS Triage

Sanitized read-only SOP using RFC 2606 / RFC 5737 documentation placeholders
(`api.example.com`, `192.0.2.10`, `203.0.113.20`).

## Step query_dns: Inspect Authoritative DNS Records
- kind: deterministic
- obligation: MUST
- tool: dns.query_records

Query A, AAAA, and CNAME records for `api.example.com` and compare returned addresses
against expected documentation prefixes (`192.0.2.10`, `203.0.113.20`).

## Step probe_https: Verify TLS Handshake and HTTP Status
- kind: deterministic
- obligation: MUST
- tool: net.http_head

Send a read-only `HEAD` request to `https://api.example.com/healthz` and record
TLS certificate expiry, status code, and response latency.

## Step classify_incident: Produce Read-Only Triage Summary
- kind: agentic
- obligation: MUST

Synthesize DNS and HTTPS probe outputs into a short operator summary classifying
whether the failure is DNS resolution drift, TLS expiry, or upstream HTTP failure.
Do not propose mutating commands outside this read-only runbook.
