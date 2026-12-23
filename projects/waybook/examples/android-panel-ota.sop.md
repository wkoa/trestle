---
id: android-panel-ota
title: "Android Conference Panel Signed APK OTA Rollout (Example)"
version: "1.0.0"
owner: "ops-platform@example.com"
review_cycle_days: 60
risk_tier: l2_human_consent
allowed_tools:
  - panel.health.inspect
  - panel.ota.verify
  - panel.ota.install
triggers:
  - "signed panel APK release published on stable channel"
  - "scheduled maintenance window opened"
escalation: "panel-oncall@example.com"
---

# Android Conference Panel Signed APK OTA Rollout

Sanitized Device Owner MDM OTA update runbook using RFC 2606 / RFC 5737 documentation
placeholders (`panel-01.example.com`, `ota.example.com`, `203.0.113.10`).

## Step check_panel_idle: Verify Panel Idle State and Prerequisites
- kind: deterministic
- obligation: MUST
- tool: panel.health.inspect

Verify `panel-01.example.com` (`203.0.113.10`) is idle (no active meeting or screen
share), has sufficient free storage, and reports its current Android API level,
installed SemVer, and monotonic `versionCode` for `org.trestle.panelagent`.

## Step verify_signed_apk: Verify Signed Release Manifest and APK Digest
- kind: deterministic
- obligation: MUST
- tool: panel.ota.verify

Fetch the Ed25519-signed release manifest from `https://ota.example.com/stable/manifest.json`
and verify channel pinning, strict signature validity, monotonic SemVer and `versionCode`
anti-downgrade, `device_sdk >= min_sdk`, pinned release signing certificate SHA-256
fingerprint, and streaming SHA-256 digest of the staged `.apk` artifact.

## Step release_approval: Approve Unattended APK Installation
- kind: human_gate
- obligation: MUST

Review the verified candidate SemVer, `versionCode`, signing certificate SHA-256
fingerprint, and room idle status for `panel-01.example.com`, then explicitly approve
silent Device Owner APK installation.

## Step install_verified_apk: Install Verified APK via Device Owner Session
- kind: deterministic
- obligation: MUST
- tool: panel.ota.install

Commit the pre-verified `org.trestle.panelagent` APK through the Android PackageInstaller
Device Owner session and confirm post-install health check passes.
