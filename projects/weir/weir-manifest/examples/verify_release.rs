//! Runnable Weir Manifest demo: validates an RFC 5737 deployment profile,
//! signs desktop and Android APK release manifests with an ephemeral Ed25519 key
//! (`weir-release-manifest-v2`), verifies channel-pinned upgrades + streaming
//! SHA-256 artifacts, and rejects channel substitution, Android versionCode
//! downgrades, signing certificate mismatches, tampering, and key revocation.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::process::ExitCode;

use chrono::{Duration, Utc};
use ipnet::Ipv4Net;
use weir_manifest::{
    sha256_hex, verify_artifact_reader, AndroidApkMetadata, AndroidUpgradeContext, ArtifactEntry,
    DeploymentProfile, ManifestError, ManifestSigner, ReleaseManifest, SemVer,
};
use weir_policy::SplitPolicy;

fn main() -> ExitCode {
    match run_demo() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ERROR: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_demo() -> Result<(), String> {
    let signer = ManifestSigner::generate("example-release-2026").map_err(|e| e.to_string())?;
    let allowed: Vec<Ipv4Net> = vec![
        "198.51.100.0/24".parse().map_err(|e| format!("{e}"))?,
        "203.0.113.0/24".parse().map_err(|e| format!("{e}"))?,
    ];
    let pool: Ipv4Net = "192.0.2.0/24".parse().map_err(|e| format!("{e}"))?;
    let split_policy =
        SplitPolicy::new(allowed, pool, "probe.example.com", 443).map_err(|e| e.to_string())?;

    let mut pinned = BTreeMap::new();
    pinned.insert(signer.key_id().to_string(), signer.verifying_key_hex());
    let profile = DeploymentProfile {
        profile_id: "example-split-profile".into(),
        gateway_host: "vpn.example.com".into(),
        gateway_port: 51820,
        split_policy,
        pinned_update_keys: pinned,
    };

    let json = serde_json::to_string_pretty(&profile).map_err(|e| e.to_string())?;
    let parsed_profile = DeploymentProfile::from_json_str(&json).map_err(|e| e.to_string())?;
    let mut verifier = parsed_profile
        .build_manifest_verifier()
        .map_err(|e| e.to_string())?;

    let now = Utc::now();
    let artifact_payload = b"weir-demo-installer-payload-v1.2.0";
    let manifest = ReleaseManifest {
        channel: "stable".into(),
        version: "1.2.0".into(),
        published_at: now - Duration::minutes(1),
        expires_at: now + Duration::days(14),
        min_compatible_version: Some("1.0.0".into()),
        artifacts: vec![ArtifactEntry {
            target_os: "linux".into(),
            target_arch: "x86_64".into(),
            filename: "weir-1.2.0-linux-x86_64.tar.gz".into(),
            sha256_hex: sha256_hex(artifact_payload),
            size_bytes: u64::try_from(artifact_payload.len()).unwrap_or(0),
            android: None,
        }],
    };
    let signed = signer.sign(manifest.clone()).map_err(|e| e.to_string())?;

    let current = SemVer::new(1, 1, 0);
    let next = verifier
        .verify_upgrade_for_channel(&signed, "stable", current, now)
        .map_err(|e| e.to_string())?;
    let entry = signed
        .manifest
        .artifact_for("linux", "x86_64")
        .ok_or_else(|| "missing linux/x86_64 artifact".to_string())?;
    verify_artifact_reader(entry, Cursor::new(artifact_payload)).map_err(|e| e.to_string())?;
    let name = &entry.filename;
    println!("Verified channel-pinned upgrade {current} -> {next} (streamed artifact: {name})");

    // 1. Downgrade check.
    match verifier.verify_upgrade_for_channel(&signed, "stable", SemVer::new(1, 3, 0), now) {
        Err(err @ ManifestError::DowngradeRejected { .. }) => {
            println!("Downgrade check passed (rejected): {err}");
        }
        other => return Err(format!("expected DowngradeRejected, got {other:?}")),
    }

    // 2. Channel substitution check (validly signed nightly manifest rejected by stable pin).
    let mut nightly = manifest;
    nightly.channel = "nightly".into();
    let signed_nightly = signer.sign(nightly).map_err(|e| e.to_string())?;
    match verifier.verify_upgrade_for_channel(&signed_nightly, "stable", current, now) {
        Err(err @ ManifestError::ChannelMismatch { .. }) => {
            println!("Channel substitution check passed (rejected): {err}");
        }
        other => return Err(format!("expected ChannelMismatch, got {other:?}")),
    }

    // 3. Tampered manifest check (strict Ed25519).
    let mut tampered = signed.clone();
    tampered.manifest.channel = "beta".into();
    match verifier.verify_upgrade_for_channel(&tampered, "stable", current, now) {
        Err(err @ ManifestError::InvalidSignature(_)) => {
            println!("Tamper check passed (rejected): {err}");
        }
        other => return Err(format!("expected InvalidSignature, got {other:?}")),
    }

    // 4. Android APK OTA verification (valid upgrade + versionCode downgrade + cert mismatch).
    let apk_payload = b"weir-demo-android-panel-apk-v2.1.0";
    let pinned_cert_sha = sha256_hex(b"example-android-panel-release-cert-der");
    let android_manifest = ReleaseManifest {
        channel: "stable".into(),
        version: "2.1.0".into(),
        published_at: now - Duration::minutes(1),
        expires_at: now + Duration::days(14),
        min_compatible_version: Some("2.0.0".into()),
        artifacts: vec![ArtifactEntry {
            target_os: "android".into(),
            target_arch: "arm64-v8a".into(),
            filename: "panel-agent-2.1.0-arm64-v8a.apk".into(),
            sha256_hex: sha256_hex(apk_payload),
            size_bytes: u64::try_from(apk_payload.len()).unwrap_or(0),
            android: Some(AndroidApkMetadata {
                package_name: "org.trestle.panelagent".into(),
                version_code: 20100,
                min_sdk: 26,
                signing_cert_sha256: pinned_cert_sha.clone(),
            }),
        }],
    };
    let signed_android = signer.sign(android_manifest).map_err(|e| e.to_string())?;
    let android_ctx = AndroidUpgradeContext {
        expected_channel: "stable".into(),
        target_arch: "arm64-v8a".into(),
        expected_package_name: "org.trestle.panelagent".into(),
        pinned_signing_cert_sha256: pinned_cert_sha,
        current_version: SemVer::new(2, 0, 0),
        current_version_code: 20000,
        device_sdk: 31,
    };
    let verified_android = verifier
        .verify_android_upgrade(&signed_android, &android_ctx, now)
        .map_err(|e| e.to_string())?;
    verify_artifact_reader(&verified_android.artifact, Cursor::new(apk_payload))
        .map_err(|e| e.to_string())?;
    println!(
        "Verified Android APK OTA upgrade -> {} (package: {}, versionCode: {}, file: {})",
        verified_android.version,
        verified_android.android.package_name,
        verified_android.android.version_code,
        verified_android.artifact.filename
    );

    let mut downgrade_ctx = android_ctx.clone();
    downgrade_ctx.current_version_code = 20200;
    match verifier.verify_android_upgrade(&signed_android, &downgrade_ctx, now) {
        Err(err @ ManifestError::AndroidVersionCodeDowngrade { .. }) => {
            println!("Android versionCode downgrade check passed (rejected): {err}");
        }
        other => {
            return Err(format!(
                "expected AndroidVersionCodeDowngrade, got {other:?}"
            ));
        }
    }

    let mut mismatched_cert_ctx = android_ctx;
    mismatched_cert_ctx.pinned_signing_cert_sha256 =
        sha256_hex(b"example-rogue-android-signing-cert-der");
    match verifier.verify_android_upgrade(&signed_android, &mismatched_cert_ctx, now) {
        Err(err @ ManifestError::AndroidSigningCertMismatch { .. }) => {
            println!("Android signing cert mismatch check passed (rejected): {err}");
        }
        other => {
            return Err(format!(
                "expected AndroidSigningCertMismatch, got {other:?}"
            ));
        }
    }

    // 5. Key revocation check.
    verifier.revoke_key(signer.key_id());
    match verifier.verify_upgrade_for_channel(&signed, "stable", current, now) {
        Err(err @ ManifestError::RevokedKeyId(_)) => {
            println!("Key revocation check passed (rejected): {err}");
        }
        other => return Err(format!("expected RevokedKeyId, got {other:?}")),
    }

    Ok(())
}
