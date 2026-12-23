//! Runnable Weir Manifest demo: validates an RFC 5737 deployment profile,
//! signs a multi-platform release manifest with an ephemeral Ed25519 key,
//! verifies a valid upgrade + SHA-256 artifact, and rejects tampering & downgrades.

use std::collections::BTreeMap;
use std::process::ExitCode;

use chrono::{Duration, Utc};
use ipnet::Ipv4Net;
use weir_manifest::{
    sha256_hex, verify_artifact_bytes, ArtifactEntry, DeploymentProfile, ManifestSigner,
    ReleaseManifest, SemVer,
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
    let verifier = parsed_profile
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
        }],
    };
    let signed = signer.sign(manifest).map_err(|e| e.to_string())?;

    let current = SemVer::new(1, 1, 0);
    let next = verifier
        .verify_upgrade(&signed, current, now)
        .map_err(|e| e.to_string())?;
    let entry = signed
        .manifest
        .artifact_for("linux", "x86_64")
        .ok_or_else(|| "missing linux/x86_64 artifact".to_string())?;
    verify_artifact_bytes(entry, artifact_payload).map_err(|e| e.to_string())?;
    let name = &entry.filename;
    println!("Verified upgrade {current} -> {next} (artifact: {name})");

    let downgrade = verifier.verify_upgrade(&signed, SemVer::new(1, 3, 0), now);
    match downgrade {
        Err(err) => println!("Downgrade check passed (rejected): {err}"),
        Ok(_) => return Err("downgrade should have been rejected".into()),
    }

    let mut tampered = signed;
    tampered.manifest.channel = "beta".into();
    match verifier.verify_upgrade(&tampered, current, now) {
        Err(err) => println!("Tamper check passed (rejected): {err}"),
        Ok(_) => return Err("tampered manifest should have been rejected".into()),
    }

    Ok(())
}
