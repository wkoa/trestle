//! Weir HPKE device challenge-response handshake demonstration.
//!
//! Demonstrates Weir's single-shot `X25519 + HKDF-SHA256 + AES-256-GCM`
//! construction (`weir-hpke-v1:x25519-hkdf-sha256-aes256gcm`, not wire-format
//! RFC 9180 HPKE), zeroizing plaintext opening, AAD tamper rejection, and
//! bounded single-use replay defense.
//!
//! Run with:
//! `cargo run -p weir-hpke --example handshake_demo`

use std::error::Error;

use weir_hpke::{
    digest_request, open_challenge_zeroizing, seal_challenge, ChallengeContext,
    ChallengeReplayGuard, DeviceKeypair, HpkeError, SUITE_ID,
};

fn main() -> Result<(), Box<dyn Error>> {
    println!("Suite: {SUITE_ID} (clean-room single-shot construction, not RFC 9180 wire format)");

    // 1. Generate a fresh ephemeral X25519 device keypair (zeroized on drop).
    let device = DeviceKeypair::generate();
    let recipient_pk = device.public_key();
    let pub_hex = device.public_key_hex();
    println!("1. Generated ephemeral device keypair");
    println!("   public_key_hex : {pub_hex}");
    println!("   debug_repr     : {device:?}");

    // 2. Digest the canonical request payload and construct authenticated context (AAD).
    let domain = "vpn.example.com";
    let id = "chg-demo-0001";
    let canonical_request = b"POST /v1/device/attest host=vpn.example.com nonce=demo-0001";
    let digest = digest_request(canonical_request);
    let digest_hex = hex::encode(digest);
    let context = ChallengeContext::new(domain, id, digest)?;
    println!("2. Digested canonical request and built ChallengeContext");
    println!("   domain         : {domain}");
    println!("   challenge_id   : {id}");
    println!("   request_digest : {digest_hex}");

    // 3. Seal the server challenge to the device's static X25519 public key.
    let challenge = b"weir-session-challenge-demo-token";
    let sealed = seal_challenge(&recipient_pk, &context, challenge)?;
    let eph_hex = hex::encode(sealed.ephemeral_public);
    let ct_len = sealed.ciphertext.len();
    println!("3. Sealed challenge to device public key");
    println!("   ephemeral_pub  : {eph_hex}");
    println!("   ciphertext_len : {ct_len} bytes (includes 16-byte GCM tag)");

    // 4. Open and authenticate with a bounded single-use replay guard and zeroizing buffer.
    let mut replay_guard = ChallengeReplayGuard::new(256)?;
    let now_unix = 1_700_000_000;
    let expires_at = now_unix + 60;
    let opened =
        replay_guard.open_challenge_zeroizing(&device, &context, &sealed, expires_at, now_unix)?;
    if &opened[..] != challenge {
        let msg = "opened challenge bytes did not match original payload";
        return Err(msg.into());
    }
    let opened_text = std::str::from_utf8(&opened)?;
    println!("4. Opened and authenticated challenge on device (zeroizing buffer)");
    println!("   plaintext      : {opened_text}");

    // 5. Demonstrate that replaying the same challenge_id is rejected immediately.
    match replay_guard.open_challenge_zeroizing(
        &device,
        &context,
        &sealed,
        expires_at,
        now_unix + 1,
    ) {
        Err(HpkeError::ReplayDetected { challenge_id }) => {
            println!("5. Challenge replay rejected cleanly: '{challenge_id}'");
        }
        other => {
            let msg = format!("expected ReplayDetected, got: {other:?}");
            return Err(msg.into());
        }
    }

    // 6. Demonstrate that tampering with the ChallengeContext fails authentication cleanly.
    let mut tampered_domain = context.clone();
    tampered_domain.domain = "other.example.com".to_string();
    match open_challenge_zeroizing(&device, &tampered_domain, &sealed) {
        Err(err) => {
            if err != HpkeError::OpenFailed {
                let msg = format!("unexpected error for tampered domain: {err}");
                return Err(msg.into());
            }
            println!("6. Tampered domain rejected cleanly: {err}");
        }
        Ok(_) => {
            let msg = "tampered domain context unexpectedly authenticated";
            return Err(msg.into());
        }
    }

    let mut tampered_digest = context;
    tampered_digest.request_digest[0] ^= 0x01;
    match open_challenge_zeroizing(&device, &tampered_digest, &sealed) {
        Err(err) => {
            if err != HpkeError::OpenFailed {
                let msg = format!("unexpected error for tampered digest: {err}");
                return Err(msg.into());
            }
            println!("7. Tampered request digest rejected cleanly: {err}");
        }
        Ok(_) => {
            let msg = "tampered request digest unexpectedly authenticated";
            return Err(msg.into());
        }
    }

    Ok(())
}
