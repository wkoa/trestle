//! Weir HPKE device challenge-response handshake demonstration.
//!
//! Run with:
//! `cargo run -p weir-hpke --example handshake_demo`

use std::error::Error;

use weir_hpke::{digest_request, open_challenge, seal_challenge};
use weir_hpke::{ChallengeContext, DeviceKeypair, HpkeError};

fn main() -> Result<(), Box<dyn Error>> {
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

    // 4. Open and authenticate the challenge on the recipient device.
    let opened = open_challenge(&device, &context, &sealed)?;
    if opened != challenge {
        let msg = "opened challenge bytes did not match original payload";
        return Err(msg.into());
    }
    let opened_text = String::from_utf8(opened)?;
    println!("4. Opened and authenticated challenge on device");
    println!("   plaintext      : {opened_text}");

    // 5. Demonstrate that tampering with the ChallengeContext fails authentication cleanly.
    let mut tampered_domain = context.clone();
    tampered_domain.domain = "other.example.com".to_string();
    match open_challenge(&device, &tampered_domain, &sealed) {
        Err(err) => {
            if err != HpkeError::OpenFailed {
                let msg = format!("unexpected error for tampered domain: {err}");
                return Err(msg.into());
            }
            println!("5. Tampered domain rejected cleanly: {err}");
        }
        Ok(_) => {
            let msg = "tampered domain context unexpectedly authenticated";
            return Err(msg.into());
        }
    }

    let mut tampered_digest = context;
    tampered_digest.request_digest[0] ^= 0x01;
    match open_challenge(&device, &tampered_digest, &sealed) {
        Err(err) => {
            if err != HpkeError::OpenFailed {
                let msg = format!("unexpected error for tampered digest: {err}");
                return Err(msg.into());
            }
            println!("6. Tampered request digest rejected cleanly: {err}");
        }
        Ok(_) => {
            let msg = "tampered request digest unexpectedly authenticated";
            return Err(msg.into());
        }
    }

    Ok(())
}
