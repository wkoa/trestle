use std::fmt;

use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::SessionError;

const PASSCODE_DOMAIN_TAG: &[u8] = b"telepane-session-passcode-v1:";

/// Salted SHA-256 session passcode verifier for [`telepane_proto::ConsentMode::PasswordOrManual`].
///
/// Generates a fresh 16-byte cryptographic salt per instance, compares candidate
/// digests in constant time via [`subtle::ConstantTimeEq`], scrubs all secret
/// material on drop via [`Zeroize`] / [`ZeroizeOnDrop`], and redacts internal
/// fields in [`fmt::Debug`].
///
/// # Examples
///
/// ```
/// use telepane_session::SessionPasscode;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let passcode = SessionPasscode::new("ephemeral-demo-passcode")?;
/// assert!(passcode.verify("ephemeral-demo-passcode"));
/// assert!(!passcode.verify("wrong-passcode"));
///
/// let debug = format!("{passcode:?}");
/// assert!(!debug.contains("ephemeral-demo-passcode"));
/// assert!(debug.contains("<redacted>"));
/// # Ok(())
/// # }
/// ```
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SessionPasscode {
    salt: [u8; 16],
    digest: [u8; 32],
}

impl fmt::Debug for SessionPasscode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionPasscode")
            .field("salt", &"<redacted>")
            .field("digest", &"<redacted>")
            .finish()
    }
}

impl SessionPasscode {
    /// Creates a new salted verifier for `passcode`.
    ///
    /// Rejects empty or whitespace-only passcodes.
    pub fn new(passcode: &str) -> Result<Self, SessionError> {
        if passcode.trim().is_empty() {
            return Err(SessionError::InvalidPasscode(
                "session passcode must not be empty or whitespace-only".into(),
            ));
        }
        let mut salt = [0_u8; 16];
        OsRng.fill_bytes(&mut salt);
        let digest = hash_passcode(&salt, passcode);
        Ok(Self { salt, digest })
    }

    /// Verifies `candidate` against the stored salted digest in constant time.
    pub fn verify(&self, candidate: &str) -> bool {
        let mut computed = hash_passcode(&self.salt, candidate);
        let matched = bool::from(self.digest.ct_eq(&computed));
        computed.zeroize();
        matched
    }
}

fn hash_passcode(salt: &[u8; 16], candidate: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(PASSCODE_DOMAIN_TAG);
    hasher.update(salt);
    hasher.update(b":");
    hasher.update(candidate.as_bytes());
    hasher.finalize().into()
}
