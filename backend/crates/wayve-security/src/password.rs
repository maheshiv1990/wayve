//! Bcrypt password hashing and verification.
//!
//! Both operations are deliberately CPU-heavy (100–300 ms at `DEFAULT_COST`).
//! Run inline from an `async fn` they would pin a tokio worker thread for that
//! whole window and stall the runtime under a concurrent-login burst, so these
//! helpers hand the work to [`tokio::task::spawn_blocking`].

use bcrypt::{BcryptError, DEFAULT_COST, hash, verify};

/// The `spawn_blocking` join error and the underlying `bcrypt` error in one
/// type. Deliberately not an application-level error, to keep this crate free of
/// the consumer crate's taxonomy.
#[derive(Debug, thiserror::Error)]
pub enum PasswordError {
    #[error("bcrypt failed: {0}")]
    Bcrypt(#[from] BcryptError),
    #[error("blocking task join failed: {0}")]
    Join(#[from] tokio::task::JoinError),
}

/// Minimum length, in characters, of any new password: signup, change, reset,
/// recovery and admin-set. Mirrored by `frontend/src/auth/passwordPolicy.ts`,
/// which is the only place it can be checked for browser-derived (scheme 2)
/// credentials, because the server never sees those passwords. Existing shorter
/// passwords still log in; they just can't be set again.
pub const MIN_PASSWORD_LEN: usize = 12;

/// The message every endpoint returns for a too-short password.
pub fn min_length_message() -> String {
    format!("Password must be at least {MIN_PASSWORD_LEN} characters")
}

/// Whether `password` meets [`MIN_PASSWORD_LEN`], counted in characters (not
/// bytes) so non-ASCII passwords aren't measured differently from the browser.
pub fn meets_min_length(password: &str) -> bool {
    password.chars().count() >= MIN_PASSWORD_LEN
}

/// Hash `plaintext` with bcrypt at the default cost, off the async runtime.
pub async fn hash_password(plaintext: &str) -> Result<String, PasswordError> {
    let plaintext = plaintext.to_owned();
    let hashed = tokio::task::spawn_blocking(move || hash(&plaintext, DEFAULT_COST)).await??;
    Ok(hashed)
}

/// Verify `plaintext` against the stored bcrypt `hashed`, off the async runtime.
pub async fn verify_password(plaintext: &str, hashed: &str) -> Result<bool, PasswordError> {
    let plaintext = plaintext.to_owned();
    let hashed = hashed.to_owned();
    let ok = tokio::task::spawn_blocking(move || verify(&plaintext, &hashed)).await??;
    Ok(ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn twelve_characters_is_the_minimum() {
        assert!(!meets_min_length(""));
        assert!(!meets_min_length("abcdefghijk")); // 11
        assert!(meets_min_length("abcdefghijkl")); // 12
        assert!(meets_min_length("a much longer passphrase"));
    }

    #[test]
    fn length_counts_characters_not_bytes() {
        assert!(!meets_min_length("ééééééééééé")); // 11 chars, 22 bytes
        assert!(meets_min_length("éééééééééééé")); // 12 chars
    }
}
