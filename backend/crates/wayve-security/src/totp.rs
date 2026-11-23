//! TOTP (RFC 6238) second factor and one-time recovery codes.
//!
//! Parameters are the ones every authenticator app supports: HMAC-SHA1, 6
//! digits, 30-second steps. A code is accepted for the current step and one step
//! either side (clock drift), and a step that was already used is refused, so a
//! code seen over someone's shoulder can't be replayed.
//!
//! Pure functions only: storage, lockout and audit live in the server crate
//! (`routes::mfa`).

use hmac::{Hmac, Mac};
use rand::RngCore;
use sha1::Sha1;
use sha2::{Digest, Sha256};

pub const DIGITS: u32 = 6;
pub const STEP_SECONDS: i64 = 30;
/// Steps either side of now that still count.
pub const SKEW_STEPS: i64 = 1;
/// 160-bit secret, the RFC 4226 recommendation.
pub const SECRET_BYTES: usize = 20;
pub const RECOVERY_CODE_COUNT: usize = 10;

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// A fresh random secret from the OS CSPRNG.
pub fn generate_secret() -> Vec<u8> {
    let mut secret = vec![0u8; SECRET_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut secret);
    secret
}

/// RFC 4648 base32 without padding, the form authenticator apps take.
pub fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32[((buffer >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32[((buffer << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

/// Inverse of [`base32_encode`]; spaces, `=` and case are ignored.
pub fn base32_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for c in text.chars().filter(|c| !c.is_whitespace() && *c != '=') {
        let value = BASE32
            .iter()
            .position(|&b| b as char == c.to_ascii_uppercase())? as u32;
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

/// The step a Unix time falls in.
pub fn step_at(unix_seconds: i64) -> i64 {
    unix_seconds.div_euclid(STEP_SECONDS)
}

/// The 6-digit code for `step` (RFC 4226 dynamic truncation).
pub fn code_at_step(secret: &[u8], step: i64) -> Option<String> {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).ok()?;
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    Some(format!(
        "{:0width$}",
        binary % 10u32.pow(DIGITS),
        width = DIGITS as usize
    ))
}

/// Keep only digits, so "123 456" and "123-456" work as typed.
pub fn normalize_code(code: &str) -> String {
    code.chars().filter(char::is_ascii_digit).collect()
}

/// The step `code` matches, if it is valid now (± [`SKEW_STEPS`]) and newer than
/// `last_used_step`. The caller stores the returned step as the new
/// `last_used_step`, which is what makes a code single-use.
pub fn verify(secret: &[u8], code: &str, unix_seconds: i64, last_used_step: i64) -> Option<i64> {
    let code = normalize_code(code);
    if code.len() != DIGITS as usize {
        return None;
    }
    let now = step_at(unix_seconds);
    let mut matched = None;
    // Check every step in the window, without stopping early, so the time taken
    // doesn't say which one matched.
    for step in (now - SKEW_STEPS)..=(now + SKEW_STEPS) {
        if let Some(expected) = code_at_step(secret, step)
            && constant_time_eq(expected.as_bytes(), code.as_bytes())
            && step > last_used_step
        {
            matched = Some(step);
        }
    }
    matched
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn uri_escape(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// The `otpauth://` URI an authenticator app scans.
pub fn otpauth_uri(issuer: &str, account: &str, secret_base32: &str) -> String {
    let issuer = uri_escape(issuer);
    format!(
        "otpauth://totp/{issuer}:{}?secret={secret_base32}&issuer={issuer}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECONDS}",
        uri_escape(account)
    )
}

/// Ten one-time recovery codes, `xxxxx-xxxxx` from the base32 alphabet (50
/// bits each). Shown once; only [`hash_recovery_code`] of each is stored.
pub fn generate_recovery_codes() -> Vec<String> {
    (0..RECOVERY_CODE_COUNT)
        .map(|_| {
            let mut bytes = [0u8; 10];
            rand::rngs::OsRng.fill_bytes(&mut bytes);
            let chars: String = bytes
                .iter()
                .map(|b| BASE32[(b & 0x1f) as usize] as char)
                .collect::<String>()
                .to_ascii_lowercase();
            format!("{}-{}", &chars[..5], &chars[5..])
        })
        .collect()
}

/// Recovery codes as stored: SHA-256 hex of the code with case, spaces and
/// dashes removed. The codes carry 50 bits of randomness, so a fast hash is
/// enough.
pub fn hash_recovery_code(code: &str) -> String {
    let normalized: String = code
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let digest = Sha256::digest(normalized.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Whether `code` is shaped like a recovery code (10 letters/digits) rather than
/// a 6-digit TOTP code. Spaces and dashes are ignored.
pub fn looks_like_recovery_code(code: &str) -> bool {
    code.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .count()
        == 10
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 Appendix B, SHA-1 secret "12345678901234567890". The RFC lists
    // 8-digit codes; the 6-digit code is the last six digits of each.
    const RFC_SECRET: &[u8] = b"12345678901234567890";

    #[test]
    fn matches_rfc_6238_vectors() {
        for (time, eight_digit) in [
            (59_i64, "94287082"),
            (1_111_111_109, "07081804"),
            (1_111_111_111, "14050471"),
            (1_234_567_890, "89005924"),
            (2_000_000_000, "69279037"),
            (20_000_000_000, "65353130"),
        ] {
            assert_eq!(
                code_at_step(RFC_SECRET, step_at(time)).as_deref(),
                Some(&eight_digit[2..]),
                "time {time}"
            );
        }
    }

    #[test]
    fn base32_round_trips_and_matches_rfc_4648() {
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
        assert_eq!(
            base32_decode("mzxw 6ytb oi==").as_deref(),
            Some(&b"foobar"[..])
        );
        let secret = generate_secret();
        assert_eq!(base32_decode(&base32_encode(&secret)), Some(secret));
        assert_eq!(base32_decode("not base32!"), None);
    }

    #[test]
    fn verify_accepts_skew_and_refuses_replay_and_junk() {
        let now = 1_234_567_890;
        let step = step_at(now);
        let current = code_at_step(RFC_SECRET, step).unwrap_or_default();
        let previous = code_at_step(RFC_SECRET, step - 1).unwrap_or_default();
        let too_old = code_at_step(RFC_SECRET, step - 2).unwrap_or_default();

        assert_eq!(verify(RFC_SECRET, &current, now, 0), Some(step));
        assert_eq!(verify(RFC_SECRET, &previous, now, 0), Some(step - 1));
        assert_eq!(verify(RFC_SECRET, &too_old, now, 0), None);
        // Already used: the step is not newer than the last one.
        assert_eq!(verify(RFC_SECRET, &current, now, step), None);
        // Typed with a space.
        let spaced = format!("{} {}", &current[..3], &current[3..]);
        assert_eq!(verify(RFC_SECRET, &spaced, now, 0), Some(step));
        assert_eq!(verify(RFC_SECRET, "12345", now, 0), None);
        assert_eq!(verify(RFC_SECRET, "", now, 0), None);
    }

    #[test]
    fn otpauth_uri_escapes_the_label() {
        assert_eq!(
            otpauth_uri("Hadal", "a b@x.com", "ABC"),
            "otpauth://totp/Hadal:a%20b%40x.com?secret=ABC&issuer=Hadal&algorithm=SHA1&digits=6&period=30"
        );
    }

    #[test]
    fn recovery_codes_are_unique_and_hash_ignores_formatting() {
        let codes = generate_recovery_codes();
        assert_eq!(codes.len(), RECOVERY_CODE_COUNT);
        let unique: std::collections::HashSet<_> = codes.iter().collect();
        assert_eq!(unique.len(), codes.len());
        for code in &codes {
            assert_eq!(code.len(), 11);
            assert!(looks_like_recovery_code(code));
        }
        assert!(!looks_like_recovery_code("123 456"));
        assert_eq!(
            hash_recovery_code("ABCDE-12345"),
            hash_recovery_code(" abcde12345 ")
        );
        assert_ne!(
            hash_recovery_code("abcde-12345"),
            hash_recovery_code("abcde-12346")
        );
    }
}
