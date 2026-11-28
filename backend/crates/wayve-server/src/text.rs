//! Text helpers for handlers that store client-supplied strings.

/// The longest prefix of `value` that fits in `max_bytes` without splitting a
/// character. Column limits are in bytes, and `String::truncate` panics when the
/// cut lands inside a multi-byte UTF-8 character, so this cuts at the nearest
/// character boundary at or below the limit instead.
pub fn truncate_utf8(value: &str, max_bytes: usize) -> String {
    value[..value.floor_char_boundary(max_bytes)].to_string()
}

#[cfg(test)]
mod tests {
    use super::truncate_utf8;

    #[test]
    fn short_values_are_unchanged() {
        assert_eq!(truncate_utf8("", 0), "");
        assert_eq!(truncate_utf8("abc", 3), "abc");
        assert_eq!(truncate_utf8("abc", 1_000), "abc");
    }

    #[test]
    fn a_cut_inside_a_character_backs_off_before_it() {
        // 💥 is 4 bytes (bytes 2..6), so every cut inside it keeps "ab".
        for max in 2..6 {
            assert_eq!(truncate_utf8("ab💥cd", max), "ab", "max = {max}");
        }
        assert_eq!(truncate_utf8("ab💥cd", 6), "ab💥");
    }

    // The inputs that used to crash the public endpoints: ASCII up to one byte
    // short of the limit, then a 2- or 3-byte character across it.
    #[test]
    fn the_endpoint_limits_no_longer_panic() {
        let path = format!("{}é", "a".repeat(999));
        assert_eq!(truncate_utf8(&path, 1_000), "a".repeat(999));
        let user_agent = format!("{}中", "a".repeat(499));
        assert_eq!(truncate_utf8(&user_agent, 500), "a".repeat(499));
    }

    #[test]
    fn every_limit_gives_a_prefix_within_the_limit() {
        let text = "é中💥a".repeat(20);
        for max in 0..=text.len() + 1 {
            let out = truncate_utf8(&text, max);
            assert!(out.len() <= max, "max = {max}");
            assert!(text.starts_with(&out), "max = {max}");
        }
    }
}
