//! The "last seen" stamp. The daemon rewrites one wall-clock time in
//! milliseconds while it runs, so the next start can say how long nothing was
//! attached. Pure text and arithmetic here. The file is opened by the daemon.

/// Where the daemon keeps the stamp. `/var/log/asprey` is `LogsDirectory=asprey`.
pub const LAST_SEEN_PATH: &str = "/var/log/asprey/last-seen";

/// The file body for a time, as Unix milliseconds.
#[must_use]
pub fn format_stamp(unix_ms: u64) -> String {
    format!("{unix_ms}\n")
}

/// The time in a file body. Anything that is not one decimal number is `None`,
/// which includes an empty file and a body torn by a crash mid-write.
#[must_use]
pub fn parse_stamp(text: &str) -> Option<u64> {
    let digits = text.strip_suffix('\n').unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// Milliseconds between the last stamp and `now_ms`. `None` when there was no
/// stamp, or when the clock moved back, because that number would be a guess.
#[must_use]
pub fn gap_ms(last: Option<u64>, now_ms: u64) -> Option<u64> {
    now_ms.checked_sub(last?)
}

#[cfg(test)]
mod tests {
    use super::{LAST_SEEN_PATH, format_stamp, gap_ms, parse_stamp};

    #[test]
    fn stamp_round_trips() {
        assert_eq!(
            parse_stamp(&format_stamp(1_765_000_000_123)),
            Some(1_765_000_000_123)
        );
        assert_eq!(parse_stamp("42"), Some(42));
    }

    #[test]
    fn a_torn_or_foreign_body_is_not_a_stamp() {
        for body in [
            "",
            "\n",
            "-5\n",
            "12 34\n",
            "1e3\n",
            "abc",
            "99999999999999999999999\n",
        ] {
            assert_eq!(parse_stamp(body), None, "{body:?}");
        }
    }

    #[test]
    fn gap_is_the_difference_and_never_a_guess() {
        assert_eq!(gap_ms(Some(1_000), 1_450), Some(450));
        assert_eq!(gap_ms(Some(1_000), 1_000), Some(0));
        assert_eq!(gap_ms(Some(2_000), 1_000), None, "clock moved back");
        assert_eq!(gap_ms(None, 1_000), None, "first start");
    }

    #[test]
    fn the_stamp_lives_under_the_always_pinned_log_directory() {
        assert!(LAST_SEEN_PATH.starts_with("/var/log/asprey/"));
    }
}
