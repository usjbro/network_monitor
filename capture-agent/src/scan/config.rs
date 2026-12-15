//! KAN-402: the `ACTIVE_SCAN` and `RELAY_CALLER_AUTH` startup flags, as pure
//! functions of the raw value so tests never touch the environment.

/// `ACTIVE_SCAN` turns scanning on only when it is exactly `1`.
pub fn active_scan_enabled(value: Option<&str>) -> bool {
    value == Some("1")
}

/// The agent's own reading of `RELAY_CALLER_AUTH` (KAN-105 Task 7). Scan
/// controls are refused unless it is exactly `1`, as the relay refuses them.
pub fn caller_auth_enabled(value: Option<&str>) -> bool {
    value == Some("1")
}

#[cfg(test)]
mod tests {
    use super::*;

    const OFF: [Option<&str>; 6] = [
        None,
        Some(""),
        Some("0"),
        Some("true"),
        Some(" 1"),
        Some("yes"),
    ];

    #[test]
    fn only_exactly_one_turns_active_scan_on() {
        assert!(active_scan_enabled(Some("1")));
        for off in OFF {
            assert!(!active_scan_enabled(off), "{off:?}");
        }
    }

    #[test]
    fn only_exactly_one_turns_caller_auth_on() {
        assert!(caller_auth_enabled(Some("1")));
        for off in OFF {
            assert!(!caller_auth_enabled(off), "{off:?}");
        }
    }
}
