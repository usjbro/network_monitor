//! KAN-414: the `SECURITY_FINDINGS` startup flag, as a pure function of the
//! raw value so tests never touch the environment.

/// `SECURITY_FINDINGS` turns findings on only when it is exactly `1`.
pub fn findings_enabled(value: Option<&str>) -> bool {
    value == Some("1")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn findings_enabled_only_for_exactly_1() {
        assert!(findings_enabled(Some("1")));
        for off in [
            None,
            Some(""),
            Some("0"),
            Some("true"),
            Some(" 1"),
            Some("yes"),
        ] {
            assert!(!findings_enabled(off), "{off:?}");
        }
    }
}
