//! KAN-226: the `MEASUREMENTS` startup flag (spec "Wire"). A pure function
//! of the raw value, as `follow_config::follow_enabled`, so tests never
//! touch the process environment.

/// `MEASUREMENTS` enables the measurement controls and events only when it
/// is exactly `1`. Unset, empty or any other value leaves them off.
pub fn measurements_enabled(value: Option<&str>) -> bool {
    value == Some("1")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exactly_one_turns_measurements_on() {
        assert!(measurements_enabled(Some("1")));
        for off in [
            None,
            Some(""),
            Some("0"),
            Some("true"),
            Some(" 1"),
            Some("yes"),
        ] {
            assert!(!measurements_enabled(off), "{off:?}");
        }
    }
}
