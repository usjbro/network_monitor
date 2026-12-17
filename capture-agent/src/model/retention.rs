//! KAN-210: retention classes. Every store names its class as a
//! `RETENTION` constant; see `docs/data-model.md` "Retention classes".
//! Periods are fixed at today's values (Standing Rule 7).

use serde::Serialize;

/// How long a stored entity lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RetentionClass {
    /// Agent memory, bounded: until evicted or the agent restarts.
    Live,
    /// Agent-owned files: 3 days.
    Short,
    /// Query process: 72 hours, within its 2 GiB cap (KAN-326).
    Summary,
    /// Operator-chosen capture files; indexed copies 72 hours.
    Recording,
}

#[cfg(test)]
mod tests {
    use super::RetentionClass;

    #[test]
    fn store_classes() {
        assert_eq!(crate::measurement::store::RETENTION, RetentionClass::Live);
        assert_eq!(crate::scan::store::RETENTION, RetentionClass::Short);
        assert_eq!(crate::scan::audit::RETENTION, RetentionClass::Short);
        assert_eq!(crate::security::store::RETENTION, RetentionClass::Short);
        assert_eq!(
            serde_json::to_string(&RetentionClass::Summary).unwrap(),
            "\"summary\""
        );
    }
}
