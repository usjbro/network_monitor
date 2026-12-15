//! KAN-401: the active-scanning policy file and its enforcement.
//!
//! Spec: `docs/superpowers/specs/2026-12-13-active-scanning-design.md` §2;
//! schema reference: `docs/active-scanning-policy.md`. The agent is the
//! enforcement point: a scan request becomes an [`authorize::AuthorizedJob`]
//! only if every address it would touch is inside the policy. Library only
//! until KAN-402 wires it behind `ACTIVE_SCAN=1`.

pub mod addr;

use std::fmt;

/// Why a policy or a scan request was refused. `rule` is a stable dotted
/// name (see `docs/active-scanning-policy.md`); `detail` says what about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    pub rule: String,
    pub detail: String,
}

impl Rejection {
    pub fn new(rule: &str, detail: impl Into<String>) -> Self {
        Self {
            rule: rule.to_string(),
            detail: detail.into(),
        }
    }
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.rule, self.detail)
    }
}

impl std::error::Error for Rejection {}
