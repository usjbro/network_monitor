//! KAN-401: the active-scanning policy file and its enforcement.
//!
//! Spec: `docs/superpowers/specs/2026-12-13-active-scanning-design.md` §2;
//! schema reference: `docs/active-scanning-policy.md`. The agent is the
//! enforcement point: a scan request becomes an [`authorize::AuthorizedJob`]
//! only if every address it would touch is inside the policy. Library only
//! until KAN-402 wires it behind `ACTIVE_SCAN=1`.

pub mod addr;
pub mod authorize;
pub mod load;
pub mod schema;

use std::fmt;

/// Hard limits a policy can't exceed. A value above one is rejected,
/// never clamped.
pub mod ceilings {
    pub const MAX_ADDRESSES_PER_JOB: u64 = 65_536;
    pub const GLOBAL_PPS: u32 = 1_000;
    pub const PER_HOST_PPS: u32 = 50;
    pub const MAX_CONCURRENT: u32 = 256;
    /// Include plus exclude entries in one scope.
    pub const MAX_ENTRIES_PER_SCOPE: usize = 256;
    pub const MAX_SCOPES: usize = 64;
    pub const MAX_TARGETS_PER_REQUEST: usize = 256;
    pub const MAX_ADDRESSES_PER_HOSTNAME: usize = 64;
    /// Hostname targets one request may name (KAN-402): each is a blocking
    /// lookup, so this bounds how long one request can hold the scan worker.
    pub const MAX_HOSTNAMES_PER_REQUEST: usize = 16;
    /// Standing Rule 7: the 3-day default; raising it needs an approved plan.
    pub const RETENTION_DAYS: u32 = 3;
    pub const MIN_SCHEDULE_INTERVAL_MINUTES: u32 = 15;
    pub const MAX_POLICY_BYTES: u64 = 1024 * 1024;
    /// A custom port set wider than this, on either transport, needs
    /// `allow_all_ports`, so a set can't stand in for "all".
    pub const MAX_PORTS_WITHOUT_ALLOW_ALL: u128 = 1_024;
}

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
