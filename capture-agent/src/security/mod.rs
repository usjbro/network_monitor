//! KAN-414: graded security findings behind `SECURITY_FINDINGS=1`. The
//! model and grade rules, the in-memory set, the store and the control
//! handler. Producers (security spec 2 onwards) call
//! `dispatch::SecurityFindings::record`; nothing does yet.
//!
//! Spec: `docs/superpowers/specs/2026-12-14-security-findings-design.md`;
//! plan: `docs/superpowers/plans/2026-12-16-security-findings.md`.

pub mod config;
pub mod dispatch;
pub mod findings;
pub mod model;
pub mod store;
