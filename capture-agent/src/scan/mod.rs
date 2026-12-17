//! KAN-402: active scanning behind `ACTIVE_SCAN=1`. Holds the loaded scan
//! policy, the audit log, the job registry and the control handler, between
//! `main.rs` and the `scan_policy` library (KAN-401).
//!
//! Spec: `docs/superpowers/specs/2026-12-13-active-scanning-design.md`;
//! plan: `docs/superpowers/plans/2026-12-15-scan-wire.md`.

pub mod audit;
pub mod config;
pub mod dispatch;
pub mod jobs;
pub use crate::bounded_log as jsonl;
pub mod policy_state;
pub mod store;
pub mod worker;

pub use worker::ScanContext;
