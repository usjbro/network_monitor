//! KAN-226: the active measurement framework. One session model every
//! active test runs through: lifecycle and failure states, raw samples
//! before summaries, agent-enforced limits and a bounded in-memory store.
//! Spec: docs/superpowers/specs/2026-12-14-measurement-framework-design.md.

pub mod config;
pub mod dispatch;
pub mod labels;
pub mod runner;
pub mod session;
pub mod stats;
pub mod store;
pub mod trace_route;

pub use session::*;
