//! `netmon-query` (KAN-447): reads the capture agent's read-only feed and
//! keeps per-minute summary history in SQLite. It does not depend on the
//! agent's library, so it carries no capture, TLS or decryption code; capture
//! files are read with `netmon_packet` alone (KAN-327).

pub mod aggregate;
pub mod catalog;
pub mod config;
pub mod feed;
pub mod ingest;
pub mod memory;
pub mod query;
pub mod root;
pub mod store;
pub mod ticks;
pub mod wire;
