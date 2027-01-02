//! KAN-327: the capture catalog. Finished capture files the operator hands
//! over land in `inbox/`; this module checks each one against the agent's
//! own `capture_file_finalized` event from the feed, preflights it, and
//! imports its packet headers into `query/packets.db`.

pub mod delete;
pub mod expected;
pub mod import;
pub mod inbox;
pub mod list;
pub mod names;
pub mod preflight;
pub mod schema;
