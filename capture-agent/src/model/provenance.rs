//! KAN-210: provenance vocabulary (moved from `measurement::stats`,
//! KAN-226). See `docs/data-model.md` "Provenance".

use serde::Serialize;

/// Shared with KAN-210/KAN-215: how complete a summary is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Completeness {
    Complete,
    Partial,
    InsufficientSamples,
}
