//! KAN-210: evidence references (moved from `security::model`, KAN-414).
//! Every derived record cites its raw sources this way; see
//! `docs/data-model.md` "Evidence reference".

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    Frame,
    Flow,
    ScanResult,
    Log,
    Advisory,
    Indicator,
}

impl EvidenceKind {
    pub(crate) fn is_passive(self) -> bool {
        matches!(self, EvidenceKind::Frame | EvidenceKind::Flow)
    }

    /// Not a behavioural inference: a scan result, a log line or a known
    /// indicator.
    pub(crate) fn is_non_behavioural(self) -> bool {
        matches!(
            self,
            EvidenceKind::ScanResult | EvidenceKind::Log | EvidenceKind::Indicator
        )
    }
}

/// A reference to data the operator can open. `source` is the detector
/// that produced a frame or flow reference; `expired` marks data that has
/// aged out (never removed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRef {
    pub kind: EvidenceKind,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub expired: bool,
}
