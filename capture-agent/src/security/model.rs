//! KAN-414: the `security_finding` shape and the grade rules (spec
//! "Grades"). A detector hands in a [`FindingDraft`] claiming a grade;
//! [`check_draft`] refuses a malformed one and grades it down until its
//! evidence meets the grade's minimum.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::scan_policy::Rejection;

/// The registered finding codes: a closed set that only grows. Each
/// detector spec adds its codes here and in `docs/wire-protocol.md`.
/// KAN-414 registers none.
pub const CODES: &[&str] = &[];
/// Per-finding bounds (Standing Rule 7).
pub const MAX_SUBJECTS: usize = 8;
pub const MAX_EVIDENCE: usize = 16;
pub const MAX_SUMMARY_BYTES: usize = 240;
pub const SCHEMA_VERSION: u32 = 1;
/// Allowed in a summary only for the top two grades, with evidence.
const VERDICT_WORDS: [&str; 4] = ["malicious", "compromise", "attack", "exploit"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Grade {
    ObservedWeakness,
    PotentialVulnerability,
    SuspiciousActivity,
    SuspectedExploitation,
    EvidenceOfCompromise,
    Unknown,
}

impl Grade {
    /// The next grade down its ladder (spec: "the next grade down, or
    /// `unknown`").
    fn next_down(self) -> Grade {
        match self {
            Grade::EvidenceOfCompromise => Grade::SuspectedExploitation,
            Grade::SuspectedExploitation => Grade::SuspiciousActivity,
            Grade::PotentialVulnerability => Grade::ObservedWeakness,
            Grade::SuspiciousActivity | Grade::ObservedWeakness | Grade::Unknown => Grade::Unknown,
        }
    }

    /// How far up its ladder a grade is, for keeping the higher grade of
    /// a repeat.
    pub fn rank(self) -> u8 {
        match self {
            Grade::Unknown => 0,
            Grade::ObservedWeakness | Grade::SuspiciousActivity => 1,
            Grade::PotentialVulnerability | Grade::SuspectedExploitation => 2,
            Grade::EvidenceOfCompromise => 3,
        }
    }

    fn allows_verdict_words(self) -> bool {
        matches!(
            self,
            Grade::SuspectedExploitation | Grade::EvidenceOfCompromise
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfidenceLevel {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Confidence {
    pub level: ConfidenceLevel,
    pub reason: String,
    /// KAN-215: set only on a sent copy (`FindingJson::labelled`), never
    /// stored or read.
    #[serde(
        rename = "fieldProvenance",
        default,
        skip_deserializing,
        skip_serializing_if = "Option::is_none"
    )]
    pub field_provenance: Option<crate::model::FieldProvenance>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VisibilityGap {
    EncryptedPayload,
    CaptureDrops,
    PartialScan,
    NoBaseline,
    SingleSource,
    LogSourceMissing,
}

pub use crate::model::{EvidenceKind, EvidenceRef, Subject};
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingState {
    Open,
    Acknowledged,
    Resolved,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectorJson {
    pub id: String,
    pub version: String,
}

/// Who acknowledged or resolved a finding, as the relay authenticated them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChangedBy {
    pub via: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// KAN-215: set only on a sent copy (`FindingJson::labelled`), never
    /// stored or read.
    #[serde(
        rename = "fieldProvenance",
        default,
        skip_deserializing,
        skip_serializing_if = "Option::is_none"
    )]
    pub field_provenance: Option<crate::model::FieldProvenance>,
}

/// The `finding` object of a `security_finding` event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingJson {
    pub id: String,
    pub schema_version: u32,
    pub grade: Grade,
    pub code: String,
    pub detector: DetectorJson,
    pub subjects: Vec<Subject>,
    pub evidence: Vec<EvidenceRef>,
    pub confidence: Confidence,
    pub visibility_gaps: Vec<VisibilityGap>,
    pub summary: String,
    pub first_seen: u64,
    pub last_seen: u64,
    pub occurrences: u64,
    pub state: FindingState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_changed_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_changed_by: Option<ChangedBy>,
    /// KAN-215: set only on a sent copy (`FindingJson::labelled`), never
    /// stored or read.
    #[serde(
        rename = "fieldProvenance",
        default,
        skip_deserializing,
        skip_serializing_if = "Option::is_none"
    )]
    pub field_provenance: Option<crate::model::FieldProvenance>,
}

/// KAN-215 phase 4: never labelled. `detector` names the producer;
/// `subjects` are the finding's identity (with `code`, its de-duplication
/// key) and `evidence` entries are references, like `frameId`.
pub const FINDING_STRUCTURAL: &[&str] = &[
    "type",
    "id",
    "schemaVersion",
    "detector",
    "subjects",
    "evidence",
];

impl FindingJson {
    /// KAN-215: a copy labelled for sending, `confidence` and
    /// `stateChangedBy` included; the stored finding stays bare.
    pub fn labelled(&self) -> FindingJson {
        use crate::model::{FieldProvenance, Label, ProvenanceEntry as E};
        let detector = || E::new(Label::Inferred, "detector");
        let agent = || E::new(Label::Observed, "agent");
        let mut f = self.clone();
        let code = detector();
        let mut m = FieldProvenance::new();
        m.insert(
            "summary",
            E::calculated("finding_summary/1", &[("code", &code)]),
        );
        m.insert("code", code);
        m.insert("grade", detector().method("grade_ladder/1"));
        m.insert("visibilityGaps", detector());
        for k in ["firstSeen", "lastSeen", "occurrences", "state"] {
            m.insert(k, agent());
        }
        if f.state_changed_at.is_some() {
            m.insert("stateChangedAt", agent());
        }
        let mut cm = FieldProvenance::new();
        cm.insert("level", detector());
        cm.insert("reason", detector());
        f.confidence.field_provenance = Some(cm);
        if let Some(by) = f.state_changed_by.as_mut() {
            let mut bm = FieldProvenance::new();
            bm.insert("via", E::new(Label::Observed, "relay"));
            if by.subject.is_some() {
                bm.insert("subject", E::new(Label::Observed, "relay"));
            }
            by.field_provenance = Some(bm);
        }
        f.field_provenance = Some(m);
        f
    }
}

/// What a detector hands in. `grade` is the grade it claims; `basis` is
/// the rule or baseline a `suspicious_activity` departs from;
/// `version_only` says the only observation is a version string.
#[derive(Debug, Clone, PartialEq)]
pub struct FindingDraft {
    pub code: &'static str,
    pub grade: Grade,
    pub detector_id: &'static str,
    pub detector_version: &'static str,
    pub subjects: Vec<Subject>,
    pub evidence: Vec<EvidenceRef>,
    pub confidence: Confidence,
    pub visibility_gaps: Vec<VisibilityGap>,
    pub summary: String,
    pub basis: Option<String>,
    pub version_only: bool,
}

pub fn code_known(code: &str, registry: &[&str]) -> bool {
    registry.contains(&code)
}

/// Distinct detectors among the passive references (a reference without
/// a `source` counts as the reporting detector), plus one for each
/// distinct non-behavioural kind. Advisories don't count.
fn independent_sources(draft: &FindingDraft) -> (usize, bool) {
    let mut detectors = BTreeSet::new();
    let mut kinds = BTreeSet::new();
    for e in &draft.evidence {
        if e.kind.is_passive() {
            detectors.insert(e.source.as_deref().unwrap_or(draft.detector_id));
        } else if e.kind.is_non_behavioural() {
            kinds.insert(e.kind);
        }
    }
    (detectors.len() + kinds.len(), !kinds.is_empty())
}

fn meets(grade: Grade, draft: &FindingDraft) -> bool {
    let has = |k: EvidenceKind| draft.evidence.iter().any(|e| e.kind == k);
    let (sources, non_behavioural) = independent_sources(draft);
    match grade {
        Grade::EvidenceOfCompromise => sources >= 2 && non_behavioural,
        Grade::SuspectedExploitation => sources >= 2,
        Grade::SuspiciousActivity => {
            draft
                .evidence
                .iter()
                .any(|e| e.kind != EvidenceKind::Advisory)
                && draft.basis.as_deref().is_some_and(|b| !b.trim().is_empty())
        }
        Grade::PotentialVulnerability => {
            has(EvidenceKind::Advisory)
                && draft
                    .evidence
                    .iter()
                    .any(|e| e.kind != EvidenceKind::Advisory)
        }
        Grade::ObservedWeakness => {
            !draft.version_only
                && (has(EvidenceKind::Frame)
                    || has(EvidenceKind::Flow)
                    || has(EvidenceKind::ScanResult))
        }
        Grade::Unknown => true,
    }
}

/// The claimed grade, stepped down its ladder until the evidence meets
/// the grade's minimum. A version string alone, with no advisory, gets no
/// grade.
pub fn effective_grade(draft: &FindingDraft) -> Grade {
    if draft.version_only
        && !draft
            .evidence
            .iter()
            .any(|e| e.kind == EvidenceKind::Advisory)
    {
        return Grade::Unknown;
    }
    let mut grade = draft.grade;
    while !meets(grade, draft) {
        grade = grade.next_down();
    }
    grade
}

/// The effective grade, or why the draft is a detector bug: an
/// unregistered code, no confidence reason, no or too many subjects, an
/// over-long summary, or a verdict word below the top two grades.
pub fn check_draft(draft: &FindingDraft, registry: &[&str]) -> Result<Grade, Rejection> {
    if !code_known(draft.code, registry) {
        return Err(Rejection::new(
            "finding.code",
            format!("{} is not a registered finding code", draft.code),
        ));
    }
    if draft.confidence.reason.trim().is_empty() {
        return Err(Rejection::new(
            "finding.confidence",
            "a confidence reason is required",
        ));
    }
    if draft.subjects.is_empty() || draft.subjects.len() > MAX_SUBJECTS {
        return Err(Rejection::new(
            "finding.subjects",
            format!("1 to {MAX_SUBJECTS} subjects are required"),
        ));
    }
    if draft.summary.len() > MAX_SUMMARY_BYTES {
        return Err(Rejection::new(
            "finding.summary",
            format!("the summary is at most {MAX_SUMMARY_BYTES} bytes"),
        ));
    }
    let grade = effective_grade(draft);
    let lower = draft.summary.to_lowercase();
    if !grade.allows_verdict_words() && VERDICT_WORDS.iter().any(|w| lower.contains(w)) {
        return Err(Rejection::new(
            "finding.summary",
            "verdict words are only for suspected_exploitation and evidence_of_compromise",
        ));
    }
    Ok(grade)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REG: &[&str] = &["test-code"];

    fn frame(source: &str) -> EvidenceRef {
        EvidenceRef {
            kind: EvidenceKind::Frame,
            id: format!("pkt-1-{source}"),
            source: Some(source.into()),
            expired: false,
        }
    }

    fn of(kind: EvidenceKind) -> EvidenceRef {
        EvidenceRef {
            kind,
            id: "x".into(),
            source: None,
            expired: false,
        }
    }

    fn draft(grade: Grade, evidence: Vec<EvidenceRef>) -> FindingDraft {
        FindingDraft {
            code: "test-code",
            grade,
            detector_id: "det-a",
            detector_version: "1",
            subjects: vec![Subject::Device {
                ip: Some("192.168.1.20".into()),
                mac: None,
            }],
            evidence,
            confidence: Confidence {
                level: ConfidenceLevel::High,
                reason: "seen".into(),
                field_provenance: None,
            },
            visibility_gaps: vec![],
            summary: "observed".into(),
            basis: None,
            version_only: false,
        }
    }

    #[test]
    fn each_grade_with_its_minimum_keeps_it() {
        let cases = [
            (
                Grade::EvidenceOfCompromise,
                vec![frame("det-a"), of(EvidenceKind::Log)],
            ),
            (
                Grade::SuspectedExploitation,
                vec![frame("det-a"), frame("det-b")],
            ),
            (
                Grade::PotentialVulnerability,
                vec![frame("det-a"), of(EvidenceKind::Advisory)],
            ),
            (Grade::ObservedWeakness, vec![frame("det-a")]),
            (Grade::Unknown, vec![]),
        ];
        for (grade, evidence) in cases {
            assert_eq!(effective_grade(&draft(grade, evidence)), grade, "{grade:?}");
        }
        let mut suspicious = draft(Grade::SuspiciousActivity, vec![frame("det-a")]);
        suspicious.basis = Some("baseline: 3 peers/day".into());
        assert_eq!(effective_grade(&suspicious), Grade::SuspiciousActivity);
    }

    #[test]
    fn each_grade_below_its_minimum_steps_down_its_ladder() {
        // Only behavioural sources: not compromise.
        assert_eq!(
            effective_grade(&draft(
                Grade::EvidenceOfCompromise,
                vec![frame("det-a"), frame("det-b")]
            )),
            Grade::SuspectedExploitation
        );
        // One source, with a basis: suspicious, not exploitation.
        let mut one = draft(Grade::SuspectedExploitation, vec![frame("det-a")]);
        one.basis = Some("rule 7".into());
        assert_eq!(effective_grade(&one), Grade::SuspiciousActivity);
        // No basis: unknown.
        assert_eq!(
            effective_grade(&draft(Grade::SuspiciousActivity, vec![frame("det-a")])),
            Grade::Unknown
        );
        assert_eq!(
            effective_grade(&draft(Grade::PotentialVulnerability, vec![frame("det-a")])),
            Grade::ObservedWeakness
        );
        assert_eq!(
            effective_grade(&draft(
                Grade::ObservedWeakness,
                vec![of(EvidenceKind::Advisory)]
            )),
            Grade::Unknown
        );
    }

    #[test]
    fn two_frames_from_one_detector_are_one_source() {
        let mut d = draft(
            Grade::SuspectedExploitation,
            vec![frame("det-a"), frame("det-a")],
        );
        d.basis = Some("rule".into());
        assert_eq!(effective_grade(&d), Grade::SuspiciousActivity);
        // A reference without a source counts as the reporting detector.
        let mut unsourced = of(EvidenceKind::Flow);
        unsourced.source = None;
        let d = draft(
            Grade::SuspectedExploitation,
            vec![frame("det-a"), unsourced],
        );
        assert_eq!(effective_grade(&d), Grade::Unknown);
    }

    #[test]
    fn a_version_string_alone_is_unknown() {
        let mut d = draft(Grade::ObservedWeakness, vec![frame("det-a")]);
        d.version_only = true;
        assert_eq!(effective_grade(&d), Grade::Unknown);
        let mut d = draft(Grade::SuspiciousActivity, vec![frame("det-a")]);
        d.version_only = true;
        d.basis = Some("rule".into());
        assert_eq!(effective_grade(&d), Grade::Unknown, "no grade at all");
    }

    #[test]
    fn version_plus_advisory_is_potential_vulnerability() {
        let mut d = draft(
            Grade::PotentialVulnerability,
            vec![frame("det-a"), of(EvidenceKind::Advisory)],
        );
        d.version_only = true;
        assert_eq!(effective_grade(&d), Grade::PotentialVulnerability);
    }

    #[test]
    fn forbidden_words_only_in_the_top_two_grades() {
        let mut d = draft(Grade::ObservedWeakness, vec![frame("det-a")]);
        d.summary = "Malicious TLS".into();
        assert_eq!(check_draft(&d, REG).unwrap_err().rule, "finding.summary");
        let mut d = draft(
            Grade::SuspectedExploitation,
            vec![frame("det-a"), frame("det-b")],
        );
        d.summary = "consistent with an exploit of CVE-0".into();
        assert_eq!(check_draft(&d, REG).unwrap(), Grade::SuspectedExploitation);
        // Graded down past the top two, the word is refused.
        let mut d = draft(Grade::SuspectedExploitation, vec![frame("det-a")]);
        d.summary = "attack seen".into();
        assert_eq!(check_draft(&d, REG).unwrap_err().rule, "finding.summary");
    }

    #[test]
    fn unknown_codes_are_refused() {
        let mut d = draft(Grade::ObservedWeakness, vec![frame("det-a")]);
        d.code = "not-registered";
        assert_eq!(check_draft(&d, REG).unwrap_err().rule, "finding.code");
        assert!(CODES.is_empty(), "KAN-414 registers no codes");
    }

    #[test]
    fn drafts_need_a_reason_and_bounded_subjects_and_summary() {
        let mut d = draft(Grade::ObservedWeakness, vec![frame("det-a")]);
        d.confidence.reason = "  ".into();
        assert_eq!(check_draft(&d, REG).unwrap_err().rule, "finding.confidence");
        let mut d = draft(Grade::ObservedWeakness, vec![frame("det-a")]);
        d.subjects.clear();
        assert_eq!(check_draft(&d, REG).unwrap_err().rule, "finding.subjects");
        let mut d = draft(Grade::ObservedWeakness, vec![frame("det-a")]);
        d.subjects = (0..=MAX_SUBJECTS)
            .map(|n| Subject::Flow { id: n.to_string() })
            .collect();
        assert_eq!(check_draft(&d, REG).unwrap_err().rule, "finding.subjects");
        let mut d = draft(Grade::ObservedWeakness, vec![frame("det-a")]);
        d.summary = "s".repeat(MAX_SUMMARY_BYTES + 1);
        assert_eq!(check_draft(&d, REG).unwrap_err().rule, "finding.summary");
    }

    #[test]
    fn finding_json_round_trips_and_omits_absent_fields() {
        let f = FindingJson {
            id: "sf-1-0".into(),
            schema_version: 1,
            grade: Grade::ObservedWeakness,
            code: "test-code".into(),
            detector: DetectorJson {
                id: "det-a".into(),
                version: "1".into(),
            },
            subjects: vec![Subject::Service {
                ip: "192.168.1.20".into(),
                port: 443,
                transport: "tcp".into(),
            }],
            evidence: vec![frame("det-a")],
            confidence: Confidence {
                level: ConfidenceLevel::High,
                reason: "seen".into(),
                field_provenance: None,
            },
            visibility_gaps: vec![VisibilityGap::CaptureDrops],
            summary: "TLS 1.0".into(),
            first_seen: 1,
            last_seen: 2,
            occurrences: 1,
            state: FindingState::Open,
            state_changed_at: None,
            state_changed_by: None,
            field_provenance: None,
        };
        let v = serde_json::to_value(&f).unwrap();
        assert_eq!(v["schemaVersion"], 1);
        assert_eq!(v["visibilityGaps"][0], "capture_drops");
        assert_eq!(v["subjects"][0]["kind"], "service");
        assert!(v["evidence"][0].get("expired").is_none());
        assert!(v.get("stateChangedBy").is_none());
        let back: FindingJson = serde_json::from_value(v).unwrap();
        assert_eq!(back, f);
    }
}
