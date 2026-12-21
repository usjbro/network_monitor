//! KAN-414: the findings this agent holds in memory: de-duplication (spec:
//! the same code and subjects within 10 minutes updates the finding), the
//! per-detector rate limit, and the lifecycle (acknowledge, resolve,
//! expire). Used under the caller's lock; nothing here does I/O.

use std::collections::{BTreeSet, HashMap};

use super::model::{
    check_draft, ChangedBy, DetectorJson, EvidenceKind, EvidenceRef, FindingDraft, FindingJson,
    FindingState, Subject, MAX_EVIDENCE, SCHEMA_VERSION,
};
use crate::scan_policy::Rejection;

/// A repeat this soon after a finding's `lastSeen` updates it.
pub const DEDUP_WINDOW_MS: u64 = 600_000;
/// Findings held (Standing Rule 7); past this a new finding is dropped
/// unless it outranks the lowest-grade finding held.
pub const MAX_FINDINGS: usize = 4096;
/// Broadcasts allowed per detector per second (spec "Rate limit").
pub const MAX_PER_DETECTOR_PER_SECOND: u32 = 20;
/// A repeat that changes nothing material is stored at most this often
/// per finding, so `lastSeen`, `occurrences` and the line's age (what
/// retention goes by) stay current without a line per repeat.
pub const STORE_REFRESH_MS: u64 = DEDUP_WINDOW_MS;
/// `list_security_findings` returns at most this many.
pub const MAX_LIST: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    MemoryFull,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Recorded {
    New(FindingJson),
    /// A repeat. The flag says whether anything that matters changed
    /// (grade, state, visibility gaps or an independent evidence source),
    /// as opposed to only `lastSeen`, `occurrences` and more of the same
    /// evidence.
    Updated(FindingJson, bool),
    Dropped(DropReason),
}

#[derive(Debug, Clone, PartialEq)]
pub enum StateChange {
    Changed(FindingJson),
    /// Already in that state, or past it: nothing changed.
    Unchanged(FindingJson),
    NotFound,
}

/// What makes an evidence reference an independent source (as
/// `model::independent_sources` counts them): its detector for a frame or
/// flow (the reporting detector when it names none), its kind otherwise.
fn class(e: &EvidenceRef, detector: &str) -> (EvidenceKind, String) {
    match e.kind {
        EvidenceKind::Frame | EvidenceKind::Flow => (
            EvidenceKind::Frame,
            e.source.clone().unwrap_or_else(|| detector.to_string()),
        ),
        kind => (kind, String::new()),
    }
}

fn classes(evidence: &[EvidenceRef], detector: &str) -> BTreeSet<(EvidenceKind, String)> {
    evidence.iter().map(|e| class(e, detector)).collect()
}

/// Cuts `evidence` (oldest first) to [`MAX_EVIDENCE`], dropping the oldest
/// reference whose source is still represented by another, so the
/// references that earned the grade stay. Past 16 distinct sources, the
/// oldest frame or flow goes: there are at most four other kinds, so at
/// least a dozen detectors remain and every grade's minimum still holds.
fn trim_evidence(evidence: &mut Vec<EvidenceRef>, detector: &str) {
    while evidence.len() > MAX_EVIDENCE {
        let keys: Vec<_> = evidence.iter().map(|e| class(e, detector)).collect();
        let spare = (0..keys.len()).find(|&i| keys.iter().filter(|k| **k == keys[i]).count() > 1);
        let passive = || {
            evidence
                .iter()
                .position(|e| matches!(e.kind, EvidenceKind::Frame | EvidenceKind::Flow))
        };
        let i = spare.or_else(passive).unwrap_or(0);
        evidence.remove(i);
    }
}

/// `code` plus the subjects as a sorted set, so their order doesn't matter.
fn key(code: &str, subjects: &[Subject]) -> (String, Vec<Subject>) {
    let mut subjects = subjects.to_vec();
    subjects.sort();
    subjects.dedup();
    (code.to_string(), subjects)
}

/// One detector's budget: at most [`MAX_PER_DETECTOR_PER_SECOND`] in each
/// one-second window. A burst inside the window is allowed (detectors
/// report in bursts), unlike `rate_limit::PacketEventLimiter`, which spaces
/// events evenly.
#[derive(Debug, Clone, Copy)]
struct Window {
    start_ms: u64,
    used: u32,
}

pub struct FindingSet {
    /// Oldest first.
    findings: Vec<FindingJson>,
    next: u64,
    agent_start_ms: u64,
    limiters: HashMap<String, Window>,
    /// The finding the last `record` evicted to make room, so a caller
    /// whose store refused the new finding can put it back.
    evicted: Option<FindingJson>,
    /// When each finding was last written to the store.
    stored_at: HashMap<String, u64>,
}

impl FindingSet {
    pub fn new(agent_start_ms: u64) -> FindingSet {
        FindingSet {
            findings: Vec::new(),
            next: 0,
            agent_start_ms,
            limiters: HashMap::new(),
            evicted: None,
            stored_at: HashMap::new(),
        }
    }

    /// `sf-<agentStartMs>-<n>`, never one a loaded finding already has.
    fn next_id(&mut self) -> String {
        loop {
            let id = format!("sf-{}-{}", self.agent_start_ms, self.next);
            self.next += 1;
            if self.get_ref(&id).is_none() {
                return id;
            }
        }
    }

    fn get_ref(&self, id: &str) -> Option<&FindingJson> {
        self.findings.iter().find(|f| f.id == id)
    }

    /// Checks and grades `draft`, then updates the matching finding seen
    /// within [`DEDUP_WINDOW_MS`] or adds a new one. A repeat reopens a
    /// resolved finding and keeps the higher grade.
    pub fn record(
        &mut self,
        draft: FindingDraft,
        registry: &[&str],
        now_ms: u64,
    ) -> Result<Recorded, Rejection> {
        self.evicted = None;
        let mut draft = draft;
        // Graded on what is kept.
        trim_evidence(&mut draft.evidence, draft.detector_id);
        let grade = check_draft(&draft, registry)?;
        // The rule or baseline a `suspicious_activity` rests on is kept in
        // the confidence reason, where the operator can see it.
        if let Some(basis) = draft.basis.as_deref().filter(|b| !b.trim().is_empty()) {
            if !draft.confidence.reason.contains(basis) {
                draft.confidence.reason = format!("{} (basis: {basis})", draft.confidence.reason);
            }
        }
        let wanted = key(draft.code, &draft.subjects);
        // Stored subjects are already sorted and de-duplicated (new
        // findings store the key's subjects), so compare them directly.
        let existing = self.findings.iter_mut().find(|f| {
            f.code == wanted.0
                && now_ms.saturating_sub(f.last_seen) <= DEDUP_WINDOW_MS
                && f.subjects == wanted.1
        });
        if let Some(f) = existing {
            let detector = f.detector.id.clone();
            let before = (
                f.grade,
                f.state,
                f.visibility_gaps.clone(),
                classes(&f.evidence, &detector),
            );
            f.last_seen = f.last_seen.max(now_ms);
            f.occurrences += 1;
            let escalated = grade.rank() > f.grade.rank();
            if escalated {
                f.grade = grade;
            }
            // A re-sent reference moves to the newest position. A frame or
            // flow from another detector that names no source is that
            // detector's, not the finding's reporting detector's.
            let reporter = draft.detector_id;
            for mut e in draft.evidence {
                if matches!(e.kind, EvidenceKind::Frame | EvidenceKind::Flow)
                    && e.source.is_none()
                    && reporter != detector
                {
                    e.source = Some(reporter.to_string());
                }
                // The same reference is the same kind, id and source: one
                // frame cited by two detectors is two sources.
                let key = class(&e, &detector);
                f.evidence
                    .retain(|x| !(x.kind == e.kind && x.id == e.id && class(x, &detector) == key));
                f.evidence.push(e);
            }
            trim_evidence(&mut f.evidence, &detector);
            for g in draft.visibility_gaps {
                if !f.visibility_gaps.contains(&g) {
                    f.visibility_gaps.push(g);
                }
            }
            f.visibility_gaps.sort();
            f.confidence = draft.confidence;
            f.summary = draft.summary;
            // A repeat reopens a resolved finding; an escalation also
            // reopens an acknowledged one, so an old acknowledgement can't
            // hide it.
            if f.state == FindingState::Resolved
                || (escalated && f.state == FindingState::Acknowledged)
            {
                f.state = FindingState::Open;
                f.state_changed_at = None;
                f.state_changed_by = None;
            }
            let material = before
                != (
                    f.grade,
                    f.state,
                    f.visibility_gaps.clone(),
                    classes(&f.evidence, &detector),
                );
            return Ok(Recorded::Updated(f.clone(), material));
        }
        if self.findings.len() >= MAX_FINDINGS {
            // Full: make room only by evicting the oldest finding of the
            // lowest grade, and only for a finding that outranks it, so a
            // flood of low-grade findings can't hide a higher one. The
            // evicted finding stays in the store.
            let victim = self
                .findings
                .iter()
                .enumerate()
                .min_by_key(|(_, f)| (f.grade.rank(), f.last_seen))
                .map(|(i, f)| (i, f.grade.rank()));
            match victim {
                Some((i, rank)) if grade.rank() > rank => {
                    let victim = self.findings.remove(i);
                    self.stored_at.remove(&victim.id);
                    self.evicted = Some(victim);
                }
                _ => return Ok(Recorded::Dropped(DropReason::MemoryFull)),
            }
        }
        let evidence = draft.evidence;
        let mut visibility_gaps = draft.visibility_gaps;
        visibility_gaps.sort();
        visibility_gaps.dedup();
        let finding = FindingJson {
            id: self.next_id(),
            schema_version: SCHEMA_VERSION,
            grade,
            code: draft.code.to_string(),
            detector: DetectorJson {
                id: draft.detector_id.to_string(),
                version: draft.detector_version.to_string(),
            },
            subjects: wanted.1,
            evidence,
            confidence: draft.confidence,
            visibility_gaps,
            summary: draft.summary,
            first_seen: now_ms,
            last_seen: now_ms,
            occurrences: 1,
            state: FindingState::Open,
            state_changed_at: None,
            state_changed_by: None,
            field_provenance: None,
        };
        self.findings.push(finding.clone());
        Ok(Recorded::New(finding))
    }

    /// Whether `detector` may broadcast one more finding now: at most
    /// [`MAX_PER_DETECTOR_PER_SECOND`] per second, each detector apart.
    pub fn admit(&mut self, detector: &str, now_ms: u64) -> bool {
        let w = self.limiters.entry(detector.to_string()).or_insert(Window {
            start_ms: now_ms,
            used: 0,
        });
        if now_ms.saturating_sub(w.start_ms) >= 1000 {
            *w = Window {
                start_ms: now_ms,
                used: 0,
            };
        }
        if w.used >= MAX_PER_DETECTOR_PER_SECOND {
            return false;
        }
        w.used += 1;
        true
    }

    /// Acknowledges (from `open`) or resolves (from `open` or
    /// `acknowledged`). Anything else changes nothing.
    pub fn set_state(
        &mut self,
        id: &str,
        to: FindingState,
        by: ChangedBy,
        now_ms: u64,
    ) -> StateChange {
        let Some(f) = self.findings.iter_mut().find(|f| f.id == id) else {
            return StateChange::NotFound;
        };
        let allowed = match to {
            FindingState::Acknowledged => f.state == FindingState::Open,
            FindingState::Resolved => {
                matches!(f.state, FindingState::Open | FindingState::Acknowledged)
            }
            FindingState::Open | FindingState::Expired => false,
        };
        if !allowed {
            return StateChange::Unchanged(f.clone());
        }
        f.state = to;
        f.state_changed_at = Some(now_ms);
        f.state_changed_by = Some(by);
        StateChange::Changed(f.clone())
    }

    /// Marks findings not seen since `cutoff_ms` `expired`, removes them,
    /// and returns them for one last broadcast.
    pub fn expire_before(&mut self, cutoff_ms: u64) -> Vec<FindingJson> {
        let mut gone = Vec::new();
        let stored_at = &mut self.stored_at;
        self.findings.retain(|f| {
            if f.last_seen < cutoff_ms {
                stored_at.remove(&f.id);
                let mut f = f.clone();
                f.state = FindingState::Expired;
                gone.push(f);
                false
            } else {
                true
            }
        });
        gone
    }

    /// Findings seen at or after `since`, newest `lastSeen` first, at most
    /// `limit` (default and maximum [`MAX_LIST`]), optionally in one state.
    pub fn list(
        &self,
        since: Option<u64>,
        limit: Option<u32>,
        state: Option<FindingState>,
    ) -> Vec<FindingJson> {
        let limit = limit.map_or(MAX_LIST, |l| (l as usize).min(MAX_LIST));
        let since = since.unwrap_or(0);
        let mut out: Vec<FindingJson> = self
            .findings
            .iter()
            .filter(|f| f.last_seen >= since && state.is_none_or(|s| f.state == s))
            .cloned()
            .collect();
        out.sort_by_key(|f| std::cmp::Reverse(f.last_seen));
        out.truncate(limit);
        out
    }

    /// Removes a finding that couldn't be kept (its store line was
    /// refused).
    pub fn remove(&mut self, id: &str) {
        self.findings.retain(|f| f.id != id);
        self.stored_at.remove(id);
    }

    /// Whether a change to `id` should be written to the store now: a
    /// material change always, otherwise at most every
    /// [`STORE_REFRESH_MS`]. Records the write when it says yes.
    pub fn due_for_store(&mut self, id: &str, material: bool, now_ms: u64) -> bool {
        let due = material
            || self
                .stored_at
                .get(id)
                .is_none_or(|&at| now_ms.saturating_sub(at) >= STORE_REFRESH_MS);
        if due {
            self.stored_at.insert(id.to_string(), now_ms);
        }
        due
    }

    /// Puts back the finding the last `record` evicted, if any.
    pub fn restore_evicted(&mut self) {
        if let Some(f) = self.evicted.take() {
            if self.findings.len() < MAX_FINDINGS {
                self.findings.insert(0, f);
            }
        }
    }

    pub fn get(&self, id: &str) -> Option<FindingJson> {
        self.get_ref(id).cloned()
    }

    /// A finding reloaded from the store at startup. Expired ones, ids
    /// already held and anything past [`MAX_FINDINGS`] are left out.
    pub fn insert_loaded(&mut self, mut finding: FindingJson) {
        finding.subjects = key(&finding.code, &finding.subjects).1;
        if finding.state != FindingState::Expired
            && self.get_ref(&finding.id).is_none()
            && self.findings.len() < MAX_FINDINGS
        {
            self.findings.push(finding);
        }
    }

    pub fn len(&self) -> usize {
        self.findings.len()
    }

    pub fn is_empty(&self) -> bool {
        self.findings.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::model::{
        Confidence, ConfidenceLevel, EvidenceKind, EvidenceRef, Grade, Subject, VisibilityGap,
    };

    const REG: &[&str] = &["test-code", "other-code"];
    const START: u64 = 1_765_600_000_000;
    const NOW: u64 = 1_765_700_000_000;

    fn device(ip: &str) -> Subject {
        Subject::Device {
            ip: Some(ip.into()),
            mac: None,
        }
    }

    fn draft(subjects: Vec<Subject>, frame: &str) -> FindingDraft {
        FindingDraft {
            code: "test-code",
            grade: Grade::ObservedWeakness,
            detector_id: "det-a",
            detector_version: "1",
            subjects,
            evidence: vec![EvidenceRef {
                kind: EvidenceKind::Frame,
                id: frame.into(),
                source: None,
                expired: false,
            }],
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

    fn by() -> ChangedBy {
        ChangedBy {
            via: "session".into(),
            subject: None,
            field_provenance: None,
        }
    }

    fn new_id(r: Result<Recorded, Rejection>) -> String {
        match r.unwrap() {
            Recorded::New(f) => f.id,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_repeat_within_ten_minutes_updates_the_finding() {
        let mut set = FindingSet::new(START);
        let id = new_id(set.record(draft(vec![device("10.0.0.1")], "pkt-1"), REG, NOW));
        let mut again = draft(vec![device("10.0.0.1")], "pkt-2");
        again.visibility_gaps = vec![VisibilityGap::CaptureDrops];
        match set.record(again, REG, NOW + DEDUP_WINDOW_MS).unwrap() {
            Recorded::Updated(f, _) => {
                assert_eq!(f.id, id);
                assert_eq!(f.occurrences, 2);
                assert_eq!(f.first_seen, NOW);
                assert_eq!(f.last_seen, NOW + DEDUP_WINDOW_MS);
                assert_eq!(f.evidence.len(), 2);
                assert_eq!(f.visibility_gaps, vec![VisibilityGap::CaptureDrops]);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn evidence_is_kept_to_the_newest_sixteen() {
        let mut set = FindingSet::new(START);
        for n in 0..20 {
            set.record(
                draft(vec![device("10.0.0.1")], &format!("pkt-{n}")),
                REG,
                NOW + n,
            )
            .unwrap();
        }
        let f = &set.list(None, None, None)[0];
        assert_eq!(f.occurrences, 20);
        assert_eq!(f.evidence.len(), MAX_EVIDENCE);
        assert_eq!(f.evidence[0].id, "pkt-4");
        assert_eq!(f.evidence[15].id, "pkt-19");
    }

    #[test]
    fn a_repeat_after_ten_minutes_is_a_new_finding() {
        let mut set = FindingSet::new(START);
        let first = new_id(set.record(draft(vec![device("10.0.0.1")], "pkt-1"), REG, NOW));
        let second = new_id(set.record(
            draft(vec![device("10.0.0.1")], "pkt-2"),
            REG,
            NOW + DEDUP_WINDOW_MS + 1,
        ));
        assert_ne!(first, second);
        // A different code is a different finding.
        let mut other = draft(vec![device("10.0.0.1")], "pkt-3");
        other.code = "other-code";
        new_id(set.record(other, REG, NOW + DEDUP_WINDOW_MS + 2));
    }

    #[test]
    fn subject_order_does_not_matter() {
        let mut set = FindingSet::new(START);
        new_id(set.record(
            draft(vec![device("10.0.0.1"), device("10.0.0.2")], "pkt-1"),
            REG,
            NOW,
        ));
        assert!(matches!(
            set.record(
                draft(vec![device("10.0.0.2"), device("10.0.0.1")], "pkt-2"),
                REG,
                NOW + 1
            )
            .unwrap(),
            Recorded::Updated(..)
        ));
    }

    #[test]
    fn a_repeat_reopens_a_resolved_finding_but_not_an_acknowledged_one() {
        let mut set = FindingSet::new(START);
        let a = new_id(set.record(draft(vec![device("10.0.0.1")], "p"), REG, NOW));
        let b = new_id(set.record(draft(vec![device("10.0.0.2")], "p"), REG, NOW));
        set.set_state(&a, FindingState::Resolved, by(), NOW + 1);
        set.set_state(&b, FindingState::Acknowledged, by(), NOW + 1);
        let Recorded::Updated(fa, _) = set
            .record(draft(vec![device("10.0.0.1")], "q"), REG, NOW + 2)
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(fa.state, FindingState::Open);
        assert_eq!(fa.state_changed_by, None);
        let Recorded::Updated(fb, _) = set
            .record(draft(vec![device("10.0.0.2")], "q"), REG, NOW + 2)
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(fb.state, FindingState::Acknowledged);
    }

    #[test]
    fn the_limiter_admits_twenty_per_second_per_detector() {
        let mut set = FindingSet::new(START);
        for _ in 0..MAX_PER_DETECTOR_PER_SECOND {
            assert!(set.admit("det-a", NOW));
        }
        assert!(!set.admit("det-a", NOW + 999));
        assert!(set.admit("det-b", NOW + 999), "detectors are independent");
        assert!(set.admit("det-a", NOW + 1000));
    }

    #[test]
    fn ack_then_resolve_and_the_no_ops() {
        let mut set = FindingSet::new(START);
        let id = new_id(set.record(draft(vec![device("10.0.0.1")], "p"), REG, NOW));
        match set.set_state(&id, FindingState::Acknowledged, by(), NOW + 5) {
            StateChange::Changed(f) => {
                assert_eq!(f.state, FindingState::Acknowledged);
                assert_eq!(f.state_changed_at, Some(NOW + 5));
                assert_eq!(f.state_changed_by, Some(by()));
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            set.set_state(&id, FindingState::Acknowledged, by(), NOW + 6),
            StateChange::Unchanged(_)
        ));
        assert!(matches!(
            set.set_state(&id, FindingState::Resolved, by(), NOW + 7),
            StateChange::Changed(_)
        ));
        for to in [FindingState::Acknowledged, FindingState::Resolved] {
            assert!(matches!(
                set.set_state(&id, to, by(), NOW + 8),
                StateChange::Unchanged(_)
            ));
        }
        assert!(matches!(
            set.set_state("sf-1-99", FindingState::Resolved, by(), NOW),
            StateChange::NotFound
        ));
    }

    #[test]
    fn memory_full_drops_new_but_updates_existing() {
        let mut set = FindingSet::new(START);
        for n in 0..MAX_FINDINGS {
            new_id(set.record(
                draft(vec![Subject::Flow { id: n.to_string() }], "p"),
                REG,
                NOW,
            ));
        }
        assert!(matches!(
            set.record(draft(vec![device("10.0.0.9")], "p"), REG, NOW)
                .unwrap(),
            Recorded::Dropped(DropReason::MemoryFull)
        ));
        assert!(matches!(
            set.record(
                draft(vec![Subject::Flow { id: "0".into() }], "q"),
                REG,
                NOW + 1
            )
            .unwrap(),
            Recorded::Updated(..)
        ));
    }

    #[test]
    fn a_draft_that_fails_its_checks_is_refused() {
        let mut set = FindingSet::new(START);
        let mut bad = draft(vec![device("10.0.0.1")], "p");
        bad.code = "nope";
        assert_eq!(set.record(bad, REG, NOW).unwrap_err().rule, "finding.code");
        assert!(set.list(None, None, None).is_empty());
    }

    #[test]
    fn expire_before_marks_and_removes() {
        let mut set = FindingSet::new(START);
        let old = new_id(set.record(draft(vec![device("10.0.0.1")], "p"), REG, NOW - 10));
        new_id(set.record(draft(vec![device("10.0.0.2")], "p"), REG, NOW));
        let gone = set.expire_before(NOW - 5);
        assert_eq!(gone.len(), 1);
        assert_eq!(gone[0].id, old);
        assert_eq!(gone[0].state, FindingState::Expired);
        assert!(set.get(&old).is_none());
        assert_eq!(set.list(None, None, None).len(), 1);
    }

    #[test]
    fn list_is_newest_last_seen_first_clamped_and_filtered_by_state() {
        let mut set = FindingSet::new(START);
        for n in 0..120u64 {
            set.record(
                draft(vec![Subject::Flow { id: n.to_string() }], "p"),
                REG,
                NOW + n,
            )
            .unwrap();
        }
        let all = set.list(None, Some(500), None);
        assert_eq!(all.len(), MAX_LIST);
        assert_eq!(all[0].last_seen, NOW + 119);
        assert_eq!(set.list(Some(NOW + 115), None, None).len(), 5);
        let id = all[3].id.clone();
        set.set_state(&id, FindingState::Acknowledged, by(), NOW + 200);
        let acked = set.list(None, None, Some(FindingState::Acknowledged));
        assert_eq!(acked.len(), 1);
        assert_eq!(acked[0].id, id);
    }

    #[test]
    fn ids_skip_loaded_ones() {
        let mut set = FindingSet::new(START);
        let id = new_id(set.record(draft(vec![device("10.0.0.1")], "p"), REG, NOW));
        let loaded = set.get(&id).unwrap();
        let mut restarted = FindingSet::new(START);
        restarted.insert_loaded(loaded);
        let next = new_id(restarted.record(draft(vec![device("10.0.0.2")], "p"), REG, NOW));
        assert_ne!(next, id);
        // A loaded finding is still de-duplicated against.
        assert!(matches!(
            restarted
                .record(draft(vec![device("10.0.0.1")], "q"), REG, NOW + 1)
                .unwrap(),
            Recorded::Updated(..)
        ));
    }

    fn exploitation(subject: Subject) -> FindingDraft {
        let mut d = draft(vec![subject], "p");
        d.grade = Grade::SuspectedExploitation;
        d.evidence.push(EvidenceRef {
            kind: EvidenceKind::Frame,
            id: "p2".into(),
            source: Some("det-b".into()),
            expired: false,
        });
        d
    }

    #[test]
    fn a_full_set_evicts_a_lower_grade_for_a_higher_one() {
        let mut set = FindingSet::new(START);
        for n in 0..MAX_FINDINGS {
            new_id(set.record(
                draft(vec![Subject::Flow { id: n.to_string() }], "p"),
                REG,
                NOW + n as u64,
            ));
        }
        // An equal grade is still dropped.
        assert!(matches!(
            set.record(draft(vec![device("10.0.0.9")], "p"), REG, NOW + 9_000)
                .unwrap(),
            Recorded::Dropped(DropReason::MemoryFull)
        ));
        // A higher grade evicts the oldest of the lowest grade.
        let id = new_id(set.record(exploitation(device("10.0.0.9")), REG, NOW + 9_001));
        assert_eq!(set.len(), MAX_FINDINGS);
        assert!(set.get(&id).is_some());
        assert_eq!(
            set.findings
                .iter()
                .filter(|f| f.subjects == vec![Subject::Flow { id: "0".into() }])
                .count(),
            0,
            "the oldest lowest-grade finding was evicted"
        );
    }

    #[test]
    fn an_escalation_reopens_an_acknowledged_finding() {
        let mut set = FindingSet::new(START);
        let id = new_id(set.record(draft(vec![device("10.0.0.1")], "p"), REG, NOW));
        set.set_state(&id, FindingState::Acknowledged, by(), NOW + 1);
        // Same grade: stays acknowledged.
        let Recorded::Updated(f, _) = set
            .record(draft(vec![device("10.0.0.1")], "q"), REG, NOW + 2)
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(f.state, FindingState::Acknowledged);
        // Higher grade: reopened.
        let Recorded::Updated(f, _) = set
            .record(exploitation(device("10.0.0.1")), REG, NOW + 3)
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(f.grade, Grade::SuspectedExploitation);
        assert_eq!(f.state, FindingState::Open);
        assert_eq!(f.state_changed_by, None);
    }

    fn ev(kind: EvidenceKind, id: &str, source: Option<&str>) -> EvidenceRef {
        EvidenceRef {
            kind,
            id: id.into(),
            source: source.map(str::to_string),
            expired: false,
        }
    }

    #[test]
    fn repeats_never_trim_the_evidence_that_earned_the_grade() {
        let mut set = FindingSet::new(START);
        let mut first = draft(vec![device("10.0.0.1")], "f0");
        first.grade = Grade::PotentialVulnerability;
        first
            .evidence
            .push(ev(EvidenceKind::Advisory, "adv-1", None));
        set.record(first, REG, NOW).unwrap();
        for n in 1..30u64 {
            let mut again = draft(vec![device("10.0.0.1")], &format!("f{n}"));
            again.grade = Grade::PotentialVulnerability;
            again
                .evidence
                .push(ev(EvidenceKind::Advisory, "adv-1", None));
            set.record(again, REG, NOW + n).unwrap();
        }
        let f = &set.list(None, None, None)[0];
        assert_eq!(f.grade, Grade::PotentialVulnerability);
        assert_eq!(f.evidence.len(), MAX_EVIDENCE);
        assert!(f.evidence.iter().any(|e| e.kind == EvidenceKind::Advisory));
        assert_eq!(
            f.evidence.last().unwrap().id,
            "adv-1",
            "a re-sent reference moves to newest"
        );
    }

    #[test]
    fn trimming_keeps_one_reference_per_independent_source() {
        let mut set = FindingSet::new(START);
        let mut d = draft(vec![device("10.0.0.1")], "a-0");
        d.grade = Grade::SuspectedExploitation;
        // The other detector's frame is the oldest; twenty of our own follow.
        d.evidence = vec![ev(EvidenceKind::Frame, "b-0", Some("det-b"))];
        for n in 0..20 {
            d.evidence
                .push(ev(EvidenceKind::Frame, &format!("a-{n}"), None));
        }
        let Recorded::New(f) = set.record(d, REG, NOW).unwrap() else {
            panic!()
        };
        assert_eq!(f.grade, Grade::SuspectedExploitation);
        assert_eq!(f.evidence.len(), MAX_EVIDENCE);
        assert!(f
            .evidence
            .iter()
            .any(|e| e.source.as_deref() == Some("det-b")));
        assert_eq!(f.evidence.last().unwrap().id, "a-19", "newest kept");
    }

    #[test]
    fn an_update_says_whether_it_changed_anything_that_matters() {
        let mut set = FindingSet::new(START);
        set.record(draft(vec![device("10.0.0.1")], "p0"), REG, NOW)
            .unwrap();
        // Another frame from the same detector: not material.
        let Recorded::Updated(_, material) = set
            .record(draft(vec![device("10.0.0.1")], "p1"), REG, NOW + 1)
            .unwrap()
        else {
            panic!()
        };
        assert!(!material);
        // A new visibility gap is.
        let mut gap = draft(vec![device("10.0.0.1")], "p2");
        gap.visibility_gaps = vec![VisibilityGap::CaptureDrops];
        let Recorded::Updated(_, material) = set.record(gap, REG, NOW + 2).unwrap() else {
            panic!()
        };
        assert!(material);
    }

    #[test]
    fn a_repeat_from_another_detector_keeps_its_own_source() {
        let mut set = FindingSet::new(START);
        set.record(draft(vec![device("10.0.0.1")], "a-0"), REG, NOW)
            .unwrap();
        let mut other = draft(vec![device("10.0.0.1")], "b-0");
        other.detector_id = "det-b";
        other.grade = Grade::SuspectedExploitation;
        let Recorded::Updated(f, _) = set.record(other, REG, NOW + 1).unwrap() else {
            panic!()
        };
        let b = f.evidence.iter().find(|e| e.id == "b-0").unwrap();
        assert_eq!(b.source.as_deref(), Some("det-b"), "not credited to det-a");
    }

    #[test]
    fn the_same_frame_from_two_detectors_stays_two_sources_across_repeats() {
        let mut set = FindingSet::new(START);
        let both = || {
            let mut d = draft(vec![device("10.0.0.1")], "x");
            d.grade = Grade::SuspectedExploitation;
            d.evidence = vec![
                ev(EvidenceKind::Frame, "pkt-9", Some("det-a")),
                ev(EvidenceKind::Frame, "pkt-9", Some("det-b")),
            ];
            d
        };
        set.record(both(), REG, NOW).unwrap();
        let Recorded::Updated(f, _) = set.record(both(), REG, NOW + 1).unwrap() else {
            panic!()
        };
        assert_eq!(f.grade, Grade::SuspectedExploitation);
        assert_eq!(f.evidence.len(), 2, "{:?}", f.evidence);
    }

    #[test]
    fn past_sixteen_sources_the_grade_evidence_still_stays() {
        let mut set = FindingSet::new(START);
        let mut first = draft(vec![device("10.0.0.1")], "f0");
        first.grade = Grade::PotentialVulnerability;
        first
            .evidence
            .push(ev(EvidenceKind::Advisory, "adv-1", None));
        set.record(first, REG, NOW).unwrap();
        // Twenty more detectors, each its own source.
        for n in 1..=20u64 {
            let mut again = draft(vec![device("10.0.0.1")], &format!("g{n}"));
            again.evidence = vec![ev(
                EvidenceKind::Frame,
                &format!("g{n}"),
                Some(&format!("det-{n}")),
            )];
            set.record(again, REG, NOW + n).unwrap();
        }
        let f = &set.list(None, None, None)[0];
        assert_eq!(f.evidence.len(), MAX_EVIDENCE);
        assert!(f.evidence.iter().any(|e| e.kind == EvidenceKind::Advisory));
    }

    #[test]
    fn the_basis_reaches_the_confidence_reason() {
        let mut set = FindingSet::new(START);
        let mut d = draft(vec![device("10.0.0.1")], "p");
        d.grade = Grade::SuspiciousActivity;
        d.basis = Some("baseline: 3 peers/day".into());
        let Recorded::New(f) = set.record(d, REG, NOW).unwrap() else {
            panic!()
        };
        assert_eq!(f.grade, Grade::SuspiciousActivity);
        assert!(
            f.confidence.reason.contains("baseline: 3 peers/day"),
            "{}",
            f.confidence.reason
        );
    }
}
