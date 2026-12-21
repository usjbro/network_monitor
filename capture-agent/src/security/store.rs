//! KAN-414: the findings store, `~/.network-monitor/security/findings.jsonl`
//! (spec "Lifecycle": agent-owned, separate from the scan store, 3-day
//! retention). One line per new finding and per change, so the latest line
//! for an id is its current state. Same directory and file checks as the
//! scan store (`crate::bounded_log`).

use std::collections::HashMap;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use super::model::FindingJson;
use crate::bounded_log::BoundedLog;
use crate::scan_policy::Rejection;

/// KAN-210 retention class (`docs/data-model.md`).
pub const RETENTION: crate::model::RetentionClass = crate::model::RetentionClass::Short;

pub const FINDINGS_FILE: &str = "findings.jsonl";
/// Standing Rule 7: raising either needs an approved plan.
pub const MAX_FINDINGS_BYTES: u64 = 16 * 1024 * 1024;
pub const RETENTION_DAYS: u32 = 3;

/// One store line. `at` is when the line was written: what retention goes
/// by, and which line for an id is current (the greatest `at`; ties go to
/// the later line), never the file order.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoreLine {
    pub at: u64,
    pub finding: FindingJson,
}

/// `$HOME/.network-monitor/security`. Creates nothing.
pub fn default_dir() -> Result<PathBuf, Rejection> {
    let home = std::env::var_os("HOME")
        .ok_or_else(|| Rejection::new("security.dir", "HOME is not set"))?;
    Ok(PathBuf::from(home).join(".network-monitor/security"))
}

pub struct FindingStore {
    log: BoundedLog,
    /// Set when a compaction freed nothing: the store holds only current
    /// lines, so compacting again on the next refusal would reread the
    /// whole file for nothing. Cleared by an update, which supersedes a
    /// line.
    nothing_to_compact: AtomicBool,
    #[cfg(test)]
    compactions: std::sync::atomic::AtomicU64,
}

impl FindingStore {
    /// Checks (or creates) `dir`, prunes lines older than
    /// [`RETENTION_DAYS`] and opens the store for append.
    pub fn open(dir: &Path, now_ms: u64) -> Result<FindingStore, Rejection> {
        FindingStore::open_with_cap(dir, now_ms, MAX_FINDINGS_BYTES)
    }

    pub(crate) fn open_with_cap(
        dir: &Path,
        now_ms: u64,
        cap: u64,
    ) -> Result<FindingStore, Rejection> {
        BoundedLog::open(dir, FINDINGS_FILE, "security", cap, RETENTION_DAYS, now_ms).map(|log| {
            FindingStore {
                log,
                nothing_to_compact: AtomicBool::new(false),
                #[cfg(test)]
                compactions: std::sync::atomic::AtomicU64::new(0),
            }
        })
    }

    /// A new finding: refused past three quarters of the cap
    /// (`security.full`), so updates and lifecycle changes to findings
    /// already held keep room.
    pub fn write_new(&self, finding: &FindingJson, now_ms: u64) -> Result<(), Rejection> {
        let line = line(finding, now_ms);
        self.when_full_compact(|| self.log.append_soft(&line, now_ms))
    }

    /// A repeat or a state change: may use the whole cap.
    pub fn write_update(&self, finding: &FindingJson, now_ms: u64) -> Result<(), Rejection> {
        let line = line(finding, now_ms);
        let written = self.when_full_compact(|| self.log.append(&line, now_ms));
        if written.is_ok() {
            self.nothing_to_compact.store(false, Ordering::SeqCst);
        }
        written
    }

    /// How many compactions ran (tests only).
    #[cfg(test)]
    pub(crate) fn compactions(&self) -> u64 {
        self.compactions.load(Ordering::SeqCst)
    }

    /// Drops superseded lines; remembers when there were none.
    fn compact(&self) -> Result<bool, Rejection> {
        #[cfg(test)]
        self.compactions.fetch_add(1, Ordering::SeqCst);
        let freed = self.log.compact(line_key)?;
        self.nothing_to_compact.store(!freed, Ordering::SeqCst);
        Ok(freed)
    }

    /// Runs `write`; if the store is full, drops superseded lines (all but
    /// the current one per finding) and tries once more, so repeats of one
    /// finding never crowd out new ones.
    fn when_full_compact(
        &self,
        write: impl Fn() -> Result<(), Rejection>,
    ) -> Result<(), Rejection> {
        match write() {
            Err(e)
                if e.rule == "security.full" && !self.nothing_to_compact.load(Ordering::SeqCst) =>
            {
                if self.compact()? {
                    write()
                } else {
                    Err(e)
                }
            }
            other => other,
        }
    }

    /// The current line for each id (greatest `at`) seen at or after
    /// `min_last_seen`, at most `max`: the highest grades first, then the
    /// most recently seen. Findings past retention are left out before the
    /// limit applies (an acknowledged finding's line can be recent while
    /// the finding itself has expired). Lines that don't parse are skipped and counted in one log line.
    pub fn load(&self, max: usize, min_last_seen: u64) -> Vec<FindingJson> {
        let mut latest: HashMap<String, (u64, FindingJson)> = HashMap::new();
        let mut skipped = 0usize;
        let read = self.log.read_lines(|bytes| {
            match serde_json::from_slice::<StoreLine>(bytes) {
                Ok(l) => {
                    let newer = latest.get(&l.finding.id).is_none_or(|(at, _)| l.at >= *at);
                    if newer {
                        latest.insert(l.finding.id.clone(), (l.at, l.finding));
                    }
                }
                Err(_) => skipped += 1,
            }
            ControlFlow::Continue(())
        });
        if let Err(e) = read {
            eprintln!("capture-agent: security findings store not read: {e}");
        }
        if skipped > 0 {
            eprintln!(
                "capture-agent: security findings store: skipped {skipped} unreadable line(s)"
            );
        }
        let mut out: Vec<FindingJson> = latest
            .into_values()
            .map(|(_, f)| f)
            .filter(|f| f.last_seen >= min_last_seen)
            .collect();
        // Higher grades first, then the most recently seen, as the memory
        // cap keeps them: a restart never trades a higher-grade finding
        // for a newer, lower one.
        out.sort_by_key(|f| {
            (
                std::cmp::Reverse(f.grade.rank()),
                std::cmp::Reverse(f.last_seen),
            )
        });
        out.truncate(max);
        out
    }

    /// The hourly prune: lines past retention, then superseded lines.
    pub fn prune_now(&self, now_ms: u64) -> Result<(), Rejection> {
        self.log.prune_now(now_ms, RETENTION_DAYS)?;
        self.compact().map(|_| ())
    }
}

/// A line's finding id and `at`, for compaction.
fn line_key(bytes: &[u8]) -> Option<(String, u64)> {
    let v: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    Some((v["finding"]["id"].as_str()?.to_string(), v["at"].as_u64()?))
}

fn line(finding: &FindingJson, now_ms: u64) -> StoreLine {
    StoreLine {
        at: now_ms,
        finding: finding.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::model::{
        Confidence, ConfidenceLevel, DetectorJson, FindingState, Grade, Subject,
    };
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};

    const DAY_MS: u64 = 86_400_000;
    const NOW: u64 = 1_765_700_000_000;

    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("security-store-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn store_dir(&self) -> PathBuf {
            self.0.join("security")
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn finding(id: &str, last_seen: u64, state: FindingState) -> FindingJson {
        FindingJson {
            id: id.into(),
            schema_version: 1,
            grade: Grade::ObservedWeakness,
            code: "test-code".into(),
            detector: DetectorJson {
                id: "det-a".into(),
                version: "1".into(),
            },
            subjects: vec![Subject::Flow { id: "f".into() }],
            evidence: vec![],
            confidence: Confidence {
                level: ConfidenceLevel::Low,
                reason: "r".into(),
                field_provenance: None,
            },
            visibility_gaps: vec![],
            summary: "s".into(),
            first_seen: last_seen,
            last_seen,
            occurrences: 1,
            state,
            state_changed_at: None,
            state_changed_by: None,
            field_provenance: None,
        }
    }

    fn line_len(f: &FindingJson) -> u64 {
        serde_json::to_vec(&StoreLine {
            at: NOW,
            finding: f.clone(),
        })
        .unwrap()
        .len() as u64
            + 1
    }

    #[test]
    fn latest_line_per_id_wins_on_load() {
        let dir = Dir::new("latest");
        {
            let store = FindingStore::open(&dir.store_dir(), NOW).unwrap();
            store
                .write_new(&finding("sf-1-0", NOW, FindingState::Open), NOW)
                .unwrap();
            store
                .write_new(&finding("sf-1-1", NOW + 1, FindingState::Open), NOW + 1)
                .unwrap();
            store
                .write_update(&finding("sf-1-0", NOW + 2, FindingState::Resolved), NOW + 2)
                .unwrap();
        }
        let store = FindingStore::open(&dir.store_dir(), NOW).unwrap();
        let loaded = store.load(10, 0);
        assert_eq!(loaded.len(), 2);
        let first = loaded.iter().find(|f| f.id == "sf-1-0").unwrap();
        assert_eq!(first.state, FindingState::Resolved);
        assert_eq!(first.last_seen, NOW + 2);
        // At most `max`, the most recently seen.
        let one = store.load(1, 0);
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].id, "sf-1-0");
        let mode = fs::metadata(dir.store_dir().join(FINDINGS_FILE))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn new_findings_stop_at_three_quarters_updates_use_the_cap() {
        let dir = Dir::new("soft");
        // Distinct findings, so compaction has nothing to drop.
        let f = |n: u32| finding(&format!("sf-1-{n}"), NOW, FindingState::Open);
        let len = line_len(&f(0));
        let store = FindingStore::open_with_cap(&dir.store_dir(), NOW, len * 3).unwrap();
        store.write_new(&f(0), NOW).unwrap();
        store.write_new(&f(1), NOW).unwrap();
        assert_eq!(
            store.write_new(&f(2), NOW).unwrap_err().rule,
            "security.full"
        );
        store.write_update(&f(2), NOW).unwrap();
        assert_eq!(
            store.write_update(&f(3), NOW).unwrap_err().rule,
            "security.full"
        );
    }

    #[test]
    fn prune_drops_lines_past_three_days() {
        let dir = Dir::new("prune");
        let store = FindingStore::open(&dir.store_dir(), NOW).unwrap();
        store
            .write_new(
                &finding("sf-1-0", NOW - 4 * DAY_MS, FindingState::Open),
                NOW - 4 * DAY_MS,
            )
            .unwrap();
        store
            .write_new(
                &finding("sf-1-1", NOW - 2 * DAY_MS, FindingState::Open),
                NOW - 2 * DAY_MS,
            )
            .unwrap();
        store.prune_now(NOW).unwrap();
        let ids: Vec<String> = store.load(10, 0).into_iter().map(|f| f.id).collect();
        assert_eq!(ids, vec!["sf-1-1"]);
        assert_eq!(RETENTION_DAYS, 3);
    }

    #[test]
    fn a_symlinked_dir_is_refused_with_security_dir() {
        let dir = Dir::new("symlink");
        let real = dir.0.join("real");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
        symlink(&real, dir.store_dir()).unwrap();
        assert_eq!(
            FindingStore::open(&dir.store_dir(), NOW)
                .err()
                .unwrap()
                .rule,
            "security.dir"
        );
    }

    #[test]
    fn a_corrupt_line_is_skipped_on_load() {
        let dir = Dir::new("corrupt");
        {
            let store = FindingStore::open(&dir.store_dir(), NOW).unwrap();
            store
                .write_new(&finding("sf-1-0", NOW, FindingState::Open), NOW)
                .unwrap();
        }
        let path = dir.store_dir().join(FINDINGS_FILE);
        let mut text = fs::read_to_string(&path).unwrap();
        text.push_str("not json\n{\"at\":1765700000000,\"finding\":{}}\n{\"at\":17");
        fs::write(&path, text).unwrap();
        let store = FindingStore::open(&dir.store_dir(), NOW).unwrap();
        let ids: Vec<String> = store.load(10, 0).into_iter().map(|f| f.id).collect();
        assert_eq!(ids, vec!["sf-1-0"]);
    }

    #[test]
    fn the_line_written_last_wins_whatever_its_finding_times() {
        let dir = Dir::new("written-at");
        let store = FindingStore::open(&dir.store_dir(), NOW).unwrap();
        let mut acked = finding("sf-1-0", NOW - 2 * DAY_MS, FindingState::Acknowledged);
        acked.state_changed_at = Some(NOW);
        store.write_update(&acked, NOW).unwrap();
        // A later write whose finding times are older still wins.
        let resolved = finding("sf-1-0", NOW - 2 * DAY_MS, FindingState::Resolved);
        store.write_update(&resolved, NOW + 1).unwrap();
        assert_eq!(store.load(10, 0)[0].state, FindingState::Resolved);
        // Lines are dated by when they were written.
        let text = fs::read_to_string(dir.store_dir().join(FINDINGS_FILE)).unwrap();
        let last: serde_json::Value = serde_json::from_str(text.lines().last().unwrap()).unwrap();
        assert_eq!(last["at"], NOW + 1);
    }

    #[test]
    fn a_full_store_compacts_repeats_before_refusing_a_new_finding() {
        let dir = Dir::new("compact-on-full");
        let f = finding("sf-1-0", NOW, FindingState::Open);
        let len = line_len(&f);
        // Room for a little over five lines; three quarters holds four.
        let store = FindingStore::open_with_cap(&dir.store_dir(), NOW, len * 5 + len / 2).unwrap();
        store.write_new(&f, NOW).unwrap();
        for n in 1..5 {
            store.write_update(&f, NOW + n).unwrap();
        }
        // Five lines for one finding: a new one doesn't fit until the
        // superseded lines go.
        store
            .write_new(&finding("sf-1-1", NOW, FindingState::Open), NOW + 9)
            .unwrap();
        let text = fs::read_to_string(dir.store_dir().join(FINDINGS_FILE)).unwrap();
        assert_eq!(text.lines().count(), 2, "one current line each");
        assert_eq!(store.load(10, 0).len(), 2);
    }

    #[test]
    fn a_full_store_of_current_lines_is_not_compacted_again_until_an_update() {
        let dir = Dir::new("compact-gate");
        let f = |n: u32| finding(&format!("sf-1-{n}"), NOW, FindingState::Open);
        let len = line_len(&f(0));
        let store = FindingStore::open_with_cap(&dir.store_dir(), NOW, len * 3).unwrap();
        store.write_new(&f(0), NOW).unwrap();
        store.write_new(&f(1), NOW).unwrap();
        // Full of current lines: the first refusal compacts and frees nothing.
        assert!(store.write_new(&f(2), NOW).is_err());
        assert_eq!(store.compactions(), 1);
        // Further refusals don't reread the file.
        for n in 3..10 {
            assert!(store.write_new(&f(n), NOW).is_err());
        }
        assert_eq!(store.compactions(), 1);
        // An update supersedes a line, so compaction is worth trying again
        // (it frees that line; the new finding still doesn't fit here).
        store.write_update(&f(0), NOW + 1).unwrap();
        let _ = store.write_new(&f(10), NOW + 2);
        assert_eq!(store.compactions(), 2);
        let text = fs::read_to_string(dir.store_dir().join(FINDINGS_FILE)).unwrap();
        assert_eq!(text.lines().count(), 2, "the superseded line went");
    }

    #[test]
    fn load_prefers_higher_grades_over_recency() {
        let dir = Dir::new("grade-first");
        let store = FindingStore::open(&dir.store_dir(), NOW).unwrap();
        let mut high = finding("sf-1-0", NOW, FindingState::Open);
        high.grade = Grade::SuspectedExploitation;
        store.write_new(&high, NOW).unwrap();
        for n in 1..4 {
            store
                .write_new(
                    &finding(&format!("sf-1-{n}"), NOW + n as u64, FindingState::Open),
                    NOW,
                )
                .unwrap();
        }
        let kept: Vec<String> = store.load(2, 0).into_iter().map(|f| f.id).collect();
        assert_eq!(
            kept,
            vec!["sf-1-0", "sf-1-3"],
            "the exploitation finding survives"
        );
    }
}
