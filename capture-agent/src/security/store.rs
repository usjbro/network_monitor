//! KAN-414: the findings store, `~/.network-monitor/security/findings.jsonl`
//! (spec "Lifecycle": agent-owned, separate from the scan store, 3-day
//! retention). One line per new finding and per change, so the latest line
//! for an id is its current state. Same directory and file checks as the
//! scan store (`crate::bounded_log`).

use std::collections::HashMap;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::model::FindingJson;
use crate::bounded_log::BoundedLog;
use crate::scan_policy::Rejection;

pub const FINDINGS_FILE: &str = "findings.jsonl";
/// Standing Rule 7: raising either needs an approved plan.
pub const MAX_FINDINGS_BYTES: u64 = 16 * 1024 * 1024;
pub const RETENTION_DAYS: u32 = 3;

/// One store line. `at` is what retention goes by: the later of the
/// finding's `lastSeen` and its last state change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreLine {
    pub at: u64,
    pub finding: FindingJson,
}

fn at(f: &FindingJson) -> u64 {
    f.last_seen.max(f.state_changed_at.unwrap_or(0))
}

/// `$HOME/.network-monitor/security`. Creates nothing.
pub fn default_dir() -> Result<PathBuf, Rejection> {
    let home = std::env::var_os("HOME")
        .ok_or_else(|| Rejection::new("security.dir", "HOME is not set"))?;
    Ok(PathBuf::from(home).join(".network-monitor/security"))
}

pub struct FindingStore(BoundedLog);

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
        BoundedLog::open(dir, FINDINGS_FILE, "security", cap, RETENTION_DAYS, now_ms)
            .map(FindingStore)
    }

    /// A new finding: refused past three quarters of the cap
    /// (`security.full`), so updates and lifecycle changes to findings
    /// already held keep room.
    pub fn write_new(&self, finding: &FindingJson) -> Result<(), Rejection> {
        self.0.append_soft(&line(finding), at(finding))
    }

    /// A repeat or a state change: may use the whole cap.
    pub fn write_update(&self, finding: &FindingJson) -> Result<(), Rejection> {
        self.0.append(&line(finding), at(finding))
    }

    /// The latest line for each id, at most `max` of the most recently
    /// seen. Lines that don't parse are skipped and counted in one log line.
    pub fn load(&self, max: usize) -> Vec<FindingJson> {
        let mut latest: HashMap<String, FindingJson> = HashMap::new();
        let mut skipped = 0usize;
        let read = self.0.read_lines(|bytes| {
            match serde_json::from_slice::<StoreLine>(bytes) {
                Ok(l) => {
                    latest.insert(l.finding.id.clone(), l.finding);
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
        let mut out: Vec<FindingJson> = latest.into_values().collect();
        out.sort_by_key(|f| std::cmp::Reverse(f.last_seen));
        out.truncate(max);
        out
    }

    /// The hourly prune.
    pub fn prune_now(&self, now_ms: u64) -> Result<(), Rejection> {
        self.0.prune_now(now_ms, RETENTION_DAYS)
    }
}

fn line(finding: &FindingJson) -> StoreLine {
    StoreLine {
        at: at(finding),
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
            },
            visibility_gaps: vec![],
            summary: "s".into(),
            first_seen: last_seen,
            last_seen,
            occurrences: 1,
            state,
            state_changed_at: None,
            state_changed_by: None,
        }
    }

    fn line_len(f: &FindingJson) -> u64 {
        serde_json::to_vec(&StoreLine {
            at: f.last_seen,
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
                .write_new(&finding("sf-1-0", NOW, FindingState::Open))
                .unwrap();
            store
                .write_new(&finding("sf-1-1", NOW + 1, FindingState::Open))
                .unwrap();
            store
                .write_update(&finding("sf-1-0", NOW + 2, FindingState::Resolved))
                .unwrap();
        }
        let store = FindingStore::open(&dir.store_dir(), NOW).unwrap();
        let loaded = store.load(10);
        assert_eq!(loaded.len(), 2);
        let first = loaded.iter().find(|f| f.id == "sf-1-0").unwrap();
        assert_eq!(first.state, FindingState::Resolved);
        assert_eq!(first.last_seen, NOW + 2);
        // At most `max`, the most recently seen.
        let one = store.load(1);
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
        let f = finding("sf-1-0", NOW, FindingState::Open);
        let len = line_len(&f);
        let store = FindingStore::open_with_cap(&dir.store_dir(), NOW, len * 3).unwrap();
        store.write_new(&f).unwrap();
        store.write_new(&f).unwrap();
        assert_eq!(store.write_new(&f).unwrap_err().rule, "security.full");
        store.write_update(&f).unwrap();
        assert_eq!(store.write_update(&f).unwrap_err().rule, "security.full");
    }

    #[test]
    fn prune_drops_lines_past_three_days() {
        let dir = Dir::new("prune");
        let store = FindingStore::open(&dir.store_dir(), NOW).unwrap();
        store
            .write_new(&finding("sf-1-0", NOW - 4 * DAY_MS, FindingState::Open))
            .unwrap();
        store
            .write_new(&finding("sf-1-1", NOW - 2 * DAY_MS, FindingState::Open))
            .unwrap();
        store.prune_now(NOW).unwrap();
        let ids: Vec<String> = store.load(10).into_iter().map(|f| f.id).collect();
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
                .write_new(&finding("sf-1-0", NOW, FindingState::Open))
                .unwrap();
        }
        let path = dir.store_dir().join(FINDINGS_FILE);
        let mut text = fs::read_to_string(&path).unwrap();
        text.push_str("not json\n{\"at\":1765700000000,\"finding\":{}}\n{\"at\":17");
        fs::write(&path, text).unwrap();
        let store = FindingStore::open(&dir.store_dir(), NOW).unwrap();
        let ids: Vec<String> = store.load(10).into_iter().map(|f| f.id).collect();
        assert_eq!(ids, vec!["sf-1-0"]);
    }
}
