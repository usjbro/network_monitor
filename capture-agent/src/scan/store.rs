//! KAN-403: the scan store (spec §4 "Storage"). One JSON line per record in
//! `~/.network-monitor/scan/store.jsonl`, next to the audit log and under
//! the same checks (directory 0700, file 0600, never a symlink). A job's
//! record is written once, when it ends; results as they arrive. The store
//! is capped at [`MAX_STORE_BYTES`] and pruned to the policy's
//! `retention_days`: when it is full, new jobs are refused rather than
//! anything inside retention dropped.

use std::collections::VecDeque;
use std::ops::ControlFlow;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::audit::END_RECORD_SLACK;
use crate::bounded_log::BoundedLog;
use crate::scan_policy::Rejection;
use crate::wire::{ScanJobJson, ScanResultJson};

/// KAN-210 retention class (`docs/data-model.md`).
pub const RETENTION: crate::model::RetentionClass = crate::model::RetentionClass::Short;

pub const STORE_FILE: &str = "store.jsonl";
/// Over this size new jobs are refused (Standing Rule 7: raising it needs
/// an approved plan).
pub const MAX_STORE_BYTES: u64 = 64 * 1024 * 1024;

/// One store line, tagged `kind`. `at` (epoch ms) is what pruning dates it
/// by. KAN-410's baselines will be another `kind` in the same file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
// KAN-215: the job's (always empty) provenance slot widens it; a record
// lives for one line read or written.
#[allow(clippy::large_enum_variant)]
pub enum StoreRecord {
    Job { at: u64, job: ScanJobJson },
    Result { at: u64, result: ScanResultJson },
}

pub struct ScanStore(BoundedLog);

impl ScanStore {
    /// Checks (or creates) `dir`, prunes records older than
    /// `retention_days` and opens `store.jsonl` for append.
    pub fn open(dir: &Path, retention_days: u32, now_ms: u64) -> Result<ScanStore, Rejection> {
        ScanStore::open_with_cap(dir, retention_days, now_ms, MAX_STORE_BYTES)
    }

    pub(crate) fn open_with_cap(
        dir: &Path,
        retention_days: u32,
        now_ms: u64,
        cap: u64,
    ) -> Result<ScanStore, Rejection> {
        BoundedLog::open(dir, STORE_FILE, "store", cap, retention_days, now_ms).map(ScanStore)
    }

    /// Promises room for `job`'s final record before the job starts, sized
    /// from the job as it is now plus [`END_RECORD_SLACK`] for what ending
    /// adds. Writes nothing. Returns the promise, which
    /// [`ScanStore::write_job_end`] redeems or [`ScanStore::release`] gives
    /// back. `store.full` when there's no room even after pruning.
    pub fn reserve_job(&self, job: &ScanJobJson, at: u64) -> Result<u64, Rejection> {
        let record = StoreRecord::Job {
            at,
            job: job.clone(),
        };
        let line = serde_json::to_vec(&record)
            .map_err(|e| Rejection::new("store.write", e.to_string()))?;
        let reserve = line.len() as u64 + 1 + END_RECORD_SLACK;
        self.0.reserve(reserve, at)?;
        Ok(reserve)
    }

    /// Writes the ended job's record, using the room `reserve` promised.
    pub fn write_job_end(&self, job: &ScanJobJson, at: u64, reserve: u64) -> Result<(), Rejection> {
        let record = StoreRecord::Job {
            at,
            job: job.clone(),
        };
        self.0.append_releasing(&record, at, reserve)
    }

    /// Gives back a promise whose job will never end (it never started).
    pub fn release(&self, reserve: u64) {
        self.0.release(reserve);
    }

    /// `store.full` when the store has no room; the job that produced the
    /// result then ends `partial` (KAN-406 owns that producer).
    pub fn append_result(&self, result: &ScanResultJson, at: u64) -> Result<(), Rejection> {
        let record = StoreRecord::Result {
            at,
            result: result.clone(),
        };
        self.0.append(&record, at)
    }

    /// The newest `max` job records, newest last. Lines that don't parse
    /// (torn, corrupt, or another `kind`) are skipped, and counted in one
    /// log line; a store that can't be read gives no jobs, so the agent
    /// still starts.
    pub fn load_jobs(&self, max: usize) -> Vec<ScanJobJson> {
        let mut jobs = VecDeque::with_capacity(max.min(1024));
        let mut skipped = 0usize;
        let read = self.0.read_lines(|line| {
            match serde_json::from_slice::<StoreRecord>(line) {
                Ok(StoreRecord::Job { job, .. }) if max > 0 => {
                    if jobs.len() == max {
                        jobs.pop_front();
                    }
                    jobs.push_back(job);
                }
                Ok(_) => {}
                Err(_) => skipped += 1,
            }
            ControlFlow::Continue(())
        });
        if let Err(e) = read {
            eprintln!(
                "capture-agent: scan store not read: {}: {}",
                e.rule, e.detail
            );
        }
        if skipped > 0 {
            eprintln!("capture-agent: scan store: skipped {skipped} unreadable line(s)");
        }
        jobs.into()
    }

    /// `job_id`'s results, oldest first, at most `max`; and whether there
    /// were more. Stops reading at the first one past `max`.
    pub fn results_for(
        &self,
        job_id: &str,
        max: usize,
    ) -> Result<(Vec<ScanResultJson>, bool), Rejection> {
        let mut results = Vec::new();
        let mut truncated = false;
        self.0.read_lines(|line| {
            if let Ok(StoreRecord::Result { result, .. }) =
                serde_json::from_slice::<StoreRecord>(line)
            {
                if result.job_id == job_id {
                    if results.len() == max {
                        truncated = true;
                        return ControlFlow::Break(());
                    }
                    results.push(result);
                }
            }
            ControlFlow::Continue(())
        })?;
        Ok((results, truncated))
    }

    #[cfg(test)]
    pub(crate) fn reserved_for_test(&self) -> u64 {
        self.0.reserved_for_test()
    }

    /// The hourly prune, with the retention of the policy now in force.
    pub fn prune_now(&self, now_ms: u64, retention_days: u32) -> Result<(), Rejection> {
        self.0.prune_now(now_ms, retention_days)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::measurement::State;
    use crate::wire::{ScanPortJson, ScanPortState, ScanTransport};
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::PathBuf;

    const NOW: u64 = 1_765_700_000_000;

    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("scan-store-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn scan_dir(&self) -> PathBuf {
            self.0.join("scan")
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    pub(crate) fn job(id: &str, queued_at_ms: u64) -> ScanJobJson {
        ScanJobJson {
            id: id.into(),
            method: "tcp_connect".into(),
            state: State::Failed,
            scope: "home".into(),
            requested: vec!["192.168.1.0/28".into()],
            effective_count: 15,
            port_set: "common".into(),
            profile: "gentle".into(),
            ticket: None,
            client_ref: None,
            failure: None,
            queued_at_ms,
            ended_at_ms: Some(queued_at_ms + 1),
            field_provenance: None,
        }
    }

    fn result(job_id: &str, host: &str, at: u64) -> ScanResultJson {
        ScanResultJson {
            job_id: job_id.into(),
            host: host.into(),
            ports: vec![ScanPortJson {
                port: 22,
                transport: ScanTransport::Tcp,
                state: ScanPortState::Open,
                evidence: "connected".into(),
                field_provenance: None,
            }],
            at,
            field_provenance: None,
        }
    }

    fn write(store: &ScanStore, j: &ScanJobJson) {
        let reserve = store.reserve_job(j, NOW).unwrap();
        store.write_job_end(j, NOW, reserve).unwrap();
    }

    // KAN-215: a line that somehow carries a map is read without it.
    #[test]
    fn a_store_line_with_a_map_reads_without_it() {
        let dir = Dir::new("prov-map");
        let store = ScanStore::open(&dir.scan_dir(), 3, NOW).unwrap();
        write(&store, &job("sj-1-0", NOW));
        let path = dir.scan_dir().join(STORE_FILE);
        let text = fs::read_to_string(&path).unwrap();
        let mut v: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        v["job"]["fieldProvenance"] = serde_json::json!({"state": "observed"});
        fs::write(&path, format!("{v}\n")).unwrap();
        let store = ScanStore::open(&dir.scan_dir(), 3, NOW).unwrap();
        let jobs = store.load_jobs(10);
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].field_provenance, None);
    }

    #[test]
    fn job_end_round_trips_through_load_jobs() {
        let dir = Dir::new("round-trip");
        let j = job("sj-1-0", NOW);
        {
            let store = ScanStore::open(&dir.scan_dir(), 3, NOW).unwrap();
            write(&store, &j);
        }
        let store = ScanStore::open(&dir.scan_dir(), 3, NOW).unwrap();
        assert_eq!(store.load_jobs(10), vec![j]);
        let mode = fs::metadata(dir.scan_dir().join(STORE_FILE))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn load_jobs_keeps_the_newest_max() {
        let dir = Dir::new("newest");
        let store = ScanStore::open(&dir.scan_dir(), 3, NOW).unwrap();
        for n in 0..5 {
            write(&store, &job(&format!("sj-1-{n}"), NOW + n));
            store
                .append_result(&result(&format!("sj-1-{n}"), "192.168.1.2", NOW), NOW)
                .unwrap();
        }
        let ids: Vec<String> = store.load_jobs(2).into_iter().map(|j| j.id).collect();
        assert_eq!(ids, vec!["sj-1-3", "sj-1-4"], "newest last");
    }

    #[test]
    fn a_corrupt_line_is_skipped_on_load() {
        let dir = Dir::new("corrupt");
        {
            let store = ScanStore::open(&dir.scan_dir(), 3, NOW).unwrap();
            write(&store, &job("sj-1-0", NOW));
        }
        let path = dir.scan_dir().join(STORE_FILE);
        let mut text = fs::read_to_string(&path).unwrap();
        text.push_str("not json\n{\"kind\":\"job\",\"at\":1}\n{\"kind\":\"job\",\"at\":");
        fs::write(&path, text).unwrap();
        let store = ScanStore::open(&dir.scan_dir(), 3, NOW).unwrap();
        write(&store, &job("sj-1-1", NOW));
        let ids: Vec<String> = store.load_jobs(10).into_iter().map(|j| j.id).collect();
        assert_eq!(ids, vec!["sj-1-0", "sj-1-1"]);
    }

    #[test]
    fn results_for_stops_at_max_and_says_so() {
        let dir = Dir::new("results");
        let store = ScanStore::open(&dir.scan_dir(), 3, NOW).unwrap();
        for n in 0..3 {
            store
                .append_result(&result("sj-1-0", &format!("192.168.1.{n}"), NOW), NOW)
                .unwrap();
            store
                .append_result(&result("sj-1-9", "10.0.0.1", NOW), NOW)
                .unwrap();
        }
        let (results, truncated) = store.results_for("sj-1-0", 2).unwrap();
        assert_eq!(
            results.iter().map(|r| r.host.as_str()).collect::<Vec<_>>(),
            vec!["192.168.1.0", "192.168.1.1"]
        );
        assert!(truncated);
        let (results, truncated) = store.results_for("sj-1-0", 3).unwrap();
        assert_eq!(results.len(), 3);
        assert!(!truncated);
        let (results, truncated) = store.results_for("sj-1-5", 3).unwrap();
        assert!(results.is_empty() && !truncated);
    }

    #[test]
    fn append_result_past_the_cap_is_store_full() {
        let dir = Dir::new("full");
        let r = result("sj-1-0", "192.168.1.2", NOW);
        let len = serde_json::to_vec(&StoreRecord::Result {
            at: NOW,
            result: r.clone(),
        })
        .unwrap()
        .len() as u64
            + 1;
        let store = ScanStore::open_with_cap(&dir.scan_dir(), 3, NOW, len).unwrap();
        store.append_result(&r, NOW).unwrap();
        assert_eq!(store.append_result(&r, NOW).unwrap_err().rule, "store.full");
    }

    #[test]
    fn reserve_job_refuses_when_no_room_for_the_record() {
        let dir = Dir::new("reserve");
        let j = job("sj-1-0", NOW);
        let line = serde_json::to_vec(&StoreRecord::Job {
            at: NOW,
            job: j.clone(),
        })
        .unwrap()
        .len() as u64
            + 1;
        let need = line + END_RECORD_SLACK;
        let store = ScanStore::open_with_cap(&dir.scan_dir(), 3, NOW, need * 2 - 1).unwrap();
        let first = store.reserve_job(&j, NOW).unwrap();
        assert_eq!(first, need);
        assert_eq!(
            store.reserve_job(&j, NOW).unwrap_err().rule,
            "store.full",
            "the first job's record still needs its room"
        );
        store.release(first);
        let again = store.reserve_job(&j, NOW).unwrap();
        store.write_job_end(&j, NOW, again).unwrap();
        assert_eq!(store.load_jobs(10).len(), 1);
    }

    #[test]
    fn store_and_audit_share_the_directory_checks() {
        let dir = Dir::new("symlink");
        let real = dir.0.join("real");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
        symlink(&real, dir.scan_dir()).unwrap();
        assert_eq!(
            ScanStore::open(&dir.scan_dir(), 3, NOW).err().unwrap().rule,
            "store.dir"
        );
    }
}
