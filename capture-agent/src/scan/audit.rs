//! KAN-402: the append-only scan audit log (spec §6). One JSON line per
//! record in `~/.network-monitor/scan/audit.jsonl`: directory 0700, file
//! 0600, owned by the agent's user, never a symlink. It fails closed: a
//! record that can't be written means the job doesn't start.

#[cfg(test)]
use std::fs::File;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::bounded_log::BoundedLog;
use crate::scan_policy::Rejection;

/// KAN-210 retention class (`docs/data-model.md`).
pub const RETENTION: crate::model::RetentionClass = crate::model::RetentionClass::Short;

pub const AUDIT_FILE: &str = "audit.jsonl";
/// Over this size new records are refused, and so new jobs (Standing
/// Rule 7: raising it needs an approved plan).
pub const MAX_AUDIT_BYTES: u64 = 16 * 1024 * 1024;
/// A `job_refused` record keeps this many of the requested targets.
pub const MAX_REFUSED_TARGETS: usize = 16;
/// Room the `job_end` record may need beyond its `job_start`'s size.
pub const END_RECORD_SLACK: u64 = 512;
/// A `job_refused` record's `detail` is cut to this many bytes.
pub const MAX_REFUSED_DETAIL_BYTES: usize = 512;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordKind {
    #[default]
    JobStart,
    JobEnd,
    JobRefused,
    PolicyReload,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditRates {
    pub global_pps: u32,
    pub per_host_pps: u32,
    pub max_concurrent: u32,
    pub profile_per_host_pps: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AuditRequester {
    pub via: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AuditSource {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    pub announced: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AuditFailure {
    pub reason: String,
    pub detail: String,
}

/// One audit line. Absent fields are left out of the JSON.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditRecord {
    /// Epoch ms.
    pub at: u64,
    pub record: RecordKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested: Option<Vec<String>>,
    /// How many targets were asked for, when `requested` holds only the
    /// first [`MAX_REFUSED_TARGETS`] (a `job_refused` record).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_set: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rates: Option<AuditRates>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_by: Option<AuditRequester>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<AuditSource>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure: Option<AuditFailure>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    /// Hex SHA-256 of the policy file the record ran under.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_sha256: Option<String>,
}

/// `$HOME/.network-monitor/scan`. Creates nothing.
pub fn default_dir() -> Result<PathBuf, Rejection> {
    let home =
        std::env::var_os("HOME").ok_or_else(|| Rejection::new("audit.dir", "HOME is not set"))?;
    Ok(PathBuf::from(home).join(".network-monitor/scan"))
}

/// The audit log: a [`BoundedLog`] over `audit.jsonl` with rules
/// `audit.*`. A `job_start` reserves room for its `job_end`.
pub struct AuditLog(BoundedLog);

impl AuditLog {
    /// Checks (or creates) `dir`, prunes lines older than `retention_days`
    /// and opens the log for append.
    pub fn open(dir: &Path, retention_days: u32, now_ms: u64) -> Result<AuditLog, Rejection> {
        AuditLog::open_with_cap(dir, retention_days, now_ms, MAX_AUDIT_BYTES)
    }

    pub(crate) fn open_with_cap(
        dir: &Path,
        retention_days: u32,
        now_ms: u64,
        cap: u64,
    ) -> Result<AuditLog, Rejection> {
        BoundedLog::open(dir, AUDIT_FILE, "audit", cap, retention_days, now_ms).map(AuditLog)
    }

    #[cfg(test)]
    pub(crate) fn from_file(file: File, cap: u64) -> AuditLog {
        AuditLog(BoundedLog::from_file(file, AUDIT_FILE, "audit", cap))
    }

    /// A job record (`job_end`, or a `job_start` through
    /// [`AuditLog::append_reserving`]): may use the whole cap.
    pub fn append(&self, record: &AuditRecord) -> Result<(), Rejection> {
        self.0.append(record, record.at)
    }

    /// A `job_start`: also promises `reserve` bytes to its `job_end`, which
    /// no later record may use until [`AuditLog::append_releasing`] writes it.
    pub fn append_reserving(&self, record: &AuditRecord, reserve: u64) -> Result<(), Rejection> {
        self.0.append_reserving(record, record.at, reserve)
    }

    /// A `job_end`: may use the `reserve` bytes its `job_start` promised,
    /// and gives back that promise whether or not the write succeeds.
    pub fn append_releasing(&self, record: &AuditRecord, reserve: u64) -> Result<(), Rejection> {
        self.0.append_releasing(record, record.at, reserve)
    }

    /// A record nobody's job depends on (`job_refused`, `policy_reload`):
    /// refused past three quarters of the cap, so a flood of them can never
    /// leave job records without room.
    pub fn append_soft(&self, record: &AuditRecord) -> Result<(), Rejection> {
        self.0.append_soft(record, record.at)
    }

    /// The hourly prune, with the retention of the policy now in force.
    pub fn prune_now(&self, now_ms: u64, retention_days: u32) -> Result<(), Rejection> {
        self.0.prune_now(now_ms, retention_days)
    }

    /// Makes every write after the next `n` fail, as a full disk would.
    #[cfg(test)]
    pub(crate) fn fail_writes_after(&self, n: usize) {
        self.0.fail_writes_after(n);
    }

    pub fn is_broken(&self) -> bool {
        self.0.is_broken()
    }

    /// For a caller whose own write path failed (a record it must write).
    pub fn mark_broken(&self) {
        self.0.mark_broken();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::PathBuf;

    const DAY_MS: u64 = 86_400_000;
    const NOW: u64 = 1_765_700_000_000;

    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("scan-audit-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn audit_dir(&self) -> PathBuf {
            self.0.join("scan")
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn record(at: u64) -> AuditRecord {
        AuditRecord {
            at,
            record: RecordKind::JobStart,
            job_id: Some("sj-1-0".into()),
            ..AuditRecord::default()
        }
    }

    fn lines(dir: &Path) -> Vec<String> {
        fs::read_to_string(dir.join(AUDIT_FILE))
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect()
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn creates_dir_0700_and_file_0600() {
        let dir = Dir::new("create");
        let audit = dir.audit_dir();
        AuditLog::open(&audit, 3, NOW).unwrap();
        assert_eq!(mode(&audit), 0o700);
        assert_eq!(mode(&audit.join(AUDIT_FILE)), 0o600);
    }

    #[test]
    fn refuses_a_symlinked_dir() {
        let dir = Dir::new("symlink");
        let real = dir.0.join("real");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
        symlink(&real, dir.audit_dir()).unwrap();
        assert_eq!(
            AuditLog::open(&dir.audit_dir(), 3, NOW).err().unwrap().rule,
            "audit.dir"
        );
    }

    #[test]
    fn refuses_a_group_writable_dir() {
        let dir = Dir::new("mode");
        fs::create_dir(dir.audit_dir()).unwrap();
        fs::set_permissions(dir.audit_dir(), fs::Permissions::from_mode(0o770)).unwrap();
        let err = AuditLog::open(&dir.audit_dir(), 3, NOW).err().unwrap();
        assert_eq!(err.rule, "audit.dir");
        assert!(err.detail.contains("0700"), "{}", err.detail);
    }

    #[test]
    fn refuses_a_symlinked_file() {
        let dir = Dir::new("filelink");
        fs::create_dir(dir.audit_dir()).unwrap();
        fs::set_permissions(dir.audit_dir(), fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(dir.0.join("elsewhere"), b"").unwrap();
        symlink(dir.0.join("elsewhere"), dir.audit_dir().join(AUDIT_FILE)).unwrap();
        assert_eq!(
            AuditLog::open(&dir.audit_dir(), 3, NOW).err().unwrap().rule,
            "audit.file"
        );
    }

    #[test]
    fn appends_one_json_line_per_record() {
        let dir = Dir::new("append");
        let log = AuditLog::open(&dir.audit_dir(), 3, NOW).unwrap();
        log.append(&record(NOW)).unwrap();
        log.append(&record(NOW + 1)).unwrap();
        let lines = lines(&dir.audit_dir());
        assert_eq!(lines.len(), 2);
        let first: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
        assert_eq!(first["record"], "job_start");
        assert_eq!(first["jobId"], "sj-1-0");
        assert_eq!(first["at"], NOW);
        assert!(first.get("ticket").is_none(), "absent fields are left out");
    }

    #[test]
    fn prunes_lines_older_than_retention_at_open() {
        let dir = Dir::new("prune");
        {
            let log = AuditLog::open(&dir.audit_dir(), 3, NOW).unwrap();
            log.append(&record(NOW - 4 * DAY_MS)).unwrap();
            log.append(&record(NOW - DAY_MS)).unwrap();
        }
        AuditLog::open(&dir.audit_dir(), 3, NOW).unwrap();
        let lines = lines(&dir.audit_dir());
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains(&(NOW - DAY_MS).to_string()));
        assert_eq!(mode(&dir.audit_dir().join(AUDIT_FILE)), 0o600);
    }

    #[test]
    fn malformed_line_is_kept_not_dropped() {
        let dir = Dir::new("malformed");
        {
            let log = AuditLog::open(&dir.audit_dir(), 3, NOW).unwrap();
            log.append(&record(NOW - 4 * DAY_MS)).unwrap();
        }
        let path = dir.audit_dir().join(AUDIT_FILE);
        let mut text = fs::read_to_string(&path).unwrap();
        text.push_str("not json\n");
        fs::write(&path, text).unwrap();
        AuditLog::open(&dir.audit_dir(), 3, NOW).unwrap();
        assert_eq!(lines(&dir.audit_dir()), vec!["not json".to_string()]);
    }

    #[test]
    fn append_over_cap_is_refused_with_audit_full() {
        let dir = Dir::new("cap");
        let log = AuditLog::open_with_cap(&dir.audit_dir(), 3, NOW, 100).unwrap();
        log.append(&record(NOW)).unwrap();
        let err = log.append(&record(NOW)).unwrap_err();
        assert_eq!(err.rule, "audit.full");
        assert_eq!(lines(&dir.audit_dir()).len(), 1);
        assert!(!log.is_broken(), "full is not broken: pruning frees it");
    }

    fn line_len(at: u64) -> u64 {
        serde_json::to_vec(&record(at)).unwrap().len() as u64 + 1
    }

    #[test]
    fn soft_records_stop_at_three_quarters_of_the_cap() {
        let dir = Dir::new("soft");
        let len = line_len(NOW);
        // Room for exactly three lines; three quarters of it holds two.
        let log = AuditLog::open_with_cap(&dir.audit_dir(), 3, NOW, len * 3).unwrap();
        log.append_soft(&record(NOW)).unwrap();
        log.append_soft(&record(NOW)).unwrap();
        assert_eq!(
            log.append_soft(&record(NOW)).unwrap_err().rule,
            "audit.full"
        );
        log.append(&record(NOW)).unwrap();
        assert_eq!(lines(&dir.audit_dir()).len(), 3);
    }

    #[test]
    fn a_reserving_append_needs_room_for_the_reserve_too() {
        let dir = Dir::new("reserve");
        let len = line_len(NOW);
        let log = AuditLog::open_with_cap(&dir.audit_dir(), 3, NOW, len * 2).unwrap();
        assert_eq!(
            log.append_reserving(&record(NOW), len + 1)
                .unwrap_err()
                .rule,
            "audit.full"
        );
        log.append_reserving(&record(NOW), len).unwrap();
        log.append_releasing(&record(NOW), len).unwrap();
        assert_eq!(lines(&dir.audit_dir()).len(), 2);
    }

    #[test]
    fn a_full_log_prunes_expired_lines_and_retries() {
        let dir = Dir::new("runtime-prune");
        let old = NOW - 4 * DAY_MS;
        let len = line_len(old);
        let log = AuditLog::open_with_cap(&dir.audit_dir(), 3, old, len * 2).unwrap();
        log.append(&record(old)).unwrap();
        log.append(&record(old)).unwrap();
        // Four days later, on a long-running agent: the old lines expired.
        log.append(&record(NOW)).unwrap();
        let lines = lines(&dir.audit_dir());
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains(&NOW.to_string()));
        assert_eq!(mode(&dir.audit_dir().join(AUDIT_FILE)), 0o600);
        log.append(&record(NOW)).unwrap();
        assert_eq!(
            super::tests::lines(&dir.audit_dir()).len(),
            2,
            "appends go to the new file"
        );
    }

    #[test]
    fn a_full_log_with_nothing_expired_stays_full() {
        let dir = Dir::new("still-full");
        let len = line_len(NOW);
        let log = AuditLog::open_with_cap(&dir.audit_dir(), 3, NOW, len).unwrap();
        log.append(&record(NOW)).unwrap();
        assert_eq!(log.append(&record(NOW)).unwrap_err().rule, "audit.full");
        assert!(!log.is_broken());
    }

    #[test]
    fn outstanding_reservations_count_against_later_starts() {
        let dir = Dir::new("reserved");
        let len = line_len(NOW);
        // Room for two starts and one end, not two of each.
        let log = AuditLog::open_with_cap(&dir.audit_dir(), 3, NOW, len * 3).unwrap();
        log.append_reserving(&record(NOW), len).unwrap();
        assert_eq!(
            log.append_reserving(&record(NOW), len).unwrap_err().rule,
            "audit.full",
            "the first start's end still needs its room"
        );
        log.append_releasing(&record(NOW), len).unwrap();
        log.append(&record(NOW)).unwrap();
        assert_eq!(lines(&dir.audit_dir()).len(), 3);
    }

    #[test]
    fn an_end_record_can_use_its_own_reservation() {
        let dir = Dir::new("own-reserve");
        let len = line_len(NOW);
        let log = AuditLog::open_with_cap(&dir.audit_dir(), 3, NOW, len * 2).unwrap();
        log.append_reserving(&record(NOW), len).unwrap();
        assert_eq!(log.append(&record(NOW)).unwrap_err().rule, "audit.full");
        log.append_releasing(&record(NOW), len).unwrap();
    }

    #[test]
    fn a_full_log_prunes_at_most_once_a_minute() {
        let dir = Dir::new("prune-gate");
        let t0 = NOW - 10 * DAY_MS;
        let len = line_len(t0);
        let log = AuditLog::open_with_cap(&dir.audit_dir(), 3, t0, len * 2).unwrap();
        log.append(&record(t0)).unwrap();
        log.append(&record(t0)).unwrap();
        let expiry = t0 + 3 * DAY_MS;
        // Nothing has expired yet: the prune finds nothing.
        assert_eq!(
            log.append(&record(expiry - 10_000)).unwrap_err().rule,
            "audit.full"
        );
        // Expired now, but within a minute of the last prune: not retried.
        assert_eq!(
            log.append(&record(expiry + 20_000)).unwrap_err().rule,
            "audit.full"
        );
        // A minute on, it prunes and the record fits.
        log.append(&record(expiry + 80_000)).unwrap();
        assert_eq!(lines(&dir.audit_dir()).len(), 1);
    }

    #[test]
    fn a_torn_last_line_is_closed_before_the_next_record() {
        let dir = Dir::new("torn");
        {
            let log = AuditLog::open(&dir.audit_dir(), 3, NOW).unwrap();
            log.append(&record(NOW)).unwrap();
        }
        let path = dir.audit_dir().join(AUDIT_FILE);
        let mut text = fs::read_to_string(&path).unwrap();
        text.push_str("{\"at\":17656");
        fs::write(&path, text).unwrap();
        let log = AuditLog::open(&dir.audit_dir(), 3, NOW).unwrap();
        log.append(&record(NOW + 1)).unwrap();
        let lines = lines(&dir.audit_dir());
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert_eq!(
            lines[1], "{\"at\":17656",
            "the fragment stays on its own line"
        );
        let last: serde_json::Value = serde_json::from_str(&lines[2]).unwrap();
        assert_eq!(last["at"], NOW + 1);
    }

    #[test]
    fn fail_writes_after_lets_n_writes_through() {
        let dir = Dir::new("fail-after");
        let log = AuditLog::open(&dir.audit_dir(), 3, NOW).unwrap();
        log.fail_writes_after(1);
        log.append(&record(NOW)).unwrap();
        assert_eq!(log.append(&record(NOW)).unwrap_err().rule, "audit.write");
        assert!(log.is_broken());
    }

    #[test]
    fn a_failed_write_marks_the_log_broken() {
        let dir = Dir::new("broken");
        AuditLog::open(&dir.audit_dir(), 3, NOW).unwrap();
        let read_only = fs::File::open(dir.audit_dir().join(AUDIT_FILE)).unwrap();
        let log = AuditLog::from_file(read_only, MAX_AUDIT_BYTES);
        assert!(!log.is_broken());
        assert_eq!(log.append(&record(NOW)).unwrap_err().rule, "audit.write");
        assert!(log.is_broken());
        assert_eq!(log.append(&record(NOW)).unwrap_err().rule, "audit.write");
    }
}
