//! KAN-402: the append-only scan audit log (spec §6). One JSON line per
//! record in `~/.network-monitor/scan/audit.jsonl`: directory 0700, file
//! 0600, owned by the agent's user, never a symlink. It fails closed: a
//! record that can't be written means the job doesn't start.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use serde::Serialize;

use crate::scan_policy::load::{euid, fstat};
use crate::scan_policy::Rejection;

pub const AUDIT_FILE: &str = "audit.jsonl";
/// Over this size new records are refused, and so new jobs (Standing
/// Rule 7: raising it needs an approved plan).
pub const MAX_AUDIT_BYTES: u64 = 16 * 1024 * 1024;
const DAY_MS: u64 = 86_400_000;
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

/// The open file plus what the room check needs, under one lock so the
/// check and the write can't interleave with another record's.
struct LogState {
    file: File,
    /// Bytes promised to the `job_end` records of jobs whose `job_start`
    /// was written: no other record may use them.
    reserved: u64,
    /// When a full log was last pruned (a record's `at`), so a full log
    /// isn't reread on every refused record.
    last_prune_at: Option<u64>,
}

/// A full log is pruned again only this long after the last attempt.
const PRUNE_INTERVAL_MS: u64 = 60_000;

pub struct AuditLog {
    state: Mutex<LogState>,
    /// The checked directory, for pruning when the log fills; `None` for a
    /// log built from a bare file (tests).
    dir: Option<PathBuf>,
    retention_days: u32,
    cap: u64,
    broken: AtomicBool,
    /// Writes left before every write fails (tests only).
    #[cfg(test)]
    fail_after: Mutex<Option<usize>>,
}

fn dir_error(detail: impl Into<String>) -> Rejection {
    Rejection::new("audit.dir", detail)
}

fn file_error(detail: impl Into<String>) -> Rejection {
    Rejection::new("audit.file", detail)
}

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
        check_dir(dir)?;
        let path = dir.join(AUDIT_FILE);
        prune(dir, &path, cutoff(now_ms, retention_days))?;
        let file = open_append(&path)?;
        let mut log = AuditLog::from_file(file, cap);
        log.dir = Some(dir.to_path_buf());
        log.retention_days = retention_days;
        Ok(log)
    }

    pub(crate) fn from_file(file: File, cap: u64) -> AuditLog {
        AuditLog {
            state: Mutex::new(LogState {
                file,
                reserved: 0,
                last_prune_at: None,
            }),
            dir: None,
            retention_days: 0,
            cap,
            broken: AtomicBool::new(false),
            #[cfg(test)]
            fail_after: Mutex::new(None),
        }
    }

    /// A job record (`job_end`, or a `job_start` through
    /// [`AuditLog::append_reserving`]): may use the whole cap.
    pub fn append(&self, record: &AuditRecord) -> Result<(), Rejection> {
        self.append_within(record, self.cap, 0, 0)
    }

    /// A `job_start`: also promises `reserve` bytes to its `job_end`, which
    /// no later record may use until [`AuditLog::append_releasing`] writes it.
    pub fn append_reserving(&self, record: &AuditRecord, reserve: u64) -> Result<(), Rejection> {
        self.append_within(record, self.cap, reserve, 0)
    }

    /// A `job_end`: may use the `reserve` bytes its `job_start` promised,
    /// and gives back that promise whether or not the write succeeds.
    pub fn append_releasing(&self, record: &AuditRecord, reserve: u64) -> Result<(), Rejection> {
        self.append_within(record, self.cap, 0, reserve)
    }

    /// A record nobody's job depends on (`job_refused`, `policy_reload`):
    /// refused past three quarters of the cap, so a flood of them can never
    /// leave job records without room.
    pub fn append_soft(&self, record: &AuditRecord) -> Result<(), Rejection> {
        self.append_within(record, self.cap / 4 * 3, 0, 0)
    }

    /// Makes every write after the next `n` fail, as a full disk would.
    #[cfg(test)]
    pub(crate) fn fail_writes_after(&self, n: usize) {
        *self.fail_after.lock().unwrap() = Some(n);
    }

    /// Writes `record` as one line if the log, plus every outstanding
    /// reservation (less the `release` this record redeems) and the new
    /// `reserve`, stays within `limit`. When it wouldn't, lines older than
    /// the retention are pruned first, at most once a minute (a
    /// long-running agent would otherwise only prune at startup); then it
    /// is refused with `audit.full`. A failed write returns `audit.write`
    /// and marks the log broken.
    fn append_within(
        &self,
        record: &AuditRecord,
        limit: u64,
        reserve: u64,
        release: u64,
    ) -> Result<(), Rejection> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.reserved = state.reserved.saturating_sub(release);
        if self.is_broken() {
            return Err(Rejection::new(
                "audit.write",
                "an earlier audit write failed; restart the agent",
            ));
        }
        let mut line =
            serde_json::to_vec(record).map_err(|e| Rejection::new("audit.write", e.to_string()))?;
        line.push(b'\n');
        let needed = line.len() as u64 + reserve + state.reserved;
        let mut size = match state.file.metadata() {
            Ok(meta) => meta.len(),
            Err(e) => return Err(self.fail(&e)),
        };
        let due = state
            .last_prune_at
            .is_none_or(|last| record.at.saturating_sub(last) >= PRUNE_INTERVAL_MS);
        if size + needed > limit && due {
            if let Some(dir) = &self.dir {
                state.last_prune_at = Some(record.at);
                let path = dir.join(AUDIT_FILE);
                if prune(dir, &path, cutoff(record.at, self.retention_days))? {
                    state.file = open_append(&path)?;
                    size = state.file.metadata().map_err(|e| self.fail(&e))?.len();
                }
            }
        }
        if size + needed > limit {
            return Err(Rejection::new(
                "audit.full",
                format!("the audit log has reached its {limit}-byte limit"),
            ));
        }
        #[cfg(test)]
        {
            let mut left = self.fail_after.lock().unwrap();
            if let Some(n) = left.as_mut() {
                if *n == 0 {
                    return Err(self.fail(&io::Error::other("injected write failure")));
                }
                *n -= 1;
            }
        }
        state.file.write_all(&line).map_err(|e| self.fail(&e))?;
        state.reserved += reserve;
        Ok(())
    }

    pub fn is_broken(&self) -> bool {
        self.broken.load(Ordering::SeqCst)
    }

    /// For a caller whose own write path failed (a record it must write).
    pub fn mark_broken(&self) {
        self.broken.store(true, Ordering::SeqCst);
    }

    fn fail(&self, e: &io::Error) -> Rejection {
        self.mark_broken();
        Rejection::new("audit.write", e.to_string())
    }
}

fn cutoff(now_ms: u64, retention_days: u32) -> u64 {
    now_ms.saturating_sub(u64::from(retention_days) * DAY_MS)
}

fn open_append(path: &Path) -> Result<File, Rejection> {
    let mut file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| io_file_error(path, &e))?;
    check_file(&file, path)?;
    // A write cut short (a crash, a full disk) can leave a fragment with no
    // newline; close it, so the next record starts its own line.
    let len = file.metadata().map_err(|e| io_file_error(path, &e))?.len();
    if len > 0 {
        let mut last = [0u8; 1];
        file.read_exact_at(&mut last, len - 1)
            .map_err(|e| io_file_error(path, &e))?;
        if last[0] != b'\n' {
            file.write_all(b"\n").map_err(|e| io_file_error(path, &e))?;
        }
    }
    Ok(file)
}

fn io_file_error(path: &Path, e: &io::Error) -> Rejection {
    match e.raw_os_error() {
        Some(libc::ELOOP) => file_error(format!("{} is a symlink", path.display())),
        _ => file_error(format!("{}: {e}", path.display())),
    }
}

fn check_dir(dir: &Path) -> Result<(), Rejection> {
    let shown = dir.display();
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| dir_error(format!("{shown}: {e}")))?,
        Err(e) => return Err(dir_error(format!("{shown}: {e}"))),
        Ok(_) => {}
    }
    let dir_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) | Some(libc::ENOTDIR) => {
                dir_error(format!("{shown} is a symlink or not a directory"))
            }
            _ => dir_error(format!("{shown}: {e}")),
        })?;
    let stat = fstat(&dir_file).map_err(|e| dir_error(format!("{shown}: {e}")))?;
    if stat.st_uid != euid() {
        return Err(dir_error(format!(
            "{shown} is not owned by the agent's user"
        )));
    }
    let mode = stat.st_mode & 0o7777;
    if mode != 0o700 {
        return Err(dir_error(format!("{shown} has mode {mode:o}; use 0700")));
    }
    Ok(())
}

fn check_file(file: &File, path: &Path) -> Result<(), Rejection> {
    let shown = path.display();
    let stat = fstat(file).map_err(|e| file_error(format!("{shown}: {e}")))?;
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(file_error(format!("{shown} is not a regular file")));
    }
    if stat.st_uid != euid() {
        return Err(file_error(format!(
            "{shown} is not owned by the agent's user"
        )));
    }
    let mode = stat.st_mode & 0o7777;
    if mode != 0o600 {
        return Err(file_error(format!("{shown} has mode {mode:o}; use 0600")));
    }
    if stat.st_nlink != 1 {
        return Err(file_error(format!("{shown} must have one link")));
    }
    Ok(())
}

/// Drops lines whose `at` is before `cutoff`. A line it can't read is kept:
/// pruning never destroys what it can't date. Rewrites through a 0600
/// temporary file and a rename, only when something is dropped; returns
/// whether it did.
fn prune(dir: &Path, path: &Path, cutoff: u64) -> Result<bool, Rejection> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(io_file_error(path, &e)),
    };
    check_file(&file, path)?;
    let mut kept = Vec::new();
    let mut dropped = false;
    for line in BufReader::new(file).split(b'\n') {
        let line = line.map_err(|e| io_file_error(path, &e))?;
        if line.is_empty() {
            continue;
        }
        let at = serde_json::from_slice::<serde_json::Value>(&line)
            .ok()
            .and_then(|v| v.get("at").and_then(serde_json::Value::as_u64));
        if matches!(at, Some(at) if at < cutoff) {
            dropped = true;
            continue;
        }
        kept.extend_from_slice(&line);
        kept.push(b'\n');
    }
    if !dropped {
        return Ok(false);
    }
    let tmp = dir.join(format!("{AUDIT_FILE}.tmp"));
    let _ = fs::remove_file(&tmp);
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)
        .map_err(|e| io_file_error(&tmp, &e))?;
    out.write_all(&kept)
        .and_then(|()| out.sync_all())
        .map_err(|e| io_file_error(&tmp, &e))?;
    fs::rename(&tmp, path).map_err(|e| io_file_error(path, &e))?;
    Ok(true)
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
