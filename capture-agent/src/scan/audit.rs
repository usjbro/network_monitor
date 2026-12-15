//! KAN-402: the append-only scan audit log (spec §6). One JSON line per
//! record in `~/.network-monitor/scan/audit.jsonl`: directory 0700, file
//! 0600, owned by the agent's user, never a symlink. It fails closed: a
//! record that can't be written means the job doesn't start.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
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
    let home = std::env::var_os("HOME")
        .ok_or_else(|| Rejection::new("audit.dir", "HOME is not set"))?;
    Ok(PathBuf::from(home).join(".network-monitor/scan"))
}

pub struct AuditLog {
    file: Mutex<File>,
    cap: u64,
    broken: AtomicBool,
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
        let cutoff = now_ms.saturating_sub(u64::from(retention_days) * DAY_MS);
        prune(dir, &path, cutoff)?;
        let file = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .map_err(|e| io_file_error(&path, &e))?;
        check_file(&file, &path)?;
        Ok(AuditLog::from_file(file, cap))
    }

    pub(crate) fn from_file(file: File, cap: u64) -> AuditLog {
        AuditLog {
            file: Mutex::new(file),
            cap,
            broken: AtomicBool::new(false),
        }
    }

    /// Writes `record` as one line. Refused with `audit.full` over the cap;
    /// a failed write returns `audit.write` and marks the log broken.
    pub fn append(&self, record: &AuditRecord) -> Result<(), Rejection> {
        if self.is_broken() {
            return Err(Rejection::new(
                "audit.write",
                "an earlier audit write failed; restart the agent",
            ));
        }
        let mut line = serde_json::to_vec(record)
            .map_err(|e| Rejection::new("audit.write", e.to_string()))?;
        line.push(b'\n');
        let mut file = self.file.lock().unwrap_or_else(|e| e.into_inner());
        let size = match file.metadata() {
            Ok(meta) => meta.len(),
            Err(e) => return Err(self.fail(&e)),
        };
        if size + line.len() as u64 > self.cap {
            return Err(Rejection::new(
                "audit.full",
                format!("the audit log has reached {} bytes", self.cap),
            ));
        }
        file.write_all(&line).map_err(|e| self.fail(&e))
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
/// temporary file and a rename, only when something is dropped.
fn prune(dir: &Path, path: &Path, cutoff: u64) -> Result<(), Rejection> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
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
        return Ok(());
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
    fs::rename(&tmp, path).map_err(|e| io_file_error(path, &e))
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
