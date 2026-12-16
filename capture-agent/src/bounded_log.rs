//! KAN-403: a bounded, append-only JSON-lines file, shared by the scan audit
//! log (`audit.jsonl`), the scan store (`store.jsonl`) and, since KAN-414
//! moved it to crate level, the security findings store (`findings.jsonl`).
//! Directory 0700, file 0600, owned by the agent's user, never a symlink. Each line is a JSON object with an `at` (epoch ms) that
//! pruning dates it by.
//!
//! Rejection rules are `<prefix>.dir`, `<prefix>.file`, `<prefix>.write` and
//! `<prefix>.full`, so each log keeps its own rule names.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::ops::ControlFlow;
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Mutex;

use serde::Serialize;

use crate::scan_policy::load::{euid, fstat};
use crate::scan_policy::Rejection;

const DAY_MS: u64 = 86_400_000;
/// A line read for [`BoundedLog::compact`]: its key and `at` if readable.
type KeyedLine = (Option<(String, u64)>, Vec<u8>);

/// A full log is pruned again only this long after the last attempt.
const PRUNE_INTERVAL_MS: u64 = 60_000;

/// The open file plus what the room check needs, under one lock so the
/// check and the write can't interleave with another line's.
struct LogState {
    file: File,
    /// Bytes promised to lines not yet written (a job's end record): no
    /// other line may use them.
    reserved: u64,
    /// When a full log was last pruned (a line's `at`), so a full log isn't
    /// reread on every refused line.
    last_prune_at: Option<u64>,
}

pub struct BoundedLog {
    state: Mutex<LogState>,
    /// The checked directory, for pruning; `None` for a log built from a
    /// bare file (tests).
    dir: Option<PathBuf>,
    file_name: &'static str,
    prefix: &'static str,
    /// Set at open and by each [`BoundedLog::prune_now`], so a full-log
    /// prune uses the retention of the policy last pruned with.
    retention_days: AtomicU32,
    cap: u64,
    broken: AtomicBool,
    /// Writes left before every write fails (tests only).
    #[cfg(test)]
    fail_after: Mutex<Option<usize>>,
    /// Makes the next reopen after a prune fail (tests only).
    #[cfg(test)]
    fail_reopen: AtomicBool,
}

impl BoundedLog {
    /// Checks (or creates) `dir`, prunes lines older than `retention_days`
    /// and opens `dir/file_name` for append.
    pub fn open(
        dir: &Path,
        file_name: &'static str,
        prefix: &'static str,
        cap: u64,
        retention_days: u32,
        now_ms: u64,
    ) -> Result<BoundedLog, Rejection> {
        check_dir(dir, prefix)?;
        let path = dir.join(file_name);
        prune(
            dir,
            &path,
            file_name,
            prefix,
            cutoff(now_ms, retention_days),
        )?;
        let file = open_append(&path, prefix)?;
        let mut log = BoundedLog::from_file(file, file_name, prefix, cap);
        log.dir = Some(dir.to_path_buf());
        log.retention_days = AtomicU32::new(retention_days);
        Ok(log)
    }

    pub(crate) fn from_file(
        file: File,
        file_name: &'static str,
        prefix: &'static str,
        cap: u64,
    ) -> BoundedLog {
        BoundedLog {
            state: Mutex::new(LogState {
                file,
                reserved: 0,
                last_prune_at: None,
            }),
            dir: None,
            file_name,
            prefix,
            retention_days: AtomicU32::new(0),
            cap,
            broken: AtomicBool::new(false),
            #[cfg(test)]
            fail_after: Mutex::new(None),
            #[cfg(test)]
            fail_reopen: AtomicBool::new(false),
        }
    }

    /// A line that may use the whole cap.
    pub fn append(&self, line: &impl Serialize, at: u64) -> Result<(), Rejection> {
        self.append_within(line, at, self.cap, 0, 0)
    }

    /// Also promises `reserve` bytes to a later line, which no other line may
    /// use until [`BoundedLog::append_releasing`] redeems it.
    pub fn append_reserving(
        &self,
        line: &impl Serialize,
        at: u64,
        reserve: u64,
    ) -> Result<(), Rejection> {
        self.append_within(line, at, self.cap, reserve, 0)
    }

    /// May use the `reserve` bytes promised to it, and gives back that
    /// promise whether or not the write succeeds.
    pub fn append_releasing(
        &self,
        line: &impl Serialize,
        at: u64,
        reserve: u64,
    ) -> Result<(), Rejection> {
        self.append_within(line, at, self.cap, 0, reserve)
    }

    /// A line nobody's job depends on: refused past three quarters of the
    /// cap, so a flood of them can never leave job lines without room.
    pub fn append_soft(&self, line: &impl Serialize, at: u64) -> Result<(), Rejection> {
        self.append_within(line, at, self.cap / 4 * 3, 0, 0)
    }

    /// Promises `bytes` to a later line without writing anything: the same
    /// room check as [`BoundedLog::append_reserving`] with an empty line.
    /// The promise is redeemed by [`BoundedLog::append_releasing`] or given
    /// back by [`BoundedLog::release`].
    pub fn reserve(&self, bytes: u64, at: u64) -> Result<(), Rejection> {
        let mut state = self.lock();
        if self.is_broken() {
            return Err(self.broken_error());
        }
        let needed = bytes + state.reserved;
        self.room_check(&mut state, at, needed, self.cap)?;
        state.reserved += bytes;
        Ok(())
    }

    /// Gives back a promise made by [`BoundedLog::reserve`] or
    /// [`BoundedLog::append_reserving`] whose line will never be written.
    pub fn release(&self, bytes: u64) {
        let mut state = self.lock();
        state.reserved = state.reserved.saturating_sub(bytes);
    }

    /// The hourly prune: drops lines older than `retention_days` now,
    /// whatever the once-a-minute gate says, and keeps that retention for
    /// later full-log prunes.
    pub fn prune_now(&self, now_ms: u64, retention_days: u32) -> Result<(), Rejection> {
        let mut state = self.lock();
        self.retention_days.store(retention_days, Ordering::SeqCst);
        // A failing log isn't rewritten: its lines may be all that's left.
        if self.is_broken() {
            return Err(self.broken_error());
        }
        if let Some(dir) = &self.dir {
            let path = dir.join(self.file_name);
            if prune(
                dir,
                &path,
                self.file_name,
                self.prefix,
                cutoff(now_ms, retention_days),
            )? {
                state.file = self.reopen(&path)?;
            }
        }
        Ok(())
    }

    /// Keeps only the latest line for each key: `key` returns a line's key
    /// and its `at`, and the greatest `at` wins (ties go to the later line).
    /// A line `key` can't read is kept, as pruning keeps what it can't
    /// date. Rewrites the file, under the lock, only when something is
    /// dropped; returns whether it did. KAN-414: a store of findings, where
    /// each change appends a whole line, stays one line per finding.
    pub fn compact(&self, key: impl Fn(&[u8]) -> Option<(String, u64)>) -> Result<bool, Rejection> {
        let mut state = self.lock();
        if self.is_broken() {
            return Err(self.broken_error());
        }
        let Some(dir) = &self.dir else {
            return Ok(false);
        };
        let mut lines: Vec<KeyedLine> = Vec::new();
        {
            let file = state.file.try_clone().map_err(|e| self.fail_read(&e))?;
            let mut reader = BufReader::new(ReadAt { file, pos: 0 });
            let mut line = Vec::new();
            loop {
                line.clear();
                if reader
                    .read_until(b'\n', &mut line)
                    .map_err(|e| self.fail_read(&e))?
                    == 0
                {
                    break;
                }
                if line.last() == Some(&b'\n') {
                    line.pop();
                }
                if !line.is_empty() {
                    lines.push((key(&line), line.clone()));
                }
            }
        }
        // The index of the line that wins for each key.
        let mut winner: HashMap<&str, (u64, usize)> = HashMap::new();
        for (i, (k, _)) in lines.iter().enumerate() {
            if let Some((id, at)) = k {
                let newer = winner.get(id.as_str()).is_none_or(|(best, _)| *at >= *best);
                if newer {
                    winner.insert(id, (*at, i));
                }
            }
        }
        let keep: HashSet<usize> = winner.values().map(|(_, i)| *i).collect();
        let mut kept = Vec::new();
        let mut dropped = false;
        for (i, (k, line)) in lines.iter().enumerate() {
            if k.is_some() && !keep.contains(&i) {
                dropped = true;
                continue;
            }
            kept.extend_from_slice(line);
            kept.push(b'\n');
        }
        if !dropped {
            return Ok(false);
        }
        let path = dir.join(self.file_name);
        rewrite(dir, &path, self.file_name, self.prefix, &kept)?;
        state.file = self.reopen(&path)?;
        Ok(true)
    }

    /// Calls `f` with each non-empty line, oldest first, under the lock (so
    /// no write interleaves), until `f` breaks or the file ends.
    pub fn read_lines(&self, mut f: impl FnMut(&[u8]) -> ControlFlow<()>) -> Result<(), Rejection> {
        let state = self.lock();
        let file = state.file.try_clone().map_err(|e| self.fail_read(&e))?;
        let mut reader = BufReader::new(ReadAt { file, pos: 0 });
        let mut line = Vec::new();
        loop {
            line.clear();
            let n = reader
                .read_until(b'\n', &mut line)
                .map_err(|e| self.fail_read(&e))?;
            if n == 0 {
                return Ok(());
            }
            if line.last() == Some(&b'\n') {
                line.pop();
            }
            if line.is_empty() {
                continue;
            }
            if f(&line).is_break() {
                return Ok(());
            }
        }
    }

    /// Makes every write after the next `n` fail, as a full disk would.
    #[cfg(test)]
    pub(crate) fn fail_writes_after(&self, n: usize) {
        *self.fail_after.lock().unwrap() = Some(n);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, LogState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn rule(&self, what: &str) -> String {
        format!("{}.{what}", self.prefix)
    }

    /// Writes `line` if the log, plus every outstanding reservation (less
    /// the `release` this line redeems) and the new `reserve`, stays within
    /// `limit`. When it wouldn't, lines older than the retention are pruned
    /// first, at most once a minute; then it is refused with `<prefix>.full`.
    /// A failed write returns `<prefix>.write` and marks the log broken.
    fn append_within(
        &self,
        line: &impl Serialize,
        at: u64,
        limit: u64,
        reserve: u64,
        release: u64,
    ) -> Result<(), Rejection> {
        let mut state = self.lock();
        state.reserved = state.reserved.saturating_sub(release);
        if self.is_broken() {
            return Err(self.broken_error());
        }
        let mut bytes = serde_json::to_vec(line)
            .map_err(|e| Rejection::new(&self.rule("write"), e.to_string()))?;
        bytes.push(b'\n');
        let needed = bytes.len() as u64 + reserve + state.reserved;
        self.room_check(&mut state, at, needed, limit)?;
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
        state.file.write_all(&bytes).map_err(|e| self.fail(&e))?;
        state.reserved += reserve;
        Ok(())
    }

    /// Fails with `<prefix>.full` unless `needed` more bytes fit within
    /// `limit`, pruning a full log first when the gate allows.
    fn room_check(
        &self,
        state: &mut LogState,
        at: u64,
        needed: u64,
        limit: u64,
    ) -> Result<(), Rejection> {
        let mut size = state.file.metadata().map_err(|e| self.fail(&e))?.len();
        let due = state
            .last_prune_at
            .is_none_or(|last| at.saturating_sub(last) >= PRUNE_INTERVAL_MS);
        if size + needed > limit && due {
            if let Some(dir) = &self.dir {
                state.last_prune_at = Some(at);
                let path = dir.join(self.file_name);
                let retention = self.retention_days.load(Ordering::SeqCst);
                if prune(
                    dir,
                    &path,
                    self.file_name,
                    self.prefix,
                    cutoff(at, retention),
                )? {
                    state.file = self.reopen(&path)?;
                    size = state.file.metadata().map_err(|e| self.fail(&e))?.len();
                }
            }
        }
        if size + needed > limit {
            return Err(Rejection::new(
                &self.rule("full"),
                format!("the {} log has reached its {limit}-byte limit", self.prefix),
            ));
        }
        Ok(())
    }

    pub fn is_broken(&self) -> bool {
        self.broken.load(Ordering::SeqCst)
    }

    /// For a caller whose own write path failed (a line it must write).
    pub fn mark_broken(&self) {
        self.broken.store(true, Ordering::SeqCst);
    }

    /// Reopens the file a prune just replaced. On failure the handle still
    /// points at the unlinked old file, where writes would be lost, so the
    /// log is marked broken.
    fn reopen(&self, path: &Path) -> Result<File, Rejection> {
        #[cfg(test)]
        if self.fail_reopen.swap(false, Ordering::SeqCst) {
            self.mark_broken();
            return Err(file_error(self.prefix, "injected reopen failure"));
        }
        open_append(path, self.prefix).inspect_err(|_| self.mark_broken())
    }

    #[cfg(test)]
    pub(crate) fn reserved_for_test(&self) -> u64 {
        self.lock().reserved
    }

    /// Makes the next reopen after a prune fail.
    #[cfg(test)]
    pub(crate) fn fail_next_reopen(&self) {
        self.fail_reopen.store(true, Ordering::SeqCst);
    }

    fn broken_error(&self) -> Rejection {
        Rejection::new(
            &self.rule("write"),
            format!("an earlier {} write failed; restart the agent", self.prefix),
        )
    }

    fn fail(&self, e: &io::Error) -> Rejection {
        self.mark_broken();
        Rejection::new(&self.rule("write"), e.to_string())
    }

    /// A failed read doesn't break the log: writes may still work.
    fn fail_read(&self, e: &io::Error) -> Rejection {
        Rejection::new(&self.rule("file"), e.to_string())
    }
}

/// Reads a file from the start by position, so reading through a clone of
/// the append handle never moves anything a writer relies on.
struct ReadAt {
    file: File,
    pos: u64,
}

impl io::Read for ReadAt {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.file.read_at(buf, self.pos)?;
        self.pos += n as u64;
        Ok(n)
    }
}

fn cutoff(now_ms: u64, retention_days: u32) -> u64 {
    now_ms.saturating_sub(u64::from(retention_days) * DAY_MS)
}

fn dir_error(prefix: &str, detail: impl Into<String>) -> Rejection {
    Rejection::new(&format!("{prefix}.dir"), detail)
}

fn file_error(prefix: &str, detail: impl Into<String>) -> Rejection {
    Rejection::new(&format!("{prefix}.file"), detail)
}

fn open_append(path: &Path, prefix: &str) -> Result<File, Rejection> {
    let mut file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| io_file_error(prefix, path, &e))?;
    check_file(&file, path, prefix)?;
    // A write cut short (a crash, a full disk) can leave a fragment with no
    // newline; close it, so the next line starts its own.
    let len = file
        .metadata()
        .map_err(|e| io_file_error(prefix, path, &e))?
        .len();
    if len > 0 {
        let mut last = [0u8; 1];
        file.read_exact_at(&mut last, len - 1)
            .map_err(|e| io_file_error(prefix, path, &e))?;
        if last[0] != b'\n' {
            file.write_all(b"\n")
                .map_err(|e| io_file_error(prefix, path, &e))?;
        }
    }
    Ok(file)
}

fn io_file_error(prefix: &str, path: &Path, e: &io::Error) -> Rejection {
    match e.raw_os_error() {
        Some(libc::ELOOP) => file_error(prefix, format!("{} is a symlink", path.display())),
        _ => file_error(prefix, format!("{}: {e}", path.display())),
    }
}

fn check_dir(dir: &Path, prefix: &str) -> Result<(), Rejection> {
    let shown = dir.display();
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| dir_error(prefix, format!("{shown}: {e}")))?,
        Err(e) => return Err(dir_error(prefix, format!("{shown}: {e}"))),
        Ok(_) => {}
    }
    let dir_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) | Some(libc::ENOTDIR) => {
                dir_error(prefix, format!("{shown} is a symlink or not a directory"))
            }
            _ => dir_error(prefix, format!("{shown}: {e}")),
        })?;
    let stat = fstat(&dir_file).map_err(|e| dir_error(prefix, format!("{shown}: {e}")))?;
    if stat.st_uid != euid() {
        return Err(dir_error(
            prefix,
            format!("{shown} is not owned by the agent's user"),
        ));
    }
    let mode = stat.st_mode & 0o7777;
    if mode != 0o700 {
        return Err(dir_error(
            prefix,
            format!("{shown} has mode {mode:o}; use 0700"),
        ));
    }
    Ok(())
}

fn check_file(file: &File, path: &Path, prefix: &str) -> Result<(), Rejection> {
    let shown = path.display();
    let stat = fstat(file).map_err(|e| file_error(prefix, format!("{shown}: {e}")))?;
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(file_error(prefix, format!("{shown} is not a regular file")));
    }
    if stat.st_uid != euid() {
        return Err(file_error(
            prefix,
            format!("{shown} is not owned by the agent's user"),
        ));
    }
    let mode = stat.st_mode & 0o7777;
    if mode != 0o600 {
        return Err(file_error(
            prefix,
            format!("{shown} has mode {mode:o}; use 0600"),
        ));
    }
    if stat.st_nlink != 1 {
        return Err(file_error(prefix, format!("{shown} must have one link")));
    }
    Ok(())
}

/// Drops lines whose `at` is before `cutoff`. A line it can't read is kept:
/// pruning never destroys what it can't date. Rewrites through a 0600
/// temporary file and a rename, only when something is dropped; returns
/// whether it did.
fn prune(
    dir: &Path,
    path: &Path,
    file_name: &str,
    prefix: &str,
    cutoff: u64,
) -> Result<bool, Rejection> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(io_file_error(prefix, path, &e)),
    };
    check_file(&file, path, prefix)?;
    let mut kept = Vec::new();
    let mut dropped = false;
    for line in BufReader::new(file).split(b'\n') {
        let line = line.map_err(|e| io_file_error(prefix, path, &e))?;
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
    rewrite(dir, path, file_name, prefix, &kept)?;
    Ok(true)
}

/// Replaces the file with `kept` through a 0600 temporary file and a
/// rename.
fn rewrite(
    dir: &Path,
    path: &Path,
    file_name: &str,
    prefix: &str,
    kept: &[u8],
) -> Result<(), Rejection> {
    let tmp = dir.join(format!("{file_name}.tmp"));
    let _ = fs::remove_file(&tmp);
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)
        .map_err(|e| io_file_error(prefix, &tmp, &e))?;
    out.write_all(kept)
        .and_then(|()| out.sync_all())
        .map_err(|e| io_file_error(prefix, &tmp, &e))?;
    fs::rename(&tmp, path).map_err(|e| io_file_error(prefix, path, &e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;
    use std::ops::ControlFlow;
    use std::path::PathBuf;

    const DAY_MS: u64 = 86_400_000;
    const NOW: u64 = 1_765_700_000_000;

    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("scan-jsonl-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn log_dir(&self) -> PathBuf {
            self.0.join("scan")
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[derive(serde::Serialize)]
    struct Line {
        at: u64,
    }

    fn open(dir: &Dir, retention_days: u32) -> BoundedLog {
        BoundedLog::open(&dir.log_dir(), "t.jsonl", "t", 1 << 20, retention_days, NOW).unwrap()
    }

    fn ats(log: &BoundedLog) -> Vec<u64> {
        let mut out = Vec::new();
        log.read_lines(|line| {
            let v: serde_json::Value = serde_json::from_slice(line).unwrap();
            out.push(v["at"].as_u64().unwrap());
            ControlFlow::Continue(())
        })
        .unwrap();
        out
    }

    #[test]
    fn prune_now_uses_the_retention_it_is_given() {
        let dir = Dir::new("prune-now");
        let log = open(&dir, 3);
        for at in [NOW - 2 * DAY_MS - 1, NOW - DAY_MS / 2, NOW] {
            log.append(&Line { at }, at).unwrap();
        }
        log.prune_now(NOW, 3).unwrap();
        assert_eq!(ats(&log).len(), 3, "nothing is past three days");
        log.prune_now(NOW, 1).unwrap();
        assert_eq!(ats(&log), vec![NOW - DAY_MS / 2, NOW]);
        // Appends after a prune go to the new file.
        log.append(&Line { at: NOW + 1 }, NOW + 1).unwrap();
        assert_eq!(ats(&log), vec![NOW - DAY_MS / 2, NOW, NOW + 1]);
    }

    #[test]
    fn prune_now_retention_carries_to_full_log_prunes() {
        let dir = Dir::new("prune-now-carry");
        let len = serde_json::to_vec(&Line { at: NOW }).unwrap().len() as u64 + 1;
        let log =
            BoundedLog::open(&dir.log_dir(), "t.jsonl", "t", len * 2, 3, NOW - 2 * DAY_MS).unwrap();
        log.append(
            &Line {
                at: NOW - 2 * DAY_MS,
            },
            NOW - 2 * DAY_MS,
        )
        .unwrap();
        log.prune_now(NOW - DAY_MS, 1).unwrap();
        log.append(&Line { at: NOW - DAY_MS }, NOW - DAY_MS)
            .unwrap();
        // Full now; at NOW only a one-day retention frees the first line.
        log.append(&Line { at: NOW }, NOW).unwrap();
        assert_eq!(ats(&log), vec![NOW - DAY_MS, NOW]);
    }

    #[test]
    fn a_failed_reopen_after_prune_breaks_the_log() {
        let dir = Dir::new("reopen");
        let log = open(&dir, 3);
        log.append(
            &Line {
                at: NOW - 2 * DAY_MS,
            },
            NOW - 2 * DAY_MS,
        )
        .unwrap();
        log.fail_next_reopen();
        assert_eq!(log.prune_now(NOW, 1).unwrap_err().rule, "t.file");
        assert!(log.is_broken(), "writes must not go to the unlinked file");
        assert_eq!(
            log.append(&Line { at: NOW }, NOW).unwrap_err().rule,
            "t.write"
        );
    }

    #[test]
    fn prune_now_on_a_broken_log_leaves_the_file_alone() {
        let dir = Dir::new("broken-prune");
        let log = open(&dir, 3);
        log.append(
            &Line {
                at: NOW - 2 * DAY_MS,
            },
            NOW - 2 * DAY_MS,
        )
        .unwrap();
        log.mark_broken();
        assert_eq!(log.prune_now(NOW, 1).unwrap_err().rule, "t.write");
        let text = fs::read_to_string(dir.log_dir().join("t.jsonl")).unwrap();
        assert_eq!(text.lines().count(), 1);
    }

    #[derive(serde::Serialize)]
    struct Keyed {
        at: u64,
        id: &'static str,
    }

    fn key_of(line: &[u8]) -> Option<(String, u64)> {
        let v: serde_json::Value = serde_json::from_slice(line).ok()?;
        Some((v["id"].as_str()?.to_string(), v["at"].as_u64()?))
    }

    #[test]
    fn compact_keeps_the_latest_line_per_key_and_unreadable_lines() {
        let dir = Dir::new("compact");
        let log = open(&dir, 3);
        for (at, id) in [(NOW, "a"), (NOW + 2, "b"), (NOW + 1, "a"), (NOW + 3, "a")] {
            log.append(&Keyed { at, id }, at).unwrap();
        }
        std::fs::OpenOptions::new()
            .append(true)
            .open(dir.log_dir().join("t.jsonl"))
            .unwrap()
            .write_all(b"not json\n")
            .unwrap();
        assert!(log.compact(key_of).unwrap());
        let text = fs::read_to_string(dir.log_dir().join("t.jsonl")).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(lines.contains(&"not json"));
        assert!(lines
            .iter()
            .any(|l| l.contains(&format!("\"at\":{}", NOW + 3))));
        assert!(!lines
            .iter()
            .any(|l| l.contains(&format!("\"at\":{}", NOW + 1))));
        assert!(!log.compact(key_of).unwrap(), "nothing more to drop");
        // Appends after a compaction go to the new file.
        log.append(
            &Keyed {
                at: NOW + 9,
                id: "c",
            },
            NOW + 9,
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(dir.log_dir().join("t.jsonl"))
                .unwrap()
                .lines()
                .count(),
            4
        );
    }

    #[test]
    fn read_lines_stops_when_told() {
        let dir = Dir::new("read-stop");
        let log = open(&dir, 3);
        for at in 0..5 {
            log.append(&Line { at: NOW + at }, NOW + at).unwrap();
        }
        let mut seen = 0;
        log.read_lines(|_| {
            seen += 1;
            if seen == 2 {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        })
        .unwrap();
        assert_eq!(seen, 2);
    }

    #[test]
    fn rules_carry_the_prefix() {
        let dir = Dir::new("prefix");
        let len = serde_json::to_vec(&Line { at: NOW }).unwrap().len() as u64 + 1;
        let log = BoundedLog::open(&dir.log_dir(), "t.jsonl", "store", len, 3, NOW).unwrap();
        log.append(&Line { at: NOW }, NOW).unwrap();
        assert_eq!(
            log.append(&Line { at: NOW }, NOW).unwrap_err().rule,
            "store.full"
        );
    }
}
