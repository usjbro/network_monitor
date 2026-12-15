//! Loading the scan policy file.
//!
//! The file gets the same checks as `AGENT_TOKEN_FILE` (`control_auth.rs`):
//! an absolute path whose directory is not a symlink, opened without
//! following a final symlink, and checked on the open descriptor, so the
//! file checked is the file read. It must be a regular file, owned by the
//! agent's user, mode 0600 or 0400, with one link. A file that fails any
//! check, or holds an invalid policy, makes scanning unavailable; nothing
//! falls back to defaults.
//!
//! Not testable without root: the owner check (`st_uid == geteuid()`).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::schema::{parse_policy, Policy};
use super::{ceilings, Rejection};

/// Whether scanning can run, and under which policy.
#[derive(Debug, Clone)]
pub enum PolicyStatus {
    Available(Arc<Policy>),
    Unavailable(Rejection),
}

fn file_error(detail: impl Into<String>) -> Rejection {
    Rejection::new("policy.file", detail)
}

/// `ACTIVE_SCAN_POLICY_FILE`, else `$HOME/.network-monitor/scan-policy.json`.
/// Creates nothing.
pub fn policy_path() -> Result<PathBuf, Rejection> {
    let path = match std::env::var_os("ACTIVE_SCAN_POLICY_FILE") {
        Some(p) => PathBuf::from(p),
        None => {
            let home = std::env::var_os("HOME").ok_or_else(|| {
                file_error("HOME is not set and ACTIVE_SCAN_POLICY_FILE is not set")
            })?;
            PathBuf::from(home).join(".network-monitor/scan-policy.json")
        }
    };
    if !path.is_absolute() {
        return Err(file_error(format!(
            "{} is not an absolute path",
            path.display()
        )));
    }
    Ok(path)
}

/// Reads and validates the policy at `path`.
pub fn load(path: &Path) -> PolicyStatus {
    match read_checked(path).and_then(|bytes| parse_policy(&bytes)) {
        Ok(policy) => PolicyStatus::Available(Arc::new(policy)),
        Err(rejection) => PolicyStatus::Unavailable(rejection),
    }
}

fn read_checked(path: &Path) -> Result<Vec<u8>, Rejection> {
    let shown = path.display();
    if !path.is_absolute() {
        return Err(file_error(format!("{shown} is not an absolute path")));
    }
    let parent = path
        .parent()
        .ok_or_else(|| file_error(format!("{shown} has no directory")))?;
    match fs::symlink_metadata(parent) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(file_error(format!(
                "{}: the directory is a symlink",
                parent.display()
            )))
        }
        Ok(_) => {}
        Err(e) => return Err(io_error(path, &e)),
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| io_error(path, &e))?;
    let stat = fstat(&file).map_err(|e| io_error(path, &e))?;
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(file_error(format!("{shown} is not a regular file")));
    }
    // SAFETY: geteuid has no preconditions and cannot fail.
    if stat.st_uid != unsafe { libc::geteuid() } {
        return Err(file_error(format!(
            "{shown} is not owned by the agent's user"
        )));
    }
    let mode = stat.st_mode & 0o7777;
    if mode != 0o600 && mode != 0o400 {
        return Err(file_error(format!(
            "{shown} has mode {mode:o}; use 0600 or 0400"
        )));
    }
    if stat.st_nlink != 1 {
        return Err(file_error(format!(
            "{shown} has {} hard links; it must have one",
            stat.st_nlink
        )));
    }
    let too_big = || {
        file_error(format!(
            "{shown} is larger than {} bytes",
            ceilings::MAX_POLICY_BYTES
        ))
    };
    if stat.st_size as u64 > ceilings::MAX_POLICY_BYTES {
        return Err(too_big());
    }
    let mut bytes = Vec::new();
    file.take(ceilings::MAX_POLICY_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| io_error(path, &e))?;
    if bytes.len() as u64 > ceilings::MAX_POLICY_BYTES {
        return Err(too_big());
    }
    Ok(bytes)
}

fn io_error(path: &Path, e: &io::Error) -> Rejection {
    let shown = path.display();
    match e.raw_os_error() {
        _ if e.kind() == io::ErrorKind::NotFound => file_error(format!("{shown} not found")),
        Some(libc::ELOOP) => file_error(format!("{shown} is a symlink")),
        _ => file_error(format!("{shown}: {e}")),
    }
}

fn fstat(file: &File) -> io::Result<libc::stat> {
    let mut stat = std::mem::MaybeUninit::uninit();
    // SAFETY: the descriptor is owned and open; stat has writable storage.
    if unsafe { libc::fstat(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstat succeeded, so it initialized the struct.
    Ok(unsafe { stat.assume_init() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::PathBuf;
    use std::sync::Mutex;

    const EXAMPLE: &[u8] = include_bytes!("../../../docs/examples/scan-policy.json");

    /// Tests that set environment variables run one at a time.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    /// A fresh directory for one test, removed when dropped.
    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("scan-policy-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn file(&self, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
            let path = self.0.join(name);
            fs::write(&path, bytes).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            path
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn unavailable(status: PolicyStatus) -> Rejection {
        match status {
            PolicyStatus::Unavailable(r) => r,
            PolicyStatus::Available(_) => panic!("expected Unavailable"),
        }
    }

    #[test]
    fn a_0600_and_a_0400_file_load() {
        let dir = Dir::new("ok");
        for (name, mode) in [("a.json", 0o600), ("b.json", 0o400)] {
            let path = dir.file(name, EXAMPLE, mode);
            assert!(
                matches!(load(&path), PolicyStatus::Available(_)),
                "{mode:o}"
            );
        }
    }

    #[test]
    fn a_missing_file_is_unavailable() {
        let dir = Dir::new("missing");
        let err = unavailable(load(&dir.0.join("nope.json")));
        assert_eq!(err.rule, "policy.file");
        assert!(err.detail.contains("not found"), "{}", err.detail);
    }

    #[test]
    fn group_or_world_bits_are_refused() {
        let dir = Dir::new("mode");
        for mode in [0o640, 0o644] {
            let path = dir.file(&format!("{mode:o}.json"), EXAMPLE, mode);
            let err = unavailable(load(&path));
            assert_eq!(err.rule, "policy.file");
            assert!(err.detail.contains("mode"), "{}", err.detail);
        }
    }

    #[test]
    fn a_symlinked_file_is_refused() {
        let dir = Dir::new("symlink");
        let real = dir.file("real.json", EXAMPLE, 0o600);
        let link = dir.0.join("link.json");
        symlink(&real, &link).unwrap();
        assert_eq!(unavailable(load(&link)).rule, "policy.file");
    }

    #[test]
    fn a_symlinked_parent_is_refused() {
        let dir = Dir::new("parent");
        let real = dir.0.join("real");
        fs::create_dir(&real).unwrap();
        fs::write(real.join("p.json"), EXAMPLE).unwrap();
        fs::set_permissions(real.join("p.json"), fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.0.join("link");
        symlink(&real, &link).unwrap();
        let err = unavailable(load(&link.join("p.json")));
        assert_eq!(err.rule, "policy.file");
        assert!(err.detail.contains("symlink"), "{}", err.detail);
    }

    #[test]
    fn a_hard_linked_file_is_refused() {
        let dir = Dir::new("hardlink");
        let real = dir.file("real.json", EXAMPLE, 0o600);
        fs::hard_link(&real, dir.0.join("other.json")).unwrap();
        let err = unavailable(load(&real));
        assert!(err.detail.contains("link"), "{}", err.detail);
    }

    #[test]
    fn a_directory_is_refused() {
        let dir = Dir::new("dir");
        let sub = dir.0.join("sub.json");
        fs::create_dir(&sub).unwrap();
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(unavailable(load(&sub)).rule, "policy.file");
    }

    #[test]
    fn an_oversized_file_is_refused() {
        let dir = Dir::new("big");
        let big = vec![b' '; (ceilings::MAX_POLICY_BYTES + 1) as usize];
        let path = dir.file("big.json", &big, 0o600);
        let err = unavailable(load(&path));
        assert_eq!(err.rule, "policy.file");
        assert!(err.detail.contains("larger"), "{}", err.detail);
    }

    #[test]
    fn an_invalid_policy_reports_its_rule() {
        let dir = Dir::new("invalid");
        let text = String::from_utf8(EXAMPLE.to_vec())
            .unwrap()
            .replace("\"retention_days\": 3", "\"retention_days\": 9");
        let path = dir.file("p.json", text.as_bytes(), 0o600);
        assert_eq!(unavailable(load(&path)).rule, "retention_days");
    }

    #[test]
    fn relative_env_path_is_refused() {
        let _guard = ENV_LOCK.lock().unwrap();
        // Serialized by ENV_LOCK; no other test reads this variable.
        std::env::set_var("ACTIVE_SCAN_POLICY_FILE", "scan.json");
        let result = policy_path();
        std::env::remove_var("ACTIVE_SCAN_POLICY_FILE");
        let err = result.unwrap_err();
        assert_eq!(err.rule, "policy.file");
        let home = std::env::var_os("HOME").map(PathBuf::from).unwrap();
        assert_eq!(
            policy_path().unwrap(),
            home.join(".network-monitor/scan-policy.json")
        );
    }
}
