//! Loading the scan policy file.
//!
//! The file gets the same checks as `AGENT_TOKEN_FILE` (`control_auth.rs`):
//! an absolute path whose own directory is not a symlink and is owned by
//! the agent's user with mode 0700. The file is opened relative to that
//! directory's descriptor without following a symlink, and checked on its
//! own descriptor, so what was checked is what is read. It must be a
//! regular file, owned by the agent's user, mode 0600 or 0400 (the token
//! file allows only 0600), with one link. A file that fails any
//! check, or holds an invalid policy, makes scanning unavailable; nothing
//! falls back to defaults.
//!
//! Not testable without root: the owner checks (`st_uid == geteuid()`).

use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::{AsRawFd, FromRawFd};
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
    match load_hashed(path) {
        Ok((policy, _)) => PolicyStatus::Available(policy),
        Err(rejection) => PolicyStatus::Unavailable(rejection),
    }
}

/// As [`load`], plus the SHA-256 of the file's bytes (KAN-402 records it in
/// each audit line).
pub fn load_hashed(path: &Path) -> Result<(Arc<Policy>, [u8; 32]), Rejection> {
    let bytes = read_checked(path)?;
    let policy = parse_policy(&bytes)?;
    let digest = ring::digest::digest(&ring::digest::SHA256, &bytes);
    let mut sha256 = [0u8; 32];
    sha256.copy_from_slice(digest.as_ref());
    Ok((Arc::new(policy), sha256))
}

fn read_checked(path: &Path) -> Result<Vec<u8>, Rejection> {
    let shown = path.display();
    if !path.is_absolute() {
        return Err(file_error(format!("{shown} is not an absolute path")));
    }
    let no_dir = || file_error(format!("{shown} has no directory"));
    let name = path.file_name().ok_or_else(no_dir)?;
    let name = CString::new(name.as_bytes())
        .map_err(|_| file_error(format!("{shown}: name holds a NUL")))?;
    let parent = path.parent().ok_or_else(no_dir)?;
    // As control_auth.rs: resolve only the ancestors; the policy's own
    // directory may not be a symlink.
    let dir_path = parent
        .parent()
        .ok_or_else(no_dir)?
        .canonicalize()
        .map_err(|e| io_error(parent, &e))?
        .join(parent.file_name().ok_or_else(no_dir)?);
    let dir_shown = dir_path.display();
    if fs::symlink_metadata(&dir_path)
        .map_err(|e| io_error(&dir_path, &e))?
        .file_type()
        .is_symlink()
    {
        return Err(file_error(format!(
            "{dir_shown}: the directory is a symlink"
        )));
    }
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&dir_path)
        .map_err(|e| io_error(&dir_path, &e))?;
    let dir_stat = fstat(&dir).map_err(|e| io_error(&dir_path, &e))?;
    if dir_stat.st_uid != euid() {
        return Err(file_error(format!(
            "the directory {dir_shown} is not owned by the agent's user"
        )));
    }
    let dir_mode = dir_stat.st_mode & 0o7777;
    if dir_mode != 0o700 {
        return Err(file_error(format!(
            "the directory {dir_shown} has mode {dir_mode:o}; use 0700"
        )));
    }

    // Opened relative to the directory just checked, so the directory
    // checked is the directory read from.
    // SAFETY: `dir` is an open directory descriptor and `name` is
    // NUL-terminated.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(io_error(path, &io::Error::last_os_error()));
    }
    // SAFETY: openat returned a fresh descriptor this function now owns.
    let file = unsafe { File::from_raw_fd(fd) };
    let stat = fstat(&file).map_err(|e| io_error(path, &e))?;
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(file_error(format!("{shown} is not a regular file")));
    }
    if stat.st_uid != euid() {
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

pub(crate) fn euid() -> libc::uid_t {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

fn io_error(path: &Path, e: &io::Error) -> Rejection {
    let shown = path.display();
    match e.raw_os_error() {
        _ if e.kind() == io::ErrorKind::NotFound => file_error(format!("{shown} not found")),
        Some(libc::ELOOP) => file_error(format!("{shown} is a symlink")),
        _ => file_error(format!("{shown}: {e}")),
    }
}

pub(crate) fn fstat(file: &File) -> io::Result<libc::stat> {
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
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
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
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(real.join("p.json"), EXAMPLE).unwrap();
        fs::set_permissions(real.join("p.json"), fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.0.join("link");
        symlink(&real, &link).unwrap();
        let err = unavailable(load(&link.join("p.json")));
        assert_eq!(err.rule, "policy.file");
        assert!(err.detail.contains("symlink"), "{}", err.detail);
    }

    // Security review on 52a7df9: the directory gets the token file's
    // checks too (owned by the agent's user, mode 0700), and the file is
    // opened relative to the directory that was checked.
    #[test]
    fn a_directory_other_than_0700_is_refused() {
        let dir = Dir::new("dirmode");
        let path = dir.file("p.json", EXAMPLE, 0o600);
        for mode in [0o755, 0o770] {
            fs::set_permissions(&dir.0, fs::Permissions::from_mode(mode)).unwrap();
            let err = unavailable(load(&path));
            assert_eq!(err.rule, "policy.file");
            assert!(err.detail.contains("directory"), "{}", err.detail);
        }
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
