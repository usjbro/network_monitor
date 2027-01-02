//! `QUERY_ROOT` and the folders under it (baseline, "Query process").

use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// The same defaults as `capture_agent::control_auth`, copied so this crate
/// doesn't depend on the agent.
#[cfg(target_os = "macos")]
pub const DEFAULT_QUERY_ROOT: &str = "/Library/Application Support/NetworkMonitor";
#[cfg(not(target_os = "macos"))]
pub const DEFAULT_QUERY_ROOT: &str = "/var/lib/network-monitor";

#[derive(Debug, Clone)]
pub struct QueryRoot {
    root: PathBuf,
}

impl QueryRoot {
    pub fn new(root: PathBuf) -> io::Result<QueryRoot> {
        if !root.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("query root must be absolute: {}", root.display()),
            ));
        }
        Ok(QueryRoot { root })
    }

    /// `NETMON_QUERY_ROOT`, or the platform default.
    pub fn from_env() -> io::Result<QueryRoot> {
        let root = std::env::var_os("NETMON_QUERY_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_QUERY_ROOT));
        QueryRoot::new(root)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn query_dir(&self) -> PathBuf {
        self.root.join("query")
    }

    pub fn db_path(&self) -> PathBuf {
        self.query_dir().join("summaries.db")
    }

    /// KAN-327: the packet index, separate from the summary history.
    pub fn packets_db_path(&self) -> PathBuf {
        self.query_dir().join("packets.db")
    }

    /// KAN-327: the service's own copies of handed-over capture files,
    /// which the packet index points into (inside the 0700 `query/`).
    pub fn captures_dir(&self) -> PathBuf {
        self.query_dir().join("captures")
    }

    /// KAN-327: where the relay hands capture files over.
    pub fn inbox_dir(&self) -> PathBuf {
        self.root.join("inbox")
    }

    pub fn config_path(&self) -> PathBuf {
        self.query_dir().join("config.json")
    }

    pub fn token_path(&self) -> PathBuf {
        self.root.join("feed").join("agent-feed-token")
    }

    pub fn run_dir(&self) -> PathBuf {
        self.root.join("run")
    }

    pub fn socket_path(&self) -> PathBuf {
        self.run_dir().join("query.sock")
    }

    /// Creates `run/` as 0750 if it's missing (the installer creates it in
    /// production, group `netmon-clients`), or checks an existing one is a
    /// real directory owned by this user with no access for others.
    pub fn prepare_run(&self) -> io::Result<()> {
        private_dir(&self.run_dir(), 0o750, |mode| {
            (mode & 0o007 != 0).then_some("must give others no access")
        })
    }

    /// Creates `query/` as 0700, or checks an existing one is a real
    /// directory owned by this process's user with exactly mode 0700.
    pub fn prepare(&self) -> io::Result<()> {
        private_dir(&self.query_dir(), 0o700, |mode| {
            (mode & 0o7777 != 0o700).then_some("must be mode 0700")
        })
    }
}

/// Creates `dir` with `create_mode` if it's missing, or checks an existing
/// one: a real directory (not a symlink), owned by this user, and with a
/// mode `bad_mode` doesn't object to (it returns the reason it does).
fn private_dir(
    dir: &Path,
    create_mode: u32,
    bad_mode: impl Fn(u32) -> Option<&'static str>,
) -> io::Result<()> {
    match std::fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new().mode(create_mode).create(dir)?;
            // The process umask (077) may have narrowed it.
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(create_mode))
        }
        Err(e) => Err(e),
        Ok(meta) => {
            let why = if !meta.file_type().is_dir() {
                Some("is not a directory")
            } else if meta.uid() != effective_uid() {
                Some("is not owned by this user")
            } else {
                bad_mode(meta.mode())
            };
            match why {
                None => Ok(()),
                Some(why) => Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{} {why}", dir.display()),
                )),
            }
        }
    }
}

#[allow(unsafe_code)]
pub fn effective_uid() -> u32 {
    // SAFETY: geteuid takes no arguments, can't fail and touches no memory
    // (a credential check the spec allows as a scoped libc call).
    unsafe { libc::geteuid() }
}

/// Files the process creates are owner-only (databases, WAL, backups).
#[allow(unsafe_code)]
pub fn set_umask_077() {
    // SAFETY: umask takes a mode and returns the previous one; it can't fail
    // and touches no memory. Called once at startup before any thread or file
    // is created.
    unsafe {
        libc::umask(0o077);
    }
}
