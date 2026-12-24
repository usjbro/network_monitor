//! Private per-launch credential handoff. No credential-bearing errors or Debug impls.
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, OpenOptionsExt},
        },
    },
    path::PathBuf,
};
use zeroize::Zeroizing;
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "unsafe agent credential")
}

pub struct AgentToken(Zeroizing<[u8; 32]>);
impl AgentToken {
    pub fn generate() -> io::Result<Self> {
        let mut bytes = Zeroizing::new([0; 32]);
        SystemRandom::new()
            .fill(bytes.as_mut())
            .map_err(|_| io::Error::other("credential generation failed"))?;
        Ok(Self(bytes))
    }
    pub fn to_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(self.0.as_ref()))
    }
    pub fn matches_hex(&self, text: &str) -> bool {
        if text.len() != 64
            || !text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return false;
        }
        let mut candidate = Zeroizing::new([0; 32]);
        if hex::decode_to_slice(text, candidate.as_mut()).is_err() {
            return false;
        }
        let domain = b"network-monitor-agent-auth-v1";
        let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, self.0.as_ref()), domain);
        hmac::verify(
            &hmac::Key::new(hmac::HMAC_SHA256, candidate.as_ref()),
            domain,
            tag.as_ref(),
        )
        .is_ok()
    }
}
/// KAN-448: the feed handshake's two HMAC labels. Different labels per
/// direction, so neither side's proof can be reflected back as the other's.
pub const FEED_AGENT_LABEL: &[u8] = b"network-monitor-feed-agent-v1";
pub const FEED_CLIENT_LABEL: &[u8] = b"network-monitor-feed-client-v1";
pub const FEED_NONCE_BYTES: usize = 32;
impl AgentToken {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }
    /// HMAC-SHA256 keyed with the token's 32 bytes over `label || client
    /// nonce || agent nonce` (fixed lengths, so plain concatenation is
    /// unambiguous).
    pub fn feed_proof(
        &self,
        label: &[u8],
        client: &[u8; FEED_NONCE_BYTES],
        agent: &[u8; FEED_NONCE_BYTES],
    ) -> [u8; 32] {
        let tag = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, self.0.as_ref()),
            &feed_message(label, client, agent),
        );
        let mut out = [0; 32];
        out.copy_from_slice(tag.as_ref());
        out
    }
    /// Constant-time check of a peer's proof.
    fn verify_feed_proof(
        &self,
        label: &[u8],
        client: &[u8; FEED_NONCE_BYTES],
        agent: &[u8; FEED_NONCE_BYTES],
        proof: &[u8],
    ) -> bool {
        hmac::verify(
            &hmac::Key::new(hmac::HMAC_SHA256, self.0.as_ref()),
            &feed_message(label, client, agent),
            proof,
        )
        .is_ok()
    }
}
fn feed_message(label: &[u8], client: &[u8], agent: &[u8]) -> Vec<u8> {
    [label, client, agent].concat()
}
/// 64 lowercase hex characters to 32 bytes; anything else is None.
fn lower_hex_32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0; 32];
    hex::decode_to_slice(text, &mut out).ok()?;
    Some(out)
}
pub struct CredentialPath {
    parent: PathBuf,
    name: CString,
}
impl CredentialPath {
    pub fn new(path: PathBuf) -> io::Result<Self> {
        if !path.is_absolute() {
            return Err(invalid());
        }
        let parent = path.parent().ok_or_else(invalid)?;
        let name = path.file_name().ok_or_else(invalid)?;
        // Resolve only ancestors; the immediate directory itself may not be a symlink.
        let ancestor = parent.parent().ok_or_else(invalid)?.canonicalize()?;
        let parent = ancestor.join(parent.file_name().ok_or_else(invalid)?);
        if fs::symlink_metadata(&parent)?.file_type().is_symlink() {
            return Err(invalid());
        }
        Ok(Self {
            parent,
            name: CString::new(name.as_bytes()).map_err(|_| invalid())?,
        })
    }
    /// The full path, for diagnostics only.
    pub fn file_path(&self) -> PathBuf {
        self.parent
            .join(std::ffi::OsStr::from_bytes(self.name.as_bytes()))
    }
    pub fn from_env() -> io::Result<Self> {
        if let Some(path) = std::env::var_os("AGENT_TOKEN_FILE") {
            return Self::new(PathBuf::from(path));
        }
        let home = PathBuf::from(std::env::var_os("HOME").ok_or_else(invalid)?);
        if !home.is_absolute() {
            return Err(invalid());
        }
        let dir = home.join(".network-monitor");
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        Self::new(dir.join("agent-control-token"))
    }
}
fn stat_at(dir: &File, name: &CString) -> io::Result<libc::stat> {
    let mut stat = std::mem::MaybeUninit::uninit();
    // SAFETY: directory is an owned FD, name is NUL-terminated, stat has writable storage.
    if unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { stat.assume_init() })
}
/// KAN-447: who may read a published credential. The owner is always the
/// agent's effective UID; `gid`, when set, is the group the directory and the
/// file must both carry.
pub struct CredentialPolicy {
    pub dir_mode: libc::mode_t,
    pub file_mode: libc::mode_t,
    pub gid: Option<libc::gid_t>,
}
impl CredentialPolicy {
    /// The control token: a 0700 directory and a 0600 file.
    pub const OWNER_ONLY: Self = Self {
        dir_mode: 0o700,
        file_mode: 0o600,
        gid: None,
    };
    /// The feed token: a setgid 2750 directory and a 0640 file, both in the
    /// query account's group. Setgid makes the new file take the directory's
    /// group on Linux; the agent's user isn't in that group, so it couldn't
    /// chgrp the file itself.
    pub fn feed(gid: libc::gid_t) -> Self {
        Self {
            dir_mode: 0o2750,
            file_mode: 0o640,
            gid: Some(gid),
        }
    }
}
fn safe_stat(stat: &libc::stat, dir: bool, policy: &CredentialPolicy) -> bool {
    let mode = if dir { libc::S_IFDIR } else { libc::S_IFREG };
    // SAFETY: geteuid has no preconditions.
    stat.st_uid == unsafe { libc::geteuid() }
        && policy.gid.is_none_or(|gid| stat.st_gid == gid)
        && stat.st_mode & libc::S_IFMT == mode
        && stat.st_mode & 0o7777
            == if dir {
                policy.dir_mode
            } else {
                policy.file_mode
            }
        && (dir || stat.st_nlink == 1)
}
/// KAN-447: the GID of the group named `name`. `NotFound` if there is none.
pub fn group_gid(name: &str) -> io::Result<libc::gid_t> {
    let cname = CString::new(name).map_err(|_| invalid())?;
    let mut size = 1024usize;
    loop {
        let mut buf = vec![0 as libc::c_char; size];
        let mut group = std::mem::MaybeUninit::<libc::group>::uninit();
        let mut result: *mut libc::group = std::ptr::null_mut();
        // SAFETY: every pointer refers to live, writable storage of the stated
        // size; `result` is only read after the call returns.
        let rc = unsafe {
            libc::getgrnam_r(
                cname.as_ptr(),
                group.as_mut_ptr(),
                buf.as_mut_ptr(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && size < 64 * 1024 {
            size *= 2;
            continue;
        }
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        if result.is_null() {
            return Err(io::Error::new(io::ErrorKind::NotFound, "no such group"));
        }
        // SAFETY: getgrnam_r succeeded and set `result` to `group`.
        return Ok(unsafe { group.assume_init() }.gr_gid);
    }
}
/// KAN-447: `<root>/feed/agent-feed-token`. The root must be absolute and
/// `feed/` must already exist (the installer makes it); nothing is created.
pub fn feed_credential_path_in(root: &std::path::Path) -> io::Result<CredentialPath> {
    if !root.is_absolute() {
        return Err(invalid());
    }
    CredentialPath::new(root.join("feed").join("agent-feed-token"))
}
/// KAN-447: the feed token's path from `NETMON_QUERY_ROOT`, or the platform
/// default when it isn't set.
pub fn feed_credential_path() -> io::Result<CredentialPath> {
    let root = std::env::var_os("NETMON_QUERY_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_QUERY_ROOT));
    feed_credential_path_in(&root)
}
#[cfg(target_os = "macos")]
pub const DEFAULT_QUERY_ROOT: &str = "/Library/Application Support/NetworkMonitor";
#[cfg(not(target_os = "macos"))]
pub const DEFAULT_QUERY_ROOT: &str = "/var/lib/network-monitor";
pub struct PublishedCredential {
    dir: File,
    name: CString,
    identity: (libc::dev_t, libc::ino_t),
    token: AgentToken,
}
impl PublishedCredential {
    pub fn token(&self) -> &AgentToken {
        &self.token
    }
    pub fn publish(path: &CredentialPath, token: AgentToken) -> io::Result<Self> {
        Self::publish_with(path, token, &CredentialPolicy::OWNER_ONLY)
    }
    pub fn publish_with(
        path: &CredentialPath,
        token: AgentToken,
        policy: &CredentialPolicy,
    ) -> io::Result<Self> {
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path.parent)?;
        let mut stat = std::mem::MaybeUninit::uninit();
        if unsafe { libc::fstat(dir.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if !safe_stat(&unsafe { stat.assume_init() }, true, policy) {
            return Err(invalid());
        }
        match stat_at(&dir, &path.name) {
            Ok(s) if !safe_stat(&s, false, policy) => return Err(invalid()),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let mut nonce = [0; 16];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| io::Error::other("credential generation failed"))?;
        let temp = CString::new(format!(".agent-token-{}", hex::encode(nonce))).unwrap();
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                temp.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                policy.file_mode as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let result = (|| {
            let mut file = unsafe { File::from_raw_fd(fd) };
            if unsafe { libc::fchmod(file.as_raw_fd(), policy.file_mode) } != 0 {
                return Err(io::Error::last_os_error());
            }
            // KAN-447: the file must carry the policy's group (inherited from
            // the setgid directory) before it is published.
            let mut created = std::mem::MaybeUninit::uninit();
            // SAFETY: `file` is an owned, open FD; `created` has writable storage.
            if unsafe { libc::fstat(file.as_raw_fd(), created.as_mut_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: fstat succeeded.
            if !safe_stat(&unsafe { created.assume_init() }, false, policy) {
                return Err(invalid());
            }
            let text = token.to_hex();
            file.write_all(text.as_bytes())?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            let s = stat_at(&dir, &temp)?;
            // Recheck destination immediately before publishing; never replace an unsafe entry.
            match stat_at(&dir, &path.name) {
                Ok(s) if !safe_stat(&s, false, policy) => return Err(invalid()),
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            if unsafe {
                libc::renameat(
                    dir.as_raw_fd(),
                    temp.as_ptr(),
                    dir.as_raw_fd(),
                    path.name.as_ptr(),
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok((s.st_dev, s.st_ino))
        })();
        match result {
            Ok(identity) => Ok(Self {
                dir,
                name: path.name.clone(),
                identity,
                token,
            }),
            Err(e) => {
                unsafe { libc::unlinkat(dir.as_raw_fd(), temp.as_ptr(), 0) };
                Err(e)
            }
        }
    }
}
impl Drop for PublishedCredential {
    fn drop(&mut self) {
        if let Ok(stat) = stat_at(&self.dir, &self.name) {
            if (stat.st_dev, stat.st_ino) == self.identity {
                unsafe { libc::unlinkat(self.dir.as_raw_fd(), self.name.as_ptr(), 0) };
            }
        }
    }
}

use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    sync::{OwnedSemaphorePermit, Semaphore},
};
pub const AUTH_LINE_LIMIT: usize = 256;
pub const AUTH_TIMEOUT: Duration = Duration::from_secs(5);
/// Independent budgets: unauthenticated peers never occupy established slots.
pub struct Admission {
    pending: Arc<Semaphore>,
    authenticated: Arc<Semaphore>,
    /// KAN-447: at most one read-only feed connection at a time.
    feed: Arc<Semaphore>,
}
impl Default for Admission {
    fn default() -> Self {
        Self::new()
    }
}
impl Admission {
    pub fn new() -> Self {
        Self {
            pending: Arc::new(Semaphore::new(16)),
            authenticated: Arc::new(Semaphore::new(64)),
            feed: Arc::new(Semaphore::new(1)),
        }
    }
    pub fn try_pending(&self) -> io::Result<OwnedSemaphorePermit> {
        self.pending
            .clone()
            .try_acquire_owned()
            .map_err(|_| invalid())
    }
    pub fn try_authenticated(&self) -> io::Result<OwnedSemaphorePermit> {
        self.authenticated
            .clone()
            .try_acquire_owned()
            .map_err(|_| invalid())
    }
    pub fn try_feed(&self) -> io::Result<OwnedSemaphorePermit> {
        self.feed.clone().try_acquire_owned().map_err(|_| invalid())
    }
}
/// What a peer's first line asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthRole {
    /// It presented the control token.
    Control,
    /// KAN-448: it opened the feed handshake with this nonce; finish it
    /// with `complete_feed` before treating the peer as the feed.
    FeedHello([u8; FEED_NONCE_BYTES]),
}
/// Reads one line of at most `AUTH_LINE_LIMIT` bytes, LF included, leaving
/// any bytes after it buffered.
async fn read_auth_line<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut line = Zeroizing::new(Vec::with_capacity(AUTH_LINE_LIMIT));
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Err(invalid());
        }
        let newline = available.iter().position(|b| *b == b'\n');
        let take = newline.map_or(available.len(), |n| n + 1);
        if line.len() + take > AUTH_LINE_LIMIT {
            return Err(invalid());
        }
        line.extend_from_slice(&available[..take]);
        reader.consume(take);
        if newline.is_some() {
            return Ok(line);
        }
    }
}
fn timed_out(_: tokio::time::error::Elapsed) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "agent authentication timed out")
}
/// Deadline and byte limit apply ONLY to the first line, preserving trailing buffered data.
/// Only the control token is accepted here: the feed token never crosses the
/// socket (KAN-448), so a feed client opens with `feed_hello` instead, and
/// only when the agent has a feed credential.
pub async fn verify_peer<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    token: &AgentToken,
    feed: Option<&AgentToken>,
) -> io::Result<AuthRole> {
    tokio::time::timeout(AUTH_TIMEOUT, async {
        let line = read_auth_line(reader).await?;
        let message = serde_json::from_slice::<crate::wire::AuthenticateMessage>(&line)
            .map_err(|_| invalid())?;
        match message {
            crate::wire::AuthenticateMessage::Authenticate { token: candidate } => {
                let candidate = Zeroizing::new(candidate);
                if token.matches_hex(&candidate) {
                    Ok(AuthRole::Control)
                } else {
                    Err(invalid())
                }
            }
            crate::wire::AuthenticateMessage::FeedHello { nonce } => {
                if feed.is_none() {
                    return Err(invalid());
                }
                lower_hex_32(&nonce)
                    .map(AuthRole::FeedHello)
                    .ok_or_else(invalid)
            }
        }
    })
    .await
    .map_err(timed_out)?
}
/// KAN-448: finishes the feed handshake. Sends a fresh agent nonce with the
/// agent's proof, then reads the client's proof, by `deadline`: the caller
/// passes connect time + `AUTH_TIMEOUT`, so the whole handshake, hello to
/// proof, holds a pending slot no longer than a control handshake does.
/// Ok means the peer holds the feed token.
pub async fn complete_feed<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut BufReader<R>,
    writer: &mut W,
    feed: &AgentToken,
    client_nonce: &[u8; FEED_NONCE_BYTES],
    deadline: tokio::time::Instant,
) -> io::Result<()> {
    let mut agent_nonce = [0; FEED_NONCE_BYTES];
    SystemRandom::new()
        .fill(&mut agent_nonce)
        .map_err(|_| io::Error::other("nonce generation failed"))?;
    let proof = feed.feed_proof(FEED_AGENT_LABEL, client_nonce, &agent_nonce);
    let mut challenge = serde_json::to_vec(&crate::wire::FeedChallengeMessage::FeedChallenge {
        nonce: hex::encode(agent_nonce),
        proof: hex::encode(proof),
    })
    .map_err(io::Error::other)?;
    challenge.push(b'\n');
    tokio::time::timeout_at(deadline, async {
        writer.write_all(&challenge).await?;
        writer.flush().await?;
        let line = read_auth_line(reader).await?;
        let crate::wire::FeedProofMessage::FeedProof { proof } =
            serde_json::from_slice(&line).map_err(|_| invalid())?;
        let proof = lower_hex_32(&proof).ok_or_else(invalid)?;
        if feed.verify_feed_proof(FEED_CLIENT_LABEL, client_nonce, &agent_nonce, &proof) {
            Ok(())
        } else {
            Err(invalid())
        }
    })
    .await
    .map_err(timed_out)?
}
pub async fn write_ack<W: AsyncWrite + Unpin>(writer: &mut W) -> io::Result<()> {
    tokio::time::timeout(AUTH_TIMEOUT, async {
        writer.write_all(b"{\"type\":\"authenticated\"}\n").await?;
        writer.flush().await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "agent authentication timed out"))?
}
/// KAN-447: the feed connection's acknowledgement, which carries the agent's
/// start time so the query process can tell a restart from a reconnect.
pub async fn write_feed_ack<W: AsyncWrite + Unpin>(
    writer: &mut W,
    agent_start_ms: u64,
) -> io::Result<()> {
    let mut line = serde_json::to_vec(&crate::wire::FeedAuthenticatedMessage::Authenticated {
        role: crate::wire::FeedRole::Feed,
        agent_start_ms,
    })
    .map_err(io::Error::other)?;
    line.push(b'\n');
    tokio::time::timeout(AUTH_TIMEOUT, async {
        writer.write_all(&line).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "agent authentication timed out"))?
}
