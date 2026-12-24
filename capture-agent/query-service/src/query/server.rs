//! `run/query.sock`: accepts only the relay's UID, then answers one
//! request line with one response line, in order, per connection.

use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

/// Answers one request line. Runs on Tokio's blocking pool.
pub trait Handler: Send + Sync + 'static {
    fn handle(&self, line: &[u8], cancel: &Cancel) -> Vec<u8>;
}

/// Set when the client goes away while its query runs.
#[derive(Clone, Default)]
pub struct Cancel(Arc<AtomicBool>);

impl Cancel {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

#[derive(Default)]
pub struct Stats {
    /// Connections closed because the peer wasn't the relay's UID.
    pub refused_peers: AtomicU64,
}

/// Binds the socket, replacing a stale one. Any other file at the path (a
/// regular file, a symlink) is refused and left alone. The socket is set to
/// 0660 after binding: created under the process's umask 077 it starts
/// 0600, so it is never wider than intended (plan decision 1).
pub fn bind(path: &Path) -> io::Result<UnixListener> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
        Ok(meta) if meta.file_type().is_socket() => std::fs::remove_file(path)?,
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} exists and is not a socket", path.display()),
            ))
        }
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    Ok(listener)
}

pub async fn accept_loop(
    listener: UnixListener,
    expected_uid: u32,
    handler: Arc<dyn Handler>,
    stats: Arc<Stats>,
) {
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(e) => {
                eprintln!("netmon-query: query socket accept failed: {:?}", e.kind());
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        let uid = stream.peer_cred().map(|c| c.uid());
        if uid.as_ref().ok() != Some(&expected_uid) {
            let count = stats.refused_peers.fetch_add(1, Ordering::Relaxed) + 1;
            // Logged at 1, 2, 4, 8, … so a local loop can't flood stderr.
            if count.is_power_of_two() {
                eprintln!(
                    "netmon-query: refused query socket peer uid {} ({count} refused)",
                    uid.map_or_else(|_| "unknown".to_string(), |u| u.to_string())
                );
            }
            drop(stream);
            continue;
        }
        tokio::spawn(connection(stream, handler.clone()));
    }
}

async fn connection(stream: UnixStream, handler: Arc<dyn Handler>) {
    let (read, mut write) = stream.into_split();
    let mut read = BufReader::new(read);
    let mut line = Vec::new();
    loop {
        line.clear();
        match read.read_until(b'\n', &mut line).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        if line.last() == Some(&b'\n') {
            line.pop();
        }
        let request = std::mem::take(&mut line);
        let handler = handler.clone();
        let cancel = Cancel::default();
        let Ok(answer) =
            tokio::task::spawn_blocking(move || handler.handle(&request, &cancel)).await
        else {
            return;
        };
        if write.write_all(&answer).await.is_err() {
            return;
        }
    }
}
