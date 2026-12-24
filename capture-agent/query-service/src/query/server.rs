//! `run/query.sock`: accepts only the relay's UID, then answers one
//! request line with one response line, in order, per connection.

use crate::query::limits::Limits;
use crate::query::request::{request_id, MAX_REQUEST_BYTES};
use crate::query::response::{encode, Status};
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::OwnedReadHalf;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;

/// Open connections beyond this are closed at once.
pub const MAX_CONNECTIONS: usize = 64;

/// Answers one request line. Runs on Tokio's blocking pool.
pub trait Handler: Send + Sync + 'static {
    /// `received` is when the request line was read, before any wait in
    /// the queue: the query deadline counts from it.
    fn handle(&self, line: &[u8], cancel: &Cancel, received: Instant) -> Vec<u8>;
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

    /// The shared flag, for the statement watchdog.
    pub fn flag(&self) -> Arc<AtomicBool> {
        self.0.clone()
    }
}

#[derive(Debug, Clone)]
pub struct Timeouts {
    /// Writing one answer; past it the connection is closed.
    pub write: Duration,
    /// Waiting for the next request line.
    pub idle: Duration,
}

impl Default for Timeouts {
    fn default() -> Timeouts {
        Timeouts {
            write: Duration::from_secs(6),
            idle: Duration::from_secs(30),
        }
    }
}

#[derive(Default)]
pub struct Stats {
    /// Connections closed because the peer wasn't the relay's UID.
    pub refused_peers: AtomicU64,
    /// Connections closed because MAX_CONNECTIONS were open.
    pub refused_connections: AtomicU64,
    /// Requests waiting for a running slot now.
    pub waiting: AtomicUsize,
    /// Connections closed because an answer couldn't be written in time.
    pub write_timeouts: AtomicU64,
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
    accept_loop_with(
        listener,
        expected_uid,
        handler,
        stats,
        Limits::default(),
        Timeouts::default(),
    )
    .await
}

pub async fn accept_loop_with(
    listener: UnixListener,
    expected_uid: u32,
    handler: Arc<dyn Handler>,
    stats: Arc<Stats>,
    limits: Limits,
    timeouts: Timeouts,
) {
    let shared = Arc::new(Shared {
        handler,
        stats,
        running: Arc::new(Semaphore::new(limits.running)),
        queued: limits.queued,
        queue_wait: limits.deadline,
        timeouts,
    });
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(e) => {
                eprintln!("netmon-query: query socket accept failed: {:?}", e.kind());
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let uid = stream.peer_cred().map(|c| c.uid());
        if uid.as_ref().ok() != Some(&expected_uid) {
            let count = shared.stats.refused_peers.fetch_add(1, Ordering::Relaxed) + 1;
            // Logged at 1, 2, 4, 8, … so a local loop can't flood stderr.
            // The peer's identity isn't logged; the count is what matters.
            if count.is_power_of_two() {
                eprintln!(
                    "netmon-query: refused a query socket peer that isn't relayUid ({count} refused)"
                );
            }
            continue;
        }
        let Ok(slot) = connections.clone().try_acquire_owned() else {
            shared
                .stats
                .refused_connections
                .fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let shared = shared.clone();
        tokio::spawn(async move {
            connection(stream, &shared).await;
            drop(slot);
        });
    }
}

struct Shared {
    handler: Arc<dyn Handler>,
    stats: Arc<Stats>,
    running: Arc<Semaphore>,
    queued: usize,
    /// The longest a request waits for a running slot before it is busy:
    /// longer, and its deadline would pass before it starts.
    queue_wait: Duration,
    timeouts: Timeouts,
}

enum Wait {
    Slot(Option<tokio::sync::OwnedSemaphorePermit>),
    Gone,
    TooLong,
}

enum Line {
    Request(Vec<u8>),
    TooLong,
    Closed,
}

/// Reads one line of at most MAX_REQUEST_BYTES, refusing a longer one as
/// soon as one byte too many has arrived.
async fn read_line(read: &mut BufReader<OwnedReadHalf>, idle: Duration) -> Line {
    let mut line = Vec::new();
    let limit = (MAX_REQUEST_BYTES + 1) as u64;
    let mut bounded = (&mut *read).take(limit);
    let read_once = bounded.read_until(b'\n', &mut line);
    match tokio::time::timeout(idle, read_once).await {
        Err(_) | Ok(Err(_)) | Ok(Ok(0)) => Line::Closed,
        Ok(Ok(_)) => {
            if line.last() == Some(&b'\n') {
                line.pop();
                Line::Request(line)
            } else if line.len() > MAX_REQUEST_BYTES {
                Line::TooLong
            } else {
                // The last line, ended by EOF.
                Line::Request(line)
            }
        }
    }
}

/// Resolves when the client has closed its side (EOF or error). Never
/// consumes a pipelined request: data waiting means the client is there.
async fn closed(read: &mut BufReader<OwnedReadHalf>) {
    match read.fill_buf().await {
        Ok([]) | Err(_) => {}
        Ok(_) => std::future::pending().await,
    }
}

async fn connection(stream: UnixStream, shared: &Shared) {
    let (read, mut write) = stream.into_split();
    let mut read = BufReader::new(read);
    let timeouts = &shared.timeouts;
    loop {
        let request = match read_line(&mut read, timeouts.idle).await {
            Line::Request(request) => request,
            Line::TooLong => {
                let errors = vec!["request: over 64 KiB".to_string()];
                let answer = encode(None, &Status::Invalid(errors), None, None);
                let _ = tokio::time::timeout(timeouts.write, write.write_all(&answer)).await;
                return;
            }
            Line::Closed => return,
        };
        let received = Instant::now();

        // Admission: run now, wait in the queue, or busy.
        let permit = match shared.running.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                if shared.stats.waiting.fetch_add(1, Ordering::SeqCst) >= shared.queued {
                    shared.stats.waiting.fetch_sub(1, Ordering::SeqCst);
                    let answer = encode(request_id(&request).as_deref(), &Status::Busy, None, None);
                    if !write_answer(&mut write, &answer, shared).await {
                        return;
                    }
                    continue;
                }
                let acquired = tokio::select! {
                    permit = shared.running.clone().acquire_owned() => Wait::Slot(permit.ok()),
                    () = closed(&mut read) => Wait::Gone,
                    () = tokio::time::sleep(shared.queue_wait) => Wait::TooLong,
                };
                shared.stats.waiting.fetch_sub(1, Ordering::SeqCst);
                match acquired {
                    Wait::Slot(Some(permit)) => permit,
                    Wait::Slot(None) | Wait::Gone => return,
                    Wait::TooLong => {
                        let answer =
                            encode(request_id(&request).as_deref(), &Status::Busy, None, None);
                        if !write_answer(&mut write, &answer, shared).await {
                            return;
                        }
                        continue;
                    }
                }
            }
        };

        let cancel = Cancel::default();
        let handler = shared.handler.clone();
        let job_cancel = cancel.clone();
        let mut job = tokio::task::spawn_blocking(move || {
            let answer = handler.handle(&request, &job_cancel, received);
            drop(permit);
            answer
        });
        let answer = tokio::select! {
            answer = &mut job => answer,
            () = closed(&mut read) => {
                cancel.cancel();
                let _ = job.await;
                return;
            }
        };
        let Ok(answer) = answer else {
            return;
        };
        if !write_answer(&mut write, &answer, shared).await {
            return;
        }
    }
}

async fn write_answer(
    write: &mut tokio::net::unix::OwnedWriteHalf,
    answer: &[u8],
    shared: &Shared,
) -> bool {
    match tokio::time::timeout(shared.timeouts.write, write.write_all(answer)).await {
        Ok(Ok(())) => true,
        Ok(Err(_)) => false,
        Err(_) => {
            shared.stats.write_timeouts.fetch_add(1, Ordering::Relaxed);
            false
        }
    }
}
