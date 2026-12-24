mod common;

use common::TempDir;
use netmon_query::query::handler::{Backend, QueryHandler};
use netmon_query::query::limits::Limits;
use netmon_query::query::request::MAX_REQUEST_BYTES;
use netmon_query::query::server::{
    accept_loop, accept_loop_with, bind, Cancel, Handler, Stats, Timeouts,
};
use netmon_query::root::effective_uid;
use std::os::unix::fs::{symlink, FileTypeExt, PermissionsExt};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

struct Echo;

impl Handler for Echo {
    fn handle(&self, line: &[u8], _: &Cancel, _: std::time::Instant) -> Vec<u8> {
        let mut out = b"echo:".to_vec();
        out.extend_from_slice(line);
        out.push(b'\n');
        out
    }
}

fn serve(dir: &TempDir, expected_uid: u32) -> (std::path::PathBuf, Arc<Stats>) {
    let path = dir.path().join("query.sock");
    let listener = bind(&path).unwrap();
    let stats = Arc::new(Stats::default());
    tokio::spawn(accept_loop(
        listener,
        expected_uid,
        Arc::new(Echo),
        stats.clone(),
    ));
    (path, stats)
}

/// One answer line, read without closing our side (EOF means "cancel").
async fn read_answer(stream: &mut UnixStream) -> Vec<u8> {
    let mut out = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut byte))
            .await
            .expect("answered in time")
            .unwrap();
        if n == 0 {
            return out;
        }
        out.push(byte[0]);
        if byte[0] == b'\n' {
            return out;
        }
    }
}

/// Everything until the server closes. Linux resets a connection closed
/// with unread input (ECONNRESET); macOS gives EOF. Both mean "closed".
async fn read_all(stream: &mut UnixStream) -> Vec<u8> {
    let mut out = Vec::new();
    match tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut out))
        .await
        .expect("closed in time")
    {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        Err(e) => panic!("read failed: {e}"),
    }
    out
}

#[tokio::test]
async fn socket_is_0660() {
    let dir = TempDir::short("srv");
    let path = dir.path().join("query.sock");
    let _listener = bind(&path).unwrap();
    let meta = std::fs::symlink_metadata(&path).unwrap();
    assert!(meta.file_type().is_socket());
    assert_eq!(meta.permissions().mode() & 0o777, 0o660);
}

#[tokio::test]
async fn wrong_uid_peer_is_closed_without_a_response_and_counted() {
    let dir = TempDir::short("srv");
    let (path, stats) = serve(&dir, effective_uid().wrapping_add(1));
    let mut client = UnixStream::connect(&path).await.unwrap();
    let _ = client.write_all(b"{}\n").await;
    assert!(read_all(&mut client).await.is_empty());
    assert_eq!(stats.refused_peers.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn right_uid_peer_gets_the_handler_answer() {
    let dir = TempDir::short("srv");
    let (path, stats) = serve(&dir, effective_uid());
    let mut client = UnixStream::connect(&path).await.unwrap();
    client.write_all(b"ping\n").await.unwrap();
    assert_eq!(read_answer(&mut client).await, b"echo:ping\n");
    assert_eq!(stats.refused_peers.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn stale_socket_is_replaced_and_other_files_are_refused() {
    let dir = TempDir::short("srv");
    let path = dir.path().join("query.sock");
    drop(bind(&path).unwrap());
    assert!(path.exists(), "a dropped listener leaves its file");
    let _again = bind(&path).unwrap();

    let file = dir.path().join("file.sock");
    std::fs::write(&file, b"keep").unwrap();
    let err = bind(&file).expect_err("refused");
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read(&file).unwrap(), b"keep");

    let link = dir.path().join("link.sock");
    symlink(&path, &link).unwrap();
    assert_eq!(
        bind(&link).expect_err("refused").kind(),
        std::io::ErrorKind::AlreadyExists
    );
    assert!(std::fs::symlink_metadata(&link)
        .unwrap()
        .file_type()
        .is_symlink());
}

/// Blocks every request until released; counts running handlers and
/// cancellations.
#[derive(Default)]
struct Gate {
    open: Mutex<bool>,
    wake: Condvar,
    running: AtomicUsize,
    cancelled: AtomicUsize,
    answer_bytes: usize,
}

impl Handler for Gate {
    fn handle(&self, line: &[u8], cancel: &Cancel, _: std::time::Instant) -> Vec<u8> {
        self.running.fetch_add(1, Ordering::SeqCst);
        let mut open = self.open.lock().unwrap();
        while !*open && !cancel.is_cancelled() {
            open = self
                .wake
                .wait_timeout(open, Duration::from_millis(20))
                .unwrap()
                .0;
        }
        drop(open);
        if cancel.is_cancelled() {
            self.cancelled.fetch_add(1, Ordering::SeqCst);
        }
        self.running.fetch_sub(1, Ordering::SeqCst);
        if self.answer_bytes > 0 {
            let mut big = vec![b'x'; self.answer_bytes];
            big.push(b'\n');
            return big;
        }
        let mut out = line.to_vec();
        out.push(b'\n');
        out
    }
}

impl Gate {
    fn release(&self) {
        *self.open.lock().unwrap() = true;
        self.wake.notify_all();
    }
}

async fn wait_for(what: &str, mut ok: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !ok() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn serve_gate(
    dir: &TempDir,
    gate: Arc<Gate>,
    timeouts: Timeouts,
) -> (std::path::PathBuf, Arc<Stats>) {
    serve_gate_with(dir, gate, timeouts, Limits::default())
}

fn serve_gate_with(
    dir: &TempDir,
    gate: Arc<Gate>,
    timeouts: Timeouts,
    limits: Limits,
) -> (std::path::PathBuf, Arc<Stats>) {
    let path = dir.path().join("query.sock");
    let listener = bind(&path).unwrap();
    let stats = Arc::new(Stats::default());
    tokio::spawn(accept_loop_with(
        listener,
        effective_uid(),
        gate,
        stats.clone(),
        limits,
        timeouts,
    ));
    (path, stats)
}

async fn send(path: &std::path::Path, line: &str) -> UnixStream {
    let mut client = UnixStream::connect(path).await.unwrap();
    client.write_all(line.as_bytes()).await.unwrap();
    client.write_all(b"\n").await.unwrap();
    client
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn four_run_thirty_two_wait_the_next_is_busy() {
    let dir = TempDir::short("adm");
    let gate = Arc::new(Gate::default());
    let (path, stats) = serve_gate(&dir, gate.clone(), Timeouts::default());
    let mut clients = Vec::new();
    for i in 0..36 {
        clients.push(send(&path, &format!(r#"{{"requestId":"q{i}"}}"#)).await);
    }
    wait_for("4 running, 32 waiting", || {
        gate.running.load(Ordering::SeqCst) == 4 && stats.waiting.load(Ordering::SeqCst) == 32
    })
    .await;
    let mut extra = send(&path, r#"{"requestId":"q36","caller":"session"}"#).await;
    let busy: serde_json::Value = serde_json::from_slice(&read_answer(&mut extra).await).unwrap();
    assert_eq!(
        busy,
        serde_json::json!({"requestId": "q36", "status": "busy"})
    );
    gate.release();
    for (i, mut client) in clients.into_iter().enumerate() {
        let answer = read_answer(&mut client).await;
        assert_eq!(answer, format!("{{\"requestId\":\"q{i}\"}}\n").into_bytes());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_disconnect_cancels_its_query() {
    let dir = TempDir::short("adm");
    let gate = Arc::new(Gate::default());
    let (path, _) = serve_gate(&dir, gate.clone(), Timeouts::default());
    let client = send(&path, "{}").await;
    wait_for("running", || gate.running.load(Ordering::SeqCst) == 1).await;
    drop(client);
    wait_for("cancelled", || gate.cancelled.load(Ordering::SeqCst) == 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unterminated_line_over_64k_is_refused_early() {
    let dir = TempDir::short("adm");
    let gate = Arc::new(Gate::default());
    gate.release();
    let (path, _) = serve_gate(&dir, gate.clone(), Timeouts::default());
    let mut client = UnixStream::connect(&path).await.unwrap();
    client
        .write_all(&vec![b'a'; MAX_REQUEST_BYTES + 1])
        .await
        .unwrap();
    // Our side stays open: the refusal can't wait for EOF.
    let answer = read_answer(&mut client).await;
    let value: serde_json::Value = serde_json::from_slice(&answer).unwrap();
    assert_eq!(value["status"], "invalid");
    assert_eq!(gate.running.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_never_reads_is_closed_after_the_write_timeout() {
    let dir = TempDir::short("adm");
    let gate = Arc::new(Gate {
        answer_bytes: 32 * 1024 * 1024,
        ..Gate::default()
    });
    gate.release();
    let timeouts = Timeouts {
        write: Duration::from_millis(300),
        ..Timeouts::default()
    };
    let (path, stats) = serve_gate(&dir, gate, timeouts);
    let _client = send(&path, "{}").await;
    wait_for("write timeout", || {
        stats.write_timeouts.load(Ordering::SeqCst) == 1
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_idle_connection_is_closed() {
    let dir = TempDir::short("adm");
    let gate = Arc::new(Gate::default());
    let timeouts = Timeouts {
        idle: Duration::from_millis(200),
        ..Timeouts::default()
    };
    let (path, _) = serve_gate(&dir, gate, timeouts);
    let mut client = UnixStream::connect(&path).await.unwrap();
    assert!(read_all(&mut client).await.is_empty());
}

fn handler(backend: Backend) -> QueryHandler {
    QueryHandler::new(backend, Limits::default())
}

const COVERAGE: &str = r#"{"requestId":"r1","caller":"session","query":{"kind":"coverage","range":{"fromMs":0,"toMs":60000}}}"#;

#[test]
fn disabled_caller_is_refused() {
    let h = handler(Backend::Unavailable("unused".into()));
    let line = COVERAGE.replace("session", "disabled");
    let answer: serde_json::Value = serde_json::from_slice(&h.handle(
        line.as_bytes(),
        &Cancel::default(),
        std::time::Instant::now(),
    ))
    .unwrap();
    assert_eq!(answer["status"], "unavailable");
    assert_eq!(answer["reason"], "sign-in required");
    assert_eq!(answer["requestId"], "r1");
}

#[test]
fn newer_schema_backend_answers_unavailable_with_reason() {
    let h = handler(Backend::Unavailable(
        "summaries.db is schema v2; this build knows v1".into(),
    ));
    let answer: serde_json::Value = serde_json::from_slice(&h.handle(
        COVERAGE.as_bytes(),
        &Cancel::default(),
        std::time::Instant::now(),
    ))
    .unwrap();
    assert_eq!(answer["status"], "unavailable");
    assert!(answer["reason"].as_str().unwrap().contains("schema v2"));
}

#[test]
fn invalid_request_is_answered_invalid() {
    let h = handler(Backend::Unavailable("unused".into()));
    let answer: serde_json::Value =
        serde_json::from_slice(&h.handle(b"{nope", &Cancel::default(), std::time::Instant::now()))
            .unwrap();
    assert_eq!(answer["status"], "invalid");
}

#[test]
fn ready_backend_runs_the_query() {
    use netmon_query::query::pool::Pool;
    use netmon_query::store::Store;
    let dir = TempDir::new("pool");
    let path = dir.path().join("summaries.db");
    drop(Store::open(&path).unwrap());
    let h = handler(Backend::Ready(Pool::open(&path, 2).unwrap()));
    let answer: serde_json::Value = serde_json::from_slice(&h.handle(
        COVERAGE.as_bytes(),
        &Cancel::default(),
        std::time::Instant::now(),
    ))
    .unwrap();
    assert_eq!(answer["status"], "complete", "{answer}");
    assert_eq!(answer["coverage"]["minutes"], 1);
}

#[test]
fn pool_connections_are_read_only() {
    use netmon_query::query::pool::Pool;
    use netmon_query::store::Store;
    let dir = TempDir::new("pool");
    let path = dir.path().join("summaries.db");
    drop(Store::open(&path).unwrap());
    let pool = Pool::open(&path, 1).unwrap();
    let conn = pool.get();
    assert!(conn.execute("DELETE FROM note", []).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_half_closed_client_counts_as_gone() {
    let dir = TempDir::short("adm");
    let gate = Arc::new(Gate::default());
    let (path, _) = serve_gate(&dir, gate.clone(), Timeouts::default());
    let mut client = send(&path, "{}").await;
    wait_for("running", || gate.running.load(Ordering::SeqCst) == 1).await;
    client.shutdown().await.unwrap();
    wait_for("cancelled", || gate.cancelled.load(Ordering::SeqCst) == 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_queued_request_is_busy_once_it_has_waited_the_query_deadline() {
    // Waiting longer than a query may run would outlast the relay's 6 s,
    // which then reports "not running"; busy is the honest answer.
    let dir = TempDir::short("qwait");
    let gate = Arc::new(Gate::default());
    let limits = Limits {
        deadline: Duration::from_millis(300),
        ..Limits::default()
    };
    let (path, stats) = serve_gate_with(&dir, gate.clone(), Timeouts::default(), limits);
    let mut held = Vec::new();
    for i in 0..4 {
        held.push(send(&path, &format!(r#"{{"requestId":"h{i}"}}"#)).await);
    }
    wait_for("4 running", || gate.running.load(Ordering::SeqCst) == 4).await;
    let started = tokio::time::Instant::now();
    let mut queued = send(&path, r#"{"requestId":"w1"}"#).await;
    let answer = tokio::time::timeout(Duration::from_secs(3), read_answer(&mut queued))
        .await
        .expect("the queued request was never answered");
    let answer: serde_json::Value = serde_json::from_slice(&answer).unwrap();
    assert_eq!(
        answer,
        serde_json::json!({"requestId": "w1", "status": "busy"})
    );
    assert!(started.elapsed() >= Duration::from_millis(250));
    assert_eq!(stats.waiting.load(Ordering::SeqCst), 0);
    gate.release();
    drop(held);
}

#[test]
fn the_deadline_counts_from_when_the_request_was_read() {
    use netmon_query::query::pool::Pool;
    use netmon_query::store::Store;
    let dir = TempDir::new("pool");
    let path = dir.path().join("summaries.db");
    drop(Store::open(&path).unwrap());
    let h = handler(Backend::Ready(Pool::open(&path, 2).unwrap()));
    // Read 6 s ago and queued since: the 5 s deadline has already passed.
    let received = std::time::Instant::now() - Duration::from_secs(6);
    let answer: serde_json::Value =
        serde_json::from_slice(&h.handle(COVERAGE.as_bytes(), &Cancel::default(), received))
            .unwrap();
    assert_eq!(
        (answer["status"].clone(), answer["limit"].clone()),
        (serde_json::json!("partial"), serde_json::json!("deadline")),
        "{answer}"
    );
}
