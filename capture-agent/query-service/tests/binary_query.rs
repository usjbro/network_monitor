mod common;

use common::TempDir;
use netmon_query::root::{effective_uid, set_umask_077};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn root(dir: &TempDir, config: Option<String>) {
    let query = dir.path().join("query");
    std::fs::create_dir(&query).unwrap();
    std::fs::set_permissions(&query, std::fs::Permissions::from_mode(0o700)).unwrap();
    let feed = dir.path().join("feed");
    std::fs::create_dir(&feed).unwrap();
    std::fs::write(feed.join("agent-feed-token"), format!("{TOKEN}\n")).unwrap();
    if let Some(config) = config {
        std::fs::write(query.join("config.json"), config).unwrap();
    }
}

struct Running {
    child: Child,
    stderr: Arc<Mutex<String>>,
}

impl Running {
    fn start(dir: &TempDir) -> Running {
        let mut child = Command::new(env!("CARGO_BIN_EXE_netmon-query"))
            .env("NETMON_QUERY_ROOT", dir.path())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = Arc::new(Mutex::new(String::new()));
        let sink = stderr.clone();
        let pipe = child.stderr.take().unwrap();
        std::thread::spawn(move || {
            for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                let mut s = sink.lock().unwrap();
                s.push_str(&line);
                s.push('\n');
            }
        });
        Running { child, stderr }
    }

    fn stderr(&self) -> String {
        self.stderr.lock().unwrap().clone()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn wait_for(what: &str, mut ok: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !ok() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn ask(socket: &std::path::Path, line: &str) -> serde_json::Value {
    // The socket file appears at bind(), a moment before listen(): a connect
    // in between is refused, so retry that briefly.
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut stream = loop {
        match UnixStream::connect(socket) {
            Ok(stream) => break stream,
            Err(e)
                if e.kind() == std::io::ErrorKind::ConnectionRefused
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("connect {}: {e}", socket.display()),
        }
    };
    stream.write_all(line.as_bytes()).unwrap();
    stream.write_all(b"\n").unwrap();
    // Our side stays open until the answer: EOF would cancel the query.
    let mut answer = String::new();
    BufReader::new(stream).read_line(&mut answer).unwrap();
    serde_json::from_str(&answer).unwrap()
}

const COVERAGE: &str = r#"{"requestId":"r1","caller":"session","query":{"kind":"coverage","range":{"fromMs":0,"toMs":60000}}}"#;

#[test]
fn binary_serves_queries_when_relay_uid_is_set() {
    set_umask_077();
    let dir = TempDir::short("bin");
    root(&dir, Some(format!(r#"{{"relayUid":{}}}"#, effective_uid())));
    let running = Running::start(&dir);
    let socket = dir.path().join("run").join("query.sock");
    wait_for("the socket", || socket.exists());
    let mode = std::fs::symlink_metadata(&socket)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o660);
    let answer = ask(&socket, COVERAGE);
    assert_eq!(answer["status"], "complete", "{answer}");
    wait_for("the log line", || {
        running
            .stderr()
            .contains("query r1 caller=session kind=coverage status=complete")
    });
    assert!(!running.stderr().contains(TOKEN));
}

#[test]
fn binary_without_relay_uid_serves_no_socket() {
    set_umask_077();
    let dir = TempDir::short("bin");
    root(&dir, None);
    let running = Running::start(&dir);
    wait_for("the notice", || {
        running.stderr().contains("relayUid not configured")
    });
    assert!(!dir.path().join("run").exists());
}

#[test]
fn binary_answers_unavailable_on_newer_schema() {
    set_umask_077();
    let dir = TempDir::short("bin");
    root(&dir, Some(format!(r#"{{"relayUid":{}}}"#, effective_uid())));
    let db = dir.path().join("query").join("summaries.db");
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             INSERT INTO meta VALUES ('schemaVersion', '2');",
        )
        .unwrap();
    }
    let bytes = std::fs::read(&db).unwrap();
    let _running = Running::start(&dir);
    let socket = dir.path().join("run").join("query.sock");
    wait_for("the socket", || socket.exists());
    let answer = ask(&socket, COVERAGE);
    assert_eq!(answer["status"], "unavailable");
    assert!(
        answer["reason"].as_str().unwrap().contains("v2"),
        "{answer}"
    );
    assert_eq!(std::fs::read(&db).unwrap(), bytes);
}
