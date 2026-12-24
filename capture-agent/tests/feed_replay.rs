//! KAN-447: the read-only feed credential through the real binary.
#[path = "fixtures/agent_auth.rs"]
mod agent_auth;
#[path = "fixtures/replay_agent.rs"]
mod replay_agent;
use replay_agent::{classic_pcap, run_until_replayed, write_temp, Agent, AGENT_LOCK};
use serde_json::Value;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const ALLOWLIST: [&str; 12] = [
    "tick_begin",
    "tick_end",
    "agent_status",
    "capture_stats",
    "delivery_status",
    "interface_changed",
    "endpoint_rollup",
    "conversation_rollup",
    "protocol_hierarchy_update",
    "service_time_update",
    "finding",
    "capture_config",
];
const MAX_AGENT_LINE_BYTES: u64 = 4 * 1024 * 1024;

/// A query root with `feed/` at `feed_mode`, in the test's own group.
struct FeedRoot(PathBuf);
impl FeedRoot {
    fn new(feed_mode: u32) -> Self {
        let root = std::env::temp_dir().join(format!(
            "feed-root-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        let feed = root.join("feed");
        std::fs::create_dir(&feed).unwrap();
        std::os::unix::fs::chown(&feed, None, Some(egid())).unwrap();
        std::fs::set_permissions(&feed, std::fs::Permissions::from_mode(feed_mode)).unwrap();
        Self(root)
    }
    fn token(&self) -> PathBuf {
        self.0.join("feed").join("agent-feed-token")
    }
}
impl Drop for FeedRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn egid() -> u32 {
    // SAFETY: getegid has no preconditions.
    unsafe { libc::getegid() }
}
fn own_group_name() -> String {
    // SAFETY: getgrgid returns static storage, read at once.
    unsafe {
        let entry = libc::getgrgid(egid());
        assert!(!entry.is_null());
        std::ffi::CStr::from_ptr((*entry).gr_name)
            .to_string_lossy()
            .into_owned()
    }
}

fn replay_file() -> replay_agent::TempFile {
    let frames: Vec<_> = (0..20u64)
        .map(|i| {
            let mut frame = Vec::new();
            etherparse::PacketBuilder::ethernet2([0, 1, 2, 3, 4, 5], [6, 7, 8, 9, 10, 11])
                .ipv4([192, 0, 2, 1], [203, 0, 113, 5], 64)
                .udp(40000, 4000)
                .write(&mut frame, &[0u8; 32])
                .unwrap();
            (100_000_000 + i * 10_000, frame)
        })
        .collect();
    write_temp("feed-replay", "udp", &classic_pcap(&frames))
}

fn agent(token: &Path, replay: &Path, root: Option<&FeedRoot>) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_capture-agent"));
    for name in [
        "AGENT_FEED_CREDENTIAL",
        "CAPTURE_INTERFACE",
        "FOLLOW_STREAM",
        "FRONT_DOOR_PORT",
        "NETMON_QUERY_GROUP",
        "NETMON_QUERY_ROOT",
        "RELAY_PORT",
        "REPLAY_WAIT_FOR_IO_SERIES",
    ] {
        command.env_remove(name);
    }
    command
        .env("AGENT_TOKEN_FILE", token)
        .env("REPLAY_FILE", replay)
        .env("REPLAY_SPEED", "fast")
        .env("REPLAY_LOCAL_ADDRS", "192.0.2.1");
    if let Some(root) = root {
        command
            .env("AGENT_FEED_CREDENTIAL", "1")
            .env("NETMON_QUERY_ROOT", &root.0)
            .env("NETMON_QUERY_GROUP", own_group_name());
    }
    command
}

/// Connects and authenticates with `token_path`'s token; returns the reader
/// and the ack line (empty if the agent closed instead).
fn connect(token_path: &Path) -> (BufReader<TcpStream>, String) {
    let token = agent_auth::read_token(token_path);
    let mut stream = TcpStream::connect("127.0.0.1:9990").expect("agent listening");
    stream
        .write_all(
            format!(
                "{{\"type\":\"authenticate\",\"token\":\"{}\"}}\n",
                token.trim()
            )
            .as_bytes(),
        )
        .unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut reader = BufReader::new(stream);
    let mut ack = String::new();
    let _ = reader.by_ref().take(128).read_line(&mut ack);
    (reader, ack)
}

/// KAN-448: opens the feed with `token_path`'s token through the handshake
/// (hello, the agent's challenge and proof, our proof); returns the reader
/// and the ack line (empty if the agent closed instead). Panics if the
/// agent's proof is wrong.
fn connect_feed(token_path: &Path) -> (BufReader<TcpStream>, String) {
    use ring::{hmac, rand::SecureRandom};
    let token = agent_auth::read_token(token_path);
    let key = hmac::Key::new(hmac::HMAC_SHA256, &hex::decode(token.trim()).unwrap());
    let mut client = [0u8; 32];
    ring::rand::SystemRandom::new().fill(&mut client).unwrap();
    let mut stream = TcpStream::connect("127.0.0.1:9990").expect("agent listening");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream
        .write_all(
            format!(
                "{{\"type\":\"feed_hello\",\"nonce\":\"{}\"}}\n",
                hex::encode(client)
            )
            .as_bytes(),
        )
        .unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let _ = reader.by_ref().take(256).read_line(&mut line);
    let challenge: Value = serde_json::from_str(&line).expect("feed challenge");
    let agent = hex::decode(challenge["nonce"].as_str().unwrap()).unwrap();
    let sign = |label: &[u8]| hex::encode(hmac::sign(&key, &[label, &client, &agent].concat()));
    assert_eq!(
        challenge["proof"].as_str().unwrap(),
        sign(b"network-monitor-feed-agent-v1"),
        "the agent proved the feed token"
    );
    reader
        .get_mut()
        .write_all(
            format!(
                "{{\"type\":\"feed_proof\",\"proof\":\"{}\"}}\n",
                sign(b"network-monitor-feed-client-v1")
            )
            .as_bytes(),
        )
        .unwrap();
    let mut ack = String::new();
    let _ = reader.by_ref().take(128).read_line(&mut ack);
    (reader, ack)
}

/// Lines read for `window`, each capped at 4 MiB.
fn read_types(reader: &mut BufReader<TcpStream>, window: Duration) -> Vec<Value> {
    reader
        .get_mut()
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let deadline = Instant::now() + window;
    let mut out = Vec::new();
    let mut line = Vec::new();
    while Instant::now() < deadline {
        let room = (MAX_AGENT_LINE_BYTES + 1).saturating_sub(line.len() as u64);
        match reader.by_ref().take(room).read_until(b'\n', &mut line) {
            Ok(0) => break,
            Ok(_) if line.ends_with(b"\n") => {
                // Every agent line, rewritten or not, is tag-first.
                assert!(line.starts_with(b"{\"type\":\""), "not tag-first");
                out.push(serde_json::from_slice(&line).expect("whole JSON line"));
                line.clear();
            }
            Ok(_) => assert!(
                (line.len() as u64) <= MAX_AGENT_LINE_BYTES,
                "line over 4 MiB"
            ),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(e) => panic!("read failed: {e}"),
        }
    }
    out
}

fn reaches_eof(reader: &mut BufReader<TcpStream>, within: Duration) -> bool {
    reader.get_mut().set_read_timeout(Some(within)).unwrap();
    let mut sink = Vec::new();
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        match reader.read_to_end(&mut sink) {
            Ok(_) => return true,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(_) => return true,
        }
    }
    false
}

fn lock() -> std::sync::MutexGuard<'static, ()> {
    AGENT_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[test]
fn feed_flag_off_publishes_nothing() {
    let _serial = lock();
    let auth = agent_auth::AuthFixture::new();
    let root = FeedRoot::new(0o2750);
    let replay = replay_file();
    let mut command = agent(&auth.token_path(), &replay.0, None);
    command.env("NETMON_QUERY_ROOT", &root.0);
    let _agent = run_until_replayed(&mut command, Duration::from_secs(20));
    let (_reader, ack) = connect(&auth.token_path());
    assert_eq!(ack, "{\"type\":\"authenticated\"}\n");
    assert!(!root.token().exists());
}

#[test]
fn feed_receives_only_allowlist_through_real_binary() {
    let _serial = lock();
    let auth = agent_auth::AuthFixture::new();
    let root = FeedRoot::new(0o2750);
    let replay = replay_file();
    let _agent = run_until_replayed(
        &mut agent(&auth.token_path(), &replay.0, Some(&root)),
        Duration::from_secs(20),
    );
    let (mut reader, ack) = connect_feed(&root.token());
    let ack: Value = serde_json::from_str(&ack).expect("feed ack");
    assert_eq!(ack["type"], "authenticated");
    assert_eq!(ack["role"], "feed");
    assert_eq!(ack.as_object().unwrap().len(), 3);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let start = ack["agentStartMs"].as_u64().expect("agentStartMs");
    assert!(start <= now && now - start < 60_000, "{start} vs {now}");
    let events = read_types(&mut reader, Duration::from_secs(3));
    let kinds: Vec<&str> = events.iter().map(|e| e["type"].as_str().unwrap()).collect();
    for kind in &kinds {
        assert!(ALLOWLIST.contains(kind), "{kind} reached the feed");
    }
    for needed in ["tick_begin", "endpoint_rollup", "capture_stats"] {
        assert!(kinds.contains(&needed), "no {needed} in {kinds:?}");
    }
}

#[test]
fn feed_control_line_closes_and_changes_nothing() {
    let _serial = lock();
    let auth = agent_auth::AuthFixture::new();
    let root = FeedRoot::new(0o2750);
    let replay = replay_file();
    let _agent = run_until_replayed(
        &mut agent(&auth.token_path(), &replay.0, Some(&root)),
        Duration::from_secs(20),
    );
    let (mut control, ack) = connect(&auth.token_path());
    assert_eq!(ack, "{\"type\":\"authenticated\"}\n");
    let (mut feed, _) = connect_feed(&root.token());
    feed.get_mut().write_all(b"{\"type\":\"pause\"}\n").unwrap();
    assert!(reaches_eof(&mut feed, Duration::from_secs(2)));
    let events = read_types(&mut control, Duration::from_secs(3));
    let status = events
        .iter()
        .rev()
        .find(|e| e["type"] == "agent_status")
        .expect("an agent_status");
    assert_eq!(status["status"]["capturing"], true);
}

#[test]
fn the_feed_token_is_refused_as_a_plain_authenticate_line() {
    // KAN-448: the feed token never crosses the socket, so the agent closes
    // a plain authenticate that carries it, with no acknowledgement.
    let _serial = lock();
    let auth = agent_auth::AuthFixture::new();
    let root = FeedRoot::new(0o2750);
    let replay = replay_file();
    let _agent = run_until_replayed(
        &mut agent(&auth.token_path(), &replay.0, Some(&root)),
        Duration::from_secs(20),
    );
    let (mut reader, ack) = connect(&root.token());
    assert_eq!(ack, "");
    assert!(reaches_eof(&mut reader, Duration::from_secs(2)));
}

#[test]
fn second_feed_connection_refused() {
    let _serial = lock();
    let auth = agent_auth::AuthFixture::new();
    let root = FeedRoot::new(0o2750);
    let replay = replay_file();
    let _agent = run_until_replayed(
        &mut agent(&auth.token_path(), &replay.0, Some(&root)),
        Duration::from_secs(20),
    );
    let (_first, ack) = connect_feed(&root.token());
    assert!(ack.contains("\"role\":\"feed\""));
    let (mut second, ack) = connect_feed(&root.token());
    assert_eq!(ack, "");
    assert!(reaches_eof(&mut second, Duration::from_secs(2)));
}

#[test]
fn bad_feed_dir_logs_and_continues() {
    let _serial = lock();
    let auth = agent_auth::AuthFixture::new();
    let root = FeedRoot::new(0o750);
    let replay = replay_file();
    let mut child = Agent(
        agent(&auth.token_path(), &replay.0, Some(&root))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let (_control, ack) = connect(&auth.token_path());
    assert_eq!(ack, "{\"type\":\"authenticated\"}\n");
    assert!(!root.token().exists());
    let _ = child.0.kill();
    let _ = child.0.wait();
    let mut stderr = String::new();
    child
        .0
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert!(
        stderr.contains("feed credential unavailable at"),
        "{stderr}"
    );
    let hex_run = stderr
        .as_bytes()
        .windows(64)
        .any(|w| w.iter().all(|b| b.is_ascii_hexdigit()));
    assert!(!hex_run, "a token-like string in stderr");
}
