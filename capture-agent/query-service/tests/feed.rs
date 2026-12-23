mod common;

use common::TempDir;
use netmon_query::feed::{
    authenticate, read_line, read_token, run, Backoff, Connection, FeedError, GapReason,
    MAX_LINE_BYTES,
};
use netmon_query::wire::FeedEvent;
use std::collections::VecDeque;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};
use zeroize::Zeroizing;

const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn feed_ack(start: u64) -> String {
    format!("{{\"type\":\"authenticated\",\"role\":\"feed\",\"agentStartMs\":{start}}}\n")
}

/// The agent's side of one connection: checks the auth line, then sends
/// `lines` and closes.
fn fake_agent(lines: Vec<String>) -> DuplexStream {
    fake_agent_for(TOKEN, lines)
}

fn fake_agent_for(token: &'static str, lines: Vec<String>) -> DuplexStream {
    let (ours, theirs) = tokio::io::duplex(1 << 20);
    tokio::spawn(async move {
        let mut theirs = BufReader::new(theirs);
        let mut auth = String::new();
        theirs.read_line(&mut auth).await.unwrap();
        assert_eq!(
            auth,
            format!("{{\"type\":\"authenticate\",\"token\":\"{token}\"}}\n")
        );
        for line in lines {
            theirs.get_mut().write_all(line.as_bytes()).await.unwrap();
        }
    });
    ours
}

#[tokio::test]
async fn authenticate_sends_token_and_reads_agent_start() {
    let mut stream = BufReader::new(fake_agent(vec![feed_ack(42)]));
    assert_eq!(authenticate(&mut stream, TOKEN).await.unwrap(), 42);
}

#[tokio::test]
async fn control_ack_is_refused() {
    let mut stream = BufReader::new(fake_agent(vec!["{\"type\":\"authenticated\"}\n".into()]));
    assert!(matches!(
        authenticate(&mut stream, TOKEN).await,
        Err(FeedError::NotFeedRole)
    ));
}

#[tokio::test]
async fn line_at_limit_is_read_and_one_over_is_refused() {
    let mut exact = vec![b'x'; MAX_LINE_BYTES - 1];
    exact.push(b'\n');
    let mut reader = BufReader::with_capacity(64 * 1024, &exact[..]);
    let mut buf = Vec::new();
    assert!(read_line(&mut reader, &mut buf).await.unwrap());
    assert_eq!(buf.len(), MAX_LINE_BYTES - 1);

    let mut over = vec![b'x'; MAX_LINE_BYTES];
    over.push(b'\n');
    let total = over.len();
    let mut slice = &over[..];
    let mut reader = BufReader::with_capacity(64 * 1024, &mut slice);
    let mut buf = Vec::new();
    assert!(matches!(
        read_line(&mut reader, &mut buf).await,
        Err(FeedError::LineTooLong)
    ));
    drop(reader);
    let consumed = total - slice.len();
    assert!(consumed <= MAX_LINE_BYTES + 64 * 1024, "{consumed}");
    assert!(buf.len() <= MAX_LINE_BYTES);
}

#[tokio::test]
async fn eof_mid_line_is_truncated() {
    let mut reader = BufReader::new(&b"{\"type\":\"tick_end\""[..]);
    let mut buf = Vec::new();
    assert!(matches!(
        read_line(&mut reader, &mut buf).await,
        Err(FeedError::Truncated)
    ));
    let mut empty = BufReader::new(&b""[..]);
    assert!(!read_line(&mut empty, &mut buf).await.unwrap());
}

#[test]
fn token_file_must_be_hex() {
    let dir = TempDir::new("token");
    let path = dir.path().join("agent-feed-token");
    std::fs::write(&path, "secret!").unwrap();
    let err = read_token(&path).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert!(!err.to_string().contains("secret"));
    std::fs::write(&path, format!("{TOKEN}\n")).unwrap();
    assert_eq!(read_token(&path).unwrap().as_str(), TOKEN);
}

#[test]
fn backoff_doubles_to_thirty_and_resets() {
    let mut backoff = Backoff::new();
    let delays: Vec<u64> = (0..7).map(|_| backoff.next_delay().as_secs()).collect();
    assert_eq!(delays, [1, 2, 4, 8, 16, 30, 30]);
    backoff.reset();
    assert_eq!(backoff.next_delay(), Duration::from_secs(1));
}

/// Runs `run` against connections handed out in turn, collecting what it
/// emits until `stop_after` items.
async fn collect(connections: Vec<Vec<String>>, stop_after: usize) -> Vec<Connection> {
    let mut queue: VecDeque<Vec<String>> = connections.into();
    let mut seen = Vec::new();
    run(
        move || {
            let next = queue.pop_front();
            async move {
                match next {
                    Some(lines) => Ok(fake_agent(lines)),
                    None => Err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused)),
                }
            }
        },
        || Ok(Zeroizing::new(TOKEN.to_string())),
        |item| {
            seen.push(item);
            seen.len() < stop_after
        },
    )
    .await;
    seen
}

const TICK_BEGIN: &str =
    "{\"type\":\"tick_begin\",\"tick\":1,\"interfaceEpoch\":0,\"agentTimeMs\":60000}\n";

#[tokio::test(start_paused = true)]
async fn disconnect_is_reported_and_reconnects() {
    let seen = collect(
        vec![vec![feed_ack(42), TICK_BEGIN.into()], vec![feed_ack(43)]],
        4,
    )
    .await;
    assert!(matches!(
        seen[0],
        Connection::Connected { agent_start_ms: 42 }
    ));
    assert!(matches!(
        &seen[1],
        Connection::Event(FeedEvent::TickBegin { tick: 1, .. }, n) if *n == TICK_BEGIN.len()
    ));
    assert!(matches!(
        seen[2],
        Connection::Disconnected {
            reason: GapReason::Disconnected
        }
    ));
    assert!(matches!(
        seen[3],
        Connection::Connected { agent_start_ms: 43 }
    ));
}

#[tokio::test(start_paused = true)]
async fn oversized_line_disconnects_with_reason() {
    let mut big = "x".repeat(MAX_LINE_BYTES);
    big.push('\n');
    let seen = collect(vec![vec![feed_ack(1), big]], 2).await;
    assert!(matches!(
        seen[1],
        Connection::Disconnected {
            reason: GapReason::LineTooLong
        }
    ));
}

#[tokio::test(start_paused = true)]
async fn malformed_line_disconnects_with_reason() {
    let seen = collect(vec![vec![feed_ack(1), "{\"type\":\"packet\"}\n".into()]], 2).await;
    assert!(matches!(
        seen[1],
        Connection::Disconnected {
            reason: GapReason::Malformed
        }
    ));
}

const TOKEN2: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

#[tokio::test(start_paused = true)]
async fn token_is_reread_for_each_connection() {
    // The agent restarts with a new token: the second connection must send
    // the token the file holds then, not the first one.
    let mut tokens = VecDeque::from([TOKEN, TOKEN2]);
    let mut agents = VecDeque::from([
        fake_agent_for(TOKEN, vec![feed_ack(1)]),
        fake_agent_for(TOKEN2, vec![feed_ack(2)]),
    ]);
    let mut seen = Vec::new();
    run(
        move || {
            let next = agents.pop_front();
            async move {
                next.ok_or_else(|| std::io::Error::from(std::io::ErrorKind::ConnectionRefused))
            }
        },
        move || {
            tokens
                .pop_front()
                .map(|t| Zeroizing::new(t.to_string()))
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
        },
        |item| {
            seen.push(item);
            seen.len() < 3
        },
    )
    .await;
    assert!(matches!(
        seen[0],
        Connection::Connected { agent_start_ms: 1 }
    ));
    assert!(matches!(
        seen[2],
        Connection::Connected { agent_start_ms: 2 }
    ));
}

#[tokio::test(start_paused = true)]
async fn no_token_means_no_connection_and_one_report() {
    let mut seen = Vec::new();
    let dialed = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let counter = dialed.clone();
    run(
        move || {
            counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            async {
                Err::<DuplexStream, _>(std::io::Error::from(std::io::ErrorKind::ConnectionRefused))
            }
        },
        || Err(std::io::Error::from(std::io::ErrorKind::NotFound)),
        |item| {
            seen.push(item);
            false
        },
    )
    .await;
    assert_eq!(dialed.load(std::sync::atomic::Ordering::Relaxed), 0);
    assert!(matches!(
        seen[0],
        Connection::Unavailable {
            reason: "no feed token"
        }
    ));
}

#[tokio::test(start_paused = true)]
async fn oversized_hierarchy_drops_the_tick_not_the_connection() {
    let mut node = r#"{"name":"x","bytes":1,"packets":1,"children":[]}"#.to_string();
    for _ in 0..40 {
        node = format!(r#"{{"name":"x","bytes":1,"packets":1,"children":[{node}]}}"#);
    }
    let hierarchy = format!("{{\"type\":\"protocol_hierarchy_update\",\"hierarchy\":{node}}}\n");
    let end = "{\"type\":\"tick_end\",\"tick\":1}\n".to_string();
    let seen = collect(
        vec![vec![feed_ack(1), TICK_BEGIN.into(), hierarchy.clone(), end]],
        4,
    )
    .await;
    assert!(
        matches!(&seen[2], Connection::Skipped(n) if *n == hierarchy.len()),
        "{:?}",
        seen[2]
    );
    assert!(matches!(
        &seen[3],
        Connection::Event(FeedEvent::TickEnd { tick: 1 }, _)
    ));
}
