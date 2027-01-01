mod common;

use common::TempDir;
use netmon_query::feed::{
    authenticate, feed_proof, read_line, read_token, run, Backoff, Connection, FeedError,
    GapReason, AGENT_LABEL, CLIENT_LABEL, MAX_LINE_BYTES,
};
use netmon_query::wire::FeedEvent;
use ring::hmac;
use std::collections::VecDeque;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, DuplexStream};
use zeroize::Zeroizing;

const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn feed_ack(start: u64) -> String {
    format!("{{\"type\":\"authenticated\",\"role\":\"feed\",\"agentStartMs\":{start}}}\n")
}

fn sign(token: &str, label: &[u8], client: &[u8], agent: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, &hex32(token));
    hex(hmac::sign(&key, &[label, client, agent].concat()).as_ref())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex32(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// The agent's side of one connection, done properly (KAN-448): reads the
/// hello, proves `token`, checks the client's proof under `token`, then
/// sends `lines` and closes. Panics (failing the test) if the client ever
/// sends the token itself or a wrong proof.
fn fake_agent(lines: Vec<String>) -> DuplexStream {
    fake_agent_for(TOKEN, lines)
}

fn fake_agent_for(token: &'static str, lines: Vec<String>) -> DuplexStream {
    let (ours, theirs) = tokio::io::duplex(1 << 20);
    tokio::spawn(async move {
        let mut theirs = BufReader::new(theirs);
        let mut hello = String::new();
        theirs.read_line(&mut hello).await.unwrap();
        assert!(!hello.contains(token), "the token crossed the socket");
        let hello: serde_json::Value = serde_json::from_str(&hello).unwrap();
        assert_eq!(hello["type"], "feed_hello");
        assert_eq!(hello.as_object().unwrap().len(), 2);
        let client = hex32(hello["nonce"].as_str().unwrap());
        assert_eq!(client.len(), 32);
        let agent = [7u8; 32];
        let challenge = format!(
            "{{\"type\":\"feed_challenge\",\"nonce\":\"{}\",\"proof\":\"{}\"}}\n",
            hex(&agent),
            sign(token, AGENT_LABEL, &client, &agent)
        );
        theirs
            .get_mut()
            .write_all(challenge.as_bytes())
            .await
            .unwrap();
        let mut proof = String::new();
        theirs.read_line(&mut proof).await.unwrap();
        assert!(!proof.contains(token), "the token crossed the socket");
        assert_eq!(
            proof,
            format!(
                "{{\"type\":\"feed_proof\",\"proof\":\"{}\"}}\n",
                sign(token, CLIENT_LABEL, &client, &agent)
            )
        );
        for line in lines {
            theirs.get_mut().write_all(line.as_bytes()).await.unwrap();
        }
    });
    ours
}

/// KAN-448: something on the agent's port that doesn't hold the token. It
/// answers the hello with a made-up proof, then, should the client go on,
/// a feed ack and a tick it would like stored. Returns its stream and
/// everything the client sent it.
fn impostor() -> (DuplexStream, tokio::task::JoinHandle<String>) {
    let (ours, theirs) = tokio::io::duplex(1 << 20);
    let task = tokio::spawn(async move {
        let mut theirs = BufReader::new(theirs);
        let mut hello = String::new();
        theirs.read_line(&mut hello).await.unwrap();
        let lie = format!(
            "{{\"type\":\"feed_challenge\",\"nonce\":\"{}\",\"proof\":\"{}\"}}\n{}{}",
            hex(&[1u8; 32]),
            hex(&[2u8; 32]),
            feed_ack(99),
            TICK_BEGIN
        );
        let _ = theirs.get_mut().write_all(lie.as_bytes()).await;
        let mut rest = String::new();
        let _ = theirs.read_to_string(&mut rest).await;
        hello + &rest
    });
    (ours, task)
}

/// Computed independently (Python hmac/hashlib); the agent's tests pin the
/// same values: HMAC-SHA256(token bytes, label || client nonce || agent nonce).
#[test]
fn feed_proofs_match_the_fixed_vector() {
    let key: [u8; 32] = std::array::from_fn(|i| i as u8);
    let client: [u8; 32] = std::array::from_fn(|i| 32 + i as u8);
    let agent: [u8; 32] = std::array::from_fn(|i| 64 + i as u8);
    assert_eq!(
        hex(&feed_proof(&key, AGENT_LABEL, &client, &agent)),
        "b6bb4347cdf1055cd7c3dbfdeaa496d589ce95ab8340aa9111c9cbfe17eafae8"
    );
    assert_eq!(
        hex(&feed_proof(&key, CLIENT_LABEL, &client, &agent)),
        "068a13e58d3a9a7ee7cc764d101e48a6c41346b9efb2ee8d782c527ca281d9e1"
    );
}

#[tokio::test]
async fn authenticate_proves_the_token_and_reads_agent_start() {
    let mut stream = BufReader::new(fake_agent(vec![feed_ack(42)]));
    assert_eq!(authenticate(&mut stream, TOKEN).await.unwrap(), 42);
}

#[tokio::test]
async fn an_agent_that_cannot_prove_the_token_gets_no_proof_and_no_token() {
    let (stream, sent) = impostor();
    let mut stream = BufReader::new(stream);
    assert!(matches!(
        authenticate(&mut stream, TOKEN).await,
        Err(FeedError::AgentUnproven)
    ));
    drop(stream);
    let sent = sent.await.unwrap();
    assert!(!sent.contains(TOKEN));
    assert!(!sent.contains("feed_proof"), "{sent}");
    assert_eq!(sent.lines().count(), 1, "only the hello: {sent}");
}

#[tokio::test(start_paused = true)]
async fn an_impostor_on_the_agent_port_feeds_nothing_and_is_reported() {
    // KAN-448 acceptance: with something else on the port that holds no
    // credential, nothing reaches the ingest (no Connected, no event), and
    // the reason is reported once.
    let mut seen = Vec::new();
    let mut sent = Vec::new();
    let mut dials = 0;
    run(
        || {
            dials += 1;
            let (stream, task) = impostor();
            sent.push(task);
            async move { Ok(stream) }
        },
        || Ok(Zeroizing::new(TOKEN.to_string())),
        |item| {
            seen.push(item);
            // Stop at the first thing reported: it must be the refusal.
            false
        },
    )
    .await;
    assert_eq!(
        seen,
        vec![Connection::Unavailable {
            reason: "agent did not prove the feed token"
        }]
    );
    assert_eq!(dials, 1);
    for task in sent {
        let sent = task.await.unwrap();
        assert!(!sent.contains(TOKEN) && !sent.contains("feed_proof"));
    }
}

#[tokio::test]
async fn a_malformed_challenge_is_refused() {
    for reply in [
        "{\"type\":\"authenticated\"}\n".to_string(),
        format!(
            "{{\"type\":\"feed_challenge\",\"nonce\":\"{}\",\"proof\":\"{}\",\"x\":1}}\n",
            hex(&[1; 32]),
            hex(&[2; 32])
        ),
        format!(
            "{{\"type\":\"feed_challenge\",\"nonce\":\"{}\",\"proof\":\"{}\"}}\n",
            hex(&[1; 31]),
            hex(&[2; 32])
        ),
        format!(
            "{{\"type\":\"feed_challenge\",\"nonce\":\"{}\",\"proof\":\"{}\"}}\n",
            hex(&[0xab; 32]).to_uppercase(),
            hex(&[2; 32])
        ),
        // Closed with no answer at all, as an agent too old for the feed
        // handshake (or with no feed credential) does.
        String::new(),
    ] {
        let (ours, theirs) = tokio::io::duplex(4096);
        let task = tokio::spawn(async move {
            let mut theirs = BufReader::new(theirs);
            let mut hello = String::new();
            theirs.read_line(&mut hello).await.unwrap();
            theirs.get_mut().write_all(reply.as_bytes()).await.unwrap();
            // Then hang up.
        });
        let mut stream = BufReader::new(ours);
        assert!(matches!(
            authenticate(&mut stream, TOKEN).await,
            Err(FeedError::BadAck)
        ));
        task.await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn an_oversized_challenge_is_refused_at_256_bytes() {
    // Handshake lines are at most 256 bytes: a peer that sends more with no
    // newline is refused at once, without buffering up to the feed limit.
    let (ours, theirs) = tokio::io::duplex(1 << 16);
    let task = tokio::spawn(async move {
        let mut theirs = BufReader::new(theirs);
        let mut hello = String::new();
        theirs.read_line(&mut hello).await.unwrap();
        theirs.get_mut().write_all(&[b'x'; 300]).await.unwrap();
        theirs
    });
    let start = tokio::time::Instant::now();
    let mut stream = BufReader::new(ours);
    assert!(matches!(
        authenticate(&mut stream, TOKEN).await,
        Err(FeedError::BadAck)
    ));
    assert!(start.elapsed() < Duration::from_secs(1));
    drop(task.await.unwrap());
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
    // A type this build reads, with a body that doesn't parse, or a line
    // that isn't JSON at all. (An unknown type is skipped instead.)
    for line in ["{\"type\":\"tick_end\",\"tick\":\"x\"}\n", "not json\n"] {
        let seen = collect(vec![vec![feed_ack(1), line.into()]], 2).await;
        assert!(
            matches!(
                seen[1],
                Connection::Disconnected {
                    reason: GapReason::Malformed
                }
            ),
            "{line}"
        );
    }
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

#[tokio::test(start_paused = true)]
async fn an_event_type_this_build_does_not_know_is_skipped_not_fatal() {
    // KAN-327 review: an agent newer than this query service may add a feed
    // type; dropping the connection on it would gap history on every such
    // line. A known type that doesn't parse is still malformed.
    let future = "{\"type\":\"some_future_event\",\"x\":1}\n".to_string();
    let end = "{\"type\":\"tick_end\",\"tick\":1}\n".to_string();
    let seen = collect(
        vec![vec![feed_ack(1), TICK_BEGIN.into(), future.clone(), end]],
        4,
    )
    .await;
    assert!(
        matches!(&seen[2], Connection::Skipped(n) if *n == future.len()),
        "{:?}",
        seen[2]
    );
    assert!(matches!(
        &seen[3],
        Connection::Event(FeedEvent::TickEnd { tick: 1 }, _)
    ));
}
