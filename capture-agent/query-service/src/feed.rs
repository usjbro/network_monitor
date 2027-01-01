//! The feed client: prove the read-only feed token without sending it, read
//! bounded lines, and reconnect with backoff (KAN-447 stage 2, KAN-448).

use crate::wire::{parse_line, FeedEvent};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use std::future::Future;
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

/// The longest feed line accepted, newline included (spec, "Feed client").
pub const MAX_LINE_BYTES: usize = 4 * 1024 * 1024;
/// The agent's own authentication timeout is 5 s too.
pub const AUTH_TIMEOUT: Duration = Duration::from_secs(5);
/// The only address the feed client dials (Standing Rule 3).
pub const AGENT_ADDR: &str = "127.0.0.1:9990";

const TOKEN_HEX_LEN: usize = 64;
/// The longest handshake line accepted, newline included: the agent's own
/// limit (`AUTH_LINE_LIMIT`), far under the feed's.
pub const HANDSHAKE_LINE_BYTES: usize = 256;

/// KAN-448: the handshake's HMAC labels, the same bytes the agent uses
/// (`capture-agent/src/control_auth.rs`). One per direction, so neither
/// side's proof can be reflected back as the other's.
pub const AGENT_LABEL: &[u8] = b"network-monitor-feed-agent-v1";
pub const CLIENT_LABEL: &[u8] = b"network-monitor-feed-client-v1";

/// Why a stretch of history is missing. Stored as `gap.reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GapReason {
    Disconnected,
    LineTooLong,
    Malformed,
    IngestBehind,
    TickTooLarge,
    IncompleteTick,
    /// summaries.db refused writes for longer than the ingest keeps rows.
    WriteFailed,
}

impl GapReason {
    pub fn as_str(self) -> &'static str {
        match self {
            GapReason::Disconnected => "disconnected",
            GapReason::LineTooLong => "line_too_long",
            GapReason::Malformed => "malformed",
            GapReason::IngestBehind => "ingest_behind",
            GapReason::TickTooLarge => "tick_too_large",
            GapReason::IncompleteTick => "incomplete_tick",
            GapReason::WriteFailed => "write_failed",
        }
    }
}

#[derive(Debug)]
pub enum FeedError {
    Io(io::ErrorKind),
    Timeout,
    /// The ack wasn't a feed ack: the token in the feed file is the control
    /// token, or the agent is too old to know the feed role.
    NotFeedRole,
    BadAck,
    /// KAN-448: whatever answered on the agent's port couldn't prove it
    /// holds the feed token, so it isn't the agent. Nothing was sent to it
    /// beyond the hello, and nothing it sends is read.
    AgentUnproven,
    LineTooLong,
    Truncated,
    Malformed,
}

impl FeedError {
    fn gap_reason(&self) -> GapReason {
        match self {
            FeedError::LineTooLong => GapReason::LineTooLong,
            FeedError::Malformed => GapReason::Malformed,
            _ => GapReason::Disconnected,
        }
    }
}

impl From<io::Error> for FeedError {
    fn from(e: io::Error) -> FeedError {
        FeedError::Io(e.kind())
    }
}

/// What the feed client hands on: connection changes and parsed events,
/// each event with its line length (newline included).
#[derive(Debug, Clone, PartialEq)]
pub enum Connection {
    Connected {
        agent_start_ms: u64,
    },
    Event(FeedEvent, usize),
    /// A well-formed line over a client bound (a protocol hierarchy past
    /// its depth or node limit), of this many bytes: the tick it sits in is
    /// dropped as a gap, and the connection stays up.
    Skipped(usize),
    Disconnected {
        reason: GapReason,
    },
    /// No feed right now, and why: reported once each time the reason
    /// changes, so the operator can tell "agent down" from "bad token".
    Unavailable {
        reason: &'static str,
    },
}

/// Reads the feed token: 64 lowercase hex characters and an optional
/// newline, from a file that isn't a symlink. Errors never carry file bytes.
pub fn read_token(path: &Path) -> io::Result<Zeroizing<String>> {
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(TOKEN_HEX_LEN + 2));
    (&mut file)
        .take(TOKEN_HEX_LEN as u64 + 2)
        .read_to_end(&mut bytes)?;
    let body = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    if body.len() != TOKEN_HEX_LEN || !body.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is not a feed token", path.display()),
        ));
    }
    Ok(Zeroizing::new(
        String::from_utf8(body.to_vec()).expect("hex is ASCII"),
    ))
}

/// HMAC-SHA256 keyed with the token's 32 bytes over `label || client nonce
/// || agent nonce`.
pub fn feed_proof(key: &[u8; 32], label: &[u8], client: &[u8; 32], agent: &[u8; 32]) -> [u8; 32] {
    let tag = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, key),
        &[label, client, agent].concat(),
    );
    let mut out = [0; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[usize::from(b >> 4)] as char);
        out.push(DIGITS[usize::from(b & 0xf)] as char);
    }
    out
}

/// 32 secret-or-nonce bytes, zeroed when dropped.
type Bytes32 = Zeroizing<[u8; 32]>;

/// 64 lowercase hex characters to 32 bytes; anything else is None.
fn from_hex_32(text: &str) -> Option<Bytes32> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = Zeroizing::new([0u8; 32]);
    for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        out[i] = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(out)
}

/// The agent's challenge: exactly `type`, `nonce` and `proof`, the last two
/// 64 lowercase hex characters each. Anything else is `BadAck`.
fn parse_challenge(line: &[u8]) -> Result<(Bytes32, Bytes32), FeedError> {
    let value: serde_json::Value = serde_json::from_slice(line).map_err(|_| FeedError::BadAck)?;
    let object = value.as_object().ok_or(FeedError::BadAck)?;
    if object.len() != 3 || object.get("type").and_then(|t| t.as_str()) != Some("feed_challenge") {
        return Err(FeedError::BadAck);
    }
    let field = |name: &str| {
        object
            .get(name)
            .and_then(|v| v.as_str())
            .and_then(from_hex_32)
            .ok_or(FeedError::BadAck)
    };
    Ok((field("nonce")?, field("proof")?))
}

/// KAN-448: the feed handshake. Sends a fresh nonce; checks the agent's
/// proof that it holds the token before proving it ourselves, so neither
/// the token nor a usable proof ever reaches something that isn't the
/// agent; then reads the ack. Returns the ack's `agentStartMs`.
pub async fn authenticate<S>(stream: &mut BufReader<S>, token: &str) -> Result<u64, FeedError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let key = from_hex_32(token).ok_or(FeedError::BadAck)?;
    let mut client = [0u8; 32];
    SystemRandom::new()
        .fill(&mut client)
        .map_err(|_| FeedError::Io(io::ErrorKind::Other))?;
    tokio::time::timeout(AUTH_TIMEOUT, async {
        let hello = format!(
            "{{\"type\":\"feed_hello\",\"nonce\":\"{}\"}}\n",
            to_hex(&client)
        );
        stream.get_mut().write_all(hello.as_bytes()).await?;
        stream.get_mut().flush().await?;
        let mut line = Vec::new();
        read_handshake_line(stream, &mut line).await?;
        let (agent, proof) = parse_challenge(&line)?;
        hmac::verify(
            &hmac::Key::new(hmac::HMAC_SHA256, key.as_ref()),
            &[AGENT_LABEL, &client, agent.as_ref()].concat(),
            proof.as_ref(),
        )
        .map_err(|_| FeedError::AgentUnproven)?;
        let ours = feed_proof(&key, CLIENT_LABEL, &client, &agent);
        let reply = format!(
            "{{\"type\":\"feed_proof\",\"proof\":\"{}\"}}\n",
            to_hex(&ours)
        );
        stream.get_mut().write_all(reply.as_bytes()).await?;
        stream.get_mut().flush().await?;
        let mut ack = Vec::new();
        read_handshake_line(stream, &mut ack).await?;
        let ack: serde_json::Value = serde_json::from_slice(&ack).map_err(|_| FeedError::BadAck)?;
        if ack.get("type").and_then(|t| t.as_str()) != Some("authenticated") {
            return Err(FeedError::BadAck);
        }
        if ack.get("role").and_then(|r| r.as_str()) != Some("feed") {
            return Err(FeedError::NotFeedRole);
        }
        ack.get("agentStartMs")
            .and_then(|v| v.as_u64())
            .ok_or(FeedError::BadAck)
    })
    .await
    .map_err(|_| FeedError::Timeout)?
}

/// One handshake line into `buf`, without its newline; `BadAck` at end of
/// stream or past `HANDSHAKE_LINE_BYTES`.
async fn read_handshake_line<R>(reader: &mut R, buf: &mut Vec<u8>) -> Result<(), FeedError>
where
    R: AsyncBufRead + Unpin,
{
    buf.clear();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Err(FeedError::BadAck);
        }
        let newline = available.iter().position(|b| *b == b'\n');
        let take = newline.map_or(available.len(), |n| n + 1);
        if buf.len() + take > HANDSHAKE_LINE_BYTES {
            return Err(FeedError::BadAck);
        }
        buf.extend_from_slice(&available[..newline.unwrap_or(take)]);
        reader.consume(take);
        if newline.is_some() {
            return Ok(());
        }
    }
}

/// Reads one line into `buf`, without its newline. `Ok(false)` at a clean
/// end of stream. Never buffers more than `MAX_LINE_BYTES`.
pub async fn read_line<R>(reader: &mut R, buf: &mut Vec<u8>) -> Result<bool, FeedError>
where
    R: AsyncBufRead + Unpin,
{
    buf.clear();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return if buf.is_empty() {
                Ok(false)
            } else {
                Err(FeedError::Truncated)
            };
        }
        let newline = available.iter().position(|b| *b == b'\n');
        let take = newline.map_or(available.len(), |n| n + 1);
        if buf.len() + take > MAX_LINE_BYTES {
            return Err(FeedError::LineTooLong);
        }
        match newline {
            Some(n) => {
                buf.extend_from_slice(&available[..n]);
                reader.consume(take);
                return Ok(true);
            }
            None => {
                buf.extend_from_slice(available);
                reader.consume(take);
            }
        }
    }
}

/// 1 s, doubling, capped at 30 s.
#[derive(Debug, Default)]
pub struct Backoff {
    next: u64,
}

impl Backoff {
    pub fn new() -> Backoff {
        Backoff { next: 1 }
    }

    pub fn next_delay(&mut self) -> Duration {
        let delay = self.next.max(1);
        self.next = (delay * 2).min(30);
        Duration::from_secs(delay)
    }

    pub fn reset(&mut self) {
        self.next = 1;
    }
}

/// Dials the agent on loopback.
pub async fn connect_agent() -> io::Result<TcpStream> {
    TcpStream::connect(AGENT_ADDR).await
}

/// Connects, authenticates and reads forever, handing every connection
/// change and event to `out`. The token is read again before every attempt,
/// because the agent writes a new one at each launch; with no token file
/// there is no agent to dial. A connection that authenticated and then ended
/// is reported once, with its reason. Returns when `out` returns false.
pub async fn run<C, Fut, S, T, O>(mut connect: C, mut token: T, mut out: O)
where
    C: FnMut() -> Fut,
    Fut: Future<Output = io::Result<S>>,
    S: AsyncRead + AsyncWrite + Unpin,
    T: FnMut() -> io::Result<Zeroizing<String>>,
    O: FnMut(Connection) -> bool,
{
    let mut backoff = Backoff::new();
    let mut reported: Option<&'static str> = None;
    loop {
        let unavailable = match attempt(&mut connect, &mut token).await {
            Ok((mut stream, agent_start_ms)) => {
                backoff.reset();
                reported = None;
                if !out(Connection::Connected { agent_start_ms }) {
                    return;
                }
                let reason = match serve(&mut stream, &mut out).await {
                    Ok(()) => return,
                    Err(e) => e.gap_reason(),
                };
                if !out(Connection::Disconnected { reason }) {
                    return;
                }
                None
            }
            Err(reason) => Some(reason),
        };
        if let Some(reason) = unavailable {
            if reported != Some(reason) {
                reported = Some(reason);
                if !out(Connection::Unavailable { reason }) {
                    return;
                }
            }
        }
        tokio::time::sleep(backoff.next_delay()).await;
    }
}

async fn attempt<C, Fut, S, T>(
    connect: &mut C,
    token: &mut T,
) -> Result<(BufReader<S>, u64), &'static str>
where
    C: FnMut() -> Fut,
    Fut: Future<Output = io::Result<S>>,
    S: AsyncRead + AsyncWrite + Unpin,
    T: FnMut() -> io::Result<Zeroizing<String>>,
{
    let token = token().map_err(|_| "no feed token")?;
    let stream = connect().await.map_err(|_| "agent not reachable")?;
    let mut stream = BufReader::new(stream);
    let agent_start_ms = authenticate(&mut stream, &token)
        .await
        .map_err(|e| match e {
            FeedError::AgentUnproven => "agent did not prove the feed token",
            _ => "feed authentication refused",
        })?;
    Ok((stream, agent_start_ms))
}

/// Reads lines until the connection ends (Err) or `out` says stop (Ok).
async fn serve<R, O>(reader: &mut R, out: &mut O) -> Result<(), FeedError>
where
    R: AsyncBufRead + Unpin,
    O: FnMut(Connection) -> bool,
{
    let mut buf = Vec::new();
    loop {
        if !read_line(reader, &mut buf).await? {
            return Err(FeedError::Io(io::ErrorKind::UnexpectedEof));
        }
        let line = std::str::from_utf8(&buf).map_err(|_| FeedError::Malformed)?;
        let connection = match parse_line(line) {
            Ok(event) => Connection::Event(event, buf.len() + 1),
            Err(
                crate::wire::ParseError::HierarchyTooLarge | crate::wire::ParseError::UnknownType,
            ) => Connection::Skipped(buf.len() + 1),
            Err(_) => return Err(FeedError::Malformed),
        };
        if !out(connection) {
            return Ok(());
        }
    }
}
