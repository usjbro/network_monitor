//! The closed request set (spec, "The query set"). Every value is checked
//! against an allowlist here; nothing from a request reaches SQL except as
//! a bound parameter of a fixed statement.
//!
//! Validation reads a `serde_json::Value` rather than typed structs so that
//! every bad field is reported at once, each error naming its field.

use crate::catalog::names::parse_recording_id;
use serde_json::{Map, Value};

pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
pub const MAX_SPAN_MS: u64 = 7 * 24 * 3_600_000;
pub const BUCKETS_MS: [u64; 4] = [60_000, 300_000, 900_000, 3_600_000];
pub const MAX_TOP: u32 = 100;
/// A series answer has at most this many buckets per key.
pub const MAX_BUCKETS: u64 = 10_000;
const MAX_KEY_BYTES: usize = 300;
const MAX_ID_CHARS: usize = 64;
/// Integers above this lose precision in JavaScript.
const MAX_SAFE: u64 = 1 << 53;
pub const CODES: [&str; 4] = [
    "retransmission",
    "connection-reset",
    "malformed-frame",
    "unanswered-request",
];
pub const SEVERITIES: [&str; 4] = ["error", "warning", "note", "chat"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub request_id: String,
    pub caller: Caller,
    pub query: Query,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Caller {
    RelayToken,
    Session,
    Proxy,
    Disabled,
}

impl Caller {
    pub fn as_str(self) -> &'static str {
        match self {
            Caller::RelayToken => "relay-token",
            Caller::Session => "session",
            Caller::Proxy => "proxy",
            Caller::Disabled => "disabled",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    pub from_ms: u64,
    pub to_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Endpoint,
    Conversation,
    Protocol,
    ServiceTime,
    CaptureHealth,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Select {
    Key(String),
    Top(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Metric {
    Bytes,
    Packets,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor {
    pub ts_ms: u64,
    pub agent_start_ms: u64,
    pub id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Query {
    Series {
        source: Source,
        select: Option<Select>,
        range: Range,
        bucket_ms: u64,
    },
    Top {
        source: Source,
        metric: Metric,
        range: Range,
        limit: u32,
    },
    Findings {
        range: Range,
        code: Option<String>,
        severity: Option<String>,
        cursor: Option<Cursor>,
    },
    Coverage {
        range: Range,
    },
    /// KAN-327: the capture catalog and the shared cap. Takes no range:
    /// it's served from `packets.db`, not the summary history. With
    /// `recording_id`, only that recording, and whether this process still
    /// holds its finalized event.
    Recordings {
        recording_id: Option<String>,
    },
}

impl Query {
    pub fn kind(&self) -> &'static str {
        match self {
            Query::Series { .. } => "series",
            Query::Top { .. } => "top",
            Query::Findings { .. } => "findings",
            Query::Coverage { .. } => "coverage",
            Query::Recordings { .. } => "recordings",
        }
    }

    /// The summary-history range; `None` for `recordings`.
    pub fn range(&self) -> Option<Range> {
        match self {
            Query::Series { range, .. }
            | Query::Top { range, .. }
            | Query::Findings { range, .. }
            | Query::Coverage { range } => Some(*range),
            Query::Recordings { .. } => None,
        }
    }
}

/// KAN-327 stage 4: a state-changing command. It travels beside `query`
/// (a line carries one or the other) and the relay sends it only from
/// `POST /api/captures/remove`; `/api/query` never forwards one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Delete a recording's index and its copies (the operator's original
    /// is never touched).
    Remove { recording_id: String },
}

impl Command {
    pub fn kind(&self) -> &'static str {
        match self {
            Command::Remove { .. } => "remove",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandRequest {
    pub request_id: String,
    pub caller: Caller,
    pub command: Command,
}

/// One request line: a read-only query or a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Line {
    Query(Request),
    Command(CommandRequest),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invalid {
    /// The request's id when it was itself valid, so the answer can carry it.
    pub request_id: Option<String>,
    pub errors: Vec<String>,
}

/// Decodes a query line; a command line is refused (`query: missing`).
pub fn decode(line: &[u8]) -> Result<Request, Invalid> {
    match decode_line(line)? {
        Line::Query(request) => Ok(request),
        Line::Command(command) => Err(Invalid {
            request_id: Some(command.request_id),
            errors: vec!["query: missing".into()],
        }),
    }
}

/// Decodes a query or a command line. A line with a `command` key is a
/// command, and then may carry no `query`.
pub fn decode_line(line: &[u8]) -> Result<Line, Invalid> {
    let invalid = |errors: Vec<String>| Invalid {
        request_id: None,
        errors,
    };
    if line.len() > MAX_REQUEST_BYTES {
        return Err(invalid(vec!["request: over 64 KiB".into()]));
    }
    let value: Value = serde_json::from_slice(line)
        .map_err(|_| invalid(vec!["request: not a JSON object".into()]))?;
    let Value::Object(top) = value else {
        return Err(invalid(vec!["request: not a JSON object".into()]));
    };
    let mut v = Validator::default();
    if top.contains_key("command") {
        v.only_keys("request", &top, &["requestId", "caller", "command"]);
        let request_id = v.request_id(top.get("requestId"));
        let caller = v.caller(top.get("caller"));
        let command = match top.get("command") {
            Some(Value::Object(command)) => v.command(command),
            _ => v.fail("command: not an object"),
        };
        return match (request_id.clone(), caller, command, v.errors.is_empty()) {
            (Some(request_id), Some(caller), Some(command), true) => {
                Ok(Line::Command(CommandRequest {
                    request_id,
                    caller,
                    command,
                }))
            }
            _ => Err(Invalid {
                request_id,
                errors: v.errors,
            }),
        };
    }
    v.only_keys("request", &top, &["requestId", "caller", "query"]);
    let request_id = v.request_id(top.get("requestId"));
    let caller = v.caller(top.get("caller"));
    let query = match top.get("query") {
        Some(Value::Object(query)) => v.query(query),
        Some(_) => v.fail("query: not an object"),
        None => v.fail("query: missing"),
    };
    match (request_id.clone(), caller, query, v.errors.is_empty()) {
        (Some(request_id), Some(caller), Some(query), true) => Ok(Line::Query(Request {
            request_id,
            caller,
            query,
        })),
        _ => Err(Invalid {
            request_id,
            errors: v.errors,
        }),
    }
}

#[derive(Default)]
struct Validator {
    errors: Vec<String>,
}

impl Validator {
    fn fail<T>(&mut self, error: impl Into<String>) -> Option<T> {
        self.errors.push(error.into());
        None
    }

    fn only_keys(&mut self, at: &str, object: &Map<String, Value>, allowed: &[&str]) {
        for key in object.keys() {
            if !allowed.contains(&key.as_str()) {
                // The key is caller text: name it only if it's plain.
                let shown = if key.len() <= 32 && key.bytes().all(|b| b.is_ascii_alphanumeric()) {
                    key.as_str()
                } else {
                    "(key)"
                };
                self.errors.push(format!("{at}.{shown}: unknown"));
            }
        }
    }

    fn request_id(&mut self, value: Option<&Value>) -> Option<String> {
        match value {
            Some(Value::String(id))
                if (1..=MAX_ID_CHARS).contains(&id.len())
                    && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') =>
            {
                Some(id.clone())
            }
            None => self.fail("requestId: missing"),
            _ => self.fail("requestId: 1-64 characters of A-Z, a-z, 0-9 and -"),
        }
    }

    fn caller(&mut self, value: Option<&Value>) -> Option<Caller> {
        match value.and_then(Value::as_str) {
            Some("relay-token") => Some(Caller::RelayToken),
            Some("session") => Some(Caller::Session),
            Some("proxy") => Some(Caller::Proxy),
            Some("disabled") => Some(Caller::Disabled),
            _ => self.fail("caller: one of relay-token, session, proxy, disabled"),
        }
    }

    fn recording_id(&mut self, at: &str, value: Option<&Value>) -> Option<String> {
        match value {
            Some(Value::String(id)) if parse_recording_id(id).is_some() => Some(id.clone()),
            _ => self.fail(format!(
                "{at}.recordingId: <runId>-<segment>, a lowercase UUID and a whole number"
            )),
        }
    }

    fn command(&mut self, c: &Map<String, Value>) -> Option<Command> {
        match c.get("kind").and_then(Value::as_str) {
            Some("remove") => {
                self.only_keys("command", c, &["kind", "recordingId"]);
                self.recording_id("command", c.get("recordingId"))
                    .map(|recording_id| Command::Remove { recording_id })
            }
            _ => self.fail("command.kind: remove"),
        }
    }

    fn query(&mut self, q: &Map<String, Value>) -> Option<Query> {
        let kind = q.get("kind").and_then(Value::as_str);
        let allowed: &[&str] = match kind {
            Some("series") => &["kind", "source", "key", "top", "range", "bucketMs"],
            Some("top") => &["kind", "source", "metric", "range", "limit"],
            Some("findings") => &["kind", "range", "code", "severity", "cursor"],
            Some("coverage") => &["kind", "range"],
            Some("recordings") => &["kind", "recordingId"],
            _ => {
                return self.fail("query.kind: one of series, top, findings, coverage, recordings")
            }
        };
        self.only_keys("query", q, allowed);
        if kind == Some("recordings") {
            let recording_id = match q.get("recordingId") {
                None => Some(None),
                Some(value) => self.recording_id("query", Some(value)).map(Some),
            };
            return recording_id.map(|recording_id| Query::Recordings { recording_id });
        }
        let range = self.range(q.get("range"));
        match kind {
            Some("series") => {
                let source = self.source(q.get("source"), false);
                let select = match (q.get("key"), q.get("top"), source) {
                    (None, None, Some(Source::CaptureHealth)) => Some(None),
                    (_, _, Some(Source::CaptureHealth)) => {
                        self.fail("query: captureHealth takes neither key nor top")
                    }
                    (Some(key), None, _) => {
                        self.key("query.key", key).map(|k| Some(Select::Key(k)))
                    }
                    (None, Some(top), _) => self
                        .count("query.top", top, MAX_TOP)
                        .map(|n| Some(Select::Top(n))),
                    (Some(_), Some(_), _) => self.fail("query: key or top, not both"),
                    (None, None, _) => self.fail("query: needs key or top"),
                };
                let bucket_ms = match q.get("bucketMs").and_then(Value::as_u64) {
                    Some(b) if BUCKETS_MS.contains(&b) => Some(b),
                    _ => self.fail("query.bucketMs: one of 60000, 300000, 900000, 3600000"),
                };
                if let (Some(r), Some(b)) = (range, bucket_ms) {
                    if (r.to_ms - r.from_ms).div_ceil(b) > MAX_BUCKETS {
                        return self.fail("query.bucketMs: more than 10000 buckets in the range");
                    }
                }
                Some(Query::Series {
                    source: source?,
                    select: select?,
                    range: range?,
                    bucket_ms: bucket_ms?,
                })
            }
            Some("top") => {
                let source = self.source(q.get("source"), true);
                let metric = match q.get("metric").and_then(Value::as_str) {
                    Some("bytes") => Some(Metric::Bytes),
                    Some("packets") => Some(Metric::Packets),
                    _ => self.fail("query.metric: bytes or packets"),
                };
                let limit = match q.get("limit") {
                    Some(limit) => self.count("query.limit", limit, MAX_TOP),
                    None => self.fail("query.limit: missing"),
                };
                Some(Query::Top {
                    source: source?,
                    metric: metric?,
                    range: range?,
                    limit: limit?,
                })
            }
            Some("findings") => {
                let code = self.one_of("query.code", q.get("code"), &CODES);
                let severity = self.one_of("query.severity", q.get("severity"), &SEVERITIES);
                let cursor = match q.get("cursor") {
                    None => Some(None),
                    Some(Value::Object(c)) => {
                        self.only_keys("query.cursor", c, &["tsMs", "agentStartMs", "id"]);
                        let ts = self.ms("query.cursor.tsMs", c.get("tsMs"));
                        let start = self.ms("query.cursor.agentStartMs", c.get("agentStartMs"));
                        let id = match c.get("id") {
                            Some(id) => self.key("query.cursor.id", id),
                            None => self.fail("query.cursor.id: missing"),
                        };
                        match (ts, start, id) {
                            (Some(ts_ms), Some(agent_start_ms), Some(id)) => Some(Some(Cursor {
                                ts_ms,
                                agent_start_ms,
                                id,
                            })),
                            _ => None,
                        }
                    }
                    Some(_) => self.fail("query.cursor: not an object"),
                };
                Some(Query::Findings {
                    range: range?,
                    code: code?,
                    severity: severity?,
                    cursor: cursor?,
                })
            }
            _ => Some(Query::Coverage { range: range? }),
        }
    }

    fn range(&mut self, value: Option<&Value>) -> Option<Range> {
        let Some(Value::Object(r)) = value else {
            return self.fail("query.range: needs {fromMs, toMs}");
        };
        self.only_keys("query.range", r, &["fromMs", "toMs"]);
        let from = self.ms("query.range.fromMs", r.get("fromMs"));
        let to = self.ms("query.range.toMs", r.get("toMs"));
        let (from_ms, to_ms) = (from?, to?);
        if from_ms >= to_ms {
            return self.fail("query.range: fromMs must be before toMs");
        }
        if to_ms - from_ms > MAX_SPAN_MS {
            return self.fail("query.range: at most 7 days");
        }
        Some(Range { from_ms, to_ms })
    }

    fn ms(&mut self, at: &str, value: Option<&Value>) -> Option<u64> {
        match value.and_then(Value::as_u64) {
            Some(ms) if ms <= MAX_SAFE => Some(ms),
            _ => self.fail(format!("{at}: a whole number of ms, 0 to 2^53")),
        }
    }

    fn count(&mut self, at: &str, value: &Value, max: u32) -> Option<u32> {
        match value.as_u64() {
            Some(n) if n >= 1 && n <= u64::from(max) => Some(n as u32),
            _ => self.fail(format!("{at}: 1 to {max}")),
        }
    }

    fn source(&mut self, value: Option<&Value>, rollup_only: bool) -> Option<Source> {
        let source = match value.and_then(Value::as_str) {
            Some("endpoint") => Some(Source::Endpoint),
            Some("conversation") => Some(Source::Conversation),
            Some("protocol") if !rollup_only => Some(Source::Protocol),
            Some("serviceTime") if !rollup_only => Some(Source::ServiceTime),
            Some("captureHealth") if !rollup_only => Some(Source::CaptureHealth),
            _ => None,
        };
        if source.is_none() {
            let allowed = if rollup_only {
                "endpoint or conversation"
            } else {
                "endpoint, conversation, protocol, serviceTime or captureHealth"
            };
            return self.fail(format!("query.source: {allowed}"));
        }
        source
    }

    /// Keys are hosts, `local|remote` pairs, protocol paths, protocol names
    /// and finding ids.
    fn key(&mut self, at: &str, value: &Value) -> Option<String> {
        match value.as_str() {
            Some(k)
                if (1..=MAX_KEY_BYTES).contains(&k.len())
                    && k.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b" ._:/[]%|-".contains(&b)) =>
            {
                Some(k.to_string())
            }
            _ => self.fail(format!(
                "{at}: 1-300 bytes of letters, digits, space and . _ : / [ ] % | -"
            )),
        }
    }

    /// `Some(None)` when absent, `Some(Some(v))` when allowed, `None` when bad.
    fn one_of(
        &mut self,
        at: &str,
        value: Option<&Value>,
        allowed: &[&str],
    ) -> Option<Option<String>> {
        match value {
            None => Some(None),
            Some(Value::String(s)) if allowed.contains(&s.as_str()) => Some(Some(s.clone())),
            Some(_) => self.fail(format!("{at}: one of {}", allowed.join(", "))),
        }
    }
}

/// The request's id, if the line is a JSON object with a valid one; for
/// answers given without decoding the whole request (`busy`).
pub fn request_id(line: &[u8]) -> Option<String> {
    if line.len() > MAX_REQUEST_BYTES {
        return None;
    }
    let value: Value = serde_json::from_slice(line).ok()?;
    let mut v = Validator::default();
    v.request_id(value.get("requestId"))
}
