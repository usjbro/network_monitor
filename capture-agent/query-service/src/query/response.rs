//! One answer line: `{requestId, status, limit?, reason?, errors?,
//! coverage?, rows?, nextCursor?}` plus LF.

use crate::catalog::list::Listing;
use crate::query::coverage::Coverage;
use crate::query::limits::Limit;
use crate::query::request::Cursor;
use serde_json::{json, Map, Value};

#[derive(Debug, Clone, PartialEq)]
pub enum Status {
    Complete,
    Partial(Limit),
    Busy,
    Unavailable(String),
    Invalid(Vec<String>),
}

impl Status {
    pub fn as_str(&self) -> &'static str {
        match self {
            Status::Complete => "complete",
            Status::Partial(_) => "partial",
            Status::Busy => "busy",
            Status::Unavailable(_) => "unavailable",
            Status::Invalid(_) => "invalid",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Body {
    pub rows: Vec<Value>,
    pub next_cursor: Option<Cursor>,
}

/// The `recordings` answer (KAN-327): `{requestId, status: complete,
/// recordings, capBytes, usedBytes, announced?}` plus LF.
pub fn encode_recordings(request_id: &str, listing: &Listing) -> Vec<u8> {
    let mut out = json!({
        "requestId": request_id,
        "status": "complete",
        "recordings": listing.recordings,
        "capBytes": listing.cap_bytes,
        "usedBytes": listing.used_bytes,
    });
    if let Some(announced) = listing.announced {
        out["announced"] = json!(announced);
    }
    let mut line = serde_json::to_vec(&out).unwrap_or_default();
    line.push(b'\n');
    line
}

/// A command taken (KAN-327 stage 4): `{requestId, status: accepted,
/// recordingId}` plus LF. The work itself runs in the background.
pub fn encode_accepted(request_id: &str, recording_id: &str) -> Vec<u8> {
    let out = json!({
        "requestId": request_id,
        "status": "accepted",
        "recordingId": recording_id,
    });
    let mut line = serde_json::to_vec(&out).unwrap_or_default();
    line.push(b'\n');
    line
}

pub fn encode(
    request_id: Option<&str>,
    status: &Status,
    coverage: Option<&Coverage>,
    body: Option<&Body>,
) -> Vec<u8> {
    let mut out = Map::new();
    out.insert(
        "requestId".into(),
        request_id.map_or(Value::Null, |id| json!(id)),
    );
    out.insert("status".into(), json!(status.as_str()));
    match status {
        Status::Partial(limit) => {
            out.insert("limit".into(), json!(limit.as_str()));
        }
        Status::Unavailable(reason) => {
            out.insert("reason".into(), json!(reason));
        }
        Status::Invalid(errors) => {
            out.insert("errors".into(), json!(errors));
        }
        Status::Complete | Status::Busy => {}
    }
    if let Some(coverage) = coverage {
        out.insert(
            "coverage".into(),
            serde_json::to_value(coverage).unwrap_or(Value::Null),
        );
    }
    if let Some(body) = body {
        out.insert("rows".into(), Value::Array(body.rows.clone()));
        if let Some(c) = &body.next_cursor {
            out.insert(
                "nextCursor".into(),
                json!({"tsMs": c.ts_ms, "agentStartMs": c.agent_start_ms, "id": c.id}),
            );
        }
    }
    let mut line = serde_json::to_vec(&Value::Object(out)).unwrap_or_default();
    line.push(b'\n');
    line
}
