//! Decodes a request line, runs it and encodes the answer. Logs one line
//! per request: its id, caller kind, query kind, status and time, never a
//! parameter value or a row.

use crate::query::exec::execute_cancellable;
use crate::query::limits::{Guard, Limits};
use crate::query::pool::Pool;
use crate::query::request::{decode, Caller};
use crate::query::response::{encode, Status};
use crate::query::server::{Cancel, Handler};
use std::time::Instant;

pub enum Backend {
    Ready(Pool),
    /// The database can't be served; every request gets this reason.
    Unavailable(String),
}

pub struct QueryHandler {
    backend: Backend,
    limits: Limits,
}

impl QueryHandler {
    pub fn new(backend: Backend, limits: Limits) -> QueryHandler {
        QueryHandler { backend, limits }
    }
}

impl Handler for QueryHandler {
    fn handle(&self, line: &[u8], cancel: &Cancel, received: Instant) -> Vec<u8> {
        // Time in the queue counts: the deadline and the logged ms start at
        // the read, so wait plus run stays inside the relay's 6 s.
        let started = received;
        let request = match decode(line) {
            Ok(request) => request,
            Err(invalid) => {
                let status = Status::Invalid(invalid.errors);
                log(invalid.request_id.as_deref(), "-", "-", &status, started);
                return encode(invalid.request_id.as_deref(), &status, None, None);
            }
        };
        let id = Some(request.request_id.as_str());
        let (status, coverage, body) = if request.caller == Caller::Disabled {
            // A second layer behind the relay's own sign-in check.
            (Status::Unavailable("sign-in required".into()), None, None)
        } else {
            match &self.backend {
                Backend::Unavailable(reason) => (Status::Unavailable(reason.clone()), None, None),
                Backend::Ready(pool) => {
                    let conn = pool.get();
                    let mut guard = Guard::new(&self.limits, started);
                    execute_cancellable(&conn, &request.query, &mut guard, Some(cancel.flag()))
                }
            }
        };
        log(
            id,
            request.caller.as_str(),
            request.query.kind(),
            &status,
            started,
        );
        encode(id, &status, coverage.as_ref(), body.as_ref())
    }
}

fn log(id: Option<&str>, caller: &str, kind: &str, status: &Status, started: Instant) {
    let limit = match status {
        Status::Partial(limit) => format!(" limit={}", limit.as_str()),
        _ => String::new(),
    };
    eprintln!(
        "netmon-query: query {} caller={caller} kind={kind} status={}{limit} ms={}",
        id.unwrap_or("-"),
        status.as_str(),
        started.elapsed().as_millis()
    );
}
