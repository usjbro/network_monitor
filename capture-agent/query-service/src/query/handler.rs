//! Decodes a request line, runs it and encodes the answer. Logs one line
//! per request: its id, caller kind, query kind, status and time, never a
//! parameter value or a row.

use crate::catalog::delete::Removals;
use crate::catalog::list::Reader;
use crate::query::exec::execute_cancellable;
use crate::query::limits::{Guard, Limits};
use crate::query::pool::Pool;
use crate::query::request::{decode_line, Caller, Command, CommandRequest, Line, Query};
use crate::query::response::{encode, encode_accepted, encode_recordings, Status};
use crate::query::server::{Cancel, Handler};
use std::sync::Arc;
use std::time::Instant;

pub enum Backend {
    Ready(Pool),
    /// The database can't be served; every request gets this reason.
    Unavailable(String),
}

pub struct QueryHandler {
    backend: Backend,
    limits: Limits,
    /// KAN-327: answers `recordings`; `None` when the catalog is off.
    catalog: Option<Arc<Reader>>,
    /// KAN-327 stage 4: where `remove` commands are queued for the catalog
    /// thread; `None` when the catalog is off.
    removals: Option<Removals>,
}

impl QueryHandler {
    pub fn new(backend: Backend, limits: Limits) -> QueryHandler {
        QueryHandler {
            backend,
            limits,
            catalog: None,
            removals: None,
        }
    }

    pub fn with_catalog(mut self, catalog: Option<Arc<Reader>>) -> QueryHandler {
        self.catalog = catalog;
        self
    }

    pub fn with_removals(mut self, removals: Option<Removals>) -> QueryHandler {
        self.removals = removals;
        self
    }

    /// A `remove` command: queued for the catalog thread, which deletes in
    /// the background; the answer is `accepted` once it's queued.
    fn command(&self, request: &CommandRequest, started: Instant) -> Vec<u8> {
        let Command::Remove { recording_id } = &request.command;
        let status = if request.caller == Caller::Disabled {
            Status::Unavailable("sign-in required".into())
        } else {
            match (self.catalog.as_deref(), &self.removals) {
                (Some(reader), Some(removals)) => match reader.list(Some(recording_id)) {
                    Ok(listing) if listing.recordings.is_empty() => {
                        Status::Unavailable("not found".into())
                    }
                    Ok(_) if removals.request(recording_id) => {
                        eprintln!(
                            "netmon-query: command {} caller={} kind={} status=accepted ms={}",
                            request.request_id,
                            request.caller.as_str(),
                            request.command.kind(),
                            started.elapsed().as_millis()
                        );
                        return encode_accepted(&request.request_id, recording_id);
                    }
                    Ok(_) => Status::Busy,
                    Err(e) => Status::Unavailable(format!("packets.db: {e}")),
                },
                _ => Status::Unavailable("capture catalog off".into()),
            }
        };
        log(
            Some(&request.request_id),
            request.caller.as_str(),
            request.command.kind(),
            &status,
            started,
        );
        encode(Some(&request.request_id), &status, None, None)
    }
}

impl Handler for QueryHandler {
    fn handle(&self, line: &[u8], cancel: &Cancel, received: Instant) -> Vec<u8> {
        // Time in the queue counts: the deadline and the logged ms start at
        // the read, so wait plus run stays inside the relay's 6 s.
        let started = received;
        let request = match decode_line(line) {
            Ok(Line::Query(request)) => request,
            Ok(Line::Command(command)) => return self.command(&command, started),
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
        } else if let Query::Recordings { recording_id } = &request.query {
            let listing = self
                .catalog
                .as_deref()
                .map(|reader| reader.list(recording_id.as_deref()));
            let status = match listing {
                Some(Ok(listing)) => {
                    log(
                        id,
                        request.caller.as_str(),
                        "recordings",
                        &Status::Complete,
                        started,
                    );
                    return encode_recordings(&request.request_id, &listing);
                }
                Some(Err(e)) => Status::Unavailable(format!("packets.db: {e}")),
                None => Status::Unavailable("capture catalog off".into()),
            };
            (status, None, None)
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
