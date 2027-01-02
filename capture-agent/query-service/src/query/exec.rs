//! Runs a validated query on a read-only connection. Every statement is
//! fixed text chosen by `match` on the query's kind and source; request
//! values are only ever bound parameters.

use crate::query::coverage::{coverage, Coverage};
use crate::query::limits::{Guard, Limit, Stop, ROW_BYTES};
use crate::query::request::{Cursor, Metric, Query, Range, Select, Source};
use crate::query::response::{Body, Status};
use rusqlite::{Connection, Params, Row};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};

const MIN: u64 = 60_000;

fn n(v: u64) -> i64 {
    v.min(i64::MAX as u64) as i64
}

fn u(v: i64) -> u64 {
    v.max(0) as u64
}

/// The memory a materialized row is charged: a fixed size plus its strings.
pub fn row_cost(row: &Value) -> usize {
    ROW_BYTES
        + row.as_object().map_or(0, |o| {
            o.values().filter_map(Value::as_str).map(str::len).sum()
        })
}

/// Runs `query`, coverage first. A limit hit anywhere returns `partial`
/// with what was gathered by then.
pub fn execute(
    conn: &Connection,
    query: &Query,
    guard: &mut Guard,
) -> (Status, Option<Coverage>, Option<Body>) {
    execute_cancellable(conn, query, guard, None)
}

/// As `execute`; `cancel` set by another thread interrupts the statement.
pub fn execute_cancellable(
    conn: &Connection,
    query: &Query,
    guard: &mut Guard,
    cancel: Option<Arc<AtomicBool>>,
) -> (Status, Option<Coverage>, Option<Body>) {
    let mut run = Run {
        conn,
        guard,
        cancel,
    };
    // `recordings` is answered by the catalog reader, never here.
    let Some(range) = query.range() else {
        return (
            Status::Unavailable("capture catalog off".into()),
            None,
            None,
        );
    };
    let cov = match run.watched(|conn, guard| coverage(conn, range, guard)) {
        Ok(c) => c,
        Err(stop) => return (status(stop), None, None),
    };
    if let Query::Coverage { .. } = query {
        return (Status::Complete, Some(cov), None);
    }
    let mut body = Body::default();
    let result = match query {
        Query::Series {
            source,
            select,
            range,
            bucket_ms,
        } => run.series(*source, select.as_ref(), *range, *bucket_ms, &mut body),
        Query::Top {
            source,
            metric,
            range,
            limit,
        } => run.top(*source, *metric, *range, *limit, &mut body),
        Query::Findings {
            range,
            code,
            severity,
            cursor,
        } => run.findings(
            *range,
            code.as_deref(),
            severity.as_deref(),
            cursor.as_ref(),
            &mut body,
        ),
        Query::Coverage { .. } | Query::Recordings { .. } => Ok(()),
    };
    match result {
        Ok(()) => (Status::Complete, Some(cov), Some(body)),
        Err(stop) => (status(stop), Some(cov), Some(body)),
    }
}

fn status(stop: Stop) -> Status {
    match stop {
        Stop::Limit(limit) => Status::Partial(limit),
        Stop::Sql(e) => {
            // rusqlite's message names the failure, not row data.
            eprintln!("netmon-query: query failed: {e}");
            Status::Unavailable("database error".into())
        }
    }
}

struct Run<'a> {
    conn: &'a Connection,
    guard: &'a mut Guard,
    cancel: Option<Arc<AtomicBool>>,
}

impl Run<'_> {
    /// Runs `f` with a watchdog that interrupts the connection at the
    /// statement deadline, or when the client goes away.
    fn watched<T>(
        &mut self,
        f: impl FnOnce(&Connection, &mut Guard) -> Result<T, Stop>,
    ) -> Result<T, Stop> {
        let deadline = self.guard.statement_deadline();
        let cancelled =
            |c: &Option<Arc<AtomicBool>>| c.as_ref().is_some_and(|c| c.load(Ordering::SeqCst));
        if Instant::now() >= deadline || cancelled(&self.cancel) {
            return Err(Stop::Limit(Limit::Deadline));
        }
        let handle = self.conn.get_interrupt_handle();
        let cancel = self.cancel.clone();
        let (done, wait) = mpsc::channel::<()>();
        std::thread::scope(|scope| {
            // Owned by this closure, so a panic in `f` drops it on unwind and
            // the watchdog stops; otherwise the scope would wait for it forever.
            let done = done;
            scope.spawn(move || {
                // An interrupt reaches only a statement already running, so
                // past the deadline keep interrupting until the work ends.
                loop {
                    let now = Instant::now();
                    let late = now >= deadline || cancelled(&cancel);
                    if late {
                        handle.interrupt();
                    }
                    let step = if late {
                        Duration::from_millis(10)
                    } else {
                        (deadline - now).min(Duration::from_millis(50))
                    };
                    match wait.recv_timeout(step) {
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                        _ => return,
                    }
                }
            });
            let result = f(self.conn, self.guard);
            let _ = done.send(());
            result
        })
    }

    /// Runs one statement, charging and counting each row it keeps.
    fn rows(
        &mut self,
        sql: &str,
        params: impl Params,
        body: &mut Body,
        mut map: impl FnMut(&Row) -> rusqlite::Result<Value>,
    ) -> Result<(), Stop> {
        self.watched(|conn, guard| {
            let mut s = conn.prepare_cached(sql)?;
            let mut rows = s.query(params)?;
            while let Some(row) = rows.next()? {
                let value = map(row)?;
                guard.row()?;
                guard.charge(row_cost(&value))?;
                body.rows.push(value);
            }
            Ok(())
        })
    }

    fn series(
        &mut self,
        source: Source,
        select: Option<&Select>,
        range: Range,
        bucket: u64,
        body: &mut Body,
    ) -> Result<(), Stop> {
        let start = n(range.from_ms / MIN * MIN);
        let to = n(range.to_ms);
        let b = n(bucket);
        let (key, top) = match select {
            Some(Select::Key(k)) => (Some(k.as_str()), None),
            Some(Select::Top(t)) => (None, Some(i64::from(*t))),
            None => (None, None),
        };
        match source {
            Source::Endpoint | Source::Conversation => {
                let kind = rollup_kind(source);
                let sql = if key.is_some() {
                    "SELECT minute_ms / ?1 * ?1, key, sum(rx_bytes), sum(tx_bytes),
                            sum(rx_packets), sum(tx_packets), max(partial),
                            max(spans_gap_ms IS NOT NULL), max(inconsistent)
                     FROM rollup WHERE kind = ?2 AND key = ?3 AND minute_ms >= ?4 AND minute_ms < ?5
                     GROUP BY 1, key ORDER BY key, 1"
                } else {
                    "SELECT minute_ms / ?1 * ?1, key, sum(rx_bytes), sum(tx_bytes),
                            sum(rx_packets), sum(tx_packets), max(partial),
                            max(spans_gap_ms IS NOT NULL), max(inconsistent)
                     FROM rollup WHERE kind = ?2 AND minute_ms >= ?3 AND minute_ms < ?4
                       AND key IN (SELECT key FROM rollup
                           WHERE kind = ?2 AND minute_ms >= ?3 AND minute_ms < ?4
                           GROUP BY key ORDER BY sum(rx_bytes) + sum(tx_bytes) DESC, key LIMIT ?5)
                     GROUP BY 1, key ORDER BY key, 1"
                };
                let map = |r: &Row| {
                    Ok(json!({
                        "bucketMs": u(r.get(0)?), "key": r.get::<_, String>(1)?,
                        "rxBytes": u(r.get(2)?), "txBytes": u(r.get(3)?),
                        "rxPackets": u(r.get(4)?), "txPackets": u(r.get(5)?),
                        "partial": r.get::<_, i64>(6)? != 0,
                        "spansGap": r.get::<_, i64>(7)? != 0,
                        "inconsistent": r.get::<_, i64>(8)? != 0,
                    }))
                };
                match key {
                    Some(k) => self.rows(sql, rusqlite::params![b, kind, k, start, to], body, map),
                    None => self.rows(sql, rusqlite::params![b, kind, start, to, top], body, map),
                }
            }
            // Snapshots: the row at each bucket's last minute (SQLite takes
            // the bare columns from the max() row), per agent run. `top`
            // ranks by growth summed over runs: each run's counters restart.
            Source::Protocol => {
                let sql = if key.is_some() {
                    "SELECT minute_ms / ?1 * ?1, path, bytes, packets, agent_start_ms, max(minute_ms)
                     FROM hierarchy WHERE path = ?2 AND minute_ms >= ?3 AND minute_ms < ?4
                     GROUP BY 1, path, agent_start_ms ORDER BY path, 1, agent_start_ms"
                } else {
                    "SELECT minute_ms / ?1 * ?1, path, bytes, packets, agent_start_ms, max(minute_ms)
                     FROM hierarchy WHERE minute_ms >= ?2 AND minute_ms < ?3
                       AND path IN (SELECT path FROM (
                               SELECT path, max(bytes) - min(bytes) AS grew FROM hierarchy
                               WHERE minute_ms >= ?2 AND minute_ms < ?3
                               GROUP BY path, agent_start_ms)
                           GROUP BY path ORDER BY sum(grew) DESC, path LIMIT ?4)
                     GROUP BY 1, path, agent_start_ms ORDER BY path, 1, agent_start_ms"
                };
                let map = |r: &Row| {
                    Ok(json!({
                        "bucketMs": u(r.get(0)?), "key": r.get::<_, String>(1)?,
                        "bytes": u(r.get(2)?), "packets": u(r.get(3)?),
                        "agentStartMs": u(r.get(4)?),
                    }))
                };
                self.keyed(sql, key, (b, start, to), top, body, map)
            }
            Source::ServiceTime => {
                let sql = if key.is_some() {
                    "SELECT minute_ms / ?1 * ?1, protocol, answered, unanswered, untracked,
                            median_us, p95_us, min_us, max_us, agent_start_ms, max(minute_ms)
                     FROM service_time WHERE protocol = ?2 AND minute_ms >= ?3 AND minute_ms < ?4
                     GROUP BY 1, protocol, agent_start_ms ORDER BY protocol, 1, agent_start_ms"
                } else {
                    "SELECT minute_ms / ?1 * ?1, protocol, answered, unanswered, untracked,
                            median_us, p95_us, min_us, max_us, agent_start_ms, max(minute_ms)
                     FROM service_time WHERE minute_ms >= ?2 AND minute_ms < ?3
                       AND protocol IN (SELECT protocol FROM (
                               SELECT protocol, max(answered) - min(answered) AS grew
                               FROM service_time WHERE minute_ms >= ?2 AND minute_ms < ?3
                               GROUP BY protocol, agent_start_ms)
                           GROUP BY protocol ORDER BY sum(grew) DESC, protocol LIMIT ?4)
                     GROUP BY 1, protocol, agent_start_ms ORDER BY protocol, 1, agent_start_ms"
                };
                let map = |r: &Row| {
                    let opt = |i: usize| -> rusqlite::Result<Value> {
                        Ok(r.get::<_, Option<i64>>(i)?
                            .map_or(Value::Null, |v| json!(u(v))))
                    };
                    Ok(json!({
                        "bucketMs": u(r.get(0)?), "key": r.get::<_, String>(1)?,
                        "answered": u(r.get(2)?), "unanswered": u(r.get(3)?),
                        "untracked": u(r.get(4)?),
                        "medianUsLast1024": opt(5)?, "p95UsLast1024": opt(6)?,
                        "minUsSinceStart": opt(7)?, "maxUsSinceStart": opt(8)?,
                        "agentStartMs": u(r.get(9)?),
                    }))
                };
                self.keyed(sql, key, (b, start, to), top, body, map)
            }
            Source::CaptureHealth => {
                let sql = "SELECT minute_ms / ?1 * ?1, sum(ticks_seen), sum(ticks_skipped),
                                  sum(stream_dropped), received, dropped, if_dropped,
                                  agent_start_ms, max(minute_ms)
                           FROM minute_health WHERE minute_ms >= ?2 AND minute_ms < ?3
                           GROUP BY 1, agent_start_ms ORDER BY 1, agent_start_ms";
                self.rows(sql, rusqlite::params![b, start, to], body, |r| {
                    let opt = |i: usize| -> rusqlite::Result<Value> {
                        Ok(r.get::<_, Option<i64>>(i)?
                            .map_or(Value::Null, |v| json!(u(v))))
                    };
                    Ok(json!({
                        "bucketMs": u(r.get(0)?), "ticksSeen": u(r.get(1)?),
                        "ticksSkipped": u(r.get(2)?), "streamDropped": u(r.get(3)?),
                        "received": opt(4)?, "dropped": opt(5)?, "ifDropped": opt(6)?,
                        "agentStartMs": u(r.get(7)?),
                    }))
                })
            }
        }
    }

    /// Binds a snapshot series: `?1` bucket, then the key and range, or the
    /// range and the top count.
    fn keyed(
        &mut self,
        sql: &str,
        key: Option<&str>,
        (b, start, to): (i64, i64, i64),
        top: Option<i64>,
        body: &mut Body,
        map: impl FnMut(&Row) -> rusqlite::Result<Value>,
    ) -> Result<(), Stop> {
        match key {
            Some(k) => self.rows(sql, rusqlite::params![b, k, start, to], body, map),
            None => self.rows(sql, rusqlite::params![b, start, to, top], body, map),
        }
    }

    fn top(
        &mut self,
        source: Source,
        metric: Metric,
        range: Range,
        limit: u32,
        body: &mut Body,
    ) -> Result<(), Stop> {
        let sql = match metric {
            Metric::Bytes => {
                "SELECT key, sum(rx_bytes), sum(tx_bytes), sum(rx_packets), sum(tx_packets)
                 FROM rollup WHERE kind = ?1 AND minute_ms >= ?2 AND minute_ms < ?3
                 GROUP BY key ORDER BY sum(rx_bytes) + sum(tx_bytes) DESC, key LIMIT ?4"
            }
            Metric::Packets => {
                "SELECT key, sum(rx_bytes), sum(tx_bytes), sum(rx_packets), sum(tx_packets)
                 FROM rollup WHERE kind = ?1 AND minute_ms >= ?2 AND minute_ms < ?3
                 GROUP BY key ORDER BY sum(rx_packets) + sum(tx_packets) DESC, key LIMIT ?4"
            }
        };
        let params = rusqlite::params![
            rollup_kind(source),
            n(range.from_ms / MIN * MIN),
            n(range.to_ms),
            i64::from(limit)
        ];
        self.rows(sql, params, body, |r| {
            Ok(json!({
                "key": r.get::<_, String>(0)?,
                "rxBytes": u(r.get(1)?), "txBytes": u(r.get(2)?),
                "rxPackets": u(r.get(3)?), "txPackets": u(r.get(4)?),
            }))
        })
    }

    fn findings(
        &mut self,
        range: Range,
        code: Option<&str>,
        severity: Option<&str>,
        cursor: Option<&Cursor>,
        body: &mut Body,
    ) -> Result<(), Stop> {
        // A finding's time is its capture time when that placed it, else its
        // minute: always within the minute it is stored under.
        let sql = "SELECT id, ts, time_source, severity, code, frame_id, flow_id,
                          agent_start_ms, interface_epoch FROM (
                     SELECT *, CASE time_source WHEN 'capture' THEN capture_ms ELSE minute_ms END AS ts
                     FROM finding WHERE minute_ms >= ?1 AND minute_ms < ?2)
                   WHERE ts >= ?3 AND ts < ?2
                     AND (?4 IS NULL OR code = ?4) AND (?5 IS NULL OR severity = ?5)
                     AND (?6 IS NULL OR (ts, agent_start_ms, id) < (?6, ?7, ?8))
                   ORDER BY ts DESC, agent_start_ms DESC, id DESC";
        let params = rusqlite::params![
            n(range.from_ms / MIN * MIN),
            n(range.to_ms),
            n(range.from_ms),
            code,
            severity,
            cursor.map(|c| n(c.ts_ms)),
            cursor.map(|c| n(c.agent_start_ms)),
            cursor.map(|c| c.id.as_str()),
        ];
        let result = self.rows(sql, params, body, |r| {
            let opt = |i: usize| -> rusqlite::Result<Value> {
                Ok(r.get::<_, Option<String>>(i)?
                    .map_or(Value::Null, Value::String))
            };
            Ok(json!({
                "id": r.get::<_, String>(0)?, "tsMs": u(r.get(1)?),
                "timeSource": r.get::<_, String>(2)?, "severity": r.get::<_, String>(3)?,
                "code": r.get::<_, String>(4)?, "frameId": opt(5)?, "flowId": opt(6)?,
                "agentStartMs": u(r.get(7)?), "interfaceEpoch": u(r.get(8)?),
            }))
        });
        // Any limit that cut the page (rows, memory or deadline) leaves a
        // cursor at the last row kept, so the client can continue.
        if let Err(Stop::Limit(_)) = &result {
            body.next_cursor = body.rows.last().map(|last| Cursor {
                ts_ms: last["tsMs"].as_u64().unwrap_or(0),
                agent_start_ms: last["agentStartMs"].as_u64().unwrap_or(0),
                id: last["id"].as_str().unwrap_or_default().to_string(),
            });
        }
        result
    }
}

fn rollup_kind(source: Source) -> &'static str {
    match source {
        Source::Conversation => "conversation",
        _ => "endpoint",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query::limits::Limits;

    #[test]
    fn a_panicking_statement_does_not_hang_its_watchdog() {
        let conn = Connection::open_in_memory().unwrap();
        let mut guard = Guard::new(&Limits::default(), Instant::now());
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut run = Run {
                conn: &conn,
                guard: &mut guard,
                cancel: None,
            };
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                run.watched(|_, _| -> Result<(), Stop> { panic!("statement panicked") })
            }));
            let _ = tx.send(outcome.is_err());
        });
        // The 2 s statement deadline passes; the watchdog must still stop.
        let panicked = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("watched() never returned after a panic");
        assert!(panicked);
    }
}
