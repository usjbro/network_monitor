//! The coverage block every answer carries (baseline, "Coverage"; spec,
//! "Every answer carries"): what the range holds and what it doesn't.

use crate::query::limits::{Guard, Stop, ROW_BYTES};
use crate::query::request::Range;
use rusqlite::{params, Connection};
use serde::Serialize;

const MIN: u64 = 60_000;
/// Each list is cut here; `truncated` says so.
pub const MAX_LIST: usize = 1_000;

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Span {
    pub from_ms: u64,
    pub to_ms: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Affected {
    pub from_ms: u64,
    pub to_ms: u64,
    pub ticks_skipped: u64,
    pub stream_dropped: u64,
    pub capture_dropped: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Gap {
    pub from_ms: u64,
    pub to_ms: Option<u64>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Epoch {
    pub agent_start_ms: u64,
    pub from_ms: u64,
    pub filter: Option<String>,
    pub snaplen: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CapRemoval {
    pub before_ms: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Coverage {
    pub from_ms: u64,
    pub to_ms: u64,
    pub minutes: u64,
    pub minutes_with_data: u64,
    pub missing: Vec<Span>,
    pub affected: Vec<Affected>,
    pub gaps: Vec<Gap>,
    pub config_epochs: Vec<Epoch>,
    pub config_unknown: Vec<Span>,
    pub cap_removals: Vec<CapRemoval>,
    pub truncated: bool,
    /// No missing or affected minutes, gaps, configuration change or
    /// unknown configuration, or cap removal (plan decision 4).
    pub complete: bool,
}

/// One minute's health across its rows (an agent restart can give two).
#[derive(Default)]
struct Minute {
    present: bool,
    ticks_skipped: u64,
    stream_dropped: u64,
    lossy: bool,
    capture_dropped: u64,
    config_unknown: bool,
}

fn n(v: u64) -> i64 {
    v.min(i64::MAX as u64) as i64
}

fn u(v: i64) -> u64 {
    v.max(0) as u64
}

/// The capture drop counter at the run's last minute before `minute_ms`,
/// or 0 if the run has no earlier minute.
fn run_drops_before(conn: &Connection, agent_start: u64, minute_ms: u64) -> Result<u64, Stop> {
    let mut s = conn.prepare_cached(
        "SELECT coalesce(dropped, 0) + coalesce(if_dropped, 0) FROM minute_health
         WHERE agent_start_ms = ?1 AND minute_ms < ?2 ORDER BY minute_ms DESC LIMIT 1",
    )?;
    let mut rows = s.query(params![n(agent_start), n(minute_ms)])?;
    Ok(match rows.next()? {
        Some(row) => u(row.get(0)?),
        None => 0,
    })
}

pub fn coverage(conn: &Connection, range: Range, guard: &mut Guard) -> Result<Coverage, Stop> {
    let start = range.from_ms / MIN * MIN;
    let minutes = (range.to_ms - start).div_ceil(MIN);
    let mut by_minute: Vec<Minute> = (0..minutes).map(|_| Minute::default()).collect();

    // One ordered scan, starting a minute early so a capture-drop counter
    // can be compared with the minute before the range.
    {
        let mut s = conn.prepare_cached(
            "SELECT minute_ms, agent_start_ms, ticks_skipped, stream_dropped, lossy,
                    coalesce(dropped, 0) + coalesce(if_dropped, 0), config_epoch IS NULL
             FROM minute_health WHERE minute_ms >= ?1 AND minute_ms < ?2
             ORDER BY agent_start_ms, minute_ms",
        )?;
        let mut rows = s.query(params![n(start.saturating_sub(MIN)), n(range.to_ms)])?;
        let mut previous: Option<(u64, u64)> = None; // (agent start, drop counter)
        while let Some(row) = rows.next()? {
            guard.charge(ROW_BYTES)?;
            let minute_ms = u(row.get(0)?);
            let agent_start = u(row.get(1)?);
            let drops = u(row.get(5)?);
            let before = match previous {
                Some((a, before)) if a == agent_start => before,
                // A run's first row in the scan: compare with its last
                // earlier row, or with zero if it has none (the counters
                // start at zero with the agent).
                _ => run_drops_before(conn, agent_start, minute_ms)?,
            };
            let rose = drops.saturating_sub(before);
            previous = Some((agent_start, drops));
            if minute_ms < start {
                continue;
            }
            let m = &mut by_minute[((minute_ms - start) / MIN) as usize];
            m.present = true;
            m.ticks_skipped += u(row.get(2)?);
            m.stream_dropped += u(row.get(3)?);
            m.lossy |= row.get::<_, i64>(4)? != 0;
            m.capture_dropped += rose;
            m.config_unknown |= row.get::<_, i64>(6)? != 0;
        }
    }

    let mut truncated = false;
    let mut push = |list_len: usize| {
        if list_len >= MAX_LIST {
            truncated = true;
            false
        } else {
            true
        }
    };
    let mut missing: Vec<Span> = Vec::new();
    let mut unknown: Vec<Span> = Vec::new();
    let mut affected: Vec<Affected> = Vec::new();
    let mut with_data = 0;
    for (i, m) in by_minute.iter().enumerate() {
        let from_ms = start + i as u64 * MIN;
        let to_ms = from_ms + MIN;
        if m.present {
            with_data += 1;
        }
        extend(&mut missing, !m.present, from_ms, to_ms, &mut push);
        extend(
            &mut unknown,
            m.present && m.config_unknown,
            from_ms,
            to_ms,
            &mut push,
        );
        let hit = m.ticks_skipped > 0 || m.stream_dropped > 0 || m.lossy || m.capture_dropped > 0;
        if hit {
            let len = affected.len();
            match affected.last_mut() {
                Some(last) if last.to_ms == from_ms => {
                    last.to_ms = to_ms;
                    last.ticks_skipped += m.ticks_skipped;
                    last.stream_dropped += m.stream_dropped;
                    last.capture_dropped += m.capture_dropped;
                }
                _ => {
                    if push(len) {
                        affected.push(Affected {
                            from_ms,
                            to_ms,
                            ticks_skipped: m.ticks_skipped,
                            stream_dropped: m.stream_dropped,
                            capture_dropped: m.capture_dropped,
                        });
                    }
                }
            }
        }
    }

    let mut gaps = Vec::new();
    {
        let mut s = conn.prepare_cached(
            "SELECT from_ms, to_ms, reason FROM gap
             WHERE from_ms < ?2 AND (to_ms IS NULL OR to_ms > ?1)
             ORDER BY from_ms, reason LIMIT ?3",
        )?;
        let mut rows = s.query(params![
            n(range.from_ms),
            n(range.to_ms),
            (MAX_LIST + 1) as i64
        ])?;
        while let Some(row) = rows.next()? {
            let reason: String = row.get(2)?;
            guard.charge(ROW_BYTES + reason.len())?;
            if !push(gaps.len()) {
                break;
            }
            gaps.push(Gap {
                from_ms: u(row.get(0)?),
                to_ms: row.get::<_, Option<i64>>(1)?.map(u),
                reason,
            });
        }
    }

    let mut config_epochs = Vec::new();
    {
        // Epochs in force at some minute of the range, for agent runs that
        // have a minute in it.
        let mut s = conn.prepare_cached(
            "SELECT agent_start_ms, from_ms, filter, snaplen FROM config_epoch AS e
             WHERE from_ms < ?2
               AND NOT EXISTS (SELECT 1 FROM config_epoch AS l
                   WHERE l.agent_start_ms = e.agent_start_ms
                     AND l.from_ms > e.from_ms AND l.from_ms <= ?1)
               AND agent_start_ms IN (SELECT agent_start_ms FROM minute_health
                   WHERE minute_ms >= ?1 AND minute_ms < ?2)
             ORDER BY from_ms, agent_start_ms LIMIT ?3",
        )?;
        let mut rows = s.query(params![n(start), n(range.to_ms), (MAX_LIST + 1) as i64])?;
        while let Some(row) = rows.next()? {
            let filter: Option<String> = row.get(2)?;
            guard.charge(ROW_BYTES + filter.as_ref().map_or(0, String::len))?;
            if !push(config_epochs.len()) {
                break;
            }
            config_epochs.push(Epoch {
                agent_start_ms: u(row.get(0)?),
                from_ms: u(row.get(1)?),
                filter,
                snaplen: u(row.get(3)?),
            });
        }
    }

    let mut cap_removals = Vec::new();
    {
        let mut s = conn.prepare_cached(
            "SELECT text FROM note WHERE text LIKE 'history before % removed: cap' ORDER BY at_ms",
        )?;
        let mut rows = s.query([])?;
        while let Some(row) = rows.next()? {
            let text: String = row.get(0)?;
            guard.charge(ROW_BYTES + text.len())?;
            let before = text
                .strip_prefix("history before ")
                .and_then(|t| t.strip_suffix(" removed: cap"))
                .and_then(|t| t.parse::<u64>().ok());
            if let Some(before_ms) = before.filter(|&b| b > range.from_ms) {
                if !push(cap_removals.len()) {
                    break;
                }
                cap_removals.push(CapRemoval { before_ms });
            }
        }
    }

    let config_changes = {
        let mut seen: Vec<(&Option<String>, u64)> = Vec::new();
        for e in &config_epochs {
            if !seen.contains(&(&e.filter, e.snaplen)) {
                seen.push((&e.filter, e.snaplen));
            }
        }
        seen.len() > 1
    };
    let complete = missing.is_empty()
        && affected.is_empty()
        && gaps.is_empty()
        && !config_changes
        && unknown.is_empty()
        && cap_removals.is_empty()
        && !truncated;
    Ok(Coverage {
        from_ms: range.from_ms,
        to_ms: range.to_ms,
        minutes,
        minutes_with_data: with_data,
        missing,
        affected,
        gaps,
        config_epochs,
        config_unknown: unknown,
        cap_removals,
        truncated,
        complete,
    })
}

/// Adds a minute to the last run if it continues it, else starts a run.
fn extend(
    list: &mut Vec<Span>,
    hit: bool,
    from_ms: u64,
    to_ms: u64,
    push: &mut impl FnMut(usize) -> bool,
) {
    if !hit {
        return;
    }
    let len = list.len();
    match list.last_mut() {
        Some(last) if last.to_ms == from_ms => last.to_ms = to_ms,
        _ => {
            if push(len) {
                list.push(Span { from_ms, to_ms });
            }
        }
    }
}
