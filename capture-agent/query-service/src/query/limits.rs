//! Per-query limits (baseline, "Limits by tier"): rows per page, a
//! deadline, working memory, and admission. Hitting one gives `partial`
//! with that limit, never a silent subset.

use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct Limits {
    pub max_rows: usize,
    pub max_bytes: usize,
    pub deadline: Duration,
    /// One statement (one implicit read transaction) at most this long, so
    /// WAL checkpoints aren't held up (plan decision 3).
    pub statement: Duration,
    pub running: usize,
    pub queued: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            max_rows: 10_000,
            max_bytes: 64 * 1024 * 1024,
            deadline: Duration::from_secs(5),
            statement: Duration::from_secs(2),
            running: 4,
            queued: 32,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limit {
    Rows,
    Deadline,
    Memory,
}

impl Limit {
    pub fn as_str(self) -> &'static str {
        match self {
            Limit::Rows => "rows",
            Limit::Deadline => "deadline",
            Limit::Memory => "memory",
        }
    }
}

/// Why a query stopped early.
#[derive(Debug)]
pub enum Stop {
    Limit(Limit),
    Sql(rusqlite::Error),
}

impl From<rusqlite::Error> for Stop {
    fn from(e: rusqlite::Error) -> Stop {
        match e {
            // An interrupt only ever comes from the statement or query deadline.
            rusqlite::Error::SqliteFailure(f, _)
                if f.code == rusqlite::ErrorCode::OperationInterrupted =>
            {
                Stop::Limit(Limit::Deadline)
            }
            e => Stop::Sql(e),
        }
    }
}

impl From<Limit> for Stop {
    fn from(limit: Limit) -> Stop {
        Stop::Limit(limit)
    }
}

/// Counts one query's result rows and the memory it has materialized.
pub struct Guard {
    max_rows: usize,
    max_bytes: usize,
    deadline: Instant,
    statement: Duration,
    rows: usize,
    bytes: usize,
}

/// The estimated in-memory size of a row with no strings.
pub const ROW_BYTES: usize = 64;

impl Guard {
    pub fn new(limits: &Limits, started: Instant) -> Guard {
        Guard {
            max_rows: limits.max_rows,
            max_bytes: limits.max_bytes,
            deadline: started + limits.deadline,
            statement: limits.statement,
            rows: 0,
            bytes: 0,
        }
    }

    /// Counts `bytes` more of materialized memory; also checks the deadline.
    pub fn charge(&mut self, bytes: usize) -> Result<(), Limit> {
        if Instant::now() >= self.deadline {
            return Err(Limit::Deadline);
        }
        self.bytes = self.bytes.saturating_add(bytes);
        if self.bytes > self.max_bytes {
            return Err(Limit::Memory);
        }
        Ok(())
    }

    /// Counts one more result row against the page limit. Called before the
    /// row is kept, so the row that would exceed it is the one refused.
    pub fn row(&mut self) -> Result<(), Limit> {
        if self.rows >= self.max_rows {
            return Err(Limit::Rows);
        }
        self.rows += 1;
        Ok(())
    }

    /// When a statement starting now must be interrupted.
    pub fn statement_deadline(&self) -> Instant {
        (Instant::now() + self.statement).min(self.deadline)
    }

    pub fn deadline(&self) -> Instant {
        self.deadline
    }
}
