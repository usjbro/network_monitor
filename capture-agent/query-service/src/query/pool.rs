//! Read-only connections for queries; the ingest thread keeps the one
//! writer. WAL lets these read while it writes.

use rusqlite::{Connection, OpenFlags};
use std::ops::Deref;
use std::path::Path;
use std::sync::{Condvar, Mutex};

pub struct Pool {
    free: Mutex<Vec<Connection>>,
    returned: Condvar,
}

pub struct PooledConn<'a> {
    pool: &'a Pool,
    conn: Option<Connection>,
}

impl Pool {
    pub fn open(path: &Path, size: usize) -> rusqlite::Result<Pool> {
        let mut free = Vec::with_capacity(size);
        for _ in 0..size {
            let conn = Connection::open_with_flags(
                path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            // A page cache of at most 8 MiB per connection (plan decision 8).
            conn.execute_batch("PRAGMA query_only = 1; PRAGMA cache_size = -8192;")?;
            conn.busy_timeout(std::time::Duration::from_secs(1))?;
            free.push(conn);
        }
        Ok(Pool {
            free: Mutex::new(free),
            returned: Condvar::new(),
        })
    }

    /// Waits for a free connection.
    pub fn get(&self) -> PooledConn<'_> {
        let mut free = self.free.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            if let Some(conn) = free.pop() {
                return PooledConn {
                    pool: self,
                    conn: Some(conn),
                };
            }
            free = self.returned.wait(free).unwrap_or_else(|p| p.into_inner());
        }
    }
}

impl Deref for PooledConn<'_> {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        self.conn.as_ref().expect("held until drop")
    }
}

impl Drop for PooledConn<'_> {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            let mut free = self.pool.free.lock().unwrap_or_else(|p| p.into_inner());
            free.push(conn);
            self.pool.returned.notify_one();
        }
    }
}
