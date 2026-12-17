//! KAN-226 (spec "Store"): recent sessions in agent memory. Kept 72 h after
//! they end, capped at 1,000 sessions or 64 MiB (estimated), oldest first.
//! Running and queued sessions are never evicted, and every eviction is
//! counted so a missing session is explained, not silent. An agent restart
//! empties the store; durable history is KAN-326's query service.

use serde::Serialize;

use super::session::{Sample, Session, SessionId};

/// KAN-210 retention class (`docs/data-model.md`).
pub const RETENTION: crate::model::RetentionClass = crate::model::RetentionClass::Live;

pub const DEFAULT_MAX_SESSIONS: usize = 1_000;
pub const DEFAULT_MAX_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_TTL_MS: u64 = 72 * 60 * 60 * 1_000;
/// Largest page `list` returns, whatever the caller asks for.
pub const MAX_LIST: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoreStats {
    pub sessions: usize,
    pub est_bytes: usize,
    pub evicted_expired: u64,
    pub evicted_cap: u64,
}

/// A session's estimated memory cost: its serialized length. Good enough to
/// enforce the cap, which bounds memory, not exact bytes.
pub fn estimated_size(s: &Session) -> usize {
    serde_json::to_vec(s).map(|v| v.len()).unwrap_or(0)
}

struct Entry {
    session: Session,
    size: usize,
}

pub struct Store {
    /// Insertion order, oldest first.
    entries: Vec<Entry>,
    max_sessions: usize,
    max_bytes: usize,
    ttl_ms: u64,
    est_bytes: usize,
    evicted_expired: u64,
    evicted_cap: u64,
}

impl Store {
    pub fn new(max_sessions: usize, max_bytes: usize, ttl_ms: u64) -> Store {
        Store {
            entries: Vec::new(),
            max_sessions,
            max_bytes,
            ttl_ms,
            est_bytes: 0,
            evicted_expired: 0,
            evicted_cap: 0,
        }
    }

    pub fn default_limits() -> Store {
        Store::new(DEFAULT_MAX_SESSIONS, DEFAULT_MAX_BYTES, DEFAULT_TTL_MS)
    }

    pub fn insert(&mut self, session: Session, now_ms: u64) {
        let size = estimated_size(&session);
        self.est_bytes += size;
        self.entries.push(Entry { session, size });
        self.evict(now_ms);
    }

    pub fn get(&self, id: &SessionId) -> Option<&Session> {
        self.entries
            .iter()
            .find(|e| &e.session.id == id)
            .map(|e| &e.session)
    }

    /// Changes a session in place and re-estimates its size, so the byte cap
    /// stays true as samples arrive. Returns false for an unknown ID.
    pub fn update(&mut self, id: &SessionId, now_ms: u64, f: impl FnOnce(&mut Session)) -> bool {
        let Some(entry) = self.entries.iter_mut().find(|e| &e.session.id == id) else {
            return false;
        };
        f(&mut entry.session);
        let size = estimated_size(&entry.session);
        self.est_bytes = self.est_bytes - entry.size + size;
        entry.size = size;
        self.evict(now_ms);
        true
    }

    /// Appends a sample to a running or queued session, growing its size
    /// estimate by the sample alone rather than re-serializing the session.
    /// Returns the stored sample, or `None` for an unknown or ended session
    /// or one at its sample cap.
    pub fn push_sample(
        &mut self,
        id: &SessionId,
        value: serde_json::Value,
        now_ms: u64,
    ) -> Option<Sample> {
        let entry = self.entries.iter_mut().find(|e| &e.session.id == id)?;
        if entry.session.state.is_terminal() {
            return None;
        }
        let seq = entry.session.push_sample(value, now_ms)?;
        let sample = entry.session.samples.get(seq as usize).cloned()?;
        // The sample's JSON plus a separating comma.
        let grown = serde_json::to_vec(&sample)
            .map(|v| v.len() + 1)
            .unwrap_or(0);
        entry.size += grown;
        self.est_bytes += grown;
        Some(sample)
    }

    /// Newest first, queued at or after `since_ms`, at most `MAX_LIST`.
    pub fn list(&self, since_ms: Option<u64>, limit: usize) -> Vec<&Session> {
        self.entries
            .iter()
            .rev()
            .map(|e| &e.session)
            .filter(|s| since_ms.is_none_or(|since| s.queued_at_ms >= since))
            .take(limit.min(MAX_LIST))
            .collect()
    }

    pub fn evict(&mut self, now_ms: u64) {
        let ttl = self.ttl_ms;
        let before = self.entries.len();
        let mut freed = 0;
        self.entries.retain(|e| {
            let expired = e.session.state.is_terminal()
                && e.session
                    .ended_at_ms
                    .is_some_and(|end| now_ms >= end.saturating_add(ttl));
            if expired {
                freed += e.size;
            }
            !expired
        });
        self.est_bytes -= freed;
        self.evicted_expired += (before - self.entries.len()) as u64;

        // Cap: drop the oldest finished sessions until both limits hold.
        let mut i = 0;
        while (self.entries.len() > self.max_sessions || self.est_bytes > self.max_bytes)
            && i < self.entries.len()
        {
            if self.entries[i].session.state.is_terminal() {
                let e = self.entries.remove(i);
                self.est_bytes -= e.size;
                self.evicted_cap += 1;
            } else {
                i += 1;
            }
        }
    }

    pub fn stats(&self) -> StoreStats {
        StoreStats {
            sessions: self.entries.len(),
            est_bytes: self.est_bytes,
            evicted_expired: self.evicted_expired,
            evicted_cap: self.evicted_cap,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::measurement::{Provenance, Session, State};

    const H: u64 = 3_600_000;

    fn ended(at: u64) -> Session {
        let mut s = Session::new(
            "test",
            1,
            "127.0.0.1",
            serde_json::json!({}),
            at,
            Provenance::new(0, None),
        );
        s.transition(State::Running, None, at).unwrap();
        s.transition(State::Completed, None, at).unwrap();
        s
    }

    #[test]
    fn expires_72h_after_end() {
        let mut store = Store::new(1_000, usize::MAX, 72 * H);
        let s = ended(1_000);
        let id = s.id.clone();
        store.insert(s, 1_000);
        store.evict(1_000 + 72 * H - 1);
        assert!(store.get(&id).is_some());
        store.evict(1_000 + 72 * H);
        assert!(store.get(&id).is_none());
        assert_eq!(store.stats().evicted_expired, 1);
    }

    #[test]
    fn cap_evicts_oldest_first() {
        let mut store = Store::new(3, usize::MAX, 72 * H);
        let ids: Vec<_> = (0..4)
            .map(|i| {
                let s = ended(i);
                let id = s.id.clone();
                store.insert(s, i);
                id
            })
            .collect();
        assert!(store.get(&ids[0]).is_none());
        assert!(ids[1..].iter().all(|id| store.get(id).is_some()));
        assert_eq!(store.stats().evicted_cap, 1);
    }

    #[test]
    fn byte_cap_evicts_oldest_first() {
        let one = estimated_size(&ended(0));
        let mut store = Store::new(1_000, one * 2 + one / 2, 72 * H);
        let ids: Vec<_> = (0..3)
            .map(|i| {
                let s = ended(i);
                let id = s.id.clone();
                store.insert(s, i);
                id
            })
            .collect();
        assert!(store.get(&ids[0]).is_none());
        assert!(store.get(&ids[2]).is_some());
        assert!(store.stats().est_bytes <= one * 2 + one / 2);
    }

    #[test]
    fn running_sessions_are_never_evicted() {
        let mut store = Store::new(1, usize::MAX, 72 * H);
        let mut running = Session::new(
            "test",
            1,
            "127.0.0.1",
            serde_json::json!({}),
            0,
            Provenance::new(0, None),
        );
        running.transition(State::Running, None, 0).unwrap();
        let id = running.id.clone();
        store.insert(running, 0);
        store.insert(ended(1), 1);
        store.evict(1_000 * H);
        assert!(store.get(&id).is_some());
    }

    #[test]
    fn list_clamps_limit_and_handles_future_since() {
        let mut store = Store::new(1_000, usize::MAX, 72 * H);
        for i in 0..150 {
            store.insert(ended(i), i);
        }
        let all = store.list(None, 500);
        assert_eq!(all.len(), 100);
        assert!(all[0].queued_at_ms >= all[1].queued_at_ms, "newest first");
        assert!(store.list(Some(10_000_000), 10).is_empty());
    }
}
