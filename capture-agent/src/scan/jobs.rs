//! KAN-402: the scan jobs this agent knows about, newest last: those it
//! started and, since KAN-403, ended jobs reloaded from the scan store.
//! Bounded.

use std::collections::VecDeque;

use super::audit::AuditRecord;
use crate::wire::ScanJobJson;

/// Jobs kept; past this the oldest ended job is dropped first.
pub const MAX_JOBS: usize = 256;

/// A job's wire view and its `job_start` record, which its `job_end`
/// record repeats.
pub struct Job {
    pub json: ScanJobJson,
    pub audit: AuditRecord,
    /// Audit bytes reserved for this job's `job_end`.
    pub reserve: u64,
    /// Store bytes reserved for this job's store record (KAN-403).
    pub store_reserve: u64,
}

#[derive(Default)]
pub struct JobRegistry {
    jobs: VecDeque<Job>,
    next: u64,
}

impl JobRegistry {
    /// `sj-<agentStartMs>-<n>`, unique for this agent process, and never
    /// one a reloaded job already has (an agent restarted within the same
    /// millisecond).
    pub fn next_id(&mut self, agent_start_ms: u64) -> String {
        loop {
            let id = format!("sj-{agent_start_ms}-{}", self.next);
            self.next += 1;
            if self.get(&id).is_none() {
                return id;
            }
        }
    }

    /// Whether a new job fits: under [`MAX_JOBS`], or some job has ended
    /// and can make way. A live job is never dropped (its cancel and its
    /// `job_end` would be lost).
    pub fn has_room(&self) -> bool {
        self.jobs.len() < MAX_JOBS || self.jobs.iter().any(|j| j.json.state.is_terminal())
    }

    /// Adds `job`, dropping the oldest ended job if the registry is full.
    /// Starts check [`JobRegistry::has_room`] first; two that race past it
    /// may take the registry briefly over [`MAX_JOBS`] rather than drop a
    /// live job.
    pub fn insert(&mut self, job: Job) {
        if self.jobs.len() >= MAX_JOBS {
            if let Some(victim) = self.jobs.iter().position(|j| j.json.state.is_terminal()) {
                self.jobs.remove(victim);
            }
        }
        self.jobs.push_back(job);
    }

    pub fn get(&self, id: &str) -> Option<&Job> {
        self.jobs.iter().find(|j| j.json.id == id)
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut Job> {
        self.jobs.iter_mut().find(|j| j.json.id == id)
    }

    /// Drops ended jobs that ended before `cutoff_ms` (retention); a live
    /// job is never dropped.
    pub fn drop_ended_before(&mut self, cutoff_ms: u64) {
        self.jobs.retain(|j| {
            !j.json.state.is_terminal() || j.json.ended_at_ms.is_none_or(|at| at >= cutoff_ms)
        });
    }

    /// Oldest first.
    pub fn iter(&self) -> impl Iterator<Item = &Job> {
        self.jobs.iter()
    }

    pub fn len(&self) -> usize {
        self.jobs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.jobs.is_empty()
    }
}
