//! KAN-402: the scan jobs this agent process knows about, newest last.
//! Bounded and in memory only; the scan store (KAN-403) persists them.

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
}

#[derive(Default)]
pub struct JobRegistry {
    jobs: VecDeque<Job>,
    next: u64,
}

impl JobRegistry {
    /// `sj-<agentStartMs>-<n>`, unique for this agent process.
    pub fn next_id(&mut self, agent_start_ms: u64) -> String {
        let id = format!("sj-{agent_start_ms}-{}", self.next);
        self.next += 1;
        id
    }

    pub fn insert(&mut self, job: Job) {
        if self.jobs.len() >= MAX_JOBS {
            let victim = self
                .jobs
                .iter()
                .position(|j| j.json.state.is_terminal())
                .unwrap_or(0);
            self.jobs.remove(victim);
        }
        self.jobs.push_back(job);
    }

    pub fn get(&self, id: &str) -> Option<&Job> {
        self.jobs.iter().find(|j| j.json.id == id)
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut Job> {
        self.jobs.iter_mut().find(|j| j.json.id == id)
    }

    pub fn len(&self) -> usize {
        self.jobs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.jobs.is_empty()
    }
}
