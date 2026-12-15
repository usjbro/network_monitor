//! KAN-226 (spec "Statistics"): derived latency statistics. Nearest-rank
//! percentiles, as `transaction.rs`; median, p95 and loss ratio need at
//! least `MIN_SAMPLES` of their quantity, otherwise they are left out
//! rather than estimated.

use serde::Serialize;

use crate::transaction::nearest_rank;

/// Fewest samples of one quantity a derived statistic may be computed from.
/// A kind may raise this, never lower it.
pub const MIN_SAMPLES: usize = 3;

/// Shared with KAN-210/KAN-215: how complete a summary is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Completeness {
    Complete,
    Partial,
    InsufficientSamples,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LatencySummary {
    pub status: Completeness,
    pub answered: u32,
    pub unanswered: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loss_ratio: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_us: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub median_us: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p95_us: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_us: Option<u64>,
}

/// Summarizes round-trip times in microseconds; `None` is an unanswered
/// attempt. Min and max are observations and always reported; median and
/// p95 need `MIN_SAMPLES` answered values, the loss ratio `MIN_SAMPLES`
/// attempts.
pub fn summarize_latency(rtts_us: &[Option<u64>]) -> LatencySummary {
    let mut answered: Vec<u64> = rtts_us.iter().flatten().copied().collect();
    answered.sort_unstable();
    let unanswered = rtts_us.len() - answered.len();
    let enough_answered = answered.len() >= MIN_SAMPLES;
    LatencySummary {
        status: if enough_answered {
            Completeness::Complete
        } else {
            Completeness::InsufficientSamples
        },
        answered: answered.len() as u32,
        unanswered: unanswered as u32,
        loss_ratio: (rtts_us.len() >= MIN_SAMPLES)
            .then(|| unanswered as f64 / rtts_us.len() as f64),
        min_us: answered.first().copied(),
        median_us: if enough_answered {
            nearest_rank(&answered, 50)
        } else {
            None
        },
        p95_us: if enough_answered {
            nearest_rank(&answered, 95)
        } else {
            None
        },
        max_us: answered.last().copied(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nearest_rank_matches_transaction_rs() {
        let s = summarize_latency(&[Some(10), Some(20), Some(30), Some(40), Some(50)]);
        assert_eq!(s.status, Completeness::Complete);
        assert_eq!(
            (s.min_us, s.median_us, s.p95_us, s.max_us),
            (Some(10), Some(30), Some(50), Some(50))
        );
    }

    #[test]
    fn below_three_samples_is_insufficient() {
        let s = summarize_latency(&[Some(10), Some(20)]);
        assert_eq!(s.status, Completeness::InsufficientSamples);
        assert_eq!((s.median_us, s.p95_us, s.loss_ratio), (None, None, None));
        assert_eq!((s.min_us, s.max_us), (Some(10), Some(20)));
        assert_eq!(
            summarize_latency(&[Some(10), None]).status,
            Completeness::InsufficientSamples
        );
    }

    #[test]
    fn loss_counts_unanswered() {
        let s = summarize_latency(&[Some(1), None, Some(2), None]);
        assert_eq!((s.answered, s.unanswered), (2, 2));
        assert_eq!(s.loss_ratio, Some(0.5));
    }

    #[test]
    fn percentiles_use_answered_only() {
        let s = summarize_latency(&[Some(5), None, Some(7), Some(9)]);
        assert_eq!(s.median_us, Some(7));
    }
}
