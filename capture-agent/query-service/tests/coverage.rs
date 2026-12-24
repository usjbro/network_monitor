mod common;

use common::TempDir;
use netmon_query::query::coverage::{coverage, Coverage};
use netmon_query::query::limits::{Guard, Limits};
use netmon_query::query::request::Range;
use netmon_query::store::{Batch, ConfigEpochRow, GapRow, HealthRow, NoteRow, Store};
use std::time::Instant;

const MIN: u64 = 60_000;
const T0: u64 = 1_766_000_000_000 / MIN * MIN;

fn health(minute: u64) -> HealthRow {
    HealthRow {
        minute_ms: T0 + minute * MIN,
        agent_start_ms: 1,
        ticks_seen: 60,
        config_epoch: Some(T0),
        received: Some(1000 * minute),
        dropped: Some(0),
        if_dropped: Some(0),
        ..HealthRow::default()
    }
}

fn epoch(from_minute: u64, filter: &str) -> ConfigEpochRow {
    ConfigEpochRow {
        agent_start_ms: 1,
        from_ms: T0 + from_minute * MIN,
        filter: Some(filter.into()),
        snaplen: 65535,
    }
}

fn store_with(dir: &TempDir, batch: Batch) -> Store {
    let mut store = Store::open(&dir.path().join("summaries.db")).unwrap();
    store.write(&batch).unwrap();
    store
}

fn clean(minutes: impl Iterator<Item = u64>) -> Batch {
    Batch {
        health: minutes.map(health).collect(),
        config_epochs: vec![epoch(0, "")],
        ..Batch::default()
    }
}

fn cover(store: &Store, from_minute: u64, to_minute: u64) -> Coverage {
    let limits = Limits::default();
    let mut guard = Guard::new(&limits, Instant::now());
    let range = Range {
        from_ms: T0 + from_minute * MIN,
        to_ms: T0 + to_minute * MIN,
    };
    coverage(store.connection(), range, &mut guard)
        .ok()
        .unwrap()
}

fn json(c: &Coverage) -> serde_json::Value {
    serde_json::to_value(c).unwrap()
}

fn run(from: u64, to: u64) -> serde_json::Value {
    serde_json::json!({"fromMs": T0 + from * MIN, "toMs": T0 + to * MIN})
}

#[test]
fn every_minute_present_and_clean_is_complete() {
    let dir = TempDir::new("cov");
    let store = store_with(&dir, clean(0..10));
    let c = json(&cover(&store, 0, 10));
    assert_eq!(c["minutes"], 10);
    assert_eq!(c["minutesWithData"], 10);
    assert_eq!(c["missing"], serde_json::json!([]));
    assert_eq!(c["affected"], serde_json::json!([]));
    assert_eq!(c["configEpochs"].as_array().unwrap().len(), 1);
    assert_eq!(c["complete"], true);
    assert_eq!(c["truncated"], false);
}

#[test]
fn missing_minutes_merge_into_runs() {
    let dir = TempDir::new("cov");
    let store = store_with(&dir, clean((0..3).chain(6..10)));
    let c = json(&cover(&store, 0, 10));
    assert_eq!(c["missing"], serde_json::json!([run(3, 6)]));
    assert_eq!(c["minutesWithData"], 7);
    assert_eq!(c["complete"], false);
}

#[test]
fn skipped_ticks_and_stream_drops_mark_affected() {
    let dir = TempDir::new("cov");
    let mut batch = clean(0..10);
    batch.health[4].ticks_skipped = 2;
    batch.health[5].stream_dropped = 3;
    batch.health[5].lossy = true;
    let store = store_with(&dir, batch);
    let c = json(&cover(&store, 0, 10));
    let affected = c["affected"].as_array().unwrap();
    assert_eq!(affected.len(), 1, "{affected:?}");
    assert_eq!(affected[0]["fromMs"], T0 + 4 * MIN);
    assert_eq!(affected[0]["toMs"], T0 + 6 * MIN);
    assert_eq!(affected[0]["ticksSkipped"], 2);
    assert_eq!(affected[0]["streamDropped"], 3);
    assert_eq!(c["complete"], false);
}

#[test]
fn capture_drop_counter_rising_marks_affected() {
    let dir = TempDir::new("cov");
    let mut batch = clean(0..4);
    batch.health[2].dropped = Some(5);
    batch.health[3].dropped = Some(5);
    let store = store_with(&dir, batch);
    let c = json(&cover(&store, 0, 4));
    let affected = c["affected"].as_array().unwrap();
    assert_eq!(affected.len(), 1, "{affected:?}");
    assert_eq!(affected[0]["fromMs"], T0 + 2 * MIN);
    assert_eq!(affected[0]["toMs"], T0 + 3 * MIN);
    assert_eq!(affected[0]["captureDropped"], 5);
}

#[test]
fn a_drop_just_before_the_range_is_measured_from_the_previous_minute() {
    let dir = TempDir::new("cov");
    let mut batch = clean(0..4);
    for h in &mut batch.health[1..] {
        h.dropped = Some(9);
    }
    let store = store_with(&dir, batch);
    // Minute 1 rose; the range starts at minute 2, where nothing rose.
    assert_eq!(
        json(&cover(&store, 2, 4))["affected"],
        serde_json::json!([])
    );
}

#[test]
fn gaps_and_cap_removals_overlapping_the_range_are_listed() {
    let dir = TempDir::new("cov");
    let mut batch = clean(0..10);
    batch.gaps = vec![
        GapRow {
            from_ms: T0 + 3 * MIN,
            to_ms: Some(T0 + 4 * MIN),
            reason: "disconnected",
            agent_start_ms: Some(1),
        },
        GapRow {
            from_ms: T0 + 8 * MIN,
            to_ms: None,
            reason: "ingest_behind",
            agent_start_ms: Some(1),
        },
        GapRow {
            from_ms: T0 + 20 * MIN,
            to_ms: Some(T0 + 21 * MIN),
            reason: "disconnected",
            agent_start_ms: Some(1),
        },
    ];
    batch.notes = vec![NoteRow {
        at_ms: T0 + 9 * MIN,
        text: format!("history before {} removed: cap", T0 + 2 * MIN),
    }];
    let store = store_with(&dir, batch);
    let c = json(&cover(&store, 0, 10));
    let gaps = c["gaps"].as_array().unwrap();
    assert_eq!(gaps.len(), 2, "{gaps:?}");
    assert_eq!(gaps[0]["reason"], "disconnected");
    assert_eq!(gaps[1]["toMs"], serde_json::Value::Null);
    assert_eq!(
        c["capRemovals"],
        serde_json::json!([{"beforeMs": T0 + 2 * MIN}])
    );
    assert_eq!(c["complete"], false);
}

#[test]
fn config_change_inside_range_lists_both_epochs() {
    let dir = TempDir::new("cov");
    let mut batch = clean(0..10);
    batch.config_epochs.push(epoch(5, "tcp"));
    batch.health[5].config_epoch = None;
    for h in &mut batch.health[6..] {
        h.config_epoch = Some(T0 + 5 * MIN);
    }
    let store = store_with(&dir, batch);
    let c = json(&cover(&store, 0, 10));
    let epochs = c["configEpochs"].as_array().unwrap();
    assert_eq!(epochs.len(), 2, "{epochs:?}");
    assert_eq!(epochs[1]["filter"], "tcp");
    assert_eq!(c["configUnknown"], serde_json::json!([run(5, 6)]));
    assert_eq!(c["complete"], false);
    // A range after the change sees only the epoch in force.
    let later = json(&cover(&store, 7, 10));
    assert_eq!(later["configEpochs"].as_array().unwrap().len(), 1);
}

#[test]
fn range_before_retention_is_all_missing_not_an_error() {
    let dir = TempDir::new("cov");
    let store = store_with(&dir, Batch::default());
    let c = json(&cover(&store, 0, 60));
    assert_eq!(c["minutes"], 60);
    assert_eq!(c["minutesWithData"], 0);
    assert_eq!(c["missing"], serde_json::json!([run(0, 60)]));
    assert_eq!(c["complete"], false);
}

#[test]
fn a_partial_minute_range_counts_its_minutes() {
    let dir = TempDir::new("cov");
    let store = store_with(&dir, clean(0..3));
    let limits = Limits::default();
    let mut guard = Guard::new(&limits, Instant::now());
    let range = Range {
        from_ms: T0 + 30_000,
        to_ms: T0 + 2 * MIN + 1,
    };
    let c = json(
        &coverage(store.connection(), range, &mut guard)
            .ok()
            .unwrap(),
    );
    assert_eq!(c["minutes"], 3);
    assert_eq!(c["minutesWithData"], 3);
}

#[test]
fn lists_are_cut_at_1000_and_say_so() {
    let dir = TempDir::new("cov");
    let store = store_with(&dir, clean((0..4002).step_by(2)));
    let c = json(&cover(&store, 0, 4002));
    assert_eq!(c["missing"].as_array().unwrap().len(), 1000);
    assert_eq!(c["truncated"], true);
}

#[test]
fn drops_in_an_agent_run_s_first_minute_mark_it_affected() {
    // The drop counters start at zero when the agent starts, so a run's
    // first stored minute rose by its whole value.
    let dir = TempDir::new("cov");
    let mut batch = clean(0..4);
    for h in &mut batch.health[2..] {
        h.agent_start_ms = 2;
        h.dropped = Some(4);
    }
    batch.config_epochs.push(ConfigEpochRow {
        agent_start_ms: 2,
        ..epoch(2, "")
    });
    let store = store_with(&dir, batch);
    let c = json(&cover(&store, 0, 4));
    let affected = c["affected"].as_array().unwrap();
    assert_eq!(affected.len(), 1, "{affected:?}");
    assert_eq!(affected[0]["fromMs"], T0 + 2 * MIN);
    assert_eq!(affected[0]["toMs"], T0 + 3 * MIN);
    assert_eq!(affected[0]["captureDropped"], 4);
    assert_eq!(c["complete"], false);
}

#[test]
fn a_run_s_drops_are_measured_from_its_last_earlier_minute_across_a_hole() {
    // Rows at minutes 0-1 and 5-6 of one run; a range from minute 5 compares
    // with minute 1, the run's last earlier row, not with zero.
    let dir = TempDir::new("cov");
    let mut batch = clean([0, 1, 5, 6].into_iter());
    for h in &mut batch.health {
        h.dropped = Some(3);
    }
    let store = store_with(&dir, batch);
    assert_eq!(
        json(&cover(&store, 5, 7))["affected"],
        serde_json::json!([])
    );
}
