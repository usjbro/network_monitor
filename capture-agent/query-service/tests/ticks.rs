use netmon_query::feed::{Connection, GapReason};
use netmon_query::ticks::{Assembler, Item, MAX_TICK_BYTES};
use netmon_query::wire::{parse_line, FeedEvent};

fn ev(line: &str) -> Connection {
    Connection::Event(parse_line(line).unwrap(), line.len() + 1)
}

fn begin(tick: u64, epoch: u64, at: u64) -> Connection {
    ev(&format!(
        r#"{{"type":"tick_begin","tick":{tick},"interfaceEpoch":{epoch},"agentTimeMs":{at}}}"#
    ))
}

fn end(tick: u64) -> Connection {
    ev(&format!(r#"{{"type":"tick_end","tick":{tick}}}"#))
}

fn status() -> Connection {
    ev(
        r#"{"type":"agent_status","status":{"interface":"en0","capturing":true,"mode":"live","directionAttributionUnavailable":false}}"#,
    )
}

fn service() -> Connection {
    ev(r#"{"type":"service_time_update","summaries":[]}"#)
}

fn finding() -> Connection {
    ev(
        r#"{"type":"finding","finding":{"id":"f","timestamp":"1","severity":"note","code":"retransmission","summary":"TCP retransmission"}}"#,
    )
}

fn delivery() -> Connection {
    ev(r#"{"type":"delivery_status","stateTicksSkipped":0,"streamEventsDropped":0,"sinceMs":0}"#)
}

fn interface_changed(epoch: u64) -> Connection {
    ev(&format!(
        r#"{{"type":"interface_changed","interface":{{"name":"en1","ipAddress":"192.0.2.1"}},"interfaceEpoch":{epoch}}}"#
    ))
}

fn connected(start: u64) -> Connection {
    Connection::Connected {
        agent_start_ms: start,
    }
}

fn feed(asm: &mut Assembler, items: Vec<Connection>) -> Vec<Item> {
    items.into_iter().flat_map(|c| asm.push(c)).collect()
}

fn ticks(items: &[Item]) -> Vec<u64> {
    items
        .iter()
        .filter_map(|i| match i {
            Item::Tick(t) => Some(t.tick),
            _ => None,
        })
        .collect()
}

fn gaps(items: &[Item]) -> Vec<GapReason> {
    items
        .iter()
        .filter_map(|i| match i {
            Item::Gap { reason, .. } => Some(*reason),
            _ => None,
        })
        .collect()
}

#[test]
fn complete_tick_is_emitted_once() {
    let mut asm = Assembler::new();
    let out = feed(
        &mut asm,
        vec![connected(5), begin(1, 0, 60_000), status(), end(1)],
    );
    assert!(matches!(out[0], Item::Connected { agent_start_ms: 5 }));
    let Item::Tick(tick) = &out[1] else {
        panic!("{out:?}")
    };
    assert_eq!(
        (
            tick.agent_start_ms,
            tick.tick,
            tick.interface_epoch,
            tick.agent_time_ms
        ),
        (5, 1, 0, 60_000)
    );
    assert_eq!(tick.state.len(), 1);
    assert_eq!(out.len(), 2);
}

#[test]
fn tick_without_end_is_dropped_as_gap() {
    let mut asm = Assembler::new();
    let out = feed(
        &mut asm,
        vec![
            connected(5),
            begin(1, 0, 60_000),
            status(),
            begin(2, 0, 61_000),
            end(2),
        ],
    );
    assert_eq!(ticks(&out), [2]);
    assert_eq!(gaps(&out), [GapReason::IncompleteTick]);
}

#[test]
fn mismatched_tick_end_is_a_gap() {
    let mut asm = Assembler::new();
    let out = feed(&mut asm, vec![connected(5), begin(1, 0, 60_000), end(2)]);
    assert!(ticks(&out).is_empty());
    assert_eq!(gaps(&out), [GapReason::IncompleteTick]);
}

#[test]
fn stream_lines_inside_a_tick_apply_and_tick_still_completes() {
    let mut asm = Assembler::new();
    let out = feed(
        &mut asm,
        vec![
            connected(5),
            begin(1, 0, 60_000),
            status(),
            finding(),
            delivery(),
            service(),
            end(1),
        ],
    );
    let kinds: Vec<&str> = out
        .iter()
        .map(|i| match i {
            Item::Connected { .. } => "connected",
            Item::Stream {
                event: FeedEvent::Finding { .. },
                at_ms: 60_000,
                ..
            } => "finding",
            Item::Stream {
                event: FeedEvent::DeliveryStatus { .. },
                ..
            } => "delivery",
            Item::Tick(t) if t.state.len() == 2 => "tick",
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(kinds, ["connected", "finding", "delivery", "tick"]);
}

#[test]
fn stale_epoch_tick_is_dropped_after_interface_changed() {
    let mut asm = Assembler::new();
    let out = feed(
        &mut asm,
        vec![
            connected(5),
            interface_changed(3),
            begin(1, 2, 60_000),
            status(),
            end(1),
            begin(2, 3, 61_000),
            end(2),
        ],
    );
    assert_eq!(ticks(&out), [2]);
    assert!(gaps(&out).is_empty());
}

#[test]
fn reconnect_resets_epoch_knowledge() {
    let mut asm = Assembler::new();
    feed(&mut asm, vec![connected(5), interface_changed(3)]);
    let out = feed(&mut asm, vec![connected(6), begin(1, 1, 60_000), end(1)]);
    assert_eq!(ticks(&out), [1]);
}

#[test]
fn oversized_tick_is_a_gap() {
    let mut asm = Assembler::new();
    let mut items = vec![connected(5), begin(1, 0, 60_000)];
    let Connection::Event(event, _) = status() else {
        unreachable!()
    };
    // Two state lines that claim half the limit each, plus the framing.
    items.push(Connection::Event(event.clone(), MAX_TICK_BYTES / 2));
    items.push(Connection::Event(event, MAX_TICK_BYTES / 2));
    items.push(end(1));
    let out = feed(&mut asm, items);
    assert!(ticks(&out).is_empty());
    assert_eq!(gaps(&out), [GapReason::TickTooLarge]);
}

#[test]
fn disconnect_gap_starts_at_last_agent_time() {
    let mut asm = Assembler::new();
    let out = feed(
        &mut asm,
        vec![
            connected(5),
            begin(1, 0, 60_000),
            end(1),
            begin(2, 0, 61_000),
            Connection::Disconnected {
                reason: GapReason::Disconnected,
            },
        ],
    );
    let gap = out.iter().find_map(|i| match i {
        Item::Gap {
            reason: GapReason::Disconnected,
            from_ms,
            to_ms,
        } => Some((*from_ms, *to_ms)),
        _ => None,
    });
    assert_eq!(gap, Some((61_000, None)));
}

#[test]
fn stream_before_a_connections_first_tick_takes_that_ticks_time() {
    let mut a = Assembler::new();
    a.push(Connection::Connected { agent_start_ms: 1 });
    a.push(begin(1, 0, 5_000));
    a.push(end(1));
    // A new connection: the agent sends capture_config before any tick.
    a.push(Connection::Connected { agent_start_ms: 2 });
    let early = a.push(ev(
        r#"{"type":"capture_config","config":{"filter":"tcp","snaplen":65535}}"#,
    ));
    assert!(
        early.is_empty(),
        "held until the first tick's time is known"
    );
    let items = a.push(begin(7, 0, 900_000));
    assert!(
        matches!(
            items.as_slice(),
            [Item::Stream {
                agent_start_ms: 2,
                at_ms: 900_000,
                ..
            }]
        ),
        "{items:?}"
    );
}

#[test]
fn early_stream_events_are_bounded_in_bytes() {
    let mut a = Assembler::new();
    a.push(Connection::Connected { agent_start_ms: 1 });
    // Four findings claiming 3 MiB each: more than MAX_TICK_BYTES in all.
    for i in 0..4 {
        let line = format!(
            r#"{{"type":"finding","finding":{{"id":"f{i}","timestamp":"1","severity":"note","code":"x","summary":"x"}}}}"#
        );
        a.push(Connection::Event(
            parse_line(&line).unwrap(),
            3 * 1024 * 1024,
        ));
    }
    let items = a.push(begin(1, 0, 5_000));
    let ids: Vec<String> = items
        .iter()
        .filter_map(|i| match i {
            Item::Stream {
                event: FeedEvent::Finding { finding },
                ..
            } => Some(finding.id.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        ids,
        ["f2", "f3"],
        "oldest dropped to stay under {MAX_TICK_BYTES} bytes"
    );
}

#[test]
fn disconnect_before_any_tick_emits_no_gap() {
    let mut a = Assembler::new();
    a.push(Connection::Connected { agent_start_ms: 1 });
    let items = a.push(Connection::Disconnected {
        reason: GapReason::Malformed,
    });
    assert!(items.is_empty(), "no tick time yet: {items:?}");
}

#[test]
fn skipped_line_inside_a_tick_drops_only_that_tick() {
    let mut a = Assembler::new();
    a.push(Connection::Connected { agent_start_ms: 1 });
    a.push(begin(1, 0, 5_000));
    a.push(Connection::Skipped(100));
    let items = a.push(end(1));
    assert!(
        matches!(
            items.as_slice(),
            [Item::Gap {
                reason: GapReason::TickTooLarge,
                from_ms: 5_000,
                ..
            }]
        ),
        "{items:?}"
    );
    a.push(begin(2, 0, 6_000));
    assert!(matches!(a.push(end(2)).as_slice(), [Item::Tick(_)]));
}

fn finalized() -> Connection {
    ev(&format!(
        r#"{{"type":"capture_file_finalized","runId":"r","segment":1,"bytes":4096,"sha256":"{}","packets":2,"firstTsNs":"1","lastTsNs":"2","backpressureDrops":0,"reason":"rotated"}}"#,
        "a".repeat(64)
    ))
}

#[test]
fn a_finalized_file_is_a_stream_event_inside_or_outside_a_tick() {
    // KAN-327: the agent sends it from the writer thread, between or inside
    // ticks; it is never tick state.
    let mut asm = Assembler::new();
    let out = feed(
        &mut asm,
        vec![
            connected(5),
            begin(1, 0, 60_000),
            end(1),
            finalized(),
            begin(2, 0, 61_000),
            finalized(),
            end(2),
        ],
    );
    let streams: Vec<u64> = out
        .iter()
        .filter_map(|i| match i {
            Item::Stream {
                event: FeedEvent::CaptureFileFinalized(_),
                at_ms,
                ..
            } => Some(*at_ms),
            _ => None,
        })
        .collect();
    assert_eq!(streams, [60_000, 61_000]);
    for item in &out {
        if let Item::Tick(t) = item {
            assert!(t.state.is_empty(), "tick {} carried {:?}", t.tick, t.state);
        }
    }
}
