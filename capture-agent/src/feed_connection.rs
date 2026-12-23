//! KAN-447: one read-only feed connection. It receives only the allowlisted
//! events (`capture_agent::feed`), with KAN-314's tick and stream delivery, and
//! has no control dispatch at all: `FeedShared` holds no handle that could
//! pause capture, write a file, decrypt, trace, scan or change anything. Any
//! byte the client sends closes the connection unread.
use super::*;
use capture_agent::feed::{feed_line, is_feed_line};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// A feed write that makes no progress for this long closes the connection,
/// so a client that holds the one feed slot but stops reading gives it up.
pub(crate) const FEED_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// What a feed connection may see. Deliberately nothing that can act.
pub(crate) struct FeedShared {
    pub(crate) state_tx: TickSlot,
    pub(crate) trace_tx: broadcast::Sender<String>,
    pub(crate) relay_lagged_events: Arc<AtomicU64>,
    pub(crate) capture_config_state: Arc<Mutex<wire::CaptureConfigJson>>,
    pub(crate) provenance: bool,
}

/// One line, or false if it failed, made no progress within
/// `FEED_WRITE_TIMEOUT`, or the client sent anything meanwhile: input closes
/// the connection even while a write is blocked.
async fn write_line<R, W>(reader: &mut R, write_half: &mut W, bytes: &[u8]) -> bool
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut byte = [0u8; 1];
    tokio::select! {
        biased;
        _ = reader.read(&mut byte) => false,
        written = tokio::time::timeout(FEED_WRITE_TIMEOUT, write_half.write_all(bytes)) => {
            matches!(written, Ok(Ok(())))
        }
    }
}

/// The current `capture_config`, under the same rules.
async fn write_config<R, W>(
    reader: &mut R,
    write_half: &mut W,
    capture_config_state: &Mutex<wire::CaptureConfigJson>,
) -> bool
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let config = capture_config_state.lock().unwrap().clone();
    let line = wire::encode_event(&wire::AgentEvent::CaptureConfig { config });
    write_line(reader, write_half, line.as_bytes()).await
}

pub(crate) async fn serve_feed<R, W>(mut reader: R, mut write_half: W, shared: &FeedShared)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let FeedShared {
        state_tx,
        trace_tx,
        relay_lagged_events,
        capture_config_state,
        provenance,
    } = shared;
    let mut rx = trace_tx.subscribe();
    let mut state_rx = state_tx.subscribe();
    let mut current: Option<(Arc<TickState>, usize)> =
        state_rx.borrow_and_update().clone().map(|state| (state, 0));
    let mut last_written_tick = 0u64;
    let mut stream_since_state = 0usize;
    let since_ms = wall_clock_ms();
    let mut ticks_skipped = 0u64;
    let mut stream_dropped = 0u64;
    let mut reported = (0u64, 0u64);
    let mut status_timer = tokio::time::interval(DELIVERY_STATUS_INTERVAL);
    status_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The capture filter and snap length, which no tick carries.
    if !write_config(&mut reader, &mut write_half, capture_config_state).await {
        return;
    }
    let mut byte = [0u8; 1];
    loop {
        if current.is_none() && state_rx.has_changed().unwrap_or(false) {
            if let Some(state) = state_rx.borrow_and_update().clone() {
                current = adopt_tick(state, last_written_tick, &mut ticks_skipped);
            }
        }
        tokio::select! {
            biased;
            // Any input, EOF or error ends the connection; nothing is parsed.
            _ = reader.read(&mut byte) => break,
            _ = status_timer.tick() => {
                let now_reported = (ticks_skipped, stream_dropped);
                if now_reported != reported {
                    reported = now_reported;
                    stream_since_state += 1;
                    let status = wire::encode_event(&wire::AgentEvent::DeliveryStatus {
                        state_ticks_skipped: ticks_skipped,
                        stream_events_dropped: stream_dropped,
                        security_findings_dropped: None,
                        since_ms,
                        field_provenance: provenance
                            .then(|| wire::delivery_status_provenance(false)),
                    });
                    if !write_line(&mut reader, &mut write_half, status.as_bytes()).await {
                        break;
                    }
                }
            }
            event = rx.recv(), if current.is_none() || stream_since_state < MAX_STREAM_LINES_BETWEEN_STATE_LINES => {
                match event {
                    Ok(line) => {
                        if let Some(line) = feed_line(&line) {
                            stream_since_state += 1;
                            if !write_line(&mut reader, &mut write_half, line.as_bytes()).await {
                                break;
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        relay_lagged_events.fetch_add(skipped, Ordering::Relaxed);
                        stream_dropped += skipped;
                        stream_since_state += 1;
                        // A lost capture_config change is sent again here.
                        if !write_config(&mut reader, &mut write_half, capture_config_state).await {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            _ = std::future::ready(()), if current.is_some() => {
                let (state, index) = current.as_mut().expect("guarded by current.is_some()");
                // Hidden lines are passed over; tick_begin and tick_end are
                // always allowlisted, so each run writes at most one line.
                while *index < state.lines.len() && !is_feed_line(&state.lines[*index]) {
                    *index += 1;
                }
                if *index < state.lines.len() {
                    stream_since_state = 0;
                    if !write_line(&mut reader, &mut write_half, state.lines[*index].as_bytes()).await {
                        break;
                    }
                    *index += 1;
                }
                if *index == state.lines.len() {
                    last_written_tick = state.tick;
                    current = None;
                }
            }
            changed = state_rx.changed(), if current.is_none() => {
                if changed.is_err() {
                    break;
                }
                if let Some(state) = state_rx.borrow_and_update().clone() {
                    current = adopt_tick(state, last_written_tick, &mut ticks_skipped);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, BufReader, DuplexStream, WriteHalf};
    use tokio::time::timeout;

    type Lines = Arc<Mutex<Vec<String>>>;

    fn feed_shared() -> FeedShared {
        let (trace_tx, _) = broadcast::channel::<String>(1024);
        FeedShared {
            state_tx: watch::Sender::new(None),
            trace_tx,
            relay_lagged_events: Arc::new(AtomicU64::new(0)),
            capture_config_state: Arc::new(Mutex::new(wire::CaptureConfigJson {
                filter: None,
                snaplen: 65535,
                field_provenance: None,
            })),
            provenance: false,
        }
    }

    /// Starts `serve_feed` on one end of a duplex; returns the shared state,
    /// the client end and the server task.
    fn connect(buffer: usize) -> (Arc<FeedShared>, DuplexStream, tokio::task::JoinHandle<()>) {
        let shared = Arc::new(feed_shared());
        let (client, server) = tokio::io::duplex(buffer);
        let task_shared = shared.clone();
        let task = tokio::spawn(async move {
            let (read, write) = tokio::io::split(server);
            serve_feed(read, write, &task_shared).await;
        });
        (shared, client, task)
    }

    fn spawn_reader(peer: DuplexStream) -> (Lines, WriteHalf<DuplexStream>) {
        let (read, write) = tokio::io::split(peer);
        let lines: Lines = Arc::default();
        let sink = lines.clone();
        tokio::spawn(async move {
            let mut reader = BufReader::new(read).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                sink.lock().unwrap().push(line);
            }
        });
        (lines, write)
    }

    async fn wait_for(lines: &Lines, done: impl Fn(&[String]) -> bool) {
        timeout(Duration::from_secs(10), async {
            while !done(&lines.lock().unwrap()) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("condition reached in time");
    }

    fn type_of(line: &str) -> String {
        serde_json::from_str::<serde_json::Value>(line).unwrap()["type"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    }

    fn types(lines: &Lines) -> Vec<String> {
        lines.lock().unwrap().iter().map(|l| type_of(l)).collect()
    }

    fn line_of(kind: &str) -> String {
        format!("{{\"type\":\"{kind}\",\"x\":1}}\n")
    }

    fn tick(n: u64, kinds: &[&str]) -> Arc<TickState> {
        Arc::new(frame_tick(
            n,
            0,
            0,
            kinds.iter().map(|k| line_of(k)).collect(),
        ))
    }

    fn saw_tick_end(lines: &[String], n: u64) -> bool {
        let end = format!("{{\"type\":\"tick_end\",\"tick\":{n}}}");
        lines.contains(&end)
    }

    #[tokio::test]
    async fn connect_sends_capture_config_first() {
        let (_shared, client, _task) = connect(64 * 1024);
        let (lines, _write) = spawn_reader(client);
        wait_for(&lines, |l| !l.is_empty()).await;
        assert_eq!(types(&lines)[0], "capture_config");
    }

    #[tokio::test]
    async fn tick_lines_filtered() {
        let (shared, client, _task) = connect(64 * 1024);
        let (lines, _write) = spawn_reader(client);
        wait_for(&lines, |l| !l.is_empty()).await;
        shared.state_tx.send_replace(Some(tick(
            1,
            &[
                "service_time_update",
                "connections_snapshot",
                "layer_update",
                "protocol_hierarchy_update",
                "capture_stats",
                "system_stats",
                "capture_file_status",
                "agent_status",
                "endpoint_rollup",
                "conversation_rollup",
            ],
        )));
        wait_for(&lines, |l| saw_tick_end(l, 1)).await;
        assert_eq!(
            types(&lines)[1..],
            [
                "tick_begin",
                "service_time_update",
                "protocol_hierarchy_update",
                "capture_stats",
                "agent_status",
                "endpoint_rollup",
                "conversation_rollup",
                "tick_end",
            ]
        );
    }

    #[tokio::test]
    async fn tick_with_only_hidden_lines_still_frames() {
        let (shared, client, _task) = connect(64 * 1024);
        let (lines, _write) = spawn_reader(client);
        wait_for(&lines, |l| !l.is_empty()).await;
        shared.state_tx.send_replace(Some(tick(
            1,
            &["connections_snapshot", "connections_snapshot"],
        )));
        wait_for(&lines, |l| saw_tick_end(l, 1)).await;
        assert_eq!(types(&lines)[1..], ["tick_begin", "tick_end"]);
    }

    #[tokio::test]
    async fn stream_lines_filtered() {
        let (shared, client, _task) = connect(64 * 1024);
        let (lines, _write) = spawn_reader(client);
        wait_for(&lines, |l| !l.is_empty()).await;
        let finding = wire::encode_event(&wire::AgentEvent::Finding {
            finding: Box::new(wire::FindingJson {
                id: "f-0".into(),
                timestamp: "t".into(),
                severity: wire::Severity::Note,
                code: wire::FindingCode::Retransmission,
                summary: "s".into(),
                frame_id: None,
                flow_id: None,
                field_provenance: None,
            }),
        });
        shared.trace_tx.send(finding).unwrap();
        for kind in [
            "packet",
            "decrypted_payload",
            "interface_changed",
            "traceroute_hop",
            "capture_config",
        ] {
            shared.trace_tx.send(line_of(kind)).unwrap();
        }
        wait_for(&lines, |l| l.len() >= 4).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            types(&lines)[1..],
            ["finding", "interface_changed", "capture_config"]
        );
    }

    #[tokio::test]
    async fn request_text_in_a_finding_never_reaches_the_feed() {
        let (shared, client, _task) = connect(64 * 1024);
        let (lines, _write) = spawn_reader(client);
        wait_for(&lines, |l| !l.is_empty()).await;
        let finding = wire::encode_event(&wire::AgentEvent::Finding {
            finding: Box::new(wire::FindingJson {
                id: "f-1".into(),
                timestamp: "t".into(),
                severity: wire::Severity::Warning,
                code: wire::FindingCode::UnansweredRequest,
                summary: "no HTTP response to GET /x?token=secret within 30 s".into(),
                frame_id: None,
                flow_id: None,
                field_provenance: None,
            }),
        });
        shared.trace_tx.send(finding).unwrap();
        wait_for(&lines, |l| l.len() >= 2).await;
        let all = lines.lock().unwrap().join("\n");
        assert!(all.contains("request with no response"), "{all}");
        assert!(!all.contains("secret"), "{all}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_feed_client_that_stops_reading_is_closed() {
        // A client that holds the one feed slot but never reads must give it
        // up, so a restarted query process can connect again.
        let (shared, client, task) = connect(256);
        for n in 1..=50 {
            shared
                .state_tx
                .send_replace(Some(tick(n, &["capture_stats"; 20])));
            tokio::task::yield_now().await;
        }
        timeout(FEED_WRITE_TIMEOUT + Duration::from_secs(5), task)
            .await
            .expect("the stalled feed connection closed")
            .unwrap();
        drop(client);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn input_closes_even_while_a_write_is_blocked() {
        // Real time: the client stops reading until the agent's write blocks,
        // then sends a byte. Close-on-input must not wait for the 30 s
        // write timeout.
        let (shared, client, task) = connect(256);
        for n in 1..=50 {
            shared
                .state_tx
                .send_replace(Some(tick(n, &["capture_stats"; 20])));
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let (_read, mut write) = tokio::io::split(client);
        write.write_all(b"x").await.unwrap();
        timeout(Duration::from_secs(2), task)
            .await
            .expect("closed on input without waiting for the write timeout")
            .unwrap();
    }

    #[tokio::test]
    async fn any_input_closes() {
        for input in [
            &b"{\"type\":\"pause\"}\n"[..],
            b"{\"type\":\"start_capture_file\"}\n",
            b"x",
            b"\n",
        ] {
            let (_shared, client, task) = connect(64 * 1024);
            let (mut read, mut write) = tokio::io::split(client);
            write.write_all(input).await.unwrap();
            timeout(Duration::from_secs(1), task)
                .await
                .expect("the agent side returned")
                .unwrap();
            // The capture_config sent on connect, then EOF.
            let mut rest = Vec::new();
            timeout(Duration::from_secs(1), read.read_to_end(&mut rest))
                .await
                .expect("EOF in time")
                .unwrap();
            let text = String::from_utf8(rest).unwrap();
            assert!(
                text.lines().all(|l| type_of(l) == "capture_config"),
                "{text}"
            );
        }
    }

    #[tokio::test]
    async fn lagged_feed_resends_capture_config_and_counts_drop() {
        // A small duplex: the agent side blocks on its first write, so the
        // broadcast overflows behind it.
        let (shared, client, _task) = connect(256);
        tokio::time::sleep(Duration::from_millis(20)).await;
        for _ in 0..1100 {
            shared.trace_tx.send(line_of("packet")).unwrap();
        }
        shared.trace_tx.send(line_of("finding")).unwrap();
        let (lines, _write) = spawn_reader(client);
        wait_for(&lines, |l| {
            l.iter().filter(|x| type_of(x) == "capture_config").count() >= 2
                && l.iter().any(|x| {
                    type_of(x) == "delivery_status"
                        && serde_json::from_str::<serde_json::Value>(x).unwrap()
                            ["streamEventsDropped"]
                            .as_u64()
                            .unwrap()
                            >= 1
                })
        })
        .await;
        assert!(!types(&lines).iter().any(|t| t == "packet"));
    }

    #[tokio::test]
    async fn slow_feed_skips_whole_ticks() {
        let (shared, client, _task) = connect(256);
        tokio::time::sleep(Duration::from_millis(20)).await;
        for n in 1..=5 {
            shared
                .state_tx
                .send_replace(Some(tick(n, &["capture_stats", "agent_status"])));
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let (lines, _write) = spawn_reader(client);
        wait_for(&lines, |l| {
            saw_tick_end(l, 5)
                && l.iter().any(|x| {
                    type_of(x) == "delivery_status"
                        && serde_json::from_str::<serde_json::Value>(x).unwrap()
                            ["stateTicksSkipped"]
                            .as_u64()
                            .unwrap()
                            >= 1
                })
        })
        .await;
        // Whole ticks only: every tick_begin is closed before the next one.
        let mut open = false;
        for t in types(&lines) {
            match t.as_str() {
                "tick_begin" => {
                    assert!(!open, "a tick began inside another");
                    open = true;
                }
                "tick_end" => {
                    assert!(open);
                    open = false;
                }
                _ => {}
            }
        }
        assert!(!open);
    }

    #[tokio::test]
    async fn idle_feed_client_still_receives_ticks() {
        let (shared, client, _task) = connect(64 * 1024);
        let (lines, _write) = spawn_reader(client);
        wait_for(&lines, |l| !l.is_empty()).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        shared
            .state_tx
            .send_replace(Some(tick(9, &["capture_stats"])));
        timeout(Duration::from_secs(1), async {
            while !saw_tick_end(&lines.lock().unwrap(), 9) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("tick within 1 s");
    }
}
