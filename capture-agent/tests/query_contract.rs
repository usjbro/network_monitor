//! KAN-447: the query crate reads what the agent really sends on the feed.
//! Each allowlisted event is encoded by the agent, passed through the feed
//! filter, then parsed with `netmon_query`'s own read types. Drift fails CI.

use capture_agent::feed::{feed_line, FEED_EVENT_TYPES};
use capture_agent::wire::{
    encode_event, AgentEvent, AgentStatusJson, BoundsJson, CaptureConfigJson, CaptureStatsJson,
    ConversationJson, EndpointJson, FindingCode, FindingJson, InterfaceChangedJson,
    ProtocolNodeJson, ServiceTimeSummaryJson, Severity, TcpSampleCostJson, TrafficJson,
};
use netmon_query::wire::{parse_line, FeedEvent, EVENT_TYPES};

fn through_feed(event: &AgentEvent) -> FeedEvent {
    let line = encode_event(event);
    let out = feed_line(&line).expect("allowlisted");
    parse_line(out.trim_end()).unwrap_or_else(|e| panic!("{e:?}: {out}"))
}

fn traffic(n: u64) -> TrafficJson {
    TrafficJson {
        rx_bytes: n,
        tx_bytes: n + 1,
        rx_packets: n + 2,
        tx_packets: n + 3,
        field_provenance: None,
    }
}

fn bounds() -> BoundsJson {
    BoundsJson {
        cap: 50_000,
        top_n: 200,
        tracked: 321,
        evictions: 4,
        unkeyed: 5,
        since_ms: Some(1_000),
        horizon_ms: None,
        totals: traffic(100),
        evicted: traffic(10),
        field_provenance: None,
    }
}

#[test]
fn every_feed_type_is_readable() {
    let mut ours = EVENT_TYPES.to_vec();
    let mut agent = FEED_EVENT_TYPES.to_vec();
    ours.sort_unstable();
    agent.sort_unstable();
    assert_eq!(ours, agent);
}

#[test]
fn agent_encoder_output_parses_into_query_types() {
    match through_feed(&AgentEvent::TickBegin {
        tick: 7,
        interface_epoch: 3,
        agent_time_ms: 1_734_900_000_000,
    }) {
        FeedEvent::TickBegin {
            tick,
            interface_epoch,
            agent_time_ms,
        } => assert_eq!(
            (tick, interface_epoch, agent_time_ms),
            (7, 3, 1_734_900_000_000)
        ),
        other => panic!("{other:?}"),
    }
    match through_feed(&AgentEvent::TickEnd { tick: 7 }) {
        FeedEvent::TickEnd { tick } => assert_eq!(tick, 7),
        other => panic!("{other:?}"),
    }
    match through_feed(&AgentEvent::AgentStatus {
        status: AgentStatusJson {
            interface: "en0".into(),
            capturing: true,
            mode: "live".into(),
            replay_source: Some("/Users/op/x.pcap".into()),
            direction_attribution_unavailable: true,
        },
    }) {
        FeedEvent::AgentStatus { status } => {
            assert_eq!(status.interface, "en0");
            assert!(status.capturing);
            assert_eq!(status.mode, "live");
            assert!(status.direction_attribution_unavailable);
            assert!(!format!("{status:?}").contains("x.pcap"));
        }
        other => panic!("{other:?}"),
    }
    match through_feed(&AgentEvent::CaptureStats {
        stats: CaptureStatsJson {
            received: 11,
            dropped: 12,
            if_dropped: 13,
            relay_lagged_events: 14,
            unparseable_frames: 15,
            total_connections_observed: 16,
            capacity_evictions: 17,
            idle_evictions: 18,
            observed_name_evictions: 19,
            replay_waiting: false,
            tcp_sample_cost: TcpSampleCostJson {
                tcp_sample_rings: 1,
                tcp_sample_ring_bytes: 2,
                tcp_sample_rings_recycled: 3,
            },
            field_provenance: None,
        },
    }) {
        FeedEvent::CaptureStats { stats } => {
            assert_eq!(
                (stats.received, stats.dropped, stats.if_dropped),
                (11, 12, 13)
            );
            assert_eq!(
                (stats.relay_lagged_events, stats.unparseable_frames),
                (14, 15)
            );
            assert_eq!(
                (
                    stats.capacity_evictions,
                    stats.idle_evictions,
                    stats.observed_name_evictions
                ),
                (17, 18, 19)
            );
        }
        other => panic!("{other:?}"),
    }
    match through_feed(&AgentEvent::DeliveryStatus {
        state_ticks_skipped: 21,
        stream_events_dropped: 22,
        security_findings_dropped: None,
        since_ms: 23,
        field_provenance: None,
    }) {
        FeedEvent::DeliveryStatus {
            state_ticks_skipped,
            stream_events_dropped,
            since_ms,
        } => assert_eq!(
            (state_ticks_skipped, stream_events_dropped, since_ms),
            (21, 22, 23)
        ),
        other => panic!("{other:?}"),
    }
    match through_feed(&AgentEvent::InterfaceChanged {
        interface: InterfaceChangedJson {
            name: "en1".into(),
            ip_address: "192.0.2.1".into(),
        },
        interface_epoch: 4,
    }) {
        FeedEvent::InterfaceChanged {
            interface,
            interface_epoch,
        } => {
            assert_eq!((interface.name.as_str(), interface_epoch), ("en1", 4));
            assert!(!format!("{interface:?}").contains("192.0.2.1"));
        }
        other => panic!("{other:?}"),
    }
    match through_feed(&AgentEvent::EndpointRollup {
        endpoints: vec![EndpointJson {
            host: "203.0.113.5".into(),
            history_complete: false,
            rx_bytes_total: 31,
            tx_bytes_total: 32,
            rx_packets_total: 33,
            tx_packets_total: 34,
            rx_speed: 1.0,
            tx_speed: 2.0,
            flow_count: 35,
            first_seen_ms: 36,
            last_seen_ms: 37,
            process_name: "curl".into(),
            pid: 38,
            ja3_label: Some("ja3".into()),
            observed_name: Some("example.test".into()),
            field_provenance: None,
        }],
        bounds: bounds(),
    }) {
        FeedEvent::EndpointRollup { endpoints, bounds } => {
            let e = &endpoints[0];
            assert_eq!(e.host, "203.0.113.5");
            assert!(!e.history_complete);
            assert_eq!(
                (
                    e.rx_bytes_total,
                    e.tx_bytes_total,
                    e.rx_packets_total,
                    e.tx_packets_total
                ),
                (31, 32, 33, 34)
            );
            assert_eq!((e.flow_count, e.first_seen_ms), (35, 36));
            assert_eq!(
                (bounds.cap, bounds.top_n, bounds.tracked, bounds.evictions),
                (50_000, 200, 321, 4)
            );
            assert_eq!(bounds.unkeyed, 5);
            assert_eq!(
                (bounds.totals.rx_bytes, bounds.totals.tx_packets),
                (100, 103)
            );
            assert_eq!(bounds.evicted.tx_bytes, 11);
        }
        other => panic!("{other:?}"),
    }
    match through_feed(&AgentEvent::ConversationRollup {
        conversations: vec![ConversationJson {
            local_addr: "192.0.2.1:40000".into(),
            remote_addr: "203.0.113.5:443".into(),
            history_complete: true,
            rx_bytes_total: 41,
            tx_bytes_total: 42,
            rx_packets_total: 43,
            tx_packets_total: 44,
            rx_speed: 1.0,
            tx_speed: 2.0,
            flow_count: 45,
            first_seen_ms: 46,
            last_seen_ms: 47,
            duration_ms: 48,
            process_name: "curl".into(),
            pid: 49,
            ja3_label: None,
            field_provenance: None,
        }],
        bounds: bounds(),
    }) {
        FeedEvent::ConversationRollup {
            conversations,
            bounds,
        } => {
            let c = &conversations[0];
            assert_eq!(
                (c.local_addr.as_str(), c.remote_addr.as_str()),
                ("192.0.2.1:40000", "203.0.113.5:443")
            );
            assert_eq!(
                (
                    c.rx_bytes_total,
                    c.tx_bytes_total,
                    c.rx_packets_total,
                    c.tx_packets_total
                ),
                (41, 42, 43, 44)
            );
            assert_eq!((c.flow_count, c.first_seen_ms), (45, 46));
            assert_eq!(bounds.tracked, 321);
        }
        other => panic!("{other:?}"),
    }
    match through_feed(&AgentEvent::ProtocolHierarchyUpdate {
        hierarchy: Box::new(ProtocolNodeJson {
            name: "eth".into(),
            bytes: 51,
            packets: 52,
            children: vec![ProtocolNodeJson {
                name: "ipv4".into(),
                bytes: 53,
                packets: 54,
                children: vec![],
                field_provenance: None,
            }],
            field_provenance: None,
        }),
    }) {
        FeedEvent::ProtocolHierarchyUpdate { hierarchy } => {
            assert_eq!(
                (hierarchy.name.as_str(), hierarchy.bytes, hierarchy.packets),
                ("eth", 51, 52)
            );
            let child = &hierarchy.children[0];
            assert_eq!(
                (child.name.as_str(), child.bytes, child.packets),
                ("ipv4", 53, 54)
            );
        }
        other => panic!("{other:?}"),
    }
    match through_feed(&AgentEvent::ServiceTimeUpdate {
        summaries: vec![ServiceTimeSummaryJson {
            protocol: "dns",
            answered: 61,
            unanswered: 62,
            untracked: 63,
            min_us: Some(64),
            max_us: Some(65),
            sample_count: 66,
            median_us: Some(67),
            p95_us: Some(68),
            field_provenance: None,
        }],
    }) {
        FeedEvent::ServiceTimeUpdate { summaries } => {
            let s = &summaries[0];
            assert_eq!(s.protocol, "dns");
            assert_eq!((s.answered, s.unanswered, s.untracked), (61, 62, 63));
            assert_eq!(
                (s.min_us, s.max_us, s.sample_count),
                (Some(64), Some(65), 66)
            );
            assert_eq!((s.median_us, s.p95_us), (Some(67), Some(68)));
        }
        other => panic!("{other:?}"),
    }
    match through_feed(&AgentEvent::Finding {
        finding: Box::new(FindingJson {
            id: "finding-9".into(),
            timestamp: "1734900000123".into(),
            severity: Severity::Warning,
            code: FindingCode::UnansweredRequest,
            summary: "GET /x?token=secret".into(),
            frame_id: Some("pkt-1".into()),
            flow_id: Some("flow-2".into()),
            field_provenance: None,
        }),
    }) {
        FeedEvent::Finding { finding } => {
            assert_eq!(finding.id, "finding-9");
            assert_eq!(finding.capture_ms(), Some(1_734_900_000_123));
            assert_eq!(finding.severity, "warning");
            assert_eq!(finding.code, "unanswered-request");
            assert_eq!(finding.frame_id.as_deref(), Some("pkt-1"));
            assert_eq!(finding.flow_id.as_deref(), Some("flow-2"));
            assert!(!format!("{finding:?}").contains("secret"));
        }
        other => panic!("{other:?}"),
    }
    match through_feed(&AgentEvent::CaptureConfig {
        config: CaptureConfigJson {
            filter: Some("tcp port 443".into()),
            snaplen: 65_535,
            field_provenance: None,
        },
    }) {
        FeedEvent::CaptureConfig { config } => {
            assert_eq!(config.filter.as_deref(), Some("tcp port 443"));
            assert_eq!(config.snaplen, 65_535);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_finalized_capture_file_parses_without_its_path() {
    // KAN-327: stage 2's importer matches inbox copies against this event;
    // the feed strips the operator's path before it leaves the agent.
    let event = AgentEvent::CaptureFileFinalized {
        file: capture_agent::wire::CaptureFileFinalizedJson {
            path: "/Users/op/private/run-0004.pcapng".into(),
            run_id: "0b0c8a52-6f4e-4d2a-9c11-3f2a6b7e8d90".into(),
            segment: 4,
            bytes: 104_857_600,
            sha256: "ef".repeat(32),
            packets: 812_345,
            first_ts_ns: Some("1800000000123456789".into()),
            last_ts_ns: Some("1800000060123456789".into()),
            backpressure_drops: 3,
            reason: "rotated".into(),
        },
    };
    match through_feed(&event) {
        FeedEvent::CaptureFileFinalized(file) => {
            assert_eq!(file.run_id, "0b0c8a52-6f4e-4d2a-9c11-3f2a6b7e8d90");
            assert_eq!(file.segment, 4);
            assert_eq!(file.bytes, 104_857_600);
            assert_eq!(file.sha256, "ef".repeat(32));
            assert_eq!(file.packets, 812_345);
            assert_eq!(file.first_ts_ns, Some(1_800_000_000_123_456_789));
            assert_eq!(file.last_ts_ns, Some(1_800_000_060_123_456_789));
            assert_eq!(file.backpressure_drops, 3);
            assert_eq!(file.reason, "rotated");
        }
        other => panic!("{other:?}"),
    }
}
