//! KAN-447: the read-only feed's event allowlist. A connection authenticated
//! with the feed credential receives only these event types; every other line,
//! including any type added later, is withheld until it is added here.

/// The event types a feed connection receives, and no others.
pub const FEED_EVENT_TYPES: [&str; 12] = [
    "tick_begin",
    "tick_end",
    "agent_status",
    "capture_stats",
    "delivery_status",
    "interface_changed",
    "endpoint_rollup",
    "conversation_rollup",
    "protocol_hierarchy_update",
    "service_time_update",
    "finding",
    "capture_config",
];

/// The `type` of an encoded agent line, read from its leading
/// `{"type":"…"` without parsing the rest. `None` for anything else, so a
/// line in an unexpected shape is withheld, never forwarded.
pub fn event_type(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("{\"type\":\"")?;
    let end = rest.find('"')?;
    let name = &rest[..end];
    // Agent event types are snake_case ASCII; anything else (an escape, say)
    // isn't one of ours.
    name.bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        .then_some(name)
}

/// Whether `line` may be written to a feed connection.
pub fn is_feed_line(line: &str) -> bool {
    event_type(line).is_some_and(|name| FEED_EVENT_TYPES.contains(&name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{encode_event, AgentEvent};

    #[test]
    fn allowlist_is_exact() {
        let expected = [
            "tick_begin",
            "tick_end",
            "agent_status",
            "capture_stats",
            "delivery_status",
            "interface_changed",
            "endpoint_rollup",
            "conversation_rollup",
            "protocol_hierarchy_update",
            "service_time_update",
            "finding",
            "capture_config",
        ];
        let mut got = FEED_EVENT_TYPES.to_vec();
        let mut want = expected.to_vec();
        got.sort_unstable();
        want.sort_unstable();
        assert_eq!(got, want);
        assert_eq!(FEED_EVENT_TYPES.len(), 12);
    }

    #[test]
    fn event_type_reads_agent_encoder_output() {
        // Real encoder output: serde's internal tagging writes the tag first.
        let begin = encode_event(&AgentEvent::TickBegin {
            tick: 7,
            interface_epoch: 1,
            agent_time_ms: 2,
        });
        let end = encode_event(&AgentEvent::TickEnd { tick: 7 });
        let status = encode_event(&AgentEvent::DeliveryStatus {
            state_ticks_skipped: 1,
            stream_events_dropped: 2,
            security_findings_dropped: None,
            since_ms: 3,
            field_provenance: None,
        });
        assert_eq!(event_type(&begin), Some("tick_begin"));
        assert_eq!(event_type(&end), Some("tick_end"));
        assert_eq!(event_type(&status), Some("delivery_status"));
        for line in [&begin, &end, &status] {
            assert!(is_feed_line(line), "{line}");
        }
        // The remaining allowlisted types carry large payloads; the filter
        // reads only the tag, whose position the lines above pin.
        for name in FEED_EVENT_TYPES {
            assert!(
                is_feed_line(&format!("{{\"type\":\"{name}\",\"x\":1}}\n")),
                "{name}"
            );
        }
    }

    #[test]
    fn hidden_types_are_refused() {
        let closed = encode_event(&AgentEvent::ConnectionClosed { id: "a".into() });
        let config_error = encode_event(&AgentEvent::CaptureConfigError {
            message: "m".into(),
        });
        let interface_error = encode_event(&AgentEvent::InterfaceError {
            message: "m".into(),
        });
        for line in [&closed, &config_error, &interface_error] {
            assert!(event_type(line).is_some(), "{line}");
            assert!(!is_feed_line(line), "{line}");
        }
        for name in [
            "connections_snapshot",
            "layer_update",
            "system_stats",
            "capture_file_status",
            "packet",
            "decrypted_payload",
            "stream_data",
            "traceroute_hop",
            "io_series_status",
            "measurement_sample",
            "scan_result",
            "security_finding",
        ] {
            assert!(
                !is_feed_line(&format!("{{\"type\":\"{name}\",\"x\":1}}\n")),
                "{name}"
            );
        }
    }

    #[test]
    fn malformed_lines_are_refused() {
        for line in [
            "",
            "{}",
            "{\"kind\":\"finding\"}",
            " {\"type\":\"finding\"}",
            "{\"type\":\"finding",
            "{\"type\": \"finding\"}",
            "{\"type\":\"fin\\u0064ing\"}",
        ] {
            assert!(!is_feed_line(line), "{line}");
        }
    }

    #[test]
    fn prefix_spoof_is_refused() {
        for line in [
            "{\"type\":\"finding_x\"}",
            "{\"type\":\"findingx\",\"a\":1}",
            "{\"type\":\"tick\"}",
        ] {
            assert!(!is_feed_line(line), "{line}");
        }
    }
}
