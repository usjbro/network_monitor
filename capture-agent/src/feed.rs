//! KAN-447: the read-only feed's event allowlist. A connection authenticated
//! with the feed credential receives only these event types; every other line,
//! including any type added later, is withheld until it is added here.

/// The event types a feed connection receives, and no others.
pub const FEED_EVENT_TYPES: [&str; 13] = [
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
    "capture_file_finalized",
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

/// KAN-447: the fixed summary a feed connection gets for each finding code.
/// A finding's own summary can carry request-derived text (an HTTP target
/// with its query string), and the feed's consumer stores findings on disk.
fn feed_finding_summary(code: &str) -> Option<&'static str> {
    Some(match code {
        "retransmission" => "TCP retransmission",
        "connection-reset" => "TCP connection reset",
        "malformed-frame" => "malformed frame",
        "unanswered-request" => "request with no response",
        _ => return None,
    })
}

/// The line to write to a feed connection, or `None` to withhold it. Every
/// allowlisted line passes unchanged except two. `finding`'s summary is
/// replaced by its code's fixed text; a finding with an unknown code, or one
/// that doesn't parse, is withheld. `capture_file_finalized` loses its
/// `path` (KAN-327): the query service matches copies by run and segment and
/// checks size and hash, so it never needs the operator's folder or file
/// names.
pub fn feed_line(line: &str) -> Option<std::borrow::Cow<'_, str>> {
    if !is_feed_line(line) {
        return None;
    }
    match event_type(line) {
        Some("finding") => {}
        Some("capture_file_finalized") => return finalized_without_path(line),
        _ => return Some(std::borrow::Cow::Borrowed(line)),
    }
    let mut value: serde_json::Value = serde_json::from_str(line).ok()?;
    let finding = value.get_mut("finding")?.as_object_mut()?;
    let summary = feed_finding_summary(finding.get("code")?.as_str()?)?;
    finding.insert("summary".into(), summary.into());
    // Written by hand so `type` stays first, as in every agent line:
    // serde_json's `Value` would sort the keys and put `finding` first.
    let mut out = format!(
        "{{\"type\":\"finding\",\"finding\":{}}}",
        serde_json::to_string(finding).ok()?
    );
    out.push('\n');
    Some(std::borrow::Cow::Owned(out))
}

/// `capture_file_finalized` with its `path` removed and `type` kept first;
/// `None` (withheld) if it doesn't parse as an object.
fn finalized_without_path(line: &str) -> Option<std::borrow::Cow<'_, str>> {
    let mut value: serde_json::Value = serde_json::from_str(line).ok()?;
    let object = value.as_object_mut()?;
    object.remove("path");
    object.remove("type");
    let body = serde_json::to_string(object).ok()?;
    // `body` is `{...}`; splice the tag in front by hand, as for findings.
    let rest = body.strip_prefix('{')?;
    let mut out = if rest == "}" {
        "{\"type\":\"capture_file_finalized\"}".to_string()
    } else {
        format!("{{\"type\":\"capture_file_finalized\",{rest}")
    };
    out.push('\n');
    Some(std::borrow::Cow::Owned(out))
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
            "capture_file_finalized",
        ];
        let mut got = FEED_EVENT_TYPES.to_vec();
        let mut want = expected.to_vec();
        got.sort_unstable();
        want.sort_unstable();
        assert_eq!(got, want);
        assert_eq!(FEED_EVENT_TYPES.len(), 13);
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

    fn finding_line(code: crate::wire::FindingCode, summary: &str) -> String {
        encode_event(&AgentEvent::Finding {
            finding: Box::new(crate::wire::FindingJson {
                id: "f-1".into(),
                timestamp: "2026-12-23T10:00:00.000Z".into(),
                severity: crate::wire::Severity::Warning,
                code,
                summary: summary.into(),
                frame_id: Some("pkt-1".into()),
                flow_id: Some("Tcp-a".into()),
                field_provenance: None,
            }),
        })
    }

    #[test]
    fn finding_summary_never_reaches_feed() {
        // KAN-447: a finding's summary can carry request-derived text (an
        // HTTP target with its query string); the feed's consumer stores
        // findings, so the feed gets a fixed summary per code instead.
        let line = finding_line(
            crate::wire::FindingCode::UnansweredRequest,
            "no HTTP response to GET /x?token=secret within 30 s",
        );
        let out = feed_line(&line).expect("findings are allowlisted");
        assert!(!out.contains("secret") && !out.contains("/x"), "{out}");
        assert!(out.ends_with('\n'));
        let value: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(value["type"], "finding");
        assert_eq!(value["finding"]["summary"], "request with no response");
        assert_eq!(value["finding"]["code"], "unanswered-request");
        assert_eq!(value["finding"]["id"], "f-1");
        assert_eq!(value["finding"]["frameId"], "pkt-1");
        assert_eq!(value["finding"]["flowId"], "Tcp-a");
        assert_eq!(value["finding"]["severity"], "warning");
        // Still tag-first, like every agent line, so prefix readers keep it.
        assert_eq!(event_type(&out), Some("finding"));
        assert!(is_feed_line(&out));
    }

    #[test]
    fn every_finding_code_has_a_fixed_summary() {
        use crate::wire::FindingCode::*;
        for (code, text) in [
            (Retransmission, "TCP retransmission"),
            (ConnectionReset, "TCP connection reset"),
            (MalformedFrame, "malformed frame"),
            (UnansweredRequest, "request with no response"),
        ] {
            let line = finding_line(code, "anything 10.0.0.1:443");
            let out = feed_line(&line).unwrap();
            let value: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert_eq!(value["finding"]["summary"], text);
        }
    }

    #[test]
    fn unknown_or_malformed_finding_is_withheld() {
        assert!(feed_line(
            "{\"type\":\"finding\",\"finding\":{\"code\":\"new-code\",\"summary\":\"s\"}}\n"
        )
        .is_none());
        assert!(feed_line("{\"type\":\"finding\",\"x\":1}\n").is_none());
        assert!(feed_line("{\"type\":\"finding\",not json\n").is_none());
    }

    fn finalized_line() -> String {
        encode_event(&AgentEvent::CaptureFileFinalized {
            file: crate::wire::CaptureFileFinalizedJson {
                path: "/Users/someone/Secret Project/run-0002.pcapng".into(),
                run_id: "0b0c8a52-6f4e-4d2a-9c11-3f2a6b7e8d90".into(),
                segment: 2,
                bytes: 4096,
                sha256: "cd".repeat(32),
                packets: 7,
                first_ts_ns: Some("1".into()),
                last_ts_ns: Some("2".into()),
                backpressure_drops: 0,
                reason: "rotated".into(),
            },
        })
    }

    #[test]
    fn finalized_file_reaches_the_feed_without_its_path() {
        // KAN-327: the query service needs the run, segment, size and hash,
        // never the operator's folder or file names.
        let line = finalized_line();
        let out = feed_line(&line).expect("capture_file_finalized is allowlisted");
        assert!(!out.contains("Secret") && !out.contains("path"), "{out}");
        assert!(out.ends_with('\n'));
        assert_eq!(event_type(&out), Some("capture_file_finalized"));
        let value: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(value["runId"], "0b0c8a52-6f4e-4d2a-9c11-3f2a6b7e8d90");
        assert_eq!(value["segment"], 2);
        assert_eq!(value["bytes"], 4096);
        assert_eq!(value["sha256"], "cd".repeat(32));
        assert_eq!(value["packets"], 7);
        assert_eq!(value["reason"], "rotated");
        assert!(feed_line("{\"type\":\"capture_file_finalized\",nope\n").is_none());
    }

    #[test]
    fn other_allowlisted_lines_pass_unchanged() {
        let begin = encode_event(&AgentEvent::TickBegin {
            tick: 1,
            interface_epoch: 0,
            agent_time_ms: 2,
        });
        assert_eq!(feed_line(&begin).as_deref(), Some(begin.as_str()));
        assert!(feed_line("{\"type\":\"packet\"}\n").is_none());
    }

    /// Every `AgentEvent` variant, classified. A new variant fails to build
    /// here until someone decides whether the feed may carry it (and, if so,
    /// adds it to `FEED_EVENT_TYPES` too).
    fn feed_classification(event: &AgentEvent) -> Option<&'static str> {
        use AgentEvent::*;
        match event {
            TickBegin { .. } => Some("tick_begin"),
            TickEnd { .. } => Some("tick_end"),
            AgentStatus { .. } => Some("agent_status"),
            CaptureStats { .. } => Some("capture_stats"),
            DeliveryStatus { .. } => Some("delivery_status"),
            InterfaceChanged { .. } => Some("interface_changed"),
            EndpointRollup { .. } => Some("endpoint_rollup"),
            ConversationRollup { .. } => Some("conversation_rollup"),
            ProtocolHierarchyUpdate { .. } => Some("protocol_hierarchy_update"),
            ServiceTimeUpdate { .. } => Some("service_time_update"),
            Finding { .. } => Some("finding"),
            CaptureConfig { .. } => Some("capture_config"),
            CaptureFileFinalized { .. } => Some("capture_file_finalized"),
            ConnectionClosed { .. }
            | Packet { .. }
            | LayerUpdate { .. }
            | DecryptedPayload { .. }
            | DecryptionStatus { .. }
            | TracerouteHop { .. }
            | SystemStats { .. }
            | CaptureConfigError { .. }
            | InterfaceList { .. }
            | InterfaceError { .. }
            | CaptureFileStatus { .. }
            | CaptureFileError { .. }
            | IoSeriesStatus { .. }
            | IoBuckets { .. }
            | TcpSamples { .. }
            | ConnectionsSnapshot { .. }
            | MeasurementState { .. }
            | MeasurementSample { .. }
            | MeasurementSummary { .. }
            | MeasurementSession { .. }
            | MeasurementList { .. }
            | MeasurementError { .. }
            | ScanPolicyStatus(..)
            | ScanJob(..)
            | ScanError(..)
            | ScanResult(..)
            | ScanChange(..)
            | ScanBackoff(..)
            | ScanJobList(..)
            | ScanJobDetail(..)
            | SecurityFinding { .. }
            | SecurityFindingList { .. }
            | SecurityFindingDetail { .. }
            | SecurityError(..) => None,
        }
    }

    #[test]
    fn classification_matches_the_filter_on_real_encoder_output() {
        let events = [
            AgentEvent::TickBegin {
                tick: 1,
                interface_epoch: 0,
                agent_time_ms: 2,
            },
            AgentEvent::TickEnd { tick: 1 },
            AgentEvent::DeliveryStatus {
                state_ticks_skipped: 0,
                stream_events_dropped: 0,
                security_findings_dropped: None,
                since_ms: 0,
                field_provenance: None,
            },
            AgentEvent::CaptureConfig {
                config: crate::wire::CaptureConfigJson {
                    filter: Some("tcp".into()),
                    snaplen: 65535,
                    field_provenance: None,
                },
            },
            AgentEvent::ConnectionClosed { id: "c".into() },
            AgentEvent::CaptureConfigError {
                message: "m".into(),
            },
            AgentEvent::InterfaceError {
                message: "m".into(),
            },
        ];
        let mut classified: Vec<&str> = FEED_EVENT_TYPES.to_vec();
        classified.sort_unstable();
        for event in events {
            let line = encode_event(&event);
            let expected = feed_classification(&event);
            let out = feed_line(&line);
            assert_eq!(out.is_some(), expected.is_some(), "{line}");
            if let (Some(out), Some(name)) = (out, expected) {
                assert_eq!(event_type(&out), Some(name));
                assert!(classified.binary_search(&name).is_ok());
            }
        }
        let finding = finding_line(crate::wire::FindingCode::Retransmission, "s");
        assert_eq!(event_type(&feed_line(&finding).unwrap()), Some("finding"));
        let finalized = finalized_line();
        assert_eq!(
            event_type(&feed_line(&finalized).unwrap()),
            Some("capture_file_finalized")
        );
    }
}
