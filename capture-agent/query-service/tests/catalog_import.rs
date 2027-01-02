//! KAN-327: the importer and the inbox. A copy is imported only when this
//! process's own feed announced it with the same size and SHA-256, and only
//! after preflight; imports reconcile exactly with the file, resume after a
//! stop without duplicates, and never store a payload byte.

mod common;

use common::capture::*;
use netmon_packet::parse::LinkType;
use netmon_packet::pcapng::{Direction, InterfaceDescriptionBlock, Writer};
use netmon_query::catalog::expected;
use netmon_query::catalog::import::{hash, Limits, Outcome};
use netmon_query::catalog::inbox::{capture_path, Handled, Inbox, Paths, NO_EVENT_GRACE_MS};
use netmon_query::catalog::schema::open;
use netmon_query::wire::FinalizedFile;
use rusqlite::Connection;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

const RUN: &str = "0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0";
/// A frame's ordinal, time, source address, destination port and flow.
type FrameDigest = (i64, i64, Option<Vec<u8>>, Option<i64>, Option<i64>);

const MARKER: &[u8] = b"PAYLOAD-MARKER-7f3a-never-stored";

struct Env {
    dir: common::TempDir,
    conn: Connection,
    inbox: Inbox,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn env(label: &str) -> Env {
    let dir = common::TempDir::new(label);
    std::fs::create_dir(dir.path().join("inbox")).unwrap();
    let db = dir.path().join("packets.db");
    let (conn, _) = open(&db, now_ms()).unwrap();
    let paths = Paths {
        inbox: dir.path().join("inbox"),
        counted: vec![db.clone()],
        captures: dir.path().join("captures"),
        cap_bytes: 2 * 1024 * 1024 * 1024,
    };
    let inbox = Inbox::new(paths, Limits::default()).unwrap();
    Env { dir, conn, inbox }
}

fn id(segment: u32) -> String {
    format!("{RUN}-{segment}")
}

fn copy_path(env: &Env, segment: u32) -> PathBuf {
    env.inbox
        .paths
        .inbox
        .join(format!("{}.pcapng", id(segment)))
}

fn private_path(env: &Env, segment: u32) -> PathBuf {
    capture_path(&env.inbox.paths, &id(segment))
}

/// Announces `bytes` as finalized on the feed (as the real event would).
fn announce(env: &Env, segment: u32, bytes: &[u8], packets: u64) {
    let (len, sha256) = hash(bytes).unwrap();
    expected::record(
        &env.conn,
        &FinalizedFile {
            run_id: RUN.into(),
            segment,
            bytes: len,
            sha256,
            packets,
            first_ts_ns: None,
            last_ts_ns: None,
            backpressure_drops: 0,
            reason: "stopped".into(),
        },
        now_ms(),
    )
    .unwrap();
}

fn deliver(env: &Env, segment: u32, bytes: &[u8]) {
    std::fs::write(copy_path(env, segment), bytes).unwrap();
}

fn run(env: &mut Env, segment: u32, limits: &Limits) -> Handled {
    env.inbox.limits = limits.clone();
    env.inbox.handle(&env.conn, &id(segment), &now_ms).unwrap()
}

fn run_at(env: &mut Env, segment: u32, at_ms: u64) -> Handled {
    env.inbox
        .handle(&env.conn, &id(segment), &move || at_ms)
        .unwrap()
}

fn count(conn: &Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |r| r.get(0)).unwrap()
}

fn frames(conn: &Connection, segment: u32) -> i64 {
    count(
        conn,
        &format!(
            "SELECT count(*) FROM frames JOIN recordings USING (rec) \
             WHERE recording_id = '{}'",
            id(segment)
        ),
    )
}

fn state(conn: &Connection, segment: u32) -> (String, Option<String>) {
    conn.query_row(
        "SELECT state, reason FROM recordings WHERE recording_id = ?1",
        [id(segment)],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .unwrap()
}

/// A capture written by the agent's own Writer: `n` frames of a mix of
/// TCP, UDP, ICMP, IPv6, VLAN, non-IP and undecodable, with the marker in
/// every payload.
fn agent_file(dir: &Path, label: &str, link: LinkType, n: u64) -> (Vec<u8>, u64) {
    let path = dir.join(format!("{label}.pcapng"));
    let idb = InterfaceDescriptionBlock {
        interface_name: "en0".into(),
        link_type: link,
        snaplen: 65535,
    };
    let mut writer = Writer::create(&path, &idb, "host", "0.1.0").unwrap();
    for i in 0..n {
        let frame = frame_for(link, i);
        writer
            .write_packet(
                UNIX_EPOCH + Duration::from_nanos(1_700_000_000_000_000_000 + i * 1_000),
                if i % 2 == 0 {
                    Direction::Outbound
                } else {
                    Direction::Inbound
                },
                &frame,
            )
            .unwrap();
        if i % 100 == 99 {
            writer.write_interface_stats(i, 0).unwrap();
        }
    }
    let summary = writer.finish().unwrap();
    let bytes = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    (bytes, summary.packets)
}

fn frame_for(link: LinkType, i: u64) -> Vec<u8> {
    let mut payload = MARKER.to_vec();
    payload.extend_from_slice(&i.to_be_bytes());
    let host = (i % 7) as u8 + 1;
    let ip = match i % 6 {
        0 => {
            let mut out = Vec::new();
            etherparse::PacketBuilder::ipv4([10, 0, 0, host], [10, 0, 0, 100], 64)
                .tcp(40_000 + host as u16, 443, i as u32, 1024)
                .ack(7)
                .write(&mut out, &payload)
                .unwrap();
            out
        }
        1 => {
            let mut out = Vec::new();
            etherparse::PacketBuilder::ipv4([10, 0, 0, 100], [10, 0, 0, host], 64)
                .tcp(443, 40_000 + host as u16, 9, 1024)
                .ack(i as u32)
                .write(&mut out, &payload)
                .unwrap();
            out
        }
        2 => {
            let mut out = Vec::new();
            etherparse::PacketBuilder::ipv6([0xfd; 16], [0x20; 16], 32)
                .udp(5353, 53)
                .write(&mut out, &payload)
                .unwrap();
            out
        }
        3 => {
            let mut out = Vec::new();
            etherparse::PacketBuilder::ipv4([192, 168, 0, 1], [192, 168, 0, host], 1)
                .icmpv4_echo_request(1, i as u16)
                .write(&mut out, &payload)
                .unwrap();
            out
        }
        4 => [0x45, 0, 0].to_vec(), // undecodable
        _ => Vec::new(),            // non-IP on Ethernet; empty elsewhere
    };
    match link {
        LinkType::Ethernet => {
            let mut f = vec![2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2];
            if i % 6 == 5 {
                f.extend_from_slice(&[0x08, 0x06]);
                f.extend_from_slice(&[0u8; 28]);
                f.extend_from_slice(&payload);
            } else {
                let kind: u16 = if i % 6 == 2 { 0x86DD } else { 0x0800 };
                f.extend_from_slice(&kind.to_be_bytes());
                f.extend_from_slice(&ip);
            }
            f
        }
        LinkType::NullLoopback => {
            let mut f = 2u32.to_le_bytes().to_vec();
            f.extend_from_slice(&ip);
            f
        }
        LinkType::Raw => ip,
    }
}

#[test]
fn an_announced_copy_is_imported_and_reconciles_with_the_file() {
    for link in [LinkType::Ethernet, LinkType::NullLoopback, LinkType::Raw] {
        let mut env = env("import-reconcile");
        let (bytes, written) = agent_file(env.dir.path(), "rec", link, 1_234);
        announce(&env, 0, &bytes, written);
        deliver(&env, 0, &bytes);
        let handled = run(&mut env, 0, &Limits::default());
        assert_eq!(
            handled,
            Handled::Imported(Outcome::Indexed { frames: 1_234 }),
            "{link:?}"
        );
        assert_eq!(frames(&env.conn, 0), 1_234);
        assert_eq!(state(&env.conn, 0), ("indexed".into(), None));
        // Ordinals are 0..n with no gaps, and each frame's block offset
        // points at an EPB of the stated length in the copy.
        let (min, max): (i64, i64) = env
            .conn
            .query_row(
                "SELECT min(frame_ordinal), max(frame_ordinal) FROM frames",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((min, max), (0, 1_233));
        let mut stmt = env
            .conn
            .prepare("SELECT block_offset, block_len FROM frames")
            .unwrap();
        for row in stmt
            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))
            .unwrap()
        {
            let (offset, len) = row.unwrap();
            let at = offset as usize;
            assert_eq!(u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()), 6);
            assert_eq!(
                u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap()) as i64,
                len
            );
        }
        drop(stmt);
        // The verified bytes now live in the service's own 0600 copy, which
        // the index points into; the inbox copy is gone.
        assert!(!copy_path(&env, 0).exists());
        let private = private_path(&env, 0);
        assert_eq!(std::fs::read(&private).unwrap(), bytes);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&private).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(count(&env.conn, "SELECT count(*) FROM expected"), 0);
        // A second scan leaves it alone.
        assert_eq!(run(&mut env, 0, &Limits::default()), Handled::Done);
    }
}

#[test]
fn stored_fields_match_the_frames() {
    let mut env = env("import-fields");
    let bytes = Capture::new()
        .section()
        .interface(LINKTYPE_ETHERNET)
        .packet(
            0,
            5_000,
            &tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 5000, 443, 0x02, MARKER),
        )
        .packet(
            0,
            6_000,
            &tcp_frame([10, 0, 0, 2], [10, 0, 0, 1], 443, 5000, 0x12, b""),
        )
        .packet(
            0,
            7_000,
            &udp_frame([10, 0, 0, 3], [10, 0, 0, 4], 53, 5353, b"q"),
        )
        .finish();
    announce(&env, 1, &bytes, 3);
    deliver(&env, 1, &bytes);
    run(&mut env, 1, &Limits::default());
    let row: (i64, i64, Vec<u8>, i64, i64, i64, i64, i64) = env
        .conn
        .query_row(
            "SELECT ts_ns, ip_version, src_addr, ip_protocol, src_port, dst_port, tcp_flags, \
             ttl FROM frames WHERE frame_ordinal = 0",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(row, (5_000, 4, vec![10, 0, 0, 1], 6, 5000, 443, 0x02, 64));
    // Both directions of the TCP conversation share one flow, with
    // opposite directions; the UDP frame has its own.
    let flows: Vec<(i64, i64)> = env
        .conn
        .prepare("SELECT flow_id, flow_dir FROM frames ORDER BY frame_ordinal")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(flows[0].0, flows[1].0);
    assert_ne!(flows[0].1, flows[1].1);
    assert_ne!(flows[2].0, flows[0].0);
    let (first, last): (i64, i64) = env
        .conn
        .query_row("SELECT first_ts_ns, last_ts_ns FROM recordings", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!((first, last), (5_000, 7_000));
}

#[test]
fn no_payload_byte_reaches_the_database_or_its_wal() {
    let mut env = env("import-nopayload");
    let (bytes, written) = agent_file(env.dir.path(), "secret", LinkType::Ethernet, 600);
    let in_copy = bytes.windows(MARKER.len()).filter(|w| *w == MARKER).count();
    // Every frame but the undecodable one in six carries it.
    assert_eq!(in_copy, 500, "the copy carries the marker");
    announce(&env, 0, &bytes, written);
    deliver(&env, 0, &bytes);
    run(&mut env, 0, &Limits::default());
    for name in ["packets.db", "packets.db-wal", "packets.db-shm"] {
        let path = env.dir.path().join(name);
        let Ok(stored) = std::fs::read(&path) else {
            continue;
        };
        assert!(
            !stored.windows(MARKER.len()).any(|w| w == MARKER),
            "{name} holds payload bytes"
        );
    }
}

#[test]
fn a_stopped_import_resumes_to_the_same_rows_without_duplicates() {
    let limits = Limits {
        batch_frames: 100,
        ..Limits::default()
    };
    let mut clean = env("import-clean");
    let (bytes, written) = agent_file(clean.dir.path(), "resume", LinkType::Ethernet, 1_050);
    announce(&clean, 0, &bytes, written);
    deliver(&clean, 0, &bytes);
    run(&mut clean, 0, &limits);

    let mut env = env("import-resume");
    announce(&env, 0, &bytes, written);
    deliver(&env, 0, &bytes);
    let stopping = Limits {
        stop_after_batches: Some(3),
        ..limits.clone()
    };
    assert_eq!(
        run(&mut env, 0, &stopping),
        Handled::Imported(Outcome::Stopped { indexed: 300 })
    );
    assert_eq!(frames(&env.conn, 0), 300);
    assert_eq!(state(&env.conn, 0).0, "importing");

    // Reopen, as a restart would, then scan.
    drop(env.conn);
    let (conn, _) = open(&env.dir.path().join("packets.db"), now_ms()).unwrap();
    env.conn = conn;
    env.inbox.limits = limits.clone();
    let handled = env.inbox.scan(&env.conn, &now_ms).unwrap();
    assert_eq!(
        handled,
        vec![(id(0), Handled::Imported(Outcome::Indexed { frames: 1_050 }))]
    );
    let digest = |conn: &Connection| -> Vec<FrameDigest> {
        conn.prepare(
            "SELECT frame_ordinal, ts_ns, src_addr, dst_port, flow_id FROM frames \
             ORDER BY frame_ordinal",
        )
        .unwrap()
        .query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
    };
    assert_eq!(digest(&env.conn), digest(&clean.conn));
    assert_eq!(
        count(&env.conn, "SELECT count(*) FROM flows"),
        count(&clean.conn, "SELECT count(*) FROM flows")
    );
}

#[test]
fn importing_the_same_copy_again_yields_the_same_rows() {
    let mut env = env("import-twice");
    let (bytes, written) = agent_file(env.dir.path(), "twice", LinkType::Raw, 500);
    announce(&env, 0, &bytes, written);
    deliver(&env, 0, &bytes);
    run(&mut env, 0, &Limits::default());
    let before = count(&env.conn, "SELECT count(*) FROM frames");
    // Force a full re-import over the existing rows.
    env.conn
        .execute(
            "UPDATE recordings SET state = 'importing', checkpoint_frame = 0",
            [],
        )
        .unwrap();
    run(&mut env, 0, &Limits::default());
    assert_eq!(count(&env.conn, "SELECT count(*) FROM frames"), before);
    assert_eq!(state(&env.conn, 0).0, "indexed");
}

#[test]
fn past_the_frame_limit_the_recording_is_partial() {
    let mut env = env("import-limit");
    let (bytes, written) = agent_file(env.dir.path(), "limit", LinkType::Ethernet, 250);
    announce(&env, 0, &bytes, written);
    deliver(&env, 0, &bytes);
    let limits = Limits {
        max_frames: 100,
        batch_frames: 30,
        ..Limits::default()
    };
    assert_eq!(
        run(&mut env, 0, &limits),
        Handled::Imported(Outcome::Partial {
            indexed: 100,
            total: 250
        })
    );
    assert_eq!(frames(&env.conn, 0), 100);
    assert_eq!(
        state(&env.conn, 0),
        ("partial".into(), Some("frame_limit".into()))
    );
}

#[test]
fn an_import_that_would_exceed_the_cap_pauses_and_resumes_with_room() {
    let mut env = env("import-cap");
    let (bytes, written) = agent_file(env.dir.path(), "cap", LinkType::Ethernet, 300);
    announce(&env, 0, &bytes, written);
    deliver(&env, 0, &bytes);
    // Just enough for the copy and the empty database: no room for a batch.
    // Room to take the copy, but not for a batch after it.
    let used = netmon_query::catalog::inbox::usage_bytes(&env.inbox.paths);
    env.inbox.paths.cap_bytes = used + bytes.len() as u64 + 1024;
    assert_eq!(
        run(&mut env, 0, &Limits::default()),
        Handled::Imported(Outcome::PausedCap { indexed: 0 })
    );
    assert_eq!(state(&env.conn, 0), ("paused".into(), Some("cap".into())));
    env.inbox.paths.cap_bytes = 2 * 1024 * 1024 * 1024;
    assert_eq!(
        run(&mut env, 0, &Limits::default()),
        Handled::Imported(Outcome::Indexed { frames: 300 })
    );
}

#[test]
fn a_copy_whose_size_or_hash_differs_is_refused_and_deleted() {
    let mut env = env("import-mismatch");
    let (bytes, written) = agent_file(env.dir.path(), "mm", LinkType::Ethernet, 50);
    announce(&env, 0, &bytes, written);
    announce(&env, 1, &bytes, written);
    let mut longer = bytes.clone();
    longer.extend_from_slice(&[0; 4]);
    deliver(&env, 0, &longer);
    let mut flipped = bytes.clone();
    let last = flipped.len() - 20;
    flipped[last] ^= 1;
    deliver(&env, 1, &flipped);
    for segment in [0, 1] {
        assert_eq!(
            run(&mut env, segment, &Limits::default()),
            Handled::Refused {
                reason: "source_mismatch".into()
            }
        );
        assert!(!copy_path(&env, segment).exists());
        assert_eq!(frames(&env.conn, segment), 0);
        assert_eq!(
            state(&env.conn, segment),
            ("failed".into(), Some("source_mismatch".into()))
        );
    }
}

#[test]
fn a_copy_with_no_finalized_event_waits_then_is_discarded_without_a_trace() {
    let mut env = env("import-noevent");
    let (bytes, written) = agent_file(env.dir.path(), "ne", LinkType::Ethernet, 5);
    deliver(&env, 0, &bytes);
    // The file's own time is settable by whoever wrote it, so an old one
    // changes nothing: the grace period runs from first sight.
    let old = std::time::SystemTime::now() - Duration::from_millis(NO_EVENT_GRACE_MS * 10);
    std::fs::File::options()
        .write(true)
        .open(copy_path(&env, 0))
        .unwrap()
        .set_modified(old)
        .unwrap();
    let t0 = now_ms();
    assert_eq!(run_at(&mut env, 0, t0), Handled::Waiting);
    assert_eq!(
        run_at(&mut env, 0, t0 + NO_EVENT_GRACE_MS - 1),
        Handled::Waiting
    );
    assert!(copy_path(&env, 0).exists());
    assert_eq!(
        run_at(&mut env, 0, t0 + NO_EVENT_GRACE_MS),
        Handled::Discarded
    );
    assert!(!copy_path(&env, 0).exists());
    // No catalog row: an unannounced file can't mark the name as failed.
    assert_eq!(count(&env.conn, "SELECT count(*) FROM recordings"), 0);
    // So when the agent does announce it, the real copy imports.
    announce(&env, 0, &bytes, written);
    deliver(&env, 0, &bytes);
    assert_eq!(
        run(&mut env, 0, &Limits::default()),
        Handled::Imported(Outcome::Indexed { frames: 5 })
    );
}

#[test]
fn a_correct_copy_after_a_mismatched_one_is_still_imported() {
    let mut env = env("import-retry");
    let (bytes, written) = agent_file(env.dir.path(), "retry", LinkType::Ethernet, 20);
    announce(&env, 0, &bytes, written);
    let mut wrong = bytes.clone();
    let at = wrong.len() - 30;
    wrong[at] ^= 0xff;
    deliver(&env, 0, &wrong);
    assert_eq!(
        run(&mut env, 0, &Limits::default()),
        Handled::Refused {
            reason: "source_mismatch".into()
        }
    );
    assert!(!private_path(&env, 0).exists());
    deliver(&env, 0, &bytes);
    assert_eq!(
        run(&mut env, 0, &Limits::default()),
        Handled::Imported(Outcome::Indexed { frames: 20 })
    );
}

#[test]
fn an_announced_copy_that_fails_preflight_is_refused_with_its_reason() {
    let mut env = env("import-preflight");
    let head = Capture::new().section().interface(LINKTYPE_ETHERNET);
    let at = head.offset();
    let bytes = head
        .block(DSB, b"TLSK\x10\x00\x00\x00CLIENT_RANDOM ab cd")
        .packet(0, 1, &[1; 20])
        .finish();
    announce(&env, 0, &bytes, 1);
    deliver(&env, 0, &bytes);
    assert_eq!(
        run(&mut env, 0, &Limits::default()),
        Handled::Refused {
            reason: format!("secrets_block {at}")
        }
    );
    assert!(!copy_path(&env, 0).exists());
    assert_eq!(count(&env.conn, "SELECT count(*) FROM frames"), 0);
}

#[test]
fn a_symlink_in_the_inbox_is_refused_without_being_followed() {
    let mut env = env("import-symlink");
    let (bytes, written) = agent_file(env.dir.path(), "sl", LinkType::Ethernet, 5);
    let target = env.dir.path().join("elsewhere.pcapng");
    std::fs::write(&target, &bytes).unwrap();
    announce(&env, 0, &bytes, written);
    std::os::unix::fs::symlink(&target, copy_path(&env, 0)).unwrap();
    assert_eq!(
        run(&mut env, 0, &Limits::default()),
        Handled::Refused {
            reason: "not_a_regular_file".into()
        }
    );
    assert!(target.exists(), "the link's target is untouched");
    assert_eq!(frames(&env.conn, 0), 0);
}

#[test]
fn the_scan_ignores_files_that_are_not_recording_names() {
    let mut env = env("import-names");
    for name in [
        format!("{RUN}-0.pcapng.part"),
        "notes.txt".into(),
        format!("{RUN}-01.pcapng"),
    ] {
        std::fs::write(env.inbox.paths.inbox.join(&name), b"x").unwrap();
    }
    assert!(env.inbox.scan(&env.conn, &now_ms).unwrap().is_empty());
    assert_eq!(
        std::fs::read_dir(&env.inbox.paths.inbox).unwrap().count(),
        3,
        "nothing deleted"
    );
}

/// Measures the import rate and the index's bytes per frame for 1 million
/// frames (the spec's numbers: about 32k frames/s and 160 bytes a row in
/// the spike). Run in release, by hand:
/// `cargo test --release -p netmon-query --test catalog_import -- --ignored --nocapture`
#[test]
#[ignore]
fn measure_a_million_frame_import() {
    let mut env = env("import-measure");
    let n = 1_000_000;
    let (bytes, written) = agent_file(env.dir.path(), "measure", LinkType::Ethernet, n);
    announce(&env, 0, &bytes, written);
    deliver(&env, 0, &bytes);
    let db = env.dir.path().join("packets.db");
    let before = std::fs::metadata(&db).unwrap().len();
    let started = std::time::Instant::now();
    assert_eq!(
        run(&mut env, 0, &Limits::default()),
        Handled::Imported(Outcome::Indexed { frames: n })
    );
    let took = started.elapsed();
    env.conn
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
        .unwrap();
    let after = std::fs::metadata(&db).unwrap().len();
    println!(
        "measure: {n} frames ({} MiB file) in {:.1} s = {:.0} frames/s (copy, hash, preflight and import); \
         packets.db grew {} MiB = {:.0} bytes/frame",
        bytes.len() >> 20,
        took.as_secs_f64(),
        n as f64 / took.as_secs_f64(),
        (after - before) >> 20,
        (after - before) as f64 / n as f64
    );
}

#[test]
fn a_private_copy_left_by_a_crash_is_adopted_after_rehashing() {
    let mut env = env("import-adopt");
    let (bytes, written) = agent_file(env.dir.path(), "adopt", LinkType::Ethernet, 12);
    announce(&env, 0, &bytes, written);
    // As if the process died after renaming the private copy into place
    // and deleting the inbox copy, but before writing the catalog row.
    std::fs::write(private_path(&env, 0), &bytes).unwrap();
    let handled = env.inbox.scan(&env.conn, &now_ms).unwrap();
    assert_eq!(
        handled,
        vec![(id(0), Handled::Imported(Outcome::Indexed { frames: 12 }))]
    );
    // A tampered leftover is deleted, not adopted.
    let (other, n) = agent_file(env.dir.path(), "adopt1", LinkType::Ethernet, 4);
    announce(&env, 1, &other, n);
    let mut bad = other.clone();
    let at = bad.len() - 10;
    bad[at] ^= 1;
    std::fs::write(private_path(&env, 1), &bad).unwrap();
    env.inbox.scan(&env.conn, &now_ms).unwrap();
    assert!(!private_path(&env, 1).exists());
    assert_eq!(count(&env.conn, "SELECT count(*) FROM recordings"), 1);
}

#[test]
fn the_sweep_removes_leftovers_nothing_accounts_for() {
    let mut env = env("import-sweep");
    let (bytes, written) = agent_file(env.dir.path(), "sweep", LinkType::Ethernet, 3);
    announce(&env, 0, &bytes, written);
    deliver(&env, 0, &bytes);
    run(&mut env, 0, &Limits::default());
    let captures = env.inbox.paths.captures.clone();
    let part = captures.join(format!("{}.pcapng.part", id(1)));
    let orphan = private_path(&env, 2);
    let junk = captures.join("notes.txt");
    for path in [&part, &orphan, &junk] {
        std::fs::write(path, b"x").unwrap();
    }
    env.inbox.scan(&env.conn, &now_ms).unwrap();
    assert!(
        private_path(&env, 0).exists(),
        "an indexed recording's copy stays"
    );
    for path in [&part, &orphan, &junk] {
        assert!(!path.exists(), "{} should be swept", path.display());
    }
}

#[test]
fn an_inbox_too_full_to_count_leaves_no_room() {
    let mut env = env("import-full");
    let (bytes, written) = agent_file(env.dir.path(), "full", LinkType::Ethernet, 3);
    for i in 0..=netmon_query::catalog::inbox::MAX_DIR_ENTRIES {
        std::fs::write(env.inbox.paths.inbox.join(format!("junk-{i}")), b"").unwrap();
    }
    assert_eq!(
        netmon_query::catalog::inbox::usage_bytes(&env.inbox.paths),
        u64::MAX
    );
    announce(&env, 0, &bytes, written);
    deliver(&env, 0, &bytes);
    assert_eq!(run(&mut env, 0, &Limits::default()), Handled::NoRoom);
    // Announced copies are found from the table, not by directory order.
    let handled = env.inbox.scan(&env.conn, &now_ms).unwrap();
    assert_eq!(handled[0], (id(0), Handled::NoRoom));
}

#[test]
fn a_reannounced_recording_keeps_only_the_new_identity() {
    let mut env = env("import-reannounce");
    let (first, n1) = agent_file(env.dir.path(), "re1", LinkType::Ethernet, 6);
    announce(&env, 0, &first, n1);
    let mut wrong = first.clone();
    let at = wrong.len() - 20;
    wrong[at] ^= 1;
    deliver(&env, 0, &wrong);
    assert!(matches!(
        run(&mut env, 0, &Limits::default()),
        Handled::Refused { .. }
    ));
    // The agent announces different bytes under the same name.
    let (second, n2) = agent_file(env.dir.path(), "re2", LinkType::Ethernet, 9);
    announce(&env, 0, &second, n2);
    deliver(&env, 0, &second);
    assert_eq!(
        run(&mut env, 0, &Limits::default()),
        Handled::Imported(Outcome::Indexed { frames: 9 })
    );
    let (sha, len): (String, i64) = env
        .conn
        .query_row(
            "SELECT sha256, bytes FROM recordings WHERE recording_id = ?1",
            [id(0)],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        (sha, len as usize),
        (hash(&second[..]).unwrap().1, second.len())
    );
}

#[test]
fn a_second_copy_of_an_indexed_recording_is_deleted() {
    let mut env = env("import-dup");
    let (bytes, written) = agent_file(env.dir.path(), "dup", LinkType::Ethernet, 4);
    announce(&env, 0, &bytes, written);
    deliver(&env, 0, &bytes);
    run(&mut env, 0, &Limits::default());
    announce(&env, 0, &bytes, written);
    deliver(&env, 0, &bytes);
    env.inbox.scan(&env.conn, &now_ms).unwrap();
    assert!(
        !copy_path(&env, 0).exists(),
        "the duplicate leaves the inbox"
    );
    assert_eq!(count(&env.conn, "SELECT count(*) FROM expected"), 0);
    assert_eq!(state(&env.conn, 0).0, "indexed");
}

#[test]
fn a_directory_under_an_announced_name_holds_no_slot() {
    let mut env = env("import-dirs");
    for segment in 0..netmon_query::catalog::inbox::MAX_NEW_PER_SCAN as u32 {
        let (b, n) = agent_file(
            env.dir.path(),
            &format!("d{segment}"),
            LinkType::Ethernet,
            1,
        );
        announce(&env, segment, &b, n);
        std::fs::create_dir(copy_path(&env, segment)).unwrap();
    }
    let late = netmon_query::catalog::inbox::MAX_NEW_PER_SCAN as u32;
    let (bytes, written) = agent_file(env.dir.path(), "late", LinkType::Ethernet, 3);
    announce(&env, late, &bytes, written);
    deliver(&env, late, &bytes);
    let handled = env.inbox.scan(&env.conn, &now_ms).unwrap();
    assert_eq!(
        handled,
        vec![(id(late), Handled::Imported(Outcome::Indexed { frames: 3 }))]
    );
    assert_eq!(count(&env.conn, "SELECT count(*) FROM recordings"), 1);
}

#[test]
fn an_unreadable_copy_is_kept_for_the_next_scan_not_refused() {
    use std::os::unix::fs::PermissionsExt;
    let mut env = env("import-eacces");
    let (bytes, written) = agent_file(env.dir.path(), "eacces", LinkType::Ethernet, 5);
    announce(&env, 0, &bytes, written);
    deliver(&env, 0, &bytes);
    let path = copy_path(&env, 0);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::File::open(&path).is_ok() {
        return; // running as root: permissions don't apply
    }
    assert_eq!(run(&mut env, 0, &Limits::default()), Handled::NoRoom);
    assert!(path.exists());
    assert_eq!(count(&env.conn, "SELECT count(*) FROM recordings"), 0);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert_eq!(
        run(&mut env, 0, &Limits::default()),
        Handled::Imported(Outcome::Indexed { frames: 5 })
    );
}

#[test]
fn each_batch_stays_inside_its_cap_reservation_wal_included() {
    use netmon_query::catalog::import::{batch_reservation, import};
    use netmon_query::catalog::preflight::preflight;
    let env = env("import-wal");
    let (bytes, _) = agent_file(env.dir.path(), "wal", LinkType::Ethernet, 30_000);
    env.conn
        .execute(
            "INSERT INTO recordings (recording_id, run_id, segment, sha256, bytes, state, \
             imported_at_ms, expires_at_ms, updated_at_ms) \
             VALUES (?1, ?2, 0, '', 0, 'importing', 0, 0, 0)",
            [id(0), RUN.to_string()],
        )
        .unwrap();
    let report = preflight(&bytes[..]).unwrap();
    let limits = Limits::default();
    let db = env.dir.path().join("packets.db");
    let wal = env.dir.path().join("packets.db-wal");
    let size = |p: &Path| std::fs::metadata(p).map_or(0, |m| m.len());
    // At each cap check: the database, and the WAL the last batch left.
    let checks = std::cell::RefCell::new(Vec::new());
    let outcome = import(
        &env.conn,
        &id(0),
        &bytes[..],
        &report,
        &limits,
        || {
            checks.borrow_mut().push((size(&db), size(&wal)));
            u64::MAX
        },
        now_ms,
    )
    .unwrap();
    assert_eq!(outcome, Outcome::Indexed { frames: 30_000 });
    checks.borrow_mut().push((size(&db), size(&wal)));
    let checks = checks.into_inner();
    assert!(checks.len() >= 6, "{checks:?}");
    for pair in checks.windows(2) {
        let ((db_before, _), (db_after, wal_after)) = (pair[0], pair[1]);
        // The WAL was truncated right after the earlier check, so the batch
        // at its largest is the database growth plus the WAL it left.
        let peak = db_after.saturating_sub(db_before) + wal_after;
        assert!(
            peak <= batch_reservation(&limits),
            "a batch needed {peak} bytes; reserved {}",
            batch_reservation(&limits)
        );
    }
    assert_eq!(size(&wal), 0, "the WAL is truncated when the import ends");
}

/// KAN-327 stage 3: a copy made the way the relay makes it (0640, in the
/// inbox's group) imports, and the read-only `recordings` answer shows it
/// indexed with its frame count and time span.
#[test]
fn a_relay_handover_copy_imports_and_shows_in_recordings() {
    use netmon_query::catalog::list::Reader;
    use std::os::unix::fs::PermissionsExt;
    let mut env = env("import-handover");
    let (bytes, written) = agent_file(env.dir.path(), "rec", LinkType::Ethernet, 321);
    announce(&env, 7, &bytes, written);
    deliver(&env, 7, &bytes);
    std::fs::set_permissions(copy_path(&env, 7), std::fs::Permissions::from_mode(0o640)).unwrap();
    let reader = Reader::open(&env.dir.path().join("packets.db"), env.inbox.paths.clone()).unwrap();
    assert!(reader.list(None).unwrap().recordings.is_empty());

    assert_eq!(
        run(&mut env, 7, &Limits::default()),
        Handled::Imported(Outcome::Indexed { frames: 321 })
    );
    let listing = reader.list(None).unwrap();
    assert_eq!(listing.recordings.len(), 1);
    let row = &listing.recordings[0];
    assert_eq!(row["recordingId"], id(7));
    assert_eq!(row["state"], "indexed");
    assert_eq!(row["framesIndexed"], 321);
    assert_eq!(row["framesTotal"], 321);
    assert_eq!(row["bytes"], bytes.len() as u64);
    // The agent file's first frame is at 1_700_000_000_000_000_000 ns.
    assert_eq!(row["firstMs"], 1_700_000_000_000u64);
    // The private copy now counts under the cap.
    assert!(listing.used_bytes >= bytes.len() as u64);
}
