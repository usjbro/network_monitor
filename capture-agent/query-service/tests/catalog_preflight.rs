//! KAN-327: preflight accepts the agent's own files and refuses each kind
//! of malformed or hostile file with its specific reason.

mod common;

use common::capture::*;
use netmon_query::catalog::preflight::{preflight, Preflight, Refusal, MAX_INTERFACES};
use std::io::Cursor;

fn check(bytes: Vec<u8>) -> Result<Preflight, Refusal> {
    preflight(Cursor::new(bytes))
}

fn good() -> Capture {
    Capture::new()
        .section()
        .interface(LINKTYPE_ETHERNET)
        .packet(
            0,
            1_000,
            &tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 5000, 443, 0x02, b""),
        )
        .stats()
        .packet(
            0,
            2_000,
            &udp_frame([10, 0, 0, 2], [10, 0, 0, 1], 53, 5353, b"x"),
        )
}

#[test]
fn a_well_formed_file_passes_with_its_totals() {
    let bytes = good().finish();
    let len = bytes.len() as u64;
    assert_eq!(
        check(bytes).unwrap(),
        Preflight {
            sections: 1,
            interfaces: 1,
            packets: 2,
            bytes: len,
        }
    );
}

#[test]
fn a_file_the_agent_wrote_passes() {
    let dir = common::TempDir::new("preflight-agent");
    let path = dir.path().join("run.pcapng");
    let idb = netmon_packet::pcapng::InterfaceDescriptionBlock {
        interface_name: "en0".into(),
        link_type: netmon_packet::parse::LinkType::Ethernet,
        snaplen: 65535,
    };
    let mut writer = netmon_packet::pcapng::Writer::create(&path, &idb, "host", "0.1.0").unwrap();
    for i in 0..10u64 {
        writer
            .write_packet(
                std::time::UNIX_EPOCH + std::time::Duration::from_nanos(1_000 + i),
                netmon_packet::pcapng::Direction::Inbound,
                &tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 5000, 443, 0x10, b"hi"),
            )
            .unwrap();
        writer.write_interface_stats(i, 0).unwrap();
    }
    let summary = writer.finish().unwrap();
    let report = preflight(std::fs::File::open(&path).unwrap()).unwrap();
    assert_eq!(report.packets, summary.packets);
    assert_eq!(report.bytes, summary.file_bytes);
}

#[test]
fn not_pcapng() {
    assert_eq!(check(b"GIF89a....".to_vec()), Err(Refusal::NotPcapng));
    assert_eq!(check(Vec::new()), Err(Refusal::NotPcapng));
    let idb_first = Capture::new().interface(LINKTYPE_ETHERNET).finish();
    assert_eq!(check(idb_first), Err(Refusal::NotPcapng));
}

#[test]
fn truncated_mid_block() {
    let head = Capture::new().section().interface(LINKTYPE_ETHERNET);
    let at = head.offset();
    let mut bytes = head.packet(0, 1, &[0xab; 40]).finish();
    bytes.truncate(bytes.len() - 10);
    let refusal = check(bytes).unwrap_err();
    assert_eq!(refusal, Refusal::TruncatedAt { offset: at });
    assert_eq!(refusal.to_string(), format!("truncated_at {at}"));
}

#[test]
fn bad_block_length() {
    let head = Capture::new().section();
    let at = head.offset() as usize;
    let mut bytes = head.interface(LINKTYPE_ETHERNET).finish();
    bytes[at + 4] = bytes[at + 4].wrapping_add(2);
    let refusal = check(bytes).unwrap_err();
    assert!(
        matches!(&refusal, Refusal::BadBlock { offset, .. } if *offset == at as u64),
        "{refusal}"
    );
    assert!(refusal.to_string().starts_with(&format!("bad_block {at} ")));
}

#[test]
fn decryption_secrets_block() {
    let head = Capture::new().section().interface(LINKTYPE_ETHERNET);
    let at = head.offset();
    let bytes = head
        .block(DSB, b"TLSK\x10\x00\x00\x00CLIENT_RANDOM xx")
        .packet(0, 1, &[1; 20])
        .finish();
    assert_eq!(check(bytes), Err(Refusal::SecretsBlock { offset: at }));
}

#[test]
fn unknown_and_simple_packet_blocks_are_refused_not_skipped() {
    for block_type in [SPB, 0x0000_0BAD, 0x4000_0001, 2] {
        let head = Capture::new().section().interface(LINKTYPE_ETHERNET);
        let at = head.offset();
        let bytes = head.block(block_type, &[0; 16]).finish();
        assert_eq!(
            check(bytes),
            Err(Refusal::UnsupportedBlock {
                offset: at,
                block_type
            }),
            "block type {block_type:#x}"
        );
    }
}

#[test]
fn too_many_interfaces_in_one_section() {
    let mut capture = Capture::new().section();
    for _ in 0..MAX_INTERFACES {
        capture = capture.interface(LINKTYPE_ETHERNET);
    }
    assert!(check(capture.clone().finish()).is_ok());
    let at = capture.offset();
    let bytes = capture.interface(LINKTYPE_ETHERNET).finish();
    assert_eq!(check(bytes), Err(Refusal::TooManyInterfaces { offset: at }));
}

#[test]
fn too_many_interfaces_across_sections() {
    let mut capture = Capture::new();
    for _ in 0..2 {
        capture = capture.section();
        for _ in 0..MAX_INTERFACES / 2 {
            capture = capture.interface(LINKTYPE_ETHERNET);
        }
    }
    let at = capture.offset();
    let bytes = capture.interface(LINKTYPE_ETHERNET).finish();
    assert_eq!(check(bytes), Err(Refusal::TooManyInterfaces { offset: at }));
}

#[test]
fn too_many_sections() {
    let mut capture = Capture::new();
    for _ in 0..16 {
        capture = capture.section().interface(LINKTYPE_RAW);
    }
    assert!(check(capture.clone().finish()).is_ok());
    let at = capture.offset();
    assert_eq!(
        check(capture.section().finish()),
        Err(Refusal::TooManySections { offset: at })
    );
}

#[test]
fn an_unsupported_section_version_is_refused() {
    let bytes = Capture::new()
        .section_version(2, 0)
        .interface(LINKTYPE_ETHERNET)
        .finish();
    assert_eq!(check(bytes), Err(Refusal::UnsupportedSection { offset: 0 }));
}

#[test]
fn an_unsupported_link_type_is_refused() {
    let head = Capture::new().section();
    let at = head.offset();
    let bytes = head.interface(147).finish();
    assert_eq!(
        check(bytes),
        Err(Refusal::UnsupportedLinkType {
            offset: at,
            link_type: 147
        })
    );
}

#[test]
fn a_packet_on_an_undefined_interface_is_a_bad_block() {
    let head = Capture::new().section().interface(LINKTYPE_ETHERNET);
    let at = head.offset();
    let bytes = head.packet(3, 1, &[1; 20]).finish();
    assert!(matches!(
        check(bytes).unwrap_err(),
        Refusal::BadBlock { offset, .. } if offset == at
    ));
}
