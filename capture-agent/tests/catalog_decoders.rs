//! KAN-364: `docs/protocols/decoders.json` declares what the agent decodes,
//! and CI checks the protocol catalog against it
//! (`.github/scripts/check-protocol-catalog.mjs`). This test keeps the
//! declaration honest: every entry is run through the real parser or L7
//! sniffer and must come out decoded. An entry naming a decoder this test
//! doesn't know fails, so a new decoder can't be declared without a check.

// Shared with protocol_regression.rs; this test uses only a few of them.
#[allow(dead_code)]
mod fixtures;

use capture_agent::l7::{sniff_for_transport, L7Info, L7Sniff};
use capture_agent::parse::{parse_packet, LinkType, TransportProtocol};
use etherparse::PacketBuilder;
use serde_json::Value;

const DECLARATION: &str = include_str!("../../docs/protocols/decoders.json");

fn declaration() -> Value {
    serde_json::from_str(DECLARATION).expect("decoders.json is valid JSON")
}

fn entries<'a>(v: &'a Value, key: &str) -> &'a Vec<Value> {
    v[key]
        .as_array()
        .unwrap_or_else(|| panic!("decoders.json: `{key}` is not an array"))
}

fn ip_packet(number: u64) -> Result<Vec<u8>, String> {
    let mut data = Vec::new();
    let v4 = || PacketBuilder::ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64);
    let v6 = || PacketBuilder::ipv6([0xfe; 16], [0xfd; 16], 64);
    match number {
        1 => v4().icmpv4_echo_request(1, 1).write(&mut data, &[0; 8]),
        6 => v4().tcp(40000, 9, 1, 1024).write(&mut data, &[]),
        17 => v4().udp(40000, 9).write(&mut data, &[]),
        58 => v6().icmpv6_echo_request(1, 1).write(&mut data, &[0; 8]),
        other => return Err(format!("no test packet for IP protocol {other}")),
    }
    .map_err(|e| e.to_string())?;
    Ok(data)
}

fn expected_transport(decoder: &str) -> Result<TransportProtocol, String> {
    match decoder {
        "ICMP" | "ICMPv6" => Ok(TransportProtocol::Icmp),
        "TCP" => Ok(TransportProtocol::Tcp),
        "UDP" => Ok(TransportProtocol::Udp),
        other => Err(format!(
            "unknown IP decoder `{other}`: add a check for it here"
        )),
    }
}

/// A raw IPv6 packet whose first extension header is `ext`, followed by an
/// empty TCP header. The parser must skip the extension by its length and
/// still find TCP: that is what `length-only` claims.
fn ipv6_with_extension(ext: u8) -> Vec<u8> {
    let tcp: [u8; 20] = [
        0x9c, 0x40, 0x00, 0x09, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0x04, 0x00, 0, 0, 0, 0,
    ];
    // Every extension here is 8 bytes; the next header after it is TCP (6).
    let extension: [u8; 8] = match ext {
        // Hop-by-hop / destination options: next, hdr-ext-len 0, PadN(4).
        0 | 60 => [6, 0, 1, 4, 0, 0, 0, 0],
        // Routing: next, len 0, type 0, segments left 0, reserved.
        43 => [6, 0, 0, 0, 0, 0, 0, 0],
        // Fragment: next, reserved, offset 0 and M=0 (an atomic fragment), id.
        44 => [6, 0, 0, 0, 0, 0, 0, 1],
        other => panic!("no extension layout for {other}"),
    };
    let payload_len = (extension.len() + tcp.len()) as u16;
    let mut data = vec![0x60, 0, 0, 0];
    data.extend_from_slice(&payload_len.to_be_bytes());
    data.push(ext);
    data.push(64);
    data.extend_from_slice(&[0xfe; 16]);
    data.extend_from_slice(&[0xfd; 16]);
    data.extend_from_slice(&extension);
    data.extend_from_slice(&tcp);
    data
}

fn sniffed(payload: &[u8], protocol: TransportProtocol, port: u16) -> Option<L7Info> {
    match sniff_for_transport(payload, protocol, Some(50000), Some(port)) {
        L7Sniff::Decided(info) => Some(info),
        _ => None,
    }
}

fn check_port(decoder: &str, port: u16, transport: &str) -> Result<(), String> {
    let info = match (decoder, transport) {
        ("DNS", "udp") => sniffed(&fixtures::dns_query(), TransportProtocol::Udp, port),
        ("DNS-TCP", "tcp") => {
            let query = fixtures::dns_query();
            let mut framed = (query.len() as u16).to_be_bytes().to_vec();
            framed.extend_from_slice(&query);
            sniffed(&framed, TransportProtocol::Tcp, port)
        }
        ("HTTP", "tcp") => sniffed(&fixtures::http11_request(), TransportProtocol::Tcp, port),
        ("TLS", "tcp") => sniffed(
            &fixtures::tls12_client_hello().0,
            TransportProtocol::Tcp,
            port,
        ),
        _ => {
            return Err(format!(
                "unknown port decoder `{decoder}` over {transport}: add a check for it here"
            ))
        }
    };
    let ok = matches!(
        (decoder, &info),
        ("DNS" | "DNS-TCP", Some(L7Info::Dns { .. }))
            | ("HTTP", Some(L7Info::Http { .. }))
            | ("TLS", Some(L7Info::TlsClientHello { .. }))
    );
    if ok {
        Ok(())
    } else {
        Err(format!(
            "{port}/{transport} is declared `{decoder}` but decoded as {info:?}"
        ))
    }
}

#[test]
fn every_declared_decoder_decodes() {
    let v = declaration();
    let mut failures = Vec::new();

    for e in entries(&v, "ip_protocols") {
        let number = e["number"].as_u64().expect("ip_protocols[].number");
        let decoder = e["decoder"].as_str().expect("ip_protocols[].decoder");
        let result = expected_transport(decoder).and_then(|want| {
            let data = ip_packet(number)?;
            let parsed = parse_packet(&data, LinkType::Raw).ok_or("did not parse")?;
            if parsed.protocol == want {
                Ok(())
            } else {
                Err(format!("parsed as {:?}", parsed.protocol))
            }
        });
        if let Err(msg) = result {
            failures.push(format!("IP protocol {number} ({decoder}): {msg}"));
        }
    }

    for e in entries(&v, "length_only_ip_protocols") {
        let number = e.as_u64().expect("length_only_ip_protocols[]") as u8;
        match parse_packet(&ipv6_with_extension(number), LinkType::Raw) {
            Some(p) if p.protocol == TransportProtocol::Tcp => {}
            other => failures.push(format!(
                "IPv6 extension {number} is declared length-only but TCP behind it parsed as {:?}",
                other.map(|p| p.protocol)
            )),
        }
    }

    for e in entries(&v, "ports") {
        let port = e["port"].as_u64().expect("ports[].port") as u16;
        let transport = e["transport"].as_str().expect("ports[].transport");
        let decoder = e["decoder"].as_str().expect("ports[].decoder");
        if let Err(msg) = check_port(decoder, port, transport) {
            failures.push(msg);
        }
    }

    assert!(
        entries(&v, "descriptions").is_empty(),
        "descriptions are declared but this test has no check for them yet (E1 adds one)"
    );
    assert!(
        failures.is_empty(),
        "decoders.json is not true:\n{}",
        failures.join("\n")
    );
}

#[test]
fn an_undeclared_decoder_name_is_rejected() {
    assert!(expected_transport("GRE").is_err());
    assert!(check_port("SMTP", 25, "tcp").is_err());
}
