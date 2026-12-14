//! KAN-364: `docs/protocols/decoders.json` declares what the agent decodes,
//! and CI checks the protocol catalog against it
//! (`scripts/protocols/check-catalog.mjs`). This test keeps the
//! declaration honest: every entry is run through the real parser or L7
//! sniffer and must come out decoded. An entry naming a decoder this test
//! doesn't know fails, so a new decoder can't be declared without a check.

// Shared with protocol_regression.rs; this test uses only a few of them.
#[allow(dead_code)]
mod fixtures;

use capture_agent::l7::{is_dns_over_tcp, sniff_for_transport, L7Info, L7Sniff};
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

/// The IP protocol number each decoder name stands for, so a declaration
/// can't pair a decoder with the wrong number (both ICMPs parse as `Icmp`).
fn decoder_number(decoder: &str) -> Option<u64> {
    match decoder {
        "ICMP" => Some(1),
        "TCP" => Some(6),
        "UDP" => Some(17),
        "ICMPv6" => Some(58),
        _ => None,
    }
}

/// Where each hand-written port decoder applies. DNS over UDP, DNS over TCP
/// and TLS are dispatched by port (`l7::sniff_l7_desegmenting`,
/// `l7::is_dns_over_tcp`); HTTP is sniffed by content on any port and is
/// declared on its registered port. Content sniffing would let the payload
/// check below pass on any port, so a declared port must also be listed
/// here: adding one means adding the agent change that makes it true.
fn decoder_ports(decoder: &str) -> Option<&'static [(u16, &'static str)]> {
    match decoder {
        "DNS" => Some(&[(53, "udp")]),
        "DNS-TCP" => Some(&[(53, "tcp")]),
        "HTTP" => Some(&[(80, "tcp")]),
        "TLS" => Some(&[(443, "tcp")]),
        _ => None,
    }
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

fn check_ip(number: u64, decoder: &str) -> Result<(), String> {
    if let Some(n) = decoder_number(decoder) {
        if n != number {
            return Err(format!("`{decoder}` is IP protocol {n}, not {number}"));
        }
    }
    let want = expected_transport(decoder)?;
    let data = ip_packet(number)?;
    let parsed = parse_packet(&data, LinkType::Raw).ok_or("did not parse")?;
    if parsed.protocol == want {
        Ok(())
    } else {
        Err(format!("parsed as {:?}", parsed.protocol))
    }
}

fn sniffed(payload: &[u8], protocol: TransportProtocol, port: u16) -> Option<L7Info> {
    match sniff_for_transport(payload, protocol, Some(50000), Some(port)) {
        L7Sniff::Decided(info) => Some(info),
        _ => None,
    }
}

fn check_port(decoder: &str, port: u16, transport: &str) -> Result<(), String> {
    // Fail closed: a decoder with no port table is rejected, not waved through.
    let Some(ports) = decoder_ports(decoder) else {
        return Err(format!(
            "unknown port decoder `{decoder}` over {transport}: add its port table and a check for it here"
        ));
    };
    if !ports.contains(&(port, transport)) {
        return Err(format!(
            "{port}/{transport} is declared `{decoder}`, but the agent applies {decoder} only on {ports:?}"
        ));
    }
    if decoder == "DNS-TCP" && !is_dns_over_tcp(TransportProtocol::Tcp, Some(50000), Some(port)) {
        return Err(format!(
            "{port}/tcp is declared DNS-TCP but is not DNS over TCP to the agent"
        ));
    }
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
        let result = check_ip(number, decoder);
        if let Err(msg) = result {
            failures.push(format!("IP protocol {number} ({decoder}): {msg}"));
        }
    }

    for e in entries(&v, "length_only_ip_protocols") {
        let number = match e.as_u64().map(u8::try_from) {
            Some(Ok(n)) => n,
            _ => {
                failures.push(format!("length_only_ip_protocols: {e} is not 0-255"));
                continue;
            }
        };
        match parse_packet(&ipv6_with_extension(number), LinkType::Raw) {
            Some(p) if p.protocol == TransportProtocol::Tcp => {}
            other => failures.push(format!(
                "IPv6 extension {number} is declared length-only but TCP behind it parsed as {:?}",
                other.map(|p| p.protocol)
            )),
        }
    }

    for e in entries(&v, "ports") {
        let port = match e["port"].as_u64().map(u16::try_from) {
            Some(Ok(p)) => p,
            _ => {
                failures.push(format!("ports: {} is not 0-65535", e["port"]));
                continue;
            }
        };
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

#[test]
fn a_decoder_declared_on_a_port_where_it_does_not_apply_is_rejected() {
    // Content sniffing would decode these payloads anywhere; the port table
    // is what makes the declaration mean something.
    assert!(check_port("HTTP", 8080, "tcp").is_err());
    assert!(check_port("DNS", 5353, "udp").is_err());
    assert!(check_port("TLS", 8443, "tcp").is_err());
    assert!(check_port("HTTP", 80, "tcp").is_ok());
}

#[test]
fn a_decoder_paired_with_the_wrong_number_is_rejected() {
    assert!(check_ip(58, "ICMP").is_err());
    assert!(check_ip(1, "ICMPv6").is_err());
    assert!(check_ip(17, "TCP").is_err());
    assert!(check_ip(58, "ICMPv6").is_ok());
}
