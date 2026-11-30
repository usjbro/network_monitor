use etherparse::{EtherType, LinkExtSlice, NetSlice, SlicedPacket, TransportSlice};

/// The link-layer framing a captured frame's raw bytes are in, matching the
/// open capture handle's datalink type (`pcap::Capture::get_datalink()`,
/// read once at startup in `main.rs` and passed into every `parse_packet`
/// call). Before this existed, `parse_packet` unconditionally assumed
/// Ethernet II framing and silently rejected every frame from a loopback or
/// raw-IP interface — indistinguishable from an idle network (issue #63).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkType {
    /// Standard Ethernet II framing (`DLT_EN10MB`) — real source/destination
    /// MAC addresses precede the network-layer header.
    Ethernet,
    /// BSD loopback framing (`DLT_NULL`/`DLT_LOOP`): a 4-byte
    /// address-family header, then a bare IP packet. No real MAC addresses
    /// exist on a loopback interface. The address-family value itself is
    /// never inspected — the IP header right after it is self-describing
    /// (its version nibble is 4 or 6) — so skipping exactly 4 bytes is
    /// correct regardless of which byte order that platform used for it.
    NullLoopback,
    /// Raw IP framing (`DLT_RAW`): the frame *is* the IP packet, with no
    /// link header at all.
    Raw,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportProtocol {
    Tcp,
    Udp,
    Icmp,
    Other,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TcpFlags {
    pub syn: bool,
    pub ack: bool,
    pub fin: bool,
    pub rst: bool,
    pub window_size: u16,
    pub ack_number: u32,
    /// PSH, carried into KAN-129's sample flags byte.
    pub psh: bool,
    /// KAN-129 (spec D4): the window-scale option's shift count (RFC 7323,
    /// kind 3), unclamped as on the wire. Present only on a SYN-flagged
    /// segment whose option list is well formed and carries the option;
    /// RFC 7323 §2.2 says the option means nothing on any other segment.
    pub window_scale: Option<u8>,
}

/// Walks a TCP option list (the bytes after the fixed 20-byte header) for
/// the window-scale option. Every bound is checked: kind 0 (EOL) ends the
/// list, kind 1 (NOP) is one byte, every other kind needs a length byte of
/// at least 2 that fits in what remains, and kind 3 must be exactly 3 bytes.
/// Any violation makes the whole list untrustworthy and yields `None`, even
/// if a window-scale option was read before it.
pub fn tcp_window_scale_option(options: &[u8]) -> Option<u8> {
    let mut found = None;
    let mut i = 0;
    while i < options.len() {
        match options[i] {
            0 => break,
            1 => i += 1,
            kind => {
                let len = usize::from(*options.get(i + 1)?);
                if len < 2 || len > options.len() - i {
                    return None;
                }
                if kind == 3 {
                    if len != 3 {
                        return None;
                    }
                    found = found.or(Some(options[i + 2]));
                }
                i += len;
            }
        }
    }
    found
}

#[derive(Debug, Clone)]
pub struct ParsedPacket {
    pub src_mac: String,
    pub dst_mac: String,
    pub src_ip: String,
    pub dst_ip: String,
    pub protocol: TransportProtocol,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub tcp_flags: Option<TcpFlags>,
    pub seq: Option<u32>,
    pub ttl: u8,
    pub total_len: u16,
    pub payload: Vec<u8>,
    /// Every byte before `payload` starts, in whichever slice was actually
    /// parsed — the Ethernet/IP/transport headers, with no artificial cap
    /// (bounded naturally: every currently-decoded field lives in a fixed
    /// header portion, worst case Ethernet+VLAN+IPv4+TCP ≈ 78 bytes). Used
    /// to build the wire's `headerHexDump`, a separate pane from the
    /// existing payload-only `hexDump`.
    pub header_bytes: Vec<u8>,
    /// Length of the parsed IP header and its extension headers, including
    /// IPv4 options or IPv6 extensions, from the network-layer slice.
    pub ip_header_len: u32,
    /// Length of the parsed TCP/UDP header, including TCP options.
    pub transport_header_len: u32,
    /// 4 or 6, from the IP header actually parsed.
    pub ip_version: u8,
    /// IPv4 header checksum. Always `None` for IPv6, which has no header
    /// checksum field — that is a protocol fact, not a gap.
    pub ip_checksum: Option<u16>,
    /// The 802.1Q VLAN identifier (0-4094), as a decimal string, if this
    /// frame carried a VLAN tag between its Ethernet header and network
    /// layer. `None` for untagged frames — not a gap: most traffic on a
    /// typical access-port capture is untagged, and that is the correct,
    /// honest value for it. Only the outermost tag is reported when a frame
    /// is double-tagged (QinQ); see `docs/wire-protocol.md`.
    pub vlan_tag: Option<String>,
    /// How many payload bytes the IP header itself says follow it: IPv4's
    /// `total_length` minus its header length, or IPv6's `payload_length`
    /// minus its extension headers. Saturating throughout, so a header
    /// declaring less than its own length yields 0 rather than underflowing.
    ///
    /// Distinct from `payload.len()` on purpose (JAM-16): the two differ
    /// exactly when the capture cut a frame short of what the sender
    /// actually sent, and `payload.len()` alone cannot tell that apart from
    /// a frame that was simply never captured. See
    /// `docs/superpowers/specs/2026-09-28-stream-reassembly-design.md`, and
    /// note the reachability caveat recorded there and on
    /// `reassembly::ReassemblyStatus`: `parse_packet` currently rejects a
    /// frame shorter than its declared length outright, so today this
    /// equals the captured transport payload length for every packet that
    /// parses at all.
    pub ip_declared_payload_len: u32,
    /// Present only for an IPv4 frame that is a fragment — `more_fragments`
    /// set, or a nonzero fragment offset. `None` for every unfragmented
    /// packet, which is the overwhelming majority of real traffic.
    pub ip_fragment: Option<Ipv4Fragment>,
}

/// One IPv4 fragment's reassembly inputs, carried separately from
/// `ParsedPacket`'s own fields because a fragment has no transport layer for
/// etherparse to decode (see `parse_packet`'s
/// `parses_a_non_first_ipv4_fragment_...` test) and therefore no `payload`,
/// `src_port`, or `dst_port` of its own until something rejoins it.
///
/// `ParsedPacket::payload` deliberately stays empty for a fragment —
/// unchanged existing behavior, so nothing about per-frame output (the
/// packet event's `hexDump`, the field registry) moves because reassembly
/// was added. The fragment's bytes live here instead.
#[derive(Debug, Clone)]
pub struct Ipv4Fragment {
    /// The IPv4 header's identification field — part of RFC 791's
    /// reassembly key, together with source, destination, and protocol.
    pub identification: u16,
    /// This fragment's payload offset within the reassembled datagram, in
    /// bytes (the header's 13-bit fragment offset, which counts 8-byte
    /// units, already multiplied out).
    pub offset_bytes: u32,
    /// The header's MF bit. The one fragment with this clear is the last,
    /// and is what makes the datagram's total length knowable.
    pub more_fragments: bool,
    /// The IPv4 header's protocol number, part of the reassembly key: two
    /// datagrams between the same hosts can reuse an identification value
    /// for different protocols.
    pub protocol: u8,
    /// This fragment's own IPv4 header bytes exactly as captured, including
    /// options. Kept so a completed reassembly can rebuild a *real* IPv4
    /// datagram (header, with length and fragment fields fixed up, followed
    /// by the rejoined payload) and hand it straight back to `parse_packet`
    /// — reusing all existing transport decoding rather than growing a
    /// second copy of it.
    pub header: Vec<u8>,
    /// This fragment's payload bytes as captured.
    pub payload: Vec<u8>,
}

fn mac_to_string(mac: [u8; 6]) -> String {
    mac.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Reported for a frame captured on a link type with no real link-layer
/// addresses at all (loopback, raw IP) — an honest, visibly-synthetic
/// all-zero value rather than omitting the field or fabricating a
/// plausible-looking one.
const NO_MAC: &str = "00:00:00:00:00:00";

/// Byte length of the BSD loopback header (`DLT_NULL`/`DLT_LOOP`): a single
/// 4-byte address-family value, immediately followed by the IP packet.
const NULL_LOOPBACK_HEADER_LEN: usize = 4;

/// Never panics on malformed input — returns None instead. This function
/// delegates to the classified parser, exercised by the cargo-fuzz target
/// in `fuzz/fuzz_targets/parse_packet.rs` on untrusted, attacker-reachable
/// bytes for every `LinkType`.
pub fn parse_packet(data: &[u8], link_type: LinkType) -> Option<ParsedPacket> {
    parse_packet_result(data, link_type).ok()
}

/// A decode failure is distinct from successfully decoded Ethernet framing
/// whose payload protocol this IP-only agent intentionally does not track.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseFailure {
    Malformed,
    UnsupportedNonIp,
}

/// Classify only after etherparse validates the framing and any supported
/// protocol headers. A truncated ARP/VLAN/IP header remains a decode failure;
/// unknown EtherTypes are unsupported, not proof their payload is valid.
/// The Option-returning API above remains available to existing consumers
/// while the fuzz target exercises this classified path for every link type.
pub fn parse_packet_result(data: &[u8], link_type: LinkType) -> Result<ParsedPacket, ParseFailure> {
    match link_type {
        LinkType::Ethernet => {
            let sliced = SlicedPacket::from_ethernet(data).map_err(|_| ParseFailure::Malformed)?;
            if !matches!(
                sliced.net,
                Some(NetSlice::Ipv4(_)) | Some(NetSlice::Ipv6(_))
            ) {
                // Opaque MACsec can conceal IP traffic. A decodable SecTag
                // without an inspectable next protocol is still a decode
                // failure for this agent, not evidence of unsupported non-IP.
                if sliced.link_exts.iter().any(|ext| {
                    matches!(ext, LinkExtSlice::Macsec(macsec)
                        if macsec.header.encrypted() || macsec.header.userdata_changed())
                }) {
                    return Err(ParseFailure::Malformed);
                }
                // etherparse can return success when its bounded link-extension
                // array fills, before validating the next known header. Do not
                // silently certify that undecoded encapsulation as non-IP.
                const DECODER_KNOWN_ETHER_TYPES: [EtherType; 7] = [
                    EtherType::VLAN_TAGGED_FRAME,
                    EtherType::PROVIDER_BRIDGING,
                    EtherType::VLAN_DOUBLE_TAGGED_FRAME,
                    EtherType::MACSEC,
                    EtherType::IPV4,
                    EtherType::IPV6,
                    EtherType::ARP,
                ];
                if sliced
                    .payload_ether_type()
                    .is_some_and(|kind| DECODER_KNOWN_ETHER_TYPES.contains(&kind))
                {
                    return Err(ParseFailure::Malformed);
                }
                // These undecoded WAN/carrier/bridging encapsulations may carry
                // IP. Keep a health signal until inner decoding exists (JAM-253);
                // this is separate from the decoder-limit guard above.
                const IP_CARRYING_ENCAPSULATIONS: [EtherType; 5] = [
                    EtherType(0x8864), // PPPoE session
                    EtherType(0x8847), // MPLS unicast
                    EtherType(0x8848), // MPLS multicast
                    EtherType(0x88e7), // 802.1ah PBB (MAC-in-MAC)
                    EtherType(0x893f), // 802.1BR E-tag
                ];
                if sliced
                    .payload_ether_type()
                    .is_some_and(|kind| IP_CARRYING_ENCAPSULATIONS.contains(&kind))
                {
                    return Err(ParseFailure::Malformed);
                }
                // The innermost type/length field also covers VLAN-wrapped
                // 802.3 frames. Padding may exceed the declared payload size.
                if let Some(payload) = sliced.ether_payload() {
                    let kind = payload.ether_type.0;
                    if (kind <= 1500 && payload.payload.len() < usize::from(kind))
                        || (1501..=1535).contains(&kind)
                    {
                        return Err(ParseFailure::Malformed);
                    }
                    // LLC/SNAP with an EtherType-carrying OUI (RFC 1042
                    // 00-00-00, 802.1H 00-00-F8) can wrap IP, which this
                    // decoder does not unwrap; keep it as a health signal.
                    if kind <= 1500 {
                        if let [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00 | 0xf8, hi, lo, ..] =
                            payload.payload
                        {
                            let pid = EtherType(u16::from_be_bytes([*hi, *lo]));
                            if pid == EtherType::IPV4 || pid == EtherType::IPV6 {
                                return Err(ParseFailure::Malformed);
                            }
                        }
                    }
                }
                // ARP's length check trusts its address-size fields. Check
                // consistency for known types before excluding it from health
                // signals; this adds no ARP events or address decoding.
                if let Some(NetSlice::Arp(arp)) = &sliced.net {
                    if arp.hw_addr_size() == 0
                        || arp.proto_addr_size() == 0
                        || (arp.hw_addr_type().0 == 1 && arp.hw_addr_size() != 6)
                        || (arp.proto_addr_type().0 == 0x0800 && arp.proto_addr_size() != 4)
                    {
                        return Err(ParseFailure::Malformed);
                    }
                }
                return Err(ParseFailure::UnsupportedNonIp);
            }
            let (src_mac, dst_mac) = match &sliced.link {
                Some(etherparse::LinkSlice::Ethernet2(eth)) => (
                    mac_to_string(eth.source()),
                    mac_to_string(eth.destination()),
                ),
                _ => return Err(ParseFailure::Malformed),
            };
            // The outermost 802.1Q tag, if this frame is VLAN-tagged —
            // `link_exts` also carries MACsec headers, which aren't a VLAN
            // tag, so this only matches the `Vlan` variant. A double-tagged
            // (QinQ) frame reports only its first/outer tag, matching the
            // single `vlan_tag` field's shape.
            let vlan_tag = sliced.link_exts.iter().find_map(|ext| match ext {
                LinkExtSlice::Vlan(vlan) => Some(vlan.vlan_identifier().value().to_string()),
                _ => None,
            });
            build_parsed_packet(&sliced, src_mac, dst_mac, vlan_tag, data)
                .ok_or(ParseFailure::Malformed)
        }
        LinkType::NullLoopback => {
            let ip_data = data
                .get(NULL_LOOPBACK_HEADER_LEN..)
                .ok_or(ParseFailure::Malformed)?;
            let sliced = SlicedPacket::from_ip(ip_data).map_err(|_| ParseFailure::Malformed)?;
            build_parsed_packet(
                &sliced,
                NO_MAC.to_string(),
                NO_MAC.to_string(),
                None,
                ip_data,
            )
            .ok_or(ParseFailure::Malformed)
        }
        LinkType::Raw => {
            let sliced = SlicedPacket::from_ip(data).map_err(|_| ParseFailure::Malformed)?;
            build_parsed_packet(&sliced, NO_MAC.to_string(), NO_MAC.to_string(), None, data)
                .ok_or(ParseFailure::Malformed)
        }
    }
}

/// Shared network/transport-layer parsing for every `LinkType` above — only
/// how `src_mac`/`dst_mac`/`vlan_tag` are obtained (or synthesized) differs
/// between them.
fn build_parsed_packet(
    sliced: &SlicedPacket,
    src_mac: String,
    dst_mac: String,
    vlan_tag: Option<String>,
    frame_data: &[u8],
) -> Option<ParsedPacket> {
    let (
        src_ip,
        dst_ip,
        ttl,
        ip_version,
        ip_checksum,
        ip_header_len,
        ip_declared_payload_len,
        ip_fragment,
    ) = match &sliced.net {
        Some(NetSlice::Ipv4(ipv4)) => {
            let header = ipv4.header();
            let auth_len = ipv4.extensions().auth.map_or(0, |auth| auth.slice().len());
            let ip_header_len = (header.slice().len() + auth_len) as u32;
            // The header's own declared payload length. `saturating_sub`
            // because `total_len` is attacker-controlled and can be
            // smaller than the header it precedes.
            let declared_payload_len = (header.total_len() as u32).saturating_sub(ip_header_len);
            let offset_bytes = header.fragments_offset().value() as u32 * 8;
            let is_fragment = header.more_fragments() || offset_bytes != 0;
            // An authentication extension header sits between the IPv4
            // header slice and the fragment payload, so rebuilding a
            // datagram from `header` + rejoined payload would silently
            // drop it. Fragmented-plus-AH is vanishingly rare; skipping
            // reassembly for it is an explicit, narrow refusal rather
            // than an unnoticed corruption.
            let fragment = if is_fragment && auth_len == 0 {
                Some(Ipv4Fragment {
                    identification: header.identification(),
                    offset_bytes,
                    more_fragments: header.more_fragments(),
                    protocol: header.protocol().0,
                    header: header.slice().to_vec(),
                    payload: ipv4.payload().payload.to_vec(),
                })
            } else {
                None
            };
            (
                header.source_addr().to_string(),
                header.destination_addr().to_string(),
                header.ttl(),
                4u8,
                Some(header.header_checksum()),
                ip_header_len,
                declared_payload_len,
                fragment,
            )
        }
        Some(NetSlice::Ipv6(ipv6)) => {
            let exts_len = ipv6.extensions().slice().len() as u32;
            (
                ipv6.header().source_addr().to_string(),
                ipv6.header().destination_addr().to_string(),
                ipv6.header().hop_limit(),
                6u8,
                None,
                ipv6.header().slice().len() as u32 + exts_len,
                // IPv6's payload_length counts everything after the
                // fixed 40-byte header, extension headers included, so
                // the transport-and-beyond length is that minus them.
                (ipv6.header().payload_length() as u32).saturating_sub(exts_len),
                // IPv6 fragment extension headers are out of JAM-16's
                // stated scope (IPv4 fragments and TCP segments only).
                None,
            )
        }
        None => return None,
        _ => return None,
    };

    let (protocol, src_port, dst_port, tcp_flags, seq, payload, transport_header_len) =
        match &sliced.transport {
            Some(TransportSlice::Tcp(tcp)) => (
                TransportProtocol::Tcp,
                Some(tcp.source_port()),
                Some(tcp.destination_port()),
                Some(TcpFlags {
                    syn: tcp.syn(),
                    ack: tcp.ack(),
                    fin: tcp.fin(),
                    rst: tcp.rst(),
                    window_size: tcp.window_size(),
                    ack_number: tcp.acknowledgment_number(),
                    psh: tcp.psh(),
                    window_scale: if tcp.syn() {
                        tcp_window_scale_option(tcp.options())
                    } else {
                        None
                    },
                }),
                Some(tcp.sequence_number()),
                tcp.payload().to_vec(),
                tcp.header_slice().len() as u32,
            ),
            Some(TransportSlice::Udp(udp)) => (
                TransportProtocol::Udp,
                Some(udp.source_port()),
                Some(udp.destination_port()),
                None,
                None,
                udp.payload().to_vec(),
                udp.header_slice().len() as u32,
            ),
            Some(TransportSlice::Icmpv4(_)) | Some(TransportSlice::Icmpv6(_)) => (
                TransportProtocol::Icmp,
                None,
                None,
                None,
                None,
                Vec::new(),
                0,
            ),
            None => (
                TransportProtocol::Other,
                None,
                None,
                None,
                None,
                Vec::new(),
                0,
            ),
        };

    let header_bytes = frame_data[..frame_data.len() - payload.len()].to_vec();

    Some(ParsedPacket {
        src_mac,
        dst_mac,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        tcp_flags,
        seq,
        ttl,
        total_len: frame_data.len() as u16,
        payload,
        header_bytes,
        ip_header_len,
        transport_header_len,
        ip_version,
        ip_checksum,
        vlan_tag,
        ip_declared_payload_len,
        ip_fragment,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::{
        IpFragOffset, IpNumber, Ipv4Header, PacketBuilder, TcpHeader, TcpOptionElement, VlanId,
    };

    #[test]
    fn parses_a_tcp_syn_packet() {
        let builder = PacketBuilder::ethernet2([0, 1, 2, 3, 4, 5], [6, 7, 8, 9, 10, 11])
            .ipv4([192, 168, 1, 10], [93, 184, 216, 34], 64)
            .tcp(51000, 443, 1000, 65535)
            .syn();
        let payload: &[u8] = &[];
        let mut data = Vec::new();
        builder.write(&mut data, payload).unwrap();

        let parsed =
            parse_packet(&data, LinkType::Ethernet).expect("should parse a valid TCP/IP packet");

        assert_eq!(parsed.src_ip, "192.168.1.10");
        assert_eq!(parsed.dst_ip, "93.184.216.34");
        assert_eq!(parsed.protocol, TransportProtocol::Tcp);
        assert_eq!(parsed.src_port, Some(51000));
        assert_eq!(parsed.dst_port, Some(443));
        let flags = parsed.tcp_flags.unwrap();
        assert!(flags.syn);
        assert_eq!(flags.window_size, 65535);
        assert_eq!(flags.ack_number, 0);
        assert_eq!(parsed.ttl, 64);
        assert_eq!(parsed.ip_version, 4);
        assert_eq!(parsed.ip_header_len, 20);
        assert_eq!(parsed.transport_header_len, 20);
        assert!(parsed.ip_checksum.is_some());
        // Untagged frame — must read as absent, not a fabricated 0/default,
        // and not confused with "unparsed" (see issue #62).
        assert_eq!(parsed.vlan_tag, None);
    }

    #[test]
    fn returns_none_for_garbage_bytes() {
        let garbage = [0u8, 1, 2, 3, 4];
        assert!(parse_packet(&garbage, LinkType::Ethernet).is_none());
    }

    #[test]
    fn parses_the_802_1q_vlan_tag_when_present() {
        let builder = PacketBuilder::ethernet2([0, 1, 2, 3, 4, 5], [6, 7, 8, 9, 10, 11])
            .single_vlan(VlanId::try_new(100).unwrap())
            .ipv4([192, 168, 1, 10], [93, 184, 216, 34], 64)
            .tcp(51000, 443, 1000, 65535)
            .syn();
        let payload: &[u8] = &[];
        let mut data = Vec::new();
        builder.write(&mut data, payload).unwrap();

        let parsed = parse_packet(&data, LinkType::Ethernet)
            .expect("should parse a VLAN-tagged TCP/IP packet");

        assert_eq!(parsed.vlan_tag.as_deref(), Some("100"));
        // The tag must not disturb parsing of anything past it.
        assert_eq!(parsed.src_ip, "192.168.1.10");
        assert_eq!(parsed.protocol, TransportProtocol::Tcp);
        assert_eq!(parsed.dst_port, Some(443));
    }

    #[test]
    fn parses_a_null_loopback_encapsulated_frame() {
        // DLT_NULL/DLT_LOOP: 4-byte address-family header, then a bare IP
        // packet — build the IP+TCP bytes with etherparse (no link header),
        // then prepend a 4-byte header exactly like the real BSD loopback
        // framing this variant exists to handle (see issue #63). The header
        // value itself is irrelevant to parsing (never inspected), only its
        // length matters, so an arbitrary non-zero value here also proves
        // that.
        let builder = PacketBuilder::ipv4([127, 0, 0, 1], [127, 0, 0, 1], 64)
            .tcp(51000, 8080, 1000, 65535)
            .syn();
        let payload: &[u8] = &[];
        let mut ip_packet = Vec::new();
        builder.write(&mut ip_packet, payload).unwrap();
        let mut data = vec![2, 0, 0, 0]; // AF_INET, arbitrary byte order
        data.extend_from_slice(&ip_packet);

        let parsed = parse_packet(&data, LinkType::NullLoopback)
            .expect("should parse a loopback-encapsulated TCP/IP packet");

        assert_eq!(parsed.src_ip, "127.0.0.1");
        assert_eq!(parsed.dst_ip, "127.0.0.1");
        assert_eq!(parsed.protocol, TransportProtocol::Tcp);
        assert_eq!(parsed.dst_port, Some(8080));
        // No real MAC addresses exist on loopback — must be the honest
        // synthetic all-zero value, not fabricated-looking or absent.
        assert_eq!(parsed.src_mac, "00:00:00:00:00:00");
        assert_eq!(parsed.dst_mac, "00:00:00:00:00:00");
    }

    #[test]
    fn returns_none_for_a_null_loopback_frame_shorter_than_its_own_header() {
        let data = [1u8, 2, 3];
        assert!(parse_packet(&data, LinkType::NullLoopback).is_none());
    }

    #[test]
    fn parses_a_raw_ip_frame() {
        // DLT_RAW: no link header at all — the frame bytes are the IP
        // packet directly.
        let builder = PacketBuilder::ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64).udp(53, 12345);
        let payload: &[u8] = &[9, 9, 9];
        let mut data = Vec::new();
        builder.write(&mut data, payload).unwrap();

        let parsed =
            parse_packet(&data, LinkType::Raw).expect("should parse a raw IPv4/UDP packet");

        assert_eq!(parsed.src_ip, "10.0.0.1");
        assert_eq!(parsed.dst_ip, "10.0.0.2");
        assert_eq!(parsed.protocol, TransportProtocol::Udp);
        assert_eq!(parsed.src_port, Some(53));
        assert_eq!(parsed.dst_port, Some(12345));
        assert_eq!(parsed.src_mac, "00:00:00:00:00:00");
        assert_eq!(parsed.dst_mac, "00:00:00:00:00:00");
    }

    #[test]
    fn parses_a_non_first_ipv4_fragment_without_panicking_or_misattributing_l4_fields() {
        // `PacketBuilder`'s fluent API has no fragment support, so this
        // builds the IP header directly. A non-first fragment's payload is
        // raw fragment bytes, not a real UDP header — etherparse correctly
        // refuses to parse a transport layer for any fragmented IP payload
        // (`sliced.transport` is `None` whenever `more_fragments`/a nonzero
        // `fragment_offset` is set), so this must land in the `Other`/no-port
        // arm rather than being misread as UDP with garbage ports.
        let payload = b"raw-fragment-bytes-not-a-udp-header";
        let mut ip = Ipv4Header::new(
            payload.len() as u16,
            64,
            IpNumber::UDP,
            [192, 168, 1, 10],
            [93, 184, 216, 34],
        )
        .unwrap();
        ip.more_fragments = true;
        ip.fragment_offset = IpFragOffset::try_new(185).unwrap();
        ip.header_checksum = ip.calc_header_checksum();

        let mut data = Vec::new();
        ip.write(&mut data).unwrap();
        data.extend_from_slice(payload);

        let parsed = parse_packet(&data, LinkType::Raw)
            .expect("a fragmented IPv4 packet must still parse, not return None");

        assert_eq!(parsed.src_ip, "192.168.1.10");
        assert_eq!(parsed.dst_ip, "93.184.216.34");
        assert_eq!(parsed.ttl, 64);
        assert_eq!(parsed.ip_version, 4);
        assert_eq!(parsed.protocol, TransportProtocol::Other);
        assert_eq!(parsed.src_port, None);
        assert_eq!(parsed.dst_port, None);
        // ParsedPacket::payload must stay empty for a fragment — JAM-16 added
        // reassembly without moving any per-frame output.
        assert!(parsed.payload.is_empty());
    }

    #[test]
    fn a_non_first_fragment_carries_its_reassembly_key_and_its_own_bytes() {
        // JAM-16: the same fragment as the test above, now also asserting the
        // fields reassembly keys on. Offset 185 counts 8-byte units, so it
        // must be reported as 1480 bytes, not 185.
        let payload = b"raw-fragment-bytes-not-a-udp-header";
        let mut ip = Ipv4Header::new(
            payload.len() as u16,
            64,
            IpNumber::UDP,
            [192, 168, 1, 10],
            [93, 184, 216, 34],
        )
        .unwrap();
        ip.identification = 0xbeef;
        ip.more_fragments = false;
        ip.fragment_offset = IpFragOffset::try_new(185).unwrap();
        ip.header_checksum = ip.calc_header_checksum();

        let mut data = Vec::new();
        ip.write(&mut data).unwrap();
        data.extend_from_slice(payload);

        let parsed = parse_packet(&data, LinkType::Raw).expect("a fragment must still parse");
        let fragment = parsed
            .ip_fragment
            .expect("a nonzero fragment offset makes this a fragment");
        assert_eq!(fragment.identification, 0xbeef);
        assert_eq!(fragment.offset_bytes, 185 * 8);
        assert!(!fragment.more_fragments, "this is the last fragment");
        assert_eq!(fragment.protocol, IpNumber::UDP.0);
        assert_eq!(fragment.payload, payload);
        assert_eq!(fragment.header, &data[..20]);
    }

    #[test]
    fn a_first_fragment_with_more_fragments_set_is_a_fragment_even_at_offset_zero() {
        let payload = [0x41u8; 64];
        let mut ip = Ipv4Header::new(
            payload.len() as u16,
            64,
            IpNumber::TCP,
            [10, 0, 0, 1],
            [10, 0, 0, 2],
        )
        .unwrap();
        ip.identification = 7;
        ip.more_fragments = true;
        ip.header_checksum = ip.calc_header_checksum();
        let mut data = Vec::new();
        ip.write(&mut data).unwrap();
        data.extend_from_slice(&payload);

        let fragment = parse_packet(&data, LinkType::Raw)
            .expect("should parse")
            .ip_fragment
            .expect("MF set at offset 0 is still a fragment");
        assert_eq!(fragment.offset_bytes, 0);
        assert!(fragment.more_fragments);
    }

    #[test]
    fn an_unfragmented_packet_reports_no_fragment_at_all() {
        let builder = PacketBuilder::ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64).udp(53, 12345);
        let mut data = Vec::new();
        builder.write(&mut data, &[9, 9, 9]).unwrap();

        let parsed = parse_packet(&data, LinkType::Raw).expect("should parse");
        assert!(
            parsed.ip_fragment.is_none(),
            "an ordinary packet must not read as a fragment — that would send every packet through reassembly"
        );
    }

    #[test]
    fn declared_payload_length_comes_from_the_ip_header_not_the_captured_length() {
        // A well-formed packet: the two agree, and the declared value is the
        // transport header plus its payload, not the whole datagram.
        let payload = b"hello world";
        let builder = PacketBuilder::ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64).udp(53, 12345);
        let mut data = Vec::new();
        builder.write(&mut data, payload).unwrap();

        let parsed = parse_packet(&data, LinkType::Raw).expect("should parse");
        assert_eq!(parsed.ip_declared_payload_len, (8 + payload.len()) as u32);
        assert_eq!(
            parsed.ip_declared_payload_len,
            parsed.transport_header_len + parsed.payload.len() as u32,
            "for an untruncated capture the declared and captured lengths must agree exactly"
        );
    }

    #[test]
    fn declared_payload_length_for_a_fragment_covers_its_own_fragment_bytes() {
        let payload = [0x41u8; 128];
        let mut ip = Ipv4Header::new(
            payload.len() as u16,
            64,
            IpNumber::TCP,
            [10, 0, 0, 1],
            [10, 0, 0, 2],
        )
        .unwrap();
        ip.more_fragments = true;
        ip.header_checksum = ip.calc_header_checksum();
        let mut data = Vec::new();
        ip.write(&mut data).unwrap();
        data.extend_from_slice(&payload);

        let parsed = parse_packet(&data, LinkType::Raw).expect("should parse");
        assert_eq!(parsed.ip_declared_payload_len, payload.len() as u32);
    }

    #[test]
    fn declared_payload_length_saturates_rather_than_underflowing_on_a_lying_header() {
        // An IPv4 header claiming a total_length smaller than the header it
        // sits in. etherparse rejects this outright today, so the assertion
        // that matters is the weaker one: no panic, whatever the outcome.
        let mut ip = Ipv4Header::new(0, 64, IpNumber::TCP, [10, 0, 0, 1], [10, 0, 0, 2]).unwrap();
        ip.header_checksum = ip.calc_header_checksum();
        let mut data = Vec::new();
        ip.write(&mut data).unwrap();
        data[2] = 0;
        data[3] = 4; // total_length = 4, less than the 20-byte header
        if let Some(parsed) = parse_packet(&data, LinkType::Raw) {
            assert_eq!(parsed.ip_declared_payload_len, 0);
        }
    }

    #[test]
    fn an_ipv6_packet_reports_a_declared_payload_length_and_never_a_fragment() {
        let payload = b"abcd";
        let builder = PacketBuilder::ipv6([1; 16], [2; 16], 64).udp(53, 12345);
        let mut data = Vec::new();
        builder.write(&mut data, payload).unwrap();

        let parsed = parse_packet(&data, LinkType::Raw).expect("should parse IPv6");
        assert_eq!(parsed.ip_version, 6);
        assert_eq!(parsed.ip_declared_payload_len, (8 + payload.len()) as u32);
        // IPv6 fragment extension headers are out of JAM-16's scope.
        assert!(parsed.ip_fragment.is_none());
    }

    // KAN-129 (spec D4): window-scale option parsing.

    /// An IPv4 TCP segment whose option bytes are exactly `options` (a
    /// multiple of 4, at most 40), so malformed lists can be put on the wire.
    fn tcp_with_raw_options(options: &[u8], syn: bool) -> Vec<u8> {
        let mut tcp = TcpHeader::new(51000, 443, 1000, 65535);
        tcp.syn = syn;
        tcp.ack = !syn;
        tcp.set_options_raw(options).unwrap();
        let mut ip = Ipv4Header::new(
            tcp.header_len() as u16,
            64,
            IpNumber::TCP,
            [192, 168, 1, 10],
            [93, 184, 216, 34],
        )
        .unwrap();
        ip.header_checksum = ip.calc_header_checksum();
        tcp.checksum = tcp.calc_checksum_ipv4(&ip, &[]).unwrap();
        let mut data = Vec::new();
        ip.write(&mut data).unwrap();
        tcp.write(&mut data).unwrap();
        data
    }

    fn window_scale_on_the_wire(options: &[u8]) -> Option<u8> {
        let parsed =
            parse_packet(&tcp_with_raw_options(options, true), LinkType::Raw).expect("parses");
        assert_eq!(parsed.transport_header_len as usize, 20 + options.len());
        parsed.tcp_flags.unwrap().window_scale
    }

    #[test]
    fn reads_window_scale_among_mss_nop_and_sack_permitted() {
        let mut tcp = TcpHeader::new(51000, 443, 1000, 65535);
        tcp.syn = true;
        tcp.set_options(&[
            TcpOptionElement::MaximumSegmentSize(1460),
            TcpOptionElement::Noop,
            TcpOptionElement::WindowScale(7),
            TcpOptionElement::SelectiveAcknowledgementPermitted,
        ])
        .unwrap();
        assert_eq!(tcp_window_scale_option(tcp.options.as_slice()), Some(7));
        assert_eq!(window_scale_on_the_wire(tcp.options.as_slice()), Some(7));
    }

    #[test]
    fn reports_the_raw_shift_count_even_above_14() {
        // Clamping is the sample store's job (RFC 7323 §2.3); parse reports the wire.
        assert_eq!(window_scale_on_the_wire(&[1, 3, 3, 15]), Some(15));
    }

    #[test]
    fn window_scale_comes_only_from_syn_segments() {
        let parsed =
            parse_packet(&tcp_with_raw_options(&[1, 3, 3, 7], false), LinkType::Raw).unwrap();
        let flags = parsed.tcp_flags.unwrap();
        assert!(!flags.syn);
        assert_eq!(flags.window_scale, None);
    }

    #[test]
    fn no_options_means_no_window_scale() {
        assert_eq!(tcp_window_scale_option(&[]), None);
        let mut data = Vec::new();
        PacketBuilder::ethernet2([0; 6], [1; 6])
            .ipv4([192, 168, 1, 10], [93, 184, 216, 34], 64)
            .tcp(51000, 443, 1, 65535)
            .syn()
            .write(&mut data, &[])
            .unwrap();
        assert_eq!(
            parse_packet(&data, LinkType::Ethernet)
                .unwrap()
                .tcp_flags
                .unwrap()
                .window_scale,
            None
        );
    }

    #[test]
    fn a_window_scale_option_with_the_wrong_length_is_rejected() {
        assert_eq!(window_scale_on_the_wire(&[3, 2, 1, 1]), None, "length 2");
        assert_eq!(window_scale_on_the_wire(&[3, 4, 7, 0]), None, "length 4");
    }

    #[test]
    fn length_zero_and_length_one_options_are_rejected_without_looping() {
        assert_eq!(
            window_scale_on_the_wire(&[8, 0, 1, 1, 3, 3, 7, 1]),
            None,
            "length 0"
        );
        assert_eq!(
            window_scale_on_the_wire(&[8, 1, 1, 1, 3, 3, 7, 1]),
            None,
            "length 1"
        );
    }

    #[test]
    fn an_option_running_past_the_header_is_rejected() {
        assert_eq!(
            window_scale_on_the_wire(&[1, 1, 3, 3]),
            None,
            "window scale cut short"
        );
        assert_eq!(
            window_scale_on_the_wire(&[1, 1, 1, 3]),
            None,
            "no room for the length byte"
        );
        assert_eq!(
            window_scale_on_the_wire(&[3, 3, 7, 1, 8, 10, 0, 0]),
            None,
            "a later option overruns"
        );
        assert_eq!(
            tcp_window_scale_option(&[3, 3]),
            None,
            "truncated mid-option"
        );
    }

    #[test]
    fn end_of_option_list_stops_the_walk() {
        assert_eq!(
            window_scale_on_the_wire(&[3, 3, 7, 0, 8, 0, 0, 0]),
            Some(7),
            "bytes after EOL are padding"
        );
        assert_eq!(
            window_scale_on_the_wire(&[0, 3, 3, 7]),
            None,
            "the option after EOL is not read"
        );
    }

    #[test]
    fn window_scale_ignores_bytes_after_the_ip_payload() {
        // An Ethernet trailer after the IP datagram must not shift where
        // options are read from.
        let mut data = Vec::new();
        PacketBuilder::ethernet2([0; 6], [1; 6])
            .ipv4([192, 168, 1, 10], [93, 184, 216, 34], 64)
            .tcp(51000, 443, 1, 65535)
            .syn()
            .options(&[TcpOptionElement::WindowScale(5)])
            .unwrap()
            .write(&mut data, &[])
            .unwrap();
        data.extend_from_slice(&[3, 3, 9, 0xaa, 0xaa, 0xaa]);
        assert_eq!(
            parse_packet(&data, LinkType::Ethernet)
                .unwrap()
                .tcp_flags
                .unwrap()
                .window_scale,
            Some(5)
        );
    }

    #[test]
    fn psh_is_parsed() {
        let mut data = Vec::new();
        PacketBuilder::ethernet2([0; 6], [1; 6])
            .ipv4([192, 168, 1, 10], [93, 184, 216, 34], 64)
            .tcp(51000, 443, 1, 65535)
            .psh()
            .write(&mut data, b"x")
            .unwrap();
        assert!(
            parse_packet(&data, LinkType::Ethernet)
                .unwrap()
                .tcp_flags
                .unwrap()
                .psh
        );
    }

    #[test]
    fn parses_a_tcp_header_with_options_present() {
        // MSS (4 bytes) + WindowScale (3 bytes) + a Noop pad byte (1 byte)
        // pushes the header 8 bytes past the fixed 20-byte minimum —
        // `payload` must start after all of it, not partway through the
        // options.
        let mut tcp = TcpHeader::new(51000, 443, 1000, 65535);
        tcp.syn = true;
        tcp.set_options(&[
            TcpOptionElement::MaximumSegmentSize(1460),
            TcpOptionElement::WindowScale(7),
            TcpOptionElement::Noop,
        ])
        .unwrap();

        let payload = b"hello";
        let mut ip = Ipv4Header::new(
            (tcp.header_len() + payload.len()) as u16,
            64,
            IpNumber::TCP,
            [192, 168, 1, 10],
            [93, 184, 216, 34],
        )
        .unwrap();
        ip.header_checksum = ip.calc_header_checksum();
        tcp.checksum = tcp.calc_checksum_ipv4(&ip, payload).unwrap();

        let mut data = Vec::new();
        ip.write(&mut data).unwrap();
        tcp.write(&mut data).unwrap();
        data.extend_from_slice(payload);

        let parsed = parse_packet(&data, LinkType::Raw)
            .expect("should parse a TCP packet carrying header options");

        assert_eq!(parsed.src_ip, "192.168.1.10");
        assert_eq!(parsed.dst_ip, "93.184.216.34");
        assert_eq!(parsed.protocol, TransportProtocol::Tcp);
        assert_eq!(parsed.src_port, Some(51000));
        assert_eq!(parsed.dst_port, Some(443));
        let flags = parsed.tcp_flags.unwrap();
        assert!(flags.syn);
        assert_eq!(parsed.payload, payload);
        assert_eq!(parsed.ip_header_len, 20);
        assert_eq!(parsed.transport_header_len, 28);
    }

    #[test]
    fn header_bytes_excludes_the_payload() {
        let builder = PacketBuilder::ethernet2([0, 1, 2, 3, 4, 5], [6, 7, 8, 9, 10, 11])
            .ipv4([192, 168, 1, 10], [93, 184, 216, 34], 64)
            .tcp(51000, 443, 1000, 65535)
            .syn();
        let payload: &[u8] = b"hello";
        let mut data = Vec::new();
        builder.write(&mut data, payload).unwrap();

        let parsed = parse_packet(&data, LinkType::Ethernet).unwrap();

        assert_eq!(parsed.header_bytes.len(), data.len() - payload.len());
        assert_eq!(parsed.header_bytes, &data[..data.len() - payload.len()]);
        assert_eq!(parsed.payload, payload);
    }

    #[test]
    fn header_bytes_excludes_the_null_loopback_af_prefix() {
        let builder = PacketBuilder::ipv4([127, 0, 0, 1], [127, 0, 0, 1], 64)
            .tcp(51000, 8080, 1000, 65535)
            .syn();
        let payload: &[u8] = b"hi";
        let mut ip_packet = Vec::new();
        builder.write(&mut ip_packet, payload).unwrap();
        let mut data = vec![2, 0, 0, 0]; // 4-byte AF_INET prefix, never a real header
        data.extend_from_slice(&ip_packet);

        let parsed = parse_packet(&data, LinkType::NullLoopback).unwrap();

        // header_bytes must be relative to ip_packet, not the wire bytes
        // that also carried the 4-byte AF prefix — that prefix is not a
        // protocol header and must never show up in a byte-highlighting pane.
        assert_eq!(parsed.header_bytes.len(), ip_packet.len() - payload.len());
        assert_eq!(
            parsed.header_bytes,
            &ip_packet[..ip_packet.len() - payload.len()]
        );
    }
}
