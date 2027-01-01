//! KAN-327: the header fields the capture catalog stores for each frame,
//! and nothing else. This is the spec's stored-field allowlist (section 4)
//! as a type: no payload, no MAC addresses, no decoded application data.
//! It slices with `etherparse`, as `parse.rs` does, but copies no bytes.

use crate::parse::LinkType;
use etherparse::{LaxLinkExtSlice, LaxNetSlice, LaxSlicedPacket, TransportSlice};
use std::net::IpAddr;

/// `NullLoopback` frames start with a 4-byte address-family header.
const NULL_LOOPBACK_HEADER_LEN: usize = 4;

/// Every field is `None` (or `false`) when the frame doesn't carry it or
/// can't be decoded that far; a frame that decodes not at all still has
/// its time, lengths and offset stored by the caller.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FrameHeaders {
    /// The innermost EtherType (after any VLAN tags); Ethernet only.
    pub ether_type: Option<u16>,
    /// Up to two VLAN IDs, outermost first.
    pub vlan: [Option<u16>; 2],
    pub ip_version: Option<u8>,
    pub src: Option<IpAddr>,
    pub dst: Option<IpAddr>,
    /// The IP protocol number after any IPv6 extension headers.
    pub ip_protocol: Option<u8>,
    /// IPv4 TTL or IPv6 hop limit.
    pub ttl: Option<u8>,
    /// The IP payload is a fragment (so no transport header is decoded).
    pub fragment: bool,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    /// TCP flags as the header's low 8 flag bits (FIN 0x01 … CWR 0x80).
    pub tcp_flags: Option<u8>,
    pub tcp_seq: Option<u32>,
    pub tcp_ack: Option<u32>,
    pub icmp_type: Option<u8>,
    pub icmp_code: Option<u8>,
}

/// Decodes the allowlisted header fields of one captured frame.
pub fn frame_headers(data: &[u8], link_type: LinkType) -> FrameHeaders {
    let mut out = FrameHeaders::default();
    let sliced = match link_type {
        LinkType::Ethernet => {
            if data.len() >= 14 {
                out.ether_type = Some(u16::from_be_bytes([data[12], data[13]]));
            }
            LaxSlicedPacket::from_ethernet(data).ok()
        }
        LinkType::NullLoopback => match data.get(NULL_LOOPBACK_HEADER_LEN..) {
            Some(ip) => LaxSlicedPacket::from_ip(ip).ok(),
            None => return out,
        },
        LinkType::Raw => LaxSlicedPacket::from_ip(data).ok(),
    };
    // Lax slicing keeps every complete header even when the frame is
    // shorter than its IP length says (a reduced snaplen).
    let Some(sliced) = sliced else {
        return out;
    };

    let mut vlans = sliced.link_exts.iter().filter_map(|ext| match ext {
        LaxLinkExtSlice::Vlan(vlan) => Some(vlan.vlan_identifier().value()),
        _ => None,
    });
    out.vlan = [vlans.next(), vlans.next()];
    // Each VLAN tag names the type that follows it, so the last tag's is
    // the innermost EtherType.
    if let Some(inner) = sliced.link_exts.iter().rev().find_map(|ext| match ext {
        LaxLinkExtSlice::Vlan(vlan) => Some(vlan.ether_type().0),
        _ => None,
    }) {
        out.ether_type = Some(inner);
    }

    match &sliced.net {
        Some(LaxNetSlice::Ipv4(ip)) => {
            let header = ip.header();
            out.ip_version = Some(4);
            out.src = Some(IpAddr::from(header.source()));
            out.dst = Some(IpAddr::from(header.destination()));
            out.ttl = Some(header.ttl());
            out.ip_protocol = Some(ip.payload().ip_number.0);
            out.fragment = ip.is_payload_fragmented();
        }
        Some(LaxNetSlice::Ipv6(ip)) => {
            let header = ip.header();
            out.ip_version = Some(6);
            out.src = Some(IpAddr::from(header.source()));
            out.dst = Some(IpAddr::from(header.destination()));
            out.ttl = Some(header.hop_limit());
            out.ip_protocol = Some(ip.payload().ip_number.0);
            out.fragment = ip.is_payload_fragmented();
        }
        _ => return out,
    }

    match &sliced.transport {
        Some(TransportSlice::Tcp(tcp)) => {
            out.src_port = Some(tcp.source_port());
            out.dst_port = Some(tcp.destination_port());
            out.tcp_seq = Some(tcp.sequence_number());
            out.tcp_ack = Some(tcp.acknowledgment_number());
            let flags = [
                tcp.fin(),
                tcp.syn(),
                tcp.rst(),
                tcp.psh(),
                tcp.ack(),
                tcp.urg(),
                tcp.ece(),
                tcp.cwr(),
            ];
            out.tcp_flags = Some(
                flags
                    .iter()
                    .enumerate()
                    .fold(0u8, |acc, (bit, set)| acc | (u8::from(*set) << bit)),
            );
        }
        Some(TransportSlice::Udp(udp)) => {
            out.src_port = Some(udp.source_port());
            out.dst_port = Some(udp.destination_port());
        }
        Some(TransportSlice::Icmpv4(icmp)) => {
            out.icmp_type = Some(icmp.type_u8());
            out.icmp_code = Some(icmp.code_u8());
        }
        Some(TransportSlice::Icmpv6(icmp)) => {
            out.icmp_type = Some(icmp.type_u8());
            out.icmp_code = Some(icmp.code_u8());
        }
        _ => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::PacketBuilder;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn ethernet() -> etherparse::PacketBuilderStep<etherparse::Ethernet2Header> {
        PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
    }

    fn build(builder: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
        let mut out = Vec::new();
        builder(&mut out);
        out
    }

    #[test]
    fn a_snaplen_truncated_frame_keeps_its_complete_headers() {
        for tcp in [true, false] {
            let frame = build(|out| {
                let ip = ethernet().ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64);
                let payload = [0xAAu8; 400];
                if tcp {
                    ip.tcp(5000, 443, 7, 1024)
                        .syn()
                        .write(out, &payload)
                        .unwrap()
                } else {
                    ip.udp(5353, 53).write(out, &payload).unwrap()
                }
            });
            // Cut inside the payload, as a 96-byte snaplen would.
            let h = frame_headers(&frame[..96], LinkType::Ethernet);
            assert_eq!(h.src, Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
            assert_eq!(h.dst_port, Some(if tcp { 443 } else { 53 }));
            if tcp {
                assert_eq!(h.tcp_flags, Some(0x02));
            }
        }
        // Cut inside the TCP header: the IP fields stay, no ports.
        let frame = build(|out| {
            ethernet()
                .ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
                .tcp(5000, 443, 7, 1024)
                .write(out, &[0u8; 100])
                .unwrap()
        });
        let h = frame_headers(&frame[..14 + 20 + 10], LinkType::Ethernet);
        assert_eq!(h.ip_protocol, Some(6));
        assert_eq!(h.dst_port, None);
    }

    #[test]
    fn a_tcp_frame_gives_addresses_ports_flags_and_sequence_numbers() {
        let frame = build(|out| {
            ethernet()
                .ipv4([10, 0, 0, 1], [10, 0, 0, 2], 61)
                .tcp(5000, 443, 1234, 65535)
                .syn()
                .ack(99)
                .write(out, b"GET / HTTP/1.1")
                .unwrap()
        });
        let h = frame_headers(&frame, LinkType::Ethernet);
        assert_eq!(h.ether_type, Some(0x0800));
        assert_eq!(h.ip_version, Some(4));
        assert_eq!(h.src, Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert_eq!(h.dst, Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))));
        assert_eq!(h.ip_protocol, Some(6));
        assert_eq!(h.ttl, Some(61));
        assert!(!h.fragment);
        assert_eq!((h.src_port, h.dst_port), (Some(5000), Some(443)));
        assert_eq!(h.tcp_flags, Some(0x12)); // SYN | ACK
        assert_eq!(h.tcp_seq, Some(1234));
        assert_eq!(h.tcp_ack, Some(99));
        assert_eq!((h.icmp_type, h.icmp_code), (None, None));
    }

    #[test]
    fn a_double_tagged_ipv6_udp_frame_gives_both_vlans() {
        let frame = build(|out| {
            ethernet()
                .double_vlan(
                    etherparse::VlanId::try_new(100).unwrap(),
                    etherparse::VlanId::try_new(7).unwrap(),
                )
                .ipv6([0xfe; 16], [0x20; 16], 9)
                .udp(53, 5353)
                .write(out, b"x")
                .unwrap()
        });
        let h = frame_headers(&frame, LinkType::Ethernet);
        assert_eq!(h.vlan, [Some(100), Some(7)]);
        assert_eq!(h.ether_type, Some(0x86DD));
        assert_eq!(h.ip_version, Some(6));
        assert_eq!(h.dst, Some(IpAddr::V6(Ipv6Addr::from([0x20; 16]))));
        assert_eq!(h.ttl, Some(9));
        assert_eq!(h.ip_protocol, Some(17));
        assert_eq!((h.src_port, h.dst_port), (Some(53), Some(5353)));
        assert_eq!(h.tcp_flags, None);
    }

    #[test]
    fn icmp_on_a_raw_ip_link_gives_type_and_code() {
        let frame = build(|out| {
            PacketBuilder::ipv4([192, 168, 1, 1], [192, 168, 1, 2], 64)
                .icmpv4_echo_request(1, 2)
                .write(out, b"ping")
                .unwrap()
        });
        let h = frame_headers(&frame, LinkType::Raw);
        assert_eq!(h.ether_type, None);
        assert_eq!(h.ip_protocol, Some(1));
        assert_eq!((h.icmp_type, h.icmp_code), (Some(8), Some(0)));
    }

    #[test]
    fn a_null_loopback_frame_skips_its_family_header() {
        let mut frame = 2u32.to_le_bytes().to_vec();
        PacketBuilder::ipv4([127, 0, 0, 1], [127, 0, 0, 1], 64)
            .udp(1, 2)
            .write(&mut frame, b"")
            .unwrap();
        let h = frame_headers(&frame, LinkType::NullLoopback);
        assert_eq!(h.src, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert_eq!(h.dst_port, Some(2));
    }

    #[test]
    fn non_ip_and_garbage_frames_decode_as_far_as_they_go() {
        let mut arp = vec![0xff; 12];
        arp.extend_from_slice(&[0x08, 0x06]);
        arp.extend_from_slice(&[0; 28]);
        let h = frame_headers(&arp, LinkType::Ethernet);
        assert_eq!(h.ether_type, Some(0x0806));
        assert_eq!(h.ip_version, None);

        assert_eq!(
            frame_headers(&[0x45, 1, 2], LinkType::Raw),
            FrameHeaders::default()
        );
        assert_eq!(
            frame_headers(&[1, 2], LinkType::NullLoopback),
            FrameHeaders::default()
        );
        assert_eq!(
            frame_headers(&[], LinkType::Ethernet),
            FrameHeaders::default()
        );
    }

    #[test]
    fn a_fragment_is_flagged_and_gets_no_ports() {
        let mut frame = build(|out| {
            PacketBuilder::ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
                .udp(1, 2)
                .write(out, &[0u8; 64])
                .unwrap()
        });
        // Set "more fragments" and recompute nothing: etherparse reads the
        // flag without validating the checksum.
        frame[6] |= 0x20;
        let h = frame_headers(&frame, LinkType::Raw);
        assert!(h.fragment);
        assert_eq!(h.ip_protocol, Some(17));
        assert_eq!(h.dst_port, None);
    }
}
