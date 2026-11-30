//! Synthetic IPv6 fragments for the ignored Linux loopback test.

use etherparse::{
    ether_type, Ethernet2Header, IpFragOffset, IpNumber, Ipv6FragmentHeader, Ipv6Header, TcpHeader,
};
use pcap::{Active, Capture, Direction, Linktype};
use ring::rand::{SecureRandom, SystemRandom};
use std::error::Error;
use std::net::Ipv6Addr;
use std::thread;
use std::time::{Duration, Instant};

const CAPTURE_SNAPLEN: i32 = 65_535;
const FRAME_HEADERS: usize = Ethernet2Header::LEN + Ipv6Header::LEN + Ipv6FragmentHeader::LEN;
const MAX_FRAGMENT_DATA: usize = CAPTURE_SNAPLEN as usize - FRAME_HEADERS;
const LOOPBACK: [u8; 16] = Ipv6Addr::LOCALHOST.octets();

pub struct Ipv6TcpFragments {
    id: u32,
    frames: [Vec<u8>; 2],
}

impl Ipv6TcpFragments {
    pub fn new(
        response: &[u8],
        encoded_sentinel: &[u8],
        source_port: u16,
        destination_port: u16,
    ) -> Result<Self, &'static str> {
        let mut id = [0; 4];
        SystemRandom::new()
            .fill(&mut id)
            .map_err(|_| "could not obtain an IPv6 fixture fragment ID")?;
        Self::with_id(
            response,
            encoded_sentinel,
            source_port,
            destination_port,
            u32::from_be_bytes(id),
        )
    }

    fn with_id(
        response: &[u8],
        sentinel: &[u8],
        source_port: u16,
        destination_port: u16,
        id: u32,
    ) -> Result<Self, &'static str> {
        if response.len() > usize::from(u16::MAX) - TcpHeader::MIN_LEN {
            return Err("HTTP response exceeds the IPv6 TCP segment size");
        }
        if source_port == 0 || destination_port == 0 || sentinel.is_empty() {
            return Err("fixture requires nonzero TCP ports and a sentinel");
        }
        let marker_start = response
            .windows(sentinel.len())
            .position(|bytes| bytes == sentinel)
            .ok_or("sentinel missing from the HTTP response")?;
        let segment_len = TcpHeader::MIN_LEN + response.len();
        // RFC 8200 measures fragment offsets in units of eight octets. Keep
        // the complete TCP header first and the entire sentinel in the last frame.
        let first_len = (TcpHeader::MIN_LEN + marker_start).min(MAX_FRAGMENT_DATA) & !7;
        if first_len < TcpHeader::MIN_LEN || segment_len - first_len > MAX_FRAGMENT_DATA {
            return Err(
                "HTTP response cannot fit two captured fragments with a complete sentinel in the last",
            );
        }

        let mut tcp = TcpHeader::new(source_port, destination_port, 1, u16::MAX);
        tcp.acknowledgment_number = 1;
        tcp.ack = true;
        tcp.psh = true;
        tcp.checksum = tcp
            .calc_checksum_ipv6_raw(LOOPBACK, LOOPBACK, response)
            .map_err(|_| "could not checksum the IPv6 TCP segment")?;
        let mut segment = Vec::with_capacity(segment_len);
        segment.extend_from_slice(&tcp.to_bytes());
        segment.extend_from_slice(response);
        let second_offset = IpFragOffset::try_new((first_len / 8) as u16)
            .map_err(|_| "IPv6 fixture fragment offset is out of range")?;
        Ok(Self {
            id,
            frames: [
                frame(id, IpFragOffset::ZERO, true, &segment[..first_len]),
                frame(id, second_offset, false, &segment[first_len..]),
            ],
        })
    }

    pub fn capture_filter(&self) -> String {
        // The Fragment header immediately follows the 40-byte IPv6 header.
        format!(
            "ip6 and src host ::1 and dst host ::1 and ip6[6] = 44 and ip6[40] = 6 and ip6[44:4] = 0x{:08x}",
            self.id
        )
    }

    pub fn inject_and_observe(&self) -> Result<(), Box<dyn Error>> {
        let mut observer = open_loopback()?;
        observer.direction(Direction::In)?;
        observer.filter(&self.capture_filter(), true)?;
        let mut sender = open_loopback()?;
        for frame in &self.frames {
            sender.sendpacket(frame.as_slice())?;
        }

        let mut observed = [false; 2];
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            match observer.next_packet() {
                Ok(packet) => {
                    let index = self
                        .frames
                        .iter()
                        .position(|frame| packet.data == frame.as_slice())
                        .ok_or("fragment observer received an unexpected frame")?;
                    observed[index] = true;
                    if observed == [true; 2] {
                        return Ok(());
                    }
                }
                Err(pcap::Error::TimeoutExpired) => thread::sleep(Duration::from_millis(10)),
                Err(error) => return Err(error.into()),
            }
        }
        Err("did not observe both IPv6 fragments on loopback before the deadline".into())
    }
}

fn frame(id: u32, offset: IpFragOffset, more: bool, data: &[u8]) -> Vec<u8> {
    let ethernet = Ethernet2Header {
        source: [0; 6],
        destination: [0; 6],
        ether_type: ether_type::IPV6,
    };
    let ipv6 = Ipv6Header {
        payload_length: (Ipv6FragmentHeader::LEN + data.len()) as u16,
        next_header: IpNumber::IPV6_FRAGMENTATION_HEADER,
        hop_limit: 64,
        source: LOOPBACK,
        destination: LOOPBACK,
        ..Default::default()
    };
    let fragment = Ipv6FragmentHeader::new(IpNumber::TCP, offset, more, id);
    let mut frame = Vec::with_capacity(FRAME_HEADERS + data.len());
    frame.extend_from_slice(&ethernet.to_bytes());
    frame.extend_from_slice(&ipv6.to_bytes());
    frame.extend_from_slice(&fragment.to_bytes());
    frame.extend_from_slice(data);
    frame
}

fn open_loopback() -> Result<Capture<Active>, Box<dyn Error>> {
    let capture = Capture::from_device("lo")?
        .snaplen(CAPTURE_SNAPLEN)
        .immediate_mode(true)
        .open()?
        .setnonblock()?;
    if capture.get_datalink() != Linktype::ETHERNET {
        return Err("Linux fixture requires Ethernet framing on loopback".into());
    }
    Ok(capture)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\n\r\nprefix:synthetic-marker!";
    const SENTINEL: &[u8] = b"synthetic-marker";
    const ID: u32 = 0x1234_abcd;

    #[test]
    fn reconstructs_the_tcp_response_from_two_ipv6_fragments() {
        let fragments = Ipv6TcpFragments::with_id(RESPONSE, SENTINEL, 3100, 52000, ID).unwrap();
        let [first, last] = fragments.frames.each_ref().map(|frame| {
            let (ethernet, packet) = Ethernet2Header::from_slice(frame).unwrap();
            assert_eq!(ethernet.ether_type, ether_type::IPV6);
            let (ipv6, payload) = Ipv6Header::from_slice(packet).unwrap();
            assert_eq!(ipv6.next_header, IpNumber::IPV6_FRAGMENTATION_HEADER);
            assert_eq!(ipv6.source, Ipv6Addr::LOCALHOST.octets());
            assert_eq!(ipv6.destination, Ipv6Addr::LOCALHOST.octets());
            assert_eq!(usize::from(ipv6.payload_length), payload.len());
            let (fragment, data) = Ipv6FragmentHeader::from_slice(payload).unwrap();
            assert_eq!(fragment.next_header, IpNumber::TCP);
            assert_eq!(fragment.identification, ID);
            (fragment, data)
        });
        assert_eq!(first.0.fragment_offset.value(), 0);
        assert!(first.0.more_fragments && !last.0.more_fragments);
        assert_eq!(
            usize::from(last.0.fragment_offset.value()) * 8,
            first.1.len()
        );
        assert!(!first.1.windows(SENTINEL.len()).any(|data| data == SENTINEL));
        assert!(last.1.windows(SENTINEL.len()).any(|data| data == SENTINEL));

        let segment = [first.1, last.1].concat();
        let (tcp, response) = TcpHeader::from_slice(&segment).unwrap();
        assert_eq!((tcp.source_port, tcp.destination_port), (3100, 52000));
        // Independent IPv6 pseudo-header checksum for this odd-length TCP segment.
        assert_eq!(tcp.checksum, 0x34ec);
        assert!(response == RESPONSE, "reassembly changed the response");
    }

    #[test]
    fn bpf_accepts_only_the_fixture_id_and_ipv6_loopback_tcp_fragments() {
        let capture = pcap::Capture::dead(pcap::Linktype::ETHERNET).unwrap();
        let fragments = Ipv6TcpFragments::with_id(RESPONSE, SENTINEL, 3100, 52000, ID).unwrap();
        let other = Ipv6TcpFragments::with_id(RESPONSE, SENTINEL, 3100, 52000, ID + 1).unwrap();
        let filter = capture.compile(&fragments.capture_filter(), true).unwrap();
        for frame in &fragments.frames {
            assert!(filter.filter(frame));
        }
        for frame in &other.frames {
            assert!(!filter.filter(frame));
        }
        let mut other_address = fragments.frames[0].clone();
        other_address[14 + 23] = 2;
        assert!(!filter.filter(&other_address));
        let mut other_protocol = fragments.frames[0].clone();
        other_protocol[14 + 40] = 17;
        assert!(!filter.filter(&other_protocol));
    }

    #[test]
    fn rejects_response_larger_than_an_ipv6_tcp_segment() {
        let mut oversized = RESPONSE.to_vec();
        oversized.resize(usize::from(u16::MAX), b'x');
        assert!(Ipv6TcpFragments::with_id(&oversized, SENTINEL, 3100, 52000, ID).is_err());
    }

    #[test]
    fn rejects_missing_or_unusable_sentinel() {
        for sentinel in [&b"missing"[..], b"", b"HTTP"] {
            assert!(Ipv6TcpFragments::with_id(RESPONSE, sentinel, 3100, 52000, ID).is_err());
        }
    }
}
