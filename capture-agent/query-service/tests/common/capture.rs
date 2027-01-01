//! KAN-327: builds little-endian pcapng files byte by byte, so tests can
//! make exactly the malformed or hostile files preflight must refuse.
#![allow(dead_code)]

pub const SHB: u32 = 0x0A0D_0D0A;
pub const IDB: u32 = 1;
pub const SPB: u32 = 3;
pub const ISB: u32 = 5;
pub const EPB: u32 = 6;
pub const DSB: u32 = 0x0000_000A;

pub const LINKTYPE_ETHERNET: u16 = 1;
pub const LINKTYPE_RAW: u16 = 101;

#[derive(Default, Clone)]
pub struct Capture {
    pub bytes: Vec<u8>,
}

fn pad4(n: usize) -> usize {
    (n + 3) & !3
}

impl Capture {
    pub fn new() -> Capture {
        Capture::default()
    }

    /// Offset the next block will start at.
    pub fn offset(&self) -> u64 {
        self.bytes.len() as u64
    }

    pub fn block(mut self, block_type: u32, body: &[u8]) -> Capture {
        let len = (12 + pad4(body.len())) as u32;
        self.bytes.extend_from_slice(&block_type.to_le_bytes());
        self.bytes.extend_from_slice(&len.to_le_bytes());
        self.bytes.extend_from_slice(body);
        self.bytes
            .resize(self.bytes.len() + pad4(body.len()) - body.len(), 0);
        self.bytes.extend_from_slice(&len.to_le_bytes());
        self
    }

    pub fn section_version(self, major: u16, minor: u16) -> Capture {
        let mut body = Vec::new();
        body.extend_from_slice(&0x1A2B_3C4Du32.to_le_bytes());
        body.extend_from_slice(&major.to_le_bytes());
        body.extend_from_slice(&minor.to_le_bytes());
        body.extend_from_slice(&(-1i64).to_le_bytes());
        self.block(SHB, &body)
    }

    pub fn section(self) -> Capture {
        self.section_version(1, 0)
    }

    /// An interface with nanosecond timestamps (`if_tsresol` 9).
    pub fn interface(self, link_type: u16) -> Capture {
        let mut body = Vec::new();
        body.extend_from_slice(&link_type.to_le_bytes());
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(&65535u32.to_le_bytes());
        body.extend_from_slice(&9u16.to_le_bytes()); // if_tsresol
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&[9, 0, 0, 0]);
        body.extend_from_slice(&[0, 0, 0, 0]); // opt_endofopt
        self.block(IDB, &body)
    }

    pub fn packet(self, interface: u32, ts_ns: u64, data: &[u8]) -> Capture {
        self.packet_with_len(interface, ts_ns, data, data.len() as u32)
    }

    pub fn packet_with_len(
        self,
        interface: u32,
        ts_ns: u64,
        data: &[u8],
        original_len: u32,
    ) -> Capture {
        let mut body = Vec::new();
        body.extend_from_slice(&interface.to_le_bytes());
        body.extend_from_slice(&((ts_ns >> 32) as u32).to_le_bytes());
        body.extend_from_slice(&(ts_ns as u32).to_le_bytes());
        body.extend_from_slice(&(data.len() as u32).to_le_bytes());
        body.extend_from_slice(&original_len.to_le_bytes());
        body.extend_from_slice(data);
        body.resize(20 + pad4(data.len()), 0);
        self.block(EPB, &body)
    }

    pub fn stats(self) -> Capture {
        let mut body = vec![0u8; 12];
        body.extend_from_slice(&[0, 0, 0, 0]);
        self.block(ISB, &body)
    }

    pub fn finish(self) -> Vec<u8> {
        self.bytes
    }
}

/// An Ethernet/IPv4/TCP frame from `src:sport` to `dst:dport` with the
/// given flags and payload.
pub fn tcp_frame(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(&[0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x08, 0x00]);
    let total = (20 + 20 + payload.len()) as u16;
    f.extend_from_slice(&[
        0x45,
        0,
        (total >> 8) as u8,
        total as u8,
        0,
        1,
        0x40,
        0,
        64,
        6,
        0,
        0,
    ]);
    f.extend_from_slice(&src);
    f.extend_from_slice(&dst);
    f.extend_from_slice(&sport.to_be_bytes());
    f.extend_from_slice(&dport.to_be_bytes());
    f.extend_from_slice(&1000u32.to_be_bytes()); // seq
    f.extend_from_slice(&2000u32.to_be_bytes()); // ack
    f.extend_from_slice(&[0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
    f.extend_from_slice(payload);
    f
}

/// An Ethernet/IPv4/UDP frame.
pub fn udp_frame(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(&[0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x08, 0x00]);
    let total = (20 + 8 + payload.len()) as u16;
    f.extend_from_slice(&[
        0x45,
        0,
        (total >> 8) as u8,
        total as u8,
        0,
        2,
        0,
        0,
        32,
        17,
        0,
        0,
    ]);
    f.extend_from_slice(&src);
    f.extend_from_slice(&dst);
    f.extend_from_slice(&sport.to_be_bytes());
    f.extend_from_slice(&dport.to_be_bytes());
    f.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    f.extend_from_slice(&[0, 0]);
    f.extend_from_slice(payload);
    f
}
