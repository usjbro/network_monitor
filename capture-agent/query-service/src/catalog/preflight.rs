//! KAN-327: the bounded preflight every capture file passes before the
//! importer writes a row. One streaming pass; nothing is stored. A file is
//! refused outright for anything the importer doesn't explicitly accept:
//! secrets blocks, unknown block types, unsupported sections and link
//! types. Nothing opaque can slip through by being skipped.

use netmon_packet::pcapng::{BlockScanner, ScanError, ScannedKind, BLOCK_TYPE_DECRYPTION_SECRETS};
use std::io::Read;

/// At most this many sections in one file.
pub const MAX_SECTIONS: u32 = 16;
/// At most this many interfaces in one file, across all its sections.
pub const MAX_INTERFACES: u32 = 4096;

/// What a file that passed preflight contains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Preflight {
    pub sections: u32,
    pub interfaces: u32,
    /// Enhanced Packet Blocks: the frames a full import indexes.
    pub packets: u64,
    pub bytes: u64,
}

/// Why a file was refused. `Display` gives the reason code the catalog
/// records and logs, followed by the offset where there is one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    NotPcapng,
    TruncatedAt { offset: u64 },
    BadBlock { offset: u64, reason: String },
    SecretsBlock { offset: u64 },
    TooManySections { offset: u64 },
    TooManyInterfaces { offset: u64 },
    UnsupportedBlock { offset: u64, block_type: u32 },
    UnsupportedSection { offset: u64 },
    UnsupportedLinkType { offset: u64, link_type: u16 },
    Io { offset: u64, message: String },
}

impl Refusal {
    /// The bare reason code, as stored in the catalog.
    pub fn code(&self) -> &'static str {
        match self {
            Refusal::NotPcapng => "not_pcapng",
            Refusal::TruncatedAt { .. } => "truncated_at",
            Refusal::BadBlock { .. } => "bad_block",
            Refusal::SecretsBlock { .. } => "secrets_block",
            Refusal::TooManySections { .. } => "too_many_sections",
            Refusal::TooManyInterfaces { .. } => "too_many_interfaces",
            Refusal::UnsupportedBlock { .. } => "unsupported_block",
            Refusal::UnsupportedSection { .. } => "unsupported_section",
            Refusal::UnsupportedLinkType { .. } => "unsupported_link_type",
            Refusal::Io { .. } => "io_error",
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let code = self.code();
        match self {
            Refusal::NotPcapng => write!(f, "{code}"),
            Refusal::TruncatedAt { offset }
            | Refusal::SecretsBlock { offset }
            | Refusal::TooManySections { offset }
            | Refusal::TooManyInterfaces { offset }
            | Refusal::UnsupportedSection { offset } => write!(f, "{code} {offset}"),
            Refusal::BadBlock { offset, reason } => write!(f, "{code} {offset} {reason}"),
            Refusal::UnsupportedBlock { offset, block_type } => {
                write!(f, "{code} {offset} {block_type:#010x}")
            }
            Refusal::UnsupportedLinkType { offset, link_type } => {
                write!(f, "{code} {offset} {link_type}")
            }
            Refusal::Io { offset, message } => write!(f, "{code} {offset} {message}"),
        }
    }
}

impl From<ScanError> for Refusal {
    fn from(e: ScanError) -> Refusal {
        match e {
            ScanError::NotPcapng => Refusal::NotPcapng,
            ScanError::Truncated { offset } => Refusal::TruncatedAt { offset },
            ScanError::BadBlock { offset, reason } => Refusal::BadBlock { offset, reason },
            ScanError::TooManyInterfaces { offset } => Refusal::TooManyInterfaces { offset },
            ScanError::Io { offset, message } => Refusal::Io { offset, message },
        }
    }
}

/// Whether one scanned block is acceptable, and what it adds to the
/// running totals. Shared with the importer, which checks each block again
/// as it goes, so a file changed after preflight still can't slip a
/// refused block in.
pub fn check_block(offset: u64, kind: &ScannedKind, totals: &mut Preflight) -> Result<(), Refusal> {
    match kind {
        ScannedKind::Section { supported, .. } => {
            if !supported {
                return Err(Refusal::UnsupportedSection { offset });
            }
            totals.sections += 1;
            if totals.sections > MAX_SECTIONS {
                return Err(Refusal::TooManySections { offset });
            }
        }
        ScannedKind::Interface {
            link_type,
            link_type_raw,
            ..
        } => {
            if link_type.is_none() {
                return Err(Refusal::UnsupportedLinkType {
                    offset,
                    link_type: *link_type_raw,
                });
            }
            totals.interfaces += 1;
            if totals.interfaces > MAX_INTERFACES {
                return Err(Refusal::TooManyInterfaces { offset });
            }
        }
        ScannedKind::Packet(_) => totals.packets += 1,
        ScannedKind::InterfaceStatistics => {}
        ScannedKind::Other { block_type } if *block_type == BLOCK_TYPE_DECRYPTION_SECRETS => {
            return Err(Refusal::SecretsBlock { offset });
        }
        ScannedKind::Other { block_type } => {
            return Err(Refusal::UnsupportedBlock {
                offset,
                block_type: *block_type,
            });
        }
    }
    Ok(())
}

/// Reads `input` to the end and either accepts it, with its totals, or
/// refuses it with the first reason found.
pub fn preflight(input: impl Read) -> Result<Preflight, Refusal> {
    let mut scanner = BlockScanner::new(input);
    let mut totals = Preflight::default();
    while let Some(block) = scanner.next_block()? {
        check_block(block.offset, &block.kind, &mut totals)?;
    }
    totals.bytes = scanner.offset();
    Ok(totals)
}
