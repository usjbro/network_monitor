#![no_main]
//! KAN-447: the query process's feed event decoder on arbitrary lines. The
//! feed comes from the agent, but a decoder bug must not take ingest down.
//!
//! Property under test: no panic, including on deep or wide protocol
//! hierarchies, which the decoder must refuse rather than recurse into.
use libfuzzer_sys::fuzz_target;
use netmon_query::wire::parse_line;

fuzz_target!(|data: &[u8]| {
    if let Ok(line) = std::str::from_utf8(data) {
        let _ = parse_line(line);
    }
});
