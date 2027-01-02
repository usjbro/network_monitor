//! KAN-327: the pcapng reader and writer and the packet header parser,
//! moved out of `capture_agent` so the query process can import capture
//! files without depending on the agent (KAN-447 keeps libpcap, TLS, keylog
//! and decryption code out of it). `capture_agent` re-exports both modules
//! under their old paths.

pub mod headers;
pub mod parse;
pub mod pcapng;
