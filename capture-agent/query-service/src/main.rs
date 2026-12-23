//! `netmon-query` (KAN-447 stage 2): reads the capture agent's read-only
//! feed and keeps per-minute summary history. It serves nothing yet.
//!
//! stderr lines name paths and error kinds only: never token bytes, never
//! event contents.

use netmon_query::config::Config;
use netmon_query::feed::{connect_agent, read_token, run, Connection};
use netmon_query::ingest;
use netmon_query::root::{set_umask_077, QueryRoot};
use netmon_query::store::{OpenError, Store};
use netmon_query::ticks::Assembler;
use std::process::ExitCode;

fn wall_clock_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn fail(message: impl std::fmt::Display) -> ExitCode {
    eprintln!("netmon-query: {message}");
    ExitCode::FAILURE
}

fn main() -> ExitCode {
    set_umask_077();
    let root = match QueryRoot::from_env() {
        Ok(root) => root,
        Err(e) => return fail(e),
    };
    if let Err(e) = root.prepare() {
        return fail(e);
    }
    let config = match Config::load(&root.config_path()) {
        Ok(config) => config,
        Err(e) => return fail(e),
    };
    let store = match Store::open(&root.db_path()) {
        Ok(store) => store,
        Err(e @ OpenError::NewerSchema { .. }) => {
            // Never touch a newer database; stay up so stage 3 can answer
            // `unavailable` with this reason.
            eprintln!("netmon-query: {e}; not ingesting");
            loop {
                std::thread::park();
            }
        }
        Err(e) => return fail(e),
    };
    let mut ingest = ingest::spawn(store, config.cap_bytes, wall_clock_ms);
    let token_path = root.token_path();
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => return fail(format!("runtime: {:?}", e.kind())),
    };
    let mut assembler = Assembler::new();
    runtime.block_on(run(
        connect_agent,
        || read_token(&token_path),
        |connection| {
            if let Connection::Unavailable { reason } = &connection {
                eprintln!("netmon-query: feed unavailable: {reason}");
            }
            for item in assembler.push(connection) {
                if !ingest.offer(item) && !ingest.is_alive() {
                    eprintln!("netmon-query: ingest stopped; exiting");
                    std::process::exit(1);
                }
            }
            true
        },
    ));
    ExitCode::SUCCESS
}
