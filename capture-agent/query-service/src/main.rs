//! `netmon-query` (KAN-447): reads the capture agent's read-only feed,
//! keeps per-minute summary history, and answers queries on
//! `run/query.sock` from the relay's UID (`relayUid` in config.json).
//!
//! stderr lines name paths and error kinds only: never token bytes, never
//! event contents.

use netmon_query::catalog;
use netmon_query::config::Config;
use netmon_query::feed::{connect_agent, read_token, run, Connection};
use netmon_query::ingest;
use netmon_query::query::handler::{Backend, QueryHandler};
use netmon_query::query::limits::Limits;
use netmon_query::query::pool::Pool;
use netmon_query::query::server::{accept_loop, bind, Stats};
use netmon_query::root::{set_umask_077, QueryRoot};
use netmon_query::store::{OpenError, Store};
use netmon_query::ticks::{Assembler, Item};
use netmon_query::wire::FeedEvent;
use std::process::ExitCode;
use std::sync::Arc;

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
    netmon_query::memory::spawn_watchdog(config.tier);
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => return fail(format!("runtime: {:?}", e.kind())),
    };
    let _entered = runtime.enter();
    let limits = Limits::default();
    let store = match Store::open(&root.db_path()) {
        Ok(store) => store,
        Err(e @ OpenError::NewerSchema { .. }) => {
            // Never touch a newer database: answer every query with why.
            eprintln!("netmon-query: {e}; not ingesting");
            serve(
                &root,
                &config,
                Backend::Unavailable(e.to_string()),
                &limits,
                None,
                None,
            );
            runtime.block_on(std::future::pending::<()>());
            return ExitCode::SUCCESS;
        }
        Err(e) => return fail(e),
    };
    let (catalog, reader, removals) = match start_catalog(&root, &config) {
        Some((catalog, reader, removals)) => (Some(catalog), reader, Some(removals)),
        None => (None, None, None),
    };
    match Pool::open(&root.db_path(), limits.running) {
        Ok(pool) => serve(
            &root,
            &config,
            Backend::Ready(pool),
            &limits,
            reader,
            removals,
        ),
        Err(e) => eprintln!(
            "netmon-query: summaries.db read connections failed: {e}; not serving queries"
        ),
    }
    let mut ingest = ingest::spawn(store, config.cap_bytes, wall_clock_ms);
    let token_path = root.token_path();
    let mut assembler = Assembler::new();
    runtime.block_on(run(
        connect_agent,
        || read_token(&token_path),
        |connection| {
            if let Connection::Unavailable { reason } = &connection {
                eprintln!("netmon-query: feed unavailable: {reason}");
            }
            for item in assembler.push(connection) {
                // KAN-327: finalized capture files go to the catalog only;
                // they aren't summary history.
                if let Item::Stream {
                    event: FeedEvent::CaptureFileFinalized(file),
                    ..
                } = item
                {
                    if let Some(catalog) = &catalog {
                        if !catalog.offer(file) {
                            eprintln!("netmon-query: catalog queue full; finalized event dropped");
                        }
                    }
                    continue;
                }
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

/// Starts the query socket on the current runtime, or says why not. Ingest
/// carries on either way.
fn serve(
    root: &QueryRoot,
    config: &Config,
    backend: Backend,
    limits: &Limits,
    catalog: Option<Arc<catalog::list::Reader>>,
    removals: Option<catalog::delete::Removals>,
) {
    let Some(relay_uid) = config.relay_uid else {
        eprintln!("netmon-query: relayUid not configured; not serving queries");
        return;
    };
    let listener = match root.prepare_run().and_then(|()| bind(&root.socket_path())) {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("netmon-query: query socket unavailable: {e}; not serving queries");
            return;
        }
    };
    let handler = Arc::new(
        QueryHandler::new(backend, limits.clone())
            .with_catalog(catalog)
            .with_removals(removals),
    );
    tokio::spawn(accept_loop(
        listener,
        relay_uid,
        handler,
        Arc::new(Stats::default()),
    ));
}

/// KAN-327: opens `packets.db` and starts the catalog thread, or says why
/// not, with the read-only `recordings` reader when it opens. Summary
/// ingest carries on either way.
fn start_catalog(
    root: &QueryRoot,
    config: &Config,
) -> Option<(
    catalog::inbox::Catalog,
    Option<Arc<catalog::list::Reader>>,
    catalog::delete::Removals,
)> {
    let db = root.packets_db_path();
    let conn = match catalog::schema::open(&db, wall_clock_ms()) {
        Ok((conn, catalog::schema::Opened::Rebuilt { aside, carried })) => {
            eprintln!(
                "netmon-query: packets.db rebuilt ({} kept aside, {carried} recordings to reindex)",
                aside.display()
            );
            conn
        }
        Ok((conn, _)) => conn,
        Err(e) => {
            eprintln!("netmon-query: {e}; capture catalog off");
            return None;
        }
    };
    let mut counted = vec![root.db_path(), db];
    for base in counted.clone() {
        for suffix in ["-wal", "-shm"] {
            let mut name = base.clone().into_os_string();
            name.push(suffix);
            counted.push(name.into());
        }
    }
    let paths = catalog::inbox::Paths {
        inbox: root.inbox_dir(),
        captures: root.captures_dir(),
        counted,
        cap_bytes: config.cap_bytes,
    };
    let reader = match catalog::list::Reader::open(&root.packets_db_path(), paths.clone()) {
        Ok(reader) => Some(Arc::new(reader)),
        Err(e) => {
            eprintln!(
                "netmon-query: packets.db read connection failed: {e}; recordings unavailable"
            );
            None
        }
    };
    let inbox = match catalog::inbox::Inbox::new(paths, catalog::import::Limits::default()) {
        Ok(inbox) => inbox,
        Err(e) => {
            eprintln!(
                "netmon-query: query/captures: {:?}; capture catalog off",
                e.kind()
            );
            return None;
        }
    };
    let removals = inbox.removals();
    match catalog::inbox::spawn(conn, inbox, wall_clock_ms) {
        Ok(catalog) => Some((catalog, reader, removals)),
        Err(e) => {
            eprintln!(
                "netmon-query: catalog thread: {:?}; capture catalog off",
                e.kind()
            );
            None
        }
    }
}
