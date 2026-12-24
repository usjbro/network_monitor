mod common;

use common::TempDir;
use netmon_query::query::server::{accept_loop, bind, Cancel, Handler, Stats};
use netmon_query::root::effective_uid;
use std::os::unix::fs::{symlink, FileTypeExt, PermissionsExt};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

struct Echo;

impl Handler for Echo {
    fn handle(&self, line: &[u8], _: &Cancel) -> Vec<u8> {
        let mut out = b"echo:".to_vec();
        out.extend_from_slice(line);
        out.push(b'\n');
        out
    }
}

fn serve(dir: &TempDir, expected_uid: u32) -> (std::path::PathBuf, Arc<Stats>) {
    let path = dir.path().join("query.sock");
    let listener = bind(&path).unwrap();
    let stats = Arc::new(Stats::default());
    tokio::spawn(accept_loop(
        listener,
        expected_uid,
        Arc::new(Echo),
        stats.clone(),
    ));
    (path, stats)
}

async fn read_all(stream: &mut UnixStream) -> Vec<u8> {
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut out))
        .await
        .expect("closed in time")
        .unwrap();
    out
}

#[tokio::test]
async fn socket_is_0660() {
    let dir = TempDir::short("srv");
    let path = dir.path().join("query.sock");
    let _listener = bind(&path).unwrap();
    let meta = std::fs::symlink_metadata(&path).unwrap();
    assert!(meta.file_type().is_socket());
    assert_eq!(meta.permissions().mode() & 0o777, 0o660);
}

#[tokio::test]
async fn wrong_uid_peer_is_closed_without_a_response_and_counted() {
    let dir = TempDir::short("srv");
    let (path, stats) = serve(&dir, effective_uid().wrapping_add(1));
    let mut client = UnixStream::connect(&path).await.unwrap();
    let _ = client.write_all(b"{}\n").await;
    assert!(read_all(&mut client).await.is_empty());
    assert_eq!(stats.refused_peers.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn right_uid_peer_gets_the_handler_answer() {
    let dir = TempDir::short("srv");
    let (path, stats) = serve(&dir, effective_uid());
    let mut client = UnixStream::connect(&path).await.unwrap();
    client.write_all(b"ping\n").await.unwrap();
    client.shutdown().await.unwrap();
    assert_eq!(read_all(&mut client).await, b"echo:ping\n");
    assert_eq!(stats.refused_peers.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn stale_socket_is_replaced_and_other_files_are_refused() {
    let dir = TempDir::short("srv");
    let path = dir.path().join("query.sock");
    drop(bind(&path).unwrap());
    assert!(path.exists(), "a dropped listener leaves its file");
    let _again = bind(&path).unwrap();

    let file = dir.path().join("file.sock");
    std::fs::write(&file, b"keep").unwrap();
    let err = bind(&file).err().expect("refused");
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read(&file).unwrap(), b"keep");

    let link = dir.path().join("link.sock");
    symlink(&path, &link).unwrap();
    assert_eq!(
        bind(&link).err().expect("refused").kind(),
        std::io::ErrorKind::AlreadyExists
    );
    assert!(std::fs::symlink_metadata(&link)
        .unwrap()
        .file_type()
        .is_symlink());
}
