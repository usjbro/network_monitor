mod common;

use common::TempDir;
use netmon_query::config::{Config, Tier};
use netmon_query::root::QueryRoot;
use std::os::unix::fs::{symlink, PermissionsExt};

#[test]
fn missing_config_gives_defaults() {
    let dir = TempDir::new("cfg");
    let config = Config::load(&dir.path().join("none.json")).unwrap();
    assert_eq!(
        config,
        Config {
            tier: Tier::Home,
            cap_bytes: 2_147_483_648,
            relay_uid: None,
        }
    );
}

#[test]
fn config_reads_tier_and_cap() {
    let dir = TempDir::new("cfg");
    let path = dir.path().join("config.json");
    std::fs::write(&path, r#"{"tier":"office","capBytes":1073741824}"#).unwrap();
    let config = Config::load(&path).unwrap();
    assert_eq!(config.tier, Tier::Office);
    assert_eq!(config.cap_bytes, 1_073_741_824);
}

#[test]
fn unknown_config_key_is_refused() {
    let dir = TempDir::new("cfg");
    let path = dir.path().join("config.json");
    std::fs::write(&path, r#"{"tier":"home","relayGid":501}"#).unwrap();
    let message = Config::load(&path).unwrap_err().to_string();
    assert!(message.contains("relayGid"), "{message}");
    assert!(message.contains(&path.display().to_string()), "{message}");
}

#[test]
fn tiny_cap_is_refused() {
    let dir = TempDir::new("cfg");
    let path = dir.path().join("config.json");
    std::fs::write(&path, r#"{"capBytes":1024}"#).unwrap();
    let message = Config::load(&path).unwrap_err().to_string();
    assert!(message.contains("capBytes"), "{message}");
}

#[test]
fn bundled_sqlite_is_new_enough() {
    assert!(
        rusqlite::version_number() >= 3_051_003,
        "{}",
        rusqlite::version()
    );
}

#[test]
fn prepare_creates_query_dir_0700() {
    let dir = TempDir::new("root");
    let root = QueryRoot::new(dir.path().to_path_buf()).unwrap();
    root.prepare().unwrap();
    let mode = std::fs::metadata(root.query_dir())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o7777, 0o700);
}

#[test]
fn prepare_refuses_open_query_dir() {
    let dir = TempDir::new("root");
    let root = QueryRoot::new(dir.path().to_path_buf()).unwrap();
    std::fs::create_dir(root.query_dir()).unwrap();
    std::fs::set_permissions(root.query_dir(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let err = root.prepare().unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
}

#[test]
fn prepare_refuses_symlinked_query_dir() {
    let dir = TempDir::new("root");
    let real = dir.path().join("real");
    std::fs::create_dir(&real).unwrap();
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
    let root = QueryRoot::new(dir.path().to_path_buf()).unwrap();
    symlink(&real, root.query_dir()).unwrap();
    assert!(root.prepare().is_err());
}

#[test]
fn relative_root_is_refused() {
    assert!(QueryRoot::new("rel".into()).is_err());
}

#[test]
fn relay_uid_is_read_and_optional() {
    let dir = TempDir::new("cfg");
    let path = dir.path().join("config.json");
    std::fs::write(&path, r#"{"relayUid":501}"#).unwrap();
    assert_eq!(Config::load(&path).unwrap().relay_uid, Some(501));
    std::fs::write(&path, "{}").unwrap();
    assert_eq!(Config::load(&path).unwrap().relay_uid, None);
    std::fs::write(&path, r#"{"relayUid":-1}"#).unwrap();
    let message = Config::load(&path).unwrap_err().to_string();
    assert!(
        message.contains("relayUid") || message.contains("-1"),
        "{message}"
    );
}

#[test]
fn run_dir_with_other_bits_is_refused() {
    let dir = TempDir::new("run");
    let root = QueryRoot::new(dir.path().to_path_buf()).unwrap();
    root.prepare_run().unwrap();
    let mode = std::fs::metadata(root.run_dir())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o750);
    assert_eq!(
        root.socket_path(),
        dir.path().join("run").join("query.sock")
    );
    std::fs::set_permissions(root.run_dir(), std::fs::Permissions::from_mode(0o757)).unwrap();
    assert!(root.prepare_run().is_err());
    std::fs::set_permissions(root.run_dir(), std::fs::Permissions::from_mode(0o750)).unwrap();
    root.prepare_run().unwrap();
}

#[test]
fn run_dir_that_is_a_symlink_is_refused() {
    let dir = TempDir::new("run");
    std::fs::create_dir(dir.path().join("elsewhere")).unwrap();
    symlink(dir.path().join("elsewhere"), dir.path().join("run")).unwrap();
    let root = QueryRoot::new(dir.path().to_path_buf()).unwrap();
    assert!(root.prepare_run().is_err());
}
