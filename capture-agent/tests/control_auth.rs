use capture_agent::control_auth::{AgentToken, CredentialPath, PublishedCredential};
use std::{
    fs,
    os::unix::fs::{symlink, DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
};
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "agent-auth-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        Self(create_fixture_dir(&p).unwrap())
    }
    fn path(&self) -> CredentialPath {
        CredentialPath::new(self.0.join("token")).unwrap()
    }
}

/// Creates a fresh 0700 directory named `prefix`, or `prefix-1`, `prefix-2`
/// and so on when that name is taken. Tests run on parallel threads and the
/// clock behind `Fixture::new`'s name only resolves to microseconds on
/// macOS, so two fixtures can ask for the same name (KAN-186). Without this,
/// the second `create_dir` failed with AlreadyExists and the test panicked.
fn create_fixture_dir(prefix: &Path) -> std::io::Result<PathBuf> {
    for attempt in 0..1000u32 {
        let candidate = if attempt == 0 {
            prefix.to_path_buf()
        } else {
            let mut name = prefix.as_os_str().to_owned();
            name.push(format!("-{attempt}"));
            PathBuf::from(name)
        };
        // Created 0700 from the start, so the directory is never briefly
        // readable by others; set_permissions then overrides the umask.
        match fs::DirBuilder::new().mode(0o700).create(&candidate) {
            Ok(()) => {
                if let Err(e) = fs::set_permissions(&candidate, fs::Permissions::from_mode(0o700)) {
                    let _ = fs::remove_dir(&candidate);
                    return Err(e);
                }
                return Ok(candidate);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        format!("no free fixture directory name for {}", prefix.display()),
    ))
}

#[test]
fn fixture_directories_are_unique_even_with_the_same_prefix() {
    let parent = Fixture::new();
    let prefix = parent.0.join("same-clock-value");
    let first = Fixture(create_fixture_dir(&prefix).unwrap());
    fs::write(first.0.join("sentinel"), b"keep").unwrap();
    let second = Fixture(create_fixture_dir(&prefix).unwrap());
    assert_ne!(first.0, second.0);
    assert_eq!(fs::read(first.0.join("sentinel")).unwrap(), b"keep");
    for fixture in [&first, &second] {
        assert_eq!(
            fs::metadata(&fixture.0).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
}
#[test]
fn concurrent_fixtures_never_share_a_directory() {
    let fixtures: Vec<Fixture> = (0..64)
        .map(|_| std::thread::spawn(Fixture::new))
        .collect::<Vec<_>>()
        .into_iter()
        .map(|t| t.join().unwrap())
        .collect();
    let mut paths: Vec<&PathBuf> = fixtures.iter().map(|f| &f.0).collect();
    paths.sort();
    paths.dedup();
    assert_eq!(paths.len(), fixtures.len());
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[test]
fn token_is_fresh_lowercase_hex() {
    let a = AgentToken::generate().unwrap();
    let b = AgentToken::generate().unwrap();
    let text = a.to_hex();
    assert_eq!(text.len(), 64);
    assert!(text
        .bytes()
        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
    assert_ne!(text, b.to_hex());
    assert!(a.matches_hex(&text));
    assert!(!a.matches_hex(&b.to_hex()));
    assert!(!a.matches_hex(&text.to_uppercase()));
    assert!(!a.matches_hex("bad"));
}
#[test]
fn publication_rotates_and_cleanup_preserves_replacement() {
    let f = Fixture::new();
    let a = PublishedCredential::publish(&f.path(), AgentToken::generate().unwrap()).unwrap();
    let before = fs::read(f.0.join("token")).unwrap();
    assert_eq!(before.len(), 65);
    let b = PublishedCredential::publish(&f.path(), AgentToken::generate().unwrap()).unwrap();
    assert_ne!(before, fs::read(f.0.join("token")).unwrap());
    drop(a);
    assert!(f.0.join("token").exists());
    drop(b);
    assert!(!f.0.join("token").exists());
}
#[test]
fn publication_rejects_unsafe_entries() {
    for kind in ["mode", "link", "symlink", "directory", "parent"] {
        let f = Fixture::new();
        let p = f.0.join("token");
        match kind {
            "mode" => {
                fs::write(&p, b"secret").unwrap();
                fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
            }
            "link" => {
                fs::write(&p, b"secret").unwrap();
                fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
                fs::hard_link(&p, f.0.join("other")).unwrap();
            }
            "symlink" => symlink("missing", &p).unwrap(),
            "directory" => fs::create_dir(&p).unwrap(),
            "parent" => fs::set_permissions(&f.0, fs::Permissions::from_mode(0o755)).unwrap(),
            _ => unreachable!(),
        }
        assert!(
            PublishedCredential::publish(&f.path(), AgentToken::generate().unwrap()).is_err(),
            "{kind}"
        );
    }
}
#[test]
fn publication_survives_parent_path_rename() {
    // The renamed directory is a child of this test's own fixture, so its
    // name is never given up where another test's Fixture::new could take it.
    let f = Fixture::new();
    let dir = create_fixture_dir(&f.0.join("credential")).unwrap();
    let path = CredentialPath::new(dir.join("token")).unwrap();
    let guard = PublishedCredential::publish(&path, AgentToken::generate().unwrap()).unwrap();
    let moved = f.0.join("moved");
    fs::rename(&dir, &moved).unwrap();
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("token"), b"replacement").unwrap();
    drop(guard);
    assert!(!moved.join("token").exists());
    assert_eq!(fs::read(dir.join("token")).unwrap(), b"replacement");
}
#[test]
fn immediate_parent_symlink_is_rejected() {
    let f = Fixture::new();
    let alias = f.0.join("alias");
    symlink(&f.0, &alias).unwrap();
    assert!(CredentialPath::new(alias.join("token")).is_err());
}
#[test]
fn strict_auth_schema() {
    use capture_agent::wire::AuthenticateMessage;
    assert!(serde_json::from_str::<AuthenticateMessage>(&format!(
        r#"{{"type":"authenticate","token":"{}"}}"#,
        "a".repeat(64)
    ))
    .is_ok());
    for text in [
        r#"{"type":"pause"}"#,
        r#"{"type":"authenticate","token":"x","extra":true}"#,
        r#"{"type":"authenticate"}"#,
    ] {
        assert!(serde_json::from_str::<AuthenticateMessage>(text).is_err());
    }
    assert_eq!(
        serde_json::to_string(&capture_agent::wire::AuthenticatedMessage::Authenticated).unwrap(),
        r#"{"type":"authenticated"}"#
    );
}

use capture_agent::control_auth::{verify_peer, write_ack, Admission};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
#[tokio::test]
async fn auth_preserves_coalesced_control() {
    let token = AgentToken::generate().unwrap();
    let (mut client, server) = tokio::io::duplex(4096);
    let command = format!(
        "{{\"type\":\"set_capture_filter\",\"filter\":\"{}\"}}\n",
        "x".repeat(512)
    );
    client
        .write_all(
            format!(
                "{{\"type\":\"authenticate\",\"token\":\"{}\"}}\n{command}",
                token.to_hex().as_str()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut reader = BufReader::new(server);
    verify_peer(&mut reader, &token, None).await.unwrap();
    let mut rest = String::new();
    reader.read_line(&mut rest).await.unwrap();
    assert_eq!(rest, command);
    assert!(matches!(
        capture_agent::wire::classify_control_line(&rest),
        capture_agent::wire::ControlLine::Message(_)
    ));
}
#[tokio::test]
async fn auth_rejects_before_feed_or_controls() {
    let token = AgentToken::generate().unwrap();
    for line in [
        "\n".to_string(),
        "GET / HTTP/1.1\r\n".to_string(),
        "{\"type\":\"pause\"}\n".to_string(),
        format!(
            "{{\"type\":\"authenticate\",\"token\":\"{}\"}}\n",
            "0".repeat(64)
        ),
        format!("{}\n", "x".repeat(256)),
        "{bad}\n".into(),
        format!(
            "{{\"type\":\"authenticate\",\"token\":\"{}\",\"extra\":true}}\n",
            token.to_hex().as_str()
        ),
    ] {
        let (mut client, server) = tokio::io::duplex(4096);
        client.write_all(line.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        assert!(verify_peer(&mut BufReader::new(server), &token, None)
            .await
            .is_err());
    }
    let (_, server) = tokio::io::duplex(32);
    drop(server);
}
#[tokio::test]
async fn auth_absolute_deadline() {
    let token = AgentToken::generate().unwrap();
    let (mut client, server) = tokio::io::duplex(4096);
    let drip = tokio::spawn(async move {
        for _ in 0..20 {
            if client.write_all(b" ").await.is_err() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        }
    });
    let start = std::time::Instant::now();
    assert!(verify_peer(&mut BufReader::new(server), &token, None)
        .await
        .is_err());
    assert!(start.elapsed() < std::time::Duration::from_secs(6));
    drip.abort();
}
#[tokio::test]
async fn auth_split_line_and_eof() {
    let token = AgentToken::generate().unwrap();
    let line = format!(
        "{{\"type\":\"authenticate\",\"token\":\"{}\"}}\n",
        token.to_hex().as_str()
    );
    let (mut client, server) = tokio::io::duplex(32);
    let task = tokio::spawn(async move {
        for byte in line.bytes() {
            client.write_all(&[byte]).await.unwrap();
        }
    });
    verify_peer(&mut BufReader::new(server), &token, None)
        .await
        .unwrap();
    task.await.unwrap();
    let (client, server) = tokio::io::duplex(32);
    drop(client);
    assert!(verify_peer(&mut BufReader::new(server), &token, None)
        .await
        .is_err());
}
#[tokio::test]
async fn auth_admission_is_bounded() {
    let admission = Admission::new();
    let mut pending = Vec::new();
    for _ in 0..16 {
        pending.push(admission.try_pending().unwrap());
    }
    assert!(admission.try_pending().is_err());
    pending.pop();
    assert!(admission.try_pending().is_ok());
    drop(pending);
    let mut authenticated = Vec::new();
    for _ in 0..64 {
        authenticated.push(admission.try_authenticated().unwrap());
    }
    assert!(admission.try_authenticated().is_err());
    let pending = (0..16)
        .map(|_| admission.try_pending().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(authenticated.len(), 64);
    drop(pending);
    authenticated.pop();
    assert!(admission.try_authenticated().is_ok());
    let (mut client, mut server) = tokio::io::duplex(128);
    write_ack(&mut server).await.unwrap();
    let mut text = vec![0; 25];
    client.read_exact(&mut text).await.unwrap();
    assert_eq!(&text, b"{\"type\":\"authenticated\"}\n");
}
#[tokio::test]
async fn ack_write_is_bounded() {
    let (_client, mut server) = tokio::io::duplex(1);
    let start = std::time::Instant::now();
    assert!(write_ack(&mut server).await.is_err());
    assert!(start.elapsed() < std::time::Duration::from_secs(6));
}

// KAN-447: the feed credential's group policy. The fixture directory is
// setgid 2750 with the test process's own effective group, so no root is
// needed.
use capture_agent::control_auth::{feed_credential_path_in, group_gid, CredentialPolicy};
use std::os::unix::fs::MetadataExt;
fn egid() -> u32 {
    // SAFETY: getegid has no preconditions.
    unsafe { libc::getegid() }
}
fn feed_fixture(mode: u32) -> Fixture {
    let f = Fixture::new();
    std::os::unix::fs::chown(&f.0, None, Some(egid())).unwrap();
    fs::set_permissions(&f.0, fs::Permissions::from_mode(mode)).unwrap();
    f
}
fn publish_feed(f: &Fixture, gid: u32) -> std::io::Result<PublishedCredential> {
    PublishedCredential::publish_with(
        &f.path(),
        AgentToken::generate().unwrap(),
        &CredentialPolicy::feed(gid),
    )
}
#[test]
fn feed_policy_publishes_0640_with_group() {
    let f = feed_fixture(0o2750);
    let _guard = publish_feed(&f, egid()).unwrap();
    let meta = fs::metadata(f.0.join("token")).unwrap();
    assert_eq!(meta.mode() & 0o7777, 0o640);
    assert_eq!(meta.gid(), egid());
    assert_eq!(meta.nlink(), 1);
    let text = fs::read_to_string(f.0.join("token")).unwrap();
    assert_eq!(text.len(), 65);
    assert!(text.ends_with('\n'));
    assert!(text[..64]
        .bytes()
        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
}
#[test]
fn feed_policy_refuses_wrong_dir_mode() {
    for mode in [0o750, 0o770, 0o2700] {
        let f = feed_fixture(mode);
        let err = publish_feed(&f, egid()).err().expect("refused");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{mode:o}");
        assert!(!f.0.join("token").exists(), "{mode:o}");
    }
}
#[test]
fn feed_policy_refuses_wrong_group() {
    let f = feed_fixture(0o2750);
    assert!(publish_feed(&f, egid() + 1).is_err());
    assert!(!f.0.join("token").exists());
}
#[test]
fn feed_policy_refuses_symlinked_dir() {
    let f = feed_fixture(0o2750);
    let alias = f.0.join("alias");
    symlink(&f.0, &alias).unwrap();
    assert!(CredentialPath::new(alias.join("token")).is_err());
}
#[test]
fn feed_policy_refuses_second_hard_link() {
    let f = feed_fixture(0o2750);
    let p = f.0.join("token");
    fs::write(&p, b"old").unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o640)).unwrap();
    fs::hard_link(&p, f.0.join("other")).unwrap();
    assert!(publish_feed(&f, egid()).is_err());
    assert_eq!(fs::read(&p).unwrap(), b"old");
}
#[test]
fn stale_safe_feed_token_is_replaced() {
    let f = feed_fixture(0o2750);
    let p = f.0.join("token");
    fs::write(&p, b"stale\n").unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o640)).unwrap();
    let _guard = publish_feed(&f, egid()).unwrap();
    assert_ne!(fs::read(&p).unwrap(), b"stale\n");
}
#[test]
fn unsafe_existing_entry_is_refused() {
    let f = feed_fixture(0o2750);
    let p = f.0.join("token");
    fs::write(&p, b"keep").unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(publish_feed(&f, egid()).is_err());
    assert_eq!(fs::read(&p).unwrap(), b"keep");
    assert_eq!(fs::metadata(&p).unwrap().mode() & 0o7777, 0o644);
}
#[test]
fn owner_only_policy_refuses_a_feed_directory() {
    // The control token's policy is unchanged: a 2750 directory is not 0700.
    let f = feed_fixture(0o2750);
    assert!(PublishedCredential::publish(&f.path(), AgentToken::generate().unwrap()).is_err());
}
#[test]
fn group_gid_resolves_own_primary_group() {
    // SAFETY: getgrgid returns a pointer into static storage, read at once.
    let name = unsafe {
        let entry = libc::getgrgid(egid());
        assert!(!entry.is_null());
        std::ffi::CStr::from_ptr((*entry).gr_name)
            .to_string_lossy()
            .into_owned()
    };
    assert_eq!(group_gid(&name).unwrap(), egid());
    assert_eq!(
        group_gid("no-such-group-kan447").unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
}
#[test]
fn feed_path_uses_netmon_query_root() {
    let f = Fixture::new();
    fs::create_dir(f.0.join("feed")).unwrap();
    let path = feed_credential_path_in(&f.0).unwrap();
    assert!(path.file_path().ends_with("feed/agent-feed-token"));
    assert!(feed_credential_path_in(std::path::Path::new("relative/root")).is_err());
    // No feed/ directory: refused, never created.
    let empty = Fixture::new();
    assert!(feed_credential_path_in(&empty.0).is_err());
    assert!(!empty.0.join("feed").exists());
}

// KAN-447: which token matched, the feed ack and the single feed slot.
use capture_agent::control_auth::{write_feed_ack, AuthRole};
async fn auth_with(
    line_token: &AgentToken,
    control: &AgentToken,
    feed: Option<&AgentToken>,
) -> std::io::Result<AuthRole> {
    let (mut client, server) = tokio::io::duplex(4096);
    client
        .write_all(
            format!(
                "{{\"type\":\"authenticate\",\"token\":\"{}\"}}\n",
                line_token.to_hex().as_str()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    verify_peer(&mut BufReader::new(server), control, feed).await
}
#[tokio::test]
async fn control_token_yields_control_role() {
    let (control, feed) = (
        AgentToken::generate().unwrap(),
        AgentToken::generate().unwrap(),
    );
    assert!(matches!(
        auth_with(&control, &control, Some(&feed)).await,
        Ok(AuthRole::Control)
    ));
    assert!(matches!(
        auth_with(&control, &control, None).await,
        Ok(AuthRole::Control)
    ));
}
#[tokio::test]
async fn feed_token_yields_feed_role() {
    let (control, feed) = (
        AgentToken::generate().unwrap(),
        AgentToken::generate().unwrap(),
    );
    assert!(matches!(
        auth_with(&feed, &control, Some(&feed)).await,
        Ok(AuthRole::Feed)
    ));
}
#[tokio::test]
async fn feed_token_rejected_when_feed_disabled() {
    let (control, feed) = (
        AgentToken::generate().unwrap(),
        AgentToken::generate().unwrap(),
    );
    assert!(auth_with(&feed, &control, None).await.is_err());
}
#[tokio::test]
async fn wrong_token_fails_both_roles() {
    let (control, feed, other) = (
        AgentToken::generate().unwrap(),
        AgentToken::generate().unwrap(),
        AgentToken::generate().unwrap(),
    );
    assert!(auth_with(&other, &control, Some(&feed)).await.is_err());
}
#[tokio::test]
async fn role_is_control_when_both_match_is_impossible() {
    // Independent tokens never both match one candidate, and the control
    // token never yields Feed (a swapped comparison would).
    for _ in 0..32 {
        let (control, feed) = (
            AgentToken::generate().unwrap(),
            AgentToken::generate().unwrap(),
        );
        assert!(!(control.matches_hex(&feed.to_hex()) && feed.matches_hex(&feed.to_hex())));
        assert!(!matches!(
            auth_with(&control, &control, Some(&feed)).await,
            Ok(AuthRole::Feed)
        ));
        assert!(!matches!(
            auth_with(&feed, &control, Some(&feed)).await,
            Ok(AuthRole::Control)
        ));
    }
}
#[tokio::test]
async fn feed_ack_bytes_exact() {
    let (mut client, mut server) = tokio::io::duplex(256);
    write_feed_ack(&mut server, 1_700_000_000_123)
        .await
        .unwrap();
    drop(server);
    let mut text = String::new();
    client.read_to_string(&mut text).await.unwrap();
    assert_eq!(
        text,
        "{\"type\":\"authenticated\",\"role\":\"feed\",\"agentStartMs\":1700000000123}\n"
    );
}
#[test]
fn second_feed_permit_refused() {
    let admission = Admission::new();
    let first = admission.try_feed().unwrap();
    assert!(admission.try_feed().is_err());
    drop(first);
    assert!(admission.try_feed().is_ok());
}
