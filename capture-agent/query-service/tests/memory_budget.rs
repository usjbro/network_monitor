//! KAN-447 stage 5: `netmon-query` exits with code 3 when its resident
//! memory is over its budget, and keeps running at its tier's budget.

mod common;

use common::TempDir;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn start(dir: &TempDir, budget: Option<&str>) -> Child {
    let query = dir.path().join("query");
    std::fs::create_dir(&query).unwrap();
    std::fs::set_permissions(&query, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_netmon-query"));
    command
        .env("NETMON_QUERY_ROOT", dir.path())
        .env_remove("NETMON_QUERY_MEMORY_BUDGET_BYTES")
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if let Some(budget) = budget {
        command.env("NETMON_QUERY_MEMORY_BUDGET_BYTES", budget);
    }
    command.spawn().unwrap()
}

fn wait_exit(child: &mut Child, within: Duration) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().unwrap() {
            return Some(status);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    None
}

#[test]
fn over_budget_exits_with_code_3() {
    let dir = TempDir::short("mem");
    let mut child = start(&dir, Some("1048576"));
    let status = wait_exit(&mut child, Duration::from_secs(15));
    let _ = child.kill();
    let status = status.expect("netmon-query kept running over its budget");
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert_eq!(
        status.code(),
        Some(3),
        "{status:?} signal {:?}: {stderr}",
        status.signal()
    );
    assert!(
        stderr.contains("is over the") && stderr.contains("budget"),
        "{stderr}"
    );
}

#[test]
fn normal_budget_keeps_running() {
    let dir = TempDir::short("mem");
    let mut child = start(&dir, None);
    let status = wait_exit(&mut child, Duration::from_secs(7));
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(status, None, "netmon-query exited at its tier budget");
}
