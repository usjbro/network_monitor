//! KAN-447 stages 4 and 5: the config.json the Linux and macOS installers
//! write is one netmon-query accepts, for every tier, with and without a cap.

mod common;

use common::TempDir;
use netmon_query::config::{Config, Tier, DEFAULT_CAP_BYTES};
use std::process::Command;

const INSTALLERS: [&str; 2] = [
    concat!(env!("CARGO_MANIFEST_DIR"), "/packaging/linux/install.sh"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/packaging/macos/install.sh"),
];

fn installer_config(installer: &str, args: &[&str]) -> String {
    let out = Command::new("bash")
        .arg(installer)
        .args(["--print-config", "--relay-uid", "1001"])
        .args(args)
        .output()
        .expect("bash runs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn installer_config_is_accepted_by_netmon_query() {
    let dir = TempDir::new("installer-config");
    for installer in INSTALLERS {
        for (tier, expected) in [
            ("home", Tier::Home),
            ("office", Tier::Office),
            ("datacenter", Tier::Datacenter),
        ] {
            for cap in [None, Some("4294967296")] {
                let mut args = vec!["--tier", tier];
                if let Some(cap) = cap {
                    args.extend(["--cap-bytes", cap]);
                }
                let path = dir.path().join("config.json");
                std::fs::write(&path, installer_config(installer, &args)).unwrap();
                let config = Config::load(&path)
                    .unwrap_or_else(|e| panic!("{installer} {tier} {cap:?}: {e}"));
                assert_eq!(config.tier, expected);
                assert_eq!(
                    config.cap_bytes,
                    cap.map_or(DEFAULT_CAP_BYTES, |c| c.parse().unwrap())
                );
                assert_eq!(config.relay_uid, Some(1001));
            }
        }
    }
}
