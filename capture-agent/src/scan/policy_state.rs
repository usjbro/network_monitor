//! KAN-402: the scan policy the agent is running under, reloadable on
//! `reload_scan_policy`. A reload swaps the whole `Arc`, so a start that
//! already took the old one finishes under it.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use crate::scan_policy::load::load_hashed;
use crate::scan_policy::schema::Policy;
use crate::scan_policy::Rejection;

/// What scanning runs under right now.
#[derive(Debug, Clone)]
pub enum PolicyStatusView {
    /// `sha256` is the hash of the policy file's bytes, recorded in each
    /// audit line so a reload between two jobs can be told apart.
    Available {
        policy: Arc<Policy>,
        sha256: [u8; 32],
    },
    Unavailable(Rejection),
}

pub struct PolicyState {
    path: Result<PathBuf, Rejection>,
    caller_auth: bool,
    current: Mutex<PolicyStatusView>,
}

impl PolicyState {
    /// Loads the policy at `path`. Without caller auth scanning is
    /// unavailable whatever the file says, and the file isn't read.
    pub fn load(path: Result<PathBuf, Rejection>, caller_auth: bool) -> PolicyState {
        let state = PolicyState {
            path,
            caller_auth,
            current: Mutex::new(PolicyStatusView::Unavailable(Rejection::new(
                "policy.file",
                "not loaded",
            ))),
        };
        state.reload();
        state
    }

    /// Rereads the file and returns the new status.
    pub fn reload(&self) -> PolicyStatusView {
        let view = self.read();
        *self.current.lock().unwrap_or_else(|e| e.into_inner()) = view.clone();
        view
    }

    /// Whether the agent itself was started with `RELAY_CALLER_AUTH=1`.
    pub fn caller_auth(&self) -> bool {
        self.caller_auth
    }

    pub fn current(&self) -> PolicyStatusView {
        self.current
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn read(&self) -> PolicyStatusView {
        if !self.caller_auth {
            return PolicyStatusView::Unavailable(Rejection::new(
                "agent.caller_auth",
                "the agent was started without RELAY_CALLER_AUTH=1",
            ));
        }
        let path = match &self.path {
            Ok(path) => path,
            Err(rejection) => return PolicyStatusView::Unavailable(rejection.clone()),
        };
        match load_hashed(path) {
            Ok((policy, sha256)) => PolicyStatusView::Available { policy, sha256 },
            Err(rejection) => PolicyStatusView::Unavailable(rejection),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    const EXAMPLE: &[u8] = include_bytes!("../../../docs/examples/scan-policy.json");

    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("scan-state-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            Self(dir)
        }
        fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
            let path = self.0.join(name);
            let _ = fs::remove_file(&path);
            fs::write(&path, bytes).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            path
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn rule(view: PolicyStatusView) -> String {
        match view {
            PolicyStatusView::Unavailable(r) => r.rule,
            PolicyStatusView::Available { .. } => panic!("expected Unavailable"),
        }
    }

    #[test]
    fn a_valid_policy_with_caller_auth_is_available() {
        let dir = Dir::new("ok");
        let state = PolicyState::load(Ok(dir.write("p.json", EXAMPLE)), true);
        assert!(matches!(
            state.current(),
            PolicyStatusView::Available { .. }
        ));
    }

    #[test]
    fn caller_auth_off_makes_status_unavailable_with_rule_agent_caller_auth() {
        let dir = Dir::new("auth");
        let state = PolicyState::load(Ok(dir.write("p.json", EXAMPLE)), false);
        assert_eq!(rule(state.current()), "agent.caller_auth");
        assert_eq!(rule(state.reload()), "agent.caller_auth");
    }

    #[test]
    fn missing_policy_is_unavailable_with_policy_file_rule() {
        let dir = Dir::new("missing");
        let state = PolicyState::load(Ok(dir.0.join("nope.json")), true);
        assert_eq!(rule(state.current()), "policy.file");
    }

    #[test]
    fn an_unresolvable_path_is_unavailable_with_its_rejection() {
        let state = PolicyState::load(
            Err(crate::scan_policy::Rejection::new(
                "policy.file",
                "HOME is not set",
            )),
            true,
        );
        assert_eq!(rule(state.current()), "policy.file");
        assert_eq!(rule(state.reload()), "policy.file");
    }

    #[test]
    fn reload_picks_up_a_fixed_file() {
        let dir = Dir::new("reload");
        let path = dir.write("p.json", b"{ not json");
        let state = PolicyState::load(Ok(path.clone()), true);
        assert_eq!(rule(state.current()), "policy.schema");
        dir.write("p.json", EXAMPLE);
        let PolicyStatusView::Available { sha256: first, .. } = state.reload() else {
            panic!("expected Available after the fix");
        };
        assert!(matches!(
            state.current(),
            PolicyStatusView::Available { .. }
        ));
        let mut edited = EXAMPLE.to_vec();
        edited.extend_from_slice(b"\n");
        dir.write("p.json", &edited);
        let PolicyStatusView::Available { sha256: second, .. } = state.reload() else {
            panic!("expected Available");
        };
        assert_ne!(first, second, "the hash follows the file's bytes");
    }
}
