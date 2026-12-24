//! `QUERY_ROOT/query/config.json`: the operator's tier, storage cap and
//! the relay's UID.

use serde::Deserialize;
use std::fmt;
use std::path::{Path, PathBuf};

/// The default summary cap (baseline): 2 GiB.
pub const DEFAULT_CAP_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Below this the cap can't hold even an hour at the home tier.
pub const MIN_CAP_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    #[default]
    Home,
    Office,
    Datacenter,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct Config {
    pub tier: Tier,
    pub cap_bytes: u64,
    /// The relay's UID, the only peer the query socket accepts. Written by
    /// the installer (stage 4); without it no socket is served.
    pub relay_uid: Option<u32>,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            tier: Tier::Home,
            cap_bytes: DEFAULT_CAP_BYTES,
            relay_uid: None,
        }
    }
}

#[derive(Debug)]
pub struct ConfigError {
    path: PathBuf,
    problem: String,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path.display(), self.problem)
    }
}

impl std::error::Error for ConfigError {}

impl Config {
    /// A missing file means the defaults; anything else wrong is refused.
    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        let error = |problem: String| ConfigError {
            path: path.to_path_buf(),
            problem,
        };
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Config::default()),
            Err(e) => return Err(error(format!("can't read: {:?}", e.kind()))),
        };
        let config: Config = serde_json::from_str(&text).map_err(|e| error(e.to_string()))?;
        if config.cap_bytes < MIN_CAP_BYTES {
            return Err(error(format!(
                "capBytes {} is below the minimum {MIN_CAP_BYTES}",
                config.cap_bytes
            )));
        }
        Ok(config)
    }
}
