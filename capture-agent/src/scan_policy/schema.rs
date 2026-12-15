//! The scan policy file's schema and its validation.
//!
//! [`parse_policy`] turns the JSON into a validated [`Policy`] or names the
//! first rule it breaks. Every struct refuses unknown fields, so a typo
//! (`"allow_pubic": true`) is an error rather than a silently ignored
//! setting. Reference: `docs/active-scanning-policy.md`.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::Deserialize;

use super::addr::{
    digits, never_target_set, normalize, parse_target, private_set, Ranges, TargetSet, TargetSpec,
    NEVER_TARGETS, PRIVATE_RANGES,
};
use super::{ceilings, Rejection};

const BUILTIN_PORT_SETS: [&str; 3] = ["top100", "common_udp", "all"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    version: u32,
    scopes: Vec<ScopeFile>,
    #[serde(default)]
    allow_public: bool,
    #[serde(default = "default_max_addresses")]
    max_addresses_per_job: u64,
    #[serde(default)]
    ports: BTreeMap<String, PortSetFile>,
    #[serde(default)]
    allow_all_ports: bool,
    #[serde(default)]
    rates: RatesFile,
    #[serde(default)]
    profiles: BTreeMap<String, ProfileFile>,
    #[serde(default)]
    fragile_hosts: Vec<String>,
    #[serde(default)]
    windows: Option<WindowsFile>,
    #[serde(default)]
    schedules: Vec<ScheduleFile>,
    #[serde(default)]
    require_ticket: bool,
    #[serde(default)]
    announce: Option<AnnounceFile>,
    #[serde(default = "default_retention")]
    retention_days: u32,
}

fn default_max_addresses() -> u64 {
    1024
}
fn default_retention() -> u32 {
    3
}
fn default_profile() -> String {
    "normal".into()
}
fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeFile {
    name: String,
    include: Vec<String>,
    #[serde(default)]
    exclude: Vec<String>,
    #[serde(default)]
    interface: Option<String>,
    #[serde(default = "default_profile")]
    profile: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PortSetFile {
    #[serde(default)]
    tcp: Vec<String>,
    #[serde(default)]
    udp: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
struct RatesFile {
    global_pps: u32,
    per_host_pps: u32,
    max_concurrent: u32,
}

impl Default for RatesFile {
    fn default() -> Self {
        Self {
            global_pps: 100,
            per_host_pps: 5,
            max_concurrent: 64,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileFile {
    #[serde(default)]
    per_host_pps: Option<u32>,
    #[serde(default)]
    tcp_only: bool,
    #[serde(default = "default_true")]
    greetings: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WindowsFile {
    timezone: String,
    allowed: Vec<WindowFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WindowFile {
    days: Vec<String>,
    start: String,
    end: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScheduleFile {
    name: String,
    scope: String,
    port_set: String,
    #[serde(default = "default_profile")]
    profile: String,
    interval_minutes: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AnnounceFile {
    scanner_id: String,
    #[serde(default)]
    source_addresses: Vec<String>,
}

/// A named scope: what may be scanned, from where, and how gently.
#[derive(Debug, Clone)]
pub struct Scope {
    pub name: String,
    /// Raw include and exclude; read [`Scope::effective`] for what may be
    /// scanned.
    pub(crate) include: TargetSet,
    pub(crate) exclude: TargetSet,
    pub interface: Option<String>,
    pub profile: String,
    include_specs: Vec<TargetSpec>,
    exclude_specs: Vec<TargetSpec>,
}

impl Scope {
    /// What this scope lets a job scan: include − exclude − never-targets.
    pub fn effective(&self) -> TargetSet {
        self.include
            .subtract(&self.exclude)
            .subtract(&never_target_set())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rates {
    pub global_pps: u32,
    pub per_host_pps: u32,
    pub max_concurrent: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub name: String,
    pub per_host_pps: u32,
    pub tcp_only: bool,
    pub greetings: bool,
}

/// Inclusive port ranges per transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortSet {
    pub tcp: Vec<(u16, u16)>,
    pub udp: Vec<(u16, u16)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeZone {
    /// The agent's system time zone.
    Local,
    /// A fixed offset from UTC, in minutes.
    FixedMinutes(i32),
}

/// Allowed days (bit 0 = Monday … bit 6 = Sunday) and minutes past
/// midnight. `end < start` crosses midnight.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Window {
    pub days: u8,
    pub start_minute: u16,
    pub end_minute: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Windows {
    pub timezone: TimeZone,
    pub allowed: Vec<Window>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schedule {
    pub name: String,
    pub scope: String,
    pub port_set: String,
    pub profile: String,
    pub interval_minutes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Announce {
    pub scanner_id: String,
    pub source_addresses: Vec<IpAddr>,
}

/// A validated scan policy.
#[derive(Debug, Clone)]
pub struct Policy {
    scopes: Vec<Scope>,
    allow_public: bool,
    max_addresses_per_job: u64,
    ports: BTreeMap<String, PortSet>,
    allow_all_ports: bool,
    rates: Rates,
    profiles: BTreeMap<String, Profile>,
    fragile: TargetSet,
    windows: Option<Windows>,
    schedules: Vec<Schedule>,
    require_ticket: bool,
    announce: Option<Announce>,
    retention_days: u32,
}

impl Policy {
    pub fn scope(&self, name: &str) -> Option<&Scope> {
        self.scopes.iter().find(|s| s.name == name)
    }
    pub fn scopes(&self) -> &[Scope] {
        &self.scopes
    }
    pub fn allow_public(&self) -> bool {
        self.allow_public
    }
    pub fn max_addresses_per_job(&self) -> u64 {
        self.max_addresses_per_job
    }
    /// `top100` and `common_udp` always; `all` only with `allow_all_ports`;
    /// otherwise a set the policy defines.
    pub fn port_set_allowed(&self, name: &str) -> bool {
        match name {
            "top100" | "common_udp" => true,
            "all" => self.allow_all_ports,
            other => self.ports.contains_key(other),
        }
    }
    /// Every name [`Policy::port_set_allowed`] accepts: the built-in sets,
    /// then the policy's own.
    pub fn port_set_names(&self) -> Vec<String> {
        let mut names = vec!["top100".to_string(), "common_udp".to_string()];
        if self.allow_all_ports {
            names.push("all".to_string());
        }
        names.extend(self.ports.keys().cloned());
        names
    }
    pub fn profile_names(&self) -> Vec<String> {
        self.profiles.keys().cloned().collect()
    }
    pub fn port_set(&self, name: &str) -> Option<&PortSet> {
        self.ports.get(name)
    }
    pub fn profile(&self, name: &str) -> Option<&Profile> {
        self.profiles.get(name)
    }
    /// The profile that probes `ip` in a job run under `profile`:
    /// `fragile` for an address in `fragile_hosts`, whatever the job says.
    /// An unknown name falls back to `normal`.
    pub fn profile_for(&self, profile: &str, ip: IpAddr) -> &Profile {
        let name = if self.fragile.contains(ip) {
            "fragile"
        } else if self.profiles.contains_key(profile) {
            profile
        } else {
            "normal"
        };
        &self.profiles[name]
    }
    pub fn rates(&self) -> Rates {
        self.rates
    }
    pub fn windows(&self) -> Option<&Windows> {
        self.windows.as_ref()
    }
    pub fn schedules(&self) -> &[Schedule] {
        &self.schedules
    }
    pub fn require_ticket(&self) -> bool {
        self.require_ticket
    }
    pub fn announce(&self) -> Option<&Announce> {
        self.announce.as_ref()
    }
    pub fn retention_days(&self) -> u32 {
        self.retention_days
    }

    /// The per-address oracle: is `ip` scannable under `scope`? Written
    /// directly against the policy's entries, apart from the interval code,
    /// so tests and the fuzz target can check one against the other.
    pub fn permits(&self, scope: &str, ip: IpAddr) -> bool {
        let Some(scope) = self.scope(scope) else {
            return false;
        };
        let ip = normalize(ip);
        scope.include_specs.iter().any(|s| spec_contains(s, ip))
            && !scope.exclude_specs.iter().any(|s| spec_contains(s, ip))
            && !NEVER_TARGETS.iter().any(|s| spec_contains(&builtin(s), ip))
            && (self.allow_public
                || PRIVATE_RANGES
                    .iter()
                    .any(|s| spec_contains(&builtin(s), ip)))
    }
}

fn builtin(s: &str) -> TargetSpec {
    parse_target(s, "builtin").expect("built-in range parses")
}

/// Direct membership, without interval arithmetic.
fn spec_contains(spec: &TargetSpec, ip: IpAddr) -> bool {
    match (spec, ip) {
        (&TargetSpec::Addr(a), _) => a == ip,
        (&TargetSpec::Range(a, b), _) => a.is_ipv4() == ip.is_ipv4() && a <= ip && ip <= b,
        (&TargetSpec::Cidr(IpAddr::V4(net), len), IpAddr::V4(x)) => {
            len == 0 || (u32::from(net) ^ u32::from(x)) >> (32 - u32::from(len)) == 0
        }
        (&TargetSpec::Cidr(IpAddr::V6(net), len), IpAddr::V6(x)) => {
            len == 0 || (u128::from(net) ^ u128::from(x)) >> (128 - u32::from(len)) == 0
        }
        _ => false,
    }
}

/// Parses and validates a policy file's bytes. The first broken rule wins.
pub fn parse_policy(json: &[u8]) -> Result<Policy, Rejection> {
    let file: PolicyFile =
        serde_json::from_slice(json).map_err(|e| Rejection::new("policy.schema", e.to_string()))?;
    validate(file)
}

fn refuse<T>(rule: &str, detail: impl Into<String>) -> Result<T, Rejection> {
    Err(Rejection::new(rule, detail))
}

fn validate(file: PolicyFile) -> Result<Policy, Rejection> {
    if file.version != 1 {
        return refuse(
            "policy.version",
            format!("version {} is not supported; use 1", file.version),
        );
    }
    if file.scopes.is_empty() {
        return refuse("scopes", "at least one scope is required");
    }
    if file.scopes.len() > ceilings::MAX_SCOPES {
        return refuse(
            "scopes",
            format!("more than {} scopes", ceilings::MAX_SCOPES),
        );
    }

    let never = never_target_set();
    let private = private_set();
    let mut scopes = Vec::with_capacity(file.scopes.len());
    for sf in &file.scopes {
        if sf.name.is_empty() {
            return refuse("scopes", "a scope has an empty name");
        }
        if scopes.iter().any(|s: &Scope| s.name == sf.name) {
            return refuse("scopes", format!("scope {:?} is defined twice", sf.name));
        }
        if sf.include.len() + sf.exclude.len() > ceilings::MAX_ENTRIES_PER_SCOPE {
            return refuse(
                "scopes.entries",
                format!(
                    "scope {:?} has more than {} include and exclude entries",
                    sf.name,
                    ceilings::MAX_ENTRIES_PER_SCOPE
                ),
            );
        }
        if sf.include.is_empty() {
            return refuse(
                "scopes.include",
                format!("scope {:?} includes nothing", sf.name),
            );
        }
        let include_specs = address_specs(&sf.include, "scopes.include")?;
        let exclude_specs = address_specs(&sf.exclude, "scopes.exclude")?;
        let mut include = TargetSet::default();
        for (raw, spec) in sf.include.iter().zip(&include_specs) {
            let entry = TargetSet::from_spec(spec);
            if entry.subtract(&never).is_empty() {
                return refuse(
                    "scopes.include",
                    format!(
                        "{raw:?} in scope {:?} lies entirely in a range that is never scanned",
                        sf.name
                    ),
                );
            }
            if !file.allow_public && !entry.subtract(&never).subtract(&private).is_empty() {
                return refuse(
                    "allow_public",
                    format!(
                        "{raw:?} in scope {:?} contains public addresses; set allow_public",
                        sf.name
                    ),
                );
            }
            include = include.union(&entry);
        }
        let exclude = exclude_specs.iter().fold(TargetSet::default(), |acc, s| {
            acc.union(&TargetSet::from_spec(s))
        });
        scopes.push(Scope {
            name: sf.name.clone(),
            include,
            exclude,
            interface: sf.interface.clone(),
            profile: sf.profile.clone(),
            include_specs,
            exclude_specs,
        });
    }

    if file.max_addresses_per_job == 0
        || file.max_addresses_per_job > ceilings::MAX_ADDRESSES_PER_JOB
    {
        return refuse(
            "max_addresses_per_job",
            format!(
                "{} is outside 1..={}",
                file.max_addresses_per_job,
                ceilings::MAX_ADDRESSES_PER_JOB
            ),
        );
    }
    let r = &file.rates;
    for (field, value, ceiling) in [
        ("global_pps", r.global_pps, ceilings::GLOBAL_PPS),
        ("per_host_pps", r.per_host_pps, ceilings::PER_HOST_PPS),
        ("max_concurrent", r.max_concurrent, ceilings::MAX_CONCURRENT),
    ] {
        if value == 0 || value > ceiling {
            return refuse("rates", format!("{field} {value} is outside 1..={ceiling}"));
        }
    }
    if r.per_host_pps > r.global_pps {
        return refuse(
            "rates",
            format!(
                "per_host_pps {} is above global_pps {}",
                r.per_host_pps, r.global_pps
            ),
        );
    }
    let rates = Rates {
        global_pps: r.global_pps,
        per_host_pps: r.per_host_pps,
        max_concurrent: r.max_concurrent,
    };
    if file.retention_days == 0 || file.retention_days > ceilings::RETENTION_DAYS {
        return refuse(
            "retention_days",
            format!(
                "{} is outside 1..={}; a longer retention needs an approved plan",
                file.retention_days,
                ceilings::RETENTION_DAYS
            ),
        );
    }

    let mut ports = BTreeMap::new();
    for (name, set) in &file.ports {
        if BUILTIN_PORT_SETS.contains(&name.as_str()) {
            return refuse("ports", format!("{name:?} is a built-in port set name"));
        }
        let tcp = port_ranges(name, &set.tcp)?;
        let udp = port_ranges(name, &set.udp)?;
        if tcp.is_empty() && udp.is_empty() {
            return refuse("ports", format!("port set {name:?} is empty"));
        }
        for (transport, ranges) in [("tcp", &tcp), ("udp", &udp)] {
            let count = Ranges::from_pairs(
                ranges
                    .iter()
                    .map(|&(a, b)| (u32::from(a), u32::from(b)))
                    .collect(),
            )
            .len();
            if count > ceilings::MAX_PORTS_WITHOUT_ALLOW_ALL && !file.allow_all_ports {
                return refuse(
                    "allow_all_ports",
                    format!(
                        "port set {name:?} has {count} {transport} ports; more than {} needs allow_all_ports",
                        ceilings::MAX_PORTS_WITHOUT_ALLOW_ALL
                    ),
                );
            }
        }
        ports.insert(name.clone(), PortSet { tcp, udp });
    }

    let mut profiles = BTreeMap::new();
    profiles.insert(
        "normal".to_string(),
        Profile {
            name: "normal".into(),
            per_host_pps: rates.per_host_pps,
            tcp_only: false,
            greetings: true,
        },
    );
    profiles.insert(
        "fragile".to_string(),
        Profile {
            name: "fragile".into(),
            per_host_pps: 1,
            tcp_only: true,
            greetings: false,
        },
    );
    for (name, pf) in &file.profiles {
        if profiles.contains_key(name) {
            return refuse("profiles", format!("{name:?} is a built-in profile"));
        }
        let pps = pf.per_host_pps.unwrap_or(rates.per_host_pps);
        if pps == 0 || pps > rates.per_host_pps {
            return refuse(
                "profiles",
                format!(
                    "profile {name:?} per_host_pps {pps} is outside 1..={}",
                    ceilings::PER_HOST_PPS
                ),
            );
        }
        profiles.insert(
            name.clone(),
            Profile {
                name: name.clone(),
                per_host_pps: pps,
                tcp_only: pf.tcp_only,
                greetings: pf.greetings,
            },
        );
    }
    for scope in &scopes {
        if !profiles.contains_key(&scope.profile) {
            return refuse(
                "scopes",
                format!(
                    "scope {:?} names unknown profile {:?}",
                    scope.name, scope.profile
                ),
            );
        }
    }

    let fragile = address_specs(&file.fragile_hosts, "fragile_hosts")?
        .iter()
        .fold(TargetSet::default(), |acc, s| {
            acc.union(&TargetSet::from_spec(s))
        });

    let windows = file.windows.as_ref().map(parse_windows).transpose()?;

    let mut schedules: Vec<Schedule> = Vec::new();
    if !file.schedules.is_empty() && windows.is_none() {
        return refuse("schedules", "schedules need windows");
    }
    let port_exists = |n: &str| BUILTIN_PORT_SETS.contains(&n) || ports.contains_key(n);
    for sf in &file.schedules {
        if sf.name.is_empty() || schedules.iter().any(|s| s.name == sf.name) {
            return refuse(
                "schedules",
                format!("schedule name {:?} is empty or repeated", sf.name),
            );
        }
        if !scopes.iter().any(|s| s.name == sf.scope) {
            return refuse(
                "schedules",
                format!("schedule {:?} names unknown scope {:?}", sf.name, sf.scope),
            );
        }
        if !port_exists(&sf.port_set) {
            return refuse(
                "schedules",
                format!(
                    "schedule {:?} names unknown port set {:?}",
                    sf.name, sf.port_set
                ),
            );
        }
        if sf.port_set == "all" && !file.allow_all_ports {
            return refuse(
                "ports",
                format!(
                    "schedule {:?} uses \"all\" without allow_all_ports",
                    sf.name
                ),
            );
        }
        if !profiles.contains_key(&sf.profile) {
            return refuse(
                "schedules",
                format!(
                    "schedule {:?} names unknown profile {:?}",
                    sf.name, sf.profile
                ),
            );
        }
        if sf.interval_minutes < ceilings::MIN_SCHEDULE_INTERVAL_MINUTES {
            return refuse(
                "schedules",
                format!(
                    "schedule {:?} runs every {} minutes; the minimum is {}",
                    sf.name,
                    sf.interval_minutes,
                    ceilings::MIN_SCHEDULE_INTERVAL_MINUTES
                ),
            );
        }
        schedules.push(Schedule {
            name: sf.name.clone(),
            scope: sf.scope.clone(),
            port_set: sf.port_set.clone(),
            profile: sf.profile.clone(),
            interval_minutes: sf.interval_minutes,
        });
    }

    let announce = file.announce.as_ref().map(parse_announce).transpose()?;

    Ok(Policy {
        scopes,
        allow_public: file.allow_public,
        max_addresses_per_job: file.max_addresses_per_job,
        ports,
        allow_all_ports: file.allow_all_ports,
        rates,
        profiles,
        fragile,
        windows,
        schedules,
        require_ticket: file.require_ticket,
        announce,
        retention_days: file.retention_days,
    })
}

/// Addresses, prefixes and ranges only; a hostname is refused.
fn address_specs(entries: &[String], rule: &str) -> Result<Vec<TargetSpec>, Rejection> {
    entries
        .iter()
        .map(|raw| match parse_target(raw, rule)? {
            TargetSpec::Host(_) => refuse(rule, format!("{raw:?}: hostnames are not allowed here")),
            spec => Ok(spec),
        })
        .collect()
}

fn port_ranges(set: &str, entries: &[String]) -> Result<Vec<(u16, u16)>, Rejection> {
    entries
        .iter()
        .map(|raw| {
            let bad = || {
                Rejection::new(
                    "ports",
                    format!("port set {set:?}: {raw:?} is not a port or a range a-b"),
                )
            };
            let (a, b) = raw.split_once('-').unwrap_or((raw, raw));
            let a: u16 = digits(a).ok_or_else(bad)?;
            let b: u16 = digits(b).ok_or_else(bad)?;
            if a == 0 || a > b {
                return Err(bad());
            }
            Ok((a, b))
        })
        .collect()
}

fn parse_windows(wf: &WindowsFile) -> Result<Windows, Rejection> {
    let timezone = parse_timezone(&wf.timezone)?;
    if wf.allowed.is_empty() {
        return refuse("windows", "windows.allowed is empty");
    }
    let mut allowed = Vec::with_capacity(wf.allowed.len());
    for w in &wf.allowed {
        let mut days = 0u8;
        for day in &w.days {
            const NAMES: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
            let Some(i) = NAMES.iter().position(|n| n == day) else {
                return refuse("windows", format!("{day:?} is not a day (mon … sun)"));
            };
            days |= 1 << i;
        }
        if days == 0 {
            return refuse("windows", "a window names no days");
        }
        let start_minute = parse_hhmm(&w.start)?;
        let end_minute = parse_hhmm(&w.end)?;
        if start_minute == end_minute {
            return refuse("windows", format!("window {}–{} is empty", w.start, w.end));
        }
        allowed.push(Window {
            days,
            start_minute,
            end_minute,
        });
    }
    Ok(Windows { timezone, allowed })
}

fn parse_hhmm(s: &str) -> Result<u16, Rejection> {
    let bad = || Rejection::new("windows", format!("{s:?} is not a time HH:MM"));
    let (h, m) = s.split_once(':').ok_or_else(bad)?;
    if h.len() != 2 || m.len() != 2 {
        return Err(bad());
    }
    let h: u16 = digits(h).ok_or_else(bad)?;
    let m: u16 = digits(m).ok_or_else(bad)?;
    if h > 23 || m > 59 {
        return Err(bad());
    }
    Ok(h * 60 + m)
}

fn parse_timezone(s: &str) -> Result<TimeZone, Rejection> {
    let bad = || {
        Rejection::new(
            "windows",
            format!("time zone {s:?}: use \"local\" or a fixed offset like \"UTC-05:00\""),
        )
    };
    if s == "local" {
        return Ok(TimeZone::Local);
    }
    let rest = s.strip_prefix("UTC").ok_or_else(bad)?;
    let (sign, hhmm) = match rest.split_at_checked(1) {
        Some(("+", r)) => (1, r),
        Some(("-", r)) => (-1, r),
        _ => return Err(bad()),
    };
    let minutes = parse_hhmm(hhmm).map_err(|_| bad())?;
    if minutes > 14 * 60 {
        return Err(bad());
    }
    Ok(TimeZone::FixedMinutes(sign * i32::from(minutes)))
}

fn parse_announce(af: &AnnounceFile) -> Result<Announce, Rejection> {
    let id = &af.scanner_id;
    let id_ok = !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'));
    if !id_ok {
        return refuse(
            "announce",
            format!("scanner_id {id:?}: 1–64 letters, digits, '.', '_' or '-'"),
        );
    }
    let source_addresses = af
        .source_addresses
        .iter()
        .map(|a| {
            a.parse::<IpAddr>()
                .map(normalize)
                .map_err(|_| Rejection::new("announce", format!("{a:?} is not an IP address")))
        })
        .collect::<Result<_, _>>()?;
    Ok(Announce {
        scanner_id: id.clone(),
        source_addresses,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use std::net::IpAddr;

    const EXAMPLE: &[u8] = include_bytes!("../../../docs/examples/scan-policy.json");

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn minimal() -> Value {
        json!({"version": 1, "scopes": [{"name": "lan", "include": ["192.168.1.0/24"]}]})
    }

    /// The minimal policy with `patch`'s top-level keys replaced.
    fn with(patch: Value) -> Vec<u8> {
        let mut base = minimal();
        for (k, v) in patch.as_object().unwrap() {
            base[k] = v.clone();
        }
        serde_json::to_vec(&base).unwrap()
    }

    fn rule_of(json: &[u8]) -> String {
        parse_policy(json).map(|_| ()).unwrap_err().rule
    }

    fn windows() -> Value {
        json!({"timezone": "local", "allowed": [{"days": ["mon"], "start": "01:00", "end": "02:00"}]})
    }

    #[test]
    fn the_documented_example_parses() {
        let policy = parse_policy(EXAMPLE).expect("example is valid");
        let scope = policy.scope("home-lan").unwrap();
        assert!(scope.exclude.contains(ip("192.168.1.1")));
        assert!(scope.include.contains(ip("192.168.1.1")));
    }

    #[test]
    fn defaults_apply_when_omitted() {
        let policy = parse_policy(&with(json!({}))).unwrap();
        assert_eq!(policy.max_addresses_per_job(), 1024);
        assert_eq!(
            policy.rates(),
            Rates {
                global_pps: 100,
                per_host_pps: 5,
                max_concurrent: 64
            }
        );
        assert_eq!(policy.retention_days(), 3);
        assert!(!policy.allow_public());
        assert!(!policy.require_ticket());
        assert!(policy.port_set_allowed("top100"));
        assert!(!policy.port_set_allowed("all"));
        assert_eq!(policy.scope("lan").unwrap().profile, "normal");
    }

    #[test]
    fn unknown_fields_are_rejected() {
        assert_eq!(
            rule_of(&with(json!({"allow_pubic": true}))),
            "policy.schema"
        );
        let scope = json!([{"name": "lan", "include": ["10.0.0.0/24"], "rate": {}}]);
        assert_eq!(rule_of(&with(json!({"scopes": scope}))), "policy.schema");
    }

    #[test]
    fn ceilings_reject_not_clamp() {
        assert_eq!(
            rule_of(&with(json!({"max_addresses_per_job": 65_537}))),
            "max_addresses_per_job"
        );
        for rates in [
            json!({"global_pps": 1_001}),
            json!({"per_host_pps": 51}),
            json!({"max_concurrent": 257}),
        ] {
            assert_eq!(rule_of(&with(json!({ "rates": rates }))), "rates");
        }
        assert_eq!(
            rule_of(&with(json!({"retention_days": 4}))),
            "retention_days"
        );
        let schedule =
            json!([{"name": "s", "scope": "lan", "port_set": "top100", "interval_minutes": 14}]);
        assert_eq!(
            rule_of(&with(json!({"schedules": schedule, "windows": windows()}))),
            "schedules"
        );
        let entries: Vec<String> = (0..257)
            .map(|i| format!("10.0.{}.{}", i / 256, i % 256))
            .collect();
        let scope = json!([{"name": "big", "include": entries}]);
        assert_eq!(rule_of(&with(json!({"scopes": scope}))), "scopes.entries");
        let many: Vec<Value> = (0..65)
            .map(|i| json!({"name": format!("s{i}"), "include": [format!("10.0.{i}.0/24")]}))
            .collect();
        assert_eq!(rule_of(&with(json!({"scopes": many}))), "scopes");
    }

    #[test]
    fn public_includes_need_allow_public() {
        let public = json!([{"name": "dns", "include": ["8.8.8.0/24"]}]);
        assert_eq!(rule_of(&with(json!({"scopes": public}))), "allow_public");
        assert!(parse_policy(&with(json!({"scopes": public, "allow_public": true}))).is_ok());
        let spans = json!([{"name": "wide", "include": ["10.0.0.0/7"]}]);
        assert_eq!(rule_of(&with(json!({"scopes": spans}))), "allow_public");
    }

    #[test]
    fn never_targets_in_an_include_are_refused() {
        for never in ["127.0.0.0/8", "224.0.0.0/4"] {
            let scope = json!([{"name": "x", "include": [never]}]);
            let err = parse_policy(&with(json!({ "scopes": scope })))
                .map(|_| ())
                .unwrap_err();
            assert_eq!(err.rule, "scopes.include", "{never}");
            assert!(err.detail.contains("never scanned"), "{}", err.detail);
        }
        let everything = json!([{"name": "all", "include": ["0.0.0.0/0"]}]);
        assert!(parse_policy(&with(json!({"scopes": everything, "allow_public": true}))).is_ok());
    }

    #[test]
    fn references_must_resolve() {
        let w = windows();
        let sched = |scope: &str, ports: &str, profile: &str| json!([{"name": "s", "scope": scope, "port_set": ports, "profile": profile, "interval_minutes": 60}]);
        for bad in [
            sched("nope", "top100", "normal"),
            sched("lan", "nope", "normal"),
            sched("lan", "top100", "nope"),
        ] {
            assert_eq!(
                rule_of(&with(json!({"schedules": bad, "windows": w}))),
                "schedules"
            );
        }
        let scope = json!([{"name": "lan", "include": ["10.0.0.0/24"], "profile": "nope"}]);
        assert_eq!(rule_of(&with(json!({ "scopes": scope }))), "scopes");
        for reserved in ["normal", "fragile"] {
            let profiles = json!({ reserved: {"per_host_pps": 1} });
            assert_eq!(rule_of(&with(json!({ "profiles": profiles }))), "profiles");
        }
        assert_eq!(
            rule_of(&with(
                json!({"schedules": sched("lan", "all", "normal"), "windows": w})
            )),
            "ports"
        );
    }

    #[test]
    fn schedules_need_windows() {
        let schedule =
            json!([{"name": "s", "scope": "lan", "port_set": "top100", "interval_minutes": 60}]);
        let err = parse_policy(&with(json!({ "schedules": schedule })))
            .map(|_| ())
            .unwrap_err();
        assert_eq!(err.rule, "schedules");
        assert_eq!(err.detail, "schedules need windows");
    }

    #[test]
    fn windows_are_well_formed() {
        let win = |tz: &str, day: &str, start: &str, end: &str| json!({"timezone": tz, "allowed": [{"days": [day], "start": start, "end": end}]});
        let named = parse_policy(&with(
            json!({"windows": win("America/New_York", "mon", "01:00", "02:00")}),
        ))
        .map(|_| ())
        .unwrap_err();
        assert_eq!(named.rule, "windows");
        assert!(
            named
                .detail
                .contains("use \"local\" or a fixed offset like \"UTC-05:00\""),
            "{}",
            named.detail
        );
        for bad in [
            win("local", "mon", "03:00", "03:00"),
            win("local", "mon", "25:00", "02:00"),
            win("local", "funday", "01:00", "02:00"),
        ] {
            assert_eq!(rule_of(&with(json!({ "windows": bad }))), "windows");
        }
        assert!(parse_policy(&with(
            json!({"windows": win("UTC+05:30", "sun", "01:00", "02:00")})
        ))
        .is_ok());
        assert!(parse_policy(&with(
            json!({"windows": win("local", "fri", "22:00", "04:00")})
        ))
        .is_ok());
    }

    #[test]
    fn duplicate_names_are_rejected() {
        let scopes = json!([
            {"name": "lan", "include": ["10.0.0.0/24"]},
            {"name": "lan", "include": ["10.0.1.0/24"]}
        ]);
        assert_eq!(rule_of(&with(json!({ "scopes": scopes }))), "scopes");
        let one =
            json!({"name": "s", "scope": "lan", "port_set": "top100", "interval_minutes": 60});
        let schedules = json!([one.clone(), one]);
        assert_eq!(
            rule_of(&with(json!({"schedules": schedules, "windows": windows()}))),
            "schedules"
        );
    }

    #[test]
    fn fragile_hosts_pick_the_fragile_profile() {
        let policy = parse_policy(EXAMPLE).unwrap();
        assert_eq!(
            policy.profile_for("normal", ip("192.168.1.50")).name,
            "fragile"
        );
        assert_eq!(
            policy.profile_for("normal", ip("192.168.1.51")).name,
            "normal"
        );
        let fragile = policy.profile("fragile").unwrap();
        assert_eq!(
            (fragile.per_host_pps, fragile.tcp_only, fragile.greetings),
            (1, true, false)
        );
    }

    // Security review on 964dbf8: a custom set must not stand in for "all".
    #[test]
    fn a_wide_custom_port_set_needs_allow_all_ports() {
        let wide = json!({"wide": {"tcp": ["1-65535"]}});
        assert_eq!(rule_of(&with(json!({ "ports": wide }))), "allow_all_ports");
        let just_over = json!({"wide": {"udp": ["1-1025"]}});
        assert_eq!(
            rule_of(&with(json!({ "ports": just_over }))),
            "allow_all_ports"
        );
        let at_limit = json!({"ok": {"tcp": ["1-1000", "2000-2023"]}});
        assert!(parse_policy(&with(json!({ "ports": at_limit }))).is_ok());
        assert!(parse_policy(&with(json!({"ports": wide, "allow_all_ports": true}))).is_ok());
    }

    // Security review on 964dbf8: the scope's effective set is the only one
    // a consumer can read.
    #[test]
    fn a_scopes_effective_set_has_excludes_and_never_targets_removed() {
        let scope = json!([{"name": "all", "include": ["0.0.0.0/0"], "exclude": ["10.0.0.0/8"]}]);
        let policy = parse_policy(&with(json!({"scopes": scope, "allow_public": true}))).unwrap();
        let effective = policy.scope("all").unwrap().effective();
        assert!(!effective.contains(ip("10.1.1.1")));
        assert!(!effective.contains(ip("127.0.0.1")));
        assert!(effective.contains(ip("8.8.8.8")));
    }

    // PR #419 review: the policy's own rates bound its profiles.
    #[test]
    fn profiles_cannot_exceed_the_policy_rates() {
        let fast = json!({"fast": {"per_host_pps": 50}});
        let err = parse_policy(&with(json!({ "profiles": fast })))
            .map(|_| ())
            .unwrap_err();
        assert_eq!(err.rule, "profiles");
        let inverted = json!({"global_pps": 10, "per_host_pps": 20});
        assert_eq!(rule_of(&with(json!({ "rates": inverted }))), "rates");
    }

    // PR #419 review: a sign or padding is not part of a number here.
    #[test]
    fn signs_and_padding_are_refused() {
        assert_eq!(
            rule_of(&with(json!({"ports": {"p": {"tcp": ["+80"]}}}))),
            "ports"
        );
        let win = |tz: &str, start: &str| json!({"timezone": tz, "allowed": [{"days": ["mon"], "start": start, "end": "02:00"}]});
        assert_eq!(
            rule_of(&with(json!({"windows": win("local", "+1:00")}))),
            "windows"
        );
        assert_eq!(
            rule_of(&with(json!({"windows": win("UTC-+5:00", "01:00")}))),
            "windows"
        );
        for bad in ["10.0.0.0/+8", "10.0.0.0/08"] {
            let scope = json!([{"name": "lan", "include": [bad]}]);
            assert_eq!(
                rule_of(&with(json!({ "scopes": scope }))),
                "scopes.include",
                "{bad}"
            );
        }
    }

    #[test]
    fn permits_matches_the_rules() {
        let policy = parse_policy(EXAMPLE).unwrap();
        assert!(policy.permits("home-lan", ip("192.168.1.20")));
        assert!(!policy.permits("home-lan", ip("192.168.1.1")));
        assert!(!policy.permits("home-lan", ip("192.168.2.1")));
        assert!(!policy.permits("home-lan", ip("127.0.0.1")));
        assert!(!policy.permits("nope", ip("192.168.1.20")));
    }
}
