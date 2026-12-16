//! Turning a scan request into an authorized job.
//!
//! [`authorize`] is the only way to get an [`AuthorizedJob`], and a job's
//! `targets` hold only addresses the policy permits: inside the scope's
//! include, outside its exclude, never a never-target, and public only when
//! the policy allows it. Everything is interval arithmetic, so the size
//! check happens before a single address is walked.

use std::net::{IpAddr, ToSocketAddrs};

use super::addr::{never_target_set, normalize, parse_target, private_set, TargetSet, TargetSpec};
use super::schema::{Policy, Profile};
use super::{ceilings, Rejection};

/// A request to scan, as a control message will carry it (KAN-402).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanRequest {
    pub scope: String,
    /// Addresses, prefixes, ranges or hostnames; empty means the whole scope.
    pub targets: Vec<String>,
    pub port_set: String,
    /// Defaults to the scope's profile.
    pub profile: Option<String>,
    pub ticket: Option<String>,
}

/// Resolves a hostname once, at authorization.
pub trait Resolver {
    fn resolve(&self, host: &str) -> std::io::Result<Vec<IpAddr>>;
}

/// The system resolver. It blocks; call it off the async runtime.
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        Ok((host, 0).to_socket_addrs()?.map(|a| a.ip()).collect())
    }
}

/// A request the policy allows. `targets` is the effective set.
///
/// Only [`authorize`] makes one, and nothing can change it afterwards:
///
/// ```compile_fail
/// use capture_agent::scan_policy::addr::TargetSet;
/// use capture_agent::scan_policy::authorize::AuthorizedJob;
/// let _forged = AuthorizedJob {
///     scope: String::new(),
///     requested: Vec::new(),
///     targets: TargetSet::default(),
///     count: 0,
///     port_set: String::new(),
///     profile: String::new(),
///     ticket: None,
/// };
/// ```
#[derive(Debug, Clone)]
pub struct AuthorizedJob {
    scope: String,
    requested: Vec<String>,
    targets: TargetSet,
    count: u64,
    port_set: String,
    profile: String,
    ticket: Option<String>,
}

impl AuthorizedJob {
    pub fn scope(&self) -> &str {
        &self.scope
    }
    /// The targets as the request wrote them.
    pub fn requested(&self) -> &[String] {
        &self.requested
    }
    /// The effective set: only addresses the policy permits.
    pub fn targets(&self) -> &TargetSet {
        &self.targets
    }
    pub fn count(&self) -> u64 {
        self.count
    }
    pub fn port_set(&self) -> &str {
        &self.port_set
    }
    pub fn profile(&self) -> &str {
        &self.profile
    }
    pub fn ticket(&self) -> Option<&str> {
        self.ticket.as_deref()
    }
    /// The profile that probes `ip`: the job's, or `fragile` for an
    /// address in the policy's `fragile_hosts`.
    pub fn profile_for<'p>(&self, policy: &'p Policy, ip: IpAddr) -> &'p Profile {
        policy.profile_for(&self.profile, ip)
    }
}

const MAX_TICKET_BYTES: usize = 128;

fn refuse<T>(rule: &str, detail: impl Into<String>) -> Result<T, Rejection> {
    Err(Rejection::new(rule, detail))
}

/// Checks `req` against `policy`. The first broken rule is returned.
pub fn authorize(
    policy: &Policy,
    req: &ScanRequest,
    resolver: &dyn Resolver,
) -> Result<AuthorizedJob, Rejection> {
    let Some(scope) = policy.scope(&req.scope) else {
        return refuse("request.scope", format!("no scope named {:?}", req.scope));
    };
    if let Some(ticket) = &req.ticket {
        if ticket.len() > MAX_TICKET_BYTES || !ticket.bytes().all(|c| (0x20..=0x7e).contains(&c)) {
            return refuse(
                "request.ticket",
                format!("a ticket is at most {MAX_TICKET_BYTES} bytes of printable ASCII"),
            );
        }
    }
    let ticket = req.ticket.clone().filter(|t| !t.trim().is_empty());
    if policy.require_ticket() && ticket.is_none() {
        return refuse(
            "require_ticket",
            "this policy requires a change or ticket reference",
        );
    }
    if !policy.port_set_allowed(&req.port_set) {
        return if req.port_set == "all" {
            refuse(
                "allow_all_ports",
                "the \"all\" port set needs allow_all_ports",
            )
        } else {
            refuse("ports", format!("no port set named {:?}", req.port_set))
        };
    }
    let profile = req.profile.clone().unwrap_or_else(|| scope.profile.clone());
    let Some(chosen) = policy.profile(&profile) else {
        return refuse("profiles", format!("no profile named {profile:?}"));
    };
    // A request may make a scope gentler, never harsher (spec §2: the
    // scope picks the profile).
    let scope_profile = policy
        .profile(&scope.profile)
        .expect("a scope's profile is checked when the policy loads");
    let gentler_or_equal = chosen.per_host_pps <= scope_profile.per_host_pps
        && (chosen.tcp_only || !scope_profile.tcp_only)
        && (!chosen.greetings || scope_profile.greetings);
    if !gentler_or_equal {
        return refuse(
            "profiles",
            format!(
                "profile {profile:?} is less gentle than scope {:?}'s profile {:?}",
                scope.name, scope_profile.name
            ),
        );
    }
    if req.targets.len() > ceilings::MAX_TARGETS_PER_REQUEST {
        return refuse(
            "request.target",
            format!("more than {} targets", ceilings::MAX_TARGETS_PER_REQUEST),
        );
    }

    let specs = req
        .targets
        .iter()
        .map(|raw| parse_target(raw, "request.target"))
        .collect::<Result<Vec<_>, _>>()?;
    let hostnames = specs
        .iter()
        .filter(|spec| matches!(spec, TargetSpec::Host(_)))
        .count();
    if hostnames > ceilings::MAX_HOSTNAMES_PER_REQUEST {
        return refuse(
            "request.hostnames",
            format!(
                "{hostnames} hostname targets; at most {} per request",
                ceilings::MAX_HOSTNAMES_PER_REQUEST
            ),
        );
    }

    let never = never_target_set();
    let mut requested: Vec<TargetSet> = Vec::new();
    for (raw, spec) in req.targets.iter().zip(specs) {
        match spec {
            TargetSpec::Host(host) => {
                let addrs = resolver
                    .resolve(&host)
                    .map_err(|e| Rejection::new("request.resolve", format!("{host:?}: {e}")))?;
                if addrs.is_empty() || addrs.len() > ceilings::MAX_ADDRESSES_PER_HOSTNAME {
                    return refuse(
                        "request.resolve",
                        format!(
                            "{host:?} resolved to {} addresses; 1..={} are accepted",
                            addrs.len(),
                            ceilings::MAX_ADDRESSES_PER_HOSTNAME
                        ),
                    );
                }
                for addr in addrs.into_iter().map(normalize) {
                    if never.contains(addr) {
                        return refuse(
                            "request.resolve",
                            format!("{host:?} resolved to {addr}, which is never scanned"),
                        );
                    }
                    if !scope.include.contains(addr) {
                        return refuse(
                            "scopes.include",
                            format!(
                                "{host:?} resolved to {addr}, outside scope {:?}",
                                scope.name
                            ),
                        );
                    }
                    requested.push(TargetSet::from_spec(&TargetSpec::Addr(addr)));
                }
            }
            spec => {
                let set = TargetSet::from_spec(&spec);
                if !set.subtract(&scope.include).is_empty() {
                    return refuse(
                        "scopes.include",
                        format!("{raw:?} is not entirely inside scope {:?}", scope.name),
                    );
                }
                requested.push(set);
            }
        }
    }

    let base = if req.targets.is_empty() {
        scope.effective()
    } else {
        TargetSet::union_all(&requested)
    };
    if !policy.allow_public() && !base.subtract(&never).subtract(&private_set()).is_empty() {
        return refuse("allow_public", "the request includes public addresses");
    }
    let targets = base.subtract(&scope.exclude).subtract(&never);
    let count = targets.len();
    if count == 0 {
        return refuse("request.empty", "no addresses left after excludes");
    }
    let max = policy.max_addresses_per_job();
    if count > u128::from(max) {
        return refuse(
            "max_addresses_per_job",
            format!("the job would scan {count} addresses; the policy allows {max}"),
        );
    }
    Ok(AuthorizedJob {
        scope: scope.name.clone(),
        requested: req.targets.clone(),
        targets,
        count: count as u64,
        port_set: req.port_set.clone(),
        profile,
        ticket,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan_policy::schema::parse_policy;
    use serde_json::json;
    use std::cell::Cell;
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::{Duration, Instant};

    const EXAMPLE: &[u8] = include_bytes!("../../../docs/examples/scan-policy.json");

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[derive(Default)]
    struct FakeResolver {
        answers: HashMap<String, Vec<IpAddr>>,
        calls: Cell<u32>,
    }

    impl FakeResolver {
        fn with(host: &str, addrs: &[&str]) -> Self {
            let mut answers = HashMap::new();
            answers.insert(host.to_string(), addrs.iter().map(|a| ip(a)).collect());
            Self {
                answers,
                calls: Cell::new(0),
            }
        }
    }

    impl Resolver for FakeResolver {
        fn resolve(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
            self.calls.set(self.calls.get() + 1);
            self.answers
                .get(host)
                .cloned()
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no such host"))
        }
    }

    fn request(targets: &[&str]) -> ScanRequest {
        ScanRequest {
            scope: "home-lan".into(),
            targets: targets.iter().map(|t| t.to_string()).collect(),
            port_set: "top100".into(),
            profile: None,
            ticket: None,
        }
    }

    fn example() -> Policy {
        parse_policy(EXAMPLE).unwrap()
    }

    fn rule(policy: &Policy, req: &ScanRequest, resolver: &FakeResolver) -> Rejection {
        authorize(policy, req, resolver).map(|_| ()).unwrap_err()
    }

    #[test]
    fn a_whole_scope_request_is_the_include_minus_excludes() {
        let job = authorize(&example(), &request(&[]), &FakeResolver::default()).unwrap();
        assert_eq!(job.count(), 255);
        assert!(!job.targets().contains(ip("192.168.1.1")));
        assert_eq!(job.profile(), "normal");
    }

    #[test]
    fn more_than_16_hostnames_is_refused_before_any_lookup() {
        let names: Vec<String> = (0..=ceilings::MAX_HOSTNAMES_PER_REQUEST)
            .map(|i| format!("host{i}.lab"))
            .collect();
        let targets: Vec<&str> = names.iter().map(String::as_str).collect();
        let resolver = FakeResolver::default();
        let err = rule(&example(), &request(&targets), &resolver);
        assert_eq!(err.rule, "request.hostnames");
        assert_eq!(resolver.calls.get(), 0, "nothing resolved");
        let resolver = FakeResolver::with("host0.lab", &["192.168.1.20"]);
        let at_limit = &targets[..ceilings::MAX_HOSTNAMES_PER_REQUEST];
        assert_ne!(
            rule(&example(), &request(at_limit), &resolver).rule,
            "request.hostnames"
        );
    }

    #[test]
    fn a_target_outside_the_include_is_rejected_by_name() {
        let err = rule(
            &example(),
            &request(&["192.168.2.5"]),
            &FakeResolver::default(),
        );
        assert_eq!(err.rule, "scopes.include");
        assert!(err.detail.contains("192.168.2.5"), "{}", err.detail);
    }

    #[test]
    fn a_partly_outside_cidr_is_rejected() {
        let err = rule(
            &example(),
            &request(&["192.168.0.0/23"]),
            &FakeResolver::default(),
        );
        assert_eq!(err.rule, "scopes.include");
    }

    #[test]
    fn excluded_addresses_are_dropped() {
        let job = authorize(
            &example(),
            &request(&["192.168.1.1-192.168.1.3"]),
            &FakeResolver::default(),
        )
        .unwrap();
        assert_eq!(job.count(), 2);
        assert!(!job.targets().contains(ip("192.168.1.1")));
    }

    #[test]
    fn a_fully_excluded_request_is_empty() {
        let err = rule(
            &example(),
            &request(&["192.168.1.1"]),
            &FakeResolver::default(),
        );
        assert_eq!(err.rule, "request.empty");
        assert_eq!(err.detail, "no addresses left after excludes");
    }

    #[test]
    fn a_hostname_with_any_out_of_scope_address_rejects_the_request() {
        // Loopback is a never-target, refused before the scope check.
        for (bad, want) in [
            ("127.0.0.1", "request.resolve"),
            ("8.8.8.8", "scopes.include"),
        ] {
            let resolver = FakeResolver::with("nas.local", &["192.168.1.20", bad]);
            let err = rule(&example(), &request(&["nas.local"]), &resolver);
            assert_eq!(err.rule, want, "{bad}");
            assert!(err.detail.contains(bad), "{}", err.detail);
        }
    }

    // Final review: a resolved never-target rejects the request, naming it,
    // even where the scope's include covers it.
    #[test]
    fn a_hostname_resolving_to_a_never_target_rejects_the_request() {
        let policy = parse_policy(
            &serde_json::to_vec(&json!({
                "version": 1,
                "allow_public": true,
                "scopes": [{"name": "home-lan", "include": ["0.0.0.0/0"]}]
            }))
            .unwrap(),
        )
        .unwrap();
        let resolver = FakeResolver::with("svc.example", &["8.8.8.8", "127.0.0.1"]);
        let err = rule(&policy, &request(&["svc.example"]), &resolver);
        assert_eq!(err.rule, "request.resolve");
        assert!(err.detail.contains("127.0.0.1"), "{}", err.detail);
    }

    // PR #419 review: a request may make a scope gentler, never harsher.
    #[test]
    fn a_request_cannot_pick_a_faster_profile_than_its_scope() {
        let policy = parse_policy(
            &serde_json::to_vec(&json!({
                "version": 1,
                "profiles": {"slow": {"per_host_pps": 1, "tcp_only": true, "greetings": false}},
                "scopes": [{"name": "home-lan", "include": ["10.0.0.0/24"], "profile": "slow"}]
            }))
            .unwrap(),
        )
        .unwrap();
        let none = FakeResolver::default();
        let mut faster = request(&[]);
        faster.profile = Some("normal".into());
        let err = rule(&policy, &faster, &none);
        assert_eq!(err.rule, "profiles");
        assert!(err.detail.contains("slow"), "{}", err.detail);
        let mut gentler = request(&[]);
        gentler.profile = Some("fragile".into());
        assert_eq!(
            authorize(&policy, &gentler, &none).unwrap().profile(),
            "fragile"
        );
    }

    // PR #419 review: one answer to "which profile probes this host".
    #[test]
    fn a_jobs_profile_applies_except_on_fragile_hosts() {
        let policy = example();
        let mut req = request(&[]);
        req.profile = Some("slow".into());
        let job = authorize(&policy, &req, &FakeResolver::default()).unwrap();
        assert_eq!(job.profile_for(&policy, ip("192.168.1.51")).name, "slow");
        assert_eq!(job.profile_for(&policy, ip("192.168.1.50")).name, "fragile");
    }

    #[test]
    fn a_hostname_is_resolved_once() {
        let resolver = FakeResolver::with("nas.local", &["192.168.1.20"]);
        let job = authorize(&example(), &request(&["nas.local"]), &resolver).unwrap();
        assert_eq!(resolver.calls.get(), 1);
        assert_eq!(job.count(), 1);
        assert_eq!(job.requested(), ["nas.local".to_string()]);
    }

    #[test]
    fn public_targets_need_allow_public_and_an_include() {
        let policy = parse_policy(
            &serde_json::to_vec(&json!({
                "version": 1,
                "allow_public": true,
                "scopes": [{"name": "home-lan", "include": ["8.8.8.0/30"]}]
            }))
            .unwrap(),
        )
        .unwrap();
        let none = FakeResolver::default();
        assert!(authorize(&policy, &request(&["8.8.8.1"]), &none).is_ok());
        assert_eq!(
            rule(&policy, &request(&["8.8.4.4"]), &none).rule,
            "scopes.include"
        );
    }

    #[test]
    fn an_ipv6_slash_32_is_counted_and_rejected_without_walking() {
        let policy = parse_policy(
            &serde_json::to_vec(&json!({
                "version": 1,
                "scopes": [{"name": "home-lan", "include": ["fd00::/8"]}]
            }))
            .unwrap(),
        )
        .unwrap();
        let started = Instant::now();
        let err = rule(&policy, &request(&["fd00::/32"]), &FakeResolver::default());
        assert!(started.elapsed() < Duration::from_millis(50));
        assert_eq!(err.rule, "max_addresses_per_job");
        assert!(
            err.detail.contains(&(1u128 << 96).to_string()),
            "{}",
            err.detail
        );
    }

    #[test]
    fn the_ticket_rule_applies() {
        let text = String::from_utf8(EXAMPLE.to_vec())
            .unwrap()
            .replace("\"require_ticket\": false", "\"require_ticket\": true");
        let policy = parse_policy(text.as_bytes()).unwrap();
        let none = FakeResolver::default();
        assert_eq!(rule(&policy, &request(&[]), &none).rule, "require_ticket");
        let mut with_ticket = request(&[]);
        with_ticket.ticket = Some("CHG-1".into());
        assert_eq!(
            authorize(&policy, &with_ticket, &none)
                .unwrap()
                .ticket
                .as_deref(),
            Some("CHG-1")
        );
    }

    /// xorshift64: a fixed seed, so a failure names a reproducible case.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    const V4_BASE: u32 = 0x0A00_0000; // 10.0.0.0/22, 1,024 addresses
    const V6_BASE: u128 = 0xfd00 << 112; // fd00::/118, 1,024 addresses

    /// A random target in the universe (or, with `spill`, sometimes just
    /// past it), as text.
    fn random_target(rng: &mut Rng, spill: bool) -> String {
        let width = if spill { 1100 } else { 1024 };
        let v6 = rng.below(2) == 1;
        let addr = |off: u64| -> String {
            if v6 {
                Ipv6Addr::from(V6_BASE + u128::from(off)).to_string()
            } else {
                Ipv4Addr::from(V4_BASE + off as u32).to_string()
            }
        };
        match rng.below(3) {
            0 => addr(rng.below(width)),
            1 => {
                let a = rng.below(width);
                let b = a + rng.below(64);
                format!("{}-{}", addr(a), addr(b))
            }
            _ => {
                let host_bits = rng.below(9) as u32; // /32../24 or /128../120
                let off = rng.below(width) >> host_bits << host_bits;
                let len = if v6 { 128 - host_bits } else { 32 - host_bits };
                format!("{}/{len}", addr(off))
            }
        }
    }

    fn universe() -> impl Iterator<Item = IpAddr> {
        (0..1024u32)
            .map(|o| IpAddr::V4(Ipv4Addr::from(V4_BASE + o)))
            .chain((0..1024u128).map(|o| IpAddr::V6(Ipv6Addr::from(V6_BASE + o))))
    }

    #[test]
    fn property_every_yielded_address_is_permitted() {
        let mut rng = Rng(0x5eed_1234_abcd_0001);
        let mut ok_jobs = 0;
        for case in 0..2_000 {
            let includes: Vec<String> = (0..1 + rng.below(4))
                .map(|_| random_target(&mut rng, false))
                .collect();
            let excludes: Vec<String> = (0..rng.below(5))
                .map(|_| random_target(&mut rng, false))
                .collect();
            let fragile: Vec<String> = (0..rng.below(3))
                .map(|_| random_target(&mut rng, false))
                .collect();
            let json = json!({
                "version": 1,
                "max_addresses_per_job": 1 + rng.below(2_048),
                "fragile_hosts": fragile,
                "scopes": [{"name": "s", "include": includes, "exclude": excludes}]
            });
            let policy = match parse_policy(&serde_json::to_vec(&json).unwrap()) {
                Ok(p) => p,
                Err(e) => {
                    assert!(!e.rule.is_empty(), "case {case}");
                    continue;
                }
            };
            let targets: Vec<String> = (0..rng.below(4))
                .map(|_| random_target(&mut rng, true))
                .collect();
            let req = ScanRequest {
                scope: "s".into(),
                targets: targets.clone(),
                port_set: "top100".into(),
                profile: None,
                ticket: None,
            };
            let job = match authorize(&policy, &req, &FakeResolver::default()) {
                Ok(job) => job,
                Err(e) => {
                    assert!(!e.rule.is_empty(), "case {case}");
                    continue;
                }
            };
            ok_jobs += 1;
            let yielded: Vec<IpAddr> = job.targets().iter().collect();
            for a in &yielded {
                assert!(
                    policy.permits("s", *a),
                    "case {case}: {a} yielded but not permitted"
                );
            }
            assert_eq!(job.count(), yielded.len() as u64, "case {case}");
            assert!(job.count() <= policy.max_addresses_per_job(), "case {case}");
            let requested = targets.iter().fold(TargetSet::default(), |acc, t| {
                acc.union(&TargetSet::from_spec(&parse_target(t, "t").unwrap()))
            });
            for a in universe() {
                let asked = targets.is_empty() || requested.contains(a);
                if asked && policy.permits("s", a) {
                    assert!(
                        job.targets().contains(a),
                        "case {case}: {a} permitted and asked but missing"
                    );
                }
            }
        }
        assert!(ok_jobs > 200, "only {ok_jobs} cases produced a job");
    }
}
