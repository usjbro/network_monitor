#![no_main]
//! KAN-401: the scan policy parser and request authorization on arbitrary
//! input. A policy file and a scan request are the inputs that decide which
//! addresses the agent will probe.
//!
//! Input: the first byte splits the rest into policy bytes and request
//! bytes. The request is newline-separated: scope, port set, then targets.
//! Hostnames resolve to an address hashed from the name, alternating IPv4
//! and IPv6, so resolution can land anywhere.
//!
//! Properties: nothing panics; every address a job yields (the first 4,096)
//! is permitted by `Policy::permits`, the per-address oracle written apart
//! from the interval code; and a job never exceeds the policy's
//! `max_addresses_per_job`.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use capture_agent::scan_policy::authorize::{authorize, Resolver, ScanRequest};
use capture_agent::scan_policy::schema::parse_policy;
use libfuzzer_sys::fuzz_target;

struct HashResolver;

impl Resolver for HashResolver {
    fn resolve(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        let h = host.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
        });
        Ok(vec![if h & 1 == 0 {
            IpAddr::V4(Ipv4Addr::from(h as u32))
        } else {
            IpAddr::V6(Ipv6Addr::from(u128::from(h) << 64 | u128::from(h)))
        }])
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&split, rest)) = data.split_first() else {
        return;
    };
    let at = (split as usize).min(rest.len()) * rest.len() / 255;
    let (policy_bytes, request_bytes) = rest.split_at(at.min(rest.len()));
    let Ok(policy) = parse_policy(policy_bytes) else {
        return;
    };
    let text = String::from_utf8_lossy(request_bytes);
    let mut lines = text.lines();
    let req = ScanRequest {
        scope: lines.next().unwrap_or_default().to_string(),
        port_set: lines.next().unwrap_or("top100").to_string(),
        targets: lines.map(str::to_string).collect(),
        profile: None,
        ticket: Some("fuzz".into()),
    };
    let Ok(job) = authorize(&policy, &req, &HashResolver) else {
        return;
    };
    assert!(job.count() <= policy.max_addresses_per_job());
    for ip in job.targets().iter().take(4096) {
        assert!(
            policy.permits(job.scope(), ip),
            "{ip} yielded but not permitted"
        );
    }
});
