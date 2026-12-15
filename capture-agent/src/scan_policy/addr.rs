//! Scan target syntax and address interval sets.
//!
//! Every set here is a sorted list of merged, inclusive ranges, so counting
//! and checking cost the same for a /8 as for one address, and no address
//! list is ever built (spec §2, "Target resolution rules").

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::Rejection;

/// One target as written in a policy or a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetSpec {
    Addr(IpAddr),
    /// Network address (host bits zero) and prefix length.
    Cidr(IpAddr, u8),
    /// Inclusive, same family, start <= end.
    Range(IpAddr, IpAddr),
    /// Resolved once, at authorization.
    Host(String),
}

/// An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) is the IPv4 address it
/// reaches; checks run on that, so notation can't sidestep them.
pub fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

/// Parses an address, `addr/len`, `a-b` or a hostname. Every refusal names
/// `rule`.
pub fn parse_target(s: &str, rule: &str) -> Result<TargetSpec, Rejection> {
    let refuse = |why: &str| Err(Rejection::new(rule, format!("{s:?}: {why}")));
    if s.is_empty() {
        return refuse("empty target");
    }
    if let Some((addr, len)) = s.split_once('/') {
        let Ok(addr) = addr.parse::<IpAddr>() else {
            return refuse("not an address/prefix");
        };
        let width = if addr.is_ipv4() { 32 } else { 128 };
        let canonical = len == "0" || !len.starts_with('0');
        let Some(len) = digits::<u8>(len).filter(|l| canonical && *l <= width) else {
            return refuse("prefix length out of range");
        };
        // A prefix inside ::ffff:0:0/96 is an IPv4 prefix in disguise.
        if let IpAddr::V6(v6) = addr {
            if len > 96 && v6.to_ipv4_mapped().is_some() {
                return refuse("use IPv4 notation for an IPv4 prefix");
            }
        }
        let host_bits = match addr {
            IpAddr::V4(a) => u32::from(a) & !mask32(len) != 0,
            IpAddr::V6(a) => u128::from(a) & !mask128(len) != 0,
        };
        if host_bits {
            return refuse("host bits set; write the network address");
        }
        return Ok(TargetSpec::Cidr(addr, len));
    }
    if let Some((a, b)) = s.split_once('-') {
        if let Ok(a) = a.parse::<IpAddr>() {
            let Ok(b) = b.parse::<IpAddr>() else {
                return refuse("malformed range");
            };
            let (a, b) = (normalize(a), normalize(b));
            if a.is_ipv4() != b.is_ipv4() {
                return refuse("range mixes IPv4 and IPv6");
            }
            if a > b {
                return refuse("range ends before it starts");
            }
            return Ok(TargetSpec::Range(a, b));
        }
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(TargetSpec::Addr(normalize(ip)));
    }
    let hostname_ok = s.len() <= 253
        && s.bytes().any(|c| c.is_ascii_alphabetic())
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        });
    if hostname_ok {
        Ok(TargetSpec::Host(s.to_string()))
    } else {
        refuse("not an address, prefix, range or hostname")
    }
}

/// An unsigned decimal of ASCII digits only: no sign, no space.
pub fn digits<T: std::str::FromStr>(s: &str) -> Option<T> {
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn mask32(len: u8) -> u32 {
    if len == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(len))
    }
}

fn mask128(len: u8) -> u128 {
    if len == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(len))
    }
}

/// The integer address types a [`Ranges`] can hold.
pub trait Bound: Copy + Ord + std::fmt::Debug {
    const MAX: Self;
    fn succ(self) -> Option<Self>;
    /// `self - 1`; only called on a value known to be above another.
    fn before(self) -> Self;
    /// Addresses in `a..=b`, saturating at `u128::MAX`.
    fn span(a: Self, b: Self) -> u128;
}

impl Bound for u32 {
    const MAX: Self = u32::MAX;
    fn succ(self) -> Option<Self> {
        self.checked_add(1)
    }
    fn before(self) -> Self {
        self - 1
    }
    fn span(a: Self, b: Self) -> u128 {
        u128::from(b - a) + 1
    }
}

impl Bound for u128 {
    const MAX: Self = u128::MAX;
    fn succ(self) -> Option<Self> {
        self.checked_add(1)
    }
    fn before(self) -> Self {
        self - 1
    }
    fn span(a: Self, b: Self) -> u128 {
        (b - a).saturating_add(1)
    }
}

/// Sorted, merged, inclusive ranges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ranges<T>(Vec<(T, T)>);

impl<T> Default for Ranges<T> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T: Bound> Ranges<T> {
    pub fn from_pairs(mut pairs: Vec<(T, T)>) -> Self {
        pairs.sort();
        let mut out: Vec<(T, T)> = Vec::with_capacity(pairs.len());
        for (a, b) in pairs {
            if let Some(last) = out.last_mut() {
                // Overlapping or adjacent: extend.
                if last.1 == T::MAX || a <= last.1.succ().unwrap_or(T::MAX) {
                    if b > last.1 {
                        last.1 = b;
                    }
                    continue;
                }
            }
            out.push((a, b));
        }
        Self(out)
    }

    pub fn pairs(&self) -> &[(T, T)] {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn union(&self, other: &Self) -> Self {
        Self::from_pairs(self.0.iter().chain(&other.0).copied().collect())
    }

    pub fn intersect(&self, other: &Self) -> Self {
        let (mut i, mut j, mut out) = (0, 0, Vec::new());
        while i < self.0.len() && j < other.0.len() {
            let (a, b) = self.0[i];
            let (c, d) = other.0[j];
            let lo = a.max(c);
            let hi = b.min(d);
            if lo <= hi {
                out.push((lo, hi));
            }
            if b < d {
                i += 1;
            } else {
                j += 1;
            }
        }
        Self(out)
    }

    pub fn subtract(&self, other: &Self) -> Self {
        let mut out = Vec::new();
        for &(a, b) in &self.0 {
            // `start` is the first address of [a, b] not yet removed; None
            // once the rest of the range is gone.
            let mut start = Some(a);
            for &(c, d) in &other.0 {
                let Some(s) = start else { break };
                if d < s {
                    continue;
                }
                if c > b {
                    break;
                }
                if c > s {
                    out.push((s, c.before()));
                }
                start = d.succ().filter(|n| *n <= b);
            }
            if let Some(s) = start {
                out.push((s, b));
            }
        }
        Self(out)
    }

    pub fn len(&self) -> u128 {
        self.0
            .iter()
            .fold(0u128, |n, &(a, b)| n.saturating_add(T::span(a, b)))
    }

    pub fn contains(&self, x: T) -> bool {
        let i = self.0.partition_point(|&(_, b)| b < x);
        self.0.get(i).is_some_and(|&(a, _)| a <= x)
    }

    /// Lazy; never steps past `T::MAX`.
    pub fn iter(&self) -> impl Iterator<Item = T> + '_ {
        self.0.iter().flat_map(|&(a, b)| {
            let mut next = Some(a);
            std::iter::from_fn(move || {
                let cur = next?;
                next = if cur == b { None } else { cur.succ() };
                Some(cur)
            })
        })
    }
}

/// An effective target set: IPv4 and IPv6 ranges.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TargetSet {
    pub v4: Ranges<u32>,
    pub v6: Ranges<u128>,
}

impl TargetSet {
    /// Panics on [`TargetSpec::Host`]; callers resolve hostnames first.
    pub fn from_spec(spec: &TargetSpec) -> Self {
        match *spec {
            TargetSpec::Addr(ip) => Self::from_bounds(ip, ip),
            TargetSpec::Range(a, b) => Self::from_bounds(a, b),
            TargetSpec::Cidr(IpAddr::V4(a), len) => {
                let lo = u32::from(a) & mask32(len);
                Self::from_bounds(
                    IpAddr::V4(Ipv4Addr::from(lo)),
                    IpAddr::V4(Ipv4Addr::from(lo | !mask32(len))),
                )
            }
            TargetSpec::Cidr(IpAddr::V6(a), len) => {
                let lo = u128::from(a) & mask128(len);
                Self::from_bounds(
                    IpAddr::V6(Ipv6Addr::from(lo)),
                    IpAddr::V6(Ipv6Addr::from(lo | !mask128(len))),
                )
            }
            TargetSpec::Host(ref h) => panic!("hostname {h:?} must be resolved first"),
        }
    }

    /// Bounds are taken as written: `parse_target` has already normalized
    /// addresses and ranges, and a CIDR's bounds must stay in its family
    /// (normalizing `::ffff:0:0/96`'s bounds would make it all of IPv4).
    fn from_bounds(a: IpAddr, b: IpAddr) -> Self {
        match (a, b) {
            (IpAddr::V4(a), IpAddr::V4(b)) => Self {
                v4: Ranges::from_pairs(vec![(u32::from(a), u32::from(b))]),
                v6: Ranges::default(),
            },
            (IpAddr::V6(a), IpAddr::V6(b)) => Self {
                v4: Ranges::default(),
                v6: Ranges::from_pairs(vec![(u128::from(a), u128::from(b))]),
            },
            _ => panic!("range mixes address families"),
        }
    }

    /// The union of many sets with one sort, not one per set.
    pub fn union_all<'a>(sets: impl IntoIterator<Item = &'a TargetSet>) -> Self {
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for set in sets {
            v4.extend_from_slice(set.v4.pairs());
            v6.extend_from_slice(set.v6.pairs());
        }
        Self {
            v4: Ranges::from_pairs(v4),
            v6: Ranges::from_pairs(v6),
        }
    }

    pub fn union(&self, other: &Self) -> Self {
        Self {
            v4: self.v4.union(&other.v4),
            v6: self.v6.union(&other.v6),
        }
    }

    pub fn intersect(&self, other: &Self) -> Self {
        Self {
            v4: self.v4.intersect(&other.v4),
            v6: self.v6.intersect(&other.v6),
        }
    }

    pub fn subtract(&self, other: &Self) -> Self {
        Self {
            v4: self.v4.subtract(&other.v4),
            v6: self.v6.subtract(&other.v6),
        }
    }

    /// Address count, saturating at `u128::MAX`.
    pub fn len(&self) -> u128 {
        self.v4.len().saturating_add(self.v6.len())
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match normalize(ip) {
            IpAddr::V4(a) => self.v4.contains(u32::from(a)),
            IpAddr::V6(a) => self.v6.contains(u128::from(a)),
        }
    }

    /// Lazy: every IPv4 address, then every IPv6 address.
    pub fn iter(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.v4
            .iter()
            .map(|a| IpAddr::V4(Ipv4Addr::from(a)))
            .chain(self.v6.iter().map(|a| IpAddr::V6(Ipv6Addr::from(a))))
    }
}

fn set_of(specs: &[&str]) -> TargetSet {
    specs.iter().fold(TargetSet::default(), |acc, s| {
        let spec = parse_target(s, "builtin").expect("built-in range parses");
        acc.union(&TargetSet::from_spec(&spec))
    })
}

/// Addresses that are never scanned, whatever the policy says. The
/// well-known IPv6 blocks that embed an IPv4 address are here:
/// IPv4-compatible `::/96` (which also holds `::` and `::1`), IPv4-mapped
/// `::ffff:0:0/96`, IPv4-translated `::ffff:0:0:0/96`, NAT64 `64:ff9b::/96`
/// and its local-use `64:ff9b:1::/48`, 6to4 `2002::/16` and Teredo
/// `2001::/32`. A site's own NAT64 prefix (RFC 6052) can sit anywhere and
/// can't be recognized here; the policy must exclude it. Cloud instance
/// metadata (169.254.169.254, fd00:ec2::254) is never a target.
pub const NEVER_TARGETS: [&str; 14] = [
    "0.0.0.0/8",
    "127.0.0.0/8",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "169.254.169.254",
    "::/96",
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "::ffff:0:0:0/96",
    "2002::/16",
    "2001::/32",
    "ff00::/8",
    "fd00:ec2::254",
];

/// Not globally routable, so scannable without `allow_public`. Carrier-grade
/// NAT (100.64.0.0/10) is not here: it holds other customers' addresses.
pub const PRIVATE_RANGES: [&str; 6] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "fc00::/7",
    "fe80::/10",
];

pub fn never_target_set() -> TargetSet {
    set_of(&NEVER_TARGETS)
}

/// The private (not globally routable) ranges; everything else is public.
pub fn private_set() -> TargetSet {
    set_of(&PRIVATE_RANGES)
}

/// Anything outside [`private_set`] is public: unknown space errs toward
/// needing `allow_public`.
pub fn is_public(ip: IpAddr) -> bool {
    !private_set().contains(ip)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn set(specs: &[&str]) -> TargetSet {
        specs.iter().fold(TargetSet::default(), |acc, s| {
            acc.union(&TargetSet::from_spec(&parse_target(s, "t").unwrap()))
        })
    }

    #[test]
    fn targets_parse() {
        assert_eq!(
            parse_target("10.0.0.5", "r"),
            Ok(TargetSpec::Addr(ip("10.0.0.5")))
        );
        assert_eq!(
            parse_target("10.0.0.0/30", "r"),
            Ok(TargetSpec::Cidr(ip("10.0.0.0"), 30))
        );
        assert_eq!(
            parse_target("10.0.0.1-10.0.0.3", "r"),
            Ok(TargetSpec::Range(ip("10.0.0.1"), ip("10.0.0.3")))
        );
        assert_eq!(
            parse_target("printer.local", "r"),
            Ok(TargetSpec::Host("printer.local".into()))
        );
        assert_eq!(
            parse_target("2001:db8::/126", "r"),
            Ok(TargetSpec::Cidr(ip("2001:db8::"), 126))
        );
    }

    #[test]
    fn malformed_targets_are_rejected() {
        let long = "a".repeat(254);
        for bad in [
            "10.0.0.9-10.0.0.1",
            "10.0.0.1-::1",
            "10.0.0.0/33",
            "::/129",
            "10.0.0.1/24",
            "010.0.0.1",
            "",
            long.as_str(),
            "1234",
            "host name",
        ] {
            let err = parse_target(bad, "request.target").unwrap_err();
            assert_eq!(err.rule, "request.target", "{bad:?}");
        }
    }

    #[test]
    fn mapped_notation_is_checked_as_ipv4() {
        let mapped = normalize(ip("::ffff:127.0.0.1"));
        assert_eq!(mapped, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert!(never_target_set().contains(mapped));
        let err = parse_target("::ffff:10.0.0.0/104", "r").unwrap_err();
        assert!(err.detail.contains("use IPv4 notation"), "{}", err.detail);
        // A single mapped address parses as the IPv4 address it reaches.
        assert_eq!(
            parse_target("::ffff:10.0.0.7", "r"),
            Ok(TargetSpec::Addr(ip("10.0.0.7")))
        );
    }

    #[test]
    fn interval_algebra() {
        let joined = set(&["10.0.0.0/30", "10.0.0.2-10.0.0.5"]);
        assert_eq!(joined.len(), 6);
        let cut = joined.subtract(&set(&["10.0.0.3"]));
        assert_eq!(cut.len(), 5);
        assert!(!cut.contains(ip("10.0.0.3")));
        let got: Vec<IpAddr> = cut.iter().collect();
        let want: Vec<IpAddr> = ["10.0.0.0", "10.0.0.1", "10.0.0.2", "10.0.0.4", "10.0.0.5"]
            .into_iter()
            .map(ip)
            .collect();
        assert_eq!(got, want);
        let both = joined.intersect(&set(&["10.0.0.4-10.0.0.9"]));
        assert_eq!(both.len(), 2);
    }

    #[test]
    fn iteration_stops_at_the_top_of_the_space() {
        let top4 = set(&["255.255.255.254-255.255.255.255"]);
        assert_eq!(top4.iter().count(), 2);
        let top6 = TargetSet::from_spec(&TargetSpec::Range(
            IpAddr::V6(Ipv6Addr::from(u128::MAX - 1)),
            IpAddr::V6(Ipv6Addr::from(u128::MAX)),
        ));
        assert_eq!(top6.iter().count(), 2);
        assert_eq!(set(&["::/0"]).len(), u128::MAX);
    }

    #[test]
    fn public_classification() {
        for private in [
            "10.1.2.3",
            "172.31.0.1",
            "192.168.0.1",
            "169.254.1.1",
            "fd00::1",
            "fe80::1",
        ] {
            assert!(!is_public(ip(private)), "{private}");
        }
        for public in ["8.8.8.8", "172.32.0.1", "192.0.2.1", "2001:db8::1"] {
            assert!(is_public(ip(public)), "{public}");
        }
    }

    #[test]
    fn never_targets() {
        let never = never_target_set();
        for addr in [
            "0.0.0.0",
            "127.0.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "240.0.0.1",
            "::",
            "::1",
            "ff02::1",
        ] {
            assert!(never.contains(ip(addr)), "{addr}");
        }
        assert!(!never.contains(ip("10.0.0.1")));
    }

    // Security review on 6bbea09: an IPv6 range can contain IPv4-mapped
    // (::ffff:0:0/96), IPv4-compatible (::/96) or NAT64 (64:ff9b::/96)
    // forms of any IPv4 address, loopback included. They must never be
    // yielded in IPv6 form, whatever the v4 rules say.
    #[test]
    fn embedded_ipv4_space_is_never_yielded() {
        let wide = set(&["::/0"]).subtract(&never_target_set());
        for embedded in [
            "::ffff:0:0/96",
            "::/96",
            "64:ff9b::/96",
            "64:ff9b:1::/48",
            "::ffff:0:0:0/96",
            "2002::/16",
            "2001::/32",
        ] {
            assert!(wide.intersect(&set(&[embedded])).is_empty(), "{embedded}");
        }
    }

    #[test]
    fn cloud_metadata_is_never_a_target_and_cgnat_is_public() {
        let never = never_target_set();
        assert!(never.contains(ip("169.254.169.254")));
        assert!(never.contains(ip("fd00:ec2::254")));
        assert!(is_public(ip("100.64.0.1")));
        assert!(!is_public(ip("169.254.1.1")));
    }
}
