//! KAN-210: what evidence is about (moved from `security::model`, KAN-414).
//! See `docs/data-model.md` "Subject".

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Subject {
    Device {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ip: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mac: Option<String>,
    },
    Flow {
        id: String,
    },
    Service {
        ip: String,
        port: u16,
        transport: String,
    },
    External {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        address: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
}

/// Canonical MAC: six two-digit hex octets, separated all by `:` or all by
/// `-`, returned lowercase with colons. Any other spelling is `None`.
pub fn canonical_mac(s: &str) -> Option<String> {
    let sep = if s.contains('-') { '-' } else { ':' };
    let octets: Vec<&str> = s.split(sep).collect();
    if octets.len() != 6
        || !octets
            .iter()
            .all(|o| o.len() == 2 && o.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    Some(octets.join(":").to_ascii_lowercase())
}

/// Canonical IP: Rust's `IpAddr` display after `to_canonical()`, so an
/// IPv4-mapped IPv6 address is shown as IPv4. Zone ids are refused.
pub fn canonical_ip(s: &str) -> Option<String> {
    s.parse::<IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical().to_string())
}

/// The locally-administered bit (`0x02` in the first octet) of a
/// canonical MAC. Information for whoever groups devices; it never
/// changes the key.
pub fn mac_randomized(canonical_mac: &str) -> bool {
    u8::from_str_radix(canonical_mac.get(..2).unwrap_or("00"), 16).is_ok_and(|b| b & 0x02 != 0)
}

/// One observed device, derived from what was observed and never merged
/// (spec "Device key"). A value, not an id.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DeviceKey {
    #[serde(rename_all = "camelCase")]
    Mac {
        mac: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        mac_randomized: bool,
    },
    #[serde(rename_all = "camelCase")]
    Ip { ip: String, interface_epoch: u64 },
}

/// The MAC key when the MAC is valid, otherwise the IP within its
/// interface epoch, otherwise `None`.
pub fn device_key(ip: Option<&str>, mac: Option<&str>, interface_epoch: u64) -> Option<DeviceKey> {
    if let Some(mac) = mac.and_then(canonical_mac) {
        let mac_randomized = mac_randomized(&mac);
        return Some(DeviceKey::Mac {
            mac,
            mac_randomized,
        });
    }
    ip.and_then(canonical_ip).map(|ip| DeviceKey::Ip {
        ip,
        interface_epoch,
    })
}

/// How an IP↔MAC pairing was seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkSource {
    Arp,
    Ndp,
    Dhcp,
    Frame,
    Scan,
}

/// The record that an IP was seen with a MAC: the only thing connecting
/// an IP-keyed device to a MAC-keyed one. Not sent yet (KAN-247, KAN-404).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddressLink {
    pub ip: String,
    pub mac: String,
    pub interface: String,
    pub interface_epoch: u64,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    pub source: LinkSource,
}

impl AddressLink {
    /// Canonicalises both addresses; `None` on an invalid address or when
    /// `first_seen_ms > last_seen_ms`.
    pub fn new(
        ip: &str,
        mac: &str,
        interface: &str,
        interface_epoch: u64,
        first_seen_ms: u64,
        last_seen_ms: u64,
        source: LinkSource,
    ) -> Option<Self> {
        if first_seen_ms > last_seen_ms {
            return None;
        }
        Some(Self {
            ip: canonical_ip(ip)?,
            mac: canonical_mac(mac)?,
            interface: interface.to_string(),
            interface_epoch,
            first_seen_ms,
            last_seen_ms,
            source,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn canonical_forms_fixture() {
        let cases: Vec<Value> = serde_json::from_str(include_str!(
            "../../tests/fixtures/model/canonical_forms.json"
        ))
        .unwrap();
        for c in cases {
            let input = c["input"].as_str().unwrap();
            let got = match c["kind"].as_str().unwrap() {
                "mac" => canonical_mac(input),
                "ip" => canonical_ip(input),
                k => panic!("unknown kind {k}"),
            };
            assert_eq!(got.as_deref(), c["expected"].as_str(), "input {input:?}");
        }
    }

    #[test]
    fn device_keys_fixture() {
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("../../tests/fixtures/model/device_keys.json"))
                .unwrap();
        for c in cases {
            let key = device_key(
                c["ip"].as_str(),
                c["mac"].as_str(),
                c["interfaceEpoch"].as_u64().unwrap(),
            );
            assert_eq!(
                serde_json::to_value(&key).unwrap(),
                c["expected"],
                "case {c}"
            );
            if let Some(k) = key {
                let back: DeviceKey = serde_json::from_value(c["expected"].clone()).unwrap();
                assert_eq!(back, k);
            }
        }
    }

    #[test]
    fn same_ip_different_epoch_differs() {
        assert_ne!(
            device_key(Some("192.0.2.1"), None, 1),
            device_key(Some("192.0.2.1"), None, 2)
        );
        assert!(!mac_randomized("a8:bb:cc:dd:ee:ff"));
        assert!(mac_randomized("aa:bb:cc:dd:ee:ff"));
        assert!(mac_randomized("02:00:00:00:00:01"));
    }

    #[test]
    fn address_link_fixture_round_trips() {
        let fixture: Value =
            serde_json::from_str(include_str!("../../tests/fixtures/model/address_link.json"))
                .unwrap();
        let link = AddressLink::new(
            "192.168.1.20",
            "aa:bb:cc:dd:ee:ff",
            "en0",
            3,
            1_765_700_000_000,
            1_765_700_300_000,
            LinkSource::Arp,
        )
        .unwrap();
        assert_eq!(serde_json::to_value(&link).unwrap(), fixture);
        let upper = AddressLink::new(
            "::ffff:192.168.1.20",
            "AA-BB-CC-DD-EE-FF",
            "en0",
            3,
            1_765_700_000_000,
            1_765_700_300_000,
            LinkSource::Arp,
        );
        assert_eq!(upper, Some(link));
    }

    #[test]
    fn address_link_rejects() {
        let mk = |ip: &str, mac: &str, first: u64, last: u64| {
            AddressLink::new(ip, mac, "en0", 0, first, last, LinkSource::Frame)
        };
        assert!(mk("192.0.2.1", "aa:bb:cc:dd:ee:ff", 2, 1).is_none());
        assert!(mk("nope", "aa:bb:cc:dd:ee:ff", 1, 2).is_none());
        assert!(mk("192.0.2.1", "nope", 1, 2).is_none());
        assert!(mk("192.0.2.1", "aa:bb:cc:dd:ee:ff", 1, 1).is_some());
    }
}
