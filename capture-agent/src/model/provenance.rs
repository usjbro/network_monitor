//! KAN-210/KAN-215: provenance vocabulary. `Completeness` moved from
//! `measurement::stats` (KAN-226); labels, confidence, reasons and the
//! per-field `fieldProvenance` map are KAN-215's. See `docs/data-model.md`
//! "Provenance" and `docs/superpowers/specs/2026-12-17-provenance-confidence-design.md`.

use serde::Serialize;

/// Shared with KAN-210/KAN-215: how complete a summary is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Completeness {
    Complete,
    Partial,
    InsufficientSamples,
}

use std::collections::{BTreeMap, BTreeSet};

use serde::ser::SerializeMap;
use serde::{Deserialize, Serializer};

/// KAN-215: what kind of value a field holds (spec "Labels").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Label {
    Observed,
    Measured,
    Calculated,
    Inferred,
    Geolocated,
    Estimated,
    Unknown,
}

/// KAN-215: how far to trust a value. Ordered weakest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Unknown,
    Low,
    Medium,
    High,
}

impl Confidence {
    fn lowered(self) -> Confidence {
        match self {
            Confidence::High => Confidence::Medium,
            Confidence::Medium | Confidence::Low => Confidence::Low,
            Confidence::Unknown => Confidence::Unknown,
        }
    }
}

/// KAN-215: registered reason codes (`docs/data-model.md`). A closed set
/// that only grows; serialized in declaration order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Stale,
    ConflictingSources,
    LookupFailed,
    CaptureDrops,
    PartialFlow,
    InsufficientSamples,
    SingleSource,
    Heuristic,
}

/// Reasons a calculated value inherits from its inputs.
const INHERITED: [Reason; 3] = [Reason::CaptureDrops, Reason::PartialFlow, Reason::Stale];

/// A value a conflicting source gave, not the one chosen.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Alternative {
    pub value: serde_json::Value,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at_ms: Option<u64>,
}

/// One field's provenance (spec "Provenance entry"). Build it with the
/// constructors, which keep `confidence` consistent with the rules.
#[derive(Debug, Clone, PartialEq)]
pub struct ProvenanceEntry {
    pub label: Label,
    pub confidence: Confidence,
    pub source: Option<String>,
    pub method: Option<String>,
    pub at_ms: Option<u64>,
    pub from: Vec<String>,
    pub reasons: BTreeSet<Reason>,
    pub alternatives: Vec<Alternative>,
    /// The confidence before this entry's own reasons.
    ceiling: Confidence,
    /// Reasons carried from inputs, already reflected in `ceiling`.
    inherited: BTreeSet<Reason>,
}

/// A field name to its entry, serialized in key order.
pub type FieldProvenance = BTreeMap<&'static str, ProvenanceEntry>;

impl ProvenanceEntry {
    fn bare(label: Label, ceiling: Confidence) -> Self {
        ProvenanceEntry {
            label,
            confidence: ceiling,
            source: None,
            method: None,
            at_ms: None,
            from: Vec::new(),
            reasons: BTreeSet::new(),
            alternatives: Vec::new(),
            ceiling,
            inherited: BTreeSet::new(),
        }
    }

    /// A value from `source`, at its label's ceiling.
    pub fn new(label: Label, source: &str) -> Self {
        let ceiling = match label {
            Label::Observed | Label::Measured | Label::Calculated => Confidence::High,
            Label::Inferred | Label::Geolocated | Label::Estimated => Confidence::Medium,
            Label::Unknown => Confidence::Unknown,
        };
        let mut e = Self::bare(label, ceiling);
        e.source = Some(source.to_string());
        e
    }

    /// The value is not known.
    pub fn unknown() -> Self {
        Self::bare(Label::Unknown, Confidence::Unknown)
    }

    /// A lookup was tried and failed; the field itself is absent.
    pub fn lookup_failed(source: &str) -> Self {
        Self::new(Label::Unknown, source).reason(Reason::LookupFailed)
    }

    /// A deterministic function of `inputs`: as strong as the weakest
    /// input, inheriting its drop, partial-flow and staleness reasons.
    pub fn calculated(method: &str, inputs: &[(&str, &ProvenanceEntry)]) -> Self {
        let ceiling = inputs
            .iter()
            .map(|(_, e)| e.confidence)
            .min()
            .unwrap_or(Confidence::High);
        let mut e = Self::bare(Label::Calculated, ceiling);
        e.method = Some(method.to_string());
        e.from = inputs.iter().map(|(n, _)| n.to_string()).collect();
        for (_, input) in inputs {
            for r in INHERITED {
                if input.reasons.contains(&r) {
                    e.inherited.insert(r);
                    e.reasons.insert(r);
                }
            }
        }
        e
    }

    pub fn method(mut self, method: &str) -> Self {
        self.method = Some(method.to_string());
        self
    }

    pub fn at(mut self, at_ms: u64) -> Self {
        self.at_ms = Some(at_ms);
        self
    }

    pub fn reason(mut self, reason: Reason) -> Self {
        self.reasons.insert(reason);
        self.recompute();
        self
    }

    /// Sources disagree: keep this value, list the others.
    pub fn conflict(mut self, alternatives: Vec<Alternative>) -> Self {
        self.alternatives = alternatives;
        self.reason(Reason::ConflictingSources)
    }

    /// Adds `stale` when the value is older than `max_age_ms`. An entry
    /// without `at_ms` is as fresh as its event.
    pub fn stale_if(self, now_ms: u64, max_age_ms: u64) -> Self {
        match self.at_ms {
            Some(at) if now_ms.saturating_sub(at) > max_age_ms => self.reason(Reason::Stale),
            _ => self,
        }
    }

    fn recompute(&mut self) {
        let own = self
            .reasons
            .iter()
            .filter(|r| !self.inherited.contains(r))
            .count();
        let mut c = self.ceiling;
        for _ in 0..own {
            c = c.lowered();
        }
        if self.reasons.contains(&Reason::ConflictingSources) {
            c = c.min(Confidence::Low);
        }
        self.confidence = c;
    }

    /// The bare-label form: high confidence from `capture` (the agent's
    /// own capture, the common case) with nothing else. Readers expand a
    /// bare label to `source: "capture"`, so no source is lost.
    fn is_compact(&self) -> bool {
        self.confidence == Confidence::High
            && self.source.as_deref() == Some(COMPACT_SOURCE)
            && self.method.is_none()
            && self.at_ms.is_none()
            && self.from.is_empty()
            && self.reasons.is_empty()
            && self.alternatives.is_empty()
    }
}

impl Serialize for ProvenanceEntry {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if self.is_compact() {
            return self.label.serialize(s);
        }
        let mut m = s.serialize_map(None)?;
        m.serialize_entry("label", &self.label)?;
        m.serialize_entry("confidence", &self.confidence)?;
        if let Some(v) = &self.source {
            m.serialize_entry("source", v)?;
        }
        if let Some(v) = &self.method {
            m.serialize_entry("method", v)?;
        }
        if let Some(v) = &self.at_ms {
            m.serialize_entry("atMs", v)?;
        }
        if !self.from.is_empty() {
            m.serialize_entry("from", &self.from)?;
        }
        if !self.reasons.is_empty() {
            m.serialize_entry("reasons", &self.reasons)?;
        }
        if !self.alternatives.is_empty() {
            m.serialize_entry("alternatives", &self.alternatives)?;
        }
        m.end()
    }
}

/// `PROVENANCE=1` turns per-field provenance on; anything else is off.
/// `enabled` on this process's `PROVENANCE`, read once. For paths that
/// have no other way to get the flag.
/// The source a bare-label (compact) entry stands for.
pub const COMPACT_SOURCE: &str = "capture";

pub fn enabled_from_env() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| enabled(std::env::var("PROVENANCE").ok().as_deref()))
}

pub fn enabled(raw: Option<&str>) -> bool {
    raw == Some("1")
}

/// The wire key of the per-field map.
pub const MAP_KEY: &str = "fieldProvenance";

fn is_container(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Object(_) => true,
        serde_json::Value::Array(a) => !a.is_empty() && a.iter().all(|x| x.is_object()),
        _ => false,
    }
}

fn is_lookup_failed(entry: &serde_json::Value) -> bool {
    entry["reasons"]
        .as_array()
        .is_some_and(|r| r.iter().any(|x| x == "lookup_failed"))
}

/// Test helper: paths that break "every field labelled" (spec "Testing").
/// A field holding an object, or an array of objects, is a container: its
/// objects carry their own maps. Structural fields are skipped entirely.
pub fn uncovered(value: &serde_json::Value, structural: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    walk(value, "$", structural, &mut out);
    out
}

fn walk(v: &serde_json::Value, path: &str, structural: &[&str], out: &mut Vec<String>) {
    match v {
        serde_json::Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                walk(item, &format!("{path}[{i}]"), structural, out);
            }
        }
        serde_json::Value::Object(obj) => {
            let map = obj.get(MAP_KEY).and_then(|m| m.as_object());
            let mut needs_map = false;
            for (k, val) in obj {
                if k == MAP_KEY || structural.contains(&k.as_str()) {
                    continue;
                }
                if is_container(val) {
                    walk(val, &format!("{path}.{k}"), structural, out);
                    continue;
                }
                needs_map = true;
                if map.is_some_and(|m| !m.contains_key(k)) {
                    out.push(format!("{path}.{k}"));
                }
            }
            match map {
                None if needs_map => out.push(path.to_string()),
                None => {}
                Some(m) => {
                    for (k, entry) in m {
                        if !obj.contains_key(k) && !is_lookup_failed(entry) {
                            out.push(format!("{path}.{MAP_KEY}.{k}"));
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

/// Test helper: `v` with every `fieldProvenance` removed, the flag-off form.
#[cfg(test)]
pub(crate) fn stripped(v: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match v {
        Value::Object(o) => Value::Object(
            o.iter()
                .filter(|(k, _)| k.as_str() != MAP_KEY)
                .map(|(k, v)| (k.clone(), stripped(v)))
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(stripped).collect()),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn build(b: &Value) -> ProvenanceEntry {
        if let Some(src) = b.get("lookupFailed") {
            return ProvenanceEntry::lookup_failed(src.as_str().unwrap());
        }
        if b.get("unknown").is_some() {
            return ProvenanceEntry::unknown();
        }
        if let Some(m) = b.get("calculated") {
            let inputs: Vec<(String, ProvenanceEntry)> = b["inputs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| (p[0].as_str().unwrap().to_string(), build(&p[1])))
                .collect();
            let refs: Vec<(&str, &ProvenanceEntry)> =
                inputs.iter().map(|(n, e)| (n.as_str(), e)).collect();
            return ProvenanceEntry::calculated(m.as_str().unwrap(), &refs);
        }
        let label: Label = serde_json::from_value(b["label"].clone()).unwrap();
        let mut e = ProvenanceEntry::new(label, b["source"].as_str().unwrap());
        if let Some(m) = b.get("method") {
            e = e.method(m.as_str().unwrap());
        }
        if let Some(at) = b.get("atMs") {
            e = e.at(at.as_u64().unwrap());
        }
        for r in b
            .get("reasons")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            e = e.reason(serde_json::from_value(r.clone()).unwrap());
        }
        if let Some(alts) = b.get("alternatives") {
            let alts = alts
                .as_array()
                .unwrap()
                .iter()
                .map(|a| Alternative {
                    value: a["value"].clone(),
                    source: a["source"].as_str().unwrap().to_string(),
                    at_ms: a.get("atMs").and_then(Value::as_u64),
                })
                .collect();
            e = e.conflict(alts);
        }
        e
    }

    #[test]
    fn entries_fixture() {
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("../../tests/fixtures/provenance/entries.json"))
                .unwrap();
        for c in cases {
            let got = serde_json::to_value(build(&c["build"])).unwrap();
            assert_eq!(got, c["expected"], "build {}", c["build"]);
        }
    }

    #[test]
    fn confidence_never_below_low_from_reasons() {
        let mut e = ProvenanceEntry::new(Label::Inferred, "x");
        for r in [Reason::Stale, Reason::Heuristic, Reason::SingleSource] {
            e = e.reason(r);
        }
        assert_eq!(e.confidence, Confidence::Low);
        assert!(Confidence::Unknown < Confidence::Low && Confidence::Medium < Confidence::High);
    }

    #[test]
    fn stale_if_uses_at_ms() {
        let e = ProvenanceEntry::new(Label::Geolocated, "geoip:x").at(1_000);
        assert!(e
            .clone()
            .stale_if(1_600, 500)
            .reasons
            .contains(&Reason::Stale));
        assert!(!e
            .clone()
            .stale_if(1_400, 500)
            .reasons
            .contains(&Reason::Stale));
        let undated = ProvenanceEntry::new(Label::Observed, "capture");
        assert!(undated.stale_if(u64::MAX, 1).reasons.is_empty());
    }

    #[test]
    fn enabled_only_for_1() {
        assert!(enabled(Some("1")));
        for raw in [Some("true"), Some(""), Some("0"), None] {
            assert!(!enabled(raw));
        }
    }

    #[test]
    fn uncovered_reports() {
        let structural = ["id"];
        let ok = json!({"id":"x","a":1,"fieldProvenance":{"a":"observed"}});
        assert!(uncovered(&ok, &structural).is_empty());
        let structural_only = json!({"id":"x"});
        assert!(uncovered(&structural_only, &structural).is_empty());
        let missing = json!({"id":"x","a":1,"b":2,"fieldProvenance":{"a":"observed"}});
        assert_eq!(uncovered(&missing, &structural), vec!["$.b"]);
        let extra = json!({"a":1,"fieldProvenance":{"a":"observed","z":"observed"}});
        assert_eq!(uncovered(&extra, &structural), vec!["$.fieldProvenance.z"]);
        let failed = json!({"a":1,"fieldProvenance":{"a":"observed","loc":{"label":"unknown","confidence":"unknown","reasons":["lookup_failed"]}}});
        assert!(uncovered(&failed, &structural).is_empty());
        let no_map = json!({"rows":[{"a":1}]});
        assert_eq!(uncovered(&no_map, &structural), vec!["$.rows[0]"]);
    }
}
