//! Local advisory catalogue in OSV format, shared by the dependency audit and the technology
//! correlation module. Records are read from files the operator supplies; nothing here contacts
//! a network service.
//!
//! Besides the public OSV ecosystems (`npm`, `crates.io`, `Go`, `Maven`, …) the catalogue accepts
//! the private ecosystem `Adrenaline`, whose package names are technology names as Adrenaline fingerprints
//! them (`nginx`, `WordPress`). Operators use it for products that no public ecosystem tracks.

use crate::model::Severity;
use anyhow::{Context, ensure};
use semver::Version;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

/// Largest advisory or product file accepted.
pub const MAX_INPUT: usize = 8 * 1024 * 1024;

/// Private ecosystem whose package names are Adrenaline technology names.
pub const ADRENALINE_ECOSYSTEM: &str = "Adrenaline";

pub const DEFAULT_PRODUCTS: &str = include_str!("../advisories/products.toml");

#[derive(Deserialize)]
#[serde(untagged)]
enum Input {
    One(RawRecord),
    Many(Vec<RawRecord>),
}

#[derive(Deserialize)]
struct RawRecord {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    summary: String,
    withdrawn: Option<String>,
    #[serde(default)]
    affected: Vec<RawAffected>,
    #[serde(default)]
    severity: Vec<RawSeverity>,
    #[serde(default)]
    references: Vec<RawReference>,
    database_specific: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct RawSeverity {
    #[serde(rename = "type")]
    kind: String,
    score: String,
}

#[derive(Deserialize)]
struct RawReference {
    url: String,
}

#[derive(Deserialize)]
struct RawAffected {
    package: Option<RawPackage>,
    #[serde(default)]
    versions: Vec<String>,
    #[serde(default)]
    ranges: Vec<RawRange>,
}

#[derive(Deserialize)]
struct RawPackage {
    ecosystem: String,
    name: String,
}

#[derive(Deserialize)]
struct RawRange {
    #[serde(rename = "type")]
    kind: String,
    events: Vec<BTreeMap<String, String>>,
}

/// One OSV record after validation.
#[derive(Debug, Clone)]
pub struct Record {
    pub id: String,
    pub aliases: Vec<String>,
    pub summary: String,
    pub withdrawn: bool,
    /// CVSS v3 vector string from the record's `severity` list, when present.
    pub cvss: Option<String>,
    /// CWE identifiers from `database_specific.cwe_ids`, when present.
    pub cwes: Vec<String>,
    /// Severity word from `database_specific.severity`, when present.
    pub severity_hint: Option<String>,
    /// HTTPS reference URLs, at most eight.
    pub references: Vec<String>,
    pub affected: Vec<Affected>,
}

impl Record {
    /// First CVE among the id and aliases.
    pub fn cve(&self) -> Option<&str> {
        std::iter::once(self.id.as_str())
            .chain(self.aliases.iter().map(String::as_str))
            .find(|id| id.starts_with("CVE-"))
    }

    /// Severity from the CVSS base score, else from the database's severity word, else medium.
    pub fn severity(&self) -> Severity {
        if let Some(score) = self.cvss.as_deref().and_then(cvss3_base_score) {
            return severity_for_score(score);
        }
        match self
            .severity_hint
            .as_deref()
            .map(str::to_ascii_uppercase)
            .as_deref()
        {
            Some("CRITICAL") => Severity::Critical,
            Some("HIGH") => Severity::High,
            Some("MODERATE" | "MEDIUM") => Severity::Medium,
            Some("LOW") => Severity::Low,
            _ => Severity::Medium,
        }
    }
}

/// One affected package of a record.
#[derive(Debug, Clone)]
pub struct Affected {
    pub ecosystem: String,
    pub name: String,
    pub versions: BTreeSet<String>,
    pub ranges: Vec<VersionRange>,
    /// Ranges of a type or shape Adrenaline cannot evaluate.
    pub skipped_ranges: usize,
}

/// A match of one version against one record.
#[derive(Debug)]
pub struct Hit<'a> {
    pub record: &'a Record,
    pub ecosystem: &'a str,
    pub package: &'a str,
    pub basis: &'static str,
    /// Smallest fixed version above the matched one, when the range names one.
    pub fixed: Option<Version>,
}

#[derive(Debug, Default)]
pub struct Catalogue {
    records: Vec<Record>,
    index: BTreeMap<(String, String), Vec<usize>>,
}

fn index_key(ecosystem: &str, name: &str) -> (String, String) {
    if ecosystem == ADRENALINE_ECOSYSTEM {
        (ecosystem.to_owned(), name.to_ascii_lowercase())
    } else {
        (ecosystem.to_owned(), name.to_owned())
    }
}

pub fn valid_advisory_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 120
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b':'))
}

impl Catalogue {
    /// Parse an OSV object or array. IDs must be valid and distinct within the input.
    pub fn parse(json: &str) -> anyhow::Result<Self> {
        ensure!(
            json.len() <= MAX_INPUT,
            "advisory input is limited to {MAX_INPUT} bytes"
        );
        let raw =
            match serde_json::from_str::<Input>(json).context("expected an OSV object or array")? {
                Input::One(record) => vec![record],
                Input::Many(records) => records,
            };
        let mut catalogue = Self::default();
        for record in raw {
            ensure!(
                valid_advisory_id(&record.id) && !catalogue.contains(&record.id),
                "OSV records must have distinct, valid IDs"
            );
            catalogue.push(convert(record));
        }
        Ok(catalogue)
    }

    /// Add every record of `other` whose id is new. Returns how many were ignored as duplicates.
    pub fn merge(&mut self, other: Catalogue) -> usize {
        let mut duplicates = 0;
        for record in other.records {
            if self.contains(&record.id) {
                duplicates += 1;
            } else {
                self.push(record);
            }
        }
        duplicates
    }

    fn push(&mut self, record: Record) {
        let at = self.records.len();
        for affected in &record.affected {
            self.index
                .entry(index_key(&affected.ecosystem, &affected.name))
                .or_default()
                .push(at);
        }
        self.records.push(record);
    }

    pub fn contains(&self, id: &str) -> bool {
        self.records.iter().any(|r| r.id == id)
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn withdrawn(&self) -> usize {
        self.records.iter().filter(|r| r.withdrawn).count()
    }

    /// Distinct ecosystems named by affected packages.
    pub fn ecosystems(&self) -> BTreeSet<&str> {
        self.index.keys().map(|(e, _)| e.as_str()).collect()
    }

    /// Distinct affected packages.
    pub fn packages(&self) -> usize {
        self.index.len()
    }

    pub fn has_package(&self, ecosystem: &str, name: &str) -> bool {
        self.index.contains_key(&index_key(ecosystem, name))
    }

    /// Affected entries for one package across all records, with their record.
    pub fn affected(&self, ecosystem: &str, name: &str) -> Vec<(&Record, &Affected)> {
        let key = index_key(ecosystem, name);
        let Some(ids) = self.index.get(&key) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for &i in ids {
            let record = &self.records[i];
            for affected in &record.affected {
                if index_key(&affected.ecosystem, &affected.name) == key {
                    out.push((record, affected));
                }
            }
        }
        out
    }

    /// Records that list `version` of `name` as affected. Withdrawn records never match.
    pub fn matches(&self, ecosystem: &str, name: &str, version: &Version) -> Vec<Hit<'_>> {
        let mut hits: Vec<Hit<'_>> = Vec::new();
        for (record, affected) in self.affected(ecosystem, name) {
            if record.withdrawn || hits.iter().any(|h| h.record.id == record.id) {
                continue;
            }
            let hit = if affected.versions.contains(&version.to_string()) {
                Some(("explicit_version", None))
            } else {
                affected
                    .ranges
                    .iter()
                    .find(|range| range.contains(version))
                    .map(|range| ("semver_range", range.fixed_after(version)))
            };
            if let Some((basis, fixed)) = hit {
                hits.push(Hit {
                    record,
                    ecosystem: &affected.ecosystem,
                    package: &affected.name,
                    basis,
                    fixed,
                });
            }
        }
        hits
    }
}

fn convert(raw: RawRecord) -> Record {
    let specific = raw.database_specific.as_ref();
    let cwes = specific
        .and_then(|v| v.get("cwe_ids"))
        .and_then(|v| v.as_array())
        .map(|ids| {
            ids.iter()
                .filter_map(|v| v.as_str())
                .filter(|id| id.starts_with("CWE-") && id.len() <= 16)
                .take(8)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let severity_hint = specific
        .and_then(|v| v.get("severity"))
        .and_then(|v| v.as_str())
        .filter(|s| s.len() <= 16)
        .map(str::to_owned);
    let cvss = raw
        .severity
        .iter()
        .find(|s| s.kind.starts_with("CVSS_V3") && s.score.len() <= 128)
        .map(|s| s.score.clone());
    let references = raw
        .references
        .into_iter()
        .map(|r| r.url)
        .filter(|u| u.starts_with("https://") && u.len() <= 512 && !u.contains(char::is_whitespace))
        .take(8)
        .collect();
    let affected = raw
        .affected
        .into_iter()
        .filter_map(|a| {
            let package = a.package?;
            if package.ecosystem.is_empty()
                || package.ecosystem.len() > 64
                || package.name.is_empty()
                || package.name.len() > 256
            {
                return None;
            }
            let mut skipped_ranges = 0;
            let ranges = a
                .ranges
                .into_iter()
                .filter_map(|range| {
                    let parsed = VersionRange::parse(range);
                    skipped_ranges += usize::from(parsed.is_none());
                    parsed
                })
                .collect();
            Some(Affected {
                ecosystem: package.ecosystem,
                name: package.name,
                versions: a.versions.into_iter().collect(),
                ranges,
                skipped_ranges,
            })
        })
        .collect();
    Record {
        id: raw.id,
        aliases: raw
            .aliases
            .into_iter()
            .filter(|id| valid_advisory_id(id))
            .take(32)
            .collect(),
        summary: raw.summary.chars().take(400).collect(),
        withdrawn: raw.withdrawn.is_some(),
        cvss,
        cwes,
        severity_hint,
        references,
        affected,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum EventKind {
    Introduced,
    Fixed,
    LastAffected,
}

/// An OSV `SEMVER` range, or an `ECOSYSTEM` range whose boundaries read as versions.
#[derive(Debug, Clone)]
pub struct VersionRange {
    events: Vec<(Option<Version>, EventKind)>,
    limits: Vec<Option<Version>>,
}

impl VersionRange {
    fn parse(range: RawRange) -> Option<Self> {
        let parse: fn(&str) -> Option<Version> = match range.kind.as_str() {
            "SEMVER" => |v| Version::parse(v).ok(),
            // Ecosystem ordering is approximated by semantic versioning.
            "ECOSYSTEM" => lenient_version,
            _ => return None,
        };
        let mut events = Vec::new();
        let mut limits = Vec::new();
        for event in range.events {
            if event.len() != 1 {
                return None;
            }
            let (kind, version) = event.into_iter().next()?;
            match kind.as_str() {
                "introduced" if version == "0" => events.push((None, EventKind::Introduced)),
                "introduced" => events.push((Some(parse(&version)?), EventKind::Introduced)),
                "fixed" => events.push((Some(parse(&version)?), EventKind::Fixed)),
                "last_affected" => events.push((Some(parse(&version)?), EventKind::LastAffected)),
                "limit" if version == "*" => limits.push(None),
                "limit" => limits.push(Some(parse(&version)?)),
                _ => return None,
            }
        }
        let has = |kind| events.iter().any(|(_, k)| *k == kind);
        if !has(EventKind::Introduced) || has(EventKind::Fixed) && has(EventKind::LastAffected) {
            return None;
        }
        events.sort_by(|(a, ak), (b, bk)| {
            match (a, b) {
                (Some(a), Some(b)) => a.cmp_precedence(b),
                _ => a.cmp(b),
            }
            .then_with(|| ak.cmp(bk))
        });
        Some(Self { events, limits })
    }

    pub fn contains(&self, version: &Version) -> bool {
        if !self.limits.is_empty()
            && !self.limits.iter().any(|limit| {
                limit
                    .as_ref()
                    .is_none_or(|limit| version.cmp_precedence(limit).is_lt())
            })
        {
            return false;
        }
        self.events
            .iter()
            .fold(false, |affected, (boundary, kind)| {
                let order = boundary
                    .as_ref()
                    .map(|boundary| version.cmp_precedence(boundary));
                match (kind, order) {
                    (
                        EventKind::Introduced,
                        None | Some(std::cmp::Ordering::Equal | std::cmp::Ordering::Greater),
                    ) => true,
                    (
                        EventKind::Fixed,
                        Some(std::cmp::Ordering::Equal | std::cmp::Ordering::Greater),
                    )
                    | (EventKind::LastAffected, Some(std::cmp::Ordering::Greater)) => false,
                    _ => affected,
                }
            })
    }

    /// Smallest `fixed` boundary above `version`.
    pub fn fixed_after(&self, version: &Version) -> Option<Version> {
        self.events
            .iter()
            .filter(|(_, kind)| *kind == EventKind::Fixed)
            .filter_map(|(boundary, _)| boundary.as_ref())
            .find(|fixed| fixed.cmp_precedence(version).is_gt())
            .cloned()
    }
}

/// Read a version as fingerprints report them: an optional `v`, one to four numeric components
/// and an optional pre-release or build suffix. Missing components are zero; a fourth is dropped.
pub fn lenient_version(text: &str) -> Option<Version> {
    let text = text.trim();
    let text = text.strip_prefix(['v', 'V']).unwrap_or(text);
    if text.is_empty() || text.len() > 64 {
        return None;
    }
    if let Ok(version) = Version::parse(text) {
        return Some(version);
    }
    let split = text.find(['-', '+']).unwrap_or(text.len());
    let (core, suffix) = text.split_at(split);
    let mut parts: Vec<&str> = core.split('.').collect();
    if parts.is_empty()
        || parts.len() > 4
        || !parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 10 && p.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    parts.truncate(3);
    while parts.len() < 3 {
        parts.push("0");
    }
    Version::parse(&format!("{}{suffix}", parts.join("."))).ok()
}

/// CVSS v3.0 / v3.1 base score from a vector string, per the specification's formula.
pub fn cvss3_base_score(vector: &str) -> Option<f64> {
    let mut parts = vector.split('/');
    if !matches!(parts.next()?, "CVSS:3.0" | "CVSS:3.1") {
        return None;
    }
    let mut metrics = BTreeMap::new();
    for part in parts {
        let (name, value) = part.split_once(':')?;
        metrics.insert(name, value);
    }
    let get = |name: &str| metrics.get(name).copied();
    let av = match get("AV")? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.2,
        _ => return None,
    };
    let ac = match get("AC")? {
        "L" => 0.77,
        "H" => 0.44,
        _ => return None,
    };
    let changed = match get("S")? {
        "U" => false,
        "C" => true,
        _ => return None,
    };
    let pr = match (get("PR")?, changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    };
    let ui = match get("UI")? {
        "N" => 0.85,
        "R" => 0.62,
        _ => return None,
    };
    let impact_of = |name: &str| -> Option<f64> {
        match get(name)? {
            "H" => Some(0.56),
            "L" => Some(0.22),
            "N" => Some(0.0),
            _ => None,
        }
    };
    let (c, i, a) = (impact_of("C")?, impact_of("I")?, impact_of("A")?);
    let iss: f64 = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a);
    let impact: f64 = if changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let exploitability: f64 = 8.22 * av * ac * pr * ui;
    let score: f64 = if changed {
        1.08 * (impact + exploitability)
    } else {
        impact + exploitability
    };
    Some(round_up(score.min(10.0)))
}

/// CVSS v3.1 "Roundup": smallest number with one decimal that is not below `value`.
fn round_up(value: f64) -> f64 {
    let scaled = (value * 100_000.0).round() as i64;
    if scaled % 10_000 == 0 {
        scaled as f64 / 100_000.0
    } else {
        (scaled / 10_000 + 1) as f64 / 10.0
    }
}

pub fn severity_for_score(score: f64) -> Severity {
    if score >= 9.0 {
        Severity::Critical
    } else if score >= 7.0 {
        Severity::High
    } else if score >= 4.0 {
        Severity::Medium
    } else if score > 0.0 {
        Severity::Low
    } else {
        Severity::Info
    }
}

#[derive(Deserialize)]
struct ProductsFile {
    product: Vec<Product>,
}

/// A fingerprinted technology and the advisory packages that track it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Product {
    /// Technology name as the fingerprint or signature reports it.
    pub name: String,
    /// `ecosystem:package`, for example `npm:jquery` or `Maven:org.apache.solr:solr-core`.
    pub packages: Vec<String>,
}

/// Technology name → advisory packages. Lookups are case-insensitive.
#[derive(Debug, Default, Clone)]
pub struct Products(BTreeMap<String, Vec<(String, String)>>);

impl Products {
    pub fn parse(toml_src: &str) -> anyhow::Result<Self> {
        ensure!(
            toml_src.len() <= MAX_INPUT,
            "product file is limited to {MAX_INPUT} bytes"
        );
        let file: ProductsFile = toml::from_str(toml_src)?;
        let mut map: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
        for product in file.product {
            ensure!(
                !product.name.trim().is_empty() && product.name.len() <= 100,
                "product names must be 1–100 characters"
            );
            let entry = map.entry(product.name.to_ascii_lowercase()).or_default();
            for spec in product.packages {
                let (ecosystem, name) = spec
                    .split_once(':')
                    .filter(|(e, n)| !e.is_empty() && !n.is_empty() && *e != ADRENALINE_ECOSYSTEM)
                    .with_context(|| {
                        format!("{}: package {spec:?} must be ecosystem:name", product.name)
                    })?;
                let pair = (ecosystem.to_owned(), name.to_owned());
                if !entry.contains(&pair) {
                    entry.push(pair);
                }
            }
        }
        Ok(Self(map))
    }

    pub fn builtin() -> Self {
        Self::parse(DEFAULT_PRODUCTS).expect("built-in product map is valid")
    }

    /// Add the packages of `other`; existing technologies gain packages, new ones are added.
    pub fn extend(&mut self, other: Products) {
        for (name, packages) in other.0 {
            let entry = self.0.entry(name).or_default();
            for pair in packages {
                if !entry.contains(&pair) {
                    entry.push(pair);
                }
            }
        }
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Technology names in the map.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }

    /// Advisory packages for a technology: the mapped ones plus the `Adrenaline` ecosystem entry.
    pub fn lookup(&self, technology: &str) -> Vec<(String, String)> {
        let mut out = vec![(ADRENALINE_ECOSYSTEM.to_owned(), technology.to_owned())];
        if let Some(mapped) = self.0.get(&technology.to_ascii_lowercase()) {
            out.extend(mapped.iter().cloned());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn lenient_versions_pad_and_drop_components() {
        assert_eq!(lenient_version("1.18.0").unwrap().to_string(), "1.18.0");
        assert_eq!(lenient_version("v2.4").unwrap().to_string(), "2.4.0");
        assert_eq!(lenient_version("10").unwrap().to_string(), "10.0.0");
        assert_eq!(lenient_version("8.5.2.1").unwrap().to_string(), "8.5.2");
        assert_eq!(
            lenient_version("1.2-beta").unwrap().to_string(),
            "1.2.0-beta"
        );
        assert!(lenient_version("").is_none());
        assert!(lenient_version("latest").is_none());
        assert!(lenient_version("1..2").is_none());
    }

    #[test]
    fn cvss_scores_follow_the_specification_examples() {
        assert_eq!(
            cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            Some(9.8)
        );
        assert_eq!(
            cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
            Some(6.1)
        );
        assert_eq!(
            cvss3_base_score("CVSS:3.0/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"),
            Some(1.8)
        );
        assert_eq!(
            cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
            Some(0.0)
        );
        assert_eq!(cvss3_base_score("CVSS:4.0/AV:N/AC:L"), None);
        assert_eq!(cvss3_base_score("CVSS:3.1/AV:X"), None);
        assert_eq!(severity_for_score(9.8), Severity::Critical);
        assert_eq!(severity_for_score(6.1), Severity::Medium);
        assert_eq!(severity_for_score(0.0), Severity::Info);
    }

    fn sample() -> Catalogue {
        Catalogue::parse(
            &json!([
                {
                    "id": "TEST-0001",
                    "aliases": ["CVE-0000-0001", "bad id!"],
                    "summary": "Synthetic record",
                    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"}],
                    "database_specific": {"cwe_ids": ["CWE-79"], "severity": "MODERATE"},
                    "references": [{"type": "WEB", "url": "http://insecure.test/"}, {"type": "WEB", "url": "https://example.test/advisory"}],
                    "affected": [{
                        "package": {"ecosystem": "npm", "name": "sample"},
                        "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.4.0"}, {"introduced": "2.0.0"}, {"fixed": "2.1.0"}]}]
                    }]
                },
                {
                    "id": "TEST-0002",
                    "withdrawn": "2026-01-01T00:00:00Z",
                    "affected": [{"package": {"ecosystem": "npm", "name": "sample"}, "versions": ["1.2.0"]}]
                },
                {
                    "id": "TEST-0003",
                    "database_specific": {"severity": "HIGH"},
                    "affected": [{
                        "package": {"ecosystem": "Adrenaline", "name": "nginx"},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.17"}, {"fixed": "1.18.1"}]}, {"type": "GIT", "events": [{"introduced": "0"}]}]
                    }]
                }
            ])
            .to_string(),
        )
        .unwrap()
    }

    #[test]
    fn parses_records_and_matches_versions() {
        let catalogue = sample();
        assert_eq!(catalogue.len(), 3);
        assert_eq!(catalogue.withdrawn(), 1);
        assert_eq!(catalogue.packages(), 2);
        let hits = catalogue.matches("npm", "sample", &Version::parse("1.2.0").unwrap());
        assert_eq!(hits.len(), 1, "withdrawn records never match");
        let hit = &hits[0];
        assert_eq!(hit.record.id, "TEST-0001");
        assert_eq!(hit.basis, "semver_range");
        assert_eq!(hit.fixed.as_ref().unwrap().to_string(), "1.4.0");
        assert_eq!(hit.record.cve(), Some("CVE-0000-0001"));
        assert_eq!(hit.record.aliases, ["CVE-0000-0001"]);
        assert_eq!(hit.record.cwes, ["CWE-79"]);
        assert_eq!(hit.record.references, ["https://example.test/advisory"]);
        assert_eq!(hit.record.severity(), Severity::Medium);
        assert!(
            catalogue
                .matches("npm", "sample", &Version::parse("1.4.0").unwrap())
                .is_empty()
        );
        let second = catalogue.matches("npm", "sample", &Version::parse("2.0.5").unwrap());
        assert_eq!(second[0].fixed.as_ref().unwrap().to_string(), "2.1.0");
    }

    #[test]
    fn adrenaline_ecosystem_is_case_insensitive_and_uses_ecosystem_ranges() {
        let catalogue = sample();
        let hits = catalogue.matches("Adrenaline", "Nginx", &lenient_version("1.18.0").unwrap());
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].record.severity(), Severity::High);
        assert_eq!(hits[0].record.affected[0].skipped_ranges, 1);
        assert!(
            catalogue
                .matches("Adrenaline", "nginx", &lenient_version("1.18.1").unwrap())
                .is_empty()
        );
        assert!(
            catalogue
                .matches("npm", "Sample", &Version::parse("1.2.0").unwrap())
                .is_empty(),
            "public ecosystems keep exact names"
        );
    }

    #[test]
    fn rejects_bad_ids_and_merges_without_duplicates() {
        assert!(Catalogue::parse(r#"{"id":"bad id"}"#).is_err());
        assert!(Catalogue::parse(r#"[{"id":"A"},{"id":"A"}]"#).is_err());
        let mut first = Catalogue::parse(r#"[{"id":"A"},{"id":"B"}]"#).unwrap();
        let second = Catalogue::parse(r#"[{"id":"B"},{"id":"C"}]"#).unwrap();
        assert_eq!(first.merge(second), 1);
        assert_eq!(first.len(), 3);
    }

    #[test]
    fn builtin_products_map_to_public_packages() {
        let products = Products::builtin();
        assert!(products.len() >= 20);
        let jquery = products.lookup("jQuery");
        assert_eq!(jquery[0], ("Adrenaline".to_owned(), "jQuery".to_owned()));
        assert!(jquery.contains(&("npm".to_owned(), "jquery".to_owned())));
        assert_eq!(products.lookup("Unknown thing").len(), 1);
        assert!(Products::parse("[[product]]\nname='x'\npackages=['nocolon']\n").is_err());
        assert!(Products::parse("[[product]]\nname='x'\npackages=['Adrenaline:x']\n").is_err());
    }
}
