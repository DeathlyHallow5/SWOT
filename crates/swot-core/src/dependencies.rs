//! Offline dependency assessment. Advisory versions are matched only against recorded inventory.

use anyhow::{Context, ensure};
use semver::Version;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_INPUT: usize = 8 * 1024 * 1024;

#[derive(Debug, Serialize)]
pub struct Audit {
    pub components: usize,
    pub skipped_components: usize,
    pub advisories: usize,
    pub skipped_ranges: usize,
    pub matches: Vec<Match>,
}

#[derive(Debug, Serialize)]
pub struct Match {
    pub package: String,
    pub version: String,
    pub advisory: String,
    pub aliases: Vec<String>,
    pub basis: &'static str,
}

#[derive(Deserialize)]
struct CargoLock {
    package: Vec<Package>,
}

#[derive(Deserialize)]
struct Package {
    name: String,
    version: String,
    source: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Bom {
    bom_format: String,
    #[serde(default)]
    components: Vec<Component>,
    metadata: Option<BomMetadata>,
}

#[derive(Deserialize)]
struct BomMetadata {
    component: Option<Component>,
}

#[derive(Deserialize)]
struct Component {
    purl: Option<String>,
    #[serde(default)]
    components: Vec<Component>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Advisories {
    One(Advisory),
    Many(Vec<Advisory>),
}

#[derive(Deserialize)]
struct Advisory {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    withdrawn: Option<String>,
    #[serde(default)]
    affected: Vec<Affected>,
}

#[derive(Deserialize)]
struct Affected {
    package: Option<AdvisoryPackage>,
    #[serde(default)]
    versions: Vec<String>,
    #[serde(default)]
    ranges: Vec<Range>,
}

#[derive(Deserialize)]
struct AdvisoryPackage {
    ecosystem: String,
    name: String,
}

#[derive(Deserialize)]
struct Range {
    #[serde(rename = "type")]
    kind: String,
    events: Vec<BTreeMap<String, String>>,
}

type Inventory = BTreeMap<String, BTreeSet<Version>>;

fn add(inventory: &mut Inventory, name: &str, version: &str) -> bool {
    if name.is_empty()
        || name.len() > 128
        || version.len() > 128
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
    {
        return false;
    }
    let Ok(version) = Version::parse(version) else {
        return false;
    };
    inventory
        .entry(name.to_owned())
        .or_default()
        .insert(version);
    true
}

fn read_inventory(input: &str) -> anyhow::Result<(Inventory, usize)> {
    let mut inventory = Inventory::new();
    let mut skipped = 0;
    if input.trim_start().starts_with('{') {
        let bom: Bom = serde_json::from_str(input).context("invalid CycloneDX JSON")?;
        ensure!(
            bom.bom_format == "CycloneDX",
            "expected a CycloneDX JSON SBOM"
        );
        let mut pending = bom.components;
        pending.extend(bom.metadata.and_then(|m| m.component));
        while let Some(component) = pending.pop() {
            let cargo = component
                .purl
                .as_deref()
                .and_then(|purl| purl.strip_prefix("pkg:cargo/"));
            let supported = cargo
                .filter(|purl| !purl.contains(['?', '#']))
                .and_then(|purl| purl.split_once('@'))
                .is_some_and(|(name, version)| add(&mut inventory, name, version));
            skipped += usize::from(!supported);
            pending.extend(component.components);
        }
    } else {
        let lock: CargoLock = toml::from_str(input).context("invalid Cargo.lock")?;
        for package in lock.package {
            let registry = matches!(
                package.source.as_deref(),
                Some(
                    "registry+https://github.com/rust-lang/crates.io-index"
                        | "sparse+https://index.crates.io/"
                )
            );
            skipped +=
                usize::from(!registry || !add(&mut inventory, &package.name, &package.version));
        }
    }
    Ok((inventory, skipped))
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum EventKind {
    Introduced,
    Fixed,
    LastAffected,
}

struct VersionRange {
    events: Vec<(Option<Version>, EventKind)>,
    limits: Vec<Option<Version>>,
}

impl VersionRange {
    fn parse(range: Range) -> Option<Self> {
        if range.kind != "SEMVER" {
            return None;
        }
        let mut events = Vec::new();
        let mut limits = Vec::new();
        for event in range.events {
            if event.len() != 1 {
                return None;
            }
            let (kind, version) = event.into_iter().next()?;
            match kind.as_str() {
                "introduced" if version == "0" => events.push((None, EventKind::Introduced)),
                "introduced" => {
                    events.push((Some(Version::parse(&version).ok()?), EventKind::Introduced))
                }
                "fixed" => events.push((Some(Version::parse(&version).ok()?), EventKind::Fixed)),
                "last_affected" => events.push((
                    Some(Version::parse(&version).ok()?),
                    EventKind::LastAffected,
                )),
                "limit" if version == "*" => limits.push(None),
                "limit" => limits.push(Some(Version::parse(&version).ok()?)),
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

    fn contains(&self, version: &Version) -> bool {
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
}

fn valid_advisory_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 120
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b':'))
}

/// Analyze a Cargo.lock or CycloneDX JSON inventory using locally supplied OSV records.
pub fn audit(inventory: &str, osv: &str) -> anyhow::Result<Audit> {
    ensure!(
        inventory.len() <= MAX_INPUT && osv.len() <= MAX_INPUT,
        "inputs are limited to 8 MiB each"
    );
    let (inventory, skipped_components) = read_inventory(inventory)?;
    let records =
        match serde_json::from_str::<Advisories>(osv).context("expected an OSV object or array")? {
            Advisories::One(record) => vec![record],
            Advisories::Many(records) => records,
        };
    let mut result = Audit {
        components: inventory.values().map(BTreeSet::len).sum(),
        skipped_components,
        advisories: records.len(),
        skipped_ranges: 0,
        matches: Vec::new(),
    };
    let mut ids = BTreeSet::new();
    for record in records {
        ensure!(
            valid_advisory_id(&record.id) && ids.insert(record.id.clone()),
            "OSV records must have distinct, valid IDs"
        );
        if record.withdrawn.is_some() {
            continue;
        }
        let mut matches = BTreeMap::new();
        for affected in record.affected {
            let Some(package) = affected.package.filter(|p| p.ecosystem == "crates.io") else {
                continue;
            };
            let Some(versions) = inventory.get(&package.name) else {
                continue;
            };
            let exact = affected.versions.into_iter().collect::<BTreeSet<_>>();
            let ranges = affected
                .ranges
                .into_iter()
                .filter_map(|range| {
                    let parsed = VersionRange::parse(range);
                    result.skipped_ranges += usize::from(parsed.is_none());
                    parsed
                })
                .collect::<Vec<_>>();
            for version in versions {
                let name = (package.name.clone(), version.to_string());
                if exact.contains(&name.1) {
                    matches.insert(name, "explicit_version");
                } else if ranges.iter().any(|range| range.contains(version)) {
                    matches.entry(name).or_insert("semver_range");
                }
            }
        }
        let aliases: Vec<_> = record
            .aliases
            .into_iter()
            .filter(|id| valid_advisory_id(id))
            .take(32)
            .collect();
        for ((package, version), basis) in matches {
            ensure!(result.matches.len() < 5_000, "too many dependency matches");
            result.matches.push(Match {
                package,
                version,
                advisory: record.id.clone(),
                aliases: aliases.clone(),
                basis,
            });
        }
    }
    result.matches.sort_by(|a, b| {
        (&a.package, &a.version, &a.advisory).cmp(&(&b.package, &b.version, &b.advisory))
    });
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn checks_lock_versions_and_skips_untrusted_sources_and_withdrawn_advisories() {
        let lock = r#"
          [[package]]
          name = "sample"
          version = "1.1.0"
          source = "registry+https://github.com/rust-lang/crates.io-index"
          [[package]]
          name = "sample"
          version = "1.2.0"
          source = "registry+https://github.com/rust-lang/crates.io-index"
          [[package]]
          name = "sample"
          version = "1.0.5"
          source = "registry+https://example.test/other-index"
          [[package]]
          name = "sample"
          version = "1.0.1"
          source = "git+https://example.test/sample"
        "#;
        let osv = json!([
            {"id":"TEST-001","aliases":["TEST-ALIAS-001"],"affected":[{
                "package":{"ecosystem":"crates.io","name":"sample"},
                "ranges":[
                    {"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.0"}]},
                    {"type":"GIT","events":[{"introduced":"0"}]}
                ]
            }]},
            {"id":"TEST-002","withdrawn":"2026-01-01T00:00:00Z","affected":[{
                "package":{"ecosystem":"crates.io","name":"sample"},"versions":["1.2.0"]
            }]}
        ]);
        let result = audit(lock, &osv.to_string()).unwrap();
        assert_eq!(result.components, 2);
        assert_eq!(result.skipped_components, 2);
        assert_eq!(result.skipped_ranges, 1);
        assert_eq!(result.matches.len(), 1);
        assert_eq!(result.matches[0].version, "1.1.0");
        assert_eq!(result.matches[0].basis, "semver_range");
        assert_eq!(result.matches[0].aliases, ["TEST-ALIAS-001"]);
    }

    #[test]
    fn reads_nested_cargo_components_and_checks_exact_and_inclusive_versions() {
        let inventory = json!({"bomFormat":"CycloneDX","components":[
            {"purl":"pkg:cargo/test@1.2.1","components":[{"purl":"pkg:cargo/test@1.2.2"}]},
            {"purl":"pkg:cargo/test@1.2.3"},
            {"purl":"pkg:npm/test@1.2.1"}
        ]});
        let osv = json!({"id":"TEST-003","affected":[{
            "package":{"ecosystem":"crates.io","name":"test"},
            "versions":["1.2.1"],
            "ranges":[{"type":"SEMVER","events":[{"last_affected":"1.2.2"},{"introduced":"1.2.2"}]}]
        }]});
        let result = audit(&inventory.to_string(), &osv.to_string()).unwrap();
        assert_eq!(result.skipped_components, 1);
        assert_eq!(result.matches.len(), 2);
        assert_eq!(result.matches[0].basis, "explicit_version");
        assert_eq!(result.matches[1].version, "1.2.2");
    }
}
