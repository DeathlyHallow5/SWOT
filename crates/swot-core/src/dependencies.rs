//! Offline dependency assessment. Advisory versions are matched only against recorded inventory.

use anyhow::{Context, ensure};
use percent_encoding::percent_decode_str;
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
    pub ecosystem: &'static str,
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
#[serde(untagged)]
enum JsonInventory {
    Bom(Bom),
    Npm(NpmLock),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NpmLock {
    lockfile_version: u32,
    packages: BTreeMap<String, NpmPackage>,
}

#[derive(Deserialize)]
struct NpmPackage {
    name: Option<String>,
    version: Option<String>,
    resolved: Option<String>,
    #[serde(default)]
    link: bool,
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

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Ecosystem {
    Cargo,
    Npm,
}

impl Ecosystem {
    fn from_osv(name: &str) -> Option<Self> {
        match name {
            "crates.io" => Some(Self::Cargo),
            "npm" => Some(Self::Npm),
            _ => None,
        }
    }

    fn osv_name(self) -> &'static str {
        match self {
            Self::Cargo => "crates.io",
            Self::Npm => "npm",
        }
    }
}

type Inventory = BTreeMap<Ecosystem, BTreeMap<String, BTreeSet<Version>>>;

fn valid_name(ecosystem: Ecosystem, name: &str) -> bool {
    if name.is_empty() || name.len() > 214 {
        return false;
    }
    let valid_segment = |segment: &str| {
        !segment.is_empty()
            && !segment.starts_with('.')
            && segment.bytes().all(|c| {
                c.is_ascii_alphanumeric()
                    || matches!(c, b'_' | b'-')
                    || ecosystem == Ecosystem::Npm && matches!(c, b'.' | b'~')
            })
    };
    if ecosystem == Ecosystem::Npm
        && let Some(scoped) = name.strip_prefix('@')
    {
        return scoped
            .split_once('/')
            .is_some_and(|(scope, package)| valid_segment(scope) && valid_segment(package));
    }
    valid_segment(name)
}

fn add(inventory: &mut Inventory, ecosystem: Ecosystem, name: &str, version: &str) -> bool {
    if !valid_name(ecosystem, name) || version.len() > 128 {
        return false;
    }
    let Ok(version) = Version::parse(version) else {
        return false;
    };
    inventory
        .entry(ecosystem)
        .or_default()
        .entry(name.to_owned())
        .or_default()
        .insert(version);
    true
}

fn add_purl(inventory: &mut Inventory, purl: &str) -> Option<()> {
    let (kind, path) = purl.strip_prefix("pkg:")?.split_once('/')?;
    let ecosystem = match kind {
        "cargo" => Ecosystem::Cargo,
        "npm" => Ecosystem::Npm,
        _ => return None,
    };
    if path.contains(['?', '#']) {
        return None;
    }
    let (name, version) = path.rsplit_once('@')?;
    let name = percent_decode_str(name).decode_utf8().ok()?;
    let version = percent_decode_str(version).decode_utf8().ok()?;
    add(inventory, ecosystem, &name, &version).then_some(())
}

fn add_npm_package(inventory: &mut Inventory, path: &str, package: NpmPackage) -> Option<()> {
    if package.link {
        return None;
    }
    let installed_name = path
        .strip_prefix("node_modules/")
        .map(|p| p.rsplit("/node_modules/").next().unwrap_or(p))
        .or_else(|| path.rsplit_once("/node_modules/").map(|(_, name)| name))?;
    let name = package.name.as_deref().unwrap_or(installed_name);
    let version = package.version.as_deref()?;
    let resolved = url::Url::parse(package.resolved.as_deref()?).ok()?;
    if resolved.scheme() != "https"
        || resolved.host_str() != Some("registry.npmjs.org")
        || resolved.port().is_some()
        || !resolved.username().is_empty()
        || resolved.password().is_some()
        || resolved.query().is_some()
        || resolved.fragment().is_some()
    {
        return None;
    }
    let (registry_name, tarball) = resolved.path().strip_prefix('/')?.rsplit_once("/-/")?;
    let registry_name = percent_decode_str(registry_name).decode_utf8().ok()?;
    let tarball = percent_decode_str(tarball).decode_utf8().ok()?;
    let short_name = name.rsplit('/').next()?;
    if registry_name != name || tarball != format!("{short_name}-{version}.tgz") {
        return None;
    }
    add(inventory, Ecosystem::Npm, name, version).then_some(())
}

fn read_inventory(input: &str) -> anyhow::Result<(Inventory, usize)> {
    let mut inventory = Inventory::new();
    let mut skipped = 0;
    if input.trim_start().starts_with('{') {
        match serde_json::from_str::<JsonInventory>(input)
            .context("expected CycloneDX JSON or a package-lock.json with a packages map")?
        {
            JsonInventory::Bom(bom) => {
                ensure!(
                    bom.bom_format == "CycloneDX",
                    "expected a CycloneDX JSON SBOM"
                );
                let mut pending = bom.components;
                pending.extend(bom.metadata.and_then(|m| m.component));
                while let Some(component) = pending.pop() {
                    let supported = component
                        .purl
                        .as_deref()
                        .and_then(|purl| add_purl(&mut inventory, purl));
                    skipped += usize::from(supported.is_none());
                    pending.extend(component.components);
                }
            }
            JsonInventory::Npm(lock) => {
                ensure!(
                    matches!(lock.lockfile_version, 2 | 3),
                    "expected npm lockfile version 2 or 3"
                );
                for (path, package) in lock.packages {
                    if !path.is_empty() {
                        skipped +=
                            usize::from(add_npm_package(&mut inventory, &path, package).is_none());
                    }
                }
            }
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
            skipped += usize::from(
                !registry
                    || !add(
                        &mut inventory,
                        Ecosystem::Cargo,
                        &package.name,
                        &package.version,
                    ),
            );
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

/// Analyze a Cargo.lock, npm lockfile or CycloneDX inventory with locally supplied OSV records.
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
        components: inventory
            .values()
            .flat_map(|packages| packages.values())
            .map(BTreeSet::len)
            .sum(),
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
            let Some(package) = affected.package else {
                continue;
            };
            let Some(ecosystem) = Ecosystem::from_osv(&package.ecosystem) else {
                continue;
            };
            let Some(versions) = inventory
                .get(&ecosystem)
                .and_then(|packages| packages.get(&package.name))
            else {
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
                let name = (ecosystem, package.name.clone(), version.to_string());
                if exact.contains(&name.2) {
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
        for ((ecosystem, package, version), basis) in matches {
            ensure!(result.matches.len() < 5_000, "too many dependency matches");
            result.matches.push(Match {
                ecosystem: ecosystem.osv_name(),
                package,
                version,
                advisory: record.id.clone(),
                aliases: aliases.clone(),
                basis,
            });
        }
    }
    result.matches.sort_by(|a, b| {
        (a.ecosystem, &a.package, &a.version, &a.advisory).cmp(&(
            b.ecosystem,
            &b.package,
            &b.version,
            &b.advisory,
        ))
    });
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn checks_npm_aliases_nested_packages_and_registry_identity() {
        let lock = json!({"lockfileVersion":3,"packages":{
            "":{"name":"workspace","version":"1.0.0"},
            "node_modules/alias":{"name":"@scope/sample","version":"1.2.0","resolved":"https://registry.npmjs.org/@scope/sample/-/sample-1.2.0.tgz"},
            "node_modules/example/node_modules/@scope/sample":{"version":"1.2.0","resolved":"https://registry.npmjs.org/%40scope%2Fsample/-/sample-1.2.0.tgz"},
            "node_modules/@scope/sample":{"version":"1.3.0","resolved":"https://registry.npmjs.org/@scope/sample/-/sample-1.3.0.tgz"},
            "node_modules/unrelated":{"version":"1.2.0","resolved":"https://registry.npmjs.org/@scope/sample/-/sample-1.2.0.tgz"},
            "node_modules/wrong-version":{"name":"@scope/sample","version":"1.2.2","resolved":"https://registry.npmjs.org/@scope/sample/-/sample-1.3.0.tgz"},
            "node_modules/external":{"version":"1.2.0","resolved":"https://registry.npmjs.org.example.test/external/-/external-1.2.0.tgz"},
            "node_modules/local":{"link":true,"resolved":"packages/local"}
        }});
        let osv = json!({"id":"TEST-NPM","affected":[{
            "package":{"ecosystem":"npm","name":"@scope/sample"},
            "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.3.0"}]}]
        }]});
        let result = audit(&lock.to_string(), &osv.to_string()).unwrap();
        assert_eq!(result.components, 2);
        assert_eq!(result.skipped_components, 4);
        assert_eq!(result.matches.len(), 1);
        assert_eq!(result.matches[0].ecosystem, "npm");
        assert_eq!(result.matches[0].package, "@scope/sample");
        assert_eq!(result.matches[0].version, "1.2.0");
    }

    #[test]
    fn separates_identically_named_packages_in_mixed_sboms() {
        let bom = json!({"bomFormat":"CycloneDX","components":[
            {"purl":"pkg:cargo/example@1.2.0"},
            {"purl":"pkg:npm/example@1.2.0"},
            {"purl":"pkg:npm/%40scope/example@1.2.0"},
            {"purl":"pkg:npm/@scope/example@1.2.0"},
        ]});
        let advisory = json!({"id":"TEST-MIXED","affected":[
            {"package":{"ecosystem":"npm","name":"example"},"versions":["1.2.0"]},
            {"package":{"ecosystem":"npm","name":"@scope/example"},"versions":["1.2.0"]}
        ]});
        let result = audit(&bom.to_string(), &advisory.to_string()).unwrap();
        assert_eq!(result.components, 3);
        assert_eq!(result.matches.len(), 2);
        assert!(
            result
                .matches
                .iter()
                .all(|finding| finding.ecosystem == "npm")
        );
    }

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
            {"purl":"pkg:pypi/test@1.2.1"}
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
