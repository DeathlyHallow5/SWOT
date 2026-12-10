//! Scan snapshots and the difference between two of them: what appeared, what disappeared, what
//! changed (status, title, versions, banners, certificates) and which findings are new or resolved.

use crate::model::{Asset, Edge, Finding, Severity};
use crate::module::{Graph, ModuleRecord};
use crate::scope::Target;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use time::OffsetDateTime;

pub const SNAPSHOT_VERSION: u32 = 1;

/// Everything one scan found, as saved with `adrenaline scan --out`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub version: u32,
    pub target: Target,
    #[serde(with = "time::serde::rfc3339")]
    pub started: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub finished: OffsetDateTime,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed: Option<bool>,
    /// Modules that ran, with their impact level and outcome. Empty in snapshots from before it
    /// was recorded, which then fall back to per-module recheck rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modules: Vec<ModuleRecord>,
    /// The origin that received credentials and the header names sent, never their values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authentication: Option<crate::auth::Authentication>,
    pub assets: Vec<Asset>,
    pub edges: Vec<Edge>,
    pub findings: Vec<Finding>,
}

impl Snapshot {
    pub fn from_graph(
        target: Target,
        started: OffsetDateTime,
        finished: OffsetDateTime,
        g: &Graph,
    ) -> Self {
        let mut edges: Vec<Edge> = g.edges.iter().cloned().collect();
        edges.sort_by(|a, b| (&a.from, &a.to, &a.rel).cmp(&(&b.from, &b.to, &b.rel)));
        let mut findings = g.findings.clone();
        findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.title.cmp(&b.title))
        });
        Self {
            version: SNAPSHOT_VERSION,
            target,
            started,
            finished,
            completed: None,
            modules: Vec::new(),
            authentication: None,
            assets: g.assets.values().cloned().collect(),
            edges,
            findings,
        }
    }

    /// Whether `module` finished successfully in this snapshot. `None` when the snapshot predates
    /// module records.
    pub fn module_ran(&self, module: &str) -> Option<bool> {
        if self.modules.is_empty() {
            return None;
        }
        Some(self.modules.iter().any(|m| m.name == module && m.ok))
    }
}

/// Attributes whose change is worth reporting.
pub const TRACKED: &[&str] = &[
    "status",
    "title",
    "tech",
    "location",
    "banner",
    "service",
    "issuer",
    "not_after",
];

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Change {
    pub asset: String,
    pub field: String,
    pub before: serde_json::Value,
    pub after: serde_json::Value,
}

#[derive(Debug, Default, Serialize)]
pub struct Diff {
    pub incomplete: bool,
    pub new_assets: Vec<Asset>,
    pub gone_assets: Vec<Asset>,
    pub changed: Vec<Change>,
    pub new_findings: Vec<Finding>,
    pub resolved_findings: Vec<Finding>,
    pub unverified_findings: Vec<Finding>,
    pub persistent_findings: Vec<Finding>,
}

impl Diff {
    pub fn is_empty(&self) -> bool {
        !self.incomplete
            && self.new_assets.is_empty()
            && self.gone_assets.is_empty()
            && self.changed.is_empty()
            && self.new_findings.is_empty()
            && self.resolved_findings.is_empty()
            && self.unverified_findings.is_empty()
    }

    /// Highest severity among new findings.
    pub fn worst_new(&self) -> Option<Severity> {
        self.new_findings.iter().map(|f| f.severity).max()
    }
}

pub(crate) fn finding_key(f: &Finding) -> (String, String, String, String) {
    let rule = crate::rules::rule_of(f);
    let discriminator = crate::rules::discriminator(f, &rule);
    let location = f.asset.clone().unwrap_or_else(|| {
        f.observation
            .as_ref()
            .map_or_else(String::new, |o| format!("{} {}", o.method, o.route))
    });
    (f.module.clone(), rule, location, discriminator)
}

pub fn diff(old: &Snapshot, new: &Snapshot) -> Diff {
    let o: BTreeMap<String, &Asset> = old.assets.iter().map(|a| (a.id(), a)).collect();
    let n: BTreeMap<String, &Asset> = new.assets.iter().map(|a| (a.id(), a)).collect();
    let incomplete = new.completed == Some(false);
    let mut d = Diff {
        incomplete,
        new_assets: n
            .iter()
            .filter(|(k, _)| !o.contains_key(*k))
            .map(|(_, a)| (*a).clone())
            .collect(),
        gone_assets: o
            .iter()
            .filter(|(k, _)| !incomplete && !n.contains_key(*k))
            .map(|(_, a)| (*a).clone())
            .collect(),
        ..Diff::default()
    };
    for (id, after) in &n {
        let Some(before) = o.get(id) else { continue };
        for f in TRACKED {
            let (b, a) = (before.attrs.get(*f), after.attrs.get(*f));
            if b != a {
                d.changed.push(Change {
                    asset: id.clone(),
                    field: f.to_string(),
                    before: b.cloned().unwrap_or(serde_json::Value::Null),
                    after: a.cloned().unwrap_or(serde_json::Value::Null),
                });
            }
        }
    }
    let ok: BTreeSet<_> = old.findings.iter().map(finding_key).collect();
    let nk: BTreeSet<_> = new.findings.iter().map(finding_key).collect();
    d.new_findings = new
        .findings
        .iter()
        .filter(|f| !ok.contains(&finding_key(f)))
        .cloned()
        .collect();
    d.persistent_findings = new
        .findings
        .iter()
        .filter(|finding| ok.contains(&finding_key(finding)))
        .cloned()
        .collect();
    for finding in old
        .findings
        .iter()
        .filter(|f| !nk.contains(&finding_key(f)))
    {
        // A module that did not run, or failed, cannot have resolved anything.
        let checked = new.module_ran(&finding.module) != Some(false)
            && match finding.module.as_str() {
                "headers" => header_rechecked(finding, |id| n.get(id).copied()),
                "advisories" => advisories_rechecked(n.values().copied()),
                _ => finding.observation.is_none(),
            };
        if checked && !incomplete {
            d.resolved_findings.push(finding.clone());
        } else {
            d.unverified_findings.push(finding.clone());
        }
    }
    d
}

/// An advisory finding can only be resolved by a scan in which the advisories module evaluated
/// the technology inventory: some technology asset carries its marker.
pub(crate) fn advisories_rechecked<'a>(assets: impl IntoIterator<Item = &'a Asset>) -> bool {
    assets.into_iter().any(|asset| {
        asset.kind == crate::model::AssetKind::Technology
            && asset
                .attrs
                .get("advisories_checked")
                .and_then(|v| v.as_bool())
                == Some(true)
    })
}

pub(crate) fn header_rechecked<'a>(
    finding: &Finding,
    lookup: impl FnOnce(&str) -> Option<&'a Asset>,
) -> bool {
    if finding.module != "headers" {
        return false;
    }
    let rule = finding.observation.as_ref().map_or_else(
        || crate::scanners::headers::rule_for_title(&finding.title),
        |observation| observation.rule.as_str(),
    );
    finding
        .asset
        .as_ref()
        .and_then(|id| lookup(id))
        .is_some_and(|asset| {
            let evaluated = asset.attrs.get("coverage").and_then(|v| v.as_str()) == Some("checked")
                || asset.attrs.get("headers_checked").and_then(|v| v.as_bool()) == Some(true);
            if !evaluated {
                return false;
            }
            if let Some(result) = asset
                .attrs
                .get("rule_checks")
                .and_then(|v| v.as_array())
                .and_then(|checks| {
                    checks
                        .iter()
                        .find(|check| check.get("rule").and_then(|v| v.as_str()) == Some(rule))
                })
                .and_then(|check| check.get("result"))
                .and_then(|v| v.as_str())
            {
                return result == "passed";
            }
            let still_html = asset
                .attrs
                .get("headers")
                .and_then(|v| v.get("content-type"))
                .and_then(|v| v.as_str())
                .and_then(|value| value.split(';').next())
                .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("text/html"));
            match rule {
                "headers.csp.missing" | "headers.framing.missing" => still_html,
                "headers.hsts.missing" | "headers.version.disclosed" => {
                    asset.kind == crate::model::AssetKind::WebApp
                }
                "headers.nosniff.missing" | "headers.cookie.attributes" => true,
                _ => false,
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::AssetKind;

    fn snap(assets: Vec<Asset>, findings: Vec<Finding>) -> Snapshot {
        let t = Target::parse("example.com", false).unwrap();
        let now = OffsetDateTime::UNIX_EPOCH;
        Snapshot {
            version: 1,
            target: t,
            started: now,
            finished: now,
            completed: None,
            modules: vec![],
            authentication: None,
            assets,
            edges: vec![],
            findings,
        }
    }

    #[test]
    fn reports_new_gone_changed_and_findings() {
        let app = |status: u16, tech: &[&str]| {
            Asset::new(AssetKind::WebApp, "https://example.com", "http")
                .attr("status", status)
                .attr("tech", tech.to_vec())
                .attr("headers_checked", true)
        };
        let old = snap(
            vec![
                app(200, &["nginx@1.18.0"]),
                Asset::new(AssetKind::Subdomain, "old.example.com", "dns"),
            ],
            vec![
                Finding::new("headers", Severity::Low, "Missing HSTS header")
                    .on("web_app:https://example.com"),
            ],
        );
        let new = snap(
            vec![
                app(200, &["nginx@1.25.3"]),
                Asset::new(AssetKind::Subdomain, "new.example.com", "dns"),
            ],
            vec![
                Finding::new("exposures", Severity::High, "Git repository exposed")
                    .on("web_app:https://example.com"),
            ],
        );
        let d = diff(&old, &new);
        assert_eq!(d.new_assets[0].key, "new.example.com");
        assert_eq!(d.gone_assets[0].key, "old.example.com");
        assert_eq!(d.changed.len(), 1);
        assert_eq!(
            (d.changed[0].field.as_str(), d.changed[0].after[0].as_str()),
            ("tech", Some("nginx@1.25.3"))
        );
        assert_eq!(d.resolved_findings[0].title, "Missing HSTS header");
        assert_eq!(d.worst_new(), Some(Severity::High));
        assert!(diff(&new, &new).is_empty());
    }

    #[test]
    fn legacy_header_findings_need_an_applicable_recheck() {
        let origin = "https://example.com";
        let finding = Finding::new("headers", Severity::Low, "Missing Content-Security-Policy")
            .on(format!("web_app:{origin}"));
        let old = snap(vec![], vec![finding]);
        let asset = |content_type: &str| {
            Asset::new(AssetKind::WebApp, origin, "http")
                .attr("headers_checked", true)
                .attr("headers", serde_json::json!({"content-type": content_type}))
        };
        for current in [
            snap(vec![], vec![]),
            snap(vec![asset("application/json")], vec![]),
        ] {
            let comparison = diff(&old, &current);
            assert!(comparison.resolved_findings.is_empty());
            assert_eq!(comparison.unverified_findings.len(), 1);
        }
        let current = snap(vec![asset("text/html; charset=utf-8")], vec![]);
        assert_eq!(diff(&old, &current).resolved_findings.len(), 1);
    }

    #[test]
    fn snapshot_round_trips() {
        let s = snap(
            vec![Asset::new(AssetKind::Domain, "example.com", "seed")],
            vec![],
        );
        let back: Snapshot = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert_eq!(back.assets, s.assets);
    }

    #[test]
    fn findings_of_modules_that_did_not_run_are_not_resolved() {
        use crate::module::{Impact, ModuleRecord, Phase};
        let record = |name: &str, ok: bool| ModuleRecord {
            name: name.into(),
            phase: Phase::Analyze,
            impact: Impact::Safe,
            ok,
        };
        let old = snap(
            vec![],
            vec![Finding::new(
                "exposures",
                Severity::High,
                "Git repository exposed",
            )],
        );
        let mut new = snap(vec![], vec![]);
        new.completed = Some(true);
        assert_eq!(
            diff(&old, &new).resolved_findings.len(),
            1,
            "legacy snapshots keep the old rule"
        );
        new.modules = vec![record("http", true)];
        let d = diff(&old, &new);
        assert_eq!(
            (d.resolved_findings.len(), d.unverified_findings.len()),
            (0, 1)
        );
        new.modules = vec![record("exposures", false)];
        assert_eq!(
            diff(&old, &new).unverified_findings.len(),
            1,
            "a failed module resolves nothing"
        );
        new.modules = vec![record("exposures", true)];
        assert_eq!(diff(&old, &new).resolved_findings.len(), 1);
        assert_eq!(new.module_ran("exposures"), Some(true));
        assert_eq!(new.module_ran("ports"), Some(false));
        assert_eq!(old.module_ran("ports"), None);
    }
}
