//! Correlate fingerprinted technology versions with the local advisory catalogue. Reads the asset
//! graph only and sends no traffic. A match says that the reported version string falls inside a
//! published affected range; it does not prove the running service is exploitable, so every
//! finding carries tentative confidence.

use crate::advisories::{Catalogue, Products, lenient_version};
use crate::model::{AssetKind, Classification, Confidence, Finding};
use crate::module::{Ctx, Impact, Module, ModuleInfo, Phase};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Findings reported per technology; the rest is summarised in a log line.
const MAX_PER_TECHNOLOGY: usize = 40;

pub struct Advisories {
    pub catalogue: Arc<Catalogue>,
    pub products: Arc<Products>,
}

impl Default for Advisories {
    fn default() -> Self {
        Self {
            catalogue: Arc::new(Catalogue::default()),
            products: Arc::new(Products::builtin()),
        }
    }
}

#[async_trait::async_trait]
impl Module for Advisories {
    fn info(&self) -> ModuleInfo {
        ModuleInfo {
            name: "advisories",
            phase: Phase::Correlate,
            description: "Known vulnerabilities of detected technology versions from local OSV records",
            needs_key: None,
            impact: Impact::Passive,
        }
    }

    async fn run(&self, ctx: &Ctx) -> anyhow::Result<()> {
        if self.catalogue.is_empty() {
            ctx.log(
                "warn",
                "no advisory records loaded; start with --advisories to correlate versions",
            );
            return Ok(());
        }
        for tech in ctx.assets(AssetKind::Technology) {
            let Some((name, version_text)) = tech.key.rsplit_once('@') else {
                ctx.asset(tech.clone().attr("advisories_checked", true));
                continue;
            };
            let Some(version) = lenient_version(version_text) else {
                ctx.asset(tech.clone().attr("advisories_checked", true));
                continue;
            };
            let mut hits = BTreeMap::new();
            for (ecosystem, package) in self.products.lookup(name) {
                for hit in self.catalogue.matches(&ecosystem, &package, &version) {
                    hits.entry(hit.record.id.clone()).or_insert(hit);
                }
            }
            ctx.asset(
                tech.clone()
                    .attr("advisories_checked", true)
                    .attr("advisories", hits.len()),
            );
            if hits.len() > MAX_PER_TECHNOLOGY {
                ctx.log(
                    "warn",
                    format!(
                        "{name} {version_text}: {} matching records, reporting the first {MAX_PER_TECHNOLOGY}",
                        hits.len()
                    ),
                );
            }
            for hit in hits.into_values().take(MAX_PER_TECHNOLOGY) {
                let record = hit.record;
                let fixed = hit.fixed.as_ref().map(ToString::to_string);
                let mut evidence = format!(
                    "{name} {version_text} was identified from the response. {}:{} {version} is {} of {}.",
                    hit.ecosystem,
                    hit.package,
                    match hit.basis {
                        "explicit_version" => "an affected version",
                        _ => "inside an affected range",
                    },
                    record.id
                );
                if let Some(fixed) = &fixed {
                    evidence.push_str(&format!(" Fixed in {fixed}."));
                }
                evidence.push_str(
                    " The version string was matched against the catalogue and not verified on the running service.",
                );
                let mut finding = Finding::new(
                    "advisories",
                    record.severity(),
                    format!("Known vulnerability {} in {name} {version_text}", record.id),
                )
                .on(tech.id())
                .evidence(evidence)
                .fix(match &fixed {
                    Some(fixed) => format!("Upgrade {name} to {fixed} or later."),
                    None => format!(
                        "Upgrade {name} to a release that {} lists as fixed.",
                        record.id
                    ),
                });
                if !record.summary.is_empty() {
                    finding = finding.detail(record.summary.clone());
                }
                finding.confidence = Some(Confidence::Tentative);
                finding.rule = Some("advisories.match".into());
                finding.classification = Some(Box::new(Classification {
                    cve: record.cve().map(str::to_owned),
                    cwe: record.cwes.first().cloned(),
                    cvss: record.cvss.clone(),
                    source: "osv".into(),
                    reference: Some(record.id.clone()),
                    url: record.references.first().cloned(),
                }));
                ctx.finding(finding);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Asset, Event, Severity};
    use crate::rate::RateLimiter;
    use crate::scope::{Scope, Target};
    use serde_json::json;
    use tokio::sync::mpsc;
    use tokio_util::sync::CancellationToken;

    fn catalogue() -> Catalogue {
        Catalogue::parse(
            &json!([
                {
                    "id": "TEST-NPM-1",
                    "aliases": ["CVE-0000-0001"],
                    "summary": "Synthetic jQuery record",
                    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"}],
                    "database_specific": {"cwe_ids": ["CWE-79"]},
                    "references": [{"type": "WEB", "url": "https://example.test/jquery"}],
                    "affected": [{"package": {"ecosystem": "npm", "name": "jquery"},
                        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "3.5.0"}]}]}]
                },
                {
                    "id": "TEST-ADRENALINE-1",
                    "database_specific": {"severity": "HIGH"},
                    "affected": [{"package": {"ecosystem": "Adrenaline", "name": "nginx"},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"fixed": "1.19"}]}]}]
                },
                {
                    "id": "TEST-ADRENALINE-2",
                    "affected": [{"package": {"ecosystem": "Adrenaline", "name": "jquery"}, "versions": ["3.4.1"]}]
                }
            ])
            .to_string(),
        )
        .unwrap()
    }

    async fn run_with(technologies: &[&str], catalogue: Catalogue) -> (Vec<Finding>, Vec<Asset>) {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let scope = Arc::new(Scope::new(
            Target::parse("example.com", false).unwrap(),
            false,
        ));
        let rate = Arc::new(RateLimiter::new(100, 10, CancellationToken::new()));
        let ctx = Ctx::new(scope, rate, Default::default(), tx).for_module("advisories");
        for key in technologies {
            ctx.asset(Asset::new(AssetKind::Technology, *key, "http"));
        }
        let module = Advisories {
            catalogue: Arc::new(catalogue),
            products: Arc::new(Products::builtin()),
        };
        module.run(&ctx).await.unwrap();
        let findings = ctx.with_graph(|g| g.findings.clone());
        let assets = ctx.with_graph(|g| g.assets.values().cloned().collect());
        drop(ctx);
        rx.close();
        while let Some(event) = rx.recv().await {
            if let Event::Finding(f) = event {
                assert_eq!(f.module, "advisories");
            }
        }
        (findings, assets)
    }

    #[tokio::test]
    async fn reports_classified_tentative_findings_for_matching_versions() {
        let (findings, assets) = run_with(
            &["jQuery@3.4.1", "nginx@1.18.0", "nginx@1.20.1", "React"],
            catalogue(),
        )
        .await;
        let mut titles: Vec<&str> = findings.iter().map(|f| f.title.as_str()).collect();
        titles.sort();
        assert_eq!(
            titles,
            [
                "Known vulnerability TEST-ADRENALINE-1 in nginx 1.18.0",
                "Known vulnerability TEST-ADRENALINE-2 in jQuery 3.4.1",
                "Known vulnerability TEST-NPM-1 in jQuery 3.4.1",
            ]
        );
        let jquery = findings
            .iter()
            .find(|f| f.title.contains("TEST-NPM-1"))
            .unwrap();
        assert_eq!(jquery.severity, Severity::Medium);
        assert_eq!(jquery.confidence, Some(Confidence::Tentative));
        assert_eq!(jquery.asset.as_deref(), Some("technology:jQuery@3.4.1"));
        assert_eq!(jquery.remediation, "Upgrade jQuery to 3.5.0 or later.");
        assert_eq!(jquery.detail, "Synthetic jQuery record");
        let class = jquery.classification.as_ref().unwrap();
        assert_eq!(class.cve.as_deref(), Some("CVE-0000-0001"));
        assert_eq!(class.cwe.as_deref(), Some("CWE-79"));
        assert_eq!(class.reference.as_deref(), Some("TEST-NPM-1"));
        assert_eq!(class.url.as_deref(), Some("https://example.test/jquery"));
        assert_eq!(class.source, "osv");
        let nginx = findings
            .iter()
            .find(|f| f.title.contains("TEST-ADRENALINE-1"))
            .unwrap();
        assert_eq!(nginx.severity, Severity::High);
        assert!(
            nginx
                .evidence
                .as_deref()
                .unwrap()
                .contains("Fixed in 1.19.0")
        );
        let checked = |key: &str| {
            let asset = assets.iter().find(|a| a.key == key).unwrap();
            (
                asset.attrs.get("advisories_checked"),
                asset.attrs.get("advisories").and_then(|v| v.as_u64()),
            )
        };
        assert_eq!(checked("jQuery@3.4.1"), (Some(&json!(true)), Some(2)));
        assert_eq!(checked("nginx@1.20.1"), (Some(&json!(true)), Some(0)));
        assert_eq!(checked("React"), (Some(&json!(true)), None));
    }

    #[tokio::test]
    async fn empty_catalogue_marks_nothing() {
        let (findings, assets) = run_with(&["jQuery@3.4.1"], Catalogue::default()).await;
        assert!(findings.is_empty());
        assert!(!assets[0].attrs.contains_key("advisories_checked"));
    }
}
