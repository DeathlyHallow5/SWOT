//! Signature checks: request a path on every web app and match the response against a catalogue
//! of admin panels, exposed services and debug pages. The catalogue is TOML, the built-in one lives
//! in `signatures/default.toml`, and more can be loaded from files.

use super::{each, net};
use crate::model::{Asset, AssetKind, Finding, Severity, asset_id};
use crate::module::{Ctx, Impact, Module, ModuleInfo, Phase};
use regex::Regex;
use serde::Deserialize;
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;

pub const DEFAULT: &str = include_str!("../../signatures/default.toml");

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    pub id: String,
    pub name: String,
    pub category: String,
    #[serde(default = "info")]
    pub severity: Severity,
    pub paths: Vec<String>,
    #[serde(default)]
    pub status: Vec<u16>,
    #[serde(default)]
    pub body_all: Vec<String>,
    #[serde(default)]
    pub body_any: Vec<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub fix: String,
    #[serde(skip)]
    version_re: Option<Regex>,
}

fn info() -> Severity {
    Severity::Info
}

#[derive(Deserialize)]
struct File {
    signature: Vec<Signature>,
}

/// Parse and validate a signature file.
pub fn parse(toml_src: &str) -> anyhow::Result<Vec<Signature>> {
    let mut sigs = toml::from_str::<File>(toml_src)?.signature;
    let mut ids = HashSet::new();
    for s in &mut sigs {
        anyhow::ensure!(ids.insert(s.id.clone()), "duplicate signature id {}", s.id);
        anyhow::ensure!(
            !s.paths.is_empty() && s.paths.iter().all(|p| p.starts_with('/')),
            "{}: paths must start with /",
            s.id
        );
        anyhow::ensure!(
            !s.body_all.is_empty() || !s.body_any.is_empty() || !s.headers.is_empty(),
            "{}: needs a body or header matcher",
            s.id
        );
        s.headers = s
            .headers
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.to_ascii_lowercase()))
            .collect();
        if let Some(v) = &s.version {
            s.version_re = Some(
                Regex::new(&format!("(?i){v}"))
                    .map_err(|e| anyhow::anyhow!("{}: bad version regex: {e}", s.id))?,
            );
        }
    }
    Ok(sigs)
}

pub fn builtin() -> Vec<Signature> {
    parse(DEFAULT).expect("built-in signatures are valid")
}

/// Rule of a finding title written before rules were recorded: `signatures.<id>` of the built-in
/// signature whose category and name open the title.
pub fn legacy_rule(title: &str) -> &'static str {
    static PREFIXES: std::sync::LazyLock<Vec<(String, &'static str)>> =
        std::sync::LazyLock::new(|| {
            builtin()
                .into_iter()
                .map(|s| {
                    let prefix = format!("{}: {}", category_title(&s.category), s.name);
                    let rule: &'static str =
                        Box::leak(format!("signatures.{}", s.id).into_boxed_str());
                    (prefix, rule)
                })
                .collect()
        });
    PREFIXES
        .iter()
        .filter(|(prefix, _)| title == prefix || title.starts_with(&format!("{prefix} ")))
        .max_by_key(|(prefix, _)| prefix.len())
        .map_or("signatures.unknown", |(_, rule)| rule)
}

impl Signature {
    /// `Some(version)` when the response matches.
    pub fn check(
        &self,
        status: u16,
        headers: &BTreeMap<String, String>,
        body: &str,
    ) -> Option<Option<String>> {
        if !self.status.is_empty() && !self.status.contains(&status) {
            return None;
        }
        if !self.body_all.iter().all(|m| body.contains(m.as_str())) {
            return None;
        }
        if !self.body_any.is_empty() && !self.body_any.iter().any(|m| body.contains(m.as_str())) {
            return None;
        }
        let header_ok = self.headers.iter().all(|(k, v)| {
            headers
                .get(k)
                .is_some_and(|h| h.to_ascii_lowercase().contains(v.as_str()))
        });
        if !header_ok {
            return None;
        }
        let version = self.version_re.as_ref().and_then(|re| {
            let head: String = headers.iter().map(|(k, v)| format!("{k}: {v}\n")).collect();
            re.captures(&head)
                .or_else(|| re.captures(body))
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().to_string())
        });
        Some(version)
    }
}

pub struct Signatures(pub Vec<Signature>);

impl Default for Signatures {
    fn default() -> Self {
        Self(builtin())
    }
}

#[async_trait::async_trait]
impl Module for Signatures {
    fn info(&self) -> ModuleInfo {
        ModuleInfo {
            name: "signatures",
            phase: Phase::Analyze,
            description: "Admin panels, exposed services, API docs and debug pages from the signature catalogue",
            needs_key: None,
            impact: Impact::Safe,
        }
    }

    async fn run(&self, ctx: &Ctx) -> anyhow::Result<()> {
        let apps = ctx.assets(AssetKind::WebApp);
        let https: HashSet<String> = apps
            .iter()
            .filter_map(|a| a.key.strip_prefix("https://").map(str::to_owned))
            .collect();
        let mut jobs: Vec<(String, IpAddr, String, String)> = vec![];
        for a in &apps {
            if a.key
                .strip_prefix("http://")
                .is_some_and(|r| https.contains(r))
            {
                continue;
            }
            let (Some(ip), Some(host)) = (
                a.attrs
                    .get("ip")
                    .and_then(|v| v.as_str()?.parse::<IpAddr>().ok()),
                url::Url::parse(&a.key)
                    .ok()
                    .and_then(|u| u.host_str().map(|h| h.trim_matches(['[', ']']).to_string())),
            ) else {
                continue;
            };
            let paths: std::collections::BTreeSet<&String> =
                self.0.iter().flat_map(|s| &s.paths).collect();
            jobs.extend(
                paths
                    .into_iter()
                    .map(|p| (a.key.clone(), ip, host.clone(), p.clone())),
            );
        }
        each(ctx, jobs, 8, |(origin, ip, host, path)| async move {
            if ctx.throttle().await.is_err() {
                return;
            }
            let Ok(client) = net::target_client(&host, ip) else {
                return;
            };
            let url = format!("{origin}{path}");
            let Ok(resp) = client.get(&url).send().await else {
                return;
            };
            let status = resp.status().as_u16();
            let headers = super::http::header_map(resp.headers());
            let body = String::from_utf8_lossy(&net::body(resp).await).into_owned();
            let app_id = asset_id(AssetKind::WebApp, &origin);
            for sig in self.0.iter().filter(|s| s.paths.contains(&path)) {
                let Some(version) = sig.check(status, &headers, &body) else {
                    continue;
                };
                if let Some(uid) = ctx.asset(
                    Asset::new(AssetKind::Url, url.clone(), "signatures")
                        .attr("signature", sig.id.clone()),
                ) {
                    ctx.edge(&app_id, &uid, "exposes");
                }
                let tech_key = version
                    .as_ref()
                    .map(|v| format!("{}@{v}", sig.name))
                    .unwrap_or_else(|| sig.name.clone());
                // Products (panels, webmail) are technologies; exposures and API docs are not.
                if matches!(sig.category.as_str(), "admin-panel" | "webmail")
                    && let Some(tid) = ctx.asset(
                        Asset::new(AssetKind::Technology, tech_key, "signatures")
                            .attr("category", sig.category.clone()),
                    )
                {
                    ctx.edge(&app_id, &tid, "uses");
                }
                let title = match &version {
                    Some(v) => format!("{}: {} {v}", category_title(&sig.category), sig.name),
                    None => format!("{}: {}", category_title(&sig.category), sig.name),
                };
                ctx.finding(
                    Finding::new("signatures", sig.severity, title)
                        .on(app_id.clone())
                        .detail(url.clone())
                        .evidence(format!("signature {} matched HTTP {status}", sig.id))
                        .fix(sig.fix.clone())
                        .rule(format!("signatures.{}", sig.id)),
                );
            }
        })
        .await;
        Ok(())
    }
}

fn category_title(c: &str) -> String {
    match c {
        "admin-panel" => "Admin panel".into(),
        "exposure" => "Exposed".into(),
        "api" => "API".into(),
        "webmail" => "Webmail".into(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(v: &[(&str, &str)]) -> BTreeMap<String, String> {
        v.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn builtin_catalogue_is_valid() {
        assert!(builtin().len() >= 25);
    }

    #[test]
    fn matches_need_content_and_extract_versions() {
        let sigs = builtin();
        let get = |id: &str| sigs.iter().find(|s| s.id == id).unwrap();
        let jenkins = get("jenkins");
        assert_eq!(
            jenkins.check(200, &h(&[("x-jenkins", "2.452.2")]), ""),
            Some(Some("2.452.2".into()))
        );
        assert_eq!(jenkins.check(200, &h(&[]), "Jenkins"), None);
        let es = get("elasticsearch-open");
        let body = r#"{"cluster_name":"x","version":{"number":"7.17.18"},"tagline":"You Know, for Search"}"#;
        assert_eq!(es.check(200, &h(&[]), body), Some(Some("7.17.18".into())));
        assert_eq!(es.check(200, &h(&[]), "<html>soft 404</html>"), None);
        assert_eq!(
            get("tomcat-manager").check(
                401,
                &h(&[(
                    "www-authenticate",
                    "Basic realm=\"Tomcat Manager Application\""
                )]),
                ""
            ),
            Some(None)
        );
    }

    #[test]
    fn legacy_titles_map_to_signature_rules() {
        assert_eq!(
            legacy_rule("Admin panel: Grafana 10.1.0"),
            "signatures.grafana"
        );
        assert_eq!(legacy_rule("Admin panel: Grafana"), "signatures.grafana");
        assert_eq!(
            legacy_rule("Exposed: Directory listing"),
            "signatures.directory-listing"
        );
        assert_eq!(
            legacy_rule("Admin panel: Unknown thing"),
            "signatures.unknown"
        );
    }

    #[test]
    fn rejects_bad_files() {
        assert!(parse("[[signature]]\nid='a'\nname='a'\ncategory='x'\npaths=['/']\n").is_err());
        assert!(
            parse("[[signature]]\nid='a'\nname='a'\ncategory='x'\npaths=['x']\nbody_all=['y']\n")
                .is_err()
        );
        assert!(parse("[[signature]]\nid='a'\nname='a'\ncategory='x'\npaths=['/']\nbody_all=['y']\nunknown=1\n").is_err());
    }
}
