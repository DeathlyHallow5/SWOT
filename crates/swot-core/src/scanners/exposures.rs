//! A handful of well-known files that should never be public. Each check needs the content to
//! match, not just a 200, so soft-404 pages do not produce findings. Secrets are never stored:
//! evidence keeps only names, never values.

use super::{each, net};
use crate::model::{Asset, AssetKind, Finding, Severity};
use crate::module::{Ctx, Impact, Module, ModuleInfo, Phase};
use std::net::IpAddr;

pub struct Exposures;

pub struct Check {
    /// Stable rule identifier, `exposures.<name>`.
    pub rule: &'static str,
    pub path: &'static str,
    pub severity: Severity,
    pub title: &'static str,
    pub fix: &'static str,
    /// Returns redacted evidence when the body proves the exposure.
    pub matches: fn(&str) -> Option<String>,
}

fn git_head(b: &str) -> Option<String> {
    b.starts_with("ref: refs/")
        .then(|| b.lines().next().unwrap_or_default().to_string())
}

fn dotenv(b: &str) -> Option<String> {
    if b.trim_start().starts_with('<') {
        return None;
    }
    let keys: Vec<&str> = b
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, _)| k.trim().trim_start_matches("export "))
        .filter(|k| {
            !k.is_empty()
                && k.chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        })
        .collect();
    (keys.len() >= 2).then(|| {
        format!(
            "keys (values withheld): {}",
            keys.iter().take(12).copied().collect::<Vec<_>>().join(", ")
        )
    })
}

fn server_status(b: &str) -> Option<String> {
    b.contains("Apache Server Status")
        .then(|| "Apache Server Status page".into())
}

fn phpinfo(b: &str) -> Option<String> {
    (b.contains("phpinfo()") && b.contains("PHP Version")).then(|| "phpinfo() output".into())
}

fn actuator_env(b: &str) -> Option<String> {
    (b.contains("\"propertySources\"") && b.contains("\"activeProfiles\""))
        .then(|| "Spring Boot /actuator/env JSON".into())
}

fn ds_store(b: &str) -> Option<String> {
    b.as_bytes()
        .get(4..8)
        .filter(|m| *m == b"Bud1")
        .map(|_| ".DS_Store header".into())
}

pub const CHECKS: &[Check] = &[
    Check {
        rule: "exposures.git",
        path: "/.git/HEAD",
        severity: Severity::High,
        title: "Git repository exposed",
        fix: "Block /.git/ on the web server and rotate anything committed.",
        matches: git_head,
    },
    Check {
        rule: "exposures.dotenv",
        path: "/.env",
        severity: Severity::High,
        title: "Environment file (.env) exposed",
        fix: "Remove .env from the web root and rotate every secret in it.",
        matches: dotenv,
    },
    Check {
        rule: "exposures.actuator-env",
        path: "/actuator/env",
        severity: Severity::High,
        title: "Spring Boot actuator env exposed",
        fix: "Disable or protect actuator endpoints.",
        matches: actuator_env,
    },
    Check {
        rule: "exposures.server-status",
        path: "/server-status",
        severity: Severity::Medium,
        title: "Apache server-status exposed",
        fix: "Restrict mod_status to localhost.",
        matches: server_status,
    },
    Check {
        rule: "exposures.phpinfo",
        path: "/phpinfo.php",
        severity: Severity::Medium,
        title: "phpinfo() page exposed",
        fix: "Delete the phpinfo page.",
        matches: phpinfo,
    },
    Check {
        rule: "exposures.ds-store",
        path: "/.DS_Store",
        severity: Severity::Low,
        title: ".DS_Store file exposed",
        fix: "Delete .DS_Store files from the web root.",
        matches: ds_store,
    },
];

#[async_trait::async_trait]
impl Module for Exposures {
    fn info(&self) -> ModuleInfo {
        ModuleInfo {
            name: "exposures",
            phase: Phase::Analyze,
            description: "Exposed .git, .env, actuator, server-status, phpinfo, .DS_Store",
            needs_key: None,
            impact: Impact::Safe,
        }
    }

    async fn run(&self, ctx: &Ctx) -> anyhow::Result<()> {
        let apps: Vec<(String, IpAddr, String)> = ctx
            .assets(AssetKind::WebApp)
            .into_iter()
            .filter_map(|a| {
                let ip = a.attrs.get("ip")?.as_str()?.parse().ok()?;
                let host = url::Url::parse(&a.key)
                    .ok()?
                    .host_str()?
                    .trim_matches(['[', ']'])
                    .to_string();
                Some((a.key, ip, host))
            })
            .collect();
        let jobs: Vec<(String, IpAddr, String, &Check)> = apps
            .into_iter()
            .flat_map(|(o, ip, h)| CHECKS.iter().map(move |c| (o.clone(), ip, h.clone(), c)))
            .collect();
        each(ctx, jobs, 8, |(origin, ip, host, check)| async move {
            if ctx.throttle().await.is_err() {
                return;
            }
            let Ok(client) = net::target_client(&host, ip) else {
                return;
            };
            let url = format!("{origin}{}", check.path);
            let Ok(resp) = client.get(&url).send().await else {
                return;
            };
            if resp.status().as_u16() != 200 {
                return;
            }
            let body = String::from_utf8_lossy(&net::body(resp).await).into_owned();
            if let Some(evidence) = (check.matches)(&body) {
                let app_id = crate::model::asset_id(AssetKind::WebApp, &origin);
                if let Some(uid) = ctx.asset(Asset::new(AssetKind::Url, url.clone(), "exposures")) {
                    ctx.edge(&app_id, &uid, "exposes");
                }
                ctx.finding(
                    Finding::new("exposures", check.severity, check.title)
                        .on(app_id)
                        .detail(url)
                        .evidence(evidence)
                        .fix(check.fix)
                        .rule(check.rule),
                );
            }
        })
        .await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_must_match() {
        assert!(git_head("ref: refs/heads/main\n").is_some());
        assert!(git_head("<html>Not found</html>").is_none());
        let e = dotenv("APP_KEY=base64:secret\nDB_PASSWORD=hunter2\n# c\n").unwrap();
        assert!(e.contains("APP_KEY") && !e.contains("hunter2") && !e.contains("secret"));
        assert!(dotenv("<!doctype html><p>A=B</p>\nC=D").is_none());
        assert!(dotenv("JUST_ONE=1").is_none());
        assert!(ds_store("\0\0\0\x01Bud1\0").is_some());
    }
}
