//! `/.well-known/security.txt` (RFC 9116) of every web app: present, with a contact, not expired.
//! One GET per origin; the file is public by design, so its contact lines are recorded.

use super::{each, net};
use crate::model::{Asset, AssetKind, Confidence, Finding, Severity};
use crate::module::{Ctx, Impact, Module, ModuleInfo, Phase};
use std::collections::HashSet;
use std::net::IpAddr;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

pub struct WellKnown;

pub const PATH: &str = "/.well-known/security.txt";

#[derive(Debug, Default, PartialEq, Eq)]
pub struct SecurityTxt {
    pub contacts: Vec<String>,
    pub expires: Option<String>,
    pub fields: usize,
}

/// Parse the body if it looks like a security.txt: field lines, comments and blanks only.
pub fn parse(body: &str) -> Option<SecurityTxt> {
    let mut out = SecurityTxt::default();
    for line in body.lines().take(200) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, value) = line.split_once(':')?;
        let name = name.trim();
        if name.is_empty()
            || name.len() > 40
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
        out.fields += 1;
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "contact" if out.contacts.len() < 5 && value.len() <= 200 => {
                out.contacts.push(value.to_string())
            }
            "expires" if value.len() <= 40 => out.expires = Some(value.to_string()),
            _ => {}
        }
    }
    (out.fields > 0).then_some(out)
}

/// Findings for a parsed file (or its absence) as (severity, title, detail, fix, rule).
pub fn issues(
    file: Option<&SecurityTxt>,
    now: OffsetDateTime,
) -> Vec<(Severity, &'static str, String, &'static str, &'static str)> {
    let Some(file) = file else {
        return vec![(
            Severity::Info,
            "No security.txt",
            format!(
                "{PATH} is not published, so researchers have no documented way to report issues."
            ),
            "Publish /.well-known/security.txt with Contact and Expires (RFC 9116).",
            "wellknown.securitytxt.missing",
        )];
    };
    let mut out = Vec::new();
    if file.contacts.is_empty() {
        out.push((
            Severity::Low,
            "security.txt without Contact",
            "The file exists but names no Contact.".to_string(),
            "Add at least one Contact line.",
            "wellknown.securitytxt.contact-missing",
        ));
    }
    match &file.expires {
        None => out.push((
            Severity::Info,
            "security.txt without Expires",
            "Expires is required by RFC 9116 and tells readers whether the file is current."
                .to_string(),
            "Add an Expires line with a date less than a year ahead.",
            "wellknown.securitytxt.expires-missing",
        )),
        Some(raw) => match OffsetDateTime::parse(raw, &Rfc3339) {
            Ok(expires) if expires < now => out.push((
                Severity::Low,
                "security.txt expired",
                format!("Expires: {raw}"),
                "Review the file and set a new Expires date.",
                "wellknown.securitytxt.expired",
            )),
            Ok(_) => {}
            Err(_) => out.push((
                Severity::Info,
                "security.txt with unreadable Expires",
                format!("Expires: {raw}"),
                "Use an RFC 3339 timestamp such as 2027-01-31T00:00:00Z.",
                "wellknown.securitytxt.expires-invalid",
            )),
        },
    }
    out
}

#[async_trait::async_trait]
impl Module for WellKnown {
    fn info(&self) -> ModuleInfo {
        ModuleInfo {
            name: "wellknown",
            phase: Phase::Analyze,
            description: "security.txt presence, contact and expiry",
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
        let jobs: Vec<(String, IpAddr, String)> = apps
            .into_iter()
            .filter(|a| {
                // Plain-HTTP twin of an HTTPS origin: one file serves both.
                !a.key
                    .strip_prefix("http://")
                    .is_some_and(|rest| https.contains(rest))
            })
            .filter(|a| {
                a.attrs
                    .get("status")
                    .and_then(|v| v.as_u64())
                    .is_some_and(|s| s < 400)
            })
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
        each(ctx, jobs, 8, |(origin, ip, host)| async move {
            if ctx.throttle().await.is_err() {
                return;
            }
            let Ok(client) = net::target_client(&host, ip) else {
                return;
            };
            let url = format!("{origin}{PATH}");
            let Ok(resp) = client.get(&url).send().await else {
                return;
            };
            let status = resp.status().as_u16();
            let text = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|c| c.trim_start().starts_with("text/plain"));
            let file = if status == 200 && text {
                parse(&String::from_utf8_lossy(&net::body(resp).await))
            } else {
                None
            };
            let app_id = crate::model::asset_id(AssetKind::WebApp, &origin);
            if let Some(file) = &file {
                let mut asset = Asset::new(AssetKind::Url, url.clone(), "wellknown")
                    .attr("contacts", file.contacts.clone());
                if let Some(e) = &file.expires {
                    asset = asset.attr("expires", e.clone());
                }
                if let Some(uid) = ctx.asset(asset) {
                    ctx.edge(&app_id, &uid, "publishes");
                }
            }
            ctx.asset(
                Asset::new(AssetKind::WebApp, origin.clone(), "http")
                    .attr("securitytxt", file.is_some()),
            );
            for (sev, title, detail, fix, rule) in issues(file.as_ref(), OffsetDateTime::now_utc())
            {
                ctx.finding(
                    Finding::new("wellknown", sev, title)
                        .on(app_id.clone())
                        .detail(detail)
                        .evidence(format!("GET {PATH} → HTTP {status}"))
                        .fix(fix)
                        .rule(rule)
                        .confidence(Confidence::Likely),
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
    fn parses_fields_and_rejects_html() {
        let f = parse("# comment\nContact: mailto:security@example.test\nContact: https://example.test/report\nExpires: 2027-01-01T00:00:00Z\nPreferred-Languages: en\n").unwrap();
        assert_eq!(f.contacts.len(), 2);
        assert_eq!(f.expires.as_deref(), Some("2027-01-01T00:00:00Z"));
        assert_eq!(f.fields, 4);
        assert!(parse("<!doctype html><p>Not found</p>").is_none());
        assert!(parse("").is_none());
    }

    #[test]
    fn issues_cover_missing_expired_and_fine_files() {
        let now = OffsetDateTime::parse("2026-12-10T00:00:00Z", &Rfc3339).unwrap();
        let rules =
            |f: Option<&SecurityTxt>| issues(f, now).into_iter().map(|i| i.4).collect::<Vec<_>>();
        assert_eq!(rules(None), ["wellknown.securitytxt.missing"]);
        let fine =
            parse("Contact: mailto:s@example.test\nExpires: 2027-06-01T00:00:00Z\n").unwrap();
        assert!(rules(Some(&fine)).is_empty());
        let stale = parse("Expires: 2020-06-01T00:00:00Z\n").unwrap();
        assert_eq!(
            rules(Some(&stale)),
            [
                "wellknown.securitytxt.contact-missing",
                "wellknown.securitytxt.expired"
            ]
        );
        let odd = parse("Contact: x\nExpires: soon\n").unwrap();
        assert_eq!(rules(Some(&odd)), ["wellknown.securitytxt.expires-invalid"]);
        let no_expiry = parse("Contact: x\n").unwrap();
        assert_eq!(
            rules(Some(&no_expiry)),
            ["wellknown.securitytxt.expires-missing"]
        );
    }
}
