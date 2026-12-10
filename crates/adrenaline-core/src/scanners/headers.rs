//! Security headers and cookie flags of every web app the probe found. No traffic of its own.

use crate::model::{AssetKind, Finding, Observation, Severity};
use crate::module::{Ctx, Impact, Module, ModuleInfo, Phase};
use std::collections::BTreeMap;

pub struct Headers;

/// (severity, title, detail, fix) for one response.
pub fn issues(
    https: bool,
    h: &BTreeMap<String, String>,
) -> Vec<(Severity, String, String, &'static str)> {
    let mut out = vec![];
    let html = h.get("content-type").is_some_and(|c| {
        c.split(';')
            .next()
            .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("text/html"))
    });
    let csp = h
        .get("content-security-policy")
        .map(|c| c.to_ascii_lowercase());
    if https && !h.contains_key("strict-transport-security") {
        out.push((
            Severity::Low,
            "Missing HSTS header".into(),
            "Browsers may still connect over plain HTTP.".into(),
            "Send Strict-Transport-Security: max-age=31536000; includeSubDomains.",
        ));
    }
    if html && csp.is_none() {
        out.push((
            Severity::Low,
            "Missing Content-Security-Policy".into(),
            "No second line of defence against XSS.".into(),
            "Define a Content-Security-Policy.",
        ));
    }
    if html
        && !h.contains_key("x-frame-options")
        && !csp.as_deref().is_some_and(|c| {
            c.split(';')
                .any(|directive| directive.split_whitespace().next() == Some("frame-ancestors"))
        })
    {
        out.push((
            Severity::Low,
            "Page can be framed (clickjacking)".into(),
            "Neither X-Frame-Options nor CSP frame-ancestors is set.".into(),
            "Send CSP frame-ancestors 'self' or X-Frame-Options: DENY.",
        ));
    }
    if !h.contains_key("x-content-type-options") {
        out.push((
            Severity::Info,
            "Missing X-Content-Type-Options".into(),
            "Browsers may MIME-sniff responses.".into(),
            "Send X-Content-Type-Options: nosniff.",
        ));
    }
    if html && !h.contains_key("referrer-policy") {
        out.push((
            Severity::Info,
            "Missing Referrer-Policy".into(),
            "Browsers apply their default policy; full URLs may reach other sites.".into(),
            "Send Referrer-Policy: strict-origin-when-cross-origin or stricter.",
        ));
    }
    if html && !h.contains_key("permissions-policy") {
        out.push((
            Severity::Info,
            "Missing Permissions-Policy".into(),
            "Embedded content may use powerful browser features by default.".into(),
            "Send a Permissions-Policy that disables features the site does not use.",
        ));
    }
    for name in [
        "server",
        "x-powered-by",
        "x-aspnet-version",
        "x-aspnetmvc-version",
    ] {
        if let Some(v) = h
            .get(name)
            .filter(|v| v.chars().any(|c| c.is_ascii_digit()))
        {
            out.push((
                Severity::Info,
                format!("Version disclosed in {name}"),
                format!("{name}: {v}"),
                "Remove version numbers from response headers.",
            ));
        }
    }
    for cookie in h
        .get("set-cookie")
        .map(|c| c.lines().collect::<Vec<_>>())
        .unwrap_or_default()
    {
        let name = cookie.split('=').next().unwrap_or("").trim();
        let lc = cookie.to_ascii_lowercase();
        let missing: Vec<&str> = [("secure", https), ("httponly", true), ("samesite", true)]
            .into_iter()
            .filter(|(flag, wanted)| {
                *wanted
                    && !lc
                        .split(';')
                        .skip(1)
                        .any(|p| p.split('=').next().unwrap_or("").trim() == *flag)
            })
            .map(|(f, _)| f)
            .collect();
        if !missing.is_empty() {
            out.push((
                Severity::Low,
                format!("Cookie {name} without {}", missing.join(", ")),
                format!("Missing attributes: {}", missing.join(", ")),
                "Set Secure, HttpOnly and SameSite on session cookies.",
            ));
        }
    }
    out
}

pub(super) fn route_headers(headers: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let allowed = [
        "content-type",
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
        "set-cookie",
    ];
    headers
        .iter()
        .filter_map(|(name, value)| {
            let name = name.to_ascii_lowercase();
            allowed
                .contains(&name.as_str())
                .then(|| (name, value.clone()))
        })
        .collect()
}

/// Evaluate observed responses without issuing requests.
pub(crate) fn route_findings(
    method: &str,
    route: &str,
    status: u16,
    headers: &BTreeMap<String, String>,
) -> Vec<Finding> {
    issues(false, &route_headers(headers))
        .into_iter()
        .map(|(severity, title, detail, fix)| {
            observed_finding(severity, title, detail, fix, method, route, status)
        })
        .collect()
}

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
pub struct RuleCheck {
    pub rule: String,
    pub result: String,
}

/// Route-level rules supported by the offline and crawl coverage views.
pub(crate) fn route_checks(
    headers: &BTreeMap<String, String>,
    findings: &[Finding],
) -> Vec<RuleCheck> {
    let html = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .and_then(|(_, value)| value.split(';').next())
        .filter(|value| !value.trim().is_empty())
        .map(|kind| kind.trim().eq_ignore_ascii_case("text/html"));
    let cookies = headers
        .iter()
        .any(|(name, value)| name.eq_ignore_ascii_case("set-cookie") && !value.trim().is_empty());
    [
        ("headers.csp.missing", html),
        ("headers.framing.missing", html),
        ("headers.nosniff.missing", Some(true)),
        ("headers.referrer.missing", html),
        ("headers.permissions.missing", html),
        ("headers.cookie.attributes", Some(cookies)),
    ]
    .into_iter()
    .map(|(rule, applies)| {
        let triggered = findings
            .iter()
            .any(|finding| finding.observation.as_ref().is_some_and(|o| o.rule == rule));
        RuleCheck {
            rule: rule.into(),
            result: match applies {
                None => "unknown",
                Some(false) => "not_applicable",
                Some(true) if triggered => "finding",
                Some(true) => "passed",
            }
            .into(),
        }
    })
    .collect()
}

pub(crate) fn rule_for_title(title: &str) -> &'static str {
    match title {
        "Missing HSTS header" => "headers.hsts.missing",
        "Missing Content-Security-Policy" => "headers.csp.missing",
        "Page can be framed (clickjacking)" => "headers.framing.missing",
        "Missing X-Content-Type-Options" => "headers.nosniff.missing",
        "Missing Referrer-Policy" => "headers.referrer.missing",
        "Missing Permissions-Policy" => "headers.permissions.missing",
        title if title.starts_with("Version disclosed in ") => "headers.version.disclosed",
        title if title.starts_with("Cookie ") => "headers.cookie.attributes",
        _ => "headers.configuration",
    }
}

fn observed_finding(
    severity: Severity,
    title: String,
    detail: String,
    fix: &str,
    method: &str,
    route: &str,
    status: u16,
) -> Finding {
    let rule = rule_for_title(&title);
    let mut finding = Finding::new("headers", severity, title)
        .evidence(detail)
        .fix(fix);
    finding.observation = Some(Box::new(Observation {
        rule: rule.into(),
        method: method.into(),
        route: route.into(),
        status,
    }));
    finding
}

#[async_trait::async_trait]
impl Module for Headers {
    fn info(&self) -> ModuleInfo {
        ModuleInfo {
            name: "headers",
            phase: Phase::Analyze,
            description: "Security headers and cookie flags",
            needs_key: None,
            impact: Impact::Passive,
        }
    }

    async fn run(&self, ctx: &Ctx) -> anyhow::Result<()> {
        let apps = ctx.assets(AssetKind::WebApp);
        let mut checked_roots = BTreeMap::new();
        let https: std::collections::HashSet<String> = apps
            .iter()
            .filter_map(|a| a.key.strip_prefix("https://").map(str::to_owned))
            .collect();
        for app in apps {
            // The plain-HTTP twin of an HTTPS app only repeats its findings.
            if app
                .key
                .strip_prefix("http://")
                .is_some_and(|rest| https.contains(rest))
            {
                continue;
            }
            let Some(h) = app
                .attrs
                .get("headers")
                .and_then(|v| serde_json::from_value::<BTreeMap<String, String>>(v.clone()).ok())
            else {
                continue;
            };
            // Redirect responses only say where to go; judge the page they lead to.
            let Some(status) = app
                .attrs
                .get("status")
                .and_then(|v| v.as_u64())
                .and_then(|n| u16::try_from(n).ok())
            else {
                continue;
            };
            if (300..400).contains(&status) {
                continue;
            }
            let findings = issues(app.key.starts_with("https://"), &h)
                .into_iter()
                .map(|(sev, title, detail, fix)| {
                    observed_finding(sev, title, detail, fix, "GET", "/", status).on(app.id())
                })
                .collect::<Vec<_>>();
            let checks = route_checks(&h, &findings);
            checked_roots.insert(app.key.clone(), checks.clone());
            for finding in findings {
                ctx.finding(finding);
            }
            if (200..300).contains(&status) {
                ctx.asset(app.attr("headers_checked", true).attr(
                    "rule_checks",
                    serde_json::to_value(checks).unwrap_or_default(),
                ));
            }
        }
        for asset in ctx.assets(AssetKind::Url) {
            if asset.source != "http"
                || asset.attrs.get("coverage").and_then(|v| v.as_str()) != Some("observed")
            {
                continue;
            }
            let Some(route) = asset.attrs.get("route").and_then(|v| v.as_str()) else {
                continue;
            };
            let Some(status) = asset
                .attrs
                .get("status")
                .and_then(|v| v.as_u64())
                .and_then(|n| u16::try_from(n).ok())
            else {
                continue;
            };
            let Some(headers) = asset
                .attrs
                .get("headers")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
            else {
                continue;
            };
            let checks = if route == "/" {
                let origin = asset.key.trim_end_matches('/');
                let Some(checks) = checked_roots.get(origin) else {
                    continue;
                };
                checks.clone()
            } else {
                let findings = route_findings("GET", route, status, &headers);
                let checks = route_checks(&headers, &findings);
                for finding in findings {
                    ctx.finding(finding.on(asset.id()));
                }
                checks
            };
            ctx.asset(
                asset
                    .attr("coverage", "checked")
                    .attr("coverage_reason", "headers_evaluated")
                    .attr(
                        "rule_checks",
                        serde_json::to_value(checks).unwrap_or_default(),
                    ),
            );
        }
        Ok(())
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
    fn flags_missing_headers_and_cookie_flags() {
        let titles: Vec<String> = issues(
            true,
            &h(&[
                ("content-type", "text/html"),
                ("server", "nginx/1.18.0"),
                ("set-cookie", "sid=1; Path=/; HttpOnly"),
            ]),
        )
        .into_iter()
        .map(|i| i.1)
        .collect();
        assert_eq!(
            titles,
            [
                "Missing HSTS header",
                "Missing Content-Security-Policy",
                "Page can be framed (clickjacking)",
                "Missing X-Content-Type-Options",
                "Missing Referrer-Policy",
                "Missing Permissions-Policy",
                "Version disclosed in server",
                "Cookie sid without secure, samesite"
            ]
        );
    }

    #[test]
    fn well_configured_site_is_quiet() {
        let good = h(&[
            ("content-type", "text/html"),
            ("strict-transport-security", "max-age=31536000"),
            (
                "content-security-policy",
                "default-src 'self'; frame-ancestors 'none'",
            ),
            ("x-content-type-options", "nosniff"),
            ("referrer-policy", "strict-origin-when-cross-origin"),
            ("permissions-policy", "camera=(), microphone=()"),
            ("server", "nginx"),
            ("set-cookie", "sid=1; Secure; HttpOnly; SameSite=Lax"),
        ]);
        assert!(issues(true, &good).is_empty());
    }
}
