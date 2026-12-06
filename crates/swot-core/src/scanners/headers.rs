//! Security headers and cookie flags of every web app the probe found. No traffic of its own.

use crate::model::{AssetKind, Finding, Severity};
use crate::module::{Ctx, Module, ModuleInfo, Phase};
use std::collections::BTreeMap;

pub struct Headers;

/// (severity, title, detail, fix) for one response.
pub fn issues(
    https: bool,
    h: &BTreeMap<String, String>,
) -> Vec<(Severity, String, String, &'static str)> {
    let mut out = vec![];
    let html = h.get("content-type").is_some_and(|c| c.contains("html"));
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
        && !csp
            .as_deref()
            .is_some_and(|c| c.contains("frame-ancestors"))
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
            .filter(|(flag, wanted)| *wanted && !lc.split(';').any(|p| p.trim().starts_with(flag)))
            .map(|(f, _)| f)
            .collect();
        if !missing.is_empty() {
            out.push((
                Severity::Low,
                format!("Cookie {name} without {}", missing.join(", ")),
                cookie.chars().take(120).collect(),
                "Set Secure, HttpOnly and SameSite on session cookies.",
            ));
        }
    }
    out
}

#[async_trait::async_trait]
impl Module for Headers {
    fn info(&self) -> ModuleInfo {
        ModuleInfo {
            name: "headers",
            phase: Phase::Analyze,
            description: "Security headers and cookie flags",
            needs_key: None,
            active: false,
        }
    }

    async fn run(&self, ctx: &Ctx) -> anyhow::Result<()> {
        let apps = ctx.assets(AssetKind::WebApp);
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
            if app
                .attrs
                .get("status")
                .and_then(|s| s.as_u64())
                .is_some_and(|s| (300..400).contains(&s))
            {
                continue;
            }
            for (sev, title, detail, fix) in issues(app.key.starts_with("https://"), &h) {
                ctx.finding(
                    Finding::new("headers", sev, title)
                        .on(app.id())
                        .detail(detail)
                        .fix(fix),
                );
            }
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
            ("server", "nginx"),
            ("set-cookie", "sid=1; Secure; HttpOnly; SameSite=Lax"),
        ]);
        assert!(issues(true, &good).is_empty());
    }
}
