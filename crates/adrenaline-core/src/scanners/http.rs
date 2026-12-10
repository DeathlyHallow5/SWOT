//! HTTP(S) probe: status, title, headers, redirects, technologies, TLS certificate and CORS.

use super::{add_host, each, fingerprint, hosts_with_ips, net};
use crate::auth::Credentials;
use crate::model::{Asset, AssetKind, Confidence, Finding, Severity, asset_id};
use crate::module::{Ctx, Impact, Module, ModuleInfo, Phase};
use crate::scope::TargetKind;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::LazyLock;

pub struct Http;

/// Origin sent to test CORS; `.example` is reserved and never resolves.
pub const PROBE_ORIGIN: &str = "https://adrenaline-cors-check.example";

static TITLE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap());
static MIXED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)<(?:script|img|iframe|link|audio|video|source|embed|object)\b[^>]*?\s(?:src|href)\s*=\s*["']?(http://[^"'\s>]+)"#,
    )
    .unwrap()
});

/// Plain-HTTP resources an HTML page loads actively (scripts, frames, styles, media), at most 20.
pub fn mixed_content(body: &str) -> Vec<String> {
    MIXED
        .captures_iter(body)
        .filter_map(|c| c.get(1))
        .map(|m| m.as_str().chars().take(120).collect())
        .take(20)
        .collect()
}

pub fn title(body: &str) -> Option<String> {
    let t = TITLE.captures(body)?.get(1)?.as_str();
    let t = t.split_whitespace().collect::<Vec<_>>().join(" ");
    (!t.is_empty()).then(|| t.chars().take(200).collect())
}

pub fn header_map(h: &reqwest::header::HeaderMap) -> BTreeMap<String, String> {
    let mut m: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in h {
        if matches!(
            k.as_str(),
            "authorization" | "proxy-authorization" | "cookie"
        ) {
            continue;
        }
        let v = String::from_utf8_lossy(v.as_bytes())
            .chars()
            .take(2000)
            .collect::<String>();
        let v = if k == reqwest::header::SET_COOKIE {
            let mut parts = v.split(';');
            let name = parts
                .next()
                .unwrap_or("")
                .split('=')
                .next()
                .unwrap_or("")
                .trim();
            let mut safe = format!("{name}=[redacted]");
            for attribute in parts {
                let key = attribute.trim().split('=').next().unwrap_or("");
                if matches!(
                    key.to_ascii_lowercase().as_str(),
                    "secure" | "httponly" | "samesite"
                ) {
                    safe.push_str("; ");
                    safe.push_str(key);
                }
            }
            safe
        } else {
            v
        };
        m.entry(k.as_str().to_string())
            .and_modify(|o| {
                o.push('\n');
                o.push_str(&v)
            })
            .or_insert(v);
    }
    m
}

pub(super) struct Probe {
    pub(super) status: u16,
    pub(super) headers: BTreeMap<String, String>,
    pub(super) body: String,
    cert: Option<Vec<u8>>,
}

/// One GET. `auth` headers are added only when the caller established that `url` belongs to the
/// authenticated origin; redirects are never followed, so they cannot carry them elsewhere.
pub(super) async fn get(
    client: &reqwest::Client,
    url: &str,
    origin: Option<&str>,
    auth: Option<&Credentials>,
) -> Option<Probe> {
    let mut req = client.get(url);
    if let Some(o) = origin {
        req = req.header("Origin", o);
    }
    if let Some(auth) = auth {
        req = auth.apply(req);
    }
    let resp = req.send().await.ok()?;
    let status = resp.status().as_u16();
    let headers = header_map(resp.headers());
    let cert = resp
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .and_then(|t| t.peer_certificate())
        .map(<[u8]>::to_vec);
    let body = String::from_utf8_lossy(&net::body(resp).await).into_owned();
    Some(Probe {
        status,
        headers,
        body,
        cert,
    })
}

#[async_trait::async_trait]
impl Module for Http {
    fn info(&self) -> ModuleInfo {
        ModuleInfo {
            name: "http",
            phase: Phase::Probe,
            description: "Web apps on HTTP/HTTPS: status, title, headers, technologies, TLS certificate, CORS",
            needs_key: None,
            impact: Impact::Safe,
        }
    }

    async fn run(&self, ctx: &Ctx) -> anyhow::Result<()> {
        each(ctx, hosts_with_ips(ctx), 8, |(host, ips)| async move {
            probe_host(ctx, &host, ips[0]).await
        })
        .await;
        Ok(())
    }
}

/// Web ports the port scan found on `ip`, besides 80 and 443.
fn extra_web_ports(ctx: &Ctx, ip: IpAddr) -> Vec<u16> {
    let ip_id = asset_id(AssetKind::Ip, &ip.to_string());
    ctx.with_graph(|g| {
        let mut v: Vec<u16> = g
            .edges
            .iter()
            .filter(|e| e.from == ip_id && e.rel == "has_port")
            .filter_map(|e| g.assets.get(&e.to))
            .filter(|a| a.attrs.get("web").and_then(|w| w.as_bool()) == Some(true))
            .filter_map(|a| a.attrs.get("port")?.as_u64())
            .filter_map(|p| u16::try_from(p).ok())
            .filter(|p| *p != 80 && *p != 443)
            .collect();
        v.sort_unstable();
        v
    })
}

async fn probe_host(ctx: &Ctx, host: &str, ip: IpAddr) {
    let Ok(client) = net::target_client(host, ip) else {
        return;
    };
    let t = ctx.scope.target();
    let host_id = match t.kind {
        TargetKind::Ip => asset_id(AssetKind::Ip, host),
        TargetKind::Domain if host == t.host => asset_id(AssetKind::Domain, host),
        TargetKind::Domain => asset_id(AssetKind::Subdomain, host),
    };
    let url_host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let default_port = if host == t.host { t.port } else { None };
    let mut ports = vec![default_port];
    ports.extend(
        extra_web_ports(ctx, ip)
            .into_iter()
            .filter(|p| Some(*p) != default_port)
            .map(Some),
    );
    for (i, port) in ports.into_iter().enumerate() {
        let mut seen: BTreeMap<&str, (u16, Option<String>)> = BTreeMap::new();
        for scheme in ["https", "http"] {
            let origin = match port {
                Some(p) => format!("{scheme}://{url_host}:{p}"),
                None => format!("{scheme}://{url_host}"),
            };
            if let Some(r) = probe_origin(ctx, &client, &host_id, &origin, host, ip).await {
                seen.insert(scheme, r);
            }
            if ctx.is_cancelled() {
                return;
            }
        }
        // On a non-default port a service speaks one scheme; only judge redirects on the main one.
        if i > 0 {
            continue;
        }
        let redirects_to_https = seen
            .get("http")
            .and_then(|(_, l)| l.as_deref())
            .is_some_and(|l| l.starts_with("https://") || l.starts_with("//"));
        if seen.get("https").is_some_and(|(s, _)| *s < 400)
            && seen.get("http").is_some_and(|(s, _)| *s < 300)
            && !redirects_to_https
        {
            ctx.finding(
                Finding::new(
                    "http",
                    Severity::Low,
                    "HTTP is served without a redirect to HTTPS",
                )
                .on(host_id.clone())
                .detail(format!(
                    "http://{url_host}/ answers with content instead of redirecting."
                ))
                .fix("Redirect every plain-HTTP request to HTTPS and enable HSTS.")
                .rule("http.redirect.missing"),
            );
        }
    }
}

/// Probe one origin; returns its status and `Location` if it answered.
async fn probe_origin(
    ctx: &Ctx,
    client: &reqwest::Client,
    host_id: &str,
    origin: &str,
    host: &str,
    ip: IpAddr,
) -> Option<(u16, Option<String>)> {
    ctx.throttle().await.ok()?;
    let auth = ctx.credentials_for(origin);
    let p = get(client, &format!("{origin}/"), None, auth).await?;
    let location = p.headers.get("location").cloned();
    let techs = fingerprint::detect(&p.headers, &p.body);
    let mut app = Asset::new(AssetKind::WebApp, origin.to_string(), "http")
        .attr("status", p.status)
        .attr("ip", ip.to_string())
        .attr(
            "headers",
            serde_json::to_value(&p.headers).unwrap_or_default(),
        )
        .attr(
            "tech",
            techs.iter().map(fingerprint::Tech::key).collect::<Vec<_>>(),
        );
    if let Some(auth) = auth {
        app = app
            .attr("authenticated", true)
            .attr("auth_headers", auth.names());
    }
    if let Some(t) = title(&p.body) {
        app = app
            .attr("title", t.clone())
            .label(format!("{origin} · {t}"));
    }
    if let Some(l) = &location {
        app = app.attr("location", l.clone());
    }
    let app_id = ctx.asset(app)?;
    ctx.edge(host_id, &app_id, "serves");
    if origin.starts_with("https://") {
        let refs = mixed_content(&p.body);
        if !refs.is_empty() {
            ctx.finding(
                Finding::new("http", Severity::Low, "Mixed content on an HTTPS page")
                    .on(app_id.clone())
                    .detail(format!(
                        "{} active resource reference(s) use plain HTTP; browsers block or downgrade them.",
                        refs.len()
                    ))
                    .evidence(refs.iter().take(3).cloned().collect::<Vec<_>>().join("\n"))
                    .fix("Load scripts, styles, frames and media over HTTPS.")
                    .rule("http.mixed-content")
                    .confidence(Confidence::Likely),
            );
        }
    }
    for t in &techs {
        let key = t.key();
        let label = t
            .version
            .as_ref()
            .map(|v| format!("{} {v}", t.name))
            .unwrap_or_else(|| t.name.clone());
        if let Some(tid) = ctx.asset(
            Asset::new(AssetKind::Technology, key, "http")
                .label(label)
                .attr("category", t.category),
        ) {
            ctx.edge(&app_id, &tid, "uses");
        }
    }
    if let Some(der) = &p.cert {
        certificate(ctx, host, &app_id, der);
    }
    if let Some(start) = ctx
        .scope
        .target()
        .web_start
        .as_deref()
        .and_then(|url| url::Url::parse(url).ok())
        && start.origin().ascii_serialization() == origin
    {
        super::crawl::run(ctx, client, &app_id, ip, start, &p, auth).await;
    }
    // The CORS probe stays anonymous: it asks what any other site could read.
    cors(ctx, client, origin, &app_id).await;
    Some((p.status, location))
}

async fn cors(ctx: &Ctx, client: &reqwest::Client, origin: &str, app_id: &str) {
    if ctx.throttle().await.is_err() {
        return;
    }
    let Some(p) = get(client, &format!("{origin}/"), Some(PROBE_ORIGIN), None).await else {
        return;
    };
    let acao = p
        .headers
        .get("access-control-allow-origin")
        .map(String::as_str);
    let creds = p
        .headers
        .get("access-control-allow-credentials")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let (sev, title) = match (acao, creds) {
        (Some(PROBE_ORIGIN), true) => (Severity::High, "CORS trusts any origin, with credentials"),
        (Some("null"), true) => (
            Severity::Medium,
            "CORS trusts the null origin, with credentials",
        ),
        (Some(PROBE_ORIGIN), false) => (Severity::Low, "CORS reflects any origin"),
        _ => return,
    };
    ctx.finding(
        Finding::new("http", sev, title)
            .on(app_id.to_string())
            .detail("Another site can read responses from this origin in the visitor's browser.")
            .evidence(format!("Origin: {PROBE_ORIGIN}\n→ Access-Control-Allow-Origin: {}\n→ Access-Control-Allow-Credentials: {creds}", acao.unwrap_or("")))
            .fix("Allow only a fixed list of trusted origins.")
            .rule(crate::rules::legacy_rule("http", title)),
    );
}

/// Does certificate name `pattern` (possibly `*.example.com`) cover `host`?
pub fn name_matches(pattern: &str, host: &str) -> bool {
    let (p, h) = (pattern.to_ascii_lowercase(), host.to_ascii_lowercase());
    match p.strip_prefix("*.") {
        Some(base) => h
            .split_once('.')
            .is_some_and(|(first, rest)| !first.is_empty() && rest == base),
        None => p == h,
    }
}

fn certificate(ctx: &Ctx, host: &str, app_id: &str, der: &[u8]) {
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(der) else {
        return;
    };
    let fp = hex::encode(Sha256::digest(der));
    let names: Vec<String> = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|san| {
            san.value
                .general_names
                .iter()
                .filter_map(|n| {
                    if let x509_parser::extensions::GeneralName::DNSName(d) = n {
                        Some(d.to_string())
                    } else {
                        None
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let not_after = cert.validity().not_after.timestamp();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let self_signed = cert.subject() == cert.issuer();
    let cert_asset = Asset::new(AssetKind::Certificate, fp.clone(), "http")
        .label(format!("{} ({})", cert.subject(), &fp[..16]))
        .attr("subject", cert.subject().to_string())
        .attr("issuer", cert.issuer().to_string())
        .attr("not_after", cert.validity().not_after.to_string())
        .attr("names", names.clone());
    let Some(cid) = ctx.asset(cert_asset) else {
        return;
    };
    ctx.edge(app_id, &cid, "presents");
    for n in &names {
        add_host(ctx, n.trim_start_matches("*."));
    }
    let days = (not_after - now) / 86_400;
    let issue = |sev, title: &str, detail: String, fix: &str| {
        ctx.finding(
            Finding::new("http", sev, title)
                .on(app_id.to_string())
                .detail(detail)
                .evidence(format!("certificate {fp}"))
                .fix(fix)
                .rule(crate::rules::legacy_rule("http", title)),
        );
    };
    if not_after < now {
        issue(
            Severity::High,
            "TLS certificate expired",
            format!("Expired on {}.", cert.validity().not_after),
            "Renew the certificate.",
        );
    } else if days < 21 {
        issue(
            Severity::Medium,
            "TLS certificate expires soon",
            format!("{days} days left."),
            "Renew the certificate and automate renewal.",
        );
    }
    if self_signed {
        issue(
            Severity::Medium,
            "Self-signed TLS certificate",
            format!("Issuer: {}", cert.issuer()),
            "Use a certificate from a trusted CA.",
        );
    }
    let is_ip = host.parse::<IpAddr>().is_ok();
    if !is_ip && !names.is_empty() && !names.iter().any(|n| name_matches(n, host)) {
        issue(
            Severity::Medium,
            "TLS certificate does not cover this host",
            format!("{host} is not in: {}", names.join(", ")),
            "Issue a certificate that includes this name.",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn titles() {
        assert_eq!(
            title("<html><TITLE>\n  Admin \n Panel </title>").as_deref(),
            Some("Admin Panel")
        );
        assert_eq!(title("<title></title>"), None);
    }

    #[test]
    fn mixed_content_counts_active_plain_http_resources() {
        let body = r#"<script src="http://cdn.example.test/a.js"></script>
          <img src='http://img.example.test/x.png'>
          <link rel="stylesheet" href=http://x.test/s.css>
          <a href="http://other.test/">link, not mixed content</a>
          <script src="https://ok.test/b.js"></script>"#;
        assert_eq!(
            mixed_content(body),
            [
                "http://cdn.example.test/a.js",
                "http://img.example.test/x.png",
                "http://x.test/s.css"
            ]
        );
        assert!(mixed_content("<p>nothing</p>").is_empty());
    }

    #[test]
    fn wildcard_names() {
        assert!(name_matches("*.example.com", "www.example.com"));
        assert!(!name_matches("*.example.com", "a.b.example.com"));
        assert!(!name_matches("*.example.com", "example.com"));
        assert!(name_matches("Example.com", "example.com"));
    }
}
