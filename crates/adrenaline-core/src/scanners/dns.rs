//! DNS: subdomain brute force, resolution, mail policy and dangling CNAMEs.

use super::{add_host, each, net};
use crate::model::{Asset, AssetKind, Finding, Severity, asset_id};
use crate::module::{Ctx, Impact, Module, ModuleInfo, Phase};
use crate::scope::{TargetKind, is_public};
use hickory_resolver::proto::rr::{RData, RecordType};
use std::collections::HashSet;
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

/// Short list of names that exist on a lot of sites.
pub const WORDS: &[&str] = &[
    "www",
    "api",
    "app",
    "admin",
    "portal",
    "dev",
    "test",
    "staging",
    "stage",
    "beta",
    "demo",
    "mail",
    "webmail",
    "smtp",
    "mx",
    "vpn",
    "remote",
    "gw",
    "gateway",
    "auth",
    "sso",
    "login",
    "id",
    "accounts",
    "dashboard",
    "panel",
    "cpanel",
    "status",
    "monitor",
    "grafana",
    "kibana",
    "jenkins",
    "ci",
    "git",
    "gitlab",
    "jira",
    "wiki",
    "docs",
    "help",
    "support",
    "shop",
    "store",
    "pay",
    "cdn",
    "static",
    "assets",
    "img",
    "media",
    "files",
    "upload",
    "backup",
    "db",
    "sql",
    "mysql",
    "old",
    "new",
    "v1",
    "v2",
    "m",
    "mobile",
    "internal",
    "intranet",
    "crm",
    "erp",
    "hr",
    "blog",
    "news",
    "forum",
    "s3",
    "storage",
    "proxy",
    "ns1",
    "ns2",
    "autodiscover",
    "owa",
    "exchange",
    "preprod",
    "uat",
    "qa",
];

/// Hosting services where a CNAME to a deleted resource can be claimed by someone else.
pub const TAKEOVER_SUFFIXES: &[(&str, &str)] = &[
    (".github.io", "GitHub Pages"),
    (".herokuapp.com", "Heroku"),
    (".herokudns.com", "Heroku"),
    (".s3.amazonaws.com", "Amazon S3"),
    (".s3-website", "Amazon S3"),
    (".cloudfront.net", "CloudFront"),
    (".azurewebsites.net", "Azure App Service"),
    (".cloudapp.net", "Azure"),
    (".trafficmanager.net", "Azure Traffic Manager"),
    (".blob.core.windows.net", "Azure Storage"),
    (".netlify.app", "Netlify"),
    (".vercel.app", "Vercel"),
    (".pages.dev", "Cloudflare Pages"),
    (".myshopify.com", "Shopify"),
    (".ghost.io", "Ghost"),
    (".surge.sh", "Surge"),
    (".bitbucket.io", "Bitbucket"),
    (".readthedocs.io", "Read the Docs"),
    (".zendesk.com", "Zendesk"),
    (".wordpress.com", "WordPress.com"),
    (".fly.dev", "Fly.io"),
];

pub fn takeover_provider(cname: &str) -> Option<&'static str> {
    let c = cname.trim_end_matches('.').to_ascii_lowercase();
    TAKEOVER_SUFFIXES
        .iter()
        .find(|(s, _)| c.contains(s))
        .map(|(_, p)| *p)
}

/// What an SPF record allows, if anything is wrong with it.
pub fn spf_issue(txt: &[String]) -> Option<(Severity, &'static str)> {
    let spf: Vec<&String> = txt
        .iter()
        .filter(|t| t.to_ascii_lowercase().starts_with("v=spf1"))
        .collect();
    match spf.as_slice() {
        [] => Some((Severity::Low, "No SPF record")),
        [one] if one.contains("+all") => Some((Severity::Medium, "SPF allows every sender (+all)")),
        [one] if one.contains("?all") => Some((Severity::Low, "SPF ends with neutral ?all")),
        [_] => None,
        _ => Some((Severity::Low, "More than one SPF record (SPF fails)")),
    }
}

pub fn dmarc_issue(txt: &[String]) -> Option<(Severity, &'static str)> {
    let rec = txt
        .iter()
        .find(|t| t.to_ascii_lowercase().starts_with("v=dmarc1"));
    match rec {
        None => Some((Severity::Low, "No DMARC record")),
        Some(r) if r.replace(' ', "").to_ascii_lowercase().contains("p=none") => {
            Some((Severity::Info, "DMARC policy is p=none (monitoring only)"))
        }
        Some(_) => None,
    }
}

async fn lookup_ips(r: &hickory_resolver::TokioResolver, host: &str) -> Vec<IpAddr> {
    r.lookup_ip(host)
        .await
        .map(|l| l.iter().collect())
        .unwrap_or_default()
}

async fn txt(r: &hickory_resolver::TokioResolver, name: &str) -> Vec<String> {
    r.txt_lookup(name)
        .await
        .map(|l| {
            l.iter()
                .map(|t| {
                    t.txt_data()
                        .iter()
                        .map(|p| String::from_utf8_lossy(p).into_owned())
                        .collect::<String>()
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Brute force of common names, ignoring wildcard answers.
pub struct Brute;

#[async_trait::async_trait]
impl Module for Brute {
    fn info(&self) -> ModuleInfo {
        ModuleInfo {
            name: "dns-brute",
            phase: Phase::Discover,
            description: "Common subdomain names, wildcard-aware",
            needs_key: None,
            impact: Impact::Safe,
        }
    }

    async fn run(&self, ctx: &Ctx) -> anyhow::Result<()> {
        let t = ctx.scope.target();
        if t.kind != TargetKind::Domain {
            return Ok(());
        }
        let r = net::resolver()?;
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(7);
        let wildcard: HashSet<IpAddr> = lookup_ips(&r, &format!("adrenaline-{nonce:x}.{}", t.host))
            .await
            .into_iter()
            .collect();
        if !wildcard.is_empty() {
            ctx.log(
                "info",
                format!(
                    "wildcard DNS detected ({} addresses), filtering",
                    wildcard.len()
                ),
            );
        }
        let names: Vec<String> = WORDS.iter().map(|w| format!("{w}.{}", t.host)).collect();
        each(ctx, names, 16, |name| {
            let (r, wildcard) = (&r, &wildcard);
            async move {
                if ctx.throttle().await.is_err() {
                    return;
                }
                let ips = lookup_ips(r, &name).await;
                if !ips.is_empty() && !ips.iter().all(|ip| wildcard.contains(ip)) {
                    add_host(ctx, &name);
                }
            }
        })
        .await;
        Ok(())
    }
}

/// Resolution of every known host, mail policy of the apex and dangling CNAMEs.
pub struct Dns;

#[async_trait::async_trait]
impl Module for Dns {
    fn info(&self) -> ModuleInfo {
        ModuleInfo {
            name: "dns",
            phase: Phase::Resolve,
            description: "A/AAAA/CNAME/MX/NS/TXT, SPF and DMARC, dangling CNAMEs",
            needs_key: None,
            impact: Impact::Passive,
        }
    }

    async fn run(&self, ctx: &Ctx) -> anyhow::Result<()> {
        let t = ctx.scope.target().clone();
        if t.kind != TargetKind::Domain {
            return Ok(());
        }
        let r = net::resolver()?;
        let hosts: Vec<String> = [AssetKind::Domain, AssetKind::Subdomain]
            .into_iter()
            .flat_map(|k| ctx.assets(k))
            .map(|a| a.key)
            .collect();
        each(ctx, hosts, 16, |host| {
            let r = &r;
            async move {
                if ctx.throttle().await.is_err() {
                    return;
                }
                resolve_host(ctx, r, &host).await;
            }
        })
        .await;
        mail_policy(ctx, &r, &t.host).await;
        Ok(())
    }
}

async fn resolve_host(ctx: &Ctx, r: &hickory_resolver::TokioResolver, host: &str) {
    let kind = if host == ctx.scope.target().host {
        AssetKind::Domain
    } else {
        AssetKind::Subdomain
    };
    let host_id = asset_id(kind, host);
    let cname = r.lookup(host, RecordType::CNAME).await.ok().and_then(|l| {
        l.iter().find_map(|d| {
            if let RData::CNAME(c) = d {
                Some(c.0.to_utf8())
            } else {
                None
            }
        })
    });
    let ips = lookup_ips(r, host).await;
    if let Some(c) = &cname {
        let c = c.trim_end_matches('.');
        if let Some(rid) = ctx.asset(
            Asset::new(AssetKind::Record, format!("CNAME {c}"), "dns")
                .label(format!("{host} → {c}")),
        ) {
            ctx.edge(&host_id, &rid, "alias_of");
        }
        if ips.is_empty() {
            let (sev, title) = match takeover_provider(c) {
                Some(p) => (Severity::High, format!("Possible subdomain takeover ({p})")),
                None => (Severity::Medium, "Dangling CNAME".to_string()),
            };
            let rule = crate::rules::legacy_rule("dns", &title);
            ctx.finding(
                Finding::new("dns", sev, title)
                    .on(host_id.clone())
                    .detail(format!(
                        "{host} is an alias of {c}, which does not resolve."
                    ))
                    .evidence(format!("{host}. CNAME {c}."))
                    .fix("Remove the CNAME record or claim the resource it points to.")
                    .rule(rule),
            );
        }
    }
    for ip in ips {
        if ctx.scope.admit_ip(host, ip) {
            if let Some(iid) = ctx.asset(Asset::new(AssetKind::Ip, ip.to_string(), "dns")) {
                ctx.edge(&host_id, &iid, "resolves_to");
            }
        } else if !is_public(ip) {
            ctx.finding(
                Finding::new(
                    "dns",
                    Severity::Low,
                    "Public DNS name points to an internal address",
                )
                .on(host_id.clone())
                .evidence(format!("{host} → {ip}"))
                .detail("Internal addressing is visible to anyone; the host was not scanned.")
                .fix("Serve internal names from an internal DNS zone only.")
                .rule("dns.internal-address"),
            );
        }
    }
}

async fn mail_policy(ctx: &Ctx, r: &hickory_resolver::TokioResolver, domain: &str) {
    let dom_id = asset_id(AssetKind::Domain, domain);
    if let Ok(mx) = r.mx_lookup(domain).await {
        for m in mx.iter() {
            let ex = m.exchange().to_utf8();
            let ex = ex.trim_end_matches('.');
            // "MX 0 ." is a null MX: the domain explicitly accepts no mail.
            if ex.is_empty() {
                continue;
            }
            if let Some(id) = ctx.asset(
                Asset::new(AssetKind::Record, format!("MX {ex}"), "dns")
                    .attr("preference", m.preference()),
            ) {
                ctx.edge(&dom_id, &id, "mail_by");
            }
        }
    }
    if let Ok(ns) = r.ns_lookup(domain).await {
        for n in ns.iter() {
            let n = n.0.to_utf8();
            if let Some(id) = ctx.asset(Asset::new(
                AssetKind::Record,
                format!("NS {}", n.trim_end_matches('.')),
                "dns",
            )) {
                ctx.edge(&dom_id, &id, "served_by");
            }
        }
    }
    let has_mx = ctx.with_graph(|g| g.assets.keys().any(|k| k.starts_with("record:MX ")));
    let txt_apex = txt(r, domain).await;
    let dmarc = txt(r, &format!("_dmarc.{domain}")).await;
    for (issue, rec) in [
        (spf_issue(&txt_apex), "SPF"),
        (dmarc_issue(&dmarc), "DMARC"),
    ] {
        if let Some((sev, title)) = issue {
            // Without MX the domain does not send mail, so missing policies matter less.
            let sev = if has_mx { sev } else { Severity::Info };
            ctx.finding(
                Finding::new("dns", sev, title)
                    .on(dom_id.clone())
                    .detail(format!(
                        "{rec} decides whether others can send e-mail as {domain}."
                    ))
                    .fix(if rec == "SPF" {
                        "Publish one SPF record ending in -all or ~all."
                    } else {
                        "Publish a DMARC record with p=quarantine or p=reject."
                    })
                    .rule(crate::rules::legacy_rule("dns", title)),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn mail_policies() {
        assert_eq!(
            spf_issue(&s(&["google-site-verification=x"])).unwrap().1,
            "No SPF record"
        );
        assert_eq!(
            spf_issue(&s(&["v=spf1 include:_spf.google.com +all"]))
                .unwrap()
                .0,
            Severity::Medium
        );
        assert!(spf_issue(&s(&["v=spf1 -all"])).is_none());
        assert!(spf_issue(&s(&["v=spf1 -all", "v=spf1 ~all"])).is_some());
        assert_eq!(
            dmarc_issue(&s(&["v=DMARC1; p=none; rua=mailto:x"]))
                .unwrap()
                .0,
            Severity::Info
        );
        assert!(dmarc_issue(&s(&["v=DMARC1; p=reject"])).is_none());
    }

    #[test]
    fn takeover_providers() {
        assert_eq!(
            takeover_provider("old-site.github.io."),
            Some("GitHub Pages")
        );
        assert_eq!(takeover_provider("x.example.net"), None);
    }
}
