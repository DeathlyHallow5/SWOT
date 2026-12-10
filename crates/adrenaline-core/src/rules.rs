//! Stable rule identifiers for findings.
//!
//! A rule names *what* was checked (`tls.version.tls10`, `dns.spf.missing`) independently of the
//! finding's title or wording. New findings carry it in [`Finding::rule`]; findings in older
//! snapshots get the same identifier derived from their module and title, so a comparison or a
//! timeline never splits one condition into two because the text changed.

use crate::model::Finding;

/// Rule identifier of a finding: the HTTP observation's rule, the explicit rule, or the legacy
/// mapping from module and title. `legacy` when nothing applies.
pub fn rule_of(f: &Finding) -> String {
    if let Some(o) = &f.observation {
        return o.rule.clone();
    }
    if let Some(r) = &f.rule {
        return r.clone();
    }
    legacy_rule(&f.module, &f.title).to_string()
}

/// Rule identifier for a finding written before rules were recorded.
pub fn legacy_rule(module: &str, title: &str) -> &'static str {
    match module {
        "headers" => crate::scanners::headers::rule_for_title(title),
        "ports" => "ports.exposed",
        "exposures" => crate::scanners::exposures::CHECKS
            .iter()
            .find(|c| c.title == title)
            .map_or("exposures.unknown", |c| c.rule),
        "signatures" => crate::scanners::signatures::legacy_rule(title),
        "advisories" => "advisories.match",
        "http" => match title {
            "TLS certificate expired" => "tls.certificate.expired",
            "TLS certificate expires soon" => "tls.certificate.expiring",
            "Self-signed TLS certificate" => "tls.certificate.self-signed",
            "TLS certificate does not cover this host" => "tls.certificate.name-mismatch",
            "HTTP is served without a redirect to HTTPS" => "http.redirect.missing",
            "CORS trusts any origin, with credentials" => "http.cors.any-origin-credentials",
            "CORS trusts the null origin, with credentials" => "http.cors.null-origin-credentials",
            "CORS reflects any origin" => "http.cors.reflected",
            "Mixed content on an HTTPS page" => "http.mixed-content",
            _ => "legacy",
        },
        "dns" => match title {
            "No SPF record" => "dns.spf.missing",
            "SPF allows every sender (+all)" => "dns.spf.permissive",
            "SPF ends with neutral ?all" => "dns.spf.neutral",
            "More than one SPF record (SPF fails)" => "dns.spf.multiple",
            "No DMARC record" => "dns.dmarc.missing",
            "DMARC policy is p=none (monitoring only)" => "dns.dmarc.none",
            "Dangling CNAME" => "dns.cname.dangling",
            "Public DNS name points to an internal address" => "dns.internal-address",
            t if t.starts_with("Possible subdomain takeover") => "dns.cname.takeover",
            _ => "legacy",
        },
        _ => "legacy",
    }
}

/// What tells two findings of the same rule and location apart, when the rule alone does not.
pub fn discriminator(f: &Finding, rule: &str) -> String {
    match rule {
        "headers.cookie.attributes" => f
            .title
            .split_once(" without ")
            .map_or(f.title.as_str(), |(name, _)| name)
            .to_string(),
        "advisories.match" => f
            .classification
            .as_ref()
            .and_then(|c| c.reference.clone())
            .unwrap_or_else(|| f.title.clone()),
        "headers.version.disclosed"
        | "headers.configuration"
        | "legacy"
        | "exposures.unknown"
        | "signatures.unknown" => f.title.clone(),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Classification, Severity};

    #[test]
    fn explicit_rules_win_and_legacy_titles_map() {
        let explicit = Finding::new("ports", Severity::Low, "Anything").rule("ports.exposed");
        assert_eq!(rule_of(&explicit), "ports.exposed");
        let old = Finding::new("dns", Severity::Low, "No SPF record");
        assert_eq!(rule_of(&old), "dns.spf.missing");
        assert_eq!(
            rule_of(&Finding::new(
                "dns",
                Severity::High,
                "Possible subdomain takeover (GitHub Pages)"
            )),
            "dns.cname.takeover"
        );
        assert_eq!(
            rule_of(&Finding::new(
                "exposures",
                Severity::High,
                "Git repository exposed"
            )),
            "exposures.git"
        );
        assert_eq!(
            rule_of(&Finding::new(
                "signatures",
                Severity::Medium,
                "Admin panel: Grafana 10.1.0"
            )),
            "signatures.grafana"
        );
        assert_eq!(
            rule_of(&Finding::new(
                "http",
                Severity::High,
                "TLS certificate expired"
            )),
            "tls.certificate.expired"
        );
        assert_eq!(
            rule_of(&Finding::new("other", Severity::Info, "x")),
            "legacy"
        );
    }

    #[test]
    fn discriminators_separate_what_rules_do_not() {
        let mut a = Finding::new("advisories", Severity::Low, "Known vulnerability X in y 1");
        a.classification = Some(Box::new(Classification {
            cve: None,
            cwe: None,
            cvss: None,
            source: "osv".into(),
            reference: Some("X".into()),
            url: None,
        }));
        assert_eq!(discriminator(&a, "advisories.match"), "X");
        let cookie = Finding::new("headers", Severity::Low, "Cookie sid without secure");
        assert_eq!(
            discriminator(&cookie, "headers.cookie.attributes"),
            "Cookie sid"
        );
        assert_eq!(discriminator(&cookie, "tls.version.tls10"), "");
    }
}
