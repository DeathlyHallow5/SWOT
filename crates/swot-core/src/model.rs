//! What a scan produces: assets, the edges between them, findings and the live event stream.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use time::OffsetDateTime;

/// How bad a finding is. Ordered, so `Severity::High > Severity::Low`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// How strongly the evidence supports a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    /// Derived from a version string or inventory match; not verified on the running service.
    Tentative,
    /// A response or record directly shows the condition.
    Likely,
    /// Verified with an additional observation.
    Confirmed,
}

/// The kind of thing an [`Asset`] describes. The key of an asset is unique per kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {
    /// Registered domain (the scan root or another apex found on the way).
    Domain,
    /// Any host name below a domain.
    Subdomain,
    /// IPv4 or IPv6 address.
    Ip,
    /// `ip:port/tcp`.
    Port,
    /// Web application at an origin, e.g. `https://app.example.com`.
    WebApp,
    /// Technology with an optional version, e.g. `nginx 1.25.3`.
    Technology,
    /// TLS certificate, keyed by its SHA-256 fingerprint.
    Certificate,
    /// Interesting URL: admin panel, API endpoint, archived page…
    Url,
    /// Name server, mail server, registrar and other DNS/WHOIS facts.
    Record,
}

/// One node of the attack-surface graph.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Asset {
    pub kind: AssetKind,
    /// Stable identity within its kind (host name, IP, `ip:port`, origin, `name@version`…).
    pub key: String,
    /// Human-readable label for the dashboard and reports.
    pub label: String,
    /// Free-form attributes (status code, title, banner, issuer, expiry…).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attrs: BTreeMap<String, serde_json::Value>,
    /// Module that reported it first.
    pub source: String,
}

impl Asset {
    pub fn new(kind: AssetKind, key: impl Into<String>, source: &str) -> Self {
        let key = key.into();
        Self {
            kind,
            label: key.clone(),
            key,
            attrs: BTreeMap::new(),
            source: source.to_string(),
        }
    }

    pub fn label(mut self, label: impl Into<String>) -> Self {
        self.label = label.into();
        self
    }

    pub fn attr(mut self, name: &str, value: impl Into<serde_json::Value>) -> Self {
        self.attrs.insert(name.to_string(), value.into());
        self
    }

    /// `kind:key`, unique across the whole graph.
    pub fn id(&self) -> String {
        asset_id(self.kind, &self.key)
    }
}

pub fn asset_id(kind: AssetKind, key: &str) -> String {
    let kind = serde_json::to_value(kind)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default();
    format!("{kind}:{key}")
}

/// Directed relation between two assets, e.g. `subdomain → ip` ("resolves to").
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Edge {
    pub from: String,
    pub to: String,
    pub rel: String,
}

/// Something worth a human's attention.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub module: String,
    pub severity: Severity,
    pub title: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    /// Asset id (`kind:key`) the finding is about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset: Option<String>,
    /// Raw evidence: response excerpt, header, record…
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remediation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation: Option<Box<Observation>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classification: Option<Box<Classification>>,
    /// Absent in older snapshots and for modules that have not adopted it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<Confidence>,
    /// Stable rule identifier (`tls.version.tls10`); see [`crate::rules`]. Findings with an
    /// `observation` carry the rule there instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Classification {
    pub cve: Option<String>,
    pub cwe: Option<String>,
    pub cvss: Option<String>,
    /// Where the classification comes from (`osv`, `vendor`…).
    pub source: String,
    /// Identifier in that source, e.g. the advisory id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// HTTPS link to the source's page for the reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Observation {
    pub rule: String,
    pub method: String,
    pub route: String,
    pub status: u16,
}

impl Finding {
    pub fn new(module: &str, severity: Severity, title: impl Into<String>) -> Self {
        Self {
            module: module.to_string(),
            severity,
            title: title.into(),
            detail: String::new(),
            asset: None,
            evidence: None,
            remediation: String::new(),
            observation: None,
            classification: None,
            confidence: None,
            rule: None,
        }
    }

    pub fn rule(mut self, r: impl Into<String>) -> Self {
        self.rule = Some(r.into());
        self
    }

    pub fn confidence(mut self, c: Confidence) -> Self {
        self.confidence = Some(c);
        self
    }

    pub fn detail(mut self, d: impl Into<String>) -> Self {
        self.detail = d.into();
        self
    }

    pub fn on(mut self, asset_id: impl Into<String>) -> Self {
        self.asset = Some(asset_id.into());
        self
    }

    pub fn evidence(mut self, e: impl Into<String>) -> Self {
        self.evidence = Some(e.into());
        self
    }

    pub fn fix(mut self, r: impl Into<String>) -> Self {
        self.remediation = r.into();
        self
    }
}

/// Live stream of a scan, replayable from any sequence number.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum Event {
    ModuleStarted {
        module: String,
    },
    ModuleFinished {
        module: String,
        ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    Asset(Asset),
    Edge(Edge),
    Finding(Finding),
    Log {
        level: String,
        message: String,
    },
    Progress {
        done: u32,
        total: u32,
    },
}

/// An [`Event`] with its position in the stream and time.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Stamped {
    pub seq: u64,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    #[serde(flatten)]
    pub event: Event,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_orders_and_serialises() {
        assert!(Severity::Critical > Severity::High && Severity::Low > Severity::Info);
        assert_eq!(
            serde_json::to_string(&Severity::Medium).unwrap(),
            "\"medium\""
        );
    }

    #[test]
    fn asset_ids_are_kind_scoped() {
        let a = Asset::new(AssetKind::WebApp, "https://example.com", "http").attr("status", 200);
        assert_eq!(a.id(), "web_app:https://example.com");
        assert_eq!(a.attrs["status"], 200);
    }

    #[test]
    fn events_are_tagged() {
        let e = Event::Finding(
            Finding::new("tls", Severity::High, "Certificate expired").on("web_app:https://x"),
        );
        let v = serde_json::to_value(&e).unwrap();
        assert_eq!(v["kind"], "finding");
        assert_eq!(v["data"]["severity"], "high");
    }
}
