//! SARIF 2.1.0: one run per snapshot, one result per finding, one rule per rule identifier.
//!
//! Levels follow severity, `security-severity` lets GitHub code scanning sort by it, `rank`
//! carries the confidence, `partialFingerprints` carries the stable finding id, and with a
//! baseline every result states whether it is new, unchanged or absent.

use super::location_uri;
use crate::diff::{Diff, Snapshot};
use crate::model::{Confidence, Finding, Severity};
use crate::{history, rules};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

pub const SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";

/// SARIF level for a severity.
pub fn level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

/// GitHub's `security-severity` score band for a severity.
pub fn security_severity(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "9.5",
        Severity::High => "8.0",
        Severity::Medium => "5.5",
        Severity::Low => "3.0",
        Severity::Info => "1.0",
    }
}

/// SARIF rank (0–100) for a confidence. Findings without one are observed in a response.
pub fn rank(confidence: Option<Confidence>) -> f64 {
    match confidence.unwrap_or(Confidence::Likely) {
        Confidence::Tentative => 25.0,
        Confidence::Likely => 60.0,
        Confidence::Confirmed => 100.0,
    }
}

fn severity_word(severity: Severity) -> String {
    serde_json::to_value(severity)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// `tls.version.tls10` → `TlsVersionTls10`.
fn rule_name(rule: &str) -> String {
    rule.split(['.', '-', '_'])
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => first.to_uppercase().chain(chars).collect::<String>(),
                None => String::new(),
            }
        })
        .collect()
}

struct Rule {
    id: String,
    title: String,
    detail: String,
    remediation: String,
    module: String,
    severity: Severity,
    cwe: Option<String>,
}

impl Rule {
    fn json(&self) -> Value {
        let mut tags = vec!["security".to_owned(), self.module.clone()];
        if let Some(cwe) = &self.cwe {
            tags.push(format!("external/cwe/{}", cwe.to_ascii_lowercase()));
        }
        let help = if self.remediation.is_empty() {
            self.title.clone()
        } else {
            self.remediation.clone()
        };
        json!({
            "id": self.id,
            "name": rule_name(&self.id),
            "shortDescription": { "text": self.title },
            "fullDescription": { "text": if self.detail.is_empty() { &self.title } else { &self.detail } },
            "help": { "text": help, "markdown": help },
            "defaultConfiguration": { "level": level(self.severity) },
            "properties": {
                "tags": tags,
                "security-severity": security_severity(self.severity),
                "problem.severity": severity_word(self.severity),
            }
        })
    }
}

/// `new`, `unchanged`, `updated` or `absent`, plus whether the finding was not rechecked.
#[derive(Clone, Copy)]
enum Baseline {
    New,
    Unchanged,
    Absent,
    NotRechecked,
}

fn result(target: &str, finding: &Finding, rule_index: usize, baseline: Option<Baseline>) -> Value {
    let rule = rules::rule_of(finding);
    let asset = finding
        .asset
        .clone()
        .or_else(|| {
            finding
                .observation
                .as_ref()
                .map(|o| format!("{} {}", o.method, o.route))
        })
        .unwrap_or_else(|| format!("domain:{target}"));
    let mut text = finding.title.clone();
    if let Some(o) = &finding.observation {
        text.push_str(&format!(" ({} {} → HTTP {})", o.method, o.route, o.status));
    }
    if !finding.detail.is_empty() {
        text.push_str("\n\n");
        text.push_str(&finding.detail);
    }
    let mut properties = Map::new();
    properties.insert("module".into(), json!(finding.module));
    properties.insert("severity".into(), json!(severity_word(finding.severity)));
    properties.insert(
        "confidence".into(),
        json!(finding.confidence.unwrap_or(Confidence::Likely)),
    );
    properties.insert("asset".into(), json!(asset));
    if let Some(o) = &finding.observation {
        properties.insert("observation".into(), json!(o));
    }
    if let Some(c) = &finding.classification {
        properties.insert("classification".into(), json!(c));
    }
    if !finding.remediation.is_empty() {
        properties.insert("remediation".into(), json!(finding.remediation));
    }
    if matches!(baseline, Some(Baseline::NotRechecked)) {
        properties.insert("recheck".into(), json!("not_rechecked"));
    }
    let mut value = json!({
        "ruleId": rule,
        "ruleIndex": rule_index,
        "level": level(finding.severity),
        "rank": rank(finding.confidence),
        "message": { "text": text },
        "locations": [{
            "physicalLocation": { "artifactLocation": { "uri": location_uri(&asset) } },
            "logicalLocations": [{ "name": asset, "kind": "resource" }]
        }],
        "partialFingerprints": {
            format!("{}/findingId", crate::PRODUCT.to_ascii_lowercase()): history::finding_id(target, finding)
        },
        "properties": properties
    });
    if let Some(state) = baseline {
        value["baselineState"] = json!(match state {
            Baseline::New => "new",
            Baseline::Unchanged | Baseline::NotRechecked => "unchanged",
            Baseline::Absent => "absent",
        });
    }
    value
}

/// Build the SARIF log. With `baseline` (the diff of an earlier snapshot against this one), every
/// result carries a `baselineState`; resolved and not-rechecked findings of the baseline appear as
/// `absent` and `unchanged` results respectively.
pub fn sarif(snapshot: &Snapshot, baseline: Option<&Diff>) -> Value {
    let target = snapshot.target.host.as_str();
    let findings: Vec<(&Finding, Option<Baseline>)> = match baseline {
        None => snapshot.findings.iter().map(|f| (f, None)).collect(),
        Some(diff) => diff
            .new_findings
            .iter()
            .map(|f| (f, Some(Baseline::New)))
            .chain(
                diff.persistent_findings
                    .iter()
                    .map(|f| (f, Some(Baseline::Unchanged))),
            )
            .chain(
                diff.unverified_findings
                    .iter()
                    .map(|f| (f, Some(Baseline::NotRechecked))),
            )
            .chain(
                diff.resolved_findings
                    .iter()
                    .map(|f| (f, Some(Baseline::Absent))),
            )
            .collect(),
    };
    let mut rules_by_id: BTreeMap<String, usize> = BTreeMap::new();
    let mut rule_list: Vec<Rule> = Vec::new();
    let mut results = Vec::new();
    for (finding, state) in findings {
        let id = rules::rule_of(finding);
        let index = match rules_by_id.get(&id) {
            Some(&index) => {
                let rule = &mut rule_list[index];
                if finding.severity > rule.severity {
                    rule.severity = finding.severity;
                }
                if rule.cwe.is_none() {
                    rule.cwe = finding.classification.as_ref().and_then(|c| c.cwe.clone());
                }
                index
            }
            None => {
                rule_list.push(Rule {
                    id: id.clone(),
                    title: finding.title.clone(),
                    detail: finding.detail.clone(),
                    remediation: finding.remediation.clone(),
                    module: finding.module.clone(),
                    severity: finding.severity,
                    cwe: finding.classification.as_ref().and_then(|c| c.cwe.clone()),
                });
                rules_by_id.insert(id, rule_list.len() - 1);
                rule_list.len() - 1
            }
        };
        results.push(result(target, finding, index, state));
    }
    let rfc3339 = |t: time::OffsetDateTime| {
        t.format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default()
    };
    let product = crate::PRODUCT.to_ascii_lowercase();
    json!({
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": crate::PRODUCT,
                    "version": crate::VERSION,
                    "semanticVersion": crate::VERSION,
                    "informationUri": crate::REPOSITORY,
                    "rules": rule_list.iter().map(Rule::json).collect::<Vec<_>>()
                }
            },
            "automationDetails": { "id": format!("{product}/{target}/") },
            "invocations": [{
                "executionSuccessful": snapshot.completed != Some(false),
                "startTimeUtc": rfc3339(snapshot.started),
                "endTimeUtc": rfc3339(snapshot.finished)
            }],
            "results": results,
            "columnKind": "utf16CodeUnits",
            "properties": {
                "target": snapshot.target,
                "completed": snapshot.completed,
                "modules": snapshot.modules,
                "authentication": snapshot.authentication,
                "baseline": baseline.is_some(),
                "assets": snapshot.assets.len()
            }
        }]
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::diff;
    use crate::model::{Asset, AssetKind, Classification, Observation};
    use crate::{Graph, Target};

    fn snapshot(findings: Vec<Finding>, assets: Vec<Asset>) -> Snapshot {
        let mut graph = Graph::default();
        for asset in assets {
            graph.assets.insert(asset.id(), asset);
        }
        graph.findings = findings;
        let at = time::OffsetDateTime::UNIX_EPOCH;
        let mut snapshot = Snapshot::from_graph(
            Target::parse("https://app.example.test/", false).unwrap(),
            at,
            at + time::Duration::seconds(30),
            &graph,
        );
        snapshot.completed = Some(true);
        snapshot
    }

    fn csp(route: &str) -> Finding {
        let mut f = Finding::new("headers", Severity::Low, "Missing Content-Security-Policy")
            .on(format!("url:https://app.example.test{route}"))
            .evidence("No second line of defence against XSS.")
            .fix("Define a Content-Security-Policy.");
        f.observation = Some(Box::new(Observation {
            rule: "headers.csp.missing".into(),
            method: "GET".into(),
            route: route.into(),
            status: 200,
        }));
        f
    }

    fn advisory() -> Finding {
        let mut f = Finding::new(
            "advisories",
            Severity::High,
            "Known vulnerability TEST-1 in jQuery 3.4.1",
        )
        .on("technology:jQuery@3.4.1")
        .detail("jQuery 3.4.1 is affected by TEST-1.")
        .fix("Upgrade jQuery to 3.5.0 or later.")
        .rule("advisories.match")
        .confidence(Confidence::Tentative);
        f.classification = Some(Box::new(Classification {
            cve: Some("CVE-0000-0001".into()),
            cwe: Some("CWE-79".into()),
            cvss: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N".into()),
            source: "osv".into(),
            reference: Some("TEST-1".into()),
            url: Some("https://example.test/TEST-1".into()),
        }));
        f
    }

    fn assets() -> Vec<Asset> {
        vec![
            Asset::new(AssetKind::WebApp, "https://app.example.test", "http").attr("status", 200),
            Asset::new(AssetKind::Url, "https://app.example.test/login", "http")
                .attr("route", "/login")
                .attr("coverage", "checked"),
            Asset::new(AssetKind::Technology, "jQuery@3.4.1", "http").attr("category", "library"),
        ]
    }

    #[test]
    fn log_validates_against_the_sarif_schema() {
        let current = snapshot(vec![csp("/login"), advisory()], assets());
        let log = sarif(&current, None);
        let schema: Value = serde_json::from_str(include_str!("../../schemas/sarif-2.1.0.json"))
            .expect("bundled schema parses");
        let validator = jsonschema::draft7::new(&schema).expect("schema compiles");
        let errors: Vec<String> = validator
            .iter_errors(&log)
            .map(|e| format!("{} at {}", e, e.instance_path()))
            .collect();
        assert!(errors.is_empty(), "{errors:#?}");
        let run = &log["runs"][0];
        assert_eq!(run["tool"]["driver"]["name"], crate::PRODUCT);
        assert_eq!(run["results"].as_array().unwrap().len(), 2);
        let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 2);
        let advisory_rule = rules
            .iter()
            .find(|r| r["id"] == "advisories.match")
            .unwrap();
        assert_eq!(advisory_rule["name"], "AdvisoriesMatch");
        assert_eq!(advisory_rule["defaultConfiguration"]["level"], "error");
        assert_eq!(advisory_rule["properties"]["security-severity"], "8.0");
        assert!(
            advisory_rule["properties"]["tags"]
                .as_array()
                .unwrap()
                .contains(&json!("external/cwe/cwe-79"))
        );
        let csp_result = run["results"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["ruleId"] == "headers.csp.missing")
            .unwrap();
        assert_eq!(csp_result["level"], "note");
        assert_eq!(csp_result["rank"], 60.0);
        assert_eq!(
            csp_result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "https://app.example.test/login"
        );
        assert!(csp_result.get("baselineState").is_none());
        let fingerprint = csp_result["partialFingerprints"]
            .as_object()
            .unwrap()
            .values()
            .next()
            .unwrap();
        assert_eq!(
            fingerprint,
            &json!(history::finding_id("app.example.test", &csp("/login")))
        );
        // Evidence stays out of the log; the message carries title, observation and detail.
        assert!(!log.to_string().contains("second line of defence"));
    }

    #[test]
    fn baseline_states_follow_the_diff() {
        let old = snapshot(vec![csp("/login"), csp("/gone"), advisory()], assets());
        let mut unavailable = assets();
        unavailable.retain(|a| a.key != "https://app.example.test/login");
        let new = snapshot(vec![csp("/other")], unavailable);
        let d = diff(&old, &new);
        let log = sarif(&new, Some(&d));
        let states: BTreeMap<String, (String, Option<String>)> = log["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r["properties"]["asset"].as_str().unwrap().to_owned(),
                    (
                        r["baselineState"].as_str().unwrap().to_owned(),
                        r["properties"]["recheck"].as_str().map(str::to_owned),
                    ),
                )
            })
            .collect();
        assert_eq!(
            states["url:https://app.example.test/other"],
            ("new".to_owned(), None)
        );
        assert_eq!(
            states["url:https://app.example.test/login"],
            ("unchanged".to_owned(), Some("not_rechecked".to_owned()))
        );
        assert_eq!(
            states["url:https://app.example.test/gone"],
            ("unchanged".to_owned(), Some("not_rechecked".to_owned()))
        );
        assert_eq!(
            states["technology:jQuery@3.4.1"],
            ("unchanged".to_owned(), Some("not_rechecked".to_owned()))
        );
        assert_eq!(log["runs"][0]["properties"]["baseline"], true);
    }
}
