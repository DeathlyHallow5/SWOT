//! CycloneDX 1.6 JSON: detected technologies as components with package URLs, web apps as
//! services with their routes, and findings as vulnerabilities whose `analysis` is the VEX view of
//! manual review. The BOM is an inventory the dependency audit accepts back as input.

use super::{Review, split_id};
use crate::advisories::{ADRENALINE_ECOSYSTEM, Products, cvss3_base_score};
use crate::diff::Snapshot;
use crate::model::{Asset, AssetKind, Finding, Severity};
use crate::{history, rules};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};

/// Package URL encoding: unreserved characters stay, everything else is percent-encoded.
const PURL_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const SPEC_VERSION: &str = "1.6";

/// Deterministic `urn:uuid:` serial number from the target and the scan start.
fn serial_number(snapshot: &Snapshot) -> String {
    let digest = Sha256::digest(format!(
        "{}|{}",
        snapshot.target.host,
        snapshot.started.unix_timestamp()
    ));
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = hex::encode(bytes);
    format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

/// CycloneDX component type for a fingerprint category.
fn component_type(category: Option<&str>) -> &'static str {
    match category {
        Some("library") => "library",
        Some("framework") => "framework",
        Some("cdn" | "hosting" | "language") => "platform",
        _ => "application",
    }
}

/// Package URL type and name path for an advisory ecosystem.
fn purl(ecosystem: &str, package: &str, version: &str) -> Option<String> {
    let kind = match ecosystem {
        "npm" => "npm",
        "PyPI" => "pypi",
        "Packagist" => "composer",
        "Go" => "golang",
        "Maven" => "maven",
        "crates.io" => "cargo",
        "RubyGems" => "gem",
        "NuGet" => "nuget",
        _ => return None,
    };
    let path = if kind == "maven" {
        let (group, artifact) = package.split_once(':')?;
        format!("{group}/{artifact}")
    } else {
        package
            .split('/')
            .map(|part| utf8_percent_encode(part, PURL_SET).to_string())
            .collect::<Vec<_>>()
            .join("/")
    };
    Some(format!(
        "pkg:{kind}/{path}@{}",
        utf8_percent_encode(version, PURL_SET)
    ))
}

fn property(name: &str, value: impl ToString) -> Value {
    json!({
        "name": format!("{}:{name}", crate::PRODUCT.to_ascii_lowercase()),
        "value": value.to_string()
    })
}

fn component(asset: &Asset, products: &Products) -> Value {
    let (name, version) = match asset.key.rsplit_once('@') {
        Some((name, version)) if !version.is_empty() => (name, Some(version)),
        _ => (asset.key.as_str(), None),
    };
    let category = asset.attrs.get("category").and_then(Value::as_str);
    let mut value = json!({
        "type": component_type(category),
        "bom-ref": asset.id(),
        "name": name,
    });
    if let Some(version) = version {
        value["version"] = json!(version);
        if let Some(purl) = products
            .lookup(name)
            .iter()
            .filter(|(ecosystem, _)| ecosystem != ADRENALINE_ECOSYSTEM)
            .find_map(|(ecosystem, package)| purl(ecosystem, package, version))
        {
            value["purl"] = json!(purl);
        }
    }
    let mut properties = Vec::new();
    if let Some(category) = category {
        properties.push(property("category", category));
    }
    if let Some(n) = asset.attrs.get("advisories").and_then(Value::as_u64) {
        properties.push(property("advisories", n));
    }
    if !properties.is_empty() {
        value["properties"] = json!(properties);
    }
    value
}

fn service(asset: &Asset, routes: &[&Asset]) -> Value {
    let mut endpoints = vec![format!("{}/", asset.key)];
    endpoints.extend(
        routes
            .iter()
            .map(|route| route.key.clone())
            .filter(|url| *url != format!("{}/", asset.key)),
    );
    let mut value = json!({
        "bom-ref": asset.id(),
        "name": asset.key,
        "endpoints": endpoints,
        "authenticated": asset.attrs.get("authenticated").and_then(Value::as_bool) == Some(true),
    });
    let mut properties = Vec::new();
    for key in ["status", "title", "ip"] {
        if let Some(v) = asset.attrs.get(key) {
            let text = v
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| v.to_string());
            properties.push(property(key, text));
        }
    }
    if !properties.is_empty() {
        value["properties"] = json!(properties);
    }
    value
}

fn severity_word(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Info => "info",
    }
}

fn analysis(review: Option<&Review>) -> Value {
    let mut value = match review.map(|r| r.status.as_str()) {
        Some("false_positive") => json!({ "state": "false_positive" }),
        Some("accepted_risk") => json!({ "state": "exploitable", "response": ["will_not_fix"] }),
        Some("reviewed") => json!({ "state": "exploitable" }),
        _ => json!({ "state": "in_triage" }),
    };
    if let Some(note) = review.map(|r| r.note.trim()).filter(|n| !n.is_empty()) {
        value["detail"] = json!(note);
    }
    value
}

fn vulnerability(target: &str, finding: &Finding, affects: &str, review: Option<&Review>) -> Value {
    let rule = rules::rule_of(finding);
    let id = history::finding_id(target, finding);
    let classification = finding.classification.as_deref();
    let (vuln_id, source) = match classification {
        Some(c) => (
            c.reference.clone().unwrap_or_else(|| rule.clone()),
            json!({ "name": c.source.to_ascii_uppercase(), "url": c.url }),
        ),
        None => (
            rule.clone(),
            json!({ "name": crate::PRODUCT, "url": crate::REPOSITORY }),
        ),
    };
    let mut rating = Map::new();
    rating.insert("severity".into(), json!(severity_word(finding.severity)));
    match classification.and_then(|c| c.cvss.as_deref()) {
        Some(vector) => {
            let method = if vector.starts_with("CVSS:3.1/") {
                "CVSSv31"
            } else if vector.starts_with("CVSS:3.0/") {
                "CVSSv3"
            } else if vector.starts_with("CVSS:4.0/") {
                "CVSSv4"
            } else {
                "other"
            };
            rating.insert("method".into(), json!(method));
            rating.insert("vector".into(), json!(vector));
            if let Some(score) = cvss3_base_score(vector) {
                rating.insert("score".into(), json!(score));
            }
        }
        None => {
            rating.insert("method".into(), json!("other"));
        }
    }
    let mut value = json!({
        "bom-ref": format!("finding:{id}"),
        "id": vuln_id,
        "source": source,
        "ratings": [Value::Object(rating)],
        "description": finding.title,
        "affects": [{ "ref": affects }],
        "analysis": analysis(review),
    });
    if let Some(cwe) = classification
        .and_then(|c| c.cwe.as_deref())
        .and_then(|c| c.trim_start_matches("CWE-").parse::<u64>().ok())
    {
        value["cwes"] = json!([cwe]);
    }
    if !finding.detail.is_empty() {
        value["detail"] = json!(finding.detail);
    }
    if !finding.remediation.is_empty() {
        value["recommendation"] = json!(finding.remediation);
    }
    if let Some(url) = classification.and_then(|c| c.url.as_deref()) {
        value["advisories"] = json!([{ "url": url }]);
    }
    let mut properties = vec![
        property("rule", &rule),
        property("module", &finding.module),
        property("finding", &id),
        property(
            "confidence",
            serde_json::to_value(finding.confidence.unwrap_or(crate::Confidence::Likely))
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default(),
        ),
    ];
    if let Some(o) = &finding.observation {
        properties.push(property(
            "observation",
            format!("{} {} {}", o.method, o.route, o.status),
        ));
    }
    if let Some(cve) = classification.and_then(|c| c.cve.as_deref()) {
        properties.push(property("cve", cve));
    }
    value["properties"] = json!(properties);
    value
}

/// Build the BOM. `reviews` maps stable finding ids to their manual review; findings without one
/// are `in_triage`.
pub fn cyclonedx(
    snapshot: &Snapshot,
    products: &Products,
    reviews: &BTreeMap<String, Review>,
) -> Value {
    let target = snapshot.target.host.as_str();
    let by_id: BTreeMap<String, &Asset> = snapshot.assets.iter().map(|a| (a.id(), a)).collect();
    let mut route_owner: BTreeMap<&str, &str> = BTreeMap::new();
    let mut routes_of: BTreeMap<&str, Vec<&Asset>> = BTreeMap::new();
    let mut uses: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for edge in &snapshot.edges {
        match edge.rel.as_str() {
            "contains_route" => {
                route_owner.insert(&edge.to, &edge.from);
                if let Some(route) = by_id.get(&edge.to) {
                    routes_of.entry(&edge.from).or_default().push(route);
                }
            }
            "uses" => {
                uses.entry(&edge.from).or_default().insert(&edge.to);
            }
            _ => {}
        }
    }
    let mut components = Vec::new();
    let mut services = Vec::new();
    let mut refs: BTreeSet<String> = BTreeSet::new();
    for asset in &snapshot.assets {
        match asset.kind {
            AssetKind::Technology => {
                components.push(component(asset, products));
                refs.insert(asset.id());
            }
            AssetKind::WebApp => {
                let routes = routes_of
                    .get(asset.id().as_str())
                    .cloned()
                    .unwrap_or_default();
                services.push(service(asset, &routes));
                refs.insert(asset.id());
            }
            _ => {}
        }
    }
    let mut dependencies = vec![json!({
        "ref": "target",
        "dependsOn": services.iter().map(|s| s["bom-ref"].clone()).collect::<Vec<_>>()
    })];
    for service in &services {
        let id = service["bom-ref"].as_str().unwrap_or_default();
        let depends: Vec<&str> = uses
            .get(id)
            .map(|set| {
                set.iter()
                    .copied()
                    .filter(|to| refs.contains(*to))
                    .collect()
            })
            .unwrap_or_default();
        dependencies.push(json!({ "ref": id, "dependsOn": depends }));
    }
    let affects_ref = |finding: &Finding| -> String {
        let Some(asset) = finding.asset.as_deref() else {
            return "target".into();
        };
        if refs.contains(asset) {
            return asset.to_owned();
        }
        if let Some((AssetKind::Url, _)) = split_id(asset)
            && let Some(owner) = route_owner.get(asset)
            && refs.contains(*owner)
        {
            return (*owner).to_owned();
        }
        "target".into()
    };
    let vulnerabilities: Vec<Value> = snapshot
        .findings
        .iter()
        .map(|finding| {
            let review = reviews.get(&history::finding_id(target, finding));
            vulnerability(target, finding, &affects_ref(finding), review)
        })
        .collect();
    let timestamp = snapshot
        .finished
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();
    json!({
        "$schema": format!("http://cyclonedx.org/schema/bom-{SPEC_VERSION}.schema.json"),
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": serial_number(snapshot),
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": { "components": [{
                "type": "application",
                "name": crate::PRODUCT,
                "version": crate::VERSION,
                "externalReferences": [{ "type": "vcs", "url": crate::REPOSITORY }]
            }] },
            "component": {
                "type": "application",
                "bom-ref": "target",
                "name": target,
                "properties": [
                    property("target_kind", serde_json::to_value(snapshot.target.kind).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default()),
                    property("completed", snapshot.completed.map_or("unknown".to_owned(), |c| c.to_string())),
                ]
            }
        },
        "components": components,
        "services": services,
        "dependencies": dependencies,
        "vulnerabilities": vulnerabilities
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Classification, Confidence, Edge, Observation};
    use crate::{Graph, Target};

    fn snapshot() -> Snapshot {
        let mut graph = Graph::default();
        let app = Asset::new(AssetKind::WebApp, "https://app.example.test", "http")
            .attr("status", 200)
            .attr("authenticated", true);
        let route = Asset::new(AssetKind::Url, "https://app.example.test/login", "http")
            .attr("route", "/login");
        let jquery = Asset::new(AssetKind::Technology, "jQuery@3.4.1", "http")
            .attr("category", "library")
            .attr("advisories", 1);
        let nginx = Asset::new(AssetKind::Technology, "nginx", "http").attr("category", "server");
        for a in [&app, &route, &jquery, &nginx] {
            graph.assets.insert(a.id(), a.clone());
        }
        for (from, to, rel) in [
            (app.id(), route.id(), "contains_route"),
            (app.id(), jquery.id(), "uses"),
            (app.id(), nginx.id(), "uses"),
        ] {
            graph.edges.insert(Edge {
                from,
                to,
                rel: rel.into(),
            });
        }
        let mut csp = Finding::new("headers", Severity::Low, "Missing Content-Security-Policy")
            .on(route.id())
            .fix("Define a Content-Security-Policy.");
        csp.observation = Some(Box::new(Observation {
            rule: "headers.csp.missing".into(),
            method: "GET".into(),
            route: "/login".into(),
            status: 200,
        }));
        let mut advisory = Finding::new("advisories", Severity::High, "Known vulnerability")
            .on(jquery.id())
            .rule("advisories.match")
            .confidence(Confidence::Tentative);
        advisory.classification = Some(Box::new(Classification {
            cve: Some("CVE-0000-0001".into()),
            cwe: Some("CWE-79".into()),
            cvss: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N".into()),
            source: "osv".into(),
            reference: Some("TEST-1".into()),
            url: Some("https://example.test/TEST-1".into()),
        }));
        let spf = Finding::new("dns", Severity::Medium, "SPF record missing")
            .on("domain:app.example.test")
            .rule("dns.spf.missing");
        graph.findings = vec![csp, advisory, spf];
        let at = time::OffsetDateTime::UNIX_EPOCH;
        Snapshot::from_graph(
            Target::parse("https://app.example.test/", false).unwrap(),
            at,
            at,
            &graph,
        )
    }

    #[test]
    fn components_services_and_vex_analysis() {
        let snap = snapshot();
        let csp_id = history::finding_id("app.example.test", &snap.findings[2]);
        let reviews = BTreeMap::from([(
            csp_id.clone(),
            Review {
                status: "accepted_risk".into(),
                note: "Static page, accepted.".into(),
            },
        )]);
        let bom = cyclonedx(&snap, &Products::builtin(), &reviews);
        assert_eq!(bom["bomFormat"], "CycloneDX");
        assert_eq!(bom["specVersion"], SPEC_VERSION);
        assert!(
            bom["serialNumber"]
                .as_str()
                .unwrap()
                .starts_with("urn:uuid:")
        );
        assert_eq!(
            bom["serialNumber"],
            cyclonedx(&snap, &Products::builtin(), &reviews)["serialNumber"]
        );
        let components = bom["components"].as_array().unwrap();
        let jquery = components.iter().find(|c| c["name"] == "jQuery").unwrap();
        assert_eq!(jquery["type"], "library");
        assert_eq!(jquery["version"], "3.4.1");
        assert_eq!(jquery["purl"], "pkg:npm/jquery@3.4.1");
        let nginx = components.iter().find(|c| c["name"] == "nginx").unwrap();
        assert!(nginx.get("version").is_none() && nginx.get("purl").is_none());
        assert_eq!(nginx["type"], "application");
        let service = &bom["services"][0];
        assert_eq!(service["name"], "https://app.example.test");
        assert_eq!(service["authenticated"], true);
        assert_eq!(
            service["endpoints"],
            json!([
                "https://app.example.test/",
                "https://app.example.test/login"
            ])
        );
        let deps = bom["dependencies"].as_array().unwrap();
        assert_eq!(deps[0]["ref"], "target");
        assert_eq!(
            deps[1]["dependsOn"],
            json!(["technology:jQuery@3.4.1", "technology:nginx"])
        );
        let vulns = bom["vulnerabilities"].as_array().unwrap();
        assert_eq!(vulns.len(), 3);
        let advisory = vulns.iter().find(|v| v["id"] == "TEST-1").unwrap();
        assert_eq!(advisory["source"]["name"], "OSV");
        assert_eq!(advisory["cwes"], json!([79]));
        assert_eq!(advisory["ratings"][0]["method"], "CVSSv31");
        assert_eq!(advisory["ratings"][0]["score"], 6.1);
        assert_eq!(advisory["affects"][0]["ref"], "technology:jQuery@3.4.1");
        assert_eq!(advisory["analysis"]["state"], "in_triage");
        let csp = vulns
            .iter()
            .find(|v| v["id"] == "headers.csp.missing")
            .unwrap();
        assert_eq!(csp["affects"][0]["ref"], "web_app:https://app.example.test");
        assert_eq!(csp["analysis"]["state"], "exploitable");
        assert_eq!(csp["analysis"]["response"], json!(["will_not_fix"]));
        assert_eq!(csp["analysis"]["detail"], "Static page, accepted.");
        let spf = vulns.iter().find(|v| v["id"] == "dns.spf.missing").unwrap();
        assert_eq!(spf["affects"][0]["ref"], "target");
        assert_eq!(spf["ratings"][0]["severity"], "medium");
        assert_eq!(
            analysis(Some(&Review {
                status: "false_positive".into(),
                note: String::new()
            }))["state"],
            "false_positive"
        );
    }

    #[test]
    fn the_bom_is_accepted_by_the_dependency_audit() {
        let bom = cyclonedx(&snapshot(), &Products::builtin(), &BTreeMap::new());
        let advisories = json!({
            "id": "TEST-NPM-1",
            "affected": [{ "package": { "ecosystem": "npm", "name": "jquery" }, "versions": ["3.4.1"] }]
        });
        let audit = crate::dependencies::audit(&bom.to_string(), &advisories.to_string()).unwrap();
        assert_eq!(audit.components, 1);
        assert_eq!(audit.matches.len(), 1);
        assert_eq!(audit.matches[0].advisory, "TEST-NPM-1");
    }

    #[test]
    fn purls_follow_the_ecosystem() {
        assert_eq!(
            purl("npm", "@scope/name", "1.0.0").unwrap(),
            "pkg:npm/%40scope/name@1.0.0"
        );
        assert_eq!(
            purl("Maven", "org.apache.solr:solr-core", "8.0.0").unwrap(),
            "pkg:maven/org.apache.solr/solr-core@8.0.0"
        );
        assert_eq!(
            purl("Packagist", "laravel/framework", "9.0.0").unwrap(),
            "pkg:composer/laravel/framework@9.0.0"
        );
        assert!(purl(ADRENALINE_ECOSYSTEM, "nginx", "1.0").is_none());
    }
}
