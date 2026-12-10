//! Offline coverage against a supplied OpenAPI JSON document and response observations.

use crate::diff::Snapshot;
use crate::model::{AssetKind, Finding, Observation, Severity};
use crate::scanners::headers;
use anyhow::{Context, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const METHODS: &[&str] = &[
    "get", "head", "post", "put", "patch", "delete", "options", "trace",
];

#[derive(Debug, Deserialize)]
pub struct ResponseObservation {
    pub method: String,
    pub route: String,
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub private_response: bool,
}

#[derive(Debug, Serialize)]
pub struct RouteCoverage {
    pub method: String,
    pub route: String,
    pub declared: bool,
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// The response was obtained with the scan's credentials.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub authenticated: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<headers::RuleCheck>,
}

#[derive(Default, Debug, Serialize)]
pub struct Assessment {
    pub routes: Vec<RouteCoverage>,
    pub findings: Vec<Finding>,
}

pub(crate) fn route_is_valid(route: &str) -> bool {
    route.starts_with('/')
        && !route.starts_with("//")
        && route.len() <= 512
        && !route.contains(['?', '#', '\\'])
        && !route.chars().any(|c| c.is_control() || c.is_whitespace())
}

fn route_matches(pattern: &str, path: &str) -> bool {
    pattern.split('/').count() == path.split('/').count()
        && pattern.split('/').zip(path.split('/')).all(|(p, segment)| {
            p == segment || (p.starts_with('{') && p.ends_with('}') && !segment.is_empty())
        })
}

fn media_type(value: &str) -> Option<String> {
    let value = value.split(';').next()?.trim().to_ascii_lowercase();
    if value.len() > 128 {
        return None;
    }
    let (kind, subtype) = value.split_once('/')?;
    let token = |text: &str| {
        !text.is_empty()
            && text.bytes().all(|c| {
                c.is_ascii_alphanumeric()
                    || matches!(
                        c,
                        b'!' | b'#' | b'$' | b'&' | b'^' | b'_' | b'.' | b'+' | b'-'
                    )
            })
    };
    ((token(kind) && (token(subtype) || subtype == "*")) || value == "*/*").then_some(value)
}

fn content_type_finding(
    method: &str,
    route: &str,
    status: u16,
    actual: &str,
    operation: &Value,
) -> Option<Finding> {
    if method == "HEAD" || matches!(status, 100..=199 | 204 | 205 | 304) {
        return None;
    }
    let responses = operation.get("responses")?.as_object()?;
    let response = responses
        .get(&status.to_string())
        .or_else(|| responses.get(&format!("{}XX", status / 100)))
        .or_else(|| responses.get("default"))?;
    if response.get("$ref").is_some() {
        return None;
    }
    let types = response
        .get("content")?
        .as_object()?
        .keys()
        .map(|key| media_type(key))
        .collect::<Option<Vec<_>>>()?;
    let actual = media_type(actual)?;
    if types.is_empty()
        || actual.contains('*')
        || types.iter().any(|expected| {
            expected == "*/*"
                || expected == &actual
                || expected.strip_suffix("/*").is_some_and(|kind| {
                    actual
                        .split_once('/')
                        .is_some_and(|(actual, _)| actual == kind)
                })
        })
    {
        return None;
    }
    let mut finding = Finding::new(
        "openapi",
        Severity::Info,
        "Response Content-Type differs from OpenAPI",
    )
    .evidence(format!(
        "Observed Content-Type: {actual}; expected: {}",
        types.iter().take(8).cloned().collect::<Vec<_>>().join(", ")
    ))
    .fix("Align the response media type and the OpenAPI response definition.");
    finding.observation = Some(Box::new(Observation {
        rule: "openapi.content-type.mismatch".into(),
        method: method.into(),
        route: route.into(),
        status,
    }));
    Some(finding)
}

pub fn assess(
    snapshot: &Snapshot,
    spec: Option<&Value>,
    supplied: Vec<ResponseObservation>,
) -> anyhow::Result<Assessment> {
    ensure!(
        supplied.len() <= 200,
        "at most 200 response observations are allowed"
    );
    let mut declared = BTreeMap::new();
    if let Some(spec) = spec {
        ensure!(
            spec.get("openapi")
                .and_then(Value::as_str)
                .is_some_and(|v| v.starts_with("3.")),
            "expected an OpenAPI 3 JSON document"
        );
        let paths = spec
            .get("paths")
            .and_then(Value::as_object)
            .context("OpenAPI paths must be an object")?;
        for (path, item) in paths {
            if path.starts_with("x-") {
                continue;
            }
            ensure!(route_is_valid(path), "invalid OpenAPI route");
            let item = item
                .as_object()
                .context("OpenAPI path items must be objects")?;
            ensure!(
                !item.contains_key("$ref"),
                "resolve OpenAPI path references before importing"
            );
            for method in METHODS {
                if let Some(operation) = item.get(*method) {
                    declared.insert((method.to_uppercase(), path.clone()), operation);
                }
            }
        }
        ensure!(
            declared.len() <= 500,
            "at most 500 declared operations are allowed"
        );
    }

    let mut observations = BTreeMap::new();
    let mut coverage = BTreeMap::new();
    let mut media = BTreeMap::new();
    let mut checks = BTreeMap::new();
    let mut sources = BTreeMap::new();
    let mut authenticated = BTreeSet::new();
    for asset in snapshot
        .assets
        .iter()
        .filter(|a| a.kind == AssetKind::Url && a.source == "http")
    {
        let Some(route) = asset.attrs.get("route").and_then(Value::as_str) else {
            continue;
        };
        let state = match asset.attrs.get("coverage").and_then(Value::as_str) {
            Some("checked") => "checked",
            Some("observed") => "observed",
            Some("unavailable") => "unavailable",
            Some("skipped") => "skipped",
            _ => continue,
        };
        let status = asset
            .attrs
            .get("status")
            .and_then(Value::as_u64)
            .and_then(|n| u16::try_from(n).ok());
        let reason = asset
            .attrs
            .get("coverage_reason")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let key = ("GET".to_owned(), route.to_owned());
        if let Some(value) = asset
            .attrs
            .get("headers")
            .and_then(|headers| headers.get("content-type"))
            .and_then(Value::as_str)
        {
            media.insert(key.clone(), value.to_owned());
        }
        if let Some(value) = asset.attrs.get("route_source").and_then(Value::as_str) {
            sources.insert(key.clone(), value.to_owned());
        }
        if asset.attrs.get("authenticated").and_then(Value::as_bool) == Some(true) {
            authenticated.insert(key.clone());
        }
        if let Some(value) = asset
            .attrs
            .get("rule_checks")
            .and_then(|value| serde_json::from_value(value.clone()).ok())
        {
            checks.insert(key.clone(), value);
        }
        coverage.insert(key, (state, status, reason));
    }
    // A snapshot can cover multiple origins. Only use an unambiguous root observation.
    let mut roots = snapshot
        .assets
        .iter()
        .filter(|a| a.kind == AssetKind::WebApp);
    if coverage.is_empty()
        && let Some(root) = roots.next()
        && roots.next().is_none()
        && let (Some(status), Some(headers)) = (
            root.attrs
                .get("status")
                .and_then(Value::as_u64)
                .and_then(|n| u16::try_from(n).ok()),
            root.attrs
                .get("headers")
                .and_then(|v| serde_json::from_value(v.clone()).ok()),
        )
    {
        observations.insert(("GET".to_owned(), "/".to_owned()), (status, headers, false));
    }
    let mut seen = BTreeSet::new();
    for obs in supplied {
        let method = obs.method.to_ascii_uppercase();
        ensure!(
            METHODS.iter().any(|m| m.eq_ignore_ascii_case(&method)) && route_is_valid(&obs.route),
            "invalid observation method or route"
        );
        ensure!((100..=599).contains(&obs.status), "invalid response status");
        let key = (method, obs.route);
        ensure!(seen.insert(key.clone()), "duplicate response observation");
        observations.insert(key, (obs.status, obs.headers, obs.private_response));
    }

    let mut result = Assessment::default();
    for ((method, route), (status, headers, private_response)) in observations {
        let success = (200..300).contains(&status);
        let key = (method.clone(), route.clone());
        checks.remove(&key);
        if success {
            let findings = headers::route_findings(&method, &route, status, &headers);
            checks.insert(key.clone(), headers::route_checks(&headers, &findings));
            result.findings.extend(findings);
        }
        if success
            && private_response
            && let Some(finding) = private_cache(&method, &route, status, &headers)
        {
            result.findings.push(finding);
        }
        let state = if success { "checked" } else { "unavailable" };
        media.remove(&key);
        if let Some((_, value)) = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        {
            media.insert(key.clone(), value.clone());
        }
        sources.insert(
            key.clone(),
            if seen.contains(&key) {
                "import"
            } else {
                "start"
            }
            .into(),
        );
        coverage.insert(key, (state, Some(status), None));
    }
    let mut covered: BTreeMap<_, RouteCoverage> = BTreeMap::new();
    for ((method, route), (state, status, reason)) in coverage {
        let key = (method.clone(), route.clone());
        let declared_key = if declared.contains_key(&key) {
            Some(key.clone())
        } else {
            let mut matching = declared
                .keys()
                .filter(|(m, pattern)| m == &method && route_matches(pattern, &route));
            let first = matching.next();
            if matching.next().is_none() {
                first.cloned()
            } else {
                None
            }
        };
        if let (Some(operation), Some(status), Some(actual)) = (
            declared_key.as_ref().and_then(|key| declared.get(key)),
            status,
            media.get(&key),
        ) && let Some(finding) = content_type_finding(&method, &route, status, actual, operation)
        {
            result.findings.push(finding);
        }
        let row = RouteCoverage {
            method,
            route,
            declared: declared_key.is_some(),
            state,
            status,
            reason,
            source: sources.remove(&key),
            authenticated: authenticated.contains(&key),
            checks: checks.remove(&key).unwrap_or_default(),
        };
        if let Some(key) = declared_key {
            covered
                .entry(key)
                .and_modify(|previous| {
                    if previous.state != "checked" && row.state == "checked" {
                        *previous = RouteCoverage {
                            method: row.method.clone(),
                            route: row.route.clone(),
                            declared: row.declared,
                            state: row.state,
                            status: row.status,
                            reason: row.reason.clone(),
                            source: row.source.clone(),
                            authenticated: row.authenticated,
                            checks: row.checks.clone(),
                        };
                    }
                })
                .or_insert(row);
        } else {
            result.routes.push(row);
        }
    }
    for ((method, route), _) in declared {
        let row = covered.remove(&(method.clone(), route.clone()));
        result.routes.push(RouteCoverage {
            method,
            route,
            declared: true,
            state: row.as_ref().map_or("unobserved", |row| row.state),
            status: row.as_ref().and_then(|row| row.status),
            reason: row.as_ref().and_then(|row| row.reason.clone()),
            source: row.as_ref().and_then(|row| row.source.clone()),
            authenticated: row.as_ref().is_some_and(|row| row.authenticated),
            checks: row.map(|row| row.checks).unwrap_or_default(),
        });
    }
    Ok(result)
}

// A finding requires an explicit privacy expectation from the imported observation.
fn private_cache(
    method: &str,
    route: &str,
    status: u16,
    headers: &BTreeMap<String, String>,
) -> Option<Finding> {
    let mut shared = None;
    for (_, header) in headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("cache-control"))
    {
        let mut quoted = false;
        let mut escaped = false;
        let directives = header.split(|character| {
            if escaped {
                escaped = false;
                return false;
            }
            if character == '\\' && quoted {
                escaped = true;
            } else if character == '"' {
                quoted = !quoted;
            }
            !quoted && matches!(character, ',' | '\n')
        });
        for directive in directives {
            let (key, value) = directive
                .split_once('=')
                .map_or((directive, None), |(key, value)| (key, Some(value.trim())));
            match key.trim().to_ascii_lowercase().as_str() {
                "private" | "no-store" | "no-cache" => return None,
                "public" if value.is_none() => shared = Some("public"),
                "s-maxage"
                    if value.is_some_and(|value| {
                        let seconds = value
                            .strip_prefix('"')
                            .and_then(|inner| inner.strip_suffix('"'))
                            .unwrap_or(value);
                        seconds.parse::<u64>().is_ok_and(|seconds| seconds > 0)
                    }) =>
                {
                    shared = Some("s-maxage > 0")
                }
                _ => {}
            }
        }
        if quoted {
            return None;
        }
    }
    let mut finding = Finding::new(
        "headers",
        Severity::Medium,
        "Shared caching enabled for an explicitly private response",
    )
    .evidence(format!(
        "Expected private response; Cache-Control permits shared caching ({})",
        shared?
    ))
    .fix("Return Cache-Control: private, no-store for sensitive responses.");
    finding.observation = Some(Box::new(Observation {
        rule: "headers.cache.private-shared".into(),
        method: method.into(),
        route: route.into(),
        status,
    }));
    Some(finding)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Target, module::Graph};
    use serde_json::json;
    use time::OffsetDateTime;

    #[test]
    fn compares_observed_media_types_using_status_specific_contracts() {
        let now = OffsetDateTime::now_utc();
        let mut snapshot = Snapshot::from_graph(
            Target::parse("example.test", false).unwrap(),
            now,
            now,
            &Graph::default(),
        );
        snapshot.assets.push(
            crate::model::Asset::new(AssetKind::Url, "http://example.test/items/42", "http")
                .attr("route", "/items/42")
                .attr("coverage", "checked")
                .attr("route_source", "sitemap")
                .attr("status", 200)
                .attr(
                    "headers",
                    json!({"content-type":"text/plain; charset=utf-8"}),
                ),
        );
        let spec = json!({"openapi":"3.0.3","paths":{
            "/items/{id}":{"get":{"responses":{
                "200":{"content":{"application/json":{}}}, "2XX":{"content":{"text/*":{}}}
            }}},
            "/control":{"get":{"responses":{"2XX":{"content":{"application/*":{}}}}}},
            "/empty":{"get":{"responses":{"204":{"content":{"application/json":{}}}}}}
        }});
        let supplied = serde_json::from_value(json!([
            {"method":"GET","route":"/control","status":201,"headers":{"Content-Type":"Application/JSON; charset=utf-8","X-Content-Type-Options":"nosniff"}},
            {"method":"GET","route":"/empty","status":204,"headers":{"Content-Type":"text/plain","X-Content-Type-Options":"nosniff"}}
        ])).unwrap();
        let report = assess(&snapshot, Some(&spec), supplied).unwrap();
        assert_eq!(report.findings.len(), 1);
        assert_eq!(
            report.findings[0].observation.as_ref().unwrap().route,
            "/items/42"
        );
        assert_eq!(
            report.findings[0].observation.as_ref().unwrap().rule,
            "openapi.content-type.mismatch"
        );
        assert!(
            report
                .routes
                .iter()
                .any(|row| row.route == "/items/{id}" && row.source.as_deref() == Some("sitemap"))
        );
    }

    #[test]
    fn shared_cache_finding_requires_explicit_privacy_and_an_effective_directive() {
        let now = OffsetDateTime::now_utc();
        let snapshot = Snapshot::from_graph(
            Target::parse("example.test", false).unwrap(),
            now,
            now,
            &Graph::default(),
        );
        let observations = [
            ("/shared-private", true, "public, max-age=60"),
            ("/shared-ttl", true, "s-maxage=60"),
            ("/public", false, "public, max-age=60"),
            ("/private", true, "private, no-store"),
            ("/revalidating", true, "public, no-cache"),
            ("/quoted-extension", true, r#"sample="foo, public, bar""#),
        ]
        .into_iter()
        .map(
            |(route, private_response, cache_control)| ResponseObservation {
                method: "GET".into(),
                route: route.into(),
                status: 200,
                private_response,
                headers: BTreeMap::from([
                    ("Content-Type".into(), "application/json".into()),
                    ("X-Content-Type-Options".into(), "nosniff".into()),
                    ("Cache-Control".into(), cache_control.into()),
                ]),
            },
        )
        .collect();
        let report = assess(&snapshot, None, observations).unwrap();
        let paths = report
            .findings
            .iter()
            .map(|finding| finding.observation.as_ref().unwrap().route.as_str())
            .collect::<Vec<_>>();
        assert_eq!(paths, ["/shared-private", "/shared-ttl"]);
    }

    #[test]
    fn distinguishes_control_pages_and_reports_coverage() {
        let now = OffsetDateTime::now_utc();
        let snapshot = Snapshot::from_graph(
            Target::parse("example.test", false).unwrap(),
            now,
            now,
            &Graph::default(),
        );
        let spec = json!({
            "openapi": "3.0.3",
            "paths": {
                "/pages/baseline": {"get":{}},
                "/pages/header-sample": {"get":{}},
                "/api/users/{id}": {"get":{}, "post":{}},
                "/api/unavailable": {"get":{}}
            }
        });
        let observations = serde_json::from_value(json!([
            {"method":"GET", "route":"/pages/baseline", "status":200, "headers":{
                "Content-Type":"text/html", "Content-Security-Policy":"default-src 'none'; frame-ancestors 'none'",
                "X-Content-Type-Options":"nosniff", "Referrer-Policy":"no-referrer", "Permissions-Policy":"camera=()"
            }},
            {"method":"GET", "route":"/pages/header-sample", "status":200, "headers":{"Content-Type":"text/html"}},
            {"method":"GET", "route":"/api/users/41", "status":200, "headers":{
                "Content-Type":"application/json", "X-Content-Type-Options":"nosniff"
            }},
            {"method":"GET", "route":"/api/unavailable", "status":401, "headers":{}}
        ])).unwrap();
        let result = assess(&snapshot, Some(&spec), observations).unwrap();
        assert_eq!(
            result
                .routes
                .iter()
                .filter(|r| r.state == "checked")
                .count(),
            3
        );
        assert!(result.routes.iter().any(|r| r.route == "/api/users/{id}"
            && r.method == "POST"
            && r.state == "unobserved"));
        assert!(result.routes.iter().any(|r| r.route == "/api/unavailable"
            && r.state == "unavailable"
            && r.status == Some(401)));
        assert_eq!(result.findings.len(), 5);
        assert!(
            result.findings.iter().all(
                |finding| finding.observation.as_ref().unwrap().route == "/pages/header-sample"
            )
        );
    }
}
