//! Offline coverage against a supplied OpenAPI JSON document and response observations.

use crate::diff::Snapshot;
use crate::model::{AssetKind, Finding, Observation, Severity};
use crate::scanners::headers;
use anyhow::{Context, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const METHODS: &[&str] = &[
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
}

#[derive(Default, Debug, Serialize)]
pub struct Assessment {
    pub routes: Vec<RouteCoverage>,
    pub findings: Vec<Finding>,
}

fn route_is_valid(route: &str) -> bool {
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

pub fn assess(
    snapshot: &Snapshot,
    spec: Option<&Value>,
    supplied: Vec<ResponseObservation>,
) -> anyhow::Result<Assessment> {
    ensure!(
        supplied.len() <= 200,
        "at most 200 response observations are allowed"
    );
    let mut declared = BTreeSet::new();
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
                if item.contains_key(*method) {
                    declared.insert((method.to_uppercase(), path.clone()));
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
        coverage.insert(
            ("GET".to_owned(), route.to_owned()),
            (state, status, reason),
        );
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
        if success {
            result
                .findings
                .extend(headers::route_findings(&method, &route, status, &headers));
        }
        if success
            && private_response
            && let Some(finding) = private_cache(&method, &route, status, &headers)
        {
            result.findings.push(finding);
        }
        let state = if success { "checked" } else { "unavailable" };
        coverage.insert((method, route), (state, Some(status), None));
    }
    let mut covered: BTreeMap<_, RouteCoverage> = BTreeMap::new();
    for ((method, route), (state, status, reason)) in coverage {
        let key = (method.clone(), route.clone());
        let declared_key = if declared.contains(&key) {
            Some(key)
        } else {
            let mut matching = declared
                .iter()
                .filter(|(m, pattern)| m == &method && route_matches(pattern, &route));
            let first = matching.next();
            if matching.next().is_none() {
                first.cloned()
            } else {
                None
            }
        };
        let row = RouteCoverage {
            method,
            route,
            declared: declared_key.is_some(),
            state,
            status,
            reason,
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
                        };
                    }
                })
                .or_insert(row);
        } else {
            result.routes.push(row);
        }
    }
    for (method, route) in declared {
        let row = covered.remove(&(method.clone(), route.clone()));
        result.routes.push(RouteCoverage {
            method,
            route,
            declared: true,
            state: row.as_ref().map_or("unobserved", |row| row.state),
            status: row.as_ref().and_then(|row| row.status),
            reason: row.and_then(|row| row.reason),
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
                "X-Content-Type-Options":"nosniff"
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
        assert_eq!(result.findings.len(), 3);
        assert!(
            result.findings.iter().all(
                |finding| finding.observation.as_ref().unwrap().route == "/pages/header-sample"
            )
        );
    }
}
