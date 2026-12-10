//! CI coverage checks for saved snapshots. No network access.

use crate::assessment::{METHODS, RouteCoverage, assess, route_is_valid};
use crate::diff::Snapshot;
use anyhow::{Context, ensure};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeSet;

#[derive(Debug, Serialize)]
pub struct CoverageReport {
    pub version: u8,
    pub scope: &'static str,
    pub completed: Option<bool>,
    pub total: usize,
    pub checked: usize,
    pub routes: Vec<RouteCoverage>,
    pub missing_required: Vec<String>,
    pub passes: Option<bool>,
}

pub fn report(
    snapshot: &Snapshot,
    spec: Option<&Value>,
    min_percent: Option<u8>,
    required: &[String],
) -> anyhow::Result<CoverageReport> {
    ensure!(
        min_percent.is_none_or(|value| value <= 100),
        "minimum coverage must be from 0 to 100"
    );
    let requested = required
        .iter()
        .map(|value| {
            let (method, path) = value
                .split_once(' ')
                .context("required route must have the form 'GET /path'")?;
            let method = method.to_ascii_uppercase();
            ensure!(
                METHODS
                    .iter()
                    .any(|known| known.eq_ignore_ascii_case(&method))
                    && route_is_valid(path),
                "required route must have a supported HTTP method and a relative URL path"
            );
            Ok((method, path))
        })
        .collect::<anyhow::Result<BTreeSet<_>>>()?;
    let result = assess(snapshot, spec, vec![])?;
    let checked_keys = result
        .routes
        .iter()
        .filter(|route| route.state == "checked")
        .map(|route| (route.method.as_str(), route.route.as_str()))
        .collect::<BTreeSet<_>>();
    let missing_required: Vec<_> = requested
        .iter()
        .filter(|(method, path)| !checked_keys.contains(&(method.as_str(), *path)))
        .map(|(method, path)| format!("{method} {path}"))
        .collect();

    let counted = || {
        result
            .routes
            .iter()
            .filter(|route| spec.is_none() || route.declared)
    };
    let total = counted().count();
    let checked = counted().filter(|route| route.state == "checked").count();
    let gated = min_percent.is_some() || !requested.is_empty();
    let meets_threshold =
        min_percent.is_none_or(|value| total > 0 && checked * 100 >= total * usize::from(value));
    let passes = gated.then_some(
        snapshot.completed == Some(true) && meets_threshold && missing_required.is_empty(),
    );

    Ok(CoverageReport {
        version: 1,
        scope: if spec.is_some() {
            "declared_operations"
        } else {
            "known_routes"
        },
        completed: snapshot.completed,
        total,
        checked,
        routes: result.routes,
        missing_required,
        passes,
    })
}
