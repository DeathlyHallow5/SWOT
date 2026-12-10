//! Outbound notification about new findings after a scan finishes.
//!
//! The payload carries identifiers and counts: scan metadata, severity counts and for every new
//! finding its stable id, rule, module, severity and title. No evidence, detail, header or
//! remediation text leaves the server. With a secret, the body is signed with HMAC-SHA256 and the
//! hex digest travels in `X-<Product>-Signature` as `sha256=<hex>`.

use crate::db::ScanRow;
use adrenaline_core::diff::{Diff, Snapshot};
use adrenaline_core::{history, rules};
use anyhow::{Context, Result};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};
use sha2::Sha256;
use std::time::Duration;

#[derive(Clone)]
pub struct Webhook {
    pub url: url::Url,
    pub secret: Option<String>,
}

impl Webhook {
    /// Parse `--webhook`: an absolute http(s) URL without credentials.
    pub fn parse(url: &str, secret: Option<String>) -> Result<Self> {
        let url = url::Url::parse(url.trim()).context("webhook URL is not valid")?;
        anyhow::ensure!(
            matches!(url.scheme(), "http" | "https"),
            "webhook URL must use http or https"
        );
        anyhow::ensure!(
            url.username().is_empty() && url.password().is_none(),
            "webhook URL must not contain credentials"
        );
        anyhow::ensure!(url.host_str().is_some(), "webhook URL needs a host");
        Ok(Self {
            url,
            secret: secret.filter(|s| !s.is_empty()),
        })
    }
}

fn header_prefix() -> String {
    format!("X-{}", adrenaline_core::PRODUCT)
}

/// Lower-case `x-<product>-signature`, for consumers that verify the body.
pub fn signature_header() -> String {
    format!("{}-Signature", header_prefix()).to_ascii_lowercase()
}

pub fn event_header() -> String {
    format!("{}-Event", header_prefix()).to_ascii_lowercase()
}

/// `sha256=<hex HMAC-SHA256 of body>`.
pub fn sign(secret: &str, body: &[u8]) -> String {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

fn brief(target: &str, finding: &adrenaline_core::Finding) -> Value {
    json!({
        "id": history::finding_id(target, finding),
        "rule": rules::rule_of(finding),
        "module": finding.module,
        "severity": finding.severity,
        "title": finding.title,
    })
}

/// The notification body for a finished scan. `diff` compares the previous finished scan of the
/// target with this one; without one every finding is new. Returns `None` when nothing is new.
pub fn payload(row: &ScanRow, snapshot: &Snapshot, diff: Option<(i64, &Diff)>) -> Option<Value> {
    let target = row.target.as_str();
    let new: Vec<Value> = match diff {
        Some((_, d)) => d.new_findings.iter().map(|f| brief(target, f)).collect(),
        None => snapshot.findings.iter().map(|f| brief(target, f)).collect(),
    };
    if new.is_empty() {
        return None;
    }
    Some(json!({
        "event": "scan.finished",
        "tool": { "name": adrenaline_core::PRODUCT, "version": adrenaline_core::VERSION },
        "scan": {
            "id": row.id,
            "target": row.target,
            "status": row.status,
            "started": row.started,
            "finished": row.finished,
            "completed": snapshot.completed,
            "authenticated": snapshot.authentication.is_some(),
        },
        "counts": crate::db::counts(snapshot),
        "against": diff.map(|(id, _)| id),
        "new_findings": new,
        "resolved": diff.map_or(0, |(_, d)| d.resolved_findings.len()),
        "not_rechecked": diff.map_or(0, |(_, d)| d.unverified_findings.len()),
    }))
}

/// POST the payload once; the status code comes back, failures are errors for the caller to log.
pub async fn send(hook: &Webhook, payload: &Value) -> Result<u16> {
    let body = serde_json::to_vec(payload)?;
    let client = reqwest::Client::builder()
        .user_agent(adrenaline_core::scanners::net::USER_AGENT)
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let mut request = client
        .post(hook.url.clone())
        .header("content-type", "application/json")
        .header(event_header(), "scan.finished");
    if let Some(secret) = &hook.secret {
        request = request.header(signature_header(), sign(secret, &body));
    }
    let response = request
        .body(body)
        .send()
        .await
        .context("webhook request failed")?;
    let status = response.status();
    anyhow::ensure!(status.is_success(), "webhook answered HTTP {status}");
    Ok(status.as_u16())
}

#[cfg(test)]
mod tests {
    use super::*;
    use adrenaline_core::model::{Asset, AssetKind, Finding, Severity};
    use adrenaline_core::{Graph, Target};
    use axum::Router;
    use axum::extract::State;
    use axum::http::HeaderMap;
    use axum::routing::post;
    use std::sync::{Arc, Mutex};

    fn row(id: i64) -> ScanRow {
        ScanRow {
            id,
            target: "example.test".into(),
            status: "done".into(),
            options: json!({}),
            started: "2026-01-01T00:00:00Z".into(),
            finished: Some("2026-01-01T00:01:00Z".into()),
            counts: None,
        }
    }

    fn snapshot(findings: Vec<Finding>) -> Snapshot {
        let mut graph = Graph::default();
        let app = Asset::new(AssetKind::WebApp, "https://example.test", "http")
            .attr("status", 200)
            .attr("headers_checked", true)
            .attr("headers", json!({"content-type": "text/html"}));
        graph.assets.insert(app.id(), app);
        graph.findings = findings;
        let at = time::OffsetDateTime::UNIX_EPOCH;
        let mut s = Snapshot::from_graph(
            Target::parse("example.test", false).unwrap(),
            at,
            at,
            &graph,
        );
        s.completed = Some(true);
        s
    }

    fn finding(title: &str) -> Finding {
        Finding::new("http", Severity::Medium, title)
            .on("web_app:https://example.test")
            .detail("private detail text")
            .evidence("private evidence text")
            .fix("private remediation text")
            .rule(format!("http.test.{}", title.to_ascii_lowercase()))
    }

    #[test]
    fn payload_lists_new_findings_without_evidence() {
        let old = snapshot(vec![finding("One")]);
        let new = snapshot(vec![finding("One"), finding("Two")]);
        let d = adrenaline_core::diff::diff(&old, &new);
        let body = payload(&row(2), &new, Some((1, &d))).unwrap();
        assert_eq!(body["event"], "scan.finished");
        assert_eq!(body["against"], 1);
        assert_eq!(body["new_findings"].as_array().unwrap().len(), 1);
        assert_eq!(body["new_findings"][0]["rule"], "http.test.two");
        assert_eq!(body["counts"]["findings"], 2);
        let text = body.to_string();
        assert!(!text.contains("private"), "{text}");
        assert!(
            payload(
                &row(3),
                &new,
                Some((2, &adrenaline_core::diff::diff(&new, &new)))
            )
            .is_none()
        );
        assert_eq!(
            payload(&row(1), &old, None).unwrap()["new_findings"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert!(payload(&row(1), &snapshot(vec![]), None).is_none());
    }

    #[test]
    fn rejects_unsafe_urls() {
        assert!(Webhook::parse("ftp://hooks.example.test/x", None).is_err());
        assert!(Webhook::parse("https://user:pw@hooks.example.test/x", None).is_err());
        assert!(Webhook::parse("not a url", None).is_err());
        let hook = Webhook::parse(" https://hooks.example.test/x ", Some(String::new())).unwrap();
        assert!(hook.secret.is_none());
    }

    #[tokio::test]
    async fn delivers_a_signed_post() {
        type Seen = Arc<Mutex<Vec<(HeaderMap, Vec<u8>)>>>;
        let seen: Seen = Arc::default();
        let app = Router::new()
            .route(
                "/hook",
                post(
                    |State(seen): State<Seen>, headers: HeaderMap, body: axum::body::Bytes| async move {
                        seen.lock().unwrap().push((headers, body.to_vec()));
                        axum::http::StatusCode::NO_CONTENT
                    },
                ),
            )
            .with_state(seen.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let hook = Webhook::parse(
            &format!("http://{address}/hook"),
            Some("shared-secret".into()),
        )
        .unwrap();
        let body = payload(&row(1), &snapshot(vec![finding("One")]), None).unwrap();
        assert_eq!(send(&hook, &body).await.unwrap(), 204);
        let (headers, bytes) = seen.lock().unwrap()[0].clone();
        assert_eq!(headers[event_header()], "scan.finished");
        assert_eq!(
            headers[signature_header()].to_str().unwrap(),
            sign("shared-secret", &bytes)
        );
        assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), body);
        let missing = Webhook::parse(&format!("http://{address}/missing"), None).unwrap();
        assert!(send(&missing, &body).await.is_err());
    }
}
