//! HTTP API: start and follow scans, browse history, compare scans, manage API keys.
//!
//! Listens on localhost by default. On any other address a bearer token is required (also accepted
//! as `?token=` for EventSource). Private targets are refused unless the server itself was started
//! with `--allow-private`, so an exposed instance can't be turned into an SSRF proxy.

use crate::db::{Db, ScanRow};
use crate::runner::{self, ScanOptions};
use adrenaline_core::Target;
use adrenaline_core::diff::diff;
use adrenaline_core::model::Stamped;
use adrenaline_core::scanners::{self, sources};
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures::stream::{self, Stream, StreamExt};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use tokio::sync::{broadcast, mpsc};
use tokio_stream::wrappers::BroadcastStream;
use tokio_util::sync::CancellationToken;

pub struct Config {
    pub allow_private: bool,
    /// Let scans request modules of intrusive impact.
    pub allow_intrusive: bool,
    pub max_rate: u32,
    pub token: Option<String>,
    /// Advisory records and product map loaded at start-up, shared by every scan.
    pub knowledge: runner::Knowledge,
    /// Where to report new findings after a scan finishes.
    pub webhook: Option<crate::webhook::Webhook>,
}

struct Live {
    cancel: CancellationToken,
    events: broadcast::Sender<Stamped>,
}

pub struct App {
    db: Db,
    cfg: Config,
    live: Mutex<HashMap<i64, Live>>,
}

type S = State<Arc<App>>;

pub struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}"))
    }
}

fn bad(msg: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, msg.into())
}

fn not_found() -> ApiError {
    ApiError(StatusCode::NOT_FOUND, "not found".into())
}

type R<T> = Result<T, ApiError>;

pub fn app(db: Db, cfg: Config) -> Arc<App> {
    Arc::new(App {
        db,
        cfg,
        live: Mutex::default(),
    })
}

pub fn router(app: Arc<App>) -> Router {
    let api = Router::new()
        .route(
            "/health",
            get(|| async { Json(json!({ "ok": true, "version": env!("CARGO_PKG_VERSION") })) }),
        )
        .route("/modules", get(modules))
        .route(
            "/dependencies/audit",
            post(audit_dependencies).layer(DefaultBodyLimit::max(20 * 1024 * 1024)),
        )
        .route("/scans", get(list_scans).post(start_scan))
        .route("/scans/{id}", get(get_scan).delete(delete_scan))
        .route("/scans/{id}/cancel", post(cancel_scan))
        .route("/scans/{id}/events", get(events))
        .route("/scans/{id}/diff", get(scan_diff))
        .route("/scans/{id}/export/sarif", get(export_sarif))
        .route("/scans/{id}/export/cyclonedx", get(export_cyclonedx))
        .route("/scans/{id}/findings/{index}/history", get(finding_history))
        .route("/scans/{id}/assessment", post(assessment))
        .route(
            "/scans/{id}/findings/{index}/triage",
            get(get_triage).put(put_triage),
        )
        .route("/targets", get(targets))
        .route("/settings", get(get_settings).put(put_settings))
        .route_layer(middleware::from_fn_with_state(app.clone(), auth));
    Router::new()
        .nest("/api", api)
        .fallback(crate::ui::serve)
        .with_state(app)
}

async fn auth(State(app): S, req: Request, next: Next) -> Response {
    let Some(token) = &app.cfg.token else {
        return next.run(req).await;
    };
    let bearer = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    let query = req.uri().query().and_then(|q| url_param(q, "token"));
    if bearer == Some(token.as_str()) || query.as_deref() == Some(token.as_str()) {
        next.run(req).await
    } else {
        ApiError(StatusCode::UNAUTHORIZED, "missing or wrong token".into()).into_response()
    }
}

fn url_param(query: &str, name: &str) -> Option<String> {
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

async fn modules(State(app): S) -> Json<Value> {
    let keys = keys(&app);
    let advisories = app.cfg.knowledge.advisories.len();
    let list: Vec<Value> = scanners::all()
        .iter()
        .map(|m| {
            let i = m.info();
            let mut entry = json!({
                "name": i.name, "phase": i.phase, "description": i.description, "active": i.active(),
                "impact": i.impact, "needs_key": i.needs_key,
                "ready": i.needs_key.is_none_or(|k| keys.contains_key(k)),
            });
            if i.name == "advisories" {
                entry["records"] = json!(advisories);
            }
            entry
        })
        .collect();
    Json(json!(list))
}

fn keys(app: &App) -> BTreeMap<String, String> {
    let mut k = runner::env_keys();
    for s in sources::ALL {
        if let Ok(Some(v)) = app.db.setting(&format!("key.{}", s.key_name())) {
            k.insert(s.key_name().to_string(), v);
        }
    }
    k
}

async fn start_scan(
    State(app): S,
    Json(opts): Json<ScanOptions>,
) -> R<(StatusCode, Json<ScanRow>)> {
    if opts.allow_private && !app.cfg.allow_private {
        return Err(bad(
            "private targets are disabled on this server (start it with --allow-private)",
        ));
    }
    if opts.allow_intrusive && !app.cfg.allow_intrusive {
        return Err(bad(
            "intrusive modules are disabled on this server (start it with --allow-intrusive)",
        ));
    }
    if opts.rate == 0 || opts.rate > app.cfg.max_rate {
        return Err(bad(format!(
            "rate must be between 1 and {}",
            app.cfg.max_rate
        )));
    }
    let target = Target::parse(&opts.target, opts.allow_private).map_err(|e| bad(e.to_string()))?;
    let credentials = opts.credentials(&target).map_err(|e| bad(e.to_string()))?;
    let modules = runner::modules(
        &opts.only,
        &opts.skip,
        &[],
        &app.cfg.knowledge,
        opts.allow_intrusive,
    )
    .map_err(|e| bad(e.to_string()))?;
    // Header values stay in this task's memory; the stored options carry their names only.
    let id = app.db.create_scan(
        &target.host,
        &serde_json::to_value(opts.redacted(credentials.as_ref())).unwrap_or_default(),
    )?;
    let cancel = CancellationToken::new();
    let (btx, _) = broadcast::channel(4096);
    app.live.lock().expect("live").insert(
        id,
        Live {
            cancel: cancel.clone(),
            events: btx.clone(),
        },
    );
    let (tx, mut rx) = mpsc::unbounded_channel::<Stamped>();
    let keys = keys(&app);
    let a = app.clone();
    tokio::spawn(async move {
        let store = {
            let a = a.clone();
            tokio::spawn(async move {
                while let Some(e) = rx.recv().await {
                    if let Err(err) = a.db.add_event(id, &e) {
                        tracing::warn!("scan {id}: storing event failed: {err:#}");
                    }
                    let _ = btx.send(e);
                }
            })
        };
        let snap = runner::run(
            runner::Scan {
                target,
                allow_private: opts.allow_private,
                rate: opts.rate,
                modules,
                keys,
                credentials,
            },
            cancel.clone(),
            tx,
        )
        .await;
        let _ = store.await;
        let status = if cancel.is_cancelled() {
            "cancelled"
        } else {
            "done"
        };
        if let Err(e) = a.db.finish_scan(id, status, &snap) {
            tracing::error!("scan {id}: saving result failed: {e:#}");
        }
        // Dropping the sender ends every live event stream of this scan.
        a.live.lock().expect("live").remove(&id);
        if status == "done" {
            notify(&a, id, &snap).await;
        }
    });
    let row = app.db.scan(id)?.ok_or_else(not_found)?;
    Ok((StatusCode::CREATED, Json(row)))
}

/// Send the webhook for a finished scan when it has new findings against the previous finished
/// scan of the target (or any findings, for a first scan). Failures are logged, never retried.
async fn notify(app: &App, id: i64, snapshot: &adrenaline_core::diff::Snapshot) {
    let Some(hook) = &app.cfg.webhook else {
        return;
    };
    let body = (|| -> anyhow::Result<Option<Value>> {
        let row = app
            .db
            .scan(id)?
            .ok_or_else(|| anyhow::anyhow!("scan {id} vanished"))?;
        let previous = app.db.previous(id)?;
        let diff = match previous {
            Some(against) => app
                .db
                .snapshot(against)?
                .map(|old| (against, diff(&old, snapshot))),
            None => None,
        };
        Ok(crate::webhook::payload(
            &row,
            snapshot,
            diff.as_ref().map(|(against, d)| (*against, d)),
        ))
    })();
    match body {
        Ok(Some(payload)) => match crate::webhook::send(hook, &payload).await {
            Ok(status) => tracing::info!("scan {id}: webhook delivered (HTTP {status})"),
            Err(e) => tracing::warn!("scan {id}: webhook failed: {e:#}"),
        },
        Ok(None) => {}
        Err(e) => tracing::warn!("scan {id}: webhook skipped: {e:#}"),
    }
}

fn attachment(name: String, body: Value) -> Response {
    (
        [
            (header::CONTENT_TYPE, "application/json".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{name}\""),
            ),
        ],
        body.to_string(),
    )
        .into_response()
}

/// SARIF 2.1.0 of a saved scan. With `against`, results carry baseline states from that scan.
async fn export_sarif(State(app): S, Path(id): Path<i64>, Query(q): Query<DiffQ>) -> R<Response> {
    let snapshot = app.db.snapshot(id)?.ok_or_else(not_found)?;
    let baseline = match q.against {
        Some(against) => Some(diff(
            &app.db.snapshot(against)?.ok_or_else(not_found)?,
            &snapshot,
        )),
        None => None,
    };
    let log = adrenaline_core::export::sarif(&snapshot, baseline.as_ref());
    Ok(attachment(
        format!(
            "{}-scan-{id}.sarif",
            adrenaline_core::PRODUCT.to_ascii_lowercase()
        ),
        log,
    ))
}

/// CycloneDX 1.6 of a saved scan, with manual review as the VEX analysis of each vulnerability.
async fn export_cyclonedx(State(app): S, Path(id): Path<i64>) -> R<Response> {
    let row = app.db.scan(id)?.ok_or_else(not_found)?;
    let snapshot = app.db.snapshot(id)?.ok_or_else(not_found)?;
    let reviews = app.db.finding_reviews(&row.target, &snapshot)?;
    let bom = adrenaline_core::export::cyclonedx(&snapshot, &app.cfg.knowledge.products, &reviews);
    Ok(attachment(
        format!(
            "{}-scan-{id}.cdx.json",
            adrenaline_core::PRODUCT.to_ascii_lowercase()
        ),
        bom,
    ))
}

#[derive(Deserialize)]
struct ListQ {
    target: Option<String>,
    limit: Option<i64>,
}

async fn list_scans(State(app): S, Query(q): Query<ListQ>) -> R<Json<Vec<ScanRow>>> {
    Ok(Json(app.db.scans(
        q.target.as_deref(),
        q.limit.unwrap_or(100).clamp(1, 1000),
    )?))
}

async fn get_scan(State(app): S, Path(id): Path<i64>) -> R<Json<Value>> {
    let row = app.db.scan(id)?.ok_or_else(not_found)?;
    let snap = app.db.snapshot(id)?;
    let triage = snap
        .as_ref()
        .map(|snapshot| app.db.triage_statuses(&row.target, snapshot))
        .transpose()?
        .unwrap_or_default();
    Ok(Json(
        json!({ "scan": row, "snapshot": snap, "triage": triage }),
    ))
}

async fn delete_scan(State(app): S, Path(id): Path<i64>) -> R<StatusCode> {
    if app.db.delete_scan(id)? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError(
            StatusCode::CONFLICT,
            "scan is running or does not exist".into(),
        ))
    }
}

async fn cancel_scan(State(app): S, Path(id): Path<i64>) -> R<StatusCode> {
    match app.live.lock().expect("live").get(&id) {
        Some(l) => {
            l.cancel.cancel();
            Ok(StatusCode::ACCEPTED)
        }
        None => Err(ApiError(StatusCode::CONFLICT, "scan is not running".into())),
    }
}

#[derive(Deserialize)]
struct EventsQ {
    after: Option<u64>,
}

/// Replay stored events after `after` (or `Last-Event-ID`), then follow the live scan until it ends.
async fn events(
    State(app): S,
    Path(id): Path<i64>,
    Query(q): Query<EventsQ>,
    headers: axum::http::HeaderMap,
) -> R<Sse<impl Stream<Item = Result<SseEvent, Infallible>>>> {
    app.db.scan(id)?.ok_or_else(not_found)?;
    let after = q
        .after
        .or_else(|| {
            headers
                .get("last-event-id")
                .and_then(|v| v.to_str().ok()?.parse().ok())
        })
        .unwrap_or(0);
    // Subscribe before reading the backlog so nothing falls between the two.
    let live = app
        .live
        .lock()
        .expect("live")
        .get(&id)
        .map(|l| l.events.subscribe());
    let stored = app.db.events_after(id, after)?;
    let last = stored
        .last()
        .and_then(|b| serde_json::from_str::<Value>(b).ok()?.get("seq")?.as_u64())
        .unwrap_or(after);
    let backlog = stream::iter(stored.into_iter().map(|b| {
        let seq = serde_json::from_str::<Value>(&b)
            .ok()
            .and_then(|v| v.get("seq")?.as_u64())
            .unwrap_or(0);
        Ok(SseEvent::default().id(seq.to_string()).data(b))
    }));
    let follow = match live {
        Some(rx) => BroadcastStream::new(rx)
            .filter_map(move |e| async move {
                let e = e.ok()?;
                (e.seq > last).then(|| {
                    Ok(SseEvent::default()
                        .id(e.seq.to_string())
                        .data(serde_json::to_string(&e).unwrap_or_default()))
                })
            })
            .boxed(),
        None => stream::empty().boxed(),
    };
    let end = stream::once(async { Ok(SseEvent::default().event("end").data("{}")) });
    Ok(Sse::new(backlog.chain(follow).chain(end)).keep_alive(KeepAlive::default()))
}

#[derive(Deserialize)]
struct DiffQ {
    against: Option<i64>,
}

async fn scan_diff(State(app): S, Path(id): Path<i64>, Query(q): Query<DiffQ>) -> R<Json<Value>> {
    let new = app.db.snapshot(id)?.ok_or_else(not_found)?;
    let against = match q.against {
        Some(a) => a,
        None => app.db.previous(id)?.ok_or_else(|| {
            ApiError(
                StatusCode::NOT_FOUND,
                "no earlier finished scan of this target".into(),
            )
        })?,
    };
    let old = app.db.snapshot(against)?.ok_or_else(not_found)?;
    Ok(Json(
        json!({ "against": against, "diff": diff(&old, &new) }),
    ))
}

async fn finding_history(
    State(app): S,
    Path((id, index)): Path<(i64, usize)>,
) -> R<Json<adrenaline_core::history::History>> {
    tokio::task::spawn_blocking(move || {
        const LIMIT: usize = 100;
        let row = app.db.scan(id)?.ok_or_else(not_found)?;
        let current = app.db.snapshot(id)?.ok_or_else(not_found)?;
        let finding = current.findings.get(index).ok_or_else(not_found)?;
        let entries = app.db.snapshot_history(id, LIMIT + 1)?;
        let mut history = adrenaline_core::history::History::new(&row.target, finding);
        history.truncated = entries.len() > LIMIT;
        for &(scan, finished) in entries[..entries.len().min(LIMIT)].iter().rev() {
            if scan == id {
                history.observe(scan, finished, &current, finding);
            } else if let Some(snapshot) = app.db.snapshot(scan)? {
                history.observe(scan, finished, &snapshot, finding);
            }
        }
        Ok(Json(history))
    })
    .await
    .map_err(anyhow::Error::from)?
}

fn saved_finding_id(app: &App, scan: i64, index: usize) -> R<String> {
    let row = app.db.scan(scan)?.ok_or_else(not_found)?;
    let snapshot = app.db.snapshot(scan)?.ok_or_else(not_found)?;
    let finding = snapshot.findings.get(index).ok_or_else(not_found)?;
    Ok(adrenaline_core::history::finding_id(&row.target, finding))
}

async fn get_triage(
    State(app): S,
    Path((scan, index)): Path<(i64, usize)>,
) -> R<Json<crate::db::Triage>> {
    let id = saved_finding_id(&app, scan, index)?;
    Ok(Json(app.db.finding_triage(&id)?))
}

#[derive(Deserialize)]
struct TriageUpdate {
    status: String,
    note: String,
    revision: i64,
}

async fn put_triage(
    State(app): S,
    Path((scan, index)): Path<(i64, usize)>,
    Json(update): Json<TriageUpdate>,
) -> R<Json<crate::db::Triage>> {
    if !matches!(
        update.status.as_str(),
        "open" | "reviewed" | "accepted_risk" | "false_positive"
    ) || update.revision < 0
        || update.note.chars().count() > 2000
        || update
            .note
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(bad("invalid triage status, revision or note"));
    }
    let id = saved_finding_id(&app, scan, index)?;
    let triage = app
        .db
        .update_finding_triage(&id, &update.status, update.note.trim(), update.revision)?
        .ok_or_else(|| {
            ApiError(
                StatusCode::CONFLICT,
                "finding triage has changed; reload before saving".into(),
            )
        })?;
    Ok(Json(triage))
}

#[derive(Deserialize)]
struct DependencyAuditRequest {
    inventory: String,
    advisories: String,
}

async fn audit_dependencies(
    Json(input): Json<DependencyAuditRequest>,
) -> R<Json<adrenaline_core::dependencies::Audit>> {
    let report = tokio::task::spawn_blocking(move || {
        adrenaline_core::dependencies::audit(&input.inventory, &input.advisories)
    })
    .await
    .map_err(anyhow::Error::from)?
    .map_err(|error| bad(error.to_string()))?;
    Ok(Json(report))
}

#[derive(Deserialize)]
struct AssessmentRequest {
    openapi: Option<Value>,
    #[serde(default)]
    observations: Vec<adrenaline_core::assessment::ResponseObservation>,
    #[serde(default)]
    ai: bool,
    language: Option<String>,
}

async fn assessment(
    State(app): S,
    Path(id): Path<i64>,
    Json(input): Json<AssessmentRequest>,
) -> R<Json<Value>> {
    let snapshot = app.db.snapshot(id)?.ok_or_else(not_found)?;
    let result =
        adrenaline_core::assessment::assess(&snapshot, input.openapi.as_ref(), input.observations)
            .map_err(|error| bad(error.to_string()))?;
    let ai_enabled = crate::assessment_ai::enabled();
    let mut notes = Vec::new();
    if input.ai {
        let changes = match app.db.previous(id)? {
            Some(previous) => app.db.snapshot(previous)?.map(|old| diff(&old, &snapshot)),
            None => None,
        };
        notes = crate::assessment_ai::summarize(
            &snapshot,
            &result,
            changes.as_ref(),
            input.language.as_deref(),
        )
        .await
        .map_err(|message| ApiError(StatusCode::BAD_GATEWAY, message))?;
    }
    Ok(Json(
        json!({ "assessment": result, "ai_enabled": ai_enabled, "notes": notes }),
    ))
}

async fn targets(State(app): S) -> R<Json<Value>> {
    Ok(Json(json!(app.db.targets()?)))
}

fn mask(v: &str) -> String {
    let n = v.chars().count();
    if n <= 8 {
        "•".repeat(n)
    } else {
        format!(
            "{}…{}",
            v.chars().take(4).collect::<String>(),
            v.chars().skip(n - 4).collect::<String>()
        )
    }
}

async fn get_settings(State(app): S) -> R<Json<Value>> {
    let env = runner::env_keys();
    let mut keys = serde_json::Map::new();
    for s in sources::ALL {
        let name = s.key_name();
        let stored = app.db.setting(&format!("key.{name}"))?;
        let v = match (&stored, env.get(name)) {
            (Some(v), _) => json!({ "set": true, "source": "settings", "hint": mask(v) }),
            (None, Some(v)) => json!({ "set": true, "source": "environment", "hint": mask(v) }),
            (None, None) => json!({ "set": false }),
        };
        keys.insert(name.to_string(), v);
    }
    Ok(Json(
        json!({ "keys": keys, "allow_private": app.cfg.allow_private, "allow_intrusive": app.cfg.allow_intrusive, "max_rate": app.cfg.max_rate, "webhook": app.cfg.webhook.is_some() }),
    ))
}

#[derive(Deserialize)]
struct SettingsIn {
    keys: BTreeMap<String, Option<String>>,
}

async fn put_settings(State(app): S, Json(s): Json<SettingsIn>) -> R<Json<Value>> {
    for (name, value) in &s.keys {
        if !sources::ALL.iter().any(|x| x.key_name() == name) {
            return Err(bad(format!("unknown key {name}")));
        }
        app.db
            .set_setting(&format!("key.{name}"), value.as_deref().map(str::trim))?;
    }
    get_settings(State(app)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use tower::ServiceExt;

    fn test_app(token: Option<&str>) -> Router {
        router(app(
            Db::memory().unwrap(),
            Config {
                allow_private: true,
                allow_intrusive: false,
                max_rate: 100,
                token: token.map(str::to_owned),
                knowledge: Default::default(),
                webhook: None,
            },
        ))
    }

    async fn call(r: &Router, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut req = HttpRequest::builder().method(method).uri(uri);
        if body.is_some() {
            req = req.header("content-type", "application/json");
        }
        let resp = r
            .clone()
            .oneshot(
                req.body(body.map(|b| Body::from(b.to_string())).unwrap_or_default())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    #[tokio::test]
    async fn token_is_enforced() {
        let r = test_app(Some("s3cret"));
        assert_eq!(
            call(&r, "GET", "/api/health", None).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(&r, "GET", "/api/health?token=s3cret", None).await.0,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn audit_dependencies_uses_the_api_token_and_returns_version_matches() {
        let r = test_app(Some("test-token"));
        let payload = json!({
            "inventory": "{\"bomFormat\":\"CycloneDX\",\"components\":[{\"purl\":\"pkg:cargo/test@1.2.0\"}]}",
            "advisories": "{\"id\":\"TEST-001\",\"affected\":[{\"package\":{\"ecosystem\":\"crates.io\",\"name\":\"test\"},\"versions\":[\"1.2.0\"]}]}"
        });
        let (status, _) = call(&r, "POST", "/api/dependencies/audit", Some(payload.clone())).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, report) = call(
            &r,
            "POST",
            "/api/dependencies/audit?token=test-token",
            Some(payload),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(report["matches"][0]["advisory"], "TEST-001");
        assert_eq!(report["matches"][0]["basis"], "explicit_version");
    }

    #[tokio::test]
    async fn validates_scan_requests() {
        let r = test_app(None);
        let (s, v) = call(
            &r,
            "POST",
            "/api/scans",
            Some(json!({ "target": "ftp://x" })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
        let (s, _) = call(
            &r,
            "POST",
            "/api/scans",
            Some(json!({ "target": "example.com", "rate": 5000 })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, _) = call(
            &r,
            "POST",
            "/api/scans",
            Some(json!({ "target": "example.com", "only": ["nope"] })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn finding_history_distinguishes_unverified_resolved_and_reappeared() {
        use adrenaline_core::{
            Asset, AssetKind, Finding, Graph, Severity, diff::Snapshot, model::Observation,
        };
        let db = Db::memory().unwrap();
        let host = "https://example.test/";
        let asset = Asset::new(AssetKind::Url, "https://example.test/page", "http")
            .attr("coverage", "checked")
            .attr("headers", json!({"content-type":"text/html"}));
        let mut finding = Finding::new("headers", Severity::Low, "Missing Content-Security-Policy")
            .on(asset.id());
        finding.observation = Some(Box::new(Observation {
            rule: "headers.csp.missing".into(),
            method: "GET".into(),
            route: "/page".into(),
            status: 200,
        }));
        let record = |target, status, checked, present, seconds| {
            let at = time::OffsetDateTime::from_unix_timestamp(seconds).unwrap();
            let id = db.create_scan(target, &json!({})).unwrap();
            let mut graph = Graph::default();
            if checked {
                graph.assets.insert(asset.id(), asset.clone());
            }
            if present {
                graph.findings.push(finding.clone());
            }
            let snapshot =
                Snapshot::from_graph(Target::parse(target, false).unwrap(), at, at, &graph);
            db.finish_scan(id, status, &snapshot).unwrap();
            id
        };
        let first = record(host, "done", true, true, 1);
        let unavailable = record(host, "done", false, false, 2);
        record("https://other.example.test/", "done", true, false, 3);
        let resolved = record(host, "done", true, false, 4);
        let returned = record(host, "done", true, true, 5);
        let router = router(app(
            db,
            Config {
                allow_private: false,
                allow_intrusive: false,
                max_rate: 100,
                token: None,
                knowledge: Default::default(),
                webhook: None,
            },
        ));
        let (status, timeline) = call(
            &router,
            "GET",
            &format!("/api/scans/{returned}/findings/0/history"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let points = timeline["points"].as_array().unwrap();
        assert_eq!(
            points
                .iter()
                .map(|p| p["state"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["found", "not_rechecked", "resolved", "reappeared"]
        );
        assert_eq!(
            points
                .iter()
                .map(|p| p["scan"].as_i64().unwrap())
                .collect::<Vec<_>>(),
            [first, unavailable, resolved, returned]
        );
        assert_eq!(points[0]["finding"], 0);
        assert!(points[1].get("finding").is_none());
        let (_, initial) = call(
            &router,
            "GET",
            &format!("/api/scans/{first}/findings/0/history"),
            None,
        )
        .await;
        assert_eq!(initial["id"], timeline["id"]);
        assert_eq!(initial["last_seen"], timeline["first_seen"]);

        let first_triage = format!("/api/scans/{first}/findings/0/triage");
        let returned_triage = format!("/api/scans/{returned}/findings/0/triage");
        let (_, empty) = call(&router, "GET", &first_triage, None).await;
        assert_eq!(empty["status"], "open");
        assert_eq!(empty["revision"], 0);
        let update = json!({"status":"accepted_risk","note":" Confirmed test note. ","revision":0});
        let (status, saved) = call(&router, "PUT", &first_triage, Some(update.clone())).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(saved["note"], "Confirmed test note.");
        assert_eq!(saved["revision"], 1);
        let (_, later) = call(&router, "GET", &returned_triage, None).await;
        assert_eq!(later, saved);
        let (_, updated_scan) = call(&router, "GET", &format!("/api/scans/{returned}"), None).await;
        assert_eq!(updated_scan["triage"], json!({"0":"accepted_risk"}));
        assert_eq!(
            updated_scan["snapshot"]["findings"][0]["title"],
            finding.title
        );
        assert_eq!(
            call(&router, "PUT", &returned_triage, Some(update)).await.0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            call(
                &router,
                "PUT",
                &returned_triage,
                Some(json!({
                    "status":"resolved","note":"","revision":1
                }))
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        let (status, edited) = call(
            &router,
            "PUT",
            &returned_triage,
            Some(json!({
                "status":"reviewed","note":"","revision":1
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(edited["revision"], 2);
        assert_eq!(edited["note"], "");
        let (_, after_review) = call(
            &router,
            "GET",
            &format!("/api/scans/{returned}/findings/0/history"),
            None,
        )
        .await;
        assert_eq!(timeline, after_review);
    }

    #[tokio::test]
    async fn runs_a_scan_and_stores_it() {
        let r = test_app(None);
        let (s, v) = call(
            &r,
            "POST",
            "/api/scans",
            Some(json!({ "target": "127.0.0.1", "allow_private": true, "only": ["seed"] })),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        let id = v["id"].as_i64().unwrap();
        let mut done = Value::Null;
        for _ in 0..50 {
            let (_, v) = call(&r, "GET", &format!("/api/scans/{id}"), None).await;
            if v["scan"]["status"] == "done" {
                done = v;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(done["snapshot"]["assets"][0]["key"], "127.0.0.1");
        assert_eq!(done["scan"]["counts"]["assets"], 1);
        let (_, t) = call(&r, "GET", "/api/targets", None).await;
        assert_eq!(t[0]["target"], "127.0.0.1");
        // Second scan, then diff against the first.
        let (_, v2) = call(
            &r,
            "POST",
            "/api/scans",
            Some(json!({ "target": "127.0.0.1", "allow_private": true, "only": ["seed"] })),
        )
        .await;
        let id2 = v2["id"].as_i64().unwrap();
        for _ in 0..50 {
            if call(&r, "GET", &format!("/api/scans/{id2}"), None).await.1["scan"]["status"]
                == "done"
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let (s, d) = call(&r, "GET", &format!("/api/scans/{id2}/diff"), None).await;
        assert_eq!((s, d["against"].as_i64()), (StatusCode::OK, Some(id)));
        assert_eq!(d["diff"]["new_assets"].as_array().map(Vec::len), Some(0));
    }

    #[tokio::test]
    async fn authentication_headers_never_reach_storage_or_responses() {
        let secret = "Bearer very-secret-token-value";
        let app = app(
            Db::memory().unwrap(),
            Config {
                allow_private: true,
                allow_intrusive: false,
                max_rate: 100,
                token: None,
                knowledge: Default::default(),
                webhook: None,
            },
        );
        let r = router(app.clone());
        // Credentials need a URL target: only its origin may receive them.
        let (s, v) = call(
            &r,
            "POST",
            "/api/scans",
            Some(json!({ "target": "127.0.0.1", "allow_private": true, "only": ["seed"], "headers": [format!("Authorization: {secret}")] })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
        assert!(v["error"].as_str().unwrap().contains("URL target"));
        let (s, v) = call(
            &r,
            "POST",
            "/api/scans",
            Some(json!({ "target": "http://127.0.0.1:1/", "allow_private": true, "only": ["seed"], "headers": ["Host: evil.test"] })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
        assert!(v["error"].as_str().unwrap().contains("reserved"));

        let (s, v) = call(
            &r,
            "POST",
            "/api/scans",
            Some(
                json!({ "target": "http://127.0.0.1:1/", "allow_private": true, "only": ["seed"],
                "headers": [format!("Authorization: {secret}"), "Cookie: sid=secret-cookie-value"],
                "auth_headers": ["spoofed"] }),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        assert_eq!(
            v["options"]["auth_headers"],
            json!(["authorization", "cookie"])
        );
        assert!(v["options"].get("headers").is_none());
        let id = v["id"].as_i64().unwrap();
        let mut done = Value::Null;
        for _ in 0..50 {
            let (_, v) = call(&r, "GET", &format!("/api/scans/{id}"), None).await;
            if v["scan"]["status"] == "done" {
                done = v;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(
            done["snapshot"]["authentication"],
            json!({ "origin": "http://127.0.0.1:1", "headers": ["authorization", "cookie"] })
        );
        let (_, list) = call(&r, "GET", "/api/scans", None).await;
        let (_, events) = call(&r, "GET", &format!("/api/scans/{id}/events"), None).await;
        let stored = app.db.events_after(id, 0).unwrap().join("\n");
        let row = app.db.scan(id).unwrap().unwrap();
        for text in [
            done.to_string(),
            list.to_string(),
            events.to_string(),
            stored,
            row.options.to_string(),
        ] {
            assert!(!text.contains("secret"), "{text}");
        }
    }

    #[tokio::test]
    async fn exports_sarif_and_cyclonedx_with_review() {
        use adrenaline_core::{Asset, AssetKind, Finding, Graph, Severity, diff::Snapshot};
        let db = Db::memory().unwrap();
        let app = app(
            db,
            Config {
                allow_private: false,
                allow_intrusive: false,
                max_rate: 100,
                token: None,
                knowledge: Default::default(),
                webhook: None,
            },
        );
        let r = router(app.clone());
        let target = "https://app.example.test/";
        let tech =
            Asset::new(AssetKind::Technology, "jQuery@3.4.1", "http").attr("category", "library");
        let finding = Finding::new("advisories", Severity::High, "Known vulnerability")
            .on(tech.id())
            .rule("advisories.match");
        let mut graph = Graph::default();
        graph.assets.insert(tech.id(), tech);
        graph.findings.push(finding);
        let at = time::OffsetDateTime::UNIX_EPOCH;
        let snapshot = Snapshot::from_graph(Target::parse(target, false).unwrap(), at, at, &graph);
        let first = app.db.create_scan("app.example.test", &json!({})).unwrap();
        app.db.finish_scan(first, "done", &snapshot).unwrap();
        let second = app.db.create_scan("app.example.test", &json!({})).unwrap();
        app.db.finish_scan(second, "done", &snapshot).unwrap();
        let (status, review) = call(
            &r,
            "PUT",
            &format!("/api/scans/{second}/findings/0/triage"),
            Some(json!({"status":"false_positive","note":"Bundled copy is patched.","revision":0})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{review}");

        let (status, sarif) = call(
            &r,
            "GET",
            &format!("/api/scans/{second}/export/sarif?against={first}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(sarif["runs"][0]["results"][0]["baselineState"], "unchanged");
        assert_eq!(sarif["runs"][0]["results"][0]["ruleId"], "advisories.match");
        let (status, bom) = call(
            &r,
            "GET",
            &format!("/api/scans/{second}/export/cyclonedx"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(bom["bomFormat"], "CycloneDX");
        assert_eq!(bom["components"][0]["purl"], "pkg:npm/jquery@3.4.1");
        assert_eq!(
            bom["vulnerabilities"][0]["analysis"]["state"],
            "false_positive"
        );
        assert_eq!(
            bom["vulnerabilities"][0]["analysis"]["detail"],
            "Bundled copy is patched."
        );
        assert_eq!(
            call(&r, "GET", "/api/scans/999/export/sarif", None).await.0,
            StatusCode::NOT_FOUND
        );
        let (_, settings) = call(&r, "GET", "/api/settings", None).await;
        assert_eq!(settings["webhook"], false);
    }

    #[tokio::test]
    async fn settings_mask_keys() {
        let r = test_app(None);
        let (s, v) = call(
            &r,
            "PUT",
            "/api/settings",
            Some(json!({ "keys": { "shodan": "ABCDEFGHIJKLMNOP" } })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["keys"]["shodan"]["hint"], "ABCD…MNOP");
        assert!(!v.to_string().contains("EFGHIJKL"));
        assert_eq!(
            call(
                &r,
                "PUT",
                "/api/settings",
                Some(json!({ "keys": { "bogus": "x" } }))
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
    }
}
