//! The dashboard: the static export of `web/` (built with `npm run build`), compiled into the
//! binary. Without a build the binary still works, the API just has no UI in front of it.

use axum::http::{StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "../../web/out"]
#[allow_missing = true]
struct Ui;

pub fn available() -> bool {
    Ui::get("index.html").is_some()
}

fn file(path: &str) -> Option<Response> {
    let f = Ui::get(path)?;
    let cache = if path.starts_with("_next/static/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    Some(
        (
            [
                (header::CONTENT_TYPE, f.metadata.mimetype().to_string()),
                (header::CACHE_CONTROL, cache.to_string()),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
                (header::REFERRER_POLICY, "no-referrer".to_string()),
            ],
            f.data,
        )
            .into_response(),
    )
}

pub async fn serve(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    if path == "api" || path.starts_with("api/") {
        return (
            StatusCode::NOT_FOUND,
            axum::Json(serde_json::json!({ "error": "not found" })),
        )
            .into_response();
    }
    let candidates = [
        path.to_string(),
        format!(
            "{}index.html",
            if path.is_empty() || path.ends_with('/') {
                path.to_string()
            } else {
                format!("{path}/")
            }
        ),
    ];
    for c in &candidates {
        if let Some(r) = file(c) {
            return r;
        }
    }
    if !available() {
        return (StatusCode::NOT_FOUND, "Adrenaline API is running; the dashboard was not built into this binary (cd web && npm ci && npm run build, then rebuild).").into_response();
    }
    let mut r = file("404.html").unwrap_or_else(|| StatusCode::NOT_FOUND.into_response());
    *r.status_mut() = StatusCode::NOT_FOUND;
    r
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn api_paths_never_fall_through_to_the_ui() {
        let r = super::serve("/api/nope".parse().unwrap()).await;
        assert_eq!(r.status(), axum::http::StatusCode::NOT_FOUND);
    }
}
