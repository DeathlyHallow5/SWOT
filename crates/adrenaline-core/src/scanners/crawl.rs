//! Bounded, read-only navigation of an explicitly selected HTTP origin.

use super::http::{self, Probe};
use crate::auth::Credentials;
use crate::model::{Asset, AssetKind, Finding, Observation, Severity, asset_id};
use crate::module::Ctx;
use scraper::{Html, Selector};
use std::collections::{BTreeSet, VecDeque};
use std::net::IpAddr;
use std::sync::LazyLock;
use std::time::Duration;
use tokio::time::{Instant, timeout_at};
use url::Url;

const MAX_REQUESTS: usize = 32;
const MAX_ROUTES: usize = 64;
const MAX_DEPTH: usize = 2;
const TIME_BUDGET: Duration = Duration::from_secs(20);
static LINKS: LazyLock<Selector> =
    LazyLock::new(|| Selector::parse("a[href], area[href]").unwrap());
static BASE: LazyLock<Selector> = LazyLock::new(|| Selector::parse("base[href]").unwrap());

fn link(base: &Url, origin: &Url, href: &str) -> Option<Url> {
    let mut url = base.join(href).ok()?;
    if url.origin() != origin.origin()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.path().len() > 512
    {
        return None;
    }
    url.set_fragment(None);
    Some(url)
}

fn links(url: &Url, body: &str) -> Vec<Url> {
    let document = Html::parse_document(body);
    let base = document
        .select(&BASE)
        .next()
        .and_then(|element| element.attr("href"))
        .and_then(|href| url.join(href).ok());
    let base = base.as_ref().unwrap_or(url);
    document
        .select(&LINKS)
        .filter_map(|element| link(base, url, element.attr("href")?))
        .collect()
}

fn sitemap_links(origin: &Url, body: &str) -> Vec<Url> {
    let Ok(document) = roxmltree::Document::parse(body) else {
        return Vec::new();
    };
    let root = document.root_element();
    if root.tag_name().name() != "urlset" {
        return Vec::new();
    }
    root.children()
        .filter(|node| node.has_tag_name("url"))
        .filter_map(|node| {
            node.children()
                .find(|child| child.has_tag_name("loc"))?
                .text()
        })
        .filter_map(|location| link(origin, origin, location.trim()))
        .take(MAX_ROUTES)
        .collect()
}

/// Where recorded routes belong: the web app asset and whether requests carried credentials.
struct Routes<'a> {
    ctx: &'a Ctx,
    app: &'a str,
    authenticated: bool,
}

fn record(
    routes: &Routes<'_>,
    url: &Url,
    source: &str,
    state: &str,
    reason: &str,
    response: Option<&Probe>,
) {
    let Routes {
        ctx,
        app,
        authenticated,
    } = *routes;
    let mut asset = Asset::new(AssetKind::Url, url.as_str(), "http")
        .attr("method", "GET")
        .attr("route", url.path())
        .attr("route_source", source)
        .attr("coverage", state)
        .attr("coverage_reason", reason);
    if authenticated && response.is_some() {
        asset = asset.attr("authenticated", true);
    }
    if let Some(response) = response {
        asset = asset.attr("status", response.status);
        if state == "observed" {
            let headers = super::headers::route_headers(&response.headers);
            asset = asset.attr("headers", serde_json::to_value(headers).unwrap_or_default());
        }
    }
    if let Some(id) = ctx.asset(asset) {
        ctx.edge(app, &id, "contains_route");
    }
}

fn diagnostic(ctx: &Ctx, url: &Url, response: &Probe) {
    if !(500..600).contains(&response.status)
        || !response.headers.get("content-type").is_some_and(|kind| {
            kind.split(';')
                .next()
                .is_some_and(|value| value.trim().eq_ignore_ascii_case("text/plain"))
        })
    {
        return;
    }
    let mut lines = response.body.lines();
    if lines.next() != Some("Traceback (most recent call last):")
        || !lines.any(|line| line.starts_with("  File "))
    {
        return;
    }
    let mut finding = Finding::new(
        "http",
        Severity::Low,
        "Diagnostic traceback in an HTTP error response",
    )
    .on(asset_id(AssetKind::Url, url.as_str()))
    .evidence("A server error returned a plain-text Python traceback and stack frame.")
    .fix("Return a generic error to callers and keep stack frames in private server logs.");
    finding.observation = Some(Box::new(Observation {
        rule: "http.error.python-traceback".into(),
        method: "GET".into(),
        route: url.path().into(),
        status: response.status,
    }));
    ctx.finding(finding);
}

pub(super) async fn run(
    ctx: &Ctx,
    client: &reqwest::Client,
    app: &str,
    ip: IpAddr,
    start: Url,
    root: &Probe,
    auth: Option<&Credentials>,
) {
    let routes = Routes {
        ctx,
        app,
        authenticated: auth.is_some(),
    };
    let deadline = Instant::now() + TIME_BUDGET;
    let mut queue = VecDeque::from([(start.clone(), 0, "start")]);
    let mut discovered = BTreeSet::from([start.clone()]);
    let mut requests = 0;
    let mut overflow = false;
    let mut sitemap = Vec::new();
    if ctx.scope.ip_in_scope(ip)
        && let Ok(url) = start.join("/sitemap.xml")
        && let Ok(Some(response)) = timeout_at(deadline, async {
            ctx.throttle().await.ok()?;
            requests += 1;
            http::get(client, url.as_str(), None, auth).await
        })
        .await
        && response.status == 200
    {
        sitemap = sitemap_links(&start, &response.body);
    }
    while let Some((url, depth, source)) = queue.pop_front() {
        let response;
        let observed = if url.path() == "/" {
            root
        } else {
            if ctx.is_cancelled() {
                break;
            }
            if depth > MAX_DEPTH {
                record(&routes, &url, source, "skipped", "depth_limit", None);
                continue;
            }
            if requests >= MAX_REQUESTS {
                record(&routes, &url, source, "skipped", "request_limit", None);
                continue;
            }
            if !ctx.scope.ip_in_scope(ip) {
                record(&routes, &url, source, "skipped", "outside_scope", None);
                continue;
            }
            let attempt = timeout_at(deadline, async {
                ctx.throttle().await.ok()?;
                requests += 1;
                http::get(client, url.as_str(), None, auth).await
            })
            .await;
            response = match attempt {
                Ok(Some(response)) => response,
                Ok(None) if ctx.is_cancelled() => break,
                Ok(None) => {
                    record(&routes, &url, source, "unavailable", "request_failed", None);
                    continue;
                }
                Err(_) => {
                    record(&routes, &url, source, "skipped", "time_limit", None);
                    continue;
                }
            };
            &response
        };
        let next = match observed.status {
            200..=299 => {
                record(
                    &routes,
                    &url,
                    source,
                    "observed",
                    "response_received",
                    Some(observed),
                );
                if observed
                    .headers
                    .get("content-type")
                    .is_some_and(|v| v.to_ascii_lowercase().starts_with("text/html"))
                {
                    links(&url, &observed.body)
                } else {
                    Vec::new()
                }
            }
            300..=399 => {
                let redirect = observed
                    .headers
                    .get("location")
                    .and_then(|href| link(&url, &start, href));
                let reason = if redirect.is_some() {
                    "redirect"
                } else {
                    "redirect_not_followed"
                };
                record(&routes, &url, source, "unavailable", reason, Some(observed));
                redirect.into_iter().collect()
            }
            _ => {
                record(
                    &routes,
                    &url,
                    source,
                    "unavailable",
                    "http_status",
                    Some(observed),
                );
                diagnostic(ctx, &url, observed);
                Vec::new()
            }
        };
        let next_source = if (300..400).contains(&observed.status) {
            "redirect"
        } else {
            "html"
        };
        let discovered_links = next
            .into_iter()
            .map(|candidate| (candidate, depth + 1, next_source));
        let discovered_sitemap = std::mem::take(&mut sitemap)
            .into_iter()
            .map(|candidate| (candidate, 1, "sitemap"));
        for (candidate, depth, source) in discovered_links.chain(discovered_sitemap) {
            if discovered.contains(&candidate) {
                continue;
            }
            if discovered.len() == MAX_ROUTES {
                overflow = true;
                break;
            }
            discovered.insert(candidate.clone());
            queue.push_back((candidate, depth, source));
        }
    }
    if overflow {
        ctx.log(
            "warn",
            format!("Route inventory reached its {MAX_ROUTES}-route limit"),
        );
    }
    if ctx.is_cancelled() {
        for (url, _, source) in queue {
            record(&routes, &url, source, "skipped", "cancelled", None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_navigable_same_origin_links_are_collected() {
        let url = Url::parse("https://example.test/entry").unwrap();
        let body = r#"
          <a href="/page#section">ok</a>
          <a href="http://example.test/page">other scheme</a>
          <a href="//example.test:444/page">other port</a>
          <a href="//api.example.test/page">other host</a>
          <a href="/search?q=example">query</a>
          <script>const text = '<a href="/ignored">ignored</a>';</script>
          <!-- <a href="/ignored">ignored</a> -->
        "#;
        let urls = links(&url, body);
        assert_eq!(urls, [url.join("/page").unwrap()]);
    }
}
