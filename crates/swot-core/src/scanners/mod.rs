//! Native scanners. No external binaries: every request is made here, through the scan's rate
//! limiter and scope guard.

use crate::model::{Asset, AssetKind, asset_id};
use crate::module::{Ctx, Module};
use crate::scope::TargetKind;
use futures::StreamExt;
use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;

pub mod advisories;
mod crawl;
pub mod crtsh;
pub mod dns;
pub mod exposures;
pub mod fingerprint;
pub mod headers;
pub mod http;
pub mod net;
pub mod ports;
pub mod seed;
pub mod signatures;
pub mod sources;
pub mod tls;
pub mod wellknown;

/// All built-in modules, in no particular order (the engine sorts them by phase).
pub fn all() -> Vec<Arc<dyn Module>> {
    let mut v: Vec<Arc<dyn Module>> = vec![
        Arc::new(seed::Seed),
        Arc::new(crtsh::CrtSh),
        Arc::new(dns::Brute),
        Arc::new(dns::Dns),
        Arc::new(ports::Ports),
        Arc::new(http::Http),
        Arc::new(headers::Headers),
        Arc::new(tls::Tls),
        Arc::new(wellknown::WellKnown),
        Arc::new(exposures::Exposures),
        Arc::new(signatures::Signatures::default()),
        Arc::new(advisories::Advisories::default()),
    ];
    v.extend(sources::ALL.map(|s| Arc::new(sources::KeySource(s)) as Arc<dyn Module>));
    v
}

/// Add a host name found by a module: the target itself is a domain, anything below it a
/// subdomain linked to the target. Returns the asset id if the host is in scope.
pub fn add_host(ctx: &Ctx, host: &str) -> Option<String> {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let target = ctx.scope.target();
    if target.kind != TargetKind::Domain || !crate::scope::is_hostname(&host) {
        return None;
    }
    if host == target.host {
        return ctx.asset(Asset::new(AssetKind::Domain, host, ctx.module()));
    }
    let id = ctx.asset(Asset::new(AssetKind::Subdomain, host, ctx.module()))?;
    ctx.edge(
        &asset_id(AssetKind::Domain, &target.host),
        &id,
        "has_subdomain",
    );
    Some(id)
}

/// Host names in the graph with the in-scope IPs they resolve to. For an IP target, the IP itself.
pub fn hosts_with_ips(ctx: &Ctx) -> Vec<(String, Vec<IpAddr>)> {
    let target = ctx.scope.target();
    if target.kind == TargetKind::Ip {
        return target
            .host
            .parse()
            .map(|ip| vec![(target.host.clone(), vec![ip])])
            .unwrap_or_default();
    }
    ctx.with_graph(|g| {
        g.assets
            .values()
            .filter(|a| matches!(a.kind, AssetKind::Domain | AssetKind::Subdomain))
            .filter_map(|a| {
                let id = a.id();
                let ips: Vec<IpAddr> = g
                    .edges
                    .iter()
                    .filter(|e| e.from == id && e.rel == "resolves_to")
                    .filter_map(|e| e.to.strip_prefix("ip:")?.parse().ok())
                    .filter(|ip| ctx.scope.ip_in_scope(*ip))
                    .collect();
                (!ips.is_empty()).then(|| (a.key.clone(), ips))
            })
            .collect()
    })
}

/// Run `f` over `items` with at most `limit` in flight, stopping early when the scan is cancelled.
pub async fn each<T, F, Fut>(ctx: &Ctx, items: Vec<T>, limit: usize, f: F)
where
    F: Fn(T) -> Fut,
    Fut: Future<Output = ()>,
{
    let cancel = ctx.cancel().clone();
    futures::stream::iter(items)
        .take_while(|_| std::future::ready(!cancel.is_cancelled()))
        .for_each_concurrent(limit, f)
        .await;
}
