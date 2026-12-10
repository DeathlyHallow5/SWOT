//! Shared network plumbing.

use hickory_resolver::TokioResolver;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

pub const USER_AGENT: &str = concat!(
    "Adrenaline/",
    env!("CARGO_PKG_VERSION"),
    " (+https://github.com/DeathlyHallow5/adrenaline)"
);

/// Largest response body a scanner reads.
pub const MAX_BODY: usize = 512 * 1024;

pub fn resolver() -> anyhow::Result<TokioResolver> {
    Ok(TokioResolver::builder_tokio()?.build())
}

/// HTTP client for third-party sources (crt.sh and API providers), never for the target.
pub fn source_client() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .timeout(Duration::from_secs(60))
        .build()
}

/// HTTP client for one target host, pinned to an IP the scope guard already admitted, so DNS can't
/// send the request anywhere else. Redirects are recorded, not followed; certificates are not
/// verified (a broken certificate is a finding, not a reason to stop).
pub fn target_client(host: &str, ip: IpAddr) -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .connect_timeout(Duration::from_secs(5))
        .tls_danger_accept_invalid_certs(true)
        .tls_info(true)
        .resolve(host, SocketAddr::new(ip, 0))
        .build()
}

/// Read at most [`MAX_BODY`] bytes of a response.
pub async fn body(mut resp: reqwest::Response) -> Vec<u8> {
    let mut out = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        out.extend_from_slice(&chunk);
        if out.len() >= MAX_BODY {
            out.truncate(MAX_BODY);
            break;
        }
    }
    out
}
