//! What a scan is allowed to touch.
//!
//! A scan starts from one target. Host names are in scope when they are the target or below it;
//! IP addresses are in scope when they are the target or were resolved from an in-scope host.
//! Private, loopback, link-local and other non-public addresses are refused unless the scan was
//! started with `allow_private` (for a local lab), which also closes the usual SSRF holes.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::RwLock;
use thiserror::Error;
use url::Url;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ScopeError {
    #[error("target is empty")]
    Empty,
    #[error("target is not a valid host name, IP address or http(s) URL")]
    Invalid,
    #[error("only http and https URLs are allowed")]
    Scheme,
    #[error("URLs containing credentials are not allowed")]
    Credentials,
    #[error(
        "private or reserved IP addresses are not allowed (start the scan with --allow-private for a lab)"
    )]
    Private,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetKind {
    Domain,
    Ip,
}

/// A validated scan target with an optional HTTP starting page.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Target {
    pub kind: TargetKind,
    /// Lower-case host name without a trailing dot, or the canonical IP text.
    pub host: String,
    /// Explicit port from a URL target, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_start: Option<String>,
}

impl Target {
    pub fn parse(raw: &str, allow_private: bool) -> Result<Self, ScopeError> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err(ScopeError::Empty);
        }
        if raw.contains("://") {
            let mut url = Url::parse(raw).map_err(|_| ScopeError::Invalid)?;
            if !matches!(url.scheme(), "http" | "https") {
                return Err(ScopeError::Scheme);
            }
            if !url.username().is_empty() || url.password().is_some() {
                return Err(ScopeError::Credentials);
            }
            let host = url
                .host_str()
                .ok_or(ScopeError::Invalid)?
                .trim_matches(['[', ']']);
            let mut t = Self::parse(host, allow_private)?;
            t.port = url.port();
            if url.query().is_none() {
                url.set_fragment(None);
                t.web_start = Some(url.into());
            }
            return Ok(t);
        }
        if let Ok(ip) = raw.trim_matches(['[', ']']).parse::<IpAddr>() {
            if !allow_private && !is_public(ip) {
                return Err(ScopeError::Private);
            }
            return Ok(Self {
                kind: TargetKind::Ip,
                host: ip.to_string(),
                port: None,
                web_start: None,
            });
        }
        let host = raw.to_ascii_lowercase();
        let host = host.strip_suffix('.').unwrap_or(&host);
        if is_hostname(host) && host.contains('.') {
            return Ok(Self {
                kind: TargetKind::Domain,
                host: host.to_string(),
                port: None,
                web_start: None,
            });
        }
        Err(ScopeError::Invalid)
    }
}

/// RFC 1123 host name: dot-separated labels of letters, digits and inner hyphens.
pub fn is_hostname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Routable on the public internet.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (64..128).contains(&o[1])) // carrier-grade NAT
                || (o[0] == 198 && (18..20).contains(&o[1])) // benchmarking
                || o[0] >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // unique local
                || (s[0] & 0xffc0) == 0xfe80 // link local
                || s[0] == 0x2001 && s[1] == 0x0db8) // documentation
        }
    }
}

/// The live boundary of one scan.
#[derive(Debug)]
pub struct Scope {
    target: Target,
    allow_private: bool,
    /// IPs learned from in-scope host names during the scan.
    resolved: RwLock<HashSet<IpAddr>>,
}

impl Scope {
    pub fn new(target: Target, allow_private: bool) -> Self {
        Self {
            target,
            allow_private,
            resolved: RwLock::new(HashSet::new()),
        }
    }

    pub fn target(&self) -> &Target {
        &self.target
    }

    pub fn allow_private(&self) -> bool {
        self.allow_private
    }

    /// The target itself or any name below it (`a.b.example.com` for `example.com`).
    pub fn host_in_scope(&self, host: &str) -> bool {
        if self.target.kind != TargetKind::Domain {
            return host == self.target.host;
        }
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        host == self.target.host || host.ends_with(&format!(".{}", self.target.host))
    }

    /// Remember that an in-scope host resolves to `ip`. Returns false if the IP is refused.
    pub fn admit_ip(&self, from_host: &str, ip: IpAddr) -> bool {
        if !self.host_in_scope(from_host) || (!self.allow_private && !is_public(ip)) {
            return false;
        }
        self.resolved.write().expect("scope lock").insert(ip);
        true
    }

    pub fn ip_in_scope(&self, ip: IpAddr) -> bool {
        if !self.allow_private && !is_public(ip) {
            return false;
        }
        if self.target.kind == TargetKind::Ip && self.target.host.parse::<IpAddr>().ok() == Some(ip)
        {
            return true;
        }
        self.resolved.read().expect("scope lock").contains(&ip)
    }

    /// Host name or IP literal, as found in a URL.
    pub fn in_scope(&self, host: &str) -> bool {
        match host.trim_matches(['[', ']']).parse::<IpAddr>() {
            Ok(ip) => self.ip_in_scope(ip),
            Err(_) => self.host_in_scope(host),
        }
    }

    /// All IPs admitted so far.
    pub fn ips(&self) -> Vec<IpAddr> {
        let mut v: Vec<IpAddr> = self
            .resolved
            .read()
            .expect("scope lock")
            .iter()
            .copied()
            .collect();
        if let Ok(ip) = self.target.host.parse() {
            if !v.contains(&ip) {
                v.push(ip);
            }
        }
        v.sort();
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(s: &str) -> Result<Target, ScopeError> {
        Target::parse(s, false)
    }

    #[test]
    fn parses_hosts_ips_and_urls() {
        assert_eq!(t("Example.COM.").unwrap().host, "example.com");
        let u = t("https://app.example.com:8443/login?x=1").unwrap();
        assert_eq!(
            (u.kind, u.host.as_str(), u.port),
            (TargetKind::Domain, "app.example.com", Some(8443))
        );
        assert_eq!(t("8.8.8.8").unwrap().kind, TargetKind::Ip);
        assert_eq!(t("[2606:4700::1111]").unwrap().host, "2606:4700::1111");
    }

    #[test]
    fn rejects_unsafe_targets() {
        assert_eq!(t(""), Err(ScopeError::Empty));
        assert_eq!(t("localhost"), Err(ScopeError::Invalid));
        assert_eq!(t("exa mple.com"), Err(ScopeError::Invalid));
        assert_eq!(t("-bad.com"), Err(ScopeError::Invalid));
        assert_eq!(t("ftp://example.com"), Err(ScopeError::Scheme));
        assert_eq!(
            t("https://user:pw@example.com"),
            Err(ScopeError::Credentials)
        );
        for ip in [
            "127.0.0.1",
            "10.0.0.5",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "::1",
            "fd00::1",
            "::ffff:10.0.0.1",
        ] {
            assert_eq!(t(ip), Err(ScopeError::Private), "{ip}");
        }
        assert!(Target::parse("10.0.0.5", true).is_ok());
    }

    #[test]
    fn scope_follows_subdomains_and_resolved_ips() {
        let s = Scope::new(t("example.com").unwrap(), false);
        assert!(s.host_in_scope("example.com") && s.host_in_scope("a.B.example.com."));
        assert!(!s.host_in_scope("notexample.com") && !s.host_in_scope("example.com.evil.net"));
        let ip: IpAddr = "93.184.216.34".parse().unwrap();
        assert!(!s.ip_in_scope(ip));
        assert!(!s.admit_ip("evil.net", ip));
        assert!(
            s.admit_ip("www.example.com", ip) && s.ip_in_scope(ip) && s.in_scope("93.184.216.34")
        );
        assert!(!s.admit_ip("www.example.com", "10.1.1.1".parse().unwrap()));
    }

    #[test]
    fn ip_target_scope_is_that_ip() {
        let s = Scope::new(t("1.1.1.1").unwrap(), false);
        assert!(s.in_scope("1.1.1.1") && !s.in_scope("1.0.0.1") && !s.in_scope("one.one.one.one"));
        assert_eq!(s.ips(), vec!["1.1.1.1".parse::<IpAddr>().unwrap()]);
    }
}
