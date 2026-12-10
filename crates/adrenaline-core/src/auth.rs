//! Request headers that let a scan see what a signed-in client sees.
//!
//! Credentials are bound to the origin of the scan's explicit URL target. Only the root probe and
//! the route crawl of that origin send them; every other module, host and origin stays anonymous,
//! so a cookie or bearer token never travels to a subdomain, a redirect target or a third-party
//! source. Values live in memory for the duration of the scan: this type has no `Serialize`, its
//! `Debug` output lists header names only, and snapshots, events and reports record only the names.

use std::fmt;
use thiserror::Error;

/// Most headers one scan may carry.
pub const MAX_HEADERS: usize = 16;
/// Longest header value, in bytes.
pub const MAX_VALUE: usize = 8 * 1024;

/// Headers Adrenaline sets itself or that would change how the request is framed or routed.
const RESERVED: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "te",
    "trailer",
    "upgrade",
    "proxy-authorization",
    "proxy-connection",
    "user-agent",
    "origin",
    "accept-encoding",
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuthError {
    #[error("header {0} is not in the form `Name: value`")]
    Syntax(usize),
    #[error("header {0} has an invalid name")]
    Name(usize),
    #[error(
        "header {0} has an invalid value (visible ASCII without line breaks, at most {MAX_VALUE} bytes)"
    )]
    Value(usize),
    #[error("header {0} is reserved and cannot be set")]
    Reserved(String),
    #[error("header {0} is given more than once")]
    Duplicate(String),
    #[error("at most {MAX_HEADERS} authentication headers are allowed")]
    TooMany,
}

/// Request headers for the authenticated origin. Names are lower-case and unique.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Credentials {
    headers: Vec<(String, String)>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("headers", &self.names())
            .finish()
    }
}

impl Credentials {
    /// Parse `Name: value` lines. Blank lines and lines starting with `#` are ignored. Returns
    /// `Ok(None)` when nothing is left.
    pub fn parse<'a>(lines: impl IntoIterator<Item = &'a str>) -> Result<Option<Self>, AuthError> {
        let mut headers: Vec<(String, String)> = Vec::new();
        for (i, line) in lines.into_iter().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let n = i + 1;
            let (name, value) = line.split_once(':').ok_or(AuthError::Syntax(n))?;
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim();
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            {
                return Err(AuthError::Name(n));
            }
            if value.is_empty()
                || value.len() > MAX_VALUE
                || !value
                    .bytes()
                    .all(|b| (0x20..0x7f).contains(&b) || b == b'\t')
            {
                return Err(AuthError::Value(n));
            }
            if RESERVED.contains(&name.as_str()) {
                return Err(AuthError::Reserved(name));
            }
            if headers.iter().any(|(existing, _)| *existing == name) {
                return Err(AuthError::Duplicate(name));
            }
            if headers.len() == MAX_HEADERS {
                return Err(AuthError::TooMany);
            }
            headers.push((name, value.to_string()));
        }
        Ok((!headers.is_empty()).then_some(Self { headers }))
    }

    /// Header names, in the order given. Safe to store and display.
    pub fn names(&self) -> Vec<String> {
        self.headers.iter().map(|(name, _)| name.clone()).collect()
    }

    pub fn len(&self) -> usize {
        self.headers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.headers.is_empty()
    }

    /// Add the headers to one request.
    pub fn apply(&self, mut request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        for (name, value) in &self.headers {
            request = request.header(name.as_str(), value.as_str());
        }
        request
    }
}

/// How a scan authenticated, as recorded in a snapshot: the origin and the header names only.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Authentication {
    /// Origin the credentials were sent to, e.g. `https://app.example.com`.
    pub origin: String,
    /// Lower-case header names, never their values.
    pub headers: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_names_values_and_comments() {
        let c = Credentials::parse([
            "# session for the lab",
            "Authorization: Bearer abc.def",
            "",
            "Cookie: sid=1; theme=dark",
        ])
        .unwrap()
        .unwrap();
        assert_eq!(c.names(), ["authorization", "cookie"]);
        assert_eq!(c.len(), 2);
        assert_eq!(
            format!("{c:?}"),
            r#"Credentials { headers: ["authorization", "cookie"] }"#
        );
        assert_eq!(Credentials::parse(["", "# only a comment"]).unwrap(), None);
    }

    #[test]
    fn rejects_malformed_reserved_and_duplicate_headers() {
        let err = |lines: &[&str]| Credentials::parse(lines.iter().copied()).unwrap_err();
        assert_eq!(err(&["Authorization Bearer x"]), AuthError::Syntax(1));
        assert_eq!(err(&["Auth orization: x"]), AuthError::Name(1));
        assert_eq!(err(&["Authorization:"]), AuthError::Value(1));
        assert_eq!(err(&["X-A: ok", "X-B: bad\u{7f}"]), AuthError::Value(2));
        assert_eq!(
            err(&["Host: evil.test"]),
            AuthError::Reserved("host".into())
        );
        assert_eq!(
            err(&["User-Agent: other"]),
            AuthError::Reserved("user-agent".into())
        );
        assert_eq!(
            err(&["Cookie: a=1", "cookie: b=2"]),
            AuthError::Duplicate("cookie".into())
        );
        let many: Vec<String> = (0..=MAX_HEADERS).map(|i| format!("X-{i}: v")).collect();
        assert_eq!(
            err(&many.iter().map(String::as_str).collect::<Vec<_>>()),
            AuthError::TooMany
        );
        let long = format!("X-Long: {}", "a".repeat(MAX_VALUE + 1));
        assert_eq!(err(&[&long]), AuthError::Value(1));
    }
}
