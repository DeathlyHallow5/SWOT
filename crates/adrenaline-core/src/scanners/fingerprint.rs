//! Technology fingerprints from response headers and the page body.

use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Tech {
    pub name: String,
    pub version: Option<String>,
    pub category: &'static str,
}

impl Tech {
    /// Asset key: `name` or `name@version`.
    pub fn key(&self) -> String {
        match &self.version {
            Some(v) => format!("{}@{v}", self.name),
            None => self.name.clone(),
        }
    }
}

enum Src {
    /// Header name; the first capture group, if any, is the version.
    Header(&'static str),
    /// Any `Set-Cookie` with this name prefix.
    Cookie(&'static str),
    Body,
}

struct Rule {
    name: &'static str,
    category: &'static str,
    src: Src,
    re: &'static str,
}

const fn r(name: &'static str, category: &'static str, src: Src, re: &'static str) -> Rule {
    Rule {
        name,
        category,
        src,
        re,
    }
}

const RULES: &[Rule] = &[
    r(
        "nginx",
        "web server",
        Src::Header("server"),
        r"(?i)\bnginx(?:/([\d.]+))?",
    ),
    r(
        "OpenResty",
        "web server",
        Src::Header("server"),
        r"(?i)openresty(?:/([\d.]+))?",
    ),
    r(
        "Apache HTTP Server",
        "web server",
        Src::Header("server"),
        r"(?i)\bapache(?:/([\d.]+))?",
    ),
    r(
        "Microsoft IIS",
        "web server",
        Src::Header("server"),
        r"(?i)microsoft-iis(?:/([\d.]+))?",
    ),
    r(
        "LiteSpeed",
        "web server",
        Src::Header("server"),
        r"(?i)litespeed",
    ),
    r("Caddy", "web server", Src::Header("server"), r"(?i)\bcaddy"),
    r(
        "gunicorn",
        "web server",
        Src::Header("server"),
        r"(?i)gunicorn(?:/([\d.]+))?",
    ),
    r(
        "Kestrel",
        "web server",
        Src::Header("server"),
        r"(?i)kestrel",
    ),
    r("Cloudflare", "cdn", Src::Header("cf-ray"), r"."),
    r("Amazon CloudFront", "cdn", Src::Header("x-amz-cf-id"), r"."),
    r("Fastly", "cdn", Src::Header("x-served-by"), r"(?i)cache-"),
    r("Akamai", "cdn", Src::Header("x-akamai-transformed"), r"."),
    r("Vercel", "hosting", Src::Header("x-vercel-id"), r"."),
    r("Netlify", "hosting", Src::Header("x-nf-request-id"), r"."),
    r(
        "GitHub Pages",
        "hosting",
        Src::Header("x-github-request-id"),
        r".",
    ),
    r("Varnish", "cache", Src::Header("via"), r"(?i)varnish"),
    r(
        "PHP",
        "language",
        Src::Header("x-powered-by"),
        r"(?i)php(?:/([\d.]+))?",
    ),
    r(
        "Express",
        "framework",
        Src::Header("x-powered-by"),
        r"(?i)express",
    ),
    r(
        "ASP.NET",
        "framework",
        Src::Header("x-powered-by"),
        r"(?i)asp\.net",
    ),
    r(
        "ASP.NET",
        "framework",
        Src::Header("x-aspnet-version"),
        r"([\d.]+)",
    ),
    r(
        "Next.js",
        "framework",
        Src::Header("x-powered-by"),
        r"(?i)next\.js(?:\s*([\d.]+))?",
    ),
    r("Drupal", "cms", Src::Header("x-drupal-cache"), r"."),
    r(
        "Drupal",
        "cms",
        Src::Header("x-generator"),
        r"(?i)drupal(?:\s+(\d+))?",
    ),
    r("PHP", "language", Src::Cookie("PHPSESSID"), r""),
    r("Java", "language", Src::Cookie("JSESSIONID"), r""),
    r(
        "ASP.NET",
        "framework",
        Src::Cookie("ASP.NET_SessionId"),
        r"",
    ),
    r("Laravel", "framework", Src::Cookie("laravel_session"), r""),
    r("Django", "framework", Src::Cookie("csrftoken"), r""),
    r("WordPress", "cms", Src::Cookie("wordpress_"), r""),
    r(
        "WordPress",
        "cms",
        Src::Body,
        r#"(?i)<meta[^>]+generator[^>]+WordPress\s*([\d.]+)?"#,
    ),
    r("WordPress", "cms", Src::Body, r"/wp-(?:content|includes)/"),
    r(
        "Joomla",
        "cms",
        Src::Body,
        r#"(?i)<meta[^>]+generator[^>]+Joomla!?\s*([\d.]+)?"#,
    ),
    r(
        "Drupal",
        "cms",
        Src::Body,
        r#"(?i)<meta[^>]+generator[^>]+Drupal\s*(\d+)?"#,
    ),
    r(
        "Next.js",
        "framework",
        Src::Body,
        r"/_next/static/|__NEXT_DATA__",
    ),
    r("Nuxt", "framework", Src::Body, r"__NUXT__|/_nuxt/"),
    r(
        "Angular",
        "framework",
        Src::Body,
        r#"ng-version="([\d.]+)""#,
    ),
    r(
        "React",
        "library",
        Src::Body,
        r"data-reactroot|react-dom(?:\.production)?\.min\.js",
    ),
    r(
        "Vue.js",
        "library",
        Src::Body,
        r"data-v-[0-9a-f]{8}|vue(?:\.runtime)?(?:\.global)?(?:\.prod)?\.js",
    ),
    r(
        "jQuery",
        "library",
        Src::Body,
        r"jquery[.-]?(\d+\.\d+(?:\.\d+)?)?(?:\.min)?\.js",
    ),
    r(
        "Bootstrap",
        "library",
        Src::Body,
        r"bootstrap[.-]?(\d+\.\d+(?:\.\d+)?)?(?:\.min)?\.(?:js|css)",
    ),
    r(
        "Google Analytics",
        "analytics",
        Src::Body,
        r"googletagmanager\.com/gtag|google-analytics\.com/analytics\.js",
    ),
    // Versioned CDN paths: /<package>@<version>/ (jsDelivr, unpkg) or /<package>/<version>/ (cdnjs).
    r(
        "jQuery",
        "library",
        Src::Body,
        r"(?i)/jquery[@/](\d+\.\d+\.\d+)/",
    ),
    r(
        "Bootstrap",
        "library",
        Src::Body,
        r"(?i)/bootstrap[@/](\d+\.\d+\.\d+)/",
    ),
    r(
        "Vue.js",
        "library",
        Src::Body,
        r"(?i)/vue[@/](\d+\.\d+\.\d+)/",
    ),
    r(
        "React",
        "library",
        Src::Body,
        r"(?i)/react(?:-dom)?[@/](\d+\.\d+\.\d+)/",
    ),
    r(
        "lodash",
        "library",
        Src::Body,
        r"(?i)/lodash(?:\.js)?[@/](\d+\.\d+\.\d+)/",
    ),
    r(
        "lodash",
        "library",
        Src::Body,
        r"(?i)\blodash(?:\.min)?\.js",
    ),
    r(
        "moment",
        "library",
        Src::Body,
        r"(?i)/moment(?:\.js)?[@/](\d+\.\d+\.\d+)/",
    ),
    r(
        "moment",
        "library",
        Src::Body,
        r"(?i)\bmoment(?:\.min)?\.js",
    ),
    r(
        "axios",
        "library",
        Src::Body,
        r"(?i)/axios[@/](\d+\.\d+\.\d+)/",
    ),
    r("axios", "library", Src::Body, r"(?i)\baxios(?:\.min)?\.js"),
    r(
        "Handlebars",
        "library",
        Src::Body,
        r"(?i)/handlebars(?:\.js)?[@/](\d+\.\d+\.\d+)/",
    ),
    r(
        "Handlebars",
        "library",
        Src::Body,
        r"(?i)\bhandlebars(?:\.min)?\.js",
    ),
    r(
        "Underscore",
        "library",
        Src::Body,
        r"(?i)/underscore(?:\.js)?[@/](\d+\.\d+\.\d+)/",
    ),
    r(
        "Underscore",
        "library",
        Src::Body,
        r"(?i)\bunderscore(?:-min|\.min)?\.js",
    ),
    r(
        "DOMPurify",
        "library",
        Src::Body,
        r"(?i)/dompurify[@/](\d+\.\d+\.\d+)/",
    ),
    r(
        "DOMPurify",
        "library",
        Src::Body,
        r"(?i)\bpurify(?:\.min)?\.js",
    ),
    r(
        "Chart.js",
        "library",
        Src::Body,
        r"(?i)/chart\.js[@/](\d+\.\d+\.\d+)/",
    ),
    r(
        "Swiper",
        "library",
        Src::Body,
        r"(?i)/swiper[@/](\d+\.\d+\.\d+)/",
    ),
    r(
        "AngularJS",
        "library",
        Src::Body,
        r"(?i)/angular(?:\.js|js)?[@/](1\.\d+\.\d+)/",
    ),
];

static COMPILED: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    RULES
        .iter()
        .map(|r| Regex::new(r.re).expect("fingerprint regex"))
        .collect()
});

/// `headers` are lower-case names; repeated headers (e.g. `set-cookie`) are joined by `\n`.
pub fn detect(headers: &BTreeMap<String, String>, body: &str) -> Vec<Tech> {
    let mut found: BTreeMap<&str, Tech> = BTreeMap::new();
    for (rule, re) in RULES.iter().zip(COMPILED.iter()) {
        let hit: Option<Option<String>> = match rule.src {
            Src::Header(h) => headers
                .get(h)
                .and_then(|v| re.captures(v))
                .map(|c| c.get(1).map(|m| m.as_str().to_string())),
            Src::Cookie(prefix) => headers
                .get("set-cookie")
                .filter(|v| v.lines().any(|l| l.trim_start().starts_with(prefix)))
                .map(|_| None),
            Src::Body => re
                .captures(body)
                .map(|c| c.get(1).map(|m| m.as_str().to_string())),
        };
        if let Some(version) = hit {
            let e = found.entry(rule.name).or_insert(Tech {
                name: rule.name.to_string(),
                version: None,
                category: rule.category,
            });
            if e.version.is_none() {
                e.version = version.filter(|v| !v.is_empty());
            }
        }
    }
    found.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_from_headers_cookies_and_body() {
        let h: BTreeMap<String, String> = [
            ("server", "nginx/1.25.3"),
            ("x-powered-by", "PHP/8.1.27"),
            ("set-cookie", "a=1\nwordpress_logged_in=x; path=/"),
            ("cf-ray", "8a-WAW"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        let body = r#"<meta name="generator" content="WordPress 6.4.3"><script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>"#;
        let t: Vec<String> = detect(&h, body).iter().map(Tech::key).collect();
        assert_eq!(
            t,
            [
                "Cloudflare",
                "PHP@8.1.27",
                "WordPress@6.4.3",
                "jQuery",
                "nginx@1.25.3"
            ]
        );
    }

    #[test]
    fn versions_come_from_cdn_paths() {
        let body = r#"<script src="https://cdn.jsdelivr.net/npm/lodash@4.17.21/lodash.min.js"></script>
          <script src="https://cdnjs.cloudflare.com/ajax/libs/moment.js/2.29.4/moment.min.js"></script>
          <script src="https://unpkg.com/vue@3.4.0/dist/vue.global.js"></script>
          <script src="https://cdnjs.cloudflare.com/ajax/libs/angular.js/1.8.3/angular.min.js"></script>
          <script src="/assets/axios.min.js"></script>"#;
        let t: Vec<String> = detect(&BTreeMap::new(), body)
            .iter()
            .map(Tech::key)
            .collect();
        assert_eq!(
            t,
            [
                "AngularJS@1.8.3",
                "Vue.js@3.4.0",
                "axios",
                "lodash@4.17.21",
                "moment@2.29.4"
            ]
        );
    }

    #[test]
    fn nothing_from_nothing() {
        assert!(detect(&BTreeMap::new(), "<html></html>").is_empty());
    }
}
