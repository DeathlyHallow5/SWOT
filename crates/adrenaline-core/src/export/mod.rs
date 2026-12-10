//! Interchange formats for findings and inventory.
//!
//! [`sarif`] turns a snapshot, optionally compared with a baseline, into SARIF 2.1.0 for code
//! scanning on GitHub and in IDEs. [`cyclonedx`] turns the inventory into a CycloneDX 1.6 SBOM
//! whose technologies are components with package URLs, whose web apps are services and whose
//! findings are vulnerabilities with a VEX analysis taken from manual review. Both read the
//! snapshot only: no network, no evidence beyond what the snapshot already holds.

pub mod cyclonedx;
pub mod sarif;

use crate::model::AssetKind;
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};

pub use cyclonedx::cyclonedx;
pub use sarif::sarif;

/// A manual review of one finding, keyed by its stable id (see [`crate::history::finding_id`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Review {
    /// `open`, `reviewed`, `accepted_risk` or `false_positive`.
    pub status: String,
    pub note: String,
}

const URN_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'<')
    .add(b'>')
    .add(b'\\')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}')
    .add(b'%')
    .add(b'#')
    .add(b'?');

/// Split `kind:key` into the asset kind and key.
pub(crate) fn split_id(asset_id: &str) -> Option<(AssetKind, &str)> {
    let (kind, key) = asset_id.split_once(':')?;
    let kind = serde_json::from_value(serde_json::Value::String(kind.to_owned())).ok()?;
    Some((kind, key))
}

/// A URI that names an asset: the URL of a web app or route, `dns:` for a host name, and a URN
/// in the tool's namespace for everything else.
pub fn location_uri(asset_id: &str) -> String {
    match split_id(asset_id) {
        Some((AssetKind::WebApp, origin)) => format!("{origin}/"),
        Some((AssetKind::Url, url)) => url.to_owned(),
        Some((AssetKind::Domain | AssetKind::Subdomain, host)) => format!("dns:{host}"),
        Some((kind, key)) => {
            let kind = serde_json::to_value(kind)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default();
            format!(
                "urn:{}:{kind}:{}",
                crate::PRODUCT.to_ascii_lowercase(),
                utf8_percent_encode(key, URN_SET)
            )
        }
        None => format!(
            "urn:{}:{}",
            crate::PRODUCT.to_ascii_lowercase(),
            utf8_percent_encode(asset_id, URN_SET)
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn location_uris_name_assets() {
        assert_eq!(
            location_uri("web_app:https://app.example.test"),
            "https://app.example.test/"
        );
        assert_eq!(
            location_uri("url:https://app.example.test/login"),
            "https://app.example.test/login"
        );
        assert_eq!(
            location_uri("subdomain:api.example.test"),
            "dns:api.example.test"
        );
        let urn = location_uri("technology:Apache Tomcat@9.0.1");
        assert!(urn.starts_with("urn:"), "{urn}");
        assert!(urn.ends_with(":technology:Apache%20Tomcat@9.0.1"), "{urn}");
        assert!(location_uri("GET /path").starts_with("urn:"));
    }
}
