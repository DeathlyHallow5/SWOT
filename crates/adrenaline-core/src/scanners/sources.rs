//! Passive subdomain sources that need an API key. A module without its key is skipped with a log
//! line. Keys are read from the scan context (`ADRENALINE_<NAME>_KEY` in the CLI, settings in the server)
//! and never written into results.

use super::{add_host, net};
use crate::module::{Ctx, Impact, Module, ModuleInfo, Phase};
use crate::scope::TargetKind;
use serde_json::Value;

/// Which source, and how to turn its answer into host names.
#[derive(Clone, Copy)]
pub enum Source {
    Shodan,
    SecurityTrails,
    VirusTotal,
    Censys,
}

pub const ALL: [Source; 4] = [
    Source::Shodan,
    Source::SecurityTrails,
    Source::VirusTotal,
    Source::Censys,
];

impl Source {
    pub fn key_name(self) -> &'static str {
        match self {
            Source::Shodan => "shodan",
            Source::SecurityTrails => "securitytrails",
            Source::VirusTotal => "virustotal",
            Source::Censys => "censys",
        }
    }

    fn description(self) -> &'static str {
        match self {
            Source::Shodan => "Subdomains from Shodan DNS data (API key)",
            Source::SecurityTrails => "Subdomains from SecurityTrails passive DNS (API key)",
            Source::VirusTotal => "Subdomains seen by VirusTotal (API key)",
            Source::Censys => "Names from Censys certificate search (API ID:SECRET)",
        }
    }

    /// Host names in an answer from this source.
    pub fn names(self, domain: &str, v: &Value) -> Vec<String> {
        let strs = |v: Option<&Value>| -> Vec<String> {
            v.and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default()
        };
        match self {
            // Both return labels relative to the domain.
            Source::Shodan => strs(v.get("subdomains"))
                .into_iter()
                .map(|s| format!("{s}.{domain}"))
                .collect(),
            Source::SecurityTrails => strs(v.get("subdomains"))
                .into_iter()
                .map(|s| format!("{s}.{domain}"))
                .collect(),
            Source::VirusTotal => v
                .get("data")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|d| d.get("id")?.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default(),
            Source::Censys => v
                .pointer("/result/hits")
                .and_then(Value::as_array)
                .map(|hits| hits.iter().flat_map(|h| strs(h.get("names"))).collect())
                .unwrap_or_default(),
        }
    }

    async fn fetch(self, key: &str, domain: &str) -> anyhow::Result<Value> {
        let c = net::source_client()?;
        let req = match self {
            Source::Shodan => c
                .get(format!("https://api.shodan.io/dns/domain/{domain}"))
                .query(&[("key", key)]),
            Source::SecurityTrails => c
                .get(format!(
                    "https://api.securitytrails.com/v1/domain/{domain}/subdomains"
                ))
                .header("APIKEY", key),
            Source::VirusTotal => c
                .get(format!(
                    "https://www.virustotal.com/api/v3/domains/{domain}/subdomains?limit=40"
                ))
                .header("x-apikey", key),
            Source::Censys => {
                let (id, secret) = key
                    .split_once(':')
                    .ok_or_else(|| anyhow::anyhow!("censys key must be API_ID:SECRET"))?;
                c.get("https://search.censys.io/api/v2/certificates/search")
                    .basic_auth(id, Some(secret))
                    .query(&[
                        ("q", format!("names: {domain}")),
                        ("per_page", "100".into()),
                    ])
            }
        };
        let resp = req.send().await?;
        let status = resp.status();
        anyhow::ensure!(
            status.is_success(),
            "{} answered HTTP {status}",
            self.key_name()
        );
        Ok(resp.json().await?)
    }
}

pub struct KeySource(pub Source);

#[async_trait::async_trait]
impl Module for KeySource {
    fn info(&self) -> ModuleInfo {
        ModuleInfo {
            name: self.0.key_name(),
            phase: Phase::Discover,
            description: self.0.description(),
            needs_key: Some(self.0.key_name()),
            impact: Impact::Passive,
        }
    }

    async fn run(&self, ctx: &Ctx) -> anyhow::Result<()> {
        let t = ctx.scope.target();
        if t.kind != TargetKind::Domain {
            return Ok(());
        }
        let Some(key) = ctx.keys.get(self.0.key_name()).filter(|k| !k.is_empty()) else {
            ctx.log("info", "no API key, skipped");
            return Ok(());
        };
        let v = self.0.fetch(key, &t.host).await?;
        let names = self.0.names(&t.host, &v);
        let kept = names.iter().filter(|n| add_host(ctx, n).is_some()).count();
        ctx.log("info", format!("{kept} in-scope names of {}", names.len()));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_each_source() {
        let d = "example.com";
        assert_eq!(
            Source::Shodan.names(d, &json!({"subdomains": ["www", "api"]})),
            ["www.example.com", "api.example.com"]
        );
        assert_eq!(
            Source::SecurityTrails.names(d, &json!({"subdomains": ["mail"]})),
            ["mail.example.com"]
        );
        assert_eq!(
            Source::VirusTotal.names(d, &json!({"data": [{"id": "vpn.example.com"}]})),
            ["vpn.example.com"]
        );
        assert_eq!(
            Source::Censys.names(
                d,
                &json!({"result": {"hits": [{"names": ["*.example.com", "a.example.com"]}]}})
            ),
            ["*.example.com", "a.example.com"]
        );
        assert!(Source::Shodan.names(d, &json!({"error": "x"})).is_empty());
    }
}
