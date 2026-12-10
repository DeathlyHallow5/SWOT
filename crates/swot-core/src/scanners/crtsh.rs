//! Certificate transparency through crt.sh: every name ever put in a public certificate.

use super::{add_host, net};
use crate::module::{Ctx, Impact, Module, ModuleInfo, Phase};
use crate::scope::TargetKind;
use std::collections::BTreeSet;

pub struct CrtSh;

#[derive(serde::Deserialize)]
struct Entry {
    name_value: String,
}

/// Host names from a crt.sh JSON answer, wildcards reduced to their base name.
pub fn names(json: &str) -> BTreeSet<String> {
    serde_json::from_str::<Vec<Entry>>(json)
        .unwrap_or_default()
        .iter()
        .flat_map(|e| e.name_value.lines())
        .map(|n| {
            n.trim()
                .trim_start_matches("*.")
                .trim_end_matches('.')
                .to_ascii_lowercase()
        })
        .filter(|n| !n.is_empty() && !n.contains('@'))
        .collect()
}

#[async_trait::async_trait]
impl Module for CrtSh {
    fn info(&self) -> ModuleInfo {
        ModuleInfo {
            name: "crtsh",
            phase: Phase::Discover,
            description: "Subdomains from certificate transparency logs (crt.sh)",
            needs_key: None,
            impact: Impact::Passive,
        }
    }

    async fn run(&self, ctx: &Ctx) -> anyhow::Result<()> {
        let t = ctx.scope.target();
        if t.kind != TargetKind::Domain {
            return Ok(());
        }
        let url = format!("https://crt.sh/?q=%25.{}&output=json", t.host);
        let resp = net::source_client()?
            .get(url)
            .send()
            .await?
            .error_for_status()?;
        let found = names(&resp.text().await?);
        let kept = found.iter().filter(|n| add_host(ctx, n).is_some()).count();
        ctx.log(
            "info",
            format!(
                "{kept} in-scope names from {} certificate entries",
                found.len()
            ),
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_and_normalises() {
        let n = super::names(
            r#"[{"name_value":"*.Example.com\nwww.example.com"},{"name_value":"api.example.com."},{"name_value":"admin@example.com"}]"#,
        );
        assert_eq!(
            n.into_iter().collect::<Vec<_>>(),
            ["api.example.com", "example.com", "www.example.com"]
        );
        assert!(super::names("not json").is_empty());
    }
}
