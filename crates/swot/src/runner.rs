//! One scan from options to snapshot, shared by the CLI and the server.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use swot_core::diff::Snapshot;
use swot_core::model::Stamped;
use swot_core::scanners::{self, signatures, sources};
use swot_core::{Ctx, Module, RateLimiter, Scope, Target, engine};
use time::OffsetDateTime;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanOptions {
    pub target: String,
    #[serde(default)]
    pub allow_private: bool,
    #[serde(default = "default_rate")]
    pub rate: u32,
    #[serde(default)]
    pub only: Vec<String>,
    #[serde(default)]
    pub skip: Vec<String>,
}

fn default_rate() -> u32 {
    20
}

/// Built-in modules plus extra signature files, filtered by `only` / `skip`.
pub fn modules(
    only: &[String],
    skip: &[String],
    signature_files: &[PathBuf],
) -> Result<Vec<Arc<dyn Module>>> {
    let mut sigs = signatures::builtin();
    for f in signature_files {
        sigs.extend(
            signatures::parse(&std::fs::read_to_string(f)?)
                .with_context(|| f.display().to_string())?,
        );
    }
    let mut all = scanners::all();
    all.retain(|m| m.info().name != "signatures");
    all.push(Arc::new(signatures::Signatures(sigs)));
    let names: Vec<&str> = all.iter().map(|m| m.info().name).collect();
    for n in only.iter().chain(skip) {
        anyhow::ensure!(names.contains(&n.as_str()), "unknown module {n}");
    }
    all.retain(|m| {
        let n = m.info().name;
        (only.is_empty() || only.iter().any(|o| o == n)) && !skip.iter().any(|s| s == n)
    });
    anyhow::ensure!(!all.is_empty(), "no modules selected");
    Ok(all)
}

/// API keys from `SWOT_<NAME>_KEY` environment variables.
pub fn env_keys() -> BTreeMap<String, String> {
    sources::ALL
        .iter()
        .filter_map(|s| {
            let k = s.key_name();
            std::env::var(format!("SWOT_{}_KEY", k.to_uppercase()))
                .ok()
                .filter(|v| !v.is_empty())
                .map(|v| (k.to_string(), v))
        })
        .collect()
}

/// Run a scan to the end (or until `cancel`), sending every event to `events`.
pub async fn run(
    target: Target,
    allow_private: bool,
    rate: u32,
    modules: Vec<Arc<dyn Module>>,
    keys: BTreeMap<String, String>,
    cancel: CancellationToken,
    events: mpsc::UnboundedSender<Stamped>,
) -> Snapshot {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let ctx = Ctx::new(
        Arc::new(Scope::new(target.clone(), allow_private)),
        Arc::new(RateLimiter::new(rate, rate.clamp(1, 10), cancel)),
        keys,
        tx,
    );
    let forward = tokio::spawn(async move {
        let mut seq = 0;
        while let Some(event) = rx.recv().await {
            seq += 1;
            if events
                .send(Stamped {
                    seq,
                    at: OffsetDateTime::now_utc(),
                    event,
                })
                .is_err()
            {
                break;
            }
        }
    });
    let started = OffsetDateTime::now_utc();
    engine::run(&ctx, &modules).await;
    let mut snap =
        ctx.with_graph(|g| Snapshot::from_graph(target, started, OffsetDateTime::now_utc(), g));
    snap.completed = Some(!ctx.is_cancelled());
    drop(ctx);
    let _ = forward.await;
    snap
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancellation_is_recorded_in_the_snapshot() {
        let target = Target::parse("example.test", false).unwrap();
        let cancel = CancellationToken::new();
        cancel.cancel();
        let (events, _) = mpsc::unbounded_channel();
        let snapshot = run(target, false, 20, vec![], BTreeMap::new(), cancel, events).await;
        assert_eq!(snapshot.completed, Some(false));
    }
}
