//! Runs a set of modules phase by phase over one scan.

use crate::model::Event;
use crate::module::{Ctx, Impact, Module, ModuleRecord, Phase};
use std::sync::Arc;
use tokio::task::JoinSet;

/// Run `modules` in phase order, in parallel within a phase. Module errors are reported as events
/// and do not stop the scan; cancellation does. Returns one record per module that was started.
pub async fn run(ctx: &Ctx, modules: &[Arc<dyn Module>]) -> Vec<ModuleRecord> {
    let total = modules.len() as u32;
    let mut done = 0;
    let mut records = Vec::new();
    for phase in Phase::ALL {
        if ctx.is_cancelled() {
            break;
        }
        let mut set = JoinSet::new();
        for m in modules.iter().filter(|m| m.info().phase == phase) {
            let m = m.clone();
            let info = m.info();
            let name = info.name;
            let ctx = ctx.for_module(name);
            ctx.emit(Event::ModuleStarted {
                module: name.into(),
            });
            set.spawn(async move {
                let r = tokio::select! {
                    r = m.run(&ctx) => r,
                    _ = ctx.cancel().cancelled() => Err(anyhow::anyhow!("cancelled")),
                };
                (info, r)
            });
        }
        while let Some(res) = set.join_next().await {
            let (module, impact, error) = match res {
                Ok((info, Ok(()))) => (info.name.to_string(), info.impact, None),
                Ok((info, Err(e))) => (info.name.to_string(), info.impact, Some(format!("{e:#}"))),
                Err(e) => (
                    "?".to_string(),
                    Impact::Passive,
                    Some(format!("module panicked: {e}")),
                ),
            };
            done += 1;
            records.push(ModuleRecord {
                name: module.clone(),
                phase,
                impact,
                ok: error.is_none(),
            });
            ctx.emit(Event::ModuleFinished {
                module,
                ok: error.is_none(),
                error,
            });
            ctx.emit(Event::Progress { done, total });
        }
    }
    records.sort_by(|a, b| (a.phase, &a.name).cmp(&(b.phase, &b.name)));
    records
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Asset, AssetKind, Finding, Severity};
    use crate::module::ModuleInfo;
    use crate::rate::RateLimiter;
    use crate::scope::{Scope, Target};
    use async_trait::async_trait;
    use tokio::sync::mpsc;
    use tokio_util::sync::CancellationToken;

    struct Names;
    #[async_trait]
    impl Module for Names {
        fn info(&self) -> ModuleInfo {
            ModuleInfo {
                name: "names",
                phase: Phase::Discover,
                description: "",
                needs_key: None,
                impact: Impact::Passive,
            }
        }
        async fn run(&self, ctx: &Ctx) -> anyhow::Result<()> {
            for h in [
                "www.example.com",
                "api.example.com",
                "evil.net",
                "www.example.com",
            ] {
                ctx.asset(Asset::new(AssetKind::Subdomain, h, ""));
            }
            Ok(())
        }
    }

    struct Resolve;
    #[async_trait]
    impl Module for Resolve {
        fn info(&self) -> ModuleInfo {
            ModuleInfo {
                name: "resolve",
                phase: Phase::Resolve,
                description: "",
                needs_key: None,
                impact: Impact::Passive,
            }
        }
        async fn run(&self, ctx: &Ctx) -> anyhow::Result<()> {
            for (i, h) in ctx.assets(AssetKind::Subdomain).iter().enumerate() {
                let ip: std::net::IpAddr = format!("93.184.216.{}", 10 + i).parse()?;
                ctx.scope.admit_ip(&h.key, ip);
                let to = ctx
                    .asset(Asset::new(AssetKind::Ip, ip.to_string(), ""))
                    .unwrap();
                ctx.edge(&h.id(), &to, "resolves_to");
            }
            ctx.finding(Finding::new("", Severity::Low, "test"));
            anyhow::bail!("partial failure")
        }
    }

    #[tokio::test]
    async fn phases_see_earlier_results_and_scope_is_enforced() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let scope = Arc::new(Scope::new(
            Target::parse("example.com", false).unwrap(),
            false,
        ));
        let rate = Arc::new(RateLimiter::new(100, 10, CancellationToken::new()));
        let ctx = Ctx::new(scope, rate, Default::default(), tx);
        let records = run(&ctx, &[Arc::new(Resolve), Arc::new(Names)]).await;
        assert_eq!(
            records
                .iter()
                .map(|r| (r.name.as_str(), r.phase, r.ok))
                .collect::<Vec<_>>(),
            [
                ("names", Phase::Discover, true),
                ("resolve", Phase::Resolve, false)
            ]
        );
        drop(ctx);
        let mut events = vec![];
        while let Some(e) = rx.recv().await {
            events.push(e);
        }
        let subs = events
            .iter()
            .filter(|e| matches!(e, Event::Asset(a) if a.kind == AssetKind::Subdomain))
            .count();
        let ips = events
            .iter()
            .filter(|e| matches!(e, Event::Asset(a) if a.kind == AssetKind::Ip))
            .count();
        let edges = events
            .iter()
            .filter(|e| matches!(e, Event::Edge(_)))
            .count();
        assert_eq!((subs, ips, edges), (2, 2, 2));
        assert!(
            events
                .iter()
                .any(|e| matches!(e, Event::Finding(f) if f.module == "resolve"))
        );
        assert!(events.iter().any(
            |e| matches!(e, Event::ModuleFinished { module, ok: false, .. } if module == "resolve")
        ));
        assert_eq!(events.last(), Some(&Event::Progress { done: 2, total: 2 }));
    }
}
