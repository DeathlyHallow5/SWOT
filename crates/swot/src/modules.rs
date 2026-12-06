//! Built-in modules. Stage 1 adds the native scanners here.

use std::sync::Arc;
use swot_core::model::{Asset, AssetKind};
use swot_core::{Ctx, Module, ModuleInfo, Phase, TargetKind};

pub fn all() -> Vec<Arc<dyn Module>> {
    vec![Arc::new(Seed)]
}

/// Puts the scan target into the graph so later phases have a starting point.
struct Seed;

#[async_trait::async_trait]
impl Module for Seed {
    fn info(&self) -> ModuleInfo {
        ModuleInfo {
            name: "seed",
            phase: Phase::Discover,
            description: "Add the target itself to the graph",
            needs_key: None,
            active: false,
        }
    }

    async fn run(&self, ctx: &Ctx) -> anyhow::Result<()> {
        let t = ctx.scope.target();
        let kind = match t.kind {
            TargetKind::Domain => AssetKind::Domain,
            TargetKind::Ip => AssetKind::Ip,
        };
        ctx.asset(Asset::new(kind, t.host.clone(), "seed"));
        Ok(())
    }
}
