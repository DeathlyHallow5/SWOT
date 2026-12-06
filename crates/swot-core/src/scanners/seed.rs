use crate::model::{Asset, AssetKind};
use crate::module::{Ctx, Module, ModuleInfo, Phase};
use crate::scope::TargetKind;

/// Puts the scan target into the graph so later phases have a starting point.
pub struct Seed;

#[async_trait::async_trait]
impl Module for Seed {
    fn info(&self) -> ModuleInfo {
        ModuleInfo {
            name: "seed",
            phase: Phase::Discover,
            description: "Add the target to the graph",
            needs_key: None,
            active: false,
        }
    }

    async fn run(&self, ctx: &Ctx) -> anyhow::Result<()> {
        let t = ctx.scope.target();
        let kind = if t.kind == TargetKind::Domain {
            AssetKind::Domain
        } else {
            AssetKind::Ip
        };
        ctx.asset(Asset::new(kind, t.host.clone(), "seed"));
        Ok(())
    }
}
