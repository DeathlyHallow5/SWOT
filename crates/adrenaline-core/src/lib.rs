//! Adrenaline scanning engine.
//!
//! A scan takes one [`Target`], runs a set of [`Module`]s phase by phase and produces a graph of
//! [`Asset`]s (domains, IPs, ports, web apps, technologies…) linked by [`Edge`]s, plus [`Finding`]s.
//! Every network request goes through the shared [`RateLimiter`] and every discovered host through
//! the [`Scope`] guard, so a scan never leaves the target it was started for.

/// Product name used in tool metadata, URNs and property namespaces.
pub const PRODUCT: &str = "Adrenaline";
/// Repository the exports point to as the tool's information URI.
pub const REPOSITORY: &str = "https://github.com/DeathlyHallow5/adrenaline";
/// Version of the engine, which the CLI shares.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod advisories;
pub mod assessment;
pub mod auth;
pub mod coverage;
pub mod dependencies;
pub mod diff;
pub mod engine;
pub mod export;
pub mod history;
pub mod model;
pub mod module;
pub mod rate;
pub mod rules;
pub mod scanners;
pub mod scope;

pub use auth::Credentials;
pub use model::{Asset, AssetKind, Confidence, Edge, Event, Finding, Severity};
pub use module::{Ctx, Graph, Module, ModuleInfo, Phase};
pub use rate::RateLimiter;
pub use scope::{Scope, ScopeError, Target, TargetKind};
