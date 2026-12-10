//! Scanner modules and what they get to work with.
//!
//! A scan runs in [`Phase`]s. Modules of one phase run in parallel and see everything earlier
//! phases found through the [`Ctx`]: discovery finds names, resolution turns them into IPs, probing
//! finds ports and web apps, analysis looks at what was found, correlation compares the finished
//! inventory with local advisory records. Every report goes through the scope
//! guard and is de-duplicated before it reaches the graph and the event stream.

use crate::auth::Credentials;
use crate::model::{Asset, AssetKind, Edge, Event, Finding};
use crate::rate::{Cancelled, RateLimiter};
use crate::scope::Scope;
use async_trait::async_trait;
use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, RwLock};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    /// Find host names: DNS, certificate transparency, passive sources.
    Discover,
    /// Resolve names to addresses and admit in-scope IPs.
    Resolve,
    /// Find open TCP ports on admitted IPs.
    Ports,
    /// Talk to services: HTTP, TLS.
    Probe,
    /// Look at what was collected: fingerprints, signatures, misconfigurations.
    Analyze,
    /// Compare the finished inventory with local knowledge: advisory records.
    Correlate,
}

impl Phase {
    pub const ALL: [Phase; 6] = [
        Phase::Discover,
        Phase::Resolve,
        Phase::Ports,
        Phase::Probe,
        Phase::Analyze,
        Phase::Correlate,
    ];
}

/// What a module does to the target. Decides whether it runs without the operator's explicit
/// consent and lets a comparison tell "not found" from "not checked".
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Impact {
    /// Reads third-party sources or the scan's own graph; no traffic to the target.
    Passive,
    /// Ordinary client traffic: TCP connects, GET requests to known paths, DNS lookups.
    Safe,
    /// Requests that could change state or trip defences; runs only with `allow_intrusive`.
    Intrusive,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ModuleInfo {
    pub name: &'static str,
    pub phase: Phase,
    pub description: &'static str,
    /// Name of the API key the module needs (`shodan`, `censys`…); `None` for native modules.
    pub needs_key: Option<&'static str>,
    pub impact: Impact,
}

impl ModuleInfo {
    /// Sends traffic to the target (as opposed to reading third-party sources only).
    pub fn active(&self) -> bool {
        self.impact != Impact::Passive
    }
}

/// One module's run as recorded in a snapshot, so a later comparison knows what was checked.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ModuleRecord {
    pub name: String,
    pub phase: Phase,
    pub impact: Impact,
    /// The module finished without an error. A failed or cancelled module cannot resolve findings.
    pub ok: bool,
}

#[async_trait]
pub trait Module: Send + Sync {
    fn info(&self) -> ModuleInfo;
    async fn run(&self, ctx: &Ctx) -> anyhow::Result<()>;
}

/// Everything found so far in one scan.
#[derive(Debug, Default)]
pub struct Graph {
    pub assets: BTreeMap<String, Asset>,
    pub edges: HashSet<Edge>,
    pub findings: Vec<Finding>,
}

/// What a module sees while it runs. Cheap to clone; all clones share the same scan.
#[derive(Clone)]
pub struct Ctx {
    module: &'static str,
    pub scope: Arc<Scope>,
    pub rate: Arc<RateLimiter>,
    pub keys: Arc<BTreeMap<String, String>>,
    /// Request headers for the explicit URL target's origin; see [`Ctx::credentials_for`].
    credentials: Option<Arc<Credentials>>,
    graph: Arc<RwLock<Graph>>,
    events: mpsc::UnboundedSender<Event>,
}

impl Ctx {
    pub fn new(
        scope: Arc<Scope>,
        rate: Arc<RateLimiter>,
        keys: BTreeMap<String, String>,
        events: mpsc::UnboundedSender<Event>,
    ) -> Self {
        Self {
            module: "engine",
            scope,
            rate,
            keys: Arc::new(keys),
            credentials: None,
            graph: Arc::default(),
            events,
        }
    }

    /// Send `credentials` with requests to the origin of the target's start URL. Without a start
    /// URL there is no authenticated origin and the credentials are dropped.
    pub fn with_credentials(mut self, credentials: Option<Credentials>) -> Self {
        self.credentials = credentials
            .filter(|_| self.authenticated_origin().is_some())
            .map(Arc::new);
        self
    }

    /// Origin of the explicit URL target (`https://app.example.com:8443`): the only origin that
    /// receives credentials.
    pub fn authenticated_origin(&self) -> Option<String> {
        self.scope
            .target()
            .web_start
            .as_deref()
            .and_then(|start| url::Url::parse(start).ok())
            .map(|start| start.origin().ascii_serialization())
    }

    /// Credentials to send to `origin`: only for the start URL's origin, never anywhere else.
    pub fn credentials_for(&self, origin: &str) -> Option<&Credentials> {
        let credentials = self.credentials.as_deref()?;
        (self.authenticated_origin().as_deref() == Some(origin)).then_some(credentials)
    }

    /// Header names of the scan's credentials, for the snapshot record.
    pub fn credential_names(&self) -> Option<Vec<String>> {
        self.credentials.as_ref().map(|c| c.names())
    }

    /// The same scan, reporting as `module`.
    pub fn for_module(&self, module: &'static str) -> Self {
        Self {
            module,
            ..self.clone()
        }
    }

    pub fn module(&self) -> &'static str {
        self.module
    }

    pub fn cancel(&self) -> &CancellationToken {
        self.rate.cancel_token()
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel().is_cancelled()
    }

    /// Wait for a request slot; every network request must call this first.
    pub async fn throttle(&self) -> Result<(), Cancelled> {
        self.rate.acquire().await
    }

    pub fn emit(&self, e: Event) {
        let _ = self.events.send(e);
    }

    pub fn log(&self, level: &str, message: impl Into<String>) {
        self.emit(Event::Log {
            level: level.into(),
            message: format!("[{}] {}", self.module, message.into()),
        });
    }

    /// Add an asset. Out-of-scope hosts and IPs are dropped; known assets only gain new attributes.
    /// Returns the asset id when it was kept.
    pub fn asset(&self, a: Asset) -> Option<String> {
        if !self.admissible(&a) {
            return None;
        }
        let id = a.id();
        let mut g = self.graph.write().expect("graph lock");
        match g.assets.get_mut(&id) {
            Some(old) => {
                let mut changed = false;
                for (k, v) in a.attrs {
                    if old.attrs.get(&k) != Some(&v) {
                        old.attrs.insert(k, v);
                        changed = true;
                    }
                }
                if changed {
                    self.emit(Event::Asset(old.clone()));
                }
            }
            None => {
                let mut a = a;
                if a.source.is_empty() {
                    a.source = self.module.to_string();
                }
                self.emit(Event::Asset(a.clone()));
                g.assets.insert(id.clone(), a);
            }
        }
        Some(id)
    }

    /// Link two known assets.
    pub fn edge(&self, from: &str, to: &str, rel: &str) {
        let e = Edge {
            from: from.into(),
            to: to.into(),
            rel: rel.into(),
        };
        let mut g = self.graph.write().expect("graph lock");
        if g.assets.contains_key(from) && g.assets.contains_key(to) && g.edges.insert(e.clone()) {
            self.emit(Event::Edge(e));
        }
    }

    pub fn finding(&self, mut f: Finding) {
        if f.module.is_empty() {
            f.module = self.module.to_string();
        }
        let mut g = self.graph.write().expect("graph lock");
        let dup = g
            .findings
            .iter()
            .any(|o| o.module == f.module && o.title == f.title && o.asset == f.asset);
        if !dup {
            self.emit(Event::Finding(f.clone()));
            g.findings.push(f);
        }
    }

    /// Snapshot of the assets of one kind found so far.
    pub fn assets(&self, kind: AssetKind) -> Vec<Asset> {
        self.graph
            .read()
            .expect("graph lock")
            .assets
            .values()
            .filter(|a| a.kind == kind)
            .cloned()
            .collect()
    }

    pub fn with_graph<R>(&self, f: impl FnOnce(&Graph) -> R) -> R {
        f(&self.graph.read().expect("graph lock"))
    }

    fn admissible(&self, a: &Asset) -> bool {
        match a.kind {
            AssetKind::Domain | AssetKind::Subdomain => self.scope.host_in_scope(&a.key),
            AssetKind::Ip => a.key.parse().is_ok_and(|ip| self.scope.ip_in_scope(ip)),
            AssetKind::Port => a
                .key
                .rsplit_once(':')
                .and_then(|(ip, _)| ip.trim_matches(['[', ']']).parse().ok())
                .is_some_and(|ip| self.scope.ip_in_scope(ip)),
            AssetKind::WebApp => url::Url::parse(&a.key)
                .ok()
                .and_then(|u| u.host_str().map(|h| self.scope.in_scope(h)))
                .unwrap_or(false),
            AssetKind::Technology | AssetKind::Certificate | AssetKind::Url | AssetKind::Record => {
                true
            }
        }
    }
}
