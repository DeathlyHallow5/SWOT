//! One scan from options to snapshot, shared by the CLI and the server.

use adrenaline_core::advisories::{Catalogue, Products};
use adrenaline_core::auth::{Authentication, Credentials};
use adrenaline_core::diff::Snapshot;
use adrenaline_core::model::Stamped;
use adrenaline_core::module::Impact;
use adrenaline_core::scanners::{self, advisories, signatures, sources};
use adrenaline_core::{Ctx, Module, RateLimiter, Scope, Target, engine};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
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
    /// Run modules of intrusive impact. The server must also allow it.
    #[serde(default)]
    pub allow_intrusive: bool,
    /// Request headers for the target URL's origin, as `Name: value` lines. Read on input, never
    /// written back: a stored or returned copy of the options carries `auth_headers` instead.
    #[serde(default, skip_serializing)]
    pub headers: SecretLines,
    /// Names of the headers a scan authenticated with. Filled in by the server when it stores the
    /// options; ignored on input.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auth_headers: Vec<String>,
}

/// Header lines whose values must not reach logs: `Debug` prints their count only.
#[derive(Clone, Default, Deserialize)]
#[serde(transparent)]
pub struct SecretLines(pub Vec<String>);

impl std::fmt::Debug for SecretLines {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretLines({} redacted)", self.0.len())
    }
}

impl ScanOptions {
    /// Parse the request headers into credentials. Credentials need a URL target, since only its
    /// origin ever receives them.
    pub fn credentials(&self, target: &Target) -> Result<Option<Credentials>> {
        let credentials = Credentials::parse(self.headers.0.iter().map(String::as_str))?;
        anyhow::ensure!(
            credentials.is_none() || target.web_start.is_some(),
            "authentication headers need an http(s) URL target, whose origin receives them"
        );
        Ok(credentials)
    }

    /// The options as they may be stored and shown: header values dropped, names kept.
    pub fn redacted(&self, credentials: Option<&Credentials>) -> Self {
        Self {
            headers: SecretLines::default(),
            auth_headers: credentials.map(Credentials::names).unwrap_or_default(),
            ..self.clone()
        }
    }
}

fn default_rate() -> u32 {
    20
}

/// Local knowledge a scan correlates its inventory with. Loaded once per process and shared.
#[derive(Clone)]
pub struct Knowledge {
    pub advisories: Arc<Catalogue>,
    pub products: Arc<Products>,
}

impl Default for Knowledge {
    /// No advisory records, the built-in product map.
    fn default() -> Self {
        Self {
            advisories: Arc::default(),
            products: Arc::new(Products::builtin()),
        }
    }
}

impl Knowledge {
    /// Advisory records from `advisory_paths` (OSV JSON files or directories of them) and the
    /// built-in product map extended by `product_files`.
    pub fn load(advisory_paths: &[PathBuf], product_files: &[PathBuf]) -> Result<Self> {
        let mut products = Products::builtin();
        for f in product_files {
            products.extend(
                Products::parse(&read_bounded(f, adrenaline_core::advisories::MAX_INPUT)?)
                    .with_context(|| f.display().to_string())?,
            );
        }
        Ok(Self {
            advisories: Arc::new(load_advisories(advisory_paths)?),
            products: Arc::new(products),
        })
    }
}

/// Read every OSV file in `paths`. A directory contributes its `.json` files, not subdirectories.
/// Records with an id seen earlier are ignored.
pub fn load_advisories(paths: &[PathBuf]) -> Result<Catalogue> {
    let mut catalogue = Catalogue::default();
    let mut files = Vec::new();
    for path in paths {
        if path.is_dir() {
            let mut entries: Vec<PathBuf> = std::fs::read_dir(path)
                .with_context(|| path.display().to_string())?
                .filter_map(|entry| entry.ok().map(|e| e.path()))
                .filter(|p| {
                    p.is_file()
                        && p.extension()
                            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
                })
                .collect();
            entries.sort();
            files.extend(entries);
        } else {
            files.push(path.clone());
        }
    }
    for file in files {
        let parsed = Catalogue::parse(&read_bounded(
            &file,
            adrenaline_core::advisories::MAX_INPUT,
        )?)
        .with_context(|| file.display().to_string())?;
        catalogue.merge(parsed);
    }
    Ok(catalogue)
}

/// Read a text file of at most `limit` bytes.
pub fn read_bounded(path: &Path, limit: usize) -> Result<String> {
    use std::io::Read;
    let file = std::fs::File::open(path).with_context(|| path.display().to_string())?;
    let mut buffer = String::new();
    file.take((limit + 1) as u64).read_to_string(&mut buffer)?;
    anyhow::ensure!(
        buffer.len() <= limit,
        "{} exceeds the input limit of {limit} bytes",
        path.display()
    );
    Ok(buffer)
}

/// Built-in modules plus extra signature files and local knowledge, filtered by `only` / `skip`.
/// Intrusive modules are left out unless `allow_intrusive` is set; naming one in `only` without
/// consent is an error rather than a silent skip.
pub fn modules(
    only: &[String],
    skip: &[String],
    signature_files: &[PathBuf],
    knowledge: &Knowledge,
    allow_intrusive: bool,
) -> Result<Vec<Arc<dyn Module>>> {
    let mut sigs = signatures::builtin();
    for f in signature_files {
        sigs.extend(
            signatures::parse(&std::fs::read_to_string(f)?)
                .with_context(|| f.display().to_string())?,
        );
    }
    let mut all = scanners::all();
    all.retain(|m| !matches!(m.info().name, "signatures" | "advisories"));
    all.push(Arc::new(signatures::Signatures(sigs)));
    all.push(Arc::new(advisories::Advisories {
        catalogue: knowledge.advisories.clone(),
        products: knowledge.products.clone(),
    }));
    select(all, only, skip, allow_intrusive)
}

/// Apply `only` / `skip` and the intrusive gate to a module list.
pub fn select(
    mut all: Vec<Arc<dyn Module>>,
    only: &[String],
    skip: &[String],
    allow_intrusive: bool,
) -> Result<Vec<Arc<dyn Module>>> {
    let names: Vec<&str> = all.iter().map(|m| m.info().name).collect();
    for n in only.iter().chain(skip) {
        anyhow::ensure!(names.contains(&n.as_str()), "unknown module {n}");
    }
    all.retain(|m| {
        let n = m.info().name;
        (only.is_empty() || only.iter().any(|o| o == n)) && !skip.iter().any(|s| s == n)
    });
    if !allow_intrusive {
        if let Some(named) = all
            .iter()
            .map(|m| m.info())
            .find(|i| i.impact == Impact::Intrusive && only.iter().any(|o| o == i.name))
        {
            anyhow::bail!(
                "module {} is intrusive; pass --allow-intrusive to run it",
                named.name
            );
        }
        all.retain(|m| m.info().impact != Impact::Intrusive);
    }
    anyhow::ensure!(!all.is_empty(), "no modules selected");
    Ok(all)
}

/// API keys from `ADRENALINE_<NAME>_KEY` environment variables.
pub fn env_keys() -> BTreeMap<String, String> {
    sources::ALL
        .iter()
        .filter_map(|s| {
            let k = s.key_name();
            std::env::var(format!("ADRENALINE_{}_KEY", k.to_uppercase()))
                .ok()
                .filter(|v| !v.is_empty())
                .map(|v| (k.to_string(), v))
        })
        .collect()
}

/// Everything one scan needs besides its cancellation token and event sink.
pub struct Scan {
    pub target: Target,
    pub allow_private: bool,
    pub rate: u32,
    pub modules: Vec<Arc<dyn Module>>,
    pub keys: BTreeMap<String, String>,
    /// Request headers for the start URL's origin; kept in memory only.
    pub credentials: Option<Credentials>,
}

/// Run a scan to the end (or until `cancel`), sending every event to `events`.
pub async fn run(
    scan: Scan,
    cancel: CancellationToken,
    events: mpsc::UnboundedSender<Stamped>,
) -> Snapshot {
    let Scan {
        target,
        allow_private,
        rate,
        modules,
        keys,
        credentials,
    } = scan;
    let (tx, mut rx) = mpsc::unbounded_channel();
    let ctx = Ctx::new(
        Arc::new(Scope::new(target.clone(), allow_private)),
        Arc::new(RateLimiter::new(rate, rate.clamp(1, 10), cancel)),
        keys,
        tx,
    )
    .with_credentials(credentials);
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
    let records = engine::run(&ctx, &modules).await;
    let mut snap =
        ctx.with_graph(|g| Snapshot::from_graph(target, started, OffsetDateTime::now_utc(), g));
    snap.completed = Some(!ctx.is_cancelled());
    snap.modules = records;
    snap.authentication = ctx
        .authenticated_origin()
        .zip(ctx.credential_names())
        .map(|(origin, headers)| Authentication { origin, headers });
    drop(ctx);
    let _ = forward.await;
    snap
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_advisory_directories_and_files_without_duplicates() {
        let dir =
            std::env::temp_dir().join(format!("adrenaline-advisories-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("nested")).unwrap();
        std::fs::write(dir.join("a.json"), r#"{"id":"TEST-A"}"#).unwrap();
        std::fs::write(dir.join("b.json"), r#"[{"id":"TEST-B"},{"id":"TEST-A"}]"#).unwrap();
        std::fs::write(dir.join("notes.txt"), "ignored").unwrap();
        std::fs::write(dir.join("nested").join("c.json"), r#"{"id":"TEST-C"}"#).unwrap();
        let extra = dir.join("extra.json");
        std::fs::write(&extra, r#"{"id":"TEST-D"}"#).unwrap();
        let catalogue = load_advisories(&[dir.clone(), extra]).unwrap();
        assert_eq!(catalogue.len(), 3);
        assert!(catalogue.contains("TEST-A") && catalogue.contains("TEST-D"));
        assert!(!catalogue.contains("TEST-C"));
        std::fs::write(dir.join("bad.json"), "{").unwrap();
        assert!(load_advisories(std::slice::from_ref(&dir)).is_err());
        std::fs::remove_dir_all(dir).unwrap();
        let listed: Vec<&str> = modules(&[], &[], &[], &Knowledge::default(), false)
            .unwrap()
            .iter()
            .map(|m| m.info().name)
            .collect();
        assert!(listed.contains(&"advisories") && listed.contains(&"signatures"));
    }

    struct Fake(&'static str, Impact);

    #[async_trait::async_trait]
    impl Module for Fake {
        fn info(&self) -> adrenaline_core::ModuleInfo {
            adrenaline_core::ModuleInfo {
                name: self.0,
                phase: adrenaline_core::Phase::Analyze,
                description: "",
                needs_key: None,
                impact: self.1,
            }
        }
        async fn run(&self, _: &Ctx) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn intrusive_modules_need_consent() {
        let all = || -> Vec<Arc<dyn Module>> {
            vec![
                Arc::new(Fake("quiet", Impact::Passive)),
                Arc::new(Fake("loud", Impact::Intrusive)),
            ]
        };
        let names = |m: Vec<Arc<dyn Module>>| m.iter().map(|m| m.info().name).collect::<Vec<_>>();
        assert_eq!(names(select(all(), &[], &[], false).unwrap()), ["quiet"]);
        assert_eq!(
            names(select(all(), &[], &[], true).unwrap()),
            ["quiet", "loud"]
        );
        let err = match select(all(), &["loud".into()], &[], false) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("intrusive module ran without consent"),
        };
        assert!(err.contains("intrusive"), "{err}");
        assert!(select(all(), &["nope".into()], &[], true).is_err());
    }

    #[tokio::test]
    async fn cancellation_is_recorded_in_the_snapshot() {
        let target = Target::parse("example.test", false).unwrap();
        let cancel = CancellationToken::new();
        cancel.cancel();
        let (events, _) = mpsc::unbounded_channel();
        let scan = Scan {
            target,
            allow_private: false,
            rate: 20,
            modules: vec![],
            keys: BTreeMap::new(),
            credentials: None,
        };
        let snapshot = run(scan, cancel, events).await;
        assert_eq!(snapshot.completed, Some(false));
    }

    #[test]
    fn options_keep_header_names_and_drop_values() {
        let opts: ScanOptions = serde_json::from_value(serde_json::json!({
            "target": "https://app.example.test/",
            "headers": ["Authorization: Bearer top-secret-value", "Cookie: sid=secret-cookie"],
            "auth_headers": ["ignored-on-input"]
        }))
        .unwrap();
        assert_eq!(format!("{:?}", opts.headers), "SecretLines(2 redacted)");
        let target = Target::parse(&opts.target, false).unwrap();
        let credentials = opts.credentials(&target).unwrap().unwrap();
        let stored = serde_json::to_value(opts.redacted(Some(&credentials))).unwrap();
        assert_eq!(
            stored["auth_headers"],
            serde_json::json!(["authorization", "cookie"])
        );
        let text = stored.to_string();
        assert!(!text.contains("secret"), "{text}");
        assert!(stored.get("headers").is_none());

        let bare = Target::parse("example.test", false).unwrap();
        let err = opts.credentials(&bare).unwrap_err().to_string();
        assert!(err.contains("URL target"), "{err}");
        let anonymous: ScanOptions =
            serde_json::from_value(serde_json::json!({ "target": "example.test" })).unwrap();
        assert!(anonymous.credentials(&bare).unwrap().is_none());
    }
}
