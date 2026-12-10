//! `adrenaline` command line.

use adrenaline_core::Target;
use adrenaline_core::diff::{Diff, Snapshot, diff};
use adrenaline_core::model::{Event, Severity};
use adrenaline_core::scanners::{self as modules, signatures};
use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::net::SocketAddr;
use std::path::PathBuf;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod assessment_ai;
mod db;
mod runner;
mod server;
mod ui;
mod webhook;

#[derive(Parser)]
#[command(
    name = "adrenaline",
    version,
    about = "Adrenaline: attack-surface and vulnerability scanner for websites and APIs"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Scan one target (domain, IP or http(s) URL) you are authorised to test.
    Scan(ScanArgs),
    /// Compare Cargo.lock, package-lock.json or CycloneDX JSON with local OSV advisories.
    Dependencies {
        inventory: PathBuf,
        #[arg(long)]
        advisories: PathBuf,
        #[arg(long)]
        json: bool,
        /// Exit with status 2 when the supplied advisories match any package versions.
        #[arg(long)]
        fail_on_match: bool,
    },
    /// Report route coverage over a saved snapshot, optionally enforcing a CI threshold.
    Coverage {
        snapshot: PathBuf,
        /// OpenAPI 3 JSON contract. Its declared operations become the denominator.
        #[arg(long)]
        openapi: Option<PathBuf>,
        /// Exit with status 2 below this coverage percentage.
        #[arg(long, value_parser = clap::value_parser!(u8).range(0..=100))]
        min_percent: Option<u8>,
        /// Require a checked route, for example --require 'GET /health'. Repeat as needed.
        #[arg(long)]
        require: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Compare two saved scans (`adrenaline scan --out`).
    Diff {
        old: PathBuf,
        new: PathBuf,
        /// Print the difference as JSON.
        #[arg(long)]
        json: bool,
        /// Exit with status 2 if the newer scan is incomplete or a new finding meets this severity.
        #[arg(long, value_enum)]
        fail_on: Option<Level>,
        /// Also write SARIF 2.1.0 of the newer scan with baseline states from the older one.
        #[arg(long, value_name = "PATH")]
        sarif: Option<PathBuf>,
    },
    /// Write a saved scan as SARIF 2.1.0 or a CycloneDX 1.6 SBOM with VEX analysis.
    Export {
        #[arg(value_enum)]
        format: ExportFormat,
        snapshot: PathBuf,
        /// Earlier snapshot; SARIF results then carry new / unchanged / absent baseline states.
        #[arg(long)]
        baseline: Option<PathBuf>,
        /// Extra product maps (TOML) for package URLs in CycloneDX components.
        #[arg(long)]
        products: Vec<PathBuf>,
        /// Output file; standard output when omitted.
        #[arg(long, short)]
        out: Option<PathBuf>,
    },
    /// Run the web API (and, once built in, the dashboard).
    Serve {
        /// Address to listen on. Anything but localhost requires --token.
        #[arg(long, default_value = "127.0.0.1:8484")]
        listen: SocketAddr,
        /// SQLite database file.
        #[arg(long, default_value = "adrenaline.db")]
        db: PathBuf,
        /// Allow scans of private and reserved addresses (your own lab only).
        #[arg(long)]
        allow_private: bool,
        /// Let scans request modules of intrusive impact.
        #[arg(long)]
        allow_intrusive: bool,
        /// Highest requests-per-second a scan may ask for.
        #[arg(long, default_value_t = 100)]
        max_rate: u32,
        /// Bearer token required for every API call.
        #[arg(long, env = "ADRENALINE_TOKEN")]
        token: Option<String>,
        /// OSV JSON files or directories of them, used by the advisories module of every scan.
        #[arg(long)]
        advisories: Vec<PathBuf>,
        /// Extra product maps (TOML) linking technology names to advisory packages.
        #[arg(long)]
        products: Vec<PathBuf>,
        /// POST a JSON notice with new finding ids and counts here after each finished scan.
        #[arg(long, env = "ADRENALINE_WEBHOOK_URL", value_name = "URL")]
        webhook: Option<String>,
        /// HMAC-SHA256 secret for the webhook signature header.
        #[arg(long, env = "ADRENALINE_WEBHOOK_SECRET", hide_env_values = true)]
        webhook_secret: Option<String>,
    },
    /// List available modules.
    Modules,
    /// Check a signature file and list its signatures (the built-in catalogue without a file).
    Signatures { file: Option<PathBuf> },
    /// Check OSV advisory files and report which fingerprinted products they cover.
    Advisories {
        /// OSV JSON files or directories of them.
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Extra product maps (TOML), added to the built-in one.
        #[arg(long)]
        products: Vec<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args)]
struct ScanArgs {
    target: String,
    /// Allow private and reserved addresses (your own lab only).
    #[arg(long)]
    allow_private: bool,
    /// Run modules of intrusive impact as well. Their names are printed before the scan starts.
    #[arg(long)]
    allow_intrusive: bool,
    /// Requests per second across the whole scan.
    #[arg(long, default_value_t = 20)]
    rate: u32,
    /// Only run these modules (comma-separated).
    #[arg(long, value_delimiter = ',')]
    only: Vec<String>,
    /// Skip these modules (comma-separated).
    #[arg(long, value_delimiter = ',')]
    skip: Vec<String>,
    /// Extra signature files (TOML), added to the built-in catalogue.
    #[arg(long = "signatures")]
    signature_files: Vec<PathBuf>,
    /// OSV JSON files or directories of them for the advisories module.
    #[arg(long)]
    advisories: Vec<PathBuf>,
    /// Extra product maps (TOML) linking technology names to advisory packages.
    #[arg(long)]
    products: Vec<PathBuf>,
    /// Request header for the target URL's origin, as `Name: value`; repeat for more. Visible in
    /// the process list, so prefer --headers-file for secrets. Only the start URL's origin gets it.
    #[arg(long = "header", value_name = "NAME: VALUE")]
    headers: Vec<String>,
    /// File with one `Name: value` request header per line (`#` starts a comment).
    #[arg(long, value_name = "PATH")]
    headers_file: Option<PathBuf>,
    /// Save the result as a snapshot for `adrenaline diff`.
    #[arg(long, short)]
    out: Option<PathBuf>,
    /// Also write the findings as SARIF 2.1.0.
    #[arg(long, value_name = "PATH")]
    sarif: Option<PathBuf>,
    /// Also write the inventory and findings as a CycloneDX 1.6 SBOM.
    #[arg(long, value_name = "PATH")]
    cyclonedx: Option<PathBuf>,
    /// Print the event stream as JSON lines.
    #[arg(long)]
    json: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum ExportFormat {
    Sarif,
    Cyclonedx,
}

#[derive(Clone, Copy, ValueEnum)]
enum Level {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl From<Level> for Severity {
    fn from(l: Level) -> Self {
        match l {
            Level::Info => Severity::Info,
            Level::Low => Severity::Low,
            Level::Medium => Severity::Medium,
            Level::High => Severity::High,
            Level::Critical => Severity::Critical,
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    match Cli::parse().cmd {
        Cmd::Modules => {
            for m in modules::all() {
                let i = m.info();
                println!(
                    "{:<11} {:<9} {:<9} {}",
                    i.name,
                    format!("{:?}", i.phase).to_lowercase(),
                    format!("{:?}", i.impact).to_lowercase(),
                    i.description
                );
            }
            Ok(())
        }
        Cmd::Signatures { file } => {
            let sigs = match file {
                Some(f) => signatures::parse(&std::fs::read_to_string(&f)?)
                    .with_context(|| f.display().to_string())?,
                None => signatures::builtin(),
            };
            for s in &sigs {
                println!(
                    "{:<22} {:<8} {:<12} {}",
                    s.id,
                    format!("{:?}", s.severity).to_lowercase(),
                    s.category,
                    s.name
                );
            }
            eprintln!("{} signatures", sigs.len());
            Ok(())
        }
        Cmd::Advisories {
            paths,
            products,
            json,
        } => {
            let knowledge = runner::Knowledge::load(&paths, &products)?;
            let catalogue = &knowledge.advisories;
            let mut covered: Vec<&str> = knowledge
                .products
                .names()
                .filter(|name| {
                    knowledge
                        .products
                        .lookup(name)
                        .iter()
                        .any(|(ecosystem, package)| catalogue.has_package(ecosystem, package))
                })
                .collect();
            covered.sort_unstable();
            let ecosystems: Vec<&str> = catalogue.ecosystems().into_iter().collect();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "records": catalogue.len(),
                        "withdrawn": catalogue.withdrawn(),
                        "packages": catalogue.packages(),
                        "ecosystems": ecosystems,
                        "products": knowledge.products.len(),
                        "covered_products": covered,
                    }))?
                );
            } else {
                println!(
                    "{} records · {} withdrawn · {} affected packages · ecosystems: {}",
                    catalogue.len(),
                    catalogue.withdrawn(),
                    catalogue.packages(),
                    if ecosystems.is_empty() {
                        "none".to_string()
                    } else {
                        ecosystems.join(", ")
                    }
                );
                println!(
                    "{} of {} mapped products have records{}",
                    covered.len(),
                    knowledge.products.len(),
                    if covered.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", covered.join(", "))
                    }
                );
            }
            Ok(())
        }
        Cmd::Scan(a) => scan(a).await,
        Cmd::Dependencies {
            inventory,
            advisories,
            json,
            fail_on_match,
        } => {
            let result = adrenaline_core::dependencies::audit(
                &dependency_file(&inventory)?,
                &dependency_file(&advisories)?,
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                println!(
                    "{} supported versions · {} skipped components · {} advisory records · {} skipped ranges · {} matches",
                    result.components,
                    result.skipped_components,
                    result.advisories,
                    result.skipped_ranges,
                    result.matches.len()
                );
                for item in &result.matches {
                    println!(
                        "{}:{}@{}  {}  ({})",
                        item.ecosystem, item.package, item.version, item.advisory, item.basis
                    );
                }
            }
            if fail_on_match && !result.matches.is_empty() {
                std::process::exit(2);
            }
            Ok(())
        }
        Cmd::Coverage {
            snapshot,
            openapi,
            min_percent,
            require,
            json,
        } => {
            let snapshot = load(&snapshot)?;
            let spec = openapi
                .as_ref()
                .map(|path| {
                    serde_json::from_str::<serde_json::Value>(&read_bounded(path, 2 * 1024 * 1024)?)
                        .with_context(|| format!("{} is not valid OpenAPI JSON", path.display()))
                })
                .transpose()?;
            let report =
                adrenaline_core::coverage::report(&snapshot, spec.as_ref(), min_percent, &require)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "{}/{} checked ({})",
                    report.checked, report.total, report.scope
                );
                match report.completed {
                    Some(true) => {}
                    Some(false) => println!("Scan was incomplete"),
                    None => println!("Snapshot does not record completion"),
                }
                for route in &report.routes {
                    println!(
                        "{} {}  {}{}",
                        route.method,
                        route.route,
                        route.state,
                        route
                            .reason
                            .as_ref()
                            .map_or_else(String::new, |reason| format!(" ({reason})"))
                    );
                }
                for route in &report.missing_required {
                    println!("Required route was not checked: {route}");
                }
                if let Some(passes) = report.passes {
                    println!(
                        "{}",
                        if passes {
                            "Coverage gate passed"
                        } else {
                            "Coverage gate failed"
                        }
                    );
                }
            }
            if report.passes == Some(false) {
                std::process::exit(2);
            }
            Ok(())
        }
        Cmd::Serve {
            listen,
            db,
            allow_private,
            allow_intrusive,
            max_rate,
            token,
            advisories,
            products,
            webhook,
            webhook_secret,
        } => {
            let knowledge = runner::Knowledge::load(&advisories, &products)?;
            let webhook = webhook
                .filter(|u| !u.trim().is_empty())
                .map(|u| webhook::Webhook::parse(&u, webhook_secret))
                .transpose()?;
            serve(
                listen,
                db,
                server::Config {
                    allow_private,
                    allow_intrusive,
                    max_rate,
                    token: token.filter(|t| !t.is_empty()),
                    knowledge,
                    webhook,
                },
            )
            .await
        }
        Cmd::Export {
            format,
            snapshot,
            baseline,
            products,
            out,
        } => {
            let snapshot = load(&snapshot)?;
            let value = match format {
                ExportFormat::Sarif => {
                    let baseline = baseline.map(|p| load(&p)).transpose()?;
                    let d = baseline.as_ref().map(|old| diff(old, &snapshot));
                    adrenaline_core::export::sarif(&snapshot, d.as_ref())
                }
                ExportFormat::Cyclonedx => {
                    let knowledge = runner::Knowledge::load(&[], &products)?;
                    adrenaline_core::export::cyclonedx(
                        &snapshot,
                        &knowledge.products,
                        &Default::default(),
                    )
                }
            };
            write_json(out.as_deref(), &value)?;
            Ok(())
        }
        Cmd::Diff {
            old,
            new,
            json,
            fail_on,
            sarif,
        } => {
            let (old, new) = (load(&old)?, load(&new)?);
            let d = diff(&old, &new);
            if let Some(path) = &sarif {
                write_json(Some(path), &adrenaline_core::export::sarif(&new, Some(&d)))?;
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&d)?);
            } else {
                print_diff(&d);
            }
            if d.incomplete && fail_on.is_some() {
                std::process::exit(2);
            }
            if let (Some(level), Some(worst)) = (fail_on, d.worst_new()) {
                if worst >= Severity::from(level) {
                    std::process::exit(2);
                }
            }
            Ok(())
        }
    }
}

fn dependency_file(path: &std::path::Path) -> Result<String> {
    runner::read_bounded(path, adrenaline_core::dependencies::MAX_INPUT)
}

fn read_bounded(path: &std::path::Path, limit: usize) -> Result<String> {
    runner::read_bounded(path, limit)
}

/// Pretty JSON to `path`, or to standard output without one.
fn write_json(path: Option<&std::path::Path>, value: &serde_json::Value) -> Result<()> {
    let text = serde_json::to_string_pretty(value)?;
    match path {
        Some(path) => {
            std::fs::write(path, text).with_context(|| path.display().to_string())?;
            eprintln!("saved {}", path.display());
        }
        None => println!("{text}"),
    }
    Ok(())
}

fn load(p: &PathBuf) -> Result<Snapshot> {
    serde_json::from_str(&std::fs::read_to_string(p).with_context(|| p.display().to_string())?)
        .with_context(|| format!("{} is not a Adrenaline snapshot", p.display()))
}

async fn scan(a: ScanArgs) -> Result<()> {
    let target = Target::parse(&a.target, a.allow_private)?;
    let mut header_lines = a.headers.clone();
    if let Some(file) = &a.headers_file {
        header_lines.extend(
            runner::read_bounded(file, 64 * 1024)?
                .lines()
                .map(str::to_owned),
        );
    }
    let credentials = runner::ScanOptions {
        target: a.target.clone(),
        allow_private: a.allow_private,
        rate: a.rate,
        only: a.only.clone(),
        skip: a.skip.clone(),
        allow_intrusive: a.allow_intrusive,
        headers: runner::SecretLines(header_lines),
        auth_headers: Vec::new(),
    }
    .credentials(&target)?;
    if let Some(c) = &credentials {
        eprintln!(
            "authenticated requests to {} with: {}",
            target.web_start.as_deref().unwrap_or_default(),
            c.names().join(", ")
        );
    }
    let knowledge = runner::Knowledge::load(&a.advisories, &a.products)?;
    let modules = runner::modules(
        &a.only,
        &a.skip,
        &a.signature_files,
        &knowledge,
        a.allow_intrusive,
    )?;
    let intrusive: Vec<&str> = modules
        .iter()
        .map(|m| m.info())
        .filter(|i| i.impact == adrenaline_core::module::Impact::Intrusive)
        .map(|i| i.name)
        .collect();
    if !intrusive.is_empty() {
        eprintln!("intrusive modules enabled: {}", intrusive.join(", "));
    }
    let cancel = CancellationToken::new();
    let c = cancel.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            eprintln!("stopping…");
            c.cancel();
        }
    });
    let (tx, mut rx) = mpsc::unbounded_channel::<adrenaline_core::model::Stamped>();
    let json = a.json;
    let printer = tokio::spawn(async move {
        while let Some(e) = rx.recv().await {
            if json {
                println!("{}", serde_json::to_string(&e).unwrap_or_default());
            } else {
                print_event(&e.event);
            }
        }
    });
    let snap = runner::run(
        runner::Scan {
            target,
            allow_private: a.allow_private,
            rate: a.rate,
            modules,
            keys: runner::env_keys(),
            credentials,
        },
        cancel,
        tx,
    )
    .await;
    printer.await?;
    if !json {
        summary(&snap);
    }
    if let Some(out) = a.out {
        std::fs::write(&out, serde_json::to_string_pretty(&snap)?)
            .with_context(|| out.display().to_string())?;
        eprintln!("saved {}", out.display());
    }
    if let Some(path) = &a.sarif {
        write_json(Some(path), &adrenaline_core::export::sarif(&snap, None))?;
    }
    if let Some(path) = &a.cyclonedx {
        write_json(
            Some(path),
            &adrenaline_core::export::cyclonedx(&snap, &knowledge.products, &Default::default()),
        )?;
    }
    Ok(())
}

async fn serve(listen: SocketAddr, db: PathBuf, cfg: server::Config) -> Result<()> {
    anyhow::ensure!(
        listen.ip().is_loopback() || cfg.token.is_some(),
        "listening on {listen} needs --token (or ADRENALINE_TOKEN)"
    );
    let records = cfg.knowledge.advisories.len();
    let webhook = cfg.webhook.is_some();
    let app = server::app(
        db::Db::open(&db).with_context(|| db.display().to_string())?,
        cfg,
    );
    let listener = tokio::net::TcpListener::bind(listen).await?;
    eprintln!(
        "{} {} listening on http://{listen} · {records} advisory records loaded{}",
        adrenaline_core::PRODUCT,
        env!("CARGO_PKG_VERSION"),
        if webhook { " · webhook on" } else { "" }
    );
    axum::serve(listener, server::router(app))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

fn summary(s: &Snapshot) {
    let count = |sev| s.findings.iter().filter(|f| f.severity == sev).count();
    eprintln!(
        "\n{} assets, {} findings: {} critical, {} high, {} medium, {} low, {} info ({} s)",
        s.assets.len(),
        s.findings.len(),
        count(Severity::Critical),
        count(Severity::High),
        count(Severity::Medium),
        count(Severity::Low),
        count(Severity::Info),
        (s.finished - s.started).whole_seconds()
    );
}

fn print_event(e: &Event) {
    match e {
        Event::ModuleStarted { .. } | Event::Edge(_) | Event::Progress { .. } => {}
        Event::ModuleFinished {
            module, ok: true, ..
        } => eprintln!("✓ {module}"),
        Event::ModuleFinished { module, error, .. } => {
            eprintln!("✗ {module}: {}", error.as_deref().unwrap_or("failed"))
        }
        Event::Asset(a) => println!(
            "  {:<11} {}",
            format!("{:?}", a.kind).to_lowercase(),
            a.label
        ),
        Event::Finding(f) => println!(
            "! {:<8} {}  ({})",
            format!("{:?}", f.severity).to_lowercase(),
            f.title,
            f.asset.as_deref().unwrap_or("-")
        ),
        Event::Log { level, message } => eprintln!("{level}: {message}"),
    }
}

fn print_diff(d: &Diff) {
    if d.incomplete {
        println!("The newer scan was incomplete. Missing findings were not rechecked.");
    }
    if d.is_empty() {
        println!("no changes");
        return;
    }
    for a in &d.new_assets {
        println!(
            "+ {:<11} {}",
            format!("{:?}", a.kind).to_lowercase(),
            a.label
        );
    }
    for a in &d.gone_assets {
        println!(
            "- {:<11} {}",
            format!("{:?}", a.kind).to_lowercase(),
            a.label
        );
    }
    for c in &d.changed {
        println!("~ {} {}: {} → {}", c.asset, c.field, c.before, c.after);
    }
    for f in &d.new_findings {
        println!(
            "! new      {:<8} {}  ({})",
            format!("{:?}", f.severity).to_lowercase(),
            f.title,
            f.asset.as_deref().unwrap_or("-")
        );
    }
    for f in &d.resolved_findings {
        println!(
            "✓ resolved {:<8} {}  ({})",
            format!("{:?}", f.severity).to_lowercase(),
            f.title,
            f.asset.as_deref().unwrap_or("-")
        );
    }
    for f in &d.unverified_findings {
        println!(
            "? not rechecked {:<8} {}  ({})",
            format!("{:?}", f.severity).to_lowercase(),
            f.title,
            f.asset.as_deref().unwrap_or("-")
        );
    }
}
