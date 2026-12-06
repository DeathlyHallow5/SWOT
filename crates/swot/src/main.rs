//! `swot` command line.

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;
use std::sync::Arc;
use swot_core::diff::{Diff, Snapshot, diff};
use swot_core::model::{Event, Severity, Stamped};
use swot_core::scanners::{self as modules, signatures};
use swot_core::{Ctx, Module, RateLimiter, Scope, Target, engine};
use time::OffsetDateTime;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[derive(Parser)]
#[command(
    name = "swot",
    version,
    about = "Smart Website OSINT Tool: attack-surface reconnaissance for websites"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Scan one target (domain, IP or http(s) URL) you are authorised to test.
    Scan(ScanArgs),
    /// Compare two saved scans (`swot scan --out`).
    Diff {
        old: PathBuf,
        new: PathBuf,
        /// Print the difference as JSON.
        #[arg(long)]
        json: bool,
        /// Exit with status 2 if a new finding is at least this severe (for CI and cron).
        #[arg(long, value_enum)]
        fail_on: Option<Level>,
    },
    /// List available modules.
    Modules,
    /// Check a signature file and list its signatures (the built-in catalogue without a file).
    Signatures { file: Option<PathBuf> },
}

#[derive(Args)]
struct ScanArgs {
    target: String,
    /// Allow private and reserved addresses (your own lab only).
    #[arg(long)]
    allow_private: bool,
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
    /// Save the result as a snapshot for `swot diff`.
    #[arg(long, short)]
    out: Option<PathBuf>,
    /// Print the event stream as JSON lines.
    #[arg(long)]
    json: bool,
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
                    "{:<11} {:<9} {}{}",
                    i.name,
                    format!("{:?}", i.phase).to_lowercase(),
                    i.description,
                    if i.active { "" } else { " (passive)" }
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
        Cmd::Scan(a) => scan(a).await,
        Cmd::Diff {
            old,
            new,
            json,
            fail_on,
        } => {
            let d = diff(&load(&old)?, &load(&new)?);
            if json {
                println!("{}", serde_json::to_string_pretty(&d)?);
            } else {
                print_diff(&d);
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

fn load(p: &PathBuf) -> Result<Snapshot> {
    serde_json::from_str(&std::fs::read_to_string(p).with_context(|| p.display().to_string())?)
        .with_context(|| format!("{} is not a SWOT snapshot", p.display()))
}

fn build_modules(a: &ScanArgs) -> Result<Vec<Arc<dyn Module>>> {
    let mut sigs = signatures::builtin();
    for f in &a.signature_files {
        sigs.extend(
            signatures::parse(&std::fs::read_to_string(f)?)
                .with_context(|| f.display().to_string())?,
        );
    }
    let mut all = modules::all();
    all.retain(|m| m.info().name != "signatures");
    all.push(Arc::new(signatures::Signatures(sigs)));
    let names: Vec<&str> = all.iter().map(|m| m.info().name).collect();
    for n in a.only.iter().chain(&a.skip) {
        anyhow::ensure!(
            names.contains(&n.as_str()),
            "unknown module {n} (see `swot modules`)"
        );
    }
    all.retain(|m| {
        let n = m.info().name;
        (a.only.is_empty() || a.only.iter().any(|o| o == n)) && !a.skip.iter().any(|s| s == n)
    });
    anyhow::ensure!(!all.is_empty(), "no modules selected");
    Ok(all)
}

async fn scan(a: ScanArgs) -> Result<()> {
    let target = Target::parse(&a.target, a.allow_private)?;
    let modules = build_modules(&a)?;
    let cancel = CancellationToken::new();
    let c = cancel.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            eprintln!("stopping…");
            c.cancel();
        }
    });
    let (tx, mut rx) = mpsc::unbounded_channel();
    let ctx = Ctx::new(
        Arc::new(Scope::new(target.clone(), a.allow_private)),
        Arc::new(RateLimiter::new(a.rate, a.rate.clamp(1, 10), cancel)),
        Default::default(),
        tx,
    );
    let json = a.json;
    let printer = tokio::spawn(async move {
        let mut seq = 0;
        while let Some(event) = rx.recv().await {
            seq += 1;
            if json {
                let s = Stamped {
                    seq,
                    at: OffsetDateTime::now_utc(),
                    event,
                };
                println!("{}", serde_json::to_string(&s).unwrap_or_default());
            } else {
                print_event(&event);
            }
        }
    });
    let started = OffsetDateTime::now_utc();
    engine::run(&ctx, &modules).await;
    let snap =
        ctx.with_graph(|g| Snapshot::from_graph(target, started, OffsetDateTime::now_utc(), g));
    drop(ctx);
    printer.await?;
    if !json {
        summary(&snap);
    }
    if let Some(out) = a.out {
        std::fs::write(&out, serde_json::to_string_pretty(&snap)?)
            .with_context(|| out.display().to_string())?;
        eprintln!("saved {}", out.display());
    }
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
}
