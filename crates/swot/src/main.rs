//! `swot` command line.

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::sync::Arc;
use swot_core::model::{Event, Stamped};
use swot_core::{Ctx, Module, RateLimiter, Scope, Target, engine};
use time::OffsetDateTime;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use swot_core::scanners as modules;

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
    Scan {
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
        /// Print the event stream as JSON lines.
        #[arg(long)]
        json: bool,
    },
    /// List available modules.
    Modules,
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
                    "{:<14} {:<9} {}{}",
                    i.name,
                    format!("{:?}", i.phase).to_lowercase(),
                    i.description,
                    if i.active { "" } else { " (passive)" }
                );
            }
            Ok(())
        }
        Cmd::Scan {
            target,
            allow_private,
            rate,
            only,
            json,
        } => scan(&target, allow_private, rate, &only, json).await,
    }
}

async fn scan(
    raw: &str,
    allow_private: bool,
    rate: u32,
    only: &[String],
    json: bool,
) -> Result<()> {
    let target = Target::parse(raw, allow_private)?;
    let cancel = CancellationToken::new();
    let c = cancel.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            c.cancel();
        }
    });
    let modules: Vec<Arc<dyn Module>> = modules::all()
        .into_iter()
        .filter(|m| only.is_empty() || only.iter().any(|o| o == m.info().name))
        .collect();
    if modules.is_empty() {
        anyhow::bail!("no modules selected (see `swot modules`)");
    }
    let (tx, mut rx) = mpsc::unbounded_channel();
    let ctx = Ctx::new(
        Arc::new(Scope::new(target, allow_private)),
        Arc::new(RateLimiter::new(rate, rate.clamp(1, 10), cancel)),
        Default::default(),
        tx,
    );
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
                print_human(&event);
            }
        }
    });
    engine::run(&ctx, &modules).await;
    drop(ctx);
    printer.await?;
    Ok(())
}

fn print_human(e: &Event) {
    match e {
        Event::ModuleStarted { module } => eprintln!("· {module} started"),
        Event::ModuleFinished {
            module, ok: true, ..
        } => eprintln!("✓ {module}"),
        Event::ModuleFinished { module, error, .. } => {
            eprintln!("✗ {module}: {}", error.as_deref().unwrap_or("failed"))
        }
        Event::Asset(a) => println!("[{:?}] {}", a.kind, a.label),
        Event::Edge(_) | Event::Progress { .. } => {}
        Event::Finding(f) => println!(
            "[!] {:?} {}: {}",
            f.severity,
            f.title,
            f.asset.as_deref().unwrap_or("")
        ),
        Event::Log { level, message } => eprintln!("{level}: {message}"),
    }
}
