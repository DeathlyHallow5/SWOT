# SWOT 3 (Rust rewrite) — work in progress

Branch `rust/m0-skeleton`.

## Stage 0 — done (2026-12-06)
- Standalone repo (detached from VHJ5TmV0/SWOT, old fork archived as SWOT-legacy-fork).
- Workspace: `crates/swot-core` (engine library) and `crates/swot` (CLI).
- `model.rs` assets, edges, findings and the event stream; `scope.rs` target parsing, SSRF guard and scope;
  `rate.rs` shared request budget with burst and cancellation; `module.rs` module trait, phases and the
  de-duplicating, scope-checked context; `engine.rs` phase-by-phase runner.
- CLI: `swot modules`, `swot scan <target> [--rate N] [--only a,b] [--json] [--allow-private]`.
- CI: fmt, clippy `-D warnings`, tests.

## Next: stage 1 — native scanners
DNS (records, resolution, AXFR check), certificate transparency, HTTP probe (title, status, headers,
redirects), TLS (certificate, expiry, protocols), security headers, tech fingerprints.

## Decisions
Rust backend (axum + SQLite) + Next.js static export embedded in one binary; Docker; native-only scanners
(no nuclei/zap/subfinder binaries); from hacknation: fingerprints+signatures, scan diff, safe port pipeline
(design only as inspiration, credit Vardagenkali/hacknation); new: attack-surface graph, HTML/PDF report,
API-key sources (Shodan, Censys, VirusTotal, SecurityTrails); UI en/ru/pl; README in 3 languages.
