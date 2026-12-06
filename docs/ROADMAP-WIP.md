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

## Stage 1 — done (2026-12-06)
Native scanners in `swot-core/src/scanners/`, all through the rate limiter and scope guard:
- `crtsh` — certificate transparency (passive);
- `dns-brute` — ~80 common names, wildcard-aware;
- `dns` — A/AAAA, CNAME, MX, NS, TXT; SPF and DMARC issues; dangling CNAME / subdomain takeover
  (21 providers); public names pointing to internal IPs;
- `http` — HTTP/HTTPS per host, pinned to admitted IPs, no redirect following: status, title, headers,
  ~40 technology fingerprints, TLS certificate (expired, expiring, self-signed, name mismatch, SAN names
  fed back as hosts), CORS reflection with credentials, missing HTTP→HTTPS redirect;
- `headers` — HSTS, CSP, framing, nosniff, version disclosure, cookie flags;
- `exposures` — .git, .env (values never stored), actuator/env, server-status, phpinfo, .DS_Store;
  content must match, so soft-404s do not count.
Checked against a local lab (`--allow-private`) and example.com.

## Next: stage 2 — ports and signatures
Safe port pipeline (top ports, connect scan, banner grab) and the signature format inspired by
hacknation (YAML: request, matchers, severity), admin-panel signatures, scan diff.

## Decisions
Rust backend (axum + SQLite) + Next.js static export embedded in one binary; Docker; native-only scanners
(no nuclei/zap/subfinder binaries); from hacknation: fingerprints+signatures, scan diff, safe port pipeline
(design only as inspiration, credit Vardagenkali/hacknation); new: attack-surface graph, HTML/PDF report,
API-key sources (Shodan, Censys, VirusTotal, SecurityTrails); UI en/ru/pl; README in 3 languages.
