# SWOT 3 development milestones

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

## Stage 2 — done (2026-12-06)
- New `ports` phase between resolve and probe. `ports`: TCP connect scan of 57 common ports on admitted IPs
  only (scope re-checked per connection, shared rate budget), banner read, exposure findings (container
  APIs, databases, remote desktop, file sharing, clear-text protocols). `http` also probes web services
  found on non-standard ports.
- `signatures`: TOML catalogue (`crates/swot-core/signatures/default.toml`, 28 signatures: admin panels,
  open Elasticsearch, Prometheus, API docs, GraphQL, directory listing, Django/Laravel debug), versions
  extracted by regex, user files via `--signatures`; `swot signatures [file]` validates a file.
  Format inspired by Vardagenkali/hacknation.
- Snapshots and diff: `swot scan -o scan.json`, `swot diff old.json new.json [--json] [--fail-on high]`
  (new / gone assets, changed status, title, versions, banners, certificates; new and resolved findings).

## Stage 3 — done (2026-12-06)
- `swot serve [--listen 127.0.0.1:8484] [--db swot.db] [--allow-private] [--max-rate 100] [--token]`:
  axum API over SQLite (scans, event log, snapshots, settings). Non-loopback listen requires a token
  (bearer or `?token=`); private targets only if the server allows them.
- API: `GET /api/health`, `GET /api/modules`, `GET|POST /api/scans`, `GET|DELETE /api/scans/{id}`,
  `POST /api/scans/{id}/cancel`, `GET /api/scans/{id}/events` (SSE: replay from `after` /
  `Last-Event-ID`, then live, then `end`), `GET /api/scans/{id}/diff[?against=]` (default: previous
  finished scan of the target), `GET /api/targets`, `GET|PUT /api/settings` (keys masked on read).
- Passive sources with API keys: shodan, securitytrails, virustotal, censys (`API_ID:SECRET`). Keys from
  `SWOT_<NAME>_KEY` or server settings; never stored in results.
- Shared runner for CLI and server.

## Stage 4 — dashboard
Next.js static export embedded in the binary: targets, live scan view, attack-surface graph,
findings with filters, diff view, settings; en/ru/pl. Design inspired by Vardagenkali/hacknation.

## Stages 5–6 — reports and packaging
Saved scans export a standalone HTML report, printable to PDF. The Docker image embeds the dashboard,
and the tag workflow builds release binaries for Linux, macOS and Windows.

## Decisions
Rust backend (axum + SQLite) + Next.js static export embedded in one binary; Docker; native-only scanners
(no nuclei/zap/subfinder binaries); from hacknation: fingerprints+signatures, scan diff, safe port pipeline
(design only as inspiration, credit Vardagenkali/hacknation); new: attack-surface graph, HTML/PDF report,
API-key sources (Shodan, Censys, VirusTotal, SecurityTrails); UI en/ru/pl; README in 3 languages.
