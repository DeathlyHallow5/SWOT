# SWOT 3 (Rust rewrite) — paused 2026-12-06

Branch `rust/m0-skeleton`. Stage 0 of 6, work in progress — does NOT compile yet.

Done: standalone repo (detached from VHJ5TmV0/SWOT, old fork archived as SWOT-legacy-fork);
workspace `Cargo.toml`; `crates/swot-core`: `model.rs` (Asset/Edge/Finding/Event), `scope.rs` (target parsing, SSRF guard, scope, tests).
Next: `rate.rs` (token bucket + stop), `module.rs` (Module trait, phases, Ctx), `crates/swot` CLI, CI, then stage 1 scanners.

Decisions: Rust backend (axum + SQLite) + Next.js static export embedded in one binary; Docker; native-only scanners
(no nuclei/zap/subfinder binaries); from hacknation: fingerprints+signatures, scan diff, safe port pipeline
(design only as inspiration, credit Vardagenkali/hacknation); new: attack-surface graph, HTML/PDF report,
API-key sources (Shodan, Censys, VirusTotal, SecurityTrails); UI en/ru/pl; README in 3 languages.
