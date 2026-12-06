# Development

Use Node.js 24 and current stable Rust.

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
npm ci --prefix web
npm run build --prefix web
npm run lint --prefix web
```

For frontend development, run the API with `cargo run -p swot -- serve` and start the frontend with `npm run dev --prefix web`. The development server runs on port 3484 and forwards API calls to port 8484 by default. Set `SWOT_API` to change the upstream.

For a release binary with the dashboard, build `web/out` before `cargo build --locked --release -p swot`. The Dockerfile performs both steps. Pushing a version tag matching `v*` triggers the release workflow and publishes archives with SHA-256 checksums. Versions with a suffix, such as `v3.0.0-alpha.1`, are marked as prereleases.

## Offline assessment and optional AI

The **Assessment** tab on a saved scan accepts OpenAPI 3 JSON and a JSON array of observed
responses. It compares declared methods and paths with the observations and runs configuration
checks on successful responses. Relative path templates are matched against observed paths.
OpenAPI path-item references must be resolved before upload. The operation reads the uploaded
data without requesting paths or resolving references. Assessments live in the current page
session and can be exported to HTML. See the [control fixture](labs/web-headers/README.md).

Set `SWOT_AI_MODEL` to a model available on your Ollama server to enable on-demand AI notes.
The optional `SWOT_AI_URL` is the full Ollama chat endpoint. It defaults to
`http://127.0.0.1:11434/api/chat` for a native SWOT process. For Docker Compose, specify
an endpoint reachable from the SWOT container and recreate the service. SWOT sends IDs,
rule identifiers, severity and coverage or change counts. It does not send routes, HTTP
traffic, asset names or free-text evidence to the model. The same assessment works offline
with AI turned off.

## Route coverage in a normal scan

Give the HTTP module an explicit URL without a query string to start route discovery.
The crawler follows ordinary HTML links and eligible redirects within the original scheme,
host, and port, using the IP admitted by the scan. The per-origin limit is 32 additional
requests, 64 recorded routes, two navigation levels and 20 seconds. Links to other origins
and links with queries are excluded. Crawling uses GET without executing page scripts,
submitting forms or fetching an OpenAPI document's declared operations automatically.

A route is **checked** after the headers module evaluates its response. A successful response
without that module is **observed**. Other responses or skipped routes have a status and
reason where available. Imported OpenAPI can be compared with the observations of the saved
scan. Without OpenAPI, the coverage count is for known routes. The report includes recorded
coverage. The diff marks prior structured findings **not rechecked** when the applicable
response was not checked again.

The CI fixture calls the real CLI and verifies against paired control pages.

```sh
cargo build --locked -p swot
node --test labs/web-headers/server.test.mjs labs/web-headers/scanner.test.mjs
```

## Offline dependency audit

Run `swot dependencies Cargo.lock --advisories advisories.json --json --fail-on-match`
or open **Dependency audit** inside **Assessment** on a saved scan. Supply a Cargo.lock
or CycloneDX JSON inventory and an OSV advisory object or array. The implementation uses
only the supplied files. It does not update advisory data or contact registries.

For Cargo.lock, only packages from crates.io are eligible. For CycloneDX, supply Cargo
components identified by unqualified versioned PURLs such as `pkg:cargo/example@1.2.3`.
The audit checks explicit versions and OSV SEMVER ranges (including fixed, inclusive last
affected, and limit events). Withdrawn advisories and unsupported ranges are not matched.
The output includes counts of skipped inventory entries and skipped ranges for matching
package names. A version match applies to inventory and does not establish runtime reachability.
See the [OSV schema](https://ossf.github.io/osv-schema/#evaluation).

For an observed HTTP response that is expected to be private, set `"private_response": true`
in the observations JSON. SWOT can then report an explicit public cache directive or positive
shared TTL. A public response without that privacy expectation does not produce this finding.
