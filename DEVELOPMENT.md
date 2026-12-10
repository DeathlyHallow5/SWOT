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

For frontend development, run the API with `cargo run -p adrenaline -- serve` and start the frontend with `npm run dev --prefix web`. The development server runs on port 3484 and forwards API calls to port 8484 by default. Set `ADRENALINE_API` to change the upstream.

For a release binary with the dashboard, build `web/out` before `cargo build --locked --release -p adrenaline`. The Dockerfile performs both steps. Pushing a version tag matching `v*` triggers the release workflow and publishes archives with SHA-256 checksums. Versions with a suffix, such as `v3.0.0-alpha.1`, are marked as prereleases.

## Offline assessment and optional AI

The **Assessment** tab on a saved scan accepts OpenAPI 3 JSON and a JSON array of observed
responses. It compares declared methods and paths with the observations and runs configuration
checks on successful responses. Relative path templates are matched against observed paths.
OpenAPI path-item references must be resolved before upload. The operation reads the uploaded
data without requesting paths or resolving references. Assessments live in the current page
session and can be exported to HTML. See the [control fixture](labs/web-headers/README.md).

Set `ADRENALINE_AI_MODEL` to a model available on your Ollama server to enable on-demand AI notes.
The optional `ADRENALINE_AI_URL` is the full Ollama chat endpoint. It defaults to
`http://127.0.0.1:11434/api/chat` for a native Adrenaline process. For Docker Compose, specify
an endpoint reachable from the Adrenaline container and recreate the service. Adrenaline sends IDs,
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
cargo build --locked -p adrenaline
node --test labs/web-headers/server.test.mjs labs/web-headers/scanner.test.mjs
```

## Offline dependency audit

Run `adrenaline dependencies Cargo.lock --advisories advisories.json --json --fail-on-match`
or open **Dependencies** in the dashboard. Supply a Cargo.lock, package-lock.json
(v2 or v3), or CycloneDX JSON inventory and an OSV advisory object or array. The implementation uses
only the supplied files. It does not update advisory data or contact registries.

For Cargo.lock, only packages from crates.io are eligible. For package-lock.json, entries
need a matching tarball URL from the public npm registry. Local links, bundled entries without
a registry URL, and alternate registry URLs count as skipped. For CycloneDX, use versioned
Cargo or npm PURLs such as `pkg:cargo/example@1.2.3` or `pkg:npm/%40scope/example@1.2.3`.
Each match identifies the package ecosystem.
The audit checks explicit versions and OSV SEMVER ranges (including fixed, inclusive last
affected, and limit events). Withdrawn advisories and unsupported ranges are not matched.
The output includes counts of skipped inventory entries and skipped ranges for matching
package names. A version match applies to inventory and does not establish runtime reachability.
See the [OSV schema](https://ossf.github.io/osv-schema/#evaluation).

For an observed HTTP response that is expected to be private, set `"private_response": true`
in the observations JSON. Adrenaline can then report an explicit public cache directive or positive
shared TTL. A public response without that privacy expectation does not produce this finding.

## Advisory correlation

The `advisories` module runs in the `correlate` phase after every other module. It reads
technology assets with a version (`nginx@1.18.0`, `jQuery@3.4.1`), maps the name to advisory
packages and compares the version with locally supplied OSV records. It sends no traffic.

```sh
adrenaline advisories ./osv/ --json
adrenaline scan example.test --advisories ./osv/ --out scan.json
adrenaline serve --advisories ./osv/ --advisories extra.json --products products.toml
```

`--advisories` accepts OSV JSON files (an object or an array) and directories, whose `.json`
files are read without descending into subdirectories. Each file is limited to 8 MiB. Records
whose id was already loaded are ignored. Withdrawn records never match. Explicit versions and
`SEMVER` ranges are evaluated as in the dependency audit; `ECOSYSTEM` ranges are evaluated when
their boundaries read as versions, approximating the ecosystem's ordering by semantic versioning.
Fingerprinted versions are read leniently: `v2.4` becomes `2.4.0` and a fourth component is dropped.

The built-in product map (`crates/adrenaline-core/advisories/products.toml`) links technology names to
packages in npm, PyPI, Packagist, Go and Maven. Pass `--products` with more `[[product]]` entries
to extend it. Every technology is additionally looked up in the private ecosystem `Adrenaline`, so a
record with `"package": {"ecosystem": "Adrenaline", "name": "nginx"}` matches the fingerprinted nginx
version directly. Use it for products that no public ecosystem tracks.

Each match becomes a finding with the record id, the first CVE alias, the first CWE, the CVSS v3
vector and the first HTTPS reference in `classification`, and `confidence: "tentative"`. Severity
comes from the CVSS v3.0/3.1 base score when the record has one, else from
`database_specific.severity`, else medium. The remediation names the smallest fixed version above
the matched one. Technology assets gain `advisories_checked` and a match count. In a diff or a
finding timeline, an advisory finding is resolved only when the newer scan carries that marker;
a scan without loaded records leaves it as not rechecked. See the
[advisory fixture](labs/advisories/README.md) and the
[vulnerability-scanner roadmap](docs/ROADMAP-VULN.ru.md).

## SARIF, CycloneDX and the webhook

Every saved scan exports as **SARIF 2.1.0** and as a **CycloneDX 1.6** SBOM. Pass `--sarif PATH`
and `--cyclonedx PATH` to `adrenaline scan`, `--sarif PATH` to `adrenaline diff`, or convert a snapshot later:

```sh
adrenaline export sarif scan.json --out scan.sarif
adrenaline export sarif new.json --baseline old.json --out changes.sarif
adrenaline export cyclonedx scan.json --out bom.cdx.json
adrenaline dependencies bom.cdx.json --advisories ./osv/records.json
```

In SARIF, one rule per rule identifier, one result per finding. Severity sets the level (`error`
for critical and high, `warning` for medium, `note` for low and info) and GitHub's
`security-severity`; confidence sets `rank` (25, 60, 100); the stable finding id is in
`partialFingerprints`. Locations are the web app or route URL, `dns:host` for names and a URN for
other assets. Evidence stays out of the log. With a baseline, results carry `baselineState`:
`new`, `unchanged`, `absent` for resolved findings, and `unchanged` plus
`properties.recheck = not_rechecked` for findings the newer scan could not recheck. The test suite
validates the output against the bundled official schema (`crates/adrenaline-core/schemas`).

In CycloneDX, technologies become components with a PURL when the product map knows the package,
web apps become services with their routes, `uses` edges become dependencies, and every finding
becomes a `vulnerabilities` entry with the advisory id or rule id, CVSS rating, CWE, recommendation
and an `analysis` block: `in_triage` without a review, `exploitable` for **Reviewed**,
`exploitable` with `response: will_not_fix` for **Risk accepted**, `false_positive` for **False
positive**, with the note as `detail`. The server applies stored reviews
(`GET /api/scans/{id}/export/cyclonedx`); the CLI exports `in_triage`. The SARIF endpoint is
`GET /api/scans/{id}/export/sarif[?against=ID]`. The dashboard has both as download buttons on a
saved scan.

`adrenaline serve --webhook https://hooks.example.test/adrenaline --webhook-secret S` (or `ADRENALINE_WEBHOOK_URL`
and `ADRENALINE_WEBHOOK_SECRET`) sends one POST after every finished scan that has new findings
compared with the previous finished scan of the target, or any findings for a first scan. The body
holds the scan metadata, severity counts, `against`, the counts of resolved and not-rechecked
findings and `new_findings` with id, rule, module, severity and title. No evidence, detail or
remediation text is sent. Headers: `X-ADRENALINE-Event: scan.finished` and, with a secret,
`X-ADRENALINE-Signature: sha256=<hex HMAC-SHA256 of the raw body>`. Ten-second timeout, redirects not
followed, no retries; failures are logged.

## Authenticated scanning

A scan of an http(s) URL target can carry request headers, so the crawl sees what a signed-in
client sees. Pass `--header "Name: value"` (repeatable) or `--headers-file headers.txt` with one
`Name: value` per line and `#` comments to `adrenaline scan`; the dashboard has an **Authentication
headers** field in the new-scan form, and `POST /api/scans` takes them as `headers`, an array of
lines. Prefer the file and the form: command-line arguments are visible in the process list.

```sh
printf 'Authorization: Bearer %s\n' "$TOKEN" > headers.txt
adrenaline scan https://app.example.test/ --headers-file headers.txt --out scan.json
```

The headers go only to the origin of the target URL, meaning the same scheme, host and port, and
only with the root probe and the route crawl. Subdomains, other ports, redirect targets, the CORS
probe, the `exposures`, `signatures`, `wellknown` and `tls` modules and third-party sources stay
anonymous. Redirects are recorded, never followed. A domain or IP target has no origin and refuses
headers. At most 16 headers of up to 8 KiB each are accepted; `Host`, `Content-Length`,
`Transfer-Encoding`, `Connection`, `User-Agent`, `Origin`, `Proxy-Authorization` and other
framing headers are rejected.

Values never leave the process: the snapshot records `authentication` with the origin and the
header names, the web app asset gains `authenticated` and `auth_headers`, crawled routes gain
`authenticated: true`, and the server stores and returns the scan options with `auth_headers`
(names) instead of `headers`. **Scan again** on an authenticated scan asks for the headers anew.
A protected route that answers 401 in a later anonymous scan is recorded as unavailable, so its
earlier findings are **not rechecked** rather than resolved. The fixture's `/account` route and the
end-to-end test in `labs/web-headers/scanner.test.mjs` cover both runs and check that the token
appears in no output. Login forms, session refresh and JavaScript execution are out of scope.

## Module impact levels

Every module declares an impact level. `passive` modules read third-party sources or the scan's
own graph and send nothing to the target. `safe` modules send ordinary client traffic: TCP
connects, GET requests to known paths, DNS lookups. `intrusive` modules could change state or
trip defences and run only with consent: `adrenaline scan --allow-intrusive`, or `adrenaline serve
--allow-intrusive` together with `allow_intrusive: true` in the scan request. Without consent an
intrusive module is left out, and naming one in `--only` is an error. No built-in module is
intrusive yet; the level exists so future checks join an existing consent model.

`adrenaline modules` and `GET /api/modules` list the level. A snapshot records `modules`, one entry per
module that ran, with its phase, impact and whether it finished without an error. `adrenaline diff` and
the finding timeline treat a finding whose module did not run, or failed, as not rechecked.
Snapshots without the list keep the previous per-module rules.

## Passive checks and rule identifiers

The `tls` module opens four handshakes per HTTPS origin, offering TLS 1.0, 1.1, 1.2 and 1.3 in
turn, and drops each connection after the ServerHello. It reports deprecated versions that were
accepted, a missing TLS 1.3 offer and a weak cipher preference when the server picks CBC, 3DES or
RSA key exchange although modern AEAD suites were offered first. The web app asset records
`tls_versions` and `tls_cipher`. The `wellknown` module fetches `/.well-known/security.txt` once
per origin and reports a missing file, a missing Contact or Expires, and an expired or unreadable
Expires. Both modules are `safe` and mark findings as `likely`.

The headers module now also checks `Referrer-Policy` and `Permissions-Policy` on HTML responses,
and the HTTP probe reports mixed content on HTTPS pages. Fingerprints read library versions from
versioned CDN paths such as `/lodash@4.17.21/` or `/moment.js/2.29.4/`.

Every finding has a stable rule identifier, read with `adrenaline_core::rules::rule_of`: the HTTP
observation's rule, the finding's own `rule`, or a mapping from module and title for snapshots
written before rules were stored. `adrenaline diff` and finding timelines key on it, so a reworded title
does not become a new finding. Add a rule to any new finding with `Finding::rule`.

## Sitemap, response contracts and rechecks

For an explicit crawl origin, Adrenaline reads `/sitemap.xml` as a URL-set within the existing request
and time budget. Same-origin sitemap entries and HTML links share the route queue. The dashboard
and HTML export identify how each route was discovered. Sitemap indexes, remote sitemaps and
queries are outside this version's coverage.

On a saved scan, load OpenAPI JSON in **Assessment**. Adrenaline compares an observed Content-Type
against the response for that status in the matching operation. It supports exact status codes,
status classes and default responses, and ignores Content-Type parameters such as charset.
Unresolved response references and responses without a usable observed media type are skipped.
A mismatch is an API contract finding. The crawler also records a specific Python traceback
pattern in observed plain-text 5xx responses while omitting the traceback itself from evidence.

Use **Scan again** from an earlier scan to open the result's **Changes** tab with that exact
baseline. Findings appear as still present, resolved or not rechecked, according to the new
snapshot and whether the relevant rule could be evaluated again.

## Finding history and coverage per rule

Open a finding in a saved scan to see its stable identifier and timeline. The identifier
uses the target, rule, named location and any rule-specific discriminator. The timeline
is derived from up to 100 retained snapshots for that target through the current scan.
Links on detections lead to the matching evidence card. Confirmed recurrence requires
a prior successful recheck. An unavailable route or partial scan cannot establish resolution.

Expand **Header checks** on a route in **Assessment** to see outcomes for CSP, framing,
MIME sniffing and cookie attributes. Results distinguish passed, finding, not applicable
and insufficient evidence. The HTML export includes these outcomes. Older snapshots
without rule outcomes still show their available route coverage.

## Manual finding review

Open a finding in a saved scan and choose a review status or leave a note. Adrenaline stores
manual review in SQLite under the stable finding identifier, so the same note is visible
in past and future occurrences of that finding. Filter saved scan findings by manual review status. The scanner's observations, evidence,
severity and automatic recheck history are independent of this review. A stale edit from
another tab is rejected, and the card can reload the latest saved review.

## CI coverage gate

Use `adrenaline coverage scan.json --json` to report coverage from a saved scan without sending
requests. Add `--openapi spec.json` to use declared OpenAPI operations as the denominator.
Without a contract, coverage is measured against known routes.

```sh
adrenaline coverage scan.json --openapi spec.json --min-percent 95 --require 'GET /health' --json
```

A configured gate exits with code 2 if the minimum is not met, a required route was not
checked, or the snapshot cannot establish that the scan finished. A percentage gate requires
a nonempty denominator. Use the exact route reported by Adrenaline for `--require`, including a
declared template such as `GET /items/{id}` when the report groups observations under it.
The JSON report includes the schema version, scope, counts, route details, missing requirements,
and gate result. Only the current snapshot and locally supplied specification are needed.

New snapshots record whether the scan reached the end. In the diff of an incomplete run,
missing findings remain unverified and missing assets are excluded from the removal list.
`adrenaline diff --fail-on` fails an incomplete run with exit code 2.
