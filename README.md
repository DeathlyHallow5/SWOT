# Adrenaline

[Русский](README.ru.md) · [Polski](README.pl.md)

Adrenaline is an attack-surface and vulnerability scanner for websites and APIs. The Rust CLI and embedded web dashboard show assets, configuration findings with evidence, known vulnerabilities of detected versions and changes between scans, and export SARIF and CycloneDX. Use Adrenaline on targets you own or are authorized to assess.

## Dashboard

![Overview with demo data](docs/overview.png)

![Scan findings with demo data](docs/scan.png)

## Run with Docker

Set a private `ADRENALINE_TOKEN` in your shell or copy `.env.example` to `.env` and set it there.

```sh
docker compose up --build -d
```

Open <http://127.0.0.1:8484> and enter the token under **Settings**. Scan history is stored in the `adrenaline-data` volume. Use `docker compose down` to stop the container.

## Run a release binary

Download and extract your platform's archive from [GitHub Releases](https://github.com/DeathlyHallow5/adrenaline/releases). Run the executable from its directory.

```sh
./adrenaline serve --db adrenaline.db
```

On Windows use `adrenaline.exe`. The dashboard is at <http://127.0.0.1:8484>. A non-loopback listen address requires a token.

## Scans and reports

The dashboard offers live events, an asset graph, findings with evidence, scan history and comparisons. Open a saved scan and choose **Download HTML report**. Open the downloaded file and use your browser's print dialog to save it as PDF.

```sh
./adrenaline modules
./adrenaline scan example.test --out scan.json
./adrenaline diff old.json scan.json --fail-on high
```

Replace `example.test` with an authorized target. Private addresses are blocked by default. For an isolated fixture, use `--allow-private --skip ports` and specify the fixture's HTTP URL including its port.

Scans also record accepted TLS versions, the preferred cipher suite and `security.txt` of every HTTPS service, and every finding carries a stable rule identifier.

Any saved scan exports as SARIF 2.1.0 (`--sarif`, `adrenaline export sarif`) for GitHub code scanning and IDEs, and as a CycloneDX 1.6 SBOM with VEX analysis from your manual review (`--cyclonedx`, `adrenaline export cyclonedx`). `adrenaline serve --webhook URL` reports new findings after each scan with identifiers and counts only. See [DEVELOPMENT.md](DEVELOPMENT.md#sarif-cyclonedx-and-the-webhook).

To scan a URL as a signed-in user, pass request headers with `--headers-file headers.txt` (one `Name: value` per line) or `--header "Authorization: Bearer …"`, or use the **Authentication headers** field in the dashboard. They are sent only to the origin of that URL; snapshots, the database and reports keep the header names only. See [DEVELOPMENT.md](DEVELOPMENT.md#authenticated-scanning).

To report known vulnerabilities of detected technology versions, pass local OSV records with `--advisories ./osv/` to `adrenaline scan` or `adrenaline serve`. `adrenaline advisories ./osv/` checks the files and lists the products they cover. These findings carry the advisory id, CVE, CWE and CVSS and are marked as tentative until verified. See [DEVELOPMENT.md](DEVELOPMENT.md#advisory-correlation).

## Build from source

Use Node.js 24 and current stable Rust. Build the dashboard before compiling the binary.

```sh
npm ci --prefix web
npm run build --prefix web
cargo build --locked --release -p adrenaline
cargo test --locked --workspace
```

## About

Adrenaline grew out of [SWOT (Smart Website OSINT Tool) by VHJ5TmV0](https://github.com/VHJ5TmV0/SWOT), which it started as a fork of in 2025. It has since been rewritten from scratch in Rust with its own engine, dashboard and data model and is maintained as an independent project; the name honours that origin. The previous Python-based SWOT 2 is available in [repository history](https://github.com/DeathlyHallow5/adrenaline/tree/047839a). Adrenaline uses its own SQLite database.

Licensed under GPL-3.0-or-later. The dashboard was inspired by Vardagenkali's Attack Surface Intelligence interface.
