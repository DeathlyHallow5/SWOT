# Security policy

Adrenaline is a scanner: it sends requests to targets its operator chose. Please report problems in Adrenaline itself, not in targets you scanned with it.

## Supported versions

Only the latest release and the `main` branch receive fixes. Pre-releases (`-alpha`, `-beta`) are supported until the next pre-release.

## Reporting a vulnerability

Use [GitHub private vulnerability reporting](https://github.com/DeathlyHallow5/adrenaline/security/advisories/new) for anything that could affect operators or the systems they scan: scope-guard bypasses that send traffic outside the chosen target, SSRF through the server API, credential or token leaks into snapshots, events, reports or logs, path traversal in file inputs, and denial of service through crafted responses. Include the version, the command or request, and what you observed. Please do not open a public issue for these.

You can expect an acknowledgement within 7 days and a fix or a mitigation plan within 30 days for confirmed reports. Fixed issues are described in the release notes with credit to the reporter unless you prefer otherwise.

## Scope and expectations

- Scan only systems you own or have written permission to test. Adrenaline blocks private addresses by default and never follows redirects or sends credentials outside the origin you gave it; bugs in those guarantees are in scope.
- Advisory data (OSV), signatures and product maps are files you supply. Adrenaline does not download them and does not contact external databases during a scan.
- Secrets passed as authentication headers live in process memory for the duration of a scan. If you find them anywhere else, that is a vulnerability.
