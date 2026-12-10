# Contributing

Thank you for considering a contribution. Adrenaline is small enough that most changes fit in one pull request; this page covers what a good one looks like.

## Ground rules

- **Traffic stays predictable.** A module never changes the target's state or guesses credentials. New active checks declare an impact level (`passive`, `safe` or `intrusive`); intrusive checks run only behind the existing consent flag.
- **Knowledge is local.** Advisories, signatures and product maps come from files the operator supplies. Do not add network lookups to external databases during a scan.
- **No external engines.** Every request is made by Adrenaline through the shared rate limiter and scope guard.
- **Evidence travels with findings.** A finding carries a stable rule identifier (`Finding::rule`), a confidence and, where it applies, the observation that produced it.
- **Secrets never reach results.** Header values, API keys and tokens must not appear in snapshots, events, SQLite, reports or logs. Tests for new features that touch credentials should assert this.

## Before you open a pull request

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --locked -p adrenaline
node --test labs/web-headers/server.test.mjs labs/web-headers/scanner.test.mjs
npm ci --prefix web && npm run build --prefix web && npm run lint --prefix web
```

CI runs the same commands. The fixture tests exercise the real CLI against a synthetic HTTP server, so a new scanner or export format usually deserves a scenario there as well as unit tests.

## What to include

- A short description of the behaviour change and why it is safe under the rules above.
- Documentation: `DEVELOPMENT.md` for operator-facing switches, the roadmap in `docs/` when a stage is affected, and the three READMEs (English, Russian, Polish) when the user-visible surface changes. Dashboard strings go into `web/src/lib/i18n.tsx` in all three languages.
- Tests for new rules, including a negative case that shows the rule stays quiet on a correct response.

## Reporting bugs and ideas

Open an issue with the version (`adrenaline --version`), the command or request, and what you expected. For anything security-sensitive, follow [SECURITY.md](SECURITY.md) instead of a public issue.

By contributing you agree that your work is licensed under GPL-3.0-or-later, like the rest of the project.
