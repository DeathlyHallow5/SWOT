## What changes

## Why it is safe

- [ ] No module changes target state or guesses credentials; new active checks declare an impact level
- [ ] No network lookups to external databases during a scan
- [ ] Secrets cannot reach snapshots, events, SQLite, reports or logs

## Checks

- [ ] `cargo fmt`, `cargo clippy -D warnings`, `cargo test` pass
- [ ] Fixture tests pass (`node --test labs/web-headers/*.test.mjs`)
- [ ] Dashboard builds and lints; new strings exist in en, ru and pl
- [ ] Docs updated (`DEVELOPMENT.md`, READMEs, roadmap where relevant)
