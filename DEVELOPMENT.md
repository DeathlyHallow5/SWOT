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
