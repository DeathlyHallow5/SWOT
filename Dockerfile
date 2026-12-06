FROM node:24-bookworm-slim AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
COPY --from=web /src/web/out/ web/out/
RUN cargo build --locked --release -p swot

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && groupadd --system swot && useradd --system --gid swot swot \
    && install -d -o swot -g swot /data \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/swot /usr/local/bin/swot
USER swot
WORKDIR /data
EXPOSE 8484
ENTRYPOINT ["swot"]
CMD ["serve", "--listen", "0.0.0.0:8484", "--db", "/data/swot.db"]
