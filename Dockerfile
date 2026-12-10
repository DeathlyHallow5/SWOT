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
RUN cargo build --locked --release -p adrenaline

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && groupadd --system adrenaline && useradd --system --gid adrenaline adrenaline \
    && install -d -o adrenaline -g adrenaline /data \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/adrenaline /usr/local/bin/adrenaline
USER adrenaline
WORKDIR /data
EXPOSE 8484
ENTRYPOINT ["adrenaline"]
CMD ["serve", "--listen", "0.0.0.0:8484", "--db", "/data/adrenaline.db"]
