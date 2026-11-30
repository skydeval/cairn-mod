# cairn container image.
#
# Build from the crate folder (cairn-mod/):
#   docker build -f deploy/Dockerfile -t cairn .
# or let deploy/docker-compose.yml build it.
#
# ---- builder ----
FROM rust:1.90-bookworm AS builder
WORKDIR /build
# kryphocron-lexicons' build script runs the proto-blue-codegen binary and
# fails without it on PATH; kryphocron's zstd-sys needs a C toolchain (the
# rust image ships gcc). Installed as its own layer so it caches.
RUN cargo install proto-blue-codegen --version "=0.3.3" --locked
# Everything the compile needs: the manifest and lock (the reproducibility
# contract), build.rs, the migrations (embedded by sqlx::migrate!), the
# committed lexicons, the UI's templates and static files (compiled in),
# and the sources. The test attribute crate is a path dev-dependency: cargo
# reads its manifest even for a release build.
COPY Cargo.toml Cargo.lock build.rs clippy.toml ./
COPY test-macros test-macros
COPY migrations migrations
COPY lexicons lexicons
COPY templates templates
COPY static static
COPY src src
# Cargo features to build with, separated by commas. Empty (the default)
# is the default build, from the committed lock. `umbrae` needs the Umbrae
# crates added to Cargo.toml first; the committed lock does not list them,
# so a build with features lets cargo add to the lock.
ARG CAIRN_FEATURES=""
RUN if [ -z "$CAIRN_FEATURES" ]; then \
      cargo build --release --locked --bin cairn; \
    else \
      cargo build --release --bin cairn --features "$CAIRN_FEATURES"; \
    fi

# ---- runtime ----
FROM debian:bookworm-slim
# ca-certificates: rustls needs a root store.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
# A fixed UID: cairn requires each key file to be owned by the effective
# UID and mode 0600, so the host-side `chown 1000:1000` of the key files
# stays valid across image releases.
#
# /var/lib/cairn/labeler-keys is the key directory ([labelers] key_dir),
# which cairn requires to be owned by its user and mode 0700. A new named
# volume mounted there takes this owner and mode from the image.
RUN useradd --system --uid 1000 --create-home \
      --home-dir /var/lib/cairn --shell /usr/sbin/nologin cairn \
    && chmod 0750 /var/lib/cairn \
    && install -d -o cairn -g cairn -m 0700 /var/lib/cairn/labeler-keys \
    && install -d -o cairn -g cairn -m 0700 /var/lib/cairn/config \
    && install -d -o cairn -g cairn -m 0755 /var/lib/cairn/proxy
# First-run setup: with no configuration file, `cairn serve` on an empty
# database serves the setup wizard, and writes the configuration and its
# keys into CAIRN_SETUP_DIR (a volume in the compose file). Every command
# reads that configuration when --config names no file.
# /var/lib/cairn/proxy is the folder cairn shares with the proxy (the
# compose file mounts one volume there and in the proxy's container, and
# sets CAIRN_PROXY_DIR to it).
ENV CAIRN_SETUP_DIR=/var/lib/cairn/config \
    CAIRN_KEY_DIR=/var/lib/cairn/labeler-keys
COPY --from=builder /build/target/release/cairn /usr/local/bin/cairn
# The entrypoint script; its mode is set here so it does not depend on the
# file's mode in the checkout.
COPY deploy/entrypoint.sh /usr/local/bin/cairn-entrypoint
RUN chmod 0755 /usr/local/bin/cairn-entrypoint
USER cairn
EXPOSE 8080
# The entrypoint runs `cairn migrate` (with the same `--config`, wherever it
# is given) before `cairn serve`, and starts serve only if the migrate exits
# 0; an older image on a database a newer one migrated therefore exits 70
# instead of serving. On an empty database it names CAIRN_OWNER, when set,
# as the owner. With no configuration file at all it starts serve directly,
# which serves the setup wizard. Every other command runs as given, so
# `docker compose run --rm cairn migrate` and `… cairn admin …` use the same
# image, user and mounts as the server.
ENTRYPOINT ["/usr/local/bin/cairn-entrypoint"]
CMD ["serve", "--listen", "0.0.0.0:8080"]
