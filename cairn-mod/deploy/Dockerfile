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
RUN cargo build --release --locked --bin cairn

# ---- runtime ----
FROM debian:bookworm-slim
# ca-certificates: rustls needs a root store.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
# A fixed UID: the signing-key loader requires the key file to be owned by
# the effective UID and mode 0600, so the host-side `chown 1000:1000` of the
# key files stays valid across image releases.
RUN useradd --system --uid 1000 --create-home \
      --home-dir /var/lib/cairn --shell /usr/sbin/nologin cairn \
    && chmod 0750 /var/lib/cairn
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
# instead of serving. Every other command runs as given, so
# `docker compose run --rm cairn migrate` and `… cairn admin …` use the same
# image, user and mounts as the server.
ENTRYPOINT ["/usr/local/bin/cairn-entrypoint"]
CMD ["serve", "--listen", "0.0.0.0:8080"]
