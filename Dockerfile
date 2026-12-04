# The reference image: the core's own service binary (the core plus GitHub sync and the HTTP
# directory client), with the S3-compatible ship target, the store check and the stdio MCP server.
#
# Binaries, all from the `sharedcontext` crate, built with `--no-default-features` and the
# features `service,github,directory-http,s3` (`service` already turns `github` and
# `directory-http` on; they are written out so the list reads as what the image carries). The
# feature list is written out below, not a build argument, so a build of this file cannot add
# `dev-signer` (a test-only signer) or `dev-tools`.
# - `sharedcontext-service`: the tenant server (docs/runbook.md). It composes nothing beyond the
#   core: GitHub sync and the generic HTTP directory client (`directory.kind: "http"`, the open
#   contract `sharedcontext-directory/1`). A tracker section other than `github`, an enabled
#   `directory` section without `kind: "http"` and any part's section are refused (runbook §1).
# - `sharedcontext-store-check`: the store's offline check (runbook §7.4).
# - `ticket-mcp`: the MCP tools over stdio against a local store (`docker run -i … ticket-mcp`).
# The steward's tool (`sharedcontext-steward`) is not in the image: it holds the steward's own
# key, which never belongs on the server (runbook §2.2, §10). Install it with
# `cargo install sharedcontext`.
#
# Build from the repository root (the build needs the workspace manifest, its lock and crates/):
#
#   docker build -t sharedcontext:dev .
#
# Both bases are pinned by their multi-platform index digest. Taking a newer base is a change to
# this file with the new digest (`docker buildx imagetools inspect <name>:<tag>` prints it).
# No secret is read at build time and none is in the image: keys, tokens and credentials reach the
# container as the environment variables or files the config names.

# ── build ───────────────────────────────────────────────────────────────────────────────────────
FROM docker.io/library/rust:1.99-slim-bookworm@sha256:a24e292b4af7bdee351a31d3a6379972a5652f0ea22a1b6d6883324ac4f5097c AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN cargo build --release --locked -p sharedcontext \
        --no-default-features --features service,github,directory-http,s3 \
        --bin sharedcontext-service --bin sharedcontext-store-check --bin ticket-mcp \
 && for b in sharedcontext-service sharedcontext-store-check ticket-mcp; do \
        install -D -m 0755 "target/release/$b" "/out/bin/$b"; \
    done \
 && install -d /out/data

# ── runtime ─────────────────────────────────────────────────────────────────────────────────────
# glibc, libgcc and the CA roots (the object store, an issuer's JWKS and GitHub are HTTPS), no
# shell and no package manager. Same Debian release as the build stage, so the same glibc.
FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
COPY --from=build /out/bin/ /usr/local/bin/
COPY LICENSE-APACHE LICENSE-MIT /usr/share/doc/sharedcontext/
# data_dir (store/ and ops/), owned by the runtime user so a new named volume is writable
COPY --from=build --chown=10001:10001 /out/data /data
# Labels only: the release workflow passes the version, the commit, the repository URL and the
# commit time; a local build may leave them.
ARG VERSION=dev
ARG REVISION=unknown
ARG SOURCE=""
ARG CREATED=""
LABEL org.opencontainers.image.title="sharedcontext" \
      org.opencontainers.image.description="The sharedcontext reference service (core plus GitHub sync, s3 ship target), sharedcontext-store-check and ticket-mcp" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.source="${SOURCE}" \
      org.opencontainers.image.created="${CREATED}"
# A fixed non-root UID. The service writes only under /data (and a `local` ship target's dir), so
# it runs under a read-only root file system with a small writable /tmp.
USER 10001:10001
VOLUME ["/data"]
# `listen` in service.json; inside a container it must be off loopback ("0.0.0.0:7411"), which
# only `profile: production` allows, with an `auth` section (runbook §2.2, §4.3)
EXPOSE 7411
# SIGTERM: checkpoints, one last ship, close (runbook §1). The service is PID 1 and handles the
# signal itself; it starts no child process. Give it a grace period of 60 s (`docker stop -t 60`).
STOPSIGNAL SIGTERM
# No HEALTHCHECK: the image has no shell or HTTP client to run one. Probe GET /healthz (liveness)
# and GET /readyz (readiness) from the orchestrator (runbook §9.1).
# No entrypoint: another command names its binary (`docker run <image> sharedcontext-store-check …`).
ENTRYPOINT []
CMD ["sharedcontext-service", "--config", "/etc/sharedcontext/service.json"]
