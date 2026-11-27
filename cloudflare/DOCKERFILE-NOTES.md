# Dockerfile / docker-compose patch notes (for integration)
#
# UPDATE 2026-11-27 (deploy): the top-level `Dockerfile` and
# `docker-compose.yml` NOW EXIST in `~/workspace/headscale-rs`, and
# `crates/headscale/src/main.rs` is a real CLI (`headscale serve
# --config <path>`, plus users/nodes/preauthkeys/routes/apikeys).
# The "neither file exists yet" / "main() is a stub" warnings below
# are STALE and are kept only as history — do not act on them.
# Current shape (verified 2026-11-27):
#   - Dockerfile is COPY-only: it assembles from the host-built
#     `target/release/headscale` (no builder stage, no RUN steps),
#     because this sandbox cannot execute containers and wrangler
#     builds with the local docker binary. Base is ubuntu:24.04
#     (already in the local daemon; the binary needs only GLIBC
#     <= 2.34; TLS uses bundled webpki roots, so no system CA store
#     is needed). Runtime runs as uid 1000; COPY --chown makes
#     /var/lib/headscale writable. Healthcheck is bash /dev/tcp
#     (no wget in the image).
#   - `docker/entrypoint.sh` EXISTS and is wired as ENTRYPOINT with
#     CMD ["serve"]; it renders config.yaml from env on first start.
#   - `docker build -t headscale-rs:latest .` passes (93.7 MB image,
#     verified via `docker export` inspection).

## 1. Dockerfile — required shape

### 1a. Multi-stage build, rust:1.99 builder

```dockerfile
# syntax=docker/dockerfile:1
FROM rust:1.99 AS builder
WORKDIR /build
# Copy manifests first so dependency compilation is cached across
# source-only changes.
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
RUN cargo build --release --locked
```

Notes:

- `--locked` (not `--offline`): the build machine running `docker
  build` / `wrangler deploy` has registry access; `--locked` pins
  the build to `Cargo.lock` without assuming vendored deps. If the
  deploy machine is offline, vendor the deps and switch to
  `--offline` — do not silently drop `--locked`.
- Build the workspace root package only; the binary is
  `target/release/headscale`. Do not `cargo install` — it would
  ignore the workspace layout.
- If the builder image's Debian release differs from the runtime
  image's (see 1b), the binary may fail to start with a glibc
  error. Check `cat /etc/os-release` in both images at integration
  time and keep them on the same release.

### 1b. Slim non-root runtime

```dockerfile
FROM debian:trixie-slim AS runtime
# ^^^ VERIFY against the builder's /etc/os-release at integration:
# rust:1.99's base must match this release (trixie vs bookworm).
# A mismatch is a runtime "GLIBC not found" failure, not a build error.
RUN groupadd -r headscale && useradd -r -g headscale -d /var/lib/headscale headscale \
    && mkdir -p /var/lib/headscale \
    && chown -R headscale:headscale /var/lib/headscale
# sqlite3 CLI is needed ONLY for the R2 backup procedure in
# cloudflare/README.md (online `.backup` of the live db). If the
# image must stay minimal, drop this line and do backups with the
# `headscale db backup` subcommand instead — but only if that
# subcommand exists (verify with `headscale --help`).
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl sqlite3 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /build/target/release/headscale /usr/local/bin/headscale
COPY config-example.yaml /var/lib/headscale/config.yaml.example
COPY docker/entrypoint.sh /usr/local/bin/headscale-entrypoint.sh
RUN chmod +x /usr/local/bin/headscale-entrypoint.sh
USER headscale
WORKDIR /var/lib/headscale
VOLUME ["/var/lib/headscale"]
EXPOSE 8080
EXPOSE 3478/udp
ENTRYPOINT ["/usr/local/bin/headscale-entrypoint.sh"]
CMD ["serve"]
```

Notes:

- **Non-root is mandatory**, not cosmetic: the container runs on a
  shared edge; it must never run as root. `USER headscale` must
  come *after* all `COPY`/`RUN` steps that need root.
- `ca-certificates` is required at runtime: the DERP map is fetched
  over HTTPS (`https://controlplane.tailscale.com/derpmap/default`)
  and OIDC is HTTPS. Without it, both fail with TLS errors.
- `curl` is for the `HEALTHCHECK` (1d) and for debugging inside the
  container (`wrangler containers ssh`); drop it only if the
  healthcheck is implemented another way.
- `VOLUME ["/var/lib/headscale"]` is the docker-compose persistence
  mechanism. It does **nothing** on Cloudflare Containers (there is
  no volume field in wrangler's container schema — see
  `cloudflare/README.md`); it is kept so the same image behaves
  correctly under compose.
- `EXPOSE 3478/udp` is for UDP-capable hosts (compose / VPS). It
  has no effect on Cloudflare (no UDP routing) and must not be read
  as "STUN is reachable on Cloudflare" — it is not.
- `config-example.yaml` is the sibling's config template (not yet
  written at the time of this note). The entrypoint (1c) renders the
  live `config.yaml` from it; the `.example` file must NOT be the
  live config, so a bad render can never corrupt the template.

### 1c. Entrypoint — render config.yaml from the environment

New file `docker/entrypoint.sh` (referenced by the Dockerfile
above). It must be POSIX `sh`, run as the `headscale` user, and do
exactly this:

```sh
#!/bin/sh
set -eu
# Render the live config from the template, honouring the env vars
# the Cloudflare Worker forwards (cloudflare/src/index.ts) and the
# compose environment (section 2). Defaults are the repo defaults
# from crates/headscale-core/src/config.rs.
CONFIG="${HEADSCALE_CONFIG:-/var/lib/headscale/config.yaml}"
TEMPLATE="/var/lib/headscale/config.yaml.example"
if [ ! -f "$CONFIG" ]; then
  cp "$TEMPLATE" "$CONFIG"
fi
# server_url is load-bearing (OIDC redirect + login page). The
# template ships with server_url: http://127.0.0.1:8080; replace it
# when HEADSCALE_SERVER_URL is set. Use a delimiter that cannot
# appear in a URL.
if [ -n "${HEADSCALE_SERVER_URL:-}" ]; then
  sed -i "s|^server_url:.*|server_url: $HEADSCALE_SERVER_URL|" "$CONFIG"
fi
# listen_addr must stay 0.0.0.0:8080 inside a container (the Worker /
# compose port mapping cannot reach 127.0.0.1).
if [ -n "${HEADSCALE_LISTEN_ADDR:-}" ]; then
  sed -i "s|^listen_addr:.*|listen_addr: $HEADSCALE_LISTEN_ADDR|" "$CONFIG"
fi
exec headscale serve --config "$CONFIG" "$@"
```

Notes:

- `exec` (not a bare call) so signals reach the binary and
  `docker stop` / container sleep work.
- Only `sed` lines that are present in the template; if the
  sibling's template uses different key names, adjust the patterns
  — do not add a second config mechanism.
- The `"$@"` passes through the Dockerfile `CMD ["serve"]` (or any
  management subcommand, e.g. `docker run … headscale users list`,
  if the CLI supports it).
- **Do not** put secrets in the entrypoint or the image. OIDC
  client secret etc. arrive as container env vars from Worker
  secrets (Cloudflare) or the compose `environment:` block (local).

### 1d. Healthcheck (optional but recommended)

```dockerfile
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/health || exit 1
```

`/health` returns `{"status":"ok"}` (see
`crates/headscale-control/src/handlers.rs`). This healthcheck is
ignored by Cloudflare Containers (no healthcheck field in the
wrangler container schema) but is used by compose (`depends_on:
condition: service_healthy` is not needed here — single service —
but `docker ps` health status is still useful).

## 2. docker-compose.yml — required shape

```yaml
services:
  headscale:
    build:
      context: .
      dockerfile: Dockerfile
    image: headscale-rs:latest
    container_name: headscale-rs
    restart: unless-stopped
    user: "headscale"
    ports:
      - "8080:8080"
      - "3478:3478/udp"
    environment:
      HEADSCALE_CONFIG: /var/lib/headscale/config.yaml
      HEADSCALE_LISTEN_ADDR: 0.0.0.0:8080
      # Local/dev only. For the Cloudflare deployment this value comes
      # from deploy.sh --domain; do NOT commit a production domain here.
      HEADSCALE_SERVER_URL: http://127.0.0.1:8080
    volumes:
      - headscale-data:/var/lib/headscale
    healthcheck:
      test: ["CMD", "curl", "-fsS", "http://127.0.0.1:8080/health"]
      interval: 30s
      timeout: 5s
      start_period: 10s
      retries: 3

volumes:
  headscale-data:
```

Notes:

- `user: "headscale"` must match the Dockerfile user; without it
  compose runs the container as root and the volume files end up
  root-owned, breaking the non-root image on the next start.
- The named volume `headscale-data` is the compose persistence
  mechanism for `/var/lib/headscale` (config, `db.sqlite`,
  `private.key`, `noise_private.key`). It has **no equivalent** in
  the Cloudflare deployment — see `cloudflare/README.md`
  ("SQLite persistence") for the R2 backup story that replaces it.
- `3478:3478/udp` only works where the host has public UDP ingress.
  It is correct for a local/VPS compose host and inert-but-harmless
  elsewhere.
- No `command:` override: the image's `ENTRYPOINT` + `CMD
  ["serve"]` already run the server. If the sibling's CLI needs
  extra flags (e.g. a metrics or gRPC flag), add them to the
  Dockerfile `CMD`, not here, so compose and Containers run the
  same command.

## 3. Integration checklist (coordinator)

- [ ] `docker build -t headscale-rs:latest .` passes from a clean
      checkout (no `target/` cache).
- [ ] `docker run --rm headscale-rs:latest --help` (or the CLI's
      help flag) shows the `serve` subcommand accepting `--config`;
      if not, fix the CMD/entrypoint per the ⚠️ note at the top.
- [ ] `docker compose up` → `curl localhost:8080/health` returns
      `{"status":"ok"}`; `curl localhost:8080/key` returns keys.
- [ ] Builder and runtime `/etc/os-release` match (no glibc
      mismatch).
- [ ] `docker compose down && docker compose up` preserves nodes:
      `db.sqlite` survives in the `headscale-data` volume.
- [ ] The image contains no secret: `docker history` / `grep -r`
      the image for tokens must come back clean.
- [ ] `cloudflare/wrangler.jsonc` still points at the same image:
      `image: "../Dockerfile"`, `image_build_context: ".."` —
      no change needed here unless the Dockerfile moves.
