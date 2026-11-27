# headscale-rs — COPY-only image assembly.
#
# WHY NO BUILD STAGE: this image is assembled from a host-built binary
# (`cargo build --release -p headscale` on the build machine, or the
# release binary already in target/). Two reasons:
#   1. The Muse sandbox cannot execute containers at all (setns refused,
#      no CAP_NET_ADMIN/RAW, no cgroup delegation) — any Dockerfile RUN
#      step dies there. `docker build` in this sandbox only works for
#      COPY-only Dockerfiles (see ~/workspace/gia-os/agent/cloud/local-infra/README.md).
#   2. `wrangler deploy` / `wrangler containers build` build with the
#      LOCAL docker binary, so a RUN-heavy Dockerfile would also fail
#      on the deploy machine. The same image is what Cloudflare
#      Containers runs (see cloudflare/).
#
# Build it:
#   cargo build --release -p headscale   # host build first
#   docker build -t headscale-rs:latest .
# The .dockerignore keeps the build context small (target/ is excluded
# except target/release/headscale).
#
# Runtime: ubuntu:24.04. Chosen over debian:bookworm-slim for two
# verified reasons (2026-11-27):
#   - It is already present in the local daemon (docker pull of a new
#     base currently fails through the egress proxy with EOF retries),
#     and the binary only needs GLIBC <= 2.34, so either base works.
#   - It ships bash (used by the /dev/tcp healthcheck). It ships NO
#     system CA store and no wget/curl/sqlite3 — that is fine: the
#     binary's reqwest is built with rustls-tls + webpki-roots (see
#     Cargo.lock: webpki-roots 1.0.12, no rustls-native-certs), so TLS
#     verification uses bundled Mozilla roots, not /etc/ssl/certs.
FROM ubuntu:24.04
COPY --chown=1000:1000 target/release/headscale /usr/local/bin/headscale
COPY --chown=1000:1000 docker/entrypoint.sh /usr/local/bin/headscale-entrypoint.sh
COPY --chown=1000:1000 config-example.yaml /var/lib/headscale/config.yaml.example
# Seed database for first-start bootstrap (see docker/entrypoint.sh):
# one API key, SHA-256 hash only — no users, nodes, or pre-auth keys.
COPY --chown=1000:1000 docker/seed.sqlite /usr/local/share/headscale/seed.sqlite
USER 1000
WORKDIR /var/lib/headscale
VOLUME ["/var/lib/headscale"]
EXPOSE 8080 3478/udp
# TCP-connect liveness check (no wget/curl in the image; ignored by
# Cloudflare Containers, used by docker-compose).
HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
  CMD ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/8080"]
ENTRYPOINT ["/usr/local/bin/headscale-entrypoint.sh"]
CMD ["serve"]
