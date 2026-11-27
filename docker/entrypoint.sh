#!/bin/sh
# headscale-rs container entrypoint.
#
# Renders /var/lib/headscale/config.yaml from environment on first
# start (when no config exists), or updates just server_url /
# listen_addr / base_domain in an existing config when the matching
# env vars are set. Idempotent: it NEVER touches private.key,
# noise_private.key, or db.sqlite — those are generated / owned by
# the binary on first start and must survive restarts.
#
# Env vars honoured (all optional, production defaults):
#   HEADSCALE_CONFIG        config path (default /var/lib/headscale/config.yaml)
#   HEADSCALE_SERVER_URL    public URL, e.g. https://headscale.gia.sh
#   HEADSCALE_LISTEN_ADDR   bind address inside the container (default 0.0.0.0:8080)
#   HEADSCALE_BASE_DOMAIN   MagicDNS suffix; MUST differ from the server host
#                           (default tail.gia.sh)
#   HEADSCALE_DB_PATH       sqlite path (default /var/lib/headscale/db.sqlite)
#   HEADSCALE_LOG_LEVEL     log level (default info)
set -eu

CONFIG="${HEADSCALE_CONFIG:-/var/lib/headscale/config.yaml}"
SERVER_URL="${HEADSCALE_SERVER_URL:-https://headscale.gia.sh}"
LISTEN_ADDR="${HEADSCALE_LISTEN_ADDR:-0.0.0.0:8080}"
BASE_DOMAIN="${HEADSCALE_BASE_DOMAIN:-tail.gia.sh}"
DB_PATH="${HEADSCALE_DB_PATH:-/var/lib/headscale/db.sqlite}"
LOG_LEVEL="${HEADSCALE_LOG_LEVEL:-info}"

render_config() {
  cat > "$CONFIG" <<YAML
# headscale-rs — rendered by docker/entrypoint.sh from environment.
# Regenerated only when this file is absent; to re-render, delete it
# (private.key / noise_private.key / db.sqlite are NOT touched).
server_url: $SERVER_URL
listen_addr: $LISTEN_ADDR
metrics_listen_addr: 127.0.0.1:9090
grpc_listen_addr: 127.0.0.1:50443
private_key_path: /var/lib/headscale/private.key
noise:
  private_key_path: /var/lib/headscale/noise_private.key
ip_prefixes:
  - 100.64.0.0/10
  - fd7a:115c:a1e0::/48
derp:
  server:
    enabled: false
    region_id: 999
    region_code: headscale
    region_name: Headscale Embedded DERP
    stun_listen_addr: 0.0.0.0:3478
  urls:
    - https://controlplane.tailscale.com/derpmap/default
  paths: []
  auto_update_enabled: true
  update_frequency: 24h
database:
  type: sqlite
  sqlite:
    path: $DB_PATH
dns:
  magic_dns: true
  base_domain: $BASE_DOMAIN
  nameservers: []
  extra_records: []
  override_local_dns: true
policy:
  mode: file
  path: ""
log:
  level: $LOG_LEVEL
  format: text
oidc:
  issuer: ""
  client_id: ""
  client_secret: ""
  scope:
    - openid
    - profile
    - email
  extra_params: {}
  allowed_domains: []
  allowed_users: []
  allowed_groups: []
  strip_email_domain: false
ephemeral_node_inactivity_timeout: 30m
disable_check_updates: true
YAML
}

# Replace one `key: ...` line in an existing config, only if the file
# is writable (a read-only bind-mount, e.g. docker-compose's
# ./config.yaml:/var/lib/headscale/config.yaml:ro, is left alone).
set_key() {
  _key="$1"; _val="$2"
  if [ -w "$CONFIG" ]; then
    # Use | as delimiter; URLs contain / and : but not |.
    sed -i "s|^${_key}:.*|${_key}: ${_val}|" "$CONFIG"
  fi
}

if [ ! -f "$CONFIG" ]; then
  echo "entrypoint: rendering $CONFIG (server_url=$SERVER_URL, base_domain=$BASE_DOMAIN)"
  render_config
else
  # Existing config: only refresh the deployment-specific values when
  # the operator explicitly set them in the environment.
  if [ -n "${HEADSCALE_SERVER_URL:-}" ]; then set_key "server_url" "$SERVER_URL"; fi
  if [ -n "${HEADSCALE_LISTEN_ADDR:-}" ]; then set_key "listen_addr" "$LISTEN_ADDR"; fi
  if [ -n "${HEADSCALE_BASE_DOMAIN:-}" ]; then set_key "  base_domain" "$BASE_DOMAIN"; fi
fi

# Seed database (Cloudflare bootstrap): on a FIRST start only — when
# no db.sqlite exists yet — copy the baked-in seed database into place.
# The seed (docker/seed.sqlite) contains NO users, nodes, or pre-auth
# keys; it holds exactly one API key, stored as a SHA-256 hash only
# (prefix hskey-ecbbae). Its plaintext was given to the operator at
# seed time and is NOT in the image. That API key is the admin path
# for creating the first user + pre-auth key over /api/v1, because
# there is no shell into a Cloudflare Container from this sandbox
# (`wrangler containers ssh` uses a raw WebSocket that the egress
# proxy breaks). Existing databases are NEVER overwritten.
SEED_DB="/usr/local/share/headscale/seed.sqlite"
if [ ! -f "$DB_PATH" ] && [ -f "$SEED_DB" ]; then
  echo "entrypoint: seeding $DB_PATH from $SEED_DB (first start only)"
  cp "$SEED_DB" "$DB_PATH"
  chmod 600 "$DB_PATH" 2>/dev/null || true
fi

# Default command is `serve`; any other args are passed to the CLI
# unchanged (e.g. `users list --config ...`).
if [ "$#" -eq 0 ] || [ "$1" = "serve" ]; then
  exec headscale serve --config "$CONFIG"
fi
exec headscale "$@"
