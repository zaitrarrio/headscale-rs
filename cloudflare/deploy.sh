#!/usr/bin/env bash
# deploy.sh — build, push, and deploy headscale-rs to Cloudflare Containers.
#
#   ./deploy.sh --account-id <id> --domain <headscale.example.com> \
#       [--image <name:tag>] --confirm
#
# WHAT IT DOES (in order)
#   0. Ensure the release binary exists (cargo build --release if
#      target/release/headscale is missing — the Dockerfile is
#      COPY-only and assembles from that host-built binary, because
#      the sandbox cannot execute containers; see ../Dockerfile).
#   1. `docker build` the repo-root Dockerfile (local build check).
#   2. `wrangler containers push` the image to the Cloudflare registry.
#   3. `wrangler deploy` the Worker + container from wrangler.jsonc,
#      passing --var HEADSCALE_SERVER_URL and --route for the domain.
#
# WHAT IT NEVER DOES
#   - Deploy without an explicit `--confirm` flag. Without it the script
#     prints what it WOULD do and exits 1. There is no default deploy.
#   - Read, print, or store any token. Auth goes through cf-wrangler
#     (see below), which loads the stored Cloudflare token surrogate
#     in-memory and passes it to wrangler as CLOUDFLARE_API_TOKEN.
#     Never pass a token as an argument, env var in a file, or stdin
#     here — `wrangler secret put` reads secrets from stdin separately.
#
# AUTH (cf-wrangler pattern, per ~/AGENTS.md)
#   All wrangler calls go through:
#     ~/workspace/custom-connectors/custom.legacy-cloudflare/bin/cf-wrangler
#   That helper loads the stored custom.cloudflare credential in-memory
#   and sets CLOUDFLARE_API_TOKEN for the wrangler child only; stdin
#   passes through untouched. If it is missing, this script fails
#   before doing anything.
#
# PREREQUISITES (checked up front, with a clear error if absent)
#   - docker (to build the image; not present in the sandbox VM)
#   - node / npx (cf-wrangler shells out to `npx wrangler`)
#   - cf-wrangler (see above)
#   - ../Dockerfile must exist (owned by the server sibling agent)
#   - a Cloudflare account on the Workers Paid plan (Containers are
#     not available on the free plan) and a domain whose DNS zone is
#     on Cloudflare (for --route).
#
# STATUS: DEPLOYED 2026-11-27 to headscale.gia.sh (Maximal account)
# by user direction. Do not run with --confirm without the user's
# approval for the domain/account/spend.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CF_WRANGLER="${CF_WRANGLER:-$HOME/workspace/custom-connectors/custom.legacy-cloudflare/bin/cf-wrangler}"

ACCOUNT_ID=""
DOMAIN=""
IMAGE="headscale-rs:latest"
CONFIRM=0

usage() {
	cat <<'EOF'
Usage:
  deploy.sh --account-id <cloudflare-account-id> --domain <headscale.example.com> [--image <name:tag>] --confirm

Arguments:
  --account-id <id>   Cloudflare account ID (also: CLOUDFLARE_ACCOUNT_ID env).
                      Never paste a token here — this is the account ID only.
  --domain <host>     Public hostname for the control plane, e.g. headscale.example.com.
                      No scheme (no https://), no trailing slash. The zone must
                      already be on Cloudflare; used for HEADSCALE_SERVER_URL and
                      the --route attached at deploy time.
  --image <name:tag>  Local image tag to build/push. Default: headscale-rs:latest.
  --confirm           REQUIRED. Without it, this script only prints the plan
                      and exits 1 — it never deploys on its own.
  --help              Print this usage and exit 0.

Environment:
  CF_WRANGLER         Path to the cf-wrangler helper (default:
                      ~/workspace/custom-connectors/custom.legacy-cloudflare/bin/cf-wrangler).
                      It loads the stored Cloudflare token in-memory; no token
                      is ever read from argv, files, or this script.

Examples:
  # Dry plan (no --confirm): prints the plan, deploys nothing.
  ./deploy.sh --account-id 00000000000000000000000000000000 --domain headscale.example.com
  # Real deploy (only after the user approves domain/account/billing):
  ./deploy.sh --account-id 00000000000000000000000000000000 --domain headscale.example.com --confirm
EOF
}

fail() { echo "deploy.sh: ERROR: $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
	case "$1" in
		--account-id) [[ $# -ge 2 ]] || fail "--account-id needs a value"; ACCOUNT_ID="$2"; shift 2 ;;
		--domain) [[ $# -ge 2 ]] || fail "--domain needs a value"; DOMAIN="$2"; shift 2 ;;
		--image) [[ $# -ge 2 ]] || fail "--image needs a value"; IMAGE="$2"; shift 2 ;;
		--confirm) CONFIRM=1; shift ;;
		--help|-h) usage; exit 0 ;;
		*) fail "unknown argument: $1 (see --help)" ;;
	esac
done

# --account-id may also come from the environment; the flag wins.
if [[ -z "$ACCOUNT_ID" ]]; then
	ACCOUNT_ID="${CLOUDFLARE_ACCOUNT_ID:-}"
fi

[[ -n "$ACCOUNT_ID" ]] || { usage >&2; fail "--account-id is required (or set CLOUDFLARE_ACCOUNT_ID)"; }
[[ -n "$DOMAIN" ]] || { usage >&2; fail "--domain is required"; }
# Bare hostname only: no scheme, no path, no trailing slash.
case "$DOMAIN" in
	*://*|*/*) fail "--domain must be a bare hostname, e.g. headscale.example.com (got: $DOMAIN)" ;;
esac
[[ "$DOMAIN" == *.* ]] || fail "--domain must be a fully-qualified hostname (got: $DOMAIN)"

echo "deploy.sh: plan (NOT deployed yet)"
echo "  account-id : $ACCOUNT_ID"
echo "  domain     : $DOMAIN  (server_url https://$DOMAIN)"
echo "  image      : $IMAGE"
echo "  config     : $SCRIPT_DIR/wrangler.jsonc"
echo "  wrangler   : via $CF_WRANGLER"

# Confirm gate BEFORE the prerequisite checks, so a dry plan run works
# on any machine (no docker / Dockerfile needed just to see the plan).
if [[ "$CONFIRM" -ne 1 ]]; then
	echo "deploy.sh: --confirm NOT given — refusing to deploy. Re-run with --confirm to proceed."
	exit 1
fi

echo "deploy.sh: --confirm given. Proceeding."
export CLOUDFLARE_ACCOUNT_ID="$ACCOUNT_ID"

# --- prerequisites: fail clearly, before any build/push/deploy -------
command -v docker >/dev/null 2>&1 || fail "docker is not on PATH — install Docker to build the image"
command -v npx >/dev/null 2>&1 || fail "npx is not on PATH — install Node.js (cf-wrangler shells out to 'npx wrangler')"
[[ -x "$CF_WRANGLER" ]] || fail "cf-wrangler not found or not executable at $CF_WRANGLER — set CF_WRANGLER to its path"
[[ -f "$REPO_ROOT/Dockerfile" ]] || fail "Dockerfile not found at $REPO_ROOT/Dockerfile — the server Dockerfile is not written yet"
[[ -f "$SCRIPT_DIR/wrangler.jsonc" ]] || fail "wrangler.jsonc not found at $SCRIPT_DIR/wrangler.jsonc"

# --- 0. DNS record: a Worker route alone does NOT create one. -------
# Without a DNS record the hostname is NXDOMAIN on the public internet
# and the route never receives traffic (verified 2026-11-27: the first
# deploy answered only after a proxied A record was added by hand).
# Create a proxied A record to 192.0.2.1 — Cloudflare's documented
# placeholder address for Worker-routed hostnames — if none exists.
# Needs the `cf` API helper; if it is missing, warn and continue (the
# record must then be created by hand in the dashboard).
CF_CLI="${CF_CLI:-$HOME/workspace/custom-connectors/custom.legacy-cloudflare/bin/cf}"
ZONE="${DOMAIN#*.}"
if [[ -x "$CF_CLI" ]]; then
	export PYTHONPATH="/opt/muse/skills/custom-connector-setup/bin${PYTHONPATH:+:$PYTHONPATH}"
	ZONE_ID="$( "$CF_CLI" GET "/client/v4/zones?name=$ZONE" 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["result"][0]["id"] if d.get("result") else "")' 2>/dev/null || true )"
	if [[ -n "$ZONE_ID" ]]; then
		EXISTING="$( "$CF_CLI" GET "/client/v4/zones/$ZONE_ID/dns_records?name=$DOMAIN" 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print(len(d.get("result",[])))' 2>/dev/null || true )"
		if [[ "$EXISTING" == "0" ]]; then
			echo "deploy.sh: creating proxied DNS A record $DOMAIN -> 192.0.2.1 (zone $ZONE_ID)"
			"$CF_CLI" POST "/client/v4/zones/$ZONE_ID/dns_records" --data "{\"type\":\"A\",\"name\":\"${DOMAIN%%.*}\",\"content\":\"192.0.2.1\",\"proxied\":true,\"ttl\":1,\"comment\":\"headscale-rs Worker route placeholder\"}" >/dev/null || fail "failed to create DNS record for $DOMAIN"
		else
			echo "deploy.sh: DNS record for $DOMAIN already exists ($EXISTING record(s))"
		fi
	else
		echo "deploy.sh: WARNING: zone $ZONE not found via API — skipping DNS creation; create a proxied A record for $DOMAIN by hand" >&2
	fi
else
	echo "deploy.sh: WARNING: cf helper not found at $CF_CLI — skipping DNS creation; create a proxied A record for $DOMAIN by hand" >&2
fi

# 0. Release binary — the Dockerfile is COPY-only (it assembles from
#    the host-built binary; the sandbox cannot execute containers).
#    Rebuild it if it is missing (offline; the workspace is cached).
if [[ ! -x "$REPO_ROOT/target/release/headscale" ]]; then
	echo "deploy.sh: [0/3] release binary missing — cargo build --release -p headscale ..."
	export PATH="$HOME/.cargo/bin:$PATH"
	(cd "$REPO_ROOT" && cargo build --offline --release -p headscale)
fi

# 1. Local build — fails fast if the Dockerfile / image assembly is
#    broken, before any Cloudflare call is made.
echo "deploy.sh: [1/3] docker build -t $IMAGE ..."
docker build -t "$IMAGE" -f "$REPO_ROOT/Dockerfile" "$REPO_ROOT"

# 2. Push the locally built image to the Cloudflare managed registry,
#    then pin wrangler.jsonc to the pushed image DIGEST. Cloudflare
#    Containers reject `:latest` ("Latest tags are not allowed on
#    images", verified 2026-11-27), so the config must reference the
#    image by digest — a plain tag is not enough.
echo "deploy.sh: [2/3] wrangler containers push $IMAGE ..."
PUSH_OUT="$("$CF_WRANGLER" --cwd "$SCRIPT_DIR" containers push "$IMAGE" 2>&1)"
echo "$PUSH_OUT"
DIGEST="$(echo "$PUSH_OUT" | grep -o 'sha256:[0-9a-f]\{64\}' | head -n 1)"
[[ -n "$DIGEST" ]] || fail "could not parse pushed image digest from 'wrangler containers push' output"
echo "deploy.sh: pushed image digest $DIGEST — pinning wrangler.jsonc to it"
python3 - "$SCRIPT_DIR/wrangler.jsonc" "$ACCOUNT_ID" "$DIGEST" <<'PYEOF'
import re, sys
path, account, digest = sys.argv[1], sys.argv[2], sys.argv[3]
s = open(path).read()
s2, n = re.subn(
    r'registry\.cloudflare\.com/[0-9a-f]+/headscale-rs(?::[A-Za-z0-9_.-]+|@sha256:[0-9a-f]{64})?',
    f'registry.cloudflare.com/{account}/headscale-rs@{digest}',
    s,
)
assert n >= 1, "no headscale-rs image reference found in wrangler.jsonc"
open(path, "w").write(s2)
print(f"pinned wrangler.jsonc image to {digest}")
PYEOF

# 3. Deploy the Worker + container. --var overrides the placeholder
#    HEADSCALE_SERVER_URL in wrangler.jsonc; --route attaches the
#    custom domain (its zone must already be on Cloudflare).
echo "deploy.sh: [3/3] wrangler deploy ..."
"$CF_WRANGLER" --cwd "$SCRIPT_DIR" deploy \
	--config "$SCRIPT_DIR/wrangler.jsonc" \
	--var "HEADSCALE_SERVER_URL:https://$DOMAIN" \
	--route "$DOMAIN/*"

echo "deploy.sh: deployed. Verify with:"
echo "  curl -s https://$DOMAIN/health   # expect {\"status\":\"ok\"}"
echo "  curl -s https://$DOMAIN/key"
echo "  tailscale up --login-server https://$DOMAIN"
