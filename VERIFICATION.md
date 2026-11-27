# Verification — headscale-rs (control + binary + docs)

All commands run from `~/workspace/headscale-rs` with
`export PATH="$HOME/.cargo/bin:$PATH"`, rustc/cargo 1.99.1, `--offline`.
Live-server checks used a scratch config in `/tmp/hs-verify`
(server `http://127.0.0.1:18080`, DB `/tmp/hs-verify/data/db.sqlite`).
Test key material below is truncated (`…`); the scratch server is stopped
and its keys/DB are throwaway files under `/tmp/hs-verify`.

## Build / tests / lint

```
cargo test --offline --workspace
# 235 tests total, 0 failed, incl:
#   headscale-control: 9 unit (mapper) + 21 integration (tests/api.rs)
#   headscale-core: 93, headscale-db: 26, headscale-noise: 31,
#   headscale-derp: 27, headscale-client: 16 + 5 + 6 + 1

cargo clippy --offline -p headscale-control -p headscale -- -D warnings
# clean (no warnings)

cargo fmt --all -- --check
# clean

cargo build --offline --release -p headscale
# Finished `release` profile [optimized] in 9m 02s
# target/release/headscale: 15,528,184 bytes
```

## Binary: version / configtest / generate

```
$ target/release/headscale version
headscale-rs 0.27.0 (Rust port of headscale v0.27)

$ target/release/headscale configtest --config config-example.yaml
Config OK: /home/hatch/workspace/headscale-rs/config-example.yaml
  server_url: http://127.0.0.1:8080
  listen_addr: 0.0.0.0:8080
  database: /home/hatch/workspace/headscale-rs/db.sqlite
  ip_prefixes: 100.64.0.0/10, fd7a:115c:a1e0::/48

$ target/release/headscale generate private-key
privkey:GCDZG1pote2DqOPk4eMtllEthjZrcd2jyhPlvNW2F0U=
$ target/release/headscale generate noise-key
privkey:OAHHKfvyXNu2SVzr3pta/ipknjm3ypwzTUy/s2GKV2o=
```

## Live server (release binary, scratch config)

```
$ headscale serve --config ./config.yaml
# log:
#   generated new key: ./private.key
#   generated new key: ./noise_private.key
#   WARN fetching DERP map from https://controlplane.tailscale.com/derpmap/default
#        failed (error sending request ...); using embedded default
#   INFO headscale-rs listening on 127.0.0.1:18080 (server_url http://127.0.0.1:18080)

$ curl http://127.0.0.1:18080/health
{"status":"ok"}

$ curl http://127.0.0.1:18080/key
{"legacyPublicKey":"wZ0wuR4V0sCjYm6kkbWyg5+HEjK+6ltAa8skGqhmAm0=","publicKey":"1WX/vxLRhA6BoJ+bAYIVCvUivjSI9umZQddyRj/r5kw="}

$ curl http://127.0.0.1:18080/
<!DOCTYPE html>... <h1>headscale-rs</h1> ... Nodes: 0 · Users: 0 ...
```

Note: the DERP-map fetch fails in this sandbox (no direct egress from the
binary) and the server correctly falls back to the embedded default map
with a warning — the same fallback the integration tests cover.

## CLI against the same DB + API auth

```
$ headscale users create alice --config ./config.yaml
User created: alice (id 1)
$ headscale users list --config ./config.yaml
ID     NAME                     CREATED
1      alice                    2026-11-27T22:07:34Z

$ headscale preauthkeys create --user alice --config ./config.yaml
hskey-4e4339e57ee55523d27114673d95d8aa…   (full key shown once, truncated here)

$ headscale apikeys create --config ./config.yaml
API key created (prefix hskey-98f9e5…). Save it now — it is shown exactly once:
hskey-… (plaintext, redacted here)

$ curl -H "Authorization: Bearer <apikey>" http://127.0.0.1:18080/api/v1/user
[{"id":1,"name":"alice","created_at":"2026-11-27T22:07:34Z"}]
$ curl http://127.0.0.1:18080/api/v1/user
{"error":"unauthorized: a valid Bearer API key is required"}
```

## Register + map (same DB, live server)

```
$ curl -X POST http://127.0.0.1:18080/machine/register -d \
    '{"nodeKey":"nodekey:wTZDY3Pd…","auth":{"authKey":"hskey-4e43…"}, \
      "hostinfo":{"hostname":"verifybox"}}'
{"authUrl":"","nodeKeyExpired":false,"machineAuthorized":true,
 "user":{"id":1,"loginName":"alice","displayName":"alice","profilePicUrl":""},"login":null}

$ curl "http://127.0.0.1:18080/machine/map?nodekey=nodekey%3AwTZDY3Pd…"
node: verifybox.example.com ['100.64.0.1', 'fd7a:115c:a1e0::1'] derp: region:999
peers: 0 domain: example.com dnsSuffix: example.com

$ curl "http://127.0.0.1:18080/machine/map?nodekey=…&stream=1" --max-time 3
# HTTP 200, first chunk is a MapResponse JSON line (see integration test
# map_stream_returns_initial_map_line for the asserted form)

$ headscale nodes list --config ./config.yaml
ID     HOSTNAME             USER         IPV4             ONLINE  EXPIRY     TAGS
1      verifybox            alice        100.64.0.1       true    -         

$ curl http://127.0.0.1:18080/metrics
headscale_nodes_total 1
headscale_users_total 1
headscale_map_updates_total 1
headscale_online_nodes 1

$ headscale preauthkeys list --config ./config.yaml
ID     KEY                                      REUSABLE  EPHEMERAL  USED   EXPIRY  TAGS
1      hskey-4e4339e57ee55523d27114673d95d8aa…   false     false      true   -       
```

## DERP over HTTP upgrade (live, raw socket)

```
GET /derp + Upgrade: derp  ->  HTTP/1.1 101 Switching Protocols
send 32-byte client key    ->  ServerInfo frame 0x0e, len 33, version 2
send Ping "pingdata"       ->  Pong frame 0x0a, b'pingdata'
send SendPacket to unknown ->  PeerGone frame 0x05, key echoed
DERP /derp upgrade: OK
```

## Noise over /ts2021 (integration test, not curl)

`cargo test -p headscale-control --test api ts2021_noise_handshake_and_register`
passes: full Noise IK handshake (Initiator with the server Noise key from
`GET /key`) over the streaming `/ts2021` endpoint, then an encrypted
register request → `machineAuthorized: true`, node stored with
`100.64.0.1` and the Noise machine key.

## Not verified here (see README "Interop status")

- No live `tailscale up` client join (prologue difference + h2
  multiplexing are known gaps).
- No live OIDC provider exchange (only the unconfigured 501 path and
  unit-level URL building were exercised).
- No gRPC / Postgres (not implemented).

## Integration re-verification (coordinator, 2026-11-27 ~22:12 CST)

After all six crates landed, the coordinator re-ran every gate from
scratch and re-verified the live server + Rust client end to end
(scratch config in `./.verify-live`, since deleted; server
`http://127.0.0.1:18080`).

```
$ cargo test --offline --workspace
# 235 passed, 0 failed (core 93, noise 31 + 1 doctest, derp 27, db 26,
# control 9 unit + 21 integration, client 16 lib + 5 + 6)

$ cargo clippy --offline --workspace --all-targets -- -D warnings
# clean, exit 0
$ cargo fmt --check
# clean, exit 0

$ cargo build --offline --release -p headscale -p headscale-client
# Finished `release` profile in 1m 34s (warm cache)
# target/release/headscale 15,528,608 bytes
# target/release/headscale-client 10,758,752 bytes

$ ./target/release/headscale version
headscale-rs 0.27.0 (Rust port of headscale v0.27)
$ ./target/release/headscale-client version
headscale-client 0.27.0

$ ./target/release/headscale configtest --config .verify-live/config.yaml
Config OK: .verify-live/config.yaml
  server_url: http://127.0.0.1:18080
  listen_addr: 127.0.0.1:18080
  database: .verify-live/db.sqlite
  ip_prefixes: 100.64.0.0/10, fd7a:115c:a1e0::/48

$ ./target/release/headscale serve --config .verify-live/config.yaml
# generated new key: .verify-live/private.key
# generated new key: .verify-live/noise_private.key
# WARN fetching DERP map ... failed (error sending request ...); using embedded default
# INFO headscale-rs listening on 127.0.0.1:18080

$ curl http://127.0.0.1:18080/health
{"status":"ok"}
$ curl http://127.0.0.1:18080/key
{"legacyPublicKey":"v+O9WPJoPzAtTq/ElZQigJU4qDUVR7k6x02lXf75a38=","publicKey":"6eEOKgdS47VGhfDBIMCKrTrU3CnJgY+GeSFGEBMHbio="}
$ curl -H 'Accept: text/plain' http://127.0.0.1:18080/key
v+O9WPJoPzAtTq/ElZQigJU4qDUVR7k6x02lXf75a38=
6eEOKgdS47VGhfDBIMCKrTrU3CnJgY+GeSFGEBMHbio=

$ ./target/release/headscale users create alice --config .verify-live/config.yaml
User created: alice (id 1)
$ ./target/release/headscale preauthkeys create --user alice --config .verify-live/config.yaml
hskey-14aa…   (single-use, unused at creation; full value redacted — scratch DB deleted)

# Rust client registers against the live server (second process, same DB):
$ ./target/release/headscale-client up --login-server http://127.0.0.1:18080 \
    --authkey hskey-14aa… --hostname verifybox \
    --state-dir .verify-live/client-state --print-config
# INFO registering with http://127.0.0.1:18080
# INFO registered and authorized
# [Interface] PrivateKey = <redacted>
# Address = 100.64.0.1/32, fd7a:115c:a1e0::1/128
# kernel WireGuard tooling not found on this host;
# config written to .verify-live/client-state/wg0.conf
# bring the interface up with: sudo wg-quick up .verify-live/client-state/wg0.conf
# connected; polling the map (Ctrl-C to stop)

$ ./target/release/headscale nodes list --config .verify-live/config.yaml
ID     HOSTNAME             USER         IPV4             ONLINE  EXPIRY     TAGS
1      verifybox            alice        100.64.0.1       true    -         

$ ./target/release/headscale-client status --state-dir .verify-live/client-state
server: http://127.0.0.1:18080
hostname: verifybox
node key: nodekey:<redacted>
node IPs: 100.64.0.1, fd7a:115c:a1e0::1
peers: 0
wg: tool not available or interface down (showing stored map)

$ curl "http://127.0.0.1:18080/machine/map?nodekey=nodekey%3A2ND%2B3p%2BNsc%2F..."
{"keepAlive":false,"node":{"id":1,"stableId":"node-1","name":"verifybox.example.com",
 "user":1,"key":"nodekey:2ND+...","machine":"nodekey:2ND+...","discoKey":"",
 "addresses":["100.64.0.1","fd7a:115c:a1e0::1"],
 "allowedIps":["100.64.0.1/32","fd7a:115c:a1e0::1/128"],"derp":"region:999",
 "hostinfo":{"hostname":"verifybox",...},"online":true,...}}

$ curl http://127.0.0.1:18080/metrics
headscale_nodes_total 1
headscale_users_total 1
headscale_map_updates_total 1
headscale_online_nodes 1
```

Notes from this run:

- The client register path uses the Noise handshake over `/ts2021`
  plus the JSON `/machine/register` endpoint; the map shows
  `"machine"` equal to the node key (the JSON path has no separate
  machine key — a documented fidelity gap vs the encrypted-frames
  `/ts2021` path, which the control integration test exercises).
- Kernel WireGuard is absent in this sandbox (`wg`/`wg-quick` not
  installed), so `up` correctly stops at the written `wg0.conf`
  (0600) with the dry-run message; no real WG traffic was verified.
- The `.verify-live` directory (config, DB, keys, client state) was
  deleted after verification; the keys above were throwaway.


---

# Deployment — Cloudflare Containers, headscale.gia.sh (2026-11-27)

Deployed by user direction ("deploy to headscale.gia.sh", with
--confirm authorization for Workers Paid + Containers usage on this
one service). Account Maximal `0cd06fd37ee4e07de370821cb3852a8a`;
zone `gia.sh` `aac25f4358db744ef38bfbd011f0290d`.

## Fixes made for this deploy (all in-repo)

- `docker/entrypoint.sh` (NEW): renders `/var/lib/headscale/config.yaml`
  from env (`HEADSCALE_SERVER_URL=https://headscale.gia.sh`,
  `HEADSCALE_LISTEN_ADDR=0.0.0.0:8080`, MagicDNS `tail.gia.sh`, DERP
  server disabled + public DERP map, sqlite
  `/var/lib/headscale/db.sqlite`); idempotent, never touches
  `private.key` / `noise_private.key` / `db.sqlite`. Verified locally
  with a fake `headscale` binary + `headscale configtest` on the
  rendered config (`Config OK`, `server_url: https://headscale.gia.sh`).
- `Dockerfile` rewritten as COPY-only assembly from the host-built
  `target/release/headscale` (no builder stage, no RUN steps): the
  sandbox cannot execute containers, and wrangler builds with the
  local docker binary. Base `ubuntu:24.04` (already in the local
  daemon; `docker pull debian:bookworm-slim` fails through the egress
  proxy with EOF retries). Binary needs only GLIBC <= 2.34; TLS uses
  bundled webpki roots (Cargo.lock: `webpki-roots` 1.0.12, no
  `rustls-native-certs`), so the missing system CA store is fine.
  Runs as uid 1000; healthcheck is bash `/dev/tcp`. Image 93.7 MB,
  verified by `docker export` inspection.
- `docker build` needed `docker.io` installed + dockerd started via
  `~/workspace/gia-os/agent/cloud/local-infra/` (proxy-relay on
  127.0.0.1:18080 + `start-dockerd-final.sh`).
- `wrangler.jsonc`: `image` is now a registry reference pinned by
  DIGEST, not a Dockerfile path and not `:latest`:
  `registry.cloudflare.com/0cd06fd37ee4e07de370821cb3852a8a/headscale-rs@sha256:16a82c52ca74459f082a33b5b264d4fa6fb9b6183f97c5920268fe776b821096`.
  Two wrangler failures drove this: its Dockerfile build shells out
  to `docker build --load` (needs buildx; "unknown flag: --load",
  exit 125), and Containers reject `:latest`
  ("Latest tags are not allowed on images"). `deploy.sh` now pushes,
  parses the digest from the push output, and pins `wrangler.jsonc`
  to it automatically.
- `deploy.sh`: added step 0 (cargo build if the release binary is
  missing) and DNS creation — a Worker `--route` alone does NOT
  create a DNS record; the first deploy was NXDOMAIN on the public
  internet until a proxied A record was added by hand. `deploy.sh`
  now creates it (proxied A → `192.0.2.1`) if absent.
- `cloudflare/DOCKERFILE-NOTES.md`: stale "Dockerfile does not exist
  / main.rs is a stub" warnings corrected.
- `docker/seed.sqlite` (NEW): first-start bootstrap DB, copied by the
  entrypoint only when `db.sqlite` does not exist yet. Contains one
  API key, SHA-256 hash only (prefix `hskey-ecbbae`), zero users /
  nodes / pre-auth keys. The plaintext API key was given to the
  operator at seed time and is NOT in this repo. Needed because
  `wrangler containers ssh` is unusable from this sandbox (raw
  WebSocket ignores proxy env; TLS handshake fails with "wrong
  version number" against the egress proxy) — the API key is the
  admin path for creating the first user + pre-auth key over /api/v1.

## Deploy outputs (exact)

```
deploy.sh [2/3] wrangler containers push headscale-rs:latest
  Pushed image: registry.cloudflare.com/0cd06fd37ee4e07de370821cb3852a8a/headscale-rs:latest
  digest: sha256:16a82c52ca74459f082a33b5b264d4fa6fb9b6183f97c5920268fe776b821096
deploy.sh [3/3] wrangler deploy
  SUCCESS  Modified application headscale-rs-headscalecontainer
  (Application ID: a035ec05-15b9-4eeb-821b-db19d3e57268)
  Deployed headscale-rs triggers: headscale.gia.sh/*
  Current Version ID: d622f2cf-c290-4dd6-9378-6006a1ffb651
  (first deploy version 604470a6-f01c-4307-a6ee-e9686f34eea0,
   image sha256:56fae8f9ec7185b6dd41cc8c1c49317d4b583464722197bc193fd1c106260d36)
```

DNS record created 2026-11-27T22:32:40Z: A `headscale.gia.sh` →
`192.0.2.1`, proxied, id `0b9feacb815f56d73da3163c95d6fbf0`.
Public DNS after: `172.67.172.127`, `104.21.30.78` (Cloudflare edge).

## Live verification (2026-11-27 ~22:33–22:40 CST)

```
$ curl -s https://headscale.gia.sh/health
{"status":"ok"}            # 8/8 attempts, 0.6–2.5s (first hit cold-started the container)

$ curl -s https://headscale.gia.sh/key
{"legacyPublicKey":"JolKpYiQ6JmnTMb5b2Lcvptbmh5kz8Nhw4X7W5qklGg=","publicKey":"oI2R7Qj3YDj+rdRmoNYFAypFQueggE5YlWiAxm3dwWo="}
# (keys changed on the second deploy — the new instance generated fresh
#  private.key / noise_private.key on first start, as designed)

$ curl -s https://headscale.gia.sh/
<h1>headscale-rs</h1> ... Server URL: https://headscale.gia.sh ...
Nodes: 0 &middot; Users: 0   (before registration)

$ curl -s https://headscale.gia.sh/metrics
headscale_nodes_total 0 / headscale_users_total 0 / headscale_online_nodes 0

$ curl -s https://headscale.gia.sh/api/v1/user -H "Authorization: Bearer <seed API key>"
[]   # 200 — seed API key authenticates

$ curl -s -X POST https://headscale.gia.sh/api/v1/user -H "Authorization: Bearer <seed API key>" -d '{"name":"zaitrarrio"}'
{"id":1,"name":"zaitrarrio","created_at":"2026-11-27T22:39:04Z"}   # http=201

$ curl -s -X POST https://headscale.gia.sh/api/v1/preauthkey -H "Authorization: Bearer <seed API key>" \
    -d '{"user":"zaitrarrio","reusable":true,"ephemeral":false,"expiration":"168h","tags":[]}'
{"id":1,"user_id":1,"reusable":true,"ephemeral":false,"used":false,
 "expiry":"2026-12-04T22:39:04.744110298+00:00", ...}   # http=201
# Pre-auth key value: see the deploy handoff (NOT recorded in this repo).
# Reusable, expires 2026-12-04T22:39:04Z (7 days).

$ headscale-client up --login-server https://headscale.gia.sh --authkey <pre-auth key> \
    --hostname deploy-verify --state-dir /tmp/hs-client-live --no-apply
INFO registering with https://headscale.gia.sh
INFO registered and authorized
wrote /tmp/hs-client-live/wg0.conf
connected; polling the map (Ctrl-C to stop)
# wg0.conf (0600): Address = 100.64.0.1/32, fd7a:115c:a1e0::1/128; MagicDNS suffix tail.gia.sh

$ curl -s https://headscale.gia.sh/api/v1/node -H "Authorization: Bearer <seed API key>"
[{"id":1,"user_id":1,"hostname":"deploy-verify","ipv4":"100.64.0.1",
  "ipv6":"fd7a:115c:a1e0::1","expiry":null,"tags":[],"ephemeral":false,
  "online":true,"last_seen":"2026-11-27T22:39:17Z","created_at":"2026-11-27T22:39:17Z"}]

$ curl -s https://headscale.gia.sh/metrics
headscale_nodes_total 1 / headscale_users_total 1 / headscale_online_nodes 1
# Status page: Nodes: 1 &middot; Users: 1

$ curl -s -X DELETE https://headscale.gia.sh/api/v1/node/1 -H "Authorization: Bearer <seed API key>"
{"status":"ok"}   # test node removed; tailnet left at 1 user / 0 nodes
```

TLS: `curl` verifies the edge certificate (verify return 0). Direct
`openssl s_client` cannot run from this sandbox (direct TCP is
proxy-blocked; only proxied HTTPS works).

Container instance after the second deploy: `headscale`, running,
`iad22`, created 2026-11-27T22:29:17Z (first deploy's instance);
the redeploy replaced the image in place (EDIT, same application
ID). `sleepAfter = "30m"` in `src/index.ts`: the first request after
30 idle minutes cold-starts the container (first `/health` took
2.5 s vs ~0.8 s warm).

## What remains (not done in this deploy)

- **R2 backup: TODO, and currently NO working backup path.** No R2
  bucket, no sidecar, no `sqlite3` CLI in the image, no `headscale db
  backup` subcommand, no backup endpoint. The container disk is
  EPHEMERAL: on instance stop/redeploy/crash, `db.sqlite` +
  `private.key` / `noise_private.key` are wiped. A restart
  regenerates fresh server keys (clients would need to re-register)
  and the seeded API key + user return (from `seed.sqlite`), but all
  registered nodes are lost. Build a backup path before the tailnet
  holds anything irreplaceable.
- **OIDC disabled** (no issuer/client secret provided — by design).
- **No live `tailscale up` join tested** (known Noise prologue /
  h2-over-Noise gap — see top-level README). The Rust client is the
  only verified registrant so far.
- **Embedded DERP STUN UDP 3478 not reachable** through Containers
  HTTP routing; default config uses the public DERP map.
- `wrangler containers ssh` / `wrangler tail` unusable from this
  sandbox (WebSocket vs egress proxy); dashboard or /api/v1 instead.
