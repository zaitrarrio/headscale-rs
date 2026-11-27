# headscale-rs

An independent Rust reimplementation of [headscale](https://github.com/juanfont/headscale)
(the open-source, self-hosted implementation of the Tailscale control plane),
targeting headscale v0.27 behaviour. It is **not affiliated with Tailscale Inc.
or juanfont/headscale**.

A Tailscale client (`tailscale up --login-server <this server>`) registers
against this server, receives a netmap, and can then reach other nodes on
the tailnet directly (WireGuard) or via the embedded DERP relay.

## Architecture

```text
                    +------------------+
  tailscale client  |  headscale (this)|
  ----------------> |  crates/headscale|  CLI: serve, users, nodes,
  Noise IK +        |    (binary)      |  preauthkeys, routes, apikeys
  /ts2021, /machine +---------+--------+
  /machine/map, ...           |
                    +------------------+
                    | headscale-control|  axum server: /health, /key,
                    |  (axum)         |  /ts2021, /machine/*, /derp,
                    |                  |  /register/*, /api/v1/*, /metrics
                    +----+--------+----+
                         |        |
              +----------+  +-----+-------+
              |             |             |
   headscale-core     headscale-db   headscale-noise
   config/keys/IP     SQLite store   Noise IK handshake
   policy/DNS/DERP    users/nodes/   + transport AEAD +
   tailcfg types      keys/routes    controlbase framing
              |             |
              +------+------+------+
                     |
              headscale-derp
              DERP relay frames,
              relay, STUN-lite
```

### Crates

| Crate | Role |
|---|---|
| `headscale-core` | Pure types/logic: `Config`, keys (`nodekey:`/`mkey:`/`discokey:`/`privkey:`), `IpAllocator`, ACL policy (HuJSON), DNS/MagicDNS, DERP map, tailcfg wire types. No I/O. |
| `headscale-db` | SQLite storage (`rusqlite`): users, nodes, pre-auth keys, API keys (SHA-256 hash only), routes. `Db::open` / `open_in_memory`. |
| `headscale-noise` | Noise IK (`Noise_IK_25519_ChaChaPoly_BLAKE2s`) by hand from the spec: `Initiator`/`Responder`, `TransportState` (ChaCha20-Poly1305, empty AD, counter nonce), `encode_frame`/`decode_frame` (4-byte BE length + payload). |
| `headscale-derp` | DERP relay: `Frame`/`FrameType`, `Relay` (client registry, packet forwarding, watchers), `DerpServer` (TCP serve, HTTP upgrade, per-connection pump), `serve_stun` (RFC 5389 Binding). |
| `headscale-control` | The axum HTTP control plane (this is the server). |
| `headscale` | The `headscale` binary: `serve` + management CLI. |
| `headscale-client` | The `headscale-client` binary (`tailscale up` equivalent): Noise IK control client, `wg0.conf` generation + kernel WireGuard apply, DERP client, admin API client. See [`crates/headscale-client/README.md`](crates/headscale-client/README.md). |

## Quickstart

```sh
# Build (offline; only crates already in the local cargo cache)
cargo build --offline --release -p headscale

# Run with the example config (edit server_url first!)
cp config-example.yaml config.yaml
./target/release/headscale configtest --config config.yaml
./target/release/headscale serve --config config.yaml

# In another shell, against the same config/DB:
./target/release/headscale users create alice --config config.yaml
./target/release/headscale preauthkeys create --user alice --config config.yaml
# -> hskey-...  (give this to a node)

# On a node:
tailscale up --login-server http://<server>:8080 --authkey hskey-...
tailscale status
```

Or with Docker:

```sh
docker compose up --build
```

## Rust client (`headscale-client`)

A Rust client lives in the same workspace (`crates/headscale-client`).
It is the `tailscale up` equivalent for this server: it generates/loads
machine + node keys, performs the Noise IK handshake over `/ts2021`,
registers with a pre-auth key (or prints the interactive register URL),
maintains the map loop, and writes a `wg0.conf` from the `MapResponse`.

```sh
cargo build --offline --release -p headscale-client
./target/release/headscale-client up \
  --login-server http://<server>:8080 --authkey hskey-...
./target/release/headscale-client status
./target/release/headscale-client config --print   # wg0.conf (contains the private key)
./target/release/headscale-client down
```

Data-plane scope, stated honestly: there is no userspace WireGuard
stack here (boringtun is not available offline). The client generates a
real `wg-quick` config and applies it via the system `wg`/`wg-quick`
(kernel WireGuard) when present; when those tools are absent it stops
at `--print-config` dry-run. State lives in
`~/.config/headscale-client/` (0600 files, authkeys never stored).
See [`crates/headscale-client/README.md`](crates/headscale-client/README.md).

## Deployment: Cloudflare Containers

Deployment target is **Cloudflare Containers** (not plain Workers):
Workers cannot listen on raw TCP 8080, cannot do UDP 3478 STUN/DERP,
and have no persistent SQLite disk, so the control plane must run as a
container; a Worker only fronts it (proxy in `cloudflare/src/index.ts`).
See [`cloudflare/README.md`](cloudflare/README.md) for the architecture,
the DERP-UDP limitation (default config uses the Tailscale public DERP
map; embedded DERP STUN is not reachable through Workers/Containers
HTTP routing), the SQLite → R2 backup story (Containers has no volume
field in the wrangler schema — verified against wrangler 4.169.0), and
the deploy checklist (`cloudflare/deploy.sh`, requires `--confirm`).

**Nothing is deployed yet** — no domain, account, or billing approval
has been given. The configs in `cloudflare/` are prepared and
wrangler-validated (dry-run), not live.

## Configuration

See [`config-example.yaml`](config-example.yaml) (every field of `Config`)
and [`acl-example.json`](acl-example.json) (HuJSON policy with comments).
The server listens on `listen_addr` (default `0.0.0.0:8080`) and serves
`server_url` as its public URL. On first start it generates
`private.key` (server node key, also the machine key) and
`noise_private.key` (Noise static key) next to the config, mode `0600`.

## HTTP surface

| Route | Purpose |
|---|---|
| `GET /health` | `{"status":"ok"}` |
| `GET /key` | Server public keys (`{legacyPublicKey, publicKey}`, base64); `text/plain` when `Accept: text/plain` |
| `GET /` | HTML status page (node/user counts, links) |
| `POST /ts2021` | Noise IK handshake + framed machine requests (streaming, see below) |
| `GET /machine/map?nodekey=…[&stream=1]` | Full `MapResponse` for a node; `stream=1` keeps JSON lines flowing on map updates (capped: 120 updates / 5 min) |
| `POST /machine/register` | JSON register: pre-auth key → allocate IPs, authorize; unknown node without a key → `machineAuthorized:false` + `authUrl` |
| `GET /machine/key` | Server public keys for a node starting a handshake |
| `GET /machine/oidc` | Start OIDC login (302 to the issuer) or 501 when unconfigured |
| `GET /oidc/callback` | OIDC code exchange (discovery + token endpoint) |
| `GET /register/:nodekey` + `POST` | Browser registration form (user + pre-auth key) |
| `GET /derp` | DERP relay over HTTP `Upgrade: derp` (101) |
| `GET /metrics` | Prometheus text (`headscale_nodes_total`, `headscale_users_total`, `headscale_map_updates_total`, `headscale_online_nodes`) |
| `/api/v1/*` | REST API, Bearer API-key auth (see below) |

### REST API (`/api/v1`, `Authorization: Bearer <api-key>`)

- Users: `GET /user`, `POST /user {"name"}` (201), `DELETE /user/{name}`, `POST /user/{name}/rename {"newName"}`
- Nodes: `GET /node`, `DELETE /node/{id}`, `POST /node/{id}/rename`, `POST /node/{id}/expire`, `POST /node/{id}/tags {"tags":[]}`
- Pre-auth keys: `GET /preauthkey[?user=]`, `POST /preauthkey {user, reusable, ephemeral, expiration, tags}`, `POST /preauthkey/expire {"key"}`, `DELETE /preauthkey/{key}`
- API keys: `GET /apikey`, `POST /apikey` (plaintext returned exactly once), `POST /apikey/expire {"prefix"}`, `DELETE /apikey/{prefix}`
- Policy: `GET /policy`, `PUT /policy` (HuJSON text; stored to `policy.path` when set)
- Routes: `GET /routes`, `POST /routes/{id}/enable|disable|delete`

Create an API key with `headscale apikeys create --config config.yaml`.

## CLI

```sh
headscale serve [--config PATH]          # run the server (SIGINT/SIGTERM graceful shutdown)
headscale users create|list|delete|rename
headscale nodes list|delete|rename|register|expire|tag
headscale preauthkeys create|list|expire|delete
headscale routes list|enable|disable|delete
headscale apikeys create|list|expire|delete
headscale version
headscale configtest
headscale generate private-key|noise-key
```

Global flags: `--config PATH` (default `./config.yaml`, or `HEADSCALE_CONFIG`),
`--output text|json` for list/create commands.

## Protocol notes

### Noise IK + `/ts2021`

The control protocol is Noise IK over a streaming HTTP body
(`POST /ts2021`): the client sends frame 1 (handshake message 1:
`-> e, es, s, ss`), the server answers with frame 2 (message 2:
`<- e, ee, se`), and then each side exchanges encrypted JSON frames
(register / map requests and responses) until the client disconnects.
Frames are controlbase-framed (4-byte big-endian length + payload).
The initiator must know the server Noise public key in advance — that
is what `GET /key` publishes (`publicKey`).

The handshake prologue is empty in this implementation. Upstream
Tailscale uses a non-empty prologue for its control protocol, so the
handshake bytes will differ from a real Tailscale client's — see
[Interop status](#interop-status).

### DERP

DERP is served on the same listener via `GET /derp` with
`Upgrade: derp` (101 Switching Protocols), then the standard DERP
framing: the client sends its 32-byte public key, the server replies
with a `ServerInfo` frame, and `SendPacket` frames are relayed
(or answered `PeerGone`), `Ping`→`Pong`, `KeepAlive` echoed.
When `derp.server.enabled`, a STUN UDP listener is also spawned on
`derp.server.stun_listen_addr` (default `:3478`), and the local region
is added to the DERP map served to clients.

Note: this crate's `ServerInfo` payload is the compact binary form
(server public key + one version byte), not the JSON
`{"version":2,"meshKey":"..."}` real DERP servers send — a documented
interop gap in `headscale-derp`.

### Map / ACL / DNS

- `MapResponse` is built per node: self node + peers filtered by the
  ACL policy (same-user peers always visible; other users only when an
  `accept` rule allows traffic between them), packet filter from the
  policy's `acls` (ports: `*`, `80`, `80,443`, `80-90`), DNS config
  (MagicDNS suffix, resolvers, extra records, per-node A/AAAA records),
  DERP map and user profiles.
- IPs are allocated sequentially from `ip_prefixes` (`100.64.0.0/10`,
  `fd7a:115c:a1e0::/48` by default), seeded from the DB so allocated
  addresses are never handed out twice.
- Ephemeral nodes expire after `ephemeral_node_inactivity_timeout`.

### OIDC

`GET /machine/oidc` redirects to `{issuer}/oauth2/authorize` with a
`state` carrying the node key. `GET /oidc/callback` performs OIDC
discovery (`{issuer}/.well-known/openid-configuration`), exchanges the
code at the discovered token endpoint, and authorizes the node for the
user named by the `id_token` claims. **Gap:** the `id_token` signature
is decoded, not verified against the provider JWKS — do not rely on
OIDC in production until JWKS verification lands.

## Interop status

Honest accounting of what was verified in this sandbox and what was not.

**Verified here:**

- Noise IK handshake round-trips (initiator ↔ responder, both
  directions, tamper/replay rejection) and a full Noise handshake +
  register over the live streaming `/ts2021` endpoint
  (`headscale-control` integration test
  `ts2021_noise_handshake_and_register`).
- The whole HTTP surface against a live server on `127.0.0.1:0`:
  `/health`, `/key` (JSON + text), `/`, `/metrics`, Bearer API auth
  (401 without, 200 with), user/node/pre-auth-key/API-key/policy/route
  REST calls, the JSON register flow (pre-auth key → `machineAuthorized:
  true`, IP allocation from `100.64.0.1`), `/machine/map` (one-shot and
  `stream=1`), and the browser `/register/:nodekey` form flow.
- DERP relay over TCP and over HTTP upgrade, STUN Binding round-trips
  (`headscale-derp` tests), and the mapper unit tests (peer filtering
  same-user / other-user / policy-allowed / policy-denied, packet
  filter port parsing, DNS config).
- The Rust client end to end against an in-process server: Noise
  handshake over `/ts2021`, register with a pre-auth key creates the
  node in the DB, DERP client↔server packet relay, `wg0.conf`
  generation from a fixture `MapResponse`. Kernel WireGuard apply was
  NOT verified (no `wg`/`wg-quick` in this sandbox).
- `cargo test --offline --workspace` (235 tests), `cargo clippy
  --offline --workspace --all-targets -- -D warnings`, `cargo fmt
  --check`, and `cargo build --offline --release -p headscale`.
- Cloudflare: `cloudflare/wrangler.jsonc` validates against wrangler
  4.169.0's config schema and `wrangler deploy --dry-run` passes with
  a stub Dockerfile; `cloudflare/deploy.sh` is `--confirm`-gated and
  holds no tokens. Nothing was deployed.

**Not verified (remaining work):**

- No live `tailscale up` client join was run in this sandbox — the
  client-side handshake (prologue, h2-over-Noise multiplexing) and a
  real node appearing in `tailscale status` are unproven. The Noise
  prologue difference above is the most likely first interop break.
  The Rust client uses the Noise handshake over `/ts2021` plus the
  JSON `/machine/register` + `/machine/map` endpoints; the server's
  encrypted-frames-over-`/ts2021` path is exercised only by the
  control crate's own integration test.
- The DERP `ServerInfo` frame is the compact binary form, not
  upstream's JSON form — the Rust client speaks the binary form, so
  cross-implementation DERP interop is unproven.
- Full h2-over-Noise multiplexing on `/ts2021` (frames are served
  sequentially on one connection here).
- OIDC code-exchange completeness against a real provider, and JWKS
  signature verification (see above).
- gRPC (`grpc_listen_addr` is configured but no gRPC server is
  implemented) and Postgres (`database.type: postgres` is parsed but
  only SQLite is implemented).

## License

BSD-3-Clause — see [`LICENSE`](LICENSE). Independent Rust
reimplementation; not affiliated with Tailscale Inc. or
juanfont/headscale.
