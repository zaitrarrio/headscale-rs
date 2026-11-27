# headscale-rs on Cloudflare

> **DEPLOYED 2026-11-27 — https://headscale.gia.sh (LIVE).**
>
> - Worker `headscale-rs`, version `d622f2cf-c290-4dd6-9378-6006a1ffb651`
>   (second deploy; first version `604470a6-f01c-4307-a6ee-e9686f34eea0`).
> - Account Maximal `0cd06fd37ee4e07de370821cb3852a8a`; zone `gia.sh`
>   `aac25f4358db744ef38bfbd011f0290d`.
> - Container app `a035ec05-15b9-4eeb-821b-db19d3e57268`,
>   image `registry.cloudflare.com/0cd06fd37ee4e07de370821cb3852a8a/headscale-rs@sha256:16a82c52ca74459f082a33b5b264d4fa6fb9b6183f97c5920268fe776b821096`
>   (`standard-1`, `max_instances: 1`).
> - DNS: proxied A record `headscale.gia.sh` → `192.0.2.1` (id
>   `0b9feacb815f56d73da3163c95d6fbf0`, created 2026-11-27T22:32:40Z —
>   a Worker `--route` alone does NOT create a DNS record; the first
>   deploy was NXDOMAIN until this record was added. `deploy.sh` now
>   creates it automatically).
> - Route `headscale.gia.sh/*` → Worker `headscale-rs`.
> - First user `zaitrarrio` (id 1) created via the live API; reusable
>   pre-auth key issued (expires 2026-12-04T22:39:04Z — see the deploy
>   handoff for the value; it is NOT recorded in this repo).
> - Live-verified 2026-11-27 ~22:39 CST: `/health` → `{"status":"ok"}`,
>   `/key` returns both public keys, status page shows
>   `Server URL: https://headscale.gia.sh`, `/metrics` live, Rust
>   client registered a test node `deploy-verify` at `100.64.0.1`
>   (node id 1, online) and it appeared in `GET /api/v1/node` —
>   the node was then deleted, leaving 1 user / 0 nodes.
> - **R2 backup is still TODO** (no bucket, no sidecar — see
>   "SQLite persistence"). **OIDC is disabled** (no issuer/secret).
>   **No live `tailscale up` join has been tested** (known Noise
>   prologue gap — see top-level README).

## What lives here

| File | Purpose |
| --- | --- |
| `wrangler.jsonc` | Worker + Containers config (validated against wrangler 4.169.0's schema; see below). |
| `src/index.ts` | The thin proxy Worker: terminates TLS at the edge and forwards every request to the one container instance. |
| `package.json` | `@cloudflare/containers` (the `Container` base class) + wrangler devDependency. |
| `deploy.sh` | Build → push → `wrangler deploy`. Requires `--account-id`, `--domain`, and `--confirm`. |
| `DOCKERFILE-NOTES.md` | Precise patch notes for the repo-root `Dockerfile` / `docker-compose.yml` (owned by the server workstream — not edited here). |

## Architecture

```
tailscale node ──TLS──> Cloudflare edge ──> Worker (src/index.ts)
                                              │  getContainer(..., "headscale")
                                              ▼
                                   Durable Object: HeadscaleContainer
                                              │  defaultPort 8080
                                              ▼
                                   Container: headscale-rs binary
                                   `headscale serve`
                                   TCP 0.0.0.0:8080  (control plane)
                                   UDP 0.0.0.0:3478  (embedded DERP STUN — see limits)
                                   /var/lib/headscale/
                                     config.yaml, db.sqlite,
                                     private.key, noise_private.key
```

- **The container is the server.** The headscale-rs binary binds
  `listen_addr` (`0.0.0.0:8080` by default in
  `crates/headscale-core/src/config.rs`) and serves the whole control
  plane: `/health` → `{"status":"ok"}`, `/key`, the registration
  pages, `/machine/map`, `/machine/register`, and the `/api/v1` REST
  API (see `crates/headscale-control/src/handlers.rs`). DERP relay
  is served on the same TCP listener via the `/derp` HTTP upgrade —
  there is no separate DERP TCP listener.
- **The Worker is only a front door.** It does no auth, no routing
  decisions, no state: `getContainer(env.HEADSCALE_CONTAINER,
  "headscale").fetch(request)`. One fixed instance id, matching
  `max_instances: 1` — see "one instance" below.
- **DNS + TLS terminate at the edge.** Cloudflare issues and renews
  the certificate for the custom domain; the container itself serves
  plain HTTP on 8080 and must NOT be given `tls_cert_path` /
  `tls_key_path` in this deployment (the config struct supports them,
  but behind the Worker they are unnecessary and would break the
  proxy path).

## Why plain Workers cannot host this

A Worker is a V8 isolate, not a Linux process. It cannot run
headscale-rs, for four independent reasons — any one of them alone
rules it out:

1. **No raw TCP listen.** A Worker cannot `bind()` a TCP socket and
   serve on port 8080. It only receives HTTP requests the platform
   hands it. The control plane is a long-lived TCP server (Noise
   handshake, long-poll `/machine/map` streams); it needs a real
   listener, which only a Container provides.
2. **No UDP.** Workers have no UDP sockets at all, so the embedded
   DERP STUN listener on UDP 3478 (spawned when
   `derp.server.enabled`, see `crates/headscale-control/src/state.rs`)
   cannot exist in a Worker.
3. **No persistent local disk.** Workers are stateless; the only
   persistence is platform bindings (KV, R2, D1, Durable Objects).
   headscale-rs stores its state in a local SQLite file
   (`database.sqlite.path`, default `db.sqlite` — see
   `crates/headscale-core/src/config.rs`). There is no D1/SQLite
   driver path for it, and bolting one on would be a different
   storage backend, not a deployment change.
4. **No long-lived process.** Workers are request-scoped with CPU
   limits; a control plane must run continuously, hold node
   connections open, and keep in-memory map state between requests.

So: **Workers can only front the control plane; the control plane
must run as a Container.** That is what this directory configures.

## DERP / UDP limitation — read before enabling embedded DERP

- **Default (what ships): embedded DERP OFF, public DERP map ON.**
  The config default is `derp.server.enabled: false` with
  `derp.urls: ["https://controlplane.tailscale.com/derpmap/default"]`
  (`crates/headscale-core/src/config.rs`). Relay traffic goes through
  Tailscale's public DERP relays. This works fully behind the
  Worker/Container HTTP path, because DERP-over-HTTPS is just TCP
  443 to someone else's relay.
- **Embedded DERP is NOT reachable through Workers/Containers HTTP
  routing.** The embedded DERP server needs two things the edge
  cannot give it: (a) STUN on **UDP 3478** — Cloudflare's
  Worker→Container path is HTTP-only; there is no UDP port mapping,
  no `3478/udp` route, and no way to expose a container's UDP port
  on the edge; (b) DERP-over-TCP on its own port — the Worker proxy
  only forwards to `defaultPort` 8080, and the in-process DERP
  upgrade only exists on the 8080 listener (`/derp`), which *is*
  reachable. So: DERP relay *over the 8080 listener* works, but
  **STUN does not**, and STUN is what lets two nodes behind NATs
  find each other without a relay. With embedded DERP + no STUN,
  nodes fall back to relayed traffic only.
- **When embedded DERP becomes viable:** only if the container gets
  a public UDP port — i.e. a deployment target with real UDP ingress
  (a VM/VPS with `3478/udp` published, or a future Cloudflare
  offering with UDP). On this target, keep
  `derp.server.enabled: false` and use the public DERP map.
- The Dockerfile still `EXPOSE`s `3478/udp` (see
  `DOCKERFILE-NOTES.md`) so the *same image* works on a UDP-capable
  host (docker-compose) without a rebuild.

## SQLite persistence — the disk is ephemeral

Checked against wrangler **4.169.0** (its bundled
`config-schema.json`, `ContainerApp` definition): the container
schema has **no volume / mount / persistent-disk field**
(`additionalProperties: false`; allowed keys are `name`,
`max_instances`, `image`, `images`, `image_build_context`,
`image_vars`, `class_name`, `observability`, `scheduling_policy`,
`instance_type`, `constraints`, `authorized_keys`, `ssh`,
`trusted_user_ca_keys`, `rollout_*`). The only disk is the
instance-type disk (8 GiB on `standard-1`), and it is **wiped when
the instance stops** (sleep, redeploy, crash, host move). No field
was invented to pretend otherwise.

That means the SQLite file is safe **only while the instance is
alive**. The persistence story is backup/restore, not a volume:

### Backup (to R2)

1. Create the bucket (once, in the dashboard or with wrangler):
   `wrangler r2 bucket create headscale-rs-backup` (via cf-wrangler).
2. The container needs S3-compatible credentials to write to R2.
   An `r2_buckets` binding binds to the **Worker**, not the
   container, so it does not help the container directly. Two
   options:
   - **(A) In-container sidecar (recommended for now).** A small
     loop inside the container (cron, or a sidecar process in the
     same image) copies the database to R2. Set the credentials as
     Worker secrets and forward them as container env vars the same
     way `src/index.ts` forwards `HEADSCALE_*`:
     `cf-wrangler secret put R2_ACCESS_KEY_ID` (reads the value from
     stdin — never from argv or a file) and likewise
     `R2_SECRET_ACCESS_KEY`, `R2_ACCOUNT_ID`. The sidecar uploads to
     `https://<account-id>.r2.cloudflarestorage.com/headscale-rs-backup/db.sqlite.<timestamp>`.
   - **(B) Worker-mediated.** The container POSTs a backup to a
     Worker route (e.g. `POST /_backup`, bearer-<redacted>), and the Worker
     writes it to its `r2_buckets` binding (`HEADSCALE_BACKUP` —
     snippet in `wrangler.jsonc` comments). No credentials in the
     container, but it needs new Worker code and an authenticated
     backup endpoint. Not implemented; do (A) first.
3. **Copy the database safely.** Never `cp` a live SQLite file —
   you can copy a torn page. Use SQLite's own online backup from
   inside the container, e.g.
   `sqlite3 /var/lib/headscale/db.sqlite ".backup /tmp/db-backup.sqlite"`
   then upload `/tmp/db-backup.sqlite`.
   **STATUS 2026-11-27 — NEITHER PATH EXISTS YET:** the runtime
   image has NO `sqlite3` CLI (COPY-only build, no apt installs)
   and the binary has NO `headscale db backup` subcommand
   (verified against `headscale --help`). There is also no backup
   endpoint on the server. So today there is NO working backup
   path and NO way to extract the live database without container
   exec. Before the tailnet holds anything irreplaceable, build
   one of: (a) a `db backup` subcommand or `/_backup` endpoint in
   the server, or (b) a sidecar that shells out to a vendored
   sqlite3. Keep several timestamped copies; a backup is only as
   good as its newest verified restore (below).
4. Schedule it: hourly is a reasonable starting point for a small
   tailnet. A container-side cron is simplest; a Cloudflare Cron
   Trigger hitting a Worker route that wakes the container and
   triggers the sidecar is the alternative if the image stays
   single-process.

### Restore

1. Stop the container (`wrangler containers delete` the instance,
   or deploy with `--containers-rollout none` and stop it — the
   point is: **no writer running** while you replace the file).
2. Download the newest verified backup from R2.
3. Place it at `/var/lib/headscale/db.sqlite` in a fresh container
   (via a one-off `docker run` of the same image, or by seeding it
   through the backup sidecar in reverse).
4. Start the container and verify: `curl /health`, `curl /key`,
   and `tailscale status` from a node.
5. **Verify restores, not just backups.** After the first deploy,
   do a trial restore to a scratch container and confirm the node
   list matches. An untested backup is a rumour.

### One instance — non-negotiable

`max_instances: 1` in `wrangler.jsonc` and the single fixed
`getContainer(..., "headscale")` id in `src/index.ts` are the same
rule stated twice: SQLite is a single-writer local file. Two
container instances would each hold a different `db.sqlite` and
diverge (nodes registered on one invisible to the other, key
material split). Do not raise `max_instances` without replacing
SQLite with a shared database first (Postgres is in the config
struct — `database.type: postgres` — but is not wired up in this
deployment; that is a separate project, not a config tweak).

## `server_url` — set it to the Cloudflare custom domain

`server_url` is load-bearing: it is baked into OIDC redirect URIs
(`crates/headscale-control/src/oidc.rs` builds
`{server_url}/oidc/callback`) and printed on the login page
(`crates/headscale-control/src/handlers.rs`). If it is wrong,
OIDC login fails and nodes register against the wrong URL.

- In the image, `server_url` comes from `config.yaml`, which the
  container entrypoint renders from a template using
  `$HEADSCALE_SERVER_URL` (see `DOCKERFILE-NOTES.md`).
- At deploy time, `deploy.sh --domain <host>` passes
  `--var HEADSCALE_SERVER_URL:https://<host>`, overriding the
  placeholder in `wrangler.jsonc`. The value must be the public
  `https://` URL clients use — no trailing slash, no port.
- Changing the domain later means changing `server_url` and
  redeploying; existing nodes keep working only if they re-run
  `tailscale up --login-server https://<new-host>`.

## Deploy checklist

Prerequisites (all met for the 2026-11-27 deploy):

- [x] Cloudflare account on the **Workers Paid plan** — Maximal
      `0cd06fd37ee4e07de370821cb3852a8a` (verified: the account already
      runs a container-backed Worker, `crafted` / InstructorBot;
      the subscriptions API returns 403 for this token, so the plan
      was confirmed by that existing usage + a successful deploy,
      not by the subscriptions endpoint).
- [x] Domain `headscale.gia.sh`; zone `gia.sh` on Cloudflare.
      NOTE: `deploy.sh --route` does NOT create the DNS record —
      `deploy.sh` now creates the proxied A record itself (see the
      banner); the first deploy needed it added by hand.
- [x] `../Dockerfile` exists and builds — COPY-only assembly from
      the host-built binary (`docker build -t headscale-rs:latest .`
      passes; 93.7 MB image, verified by `docker export`).
- [x] `docker/entrypoint.sh` renders `config.yaml` from
      `$HEADSCALE_SERVER_URL` (verified: live status page shows
      `Server URL: https://headscale.gia.sh`, MagicDNS `tail.gia.sh`).
- [x] `npm install` run in this directory.

Deploy (all via `deploy.sh`; it refuses without `--confirm`):

1. `cd cloudflare`
2. `./deploy.sh --account-id <id> --domain headscale.example.com`
   — prints the plan, deploys **nothing** (no `--confirm`).
3. Set secrets *before* the first real deploy if OIDC is used:
   `printf '%s' '<secret>' | <path-to-cf-wrangler> secret put OIDC_CLIENT_SECRET`
   (reads from stdin; never paste a secret into argv, a file, or
   chat). Same for `R2_ACCESS_KEY_ID` / `R2_SECRET_ACCESS_KEY` if
   backup sidecar (A) is wired up.
4. `./deploy.sh --account-id <id> --domain headscale.example.com --confirm`
   — builds, pushes, deploys.
5. Pre-DNS check on the workers.dev URL first:
   `curl -s https://headscale-rs.<subdomain>.workers.dev/health`
   → `{"status":"ok"}`. Note: `server_url` will be the custom
   domain, so OIDC/node registration will fail until DNS is live —
   `/health` and `/key` are the meaningful pre-DNS checks.
6. DNS: confirm the custom domain resolves and the certificate is
   active (Cloudflare provisions it automatically for the route).
7. Verify on the custom domain:
   `curl -s https://<domain>/health` → `{"status":"ok"}`
   `curl -s https://<domain>/key` → the server's public keys
   `tailscale up --login-server https://<domain>` from a node.
8. Backup drill: run one R2 backup and one trial restore (see
   above) before calling the deployment done.

## Verify / operate

- Logs: `wrangler tail` (Worker) / container logs via the
  dashboard; observability is enabled in `wrangler.jsonc` at both
  levels (`observability.enabled`, container `logs.enabled`).
  CAVEAT (verified 2026-11-27): from the Muse sandbox, `wrangler
  tail` and `wrangler containers ssh` both fail — they open a raw
  WebSocket that ignores the proxy env vars, and the sandbox egress
  proxy breaks the TLS handshake (`wrong version number`). Use the
  dashboard, or the live `/api/v1` API with the seeded API key
  (see the deploy handoff for the key value — it is NOT in this
  repo). `wrangler containers ssh` may work fine from a normal
  machine; it was not re-tested from one.
- Container shell: `wrangler containers ssh <ID>` (see
  `wrangler containers --help`) — same sandbox caveat as above.
- Admin without a shell: the container was seeded on first start
  from `docker/seed.sqlite` (one API key, SHA-256 hash only — see
  `docker/entrypoint.sh`). Use it for `GET/POST /api/v1/user`,
  `/api/v1/preauthkey`, `/api/v1/node`. The seed only applies when
  `db.sqlite` does not exist yet; a redeploy onto a live instance
  does NOT reset the database.
- Scale: do not raise `max_instances` (see "One instance").
  `sleepAfter = "30m"` in `src/index.ts` means the first request
  after 30 idle minutes waits a few seconds for a cold start.
- Cost: Workers Paid ($5/mo) + per-second container usage
  (vCPU/memory/disk, scale-to-zero when asleep). Check the current
  Containers pricing in the dashboard before approving — prices
  are a billing decision, not a config value, so no price is quoted
  here.

## Files the user must fill in before deploy

- `--account-id` (deploy.sh argument; also accepted as
  `CLOUDFLARE_ACCOUNT_ID`). Never commit a real account ID.
- `--domain` (deploy.sh argument).
- OIDC issuer / client ID in `config.yaml` (if OIDC is used) +
  `OIDC_CLIENT_SECRET` via `secret put`.
- R2 bucket name + S3 credentials (only if backup sidecar (A) is
  wired up).
