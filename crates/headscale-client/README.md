# headscale-client

The `tailscale up` equivalent for headscale-rs: register a node with a
headscale-rs control server, fetch the tailnet map, generate a kernel
WireGuard config, and talk to the DERP relay — plus a thin admin API
client for `/api/v1/*`.

## Quickstart

```sh
# Build (offline; all deps are already in the local cargo cache)
cargo build --offline -p headscale-client

# Connect — the `tailscale up` equivalent
headscale-client up \
  --login-server https://headscale.example.com \
  --authkey hskey-<pre-auth key> \
  --hostname my-laptop

# Without an authkey, `up` prints the interactive auth URL and polls
# until the node is authorized in the browser:
headscale-client up --login-server https://headscale.example.com
```

`up` does, in order:

1. Loads (or generates) machine / node / disco keys in the state dir
   (default `~/.config/headscale-client/`, override with `--state-dir`).
2. Runs the Noise IK handshake against the server (`POST /ts2021`,
   server key from `GET /key`) and registers (`POST /machine/register`).
3. Fetches the map, writes `wg0.conf` (0600) into the state dir, and —
   when `wg-quick` is present — brings `wg0` up with kernel WireGuard.
4. Polls the map every 30 s (exponential backoff, capped at 30 s with
   jitter, after failures) until Ctrl-C.

## Other commands

```sh
headscale-client status [--json]      # peers, IPs, `wg show` when available
headscale-client config               # generated wg.conf, private key redacted
headscale-client config --print       # full wg.conf (private key shown!)
headscale-client down                 # wg-quick down wg0 (or prints the command)
headscale-client ping <node>          # DERP Ping/Pong, else ICMP-via-wg0 note
headscale-client version

# Admin API (Bearer API key; --api-key or $HEADSCALE_API_KEY)
headscale-client admin --server https://headscale.example.com --api-key <key> \
  users list
headscale-client admin users create bob
headscale-client admin nodes list
headscale-client admin preauthkeys list [--user alice]
headscale-client admin preauthkeys create alice --reusable
headscale-client admin routes list
```

## Kernel WireGuard dependency

This crate ships **no userspace WireGuard stack** (boringtun is not
available in this workspace). The data plane is the kernel WireGuard
module driven by the system `wg` / `wg-quick` / `ip` tools. On a host
without them, `up` still registers, writes `wg0.conf`, and prints the
exact command to run on a host that has them — it never claims the
interface is up when it is not. Check with `which wg wg-quick`.

The generated config (`[Interface]` private key = the node key, so the
WireGuard public key is exactly the node key the server knows;
`Address` = the node's tail IPs; `DNS` = the MagicDNS resolvers; one
`[Peer]` per map peer with `AllowedIPs` = peer addresses + advertised
routes, `Endpoint` when the peer has one, `PersistentKeepalive = 25`)
is produced by the pure function `generate_wg_conf` — see
`src/wg.rs`.

## State dir

```
~/.config/headscale-client/
  state.json   # keys, server URL, hostname, node IPs — 0600
  map.json     # last fetched MapResponse
  wg0.conf     # generated WireGuard config — 0600
```

The WireGuard private key is derived from the node key
(`PrivateKey(node_key_bytes)`), so there is one keypair to manage, not
two. Authkeys and API keys are **never** written to disk by this
client, and are never printed or logged.

## Secrets in output

`config` (without `--print`) and `status` redact the private key.
`--print-config` (on `up`) and `config --print` print the full
`wg0.conf` **including the private key**, because `wg-quick` needs it.
That output appears only behind those explicit flags.

## DERP

`src/derp_client.rs` reuses the `headscale-derp` frame codec: raw-TCP
connect (32-byte client key, then `ServerInfo`), or the HTTP upgrade
(`GET /derp`, `Upgrade: derp`, `101`) used by the control plane's
`/derp` route. `send_packet` / `next_recv_packet` / `ping` / `keep_alive`
are covered by tests against the in-process DERP server.

Known interop gap: this implementation's DERP `ServerInfo` payload is
the compact binary form (32-byte server key + version byte), while
upstream Tailscale DERP servers send JSON. This client talks to
headscale-rs DERP servers, not (yet) to upstream DERP servers.

## `/ts2021` framing — read this before debugging register

The server's `POST /ts2021` expects controlbase frames (u32 BE length
+ payload): frame 1 = Noise handshake message 1, optional frame 2 =
one encrypted JSON machine request. A conforming Noise IK initiator
**cannot** produce frame 2 in the same POST body: transport keys only
exist after message 2 is received (`into_transport` errors before
then), so there is no key to encrypt the request with. The server's
single-body encrypted-request design is therefore not implementable
by a standard IK initiator (a unit test in `src/control.rs`,
`initiator_has_no_transport_before_message_2`, proves the point).

What this client does instead — honestly, and verified by the
integration tests:

1. `noise_handshake()` runs the full IK handshake over `/ts2021`
   (msg1 frame only) and verifies message 2. This proves possession
   of the machine key (the server learns it from message 1) and
   verifies the server Noise key from `GET /key`.
2. `register()` / `fetch_map()` then use the server's plain JSON
   machine endpoints (`POST /machine/register`, `GET /machine/map`),
   which dispatch to the exact same `handle_register_inner` /
   `handle_map_inner` logic as the Noise path.

One fidelity gap follows: the JSON path records the node key as the
machine key in the DB (the Noise path would record the real machine
key). The proper fix belongs on the server: a two-round-trip
`/ts2021` session, or HTTP/2-over-Noise like upstream.

## What is verified vs what is not

Verified (see `CLIENT-VERIFICATION.md` for exact commands/outputs):

- Noise IK handshake + register + map against the real in-process
  control server; the node appears in the server DB.
- DERP client ↔ in-process DERP server packet relay, Ping/Pong,
  PeerGone, HTTP-upgrade connect.
- `wg0.conf` generation from a fixture map; state round-trip + 0600.
- The real binary end to end against a live in-process server
  (`up` → registered, IPs allocated, `wg0.conf` written).

Not verified (needs a real host / real Tailscale client):

- A live `tailscale up` interop test against this client/server.
- Kernel WireGuard actually carrying traffic (`wg`/`wg-quick` are
  not installed in this sandbox; `up` reports that and stops at the
  config).
- Real DERP traffic beyond the in-process relay.
