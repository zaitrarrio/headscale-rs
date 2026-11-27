//! HTTP handlers: public pages, machine (Noise + JSON) endpoints,
//! the browser registration flow, DERP upgrade, and the `/api/v1` REST
//! API (Bearer API-key auth is enforced by middleware in `auth.rs`).

use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{Form, Path, Query, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine;
use chrono::{DateTime, Utc};
use headscale_core::ip::IpAllocator;
use headscale_core::keys::{MachineKey, NodeKey};
use headscale_core::tailcfg::{self, MapRequest, RegisterRequest, RegisterResponse};
use headscale_db::{is_expired, now_rfc3339, NodeRecord};
use headscale_derp::{parse_peer_key, parse_send_packet, Frame, FrameType, Relay, RelayResult};
use headscale_noise::{decode_frame, encode_frame, Responder};
use ipnet::IpNet;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::broadcast;
use tracing::{info, warn};

use crate::mapper;
use crate::metrics;
use crate::oidc;
use crate::state::{AppState, MapUpdate};

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn err_json(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({ "error": msg }))).into_response()
}

fn html_response(status: StatusCode, body: String) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        body,
    )
        .into_response()
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn user_profile_for(user: &headscale_db::User) -> tailcfg::UserProfile {
    tailcfg::UserProfile {
        id: user.id as u64,
        login_name: user.name.clone(),
        display_name: user.name.clone(),
        profile_pic_url: String::new(),
    }
}

/// Resolve an expiration input to an RFC3339 timestamp: either an
/// RFC3339 datetime or a duration like `30m` / `24h` / `90s` from now.
fn resolve_expiration(input: &Option<String>) -> Result<Option<String>, String> {
    let Some(s) = input else {
        return Ok(None);
    };
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Ok(Some(dt.with_timezone(&Utc).to_rfc3339()));
    }
    if let Some(secs) = headscale_core::config::parse_duration_secs(s) {
        let dt = Utc::now() + chrono::Duration::seconds(secs as i64);
        return Ok(Some(dt.to_rfc3339()));
    }
    Err(format!(
        "invalid expiration {s:?}: expected RFC3339 or a duration like 30m"
    ))
}

/// Allocate the next free v4+v6 pair, seeded from the DB's allocated IPs.
async fn allocate_ips(state: &AppState) -> anyhow::Result<(String, String)> {
    let allocated = {
        let db = state.db.lock().await;
        db.allocated_ips()?
    };
    let prefixes: Vec<IpNet> = state
        .config
        .ip_prefixes
        .iter()
        .map(|s| s.parse::<IpNet>())
        .collect::<Result<_, _>>()?;
    let mut alloc = IpAllocator::new(&prefixes)?;
    for ip in allocated {
        alloc.mark_allocated(ip);
    }
    let (v4, v6) = alloc.allocate()?;
    Ok((v4.to_string(), v6.to_string()))
}

fn broadcast_map_update(state: &AppState, update: MapUpdate) {
    let _ = state.map_broadcast.send(update);
    metrics::inc_map_updates();
}

/// Load everything `build_map_response` needs.
async fn load_map_data(
    state: &AppState,
) -> anyhow::Result<(
    Vec<headscale_db::User>,
    Vec<NodeRecord>,
    Vec<headscale_db::Route>,
)> {
    let db = state.db.lock().await;
    Ok((db.list_users()?, db.list_nodes()?, db.list_routes()?))
}

// ---------------------------------------------------------------------------
// Shared machine logic (used by both the JSON endpoints and /ts2021)
// ---------------------------------------------------------------------------

/// Register (or re-register) a node. Returns the upstream-shaped
/// `RegisterResponse`; `machine_key` is the Noise static key when the
/// request arrived over `/ts2021`, else `None`.
pub async fn handle_register_inner(
    state: &AppState,
    req: &RegisterRequest,
    machine_key: Option<String>,
) -> anyhow::Result<RegisterResponse> {
    let node_key = if req.node_key.is_empty() {
        req.old_node_key.clone()
    } else {
        req.node_key.clone()
    };
    if node_key.is_empty() {
        anyhow::bail!("register request has no node key");
    }
    let hostname = req
        .hostinfo
        .as_ref()
        .map(|h| h.hostname.clone())
        .filter(|h| !h.is_empty());

    // Re-registration of a known node: refresh its record and authorize.
    if let Some(mut rec) = {
        let db = state.db.lock().await;
        db.get_node_by_key(&node_key)?
    } {
        if let Some(h) = hostname {
            rec.hostname = h;
        }
        if let Some(mk) = machine_key {
            rec.machine_key = mk;
        }
        if let Some(exp) = &req.expiry {
            rec.expiry = Some(exp.clone());
        }
        if req.ephemeral {
            rec.ephemeral = true;
        }
        rec.online = true;
        rec.last_seen = Some(now_rfc3339());
        {
            let db = state.db.lock().await;
            db.update_node(&rec)?;
        }
        let user = {
            let db = state.db.lock().await;
            db.get_user(rec.user_id)?
        };
        broadcast_map_update(state, MapUpdate::PeerChanged(node_key));
        return Ok(RegisterResponse {
            machine_authorized: true,
            user: user.map(|u| user_profile_for(&u)),
            ..Default::default()
        });
    }

    // New node: a valid pre-auth key is required.
    let auth_key = req
        .auth
        .as_ref()
        .map(|a| a.auth_key.clone())
        .unwrap_or_default();
    let pak = {
        let db = state.db.lock().await;
        db.validate_pre_auth_key(&auth_key)?
    };
    let Some(pak) = pak else {
        let auth_url = format!(
            "{}/register/{}",
            state.config.server_url.trim_end_matches('/'),
            node_key
        );
        return Ok(RegisterResponse {
            auth_url: auth_url.clone(),
            machine_authorized: false,
            login: Some(tailcfg::Login {
                provider: String::new(),
                login_url: auth_url,
            }),
            ..Default::default()
        });
    };
    let user = {
        let db = state.db.lock().await;
        db.get_user(pak.user_id)?
    };
    let Some(user) = user else {
        anyhow::bail!("pre-auth key belongs to unknown user {}", pak.user_id);
    };
    {
        let db = state.db.lock().await;
        db.use_pre_auth_key(&auth_key)?;
    }
    let (ipv4, ipv6) = allocate_ips(state).await?;
    let short = node_key
        .trim_start_matches("nodekey:")
        .chars()
        .take(8)
        .collect::<String>();
    let mut rec = NodeRecord::new(
        user.id,
        hostname.unwrap_or_else(|| format!("node-{short}")),
        node_key.clone(),
        machine_key.unwrap_or_else(|| node_key.clone()),
        String::new(),
        ipv4,
        ipv6,
    );
    rec.expiry = if let Some(exp) = &req.expiry {
        Some(exp.clone())
    } else if pak.ephemeral || req.ephemeral {
        let dt =
            Utc::now() + chrono::Duration::seconds(state.config.ephemeral_timeout_secs() as i64);
        Some(dt.to_rfc3339())
    } else {
        None
    };
    rec.tags = pak.tags.clone();
    rec.ephemeral = pak.ephemeral || req.ephemeral;
    rec.online = true;
    rec.last_seen = Some(now_rfc3339());
    {
        let db = state.db.lock().await;
        db.create_node(rec)?;
    }
    broadcast_map_update(state, MapUpdate::PeerChanged(node_key));
    Ok(RegisterResponse {
        machine_authorized: true,
        user: Some(user_profile_for(&user)),
        ..Default::default()
    })
}

/// Build a `MapResponse` for `node_key`, marking the node online.
pub async fn handle_map_inner(
    state: &AppState,
    node_key: &str,
    req: Option<&MapRequest>,
) -> anyhow::Result<tailcfg::MapResponse> {
    let mut rec = {
        let db = state.db.lock().await;
        db.get_node_by_key(node_key)?
    }
    .ok_or_else(|| anyhow::anyhow!("unknown node key"))?;
    if let Some(req) = req {
        if let Some(hostinfo) = &req.hostinfo {
            if !hostinfo.hostname.is_empty() && hostinfo.hostname != rec.hostname {
                rec.hostname = hostinfo.hostname.clone();
            }
        }
    }
    if is_expired(&rec.expiry) {
        anyhow::bail!("node key expired");
    }
    rec.online = true;
    rec.last_seen = Some(now_rfc3339());
    {
        let db = state.db.lock().await;
        db.update_node(&rec)?;
    }
    {
        let mut online = state.online.lock().await;
        online.insert(node_key.to_string(), Utc::now());
    }
    let (users, all_nodes, routes) = load_map_data(state).await?;
    let derp_map = state.derp_map.read().await.clone();
    let policy = state.policy.read().await.clone();
    Ok(mapper::build_map_response(
        &state.config,
        &derp_map,
        &policy,
        &rec,
        &all_nodes,
        &users,
        &routes,
    ))
}

/// Dispatch one decrypted `/ts2021` JSON payload (register or map).
async fn dispatch_noise_request(
    state: &AppState,
    plaintext: &[u8],
    machine_key: Option<String>,
) -> anyhow::Result<Vec<u8>> {
    let value: Value = serde_json::from_slice(plaintext)?;
    let is_register = value.get("auth").is_some()
        || value.get("oldNodeKey").is_some()
        || value.get("ephemeral").is_some();
    if is_register {
        let req: RegisterRequest = serde_json::from_value(value)?;
        let resp = handle_register_inner(state, &req, machine_key).await?;
        Ok(serde_json::to_vec(&resp)?)
    } else {
        let req: MapRequest = serde_json::from_value(value)?;
        let map = handle_map_inner(state, &req.node_key, Some(&req)).await?;
        Ok(serde_json::to_vec(&map)?)
    }
}

// ---------------------------------------------------------------------------
// Public endpoints
// ---------------------------------------------------------------------------

/// `GET /health` → `{"status":"ok"}`.
pub async fn health() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

/// `GET /key` → the server's public keys.
///
/// JSON by default (`{legacyPublicKey, publicKey}`); `text/plain` when
/// the client asks for it (two base64 lines: node key, then Noise key).
pub async fn public_key(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let legacy = b64(&state.node_key.public_key());
    let public = b64(&state.noise_key.public_key());
    let wants_text = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.contains("text/plain"))
        .unwrap_or(false);
    if wants_text {
        (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/plain")],
            format!("{legacy}\n{public}\n"),
        )
            .into_response()
    } else {
        Json(tailcfg::OverTlsPublicKey {
            legacy_public_key: legacy,
            public_key: public,
        })
        .into_response()
    }
}

/// `GET /` — small HTML status page.
pub async fn index(State(state): State<AppState>) -> Response {
    let (nodes, users) = {
        let db = state.db.lock().await;
        (
            db.list_nodes().map(|n| n.len()).unwrap_or(0),
            db.list_users().map(|u| u.len()).unwrap_or(0),
        )
    };
    let server_url = html_escape(&state.config.server_url);
    html_response(
        StatusCode::OK,
        format!(
            "<!DOCTYPE html><html><head><title>headscale-rs</title></head><body>\
             <h1>headscale-rs</h1>\
             <p>Rust port of headscale v0.27 (control server).</p>\
             <p>Server URL: {server_url}</p>\
             <p>Nodes: {nodes} &middot; Users: {users}</p>\
             <ul><li><a href=\"/health\">/health</a></li>\
             <li><a href=\"/key\">/key</a></li>\
             <li><a href=\"/metrics\">/metrics</a></li>\
             <li><a href=\"/machine/map\">/machine/map</a> (needs a registered node key)</li></ul>\
             <p>Register a node with <code>tailscale up --login-server {server_url}</code> \
             or a pre-auth key via <code>POST /machine/register</code>.</p>\
             </body></html>"
        ),
    )
}

// ---------------------------------------------------------------------------
// /ts2021 — Noise handshake + one framed request per HTTP body
// ---------------------------------------------------------------------------

/// `POST /ts2021` — the Tailscale control protocol over Noise IK.
///
/// Streaming, like upstream: the request body is a stream of
/// controlbase frames and the response body is a stream of frames
/// back. The pump task reads frame 1 (Noise handshake message 1),
/// answers with message 2, then decrypts each following frame,
/// dispatches it (register or map) and writes the encrypted response
/// frame. The connection stays open for further requests until the
/// client closes it.
///
/// Known gap: upstream multiplexes many concurrent streams over one
/// Noise connection with HTTP/2; this implementation serves frames
/// sequentially on one connection. See the workspace README.
pub async fn ts2021(State(state): State<AppState>, req: Request) -> Response {
    use tokio_stream::wrappers::ReceiverStream;

    let (resp_tx, resp_rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(32);
    let req_stream = req.into_body().into_data_stream();
    tokio::spawn(async move {
        pump_ts2021(state, req_stream, resp_tx).await;
    });
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/octet-stream")],
        Body::from_stream(ReceiverStream::new(resp_rx)),
    )
        .into_response()
}

/// Frame pump for one `/ts2021` connection: handshake, then one
/// request/response at a time until the client disconnects.
async fn pump_ts2021(
    state: AppState,
    mut req_stream: impl futures::Stream<Item = Result<Bytes, axum::Error>> + Unpin,
    resp_tx: tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>,
) {
    use futures::StreamExt;
    let mut buf: Vec<u8> = Vec::new();
    let mut responder: Option<Responder> = Some(Responder::new(state.noise_key.0));
    let mut transport: Option<headscale_noise::TransportState> = None;
    let mut machine_key: Option<String> = None;
    let mut handshake_done = false;

    while let Some(chunk) = req_stream.next().await {
        let chunk = match chunk {
            Ok(c) => c,
            Err(e) => {
                warn!("ts2021 request stream error: {e}");
                break;
            }
        };
        buf.extend_from_slice(&chunk);
        while let Some((frame, consumed)) = decode_frame(&buf) {
            buf.drain(..consumed);
            if !handshake_done {
                let Some(mut resp) = responder.take() else {
                    break;
                };
                match resp.read_handshake_message(&frame) {
                    Ok(_) => {
                        machine_key = resp
                            .remote_static_key()
                            .map(|k| MachineKey::from_bytes(k).to_string());
                        match resp.write_handshake_message(&[]) {
                            Ok(msg2) => {
                                if resp_tx
                                    .send(Ok(Bytes::from(encode_frame(&msg2))))
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                            }
                            Err(e) => {
                                warn!("ts2021 handshake write failed: {e}");
                                return;
                            }
                        }
                        match resp.into_transport() {
                            Ok(t) => transport = Some(t),
                            Err(e) => {
                                warn!("ts2021 handshake incomplete: {e}");
                                return;
                            }
                        }
                        handshake_done = true;
                    }
                    Err(e) => {
                        warn!("ts2021 Noise handshake failed: {e}");
                        return;
                    }
                }
                continue;
            }
            let Some(transport) = transport.as_mut() else {
                break;
            };
            let plaintext = match transport.decrypt(&frame) {
                Ok(p) => p,
                Err(e) => {
                    warn!("ts2021 Noise decrypt failed: {e}");
                    return;
                }
            };
            match dispatch_noise_request(&state, &plaintext, machine_key.clone()).await {
                Ok(resp_json) => match transport.encrypt(&resp_json) {
                    Ok(enc) => {
                        if resp_tx
                            .send(Ok(Bytes::from(encode_frame(&enc))))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                    Err(e) => {
                        warn!("ts2021 Noise encrypt failed: {e}");
                        return;
                    }
                },
                Err(e) => {
                    warn!("ts2021 machine request failed: {e:#}");
                    return;
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Machine endpoints (plain JSON, no Noise)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct MapQuery {
    pub nodekey: Option<String>,
    pub stream: Option<String>,
}

/// `GET /machine/map?nodekey=...[&stream=1]`.
pub async fn machine_map(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<MapQuery>,
) -> Response {
    let node_key = query
        .nodekey
        .or_else(|| crate::auth::node_key_from_header(&headers));
    let Some(node_key) = node_key.filter(|k| !k.is_empty()) else {
        return err_json(
            StatusCode::UNAUTHORIZED,
            "missing nodekey (query ?nodekey= or NodeKey header)",
        );
    };
    let exists = {
        let db = state.db.lock().await;
        db.get_node_by_key(&node_key).ok().flatten().is_some()
    };
    if !exists {
        return err_json(StatusCode::UNAUTHORIZED, "unknown node key");
    }
    let wants_stream = query
        .stream
        .as_deref()
        .map(|s| s == "1" || s.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if !wants_stream {
        return match handle_map_inner(&state, &node_key, None).await {
            Ok(map) => Json(map).into_response(),
            Err(e) => err_json(StatusCode::BAD_REQUEST, &format!("{e:#}")),
        };
    }
    // Streaming: initial MapResponse, then a fresh MapResponse JSON line
    // on every broadcast, capped at 120 updates / 5 minutes / disconnect.
    let initial = match handle_map_inner(&state, &node_key, None).await {
        Ok(map) => serde_json::to_string(&map).unwrap_or_default(),
        Err(e) => return err_json(StatusCode::BAD_REQUEST, &format!("{e:#}")),
    };
    let rx = state.map_broadcast.subscribe();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    struct StreamState {
        state: AppState,
        node_key: String,
        rx: broadcast::Receiver<MapUpdate>,
        started: bool,
        updates: u32,
        deadline: tokio::time::Instant,
        initial: String,
    }
    let stream_state = StreamState {
        state: state.clone(),
        node_key: node_key.clone(),
        rx,
        started: false,
        updates: 0,
        deadline,
        initial: format!("{initial}\n"),
    };
    let stream = futures::stream::unfold(stream_state, |mut s| async move {
        if !s.started {
            s.started = true;
            let bytes = Bytes::from(s.initial.clone());
            return Some((Ok::<Bytes, std::io::Error>(bytes), s));
        }
        if s.updates >= 120 {
            return None;
        }
        match tokio::time::timeout_at(s.deadline, s.rx.recv()).await {
            Ok(Ok(_)) | Ok(Err(broadcast::error::RecvError::Lagged(_))) => {
                s.updates += 1;
                let line = match handle_map_inner(&s.state, &s.node_key, None).await {
                    Ok(map) => serde_json::to_string(&map).unwrap_or_default() + "\n",
                    Err(_) => return None,
                };
                Some((Ok::<Bytes, std::io::Error>(Bytes::from(line)), s))
            }
            _ => None,
        }
    });
    Body::from_stream(stream).into_response()
}

/// `POST /machine/register` — JSON register (also the shape the Noise
/// path dispatches to).
pub async fn machine_register(
    State(state): State<AppState>,
    Json(req): Json<RegisterRequest>,
) -> Response {
    match handle_register_inner(&state, &req, None).await {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => err_json(StatusCode::BAD_REQUEST, &format!("{e:#}")),
    }
}

/// `GET /machine/key` — the server's public keys (what a node needs to
/// start a Noise handshake).
pub async fn machine_key(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "nodeKey": NodeKey::from_bytes(state.node_key.public_key()).to_string(),
        "machineKey": MachineKey::from_bytes(state.machine_key.public_key()).to_string(),
    }))
}

/// `GET /machine/oidc[?nodekey=...]` — start the OIDC login flow.
pub async fn machine_oidc(
    State(state): State<AppState>,
    Query(query): Query<MapQuery>,
) -> Response {
    if !state.config.oidc.configured() {
        return err_json(
            StatusCode::NOT_IMPLEMENTED,
            "OIDC not configured: set oidc.issuer and oidc.client_id in config.yaml",
        );
    }
    let nodekey = query.nodekey.unwrap_or_default();
    let oidc_state = oidc::encode_state(&nodekey);
    let url = oidc::authorization_url(&state.config, &oidc_state);
    (StatusCode::FOUND, [(header::LOCATION, url)], String::new()).into_response()
}

#[derive(Debug, Deserialize)]
pub struct OidcCallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
}

/// `GET /oidc/callback?code=...&state=...` — finish the OIDC flow.
pub async fn oidc_callback(
    State(state): State<AppState>,
    Query(query): Query<OidcCallbackQuery>,
) -> Response {
    if let Some(error) = query.error {
        return err_json(
            StatusCode::BAD_REQUEST,
            &format!("OIDC provider returned an error: {error}"),
        );
    }
    let Some(code) = query.code.filter(|c| !c.is_empty()) else {
        return err_json(StatusCode::BAD_REQUEST, "missing code in OIDC callback");
    };
    let claims = match oidc::exchange_code(&state.config, &code).await {
        Ok(c) => c,
        Err(e) => {
            return err_json(
                StatusCode::BAD_GATEWAY,
                &format!("OIDC code exchange failed: {e:#}"),
            );
        }
    };
    let login_name = claims.login_name();
    if login_name.is_empty() {
        return err_json(
            StatusCode::BAD_GATEWAY,
            "OIDC id_token carried no email, preferred_username or sub claim",
        );
    }
    let user = {
        let db = state.db.lock().await;
        match db.get_user_by_name(&login_name) {
            Ok(Some(u)) => u,
            Ok(None) => match db.create_user(&login_name) {
                Ok(u) => u,
                Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
            },
            Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
        }
    };
    // If the flow started for a node, authorize that node for this user.
    let mut node_note = String::new();
    if let Some(state_param) = query.state {
        if let Ok(decoded) = oidc::decode_state(&state_param) {
            if !decoded.nodekey.is_empty() {
                let nodekey = decoded.nodekey.clone();
                let mut rec = {
                    let db = state.db.lock().await;
                    db.get_node_by_key(&nodekey).ok().flatten()
                };
                if let Some(rec) = rec.as_mut() {
                    rec.user_id = user.id;
                    rec.expiry = None;
                    if rec.ipv4.is_empty() {
                        if let Ok((v4, v6)) = allocate_ips(&state).await {
                            rec.ipv4 = v4;
                            rec.ipv6 = v6;
                        }
                    }
                    let db = state.db.lock().await;
                    if db.update_node(rec).is_ok() {
                        broadcast_map_update(&state, MapUpdate::PeerChanged(nodekey.clone()));
                        node_note = format!(
                            "<p>Node <code>{}</code> is now authorized for user <code>{}</code>.</p>",
                            html_escape(&nodekey),
                            html_escape(&user.name)
                        );
                    }
                } else {
                    node_note = format!(
                        "<p>Node <code>{}</code> is not known yet — run <code>tailscale up</code> again to register it.</p>",
                        html_escape(&nodekey)
                    );
                }
            }
        }
    }
    html_response(
        StatusCode::OK,
        format!(
            "<!DOCTYPE html><html><head><title>headscale-rs — login complete</title></head><body>\
             <h1>Login complete</h1><p>Signed in as <code>{}</code> via OIDC.</p>{node_note}\
             <p>You can close this window and run <code>tailscale up</code> on the node.</p>\
             <p><em>Note: this build decodes the id_token claims without verifying the \
             JWT signature against the provider JWKS (see README).</em></p></body></html>",
            html_escape(&login_name)
        ),
    )
}

// ---------------------------------------------------------------------------
// Browser registration flow: GET/POST /register/:nodekey
// ---------------------------------------------------------------------------

/// `GET /register/:nodekey` — HTML form asking for a user + pre-auth key.
pub async fn register_form(Path(nodekey): Path<String>) -> Response {
    let key = html_escape(&nodekey);
    html_response(
        StatusCode::OK,
        format!(
            "<!DOCTYPE html><html><head><title>Register node</title></head><body>\
             <h1>Register node</h1>\
             <p>Node key: <code>{key}</code></p>\
             <form method=\"post\" action=\"/register/{key}\">\
             <label>User: <input name=\"user\" required></label><br>\
             <label>Pre-auth key: <input name=\"key\" required></label><br>\
             <button type=\"submit\">Register node</button></form>\
             <p>Create a pre-auth key with <code>headscale preauthkeys create --user &lt;user&gt;</code>.</p>\
             </body></html>"
        ),
    )
}

#[derive(Debug, Deserialize)]
pub struct RegisterForm {
    pub user: String,
    pub key: String,
}

/// `POST /register/:nodekey` — validate the pre-auth key and authorize
/// the node (creating its record if the node has not registered yet).
pub async fn register_submit(
    State(state): State<AppState>,
    Path(nodekey): Path<String>,
    Form(form): Form<RegisterForm>,
) -> Response {
    let fail_page = |msg: &str| {
        html_response(
            StatusCode::FORBIDDEN,
            format!(
                "<!DOCTYPE html><html><body><h1>Registration failed</h1><p>{}</p>\
                 <p><a href=\"/register/{}\">Try again</a></p></body></html>",
                html_escape(msg),
                html_escape(&nodekey)
            ),
        )
    };
    let pak = {
        let db = state.db.lock().await;
        db.validate_pre_auth_key(&form.key).ok().flatten()
    };
    let Some(pak) = pak else {
        return fail_page("invalid, expired, or already-used pre-auth key");
    };
    let user = {
        let db = state.db.lock().await;
        db.get_user_by_name(&form.user).ok().flatten()
    };
    let Some(user) = user else {
        return fail_page(&format!("unknown user {:?}", form.user));
    };
    if pak.user_id != user.id {
        return fail_page("pre-auth key belongs to a different user");
    }
    {
        let db = state.db.lock().await;
        if let Err(e) = db.use_pre_auth_key(&form.key) {
            return fail_page(&format!("{e:#}"));
        }
    }
    let outcome: anyhow::Result<(String, String, String)> = async {
        let mut rec = {
            let db = state.db.lock().await;
            db.get_node_by_key(&nodekey)?
        };
        match rec.as_mut() {
            Some(rec) => {
                rec.user_id = user.id;
                rec.expiry = None;
                rec.tags = pak.tags.clone();
                rec.ephemeral = pak.ephemeral;
                if rec.ipv4.is_empty() {
                    let (v4, v6) = allocate_ips(&state).await?;
                    rec.ipv4 = v4;
                    rec.ipv6 = v6;
                }
                let db = state.db.lock().await;
                db.update_node(rec)?;
                Ok((rec.hostname.clone(), rec.ipv4.clone(), rec.ipv6.clone()))
            }
            None => {
                let (ipv4, ipv6) = allocate_ips(&state).await?;
                let short = nodekey
                    .trim_start_matches("nodekey:")
                    .chars()
                    .take(8)
                    .collect::<String>();
                let mut new_rec = NodeRecord::new(
                    user.id,
                    format!("node-{short}"),
                    nodekey.clone(),
                    nodekey.clone(),
                    String::new(),
                    ipv4,
                    ipv6,
                );
                new_rec.tags = pak.tags.clone();
                new_rec.ephemeral = pak.ephemeral;
                let db = state.db.lock().await;
                let created = db.create_node(new_rec)?;
                Ok((created.hostname, created.ipv4, created.ipv6))
            }
        }
    }
    .await;
    match outcome {
        Ok((hostname, ipv4, ipv6)) => {
            broadcast_map_update(&state, MapUpdate::PeerChanged(nodekey.clone()));
            html_response(
                StatusCode::OK,
                format!(
                    "<!DOCTYPE html><html><head><title>Node registered</title></head><body>\
                     <h1>Node registered</h1>\
                     <p>Node <code>{}</code> ({}) is now authorized for user <code>{}</code>.</p>\
                     <p>IPv4: <code>{}</code><br>IPv6: <code>{}</code></p>\
                     <p>Run <code>tailscale up</code> on the node to fetch its map.</p></body></html>",
                    html_escape(&nodekey),
                    html_escape(&hostname),
                    html_escape(&user.name),
                    html_escape(&ipv4),
                    html_escape(&ipv6)
                ),
            )
        }
        Err(e) => fail_page(&format!("{e:#}")),
    }
}

// ---------------------------------------------------------------------------
// DERP upgrade: GET /derp
// ---------------------------------------------------------------------------

/// `GET /derp` with `Upgrade: derp` — hand the upgraded connection to
/// the DERP relay. The `DerpServer` itself only accepts raw `TcpStream`s,
/// so the frame pump is implemented here over the hyper `Upgraded`
/// stream using the public `Relay` + `Frame` API (same wire behaviour:
/// 32-byte client key, `ServerInfo` frame, `SendPacket` relay,
/// `Ping`→`Pong`, `KeepAlive` echo, `Watch`, `ClosePeer`).
pub async fn derp_upgrade(State(state): State<AppState>, req: Request) -> Response {
    let is_derp = req
        .headers()
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("derp"))
        .unwrap_or(false);
    if !is_derp {
        return err_json(
            StatusCode::BAD_REQUEST,
            "expected Upgrade: derp (this endpoint only serves DERP relay connections)",
        );
    }
    let mut req = req;
    let upgrade = hyper::upgrade::on(&mut req);
    let relay = state.derp_server.relay();
    let server_key = state.derp_server.server_key();
    tokio::spawn(async move {
        match upgrade.await {
            Ok(upgraded) => {
                pump_derp_over_upgraded(relay, server_key, upgraded).await;
            }
            Err(e) => warn!("DERP upgrade failed: {e}"),
        }
    });
    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::UPGRADE, "derp")
        .header(header::CONNECTION, "upgrade")
        .body(Body::empty())
        .unwrap()
}

async fn pump_derp_over_upgraded(
    relay: Arc<Relay>,
    server_key: [u8; 32],
    upgraded: hyper::upgrade::Upgraded,
) {
    // `Upgraded` speaks hyper's `Read`/`Write` traits; adapt it to
    // tokio's `AsyncRead`/`AsyncWrite` before splitting.
    let io = hyper_util::rt::TokioIo::new(upgraded);
    let (mut reader, mut writer) = tokio::io::split(io);
    let mut client_key = [0u8; 32];
    if reader.read_exact(&mut client_key).await.is_err() {
        return;
    }
    info!("DERP client connected (via /derp upgrade)");
    let mut rx = relay.register(client_key).await;
    let (local_tx, mut local_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    let writer_task = tokio::spawn(async move {
        let info = headscale_derp::server::server_info_frame(server_key).encode();
        if writer.write_all(&info).await.is_err() {
            return;
        }
        loop {
            tokio::select! {
                Some(bytes) = rx.recv() => {
                    if writer.write_all(&bytes).await.is_err() { break; }
                }
                Some(bytes) = local_rx.recv() => {
                    if writer.write_all(&bytes).await.is_err() { break; }
                }
                else => break,
            }
        }
        let _ = writer.flush().await;
    });
    loop {
        let frame = match Frame::read_frame(&mut reader).await {
            Ok(Some(f)) => f,
            _ => break,
        };
        match frame.frame_type {
            FrameType::SendPacket => {
                let Some((dst, packet)) = parse_send_packet(&frame) else {
                    warn!("DERP: malformed SendPacket, ignoring");
                    continue;
                };
                if relay.send_to(client_key, dst, packet).await == RelayResult::PeerGone {
                    let _ = local_tx.send(Frame::peer_gone(dst).encode()).await;
                }
            }
            FrameType::Ping => {
                let _ = local_tx.send(Frame::pong(&frame.data).encode()).await;
            }
            FrameType::KeepAlive => {
                let _ = local_tx.send(Frame::keep_alive().encode()).await;
            }
            FrameType::Watch => {
                relay.add_watcher(client_key).await;
            }
            FrameType::ClosePeer => {
                if let Some(peer) = parse_peer_key(&frame) {
                    relay.unregister(&peer).await;
                }
            }
            _ => {}
        }
    }
    writer_task.abort();
    relay.unregister(&client_key).await;
    info!("DERP client disconnected (via /derp upgrade)");
}

// ---------------------------------------------------------------------------
// /api/v1 REST API (Bearer API-key auth via middleware)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct CreateUserBody {
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct RenameBody {
    #[serde(rename = "newName", alias = "new_name", alias = "name")]
    pub new_name: String,
}

#[derive(Debug, Deserialize)]
pub struct TagNodeBody {
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreatePreAuthKeyBody {
    pub user: String,
    #[serde(default)]
    pub reusable: bool,
    #[serde(default)]
    pub ephemeral: bool,
    #[serde(default)]
    pub expiration: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct ExpirePreAuthKeyBody {
    pub key: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateApiKeyBody {
    #[serde(default)]
    pub expiration: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ExpireApiKeyBody {
    pub prefix: String,
}

fn db_err(e: anyhow::Error) -> Response {
    err_json(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}"))
}

/// `GET /api/v1/user`
pub async fn api_list_users(State(state): State<AppState>) -> Response {
    let db = state.db.lock().await;
    match db.list_users() {
        Ok(users) => Json(users).into_response(),
        Err(e) => db_err(e),
    }
}

/// `POST /api/v1/user {"name"}` → 201
pub async fn api_create_user(
    State(state): State<AppState>,
    Json(body): Json<CreateUserBody>,
) -> Response {
    if body.name.trim().is_empty() {
        return err_json(StatusCode::BAD_REQUEST, "user name must not be empty");
    }
    let db = state.db.lock().await;
    match db.create_user(&body.name) {
        Ok(user) => (StatusCode::CREATED, Json(user)).into_response(),
        Err(e) => err_json(StatusCode::CONFLICT, &format!("{e:#}")),
    }
}

/// `DELETE /api/v1/user/:name`
pub async fn api_delete_user(State(state): State<AppState>, Path(name): Path<String>) -> Response {
    let id = {
        let db = state.db.lock().await;
        match db.get_user_by_name(&name) {
            Ok(Some(u)) => u.id,
            Ok(None) => return err_json(StatusCode::NOT_FOUND, "unknown user"),
            Err(e) => return db_err(e),
        }
    };
    let db = state.db.lock().await;
    match db.delete_user(id) {
        Ok(()) => Json(json!({ "status": "ok" })).into_response(),
        Err(e) => db_err(e),
    }
}

/// `POST /api/v1/user/:name/rename {"newName"}`
pub async fn api_rename_user(
    State(state): State<AppState>,
    Path(name): Path<String>,
    Json(body): Json<RenameBody>,
) -> Response {
    if body.new_name.trim().is_empty() {
        return err_json(StatusCode::BAD_REQUEST, "newName must not be empty");
    }
    let id = {
        let db = state.db.lock().await;
        match db.get_user_by_name(&name) {
            Ok(Some(u)) => u.id,
            Ok(None) => return err_json(StatusCode::NOT_FOUND, "unknown user"),
            Err(e) => return db_err(e),
        }
    };
    let db = state.db.lock().await;
    match db.rename_user(id, &body.new_name) {
        Ok(()) => Json(json!({ "status": "ok" })).into_response(),
        Err(e) => err_json(StatusCode::CONFLICT, &format!("{e:#}")),
    }
}

/// `GET /api/v1/node`
pub async fn api_list_nodes(State(state): State<AppState>) -> Response {
    let db = state.db.lock().await;
    match db.list_nodes() {
        Ok(nodes) => Json(nodes).into_response(),
        Err(e) => db_err(e),
    }
}

/// `DELETE /api/v1/node/:id`
pub async fn api_delete_node(State(state): State<AppState>, Path(id): Path<i64>) -> Response {
    let db = state.db.lock().await;
    match db.delete_node(id) {
        Ok(()) => {
            broadcast_map_update(&state, MapUpdate::Full);
            Json(json!({ "status": "ok" })).into_response()
        }
        Err(e) => err_json(StatusCode::NOT_FOUND, &format!("{e:#}")),
    }
}

/// `POST /api/v1/node/:id/rename {"name"}`
pub async fn api_rename_node(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(body): Json<RenameBody>,
) -> Response {
    if body.new_name.trim().is_empty() {
        return err_json(StatusCode::BAD_REQUEST, "name must not be empty");
    }
    let db = state.db.lock().await;
    match db.rename_node(id, &body.new_name) {
        Ok(()) => {
            broadcast_map_update(&state, MapUpdate::Full);
            Json(json!({ "status": "ok" })).into_response()
        }
        Err(e) => err_json(StatusCode::NOT_FOUND, &format!("{e:#}")),
    }
}

/// `POST /api/v1/node/:id/expire`
pub async fn api_expire_node(State(state): State<AppState>, Path(id): Path<i64>) -> Response {
    let db = state.db.lock().await;
    match db.expire_node(id, None) {
        Ok(()) => {
            broadcast_map_update(&state, MapUpdate::Full);
            Json(json!({ "status": "ok" })).into_response()
        }
        Err(e) => err_json(StatusCode::NOT_FOUND, &format!("{e:#}")),
    }
}

/// `POST /api/v1/node/:id/tags {"tags":[]}`
pub async fn api_tag_node(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(body): Json<TagNodeBody>,
) -> Response {
    let db = state.db.lock().await;
    match db.set_node_tags(id, &body.tags) {
        Ok(()) => {
            broadcast_map_update(&state, MapUpdate::Full);
            Json(json!({ "status": "ok" })).into_response()
        }
        Err(e) => err_json(StatusCode::NOT_FOUND, &format!("{e:#}")),
    }
}

/// `GET /api/v1/preauthkey[?user=...]`
pub async fn api_list_pre_auth_keys(
    State(state): State<AppState>,
    Query(query): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let user_id: Option<i64> = match query.get("user") {
        Some(name) => {
            let db = state.db.lock().await;
            match db.get_user_by_name(name) {
                Ok(Some(u)) => Some(u.id),
                Ok(None) => return err_json(StatusCode::NOT_FOUND, "unknown user"),
                Err(e) => return db_err(e),
            }
        }
        None => None,
    };
    let db = state.db.lock().await;
    match db.list_pre_auth_keys(user_id) {
        Ok(keys) => Json(keys).into_response(),
        Err(e) => db_err(e),
    }
}

/// `POST /api/v1/preauthkey {user, reusable, ephemeral, expiration, tags}`
/// → 201 with the created key record (including the key itself).
pub async fn api_create_pre_auth_key(
    State(state): State<AppState>,
    Json(body): Json<CreatePreAuthKeyBody>,
) -> Response {
    let expiry = match resolve_expiration(&body.expiration) {
        Ok(e) => e,
        Err(msg) => return err_json(StatusCode::BAD_REQUEST, &msg),
    };
    let user_id = {
        let db = state.db.lock().await;
        match db.get_user_by_name(&body.user) {
            Ok(Some(u)) => u.id,
            Ok(None) => return err_json(StatusCode::NOT_FOUND, "unknown user"),
            Err(e) => return db_err(e),
        }
    };
    let db = state.db.lock().await;
    match db.create_pre_auth_key(user_id, body.reusable, body.ephemeral, expiry, &body.tags) {
        Ok(key) => (StatusCode::CREATED, Json(key)).into_response(),
        Err(e) => db_err(e),
    }
}

/// `POST /api/v1/preauthkey/expire {"key"}`
pub async fn api_expire_pre_auth_key(
    State(state): State<AppState>,
    Json(body): Json<ExpirePreAuthKeyBody>,
) -> Response {
    let id = {
        let db = state.db.lock().await;
        match db.list_pre_auth_keys(None) {
            Ok(keys) => keys.into_iter().find(|k| k.key == body.key).map(|k| k.id),
            Err(e) => return db_err(e),
        }
    };
    let Some(id) = id else {
        return err_json(StatusCode::NOT_FOUND, "unknown pre-auth key");
    };
    let db = state.db.lock().await;
    match db.expire_pre_auth_key(id) {
        Ok(()) => Json(json!({ "status": "ok" })).into_response(),
        Err(e) => db_err(e),
    }
}

/// `DELETE /api/v1/preauthkey/:key`
pub async fn api_delete_pre_auth_key(
    State(state): State<AppState>,
    Path(key): Path<String>,
) -> Response {
    let id = {
        let db = state.db.lock().await;
        match db.list_pre_auth_keys(None) {
            Ok(keys) => keys.into_iter().find(|k| k.key == key).map(|k| k.id),
            Err(e) => return db_err(e),
        }
    };
    let Some(id) = id else {
        return err_json(StatusCode::NOT_FOUND, "unknown pre-auth key");
    };
    let db = state.db.lock().await;
    match db.delete_pre_auth_key(id) {
        Ok(()) => Json(json!({ "status": "ok" })).into_response(),
        Err(e) => db_err(e),
    }
}

fn api_key_view(k: &headscale_db::ApiKey) -> Value {
    json!({
        "id": k.id,
        "prefix": k.prefix,
        "expiry": k.expiry,
        "createdAt": k.created_at,
    })
}

/// `GET /api/v1/apikey` (hashes are never returned).
pub async fn api_list_api_keys(State(state): State<AppState>) -> Response {
    let db = state.db.lock().await;
    match db.list_api_keys() {
        Ok(keys) => Json(keys.iter().map(api_key_view).collect::<Vec<_>>()).into_response(),
        Err(e) => db_err(e),
    }
}

/// `POST /api/v1/apikey` → 201; the plaintext key is returned exactly once.
pub async fn api_create_api_key(
    State(state): State<AppState>,
    Json(body): Json<CreateApiKeyBody>,
) -> Response {
    let expiry = match resolve_expiration(&body.expiration) {
        Ok(e) => e,
        Err(msg) => return err_json(StatusCode::BAD_REQUEST, &msg),
    };
    let db = state.db.lock().await;
    match db.create_api_key(expiry) {
        Ok((rec, plaintext)) => (
            StatusCode::CREATED,
            Json(json!({
                "id": rec.id,
                "prefix": rec.prefix,
                "apiKey": plaintext,
                "expiry": rec.expiry,
                "createdAt": rec.created_at,
            })),
        )
            .into_response(),
        Err(e) => db_err(e),
    }
}

/// `POST /api/v1/apikey/expire {"prefix"}`
pub async fn api_expire_api_key(
    State(state): State<AppState>,
    Json(body): Json<ExpireApiKeyBody>,
) -> Response {
    let id = {
        let db = state.db.lock().await;
        match db.list_api_keys() {
            Ok(keys) => keys
                .into_iter()
                .find(|k| k.prefix == body.prefix)
                .map(|k| k.id),
            Err(e) => return db_err(e),
        }
    };
    let Some(id) = id else {
        return err_json(StatusCode::NOT_FOUND, "unknown API key prefix");
    };
    let db = state.db.lock().await;
    match db.expire_api_key(id) {
        Ok(()) => Json(json!({ "status": "ok" })).into_response(),
        Err(e) => db_err(e),
    }
}

/// `DELETE /api/v1/apikey/:prefix`
pub async fn api_delete_api_key(
    State(state): State<AppState>,
    Path(prefix): Path<String>,
) -> Response {
    let id = {
        let db = state.db.lock().await;
        match db.list_api_keys() {
            Ok(keys) => keys.into_iter().find(|k| k.prefix == prefix).map(|k| k.id),
            Err(e) => return db_err(e),
        }
    };
    let Some(id) = id else {
        return err_json(StatusCode::NOT_FOUND, "unknown API key prefix");
    };
    let db = state.db.lock().await;
    match db.delete_api_key(id) {
        Ok(()) => Json(json!({ "status": "ok" })).into_response(),
        Err(e) => db_err(e),
    }
}

/// `GET /api/v1/policy` — the parsed policy as JSON, or `{}`.
pub async fn api_get_policy(State(state): State<AppState>) -> Response {
    let policy = state.policy.read().await;
    match policy.as_ref() {
        Some(p) => match serde_json::to_value(p) {
            Ok(v) => Json(v).into_response(),
            Err(e) => db_err(anyhow::anyhow!(e)),
        },
        None => Json(json!({})).into_response(),
    }
}

/// `PUT /api/v1/policy` — body is HuJSON text; validated, stored to
/// `config.policy.path` when set, and reloaded into state.
pub async fn api_put_policy(State(state): State<AppState>, body: Bytes) -> Response {
    let text = match String::from_utf8(body.to_vec()) {
        Ok(t) => t,
        Err(_) => return err_json(StatusCode::BAD_REQUEST, "policy body must be UTF-8 text"),
    };
    let policy = match headscale_core::policy::Policy::parse_hujson(&text) {
        Ok(p) => p,
        Err(e) => return err_json(StatusCode::BAD_REQUEST, &format!("invalid policy: {e:#}")),
    };
    if !state.config.policy.path.is_empty() {
        let path = std::path::Path::new(&state.config.policy.path);
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        if let Err(e) = std::fs::write(path, &text) {
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("writing policy file: {e:#}"),
            );
        }
    }
    {
        let mut guard = state.policy.write().await;
        *guard = Some(policy);
    }
    broadcast_map_update(&state, MapUpdate::Full);
    Json(json!({ "status": "ok" })).into_response()
}

/// `GET /api/v1/routes`
pub async fn api_list_routes(State(state): State<AppState>) -> Response {
    let db = state.db.lock().await;
    match db.list_routes() {
        Ok(routes) => Json(routes).into_response(),
        Err(e) => db_err(e),
    }
}

async fn set_route_enabled(state: &AppState, id: i64, enabled: bool) -> Response {
    let db = state.db.lock().await;
    match db.set_route_enabled(id, enabled) {
        Ok(()) => {
            broadcast_map_update(state, MapUpdate::Full);
            Json(json!({ "status": "ok" })).into_response()
        }
        Err(e) => err_json(StatusCode::NOT_FOUND, &format!("{e:#}")),
    }
}

/// `POST /api/v1/routes/:id/enable`
pub async fn api_enable_route(State(state): State<AppState>, Path(id): Path<i64>) -> Response {
    set_route_enabled(&state, id, true).await
}

/// `POST /api/v1/routes/:id/disable`
pub async fn api_disable_route(State(state): State<AppState>, Path(id): Path<i64>) -> Response {
    set_route_enabled(&state, id, false).await
}

/// `POST /api/v1/routes/:id/delete`
pub async fn api_delete_route(State(state): State<AppState>, Path(id): Path<i64>) -> Response {
    let db = state.db.lock().await;
    match db.delete_route(id) {
        Ok(()) => {
            broadcast_map_update(&state, MapUpdate::Full);
            Json(json!({ "status": "ok" })).into_response()
        }
        Err(e) => err_json(StatusCode::NOT_FOUND, &format!("{e:#}")),
    }
}
