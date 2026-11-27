//! Shared server state, router construction and the `serve` entry point.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context;
use chrono::{DateTime, Utc};
use headscale_core::config::Config;
use headscale_core::derp::DerpMap;
use headscale_core::keys::PrivateKey;
use headscale_core::policy::Policy;
use headscale_db::Db;
use headscale_derp::{serve_stun, DerpServer};
use tokio::sync::{broadcast, Mutex, RwLock};
use tracing::info;

use crate::handlers;
use crate::metrics;

/// What changed, broadcast to streaming `/machine/map` clients.
#[derive(Debug, Clone)]
pub enum MapUpdate {
    /// Rebuild the whole map (new node, policy change, ...).
    Full,
    /// One peer changed (its key is carried for logging only; clients get
    /// a full map rebuild).
    PeerChanged(String),
}

/// Shared state for every handler. Constructed by [`new_state`].
#[derive(Clone)]
pub struct AppState {
    pub config: Config,
    pub db: Arc<Mutex<Db>>,
    pub derp_map: Arc<RwLock<DerpMap>>,
    pub policy: Arc<RwLock<Option<Policy>>>,
    pub node_key: PrivateKey,
    pub machine_key: PrivateKey,
    pub noise_key: PrivateKey,
    pub map_broadcast: broadcast::Sender<MapUpdate>,
    pub online: Arc<Mutex<HashMap<String, DateTime<Utc>>>>,
    /// Embedded DERP server (served via the `/derp` upgrade route and,
    /// when enabled, STUN on `config.derp.server.stun_listen_addr`).
    pub derp_server: Arc<DerpServer>,
}

/// Build the shared state. The DERP map starts as the embedded default
/// and the policy as `None`; the binary replaces them after loading the
/// policy file and fetching the remote DERP map.
pub fn new_state(
    config: Config,
    db: Db,
    node_key: PrivateKey,
    machine_key: PrivateKey,
    noise_key: PrivateKey,
) -> AppState {
    let (tx, _) = broadcast::channel(64);
    let derp_server = Arc::new(DerpServer::new(noise_key.public_key()));
    AppState {
        config,
        db: Arc::new(Mutex::new(db)),
        derp_map: Arc::new(RwLock::new(DerpMap::embedded_default())),
        policy: Arc::new(RwLock::new(None)),
        node_key,
        machine_key,
        noise_key,
        map_broadcast: tx,
        online: Arc::new(Mutex::new(HashMap::new())),
        derp_server,
    }
}

/// Build the axum router for `state`.
pub fn router(state: AppState) -> axum::Router {
    use axum::routing::{delete, get, post};
    use axum::{middleware, Router};

    let api = Router::new()
        .route(
            "/user",
            get(handlers::api_list_users).post(handlers::api_create_user),
        )
        .route("/user/{name}", delete(handlers::api_delete_user))
        .route("/user/{name}/rename", post(handlers::api_rename_user))
        .route("/node", get(handlers::api_list_nodes))
        .route("/node/{id}", delete(handlers::api_delete_node))
        .route("/node/{id}/rename", post(handlers::api_rename_node))
        .route("/node/{id}/expire", post(handlers::api_expire_node))
        .route("/node/{id}/tags", post(handlers::api_tag_node))
        .route(
            "/preauthkey",
            get(handlers::api_list_pre_auth_keys).post(handlers::api_create_pre_auth_key),
        )
        .route(
            "/preauthkey/expire",
            post(handlers::api_expire_pre_auth_key),
        )
        .route(
            "/preauthkey/{key}",
            delete(handlers::api_delete_pre_auth_key),
        )
        .route(
            "/apikey",
            get(handlers::api_list_api_keys).post(handlers::api_create_api_key),
        )
        .route("/apikey/expire", post(handlers::api_expire_api_key))
        .route("/apikey/{prefix}", delete(handlers::api_delete_api_key))
        .route(
            "/policy",
            get(handlers::api_get_policy).put(handlers::api_put_policy),
        )
        .route("/routes", get(handlers::api_list_routes))
        .route("/routes/{id}/enable", post(handlers::api_enable_route))
        .route("/routes/{id}/disable", post(handlers::api_disable_route))
        .route("/routes/{id}/delete", post(handlers::api_delete_route))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::auth::api_auth_middleware,
        ));

    Router::new()
        .route("/health", get(handlers::health))
        .route("/key", get(handlers::public_key))
        .route("/", get(handlers::index))
        .route("/ts2021", post(handlers::ts2021))
        .route("/derp", get(handlers::derp_upgrade))
        .route("/machine/map", get(handlers::machine_map))
        .route("/machine/register", post(handlers::machine_register))
        .route("/machine/key", get(handlers::machine_key))
        .route("/machine/oidc", get(handlers::machine_oidc))
        .route("/oidc/callback", get(handlers::oidc_callback))
        .route(
            "/register/{nodekey}",
            get(handlers::register_form).post(handlers::register_submit),
        )
        .route("/metrics", get(metrics::metrics_handler))
        .nest("/api/v1", api)
        .with_state(state)
}

/// Bind `config.listen_addr` and serve the router.
///
/// DERP is served on the same listener via the `/derp` HTTP upgrade
/// route (there is no separate DERP TCP listener). When
/// `derp.server.enabled`, a STUN UDP listener is spawned on
/// `derp.server.stun_listen_addr`.
pub async fn serve(state: AppState) -> anyhow::Result<()> {
    let addr: SocketAddr = state
        .config
        .listen_addr
        .parse()
        .with_context(|| format!("parsing listen_addr {:?}", state.config.listen_addr))?;
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("binding {addr}"))?;
    let local = listener.local_addr()?;
    info!(
        "headscale-rs listening on {local} (server_url {})",
        state.config.server_url
    );

    if state.config.derp.server.enabled {
        match state
            .config
            .derp
            .server
            .stun_listen_addr
            .parse::<SocketAddr>()
        {
            Ok(stun_addr) => {
                tokio::spawn(async move {
                    if let Err(e) = serve_stun(stun_addr).await {
                        tracing::error!("STUN server on {stun_addr} exited: {e:#}");
                    }
                });
                info!("STUN listening on {stun_addr}");
            }
            Err(e) => {
                tracing::warn!(
                    "derp.server enabled but stun_listen_addr {:?} does not parse: {e}",
                    state.config.derp.server.stun_listen_addr
                );
            }
        }
    }

    axum::serve(listener, router(state))
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("serving HTTP")?;
    info!("headscale-rs shut down cleanly");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    info!("shutdown signal received");
}
