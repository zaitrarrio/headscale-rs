//! Prometheus metrics.
//!
//! The map-update counter is process-global (not part of `AppState`, so
//! the state struct keeps exactly the fields the control contract lists).

use std::sync::atomic::{AtomicU64, Ordering};

use axum::extract::State;
use axum::response::IntoResponse;

use crate::state::AppState;

/// Incremented on every map broadcast (register, map change, ...).
pub static MAP_UPDATES_TOTAL: AtomicU64 = AtomicU64::new(0);

pub fn inc_map_updates() {
    MAP_UPDATES_TOTAL.fetch_add(1, Ordering::Relaxed);
}

pub fn map_updates_total() -> u64 {
    MAP_UPDATES_TOTAL.load(Ordering::Relaxed)
}

/// `GET /metrics` — Prometheus text exposition format.
pub async fn metrics_handler(State(state): State<AppState>) -> impl IntoResponse {
    let (nodes, users, online_nodes) = {
        let db = state.db.lock().await;
        let nodes = db.list_nodes().map(|n| n.len()).unwrap_or(0);
        let users = db.list_users().map(|u| u.len()).unwrap_or(0);
        let online = db
            .list_nodes()
            .map(|ns| ns.iter().filter(|n| n.online).count())
            .unwrap_or(0);
        (nodes, users, online)
    };
    let body = format!(
        "# HELP headscale_nodes_total Total number of nodes\n\
         # TYPE headscale_nodes_total gauge\n\
         headscale_nodes_total {nodes}\n\
         # HELP headscale_users_total Total number of users\n\
         # TYPE headscale_users_total gauge\n\
         headscale_users_total {users}\n\
         # HELP headscale_map_updates_total Total number of map updates broadcast\n\
         # TYPE headscale_map_updates_total counter\n\
         headscale_map_updates_total {}\n\
         # HELP headscale_online_nodes Number of nodes currently marked online\n\
         # TYPE headscale_online_nodes gauge\n\
         headscale_online_nodes {online_nodes}\n",
        map_updates_total()
    );
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4",
        )],
        body,
    )
}
