//! API-key auth (middleware + helpers) and node-key extraction.

use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use headscale_db::ApiKey;
use serde_json::json;

use crate::state::AppState;

/// Validate a `Bearer <key>` (or bare key) against the stored API keys.
/// Returns the matching record, or `None` for unknown/expired keys.
pub async fn validate_api_key(state: &AppState, bearer: &str) -> Option<ApiKey> {
    let token = bearer.strip_prefix("Bearer ").unwrap_or(bearer).trim();
    if token.is_empty() {
        return None;
    }
    let db = state.db.lock().await;
    db.validate_api_key(token).ok().flatten()
}

/// Extract a node key from request headers: the `NodeKey` header that
/// Tailscale clients send on machine requests.
pub fn node_key_from_header(headers: &HeaderMap) -> Option<String> {
    headers
        .get("NodeKey")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .or_else(|| {
            headers
                .get("X-Node-Key")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string())
        })
}

/// axum middleware for `/api/v1/*`: require `Authorization: Bearer <key>`
/// validated via [`validate_api_key`]; otherwise 401 JSON.
pub async fn api_auth_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let bearer = req
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    match validate_api_key(&state, &bearer).await {
        Some(_) => next.run(req).await,
        None => (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "unauthorized: a valid Bearer API key is required"})),
        )
            .into_response(),
    }
}
