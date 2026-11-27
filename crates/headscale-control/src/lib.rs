//! HTTP control plane for headscale-rs: machine registration, map,
//! REST API, OIDC, DERP upgrade and Prometheus metrics, built on axum.

pub mod auth;
pub mod handlers;
pub mod mapper;
pub mod metrics;
pub mod oidc;
pub mod state;

pub use state::{new_state, router, serve, AppState, MapUpdate};
