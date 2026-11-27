//! `headscale-client`: the `tailscale up` equivalent for headscale-rs.
//!
//! Re-exports the client library modules. The binary lives in
//! `src/main.rs`.

pub mod api;
pub mod control;
pub mod derp_client;
pub mod state;
pub mod wg;

pub use api::AdminApiClient;
pub use control::{backoff_delay, backoff_delay_with_jitter, ControlClient};
pub use derp_client::DerpClient;
pub use state::ClientState;
pub use wg::{generate_wg_conf, is_wg_available, WgConfigOptions};
