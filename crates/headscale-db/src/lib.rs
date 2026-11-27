//! SQLite storage for headscale-rs: users, nodes, pre-auth keys,
//! API keys and routes.
//!
//! Key material is stored as upstream string forms; typed keys live in
//! `headscale_core::keys`. API-key plaintext is returned exactly once by
//! `Db::create_api_key` and never stored — only its SHA-256 hash is kept.

pub mod models;
pub mod schema;
pub mod store;

pub use models::{ApiKey, NodeRecord, PreAuthKey, Route, User};
pub use store::{hash_api_key, is_expired, now_rfc3339, Db};
