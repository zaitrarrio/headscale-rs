//! Plain record types stored in SQLite.
//!
//! Key material is stored as the upstream string forms
//! (`nodekey:<base64>`, `mkey:<base64>`, `discokey:<base64>`); the typed
//! key types live in `headscale_core::keys` and are deliberately not
//! redefined here. Use the `*_parsed` helpers to convert on demand.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRecord {
    pub id: i64,
    pub user_id: i64,
    pub hostname: String,
    pub node_key: String,
    pub machine_key: String,
    pub disco_key: String,
    pub ipv4: String,
    pub ipv6: String,
    pub expiry: Option<String>,
    pub tags: Vec<String>,
    pub ephemeral: bool,
    pub online: bool,
    pub last_seen: Option<String>,
    pub created_at: String,
}

impl NodeRecord {
    /// Convenience constructor for `Db::create_node`: `id` is 0 and
    /// `created_at` is empty — both are assigned by the database.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        user_id: i64,
        hostname: impl Into<String>,
        node_key: impl Into<String>,
        machine_key: impl Into<String>,
        disco_key: impl Into<String>,
        ipv4: impl Into<String>,
        ipv6: impl Into<String>,
    ) -> Self {
        Self {
            id: 0,
            user_id,
            hostname: hostname.into(),
            node_key: node_key.into(),
            machine_key: machine_key.into(),
            disco_key: disco_key.into(),
            ipv4: ipv4.into(),
            ipv6: ipv6.into(),
            expiry: None,
            tags: Vec::new(),
            ephemeral: false,
            online: false,
            last_seen: None,
            created_at: String::new(),
        }
    }

    /// Parse the stored `node_key` string into the core typed key.
    pub fn node_key_parsed(&self) -> anyhow::Result<headscale_core::keys::NodeKey> {
        self.node_key.parse()
    }

    /// Parse the stored `machine_key` string into the core typed key.
    pub fn machine_key_parsed(&self) -> anyhow::Result<headscale_core::keys::MachineKey> {
        self.machine_key.parse()
    }

    /// Parse the stored `disco_key` string into the core typed key.
    pub fn disco_key_parsed(&self) -> anyhow::Result<headscale_core::keys::DiscoKey> {
        self.disco_key.parse()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreAuthKey {
    pub id: i64,
    pub user_id: i64,
    pub key: String,
    pub reusable: bool,
    pub ephemeral: bool,
    pub used: bool,
    pub expiry: Option<String>,
    pub tags: Vec<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiKey {
    pub id: i64,
    pub prefix: String,
    pub hash: String,
    pub expiry: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route {
    pub id: i64,
    pub node_id: i64,
    pub prefix: String,
    pub enabled: bool,
    pub is_primary: bool,
}
