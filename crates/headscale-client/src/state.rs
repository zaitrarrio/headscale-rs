//! Persistent client state: keys, server URL, hostname and node IPs.
//!
//! Stored as JSON in `<state-dir>/state.json` with `0600` permissions
//! (directory `0700`). The WireGuard private key is derived from the
//! node key — `PrivateKey(node_key_bytes)` — so the WireGuard public key
//! presented to peers is exactly the node key the server knows. No
//! authkey or API key is ever written to the state file.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use headscale_core::keys::{DiscoKey, MachineKey, NodeKey, PrivateKey};
use serde::{Deserialize, Serialize};

/// File name of the state file inside the state directory.
pub const STATE_FILE_NAME: &str = "state.json";
/// File name of the last fetched map inside the state directory.
pub const MAP_FILE_NAME: &str = "map.json";
/// File name of the generated WireGuard config inside the state directory.
pub const WG_CONF_FILE_NAME: &str = "wg0.conf";

/// Everything the client needs to remember across runs.
///
/// Key material is stored in the upstream string forms
/// (`mkey:…`, `nodekey:…`, `discokey:…`, `privkey:…`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientState {
    pub server_url: String,
    pub hostname: String,
    pub machine_key: String,
    pub node_key: String,
    pub disco_key: String,
    pub private_key: String,
    #[serde(default)]
    pub node_ips: Vec<String>,
    #[serde(default)]
    pub advertise_routes: Vec<String>,
    #[serde(default)]
    pub advertise_exit_node: bool,
    #[serde(default)]
    pub accept_routes: bool,
    #[serde(default)]
    pub ephemeral: bool,
    #[serde(default)]
    pub created_at: String,
}

impl ClientState {
    /// Default state directory: `~/.config/headscale-client`.
    pub fn default_dir() -> PathBuf {
        if let Ok(home) = std::env::var("HOME") {
            if !home.is_empty() {
                return PathBuf::from(home).join(".config").join("headscale-client");
            }
        }
        PathBuf::from(".headscale-client")
    }

    pub fn state_file(dir: &Path) -> PathBuf {
        dir.join(STATE_FILE_NAME)
    }

    pub fn map_file(dir: &Path) -> PathBuf {
        dir.join(MAP_FILE_NAME)
    }

    pub fn wg_conf_file(dir: &Path) -> PathBuf {
        dir.join(WG_CONF_FILE_NAME)
    }

    /// Generate a fresh state (fresh machine / node / disco keys).
    pub fn generate(server_url: &str, hostname: &str) -> Self {
        let node_key = NodeKey::generate();
        Self {
            server_url: server_url.trim_end_matches('/').to_string(),
            hostname: hostname.to_string(),
            machine_key: MachineKey::generate().to_string(),
            node_key: node_key.to_string(),
            disco_key: DiscoKey::generate().to_string(),
            // WireGuard private key == node key, so the wg public key is
            // the node key the control plane already knows.
            private_key: PrivateKey(node_key.0).to_string(),
            node_ips: Vec::new(),
            advertise_routes: Vec::new(),
            advertise_exit_node: false,
            accept_routes: false,
            ephemeral: false,
            created_at: chrono::Utc::now().to_rfc3339(),
        }
    }

    /// Load the state file, if it exists.
    pub fn load(dir: &Path) -> Result<Option<Self>> {
        let path = Self::state_file(dir);
        if !path.exists() {
            return Ok(None);
        }
        let text = fs::read_to_string(&path)
            .with_context(|| format!("reading state file {}", path.display()))?;
        let state: Self = serde_json::from_str(&text)
            .with_context(|| format!("parsing state file {}", path.display()))?;
        Ok(Some(state))
    }

    /// Load existing state, or generate + save a fresh one.
    ///
    /// A stored `server_url` wins over the flag unless the flag is given
    /// and differs; in that case the stored URL is updated (the user
    /// re-pointed the client at a different server).
    pub fn load_or_create(
        dir: &Path,
        server_url: Option<&str>,
        hostname: Option<&str>,
    ) -> Result<Self> {
        if let Some(mut state) = Self::load(dir)? {
            if let Some(url) = server_url {
                let url = url.trim_end_matches('/').to_string();
                if url != state.server_url {
                    state.server_url = url;
                }
            }
            if let Some(name) = hostname {
                if !name.is_empty() {
                    state.hostname = name.to_string();
                }
            }
            state.save(dir)?;
            return Ok(state);
        }
        let url = server_url.unwrap_or("http://127.0.0.1:8080");
        let host = hostname.unwrap_or("headscale-client");
        let state = Self::generate(url, host);
        state.save(dir)?;
        Ok(state)
    }

    /// Persist the state file with `0600` permissions (dir `0700`).
    pub fn save(&self, dir: &Path) -> Result<()> {
        fs::create_dir_all(dir).with_context(|| format!("creating state dir {}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        let text = serde_json::to_string_pretty(self)?;
        let path = Self::state_file(dir);
        write_private(&path, text.as_bytes())?;
        Ok(())
    }

    /// The parsed machine (Noise static) key.
    pub fn machine_key_parsed(&self) -> Result<MachineKey> {
        self.machine_key.parse()
    }

    /// The parsed node key.
    pub fn node_key_parsed(&self) -> Result<NodeKey> {
        self.node_key.parse()
    }

    /// The parsed disco key.
    pub fn disco_key_parsed(&self) -> Result<DiscoKey> {
        self.disco_key.parse()
    }

    /// The WireGuard private key (bare base64, as `wg` expects it).
    pub fn private_key_bare_base64(&self) -> Result<String> {
        let key = PrivateKey::parse(&self.private_key)?;
        Ok(key.to_base64())
    }

    /// The node key's public key in bare base64 (the WireGuard public key).
    pub fn node_public_key_bare_base64(&self) -> Result<String> {
        use base64::Engine;
        let node = self.node_key_parsed()?;
        Ok(base64::engine::general_purpose::STANDARD.encode(node.public_key()))
    }
}

/// Write `bytes` to `path` with `0600` permissions on unix.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("writing {}", path.display()))?;
        use std::io::Write;
        file.write_all(bytes)?;
        file.sync_all()?;
        // `mode` only applies on creation; enforce it on existing files too.
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, bytes).with_context(|| format!("writing {}", path.display()))?;
        Ok(())
    }
}

/// Read the last stored map, if any.
pub fn load_map(dir: &Path) -> Result<Option<headscale_core::tailcfg::MapResponse>> {
    let path = ClientState::map_file(dir);
    if !path.exists() {
        return Ok(None);
    }
    let text = fs::read_to_string(&path)?;
    Ok(Some(serde_json::from_str(&text)?))
}

/// Persist the last fetched map (no secrets in a map response).
pub fn save_map(dir: &Path, map: &headscale_core::tailcfg::MapResponse) -> Result<()> {
    fs::create_dir_all(dir)?;
    let text = serde_json::to_string_pretty(map)?;
    fs::write(ClientState::map_file(dir), text)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_state() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_path_buf();
        (dir, path)
    }

    #[test]
    fn state_round_trip_keys_survive_reload() {
        let (_tmp, dir) = temp_state();
        let state = ClientState::generate("http://127.0.0.1:8080", "laptop");
        state.save(&dir).unwrap();
        let back = ClientState::load(&dir).unwrap().unwrap();
        assert_eq!(back.machine_key, state.machine_key);
        assert_eq!(back.node_key, state.node_key);
        assert_eq!(back.disco_key, state.disco_key);
        assert_eq!(back.private_key, state.private_key);
        assert_eq!(back.server_url, "http://127.0.0.1:8080");
        assert_eq!(back.hostname, "laptop");
    }

    #[test]
    fn state_file_is_0600_on_unix() {
        let (_tmp, dir) = temp_state();
        let state = ClientState::generate("http://127.0.0.1:8080", "laptop");
        state.save(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(ClientState::state_file(&dir))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "state file must be 0600, got {mode:o}");
        }
    }

    #[test]
    fn state_file_never_contains_an_authkey() {
        let (_tmp, dir) = temp_state();
        let state = ClientState::generate("http://127.0.0.1:8080", "laptop");
        state.save(&dir).unwrap();
        let text = fs::read_to_string(ClientState::state_file(&dir)).unwrap();
        // An authkey is never a field of the state file; a stray secret
        // must not be smuggled in via any field.
        assert!(!text.contains("authkey"));
        assert!(!text.contains("auth_key"));
        assert!(!text.contains("hskey-"));
    }

    #[test]
    fn wg_private_key_matches_node_key_public() {
        let state = ClientState::generate("http://127.0.0.1:8080", "laptop");
        // PrivateKey(node bytes) => its public key == node key's public key.
        assert_eq!(
            state.private_key_bare_base64().unwrap(),
            state.node_key_parsed().unwrap().to_base64()
        );
        let privkey = PrivateKey::parse(&state.private_key).unwrap();
        assert_eq!(
            privkey.public_key(),
            state.node_key_parsed().unwrap().public_key()
        );
    }

    #[test]
    fn load_or_create_is_stable_across_calls() {
        let (_tmp, dir) = temp_state();
        let a = ClientState::load_or_create(&dir, Some("http://127.0.0.1:8080"), Some("laptop"))
            .unwrap();
        let b = ClientState::load_or_create(&dir, None, None).unwrap();
        assert_eq!(a.node_key, b.node_key);
        assert_eq!(a.machine_key, b.machine_key);
        assert_eq!(a.hostname, "laptop");
    }

    #[test]
    fn load_missing_state_returns_none() {
        let (_tmp, dir) = temp_state();
        assert!(ClientState::load(&dir).unwrap().is_none());
        assert!(load_map(&dir).unwrap().is_none());
    }
}
