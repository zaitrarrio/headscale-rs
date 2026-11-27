//! Control-plane client: Noise IK over `/ts2021` + the JSON machine
//! endpoints (`/machine/register`, `/machine/map`).
//!
//! # `/ts2021` framing — read before changing this file
//!
//! The server's `POST /ts2021` handler expects controlbase frames
//! (`u32` big-endian length + payload): frame 1 is the Noise handshake
//! message 1, and an optional frame 2 is one encrypted JSON machine
//! request. The response is frame(s): handshake message 2, then the
//! encrypted JSON response.
//!
//! A conforming Noise IK initiator **cannot** produce frame 2 in the
//! same POST body: the transport keys are derived by `Split()` only
//! after message 2 is received (`into_transport` errors with "Noise
//! handshake is not complete" before then), so there is no key with
//! which to encrypt the request before the server has answered. The
//! server's single-body encrypted-request design is therefore not
//! implementable by a standard IK initiator; the fix belongs on the
//! server (a two-round-trip session, or HTTP/2-over-Noise like
//! upstream). This client does the honest thing instead:
//!
//! 1. `noise_handshake()` performs the full IK handshake over
//!    `/ts2021` (msg1 frame only) and verifies message 2. This proves
//!    possession of the machine key to the server — the server learns
//!    the initiator's static (machine) key from message 1 — and
//!    verifies the server's Noise key fetched from `GET /key`.
//! 2. `register()` / `fetch_map()` then use the server's plain JSON
//!    machine endpoints, which dispatch to the exact same
//!    `handle_register_inner` / `handle_map_inner` logic as the Noise
//!    path. One known fidelity gap: the JSON path records the node key
//!    as the machine key in the DB (the Noise path would record the
//!    real machine key), because the JSON handler is not told the
//!    machine key.
//!
//! Each map poll performs a fresh handshake (the server keeps no
//! Noise session between requests), so the map loop is a poll loop,
//! not a long-lived stream.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use base64::Engine;
use headscale_core::keys::{DiscoKey, MachineKey, NodeKey};
use headscale_core::tailcfg::{
    Hostinfo, MapRequest, MapResponse, OverTlsPublicKey, RegisterAuth, RegisterRequest,
    RegisterResponse,
};
use headscale_noise::{decode_frame, encode_frame, Initiator, TransportState};
use reqwest::{Client, StatusCode};
use tokio::sync::RwLock;
use tracing::warn;

/// Default interval between map polls in the `up` loop.
pub const MAP_POLL_INTERVAL: Duration = Duration::from_secs(30);
/// How long `register_interactive` waits between register attempts.
pub const REGISTER_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// The control client: one login server, one set of keys.
pub struct ControlClient {
    server_url: String,
    machine_key: MachineKey,
    node_key: NodeKey,
    disco_key: DiscoKey,
    http: Client,
    /// Cached server Noise public key (`GET /key`).
    server_noise_key: RwLock<Option<[u8; 32]>>,
    /// The most recently fetched map, shared with the `up` loop / `status`.
    latest_map: Arc<RwLock<Option<MapResponse>>>,
}

impl ControlClient {
    pub fn new(
        server_url: &str,
        machine_key: MachineKey,
        node_key: NodeKey,
        disco_key: DiscoKey,
    ) -> Self {
        Self {
            server_url: server_url.trim_end_matches('/').to_string(),
            machine_key,
            node_key,
            disco_key,
            http: Client::builder()
                .user_agent("headscale-client/0.27.0")
                .build()
                .expect("reqwest client builds"),
            server_noise_key: RwLock::new(None),
            latest_map: Arc::new(RwLock::new(None)),
        }
    }

    pub fn server_url(&self) -> &str {
        &self.server_url
    }

    pub fn node_key(&self) -> &NodeKey {
        &self.node_key
    }

    pub fn latest_map(&self) -> Arc<RwLock<Option<MapResponse>>> {
        Arc::clone(&self.latest_map)
    }

    /// Fetch (and cache) the server's Noise public key from `GET /key`.
    ///
    /// The JSON form is `{legacyPublicKey, publicKey}` where `publicKey`
    /// is the bare base64 of the 32-byte Noise static public key.
    pub async fn server_noise_key(&self) -> Result<[u8; 32]> {
        if let Some(key) = *self.server_noise_key.read().await {
            return Ok(key);
        }
        let url = format!("{}/key", self.server_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .with_context(|| format!("GET {url}"))?;
        if !resp.status().is_success() {
            anyhow::bail!("GET /key failed: HTTP {}", resp.status());
        }
        let keys: OverTlsPublicKey = resp.json().await.context("parsing GET /key")?;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(keys.public_key.trim())
            .context("decoding server Noise public key")?;
        if raw.len() != 32 {
            anyhow::bail!(
                "server Noise public key must be 32 bytes, got {}",
                raw.len()
            );
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&raw);
        *self.server_noise_key.write().await = Some(key);
        Ok(key)
    }

    /// Full Noise IK handshake over `POST /ts2021` (msg1 frame only).
    ///
    /// Returns the client-side transport state. The server discards its
    /// side of the transport after the response (one request per HTTP
    /// body), so this proves the handshake — it does not open a session
    /// that a later request could reuse. See the module docs.
    pub async fn noise_handshake(&self) -> Result<TransportState> {
        let remote = self.server_noise_key().await?;
        let mut initiator = Initiator::new(self.machine_key.0, remote);
        let msg1 = initiator
            .write_handshake_message(&[])
            .context("building Noise handshake message 1")?;
        let body = encode_frame(&msg1);
        let url = format!("{}/ts2021", self.server_url);
        let resp = self
            .http
            .post(&url)
            .header("Content-Type", "application/octet-stream")
            .body(body)
            .send()
            .await
            .with_context(|| format!("POST {url}"))?;
        let status = resp.status();
        let bytes = resp.bytes().await.context("reading /ts2021 body")?;
        if status != StatusCode::OK {
            anyhow::bail!(
                "POST /ts2021 failed: HTTP {status}: {}",
                String::from_utf8_lossy(&bytes)
            );
        }
        let (msg2, _consumed) = decode_frame(&bytes)
            .ok_or_else(|| anyhow!("POST /ts2021 response has no Noise handshake frame"))?;
        let _payload = initiator
            .read_handshake_message(&msg2)
            .context("reading Noise handshake message 2")?;
        initiator
            .into_transport()
            .context("completing Noise handshake")
    }

    /// Register (or re-register) this node.
    ///
    /// Runs the Noise handshake first (see module docs), then POSTs the
    /// JSON `RegisterRequest` to `/machine/register`. The authkey, when
    /// given, is sent only in that request body and is never logged.
    pub async fn register(
        &self,
        authkey: Option<&str>,
        hostinfo: &Hostinfo,
        ephemeral: bool,
    ) -> Result<RegisterResponse> {
        // Prove the machine key + verify the server Noise key first.
        let _transport = self.noise_handshake().await?;
        let req = RegisterRequest {
            version: 1,
            node_key: self.node_key.to_string(),
            old_node_key: String::new(),
            auth: authkey.map(|key| RegisterAuth {
                auth_key: key.to_string(),
            }),
            expiry: None,
            followup: String::new(),
            hostinfo: Some(hostinfo.clone()),
            ephemeral,
        };
        let url = format!("{}/machine/register", self.server_url);
        let resp = self
            .http
            .post(&url)
            .json(&req)
            .send()
            .await
            .with_context(|| format!("POST {url}"))?;
        let status = resp.status();
        let bytes = resp.bytes().await.context("reading register response")?;
        if !status.is_success() {
            anyhow::bail!(
                "register failed: HTTP {status}: {}",
                String::from_utf8_lossy(&bytes)
            );
        }
        serde_json::from_slice(&bytes).context("parsing RegisterResponse")
    }

    /// Register, printing the interactive `auth_url` once and polling
    /// until the node is authorized or `max_attempts` runs out.
    ///
    /// Returns the last `RegisterResponse` seen (authorized, or not).
    pub async fn register_interactive(
        &self,
        authkey: Option<&str>,
        hostinfo: &Hostinfo,
        ephemeral: bool,
        poll_interval: Duration,
        max_attempts: u32,
    ) -> Result<RegisterResponse> {
        let mut printed = false;
        let mut last = None;
        for _ in 0..max_attempts.max(1) {
            let resp = self.register(authkey, hostinfo, ephemeral).await?;
            if resp.machine_authorized {
                return Ok(resp);
            }
            if !resp.auth_url.is_empty() && !printed {
                println!("To authorize this node, open:\n  {}", resp.auth_url);
                printed = true;
            }
            last = Some(resp);
            tokio::time::sleep(poll_interval).await;
        }
        last.ok_or_else(|| anyhow!("register produced no response"))
    }

    /// Fetch one `MapResponse` for this node (`GET /machine/map`).
    ///
    /// Runs the Noise handshake first (see module docs), then the JSON
    /// map request. Updates [`ControlClient::latest_map`].
    pub async fn fetch_map(&self) -> Result<MapResponse> {
        let _transport = self.noise_handshake().await?;
        let url = format!("{}/machine/map", self.server_url);
        let resp = self
            .http
            .get(&url)
            .query(&[("nodekey", self.node_key.to_string())])
            .send()
            .await
            .with_context(|| format!("GET {url}"))?;
        let status = resp.status();
        let bytes = resp.bytes().await.context("reading map response")?;
        if !status.is_success() {
            anyhow::bail!(
                "map failed: HTTP {status}: {}",
                String::from_utf8_lossy(&bytes)
            );
        }
        let map: MapResponse = serde_json::from_slice(&bytes).context("parsing MapResponse")?;
        *self.latest_map.write().await = Some(map.clone());
        Ok(map)
    }

    /// Build a `MapRequest` for this node (used by callers that need the
    /// request shape, e.g. a future Noise-session transport).
    pub fn map_request(&self, hostinfo: Option<Hostinfo>) -> MapRequest {
        MapRequest {
            version: 1,
            compress: String::new(),
            keep_alive: true,
            node_key: self.node_key.to_string(),
            disco_key: self.disco_key.to_string(),
            endpoints: Vec::new(),
            stream: false,
            hostinfo,
            omit_endpoints: false,
            read_only: false,
        }
    }

    /// Poll `fetch_map` forever (until `stop` is set), with exponential
    /// backoff (capped at 30 s, with jitter) after failures.
    pub async fn run_map_loop(&self, stop: Arc<AtomicBool>, poll_interval: Duration) {
        let mut failures: u32 = 0;
        while !stop.load(Ordering::Relaxed) {
            match self.fetch_map().await {
                Ok(_) => failures = 0,
                Err(e) => {
                    failures = failures.saturating_add(1);
                    warn!("map poll failed (attempt {failures}): {e:#}");
                }
            }
            let delay = if failures == 0 {
                poll_interval
            } else {
                backoff_delay_with_jitter(failures)
            };
            sleep_interruptible(stop.clone(), delay).await;
        }
    }
}

/// Exponential backoff: 1, 2, 4, 8, 16, then 30 s (capped).
pub fn backoff_delay(attempt: u32) -> Duration {
    let secs = 1u64 << attempt.min(5);
    Duration::from_secs(secs.min(30))
}

/// [`backoff_delay`] plus up to 1 s of random jitter.
pub fn backoff_delay_with_jitter(attempt: u32) -> Duration {
    use rand::Rng;
    let jitter_ms = rand::thread_rng().gen_range(0..1000);
    backoff_delay(attempt) + Duration::from_millis(jitter_ms)
}

/// Sleep `delay`, returning early when `stop` is set (checked every 100 ms).
async fn sleep_interruptible(stop: Arc<AtomicBool>, delay: Duration) {
    let deadline = tokio::time::Instant::now() + delay;
    loop {
        if stop.load(Ordering::Relaxed) || tokio::time::Instant::now() >= deadline {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The local hostname: `/proc/sys/kernel/hostname`, `$HOSTNAME`, else a
/// fixed fallback. (No extra `hostname` crate dependency.)
pub fn default_hostname() -> String {
    if let Ok(name) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
        let name = name.trim().to_string();
        if !name.is_empty() {
            return name;
        }
    }
    if let Ok(name) = std::env::var("HOSTNAME") {
        if !name.trim().is_empty() {
            return name.trim().to_string();
        }
    }
    "headscale-client".to_string()
}

/// Build the `Hostinfo` sent with register / map requests.
pub fn build_hostinfo(
    hostname: &str,
    advertise_routes: &[String],
    advertise_exit_node: bool,
) -> Hostinfo {
    let mut routable_ips: Vec<String> = advertise_routes.to_vec();
    if advertise_exit_node {
        for prefix in ["0.0.0.0/0", "::/0"] {
            if !routable_ips.iter().any(|r| r == prefix) {
                routable_ips.push(prefix.to_string());
            }
        }
    }
    Hostinfo {
        hostname: hostname.to_string(),
        os: std::env::consts::OS.to_string(),
        os_version: String::new(),
        ipn_version: "headscale-client 0.27.0".to_string(),
        routable_ips,
        services: Vec::new(),
        net_info: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_schedule_doubles_then_caps_at_30s() {
        assert_eq!(backoff_delay(0), Duration::from_secs(1));
        assert_eq!(backoff_delay(1), Duration::from_secs(2));
        assert_eq!(backoff_delay(2), Duration::from_secs(4));
        assert_eq!(backoff_delay(3), Duration::from_secs(8));
        assert_eq!(backoff_delay(4), Duration::from_secs(16));
        assert_eq!(backoff_delay(5), Duration::from_secs(30));
        assert_eq!(backoff_delay(6), Duration::from_secs(30));
        assert_eq!(backoff_delay(100), Duration::from_secs(30));
    }

    #[test]
    fn backoff_jitter_stays_within_one_second_of_base() {
        for attempt in 0..8 {
            let d = backoff_delay_with_jitter(attempt);
            assert!(d >= backoff_delay(attempt));
            assert!(d < backoff_delay(attempt) + Duration::from_secs(1));
        }
    }

    #[test]
    fn hostinfo_advertises_exit_node_prefixes() {
        let h = build_hostinfo("laptop", &["10.0.0.0/8".to_string()], true);
        assert_eq!(h.hostname, "laptop");
        assert!(h.routable_ips.contains(&"10.0.0.0/8".to_string()));
        assert!(h.routable_ips.contains(&"0.0.0.0/0".to_string()));
        assert!(h.routable_ips.contains(&"::/0".to_string()));
        assert_eq!(h.ipn_version, "headscale-client 0.27.0");
        let plain = build_hostinfo("laptop", &[], false);
        assert!(plain.routable_ips.is_empty());
    }

    #[test]
    fn map_request_carries_node_and_disco_keys() {
        let client = ControlClient::new(
            "http://127.0.0.1:8080",
            MachineKey::generate(),
            NodeKey::generate(),
            DiscoKey::generate(),
        );
        let req = client.map_request(None);
        assert_eq!(req.node_key, client.node_key().to_string());
        assert!(req.keep_alive);
        assert!(!req.stream);
    }

    /// Proof of the `/ts2021` single-body limitation documented at the
    /// top of this module: a Noise IK initiator has no transport keys
    /// until message 2 is read, so it cannot encrypt a request frame
    /// to send in the same POST body as message 1.
    #[test]
    fn initiator_has_no_transport_before_message_2() {
        let (server_priv, server_pub) = headscale_noise::handshake::random_keypair();
        let (client_priv, _) = headscale_noise::handshake::random_keypair();
        // A fresh initiator cannot produce transport keys after only
        // writing message 1 (into_transport consumes the initiator,
        // so this check uses its own instance).
        let early = Initiator::new(client_priv, server_pub);
        assert!(early.into_transport().is_err());
        let mut init = Initiator::new(client_priv, server_pub);
        let mut resp = headscale_noise::Responder::new(server_priv);
        let msg1 = init.write_handshake_message(&[]).unwrap();
        let _ = resp.read_handshake_message(&msg1).unwrap();
        let msg2 = resp.write_handshake_message(&[]).unwrap();
        let _ = init.read_handshake_message(&msg2).unwrap();
        assert!(init.into_transport().is_ok());
    }
}
