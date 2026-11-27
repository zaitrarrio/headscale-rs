//! OIDC helpers: authorization URL, `state` encoding, and the
//! authorization-code exchange (discovery + token endpoint).
//!
//! Known gap: the `id_token` returned by the token endpoint is decoded
//! for its claims but its signature is NOT verified against the
//! provider's JWKS in this implementation. The exchange itself happens
//! over TLS to the discovered token endpoint, and the claims are only
//! used to pick/create the local user and authorize a node that
//! presented a matching `state`. Verifying the JWT signature against
//! the provider JWKS is required before trusting OIDC in production.

use anyhow::{anyhow, Context, Result};
use base64::Engine;
use headscale_core::config::Config;
use serde::{Deserialize, Serialize};

fn b64url(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

fn b64url_decode(s: &str) -> Result<Vec<u8>> {
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s)?)
}

/// What we stash in the OAuth `state` parameter: the node that started
/// the flow (if any), a random nonce, and a creation timestamp.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcState {
    pub nodekey: String,
    pub nonce: String,
    pub ts: i64,
}

pub fn encode_state(nodekey: &str) -> String {
    let nonce = uuid::Uuid::new_v4().to_string();
    let state = OidcState {
        nodekey: nodekey.to_string(),
        nonce,
        ts: chrono::Utc::now().timestamp(),
    };
    b64url(serde_json::to_string(&state).unwrap_or_default().as_bytes())
}

pub fn decode_state(s: &str) -> Result<OidcState> {
    let bytes = b64url_decode(s)?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// Build the provider authorization URL for the login flow.
pub fn authorization_url(config: &Config, state: &str) -> String {
    let issuer = config.oidc.issuer.trim_end_matches('/');
    let redirect_uri = format!("{}/oidc/callback", config.server_url.trim_end_matches('/'));
    let scope = if config.oidc.scope.is_empty() {
        "openid profile email".to_string()
    } else {
        config.oidc.scope.join(" ")
    };
    // Percent-encode the query values (minimal encoder for URL params).
    let enc = |s: &str| -> String {
        let mut out = String::new();
        for b in s.bytes() {
            match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    out.push(b as char)
                }
                _ => out.push_str(&format!("%{b:02X}")),
            }
        }
        out
    };
    format!(
        "{issuer}/oauth2/authorize?client_id={}&redirect_uri={}&response_type=code&scope={}&state={}",
        enc(&config.oidc.client_id),
        enc(&redirect_uri),
        enc(&scope),
        enc(state),
    )
}

#[derive(Debug, Deserialize)]
struct DiscoveryDoc {
    token_endpoint: String,
}

/// Claims taken from the `id_token` (decoded, signature not verified —
/// see the module docs).
#[derive(Debug, Clone, Deserialize)]
pub struct OidcClaims {
    #[serde(default)]
    pub sub: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub preferred_username: String,
}

impl OidcClaims {
    /// Best login name for the local user record.
    pub fn login_name(&self) -> String {
        if !self.email.is_empty() {
            return self.email.clone();
        }
        if !self.preferred_username.is_empty() {
            return self.preferred_username.clone();
        }
        self.sub.clone()
    }
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    #[serde(default)]
    id_token: String,
    #[serde(default)]
    access_token: String,
}

/// Exchange an authorization `code` for tokens via OIDC discovery, and
/// return the `id_token` claims. Returns an error when discovery fails,
/// the exchange fails, or no `id_token` comes back.
pub async fn exchange_code(config: &Config, code: &str) -> Result<OidcClaims> {
    let issuer = config.oidc.issuer.trim_end_matches('/');
    let discovery_url = format!("{issuer}/.well-known/openid-configuration");
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()?;
    let doc: DiscoveryDoc = client
        .get(&discovery_url)
        .send()
        .await
        .with_context(|| format!("fetching OIDC discovery from {discovery_url}"))?
        .error_for_status()
        .context("OIDC discovery returned an error status")?
        .json()
        .await
        .context("parsing OIDC discovery document")?;
    let redirect_uri = format!("{}/oidc/callback", config.server_url.trim_end_matches('/'));
    let token: TokenResponse = client
        .post(&doc.token_endpoint)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri.as_str()),
            ("client_id", config.oidc.client_id.as_str()),
            ("client_secret", config.oidc.client_secret.as_str()),
        ])
        .send()
        .await
        .context("OIDC token exchange request failed")?
        .error_for_status()
        .context("OIDC token endpoint returned an error status")?
        .json()
        .await
        .context("parsing OIDC token response")?;
    if token.id_token.is_empty() {
        return Err(anyhow!(
            "OIDC token endpoint returned no id_token (access_token present: {})",
            !token.access_token.is_empty()
        ));
    }
    decode_id_token(&token.id_token)
}

/// Decode the payload segment of a JWT without verifying its signature.
/// Callers must treat the result as unverified (see module docs).
pub fn decode_id_token(jwt: &str) -> Result<OidcClaims> {
    let mut parts = jwt.split('.');
    let _header = parts.next().ok_or_else(|| anyhow!("malformed id_token"))?;
    let payload = parts.next().ok_or_else(|| anyhow!("malformed id_token"))?;
    let bytes = b64url_decode(payload)?;
    Ok(serde_json::from_slice(&bytes)?)
}
