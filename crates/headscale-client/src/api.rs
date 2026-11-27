//! Admin API client: a thin Bearer API-key client for `/api/v1/*`.
//!
//! The server CLI remains the primary admin path; this client exists so
//! `headscale-client admin ...` can do the common read/create calls
//! without shelling out. The API key is sent only as an
//! `Authorization: Bearer` header and is never logged or included in
//! error messages.

use anyhow::{Context, Result};
use headscale_db::{NodeRecord, PreAuthKey, Route, User};
use reqwest::{Client, StatusCode};
use serde::Serialize;

/// Bearer API-key client for a headscale-rs control server.
pub struct AdminApiClient {
    base_url: String,
    api_key: String,
    http: Client,
}

impl AdminApiClient {
    pub fn new(base_url: &str, api_key: &str) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            api_key: api_key.to_string(),
            http: Client::builder()
                .user_agent("headscale-client/0.27.0")
                .build()
                .expect("reqwest client builds"),
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    async fn get_json<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T> {
        let url = format!("{}{path}", self.base_url);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.api_key)
            .send()
            .await
            .with_context(|| format!("GET {path}"))?;
        self.finish(resp, path).await
    }

    async fn post_json<B: Serialize, T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        let url = format!("{}{path}", self.base_url);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.api_key)
            .json(body)
            .send()
            .await
            .with_context(|| format!("POST {path}"))?;
        self.finish(resp, path).await
    }

    async fn finish<T: serde::de::DeserializeOwned>(
        &self,
        resp: reqwest::Response,
        path: &str,
    ) -> Result<T> {
        let status = resp.status();
        let bytes = resp.bytes().await.context("reading API response")?;
        if status == StatusCode::UNAUTHORIZED {
            anyhow::bail!("{path}: HTTP 401 unauthorized (check the API key)");
        }
        if !status.is_success() {
            anyhow::bail!("{path}: HTTP {status}: {}", String::from_utf8_lossy(&bytes));
        }
        serde_json::from_slice(&bytes).with_context(|| format!("parsing {path} response"))
    }

    /// `GET /api/v1/user`
    pub async fn list_users(&self) -> Result<Vec<User>> {
        self.get_json("/api/v1/user").await
    }

    /// `POST /api/v1/user {"name": ...}`
    pub async fn create_user(&self, name: &str) -> Result<User> {
        self.post_json("/api/v1/user", &serde_json::json!({ "name": name }))
            .await
    }

    /// `GET /api/v1/node`
    pub async fn list_nodes(&self) -> Result<Vec<NodeRecord>> {
        self.get_json("/api/v1/node").await
    }

    /// `GET /api/v1/preauthkey[?user=...]`
    pub async fn list_pre_auth_keys(&self, user: Option<&str>) -> Result<Vec<PreAuthKey>> {
        let path = match user {
            Some(name) => format!("/api/v1/preauthkey?user={name}"),
            None => "/api/v1/preauthkey".to_string(),
        };
        self.get_json(&path).await
    }

    /// `POST /api/v1/preauthkey {user, reusable, ephemeral, expiration, tags}`
    pub async fn create_pre_auth_key(
        &self,
        user: &str,
        reusable: bool,
        ephemeral: bool,
        expiration: Option<String>,
        tags: Vec<String>,
    ) -> Result<PreAuthKey> {
        self.post_json(
            "/api/v1/preauthkey",
            &serde_json::json!({
                "user": user,
                "reusable": reusable,
                "ephemeral": ephemeral,
                "expiration": expiration,
                "tags": tags,
            }),
        )
        .await
    }

    /// `GET /api/v1/routes`
    pub async fn list_routes(&self) -> Result<Vec<Route>> {
        self.get_json("/api/v1/routes").await
    }
}
