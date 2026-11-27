//! Integration tests for headscale-control: spin up the real axum
//! server on an ephemeral localhost port and exercise it over HTTP
//! (plus one full Noise handshake + register over `/ts2021`).

use base64::Engine;
use headscale_control::{new_state, router, AppState};
use headscale_core::config::Config;
use headscale_core::keys::{NodeKey, PrivateKey};
use headscale_db::Db;
use headscale_noise::{decode_frame, encode_frame, Initiator};
use reqwest::Client;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio_stream::wrappers::ReceiverStream;

fn client() -> Client {
    Client::builder().no_proxy().build().unwrap()
}

async fn test_server() -> (AppState, String) {
    let config = Config::default();
    let db = Db::open_in_memory().unwrap();
    let node_key = PrivateKey::generate();
    let state = new_state(
        config,
        db,
        node_key.clone(),
        node_key,
        PrivateKey::generate(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = router(state.clone());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (state, format!("http://{addr}"))
}

/// Create a user + API key in the test DB; returns the plaintext key.
async fn make_api_key(state: &AppState) -> String {
    let db = state.db.lock().await;
    let (_, plaintext) = db.create_api_key(None).unwrap();
    plaintext
}

async fn make_user_and_preauth(state: &AppState, name: &str) -> (i64, String) {
    let db = state.db.lock().await;
    let user = db.create_user(name).unwrap();
    let pak = db
        .create_pre_auth_key(user.id, false, false, None, &[])
        .unwrap();
    (user.id, pak.key)
}

#[tokio::test]
async fn health_returns_ok() {
    let (_state, base) = test_server().await;
    let resp = client().get(format!("{base}/health")).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.json::<Value>().await.unwrap(), json!({"status": "ok"}));
}

#[tokio::test]
async fn key_returns_public_keys() {
    let (_state, base) = test_server().await;
    let resp = client().get(format!("{base}/key")).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let v = resp.json::<Value>().await.unwrap();
    let legacy = v["legacyPublicKey"].as_str().unwrap();
    let public = v["publicKey"].as_str().unwrap();
    assert!(!legacy.is_empty() && !public.is_empty());
    assert_ne!(legacy, public);
    // Both decode to 32 bytes.
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(legacy)
            .unwrap()
            .len(),
        32
    );
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(public)
            .unwrap()
            .len(),
        32
    );
}

#[tokio::test]
async fn key_text_plain_variant() {
    let (_state, base) = test_server().await;
    let resp = client()
        .get(format!("{base}/key"))
        .header("Accept", "text/plain")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let text = resp.text().await.unwrap();
    assert_eq!(text.lines().count(), 2);
}

#[tokio::test]
async fn index_returns_status_page() {
    let (_state, base) = test_server().await;
    let resp = client().get(format!("{base}/")).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let text = resp.text().await.unwrap();
    assert!(text.contains("headscale-rs"));
    assert!(text.contains("/health"));
}

#[tokio::test]
async fn metrics_contains_node_gauge() {
    let (_state, base) = test_server().await;
    let resp = client()
        .get(format!("{base}/metrics"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let text = resp.text().await.unwrap();
    assert!(text.contains("headscale_nodes_total 0"));
    assert!(text.contains("headscale_users_total 0"));
    assert!(text.contains("headscale_map_updates_total"));
    assert!(text.contains("headscale_online_nodes 0"));
}

#[tokio::test]
async fn api_without_auth_is_401() {
    let (_state, base) = test_server().await;
    let resp = client()
        .get(format!("{base}/api/v1/user"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    let v = resp.json::<Value>().await.unwrap();
    assert!(v["error"].as_str().unwrap().contains("unauthorized"));
}

#[tokio::test]
async fn api_with_real_key_lists_users() {
    let (state, base) = test_server().await;
    let key = make_api_key(&state).await;
    let resp = client()
        .get(format!("{base}/api/v1/user"))
        .bearer_auth(&key)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.json::<Value>().await.unwrap(), json!([]));
}

#[tokio::test]
async fn api_user_create_list_rename_delete() {
    let (state, base) = test_server().await;
    let key = make_api_key(&state).await;
    let c = client();
    let resp = c
        .post(format!("{base}/api/v1/user"))
        .bearer_auth(&key)
        .json(&json!({"name": "alice"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201);
    let created = resp.json::<Value>().await.unwrap();
    assert_eq!(created["name"], "alice");

    let users = c
        .get(format!("{base}/api/v1/user"))
        .bearer_auth(&key)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(users.as_array().unwrap().len(), 1);

    let resp = c
        .post(format!("{base}/api/v1/user/alice/rename"))
        .bearer_auth(&key)
        .json(&json!({"newName": "alice2"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let resp = c
        .delete(format!("{base}/api/v1/user/alice2"))
        .bearer_auth(&key)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let users = c
        .get(format!("{base}/api/v1/user"))
        .bearer_auth(&key)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(users.as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn register_flow_with_pre_auth_key() {
    let (state, base) = test_server().await;
    let (_uid, pak) = make_user_and_preauth(&state, "alice").await;
    let node_key = NodeKey::generate().to_string();
    let c = client();
    let resp = c
        .post(format!("{base}/machine/register"))
        .json(&json!({
            "nodeKey": node_key,
            "auth": {"authKey": pak},
            "hostinfo": {"hostname": "laptop"},
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let v = resp.json::<Value>().await.unwrap();
    assert_eq!(v["machineAuthorized"], true);
    assert_eq!(v["user"]["loginName"], "alice");

    // The node now exists with an allocated IP; map works.
    let resp = c
        .get(format!("{base}/machine/map"))
        .query(&[("nodekey", &node_key)])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let map = resp.json::<Value>().await.unwrap();
    assert_eq!(map["node"]["key"], node_key);
    assert_eq!(map["node"]["name"], "laptop.example.com");
    let addrs = map["node"]["addresses"].as_array().unwrap();
    assert_eq!(addrs[0], "100.64.0.1");
    assert_eq!(map["domain"], "example.com");
    assert!(map["dnsConfig"]["magicDnsSuffix"].as_str().unwrap() == "example.com");
}

#[tokio::test]
async fn register_without_auth_returns_auth_url() {
    let (_state, base) = test_server().await;
    let node_key = NodeKey::generate().to_string();
    let resp = client()
        .post(format!("{base}/machine/register"))
        .json(&json!({"nodeKey": node_key}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let v = resp.json::<Value>().await.unwrap();
    assert_eq!(v["machineAuthorized"], false);
    assert!(v["authUrl"]
        .as_str()
        .unwrap()
        .contains(&format!("/register/{node_key}")));
}

#[tokio::test]
async fn register_twice_reauthorizes() {
    let (state, base) = test_server().await;
    let (_uid, pak) = make_user_and_preauth(&state, "bob").await;
    let node_key = NodeKey::generate().to_string();
    let c = client();
    for _ in 0..2 {
        let resp = c
            .post(format!("{base}/machine/register"))
            .json(&json!({
                "nodeKey": node_key,
                "auth": {"authKey": pak},
                "hostinfo": {"hostname": "twice"},
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.json::<Value>().await.unwrap()["machineAuthorized"],
            true
        );
    }
    // Still exactly one node.
    let nodes = {
        let db = state.db.lock().await;
        db.list_nodes().unwrap()
    };
    assert_eq!(nodes.len(), 1);
}

#[tokio::test]
async fn map_unknown_node_is_unauthorized() {
    let (_state, base) = test_server().await;
    let resp = client()
        .get(format!("{base}/machine/map"))
        .query(&[("nodekey", NodeKey::generate().to_string())])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn map_stream_returns_initial_map_line() {
    let (state, base) = test_server().await;
    let (_uid, pak) = make_user_and_preauth(&state, "carol").await;
    let node_key = NodeKey::generate().to_string();
    let c = client();
    c.post(format!("{base}/machine/register"))
        .json(&json!({
            "nodeKey": node_key,
            "auth": {"authKey": pak},
            "hostinfo": {"hostname": "streamy"},
        }))
        .send()
        .await
        .unwrap();
    let mut resp = c
        .get(format!("{base}/machine/map"))
        .query(&[("nodekey", node_key.as_str()), ("stream", "1")])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let chunk = resp.chunk().await.unwrap().unwrap();
    let first_line = chunk.split(|b| *b == b'\n').next().unwrap();
    let map: Value = serde_json::from_slice(first_line).unwrap();
    assert_eq!(map["node"]["key"], node_key);
}

#[tokio::test]
async fn preauthkey_api_create_and_use() {
    let (state, base) = test_server().await;
    let key = make_api_key(&state).await;
    {
        let db = state.db.lock().await;
        db.create_user("dave").unwrap();
    }
    let c = client();
    let resp = c
        .post(format!("{base}/api/v1/preauthkey"))
        .bearer_auth(&key)
        .json(&json!({"user": "dave", "reusable": true, "tags": ["tag:server"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201);
    let v = resp.json::<Value>().await.unwrap();
    let pak = v["key"].as_str().unwrap();
    assert!(pak.starts_with("hskey-"));
    assert_eq!(v["reusable"], true);

    // The key works for registration.
    let node_key = NodeKey::generate().to_string();
    let resp = c
        .post(format!("{base}/machine/register"))
        .json(&json!({"nodeKey": node_key, "auth": {"authKey": pak}}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.json::<Value>().await.unwrap()["machineAuthorized"],
        true
    );
}

#[tokio::test]
async fn apikey_api_create_returns_plaintext_once() {
    let (state, base) = test_server().await;
    let key = make_api_key(&state).await;
    let c = client();
    let resp = c
        .post(format!("{base}/api/v1/apikey"))
        .bearer_auth(&key)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201);
    let v = resp.json::<Value>().await.unwrap();
    let plaintext = v["apiKey"].as_str().unwrap();
    assert!(plaintext.starts_with("hskey-"));
    // The new key authenticates.
    let resp = c
        .get(format!("{base}/api/v1/user"))
        .bearer_auth(plaintext)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    // ...but the list endpoint never leaks hashes.
    let keys = c
        .get(format!("{base}/api/v1/apikey"))
        .bearer_auth(&key)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(keys.as_array().unwrap().len(), 2);
    assert!(keys[1].get("hash").is_none());
}

#[tokio::test]
async fn policy_get_put_round_trip() {
    let (state, base) = test_server().await;
    let key = make_api_key(&state).await;
    let c = client();
    let before = c
        .get(format!("{base}/api/v1/policy"))
        .bearer_auth(&key)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(before, json!({}));
    let hujson = r#"{
        // groups and acls with comments + trailing commas,
        "groups": {"group:admin": ["alice"]},
        "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
    }"#;
    let resp = c
        .put(format!("{base}/api/v1/policy"))
        .bearer_auth(&key)
        .body(hujson)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let after = c
        .get(format!("{base}/api/v1/policy"))
        .bearer_auth(&key)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(after["acls"][0]["action"], "accept");
    assert_eq!(after["groups"]["group:admin"][0], "alice");

    let resp = c
        .put(format!("{base}/api/v1/policy"))
        .bearer_auth(&key)
        .body("{not json")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
}

#[tokio::test]
async fn node_expire_and_tags_via_api() {
    let (state, base) = test_server().await;
    let api_key = make_api_key(&state).await;
    let (_uid, pak) = make_user_and_preauth(&state, "erin").await;
    let node_key = NodeKey::generate().to_string();
    let c = client();
    c.post(format!("{base}/machine/register"))
        .json(&json!({"nodeKey": node_key, "auth": {"authKey": pak}, "hostinfo": {"hostname": "tagged"}}))
        .send()
        .await
        .unwrap();
    let nodes = c
        .get(format!("{base}/api/v1/node"))
        .bearer_auth(&api_key)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let id = nodes[0]["id"].as_i64().unwrap();

    let resp = c
        .post(format!("{base}/api/v1/node/{id}/tags"))
        .bearer_auth(&api_key)
        .json(&json!({"tags": ["tag:server"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let resp = c
        .post(format!("{base}/api/v1/node/{id}/expire"))
        .bearer_auth(&api_key)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let nodes = c
        .get(format!("{base}/api/v1/node"))
        .bearer_auth(&api_key)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(nodes[0]["tags"][0], "tag:server");
    assert!(nodes[0]["expiry"].as_str().is_some());
}

/// Percent-encode a node key for use in a URL path segment (base64
/// keys contain `/`, `+` and `=`).
fn url_encode_key(key: &str) -> String {
    let mut out = String::new();
    for b in key.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[tokio::test]
async fn register_form_flow() {
    let (state, base) = test_server().await;
    let (_uid, pak) = make_user_and_preauth(&state, "fran").await;
    let node_key = NodeKey::generate().to_string();
    let encoded = url_encode_key(&node_key);
    let c = client();
    let resp = c
        .get(format!("{base}/register/{encoded}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert!(resp.text().await.unwrap().contains("Register node"));

    let resp = c
        .post(format!("{base}/register/{encoded}"))
        .form(&[("user", "fran"), ("key", pak.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert!(resp.text().await.unwrap().contains("Node registered"));

    // Node is now authorized and mappable.
    let resp = c
        .get(format!("{base}/machine/map"))
        .query(&[("nodekey", &node_key)])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
}

#[tokio::test]
async fn machine_oidc_unconfigured_is_501() {
    let (_state, base) = test_server().await;
    let resp = client()
        .get(format!("{base}/machine/oidc"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 501);
    assert!(resp.json::<Value>().await.unwrap()["error"]
        .as_str()
        .unwrap()
        .contains("OIDC not configured"));
}

#[tokio::test]
async fn machine_key_returns_server_keys() {
    let (_state, base) = test_server().await;
    let resp = client()
        .get(format!("{base}/machine/key"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let v = resp.json::<Value>().await.unwrap();
    assert!(v["nodeKey"].as_str().unwrap().starts_with("nodekey:"));
    assert!(v["machineKey"].as_str().unwrap().starts_with("mkey:"));
}

/// Read frames from a byte stream until one full frame arrives.
struct FrameReader {
    buf: Vec<u8>,
}

impl FrameReader {
    fn new() -> Self {
        Self { buf: Vec::new() }
    }

    async fn next_frame(
        &mut self,
        stream: &mut (impl futures::Stream<Item = Result<bytes::Bytes, reqwest::Error>> + Unpin),
    ) -> Vec<u8> {
        use futures::StreamExt;
        loop {
            if let Some((frame, consumed)) = decode_frame(&self.buf) {
                self.buf.drain(..consumed);
                return frame;
            }
            let chunk = stream.next().await.expect("stream ended").unwrap();
            self.buf.extend_from_slice(&chunk);
        }
    }
}

/// Full Noise IK handshake + register over the streaming `/ts2021`.
#[tokio::test]
async fn ts2021_noise_handshake_and_register() {
    let (state, base) = test_server().await;
    let (_uid, pak) = make_user_and_preauth(&state, "gwen").await;
    let c = client();

    // Server Noise public key from /key.
    let key_json = c
        .get(format!("{base}/key"))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let server_pub_b64 = key_json["publicKey"].as_str().unwrap();
    let server_pub_bytes = base64::engine::general_purpose::STANDARD
        .decode(server_pub_b64)
        .unwrap();
    let mut server_pub = [0u8; 32];
    server_pub.copy_from_slice(&server_pub_bytes);

    // Initiator: fresh machine key, knows the server Noise key.
    let machine_priv = PrivateKey::generate();
    let node_key = NodeKey::generate().to_string();
    let mut init = Initiator::new(machine_priv.0, server_pub);
    let msg1 = init.write_handshake_message(&[]).unwrap();
    // 32 (e) + 48 (encrypted static) + 16 (tag of the empty payload).
    assert_eq!(msg1.len(), 96);

    // Streaming request body: frames we push as the handshake proceeds.
    let (req_tx, req_rx) = tokio::sync::mpsc::channel::<Result<bytes::Bytes, std::io::Error>>(16);
    let req_stream = ReceiverStream::new(req_rx);
    let body = reqwest::Body::wrap_stream(req_stream);
    let resp = c
        .post(format!("{base}/ts2021"))
        .header("Content-Type", "application/octet-stream")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let mut resp_stream = resp.bytes_stream();

    // Send handshake message 1, read message 2.
    req_tx
        .send(Ok(bytes::Bytes::from(encode_frame(&msg1))))
        .await
        .unwrap();
    let mut reader = FrameReader::new();
    let msg2 = reader.next_frame(&mut resp_stream).await;
    // 32 (e) + 16 (tag of the empty payload).
    assert_eq!(msg2.len(), 48);
    let _payload = init.read_handshake_message(&msg2).unwrap();
    let mut transport = init.into_transport().unwrap();

    // Encrypted register request, then the encrypted response.
    let register = json!({
        "nodeKey": node_key,
        "auth": {"authKey": pak},
        "hostinfo": {"hostname": "noisy"},
    });
    let enc = transport
        .encrypt(serde_json::to_vec(&register).unwrap().as_slice())
        .unwrap();
    req_tx
        .send(Ok(bytes::Bytes::from(encode_frame(&enc))))
        .await
        .unwrap();
    let enc_resp = reader.next_frame(&mut resp_stream).await;
    let plaintext = transport.decrypt(&enc_resp).unwrap();
    let v: Value = serde_json::from_slice(&plaintext).unwrap();
    assert_eq!(v["machineAuthorized"], true);
    assert_eq!(v["user"]["loginName"], "gwen");
    drop(req_tx);

    // The node landed in the DB with the Noise machine key.
    let db = state.db.lock().await;
    let rec = db.get_node_by_key(&node_key).unwrap().unwrap();
    assert_eq!(rec.hostname, "noisy");
    assert_eq!(rec.ipv4, "100.64.0.1");
}
