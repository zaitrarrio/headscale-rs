//! Shared test harness: spin a real `headscale-control` server
//! in-process on 127.0.0.1:0 backed by a temp-file SQLite DB.
//!
//! Two `Db` handles open the same temp file: one is moved into the
//! server's `AppState`, the other stays with the test so assertions can
//! read the DB directly (SQLite `busy_timeout` makes the sequential
//! access safe).

#![allow(dead_code)]

use headscale_control::{new_state, router};
use headscale_core::config::Config;
use headscale_core::keys::PrivateKey;
use headscale_db::{Db, PreAuthKey, User};

pub struct TestServer {
    pub base_url: String,
    /// Second handle on the same SQLite file (for assertions).
    pub db: Db,
    pub api_key: String,
    pub preauth_key: String,
    pub user: User,
    #[allow(dead_code)]
    tempdir: tempfile::TempDir,
}

pub async fn start_test_server() -> TestServer {
    let tempdir = tempfile::tempdir().expect("tempdir");
    let db_path = tempdir.path().join("test.db");
    let setup_db = Db::open(&db_path).expect("open db");
    let user = setup_db.create_user("alice").expect("create user");
    let pak: PreAuthKey = setup_db
        .create_pre_auth_key(user.id, true, false, None, &[])
        .expect("create pre-auth key");
    let (_api_rec, api_key) = setup_db.create_api_key(None).expect("create api key");
    // Second handle on the same file, for test-side assertions.
    let db = Db::open(&db_path).expect("open db (assert handle)");
    // Move the setup handle into the server.
    let server_db = setup_db;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    let base_url = format!("http://{addr}");
    let config = Config {
        server_url: base_url.clone(),
        listen_addr: addr.to_string(),
        ..Default::default()
    };
    let state = new_state(
        config,
        server_db,
        PrivateKey::generate(),
        PrivateKey::generate(),
        PrivateKey::generate(),
    );
    tokio::spawn(async move {
        axum::serve(listener, router(state))
            .await
            .expect("test server serves");
    });
    // Give the listener a moment to start accepting.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    TestServer {
        base_url,
        db,
        api_key,
        preauth_key: pak.key,
        user,
        tempdir,
    }
}

/// A fresh, unregistered client state in a temp dir.
pub fn fresh_client_state(server_url: &str) -> (tempfile::TempDir, headscale_client::ClientState) {
    let dir = tempfile::tempdir().expect("tempdir");
    let state = headscale_client::ClientState::load_or_create(
        dir.path(),
        Some(server_url),
        Some("test-node"),
    )
    .expect("load_or_create state");
    (dir, state)
}

pub fn control_client_for(
    state: &headscale_client::ClientState,
) -> headscale_client::ControlClient {
    headscale_client::ControlClient::new(
        &state.server_url,
        state.machine_key_parsed().expect("machine key"),
        state.node_key_parsed().expect("node key"),
        state.disco_key_parsed().expect("disco key"),
    )
}
