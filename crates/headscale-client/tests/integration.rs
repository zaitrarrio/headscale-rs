//! End-to-end tests: the client against a real in-process control
//! server (Noise handshake + register + map + admin API) and a real
//! in-process DERP server.

mod common;

use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use common::{control_client_for, fresh_client_state, start_test_server};
use headscale_client::control::build_hostinfo;
use headscale_client::{AdminApiClient, DerpClient};
use headscale_core::keys::{MachineKey, NodeKey};
use headscale_derp::{DerpServer, Frame, FrameType};

#[tokio::test]
async fn noise_register_round_trip_creates_node_in_db() {
    let server = start_test_server().await;
    let (_dir, state) = fresh_client_state(&server.base_url);
    let client = control_client_for(&state);

    // 1. The Noise IK handshake over /ts2021 completes against the
    //    real server (server Noise key from GET /key).
    let transport = client.noise_handshake().await.expect("Noise handshake");
    assert_eq!(transport.send_nonce(), 0);

    // 2. Register with the pre-auth key.
    let hostinfo = build_hostinfo(&state.hostname, &[], false);
    let resp = client
        .register(Some(&server.preauth_key), &hostinfo, false)
        .await
        .expect("register");
    assert!(resp.machine_authorized, "register must authorize: {resp:?}");
    assert!(resp.auth_url.is_empty());
    assert_eq!(resp.user.unwrap().login_name, "alice");

    // 3. The node is in the DB, under the node key we registered with.
    let nodes = server.db.list_nodes().expect("list nodes");
    assert_eq!(nodes.len(), 1, "exactly one node: {nodes:?}");
    assert_eq!(nodes[0].node_key, state.node_key);
    assert_eq!(nodes[0].hostname, "test-node");
    assert_eq!(nodes[0].user_id, server.user.id);
    assert!(nodes[0].online);

    // 4. A map fetch returns this node with allocated IPs.
    let map = client.fetch_map().await.expect("fetch map");
    let self_node = map.node.expect("map has self node");
    assert!(!self_node.addresses.is_empty(), "node got IP(s)");
    assert_eq!(self_node.key, state.node_key);
    assert!(map.peers.is_empty(), "only node in the tailnet");
}

#[tokio::test]
async fn register_without_authkey_returns_auth_url() {
    let server = start_test_server().await;
    let (_dir, state) = fresh_client_state(&server.base_url);
    let client = control_client_for(&state);
    let hostinfo = build_hostinfo(&state.hostname, &[], false);

    // No pre-auth key: the server returns an auth URL instead of
    // authorizing, and the interactive flow prints it and polls.
    let resp = client
        .register_interactive(None, &hostinfo, false, Duration::from_millis(10), 2)
        .await
        .expect("register_interactive");
    assert!(!resp.machine_authorized);
    assert!(!resp.auth_url.is_empty(), "auth_url must be present");
    assert!(resp.auth_url.starts_with(&server.base_url));
    assert!(resp.auth_url.contains(&state.node_key));
    // Nobody registered: the DB stays empty.
    assert!(server.db.list_nodes().expect("list nodes").is_empty());
}

#[tokio::test]
async fn map_loop_updates_shared_state() {
    let server = start_test_server().await;
    let (_dir, state) = fresh_client_state(&server.base_url);
    let client = control_client_for(&state);
    let hostinfo = build_hostinfo(&state.hostname, &[], false);
    client
        .register(Some(&server.preauth_key), &hostinfo, false)
        .await
        .expect("register");

    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = Arc::clone(&stop);
    let latest = client.latest_map();
    let handle = tokio::spawn(async move {
        client.run_map_loop(stop2, Duration::from_millis(50)).await;
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    handle.await.expect("map loop task");
    let map = latest.read().await.clone().expect("map was polled");
    assert!(map.node.is_some());
    assert_eq!(map.node.unwrap().key, state.node_key);
}

#[tokio::test]
async fn admin_api_401_without_key_and_200_with_key() {
    let server = start_test_server().await;

    // No key at all: 401.
    let anon = reqwest::Client::new();
    let resp = anon
        .get(format!("{}/api/v1/user", server.base_url))
        .send()
        .await
        .expect("GET users (anon)");
    assert_eq!(resp.status(), 401);

    // Wrong key: 401 as well.
    let wrong = AdminApiClient::new(
        &server.base_url,
        "hskey-000000000000000000000000000000000000000000000000",
    );
    assert!(wrong.list_users().await.is_err());

    // Real key from the DB: 200, and the seeded user is listed.
    let admin = AdminApiClient::new(&server.base_url, &server.api_key);
    let users = admin.list_users().await.expect("list users");
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].name, "alice");

    let created = admin.create_user("bob").await.expect("create user");
    assert_eq!(created.name, "bob");
    assert_eq!(admin.list_users().await.unwrap().len(), 2);

    let pak = admin
        .create_pre_auth_key("bob", true, false, None, vec![])
        .await
        .expect("create pre-auth key");
    assert!(pak.key.starts_with("hskey-"));
    assert_eq!(pak.user_id, created.id);
    let keys = admin
        .list_pre_auth_keys(Some("bob"))
        .await
        .expect("list pre-auth keys");
    assert_eq!(keys.len(), 1);

    assert!(admin.list_nodes().await.unwrap().is_empty());
    assert!(admin.list_routes().await.unwrap().is_empty());
}

#[tokio::test]
async fn derp_client_relay_between_two_clients() {
    // In-process DERP server on localhost.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind DERP listener");
    let addr = listener.local_addr().expect("DERP addr");
    let server_key = NodeKey::generate().public_key();
    let derp = DerpServer::new(server_key);
    tokio::spawn(async move {
        derp.serve(listener).await.expect("DERP serves");
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let key_a = NodeKey::generate().public_key();
    let key_b = NodeKey::generate().public_key();
    let mut a = DerpClient::connect(addr, key_a)
        .await
        .expect("client A connects");
    let mut b = DerpClient::connect(addr, key_b)
        .await
        .expect("client B connects");
    assert_eq!(a.server_key(), Some(server_key));
    assert_eq!(a.server_version(), Some(2));

    // A -> B relay.
    a.send_packet(key_b, b"hello-derp").await.expect("send");
    let (src, payload) = b
        .next_recv_packet()
        .await
        .expect("recv")
        .expect("a packet arrived");
    assert_eq!(src, key_a);
    assert_eq!(payload, b"hello-derp");

    // Ping/Pong round-trip.
    let pong = a
        .ping(b"pingdata", Duration::from_secs(2))
        .await
        .expect("ping");
    assert_eq!(pong, b"pingdata");

    // KeepAlive does not break the connection.
    a.keep_alive().await.expect("keepalive");
    let pong = a
        .ping(b"again", Duration::from_secs(2))
        .await
        .expect("ping 2");
    assert_eq!(pong, b"again");

    // Sending to an unknown peer yields a PeerGone frame.
    a.send_packet(MachineKey::generate().public_key(), b"nobody")
        .await
        .expect("send to unknown");
    let frame = a.recv_frame().await.expect("recv").expect("a frame");
    assert_eq!(frame.frame_type, FrameType::PeerGone);
}

#[tokio::test]
async fn derp_client_http_upgrade_connect() {
    // The control plane's /derp upgrade path: accept one raw TCP
    // connection, run handle_http_upgrade, then the DERP handshake.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind DERP listener");
    let addr = listener.local_addr().expect("DERP addr");
    let server_key = NodeKey::generate().public_key();
    let derp = DerpServer::new(server_key);
    let derp = Arc::new(derp);
    let derp2 = Arc::clone(&derp);
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        derp2
            .handle_http_upgrade(stream)
            .await
            .expect("HTTP upgrade");
    });
    let key = NodeKey::generate().public_key();
    let mut client = DerpClient::connect_http_upgrade(addr, key)
        .await
        .expect("HTTP-upgrade DERP connect");
    assert_eq!(client.server_key(), Some(server_key));
    // The relay works over the upgraded connection too: ping/pong.
    let pong = client
        .ping(b"upgraded", Duration::from_secs(2))
        .await
        .expect("ping over upgrade");
    assert_eq!(pong, b"upgraded");
    // Frame codec sanity on the wire: a raw ServerInfo frame parses.
    let frame = headscale_derp::server::server_info_frame(server_key);
    assert_eq!(frame.frame_type, FrameType::ServerInfo);
    assert_eq!(
        headscale_derp::server::parse_server_info(&frame),
        Some((server_key, 2))
    );
    let _ = Frame::keep_alive();
}
