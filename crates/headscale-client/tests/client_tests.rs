//! Client-side unit/integration tests that do not need a server,
//! plus the wg.conf fixture tests against a stored map.

mod common;

use headscale_client::state::{load_map, save_map, ClientState};
use headscale_client::wg::{generate_wg_conf, WgConfigOptions};
use headscale_core::tailcfg::{DnsConfig, DnsResolver, MapResponse, Node};

fn two_node_map() -> MapResponse {
    MapResponse {
        node: Some(Node {
            id: 1,
            name: "laptop.example.com".to_string(),
            key: "nodekey:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
            addresses: vec!["100.64.0.1".parse().unwrap()],
            ..Default::default()
        }),
        peers: vec![Node {
            id: 2,
            name: "server.example.com".to_string(),
            key: "nodekey:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=".to_string(),
            addresses: vec!["100.64.0.2".parse().unwrap()],
            allowed_ips: vec!["100.64.0.2/32".to_string()],
            endpoints: vec!["5.6.7.8:41641".to_string()],
            ..Default::default()
        }],
        dns_config: Some(DnsConfig {
            resolvers: vec![DnsResolver {
                addr: "100.64.0.100".to_string(),
            }],
            magic_dns_suffix: "example.com".to_string(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

#[test]
fn wg_conf_from_fixture_map_is_exact_on_the_important_lines() {
    let conf = generate_wg_conf(
        &two_node_map(),
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        &WgConfigOptions::new("wg0"),
    );
    let lines: Vec<&str> = conf.lines().collect();
    assert!(lines.contains(&"PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="));
    assert!(lines.contains(&"Address = 100.64.0.1/32"));
    assert!(lines.contains(&"DNS = 100.64.0.100"));
    assert!(lines.contains(&"PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="));
    assert!(lines.contains(&"AllowedIPs = 100.64.0.2/32"));
    assert!(lines.contains(&"Endpoint = 5.6.7.8:41641"));
    assert!(lines.contains(&"PersistentKeepalive = 25"));
}

#[test]
fn wg_conf_never_contains_an_authkey_or_api_key() {
    let conf = generate_wg_conf(
        &two_node_map(),
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        &WgConfigOptions::new("wg0"),
    );
    // The config is the one artifact that legitimately holds a secret
    // (the private key). It must hold no other secret.
    assert!(!conf.contains("hskey-"));
    assert!(!conf.contains("authkey"));
    assert!(!conf.contains("mkey:"));
    assert!(!conf.contains("discokey:"));
}

#[test]
fn stored_map_round_trips_through_the_state_dir() {
    let dir = tempfile::tempdir().expect("tempdir");
    let map = two_node_map();
    save_map(dir.path(), &map).expect("save map");
    let back = load_map(dir.path())
        .expect("load map")
        .expect("map present");
    assert_eq!(back.peers.len(), 1);
    assert_eq!(back.peers[0].name, "server.example.com");
    assert_eq!(back.dns_config.unwrap().magic_dns_suffix, "example.com");
}

#[test]
fn state_dir_default_is_under_home_config() {
    let dir = ClientState::default_dir();
    let text = dir.to_string_lossy();
    assert!(text.contains("headscale-client"), "{text}");
}

#[test]
fn backoff_is_monotonic_and_capped() {
    use headscale_client::control::backoff_delay;
    let mut prev = std::time::Duration::from_secs(0);
    for attempt in 0..10 {
        let d = backoff_delay(attempt);
        assert!(d >= prev, "attempt {attempt}: {d:?} < {prev:?}");
        assert!(d <= std::time::Duration::from_secs(30));
        prev = d;
    }
}
