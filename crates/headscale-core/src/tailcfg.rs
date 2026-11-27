//! tailcfg-ish wire types (serde JSON field names match Tailscale's).
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Node {
    pub id: u64,
    pub stable_id: String,
    pub name: String,
    pub user: u64,
    #[serde(rename = "sharer")]
    pub sharer: Option<u64>,
    pub key: String,
    pub key_expiry: Option<String>,
    pub machine: String,
    pub disco_key: String,
    pub addresses: Vec<IpAddr>,
    pub allowed_ips: Vec<String>,
    pub endpoints: Vec<String>,
    pub derp: String,
    pub hostinfo: Option<Hostinfo>,
    pub created: Option<String>,
    pub last_seen: Option<String>,
    pub online: Option<bool>,
    pub expired: bool,
    pub tags: Vec<String>,
    pub capabilities: Vec<String>,
    #[serde(rename = "primaryRoutes")]
    pub primary_routes: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Hostinfo {
    pub hostname: String,
    pub os: String,
    #[serde(rename = "OSVersion")]
    pub os_version: String,
    #[serde(rename = "IPNVersion")]
    pub ipn_version: String,
    pub routable_ips: Vec<String>,
    pub services: Vec<String>,
    pub net_info: Option<NetInfo>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct NetInfo {
    pub derp: String,
    pub mapping_varies_by_dest_ip: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UserProfile {
    pub id: u64,
    pub login_name: String,
    pub display_name: String,
    pub profile_pic_url: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct MapResponse {
    pub keep_alive: bool,
    pub node: Option<Node>,
    pub peers: Vec<Node>,
    pub peers_changed: Vec<Node>,
    pub peers_removed: Vec<u64>,
    pub packet_filter: Vec<PacketFilter>,
    pub dns_config: Option<DnsConfig>,
    pub derp_map: Option<serde_json::Value>,
    pub domain: String,
    pub user_profiles: Vec<UserProfile>,
    pub control_time: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct MapRequest {
    pub version: u64,
    pub compress: String,
    pub keep_alive: bool,
    pub node_key: String,
    pub disco_key: String,
    pub endpoints: Vec<String>,
    pub stream: bool,
    pub hostinfo: Option<Hostinfo>,
    pub omit_endpoints: bool,
    pub read_only: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RegisterRequest {
    pub version: u64,
    pub node_key: String,
    pub old_node_key: String,
    pub auth: Option<RegisterAuth>,
    pub expiry: Option<String>,
    pub followup: String,
    pub hostinfo: Option<Hostinfo>,
    pub ephemeral: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RegisterAuth {
    pub auth_key: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RegisterResponse {
    pub auth_url: String,
    pub node_key_expired: bool,
    pub machine_authorized: bool,
    pub user: Option<UserProfile>,
    pub login: Option<Login>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Login {
    pub provider: String,
    pub login_url: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DnsConfig {
    pub resolvers: Vec<DnsResolver>,
    pub domains: Vec<String>,
    pub magic_dns_suffix: String,
    pub cert_domains: Vec<String>,
    pub extra_records: Vec<DnsRecord>,
    pub exit_node_filtered_suffixes: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DnsResolver {
    pub addr: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DnsRecord {
    pub name: String,
    #[serde(rename = "type")]
    pub record_type: String,
    pub value: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PacketFilter {
    pub srcs: Vec<String>,
    pub dsts: Vec<PacketFilterDst>,
    #[serde(rename = "match")]
    pub matches: Vec<PacketFilterMatch>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PacketFilterDst {
    pub ips: Vec<String>,
    pub ports: Vec<PacketFilterPort>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PacketFilterPort {
    pub first: u16,
    pub last: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PacketFilterMatch {
    pub srcs: Vec<String>,
    pub dsts: Vec<PacketFilterDst>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Route {
    pub id: u64,
    pub node: String,
    pub prefix: String,
    pub enabled: bool,
    pub is_primary: bool,
    pub advertised: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PeerChange {
    pub node_id: u64,
    pub derp_region: u16,
    pub endpoints: Vec<String>,
    pub online: bool,
}

/// Control-plane public key response for `GET /key`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OverTlsPublicKey {
    pub legacy_public_key: String,
    pub public_key: String,
}

/// Extra: map of node-id -> user profile used by the mapper.
pub type UserProfiles = HashMap<u64, UserProfile>;

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_node() -> Node {
        Node {
            id: 42,
            stable_id: "stable-42".to_string(),
            name: "node1.example.com".to_string(),
            user: 7,
            key: "nodekey:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
            machine: "mkey:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
            disco_key: "discokey:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
            addresses: vec!["100.64.0.1".parse().unwrap()],
            allowed_ips: vec!["100.64.0.1/32".to_string()],
            endpoints: vec!["1.2.3.4:41641".to_string()],
            derp: "derp1".to_string(),
            online: Some(true),
            tags: vec!["tag:web".to_string()],
            ..Default::default()
        }
    }

    #[test]
    fn node_serde_round_trip() {
        let n = sample_node();
        let json = serde_json::to_string(&n).unwrap();
        let back: Node = serde_json::from_str(&json).unwrap();
        assert_eq!(back.id, 42);
        assert_eq!(back.stable_id, "stable-42");
        assert_eq!(back.name, "node1.example.com");
        assert_eq!(back.user, 7);
        assert_eq!(back.addresses, n.addresses);
        assert_eq!(back.tags, vec!["tag:web"]);
        assert_eq!(back.online, Some(true));
    }

    #[test]
    fn node_json_uses_camel_case_field_names() {
        let json = serde_json::to_string(&sample_node()).unwrap();
        for key in [
            "stableId",
            "discoKey",
            "allowedIps",
            "keyExpiry",
            "lastSeen",
        ] {
            assert!(
                json.contains(&format!("\"{key}\"")),
                "missing {key} in {json}"
            );
        }
        // No snake_case versions leak through.
        assert!(!json.contains("stable_id"));
        assert!(!json.contains("disco_key"));
        assert!(!json.contains("allowed_ips"));
    }

    #[test]
    fn node_parses_minimal_json_with_defaults() {
        let n: Node = serde_json::from_str(r#"{"id": 1, "name": "n"}"#).unwrap();
        assert_eq!(n.id, 1);
        assert!(n.addresses.is_empty());
        assert!(!n.expired);
        assert!(n.hostinfo.is_none());
    }

    #[test]
    fn hostinfo_json_uses_os_version_and_ipn_version_keys() {
        let h = Hostinfo {
            hostname: "node1".to_string(),
            os: "linux".to_string(),
            os_version: "6.1".to_string(),
            ipn_version: "1.80.0".to_string(),
            routable_ips: vec!["10.0.0.0/8".to_string()],
            ..Default::default()
        };
        let json = serde_json::to_string(&h).unwrap();
        assert!(json.contains("\"OSVersion\":\"6.1\""));
        assert!(json.contains("\"IPNVersion\":\"1.80.0\""));
        assert!(json.contains("\"routableIps\":[\"10.0.0.0/8\"]"));
        let back: Hostinfo = serde_json::from_str(&json).unwrap();
        assert_eq!(back.os_version, "6.1");
        assert_eq!(back.ipn_version, "1.80.0");
    }

    #[test]
    fn map_response_serde_round_trip_camel_case() {
        let resp = MapResponse {
            keep_alive: true,
            node: Some(sample_node()),
            peers: vec![sample_node()],
            peers_changed: vec![],
            peers_removed: vec![99],
            domain: "example.com".to_string(),
            ..Default::default()
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("\"keepAlive\":true"));
        assert!(json.contains("\"peersChanged\""));
        assert!(json.contains("\"peersRemoved\":[99]"));
        assert!(json.contains("\"packetFilter\""));
        assert!(json.contains("\"dnsConfig\""));
        assert!(json.contains("\"derpMap\""));
        assert!(json.contains("\"userProfiles\""));
        assert!(json.contains("\"controlTime\""));
        let back: MapResponse = serde_json::from_str(&json).unwrap();
        assert!(back.keep_alive);
        assert_eq!(back.peers.len(), 1);
        assert_eq!(back.domain, "example.com");
    }

    #[test]
    fn map_request_camel_case_keys() {
        let req = MapRequest {
            version: 1,
            node_key: "nodekey:AAAA".to_string(),
            disco_key: "discokey:AAAA".to_string(),
            omit_endpoints: true,
            ..Default::default()
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("\"nodeKey\""));
        assert!(json.contains("\"discoKey\""));
        assert!(json.contains("\"omitEndpoints\":true"));
        assert!(json.contains("\"readOnly\""));
        let back: MapRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(back.node_key, "nodekey:AAAA");
        assert!(back.omit_endpoints);
    }

    #[test]
    fn register_request_and_response_round_trip() {
        let req = RegisterRequest {
            version: 1,
            node_key: "nodekey:AAAA".to_string(),
            auth: Some(RegisterAuth {
                auth_key: "secret".to_string(),
            }),
            ephemeral: true,
            ..Default::default()
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("\"nodeKey\""));
        assert!(json.contains("\"oldNodeKey\""));
        assert!(json.contains("\"authKey\":\"secret\""));
        let back: RegisterRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(back.auth.unwrap().auth_key, "secret");
        assert!(back.ephemeral);

        let resp = RegisterResponse {
            auth_url: "https://example.com/auth".to_string(),
            machine_authorized: true,
            ..Default::default()
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("\"authUrl\""));
        assert!(json.contains("\"nodeKeyExpired\""));
        assert!(json.contains("\"machineAuthorized\":true"));
    }

    #[test]
    fn user_profile_camel_case() {
        let u = UserProfile {
            id: 3,
            login_name: "alice@example.com".to_string(),
            display_name: "Alice".to_string(),
            profile_pic_url: "https://example.com/pic.png".to_string(),
        };
        let json = serde_json::to_string(&u).unwrap();
        assert!(json.contains("\"loginName\":\"alice@example.com\""));
        assert!(json.contains("\"displayName\":\"Alice\""));
        assert!(json.contains("\"profilePicUrl\""));
        let back: UserProfile = serde_json::from_str(&json).unwrap();
        assert_eq!(back.display_name, "Alice");
    }

    #[test]
    fn dns_config_camel_case_and_record_type() {
        let d = DnsConfig {
            domains: vec!["example.com".to_string()],
            magic_dns_suffix: "example.com".to_string(),
            extra_records: vec![DnsRecord {
                name: "web".to_string(),
                record_type: "A".to_string(),
                value: "100.64.0.10".to_string(),
            }],
            ..Default::default()
        };
        let json = serde_json::to_string(&d).unwrap();
        assert!(json.contains("\"magicDnsSuffix\":\"example.com\""));
        assert!(json.contains("\"extraRecords\""));
        assert!(json.contains("\"type\":\"A\""));
        assert!(json.contains("\"exitNodeFilteredSuffixes\""));
        let back: DnsConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back.extra_records[0].value, "100.64.0.10");
    }

    #[test]
    fn packet_filter_match_key_is_match() {
        let pf = PacketFilter {
            srcs: vec!["*".to_string()],
            dsts: vec![PacketFilterDst {
                ips: vec!["100.64.0.0/10".to_string()],
                ports: vec![PacketFilterPort {
                    first: 80,
                    last: 80,
                }],
            }],
            matches: vec![],
        };
        let json = serde_json::to_string(&pf).unwrap();
        assert!(json.contains("\"match\":[]"));
        assert!(json.contains("\"srcs\":[\"*\"]"));
        let back: PacketFilter = serde_json::from_str(&json).unwrap();
        assert_eq!(back.dsts[0].ports[0].first, 80);
    }

    #[test]
    fn route_and_peer_change_round_trip() {
        let r = Route {
            id: 5,
            node: "nodekey:AAAA".to_string(),
            prefix: "10.0.0.0/8".to_string(),
            enabled: true,
            is_primary: true,
            advertised: true,
        };
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains("\"isPrimary\":true"));
        let back: Route = serde_json::from_str(&json).unwrap();
        assert!(back.enabled && back.is_primary && back.advertised);

        let pc = PeerChange {
            node_id: 9,
            derp_region: 1,
            online: true,
            ..Default::default()
        };
        let json = serde_json::to_string(&pc).unwrap();
        assert!(json.contains("\"nodeId\":9"));
        assert!(json.contains("\"derpRegion\":1"));
    }

    #[test]
    fn over_tls_public_key_camel_case() {
        let k = OverTlsPublicKey {
            legacy_public_key: "old".to_string(),
            public_key: "new".to_string(),
        };
        let json = serde_json::to_string(&k).unwrap();
        assert!(json.contains("\"legacyPublicKey\":\"old\""));
        assert!(json.contains("\"publicKey\":\"new\""));
        let back: OverTlsPublicKey = serde_json::from_str(&json).unwrap();
        assert_eq!(back.public_key, "new");
    }

    #[test]
    fn node_primary_routes_field() {
        let mut n = sample_node();
        n.primary_routes = Some(vec!["10.0.0.0/8".to_string()]);
        let json = serde_json::to_string(&n).unwrap();
        assert!(json.contains("\"primaryRoutes\":[\"10.0.0.0/8\"]"));
        let back: Node = serde_json::from_str(&json).unwrap();
        assert_eq!(back.primary_routes.unwrap(), vec!["10.0.0.0/8"]);
    }
}
