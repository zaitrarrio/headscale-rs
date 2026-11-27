//! Mapping between DB records and tailcfg wire types: node conversion,
//! peer filtering through the ACL policy, map responses, packet filters
//! and MagicDNS config.

use std::net::IpAddr;

use chrono::{DateTime, Utc};
use headscale_core::config::Config;
use headscale_core::derp::DerpMap;
use headscale_core::dns::fqdn;
use headscale_core::policy::{port_matches, Policy};
use headscale_core::tailcfg;
use headscale_db::{is_expired, NodeRecord, Route, User};

/// Is this stored expiry (RFC3339 string) in the past?
pub fn record_expired(rec: &NodeRecord) -> bool {
    is_expired(&rec.expiry)
}

/// Parse the stored IPv4/IPv6 strings into addresses (empty/unparseable
/// values are skipped).
pub fn record_addresses(rec: &NodeRecord) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for s in [&rec.ipv4, &rec.ipv6] {
        if let Ok(ip) = s.parse::<IpAddr>() {
            out.push(ip);
        }
    }
    out
}

/// Convert one DB node record to a tailcfg node.
///
/// `name` is the stored hostname; callers that know the base domain
/// should pass hostnames through [`fqdn`] first (see
/// [`build_map_response`], which does that for self and peers). Route
/// prefixes are not included here — use [`node_to_tailcfg_with_routes`]
/// when the node's routes are known.
pub fn node_to_tailcfg(
    rec: &NodeRecord,
    user_id: u64,
    derp_region: u16,
    online: bool,
) -> tailcfg::Node {
    node_to_tailcfg_with_routes(rec, user_id, derp_region, online, &[])
}

/// Like [`node_to_tailcfg`], plus the node's enabled route prefixes in
/// `allowed_ips`.
pub fn node_to_tailcfg_with_routes(
    rec: &NodeRecord,
    user_id: u64,
    derp_region: u16,
    online: bool,
    routes: &[Route],
) -> tailcfg::Node {
    let addresses = record_addresses(rec);
    let mut allowed_ips: Vec<String> = addresses
        .iter()
        .map(|ip| match ip {
            IpAddr::V4(_) => format!("{ip}/32"),
            IpAddr::V6(_) => format!("{ip}/128"),
        })
        .collect();
    for route in routes {
        if route.enabled && route.node_id == rec.id {
            allowed_ips.push(route.prefix.clone());
        }
    }
    tailcfg::Node {
        id: rec.id as u64,
        stable_id: format!("node-{}", rec.id),
        name: rec.hostname.clone(),
        user: user_id,
        sharer: None,
        key: rec.node_key.clone(),
        key_expiry: rec.expiry.clone(),
        machine: rec.machine_key.clone(),
        disco_key: rec.disco_key.clone(),
        addresses,
        allowed_ips,
        endpoints: Vec::new(),
        derp: format!("region:{derp_region}"),
        hostinfo: Some(tailcfg::Hostinfo {
            hostname: rec.hostname.clone(),
            ..Default::default()
        }),
        created: Some(rec.created_at.clone()),
        last_seen: rec.last_seen.clone(),
        online: Some(online),
        expired: record_expired(rec),
        tags: rec.tags.clone(),
        capabilities: Vec::new(),
        primary_routes: None,
    }
}

/// Which peers of `all` is `node` allowed to see?
///
/// * The node itself is excluded (it is the map's `node`, not a peer).
/// * Nodes owned by the same user are always visible.
/// * Nodes owned by other users are visible only when the ACL policy
///   allows traffic from this node to that peer (checked with
///   `Policy::can_access_with` on the nodes' IPv4 addresses, with
///   IP-based user/tag lookups built from `all`).
/// * With no policy, only same-user peers are visible.
pub fn filter_peers_for<'a>(
    node: &NodeRecord,
    all: &'a [NodeRecord],
    policy: &Option<Policy>,
    user_of: &dyn Fn(i64) -> Option<String>,
) -> Vec<&'a NodeRecord> {
    let user_of_ip = |ip: IpAddr| -> Option<String> {
        all.iter()
            .find(|r| record_addresses(r).contains(&ip))
            .and_then(|r| user_of(r.user_id))
    };
    let tags_of_ip = |ip: IpAddr| -> Vec<String> {
        all.iter()
            .find(|r| record_addresses(r).contains(&ip))
            .map(|r| r.tags.clone())
            .unwrap_or_default()
    };
    all.iter()
        .filter(|peer| peer.id != node.id)
        .filter(|peer| {
            if peer.user_id == node.user_id {
                return true;
            }
            let Some(policy) = policy else {
                return false;
            };
            let (Some(src), Some(dst)) = (
                node.ipv4.parse::<IpAddr>().ok(),
                peer.ipv4.parse::<IpAddr>().ok(),
            ) else {
                return false;
            };
            // Any port: ACL dst selectors use `*:*` for full visibility,
            // so probing port 443 is representative for "can these nodes
            // talk at all".
            policy.can_access_with(src, dst, 443, &user_of_ip, &tags_of_ip)
                || policy.can_access_with(src, dst, 80, &user_of_ip, &tags_of_ip)
        })
        .collect()
}

/// Build a full `MapResponse` for `for_node`.
///
/// `routes` is the full route table (only the relevant node's enabled
/// routes land in each node's `allowed_ips`). Names are rendered as
/// MagicDNS FQDNs when `config.dns.magic_dns` is set.
#[allow(clippy::too_many_arguments)]
pub fn build_map_response(
    config: &Config,
    derp_map: &DerpMap,
    policy: &Option<Policy>,
    for_node: &NodeRecord,
    all_nodes: &[NodeRecord],
    users: &[User],
    routes: &[Route],
) -> tailcfg::MapResponse {
    let derp_region = config.derp.server.region_id;
    let user_of = |user_id: i64| -> Option<String> {
        users
            .iter()
            .find(|u| u.id == user_id)
            .map(|u| u.name.clone())
    };
    let with_fqdn = |mut n: tailcfg::Node| -> tailcfg::Node {
        if config.dns.magic_dns {
            n.name = fqdn(&n.name, &config.dns.base_domain);
        }
        n
    };
    let self_node = with_fqdn(node_to_tailcfg_with_routes(
        for_node,
        for_node.user_id as u64,
        derp_region,
        for_node.online,
        routes,
    ));
    let peers = filter_peers_for(for_node, all_nodes, policy, &user_of)
        .into_iter()
        .map(|peer| {
            with_fqdn(node_to_tailcfg_with_routes(
                peer,
                peer.user_id as u64,
                derp_region,
                peer.online,
                routes,
            ))
        })
        .collect();
    let user_profiles = users
        .iter()
        .map(|u| tailcfg::UserProfile {
            id: u.id as u64,
            login_name: u.name.clone(),
            display_name: u.name.clone(),
            profile_pic_url: String::new(),
        })
        .collect();
    tailcfg::MapResponse {
        keep_alive: false,
        node: Some(self_node),
        peers,
        peers_changed: Vec::new(),
        peers_removed: Vec::new(),
        packet_filter: build_packet_filter(policy),
        dns_config: Some(build_dns_config(config, all_nodes)),
        derp_map: serde_json::to_value(derp_map).ok(),
        domain: config.dns.base_domain.clone(),
        user_profiles,
        control_time: Some(Utc::now().to_rfc3339()),
    }
}

/// Build tailcfg packet filters from the ACL policy.
///
/// Each `accept` rule becomes one filter with its `srcs` and parsed
/// `dsts` (`host:port` forms, including `*` and ranges like `80-90`
/// or lists like `80,443`). With no policy the filter list is empty,
/// which Tailscale clients treat as "no filtering".
pub fn build_packet_filter(policy: &Option<Policy>) -> Vec<tailcfg::PacketFilter> {
    let Some(policy) = policy else {
        return Vec::new();
    };
    policy
        .acls
        .iter()
        .filter(|rule| rule.action == "accept")
        .map(|rule| {
            let dsts = rule
                .dst
                .iter()
                .map(|d| parse_packet_filter_dst(d))
                .collect();
            tailcfg::PacketFilter {
                srcs: rule.src.clone(),
                dsts,
                matches: Vec::new(),
            }
        })
        .collect()
}

fn parse_packet_filter_dst(d: &str) -> tailcfg::PacketFilterDst {
    // Forms: "host:port", "host:*", "host:80,443", "host:80-90", "host".
    let (host, ports) = match d.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), Some(p.to_string())),
        None => (d.to_string(), None),
    };
    let ports = match ports {
        None => vec![tailcfg::PacketFilterPort {
            first: 0,
            last: 65535,
        }],
        Some(spec) => parse_port_spec(&spec),
    };
    tailcfg::PacketFilterDst {
        ips: vec![host],
        ports,
    }
}

/// Parse a port spec (`*`, `80`, `80,443`, `80-90`, `80,443-445`) into
/// first/last port ranges.
pub fn parse_port_spec(spec: &str) -> Vec<tailcfg::PacketFilterPort> {
    if spec.trim() == "*" {
        return vec![tailcfg::PacketFilterPort {
            first: 0,
            last: 65535,
        }];
    }
    let mut out = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((lo, hi)) = part.split_once('-') {
            if let (Ok(lo), Ok(hi)) = (lo.trim().parse::<u16>(), hi.trim().parse::<u16>()) {
                out.push(tailcfg::PacketFilterPort {
                    first: lo,
                    last: hi,
                });
            }
        } else if let Ok(p) = part.parse::<u16>() {
            out.push(tailcfg::PacketFilterPort { first: p, last: p });
        }
    }
    if out.is_empty() {
        out.push(tailcfg::PacketFilterPort {
            first: 0,
            last: 65535,
        });
    }
    out
}

/// Build the DNS config for a map response: MagicDNS suffix, search
/// domains, resolvers from `config.dns.nameservers`, configured extra
/// records, and — when MagicDNS is on — one A/AAAA record per node.
pub fn build_dns_config(config: &Config, nodes: &[NodeRecord]) -> tailcfg::DnsConfig {
    let resolvers = config
        .dns
        .nameservers
        .iter()
        .map(|addr| tailcfg::DnsResolver { addr: addr.clone() })
        .collect();
    let mut extra_records: Vec<tailcfg::DnsRecord> = config
        .dns
        .extra_records
        .iter()
        .map(|r| tailcfg::DnsRecord {
            name: r.name.clone(),
            record_type: r.record_type.clone(),
            value: r.value.clone(),
        })
        .collect();
    if config.dns.magic_dns {
        for node in nodes {
            let name = fqdn(&node.hostname, &config.dns.base_domain);
            if !node.ipv4.is_empty() {
                if let Ok(ip) = node.ipv4.parse::<IpAddr>() {
                    if ip.is_ipv4() {
                        extra_records.push(tailcfg::DnsRecord {
                            name: name.clone(),
                            record_type: "A".to_string(),
                            value: node.ipv4.clone(),
                        });
                    }
                }
            }
            if !node.ipv6.is_empty() {
                if let Ok(ip) = node.ipv6.parse::<IpAddr>() {
                    if ip.is_ipv6() {
                        extra_records.push(tailcfg::DnsRecord {
                            name,
                            record_type: "AAAA".to_string(),
                            value: node.ipv6.clone(),
                        });
                    }
                }
            }
        }
    }
    tailcfg::DnsConfig {
        resolvers,
        domains: vec![config.dns.base_domain.clone()],
        magic_dns_suffix: config.dns.base_domain.clone(),
        cert_domains: Vec::new(),
        extra_records,
        exit_node_filtered_suffixes: Vec::new(),
    }
}

/// Re-export for callers that want the port matcher directly.
pub fn acl_port_matches(spec: &str, port: u16) -> bool {
    port_matches(spec, port)
}

/// Parse an RFC3339 expiry, returning `None` when absent/unparseable.
pub fn parse_expiry(s: &Option<String>) -> Option<DateTime<Utc>> {
    s.as_ref()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))
}

#[cfg(test)]
mod tests {
    use super::*;
    use headscale_core::policy::{AclRule, Policy};

    fn node(id: i64, user_id: i64, hostname: &str, ipv4: &str) -> NodeRecord {
        NodeRecord {
            id,
            user_id,
            hostname: hostname.to_string(),
            node_key: format!("nodekey:{id}"),
            machine_key: format!("mkey:{id}"),
            disco_key: String::new(),
            ipv4: ipv4.to_string(),
            ipv6: String::new(),
            expiry: None,
            tags: Vec::new(),
            ephemeral: false,
            online: true,
            last_seen: None,
            created_at: "2026-11-27T00:00:00Z".to_string(),
        }
    }

    fn user_of(id: i64) -> Option<String> {
        match id {
            1 => Some("alice".to_string()),
            2 => Some("bob".to_string()),
            _ => None,
        }
    }

    #[test]
    fn node_to_tailcfg_fields() {
        let rec = node(7, 1, "laptop", "100.64.0.5");
        let n = node_to_tailcfg(&rec, 1, 999, true);
        assert_eq!(n.id, 7);
        assert_eq!(n.stable_id, "node-7");
        assert_eq!(n.name, "laptop");
        assert_eq!(n.key, "nodekey:7");
        assert_eq!(n.derp, "region:999");
        assert_eq!(n.addresses, vec!["100.64.0.5".parse::<IpAddr>().unwrap()]);
        assert_eq!(n.allowed_ips, vec!["100.64.0.5/32"]);
        assert_eq!(n.online, Some(true));
        assert!(!n.expired);
    }

    #[test]
    fn node_to_tailcfg_expired_and_routes() {
        let mut rec = node(8, 1, "old", "100.64.0.6");
        rec.expiry = Some("2020-01-01T00:00:00Z".to_string());
        let routes = vec![Route {
            id: 1,
            node_id: 8,
            prefix: "10.0.0.0/8".to_string(),
            enabled: true,
            is_primary: false,
        }];
        let n = node_to_tailcfg_with_routes(&rec, 1, 999, false, &routes);
        assert!(n.expired);
        assert!(n.allowed_ips.contains(&"10.0.0.0/8".to_string()));
    }

    #[test]
    fn filter_peers_same_user_always_visible() {
        let me = node(1, 1, "a", "100.64.0.1");
        let all = vec![
            me.clone(),
            node(2, 1, "b", "100.64.0.2"),
            node(3, 2, "c", "100.64.0.3"),
        ];
        let peers = filter_peers_for(&me, &all, &None, &user_of);
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].id, 2);
    }

    #[test]
    fn filter_peers_other_user_denied_without_policy() {
        let me = node(1, 1, "a", "100.64.0.1");
        let all = vec![me.clone(), node(3, 2, "c", "100.64.0.3")];
        let peers = filter_peers_for(&me, &all, &None, &user_of);
        assert!(peers.is_empty());
    }

    #[test]
    fn filter_peers_other_user_allowed_by_policy() {
        let me = node(1, 1, "a", "100.64.0.1");
        let all = vec![me.clone(), node(3, 2, "c", "100.64.0.3")];
        let policy = Policy {
            acls: vec![AclRule {
                action: "accept".to_string(),
                src: vec!["alice".to_string()],
                dst: vec!["bob:*".to_string()],
                proto: String::new(),
            }],
            ..Default::default()
        };
        let peers = filter_peers_for(&me, &all, &Some(policy), &user_of);
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].id, 3);
    }

    #[test]
    fn filter_peers_other_user_denied_by_narrow_policy() {
        let me = node(1, 1, "a", "100.64.0.1");
        let all = vec![me.clone(), node(3, 2, "c", "100.64.0.3")];
        let policy = Policy {
            acls: vec![AclRule {
                action: "accept".to_string(),
                src: vec!["alice".to_string()],
                dst: vec!["alice:*".to_string()],
                proto: String::new(),
            }],
            ..Default::default()
        };
        let peers = filter_peers_for(&me, &all, &Some(policy), &user_of);
        assert!(peers.is_empty());
    }

    #[test]
    fn packet_filter_build_parses_ports() {
        let policy = Policy {
            acls: vec![AclRule {
                action: "accept".to_string(),
                src: vec!["*".to_string()],
                dst: vec![
                    "*:*".to_string(),
                    "10.0.0.0/8:80,443".to_string(),
                    "192.0.2.1:8000-8010".to_string(),
                ],
                proto: String::new(),
            }],
            ..Default::default()
        };
        let filters = build_packet_filter(&Some(policy));
        assert_eq!(filters.len(), 1);
        assert_eq!(filters[0].srcs, vec!["*"]);
        assert_eq!(filters[0].dsts.len(), 3);
        // PacketFilterPort has no PartialEq (core type), so compare fields.
        let ports0 = &filters[0].dsts[0].ports;
        assert_eq!(ports0.len(), 1);
        assert_eq!((ports0[0].first, ports0[0].last), (0, 65535));
        assert_eq!(filters[0].dsts[1].ports.len(), 2);
        assert_eq!(
            (
                filters[0].dsts[1].ports[0].first,
                filters[0].dsts[1].ports[0].last
            ),
            (80, 80)
        );
        assert_eq!(
            (
                filters[0].dsts[1].ports[1].first,
                filters[0].dsts[1].ports[1].last
            ),
            (443, 443)
        );
        let ports2 = &filters[0].dsts[2].ports;
        assert_eq!(ports2.len(), 1);
        assert_eq!((ports2[0].first, ports2[0].last), (8000, 8010));
        assert!(build_packet_filter(&None).is_empty());
    }

    #[test]
    fn dns_config_build_includes_node_records() {
        let config = Config {
            dns: headscale_core::config::DnsConfig {
                magic_dns: true,
                base_domain: "example.com".to_string(),
                nameservers: vec!["1.1.1.1".to_string()],
                extra_records: vec![],
                override_local_dns: true,
            },
            ..Default::default()
        };
        let nodes = vec![node(1, 1, "laptop", "100.64.0.5")];
        let dns = build_dns_config(&config, &nodes);
        assert_eq!(dns.magic_dns_suffix, "example.com");
        assert_eq!(dns.resolvers.len(), 1);
        assert_eq!(dns.resolvers[0].addr, "1.1.1.1");
        assert!(dns
            .extra_records
            .iter()
            .any(|r| r.name == "laptop.example.com"
                && r.record_type == "A"
                && r.value == "100.64.0.5"));
    }

    #[test]
    fn map_response_shape() {
        let config = Config::default();
        let derp_map = DerpMap::embedded_default();
        let users = vec![User {
            id: 1,
            name: "alice".to_string(),
            created_at: "2026-11-27T00:00:00Z".to_string(),
        }];
        let me = node(1, 1, "a", "100.64.0.1");
        let all = vec![me.clone(), node(2, 1, "b", "100.64.0.2")];
        let map = build_map_response(&config, &derp_map, &None, &me, &all, &users, &[]);
        assert!(map.node.is_some());
        assert_eq!(map.peers.len(), 1);
        assert_eq!(map.user_profiles.len(), 1);
        assert_eq!(map.domain, "example.com");
        assert!(map.dns_config.is_some());
        assert!(map.derp_map.is_some());
    }
}
