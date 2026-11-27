//! DERP map types and merging (file + URL + embedded default).
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DerpMap {
    #[serde(rename = "Regions")]
    pub regions: BTreeMap<String, DerpRegion>,
    #[serde(rename = "HomeParams", skip_serializing_if = "Option::is_none")]
    pub home_params: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DerpRegion {
    #[serde(rename = "RegionID")]
    pub region_id: u16,
    #[serde(rename = "RegionCode")]
    pub region_code: String,
    #[serde(rename = "RegionName")]
    pub region_name: String,
    #[serde(rename = "Nodes")]
    pub nodes: Vec<DerpNode>,
    #[serde(rename = "Avoid", skip_serializing_if = "Option::is_none")]
    pub avoid: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DerpNode {
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "RegionID")]
    pub region_id: u16,
    #[serde(rename = "HostName")]
    pub host_name: String,
    #[serde(rename = "IPv4", skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<String>,
    #[serde(rename = "IPv6", skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<String>,
    #[serde(rename = "DERPPort", skip_serializing_if = "Option::is_none")]
    pub derp_port: Option<u16>,
    #[serde(rename = "STUNPort", skip_serializing_if = "Option::is_none")]
    pub stun_port: Option<u16>,
    #[serde(rename = "CanPort80", skip_serializing_if = "Option::is_none")]
    pub can_port80: Option<bool>,
}

impl DerpMap {
    pub const DEFAULT_URL: &'static str = "https://controlplane.tailscale.com/derpmap/default";

    /// Minimal embedded fallback (Tailscale's well-known regions).
    /// Full map is fetched from `DEFAULT_URL` at runtime when possible.
    pub fn embedded_default() -> Self {
        let mut regions = BTreeMap::new();
        for (id, code, name, host) in [
            (1u16, "sfo", "San Francisco", "derp1.tailscale.com"),
            (2, "lhr", "London", "derp2.tailscale.com"),
            (3, "sin", "Singapore", "derp3.tailscale.com"),
            (4, "nyc", "New York City", "derp4.tailscale.com"),
            (5, "ams", "Amsterdam", "derp5.tailscale.com"),
        ] {
            regions.insert(
                id.to_string(),
                DerpRegion {
                    region_id: id,
                    region_code: code.to_string(),
                    region_name: name.to_string(),
                    nodes: vec![DerpNode {
                        name: format!("{id}a"),
                        region_id: id,
                        host_name: host.to_string(),
                        derp_port: Some(443),
                        stun_port: Some(3478),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
            );
        }
        Self {
            regions,
            home_params: None,
        }
    }

    pub fn from_json(text: &str) -> anyhow::Result<Self> {
        Ok(serde_json::from_str(text)?)
    }

    /// Merge `other` into self; `other` wins on region-id conflicts.
    pub fn merge(&mut self, other: DerpMap) {
        for (k, v) in other.regions {
            self.regions.insert(k, v);
        }
    }

    /// Add this server's own embedded DERP region (when derp.server.enabled).
    pub fn add_local_region(&mut self, region_id: u16, code: &str, name: &str, host: &str) {
        self.regions.insert(
            region_id.to_string(),
            DerpRegion {
                region_id,
                region_code: code.to_string(),
                region_name: name.to_string(),
                nodes: vec![DerpNode {
                    name: format!("{region_id}a"),
                    region_id,
                    host_name: host.to_string(),
                    derp_port: Some(443),
                    stun_port: Some(3478),
                    ..Default::default()
                }],
                ..Default::default()
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_default_has_five_regions() {
        let m = DerpMap::embedded_default();
        assert_eq!(m.regions.len(), 5);
        for id in 1..=5u16 {
            assert!(m.regions.contains_key(&id.to_string()), "region {id}");
        }
        let sfo = &m.regions["1"];
        assert_eq!(sfo.region_code, "sfo");
        assert_eq!(sfo.region_name, "San Francisco");
        assert_eq!(sfo.nodes.len(), 1);
        assert_eq!(sfo.nodes[0].host_name, "derp1.tailscale.com");
        assert_eq!(sfo.nodes[0].derp_port, Some(443));
        assert_eq!(sfo.nodes[0].stun_port, Some(3478));
        assert_eq!(sfo.nodes[0].name, "1a");
    }

    #[test]
    fn embedded_default_region_codes() {
        let m = DerpMap::embedded_default();
        let codes: Vec<&str> = m.regions.values().map(|r| r.region_code.as_str()).collect();
        assert_eq!(codes, vec!["sfo", "lhr", "sin", "nyc", "ams"]);
    }

    #[test]
    fn merge_other_wins_on_conflict_keeps_rest() {
        let mut base = DerpMap::embedded_default();
        let mut other = DerpMap::default();
        other.regions.insert(
            "1".to_string(),
            DerpRegion {
                region_id: 1,
                region_code: "sfo2".to_string(),
                region_name: "SF Two".to_string(),
                nodes: vec![],
                avoid: None,
            },
        );
        other.regions.insert(
            "99".to_string(),
            DerpRegion {
                region_id: 99,
                region_code: "zz".to_string(),
                region_name: "New".to_string(),
                nodes: vec![],
                avoid: None,
            },
        );
        base.merge(other);
        assert_eq!(base.regions["1"].region_code, "sfo2");
        assert_eq!(base.regions["1"].region_name, "SF Two");
        assert!(base.regions.contains_key("99"));
        assert_eq!(base.regions.len(), 6);
        assert_eq!(base.regions["2"].region_code, "lhr");
    }

    #[test]
    fn merge_empty_is_noop() {
        let mut base = DerpMap::embedded_default();
        base.merge(DerpMap::default());
        assert_eq!(base.regions.len(), 5);
    }

    #[test]
    fn add_local_region_inserts_headscale_region() {
        let mut m = DerpMap::embedded_default();
        m.add_local_region(
            999,
            "headscale",
            "Headscale Embedded DERP",
            "derp.example.com",
        );
        let r = &m.regions["999"];
        assert_eq!(r.region_id, 999);
        assert_eq!(r.region_code, "headscale");
        assert_eq!(r.nodes.len(), 1);
        assert_eq!(r.nodes[0].host_name, "derp.example.com");
        assert_eq!(r.nodes[0].name, "999a");
        assert_eq!(r.nodes[0].derp_port, Some(443));
    }

    #[test]
    fn add_local_region_overwrites_same_id() {
        let mut m = DerpMap::embedded_default();
        m.add_local_region(1, "mine", "Mine", "mine.example.com");
        assert_eq!(m.regions["1"].region_code, "mine");
        assert_eq!(m.regions.len(), 5);
    }

    #[test]
    fn from_json_parses_tailscale_shape() {
        let json = r#"{"Regions": {"10": {"RegionID": 10, "RegionCode": "fra", "RegionName": "Frankfurt", "Nodes": [{"Name": "10a", "RegionID": 10, "HostName": "derp10.tailscale.com", "DERPPort": 443, "STUNPort": 3478}]}}}"#;
        let m = DerpMap::from_json(json).unwrap();
        assert_eq!(m.regions["10"].region_code, "fra");
        assert_eq!(m.regions["10"].nodes[0].host_name, "derp10.tailscale.com");
        assert_eq!(m.regions["10"].nodes[0].derp_port, Some(443));
    }

    #[test]
    fn from_json_rejects_invalid() {
        assert!(DerpMap::from_json("not json").is_err());
        assert!(DerpMap::from_json("{}").is_ok());
    }

    #[test]
    fn serde_round_trip_preserves_regions() {
        let m = DerpMap::embedded_default();
        let json = serde_json::to_string(&m).unwrap();
        assert!(json.contains("\"Regions\""));
        let back = DerpMap::from_json(&json).unwrap();
        assert_eq!(back.regions.len(), 5);
        assert_eq!(back.regions["3"].region_code, "sin");
    }

    #[test]
    fn default_url_constant() {
        assert_eq!(
            DerpMap::DEFAULT_URL,
            "https://controlplane.tailscale.com/derpmap/default"
        );
    }
}
