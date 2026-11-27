//! Configuration matching upstream headscale `config.yaml` (v0.27 shape).
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub server_url: String,
    pub listen_addr: String,
    pub metrics_listen_addr: String,
    pub grpc_listen_addr: String,
    pub private_key_path: String,
    pub noise: NoiseConfig,
    pub ip_prefixes: Vec<String>,
    pub prefixes: PrefixesConfig,
    pub derp: DerpConfig,
    pub database: DatabaseConfig,
    pub dns: DnsConfig,
    pub policy: PolicyConfig,
    pub log: LogConfig,
    pub oidc: OidcConfig,
    pub ephemeral_node_inactivity_timeout: String,
    pub disable_check_updates: bool,
    pub tls_cert_path: Option<String>,
    pub tls_key_path: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server_url: "http://127.0.0.1:8080".to_string(),
            listen_addr: "0.0.0.0:8080".to_string(),
            metrics_listen_addr: "127.0.0.1:9090".to_string(),
            grpc_listen_addr: "127.0.0.1:50443".to_string(),
            private_key_path: "private.key".to_string(),
            noise: NoiseConfig::default(),
            ip_prefixes: vec![
                "100.64.0.0/10".to_string(),
                "fd7a:115c:a1e0::/48".to_string(),
            ],
            prefixes: PrefixesConfig::default(),
            derp: DerpConfig::default(),
            database: DatabaseConfig::default(),
            dns: DnsConfig::default(),
            policy: PolicyConfig::default(),
            log: LogConfig::default(),
            oidc: OidcConfig::default(),
            ephemeral_node_inactivity_timeout: "30m".to_string(),
            disable_check_updates: false,
            tls_cert_path: None,
            tls_key_path: None,
        }
    }
}

impl Config {
    pub fn load_from_file(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)?;
        let mut cfg: Config = serde_yaml_ng::from_str(&text)?;
        // `prefixes.v4/v6` wins over legacy `ip_prefixes` when set.
        // A family left unset keeps the legacy entry for that family
        // (or the built-in default), instead of dropping the family
        // entirely: setting only v4 must not lose IPv6 allocation.
        if !cfg.prefixes.v4.is_empty() || !cfg.prefixes.v6.is_empty() {
            let v4 = pick_prefix(&cfg.ip_prefixes, &cfg.prefixes.v4, false, "100.64.0.0/10");
            let v6 = pick_prefix(
                &cfg.ip_prefixes,
                &cfg.prefixes.v6,
                true,
                "fd7a:115c:a1e0::/48",
            );
            cfg.ip_prefixes = vec![v4, v6];
        }
        Ok(cfg)
    }

    /// Parse a duration like "30m", "1h", "90s", "24h" into seconds.
    pub fn ephemeral_timeout_secs(&self) -> u64 {
        parse_duration_secs(&self.ephemeral_node_inactivity_timeout).unwrap_or(1800)
    }
}

/// Prefer an explicit `prefixes.v4/v6` value; otherwise keep the legacy
/// `ip_prefixes` entry for the same family (v6 entries contain `:`),
/// falling back to the built-in default.
fn pick_prefix(existing: &[String], explicit: &str, is_v6: bool, default: &str) -> String {
    if !explicit.is_empty() {
        return explicit.to_string();
    }
    existing
        .iter()
        .find(|p| p.contains(':') == is_v6)
        .cloned()
        .unwrap_or_else(|| default.to_string())
}

pub fn parse_duration_secs(s: &str) -> Option<u64> {
    let s = s.trim();
    let (num, mult) = match s.strip_suffix('h') {
        Some(n) => (n, 3600u64),
        None => match s.strip_suffix('m') {
            Some(n) => (n, 60),
            None => match s.strip_suffix('s') {
                Some(n) => (n, 1),
                None => (s, 1),
            },
        },
    };
    num.parse::<u64>().ok().map(|n| n * mult)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NoiseConfig {
    pub private_key_path: String,
}
impl Default for NoiseConfig {
    fn default() -> Self {
        Self {
            private_key_path: "noise_private.key".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct PrefixesConfig {
    pub v4: String,
    pub v6: String,
    pub allocation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DerpConfig {
    pub server: DerpServerConfig,
    pub urls: Vec<String>,
    pub paths: Vec<String>,
    pub auto_update_enabled: bool,
    pub update_frequency: String,
}
impl Default for DerpConfig {
    fn default() -> Self {
        Self {
            server: DerpServerConfig::default(),
            urls: vec!["https://controlplane.tailscale.com/derpmap/default".to_string()],
            paths: vec![],
            auto_update_enabled: true,
            update_frequency: "24h".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DerpServerConfig {
    pub enabled: bool,
    pub region_id: u16,
    pub region_code: String,
    pub region_name: String,
    pub stun_listen_addr: String,
}
impl Default for DerpServerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            region_id: 999,
            region_code: "headscale".to_string(),
            region_name: "Headscale Embedded DERP".to_string(),
            stun_listen_addr: "0.0.0.0:3478".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DatabaseConfig {
    #[serde(rename = "type")]
    pub db_type: String,
    pub sqlite: SqliteConfig,
    pub postgres: PostgresConfig,
}
impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            db_type: "sqlite".to_string(),
            sqlite: SqliteConfig::default(),
            postgres: PostgresConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SqliteConfig {
    pub path: String,
}
impl Default for SqliteConfig {
    fn default() -> Self {
        Self {
            path: "db.sqlite".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct PostgresConfig {
    pub host: String,
    pub port: u16,
    pub name: String,
    pub user: String,
    pub pass: String,
    pub max_open_conns: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsConfig {
    pub magic_dns: bool,
    pub base_domain: String,
    pub nameservers: Vec<String>,
    pub extra_records: Vec<DnsExtraRecord>,
    pub override_local_dns: bool,
}
impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            magic_dns: true,
            base_domain: "example.com".to_string(),
            nameservers: vec![],
            extra_records: vec![],
            override_local_dns: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsExtraRecord {
    pub name: String,
    #[serde(rename = "type")]
    pub record_type: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyConfig {
    pub mode: String,
    pub path: String,
}
impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            mode: "file".to_string(),
            path: "".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LogConfig {
    pub level: String,
    pub format: String,
}
impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            format: "text".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub scope: Vec<String>,
    pub extra_params: std::collections::HashMap<String, String>,
    pub allowed_domains: Vec<String>,
    pub allowed_users: Vec<String>,
    pub allowed_groups: Vec<String>,
    pub strip_email_domain: bool,
}

impl OidcConfig {
    pub fn configured(&self) -> bool {
        !self.issuer.is_empty() && !self.client_id.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write_temp_config(yaml: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "headscale-core-test-{}-{n}.yaml",
            std::process::id()
        ));
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(yaml.as_bytes()).unwrap();
        path
    }

    #[test]
    fn default_config_values() {
        let cfg = Config::default();
        assert_eq!(cfg.server_url, "http://127.0.0.1:8080");
        assert_eq!(cfg.listen_addr, "0.0.0.0:8080");
        assert_eq!(cfg.private_key_path, "private.key");
        assert_eq!(
            cfg.ip_prefixes,
            vec!["100.64.0.0/10", "fd7a:115c:a1e0::/48"]
        );
        assert_eq!(cfg.ephemeral_node_inactivity_timeout, "30m");
        assert_eq!(cfg.ephemeral_timeout_secs(), 1800);
        assert!(!cfg.oidc.configured());
        assert_eq!(cfg.derp.server.region_id, 999);
        assert!(!cfg.derp.server.enabled);
    }

    #[test]
    fn load_minimal_yaml_uses_defaults_for_missing_fields() {
        let path =
            write_temp_config("server_url: https://head.example.com\nlisten_addr: 0.0.0.0:8080\n");
        let cfg = Config::load_from_file(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(cfg.server_url, "https://head.example.com");
        assert_eq!(cfg.metrics_listen_addr, "127.0.0.1:9090");
        assert_eq!(cfg.database.db_type, "sqlite");
        assert_eq!(cfg.database.sqlite.path, "db.sqlite");
        assert!(cfg.dns.magic_dns);
        assert_eq!(cfg.dns.base_domain, "example.com");
    }

    #[test]
    fn prefixes_v4_and_v6_override_legacy_ip_prefixes() {
        let path = write_temp_config(
            "ip_prefixes:\n  - 10.0.0.0/8\nprefixes:\n  v4: 100.64.0.0/10\n  v6: fd7a:115c:a1e0::/48\n",
        );
        let cfg = Config::load_from_file(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            cfg.ip_prefixes,
            vec!["100.64.0.0/10", "fd7a:115c:a1e0::/48"]
        );
    }

    #[test]
    fn prefixes_v4_only_keeps_v6() {
        let path = write_temp_config("prefixes:\n  v4: 10.1.0.0/16\n");
        let cfg = Config::load_from_file(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(cfg.ip_prefixes, vec!["10.1.0.0/16", "fd7a:115c:a1e0::/48"]);
    }

    #[test]
    fn prefixes_v6_only_keeps_v4() {
        let path = write_temp_config("prefixes:\n  v6: fd00:1::/48\n");
        let cfg = Config::load_from_file(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(cfg.ip_prefixes, vec!["100.64.0.0/10", "fd00:1::/48"]);
    }

    #[test]
    fn legacy_ip_prefixes_kept_when_no_prefixes_section() {
        let path = write_temp_config("ip_prefixes:\n  - 10.2.0.0/16\n  - fd00:2::/48\n");
        let cfg = Config::load_from_file(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(cfg.ip_prefixes, vec!["10.2.0.0/16", "fd00:2::/48"]);
    }

    #[test]
    fn load_missing_file_errors() {
        assert!(Config::load_from_file(Path::new("/nonexistent/headscale.yaml")).is_err());
    }

    #[test]
    fn oidc_configured_requires_issuer_and_client_id() {
        let mut o = OidcConfig::default();
        assert!(!o.configured());
        o.issuer = "https://accounts.example.com".to_string();
        assert!(!o.configured());
        o.client_id = "cid".to_string();
        assert!(o.configured());
        o.issuer.clear();
        assert!(!o.configured());
    }

    #[test]
    fn parse_duration_secs_units() {
        assert_eq!(parse_duration_secs("30m"), Some(1800));
        assert_eq!(parse_duration_secs("1h"), Some(3600));
        assert_eq!(parse_duration_secs("24h"), Some(86400));
        assert_eq!(parse_duration_secs("90s"), Some(90));
        assert_eq!(parse_duration_secs("45"), Some(45));
        assert_eq!(parse_duration_secs("0s"), Some(0));
        assert_eq!(parse_duration_secs("  2h  "), Some(7200));
    }

    #[test]
    fn parse_duration_secs_invalid() {
        assert_eq!(parse_duration_secs(""), None);
        assert_eq!(parse_duration_secs("abc"), None);
        assert_eq!(parse_duration_secs("1d"), None);
        assert_eq!(parse_duration_secs("m"), None);
        assert_eq!(parse_duration_secs("1.5h"), None);
        assert_eq!(parse_duration_secs("-5m"), None);
    }

    #[test]
    fn ephemeral_timeout_secs_falls_back_on_bad_value() {
        let cfg = Config {
            ephemeral_node_inactivity_timeout: "2h".to_string(),
            ..Default::default()
        };
        assert_eq!(cfg.ephemeral_timeout_secs(), 7200);
        let cfg = Config {
            ephemeral_node_inactivity_timeout: "garbage".to_string(),
            ..Default::default()
        };
        assert_eq!(cfg.ephemeral_timeout_secs(), 1800);
    }

    #[test]
    fn config_yaml_round_trip() {
        let cfg = Config::default();
        let yaml = serde_yaml_ng::to_string(&cfg).unwrap();
        let back: Config = serde_yaml_ng::from_str(&yaml).unwrap();
        assert_eq!(back.server_url, cfg.server_url);
        assert_eq!(back.ip_prefixes, cfg.ip_prefixes);
        assert_eq!(back.derp.urls, cfg.derp.urls);
    }
}
