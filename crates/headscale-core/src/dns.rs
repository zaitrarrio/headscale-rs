//! DNS / MagicDNS helpers.
use crate::config::DnsConfig;

/// `<hostname>.<base_domain>` — MagicDNS FQDN for a node.
pub fn fqdn(hostname: &str, base_domain: &str) -> String {
    let h = hostname.trim_end_matches('.');
    let d = base_domain.trim_end_matches('.');
    format!("{h}.{d}")
}

/// Strip the base domain suffix, returning the short hostname if present.
/// A trailing dot on the FQDN is ignored.
pub fn short_name(fqdn: &str, base_domain: &str) -> String {
    let fqdn = fqdn.trim_end_matches('.');
    let suffix = format!(".{base_domain}");
    fqdn.strip_suffix(&suffix).unwrap_or(fqdn).to_string()
}

pub fn is_magic_dns_name(name: &str, base_domain: &str) -> bool {
    let name = name.trim_end_matches('.');
    let base_domain = base_domain.trim_end_matches('.');
    name.ends_with(&format!(".{base_domain}")) || name == base_domain
}

/// Resolve a name against extra_records (exact match on name).
pub fn lookup_extra_record<'a>(
    cfg: &'a DnsConfig,
    name: &str,
) -> Option<&'a crate::config::DnsExtraRecord> {
    cfg.extra_records.iter().find(|r| r.name == name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DnsConfig, DnsExtraRecord};

    fn cfg_with_records() -> DnsConfig {
        DnsConfig {
            magic_dns: true,
            base_domain: "example.com".to_string(),
            nameservers: vec!["1.1.1.1".to_string()],
            extra_records: vec![
                DnsExtraRecord {
                    name: "web.example.com".to_string(),
                    record_type: "A".to_string(),
                    value: "100.64.0.10".to_string(),
                },
                DnsExtraRecord {
                    name: "mail.example.com".to_string(),
                    record_type: "MX".to_string(),
                    value: "10 mail.example.com".to_string(),
                },
            ],
            override_local_dns: true,
        }
    }

    #[test]
    fn fqdn_joins_hostname_and_domain() {
        assert_eq!(fqdn("node1", "example.com"), "node1.example.com");
        assert_eq!(fqdn("node1.", "example.com."), "node1.example.com");
        assert_eq!(fqdn("node1", "example.com."), "node1.example.com");
    }

    #[test]
    fn short_name_strips_base_domain() {
        assert_eq!(short_name("node1.example.com", "example.com"), "node1");
        assert_eq!(short_name("node1.example.com.", "example.com"), "node1");
        assert_eq!(
            short_name("node1.other.com", "example.com"),
            "node1.other.com"
        );
        assert_eq!(short_name("example.com", "example.com"), "example.com");
    }

    #[test]
    fn is_magic_dns_name_cases() {
        assert!(is_magic_dns_name("node1.example.com", "example.com"));
        assert!(is_magic_dns_name("example.com", "example.com"));
        assert!(is_magic_dns_name("node1.example.com.", "example.com"));
        assert!(!is_magic_dns_name("node1.other.com", "example.com"));
        assert!(!is_magic_dns_name("example.com.evil.com", "example.com"));
    }

    #[test]
    fn lookup_extra_record_found_and_missing() {
        let cfg = cfg_with_records();
        let r = lookup_extra_record(&cfg, "web.example.com").unwrap();
        assert_eq!(r.record_type, "A");
        assert_eq!(r.value, "100.64.0.10");
        let mx = lookup_extra_record(&cfg, "mail.example.com").unwrap();
        assert_eq!(mx.record_type, "MX");
        assert!(lookup_extra_record(&cfg, "nope.example.com").is_none());
        // Exact match only: a suffix match does not count.
        assert!(lookup_extra_record(&cfg, "example.com").is_none());
        assert!(lookup_extra_record(&cfg, "sub.web.example.com").is_none());
    }

    #[test]
    fn lookup_extra_record_empty_config() {
        let cfg = DnsConfig::default();
        assert!(lookup_extra_record(&cfg, "web.example.com").is_none());
    }
}
