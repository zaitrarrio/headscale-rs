//! ACL / HuJSON policy: groups, hosts, acls, ssh, tagOwners, autoApprovers.
//! HuJSON = JSON with `//` and `/* */` comments and trailing commas stripped.
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Policy {
    pub groups: HashMap<String, Vec<String>>,
    pub hosts: HashMap<String, String>,
    pub acls: Vec<AclRule>,
    #[serde(rename = "tagOwners")]
    pub tag_owners: HashMap<String, Vec<String>>,
    #[serde(rename = "autoApprovers")]
    pub auto_approvers: AutoApprovers,
    pub ssh: Vec<SshRule>,
    #[serde(rename = "derpMap")]
    pub derp_map: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AutoApprovers {
    pub routes: HashMap<String, Vec<String>>,
    pub exit_node: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AclRule {
    pub action: String,
    pub src: Vec<String>,
    pub dst: Vec<String>,
    #[serde(default)]
    pub proto: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshRule {
    pub action: String,
    pub src: Vec<String>,
    pub dst: Vec<String>,
    pub users: Vec<String>,
}

/// Strip HuJSON comments and trailing commas so `serde_json` can parse it.
pub fn strip_hujson(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    let mut in_str = false;
    let mut escaped = false;
    while let Some(c) = chars.next() {
        if in_str {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        match c {
            '"' => {
                in_str = true;
                out.push(c);
            }
            '/' => match chars.peek() {
                Some('/') => {
                    for c2 in chars.by_ref() {
                        if c2 == '\n' {
                            out.push('\n');
                            break;
                        }
                    }
                }
                Some('*') => {
                    chars.next();
                    let mut prev = ' ';
                    for c2 in chars.by_ref() {
                        if prev == '*' && c2 == '/' {
                            break;
                        }
                        prev = c2;
                    }
                }
                _ => out.push(c),
            },
            _ => out.push(c),
        }
    }
    // Remove trailing commas before } or ].
    let mut cleaned = String::with_capacity(out.len());
    let mut cs = out.chars().peekable();
    let mut in_s = false;
    let mut esc = false;
    while let Some(c) = cs.next() {
        if in_s {
            cleaned.push(c);
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                in_s = false;
            }
            continue;
        }
        if c == '"' {
            in_s = true;
            cleaned.push(c);
            continue;
        }
        if c == ',' {
            // Peek ahead past whitespace: if next non-ws is } or ], drop comma.
            let mut ahead = cs.clone();
            let mut drop = false;
            while let Some(&n) = ahead.peek() {
                if n.is_whitespace() {
                    ahead.next();
                } else {
                    drop = n == '}' || n == ']';
                    break;
                }
            }
            if !drop {
                cleaned.push(c);
            }
            continue;
        }
        cleaned.push(c);
    }
    cleaned
}

impl Policy {
    pub fn parse_hujson(input: &str) -> anyhow::Result<Self> {
        let cleaned = strip_hujson(input);
        let p: Policy = serde_json::from_str(&cleaned)?;
        Ok(p)
    }

    pub fn empty_allow_all() -> Self {
        Self {
            acls: vec![AclRule {
                action: "accept".to_string(),
                src: vec!["*".to_string()],
                dst: vec!["*:*".to_string()],
                proto: String::new(),
            }],
            ..Default::default()
        }
    }

    /// Expand a source/destination selector to the set of IPs it covers.
    /// `*` = everything, `group:x`, `tag:x`, `host:name`, `user@`, CIDR, single IP.
    /// `hosts` map values may be CIDR or IP. `ip_of` resolves a node IP to
    /// its user/tag membership via the supplied lookup closures.
    pub fn can_access(&self, src_ip: IpAddr, dst_ip: IpAddr, dst_port: u16) -> bool {
        self.can_access_with(src_ip, dst_ip, dst_port, &|_| None, &|_| Vec::new())
    }

    pub fn can_access_with(
        &self,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        dst_port: u16,
        user_of_ip: &dyn Fn(IpAddr) -> Option<String>,
        tags_of_ip: &dyn Fn(IpAddr) -> Vec<String>,
    ) -> bool {
        for rule in &self.acls {
            if rule.action != "accept" {
                continue;
            }
            if !self.src_matches(&rule.src, src_ip, user_of_ip, tags_of_ip) {
                continue;
            }
            if self.dst_matches(&rule.dst, dst_ip, dst_port, user_of_ip, tags_of_ip) {
                return true;
            }
        }
        false
    }

    fn src_matches(
        &self,
        srcs: &[String],
        ip: IpAddr,
        user_of_ip: &dyn Fn(IpAddr) -> Option<String>,
        tags_of_ip: &dyn Fn(IpAddr) -> Vec<String>,
    ) -> bool {
        for s in srcs {
            if self.selector_matches(s, ip, user_of_ip, tags_of_ip, None) {
                return true;
            }
        }
        false
    }

    fn dst_matches(
        &self,
        dsts: &[String],
        ip: IpAddr,
        port: u16,
        user_of_ip: &dyn Fn(IpAddr) -> Option<String>,
        tags_of_ip: &dyn Fn(IpAddr) -> Vec<String>,
    ) -> bool {
        for d in dsts {
            // Forms: "host:port", "host:*", "host:80,443", "host:80-90",
            // "[ipv6]:port", or a bare host/CIDR/IP with no port.
            // A bare IPv6 address contains colons, so `rsplit_once(':')`
            // must NOT be applied blindly: "fd7a::1" is a host, not a
            // host:port pair. Only split when the part before the last
            // colon is itself a plausible selector.
            let (host, ports) = self.split_host_port(d);
            if let Some(p) = ports {
                if !port_matches(p, port) {
                    continue;
                }
            }
            if self.selector_matches(host, ip, user_of_ip, tags_of_ip, None) {
                return true;
            }
        }
        false
    }

    /// Split a dst entry into (host, port-spec). Returns `None` for the
    /// port when the entry carries no port (bare host / CIDR / IPv6).
    fn split_host_port<'a>(&self, d: &'a str) -> (&'a str, Option<&'a str>) {
        // Bracketed IPv6: "[fd7a::1]:443" or "[fd7a::1]".
        if let Some(rest) = d.strip_prefix('[') {
            if let Some((host, after)) = rest.split_once(']') {
                if let Some(p) = after.strip_prefix(':') {
                    return (host, Some(p));
                }
                return (host, None);
            }
            return (d, None);
        }
        let colon_count = d.matches(':').count();
        if colon_count == 0 {
            return (d, None);
        }
        let (host, port) = match d.rsplit_once(':') {
            Some((h, p)) => (h, p),
            None => return (d, None),
        };
        if colon_count == 1 {
            return (host, Some(port));
        }
        // Multiple colons: only a port if the suffix looks like a port
        // spec and the prefix is a plausible selector (an IP/CIDR, `*`,
        // a group/tag/autogroup selector, or a known host alias).
        if port_spec_like(port) && self.selector_prefix_plausible(host) {
            (host, Some(port))
        } else {
            (d, None)
        }
    }

    fn selector_prefix_plausible(&self, host: &str) -> bool {
        if host == "*" {
            return true;
        }
        if host.starts_with("group:") || host.starts_with("tag:") || host.starts_with("autogroup:")
        {
            return true;
        }
        if self.hosts.contains_key(host) {
            return true;
        }
        host.parse::<IpAddr>().is_ok() || host.parse::<ipnet::IpNet>().is_ok()
    }

    /// Selector match. `host` may be `*`, `group:x`, `tag:x`, `autogroup:...`,
    /// a hostname from `hosts`, a CIDR, a bare IP, or a username.
    pub fn selector_matches(
        &self,
        sel: &str,
        ip: IpAddr,
        user_of_ip: &dyn Fn(IpAddr) -> Option<String>,
        tags_of_ip: &dyn Fn(IpAddr) -> Vec<String>,
        _port: Option<u16>,
    ) -> bool {
        if sel == "*" {
            return true;
        }
        if let Some(group) = sel.strip_prefix("group:") {
            if let Some(members) = self.groups.get(&format!("group:{group}")) {
                let user = user_of_ip(ip);
                return members.iter().any(|m| Some(m) == user.as_ref());
            }
            return false;
        }
        if let Some(tag) = sel.strip_prefix("tag:") {
            return tags_of_ip(ip).iter().any(|t| t == tag);
        }
        if let Some(auto) = sel.strip_prefix("autogroup:") {
            match auto {
                "member" => return user_of_ip(ip).is_some(),
                "tagged" => return !tags_of_ip(ip).is_empty(),
                "shared" => return false, // shared nodes handled by caller
                _ => return false,
            }
        }
        if let Some(host_ip) = self.hosts.get(sel) {
            return ip_matches_value(host_ip, ip);
        }
        // Username (bare, without @) matches the node's owner.
        if !sel.contains('/') && !sel.contains(':') && !sel.contains('.') {
            if let Some(user) = user_of_ip(ip) {
                if user == sel {
                    return true;
                }
            }
        }
        ip_matches_value(sel, ip)
    }

    /// Is `ip` allowed to use this tag (tagOwners)?
    pub fn can_use_tag(&self, user: &str, tag: &str) -> bool {
        let owners = match self.tag_owners.get(&format!("tag:{tag}")) {
            Some(o) => o,
            None => return false,
        };
        owners.iter().any(|o| {
            if o == user {
                return true;
            }
            if let Some(g) = o.strip_prefix("group:") {
                if let Some(members) = self.groups.get(&format!("group:{g}")) {
                    return members.iter().any(|m| m == user);
                }
            }
            false
        })
    }

    /// Can `user` auto-approve `route` (CIDR string)?
    pub fn can_auto_approve_route(&self, user: &str, route: &str) -> bool {
        self.auto_approvers
            .routes
            .get(route)
            .map(|users| users.iter().any(|u| u == user))
            .unwrap_or(false)
    }
}

/// True when `spec` looks like a port spec: `*`, a number, a `lo-hi`
/// range, or a comma list of those.
fn port_spec_like(spec: &str) -> bool {
    if spec.is_empty() {
        return false;
    }
    spec.split(',').all(|part| {
        let part = part.trim();
        if part == "*" {
            return true;
        }
        if let Some((lo, hi)) = part.split_once('-') {
            lo.parse::<u16>().is_ok() && hi.parse::<u16>().is_ok()
        } else {
            part.parse::<u16>().is_ok()
        }
    })
}

pub fn port_matches(spec: &str, port: u16) -> bool {
    if spec == "*" {
        return true;
    }
    for part in spec.split(',') {
        let part = part.trim();
        if let Some((lo, hi)) = part.split_once('-') {
            if let (Ok(lo), Ok(hi)) = (lo.parse::<u16>(), hi.parse::<u16>()) {
                if port >= lo && port <= hi {
                    return true;
                }
            }
        } else if let Ok(p) = part.parse::<u16>() {
            if p == port {
                return true;
            }
        }
    }
    false
}

pub fn ip_matches_value(value: &str, ip: IpAddr) -> bool {
    if let Ok(net) = value.parse::<ipnet::IpNet>() {
        return net.contains(&ip);
    }
    if let Ok(addr) = value.parse::<IpAddr>() {
        return addr == ip;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::net::IpAddr;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn user_map<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(IpAddr) -> Option<String> + 'a {
        let m: HashMap<IpAddr, String> =
            pairs.iter().map(|(k, v)| (ip(k), v.to_string())).collect();
        move |a| m.get(&a).cloned()
    }

    fn tag_map<'a>(pairs: &'a [(&'a str, &'a [&'a str])]) -> impl Fn(IpAddr) -> Vec<String> + 'a {
        let m: HashMap<IpAddr, Vec<String>> = pairs
            .iter()
            .map(|(k, v)| (ip(k), v.iter().map(|t| t.to_string()).collect()))
            .collect();
        move |a| m.get(&a).cloned().unwrap_or_default()
    }

    fn policy_with_acls(acls: Vec<AclRule>) -> Policy {
        Policy {
            acls,
            ..Default::default()
        }
    }

    fn accept(src: &[&str], dst: &[&str]) -> AclRule {
        AclRule {
            action: "accept".to_string(),
            src: src.iter().map(|s| s.to_string()).collect(),
            dst: dst.iter().map(|s| s.to_string()).collect(),
            proto: String::new(),
        }
    }

    #[test]
    fn strip_line_comments() {
        let out = strip_hujson("{ // hello\n\"a\": 1 // trailing\n}");
        assert!(!out.contains("hello"));
        assert!(!out.contains("trailing"));
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["a"], 1);
    }

    #[test]
    fn strip_block_comments() {
        let out = strip_hujson("/* multi\nline */ {\"a\": 1 /* inline */}");
        assert!(!out.contains("multi"));
        assert!(!out.contains("inline"));
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["a"], 1);
    }

    #[test]
    fn strip_trailing_commas() {
        let out = strip_hujson("{\"a\": [1, 2,], \"b\": {\"c\": 3,},}");
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["a"], serde_json::json!([1, 2]));
        assert_eq!(v["b"]["c"], 3);
    }

    #[test]
    fn strip_preserves_strings_containing_comment_markers() {
        let input = r#"{"url": "http://example.com//x", "note": "a /* b */ c", "list": ["x,",]}"#;
        let out = strip_hujson(input);
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["url"], "http://example.com//x");
        assert_eq!(v["note"], "a /* b */ c");
        assert_eq!(v["list"], serde_json::json!(["x,"]));
    }

    #[test]
    fn strip_preserves_escaped_quotes_in_strings() {
        let input = r#"{"s": "say \"hi\" // not a comment"}"#;
        let out = strip_hujson(input);
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["s"], "say \"hi\" // not a comment");
    }

    #[test]
    fn parse_hujson_full_policy() {
        let input = r#"{
            // groups
            "groups": {"group:eng": ["alice", "bob"]},
            "hosts": {"web": "100.64.0.10"},
            "tagOwners": {"tag:web": ["group:eng"]},
            "autoApprovers": {"routes": {"10.0.0.0/8": ["alice"]}, "exitNode": ["alice"]},
            "acls": [
                {"action": "accept", "src": ["group:eng"], "dst": ["web:443", "100.64.0.0/10:*"]},
            ],
            "ssh": [
                {"action": "accept", "src": ["group:eng"], "dst": ["web"], "users": ["root"]},
            ],
        }"#;
        let p = Policy::parse_hujson(input).unwrap();
        assert_eq!(p.groups["group:eng"], vec!["alice", "bob"]);
        assert_eq!(p.hosts["web"], "100.64.0.10");
        assert_eq!(p.tag_owners["tag:web"], vec!["group:eng"]);
        assert_eq!(p.auto_approvers.routes["10.0.0.0/8"], vec!["alice"]);
        assert_eq!(p.acls.len(), 1);
        assert_eq!(p.ssh.len(), 1);
        assert_eq!(p.ssh[0].users, vec!["root"]);
    }

    #[test]
    fn parse_hujson_empty_and_invalid() {
        let p = Policy::parse_hujson("{}").unwrap();
        assert!(p.acls.is_empty());
        assert!(Policy::parse_hujson("{not json").is_err());
        assert!(Policy::parse_hujson("").is_err());
    }

    #[test]
    fn empty_allow_all_permits_anything() {
        let p = Policy::empty_allow_all();
        assert!(p.can_access(ip("100.64.0.1"), ip("100.64.0.2"), 9999));
        assert!(p.can_access(ip("10.0.0.1"), ip("192.168.1.1"), 22));
    }

    #[test]
    fn can_access_wildcard_src_and_dst() {
        let p = policy_with_acls(vec![accept(&["*"], &["*:*"])]);
        assert!(p.can_access(ip("100.64.0.1"), ip("100.64.0.2"), 443));
    }

    #[test]
    fn can_access_denied_by_default() {
        let p = Policy::default();
        assert!(!p.can_access(ip("100.64.0.1"), ip("100.64.0.2"), 443));
    }

    #[test]
    fn can_access_non_accept_action_ignored() {
        let p = policy_with_acls(vec![AclRule {
            action: "deny".to_string(),
            src: vec!["*".to_string()],
            dst: vec!["*:*".to_string()],
            proto: String::new(),
        }]);
        assert!(!p.can_access(ip("100.64.0.1"), ip("100.64.0.2"), 443));
    }

    #[test]
    fn can_access_group_member_only() {
        let mut p = policy_with_acls(vec![accept(&["group:eng"], &["100.64.0.0/10:*"])]);
        p.groups
            .insert("group:eng".to_string(), vec!["alice".to_string()]);
        let users = user_map(&[("100.64.0.1", "alice"), ("100.64.0.2", "mallory")]);
        let no_tags = tag_map(&[]);
        assert!(p.can_access_with(ip("100.64.0.1"), ip("100.64.0.9"), 80, &users, &no_tags));
        assert!(!p.can_access_with(ip("100.64.0.2"), ip("100.64.0.9"), 80, &users, &no_tags));
    }

    #[test]
    fn can_access_tag_selector() {
        let p = policy_with_acls(vec![accept(&["tag:web"], &["*:*"])]);
        let users = user_map(&[]);
        let tags = tag_map(&[("100.64.0.1", &["web"]), ("100.64.0.2", &["db"])]);
        assert!(p.can_access_with(ip("100.64.0.1"), ip("100.64.0.9"), 80, &users, &tags));
        assert!(!p.can_access_with(ip("100.64.0.2"), ip("100.64.0.9"), 80, &users, &tags));
    }

    #[test]
    fn can_access_autogroup_member_and_tagged() {
        let member = policy_with_acls(vec![accept(&["autogroup:member"], &["*:*"])]);
        let tagged = policy_with_acls(vec![accept(&["autogroup:tagged"], &["*:*"])]);
        let users = user_map(&[("100.64.0.1", "alice")]);
        let tags = tag_map(&[("100.64.0.2", &["web"])]);
        assert!(member.can_access_with(ip("100.64.0.1"), ip("100.64.0.9"), 80, &users, &tags));
        assert!(!member.can_access_with(ip("100.64.0.2"), ip("100.64.0.9"), 80, &users, &tags));
        assert!(tagged.can_access_with(ip("100.64.0.2"), ip("100.64.0.9"), 80, &users, &tags));
        assert!(!tagged.can_access_with(ip("100.64.0.1"), ip("100.64.0.9"), 80, &users, &tags));
    }

    #[test]
    fn can_access_cidr_and_single_ip_dst() {
        let p = policy_with_acls(vec![accept(&["*"], &["10.0.0.0/8:80", "192.168.1.5:22"])]);
        assert!(p.can_access(ip("100.64.0.1"), ip("10.5.5.5"), 80));
        assert!(!p.can_access(ip("100.64.0.1"), ip("10.5.5.5"), 81));
        assert!(p.can_access(ip("100.64.0.1"), ip("192.168.1.5"), 22));
        assert!(!p.can_access(ip("100.64.0.1"), ip("192.168.1.6"), 22));
    }

    #[test]
    fn can_access_host_alias() {
        let mut p = policy_with_acls(vec![accept(&["*"], &["web:443"])]);
        p.hosts.insert("web".to_string(), "100.64.0.10".to_string());
        assert!(p.can_access(ip("100.64.0.1"), ip("100.64.0.10"), 443));
        assert!(!p.can_access(ip("100.64.0.1"), ip("100.64.0.10"), 80));
        assert!(!p.can_access(ip("100.64.0.1"), ip("100.64.0.11"), 443));
    }

    #[test]
    fn can_access_username_src() {
        let p = policy_with_acls(vec![accept(&["alice"], &["*:*"])]);
        let users = user_map(&[("100.64.0.1", "alice"), ("100.64.0.2", "bob")]);
        let tags = tag_map(&[]);
        assert!(p.can_access_with(ip("100.64.0.1"), ip("100.64.0.9"), 80, &users, &tags));
        assert!(!p.can_access_with(ip("100.64.0.2"), ip("100.64.0.9"), 80, &users, &tags));
    }

    #[test]
    fn can_access_port_ranges_and_lists() {
        let p = policy_with_acls(vec![accept(&["*"], &["*:80,443", "*:8000-8010"])]);
        for port in [80, 443, 8000, 8005, 8010] {
            assert!(
                p.can_access(ip("100.64.0.1"), ip("100.64.0.2"), port),
                "port {port}"
            );
        }
        for port in [81, 7999, 8011, 22] {
            assert!(
                !p.can_access(ip("100.64.0.1"), ip("100.64.0.2"), port),
                "port {port}"
            );
        }
    }

    #[test]
    fn can_access_bare_ipv6_dst_without_port() {
        let p = policy_with_acls(vec![accept(&["*"], &["fd7a:115c:a1e0::5"])]);
        assert!(p.can_access(ip("100.64.0.1"), ip("fd7a:115c:a1e0::5"), 443));
        assert!(p.can_access(ip("100.64.0.1"), ip("fd7a:115c:a1e0::5"), 22));
        assert!(!p.can_access(ip("100.64.0.1"), ip("fd7a:115c:a1e0::6"), 443));
    }

    #[test]
    fn can_access_ipv6_dst_with_port() {
        let p = policy_with_acls(vec![accept(&["*"], &["fd7a:115c:a1e0::5:443"])]);
        assert!(p.can_access(ip("100.64.0.1"), ip("fd7a:115c:a1e0::5"), 443));
        assert!(!p.can_access(ip("100.64.0.1"), ip("fd7a:115c:a1e0::5"), 80));
    }

    #[test]
    fn can_access_bracketed_ipv6_dst_with_port() {
        let p = policy_with_acls(vec![accept(&["*"], &["[fd7a:115c:a1e0::5]:443"])]);
        assert!(p.can_access(ip("100.64.0.1"), ip("fd7a:115c:a1e0::5"), 443));
        assert!(!p.can_access(ip("100.64.0.1"), ip("fd7a:115c:a1e0::5"), 80));
    }

    #[test]
    fn can_use_tag_direct_group_and_unknown() {
        let mut p = Policy::default();
        p.groups.insert(
            "group:eng".to_string(),
            vec!["alice".to_string(), "bob".to_string()],
        );
        p.tag_owners
            .insert("tag:web".to_string(), vec!["alice".to_string()]);
        p.tag_owners
            .insert("tag:db".to_string(), vec!["group:eng".to_string()]);
        assert!(p.can_use_tag("alice", "web"));
        assert!(!p.can_use_tag("bob", "web"));
        assert!(p.can_use_tag("alice", "db"));
        assert!(p.can_use_tag("bob", "db"));
        assert!(!p.can_use_tag("mallory", "db"));
        assert!(!p.can_use_tag("alice", "nope"));
    }

    #[test]
    fn can_auto_approve_route_exact_match() {
        let mut p = Policy::default();
        p.auto_approvers
            .routes
            .insert("10.0.0.0/8".to_string(), vec!["alice".to_string()]);
        assert!(p.can_auto_approve_route("alice", "10.0.0.0/8"));
        assert!(!p.can_auto_approve_route("bob", "10.0.0.0/8"));
        assert!(!p.can_auto_approve_route("alice", "192.168.0.0/16"));
    }

    #[test]
    fn port_matches_unit() {
        assert!(port_matches("*", 1));
        assert!(port_matches("*", 65535));
        assert!(port_matches("80", 80));
        assert!(!port_matches("80", 81));
        assert!(port_matches("80,443", 443));
        assert!(!port_matches("80,443", 8443));
        assert!(port_matches("8000-8010", 8005));
        assert!(!port_matches("8000-8010", 8011));
        assert!(!port_matches("", 80));
        assert!(!port_matches("abc", 80));
    }

    #[test]
    fn ip_matches_value_unit() {
        assert!(ip_matches_value("100.64.0.0/10", ip("100.64.0.1")));
        assert!(!ip_matches_value("100.64.0.0/10", ip("10.0.0.1")));
        assert!(ip_matches_value("100.64.0.1", ip("100.64.0.1")));
        assert!(!ip_matches_value("100.64.0.1", ip("100.64.0.2")));
        assert!(!ip_matches_value("not-an-ip", ip("100.64.0.1")));
    }
}
