//! Integration tests for headscale-db (tempfile DBs + in-memory DBs).
use headscale_core::ip::IpAllocator;
use headscale_core::keys::{DiscoKey, MachineKey, NodeKey};
use headscale_db::store::hash_api_key;
use headscale_db::{Db, NodeRecord};
use std::net::IpAddr;

fn mem_db() -> Db {
    Db::open_in_memory().expect("open in-memory db")
}

fn make_user(db: &Db, name: &str) -> headscale_db::User {
    db.create_user(name).expect("create user")
}

fn make_node(db: &Db, user_id: i64, hostname: &str) -> NodeRecord {
    let node = NodeRecord::new(
        user_id,
        hostname,
        NodeKey::generate().to_string(),
        MachineKey::generate().to_string(),
        DiscoKey::generate().to_string(),
        "100.64.0.1",
        "fd7a:115c:a1e0::1",
    );
    db.create_node(node).expect("create node")
}

fn past() -> String {
    "2000-01-01T00:00:00Z".to_string()
}

fn future() -> String {
    "2999-01-01T00:00:00Z".to_string()
}

#[test]
fn user_create_get_list() {
    let db = mem_db();
    let u = make_user(&db, "alice");
    assert!(u.id > 0);
    assert!(!u.created_at.is_empty());
    assert_eq!(db.get_user_by_name("alice").unwrap().unwrap().id, u.id);
    assert_eq!(db.get_user(u.id).unwrap().unwrap().name, "alice");
    assert!(db.get_user_by_name("nobody").unwrap().is_none());
    assert!(db.get_user(9999).unwrap().is_none());
    assert_eq!(db.list_users().unwrap().len(), 1);
}

#[test]
fn user_duplicate_name_errors() {
    let db = mem_db();
    make_user(&db, "alice");
    assert!(db.create_user("alice").is_err());
}

#[test]
fn user_rename() {
    let db = mem_db();
    let u = make_user(&db, "alice");
    db.rename_user(u.id, "alice2").unwrap();
    assert_eq!(db.get_user(u.id).unwrap().unwrap().name, "alice2");
    assert!(db.get_user_by_name("alice").unwrap().is_none());
    assert!(db.rename_user(9999, "x").is_err());
}

#[test]
fn user_delete_cascades_nodes_and_keys() {
    let db = mem_db();
    let u = make_user(&db, "alice");
    let other = make_user(&db, "bob");
    let n = make_node(&db, u.id, "node1");
    db.add_route(n.id, "10.0.0.0/8").unwrap();
    let pak = db
        .create_pre_auth_key(u.id, false, false, None, &[])
        .unwrap();
    let _other_node = make_node(&db, other.id, "node2");
    db.delete_user(u.id).unwrap();
    assert!(db.get_user(u.id).unwrap().is_none());
    assert!(db.get_node(n.id).unwrap().is_none());
    assert!(db.list_routes().unwrap().is_empty());
    assert!(db.list_pre_auth_keys(Some(u.id)).unwrap().is_empty());
    assert_eq!(db.list_nodes_by_user(other.id).unwrap().len(), 1);
    assert_eq!(db.list_users().unwrap().len(), 1);
    let _ = pak;
}

#[test]
fn node_create_get_by_key_and_id() {
    let db = mem_db();
    let u = make_user(&db, "alice");
    let n = make_node(&db, u.id, "laptop");
    assert!(n.id > 0);
    assert_eq!(n.hostname, "laptop");
    assert!(!n.ephemeral);
    assert!(!n.online);
    let by_key = db.get_node_by_key(&n.node_key).unwrap().unwrap();
    assert_eq!(by_key.id, n.id);
    assert_eq!(by_key.ipv4, "100.64.0.1");
    assert_eq!(db.get_node(n.id).unwrap().unwrap().hostname, "laptop");
    assert!(db
        .get_node_by_key("nodekey:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        .unwrap()
        .is_none());
    // Stored key strings parse back to the typed core keys.
    assert!(by_key.node_key_parsed().is_ok());
    assert!(by_key.machine_key_parsed().is_ok());
    assert!(by_key.disco_key_parsed().is_ok());
}

#[test]
fn node_duplicate_key_errors() {
    let db = mem_db();
    let u = make_user(&db, "alice");
    let n = make_node(&db, u.id, "laptop");
    let dup = NodeRecord::new(
        u.id,
        "other",
        n.node_key.clone(),
        MachineKey::generate().to_string(),
        DiscoKey::generate().to_string(),
        "100.64.0.2",
        "fd7a:115c:a1e0::2",
    );
    assert!(db.create_node(dup).is_err());
}

#[test]
fn node_list_by_user() {
    let db = mem_db();
    let a = make_user(&db, "alice");
    let b = make_user(&db, "bob");
    make_node(&db, a.id, "a1");
    make_node(&db, a.id, "a2");
    make_node(&db, b.id, "b1");
    assert_eq!(db.list_nodes().unwrap().len(), 3);
    assert_eq!(db.list_nodes_by_user(a.id).unwrap().len(), 2);
    assert_eq!(db.list_nodes_by_user(b.id).unwrap().len(), 1);
}

#[test]
fn node_rename() {
    let db = mem_db();
    let u = make_user(&db, "alice");
    let n = make_node(&db, u.id, "old");
    db.rename_node(n.id, "new").unwrap();
    assert_eq!(db.get_node(n.id).unwrap().unwrap().hostname, "new");
    assert!(db.rename_node(9999, "x").is_err());
}

#[test]
fn node_tags_round_trip() {
    let db = mem_db();
    let u = make_user(&db, "alice");
    let n = make_node(&db, u.id, "laptop");
    let tags = vec!["tag:server".to_string(), "tag:eu".to_string()];
    db.set_node_tags(n.id, &tags).unwrap();
    assert_eq!(db.get_node(n.id).unwrap().unwrap().tags, tags);
    db.set_node_tags(n.id, &[]).unwrap();
    assert!(db.get_node(n.id).unwrap().unwrap().tags.is_empty());
}

#[test]
fn node_expire() {
    let db = mem_db();
    let u = make_user(&db, "alice");
    let n = make_node(&db, u.id, "laptop");
    assert!(db.get_node(n.id).unwrap().unwrap().expiry.is_none());
    db.expire_node(n.id, Some(future())).unwrap();
    assert_eq!(db.get_node(n.id).unwrap().unwrap().expiry, Some(future()));
    // None expires it right now.
    db.expire_node(n.id, None).unwrap();
    let expiry = db.get_node(n.id).unwrap().unwrap().expiry.unwrap();
    let parsed = chrono::DateTime::parse_from_rfc3339(&expiry).unwrap();
    assert!(parsed <= chrono::Utc::now() + chrono::Duration::seconds(5));
}

#[test]
fn node_online_and_last_seen() {
    let db = mem_db();
    let u = make_user(&db, "alice");
    let n = make_node(&db, u.id, "laptop");
    db.set_node_online(n.id, true, Some("2026-11-27T15:00:00Z".to_string()))
        .unwrap();
    let got = db.get_node(n.id).unwrap().unwrap();
    assert!(got.online);
    assert_eq!(got.last_seen.as_deref(), Some("2026-11-27T15:00:00Z"));
    db.set_node_online(n.id, false, None).unwrap();
    let got = db.get_node(n.id).unwrap().unwrap();
    assert!(!got.online);
    assert!(got.last_seen.is_none());
}

#[test]
fn node_delete_removes_routes() {
    let db = mem_db();
    let u = make_user(&db, "alice");
    let n = make_node(&db, u.id, "laptop");
    db.add_route(n.id, "10.0.0.0/8").unwrap();
    db.delete_node(n.id).unwrap();
    assert!(db.get_node(n.id).unwrap().is_none());
    assert!(db.list_routes().unwrap().is_empty());
    assert!(db.delete_node(n.id).is_err());
}

#[test]
fn pre_auth_key_create_validate_format() {
    let db = mem_db();
    let u = make_user(&db, "alice");
    let pak = db
        .create_pre_auth_key(u.id, false, true, Some(future()), &["tag:x".to_string()])
        .unwrap();
    assert!(pak.key.starts_with("hskey-"));
    assert_eq!(pak.key.len(), "hskey-".len() + 32);
    assert!(pak.key["hskey-".len()..]
        .chars()
        .all(|c| c.is_ascii_hexdigit()));
    assert!(pak.ephemeral);
    assert!(!pak.reusable);
    assert_eq!(pak.tags, vec!["tag:x".to_string()]);
    let found = db.validate_pre_auth_key(&pak.key).unwrap().unwrap();
    assert_eq!(found.id, pak.id);
}

#[test]
fn pre_auth_key_single_use_consumed() {
    let db = mem_db();
    let u = make_user(&db, "alice");
    let pak = db
        .create_pre_auth_key(u.id, false, false, None, &[])
        .unwrap();
    db.use_pre_auth_key(&pak.key).unwrap();
    assert!(db.validate_pre_auth_key(&pak.key).unwrap().is_none());
    let stored = db.list_pre_auth_keys(Some(u.id)).unwrap();
    assert!(stored[0].used);
}

#[test]
fn pre_auth_key_reusable_not_consumed() {
    let db = mem_db();
    let u = make_user(&db, "alice");
    let pak = db
        .create_pre_auth_key(u.id, true, false, None, &[])
        .unwrap();
    db.use_pre_auth_key(&pak.key).unwrap();
    db.use_pre_auth_key(&pak.key).unwrap();
    assert!(db.validate_pre_auth_key(&pak.key).unwrap().is_some());
    assert!(!db.list_pre_auth_keys(Some(u.id)).unwrap()[0].used);
}

#[test]
fn pre_auth_key_expired_and_unknown_rejected() {
    let db = mem_db();
    let u = make_user(&db, "alice");
    let expired = db
        .create_pre_auth_key(u.id, true, false, Some(past()), &[])
        .unwrap();
    assert!(db.validate_pre_auth_key(&expired.key).unwrap().is_none());
    assert!(db
        .validate_pre_auth_key("hskey-00000000000000000000000000000000")
        .unwrap()
        .is_none());
    assert!(db
        .use_pre_auth_key("hskey-00000000000000000000000000000000")
        .is_err());
}

#[test]
fn pre_auth_key_expire_delete_and_list_filter() {
    let db = mem_db();
    let a = make_user(&db, "alice");
    let b = make_user(&db, "bob");
    let ka = db
        .create_pre_auth_key(a.id, false, false, None, &[])
        .unwrap();
    let kb = db
        .create_pre_auth_key(b.id, false, false, None, &[])
        .unwrap();
    assert_eq!(db.list_pre_auth_keys(None).unwrap().len(), 2);
    assert_eq!(db.list_pre_auth_keys(Some(a.id)).unwrap().len(), 1);
    db.expire_pre_auth_key(ka.id).unwrap();
    assert!(db.validate_pre_auth_key(&ka.key).unwrap().is_none());
    db.delete_pre_auth_key(kb.id).unwrap();
    assert_eq!(db.list_pre_auth_keys(None).unwrap().len(), 1);
    assert!(db.delete_pre_auth_key(kb.id).is_err());
}

#[test]
fn api_key_create_validate_format() {
    let db = mem_db();
    let (rec, plaintext) = db.create_api_key(None).unwrap();
    assert!(plaintext.starts_with("hskey-"));
    assert_eq!(plaintext.len(), "hskey-".len() + 48);
    assert_eq!(rec.prefix, &plaintext[..12]);
    assert_eq!(rec.hash, hash_api_key(&plaintext));
    let found = db.validate_api_key(&plaintext).unwrap().unwrap();
    assert_eq!(found.id, rec.id);
}

#[test]
fn api_key_wrong_key_fails() {
    let db = mem_db();
    let (_rec, plaintext) = db.create_api_key(None).unwrap();
    assert!(db
        .validate_api_key("hskey-000000000000000000000000000000000000000000000000")
        .unwrap()
        .is_none());
    // One hex digit flipped must not validate.
    let mut tampered = plaintext.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == '0' { '1' } else { '0' });
    assert!(db.validate_api_key(&tampered).unwrap().is_none());
}

#[test]
fn api_key_expired_fails() {
    let db = mem_db();
    let (_rec, plaintext) = db.create_api_key(Some(past())).unwrap();
    assert!(db.validate_api_key(&plaintext).unwrap().is_none());
    let (_rec2, plaintext2) = db.create_api_key(Some(future())).unwrap();
    assert!(db.validate_api_key(&plaintext2).unwrap().is_some());
}

#[test]
fn api_key_plaintext_never_stored() {
    let db = mem_db();
    let (_rec, plaintext) = db.create_api_key(None).unwrap();
    let stored = db.list_api_keys().unwrap();
    assert_eq!(stored.len(), 1);
    assert_ne!(stored[0].hash, plaintext);
    assert!(!stored[0].hash.contains(&plaintext[6..18]));
    assert_eq!(stored[0].hash.len(), 64); // sha256 hex
}

#[test]
fn api_key_expire_delete_list() {
    let db = mem_db();
    let (r1, p1) = db.create_api_key(None).unwrap();
    let (r2, _p2) = db.create_api_key(None).unwrap();
    assert_eq!(db.list_api_keys().unwrap().len(), 2);
    db.expire_api_key(r1.id).unwrap();
    assert!(db.validate_api_key(&p1).unwrap().is_none());
    db.delete_api_key(r2.id).unwrap();
    assert_eq!(db.list_api_keys().unwrap().len(), 1);
    assert!(db.delete_api_key(r2.id).is_err());
}

#[test]
fn routes_crud_enable_primary() {
    let db = mem_db();
    let u = make_user(&db, "alice");
    let n = make_node(&db, u.id, "exit");
    let r1 = db.add_route(n.id, "0.0.0.0/0").unwrap();
    let r2 = db.add_route(n.id, "10.0.0.0/8").unwrap();
    assert!(!r1.enabled && !r1.is_primary);
    assert_eq!(db.list_routes().unwrap().len(), 2);
    assert_eq!(db.list_routes_by_node(n.id).unwrap().len(), 2);
    db.set_route_enabled(r1.id, true).unwrap();
    db.set_route_primary(r1.id, true).unwrap();
    let got = db.list_routes_by_node(n.id).unwrap();
    assert!(got[0].enabled && got[0].is_primary);
    assert!(!got[1].enabled);
    db.set_route_enabled(r1.id, false).unwrap();
    assert!(!db.list_routes_by_node(n.id).unwrap()[0].enabled);
    db.delete_route(r2.id).unwrap();
    assert_eq!(db.list_routes().unwrap().len(), 1);
    assert!(db.set_route_enabled(9999, true).is_err());
}

#[test]
fn allocated_ips_and_allocator_integration() {
    let db = mem_db();
    assert!(db.allocated_ips().unwrap().is_empty());
    let u = make_user(&db, "alice");
    make_node(&db, u.id, "n1");
    let ips = db.allocated_ips().unwrap();
    assert_eq!(ips.len(), 2);
    assert!(ips.contains(&"100.64.0.1".parse::<IpAddr>().unwrap()));
    assert!(ips.contains(&"fd7a:115c:a1e0::1".parse::<IpAddr>().unwrap()));
    // Feeding the DB's IPs into the core allocator prevents re-allocation.
    let mut alloc = IpAllocator::new(&[]).unwrap();
    db.mark_allocated_in(&mut alloc).unwrap();
    assert!(alloc.is_allocated("100.64.0.1".parse().unwrap()));
    assert!(alloc.is_allocated("fd7a:115c:a1e0::1".parse().unwrap()));
    let (v4, _v6) = alloc.allocate().unwrap();
    assert_ne!(v4.to_string(), "100.64.0.1");
}

#[test]
fn migrate_idempotent_on_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db.sqlite");
    {
        let db = Db::open(&path).unwrap();
        make_user(&db, "alice");
        assert_eq!(db.user_version().unwrap(), 1);
        db.migrate().unwrap();
        db.migrate().unwrap();
    }
    {
        let db = Db::open(&path).unwrap();
        assert_eq!(db.user_version().unwrap(), 1);
        assert_eq!(db.list_users().unwrap().len(), 1);
        db.migrate().unwrap();
        assert_eq!(db.list_users().unwrap().len(), 1);
    }
}

#[test]
fn open_file_persists_nodes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db.sqlite");
    let node_key;
    {
        let db = Db::open(&path).unwrap();
        let u = make_user(&db, "alice");
        let n = make_node(&db, u.id, "laptop");
        node_key = n.node_key.clone();
    }
    let db = Db::open(&path).unwrap();
    assert_eq!(
        db.get_node_by_key(&node_key).unwrap().unwrap().hostname,
        "laptop"
    );
}
