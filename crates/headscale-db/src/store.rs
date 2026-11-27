//! SQLite-backed store for users, nodes, pre-auth keys, API keys and routes.

use crate::models::{ApiKey, NodeRecord, PreAuthKey, Route, User};
use crate::schema;
use anyhow::Context;
use chrono::{DateTime, SecondsFormat, Utc};
use rand::RngCore;
use rusqlite::{params, OptionalExtension};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::path::Path;

/// RFC3339 UTC timestamp for "now", second precision.
pub fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// True when `expiry` is set and is in the past (or unparseable, which is
/// treated as expired rather than trusted).
pub fn is_expired(expiry: &Option<String>) -> bool {
    match expiry {
        None => false,
        Some(s) => match DateTime::parse_from_rfc3339(s) {
            Ok(dt) => dt.with_timezone(&Utc) <= Utc::now(),
            Err(_) => true,
        },
    }
}

/// SHA-256 hex digest of an API-key plaintext (what is stored, never the key).
pub fn hash_api_key(plaintext: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(plaintext.as_bytes());
    hex::encode(hasher.finalize())
}

fn tags_to_json(tags: &[String]) -> anyhow::Result<String> {
    serde_json::to_string(tags).context("serializing tags to JSON")
}

fn tags_from_json(s: &str) -> Vec<String> {
    serde_json::from_str(s).unwrap_or_default()
}

fn bool_from_int(v: i64) -> bool {
    v != 0
}

fn row_to_user(row: &rusqlite::Row<'_>) -> rusqlite::Result<User> {
    Ok(User {
        id: row.get(0)?,
        name: row.get(1)?,
        created_at: row.get(2)?,
    })
}

fn row_to_node(row: &rusqlite::Row<'_>) -> rusqlite::Result<NodeRecord> {
    let tags_json: String = row.get(9)?;
    Ok(NodeRecord {
        id: row.get(0)?,
        user_id: row.get(1)?,
        hostname: row.get(2)?,
        node_key: row.get(3)?,
        machine_key: row.get(4)?,
        disco_key: row.get(5)?,
        ipv4: row.get(6)?,
        ipv6: row.get(7)?,
        expiry: row.get(8)?,
        tags: tags_from_json(&tags_json),
        ephemeral: bool_from_int(row.get(10)?),
        online: bool_from_int(row.get(11)?),
        last_seen: row.get(12)?,
        created_at: row.get(13)?,
    })
}

fn row_to_pre_auth_key(row: &rusqlite::Row<'_>) -> rusqlite::Result<PreAuthKey> {
    let tags_json: String = row.get(7)?;
    Ok(PreAuthKey {
        id: row.get(0)?,
        user_id: row.get(1)?,
        key: row.get(2)?,
        reusable: bool_from_int(row.get(3)?),
        ephemeral: bool_from_int(row.get(4)?),
        used: bool_from_int(row.get(5)?),
        expiry: row.get(6)?,
        tags: tags_from_json(&tags_json),
        created_at: row.get(8)?,
    })
}

fn row_to_api_key(row: &rusqlite::Row<'_>) -> rusqlite::Result<ApiKey> {
    Ok(ApiKey {
        id: row.get(0)?,
        prefix: row.get(1)?,
        hash: row.get(2)?,
        expiry: row.get(3)?,
        created_at: row.get(4)?,
    })
}

fn row_to_route(row: &rusqlite::Row<'_>) -> rusqlite::Result<Route> {
    Ok(Route {
        id: row.get(0)?,
        node_id: row.get(1)?,
        prefix: row.get(2)?,
        enabled: bool_from_int(row.get(3)?),
        is_primary: bool_from_int(row.get(4)?),
    })
}

const USER_COLS: &str = "id, name, created_at";
const NODE_COLS: &str = "id, user_id, hostname, node_key, machine_key, disco_key, ipv4, \
                         ipv6, expiry, tags, ephemeral, online, last_seen, created_at";
const PRE_AUTH_KEY_COLS: &str =
    "id, user_id, key, reusable, ephemeral, used, expiry, tags, created_at";
const API_KEY_COLS: &str = "id, prefix, hash, expiry, created_at";
const ROUTE_COLS: &str = "id, node_id, prefix, enabled, is_primary";

/// SQLite store. `Connection` is `Send` but not `Sync`; share a `Db` across
/// threads behind a `Mutex` if needed.
pub struct Db {
    conn: rusqlite::Connection,
}

impl Db {
    /// Open (creating if needed) the SQLite file at `path` and migrate it.
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let conn = rusqlite::Connection::open(path)
            .with_context(|| format!("opening SQLite database at {}", path.display()))?;
        let db = Self { conn };
        db.pragmas()?;
        db.migrate()?;
        Ok(db)
    }

    /// Open an in-memory database and migrate it.
    pub fn open_in_memory() -> anyhow::Result<Self> {
        let conn =
            rusqlite::Connection::open_in_memory().context("opening in-memory SQLite database")?;
        let db = Self { conn };
        db.pragmas()?;
        db.migrate()?;
        Ok(db)
    }

    fn pragmas(&self) -> anyhow::Result<()> {
        self.conn
            .execute_batch("PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;")
            .context("setting SQLite pragmas")
    }

    /// Apply pending schema migrations. Idempotent: safe to call repeatedly
    /// and safe on a database that is already at the current version.
    pub fn migrate(&self) -> anyhow::Result<()> {
        self.conn
            .execute_batch(schema::MIGRATION_SQL)
            .context("applying schema migrations")?;
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM schema_migrations WHERE version = ?1",
                params![schema::CURRENT_VERSION],
                |row| row.get(0),
            )
            .context("checking applied schema migrations")?;
        if count == 0 {
            self.conn
                .execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
                    params![schema::CURRENT_VERSION, now_rfc3339()],
                )
                .context("recording applied schema migration")?;
        }
        self.conn
            .execute_batch(&format!(
                "PRAGMA user_version = {};",
                schema::CURRENT_VERSION
            ))
            .context("setting PRAGMA user_version")?;
        Ok(())
    }

    /// Current `PRAGMA user_version` (== schema version after `migrate()`).
    pub fn user_version(&self) -> anyhow::Result<i64> {
        self.conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .context("reading PRAGMA user_version")
    }

    // -- users -------------------------------------------------------------

    pub fn create_user(&self, name: &str) -> anyhow::Result<User> {
        let now = now_rfc3339();
        self.conn
            .execute(
                "INSERT INTO users (name, created_at) VALUES (?1, ?2)",
                params![name, now],
            )
            .with_context(|| format!("creating user {name:?}"))?;
        let id = self.conn.last_insert_rowid();
        Ok(User {
            id,
            name: name.to_string(),
            created_at: now,
        })
    }

    pub fn get_user_by_name(&self, name: &str) -> anyhow::Result<Option<User>> {
        self.conn
            .query_row(
                &format!("SELECT {USER_COLS} FROM users WHERE name = ?1"),
                params![name],
                row_to_user,
            )
            .optional()
            .context("looking up user by name")
    }

    pub fn get_user(&self, id: i64) -> anyhow::Result<Option<User>> {
        self.conn
            .query_row(
                &format!("SELECT {USER_COLS} FROM users WHERE id = ?1"),
                params![id],
                row_to_user,
            )
            .optional()
            .context("looking up user by id")
    }

    pub fn list_users(&self) -> anyhow::Result<Vec<User>> {
        let mut stmt = self
            .conn
            .prepare(&format!("SELECT {USER_COLS} FROM users ORDER BY id"))
            .context("preparing list_users")?;
        let rows = stmt
            .query_map([], row_to_user)
            .context("listing users")?
            .collect::<Result<Vec<_>, _>>()
            .context("reading users")?;
        Ok(rows)
    }

    pub fn rename_user(&self, id: i64, new_name: &str) -> anyhow::Result<()> {
        let n = self
            .conn
            .execute(
                "UPDATE users SET name = ?1 WHERE id = ?2",
                params![new_name, id],
            )
            .context("renaming user")?;
        if n == 0 {
            anyhow::bail!("no user with id {id}");
        }
        Ok(())
    }

    /// Delete a user and everything they own: their nodes (and those nodes'
    /// routes), and their pre-auth keys.
    pub fn delete_user(&self, id: i64) -> anyhow::Result<()> {
        // Explicit deletes as well as the ON DELETE CASCADE foreign keys,
        // so the cascade holds even if a caller opened the file with
        // foreign_keys off.
        self.conn
            .execute(
                "DELETE FROM routes WHERE node_id IN (SELECT id FROM nodes WHERE user_id = ?1)",
                params![id],
            )
            .context("deleting user's routes")?;
        self.conn
            .execute("DELETE FROM nodes WHERE user_id = ?1", params![id])
            .context("deleting user's nodes")?;
        self.conn
            .execute("DELETE FROM pre_auth_keys WHERE user_id = ?1", params![id])
            .context("deleting user's pre-auth keys")?;
        let n = self
            .conn
            .execute("DELETE FROM users WHERE id = ?1", params![id])
            .context("deleting user")?;
        if n == 0 {
            anyhow::bail!("no user with id {id}");
        }
        Ok(())
    }

    // -- nodes -------------------------------------------------------------

    /// Insert a node. `node.id` and `node.created_at` are ignored and
    /// assigned by the database; every other field is stored as given.
    pub fn create_node(&self, node: NodeRecord) -> anyhow::Result<NodeRecord> {
        let now = now_rfc3339();
        let tags = tags_to_json(&node.tags)?;
        self.conn
            .execute(
                "INSERT INTO nodes (user_id, hostname, node_key, machine_key, disco_key, \
                 ipv4, ipv6, expiry, tags, ephemeral, online, last_seen, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    node.user_id,
                    node.hostname,
                    node.node_key,
                    node.machine_key,
                    node.disco_key,
                    node.ipv4,
                    node.ipv6,
                    node.expiry,
                    tags,
                    i64::from(node.ephemeral),
                    i64::from(node.online),
                    node.last_seen,
                    now,
                ],
            )
            .with_context(|| format!("creating node {:?}", node.hostname))?;
        let id = self.conn.last_insert_rowid();
        Ok(NodeRecord {
            id,
            created_at: now,
            ..node
        })
    }

    pub fn get_node_by_key(&self, node_key: &str) -> anyhow::Result<Option<NodeRecord>> {
        self.conn
            .query_row(
                &format!("SELECT {NODE_COLS} FROM nodes WHERE node_key = ?1"),
                params![node_key],
                row_to_node,
            )
            .optional()
            .context("looking up node by key")
    }

    pub fn get_node(&self, id: i64) -> anyhow::Result<Option<NodeRecord>> {
        self.conn
            .query_row(
                &format!("SELECT {NODE_COLS} FROM nodes WHERE id = ?1"),
                params![id],
                row_to_node,
            )
            .optional()
            .context("looking up node by id")
    }

    pub fn list_nodes(&self) -> anyhow::Result<Vec<NodeRecord>> {
        let mut stmt = self
            .conn
            .prepare(&format!("SELECT {NODE_COLS} FROM nodes ORDER BY id"))
            .context("preparing list_nodes")?;
        let rows = stmt
            .query_map([], row_to_node)
            .context("listing nodes")?
            .collect::<Result<Vec<_>, _>>()
            .context("reading nodes")?;
        Ok(rows)
    }

    pub fn list_nodes_by_user(&self, user_id: i64) -> anyhow::Result<Vec<NodeRecord>> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {NODE_COLS} FROM nodes WHERE user_id = ?1 ORDER BY id"
            ))
            .context("preparing list_nodes_by_user")?;
        let rows = stmt
            .query_map(params![user_id], row_to_node)
            .context("listing nodes by user")?
            .collect::<Result<Vec<_>, _>>()
            .context("reading nodes by user")?;
        Ok(rows)
    }

    pub fn delete_node(&self, id: i64) -> anyhow::Result<()> {
        self.conn
            .execute("DELETE FROM routes WHERE node_id = ?1", params![id])
            .context("deleting node's routes")?;
        let n = self
            .conn
            .execute("DELETE FROM nodes WHERE id = ?1", params![id])
            .context("deleting node")?;
        if n == 0 {
            anyhow::bail!("no node with id {id}");
        }
        Ok(())
    }

    /// Set a node's expiry. `None` expires it now.
    pub fn expire_node(&self, id: i64, expiry: Option<String>) -> anyhow::Result<()> {
        let expiry = expiry.unwrap_or_else(now_rfc3339);
        let n = self
            .conn
            .execute(
                "UPDATE nodes SET expiry = ?1 WHERE id = ?2",
                params![expiry, id],
            )
            .context("expiring node")?;
        if n == 0 {
            anyhow::bail!("no node with id {id}");
        }
        Ok(())
    }

    pub fn rename_node(&self, id: i64, hostname: &str) -> anyhow::Result<()> {
        let n = self
            .conn
            .execute(
                "UPDATE nodes SET hostname = ?1 WHERE id = ?2",
                params![hostname, id],
            )
            .context("renaming node")?;
        if n == 0 {
            anyhow::bail!("no node with id {id}");
        }
        Ok(())
    }

    /// Update all mutable fields of a stored node in place (used by
    /// re-registration: IPs, owner, expiry, keys, tags). The record's
    /// `id` selects the row; `created_at` is left untouched. Added for
    /// the control crate — deleting + recreating a node would drop its
    /// routes via the foreign key, so updates must be in place.
    pub fn update_node(&self, node: &NodeRecord) -> anyhow::Result<()> {
        let tags = tags_to_json(&node.tags)?;
        let n = self
            .conn
            .execute(
                "UPDATE nodes SET user_id = ?1, hostname = ?2, node_key = ?3, \
                 machine_key = ?4, disco_key = ?5, ipv4 = ?6, ipv6 = ?7, expiry = ?8, \
                 tags = ?9, ephemeral = ?10, online = ?11, last_seen = ?12 WHERE id = ?13",
                params![
                    node.user_id,
                    node.hostname,
                    node.node_key,
                    node.machine_key,
                    node.disco_key,
                    node.ipv4,
                    node.ipv6,
                    node.expiry,
                    tags,
                    i64::from(node.ephemeral),
                    i64::from(node.online),
                    node.last_seen,
                    node.id,
                ],
            )
            .context("updating node")?;
        if n == 0 {
            anyhow::bail!("no node with id {}", node.id);
        }
        Ok(())
    }

    pub fn set_node_tags(&self, id: i64, tags: &[String]) -> anyhow::Result<()> {
        let tags = tags_to_json(tags)?;
        let n = self
            .conn
            .execute(
                "UPDATE nodes SET tags = ?1 WHERE id = ?2",
                params![tags, id],
            )
            .context("setting node tags")?;
        if n == 0 {
            anyhow::bail!("no node with id {id}");
        }
        Ok(())
    }

    pub fn set_node_online(
        &self,
        id: i64,
        online: bool,
        last_seen: Option<String>,
    ) -> anyhow::Result<()> {
        let n = self
            .conn
            .execute(
                "UPDATE nodes SET online = ?1, last_seen = ?2 WHERE id = ?3",
                params![i64::from(online), last_seen, id],
            )
            .context("setting node online state")?;
        if n == 0 {
            anyhow::bail!("no node with id {id}");
        }
        Ok(())
    }

    // -- pre-auth keys -----------------------------------------------------

    fn find_pre_auth_key(&self, key: &str) -> anyhow::Result<Option<PreAuthKey>> {
        self.conn
            .query_row(
                &format!("SELECT {PRE_AUTH_KEY_COLS} FROM pre_auth_keys WHERE key = ?1"),
                params![key],
                row_to_pre_auth_key,
            )
            .optional()
            .context("looking up pre-auth key")
    }

    /// Create a pre-auth key. Key format: `hskey-<32 hex chars>` (16 random
    /// bytes). Generation retries on collision, so the key is unique.
    pub fn create_pre_auth_key(
        &self,
        user_id: i64,
        reusable: bool,
        ephemeral: bool,
        expiry: Option<String>,
        tags: &[String],
    ) -> anyhow::Result<PreAuthKey> {
        let tags_json = tags_to_json(tags)?;
        let now = now_rfc3339();
        for _ in 0..10 {
            let mut bytes = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut bytes);
            let key = format!("hskey-{}", hex::encode(bytes));
            if self.find_pre_auth_key(&key)?.is_some() {
                continue;
            }
            self.conn
                .execute(
                    "INSERT INTO pre_auth_keys (user_id, key, reusable, ephemeral, used, \
                     expiry, tags, created_at) VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6, ?7)",
                    params![
                        user_id,
                        key,
                        i64::from(reusable),
                        i64::from(ephemeral),
                        expiry,
                        tags_json,
                        now,
                    ],
                )
                .context("creating pre-auth key")?;
            let id = self.conn.last_insert_rowid();
            return Ok(PreAuthKey {
                id,
                user_id,
                key,
                reusable,
                ephemeral,
                used: false,
                expiry,
                tags: tags.to_vec(),
                created_at: now,
            });
        }
        anyhow::bail!("failed to generate a unique pre-auth key after 10 attempts")
    }

    /// Validate a pre-auth key: `None` when unknown, expired, or already
    /// used and not reusable.
    pub fn validate_pre_auth_key(&self, key: &str) -> anyhow::Result<Option<PreAuthKey>> {
        let Some(rec) = self.find_pre_auth_key(key)? else {
            return Ok(None);
        };
        if is_expired(&rec.expiry) {
            return Ok(None);
        }
        if rec.used && !rec.reusable {
            return Ok(None);
        }
        Ok(Some(rec))
    }

    /// Consume a pre-auth key. Reusable keys are not consumed (their `used`
    /// flag is left untouched); single-use keys get `used = true`.
    pub fn use_pre_auth_key(&self, key: &str) -> anyhow::Result<()> {
        let Some(rec) = self.find_pre_auth_key(key)? else {
            anyhow::bail!("unknown pre-auth key");
        };
        if rec.reusable {
            return Ok(());
        }
        self.conn
            .execute(
                "UPDATE pre_auth_keys SET used = 1 WHERE key = ?1",
                params![key],
            )
            .context("marking pre-auth key used")?;
        Ok(())
    }

    pub fn list_pre_auth_keys(&self, user_id: Option<i64>) -> anyhow::Result<Vec<PreAuthKey>> {
        let mut stmt = match user_id {
            Some(_) => self.conn.prepare(&format!(
                "SELECT {PRE_AUTH_KEY_COLS} FROM pre_auth_keys WHERE user_id = ?1 ORDER BY id"
            )),
            None => self.conn.prepare(&format!(
                "SELECT {PRE_AUTH_KEY_COLS} FROM pre_auth_keys ORDER BY id"
            )),
        }
        .context("preparing list_pre_auth_keys")?;
        let rows = match user_id {
            Some(uid) => stmt
                .query_map(params![uid], row_to_pre_auth_key)
                .context("listing pre-auth keys")?
                .collect::<Result<Vec<_>, _>>(),
            None => stmt
                .query_map([], row_to_pre_auth_key)
                .context("listing pre-auth keys")?
                .collect::<Result<Vec<_>, _>>(),
        }
        .context("reading pre-auth keys")?;
        Ok(rows)
    }

    /// Expire a pre-auth key immediately (sets expiry to now).
    pub fn expire_pre_auth_key(&self, id: i64) -> anyhow::Result<()> {
        let n = self
            .conn
            .execute(
                "UPDATE pre_auth_keys SET expiry = ?1 WHERE id = ?2",
                params![now_rfc3339(), id],
            )
            .context("expiring pre-auth key")?;
        if n == 0 {
            anyhow::bail!("no pre-auth key with id {id}");
        }
        Ok(())
    }

    pub fn delete_pre_auth_key(&self, id: i64) -> anyhow::Result<()> {
        let n = self
            .conn
            .execute("DELETE FROM pre_auth_keys WHERE id = ?1", params![id])
            .context("deleting pre-auth key")?;
        if n == 0 {
            anyhow::bail!("no pre-auth key with id {id}");
        }
        Ok(())
    }

    // -- API keys ----------------------------------------------------------

    /// Create an API key. Returns `(record, plaintext)`. The plaintext is
    /// `hskey-<48 hex chars>` (24 random bytes); only its SHA-256 hex hash
    /// is stored, plus the first 12 characters as a display prefix.
    /// The plaintext is returned exactly once and never stored.
    pub fn create_api_key(&self, expiry: Option<String>) -> anyhow::Result<(ApiKey, String)> {
        let mut bytes = [0u8; 24];
        rand::thread_rng().fill_bytes(&mut bytes);
        let plaintext = format!("hskey-{}", hex::encode(bytes));
        let prefix = plaintext[..12].to_string();
        let hash = hash_api_key(&plaintext);
        let now = now_rfc3339();
        self.conn
            .execute(
                "INSERT INTO api_keys (prefix, hash, expiry, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![prefix, hash, expiry, now],
            )
            .context("creating API key")?;
        let id = self.conn.last_insert_rowid();
        Ok((
            ApiKey {
                id,
                prefix,
                hash,
                expiry,
                created_at: now,
            },
            plaintext,
        ))
    }

    /// Validate an API-key plaintext: hash-compare against the stored hash
    /// and reject expired keys. `None` when unknown or expired.
    pub fn validate_api_key(&self, plaintext: &str) -> anyhow::Result<Option<ApiKey>> {
        let hash = hash_api_key(plaintext);
        let rec = self
            .conn
            .query_row(
                &format!("SELECT {API_KEY_COLS} FROM api_keys WHERE hash = ?1"),
                params![hash],
                row_to_api_key,
            )
            .optional()
            .context("looking up API key")?;
        match rec {
            Some(rec) if !is_expired(&rec.expiry) => Ok(Some(rec)),
            _ => Ok(None),
        }
    }

    pub fn list_api_keys(&self) -> anyhow::Result<Vec<ApiKey>> {
        let mut stmt = self
            .conn
            .prepare(&format!("SELECT {API_KEY_COLS} FROM api_keys ORDER BY id"))
            .context("preparing list_api_keys")?;
        let rows = stmt
            .query_map([], row_to_api_key)
            .context("listing API keys")?
            .collect::<Result<Vec<_>, _>>()
            .context("reading API keys")?;
        Ok(rows)
    }

    /// Expire an API key immediately (sets expiry to now).
    pub fn expire_api_key(&self, id: i64) -> anyhow::Result<()> {
        let n = self
            .conn
            .execute(
                "UPDATE api_keys SET expiry = ?1 WHERE id = ?2",
                params![now_rfc3339(), id],
            )
            .context("expiring API key")?;
        if n == 0 {
            anyhow::bail!("no API key with id {id}");
        }
        Ok(())
    }

    pub fn delete_api_key(&self, id: i64) -> anyhow::Result<()> {
        let n = self
            .conn
            .execute("DELETE FROM api_keys WHERE id = ?1", params![id])
            .context("deleting API key")?;
        if n == 0 {
            anyhow::bail!("no API key with id {id}");
        }
        Ok(())
    }

    // -- routes ------------------------------------------------------------

    pub fn add_route(&self, node_id: i64, prefix: &str) -> anyhow::Result<Route> {
        self.conn
            .execute(
                "INSERT INTO routes (node_id, prefix, enabled, is_primary, created_at) \
                 VALUES (?1, ?2, 0, 0, ?3)",
                params![node_id, prefix, now_rfc3339()],
            )
            .with_context(|| format!("adding route {prefix} for node {node_id}"))?;
        let id = self.conn.last_insert_rowid();
        Ok(Route {
            id,
            node_id,
            prefix: prefix.to_string(),
            enabled: false,
            is_primary: false,
        })
    }

    pub fn list_routes(&self) -> anyhow::Result<Vec<Route>> {
        let mut stmt = self
            .conn
            .prepare(&format!("SELECT {ROUTE_COLS} FROM routes ORDER BY id"))
            .context("preparing list_routes")?;
        let rows = stmt
            .query_map([], row_to_route)
            .context("listing routes")?
            .collect::<Result<Vec<_>, _>>()
            .context("reading routes")?;
        Ok(rows)
    }

    pub fn list_routes_by_node(&self, node_id: i64) -> anyhow::Result<Vec<Route>> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {ROUTE_COLS} FROM routes WHERE node_id = ?1 ORDER BY id"
            ))
            .context("preparing list_routes_by_node")?;
        let rows = stmt
            .query_map(params![node_id], row_to_route)
            .context("listing routes by node")?
            .collect::<Result<Vec<_>, _>>()
            .context("reading routes by node")?;
        Ok(rows)
    }

    pub fn set_route_enabled(&self, id: i64, enabled: bool) -> anyhow::Result<()> {
        let n = self
            .conn
            .execute(
                "UPDATE routes SET enabled = ?1 WHERE id = ?2",
                params![i64::from(enabled), id],
            )
            .context("setting route enabled")?;
        if n == 0 {
            anyhow::bail!("no route with id {id}");
        }
        Ok(())
    }

    pub fn set_route_primary(&self, id: i64, primary: bool) -> anyhow::Result<()> {
        let n = self
            .conn
            .execute(
                "UPDATE routes SET is_primary = ?1 WHERE id = ?2",
                params![i64::from(primary), id],
            )
            .context("setting route primary")?;
        if n == 0 {
            anyhow::bail!("no route with id {id}");
        }
        Ok(())
    }

    pub fn delete_route(&self, id: i64) -> anyhow::Result<()> {
        let n = self
            .conn
            .execute("DELETE FROM routes WHERE id = ?1", params![id])
            .context("deleting route")?;
        if n == 0 {
            anyhow::bail!("no route with id {id}");
        }
        Ok(())
    }

    // -- allocation helpers ------------------------------------------------

    /// Every IPv4 + IPv6 address held by stored nodes, parsed; unparseable
    /// stored values are skipped.
    pub fn allocated_ips(&self) -> anyhow::Result<Vec<IpAddr>> {
        let mut stmt = self
            .conn
            .prepare("SELECT ipv4, ipv6 FROM nodes")
            .context("preparing allocated_ips")?;
        let rows = stmt
            .query_map([], |row| {
                let v4: String = row.get(0)?;
                let v6: String = row.get(1)?;
                Ok((v4, v6))
            })
            .context("listing allocated IPs")?
            .collect::<Result<Vec<_>, _>>()
            .context("reading allocated IPs")?;
        let mut out = Vec::with_capacity(rows.len() * 2);
        for (v4, v6) in rows {
            if let Ok(ip) = v4.parse::<IpAddr>() {
                out.push(ip);
            }
            if let Ok(ip) = v6.parse::<IpAddr>() {
                out.push(ip);
            }
        }
        Ok(out)
    }

    /// Mark every stored node IP as taken in a core `IpAllocator`, so the
    /// allocator never hands out an address the database already owns.
    pub fn mark_allocated_in(
        &self,
        allocator: &mut headscale_core::ip::IpAllocator,
    ) -> anyhow::Result<()> {
        for ip in self.allocated_ips()? {
            allocator.mark_allocated(ip);
        }
        Ok(())
    }
}
