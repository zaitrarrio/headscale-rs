//! SQLite schema, applied idempotently.
//!
//! Migration 1 creates every table plus a `schema_migrations` version
//! table. Re-running `migrate()` is a no-op: every `CREATE TABLE` uses
//! `IF NOT EXISTS` and the version row is inserted only once.
//! `PRAGMA user_version` is kept in sync with the latest applied version.

/// Current schema version.
pub const CURRENT_VERSION: i64 = 1;

pub const MIGRATION_SQL: &str = "
CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT UNIQUE NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS nodes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    hostname    TEXT NOT NULL,
    node_key    TEXT UNIQUE NOT NULL,
    machine_key TEXT NOT NULL,
    disco_key   TEXT NOT NULL,
    ipv4        TEXT NOT NULL,
    ipv6        TEXT NOT NULL,
    expiry      TEXT NULL,
    tags        TEXT NOT NULL DEFAULT '[]',
    ephemeral   INTEGER NOT NULL DEFAULT 0,
    online      INTEGER NOT NULL DEFAULT 0,
    last_seen   TEXT NULL,
    created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_nodes_user_id ON nodes(user_id);

CREATE TABLE IF NOT EXISTS pre_auth_keys (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    key        TEXT UNIQUE NOT NULL,
    reusable   INTEGER NOT NULL DEFAULT 0,
    ephemeral  INTEGER NOT NULL DEFAULT 0,
    used       INTEGER NOT NULL DEFAULT 0,
    expiry     TEXT NULL,
    tags       TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pre_auth_keys_user_id ON pre_auth_keys(user_id);

CREATE TABLE IF NOT EXISTS api_keys (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    prefix     TEXT NOT NULL,
    hash       TEXT UNIQUE NOT NULL,
    expiry     TEXT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS routes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id    INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    prefix     TEXT NOT NULL,
    enabled    INTEGER NOT NULL DEFAULT 0,
    is_primary INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_routes_node_id ON routes(node_id);
";
