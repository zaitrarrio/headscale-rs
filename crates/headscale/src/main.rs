//! `headscale` binary: `serve` plus the management CLI.
//!
//! Mirrors the upstream headscale command surface (v0.27):
//! `serve`, `users`, `nodes`, `preauthkeys`, `routes`, `apikeys`,
//! `version`, `configtest`, `generate`.
//!
//! Management subcommands operate directly on the SQLite database
//! named by the config file (`--config`, default `./config.yaml`,
//! or `HEADSCALE_CONFIG`).

use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context};
use chrono::{DateTime, Utc};
use clap::{Args, Parser, Subcommand};
use headscale_control::{new_state, serve};
use headscale_core::config::{parse_duration_secs, Config};
use headscale_core::derp::DerpMap;
use headscale_core::ip::IpAllocator;
use headscale_core::keys::PrivateKey;
use headscale_core::policy::Policy;
use headscale_db::Db;
use ipnet::IpNet;
use tracing::info;

const VERSION_LINE: &str = "headscale-rs 0.27.0 (Rust port of headscale v0.27)";

#[derive(Parser)]
#[command(name = "headscale", version = "0.27.0", about = VERSION_LINE)]
struct Cli {
    /// Path to config.yaml (also via HEADSCALE_CONFIG).
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Output format for list/create commands: text or json.
    #[arg(long, global = true, default_value = "text")]
    output: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the control server.
    Serve,
    /// Manage users.
    Users(UsersArgs),
    /// Manage nodes.
    Nodes(NodesArgs),
    /// Manage pre-auth keys.
    Preauthkeys(PreAuthKeysArgs),
    /// Manage routes.
    Routes(RoutesArgs),
    /// Manage API keys.
    Apikeys(ApiKeysArgs),
    /// Print the version.
    Version,
    /// Load and validate the config file.
    Configtest,
    /// Generate keys.
    Generate(GenerateArgs),
}

#[derive(Args)]
struct UsersArgs {
    #[command(subcommand)]
    command: UsersCmd,
}

#[derive(Subcommand)]
enum UsersCmd {
    /// Create a user.
    Create { name: String },
    /// List users.
    List,
    /// Delete a user (and their nodes, routes and pre-auth keys).
    Delete { name: String },
    /// Rename a user.
    Rename { old: String, new: String },
}

#[derive(Args)]
struct NodesArgs {
    #[command(subcommand)]
    command: NodesCmd,
}

#[derive(Subcommand)]
enum NodesCmd {
    /// List nodes, optionally filtered by user.
    List {
        #[arg(long)]
        user: Option<String>,
    },
    /// Delete a node by id or node key.
    Delete { identifier: String },
    /// Rename a node by id or node key.
    Rename { identifier: String, name: String },
    /// Authorize a pending node for a user.
    Register {
        #[arg(long)]
        user: String,
        #[arg(long)]
        key: String,
    },
    /// Expire a node now by id or node key.
    Expire { identifier: String },
    /// Set a node's tags (comma-separated, e.g. tag:server,tag:db).
    Tag {
        identifier: String,
        #[arg(long, short)]
        tags: String,
    },
}

#[derive(Args)]
struct PreAuthKeysArgs {
    #[command(subcommand)]
    command: PreAuthKeysCmd,
}

#[derive(Subcommand)]
enum PreAuthKeysCmd {
    /// Create a pre-auth key for a user.
    Create {
        #[arg(long)]
        user: String,
        #[arg(long)]
        reusable: bool,
        #[arg(long)]
        ephemeral: bool,
        #[arg(long)]
        expiration: Option<String>,
        #[arg(long)]
        tags: Option<String>,
    },
    /// List pre-auth keys, optionally filtered by user.
    List {
        #[arg(long)]
        user: Option<String>,
    },
    /// Expire a pre-auth key now.
    Expire { key: String },
    /// Delete a pre-auth key.
    Delete { key: String },
}

#[derive(Args)]
struct RoutesArgs {
    #[command(subcommand)]
    command: RoutesCmd,
}

#[derive(Subcommand)]
enum RoutesCmd {
    /// List routes.
    List,
    /// Enable a route.
    Enable { id: i64 },
    /// Disable a route.
    Disable { id: i64 },
    /// Delete a route.
    Delete { id: i64 },
}

#[derive(Args)]
struct ApiKeysArgs {
    #[command(subcommand)]
    command: ApiKeysCmd,
}

#[derive(Subcommand)]
enum ApiKeysCmd {
    /// Create an API key (the plaintext is printed exactly once).
    Create {
        #[arg(long)]
        expiration: Option<String>,
    },
    /// List API keys (prefixes only, never hashes).
    List,
    /// Expire an API key now, by prefix.
    Expire { prefix: String },
    /// Delete an API key, by prefix.
    Delete { prefix: String },
}

#[derive(Args)]
struct GenerateArgs {
    #[command(subcommand)]
    command: GenerateCmd,
}

#[derive(Subcommand)]
enum GenerateCmd {
    /// Print a new private key (`privkey:<base64>`).
    PrivateKey,
    /// Print a new Noise private key (`privkey:<base64>`).
    NoiseKey,
}

// ---------------------------------------------------------------------------
// Config / paths / keys
// ---------------------------------------------------------------------------

fn config_path(cli: &Cli) -> PathBuf {
    if let Some(p) = &cli.config {
        return p.clone();
    }
    if let Ok(p) = std::env::var("HEADSCALE_CONFIG") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    PathBuf::from("./config.yaml")
}

/// Load the config file, or defaults (with a warning) when it is missing.
fn load_config(path: &Path) -> anyhow::Result<Config> {
    if path.exists() {
        Config::load_from_file(path)
            .with_context(|| format!("loading config from {}", path.display()))
    } else {
        eprintln!(
            "warning: config file {} not found, using defaults",
            path.display()
        );
        Ok(Config::default())
    }
}

/// Resolve a path from the config: absolute stays absolute, relative is
/// resolved against the config file's parent directory.
fn resolve(config_path: &Path, p: &str) -> PathBuf {
    let p = Path::new(p);
    if p.is_absolute() {
        return p.to_path_buf();
    }
    let parent = config_path.parent().unwrap_or_else(|| Path::new("."));
    if parent.as_os_str().is_empty() {
        p.to_path_buf()
    } else {
        parent.join(p)
    }
}

fn ensure_parent(path: &Path) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating directory {}", parent.display()))?;
        }
    }
    Ok(())
}

/// Load a private key file (`privkey:<base64>` or bare base64), or
/// generate + store one (0600) when it does not exist yet.
fn load_or_generate_key(path: &Path) -> anyhow::Result<PrivateKey> {
    if path.exists() {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading key file {}", path.display()))?;
        return PrivateKey::parse(&text)
            .with_context(|| format!("parsing key file {}", path.display()));
    }
    let key = PrivateKey::generate();
    ensure_parent(path)?;
    std::fs::write(path, format!("{key}\n"))
        .with_context(|| format!("writing key file {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    eprintln!("generated new key: {}", path.display());
    Ok(key)
}

fn open_db(config: &Config, cfg_path: &Path) -> anyhow::Result<Db> {
    let db_path = resolve(cfg_path, &config.database.sqlite.path);
    ensure_parent(&db_path)?;
    Db::open(&db_path).with_context(|| format!("opening database {}", db_path.display()))
}

/// Parse an expiration argument: RFC3339 datetime or a duration like
/// `30m` / `24h` from now.
fn parse_expiration_arg(s: &str) -> anyhow::Result<String> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Ok(dt.with_timezone(&Utc).to_rfc3339());
    }
    if let Some(secs) = parse_duration_secs(s) {
        let dt = Utc::now() + chrono::Duration::seconds(secs as i64);
        return Ok(dt.to_rfc3339());
    }
    Err(anyhow!(
        "invalid expiration {s:?}: expected RFC3339 or a duration like 30m"
    ))
}

fn split_tags(s: &Option<String>) -> Vec<String> {
    s.as_deref()
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect()
}

/// Resolve a node identifier (numeric id or node key) to a node id.
fn resolve_node_id(db: &Db, identifier: &str) -> anyhow::Result<i64> {
    if let Ok(id) = identifier.parse::<i64>() {
        if db.get_node(id)?.is_some() {
            return Ok(id);
        }
        anyhow::bail!("no node with id {id}");
    }
    match db.get_node_by_key(identifier)? {
        Some(rec) => Ok(rec.id),
        None => anyhow::bail!("no node with key {identifier:?}"),
    }
}

// ---------------------------------------------------------------------------
// serve
// ---------------------------------------------------------------------------

async fn cmd_serve(config: Config, cfg_path: &Path) -> anyhow::Result<()> {
    let level = if config.log.level.is_empty() {
        "info".to_string()
    } else {
        config.log.level.clone()
    };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_new(&level)
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let node_key_path = resolve(cfg_path, &config.private_key_path);
    let noise_key_path = resolve(cfg_path, &config.noise.private_key_path);
    ensure_parent(&node_key_path)?;
    ensure_parent(&noise_key_path)?;
    let node_key = load_or_generate_key(&node_key_path)?;
    let noise_key = load_or_generate_key(&noise_key_path)?;
    // The server's machine identity is its node key (as in upstream).
    let machine_key = node_key.clone();
    let db = open_db(&config, cfg_path)?;

    let state = new_state(config.clone(), db, node_key, machine_key, noise_key);

    // Policy file.
    if !config.policy.path.is_empty() {
        let policy_path = resolve(cfg_path, &config.policy.path);
        match std::fs::read_to_string(&policy_path) {
            Ok(text) => match Policy::parse_hujson(&text) {
                Ok(policy) => {
                    info!("loaded ACL policy from {}", policy_path.display());
                    *state.policy.write().await = Some(policy);
                }
                Err(e) => anyhow::bail!("parsing policy file {}: {e:#}", policy_path.display()),
            },
            Err(e) => {
                tracing::warn!("policy file {} unreadable: {e}", policy_path.display());
            }
        }
    }

    // DERP map: embedded default, then local files, then remote URL.
    let mut derp_map = DerpMap::embedded_default();
    for path in &config.derp.paths {
        let p = resolve(cfg_path, path);
        match std::fs::read_to_string(&p) {
            Ok(text) => match DerpMap::from_json(&text) {
                Ok(m) => derp_map.merge(m),
                Err(e) => tracing::warn!("DERP map file {} invalid: {e:#}", p.display()),
            },
            Err(e) => tracing::warn!("DERP map file {} unreadable: {e}", p.display()),
        }
    }
    if !config.derp.urls.is_empty() && config.derp.auto_update_enabled {
        let url = config.derp.urls[0].clone();
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()?;
        match client.get(&url).send().await {
            Ok(resp) => match resp.text().await {
                Ok(text) => match DerpMap::from_json(&text) {
                    Ok(m) => {
                        info!("fetched DERP map from {url}");
                        derp_map.merge(m);
                    }
                    Err(e) => tracing::warn!("DERP map from {url} invalid: {e:#}"),
                },
                Err(e) => tracing::warn!("reading DERP map from {url}: {e:#}"),
            },
            Err(e) => {
                tracing::warn!(
                    "fetching DERP map from {url} failed ({e:#}); using embedded default"
                );
            }
        }
    }
    if config.derp.server.enabled {
        let host = reqwest::Url::parse(&config.server_url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_else(|| "localhost".to_string());
        derp_map.add_local_region(
            config.derp.server.region_id,
            &config.derp.server.region_code,
            &config.derp.server.region_name,
            &host,
        );
        info!(
            "embedded DERP region {} ({}) enabled",
            config.derp.server.region_id, config.derp.server.region_code
        );
    }
    *state.derp_map.write().await = derp_map;

    info!("{VERSION_LINE}");
    serve(state).await
}

// ---------------------------------------------------------------------------
// Management subcommands
// ---------------------------------------------------------------------------

fn cmd_users(cmd: UsersCmd, output: &str, config: &Config, cfg_path: &Path) -> anyhow::Result<()> {
    let db = open_db(config, cfg_path)?;
    match cmd {
        UsersCmd::Create { name } => {
            let user = db.create_user(&name)?;
            if output == "json" {
                println!("{}", serde_json::to_string_pretty(&user)?);
            } else {
                println!("User created: {} (id {})", user.name, user.id);
            }
        }
        UsersCmd::List => {
            let users = db.list_users()?;
            if output == "json" {
                println!("{}", serde_json::to_string_pretty(&users)?);
            } else if users.is_empty() {
                println!("No users.");
            } else {
                println!("{:<6} {:<24} CREATED", "ID", "NAME");
                for u in users {
                    println!("{:<6} {:<24} {}", u.id, u.name, u.created_at);
                }
            }
        }
        UsersCmd::Delete { name } => {
            let Some(user) = db.get_user_by_name(&name)? else {
                anyhow::bail!("no user named {name:?}");
            };
            db.delete_user(user.id)?;
            println!("User deleted: {name}");
        }
        UsersCmd::Rename { old, new } => {
            let Some(user) = db.get_user_by_name(&old)? else {
                anyhow::bail!("no user named {old:?}");
            };
            db.rename_user(user.id, &new)?;
            println!("User renamed: {old} -> {new}");
        }
    }
    Ok(())
}

fn cmd_nodes(cmd: NodesCmd, output: &str, config: &Config, cfg_path: &Path) -> anyhow::Result<()> {
    let db = open_db(config, cfg_path)?;
    match cmd {
        NodesCmd::List { user } => {
            let nodes = match user {
                Some(name) => {
                    let Some(u) = db.get_user_by_name(&name)? else {
                        anyhow::bail!("no user named {name:?}");
                    };
                    db.list_nodes_by_user(u.id)?
                }
                None => db.list_nodes()?,
            };
            if output == "json" {
                println!("{}", serde_json::to_string_pretty(&nodes)?);
            } else if nodes.is_empty() {
                println!("No nodes.");
            } else {
                println!(
                    "{:<6} {:<20} {:<12} {:<16} {:<7} {:<10} TAGS",
                    "ID", "HOSTNAME", "USER", "IPV4", "ONLINE", "EXPIRY"
                );
                for n in &nodes {
                    let user_name = db
                        .get_user(n.user_id)
                        .ok()
                        .flatten()
                        .map(|u| u.name)
                        .unwrap_or_else(|| n.user_id.to_string());
                    println!(
                        "{:<6} {:<20} {:<12} {:<16} {:<7} {:<10} {}",
                        n.id,
                        n.hostname,
                        user_name,
                        n.ipv4,
                        n.online,
                        n.expiry.as_deref().unwrap_or("-"),
                        n.tags.join(",")
                    );
                }
            }
        }
        NodesCmd::Delete { identifier } => {
            let id = resolve_node_id(&db, &identifier)?;
            db.delete_node(id)?;
            println!("Node deleted: {id}");
        }
        NodesCmd::Rename { identifier, name } => {
            let id = resolve_node_id(&db, &identifier)?;
            db.rename_node(id, &name)?;
            println!("Node {id} renamed to {name}");
        }
        NodesCmd::Register { user, key } => {
            let Some(u) = db.get_user_by_name(&user)? else {
                anyhow::bail!("no user named {user:?}");
            };
            let Some(mut rec) = db.get_node_by_key(&key)? else {
                anyhow::bail!(
                    "no node with key {key:?} — run `tailscale up` against this server first, then register"
                );
            };
            rec.user_id = u.id;
            rec.expiry = None;
            if rec.ipv4.is_empty() {
                let allocated = db.allocated_ips()?;
                let prefixes: Vec<IpNet> = config
                    .ip_prefixes
                    .iter()
                    .map(|s| s.parse::<IpNet>())
                    .collect::<Result<_, _>>()?;
                let mut alloc = IpAllocator::new(&prefixes)?;
                for ip in allocated {
                    alloc.mark_allocated(ip);
                }
                let (v4, v6) = alloc.allocate()?;
                rec.ipv4 = v4.to_string();
                rec.ipv6 = v6.to_string();
            }
            db.update_node(&rec)?;
            println!(
                "Node registered: {} ({}) for user {} — IPv4 {}, IPv6 {}",
                rec.hostname, rec.node_key, u.name, rec.ipv4, rec.ipv6
            );
        }
        NodesCmd::Expire { identifier } => {
            let id = resolve_node_id(&db, &identifier)?;
            db.expire_node(id, None)?;
            println!("Node expired: {id}");
        }
        NodesCmd::Tag { identifier, tags } => {
            let id = resolve_node_id(&db, &identifier)?;
            let tags: Vec<String> = tags
                .split(',')
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(str::to_string)
                .collect();
            db.set_node_tags(id, &tags)?;
            println!("Node {id} tags set: {}", tags.join(","));
        }
    }
    Ok(())
}

fn cmd_preauthkeys(
    cmd: PreAuthKeysCmd,
    output: &str,
    config: &Config,
    cfg_path: &Path,
) -> anyhow::Result<()> {
    let db = open_db(config, cfg_path)?;
    match cmd {
        PreAuthKeysCmd::Create {
            user,
            reusable,
            ephemeral,
            expiration,
            tags,
        } => {
            let Some(u) = db.get_user_by_name(&user)? else {
                anyhow::bail!("no user named {user:?}");
            };
            let expiry = match expiration {
                Some(s) => Some(parse_expiration_arg(&s)?),
                None => None,
            };
            let tags = split_tags(&tags);
            let key = db.create_pre_auth_key(u.id, reusable, ephemeral, expiry, &tags)?;
            if output == "json" {
                println!("{}", serde_json::to_string_pretty(&key)?);
            } else {
                println!("Pre-auth key created for user {user}:");
                println!("{}", key.key);
                if reusable {
                    println!("(reusable)");
                }
                if ephemeral {
                    println!("(ephemeral)");
                }
            }
        }
        PreAuthKeysCmd::List { user } => {
            let user_id = match user {
                Some(name) => {
                    let Some(u) = db.get_user_by_name(&name)? else {
                        anyhow::bail!("no user named {name:?}");
                    };
                    Some(u.id)
                }
                None => None,
            };
            let keys = db.list_pre_auth_keys(user_id)?;
            if output == "json" {
                println!("{}", serde_json::to_string_pretty(&keys)?);
            } else if keys.is_empty() {
                println!("No pre-auth keys.");
            } else {
                println!(
                    "{:<6} {:<40} {:<9} {:<10} {:<6} {:<22} TAGS",
                    "ID", "KEY", "REUSABLE", "EPHEMERAL", "USED", "EXPIRY"
                );
                for k in keys {
                    println!(
                        "{:<6} {:<40} {:<9} {:<10} {:<6} {:<22} {}",
                        k.id,
                        k.key,
                        k.reusable,
                        k.ephemeral,
                        k.used,
                        k.expiry.as_deref().unwrap_or("-"),
                        k.tags.join(",")
                    );
                }
            }
        }
        PreAuthKeysCmd::Expire { key } => {
            let keys = db.list_pre_auth_keys(None)?;
            let Some(rec) = keys.into_iter().find(|k| k.key == key) else {
                anyhow::bail!("no pre-auth key {key:?}");
            };
            db.expire_pre_auth_key(rec.id)?;
            println!("Pre-auth key expired: {key}");
        }
        PreAuthKeysCmd::Delete { key } => {
            let keys = db.list_pre_auth_keys(None)?;
            let Some(rec) = keys.into_iter().find(|k| k.key == key) else {
                anyhow::bail!("no pre-auth key {key:?}");
            };
            db.delete_pre_auth_key(rec.id)?;
            println!("Pre-auth key deleted: {key}");
        }
    }
    Ok(())
}

fn cmd_routes(
    cmd: RoutesCmd,
    output: &str,
    config: &Config,
    cfg_path: &Path,
) -> anyhow::Result<()> {
    let db = open_db(config, cfg_path)?;
    match cmd {
        RoutesCmd::List => {
            let routes = db.list_routes()?;
            if output == "json" {
                println!("{}", serde_json::to_string_pretty(&routes)?);
            } else if routes.is_empty() {
                println!("No routes.");
            } else {
                println!(
                    "{:<6} {:<8} {:<20} {:<9} PRIMARY",
                    "ID", "NODE", "PREFIX", "ENABLED"
                );
                for r in routes {
                    println!(
                        "{:<6} {:<8} {:<20} {:<9} {}",
                        r.id, r.node_id, r.prefix, r.enabled, r.is_primary
                    );
                }
            }
        }
        RoutesCmd::Enable { id } => {
            db.set_route_enabled(id, true)?;
            println!("Route enabled: {id}");
        }
        RoutesCmd::Disable { id } => {
            db.set_route_enabled(id, false)?;
            println!("Route disabled: {id}");
        }
        RoutesCmd::Delete { id } => {
            db.delete_route(id)?;
            println!("Route deleted: {id}");
        }
    }
    Ok(())
}

fn cmd_apikeys(
    cmd: ApiKeysCmd,
    output: &str,
    config: &Config,
    cfg_path: &Path,
) -> anyhow::Result<()> {
    let db = open_db(config, cfg_path)?;
    match cmd {
        ApiKeysCmd::Create { expiration } => {
            let expiry = match expiration {
                Some(s) => Some(parse_expiration_arg(&s)?),
                None => None,
            };
            let (rec, plaintext) = db.create_api_key(expiry)?;
            if output == "json" {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "id": rec.id,
                        "prefix": rec.prefix,
                        "apiKey": plaintext,
                        "expiry": rec.expiry,
                        "createdAt": rec.created_at,
                    }))?
                );
            } else {
                println!(
                    "API key created (prefix {}). Save it now — it is shown exactly once:",
                    rec.prefix
                );
                println!("{plaintext}");
            }
        }
        ApiKeysCmd::List => {
            let keys = db.list_api_keys()?;
            if output == "json" {
                let view: Vec<_> = keys
                    .iter()
                    .map(|k| {
                        serde_json::json!({
                            "id": k.id,
                            "prefix": k.prefix,
                            "expiry": k.expiry,
                            "createdAt": k.created_at,
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&view)?);
            } else if keys.is_empty() {
                println!("No API keys.");
            } else {
                println!("{:<6} {:<14} {:<22} CREATED", "ID", "PREFIX", "EXPIRY");
                for k in keys {
                    println!(
                        "{:<6} {:<14} {:<22} {}",
                        k.id,
                        k.prefix,
                        k.expiry.as_deref().unwrap_or("-"),
                        k.created_at
                    );
                }
            }
        }
        ApiKeysCmd::Expire { prefix } => {
            let keys = db.list_api_keys()?;
            let Some(rec) = keys.into_iter().find(|k| k.prefix == prefix) else {
                anyhow::bail!("no API key with prefix {prefix:?}");
            };
            db.expire_api_key(rec.id)?;
            println!("API key expired: {prefix}");
        }
        ApiKeysCmd::Delete { prefix } => {
            let keys = db.list_api_keys()?;
            let Some(rec) = keys.into_iter().find(|k| k.prefix == prefix) else {
                anyhow::bail!("no API key with prefix {prefix:?}");
            };
            db.delete_api_key(rec.id)?;
            println!("API key deleted: {prefix}");
        }
    }
    Ok(())
}

fn cmd_configtest(cfg_path: &Path) -> anyhow::Result<()> {
    if !cfg_path.exists() {
        anyhow::bail!("config file {} not found", cfg_path.display());
    }
    let config = Config::load_from_file(cfg_path)
        .with_context(|| format!("loading config from {}", cfg_path.display()))?;
    // server_url must parse and have a host.
    let url = reqwest::Url::parse(&config.server_url)
        .with_context(|| format!("server_url {:?} does not parse as a URL", config.server_url))?;
    if url.host_str().is_none() {
        anyhow::bail!("server_url {:?} has no host", config.server_url);
    }
    // listen_addr must parse as a socket address.
    let _: std::net::SocketAddr = config.listen_addr.parse().with_context(|| {
        format!(
            "listen_addr {:?} is not a valid socket address",
            config.listen_addr
        )
    })?;
    // IP prefixes must parse.
    for p in &config.ip_prefixes {
        p.parse::<IpNet>()
            .with_context(|| format!("ip_prefix {p:?} does not parse"))?;
    }
    // DB path: parent must exist or be creatable, and writable.
    let db_path = resolve(cfg_path, &config.database.sqlite.path);
    ensure_parent(&db_path)?;
    let probe = db_path.with_file_name(format!(".headscale-rs-configtest-{}", std::process::id()));
    std::fs::write(&probe, b"ok")
        .with_context(|| format!("database directory {} is not writable", db_path.display()))?;
    let _ = std::fs::remove_file(&probe);
    // Key paths: parents must be creatable.
    ensure_parent(&resolve(cfg_path, &config.private_key_path))?;
    ensure_parent(&resolve(cfg_path, &config.noise.private_key_path))?;
    // Policy file, when configured, must parse.
    if !config.policy.path.is_empty() {
        let policy_path = resolve(cfg_path, &config.policy.path);
        let text = std::fs::read_to_string(&policy_path)
            .with_context(|| format!("reading policy file {}", policy_path.display()))?;
        Policy::parse_hujson(&text)
            .with_context(|| format!("parsing policy file {}", policy_path.display()))?;
    }
    println!("Config OK: {}", cfg_path.display());
    println!("  server_url: {}", config.server_url);
    println!("  listen_addr: {}", config.listen_addr);
    println!("  database: {}", db_path.display());
    println!("  ip_prefixes: {}", config.ip_prefixes.join(", "));
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let cfg_path = config_path(&cli);
    match cli.command {
        Commands::Serve => {
            let config = load_config(&cfg_path)?;
            cmd_serve(config, &cfg_path).await
        }
        Commands::Version => {
            println!("{VERSION_LINE}");
            Ok(())
        }
        Commands::Configtest => cmd_configtest(&cfg_path),
        Commands::Generate(GenerateArgs { command }) => {
            match command {
                GenerateCmd::PrivateKey | GenerateCmd::NoiseKey => {
                    // Both are Curve25519 keys in `privkey:<base64>` form.
                    println!("{}", PrivateKey::generate());
                }
            }
            Ok(())
        }
        Commands::Users(UsersArgs { command }) => {
            let config = load_config(&cfg_path)?;
            cmd_users(command, &cli.output, &config, &cfg_path)
        }
        Commands::Nodes(NodesArgs { command }) => {
            let config = load_config(&cfg_path)?;
            cmd_nodes(command, &cli.output, &config, &cfg_path)
        }
        Commands::Preauthkeys(PreAuthKeysArgs { command }) => {
            let config = load_config(&cfg_path)?;
            cmd_preauthkeys(command, &cli.output, &config, &cfg_path)
        }
        Commands::Routes(RoutesArgs { command }) => {
            let config = load_config(&cfg_path)?;
            cmd_routes(command, &cli.output, &config, &cfg_path)
        }
        Commands::Apikeys(ApiKeysArgs { command }) => {
            let config = load_config(&cfg_path)?;
            cmd_apikeys(command, &cli.output, &config, &cfg_path)
        }
    }
}
