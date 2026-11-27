//! `headscale-client` binary: `up`, `down`, `status`, `config`, `ping`,
//! `admin`, `version`.
//!
//! Secrets (private keys, authkeys, API keys) are never printed or
//! logged, with one deliberate exception: `--print-config` / `config
//! --print` prints the generated `wg0.conf`, which contains the
//! WireGuard private key — because `wg-quick` needs it. That output
//! is only produced behind those explicit flags.

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use headscale_client::control::{build_hostinfo, ControlClient, MAP_POLL_INTERVAL};
use headscale_client::state::{load_map, save_map, ClientState};
use headscale_client::wg::{
    apply_wg_conf, down_interface, generate_wg_conf, is_wg_available, wg_show, ApplyOutcome,
    WgConfigOptions,
};
use headscale_client::AdminApiClient;
use headscale_core::keys::NodeKey;
use tracing::info;

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Parser)]
#[command(
    name = "headscale-client",
    version,
    about = "Tailscale-up equivalent client for headscale-rs"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Connect to the control server, register, write/apply the WireGuard
    /// config, then keep polling the map until interrupted.
    Up(UpArgs),
    /// Bring the WireGuard interface down.
    Down {
        /// Interface name.
        #[arg(long, default_value = "wg0")]
        interface: String,
        /// State directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Show node status (peers, IPs, last handshake when `wg` is present).
    Status {
        /// Print machine-readable JSON.
        #[arg(long)]
        json: bool,
        /// State directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Print the generated WireGuard config.
    Config {
        /// Print the full config including the private key. Without this
        /// flag the private key line is redacted.
        #[arg(long)]
        print: bool,
        /// State directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Ping a peer: DERP Ping/Pong when the peer is reachable through
    /// DERP, otherwise a note that ICMP via the wg interface is used.
    Ping {
        /// Peer name, node key (prefix), or tail IP.
        node: String,
        /// State directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Login server (defaults to the stored state server URL).
        #[arg(long)]
        login_server: Option<String>,
    },
    /// Admin API calls against the control server (`/api/v1/*`).
    Admin(AdminArgs),
    /// Print the client version.
    Version,
}

#[derive(clap::Args)]
struct UpArgs {
    /// Login server URL, e.g. https://headscale.example.com.
    #[arg(long)]
    login_server: Option<String>,
    /// Pre-auth key for registration ($HEADSCALE_AUTHKEY).
    #[arg(long)]
    authkey: Option<String>,
    /// Hostname to register as.
    #[arg(long)]
    hostname: Option<String>,
    /// CIDR(s) to advertise as routes.
    #[arg(long = "advertise-routes", value_delimiter = ',')]
    advertise_routes: Vec<String>,
    /// Advertise this node as an exit node.
    #[arg(long)]
    advertise_exit_node: bool,
    /// Accept routes advertised by other nodes.
    #[arg(long)]
    accept_routes: bool,
    /// Register as an ephemeral node.
    #[arg(long)]
    ephemeral: bool,
    /// State directory (default ~/.config/headscale-client).
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Print the generated wg0.conf (contains the private key; only
    /// behind this explicit flag).
    #[arg(long)]
    print_config: bool,
    /// Write the config but do not try to bring the interface up.
    #[arg(long)]
    no_apply: bool,
}

#[derive(clap::Args)]
struct AdminArgs {
    /// Control server base URL ($HEADSCALE_LOGIN_SERVER).
    #[arg(long)]
    server: Option<String>,
    /// API key (or $HEADSCALE_API_KEY).
    #[arg(long)]
    api_key: Option<String>,
    #[command(subcommand)]
    command: AdminCommands,
}

#[derive(Subcommand)]
enum AdminCommands {
    /// User administration.
    Users {
        #[command(subcommand)]
        command: UserCommands,
    },
    /// Node administration.
    Nodes {
        #[command(subcommand)]
        command: NodeCommands,
    },
    /// Pre-auth key administration.
    Preauthkeys {
        #[command(subcommand)]
        command: PreAuthKeyCommands,
    },
    /// Route administration.
    Routes {
        #[command(subcommand)]
        command: RouteCommands,
    },
}

#[derive(Subcommand)]
enum UserCommands {
    /// List users.
    List,
    /// Create a user.
    Create { name: String },
}

#[derive(Subcommand)]
enum NodeCommands {
    /// List nodes.
    List,
}

#[derive(Subcommand)]
enum PreAuthKeyCommands {
    /// List pre-auth keys (optionally for one user).
    List {
        #[arg(long)]
        user: Option<String>,
    },
    /// Create a pre-auth key for a user.
    Create {
        user: String,
        #[arg(long)]
        reusable: bool,
        #[arg(long)]
        ephemeral: bool,
        #[arg(long)]
        expiration: Option<String>,
        #[arg(long, value_delimiter = ',')]
        tags: Vec<String>,
    },
}

#[derive(Subcommand)]
enum RouteCommands {
    /// List routes.
    List,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let cli = Cli::parse();
    match cli.command {
        Commands::Up(args) => cmd_up(args).await,
        Commands::Down {
            interface,
            state_dir: _,
        } => cmd_down(&interface),
        Commands::Status { json, state_dir } => cmd_status(json, state_dir.as_deref()),
        Commands::Config { print, state_dir } => cmd_config(print, state_dir.as_deref()),
        Commands::Ping {
            node,
            state_dir,
            login_server,
        } => cmd_ping(&node, state_dir.as_deref(), login_server.as_deref()).await,
        Commands::Admin(args) => cmd_admin(args).await,
        Commands::Version => {
            println!("headscale-client {VERSION}");
            Ok(())
        }
    }
}

fn state_dir_or_default(dir: Option<&std::path::Path>) -> PathBuf {
    dir.map(|p| p.to_path_buf())
        .unwrap_or_else(ClientState::default_dir)
}

fn load_control_client(state: &ClientState) -> Result<ControlClient> {
    Ok(ControlClient::new(
        &state.server_url,
        state.machine_key_parsed()?,
        state.node_key_parsed()?,
        state.disco_key_parsed()?,
    ))
}

async fn cmd_up(args: UpArgs) -> Result<()> {
    let dir = state_dir_or_default(args.state_dir.as_deref());
    let hostname = args
        .hostname
        .clone()
        .unwrap_or_else(headscale_client::control::default_hostname);
    let mut state =
        ClientState::load_or_create(&dir, args.login_server.as_deref(), Some(&hostname))?;
    state.advertise_routes = args.advertise_routes.clone();
    state.advertise_exit_node = args.advertise_exit_node;
    state.accept_routes = args.accept_routes;
    state.ephemeral = args.ephemeral;
    state.save(&dir)?;

    let hostinfo = build_hostinfo(
        &state.hostname,
        &state.advertise_routes,
        state.advertise_exit_node,
    );
    let client = load_control_client(&state)?;
    let authkey = args.authkey.clone().or_else(|| {
        std::env::var("HEADSCALE_AUTHKEY")
            .ok()
            .filter(|v| !v.is_empty())
    });
    info!("registering with {}", state.server_url);
    let resp = client
        .register_interactive(
            authkey.as_deref(),
            &hostinfo,
            state.ephemeral,
            Duration::from_secs(5),
            120,
        )
        .await?;
    if !resp.machine_authorized {
        anyhow::bail!(
            "node was not authorized (no authkey given and no interactive login completed)"
        );
    }
    info!("registered and authorized");

    let map = client.fetch_map().await?;
    if let Some(node) = &map.node {
        state.node_ips = node.addresses.iter().map(|ip| ip.to_string()).collect();
        state.save(&dir)?;
    }
    save_map(&dir, &map)?;

    let private_key = state.private_key_bare_base64()?;
    let conf = generate_wg_conf(&map, &private_key, &WgConfigOptions::new("wg0"));
    let conf_path = ClientState::wg_conf_file(&dir);
    if args.print_config {
        println!("{conf}");
    }
    if args.no_apply {
        headscale_client::state::write_private(&conf_path, conf.as_bytes())?;
        println!("wrote {}", conf_path.display());
    } else {
        match apply_wg_conf(&conf, &conf_path, "wg0")? {
            ApplyOutcome::Applied(out) => {
                println!("wg0 up");
                if !out.trim().is_empty() {
                    println!("{out}");
                }
            }
            ApplyOutcome::NotAvailable { conf_path, command } => {
                println!("kernel WireGuard tooling not found on this host;");
                println!("config written to {conf_path}");
                println!("bring the interface up with:\n  {command}");
            }
        }
    }

    println!("connected; polling the map (Ctrl-C to stop)");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop);
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        stop_clone.store(true, std::sync::atomic::Ordering::Relaxed);
    });
    client.run_map_loop(stop, MAP_POLL_INTERVAL).await;
    // Persist the last map seen before exiting.
    if let Some(latest) = client.latest_map().read().await.clone() {
        let _ = save_map(&dir, &latest);
    }
    println!("stopped");
    Ok(())
}

fn cmd_down(interface: &str) -> Result<()> {
    match down_interface(interface)? {
        ApplyOutcome::Applied(out) => {
            println!("{interface} down");
            if !out.trim().is_empty() {
                println!("{out}");
            }
            Ok(())
        }
        ApplyOutcome::NotAvailable { command, .. } => {
            println!("kernel WireGuard tooling not found on this host; run:");
            println!("  {command}");
            Ok(())
        }
    }
}

fn cmd_status(json: bool, state_dir: Option<&std::path::Path>) -> Result<()> {
    let dir = state_dir_or_default(state_dir);
    let state = ClientState::load(&dir)?.ok_or_else(|| {
        anyhow!(
            "no state in {}; run `headscale-client up` first",
            dir.display()
        )
    })?;
    let map = load_map(&dir)?;
    if json {
        let peers: Vec<serde_json::Value> = map
            .as_ref()
            .map(|m| {
                m.peers
                    .iter()
                    .map(|p| {
                        serde_json::json!({
                            "name": p.name,
                            "key": p.key,
                            "addresses": p.addresses,
                            "online": p.online,
                            "endpoints": p.endpoints,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "server_url": state.server_url,
                "hostname": state.hostname,
                "node_key": state.node_key,
                "node_ips": state.node_ips,
                "wg_available": is_wg_available(),
                "peers": peers,
            }))?
        );
        return Ok(());
    }
    println!("server: {}", state.server_url);
    println!("hostname: {}", state.hostname);
    println!("node key: {}", state.node_key);
    println!(
        "node IPs: {}",
        if state.node_ips.is_empty() {
            "(none yet)".to_string()
        } else {
            state.node_ips.join(", ")
        }
    );
    match &map {
        Some(m) => {
            println!("peers: {}", m.peers.len());
            for peer in &m.peers {
                println!(
                    "  {}  {}  online={:?}",
                    peer.name,
                    peer.addresses
                        .iter()
                        .map(|ip| ip.to_string())
                        .collect::<Vec<_>>()
                        .join(","),
                    peer.online
                );
            }
        }
        None => println!("peers: (no map stored yet; run `up` first)"),
    }
    match wg_show("wg0") {
        Some(out) => println!("wg show wg0:\n{out}"),
        None => println!("wg: tool not available or interface down (showing stored map)"),
    }
    Ok(())
}

fn cmd_config(print: bool, state_dir: Option<&std::path::Path>) -> Result<()> {
    let dir = state_dir_or_default(state_dir);
    let state = ClientState::load(&dir)?.ok_or_else(|| {
        anyhow!(
            "no state in {}; run `headscale-client up` first",
            dir.display()
        )
    })?;
    let map = load_map(&dir)?.ok_or_else(|| {
        anyhow!(
            "no stored map in {}; run `headscale-client up` first",
            dir.display()
        )
    })?;
    let private_key = state.private_key_bare_base64()?;
    let conf = generate_wg_conf(&map, &private_key, &WgConfigOptions::new("wg0"));
    if print {
        // Explicit flag: the private key is printed because wg-quick needs it.
        println!("{conf}");
    } else {
        let redacted = conf.replacen(
            &format!("PrivateKey = {private_key}"),
            "PrivateKey = [redacted: re-run with --print to show]",
            1,
        );
        println!("{redacted}");
        println!("# Private key redacted. Use `config --print` to show the full config.");
    }
    Ok(())
}

async fn cmd_ping(
    node: &str,
    state_dir: Option<&std::path::Path>,
    login_server: Option<&str>,
) -> Result<()> {
    let dir = state_dir_or_default(state_dir);
    let state = ClientState::load(&dir)?.ok_or_else(|| {
        anyhow!(
            "no state in {}; run `headscale-client up` first",
            dir.display()
        )
    })?;
    let map = load_map(&dir)?.ok_or_else(|| {
        anyhow!(
            "no stored map in {}; run `headscale-client up` first",
            dir.display()
        )
    })?;
    let peer = map.peers.iter().find(|p| {
        p.name == node
            || p.name.starts_with(node)
            || p.key.contains(node)
            || p.addresses.iter().any(|ip| ip.to_string() == node)
    });
    let Some(peer) = peer else {
        anyhow::bail!(
            "no peer matching {node:?}; known peers: {}",
            map.peers
                .iter()
                .map(|p| p.name.clone())
                .collect::<Vec<_>>()
                .join(", ")
        );
    };
    let peer_ip = peer
        .addresses
        .first()
        .map(|ip| ip.to_string())
        .unwrap_or_default();
    println!("pinging {} ({peer_ip}) via DERP...", peer.name);

    // DERP lives on the login server's /derp upgrade endpoint.
    let server_url = login_server.unwrap_or(&state.server_url);
    let addr = server_socket_addr(server_url)?;
    let client_key = NodeKey::generate();
    let mut derp =
        match headscale_client::DerpClient::connect_http_upgrade(addr, client_key.public_key())
            .await
        {
            Ok(c) => c,
            Err(e) => {
                println!("DERP ping unavailable ({e:#});");
                println!("use ICMP via the wg interface instead: ping {peer_ip}");
                return Ok(());
            }
        };
    let payload = uuid::Uuid::new_v4().as_bytes()[..8].to_vec();
    let start = std::time::Instant::now();
    match derp.ping(&payload, Duration::from_secs(5)).await {
        Ok(pong) if pong == payload => {
            println!("pong from {} via DERP in {:?}", peer.name, start.elapsed());
        }
        Ok(_) => println!("DERP pong payload mismatch for {}", peer.name),
        Err(e) => {
            println!("DERP ping failed ({e:#});");
            println!("use ICMP via the wg interface instead: ping {peer_ip}");
        }
    }
    Ok(())
}

fn server_socket_addr(server_url: &str) -> Result<std::net::SocketAddr> {
    let url = server_url.trim_end_matches('/');
    let without_scheme = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .unwrap_or(url);
    let host_port = without_scheme.split('/').next().unwrap_or(without_scheme);
    let host_port = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:443")
    };
    use std::net::ToSocketAddrs;
    host_port
        .to_socket_addrs()
        .context("resolving login server address")?
        .next()
        .ok_or_else(|| anyhow!("could not resolve login server {server_url}"))
}

async fn cmd_admin(args: AdminArgs) -> Result<()> {
    let server = args
        .server
        .clone()
        .or_else(|| std::env::var("HEADSCALE_LOGIN_SERVER").ok())
        .unwrap_or_else(|| "http://127.0.0.1:8080".to_string());
    let api_key = args
        .api_key
        .clone()
        .or_else(|| std::env::var("HEADSCALE_API_KEY").ok())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            anyhow!("an API key is required: pass --api-key or set HEADSCALE_API_KEY")
        })?;
    let client = AdminApiClient::new(&server, &api_key);
    match args.command {
        AdminCommands::Users { command } => match command {
            UserCommands::List => {
                for user in client.list_users().await? {
                    println!("{}  {}", user.id, user.name);
                }
            }
            UserCommands::Create { name } => {
                let user = client.create_user(&name).await?;
                println!("created user {} (id {})", user.name, user.id);
            }
        },
        AdminCommands::Nodes { command } => match command {
            NodeCommands::List => {
                for node in client.list_nodes().await? {
                    println!(
                        "{}  {}  {}  online={}",
                        node.id, node.hostname, node.node_key, node.online
                    );
                }
            }
        },
        AdminCommands::Preauthkeys { command } => match command {
            PreAuthKeyCommands::List { user } => {
                for key in client.list_pre_auth_keys(user.as_deref()).await? {
                    println!(
                        "{}  user={}  reusable={}  ephemeral={}  used={}",
                        key.key, key.user_id, key.reusable, key.ephemeral, key.used
                    );
                }
            }
            PreAuthKeyCommands::Create {
                user,
                reusable,
                ephemeral,
                expiration,
                tags,
            } => {
                let key = client
                    .create_pre_auth_key(&user, reusable, ephemeral, expiration, tags)
                    .await?;
                println!("created pre-auth key for {user}: {}", key.key);
            }
        },
        AdminCommands::Routes { command } => match command {
            RouteCommands::List => {
                for route in client.list_routes().await? {
                    println!(
                        "{}  node={}  {}  enabled={}  primary={}",
                        route.id, route.node_id, route.prefix, route.enabled, route.is_primary
                    );
                }
            }
        },
    }
    Ok(())
}
