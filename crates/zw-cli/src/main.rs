mod config;

use std::fs;
use std::path::PathBuf;
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use rand_core::OsRng;
use zeroweft_core::{Identity, NodeId, SignedBlocklist};
use zeroweft_net::{
    bind_dual_stack, DhtDiscovery, EndpointCache, MultiDiscovery, NostrDiscovery, RelayServer,
    Tunnel, TunnelConfig,
};
use zeroweft_tun::{RealTun, TunConfig};

use crate::config::{
    endpoint_cache_path, load_blocklist, load_config, parse_admin_pubkey, parse_identity,
    parse_peers,
};

#[derive(Parser)]
#[command(name = "zw", version, about = "zeroweft post-quantum zero-server L3 VPN")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate Ed25519 + X25519 identity keys and print a starter zeroweft.toml snippet
    Keygen,
    /// Start the tunnel using the given zeroweft.toml configuration
    Up {
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Display interface identity, configured peers, and cached endpoints
    Status {
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Run a zero-knowledge WebSocket blind relay server keyed by 32-byte NodeID
    Relay {
        #[arg(short, long, default_value = "0.0.0.0:51878")]
        listen: String,
    },
    /// Manage Ed25519 admin-signed revocation blocklists
    Blocklist {
        #[command(subcommand)]
        action: BlocklistAction,
    },
}

#[derive(Subcommand)]
enum BlocklistAction {
    /// Create a signed v1 empty blocklist
    Init {
        /// Admin Ed25519 private key (64 hex chars)
        #[arg(short, long)]
        key: String,
        /// Output path for the binary signed blocklist
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Add a revoked NodeID, bump the version monotonically, and re-sign
    Revoke {
        /// Admin Ed25519 private key (64 hex chars)
        #[arg(short, long)]
        key: String,
        /// Existing signed blocklist path
        #[arg(short, long = "in")]
        input: PathBuf,
        /// Revoked peer NodeID (64 hex chars)
        #[arg(short, long)]
        node: String,
        /// Output path (defaults to overwriting --in)
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Verify the blocklist signature and print its version and revoked NodeIDs
    Verify {
        /// Admin Ed25519 public key (64 hex chars)
        #[arg(short, long)]
        pubkey: String,
        /// Signed blocklist path
        #[arg(short, long = "in")]
        input: PathBuf,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Keygen => {
            cmd_keygen();
            Ok(())
        }
        Commands::Up { config } => cmd_up(config).await,
        Commands::Status { config } => cmd_status(config),
        Commands::Relay { listen } => cmd_relay(listen).await,
        Commands::Blocklist { action } => cmd_blocklist(action),
    };

    if let Err(err) = result {
        eprintln!("error: {err}");
        process::exit(1);
    }
}

fn cmd_keygen() {
    let identity = Identity::generate(&mut OsRng);
    println!("# zeroweft configuration (keep private keys secret!)");
    println!("[interface]");
    println!(
        "private_key = \"{}\"",
        hex::encode(identity.ed25519_secret_bytes())
    );
    println!(
        "x25519_private_key = \"{}\"",
        hex::encode(identity.x25519_secret_bytes())
    );
    println!("address = [\"10.77.0.1/24\"]");
    println!("listen_port = 51877");
    println!("mtu = 1280");
    println!();
    println!("# Share these public keys with peers:");
    println!("# public_key = \"{}\"", hex::encode(identity.node_id()));
    println!(
        "# x25519_public_key = \"{}\"",
        hex::encode(identity.x25519_public())
    );
    println!();
    println!("# Example peer entry:");
    println!("# [[peer]]");
    println!("# public_key = \"<peer-ed25519-pubkey-hex>\"");
    println!("# x25519_public_key = \"<peer-x25519-pubkey-hex>\"");
    println!("# allowed_ips = [\"10.77.0.2/32\"]");
    println!("# endpoint = \"203.0.113.10:51877\"");
    println!();
    println!("# Optional discovery & fallback:");
    println!("# [discovery]");
    println!("# dht = true");
    println!("# nostr_relays = [\"wss://relay.damus.io\"]");
    println!("# relay_url = \"ws://203.0.113.20:51878\"");
    println!("# admin_pubkey = \"<admin-ed25519-pubkey-hex>\"");
    println!("# blocklist_path = \"blocklist.bin\"");
}

async fn cmd_up(config_path: PathBuf) -> Result<(), String> {
    let cfg = load_config(&config_path)?;
    let identity = parse_identity(&cfg.interface)?;
    let peers = parse_peers(&cfg.peer)?;
    let cache_path = endpoint_cache_path(&config_path);

    let tun = RealTun::create(&TunConfig {
        name: cfg.interface.name.clone(),
        mtu: cfg.interface.mtu,
        addresses: cfg.interface.address.clone(),
    })
    .map_err(|e| format!("failed to create TUN device: {e}"))?;

    let socket = bind_dual_stack(cfg.interface.listen_port)
        .map_err(|e| format!("failed to bind UDP port {}: {e}", cfg.interface.listen_port))?;

    let tun_name = tun.name().unwrap_or_else(|_| "unknown".to_string());
    let local_addr = socket
        .local_addr()
        .map_err(|e| format!("failed to inspect socket address: {e}"))?;

    println!(
        "zeroweft up: node_id={} tun={} listen={} mtu={} peers={}",
        hex::encode(identity.node_id()),
        tun_name,
        local_addr,
        cfg.interface.mtu,
        peers.len()
    );

    let mut tunnel_cfg = TunnelConfig::new(identity, peers);
    tunnel_cfg.endpoint_cache_path = Some(cache_path);
    tunnel_cfg.admin_pubkey = parse_admin_pubkey(&cfg.discovery)?;
    tunnel_cfg.blocklist = load_blocklist(&cfg.discovery)?;
    tunnel_cfg.relay_url = cfg.discovery.relay_url.clone();

    let mut multi = MultiDiscovery::new();
    if cfg.discovery.dht {
        match DhtDiscovery::new() {
            Ok(dht) => {
                println!("discovery: Mainline DHT (BEP 44) enabled");
                multi.push(dht);
            }
            Err(e) => {
                eprintln!("warning: DHT discovery unavailable ({e}), continuing without DHT");
            }
        }
    }
    if !cfg.discovery.nostr_relays.is_empty() {
        println!(
            "discovery: Nostr relays enabled ({})",
            cfg.discovery.nostr_relays.len()
        );
        multi.push(NostrDiscovery::new(cfg.discovery.nostr_relays.clone()));
    }

    if !multi.is_empty() {
        let mut tunnel = Tunnel::with_discovery(tun, socket, tunnel_cfg, multi);
        tunnel
            .run(async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await
            .map_err(|e| format!("tunnel exited with error: {e}"))?;
    } else {
        let mut tunnel = Tunnel::new(tun, socket, tunnel_cfg);
        tunnel
            .run(async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await
            .map_err(|e| format!("tunnel exited with error: {e}"))?;
    }

    println!("zeroweft shut down cleanly.");
    Ok(())
}

async fn cmd_relay(listen: String) -> Result<(), String> {
    let server = RelayServer::bind(&listen)
        .await
        .map_err(|e| format!("failed to bind relay on {listen}: {e}"))?;
    let local = server
        .local_addr()
        .map_err(|e| format!("failed to inspect relay addr: {e}"))?;
    println!("zeroweft blind relay listening on ws://{local}");
    server
        .run(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .map_err(|e| format!("relay exited with error: {e}"))?;
    Ok(())
}

fn cmd_blocklist(action: BlocklistAction) -> Result<(), String> {
    match action {
        BlocklistAction::Init { key, out } => {
            let secret = decode_hex32(&key, "key")?;
            let admin = Identity::from_bytes(secret, [0u8; 32]);
            let now = unix_now();
            let list = SignedBlocklist::sign(&admin, 1, now, Vec::new());
            fs::write(&out, list.encode())
                .map_err(|e| format!("failed to write {}: {e}", out.display()))?;
            println!(
                "initialized signed blocklist v1 at {} (admin={})",
                out.display(),
                hex::encode(admin.node_id())
            );
            Ok(())
        }
        BlocklistAction::Revoke {
            key,
            input,
            node,
            out,
        } => {
            let secret = decode_hex32(&key, "key")?;
            let admin = Identity::from_bytes(secret, [0u8; 32]);
            let node_id: NodeId = decode_hex32(&node, "node")?;

            let raw = fs::read(&input)
                .map_err(|e| format!("failed to read {}: {e}", input.display()))?;
            let current = SignedBlocklist::decode(&raw)
                .map_err(|e| format!("failed to decode {}: {e}", input.display()))?;
            if !current.verify(&admin.node_id()) {
                return Err("existing blocklist signature does not match --key".to_string());
            }

            let mut revoked = current.revoked_nodes;
            if !revoked.contains(&node_id) {
                revoked.push(node_id);
            }
            let next_version = current.version + 1;
            let updated = SignedBlocklist::sign(&admin, next_version, unix_now(), revoked);
            let target = out.unwrap_or(input);
            fs::write(&target, updated.encode())
                .map_err(|e| format!("failed to write {}: {e}", target.display()))?;
            println!(
                "revoked {} -> blocklist v{} written to {}",
                hex::encode(node_id),
                updated.version,
                target.display()
            );
            Ok(())
        }
        BlocklistAction::Verify { pubkey, input } => {
            let admin_pubkey: NodeId = decode_hex32(&pubkey, "pubkey")?;
            let raw = fs::read(&input)
                .map_err(|e| format!("failed to read {}: {e}", input.display()))?;
            let list = SignedBlocklist::decode(&raw)
                .map_err(|e| format!("failed to decode {}: {e}", input.display()))?;
            if !list.verify(&admin_pubkey) {
                return Err("invalid blocklist signature".to_string());
            }
            println!("valid: version={} issued_at={}", list.version, list.issued_at);
            println!("revoked ({}):", list.revoked_nodes.len());
            for node in list.revoked_nodes {
                println!("  - {}", hex::encode(node));
            }
            Ok(())
        }
    }
}

fn cmd_status(config_path: PathBuf) -> Result<(), String> {
    let cfg = load_config(&config_path)?;
    let identity = parse_identity(&cfg.interface)?;
    let peers = parse_peers(&cfg.peer)?;
    let cache_path = endpoint_cache_path(&config_path);
    let cache = EndpointCache::load(&cache_path).unwrap_or_default();

    println!("interface:");
    println!("  node_id:           {}", hex::encode(identity.node_id()));
    println!(
        "  x25519_public_key: {}",
        hex::encode(identity.x25519_public())
    );
    let addrs: Vec<String> = cfg.interface.address.iter().map(ToString::to_string).collect();
    println!("  address:           {}", addrs.join(", "));
    println!("  listen_port:       {}", cfg.interface.listen_port);
    println!("  mtu:               {}", cfg.interface.mtu);
    println!("  endpoint_cache:    {}", cache_path.display());

    println!("peers ({}):", peers.len());
    for peer in peers {
        let allowed: Vec<String> = peer.allowed_ips.iter().map(ToString::to_string).collect();
        let cached = cache.get(&peer.node_id);
        let configured = peer
            .endpoint
            .map_or_else(|| "none".to_string(), |a| a.to_string());
        let cached_str = cached.map_or_else(|| "none".to_string(), |a| a.to_string());
        println!("  - {}", hex::encode(peer.node_id));
        println!("      allowed_ips:   {}", allowed.join(", "));
        println!("      endpoint:      {configured}");
        println!("      cached_ep:     {cached_str}");
    }
    Ok(())
}

fn decode_hex32(value: &str, field: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(value.trim()).map_err(|e| format!("invalid hex in {field}: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{field} must be exactly 32 bytes (64 hex chars)"))
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
