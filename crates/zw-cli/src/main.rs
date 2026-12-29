mod config;

use std::path::PathBuf;
use std::process;

use clap::{Parser, Subcommand};
use rand_core::OsRng;
use zeroweft_core::Identity;
use zeroweft_net::{bind_dual_stack, DhtDiscovery, EndpointCache, Tunnel, TunnelConfig};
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

    if cfg.discovery.dht {
        match DhtDiscovery::new() {
            Ok(dht) => {
                println!("discovery: Mainline DHT (BEP 44) enabled");
                let mut tunnel = Tunnel::with_discovery(tun, socket, tunnel_cfg, dht);
                tunnel
                    .run(async {
                        let _ = tokio::signal::ctrl_c().await;
                    })
                    .await
                    .map_err(|e| format!("tunnel exited with error: {e}"))?;
            }
            Err(e) => {
                eprintln!("warning: DHT discovery unavailable ({e}), continuing without DHT");
                let mut tunnel = Tunnel::new(tun, socket, tunnel_cfg);
                tunnel
                    .run(async {
                        let _ = tokio::signal::ctrl_c().await;
                    })
                    .await
                    .map_err(|e| format!("tunnel exited with error: {e}"))?;
            }
        }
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
