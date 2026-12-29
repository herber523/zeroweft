mod config;
mod hosts;
mod party;
mod share;

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use clap::{Parser, Subcommand};
use rand_core::{OsRng, RngCore};
use zeroweft_core::{
    derive_node_ipv4, derive_node_ipv6, derive_x25519_public_from_ed25519, DelegationCert,
    Identity, NodeCert, NodeId, SignedBlocklist,
};
use zeroweft_net::{
    bind_dual_stack, collect_host_candidates, delete_port_mapping, discover_reflexive_addr,
    probe_relay_latency, query_ipc_snapshot, stun_servers_from_env, try_upnp_port_mapping,
    DhtDiscovery, EndpointCache, MultiDiscovery, NostrDiscovery, PathKind, RelayServer, Tunnel,
    TunnelConfig, TunnelStatusSnapshot, DEFAULT_STUN_TIMEOUT, DEFAULT_UPNP_TIMEOUT,
    MAX_HOST_CANDIDATES,
};
use zeroweft_tun::{RealTun, TunConfig};

use crate::config::{
    check_ipv4_collisions, decode_key32, endpoint_cache_path, load_blocklist, load_config,
    load_delegation, load_node_cert, load_roster_bundle, parse_admin_pubkey, parse_identity,
    parse_network_secret, parse_peers, parse_relay_peers, resolve_addresses, resolve_config_path,
    resolve_listen_port, set_private_permissions,
};

#[derive(Parser)]
#[command(
    name = "zw",
    version,
    about = "zeroweft post-quantum zero-server L3 VPN"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a minimal zero-config node.toml with a single Ed25519 identity
    Init {
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Optional shared discovery encryption secret (64 hex chars; random if omitted)
        #[arg(long)]
        network_secret: Option<String>,
        /// Overwrite an existing configuration file
        #[arg(short, long)]
        force: bool,
    },
    /// Print local NodeID and derived virtual IPv4/IPv6 addresses
    Id {
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Explicitly print network_secret (hidden by default)
        #[arg(long)]
        show_secret: bool,
    },
    /// Add a peer by NodeID (derives X25519 pubkey and virtual IP automatically)
    Add {
        /// Peer Ed25519 NodeID (64 hex chars)
        peer_node_id: String,
        /// Optional friendly peer alias
        #[arg(short, long)]
        name: Option<String>,
        /// Optional static UDP endpoint (ip:port)
        #[arg(short, long)]
        endpoint: Option<SocketAddr>,
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Print a compact zw://v1/<node_id>/<network_secret>/<epoch> invite URI
    Invite {
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Create a one-claim enrollment blob for a new named member (admin only)
        #[arg(long)]
        enroll: Option<String>,
    },
    /// Join a peer using a zw://v1/<node_id>/<network_secret>/<epoch> invite URI (or `-` for stdin)
    Join {
        /// Invite URI produced by `zw invite`, or `-` to read from stdin
        uri: String,
        /// Optional friendly peer alias
        #[arg(short, long)]
        name: Option<String>,
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Generate Ed25519 + X25519 identity keys and print a starter zeroweft.toml snippet
    Keygen,
    /// Start the tunnel (uses default ~/.config/zeroweft/node.toml or ZW_CONFIG)
    Up {
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Append state-transition events (JSONL, metadata only) to this path
        #[arg(long)]
        event_log: Option<PathBuf>,
    },
    /// Summarize an events.jsonl dogfooding log
    Stats {
        /// Path to events.jsonl (default: beside the config file)
        #[arg(long)]
        event_log: Option<PathBuf>,
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Display live tunnel topology and throughput (or static config if offline)
    Status {
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Refresh live tunnel topology and throughput every second until Ctrl-C
    Top {
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Run connectivity, NAT type, relay, UPnP, and IPC diagnostics
    Doctor {
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Manage `.zw.internal` entries in /etc/hosts (delimited block only)
    Hosts {
        #[command(subcommand)]
        action: HostsAction,
    },
    /// Share a local TCP port (`:port`) or single file strictly over the mesh virtual IP
    Share {
        /// Local file path or `:port` (e.g. `:3000`)
        target: String,
        /// Optional bind port on the derived mesh IP (0 = ephemeral)
        #[arg(short, long, default_value_t = 0)]
        port: u16,
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Host a LAN game beacon forwarder with a short-lived party enrollment invite
    Party {
        #[command(subcommand)]
        action: PartyAction,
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
    /// Issue and verify Ed25519 admin-signed node certificates
    Cert {
        #[command(subcommand)]
        action: CertAction,
    },
}

#[derive(Subcommand)]
enum PartyAction {
    /// Generate a short-lived party enrollment URI and forward local LAN UDP beacons unicast
    Host {
        #[arg(long, default_value = "guest")]
        name: String,
        #[arg(long, default_value_t = 4445)]
        udp_port: u16,
        #[arg(long, default_value_t = 240)]
        ttl_mins: u64,
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum HostsAction {
    /// Sync named peers to `<name>.zw.internal` inside the managed hosts block
    Sync {
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Target hosts file path (defaults to /etc/hosts)
        #[arg(long)]
        hosts_file: Option<PathBuf>,
    },
    /// Remove the managed `# BEGIN ZEROWEFT` ... `# END ZEROWEFT` block
    Clean {
        /// Target hosts file path (defaults to /etc/hosts)
        #[arg(long)]
        hosts_file: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum CertAction {
    /// Issue a signed NodeCert for a peer
    Issue {
        /// Admin Ed25519 private key (64 hex chars)
        #[arg(long)]
        admin_key: String,
        /// Target peer NodeID (64 hex chars)
        #[arg(long)]
        node: String,
        /// Short display name (max 32 UTF-8 bytes)
        #[arg(long)]
        name: String,
        /// Certificate validity period in days
        #[arg(long, default_value_t = 30)]
        days: u64,
        /// Output path for the binary signed NodeCert
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Verify a signed NodeCert against the admin public key
    Verify {
        /// Admin Ed25519 public key (64 hex chars)
        #[arg(long)]
        admin_pubkey: String,
        /// Path to the binary signed NodeCert
        #[arg(short, long = "in")]
        input: PathBuf,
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
        Commands::Init {
            config,
            network_secret,
            force,
        } => cmd_init(config, network_secret, force),
        Commands::Id {
            config,
            show_secret,
        } => cmd_id(config, show_secret),
        Commands::Add {
            peer_node_id,
            name,
            endpoint,
            config,
        } => cmd_add(peer_node_id, name, endpoint, config),
        Commands::Invite { config, enroll } => cmd_invite(config, enroll),
        Commands::Join { uri, name, config } => cmd_join(uri, name, config),
        Commands::Keygen => {
            cmd_keygen();
            Ok(())
        }
        Commands::Up { config, event_log } => cmd_up(config, event_log).await,
        Commands::Stats { event_log, config } => cmd_stats(event_log, config),
        Commands::Status { config } => cmd_status(config).await,
        Commands::Top { config } => cmd_top(config).await,
        Commands::Doctor { config } => cmd_doctor(config).await,
        Commands::Hosts { action } => cmd_hosts(action),
        Commands::Share {
            target,
            port,
            config,
        } => cmd_share(target, port, config).await,
        Commands::Party { action } => cmd_party(action).await,
        Commands::Relay { listen } => cmd_relay(listen).await,
        Commands::Blocklist { action } => cmd_blocklist(action),
        Commands::Cert { action } => cmd_cert(action),
    };

    if let Err(err) = result {
        eprintln!("error: {err}");
        process::exit(1);
    }
}

fn cmd_init(
    config: Option<PathBuf>,
    network_secret: Option<String>,
    force: bool,
) -> Result<(), String> {
    let path = resolve_config_path(config)?;
    if path.exists() && !force {
        return Err(format!(
            "config {} already exists (use --force to overwrite)",
            path.display()
        ));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
    }

    let secret = match network_secret {
        Some(hex_str) => decode_key32(&hex_str, "network_secret")?,
        None => {
            let mut s = [0u8; 32];
            OsRng.fill_bytes(&mut s);
            s
        }
    };
    let secret_hex = hex::encode(secret);

    let generated = Identity::generate(&mut OsRng);
    let identity = Identity::from_ed25519_bytes(generated.ed25519_secret_bytes());
    let node_id = identity.node_id();
    let ipv4 = derive_node_ipv4(&node_id);
    let ipv6 = derive_node_ipv6(&node_id);

    let content = format!(
        "[interface]\nprivate_key = \"{}\"\n\n[discovery]\ndht = true\nnostr_relays = [\"wss://relay.damus.io\", \"wss://nos.lol\", \"wss://relay.primal.net\"]\nnetwork_secret = \"{secret_hex}\"\n",
        hex::encode(identity.ed25519_secret_bytes())
    );
    fs::write(&path, content).map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    set_private_permissions(&path)?;

    println!("initialized {}", path.display());
    println!("node_id:        {}", hex::encode(node_id));
    println!("ipv4:           {ipv4}/10");
    println!("ipv6:           {ipv6}/16");
    println!("network_secret: {secret_hex}");
    Ok(())
}

fn cmd_id(config: Option<PathBuf>, show_secret: bool) -> Result<(), String> {
    let path = resolve_config_path(config)?;
    let cfg = load_config(&path)?;
    let identity = parse_identity(&cfg.interface)?;
    let node_id = identity.node_id();
    let ipv4 = derive_node_ipv4(&node_id);
    let ipv6 = derive_node_ipv6(&node_id);

    println!("node_id: {}", hex::encode(node_id));
    println!("ipv4:    {ipv4}");
    println!("ipv6:    {ipv6}");
    if show_secret {
        if let Some(ref secret) = cfg.discovery.network_secret {
            println!("network_secret: {secret}");
        }
    }
    Ok(())
}

fn cmd_add(
    peer_node_id: String,
    name: Option<String>,
    endpoint: Option<SocketAddr>,
    config: Option<PathBuf>,
) -> Result<(), String> {
    let path = resolve_config_path(config)?;
    let node_id = decode_key32(&peer_node_id, "peer_node_id")?;
    if derive_x25519_public_from_ed25519(&node_id).is_none() {
        return Err("peer_node_id is not a valid Ed25519 public key".to_string());
    }
    let normalized = hex::encode(node_id);

    let cfg = load_config(&path)?;
    for existing in &cfg.peer {
        if let Ok(existing_id) = decode_key32(&existing.public_key, "peer.public_key") {
            if existing_id == node_id {
                return Err(format!(
                    "peer {normalized} already exists in {}",
                    path.display()
                ));
            }
        }
    }

    let existing_identity = parse_identity(&cfg.interface)?;
    let local_addrs = resolve_addresses(&cfg.interface, &existing_identity);
    let mut all_peers = parse_peers(&cfg.peer)?;
    let peer_ipv4 = derive_node_ipv4(&node_id);
    all_peers.push(zeroweft_net::PeerSpec {
        node_id,
        x25519_public: derive_x25519_public_from_ed25519(&node_id).unwrap(),
        allowed_ips: vec![ipnet::IpNet::from(std::net::IpAddr::V4(peer_ipv4))],
        endpoint,
        allowed_subnets: Vec::new(),
        acl_rules: Vec::new(),
    });
    check_ipv4_collisions(&local_addrs, &all_peers)?;

    let mut block = format!("\n[[peer]]\npublic_key = \"{normalized}\"\n");
    if let Some(ref alias) = name {
        block.push_str(&format!("name = \"{}\"\n", alias.replace('"', "\\\"")));
    }
    if let Some(ep) = endpoint {
        block.push_str(&format!("endpoint = \"{ep}\"\n"));
    }

    let mut file = OpenOptions::new()
        .append(true)
        .open(&path)
        .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    file.write_all(block.as_bytes())
        .map_err(|e| format!("failed to update {}: {e}", path.display()))?;
    set_private_permissions(&path)?;

    let ipv4 = derive_node_ipv4(&node_id);
    let ipv6 = derive_node_ipv6(&node_id);
    match name {
        Some(alias) => println!("added peer {alias} ({normalized})"),
        None => println!("added peer {normalized}"),
    }
    println!("peer_ipv4: {ipv4}/32");
    println!("peer_ipv6: {ipv6}/128");
    Ok(())
}

const ENROLL_URI_PREFIX: &str = "zw://e/";
const ENROLL_TTL_SECS: u16 = 900;
const ENROLL_FIXED_LEN: usize = 32 + 32 + 4 + 32 + 16 + 8 + 2 + 1 + 64;

fn encode_enroll_uri(
    admin: &NodeId,
    secret: &[u8; 32],
    epoch: u32,
    enroll_key: &[u8; 32],
    delegation: &DelegationCert,
) -> Result<String, String> {
    let ttl_secs = u16::try_from(delegation.expires_at.saturating_sub(delegation.issued_at))
        .map_err(|_| "delegation TTL exceeds u16::MAX seconds".to_string())?;
    let name_bytes = delegation.name.as_bytes();
    let mut raw = Vec::with_capacity(ENROLL_FIXED_LEN + name_bytes.len());
    raw.extend_from_slice(admin);
    raw.extend_from_slice(secret);
    raw.extend_from_slice(&epoch.to_be_bytes());
    raw.extend_from_slice(enroll_key);
    raw.extend_from_slice(&delegation.id);
    raw.extend_from_slice(&delegation.issued_at.to_be_bytes());
    raw.extend_from_slice(&ttl_secs.to_be_bytes());
    raw.push(name_bytes.len() as u8);
    raw.extend_from_slice(name_bytes);
    raw.extend_from_slice(&delegation.admin_sig);
    Ok(format!(
        "{ENROLL_URI_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(raw)
    ))
}

struct DecodedEnroll {
    admin_id: NodeId,
    secret: [u8; 32],
    epoch: u32,
    enroll_key: [u8; 32],
    delegation: DelegationCert,
}

fn decode_enroll_uri(encoded: &str) -> Result<DecodedEnroll, String> {
    let raw = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| "invalid enrollment URI base64".to_string())?;
    if raw.len() < ENROLL_FIXED_LEN {
        return Err("enrollment URI too short".to_string());
    }
    let name_len = raw[126] as usize;
    if name_len > zeroweft_core::MAX_CERT_NAME_LEN || raw.len() != ENROLL_FIXED_LEN + name_len {
        return Err("enrollment URI length mismatch".to_string());
    }
    let admin_id: NodeId = raw[0..32].try_into().unwrap();
    let secret: [u8; 32] = raw[32..64].try_into().unwrap();
    let epoch = u32::from_be_bytes(raw[64..68].try_into().unwrap());
    let enroll_key: [u8; 32] = raw[68..100].try_into().unwrap();
    let id: [u8; 16] = raw[100..116].try_into().unwrap();
    let issued_at = u64::from_be_bytes(raw[116..124].try_into().unwrap());
    let ttl_secs = u16::from_be_bytes(raw[124..126].try_into().unwrap());
    if ttl_secs == 0 {
        return Err("enrollment URI has zero TTL".to_string());
    }
    let name = std::str::from_utf8(&raw[127..127 + name_len])
        .map_err(|_| "enrollment URI name is not valid UTF-8".to_string())?
        .to_string();
    let sig_off = 127 + name_len;
    let admin_sig: [u8; 64] = raw[sig_off..sig_off + 64].try_into().unwrap();
    let enroll_pubkey = Identity::from_ed25519_bytes(enroll_key).node_id();
    let delegation = DelegationCert {
        id,
        enroll_pubkey,
        name,
        issued_at,
        expires_at: issued_at.saturating_add(u64::from(ttl_secs)),
        admin_sig,
    };
    Ok(DecodedEnroll {
        admin_id,
        secret,
        epoch,
        enroll_key,
        delegation,
    })
}

fn cmd_invite_enroll(config: Option<PathBuf>, name: String) -> Result<(), String> {
    let path = resolve_config_path(config)?;
    let cfg = load_config(&path)?;
    let admin = parse_identity(&cfg.interface)?;
    let secret = parse_network_secret(&cfg.discovery)?
        .ok_or_else(|| "no network_secret configured in [discovery]".to_string())?;
    let enroll_identity = Identity::generate(&mut OsRng);
    let mut id = [0u8; 16];
    OsRng.fill_bytes(&mut id);
    let now = unix_now();
    let delegation = DelegationCert::sign(
        &admin,
        id,
        enroll_identity.node_id(),
        name.clone(),
        now,
        now + u64::from(ENROLL_TTL_SECS),
    )
    .map_err(|e| format!("failed to sign delegation: {e}"))?;
    let uri = encode_enroll_uri(
        &admin.node_id(),
        &secret,
        cfg.discovery.network_epoch,
        &enroll_identity.ed25519_secret_bytes(),
        &delegation,
    )?;
    eprintln!("warning: enrollment blob for '{name}' is valid 15 minutes, first claim only; send privately.");
    println!("{uri}");
    Ok(())
}

fn cmd_invite(config: Option<PathBuf>, enroll: Option<String>) -> Result<(), String> {
    if let Some(name) = enroll {
        return cmd_invite_enroll(config, name);
    }
    let path = resolve_config_path(config)?;
    let cfg = load_config(&path)?;
    let identity = parse_identity(&cfg.interface)?;
    let secret = parse_network_secret(&cfg.discovery)?
        .ok_or_else(|| "no network_secret configured in [discovery]".to_string())?;
    let epoch = cfg.discovery.network_epoch;
    eprintln!(
        "warning: this invite URI contains network_secret; avoid shell history, logs, or screenshots (bump network_epoch to rotate)."
    );
    println!(
        "zw://v1/{}/{}/{}",
        hex::encode(identity.node_id()),
        hex::encode(secret),
        epoch
    );
    Ok(())
}

fn cmd_join_enroll(encoded: &str, config: Option<PathBuf>) -> Result<(), String> {
    let DecodedEnroll {
        admin_id,
        secret,
        epoch,
        enroll_key,
        delegation,
    } = decode_enroll_uri(encoded)?;
    if !delegation.verify(&admin_id, unix_now()) {
        return Err("enrollment delegation invalid or expired (15 min window)".to_string());
    }
    let enroll_identity = Identity::from_ed25519_bytes(enroll_key);

    let path = resolve_config_path(config)?;
    if !path.exists() {
        cmd_init(Some(path.clone()), Some(hex::encode(secret)), false)?;
    }
    let cfg = load_config(&path)?;
    let identity = parse_identity(&cfg.interface)?;
    let now = unix_now();
    let issued_at = now.max(delegation.issued_at);
    let expires_at = delegation
        .issued_at
        .saturating_add(zeroweft_core::MAX_DELEGATED_CERT_LIFETIME_SECS);
    let cert = NodeCert::sign(
        &enroll_identity,
        identity.node_id(),
        delegation.name.clone(),
        issued_at,
        expires_at,
    )
    .map_err(|e| format!("failed to self-sign cert: {e}"))?;
    let dir = path.parent().map(|d| d.to_path_buf()).unwrap_or_default();
    let cert_path = dir.join("node-cert.bin");
    let delegation_path = dir.join("delegation.bin");
    fs::write(&cert_path, cert.encode()).map_err(|e| format!("write cert: {e}"))?;
    set_private_permissions(&cert_path)?;
    fs::write(&delegation_path, delegation.encode())
        .map_err(|e| format!("write delegation: {e}"))?;
    set_private_permissions(&delegation_path)?;

    let raw_cfg = fs::read_to_string(&path).map_err(|e| format!("read config: {e}"))?;
    let mut lines: Vec<String> = raw_cfg
        .lines()
        .filter(|l| {
            let t = l.trim_start();
            !t.starts_with("network_secret")
                && !t.starts_with("network_epoch")
                && !t.starts_with("admin_pubkey")
                && !t.starts_with("node_cert_path")
                && !t.starts_with("delegation_path")
        })
        .map(ToString::to_string)
        .collect();
    if let Some(pos) = lines.iter().position(|l| l.trim() == "[discovery]") {
        let fields = [
            format!(
                "delegation_path = {}",
                toml::Value::String(delegation_path.to_string_lossy().into_owned())
            ),
            format!(
                "node_cert_path = {}",
                toml::Value::String(cert_path.to_string_lossy().into_owned())
            ),
            format!("admin_pubkey = \"{}\"", hex::encode(admin_id)),
            format!("network_epoch = {epoch}"),
            format!("network_secret = \"{}\"", hex::encode(secret)),
        ];
        for f in fields {
            lines.insert(pos + 1, f);
        }
    }
    fs::write(&path, format!("{}\n", lines.join("\n")))
        .map_err(|e| format!("write config: {e}"))?;
    set_private_permissions(&path)?;
    println!(
        "enrolled as '{}' (cert valid 7 days, first-claim); run `zw up`",
        delegation.name
    );
    match cmd_add(
        hex::encode(admin_id),
        Some("admin".into()),
        None,
        Some(path),
    ) {
        Ok(()) => Ok(()),
        Err(e) if e.contains("already exists") => Ok(()),
        Err(e) => Err(e),
    }
}

fn cmd_join(uri: String, name: Option<String>, config: Option<PathBuf>) -> Result<(), String> {
    let raw_uri = if uri == "-" {
        let mut buf = String::new();
        std::io::stdin()
            .read_line(&mut buf)
            .map_err(|e| format!("failed to read invite URI from stdin: {e}"))?;
        buf
    } else {
        uri
    };
    if let Some(encoded) = raw_uri.trim().strip_prefix(ENROLL_URI_PREFIX) {
        return cmd_join_enroll(encoded, config);
    }
    let rest = raw_uri.trim().strip_prefix("zw://v1/").ok_or_else(|| {
        "invalid invite URI: expected zw://v1/<node_id>/<secret>/<epoch>".to_string()
    })?;
    let mut parts = rest.split('/');
    let node_hex = parts.next().ok_or("missing node_id in invite URI")?;
    let secret_hex = parts.next().ok_or("missing network_secret in invite URI")?;
    let epoch_str = parts.next().ok_or("missing epoch in invite URI")?;
    if parts.next().is_some() {
        return Err("unexpected trailing segments in invite URI".into());
    }

    let peer_node_id = decode_key32(node_hex, "invite node_id")?;
    if derive_x25519_public_from_ed25519(&peer_node_id).is_none() {
        return Err("invite node_id is not a valid Ed25519 public key".into());
    }
    let secret = decode_key32(secret_hex, "invite network_secret")?;
    let epoch: u32 = epoch_str
        .parse()
        .map_err(|_| format!("invalid epoch '{epoch_str}' in invite URI"))?;

    let path = resolve_config_path(config)?;
    if !path.exists() {
        cmd_init(Some(path.clone()), Some(hex::encode(secret)), false)?;
    }

    // Update/set network_secret and network_epoch inside node.toml while preserving mode 0600.
    let raw =
        fs::read_to_string(&path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let mut doc_lines: Vec<String> = raw
        .lines()
        .filter(|l| {
            let t = l.trim_start();
            !t.starts_with("network_secret") && !t.starts_with("network_epoch")
        })
        .map(ToString::to_string)
        .collect();
    if let Some(pos) = doc_lines.iter().position(|l| l.trim() == "[discovery]") {
        doc_lines.insert(pos + 1, format!("network_epoch = {epoch}"));
        doc_lines.insert(
            pos + 1,
            format!("network_secret = \"{}\"", hex::encode(secret)),
        );
    } else {
        doc_lines.push(String::new());
        doc_lines.push("[discovery]".to_string());
        doc_lines.push("dht = true".to_string());
        doc_lines.push(format!("network_secret = \"{}\"", hex::encode(secret)));
        doc_lines.push(format!("network_epoch = {epoch}"));
    }
    let updated = format!("{}\n", doc_lines.join("\n"));
    fs::write(&path, updated).map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    set_private_permissions(&path)?;

    cmd_add(hex::encode(peer_node_id), name, None, Some(path))
}

fn cmd_keygen() {
    let generated = Identity::generate(&mut OsRng);
    let identity = Identity::from_ed25519_bytes(generated.ed25519_secret_bytes());
    let node_id = identity.node_id();
    let ipv4 = derive_node_ipv4(&node_id);

    println!("# zeroweft minimal config (keep private_key secret!)");
    println!("[interface]");
    println!(
        "private_key = \"{}\"",
        hex::encode(identity.ed25519_secret_bytes())
    );
    println!("# Optional overrides:");
    println!("# address = [\"{ipv4}/10\"]");
    println!("# listen_port = 51877");
    println!("# mtu = 1280");
    println!();
    println!("# Share this NodeID with peers:");
    println!("# public_key = \"{}\"", hex::encode(node_id));
    println!("# derived_ipv4 = \"{ipv4}\"");
    println!();
    println!("[discovery]");
    println!("dht = true");
}

async fn cmd_up(config: Option<PathBuf>, event_log: Option<PathBuf>) -> Result<(), String> {
    let config_path = resolve_config_path(config)?;
    let cfg = load_config(&config_path)?;
    let identity = parse_identity(&cfg.interface)?;
    let addresses = resolve_addresses(&cfg.interface, &identity);
    let listen_port = resolve_listen_port(&cfg.interface);
    let peers = parse_peers(&cfg.peer)?;
    check_ipv4_collisions(&addresses, &peers)?;
    let cache_path = endpoint_cache_path(&config_path);

    let tun = RealTun::create(&TunConfig {
        name: cfg.interface.name.clone(),
        mtu: cfg.interface.mtu,
        addresses,
    })
    .map_err(|e| format!("failed to create TUN device: {e}"))?;

    let socket = bind_dual_stack(listen_port)
        .map_err(|e| format!("failed to bind UDP port {listen_port}: {e}"))?;

    let tun_name = tun.name().unwrap_or_else(|_| "unknown".to_string());
    let local_addr = socket
        .local_addr()
        .map_err(|e| format!("failed to inspect socket address: {e}"))?;

    // Best-effort sync of `.zw.internal` peer names (non-fatal if /etc/hosts is read-only).
    let host_entries = build_host_entries(&cfg.peer);
    if !host_entries.is_empty() {
        let hosts_path = hosts::default_hosts_path();
        match hosts::sync_hosts_block(&hosts_path, &host_entries) {
            Ok(()) => println!(
                "hosts: synced {} .zw.internal entries to {}",
                host_entries.len(),
                hosts_path.display()
            ),
            Err(e) => eprintln!(
                "warning: skipping hosts sync for {} ({e})",
                hosts_path.display()
            ),
        }
    }

    println!(
        "zeroweft up: node_id={} tun={} listen={} mtu={} peers={}",
        hex::encode(identity.node_id()),
        tun_name,
        local_addr,
        cfg.interface.mtu,
        peers.len()
    );

    let admin_pubkey = parse_admin_pubkey(&cfg.discovery)?;
    let node_cert = load_node_cert(&cfg.discovery)?;
    let delegation = load_delegation(&cfg.discovery)?;
    if let (Some(ref admin_pk), Some(ref cert)) = (admin_pubkey, &node_cert) {
        if cert.node_id != identity.node_id() {
            return Err("local node_cert does not match interface NodeID".to_string());
        }
        let valid = match delegation {
            Some(ref d) => cert.verify_delegated(admin_pk, d, unix_now()),
            None => cert.verify(admin_pk, unix_now()),
        };
        if !valid {
            return Err("local node_cert is invalid or expired".to_string());
        }
    }
    let roster = load_roster_bundle(&cfg.discovery)?;

    let mut tunnel_cfg = TunnelConfig::new(identity, peers);
    tunnel_cfg.endpoint_cache_path = Some(cache_path);
    tunnel_cfg.ipc_socket_path = Some(ipc_socket_path(&config_path));
    tunnel_cfg.event_log_path = event_log;
    tunnel_cfg.admin_pubkey = admin_pubkey;
    tunnel_cfg.blocklist = load_blocklist(&cfg.discovery)?;
    tunnel_cfg.node_cert = node_cert;
    tunnel_cfg.delegation = delegation;
    tunnel_cfg.roster = roster;
    tunnel_cfg.relay_url = cfg.discovery.relay_url.clone();
    tunnel_cfg.enable_peer_relay = cfg.discovery.enable_peer_relay;
    tunnel_cfg.relay_peers = parse_relay_peers(&cfg.peer)?;
    tunnel_cfg.accept_routes = cfg.interface.accept_routes;

    let network_secret = parse_network_secret(&cfg.discovery)?;
    let network_epoch = cfg.discovery.network_epoch;
    let mut multi = MultiDiscovery::new();
    if cfg.discovery.dht {
        match DhtDiscovery::new() {
            Ok(mut dht) => {
                if let Some(secret) = network_secret {
                    dht = dht
                        .with_network_secret(secret)
                        .with_network_epoch(network_epoch);
                }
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
        let mut nostr = NostrDiscovery::new(cfg.discovery.nostr_relays.clone());
        if let Some(secret) = network_secret {
            nostr = nostr
                .with_network_secret(secret)
                .with_network_epoch(network_epoch);
        }
        multi.push(nostr);
    }

    if !multi.is_empty() {
        tunnel_cfg.enable_stun = true;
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
            let secret = decode_key32(&key, "key")?;
            let admin = Identity::from_ed25519_bytes(secret);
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
            let secret = decode_key32(&key, "key")?;
            let admin = Identity::from_ed25519_bytes(secret);
            let node_id: NodeId = decode_key32(&node, "node")?;

            let raw =
                fs::read(&input).map_err(|e| format!("failed to read {}: {e}", input.display()))?;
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
            let admin_pubkey: NodeId = decode_key32(&pubkey, "pubkey")?;
            let raw =
                fs::read(&input).map_err(|e| format!("failed to read {}: {e}", input.display()))?;
            let list = SignedBlocklist::decode(&raw)
                .map_err(|e| format!("failed to decode {}: {e}", input.display()))?;
            if !list.verify(&admin_pubkey) {
                return Err("invalid blocklist signature".to_string());
            }
            println!(
                "valid: version={} issued_at={}",
                list.version, list.issued_at
            );
            println!("revoked ({}):", list.revoked_nodes.len());
            for node in list.revoked_nodes {
                println!("  - {}", hex::encode(node));
            }
            Ok(())
        }
    }
}

fn cmd_stats(event_log: Option<PathBuf>, config: Option<PathBuf>) -> Result<(), String> {
    let path = match event_log {
        Some(p) => p,
        None => {
            let config_path = resolve_config_path(config)?;
            config_path
                .parent()
                .map(|d| d.join("events.jsonl"))
                .unwrap_or_else(|| PathBuf::from("events.jsonl"))
        }
    };
    let stats = zeroweft_net::summarize_event_log(&path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if stats.total == 0 {
        println!(
            "no events in {} (run `zw up --event-log {}` first)",
            path.display(),
            path.display()
        );
        return Ok(());
    }
    println!("events: {} total", stats.total);
    for (event, count) in &stats.counts {
        println!("  {event}: {count}");
    }
    let lookups = stats.discovery_ok + stats.discovery_fail;
    if lookups > 0 {
        println!(
            "discovery success: {:.1}% ({}/{})",
            stats.discovery_ok as f64 * 100.0 / lookups as f64,
            stats.discovery_ok,
            lookups
        );
    }
    if let Some(p95) = stats.rtt_p95_ms {
        println!("handshake rtt p95: {p95:.1} ms");
    }
    Ok(())
}

async fn cmd_status(config: Option<PathBuf>) -> Result<(), String> {
    let config_path = resolve_config_path(config)?;
    let cfg = load_config(&config_path)?;
    let sock = ipc_socket_path(&config_path);
    let names = peer_name_map(&cfg.peer);

    if let Ok(snapshot) = query_ipc_snapshot(&sock).await {
        print_live_snapshot(&snapshot, &names);
        return Ok(());
    }

    let identity = parse_identity(&cfg.interface)?;
    let node_id = identity.node_id();
    let addresses = resolve_addresses(&cfg.interface, &identity);
    let listen_port = resolve_listen_port(&cfg.interface);
    let peers = parse_peers(&cfg.peer)?;
    check_ipv4_collisions(&addresses, &peers)?;
    let cache_path = endpoint_cache_path(&config_path);
    let cache = EndpointCache::load(&cache_path).unwrap_or_default();

    println!("status: offline (no IPC socket at {})", sock.display());
    println!("interface:");
    println!("  config:            {}", config_path.display());
    println!("  node_id:           {}", hex::encode(node_id));
    println!("  derived_ipv6:      {}", derive_node_ipv6(&node_id));
    let addrs: Vec<String> = addresses.iter().map(ToString::to_string).collect();
    println!("  address:           {}", addrs.join(", "));
    println!("  listen_port:       {listen_port}");
    println!("  mtu:               {}", cfg.interface.mtu);
    println!("  endpoint_cache:    {}", cache_path.display());

    println!("peers ({}):", peers.len());
    for (file_peer, peer) in cfg.peer.iter().zip(peers.iter()) {
        let allowed: Vec<String> = peer.allowed_ips.iter().map(ToString::to_string).collect();
        let cached = cache.get(&peer.node_id);
        let configured = peer
            .endpoint
            .map_or_else(|| "none".to_string(), |a| a.to_string());
        let cached_str = cached.map_or_else(|| "none".to_string(), |a| a.to_string());
        match file_peer.name {
            Some(ref alias) => println!("  - {alias} ({})", hex::encode(peer.node_id)),
            None => println!("  - {}", hex::encode(peer.node_id)),
        }
        println!("      allowed_ips:   {}", allowed.join(", "));
        println!("      endpoint:      {configured}");
        println!("      cached_ep:     {cached_str}");
    }
    Ok(())
}

async fn cmd_top(config: Option<PathBuf>) -> Result<(), String> {
    let config_path = resolve_config_path(config)?;
    let cfg = load_config(&config_path)?;
    let sock = ipc_socket_path(&config_path);
    let names = peer_name_map(&cfg.peer);
    let mut interval = tokio::time::interval(Duration::from_secs(1));

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = interval.tick() => {
                print!("\x1b[2J\x1b[H");
                match query_ipc_snapshot(&sock).await {
                    Ok(snapshot) => print_live_snapshot(&snapshot, &names),
                    Err(e) => {
                        println!("zeroweft top: waiting for tunnel IPC at {} ({e})", sock.display());
                    }
                }
                let _ = std::io::stdout().flush();
            }
        }
    }
    Ok(())
}

fn ipc_socket_path(config_path: &Path) -> PathBuf {
    let dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    dir.join("zw.sock")
}

fn peer_name_map(peers: &[config::PeerFileConfig]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for p in peers {
        if let Some(ref name) = p.name {
            map.insert(p.public_key.to_ascii_lowercase(), name.clone());
        }
    }
    map
}

fn print_live_snapshot(snapshot: &TunnelStatusSnapshot, names: &HashMap<String, String>) {
    let short_self = snapshot.node_id.get(..12).unwrap_or(&snapshot.node_id);
    let bl = snapshot
        .blocklist_version
        .map_or_else(|| "none".to_string(), |v| format!("v{v}"));
    println!(
        "zeroweft up  node={short_self}  listen={}  uptime={}s  blocklist={bl}",
        snapshot.listen_addr, snapshot.uptime_secs
    );
    println!(
        "{:<22} {:<16} {:<26} {:<9} {:<20} {:<18} LAST RX",
        "PEER", "VIRTUAL IP", "PATH", "RTT", "RATE (TX/RX)", "TOTAL (TX/RX)"
    );
    for p in &snapshot.peers {
        let short_id = p.node_id.get(..8).unwrap_or(&p.node_id);
        let label = match names.get(&p.node_id.to_ascii_lowercase()) {
            Some(name) => format!("{name} ({short_id})"),
            None => short_id.to_string(),
        };
        let vip = p.allowed_ips.first().map_or("-", String::as_str);
        let path = match &p.path {
            PathKind::Direct(addr) => format!("direct ⇄ {addr}"),
            PathKind::Relayed(url) => format!("relayed ⇢ {url}"),
            PathKind::Offline => "offline".to_string(),
        };
        let rtt = p
            .rtt_ms
            .map_or_else(|| "-".to_string(), |ms| format!("{ms:.1}ms"));
        let rate = format!("{}/{}", format_rate(p.tx_bps), format_rate(p.rx_bps));
        let total = format!("{}/{}", format_bytes(p.tx_bytes), format_bytes(p.rx_bytes));
        let last_rx = p
            .last_rx_age_secs
            .map_or_else(|| "never".to_string(), |s| format!("{s}s ago"));
        let suffix = if p.revoked { " [REVOKED]" } else { "" };
        println!(
            "{:<22} {:<16} {:<26} {:<9} {:<20} {:<18} {}{}",
            label, vip, path, rtt, rate, total, last_rx, suffix
        );
    }
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1}GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1}MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1}KiB", b / KIB)
    } else {
        format!("{bytes}B")
    }
}

fn format_rate(bps: u64) -> String {
    format!("{}/s", format_bytes(bps))
}

fn cmd_cert(action: CertAction) -> Result<(), String> {
    match action {
        CertAction::Issue {
            admin_key,
            node,
            name,
            days,
            out,
        } => {
            let secret = decode_key32(&admin_key, "admin-key")?;
            let admin = Identity::from_ed25519_bytes(secret);
            let node_id: NodeId = decode_key32(&node, "node")?;
            let now = unix_now();
            let expires_at = now.saturating_add(days.saturating_mul(86_400));
            let cert = NodeCert::sign(&admin, node_id, name, now, expires_at)
                .map_err(|e| format!("failed to issue cert: {e}"))?;
            fs::write(&out, cert.encode())
                .map_err(|e| format!("failed to write {}: {e}", out.display()))?;
            println!(
                "issued cert for {} ({}) valid until {} -> {}",
                cert.name,
                hex::encode(cert.node_id),
                cert.expires_at,
                out.display()
            );
            Ok(())
        }
        CertAction::Verify {
            admin_pubkey,
            input,
        } => {
            let pubkey: NodeId = decode_key32(&admin_pubkey, "admin-pubkey")?;
            let raw =
                fs::read(&input).map_err(|e| format!("failed to read {}: {e}", input.display()))?;
            let cert = NodeCert::decode(&raw)
                .map_err(|e| format!("failed to decode {}: {e}", input.display()))?;
            if !cert.verify(&pubkey, unix_now()) {
                return Err("invalid or expired node certificate".to_string());
            }
            println!(
                "valid: node_id={} name={} issued_at={} expires_at={}",
                hex::encode(cert.node_id),
                cert.name,
                cert.issued_at,
                cert.expires_at
            );
            Ok(())
        }
    }
}

fn build_host_entries(peers: &[config::PeerFileConfig]) -> Vec<hosts::HostEntry> {
    let mut entries = Vec::new();
    for p in peers {
        let Some(ref name) = p.name else {
            continue;
        };
        if hosts::sanitize_host_label(name).is_none() {
            continue;
        }
        let Ok(node_id) = decode_key32(&p.public_key, "peer.public_key") else {
            continue;
        };
        entries.push(hosts::HostEntry {
            name: name.clone(),
            ipv4: derive_node_ipv4(&node_id),
            ipv6: derive_node_ipv6(&node_id),
        });
    }
    entries
}

fn cmd_hosts(action: HostsAction) -> Result<(), String> {
    match action {
        HostsAction::Sync { config, hosts_file } => {
            let config_path = resolve_config_path(config)?;
            let cfg = load_config(&config_path)?;
            let entries = build_host_entries(&cfg.peer);
            let target = hosts_file.unwrap_or_else(hosts::default_hosts_path);
            hosts::sync_hosts_block(&target, &entries)
                .map_err(|e| format!("failed to sync {}: {e}", target.display()))?;
            println!(
                "synced {} .zw.internal entries to {}",
                entries.len(),
                target.display()
            );
            Ok(())
        }
        HostsAction::Clean { hosts_file } => {
            let target = hosts_file.unwrap_or_else(hosts::default_hosts_path);
            hosts::clean_hosts_block(&target)
                .map_err(|e| format!("failed to clean {}: {e}", target.display()))?;
            println!("cleaned zeroweft hosts block from {}", target.display());
            Ok(())
        }
    }
}

async fn cmd_doctor(config: Option<PathBuf>) -> Result<(), String> {
    println!("zeroweft doctor");
    println!("---------------");

    // 1. Config file existence & Unix 0600 permission check.
    let config_path = resolve_config_path(config)?;
    let cfg_opt = if config_path.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&config_path)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0);
            if mode == 0o600 {
                println!("[ok] config: {} (mode 0600)", config_path.display());
            } else {
                println!(
                    "[warn] config: {} (mode {:04o}; expected 0600)",
                    config_path.display(),
                    mode
                );
            }
        }
        #[cfg(not(unix))]
        {
            println!("[ok] config: {}", config_path.display());
        }
        match load_config(&config_path) {
            Ok(c) => Some(c),
            Err(e) => {
                println!("[fail] config parse: {e}");
                None
            }
        }
    } else {
        println!("[warn] config: {} not found", config_path.display());
        None
    };

    // 2. Local dual-stack UDP bind + STUN NAT heuristic against 2 independent servers.
    let listen_port = cfg_opt
        .as_ref()
        .map(|c| resolve_listen_port(&c.interface))
        .unwrap_or(0);
    match bind_dual_stack(listen_port).or_else(|_| bind_dual_stack(0)) {
        Ok(socket) => {
            let local = socket.local_addr().ok();
            let port = local.map(|a| a.port()).unwrap_or(0);
            println!(
                "[ok] udp bind: {}",
                local.map_or_else(|| "unknown".into(), |a| a.to_string())
            );

            let stun_list = stun_servers_from_env();
            let s1 = stun_list
                .first()
                .map(String::as_str)
                .unwrap_or("stun.l.google.com:19302");
            let s2 = stun_list
                .get(1)
                .map(String::as_str)
                .unwrap_or("stun.cloudflare.com:3478");
            let r1 = discover_reflexive_addr(&socket, &[s1], DEFAULT_STUN_TIMEOUT).await;
            let r2 = if stun_list.len() >= 2 {
                discover_reflexive_addr(&socket, &[s2], DEFAULT_STUN_TIMEOUT).await
            } else {
                None
            };
            match (r1, r2) {
                (Some(a1), Some(a2)) if a1.port() == a2.port() => {
                    println!(
                        "[ok] stun: {s1} -> {a1}, {s2} -> {a2} (Cone NAT / hole-punch friendly)"
                    );
                }
                (Some(a1), Some(a2)) => {
                    println!(
                        "[warn] stun: {s1} -> {a1}, {s2} -> {a2} (Symmetric NAT / relay recommended)"
                    );
                }
                (Some(a1), None) if stun_list.len() == 1 => {
                    println!("[ok] stun: {s1} -> {a1}");
                }
                (Some(a1), None) => {
                    println!("[warn] stun: {s1} -> {a1}, {s2} -> timeout (NAT type inconclusive)");
                }
                (None, Some(a2)) => {
                    println!("[warn] stun: {s1} -> timeout, {s2} -> {a2} (NAT type inconclusive)");
                }
                (None, None) => {
                    println!("[warn] stun: both servers timed out (UDP blocked or offline)");
                }
            }

            // 4. Local host NIC candidates + UPnP IGD gateway presence check.
            let candidates = collect_host_candidates(port, MAX_HOST_CANDIDATES);
            if candidates.is_empty() {
                println!("[warn] host candidates: none found");
            } else {
                println!(
                    "[ok] host candidates ({}): {:?}",
                    candidates.len(),
                    candidates
                );
            }
            if let Some(lease) = try_upnp_port_mapping(port, DEFAULT_UPNP_TIMEOUT).await {
                println!("[ok] upnp igd: mapped external {}", lease.external_addr);
                delete_port_mapping(&lease, DEFAULT_UPNP_TIMEOUT).await;
            } else {
                println!("[info] upnp igd: no gateway mapping available");
            }
        }
        Err(e) => {
            println!("[fail] udp bind: {e}");
        }
    }

    // 3. Nostr relay TCP/WSS reachability & connect latency.
    if let Some(ref cfg) = cfg_opt {
        if cfg.discovery.nostr_relays.is_empty() {
            println!("[info] nostr relays: none configured");
        } else {
            for relay in &cfg.discovery.nostr_relays {
                match probe_relay_latency(relay, Duration::from_secs(4)).await {
                    Ok(elapsed) => {
                        println!(
                            "[ok] relay {relay}: connected in {} ms",
                            elapsed.as_millis()
                        );
                    }
                    Err(e) => {
                        println!("[warn] relay {relay}: {e}");
                    }
                }
            }
        }
    }

    // 4b. Clock skew: certs and handshake replay guards assume roughly
    // synced clocks. Report local time and the largest peer offset seen
    // in events.jsonl (recorded by the tunnel as `clock_skew` events).
    {
        let now = unix_now();
        let events_path = config_path
            .parent()
            .map(|d| d.join("events.jsonl"))
            .unwrap_or_else(|| PathBuf::from("events.jsonl"));
        match zeroweft_net::summarize_event_log(&events_path)
            .ok()
            .and_then(|st| st.max_clock_skew_secs)
        {
            Some(skew) if skew.abs() > 120 => {
                println!(
                    "[warn] clock: local unix time {now}; a peer's clock differs by {skew}s (certs tolerate ±300s; sync NTP on both machines)"
                );
            }
            Some(skew) => {
                println!("[ok] clock: local unix time {now}; largest peer offset {skew}s");
            }
            None => {
                println!(
                    "[info] clock: local unix time {now}; no peer offset recorded yet (certs tolerate ±300s)"
                );
            }
        }
    }

    // 5. Live IPC socket reachability and connected peer summary.
    let sock = ipc_socket_path(&config_path);
    match query_ipc_snapshot(&sock).await {
        Ok(snapshot) => {
            let established = snapshot
                .peers
                .iter()
                .filter(|p| !matches!(p.path, PathKind::Offline))
                .count();
            println!(
                "[ok] ipc: {} (uptime={}s, peers={}/{})",
                sock.display(),
                snapshot.uptime_secs,
                established,
                snapshot.peers.len()
            );
        }
        Err(_) => {
            println!(
                "[info] ipc: offline (no tunnel running at {})",
                sock.display()
            );
        }
    }

    Ok(())
}

async fn cmd_share(target: String, port: u16, config: Option<PathBuf>) -> Result<(), String> {
    let config_path = resolve_config_path(config)?;
    let cfg = load_config(&config_path)?;
    let identity = parse_identity(&cfg.interface)?;
    let bind_ip = derive_node_ipv4(&identity.node_id());
    share::run_share(target, bind_ip, port, cfg.interface.name).await
}

async fn cmd_party(action: PartyAction) -> Result<(), String> {
    match action {
        PartyAction::Host {
            name,
            udp_port,
            ttl_mins,
            config,
        } => {
            let config_path = resolve_config_path(config)?;
            let cfg = load_config(&config_path)?;
            let admin = parse_identity(&cfg.interface)?;
            let secret = parse_network_secret(&cfg.discovery)?
                .ok_or_else(|| "no network_secret configured in [discovery]".to_string())?;
            let enroll_identity = Identity::generate(&mut OsRng);
            let mut id = [0u8; 16];
            OsRng.fill_bytes(&mut id);
            let now = unix_now();
            let ttl_secs = ttl_mins.saturating_mul(60).min(u64::from(u16::MAX)).max(60);
            let delegation = DelegationCert::sign(
                &admin,
                id,
                enroll_identity.node_id(),
                name.clone(),
                now,
                now + ttl_secs,
            )
            .map_err(|e| format!("failed to sign party delegation: {e}"))?;
            let uri = encode_enroll_uri(
                &admin.node_id(),
                &secret,
                cfg.discovery.network_epoch,
                &enroll_identity.ed25519_secret_bytes(),
                &delegation,
            )?;
            println!("party invite ({name}, ttl={}s): {uri}", ttl_secs);
            let peer_ips: Vec<std::net::Ipv4Addr> = parse_peers(&cfg.peer)?
                .into_iter()
                .map(|p| derive_node_ipv4(&p.node_id))
                .collect();
            party::run_beacon_forwarder(peer_ips, udp_port).await
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
