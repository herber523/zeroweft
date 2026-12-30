pub mod admin;
pub mod node;
pub mod runtime;
pub mod service;

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use clap::Subcommand;
use rand_core::{OsRng, RngCore};
use zeroweft_core::{derive_node_ipv4, derive_node_ipv6, DelegationCert, Identity, NodeId};

use crate::config::{
    decode_key32, load_config, parse_identity, parse_network_secret, parse_peers,
    resolve_config_path, PeerFileConfig,
};
use crate::{hosts, party, share};

pub(crate) const ENROLL_URI_PREFIX: &str = "zw://e/";
pub(crate) const ENROLL_TTL_SECS: u16 = 900;
const ENROLL_FIXED_LEN: usize = 32 + 32 + 4 + 32 + 16 + 8 + 2 + 1 + 64;

#[derive(Subcommand)]
pub enum PartyAction {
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
pub enum HostsAction {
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
pub enum EpochAction {
    /// Rotate the network secret itself (fresh random key, epoch + 1) and
    /// write an admin-signed bundle to distribute to current members only
    Rotate {
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Output path for the signed epoch bundle (default: `epoch-<n>.bundle`
        /// beside the config; contains the new network_secret, mode 0600)
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Path to file containing the separate admin Ed25519 private key
        /// (or `-` for stdin); required when `admin_pubkey` is not this node
        #[arg(long)]
        admin_key_file: Option<PathBuf>,
    },
    /// Apply an admin-signed epoch bundle: update network_secret/epoch in
    /// config (restart `zw up` afterwards to switch discovery)
    Apply {
        /// Signed epoch bundle produced by `zw epoch rotate`
        bundle: PathBuf,
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub enum CertAction {
    /// Issue a signed NodeCert for a peer
    Issue {
        /// Admin Ed25519 private key (64 hex chars; deprecated, prefer --admin-key-file)
        #[arg(long)]
        admin_key: Option<String>,
        /// Path to file containing admin Ed25519 private key (or `-` for stdin)
        #[arg(long)]
        admin_key_file: Option<PathBuf>,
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
pub enum ServiceAction {
    /// Install a systemd unit (Linux) or launchd plist (macOS) for `zw up`
    Install {
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Install per-user service unit instead of system-wide
        #[arg(long)]
        user: bool,
    },
    /// Remove the installed systemd unit or launchd plist
    Uninstall {
        /// Remove per-user service unit instead of system-wide
        #[arg(long)]
        user: bool,
    },
}

#[derive(Subcommand)]
pub enum RosterAction {
    /// Build and sign paged roster files (`meta.bin`, `p0.bin`, ...) with optional routes/ACLs
    Build {
        /// Path to file containing admin Ed25519 private key (or `-` for stdin)
        #[arg(long)]
        key_file: PathBuf,
        /// Monotonic roster version
        #[arg(long)]
        version: u64,
        /// Peer spec: `<node_id_hex>[:<name>[:routes=c1,c2][:acls=r1,r2]]` (repeatable)
        #[arg(long = "peer", required = true)]
        peers: Vec<String>,
        /// Output directory for `meta.bin` and `pN.bin`
        #[arg(short, long)]
        out: PathBuf,
    },
}

#[derive(Subcommand)]
pub enum BlocklistAction {
    /// Create a signed v1 empty blocklist
    Init {
        /// Admin Ed25519 private key (64 hex chars; deprecated, prefer --key-file)
        #[arg(short, long)]
        key: Option<String>,
        /// Path to file containing admin Ed25519 private key (or `-` for stdin)
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Output path for the binary signed blocklist
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Add a revoked NodeID, bump the version monotonically, and re-sign
    Revoke {
        /// Admin Ed25519 private key (64 hex chars; deprecated, prefer --key-file)
        #[arg(short, long)]
        key: Option<String>,
        /// Path to file containing admin Ed25519 private key (or `-` for stdin)
        #[arg(long)]
        key_file: Option<PathBuf>,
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

pub(crate) struct DecodedEnroll {
    pub admin_id: NodeId,
    pub secret: [u8; 32],
    pub epoch: u32,
    pub enroll_key: [u8; 32],
    pub delegation: DelegationCert,
}

pub(crate) fn encode_enroll_uri(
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

pub(crate) fn decode_enroll_uri(encoded: &str) -> Result<DecodedEnroll, String> {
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

pub(crate) fn ipc_socket_path(config_path: &Path) -> PathBuf {
    let dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    dir.join("zw.sock")
}

pub(crate) fn build_host_entries(peers: &[PeerFileConfig]) -> Vec<hosts::HostEntry> {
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

pub fn cmd_hosts(action: HostsAction) -> Result<(), String> {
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

pub async fn cmd_share(target: String, port: u16, config: Option<PathBuf>) -> Result<(), String> {
    let config_path = resolve_config_path(config)?;
    let cfg = load_config(&config_path)?;
    let identity = parse_identity(&cfg.interface)?;
    let bind_ip = derive_node_ipv4(&identity.node_id());
    share::run_share(target, bind_ip, port, cfg.interface.name).await
}

pub async fn cmd_party(action: PartyAction) -> Result<(), String> {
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

/// Writes secret material to a new file with mode `0600`, refusing to
/// overwrite (or follow a symlink at) an existing path.
pub(crate) fn write_private_file_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            format!(
                "{} already exists; refusing to overwrite secret material",
                path.display()
            )
        } else {
            format!("failed to create {}: {e}", path.display())
        }
    })?;
    file.write_all(bytes)
        .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    crate::config::set_private_permissions(path)
}

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
