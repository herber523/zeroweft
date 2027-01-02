use std::env;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::Deserialize;
use zeroize::Zeroize;
use zeroweft_core::{
    derive_node_ipv4, derive_node_ipv6, derive_x25519_public_from_ed25519, DelegationCert,
    Identity, NodeCert, NodeId, RosterMeta, RosterPage, SignedBlocklist,
};
use zeroweft_net::{short_node_id, AclRule, PeerSpec, DEFAULT_NETWORK_EPOCH};
use zeroweft_tun::DEFAULT_MTU;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    pub interface: InterfaceConfig,
    #[serde(default)]
    pub peer: Vec<PeerFileConfig>,
    #[serde(default)]
    pub discovery: DiscoveryConfig,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryConfig {
    #[serde(default)]
    pub dht: bool,
    #[serde(default)]
    pub nostr_relays: Vec<String>,
    pub network_secret: Option<String>,
    #[serde(default = "default_network_epoch")]
    pub network_epoch: u32,
    pub relay_url: Option<String>,
    #[serde(default)]
    pub relay_urls: Vec<String>,
    #[serde(default)]
    pub enable_peer_relay: bool,
    pub admin_pubkey: Option<String>,
    pub blocklist_path: Option<PathBuf>,
    /// Refuse new handshakes when the latest blocklist is older than this
    /// many seconds (default 7 days; `0` disables the staleness check).
    #[serde(default = "default_max_blocklist_age_secs")]
    pub max_blocklist_age_secs: u64,
    pub node_cert_path: Option<PathBuf>,
    pub delegation_path: Option<PathBuf>,
    pub roster_path: Option<PathBuf>,
}

impl std::fmt::Debug for DiscoveryConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiscoveryConfig")
            .field("dht", &self.dht)
            .field("nostr_relays", &self.nostr_relays)
            .field(
                "network_secret",
                &self.network_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("network_epoch", &self.network_epoch)
            .field("relay_url", &self.relay_url)
            .field("relay_urls", &self.relay_urls)
            .field("enable_peer_relay", &self.enable_peer_relay)
            .field("admin_pubkey", &self.admin_pubkey)
            .field("blocklist_path", &self.blocklist_path)
            .field("max_blocklist_age_secs", &self.max_blocklist_age_secs)
            .field("node_cert_path", &self.node_cert_path)
            .field("delegation_path", &self.delegation_path)
            .field("roster_path", &self.roster_path)
            .finish()
    }
}

impl Drop for DiscoveryConfig {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.network_secret {
            s.zeroize();
        }
    }
}

/// Manual `Default` so a missing `[discovery]` section gets the same
/// field defaults as an empty one (derived `Default` would zero them).
impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            dht: false,
            nostr_relays: Vec::new(),
            network_secret: None,
            network_epoch: default_network_epoch(),
            relay_url: None,
            relay_urls: Vec::new(),
            enable_peer_relay: false,
            admin_pubkey: None,
            blocklist_path: None,
            max_blocklist_age_secs: default_max_blocklist_age_secs(),
            node_cert_path: None,
            delegation_path: None,
            roster_path: None,
        }
    }
}

impl DiscoveryConfig {
    /// Merges legacy `relay_url` and `relay_urls`, preserving order, deduplicating,
    /// and capping at `zeroweft_core::MAX_RELAY_URLS` (4).
    pub fn effective_relay_urls(&self) -> Vec<String> {
        let mut out = Vec::new();
        for url in self.relay_url.iter().chain(self.relay_urls.iter()) {
            let trimmed = url.trim();
            if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
                if out.len() >= zeroweft_core::MAX_RELAY_URLS {
                    break;
                }
                out.push(trimmed.to_string());
            }
        }
        out
    }
}

fn default_network_epoch() -> u32 {
    DEFAULT_NETWORK_EPOCH
}

/// Default `discovery.max_blocklist_age_secs`: 7 days.
pub const DEFAULT_MAX_BLOCKLIST_AGE_SECS: u64 = 604_800;

fn default_max_blocklist_age_secs() -> u64 {
    DEFAULT_MAX_BLOCKLIST_AGE_SECS
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceConfig {
    pub name: Option<String>,
    pub private_key: String,
    pub x25519_private_key: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_addresses")]
    pub address: Option<Vec<IpNet>>,
    pub listen_port: Option<u16>,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default)]
    pub accept_routes: bool,
    /// Enable the built-in Split-DNS (`*.zw.internal`) responder (defaults to `true`).
    #[serde(default)]
    pub dns: Option<bool>,
    /// Override the Split-DNS UDP listen address (defaults to `<local_virtual_ipv4>:53`).
    #[serde(default)]
    pub dns_listen: Option<SocketAddr>,
    #[serde(default)]
    pub advertise_exit_node: bool,
    #[serde(default)]
    pub exit_node: Option<String>,
}

impl std::fmt::Debug for InterfaceConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InterfaceConfig")
            .field("name", &self.name)
            .field("private_key", &"<redacted>")
            .field(
                "x25519_private_key",
                &self.x25519_private_key.as_ref().map(|_| "<redacted>"),
            )
            .field("address", &self.address)
            .field("listen_port", &self.listen_port)
            .field("mtu", &self.mtu)
            .field("accept_routes", &self.accept_routes)
            .field("dns", &self.dns)
            .field("dns_listen", &self.dns_listen)
            .field("advertise_exit_node", &self.advertise_exit_node)
            .field("exit_node", &self.exit_node)
            .finish()
    }
}

impl Drop for InterfaceConfig {
    fn drop(&mut self) {
        self.private_key.zeroize();
        if let Some(ref mut s) = self.x25519_private_key {
            s.zeroize();
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerFileConfig {
    pub public_key: String,
    pub name: Option<String>,
    pub x25519_public_key: Option<String>,
    pub allowed_ips: Option<Vec<IpNet>>,
    pub endpoint: Option<SocketAddr>,
    pub relay_peer: Option<String>,
    #[serde(default)]
    pub allowed_subnets: Vec<IpNet>,
    #[serde(default)]
    pub acl_rules: Vec<AclRule>,
}

/// Render `s` as a TOML basic string (quoted and escaped), via `toml_edit`
/// serialization.
///
/// This is the ONLY way string values (paths, names, keys) may be spliced
/// into hand-built TOML text. Interpolating a raw value between quotes
/// breaks on Windows paths (`C:\Users\...` — TOML parses `\U` as an
/// invalid unicode escape) and lets quotes/newlines inject extra config.
/// That bug class has bitten twice; do not hand-quote TOML strings.
pub(crate) fn toml_string(s: &str) -> String {
    toml_edit::Value::from(s).to_string()
}

fn default_mtu() -> u16 {
    DEFAULT_MTU
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMany {
    One(IpNet),
    Many(Vec<IpNet>),
}

fn deserialize_optional_addresses<'de, D>(deserializer: D) -> Result<Option<Vec<IpNet>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<OneOrMany>::deserialize(deserializer)?;
    Ok(opt.map(|v| match v {
        OneOrMany::One(a) => vec![a],
        OneOrMany::Many(v) => v,
    }))
}

/// Resolves config path: explicit `--config` > `ZW_CONFIG` env var > `$HOME/.config/zeroweft/node.toml`.
pub fn resolve_config_path(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        return Ok(p);
    }
    if let Ok(env_path) = env::var("ZW_CONFIG") {
        if !env_path.trim().is_empty() {
            return Ok(PathBuf::from(env_path));
        }
    }
    let home = env::var_os("HOME")
        .ok_or_else(|| "cannot determine default config path: $HOME is not set".to_string())?;
    Ok(PathBuf::from(home)
        .join(".config")
        .join("zeroweft")
        .join("node.toml"))
}

/// Resolve the config path, load it, and parse the node identity —
/// the opening triple of most commands.
pub fn load_node_config(
    config: Option<PathBuf>,
) -> Result<(PathBuf, FileConfig, Identity), String> {
    let path = resolve_config_path(config)?;
    let cfg = load_config(&path)?;
    let identity = parse_identity(&cfg.interface)?;
    Ok((path, cfg, identity))
}

pub fn load_config(path: &Path) -> Result<FileConfig, String> {
    check_config_permissions(path)?;
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read config {}: {e}", path.display()))?;
    toml::from_str::<FileConfig>(&raw)
        .map_err(|e| format!("failed to parse config {}: {e}", path.display()))
}

/// Ensures a config file containing private key material is not readable/writable by group or others.
#[cfg(unix)]
pub fn check_config_permissions(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let meta =
        fs::metadata(path).map_err(|e| format!("failed to stat config {}: {e}", path.display()))?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "insecure permissions {:o} on {}: run `chmod 600 {}`",
            mode,
            path.display(),
            path.display()
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn check_config_permissions(_path: &Path) -> Result<(), String> {
    Ok(())
}

/// Restricts a config file to owner read/write (`0600`) on Unix systems.
#[cfg(unix)]
pub fn set_private_permissions(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("failed to set mode 0600 on {}: {e}", path.display()))
}

#[cfg(not(unix))]
pub fn set_private_permissions(_path: &Path) -> Result<(), String> {
    Ok(())
}

/// Create `path`'s parent directory if it has a non-empty one.
pub fn ensure_parent_dir(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
    }
    Ok(())
}

/// Write `bytes` to `path` (truncating), with a uniform error message.
/// Use [`write_private_file`] for secret material.
pub fn write_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    fs::write(path, bytes).map_err(|e| format!("failed to write {}: {e}", path.display()))
}

/// Write secret material to `path` and restrict it to mode `0600`.
/// This replaces the open-coded `fs::write` + `set_private_permissions`
/// pair that was repeated at every config/secret write site.
pub fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    write_file(path, bytes)?;
    set_private_permissions(path)
}

pub fn parse_identity(iface: &InterfaceConfig) -> Result<Identity, String> {
    let ed = decode_key32(&iface.private_key, "interface.private_key")?;
    match iface.x25519_private_key {
        Some(ref x_hex) => {
            let x = decode_key32(x_hex, "interface.x25519_private_key")?;
            Ok(Identity::from_bytes(ed, x))
        }
        None => Ok(Identity::from_ed25519_bytes(ed)),
    }
}

pub fn resolve_addresses(iface: &InterfaceConfig, identity: &Identity) -> Vec<IpNet> {
    if let Some(ref addrs) = iface.address {
        return addrs.clone();
    }
    let node_id = identity.node_id();
    let ipv4 = derive_node_ipv4(&node_id);
    let ipv6 = derive_node_ipv6(&node_id);
    vec![
        IpNet::V4(Ipv4Net::new(ipv4, 10).expect("valid /10")),
        IpNet::V6(Ipv6Net::new(ipv6, 16).expect("valid /16")),
    ]
}

pub fn resolve_listen_port(iface: &InterfaceConfig) -> u16 {
    iface.listen_port.unwrap_or(0)
}

pub fn parse_peers(peers: &[PeerFileConfig]) -> Result<Vec<PeerSpec>, String> {
    peers
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let node_id = decode_key32(&p.public_key, &format!("peer[{i}].public_key"))?;
            let x25519_public = match p.x25519_public_key {
                Some(ref x_hex) => decode_key32(x_hex, &format!("peer[{i}].x25519_public_key"))?,
                None => derive_x25519_public_from_ed25519(&node_id).ok_or_else(|| {
                    format!("peer[{i}].public_key is not a valid Ed25519 public key")
                })?,
            };
            let allowed_ips = p.allowed_ips.clone().unwrap_or_else(|| {
                let ipv4 = derive_node_ipv4(&node_id);
                let ipv6 = derive_node_ipv6(&node_id);
                vec![IpNet::from(IpAddr::V4(ipv4)), IpNet::from(IpAddr::V6(ipv6))]
            });
            Ok(PeerSpec {
                node_id,
                x25519_public,
                allowed_ips,
                endpoint: p.endpoint,
                allowed_subnets: p.allowed_subnets.clone(),
                acl_rules: p.acl_rules.clone(),
            })
        })
        .collect()
}

pub fn parse_relay_peers(
    peers: &[PeerFileConfig],
) -> Result<std::collections::HashMap<NodeId, NodeId>, String> {
    let mut map = std::collections::HashMap::new();
    for (i, p) in peers.iter().enumerate() {
        if let Some(ref relay_hex) = p.relay_peer {
            let peer_id = decode_key32(&p.public_key, &format!("peer[{i}].public_key"))?;
            let relay_id = decode_key32(relay_hex, &format!("peer[{i}].relay_peer"))?;
            map.insert(peer_id, relay_id);
        }
    }
    Ok(map)
}

/// Resolves an `exit_node` selector (peer alias `name` or 64-char hex `NodeID`)
/// against the configured peers.
pub fn resolve_exit_node(
    selector: &str,
    file_peers: &[PeerFileConfig],
    peers: &[PeerSpec],
) -> Result<NodeId, String> {
    let target = selector.trim();
    if target.is_empty() {
        return Err("exit_node must not be empty".to_string());
    }
    if let Some(fp) = file_peers
        .iter()
        .find(|p| p.name.as_deref() == Some(target))
    {
        return decode_key32(&fp.public_key, "exit_node");
    }
    let node_id = decode_key32(target, "exit_node")
        .map_err(|_| format!("unknown exit_node peer '{target}': expected a configured peer name or 64-char hex NodeID"))?;
    if !peers.iter().any(|p| p.node_id == node_id) {
        return Err(format!(
            "exit_node {} is not in configured [[peer]] entries",
            short_node_id(&node_id)
        ));
    }
    Ok(node_id)
}

pub fn parse_admin_pubkey(cfg: &DiscoveryConfig) -> Result<Option<NodeId>, String> {
    match cfg.admin_pubkey {
        Some(ref hex_key) => Ok(Some(decode_key32(hex_key, "discovery.admin_pubkey")?)),
        None => Ok(None),
    }
}

pub fn parse_network_secret(cfg: &DiscoveryConfig) -> Result<Option<[u8; 32]>, String> {
    match cfg.network_secret {
        Some(ref hex_key) => Ok(Some(decode_key32(hex_key, "discovery.network_secret")?)),
        None => Ok(None),
    }
}

pub fn load_blocklist(cfg: &DiscoveryConfig) -> Result<Option<SignedBlocklist>, String> {
    let Some(ref path) = cfg.blocklist_path else {
        return Ok(None);
    };
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!("failed to read blocklist {}: {e}", path.display()));
        }
    };
    let list = SignedBlocklist::decode(&bytes)
        .map_err(|e| format!("failed to decode blocklist {}: {e}", path.display()))?;
    Ok(Some(list))
}

pub fn load_node_cert(cfg: &DiscoveryConfig) -> Result<Option<NodeCert>, String> {
    let Some(ref path) = cfg.node_cert_path else {
        return Ok(None);
    };
    let bytes =
        fs::read(path).map_err(|e| format!("failed to read node_cert {}: {e}", path.display()))?;
    let cert = NodeCert::decode(&bytes)
        .map_err(|e| format!("failed to decode node_cert {}: {e}", path.display()))?;
    Ok(Some(cert))
}

pub fn load_delegation(cfg: &DiscoveryConfig) -> Result<Option<DelegationCert>, String> {
    let Some(ref path) = cfg.delegation_path else {
        return Ok(None);
    };
    let bytes =
        fs::read(path).map_err(|e| format!("failed to read delegation {}: {e}", path.display()))?;
    let delegation = DelegationCert::decode(&bytes)
        .map_err(|e| format!("failed to decode delegation {}: {e}", path.display()))?;
    Ok(Some(delegation))
}

/// Loads a signed roster bundle encoded as:
/// `[meta_len: u16 BE][meta][page_count: u16 BE]([page_len: u16 BE][page])*`.
pub fn load_roster_bundle(
    cfg: &DiscoveryConfig,
) -> Result<Option<(RosterMeta, Vec<RosterPage>)>, String> {
    let Some(ref path) = cfg.roster_path else {
        return Ok(None);
    };
    let bytes =
        fs::read(path).map_err(|e| format!("failed to read roster {}: {e}", path.display()))?;
    if bytes.len() < 4 {
        return Err(format!("roster bundle {} is truncated", path.display()));
    }
    let meta_len = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    let mut off = 2;
    if off + meta_len + 2 > bytes.len() {
        return Err(format!(
            "roster bundle {} has invalid meta_len",
            path.display()
        ));
    }
    let meta = RosterMeta::decode(&bytes[off..off + meta_len])
        .map_err(|e| format!("failed to decode roster meta: {e}"))?;
    off += meta_len;
    let page_count = u16::from_be_bytes([bytes[off], bytes[off + 1]]) as usize;
    off += 2;
    let mut pages = Vec::with_capacity(page_count);
    for _ in 0..page_count {
        if off + 2 > bytes.len() {
            return Err(format!("roster bundle {} truncated page", path.display()));
        }
        let plen = u16::from_be_bytes([bytes[off], bytes[off + 1]]) as usize;
        off += 2;
        if off + plen > bytes.len() {
            return Err(format!(
                "roster bundle {} truncated page body",
                path.display()
            ));
        }
        let page = RosterPage::decode(&bytes[off..off + plen])
            .map_err(|e| format!("failed to decode roster page: {e}"))?;
        off += plen;
        pages.push(page);
    }
    Ok(Some((meta, pages)))
}

pub fn endpoint_cache_path(config_path: &Path) -> PathBuf {
    config_path.with_extension("endpoints")
}

pub fn decode_key32(value: &str, field: &str) -> Result<[u8; 32], String> {
    zeroweft_net::decode_hex_array(value.trim()).map_err(|e| match e {
        zeroweft_net::HexArrayError::InvalidHex(e) => format!("invalid hex in {field}: {e}"),
        zeroweft_net::HexArrayError::WrongLength { .. } => {
            format!("{field} must be exactly 32 bytes (64 hex chars)")
        }
    })
}

/// Checks whether any two distinct peers (or a peer and the local interface) map to
/// the same IPv4 address (especially in the deterministic `100.64.0.0/10` range).
pub fn check_ipv4_collisions(local_addrs: &[IpNet], peers: &[PeerSpec]) -> Result<(), String> {
    use std::collections::HashMap;
    let mut seen: HashMap<std::net::Ipv4Addr, String> = HashMap::new();

    for addr in local_addrs {
        if let IpNet::V4(v4) = addr {
            seen.insert(v4.addr(), "local interface".to_string());
        }
    }

    for peer in peers {
        let label = format!("peer {}", short_node_id(&peer.node_id));
        for net in &peer.allowed_ips {
            if let IpNet::V4(v4) = net {
                let ip = v4.addr();
                if let Some(prev) = seen.get(&ip) {
                    if prev != &label {
                        return Err(format!(
                            "IPv4 collision detected on {ip} between {prev} and {label}: \
                             override `allowed_ips` explicitly in node.toml or use IPv6 ULA (fd7a::/16)"
                        ));
                    }
                } else {
                    seen.insert(ip, label.clone());
                }
            }
        }
    }
    Ok(())
}

/// Fresh, empty temp directory for unit tests, unique to this process
/// and `name`. Any previous contents are removed.
#[cfg(test)]
pub(crate) fn test_temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("zeroweft-test-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroweft_core::Identity;

    #[test]
    fn detects_ipv4_collision_between_local_and_peer() {
        let id = Identity::generate(&mut rand_core::OsRng);
        let shared_ip: std::net::Ipv4Addr = "100.77.10.5".parse().unwrap();
        let local = vec![IpNet::V4(Ipv4Net::new(shared_ip, 10).unwrap())];
        let peers = vec![PeerSpec {
            node_id: id.node_id(),
            x25519_public: id.x25519_public(),
            allowed_ips: vec![IpNet::from(IpAddr::V4(shared_ip))],
            endpoint: None,
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }];
        let err = check_ipv4_collisions(&local, &peers).unwrap_err();
        assert!(err.contains("IPv4 collision"));
        assert!(err.contains("allowed_ips"));
        assert!(err.contains("fd7a::/16"));
    }

    #[test]
    fn detects_ipv4_collision_between_two_peers() {
        let id_a = Identity::generate(&mut rand_core::OsRng);
        let id_b = Identity::generate(&mut rand_core::OsRng);
        let shared_ip: std::net::Ipv4Addr = "100.88.1.9".parse().unwrap();
        let local = vec![IpNet::V4("100.64.0.1/10".parse().unwrap())];
        let peers = vec![
            PeerSpec {
                node_id: id_a.node_id(),
                x25519_public: id_a.x25519_public(),
                allowed_ips: vec![IpNet::from(IpAddr::V4(shared_ip))],
                endpoint: None,
                allowed_subnets: Vec::new(),
                acl_rules: Vec::new(),
            },
            PeerSpec {
                node_id: id_b.node_id(),
                x25519_public: id_b.x25519_public(),
                allowed_ips: vec![IpNet::from(IpAddr::V4(shared_ip))],
                endpoint: None,
                allowed_subnets: Vec::new(),
                acl_rules: Vec::new(),
            },
        ];
        assert!(check_ipv4_collisions(&local, &peers).is_err());
    }

    #[test]
    fn max_blocklist_age_defaults_to_seven_days_and_zero_disables() {
        let key = hex::encode([0x11u8; 32]);
        let defaulted: FileConfig = toml::from_str(&format!(
            "[interface]\nprivate_key = {}\n",
            toml_string(&key)
        ))
        .unwrap();
        assert_eq!(
            defaulted.discovery.max_blocklist_age_secs,
            DEFAULT_MAX_BLOCKLIST_AGE_SECS
        );
        assert_eq!(DEFAULT_MAX_BLOCKLIST_AGE_SECS, 604_800);

        let disabled: FileConfig = toml::from_str(&format!(
            "[interface]\nprivate_key = {}\n[discovery]\nmax_blocklist_age_secs = 0\n",
            toml_string(&key)
        ))
        .unwrap();
        assert_eq!(disabled.discovery.max_blocklist_age_secs, 0);
    }

    #[test]
    fn deny_unknown_fields_rejects_typos_in_all_sections() {
        let key = hex::encode([0x11u8; 32]);

        let top_level = format!(
            "[interface]\nprivate_key = {}\n[bogus]\nfoo = 1\n",
            toml_string(&key)
        );
        assert!(toml::from_str::<FileConfig>(&top_level).is_err());

        let iface = format!(
            "[interface]\nprivate_key = {}\nlistn_port = 51877\n",
            toml_string(&key)
        );
        assert!(toml::from_str::<FileConfig>(&iface).is_err());

        let discovery = format!(
            "[interface]\nprivate_key = {}\n[discovery]\nunknown_key = true\n",
            toml_string(&key)
        );
        assert!(toml::from_str::<FileConfig>(&discovery).is_err());

        let peer = format!(
            "[interface]\nprivate_key = {}\n[[peer]]\npublic_key = {}\nendpont = \"127.0.0.1:1234\"\n",
            toml_string(&key),
            toml_string(&key)
        );
        assert!(toml::from_str::<FileConfig>(&peer).is_err());
    }

    #[test]
    fn interface_dns_fields_are_optional_and_backwards_compatible() {
        let key = hex::encode([0x11u8; 32]);
        let minimal: FileConfig = toml::from_str(&format!(
            "[interface]\nprivate_key = {}\n",
            toml_string(&key)
        ))
        .unwrap();
        assert_eq!(minimal.interface.dns, None);
        assert_eq!(minimal.interface.dns_listen, None);

        let configured: FileConfig = toml::from_str(&format!(
            "[interface]\nprivate_key = {}\ndns = false\ndns_listen = \"127.0.0.1:5353\"\n",
            toml_string(&key)
        ))
        .unwrap();
        assert_eq!(configured.interface.dns, Some(false));
        assert_eq!(
            configured.interface.dns_listen,
            Some("127.0.0.1:5353".parse().unwrap())
        );
    }

    #[test]
    fn toml_string_round_trips_windows_paths_and_special_chars() {
        // Regression: a Windows path spliced raw into TOML between quotes
        // fails to parse (`\U` is an invalid unicode escape). This bit the
        // doctor tests on Windows CI; toml_string must round-trip it.
        let key = hex::encode([0x11u8; 32]);
        for raw_path in [
            r"C:\Users\RUNNER~1\AppData\Local\Temp\zw-doctor\blocklist.bin",
            r#"C:\Users\a "quoted" dir\blocklist.bin"#,
            "/tmp/my \"dir\" [1]\nnode-cert.bin",
        ] {
            let raw = format!(
                "[interface]\nprivate_key = {}\n[discovery]\nblocklist_path = {}\n",
                toml_string(&key),
                toml_string(raw_path)
            );
            let parsed: FileConfig = toml::from_str(&raw)
                .unwrap_or_else(|e| panic!("TOML must parse for {raw_path:?}: {e}\n{raw}"));
            assert_eq!(
                parsed.discovery.blocklist_path.as_deref(),
                Some(std::path::Path::new(raw_path)),
                "path must round-trip exactly: {raw_path:?}"
            );
        }
    }

    #[test]
    fn exit_node_config_defaults_and_resolves_by_name_or_hex() {
        let self_id = Identity::generate(&mut rand_core::OsRng);
        let peer_id = Identity::generate(&mut rand_core::OsRng);
        let self_key = hex::encode(self_id.ed25519_secret_bytes());
        let peer_hex = hex::encode(peer_id.node_id());

        let minimal: FileConfig = toml::from_str(&format!(
            "[interface]\nprivate_key = {}\n",
            toml_string(&self_key)
        ))
        .unwrap();
        assert!(!minimal.interface.advertise_exit_node);
        assert!(minimal.interface.exit_node.is_none());

        let cfg: FileConfig = toml::from_str(&format!(
            "[interface]\nprivate_key = {}\nadvertise_exit_node = true\nexit_node = \"vps\"\n[[peer]]\npublic_key = {}\nname = \"vps\"\n",
            toml_string(&self_key),
            toml_string(&peer_hex),
        ))
        .unwrap();
        assert!(cfg.interface.advertise_exit_node);
        let peers = parse_peers(&cfg.peer).unwrap();
        assert_eq!(
            resolve_exit_node("vps", &cfg.peer, &peers).unwrap(),
            peer_id.node_id()
        );
        assert_eq!(
            resolve_exit_node(&peer_hex, &cfg.peer, &peers).unwrap(),
            peer_id.node_id()
        );
        assert!(resolve_exit_node("missing", &cfg.peer, &peers).is_err());
    }

    #[test]
    fn relay_url_and_relay_urls_merge_dedup_and_cap() {
        let key = hex::encode([0x11u8; 32]);
        let legacy: FileConfig = toml::from_str(&format!(
            "[interface]\nprivate_key = {}\n[discovery]\nrelay_url = \"wss://r1.example.com\"\n",
            toml_string(&key)
        ))
        .unwrap();
        assert_eq!(
            legacy.discovery.effective_relay_urls(),
            vec!["wss://r1.example.com"]
        );

        let multi: FileConfig = toml::from_str(&format!(
            "[interface]\nprivate_key = {}\n[discovery]\nrelay_url = \"wss://r1.example.com\"\nrelay_urls = [\"wss://r1.example.com\", \"wss://r2.example.com\", \"wss://r3.example.com\", \"wss://r4.example.com\", \"wss://r5.example.com\"]\n",
            toml_string(&key)
        ))
        .unwrap();
        assert_eq!(
            multi.discovery.effective_relay_urls(),
            vec![
                "wss://r1.example.com",
                "wss://r2.example.com",
                "wss://r3.example.com",
                "wss://r4.example.com",
            ]
        );
    }
}
