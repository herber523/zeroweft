use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use ipnet::IpNet;
use serde::Deserialize;
use zeroweft_core::{Identity, NodeId, SignedBlocklist};
use zeroweft_net::PeerSpec;
use zeroweft_tun::DEFAULT_MTU;

#[derive(Debug, Deserialize)]
pub struct FileConfig {
    pub interface: InterfaceConfig,
    #[serde(default)]
    pub peer: Vec<PeerFileConfig>,
    #[serde(default)]
    pub discovery: DiscoveryConfig,
}

#[derive(Debug, Default, Deserialize)]
pub struct DiscoveryConfig {
    #[serde(default)]
    pub dht: bool,
    #[serde(default)]
    pub nostr_relays: Vec<String>,
    pub relay_url: Option<String>,
    pub admin_pubkey: Option<String>,
    pub blocklist_path: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
pub struct InterfaceConfig {
    pub name: Option<String>,
    pub private_key: String,
    pub x25519_private_key: String,
    #[serde(deserialize_with = "deserialize_addresses")]
    pub address: Vec<IpNet>,
    #[serde(default = "default_listen_port")]
    pub listen_port: u16,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
}

#[derive(Debug, Deserialize)]
pub struct PeerFileConfig {
    pub public_key: String,
    pub x25519_public_key: String,
    pub allowed_ips: Vec<IpNet>,
    pub endpoint: Option<SocketAddr>,
}

fn default_listen_port() -> u16 {
    51877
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

fn deserialize_addresses<'de, D>(deserializer: D) -> Result<Vec<IpNet>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    match OneOrMany::deserialize(deserializer)? {
        OneOrMany::One(a) => Ok(vec![a]),
        OneOrMany::Many(v) => Ok(v),
    }
}

pub fn load_config(path: &Path) -> Result<FileConfig, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read config {}: {e}", path.display()))?;
    toml::from_str::<FileConfig>(&raw)
        .map_err(|e| format!("failed to parse config {}: {e}", path.display()))
}

pub fn parse_identity(iface: &InterfaceConfig) -> Result<Identity, String> {
    let ed = decode_key32(&iface.private_key, "interface.private_key")?;
    let x = decode_key32(&iface.x25519_private_key, "interface.x25519_private_key")?;
    Ok(Identity::from_bytes(ed, x))
}

pub fn parse_peers(peers: &[PeerFileConfig]) -> Result<Vec<PeerSpec>, String> {
    peers
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let node_id = decode_key32(&p.public_key, &format!("peer[{i}].public_key"))?;
            let x25519_public =
                decode_key32(&p.x25519_public_key, &format!("peer[{i}].x25519_public_key"))?;
            Ok(PeerSpec {
                node_id,
                x25519_public,
                allowed_ips: p.allowed_ips.clone(),
                endpoint: p.endpoint,
            })
        })
        .collect()
}

pub fn parse_admin_pubkey(cfg: &DiscoveryConfig) -> Result<Option<NodeId>, String> {
    match cfg.admin_pubkey {
        Some(ref hex_key) => Ok(Some(decode_key32(hex_key, "discovery.admin_pubkey")?)),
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
            return Err(format!(
                "failed to read blocklist {}: {e}",
                path.display()
            ));
        }
    };
    let list = SignedBlocklist::decode(&bytes)
        .map_err(|e| format!("failed to decode blocklist {}: {e}", path.display()))?;
    Ok(Some(list))
}

pub fn endpoint_cache_path(config_path: &Path) -> PathBuf {
    config_path.with_extension("endpoints")
}

fn decode_key32(value: &str, field: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(value.trim()).map_err(|e| format!("invalid hex in {field}: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{field} must be exactly 32 bytes (64 hex chars)"))
}
