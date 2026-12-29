//! Lightweight persistent endpoint cache (`NodeID -> SocketAddr`).

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::Path;

use zeroweft_core::NodeId;

/// Persists the last known working UDP endpoint for each peer NodeID across restarts.
#[derive(Debug, Default, Clone)]
pub struct EndpointCache {
    entries: BTreeMap<NodeId, SocketAddr>,
}

impl EndpointCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Loads cached endpoints from `path`. Missing files return an empty cache.
    pub fn load(path: &Path) -> io::Result<Self> {
        let content = match fs::read_to_string(path) {
            Ok(c) => c,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::new()),
            Err(e) => return Err(e),
        };

        let mut entries = BTreeMap::new();
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((hex_id, addr_str)) = line.split_once(' ') else {
                continue;
            };
            let Ok(raw_id) = hex::decode(hex_id.trim()) else {
                continue;
            };
            let Ok(node_id): Result<NodeId, _> = raw_id.try_into() else {
                continue;
            };
            if let Ok(addr) = addr_str.trim().parse::<SocketAddr>() {
                entries.insert(node_id, addr);
            }
        }
        Ok(Self { entries })
    }

    /// Atomically saves cached endpoints to `path`.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let mut buf = String::from("# zeroweft endpoint cache (node_id socket_addr)\n");
        for (node_id, addr) in &self.entries {
            buf.push_str(&hex::encode(node_id));
            buf.push(' ');
            buf.push_str(&addr.to_string());
            buf.push('\n');
        }

        let tmp = path.with_extension("tmp");
        fs::write(&tmp, buf)?;
        fs::rename(tmp, path)
    }

    pub fn get(&self, node_id: &NodeId) -> Option<SocketAddr> {
        self.entries.get(node_id).copied()
    }

    pub fn set(&mut self, node_id: NodeId, addr: SocketAddr) {
        self.entries.insert(node_id, addr);
    }

    pub fn iter(&self) -> impl Iterator<Item = (&NodeId, &SocketAddr)> {
        self.entries.iter()
    }
}
