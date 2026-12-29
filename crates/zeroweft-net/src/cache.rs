//! Lightweight persistent endpoint & handshake timestamp cache.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::Path;

use zeroweft_core::NodeId;

/// Maximum persisted enrollment delegation claims (FIFO-evicted).
pub const MAX_ENROLL_CLAIMS: usize = 256;

/// Persists the last known working UDP endpoint and monotonic `HS_INIT` timestamp
/// per peer `NodeId` across restarts (backwards-compatible with 2-column files).
#[derive(Debug, Default, Clone)]
pub struct EndpointCache {
    entries: BTreeMap<NodeId, SocketAddr>,
    last_hs_ts: BTreeMap<NodeId, u64>,
    last_roster_version: Option<u64>,
    enroll_claims: Vec<([u8; 16], NodeId)>,
}

impl EndpointCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Loads cached endpoints and replay-guard timestamps from `path`.
    pub fn load(path: &Path) -> io::Result<Self> {
        let content = match fs::read_to_string(path) {
            Ok(c) => c,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::new()),
            Err(e) => return Err(e),
        };

        let mut cache = Self::new();
        for line in content.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("# roster_version ") {
                if let Ok(v) = rest.trim().parse::<u64>() {
                    cache.last_roster_version = Some(v);
                }
                continue;
            }
            if let Some(rest) = line.strip_prefix("# claim ") {
                let mut parts = rest.split_whitespace();
                if let (Some(id_hex), Some(node_hex)) = (parts.next(), parts.next()) {
                    if let (Ok(raw_id), Ok(raw_node)) = (hex::decode(id_hex), hex::decode(node_hex))
                    {
                        if let (Ok(id), Ok(node_id)) =
                            (<[u8; 16]>::try_from(raw_id), NodeId::try_from(raw_node))
                        {
                            cache.record_enroll_claim(id, node_id);
                        }
                    }
                }
                continue;
            }
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split_whitespace();
            let (Some(hex_id), Some(addr_str)) = (parts.next(), parts.next()) else {
                continue;
            };
            let Ok(raw_id) = hex::decode(hex_id) else {
                continue;
            };
            let Ok(node_id): Result<NodeId, _> = raw_id.try_into() else {
                continue;
            };
            if let Ok(addr) = addr_str.parse::<SocketAddr>() {
                cache.entries.insert(node_id, addr);
            }
            if let Some(ts_str) = parts.next() {
                if let Ok(ts) = ts_str.parse::<u64>() {
                    cache.last_hs_ts.insert(node_id, ts);
                }
            }
        }
        Ok(cache)
    }

    /// Atomically saves cached endpoints and timestamps to `path`.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let mut buf =
            String::from("# zeroweft endpoint cache (node_id socket_addr [last_hs_ts])\n");
        if let Some(ver) = self.last_roster_version {
            buf.push_str(&format!("# roster_version {ver}\n"));
        }
        for (id, node_id) in &self.enroll_claims {
            buf.push_str("# claim ");
            buf.push_str(&hex::encode(id));
            buf.push(' ');
            buf.push_str(&hex::encode(node_id));
            buf.push('\n');
        }
        for (node_id, addr) in &self.entries {
            buf.push_str(&hex::encode(node_id));
            buf.push(' ');
            buf.push_str(&addr.to_string());
            if let Some(ts) = self.last_hs_ts.get(node_id) {
                buf.push(' ');
                buf.push_str(&ts.to_string());
            }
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

    pub fn get_last_hs_ts(&self, node_id: &NodeId) -> Option<u64> {
        self.last_hs_ts.get(node_id).copied()
    }

    pub fn set_last_hs_ts(&mut self, node_id: NodeId, ts: u64) {
        let entry = self.last_hs_ts.entry(node_id).or_insert(0);
        if ts > *entry {
            *entry = ts;
        }
    }

    pub fn get_last_roster_version(&self) -> Option<u64> {
        self.last_roster_version
    }

    pub fn set_last_roster_version(&mut self, version: u64) {
        if self.last_roster_version.is_none_or(|prev| version > prev) {
            self.last_roster_version = Some(version);
        }
    }

    pub fn enroll_claims(&self) -> &[([u8; 16], NodeId)] {
        &self.enroll_claims
    }

    /// Records a first-claim delegation binding (FIFO-bounded to [`MAX_ENROLL_CLAIMS`]).
    /// Returns `true` if newly inserted, `false` if the delegation ID was already claimed.
    pub fn record_enroll_claim(&mut self, id: [u8; 16], claimant: NodeId) -> bool {
        if self
            .enroll_claims
            .iter()
            .any(|(existing, _)| *existing == id)
        {
            return false;
        }
        if self.enroll_claims.len() >= MAX_ENROLL_CLAIMS {
            self.enroll_claims.remove(0);
        }
        self.enroll_claims.push((id, claimant));
        true
    }

    pub fn iter(&self) -> impl Iterator<Item = (&NodeId, &SocketAddr)> {
        self.entries.iter()
    }
}
