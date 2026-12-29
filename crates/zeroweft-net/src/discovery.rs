//! Pluggable peer discovery (`Discovery`), signed `PeerAnnouncement`,
//! deterministic `MockDiscovery`, and Mainline DHT BEP 44 `DhtDiscovery`.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mainline::{Dht, MutableItem, SigningKey};
use zeroweft_core::{verify_bytes, Identity, NodeId};

/// Current binary format version for [`PeerAnnouncement`].
pub const ANNOUNCEMENT_VERSION: u8 = 1;

/// Maximum number of candidate UDP endpoints carried in one announcement.
pub const MAX_ANNOUNCEMENT_ADDRS: usize = 8;

/// Maximum encoded size in bytes (BEP 44 mutable item payload cap).
pub const MAX_ANNOUNCEMENT_BYTES: usize = 1000;

const ANNOUNCE_DOMAIN: &[u8] = b"zeroweft-v1-announce";
const DHT_SALT: &[u8] = b"zeroweft-v1";
const ADDR_FAMILY_V4: u8 = 4;
const ADDR_FAMILY_V6: u8 = 6;

/// Compact, Ed25519-signed peer endpoint advertisement (<= 226 B, well under BEP 44's 1000 B cap).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerAnnouncement {
    pub version: u8,
    pub timestamp: u64,
    pub addrs: Vec<SocketAddr>,
    pub signature: [u8; 64],
}

impl PeerAnnouncement {
    /// Creates and signs a new announcement. Truncates `addrs` to [`MAX_ANNOUNCEMENT_ADDRS`].
    pub fn sign(identity: &Identity, timestamp: u64, mut addrs: Vec<SocketAddr>) -> Self {
        addrs.truncate(MAX_ANNOUNCEMENT_ADDRS);
        let unsigned = encode_unsigned(ANNOUNCEMENT_VERSION, timestamp, &addrs);
        let payload = signing_payload(&unsigned);
        let signature = identity.sign_bytes(&payload);
        Self {
            version: ANNOUNCEMENT_VERSION,
            timestamp,
            addrs,
            signature,
        }
    }

    /// Encodes the announcement into compact big-endian binary format.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = encode_unsigned(self.version, self.timestamp, &self.addrs);
        out.extend_from_slice(&self.signature);
        debug_assert!(out.len() <= MAX_ANNOUNCEMENT_BYTES);
        out
    }

    /// Decodes a binary announcement, rejecting oversized or malformed payloads.
    pub fn decode(raw: &[u8]) -> Result<Self, io::Error> {
        if raw.len() > MAX_ANNOUNCEMENT_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "announcement exceeds BEP 44 1000-byte limit",
            ));
        }
        if raw.len() < 1 + 8 + 1 + 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "announcement too short",
            ));
        }
        let version = raw[0];
        if version != ANNOUNCEMENT_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported announcement version",
            ));
        }
        let timestamp = u64::from_be_bytes(raw[1..9].try_into().unwrap());
        let count = raw[9] as usize;
        if count > MAX_ANNOUNCEMENT_ADDRS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too many candidate addresses",
            ));
        }

        let mut off = 10;
        let mut addrs = Vec::with_capacity(count);
        for _ in 0..count {
            if off >= raw.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated address entry",
                ));
            }
            let family = raw[off];
            off += 1;
            let ip = match family {
                ADDR_FAMILY_V4 => {
                    if off + 4 + 2 > raw.len() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "truncated IPv4 address",
                        ));
                    }
                    let octets: [u8; 4] = raw[off..off + 4].try_into().unwrap();
                    off += 4;
                    IpAddr::V4(Ipv4Addr::from(octets))
                }
                ADDR_FAMILY_V6 => {
                    if off + 16 + 2 > raw.len() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "truncated IPv6 address",
                        ));
                    }
                    let octets: [u8; 16] = raw[off..off + 16].try_into().unwrap();
                    off += 16;
                    IpAddr::V6(Ipv6Addr::from(octets))
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unknown address family",
                    ));
                }
            };
            let port = u16::from_be_bytes([raw[off], raw[off + 1]]);
            off += 2;
            addrs.push(SocketAddr::new(ip, port));
        }

        if off + 64 != raw.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "announcement length mismatch",
            ));
        }
        let signature: [u8; 64] = raw[off..off + 64].try_into().unwrap();

        Ok(Self {
            version,
            timestamp,
            addrs,
            signature,
        })
    }

    /// Verifies the Ed25519 signature against the advertiser's `NodeId`.
    pub fn verify(&self, node_id: &NodeId) -> bool {
        let unsigned = encode_unsigned(self.version, self.timestamp, &self.addrs);
        let payload = signing_payload(&unsigned);
        verify_bytes(node_id, &payload, &self.signature)
    }
}

fn encode_unsigned(version: u8, timestamp: u64, addrs: &[SocketAddr]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 8 + 1 + addrs.len() * 19 + 64);
    out.push(version);
    out.extend_from_slice(&timestamp.to_be_bytes());
    out.push(addrs.len() as u8);
    for addr in addrs {
        match addr.ip() {
            IpAddr::V4(v4) => {
                out.push(ADDR_FAMILY_V4);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.push(ADDR_FAMILY_V6);
                out.extend_from_slice(&v6.octets());
            }
        }
        out.extend_from_slice(&addr.port().to_be_bytes());
    }
    out
}

fn signing_payload(unsigned: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ANNOUNCE_DOMAIN.len() + unsigned.len());
    out.extend_from_slice(ANNOUNCE_DOMAIN);
    out.extend_from_slice(unsigned);
    out
}

/// Pluggable async peer discovery backend keyed by `NodeId` (Ed25519 pubkey).
pub trait Discovery: Send + Sync {
    fn publish(
        &self,
        identity: &Identity,
        announcement: &PeerAnnouncement,
    ) -> impl Future<Output = io::Result<()>> + Send;

    fn lookup(
        &self,
        node_id: &NodeId,
    ) -> impl Future<Output = io::Result<Option<PeerAnnouncement>>> + Send;
}

/// No-op discovery backend used when discovery is disabled.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoDiscovery;

impl Discovery for NoDiscovery {
    async fn publish(
        &self,
        _identity: &Identity,
        _announcement: &PeerAnnouncement,
    ) -> io::Result<()> {
        Ok(())
    }

    async fn lookup(&self, _node_id: &NodeId) -> io::Result<Option<PeerAnnouncement>> {
        Ok(None)
    }
}

/// Deterministic in-memory discovery backend for testing.
#[derive(Debug, Default, Clone)]
pub struct MockDiscovery {
    records: Arc<Mutex<HashMap<NodeId, PeerAnnouncement>>>,
}

impl MockDiscovery {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Discovery for MockDiscovery {
    async fn publish(
        &self,
        identity: &Identity,
        announcement: &PeerAnnouncement,
    ) -> io::Result<()> {
        let node_id = identity.node_id();
        if !announcement.verify(&node_id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid announcement signature",
            ));
        }
        let mut guard = self.records.lock().unwrap();
        let replace = guard
            .get(&node_id)
            .is_none_or(|existing| announcement.timestamp >= existing.timestamp);
        if replace {
            guard.insert(node_id, announcement.clone());
        }
        Ok(())
    }

    async fn lookup(&self, node_id: &NodeId) -> io::Result<Option<PeerAnnouncement>> {
        let guard = self.records.lock().unwrap();
        let Some(ann) = guard.get(node_id) else {
            return Ok(None);
        };
        if ann.verify(node_id) {
            Ok(Some(ann.clone()))
        } else {
            Ok(None)
        }
    }
}

/// BitTorrent Mainline DHT (BEP 44 mutable items) discovery backend.
///
/// Keyed directly by each node's Ed25519 public key with graceful non-blocking
/// fallback when offline or unreachable.
#[derive(Clone)]
pub struct DhtDiscovery {
    dht: Arc<Dht>,
    timeout: Duration,
}

impl DhtDiscovery {
    /// Creates a new Mainline DHT client with default timeout (5s).
    pub fn new() -> io::Result<Self> {
        let dht = Dht::client()
            .map_err(|e| io::Error::other(format!("dht init failed: {e}")))?;
        Ok(Self {
            dht: Arc::new(dht),
            timeout: Duration::from_secs(5),
        })
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

impl Discovery for DhtDiscovery {
    async fn publish(
        &self,
        identity: &Identity,
        announcement: &PeerAnnouncement,
    ) -> io::Result<()> {
        let encoded = announcement.encode();
        if encoded.len() > MAX_ANNOUNCEMENT_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "announcement exceeds 1000 bytes",
            ));
        }
        let secret = identity.ed25519_secret_bytes();
        let seq = announcement.timestamp as i64;
        let dht = self.dht.clone();

        let job = tokio::task::spawn_blocking(move || {
            let signing_key = SigningKey::from_bytes(&secret);
            let item = MutableItem::new(signing_key, &encoded, seq, Some(DHT_SALT));
            let _ = dht.put_mutable(item, None);
        });

        // Graceful fallback if offline or DHT call times out.
        let _ = tokio::time::timeout(self.timeout, job).await;
        Ok(())
    }

    async fn lookup(&self, node_id: &NodeId) -> io::Result<Option<PeerAnnouncement>> {
        let target_key = *node_id;
        let dht = self.dht.clone();

        let job = tokio::task::spawn_blocking(move || {
            dht.get_mutable(&target_key, Some(DHT_SALT), None)
                .filter_map(|item| {
                    PeerAnnouncement::decode(item.value())
                        .ok()
                        .filter(|ann| ann.verify(&target_key))
                })
                .max_by_key(|ann| ann.timestamp)
        });

        match tokio::time::timeout(self.timeout, job).await {
            Ok(Ok(res)) => Ok(res),
            _ => Ok(None),
        }
    }
}
