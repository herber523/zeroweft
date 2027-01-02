//! Pluggable peer discovery (`Discovery`), signed `PeerAnnouncement`,
//! deterministic `MockDiscovery`, and Mainline DHT BEP 44 `DhtDiscovery`.

use crate::util::short_node_id;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use mainline::{Dht, MutableItem, SigningKey};
use rand_core::OsRng;
use zeroweft_core::{verify_bytes, Identity, NodeId, MAX_SEALED_RELAY_LIST_LEN};

/// Current binary format version for [`PeerAnnouncement`].
pub const ANNOUNCEMENT_VERSION: u8 = 1;

/// Maximum number of candidate UDP endpoints carried in one announcement.
pub const MAX_ANNOUNCEMENT_ADDRS: usize = 8;

/// Maximum encoded size in bytes (BEP 44 mutable item payload cap).
pub const MAX_ANNOUNCEMENT_BYTES: usize = 1000;

/// Default epoch label for a freshly created network.
///
/// The `network_secret` itself is the epoch key material; `network_epoch`
/// is only a monotonic version label scoping the derived discovery keys.
/// Bumping the epoch number while keeping the same secret is NOT a
/// rotation — anyone holding the old secret (including a revoked peer) can
/// derive every epoch-scoped key from it. A true rotation replaces the
/// secret with fresh random material and bumps the epoch (`zw epoch
/// rotate`, see `zeroweft_core::SignedEpochKey`).
pub const DEFAULT_NETWORK_EPOCH: u32 = 1;

/// Optional trailing flags byte bit indicating this peer enables `0x06` PeerRelay forwarding.
pub const ANNOUNCEMENT_FLAG_CAN_RELAY: u8 = 0x01;

const ANNOUNCE_DOMAIN: &[u8] = b"zeroweft-v1-announce";
const DHT_SALT: &[u8] = b"zeroweft-v1";
const RELAY_LIST_DHT_SALT: &[u8] = b"zwrl1";
const ADDR_FAMILY_V4: u8 = 4;
const ADDR_FAMILY_V6: u8 = 6;
const ENVELOPE_MAGIC: [u8; 2] = [0x5A, 0x57];
const ENVELOPE_NONCE_LEN: usize = 12;
const ENVELOPE_KEY_CONTEXT: &str = "zeroweft-announce-aead-v1";
const EPOCH_KEY_CONTEXT: &str = "zeroweft-network-epoch-v1";

/// Derives an epoch-scoped secret from `(network_secret, network_epoch)`.
///
/// This derivation is deterministic: the epoch number alone provides no
/// secrecy against holders of `network_secret`. Revoking a peer's discovery
/// access requires rotating the secret itself to fresh random material
/// (`zw epoch rotate`) and distributing it only to current members.
///
/// Discovery backends capture `(network_secret, network_epoch)` at
/// construction time, so a rotated secret only takes effect after the node
/// updates its config and restarts (rebuilding discovery). Until every
/// member has restarted on the new secret, discovery is partitioned between
/// old- and new-epoch nodes; established sessions and known endpoints are
/// unaffected because session keys do not depend on the network secret.
pub fn derive_epoch_secret(network_secret: &[u8; 32], network_epoch: u32) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(EPOCH_KEY_CONTEXT);
    h.update(network_secret);
    h.update(&network_epoch.to_be_bytes());
    *h.finalize().as_bytes()
}

/// Encrypts a signed [`PeerAnnouncement`] with `ChaCha20Poly1305` under a key
/// derived from `(network_secret, network_epoch)`.
pub fn seal_announcement_with_epoch(
    ann: &PeerAnnouncement,
    network_secret: &[u8; 32],
    network_epoch: u32,
) -> io::Result<Vec<u8>> {
    let epoch_secret = derive_epoch_secret(network_secret, network_epoch);
    seal_announcement(ann, &epoch_secret)
}

/// Decrypts an encrypted [`PeerAnnouncement`] envelope scoped to `network_epoch`.
pub fn open_announcement_with_epoch(
    raw: &[u8],
    network_secret: &[u8; 32],
    network_epoch: u32,
) -> io::Result<PeerAnnouncement> {
    let epoch_secret = derive_epoch_secret(network_secret, network_epoch);
    open_announcement(raw, &epoch_secret)
}

/// Computes the 32-hex blinded Nostr `d` tag scoped to `(network_secret, network_epoch)`.
pub fn blinded_d_tag_with_epoch(
    network_secret: &[u8; 32],
    network_epoch: u32,
    node_id: &NodeId,
) -> String {
    let epoch_secret = derive_epoch_secret(network_secret, network_epoch);
    blinded_d_tag(&epoch_secret, node_id)
}

/// Encrypts a signed [`PeerAnnouncement`] with `ChaCha20Poly1305` under a key
/// derived from `network_secret`: `[0x5A, 0x57][nonce: 12 B][ciphertext + 16 B tag]`.
pub fn seal_announcement(ann: &PeerAnnouncement, network_secret: &[u8; 32]) -> io::Result<Vec<u8>> {
    let key = blake3::derive_key(ENVELOPE_KEY_CONTEXT, network_secret);
    let cipher = ChaCha20Poly1305::new((&key).into());
    let nonce = crate::util::random_bytes::<ENVELOPE_NONCE_LEN>();

    let plaintext = ann.encode();
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: &ENVELOPE_MAGIC,
            },
        )
        .map_err(|_| io::Error::other("announcement encryption failed"))?;

    let mut out = Vec::with_capacity(ENVELOPE_MAGIC.len() + ENVELOPE_NONCE_LEN + ct.len());
    out.extend_from_slice(&ENVELOPE_MAGIC);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    if out.len() > MAX_ANNOUNCEMENT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "encrypted announcement exceeds 1000 bytes",
        ));
    }
    Ok(out)
}

/// Decrypts an encrypted [`PeerAnnouncement`] envelope. Rejects plaintext or wrong-secret data.
pub fn open_announcement(raw: &[u8], network_secret: &[u8; 32]) -> io::Result<PeerAnnouncement> {
    if raw.len() < ENVELOPE_MAGIC.len() + ENVELOPE_NONCE_LEN + 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "encrypted announcement too short",
        ));
    }
    if raw[..2] != ENVELOPE_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing encrypted announcement magic",
        ));
    }
    let key = blake3::derive_key(ENVELOPE_KEY_CONTEXT, network_secret);
    let cipher = ChaCha20Poly1305::new((&key).into());
    let nonce = &raw[2..2 + ENVELOPE_NONCE_LEN];
    let ct = &raw[2 + ENVELOPE_NONCE_LEN..];
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ct,
                aad: &ENVELOPE_MAGIC,
            },
        )
        .map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "announcement decryption failed")
        })?;
    PeerAnnouncement::decode(&plaintext)
}

/// Computes the 32-hex blinded Nostr `d` tag derived from `network_secret` and `node_id`.
pub fn blinded_d_tag(network_secret: &[u8; 32], node_id: &NodeId) -> String {
    let hash = blake3::keyed_hash(network_secret, node_id);
    hex::encode(&hash.as_bytes()[..16])
}

/// Computes the 32-hex blinded Nostr `d` tag for an admin-signed `ZWRL1` relay list:
/// `hex(BLAKE3("zwrl1" || admin_id || network_secret)[0..16])`.
pub fn relay_list_d_tag(admin_id: &NodeId, network_secret: &[u8; 32]) -> String {
    let mut h = blake3::Hasher::new();
    h.update(RELAY_LIST_DHT_SALT);
    h.update(admin_id);
    h.update(network_secret);
    hex::encode(&h.finalize().as_bytes()[..16])
}

fn encode_for_network(
    ann: &PeerAnnouncement,
    network_secret: Option<&[u8; 32]>,
    network_epoch: u32,
) -> io::Result<Vec<u8>> {
    match network_secret {
        Some(secret) => seal_announcement_with_epoch(ann, secret, network_epoch),
        None => Ok(ann.encode()),
    }
}

fn decode_for_network(
    raw: &[u8],
    node_id: &NodeId,
    network_secret: Option<&[u8; 32]>,
    network_epoch: u32,
) -> Option<PeerAnnouncement> {
    let ann = match network_secret {
        Some(secret) => open_announcement_with_epoch(raw, secret, network_epoch).ok()?,
        None => PeerAnnouncement::decode(raw).ok()?,
    };
    ann.verify(node_id).then_some(ann)
}

/// Compact, Ed25519-signed peer endpoint advertisement (<= 226 B, well under BEP 44's 1000 B cap).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerAnnouncement {
    pub version: u8,
    pub timestamp: u64,
    pub addrs: Vec<SocketAddr>,
    pub can_relay: bool,
    pub signature: [u8; 64],
}

impl PeerAnnouncement {
    /// Creates and signs a new announcement with `can_relay = false` (v0.3.2 wire format).
    /// Truncates `addrs` to [`MAX_ANNOUNCEMENT_ADDRS`].
    pub fn sign(identity: &Identity, timestamp: u64, addrs: Vec<SocketAddr>) -> Self {
        Self::sign_with_flags(identity, timestamp, addrs, false)
    }

    /// Creates and signs a new announcement with explicit capability flags.
    /// When `can_relay` is `false`, the encoded bytes match v0.3.2 exactly.
    pub fn sign_with_flags(
        identity: &Identity,
        timestamp: u64,
        mut addrs: Vec<SocketAddr>,
        can_relay: bool,
    ) -> Self {
        addrs.truncate(MAX_ANNOUNCEMENT_ADDRS);
        let unsigned = encode_unsigned(ANNOUNCEMENT_VERSION, timestamp, &addrs, can_relay);
        let payload = signing_payload(&unsigned);
        let signature = identity.sign_bytes(&payload);
        Self {
            version: ANNOUNCEMENT_VERSION,
            timestamp,
            addrs,
            can_relay,
            signature,
        }
    }

    /// Encodes the announcement into compact big-endian binary format.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = encode_unsigned(self.version, self.timestamp, &self.addrs, self.can_relay);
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

        let can_relay = if off + 64 == raw.len() {
            false
        } else if off + 1 + 64 == raw.len() {
            let flags = raw[off];
            off += 1;
            (flags & ANNOUNCEMENT_FLAG_CAN_RELAY) != 0
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "announcement length mismatch",
            ));
        };
        let signature: [u8; 64] = raw[off..off + 64].try_into().unwrap();

        Ok(Self {
            version,
            timestamp,
            addrs,
            can_relay,
            signature,
        })
    }

    /// Verifies the Ed25519 signature against the advertiser's `NodeId`.
    pub fn verify(&self, node_id: &NodeId) -> bool {
        let unsigned = encode_unsigned(self.version, self.timestamp, &self.addrs, self.can_relay);
        let payload = signing_payload(&unsigned);
        verify_bytes(node_id, &payload, &self.signature)
    }
}

fn encode_unsigned(version: u8, timestamp: u64, addrs: &[SocketAddr], can_relay: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 8 + 1 + addrs.len() * 19 + usize::from(can_relay) + 64);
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
    if can_relay {
        out.push(ANNOUNCEMENT_FLAG_CAN_RELAY);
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

    /// Publishes an admin-signed, AEAD-sealed `ZWRL1` relay list (default no-op).
    fn publish_relay_list(
        &self,
        _identity: &Identity,
        _sealed: &[u8],
        _seq: u64,
    ) -> impl Future<Output = io::Result<()>> + Send {
        async { Ok(()) }
    }

    /// Returns all candidate sealed `ZWRL1` relay list blobs for `admin_id` (default empty).
    fn lookup_relay_list(
        &self,
        _admin_id: &NodeId,
    ) -> impl Future<Output = io::Result<Vec<Vec<u8>>>> + Send {
        async { Ok(Vec::new()) }
    }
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
    relay_lists: Arc<Mutex<HashMap<NodeId, Vec<Vec<u8>>>>>,
}

impl MockDiscovery {
    pub fn new() -> Self {
        Self::default()
    }

    /// Injects a raw candidate blob (valid, stale, or forged) for `admin_id`.
    pub fn inject_relay_list(&self, admin_id: NodeId, blob: Vec<u8>) {
        self.relay_lists
            .lock()
            .unwrap()
            .entry(admin_id)
            .or_default()
            .push(blob);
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

    async fn publish_relay_list(
        &self,
        identity: &Identity,
        sealed: &[u8],
        _seq: u64,
    ) -> io::Result<()> {
        if sealed.len() > MAX_SEALED_RELAY_LIST_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sealed relay list exceeds MAX_SEALED_RELAY_LIST_LEN",
            ));
        }
        self.inject_relay_list(identity.node_id(), sealed.to_vec());
        Ok(())
    }

    async fn lookup_relay_list(&self, admin_id: &NodeId) -> io::Result<Vec<Vec<u8>>> {
        Ok(self
            .relay_lists
            .lock()
            .unwrap()
            .get(admin_id)
            .cloned()
            .unwrap_or_default())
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
    network_secret: Option<[u8; 32]>,
    network_epoch: u32,
}

impl DhtDiscovery {
    /// Creates a new Mainline DHT client with default timeout (5s).
    pub fn new() -> io::Result<Self> {
        let dht = Dht::client().map_err(|e| io::Error::other(format!("dht init failed: {e}")))?;
        Ok(Self {
            dht: Arc::new(dht),
            timeout: Duration::from_secs(5),
            network_secret: None,
            network_epoch: DEFAULT_NETWORK_EPOCH,
        })
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_network_secret(mut self, secret: [u8; 32]) -> Self {
        self.network_secret = Some(secret);
        self
    }

    pub fn with_network_epoch(mut self, epoch: u32) -> Self {
        self.network_epoch = epoch;
        self
    }
}

impl Discovery for DhtDiscovery {
    async fn publish(
        &self,
        identity: &Identity,
        announcement: &PeerAnnouncement,
    ) -> io::Result<()> {
        let encoded = encode_for_network(
            announcement,
            self.network_secret.as_ref(),
            self.network_epoch,
        )?;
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
        let network_secret = self.network_secret;
        let network_epoch = self.network_epoch;

        let job = tokio::task::spawn_blocking(move || {
            dht.get_mutable(&target_key, Some(DHT_SALT), None)
                .filter_map(|item| {
                    decode_for_network(
                        item.value(),
                        &target_key,
                        network_secret.as_ref(),
                        network_epoch,
                    )
                })
                .max_by_key(|ann| ann.timestamp)
        });

        match tokio::time::timeout(self.timeout, job).await {
            Ok(Ok(res)) => Ok(res),
            _ => Ok(None),
        }
    }

    async fn publish_relay_list(
        &self,
        identity: &Identity,
        sealed: &[u8],
        seq: u64,
    ) -> io::Result<()> {
        if sealed.len() > MAX_SEALED_RELAY_LIST_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sealed relay list exceeds MAX_SEALED_RELAY_LIST_LEN",
            ));
        }
        let dht_seq = i64::try_from(seq).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("relay list seq {seq} exceeds i64::MAX"),
            )
        })?;
        let secret = identity.ed25519_secret_bytes();
        let encoded = sealed.to_vec();
        let dht = self.dht.clone();

        let job = tokio::task::spawn_blocking(move || {
            let signing_key = SigningKey::from_bytes(&secret);
            let item = MutableItem::new(signing_key, &encoded, dht_seq, Some(RELAY_LIST_DHT_SALT));
            dht.put_mutable(item, None)
                .map(|_| ())
                .map_err(|e| io::Error::other(format!("dht put_mutable failed: {e}")))
        });
        match tokio::time::timeout(self.timeout, job).await {
            Ok(Ok(res)) => res,
            Ok(Err(join_err)) => Err(io::Error::other(format!(
                "dht publish_relay_list task failed: {join_err}"
            ))),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("dht publish_relay_list timed out after {:?}", self.timeout),
            )),
        }
    }

    async fn lookup_relay_list(&self, admin_id: &NodeId) -> io::Result<Vec<Vec<u8>>> {
        let target_key = *admin_id;
        let dht = self.dht.clone();
        let job = tokio::task::spawn_blocking(move || {
            dht.get_mutable(&target_key, Some(RELAY_LIST_DHT_SALT), None)
                .map(|item| item.value().to_vec())
                .filter(|b| b.len() <= MAX_SEALED_RELAY_LIST_LEN)
                .collect::<Vec<_>>()
        });
        match tokio::time::timeout(self.timeout, job).await {
            Ok(Ok(items)) => Ok(items),
            _ => Ok(Vec::new()),
        }
    }
}

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use futures_util::future::join_all;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;

const NOSTR_KIND_APP_DATA: u64 = 30078;
const NOSTR_D_TAG: &str = "zeroweft-endpoint";

/// Nostr relay discovery backend using parameterized replaceable events (kind 30078).
///
/// Always verifies the inner Ed25519 [`PeerAnnouncement`] signature on lookup so
/// untrusted relays cannot forge peer endpoints.
#[derive(Clone)]
pub struct NostrDiscovery {
    relays: Vec<String>,
    timeout: Duration,
    network_secret: Option<[u8; 32]>,
    network_epoch: u32,
}

/// Ensures a process-level `rustls` CryptoProvider (`ring`) is installed before WSS connections.
#[allow(deprecated)]
pub fn ensure_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

impl NostrDiscovery {
    pub fn new(relays: Vec<String>) -> Self {
        ensure_crypto_provider();
        Self {
            relays,
            timeout: Duration::from_secs(5),
            network_secret: None,
            network_epoch: DEFAULT_NETWORK_EPOCH,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_network_secret(mut self, secret: [u8; 32]) -> Self {
        self.network_secret = Some(secret);
        self
    }

    pub fn with_network_epoch(mut self, epoch: u32) -> Self {
        self.network_epoch = epoch;
        self
    }
}

fn build_nostr_event(
    identity: &Identity,
    announcement: &PeerAnnouncement,
    network_secret: Option<&[u8; 32]>,
    network_epoch: u32,
) -> io::Result<Value> {
    let encoded = encode_for_network(announcement, network_secret, network_epoch)?;
    let content = BASE64.encode(encoded);
    let node_id = identity.node_id();
    let (d_tag, t_tag) = match network_secret {
        Some(secret) => {
            let blinded = blinded_d_tag_with_epoch(secret, network_epoch, &node_id);
            (blinded.clone(), blinded)
        }
        None => (NOSTR_D_TAG.to_string(), hex::encode(node_id)),
    };
    let tags = json!([["d", d_tag], ["t", t_tag]]);
    let created_at = announcement.timestamp;

    // Ephemeral secp256k1 keypair for NIP-01 BIP-340 Schnorr signing (unlinkable outer event).
    let signing_key = k256::schnorr::SigningKey::random(&mut OsRng);
    let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());

    let serialized = json!([
        0,
        pubkey_hex,
        created_at,
        NOSTR_KIND_APP_DATA,
        tags,
        content
    ]);
    let id_bytes = Sha256::digest(serialized.to_string().as_bytes());
    let id_hex = hex::encode(id_bytes);

    let aux_rand = crate::util::random_bytes::<32>();
    let sig = signing_key
        .sign_raw(&id_bytes, &aux_rand)
        .map_err(|_| io::Error::other("nostr BIP-340 Schnorr signing failed"))?;
    let sig_hex = hex::encode(sig.to_bytes());

    Ok(json!({
        "id": id_hex,
        "pubkey": pubkey_hex,
        "created_at": created_at,
        "kind": NOSTR_KIND_APP_DATA,
        "tags": tags,
        "content": content,
        "sig": sig_hex,
    }))
}

async fn publish_one_relay(
    relay_url: String,
    event_msg: String,
    timeout: Duration,
) -> io::Result<()> {
    let url_for_err = relay_url.clone();
    let fut = async move {
        let (mut ws, _) = connect_async(&relay_url)
            .await
            .map_err(|e| io::Error::other(format!("nostr connect {relay_url} failed: {e}")))?;
        ws.send(Message::Text(event_msg.into()))
            .await
            .map_err(|e| io::Error::other(format!("nostr send {relay_url} failed: {e}")))?;
        // Check relay OK response so NIP-01 rejections are never silent.
        if let Some(Ok(Message::Text(text))) = ws.next().await {
            if let Ok(arr) = serde_json::from_str::<Value>(&text) {
                if arr.get(0).and_then(Value::as_str) == Some("OK")
                    && arr.get(2).and_then(Value::as_bool) == Some(false)
                {
                    let id = arr.get(1).and_then(Value::as_str).unwrap_or("?");
                    let reason = arr.get(3).and_then(Value::as_str).unwrap_or("rejected");
                    tracing::warn!(%relay_url, %id, %reason, "nostr relay rejected event");
                    let _ = ws.send(Message::Close(None)).await;
                    return Err(io::Error::other(format!(
                        "nostr relay {relay_url} rejected event {id}: {reason}"
                    )));
                }
            }
        }
        let _ = ws.send(Message::Close(None)).await;
        Ok(())
    };
    tokio::time::timeout(timeout, fut).await.map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("nostr publish to {url_for_err} timed out after {timeout:?}"),
        )
    })?
}

fn aggregate_publish_results(results: Vec<io::Result<()>>, fallback_msg: &str) -> io::Result<()> {
    let mut succeeded = 0usize;
    let mut last_err = None;
    for res in results {
        match res {
            Ok(()) => succeeded += 1,
            Err(e) => last_err = Some(e),
        }
    }
    if succeeded == 0 {
        return Err(last_err.unwrap_or_else(|| io::Error::other(fallback_msg)));
    }
    Ok(())
}

async fn lookup_one_relay(
    relay_url: String,
    target_node_id: NodeId,
    network_secret: Option<[u8; 32]>,
    network_epoch: u32,
    timeout: Duration,
) -> Option<PeerAnnouncement> {
    let fut = async move {
        let (mut ws, _) = connect_async(&relay_url).await.ok()?;
        let sub_id = format!("zw-{}", short_node_id(&target_node_id));
        let d_tag = match network_secret {
            Some(ref secret) => blinded_d_tag_with_epoch(secret, network_epoch, &target_node_id),
            None => NOSTR_D_TAG.to_string(),
        };
        let req = json!([
            "REQ",
            sub_id,
            {
                "kinds": [NOSTR_KIND_APP_DATA],
                "#d": [d_tag],
                "limit": 5
            }
        ]);
        ws.send(Message::Text(req.to_string().into())).await.ok()?;

        let mut best: Option<PeerAnnouncement> = None;
        while let Some(Ok(msg)) = ws.next().await {
            let Message::Text(text) = msg else {
                if matches!(msg, Message::Close(_)) {
                    break;
                }
                continue;
            };
            let Ok(arr) = serde_json::from_str::<Value>(&text) else {
                continue;
            };
            match arr.get(0).and_then(Value::as_str) {
                Some("EVENT") => {
                    let Some(content_b64) = arr
                        .get(2)
                        .and_then(|e| e.get("content"))
                        .and_then(Value::as_str)
                    else {
                        continue;
                    };
                    let Ok(raw) = BASE64.decode(content_b64) else {
                        continue;
                    };
                    if let Some(ann) = decode_for_network(
                        &raw,
                        &target_node_id,
                        network_secret.as_ref(),
                        network_epoch,
                    ) {
                        if best.as_ref().is_none_or(|b| ann.timestamp > b.timestamp) {
                            best = Some(ann);
                        }
                    }
                }
                Some("EOSE") => break,
                _ => {}
            }
        }
        let close = json!(["CLOSE", sub_id]);
        let _ = ws.send(Message::Text(close.to_string().into())).await;
        best
    };

    tokio::time::timeout(timeout, fut).await.ok().flatten()
}

/// Derives a deterministic secp256k1 BIP-340 signing key for NIP-33 kind-30078
/// `ZWRL1` relay-list publishing so subsequent admin publishes replace prior
/// events in-place on Nostr relays (preventing accumulation / eclipsing).
pub fn derive_nostr_relay_list_key(identity: &Identity) -> io::Result<k256::schnorr::SigningKey> {
    let secret = zeroize::Zeroizing::new(identity.ed25519_secret_bytes());
    for counter in 0u8..=u8::MAX {
        let mut h = blake3::Hasher::new_derive_key("zeroweft-v1-nostr-relay-sk");
        h.update(&*secret);
        h.update(&[counter]);
        let candidate = zeroize::Zeroizing::new(*h.finalize().as_bytes());
        if let Ok(key) = k256::schnorr::SigningKey::from_bytes(&*candidate) {
            return Ok(key);
        }
    }
    Err(io::Error::other(
        "failed to derive deterministic Nostr signing key",
    ))
}

fn build_nostr_relay_list_event(
    identity: &Identity,
    sealed: &[u8],
    seq: u64,
    network_secret: &[u8; 32],
) -> io::Result<Value> {
    let admin_id = identity.node_id();
    let content = BASE64.encode(sealed);
    let d_tag = relay_list_d_tag(&admin_id, network_secret);
    let tags = json!([["d", d_tag], ["t", d_tag]]);

    let signing_key = derive_nostr_relay_list_key(identity)?;
    let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let serialized = json!([0, pubkey_hex, seq, NOSTR_KIND_APP_DATA, tags, content]);
    let id_bytes = Sha256::digest(serialized.to_string().as_bytes());
    let id_hex = hex::encode(id_bytes);
    let aux_rand = crate::util::random_bytes::<32>();
    let sig = signing_key
        .sign_raw(&id_bytes, &aux_rand)
        .map_err(|_| io::Error::other("nostr BIP-340 Schnorr signing failed"))?;
    let sig_hex = hex::encode(sig.to_bytes());

    Ok(json!({
        "id": id_hex,
        "pubkey": pubkey_hex,
        "created_at": seq,
        "kind": NOSTR_KIND_APP_DATA,
        "tags": tags,
        "content": content,
        "sig": sig_hex,
    }))
}

async fn lookup_relay_list_one_relay(
    relay_url: String,
    admin_id: NodeId,
    network_secret: [u8; 32],
    timeout: Duration,
) -> Vec<Vec<u8>> {
    let fut = async move {
        let mut out = Vec::new();
        let Ok((mut ws, _)) = connect_async(&relay_url).await else {
            return out;
        };
        let sub_id = format!("zwrl-{}", short_node_id(&admin_id));
        let d_tag = relay_list_d_tag(&admin_id, &network_secret);
        let req = json!([
            "REQ",
            sub_id,
            {
                "kinds": [NOSTR_KIND_APP_DATA],
                "#d": [d_tag],
                "limit": 20
            }
        ]);
        if ws
            .send(Message::Text(req.to_string().into()))
            .await
            .is_err()
        {
            return out;
        }
        while let Some(Ok(msg)) = ws.next().await {
            let Message::Text(text) = msg else {
                if matches!(msg, Message::Close(_)) {
                    break;
                }
                continue;
            };
            let Ok(arr) = serde_json::from_str::<Value>(&text) else {
                continue;
            };
            match arr.get(0).and_then(Value::as_str) {
                Some("EVENT") => {
                    let Some(content_b64) = arr
                        .get(2)
                        .and_then(|e| e.get("content"))
                        .and_then(Value::as_str)
                    else {
                        continue;
                    };
                    if let Ok(raw) = BASE64.decode(content_b64) {
                        if raw.len() <= MAX_SEALED_RELAY_LIST_LEN {
                            out.push(raw);
                        }
                    }
                }
                Some("EOSE") => break,
                _ => {}
            }
        }
        let close = json!(["CLOSE", sub_id]);
        let _ = ws.send(Message::Text(close.to_string().into())).await;
        out
    };
    tokio::time::timeout(timeout, fut).await.unwrap_or_default()
}

impl Discovery for NostrDiscovery {
    async fn publish(
        &self,
        identity: &Identity,
        announcement: &PeerAnnouncement,
    ) -> io::Result<()> {
        if self.relays.is_empty() {
            return Ok(());
        }
        let event = build_nostr_event(
            identity,
            announcement,
            self.network_secret.as_ref(),
            self.network_epoch,
        )?;
        let msg = json!(["EVENT", event]).to_string();
        let futs = self
            .relays
            .iter()
            .cloned()
            .map(|url| publish_one_relay(url, msg.clone(), self.timeout));
        let results = join_all(futs).await;
        aggregate_publish_results(results, "all nostr relays failed to publish relay list")
    }

    async fn lookup(&self, node_id: &NodeId) -> io::Result<Option<PeerAnnouncement>> {
        if self.relays.is_empty() {
            return Ok(None);
        }
        let network_secret = self.network_secret;
        let network_epoch = self.network_epoch;
        let futs = self.relays.iter().cloned().map(|url| {
            lookup_one_relay(url, *node_id, network_secret, network_epoch, self.timeout)
        });
        let results = join_all(futs).await;
        let newest = results
            .into_iter()
            .flatten()
            .max_by_key(|ann| ann.timestamp);
        Ok(newest)
    }

    async fn publish_relay_list(
        &self,
        identity: &Identity,
        sealed: &[u8],
        seq: u64,
    ) -> io::Result<()> {
        let Some(ref secret) = self.network_secret else {
            return Ok(());
        };
        if self.relays.is_empty() {
            return Ok(());
        }
        if sealed.len() > MAX_SEALED_RELAY_LIST_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sealed relay list exceeds MAX_SEALED_RELAY_LIST_LEN",
            ));
        }
        let event = build_nostr_relay_list_event(identity, sealed, seq, secret)?;
        let msg = json!(["EVENT", event]).to_string();
        let futs = self
            .relays
            .iter()
            .cloned()
            .map(|url| publish_one_relay(url, msg.clone(), self.timeout));
        let results = join_all(futs).await;
        aggregate_publish_results(results, "all nostr relays failed to publish relay list")
    }

    async fn lookup_relay_list(&self, admin_id: &NodeId) -> io::Result<Vec<Vec<u8>>> {
        let Some(secret) = self.network_secret else {
            return Ok(Vec::new());
        };
        if self.relays.is_empty() {
            return Ok(Vec::new());
        }
        let futs = self
            .relays
            .iter()
            .cloned()
            .map(|url| lookup_relay_list_one_relay(url, *admin_id, secret, self.timeout));
        let results = join_all(futs).await;
        Ok(results.into_iter().flatten().collect())
    }
}

type BoxFuture<'a, T> = std::pin::Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Internal boxed adapter enabling [`MultiDiscovery`] to compose heterogeneous
/// [`Discovery`] backends without changing the public trait signature.
trait BoxedDiscovery: Send + Sync {
    fn publish_boxed<'a>(
        &'a self,
        identity: &'a Identity,
        announcement: &'a PeerAnnouncement,
    ) -> BoxFuture<'a, io::Result<()>>;

    fn lookup_boxed<'a>(
        &'a self,
        node_id: &'a NodeId,
    ) -> BoxFuture<'a, io::Result<Option<PeerAnnouncement>>>;

    fn publish_relay_list_boxed<'a>(
        &'a self,
        identity: &'a Identity,
        sealed: &'a [u8],
        seq: u64,
    ) -> BoxFuture<'a, io::Result<()>>;

    fn lookup_relay_list_boxed<'a>(
        &'a self,
        admin_id: &'a NodeId,
    ) -> BoxFuture<'a, io::Result<Vec<Vec<u8>>>>;
}

impl<D: Discovery> BoxedDiscovery for D {
    fn publish_boxed<'a>(
        &'a self,
        identity: &'a Identity,
        announcement: &'a PeerAnnouncement,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(self.publish(identity, announcement))
    }

    fn lookup_boxed<'a>(
        &'a self,
        node_id: &'a NodeId,
    ) -> BoxFuture<'a, io::Result<Option<PeerAnnouncement>>> {
        Box::pin(self.lookup(node_id))
    }

    fn publish_relay_list_boxed<'a>(
        &'a self,
        identity: &'a Identity,
        sealed: &'a [u8],
        seq: u64,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(self.publish_relay_list(identity, sealed, seq))
    }

    fn lookup_relay_list_boxed<'a>(
        &'a self,
        admin_id: &'a NodeId,
    ) -> BoxFuture<'a, io::Result<Vec<Vec<u8>>>> {
        Box::pin(self.lookup_relay_list(admin_id))
    }
}

/// Combines multiple [`Discovery`] backends in parallel.
///
/// Publishes to every backend concurrently and returns the newest verified
/// [`PeerAnnouncement`] returned by any backend on lookup.
#[derive(Default, Clone)]
pub struct MultiDiscovery {
    backends: Vec<Arc<dyn BoxedDiscovery>>,
}

impl MultiDiscovery {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a discovery backend to the composite fan-out list.
    pub fn push<D: Discovery + 'static>(&mut self, backend: D) {
        self.backends.push(Arc::new(backend));
    }

    /// Builder-style helper to append a discovery backend.
    pub fn with<D: Discovery + 'static>(mut self, backend: D) -> Self {
        self.push(backend);
        self
    }

    pub fn is_empty(&self) -> bool {
        self.backends.is_empty()
    }
}

impl Discovery for MultiDiscovery {
    async fn publish(
        &self,
        identity: &Identity,
        announcement: &PeerAnnouncement,
    ) -> io::Result<()> {
        let futs = self
            .backends
            .iter()
            .map(|b| b.publish_boxed(identity, announcement));
        let results = join_all(futs).await;
        aggregate_publish_results(results, "all nostr relays failed to publish relay list")
    }

    async fn lookup(&self, node_id: &NodeId) -> io::Result<Option<PeerAnnouncement>> {
        let futs = self.backends.iter().map(|b| b.lookup_boxed(node_id));
        let results = join_all(futs).await;
        let newest = results
            .into_iter()
            .filter_map(Result::ok)
            .flatten()
            .filter(|ann| ann.verify(node_id))
            .max_by_key(|ann| ann.timestamp);
        Ok(newest)
    }

    async fn publish_relay_list(
        &self,
        identity: &Identity,
        sealed: &[u8],
        seq: u64,
    ) -> io::Result<()> {
        if self.backends.is_empty() {
            return Ok(());
        }
        let futs = self
            .backends
            .iter()
            .map(|b| b.publish_relay_list_boxed(identity, sealed, seq));
        let results = join_all(futs).await;
        aggregate_publish_results(
            results,
            "all discovery backends failed to publish relay list",
        )
    }

    async fn lookup_relay_list(&self, admin_id: &NodeId) -> io::Result<Vec<Vec<u8>>> {
        let futs = self
            .backends
            .iter()
            .map(|b| b.lookup_relay_list_boxed(admin_id));
        let results = join_all(futs).await;
        Ok(results
            .into_iter()
            .filter_map(Result::ok)
            .flatten()
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    #[derive(Clone, Copy)]
    struct FailingRelayPublish;

    impl Discovery for FailingRelayPublish {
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

        async fn publish_relay_list(
            &self,
            _identity: &Identity,
            _sealed: &[u8],
            _seq: u64,
        ) -> io::Result<()> {
            Err(io::Error::other("simulated backend failure"))
        }
    }

    #[tokio::test]
    async fn multi_discovery_publish_relay_list_fails_when_all_backends_fail() {
        let admin = Identity::generate(&mut OsRng);

        // Empty MultiDiscovery is a no-op Ok(()).
        let empty = MultiDiscovery::new();
        assert!(empty
            .publish_relay_list(&admin, b"ZWRL1test", 1)
            .await
            .is_ok());

        // Non-empty where every backend fails returns Err.
        let all_fail = MultiDiscovery::new()
            .with(FailingRelayPublish)
            .with(FailingRelayPublish);
        assert!(all_fail
            .publish_relay_list(&admin, b"ZWRL1test", 1)
            .await
            .is_err());

        // If at least one backend succeeds, returns Ok(()).
        let partial_ok = MultiDiscovery::new()
            .with(FailingRelayPublish)
            .with(MockDiscovery::new());
        assert!(partial_ok
            .publish_relay_list(&admin, b"ZWRL1test", 1)
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn nostr_publish_one_relay_propagates_connect_and_rejection_errors() {
        // Closed local port -> connect error.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = listener.local_addr().unwrap();
        drop(listener);
        let err = publish_one_relay(
            format!("ws://{closed_addr}"),
            r#"["EVENT",{}]"#.to_string(),
            Duration::from_secs(2),
        )
        .await;
        assert!(err.is_err());

        // Mock WS server that replies with NIP-01 ["OK", id, false, reason].
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reject_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let _ = ws.next().await;
            let _ = ws
                .send(Message::Text(
                    r#"["OK","deadbeef",false,"blocked: policy"]"#.into(),
                ))
                .await;
            let _ = ws.close(None).await;
        });
        let err = publish_one_relay(
            format!("ws://{reject_addr}"),
            r#"["EVENT",{"id":"deadbeef"}]"#.to_string(),
            Duration::from_secs(2),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("blocked: policy"));

        // Mock WS server that replies with NIP-01 ["OK", id, true, ""].
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ok_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let _ = ws.next().await;
            let _ = ws
                .send(Message::Text(r#"["OK","deadbeef",true,""]"#.into()))
                .await;
            let _ = ws.close(None).await;
        });
        let ok_res = publish_one_relay(
            format!("ws://{ok_addr}"),
            r#"["EVENT",{"id":"deadbeef"}]"#.to_string(),
            Duration::from_secs(2),
        )
        .await;
        assert!(ok_res.is_ok());

        // NostrDiscovery::publish_relay_list succeeds when >= 1 relay accepts and fails when 0 do.
        let admin = Identity::generate(&mut OsRng);
        let secret = [0x42u8; 32];
        let fail_nostr = NostrDiscovery::new(vec![format!("ws://{closed_addr}")])
            .with_network_secret(secret)
            .with_timeout(Duration::from_secs(2));
        assert!(fail_nostr
            .publish_relay_list(&admin, b"ZWRL1test", 1)
            .await
            .is_err());

        // Mock WS server for NostrDiscovery partial success.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ok_addr2 = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let _ = ws.next().await;
            let _ = ws
                .send(Message::Text(r#"["OK","abc",true,""]"#.into()))
                .await;
            let _ = ws.close(None).await;
        });
        let partial_nostr = NostrDiscovery::new(vec![
            format!("ws://{closed_addr}"),
            format!("ws://{ok_addr2}"),
        ])
        .with_network_secret(secret)
        .with_timeout(Duration::from_secs(2));
        assert!(partial_nostr
            .publish_relay_list(&admin, b"ZWRL1test", 1)
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn nostr_publish_one_relay_propagates_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let err = publish_one_relay(
            format!("ws://{addr}"),
            r#"["EVENT",{}]"#.to_string(),
            Duration::from_millis(150),
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn aggregate_publish_results_semantics() {
        assert!(aggregate_publish_results(vec![Ok(())], "none").is_ok());
        assert!(
            aggregate_publish_results(vec![Err(io::Error::other("fail")), Ok(())], "none").is_ok()
        );
        let err = aggregate_publish_results(
            vec![
                Err(io::Error::other("first")),
                Err(io::Error::other("second")),
            ],
            "none",
        )
        .unwrap_err();
        assert!(err.to_string().contains("second"));
        assert!(aggregate_publish_results(Vec::new(), "no backends").is_err());
    }

    #[tokio::test]
    async fn dht_publish_relay_list_rejects_seq_overflow() {
        let Ok(dht) = DhtDiscovery::new() else {
            return;
        };
        let admin = Identity::generate(&mut OsRng);
        let err = dht
            .publish_relay_list(&admin, b"ZWRL1test", (i64::MAX as u64) + 1)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
