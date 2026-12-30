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
use rand_core::{OsRng, RngCore};
use zeroweft_core::{verify_bytes, Identity, NodeId};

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
    let mut nonce = [0u8; ENVELOPE_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);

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

    let mut aux_rand = [0u8; 32];
    OsRng.fill_bytes(&mut aux_rand);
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

async fn publish_one_relay(relay_url: String, event_msg: String, timeout: Duration) {
    let fut = async move {
        let Ok((mut ws, _)) = connect_async(&relay_url).await else {
            return;
        };
        if ws.send(Message::Text(event_msg.into())).await.is_err() {
            return;
        }
        // Check relay OK response so NIP-01 rejections are never silent.
        if let Some(Ok(Message::Text(text))) = ws.next().await {
            if let Ok(arr) = serde_json::from_str::<Value>(&text) {
                if arr.get(0).and_then(Value::as_str) == Some("OK")
                    && arr.get(2).and_then(Value::as_bool) == Some(false)
                {
                    let id = arr.get(1).and_then(Value::as_str).unwrap_or("?");
                    let reason = arr.get(3).and_then(Value::as_str).unwrap_or("rejected");
                    tracing::warn!(%relay_url, %id, %reason, "nostr relay rejected event");
                }
            }
        }
        let _ = ws.send(Message::Close(None)).await;
    };
    let _ = tokio::time::timeout(timeout, fut).await;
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
        join_all(futs).await;
        Ok(())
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
}

/// Internal boxed adapter enabling [`MultiDiscovery`] to compose heterogeneous
/// [`Discovery`] backends without changing the public trait signature.
trait BoxedDiscovery: Send + Sync {
    fn publish_boxed<'a>(
        &'a self,
        identity: &'a Identity,
        announcement: &'a PeerAnnouncement,
    ) -> std::pin::Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>;

    fn lookup_boxed<'a>(
        &'a self,
        node_id: &'a NodeId,
    ) -> std::pin::Pin<Box<dyn Future<Output = io::Result<Option<PeerAnnouncement>>> + Send + 'a>>;
}

impl<D: Discovery> BoxedDiscovery for D {
    fn publish_boxed<'a>(
        &'a self,
        identity: &'a Identity,
        announcement: &'a PeerAnnouncement,
    ) -> std::pin::Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(self.publish(identity, announcement))
    }

    fn lookup_boxed<'a>(
        &'a self,
        node_id: &'a NodeId,
    ) -> std::pin::Pin<Box<dyn Future<Output = io::Result<Option<PeerAnnouncement>>> + Send + 'a>>
    {
        Box::pin(self.lookup(node_id))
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
        join_all(futs).await;
        Ok(())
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
}
