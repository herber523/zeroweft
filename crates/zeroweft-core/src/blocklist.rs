//! Admin-signed peer revocation manifest (`SignedBlocklist`) with anti-rollback.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};

use crate::crypto::{Identity, NodeId};
use crate::wire::MAX_GOSSIP_PAYLOAD;
use crate::CoreError;

const BLOCKLIST_DOMAIN: &[u8] = b"zeroweft-v1-blocklist";

/// Leading magic byte identifying a paginated `BlocklistGossip` frame.
pub const GOSSIP_PAGE_MAGIC: u8 = 0x01;

/// Header length of a paginated `BlocklistGossip` frame:
/// `magic (1) + version (8) + page_idx (2) + page_total (2)`.
pub const GOSSIP_PAGE_HEADER_LEN: usize = 1 + 8 + 2 + 2;

/// Maximum encoded blocklist bytes carried per gossip page (`<= MAX_GOSSIP_PAYLOAD`).
pub const MAX_GOSSIP_CHUNK_DATA: usize = MAX_GOSSIP_PAYLOAD - GOSSIP_PAGE_HEADER_LEN;

const MAX_PENDING_GOSSIP_VERSIONS: usize = 8;

/// Maximum number of revoked nodes accepted in a single decoded blocklist.
pub const MAX_REVOKED_NODES: usize = 4096;

/// Errors returned when applying a [`SignedBlocklist`] to a [`BlocklistState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlocklistError {
    InvalidSignature,
    StaleVersion { current: u64, incoming: u64 },
}

impl core::fmt::Display for BlocklistError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            BlocklistError::InvalidSignature => write!(f, "invalid blocklist admin signature"),
            BlocklistError::StaleVersion { current, incoming } => {
                write!(
                    f,
                    "stale blocklist version {incoming} (current is {current})"
                )
            }
        }
    }
}

impl std::error::Error for BlocklistError {}

/// Versioned, Ed25519 admin-signed revocation manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedBlocklist {
    pub version: u64,
    pub issued_at: u64,
    pub revoked_nodes: Vec<NodeId>,
    pub signature: [u8; 64],
}

impl SignedBlocklist {
    /// Creates and signs a revocation manifest with the admin's Ed25519 identity.
    pub fn sign(
        admin: &Identity,
        version: u64,
        issued_at: u64,
        revoked_nodes: Vec<NodeId>,
    ) -> Self {
        let payload = signing_payload(version, issued_at, &revoked_nodes);
        let signature = admin.sign(&payload);
        Self {
            version,
            issued_at,
            revoked_nodes,
            signature,
        }
    }

    /// Verifies the manifest signature against `admin_pubkey`.
    pub fn verify(&self, admin_pubkey: &NodeId) -> bool {
        let Ok(vk) = VerifyingKey::from_bytes(admin_pubkey) else {
            return false;
        };
        let payload = signing_payload(self.version, self.issued_at, &self.revoked_nodes);
        let sig = Signature::from_bytes(&self.signature);
        vk.verify(&payload, &sig).is_ok()
    }

    /// Returns `true` if `node_id` appears in `revoked_nodes`.
    pub fn is_revoked(&self, node_id: &NodeId) -> bool {
        self.revoked_nodes.iter().any(|n| n == node_id)
    }

    /// Encodes the blocklist in explicit big-endian binary format.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 8 + 4 + self.revoked_nodes.len() * 32 + 64);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&(self.revoked_nodes.len() as u32).to_be_bytes());
        for node in &self.revoked_nodes {
            out.extend_from_slice(node);
        }
        out.extend_from_slice(&self.signature);
        out
    }

    /// Decodes a blocklist from binary format.
    pub fn decode(raw: &[u8]) -> Result<Self, CoreError> {
        if raw.len() < 8 + 8 + 4 + 64 {
            return Err(CoreError::InvalidWire("signed blocklist too short"));
        }
        let version = u64::from_be_bytes(raw[0..8].try_into().unwrap());
        let issued_at = u64::from_be_bytes(raw[8..16].try_into().unwrap());
        let count = u32::from_be_bytes(raw[16..20].try_into().unwrap()) as usize;
        if count > MAX_REVOKED_NODES {
            return Err(CoreError::InvalidWire("signed blocklist too many entries"));
        }
        let expected_len = 20 + count * 32 + 64;
        if raw.len() != expected_len {
            return Err(CoreError::InvalidWire("signed blocklist length mismatch"));
        }

        let mut revoked_nodes = Vec::with_capacity(count);
        let mut off = 20;
        for _ in 0..count {
            let node: NodeId = raw[off..off + 32].try_into().unwrap();
            revoked_nodes.push(node);
            off += 32;
        }
        let signature: [u8; 64] = raw[off..off + 64].try_into().unwrap();

        Ok(Self {
            version,
            issued_at,
            revoked_nodes,
            signature,
        })
    }

    /// Splits the encoded blocklist into paginated gossip payloads, each strictly
    /// `<= MAX_GOSSIP_PAYLOAD` (1100 bytes), framed with `(version, page_idx, page_total)`.
    pub fn encode_gossip_pages(&self) -> Vec<Vec<u8>> {
        let raw = self.encode();
        let slices: Vec<&[u8]> = raw.chunks(MAX_GOSSIP_CHUNK_DATA).collect();
        let page_total = slices.len() as u16;
        slices
            .into_iter()
            .enumerate()
            .map(|(idx, slice)| {
                let mut page = Vec::with_capacity(GOSSIP_PAGE_HEADER_LEN + slice.len());
                page.push(GOSSIP_PAGE_MAGIC);
                page.extend_from_slice(&self.version.to_be_bytes());
                page.extend_from_slice(&(idx as u16).to_be_bytes());
                page.extend_from_slice(&page_total.to_be_bytes());
                page.extend_from_slice(slice);
                debug_assert!(page.len() <= MAX_GOSSIP_PAYLOAD);
                page
            })
            .collect()
    }
}

/// Maximum number of pages accepted by [`BlocklistGossipReassembler`] for a single version.
pub const MAX_GOSSIP_PAGES: u16 = 64;

/// Bounded reassembler for paginated `BlocklistGossip` frames.
#[derive(Debug, Default, Clone)]
pub struct BlocklistGossipReassembler {
    pending: BTreeMap<u64, (u16, BTreeMap<u16, Vec<u8>>)>,
}

impl BlocklistGossipReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a single gossip plaintext payload (`<= MAX_GOSSIP_PAYLOAD`).
    ///
    /// Supports both paginated frames (`[0x01][version][idx][total][data]`) and
    /// legacy single-frame unpaged `SignedBlocklist` payloads.
    pub fn insert(&mut self, payload: &[u8]) -> Option<SignedBlocklist> {
        if payload.len() > MAX_GOSSIP_PAYLOAD {
            return None;
        }
        if payload.first() != Some(&GOSSIP_PAGE_MAGIC) || payload.len() <= GOSSIP_PAGE_HEADER_LEN {
            return SignedBlocklist::decode(payload).ok();
        }
        let version = u64::from_be_bytes(payload[1..9].try_into().ok()?);
        let page_idx = u16::from_be_bytes(payload[9..11].try_into().ok()?);
        let page_total = u16::from_be_bytes(payload[11..13].try_into().ok()?);
        if page_total == 0 || page_total > MAX_GOSSIP_PAGES || page_idx >= page_total {
            return None;
        }
        let data = &payload[GOSSIP_PAGE_HEADER_LEN..];

        if !self.pending.contains_key(&version) && self.pending.len() >= MAX_PENDING_GOSSIP_VERSIONS
        {
            if let Some(oldest) = self.pending.keys().next().copied() {
                self.pending.remove(&oldest);
            }
        }
        let entry = self
            .pending
            .entry(version)
            .or_insert_with(|| (page_total, BTreeMap::new()));
        if entry.0 != page_total {
            return None;
        }
        entry.1.insert(page_idx, data.to_vec());
        if entry.1.len() < usize::from(page_total) {
            return None;
        }

        let (_, pages) = self.pending.remove(&version)?;
        let mut full = Vec::new();
        for idx in 0..page_total {
            full.extend_from_slice(pages.get(&idx)?);
        }
        SignedBlocklist::decode(&full).ok()
    }
}

/// Tracks the latest verified [`SignedBlocklist`] with strict monotonic version enforcement.
#[derive(Debug, Clone)]
pub struct BlocklistState {
    admin_pubkey: NodeId,
    current_version: u64,
    has_loaded: bool,
    revoked: BTreeSet<NodeId>,
}

impl BlocklistState {
    pub fn new(admin_pubkey: NodeId) -> Self {
        Self {
            admin_pubkey,
            current_version: 0,
            has_loaded: false,
            revoked: BTreeSet::new(),
        }
    }

    pub fn current_version(&self) -> Option<u64> {
        self.has_loaded.then_some(self.current_version)
    }

    pub fn is_revoked(&self, node_id: &NodeId) -> bool {
        self.revoked.contains(node_id)
    }

    /// Validates signature and monotonic version, updates the revocation set,
    /// and returns the list of all revoked nodes in the newly applied manifest.
    pub fn apply(&mut self, list: &SignedBlocklist) -> Result<Vec<NodeId>, BlocklistError> {
        if !list.verify(&self.admin_pubkey) {
            return Err(BlocklistError::InvalidSignature);
        }
        if self.has_loaded && list.version <= self.current_version {
            return Err(BlocklistError::StaleVersion {
                current: self.current_version,
                incoming: list.version,
            });
        }
        self.has_loaded = true;
        self.current_version = list.version;
        self.revoked = list.revoked_nodes.iter().copied().collect();
        Ok(list.revoked_nodes.clone())
    }
}

fn signing_payload(version: u64, issued_at: u64, revoked_nodes: &[NodeId]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(BLOCKLIST_DOMAIN.len() + 8 + 8 + 4 + revoked_nodes.len() * 32);
    buf.extend_from_slice(BLOCKLIST_DOMAIN);
    buf.extend_from_slice(&version.to_be_bytes());
    buf.extend_from_slice(&issued_at.to_be_bytes());
    buf.extend_from_slice(&(revoked_nodes.len() as u32).to_be_bytes());
    for node in revoked_nodes {
        buf.extend_from_slice(node);
    }
    buf
}
