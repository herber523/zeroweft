//! Paged admin-signed peer roster (`RosterMeta` + `RosterPage`) designed for
//! BEP 44 DHT items (`salt = "meta"`, `"p0"`, `"p1"`, ...) strictly `<= 950 B`.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::crypto::{verify_bytes, Identity, NodeId};
use crate::CoreError;

/// Strict maximum encoded byte size per [`RosterPage`] for BEP 44 compatibility.
pub const MAX_ROSTER_PAGE_BYTES: usize = 950;

/// Maximum UTF-8 byte length of a [`RosterEntry`] name.
pub const MAX_ROSTER_NAME_LEN: usize = 32;

/// Maximum advertised CIDR routes carried per [`RosterEntry`].
pub const MAX_ROSTER_ROUTES_PER_ENTRY: usize = 8;

/// Maximum ACL rule strings carried per [`RosterEntry`].
pub const MAX_ROSTER_ACLS_PER_ENTRY: usize = 8;

/// Maximum UTF-8 byte length of a single route CIDR or ACL rule string.
pub const MAX_ROSTER_ITEM_LEN: usize = 64;

/// Maximum allowed future clock skew for [`RosterMeta::issued_at`].
pub const MAX_ROSTER_FUTURE_SKEW_SECS: u64 = 120;

/// Gossip frame prefix for [`RosterMeta`] inside encrypted `BlocklistGossip` frames.
pub const ROSTER_META_GOSSIP_MAGIC: &[u8; 8] = b"ZWROSTM1";

/// Gossip frame prefix for [`RosterPage`] inside encrypted `BlocklistGossip` frames.
pub const ROSTER_PAGE_GOSSIP_MAGIC: &[u8; 8] = b"ZWROSTP1";

/// Maximum concurrent roster versions buffered by [`RosterGossipReassembler`].
const MAX_PENDING_ROSTER_VERSIONS: usize = 4;

/// Maximum pages buffered per version by [`RosterGossipReassembler`].
const MAX_PENDING_ROSTER_PAGES: usize = 64;

const ROSTER_META_TYPE: u8 = 1;
const ROSTER_PAGE_TYPE: u8 = 2;
/// Extended page format (v2) carrying per-entry `advertised_routes` and `acl_rules`.
/// Emitted only when at least one entry on the page has non-empty routes or ACLs so
/// v0.3.x pages remain byte-for-byte compatible.
const ROSTER_PAGE_V2_TYPE: u8 = 3;
const ROSTER_META_DOMAIN: &[u8] = b"zeroweft-v1-roster-meta";
const ROSTER_PAGE_DOMAIN: &[u8] = b"zeroweft-v1-roster-page";
const PAGE_FIXED_OVERHEAD: usize = 1 + 8 + 2 + 2 + 64; // type + ver + idx + count + sig

/// Single peer entry inside a [`RosterPage`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterEntry {
    pub node_id: NodeId,
    pub name: String,
    pub advertised_routes: Vec<String>,
    pub acl_rules: Vec<String>,
}

impl RosterEntry {
    pub fn simple(node_id: NodeId, name: String) -> Self {
        Self {
            node_id,
            name,
            advertised_routes: Vec::new(),
            acl_rules: Vec::new(),
        }
    }

    fn has_extensions(&self) -> bool {
        !self.advertised_routes.is_empty() || !self.acl_rules.is_empty()
    }

    fn encoded_len(&self, extended: bool) -> usize {
        let base = 32 + 1 + self.name.len();
        if !extended {
            return base;
        }
        let routes: usize = 1 + self
            .advertised_routes
            .iter()
            .map(|s| 1 + s.len())
            .sum::<usize>();
        let acls: usize = 1 + self.acl_rules.iter().map(|s| 1 + s.len()).sum::<usize>();
        base + routes + acls
    }
}

/// Signed metadata describing the latest roster version (`salt = "meta"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterMeta {
    pub version: u64,
    pub page_count: u16,
    pub issued_at: u64,
    pub admin_sig: [u8; 64],
}

impl RosterMeta {
    pub fn verify(&self, admin_pubkey: &NodeId) -> bool {
        let unsigned = encode_meta_unsigned(self.version, self.page_count, self.issued_at);
        let payload = domain_payload(ROSTER_META_DOMAIN, &unsigned);
        verify_bytes(admin_pubkey, &payload, &self.admin_sig)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = encode_meta_unsigned(self.version, self.page_count, self.issued_at);
        out.extend_from_slice(&self.admin_sig);
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self, CoreError> {
        if raw.len() != 1 + 8 + 2 + 8 + 64 {
            return Err(CoreError::InvalidWire("roster meta length mismatch"));
        }
        if raw[0] != ROSTER_META_TYPE {
            return Err(CoreError::InvalidWire("roster meta type mismatch"));
        }
        let version = u64::from_be_bytes(raw[1..9].try_into().unwrap());
        let page_count = u16::from_be_bytes(raw[9..11].try_into().unwrap());
        let issued_at = u64::from_be_bytes(raw[11..19].try_into().unwrap());
        let admin_sig: [u8; 64] = raw[19..83].try_into().unwrap();
        Ok(Self {
            version,
            page_count,
            issued_at,
            admin_sig,
        })
    }
}

/// Signed page of roster entries (`salt = "p0"`, `"p1"`, ...), strictly `<= 950 B`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterPage {
    pub version: u64,
    pub page_index: u16,
    pub entries: Vec<RosterEntry>,
    pub admin_sig: [u8; 64],
}

impl RosterPage {
    pub fn verify(&self, admin_pubkey: &NodeId) -> bool {
        if self.entries.iter().any(|e| {
            e.name.len() > MAX_ROSTER_NAME_LEN
                || e.advertised_routes.len() > MAX_ROSTER_ROUTES_PER_ENTRY
                || e.acl_rules.len() > MAX_ROSTER_ACLS_PER_ENTRY
                || e.advertised_routes
                    .iter()
                    .chain(e.acl_rules.iter())
                    .any(|s| s.len() > MAX_ROSTER_ITEM_LEN)
        }) {
            return false;
        }
        let unsigned = encode_page_unsigned(self.version, self.page_index, &self.entries);
        if unsigned.len() + 64 > MAX_ROSTER_PAGE_BYTES {
            return false;
        }
        let payload = domain_payload(ROSTER_PAGE_DOMAIN, &unsigned);
        verify_bytes(admin_pubkey, &payload, &self.admin_sig)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = encode_page_unsigned(self.version, self.page_index, &self.entries);
        out.extend_from_slice(&self.admin_sig);
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self, CoreError> {
        if raw.len() > MAX_ROSTER_PAGE_BYTES {
            return Err(CoreError::InvalidWire("roster page exceeds 950 bytes"));
        }
        if raw.len() < PAGE_FIXED_OVERHEAD {
            return Err(CoreError::InvalidWire("roster page too short"));
        }
        let page_type = raw[0];
        if page_type != ROSTER_PAGE_TYPE && page_type != ROSTER_PAGE_V2_TYPE {
            return Err(CoreError::InvalidWire("roster page type mismatch"));
        }
        let extended = page_type == ROSTER_PAGE_V2_TYPE;
        let version = u64::from_be_bytes(raw[1..9].try_into().unwrap());
        let page_index = u16::from_be_bytes(raw[9..11].try_into().unwrap());
        let count = u16::from_be_bytes(raw[11..13].try_into().unwrap()) as usize;

        let mut off = 13;
        let sig_start = raw.len() - 64;
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            if off + 33 > sig_start {
                return Err(CoreError::InvalidWire("truncated roster entry"));
            }
            let node_id: NodeId = raw[off..off + 32].try_into().unwrap();
            let name_len = raw[off + 32] as usize;
            off += 33;
            if name_len > MAX_ROSTER_NAME_LEN || off + name_len > sig_start {
                return Err(CoreError::InvalidWire("invalid roster entry name length"));
            }
            let name = core::str::from_utf8(&raw[off..off + name_len])
                .map_err(|_| CoreError::InvalidWire("roster entry name is not valid UTF-8"))?
                .to_string();
            off += name_len;
            let (advertised_routes, acl_rules) = if extended {
                let routes =
                    decode_string_list(raw, &mut off, sig_start, MAX_ROSTER_ROUTES_PER_ENTRY)?;
                let acls = decode_string_list(raw, &mut off, sig_start, MAX_ROSTER_ACLS_PER_ENTRY)?;
                (routes, acls)
            } else {
                (Vec::new(), Vec::new())
            };
            entries.push(RosterEntry {
                node_id,
                name,
                advertised_routes,
                acl_rules,
            });
        }
        if off != sig_start {
            return Err(CoreError::InvalidWire("roster page trailing bytes"));
        }
        let admin_sig: [u8; 64] = raw[sig_start..].try_into().unwrap();
        Ok(Self {
            version,
            page_index,
            entries,
            admin_sig,
        })
    }
}

/// Splits and signs a full roster into BEP 44-sized [`RosterPage`]s plus [`RosterMeta`].
pub struct RosterBuilder;

impl RosterBuilder {
    pub fn build_pages(
        version: u64,
        issued_at: u64,
        entries: &[RosterEntry],
        admin: &Identity,
    ) -> Result<(RosterMeta, Vec<RosterPage>), CoreError> {
        let mut pages = Vec::new();
        let mut current: Vec<RosterEntry> = Vec::new();
        let mut current_extended = false;

        for entry in entries {
            if entry.name.len() > MAX_ROSTER_NAME_LEN {
                return Err(CoreError::InvalidWire("roster entry name exceeds 32 bytes"));
            }
            if entry.advertised_routes.len() > MAX_ROSTER_ROUTES_PER_ENTRY
                || entry.acl_rules.len() > MAX_ROSTER_ACLS_PER_ENTRY
                || entry
                    .advertised_routes
                    .iter()
                    .chain(entry.acl_rules.iter())
                    .any(|s| s.len() > MAX_ROSTER_ITEM_LEN)
            {
                return Err(CoreError::InvalidWire(
                    "roster entry routes/ACLs exceed limits",
                ));
            }
            let next_extended = current_extended || entry.has_extensions();
            let projected_size: usize = PAGE_FIXED_OVERHEAD
                + current
                    .iter()
                    .map(|e| e.encoded_len(next_extended))
                    .sum::<usize>()
                + entry.encoded_len(next_extended);
            if entry.encoded_len(entry.has_extensions()) + PAGE_FIXED_OVERHEAD
                > MAX_ROSTER_PAGE_BYTES
            {
                return Err(CoreError::InvalidWire(
                    "single roster entry exceeds 950-byte page limit",
                ));
            }
            if !current.is_empty() && projected_size > MAX_ROSTER_PAGE_BYTES {
                let page_index = pages.len() as u16;
                pages.push(sign_page(version, page_index, current, admin));
                current = Vec::new();
                current_extended = false;
            }
            current_extended |= entry.has_extensions();
            current.push(entry.clone());
        }
        if !current.is_empty() {
            let page_index = pages.len() as u16;
            pages.push(sign_page(version, page_index, current, admin));
        }

        let page_count = pages.len() as u16;
        let unsigned_meta = encode_meta_unsigned(version, page_count, issued_at);
        let admin_sig = admin.sign(&domain_payload(ROSTER_META_DOMAIN, &unsigned_meta));
        let meta = RosterMeta {
            version,
            page_count,
            issued_at,
            admin_sig,
        };
        Ok((meta, pages))
    }
}

/// Errors returned when verifying a paged [`SignedRoster`](RosterVerifier).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RosterError {
    InvalidMetaSignature,
    InvalidPageSignature(u16),
    EmptyRoster,
    FutureTimestamp { issued_at: u64, now: u64 },
    StaleVersion { current: u64, incoming: u64 },
    PageCountMismatch { expected: u16, got: usize },
    PageVersionMismatch { page_index: u16 },
    MissingPage(u16),
    DuplicatePage(u16),
    DuplicateNode(NodeId),
}

impl core::fmt::Display for RosterError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for RosterError {}

/// Stateful verifier enforcing signatures, completeness, and monotonic anti-rollback.
#[derive(Debug, Clone)]
pub struct RosterVerifier {
    admin_pubkey: NodeId,
    current_version: Option<u64>,
}

impl RosterVerifier {
    pub fn new(admin_pubkey: NodeId) -> Self {
        Self {
            admin_pubkey,
            current_version: None,
        }
    }

    /// Creates a verifier pre-seeded with a persisted anti-rollback version floor.
    pub fn with_last_version(admin_pubkey: NodeId, last_version: u64) -> Self {
        Self {
            admin_pubkey,
            current_version: Some(last_version),
        }
    }

    pub fn current_version(&self) -> Option<u64> {
        self.current_version
    }

    /// Verifies `meta` and all `pages` against the current wall-clock time.
    pub fn verify_and_assemble(
        &mut self,
        meta: &RosterMeta,
        pages: &[RosterPage],
    ) -> Result<Vec<RosterEntry>, RosterError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.verify_and_assemble_at(meta, pages, now)
    }

    /// Verifies `meta` and all `pages` at unix timestamp `now`, advances `current_version`,
    /// and returns all entries.
    pub fn verify_and_assemble_at(
        &mut self,
        meta: &RosterMeta,
        pages: &[RosterPage],
        now: u64,
    ) -> Result<Vec<RosterEntry>, RosterError> {
        if !meta.verify(&self.admin_pubkey) {
            return Err(RosterError::InvalidMetaSignature);
        }
        if meta.page_count == 0 {
            return Err(RosterError::EmptyRoster);
        }
        if meta.issued_at > now.saturating_add(MAX_ROSTER_FUTURE_SKEW_SECS) {
            return Err(RosterError::FutureTimestamp {
                issued_at: meta.issued_at,
                now,
            });
        }
        if let Some(current) = self.current_version {
            if meta.version <= current {
                return Err(RosterError::StaleVersion {
                    current,
                    incoming: meta.version,
                });
            }
        }
        if pages.len() != usize::from(meta.page_count) {
            return Err(RosterError::PageCountMismatch {
                expected: meta.page_count,
                got: pages.len(),
            });
        }

        let mut indexed: BTreeMap<u16, &RosterPage> = BTreeMap::new();
        for page in pages {
            if page.version != meta.version {
                return Err(RosterError::PageVersionMismatch {
                    page_index: page.page_index,
                });
            }
            if !page.verify(&self.admin_pubkey) {
                return Err(RosterError::InvalidPageSignature(page.page_index));
            }
            if indexed.insert(page.page_index, page).is_some() {
                return Err(RosterError::DuplicatePage(page.page_index));
            }
        }

        let mut out = Vec::new();
        let mut seen_nodes: BTreeSet<NodeId> = BTreeSet::new();
        for idx in 0..meta.page_count {
            let page = indexed.get(&idx).ok_or(RosterError::MissingPage(idx))?;
            for entry in &page.entries {
                if !seen_nodes.insert(entry.node_id) {
                    return Err(RosterError::DuplicateNode(entry.node_id));
                }
                out.push(entry.clone());
            }
        }
        self.current_version = Some(meta.version);
        Ok(out)
    }
}

fn sign_page(
    version: u64,
    page_index: u16,
    entries: Vec<RosterEntry>,
    admin: &Identity,
) -> RosterPage {
    let unsigned = encode_page_unsigned(version, page_index, &entries);
    let admin_sig = admin.sign(&domain_payload(ROSTER_PAGE_DOMAIN, &unsigned));
    RosterPage {
        version,
        page_index,
        entries,
        admin_sig,
    }
}

fn encode_meta_unsigned(version: u64, page_count: u16, issued_at: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 8 + 2 + 8 + 64);
    out.push(ROSTER_META_TYPE);
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&page_count.to_be_bytes());
    out.extend_from_slice(&issued_at.to_be_bytes());
    out
}

fn decode_string_list(
    raw: &[u8],
    off: &mut usize,
    sig_start: usize,
    max_items: usize,
) -> Result<Vec<String>, CoreError> {
    if *off >= sig_start {
        return Err(CoreError::InvalidWire("truncated roster extension list"));
    }
    let count = raw[*off] as usize;
    *off += 1;
    if count > max_items {
        return Err(CoreError::InvalidWire("roster extension list too long"));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if *off >= sig_start {
            return Err(CoreError::InvalidWire("truncated roster extension item"));
        }
        let len = raw[*off] as usize;
        *off += 1;
        if len > MAX_ROSTER_ITEM_LEN || *off + len > sig_start {
            return Err(CoreError::InvalidWire(
                "invalid roster extension item length",
            ));
        }
        let s = core::str::from_utf8(&raw[*off..*off + len])
            .map_err(|_| CoreError::InvalidWire("roster extension item is not valid UTF-8"))?
            .to_string();
        *off += len;
        out.push(s);
    }
    Ok(out)
}

fn encode_string_list(out: &mut Vec<u8>, items: &[String]) {
    out.push(items.len() as u8);
    for s in items {
        let b = s.as_bytes();
        out.push(b.len() as u8);
        out.extend_from_slice(b);
    }
}

fn encode_page_unsigned(version: u64, page_index: u16, entries: &[RosterEntry]) -> Vec<u8> {
    let extended = entries.iter().any(RosterEntry::has_extensions);
    let mut out = Vec::with_capacity(MAX_ROSTER_PAGE_BYTES);
    out.push(if extended {
        ROSTER_PAGE_V2_TYPE
    } else {
        ROSTER_PAGE_TYPE
    });
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&page_index.to_be_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_be_bytes());
    for entry in entries {
        out.extend_from_slice(&entry.node_id);
        let nb = entry.name.as_bytes();
        out.push(nb.len() as u8);
        out.extend_from_slice(nb);
        if extended {
            encode_string_list(&mut out, &entry.advertised_routes);
            encode_string_list(&mut out, &entry.acl_rules);
        }
    }
    out
}

fn domain_payload(domain: &[u8], unsigned: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(domain.len() + unsigned.len());
    out.extend_from_slice(domain);
    out.extend_from_slice(unsigned);
    out
}

/// Encodes a [`RosterMeta`] for transport inside an encrypted `BlocklistGossip` frame.
pub fn encode_roster_meta_gossip(meta: &RosterMeta) -> Vec<u8> {
    let encoded = meta.encode();
    let mut out = Vec::with_capacity(ROSTER_META_GOSSIP_MAGIC.len() + encoded.len());
    out.extend_from_slice(ROSTER_META_GOSSIP_MAGIC);
    out.extend_from_slice(&encoded);
    debug_assert!(out.len() <= crate::wire::MAX_GOSSIP_PAYLOAD);
    out
}

/// Encodes a [`RosterPage`] for transport inside an encrypted `BlocklistGossip` frame.
pub fn encode_roster_page_gossip(page: &RosterPage) -> Vec<u8> {
    let encoded = page.encode();
    let mut out = Vec::with_capacity(ROSTER_PAGE_GOSSIP_MAGIC.len() + encoded.len());
    out.extend_from_slice(ROSTER_PAGE_GOSSIP_MAGIC);
    out.extend_from_slice(&encoded);
    debug_assert!(out.len() <= crate::wire::MAX_GOSSIP_PAYLOAD);
    out
}

#[derive(Debug, Default)]
struct PendingRoster {
    meta: Option<RosterMeta>,
    pages: BTreeMap<u16, RosterPage>,
}

/// Bounded reassembler collecting gossiped `ZWROSTM1` + `ZWROSTP1` payloads
/// into a complete `(RosterMeta, Vec<RosterPage>)` pair ready for verification.
#[derive(Debug, Default)]
pub struct RosterGossipReassembler {
    pending: BTreeMap<u64, PendingRoster>,
}

impl RosterGossipReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a gossip plaintext payload (`<= MAX_GOSSIP_PAYLOAD`).
    /// Returns `Some((meta, pages))` once all pages for a version have arrived.
    pub fn insert(&mut self, payload: &[u8]) -> Option<(RosterMeta, Vec<RosterPage>)> {
        if payload.len() > crate::wire::MAX_GOSSIP_PAYLOAD {
            return None;
        }
        let version = if let Some(rest) = payload.strip_prefix(ROSTER_META_GOSSIP_MAGIC) {
            let meta = RosterMeta::decode(rest).ok()?;
            if meta.page_count == 0 || usize::from(meta.page_count) > MAX_PENDING_ROSTER_PAGES {
                return None;
            }
            let version = meta.version;
            self.ensure_capacity(version);
            self.pending.entry(version).or_default().meta = Some(meta);
            version
        } else {
            let rest = payload.strip_prefix(ROSTER_PAGE_GOSSIP_MAGIC)?;
            let page = RosterPage::decode(rest).ok()?;
            let version = page.version;
            self.ensure_capacity(version);
            let entry = self.pending.entry(version).or_default();
            if entry.pages.len() >= MAX_PENDING_ROSTER_PAGES
                && !entry.pages.contains_key(&page.page_index)
            {
                return None;
            }
            entry.pages.insert(page.page_index, page);
            version
        };

        let ready = self
            .pending
            .get(&version)
            .and_then(|entry| {
                entry
                    .meta
                    .as_ref()
                    .map(|m| (m.page_count, entry.pages.len()))
            })
            .is_some_and(|(expected, got)| got == usize::from(expected));
        if !ready {
            return None;
        }
        let entry = self.pending.remove(&version)?;
        let meta = entry.meta?;
        self.pending.retain(|&v, _| v > version);
        Some((meta, entry.pages.into_values().collect()))
    }

    fn ensure_capacity(&mut self, incoming_version: u64) {
        if self.pending.contains_key(&incoming_version) {
            return;
        }
        while self.pending.len() >= MAX_PENDING_ROSTER_VERSIONS {
            if let Some(&oldest) = self.pending.keys().next() {
                self.pending.remove(&oldest);
            } else {
                break;
            }
        }
    }
}
