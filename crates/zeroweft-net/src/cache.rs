//! Lightweight persistent endpoint & handshake timestamp cache.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::Path;

use zeroweft_core::{verify_bytes, Identity, NodeId, MAX_DELEGATED_CERT_LIFETIME_SECS};

/// Maximum persisted enrollment delegation claims (FIFO-evicted).
pub const MAX_ENROLL_CLAIMS: usize = 256;

/// Wire magic for signed enrollment claims (`ZWCLAIM2`). The legacy unsigned
/// `ZWCLAIM1` format is rejected outright: anyone could forge a claim naming
/// any claimant, burning a delegation or triggering revocation of a peer
/// admitted under it.
pub const ENROLL_CLAIM_MAGIC: &[u8; 8] = b"ZWCLAIM2";

/// Domain separator for the claim signature payload:
/// `"zeroweft-v1-enroll-claim" || delegation_id || claimant || timestamp_be`.
const ENROLL_CLAIM_DOMAIN: &[u8] = b"zeroweft-v1-enroll-claim";

/// How far in the future a claim timestamp may be (clock-skew allowance,
/// matching the cert skew bound).
pub const ENROLL_CLAIM_MAX_FUTURE_SKEW_SECS: u64 = 300;

/// Maximum age of a gossiped claim. Deliberately asymmetric instead of a
/// ±300s freshness window: the signature is unforgeable, and replaying a
/// genuine claim *is* the intended first-claim propagation mechanism (a node
/// that joins hours later, or restarts from its persisted cache, must still
/// learn who claimed a delegation). The bound only retires claims once the
/// delegated cert they protect (max [`MAX_DELEGATED_CERT_LIFETIME_SECS`])
/// can no longer be valid anyway.
pub const ENROLL_CLAIM_MAX_AGE_SECS: u64 =
    MAX_DELEGATED_CERT_LIFETIME_SECS + ENROLL_CLAIM_MAX_FUTURE_SKEW_SECS;

/// First-claim binding of an enrollment delegation ID to a claimant node.
///
/// A claim is either *signed* (`timestamp`/`signature` present, created by
/// the claimant's own node and safe to gossip and persist) or *local-only*
/// (recorded by a node that admitted the claimant via cert + handshake
/// proof-of-possession; that node does not hold the claimant's private key
/// and therefore cannot sign or gossip it). Local-only claims still block a
/// second claimant on the recording node and are persisted under a distinct
/// cache marker so they are never mistaken for gossipable claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollClaim {
    pub delegation_id: [u8; 16],
    pub claimant: NodeId,
    pub timestamp: Option<u64>,
    pub signature: Option<[u8; 64]>,
}

impl EnrollClaim {
    /// Creates a signed claim; `identity` must be the claimant itself.
    pub fn sign(identity: &Identity, delegation_id: [u8; 16], timestamp: u64) -> Self {
        let claimant = identity.node_id();
        let signature =
            identity.sign_bytes(&claim_signing_payload(&delegation_id, &claimant, timestamp));
        Self {
            delegation_id,
            claimant,
            timestamp: Some(timestamp),
            signature: Some(signature),
        }
    }

    /// Creates an unsigned local-only claim (see type docs; never gossiped).
    pub fn local(delegation_id: [u8; 16], claimant: NodeId) -> Self {
        Self {
            delegation_id,
            claimant,
            timestamp: None,
            signature: None,
        }
    }

    pub fn is_signed(&self) -> bool {
        self.timestamp.is_some() && self.signature.is_some()
    }

    /// Verifies the Ed25519 signature against the claimant's public key.
    /// Does not check the timestamp window (see [`Self::verify_at`]); used
    /// when loading persisted claims, where an aged-but-genuine claim should
    /// still block a second claimant locally.
    pub fn verify_signature(&self) -> bool {
        match (self.timestamp, &self.signature) {
            (Some(ts), Some(sig)) => verify_bytes(
                &self.claimant,
                &claim_signing_payload(&self.delegation_id, &self.claimant, ts),
                sig,
            ),
            _ => false,
        }
    }

    /// Full gossip-acceptance check: valid signature and timestamp within
    /// `[now - ENROLL_CLAIM_MAX_AGE_SECS, now + ENROLL_CLAIM_MAX_FUTURE_SKEW_SECS]`.
    pub fn verify_at(&self, now_secs: u64) -> bool {
        let Some(ts) = self.timestamp else {
            return false;
        };
        if ts > now_secs.saturating_add(ENROLL_CLAIM_MAX_FUTURE_SKEW_SECS)
            || now_secs.saturating_sub(ts) > ENROLL_CLAIM_MAX_AGE_SECS
        {
            return false;
        }
        self.verify_signature()
    }

    /// Encodes as `ZWCLAIM2 || delegation_id(16) || claimant(32) ||
    /// timestamp_be(8) || signature(64)`. `None` for local-only claims.
    pub fn encode_gossip(&self) -> Option<Vec<u8>> {
        let (ts, sig) = (self.timestamp?, self.signature?);
        let mut out = Vec::with_capacity(8 + 16 + 32 + 8 + 64);
        out.extend_from_slice(ENROLL_CLAIM_MAGIC);
        out.extend_from_slice(&self.delegation_id);
        out.extend_from_slice(&self.claimant);
        out.extend_from_slice(&ts.to_be_bytes());
        out.extend_from_slice(&sig);
        Some(out)
    }

    /// Decodes a `ZWCLAIM2` gossip payload. Does not verify the signature;
    /// callers must run [`Self::verify_at`] before recording.
    pub fn decode_gossip(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 8 + 16 + 32 + 8 + 64 || !bytes.starts_with(ENROLL_CLAIM_MAGIC) {
            return None;
        }
        Some(Self {
            delegation_id: bytes[8..24].try_into().ok()?,
            claimant: bytes[24..56].try_into().ok()?,
            timestamp: Some(u64::from_be_bytes(bytes[56..64].try_into().ok()?)),
            signature: Some(bytes[64..128].try_into().ok()?),
        })
    }
}

fn claim_signing_payload(delegation_id: &[u8; 16], claimant: &NodeId, timestamp: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(ENROLL_CLAIM_DOMAIN.len() + 16 + 32 + 8);
    out.extend_from_slice(ENROLL_CLAIM_DOMAIN);
    out.extend_from_slice(delegation_id);
    out.extend_from_slice(claimant);
    out.extend_from_slice(&timestamp.to_be_bytes());
    out
}

/// Persists the last known working UDP endpoint and monotonic `HS_INIT` timestamp
/// per peer `NodeId` across restarts (backwards-compatible with 2-column files).
#[derive(Debug, Default, Clone)]
pub struct EndpointCache {
    entries: BTreeMap<NodeId, SocketAddr>,
    last_hs_ts: BTreeMap<NodeId, u64>,
    last_roster_version: Option<u64>,
    enroll_claims: Vec<EnrollClaim>,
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
            if let Some(rest) = line.strip_prefix("# claim2 ") {
                // Signed claim: `# claim2 <id_hex> <claimant_hex> <ts> <sig_hex>`.
                // The signature is re-verified on load so a tampered or
                // poisoned cache file cannot inject forged claims.
                let mut parts = rest.split_whitespace();
                if let (Some(id_hex), Some(node_hex), Some(ts_str), Some(sig_hex)) =
                    (parts.next(), parts.next(), parts.next(), parts.next())
                {
                    let parsed = (|| {
                        let id: [u8; 16] = crate::util::decode_hex_array(id_hex).ok()?;
                        let claimant: NodeId = crate::util::decode_hex_array(node_hex).ok()?;
                        let timestamp: u64 = ts_str.parse().ok()?;
                        let signature: [u8; 64] = crate::util::decode_hex_array(sig_hex).ok()?;
                        Some(EnrollClaim {
                            delegation_id: id,
                            claimant,
                            timestamp: Some(timestamp),
                            signature: Some(signature),
                        })
                    })();
                    if let Some(claim) = parsed.filter(|c| c.verify_signature()) {
                        cache.record_enroll_claim(claim);
                    }
                }
                continue;
            }
            if let Some(rest) = line.strip_prefix("# claim-local ") {
                // Local-only claim recorded at admission time (unsigned,
                // never gossiped): `# claim-local <id_hex> <claimant_hex>`.
                let mut parts = rest.split_whitespace();
                if let (Some(id_hex), Some(node_hex)) = (parts.next(), parts.next()) {
                    if let (Ok(id), Ok(node_id)) = (
                        crate::util::decode_hex_array::<16>(id_hex),
                        crate::util::decode_hex_array::<32>(node_hex),
                    ) {
                        {
                            cache.record_enroll_claim(EnrollClaim::local(id, node_id));
                        }
                    }
                }
                continue;
            }
            if line.starts_with("# claim ") {
                // Legacy unsigned `ZWCLAIM1`-era lines are dropped, not
                // migrated: they carry no signature, so they may be forged
                // claims persisted before the format change. Trusting them
                // (even as local-only) would preserve exactly the poisoning
                // ZWCLAIM2 exists to remove. A genuine claimant re-gossips a
                // signed claim on its next handshake.
                continue;
            }
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split_whitespace();
            let (Some(hex_id), Some(addr_str)) = (parts.next(), parts.next()) else {
                continue;
            };
            let Ok(node_id) = crate::util::decode_hex_array::<32>(hex_id) else {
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
        for claim in &self.enroll_claims {
            match (claim.timestamp, &claim.signature) {
                (Some(ts), Some(sig)) => {
                    buf.push_str("# claim2 ");
                    buf.push_str(&hex::encode(claim.delegation_id));
                    buf.push(' ');
                    buf.push_str(&hex::encode(claim.claimant));
                    buf.push(' ');
                    buf.push_str(&ts.to_string());
                    buf.push(' ');
                    buf.push_str(&hex::encode(sig));
                    buf.push('\n');
                }
                _ => {
                    buf.push_str("# claim-local ");
                    buf.push_str(&hex::encode(claim.delegation_id));
                    buf.push(' ');
                    buf.push_str(&hex::encode(claim.claimant));
                    buf.push('\n');
                }
            }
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

    pub fn enroll_claims(&self) -> &[EnrollClaim] {
        &self.enroll_claims
    }

    /// Records a first-claim delegation binding (FIFO-bounded to [`MAX_ENROLL_CLAIMS`]).
    ///
    /// First claim wins: a claim for an already-claimed delegation ID is
    /// rejected, except that a signed claim from the *same* claimant upgrades
    /// a local-only record (making it gossipable) or refreshes an older
    /// signed record. Returns `true` if the stored state changed.
    pub fn record_enroll_claim(&mut self, claim: EnrollClaim) -> bool {
        if let Some(existing) = self
            .enroll_claims
            .iter_mut()
            .find(|c| c.delegation_id == claim.delegation_id)
        {
            let upgrade = existing.claimant == claim.claimant
                && claim.is_signed()
                && (!existing.is_signed() || claim.timestamp > existing.timestamp);
            if upgrade {
                *existing = claim;
                return true;
            }
            return false;
        }
        if self.enroll_claims.len() >= MAX_ENROLL_CLAIMS {
            self.enroll_claims.remove(0);
        }
        self.enroll_claims.push(claim);
        true
    }

    pub fn iter(&self) -> impl Iterator<Item = (&NodeId, &SocketAddr)> {
        self.entries.iter()
    }
}

/// BLAKE3 `derive_key` context for scoping persisted `RelayListCache` files to
/// `(admin_pubkey, network_secret)`.
pub const RELAY_CACHE_SCOPE_CONTEXT: &str = "zeroweft-v1-relay-cache-scope";

/// Computes a hex-encoded scope identifier binding a [`RelayListCache`] to a
/// specific `(admin_pubkey, network_secret)` pair.
pub fn relay_cache_scope_id(admin_pubkey: &NodeId, network_secret: &[u8; 32]) -> String {
    let mut material = [0u8; 64];
    material[..32].copy_from_slice(admin_pubkey);
    material[32..].copy_from_slice(network_secret);
    hex::encode(blake3::derive_key(RELAY_CACHE_SCOPE_CONTEXT, &material))
}

/// Persisted `(scope_id, seq, relay_urls)` state for `ZWRL1` relay-list anti-rollback
/// and fast relay reconnect across restarts.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RelayListCache {
    pub scope_id: String,
    pub seq: u64,
    pub relay_urls: Vec<String>,
}

impl RelayListCache {
    /// Loads and validates a cached relay list from `path`, requiring an exact
    /// match with `expected_scope_id`.
    /// Returns `None` if missing, unreadable, corrupt, wrong scope, or invalid
    /// (logging a warning on corruption or scope mismatch).
    pub fn load(path: &Path, expected_scope_id: &str) -> Option<Self> {
        let raw = match fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "failed to read relay list cache");
                return None;
            }
        };
        let parsed: Self = match serde_json::from_str(&raw) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "ignoring corrupt relay list cache");
                return None;
            }
        };
        if parsed.scope_id != expected_scope_id {
            tracing::warn!(
                path = %path.display(),
                "ignoring relay list cache with mismatched scope_id"
            );
            return None;
        }
        if parsed.relay_urls.len() > zeroweft_core::MAX_RELAY_URLS {
            tracing::warn!(
                path = %path.display(),
                count = parsed.relay_urls.len(),
                "ignoring relay list cache exceeding MAX_RELAY_URLS"
            );
            return None;
        }
        if parsed
            .relay_urls
            .iter()
            .any(|u| zeroweft_core::validate_relay_url(u).is_err())
        {
            tracing::warn!(
                path = %path.display(),
                "ignoring relay list cache containing invalid URL"
            );
            return None;
        }
        Some(parsed)
    }

    /// Atomically writes the relay list cache to `path` with `0600` permissions on Unix.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        static TMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        use std::io::Write as _;

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let body =
            serde_json::to_vec(self).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let seq = TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let pid = std::process::id();
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("relay_list.json");
        let tmp = path.with_file_name(format!(".{file_name}.{pid}.{seq}.tmp"));

        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        if let Err(e) = file.write_all(&body).and_then(|()| file.sync_all()) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        drop(file);
        if let Err(e) = fs::rename(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    fn temp_cache_path(tag: &str) -> std::path::PathBuf {
        crate::util::test_temp_path(&format!("cache-{tag}")).with_extension("endpoints")
    }

    #[test]
    fn signed_and_local_claims_roundtrip_legacy_lines_dropped() {
        let claimant = Identity::generate(&mut OsRng);
        let local_claimant = Identity::generate(&mut OsRng);
        let signed = EnrollClaim::sign(&claimant, [0x11; 16], 1_700_000_000);
        let local = EnrollClaim::local([0x22; 16], local_claimant.node_id());

        let mut cache = EndpointCache::new();
        assert!(cache.record_enroll_claim(signed.clone()));
        assert!(cache.record_enroll_claim(local.clone()));

        let path = temp_cache_path("roundtrip");
        cache.save(&path).unwrap();
        // Append a legacy unsigned line and a forged signed line by hand:
        // both must be dropped on load.
        let mut content = std::fs::read_to_string(&path).unwrap();
        content.push_str(&format!(
            "# claim {} {}\n",
            hex::encode([0x33; 16]),
            hex::encode(claimant.node_id())
        ));
        let mut forged = EnrollClaim::sign(&claimant, [0x44; 16], 1_700_000_000);
        forged.signature.as_mut().unwrap()[0] ^= 0xFF;
        content.push_str(&format!(
            "# claim2 {} {} {} {}\n",
            hex::encode(forged.delegation_id),
            hex::encode(forged.claimant),
            forged.timestamp.unwrap(),
            hex::encode(forged.signature.unwrap())
        ));
        std::fs::write(&path, content).unwrap();

        let loaded = EndpointCache::load(&path).unwrap();
        assert_eq!(loaded.enroll_claims(), &[signed, local]);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn signed_claim_upgrades_local_record_same_claimant_only() {
        let claimant = Identity::generate(&mut OsRng);
        let other = Identity::generate(&mut OsRng);
        let id = [0x55; 16];
        let mut cache = EndpointCache::new();
        assert!(cache.record_enroll_claim(EnrollClaim::local(id, claimant.node_id())));
        // Different claimant cannot displace the first claim.
        assert!(!cache.record_enroll_claim(EnrollClaim::sign(&other, id, 100)));
        // Same claimant's signed claim upgrades the local record.
        let signed = EnrollClaim::sign(&claimant, id, 100);
        assert!(cache.record_enroll_claim(signed.clone()));
        assert_eq!(cache.enroll_claims(), &[signed]);
        // Older signed claim does not refresh; newer does.
        assert!(!cache.record_enroll_claim(EnrollClaim::sign(&claimant, id, 99)));
        assert!(cache.record_enroll_claim(EnrollClaim::sign(&claimant, id, 101)));
    }

    #[test]
    fn claim_verify_at_enforces_signature_and_timestamp_window() {
        let claimant = Identity::generate(&mut OsRng);
        let attacker = Identity::generate(&mut OsRng);
        let now = 1_700_000_000u64;

        let genuine = EnrollClaim::sign(&claimant, [1; 16], now);
        assert!(genuine.verify_at(now));
        assert!(genuine.verify_at(now + ENROLL_CLAIM_MAX_AGE_SECS));
        assert!(!genuine.verify_at(now + ENROLL_CLAIM_MAX_AGE_SECS + 1));

        // Future beyond skew allowance.
        let future = EnrollClaim::sign(
            &claimant,
            [1; 16],
            now + ENROLL_CLAIM_MAX_FUTURE_SKEW_SECS + 1,
        );
        assert!(!future.verify_at(now));

        // Attacker signs a claim naming the victim as claimant: the
        // signature does not verify under the victim's key.
        let mut forged = EnrollClaim::sign(&attacker, [1; 16], now);
        forged.claimant = claimant.node_id();
        assert!(!forged.verify_at(now));

        // Local-only claims never verify for gossip and cannot be encoded.
        let local = EnrollClaim::local([1; 16], claimant.node_id());
        assert!(!local.verify_at(now));
        assert!(local.encode_gossip().is_none());
    }

    #[test]
    fn relay_list_cache_roundtrip_and_validation() {
        let dir = std::env::temp_dir().join(format!("zw-relay-cache-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("relay_list.json");

        let admin = [0x11u8; 32];
        let other_admin = [0x22u8; 32];
        let secret = [0xaa; 32];
        let other_secret = [0xbb; 32];
        let scope = relay_cache_scope_id(&admin, &secret);
        let wrong_admin_scope = relay_cache_scope_id(&other_admin, &secret);
        let wrong_secret_scope = relay_cache_scope_id(&admin, &other_secret);

        let cache = RelayListCache {
            scope_id: scope.clone(),
            seq: 42,
            relay_urls: vec![
                "wss://r1.example.com:51878".to_string(),
                "wss://r2.example.com:51878".to_string(),
            ],
        };
        cache.save(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert_eq!(RelayListCache::load(&path, &scope), Some(cache));
        // Mismatched admin_pubkey or network_secret scope rejected.
        assert!(RelayListCache::load(&path, &wrong_admin_scope).is_none());
        assert!(RelayListCache::load(&path, &wrong_secret_scope).is_none());

        // Legacy unscoped cache file rejected.
        fs::write(
            &path,
            r#"{"seq":50,"relay_urls":["wss://r1.example.com:51878"]}"#,
        )
        .unwrap();
        assert!(RelayListCache::load(&path, &scope).is_none());

        // Invalid URL rejected.
        fs::write(
            &path,
            format!(
                r#"{{"scope_id":"{scope}","seq":50,"relay_urls":["https://bad.example.com"]}}"#
            ),
        )
        .unwrap();
        assert!(RelayListCache::load(&path, &scope).is_none());

        // Over MAX_RELAY_URLS rejected.
        fs::write(
            &path,
            format!(
                r#"{{"scope_id":"{scope}","seq":50,"relay_urls":["wss://a","wss://b","wss://c","wss://d","wss://e"]}}"#
            ),
        )
        .unwrap();
        assert!(RelayListCache::load(&path, &scope).is_none());

        // Corrupt JSON rejected gracefully.
        fs::write(&path, "{not json").unwrap();
        assert!(RelayListCache::load(&path, &scope).is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}
