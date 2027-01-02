//! Peer table and longest-prefix L3 routing (`allowed_ips`).

use crate::util::short_node_id;
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ipnet::IpNet;
use zeroweft_core::{
    derive_node_ipv4, derive_node_ipv6, derive_x25519_public_from_ed25519, Identity, NodeCert,
    NodeId, PeerConfig, RosterError, RosterMeta, RosterPage, RosterVerifier, SessionEngine,
};

use crate::acl::{allow_packet, parse_acl_rule, AclRule};
use crate::routes::{is_public_ip, is_public_ipv4, is_safe_routable_cidr};
use zeroweft_tun::{extract_dst_ip, extract_src_ip};

/// Returns the local node's derived mesh IPv4 `/32` and IPv6 `/128` prefixes.
pub fn local_mesh_ips(node_id: &NodeId) -> Vec<IpNet> {
    vec![
        IpNet::from(IpAddr::V4(derive_node_ipv4(node_id))),
        IpNet::from(IpAddr::V6(derive_node_ipv6(node_id))),
    ]
}

/// Validates an inbound decrypted L3 packet against anti-spoofing, IPv4-only exit-node policy,
/// bidirectional anti-pivot boundaries, and ACLs.
///
/// - When `is_exit_peer` is `true` (client receiving return traffic from its configured
///   `exit_node`), public IPv4 source IPs are accepted in addition to `allowed_ips`, AND
///   the destination MUST be in `local_allowed_dst` (reverse-pivot guard blocking LAN,
///   loopback, metadata, or arbitrary destinations).
/// - Otherwise, `src_ip` must strictly match `allowed_ips` (anti-spoofing).
/// - When `is_exit_peer` is `false` and `advertise_exit_node` is `true` (exit server),
///   destinations MUST be in `local_allowed_dst` (server's own mesh traffic) OR strictly
///   public IPv4 (`is_public_ipv4(dst_ip)`), blocking RFC1918 LAN, loopback, link-local /
///   cloud metadata (`169.254.169.254`), other peers' CGNAT IPs, and public IPv6.
/// - When `is_exit_peer` is `false` and `advertise_exit_node` is `false`, packets destined
///   for any public IP (IPv4 or IPv6) are dropped.
/// - Peer ACL rules are always enforced.
pub fn allow_inbound_packet(
    allowed_ips: &[IpNet],
    acl_rules: &[AclRule],
    local_allowed_dst: &[IpNet],
    is_exit_peer: bool,
    advertise_exit_node: bool,
    plaintext: &[u8],
) -> bool {
    let Some(src_ip) = extract_src_ip(plaintext) else {
        return false;
    };
    let src_ok = allowed_ips.iter().any(|net| net.contains(&src_ip))
        || (is_exit_peer && is_public_ipv4(src_ip));
    if !src_ok {
        return false;
    }
    if is_exit_peer || advertise_exit_node {
        let Some(dst_ip) = extract_dst_ip(plaintext) else {
            return false;
        };
        let dst_is_local = local_allowed_dst.iter().any(|net| net.contains(&dst_ip));
        if is_exit_peer {
            if !dst_is_local {
                return false;
            }
        } else if !dst_is_local && !is_public_ipv4(dst_ip) {
            return false;
        }
    } else if let Some(dst_ip) = extract_dst_ip(plaintext) {
        if is_public_ip(dst_ip) {
            return false;
        }
    }
    allow_packet(acl_rules, plaintext)
}

/// Maximum number of peers allowed in [`PeerTable`] when admitting dynamically via NodeCert.
pub const MAX_DYNAMIC_PEERS: usize = 256;

/// Static peer configuration passed into [`Tunnel`](crate::Tunnel).
#[derive(Debug, Clone)]
pub struct PeerSpec {
    pub node_id: NodeId,
    pub x25519_public: [u8; 32],
    pub allowed_ips: Vec<IpNet>,
    pub endpoint: Option<SocketAddr>,
    pub allowed_subnets: Vec<IpNet>,
    pub acl_rules: Vec<AclRule>,
}

/// Runtime state for a single configured peer.
pub struct PeerEntry {
    pub node_id: NodeId,
    pub name: Option<String>,
    pub allowed_ips: Vec<IpNet>,
    pub allowed_subnets: Vec<IpNet>,
    pub acl_rules: Vec<AclRule>,
    pub endpoint: Option<SocketAddr>,
    pub relay_peer: Option<NodeId>,
    pub learned_relay_peer: Option<NodeId>,
    /// Whether this peer advertised `can_relay` (`0x06` PeerRelay forwarding) via discovery.
    pub can_relay: bool,
    pub candidate_endpoints: Vec<SocketAddr>,
    pub engine: SessionEngine,
    pub last_handshake_attempt: Option<Instant>,
    pub last_discovery_lookup: Option<Instant>,
    pub last_announcement_ts: Option<u64>,
    pub lookup_failures: u32,
    pub last_authenticated_rx: Option<Instant>,
    pub last_rx: Option<Instant>,
    pub last_tx: Option<Instant>,
    pub established_at: Option<Instant>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub fast_tx_bytes: Arc<AtomicU64>,
    pub fast_tx_packets: Arc<AtomicU64>,
    /// Monotonic milliseconds since tunnel start + 1 (`0` = no fast-path TX yet).
    pub fast_last_tx_ms: Arc<AtomicU64>,
    pub fast_rx_bytes: Arc<AtomicU64>,
    pub fast_rx_packets: Arc<AtomicU64>,
    /// Monotonic milliseconds since tunnel start + 1 (`0` = no fast-path RX yet).
    pub fast_last_rx_ms: Arc<AtomicU64>,
    pub prev_tx_bytes: u64,
    pub prev_rx_bytes: u64,
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub last_rate_sample: Option<Instant>,
    pub last_rtt_probe_tx: Option<Instant>,
    pub rtt_ms: Option<f32>,
    pub cookie_received_at: Option<Instant>,
    /// When the direct path first looked dead (unanswered TX); cleared on authenticated RX.
    pub path_suspect_since: Option<Instant>,
    /// Last path-recovery attempt (republish/lookup/probe) for rate limiting.
    pub last_path_recovery_attempt: Option<Instant>,
}

impl PeerEntry {
    /// Returns `true` if `ip` falls inside any of this peer's allowed CIDR prefixes.
    pub fn allows_ip(&self, ip: IpAddr) -> bool {
        self.allowed_ips.iter().any(|net| net.contains(&ip))
    }

    pub fn total_tx_bytes(&self) -> u64 {
        self.tx_bytes
            .saturating_add(self.fast_tx_bytes.load(Ordering::Relaxed))
    }

    pub fn total_tx_packets(&self) -> u64 {
        self.tx_packets
            .saturating_add(self.fast_tx_packets.load(Ordering::Relaxed))
    }

    /// Returns the most recent TX instant across both slow-path and fast-path sends.
    pub fn effective_last_tx(&self, started_at: Instant) -> Option<Instant> {
        let raw = self.fast_last_tx_ms.load(Ordering::Relaxed);
        let fast = if raw == 0 {
            None
        } else {
            Some(started_at + Duration::from_millis(raw - 1))
        };
        match (self.last_tx, fast) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        }
    }

    pub fn total_rx_bytes(&self) -> u64 {
        self.rx_bytes
            .saturating_add(self.fast_rx_bytes.load(Ordering::Relaxed))
    }

    pub fn total_rx_packets(&self) -> u64 {
        self.rx_packets
            .saturating_add(self.fast_rx_packets.load(Ordering::Relaxed))
    }

    /// Returns the most recent authenticated RX instant across both slow-path and fast-path receives.
    pub fn effective_last_rx(&self, started_at: Instant) -> Option<Instant> {
        let raw = self.fast_last_rx_ms.load(Ordering::Relaxed);
        let fast = if raw == 0 {
            None
        } else {
            Some(started_at + Duration::from_millis(raw - 1))
        };
        match (self.last_authenticated_rx, fast) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        }
    }

    pub fn record_tx(&mut self, bytes: usize) {
        self.tx_bytes = self.tx_bytes.saturating_add(bytes as u64);
        self.tx_packets = self.tx_packets.saturating_add(1);
    }

    pub fn record_rx(&mut self, bytes: usize) {
        self.rx_bytes = self.rx_bytes.saturating_add(bytes as u64);
        self.rx_packets = self.rx_packets.saturating_add(1);
    }

    pub fn sample_rates(&mut self, now: Instant) {
        let tx_now = self.total_tx_bytes();
        let rx_now = self.total_rx_bytes();
        let Some(prev) = self.last_rate_sample else {
            self.last_rate_sample = Some(now);
            self.prev_tx_bytes = tx_now;
            self.prev_rx_bytes = rx_now;
            return;
        };
        let elapsed = now.duration_since(prev).as_secs_f64();
        if elapsed >= 0.5 {
            let dtx = tx_now.saturating_sub(self.prev_tx_bytes) as f64;
            let drx = rx_now.saturating_sub(self.prev_rx_bytes) as f64;
            self.tx_bps = (dtx / elapsed) as u64;
            self.rx_bps = (drx / elapsed) as u64;
            self.prev_tx_bytes = tx_now;
            self.prev_rx_bytes = rx_now;
            self.last_rate_sample = Some(now);
        }
    }
}

/// Stores configured peers, O(1) session-index reverse mapping, and L3 CIDR routes.
pub struct PeerTable {
    local_identity: Identity,
    accept_routes: bool,
    exit_node: Option<NodeId>,
    peers: HashMap<NodeId, PeerEntry>,
    index_map: HashMap<u32, NodeId>,
}

impl PeerTable {
    /// Creates a peer table ignoring peer-advertised subnets (`accept_routes = false`).
    pub fn new(identity: &Identity, specs: Vec<PeerSpec>) -> Self {
        Self::new_with_options(identity, specs, false)
    }

    /// Creates a peer table. Peer `allowed_subnets` are merged into `allowed_ips`
    /// only when `accept_routes` is explicitly set to `true`.
    pub fn new_with_options(
        identity: &Identity,
        specs: Vec<PeerSpec>,
        accept_routes: bool,
    ) -> Self {
        let mut peers = HashMap::with_capacity(specs.len());
        for spec in specs {
            let mut allowed_ips = spec.allowed_ips;
            // Always register the peer's deterministic IPv6 ULA /128 for collision-free routing.
            let derived_v6 = IpNet::from(IpAddr::V6(derive_node_ipv6(&spec.node_id)));
            if !allowed_ips.contains(&derived_v6) {
                allowed_ips.push(derived_v6);
            }
            if accept_routes {
                for subnet in &spec.allowed_subnets {
                    if !allowed_ips.contains(subnet) {
                        allowed_ips.push(*subnet);
                    }
                }
            }
            let engine = SessionEngine::new(
                identity.clone(),
                PeerConfig {
                    node_id: spec.node_id,
                    x25519_public: spec.x25519_public,
                },
            );
            peers.insert(
                spec.node_id,
                PeerEntry {
                    node_id: spec.node_id,
                    name: None,
                    allowed_ips,
                    allowed_subnets: spec.allowed_subnets,
                    acl_rules: spec.acl_rules,
                    endpoint: spec.endpoint,
                    relay_peer: None,
                    learned_relay_peer: None,
                    can_relay: false,
                    candidate_endpoints: Vec::new(),
                    engine,
                    last_handshake_attempt: None,
                    last_discovery_lookup: None,
                    last_announcement_ts: None,
                    lookup_failures: 0,
                    last_authenticated_rx: None,
                    last_rx: None,
                    last_tx: None,
                    established_at: None,
                    tx_bytes: 0,
                    rx_bytes: 0,
                    tx_packets: 0,
                    rx_packets: 0,
                    fast_tx_bytes: Arc::new(AtomicU64::new(0)),
                    fast_tx_packets: Arc::new(AtomicU64::new(0)),
                    fast_last_tx_ms: Arc::new(AtomicU64::new(0)),
                    fast_rx_bytes: Arc::new(AtomicU64::new(0)),
                    fast_rx_packets: Arc::new(AtomicU64::new(0)),
                    fast_last_rx_ms: Arc::new(AtomicU64::new(0)),
                    prev_tx_bytes: 0,
                    prev_rx_bytes: 0,
                    tx_bps: 0,
                    rx_bps: 0,
                    last_rate_sample: None,
                    last_rtt_probe_tx: None,
                    rtt_ms: None,
                    cookie_received_at: None,
                    path_suspect_since: None,
                    last_path_recovery_attempt: None,
                },
            );
        }
        Self {
            local_identity: identity.clone(),
            accept_routes,
            exit_node: None,
            peers,
            index_map: HashMap::new(),
        }
    }

    /// Configures an explicit local exit-node peer for default public-IP fallback routing.
    pub fn set_exit_node(&mut self, exit_node: Option<NodeId>) {
        self.exit_node = exit_node;
    }

    /// Returns the currently configured local exit-node peer, if any.
    pub fn exit_node(&self) -> Option<NodeId> {
        self.exit_node
    }

    /// Verifies a peer's admin-signed [`NodeCert`] matches `expected_node_id` and is unexpired.
    pub fn verify_peer_cert(
        cert: &NodeCert,
        admin_pubkey: &NodeId,
        expected_node_id: &NodeId,
        now_secs: u64,
    ) -> bool {
        cert.node_id == *expected_node_id && cert.verify(admin_pubkey, now_secs)
    }

    /// Verifies a paged signed roster via `verifier` (enforcing signature and monotonic
    /// anti-rollback) and registers all newly discovered roster peers with derived IPv4/IPv6.
    pub fn sync_from_roster(
        &mut self,
        pages: &[RosterPage],
        meta: &RosterMeta,
        now_secs: u64,
        verifier: &mut RosterVerifier,
    ) -> Result<Vec<NodeId>, RosterError> {
        let entries = verifier.verify_and_assemble_at(meta, pages, now_secs)?;
        let self_id = self.local_identity.node_id();
        let mut added = Vec::new();
        for entry in entries {
            if entry.node_id == self_id {
                continue;
            }
            let safe_routes: Vec<IpNet> = if self.accept_routes {
                entry
                    .advertised_routes
                    .iter()
                    .filter_map(|s| s.parse::<IpNet>().ok())
                    .filter(|&net| is_safe_routable_cidr(net))
                    .collect()
            } else {
                Vec::new()
            };
            let parsed_acls: Vec<AclRule> = entry
                .acl_rules
                .iter()
                .filter_map(|s| parse_acl_rule(s))
                .collect();

            if let Some(existing) = self.peers.get_mut(&entry.node_id) {
                if !entry.name.is_empty() {
                    existing.name = Some(entry.name.clone());
                }
                let ipv4 = IpNet::from(IpAddr::V4(derive_node_ipv4(&entry.node_id)));
                let ipv6 = IpNet::from(IpAddr::V6(derive_node_ipv6(&entry.node_id)));
                if !existing.allowed_ips.contains(&ipv4) {
                    existing.allowed_ips.push(ipv4);
                }
                if !existing.allowed_ips.contains(&ipv6) {
                    existing.allowed_ips.push(ipv6);
                }
                if self.accept_routes {
                    existing.allowed_subnets = safe_routes.clone();
                    for subnet in &safe_routes {
                        if !existing.allowed_ips.contains(subnet) {
                            existing.allowed_ips.push(*subnet);
                        }
                    }
                }
                existing.acl_rules = parsed_acls;
                continue;
            }
            let Some(x25519_public) = derive_x25519_public_from_ed25519(&entry.node_id) else {
                continue;
            };
            // Same derived-IPv4 collision guard as `add_dynamic`: a roster
            // entry whose /32 collides with the local node or an existing
            // peer is skipped rather than creating ambiguous routing.
            if self.derived_ipv4_collides(&entry.node_id) {
                tracing::warn!(
                    peer = %short_node_id(&entry.node_id),
                    ipv4 = %derive_node_ipv4(&entry.node_id),
                    "skipping roster peer: derived IPv4 collision"
                );
                continue;
            }
            let ipv4 = derive_node_ipv4(&entry.node_id);
            let ipv6 = derive_node_ipv6(&entry.node_id);
            let mut allowed_ips =
                vec![IpNet::from(IpAddr::V4(ipv4)), IpNet::from(IpAddr::V6(ipv6))];
            if self.accept_routes {
                for subnet in &safe_routes {
                    if !allowed_ips.contains(subnet) {
                        allowed_ips.push(*subnet);
                    }
                }
            }
            let engine = SessionEngine::new(
                self.local_identity.clone(),
                PeerConfig {
                    node_id: entry.node_id,
                    x25519_public,
                },
            );
            self.peers.insert(
                entry.node_id,
                PeerEntry {
                    node_id: entry.node_id,
                    name: if entry.name.is_empty() {
                        None
                    } else {
                        Some(entry.name.clone())
                    },
                    allowed_ips,
                    allowed_subnets: safe_routes,
                    acl_rules: parsed_acls,
                    endpoint: None,
                    relay_peer: None,
                    learned_relay_peer: None,
                    can_relay: false,
                    candidate_endpoints: Vec::new(),
                    engine,
                    last_handshake_attempt: None,
                    last_discovery_lookup: None,
                    last_announcement_ts: None,
                    lookup_failures: 0,
                    last_authenticated_rx: None,
                    last_rx: None,
                    last_tx: None,
                    established_at: None,
                    tx_bytes: 0,
                    rx_bytes: 0,
                    tx_packets: 0,
                    rx_packets: 0,
                    fast_tx_bytes: Arc::new(AtomicU64::new(0)),
                    fast_tx_packets: Arc::new(AtomicU64::new(0)),
                    fast_last_tx_ms: Arc::new(AtomicU64::new(0)),
                    fast_rx_bytes: Arc::new(AtomicU64::new(0)),
                    fast_rx_packets: Arc::new(AtomicU64::new(0)),
                    fast_last_rx_ms: Arc::new(AtomicU64::new(0)),
                    prev_tx_bytes: 0,
                    prev_rx_bytes: 0,
                    tx_bps: 0,
                    rx_bps: 0,
                    last_rate_sample: None,
                    last_rtt_probe_tx: None,
                    rtt_ms: None,
                    cookie_received_at: None,
                    path_suspect_since: None,
                    last_path_recovery_attempt: None,
                },
            );
            added.push(entry.node_id);
        }
        Ok(added)
    }

    /// Returns all currently accepted safe subnet routes across all peers
    /// (empty when `accept_routes = false`).
    pub fn all_accepted_routes(&self) -> BTreeSet<IpNet> {
        if !self.accept_routes {
            return BTreeSet::new();
        }
        self.peers
            .values()
            .flat_map(|p| p.allowed_subnets.iter().copied())
            .filter(|&net| is_safe_routable_cidr(net))
            .collect()
    }

    /// Removes a peer and clears its indices (used when cert-mode rejects an uncertified peer).
    pub fn remove_peer(&mut self, node_id: &NodeId) {
        self.peers.remove(node_id);
        self.index_map.retain(|_, id| id != node_id);
    }

    /// Returns `true` if `node_id`'s deterministic IPv4 address collides
    /// with the local node's or an existing peer's derived IPv4.
    ///
    /// The derived address has only ~22 bits of entropy (100.64.0.0/10-style
    /// CGNAT space), so collisions between distinct NodeIds are expected at
    /// birthday scale (~2^11 nodes) and can be ground deliberately. Two
    /// peers sharing one derived /32 would make L3 routing and source-IP
    /// checks ambiguous, so dynamic admission must reject the newcomer
    /// (first admitted wins; the existing peer keeps its address).
    fn derived_ipv4_collides(&self, node_id: &NodeId) -> bool {
        let ipv4 = derive_node_ipv4(node_id);
        if ipv4 == derive_node_ipv4(&self.local_identity.node_id()) {
            return true;
        }
        self.peers
            .keys()
            .any(|existing| existing != node_id && derive_node_ipv4(existing) == ipv4)
    }

    /// Dynamically add a peer admitted via a verified NodeCert presentation.
    /// Returns false if already present, peer cap is reached, the NodeId is
    /// not a valid Ed25519 key, or its derived IPv4 collides with the local
    /// node's or an existing peer's (see `derived_ipv4_collides`).
    pub fn add_dynamic(&mut self, node_id: NodeId, endpoint: Option<SocketAddr>) -> bool {
        if self.peers.contains_key(&node_id) || self.peers.len() >= MAX_DYNAMIC_PEERS {
            return false;
        }
        if self.derived_ipv4_collides(&node_id) {
            tracing::warn!(
                peer = %short_node_id(&node_id),
                ipv4 = %derive_node_ipv4(&node_id),
                "rejecting dynamic peer: derived IPv4 collision"
            );
            return false;
        }
        let Some(x25519_public) = derive_x25519_public_from_ed25519(&node_id) else {
            return false;
        };
        let spec = PeerSpec {
            node_id,
            x25519_public,
            allowed_ips: vec![
                IpNet::from(IpAddr::V4(derive_node_ipv4(&node_id))),
                IpNet::from(IpAddr::V6(derive_node_ipv6(&node_id))),
            ],
            endpoint,
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        };
        let table = PeerTable::new(&self.local_identity, vec![spec]);
        self.peers.extend(table.peers);
        true
    }

    pub fn get(&self, node_id: &NodeId) -> Option<&PeerEntry> {
        self.peers.get(node_id)
    }

    pub fn get_mut(&mut self, node_id: &NodeId) -> Option<&mut PeerEntry> {
        self.peers.get_mut(node_id)
    }

    pub fn node_id_by_endpoint(&self, endpoint: SocketAddr) -> Option<NodeId> {
        self.peers
            .values()
            .find(|p| p.endpoint == Some(endpoint))
            .map(|p| p.node_id)
    }

    pub fn peer_ids(&self) -> Vec<NodeId> {
        self.peers.keys().copied().collect()
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut PeerEntry> {
        self.peers.values_mut()
    }

    /// Registers a local session index (`active`, `previous`, or `pending`) for O(1) dispatch.
    pub fn register_index(&mut self, index: u32, node_id: NodeId) {
        self.index_map.insert(index, node_id);
    }

    /// Removes a stale local session index from the reverse map.
    pub fn unregister_index(&mut self, index: u32) {
        self.index_map.remove(&index);
    }

    /// Looks up the peer owning a local `receiver_index`.
    pub fn node_id_by_index(&self, index: u32) -> Option<NodeId> {
        self.index_map.get(&index).copied()
    }

    /// Longest-prefix match lookup for an L3 destination IP address.
    ///
    /// Mesh virtual IPs and explicit subnet routes always win via LPM; if nothing
    /// matches and a local `exit_node` is configured, public IPv4 destination IPs
    /// fall back to that peer (IPv6 exit routing is intentionally excluded until
    /// IPv6 NAT/policy routing is implemented).
    pub fn route_by_dst_ip(&self, dst: IpAddr) -> Option<NodeId> {
        let mut best: Option<(u8, NodeId)> = None;
        for entry in self.peers.values() {
            for net in &entry.allowed_ips {
                if net.contains(&dst) {
                    let prefix = net.prefix_len();
                    if best.is_none_or(|(best_prefix, _)| prefix > best_prefix) {
                        best = Some((prefix, entry.node_id));
                    }
                }
            }
        }
        if let Some((_, id)) = best {
            return Some(id);
        }
        if is_public_ipv4(dst) {
            if let Some(exit_id) = self.exit_node {
                if self.peers.contains_key(&exit_id) {
                    return Some(exit_id);
                }
            }
        }
        None
    }

    /// Drops active/previous/pending session state for a peer and clears its indices.
    pub fn revoke_peer(&mut self, node_id: NodeId) {
        if let Some(entry) = self.peers.get_mut(&node_id) {
            entry.engine.reset_session();
            entry.endpoint = None;
            entry.candidate_endpoints.clear();
            entry.established_at = None;
            entry.last_authenticated_rx = None;
            entry.fast_last_rx_ms.store(0, Ordering::Relaxed);
            entry.fast_last_tx_ms.store(0, Ordering::Relaxed);
            entry.last_handshake_attempt = None;
            entry.last_discovery_lookup = None;
            entry.lookup_failures = 0;
            entry.cookie_received_at = None;
            entry.path_suspect_since = None;
            entry.last_path_recovery_attempt = None;
            entry.can_relay = false;
            entry.engine.set_cookie(None);
        }
        self.index_map.retain(|_, id| *id != node_id);
    }

    /// Syncs `index_map` entries for a peer after a handshake initiation or completion.
    pub fn sync_peer_indices(&mut self, node_id: NodeId) {
        let Some(entry) = self.peers.get(&node_id) else {
            return;
        };
        let active = entry.engine.active_session_index();
        let prev = entry.engine.previous_session_index();
        let pending = entry.engine.pending_session_index();
        self.index_map.retain(|idx, id| {
            if *id != node_id {
                return true;
            }
            active == Some(*idx) || prev == Some(*idx) || pending == Some(*idx)
        });
        for idx in [active, prev, pending].into_iter().flatten() {
            self.index_map.insert(idx, node_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    #[test]
    fn accept_routes_false_ignores_peer_advertised_subnets() {
        let local = Identity::generate(&mut OsRng);
        let peer = Identity::generate(&mut OsRng);
        let peer_subnet: IpNet = "192.168.50.0/24".parse().unwrap();
        let target_ip: IpAddr = "192.168.50.42".parse().unwrap();

        let spec = PeerSpec {
            node_id: peer.node_id(),
            x25519_public: peer.x25519_public(),
            allowed_ips: vec![IpNet::from(IpAddr::V4(derive_node_ipv4(&peer.node_id())))],
            endpoint: None,
            allowed_subnets: vec![peer_subnet],
            acl_rules: Vec::new(),
        };

        // Default (accept_routes = false): subnet route must NOT be installed.
        let default_table = PeerTable::new(&local, vec![spec.clone()]);
        assert_eq!(default_table.route_by_dst_ip(target_ip), None);

        // Explicit opt-in (accept_routes = true): subnet route IS installed.
        let opt_in_table = PeerTable::new_with_options(&local, vec![spec], true);
        assert_eq!(
            opt_in_table.route_by_dst_ip(target_ip),
            Some(peer.node_id())
        );
    }

    #[test]
    fn add_dynamic_rejects_derived_ipv4_collision() {
        use std::collections::HashMap;
        // Birthday-search two distinct NodeIds sharing a derived IPv4
        // (~22-bit space, so a collision appears within a few thousand
        // candidates). The dynamically admitted one must be a valid
        // Ed25519 point; the pre-existing static peer need not be.
        let mut by_ipv4: HashMap<std::net::Ipv4Addr, NodeId> = HashMap::new();
        let mut pair = None;
        for i in 0u64..200_000 {
            let mut candidate = [0u8; 32];
            candidate[..8].copy_from_slice(&i.to_be_bytes());
            candidate[8] = 0xA5;
            let ipv4 = derive_node_ipv4(&candidate);
            if let Some(existing) = by_ipv4.get(&ipv4) {
                if derive_x25519_public_from_ed25519(&candidate).is_some() {
                    pair = Some((*existing, candidate));
                    break;
                }
                if derive_x25519_public_from_ed25519(existing).is_some() {
                    pair = Some((candidate, *existing));
                    break;
                }
            } else {
                by_ipv4.insert(ipv4, candidate);
            }
        }
        let (static_id, dynamic_id) = pair.expect("birthday collision within search bound");
        assert_ne!(static_id, dynamic_id);
        assert_eq!(derive_node_ipv4(&static_id), derive_node_ipv4(&dynamic_id));

        let local = Identity::generate(&mut OsRng);
        // Guard against the (astronomically unlikely for a fresh key, but
        // deterministic once generated) local address colliding too; the
        // assertion below is about peer-peer collision either way.
        let mut table = PeerTable::new(
            &local,
            vec![PeerSpec {
                node_id: static_id,
                x25519_public: [7u8; 32],
                allowed_ips: vec![IpNet::from(IpAddr::V4(derive_node_ipv4(&static_id)))],
                endpoint: None,
                allowed_subnets: Vec::new(),
                acl_rules: Vec::new(),
            }],
        );
        assert!(
            !table.add_dynamic(dynamic_id, None),
            "dynamic peer with colliding derived IPv4 must be rejected"
        );
        assert!(table.get(&dynamic_id).is_none());

        // A non-colliding dynamic peer is still admitted.
        let fresh = Identity::generate(&mut OsRng);
        if derive_node_ipv4(&fresh.node_id()) != derive_node_ipv4(&static_id)
            && derive_node_ipv4(&fresh.node_id()) != derive_node_ipv4(&local.node_id())
        {
            assert!(table.add_dynamic(fresh.node_id(), None));
        }
    }

    fn make_ipv4_pkt(src: [u8; 4], dst: [u8; 4], proto: u8, dst_port: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(28u16).to_be_bytes());
        pkt[9] = proto;
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&dst);
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt
    }

    #[test]
    fn roster_gossip_still_rejects_default_routes_for_non_exit_peers() {
        use zeroweft_core::{RosterBuilder, RosterEntry};

        let admin = Identity::generate(&mut OsRng);
        let local = Identity::generate(&mut OsRng);
        let peer = Identity::generate(&mut OsRng);

        let entry = RosterEntry {
            node_id: peer.node_id(),
            name: "evil-exit".to_string(),
            advertised_routes: vec![
                "0.0.0.0/0".to_string(),
                "::/0".to_string(),
                "192.168.77.0/24".to_string(),
            ],
            acl_rules: Vec::new(),
        };
        let (meta, pages) = RosterBuilder::build_pages(1, 100, &[entry], &admin).unwrap();
        let mut verifier = RosterVerifier::new(admin.node_id());

        let mut table = PeerTable::new_with_options(&local, Vec::new(), true);
        let added = table
            .sync_from_roster(&pages, &meta, 100, &mut verifier)
            .unwrap();
        assert_eq!(added, vec![peer.node_id()]);

        // Explicit safe subnet route is accepted, but 0.0.0.0/0 and ::/0 MUST remain rejected.
        assert_eq!(
            table.route_by_dst_ip("192.168.77.10".parse().unwrap()),
            Some(peer.node_id())
        );
        assert_eq!(table.route_by_dst_ip("1.1.1.1".parse().unwrap()), None);
        assert_eq!(
            table.route_by_dst_ip("2606:4700:4700::1111".parse().unwrap()),
            None
        );
        assert!(table
            .all_accepted_routes()
            .contains(&"192.168.77.0/24".parse::<IpNet>().unwrap()));
        assert!(!table
            .all_accepted_routes()
            .contains(&"0.0.0.0/0".parse::<IpNet>().unwrap()));
        assert!(!table
            .all_accepted_routes()
            .contains(&"::/0".parse::<IpNet>().unwrap()));
    }

    #[test]
    fn exit_client_routes_public_to_exit_node_and_validates_inbound_src() {
        let local = Identity::generate(&mut OsRng);
        let peer_a = Identity::generate(&mut OsRng);
        let exit_peer = Identity::generate(&mut OsRng);

        let a_ip = derive_node_ipv4(&peer_a.node_id());
        let exit_ip = derive_node_ipv4(&exit_peer.node_id());
        let a_allowed = vec![IpNet::from(IpAddr::V4(a_ip))];
        let exit_allowed = vec![IpNet::from(IpAddr::V4(exit_ip))];

        let mut table = PeerTable::new(
            &local,
            vec![
                PeerSpec {
                    node_id: peer_a.node_id(),
                    x25519_public: peer_a.x25519_public(),
                    allowed_ips: a_allowed.clone(),
                    endpoint: None,
                    allowed_subnets: Vec::new(),
                    acl_rules: Vec::new(),
                },
                PeerSpec {
                    node_id: exit_peer.node_id(),
                    x25519_public: exit_peer.x25519_public(),
                    allowed_ips: exit_allowed.clone(),
                    endpoint: None,
                    allowed_subnets: Vec::new(),
                    acl_rules: Vec::new(),
                },
            ],
        );
        table.set_exit_node(Some(exit_peer.node_id()));

        // Mesh peers still route directly to each peer; public IPv4 falls back to exit_node.
        // Public IPv6 is NOT routed to exit_node until IPv6 NAT/policy routing is implemented.
        assert_eq!(
            table.route_by_dst_ip(IpAddr::V4(a_ip)),
            Some(peer_a.node_id())
        );
        assert_eq!(
            table.route_by_dst_ip("1.1.1.1".parse().unwrap()),
            Some(exit_peer.node_id())
        );
        assert_eq!(
            table.route_by_dst_ip("2606:4700:4700::1111".parse().unwrap()),
            None
        );
        assert_eq!(table.route_by_dst_ip("127.0.0.1".parse().unwrap()), None);

        // Inbound public-IP return packet targeting client's own mesh IP is accepted from
        // exit_node, rejected from non-exit peer; reverse-pivot targeting client LAN is rejected.
        let client_local = vec!["100.64.0.5/32".parse::<IpNet>().unwrap()];
        let reply_from_internet = make_ipv4_pkt([1, 1, 1, 1], [100, 64, 0, 5], 17, 5353);
        let reverse_pivot_lan = make_ipv4_pkt([1, 1, 1, 1], [192, 168, 1, 5], 6, 443);
        assert!(allow_inbound_packet(
            &exit_allowed,
            &[],
            &client_local,
            true,
            false,
            &reply_from_internet
        ));
        assert!(!allow_inbound_packet(
            &exit_allowed,
            &[],
            &client_local,
            true,
            false,
            &reverse_pivot_lan
        ));
        assert!(!allow_inbound_packet(
            &a_allowed,
            &[],
            &client_local,
            false,
            false,
            &reply_from_internet
        ));

        // Even the exit_node MUST NOT spoof another mesh peer's virtual IP.
        let spoofed_mesh_src = make_ipv4_pkt(a_ip.octets(), [100, 64, 0, 5], 17, 5353);
        if a_ip != exit_ip {
            assert!(!allow_inbound_packet(
                &exit_allowed,
                &[],
                &client_local,
                true,
                false,
                &spoofed_mesh_src
            ));
        }
    }

    #[test]
    fn exit_server_enforces_antispoof_acls_and_advertise_flag() {
        use crate::acl::AclProto;

        let client_ip = [100, 64, 1, 2];
        let allowed_ips = vec!["100.64.1.2/32".parse::<IpNet>().unwrap()];
        let server_local = vec![
            "100.64.0.10/32".parse::<IpNet>().unwrap(),
            "fd7a:115c:a1e0::10/128".parse::<IpNet>().unwrap(),
        ];
        let acl = vec![
            AclRule {
                proto: AclProto::Tcp,
                port: Some(443),
                allow: true,
            },
            AclRule {
                proto: AclProto::Any,
                port: None,
                allow: false,
            },
        ];

        let legit_https = make_ipv4_pkt(client_ip, [1, 1, 1, 1], 6, 443);
        let denied_ssh = make_ipv4_pkt(client_ip, [1, 1, 1, 1], 6, 22);
        let spoofed_src = make_ipv4_pkt([1, 1, 1, 1], [8, 8, 8, 8], 6, 443);
        let mesh_dst = make_ipv4_pkt(client_ip, [100, 64, 1, 3], 6, 443);
        let server_own_v4 = make_ipv4_pkt(client_ip, [100, 64, 0, 10], 6, 443);

        // advertise_exit_node = false: public destination is dropped, mesh destination still works.
        assert!(!allow_inbound_packet(
            &allowed_ips,
            &acl,
            &server_local,
            false,
            false,
            &legit_https
        ));
        assert!(allow_inbound_packet(
            &allowed_ips,
            &acl,
            &server_local,
            false,
            false,
            &mesh_dst
        ));

        // advertise_exit_node = true: legit public traffic and server's own mesh IPv4/IPv6
        // are allowed; spoofed src and ACL-denied traffic are dropped.
        assert!(allow_inbound_packet(
            &allowed_ips,
            &acl,
            &server_local,
            false,
            true,
            &legit_https
        ));
        assert!(allow_inbound_packet(
            &allowed_ips,
            &acl,
            &server_local,
            false,
            true,
            &server_own_v4
        ));
        assert!(!allow_inbound_packet(
            &allowed_ips,
            &acl,
            &server_local,
            false,
            true,
            &denied_ssh
        ));
        assert!(!allow_inbound_packet(
            &allowed_ips,
            &acl,
            &server_local,
            false,
            true,
            &spoofed_src
        ));

        // Anti-pivot guard: exit server (advertise_exit_node = true) MUST reject LAN,
        // loopback, cloud-metadata, and other peers' CGNAT destinations.
        for blocked_dst in [
            [192, 168, 1, 1],
            [10, 0, 0, 1],
            [169, 254, 169, 254],
            [127, 0, 0, 1],
            [100, 64, 1, 3],
        ] {
            let pivot_pkt = make_ipv4_pkt(client_ip, blocked_dst, 6, 443);
            assert!(
                !allow_inbound_packet(&allowed_ips, &acl, &server_local, false, true, &pivot_pkt),
                "exit server must reject pivot destination {blocked_dst:?}"
            );
        }

        // Peer -> server's own mesh IPv6 is allowed; public IPv6 destination is rejected.
        let mut v6_server_dst = vec![0u8; 60];
        v6_server_dst[0] = 0x60;
        v6_server_dst[4..6].copy_from_slice(&20u16.to_be_bytes());
        v6_server_dst[6] = 6;
        let v6_src: std::net::Ipv6Addr = "fd7a:115c:a1e0::2".parse().unwrap();
        let v6_own_dst: std::net::Ipv6Addr = "fd7a:115c:a1e0::10".parse().unwrap();
        v6_server_dst[8..24].copy_from_slice(&v6_src.octets());
        v6_server_dst[24..40].copy_from_slice(&v6_own_dst.octets());
        v6_server_dst[42..44].copy_from_slice(&443u16.to_be_bytes());
        let v6_allowed = vec!["fd7a:115c:a1e0::2/128".parse::<IpNet>().unwrap()];
        assert!(allow_inbound_packet(
            &v6_allowed,
            &acl,
            &server_local,
            false,
            true,
            &v6_server_dst
        ));

        let mut v6_public_dst = v6_server_dst.clone();
        let v6_dst: std::net::Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        v6_public_dst[24..40].copy_from_slice(&v6_dst.octets());
        assert!(!allow_inbound_packet(
            &v6_allowed,
            &acl,
            &server_local,
            false,
            true,
            &v6_public_dst
        ));
    }
}
