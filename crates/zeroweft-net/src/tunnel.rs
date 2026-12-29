//! Async dual-stack UDP tunnel event loop driving `zeroweft-core`,
//! `zeroweft-tun`, signed revocation lists, and pluggable peer discovery.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand_core::OsRng;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use zeroweft_core::{
    encode_roster_meta_gossip, encode_roster_page_gossip, verify_mac1, verify_mac2, BlocklistError,
    BlocklistGossipReassembler, BlocklistState, ChunkReassembler, CookieGuard, CookieReply,
    DelegationCert, HandshakeChunk, HsInit, Identity, NodeCert, NodeId, PacketType, ReceiveEvent,
    RosterGossipReassembler, RosterMeta, RosterPage, RosterVerifier, SignedBlocklist, HS_MSG_INIT,
    HS_MSG_RESP, PEER_RELAY_HEADER_LEN, ROSTER_META_GOSSIP_MAGIC, ROSTER_PAGE_GOSSIP_MAGIC,
};
use zeroweft_tun::{extract_dst_ip, extract_src_ip, AsyncTun};

use crate::acl::allow_packet;
use crate::cache::{EndpointCache, MAX_ENROLL_CLAIMS};
use crate::candidates::{collect_host_candidates, merge_candidates, MAX_HOST_CANDIDATES};
use crate::discovery::{Discovery, NoDiscovery, PeerAnnouncement};
use crate::peer::{PeerSpec, PeerTable};
use crate::relay::RelayClient;
use crate::stun::{
    discover_reflexive_addr, is_stun_response, stun_servers_from_env, DEFAULT_STUN_TIMEOUT,
};
use crate::telemetry::{PathKind, PeerSnapshot, TunnelStatusSnapshot};
use crate::upnp::{delete_port_mapping, try_upnp_port_mapping, UpnpLease, DEFAULT_UPNP_TIMEOUT};

/// Default keepalive interval for idle established sessions.
pub const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(25);

/// Default automatic in-band rekey interval.
pub const DEFAULT_REKEY_INTERVAL: Duration = Duration::from_secs(120);

/// Default retry interval when initiating a handshake with an unestablished peer.
pub const DEFAULT_HANDSHAKE_RETRY_INTERVAL: Duration = Duration::from_secs(5);

/// Default periodic maintenance tick interval.
pub const DEFAULT_TICK_INTERVAL: Duration = Duration::from_secs(1);

/// Default discovery publish/lookup interval.
pub const DEFAULT_DISCOVERY_INTERVAL: Duration = Duration::from_secs(30);

/// Default timeout after which a peer with no authenticated RX is treated as stale (~3 keepalives).
pub const DEFAULT_STALE_PEER_TIMEOUT: Duration = Duration::from_secs(75);

/// Default interval to re-probe STUN and re-publish announcements to keep DHT/Nostr fresh.
pub const DEFAULT_PERIODIC_REPUBLISH_INTERVAL: Duration = Duration::from_secs(300);

/// Default cooldown rate-limiting STUN/publish bursts when multiple peers go stale.
pub const DEFAULT_REPUBLISH_COOLDOWN: Duration = Duration::from_secs(30);

/// Default maximum age for accepted `PeerAnnouncement` records.
pub const DEFAULT_MAX_ANNOUNCEMENT_AGE: Duration = Duration::from_secs(900);

/// Maximum allowed future clock skew for accepted `PeerAnnouncement` records.
pub const MAX_ANNOUNCEMENT_FUTURE_SKEW: Duration = Duration::from_secs(120);

/// Minimum and maximum exponential backoff for failed discovery lookups.
pub const LOOKUP_BACKOFF_MIN: Duration = Duration::from_secs(5);
pub const LOOKUP_BACKOFF_MAX: Duration = Duration::from_secs(60);

/// Returns `true` if `ann_ts` is within `[now - max_age, now + 120s]`.
pub fn is_announcement_fresh(ann_ts: u64, now_secs: u64, max_age_secs: u64) -> bool {
    let max_future = now_secs.saturating_add(MAX_ANNOUNCEMENT_FUTURE_SKEW.as_secs());
    ann_ts <= max_future && now_secs.saturating_sub(ann_ts) <= max_age_secs
}

/// Computes exponential backoff duration for failed lookups: 5s -> 10s -> 20s -> 40s -> 60s.
pub fn lookup_backoff_for_failures(failures: u32, base_interval: Duration) -> Duration {
    if failures == 0 {
        return base_interval;
    }
    let exp = failures.saturating_sub(1).min(4);
    let secs = LOOKUP_BACKOFF_MIN.as_secs().saturating_mul(1u64 << exp);
    Duration::from_secs(secs.min(LOOKUP_BACKOFF_MAX.as_secs()))
}

/// Default renewal interval for UPnP IGD UDP port mappings (half of the 3600s lease).
pub const DEFAULT_UPNP_RENEWAL_INTERVAL: Duration = Duration::from_secs(1800);

/// Default number of active handshake reassemblers above which stateless `CookieReply`
/// challenges are enforced before running `Ed25519` + `ML-KEM-768` verification.
pub const DEFAULT_COOKIE_LOAD_THRESHOLD: usize = 64;

/// Lifetime of a received stateless DoS-protection cookie.
const COOKIE_TTL: Duration = Duration::from_secs(120);

const MAX_REASSEMBLERS: usize = 256;
const MAX_CHUNKS_PER_IP_PER_SEC: u32 = 128;
const MAX_RATE_LIMIT_IPS: usize = 512;
const RELAY_STUN_RETRY_INTERVAL: Duration = Duration::from_secs(5);
const RELAY_LOOKUP_INTERVAL: Duration = Duration::from_secs(5);
const RELAY_RECONNECT_INTERVAL: Duration = Duration::from_secs(5);
/// Minimum interval between path-recovery attempts for a suspect direct path.
const PATH_RECOVERY_INTERVAL: Duration = Duration::from_secs(5);

/// How long an established direct path may have unanswered TX before it is
/// treated as suspect (e.g. NAT mapping destroyed / WAN address changed).
/// Scaled from the stale timeout so tests with short timeouts still exercise
/// recovery, capped at 8s so real recovery starts well before stale teardown.
fn path_suspect_after(stale_peer_timeout: Duration) -> Duration {
    (stale_peer_timeout / 8).clamp(Duration::from_millis(200), Duration::from_secs(8))
}

/// How long a suspect path may stay unanswered before downgrading to relay
/// (when a relay is available). Direct probing continues after downgrade.
fn path_downgrade_after(stale_peer_timeout: Duration) -> Duration {
    (stale_peer_timeout / 6).clamp(Duration::from_millis(300), Duration::from_secs(12))
}

/// A direct path is suspect when we have sent traffic after the last
/// authenticated RX and none of it was answered within `suspect_after`.
/// Idle peers (no unanswered TX) never trigger this: keepalive cadence is
/// slower than the suspect window and must not cause recovery churn.
fn direct_path_suspect(
    established: bool,
    has_endpoint: bool,
    last_authenticated_rx: Option<Instant>,
    last_tx: Option<Instant>,
    now: Instant,
    suspect_after: Duration,
) -> bool {
    if !established || !has_endpoint {
        return false;
    }
    let (Some(rx), Some(tx)) = (last_authenticated_rx, last_tx) else {
        return false;
    };
    tx > rx && now.duration_since(rx) > suspect_after
}
/// Peer-relay forwarding quota per authenticated sender (1-hop rule enforced separately).
const MAX_RELAY_PACKETS_PER_PEER_PER_SEC: u32 = 4000;
const MAX_RELAY_BYTES_PER_PEER_PER_SEC: u64 = 8 * 1024 * 1024;
/// A relay sender must have authenticated traffic this recently; endpoint match alone
/// (spoofable UDP source) is not enough for a peer that went silent long ago.
const RELAY_SENDER_AUTH_MAX_AGE: Duration = Duration::from_secs(180);
const UDP_BUF_SIZE: usize = 2048;
const TUN_BUF_SIZE: usize = 2048;

/// Configuration for [`Tunnel`].
#[derive(Clone)]
pub struct TunnelConfig {
    pub identity: Identity,
    pub peers: Vec<PeerSpec>,
    pub keepalive_interval: Duration,
    pub rekey_interval: Duration,
    pub handshake_retry_interval: Duration,
    pub tick_interval: Duration,
    pub discovery_interval: Duration,
    pub stale_peer_timeout: Duration,
    pub periodic_republish_interval: Duration,
    pub republish_cooldown: Duration,
    pub max_announcement_age: Duration,
    pub announce_addrs: Vec<SocketAddr>,
    pub enable_stun: bool,
    pub endpoint_cache_path: Option<PathBuf>,
    pub ipc_socket_path: Option<PathBuf>,
    pub admin_pubkey: Option<NodeId>,
    pub blocklist: Option<SignedBlocklist>,
    pub node_cert: Option<NodeCert>,
    pub delegation: Option<DelegationCert>,
    pub roster: Option<(RosterMeta, Vec<RosterPage>)>,
    pub peer_certs: HashMap<NodeId, NodeCert>,
    pub relay_url: Option<String>,
    pub enable_peer_relay: bool,
    pub relay_peers: HashMap<NodeId, NodeId>,
    pub event_log_path: Option<PathBuf>,
    pub cookie_load_threshold: usize,
    pub accept_routes: bool,
}

impl TunnelConfig {
    pub fn new(identity: Identity, peers: Vec<PeerSpec>) -> Self {
        Self {
            identity,
            peers,
            keepalive_interval: DEFAULT_KEEPALIVE_INTERVAL,
            rekey_interval: DEFAULT_REKEY_INTERVAL,
            handshake_retry_interval: DEFAULT_HANDSHAKE_RETRY_INTERVAL,
            tick_interval: DEFAULT_TICK_INTERVAL,
            discovery_interval: DEFAULT_DISCOVERY_INTERVAL,
            stale_peer_timeout: DEFAULT_STALE_PEER_TIMEOUT,
            periodic_republish_interval: DEFAULT_PERIODIC_REPUBLISH_INTERVAL,
            republish_cooldown: DEFAULT_REPUBLISH_COOLDOWN,
            max_announcement_age: DEFAULT_MAX_ANNOUNCEMENT_AGE,
            announce_addrs: Vec::new(),
            enable_stun: false,
            endpoint_cache_path: None,
            ipc_socket_path: None,
            admin_pubkey: None,
            blocklist: None,
            node_cert: None,
            delegation: None,
            roster: None,
            peer_certs: HashMap::new(),
            relay_url: None,
            enable_peer_relay: false,
            relay_peers: HashMap::new(),
            event_log_path: None,
            cookie_load_threshold: DEFAULT_COOKIE_LOAD_THRESHOLD,
            accept_routes: false,
        }
    }
}

/// Binds a dual-stack IPv6 UDP socket (`IPV6_V6ONLY = false`) with IPv4 fallback.
pub fn bind_dual_stack(port: u16) -> io::Result<UdpSocket> {
    let v6_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port);
    if let Ok(socket) = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)) {
        let _ = socket.set_only_v6(false);
        let _ = socket.set_reuse_address(true);
        if socket.bind(&v6_addr.into()).is_ok() {
            socket.set_nonblocking(true)?;
            return UdpSocket::from_std(socket.into());
        }
    }

    let v4_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = socket.set_reuse_address(true);
    socket.bind(&v4_addr.into())?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

/// Normalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) back to `SocketAddr::V4`.
pub fn normalize_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::V4(SocketAddrV4::new(v4, v6.port())),
            None => addr,
        },
        SocketAddr::V4(_) => addr,
    }
}

/// Converts `target` to match the address family of `socket` for dual-stack `send_to`.
pub fn map_target_for_socket(socket: &UdpSocket, target: SocketAddr) -> SocketAddr {
    match (socket.local_addr(), target) {
        (Ok(SocketAddr::V6(_)), SocketAddr::V4(v4)) => {
            SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
        }
        _ => target,
    }
}

/// Sends a UDP datagram with dual-stack IPv4-mapped IPv6 conversion and error logging.
pub async fn send_udp(socket: &UdpSocket, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
    let mapped = map_target_for_socket(socket, target);
    let res = socket.send_to(buf, mapped).await;
    if let Err(ref e) = res {
        tracing::warn!(%target, %mapped, error = %e, "udp send_to failed");
    }
    res
}

/// Async VPN tunnel tying an [`AsyncTun`] device to a [`UdpSocket`], [`PeerTable`],
/// optional [`BlocklistState`], and pluggable [`Discovery`] backend.
pub struct Tunnel<T: AsyncTun, D: Discovery = NoDiscovery> {
    identity: Identity,
    tun: T,
    socket: UdpSocket,
    peers: PeerTable,
    discovery: D,
    announce_addrs: Vec<SocketAddr>,
    enable_stun: bool,
    reflexive_addr: Option<SocketAddr>,
    last_stun_retry: Option<Instant>,
    upnp_addr: Option<SocketAddr>,
    upnp_lease: Option<UpnpLease>,
    last_upnp_renewal: Option<Instant>,
    last_publish: Option<Instant>,
    last_published_ts: u64,
    discovery_interval: Duration,
    stale_peer_timeout: Duration,
    periodic_republish_interval: Duration,
    republish_cooldown: Duration,
    max_announcement_age: Duration,
    reassemblers: HashMap<SocketAddr, ChunkReassembler>,
    relay_reassemblers: HashMap<NodeId, ChunkReassembler>,
    gossip_reassemblers: HashMap<NodeId, BlocklistGossipReassembler>,
    roster_gossip_reassemblers: HashMap<NodeId, RosterGossipReassembler>,
    ip_chunk_rates: HashMap<IpAddr, (Instant, u32)>,
    relay_control_rates: HashMap<NodeId, (Instant, u32)>,
    relay_rates: HashMap<NodeId, (Instant, u32, u64)>,
    event_log: Option<crate::event_log::EventLog>,
    admin_pubkey: Option<NodeId>,
    node_cert: Option<NodeCert>,
    pending_certs: HashMap<NodeId, (NodeCert, Option<DelegationCert>, Instant)>,
    delegation: Option<DelegationCert>,
    enroll_claims: HashMap<[u8; 16], NodeId>,
    enroll_claim_order: VecDeque<[u8; 16]>,
    admitted_delegations: HashMap<NodeId, [u8; 16]>,
    relay: Option<RelayClient>,
    relay_url: Option<String>,
    last_relay_reconnect: Option<Instant>,
    enable_peer_relay: bool,
    endpoint_cache: EndpointCache,
    endpoint_cache_path: Option<PathBuf>,
    #[cfg_attr(not(unix), allow(dead_code))]
    ipc_socket_path: Option<PathBuf>,
    blocklist: Option<BlocklistState>,
    latest_blocklist: Option<SignedBlocklist>,
    roster_verifier: Option<RosterVerifier>,
    latest_roster: Option<(RosterMeta, Vec<RosterPage>)>,
    cookie_guard: CookieGuard,
    cookie_load_threshold: usize,
    started_at: Instant,
    keepalive_interval: Duration,
    rekey_interval: Duration,
    handshake_retry_interval: Duration,
    tick_interval: Duration,
}

impl<T: AsyncTun> Tunnel<T, NoDiscovery> {
    /// Creates a tunnel without peer discovery (backwards-compatible with Milestone 2).
    pub fn new(tun: T, socket: UdpSocket, config: TunnelConfig) -> Self {
        Self::with_discovery(tun, socket, config, NoDiscovery)
    }
}

impl<T: AsyncTun, D: Discovery> Tunnel<T, D> {
    /// Creates a tunnel with a pluggable [`Discovery`] backend and optional admin-signed blocklist.
    pub fn with_discovery(
        tun: T,
        socket: UdpSocket,
        mut config: TunnelConfig,
        discovery: D,
    ) -> Self {
        let mut cache = config
            .endpoint_cache_path
            .as_deref()
            .and_then(|p| EndpointCache::load(p).ok())
            .unwrap_or_default();

        let mut blocklist = config.admin_pubkey.map(BlocklistState::new);
        let mut latest_blocklist = None;
        if let (Some(ref mut state), Some(ref initial_list)) = (&mut blocklist, &config.blocklist) {
            if state.apply(initial_list).is_ok() {
                latest_blocklist = Some(initial_list.clone());
            }
        }

        for spec in &mut config.peers {
            let revoked = blocklist
                .as_ref()
                .is_some_and(|b| b.is_revoked(&spec.node_id));
            if revoked {
                spec.endpoint = None;
            } else if spec.endpoint.is_none() {
                spec.endpoint = cache.get(&spec.node_id);
            }
        }

        let mut peers =
            PeerTable::new_with_options(&config.identity, config.peers, config.accept_routes);

        let mut roster_verifier =
            config
                .admin_pubkey
                .map(|admin_pk| match cache.get_last_roster_version() {
                    Some(v) => RosterVerifier::with_last_version(admin_pk, v),
                    None => RosterVerifier::new(admin_pk),
                });
        let mut latest_roster = None;

        // If a signed roster and admin_pubkey are provided, verify and sync roster peers
        // with anti-rollback floor persisted in EndpointCache.
        if let (Some(ref mut verifier), Some((ref meta, ref pages))) =
            (&mut roster_verifier, &config.roster)
        {
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            match peers.sync_from_roster(pages, meta, now_secs, verifier) {
                Ok(_) => {
                    cache.set_last_roster_version(meta.version);
                    latest_roster = Some((meta.clone(), pages.clone()));
                }
                Err(e) => {
                    tracing::warn!(error = %e, "ignoring invalid or stale signed roster");
                }
            }
        }

        // If cert-mode is enabled (peer_certs provided + admin_pubkey), reject any peer
        // without a valid, unexpired admin-signed NodeCert.
        if let Some(admin_pk) = config.admin_pubkey {
            if !config.peer_certs.is_empty() {
                let now_secs = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                for node_id in peers.peer_ids() {
                    let ok = config.peer_certs.get(&node_id).is_some_and(|c| {
                        PeerTable::verify_peer_cert(c, &admin_pk, &node_id, now_secs)
                    });
                    if !ok {
                        tracing::warn!(peer = %hex::encode(&node_id[..4]), "removing uncertified peer");
                        peers.remove_peer(&node_id);
                    }
                }
            }
        }
        // Restore persisted monotonic HS_INIT timestamp floor per peer to prevent
        // replaying pre-restart handshakes.
        for node_id in peers.peer_ids() {
            if let Some(ts) = cache.get_last_hs_ts(&node_id) {
                if let Some(peer) = peers.get_mut(&node_id) {
                    peer.engine.set_last_hs_ts(ts);
                }
            }
            if let Some(&relay_id) = config.relay_peers.get(&node_id) {
                if let Some(peer) = peers.get_mut(&node_id) {
                    peer.relay_peer = Some(relay_id);
                }
            }
        }
        let mut enroll_claims = HashMap::new();
        let mut enroll_claim_order = VecDeque::new();
        for &(id, claimant) in cache.enroll_claims() {
            if enroll_claims.insert(id, claimant).is_none() {
                enroll_claim_order.push_back(id);
            }
        }

        Self {
            identity: config.identity,
            tun,
            socket,
            peers,
            discovery,
            announce_addrs: config.announce_addrs,
            enable_stun: config.enable_stun,
            reflexive_addr: None,
            last_stun_retry: None,
            upnp_addr: None,
            upnp_lease: None,
            last_upnp_renewal: None,
            last_publish: None,
            last_published_ts: 0,
            discovery_interval: config.discovery_interval,
            stale_peer_timeout: config.stale_peer_timeout,
            periodic_republish_interval: config.periodic_republish_interval,
            republish_cooldown: config.republish_cooldown,
            max_announcement_age: config.max_announcement_age,
            reassemblers: HashMap::new(),
            relay_reassemblers: HashMap::new(),
            gossip_reassemblers: HashMap::new(),
            roster_gossip_reassemblers: HashMap::new(),
            ip_chunk_rates: HashMap::new(),
            relay_control_rates: HashMap::new(),
            relay_rates: HashMap::new(),
            event_log: config.event_log_path.clone().and_then(|p| {
                crate::event_log::EventLog::open(p)
                    .map_err(|e| tracing::warn!(error = %e, "event log disabled"))
                    .ok()
            }),
            admin_pubkey: config.admin_pubkey,
            node_cert: config.node_cert.clone(),
            pending_certs: HashMap::new(),
            delegation: config.delegation.clone(),
            enroll_claims,
            enroll_claim_order,
            admitted_delegations: HashMap::new(),
            relay: None,
            relay_url: config.relay_url,
            last_relay_reconnect: None,
            enable_peer_relay: config.enable_peer_relay,
            endpoint_cache: cache,
            endpoint_cache_path: config.endpoint_cache_path,
            ipc_socket_path: config.ipc_socket_path,
            blocklist,
            latest_blocklist,
            roster_verifier,
            latest_roster,
            cookie_guard: CookieGuard::new(&mut OsRng, 0),
            cookie_load_threshold: config.cookie_load_threshold,
            started_at: Instant::now(),
            keepalive_interval: config.keepalive_interval,
            rekey_interval: config.rekey_interval,
            handshake_retry_interval: config.handshake_retry_interval,
            tick_interval: config.tick_interval,
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn peer_endpoint(&self, node_id: &NodeId) -> Option<SocketAddr> {
        self.peers.get(node_id).and_then(|p| p.endpoint)
    }

    /// Attaches a pre-connected [`RelayClient`] for blind relay fallback.
    pub fn attach_relay(&mut self, relay: RelayClient) {
        self.relay = Some(relay);
    }

    pub fn is_peer_established(&self, node_id: &NodeId) -> bool {
        self.peers
            .get(node_id)
            .is_some_and(|p| p.engine.is_established())
    }

    pub fn is_revoked(&self, node_id: &NodeId) -> bool {
        self.blocklist
            .as_ref()
            .is_some_and(|b| b.is_revoked(node_id))
    }

    /// Applies a newer admin-signed [`SignedBlocklist`] and immediately drops any
    /// active/pending sessions belonging to revoked peers.
    pub fn apply_blocklist(
        &mut self,
        list: &SignedBlocklist,
    ) -> Result<Vec<NodeId>, BlocklistError> {
        let state = self
            .blocklist
            .as_mut()
            .ok_or(BlocklistError::InvalidSignature)?;
        let revoked = state.apply(list)?;
        self.latest_blocklist = Some(list.clone());
        for node_id in &revoked {
            self.peers.revoke_peer(*node_id);
        }
        Ok(revoked)
    }

    pub fn blocklist_version(&self) -> Option<u64> {
        self.blocklist.as_ref().and_then(|b| b.current_version())
    }

    pub fn roster_version(&self) -> Option<u64> {
        self.roster_verifier
            .as_ref()
            .and_then(|v| v.current_version())
    }

    pub fn has_peer(&self, node_id: &NodeId) -> bool {
        self.peers.get(node_id).is_some()
    }

    /// Returns a point-in-time telemetry snapshot across all peers.
    pub fn snapshot(&self) -> TunnelStatusSnapshot {
        let now = Instant::now();
        let listen_addr = self
            .socket
            .local_addr()
            .map_or_else(|_| "unknown".to_string(), |a| a.to_string());
        let has_relay = self.relay.is_some();
        let relay_label = self
            .relay_url
            .clone()
            .unwrap_or_else(|| "relay".to_string());

        let mut peers = Vec::new();
        for node_id in self.peers.peer_ids() {
            let Some(peer) = self.peers.get(&node_id) else {
                continue;
            };
            let path = if let Some(ep) = peer.endpoint {
                PathKind::Direct(ep)
            } else if let Some(relay_id) = peer.relay_peer.or(peer.learned_relay_peer) {
                if peer.engine.is_established() {
                    PathKind::Relayed(format!("peer:{}", hex::encode(&relay_id[..4])))
                } else {
                    PathKind::Offline
                }
            } else if has_relay && peer.engine.is_established() {
                PathKind::Relayed(relay_label.clone())
            } else {
                PathKind::Offline
            };
            peers.push(PeerSnapshot {
                node_id: hex::encode(node_id),
                allowed_ips: peer.allowed_ips.iter().map(ToString::to_string).collect(),
                path,
                tx_bytes: peer.tx_bytes,
                rx_bytes: peer.rx_bytes,
                tx_packets: peer.tx_packets,
                rx_packets: peer.rx_packets,
                tx_bps: peer.tx_bps,
                rx_bps: peer.rx_bps,
                rtt_ms: peer.rtt_ms,
                last_handshake_age_secs: peer
                    .established_at
                    .map(|t| now.duration_since(t).as_secs()),
                last_rx_age_secs: peer
                    .last_authenticated_rx
                    .map(|t| now.duration_since(t).as_secs()),
                revoked: self.is_revoked(&node_id),
            });
        }
        peers.sort_by(|a, b| a.node_id.cmp(&b.node_id));

        TunnelStatusSnapshot {
            node_id: hex::encode(self.identity.node_id()),
            listen_addr,
            uptime_secs: now.duration_since(self.started_at).as_secs(),
            blocklist_version: self.blocklist_version(),
            peers,
        }
    }

    /// Gossips the latest verified `SignedBlocklist` to all established non-revoked peers.
    pub async fn gossip_blocklist(&mut self) {
        let Some(ref list) = self.latest_blocklist.clone() else {
            return;
        };
        let ids = self.peers.peer_ids();
        let mut udp_out = Vec::new();
        let mut relay_out = Vec::new();
        for node_id in ids {
            if self.is_revoked(&node_id) {
                continue;
            }
            if let Some(peer) = self.peers.get_mut(&node_id) {
                if let Ok(frames) = peer.engine.encrypt_blocklist_gossip_pages(list) {
                    for frame in frames {
                        if let Some(ep) = peer.endpoint {
                            udp_out.push((ep, frame));
                        } else if self.relay.is_some() {
                            relay_out.push((node_id, frame));
                        }
                    }
                }
            }
        }
        for (ep, frame) in udp_out {
            let _ = send_udp(&self.socket, &frame, ep).await;
        }
        if let Some(ref relay) = self.relay {
            for (node_id, frame) in relay_out {
                let _ = relay.send(node_id, &frame).await;
            }
        }
    }

    /// Gossips the latest verified signed roster (`ZWROSTM1` + `ZWROSTP1`) to all
    /// established non-revoked peers inside encrypted `BlocklistGossip` frames.
    pub async fn gossip_roster(&mut self) {
        let Some((meta, pages)) = self.latest_roster.clone() else {
            return;
        };
        let mut payloads = Vec::with_capacity(1 + pages.len());
        payloads.push(encode_roster_meta_gossip(&meta));
        for page in &pages {
            payloads.push(encode_roster_page_gossip(page));
        }
        let ids = self.peers.peer_ids();
        let mut udp_out = Vec::new();
        let mut relay_out = Vec::new();
        for node_id in ids {
            if self.is_revoked(&node_id) {
                continue;
            }
            if let Some(peer) = self.peers.get_mut(&node_id) {
                for payload in &payloads {
                    if let Ok(frame) = peer.engine.encrypt_gossip_payload(payload) {
                        if let Some(ep) = peer.endpoint {
                            udp_out.push((ep, frame));
                        } else if self.relay.is_some() {
                            relay_out.push((node_id, frame));
                        }
                    }
                }
            }
        }
        for (ep, frame) in udp_out {
            let _ = send_udp(&self.socket, &frame, ep).await;
        }
        if let Some(ref relay) = self.relay {
            for (node_id, frame) in relay_out {
                let _ = relay.send(node_id, &frame).await;
            }
        }
    }

    /// Runs the tunnel event loop until `shutdown` resolves.
    pub async fn run(&mut self, shutdown: impl Future<Output = ()>) -> io::Result<()> {
        tokio::pin!(shutdown);
        let mut tun_buf = vec![0u8; TUN_BUF_SIZE];
        let mut udp_buf = vec![0u8; UDP_BUF_SIZE];
        let mut tick = tokio::time::interval(self.tick_interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        // Auto-connect to blind relay if configured and not already attached.
        if self.relay.is_none() {
            if let Some(ref url) = self.relay_url {
                if let Ok(client) = RelayClient::connect(url, &self.identity).await {
                    self.relay = Some(client);
                }
            }
        }

        // Optionally discover external reflexive (IP, Port) via STUN and best-effort UPnP IGD
        // before the first Discovery::publish so NAT/GCP 1:1 NAT peers advertise reachable endpoints.
        if self.enable_stun && self.announce_addrs.is_empty() {
            let stun_list = stun_servers_from_env();
            let stun_refs: Vec<&str> = stun_list.iter().map(String::as_str).collect();
            if let Some(ep) =
                discover_reflexive_addr(&self.socket, &stun_refs, DEFAULT_STUN_TIMEOUT).await
            {
                println!("stun: discovered reflexive endpoint {ep}");
                self.reflexive_addr = Some(ep);
            } else {
                println!("stun: no reflexive endpoint discovered (offline or blocked)");
            }
            if let Ok(local) = self.socket.local_addr() {
                if let Some(lease) = try_upnp_port_mapping(local.port(), DEFAULT_UPNP_TIMEOUT).await
                {
                    println!("upnp: mapped external endpoint {}", lease.external_addr);
                    self.upnp_addr = Some(lease.external_addr);
                    self.upnp_lease = Some(lease);
                    self.last_upnp_renewal = Some(Instant::now());
                }
            }
        }

        // Bind optional local Unix IPC socket (mode 0600) for live `zw status` / `zw top`.
        #[cfg(unix)]
        let ipc_listener = crate::telemetry::bind_ipc_listener(self.ipc_socket_path.as_deref());
        #[cfg(not(unix))]
        let ipc_listener = ();

        // Kick off initial publish/lookup/handshakes.
        self.run_maintenance().await;

        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    if let Some(ref lease) = self.upnp_lease {
                        delete_port_mapping(lease, DEFAULT_UPNP_TIMEOUT).await;
                    }
                    if let Some(ref path) = self.endpoint_cache_path {
                        let _ = self.endpoint_cache.save(path);
                    }
                    #[cfg(unix)]
                    if let Some(ref path) = self.ipc_socket_path {
                        let _ = std::fs::remove_file(path);
                    }
                    return Ok(());
                }
                res = self.tun.read_packet(&mut tun_buf) => {
                    let n = res?;
                    self.handle_tun_packet(&tun_buf[..n]).await;
                }
                res = self.socket.recv_from(&mut udp_buf) => {
                    match res {
                        Ok((n, src)) => {
                            let src = normalize_addr(src);
                            self.handle_udp_packet(&udp_buf[..n], src).await;
                        }
                        // On Windows, ICMP Port Unreachable after probing a dead UDP port surfaces
                        // as WSAECONNRESET (10054) on the next recv_from(). Ignore and continue.
                        Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                        Err(e) => return Err(e),
                    }
                }
                maybe_relay = recv_relay(&mut self.relay) => {
                    match maybe_relay {
                        Some((src_node_id, pkt)) => {
                            self.handle_relay_packet(src_node_id, &pkt).await;
                        }
                        None => {
                            // Clear closed relay handle immediately to avoid 100% CPU busy-spin;
                            // run_maintenance will reconnect after a 5s cooldown.
                            tracing::warn!("relay disconnected; clearing handle for reconnect");
                            self.relay = None;
                        }
                    }
                }
                maybe_ipc = accept_ipc(&ipc_listener) => {
                    if let Some(stream) = maybe_ipc {
                        write_ipc_snapshot(stream, &self.snapshot()).await;
                    }
                }
                _ = tick.tick() => {
                    self.run_maintenance().await;
                }
            }
        }
    }

    async fn handle_tun_packet(&mut self, packet: &[u8]) {
        let Some(dst_ip) = extract_dst_ip(packet) else {
            return;
        };
        let Some(node_id) = self.peers.route_by_dst_ip(dst_ip) else {
            return;
        };
        if self.is_revoked(&node_id) {
            return;
        }

        let now = Instant::now();
        let now_ns = unix_now_ns();
        let mut to_send: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
        let mut to_relay: Vec<Vec<u8>> = Vec::new();
        let has_peer_relay = self.peer_relay_target(&node_id).is_some();
        let has_relay = self.relay.is_some() || has_peer_relay;

        if let Some(peer) = self.peers.get_mut(&node_id) {
            if let Ok(frame) = peer.engine.encrypt_data(packet) {
                if let Some(addr) = peer.endpoint {
                    peer.last_tx = Some(now);
                    peer.record_tx(frame.len());
                    to_send.push((addr, frame));
                } else if has_relay {
                    peer.last_tx = Some(now);
                    peer.record_tx(frame.len());
                    to_relay.push(frame);
                }
            } else {
                let targets = probe_targets(peer.endpoint, &peer.candidate_endpoints);
                if (!targets.is_empty() || has_relay)
                    && peer
                        .last_handshake_attempt
                        .is_none_or(|t| now.duration_since(t) >= self.handshake_retry_interval)
                {
                    peer.last_handshake_attempt = Some(now);
                    peer.last_tx = Some(now);
                    peer.last_rtt_probe_tx = Some(now);
                    let chunks = peer.engine.initiate_handshake(now_ns, &mut OsRng);
                    if !targets.is_empty() {
                        for addr in targets {
                            if let Some(frame) = self.cert_frame() {
                                to_send.push((addr, frame));
                            }
                            for pkt in &chunks {
                                to_send.push((addr, pkt.clone()));
                            }
                        }
                    } else if has_relay {
                        to_relay = chunks;
                    }
                }
            }
        }
        self.peers.sync_peer_indices(node_id);

        for (addr, pkt) in to_send {
            let _ = send_udp(&self.socket, &pkt, addr).await;
        }
        for pkt in to_relay {
            self.send_relayed(node_id, &pkt).await;
        }
    }

    async fn handle_udp_packet(&mut self, packet: &[u8], src: SocketAddr) {
        if is_stun_response(packet) {
            return;
        }
        let Some(&first) = packet.first() else {
            return;
        };
        let now = Instant::now();
        let now_ms = self.now_ms(now);

        match PacketType::from_byte(first) {
            Some(PacketType::HandshakeChunk) => {
                self.handle_handshake_chunk(packet, src, now, now_ms).await;
            }
            Some(PacketType::DataFrame)
            | Some(PacketType::Keepalive)
            | Some(PacketType::BlocklistGossip) => {
                self.handle_indexed_packet(packet, src, now, now_ms).await;
            }
            Some(PacketType::PeerRelay) => {
                self.handle_peer_relay_packet(packet, src).await;
            }
            Some(PacketType::CertPresent) => {
                self.handle_cert_present(packet, src, now);
            }
            Some(PacketType::CookieReply) => {
                self.handle_cookie_reply(packet, src, now).await;
            }
            None => {}
        }
    }

    /// Verify an admin-signed NodeCert presentation and remember it briefly so
    /// the following HS_INIT from an unknown peer can be admitted dynamically.
    fn handle_cert_present(&mut self, packet: &[u8], src: SocketAddr, now: Instant) {
        if !self.allow_ip_chunk(src.ip(), now) {
            return;
        }
        self.handle_cert_present_inner(packet, now, None);
    }

    fn handle_cert_present_inner(
        &mut self,
        packet: &[u8],
        now: Instant,
        expected_node_id: Option<NodeId>,
    ) {
        let Some(admin_pk) = self.admin_pubkey else {
            return;
        };
        if packet.len() < 3 {
            return;
        }
        let cert_len = u16::from_be_bytes([packet[1], packet[2]]) as usize;
        if packet.len() < 3 + cert_len {
            return;
        }
        let Ok(cert) = NodeCert::decode(&packet[3..3 + cert_len]) else {
            return;
        };
        if expected_node_id.is_some_and(|expected| cert.node_id != expected) {
            return;
        }
        let delegation = if packet.len() > 3 + cert_len {
            match DelegationCert::decode(&packet[3 + cert_len..]) {
                Ok(d) => Some(d),
                Err(_) => return,
            }
        } else {
            None
        };
        if cert.node_id == self.identity.node_id() || self.is_revoked(&cert.node_id) {
            return;
        }
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let verified = match &delegation {
            Some(d) => cert.verify_delegated(&admin_pk, d, now_secs),
            None => PeerTable::verify_peer_cert(&cert, &admin_pk, &cert.node_id, now_secs),
        };
        if !verified {
            return;
        }
        if let Some(d) = &delegation {
            if let Some(claimed) = self.enroll_claims.get(&d.id) {
                if *claimed != cert.node_id {
                    return;
                }
            }
        }
        self.pending_certs
            .retain(|_, (_, _, t)| now.duration_since(*t) < Duration::from_secs(180));
        if self.pending_certs.len() >= 64 && !self.pending_certs.contains_key(&cert.node_id) {
            return;
        }
        self.pending_certs
            .insert(cert.node_id, (cert, delegation, now));
    }

    fn cert_frame(&self) -> Option<Vec<u8>> {
        self.node_cert.as_ref().map(|c| {
            let encoded = c.encode();
            let mut frame = vec![PacketType::CertPresent as u8];
            frame.extend_from_slice(&(encoded.len() as u16).to_be_bytes());
            frame.extend_from_slice(&encoded);
            if let Some(d) = &self.delegation {
                frame.extend_from_slice(&d.encode());
            }
            frame
        })
    }

    async fn handle_handshake_chunk(
        &mut self,
        packet: &[u8],
        src: SocketAddr,
        now: Instant,
        now_ms: u64,
    ) {
        let Ok(chunk) = HandshakeChunk::decode(packet) else {
            return;
        };
        // Per-source-IP rate limit on unauthenticated HandshakeChunks so spoofed floods
        // from attacker IPs cannot starve legitimate peers.
        if !self.allow_ip_chunk(src.ip(), now) {
            return;
        }
        if !self.reassemblers.contains_key(&src) && self.reassemblers.len() >= MAX_REASSEMBLERS {
            self.reassemblers.retain(|_, r| r.pending_count() > 0);
            if self.reassemblers.len() >= MAX_REASSEMBLERS {
                if let Some(evict_key) = self.reassemblers.keys().next().copied() {
                    self.reassemblers.remove(&evict_key);
                }
            }
        }
        let reassembler = self.reassemblers.entry(src).or_default();
        let Some(raw) = reassembler.insert(chunk, now_ms) else {
            return;
        };

        // Under handshake load, enforce stateless CookieReply (0x04) before running
        // expensive Ed25519 signature verification or ML-KEM-768 encapsulation.
        if raw.first() == Some(&HS_MSG_INIT)
            && self.reassemblers.len() >= self.cookie_load_threshold
        {
            let Ok(init) = HsInit::decode(&raw) else {
                return;
            };
            let (_, mac1_body, _, mac1, mac2_body, mac2) = HsInit::split_raw(&raw);
            if !verify_mac1(&self.identity.node_id(), mac1_body, mac1) {
                return;
            }
            let src_ip = ip_bytes(src.ip());
            self.cookie_guard.maybe_rotate(&mut OsRng, now_ms);
            let expected_cookie = self.cookie_guard.issue_cookie(&src_ip, init.sender_index);
            if !verify_mac2(&expected_cookie, mac2_body, mac2) {
                let reply = self
                    .cookie_guard
                    .build_reply(&src_ip, init.sender_index, mac1);
                let _ = send_udp(&self.socket, &reply.encode(), src).await;
                return;
            }
        }

        let Some(node_id) = self.resolve_handshake_peer(&raw, Some(src)) else {
            return;
        };
        if self.is_revoked(&node_id) {
            return;
        }

        let Some(peer) = self.peers.get_mut(&node_id) else {
            return;
        };
        let outcome =
            peer.engine
                .handle_reassembled_handshake_at(&raw, Some(unix_now_ns()), &mut OsRng);
        self.apply_outcome(node_id, src, now, outcome).await;
    }

    async fn handle_cookie_reply(&mut self, packet: &[u8], src: SocketAddr, now: Instant) {
        if !self.allow_ip_chunk(src.ip(), now) {
            return;
        }
        let Ok(reply) = CookieReply::decode(packet) else {
            return;
        };
        let Some(node_id) = self.peers.node_id_by_index(reply.receiver_index) else {
            return;
        };
        if self.is_revoked(&node_id) {
            return;
        }
        let Some(peer) = self.peers.get_mut(&node_id) else {
            return;
        };
        if !peer.engine.has_pending_handshake() {
            return;
        }
        if let Some(last_mac1) = peer.engine.pending_mac1() {
            if !verify_mac2(&reply.cookie, &last_mac1, &reply.mac2) {
                return;
            }
        }
        peer.cookie_received_at = Some(now);
        let chunks = peer.engine.retry_handshake_with_cookie(
            reply.cookie,
            reply.receiver_index,
            unix_now_ns(),
            &mut OsRng,
        );
        peer.last_handshake_attempt = Some(now);
        peer.last_tx = Some(now);
        let cert_frame = self.cert_frame();
        self.peers.sync_peer_indices(node_id);
        if let Some(frame) = cert_frame {
            let _ = send_udp(&self.socket, &frame, src).await;
        }
        for pkt in chunks {
            let _ = send_udp(&self.socket, &pkt, src).await;
        }
    }

    async fn handle_indexed_packet(
        &mut self,
        packet: &[u8],
        src: SocketAddr,
        now: Instant,
        now_ms: u64,
    ) {
        if packet.len() < 5 {
            return;
        }
        let receiver_index = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
        let Some(node_id) = self.peers.node_id_by_index(receiver_index) else {
            return;
        };
        if self.is_revoked(&node_id) {
            return;
        }
        let Some(peer) = self.peers.get_mut(&node_id) else {
            return;
        };
        let outcome = peer.engine.receive_packet(packet, now_ms, &mut OsRng);
        self.apply_outcome(node_id, src, now, outcome).await;
    }

    async fn apply_outcome(
        &mut self,
        node_id: NodeId,
        src: SocketAddr,
        now: Instant,
        outcome: zeroweft_core::ReceiveOutcome,
    ) {
        let authenticated = !matches!(outcome.event, ReceiveEvent::None);
        let mut handshake_completed = false;
        if authenticated {
            if let Some(peer) = self.peers.get_mut(&node_id) {
                peer.last_rx = Some(now);
                peer.last_authenticated_rx = Some(now);
                peer.path_suspect_since = None;
                // First authenticated packet locks in the active path and updates EndpointCache.
                if peer.endpoint != Some(src) {
                    peer.endpoint = Some(src);
                }
                self.endpoint_cache.set(node_id, src);
                if matches!(outcome.event, ReceiveEvent::HandshakeComplete { .. }) {
                    peer.established_at = Some(now);
                    peer.candidate_endpoints.clear();
                    handshake_completed = true;
                    if let Some(probe_t) = peer.last_rtt_probe_tx.take() {
                        peer.rtt_ms = Some(now.duration_since(probe_t).as_secs_f32() * 1000.0);
                    }
                    if let Some(ts) = peer.engine.last_hs_ts() {
                        self.endpoint_cache.set_last_hs_ts(node_id, ts);
                    }
                }
                if let ReceiveEvent::Data(ref pt) = outcome.event {
                    peer.record_rx(pt.len() + 29);
                }
                if matches!(outcome.event, ReceiveEvent::Keepalive) {
                    if let Some(probe_t) = peer.last_rtt_probe_tx.take() {
                        peer.rtt_ms = Some(now.duration_since(probe_t).as_secs_f32() * 1000.0);
                    }
                }
                if !outcome.outbound.is_empty() {
                    peer.last_tx = Some(now);
                }
            }
            self.peers.sync_peer_indices(node_id);
        }

        // Immediately flush last_hs_ts to disk on HandshakeComplete to close crash replay window.
        if handshake_completed {
            if let Some(ref path) = self.endpoint_cache_path {
                let _ = self.endpoint_cache.save(path);
            }
        }

        for pkt in outcome.outbound {
            let _ = send_udp(&self.socket, &pkt, src).await;
        }

        match outcome.event {
            ReceiveEvent::Data(plaintext) => {
                let allowed = self.peers.get(&node_id).is_some_and(|p| {
                    extract_src_ip(&plaintext).is_some_and(|src_ip| p.allows_ip(src_ip))
                        && allow_packet(&p.acl_rules, &plaintext)
                });
                if allowed {
                    let _ = self.tun.write_packet(&plaintext).await;
                }
            }
            ReceiveEvent::BlocklistGossip(bytes) => {
                self.handle_gossip_payload(node_id, &bytes).await;
            }
            _ => {}
        }

        if handshake_completed {
            if let Some(log) = self.event_log.as_mut() {
                let rtt_ms = self.peers.get(&node_id).and_then(|p| p.rtt_ms);
                log.log(
                    "handshake_ok",
                    serde_json::json!({"peer": hex::encode(&node_id[..4]), "rtt_ms": rtt_ms}),
                );
            }
            self.gossip_blocklist().await;
            self.gossip_roster().await;
            self.gossip_enroll_claims().await;
        }
    }

    fn record_enroll_claim(&mut self, id: [u8; 16], claimant: NodeId) {
        if self.enroll_claims.contains_key(&id) {
            return;
        }
        if self.enroll_claims.len() >= MAX_ENROLL_CLAIMS {
            if let Some(oldest) = self.enroll_claim_order.pop_front() {
                self.enroll_claims.remove(&oldest);
            }
        }
        self.enroll_claims.insert(id, claimant);
        self.enroll_claim_order.push_back(id);
        if self.endpoint_cache.record_enroll_claim(id, claimant) {
            if let Some(ref path) = self.endpoint_cache_path {
                let _ = self.endpoint_cache.save(path);
            }
        }
    }

    async fn handle_gossip_payload(&mut self, sender_node_id: NodeId, bytes: &[u8]) {
        if bytes.starts_with(b"ZWCLAIM1") && bytes.len() == 8 + 16 + 32 {
            let id: [u8; 16] = bytes[8..24].try_into().unwrap();
            let claimant: NodeId = bytes[24..56].try_into().unwrap();
            match self.enroll_claims.get(&id) {
                None => {
                    self.record_enroll_claim(id, claimant);
                }
                Some(existing) if *existing != claimant => {
                    // First claim wins; only revoke if the peer was admitted under this delegation.
                    if self.admitted_delegations.get(&claimant) == Some(&id) {
                        self.peers.revoke_peer(claimant);
                    }
                }
                _ => {}
            }
        } else if bytes.starts_with(ROSTER_META_GOSSIP_MAGIC)
            || bytes.starts_with(ROSTER_PAGE_GOSSIP_MAGIC)
        {
            let reasm = self
                .roster_gossip_reassemblers
                .entry(sender_node_id)
                .or_default();
            if let Some((meta, pages)) = reasm.insert(bytes) {
                let now_secs = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let accepted = match self.roster_verifier.as_mut() {
                    Some(verifier) => {
                        match self
                            .peers
                            .sync_from_roster(&pages, &meta, now_secs, verifier)
                        {
                            Ok(added) => {
                                tracing::info!(
                                    version = meta.version,
                                    added = added.len(),
                                    "synced roster from gossip"
                                );
                                true
                            }
                            Err(_) => false,
                        }
                    }
                    None => false,
                };
                if accepted {
                    self.endpoint_cache.set_last_roster_version(meta.version);
                    if let Some(ref path) = self.endpoint_cache_path {
                        let _ = self.endpoint_cache.save(path);
                    }
                    self.latest_roster = Some((meta, pages));
                    self.gossip_roster().await;
                }
            }
        } else {
            let reasm = self.gossip_reassemblers.entry(sender_node_id).or_default();
            if let Some(list) = reasm.insert(bytes) {
                if self.apply_blocklist(&list).is_ok() {
                    self.gossip_blocklist().await;
                }
            }
        }
    }

    async fn gossip_enroll_claims(&mut self) {
        let claims: Vec<([u8; 16], NodeId)> =
            self.enroll_claims.iter().map(|(k, v)| (*k, *v)).collect();
        if claims.is_empty() {
            return;
        }
        let mut udp_out = Vec::new();
        let mut relay_out = Vec::new();
        for peer_id in self.peers.peer_ids() {
            if self.is_revoked(&peer_id) {
                continue;
            }
            if let Some(peer) = self.peers.get_mut(&peer_id) {
                for (id, claimant) in &claims {
                    let mut payload = b"ZWCLAIM1".to_vec();
                    payload.extend_from_slice(id);
                    payload.extend_from_slice(claimant);
                    if let Ok(frame) = peer.engine.encrypt_gossip_payload(&payload) {
                        if let Some(ep) = peer.endpoint {
                            udp_out.push((ep, frame));
                        } else if self.relay.is_some() {
                            relay_out.push((peer_id, frame));
                        }
                    }
                }
            }
        }
        for (ep, frame) in udp_out {
            let _ = send_udp(&self.socket, &frame, ep).await;
        }
        if let Some(ref relay) = self.relay {
            for (peer_id, frame) in relay_out {
                let _ = relay.send(peer_id, &frame).await;
            }
        }
    }

    async fn run_maintenance(&mut self) {
        let now = Instant::now();
        let now_ms = self.now_ms(now);

        self.reassemblers.retain(|_, r| {
            r.evict_stale(now_ms);
            r.pending_count() > 0
        });
        self.ip_chunk_rates.retain(|_, (window_start, _)| {
            now.duration_since(*window_start) < Duration::from_secs(10)
        });
        self.relay_control_rates.retain(|_, (window_start, _)| {
            now.duration_since(*window_start) < Duration::from_secs(10)
        });

        // Reconnect dropped WebSocket relay after a 5s cooldown.
        if self.relay.is_none()
            && self
                .last_relay_reconnect
                .is_none_or(|t| now.duration_since(t) >= RELAY_RECONNECT_INTERVAL)
        {
            if let Some(url) = self.relay_url.clone() {
                self.last_relay_reconnect = Some(now);
                if let Ok(client) = RelayClient::connect(&url, &self.identity).await {
                    tracing::info!(relay = %url, "reconnected to blind relay");
                    self.relay = Some(client);
                }
            }
        }

        // Renew active UPnP IGD port mapping every 1800s (half of the 3600s lease).
        if self.upnp_lease.is_some()
            && self
                .last_upnp_renewal
                .is_none_or(|t| now.duration_since(t) >= DEFAULT_UPNP_RENEWAL_INTERVAL)
        {
            if let Ok(local) = self.socket.local_addr() {
                if let Some(lease) = try_upnp_port_mapping(local.port(), DEFAULT_UPNP_TIMEOUT).await
                {
                    self.upnp_addr = Some(lease.external_addr);
                    self.upnp_lease = Some(lease);
                }
            }
            self.last_upnp_renewal = Some(now);
        }

        let ids = self.peers.peer_ids();
        let mut stale_detected = false;
        let mut suspect_detected = false;
        let suspect_after = path_suspect_after(self.stale_peer_timeout);

        // Detect stale peers (no authenticated RX beyond stale_peer_timeout) and reset them
        // so STUN re-probe, announcement republish, discovery lookup, and fresh handshake fire.
        for &node_id in &ids {
            if let Some(peer) = self.peers.get_mut(&node_id) {
                peer.sample_rates(now);
            }
            if self.is_revoked(&node_id) {
                continue;
            }
            let is_stale = self.peers.get(&node_id).is_some_and(|p| {
                p.last_authenticated_rx
                    .is_some_and(|t| now.duration_since(t) > self.stale_peer_timeout)
            });
            if is_stale {
                println!(
                    "peer {} stale; re-probing STUN and re-running discovery",
                    hex::encode(&node_id[..4])
                );
                if let Some(log) = self.event_log.as_mut() {
                    log.log(
                        "peer_stale",
                        serde_json::json!({"peer": hex::encode(&node_id[..4])}),
                    );
                }
                self.peers.revoke_peer(node_id);
                stale_detected = true;
                continue;
            }
            // Two-stage recovery, stage 1: an established direct path with
            // unanswered TX is suspect long before the stale teardown (75s).
            // A destroyed NAT mapping / changed WAN address looks exactly
            // like this, and the peer's NAT drops our packets from the new
            // source address, so endpoint roaming never sees them. Trigger
            // STUN re-probe + announcement republish (so the peer learns our
            // new reflexive address), discovery re-lookup (so we learn
            // theirs), and candidate handshake probing below.
            let suspect = self.peers.get(&node_id).is_some_and(|p| {
                direct_path_suspect(
                    p.engine.is_established(),
                    p.endpoint.is_some(),
                    p.last_authenticated_rx,
                    p.last_tx,
                    now,
                    suspect_after,
                )
            });
            if suspect {
                let attempt_due = self.peers.get(&node_id).is_some_and(|p| {
                    p.last_path_recovery_attempt
                        .is_none_or(|t| now.duration_since(t) >= PATH_RECOVERY_INTERVAL)
                });
                if attempt_due {
                    println!(
                        "peer {} direct path suspect; re-probing STUN, republishing, re-running discovery",
                        hex::encode(&node_id[..4])
                    );
                    if let Some(log) = self.event_log.as_mut() {
                        log.log(
                            "peer_path_suspect",
                            serde_json::json!({"peer": hex::encode(&node_id[..4])}),
                        );
                    }
                    if let Some(peer) = self.peers.get_mut(&node_id) {
                        if peer.path_suspect_since.is_none() {
                            peer.path_suspect_since = Some(now);
                        }
                        peer.last_path_recovery_attempt = Some(now);
                        peer.last_discovery_lookup = None;
                        peer.lookup_failures = 0;
                        peer.candidate_endpoints.clear();
                    }
                    suspect_detected = true;
                }
            }
        }

        // If any established peer is currently relayed and STUN failed earlier (e.g. UDP was
        // blocked at startup), retry STUN every 5s and immediately republish on success so
        // both sides can punch back to direct UDP once UDP unblocks.
        let any_relayed = ids.iter().any(|id| {
            !self.is_revoked(id)
                && self.peers.get(id).is_some_and(|p| {
                    p.engine.is_established()
                        && p.endpoint.is_none()
                        && (self.relay.is_some() || self.peer_relay_target(id).is_some())
                })
        });
        let mut stun_recovered = false;
        if any_relayed
            && self.enable_stun
            && self.announce_addrs.is_empty()
            && self.reflexive_addr.is_none()
            && self
                .last_stun_retry
                .is_none_or(|t| now.duration_since(t) >= RELAY_STUN_RETRY_INTERVAL)
        {
            self.last_stun_retry = Some(now);
            let stun_list = stun_servers_from_env();
            let stun_refs: Vec<&str> = stun_list.iter().map(String::as_str).collect();
            if let Some(ep) =
                discover_reflexive_addr(&self.socket, &stun_refs, DEFAULT_STUN_TIMEOUT).await
            {
                println!("stun: recovered reflexive endpoint {ep}");
                self.reflexive_addr = Some(ep);
                stun_recovered = true;
            }
        }

        // Publish our own candidate endpoints on startup, periodically, when STUN recovers
        // while relayed, or when a peer goes stale (rate-limited by republish_cooldown).
        let due_periodic = self
            .last_publish
            .is_none_or(|t| now.duration_since(t) >= self.periodic_republish_interval);
        let due_stale_republish = stale_detected
            && self
                .last_publish
                .is_none_or(|t| now.duration_since(t) >= self.republish_cooldown);
        let due_suspect_republish = suspect_detected
            && self
                .last_publish
                .is_none_or(|t| now.duration_since(t) >= PATH_RECOVERY_INTERVAL);
        if due_periodic || due_stale_republish || due_suspect_republish || stun_recovered {
            if self.enable_stun
                && self.announce_addrs.is_empty()
                && self.last_publish.is_some()
                && !stun_recovered
            {
                let stun_list = stun_servers_from_env();
                let stun_refs: Vec<&str> = stun_list.iter().map(String::as_str).collect();
                if let Some(ep) =
                    discover_reflexive_addr(&self.socket, &stun_refs, DEFAULT_STUN_TIMEOUT).await
                {
                    println!("stun: discovered reflexive endpoint {ep}");
                    self.reflexive_addr = Some(ep);
                }
            }
            let host_candidates = if self.announce_addrs.is_empty() {
                self.socket
                    .local_addr()
                    .map(|l| collect_host_candidates(l.port(), MAX_HOST_CANDIDATES))
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let addrs = merge_candidates(
                self.reflexive_addr,
                self.upnp_addr,
                &self.announce_addrs,
                &host_candidates,
            );
            if !addrs.is_empty() {
                let now_ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let ts = now_ts.max(self.last_published_ts.saturating_add(1));
                self.last_published_ts = ts;
                let ann = PeerAnnouncement::sign(&self.identity, ts, addrs.clone());
                if self.discovery.publish(&self.identity, &ann).await.is_ok() {
                    println!(
                        "discovery: published {} candidate(s): {addrs:?}",
                        addrs.len()
                    );
                }
            }
            self.last_publish = Some(now);
        }

        let mut outbound: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
        let mut relay_outbound: Vec<(NodeId, Vec<u8>)> = Vec::new();

        for node_id in ids {
            if self.is_revoked(&node_id) {
                continue;
            }
            let has_relay = self.relay.is_some() || self.peer_relay_target(&node_id).is_some();

            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let needs_lookup = self.peers.get(&node_id).is_some_and(|p| {
                let on_relay = p.engine.is_established() && p.endpoint.is_none() && has_relay;
                let wait = if on_relay {
                    RELAY_LOOKUP_INTERVAL
                } else {
                    lookup_backoff_for_failures(p.lookup_failures, self.discovery_interval)
                };
                let suspect = p.path_suspect_since.is_some();
                let needs_direct = !p.engine.is_established() || on_relay || suspect;
                needs_direct
                    && (p.endpoint.is_none() || p.candidate_endpoints.is_empty())
                    && p.last_discovery_lookup
                        .is_none_or(|t| now.duration_since(t) >= wait)
            });
            if needs_lookup {
                if let Some(peer) = self.peers.get_mut(&node_id) {
                    peer.last_discovery_lookup = Some(now);
                }
                let mut accepted = false;
                if let Ok(Some(ann)) = self.discovery.lookup(&node_id).await {
                    let fresh = is_announcement_fresh(
                        ann.timestamp,
                        now_secs,
                        self.max_announcement_age.as_secs(),
                    );
                    let newer = self.peers.get(&node_id).is_some_and(|p| {
                        p.last_announcement_ts.is_none_or(|t| ann.timestamp > t)
                            // While the path is suspect, also accept a signed
                            // announcement with the same timestamp if it carries
                            // different candidates (peer republished within the
                            // same second its address changed).
                            || (p.path_suspect_since.is_some()
                                && p.last_announcement_ts == Some(ann.timestamp)
                                && ann.addrs != p.candidate_endpoints
                                && !ann.addrs.is_empty())
                    });
                    if ann.verify(&node_id) && fresh && newer {
                        println!(
                            "discovery: lookup {} found {} candidate(s): {:?}",
                            hex::encode(&node_id[..4]),
                            ann.addrs.len(),
                            ann.addrs
                        );
                        if let Some(peer) = self.peers.get_mut(&node_id) {
                            peer.candidate_endpoints = ann.addrs;
                            peer.last_announcement_ts = Some(ann.timestamp);
                            peer.lookup_failures = 0;
                        }
                        if let Some(log) = self.event_log.as_mut() {
                            log.log(
                                "discovery_ok",
                                serde_json::json!({"peer": hex::encode(&node_id[..4]), "candidates": self.peers.get(&node_id).map_or(0, |p| p.candidate_endpoints.len())}),
                            );
                        }
                        accepted = true;
                    }
                }
                if !accepted {
                    if let Some(log) = self.event_log.as_mut() {
                        log.log(
                            "discovery_fail",
                            serde_json::json!({"peer": hex::encode(&node_id[..4])}),
                        );
                    }
                    if let Some(peer) = self.peers.get_mut(&node_id) {
                        peer.lookup_failures = peer.lookup_failures.saturating_add(1);
                    }
                }
            }

            let cert_frame = self.cert_frame();
            let Some(peer) = self.peers.get_mut(&node_id) else {
                continue;
            };
            peer.engine.evict_stale_chunks(now_ms);
            if peer
                .cookie_received_at
                .is_some_and(|t| now.duration_since(t) >= COOKIE_TTL)
            {
                peer.cookie_received_at = None;
                peer.engine.set_cookie(None);
            }

            if !peer.engine.is_established() {
                let targets = probe_targets(peer.endpoint, &peer.candidate_endpoints);
                if (!targets.is_empty() || has_relay)
                    && peer
                        .last_handshake_attempt
                        .is_none_or(|t| now.duration_since(t) >= self.handshake_retry_interval)
                {
                    peer.last_handshake_attempt = Some(now);
                    peer.last_tx = Some(now);
                    let chunks = peer.engine.initiate_handshake(unix_now_ns(), &mut OsRng);
                    if !targets.is_empty() {
                        // Probe all candidate endpoints simultaneously with the same HS_INIT.
                        for addr in targets {
                            if let Some(frame) = &cert_frame {
                                outbound.push((addr, frame.clone()));
                            }
                            for pkt in &chunks {
                                outbound.push((addr, pkt.clone()));
                            }
                        }
                    }
                    if has_relay && peer.endpoint.is_none() {
                        if let Some(frame) = &cert_frame {
                            relay_outbound.push((node_id, frame.clone()));
                        }
                        for pkt in chunks {
                            relay_outbound.push((node_id, pkt));
                        }
                    }
                }
            } else if let Some(endpoint) = peer.endpoint {
                // Stage 1 probing: handshake (elicits a response, unlike a
                // keepalive) to every candidate the re-lookup found, plus the
                // current endpoint. A response from a new source address
                // promotes it via endpoint roaming in apply_outcome.
                if peer.path_suspect_since.is_some()
                    && !peer.candidate_endpoints.is_empty()
                    && peer
                        .last_handshake_attempt
                        .is_none_or(|t| now.duration_since(t) >= self.handshake_retry_interval)
                {
                    peer.last_handshake_attempt = Some(now);
                    peer.last_tx = Some(now);
                    let chunks = peer.engine.initiate_rekey(unix_now_ns(), &mut OsRng);
                    let mut targets = peer.candidate_endpoints.clone();
                    if !targets.contains(&endpoint) {
                        targets.push(endpoint);
                    }
                    for addr in targets {
                        if let Some(frame) = &cert_frame {
                            outbound.push((addr, frame.clone()));
                        }
                        for pkt in &chunks {
                            outbound.push((addr, pkt.clone()));
                        }
                    }
                }
                // Stage 2: suspect path still unanswered and a relay exists:
                // downgrade so data flows via relay; the relayed branch keeps
                // probing candidates for direct upgrade.
                if has_relay
                    && peer.path_suspect_since.is_some_and(|t| {
                        now.duration_since(t) >= path_downgrade_after(self.stale_peer_timeout)
                    })
                {
                    println!(
                        "peer {} direct path still suspect; downgrading to relay",
                        hex::encode(&node_id[..4])
                    );
                    if let Some(log) = self.event_log.as_mut() {
                        log.log(
                            "peer_path_downgrade_relay",
                            serde_json::json!({"peer": hex::encode(&node_id[..4])}),
                        );
                    }
                    peer.endpoint = None;
                }
                if !peer.engine.has_pending_handshake()
                    && peer
                        .established_at
                        .is_some_and(|t| now.duration_since(t) >= self.rekey_interval)
                {
                    peer.last_handshake_attempt = Some(now);
                    peer.last_tx = Some(now);
                    for pkt in peer.engine.initiate_rekey(unix_now_ns(), &mut OsRng) {
                        outbound.push((endpoint, pkt));
                    }
                }
                if peer
                    .last_tx
                    .is_none_or(|t| now.duration_since(t) >= self.keepalive_interval)
                {
                    if let Ok(ka) = peer.engine.make_keepalive() {
                        peer.last_tx = Some(now);
                        outbound.push((endpoint, ka));
                    }
                }
            } else if has_relay {
                // ICE-style direct UDP upgrade: keep probing candidate UDP endpoints with
                // authenticated Keepalives so an incoming reply promotes the peer off the relay.
                if !peer.candidate_endpoints.is_empty()
                    && peer
                        .last_handshake_attempt
                        .is_none_or(|t| now.duration_since(t) >= self.handshake_retry_interval)
                {
                    peer.last_handshake_attempt = Some(now);
                    if let Ok(ka) = peer.engine.make_keepalive() {
                        for &addr in &peer.candidate_endpoints {
                            outbound.push((addr, ka.clone()));
                        }
                    }
                }
                if !peer.engine.has_pending_handshake()
                    && peer
                        .established_at
                        .is_some_and(|t| now.duration_since(t) >= self.rekey_interval)
                {
                    peer.last_handshake_attempt = Some(now);
                    peer.last_tx = Some(now);
                    for pkt in peer.engine.initiate_rekey(unix_now_ns(), &mut OsRng) {
                        relay_outbound.push((node_id, pkt));
                    }
                }
                if peer
                    .last_tx
                    .is_none_or(|t| now.duration_since(t) >= self.keepalive_interval)
                {
                    if let Ok(ka) = peer.engine.make_keepalive() {
                        peer.last_tx = Some(now);
                        relay_outbound.push((node_id, ka));
                    }
                }
            }
            self.peers.sync_peer_indices(node_id);
        }

        for (addr, pkt) in outbound {
            let _ = send_udp(&self.socket, &pkt, addr).await;
        }
        for (node_id, pkt) in relay_outbound {
            self.send_relayed(node_id, &pkt).await;
        }
    }

    fn resolve_handshake_peer(&mut self, raw: &[u8], src: Option<SocketAddr>) -> Option<NodeId> {
        match raw.first().copied() {
            Some(HS_MSG_INIT) if raw.len() >= 38 => {
                let node_id: NodeId = raw[6..38].try_into().ok()?;
                if self.peers.get(&node_id).is_some() {
                    return Some(node_id);
                }
                // Unknown peer: admit only with a fresh verified NodeCert.
                let fresh = self.pending_certs.get(&node_id).is_some_and(|(_, _, t)| {
                    Instant::now().duration_since(*t) < Duration::from_secs(180)
                });
                let delegation_id = self
                    .pending_certs
                    .get(&node_id)
                    .and_then(|(_, d, _)| d.as_ref().map(|d| d.id));
                if let Some(id) = delegation_id {
                    if let Some(claimed) = self.enroll_claims.get(&id) {
                        if *claimed != node_id {
                            return None;
                        }
                    }
                }
                if fresh && !self.is_revoked(&node_id) {
                    // Verify proof-of-possession (Ed25519 signature over HS_INIT) BEFORE
                    // admitting the peer or burning the enrollment delegation claim.
                    let x25519_public = zeroweft_core::derive_x25519_public_from_ed25519(&node_id)?;
                    let mut probe = zeroweft_core::SessionEngine::new(
                        self.identity.clone(),
                        zeroweft_core::PeerConfig {
                            node_id,
                            x25519_public,
                        },
                    );
                    let probe_out =
                        probe.handle_reassembled_handshake_at(raw, Some(unix_now_ns()), &mut OsRng);
                    if !matches!(probe_out.event, ReceiveEvent::HandshakeComplete { .. }) {
                        return None;
                    }
                    if self.peers.add_dynamic(node_id, src) {
                        if let Some(id) = delegation_id {
                            self.record_enroll_claim(id, node_id);
                            self.admitted_delegations.insert(node_id, id);
                        }
                        tracing::info!(peer = %hex::encode(&node_id[..4]), "admitted peer via NodeCert");
                        if let Some(log) = self.event_log.as_mut() {
                            log.log(
                                "cert_admitted",
                                serde_json::json!({"peer": hex::encode(&node_id[..4])}),
                            );
                        }
                        return Some(node_id);
                    }
                }
                None
            }
            Some(HS_MSG_RESP) if raw.len() >= 9 => {
                let receiver_index = u32::from_be_bytes([raw[5], raw[6], raw[7], raw[8]]);
                self.peers.node_id_by_index(receiver_index)
            }
            _ => None,
        }
    }

    fn now_ms(&self, now: Instant) -> u64 {
        now.duration_since(self.started_at).as_millis() as u64
    }

    fn allow_ip_chunk(&mut self, ip: IpAddr, now: Instant) -> bool {
        if !self.ip_chunk_rates.contains_key(&ip) && self.ip_chunk_rates.len() >= MAX_RATE_LIMIT_IPS
        {
            self.ip_chunk_rates
                .retain(|_, (start, _)| now.duration_since(*start) < Duration::from_secs(1));
            if self.ip_chunk_rates.len() >= MAX_RATE_LIMIT_IPS {
                if let Some(evict) = self.ip_chunk_rates.keys().next().copied() {
                    self.ip_chunk_rates.remove(&evict);
                }
            }
        }
        let entry = self.ip_chunk_rates.entry(ip).or_insert((now, 0));
        if now.duration_since(entry.0) >= Duration::from_secs(1) {
            *entry = (now, 1);
            return true;
        }
        if entry.1 >= MAX_CHUNKS_PER_IP_PER_SEC {
            return false;
        }
        entry.1 += 1;
        true
    }

    fn allow_relay_control(&mut self, sender: NodeId, now: Instant) -> bool {
        if !self.relay_control_rates.contains_key(&sender)
            && self.relay_control_rates.len() >= MAX_RATE_LIMIT_IPS
        {
            self.relay_control_rates
                .retain(|_, (start, _)| now.duration_since(*start) < Duration::from_secs(1));
            if self.relay_control_rates.len() >= MAX_RATE_LIMIT_IPS {
                if let Some(evict) = self.relay_control_rates.keys().next().copied() {
                    self.relay_control_rates.remove(&evict);
                }
            }
        }
        let entry = self.relay_control_rates.entry(sender).or_insert((now, 0));
        if now.duration_since(entry.0) >= Duration::from_secs(1) {
            *entry = (now, 1);
            return true;
        }
        if entry.1 >= MAX_CHUNKS_PER_IP_PER_SEC {
            return false;
        }
        entry.1 += 1;
        true
    }

    fn peer_relay_target(&self, node_id: &NodeId) -> Option<(NodeId, SocketAddr)> {
        let peer = self.peers.get(node_id)?;
        let relay_id = peer.relay_peer.or(peer.learned_relay_peer)?;
        if self.is_revoked(&relay_id) {
            return None;
        }
        let relay_ep = self.peers.get(&relay_id)?.endpoint?;
        Some((relay_id, relay_ep))
    }

    async fn send_relayed(&self, dst_node_id: NodeId, pkt: &[u8]) {
        if let Some((_, relay_ep)) = self.peer_relay_target(&dst_node_id) {
            let framed = encode_peer_relay(&dst_node_id, pkt);
            let _ = send_udp(&self.socket, &framed, relay_ep).await;
            return;
        }
        if let Some(ref relay) = self.relay {
            let _ = relay.send(dst_node_id, pkt).await;
        }
    }

    fn allow_relay_forward(&mut self, sender: NodeId, bytes: usize, now: Instant) -> bool {
        let entry = self.relay_rates.entry(sender).or_insert((now, 0, 0));
        if now.duration_since(entry.0) >= Duration::from_secs(1) {
            *entry = (now, 0, 0);
        }
        if entry.1 >= MAX_RELAY_PACKETS_PER_PEER_PER_SEC
            || entry.2.saturating_add(bytes as u64) > MAX_RELAY_BYTES_PER_PEER_PER_SEC
        {
            return false;
        }
        entry.1 += 1;
        entry.2 += bytes as u64;
        true
    }

    async fn handle_peer_relay_packet(&mut self, packet: &[u8], src: SocketAddr) {
        if packet.len() <= PEER_RELAY_HEADER_LEN || packet.len() > UDP_BUF_SIZE {
            return;
        }
        let Ok(peer_id) = <[u8; 32]>::try_from(&packet[1..PEER_RELAY_HEADER_LEN]) else {
            return;
        };
        let inner = &packet[PEER_RELAY_HEADER_LEN..];
        // 1-hop iron rule: never relay a PeerRelay frame. Relay-over-relay would
        // allow forwarding loops and packet storms from a misconfigured mesh.
        if inner.first() == Some(&(PacketType::PeerRelay as u8)) {
            return;
        }

        let Some(sender_id) = self.peers.node_id_by_endpoint(src) else {
            return;
        };
        if self.is_revoked(&sender_id) || self.is_revoked(&peer_id) || sender_id == peer_id {
            return;
        }

        // Peer-as-Relay blind forwarding: if enabled and sender is an authenticated peer,
        // rewrite the 32-byte header from dst_node_id to sender_id and forward opaque bytes.
        let now = Instant::now();
        let sender_authed = self.peers.get(&sender_id).is_some_and(|p| {
            p.last_authenticated_rx
                .is_some_and(|t| now.duration_since(t) <= RELAY_SENDER_AUTH_MAX_AGE)
        });
        if self.enable_peer_relay
            && sender_authed
            && self.allow_relay_forward(sender_id, packet.len(), now)
        {
            if let Some(dst_ep) = self.peers.get(&peer_id).and_then(|p| p.endpoint) {
                let framed = encode_peer_relay(&sender_id, inner);
                let _ = send_udp(&self.socket, &framed, dst_ep).await;
                return;
            }
        }

        // Local delivery from peer-relay `sender_id` on behalf of `peer_id`.
        // Do NOT mutate `learned_relay_peer` until inner packet authentication succeeds.
        if self.peers.get(&peer_id).is_none()
            && !matches!(
                inner.first().copied().and_then(PacketType::from_byte),
                Some(PacketType::CertPresent) | Some(PacketType::HandshakeChunk)
            )
        {
            return;
        }
        self.handle_relay_packet_with_hint(peer_id, inner, Some(sender_id))
            .await;
    }

    async fn handle_relay_packet(&mut self, src_node_id: NodeId, packet: &[u8]) {
        self.handle_relay_packet_with_hint(src_node_id, packet, None)
            .await;
    }

    async fn handle_relay_packet_with_hint(
        &mut self,
        src_node_id: NodeId,
        packet: &[u8],
        relay_peer_hint: Option<NodeId>,
    ) {
        if self.is_revoked(&src_node_id) {
            return;
        }
        let Some(&first) = packet.first() else {
            return;
        };
        let now = Instant::now();
        let now_ms = self.now_ms(now);

        let mut peer_id = src_node_id;
        let outcome = match PacketType::from_byte(first) {
            Some(PacketType::CertPresent) => {
                if !self.allow_relay_control(src_node_id, now) {
                    return;
                }
                self.handle_cert_present_inner(packet, now, Some(src_node_id));
                return;
            }
            Some(PacketType::HandshakeChunk) => {
                if !self.allow_relay_control(src_node_id, now) {
                    return;
                }
                let Ok(chunk) = HandshakeChunk::decode(packet) else {
                    return;
                };
                if !self.relay_reassemblers.contains_key(&src_node_id)
                    && self.relay_reassemblers.len() >= MAX_REASSEMBLERS
                {
                    self.relay_reassemblers.retain(|_, r| r.pending_count() > 0);
                    if self.relay_reassemblers.len() >= MAX_REASSEMBLERS {
                        if let Some(evict_key) = self.relay_reassemblers.keys().next().copied() {
                            self.relay_reassemblers.remove(&evict_key);
                        }
                    }
                }
                let reassembler = self.relay_reassemblers.entry(src_node_id).or_default();
                let Some(raw) = reassembler.insert(chunk, now_ms) else {
                    return;
                };
                let Some(resolved) = self.resolve_handshake_peer(&raw, None) else {
                    return;
                };
                if self.is_revoked(&resolved) {
                    return;
                }
                peer_id = resolved;
                let Some(peer) = self.peers.get_mut(&peer_id) else {
                    return;
                };
                peer.engine
                    .handle_reassembled_handshake_at(&raw, Some(unix_now_ns()), &mut OsRng)
            }
            Some(PacketType::DataFrame)
            | Some(PacketType::Keepalive)
            | Some(PacketType::BlocklistGossip) => {
                let Some(peer) = self.peers.get_mut(&src_node_id) else {
                    return;
                };
                peer.engine.receive_packet(packet, now_ms, &mut OsRng)
            }
            Some(PacketType::CookieReply) | Some(PacketType::PeerRelay) | None => return,
        };

        let authenticated = !matches!(outcome.event, ReceiveEvent::None);
        let mut handshake_completed = false;
        if authenticated {
            if let Some(peer) = self.peers.get_mut(&peer_id) {
                if let Some(relay_id) = relay_peer_hint {
                    if peer.relay_peer.is_none() {
                        peer.learned_relay_peer = Some(relay_id);
                    }
                }
                peer.last_rx = Some(now);
                peer.last_authenticated_rx = Some(now);
                peer.path_suspect_since = None;
                if matches!(outcome.event, ReceiveEvent::HandshakeComplete { .. }) {
                    peer.established_at = Some(now);
                    handshake_completed = true;
                    if let Some(probe_t) = peer.last_rtt_probe_tx.take() {
                        peer.rtt_ms = Some(now.duration_since(probe_t).as_secs_f32() * 1000.0);
                    }
                }
                if let ReceiveEvent::Data(ref pt) = outcome.event {
                    peer.record_rx(pt.len() + 29);
                }
                if matches!(outcome.event, ReceiveEvent::Keepalive) {
                    if let Some(probe_t) = peer.last_rtt_probe_tx.take() {
                        peer.rtt_ms = Some(now.duration_since(probe_t).as_secs_f32() * 1000.0);
                    }
                }
                if !outcome.outbound.is_empty() {
                    peer.last_tx = Some(now);
                }
            }
            self.peers.sync_peer_indices(peer_id);
        }

        for pkt in outcome.outbound {
            self.send_relayed(peer_id, &pkt).await;
        }

        match outcome.event {
            ReceiveEvent::Data(plaintext) => {
                let allowed = self.peers.get(&peer_id).is_some_and(|p| {
                    extract_src_ip(&plaintext).is_some_and(|src_ip| p.allows_ip(src_ip))
                        && allow_packet(&p.acl_rules, &plaintext)
                });
                if allowed {
                    let _ = self.tun.write_packet(&plaintext).await;
                }
            }
            ReceiveEvent::BlocklistGossip(bytes) => {
                self.handle_gossip_payload(peer_id, &bytes).await;
            }
            _ => {}
        }

        if handshake_completed {
            self.gossip_blocklist().await;
            self.gossip_roster().await;
            self.gossip_enroll_claims().await;
        }
    }
}

async fn recv_relay(relay: &mut Option<RelayClient>) -> Option<(NodeId, Vec<u8>)> {
    match relay {
        Some(client) => client.recv().await,
        None => std::future::pending().await,
    }
}

/// Returns Unix timestamp in nanoseconds (`u64`, valid until year 2554).
fn unix_now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

#[cfg(unix)]
async fn accept_ipc(listener: &Option<tokio::net::UnixListener>) -> Option<tokio::net::UnixStream> {
    match listener {
        Some(l) => l.accept().await.ok().map(|(s, _)| s),
        None => std::future::pending().await,
    }
}

#[cfg(unix)]
async fn write_ipc_snapshot(mut stream: tokio::net::UnixStream, snap: &TunnelStatusSnapshot) {
    use tokio::io::AsyncWriteExt;
    if let Ok(mut json) = serde_json::to_vec(snap) {
        json.push(b'\n');
        let _ = stream.write_all(&json).await;
    }
}

#[cfg(not(unix))]
async fn accept_ipc(_listener: &()) -> Option<()> {
    std::future::pending().await
}

#[cfg(not(unix))]
async fn write_ipc_snapshot(_stream: (), _snap: &TunnelStatusSnapshot) {}

fn encode_peer_relay(node_id: &NodeId, inner: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PEER_RELAY_HEADER_LEN + inner.len());
    out.push(PacketType::PeerRelay as u8);
    out.extend_from_slice(node_id);
    out.extend_from_slice(inner);
    out
}

fn probe_targets(endpoint: Option<SocketAddr>, candidates: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut out = Vec::with_capacity(candidates.len() + usize::from(endpoint.is_some()));
    if let Some(ep) = endpoint {
        out.push(ep);
    }
    for &c in candidates {
        if !out.contains(&c) {
            out.push(c);
        }
    }
    out
}

fn ip_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipnet::IpNet;
    use zeroweft_core::derive_node_ipv4;
    use zeroweft_tun::MockTun;

    #[test]
    fn direct_path_suspect_requires_unanswered_tx() {
        let now = Instant::now();
        let rx = now - Duration::from_secs(20);
        let after = Duration::from_secs(8);
        // Unanswered TX after last RX, past the suspect window: suspect.
        assert!(direct_path_suspect(
            true,
            true,
            Some(rx),
            Some(rx + Duration::from_secs(1)),
            now,
            after
        ));
        // Idle peer: last TX before last RX (nothing unanswered): not suspect,
        // even though RX is old. Keepalive cadence must not trigger recovery.
        assert!(!direct_path_suspect(
            true,
            true,
            Some(rx),
            Some(rx - Duration::from_secs(1)),
            now,
            after
        ));
        // Within the suspect window: not yet.
        assert!(!direct_path_suspect(
            true,
            true,
            Some(now - Duration::from_secs(5)),
            Some(now - Duration::from_secs(4)),
            now,
            after
        ));
        // Relayed / unestablished peers are handled by other paths.
        assert!(!direct_path_suspect(
            true,
            false,
            Some(rx),
            Some(now),
            now,
            after
        ));
        assert!(!direct_path_suspect(
            false,
            true,
            Some(rx),
            Some(now),
            now,
            after
        ));
        // Suspect window scales with stale timeout but caps at 8s so recovery
        // starts well before the 75s stale teardown.
        assert_eq!(
            path_suspect_after(DEFAULT_STALE_PEER_TIMEOUT),
            Duration::from_secs(8)
        );
        assert_eq!(
            path_suspect_after(Duration::from_millis(400)),
            Duration::from_millis(200)
        );
    }

    fn make_claim(id: [u8; 16], claimant: NodeId) -> Vec<u8> {
        let mut p = b"ZWCLAIM1".to_vec();
        p.extend_from_slice(&id);
        p.extend_from_slice(&claimant);
        p
    }

    #[tokio::test]
    async fn forged_zwclaim1_does_not_revoke_unrelated_or_admin_peer() {
        let local = Identity::generate(&mut OsRng);
        let admin = Identity::generate(&mut OsRng);
        let legitimate = Identity::generate(&mut OsRng);
        let other = Identity::generate(&mut OsRng);

        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tun, _handle) = MockTun::pair(4);
        let admin_ep: SocketAddr = "127.0.0.1:41001".parse().unwrap();
        let mut cfg = TunnelConfig::new(
            local,
            vec![PeerSpec {
                node_id: admin.node_id(),
                x25519_public: admin.x25519_public(),
                allowed_ips: vec![IpNet::from(IpAddr::V4(derive_node_ipv4(&admin.node_id())))],
                endpoint: Some(admin_ep),
                allowed_subnets: Vec::new(),
                acl_rules: Vec::new(),
            }],
        );
        cfg.admin_pubkey = Some(admin.node_id());
        let mut tunnel = Tunnel::new(tun, sock, cfg);

        let delegation_id = [0x42u8; 16];
        // First claim recorded for `legitimate`.
        tunnel
            .handle_gossip_payload(
                admin.node_id(),
                &make_claim(delegation_id, legitimate.node_id()),
            )
            .await;
        // Forged conflicting claim targeting the static admin peer must NOT revoke admin.
        tunnel
            .handle_gossip_payload(other.node_id(), &make_claim(delegation_id, admin.node_id()))
            .await;
        assert_eq!(tunnel.peer_endpoint(&admin.node_id()), Some(admin_ep));

        // Now dynamically admit `other` under a DIFFERENT delegation id.
        let other_ep: SocketAddr = "127.0.0.1:41002".parse().unwrap();
        assert!(tunnel.peers.add_dynamic(other.node_id(), Some(other_ep)));
        tunnel
            .admitted_delegations
            .insert(other.node_id(), [0x99u8; 16]);
        tunnel
            .handle_gossip_payload(admin.node_id(), &make_claim(delegation_id, other.node_id()))
            .await;
        assert_eq!(tunnel.peer_endpoint(&other.node_id()), Some(other_ep));

        // A conflicting claim matching `other`'s ACTUAL delegation id DOES revoke `other`.
        tunnel
            .handle_gossip_payload(
                admin.node_id(),
                &make_claim([0x99u8; 16], legitimate.node_id()),
            )
            .await;
        tunnel
            .handle_gossip_payload(admin.node_id(), &make_claim([0x99u8; 16], other.node_id()))
            .await;
        assert_eq!(tunnel.peer_endpoint(&other.node_id()), None);
    }

    #[tokio::test]
    async fn enroll_claims_is_bounded_to_max() {
        let local = Identity::generate(&mut OsRng);
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tun, _handle) = MockTun::pair(4);
        let mut tunnel = Tunnel::new(tun, sock, TunnelConfig::new(local, vec![]));
        let claimant = Identity::generate(&mut OsRng).node_id();
        for i in 0..(MAX_ENROLL_CLAIMS + 32) {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            tunnel.record_enroll_claim(id, claimant);
        }
        assert_eq!(tunnel.enroll_claims.len(), MAX_ENROLL_CLAIMS);
        assert_eq!(tunnel.enroll_claim_order.len(), MAX_ENROLL_CLAIMS);
    }

    #[tokio::test]
    async fn enroll_claims_persist_across_restart_and_block_second_claimant() {
        let dir =
            std::env::temp_dir().join(format!("zw-enroll-claims-persist-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let cache_path = dir.join("admin.endpoints");

        let admin = Identity::generate(&mut OsRng);
        let enroll_key = Identity::generate(&mut OsRng);
        let claimant_1 = Identity::generate(&mut OsRng);
        let claimant_2 = Identity::generate(&mut OsRng);

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let delegation = DelegationCert::sign(
            &admin,
            [0x55u8; 16],
            enroll_key.node_id(),
            "device".to_string(),
            now,
            now + 900,
        )
        .unwrap();
        let cert_2 = NodeCert::sign(
            &enroll_key,
            claimant_2.node_id(),
            "device".to_string(),
            now,
            now + 86_400,
        )
        .unwrap();

        // First tunnel instance records a claim and flushes atomically to cache_path.
        {
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (tun, _handle) = MockTun::pair(4);
            let mut cfg = TunnelConfig::new(admin.clone(), vec![]);
            cfg.admin_pubkey = Some(admin.node_id());
            cfg.endpoint_cache_path = Some(cache_path.clone());
            let mut tunnel = Tunnel::new(tun, sock, cfg);
            tunnel.record_enroll_claim(delegation.id, claimant_1.node_id());
        }

        // Reload EndpointCache and verify the claim line was persisted.
        let reloaded = EndpointCache::load(&cache_path).unwrap();
        assert_eq!(
            reloaded.enroll_claims(),
            &[(delegation.id, claimant_1.node_id())]
        );

        // Second tunnel instance after "restart" loads the claim and rejects claimant_2.
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tun, _handle) = MockTun::pair(4);
        let mut cfg = TunnelConfig::new(admin.clone(), vec![]);
        cfg.admin_pubkey = Some(admin.node_id());
        cfg.endpoint_cache_path = Some(cache_path.clone());
        let mut restarted = Tunnel::new(tun, sock, cfg);
        assert_eq!(
            restarted.enroll_claims.get(&delegation.id).copied(),
            Some(claimant_1.node_id())
        );

        let mut frame = vec![PacketType::CertPresent as u8];
        let enc = cert_2.encode();
        frame.extend_from_slice(&(enc.len() as u16).to_be_bytes());
        frame.extend_from_slice(&enc);
        frame.extend_from_slice(&delegation.encode());

        let src: SocketAddr = "127.0.0.1:42000".parse().unwrap();
        restarted.handle_cert_present(&frame, src, Instant::now());
        assert!(
            !restarted.pending_certs.contains_key(&claimant_2.node_id()),
            "second claimant for the same delegation must be blocked after restart"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn bogus_hs_init_does_not_admit_peer_or_burn_claim() {
        let admin =
            Identity::from_ed25519_bytes(Identity::generate(&mut OsRng).ed25519_secret_bytes());
        let enroll_key = Identity::generate(&mut OsRng);
        let claimant =
            Identity::from_ed25519_bytes(Identity::generate(&mut OsRng).ed25519_secret_bytes());

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let delegation = DelegationCert::sign(
            &admin,
            [0x33u8; 16],
            enroll_key.node_id(),
            "guest".to_string(),
            now,
            now + 900,
        )
        .unwrap();
        let cert = NodeCert::sign(
            &enroll_key,
            claimant.node_id(),
            "guest".to_string(),
            now,
            now + 86_400,
        )
        .unwrap();

        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tun, _handle) = MockTun::pair(4);
        let mut cfg = TunnelConfig::new(admin.clone(), vec![]);
        cfg.admin_pubkey = Some(admin.node_id());
        let mut tunnel = Tunnel::new(tun, sock, cfg);

        // Present valid CertPresent for claimant.
        let mut frame = vec![PacketType::CertPresent as u8];
        let enc = cert.encode();
        frame.extend_from_slice(&(enc.len() as u16).to_be_bytes());
        frame.extend_from_slice(&enc);
        frame.extend_from_slice(&delegation.encode());
        let src: SocketAddr = "127.0.0.1:43000".parse().unwrap();
        tunnel.handle_cert_present(&frame, src, Instant::now());

        // Craft a bogus HS_INIT claiming claimant's NodeId but signed by an attacker key.
        let attacker =
            Identity::from_ed25519_bytes(Identity::generate(&mut OsRng).ed25519_secret_bytes());
        let mut fake_engine = zeroweft_core::SessionEngine::new(
            attacker,
            zeroweft_core::PeerConfig {
                node_id: admin.node_id(),
                x25519_public: admin.x25519_public(),
            },
        );
        let chunks = fake_engine.initiate_handshake(unix_now_ns(), &mut OsRng);
        let mut raw = Vec::new();
        for c in chunks {
            raw.extend_from_slice(&c[5..]);
        }
        // Overwrite initiator_node_id field with claimant's NodeId (breaks signature).
        raw[6..38].copy_from_slice(&claimant.node_id());

        assert!(tunnel.resolve_handshake_peer(&raw, Some(src)).is_none());
        assert!(!tunnel.has_peer(&claimant.node_id()));
        assert!(!tunnel.enroll_claims.contains_key(&delegation.id));
    }

    #[test]
    fn peer_allows_ip_blocks_spoofed_source_ip() {
        let local = Identity::generate(&mut OsRng);
        let peer = Identity::generate(&mut OsRng);
        let allowed_ip: IpAddr = "100.64.5.10".parse().unwrap();
        let spoofed_ip: IpAddr = "100.64.9.99".parse().unwrap();
        let table = PeerTable::new(
            &local,
            vec![PeerSpec {
                node_id: peer.node_id(),
                x25519_public: peer.x25519_public(),
                allowed_ips: vec![IpNet::from(allowed_ip)],
                endpoint: None,
                allowed_subnets: Vec::new(),
                acl_rules: Vec::new(),
            }],
        );
        let entry = table.get(&peer.node_id()).unwrap();
        assert!(entry.allows_ip(allowed_ip));
        assert!(!entry.allows_ip(spoofed_ip));
    }
}
