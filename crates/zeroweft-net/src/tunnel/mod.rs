//! Async dual-stack UDP tunnel event loop driving `zeroweft-core`,
//! `zeroweft-tun`, signed revocation lists, and pluggable peer discovery.

mod gossip;
mod handshake;
mod maintenance;
mod relay_io;
mod rx_fast;
mod tx_fast;
#[cfg(target_os = "linux")]
mod udp_batch;

use crate::util::short_node_id;
use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rand_core::OsRng;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use zeroweft_core::{
    BlocklistError, BlocklistGossipReassembler, BlocklistState, ChunkReassembler, CookieGuard,
    DelegationCert, EpochError, Identity, NodeCert, NodeId, PacketType, ReceiveEvent,
    RosterGossipReassembler, RosterMeta, RosterPage, RosterVerifier, SignedBlocklist,
    SignedEpochKey,
};
use zeroweft_tun::{extract_dst_ip, AsyncTun, TUN_GRO_BUF_CAP, TUN_HEADROOM};

use crate::cache::{EndpointCache, EnrollClaim};
use crate::discovery::{Discovery, NoDiscovery, PeerAnnouncement};
use crate::peer::{allow_inbound_packet, local_mesh_ips, PeerSpec, PeerTable};
use crate::relay::RelayClient;
use crate::stun::{is_stun_response, parse_binding_response, parse_stun_tx_id};
use crate::telemetry::{PathKind, PeerSnapshot, TunnelStatusSnapshot};
use crate::upnp::{delete_port_mapping, UpnpLease, DEFAULT_UPNP_TIMEOUT};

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

/// Default maximum age of the latest signed blocklist before new handshakes
/// are refused (7 days). `Duration::ZERO` disables the staleness check.
pub const DEFAULT_MAX_BLOCKLIST_AGE: Duration = Duration::from_secs(604_800);

/// Returns `true` if a blocklist issued at `issued_at` is too old to accept
/// new handshakes against at `now_secs`.
///
/// A zero `max_age` disables the check, and a future `issued_at` (clock
/// skew) is never stale. Networks with no blocklist at all are unaffected:
/// callers only invoke this when a blocklist has actually been loaded.
pub fn is_blocklist_stale(issued_at: u64, now_secs: u64, max_age: Duration) -> bool {
    if max_age.is_zero() || issued_at >= now_secs {
        return false;
    }
    Duration::from_secs(now_secs - issued_at) > max_age
}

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
pub(super) const COOKIE_TTL: Duration = Duration::from_secs(120);

pub(super) const MAX_REASSEMBLERS: usize = 256;
const MAX_CHUNKS_PER_IP_PER_SEC: u32 = 128;
const MAX_RATE_LIMIT_IPS: usize = 512;
pub(super) const UDP_BUF_SIZE: usize = 2048;
const TUN_BUF_SIZE: usize = 2048;
/// Maximum packets drained from TUN or UDP per `tokio::select!` wakeup to amortize
/// polling overhead without starving maintenance, IPC, or shutdown.
const IO_BATCH_SIZE: usize = 32;
/// Maximum reusable GRO-sized inbound TUN buffers retained in `tun_tx_pool`.
const TUN_TX_POOL_CAP: usize = 64;
pub(super) const MAINT_CHANNEL_CAP: usize = 64;
pub(super) const STUN_PROBE_TTL: Duration = Duration::from_secs(5);
pub(super) const MAX_PENDING_STUN: usize = 16;

/// Result delivered from a background maintenance task back to [`Tunnel::run`].
pub(super) enum MaintEvent {
    Published {
        ok: bool,
        count: usize,
        addrs: Vec<SocketAddr>,
    },
    LookupResult {
        node_id: NodeId,
        result: io::Result<Option<PeerAnnouncement>>,
    },
    UpnpMapped {
        lease: Option<UpnpLease>,
    },
    RelayConnected {
        client: Option<RelayClient>,
        url: String,
    },
    RelayListPublished {
        ok: bool,
        seq: u64,
        relay_urls: Vec<String>,
        err: Option<String>,
    },
    RelayListFound {
        blobs: Vec<Vec<u8>>,
    },
}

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
    /// Refuse new handshakes when the latest blocklist is older than this
    /// (default 7 days; `Duration::ZERO` disables). Only applies once a
    /// blocklist has been loaded; established sessions are not torn down.
    pub max_blocklist_age: Duration,
    pub node_cert: Option<NodeCert>,
    pub delegation: Option<DelegationCert>,
    pub roster: Option<(RosterMeta, Vec<RosterPage>)>,
    pub peer_certs: HashMap<NodeId, NodeCert>,
    pub relay_url: Option<String>,
    /// Optional failover list of blind-relay WebSocket URLs (merged with `relay_url`).
    pub relay_urls: Vec<String>,
    /// Optional shared network secret used to seal/open `ZWRL1` relay lists in discovery.
    pub network_secret: Option<[u8; 32]>,
    /// Optional path to persist `(seq, relay_urls)` across restarts for anti-rollback.
    pub relay_cache_path: Option<PathBuf>,
    pub enable_peer_relay: bool,
    pub relay_peers: HashMap<NodeId, NodeId>,
    pub event_log_path: Option<PathBuf>,
    pub cookie_load_threshold: usize,
    pub accept_routes: bool,
    pub advertise_exit_node: bool,
    pub exit_node: Option<NodeId>,
    pub allow_loopback_candidates: bool,
    /// Enable the built-in Split-DNS (`*.zw.internal`) UDP responder.
    pub dns_enabled: bool,
    /// Override Split-DNS listen address (defaults to `<local_virtual_ipv4>:53`).
    pub dns_listen: Option<SocketAddr>,
    /// Optional hostname aliases for `.zw.internal` (merged with roster peer names).
    pub dns_names: HashMap<NodeId, String>,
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
            max_blocklist_age: DEFAULT_MAX_BLOCKLIST_AGE,
            node_cert: None,
            delegation: None,
            roster: None,
            peer_certs: HashMap::new(),
            relay_url: None,
            relay_urls: Vec::new(),
            network_secret: None,
            relay_cache_path: None,
            enable_peer_relay: false,
            relay_peers: HashMap::new(),
            event_log_path: None,
            cookie_load_threshold: DEFAULT_COOKIE_LOAD_THRESHOLD,
            accept_routes: false,
            advertise_exit_node: false,
            exit_node: None,
            allow_loopback_candidates: false,
            dns_enabled: false,
            dns_listen: None,
            dns_names: HashMap::new(),
        }
    }
}

/// Best-effort UDP socket receive/send buffer size to absorb TCP bursts.
const UDP_SOCKET_BUF_BYTES: usize = 4 * 1024 * 1024;

fn configure_udp_socket(socket: &Socket) {
    let _ = socket.set_reuse_address(true);
    #[cfg(target_os = "linux")]
    {
        use nix::sys::socket::{setsockopt, sockopt};
        // Under CAP_NET_ADMIN/root, *_FORCE bypasses net.core.{r,w}mem_max clamping (default 208 KB);
        // fall back gracefully to standard SO_RCVBUF/SO_SNDBUF for unprivileged callers/tests.
        if setsockopt(socket, sockopt::RcvBufForce, &UDP_SOCKET_BUF_BYTES).is_err() {
            let _ = socket.set_recv_buffer_size(UDP_SOCKET_BUF_BYTES);
        }
        if setsockopt(socket, sockopt::SndBufForce, &UDP_SOCKET_BUF_BYTES).is_err() {
            let _ = socket.set_send_buffer_size(UDP_SOCKET_BUF_BYTES);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = socket.set_recv_buffer_size(UDP_SOCKET_BUF_BYTES);
        let _ = socket.set_send_buffer_size(UDP_SOCKET_BUF_BYTES);
    }
}

/// Merges legacy single `relay_url` with `relay_urls`, deduplicating and capping
/// at `zeroweft_core::MAX_RELAY_URLS`.
pub(super) fn merge_relay_urls(single: Option<String>, multi: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for url in single.into_iter().chain(multi) {
        let trimmed = url.trim();
        if !trimmed.is_empty() && !out.iter().any(|existing: &String| existing == trimmed) {
            if out.len() >= zeroweft_core::MAX_RELAY_URLS {
                break;
            }
            out.push(trimmed.to_string());
        }
    }
    out
}

/// Returns the kernel-granted `(SO_RCVBUF, SO_SNDBUF)` sizes in bytes for startup diagnostics.
pub fn udp_socket_buffer_sizes(socket: &UdpSocket) -> (Option<usize>, Option<usize>) {
    let sock_ref = socket2::SockRef::from(socket);
    (
        sock_ref.recv_buffer_size().ok(),
        sock_ref.send_buffer_size().ok(),
    )
}

/// Binds a dual-stack IPv6 UDP socket (`IPV6_V6ONLY = false`) with IPv4 fallback.
pub fn bind_dual_stack(port: u16) -> io::Result<UdpSocket> {
    let v6_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port);
    if let Ok(socket) = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)) {
        let _ = socket.set_only_v6(false);
        configure_udp_socket(&socket);
        if socket.bind(&v6_addr.into()).is_ok() {
            socket.set_nonblocking(true)?;
            return UdpSocket::from_std(socket.into());
        }
    }

    let v4_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    configure_udp_socket(&socket);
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

/// Converts `target` to match a pre-cached socket address family (`is_ipv6`) for dual-stack `send_to`.
pub fn map_target_for_family(is_ipv6: bool, target: SocketAddr) -> SocketAddr {
    match (is_ipv6, target) {
        (true, SocketAddr::V4(v4)) => {
            SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
        }
        _ => target,
    }
}

/// Converts `target` to match the address family of `socket` for dual-stack `send_to`.
pub fn map_target_for_socket(socket: &UdpSocket, target: SocketAddr) -> SocketAddr {
    let is_ipv6 = socket.local_addr().is_ok_and(|a| a.is_ipv6());
    map_target_for_family(is_ipv6, target)
}

/// Sends a UDP datagram using a pre-cached socket address family (`is_ipv6`), avoiding a
/// per-packet `local_addr()` (`getsockname`) syscall on the data path.
pub async fn send_udp_family(
    socket: &UdpSocket,
    is_ipv6: bool,
    buf: &[u8],
    target: SocketAddr,
) -> io::Result<usize> {
    let mapped = map_target_for_family(is_ipv6, target);
    let res = socket.send_to(buf, mapped).await;
    if let Err(ref e) = res {
        tracing::warn!(%target, %mapped, error = %e, "udp send_to failed");
    }
    res
}

/// Sends a UDP datagram with dual-stack IPv4-mapped IPv6 conversion and error logging.
pub async fn send_udp(socket: &UdpSocket, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
    let is_ipv6 = socket.local_addr().is_ok_and(|a| a.is_ipv6());
    send_udp_family(socket, is_ipv6, buf, target).await
}

/// One-shot callback invoked once the configured exit peer completes its first
/// authenticated session handshake.
pub type ExitClientActivateHook = Box<dyn FnOnce() -> io::Result<()> + Send + Sync>;

/// Async VPN tunnel tying an [`AsyncTun`] device to a [`UdpSocket`], [`PeerTable`],
/// optional [`BlocklistState`], and pluggable [`Discovery`] backend.
pub struct Tunnel<T: AsyncTun, D: Discovery = NoDiscovery> {
    pub(super) identity: Identity,
    pub(super) tun: Arc<T>,
    pub(super) socket: Arc<UdpSocket>,
    pub(super) socket_is_ipv6: bool,
    tx_fast_tx: tokio::sync::watch::Sender<Arc<tx_fast::TxFastTable>>,
    rx_fast_tx: tokio::sync::watch::Sender<Arc<rx_fast::RxFastTable>>,
    dns_tx: tokio::sync::watch::Sender<Arc<crate::dns::DnsTable>>,
    dns_enabled: bool,
    dns_listen: Option<SocketAddr>,
    dns_names: HashMap<NodeId, String>,
    dns_iface_name: Option<String>,
    slow_tx_drops: Arc<std::sync::atomic::AtomicU64>,
    slow_rx_drops: Arc<std::sync::atomic::AtomicU64>,
    pub(super) peers: PeerTable,
    pub(super) discovery: Arc<D>,
    pub(super) maint_tx: mpsc::Sender<MaintEvent>,
    maint_rx: mpsc::Receiver<MaintEvent>,
    pub(super) publish_in_flight: bool,
    pub(super) publish_dirty: bool,
    pub(super) lookup_in_flight: HashSet<NodeId>,
    pub(super) upnp_in_flight: bool,
    pub(super) pending_stun: HashMap<[u8; 12], Instant>,
    pub(super) announce_addrs: Vec<SocketAddr>,
    pub(super) enable_stun: bool,
    pub(super) reflexive_addr: Option<SocketAddr>,
    pub(super) last_stun_retry: Option<Instant>,
    pub(super) upnp_addr: Option<SocketAddr>,
    pub(super) upnp_lease: Option<UpnpLease>,
    pub(super) last_upnp_renewal: Option<Instant>,
    pub(super) last_publish: Option<Instant>,
    pub(super) last_published_ts: u64,
    pub(super) discovery_interval: Duration,
    pub(super) stale_peer_timeout: Duration,
    pub(super) periodic_republish_interval: Duration,
    pub(super) republish_cooldown: Duration,
    pub(super) max_announcement_age: Duration,
    pub(super) allow_loopback_candidates: bool,
    pub(super) reassemblers: HashMap<SocketAddr, ChunkReassembler>,
    pub(super) relay_reassemblers: HashMap<NodeId, ChunkReassembler>,
    pub(super) gossip_reassemblers: HashMap<NodeId, BlocklistGossipReassembler>,
    pub(super) roster_gossip_reassemblers: HashMap<NodeId, RosterGossipReassembler>,
    pub(super) ip_chunk_rates: HashMap<IpAddr, (Instant, u32)>,
    pub(super) relay_control_rates: HashMap<NodeId, (Instant, u32)>,
    pub(super) relay_rates: HashMap<NodeId, (Instant, u32, u64)>,
    pub(super) event_log: Option<crate::event_log::EventLog>,
    pub(super) admin_pubkey: Option<NodeId>,
    pub(super) node_cert: Option<NodeCert>,
    pub(super) pending_certs: HashMap<NodeId, (NodeCert, Option<DelegationCert>, Instant)>,
    pub(super) delegation: Option<DelegationCert>,
    pub(super) enroll_claims: HashMap<[u8; 16], EnrollClaim>,
    pub(super) enroll_claim_order: VecDeque<[u8; 16]>,
    /// Per-sender ZWCLAIM2 rate-limit state: (window start, claims counted).
    pub(super) claim_rates: HashMap<NodeId, (Instant, u32)>,
    pub(super) admitted_delegations: HashMap<NodeId, [u8; 16]>,
    pub(super) relay: Option<RelayClient>,
    pub(super) relay_urls: Vec<String>,
    pub(super) relay_index: usize,
    pub(super) active_relay_url: Option<String>,
    pub(super) relay_list_seq: u64,
    pub(super) relay_cache_path: Option<PathBuf>,
    pub(super) network_secret: Option<[u8; 32]>,
    pub(super) last_relay_list_publish: Option<Instant>,
    pub(super) relay_list_publish_retry_at: Option<Instant>,
    pub(super) relay_list_publish_in_flight: bool,
    pub(super) relay_list_initial_lookup_done: bool,
    pub(super) last_relay_list_lookup: Option<Instant>,
    pub(super) relay_list_lookup_in_flight: bool,
    pub(super) last_relay_reconnect: Option<Instant>,
    pub(super) relay_connect_in_flight: bool,
    pub(super) enable_peer_relay: bool,
    pub(super) endpoint_cache: EndpointCache,
    pub(super) endpoint_cache_path: Option<PathBuf>,
    #[cfg_attr(not(unix), allow(dead_code))]
    ipc_socket_path: Option<PathBuf>,
    blocklist: Option<BlocklistState>,
    pub(super) latest_blocklist: Option<SignedBlocklist>,
    pub(super) max_blocklist_age: Duration,
    /// Throttles stale-blocklist rejection logging (event log / tracing).
    pub(super) last_blocklist_stale_log: Option<Instant>,
    /// Latest admin-signed epoch key received via `ZWEPOCH1` gossip.
    /// Stored for propagation/inspection only: discovery keeps using the
    /// secret captured at startup until config is updated and the node
    /// restarts (see `SignedEpochKey` docs).
    pub(super) latest_epoch_key: Option<SignedEpochKey>,
    /// Epoch already in effect from config at startup; gossiped epoch keys
    /// must exceed this floor (anti-rollback). Seeded via
    /// [`Tunnel::note_current_network_epoch`].
    epoch_floor: u32,
    pub(super) roster_verifier: Option<RosterVerifier>,
    pub(super) latest_roster: Option<(RosterMeta, Vec<RosterPage>)>,
    pub(super) route_manager: Option<crate::routes::RouteManager>,
    pub(super) local_allowed_dst: Vec<ipnet::IpNet>,
    pub(super) advertise_exit_node: bool,
    pub(super) exit_node: Option<NodeId>,
    exit_client_hook: Option<ExitClientActivateHook>,
    exit_client_error: Option<io::Error>,
    pub(super) cookie_guard: CookieGuard,
    pub(super) cookie_load_threshold: usize,
    /// Reusable TX send queue scratch buffer to avoid per-packet `Vec` allocations.
    tx_scratch: Vec<(SocketAddr, Vec<u8>)>,
    /// Reusable relay send queue scratch buffer.
    relay_scratch: Vec<Vec<u8>>,
    /// When `true`, inbound decrypted packets are queued in `tun_tx_scratch` for
    /// a single GRO-coalesced `write_packets` flush after draining a UDP burst.
    defer_tun_writes: bool,
    /// Reusable inbound L3 packet batch buffer (each entry has `TUN_HEADROOM` leading bytes
    /// and `TUN_GRO_BUF_CAP` capacity so `tun-rs` GRO can coalesce in-place).
    tun_tx_scratch: Vec<Vec<u8>>,
    /// Bounded pool of recycled `TUN_GRO_BUF_CAP` buffers backing `tun_tx_scratch`.
    tun_tx_pool: Vec<Vec<u8>>,
    started_at: Instant,
    status_shared: Arc<std::sync::RwLock<Option<TunnelStatusSnapshot>>>,
    pub(super) keepalive_interval: Duration,
    pub(super) rekey_interval: Duration,
    pub(super) handshake_retry_interval: Duration,
    tick_interval: Duration,
}

impl<T: AsyncTun + 'static> Tunnel<T, NoDiscovery> {
    /// Creates a tunnel without peer discovery (backwards-compatible with Milestone 2).
    pub fn new(tun: T, socket: UdpSocket, config: TunnelConfig) -> Self {
        Self::with_discovery(tun, socket, config, NoDiscovery)
    }
}

impl<T: AsyncTun + 'static, D: Discovery + 'static> Tunnel<T, D> {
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
        peers.set_exit_node(config.exit_node);
        let local_allowed_dst = local_mesh_ips(&config.identity.node_id());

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
            let now_secs = crate::util::unix_now_secs();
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
                let now_secs = crate::util::unix_now_secs();
                for node_id in peers.peer_ids() {
                    let ok = config.peer_certs.get(&node_id).is_some_and(|c| {
                        PeerTable::verify_peer_cert(c, &admin_pk, &node_id, now_secs)
                    });
                    if !ok {
                        tracing::warn!(peer = %short_node_id(&node_id), "removing uncertified peer");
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
        for claim in cache.enroll_claims() {
            if enroll_claims
                .insert(claim.delegation_id, claim.clone())
                .is_none()
            {
                enroll_claim_order.push_back(claim.delegation_id);
            }
        }

        let socket = Arc::new(socket);
        let tun = Arc::new(tun);
        let socket_is_ipv6 = socket.local_addr().is_ok_and(|a| a.is_ipv6());
        let (tx_fast_tx, _) =
            tokio::sync::watch::channel(Arc::new(tx_fast::TxFastTable::default()));
        let (rx_fast_tx, _) =
            tokio::sync::watch::channel(Arc::new(rx_fast::RxFastTable::default()));
        let (dns_tx, _) = tokio::sync::watch::channel(Arc::new(crate::dns::DnsTable::default()));
        let slow_tx_drops = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let slow_rx_drops = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let (maint_tx, maint_rx) = mpsc::channel(MAINT_CHANNEL_CAP);

        let mut relay_urls = merge_relay_urls(
            config.relay_url.take(),
            std::mem::take(&mut config.relay_urls),
        );
        let mut relay_list_seq = 0u64;
        if let (Some(ref cache_path), Some(admin_id), Some(secret)) = (
            &config.relay_cache_path,
            config.admin_pubkey,
            config.network_secret,
        ) {
            let expected_scope = crate::cache::relay_cache_scope_id(&admin_id, &secret);
            if let Some(cached) = crate::cache::RelayListCache::load(cache_path, &expected_scope) {
                if cached.seq > 0 {
                    relay_list_seq = cached.seq;
                    let is_member = admin_id != config.identity.node_id();
                    if is_member {
                        relay_urls = cached.relay_urls;
                    }
                }
            }
        }
        Self {
            identity: config.identity,
            tun,
            socket,
            socket_is_ipv6,
            tx_fast_tx,
            rx_fast_tx,
            dns_tx,
            dns_enabled: config.dns_enabled,
            dns_listen: config.dns_listen,
            dns_names: config.dns_names,
            dns_iface_name: None,
            slow_tx_drops,
            slow_rx_drops,
            peers,
            discovery: Arc::new(discovery),
            maint_tx,
            maint_rx,
            publish_in_flight: false,
            publish_dirty: false,
            lookup_in_flight: HashSet::new(),
            upnp_in_flight: false,
            pending_stun: HashMap::new(),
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
            allow_loopback_candidates: config.allow_loopback_candidates,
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
            claim_rates: HashMap::new(),
            admitted_delegations: HashMap::new(),
            relay: None,
            relay_urls,
            relay_index: 0,
            active_relay_url: None,
            relay_list_seq,
            relay_cache_path: config.relay_cache_path,
            network_secret: config.network_secret,
            last_relay_list_publish: None,
            relay_list_publish_retry_at: None,
            relay_list_publish_in_flight: false,
            relay_list_initial_lookup_done: relay_list_seq > 0,
            last_relay_list_lookup: None,
            relay_list_lookup_in_flight: false,
            last_relay_reconnect: None,
            relay_connect_in_flight: false,
            enable_peer_relay: config.enable_peer_relay,
            endpoint_cache: cache,
            endpoint_cache_path: config.endpoint_cache_path,
            ipc_socket_path: config.ipc_socket_path,
            blocklist,
            latest_blocklist,
            max_blocklist_age: config.max_blocklist_age,
            last_blocklist_stale_log: None,
            latest_epoch_key: None,
            epoch_floor: 0,
            roster_verifier,
            latest_roster,
            route_manager: None,
            local_allowed_dst,
            advertise_exit_node: config.advertise_exit_node,
            exit_node: config.exit_node,
            exit_client_hook: None,
            exit_client_error: None,
            cookie_guard: CookieGuard::new(&mut OsRng, 0),
            cookie_load_threshold: config.cookie_load_threshold,
            tx_scratch: Vec::with_capacity(IO_BATCH_SIZE),
            relay_scratch: Vec::new(),
            defer_tun_writes: false,
            tun_tx_scratch: Vec::new(),
            tun_tx_pool: Vec::with_capacity(TUN_TX_POOL_CAP),
            started_at: Instant::now(),
            status_shared: Arc::new(std::sync::RwLock::new(None)),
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

    /// Attaches an OS [`RouteManager`](crate::routes::RouteManager) for `accept_routes = true`.
    /// Never attached by unit tests using `MockTun`.
    pub fn attach_route_manager(&mut self, mut manager: crate::routes::RouteManager) {
        let desired = self.peers.all_accepted_routes();
        if !desired.is_empty() {
            manager.sync(&desired);
        }
        self.route_manager = Some(manager);
    }

    /// Attaches a one-shot hook that installs OS exit-node client routes once the
    /// configured `exit_node` peer completes its first authenticated handshake.
    /// If the hook returns `Err`, [`Tunnel::run`] fails closed and returns that error.
    pub fn attach_exit_client_hook(&mut self, hook: ExitClientActivateHook) {
        self.exit_client_hook = Some(hook);
    }

    pub(super) fn maybe_activate_exit_client(&mut self, node_id: NodeId) {
        if self.exit_node != Some(node_id) {
            return;
        }
        let Some(hook) = self.exit_client_hook.take() else {
            return;
        };
        if let Err(e) = hook() {
            tracing::error!(
                peer = %short_node_id(&node_id),
                error = %e,
                "failed to activate exit-node client routes after handshake"
            );
            self.exit_client_error = Some(e);
        }
    }

    /// Attaches the OS TUN interface name for best-effort Split-DNS registration.
    /// Never called by unit tests using `MockTun`.
    pub fn attach_dns_interface(&mut self, iface_name: String) {
        self.dns_iface_name = Some(iface_name);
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
        self.rebuild_tx_fast_table();
        Ok(revoked)
    }

    pub fn blocklist_version(&self) -> Option<u64> {
        self.blocklist.as_ref().and_then(|b| b.current_version())
    }

    /// Seeds the anti-rollback floor with the `network_epoch` already in
    /// effect from config, so a replayed older `ZWEPOCH1` bundle cannot
    /// roll this node back to a previous secret. Call before `run`.
    pub fn note_current_network_epoch(&mut self, epoch: u32) {
        self.epoch_floor = self.epoch_floor.max(epoch);
    }

    /// Latest verified epoch key received via gossip, if any. Discovery
    /// does not switch to it until config is updated and the node restarts.
    pub fn latest_epoch_key(&self) -> Option<&SignedEpochKey> {
        self.latest_epoch_key.as_ref()
    }

    /// Verifies and stores a newer admin-signed [`SignedEpochKey`].
    ///
    /// The epoch must exceed both the config epoch floor and any epoch key
    /// already stored. Storing does not rewrite config or switch discovery;
    /// that happens via `zw epoch apply` plus a restart.
    pub fn apply_epoch_key(&mut self, incoming: &SignedEpochKey) -> Result<(), EpochError> {
        let admin_pk = self.admin_pubkey.ok_or(EpochError::NoAdminPubkey)?;
        if !incoming.verify(&admin_pk) {
            return Err(EpochError::InvalidSignature);
        }
        let current = self
            .latest_epoch_key
            .as_ref()
            .map_or(self.epoch_floor, |k| k.epoch.max(self.epoch_floor));
        if incoming.epoch <= current {
            return Err(EpochError::StaleEpoch {
                current,
                incoming: incoming.epoch,
            });
        }
        self.latest_epoch_key = Some(incoming.clone());
        tracing::info!(
            epoch = incoming.epoch,
            "received signed epoch key via gossip; update config (`zw epoch apply`) and restart to switch discovery"
        );
        if let Some(log) = self.event_log.as_mut() {
            // Metadata only: never log the key material.
            log.log(
                "epoch_key_received",
                serde_json::json!({"epoch": incoming.epoch}),
            );
        }
        Ok(())
    }

    /// `true` when a blocklist has been loaded and it is older than
    /// `max_blocklist_age` at `now_secs`, so new handshakes must be refused
    /// until a fresher blocklist arrives. No blocklist => never stale.
    pub(super) fn blocklist_is_stale(&self, now_secs: u64) -> bool {
        self.latest_blocklist.as_ref().is_some_and(|list| {
            is_blocklist_stale(list.issued_at, now_secs, self.max_blocklist_age)
        })
    }

    pub fn roster_version(&self) -> Option<u64> {
        self.roster_verifier
            .as_ref()
            .and_then(|v| v.current_version())
    }

    pub fn has_peer(&self, node_id: &NodeId) -> bool {
        self.peers.get(node_id).is_some()
    }

    /// Handle to the latest snapshot published by [`Tunnel::run`] on each
    /// maintenance tick. Embedded/mobile clients poll this instead of the
    /// Unix IPC socket.
    pub fn status_handle(&self) -> Arc<std::sync::RwLock<Option<TunnelStatusSnapshot>>> {
        Arc::clone(&self.status_shared)
    }

    fn publish_status(&self) {
        if let Ok(mut slot) = self.status_shared.write() {
            *slot = Some(self.snapshot());
        }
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
            .active_relay_url
            .clone()
            .or_else(|| self.relay_urls.first().cloned())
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
                    PathKind::Relayed(format!("peer:{}", short_node_id(&relay_id)))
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
                name: peer.name.clone(),
                allowed_ips: peer.allowed_ips.iter().map(ToString::to_string).collect(),
                path,
                tx_bytes: peer.total_tx_bytes(),
                rx_bytes: peer.total_rx_bytes(),
                tx_packets: peer.total_tx_packets(),
                rx_packets: peer.total_rx_packets(),
                tx_bps: peer.tx_bps,
                rx_bps: peer.rx_bps,
                rtt_ms: peer.rtt_ms,
                last_handshake_age_secs: peer
                    .established_at
                    .map(|t| now.duration_since(t).as_secs()),
                last_rx_age_secs: peer
                    .effective_last_rx(self.started_at)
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
            roster_version: self.roster_version(),
            peers,
        }
    }

    /// Returns the total number of outbound packets dropped because the slow-path
    /// TX channel was full.
    pub fn slow_tx_drops(&self) -> u64 {
        self.slow_tx_drops
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Returns the total number of inbound packets dropped because the slow-path
    /// RX channel was full.
    pub fn slow_rx_drops(&self) -> u64 {
        self.slow_rx_drops
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Rebuilds and publishes immutable fast-path TX and RX table snapshots via `watch`.
    /// Called only on control-plane state changes (handshake, rekey, endpoint change, revoke, roster sync).
    pub(super) fn rebuild_tx_fast_table(&self) {
        let mut tx_entries = Vec::new();
        let mut exit_index = None;
        let mut rx_entries = HashMap::new();
        for node_id in self.peers.peer_ids() {
            if self.is_revoked(&node_id) {
                continue;
            }
            let Some(peer) = self.peers.get(&node_id) else {
                continue;
            };
            let Some(endpoint) = peer.endpoint else {
                continue;
            };
            let is_exit_peer = self.exit_node == Some(node_id);
            if let Some(tx) = peer.engine.tx_handle() {
                if is_exit_peer {
                    exit_index = Some(tx_entries.len());
                }
                tx_entries.push(tx_fast::TxFastEntry {
                    allowed_ips: peer.allowed_ips.clone(),
                    endpoint,
                    tx,
                    tx_bytes: Arc::clone(&peer.fast_tx_bytes),
                    tx_packets: Arc::clone(&peer.fast_tx_packets),
                    last_tx_ms: Arc::clone(&peer.fast_last_tx_ms),
                });
            }
            for rx in peer.engine.rx_handles() {
                rx_entries.insert(
                    rx.local_index,
                    rx_fast::RxFastEntry {
                        expected_endpoint: endpoint,
                        allowed_ips: peer.allowed_ips.clone(),
                        acl_rules: peer.acl_rules.clone(),
                        local_allowed_dst: self.local_allowed_dst.clone(),
                        is_exit_peer,
                        advertise_exit_node: self.advertise_exit_node,
                        rx,
                        rx_bytes: Arc::clone(&peer.fast_rx_bytes),
                        rx_packets: Arc::clone(&peer.fast_rx_packets),
                        last_rx_ms: Arc::clone(&peer.fast_last_rx_ms),
                    },
                );
            }
        }
        let _ = self
            .tx_fast_tx
            .send(Arc::new(tx_fast::TxFastTable::from_entries(
                tx_entries, exit_index,
            )));
        let _ = self
            .rx_fast_tx
            .send(Arc::new(rx_fast::RxFastTable::from_entries(rx_entries)));
        self.rebuild_dns_table();
    }

    /// Rebuilds and publishes the immutable `.zw.internal` DNS snapshot via `watch`.
    /// Local node claims its alias first, and peers are processed in sorted `NodeId`
    /// order using `insert_if_absent` so a peer can never hijack self or flip-flop
    /// on name collisions across rebuilds.
    pub(super) fn rebuild_dns_table(&self) {
        let mut table = crate::dns::DnsTable::new();
        let self_id = self.identity.node_id();
        if let Some(name) = self.dns_names.get(&self_id) {
            table.insert_if_absent(
                name,
                zeroweft_core::derive_node_ipv4(&self_id),
                zeroweft_core::derive_node_ipv6(&self_id),
            );
        }
        let mut peer_ids = self.peers.peer_ids();
        peer_ids.sort_unstable();
        for node_id in peer_ids {
            if self.is_revoked(&node_id) {
                continue;
            }
            let Some(peer) = self.peers.get(&node_id) else {
                continue;
            };
            let Some(name) = peer
                .name
                .as_deref()
                .or_else(|| self.dns_names.get(&node_id).map(String::as_str))
            else {
                continue;
            };
            let ipv4 = peer
                .allowed_ips
                .iter()
                .find_map(|net| match net {
                    ipnet::IpNet::V4(v4) if v4.prefix_len() == 32 => Some(v4.addr()),
                    _ => None,
                })
                .unwrap_or_else(|| zeroweft_core::derive_node_ipv4(&node_id));
            let ipv6 = peer
                .allowed_ips
                .iter()
                .find_map(|net| match net {
                    ipnet::IpNet::V6(v6) if v6.prefix_len() == 128 => Some(v6.addr()),
                    _ => None,
                })
                .unwrap_or_else(|| zeroweft_core::derive_node_ipv6(&node_id));
            table.insert_if_absent(name, ipv4, ipv6);
        }
        self.dns_tx.send_replace(Arc::new(table));
    }

    /// Runs the tunnel event loop until `shutdown` resolves.
    pub async fn run(&mut self, shutdown: impl Future<Output = ()>) -> io::Result<()> {
        tokio::pin!(shutdown);
        let use_batch_tun = self.tun.supports_batch_io();
        let mut tick = tokio::time::interval(self.tick_interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        // Seed fast-path TX/RX tables and spawn dedicated concurrent data-plane tasks.
        self.rebuild_tx_fast_table();
        let (slow_tx_tx, mut slow_tx_rx) = mpsc::channel::<Vec<u8>>(tx_fast::SLOW_TX_CHANNEL_CAP);
        let (tx_stop_tx, tx_stop_rx) = tokio::sync::oneshot::channel::<()>();
        let (tx_err_tx, mut tx_err_rx) = tokio::sync::oneshot::channel::<io::Error>();
        let tx_task = tokio::spawn(tx_fast::run_tx_loop(tx_fast::TxLoopArgs {
            tun: Arc::clone(&self.tun),
            socket: Arc::clone(&self.socket),
            socket_is_ipv6: self.socket_is_ipv6,
            table_rx: self.tx_fast_tx.subscribe(),
            slow_tx: slow_tx_tx,
            slow_tx_drops: Arc::clone(&self.slow_tx_drops),
            started_at: self.started_at,
            stop: tx_stop_rx,
            err_tx: tx_err_tx,
        }));
        let (slow_rx_tx, mut slow_rx_rx) =
            mpsc::channel::<(SocketAddr, Vec<u8>)>(rx_fast::SLOW_RX_CHANNEL_CAP);
        let (rx_stop_tx, rx_stop_rx) = tokio::sync::oneshot::channel::<()>();
        let (rx_err_tx, mut rx_err_rx) = tokio::sync::oneshot::channel::<io::Error>();
        let rx_task = tokio::spawn(rx_fast::run_rx_loop(rx_fast::RxLoopArgs {
            tun: Arc::clone(&self.tun),
            socket: Arc::clone(&self.socket),
            table_rx: self.rx_fast_tx.subscribe(),
            slow_rx: slow_rx_tx,
            slow_rx_drops: Arc::clone(&self.slow_rx_drops),
            started_at: self.started_at,
            stop: rx_stop_rx,
            err_tx: rx_err_tx,
        }));
        let mut slow_tx_closed = false;
        let mut tx_err_done = false;
        let mut rx_err_done = false;
        let mut maint_rx_closed = false;

        // Auto-connect to blind relay (round-robin across configured relay_urls).
        if self.relay.is_none() && !self.relay_urls.is_empty() {
            let start_idx = self.relay_index % self.relay_urls.len();
            for offset in 0..self.relay_urls.len() {
                let idx = (start_idx + offset) % self.relay_urls.len();
                let url = self.relay_urls[idx].clone();
                let connect_fut = maintenance::connect_relay_with_timeout(
                    &url,
                    &self.identity,
                    maintenance::RELAY_CONNECT_TIMEOUT,
                );
                let res = tokio::select! {
                    _ = &mut shutdown => {
                        let _ = tx_stop_tx.send(());
                        let _ = rx_stop_tx.send(());
                        let _ = tx_task.await;
                        let _ = rx_task.await;
                        return Ok(());
                    }
                    res = connect_fut => res,
                };
                if let Ok(client) = res {
                    self.relay = Some(client);
                    self.active_relay_url = Some(url);
                    self.relay_index = (idx + 1) % self.relay_urls.len();
                    break;
                }
            }
        }
        // Admin auto-publish or member auto-discover of ZWRL1 relay list at startup.
        self.maybe_sync_relay_list(Instant::now(), true);

        // Optionally kick off non-blocking STUN probe and best-effort UPnP IGD
        // before entering the packet loop so startup never blocks L3 forwarding.
        if self.enable_stun && self.announce_addrs.is_empty() {
            self.send_stun_probe().await;
            if let Ok(local) = self.socket.local_addr() {
                self.spawn_upnp(local.port(), Instant::now());
            }
        }

        // Bind optional local Unix IPC socket (mode 0600) for live `zw status` / `zw top`.
        #[cfg(unix)]
        let ipc_listener = crate::telemetry::bind_ipc_listener(self.ipc_socket_path.as_deref());
        #[cfg(not(unix))]
        let ipc_listener = ();
        #[cfg(unix)]
        let mut ipc_backoff = IPC_ACCEPT_BACKOFF_INITIAL;
        #[cfg(unix)]
        let mut ipc_retry_at: Option<Instant> = None;

        // Best-effort built-in Split-DNS (`*.zw.internal`) responder.
        // Never fails tunnel startup if bind fails (e.g. EACCES / EADDRINUSE).
        let mut dns_guard: Option<crate::dns::SplitDnsGuard> = if self.dns_enabled {
            let listen_addr = self.dns_listen.unwrap_or_else(|| {
                SocketAddr::new(
                    IpAddr::V4(zeroweft_core::derive_node_ipv4(&self.identity.node_id())),
                    crate::dns::DEFAULT_DNS_PORT,
                )
            });
            match crate::dns::spawn_split_dns(
                listen_addr,
                self.dns_tx.subscribe(),
                self.dns_iface_name.as_deref(),
            )
            .await
            {
                Ok(guard) => {
                    tracing::info!(listen = %guard.local_addr, "split-dns listening for *.zw.internal");
                    Some(guard)
                }
                Err(e) => {
                    tracing::warn!(listen = %listen_addr, error = %e, "split-dns bind failed; continuing without built-in DNS");
                    None
                }
            }
        } else {
            None
        };

        // Kick off initial publish/lookup/handshakes.
        self.run_maintenance().await;

        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    let _ = tx_stop_tx.send(());
                    let _ = rx_stop_tx.send(());
                    let _ = tx_task.await;
                    let _ = rx_task.await;
                    if let Some(guard) = dns_guard.take() {
                        guard.shutdown().await;
                    }
                    if let Some(ref lease) = self.upnp_lease {
                        delete_port_mapping(lease, DEFAULT_UPNP_TIMEOUT).await;
                    }
                    if let Some(handle) = self.save_endpoint_cache_async() {
                        let _ = handle.await;
                    }
                    #[cfg(unix)]
                    if let Some(ref path) = self.ipc_socket_path {
                        let _ = std::fs::remove_file(path);
                    }
                    return Ok(());
                }
                res = &mut tx_err_rx, if !tx_err_done => {
                    match res {
                        Ok(err) => {
                            let _ = rx_stop_tx.send(());
                            let _ = tx_task.await;
                            let _ = rx_task.await;
                            return Err(err);
                        }
                        Err(_) => {
                            tx_err_done = true;
                        }
                    }
                }
                res = &mut rx_err_rx, if !rx_err_done => {
                    match res {
                        Ok(err) => {
                            let _ = tx_stop_tx.send(());
                            let _ = tx_task.await;
                            let _ = rx_task.await;
                            return Err(err);
                        }
                        Err(_) => {
                            rx_err_done = true;
                        }
                    }
                }
                maybe_slow = slow_tx_rx.recv(), if !slow_tx_closed => {
                    match maybe_slow {
                        Some(pkt) => {
                            self.handle_tun_packet(&pkt).await;
                            for _ in 1..IO_BATCH_SIZE {
                                match slow_tx_rx.try_recv() {
                                    Ok(p) => self.handle_tun_packet(&p).await,
                                    Err(_) => break,
                                }
                            }
                        }
                        None => {
                            slow_tx_closed = true;
                        }
                    }
                }
                maybe_slow_rx = slow_rx_rx.recv() => {
                    match maybe_slow_rx {
                        Some((src, pkt)) => {
                            if use_batch_tun {
                                self.defer_tun_writes = true;
                            }
                            self.handle_udp_packet(&pkt, src).await;
                            for _ in 1..IO_BATCH_SIZE {
                                match slow_rx_rx.try_recv() {
                                    Ok((s, p)) => self.handle_udp_packet(&p, s).await,
                                    Err(_) => break,
                                }
                            }
                            if use_batch_tun {
                                self.defer_tun_writes = false;
                                self.flush_tun_tx().await;
                            }
                        }
                        None => {
                            let _ = tx_stop_tx.send(());
                            let _ = tx_task.await;
                            let _ = rx_task.await;
                            let err = rx_err_rx
                                .try_recv()
                                .unwrap_or_else(|_| io::Error::other("rx_fast task exited unexpectedly"));
                            return Err(err);
                        }
                    }
                }
                maybe_relay = relay_io::recv_relay(&mut self.relay) => {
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
                maybe_ipc = accept_ipc(&ipc_listener, #[cfg(unix)] ipc_retry_at) => {
                    #[cfg(unix)]
                    match maybe_ipc {
                        IpcAccept::Stream(stream) => {
                            ipc_backoff = IPC_ACCEPT_BACKOFF_INITIAL;
                            ipc_retry_at = None;
                            write_ipc_snapshot(stream, &self.snapshot()).await;
                        }
                        IpcAccept::Error => {
                            ipc_retry_at = Some(Instant::now() + ipc_backoff);
                            ipc_backoff = next_ipc_backoff(ipc_backoff);
                        }
                    }
                    #[cfg(not(unix))]
                    let _ = maybe_ipc;
                }
                maybe_maint = self.maint_rx.recv(), if !maint_rx_closed => {
                    match maybe_maint {
                        Some(ev) => self.handle_maint_event(ev).await,
                        None => maint_rx_closed = true,
                    }
                }
                _ = tick.tick() => {
                    self.run_maintenance().await;
                    self.publish_status();
                }
            }

            if let Some(err) = self.exit_client_error.take() {
                let _ = tx_stop_tx.send(());
                let _ = rx_stop_tx.send(());
                let _ = tx_task.await;
                let _ = rx_task.await;
                if let Some(guard) = dns_guard.take() {
                    guard.shutdown().await;
                }
                if let Some(ref lease) = self.upnp_lease {
                    delete_port_mapping(lease, DEFAULT_UPNP_TIMEOUT).await;
                }
                if let Some(handle) = self.save_endpoint_cache_async() {
                    let _ = handle.await;
                }
                #[cfg(unix)]
                if let Some(ref path) = self.ipc_socket_path {
                    let _ = std::fs::remove_file(path);
                }
                return Err(err);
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
        let mut indices_dirty = false;
        let mut to_send = std::mem::take(&mut self.tx_scratch);
        to_send.clear();
        let mut to_relay = std::mem::take(&mut self.relay_scratch);
        to_relay.clear();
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
                    let now_ns = crate::util::unix_now_nanos();
                    peer.last_handshake_attempt = Some(now);
                    peer.last_tx = Some(now);
                    peer.last_rtt_probe_tx = Some(now);
                    let chunks = peer.engine.initiate_handshake(now_ns, &mut OsRng);
                    indices_dirty = true;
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
        if indices_dirty {
            self.peers.sync_peer_indices(node_id);
        }

        for (addr, pkt) in to_send.drain(..) {
            let _ = send_udp_family(&self.socket, self.socket_is_ipv6, &pkt, addr).await;
        }
        self.tx_scratch = to_send;
        for pkt in to_relay.drain(..) {
            self.send_relayed(node_id, &pkt).await;
        }
        self.relay_scratch = to_relay;
    }

    async fn handle_udp_packet(&mut self, packet: &[u8], src: SocketAddr) {
        if is_stun_response(packet) {
            self.handle_stun_response(packet);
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

    pub(super) async fn apply_outcome(
        &mut self,
        node_id: NodeId,
        src: SocketAddr,
        now: Instant,
        outcome: zeroweft_core::ReceiveOutcome,
    ) {
        let authenticated = !matches!(outcome.event, ReceiveEvent::None);
        let mut handshake_completed = false;
        let mut relay_upgrade_ack: Option<Vec<u8>> = None;
        let mut endpoint_changed = false;
        if authenticated {
            if let Some(peer) = self.peers.get_mut(&node_id) {
                let promoted_from_relay = peer.endpoint.is_none();
                peer.last_rx = Some(now);
                peer.last_authenticated_rx = Some(now);
                peer.path_suspect_since = None;
                let is_handshake = matches!(outcome.event, ReceiveEvent::HandshakeComplete { .. });
                // First authenticated packet or handshake locks in the active path and updates EndpointCache.
                if peer.endpoint != Some(src) || is_handshake {
                    endpoint_changed = peer.endpoint != Some(src);
                    peer.endpoint = Some(src);
                    self.endpoint_cache.set(node_id, src);
                }
                // Reply with one authenticated Keepalive when promoting off the relay so the
                // remote peer also observes our direct UDP path in one RTT instead of waiting
                // up to keepalive_interval (25s).
                if promoted_from_relay && outcome.outbound.is_empty() {
                    if let Ok(ka) = peer.engine.make_keepalive() {
                        peer.last_tx = Some(now);
                        relay_upgrade_ack = Some(ka);
                    }
                }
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
            if handshake_completed {
                self.peers.sync_peer_indices(node_id);
            }
            if handshake_completed || endpoint_changed {
                self.rebuild_tx_fast_table();
            }
        }

        // Immediately flush last_hs_ts off the packet loop on HandshakeComplete.
        if handshake_completed {
            self.save_endpoint_cache_async();
        }

        for pkt in outcome.outbound {
            let _ = send_udp_family(&self.socket, self.socket_is_ipv6, &pkt, src).await;
        }
        if let Some(ack) = relay_upgrade_ack {
            let _ = send_udp_family(&self.socket, self.socket_is_ipv6, &ack, src).await;
        }

        match outcome.event {
            ReceiveEvent::Data(plaintext) => {
                let is_exit_peer = self.exit_node == Some(node_id);
                let allowed = self.peers.get(&node_id).is_some_and(|p| {
                    allow_inbound_packet(
                        &p.allowed_ips,
                        &p.acl_rules,
                        &self.local_allowed_dst,
                        is_exit_peer,
                        self.advertise_exit_node,
                        &plaintext,
                    )
                });
                if allowed {
                    if self.defer_tun_writes {
                        self.queue_tun_tx(&plaintext);
                    } else if let Err(e) = self.tun.write_packet(&plaintext).await {
                        tracing::warn!(error = %e, "tun write_packet failed");
                    }
                }
            }
            ReceiveEvent::BlocklistGossip(bytes) => {
                self.handle_gossip_payload(node_id, &bytes).await;
            }
            _ => {}
        }

        if handshake_completed {
            self.maybe_activate_exit_client(node_id);
            if let Some(log) = self.event_log.as_mut() {
                let rtt_ms = self.peers.get(&node_id).and_then(|p| p.rtt_ms);
                log.log(
                    "handshake_ok",
                    serde_json::json!({"peer": short_node_id(&node_id), "rtt_ms": rtt_ms}),
                );
                if let Some(skew) = self
                    .peers
                    .get(&node_id)
                    .and_then(|p| p.engine.last_peer_clock_skew_secs())
                {
                    if skew.abs() > 120 {
                        log.log(
                            "clock_skew",
                            serde_json::json!({"peer": short_node_id(&node_id), "skew_secs": skew}),
                        );
                    }
                }
            }
            self.gossip_blocklist().await;
            self.gossip_epoch_key().await;
            self.gossip_roster().await;
            self.gossip_enroll_claims().await;
        }
    }

    fn queue_tun_tx(&mut self, plaintext: &[u8]) {
        let mut framed = self
            .tun_tx_pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(TUN_GRO_BUF_CAP));
        framed.clear();
        if framed.capacity() < TUN_GRO_BUF_CAP {
            framed.reserve(TUN_GRO_BUF_CAP - framed.len());
        }
        framed.resize(TUN_HEADROOM, 0);
        framed.extend_from_slice(plaintext);
        self.tun_tx_scratch.push(framed);
    }

    async fn flush_tun_tx(&mut self) {
        if self.tun_tx_scratch.is_empty() {
            return;
        }
        let mut batch = std::mem::take(&mut self.tun_tx_scratch);
        if let Err(e) = self.tun.write_packets(&mut batch, TUN_HEADROOM).await {
            tracing::warn!(error = %e, count = batch.len(), "tun write_packets failed");
        }
        for mut buf in batch.drain(..) {
            buf.clear();
            if self.tun_tx_pool.len() < TUN_TX_POOL_CAP {
                self.tun_tx_pool.push(buf);
            }
        }
        self.tun_tx_scratch = batch;
    }

    pub(super) fn save_endpoint_cache_async(&self) -> Option<tokio::task::JoinHandle<()>> {
        let path = self.endpoint_cache_path.clone()?;
        let cache = self.endpoint_cache.clone();
        Some(tokio::task::spawn_blocking(move || {
            if let Err(e) = cache.save(&path) {
                tracing::warn!(path = %path.display(), error = %e, "endpoint cache save failed");
            }
        }))
    }

    pub(super) fn handle_stun_response(&mut self, packet: &[u8]) -> Option<SocketAddr> {
        let now = Instant::now();
        self.pending_stun
            .retain(|_, sent_at| now.duration_since(*sent_at) < STUN_PROBE_TTL);
        let tx_id = parse_stun_tx_id(packet)?;
        self.pending_stun.remove(&tx_id)?;
        let reflexive = parse_binding_response(packet, &tx_id)?;
        let changed = self.reflexive_addr != Some(reflexive);
        self.reflexive_addr = Some(reflexive);
        if changed {
            println!("stun: discovered reflexive endpoint {reflexive}");
            self.spawn_publish(now);
        }
        Some(reflexive)
    }

    pub(super) fn now_ms(&self, now: Instant) -> u64 {
        now.duration_since(self.started_at).as_millis() as u64
    }

    pub(super) fn allow_ip_chunk(&mut self, ip: IpAddr, now: Instant) -> bool {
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

    pub(super) fn allow_relay_control(&mut self, sender: NodeId, now: Instant) -> bool {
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
}

#[cfg(unix)]
const IPC_ACCEPT_BACKOFF_INITIAL: Duration = Duration::from_millis(50);
#[cfg(unix)]
const IPC_ACCEPT_BACKOFF_MAX: Duration = Duration::from_millis(200);

#[cfg(unix)]
enum IpcAccept {
    Stream(tokio::net::UnixStream),
    Error,
}

#[cfg(unix)]
fn next_ipc_backoff(current: Duration) -> Duration {
    (current * 2).min(IPC_ACCEPT_BACKOFF_MAX)
}

#[cfg(unix)]
async fn accept_ipc(
    listener: &Option<tokio::net::UnixListener>,
    retry_at: Option<Instant>,
) -> IpcAccept {
    let Some(l) = listener else {
        return std::future::pending().await;
    };
    if let Some(at) = retry_at {
        tokio::time::sleep_until(tokio::time::Instant::from_std(at)).await;
    }
    match l.accept().await {
        Ok((s, _)) => IpcAccept::Stream(s),
        Err(e) => {
            tracing::warn!(error = %e, "IPC accept error; backing off");
            IpcAccept::Error
        }
    }
}

#[cfg(unix)]
async fn write_ipc_snapshot(mut stream: tokio::net::UnixStream, snap: &TunnelStatusSnapshot) {
    use tokio::io::AsyncWriteExt;
    match serde_json::to_vec(snap) {
        Ok(mut json) => {
            json.push(b'\n');
            if let Err(e) = stream.write_all(&json).await {
                tracing::warn!(error = %e, "IPC snapshot write failed");
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "IPC snapshot serialization failed");
        }
    }
}

#[cfg(not(unix))]
async fn accept_ipc(_listener: &()) -> Option<()> {
    std::future::pending().await
}

pub(super) fn probe_targets(
    endpoint: Option<SocketAddr>,
    candidates: &[SocketAddr],
) -> Vec<SocketAddr> {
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

pub(super) fn ip_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::MAX_ENROLL_CLAIMS;
    use ipnet::IpNet;
    use zeroweft_core::derive_node_ipv4;
    use zeroweft_tun::MockTun;

    /// Genuine ZWCLAIM2 signed by the claimant itself.
    fn make_claim(id: [u8; 16], claimant: &Identity) -> Vec<u8> {
        EnrollClaim::sign(claimant, id, crate::util::unix_now_secs())
            .encode_gossip()
            .unwrap()
    }

    /// ZWCLAIM2 naming `victim` as claimant but signed by `attacker`.
    fn make_forged_claim(id: [u8; 16], victim: NodeId, attacker: &Identity) -> Vec<u8> {
        let mut claim = EnrollClaim::sign(attacker, id, crate::util::unix_now_secs());
        claim.claimant = victim;
        claim.encode_gossip().unwrap()
    }

    fn make_legacy_claim(id: [u8; 16], claimant: NodeId) -> Vec<u8> {
        let mut p = b"ZWCLAIM1".to_vec();
        p.extend_from_slice(&id);
        p.extend_from_slice(&claimant);
        p
    }

    #[tokio::test]
    async fn zwclaim2_genuine_accepted_forged_and_legacy_rejected() {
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
        // Legacy unsigned ZWCLAIM1 is rejected and not recorded, even as
        // the first claim for a fresh delegation ID.
        tunnel
            .handle_gossip_payload(
                admin.node_id(),
                &make_legacy_claim(delegation_id, legitimate.node_id()),
            )
            .await;
        assert!(!tunnel.enroll_claims.contains_key(&delegation_id));

        // Genuine signed first claim is recorded.
        tunnel
            .handle_gossip_payload(admin.node_id(), &make_claim(delegation_id, &legitimate))
            .await;
        assert_eq!(
            tunnel.enroll_claims.get(&delegation_id).map(|c| c.claimant),
            Some(legitimate.node_id())
        );

        // Forged conflicting claim naming the static admin peer (signed by
        // `other`, not by admin) must neither displace the record nor
        // revoke admin.
        tunnel
            .handle_gossip_payload(
                other.node_id(),
                &make_forged_claim(delegation_id, admin.node_id(), &other),
            )
            .await;
        assert_eq!(tunnel.peer_endpoint(&admin.node_id()), Some(admin_ep));
        assert_eq!(
            tunnel.enroll_claims.get(&delegation_id).map(|c| c.claimant),
            Some(legitimate.node_id())
        );

        // A stale genuine claim (outside the age window) is also rejected.
        let stale_id = [0x43u8; 16];
        let stale = EnrollClaim::sign(
            &legitimate,
            stale_id,
            crate::util::unix_now_secs() - crate::cache::ENROLL_CLAIM_MAX_AGE_SECS - 1,
        );
        tunnel
            .handle_gossip_payload(admin.node_id(), &stale.encode_gossip().unwrap())
            .await;
        assert!(!tunnel.enroll_claims.contains_key(&stale_id));

        // Now dynamically admit `other` under a DIFFERENT delegation id.
        let other_ep: SocketAddr = "127.0.0.1:41002".parse().unwrap();
        assert!(tunnel.peers.add_dynamic(other.node_id(), Some(other_ep)));
        tunnel
            .admitted_delegations
            .insert(other.node_id(), [0x99u8; 16]);
        // Genuine claim by `other` for a delegation someone else claimed
        // first does not revoke it: it was admitted under 0x99, not 0x42.
        tunnel
            .handle_gossip_payload(admin.node_id(), &make_claim(delegation_id, &other))
            .await;
        assert_eq!(tunnel.peer_endpoint(&other.node_id()), Some(other_ep));

        // First claim for 0x99 by `legitimate`, then a genuine conflicting
        // claim by `other` (admitted under 0x99) DOES revoke `other`.
        tunnel
            .handle_gossip_payload(admin.node_id(), &make_claim([0x99u8; 16], &legitimate))
            .await;
        tunnel
            .handle_gossip_payload(admin.node_id(), &make_claim([0x99u8; 16], &other))
            .await;
        assert_eq!(tunnel.peer_endpoint(&other.node_id()), None);
    }

    #[tokio::test]
    async fn zwclaim2_per_sender_rate_limit() {
        let local = Identity::generate(&mut OsRng);
        let sender = Identity::generate(&mut OsRng);
        let claimant = Identity::generate(&mut OsRng);
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tun, _handle) = MockTun::pair(4);
        let mut tunnel = Tunnel::new(tun, sock, TunnelConfig::new(local, vec![]));

        let limit = super::gossip::MAX_CLAIMS_PER_SENDER_PER_WINDOW as usize;
        for i in 0..(limit + 4) {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            tunnel
                .handle_gossip_payload(sender.node_id(), &make_claim(id, &claimant))
                .await;
        }
        assert_eq!(
            tunnel.enroll_claims.len(),
            limit,
            "claims beyond the per-sender window limit must be dropped"
        );

        // Duplicates of already-known claims are exempt from the limit and
        // remain harmless no-ops even while the sender is over budget.
        let mut known_id = [0u8; 16];
        known_id[..8].copy_from_slice(&0u64.to_be_bytes());
        tunnel
            .handle_gossip_payload(sender.node_id(), &make_claim(known_id, &claimant))
            .await;
        assert_eq!(tunnel.enroll_claims.len(), limit);

        // A different sender has its own budget.
        let other_sender = Identity::generate(&mut OsRng);
        let mut fresh_id = [0u8; 16];
        fresh_id[..8].copy_from_slice(&10_000u64.to_be_bytes());
        tunnel
            .handle_gossip_payload(other_sender.node_id(), &make_claim(fresh_id, &claimant))
            .await;
        assert!(tunnel.enroll_claims.contains_key(&fresh_id));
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
            tunnel.record_local_enroll_claim(id, claimant);
        }
        assert_eq!(tunnel.enroll_claims.len(), MAX_ENROLL_CLAIMS);
        assert_eq!(tunnel.enroll_claim_order.len(), MAX_ENROLL_CLAIMS);
    }

    #[tokio::test]
    async fn enroll_claims_persist_across_restart_and_block_second_claimant() {
        let dir = crate::util::test_temp_dir("enroll-claims-persist");
        let cache_path = dir.join("admin.endpoints");

        let admin = Identity::generate(&mut OsRng);
        let enroll_key = Identity::generate(&mut OsRng);
        let claimant_1 = Identity::generate(&mut OsRng);
        let claimant_2 = Identity::generate(&mut OsRng);

        let now = crate::util::unix_now_secs();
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
            let claim_1 = EnrollClaim::sign(&claimant_1, delegation.id, now);
            tunnel.record_enroll_claim(claim_1);
            if let Some(h) = tunnel.save_endpoint_cache_async() {
                let _ = h.await;
            }
        }

        // Reload EndpointCache and verify the claim line was persisted.
        let reloaded = EndpointCache::load(&cache_path).unwrap();
        assert_eq!(
            reloaded.enroll_claims(),
            &[EnrollClaim::sign(&claimant_1, delegation.id, now)]
        );

        // Second tunnel instance after "restart" loads the claim and rejects claimant_2.
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tun, _handle) = MockTun::pair(4);
        let mut cfg = TunnelConfig::new(admin.clone(), vec![]);
        cfg.admin_pubkey = Some(admin.node_id());
        cfg.endpoint_cache_path = Some(cache_path.clone());
        let mut restarted = Tunnel::new(tun, sock, cfg);
        assert_eq!(
            restarted
                .enroll_claims
                .get(&delegation.id)
                .map(|c| c.claimant),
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

        let now = crate::util::unix_now_secs();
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
        let chunks = fake_engine.initiate_handshake(crate::util::unix_now_nanos(), &mut OsRng);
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

    #[tokio::test]
    async fn active_stun_probe_does_not_swallow_tunnel_packets() {
        use crate::stun::build_binding_request;

        let local = Identity::generate(&mut OsRng);
        let peer_id = Identity::generate(&mut OsRng);
        let local_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_sock.local_addr().unwrap();

        let (tun, _handle) = MockTun::pair(4);
        let cfg = TunnelConfig::new(
            local.clone(),
            vec![PeerSpec {
                node_id: peer_id.node_id(),
                x25519_public: peer_id.x25519_public(),
                allowed_ips: vec![IpNet::from(IpAddr::V4(derive_node_ipv4(
                    &peer_id.node_id(),
                )))],
                endpoint: Some(peer_addr),
                allowed_subnets: Vec::new(),
                acl_rules: Vec::new(),
            }],
        );
        let mut tunnel = Tunnel::new(tun, local_sock, cfg);

        // Register an active STUN probe with a known transaction ID.
        let tx_id = [0x5Au8; 12];
        tunnel.pending_stun.insert(tx_id, Instant::now());
        assert!(is_stun_response(&build_binding_request(tx_id)));

        // A valid tunnel handshake arriving while STUN is pending must NOT be swallowed.
        let mut peer_engine = zeroweft_core::SessionEngine::new(
            peer_id.clone(),
            zeroweft_core::PeerConfig {
                node_id: local.node_id(),
                x25519_public: local.x25519_public(),
            },
        );
        let chunks = peer_engine.initiate_handshake(crate::util::unix_now_nanos(), &mut OsRng);
        for chunk in chunks {
            tunnel.handle_udp_packet(&chunk, peer_addr).await;
        }
        assert!(
            tunnel.is_peer_established(&peer_id.node_id()),
            "tunnel handshake arriving during active STUN probe must succeed"
        );
        // Pending STUN entry must remain intact until its matching response arrives.
        assert!(tunnel.pending_stun.contains_key(&tx_id));

        // Now deliver a matching STUN Binding Success Response with XOR-MAPPED-ADDRESS 34.80.1.2:51877.
        let mut resp = vec![0u8; 32];
        resp[0..2].copy_from_slice(&0x0101u16.to_be_bytes());
        resp[2..4].copy_from_slice(&12u16.to_be_bytes());
        resp[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
        resp[8..20].copy_from_slice(&tx_id);
        resp[20..22].copy_from_slice(&0x0020u16.to_be_bytes()); // XOR-MAPPED-ADDRESS
        resp[22..24].copy_from_slice(&8u16.to_be_bytes());
        resp[24] = 0;
        resp[25] = 0x01; // IPv4
        resp[26..28].copy_from_slice(&(51877u16 ^ 0x2112).to_be_bytes());
        let ip = [34u8, 80, 1, 2];
        let cookie = [0x21u8, 0x12, 0xA4, 0x42];
        for i in 0..4 {
            resp[28 + i] = ip[i] ^ cookie[i];
        }

        tunnel.handle_udp_packet(&resp, peer_addr).await;
        assert_eq!(
            tunnel.reflexive_addr,
            Some("34.80.1.2:51877".parse().unwrap())
        );
        assert!(!tunnel.pending_stun.contains_key(&tx_id));
    }

    #[tokio::test]
    async fn publish_dirty_coalesces_and_republishes_after_in_flight() {
        use crate::discovery::{Discovery, MockDiscovery};

        let discovery = MockDiscovery::new();
        let local = Identity::generate(&mut OsRng);
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tun, _handle) = MockTun::pair(4);
        let mut cfg = TunnelConfig::new(local.clone(), vec![]);
        cfg.announce_addrs = vec!["192.0.2.1:51877".parse().unwrap()];
        let mut tunnel = Tunnel::with_discovery(tun, sock, cfg, discovery.clone());

        // Simulate an in-flight publish containing only the initial LAN IP.
        tunnel.publish_in_flight = true;
        // STUN response arrives while publish is in flight -> must set publish_dirty.
        let reflexive: SocketAddr = "203.0.113.10:51877".parse().unwrap();
        tunnel.reflexive_addr = Some(reflexive);
        tunnel.spawn_publish(Instant::now());
        assert!(tunnel.publish_in_flight);
        assert!(tunnel.publish_dirty);

        // First publish finishes -> must immediately clear dirty and spawn follow-up publish.
        tunnel
            .handle_maint_event(MaintEvent::Published {
                ok: true,
                count: 1,
                addrs: vec!["192.0.2.1:51877".parse().unwrap()],
            })
            .await;
        assert!(!tunnel.publish_dirty);
        assert!(tunnel.publish_in_flight);

        // Receive follow-up MaintEvent::Published and verify reflexive IP was published.
        let ev = tokio::time::timeout(Duration::from_secs(2), tunnel.maint_rx.recv())
            .await
            .expect("follow-up publish event timed out")
            .expect("maint_rx closed");
        tunnel.handle_maint_event(ev).await;
        assert!(!tunnel.publish_in_flight);
        assert!(!tunnel.publish_dirty);

        let ann = discovery
            .lookup(&local.node_id())
            .await
            .unwrap()
            .expect("announcement must be published");
        assert!(ann.addrs.contains(&reflexive));
    }

    #[tokio::test]
    async fn unreachable_relay_connect_does_not_block_maintenance() {
        let local = Identity::generate(&mut OsRng);
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tun, _handle) = MockTun::pair(8);
        let mut cfg = TunnelConfig::new(local, Vec::new());
        cfg.enable_stun = false;
        // TEST-NET-1 unreachable address; inline connect would stall the loop.
        cfg.relay_url = Some("ws://192.0.2.1:51878".to_string());
        cfg.periodic_republish_interval = Duration::from_secs(60);

        let mut tunnel = Tunnel::new(tun, sock, cfg);
        let start = Instant::now();
        tunnel.run_maintenance().await;
        assert!(
            start.elapsed() < Duration::from_millis(200),
            "run_maintenance blocked on unreachable relay connect"
        );
        assert!(tunnel.relay_connect_in_flight);
        assert!(tunnel.relay.is_none());

        // Subsequent tick while in flight does not spawn a second connect.
        let prev_attempt = tunnel.last_relay_reconnect;
        tunnel.run_maintenance().await;
        assert_eq!(tunnel.last_relay_reconnect, prev_attempt);

        // Failed connect clears in-flight flag cleanly.
        tunnel
            .handle_maint_event(MaintEvent::RelayConnected {
                client: None,
                url: "ws://192.0.2.1:51878".to_string(),
            })
            .await;
        assert!(!tunnel.relay_connect_in_flight);
        assert!(tunnel.relay.is_none());
    }

    #[tokio::test]
    async fn relay_failover_rotates_round_robin_and_applies_highest_valid_zwrl1() {
        let admin = Identity::generate(&mut OsRng);
        let member = Identity::generate(&mut OsRng);
        let impostor = Identity::generate(&mut OsRng);
        let secret = [0x5au8; 32];

        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tun, _handle) = MockTun::pair(8);
        let mut cfg = TunnelConfig::new(member.clone(), Vec::new());
        cfg.admin_pubkey = Some(admin.node_id());
        cfg.network_secret = Some(secret);
        cfg.relay_url = Some("wss://r1.example.com".to_string());
        cfg.relay_urls = vec![
            "wss://r1.example.com".to_string(),
            "wss://r2.example.com".to_string(),
            "wss://r3.example.com".to_string(),
        ];

        let discovery = crate::discovery::MockDiscovery::new();
        let mut tunnel = Tunnel::with_discovery(tun, sock, cfg, discovery);

        // Round-robin rotation across deduplicated relay URLs.
        assert_eq!(tunnel.relay_urls.len(), 3);
        assert_eq!(
            tunnel.next_relay_url().as_deref(),
            Some("wss://r1.example.com")
        );
        assert_eq!(
            tunnel.next_relay_url().as_deref(),
            Some("wss://r2.example.com")
        );
        assert_eq!(
            tunnel.next_relay_url().as_deref(),
            Some("wss://r3.example.com")
        );
        assert_eq!(
            tunnel.next_relay_url().as_deref(),
            Some("wss://r1.example.com")
        );

        // Inject valid seq=10, valid seq=20, and forged seq=999 (same network_secret, wrong signer).
        let list_10 = zeroweft_core::SignedRelayList::sign(
            &admin,
            10,
            1_700_000_010,
            vec!["wss://old.example.com".to_string()],
        )
        .unwrap();
        let list_20 = zeroweft_core::SignedRelayList::sign(
            &admin,
            20,
            1_700_000_020,
            vec![
                "wss://new-a.example.com".to_string(),
                "wss://new-b.example.com".to_string(),
            ],
        )
        .unwrap();
        let forged_999 = zeroweft_core::SignedRelayList::sign(
            &impostor,
            999,
            1_700_000_999,
            vec!["wss://evil.example.com".to_string()],
        )
        .unwrap();

        let blobs = vec![
            zeroweft_core::seal_relay_list(&list_10, &secret).unwrap(),
            zeroweft_core::seal_relay_list(&list_20, &secret).unwrap(),
            zeroweft_core::seal_relay_list(&forged_999, &secret).unwrap(),
            b"ZWRL1garbage".to_vec(),
        ];

        tunnel
            .handle_maint_event(MaintEvent::RelayListFound { blobs })
            .await;
        assert_eq!(tunnel.relay_list_seq, 20);
        assert_eq!(
            tunnel.relay_urls,
            vec![
                "wss://new-a.example.com".to_string(),
                "wss://new-b.example.com".to_string(),
            ]
        );

        // Stale seq=15 must be ignored (anti-rollback).
        let stale_15 = zeroweft_core::SignedRelayList::sign(
            &admin,
            15,
            1_700_000_015,
            vec!["wss://rollback.example.com".to_string()],
        )
        .unwrap();
        tunnel
            .handle_maint_event(MaintEvent::RelayListFound {
                blobs: vec![zeroweft_core::seal_relay_list(&stale_15, &secret).unwrap()],
            })
            .await;
        assert_eq!(tunnel.relay_list_seq, 20);
        assert_eq!(tunnel.relay_urls[0], "wss://new-a.example.com");

        // Admin retiring all relays via count = 0 with newer seq=30 clears active list.
        tunnel.active_relay_url = Some("wss://new-a.example.com".to_string());
        let empty_30 =
            zeroweft_core::SignedRelayList::sign(&admin, 30, 1_700_000_030, Vec::new()).unwrap();
        tunnel
            .handle_maint_event(MaintEvent::RelayListFound {
                blobs: vec![zeroweft_core::seal_relay_list(&empty_30, &secret).unwrap()],
            })
            .await;
        assert_eq!(tunnel.relay_list_seq, 30);
        assert!(tunnel.relay_urls.is_empty());
        assert!(tunnel.active_relay_url.is_none());
        assert!(tunnel.relay.is_none());

        // Disconnect-triggered lookup is rate-limited by RELAY_LIST_LOOKUP_COOLDOWN (60s).
        let t0 = Instant::now();
        tunnel.last_relay_list_lookup = None;
        tunnel.relay_list_lookup_in_flight = false;
        tunnel.maybe_sync_relay_list(t0, true);
        assert!(tunnel.relay_list_lookup_in_flight);
        tunnel.relay_list_lookup_in_flight = false;
        tunnel.maybe_sync_relay_list(t0 + Duration::from_secs(10), true);
        assert!(!tunnel.relay_list_lookup_in_flight);
        tunnel.maybe_sync_relay_list(t0 + maintenance::RELAY_LIST_LOOKUP_COOLDOWN, true);
        assert!(tunnel.relay_list_lookup_in_flight);
    }

    #[tokio::test]
    async fn relay_list_cache_persists_member_anti_rollback_and_admin_monotonicity() {
        let dir = std::env::temp_dir().join(format!("zw-rl-restart-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cache_path = dir.join("relay_list.json");

        let admin = Identity::generate(&mut OsRng);
        let member = Identity::generate(&mut OsRng);
        let secret = [0x77u8; 32];

        // 1. Member accepts seq=200 and persists it.
        {
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (tun, _h) = MockTun::pair(4);
            let mut cfg = TunnelConfig::new(member.clone(), Vec::new());
            cfg.admin_pubkey = Some(admin.node_id());
            cfg.network_secret = Some(secret);
            cfg.relay_cache_path = Some(cache_path.clone());
            let mut t = Tunnel::new(tun, sock, cfg);
            let list_200 = zeroweft_core::SignedRelayList::sign(
                &admin,
                200,
                1_700_000_200,
                vec!["wss://persisted.example.com".to_string()],
            )
            .unwrap();
            t.handle_maint_event(MaintEvent::RelayListFound {
                blobs: vec![zeroweft_core::seal_relay_list(&list_200, &secret).unwrap()],
            })
            .await;
            assert_eq!(t.relay_list_seq, 200);
        }

        // 2. Restarted member loads seq=200 + relay_urls and rejects stale seq=150.
        {
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (tun, _h) = MockTun::pair(4);
            let mut cfg = TunnelConfig::new(member, Vec::new());
            cfg.admin_pubkey = Some(admin.node_id());
            cfg.network_secret = Some(secret);
            cfg.relay_cache_path = Some(cache_path.clone());
            let mut t = Tunnel::new(tun, sock, cfg);
            assert_eq!(t.relay_list_seq, 200);
            assert_eq!(t.relay_urls, vec!["wss://persisted.example.com"]);
            let stale_150 = zeroweft_core::SignedRelayList::sign(
                &admin,
                150,
                1_700_000_150,
                vec!["wss://stale.example.com".to_string()],
            )
            .unwrap();
            t.handle_maint_event(MaintEvent::RelayListFound {
                blobs: vec![zeroweft_core::seal_relay_list(&stale_150, &secret).unwrap()],
            })
            .await;
            assert_eq!(t.relay_list_seq, 200);
            assert_eq!(t.relay_urls, vec!["wss://persisted.example.com"]);
        }

        // 3. Admin restart with cached seq uses monotonic counter (seq + 1),
        //    decoupled from wall clock, and only advances after publish succeeds.
        let scope_id = crate::cache::relay_cache_scope_id(&admin.node_id(), &secret);
        let initial_seq = 5u64;
        crate::cache::RelayListCache {
            scope_id: scope_id.clone(),
            seq: initial_seq,
            relay_urls: vec!["wss://admin.example.com".to_string()],
        }
        .save(&cache_path)
        .unwrap();
        {
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (tun, _h) = MockTun::pair(4);
            let mut cfg = TunnelConfig::new(admin.clone(), Vec::new());
            cfg.admin_pubkey = Some(admin.node_id());
            cfg.network_secret = Some(secret);
            cfg.relay_urls = vec!["wss://admin.example.com".to_string()];
            cfg.relay_cache_path = Some(cache_path.clone());
            let mut t = Tunnel::new(tun, sock, cfg);
            assert_eq!(t.relay_list_seq, initial_seq);

            // Empty relay_urls must NOT auto-publish from `zw up`.
            let saved_urls = std::mem::take(&mut t.relay_urls);
            t.maybe_sync_relay_list(Instant::now(), true);
            assert!(!t.relay_list_publish_in_flight);
            assert_eq!(t.relay_list_seq, initial_seq);
            t.relay_urls = saved_urls;

            // Non-empty publish does not advance seq until backend reports Ok.
            t.maybe_sync_relay_list(Instant::now(), true);
            assert!(t.relay_list_publish_in_flight);
            assert_eq!(t.relay_list_seq, initial_seq);

            // Total backend failure leaves seq unchanged, does not set last_relay_list_publish
            // to the full 15m window, and schedules a short retry backoff.
            t.handle_maint_event(MaintEvent::RelayListPublished {
                ok: false,
                seq: initial_seq + 1,
                relay_urls: vec!["wss://admin.example.com".to_string()],
                err: Some("all backends failed".to_string()),
            })
            .await;
            assert!(!t.relay_list_publish_in_flight);
            assert_eq!(t.relay_list_seq, initial_seq);
            assert!(t.last_relay_list_publish.is_none());
            assert!(t.relay_list_publish_retry_at.is_some());

            // Non-forced sync during backoff window does not retry yet.
            t.maybe_sync_relay_list(Instant::now(), false);
            assert!(!t.relay_list_publish_in_flight);

            // Backend success advances and persists monotonic seq + 1, sets
            // last_relay_list_publish, and clears retry backoff.
            t.handle_maint_event(MaintEvent::RelayListPublished {
                ok: true,
                seq: initial_seq + 1,
                relay_urls: vec!["wss://admin.example.com".to_string()],
                err: None,
            })
            .await;
            assert_eq!(t.relay_list_seq, initial_seq + 1);
            assert!(t.last_relay_list_publish.is_some());
            assert!(t.relay_list_publish_retry_at.is_none());
            let saved = crate::cache::RelayListCache::load(&cache_path, &scope_id).unwrap();
            assert_eq!(saved.seq, initial_seq + 1);
        }

        // 3b. Fresh admin with no cached seq performs an initial lookup before publishing
        //     so it cannot regress below a higher live seq on DHT/Nostr.
        {
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (tun, _h) = MockTun::pair(4);
            let mut cfg = TunnelConfig::new(admin.clone(), Vec::new());
            cfg.admin_pubkey = Some(admin.node_id());
            cfg.network_secret = Some(secret);
            cfg.relay_urls = vec!["wss://admin.example.com".to_string()];
            let mut t = Tunnel::new(tun, sock, cfg);
            assert_eq!(t.relay_list_seq, 0);
            assert!(!t.relay_list_initial_lookup_done);

            t.maybe_sync_relay_list(Instant::now(), true);
            assert!(!t.relay_list_publish_in_flight);
            assert!(t.relay_list_lookup_in_flight);

            let live_list = zeroweft_core::SignedRelayList::sign(
                &admin,
                1_760_000_000,
                crate::util::unix_now_secs(),
                vec!["wss://old.example.com".to_string()],
            )
            .unwrap();
            t.handle_maint_event(MaintEvent::RelayListFound {
                blobs: vec![zeroweft_core::seal_relay_list(&live_list, &secret).unwrap()],
            })
            .await;
            assert!(t.relay_list_initial_lookup_done);
            assert_eq!(t.relay_list_seq, 1_760_000_000);
            // Admin keeps its own configured relay_urls.
            assert_eq!(t.relay_urls, vec!["wss://admin.example.com".to_string()]);
        }

        // 4. Future issued_at beyond +300s is rejected by member acceptance.
        {
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (tun, _h) = MockTun::pair(4);
            let mut cfg = TunnelConfig::new(Identity::generate(&mut OsRng), Vec::new());
            cfg.admin_pubkey = Some(admin.node_id());
            cfg.network_secret = Some(secret);
            let mut t = Tunnel::new(tun, sock, cfg);
            let future_issued_at =
                crate::util::unix_now_secs() + zeroweft_core::MAX_RELAY_LIST_FUTURE_SKEW_SECS + 60;
            let future_list = zeroweft_core::SignedRelayList::sign(
                &admin,
                999,
                future_issued_at,
                vec!["wss://future.example.com".to_string()],
            )
            .unwrap();
            t.handle_maint_event(MaintEvent::RelayListFound {
                blobs: vec![zeroweft_core::seal_relay_list(&future_list, &secret).unwrap()],
            })
            .await;
            assert_eq!(t.relay_list_seq, 0);
            assert!(t.relay_urls.is_empty());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn connect_relay_with_timeout_times_out_on_blackhole() {
        // Bind a TCP listener that accepts nothing (or holds the socket open without WS reply).
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            // Intentionally never respond to WebSocket upgrade.
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let id = Identity::generate(&mut OsRng);
        let url = format!("ws://{addr}");
        let start = Instant::now();
        let res =
            maintenance::connect_relay_with_timeout(&url, &id, Duration::from_millis(120)).await;
        match res {
            Err(e) => assert_eq!(e.kind(), io::ErrorKind::TimedOut),
            Ok(_) => panic!("expected blackhole relay connect to time out"),
        }
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ipc_accept_backoff_doubles_caps_and_waits() {
        assert_eq!(
            next_ipc_backoff(IPC_ACCEPT_BACKOFF_INITIAL),
            Duration::from_millis(100)
        );
        assert_eq!(
            next_ipc_backoff(Duration::from_millis(100)),
            Duration::from_millis(200)
        );
        assert_eq!(
            next_ipc_backoff(Duration::from_millis(200)),
            Duration::from_millis(200)
        );

        // Verify accept_ipc sleeps until retry_at instead of spinning immediately.
        let tmp = crate::util::test_temp_path("ipc-backoff").with_extension("sock");
        let _ = std::fs::remove_file(&tmp);
        let listener = Some(tokio::net::UnixListener::bind(&tmp).unwrap());
        let retry_at = Instant::now() + Duration::from_millis(60);
        let start = Instant::now();
        let res = tokio::time::timeout(
            Duration::from_millis(30),
            accept_ipc(&listener, Some(retry_at)),
        )
        .await;
        assert!(
            res.is_err(),
            "accept_ipc must sleep until retry_at instead of busy-spinning"
        );
        assert!(start.elapsed() >= Duration::from_millis(25));
        let _ = std::fs::remove_file(&tmp);
    }

    #[tokio::test]
    async fn forged_source_peer_relay_packet_rejected_before_quota() {
        let id_r = Identity::generate(&mut OsRng);
        let id_a = Identity::generate(&mut OsRng);
        let id_b = Identity::generate(&mut OsRng);
        let addr_a: SocketAddr = "127.0.0.1:41001".parse().unwrap();
        let addr_b: SocketAddr = "127.0.0.1:41002".parse().unwrap();

        let sock_r = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tun_r, _handle_r) = MockTun::pair(8);
        let mut cfg_r = TunnelConfig::new(
            id_r.clone(),
            vec![
                PeerSpec {
                    node_id: id_a.node_id(),
                    x25519_public: id_a.x25519_public(),
                    allowed_ips: vec![IpNet::from(IpAddr::V4(derive_node_ipv4(&id_a.node_id())))],
                    endpoint: Some(addr_a),
                    allowed_subnets: Vec::new(),
                    acl_rules: Vec::new(),
                },
                PeerSpec {
                    node_id: id_b.node_id(),
                    x25519_public: id_b.x25519_public(),
                    allowed_ips: vec![IpNet::from(IpAddr::V4(derive_node_ipv4(&id_b.node_id())))],
                    endpoint: Some(addr_b),
                    allowed_subnets: Vec::new(),
                    acl_rules: Vec::new(),
                },
            ],
        );
        cfg_r.enable_peer_relay = true;
        cfg_r.enable_stun = false;

        let mut tunnel_r = Tunnel::new(tun_r, sock_r, cfg_r);

        // Complete real handshake between A and R so A has an established session and
        // recent last_authenticated_rx on R.
        let mut engine_a = zeroweft_core::SessionEngine::new(
            id_a.clone(),
            zeroweft_core::PeerConfig {
                node_id: id_r.node_id(),
                x25519_public: id_r.x25519_public(),
            },
        );
        let init = engine_a.initiate_handshake(crate::util::unix_now_nanos(), &mut OsRng);
        let mut resp_chunks = Vec::new();
        for pkt in init {
            let chunk = zeroweft_core::HandshakeChunk::decode(&pkt).unwrap();
            let raw = tunnel_r
                .reassemblers
                .entry(addr_a)
                .or_default()
                .insert(chunk, 1);
            if let Some(body) = raw {
                let outcome = tunnel_r
                    .peers
                    .get_mut(&id_a.node_id())
                    .unwrap()
                    .engine
                    .handle_reassembled_handshake_at(
                        &body,
                        Some(crate::util::unix_now_nanos()),
                        &mut OsRng,
                    );
                resp_chunks = outcome.outbound;
                tunnel_r
                    .peers
                    .get_mut(&id_a.node_id())
                    .unwrap()
                    .last_authenticated_rx = Some(Instant::now());
            }
        }
        assert!(!resp_chunks.is_empty());

        // Forge a 0x06 PeerRelay packet claiming to be from A's endpoint with a bogus tag.
        let mut forged = Vec::with_capacity(zeroweft_core::PEER_RELAY_HEADER_LEN + 20);
        forged.push(PacketType::PeerRelay as u8);
        forged.extend_from_slice(&id_b.node_id());
        forged.extend_from_slice(&[0xAAu8; zeroweft_core::PEER_RELAY_TAG_LEN]);
        forged.extend_from_slice(&[PacketType::Keepalive as u8; 20]);

        tunnel_r.handle_peer_relay_packet(&forged, addr_a).await;
        assert!(
            !tunnel_r.relay_rates.contains_key(&id_a.node_id()),
            "forged 0x06 PeerRelay packet must be dropped before quota accounting"
        );
    }

    #[tokio::test]
    async fn tun_tx_pool_preallocates_gro_cap_and_recycles_bounded() {
        let local = Identity::generate(&mut OsRng);
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tun, mut handle) = MockTun::pair(TUN_TX_POOL_CAP + 32);
        let mut tunnel = Tunnel::new(tun, sock, TunnelConfig::new(local, vec![]));

        let pkt = vec![0x45u8; 40];
        tunnel.queue_tun_tx(&pkt);
        assert_eq!(tunnel.tun_tx_scratch.len(), 1);
        assert!(tunnel.tun_tx_scratch[0].capacity() >= TUN_GRO_BUF_CAP);
        assert_eq!(
            &tunnel.tun_tx_scratch[0][..TUN_HEADROOM],
            &[0u8; TUN_HEADROOM]
        );
        assert_eq!(&tunnel.tun_tx_scratch[0][TUN_HEADROOM..], &pkt[..]);
        let ptr_first = tunnel.tun_tx_scratch[0].as_ptr();

        tunnel.flush_tun_tx().await;
        assert!(tunnel.tun_tx_scratch.is_empty());
        assert_eq!(tunnel.tun_tx_pool.len(), 1);
        assert!(tunnel.tun_tx_pool[0].capacity() >= TUN_GRO_BUF_CAP);
        assert_eq!(handle.recv().await.as_deref(), Some(pkt.as_slice()));

        // Re-queuing must reuse the exact same allocation pointer (zero realloc).
        tunnel.queue_tun_tx(&pkt);
        assert_eq!(tunnel.tun_tx_scratch[0].as_ptr(), ptr_first);
        tunnel.flush_tun_tx().await;
        let _ = handle.recv().await;

        // Flooding beyond TUN_TX_POOL_CAP must keep the pool bounded.
        for _ in 0..(TUN_TX_POOL_CAP + 10) {
            tunnel.queue_tun_tx(&pkt);
        }
        tunnel.flush_tun_tx().await;
        assert_eq!(tunnel.tun_tx_pool.len(), TUN_TX_POOL_CAP);
        assert!(tunnel.tun_tx_scratch.is_empty());
    }

    #[tokio::test]
    async fn rebuild_dns_table_protects_self_and_is_deterministic_on_collision() {
        let local = Identity::generate(&mut OsRng);
        let peer_a = Identity::generate(&mut OsRng);
        let peer_b = Identity::generate(&mut OsRng);
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tun, _handle) = MockTun::pair(4);

        let mut cfg = TunnelConfig::new(
            local.clone(),
            vec![
                PeerSpec {
                    node_id: peer_a.node_id(),
                    x25519_public: peer_a.x25519_public(),
                    allowed_ips: vec![IpNet::from(IpAddr::V4(zeroweft_core::derive_node_ipv4(
                        &peer_a.node_id(),
                    )))],
                    endpoint: None,
                    allowed_subnets: Vec::new(),
                    acl_rules: Vec::new(),
                },
                PeerSpec {
                    node_id: peer_b.node_id(),
                    x25519_public: peer_b.x25519_public(),
                    allowed_ips: vec![IpNet::from(IpAddr::V4(zeroweft_core::derive_node_ipv4(
                        &peer_b.node_id(),
                    )))],
                    endpoint: None,
                    allowed_subnets: Vec::new(),
                    acl_rules: Vec::new(),
                },
            ],
        );
        // Peer A attempts to claim local node's sanitized name ("my-host").
        cfg.dns_names.insert(local.node_id(), "My-Host".to_string());
        cfg.dns_names
            .insert(peer_a.node_id(), "---my-host---".to_string());
        cfg.dns_names.insert(peer_b.node_id(), "shared".to_string());
        // Add a second alias collision between peer_a and peer_b via peer.name:
        let tunnel = Tunnel::new(tun, sock, cfg);
        tunnel.rebuild_dns_table();
        let table = tunnel.dns_tx.borrow().clone();
        assert_eq!(
            table.get("my-host"),
            Some((
                zeroweft_core::derive_node_ipv4(&local.node_id()),
                zeroweft_core::derive_node_ipv6(&local.node_id()),
            )),
            "remote peer must never hijack local node's .zw.internal name"
        );

        // Two peers sharing the same sanitized name must deterministically pick the smallest NodeId.
        let mut expected_winner = peer_a.node_id();
        if peer_b.node_id() < expected_winner {
            expected_winner = peer_b.node_id();
        }
        let tunnel2 = {
            let sock2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (tun2, _h2) = MockTun::pair(4);
            let mut cfg2 = TunnelConfig::new(
                local.clone(),
                vec![
                    PeerSpec {
                        node_id: peer_b.node_id(),
                        x25519_public: peer_b.x25519_public(),
                        allowed_ips: vec![IpNet::from(IpAddr::V4(
                            zeroweft_core::derive_node_ipv4(&peer_b.node_id()),
                        ))],
                        endpoint: None,
                        allowed_subnets: Vec::new(),
                        acl_rules: Vec::new(),
                    },
                    PeerSpec {
                        node_id: peer_a.node_id(),
                        x25519_public: peer_a.x25519_public(),
                        allowed_ips: vec![IpNet::from(IpAddr::V4(
                            zeroweft_core::derive_node_ipv4(&peer_a.node_id()),
                        ))],
                        endpoint: None,
                        allowed_subnets: Vec::new(),
                        acl_rules: Vec::new(),
                    },
                ],
            );
            cfg2.dns_names
                .insert(peer_a.node_id(), "Shared".to_string());
            cfg2.dns_names
                .insert(peer_b.node_id(), "shared".to_string());
            Tunnel::new(tun2, sock2, cfg2)
        };
        tunnel2.rebuild_dns_table();
        let table2 = tunnel2.dns_tx.borrow().clone();
        assert_eq!(
            table2.get("shared"),
            Some((
                zeroweft_core::derive_node_ipv4(&expected_winner),
                zeroweft_core::derive_node_ipv6(&expected_winner),
            ))
        );
        // Rebuilding again yields the exact same result.
        tunnel2.rebuild_dns_table();
        assert_eq!(table2.get("shared"), tunnel2.dns_tx.borrow().get("shared"));
    }

    #[tokio::test]
    async fn exit_client_hook_runs_only_after_exit_peer_handshake() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let local = Identity::generate(&mut OsRng);
        let non_exit = Identity::generate(&mut OsRng);
        let exit_peer = Identity::generate(&mut OsRng);
        let non_exit_addr: SocketAddr = "127.0.0.1:42101".parse().unwrap();
        let exit_addr: SocketAddr = "127.0.0.1:42102".parse().unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tun, _handle) = MockTun::pair(4);
        let mut cfg = TunnelConfig::new(
            local.clone(),
            vec![
                PeerSpec {
                    node_id: non_exit.node_id(),
                    x25519_public: non_exit.x25519_public(),
                    allowed_ips: vec![IpNet::from(IpAddr::V4(derive_node_ipv4(
                        &non_exit.node_id(),
                    )))],
                    endpoint: Some(non_exit_addr),
                    allowed_subnets: Vec::new(),
                    acl_rules: Vec::new(),
                },
                PeerSpec {
                    node_id: exit_peer.node_id(),
                    x25519_public: exit_peer.x25519_public(),
                    allowed_ips: vec![IpNet::from(IpAddr::V4(derive_node_ipv4(
                        &exit_peer.node_id(),
                    )))],
                    endpoint: Some(exit_addr),
                    allowed_subnets: Vec::new(),
                    acl_rules: Vec::new(),
                },
            ],
        );
        cfg.exit_node = Some(exit_peer.node_id());
        let mut tunnel = Tunnel::new(tun, sock, cfg);
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_hook = Arc::clone(&calls);
        tunnel.attach_exit_client_hook(Box::new(move || {
            calls_hook.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }));

        // Before any handshake, hook must NOT have run.
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // Completing a handshake with a non-exit peer must NOT trigger the hook.
        let mut non_exit_engine = zeroweft_core::SessionEngine::new(
            non_exit.clone(),
            zeroweft_core::PeerConfig {
                node_id: local.node_id(),
                x25519_public: local.x25519_public(),
            },
        );
        let chunks = non_exit_engine.initiate_handshake(crate::util::unix_now_nanos(), &mut OsRng);
        for chunk in chunks {
            tunnel
                .handle_handshake_chunk(&chunk, non_exit_addr, Instant::now(), 1_000)
                .await;
        }
        assert!(tunnel.is_peer_established(&non_exit.node_id()));
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // Completing a handshake with the configured exit peer MUST trigger the hook once.
        let mut exit_engine = zeroweft_core::SessionEngine::new(
            exit_peer.clone(),
            zeroweft_core::PeerConfig {
                node_id: local.node_id(),
                x25519_public: local.x25519_public(),
            },
        );
        let chunks = exit_engine.initiate_handshake(crate::util::unix_now_nanos(), &mut OsRng);
        for chunk in chunks {
            tunnel
                .handle_handshake_chunk(&chunk, exit_addr, Instant::now(), 1_001)
                .await;
        }
        assert!(tunnel.is_peer_established(&exit_peer.node_id()));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // A second handshake from the exit peer must NOT invoke the one-shot hook again.
        let chunks =
            exit_engine.initiate_handshake(crate::util::unix_now_nanos() + 1_000_000, &mut OsRng);
        for chunk in chunks {
            tunnel
                .handle_handshake_chunk(&chunk, exit_addr, Instant::now(), 1_002)
                .await;
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn exit_client_hook_error_fails_closed_in_tunnel_run() {
        let local = Identity::generate(&mut OsRng);
        let exit_peer = Identity::generate(&mut OsRng);
        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_sock.local_addr().unwrap();
        let exit_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let exit_addr = exit_sock.local_addr().unwrap();
        let (tun, _handle) = MockTun::pair(4);
        let mut cfg = TunnelConfig::new(
            local.clone(),
            vec![PeerSpec {
                node_id: exit_peer.node_id(),
                x25519_public: exit_peer.x25519_public(),
                allowed_ips: vec![IpNet::from(IpAddr::V4(derive_node_ipv4(
                    &exit_peer.node_id(),
                )))],
                endpoint: Some(exit_addr),
                allowed_subnets: Vec::new(),
                acl_rules: Vec::new(),
            }],
        );
        cfg.exit_node = Some(exit_peer.node_id());
        cfg.enable_stun = false;
        cfg.dns_enabled = false;
        let mut tunnel = Tunnel::new(tun, client_sock, cfg);
        tunnel.attach_exit_client_hook(Box::new(|| Err(io::Error::other("route install failed"))));

        let run_handle =
            tokio::spawn(async move { tunnel.run(std::future::pending::<()>()).await });

        // Send valid HS_INIT chunks from the exit peer over UDP.
        let mut exit_engine = zeroweft_core::SessionEngine::new(
            exit_peer,
            zeroweft_core::PeerConfig {
                node_id: local.node_id(),
                x25519_public: local.x25519_public(),
            },
        );
        let chunks = exit_engine.initiate_handshake(crate::util::unix_now_nanos(), &mut OsRng);
        for chunk in chunks {
            exit_sock.send_to(&chunk, client_addr).await.unwrap();
        }

        let err = tokio::time::timeout(Duration::from_secs(5), run_handle)
            .await
            .expect("Tunnel::run should fail closed promptly when exit-node hook returns Err")
            .expect("tunnel task panicked")
            .expect_err("expected Tunnel::run to return Err");
        assert!(
            err.to_string().contains("route install failed"),
            "unexpected error: {err}"
        );
    }
}
