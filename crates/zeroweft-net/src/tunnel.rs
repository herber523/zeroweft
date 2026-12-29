//! Async dual-stack UDP tunnel event loop driving `zeroweft-core` and `zeroweft-tun`.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use rand_core::OsRng;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use zeroweft_core::{
    ChunkReassembler, HandshakeChunk, Identity, NodeId, PacketType, ReceiveEvent, HS_MSG_INIT,
    HS_MSG_RESP,
};
use zeroweft_tun::{extract_dst_ip, AsyncTun};

use crate::cache::EndpointCache;
use crate::peer::{PeerSpec, PeerTable};

/// Default keepalive interval for idle established sessions.
pub const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(25);

/// Default automatic in-band rekey interval.
pub const DEFAULT_REKEY_INTERVAL: Duration = Duration::from_secs(120);

/// Default retry interval when initiating a handshake with an unestablished peer.
pub const DEFAULT_HANDSHAKE_RETRY_INTERVAL: Duration = Duration::from_secs(5);

/// Default periodic maintenance tick interval.
pub const DEFAULT_TICK_INTERVAL: Duration = Duration::from_secs(1);

const MAX_REASSEMBLERS: usize = 256;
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
    pub endpoint_cache_path: Option<PathBuf>,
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
            endpoint_cache_path: None,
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

/// Async VPN tunnel tying an [`AsyncTun`] device to a [`UdpSocket`] and [`PeerTable`].
pub struct Tunnel<T: AsyncTun> {
    tun: T,
    socket: UdpSocket,
    peers: PeerTable,
    reassemblers: HashMap<SocketAddr, ChunkReassembler>,
    endpoint_cache: EndpointCache,
    endpoint_cache_path: Option<PathBuf>,
    started_at: Instant,
    keepalive_interval: Duration,
    rekey_interval: Duration,
    handshake_retry_interval: Duration,
    tick_interval: Duration,
}

impl<T: AsyncTun> Tunnel<T> {
    /// Creates a new tunnel and seeds missing peer endpoints from `endpoint_cache_path`.
    pub fn new(tun: T, socket: UdpSocket, mut config: TunnelConfig) -> Self {
        let cache = config
            .endpoint_cache_path
            .as_deref()
            .and_then(|p| EndpointCache::load(p).ok())
            .unwrap_or_default();

        for spec in &mut config.peers {
            if spec.endpoint.is_none() {
                spec.endpoint = cache.get(&spec.node_id);
            }
        }

        let peers = PeerTable::new(&config.identity, config.peers);
        Self {
            tun,
            socket,
            peers,
            reassemblers: HashMap::new(),
            endpoint_cache: cache,
            endpoint_cache_path: config.endpoint_cache_path,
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

    /// Runs the tunnel event loop until `shutdown` resolves.
    pub async fn run(&mut self, shutdown: impl Future<Output = ()>) -> io::Result<()> {
        tokio::pin!(shutdown);
        let mut tun_buf = vec![0u8; TUN_BUF_SIZE];
        let mut udp_buf = vec![0u8; UDP_BUF_SIZE];
        let mut tick = tokio::time::interval(self.tick_interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        // Kick off initial handshakes for peers that already have an endpoint.
        self.run_maintenance().await;

        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    if let Some(ref path) = self.endpoint_cache_path {
                        let _ = self.endpoint_cache.save(path);
                    }
                    return Ok(());
                }
                res = self.tun.read_packet(&mut tun_buf) => {
                    let n = res?;
                    self.handle_tun_packet(&tun_buf[..n]).await;
                }
                res = self.socket.recv_from(&mut udp_buf) => {
                    let (n, src) = res?;
                    self.handle_udp_packet(&udp_buf[..n], src).await;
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

        let now = Instant::now();
        let now_ms = self.now_ms(now);
        let mut to_send: Vec<Vec<u8>> = Vec::new();
        let mut dst_addr: Option<SocketAddr> = None;

        if let Some(peer) = self.peers.get_mut(&node_id) {
            dst_addr = peer.endpoint;
            if let Ok(frame) = peer.engine.encrypt_data(packet) {
                peer.last_tx = Some(now);
                to_send.push(frame);
            } else if dst_addr.is_some()
                && peer
                    .last_handshake_attempt
                    .is_none_or(|t| now.duration_since(t) >= self.handshake_retry_interval)
            {
                peer.last_handshake_attempt = Some(now);
                peer.last_tx = Some(now);
                to_send = peer.engine.initiate_handshake(now_ms, &mut OsRng);
            }
        }
        self.peers.sync_peer_indices(node_id);

        if let Some(addr) = dst_addr {
            for pkt in to_send {
                let _ = self.socket.send_to(&pkt, addr).await;
            }
        }
    }

    async fn handle_udp_packet(&mut self, packet: &[u8], src: SocketAddr) {
        let Some(&first) = packet.first() else {
            return;
        };
        let now = Instant::now();
        let now_ms = self.now_ms(now);

        match PacketType::from_byte(first) {
            Some(PacketType::HandshakeChunk) => self.handle_handshake_chunk(packet, src, now, now_ms).await,
            Some(PacketType::DataFrame) | Some(PacketType::Keepalive) => {
                self.handle_indexed_packet(packet, src, now, now_ms).await;
            }
            None => {}
        }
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

        let Some(node_id) = self.resolve_handshake_peer(&raw) else {
            return;
        };

        let Some(peer) = self.peers.get_mut(&node_id) else {
            return;
        };
        let outcome = peer.engine.handle_reassembled_handshake(&raw, &mut OsRng);
        self.apply_outcome(node_id, src, now, outcome).await;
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
        if authenticated {
            if let Some(peer) = self.peers.get_mut(&node_id) {
                peer.last_rx = Some(now);
                // Authenticated roaming: update endpoint only after crypto verification.
                if peer.endpoint != Some(src) {
                    peer.endpoint = Some(src);
                }
                self.endpoint_cache.set(node_id, src);
                if matches!(outcome.event, ReceiveEvent::HandshakeComplete { .. }) {
                    peer.established_at = Some(now);
                }
                if !outcome.outbound.is_empty() {
                    peer.last_tx = Some(now);
                }
            }
            self.peers.sync_peer_indices(node_id);
        }

        for pkt in outcome.outbound {
            let _ = self.socket.send_to(&pkt, src).await;
        }

        if let ReceiveEvent::Data(plaintext) = outcome.event {
            let _ = self.tun.write_packet(&plaintext).await;
        }
    }

    async fn run_maintenance(&mut self) {
        let now = Instant::now();
        let now_ms = self.now_ms(now);

        self.reassemblers.retain(|_, r| {
            r.evict_stale(now_ms);
            r.pending_count() > 0
        });

        let ids = self.peers.peer_ids();
        let mut outbound: Vec<(SocketAddr, Vec<u8>)> = Vec::new();

        for node_id in ids {
            let Some(peer) = self.peers.get_mut(&node_id) else {
                continue;
            };
            peer.engine.evict_stale_chunks(now_ms);

            let Some(endpoint) = peer.endpoint else {
                continue;
            };

            if !peer.engine.is_established() {
                if peer
                    .last_handshake_attempt
                    .is_none_or(|t| now.duration_since(t) >= self.handshake_retry_interval)
                {
                    peer.last_handshake_attempt = Some(now);
                    peer.last_tx = Some(now);
                    for pkt in peer.engine.initiate_handshake(now_ms, &mut OsRng) {
                        outbound.push((endpoint, pkt));
                    }
                }
            } else {
                if !peer.engine.has_pending_handshake()
                    && peer
                        .established_at
                        .is_some_and(|t| now.duration_since(t) >= self.rekey_interval)
                {
                    peer.last_handshake_attempt = Some(now);
                    peer.last_tx = Some(now);
                    for pkt in peer.engine.initiate_rekey(now_ms, &mut OsRng) {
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
            }
            self.peers.sync_peer_indices(node_id);
        }

        for (addr, pkt) in outbound {
            let _ = self.socket.send_to(&pkt, addr).await;
        }
    }

    fn resolve_handshake_peer(&self, raw: &[u8]) -> Option<NodeId> {
        match raw.first().copied() {
            Some(HS_MSG_INIT) if raw.len() >= 37 => {
                let node_id: NodeId = raw[5..37].try_into().ok()?;
                self.peers.get(&node_id).map(|_| node_id)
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
}
