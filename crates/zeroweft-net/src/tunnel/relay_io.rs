//! Blind WebSocket `RelayClient` I/O and `0x06` `PeerRelay` 1-hop quota forwarding.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use rand_core::OsRng;
use zeroweft_core::{
    HandshakeChunk, NodeId, PacketType, ReceiveEvent, PEER_RELAY_HEADER_LEN, PEER_RELAY_TAG_LEN,
};
use zeroweft_tun::AsyncTun;

use crate::discovery::Discovery;
use crate::peer::allow_inbound_packet;
use crate::relay::RelayClient;
use crate::util::short_node_id;

use super::{send_udp, Tunnel, MAX_REASSEMBLERS, UDP_BUF_SIZE};

/// Peer-relay forwarding quota per authenticated sender (1-hop rule enforced separately).
const MAX_RELAY_PACKETS_PER_PEER_PER_SEC: u32 = 4000;
const MAX_RELAY_BYTES_PER_PEER_PER_SEC: u64 = 8 * 1024 * 1024;
/// A relay sender must have authenticated traffic this recently; endpoint match alone
/// (spoofable UDP source) is not enough for a peer that went silent long ago.
const RELAY_SENDER_AUTH_MAX_AGE: Duration = Duration::from_secs(180);

impl<T: AsyncTun + 'static, D: Discovery + 'static> Tunnel<T, D> {
    pub(super) fn peer_relay_target(&self, node_id: &NodeId) -> Option<(NodeId, SocketAddr)> {
        let peer = self.peers.get(node_id)?;
        // Explicit configured relay_peer or dynamically learned relay_peer takes precedence.
        if let Some(relay_id) = peer.relay_peer.or(peer.learned_relay_peer) {
            if !self.is_revoked(&relay_id) {
                if let Some(relay_ep) = self.peers.get(&relay_id).and_then(|p| p.endpoint) {
                    return Some((relay_id, relay_ep));
                }
            }
        }
        // Zero-config fallback: pick the lowest-RTT established peer advertising `can_relay`.
        self.best_auto_relay_peer(node_id)
    }

    fn best_auto_relay_peer(&self, target_id: &NodeId) -> Option<(NodeId, SocketAddr)> {
        let mut best: Option<(u32, NodeId, SocketAddr)> = None;
        for id in self.peers.peer_ids() {
            if id == *target_id || self.is_revoked(&id) {
                continue;
            }
            let Some(p) = self.peers.get(&id) else {
                continue;
            };
            if !p.can_relay || !p.engine.is_established() {
                continue;
            }
            let Some(ep) = p.endpoint else {
                continue;
            };
            let rtt_key = p
                .rtt_ms
                .filter(|v| v.is_finite() && *v >= 0.0)
                .map(|v| (v * 1000.0) as u32)
                .unwrap_or(u32::MAX);
            if best.is_none_or(|b| (rtt_key, id) < (b.0, b.1)) {
                best = Some((rtt_key, id, ep));
            }
        }
        best.map(|(_, id, ep)| (id, ep))
    }

    pub(super) async fn send_relayed(&self, dst_node_id: NodeId, pkt: &[u8]) {
        if let Some((relay_id, relay_ep)) = self.peer_relay_target(&dst_node_id) {
            let Some(tag) = self
                .peers
                .get(&relay_id)
                .and_then(|p| p.engine.compute_peer_relay_tag(&dst_node_id, pkt))
            else {
                // Do not emit unauthenticated 0x06 envelopes before the relay-peer session exists.
                return;
            };
            let framed = encode_peer_relay(&dst_node_id, &tag, pkt);
            let _ = send_udp(&self.socket, &framed, relay_ep).await;
            return;
        }
        if let Some(ref relay) = self.relay {
            if let Err(e) = relay.send(dst_node_id, pkt).await {
                tracing::warn!(
                    peer = %short_node_id(&dst_node_id),
                    error = %e,
                    "relay send failed"
                );
            }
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

    pub(super) async fn handle_peer_relay_packet(&mut self, packet: &[u8], src: SocketAddr) {
        if packet.len() <= PEER_RELAY_HEADER_LEN || packet.len() > UDP_BUF_SIZE {
            return;
        }
        let Ok(peer_id) = <[u8; 32]>::try_from(&packet[1..33]) else {
            return;
        };
        let Ok(tag) = <[u8; PEER_RELAY_TAG_LEN]>::try_from(&packet[33..PEER_RELAY_HEADER_LEN])
        else {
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

        // Authenticate the relay sender cryptographically using the established
        // sender <-> self session BEFORE quota accounting, forwarding, or delivery.
        let now = Instant::now();
        let sender_authed = self.peers.get(&sender_id).is_some_and(|p| {
            p.effective_last_rx(self.started_at)
                .is_some_and(|t| now.duration_since(t) <= RELAY_SENDER_AUTH_MAX_AGE)
                && p.engine.verify_peer_relay_tag(&peer_id, inner, &tag)
        });
        if !sender_authed {
            return;
        }

        // Peer-as-Relay blind forwarding: if enabled, re-tag the envelope with the
        // self <-> dst session key and forward opaque bytes.
        if self.enable_peer_relay && self.allow_relay_forward(sender_id, packet.len(), now) {
            if let Some(dst_peer) = self.peers.get(&peer_id) {
                if let (Some(dst_ep), Some(fwd_tag)) = (
                    dst_peer.endpoint,
                    dst_peer.engine.compute_peer_relay_tag(&sender_id, inner),
                ) {
                    let framed = encode_peer_relay(&sender_id, &fwd_tag, inner);
                    let _ = send_udp(&self.socket, &framed, dst_ep).await;
                    return;
                }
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

    pub(super) async fn handle_relay_packet(&mut self, src_node_id: NodeId, packet: &[u8]) {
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
                let Some((resolved, preverified_outcome)) = self.resolve_handshake_peer(&raw, None)
                else {
                    return;
                };
                if self.is_revoked(&resolved) {
                    return;
                }
                peer_id = resolved;
                match preverified_outcome {
                    Some(outcome) => outcome,
                    None => {
                        let Some(peer) = self.peers.get_mut(&peer_id) else {
                            return;
                        };
                        peer.engine.handle_reassembled_handshake_at(
                            &raw,
                            Some(crate::util::unix_now_nanos()),
                            &mut OsRng,
                        )
                    }
                }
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
            self.rebuild_tx_fast_table();
        }

        for pkt in outcome.outbound {
            self.send_relayed(peer_id, &pkt).await;
        }

        match outcome.event {
            ReceiveEvent::Data(plaintext) => {
                let is_exit_peer = self.exit_node == Some(peer_id);
                let allowed = self.peers.get(&peer_id).is_some_and(|p| {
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
                    if let Err(e) = self.tun.write_packet(&plaintext).await {
                        tracing::warn!(error = %e, "tun write_packet failed (relay)");
                    }
                }
            }
            ReceiveEvent::BlocklistGossip(bytes) => {
                self.handle_gossip_payload(peer_id, &bytes).await;
            }
            _ => {}
        }

        if handshake_completed {
            self.maybe_activate_exit_client(peer_id);
            self.gossip_blocklist().await;
            self.gossip_roster().await;
            self.gossip_enroll_claims().await;
            self.gossip_epoch_key().await;
        }
    }
}

pub(super) async fn recv_relay(relay: &mut Option<RelayClient>) -> Option<(NodeId, Vec<u8>)> {
    match relay {
        Some(client) => client.recv().await,
        None => std::future::pending().await,
    }
}

fn encode_peer_relay(
    node_id: &NodeId,
    auth_tag: &[u8; PEER_RELAY_TAG_LEN],
    inner: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(PEER_RELAY_HEADER_LEN + inner.len());
    out.push(PacketType::PeerRelay as u8);
    out.extend_from_slice(node_id);
    out.extend_from_slice(auth_tag);
    out.extend_from_slice(inner);
    out
}
