//! Handshake chunking, stateless `CookieReply` challenges, `CertPresent`
//! verification, and proof-of-possession dynamic peer admission.

use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand_core::OsRng;
use zeroweft_core::{
    verify_mac1, verify_mac2, CookieReply, DelegationCert, HandshakeChunk, HsInit, NodeCert,
    NodeId, PacketType, ReceiveEvent, HS_MSG_INIT, HS_MSG_RESP,
};
use zeroweft_tun::AsyncTun;

use crate::discovery::Discovery;
use crate::peer::PeerTable;

use super::{ip_bytes, send_udp, unix_now_ns, Tunnel, MAX_REASSEMBLERS};

impl<T: AsyncTun, D: Discovery + 'static> Tunnel<T, D> {
    /// Verify an admin-signed NodeCert presentation and remember it briefly so
    /// the following HS_INIT from an unknown peer can be admitted dynamically.
    pub(super) fn handle_cert_present(&mut self, packet: &[u8], src: SocketAddr, now: Instant) {
        if !self.allow_ip_chunk(src.ip(), now) {
            return;
        }
        self.handle_cert_present_inner(packet, now, None);
    }

    pub(super) fn handle_cert_present_inner(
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

    pub(super) fn cert_frame(&self) -> Option<Vec<u8>> {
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

    pub(super) async fn handle_handshake_chunk(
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

    pub(super) async fn handle_cookie_reply(
        &mut self,
        packet: &[u8],
        src: SocketAddr,
        now: Instant,
    ) {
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

    pub(super) fn resolve_handshake_peer(
        &mut self,
        raw: &[u8],
        src: Option<SocketAddr>,
    ) -> Option<NodeId> {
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
}
