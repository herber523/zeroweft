//! Handshake chunking, stateless `CookieReply` challenges, `CertPresent`
//! verification, and proof-of-possession dynamic peer admission.

use crate::util::short_node_id;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use rand_core::OsRng;
use zeroweft_core::{
    verify_mac1, verify_mac2, CookieReply, DelegationCert, HandshakeChunk, HsInit, NodeCert,
    NodeId, PacketType, ReceiveEvent, HS_MSG_INIT, HS_MSG_RESP,
};
use zeroweft_tun::AsyncTun;

use crate::discovery::Discovery;
use crate::peer::PeerTable;

use super::{ip_bytes, send_udp, Tunnel, MAX_REASSEMBLERS};

impl<T: AsyncTun + 'static, D: Discovery + 'static> Tunnel<T, D> {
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
        let now_secs = crate::util::unix_now_secs();
        let verified = match &delegation {
            Some(d) => cert.verify_delegated(&admin_pk, d, now_secs),
            None => PeerTable::verify_peer_cert(&cert, &admin_pk, &cert.node_id, now_secs),
        };
        if !verified {
            return;
        }
        if let Some(d) = &delegation {
            if let Some(claimed) = self.enroll_claims.get(&d.id) {
                if claimed.claimant != cert.node_id {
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

    /// Returns `true` (and logs, throttled) when new handshakes must be
    /// refused because the latest signed blocklist is older than
    /// `max_blocklist_age`: a revoked peer might have been added since it
    /// was issued. Networks with no blocklist, a disabled (`0`) limit, or
    /// a future-dated `issued_at` (clock skew) are unaffected; established
    /// sessions are not torn down. Checked on both the UDP path
    /// (`handle_handshake_chunk`) and the relay path (via
    /// `resolve_handshake_peer`).
    pub(super) fn refuse_for_stale_blocklist(&mut self, raw: &[u8], now: Instant) -> bool {
        let now_secs = crate::util::unix_now_secs();
        if !self.blocklist_is_stale(now_secs) {
            return false;
        }
        let should_log = self
            .last_blocklist_stale_log
            .is_none_or(|t| now.duration_since(t) >= Duration::from_secs(60));
        if should_log {
            self.last_blocklist_stale_log = Some(now);
            let issued_at = self.latest_blocklist.as_ref().map_or(0, |l| l.issued_at);
            let peer_prefix = if raw.first() == Some(&HS_MSG_INIT) && raw.len() >= 38 {
                hex::encode(&raw[6..10])
            } else {
                "unknown".to_string()
            };
            tracing::warn!(
                peer = %peer_prefix,
                blocklist_issued_at = issued_at,
                max_blocklist_age_secs = self.max_blocklist_age.as_secs(),
                "refusing new handshake: latest blocklist is stale"
            );
            if let Some(log) = self.event_log.as_mut() {
                log.log(
                    "blocklist_stale_handshake_refused",
                    serde_json::json!({
                        "peer": peer_prefix,
                        "blocklist_issued_at": issued_at,
                        "max_blocklist_age_secs": self.max_blocklist_age.as_secs(),
                    }),
                );
            }
        }
        true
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

        // Fail closed on a stale blocklist, before cookie challenges or
        // dynamic peer admission (see `refuse_for_stale_blocklist`).
        if self.refuse_for_stale_blocklist(&raw, now) {
            return;
        }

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

        let Some((node_id, preverified_outcome)) = self.resolve_handshake_peer(&raw, Some(src))
        else {
            return;
        };
        if self.is_revoked(&node_id) {
            return;
        }

        let outcome = match preverified_outcome {
            Some(outcome) => outcome,
            None => {
                let Some(peer) = self.peers.get_mut(&node_id) else {
                    return;
                };
                peer.engine.handle_reassembled_handshake_at(
                    &raw,
                    Some(crate::util::unix_now_nanos()),
                    &mut OsRng,
                )
            }
        };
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
            crate::util::unix_now_nanos(),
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
    ) -> Option<(NodeId, Option<zeroweft_core::ReceiveOutcome>)> {
        // Relay-path handshakes reach here without `handle_handshake_chunk`;
        // apply the same stale-blocklist refusal before dynamic admission.
        if self.refuse_for_stale_blocklist(raw, Instant::now()) {
            return None;
        }
        match raw.first().copied() {
            Some(HS_MSG_INIT) if raw.len() >= 38 => {
                let node_id: NodeId = raw[6..38].try_into().ok()?;
                if self.peers.get(&node_id).is_some() {
                    return Some((node_id, None));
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
                        if claimed.claimant != node_id {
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
                    let probe_out = probe.handle_reassembled_handshake_at(
                        raw,
                        Some(crate::util::unix_now_nanos()),
                        &mut OsRng,
                    );
                    if !matches!(probe_out.event, ReceiveEvent::HandshakeComplete { .. }) {
                        return None;
                    }
                    if self.peers.add_dynamic(node_id, src) {
                        // Reuse the verified SessionEngine and outcome instead of running
                        // ML-KEM-768 encapsulation a second time.
                        if let Some(peer) = self.peers.get_mut(&node_id) {
                            peer.engine = probe;
                        }
                        if let Some(id) = delegation_id {
                            // Local-only record: the claimant is the peer and
                            // we do not hold its private key, so we cannot
                            // sign/gossip a ZWCLAIM2 for it. This blocks a
                            // second claimant here; the claimant's own node
                            // self-signs and gossips the signed claim.
                            self.record_local_enroll_claim(id, node_id);
                            self.admitted_delegations.insert(node_id, id);
                        }
                        tracing::info!(peer = %short_node_id(&node_id), "admitted peer via NodeCert");
                        if let Some(log) = self.event_log.as_mut() {
                            log.log(
                                "cert_admitted",
                                serde_json::json!({"peer": short_node_id(&node_id)}),
                            );
                        }
                        return Some((node_id, Some(probe_out)));
                    }
                }
                None
            }
            Some(HS_MSG_RESP) if raw.len() >= 9 => {
                let receiver_index = u32::from_be_bytes([raw[5], raw[6], raw[7], raw[8]]);
                self.peers
                    .node_id_by_index(receiver_index)
                    .map(|id| (id, None))
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer::PeerSpec;
    use crate::tunnel::{is_blocklist_stale, TunnelConfig, DEFAULT_MAX_BLOCKLIST_AGE};
    use ipnet::IpNet;
    use std::net::IpAddr;
    use tokio::net::UdpSocket;
    use zeroweft_core::{derive_node_ipv4, Identity, SignedBlocklist};
    use zeroweft_tun::MockTun;

    #[test]
    fn blocklist_staleness_rules() {
        let max = DEFAULT_MAX_BLOCKLIST_AGE;
        assert_eq!(max, Duration::from_secs(604_800));
        // Older than the limit: stale. Exactly at the limit: still fresh.
        assert!(is_blocklist_stale(1_000, 1_000 + 604_801, max));
        assert!(!is_blocklist_stale(1_000, 1_000 + 604_800, max));
        // Future issued_at (clock skew) never kills handshakes.
        assert!(!is_blocklist_stale(2_000_000, 1_000, max));
        // Zero disables the check entirely.
        assert!(!is_blocklist_stale(0, u64::MAX / 2, Duration::ZERO));
    }

    async fn tunnel_with_blocklist(
        issued_at: u64,
        max_age: Duration,
    ) -> (Tunnel<MockTun>, Identity, SocketAddr) {
        let local = Identity::generate(&mut OsRng);
        let admin = Identity::generate(&mut OsRng);
        let peer = Identity::generate(&mut OsRng);
        let peer_addr: SocketAddr = "127.0.0.1:41999".parse().unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tun, _handle) = MockTun::pair(4);
        let mut cfg = TunnelConfig::new(
            local.clone(),
            vec![PeerSpec {
                node_id: peer.node_id(),
                x25519_public: peer.x25519_public(),
                allowed_ips: vec![IpNet::from(IpAddr::V4(derive_node_ipv4(&peer.node_id())))],
                endpoint: Some(peer_addr),
                allowed_subnets: Vec::new(),
                acl_rules: Vec::new(),
            }],
        );
        cfg.admin_pubkey = Some(admin.node_id());
        cfg.blocklist = Some(SignedBlocklist::sign(&admin, 1, issued_at, Vec::new()));
        cfg.max_blocklist_age = max_age;
        (Tunnel::new(tun, sock, cfg), peer, peer_addr)
    }

    async fn feed_hs_init(tunnel: &mut Tunnel<MockTun>, peer: &Identity, src: SocketAddr) {
        let mut engine = zeroweft_core::SessionEngine::new(
            peer.clone(),
            zeroweft_core::PeerConfig {
                node_id: tunnel.identity.node_id(),
                x25519_public: tunnel.identity.x25519_public(),
            },
        );
        let chunks = engine.initiate_handshake(crate::util::unix_now_nanos(), &mut OsRng);
        for chunk in chunks {
            tunnel
                .handle_handshake_chunk(&chunk, src, Instant::now(), 1_000)
                .await;
        }
    }

    #[tokio::test]
    async fn stale_blocklist_refuses_new_handshake_but_disabled_limit_allows() {
        let now = crate::util::unix_now_secs();

        // Blocklist issued 8 days ago with the default 7-day limit: refused.
        let (mut tunnel, peer, addr) =
            tunnel_with_blocklist(now - 8 * 86_400, DEFAULT_MAX_BLOCKLIST_AGE).await;
        feed_hs_init(&mut tunnel, &peer, addr).await;
        assert!(!tunnel.is_peer_established(&peer.node_id()));

        // Same stale blocklist with the check disabled (0): allowed.
        let (mut tunnel, peer, addr) =
            tunnel_with_blocklist(now - 8 * 86_400, Duration::ZERO).await;
        feed_hs_init(&mut tunnel, &peer, addr).await;
        assert!(tunnel.is_peer_established(&peer.node_id()));

        // Future-dated blocklist (clock skew): allowed.
        let (mut tunnel, peer, addr) =
            tunnel_with_blocklist(now + 86_400, DEFAULT_MAX_BLOCKLIST_AGE).await;
        feed_hs_init(&mut tunnel, &peer, addr).await;
        assert!(tunnel.is_peer_established(&peer.node_id()));
    }
}
