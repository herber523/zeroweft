//! In-band encrypted gossip for `SignedBlocklist`, signed roster pages,
//! `ZWEPOCH1` epoch key rotation, and first-claim-wins signed `ZWCLAIM2`
//! enrollment claims.
//!
//! A `ZWCLAIM2` payload is `magic(8) || delegation_id(16) || claimant(32) ||
//! timestamp_be(8) || Ed25519 signature(64)`, signed by the claimant itself
//! over `"zeroweft-v1-enroll-claim" || delegation_id || claimant ||
//! timestamp_be` (see [`crate::cache::EnrollClaim`]). The legacy unsigned
//! `ZWCLAIM1` format is rejected without recording anything: it let any
//! established peer forge a claim naming any claimant, burning a delegation
//! ID or revoking a peer admitted under it. Claims recorded locally at
//! admission time (where the admitting node does not hold the claimant's
//! key) are unsigned, local-only, and never gossiped; the claimant's own
//! node self-signs and gossips its claim from `gossip_enroll_claims` when it
//! holds the delegation.

use std::time::{Duration, Instant};

use zeroweft_core::{
    encode_roster_meta_gossip, encode_roster_page_gossip, NodeId, SignedEpochKey,
    EPOCH_GOSSIP_MAGIC, ROSTER_META_GOSSIP_MAGIC, ROSTER_PAGE_GOSSIP_MAGIC,
};
use zeroweft_tun::AsyncTun;

use crate::cache::{EnrollClaim, ENROLL_CLAIM_MAGIC, MAX_ENROLL_CLAIMS};
use crate::discovery::Discovery;
use crate::util::short_node_id;

use super::{send_udp, Tunnel};

/// Per-sender enrollment-claim rate limit: at most this many *new or
/// conflicting* claims per [`CLAIM_RATE_WINDOW`]. Already-known duplicates
/// are exempt (dropped before accounting), so repeated bulk re-gossip of up
/// to [`MAX_ENROLL_CLAIMS`] stored claims still converges over successive
/// handshakes instead of starving on its own duplicates. The limit bounds
/// signature-verification CPU and FIFO-eviction churn of the claim store by
/// a single established-but-hostile peer.
pub(super) const MAX_CLAIMS_PER_SENDER_PER_WINDOW: u32 = 16;
pub(super) const CLAIM_RATE_WINDOW: Duration = Duration::from_secs(60);
const MAX_CLAIM_RATE_SENDERS: usize = 512;
/// Re-sign our own claim when the stored copy is older than this, keeping it
/// well inside the gossip acceptance age bound.
const OWN_CLAIM_REFRESH_AGE_SECS: u64 = 86_400;

impl<T: AsyncTun + 'static, D: Discovery + 'static> Tunnel<T, D> {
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
                if let Err(e) = relay.send(node_id, &frame).await {
                    tracing::warn!(peer = %short_node_id(&node_id), error = %e, "relay gossip send failed");
                }
            }
        }
    }

    /// Gossips the latest verified epoch key (`ZWEPOCH1`) to all established
    /// non-revoked peers. The payload carries the new `network_secret`, so
    /// revoked peers must never receive it; it only travels inside
    /// established encrypted sessions. Recipients still need to update
    /// their config and restart before discovery switches to the new secret.
    pub async fn gossip_epoch_key(&mut self) {
        let Some(ref epoch_key) = self.latest_epoch_key.clone() else {
            return;
        };
        let payload = epoch_key.encode_gossip();
        let ids = self.peers.peer_ids();
        let mut udp_out = Vec::new();
        let mut relay_out = Vec::new();
        for node_id in ids {
            if self.is_revoked(&node_id) {
                continue;
            }
            if let Some(peer) = self.peers.get_mut(&node_id) {
                if let Ok(frame) = peer.engine.encrypt_gossip_payload(&payload) {
                    if let Some(ep) = peer.endpoint {
                        udp_out.push((ep, frame));
                    } else if self.relay.is_some() {
                        relay_out.push((node_id, frame));
                    }
                }
            }
        }
        for (ep, frame) in udp_out {
            let _ = send_udp(&self.socket, &frame, ep).await;
        }
        if let Some(ref relay) = self.relay {
            for (node_id, frame) in relay_out {
                if let Err(e) = relay.send(node_id, &frame).await {
                    tracing::warn!(peer = %short_node_id(&node_id), error = %e, "relay gossip send failed");
                }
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
                if let Err(e) = relay.send(node_id, &frame).await {
                    tracing::warn!(peer = %short_node_id(&node_id), error = %e, "relay gossip send failed");
                }
            }
        }
    }

    /// Records a claim under first-claim-wins. A signed claim from the same
    /// claimant upgrades a local-only record (making it gossipable) or
    /// refreshes an older signed one; any other claim for an already-claimed
    /// delegation is ignored here (conflict handling lives in the gossip
    /// handler). Callers must have verified signed claims already.
    pub(super) fn record_enroll_claim(&mut self, claim: EnrollClaim) {
        let id = claim.delegation_id;
        if let Some(existing) = self.enroll_claims.get_mut(&id) {
            let upgrade = existing.claimant == claim.claimant
                && claim.is_signed()
                && (!existing.is_signed() || claim.timestamp > existing.timestamp);
            if !upgrade {
                return;
            }
            *existing = claim.clone();
        } else {
            if self.enroll_claims.len() >= MAX_ENROLL_CLAIMS {
                if let Some(oldest) = self.enroll_claim_order.pop_front() {
                    self.enroll_claims.remove(&oldest);
                }
            }
            self.enroll_claims.insert(id, claim.clone());
            self.enroll_claim_order.push_back(id);
        }
        if self.endpoint_cache.record_enroll_claim(claim) {
            self.save_endpoint_cache_async();
        }
    }

    /// Records an unsigned local-only claim at admission time. The claimant
    /// is the admitted peer and we do not hold its private key, so this can
    /// never be signed or gossiped by us; it only blocks a second claimant
    /// on this node (including across restarts, via the cache). The
    /// claimant's own node gossips the signed `ZWCLAIM2` form.
    pub(super) fn record_local_enroll_claim(&mut self, id: [u8; 16], claimant: NodeId) {
        self.record_enroll_claim(EnrollClaim::local(id, claimant));
    }

    /// Per-sender claim rate limit (see [`MAX_CLAIMS_PER_SENDER_PER_WINDOW`]).
    fn allow_claim_from(&mut self, sender: NodeId, now: Instant) -> bool {
        if !self.claim_rates.contains_key(&sender)
            && self.claim_rates.len() >= MAX_CLAIM_RATE_SENDERS
        {
            self.claim_rates
                .retain(|_, (start, _)| now.duration_since(*start) < CLAIM_RATE_WINDOW);
            if self.claim_rates.len() >= MAX_CLAIM_RATE_SENDERS {
                if let Some(evict) = self.claim_rates.keys().next().copied() {
                    self.claim_rates.remove(&evict);
                }
            }
        }
        let entry = self.claim_rates.entry(sender).or_insert((now, 0));
        if now.duration_since(entry.0) >= CLAIM_RATE_WINDOW {
            *entry = (now, 1);
            return true;
        }
        if entry.1 >= MAX_CLAIMS_PER_SENDER_PER_WINDOW {
            return false;
        }
        entry.1 += 1;
        true
    }

    /// Handles a `ZWCLAIM2` payload: duplicate suppression, per-sender rate
    /// limit, signature + timestamp-window verification, then
    /// first-claim-wins recording / conflict revocation.
    fn handle_enroll_claim(&mut self, sender_node_id: NodeId, bytes: &[u8]) {
        let Some(claim) = EnrollClaim::decode_gossip(bytes) else {
            return;
        };
        // Exact duplicate of a stored signed claim: drop before rate
        // accounting so bulk re-gossip converges (see rate-limit docs).
        if let Some(existing) = self.enroll_claims.get(&claim.delegation_id) {
            if existing.claimant == claim.claimant && existing.is_signed() {
                return;
            }
        }
        if !self.allow_claim_from(sender_node_id, Instant::now()) {
            return;
        }
        // Forged claims (signature not by the named claimant) and claims
        // outside the timestamp window are rejected without recording.
        if !claim.verify_at(crate::util::unix_now_secs()) {
            return;
        }
        match self.enroll_claims.get(&claim.delegation_id) {
            None => self.record_enroll_claim(claim),
            Some(existing) if existing.claimant == claim.claimant => {
                // Upgrades a local-only record / refreshes the signed copy.
                self.record_enroll_claim(claim);
            }
            Some(_) => {
                // First claim wins; only revoke if the peer was admitted
                // under this delegation. The conflicting claim is verified
                // genuine above, so the claimant really did claim a
                // delegation someone else claimed first.
                if self.admitted_delegations.get(&claim.claimant) == Some(&claim.delegation_id) {
                    self.peers.revoke_peer(claim.claimant);
                    self.rebuild_tx_fast_table();
                }
            }
        }
    }

    pub(super) async fn handle_gossip_payload(&mut self, sender_node_id: NodeId, bytes: &[u8]) {
        if bytes.starts_with(EPOCH_GOSSIP_MAGIC) {
            // Admin-signed epoch rotation: verify + monotonic epoch check in
            // `apply_epoch_key`; only forward when newly accepted so replays
            // and echoes die out. Discovery switches only after the operator
            // updates config (`zw epoch apply`) and restarts the node.
            if let Ok(epoch_key) = SignedEpochKey::decode_gossip(bytes) {
                if self.apply_epoch_key(&epoch_key).is_ok() {
                    self.gossip_epoch_key().await;
                }
            }
        } else if bytes.starts_with(b"ZWCLAIM1") {
            // Legacy unsigned claims are rejected outright and never
            // recorded: they are trivially forgeable (see module docs).
            // Genuine claimants re-gossip as signed ZWCLAIM2.
        } else if bytes.starts_with(ENROLL_CLAIM_MAGIC) {
            self.handle_enroll_claim(sender_node_id, bytes);
        } else if bytes.starts_with(ROSTER_META_GOSSIP_MAGIC)
            || bytes.starts_with(ROSTER_PAGE_GOSSIP_MAGIC)
        {
            let reasm = self
                .roster_gossip_reassemblers
                .entry(sender_node_id)
                .or_default();
            if let Some((meta, pages)) = reasm.insert(bytes) {
                let now_secs = crate::util::unix_now_secs();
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
                    self.rebuild_tx_fast_table();
                    if let Some(ref mut rm) = self.route_manager {
                        rm.sync(&self.peers.all_accepted_routes());
                    }
                    self.endpoint_cache.set_last_roster_version(meta.version);
                    self.save_endpoint_cache_async();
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

    pub(super) async fn gossip_enroll_claims(&mut self) {
        // If we joined via a delegation, we are the claimant: self-sign our
        // claim (refreshing it daily) so it can propagate. Admitting nodes
        // only hold an unsigned local record of us and cannot do this. If a
        // different claimant already holds first claim locally, we lost the
        // race and do not broadcast a conflicting claim.
        if let Some(delegation_id) = self.delegation.as_ref().map(|d| d.id) {
            let now = crate::util::unix_now_secs();
            let needs_sign = match self.enroll_claims.get(&delegation_id) {
                None => true,
                Some(existing) if existing.claimant == self.identity.node_id() => {
                    !existing.is_signed()
                        || existing
                            .timestamp
                            .is_some_and(|ts| now.saturating_sub(ts) > OWN_CLAIM_REFRESH_AGE_SECS)
                }
                Some(_) => false,
            };
            if needs_sign {
                let own = EnrollClaim::sign(&self.identity, delegation_id, now);
                self.record_enroll_claim(own);
            }
        }
        // Only signed claims are gossipable; local-only records stay local.
        let payloads: Vec<Vec<u8>> = self
            .enroll_claims
            .values()
            .filter_map(|claim| claim.encode_gossip())
            .collect();
        if payloads.is_empty() {
            return;
        }
        let mut udp_out = Vec::new();
        let mut relay_out = Vec::new();
        for peer_id in self.peers.peer_ids() {
            if self.is_revoked(&peer_id) {
                continue;
            }
            if let Some(peer) = self.peers.get_mut(&peer_id) {
                for payload in &payloads {
                    if let Ok(frame) = peer.engine.encrypt_gossip_payload(payload) {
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
                if let Err(e) = relay.send(peer_id, &frame).await {
                    tracing::warn!(peer = %short_node_id(&peer_id), error = %e, "relay gossip send failed");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::TunnelConfig;
    use rand_core::OsRng;
    use tokio::net::UdpSocket;
    use zeroweft_core::Identity;
    use zeroweft_tun::MockTun;

    #[tokio::test]
    async fn zw_epoch_gossip_applies_only_newer_admin_signed_keys() {
        let local = Identity::generate(&mut OsRng);
        let admin = Identity::generate(&mut OsRng);
        let impostor = Identity::generate(&mut OsRng);
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tun, _handle) = MockTun::pair(4);
        let mut cfg = TunnelConfig::new(local, vec![]);
        cfg.admin_pubkey = Some(admin.node_id());
        let mut tunnel = Tunnel::new(tun, sock, cfg);
        tunnel.note_current_network_epoch(1);

        // Epoch equal to the config floor is a replay/rollback: rejected.
        let replay = SignedEpochKey::sign(&admin, 1, [0x01u8; 32], 100);
        tunnel
            .handle_gossip_payload(admin.node_id(), &replay.encode_gossip())
            .await;
        assert!(tunnel.latest_epoch_key().is_none());

        // Newer admin-signed epoch is stored.
        let epoch2 = SignedEpochKey::sign(&admin, 2, [0x02u8; 32], 200);
        tunnel
            .handle_gossip_payload(admin.node_id(), &epoch2.encode_gossip())
            .await;
        assert_eq!(tunnel.latest_epoch_key().map(|k| k.epoch), Some(2));
        assert_eq!(tunnel.latest_epoch_key().map(|k| k.key), Some([0x02u8; 32]));

        // Same-epoch replacement and wrong-signer bundles are rejected.
        let epoch2_alt = SignedEpochKey::sign(&admin, 2, [0x03u8; 32], 300);
        tunnel
            .handle_gossip_payload(admin.node_id(), &epoch2_alt.encode_gossip())
            .await;
        assert_eq!(tunnel.latest_epoch_key().map(|k| k.key), Some([0x02u8; 32]));

        let forged = SignedEpochKey::sign(&impostor, 3, [0x04u8; 32], 400);
        tunnel
            .handle_gossip_payload(impostor.node_id(), &forged.encode_gossip())
            .await;
        assert_eq!(tunnel.latest_epoch_key().map(|k| k.epoch), Some(2));
    }
}
