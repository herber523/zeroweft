//! In-band encrypted gossip for `SignedBlocklist`, signed roster pages,
//! and first-claim-wins `ZWCLAIM1` enrollment claims.

use std::time::{SystemTime, UNIX_EPOCH};

use zeroweft_core::{
    encode_roster_meta_gossip, encode_roster_page_gossip, NodeId, ROSTER_META_GOSSIP_MAGIC,
    ROSTER_PAGE_GOSSIP_MAGIC,
};
use zeroweft_tun::AsyncTun;

use crate::cache::MAX_ENROLL_CLAIMS;
use crate::discovery::Discovery;

use super::{send_udp, Tunnel};

impl<T: AsyncTun, D: Discovery> Tunnel<T, D> {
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

    pub(super) fn record_enroll_claim(&mut self, id: [u8; 16], claimant: NodeId) {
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

    pub(super) async fn handle_gossip_payload(&mut self, sender_node_id: NodeId, bytes: &[u8]) {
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

    pub(super) async fn gossip_enroll_claims(&mut self) {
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
}
