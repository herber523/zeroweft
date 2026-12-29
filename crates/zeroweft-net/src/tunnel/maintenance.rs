//! Periodic maintenance: relay reconnect, UPnP renewal, stale self-heal,
//! STUN recovery, discovery publish/lookup, keepalive, rekey, and ICE direct upgrade.

use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand_core::OsRng;
use zeroweft_core::NodeId;
use zeroweft_tun::AsyncTun;

use crate::candidates::{collect_host_candidates, merge_candidates, MAX_HOST_CANDIDATES};
use crate::discovery::{Discovery, PeerAnnouncement};
use crate::relay::RelayClient;
use crate::stun::{discover_reflexive_addr, stun_servers_from_env, DEFAULT_STUN_TIMEOUT};
use crate::upnp::{try_upnp_port_mapping, DEFAULT_UPNP_TIMEOUT};

use super::{
    is_announcement_fresh, lookup_backoff_for_failures, probe_targets, send_udp, unix_now_ns,
    Tunnel, COOKIE_TTL, DEFAULT_UPNP_RENEWAL_INTERVAL,
};

const RELAY_STUN_RETRY_INTERVAL: Duration = Duration::from_secs(5);
const RELAY_LOOKUP_INTERVAL: Duration = Duration::from_secs(5);
const RELAY_RECONNECT_INTERVAL: Duration = Duration::from_secs(5);

/// Rejects invalid/SSRF-prone candidate endpoints (port 0, unspecified, multicast,
/// broadcast, and loopback unless explicitly allowed for local testing).
pub(super) fn is_allowed_candidate(addr: SocketAddr, allow_loopback: bool) -> bool {
    if addr.port() == 0 {
        return false;
    }
    match addr.ip() {
        std::net::IpAddr::V4(v4) => {
            if v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast() {
                return false;
            }
            if !allow_loopback && v4.is_loopback() {
                return false;
            }
            true
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_allowed_candidate(
                    SocketAddr::new(std::net::IpAddr::V4(v4), addr.port()),
                    allow_loopback,
                );
            }
            if v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            if !allow_loopback && v6.is_loopback() {
                return false;
            }
            true
        }
    }
}

impl<T: AsyncTun, D: Discovery> Tunnel<T, D> {
    pub(super) async fn run_maintenance(&mut self) {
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
        if due_periodic || due_stale_republish || stun_recovered {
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
                let needs_direct = !p.engine.is_established() || on_relay;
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
                    let newer = self
                        .peers
                        .get(&node_id)
                        .is_some_and(|p| p.last_announcement_ts.is_none_or(|t| ann.timestamp > t));
                    if ann.verify(&node_id) && fresh && newer {
                        let filtered_addrs: Vec<SocketAddr> = ann
                            .addrs
                            .into_iter()
                            .filter(|&a| is_allowed_candidate(a, self.allow_loopback_candidates))
                            .collect();
                        if !filtered_addrs.is_empty() {
                            println!(
                                "discovery: lookup {} found {} candidate(s): {:?}",
                                hex::encode(&node_id[..4]),
                                filtered_addrs.len(),
                                filtered_addrs
                            );
                            if let Some(peer) = self.peers.get_mut(&node_id) {
                                peer.candidate_endpoints = filtered_addrs;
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidate_filter_blocks_ssrf_and_invalid_endpoints() {
        assert!(!is_allowed_candidate(
            "0.0.0.0:51877".parse().unwrap(),
            false
        ));
        assert!(!is_allowed_candidate(
            "224.0.0.1:51877".parse().unwrap(),
            false
        ));
        assert!(!is_allowed_candidate(
            "255.255.255.255:51877".parse().unwrap(),
            false
        ));
        assert!(!is_allowed_candidate(
            "203.0.113.10:0".parse().unwrap(),
            true
        ));
        assert!(!is_allowed_candidate(
            "127.0.0.1:51877".parse().unwrap(),
            false
        ));
        assert!(!is_allowed_candidate("[::1]:51877".parse().unwrap(), false));
        assert!(!is_allowed_candidate(
            "[::ffff:127.0.0.1]:51877".parse().unwrap(),
            false
        ));
        assert!(is_allowed_candidate(
            "127.0.0.1:51877".parse().unwrap(),
            true
        ));
        assert!(is_allowed_candidate(
            "203.0.113.10:51877".parse().unwrap(),
            false
        ));
    }
}
