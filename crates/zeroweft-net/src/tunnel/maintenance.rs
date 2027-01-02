//! Periodic maintenance: relay reconnect, UPnP renewal, stale self-heal,
//! STUN recovery, discovery publish/lookup, keepalive, rekey, and ICE direct upgrade.

use crate::util::short_node_id;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use rand_core::OsRng;
use zeroweft_core::NodeId;
use zeroweft_tun::AsyncTun;

use crate::candidates::{collect_host_candidates, merge_candidates, MAX_HOST_CANDIDATES};
use crate::discovery::{Discovery, PeerAnnouncement};
use crate::relay::RelayClient;
use crate::stun::{build_binding_request, stun_servers_from_env};
use crate::upnp::{try_upnp_port_mapping, DEFAULT_UPNP_TIMEOUT};

use super::{
    is_announcement_fresh, lookup_backoff_for_failures, probe_targets, send_udp, MaintEvent,
    Tunnel, COOKIE_TTL, DEFAULT_UPNP_RENEWAL_INTERVAL, MAX_PENDING_STUN, STUN_PROBE_TTL,
};

const RELAY_STUN_RETRY_INTERVAL: Duration = Duration::from_secs(5);
const STUN_LOOKUP_TIMEOUT: Duration = Duration::from_secs(3);
const RELAY_LOOKUP_INTERVAL: Duration = Duration::from_secs(5);
const RELAY_RECONNECT_INTERVAL: Duration = Duration::from_secs(5);
const RELAY_LIST_PUBLISH_INTERVAL: Duration = Duration::from_secs(15 * 60);
const RELAY_LIST_PUBLISH_RETRY_INTERVAL: Duration = Duration::from_secs(60);
const RELAY_LIST_LOOKUP_INTERVAL: Duration = Duration::from_secs(5 * 60);
/// Minimum cooldown between disconnect-triggered `lookup_relay_list` calls.
pub(super) const RELAY_LIST_LOOKUP_COOLDOWN: Duration = Duration::from_secs(60);
/// Per-attempt timeout for connecting to a blind relay so a blackholed URL
/// fails over quickly instead of stalling startup or reconnect.
pub(super) const RELAY_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Minimum interval between path-recovery attempts for a suspect direct path.
const PATH_RECOVERY_INTERVAL: Duration = Duration::from_secs(5);

/// Connects to a blind relay with a hard timeout so blackholed endpoints
/// immediately advance round-robin failover.
pub(super) async fn connect_relay_with_timeout(
    url: &str,
    identity: &zeroweft_core::Identity,
    timeout: Duration,
) -> std::io::Result<RelayClient> {
    tokio::time::timeout(timeout, RelayClient::connect(url, identity))
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("relay connect to {url} timed out after {timeout:?}"),
            )
        })?
}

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

impl<T: AsyncTun + 'static, D: Discovery + 'static> Tunnel<T, D> {
    pub(super) async fn send_stun_probe(&mut self) {
        let now = Instant::now();
        self.pending_stun
            .retain(|_, sent_at| now.duration_since(*sent_at) < STUN_PROBE_TTL);
        if self.pending_stun.len() >= MAX_PENDING_STUN {
            return;
        }
        let tx_id = crate::util::random_bytes::<12>();
        let req = build_binding_request(tx_id);

        let mut sent_any = false;
        for server in stun_servers_from_env() {
            match tokio::time::timeout(STUN_LOOKUP_TIMEOUT, tokio::net::lookup_host(&server)).await
            {
                Ok(Ok(addrs)) => {
                    for addr in addrs.take(2) {
                        if send_udp(&self.socket, &req, addr).await.is_ok() {
                            sent_any = true;
                        }
                    }
                }
                Ok(Err(_)) => {}
                Err(_) => {
                    tracing::debug!(server = %server, "STUN DNS lookup timed out");
                }
            }
        }
        if sent_any {
            self.pending_stun.insert(tx_id, now);
        }
    }

    pub(super) fn spawn_upnp(&mut self, port: u16, now: Instant) {
        if self.upnp_in_flight {
            return;
        }
        self.upnp_in_flight = true;
        self.last_upnp_renewal = Some(now);
        let tx = self.maint_tx.clone();
        tokio::spawn(async move {
            let lease = try_upnp_port_mapping(port, DEFAULT_UPNP_TIMEOUT).await;
            let _ = tx.send(MaintEvent::UpnpMapped { lease }).await;
        });
    }

    pub(super) fn spawn_publish(&mut self, now: Instant) {
        if self.publish_in_flight {
            self.publish_dirty = true;
            return;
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
        self.last_publish = Some(now);
        if addrs.is_empty() {
            return;
        }
        let now_ts = crate::util::unix_now_secs();
        let ts = now_ts.max(self.last_published_ts.saturating_add(1));
        self.last_published_ts = ts;
        let ann = PeerAnnouncement::sign_with_flags(
            &self.identity,
            ts,
            addrs.clone(),
            self.enable_peer_relay,
        );
        let discovery = self.discovery.clone();
        let identity = self.identity.clone();
        let tx = self.maint_tx.clone();
        self.publish_in_flight = true;
        tokio::spawn(async move {
            let ok = discovery.publish(&identity, &ann).await.is_ok();
            let _ = tx
                .send(MaintEvent::Published {
                    ok,
                    count: addrs.len(),
                    addrs,
                })
                .await;
        });
    }

    pub(super) fn spawn_lookup(&mut self, node_id: NodeId, now: Instant) {
        if !self.lookup_in_flight.insert(node_id) {
            return;
        }
        if let Some(peer) = self.peers.get_mut(&node_id) {
            peer.last_discovery_lookup = Some(now);
        }
        let discovery = self.discovery.clone();
        let tx = self.maint_tx.clone();
        tokio::spawn(async move {
            let result = discovery.lookup(&node_id).await;
            let _ = tx.send(MaintEvent::LookupResult { node_id, result }).await;
        });
    }

    pub(super) fn next_relay_url(&mut self) -> Option<String> {
        if self.relay_urls.is_empty() {
            return None;
        }
        let idx = self.relay_index % self.relay_urls.len();
        let url = self.relay_urls[idx].clone();
        self.relay_index = (idx + 1) % self.relay_urls.len();
        Some(url)
    }

    pub(super) fn maybe_sync_relay_list(&mut self, now: Instant, force: bool) {
        let (Some(admin_id), Some(secret)) = (self.admin_pubkey, self.network_secret) else {
            return;
        };
        if admin_id == self.identity.node_id() {
            // Do NOT auto-publish empty `count = 0` from `zw up`.
            // Intentional retirement must go through explicit `zw relay publish --retire`.
            if self.relay_urls.is_empty() || self.relay_list_publish_in_flight {
                return;
            }
            // Before an admin with no cached seq publishes seq=1, observe any
            // higher live seq already on DHT/Nostr (e.g. pre-PR #62 wall-clock
            // seq or another admin host's publish).
            if !self.relay_list_initial_lookup_done {
                if self.relay_list_lookup_in_flight {
                    return;
                }
                self.relay_list_lookup_in_flight = true;
                self.last_relay_list_lookup = Some(now);
                let discovery = self.discovery.clone();
                let tx = self.maint_tx.clone();
                tokio::spawn(async move {
                    let blobs = discovery
                        .lookup_relay_list(&admin_id)
                        .await
                        .unwrap_or_default();
                    let _ = tx.send(MaintEvent::RelayListFound { blobs }).await;
                });
                return;
            }
            let due = force
                || match self.relay_list_publish_retry_at {
                    Some(retry_at) => now >= retry_at,
                    None => self
                        .last_relay_list_publish
                        .is_none_or(|t| now.duration_since(t) >= RELAY_LIST_PUBLISH_INTERVAL),
                };
            if !due {
                return;
            }
            let now_secs = crate::util::unix_now_secs();
            // Monotonic counter decoupled from wall clock (starts at 1).
            let seq = self.relay_list_seq.saturating_add(1);
            let relay_urls = self.relay_urls.clone();
            let Ok(list) = zeroweft_core::SignedRelayList::sign(
                &self.identity,
                seq,
                now_secs,
                relay_urls.clone(),
            ) else {
                return;
            };
            let Ok(sealed) = zeroweft_core::seal_relay_list(&list, &secret) else {
                return;
            };
            self.relay_list_publish_in_flight = true;
            let discovery = self.discovery.clone();
            let identity = self.identity.clone();
            let tx = self.maint_tx.clone();
            tokio::spawn(async move {
                let res = discovery.publish_relay_list(&identity, &sealed, seq).await;
                let (ok, err) = match res {
                    Ok(()) => (true, None),
                    Err(e) => (false, Some(e.to_string())),
                };
                let _ = tx
                    .send(MaintEvent::RelayListPublished {
                        ok,
                        seq,
                        relay_urls,
                        err,
                    })
                    .await;
            });
        } else {
            // Member auto-discover: fetch candidate ZWRL1 blobs from discovery backends.
            // Disconnect-triggered lookups (`force = true`) remain rate-limited by
            // `RELAY_LIST_LOOKUP_COOLDOWN` to prevent lookup storms during total outages.
            if self.relay_list_lookup_in_flight {
                return;
            }
            let min_interval = if force {
                RELAY_LIST_LOOKUP_COOLDOWN
            } else {
                RELAY_LIST_LOOKUP_INTERVAL
            };
            let due = self
                .last_relay_list_lookup
                .is_none_or(|t| now.duration_since(t) >= min_interval);
            if !due {
                return;
            }
            self.relay_list_lookup_in_flight = true;
            self.last_relay_list_lookup = Some(now);
            let discovery = self.discovery.clone();
            let tx = self.maint_tx.clone();
            tokio::spawn(async move {
                let blobs = discovery
                    .lookup_relay_list(&admin_id)
                    .await
                    .unwrap_or_default();
                let _ = tx.send(MaintEvent::RelayListFound { blobs }).await;
            });
        }
    }

    pub(super) fn spawn_relay_connect(&mut self, now: Instant) {
        if self.relay_connect_in_flight {
            return;
        }
        let Some(url) = self.next_relay_url() else {
            return;
        };
        self.relay_connect_in_flight = true;
        self.last_relay_reconnect = Some(now);
        let identity = self.identity.clone();
        let tx = self.maint_tx.clone();
        tokio::spawn(async move {
            let client = connect_relay_with_timeout(&url, &identity, RELAY_CONNECT_TIMEOUT)
                .await
                .ok();
            let _ = tx.send(MaintEvent::RelayConnected { client, url }).await;
        });
    }

    pub(super) async fn handle_maint_event(&mut self, event: MaintEvent) {
        match event {
            MaintEvent::RelayConnected { client, url } => {
                self.relay_connect_in_flight = false;
                if let Some(c) = client {
                    if self.relay.is_none() {
                        tracing::info!(relay = %url, "reconnected to blind relay");
                        self.relay = Some(c);
                        self.active_relay_url = Some(url);
                    }
                } else {
                    self.active_relay_url = None;
                    // On relay failure, also opportunistically refresh discovered relay list.
                    self.maybe_sync_relay_list(Instant::now(), true);
                }
            }
            MaintEvent::RelayListPublished {
                ok,
                seq,
                relay_urls,
                err,
            } => {
                self.relay_list_publish_in_flight = false;
                let now = Instant::now();
                if ok {
                    self.last_relay_list_publish = Some(now);
                    self.relay_list_publish_retry_at = None;
                    self.relay_list_seq = self.relay_list_seq.max(seq);
                    if let (Some(ref cache_path), Some(admin_id), Some(secret)) = (
                        &self.relay_cache_path,
                        self.admin_pubkey,
                        self.network_secret,
                    ) {
                        let scope_id = crate::cache::relay_cache_scope_id(&admin_id, &secret);
                        let cache = crate::cache::RelayListCache {
                            scope_id,
                            seq: self.relay_list_seq,
                            relay_urls,
                        };
                        if let Err(e) = cache.save(cache_path) {
                            tracing::warn!(path = %cache_path.display(), error = %e, "failed to persist admin relay list cache");
                        }
                    }
                } else {
                    self.relay_list_publish_retry_at =
                        Some(now + RELAY_LIST_PUBLISH_RETRY_INTERVAL);
                    tracing::warn!(
                        seq,
                        error = %err.unwrap_or_else(|| "unknown error".to_string()),
                        "failed to publish ZWRL1 relay list to all discovery backends"
                    );
                }
            }
            MaintEvent::RelayListFound { blobs } => {
                self.relay_list_lookup_in_flight = false;
                let (Some(admin_id), Some(secret)) = (self.admin_pubkey, self.network_secret)
                else {
                    return;
                };
                let now_secs = crate::util::unix_now_secs();
                if admin_id == self.identity.node_id() {
                    self.relay_list_initial_lookup_done = true;
                    if let Some(max_seq) = blobs
                        .iter()
                        .filter_map(|b| {
                            zeroweft_core::open_relay_list_at(b, &secret, &admin_id, now_secs).ok()
                        })
                        .map(|list| list.seq)
                        .max()
                    {
                        self.relay_list_seq = self.relay_list_seq.max(max_seq);
                    }
                    return;
                }
                let best = blobs
                    .iter()
                    .filter_map(|b| {
                        zeroweft_core::open_relay_list_at(b, &secret, &admin_id, now_secs).ok()
                    })
                    .filter(|list| list.seq > self.relay_list_seq)
                    .max_by_key(|list| list.seq);
                if let Some(list) = best {
                    tracing::info!(
                        seq = list.seq,
                        count = list.relay_urls.len(),
                        "applied signed ZWRL1 relay list update"
                    );
                    let active_removed = self
                        .active_relay_url
                        .as_ref()
                        .is_some_and(|u| !list.relay_urls.contains(u));
                    self.relay_list_seq = list.seq;
                    self.relay_urls = list.relay_urls.clone();
                    self.relay_index = 0;
                    if let Some(ref cache_path) = self.relay_cache_path {
                        let scope_id = crate::cache::relay_cache_scope_id(&admin_id, &secret);
                        let cache = crate::cache::RelayListCache {
                            scope_id,
                            seq: list.seq,
                            relay_urls: list.relay_urls,
                        };
                        if let Err(e) = cache.save(cache_path) {
                            tracing::warn!(path = %cache_path.display(), error = %e, "failed to persist relay list cache");
                        }
                    }
                    if active_removed {
                        self.relay = None;
                        self.active_relay_url = None;
                        self.last_relay_reconnect = None;
                    }
                }
            }
            MaintEvent::Published { ok, count, addrs } => {
                self.publish_in_flight = false;
                if ok {
                    println!("discovery: published {count} candidate(s): {addrs:?}");
                }
                if self.publish_dirty {
                    self.publish_dirty = false;
                    self.spawn_publish(Instant::now());
                }
            }
            MaintEvent::UpnpMapped { lease } => {
                self.upnp_in_flight = false;
                if let Some(lease) = lease {
                    println!("upnp: mapped external endpoint {}", lease.external_addr);
                    let changed = self.upnp_addr != Some(lease.external_addr);
                    self.upnp_addr = Some(lease.external_addr);
                    self.upnp_lease = Some(lease);
                    if changed {
                        self.spawn_publish(Instant::now());
                    }
                }
            }
            MaintEvent::LookupResult { node_id, result } => {
                self.lookup_in_flight.remove(&node_id);
                if self.is_revoked(&node_id) {
                    return;
                }
                let now_secs = crate::util::unix_now_secs();
                let mut accepted = false;
                if let Ok(Some(ann)) = result {
                    let fresh = is_announcement_fresh(
                        ann.timestamp,
                        now_secs,
                        self.max_announcement_age.as_secs(),
                    );
                    let newer = self.peers.get(&node_id).is_some_and(|p| {
                        p.last_announcement_ts.is_none_or(|t| ann.timestamp > t)
                            // While the path is suspect (or after stale teardown
                            // cleared all candidates), also accept a signed
                            // announcement with the same timestamp if it carries
                            // different candidates (peer republished within the
                            // same second its address changed).
                            || ((p.path_suspect_since.is_some()
                                || (p.endpoint.is_none() && p.candidate_endpoints.is_empty()))
                                && p.last_announcement_ts == Some(ann.timestamp)
                                && ann.addrs != p.candidate_endpoints
                                && !ann.addrs.is_empty())
                    });
                    if ann.verify(&node_id) && fresh && newer {
                        let can_relay = ann.can_relay;
                        let filtered_addrs: Vec<SocketAddr> = ann
                            .addrs
                            .into_iter()
                            .filter(|&a| is_allowed_candidate(a, self.allow_loopback_candidates))
                            .collect();
                        if !filtered_addrs.is_empty() {
                            println!(
                                "discovery: lookup {} found {} candidate(s): {:?} (can_relay={})",
                                short_node_id(&node_id),
                                filtered_addrs.len(),
                                filtered_addrs,
                                can_relay
                            );
                            let count = filtered_addrs.len();
                            if let Some(peer) = self.peers.get_mut(&node_id) {
                                peer.candidate_endpoints = filtered_addrs;
                                peer.last_announcement_ts = Some(ann.timestamp);
                                peer.can_relay = can_relay;
                                peer.lookup_failures = 0;
                            }
                            if let Some(log) = self.event_log.as_mut() {
                                log.log(
                                    "discovery_ok",
                                    serde_json::json!({"peer": short_node_id(&node_id), "candidates": count}),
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
                            serde_json::json!({"peer": short_node_id(&node_id)}),
                        );
                    }
                    if let Some(peer) = self.peers.get_mut(&node_id) {
                        peer.lookup_failures = peer.lookup_failures.saturating_add(1);
                    }
                }
            }
        }
    }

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

        // Periodic ZWRL1 relay-list publish (admin) or discovery lookup (member).
        self.maybe_sync_relay_list(now, false);

        // Reconnect dropped WebSocket relay after a 5s cooldown without blocking the loop.
        if self.relay.is_none()
            && !self.relay_connect_in_flight
            && self
                .last_relay_reconnect
                .is_none_or(|t| now.duration_since(t) >= RELAY_RECONNECT_INTERVAL)
        {
            self.spawn_relay_connect(now);
        }

        // Renew active UPnP IGD port mapping every 1800s (half of the 3600s lease).
        if self.upnp_lease.is_some()
            && !self.upnp_in_flight
            && self
                .last_upnp_renewal
                .is_none_or(|t| now.duration_since(t) >= DEFAULT_UPNP_RENEWAL_INTERVAL)
        {
            if let Ok(local) = self.socket.local_addr() {
                self.spawn_upnp(local.port(), now);
            }
        }

        let ids = self.peers.peer_ids();
        let started_at = self.started_at;
        let mut stale_detected = false;
        let mut suspect_detected = false;
        let mut tx_table_dirty = false;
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
                p.effective_last_rx(started_at)
                    .is_some_and(|t| now.duration_since(t) > self.stale_peer_timeout)
            });
            if is_stale {
                println!(
                    "peer {} stale; re-probing STUN and re-running discovery",
                    short_node_id(&node_id)
                );
                if let Some(log) = self.event_log.as_mut() {
                    log.log(
                        "peer_stale",
                        serde_json::json!({"peer": short_node_id(&node_id)}),
                    );
                }
                self.peers.revoke_peer(node_id);
                self.rebuild_tx_fast_table();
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
                    p.effective_last_rx(started_at),
                    p.effective_last_tx(self.started_at),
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
                        short_node_id(&node_id)
                    );
                    if let Some(log) = self.event_log.as_mut() {
                        log.log(
                            "peer_path_suspect",
                            serde_json::json!({"peer": short_node_id(&node_id)}),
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

        // If any established peer has no direct UDP endpoint (relayed or relay just died)
        // and STUN failed earlier (e.g. UDP was blocked at startup), retry STUN every 5s and
        // immediately republish on success so both sides can punch to direct UDP.
        let any_relayed = ids.iter().any(|id| {
            !self.is_revoked(id)
                && self
                    .peers
                    .get(id)
                    .is_some_and(|p| p.engine.is_established() && p.endpoint.is_none())
        });
        if any_relayed
            && self.enable_stun
            && self.announce_addrs.is_empty()
            && self.reflexive_addr.is_none()
            && self
                .last_stun_retry
                .is_none_or(|t| now.duration_since(t) >= RELAY_STUN_RETRY_INTERVAL)
        {
            self.last_stun_retry = Some(now);
            self.send_stun_probe().await;
        }

        // Publish our own candidate endpoints on startup, periodically, or when a peer goes
        // stale (rate-limited by republish_cooldown) without blocking the packet loop.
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
        if due_periodic || due_stale_republish || due_suspect_republish {
            if self.enable_stun && self.announce_addrs.is_empty() && self.last_publish.is_some() {
                self.send_stun_probe().await;
            }
            self.spawn_publish(now);
        }

        let mut outbound: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
        let mut relay_outbound: Vec<(NodeId, Vec<u8>)> = Vec::new();

        let any_needs_relay_discovery = ids.iter().any(|id| {
            !self.is_revoked(id)
                && self.peers.get(id).is_some_and(|p| {
                    !p.engine.is_established()
                        || p.endpoint.is_none()
                        || p.path_suspect_since.is_some()
                })
        });

        for node_id in ids {
            if self.is_revoked(&node_id) {
                continue;
            }
            let has_relay = self.relay.is_some() || self.peer_relay_target(&node_id).is_some();

            let needs_lookup = !self.lookup_in_flight.contains(&node_id)
                && self.peers.get(&node_id).is_some_and(|p| {
                    let no_direct = p.engine.is_established() && p.endpoint.is_none();
                    let wait = if no_direct {
                        RELAY_LOOKUP_INTERVAL
                    } else {
                        lookup_backoff_for_failures(p.lookup_failures, self.discovery_interval)
                    };
                    let suspect = p.path_suspect_since.is_some();
                    let needs_direct = !p.engine.is_established() || no_direct || suspect;
                    let needs_relay_cap =
                        any_needs_relay_discovery && p.endpoint.is_some() && !p.can_relay;
                    ((needs_direct && (p.endpoint.is_none() || p.candidate_endpoints.is_empty()))
                        || needs_relay_cap)
                        && p.last_discovery_lookup
                            .is_none_or(|t| now.duration_since(t) >= wait)
                });
            if needs_lookup {
                self.spawn_lookup(node_id, now);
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
                    let chunks = peer
                        .engine
                        .initiate_handshake(crate::util::unix_now_nanos(), &mut OsRng);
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
                    let chunks = peer
                        .engine
                        .initiate_rekey(crate::util::unix_now_nanos(), &mut OsRng);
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
                        short_node_id(&node_id)
                    );
                    if let Some(log) = self.event_log.as_mut() {
                        log.log(
                            "peer_path_downgrade_relay",
                            serde_json::json!({"peer": short_node_id(&node_id)}),
                        );
                    }
                    peer.endpoint = None;
                    tx_table_dirty = true;
                }
                if !peer.engine.has_pending_handshake()
                    && peer
                        .established_at
                        .is_some_and(|t| now.duration_since(t) >= self.rekey_interval)
                {
                    peer.last_handshake_attempt = Some(now);
                    peer.last_tx = Some(now);
                    for pkt in peer
                        .engine
                        .initiate_rekey(crate::util::unix_now_nanos(), &mut OsRng)
                    {
                        outbound.push((endpoint, pkt));
                    }
                }
                if peer
                    .effective_last_tx(started_at)
                    .is_none_or(|t| now.duration_since(t) >= self.keepalive_interval)
                {
                    if let Ok(ka) = peer.engine.make_keepalive() {
                        peer.last_tx = Some(now);
                        outbound.push((endpoint, ka));
                    }
                }
            } else {
                // ICE-style direct UDP upgrade: keep probing candidate UDP endpoints with
                // authenticated Keepalives whenever we lack a direct endpoint — even if the
                // relay disconnected — so an incoming reply promotes the peer to direct UDP.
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
                if has_relay {
                    if !peer.engine.has_pending_handshake()
                        && peer
                            .established_at
                            .is_some_and(|t| now.duration_since(t) >= self.rekey_interval)
                    {
                        peer.last_handshake_attempt = Some(now);
                        peer.last_tx = Some(now);
                        for pkt in peer
                            .engine
                            .initiate_rekey(crate::util::unix_now_nanos(), &mut OsRng)
                        {
                            relay_outbound.push((node_id, pkt));
                        }
                    }
                    if peer
                        .effective_last_tx(started_at)
                        .is_none_or(|t| now.duration_since(t) >= self.keepalive_interval)
                    {
                        if let Ok(ka) = peer.engine.make_keepalive() {
                            peer.last_tx = Some(now);
                            relay_outbound.push((node_id, ka));
                        }
                    }
                }
            }
            self.peers.sync_peer_indices(node_id);
        }

        if tx_table_dirty {
            self.rebuild_tx_fast_table();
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
    use crate::DEFAULT_STALE_PEER_TIMEOUT;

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
