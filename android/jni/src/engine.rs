//! Embedded engine: persisted identity + enrollment state, tunnel lifecycle.
//! The JNI layer is a thin string-in/string-out shell over this module.

use std::net::IpAddr;
use std::os::fd::FromRawFd;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use zeroweft_core::{
    decode_enroll_uri, derive_node_ipv4, derive_node_ipv6, derive_x25519_public_from_ed25519,
    validate_relay_url, DelegationCert, Identity, NodeCert, ENROLL_URI_PREFIX,
    MAX_DELEGATED_CERT_LIFETIME_SECS,
};
use zeroweft_net::{
    bind_dual_stack, DhtDiscovery, MultiDiscovery, NostrDiscovery, PeerSpec, Tunnel,
    TunnelConfig, TunnelStatusSnapshot,
};
use crate::fd_tun::FdTun;
use zeroize::{Zeroize, Zeroizing};

const DEFAULT_NOSTR_RELAYS: [&str; 3] = [
    "wss://relay.damus.io",
    "wss://nos.lol",
    "wss://relay.primal.net",
];

/// Persisted node state. Contains secrets; the app layer wraps this JSON
/// with an Android Keystore AES-GCM key before it touches disk, and hands
/// the plaintext back in memory only (see docs/android-spec.md).
#[derive(Serialize, Deserialize, Zeroize)]
#[zeroize(drop)]
struct State {
    identity_secret: String,
    admin_id: String,
    network_secret: String,
    epoch: u32,
    name: String,
    node_cert: String,
    delegation: String,
    /// Blind-relay URL from the enrollment invite (admin's
    /// `[discovery] relay_url`). `None` for invites issued before the
    /// relay trailer existed; then only direct/peer-relay paths work.
    #[serde(default)]
    relay_url: Option<String>,
}

fn parse_state(state_json: &str) -> Result<State, String> {
    if state_json.trim().is_empty() {
        return Err("not enrolled yet".into());
    }
    serde_json::from_str(state_json).map_err(|e| format!("corrupt state: {e}"))
}

fn hex32(s: &str) -> Result<[u8; 32], String> {
    hex::decode(s)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "expected 32 bytes".to_string())
}

/// Enrolls from a `zw://e/...` URI: verifies the delegation, generates a
/// fresh identity, self-signs the delegated cert. Returns the state JSON
/// for the app layer to Keystore-wrap and persist.
pub fn enroll(uri: &str) -> Result<String, String> {
    if RUNNING.lock().map(|s| s.is_some()).unwrap_or(false) {
        return Err("disconnect before re-enrolling".into());
    }
    let encoded = uri
        .trim()
        .strip_prefix(ENROLL_URI_PREFIX)
        .ok_or("not a zeroweft enrollment link (zw://e/...)")?;
    let decoded = decode_enroll_uri(encoded)?;
    if !decoded
        .delegation
        .verify(&decoded.admin_id, zeroweft_net::unix_now_secs())
    {
        return Err("enrollment delegation invalid or expired (15 min window)".into());
    }
    let mut rng = rand::rngs::OsRng;
    let identity = Identity::generate(&mut rng);
    let enroll_identity = Identity::from_ed25519_bytes(decoded.enroll_key);
    let now = zeroweft_net::unix_now_secs();
    let cert = NodeCert::sign(
        &enroll_identity,
        identity.node_id(),
        decoded.delegation.name.clone(),
        now.max(decoded.delegation.issued_at),
        decoded
            .delegation
            .issued_at
            .saturating_add(MAX_DELEGATED_CERT_LIFETIME_SECS),
    )
    .map_err(|e| format!("self-sign cert: {e}"))?;
    let state = State {
        identity_secret: hex::encode(identity.ed25519_secret_bytes()),
        admin_id: hex::encode(decoded.admin_id),
        network_secret: hex::encode(decoded.secret),
        epoch: decoded.epoch,
        name: decoded.delegation.name.clone(),
        node_cert: hex::encode(cert.encode()),
        delegation: hex::encode(decoded.delegation.encode()),
        relay_url: decoded.relay_url.clone(),
    };
    // The caller (app layer) Keystore-wraps and persists this; it contains
    // the identity secret and network secret.
    serde_json::to_string(&state).map_err(|e| e.to_string())
}

/// Local identity info for UI before connecting (virtual IPs for the
/// VpnService builder). Errors when not enrolled.
pub fn local_info(state_json: &str) -> Result<String, String> {
    let state = parse_state(state_json)?;
    let identity = Identity::from_ed25519_bytes(hex32(&state.identity_secret)?);
    Ok(serde_json::json!({
        "name": state.name,
        "node_id": hex::encode(identity.node_id()),
        "ipv4": derive_node_ipv4(&identity.node_id()).to_string(),
        "ipv6": derive_node_ipv6(&identity.node_id()).to_string(),
        "relay_url": state.relay_url,
    })
    .to_string())
}

struct Running {
    shutdown: tokio::sync::oneshot::Sender<()>,
    status: Arc<RwLock<Option<TunnelStatusSnapshot>>>,
    join: std::thread::JoinHandle<()>,
}

static RUNNING: Mutex<Option<Running>> = Mutex::new(None);

/// Starts the tunnel on an adopted TUN fd (ownership transferred).
pub fn start(state_json: &str, cache_dir: &Path, tun_fd: i32) -> Result<String, String> {
    if tun_fd < 0 {
        return Err("invalid TUN fd".into());
    }
    // Adopt the fd immediately so every early return closes it (no leak).
    // SAFETY: ownership transferred from VpnService detachFd().
    #[allow(unsafe_code)]
    let owned_fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(tun_fd) };
    {
        let slot = RUNNING.lock().map_err(|_| "engine lock poisoned")?;
        if slot.is_some() {
            return Err("already running".into());
        }
    }
    let state = parse_state(state_json)?;
    let identity = Identity::from_ed25519_bytes(hex32(&state.identity_secret)?);
    let admin_id = hex32(&state.admin_id)?;
    let secret = Zeroizing::new(hex32(&state.network_secret)?);
    let cert = NodeCert::decode(
        &hex::decode(&state.node_cert).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("node cert: {e}"))?;
    let delegation = DelegationCert::decode(
        &hex::decode(&state.delegation).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("delegation: {e}"))?;

    let admin_peer = PeerSpec {
        node_id: admin_id,
        x25519_public: derive_x25519_public_from_ed25519(&admin_id)
            .ok_or("admin id is not a valid Ed25519 public key")?,
        allowed_ips: vec![
            IpNet::from(IpAddr::V4(derive_node_ipv4(&admin_id))),
            IpNet::from(IpAddr::V6(derive_node_ipv6(&admin_id))),
        ],
        endpoint: None,
        allowed_subnets: Vec::new(),
        acl_rules: Vec::new(),
    };

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let (status_tx, status_rx) =
        std::sync::mpsc::channel::<Arc<RwLock<Option<TunnelStatusSnapshot>>>>();
    if let Some(url) = &state.relay_url {
        validate_relay_url(url)?;
    }
    let relay_url = state.relay_url.clone();
    let epoch = state.epoch;
    let cache_dir = cache_dir.to_path_buf();
    let join = std::thread::spawn(move || {
        let runtime = match tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(_) => return,
        };
        runtime.block_on(async move {
            let tun = match FdTun::from_file(std::fs::File::from(owned_fd)) {
                Ok(t) => t,
                Err(_) => return,
            };
            let socket = match bind_dual_stack(0) {
                Ok(s) => s,
                Err(_) => return,
            };
            let mut cfg = TunnelConfig::new(identity, vec![admin_peer]);
            cfg.admin_pubkey = Some(admin_id);
            cfg.network_secret = Some(*secret);
            cfg.node_cert = Some(cert);
            cfg.delegation = Some(delegation);
            cfg.enable_stun = true;
            // Persist endpoints, enroll claims and the last synced roster
            // version across restarts; roster peers themselves re-sync via
            // signed gossip from any online peer.
            cfg.endpoint_cache_path = Some(cache_dir.join("endpoint-cache.json"));
            cfg.relay_cache_path = Some(cache_dir.join("relay_list.json"));
            cfg.dns_enabled = true;
            cfg.enable_peer_relay = true;
            // Blind-relay fallback from the invite: without it a phone on
            // CGNAT/UDP-blocked networks has no path at all (peer relay
            // needs an existing session first).
            cfg.relay_url = relay_url;
            // Mobile power profile: slower keepalive/discovery than desktop.
            cfg.keepalive_interval = std::time::Duration::from_secs(25);
            cfg.discovery_interval = std::time::Duration::from_secs(60);

            let mut multi = MultiDiscovery::new();
            if let Ok(dht) = DhtDiscovery::new() {
                multi.push(
                    dht.with_network_secret(*secret)
                        .with_network_epoch(epoch),
                );
            }
            multi.push(
                NostrDiscovery::new(
                    DEFAULT_NOSTR_RELAYS.iter().map(|s| s.to_string()).collect(),
                )
                .with_network_secret(*secret)
                .with_network_epoch(epoch),
            );
            let mut tunnel = Tunnel::with_discovery(tun, socket, cfg, multi);
            tunnel.note_current_network_epoch(epoch);
            let _ = status_tx.send(tunnel.status_handle());
            let _ = tunnel
                .run(async move {
                    let _ = shutdown_rx.await;
                })
                .await;
        });
    });
    let status = status_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .map_err(|_| "engine failed to start (TUN fd or UDP bind)".to_string())?;
    let mut slot = RUNNING.lock().map_err(|_| "engine lock poisoned")?;
    if slot.is_some() {
        // Lost a start race: shut the new tunnel down instead of leaking it.
        let _ = shutdown_tx.send(());
        drop(slot);
        let _ = join.join();
        return Err("already running".into());
    }
    *slot = Some(Running {
        shutdown: shutdown_tx,
        status,
        join,
    });
    Ok("started".into())
}

pub fn stop() -> Result<String, String> {
    // Take the handle out and drop the lock before joining, so status()
    // and enroll() are not stalled behind engine shutdown.
    let running = {
        let mut slot = RUNNING.lock().map_err(|_| "engine lock poisoned")?;
        slot.take()
    };
    let Some(running) = running else {
        return Ok("not running".into());
    };
    let _ = running.shutdown.send(());
    let _ = running.join.join();
    Ok("stopped".into())
}

/// Latest status snapshot as JSON, or `{"running":false}`.
pub fn status() -> String {
    let slot = match RUNNING.lock() {
        Ok(s) => s,
        Err(_) => return "{\"running\":false}".into(),
    };
    let Some(running) = slot.as_ref() else {
        return "{\"running\":false}".into();
    };
    let status = Arc::clone(&running.status);
    drop(slot);
    let snap = status.read().ok().and_then(|s| s.clone());
    match snap {
        Some(s) => serde_json::to_string(&s).unwrap_or_else(|_| "{\"running\":true}".into()),
        None => "{\"running\":true,\"peers\":[]}".into(),
    }
}
