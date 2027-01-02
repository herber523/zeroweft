//! Embedded engine: persisted identity + enrollment state, tunnel lifecycle.
//! The JNI layer is a thin string-in/string-out shell over this module.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use zeroweft_core::{
    decode_enroll_uri, derive_node_ipv4, derive_node_ipv6, derive_x25519_public_from_ed25519,
    DelegationCert, Identity, NodeCert, ENROLL_URI_PREFIX, MAX_DELEGATED_CERT_LIFETIME_SECS,
};
use zeroweft_net::{
    bind_dual_stack, DhtDiscovery, MultiDiscovery, NostrDiscovery, PeerSpec, Tunnel,
    TunnelConfig, TunnelStatusSnapshot,
};
use zeroweft_tun::FdTun;

const DEFAULT_NOSTR_RELAYS: [&str; 3] = [
    "wss://relay.damus.io",
    "wss://nos.lol",
    "wss://relay.primal.net",
];

/// Persisted node state (app-private storage). Contains secrets; the app
/// layer is responsible for Keystore wrapping (see docs/android-spec.md).
#[derive(Serialize, Deserialize)]
struct State {
    identity_secret: String,
    admin_id: String,
    network_secret: String,
    epoch: u32,
    name: String,
    node_cert: String,
    delegation: String,
}

fn state_path(dir: &Path) -> PathBuf {
    dir.join("zeroweft-state.json")
}

fn load_state(dir: &Path) -> Result<State, String> {
    let raw = std::fs::read_to_string(state_path(dir))
        .map_err(|_| "not enrolled yet".to_string())?;
    serde_json::from_str(&raw).map_err(|e| format!("corrupt state: {e}"))
}

fn hex32(s: &str) -> Result<[u8; 32], String> {
    hex::decode(s)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "expected 32 bytes".to_string())
}

/// Enrolls from a `zw://e/...` URI: verifies the delegation, generates a
/// fresh identity, self-signs the delegated cert, persists state.
/// Returns the assigned name and virtual IPs as JSON.
pub fn enroll(uri: &str, dir: &Path) -> Result<String, String> {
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
    };
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    std::fs::write(
        state_path(dir),
        serde_json::to_string(&state).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
        "name": state.name,
        "node_id": hex::encode(identity.node_id()),
        "ipv4": derive_node_ipv4(&identity.node_id()).to_string(),
        "ipv6": derive_node_ipv6(&identity.node_id()).to_string(),
    })
    .to_string())
}

/// Local identity info for UI before connecting (virtual IPs for the
/// VpnService builder). Errors when not enrolled.
pub fn local_info(dir: &Path) -> Result<String, String> {
    let state = load_state(dir)?;
    let identity = Identity::from_ed25519_bytes(hex32(&state.identity_secret)?);
    Ok(serde_json::json!({
        "name": state.name,
        "node_id": hex::encode(identity.node_id()),
        "ipv4": derive_node_ipv4(&identity.node_id()).to_string(),
        "ipv6": derive_node_ipv6(&identity.node_id()).to_string(),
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
pub fn start(dir: &Path, tun_fd: i32) -> Result<String, String> {
    let mut slot = RUNNING.lock().map_err(|_| "engine lock poisoned")?;
    if slot.is_some() {
        return Err("already running".into());
    }
    let state = load_state(dir)?;
    let identity = Identity::from_ed25519_bytes(hex32(&state.identity_secret)?);
    let admin_id = hex32(&state.admin_id)?;
    let secret = hex32(&state.network_secret)?;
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
    let epoch = state.epoch;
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
            // SAFETY: fd ownership transferred from VpnService detachFd().
            #[allow(unsafe_code)]
            let tun = match unsafe { FdTun::from_raw_fd(tun_fd) } {
                Ok(t) => t,
                Err(_) => return,
            };
            let socket = match bind_dual_stack(0) {
                Ok(s) => s,
                Err(_) => return,
            };
            let mut cfg = TunnelConfig::new(identity, vec![admin_peer]);
            cfg.admin_pubkey = Some(admin_id);
            cfg.node_cert = Some(cert);
            cfg.delegation = Some(delegation);
            cfg.enable_stun = true;
            cfg.enable_peer_relay = true;
            // Mobile power profile: slower keepalive/discovery than desktop.
            cfg.keepalive_interval = std::time::Duration::from_secs(25);
            cfg.discovery_interval = std::time::Duration::from_secs(60);

            let mut multi = MultiDiscovery::new();
            if let Ok(dht) = DhtDiscovery::new() {
                multi.push(
                    dht.with_network_secret(secret)
                        .with_network_epoch(epoch),
                );
            }
            multi.push(
                NostrDiscovery::new(
                    DEFAULT_NOSTR_RELAYS.iter().map(|s| s.to_string()).collect(),
                )
                .with_network_secret(secret)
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
    *slot = Some(Running {
        shutdown: shutdown_tx,
        status,
        join,
    });
    Ok("started".into())
}

pub fn stop() -> Result<String, String> {
    let mut slot = RUNNING.lock().map_err(|_| "engine lock poisoned")?;
    let Some(running) = slot.take() else {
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
    let snap = running.status.read().ok().and_then(|s| s.clone());
    match snap {
        Some(s) => serde_json::to_string(&s).unwrap_or_else(|_| "{\"running\":true}".into()),
        None => "{\"running\":true,\"peers\":[]}".into(),
    }
}
