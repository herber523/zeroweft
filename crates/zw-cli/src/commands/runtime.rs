use std::collections::HashMap;
#[cfg(unix)]
use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use zeroweft_core::derive_node_ipv6;
use zeroweft_net::{
    bind_dual_stack, collect_host_candidates, discover_reflexive_addr, discover_upnp_gateway,
    probe_relay_latency, query_ipc_snapshot, stun_servers_from_env, udp_socket_buffer_sizes,
    DhtDiscovery, EndpointCache, MultiDiscovery, NostrDiscovery, PathKind, RelayServer, Tunnel,
    TunnelConfig, TunnelStatusSnapshot, DEFAULT_STUN_TIMEOUT, DEFAULT_UPNP_TIMEOUT,
    MAX_HOST_CANDIDATES,
};
use zeroweft_tun::{RealTun, TunConfig};

use crate::commands::{build_host_entries, ipc_socket_path};
use crate::config::{
    check_ipv4_collisions, endpoint_cache_path, load_blocklist, load_config, load_delegation,
    load_node_cert, load_node_config, load_roster_bundle, parse_admin_pubkey, parse_identity,
    parse_network_secret, parse_peers, parse_relay_peers, resolve_addresses, resolve_config_path,
    resolve_exit_node, resolve_listen_port, FileConfig, PeerFileConfig,
};
use crate::hosts;

/// Resolves IPv4 addresses of configured WebSocket relay and Nostr relay URLs
/// so exit-node client routing pins them via the original default gateway.
fn resolve_aux_pin_ips(relay_url: Option<&str>, nostr_relays: &[String]) -> Vec<std::net::IpAddr> {
    use std::net::ToSocketAddrs;
    let mut ips = Vec::new();
    for raw in relay_url
        .into_iter()
        .chain(nostr_relays.iter().map(String::as_str))
    {
        let without_scheme = raw
            .split_once("://")
            .map_or(raw, |(_, rest)| rest)
            .split('/')
            .next()
            .unwrap_or("");
        let host = if without_scheme.starts_with('[') {
            continue; // skip IPv6 literals (exit node is IPv4-only)
        } else {
            without_scheme.split(':').next().unwrap_or("").trim()
        };
        if host.is_empty() {
            continue;
        }
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            if zeroweft_net::is_public_ipv4(ip) && !ips.contains(&ip) {
                ips.push(ip);
            }
            continue;
        }
        if let Ok(addrs) = (host, 443u16).to_socket_addrs() {
            for addr in addrs {
                let ip = addr.ip();
                if zeroweft_net::is_public_ipv4(ip) && !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
        }
    }
    ips
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Synchronously registers `SIGINT` and `SIGTERM` handlers immediately on Unix
/// so pressing Ctrl-C during startup always unwinds and runs `Drop` cleanup.
fn arm_shutdown_signal() -> impl std::future::Future<Output = ()> + Send + 'static {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let sigint = signal(SignalKind::interrupt()).ok();
        let sigterm = signal(SignalKind::terminate()).ok();
        async move {
            match (sigint, sigterm) {
                (Some(mut s_int), Some(mut s_term)) => {
                    tokio::select! {
                        _ = s_int.recv() => {}
                        _ = s_term.recv() => {}
                    }
                }
                (Some(mut s_int), None) => {
                    let _ = s_int.recv().await;
                }
                (None, Some(mut s_term)) => {
                    let _ = s_term.recv().await;
                }
                (None, None) => {
                    let _ = tokio::signal::ctrl_c().await;
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        async {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

pub async fn cmd_up(
    config: Option<PathBuf>,
    event_log: Option<PathBuf>,
    advertise_exit_node_cli: bool,
    exit_node_cli: Option<String>,
) -> Result<(), String> {
    // Register signal handlers before any TUN, socket, DNS, or route setup.
    let shutdown = arm_shutdown_signal();
    let (config_path, cfg, identity) = load_node_config(config)?;
    let addresses = resolve_addresses(&cfg.interface, &identity);
    let listen_port = resolve_listen_port(&cfg.interface);
    let peers = parse_peers(&cfg.peer)?;
    check_ipv4_collisions(&addresses, &peers)?;
    let advertise_exit_node = advertise_exit_node_cli || cfg.interface.advertise_exit_node;
    let exit_node_selector = exit_node_cli
        .as_deref()
        .or(cfg.interface.exit_node.as_deref());
    let exit_node = match exit_node_selector {
        Some(sel) => Some(resolve_exit_node(sel, &cfg.peer, &peers)?),
        None => None,
    };
    let exit_endpoint_ip = exit_node.and_then(|eid| {
        peers
            .iter()
            .find(|p| p.node_id == eid)
            .and_then(|p| p.endpoint)
            .map(|addr| addr.ip())
    });
    let cache_path = endpoint_cache_path(&config_path);

    let tun = RealTun::create(&TunConfig {
        name: cfg.interface.name.clone(),
        mtu: cfg.interface.mtu,
        addresses,
    })
    .map_err(|e| format!("failed to create TUN device: {e}"))?;

    let socket = bind_dual_stack(listen_port)
        .map_err(|e| format!("failed to bind UDP port {listen_port}: {e}"))?;
    if exit_node.is_some() {
        let socket_marked = zeroweft_net::apply_exit_node_socket_mark(&socket);
        #[cfg(target_os = "linux")]
        if !socket_marked {
            return Err(format!(
                "refusing to enable Linux exit-node policy routing: failed to set SO_MARK {:#x} on UDP socket (requires root/CAP_NET_ADMIN); aborting to prevent a routing loop",
                zeroweft_net::EXIT_NODE_FWMARK
            ));
        }
        #[cfg(not(target_os = "linux"))]
        let _ = socket_marked;
    }

    let tun_name = tun.name().unwrap_or_else(|_| "unknown".to_string());
    let local_addr = socket
        .local_addr()
        .map_err(|e| format!("failed to inspect socket address: {e}"))?;

    // Best-effort sync of `.zw.internal` peer names (non-fatal if /etc/hosts is read-only).
    let host_entries = build_host_entries(&cfg.peer);
    if !host_entries.is_empty() {
        let hosts_path = hosts::default_hosts_path();
        match hosts::sync_hosts_block(&hosts_path, &host_entries) {
            Ok(()) => println!(
                "hosts: synced {} .zw.internal entries to {}",
                host_entries.len(),
                hosts_path.display()
            ),
            Err(e) => eprintln!(
                "warning: skipping hosts sync for {} ({e})",
                hosts_path.display()
            ),
        }
    }

    let (rcvbuf, sndbuf) = udp_socket_buffer_sizes(&socket);
    println!(
        "zeroweft up: node_id={} tun={} listen={} mtu={} peers={} offload={} rcvbuf={} sndbuf={}",
        hex::encode(identity.node_id()),
        tun_name,
        local_addr,
        cfg.interface.mtu,
        peers.len(),
        tun.offload_enabled(),
        rcvbuf.map_or_else(|| "?".to_string(), |v| v.to_string()),
        sndbuf.map_or_else(|| "?".to_string(), |v| v.to_string()),
    );

    let admin_pubkey = parse_admin_pubkey(&cfg.discovery)?;
    let node_cert = load_node_cert(&cfg.discovery)?;
    let delegation = load_delegation(&cfg.discovery)?;
    if let (Some(ref admin_pk), Some(ref cert)) = (admin_pubkey, &node_cert) {
        if cert.node_id != identity.node_id() {
            return Err("local node_cert does not match interface NodeID".to_string());
        }
        let valid = match delegation {
            Some(ref d) => cert.verify_delegated(admin_pk, d, zeroweft_net::unix_now_secs()),
            None => cert.verify(admin_pk, zeroweft_net::unix_now_secs()),
        };
        if !valid {
            return Err("local node_cert is invalid or expired".to_string());
        }
    }
    let roster = load_roster_bundle(&cfg.discovery)?;

    let self_node_id = identity.node_id();
    let mut tunnel_cfg = TunnelConfig::new(identity, peers);
    tunnel_cfg.endpoint_cache_path = Some(cache_path);
    tunnel_cfg.relay_cache_path = Some(config_path.with_file_name("relay_list.json"));
    tunnel_cfg.ipc_socket_path = Some(ipc_socket_path(&config_path));
    tunnel_cfg.event_log_path = event_log;
    tunnel_cfg.admin_pubkey = admin_pubkey;
    tunnel_cfg.blocklist = load_blocklist(&cfg.discovery)?;
    tunnel_cfg.max_blocklist_age = Duration::from_secs(cfg.discovery.max_blocklist_age_secs);
    if let Some(ref list) = tunnel_cfg.blocklist {
        if zeroweft_net::tunnel::is_blocklist_stale(
            list.issued_at,
            zeroweft_net::unix_now_secs(),
            tunnel_cfg.max_blocklist_age,
        ) {
            eprintln!(
                "warning: latest blocklist v{} (issued_at={}) is older than max_blocklist_age_secs={}; new handshakes will be refused until a fresher blocklist arrives",
                list.version, list.issued_at, cfg.discovery.max_blocklist_age_secs
            );
        }
    }
    tunnel_cfg.node_cert = node_cert;
    tunnel_cfg.delegation = delegation;
    tunnel_cfg.roster = roster;
    let network_secret = parse_network_secret(&cfg.discovery)?;
    let effective_relays = cfg.discovery.effective_relay_urls();
    tunnel_cfg.relay_url = effective_relays.first().cloned();
    tunnel_cfg.relay_urls = effective_relays.clone();
    tunnel_cfg.network_secret = network_secret;
    tunnel_cfg.enable_peer_relay = cfg.discovery.enable_peer_relay;
    tunnel_cfg.relay_peers = parse_relay_peers(&cfg.peer)?;
    tunnel_cfg.accept_routes = cfg.interface.accept_routes;
    tunnel_cfg.dns_enabled = cfg.interface.dns.unwrap_or(true);
    tunnel_cfg.dns_listen = cfg.interface.dns_listen;
    tunnel_cfg.dns_names = cfg
        .peer
        .iter()
        .filter_map(|p| {
            let name = p.name.as_ref()?;
            let id = crate::config::decode_key32(&p.public_key, "peer.public_key").ok()?;
            Some((id, name.clone()))
        })
        .collect();
    if let Some(ref iface_name) = cfg.interface.name {
        tunnel_cfg
            .dns_names
            .entry(self_node_id)
            .or_insert_with(|| iface_name.clone());
    }
    tunnel_cfg.advertise_exit_node = advertise_exit_node;
    tunnel_cfg.exit_node = exit_node;

    // Best-effort OS-level IPv4 exit-node route/NAT setup; cleaned up automatically on Drop.
    #[cfg(target_os = "macos")]
    if exit_node.is_some() && exit_endpoint_ip.is_none() {
        return Err(
            "macOS exit-node mode requires a static `endpoint` on the selected exit [[peer]] so the endpoint /32 pin can be installed before split default routes"
                .to_string(),
        );
    }
    let exit_mgr = (exit_node.is_some() || advertise_exit_node).then(|| {
        std::sync::Arc::new(std::sync::Mutex::new(zeroweft_net::ExitNodeManager::new(
            tun_name.clone(),
        )))
    });
    let mut exit_client_hook: Option<zeroweft_net::ExitClientActivateHook> = None;
    if let Some(ref mgr) = exit_mgr {
        if exit_node.is_some() {
            let mut pin_urls = effective_relays.clone();
            pin_urls.extend(cfg.discovery.nostr_relays.iter().cloned());
            let aux_pins = resolve_aux_pin_ips(None, &pin_urls);
            println!(
                "exit-node: client mode armed (IPv4-only; Linux fwmark={:#x} table={} aux_pins={}; waiting for exit peer handshake)",
                zeroweft_net::EXIT_NODE_FWMARK,
                zeroweft_net::EXIT_NODE_ROUTE_TABLE,
                aux_pins.len()
            );
            let mgr_clone = std::sync::Arc::clone(mgr);
            exit_client_hook = Some(Box::new(move || {
                let mut guard = mgr_clone
                    .lock()
                    .map_err(|_| std::io::Error::other("exit-node manager lock poisoned"))?;
                guard.enable_client(exit_endpoint_ip, &aux_pins)
            }));
        }
        if advertise_exit_node {
            println!("exit-node: server mode active (IPv4-only forwarding + NAT masquerade)");
            let mut guard = mgr
                .lock()
                .map_err(|_| "exit-node manager lock poisoned".to_string())?;
            guard
                .enable_server()
                .map_err(|e| format!("failed to enable exit-node gateway forwarding/NAT: {e}"))?;
        }
    }

    let network_epoch = cfg.discovery.network_epoch;
    let mut multi = MultiDiscovery::new();
    if cfg.discovery.dht {
        match DhtDiscovery::new() {
            Ok(mut dht) => {
                if let Some(secret) = network_secret {
                    dht = dht
                        .with_network_secret(secret)
                        .with_network_epoch(network_epoch);
                }
                println!("discovery: Mainline DHT (BEP 44) enabled");
                multi.push(dht);
            }
            Err(e) => {
                eprintln!("warning: DHT discovery unavailable ({e}), continuing without DHT");
            }
        }
    }
    if !cfg.discovery.nostr_relays.is_empty() {
        println!(
            "discovery: Nostr relays enabled ({})",
            cfg.discovery.nostr_relays.len()
        );
        let mut nostr = NostrDiscovery::new(cfg.discovery.nostr_relays.clone());
        if let Some(secret) = network_secret {
            nostr = nostr
                .with_network_secret(secret)
                .with_network_epoch(network_epoch);
        }
        multi.push(nostr);
    }

    if !multi.is_empty() {
        tunnel_cfg.enable_stun = true;
        let accept_routes = tunnel_cfg.accept_routes;
        let dns_enabled = tunnel_cfg.dns_enabled;
        let mut tunnel = Tunnel::with_discovery(tun, socket, tunnel_cfg, multi);
        tunnel.note_current_network_epoch(network_epoch);
        if dns_enabled {
            tunnel.attach_dns_interface(tun_name.clone());
        }
        if accept_routes {
            tunnel.attach_route_manager(zeroweft_net::RouteManager::new(tun_name));
        }
        if let Some(hook) = exit_client_hook.take() {
            tunnel.attach_exit_client_hook(hook);
        }
        tunnel
            .run(shutdown)
            .await
            .map_err(|e| format!("tunnel exited with error: {e}"))?;
    } else {
        let accept_routes = tunnel_cfg.accept_routes;
        let dns_enabled = tunnel_cfg.dns_enabled;
        let mut tunnel = Tunnel::new(tun, socket, tunnel_cfg);
        tunnel.note_current_network_epoch(network_epoch);
        if dns_enabled {
            tunnel.attach_dns_interface(tun_name.clone());
        }
        if accept_routes {
            tunnel.attach_route_manager(zeroweft_net::RouteManager::new(tun_name));
        }
        if let Some(hook) = exit_client_hook.take() {
            tunnel.attach_exit_client_hook(hook);
        }
        tunnel
            .run(shutdown)
            .await
            .map_err(|e| format!("tunnel exited with error: {e}"))?;
    }

    println!("zeroweft shut down cleanly.");
    Ok(())
}

pub async fn cmd_relay(listen: String) -> Result<(), String> {
    let server = RelayServer::bind(&listen)
        .await
        .map_err(|e| format!("failed to bind relay on {listen}: {e}"))?;
    let local = server
        .local_addr()
        .map_err(|e| format!("failed to inspect relay addr: {e}"))?;
    println!("zeroweft blind relay listening on ws://{local}");
    server
        .run(shutdown_signal())
        .await
        .map_err(|e| format!("relay exited with error: {e}"))?;
    Ok(())
}

const MAX_ADMIN_KEY_STDIN_BYTES: usize = 1024;

fn read_admin_key_from_reader<R: std::io::Read>(
    reader: R,
) -> Result<zeroize::Zeroizing<String>, String> {
    use std::io::Read as _;
    let mut buf = zeroize::Zeroizing::new(String::new());
    reader
        .take((MAX_ADMIN_KEY_STDIN_BYTES + 1) as u64)
        .read_to_string(&mut buf)
        .map_err(|e| format!("failed to read --admin-key from stdin: {e}"))?;
    if buf.len() > MAX_ADMIN_KEY_STDIN_BYTES {
        return Err(format!(
            "--admin-key from stdin exceeds {MAX_ADMIN_KEY_STDIN_BYTES} bytes"
        ));
    }
    if buf.trim().is_empty() {
        return Err("--admin-key from stdin is empty".to_string());
    }
    Ok(buf)
}

fn select_publish_seq(
    explicit_seq: Option<u64>,
    local_cache_seq: u64,
    discovered_seq: u64,
) -> Result<(u64, Option<String>), String> {
    if let Some(s) = explicit_seq {
        if s == 0 {
            return Err("--seq must be >= 1".to_string());
        }
        let warn = if s <= local_cache_seq {
            Some(format!(
                "warning: explicit --seq {s} is <= local cached seq {local_cache_seq}"
            ))
        } else {
            None
        };
        return Ok((s, warn));
    }
    let base = local_cache_seq.max(discovered_seq);
    Ok((base.saturating_add(1), None))
}

pub async fn cmd_relay_publish(
    admin_key: PathBuf,
    config: Option<PathBuf>,
    relay_urls: Vec<String>,
    retire: bool,
    explicit_seq: Option<u64>,
) -> Result<(), String> {
    use zeroweft_core::{
        open_relay_list_at, seal_relay_list, validate_and_dedup_relay_urls, Identity,
        SignedRelayList,
    };
    use zeroweft_net::{relay_cache_scope_id, Discovery, RelayListCache};

    if retire && !relay_urls.is_empty() {
        return Err("--retire cannot be combined with --relay-url".to_string());
    }

    let raw_key = if admin_key == std::path::Path::new("-") {
        read_admin_key_from_reader(std::io::stdin())?
    } else {
        zeroize::Zeroizing::new(
            std::fs::read_to_string(&admin_key)
                .map_err(|e| format!("failed to read --admin-key {}: {e}", admin_key.display()))?,
        )
    };
    let admin_secret = zeroize::Zeroizing::new(crate::config::decode_key32(&raw_key, "admin-key")?);
    let admin = Identity::from_ed25519_bytes(*admin_secret);

    let (config_path, cfg, _identity) = load_node_config(config)?;
    let network_secret = parse_network_secret(&cfg.discovery)?.ok_or_else(|| {
        "network_secret is required in [discovery] to seal ZWRL1 relay lists".to_string()
    })?;
    if let Some(configured_admin) = parse_admin_pubkey(&cfg.discovery)? {
        if configured_admin != admin.node_id() {
            return Err(format!(
                "--admin-key NodeID {} does not match configured admin_pubkey {}",
                hex::encode(admin.node_id()),
                hex::encode(configured_admin)
            ));
        }
    }

    let urls = if retire {
        Vec::new()
    } else if !relay_urls.is_empty() {
        validate_and_dedup_relay_urls(relay_urls)?
    } else {
        let from_cfg = cfg.discovery.effective_relay_urls();
        if from_cfg.is_empty() {
            return Err(
                "no relay URLs provided; pass --relay-url <URL> (or --retire to publish count=0)"
                    .to_string(),
            );
        }
        validate_and_dedup_relay_urls(from_cfg)?
    };

    let epoch = cfg.discovery.network_epoch;
    let dht_backend = if cfg.discovery.dht {
        match DhtDiscovery::new() {
            Ok(dht) => Some(
                dht.with_network_secret(network_secret)
                    .with_network_epoch(epoch),
            ),
            Err(e) => {
                eprintln!("dht: error: unavailable ({e})");
                None
            }
        }
    } else {
        None
    };
    let nostr_backend = if !cfg.discovery.nostr_relays.is_empty() {
        Some(
            NostrDiscovery::new(cfg.discovery.nostr_relays.clone())
                .with_network_secret(network_secret)
                .with_network_epoch(epoch),
        )
    } else {
        None
    };

    let scope_id = relay_cache_scope_id(&admin.node_id(), &network_secret);
    let cache_path = config_path.with_file_name("relay_list.json");
    let local_cache_seq = RelayListCache::load(&cache_path, &scope_id)
        .map(|c| c.seq)
        .unwrap_or(0);
    let now_secs = zeroweft_net::unix_now_secs();

    let mut discovered_seq = 0u64;
    if explicit_seq.is_none() {
        let admin_id = admin.node_id();
        if let Some(ref dht) = dht_backend {
            if let Ok(blobs) = dht.lookup_relay_list(&admin_id).await {
                if let Some(max_seq) = blobs
                    .iter()
                    .filter_map(|b| {
                        open_relay_list_at(b, &network_secret, &admin_id, now_secs).ok()
                    })
                    .map(|l| l.seq)
                    .max()
                {
                    discovered_seq = discovered_seq.max(max_seq);
                }
            }
        }
        if let Some(ref nostr) = nostr_backend {
            if let Ok(blobs) = nostr.lookup_relay_list(&admin_id).await {
                if let Some(max_seq) = blobs
                    .iter()
                    .filter_map(|b| {
                        open_relay_list_at(b, &network_secret, &admin_id, now_secs).ok()
                    })
                    .map(|l| l.seq)
                    .max()
                {
                    discovered_seq = discovered_seq.max(max_seq);
                }
            }
        }
    }

    let (seq, warn) = select_publish_seq(explicit_seq, local_cache_seq, discovered_seq)?;
    if let Some(w) = warn {
        eprintln!("{w}");
    }

    let list = SignedRelayList::sign(&admin, seq, now_secs, urls.clone())?;
    let sealed = seal_relay_list(&list, &network_secret)?;

    let mut attempted = 0usize;
    let mut succeeded = 0usize;

    if cfg.discovery.dht {
        attempted += 1;
        if let Some(ref dht) = dht_backend {
            match dht.publish_relay_list(&admin, &sealed, seq).await {
                Ok(()) => {
                    succeeded += 1;
                    println!("dht: ok");
                }
                Err(e) => eprintln!("dht: error: {e}"),
            }
        }
    }

    if let Some(ref nostr) = nostr_backend {
        attempted += 1;
        match nostr.publish_relay_list(&admin, &sealed, seq).await {
            Ok(()) => {
                succeeded += 1;
                println!("nostr ({} relays): ok", cfg.discovery.nostr_relays.len());
            }
            Err(e) => eprintln!("nostr: error: {e}"),
        }
    }

    if attempted == 0 {
        return Err("no discovery backends configured (enable dht or nostr_relays)".to_string());
    }
    if succeeded == 0 {
        return Err(format!(
            "failed to publish ZWRL1 relay list seq={seq} to all {attempted} discovery backend(s)"
        ));
    }

    let cache = RelayListCache {
        scope_id,
        seq,
        relay_urls: list.relay_urls.clone(),
    };
    cache
        .save(&cache_path)
        .map_err(|e| format!("published seq={seq}, but failed to persist cache: {e}"))?;
    println!(
        "published ZWRL1 relay list seq={seq} ({} URL(s)) via {succeeded}/{attempted} backend(s)",
        list.relay_urls.len()
    );
    Ok(())
}

pub fn cmd_stats(event_log: Option<PathBuf>, config: Option<PathBuf>) -> Result<(), String> {
    let path = match event_log {
        Some(p) => p,
        None => {
            let config_path = resolve_config_path(config)?;
            config_path
                .parent()
                .map(|d| d.join("events.jsonl"))
                .unwrap_or_else(|| PathBuf::from("events.jsonl"))
        }
    };
    let stats = zeroweft_net::summarize_event_log(&path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if stats.total == 0 {
        println!(
            "no events in {} (run `zw up --event-log {}` first)",
            path.display(),
            path.display()
        );
        return Ok(());
    }
    println!("events: {} total", stats.total);
    for (event, count) in &stats.counts {
        println!("  {event}: {count}");
    }
    let lookups = stats.discovery_ok + stats.discovery_fail;
    if lookups > 0 {
        println!(
            "discovery success: {:.1}% ({}/{})",
            stats.discovery_ok as f64 * 100.0 / lookups as f64,
            stats.discovery_ok,
            lookups
        );
    }
    if let Some(p95) = stats.rtt_p95_ms {
        println!("handshake rtt p95: {p95:.1} ms");
    }
    Ok(())
}

pub async fn cmd_status(config: Option<PathBuf>) -> Result<(), String> {
    let config_path = resolve_config_path(config)?;
    let cfg = load_config(&config_path)?;
    let sock = ipc_socket_path(&config_path);
    let names = peer_name_map(&cfg.peer);

    if let Ok(snapshot) = query_ipc_snapshot(&sock).await {
        print_live_snapshot(&snapshot, &names);
        return Ok(());
    }

    let identity = parse_identity(&cfg.interface)?;
    let node_id = identity.node_id();
    let addresses = resolve_addresses(&cfg.interface, &identity);
    let listen_port = resolve_listen_port(&cfg.interface);
    let peers = parse_peers(&cfg.peer)?;
    check_ipv4_collisions(&addresses, &peers)?;
    let cache_path = endpoint_cache_path(&config_path);
    let cache = EndpointCache::load(&cache_path).unwrap_or_default();

    println!("status: offline (no IPC socket at {})", sock.display());
    println!("interface:");
    println!("  config:            {}", config_path.display());
    println!("  node_id:           {}", hex::encode(node_id));
    println!("  derived_ipv6:      {}", derive_node_ipv6(&node_id));
    let addrs: Vec<String> = addresses.iter().map(ToString::to_string).collect();
    println!("  address:           {}", addrs.join(", "));
    println!("  listen_port:       {listen_port}");
    println!("  mtu:               {}", cfg.interface.mtu);
    println!("  endpoint_cache:    {}", cache_path.display());

    println!("peers ({}):", peers.len());
    for (file_peer, peer) in cfg.peer.iter().zip(peers.iter()) {
        let allowed: Vec<String> = peer.allowed_ips.iter().map(ToString::to_string).collect();
        let cached = cache.get(&peer.node_id);
        let configured = peer
            .endpoint
            .map_or_else(|| "none".to_string(), |a| a.to_string());
        let cached_str = cached.map_or_else(|| "none".to_string(), |a| a.to_string());
        match file_peer.name {
            Some(ref alias) => println!("  - {alias} ({})", hex::encode(peer.node_id)),
            None => println!("  - {}", hex::encode(peer.node_id)),
        }
        println!("      allowed_ips:   {}", allowed.join(", "));
        println!("      endpoint:      {configured}");
        println!("      cached_ep:     {cached_str}");
    }
    Ok(())
}

pub async fn cmd_top(config: Option<PathBuf>) -> Result<(), String> {
    let config_path = resolve_config_path(config)?;
    let cfg = load_config(&config_path)?;
    let sock = ipc_socket_path(&config_path);
    let names = peer_name_map(&cfg.peer);
    let mut interval = tokio::time::interval(Duration::from_secs(1));

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = interval.tick() => {
                print!("\x1b[2J\x1b[H");
                match query_ipc_snapshot(&sock).await {
                    Ok(snapshot) => print_live_snapshot(&snapshot, &names),
                    Err(e) => {
                        println!("zeroweft top: waiting for tunnel IPC at {} ({e})", sock.display());
                    }
                }
                let _ = std::io::stdout().flush();
            }
        }
    }
    Ok(())
}

fn peer_name_map(peers: &[PeerFileConfig]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for p in peers {
        if let Some(ref name) = p.name {
            map.insert(p.public_key.to_ascii_lowercase(), name.clone());
        }
    }
    map
}

fn print_live_snapshot(snapshot: &TunnelStatusSnapshot, names: &HashMap<String, String>) {
    let short_self = snapshot.node_id.get(..12).unwrap_or(&snapshot.node_id);
    let bl = snapshot
        .blocklist_version
        .map_or_else(|| "none".to_string(), |v| format!("v{v}"));
    println!(
        "zeroweft up  node={short_self}  listen={}  uptime={}s  blocklist={bl}",
        snapshot.listen_addr, snapshot.uptime_secs
    );
    println!(
        "{:<22} {:<16} {:<26} {:<9} {:<20} {:<18} LAST RX",
        "PEER", "VIRTUAL IP", "PATH", "RTT", "RATE (TX/RX)", "TOTAL (TX/RX)"
    );
    for p in &snapshot.peers {
        let short_id = p.node_id.get(..8).unwrap_or(&p.node_id);
        let label = match names.get(&p.node_id.to_ascii_lowercase()) {
            Some(name) => format!("{name} ({short_id})"),
            None => short_id.to_string(),
        };
        let vip = p.allowed_ips.first().map_or("-", String::as_str);
        let path = match &p.path {
            PathKind::Direct(addr) => format!("direct ⇄ {addr}"),
            PathKind::Relayed(url) => format!("relayed ⇢ {url}"),
            PathKind::Offline => "offline".to_string(),
        };
        let rtt = p
            .rtt_ms
            .map_or_else(|| "-".to_string(), |ms| format!("{ms:.1}ms"));
        let rate = format!("{}/{}", format_rate(p.tx_bps), format_rate(p.rx_bps));
        let total = format!("{}/{}", format_bytes(p.tx_bytes), format_bytes(p.rx_bytes));
        let last_rx = p
            .last_rx_age_secs
            .map_or_else(|| "never".to_string(), |s| format!("{s}s ago"));
        let suffix = if p.revoked { " [REVOKED]" } else { "" };
        println!(
            "{:<22} {:<16} {:<26} {:<9} {:<20} {:<18} {}{}",
            label, vip, path, rtt, rate, total, last_rx, suffix
        );
    }
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1}GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1}MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1}KiB", b / KIB)
    } else {
        format!("{bytes}B")
    }
}

fn format_rate(bps: u64) -> String {
    format!("{}/s", format_bytes(bps))
}

pub async fn cmd_doctor(config: Option<PathBuf>) -> Result<(), String> {
    println!("zeroweft doctor");
    println!("---------------");

    // 1. Config file existence & Unix 0600 permission check.
    let config_path = resolve_config_path(config)?;
    let cfg_opt = if config_path.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&config_path)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0);
            if mode == 0o600 {
                println!("[ok] config: {} (mode 0600)", config_path.display());
            } else {
                println!(
                    "[warn] config: {} (mode {:04o}; expected 0600)",
                    config_path.display(),
                    mode
                );
            }
        }
        #[cfg(not(unix))]
        {
            println!("[ok] config: {}", config_path.display());
        }
        match load_config(&config_path) {
            Ok(c) => Some(c),
            Err(e) => {
                println!("[fail] config parse: {e}");
                None
            }
        }
    } else {
        println!("[warn] config: {} not found", config_path.display());
        None
    };

    // 1b. Admin-key placement, ACL defaults, and blocklist staleness.
    if let Some(ref cfg) = cfg_opt {
        for line in doctor_security_lines(cfg, zeroweft_net::unix_now_secs()) {
            println!("{line}");
        }
        let dns_enabled = cfg.interface.dns.unwrap_or(true);
        if dns_enabled {
            match cfg.interface.dns_listen {
                Some(addr) if !is_safe_dns_listen_ip(addr.ip()) => {
                    println!(
                        "[warn] dns: dns_listen {addr} binds a non-loopback, non-mesh-virtual IP; peer names/IPs may be enumerable from the LAN"
                    );
                }
                Some(addr) => println!("[ok] split-dns: enabled (listen {addr})"),
                None => println!("[ok] split-dns: enabled (default <virtual_ipv4>:53)"),
            }
        } else {
            println!("[info] split-dns: disabled");
        }
    }

    // 2. Local dual-stack UDP bind + STUN NAT heuristic against 2 independent servers.
    let listen_port = cfg_opt
        .as_ref()
        .map(|c| resolve_listen_port(&c.interface))
        .unwrap_or(0);
    match bind_dual_stack(listen_port).or_else(|_| bind_dual_stack(0)) {
        Ok(socket) => {
            let local = socket.local_addr().ok();
            let port = local.map(|a| a.port()).unwrap_or(0);
            println!(
                "[ok] udp bind: {}",
                local.map_or_else(|| "unknown".into(), |a| a.to_string())
            );

            let stun_list = stun_servers_from_env();
            let s1 = stun_list
                .first()
                .map(String::as_str)
                .unwrap_or("stun.l.google.com:19302");
            let s2 = stun_list
                .get(1)
                .map(String::as_str)
                .unwrap_or("stun.cloudflare.com:3478");
            let r1 = discover_reflexive_addr(&socket, &[s1], DEFAULT_STUN_TIMEOUT).await;
            let r2 = if stun_list.len() >= 2 {
                discover_reflexive_addr(&socket, &[s2], DEFAULT_STUN_TIMEOUT).await
            } else {
                None
            };
            let mut samples = Vec::new();
            if let Some(a1) = r1 {
                samples.push(a1);
            }
            if let Some(a2) = r2 {
                samples.push(a2);
            }
            match classify_nat_heuristic(&samples) {
                NatHeuristic::Cone => {
                    println!(
                        "[ok] stun: {s1} -> {}, {s2} -> {} (Cone NAT / hole-punch friendly)",
                        r1.unwrap(),
                        r2.unwrap()
                    );
                }
                NatHeuristic::Symmetric => {
                    println!(
                        "[warn] stun: {s1} -> {}, {s2} -> {} (Symmetric NAT / relay recommended)",
                        r1.unwrap(),
                        r2.unwrap()
                    );
                }
                NatHeuristic::InconclusiveDualStack => {
                    println!(
                        "[ok] stun: {s1} -> {}, {s2} -> {} (dual-stack single sample per family; NAT type inconclusive)",
                        r1.unwrap(),
                        r2.unwrap()
                    );
                }
                NatHeuristic::InconclusiveSingle if stun_list.len() == 1 => {
                    println!("[ok] stun: {s1} -> {}", samples[0]);
                }
                NatHeuristic::InconclusiveSingle => {
                    if let Some(a1) = r1 {
                        println!(
                            "[warn] stun: {s1} -> {a1}, {s2} -> timeout (NAT type inconclusive)"
                        );
                    } else if let Some(a2) = r2 {
                        println!(
                            "[warn] stun: {s1} -> timeout, {s2} -> {a2} (NAT type inconclusive)"
                        );
                    }
                }
                NatHeuristic::NoResponse => {
                    println!("[warn] stun: both servers timed out (UDP blocked or offline)");
                }
            }

            // 4. Local host NIC candidates + UPnP IGD gateway presence check.
            let candidates = collect_host_candidates(port, MAX_HOST_CANDIDATES);
            if candidates.is_empty() {
                println!("[warn] host candidates: none found");
            } else {
                println!(
                    "[ok] host candidates ({}): {:?}",
                    candidates.len(),
                    candidates
                );
            }
            if let Some(gateway) = discover_upnp_gateway(DEFAULT_UPNP_TIMEOUT).await {
                println!("[ok] upnp igd: discovered gateway {gateway} (read-only probe)");
            } else {
                println!("[info] upnp igd: no gateway discovered");
            }
        }
        Err(e) => {
            println!("[fail] udp bind: {e}");
        }
    }

    // 3. Nostr relay TCP/WSS reachability & connect latency.
    if let Some(ref cfg) = cfg_opt {
        if cfg.discovery.nostr_relays.is_empty() {
            println!("[info] nostr relays: none configured");
        } else {
            for relay in &cfg.discovery.nostr_relays {
                match probe_relay_latency(relay, Duration::from_secs(4)).await {
                    Ok(elapsed) => {
                        println!(
                            "[ok] relay {relay}: connected in {} ms",
                            elapsed.as_millis()
                        );
                    }
                    Err(e) => {
                        println!("[warn] relay {relay}: {e}");
                    }
                }
            }
        }
    }

    // 4b. Clock skew: certs and handshake replay guards assume roughly
    // synced clocks. Report local time and the largest peer offset seen
    // in events.jsonl (recorded by the tunnel as `clock_skew` events).
    {
        let now = zeroweft_net::unix_now_secs();
        let events_path = config_path
            .parent()
            .map(|d| d.join("events.jsonl"))
            .unwrap_or_else(|| PathBuf::from("events.jsonl"));
        match zeroweft_net::summarize_event_log(&events_path)
            .ok()
            .and_then(|st| st.max_clock_skew_secs)
        {
            Some(skew) if skew.abs() > 120 => {
                println!(
                    "[warn] clock: local unix time {now}; a peer's clock differs by {skew}s (certs tolerate ±300s; sync NTP on both machines)"
                );
            }
            Some(skew) => {
                println!("[ok] clock: local unix time {now}; largest peer offset {skew}s");
            }
            None => {
                println!(
                    "[info] clock: local unix time {now}; no peer offset recorded yet (certs tolerate ±300s)"
                );
            }
        }
    }

    // 5. Live IPC socket reachability and connected peer summary.
    let sock = ipc_socket_path(&config_path);
    match query_ipc_snapshot(&sock).await {
        Ok(snapshot) => {
            let established = snapshot
                .peers
                .iter()
                .filter(|p| !matches!(p.path, PathKind::Offline))
                .count();
            println!(
                "[ok] ipc: {} (uptime={}s, peers={}/{})",
                sock.display(),
                snapshot.uptime_secs,
                established,
                snapshot.peers.len()
            );
        }
        Err(_) => {
            println!(
                "[info] ipc: offline (no tunnel running at {})",
                sock.display()
            );
        }
    }

    Ok(())
}

/// Static security posture checks for `zw doctor`: admin private key
/// placement, empty-ACL (allow-all) peers, and on-disk blocklist staleness.
/// Pure with respect to `now` so it can be unit-tested; blocklist contents
/// are read from the configured path.
fn doctor_security_lines(cfg: &FileConfig, now: u64) -> Vec<String> {
    let mut lines = Vec::new();

    // Admin key placement.
    match (
        parse_identity(&cfg.interface),
        parse_admin_pubkey(&cfg.discovery),
    ) {
        (Ok(identity), Ok(Some(admin_pubkey))) if admin_pubkey == identity.node_id() => {
            lines.push(
                "[warn] admin: admin_pubkey == this node's NodeID, so the admin private key lives on this node (small-network mode); for larger networks use `zw init --separate-admin-key` and keep the admin key offline"
                    .to_string(),
            );
        }
        (Ok(_), Ok(Some(_))) => {
            lines.push(
                "[ok] admin: separate admin_pubkey configured (admin key not on this node)"
                    .to_string(),
            );
        }
        (Ok(_), Ok(None)) => {
            lines.push(
                "[info] admin: no admin_pubkey configured; blocklist/roster/epoch gossip cannot be verified"
                    .to_string(),
            );
        }
        (Err(e), _) | (_, Err(e)) => {
            lines.push(format!("[fail] admin: {e}"));
        }
    }

    // ACL defaults: peers without acl_rules allow all traffic.
    if cfg.peer.is_empty() {
        lines.push("[info] acl: no peers configured".to_string());
    } else {
        let open: Vec<String> = cfg
            .peer
            .iter()
            .filter(|p| p.acl_rules.is_empty())
            .map(|p| {
                p.name
                    .clone()
                    .unwrap_or_else(|| p.public_key.chars().take(8).collect())
            })
            .collect();
        if open.is_empty() {
            lines.push(format!(
                "[ok] acl: all {} peer(s) have acl_rules",
                cfg.peer.len()
            ));
        } else {
            lines.push(format!(
                "[warn] acl: {} of {} peer(s) have no acl_rules and default to allow-all ({}); add acl_rules to restrict them",
                open.len(),
                cfg.peer.len(),
                open.join(", ")
            ));
        }
    }

    // On-disk blocklist staleness (a running tunnel may hold a newer one
    // received via gossip).
    let max_age = cfg.discovery.max_blocklist_age_secs;
    match load_blocklist(&cfg.discovery) {
        Ok(Some(list)) => {
            if max_age == 0 {
                lines.push(format!(
                    "[info] blocklist: v{} issued_at={}; staleness check disabled (max_blocklist_age_secs = 0)",
                    list.version, list.issued_at
                ));
            } else if list.issued_at > now {
                lines.push(format!(
                    "[warn] blocklist: v{} issued_at={} is in the future (clock skew?); not treated as stale",
                    list.version, list.issued_at
                ));
            } else if now - list.issued_at > max_age {
                lines.push(format!(
                    "[warn] blocklist: v{} issued_at={} is {}s old, exceeding max_blocklist_age_secs={}; new handshakes will be refused until a fresher blocklist arrives (refresh it or raise/disable the limit)",
                    list.version,
                    list.issued_at,
                    now - list.issued_at,
                    max_age
                ));
            } else {
                lines.push(format!(
                    "[ok] blocklist: v{} issued_at={} ({}s old, limit {}s)",
                    list.version,
                    list.issued_at,
                    now - list.issued_at,
                    max_age
                ));
            }
        }
        Ok(None) => {
            if cfg.discovery.blocklist_path.is_some() {
                lines.push(
                    "[warn] blocklist: blocklist_path configured but no blocklist file found"
                        .to_string(),
                );
            } else {
                lines.push("[info] blocklist: none configured".to_string());
            }
        }
        Err(e) => lines.push(format!("[fail] blocklist: {e}")),
    }

    lines
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NatHeuristic {
    Cone,
    Symmetric,
    InconclusiveDualStack,
    InconclusiveSingle,
    NoResponse,
}

fn classify_nat_heuristic(addrs: &[SocketAddr]) -> NatHeuristic {
    if addrs.is_empty() {
        return NatHeuristic::NoResponse;
    }
    let v4: Vec<SocketAddr> = addrs.iter().copied().filter(|a| a.is_ipv4()).collect();
    let v6: Vec<SocketAddr> = addrs.iter().copied().filter(|a| a.is_ipv6()).collect();
    if v4.windows(2).any(|w| w[0] != w[1]) || v6.windows(2).any(|w| w[0] != w[1]) {
        NatHeuristic::Symmetric
    } else if v4.len() >= 2 || v6.len() >= 2 {
        NatHeuristic::Cone
    } else if !v4.is_empty() && !v6.is_empty() {
        NatHeuristic::InconclusiveDualStack
    } else {
        NatHeuristic::InconclusiveSingle
    }
}

fn is_safe_dns_listen_ip(ip: std::net::IpAddr) -> bool {
    if ip.is_loopback() {
        return true;
    }
    let cgnat: ipnet::Ipv4Net = "100.64.0.0/10".parse().expect("valid CIDR");
    let mesh_v6: ipnet::Ipv6Net = "fd7a:115c:a1e0::/48".parse().expect("valid CIDR");
    match ip {
        std::net::IpAddr::V4(v4) => cgnat.contains(&v4),
        std::net::IpAddr::V6(v6) => mesh_v6.contains(&v6),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::toml_string;
    use zeroweft_core::{Identity, SignedBlocklist};

    fn cfg_from_toml(raw: &str) -> FileConfig {
        toml::from_str(raw).unwrap()
    }

    #[test]
    fn doctor_warns_on_admin_on_node_open_acl_and_stale_blocklist() {
        let admin = Identity::generate(&mut rand_core::OsRng);
        let peer = Identity::generate(&mut rand_core::OsRng);
        let dir = crate::config::test_temp_dir("doctor");
        let bl_path = dir.join("blocklist.bin");
        let now = 2_000_000_000u64;
        let stale = SignedBlocklist::sign(&admin, 3, now - 8 * 86_400, Vec::new());
        std::fs::write(&bl_path, stale.encode()).unwrap();

        let cfg = cfg_from_toml(&format!(
            "[interface]\nprivate_key = {}\n[discovery]\nadmin_pubkey = {}\nblocklist_path = {}\n[[peer]]\npublic_key = {}\nname = \"laptop\"\n",
            toml_string(&hex::encode(admin.ed25519_secret_bytes())),
            toml_string(&hex::encode(admin.node_id())),
            toml_string(&bl_path.display().to_string()),
            toml_string(&hex::encode(peer.node_id())),
        ));
        let lines = doctor_security_lines(&cfg, now);
        let joined = lines.join("\n");
        assert!(joined.contains("[warn] admin:"), "{joined}");
        assert!(joined.contains("small-network mode"), "{joined}");
        assert!(joined.contains("[warn] acl:"), "{joined}");
        assert!(joined.contains("allow-all"), "{joined}");
        assert!(joined.contains("[warn] blocklist:"), "{joined}");
        assert!(joined.contains("max_blocklist_age_secs=604800"), "{joined}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn doctor_ok_for_separate_admin_acl_rules_and_fresh_blocklist() {
        let node = Identity::generate(&mut rand_core::OsRng);
        let admin = Identity::generate(&mut rand_core::OsRng);
        let peer = Identity::generate(&mut rand_core::OsRng);
        let dir = crate::config::test_temp_dir("doctor-ok");
        let bl_path = dir.join("blocklist.bin");
        let now = 2_000_000_000u64;
        let fresh = SignedBlocklist::sign(&admin, 1, now - 60, Vec::new());
        std::fs::write(&bl_path, fresh.encode()).unwrap();

        let cfg = cfg_from_toml(&format!(
            "[interface]\nprivate_key = {}\n[discovery]\nadmin_pubkey = {}\nblocklist_path = {}\n[[peer]]\npublic_key = {}\nacl_rules = [{{ proto = \"tcp\", port = 22, allow = true }}]\n",
            toml_string(&hex::encode(node.ed25519_secret_bytes())),
            toml_string(&hex::encode(admin.node_id())),
            toml_string(&bl_path.display().to_string()),
            toml_string(&hex::encode(peer.node_id())),
        ));
        let lines = doctor_security_lines(&cfg, now);
        let joined = lines.join("\n");
        assert!(joined.contains("[ok] admin:"), "{joined}");
        assert!(joined.contains("[ok] acl:"), "{joined}");
        assert!(joined.contains("[ok] blocklist:"), "{joined}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stun_nat_heuristic_groups_by_address_family() {
        let v4_a: SocketAddr = "42.79.123.145:24671".parse().unwrap();
        let v4_b: SocketAddr = "42.79.123.145:31200".parse().unwrap();
        let v4_diff_ip: SocketAddr = "42.79.123.146:24671".parse().unwrap();
        let v6_a: SocketAddr = "[2001:db8::1]:24671".parse().unwrap();
        let v6_b: SocketAddr = "[2001:db8::1]:31200".parse().unwrap();

        // Mixed family (IPv6 + IPv4) must NOT falsely flag Symmetric NAT.
        assert_eq!(
            classify_nat_heuristic(&[v6_a, v4_a]),
            NatHeuristic::InconclusiveDualStack
        );
        // Same-family matching endpoints -> Cone NAT.
        assert_eq!(classify_nat_heuristic(&[v4_a, v4_a]), NatHeuristic::Cone);
        assert_eq!(classify_nat_heuristic(&[v6_a, v6_a]), NatHeuristic::Cone);
        // Same-family mismatch (port or IP) -> Symmetric NAT.
        assert_eq!(
            classify_nat_heuristic(&[v4_a, v4_b]),
            NatHeuristic::Symmetric
        );
        assert_eq!(
            classify_nat_heuristic(&[v4_a, v4_diff_ip]),
            NatHeuristic::Symmetric
        );
        assert_eq!(
            classify_nat_heuristic(&[v6_a, v6_b]),
            NatHeuristic::Symmetric
        );
        // Single sample / empty.
        assert_eq!(
            classify_nat_heuristic(&[v4_a]),
            NatHeuristic::InconclusiveSingle
        );
        assert_eq!(classify_nat_heuristic(&[]), NatHeuristic::NoResponse);
    }

    #[test]
    fn is_safe_dns_listen_ip_allows_loopback_and_mesh_virtual_only() {
        for safe in ["127.0.0.1", "::1", "100.64.0.1", "fd7a:115c:a1e0::1"] {
            assert!(is_safe_dns_listen_ip(safe.parse().unwrap()), "{safe}");
        }
        for exposed in ["0.0.0.0", "::", "192.168.1.10", "10.0.0.5", "fd00::1"] {
            assert!(
                !is_safe_dns_listen_ip(exposed.parse().unwrap()),
                "{exposed}"
            );
        }
    }

    #[test]
    fn select_publish_seq_handles_explicit_cache_and_discovered() {
        // Explicit 0 rejected.
        assert!(select_publish_seq(Some(0), 5, 10).is_err());

        // Explicit > local cache succeeds without warning.
        assert_eq!(select_publish_seq(Some(10), 5, 0).unwrap(), (10, None));

        // Explicit <= local cache succeeds with warning.
        let (seq, warn) = select_publish_seq(Some(5), 5, 0).unwrap();
        assert_eq!(seq, 5);
        assert!(warn.is_some());

        // Auto chooses max(local_cache, discovered) + 1.
        assert_eq!(select_publish_seq(None, 0, 0).unwrap(), (1, None));
        assert_eq!(select_publish_seq(None, 5, 3).unwrap(), (6, None));
        assert_eq!(
            select_publish_seq(None, 5, 1_760_000_000).unwrap(),
            (1_760_000_001, None)
        );
        assert_eq!(
            select_publish_seq(None, u64::MAX, 0).unwrap(),
            (u64::MAX, None)
        );
    }

    #[test]
    fn read_admin_key_from_reader_bounds_and_rejects_empty() {
        assert!(read_admin_key_from_reader(b"".as_slice()).is_err());
        assert!(read_admin_key_from_reader(b"   \n\t ".as_slice()).is_err());
        let ok = read_admin_key_from_reader(b"abcd1234\n".as_slice()).unwrap();
        assert_eq!(ok.trim(), "abcd1234");
        let oversized = vec![b'a'; MAX_ADMIN_KEY_STDIN_BYTES + 1];
        assert!(read_admin_key_from_reader(oversized.as_slice()).is_err());
    }
}
