#![forbid(unsafe_code)]

//! Async UDP transport, peer routing, endpoint cache, signed revocation
//! enforcement, pluggable discovery (DHT + Nostr + Multi), blind relay fallback,
//! and tunnel event loop.

pub mod acl;
pub mod cache;
pub mod candidates;
pub mod discovery;
pub mod dns;
pub mod event_log;
pub mod local_file;
pub mod peer;
pub mod relay;
pub mod routes;
pub mod stun;
pub mod telemetry;
pub mod tunnel;
pub mod upnp;
pub mod util;

pub use acl::{allow_packet, inspect_l3_packet, parse_acl_rule, AclProto, AclRule};
pub use cache::{relay_cache_scope_id, EndpointCache, RelayListCache};
pub use candidates::{
    collect_host_candidates, is_usable_host_ip, merge_candidates, MAX_HOST_CANDIDATES,
};
pub use discovery::{
    blinded_d_tag, blinded_d_tag_with_epoch, derive_epoch_secret, ensure_crypto_provider,
    open_announcement, open_announcement_with_epoch, relay_list_d_tag, seal_announcement,
    seal_announcement_with_epoch, DhtDiscovery, Discovery, MockDiscovery, MultiDiscovery,
    NoDiscovery, NostrDiscovery, PeerAnnouncement, ANNOUNCEMENT_VERSION, DEFAULT_NETWORK_EPOCH,
    MAX_ANNOUNCEMENT_ADDRS, MAX_ANNOUNCEMENT_BYTES,
};
pub use dns::{
    format_macos_resolver, handle_query, remove_managed_file_if_owned, sanitize_dns_label,
    spawn_split_dns, write_managed_resolver_file, DnsTable, SplitDnsGuard, SplitDnsOsHook,
    DEFAULT_DNS_PORT, DNS_TTL_SECS, INTERNAL_DOMAIN, MACOS_RESOLVER_PATH, MANAGED_HEADER,
};
pub use event_log::{summarize as summarize_event_log, EventLog, EventStats};
pub use peer::{allow_inbound_packet, local_mesh_ips, PeerEntry, PeerSpec, PeerTable};
pub use relay::{
    probe_relay_latency, RelayClient, RelayServer, MAX_RELAY_CLIENTS, MAX_RELAY_FRAME_BYTES,
};
pub use routes::{
    apply_exit_node_socket_mark, dedup_pinned_ipv4s, is_public_ip, is_public_ipv4,
    is_safe_routable_cidr, linux_exit_client_commands, linux_exit_server_commands,
    linux_host_pin_cmd, linux_nat_check_args, linux_nat_rule_args, macos_exit_client_commands,
    macos_host_pin_cmd, parse_linux_default_gateway, parse_macos_default_gateway,
    route_command_args, ExitNodeManager, RouteManager, EXIT_NODE_FWMARK,
    EXIT_NODE_FWMARK_RULE_PRIORITY, EXIT_NODE_MAIN_RULE_PRIORITY, EXIT_NODE_ROUTE_TABLE,
    MESH_IPV4_CIDR,
};
pub use stun::{
    build_binding_request, discover_reflexive_addr, is_stun_response, parse_binding_response,
    parse_stun_tx_id, stun_servers_from_env, DEFAULT_STUN_SERVERS, DEFAULT_STUN_TIMEOUT,
};
pub use telemetry::{query_ipc_snapshot, PathKind, PeerSnapshot, TunnelStatusSnapshot};
pub use tunnel::{
    bind_dual_stack, is_announcement_fresh, lookup_backoff_for_failures, map_target_for_socket,
    normalize_addr, send_udp, udp_socket_buffer_sizes, ExitClientActivateHook, Tunnel,
    TunnelConfig, DEFAULT_DISCOVERY_INTERVAL, DEFAULT_HANDSHAKE_RETRY_INTERVAL,
    DEFAULT_KEEPALIVE_INTERVAL, DEFAULT_MAX_ANNOUNCEMENT_AGE, DEFAULT_PERIODIC_REPUBLISH_INTERVAL,
    DEFAULT_REKEY_INTERVAL, DEFAULT_REPUBLISH_COOLDOWN, DEFAULT_STALE_PEER_TIMEOUT,
    DEFAULT_TICK_INTERVAL, LOOKUP_BACKOFF_MAX, LOOKUP_BACKOFF_MIN, MAX_ANNOUNCEMENT_FUTURE_SKEW,
};
pub use upnp::{
    delete_port_mapping, discover_upnp_gateway, is_upnp_mapping_ok, try_upnp_port_mapping,
    validate_ssdp_location, UpnpLease, DEFAULT_UPNP_TIMEOUT,
};
pub use util::{
    decode_hex_array, random_bytes, short_node_id, unix_now_millis, unix_now_nanos, unix_now_secs,
    HexArrayError,
};
