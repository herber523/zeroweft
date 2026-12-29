//! Async UDP transport, peer routing, endpoint cache, signed revocation
//! enforcement, pluggable discovery, and tunnel event loop.

pub mod cache;
pub mod discovery;
pub mod peer;
pub mod tunnel;

pub use cache::EndpointCache;
pub use discovery::{
    DhtDiscovery, Discovery, MockDiscovery, NoDiscovery, PeerAnnouncement, ANNOUNCEMENT_VERSION,
    MAX_ANNOUNCEMENT_ADDRS, MAX_ANNOUNCEMENT_BYTES,
};
pub use peer::{PeerEntry, PeerSpec, PeerTable};
pub use tunnel::{
    bind_dual_stack, Tunnel, TunnelConfig, DEFAULT_DISCOVERY_INTERVAL,
    DEFAULT_HANDSHAKE_RETRY_INTERVAL, DEFAULT_KEEPALIVE_INTERVAL, DEFAULT_REKEY_INTERVAL,
    DEFAULT_TICK_INTERVAL,
};
