//! Async UDP transport, peer routing, endpoint cache, and tunnel event loop.

pub mod cache;
pub mod peer;
pub mod tunnel;

pub use cache::EndpointCache;
pub use peer::{PeerEntry, PeerSpec, PeerTable};
pub use tunnel::{
    bind_dual_stack, Tunnel, TunnelConfig, DEFAULT_HANDSHAKE_RETRY_INTERVAL,
    DEFAULT_KEEPALIVE_INTERVAL, DEFAULT_REKEY_INTERVAL, DEFAULT_TICK_INTERVAL,
};
