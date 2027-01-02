#![forbid(unsafe_code)]

//! Pure, zero-I/O cryptographic state machine for zeroweft.

pub mod blocklist;
pub mod cert;
pub mod crypto;
pub mod enroll;
pub mod epoch;
pub mod reassembler;
pub mod relay_list;
pub mod replay;
pub mod roster;
pub mod session;
pub mod wire;

pub use blocklist::{
    BlocklistError, BlocklistGossipReassembler, BlocklistState, SignedBlocklist,
    GOSSIP_PAGE_HEADER_LEN, GOSSIP_PAGE_MAGIC, MAX_GOSSIP_CHUNK_DATA, MAX_GOSSIP_PAGES,
    MAX_REVOKED_NODES,
};
pub use cert::{
    DelegationCert, NodeCert, CLOCK_SKEW_ALLOWANCE_SECS, MAX_CERT_FUTURE_SKEW_SECS,
    MAX_CERT_NAME_LEN, MAX_DELEGATED_CERT_LIFETIME_SECS, MAX_NODE_CERT_LIFETIME_SECS,
    NODE_CERT_VERSION,
};
pub use crypto::{
    compute_mac1, compute_mac2, derive_node_ipv4, derive_node_ipv6,
    derive_x25519_public_from_ed25519, derive_x25519_secret_from_ed25519, verify_bytes,
    verify_mac1, verify_mac2, CookieGuard, Identity, NodeId, PeerConfig, RxSessionHandle,
    SessionKeys, TxSessionHandle,
};
pub use enroll::{
    decode_enroll_uri, encode_enroll_uri, validate_relay_url, DecodedEnroll, ENROLL_URI_PREFIX,
    MAX_RELAY_URL_LEN,
};
pub use epoch::{EpochError, SignedEpochKey, EPOCH_GOSSIP_MAGIC, SIGNED_EPOCH_KEY_LEN};
pub use reassembler::ChunkReassembler;
pub use relay_list::{
    open_relay_list, open_relay_list_at, seal_relay_list, validate_and_dedup_relay_urls,
    SignedRelayList, MAX_RELAY_LIST_FUTURE_SKEW_SECS, MAX_RELAY_URLS, MAX_SEALED_RELAY_LIST_LEN,
    RELAY_LIST_AEAD_CONTEXT, RELAY_LIST_DOMAIN, RELAY_LIST_MAGIC,
};
pub use replay::ReplayWindow;
pub use roster::{
    encode_roster_meta_gossip, encode_roster_page_gossip, RosterBuilder, RosterEntry, RosterError,
    RosterGossipReassembler, RosterMeta, RosterPage, RosterVerifier, MAX_ROSTER_ACLS_PER_ENTRY,
    MAX_ROSTER_FUTURE_SKEW_SECS, MAX_ROSTER_ITEM_LEN, MAX_ROSTER_NAME_LEN, MAX_ROSTER_PAGE_BYTES,
    MAX_ROSTER_ROUTES_PER_ENTRY, ROSTER_META_GOSSIP_MAGIC, ROSTER_PAGE_GOSSIP_MAGIC,
};
pub use session::{ReceiveEvent, ReceiveOutcome, SessionEngine, PREVIOUS_SESSION_LIFETIME_MS};
pub use wire::{
    chunk_message, CookieReply, DataFrameHeader, HandshakeChunk, HsInit, HsResp, Keepalive,
    PacketType, CHUNK_HEADER_LEN, COOKIE_LEN, COOKIE_REPLY_LEN, DATA_HEADER_LEN, DATA_TAG_LEN,
    HS_INIT_LEN, HS_MSG_INIT, HS_MSG_RESP, HS_RESP_LEN, KEEPALIVE_LEN, MAC1_LEN, MAX_CHUNK_PAYLOAD,
    MAX_GOSSIP_PAYLOAD, MLKEM768_CT_LEN, MLKEM768_EK_LEN, PEER_RELAY_HEADER_LEN,
    PEER_RELAY_TAG_LEN, SUITE_X25519_MLKEM768_ED25519,
};

/// Errors returned by explicit outbound operations in `zeroweft-core`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreError {
    /// Attempted to send data or keepalive before a session was established.
    NotEstablished,
    /// AEAD encryption failed.
    EncryptFailed,
    /// Wire buffer is malformed or truncated.
    InvalidWire(&'static str),
}

impl core::fmt::Display for CoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CoreError::NotEstablished => write!(f, "session is not established"),
            CoreError::EncryptFailed => write!(f, "AEAD encryption failed"),
            CoreError::InvalidWire(msg) => write!(f, "invalid wire format: {msg}"),
        }
    }
}

impl std::error::Error for CoreError {}
