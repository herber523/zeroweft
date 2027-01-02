//! Pure handshake and data-plane state machine (`SessionEngine`).
//!
//! Zero async, zero OS clock reads, and zero network I/O. Every method takes
//! caller-provided bytes and monotonic timestamps (`now_ms`) and returns packets
//! or events directly.

use std::sync::{Arc, Mutex};

use ml_kem::kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey};
use ml_kem::{EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use rand_core::CryptoRngCore;
use x25519_dalek::{
    EphemeralSecret, PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret,
};

use crate::crypto::{
    compute_mac1, compute_mac2, init_signature_payload, resp_signature_payload, verify_mac1,
    HybridSecrets, Identity, PeerConfig, SessionKeys,
};
use crate::reassembler::ChunkReassembler;
use crate::replay::ReplayWindow;
use crate::wire::{
    chunk_message, DataFrameHeader, HandshakeChunk, HsInit, HsResp, PacketType, HS_INIT_LEN,
    HS_MSG_INIT, HS_MSG_RESP, HS_RESP_LEN, MAC1_LEN, MLKEM768_EK_LEN,
    SUITE_X25519_MLKEM768_ED25519,
};
use crate::CoreError;

struct SessionSlot {
    keys: SessionKeys,
    replay: Arc<Mutex<ReplayWindow>>,
}

impl SessionSlot {
    fn new(keys: SessionKeys) -> Self {
        Self {
            keys,
            replay: Arc::new(Mutex::new(ReplayWindow::new())),
        }
    }
}

struct PendingHandshake {
    local_index: u32,
    suite_id: u8,
    ephemeral_x25519: X25519StaticSecret,
    mlkem_dk: DecapsulationKey<MlKem768Params>,
    init_body: Vec<u8>,
    last_mac1: [u8; MAC1_LEN],
}

impl core::fmt::Debug for PendingHandshake {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PendingHandshake")
            .field("local_index", &self.local_index)
            .field("suite_id", &self.suite_id)
            .field("ephemeral_x25519", &"<redacted>")
            .field("mlkem_dk", &"<redacted>")
            .finish()
    }
}

/// High-level event produced when a packet is processed by [`SessionEngine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiveEvent {
    /// Packet was ignored (incomplete chunk, invalid MAC1, bad auth, replay, etc.).
    None,
    /// A handshake or in-band rekey completed and installed fresh session keys.
    HandshakeComplete { session_index: u32, is_rekey: bool },
    /// Authenticated, non-replayed L3 payload decrypted from a `DataFrame`.
    Data(Vec<u8>),
    /// Valid `Keepalive` frame received for an active or previous session.
    Keepalive,
    /// Authenticated P2P `SignedBlocklist` gossip payload (encoded bytes).
    BlocklistGossip(Vec<u8>),
}

/// Output of [`SessionEngine::receive_packet`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiveOutcome {
    /// Outbound UDP datagrams to transmit (e.g., chunked `HS_RESP`).
    pub outbound: Vec<Vec<u8>>,
    /// Decoded event for the caller.
    pub event: ReceiveEvent,
}

impl ReceiveOutcome {
    fn silent() -> Self {
        Self {
            outbound: Vec::new(),
            event: ReceiveEvent::None,
        }
    }
}

/// Maximum allowed future clock skew for `HS_INIT` timestamps (120 seconds in nanoseconds).
pub const MAX_HS_FUTURE_SKEW_NS: u64 = 120_000_000_000;

/// Lifetime of the retired `previous` session slot after an in-band rekey (180 seconds).
pub const PREVIOUS_SESSION_LIFETIME_MS: u64 = 180_000;

/// Pure per-peer session state machine supporting hybrid X25519 + ML-KEM-768
/// handshakes, chunk reassembly, stateless MAC1 DoS protection, 64-bit replay
/// protection, and zero-drop in-band rekeying.
pub struct SessionEngine {
    identity: Identity,
    peer: PeerConfig,
    current: Option<SessionSlot>,
    previous: Option<SessionSlot>,
    previous_replaced_at_ms: Option<u64>,
    pending: Option<PendingHandshake>,
    reassembler: ChunkReassembler,
    last_hs_ts: Option<u64>,
    last_peer_clock_skew_secs: Option<i64>,
    last_sent_hs_ts: u64,
    cookie: Option<[u8; 16]>,
    next_msg_id: u16,
}

impl SessionEngine {
    pub fn new(identity: Identity, peer: PeerConfig) -> Self {
        Self {
            identity,
            peer,
            current: None,
            previous: None,
            previous_replaced_at_ms: None,
            pending: None,
            reassembler: ChunkReassembler::default(),
            last_hs_ts: None,
            last_peer_clock_skew_secs: None,
            last_sent_hs_ts: 0,
            cookie: None,
            next_msg_id: 1,
        }
    }

    /// Sets or clears the stateless DoS-protection cookie used to compute `mac2` in `HS_INIT`.
    pub fn set_cookie(&mut self, cookie: Option<[u8; 16]>) {
        self.cookie = cookie;
    }

    /// Returns the `mac1` sent in the current pending `HS_INIT`, if any.
    pub fn pending_mac1(&self) -> Option<[u8; MAC1_LEN]> {
        self.pending.as_ref().map(|p| p.last_mac1)
    }

    pub fn is_established(&self) -> bool {
        self.current.is_some()
    }

    pub fn active_session_index(&self) -> Option<u32> {
        self.current.as_ref().map(|s| s.keys.local_index)
    }

    pub fn previous_session_index(&self) -> Option<u32> {
        self.previous.as_ref().map(|s| s.keys.local_index)
    }

    pub fn pending_session_index(&self) -> Option<u32> {
        self.pending.as_ref().map(|p| p.local_index)
    }

    /// Returns a cloneable fast-path TX handle for the active session, if established.
    pub fn tx_handle(&self) -> Option<crate::crypto::TxSessionHandle> {
        self.current.as_ref().map(|s| s.keys.tx_handle())
    }

    /// Returns cloneable fast-path RX handles for the active and (if still alive)
    /// previous session slots, sharing their replay windows so concurrent fast-path
    /// and slow-path receives never double-accept a counter.
    pub fn rx_handles(&self) -> Vec<crate::crypto::RxSessionHandle> {
        let mut out = Vec::with_capacity(2);
        if let Some(ref s) = self.current {
            out.push(s.keys.rx_handle(Arc::clone(&s.replay)));
        }
        if let Some(ref s) = self.previous {
            out.push(s.keys.rx_handle(Arc::clone(&s.replay)));
        }
        out
    }

    pub fn has_pending_handshake(&self) -> bool {
        self.pending.is_some()
    }

    pub fn last_hs_ts(&self) -> Option<u64> {
        self.last_hs_ts
    }

    /// Signed peer-minus-local clock offset in seconds, measured from the
    /// most recent authenticated `HS_INIT` timestamp. `None` until a
    /// handshake arrives with a local wall-clock reference. Diagnostic
    /// only: never used to accept or reject traffic.
    pub fn last_peer_clock_skew_secs(&self) -> Option<i64> {
        self.last_peer_clock_skew_secs
    }

    /// Seeds the persisted monotonic `HS_INIT` timestamp floor on startup.
    pub fn set_last_hs_ts(&mut self, ts: u64) {
        self.last_hs_ts = Some(self.last_hs_ts.map_or(ts, |prev| prev.max(ts)));
    }

    /// Computes a keyed `PeerRelay` (`0x06`) authentication tag using the current session's
    /// send key, or `None` if no session is established with this peer.
    pub fn compute_peer_relay_tag(
        &self,
        peer_id: &[u8; 32],
        inner: &[u8],
    ) -> Option<[u8; MAC1_LEN]> {
        self.current
            .as_ref()
            .map(|s| s.keys.compute_peer_relay_tag(peer_id, inner))
    }

    /// Verifies a `PeerRelay` (`0x06`) authentication tag in constant time against either
    /// the current or previous session's receive key (preserving zero-drop rekeying).
    pub fn verify_peer_relay_tag(
        &self,
        peer_id: &[u8; 32],
        inner: &[u8],
        tag: &[u8; MAC1_LEN],
    ) -> bool {
        self.current
            .as_ref()
            .is_some_and(|s| s.keys.verify_peer_relay_tag(peer_id, inner, tag))
            || self
                .previous
                .as_ref()
                .is_some_and(|s| s.keys.verify_peer_relay_tag(peer_id, inner, tag))
    }

    /// Drops active, previous, and pending session state immediately (zeroizing keys).
    pub fn reset_session(&mut self) {
        self.current = None;
        self.previous = None;
        self.previous_replaced_at_ms = None;
        self.pending = None;
    }

    pub fn evict_stale_chunks(&mut self, now_ms: u64) {
        self.reassembler.evict_stale(now_ms);
        self.evict_expired_previous(now_ms);
    }

    fn evict_expired_previous(&mut self, now_ms: u64) {
        if self.previous.is_none() {
            return;
        }
        match self.previous_replaced_at_ms {
            Some(replaced_at)
                if now_ms.saturating_sub(replaced_at) >= PREVIOUS_SESSION_LIFETIME_MS =>
            {
                self.previous = None;
                self.previous_replaced_at_ms = None;
            }
            Some(_) => {}
            None => {
                self.previous_replaced_at_ms = Some(now_ms);
            }
        }
    }

    /// Processes a pre-reassembled `HS_INIT` or `HS_RESP` message body directly.
    ///
    /// Useful when the outer UDP transport reassembles chunks per remote address
    /// and dispatches the completed message to the matching peer's `SessionEngine`.
    pub fn handle_reassembled_handshake(
        &mut self,
        raw: &[u8],
        rng: &mut impl CryptoRngCore,
    ) -> ReceiveOutcome {
        self.handle_reassembled_handshake_at(raw, None, rng)
    }

    /// Processes a pre-reassembled `HS_INIT` or `HS_RESP` message body, enforcing an
    /// upper-bound timestamp check (`now_ns + 120s`) when `now_ns` is `Some`.
    pub fn handle_reassembled_handshake_at(
        &mut self,
        raw: &[u8],
        now_ns: Option<u64>,
        rng: &mut impl CryptoRngCore,
    ) -> ReceiveOutcome {
        match raw.first().copied() {
            Some(HS_MSG_INIT) => self.handle_hs_init_at(raw, now_ns, rng),
            Some(HS_MSG_RESP) => self.handle_hs_resp(raw),
            _ => ReceiveOutcome::silent(),
        }
    }

    /// Initiates a fresh hybrid X25519 + ML-KEM-768 handshake (Wire v2) and returns the
    /// chunked UDP datagrams for `HS_INIT`.
    pub fn initiate_handshake(
        &mut self,
        now_ms: u64,
        rng: &mut impl CryptoRngCore,
    ) -> Vec<Vec<u8>> {
        let local_index = self.alloc_index(rng);
        self.initiate_handshake_inner(local_index, now_ms, rng)
    }

    /// Stores `cookie` and immediately re-initiates `HS_INIT` reusing `receiver_index`
    /// so the responder's stateless `CookieGuard` (bound to `(src_ip, receiver_index)`)
    /// accepts the computed `mac2`.
    pub fn retry_handshake_with_cookie(
        &mut self,
        cookie: [u8; 16],
        receiver_index: u32,
        now_ms: u64,
        rng: &mut impl CryptoRngCore,
    ) -> Vec<Vec<u8>> {
        self.cookie = Some(cookie);
        self.initiate_handshake_inner(receiver_index, now_ms, rng)
    }

    fn initiate_handshake_inner(
        &mut self,
        local_index: u32,
        now_ms: u64,
        rng: &mut impl CryptoRngCore,
    ) -> Vec<Vec<u8>> {
        let msg_id = self.alloc_msg_id();
        let suite_id = SUITE_X25519_MLKEM768_ED25519;

        let ephemeral_secret = X25519StaticSecret::random_from_rng(&mut *rng);
        let ephemeral_pub = X25519PublicKey::from(&ephemeral_secret).to_bytes();

        let (mlkem_dk, mlkem_ek) = MlKem768::generate(&mut *rng);
        let mlkem_ek_encoded = mlkem_ek.as_bytes();
        let mut mlkem_ek_bytes = [0u8; MLKEM768_EK_LEN];
        mlkem_ek_bytes.copy_from_slice(mlkem_ek_encoded.as_slice());

        let ts = now_ms.max(self.last_sent_hs_ts.saturating_add(1));
        self.last_sent_hs_ts = ts;

        let unsigned = HsInit::encode_unsigned(
            suite_id,
            local_index,
            &self.identity.node_id(),
            &self.identity.x25519_public(),
            &ephemeral_pub,
            &mlkem_ek_bytes,
            ts,
        );
        let sig_input = init_signature_payload(suite_id, &unsigned, &self.peer.node_id);
        let signature = self.identity.sign(&sig_input);

        let mut init_msg = Vec::with_capacity(HS_INIT_LEN);
        init_msg.extend_from_slice(&unsigned);
        init_msg.extend_from_slice(&signature);

        let mac1 = compute_mac1(&self.peer.node_id, &init_msg);
        init_msg.extend_from_slice(&mac1);
        let init_body = init_msg.clone();
        let mac2 = match self.cookie {
            Some(ref cookie) => compute_mac2(cookie, &init_body),
            None => [0u8; MAC1_LEN],
        };
        init_msg.extend_from_slice(&mac2);
        debug_assert_eq!(init_msg.len(), HS_INIT_LEN);

        self.pending = Some(PendingHandshake {
            local_index,
            suite_id,
            ephemeral_x25519: ephemeral_secret,
            mlkem_dk,
            init_body,
            last_mac1: mac1,
        });

        chunk_message(msg_id, &init_msg)
    }

    /// Initiates an in-band rekey over an existing session without tearing down
    /// the current keys until the new handshake completes.
    pub fn initiate_rekey(&mut self, now_ms: u64, rng: &mut impl CryptoRngCore) -> Vec<Vec<u8>> {
        self.initiate_handshake(now_ms, rng)
    }

    /// Encrypts an L3 plaintext payload into a single `DataFrame` datagram.
    pub fn encrypt_data(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        let slot = self.current.as_mut().ok_or(CoreError::NotEstablished)?;
        slot.keys
            .encrypt_with_header(DataFrameHeader::encode, plaintext)
    }

    /// Encrypts an encoded `SignedBlocklist` inside a `BlocklistGossip` (`0x05`) frame.
    pub fn encrypt_blocklist_gossip(
        &mut self,
        list: &crate::blocklist::SignedBlocklist,
    ) -> Result<Vec<u8>, CoreError> {
        let payload = list.encode();
        if payload.len() > crate::wire::MAX_GOSSIP_PAYLOAD {
            return Err(CoreError::InvalidWire(
                "blocklist gossip payload exceeds MAX_GOSSIP_PAYLOAD",
            ));
        }
        let slot = self.current.as_mut().ok_or(CoreError::NotEstablished)?;
        slot.keys.encrypt_with_header(
            |idx, ctr| DataFrameHeader::encode_with_type(PacketType::BlocklistGossip, idx, ctr),
            &payload,
        )
    }

    /// Encrypts a `SignedBlocklist` as one or more paginated `BlocklistGossip` (`0x05`)
    /// frames, each strictly `<= MAX_GOSSIP_PAYLOAD` (1100 bytes).
    pub fn encrypt_blocklist_gossip_pages(
        &mut self,
        list: &crate::blocklist::SignedBlocklist,
    ) -> Result<Vec<Vec<u8>>, CoreError> {
        let slot = self.current.as_mut().ok_or(CoreError::NotEstablished)?;
        let pages = list.encode_gossip_pages();
        let mut frames = Vec::with_capacity(pages.len());
        for page in pages {
            let frame = slot.keys.encrypt_with_header(
                |idx, ctr| DataFrameHeader::encode_with_type(PacketType::BlocklistGossip, idx, ctr),
                &page,
            )?;
            frames.push(frame);
        }
        Ok(frames)
    }

    /// Encrypts an arbitrary small payload inside a `BlocklistGossip` frame
    /// (used for enrollment first-claim announcements).
    pub fn encrypt_gossip_payload(&mut self, payload: &[u8]) -> Result<Vec<u8>, CoreError> {
        if payload.len() > crate::wire::MAX_GOSSIP_PAYLOAD {
            return Err(CoreError::InvalidWire("gossip payload too large"));
        }
        let slot = self.current.as_mut().ok_or(CoreError::NotEstablished)?;
        slot.keys.encrypt_with_header(
            |idx, ctr| DataFrameHeader::encode_with_type(PacketType::BlocklistGossip, idx, ctr),
            payload,
        )
    }

    /// Produces an AEAD-authenticated `Keepalive` (`0x03`) frame for the active session.
    pub fn make_keepalive(&mut self) -> Result<Vec<u8>, CoreError> {
        let slot = self.current.as_mut().ok_or(CoreError::NotEstablished)?;
        slot.keys.encrypt_with_header(
            |idx, ctr| DataFrameHeader::encode_with_type(PacketType::Keepalive, idx, ctr),
            &[],
        )
    }

    /// Processes a single incoming UDP datagram and returns any outbound datagrams
    /// plus the decoded event.
    pub fn receive_packet(
        &mut self,
        packet: &[u8],
        now_ms: u64,
        rng: &mut impl CryptoRngCore,
    ) -> ReceiveOutcome {
        self.evict_expired_previous(now_ms);
        let Some(&first) = packet.first() else {
            return ReceiveOutcome::silent();
        };
        match PacketType::from_byte(first) {
            Some(PacketType::HandshakeChunk) => self.handle_chunk(packet, now_ms, rng),
            Some(PacketType::DataFrame)
            | Some(PacketType::BlocklistGossip)
            | Some(PacketType::Keepalive) => self.handle_data(packet, now_ms),
            Some(PacketType::CookieReply)
            | Some(PacketType::PeerRelay)
            | Some(PacketType::CertPresent)
            | None => ReceiveOutcome::silent(),
        }
    }

    fn handle_chunk(
        &mut self,
        packet: &[u8],
        now_ms: u64,
        rng: &mut impl CryptoRngCore,
    ) -> ReceiveOutcome {
        let Ok(chunk) = HandshakeChunk::decode(packet) else {
            return ReceiveOutcome::silent();
        };
        let Some(raw) = self.reassembler.insert(chunk, now_ms) else {
            return ReceiveOutcome::silent();
        };
        match raw.first().copied() {
            Some(HS_MSG_INIT) => {
                let out = self.handle_hs_init(&raw, rng);
                if matches!(
                    out.event,
                    ReceiveEvent::HandshakeComplete { is_rekey: true, .. }
                ) {
                    self.previous_replaced_at_ms = Some(now_ms);
                }
                out
            }
            Some(HS_MSG_RESP) => {
                let out = self.handle_hs_resp(&raw);
                if matches!(
                    out.event,
                    ReceiveEvent::HandshakeComplete { is_rekey: true, .. }
                ) {
                    self.previous_replaced_at_ms = Some(now_ms);
                }
                out
            }
            _ => ReceiveOutcome::silent(),
        }
    }

    fn handle_hs_init(&mut self, raw: &[u8], rng: &mut impl CryptoRngCore) -> ReceiveOutcome {
        self.handle_hs_init_at(raw, None, rng)
    }

    fn handle_hs_init_at(
        &mut self,
        raw: &[u8],
        now_ns: Option<u64>,
        rng: &mut impl CryptoRngCore,
    ) -> ReceiveOutcome {
        let Ok(init) = HsInit::decode(raw) else {
            return ReceiveOutcome::silent();
        };
        let (unsigned, mac1_body, sig, mac1, init_body, _mac2) = HsInit::split_raw(raw);

        // Stateless DoS protection: drop silently if MAC1 does not match our NodeID.
        if !verify_mac1(&self.identity.node_id(), mac1_body, mac1) {
            return ReceiveOutcome::silent();
        }
        // Only accept handshakes from the configured peer identity.
        if init.initiator_node_id != self.peer.node_id
            || init.initiator_static_x25519 != self.peer.x25519_public
        {
            return ReceiveOutcome::silent();
        }
        // Reject far-future timestamps to prevent permanent peer lockout via poisoned floor.
        if let Some(now) = now_ns {
            if init.timestamp_ms > now.saturating_add(MAX_HS_FUTURE_SKEW_NS) {
                return ReceiveOutcome::silent();
            }
        }
        // Reject replayed HS_INIT messages with non-increasing timestamps BEFORE running
        // Ed25519 signature verification (update last_hs_ts only after signature verifies).
        if self
            .last_hs_ts
            .is_some_and(|prev| init.timestamp_ms <= prev)
        {
            return ReceiveOutcome::silent();
        }
        let sig_input = init_signature_payload(init.suite_id, unsigned, &self.identity.node_id());
        if !self.peer.verify(&sig_input, sig) {
            return ReceiveOutcome::silent();
        }
        // Simultaneous handshake glare arbitration (NAT-safe): NEVER drop a valid
        // inbound HS_INIT, because our outbound HS_INIT may have been dropped by a
        // peer's closed NAT pinhole. The lower NodeId yields by clearing `pending`
        // so a late HS_RESP cannot overwrite the responder session; the higher NodeId
        // still answers while keeping `pending` intact so if its own outbound HS_INIT
        // made it through, the arriving HS_RESP promotes cleanly (shifting the
        // responder session to `previous` for zero-drop decryption).
        if self.pending.is_some() && self.identity.node_id() < self.peer.node_id {
            self.pending = None;
        }
        self.last_hs_ts = Some(init.timestamp_ms);
        if let Some(now) = now_ns {
            // timestamp_ms carries nanoseconds despite the name (wire v2).
            self.last_peer_clock_skew_secs =
                Some((init.timestamp_ms as i128 - now as i128).div_euclid(1_000_000_000) as i64);
        }

        let ek = EncapsulationKey::<MlKem768Params>::from_bytes((&init.mlkem_ek).into());
        let Ok((mlkem_ct, mlkem_ss)) = ek.encapsulate(&mut *rng) else {
            return ReceiveOutcome::silent();
        };
        let mut mlkem_ct_bytes = [0u8; 1088];
        mlkem_ct_bytes.copy_from_slice(mlkem_ct.as_slice());
        let mut mlkem_shared = [0u8; 32];
        mlkem_shared.copy_from_slice(mlkem_ss.as_slice());

        let resp_index = self.alloc_index(rng);
        let msg_id = self.alloc_msg_id();

        let resp_eph = EphemeralSecret::random_from_rng(&mut *rng);
        let resp_eph_pub = X25519PublicKey::from(&resp_eph).to_bytes();
        let x25519_ephemeral = resp_eph
            .diffie_hellman(&X25519PublicKey::from(init.ephemeral_x25519))
            .to_bytes();
        let x25519_static = self.identity.x25519_dh(&self.peer.x25519_public);

        let resp_unsigned = HsResp::encode_unsigned(
            resp_index,
            init.sender_index,
            &self.identity.node_id(),
            &resp_eph_pub,
            &mlkem_ct_bytes,
        );
        let resp_sig_input = resp_signature_payload(init.suite_id, init_body, &resp_unsigned);
        let resp_sig = self.identity.sign(&resp_sig_input);

        let mut resp_msg = Vec::with_capacity(HS_RESP_LEN);
        resp_msg.extend_from_slice(&resp_unsigned);
        resp_msg.extend_from_slice(&resp_sig);
        let mac1 = compute_mac1(&self.peer.node_id, &resp_msg);
        let resp_body = resp_msg.clone();
        resp_msg.extend_from_slice(&mac1);
        debug_assert_eq!(resp_msg.len(), HS_RESP_LEN);

        let keys = SessionKeys::derive(
            init.suite_id,
            false,
            resp_index,
            init.sender_index,
            HybridSecrets {
                x25519_ephemeral,
                x25519_static,
                mlkem_shared,
            },
            init_body,
            &resp_body,
        );

        let is_rekey = self.install_session(keys);
        ReceiveOutcome {
            outbound: chunk_message(msg_id, &resp_msg),
            event: ReceiveEvent::HandshakeComplete {
                session_index: resp_index,
                is_rekey,
            },
        }
    }

    fn handle_hs_resp(&mut self, raw: &[u8]) -> ReceiveOutcome {
        let Ok(resp) = HsResp::decode(raw) else {
            return ReceiveOutcome::silent();
        };
        let (unsigned, resp_body, sig, mac1) = HsResp::split_raw(raw);

        // Stateless DoS protection: drop silently if MAC1 does not match our NodeID.
        if !verify_mac1(&self.identity.node_id(), resp_body, mac1) {
            return ReceiveOutcome::silent();
        }
        if resp.responder_node_id != self.peer.node_id {
            return ReceiveOutcome::silent();
        }
        let Some(ref pending) = self.pending else {
            return ReceiveOutcome::silent();
        };
        if resp.receiver_index != pending.local_index {
            return ReceiveOutcome::silent();
        }
        let sig_input = resp_signature_payload(pending.suite_id, &pending.init_body, unsigned);
        if !self.peer.verify(&sig_input, sig) {
            return ReceiveOutcome::silent();
        }

        let pending = self.pending.take().unwrap();
        let ct = ml_kem::Ciphertext::<MlKem768>::from(resp.mlkem_ct);
        let Ok(mlkem_ss) = pending.mlkem_dk.decapsulate(&ct) else {
            return ReceiveOutcome::silent();
        };
        let mut mlkem_shared = [0u8; 32];
        mlkem_shared.copy_from_slice(mlkem_ss.as_slice());

        let x25519_ephemeral = pending
            .ephemeral_x25519
            .diffie_hellman(&X25519PublicKey::from(resp.ephemeral_x25519))
            .to_bytes();
        let x25519_static = self.identity.x25519_dh(&self.peer.x25519_public);

        let local_index = pending.local_index;
        let keys = SessionKeys::derive(
            pending.suite_id,
            true,
            local_index,
            resp.sender_index,
            HybridSecrets {
                x25519_ephemeral,
                x25519_static,
                mlkem_shared,
            },
            &pending.init_body,
            resp_body,
        );

        let is_rekey = self.install_session(keys);
        ReceiveOutcome {
            outbound: Vec::new(),
            event: ReceiveEvent::HandshakeComplete {
                session_index: local_index,
                is_rekey,
            },
        }
    }

    fn handle_data(&mut self, packet: &[u8], now_ms: u64) -> ReceiveOutcome {
        self.evict_expired_previous(now_ms);
        let Ok((hdr, aad, ct)) = DataFrameHeader::decode(packet) else {
            return ReceiveOutcome::silent();
        };
        let slot = if self
            .current
            .as_ref()
            .is_some_and(|s| s.keys.local_index == hdr.receiver_index)
        {
            self.current.as_mut().unwrap()
        } else if self
            .previous
            .as_ref()
            .is_some_and(|s| s.keys.local_index == hdr.receiver_index)
        {
            self.previous.as_mut().unwrap()
        } else {
            return ReceiveOutcome::silent();
        };

        {
            let replay = slot.replay.lock().unwrap_or_else(|e| e.into_inner());
            if !replay.check(hdr.counter) {
                return ReceiveOutcome::silent();
            }
        }
        let Some(plaintext) = slot.keys.decrypt(hdr.counter, aad, ct) else {
            return ReceiveOutcome::silent();
        };
        {
            let mut replay = slot.replay.lock().unwrap_or_else(|e| e.into_inner());
            if !replay.check(hdr.counter) {
                return ReceiveOutcome::silent();
            }
            replay.accept(hdr.counter);
        }
        let event = if packet[0] == PacketType::BlocklistGossip as u8 {
            if plaintext.len() > crate::wire::MAX_GOSSIP_PAYLOAD {
                return ReceiveOutcome::silent();
            }
            ReceiveEvent::BlocklistGossip(plaintext)
        } else if packet[0] == PacketType::Keepalive as u8 {
            if !plaintext.is_empty() {
                return ReceiveOutcome::silent();
            }
            ReceiveEvent::Keepalive
        } else {
            ReceiveEvent::Data(plaintext)
        };
        ReceiveOutcome {
            outbound: Vec::new(),
            event,
        }
    }

    fn install_session(&mut self, keys: SessionKeys) -> bool {
        let prev = self.current.take();
        let is_rekey = prev.is_some();
        self.previous = prev;
        self.previous_replaced_at_ms = None;
        self.current = Some(SessionSlot::new(keys));
        is_rekey
    }

    fn alloc_index(&mut self, rng: &mut impl CryptoRngCore) -> u32 {
        loop {
            let idx = rng.next_u32();
            if idx != 0
                && self
                    .current
                    .as_ref()
                    .is_none_or(|s| s.keys.local_index != idx)
                && self
                    .previous
                    .as_ref()
                    .is_none_or(|s| s.keys.local_index != idx)
                && self.pending.as_ref().is_none_or(|p| p.local_index != idx)
            {
                return idx;
            }
        }
    }

    fn alloc_msg_id(&mut self) -> u16 {
        let id = self.next_msg_id;
        self.next_msg_id = self.next_msg_id.wrapping_add(1).max(1);
        id
    }
}
