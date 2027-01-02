//! Pure-Rust cryptographic primitives and BLAKE3 key schedule.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use chacha20poly1305::aead::{Aead, AeadInPlace, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce, Tag};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::CryptoRngCore;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::replay::ReplayWindow;
use crate::CoreError;

/// 32-byte Ed25519 verifying key used as the peer's NodeID.
pub type NodeId = [u8; 32];

/// Length of WireGuard-style stateless DoS protection MAC1 in bytes.
pub const MAC1_LEN: usize = 16;

const MAC1_LABEL: &[u8] = b"zeroweft-v1-mac1";
const TRANSCRIPT_INIT_LABEL: &[u8] = b"zeroweft-v2-hs-init-sig";
const TRANSCRIPT_RESP_LABEL: &[u8] = b"zeroweft-v2-hs-resp-sig";
const KDF_CONTEXT: &str = "zeroweft-v2-session-keys";
const PEER_RELAY_AUTH_LABEL: &[u8] = b"zeroweft-v2-peer-relay-auth";
const NODE_IPV4_LABEL: &[u8] = b"zeroweft-v1-ipv4";
const NODE_IPV6_LABEL: &[u8] = b"zeroweft-v1-ipv6";

/// Derives a static X25519 secret key from an Ed25519 private key seed.
pub fn derive_x25519_secret_from_ed25519(ed25519_secret: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(ed25519_secret).to_scalar_bytes()
}

/// Derives the corresponding static X25519 public key from a NodeID (Ed25519 public key).
pub fn derive_x25519_public_from_ed25519(node_id: &NodeId) -> Option<[u8; 32]> {
    VerifyingKey::from_bytes(node_id)
        .ok()
        .map(|vk| vk.to_montgomery().to_bytes())
}

/// Deterministically maps a `NodeId` into `100.64.0.0/10`, avoiding `.0` and `.255` host edges.
pub fn derive_node_ipv4(node_id: &NodeId) -> Ipv4Addr {
    let mut h = blake3::Hasher::new();
    h.update(NODE_IPV4_LABEL);
    h.update(node_id);
    let digest = h.finalize();
    let b = digest.as_bytes();
    let second = 64 + (b[0] & 0x3f);
    let third = b[1];
    let fourth = match b[2] {
        0 => 1,
        255 => 254,
        v => v,
    };
    Ipv4Addr::new(100, second, third, fourth)
}

/// Deterministically maps a `NodeId` into `fd7a::/16`.
pub fn derive_node_ipv6(node_id: &NodeId) -> Ipv6Addr {
    let mut h = blake3::Hasher::new();
    h.update(NODE_IPV6_LABEL);
    h.update(node_id);
    let digest = h.finalize();
    let mut octets = [0u8; 16];
    octets[0] = 0xfd;
    octets[1] = 0x7a;
    octets[2..16].copy_from_slice(&digest.as_bytes()[..14]);
    Ipv6Addr::from(octets)
}

/// Local node static identity: Ed25519 signing key + X25519 static secret.
#[derive(Clone, ZeroizeOnDrop)]
pub struct Identity {
    signing_key: SigningKey,
    x25519_secret: X25519StaticSecret,
}

impl core::fmt::Debug for Identity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Identity")
            .field("node_id", &self.node_id())
            .field("signing_key", &"<redacted>")
            .field("x25519_secret", &"<redacted>")
            .finish()
    }
}

impl Identity {
    /// Generates a fresh random Ed25519 identity and derives its static X25519 key
    /// consistently with [`Identity::from_ed25519_bytes`].
    pub fn generate(rng: &mut impl CryptoRngCore) -> Self {
        let signing_key = SigningKey::generate(rng);
        let x25519_secret = X25519StaticSecret::from(signing_key.to_scalar_bytes());
        Self {
            signing_key,
            x25519_secret,
        }
    }

    /// Reconstructs an identity from raw 32-byte secret key material.
    pub fn from_bytes(ed25519_secret: [u8; 32], x25519_secret: [u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(&ed25519_secret),
            x25519_secret: X25519StaticSecret::from(x25519_secret),
        }
    }

    /// Reconstructs an identity from a single Ed25519 secret key, deriving its
    /// static X25519 key via `signing_key.to_scalar_bytes()`.
    pub fn from_ed25519_bytes(ed25519_secret: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&ed25519_secret);
        let x25519_secret = X25519StaticSecret::from(signing_key.to_scalar_bytes());
        Self {
            signing_key,
            x25519_secret,
        }
    }

    /// Returns the raw 32-byte Ed25519 secret key bytes.
    pub fn ed25519_secret_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    /// Returns the raw 32-byte X25519 secret key bytes.
    pub fn x25519_secret_bytes(&self) -> [u8; 32] {
        self.x25519_secret.to_bytes()
    }

    /// Returns this node's 32-byte NodeID (Ed25519 public key).
    pub fn node_id(&self) -> NodeId {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Returns this node's 32-byte X25519 static public key.
    pub fn x25519_public(&self) -> [u8; 32] {
        X25519PublicKey::from(&self.x25519_secret).to_bytes()
    }

    /// Returns this node's static public configuration as a `PeerConfig`.
    pub fn public_config(&self) -> PeerConfig {
        PeerConfig {
            node_id: self.node_id(),
            x25519_public: self.x25519_public(),
        }
    }

    /// Signs an arbitrary domain-separated payload with this node's Ed25519 identity key.
    pub fn sign_bytes(&self, msg: &[u8]) -> [u8; 64] {
        self.signing_key.sign(msg).to_bytes()
    }

    pub(crate) fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.sign_bytes(msg)
    }

    pub(crate) fn x25519_dh(&self, peer_public: &[u8; 32]) -> [u8; 32] {
        let pk = X25519PublicKey::from(*peer_public);
        self.x25519_secret.diffie_hellman(&pk).to_bytes()
    }
}

/// Static public identity of a remote peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerConfig {
    pub node_id: NodeId,
    pub x25519_public: [u8; 32],
}

/// Verifies an Ed25519 signature against a 32-byte NodeID.
pub fn verify_bytes(pubkey: &NodeId, msg: &[u8], sig_bytes: &[u8; 64]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(pubkey) else {
        return false;
    };
    let sig = Signature::from_bytes(sig_bytes);
    vk.verify(msg, &sig).is_ok()
}

impl PeerConfig {
    pub(crate) fn verify(&self, msg: &[u8], sig_bytes: &[u8; 64]) -> bool {
        verify_bytes(&self.node_id, msg, sig_bytes)
    }
}

/// Computes the 16-byte WireGuard-style MAC1 over `body` keyed by the recipient's NodeID.
pub fn compute_mac1(recipient_node_id: &NodeId, body: &[u8]) -> [u8; MAC1_LEN] {
    let mut key_hasher = blake3::Hasher::new();
    key_hasher.update(MAC1_LABEL);
    key_hasher.update(recipient_node_id);
    let mac_key = *key_hasher.finalize().as_bytes();

    let mut mac_hasher = blake3::Hasher::new_keyed(&mac_key);
    mac_hasher.update(body);
    let full = mac_hasher.finalize();

    let mut out = [0u8; MAC1_LEN];
    out.copy_from_slice(&full.as_bytes()[..MAC1_LEN]);
    out
}

/// Constant-time verification of a 16-byte MAC1.
pub fn verify_mac1(recipient_node_id: &NodeId, body: &[u8], mac1: &[u8; MAC1_LEN]) -> bool {
    let expected = compute_mac1(recipient_node_id, body);
    constant_time_eq(&expected, mac1)
}

/// Computes a 16-byte MAC2 tag keyed by a stateless DoS-protection cookie.
pub fn compute_mac2(cookie: &[u8; 16], body: &[u8]) -> [u8; MAC1_LEN] {
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(cookie);
    let mac = blake3::Hasher::new_keyed(&key).update(body).finalize();
    let mut out = [0u8; MAC1_LEN];
    out.copy_from_slice(&mac.as_bytes()[..MAC1_LEN]);
    out
}

/// Constant-time verification of a 16-byte MAC2 tag.
pub fn verify_mac2(cookie: &[u8; 16], body: &[u8], mac2: &[u8; MAC1_LEN]) -> bool {
    let expected = compute_mac2(cookie, body);
    constant_time_eq(&expected, mac2)
}

const COOKIE_ROTATION_MS: u64 = 120_000;

/// Rotating-secret stateless cookie generator/verifier for DoS protection under load.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CookieGuard {
    secret: [u8; 32],
    last_rotated_ms: u64,
}

impl core::fmt::Debug for CookieGuard {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CookieGuard")
            .field("secret", &"<redacted>")
            .field("last_rotated_ms", &self.last_rotated_ms)
            .finish()
    }
}

impl CookieGuard {
    pub fn new(rng: &mut impl CryptoRngCore, now_ms: u64) -> Self {
        let mut secret = [0u8; 32];
        rng.fill_bytes(&mut secret);
        Self {
            secret,
            last_rotated_ms: now_ms,
        }
    }

    pub fn maybe_rotate(&mut self, rng: &mut impl CryptoRngCore, now_ms: u64) {
        if now_ms.saturating_sub(self.last_rotated_ms) >= COOKIE_ROTATION_MS {
            rng.fill_bytes(&mut self.secret);
            self.last_rotated_ms = now_ms;
        }
    }

    /// Issues a 16-byte stateless cookie bound to `(src_ip, receiver_index)`.
    pub fn issue_cookie(&self, src_ip: &[u8], receiver_index: u32) -> [u8; 16] {
        let mut h = blake3::Hasher::new_keyed(&self.secret);
        h.update(src_ip);
        h.update(&receiver_index.to_be_bytes());
        let mut out = [0u8; 16];
        out.copy_from_slice(&h.finalize().as_bytes()[..16]);
        out
    }

    /// Constant-time check that `cookie` matches the current rotating secret.
    pub fn verify_cookie(&self, src_ip: &[u8], receiver_index: u32, cookie: &[u8; 16]) -> bool {
        let expected = self.issue_cookie(src_ip, receiver_index);
        constant_time_eq(&expected, cookie)
    }

    /// Builds a compact 37-byte `CookieReply` packet for the given sender.
    pub fn build_reply(
        &self,
        src_ip: &[u8],
        receiver_index: u32,
        mac1: &[u8; MAC1_LEN],
    ) -> crate::wire::CookieReply {
        let cookie = self.issue_cookie(src_ip, receiver_index);
        let mac2 = compute_mac2(&cookie, mac1);
        crate::wire::CookieReply {
            receiver_index,
            cookie,
            mac2,
        }
    }
}

/// Builds the domain-separated message signed by the initiator in `HS_INIT`.
/// Binds `suite_id` explicitly to prevent suite downgrade attacks.
pub(crate) fn init_signature_payload(
    suite_id: u8,
    init_unsigned: &[u8],
    responder_node_id: &NodeId,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(TRANSCRIPT_INIT_LABEL);
    h.update(&[suite_id]);
    h.update(responder_node_id);
    h.update(init_unsigned);
    *h.finalize().as_bytes()
}

/// Builds the domain-separated message signed by the responder in `HS_RESP`.
/// Binds `suite_id` explicitly to prevent suite downgrade attacks.
pub(crate) fn resp_signature_payload(
    suite_id: u8,
    init_body: &[u8],
    resp_unsigned: &[u8],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(TRANSCRIPT_RESP_LABEL);
    h.update(&[suite_id]);
    h.update(init_body);
    h.update(resp_unsigned);
    *h.finalize().as_bytes()
}

/// Shared secrets gathered from the hybrid X25519 + ML-KEM-768 handshake.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HybridSecrets {
    pub x25519_ephemeral: [u8; 32],
    pub x25519_static: [u8; 32],
    pub mlkem_shared: [u8; 32],
}

impl core::fmt::Debug for HybridSecrets {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HybridSecrets")
            .field("x25519_ephemeral", &"<redacted>")
            .field("x25519_static", &"<redacted>")
            .field("mlkem_shared", &"<redacted>")
            .finish()
    }
}

/// Maximum number of frames encrypted under a single directional key (`2^32`,
/// per SPEC §4). Valid counters are `0..MAX_SESSION_MESSAGES`; reaching this
/// ceiling fails closed rather than wrapping or reusing a nonce.
pub const MAX_SESSION_MESSAGES: u64 = 1u64 << 32;

// Compile-time proof that `chacha20poly1305` zeroizes expanded key material on drop.
const fn _assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
const _: () = _assert_zeroize_on_drop::<ChaCha20Poly1305>();

fn reserve_send_counter(counter: &AtomicU64) -> Result<u64, CoreError> {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        if current >= MAX_SESSION_MESSAGES {
            return Err(CoreError::EncryptFailed);
        }
        match counter.compare_exchange_weak(
            current,
            current + 1,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return Ok(current),
            Err(actual) => current = actual,
        }
    }
}

/// Cloneable, lock-free TX encryption handle sharing the session's atomic
/// nonce counter so concurrent fast-path and slow-path sends never reuse a nonce.
///
/// Key material inside `send_cipher` is zeroized on drop via `chacha20poly1305`'s
/// `ZeroizeOnDrop` implementation (verified by compile-time assertion above).
#[derive(Clone)]
pub struct TxSessionHandle {
    pub remote_index: u32,
    send_cipher: ChaCha20Poly1305,
    send_counter: Arc<AtomicU64>,
}

impl core::fmt::Debug for TxSessionHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TxSessionHandle")
            .field("remote_index", &self.remote_index)
            .field("send_cipher", &"<redacted>")
            .field("send_counter", &self.send_counter.load(Ordering::Relaxed))
            .finish()
    }
}

impl TxSessionHandle {
    /// Encrypts an L3 plaintext payload into `out` as a wire `DataFrame`, reusing
    /// `out`'s existing heap allocation.
    pub fn encrypt_data_into(&self, plaintext: &[u8], out: &mut Vec<u8>) -> Result<(), CoreError> {
        let counter = reserve_send_counter(&self.send_counter)?;
        let header = crate::wire::DataFrameHeader::encode(self.remote_index, counter);
        let nonce = counter_nonce(counter);
        out.clear();
        out.reserve(header.len() + plaintext.len() + 16);
        out.extend_from_slice(&header);
        out.extend_from_slice(plaintext);
        let tag = self
            .send_cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nonce), &header, &mut out[header.len()..])
            .map_err(|_| CoreError::EncryptFailed)?;
        out.extend_from_slice(&tag);
        Ok(())
    }
}

/// Cloneable, lock-free RX decryption handle sharing the session's replay window
/// so concurrent fast-path and slow-path (roaming/rekey) receives never
/// double-accept a sequence number.
///
/// Key material inside `recv_cipher` is zeroized on drop via `chacha20poly1305`'s
/// `ZeroizeOnDrop` implementation (verified by compile-time assertion above).
#[derive(Clone)]
pub struct RxSessionHandle {
    pub local_index: u32,
    recv_cipher: ChaCha20Poly1305,
    replay: Arc<Mutex<ReplayWindow>>,
}

impl core::fmt::Debug for RxSessionHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RxSessionHandle")
            .field("local_index", &self.local_index)
            .field("recv_cipher", &"<redacted>")
            .finish()
    }
}

impl RxSessionHandle {
    /// Checks the replay window, decrypts `ct_and_tag` directly into `out[offset..]`
    /// (writing `pt_len = ct_and_tag.len() - DATA_TAG_LEN` bytes with zero intermediate
    /// plaintext allocation), verifies the AEAD tag BEFORE advancing the replay window,
    /// and truncates `out` to `offset + pt_len`.
    ///
    /// Returns `false` (fail-closed) on truncation, replay, or authentication failure.
    pub fn decrypt_data_into(
        &self,
        counter: u64,
        aad: &[u8],
        ct_and_tag: &[u8],
        offset: usize,
        out: &mut Vec<u8>,
    ) -> bool {
        if ct_and_tag.len() < crate::wire::DATA_TAG_LEN {
            return false;
        }
        {
            let replay = self.replay.lock().unwrap_or_else(|e| e.into_inner());
            if !replay.check(counter) {
                return false;
            }
        }
        let pt_len = ct_and_tag.len() - crate::wire::DATA_TAG_LEN;
        let (ct, tag_bytes) = ct_and_tag.split_at(pt_len);
        out.clear();
        let needed = offset.saturating_add(pt_len);
        if out.capacity() < needed {
            out.reserve(needed - out.capacity());
        }
        out.resize(offset, 0);
        out.extend_from_slice(ct);

        let nonce = counter_nonce(counter);
        let tag = Tag::from_slice(tag_bytes);
        if self
            .recv_cipher
            .decrypt_in_place_detached(Nonce::from_slice(&nonce), aad, &mut out[offset..], tag)
            .is_err()
        {
            out.clear();
            return false;
        }

        let mut replay = self.replay.lock().unwrap_or_else(|e| e.into_inner());
        if !replay.check(counter) {
            out.clear();
            return false;
        }
        replay.accept(counter);
        true
    }
}

/// Symmetric session keys derived from hybrid X25519 + ML-KEM-768 handshake.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SessionKeys {
    pub local_index: u32,
    pub remote_index: u32,
    send_key: [u8; 32],
    recv_key: [u8; 32],
    #[zeroize(skip)]
    send_cipher: ChaCha20Poly1305,
    #[zeroize(skip)]
    recv_cipher: ChaCha20Poly1305,
    #[zeroize(skip)]
    pub send_counter: Arc<AtomicU64>,
}

impl core::fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SessionKeys")
            .field("local_index", &self.local_index)
            .field("remote_index", &self.remote_index)
            .field("send_key", &"<redacted>")
            .field("recv_key", &"<redacted>")
            .field("send_counter", &self.send_counter.load(Ordering::Relaxed))
            .finish()
    }
}

impl SessionKeys {
    /// Derives directional send/receive AEAD keys using BLAKE3 KDF bound to `suite_id`.
    pub fn derive(
        suite_id: u8,
        is_initiator: bool,
        local_index: u32,
        remote_index: u32,
        secrets: HybridSecrets,
        init_body: &[u8],
        resp_body: &[u8],
    ) -> Self {
        let mut h = blake3::Hasher::new_derive_key(KDF_CONTEXT);
        h.update(&[suite_id]);
        h.update(&secrets.x25519_ephemeral);
        h.update(&secrets.x25519_static);
        h.update(&secrets.mlkem_shared);
        h.update(init_body);
        h.update(resp_body);

        let mut okm = [0u8; 64];
        h.finalize_xof().fill(&mut okm);
        drop(secrets);

        let mut i2r = [0u8; 32];
        let mut r2i = [0u8; 32];
        i2r.copy_from_slice(&okm[..32]);
        r2i.copy_from_slice(&okm[32..64]);
        okm.zeroize();

        let (send_key, recv_key) = if is_initiator { (i2r, r2i) } else { (r2i, i2r) };
        let send_cipher = ChaCha20Poly1305::new((&send_key).into());
        let recv_cipher = ChaCha20Poly1305::new((&recv_key).into());

        Self {
            local_index,
            remote_index,
            send_key,
            recv_key,
            send_cipher,
            recv_cipher,
            send_counter: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Returns a cloneable fast-path TX encryption handle sharing this session's
    /// atomic nonce counter.
    pub fn tx_handle(&self) -> TxSessionHandle {
        TxSessionHandle {
            remote_index: self.remote_index,
            send_cipher: self.send_cipher.clone(),
            send_counter: Arc::clone(&self.send_counter),
        }
    }

    /// Returns a cloneable fast-path RX decryption handle sharing the given replay window.
    pub(crate) fn rx_handle(&self, replay: Arc<Mutex<ReplayWindow>>) -> RxSessionHandle {
        RxSessionHandle {
            local_index: self.local_index,
            recv_cipher: self.recv_cipher.clone(),
            replay,
        }
    }

    pub(crate) fn decrypt(&self, counter: u64, aad: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>> {
        let nonce = counter_nonce(counter);
        self.recv_cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .ok()
    }

    pub(crate) fn next_send_counter(&self) -> Result<u64, CoreError> {
        reserve_send_counter(&self.send_counter)
    }

    pub(crate) fn encrypt_with_header(
        &mut self,
        header_fn: impl FnOnce(u32, u64) -> [u8; 13],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        let counter = self.next_send_counter()?;
        let header = header_fn(self.remote_index, counter);
        let nonce = counter_nonce(counter);
        let mut out = Vec::with_capacity(header.len() + plaintext.len() + 16);
        out.extend_from_slice(&header);
        out.extend_from_slice(plaintext);
        let tag = self
            .send_cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nonce), &header, &mut out[header.len()..])
            .map_err(|_| CoreError::EncryptFailed)?;
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// Computes a 16-byte BLAKE3 authentication tag for a `PeerRelay` (`0x06`) envelope
    /// bound to this session's directional `send_key`.
    pub fn compute_peer_relay_tag(&self, peer_id: &NodeId, inner: &[u8]) -> [u8; MAC1_LEN] {
        peer_relay_tag(&self.send_key, peer_id, inner)
    }

    /// Constant-time verification of a `PeerRelay` (`0x06`) envelope tag bound to this
    /// session's directional `recv_key`.
    pub fn verify_peer_relay_tag(
        &self,
        peer_id: &NodeId,
        inner: &[u8],
        tag: &[u8; MAC1_LEN],
    ) -> bool {
        let expected = peer_relay_tag(&self.recv_key, peer_id, inner);
        constant_time_eq(&expected, tag)
    }
}

fn peer_relay_tag(key: &[u8; 32], peer_id: &NodeId, inner: &[u8]) -> [u8; MAC1_LEN] {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(PEER_RELAY_AUTH_LABEL);
    h.update(peer_id);
    h.update(inner);
    let digest = h.finalize();
    let mut out = [0u8; MAC1_LEN];
    out.copy_from_slice(&digest.as_bytes()[..MAC1_LEN]);
    out
}

/// 96-bit ChaCha20Poly1305 nonce: 4 zero bytes followed by big-endian counter.
fn counter_nonce(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&counter.to_be_bytes());
    n
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{DataFrameHeader, SUITE_X25519_MLKEM768_ED25519};

    #[test]
    fn send_counter_fails_closed_at_ceiling() {
        let secrets = HybridSecrets {
            x25519_ephemeral: [1u8; 32],
            x25519_static: [2u8; 32],
            mlkem_shared: [3u8; 32],
        };
        let mut keys = SessionKeys::derive(
            SUITE_X25519_MLKEM768_ED25519,
            true,
            1,
            2,
            secrets,
            b"init",
            b"resp",
        );
        let tx = keys.tx_handle();
        keys.send_counter
            .store(MAX_SESSION_MESSAGES - 1, Ordering::Relaxed);

        let mut buf = Vec::new();
        assert!(tx.encrypt_data_into(b"last-ok", &mut buf).is_ok());
        assert_eq!(
            keys.send_counter.load(Ordering::Relaxed),
            MAX_SESSION_MESSAGES
        );
        assert!(matches!(
            tx.encrypt_data_into(b"over-limit", &mut buf),
            Err(CoreError::EncryptFailed)
        ));
        assert!(matches!(
            keys.encrypt_with_header(DataFrameHeader::encode, b"over-limit"),
            Err(CoreError::EncryptFailed)
        ));
        assert_eq!(
            keys.send_counter.load(Ordering::Relaxed),
            MAX_SESSION_MESSAGES
        );
    }
}
