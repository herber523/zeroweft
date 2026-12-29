//! Pure-Rust cryptographic primitives and BLAKE3 key schedule.

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::CryptoRngCore;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::CoreError;

/// 32-byte Ed25519 verifying key used as the peer's NodeID.
pub type NodeId = [u8; 32];

/// Length of WireGuard-style stateless DoS protection MAC1 in bytes.
pub const MAC1_LEN: usize = 16;

const MAC1_LABEL: &[u8] = b"zeroweft-v1-mac1";
const TRANSCRIPT_INIT_LABEL: &[u8] = b"zeroweft-v1-hs-init-sig";
const TRANSCRIPT_RESP_LABEL: &[u8] = b"zeroweft-v1-hs-resp-sig";
const KDF_CONTEXT: &str = "zeroweft-v1-session-keys";

/// Local node static identity: Ed25519 signing key + X25519 static secret.
#[derive(Clone, ZeroizeOnDrop)]
pub struct Identity {
    signing_key: SigningKey,
    x25519_secret: X25519StaticSecret,
}

impl Identity {
    /// Generates a fresh random Ed25519 + X25519 identity.
    pub fn generate(rng: &mut impl CryptoRngCore) -> Self {
        let signing_key = SigningKey::generate(rng);
        let x25519_secret = X25519StaticSecret::random_from_rng(rng);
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

/// Builds the domain-separated message signed by the initiator in `HS_INIT`.
pub(crate) fn init_signature_payload(init_unsigned: &[u8], responder_node_id: &NodeId) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(TRANSCRIPT_INIT_LABEL);
    h.update(responder_node_id);
    h.update(init_unsigned);
    *h.finalize().as_bytes()
}

/// Builds the domain-separated message signed by the responder in `HS_RESP`.
pub(crate) fn resp_signature_payload(init_body: &[u8], resp_unsigned: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(TRANSCRIPT_RESP_LABEL);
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

/// Symmetric session keys derived from hybrid X25519 + ML-KEM-768 handshake.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SessionKeys {
    pub local_index: u32,
    pub remote_index: u32,
    send_key: [u8; 32],
    recv_key: [u8; 32],
    pub send_counter: u64,
}

impl SessionKeys {
    /// Derives directional send/receive AEAD keys using BLAKE3 KDF.
    pub fn derive(
        is_initiator: bool,
        local_index: u32,
        remote_index: u32,
        secrets: HybridSecrets,
        init_body: &[u8],
        resp_body: &[u8],
    ) -> Self {
        let mut h = blake3::Hasher::new_derive_key(KDF_CONTEXT);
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

        let (send_key, recv_key) = if is_initiator {
            (i2r, r2i)
        } else {
            (r2i, i2r)
        };

        Self {
            local_index,
            remote_index,
            send_key,
            recv_key,
            send_counter: 0,
        }
    }

    pub(crate) fn decrypt(&self, counter: u64, aad: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>> {
        let nonce = counter_nonce(counter);
        let cipher = ChaCha20Poly1305::new((&self.recv_key).into());
        cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .ok()
    }

    pub(crate) fn next_send_counter(&mut self) -> u64 {
        let c = self.send_counter;
        self.send_counter = self.send_counter.wrapping_add(1);
        c
    }

    pub(crate) fn encrypt_with_header(
        &mut self,
        header_fn: impl FnOnce(u32, u64) -> [u8; 13],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        let counter = self.next_send_counter();
        let header = header_fn(self.remote_index, counter);
        let nonce = counter_nonce(counter);
        let cipher = ChaCha20Poly1305::new((&self.send_key).into());
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &header,
                },
            )
            .map_err(|_| CoreError::EncryptFailed)?;
        let mut out = Vec::with_capacity(header.len() + ct.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&ct);
        Ok(out)
    }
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
