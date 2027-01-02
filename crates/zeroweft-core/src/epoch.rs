//! Admin-signed epoch key rotation (`SignedEpochKey`).
//!
//! A true epoch rotation replaces the `network_secret` itself with a fresh
//! random key and bumps `network_epoch` as a monotonic version label. The
//! old secret cannot derive the new key: merely bumping the epoch number
//! while keeping the same secret is *not* a rotation, because anyone holding
//! the old secret can derive every epoch-scoped discovery key from it.
//!
//! The signed bundle is distributed out of band to current members only
//! (`zw epoch rotate` / `zw epoch apply`) and may also propagate in-band as
//! `ZWEPOCH1` gossip over established encrypted sessions. Receiving the
//! gossip does not by itself switch discovery: a node must update its
//! config and restart before discovery uses the new secret/epoch.

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::{Identity, NodeId};
use crate::CoreError;

const EPOCH_KEY_DOMAIN: &[u8] = b"zeroweft-v1-epoch-key";

/// Leading magic identifying a `SignedEpochKey` gossip payload / bundle.
pub const EPOCH_GOSSIP_MAGIC: &[u8; 8] = b"ZWEPOCH1";

/// Encoded length of a [`SignedEpochKey`]: `epoch (4) + key (32) +
/// issued_at (8) + admin_sig (64)`.
pub const SIGNED_EPOCH_KEY_LEN: usize = 4 + 32 + 8 + 64;

/// Errors returned when applying a [`SignedEpochKey`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EpochError {
    /// No `admin_pubkey` is configured, so the signature cannot be checked.
    NoAdminPubkey,
    /// The admin signature does not verify.
    InvalidSignature,
    /// The incoming epoch is not greater than the epoch already in effect.
    StaleEpoch { current: u32, incoming: u32 },
}

impl core::fmt::Display for EpochError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            EpochError::NoAdminPubkey => {
                write!(f, "no admin_pubkey configured to verify epoch key")
            }
            EpochError::InvalidSignature => write!(f, "invalid epoch key admin signature"),
            EpochError::StaleEpoch { current, incoming } => {
                write!(f, "stale epoch {incoming} (current is {current})")
            }
        }
    }
}

impl std::error::Error for EpochError {}

/// Admin-signed replacement `network_secret` for a new `network_epoch`.
///
/// `key` is secret material: it must only be distributed to current members
/// (never to revoked/removed peers) over a private channel, or in-band over
/// established encrypted sessions to non-revoked peers.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SignedEpochKey {
    pub epoch: u32,
    pub key: [u8; 32],
    pub issued_at: u64,
    #[zeroize(skip)]
    pub admin_sig: [u8; 64],
}

impl core::fmt::Debug for SignedEpochKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Never render the secret key (or signature) into logs.
        f.debug_struct("SignedEpochKey")
            .field("epoch", &self.epoch)
            .field("key", &"<redacted>")
            .field("issued_at", &self.issued_at)
            .field("admin_sig", &"<redacted>")
            .finish()
    }
}

impl SignedEpochKey {
    /// Creates and signs an epoch key bundle with the admin's identity.
    ///
    /// `key` must be freshly random material unrelated to the previous
    /// `network_secret`; deriving it from the old secret would let every
    /// holder of the old secret (including revoked peers) compute it.
    pub fn sign(admin: &Identity, epoch: u32, key: [u8; 32], issued_at: u64) -> Self {
        let payload = signing_payload(epoch, &key, issued_at);
        let admin_sig = admin.sign(&payload);
        Self {
            epoch,
            key,
            issued_at,
            admin_sig,
        }
    }

    /// Verifies the bundle signature against `admin_pubkey`.
    pub fn verify(&self, admin_pubkey: &NodeId) -> bool {
        let Ok(vk) = VerifyingKey::from_bytes(admin_pubkey) else {
            return false;
        };
        let payload = signing_payload(self.epoch, &self.key, self.issued_at);
        let sig = Signature::from_bytes(&self.admin_sig);
        vk.verify(&payload, &sig).is_ok()
    }

    /// Encodes the bundle in explicit big-endian binary format.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SIGNED_EPOCH_KEY_LEN);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.key);
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.admin_sig);
        out
    }

    /// Decodes a bundle from binary format (without gossip magic).
    pub fn decode(raw: &[u8]) -> Result<Self, CoreError> {
        if raw.len() != SIGNED_EPOCH_KEY_LEN {
            return Err(CoreError::InvalidWire("signed epoch key length mismatch"));
        }
        let epoch = u32::from_be_bytes(raw[0..4].try_into().unwrap());
        let key: [u8; 32] = raw[4..36].try_into().unwrap();
        let issued_at = u64::from_be_bytes(raw[36..44].try_into().unwrap());
        let admin_sig: [u8; 64] = raw[44..108].try_into().unwrap();
        Ok(Self {
            epoch,
            key,
            issued_at,
            admin_sig,
        })
    }

    /// Encodes the bundle as a `ZWEPOCH1` gossip payload (also the on-disk
    /// bundle file format written by `zw epoch rotate`).
    pub fn encode_gossip(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(EPOCH_GOSSIP_MAGIC.len() + SIGNED_EPOCH_KEY_LEN);
        out.extend_from_slice(EPOCH_GOSSIP_MAGIC);
        out.extend_from_slice(&self.encode());
        out
    }

    /// Decodes a `ZWEPOCH1` gossip payload / bundle file.
    pub fn decode_gossip(raw: &[u8]) -> Result<Self, CoreError> {
        let body = raw
            .strip_prefix(EPOCH_GOSSIP_MAGIC.as_slice())
            .ok_or(CoreError::InvalidWire("missing ZWEPOCH1 magic"))?;
        Self::decode(body)
    }
}

fn signing_payload(epoch: u32, key: &[u8; 32], issued_at: u64) -> Vec<u8> {
    let mut buf = Vec::with_capacity(EPOCH_KEY_DOMAIN.len() + 4 + 32 + 8);
    buf.extend_from_slice(EPOCH_KEY_DOMAIN);
    buf.extend_from_slice(&epoch.to_be_bytes());
    buf.extend_from_slice(key);
    buf.extend_from_slice(&issued_at.to_be_bytes());
    buf
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    #[test]
    fn sign_verify_encode_decode_roundtrip() {
        let admin = Identity::generate(&mut OsRng);
        let bundle = SignedEpochKey::sign(&admin, 2, [0xabu8; 32], 1_700_000_000);
        assert!(bundle.verify(&admin.node_id()));

        let decoded = SignedEpochKey::decode(&bundle.encode()).unwrap();
        assert_eq!(decoded, bundle);
        assert!(decoded.verify(&admin.node_id()));

        let gossip = bundle.encode_gossip();
        assert!(gossip.starts_with(b"ZWEPOCH1"));
        assert_eq!(SignedEpochKey::decode_gossip(&gossip).unwrap(), bundle);
    }

    #[test]
    fn tampered_or_wrong_admin_fails_verify() {
        let admin = Identity::generate(&mut OsRng);
        let other = Identity::generate(&mut OsRng);
        let mut bundle = SignedEpochKey::sign(&admin, 2, [0x11u8; 32], 42);
        assert!(!bundle.verify(&other.node_id()));

        bundle.key[0] ^= 1;
        assert!(!bundle.verify(&admin.node_id()));

        let mut bundle = SignedEpochKey::sign(&admin, 2, [0x11u8; 32], 42);
        bundle.epoch = 3;
        assert!(!bundle.verify(&admin.node_id()));
    }

    #[test]
    fn decode_rejects_bad_lengths_and_magic() {
        assert!(SignedEpochKey::decode(&[]).is_err());
        assert!(SignedEpochKey::decode(&[0u8; SIGNED_EPOCH_KEY_LEN - 1]).is_err());
        assert!(SignedEpochKey::decode(&[0u8; SIGNED_EPOCH_KEY_LEN + 1]).is_err());
        assert!(SignedEpochKey::decode_gossip(&[0u8; SIGNED_EPOCH_KEY_LEN]).is_err());
        assert!(SignedEpochKey::decode_gossip(b"ZWEPOCH1").is_err());
    }

    #[test]
    fn debug_redacts_key_material() {
        let admin = Identity::generate(&mut OsRng);
        let bundle = SignedEpochKey::sign(&admin, 2, [0xabu8; 32], 42);
        let rendered = format!("{bundle:?}");
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("171"));
    }
}
