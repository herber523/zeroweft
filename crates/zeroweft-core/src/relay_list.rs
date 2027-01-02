//! Admin-signed, AEAD-encrypted relay list (`ZWRL1`).
//!
//! Allows the mesh admin to publish up to [`MAX_RELAY_URLS`] blind-relay URLs
//! over public discovery backends (Mainline DHT BEP-44 mutable items and Nostr
//! kind-30078 replaceable events) without revealing private relay addresses to
//! observers who lack `network_secret`.
//!
//! Security model:
//! - Confidentiality: sealed with `ChaCha20Poly1305` under a key derived from
//!   `network_secret` (`"zeroweft-v1-relay-list-aead"`).
//! - Integrity / authenticity: signed by the admin's Ed25519 identity over
//!   domain `"zeroweft-v1-relay-list"`. A mesh member holding `network_secret`
//!   can decrypt the list but cannot forge or modify it without the admin key.
//! - Anti-rollback: `seq` is strictly monotonic; receivers accept updates only
//!   when `incoming.seq > current_seq`.

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::crypto::{Identity, NodeId};
use crate::enroll::validate_relay_url;

/// Magic prefix for both inner binary encoding and outer sealed envelope.
pub const RELAY_LIST_MAGIC: &[u8; 5] = b"ZWRL1";

/// Domain separator for the admin Ed25519 signature over a [`SignedRelayList`].
pub const RELAY_LIST_DOMAIN: &[u8] = b"zeroweft-v1-relay-list";

/// BLAKE3 `derive_key` context for sealing/opening `ZWRL1` envelopes.
pub const RELAY_LIST_AEAD_CONTEXT: &str = "zeroweft-v1-relay-list-aead";

/// Maximum number of blind-relay URLs carried in a [`SignedRelayList`].
pub const MAX_RELAY_URLS: usize = 4;

/// Maximum encoded size of a sealed `ZWRL1` envelope (fits inside BEP-44's 1000 B limit).
pub const MAX_SEALED_RELAY_LIST_LEN: usize = 950;

/// Maximum clock skew allowed for a relay list's `issued_at` timestamp in the future
/// (matching the ±300s tolerance used for certs and claims in `SPEC.md`).
pub const MAX_RELAY_LIST_FUTURE_SKEW_SECS: u64 = 300;

const SEALED_NONCE_LEN: usize = 12;
const SEALED_TAG_LEN: usize = 16;
const ADMIN_SIG_LEN: usize = 64;
const HEADER_LEN: usize = RELAY_LIST_MAGIC.len() + 8 + 8 + 1;

/// Admin-signed list of up to [`MAX_RELAY_URLS`] blind-relay WebSocket URLs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRelayList {
    pub seq: u64,
    pub issued_at: u64,
    pub relay_urls: Vec<String>,
    pub admin_sig: [u8; ADMIN_SIG_LEN],
}

impl SignedRelayList {
    /// Validates, deduplicates, and signs a relay list with the admin's identity.
    pub fn sign(
        admin: &Identity,
        seq: u64,
        issued_at: u64,
        relay_urls: Vec<String>,
    ) -> Result<Self, String> {
        let deduped = validate_and_dedup_relay_urls(relay_urls)?;
        let payload = signing_payload(seq, issued_at, &deduped);
        let admin_sig = admin.sign(&payload);
        Ok(Self {
            seq,
            issued_at,
            relay_urls: deduped,
            admin_sig,
        })
    }

    /// Verifies URL validity, count bound, and admin Ed25519 signature.
    pub fn verify(&self, admin_id: &NodeId) -> bool {
        if self.relay_urls.len() > MAX_RELAY_URLS {
            return false;
        }
        if self
            .relay_urls
            .iter()
            .any(|u| validate_relay_url(u).is_err())
        {
            return false;
        }
        let Ok(vk) = VerifyingKey::from_bytes(admin_id) else {
            return false;
        };
        let payload = signing_payload(self.seq, self.issued_at, &self.relay_urls);
        let sig = Signature::from_bytes(&self.admin_sig);
        vk.verify(&payload, &sig).is_ok()
    }

    /// Encodes the signed relay list in explicit big-endian binary format with magic `b"ZWRL1"`.
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        if self.relay_urls.len() > MAX_RELAY_URLS {
            return Err(format!(
                "relay list exceeds MAX_RELAY_URLS={MAX_RELAY_URLS}"
            ));
        }
        let body_len: usize = self.relay_urls.iter().map(|u| 2 + u.len()).sum();
        let mut out = Vec::with_capacity(HEADER_LEN + body_len + ADMIN_SIG_LEN);
        out.extend_from_slice(RELAY_LIST_MAGIC);
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.push(self.relay_urls.len() as u8);
        for url in &self.relay_urls {
            validate_relay_url(url)?;
            let len = u16::try_from(url.len()).map_err(|_| "relay URL too long".to_string())?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(url.as_bytes());
        }
        out.extend_from_slice(&self.admin_sig);
        Ok(out)
    }

    /// Decodes a binary `ZWRL1` relay list with strict bounds checks (never panics).
    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < HEADER_LEN + ADMIN_SIG_LEN {
            return Err("ZWRL1 relay list too short".to_string());
        }
        if !raw.starts_with(RELAY_LIST_MAGIC) {
            return Err("missing ZWRL1 magic".to_string());
        }
        let seq = u64::from_be_bytes(
            raw[5..13]
                .try_into()
                .map_err(|_| "invalid ZWRL1 seq".to_string())?,
        );
        let issued_at = u64::from_be_bytes(
            raw[13..21]
                .try_into()
                .map_err(|_| "invalid ZWRL1 issued_at".to_string())?,
        );
        let count = raw[21] as usize;
        if count > MAX_RELAY_URLS {
            return Err(format!(
                "ZWRL1 relay count {count} exceeds {MAX_RELAY_URLS}"
            ));
        }
        let mut off = HEADER_LEN;
        let mut relay_urls = Vec::with_capacity(count);
        for _ in 0..count {
            if off.saturating_add(2) > raw.len() {
                return Err("truncated ZWRL1 relay URL length".to_string());
            }
            let len = u16::from_be_bytes([raw[off], raw[off + 1]]) as usize;
            off += 2;
            let end = off
                .checked_add(len)
                .ok_or_else(|| "ZWRL1 relay URL length overflow".to_string())?;
            if end.saturating_add(ADMIN_SIG_LEN) > raw.len() {
                return Err("truncated ZWRL1 relay URL body".to_string());
            }
            let url = std::str::from_utf8(&raw[off..end])
                .map_err(|_| "ZWRL1 relay URL is not valid UTF-8".to_string())?
                .to_string();
            validate_relay_url(&url)?;
            if !relay_urls.contains(&url) {
                relay_urls.push(url);
            }
            off = end;
        }
        if off.saturating_add(ADMIN_SIG_LEN) != raw.len() {
            return Err("ZWRL1 relay list length mismatch".to_string());
        }
        let admin_sig: [u8; ADMIN_SIG_LEN] = raw[off..off + ADMIN_SIG_LEN]
            .try_into()
            .map_err(|_| "invalid ZWRL1 admin signature".to_string())?;
        Ok(Self {
            seq,
            issued_at,
            relay_urls,
            admin_sig,
        })
    }
}

/// Validates and deduplicates relay URLs while preserving order (capped at [`MAX_RELAY_URLS`]).
pub fn validate_and_dedup_relay_urls(urls: Vec<String>) -> Result<Vec<String>, String> {
    let mut out = Vec::with_capacity(urls.len().min(MAX_RELAY_URLS));
    for url in urls {
        let trimmed = url.trim().to_string();
        if trimmed.is_empty() {
            continue;
        }
        validate_relay_url(&trimmed)?;
        if !out.contains(&trimmed) {
            if out.len() >= MAX_RELAY_URLS {
                return Err(format!(
                    "relay list exceeds MAX_RELAY_URLS={MAX_RELAY_URLS}"
                ));
            }
            out.push(trimmed);
        }
    }
    Ok(out)
}

fn signing_payload(seq: u64, issued_at: u64, relay_urls: &[String]) -> Vec<u8> {
    let body_len: usize = relay_urls.iter().map(|u| 2 + u.len()).sum();
    let mut buf = Vec::with_capacity(RELAY_LIST_DOMAIN.len() + 8 + 8 + 1 + body_len);
    buf.extend_from_slice(RELAY_LIST_DOMAIN);
    buf.extend_from_slice(&seq.to_be_bytes());
    buf.extend_from_slice(&issued_at.to_be_bytes());
    buf.push(relay_urls.len() as u8);
    for url in relay_urls {
        buf.extend_from_slice(&(url.len() as u16).to_be_bytes());
        buf.extend_from_slice(url.as_bytes());
    }
    buf
}

/// Encrypts a [`SignedRelayList`] with `ChaCha20Poly1305` under a key derived from
/// `network_secret`: `b"ZWRL1" || nonce (12 B) || ciphertext + tag (16 B)`.
pub fn seal_relay_list(
    list: &SignedRelayList,
    network_secret: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let plaintext = list.encode()?;
    let key = Zeroizing::new(blake3::derive_key(RELAY_LIST_AEAD_CONTEXT, network_secret));
    let cipher = ChaCha20Poly1305::new((&*key).into());
    let mut nonce = [0u8; SEALED_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);

    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: RELAY_LIST_MAGIC,
            },
        )
        .map_err(|_| "relay list encryption failed".to_string())?;

    let mut out = Vec::with_capacity(RELAY_LIST_MAGIC.len() + SEALED_NONCE_LEN + ct.len());
    out.extend_from_slice(RELAY_LIST_MAGIC);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    if out.len() > MAX_SEALED_RELAY_LIST_LEN {
        return Err(format!(
            "sealed relay list ({} B) exceeds MAX_SEALED_RELAY_LIST_LEN ({MAX_SEALED_RELAY_LIST_LEN} B)",
            out.len()
        ));
    }
    Ok(out)
}

/// Decrypts, decodes, validates, and strictly verifies a sealed `ZWRL1` relay list
/// against `admin_id`. Fails closed on any length, magic, AEAD, URL, or signature error.
pub fn open_relay_list(
    sealed: &[u8],
    network_secret: &[u8; 32],
    admin_id: &NodeId,
) -> Result<SignedRelayList, String> {
    if sealed.len() > MAX_SEALED_RELAY_LIST_LEN {
        return Err(format!(
            "sealed relay list ({} B) exceeds MAX_SEALED_RELAY_LIST_LEN ({MAX_SEALED_RELAY_LIST_LEN} B)",
            sealed.len()
        ));
    }
    let min_len = RELAY_LIST_MAGIC.len() + SEALED_NONCE_LEN + SEALED_TAG_LEN;
    if sealed.len() < min_len {
        return Err("sealed relay list too short".to_string());
    }
    if !sealed.starts_with(RELAY_LIST_MAGIC) {
        return Err("missing sealed ZWRL1 magic".to_string());
    }
    let key = Zeroizing::new(blake3::derive_key(RELAY_LIST_AEAD_CONTEXT, network_secret));
    let cipher = ChaCha20Poly1305::new((&*key).into());
    let nonce = &sealed[RELAY_LIST_MAGIC.len()..RELAY_LIST_MAGIC.len() + SEALED_NONCE_LEN];
    let ct = &sealed[RELAY_LIST_MAGIC.len() + SEALED_NONCE_LEN..];
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ct,
                aad: RELAY_LIST_MAGIC,
            },
        )
        .map_err(|_| "relay list decryption failed".to_string())?;
    let list = SignedRelayList::decode(&plaintext)?;
    if !list.verify(admin_id) {
        return Err("invalid relay list admin signature".to_string());
    }
    Ok(list)
}

/// Decrypts, verifies, and checks that `issued_at` does not exceed
/// `now_secs + MAX_RELAY_LIST_FUTURE_SKEW_SECS`.
pub fn open_relay_list_at(
    sealed: &[u8],
    network_secret: &[u8; 32],
    admin_id: &NodeId,
    now_secs: u64,
) -> Result<SignedRelayList, String> {
    let list = open_relay_list(sealed, network_secret, admin_id)?;
    if list.issued_at > now_secs.saturating_add(MAX_RELAY_LIST_FUTURE_SKEW_SECS) {
        return Err(format!(
            "relay list issued_at {} exceeds future skew ceiling {}",
            list.issued_at,
            now_secs.saturating_add(MAX_RELAY_LIST_FUTURE_SKEW_SECS)
        ));
    }
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_and_seal_open_roundtrip() {
        let admin = Identity::generate(&mut OsRng);
        let secret = [0x42u8; 32];
        let urls = vec![
            "wss://relay1.example.com:51878".to_string(),
            "wss://relay2.example.com:51878".to_string(),
            "wss://relay1.example.com:51878".to_string(), // duplicate dropped
        ];
        let list = SignedRelayList::sign(&admin, 7, 1_700_000_000, urls).unwrap();
        assert_eq!(list.relay_urls.len(), 2);
        assert!(list.verify(&admin.node_id()));

        let encoded = list.encode().unwrap();
        let decoded = SignedRelayList::decode(&encoded).unwrap();
        assert_eq!(decoded, list);

        let sealed = seal_relay_list(&list, &secret).unwrap();
        assert!(sealed.len() <= MAX_SEALED_RELAY_LIST_LEN);
        let opened = open_relay_list(&sealed, &secret, &admin.node_id()).unwrap();
        assert_eq!(opened, list);
    }

    #[test]
    fn rejects_wrong_admin_wrong_secret_and_tampering() {
        let admin = Identity::generate(&mut OsRng);
        let impostor = Identity::generate(&mut OsRng);
        let secret = [0x11u8; 32];
        let wrong_secret = [0x22u8; 32];
        let list = SignedRelayList::sign(
            &admin,
            10,
            1_700_000_000,
            vec!["wss://relay.example.com".to_string()],
        )
        .unwrap();
        let sealed = seal_relay_list(&list, &secret).unwrap();

        // Wrong admin_pubkey rejected (fail-closed).
        assert!(open_relay_list(&sealed, &secret, &impostor.node_id()).is_err());
        // Wrong network_secret rejected.
        assert!(open_relay_list(&sealed, &wrong_secret, &admin.node_id()).is_err());
        // Tampered ciphertext rejected.
        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        assert!(open_relay_list(&tampered, &secret, &admin.node_id()).is_err());
        // Mesh peer holding network_secret cannot forge admin signature.
        let forged = SignedRelayList::sign(
            &impostor,
            999,
            1_700_000_100,
            vec!["wss://evil.example.com".to_string()],
        )
        .unwrap();
        let forged_sealed = seal_relay_list(&forged, &secret).unwrap();
        assert!(open_relay_list(&forged_sealed, &secret, &admin.node_id()).is_err());
    }

    #[test]
    fn rejects_too_many_invalid_urls_and_oversized_sealed_payload() {
        let admin = Identity::generate(&mut OsRng);
        let secret = [0x33u8; 32];

        let too_many: Vec<String> = (0..5).map(|i| format!("wss://r{i}.example.com")).collect();
        assert!(SignedRelayList::sign(&admin, 1, 100, too_many).is_err());

        assert!(SignedRelayList::sign(
            &admin,
            1,
            100,
            vec!["https://not-ws.example.com".to_string()]
        )
        .is_err());

        let oversized = vec![0u8; MAX_SEALED_RELAY_LIST_LEN + 1];
        assert!(open_relay_list(&oversized, &secret, &admin.node_id()).is_err());

        // Truncated/garbage inputs never panic.
        assert!(SignedRelayList::decode(&[]).is_err());
        assert!(SignedRelayList::decode(b"ZWRL1short").is_err());
        assert!(open_relay_list(b"ZWRL1", &secret, &admin.node_id()).is_err());

        // Oversized plaintext sealed payload (> MAX_SEALED_RELAY_LIST_LEN) is rejected.
        let huge_urls: Vec<String> = (0..3)
            .map(|i| format!("wss://r{i}.{}", "a".repeat(350)))
            .collect();
        let huge = SignedRelayList::sign(&admin, 2, 100, huge_urls).unwrap();
        assert!(seal_relay_list(&huge, &secret).is_err());
    }

    #[test]
    fn open_relay_list_at_enforces_future_issued_at_ceiling() {
        let admin = Identity::generate(&mut OsRng);
        let secret = [0x55u8; 32];
        let now = 1_700_000_000u64;

        let at_ceiling = SignedRelayList::sign(
            &admin,
            1,
            now + MAX_RELAY_LIST_FUTURE_SKEW_SECS,
            vec!["wss://relay.example.com".to_string()],
        )
        .unwrap();
        let sealed_ok = seal_relay_list(&at_ceiling, &secret).unwrap();
        assert!(open_relay_list_at(&sealed_ok, &secret, &admin.node_id(), now).is_ok());

        let too_far = SignedRelayList::sign(
            &admin,
            2,
            now + MAX_RELAY_LIST_FUTURE_SKEW_SECS + 1,
            vec!["wss://relay.example.com".to_string()],
        )
        .unwrap();
        let sealed_bad = seal_relay_list(&too_far, &secret).unwrap();
        assert!(open_relay_list_at(&sealed_bad, &secret, &admin.node_id(), now).is_err());
    }
}
