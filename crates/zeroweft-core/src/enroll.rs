//! Enrollment URI (`zw://e/<base64url>`) wire format, shared by the CLI and
//! mobile clients. The blob carries the network secret and a short-lived
//! delegation; treat it as a credential and discard after use.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

use crate::cert::{DelegationCert, MAX_CERT_NAME_LEN};
use crate::crypto::{Identity, NodeId};

pub const ENROLL_URI_PREFIX: &str = "zw://e/";
const ENROLL_FIXED_LEN: usize = 32 + 32 + 4 + 32 + 16 + 8 + 2 + 1 + 64;

/// Decoded enrollment blob.
pub struct DecodedEnroll {
    pub admin_id: NodeId,
    pub secret: [u8; 32],
    pub epoch: u32,
    pub enroll_key: [u8; 32],
    pub delegation: DelegationCert,
}

pub fn encode_enroll_uri(
    admin: &NodeId,
    secret: &[u8; 32],
    epoch: u32,
    enroll_key: &[u8; 32],
    delegation: &DelegationCert,
) -> Result<String, String> {
    let ttl_secs = u16::try_from(delegation.expires_at.saturating_sub(delegation.issued_at))
        .map_err(|_| "delegation TTL exceeds u16::MAX seconds".to_string())?;
    let name_bytes = delegation.name.as_bytes();
    let mut raw = Vec::with_capacity(ENROLL_FIXED_LEN + name_bytes.len());
    raw.extend_from_slice(admin);
    raw.extend_from_slice(secret);
    raw.extend_from_slice(&epoch.to_be_bytes());
    raw.extend_from_slice(enroll_key);
    raw.extend_from_slice(&delegation.id);
    raw.extend_from_slice(&delegation.issued_at.to_be_bytes());
    raw.extend_from_slice(&ttl_secs.to_be_bytes());
    raw.push(name_bytes.len() as u8);
    raw.extend_from_slice(name_bytes);
    raw.extend_from_slice(&delegation.admin_sig);
    Ok(format!(
        "{ENROLL_URI_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(raw)
    ))
}

/// Decodes the part after [`ENROLL_URI_PREFIX`].
pub fn decode_enroll_uri(encoded: &str) -> Result<DecodedEnroll, String> {
    let raw = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| "invalid enrollment URI base64".to_string())?;
    if raw.len() < ENROLL_FIXED_LEN {
        return Err("enrollment URI too short".to_string());
    }
    let name_len = raw[126] as usize;
    if name_len > MAX_CERT_NAME_LEN || raw.len() != ENROLL_FIXED_LEN + name_len {
        return Err("enrollment URI length mismatch".to_string());
    }
    let admin_id: NodeId = raw[0..32].try_into().unwrap();
    let secret: [u8; 32] = raw[32..64].try_into().unwrap();
    let epoch = u32::from_be_bytes(raw[64..68].try_into().unwrap());
    let enroll_key: [u8; 32] = raw[68..100].try_into().unwrap();
    let id: [u8; 16] = raw[100..116].try_into().unwrap();
    let issued_at = u64::from_be_bytes(raw[116..124].try_into().unwrap());
    let ttl_secs = u16::from_be_bytes(raw[124..126].try_into().unwrap());
    if ttl_secs == 0 {
        return Err("enrollment URI has zero TTL".to_string());
    }
    let name = std::str::from_utf8(&raw[127..127 + name_len])
        .map_err(|_| "enrollment URI name is not valid UTF-8".to_string())?
        .to_string();
    let sig_off = 127 + name_len;
    let admin_sig: [u8; 64] = raw[sig_off..sig_off + 64].try_into().unwrap();
    let enroll_pubkey = Identity::from_ed25519_bytes(enroll_key).node_id();
    let delegation = DelegationCert {
        id,
        enroll_pubkey,
        name,
        issued_at,
        expires_at: issued_at.saturating_add(u64::from(ttl_secs)),
        admin_sig,
    };
    Ok(DecodedEnroll {
        admin_id,
        secret,
        epoch,
        enroll_key,
        delegation,
    })
}
