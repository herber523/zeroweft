//! Enrollment URI (`zw://e/<base64url>`) wire format, shared by the CLI and
//! mobile clients. The blob carries the network secret and a short-lived
//! delegation; treat it as a credential and discard after use.
//!
//! An optional trailer after the delegation signature carries the admin's
//! blind-relay URL (`u16` length + UTF-8), mirroring the desktop
//! `[discovery] relay_url` config so a phone behind CGNAT gets a relay
//! fallback from the invite itself. Blobs without the trailer (issued by
//! older versions) decode with `relay_url: None`; older decoders reject
//! blobs that carry it, so only attach it when the admin configured one.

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
    /// Admin's blind-relay URL (`ws://`/`wss://`), if the invite carried one.
    pub relay_url: Option<String>,
}

pub const MAX_RELAY_URL_LEN: usize = 512;

/// Validates a blind-relay URL from an enrollment blob or config: WebSocket
/// scheme only, non-empty host, bounded length, no whitespace/control characters.
pub fn validate_relay_url(url: &str) -> Result<(), String> {
    if url.len() > MAX_RELAY_URL_LEN {
        return Err("relay URL too long".to_string());
    }
    let rest = url
        .strip_prefix("ws://")
        .or_else(|| url.strip_prefix("wss://"))
        .ok_or_else(|| "relay URL must start with ws:// or wss://".to_string())?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = if let Some(after_bracket) = authority.strip_prefix('[') {
        after_bracket.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if host.is_empty() {
        return Err("relay URL must include a non-empty host".to_string());
    }
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("relay URL contains whitespace or control characters".to_string());
    }
    Ok(())
}

pub fn encode_enroll_uri(
    admin: &NodeId,
    secret: &[u8; 32],
    epoch: u32,
    enroll_key: &[u8; 32],
    delegation: &DelegationCert,
    relay_url: Option<&str>,
) -> Result<String, String> {
    if let Some(url) = relay_url {
        validate_relay_url(url)?;
    }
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
    if let Some(url) = relay_url {
        raw.extend_from_slice(&(url.len() as u16).to_be_bytes());
        raw.extend_from_slice(url.as_bytes());
    }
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
    if name_len > MAX_CERT_NAME_LEN || raw.len() < ENROLL_FIXED_LEN + name_len {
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
    // Optional relay-URL trailer after the signature.
    let trailer = &raw[sig_off + 64..];
    let relay_url = if trailer.is_empty() {
        None
    } else {
        if trailer.len() < 2 {
            return Err("enrollment URI relay trailer truncated".to_string());
        }
        let url_len = u16::from_be_bytes(trailer[0..2].try_into().unwrap()) as usize;
        if trailer.len() != 2 + url_len {
            return Err("enrollment URI relay trailer length mismatch".to_string());
        }
        let url = std::str::from_utf8(&trailer[2..])
            .map_err(|_| "enrollment URI relay URL is not valid UTF-8".to_string())?
            .to_string();
        validate_relay_url(&url)?;
        Some(url)
    };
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
        relay_url,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::DelegationCert;
    use rand_core::OsRng;

    fn fixture(relay_url: Option<&str>) -> String {
        let admin = Identity::generate(&mut OsRng);
        let enroll = Identity::generate(&mut OsRng);
        let delegation = DelegationCert::sign(
            &admin,
            [7u8; 16],
            enroll.node_id(),
            "phone".to_string(),
            1_700_000_000,
            1_700_000_900,
        )
        .unwrap();
        encode_enroll_uri(
            &admin.node_id(),
            &[3u8; 32],
            1,
            &enroll.ed25519_secret_bytes(),
            &delegation,
            relay_url,
        )
        .unwrap()
    }

    #[test]
    fn relay_url_round_trips() {
        let uri = fixture(Some("wss://relay.example.com:51878"));
        let decoded = decode_enroll_uri(uri.strip_prefix(ENROLL_URI_PREFIX).unwrap()).unwrap();
        assert_eq!(
            decoded.relay_url.as_deref(),
            Some("wss://relay.example.com:51878")
        );
        assert_eq!(decoded.delegation.name, "phone");
    }

    #[test]
    fn blob_without_relay_still_decodes() {
        let uri = fixture(None);
        let decoded = decode_enroll_uri(uri.strip_prefix(ENROLL_URI_PREFIX).unwrap()).unwrap();
        assert_eq!(decoded.relay_url, None);
    }

    #[test]
    fn invalid_relay_url_rejected() {
        assert!(validate_relay_url("https://relay.example.com").is_err());
        assert!(validate_relay_url("ws://").is_err());
        assert!(validate_relay_url("wss://").is_err());
        assert!(validate_relay_url("wss:///path").is_err());
        assert!(validate_relay_url("wss://:51878").is_err());
        assert!(validate_relay_url("ws://relay example.com").is_err());
        assert!(validate_relay_url(&format!("ws://{}", "a".repeat(600))).is_err());
        assert!(validate_relay_url("ws://10.0.2.2:51878").is_ok());
        assert!(validate_relay_url("wss://[::1]:51878").is_ok());
    }
}
