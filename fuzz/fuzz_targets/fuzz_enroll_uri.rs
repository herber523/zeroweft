#![no_main]

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use libfuzzer_sys::fuzz_target;
use zeroweft_core::{DelegationCert, Identity, MAX_CERT_NAME_LEN};

const ENROLL_URI_PREFIX: &str = "zw://e/";
const ENROLL_FIXED_LEN: usize = 32 + 32 + 4 + 32 + 16 + 8 + 2 + 1 + 64;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let encoded = s.strip_prefix(ENROLL_URI_PREFIX).unwrap_or(s);
    let Ok(raw) = URL_SAFE_NO_PAD.decode(encoded.trim()) else {
        return;
    };
    if raw.len() < ENROLL_FIXED_LEN {
        return;
    }
    let name_len = raw[126] as usize;
    if name_len > MAX_CERT_NAME_LEN || raw.len() != ENROLL_FIXED_LEN + name_len {
        return;
    }
    let admin_id: [u8; 32] = raw[0..32].try_into().unwrap();
    let enroll_key: [u8; 32] = raw[68..100].try_into().unwrap();
    let id: [u8; 16] = raw[100..116].try_into().unwrap();
    let issued_at = u64::from_be_bytes(raw[116..124].try_into().unwrap());
    let ttl_secs = u16::from_be_bytes(raw[124..126].try_into().unwrap());
    if ttl_secs == 0 {
        return;
    }
    let Ok(name) = std::str::from_utf8(&raw[127..127 + name_len]) else {
        return;
    };
    let sig_off = 127 + name_len;
    let admin_sig: [u8; 64] = raw[sig_off..sig_off + 64].try_into().unwrap();
    let enroll_pubkey = Identity::from_ed25519_bytes(enroll_key).node_id();
    let delegation = DelegationCert {
        id,
        enroll_pubkey,
        name: name.to_string(),
        issued_at,
        expires_at: issued_at.saturating_add(u64::from(ttl_secs)),
        admin_sig,
    };
    let _ = delegation.verify(&admin_id, issued_at);
});
