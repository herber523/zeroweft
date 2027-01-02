#![no_main]

use libfuzzer_sys::fuzz_target;
use zeroweft_core::{decode_enroll_uri, ENROLL_URI_PREFIX};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let encoded = s.strip_prefix(ENROLL_URI_PREFIX).unwrap_or(s);
    if let Ok(decoded) = decode_enroll_uri(encoded.trim()) {
        let _ = decoded
            .delegation
            .verify(&decoded.admin_id, decoded.delegation.issued_at);
    }
});
