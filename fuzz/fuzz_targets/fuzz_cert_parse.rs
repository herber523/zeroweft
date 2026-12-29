#![no_main]

use libfuzzer_sys::fuzz_target;
use zeroweft_core::{DelegationCert, NodeCert};

fuzz_target!(|data: &[u8]| {
    let _ = NodeCert::decode(data);
    let _ = DelegationCert::decode(data);
    // CertPresent framing: 0x07 || u16 cert_len || cert || optional delegation.
    if data.len() >= 3 && data[0] == 0x07 {
        let cert_len = u16::from_be_bytes([data[1], data[2]]) as usize;
        if let Some(rest) = data.get(3..) {
            if let Some(cert_raw) = rest.get(..cert_len) {
                let _ = NodeCert::decode(cert_raw);
                if let Some(delegation_raw) = rest.get(cert_len..) {
                    if !delegation_raw.is_empty() {
                        let _ = DelegationCert::decode(delegation_raw);
                    }
                }
            }
        }
    }
});
