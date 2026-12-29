use std::net::{Ipv4Addr, Ipv6Addr};

use rand_core::{CryptoRng, Error, RngCore};
use zeroweft_core::{
    compute_mac1, compute_mac2, derive_node_ipv4, derive_node_ipv6, verify_mac1, verify_mac2,
    CookieGuard, CookieReply, Identity,
};

struct FixedRng(u8);

impl RngCore for FixedRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for byte in dest.iter_mut() {
            *byte = self.0;
            self.0 = self.0.wrapping_add(1);
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for FixedRng {}

#[test]
fn deterministic_wire_v2_vectors() {
    let id = Identity::from_ed25519_bytes([0x42u8; 32]);
    let node_id = id.node_id();

    let ip4 = derive_node_ipv4(&node_id);
    let ip6 = derive_node_ipv6(&node_id);
    // Deterministic address derivation check: repeated calls match identically,
    // and fixed seed stays pinned inside 100.64.0.0/10 and fd7a::/16.
    assert_eq!(ip4, derive_node_ipv4(&node_id));
    assert_eq!(ip6, derive_node_ipv6(&node_id));
    assert_eq!(ip4.octets()[0], 100);
    assert!((64..=127).contains(&ip4.octets()[1]));
    assert!((1..=254).contains(&ip4.octets()[3]));
    assert_eq!(&ip6.octets()[..2], &[0xfd, 0x7a]);

    let body = b"zeroweft-v2-vector-body";
    let mac1 = compute_mac1(&node_id, body);
    assert!(verify_mac1(&node_id, body, &mac1));

    let mut rng = FixedRng(0x10);
    let guard = CookieGuard::new(&mut rng, 0);
    let src_ip = Ipv4Addr::new(203, 0, 113, 7).octets();
    let reply = guard.build_reply(&src_ip, 0x0102_0304, &mac1);
    let encoded = reply.encode();
    let decoded = CookieReply::decode(&encoded).unwrap();
    assert_eq!(decoded, reply);

    let mac2 = compute_mac2(&decoded.cookie, body);
    assert!(verify_mac2(&decoded.cookie, body, &mac2));
    assert!(verify_mac2(&decoded.cookie, &mac1, &decoded.mac2));

    // Pin exact deterministic outputs for seed [0x42; 32] and FixedRng(0x10).
    assert_eq!(ip4, Ipv4Addr::new(100, 95, 205, 112));
    assert_eq!(
        ip6,
        "fd7a:bd75:986:c565:3388:6c0a:298d:6b1"
            .parse::<Ipv6Addr>()
            .unwrap()
    );
    assert_eq!(
        mac1,
        [
            0xeb, 0xef, 0x4e, 0xec, 0x53, 0xb3, 0x14, 0x2a, 0x54, 0x51, 0x05, 0x12, 0x0e, 0xcf,
            0x0b, 0x45
        ]
    );
    assert_eq!(
        decoded.cookie,
        [
            0xb7, 0xd5, 0x3e, 0x73, 0x3b, 0xe8, 0xa1, 0x9c, 0x31, 0x34, 0x12, 0x36, 0xf4, 0xdd,
            0x04, 0x3d
        ]
    );
    assert_eq!(
        mac2,
        [
            0x1b, 0xad, 0x58, 0xb8, 0x39, 0x93, 0xb2, 0x4b, 0x24, 0xf9, 0x12, 0x00, 0x46, 0x8b,
            0x52, 0x75
        ]
    );
}
