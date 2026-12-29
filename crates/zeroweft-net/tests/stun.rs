use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use zeroweft_net::{
    build_binding_request, is_stun_response, parse_binding_response, parse_stun_tx_id,
};

fn build_xor_mapped_response(tx_id: [u8; 12], addr: SocketAddr) -> Vec<u8> {
    const MAGIC: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];
    let mut attr_val = Vec::new();
    attr_val.push(0x00); // reserved
    match addr.ip() {
        IpAddr::V4(v4) => {
            attr_val.push(0x01); // IPv4 family
            attr_val.extend_from_slice(&(addr.port() ^ 0x2112).to_be_bytes());
            for (b, m) in v4.octets().iter().zip(MAGIC.iter()) {
                attr_val.push(b ^ m);
            }
        }
        IpAddr::V6(v6) => {
            attr_val.push(0x02); // IPv6 family
            attr_val.extend_from_slice(&(addr.port() ^ 0x2112).to_be_bytes());
            for (i, b) in v6.octets().iter().enumerate() {
                let mask = if i < 4 { MAGIC[i] } else { tx_id[i - 4] };
                attr_val.push(b ^ mask);
            }
        }
    }

    let msg_len = (4 + attr_val.len()) as u16;
    let mut pkt = Vec::with_capacity(20 + msg_len as usize);
    pkt.extend_from_slice(&0x0101u16.to_be_bytes()); // Binding Success Response
    pkt.extend_from_slice(&msg_len.to_be_bytes());
    pkt.extend_from_slice(&MAGIC);
    pkt.extend_from_slice(&tx_id);
    pkt.extend_from_slice(&0x0020u16.to_be_bytes()); // XOR-MAPPED-ADDRESS
    pkt.extend_from_slice(&(attr_val.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&attr_val);
    pkt
}

#[test]
fn stun_binding_request_and_xor_mapped_ipv4_ipv6() {
    let tx_id = [0x11u8; 12];
    let req = build_binding_request(tx_id);
    assert_eq!(req.len(), 20);
    assert_eq!(&req[0..2], &0x0001u16.to_be_bytes());
    assert_eq!(&req[2..4], &0x0000u16.to_be_bytes());
    assert_eq!(&req[4..8], &[0x21, 0x12, 0xA4, 0x42]);
    assert_eq!(&req[8..20], &tx_id);

    let expected_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(34, 80, 123, 45)), 51877);
    let resp_v4 = build_xor_mapped_response(tx_id, expected_v4);
    assert!(is_stun_response(&resp_v4));
    assert_eq!(parse_binding_response(&resp_v4, &tx_id), Some(expected_v4));

    let expected_v6 = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 3, 4, 5, 6)),
        41234,
    );
    let resp_v6 = build_xor_mapped_response(tx_id, expected_v6);
    assert!(is_stun_response(&resp_v6));
    assert_eq!(parse_binding_response(&resp_v6, &tx_id), Some(expected_v6));

    // Mismatched transaction ID must be rejected.
    let wrong_tx = [0x22u8; 12];
    assert_eq!(parse_binding_response(&resp_v4, &wrong_tx), None);
}

#[test]
fn is_stun_response_and_tx_id_validation() {
    let tx_id = [0xABu8; 12];
    let req = build_binding_request(tx_id);
    // Valid 20-byte STUN header (top 2 bits == 0, magic cookie matches).
    assert!(is_stun_response(&req));
    assert_eq!(parse_stun_tx_id(&req), Some(tx_id));
    // Binding Request is NOT a Binding Success Response for address parsing.
    assert_eq!(parse_binding_response(&req, &tx_id), None);

    // Too short.
    assert!(!is_stun_response(&req[..19]));
    assert_eq!(parse_stun_tx_id(&req[..19]), None);

    // First two bits non-zero.
    let mut bad_bits = req;
    bad_bits[0] |= 0x40;
    assert!(!is_stun_response(&bad_bits));
    assert_eq!(parse_stun_tx_id(&bad_bits), None);

    // Wrong magic cookie.
    let mut bad_cookie = req;
    bad_cookie[4] ^= 0xFF;
    assert!(!is_stun_response(&bad_cookie));
    assert_eq!(parse_stun_tx_id(&bad_cookie), None);
}
