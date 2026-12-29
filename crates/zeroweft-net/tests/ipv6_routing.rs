use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv6Net};
use rand_core::OsRng;
use zeroweft_core::{derive_node_ipv6, Identity};
use zeroweft_net::{PeerSpec, PeerTable};
use zeroweft_tun::extract_dst_ip;

fn make_ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(40 + payload.len());
    pkt.push(6 << 4); // IPv6 version
    pkt.extend_from_slice(&[0, 0, 0]); // traffic class + flow label
    pkt.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    pkt.push(17); // UDP next header
    pkt.push(64); // hop limit
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.extend_from_slice(payload);
    pkt
}

#[test]
fn ipv6_ula_auto_registered_and_longest_prefix_routes() {
    let local = Identity::generate(&mut OsRng);
    let peer_a = Identity::generate(&mut OsRng);
    let peer_b = Identity::generate(&mut OsRng);

    // Deliberately pass only IPv4 allowed_ips to verify PeerTable auto-registers derived IPv6 /128.
    let v6_a = derive_node_ipv6(&peer_a.node_id());
    let v6_b = derive_node_ipv6(&peer_b.node_id());
    let subnet_b: Ipv6Net = "fd7a:beef::/64".parse().unwrap();
    let host_a: Ipv6Addr = "fd7a:beef::1".parse().unwrap();

    let table = PeerTable::new(
        &local,
        vec![
            PeerSpec {
                node_id: peer_a.node_id(),
                x25519_public: peer_a.x25519_public(),
                allowed_ips: vec![
                    IpNet::from(IpAddr::V4("100.64.0.2".parse::<Ipv4Addr>().unwrap())),
                    IpNet::from(IpAddr::V6(host_a)),
                ],
                endpoint: None,
                allowed_subnets: Vec::new(),
                acl_rules: Vec::new(),
            },
            PeerSpec {
                node_id: peer_b.node_id(),
                x25519_public: peer_b.x25519_public(),
                allowed_ips: vec![
                    IpNet::from(IpAddr::V4("100.64.0.3".parse::<Ipv4Addr>().unwrap())),
                    IpNet::V6(subnet_b),
                ],
                endpoint: None,
                allowed_subnets: Vec::new(),
                acl_rules: Vec::new(),
            },
        ],
    );

    // Derived /128 ULA routes cleanly to each peer.
    let pkt_to_a = make_ipv6_packet(v6_b, v6_a, b"hello-v6-a");
    let dst_a = extract_dst_ip(&pkt_to_a).expect("valid ipv6 dst");
    assert_eq!(dst_a, IpAddr::V6(v6_a));
    assert_eq!(table.route_by_dst_ip(dst_a), Some(peer_a.node_id()));

    let pkt_to_b = make_ipv6_packet(v6_a, v6_b, b"hello-v6-b");
    let dst_b = extract_dst_ip(&pkt_to_b).expect("valid ipv6 dst");
    assert_eq!(dst_b, IpAddr::V6(v6_b));
    assert_eq!(table.route_by_dst_ip(dst_b), Some(peer_b.node_id()));

    // Longest-prefix match: /128 on peer_a beats /64 on peer_b.
    let pkt_lpm = make_ipv6_packet(v6_b, host_a, b"lpm-test");
    assert_eq!(
        table.route_by_dst_ip(extract_dst_ip(&pkt_lpm).unwrap()),
        Some(peer_a.node_id())
    );

    let other_in_subnet: Ipv6Addr = "fd7a:beef::99".parse().unwrap();
    let pkt_subnet = make_ipv6_packet(v6_a, other_in_subnet, b"subnet-test");
    assert_eq!(
        table.route_by_dst_ip(extract_dst_ip(&pkt_subnet).unwrap()),
        Some(peer_b.node_id())
    );
}
