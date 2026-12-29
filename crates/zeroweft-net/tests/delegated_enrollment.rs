use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ipnet::IpNet;
use rand_core::OsRng;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use zeroweft_core::{derive_node_ipv4, derive_node_ipv6, DelegationCert, Identity, NodeCert};
use zeroweft_net::{PeerSpec, Tunnel, TunnelConfig};
use zeroweft_tun::MockTun;

fn make_ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let total_len = (20 + payload.len()) as u16;
    let mut pkt = vec![0u8; 20 + payload.len()];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    pkt[20..].copy_from_slice(payload);
    pkt
}

fn make_ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
    let payload_len = payload.len() as u16;
    let mut pkt = vec![0u8; 40 + payload.len()];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&payload_len.to_be_bytes());
    pkt[6] = 17;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());
    pkt[40..].copy_from_slice(payload);
    pkt
}

#[tokio::test]
async fn delegated_enrollment_connects_dynamically_and_exchanges_v4_and_v6() {
    let admin = Identity::from_ed25519_bytes(Identity::generate(&mut OsRng).ed25519_secret_bytes());
    let id_b = Identity::from_ed25519_bytes(Identity::generate(&mut OsRng).ed25519_secret_bytes());
    let enroll_key = Identity::generate(&mut OsRng);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let delegation = DelegationCert::sign(
        &admin,
        [7u8; 16],
        enroll_key.node_id(),
        "laptop-b".to_string(),
        now,
        now + 900,
    )
    .unwrap();
    let node_b_cert = NodeCert::sign(
        &enroll_key,
        id_b.node_id(),
        "laptop-b".to_string(),
        now,
        now + 7 * 86_400,
    )
    .unwrap();

    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_a = sock_a.local_addr().unwrap();

    let (tun_a, mut handle_a) = MockTun::pair(32);
    let (tun_b, mut handle_b) = MockTun::pair(32);

    // Admin (Node A) starts with NO static peer entry for Node B.
    let mut cfg_a = TunnelConfig::new(admin.clone(), vec![]);
    cfg_a.admin_pubkey = Some(admin.node_id());
    cfg_a.tick_interval = Duration::from_millis(40);
    cfg_a.handshake_retry_interval = Duration::from_millis(500);

    // Node B knows only Admin (Node A) and presents DelegationCert + NodeCert via 0x07.
    let mut cfg_b = TunnelConfig::new(
        id_b.clone(),
        vec![PeerSpec {
            node_id: admin.node_id(),
            x25519_public: admin.x25519_public(),
            allowed_ips: vec![IpNet::from(std::net::IpAddr::V4(derive_node_ipv4(
                &admin.node_id(),
            )))],
            endpoint: Some(addr_a),
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }],
    );
    cfg_b.admin_pubkey = Some(admin.node_id());
    cfg_b.node_cert = Some(node_b_cert);
    cfg_b.delegation = Some(delegation);
    cfg_b.tick_interval = Duration::from_millis(40);
    cfg_b.handshake_retry_interval = Duration::from_millis(500);

    let mut tunnel_a = Tunnel::new(tun_a, sock_a, cfg_a);
    let mut tunnel_b = Tunnel::new(tun_b, sock_b, cfg_b);

    let (stop_a_tx, stop_a_rx) = oneshot::channel::<()>();
    let (stop_b_tx, stop_b_rx) = oneshot::channel::<()>();

    let task_a = tokio::spawn(async move {
        tunnel_a
            .run(async {
                let _ = stop_a_rx.await;
            })
            .await
            .unwrap();
        tunnel_a
    });
    let task_b = tokio::spawn(async move {
        tunnel_b
            .run(async {
                let _ = stop_b_rx.await;
            })
            .await
            .unwrap();
        tunnel_b
    });

    // Wait for CertPresent + PQ handshake dynamic admission.
    tokio::time::sleep(Duration::from_millis(300)).await;

    let ip4_a = derive_node_ipv4(&admin.node_id());
    let ip4_b = derive_node_ipv4(&id_b.node_id());
    let ip6_a = derive_node_ipv6(&admin.node_id());
    let ip6_b = derive_node_ipv6(&id_b.node_id());

    // Send IPv4 A -> B (verifies dynamic IPv4 allowed_ips on Node A).
    let pkt_v4_ab = make_ipv4_packet(ip4_a, ip4_b, b"hello-v4-from-admin");
    handle_a.inject(pkt_v4_ab.clone()).await.unwrap();
    let got_v4_b = tokio::time::timeout(Duration::from_secs(2), handle_b.recv())
        .await
        .expect("timed out waiting for IPv4 packet on B")
        .unwrap();
    assert_eq!(got_v4_b, pkt_v4_ab);

    // Send IPv6 A -> B (verifies dynamic IPv6 allowed_ips on Node A).
    let pkt_v6_ab = make_ipv6_packet(ip6_a, ip6_b, b"hello-v6-from-admin");
    handle_a.inject(pkt_v6_ab.clone()).await.unwrap();
    let got_v6_b = tokio::time::timeout(Duration::from_secs(2), handle_b.recv())
        .await
        .expect("timed out waiting for IPv6 packet on B")
        .unwrap();
    assert_eq!(got_v6_b, pkt_v6_ab);

    // Send IPv6 B -> A (verifies reverse encrypted path).
    let pkt_v6_ba = make_ipv6_packet(ip6_b, ip6_a, b"hello-v6-from-b");
    handle_b.inject(pkt_v6_ba.clone()).await.unwrap();
    let got_v6_a = tokio::time::timeout(Duration::from_secs(2), handle_a.recv())
        .await
        .expect("timed out waiting for IPv6 packet on A")
        .unwrap();
    assert_eq!(got_v6_a, pkt_v6_ba);

    let _ = (stop_a_tx.send(()), stop_b_tx.send(()));
    let tunnel_a = task_a.await.unwrap();
    task_b.await.unwrap();

    assert!(tunnel_a.is_peer_established(&id_b.node_id()));
}
