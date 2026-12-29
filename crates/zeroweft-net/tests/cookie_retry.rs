use std::net::Ipv4Addr;
use std::time::Duration;

use ipnet::IpNet;
use rand_core::OsRng;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::time::timeout;
use zeroweft_core::Identity;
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

#[tokio::test]
async fn cookie_reply_retry_completes_pq_handshake_under_load() {
    let id_a = Identity::generate(&mut OsRng);
    let id_b = Identity::generate(&mut OsRng);
    let node_a = id_a.node_id();
    let node_b = id_b.node_id();

    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_a = sock_a.local_addr().unwrap();
    let addr_b = sock_b.local_addr().unwrap();

    let (tun_a, mut handle_a) = MockTun::pair(16);
    let (tun_b, mut handle_b) = MockTun::pair(16);

    let ip_a = Ipv4Addr::new(100, 64, 1, 1);
    let ip_b = Ipv4Addr::new(100, 64, 1, 2);

    // Responder (B) simulates active handshake load with cookie_load_threshold = 0.
    // Every HS_INIT lacking a valid mac2 receives a 37-byte CookieReply (0x04).
    let mut cfg_a = TunnelConfig::new(
        id_a.clone(),
        vec![PeerSpec {
            node_id: node_b,
            x25519_public: id_b.x25519_public(),
            allowed_ips: vec!["100.64.1.2/32".parse::<IpNet>().unwrap()],
            endpoint: Some(addr_b),
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }],
    );
    cfg_a.tick_interval = Duration::from_millis(40);
    cfg_a.handshake_retry_interval = Duration::from_secs(5);
    cfg_a.cookie_load_threshold = 0;

    let mut cfg_b = TunnelConfig::new(
        id_b.clone(),
        vec![PeerSpec {
            node_id: node_a,
            x25519_public: id_a.x25519_public(),
            allowed_ips: vec!["100.64.1.1/32".parse::<IpNet>().unwrap()],
            endpoint: Some(addr_a),
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }],
    );
    cfg_b.tick_interval = Duration::from_millis(40);
    cfg_b.handshake_retry_interval = Duration::from_secs(5);
    cfg_b.cookie_load_threshold = 0;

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

    // Wait for CookieReply challenge + mac2 retry + PQ handshake completion.
    tokio::time::sleep(Duration::from_millis(300)).await;

    let pkt_ab = make_ipv4_packet(ip_a, ip_b, b"cookie-retry-a-to-b");
    handle_a.inject(pkt_ab.clone()).await.unwrap();
    let got_b = timeout(Duration::from_secs(2), handle_b.recv())
        .await
        .expect("timed out waiting for packet on B after cookie retry")
        .unwrap();
    assert_eq!(got_b, pkt_ab);

    let pkt_ba = make_ipv4_packet(ip_b, ip_a, b"cookie-retry-b-to-a");
    handle_b.inject(pkt_ba.clone()).await.unwrap();
    let got_a = timeout(Duration::from_secs(2), handle_a.recv())
        .await
        .expect("timed out waiting for packet on A after cookie retry")
        .unwrap();
    assert_eq!(got_a, pkt_ba);

    let _ = (stop_a_tx.send(()), stop_b_tx.send(()));
    let tunnel_a = task_a.await.unwrap();
    let tunnel_b = task_b.await.unwrap();

    assert!(tunnel_a.is_peer_established(&node_b));
    assert!(tunnel_b.is_peer_established(&node_a));
}
