use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use ipnet::IpNet;
use rand_core::OsRng;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::time::timeout;
use zeroweft_core::Identity;
use zeroweft_net::{
    Discovery, MockDiscovery, MultiDiscovery, PeerAnnouncement, PeerSpec, RelayClient, RelayServer,
    Tunnel, TunnelConfig,
};
use zeroweft_tun::MockTun;

fn make_ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let total_len = (20 + payload.len()) as u16;
    let mut pkt = Vec::with_capacity(total_len as usize);
    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    pkt.push(64);
    pkt.push(17);
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.extend_from_slice(payload);
    pkt
}

#[tokio::test]
async fn blind_relay_fallback_e2e_pq_handshake_and_l3_exchange() {
    let server = RelayServer::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = server.local_addr().unwrap();
    let relay_url = format!("ws://{relay_addr}");
    let (stop_s_tx, stop_s_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        server
            .run(async {
                let _ = stop_s_rx.await;
            })
            .await
            .unwrap();
    });

    let id_a = Identity::generate(&mut OsRng);
    let id_b = Identity::generate(&mut OsRng);
    let node_a = id_a.node_id();
    let node_b = id_b.node_id();

    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (tun_a, mut handle_a) = MockTun::pair(32);
    let (tun_b, mut handle_b) = MockTun::pair(32);

    let ip_a = Ipv4Addr::new(10, 77, 0, 10);
    let ip_b = Ipv4Addr::new(10, 77, 0, 20);

    // Neither side has a static endpoint or discovery backend -> ONLY the blind relay path exists.
    let mut cfg_a = TunnelConfig::new(
        id_a.clone(),
        vec![PeerSpec {
            node_id: node_b,
            x25519_public: id_b.x25519_public(),
            allowed_ips: vec!["10.77.0.20/32".parse::<IpNet>().unwrap()],
            endpoint: None,
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }],
    );
    cfg_a.tick_interval = Duration::from_millis(50);
    cfg_a.handshake_retry_interval = Duration::from_millis(120);

    let mut cfg_b = TunnelConfig::new(
        id_b.clone(),
        vec![PeerSpec {
            node_id: node_a,
            x25519_public: id_a.x25519_public(),
            allowed_ips: vec!["10.77.0.10/32".parse::<IpNet>().unwrap()],
            endpoint: None,
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }],
    );
    cfg_b.tick_interval = Duration::from_millis(50);
    cfg_b.handshake_retry_interval = Duration::from_millis(120);

    let relay_a = RelayClient::connect(&relay_url, node_a).await.unwrap();
    let relay_b = RelayClient::connect(&relay_url, node_b).await.unwrap();

    let mut tunnel_a = Tunnel::new(tun_a, sock_a, cfg_a);
    tunnel_a.attach_relay(relay_a);
    let mut tunnel_b = Tunnel::new(tun_b, sock_b, cfg_b);
    tunnel_b.attach_relay(relay_b);

    let (stop_a_tx, stop_a_rx) = oneshot::channel::<()>();
    let (stop_b_tx, stop_b_rx) = oneshot::channel::<()>();

    let task_a = tokio::spawn(async move {
        tunnel_a
            .run(async {
                let _ = stop_a_rx.await;
            })
            .await
            .unwrap();
        (
            tunnel_a.is_peer_established(&node_b),
            tunnel_a.peer_endpoint(&node_b),
        )
    });
    let task_b = tokio::spawn(async move {
        tunnel_b
            .run(async {
                let _ = stop_b_rx.await;
            })
            .await
            .unwrap();
        (
            tunnel_b.is_peer_established(&node_a),
            tunnel_b.peer_endpoint(&node_a),
        )
    });

    // Wait for PQ handshake over blind WebSocket relay.
    tokio::time::sleep(Duration::from_millis(250)).await;

    let pkt_a2b = make_ipv4_packet(ip_a, ip_b, b"blind-relay-a-to-b");
    handle_a.inject(pkt_a2b.clone()).await.unwrap();
    let got_b = timeout(Duration::from_secs(2), handle_b.recv())
        .await
        .expect("timed out waiting for packet on B via relay")
        .expect("mock tun B closed");
    assert_eq!(got_b, pkt_a2b);

    let pkt_b2a = make_ipv4_packet(ip_b, ip_a, b"blind-relay-b-to-a");
    handle_b.inject(pkt_b2a.clone()).await.unwrap();
    let got_a = timeout(Duration::from_secs(2), handle_a.recv())
        .await
        .expect("timed out waiting for packet on A via relay")
        .expect("mock tun A closed");
    assert_eq!(got_a, pkt_b2a);

    let _ = (stop_a_tx.send(()), stop_b_tx.send(()), stop_s_tx.send(()));
    let (est_a, ep_a) = task_a.await.unwrap();
    let (est_b, ep_b) = task_b.await.unwrap();
    server_task.await.unwrap();

    assert!(est_a);
    assert!(est_b);
    // Direct UDP endpoint remained None because all traffic traversed the blind relay.
    assert_eq!(ep_a, None);
    assert_eq!(ep_b, None);
}

#[tokio::test]
async fn multi_discovery_publishes_to_all_and_returns_newest_valid() {
    let b1 = MockDiscovery::new();
    let b2 = MockDiscovery::new();
    let multi = MultiDiscovery::new().with(b1.clone()).with(b2.clone());

    let id = Identity::generate(&mut OsRng);
    let node_id = id.node_id();
    let old_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 51877);
    let new_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2)), 51877);

    let older = PeerAnnouncement::sign(&id, 100, vec![old_addr]);
    let newer = PeerAnnouncement::sign(&id, 200, vec![new_addr]);

    // Seed older entry in b1 and newer entry in b2.
    b1.publish(&id, &older).await.unwrap();
    b2.publish(&id, &newer).await.unwrap();

    let found = multi.lookup(&node_id).await.unwrap().unwrap();
    assert_eq!(found, newer);

    // Publish via MultiDiscovery fan-out updates both backends.
    let newest_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 51877);
    let newest = PeerAnnouncement::sign(&id, 300, vec![newest_addr]);
    multi.publish(&id, &newest).await.unwrap();

    assert_eq!(b1.lookup(&node_id).await.unwrap(), Some(newest.clone()));
    assert_eq!(b2.lookup(&node_id).await.unwrap(), Some(newest));
}
