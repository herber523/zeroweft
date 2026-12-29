use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use ipnet::IpNet;
use rand_core::OsRng;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use zeroweft_core::Identity;
use zeroweft_net::{PathKind, PeerSpec, Tunnel, TunnelConfig};
use zeroweft_tun::MockTun;

fn make_ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let total_len = (20 + payload.len()) as u16;
    let mut pkt = Vec::with_capacity(total_len as usize);
    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&[0, 0, 0, 0]);
    pkt.push(64);
    pkt.push(17);
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.extend_from_slice(payload);
    pkt
}

#[tokio::test]
async fn three_node_peer_as_relay_blind_pq_handshake_and_l3_exchange() {
    let id_a = Identity::generate(&mut OsRng);
    let id_r = Identity::generate(&mut OsRng);
    let id_b = Identity::generate(&mut OsRng);

    let ip_a = Ipv4Addr::new(100, 64, 1, 1);
    let ip_r = Ipv4Addr::new(100, 64, 1, 2);
    let ip_b = Ipv4Addr::new(100, 64, 1, 3);

    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_r = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let addr_a = sock_a.local_addr().unwrap();
    let addr_r = sock_r.local_addr().unwrap();
    let addr_b = sock_b.local_addr().unwrap();

    let (tun_a, handle_a) = MockTun::pair(32);
    let (tun_r, mut handle_r) = MockTun::pair(32);
    let (tun_b, mut handle_b) = MockTun::pair(32);

    // A knows R directly, and knows B ONLY via relay_peer = R (endpoint = None).
    let mut cfg_a = TunnelConfig::new(
        id_a.clone(),
        vec![
            PeerSpec {
                node_id: id_r.node_id(),
                x25519_public: id_r.x25519_public(),
                allowed_ips: vec![IpNet::from(IpAddr::V4(ip_r))],
                endpoint: Some(addr_r),
                allowed_subnets: Vec::new(),
                acl_rules: Vec::new(),
            },
            PeerSpec {
                node_id: id_b.node_id(),
                x25519_public: id_b.x25519_public(),
                allowed_ips: vec![IpNet::from(IpAddr::V4(ip_b))],
                endpoint: None,
                allowed_subnets: Vec::new(),
                acl_rules: Vec::new(),
            },
        ],
    );
    cfg_a.handshake_retry_interval = Duration::from_millis(120);
    cfg_a.tick_interval = Duration::from_millis(40);
    cfg_a.relay_peers.insert(id_b.node_id(), id_r.node_id());

    // R is a public peer with enable_peer_relay = true; knows A and B directly.
    let mut cfg_r = TunnelConfig::new(
        id_r.clone(),
        vec![
            PeerSpec {
                node_id: id_a.node_id(),
                x25519_public: id_a.x25519_public(),
                allowed_ips: vec![IpNet::from(IpAddr::V4(ip_a))],
                endpoint: Some(addr_a),
                allowed_subnets: Vec::new(),
                acl_rules: Vec::new(),
            },
            PeerSpec {
                node_id: id_b.node_id(),
                x25519_public: id_b.x25519_public(),
                allowed_ips: vec![IpNet::from(IpAddr::V4(ip_b))],
                endpoint: Some(addr_b),
                allowed_subnets: Vec::new(),
                acl_rules: Vec::new(),
            },
        ],
    );
    cfg_r.enable_peer_relay = true;
    cfg_r.handshake_retry_interval = Duration::from_millis(120);
    cfg_r.tick_interval = Duration::from_millis(40);

    // B knows R directly, and knows A with NO endpoint and NO static relay_peer
    // (verifies B also learns R dynamically from incoming PeerRelay frames).
    let mut cfg_b = TunnelConfig::new(
        id_b.clone(),
        vec![
            PeerSpec {
                node_id: id_r.node_id(),
                x25519_public: id_r.x25519_public(),
                allowed_ips: vec![IpNet::from(IpAddr::V4(ip_r))],
                endpoint: Some(addr_r),
                allowed_subnets: Vec::new(),
                acl_rules: Vec::new(),
            },
            PeerSpec {
                node_id: id_a.node_id(),
                x25519_public: id_a.x25519_public(),
                allowed_ips: vec![IpNet::from(IpAddr::V4(ip_a))],
                endpoint: None,
                allowed_subnets: Vec::new(),
                acl_rules: Vec::new(),
            },
        ],
    );
    cfg_b.handshake_retry_interval = Duration::from_millis(120);
    cfg_b.tick_interval = Duration::from_millis(40);

    let mut tunnel_a = Tunnel::new(tun_a, sock_a, cfg_a);
    let mut tunnel_r = Tunnel::new(tun_r, sock_r, cfg_r);
    let mut tunnel_b = Tunnel::new(tun_b, sock_b, cfg_b);

    let (stop_a_tx, stop_a_rx) = oneshot::channel::<()>();
    let (stop_r_tx, stop_r_rx) = oneshot::channel::<()>();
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
    let task_r = tokio::spawn(async move {
        tunnel_r
            .run(async {
                let _ = stop_r_rx.await;
            })
            .await
            .unwrap();
        tunnel_r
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

    // Wait for A <-> R <-> B to establish PQ sessions and inject encrypted L3 traffic A -> B.
    let expected = make_ipv4_packet(ip_a, ip_b, b"blind-peer-relay-payload");
    let mut received = None;
    for _ in 0..40 {
        handle_a.inject(expected.clone()).await.unwrap();
        if let Ok(Some(pkt)) =
            tokio::time::timeout(Duration::from_millis(100), handle_b.recv()).await
        {
            received = Some(pkt);
            break;
        }
    }
    assert_eq!(
        received.as_deref(),
        Some(expected.as_slice()),
        "B should receive A's decrypted L3 packet forwarded blindly through Peer-Relay R"
    );

    // Reverse direction B -> A also works via the dynamically learned peer-relay R.
    let mut handle_a = handle_a;
    let reply = make_ipv4_packet(ip_b, ip_a, b"blind-peer-relay-reply");
    handle_b.inject(reply.clone()).await.unwrap();
    let got_reply = tokio::time::timeout(Duration::from_secs(2), handle_a.recv())
        .await
        .expect("timed out waiting for reply on A")
        .expect("mock tun closed");
    assert_eq!(got_reply, reply);

    // R never saw plaintext L3 packets on its TUN device.
    assert!(
        tokio::time::timeout(Duration::from_millis(100), handle_r.recv())
            .await
            .is_err(),
        "Peer-Relay R must not receive inner L3 packets"
    );

    let _ = stop_a_tx.send(());
    let _ = stop_r_tx.send(());
    let _ = stop_b_tx.send(());

    let tunnel_a = task_a.await.unwrap();
    let _ = task_r.await.unwrap();
    let _ = task_b.await.unwrap();

    // Telemetry snapshot on A reports B as Relayed via peer:<short_id>.
    let snap_a = tunnel_a.snapshot();
    let peer_b_snap = snap_a
        .peers
        .iter()
        .find(|p| p.node_id == hex::encode(id_b.node_id()))
        .expect("peer B snapshot present");
    let expected_prefix = format!("peer:{}", hex::encode(&id_r.node_id()[..4]));
    assert_eq!(peer_b_snap.path, PathKind::Relayed(expected_prefix));
}

#[tokio::test]
async fn auto_peer_relay_discovers_can_relay_and_relays_without_manual_config() {
    use zeroweft_net::{Discovery, MockDiscovery};

    let discovery = MockDiscovery::new();
    let id_a = Identity::generate(&mut OsRng);
    let id_b = Identity::generate(&mut OsRng); // relay peer (can_relay = true)
    let id_c = Identity::generate(&mut OsRng);

    let ip_a = Ipv4Addr::new(100, 64, 2, 1);
    let ip_b = Ipv4Addr::new(100, 64, 2, 2);
    let ip_c = Ipv4Addr::new(100, 64, 2, 3);

    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_c = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let addr_a = sock_a.local_addr().unwrap();
    let addr_b = sock_b.local_addr().unwrap();
    let addr_c = sock_c.local_addr().unwrap();

    let (tun_a, handle_a) = MockTun::pair(32);
    let (tun_b, mut handle_b) = MockTun::pair(32);
    let (tun_c, mut handle_c) = MockTun::pair(32);

    // Neither A nor C configures `relay_peer` or a WS relay.
    // Neither A nor C knows the other's UDP endpoint.
    let mut cfg_a = TunnelConfig::new(
        id_a.clone(),
        vec![
            PeerSpec {
                node_id: id_b.node_id(),
                x25519_public: id_b.x25519_public(),
                allowed_ips: vec![IpNet::from(IpAddr::V4(ip_b))],
                endpoint: Some(addr_b),
                allowed_subnets: Vec::new(),
                acl_rules: Vec::new(),
            },
            PeerSpec {
                node_id: id_c.node_id(),
                x25519_public: id_c.x25519_public(),
                allowed_ips: vec![IpNet::from(IpAddr::V4(ip_c))],
                endpoint: None,
                allowed_subnets: Vec::new(),
                acl_rules: Vec::new(),
            },
        ],
    );
    cfg_a.handshake_retry_interval = Duration::from_millis(80);
    cfg_a.discovery_interval = Duration::from_millis(80);
    cfg_a.tick_interval = Duration::from_millis(40);
    cfg_a.enable_stun = false;
    cfg_a.announce_addrs = vec![addr_a];
    cfg_a.allow_loopback_candidates = true;

    // B enables peer relay and publishes `can_relay = true` via discovery.
    let mut cfg_b = TunnelConfig::new(
        id_b.clone(),
        vec![
            PeerSpec {
                node_id: id_a.node_id(),
                x25519_public: id_a.x25519_public(),
                allowed_ips: vec![IpNet::from(IpAddr::V4(ip_a))],
                endpoint: Some(addr_a),
                allowed_subnets: Vec::new(),
                acl_rules: Vec::new(),
            },
            PeerSpec {
                node_id: id_c.node_id(),
                x25519_public: id_c.x25519_public(),
                allowed_ips: vec![IpNet::from(IpAddr::V4(ip_c))],
                endpoint: Some(addr_c),
                allowed_subnets: Vec::new(),
                acl_rules: Vec::new(),
            },
        ],
    );
    cfg_b.enable_peer_relay = true;
    cfg_b.handshake_retry_interval = Duration::from_millis(80);
    cfg_b.discovery_interval = Duration::from_millis(80);
    cfg_b.tick_interval = Duration::from_millis(40);
    cfg_b.enable_stun = false;
    cfg_b.announce_addrs = vec![addr_b];
    cfg_b.allow_loopback_candidates = true;

    let mut cfg_c = TunnelConfig::new(
        id_c.clone(),
        vec![
            PeerSpec {
                node_id: id_b.node_id(),
                x25519_public: id_b.x25519_public(),
                allowed_ips: vec![IpNet::from(IpAddr::V4(ip_b))],
                endpoint: Some(addr_b),
                allowed_subnets: Vec::new(),
                acl_rules: Vec::new(),
            },
            PeerSpec {
                node_id: id_a.node_id(),
                x25519_public: id_a.x25519_public(),
                allowed_ips: vec![IpNet::from(IpAddr::V4(ip_a))],
                endpoint: None,
                allowed_subnets: Vec::new(),
                acl_rules: Vec::new(),
            },
        ],
    );
    cfg_c.handshake_retry_interval = Duration::from_millis(80);
    cfg_c.discovery_interval = Duration::from_millis(80);
    cfg_c.tick_interval = Duration::from_millis(40);
    cfg_c.enable_stun = false;
    cfg_c.announce_addrs = vec![addr_c];
    cfg_c.allow_loopback_candidates = true;

    // Separate discovery for A/C so A and C never learn each other's direct UDP endpoints;
    // they only see B's announcement advertising `can_relay = true`.
    let disc_a = MockDiscovery::new();
    let disc_c = MockDiscovery::new();
    let ann_b = zeroweft_net::PeerAnnouncement::sign_with_flags(
        &id_b,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        vec![addr_b],
        true,
    );
    disc_a.publish(&id_b, &ann_b).await.unwrap();
    disc_c.publish(&id_b, &ann_b).await.unwrap();

    let mut tunnel_a = Tunnel::with_discovery(tun_a, sock_a, cfg_a, disc_a);
    let mut tunnel_b = Tunnel::with_discovery(tun_b, sock_b, cfg_b, discovery);
    let mut tunnel_c = Tunnel::with_discovery(tun_c, sock_c, cfg_c, disc_c);

    let (stop_a_tx, stop_a_rx) = oneshot::channel::<()>();
    let (stop_b_tx, stop_b_rx) = oneshot::channel::<()>();
    let (stop_c_tx, stop_c_rx) = oneshot::channel::<()>();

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
    let task_c = tokio::spawn(async move {
        tunnel_c
            .run(async {
                let _ = stop_c_rx.await;
            })
            .await
            .unwrap();
        tunnel_c
    });

    let expected = make_ipv4_packet(ip_a, ip_c, b"auto-peer-relay-payload");
    let mut received = None;
    for _ in 0..50 {
        handle_a.inject(expected.clone()).await.unwrap();
        if let Ok(Some(pkt)) =
            tokio::time::timeout(Duration::from_millis(100), handle_c.recv()).await
        {
            received = Some(pkt);
            break;
        }
    }
    assert_eq!(
        received.as_deref(),
        Some(expected.as_slice()),
        "C must receive A's encrypted L3 packet via auto-discovered Peer-Relay B"
    );

    // Relay peer B never saw plaintext L3 packets on its TUN device.
    assert!(
        tokio::time::timeout(Duration::from_millis(100), handle_b.recv())
            .await
            .is_err(),
        "Auto Peer-Relay B must not receive inner L3 packets"
    );

    let _ = (stop_a_tx.send(()), stop_b_tx.send(()), stop_c_tx.send(()));
    let tunnel_a = task_a.await.unwrap();
    let _ = task_b.await.unwrap();
    let _ = task_c.await.unwrap();

    let snap_a = tunnel_a.snapshot();
    let peer_c_snap = snap_a
        .peers
        .iter()
        .find(|p| p.node_id == hex::encode(id_c.node_id()))
        .expect("peer C snapshot present");
    assert_eq!(
        peer_c_snap.path,
        PathKind::Relayed(format!("peer:{}", hex::encode(&id_b.node_id()[..4])))
    );
}
