use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use ipnet::IpNet;
use rand_core::OsRng;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::time::timeout;
use zeroweft_core::Identity;
use zeroweft_net::{EndpointCache, PeerSpec, Tunnel, TunnelConfig};
use zeroweft_tun::MockTun;

/// Builds a minimal valid IPv4 header + payload for routing tests.
fn make_ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let total_len = (20 + payload.len()) as u16;
    let mut pkt = Vec::with_capacity(total_len as usize);
    pkt.push(0x45); // version=4, IHL=5
    pkt.push(0x00); // DSCP/ECN
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // id/flags/frag
    pkt.push(64); // TTL
    pkt.push(17); // UDP proto number
    pkt.extend_from_slice(&[0x00, 0x00]); // checksum (not needed for L3 routing)
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.extend_from_slice(payload);
    pkt
}

#[tokio::test]
async fn e2e_udp_handshake_routing_roaming_and_shutdown() {
    let id_a = Identity::generate(&mut OsRng);
    let id_b = Identity::generate(&mut OsRng);
    let node_a = id_a.node_id();
    let node_b = id_b.node_id();

    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_a = sock_a.local_addr().unwrap();
    let addr_b = sock_b.local_addr().unwrap();

    let (tun_a, mut handle_a) = MockTun::pair(32);
    let (tun_b, mut handle_b) = MockTun::pair(32);

    let ip_a = Ipv4Addr::new(10, 77, 0, 1);
    let ip_b = Ipv4Addr::new(10, 77, 0, 2);

    let cache_dir = std::env::temp_dir().join(format!(
        "zeroweft-e2e-{}-{}",
        std::process::id(),
        addr_a.port()
    ));
    let cache_a = cache_dir.join("a.endpoints");
    let cache_b = cache_dir.join("b.endpoints");

    let mut cfg_a = TunnelConfig::new(
        id_a.clone(),
        vec![PeerSpec {
            node_id: node_b,
            x25519_public: id_b.x25519_public(),
            allowed_ips: vec!["10.77.0.2/32".parse::<IpNet>().unwrap()],
            endpoint: Some(addr_b), // A knows B initially,
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }],
    );
    cfg_a.tick_interval = Duration::from_millis(50);
    cfg_a.handshake_retry_interval = Duration::from_millis(100);
    cfg_a.endpoint_cache_path = Some(cache_a.clone());

    let mut cfg_b = TunnelConfig::new(
        id_b.clone(),
        vec![PeerSpec {
            node_id: node_a,
            x25519_public: id_a.x25519_public(),
            allowed_ips: vec!["10.77.0.1/32".parse::<IpNet>().unwrap()],
            endpoint: None, // B learns A's endpoint dynamically from authenticated handshake,
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }],
    );
    cfg_b.tick_interval = Duration::from_millis(50);
    cfg_b.handshake_retry_interval = Duration::from_millis(100);
    cfg_b.endpoint_cache_path = Some(cache_b.clone());

    let (stop_a_tx, stop_a_rx) = oneshot::channel::<()>();
    let (stop_b_tx, stop_b_rx) = oneshot::channel::<()>();

    let mut tunnel_a = Tunnel::new(tun_a, sock_a, cfg_a);
    let mut tunnel_b = Tunnel::new(tun_b, sock_b, cfg_b);

    let task_a = tokio::spawn(async move {
        tunnel_a
            .run(async {
                let _ = stop_a_rx.await;
            })
            .await
            .unwrap();
        tunnel_a.peer_endpoint(&node_b)
    });

    let task_b = tokio::spawn(async move {
        tunnel_b
            .run(async {
                let _ = stop_b_rx.await;
            })
            .await
            .unwrap();
        tunnel_b.peer_endpoint(&node_a)
    });

    // Wait briefly for the automatic PQ handshake to complete over localhost UDP.
    tokio::time::sleep(Duration::from_millis(150)).await;

    // A -> B L3 packet.
    let pkt_a2b = make_ipv4_packet(ip_a, ip_b, b"hello-from-A-over-pq-udp");
    handle_a.inject(pkt_a2b.clone()).await.unwrap();
    let got_b = timeout(Duration::from_secs(2), handle_b.recv())
        .await
        .expect("timed out waiting for packet on B")
        .expect("mock tun B closed");
    assert_eq!(got_b, pkt_a2b);

    // B -> A L3 packet.
    let pkt_b2a = make_ipv4_packet(ip_b, ip_a, b"hello-from-B-over-pq-udp");
    handle_b.inject(pkt_b2a.clone()).await.unwrap();
    let got_a = timeout(Duration::from_secs(2), handle_a.recv())
        .await
        .expect("timed out waiting for packet on A")
        .expect("mock tun A closed");
    assert_eq!(got_a, pkt_b2a);

    // Shut down pair A/B first and verify endpoint discovery + cache persistence.
    let _ = (stop_a_tx.send(()), stop_b_tx.send(()));
    let seen_b_ep_on_a = task_a.await.unwrap();
    let seen_a_ep_on_b = task_b.await.unwrap();

    assert_eq!(seen_b_ep_on_a, Some(addr_b));
    assert_eq!(seen_a_ep_on_b, Some(addr_a));

    // Verify persistent EndpointCache was saved on clean shutdown.
    let loaded_a = EndpointCache::load(&cache_a).unwrap();
    let loaded_b = EndpointCache::load(&cache_b).unwrap();
    assert_eq!(loaded_a.get(&node_b), Some(addr_b));
    assert_eq!(loaded_b.get(&node_a), Some(addr_a));

    // Roaming verification using a real UDP forwarder (A2 sends through `relay` -> B2 learns `relay_addr`).
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let (tun_a2, mut handle_a2) = MockTun::pair(32);
    let (tun_b2, mut handle_b2) = MockTun::pair(32);
    let sock_a2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_a2 = sock_a2.local_addr().unwrap();
    let addr_b2 = sock_b2.local_addr().unwrap();

    let mut cfg_a2 = TunnelConfig::new(
        id_a.clone(),
        vec![PeerSpec {
            node_id: node_b,
            x25519_public: id_b.x25519_public(),
            allowed_ips: vec!["10.77.0.2/32".parse::<IpNet>().unwrap()],
            endpoint: Some(relay_addr), // A sends through `relay`,
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }],
    );
    cfg_a2.tick_interval = Duration::from_millis(50);
    cfg_a2.handshake_retry_interval = Duration::from_millis(100);

    let stale_a2: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let mut cfg_b2 = TunnelConfig::new(
        id_b.clone(),
        vec![PeerSpec {
            node_id: node_a,
            x25519_public: id_a.x25519_public(),
            allowed_ips: vec!["10.77.0.1/32".parse::<IpNet>().unwrap()],
            endpoint: Some(stale_a2), // B initially expects A at a stale/unreachable endpoint,
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }],
    );
    cfg_b2.tick_interval = Duration::from_millis(50);
    cfg_b2.handshake_retry_interval = Duration::from_millis(100);

    let (stop_r_tx, mut stop_r_rx) = oneshot::channel::<()>();
    let relay_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            tokio::select! {
                _ = &mut stop_r_rx => break,
                res = relay.recv_from(&mut buf) => {
                    let (n, src) = res.unwrap();
                    let dst: SocketAddr = if src == addr_a2 { addr_b2 } else { addr_a2 };
                    let _ = relay.send_to(&buf[..n], dst).await;
                }
            }
        }
    });

    let (stop_a2_tx, stop_a2_rx) = oneshot::channel::<()>();
    let (stop_b2_tx, stop_b2_rx) = oneshot::channel::<()>();
    let mut tunnel_a2 = Tunnel::new(tun_a2, sock_a2, cfg_a2);
    let mut tunnel_b2 = Tunnel::new(tun_b2, sock_b2, cfg_b2);

    let task_a2 = tokio::spawn(async move {
        tunnel_a2
            .run(async {
                let _ = stop_a2_rx.await;
            })
            .await
            .unwrap();
    });
    let task_b2 = tokio::spawn(async move {
        tunnel_b2
            .run(async {
                let _ = stop_b2_rx.await;
            })
            .await
            .unwrap();
        tunnel_b2.peer_endpoint(&node_a)
    });

    tokio::time::sleep(Duration::from_millis(150)).await;
    let roam_pkt = make_ipv4_packet(ip_a, ip_b, b"roamed-packet");
    handle_a2.inject(roam_pkt.clone()).await.unwrap();
    let got_roam = timeout(Duration::from_secs(2), handle_b2.recv())
        .await
        .expect("timed out waiting for roamed packet")
        .expect("mock tun B2 closed");
    assert_eq!(got_roam, roam_pkt);

    // Reply from B2 must reach A2 via the newly learned `relay_addr`.
    let roam_reply = make_ipv4_packet(ip_b, ip_a, b"roamed-reply");
    handle_b2.inject(roam_reply.clone()).await.unwrap();
    let got_reply = timeout(Duration::from_secs(2), handle_a2.recv())
        .await
        .expect("timed out waiting for roamed reply")
        .expect("mock tun A2 closed");
    assert_eq!(got_reply, roam_reply);

    let _ = (stop_a2_tx.send(()), stop_b2_tx.send(()), stop_r_tx.send(()));
    task_a2.await.unwrap();
    let roamed_ep = task_b2.await.unwrap();
    let _ = relay_task.await;

    assert_eq!(roamed_ep, Some(relay_addr));

    let _ = std::fs::remove_dir_all(&cache_dir);
}
