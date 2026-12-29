use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ipnet::IpNet;
use rand_core::OsRng;
use tokio::net::UdpSocket;
use tokio::sync::{oneshot, RwLock};
use tokio::time::timeout;
use zeroweft_core::Identity;
use zeroweft_net::{Discovery, MockDiscovery, PeerAnnouncement, PeerSpec, Tunnel, TunnelConfig};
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
async fn dual_ip_change_self_heals_via_staleness_and_rediscovery() {
    let discovery = MockDiscovery::new();
    let id_a = Identity::generate(&mut OsRng);
    let id_b = Identity::generate(&mut OsRng);
    let node_a = id_a.node_id();
    let node_b = id_b.node_id();

    let sock_a1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_a1 = sock_a1.local_addr().unwrap();
    let addr_b1 = sock_b1.local_addr().unwrap();

    // Dynamic relay proxy simulates NAT IP:port rotation for BOTH peers simultaneously.
    let proxy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let drop_traffic = Arc::new(RwLock::new(false));
    let drop_clone = drop_traffic.clone();
    let (stop_p_tx, mut stop_p_rx) = oneshot::channel::<()>();

    let proxy_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            tokio::select! {
                _ = &mut stop_p_rx => break,
                res = proxy.recv_from(&mut buf) => {
                    let Ok((n, src)) = res else { break; };
                    if *drop_clone.read().await {
                        continue;
                    }
                    let dst: SocketAddr = if src == addr_a1 { addr_b1 } else { addr_a1 };
                    let _ = proxy.send_to(&buf[..n], dst).await;
                }
            }
        }
    });

    // Initially BOTH peers point through `proxy_addr` (simulating old NAT mapping).
    let (tun_a, handle_a) = MockTun::pair(32);
    let (tun_b, mut handle_b) = MockTun::pair(32);
    let ip_a = Ipv4Addr::new(100, 64, 0, 1);
    let ip_b = Ipv4Addr::new(100, 64, 0, 2);

    let mut cfg_a = TunnelConfig::new(
        id_a.clone(),
        vec![PeerSpec {
            node_id: node_b,
            x25519_public: id_b.x25519_public(),
            allowed_ips: vec!["100.64.0.2/32".parse::<IpNet>().unwrap()],
            endpoint: Some(proxy_addr),
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }],
    );
    cfg_a.tick_interval = Duration::from_millis(40);
    cfg_a.handshake_retry_interval = Duration::from_millis(80);
    cfg_a.discovery_interval = Duration::from_millis(80);
    // Keepalive shorter than stale_peer_timeout so once self-healed the peers
    // stay alive instead of flapping stale -> handshake -> stale on slow timers.
    cfg_a.keepalive_interval = Duration::from_millis(120);
    cfg_a.stale_peer_timeout = Duration::from_millis(400);
    cfg_a.republish_cooldown = Duration::from_millis(50);
    cfg_a.periodic_republish_interval = Duration::from_secs(60);
    cfg_a.announce_addrs = vec![addr_a1];
    cfg_a.allow_loopback_candidates = true;

    let mut cfg_b = TunnelConfig::new(
        id_b.clone(),
        vec![PeerSpec {
            node_id: node_a,
            x25519_public: id_a.x25519_public(),
            allowed_ips: vec!["100.64.0.1/32".parse::<IpNet>().unwrap()],
            endpoint: Some(proxy_addr),
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }],
    );
    cfg_b.tick_interval = Duration::from_millis(40);
    cfg_b.handshake_retry_interval = Duration::from_millis(80);
    cfg_b.discovery_interval = Duration::from_millis(80);
    cfg_b.keepalive_interval = Duration::from_millis(120);
    cfg_b.stale_peer_timeout = Duration::from_millis(400);
    cfg_b.republish_cooldown = Duration::from_millis(50);
    cfg_b.periodic_republish_interval = Duration::from_secs(60);
    cfg_b.announce_addrs = vec![addr_b1];
    cfg_b.allow_loopback_candidates = true;

    let mut tunnel_a = Tunnel::with_discovery(tun_a, sock_a1, cfg_a, discovery.clone());
    let mut tunnel_b = Tunnel::with_discovery(tun_b, sock_b1, cfg_b, discovery.clone());

    let (stop_a_tx, stop_a_rx) = oneshot::channel::<()>();
    let (stop_b_tx, stop_b_rx) = oneshot::channel::<()>();
    let task_a = tokio::spawn(async move {
        tunnel_a
            .run(async {
                let _ = stop_a_rx.await;
            })
            .await
            .unwrap();
    });
    let task_b = tokio::spawn(async move {
        tunnel_b
            .run(async {
                let _ = stop_b_rx.await;
            })
            .await
            .unwrap();
    });

    // 1. Verify initial connectivity over old path.
    tokio::time::sleep(Duration::from_millis(120)).await;
    let pkt1 = make_ipv4_packet(ip_a, ip_b, b"before-dual-ip-change");
    handle_a.inject(pkt1.clone()).await.unwrap();
    let got1 = timeout(Duration::from_secs(5), handle_b.recv())
        .await
        .expect("timed out waiting for initial packet")
        .unwrap();
    assert_eq!(got1, pkt1);

    // 2. Simulate simultaneous dual-IP/port break: old proxy drops all traffic,
    // while new valid endpoints are published in discovery.
    *drop_traffic.write().await = true;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 10;
    discovery
        .publish(&id_a, &PeerAnnouncement::sign(&id_a, ts, vec![addr_a1]))
        .await
        .unwrap();
    discovery
        .publish(&id_b, &PeerAnnouncement::sign(&id_b, ts, vec![addr_b1]))
        .await
        .unwrap();

    // Wait past stale_peer_timeout (400ms) so both sides reset, re-publish, re-lookup,
    // and establish a fresh PQ handshake directly on their new endpoints.
    tokio::time::sleep(Duration::from_millis(700)).await;

    let pkt2 = make_ipv4_packet(ip_a, ip_b, b"after-self-heal");
    handle_a.inject(pkt2.clone()).await.unwrap();
    let got2 = timeout(Duration::from_secs(5), handle_b.recv())
        .await
        .expect("timed out waiting for packet after self-heal")
        .unwrap();
    assert_eq!(got2, pkt2);

    let _ = (stop_a_tx.send(()), stop_b_tx.send(()), stop_p_tx.send(()));
    task_a.await.unwrap();
    task_b.await.unwrap();
    proxy_task.await.unwrap();
}
