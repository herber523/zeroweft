use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ipnet::IpNet;
use rand_core::OsRng;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::time::timeout;
use zeroweft_core::Identity;
use zeroweft_net::{
    blinded_d_tag_with_epoch, open_announcement_with_epoch, seal_announcement_with_epoch,
    Discovery, MockDiscovery, PeerAnnouncement, PeerSpec, RelayClient, RelayServer, Tunnel,
    TunnelConfig,
};
use zeroweft_tun::MockTun;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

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

#[test]
fn network_epoch_rotation_invalidates_old_announcements_and_tags() {
    let id = Identity::generate(&mut OsRng);
    let secret = [0x55u8; 32];
    let addr = "203.0.113.5:51877".parse().unwrap();
    let ann = PeerAnnouncement::sign(&id, unix_now(), vec![addr]);

    let sealed_e1 = seal_announcement_with_epoch(&ann, &secret, 1).unwrap();
    assert!(open_announcement_with_epoch(&sealed_e1, &secret, 1).is_ok());
    assert!(open_announcement_with_epoch(&sealed_e1, &secret, 2).is_err());

    let tag_e1 = blinded_d_tag_with_epoch(&secret, 1, &id.node_id());
    let tag_e2 = blinded_d_tag_with_epoch(&secret, 2, &id.node_id());
    assert_ne!(tag_e1, tag_e2);
}

#[tokio::test]
async fn ice_style_direct_udp_upgrade_from_relay() {
    let server = RelayServer::bind("127.0.0.1:0").await.unwrap();
    let relay_url = format!("ws://{}", server.local_addr().unwrap());
    let (stop_s_tx, stop_s_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        server
            .run(async {
                let _ = stop_s_rx.await;
            })
            .await
            .unwrap();
    });

    let discovery = MockDiscovery::new();
    let id_a = Identity::generate(&mut OsRng);
    let id_b = Identity::generate(&mut OsRng);
    let node_a = id_a.node_id();
    let node_b = id_b.node_id();

    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_a = sock_a.local_addr().unwrap();
    let addr_b = sock_b.local_addr().unwrap();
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
            endpoint: None,
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }],
    );
    cfg_a.tick_interval = Duration::from_millis(40);
    cfg_a.handshake_retry_interval = Duration::from_millis(80);
    cfg_a.discovery_interval = Duration::from_millis(80);
    cfg_a.announce_addrs = vec![addr_a];
    cfg_a.allow_loopback_candidates = true;

    let mut cfg_b = TunnelConfig::new(
        id_b.clone(),
        vec![PeerSpec {
            node_id: node_a,
            x25519_public: id_a.x25519_public(),
            allowed_ips: vec!["100.64.0.1/32".parse::<IpNet>().unwrap()],
            endpoint: None,
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }],
    );
    cfg_b.tick_interval = Duration::from_millis(40);
    cfg_b.handshake_retry_interval = Duration::from_millis(80);
    cfg_b.discovery_interval = Duration::from_millis(80);
    cfg_b.announce_addrs = vec![addr_b];
    cfg_b.allow_loopback_candidates = true;

    let relay_a = RelayClient::connect(&relay_url, &id_a).await.unwrap();
    let relay_b = RelayClient::connect(&relay_url, &id_b).await.unwrap();
    let mut tunnel_a = Tunnel::with_discovery(tun_a, sock_a, cfg_a, discovery.clone());
    tunnel_a.attach_relay(relay_a);
    let mut tunnel_b = Tunnel::with_discovery(tun_b, sock_b, cfg_b, discovery.clone());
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

    // Wait for initial connection (may start over relay) and direct UDP Keepalive promotion.
    tokio::time::sleep(Duration::from_millis(350)).await;

    // Shut down the relay server completely — traffic MUST continue directly over UDP!
    let _ = stop_s_tx.send(());
    server_task.await.unwrap();

    let pkt = make_ipv4_packet(ip_a, ip_b, b"direct-udp-after-relay-upgrade");
    handle_a.inject(pkt.clone()).await.unwrap();
    let got = timeout(Duration::from_secs(2), handle_b.recv())
        .await
        .expect("timed out waiting for direct UDP packet after relay shutdown")
        .unwrap();
    assert_eq!(got, pkt);

    let _ = (stop_a_tx.send(()), stop_b_tx.send(()));
    let ep_b = task_a.await.unwrap();
    let ep_a = task_b.await.unwrap();
    assert_eq!(ep_b, Some(addr_b));
    assert_eq!(ep_a, Some(addr_a));

    // Also confirm fresh discovery lookup works.
    assert!(discovery.lookup(&node_a).await.unwrap().is_some());
}

#[tokio::test]
async fn one_sided_udp_probe_promotes_both_peers_from_relay_to_direct() {
    let server = RelayServer::bind("127.0.0.1:0").await.unwrap();
    let relay_url = format!("ws://{}", server.local_addr().unwrap());
    let (stop_s_tx, stop_s_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        server
            .run(async {
                let _ = stop_s_rx.await;
            })
            .await
            .unwrap();
    });

    // Separate discoveries: A learns B's UDP endpoint, while B does NOT learn A's.
    // Once A's Keepalive probe reaches B over UDP, B promotes off the relay and must
    // echo one authenticated Keepalive back so A also promotes in one RTT (instead of
    // waiting up to keepalive_interval = 60s here).
    let disc_a = MockDiscovery::new();
    let disc_b = MockDiscovery::new();
    let id_a = Identity::generate(&mut OsRng);
    let id_b = Identity::generate(&mut OsRng);
    let node_a = id_a.node_id();
    let node_b = id_b.node_id();

    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_a = sock_a.local_addr().unwrap();
    let addr_b = sock_b.local_addr().unwrap();
    let (tun_a, _handle_a) = MockTun::pair(32);
    let (tun_b, _handle_b) = MockTun::pair(32);

    let mut cfg_a = TunnelConfig::new(
        id_a.clone(),
        vec![PeerSpec {
            node_id: node_b,
            x25519_public: id_b.x25519_public(),
            allowed_ips: vec!["100.64.0.2/32".parse::<IpNet>().unwrap()],
            endpoint: None,
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }],
    );
    cfg_a.tick_interval = Duration::from_millis(40);
    cfg_a.handshake_retry_interval = Duration::from_millis(80);
    cfg_a.discovery_interval = Duration::from_millis(80);
    cfg_a.keepalive_interval = Duration::from_secs(60);
    cfg_a.announce_addrs = vec![addr_a];
    cfg_a.allow_loopback_candidates = true;

    let mut cfg_b = TunnelConfig::new(
        id_b.clone(),
        vec![PeerSpec {
            node_id: node_a,
            x25519_public: id_a.x25519_public(),
            allowed_ips: vec!["100.64.0.1/32".parse::<IpNet>().unwrap()],
            endpoint: None,
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }],
    );
    cfg_b.tick_interval = Duration::from_millis(40);
    cfg_b.handshake_retry_interval = Duration::from_millis(80);
    cfg_b.discovery_interval = Duration::from_millis(80);
    cfg_b.keepalive_interval = Duration::from_secs(60);
    cfg_b.announce_addrs = vec![addr_b];
    cfg_b.allow_loopback_candidates = true;

    let relay_a = RelayClient::connect(&relay_url, &id_a).await.unwrap();
    let relay_b = RelayClient::connect(&relay_url, &id_b).await.unwrap();
    let mut tunnel_a = Tunnel::with_discovery(tun_a, sock_a, cfg_a, disc_a.clone());
    tunnel_a.attach_relay(relay_a);
    let mut tunnel_b = Tunnel::with_discovery(tun_b, sock_b, cfg_b, disc_b.clone());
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

    // Establish over relay first (no discovery announcements published yet).
    tokio::time::sleep(Duration::from_millis(250)).await;

    // Publish ONLY B's endpoint into A's discovery view.
    disc_a
        .publish(
            &id_b,
            &PeerAnnouncement::sign(&id_b, unix_now(), vec![addr_b]),
        )
        .await
        .unwrap();

    // Wait past RELAY_LOOKUP_INTERVAL (5s) for A to re-lookup B's newly published
    // endpoint, probe B over UDP, and promote via B's immediate Keepalive ack.
    tokio::time::sleep(Duration::from_millis(5500)).await;

    let _ = (stop_a_tx.send(()), stop_b_tx.send(()), stop_s_tx.send(()));
    let ep_b = task_a.await.unwrap();
    let ep_a = task_b.await.unwrap();
    server_task.await.unwrap();

    assert_eq!(
        ep_b,
        Some(addr_b),
        "peer A should promote to direct via B's immediate ack"
    );
    assert_eq!(
        ep_a,
        Some(addr_a),
        "peer B should promote to direct from A's probe"
    );
}

#[tokio::test]
async fn relay_killed_mid_session_switches_to_direct_udp() {
    let server = RelayServer::bind("127.0.0.1:0").await.unwrap();
    let relay_url = format!("ws://{}", server.local_addr().unwrap());
    let (stop_s_tx, stop_s_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        server
            .run(async {
                let _ = stop_s_rx.await;
            })
            .await
            .unwrap();
    });

    // Establish over relay with NO discovery announcements published yet, then kill the
    // relay server completely. Only AFTER the relay is dead are the UDP endpoints published.
    // Even with self.relay == None, maintenance MUST keep running discovery lookups and
    // probing candidate endpoints so both peers upgrade to direct UDP.
    let discovery = MockDiscovery::new();
    let id_a = Identity::generate(&mut OsRng);
    let id_b = Identity::generate(&mut OsRng);
    let node_a = id_a.node_id();
    let node_b = id_b.node_id();

    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_a = sock_a.local_addr().unwrap();
    let addr_b = sock_b.local_addr().unwrap();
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
            endpoint: None,
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }],
    );
    cfg_a.tick_interval = Duration::from_millis(40);
    cfg_a.handshake_retry_interval = Duration::from_millis(80);
    cfg_a.discovery_interval = Duration::from_secs(60);
    cfg_a.periodic_republish_interval = Duration::from_secs(60);
    cfg_a.keepalive_interval = Duration::from_secs(60);
    cfg_a.announce_addrs = vec![addr_a];
    cfg_a.allow_loopback_candidates = true;

    let mut cfg_b = TunnelConfig::new(
        id_b.clone(),
        vec![PeerSpec {
            node_id: node_a,
            x25519_public: id_a.x25519_public(),
            allowed_ips: vec!["100.64.0.1/32".parse::<IpNet>().unwrap()],
            endpoint: None,
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }],
    );
    cfg_b.tick_interval = Duration::from_millis(40);
    cfg_b.handshake_retry_interval = Duration::from_millis(80);
    cfg_b.discovery_interval = Duration::from_secs(60);
    cfg_b.periodic_republish_interval = Duration::from_secs(60);
    cfg_b.keepalive_interval = Duration::from_secs(60);
    cfg_b.announce_addrs = vec![addr_b];
    cfg_b.allow_loopback_candidates = true;

    let relay_a = RelayClient::connect(&relay_url, &id_a).await.unwrap();
    let relay_b = RelayClient::connect(&relay_url, &id_b).await.unwrap();
    let mut tunnel_a = Tunnel::with_discovery(tun_a, sock_a, cfg_a, discovery.clone());
    tunnel_a.attach_relay(relay_a);
    let mut tunnel_b = Tunnel::with_discovery(tun_b, sock_b, cfg_b, discovery.clone());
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

    // Establish over relay, then kill relay completely.
    tokio::time::sleep(Duration::from_millis(250)).await;
    let _ = stop_s_tx.send(());
    server_task.await.unwrap();

    // Give tunnels time to notice the closed relay, then wait past RELAY_LOOKUP_INTERVAL (5s).
    tokio::time::sleep(Duration::from_millis(5500)).await;

    let pkt = make_ipv4_packet(ip_a, ip_b, b"direct-after-relay-death");
    handle_a.inject(pkt.clone()).await.unwrap();
    let got = timeout(Duration::from_secs(2), handle_b.recv())
        .await
        .expect("timed out waiting for direct UDP packet after relay death")
        .unwrap();
    assert_eq!(got, pkt);

    let _ = (stop_a_tx.send(()), stop_b_tx.send(()));
    assert_eq!(task_a.await.unwrap(), Some(addr_b));
    assert_eq!(task_b.await.unwrap(), Some(addr_a));
}
