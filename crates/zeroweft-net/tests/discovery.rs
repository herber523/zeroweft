use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use ipnet::IpNet;
use rand_core::OsRng;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::time::timeout;
use zeroweft_core::{Identity, SignedBlocklist};
use zeroweft_net::{
    Discovery, EndpointCache, MockDiscovery, PeerAnnouncement, PeerSpec, Tunnel, TunnelConfig,
    MAX_ANNOUNCEMENT_ADDRS, MAX_ANNOUNCEMENT_BYTES,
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

#[test]
fn peer_announcement_roundtrip_signature_and_size_invariant() {
    let id = Identity::generate(&mut OsRng);
    let other = Identity::generate(&mut OsRng);

    // Supply 10 addresses (exceeding MAX_ANNOUNCEMENT_ADDRS = 8), mostly IPv6 (worst-case size).
    let mut addrs = Vec::new();
    for i in 0..10u16 {
        let ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i + 1));
        addrs.push(SocketAddr::new(ip, 51877 + i));
    }

    let ann = PeerAnnouncement::sign(&id, 1_700_000_000, addrs);
    assert_eq!(ann.addrs.len(), MAX_ANNOUNCEMENT_ADDRS);
    assert!(ann.verify(&id.node_id()));
    assert!(!ann.verify(&other.node_id()));

    let encoded = ann.encode();
    assert!(
        encoded.len() <= MAX_ANNOUNCEMENT_BYTES,
        "encoded announcement {} bytes exceeds BEP 44 limit",
        encoded.len()
    );
    // Exact worst-case size: 1 (ver) + 8 (ts) + 1 (count) + 8 * 19 (v6+port) + 64 (sig) = 226 B.
    assert_eq!(encoded.len(), 226);

    let decoded = PeerAnnouncement::decode(&encoded).unwrap();
    assert_eq!(decoded, ann);
    assert!(decoded.verify(&id.node_id()));

    // Mixed v4 + v6 roundtrip.
    let mixed = PeerAnnouncement::sign(
        &id,
        42,
        vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 40000),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 40001),
        ],
    );
    let mixed_dec = PeerAnnouncement::decode(&mixed.encode()).unwrap();
    assert_eq!(mixed_dec, mixed);

    // Tampered payload fails signature verification.
    let mut bad = mixed_dec;
    bad.timestamp += 1;
    assert!(!bad.verify(&id.node_id()));

    // Backwards-compatible `can_relay` flag:
    // - `can_relay = false` stays 226 B (exact v0.3.2 wire layout).
    // - `can_relay = true` adds 1 trailing flags byte (227 B worst-case), covered by signature.
    let v4 = vec![SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
        51877,
    )];
    let no_relay = PeerAnnouncement::sign(&id, 1_700_000_001, v4.clone());
    let yes_relay = PeerAnnouncement::sign_with_flags(&id, 1_700_000_001, v4, true);
    let no_bytes = no_relay.encode();
    let yes_bytes = yes_relay.encode();
    assert_eq!(yes_bytes.len(), no_bytes.len() + 1);
    assert!(!PeerAnnouncement::decode(&no_bytes).unwrap().can_relay);
    let dec_yes = PeerAnnouncement::decode(&yes_bytes).unwrap();
    assert!(dec_yes.can_relay);
    assert!(dec_yes.verify(&id.node_id()));

    // Stripping/flipping can_relay breaks Ed25519 signature verification.
    let mut flipped = dec_yes;
    flipped.can_relay = false;
    assert!(!flipped.verify(&id.node_id()));
}

#[tokio::test]
async fn blocklist_blocks_cached_endpoint_and_drops_active_session() {
    let admin = Identity::generate(&mut OsRng);
    let id_a = Identity::generate(&mut OsRng);
    let id_b = Identity::generate(&mut OsRng);
    let node_a = id_a.node_id();
    let node_b = id_b.node_id();

    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_a = sock_a.local_addr().unwrap();
    let addr_b = sock_b.local_addr().unwrap();

    // Seed a cached Tier 0 endpoint for B.
    let cache_dir = std::env::temp_dir().join(format!(
        "zeroweft-bl-{}-{}",
        std::process::id(),
        addr_a.port()
    ));
    let cache_a = cache_dir.join("a.endpoints");
    let mut cache = EndpointCache::new();
    cache.set(node_b, addr_b);
    cache.save(&cache_a).unwrap();

    // Pre-revoke B in v1.
    let v1 = SignedBlocklist::sign(&admin, 1, 100, vec![node_b]);
    let (tun_a, _ha) = MockTun::pair(8);
    let mut cfg_a = TunnelConfig::new(
        id_a.clone(),
        vec![PeerSpec {
            node_id: node_b,
            x25519_public: id_b.x25519_public(),
            allowed_ips: vec!["10.77.0.2/32".parse::<IpNet>().unwrap()],
            endpoint: None, // would normally load from cache_a,
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }],
    );
    cfg_a.endpoint_cache_path = Some(cache_a.clone());
    cfg_a.admin_pubkey = Some(admin.node_id());
    cfg_a.blocklist = Some(v1);

    let tunnel_a = Tunnel::new(tun_a, sock_a, cfg_a);
    assert!(tunnel_a.is_revoked(&node_b));
    assert_eq!(tunnel_a.peer_endpoint(&node_b), None);

    // Also test dropping an active session immediately when a newer blocklist revokes a peer.
    let sock_a2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_a2 = sock_a2.local_addr().unwrap();
    let (tun_a2, _ha2) = MockTun::pair(8);
    let (tun_b2, _hb2) = MockTun::pair(8);

    let mut cfg_a2 = TunnelConfig::new(
        id_a.clone(),
        vec![PeerSpec {
            node_id: node_b,
            x25519_public: id_b.x25519_public(),
            allowed_ips: vec!["10.77.0.2/32".parse::<IpNet>().unwrap()],
            endpoint: Some(addr_b),
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }],
    );
    cfg_a2.admin_pubkey = Some(admin.node_id());
    cfg_a2.tick_interval = Duration::from_millis(40);
    cfg_a2.handshake_retry_interval = Duration::from_millis(80);

    let mut cfg_b2 = TunnelConfig::new(
        id_b.clone(),
        vec![PeerSpec {
            node_id: node_a,
            x25519_public: id_a.x25519_public(),
            allowed_ips: vec!["10.77.0.1/32".parse::<IpNet>().unwrap()],
            endpoint: Some(addr_a2),
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }],
    );
    cfg_b2.tick_interval = Duration::from_millis(40);
    cfg_b2.handshake_retry_interval = Duration::from_millis(80);

    let mut t_a = Tunnel::new(tun_a2, sock_a2, cfg_a2);
    let mut t_b = Tunnel::new(tun_b2, sock_b, cfg_b2);

    let (stop_a_tx, stop_a_rx) = oneshot::channel::<()>();
    let (stop_b_tx, stop_b_rx) = oneshot::channel::<()>();
    let task_a = tokio::spawn(async move {
        t_a.run(async {
            let _ = stop_a_rx.await;
        })
        .await
        .unwrap();
        t_a
    });
    let task_b = tokio::spawn(async move {
        t_b.run(async {
            let _ = stop_b_rx.await;
        })
        .await
        .unwrap();
    });

    tokio::time::sleep(Duration::from_millis(150)).await;
    let _ = (stop_a_tx.send(()), stop_b_tx.send(()));
    let mut t_a = task_a.await.unwrap();
    task_b.await.unwrap();
    assert!(t_a.is_peer_established(&node_b));

    let v2 = SignedBlocklist::sign(&admin, 2, 200, vec![node_b]);
    assert_eq!(t_a.apply_blocklist(&v2), Ok(vec![node_b]));
    assert!(!t_a.is_peer_established(&node_b));
    assert_eq!(t_a.peer_endpoint(&node_b), None);

    let _ = std::fs::remove_dir_all(&cache_dir);
}

#[tokio::test]
async fn e2e_zero_config_discovery_simultaneous_probe_and_pq_exchange() {
    let discovery = MockDiscovery::new();
    let id_a = Identity::generate(&mut OsRng);
    let id_b = Identity::generate(&mut OsRng);
    let node_a = id_a.node_id();
    let node_b = id_b.node_id();

    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_a = sock_a.local_addr().unwrap();
    let addr_b = sock_b.local_addr().unwrap();

    // Publish a bogus unreachable port alongside the real port for B to test
    // simultaneous multi-candidate UDP probing (first authenticated response wins).
    let dead_port = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1);
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let ann_b = PeerAnnouncement::sign(&id_b, now_secs, vec![dead_port, addr_b]);
    discovery.publish(&id_b, &ann_b).await.unwrap();

    let (tun_a, mut handle_a) = MockTun::pair(32);
    let (tun_b, mut handle_b) = MockTun::pair(32);

    let ip_a = Ipv4Addr::new(10, 77, 0, 1);
    let ip_b = Ipv4Addr::new(10, 77, 0, 2);

    // Neither A nor B is configured with any static endpoint!
    let mut cfg_a = TunnelConfig::new(
        id_a.clone(),
        vec![PeerSpec {
            node_id: node_b,
            x25519_public: id_b.x25519_public(),
            allowed_ips: vec!["10.77.0.2/32".parse::<IpNet>().unwrap()],
            endpoint: None,
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }],
    );
    cfg_a.tick_interval = Duration::from_millis(50);
    cfg_a.handshake_retry_interval = Duration::from_millis(100);
    cfg_a.discovery_interval = Duration::from_millis(100);
    cfg_a.announce_addrs = vec![dead_port, addr_a];
    cfg_a.allow_loopback_candidates = true;

    let mut cfg_b = TunnelConfig::new(
        id_b.clone(),
        vec![PeerSpec {
            node_id: node_a,
            x25519_public: id_a.x25519_public(),
            allowed_ips: vec!["10.77.0.1/32".parse::<IpNet>().unwrap()],
            endpoint: None,
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }],
    );
    cfg_b.tick_interval = Duration::from_millis(50);
    cfg_b.handshake_retry_interval = Duration::from_millis(100);
    cfg_b.discovery_interval = Duration::from_millis(100);
    cfg_b.announce_addrs = vec![dead_port, addr_b];
    cfg_b.allow_loopback_candidates = true;

    let mut tunnel_a = Tunnel::with_discovery(tun_a, sock_a, cfg_a, discovery.clone());
    let mut tunnel_b = Tunnel::with_discovery(tun_b, sock_b, cfg_b, discovery);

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

    // Wait for discovery lookup + simultaneous UDP probing + PQ handshake.
    tokio::time::sleep(Duration::from_millis(250)).await;

    let pkt_a2b = make_ipv4_packet(ip_a, ip_b, b"zero-config-dht-a-to-b");
    handle_a.inject(pkt_a2b.clone()).await.unwrap();
    let got_b = timeout(Duration::from_secs(2), handle_b.recv())
        .await
        .expect("timed out waiting for packet on B")
        .expect("mock tun B closed");
    assert_eq!(got_b, pkt_a2b);

    let pkt_b2a = make_ipv4_packet(ip_b, ip_a, b"zero-config-dht-b-to-a");
    handle_b.inject(pkt_b2a.clone()).await.unwrap();
    let got_a = timeout(Duration::from_secs(2), handle_a.recv())
        .await
        .expect("timed out waiting for packet on A")
        .expect("mock tun A closed");
    assert_eq!(got_a, pkt_b2a);

    let _ = (stop_a_tx.send(()), stop_b_tx.send(()));
    let locked_b = task_a.await.unwrap();
    let locked_a = task_b.await.unwrap();

    // Both sides locked onto the real working address, ignoring the dead port.
    assert_eq!(locked_b, Some(addr_b));
    assert_eq!(locked_a, Some(addr_a));
}
