use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ipnet::IpNet;
use rand_core::OsRng;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use zeroweft_core::Identity;
use zeroweft_net::{
    is_announcement_fresh, lookup_backoff_for_failures, Discovery, MockDiscovery, PeerAnnouncement,
    PeerSpec, Tunnel, TunnelConfig, DEFAULT_MAX_ANNOUNCEMENT_AGE,
};
use zeroweft_tun::MockTun;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn announcement_freshness_window_and_backoff_curve() {
    let now = 1_700_000_000;
    let max_age = DEFAULT_MAX_ANNOUNCEMENT_AGE.as_secs();

    assert!(is_announcement_fresh(now, now, max_age));
    assert!(is_announcement_fresh(now - max_age, now, max_age));
    assert!(is_announcement_fresh(now + 120, now, max_age));

    // Expired or too far in the future.
    assert!(!is_announcement_fresh(now - max_age - 1, now, max_age));
    assert!(!is_announcement_fresh(now + 121, now, max_age));

    // Backoff curve: 5s -> 10s -> 20s -> 40s -> 60s (capped).
    let base = Duration::from_secs(30);
    assert_eq!(lookup_backoff_for_failures(0, base), base);
    assert_eq!(lookup_backoff_for_failures(1, base), Duration::from_secs(5));
    assert_eq!(
        lookup_backoff_for_failures(2, base),
        Duration::from_secs(10)
    );
    assert_eq!(
        lookup_backoff_for_failures(3, base),
        Duration::from_secs(20)
    );
    assert_eq!(
        lookup_backoff_for_failures(4, base),
        Duration::from_secs(40)
    );
    assert_eq!(
        lookup_backoff_for_failures(5, base),
        Duration::from_secs(60)
    );
    assert_eq!(
        lookup_backoff_for_failures(10, base),
        Duration::from_secs(60)
    );
}

#[tokio::test]
async fn tunnel_rejects_expired_and_older_announcements() {
    let discovery = MockDiscovery::new();
    let id_a = Identity::generate(&mut OsRng);
    let id_b = Identity::generate(&mut OsRng);
    let node_b = id_b.node_id();

    let dead_ep = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1);
    let now = unix_now();
    // Expired announcement (older than default 900s).
    let expired = PeerAnnouncement::sign(&id_b, now - 1000, vec![dead_ep]);
    discovery.publish(&id_b, &expired).await.unwrap();

    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (tun_a, _ha) = MockTun::pair(8);
    let mut cfg_a = TunnelConfig::new(
        id_a,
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
    cfg_a.discovery_interval = Duration::from_millis(60);
    cfg_a.allow_loopback_candidates = true;

    let mut tunnel_a = Tunnel::with_discovery(tun_a, sock_a, cfg_a, discovery);
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        tunnel_a
            .run(async {
                let _ = stop_rx.await;
            })
            .await
            .unwrap();
        tunnel_a.peer_endpoint(&node_b)
    });

    tokio::time::sleep(Duration::from_millis(120)).await;
    let _ = stop_tx.send(());
    let ep = task.await.unwrap();
    assert_eq!(ep, None);
}
