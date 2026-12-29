use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ipnet::IpNet;
use rand_core::OsRng;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use zeroweft_core::{Identity, RosterBuilder, RosterEntry};
use zeroweft_net::{PeerSpec, Tunnel, TunnelConfig};
use zeroweft_tun::MockTun;

#[tokio::test]
async fn roster_gossip_propagates_and_adds_node_c_dynamically() {
    let admin = Identity::generate(&mut OsRng);
    let id_a = Identity::generate(&mut OsRng);
    let id_b = Identity::generate(&mut OsRng);
    let id_c = Identity::generate(&mut OsRng);

    let node_a = id_a.node_id();
    let node_b = id_b.node_id();
    let node_c = id_c.node_id();

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let roster_v1 = RosterBuilder::build_pages(
        1,
        now,
        &[
            RosterEntry {
                node_id: node_a,
                name: "node-a".into(),
            },
            RosterEntry {
                node_id: node_b,
                name: "node-b".into(),
            },
        ],
        &admin,
    )
    .unwrap();

    let roster_v2 = RosterBuilder::build_pages(
        2,
        now,
        &[
            RosterEntry {
                node_id: node_a,
                name: "node-a".into(),
            },
            RosterEntry {
                node_id: node_b,
                name: "node-b".into(),
            },
            RosterEntry {
                node_id: node_c,
                name: "node-c".into(),
            },
        ],
        &admin,
    )
    .unwrap();

    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_a = sock_a.local_addr().unwrap();
    let addr_b = sock_b.local_addr().unwrap();

    let (tun_a, _ha) = MockTun::pair(16);
    let (tun_b, _hb) = MockTun::pair(16);

    // Node A holds signed roster v2 (including Node C).
    let mut cfg_a = TunnelConfig::new(
        id_a.clone(),
        vec![PeerSpec {
            node_id: node_b,
            x25519_public: id_b.x25519_public(),
            allowed_ips: vec!["100.64.0.2/32".parse::<IpNet>().unwrap()],
            endpoint: Some(addr_b),
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }],
    );
    cfg_a.admin_pubkey = Some(admin.node_id());
    cfg_a.roster = Some(roster_v2);
    cfg_a.tick_interval = Duration::from_millis(40);
    cfg_a.handshake_retry_interval = Duration::from_millis(80);

    // Node B starts with older roster v1 (Node C NOT known yet).
    let mut cfg_b = TunnelConfig::new(
        id_b.clone(),
        vec![PeerSpec {
            node_id: node_a,
            x25519_public: id_a.x25519_public(),
            allowed_ips: vec!["100.64.0.1/32".parse::<IpNet>().unwrap()],
            endpoint: Some(addr_a),
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }],
    );
    cfg_b.admin_pubkey = Some(admin.node_id());
    cfg_b.roster = Some(roster_v1);
    cfg_b.tick_interval = Duration::from_millis(40);
    cfg_b.handshake_retry_interval = Duration::from_millis(80);

    let mut tunnel_a = Tunnel::new(tun_a, sock_a, cfg_a);
    let mut tunnel_b = Tunnel::new(tun_b, sock_b, cfg_b);
    assert_eq!(tunnel_b.roster_version(), Some(1));
    assert!(!tunnel_b.has_peer(&node_c));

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
        tunnel_b
    });

    // Wait for A <-> B PQ handshake and encrypted roster gossip (ZWROSTM1 + ZWROSTP1).
    tokio::time::sleep(Duration::from_millis(300)).await;

    let _ = (stop_a_tx.send(()), stop_b_tx.send(()));
    task_a.await.unwrap();
    let tunnel_b = task_b.await.unwrap();

    // Node B must now hold v2 and have dynamically registered Node C without restart.
    assert_eq!(tunnel_b.roster_version(), Some(2));
    assert!(tunnel_b.has_peer(&node_c));
}
