use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ipnet::IpNet;
use rand_core::OsRng;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::time::timeout;
use zeroweft_core::{derive_node_ipv4, DelegationCert, Identity, NodeCert};
use zeroweft_net::{PeerSpec, RelayClient, RelayServer, Tunnel, TunnelConfig};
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
async fn relayed_cert_present_admits_peer_and_exchanges_l3_packets() {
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

    let admin = Identity::from_ed25519_bytes(Identity::generate(&mut OsRng).ed25519_secret_bytes());
    let id_b = Identity::from_ed25519_bytes(Identity::generate(&mut OsRng).ed25519_secret_bytes());
    let enroll_key = Identity::generate(&mut OsRng);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let delegation = DelegationCert::sign(
        &admin,
        [0x77u8; 16],
        enroll_key.node_id(),
        "relay-peer".to_string(),
        now,
        now + 900,
    )
    .unwrap();
    let node_b_cert = NodeCert::sign(
        &enroll_key,
        id_b.node_id(),
        "relay-peer".to_string(),
        now,
        now + 7 * 86_400,
    )
    .unwrap();

    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (tun_a, mut handle_a) = MockTun::pair(32);
    let (tun_b, mut handle_b) = MockTun::pair(32);

    // Admin (Node A) starts with NO static peer entry for Node B and NO direct UDP endpoint.
    let mut cfg_a = TunnelConfig::new(admin.clone(), vec![]);
    cfg_a.admin_pubkey = Some(admin.node_id());
    cfg_a.tick_interval = Duration::from_millis(40);
    cfg_a.handshake_retry_interval = Duration::from_millis(500);

    // Node B knows only Admin (Node A) with endpoint: None (relay-only).
    let mut cfg_b = TunnelConfig::new(
        id_b.clone(),
        vec![PeerSpec {
            node_id: admin.node_id(),
            x25519_public: admin.x25519_public(),
            allowed_ips: vec![IpNet::from(IpAddr::V4(derive_node_ipv4(&admin.node_id())))],
            endpoint: None,
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }],
    );
    cfg_b.admin_pubkey = Some(admin.node_id());
    cfg_b.node_cert = Some(node_b_cert);
    cfg_b.delegation = Some(delegation);
    cfg_b.tick_interval = Duration::from_millis(40);
    cfg_b.handshake_retry_interval = Duration::from_millis(500);

    let relay_a = RelayClient::connect(&relay_url, admin.node_id())
        .await
        .unwrap();
    let relay_b = RelayClient::connect(&relay_url, id_b.node_id())
        .await
        .unwrap();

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

    // Wait for CertPresent + PQ handshake over blind WebSocket relay.
    tokio::time::sleep(Duration::from_millis(350)).await;

    let ip4_a = derive_node_ipv4(&admin.node_id());
    let ip4_b = derive_node_ipv4(&id_b.node_id());

    let pkt_ab = make_ipv4_packet(ip4_a, ip4_b, b"relay-cert-a-to-b");
    handle_a.inject(pkt_ab.clone()).await.unwrap();
    let got_b = timeout(Duration::from_secs(2), handle_b.recv())
        .await
        .expect("timed out waiting for packet on B via relay")
        .unwrap();
    assert_eq!(got_b, pkt_ab);

    let pkt_ba = make_ipv4_packet(ip4_b, ip4_a, b"relay-cert-b-to-a");
    handle_b.inject(pkt_ba.clone()).await.unwrap();
    let got_a = timeout(Duration::from_secs(2), handle_a.recv())
        .await
        .expect("timed out waiting for packet on A via relay")
        .unwrap();
    assert_eq!(got_a, pkt_ba);

    let _ = (stop_a_tx.send(()), stop_b_tx.send(()), stop_s_tx.send(()));
    let tunnel_a = task_a.await.unwrap();
    task_b.await.unwrap();
    server_task.await.unwrap();

    assert!(tunnel_a.is_peer_established(&id_b.node_id()));
    assert_eq!(tunnel_a.peer_endpoint(&id_b.node_id()), None);
}
