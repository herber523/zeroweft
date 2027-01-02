use std::net::Ipv4Addr;
use std::time::Duration;

use ipnet::IpNet;
use rand_core::OsRng;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::time::timeout;
use zeroweft_core::{derive_node_ipv4, Identity};
use zeroweft_net::{PeerSpec, Tunnel, TunnelConfig};
use zeroweft_tun::MockTun;

/// Builds a minimal valid IPv4 TCP packet for exit-node routing & anti-pivot tests.
fn make_ipv4_tcp(src: Ipv4Addr, dst: Ipv4Addr, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let total_len = (20 + 20 + payload.len()) as u16;
    let mut pkt = Vec::with_capacity(total_len as usize);
    pkt.push(0x45); // version=4, IHL=5
    pkt.push(0x00);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    pkt.push(64); // TTL
    pkt.push(6); // TCP
    pkt.extend_from_slice(&[0x00, 0x00]); // checksum
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    // Minimal 20-byte TCP header (src_port=12345, dst_port, data offset=5).
    pkt.extend_from_slice(&12345u16.to_be_bytes());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&[0u8; 8]); // seq/ack
    pkt.push(0x50); // data offset = 5 (20 bytes)
    pkt.extend_from_slice(&[0u8; 7]);
    pkt.extend_from_slice(payload);
    pkt
}

#[tokio::test]
async fn e2e_exit_node_forwarding_and_bidirectional_anti_pivot() {
    let id_client = Identity::generate(&mut OsRng);
    let id_exit = Identity::generate(&mut OsRng);
    let node_client = id_client.node_id();
    let node_exit = id_exit.node_id();

    let ip_client = derive_node_ipv4(&node_client);
    let ip_exit = derive_node_ipv4(&node_exit);
    assert_ne!(ip_client, ip_exit);

    let sock_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_exit = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_exit = sock_exit.local_addr().unwrap();

    let (tun_client, mut handle_client) = MockTun::pair(32);
    let (tun_exit, mut handle_exit) = MockTun::pair(32);

    let mut cfg_client = TunnelConfig::new(
        id_client.clone(),
        vec![PeerSpec {
            node_id: node_exit,
            x25519_public: id_exit.x25519_public(),
            allowed_ips: vec![IpNet::from(std::net::IpAddr::V4(ip_exit))],
            endpoint: Some(addr_exit),
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }],
    );
    cfg_client.exit_node = Some(node_exit);
    cfg_client.tick_interval = Duration::from_millis(50);
    cfg_client.handshake_retry_interval = Duration::from_millis(100);

    let mut cfg_exit = TunnelConfig::new(
        id_exit.clone(),
        vec![PeerSpec {
            node_id: node_client,
            x25519_public: id_client.x25519_public(),
            allowed_ips: vec![IpNet::from(std::net::IpAddr::V4(ip_client))],
            endpoint: None,
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }],
    );
    cfg_exit.advertise_exit_node = true;
    cfg_exit.tick_interval = Duration::from_millis(50);
    cfg_exit.handshake_retry_interval = Duration::from_millis(100);

    let (stop_client_tx, stop_client_rx) = oneshot::channel::<()>();
    let (stop_exit_tx, stop_exit_rx) = oneshot::channel::<()>();

    let mut tun_c = Tunnel::new(tun_client, sock_client, cfg_client);
    let mut tun_e = Tunnel::new(tun_exit, sock_exit, cfg_exit);

    let task_c = tokio::spawn(async move {
        tun_c
            .run(async move {
                let _ = stop_client_rx.await;
            })
            .await
    });
    let task_e = tokio::spawn(async move {
        tun_e
            .run(async move {
                let _ = stop_exit_rx.await;
            })
            .await
    });

    // 1. Trigger handshake and send public IPv4 1.1.1.1 traffic from client -> exit server.
    let public_ip = Ipv4Addr::new(1, 1, 1, 1);
    let outbound_inet = make_ipv4_tcp(ip_client, public_ip, 443, b"hello-internet");
    let mut received_on_exit = None;
    for _ in 0..20 {
        handle_client.inject(outbound_inet.clone()).await.unwrap();
        if let Ok(Some(pkt)) = timeout(Duration::from_millis(150), handle_exit.recv()).await {
            received_on_exit = Some(pkt);
            break;
        }
    }
    assert_eq!(
        received_on_exit.as_deref(),
        Some(outbound_inet.as_slice()),
        "public IPv4 1.1.1.1 must be forwarded through exit server"
    );

    // 2. Forward-pivot attempt: client -> cloud metadata 169.254.169.254 MUST be rejected.
    //    Send a peer->server mesh IP packet immediately after as a sentinel.
    let metadata_pivot = make_ipv4_tcp(ip_client, Ipv4Addr::new(169, 254, 169, 254), 80, b"pivot");
    let server_mesh_pkt = make_ipv4_tcp(ip_client, ip_exit, 443, b"to-exit-mesh");
    handle_client.inject(metadata_pivot).await.unwrap();
    handle_client.inject(server_mesh_pkt.clone()).await.unwrap();
    let got_after_pivot = timeout(Duration::from_secs(2), handle_exit.recv())
        .await
        .expect("server mesh packet should arrive")
        .expect("channel open");
    assert_eq!(
        got_after_pivot, server_mesh_pkt,
        "169.254.169.254 forward-pivot must be dropped and server own mesh IP accepted"
    );

    // 3. Reverse-pivot attempt: exit server sends 1.1.1.1 -> client LAN 192.168.1.5 (MUST be rejected),
    //    followed by a legitimate return packet 1.1.1.1 -> client mesh IP (MUST be accepted).
    let lan_reverse_pivot = make_ipv4_tcp(public_ip, Ipv4Addr::new(192, 168, 1, 5), 443, b"evil");
    let legit_reply = make_ipv4_tcp(public_ip, ip_client, 443, b"reply-ok");
    handle_exit.inject(lan_reverse_pivot).await.unwrap();
    handle_exit.inject(legit_reply.clone()).await.unwrap();
    let got_on_client = timeout(Duration::from_secs(2), handle_client.recv())
        .await
        .expect("legit return packet should arrive on client")
        .expect("channel open");
    assert_eq!(
        got_on_client, legit_reply,
        "reverse-pivot to LAN 192.168.1.5 must be rejected and return packet to own mesh IP accepted"
    );

    let _ = stop_client_tx.send(());
    let _ = stop_exit_tx.send(());
    let _ = timeout(Duration::from_secs(2), task_c).await;
    let _ = timeout(Duration::from_secs(2), task_e).await;
}
