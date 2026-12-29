use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV6};
use std::time::Duration;

use ipnet::IpNet;
use rand_core::OsRng;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::time::timeout;
use zeroweft_core::Identity;
use zeroweft_net::{bind_dual_stack, normalize_addr, send_udp, PeerSpec, Tunnel, TunnelConfig};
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
fn normalize_addr_unmaps_ipv4_mapped_ipv6() {
    let mapped = SocketAddr::V6(SocketAddrV6::new(
        Ipv4Addr::new(203, 0, 113, 10).to_ipv6_mapped(),
        51877,
        0,
        0,
    ));
    assert_eq!(
        normalize_addr(mapped),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 51877)
    );
}

#[tokio::test]
async fn dual_stack_socket_send_recv_ipv4_loopback() {
    let sock_v6 = bind_dual_stack(0).unwrap();
    let port_v6 = sock_v6.local_addr().unwrap().port();
    let sock_v4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_v4 = sock_v4.local_addr().unwrap();

    // Send from dual-stack [::]:port to 127.0.0.1:port via send_udp.
    send_udp(&sock_v6, b"hello-v4-from-v6", addr_v4)
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let (n, src) = timeout(Duration::from_secs(2), sock_v4.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"hello-v4-from-v6");
    assert_eq!(src.port(), port_v6);

    // Reply from 127.0.0.1:port to 127.0.0.1:port_v6 and normalize received source addr.
    let v6_via_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port_v6);
    sock_v4
        .send_to(b"reply-to-dual-stack", v6_via_v4)
        .await
        .unwrap();
    let (n, raw_src) = timeout(Duration::from_secs(2), sock_v6.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"reply-to-dual-stack");
    assert_eq!(normalize_addr(raw_src), addr_v4);
}

#[tokio::test]
async fn dual_stack_tunnels_handshake_over_ipv4_endpoint() {
    let id_a = Identity::generate(&mut OsRng);
    let id_b = Identity::generate(&mut OsRng);
    let node_a = id_a.node_id();
    let node_b = id_b.node_id();

    let sock_a = bind_dual_stack(0).unwrap();
    let sock_b = bind_dual_stack(0).unwrap();
    let port_b = sock_b.local_addr().unwrap().port();
    let endpoint_b_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port_b);

    let (tun_a, handle_a) = MockTun::pair(16);
    let (tun_b, mut handle_b) = MockTun::pair(16);

    let mut cfg_a = TunnelConfig::new(
        id_a.clone(),
        vec![PeerSpec {
            node_id: node_b,
            x25519_public: id_b.x25519_public(),
            allowed_ips: vec!["100.64.0.2/32".parse::<IpNet>().unwrap()],
            endpoint: Some(endpoint_b_v4),
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }],
    );
    cfg_a.tick_interval = Duration::from_millis(50);
    cfg_a.handshake_retry_interval = Duration::from_millis(100);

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
    cfg_b.tick_interval = Duration::from_millis(50);
    cfg_b.handshake_retry_interval = Duration::from_millis(100);

    let mut tunnel_a = Tunnel::new(tun_a, sock_a, cfg_a);
    let mut tunnel_b = Tunnel::new(tun_b, sock_b, cfg_b);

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
        tunnel_b.peer_endpoint(&node_a)
    });

    tokio::time::sleep(Duration::from_millis(150)).await;

    let pkt = make_ipv4_packet(
        Ipv4Addr::new(100, 64, 0, 1),
        Ipv4Addr::new(100, 64, 0, 2),
        b"dual-stack-ping",
    );
    handle_a.inject(pkt.clone()).await.unwrap();
    let got = timeout(Duration::from_secs(2), handle_b.recv())
        .await
        .expect("timed out waiting for dual-stack packet")
        .expect("mock tun B closed");
    assert_eq!(got, pkt);

    let _ = (stop_a_tx.send(()), stop_b_tx.send(()));
    task_a.await.unwrap();
    let learned_a = task_b.await.unwrap();
    assert!(
        matches!(learned_a, Some(SocketAddr::V4(_))),
        "expected normalized IPv4 endpoint, got {learned_a:?}"
    );
}
