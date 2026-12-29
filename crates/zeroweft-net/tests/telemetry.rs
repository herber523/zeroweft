#![cfg(unix)]

use std::net::Ipv4Addr;
use std::time::Duration;

use ipnet::IpNet;
use rand_core::OsRng;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::time::timeout;
use zeroweft_core::Identity;
use zeroweft_net::{
    query_ipc_snapshot, PathKind, PeerSpec, RelayClient, RelayServer, Tunnel, TunnelConfig,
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

#[cfg(unix)]
#[tokio::test]
async fn live_telemetry_ipc_reports_direct_and_relayed_metrics() {
    let dir = std::env::temp_dir().join(format!("zeroweft-ipc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock_path_a = dir.join("a.sock");
    let sock_path_b = dir.join("b.sock");

    let id_a = Identity::generate(&mut OsRng);
    let id_b = Identity::generate(&mut OsRng);
    let node_a = id_a.node_id();
    let node_b = id_b.node_id();

    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_b = sock_b.local_addr().unwrap();
    let (tun_a, handle_a) = MockTun::pair(16);
    let (tun_b, mut handle_b) = MockTun::pair(16);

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
    cfg_a.ipc_socket_path = Some(sock_path_a.clone());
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
    cfg_b.ipc_socket_path = Some(sock_path_b.clone());
    cfg_b.tick_interval = Duration::from_millis(50);
    cfg_b.handshake_retry_interval = Duration::from_millis(100);

    let mut t_a = Tunnel::new(tun_a, sock_a, cfg_a);
    let mut t_b = Tunnel::new(tun_b, sock_b, cfg_b);
    let (stop_a_tx, stop_a_rx) = oneshot::channel::<()>();
    let (stop_b_tx, stop_b_rx) = oneshot::channel::<()>();

    let task_a = tokio::spawn(async move {
        t_a.run(async {
            let _ = stop_a_rx.await;
        })
        .await
        .unwrap();
    });
    let task_b = tokio::spawn(async move {
        t_b.run(async {
            let _ = stop_b_rx.await;
        })
        .await
        .unwrap();
    });

    tokio::time::sleep(Duration::from_millis(180)).await;
    let pkt = make_ipv4_packet(
        Ipv4Addr::new(100, 64, 0, 1),
        Ipv4Addr::new(100, 64, 0, 2),
        b"telemetry-direct-payload",
    );
    handle_a.inject(pkt.clone()).await.unwrap();
    let got = timeout(Duration::from_secs(2), handle_b.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, pkt);

    // Check socket permissions are 0600.
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&sock_path_a)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);

    let snap_a = query_ipc_snapshot(&sock_path_a).await.unwrap();
    assert_eq!(snap_a.peers.len(), 1);
    assert_eq!(snap_a.peers[0].path, PathKind::Direct(addr_b));
    assert!(snap_a.peers[0].tx_bytes > 0);
    assert_eq!(snap_a.peers[0].tx_packets, 1);

    let snap_b = query_ipc_snapshot(&sock_path_b).await.unwrap();
    assert_eq!(snap_b.peers.len(), 1);
    assert!(matches!(snap_b.peers[0].path, PathKind::Direct(_)));
    assert!(snap_b.peers[0].rx_bytes > 0);
    assert_eq!(snap_b.peers[0].rx_packets, 1);

    let _ = (stop_a_tx.send(()), stop_b_tx.send(()));
    task_a.await.unwrap();
    task_b.await.unwrap();

    // IPC socket file cleaned up on shutdown.
    assert!(!sock_path_a.exists());
    assert!(!sock_path_b.exists());

    // Also verify Relayed path reporting.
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

    let id_c = Identity::generate(&mut OsRng);
    let id_d = Identity::generate(&mut OsRng);
    let (tun_c, _hc) = MockTun::pair(8);
    let (tun_d, _hd) = MockTun::pair(8);
    let sc = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sd = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let mut cfg_c = TunnelConfig::new(
        id_c.clone(),
        vec![PeerSpec {
            node_id: id_d.node_id(),
            x25519_public: id_d.x25519_public(),
            allowed_ips: vec!["100.64.0.4/32".parse::<IpNet>().unwrap()],
            endpoint: None,
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }],
    );
    cfg_c.relay_url = Some(relay_url.clone());
    cfg_c.tick_interval = Duration::from_millis(50);
    cfg_c.handshake_retry_interval = Duration::from_millis(100);
    let sock_path_c = dir.join("c.sock");
    cfg_c.ipc_socket_path = Some(sock_path_c.clone());

    let mut cfg_d = TunnelConfig::new(
        id_d.clone(),
        vec![PeerSpec {
            node_id: id_c.node_id(),
            x25519_public: id_c.x25519_public(),
            allowed_ips: vec!["100.64.0.3/32".parse::<IpNet>().unwrap()],
            endpoint: None,
            allowed_subnets: Vec::new(),
            acl_rules: Vec::new(),
        }],
    );
    cfg_d.tick_interval = Duration::from_millis(50);
    cfg_d.handshake_retry_interval = Duration::from_millis(100);

    let rc = RelayClient::connect(&relay_url, id_c.node_id())
        .await
        .unwrap();
    let rd = RelayClient::connect(&relay_url, id_d.node_id())
        .await
        .unwrap();
    let mut tc = Tunnel::new(tun_c, sc, cfg_c);
    tc.attach_relay(rc);
    let mut td = Tunnel::new(tun_d, sd, cfg_d);
    td.attach_relay(rd);

    let (stop_c_tx, stop_c_rx) = oneshot::channel::<()>();
    let (stop_d_tx, stop_d_rx) = oneshot::channel::<()>();
    let task_c = tokio::spawn(async move {
        tc.run(async {
            let _ = stop_c_rx.await;
        })
        .await
        .unwrap();
    });
    let task_d = tokio::spawn(async move {
        td.run(async {
            let _ = stop_d_rx.await;
        })
        .await
        .unwrap();
    });

    tokio::time::sleep(Duration::from_millis(250)).await;
    let snap_c = query_ipc_snapshot(&sock_path_c).await.unwrap();
    assert_eq!(snap_c.peers[0].path, PathKind::Relayed(relay_url));

    let _ = (stop_c_tx.send(()), stop_d_tx.send(()), stop_s_tx.send(()));
    task_c.await.unwrap();
    task_d.await.unwrap();
    server_task.await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn bind_ipc_listener_refuses_to_delete_regular_file() {
    let dir = std::env::temp_dir().join(format!("zw-ipc-guard-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let file_path = dir.join("not_a_socket");
    std::fs::write(&file_path, b"do not delete me").unwrap();

    let listener = zeroweft_net::telemetry::bind_ipc_listener(Some(&file_path));
    assert!(listener.is_none(), "must refuse to bind over regular file");
    assert!(file_path.exists(), "regular file must not be deleted");
    assert_eq!(std::fs::read(&file_path).unwrap(), b"do not delete me");

    let _ = std::fs::remove_dir_all(&dir);
}
