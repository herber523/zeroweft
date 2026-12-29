//! LAN game beacon unicast forwarder for `zw party host`.
//!
//! Zero L2 bridging and zero core protocol changes: listens for local UDP
//! beacons (e.g. Minecraft LAN port 4445) and forwards them unicast to active
//! mesh peers' derived virtual IPv4 addresses.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use tokio::net::UdpSocket;

/// Receives a single UDP beacon on `rx` and forwards it unicast to every peer in `peer_ips`.
pub async fn forward_beacon_once(
    rx: &UdpSocket,
    tx: &UdpSocket,
    peer_ips: &[Ipv4Addr],
    udp_port: u16,
) -> io::Result<usize> {
    let mut buf = [0u8; 2048];
    let (n, _src) = rx.recv_from(&mut buf).await?;
    let mut sent = 0;
    for &ip in peer_ips {
        let dst = SocketAddr::new(IpAddr::V4(ip), udp_port);
        if tx.send_to(&buf[..n], dst).await.is_ok() {
            sent += 1;
        }
    }
    Ok(sent)
}

/// Runs the local UDP beacon forwarder until Ctrl-C.
pub async fn run_beacon_forwarder(peer_ips: Vec<Ipv4Addr>, udp_port: u16) -> Result<(), String> {
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), udp_port);
    let rx = UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| format!("failed to bind UDP beacon listener {bind_addr}: {e}"))?;
    let tx = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| format!("failed to bind UDP forwarder socket: {e}"))?;
    println!(
        "party beacon forwarder active on UDP :{udp_port} -> {} peer(s)",
        peer_ips.len()
    );
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            res = forward_beacon_once(&rx, &tx, &peer_ips, udp_port) => {
                if let Err(e) = res {
                    eprintln!("warning: beacon forward failed: {e}");
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn forward_beacon_once_delivers_unicast_to_peers() {
        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let rx_addr = rx.local_addr().unwrap();
        let peer_port = peer_rx.local_addr().unwrap().port();
        let beacon = b"[MOTD]ZeroWeft LAN[/MOTD][AD]25565[/AD]";

        let fwd = tokio::spawn(async move {
            forward_beacon_once(&rx, &tx, &[Ipv4Addr::LOCALHOST], peer_port)
                .await
                .unwrap()
        });

        sender.send_to(beacon, rx_addr).await.unwrap();
        assert_eq!(fwd.await.unwrap(), 1);

        let mut got = [0u8; 256];
        let (n, _) = peer_rx.recv_from(&mut got).await.unwrap();
        assert_eq!(&got[..n], beacon);
    }

    #[tokio::test]
    async fn forward_beacon_once_fans_out_to_multiple_peers() {
        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let rx_addr = rx.local_addr().unwrap();
        let port = peer_a.local_addr().unwrap().port();
        let beacon = b"[MOTD]Multi[/MOTD][AD]25565[/AD]";
        let targets = [Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST];

        let fwd =
            tokio::spawn(
                async move { forward_beacon_once(&rx, &tx, &targets, port).await.unwrap() },
            );

        sender.send_to(beacon, rx_addr).await.unwrap();
        assert_eq!(fwd.await.unwrap(), 2);

        let mut got = [0u8; 256];
        let (n1, _) = peer_a.recv_from(&mut got).await.unwrap();
        assert_eq!(&got[..n1], beacon);
        let (n2, _) = peer_a.recv_from(&mut got).await.unwrap();
        assert_eq!(&got[..n2], beacon);
    }
}
