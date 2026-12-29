//! Live per-peer telemetry snapshots and local Unix IPC query helper.

use std::io;
use std::net::SocketAddr;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Current transport path state for a peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "addr", rename_all = "snake_case")]
pub enum PathKind {
    Direct(SocketAddr),
    Relayed(String),
    Offline,
}

/// Point-in-time metrics snapshot for a single peer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerSnapshot {
    pub node_id: String,
    pub allowed_ips: Vec<String>,
    pub path: PathKind,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub rtt_ms: Option<f32>,
    pub last_handshake_age_secs: Option<u64>,
    pub last_rx_age_secs: Option<u64>,
    pub revoked: bool,
}

/// Point-in-time status snapshot served over the local IPC socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelStatusSnapshot {
    pub node_id: String,
    pub listen_addr: String,
    pub uptime_secs: u64,
    pub blocklist_version: Option<u64>,
    pub peers: Vec<PeerSnapshot>,
}

/// Queries a running tunnel's Unix domain IPC socket for a live [`TunnelStatusSnapshot`].
#[cfg(unix)]
pub async fn query_ipc_snapshot(path: &Path) -> io::Result<TunnelStatusSnapshot> {
    use tokio::io::AsyncReadExt;
    use tokio::net::UnixStream;

    let mut stream = UnixStream::connect(path).await?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await?;
    serde_json::from_slice(&buf).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("bad snapshot json: {e}"),
        )
    })
}

#[cfg(not(unix))]
pub async fn query_ipc_snapshot(_path: &Path) -> io::Result<TunnelStatusSnapshot> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Unix IPC socket is not supported on this platform",
    ))
}
