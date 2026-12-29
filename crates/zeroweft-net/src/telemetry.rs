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

/// Safely binds a local Unix domain IPC socket with mode `0600`.
///
/// Refuses to delete an existing path unless it is actually a Unix socket
/// (never unlinks regular files or symlinks). When running under `sudo`,
/// chowns the socket to `SUDO_UID:SUDO_GID` so the invoking user can run
/// `zw status` and `zw top` without `sudo`.
#[cfg(unix)]
pub fn bind_ipc_listener(path: Option<&Path>) -> Option<tokio::net::UnixListener> {
    use std::os::unix::fs::{chown, FileTypeExt, PermissionsExt};
    let path = path?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                tracing::warn!(
                    path = %path.display(),
                    "refusing to remove non-socket file at IPC socket path"
                );
                return None;
            }
            if let Err(e) = std::fs::remove_file(path) {
                tracing::warn!(path = %path.display(), error = %e, "failed to remove stale IPC socket");
                return None;
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "failed to stat IPC socket path");
            return None;
        }
    }
    let listener = tokio::net::UnixListener::bind(path).ok()?;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    if let (Ok(uid_s), Ok(gid_s)) = (std::env::var("SUDO_UID"), std::env::var("SUDO_GID")) {
        if let (Ok(uid), Ok(gid)) = (uid_s.parse::<u32>(), gid_s.parse::<u32>()) {
            if let Err(e) = chown(path, Some(uid), Some(gid)) {
                tracing::warn!(
                    path = %path.display(),
                    uid,
                    gid,
                    error = %e,
                    "failed to chown IPC socket to SUDO_UID:SUDO_GID"
                );
            }
        }
    }
    Some(listener)
}
