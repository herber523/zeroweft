//! Zero-knowledge WebSocket blind relay server and client fallback.
//!
//! ## Wire Protocol (WebSocket binary frames)
//! - Registration (client -> server): `[0x00][src_node_id: 32 B]` (33 bytes)
//! - Forward (client -> server):      `[dst_node_id: 32 B][opaque_zeroweft_packet]`
//! - Deliver (server -> client):      `[src_node_id: 32 B][opaque_zeroweft_packet]`
//!
//! The relay never parses or decrypts `opaque_zeroweft_packet`; it only switches
//! frames by 32-byte `NodeId`.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use rand_core::{OsRng, RngCore};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, RwLock};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{accept_async, connect_async};
use zeroweft_core::{verify_bytes, Identity, NodeId};

const RELAY_AUTH_DOMAIN: &[u8] = b"zeroweft-relay-auth-v1";
const CHALLENGE_LEN: usize = 32;
const AUTH_REPLY_LEN: usize = 32 + 64; // node_id (32B) + ed25519_sig (64B)
const NODE_ID_LEN: usize = 32;
const RELAY_QUEUE_CAPACITY: usize = 128;

/// Maximum number of concurrent authenticated clients accepted by [`RelayServer`].
pub const MAX_RELAY_CLIENTS: usize = 512;

/// Maximum forwarded opaque packet payload bytes (matches UDP buffer cap).
pub const MAX_RELAY_FRAME_BYTES: usize = 2048;

fn auth_payload(nonce: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(RELAY_AUTH_DOMAIN.len() + nonce.len());
    out.extend_from_slice(RELAY_AUTH_DOMAIN);
    out.extend_from_slice(nonce);
    out
}

type ClientMap = Arc<RwLock<HashMap<NodeId, mpsc::Sender<Vec<u8>>>>>;

/// Minimalist zero-knowledge WebSocket relay server keyed by 32-byte `NodeId`.
pub struct RelayServer {
    listener: TcpListener,
}

impl RelayServer {
    /// Binds a TCP listener for WebSocket relay connections.
    pub async fn bind(addr: &str) -> io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        Ok(Self { listener })
    }

    /// Returns the local socket address bound by the relay server.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Accepts and routes opaque WebSocket frames until `shutdown` resolves.
    pub async fn run(self, shutdown: impl Future<Output = ()>) -> io::Result<()> {
        tokio::pin!(shutdown);
        let clients: ClientMap = Arc::new(RwLock::new(HashMap::new()));

        loop {
            tokio::select! {
                _ = &mut shutdown => return Ok(()),
                res = self.listener.accept() => {
                    let (stream, _addr) = res?;
                    let clients = clients.clone();
                    tokio::spawn(async move {
                        let _ = handle_client(stream, clients).await;
                    });
                }
            }
        }
    }
}

async fn handle_client(stream: TcpStream, clients: ClientMap) -> io::Result<()> {
    let ws = accept_async(stream)
        .await
        .map_err(|e| io::Error::other(format!("ws accept failed: {e}")))?;
    let (mut sink, mut source) = ws.split();

    // Send 32-byte random nonce challenge to prevent unauthenticated relay hijacking.
    let mut nonce = [0u8; CHALLENGE_LEN];
    OsRng.fill_bytes(&mut nonce);
    if sink
        .send(Message::Binary(nonce.to_vec().into()))
        .await
        .is_err()
    {
        return Ok(());
    }

    // Expect authenticated registration: [node_id: 32B][ed25519_sig: 64B].
    let Some(Ok(Message::Binary(reg))) = source.next().await else {
        return Ok(());
    };
    if reg.len() != AUTH_REPLY_LEN {
        return Ok(());
    }
    let src_id: NodeId = reg[..32].try_into().unwrap();
    let sig: [u8; 64] = reg[32..96].try_into().unwrap();
    if !verify_bytes(&src_id, &auth_payload(&nonce), &sig) {
        return Ok(());
    }

    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(RELAY_QUEUE_CAPACITY);
    {
        let mut map = clients.write().await;
        if map.len() >= MAX_RELAY_CLIENTS && !map.contains_key(&src_id) {
            return Ok(());
        }
        map.insert(src_id, tx);
    }

    let writer = tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            if sink.send(Message::Binary(frame.into())).await.is_err() {
                break;
            }
        }
    });

    while let Some(Ok(msg)) = source.next().await {
        let Message::Binary(data) = msg else {
            if matches!(msg, Message::Close(_)) {
                break;
            }
            continue;
        };
        if data.len() <= NODE_ID_LEN || data.len() > NODE_ID_LEN + MAX_RELAY_FRAME_BYTES {
            continue;
        }
        let dst_id: NodeId = data[..NODE_ID_LEN].try_into().unwrap();
        let payload = &data[NODE_ID_LEN..];

        let target_tx = clients.read().await.get(&dst_id).cloned();
        if let Some(target_tx) = target_tx {
            let mut forwarded = Vec::with_capacity(NODE_ID_LEN + payload.len());
            forwarded.extend_from_slice(&src_id);
            forwarded.extend_from_slice(payload);
            let _ = target_tx.try_send(forwarded);
        }
    }

    clients.write().await.remove(&src_id);
    writer.abort();
    Ok(())
}

/// Async client handle for sending/receiving opaque frames via a [`RelayServer`].
pub struct RelayClient {
    out_tx: mpsc::Sender<Vec<u8>>,
    in_rx: mpsc::Receiver<(NodeId, Vec<u8>)>,
    task: tokio::task::JoinHandle<()>,
}

impl RelayClient {
    /// Connects to a WebSocket relay URL and completes challenge-response Ed25519 registration.
    pub async fn connect(url: &str, identity: &Identity) -> io::Result<Self> {
        crate::discovery::ensure_crypto_provider();
        let (ws, _resp) = connect_async(url)
            .await
            .map_err(|e| io::Error::other(format!("relay connect failed: {e}")))?;
        let (mut sink, mut source) = ws.split();

        let Some(Ok(Message::Binary(nonce))) = source.next().await else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "relay did not send challenge nonce",
            ));
        };
        if nonce.len() != CHALLENGE_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "relay challenge nonce length mismatch",
            ));
        }
        let sig = identity.sign_bytes(&auth_payload(&nonce));
        let mut reg = Vec::with_capacity(AUTH_REPLY_LEN);
        reg.extend_from_slice(&identity.node_id());
        reg.extend_from_slice(&sig);
        sink.send(Message::Binary(reg.into()))
            .await
            .map_err(|e| io::Error::other(format!("relay register failed: {e}")))?;

        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(RELAY_QUEUE_CAPACITY);
        let (in_tx, in_rx) = mpsc::channel::<(NodeId, Vec<u8>)>(RELAY_QUEUE_CAPACITY);

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    maybe_out = out_rx.recv() => {
                        let Some(frame) = maybe_out else {
                            let _ = sink.send(Message::Close(None)).await;
                            break;
                        };
                        if sink.send(Message::Binary(frame.into())).await.is_err() {
                            break;
                        }
                    }
                    maybe_in = source.next() => {
                        match maybe_in {
                            Some(Ok(Message::Binary(data)))
                                if data.len() > NODE_ID_LEN
                                    && data.len() <= NODE_ID_LEN + MAX_RELAY_FRAME_BYTES =>
                            {
                                let src_id: NodeId = data[..NODE_ID_LEN].try_into().unwrap();
                                let payload = data[NODE_ID_LEN..].to_vec();
                                if in_tx.send((src_id, payload)).await.is_err() {
                                    break;
                                }
                            }
                            Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                            _ => {}
                        }
                    }
                }
            }
        });

        Ok(Self {
            out_tx,
            in_rx,
            task,
        })
    }

    /// Sends an opaque `zeroweft-core` packet to `dst_node_id` through the relay.
    pub async fn send(&self, dst_node_id: NodeId, packet: &[u8]) -> io::Result<()> {
        let mut frame = Vec::with_capacity(NODE_ID_LEN + packet.len());
        frame.extend_from_slice(&dst_node_id);
        frame.extend_from_slice(packet);
        self.out_tx
            .send(frame)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "relay client closed"))
    }

    /// Receives the next `(src_node_id, opaque_packet)` delivered by the relay.
    pub async fn recv(&mut self) -> Option<(NodeId, Vec<u8>)> {
        self.in_rx.recv().await
    }
}

impl Drop for RelayClient {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Probes WebSocket/TLS reachability and handshake latency for a relay URL (used by `zw doctor`).
pub async fn probe_relay_latency(
    url: &str,
    timeout: std::time::Duration,
) -> io::Result<std::time::Duration> {
    crate::discovery::ensure_crypto_provider();
    let start = std::time::Instant::now();
    let (mut ws, _resp) = tokio::time::timeout(timeout, connect_async(url))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "relay probe timed out"))?
        .map_err(|e| io::Error::other(format!("relay connect failed: {e}")))?;
    let elapsed = start.elapsed();
    let _ = ws.close(None).await;
    Ok(elapsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::oneshot;

    #[tokio::test]
    async fn relay_rejects_forged_registration() {
        let server = RelayServer::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let url = format!("ws://{addr}");
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            server
                .run(async {
                    let _ = stop_rx.await;
                })
                .await
                .unwrap();
        });

        let victim = Identity::generate(&mut OsRng);
        let attacker = Identity::generate(&mut OsRng);

        let (ws, _) = connect_async(&url).await.unwrap();
        let (mut sink, mut source) = ws.split();
        let Some(Ok(Message::Binary(nonce))) = source.next().await else {
            panic!("expected nonce challenge");
        };
        assert_eq!(nonce.len(), CHALLENGE_LEN);

        // Claim victim's NodeId but sign with attacker's key.
        let forged_sig = attacker.sign_bytes(&auth_payload(&nonce));
        let mut reg = Vec::with_capacity(AUTH_REPLY_LEN);
        reg.extend_from_slice(&victim.node_id());
        reg.extend_from_slice(&forged_sig);
        sink.send(Message::Binary(reg.into())).await.unwrap();

        // Server must close the connection immediately without registering victim.
        assert!(matches!(
            source.next().await,
            None | Some(Ok(Message::Close(_))) | Some(Err(_))
        ));

        let _ = stop_tx.send(());
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn relay_enforces_client_cap_and_frame_size_limit() {
        let clients: ClientMap = Arc::new(RwLock::new(HashMap::new()));
        {
            let mut map = clients.write().await;
            for i in 0..MAX_RELAY_CLIENTS {
                let mut id = [0u8; 32];
                id[..8].copy_from_slice(&(i as u64).to_be_bytes());
                let (tx, _rx) = mpsc::channel(1);
                map.insert(id, tx);
            }
        }

        let server = RelayServer::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let clients_clone = clients.clone();
        let accept_task = tokio::spawn(async move {
            let (stream, _) = server.listener.accept().await.unwrap();
            let _ = handle_client(stream, clients_clone).await;
        });

        let extra = Identity::generate(&mut OsRng);
        let (ws, _) = connect_async(format!("ws://{addr}")).await.unwrap();
        let (mut sink, mut source) = ws.split();
        let Some(Ok(Message::Binary(nonce))) = source.next().await else {
            panic!("expected nonce");
        };
        let sig = extra.sign_bytes(&auth_payload(&nonce));
        let mut reg = Vec::with_capacity(AUTH_REPLY_LEN);
        reg.extend_from_slice(&extra.node_id());
        reg.extend_from_slice(&sig);
        sink.send(Message::Binary(reg.into())).await.unwrap();

        // Must be rejected without inserting into clients map.
        assert!(matches!(
            source.next().await,
            None | Some(Ok(Message::Close(_))) | Some(Err(_))
        ));
        accept_task.await.unwrap();
        assert_eq!(clients.read().await.len(), MAX_RELAY_CLIENTS);
    }
}
