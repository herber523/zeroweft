//! Dedicated concurrent TX fast-path task and lock-free-read routing snapshot.
//!
//! Runs `TUN read/GSO -> route -> AEAD encrypt -> UDP sendmsg(UDP_SEGMENT)/sendmmsg`
//! concurrently with the control-plane / UDP RX loop on another CPU core.
//! Any packet without an established direct session is forwarded over a bounded
//! channel to the slow-path `Tunnel::handle_tun_packet` unchanged.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use ipnet::IpNet;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use zeroweft_core::TxSessionHandle;
use zeroweft_tun::{extract_dst_ip, AsyncTun, TUN_BATCH_SIZE, TUN_HEADROOM};

#[cfg(not(target_os = "linux"))]
use super::send_udp_family;
use super::{IO_BATCH_SIZE, TUN_BUF_SIZE};

/// Capacity of the fast-path -> slow-path fallback channel (handshakes, relays, misses).
pub(super) const SLOW_TX_CHANNEL_CAP: usize = 128;

/// Pre-resolved direct TX entry stored inside [`TxFastTable`].
pub(super) struct TxFastEntry {
    pub(super) allowed_ips: Vec<IpNet>,
    pub(super) endpoint: SocketAddr,
    pub(super) tx: TxSessionHandle,
    pub(super) tx_bytes: Arc<AtomicU64>,
    pub(super) tx_packets: Arc<AtomicU64>,
}

/// Snapshot of established direct peers shared with the dedicated TX task.
///
/// Read-locked briefly per TUN burst; write-locked only on handshake completion,
/// rekey, endpoint change, revocation, or roster sync.
#[derive(Default)]
pub(super) struct TxFastTable {
    entries: Vec<TxFastEntry>,
}

impl TxFastTable {
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn replace(&mut self, entries: Vec<TxFastEntry>) {
        self.entries = entries;
    }

    /// Longest-prefix match lookup for an outbound L3 destination IP.
    fn lookup(&self, dst: IpAddr) -> Option<&TxFastEntry> {
        let mut best: Option<(u8, &TxFastEntry)> = None;
        for entry in &self.entries {
            for net in &entry.allowed_ips {
                if net.contains(&dst) {
                    let prefix = net.prefix_len();
                    if best.is_none_or(|(best_prefix, _)| prefix > best_prefix) {
                        best = Some((prefix, entry));
                    }
                }
            }
        }
        best.map(|(_, e)| e)
    }
}

/// Runs the dedicated TX data-plane loop until `stop` resolves or TUN closes.
pub(super) async fn run_tx_loop<T: AsyncTun + 'static>(
    tun: Arc<T>,
    socket: Arc<UdpSocket>,
    socket_is_ipv6: bool,
    table: Arc<RwLock<TxFastTable>>,
    slow_tx: mpsc::Sender<Vec<u8>>,
    mut stop: oneshot::Receiver<()>,
) {
    let mut tun_buf = vec![0u8; TUN_BUF_SIZE];
    let use_batch_tun = tun.supports_batch_io();
    let mut raw_tun_buf = if use_batch_tun {
        vec![0u8; 65536 + TUN_HEADROOM]
    } else {
        Vec::new()
    };
    let mut tun_batch_bufs: Vec<Vec<u8>> = if use_batch_tun {
        (0..TUN_BATCH_SIZE)
            .map(|_| vec![0u8; TUN_BUF_SIZE + TUN_HEADROOM])
            .collect()
    } else {
        Vec::new()
    };
    let mut tun_sizes = if use_batch_tun {
        vec![0usize; TUN_BATCH_SIZE]
    } else {
        Vec::new()
    };
    let mut tx_pool: Vec<Vec<u8>> = Vec::with_capacity(TUN_BATCH_SIZE);
    let mut tx_batch: Vec<(SocketAddr, Vec<u8>)> = Vec::with_capacity(TUN_BATCH_SIZE);
    #[cfg(target_os = "linux")]
    let mut udp_batch = super::udp_batch::UdpBatchIo::new();

    loop {
        let read_fut = async {
            if use_batch_tun {
                tun.read_packets(
                    &mut raw_tun_buf,
                    &mut tun_batch_bufs,
                    &mut tun_sizes,
                    TUN_HEADROOM,
                )
                .await
            } else {
                tun.read_packet(&mut tun_buf).await
            }
        };

        let count = tokio::select! {
            _ = &mut stop => return,
            res = read_fut => match res {
                Ok(n) => n,
                Err(_) => return,
            },
        };

        // Encrypt the first read + up to IO_BATCH_SIZE - 1 non-blocking drains
        // under a single read-lock acquisition per drain iteration.
        if use_batch_tun {
            encrypt_batch(
                &table,
                &tun_batch_bufs,
                &tun_sizes[..count],
                TUN_HEADROOM,
                &mut tx_pool,
                &mut tx_batch,
                &slow_tx,
            );
            for _ in 1..IO_BATCH_SIZE {
                match tun.try_read_packets(
                    &mut raw_tun_buf,
                    &mut tun_batch_bufs,
                    &mut tun_sizes,
                    TUN_HEADROOM,
                ) {
                    Ok(c) => {
                        encrypt_batch(
                            &table,
                            &tun_batch_bufs,
                            &tun_sizes[..c],
                            TUN_HEADROOM,
                            &mut tx_pool,
                            &mut tx_batch,
                            &slow_tx,
                        );
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        } else {
            encrypt_one(
                &table,
                &tun_buf[..count],
                &mut tx_pool,
                &mut tx_batch,
                &slow_tx,
            );
            for _ in 1..IO_BATCH_SIZE {
                match tun.try_read_packet(&mut tun_buf) {
                    Ok(n) => {
                        encrypt_one(&table, &tun_buf[..n], &mut tx_pool, &mut tx_batch, &slow_tx)
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        }

        if !tx_batch.is_empty() {
            #[cfg(target_os = "linux")]
            {
                let _ = udp_batch.send_batch(&socket, socket_is_ipv6, &mut tx_batch);
                for (_, buf) in tx_batch.drain(..) {
                    tx_pool.push(buf);
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                for (addr, buf) in tx_batch.drain(..) {
                    let _ = send_udp_family(&socket, socket_is_ipv6, &buf, addr).await;
                    tx_pool.push(buf);
                }
            }
        }
    }
}

fn encrypt_batch(
    table: &RwLock<TxFastTable>,
    bufs: &[Vec<u8>],
    sizes: &[usize],
    offset: usize,
    pool: &mut Vec<Vec<u8>>,
    out: &mut Vec<(SocketAddr, Vec<u8>)>,
    slow_tx: &mpsc::Sender<Vec<u8>>,
) {
    let Ok(guard) = table.read() else {
        return;
    };
    for (i, &len) in sizes.iter().enumerate() {
        let pkt = &bufs[i][offset..offset + len];
        encrypt_locked(&guard, pkt, pool, out, slow_tx);
    }
}

fn encrypt_one(
    table: &RwLock<TxFastTable>,
    pkt: &[u8],
    pool: &mut Vec<Vec<u8>>,
    out: &mut Vec<(SocketAddr, Vec<u8>)>,
    slow_tx: &mpsc::Sender<Vec<u8>>,
) {
    let Ok(guard) = table.read() else {
        return;
    };
    encrypt_locked(&guard, pkt, pool, out, slow_tx);
}

fn encrypt_locked(
    table: &TxFastTable,
    pkt: &[u8],
    pool: &mut Vec<Vec<u8>>,
    out: &mut Vec<(SocketAddr, Vec<u8>)>,
    slow_tx: &mpsc::Sender<Vec<u8>>,
) {
    let Some(dst_ip) = extract_dst_ip(pkt) else {
        return;
    };
    let Some(entry) = table.lookup(dst_ip) else {
        let _ = slow_tx.try_send(pkt.to_vec());
        return;
    };
    let mut frame = pool
        .pop()
        .unwrap_or_else(|| Vec::with_capacity(TUN_BUF_SIZE));
    if entry.tx.encrypt_data_into(pkt, &mut frame).is_ok() {
        entry
            .tx_bytes
            .fetch_add(frame.len() as u64, Ordering::Relaxed);
        entry.tx_packets.fetch_add(1, Ordering::Relaxed);
        out.push((entry.endpoint, frame));
    } else {
        pool.push(frame);
        let _ = slow_tx.try_send(pkt.to_vec());
    }
}
