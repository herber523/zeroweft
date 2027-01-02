//! Dedicated concurrent TX fast-path task and wait-free routing snapshot.
//!
//! Runs `TUN read/GSO -> route -> AEAD encrypt -> UDP sendmsg(UDP_SEGMENT)/sendmmsg`
//! concurrently with the control-plane / UDP RX loop on another CPU core.
//! Any packet without an established direct session is forwarded over a bounded
//! channel to the slow-path `Tunnel::handle_tun_packet` unchanged.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use ipnet::IpNet;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, watch};
use zeroweft_core::TxSessionHandle;
use zeroweft_tun::{extract_dst_ip, AsyncTun, TUN_BATCH_SIZE, TUN_HEADROOM};

#[cfg(not(target_os = "linux"))]
use super::send_udp_family;
use super::{IO_BATCH_SIZE, TUN_BUF_SIZE};
use crate::routes::is_public_ipv4;

/// Capacity of the fast-path -> slow-path fallback channel (handshakes, relays, misses).
pub(super) const SLOW_TX_CHANNEL_CAP: usize = 1024;

/// Minimum interval (ms) between rate-limited slow-path drop warnings.
const SLOW_TX_WARN_INTERVAL_MS: u64 = 5_000;

/// Pre-resolved direct TX entry stored inside [`TxFastTable`].
pub(super) struct TxFastEntry {
    pub(super) allowed_ips: Vec<IpNet>,
    pub(super) endpoint: SocketAddr,
    pub(super) tx: TxSessionHandle,
    pub(super) tx_bytes: Arc<AtomicU64>,
    pub(super) tx_packets: Arc<AtomicU64>,
    /// Monotonic ms since tunnel start + 1 (`0` = no fast-path TX yet).
    pub(super) last_tx_ms: Arc<AtomicU64>,
}

/// Immutable snapshot of established direct peers shared via `tokio::sync::watch`.
///
/// Readers clone the `Arc` wait-free with zero locking, zero poison, and zero
/// writer starvation; writers publish a fresh snapshot only on handshake completion,
/// rekey, endpoint change, revocation, or roster sync.
#[derive(Default)]
pub(super) struct TxFastTable {
    entries: Vec<TxFastEntry>,
    exit_index: Option<usize>,
}

impl TxFastTable {
    pub(super) fn from_entries(entries: Vec<TxFastEntry>, exit_index: Option<usize>) -> Self {
        Self {
            entries,
            exit_index,
        }
    }

    /// Longest-prefix match lookup for an outbound L3 destination IP.
    /// Falls back to `exit_index` for public destinations when no mesh/subnet route matches.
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
        if let Some((_, e)) = best {
            return Some(e);
        }
        if is_public_ipv4(dst) {
            return self.exit_index.and_then(|i| self.entries.get(i));
        }
        None
    }
}

/// Context passed into [`run_tx_loop`] to keep the task signature compact.
pub(super) struct TxLoopArgs<T: AsyncTun + 'static> {
    pub(super) tun: Arc<T>,
    pub(super) socket: Arc<UdpSocket>,
    pub(super) socket_is_ipv6: bool,
    pub(super) table_rx: watch::Receiver<Arc<TxFastTable>>,
    pub(super) slow_tx: mpsc::Sender<Vec<u8>>,
    pub(super) slow_tx_drops: Arc<AtomicU64>,
    pub(super) started_at: Instant,
    pub(super) stop: oneshot::Receiver<()>,
    pub(super) err_tx: oneshot::Sender<io::Error>,
}

/// Runs the dedicated TX data-plane loop until `stop` resolves or TUN errors.
pub(super) async fn run_tx_loop<T: AsyncTun + 'static>(args: TxLoopArgs<T>) {
    let TxLoopArgs {
        tun,
        socket,
        socket_is_ipv6,
        table_rx,
        slow_tx,
        slow_tx_drops,
        started_at,
        mut stop,
        err_tx,
    } = args;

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
    let mut last_drop_warn_ms: Option<u64> = None;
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
                Err(e) => {
                    tracing::warn!(error = %e, "tun read failed; stopping tx task");
                    let _ = err_tx.send(e);
                    return;
                }
            },
        };

        let table = table_rx.borrow().clone();
        let now_ms = started_at.elapsed().as_millis() as u64;
        let mut ctx = EncryptCtx {
            table: &table,
            now_ms,
            pool: &mut tx_pool,
            out: &mut tx_batch,
            slow_tx: &slow_tx,
            slow_tx_drops: &slow_tx_drops,
            last_drop_warn_ms: &mut last_drop_warn_ms,
        };

        // Encrypt the first read + up to IO_BATCH_SIZE - 1 non-blocking drains.
        let mut fatal_err: Option<io::Error> = None;
        if use_batch_tun {
            ctx.encrypt_batch(&tun_batch_bufs, &tun_sizes[..count], TUN_HEADROOM);
            for _ in 1..IO_BATCH_SIZE {
                match tun.try_read_packets(
                    &mut raw_tun_buf,
                    &mut tun_batch_bufs,
                    &mut tun_sizes,
                    TUN_HEADROOM,
                ) {
                    Ok(c) => ctx.encrypt_batch(&tun_batch_bufs, &tun_sizes[..c], TUN_HEADROOM),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => {
                        fatal_err = Some(e);
                        break;
                    }
                }
            }
        } else {
            ctx.encrypt_one(&tun_buf[..count]);
            for _ in 1..IO_BATCH_SIZE {
                match tun.try_read_packet(&mut tun_buf) {
                    Ok(n) => ctx.encrypt_one(&tun_buf[..n]),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => {
                        fatal_err = Some(e);
                        break;
                    }
                }
            }
        }

        if !tx_batch.is_empty() {
            #[cfg(target_os = "linux")]
            {
                let attempted = tx_batch.len();
                match udp_batch.send_batch(&socket, socket_is_ipv6, &mut tx_batch) {
                    Ok(sent) if sent < attempted => {
                        tracing::warn!(sent, attempted, "fast-path TX UDP batch partially dropped");
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!(error = %e, attempted, "fast-path TX UDP send_batch failed");
                    }
                }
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

        if let Some(e) = fatal_err {
            tracing::warn!(error = %e, "tun drain failed; stopping tx task");
            let _ = err_tx.send(e);
            return;
        }
    }
}

struct EncryptCtx<'a> {
    table: &'a TxFastTable,
    now_ms: u64,
    pool: &'a mut Vec<Vec<u8>>,
    out: &'a mut Vec<(SocketAddr, Vec<u8>)>,
    slow_tx: &'a mpsc::Sender<Vec<u8>>,
    slow_tx_drops: &'a AtomicU64,
    last_drop_warn_ms: &'a mut Option<u64>,
}

impl EncryptCtx<'_> {
    fn encrypt_batch(&mut self, bufs: &[Vec<u8>], sizes: &[usize], offset: usize) {
        for (i, &len) in sizes.iter().enumerate() {
            if let Some(pkt) = bufs
                .get(i)
                .and_then(|b| b.get(offset..offset.saturating_add(len)))
            {
                self.encrypt_one(pkt);
            }
        }
    }

    fn encrypt_one(&mut self, pkt: &[u8]) {
        let Some(dst_ip) = extract_dst_ip(pkt) else {
            return;
        };
        let Some(entry) = self.table.lookup(dst_ip) else {
            enqueue_slow_tx(
                self.slow_tx,
                self.slow_tx_drops,
                pkt,
                self.last_drop_warn_ms,
                self.now_ms,
            );
            return;
        };
        let mut frame = self
            .pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(TUN_BUF_SIZE));
        if entry.tx.encrypt_data_into(pkt, &mut frame).is_ok() {
            entry
                .tx_bytes
                .fetch_add(frame.len() as u64, Ordering::Relaxed);
            entry.tx_packets.fetch_add(1, Ordering::Relaxed);
            entry
                .last_tx_ms
                .fetch_max(self.now_ms.saturating_add(1), Ordering::Relaxed);
            self.out.push((entry.endpoint, frame));
        } else {
            self.pool.push(frame);
            enqueue_slow_tx(
                self.slow_tx,
                self.slow_tx_drops,
                pkt,
                self.last_drop_warn_ms,
                self.now_ms,
            );
        }
    }
}

fn enqueue_slow_tx(
    slow_tx: &mpsc::Sender<Vec<u8>>,
    drops: &AtomicU64,
    pkt: &[u8],
    last_warn_ms: &mut Option<u64>,
    now_ms: u64,
) {
    if slow_tx.try_send(pkt.to_vec()).is_err() {
        let total = drops.fetch_add(1, Ordering::Relaxed) + 1;
        let should_warn =
            last_warn_ms.is_none_or(|prev| now_ms.saturating_sub(prev) >= SLOW_TX_WARN_INTERVAL_MS);
        if should_warn {
            *last_warn_ms = Some(now_ms);
            tracing::warn!(
                total_drops = total,
                "slow-path TX channel full; dropping packet"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use zeroweft_core::{
        crypto::HybridSecrets, Identity, SessionKeys, SUITE_X25519_MLKEM768_ED25519,
    };
    use zeroweft_tun::MockTun;

    use crate::tunnel::{Tunnel, TunnelConfig};

    fn make_ipv4_packet(dst: [u8; 4]) -> Vec<u8> {
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45; // IPv4, IHL=5
        pkt[2..4].copy_from_slice(&(28u16).to_be_bytes());
        pkt[9] = 17; // UDP
        pkt[12..16].copy_from_slice(&[100, 64, 0, 1]);
        pkt[16..20].copy_from_slice(&dst);
        pkt
    }

    #[tokio::test]
    async fn tun_read_error_propagates_out_of_tunnel_run() {
        let id = Identity::generate(&mut rand_core::OsRng);
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tun, handle) = MockTun::pair(4);
        let mut cfg = TunnelConfig::new(id, Vec::new());
        cfg.enable_stun = false;
        let mut tunnel = Tunnel::new(tun, sock, cfg);

        handle
            .inject_error(io::ErrorKind::BrokenPipe)
            .await
            .unwrap();
        let res = tokio::time::timeout(
            Duration::from_secs(2),
            tunnel.run(std::future::pending::<()>()),
        )
        .await
        .expect("Tunnel::run should exit promptly on TUN read error");
        let err = res.expect_err("expected TUN read error to propagate");
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn slow_path_channel_flood_counts_drops() {
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(2);
        let drops = AtomicU64::new(0);
        let mut last_warn_ms = None;
        let pkt = make_ipv4_packet([100, 64, 0, 2]);

        for i in 0..10u64 {
            enqueue_slow_tx(&tx, &drops, &pkt, &mut last_warn_ms, i);
        }

        let mut received = 0usize;
        while rx.try_recv().is_ok() {
            received += 1;
        }
        assert_eq!(received, 2);
        assert_eq!(drops.load(Ordering::Relaxed), 8);
    }

    #[test]
    fn fast_path_tx_advances_effective_last_tx() {
        let secrets = HybridSecrets {
            x25519_ephemeral: [1u8; 32],
            x25519_static: [2u8; 32],
            mlkem_shared: [3u8; 32],
        };
        let keys = SessionKeys::derive(
            SUITE_X25519_MLKEM768_ED25519,
            true,
            1,
            2,
            secrets,
            b"init",
            b"resp",
        );
        let tx_bytes = Arc::new(AtomicU64::new(0));
        let tx_packets = Arc::new(AtomicU64::new(0));
        let last_tx_ms = Arc::new(AtomicU64::new(0));
        let table = TxFastTable::from_entries(
            vec![TxFastEntry {
                allowed_ips: vec!["100.64.0.2/32".parse().unwrap()],
                endpoint: "127.0.0.1:51877".parse().unwrap(),
                tx: keys.tx_handle(),
                tx_bytes: Arc::clone(&tx_bytes),
                tx_packets: Arc::clone(&tx_packets),
                last_tx_ms: Arc::clone(&last_tx_ms),
            }],
            None,
        );

        let (slow_tx, _slow_rx) = mpsc::channel(4);
        let drops = AtomicU64::new(0);
        let mut pool = Vec::new();
        let mut out = Vec::new();
        let mut last_warn_ms = None;
        let mut ctx = EncryptCtx {
            table: &table,
            now_ms: 42,
            pool: &mut pool,
            out: &mut out,
            slow_tx: &slow_tx,
            slow_tx_drops: &drops,
            last_drop_warn_ms: &mut last_warn_ms,
        };

        ctx.encrypt_one(&make_ipv4_packet([100, 64, 0, 2]));
        assert_eq!(out.len(), 1);
        assert_eq!(tx_packets.load(Ordering::Relaxed), 1);
        assert!(tx_bytes.load(Ordering::Relaxed) > 0);
        assert_eq!(last_tx_ms.load(Ordering::Relaxed), 43); // now_ms + 1
    }

    #[test]
    fn tx_fast_table_falls_back_to_exit_node_only_for_public_destinations() {
        let secrets_a = HybridSecrets {
            x25519_ephemeral: [4u8; 32],
            x25519_static: [5u8; 32],
            mlkem_shared: [6u8; 32],
        };
        let secrets_exit = HybridSecrets {
            x25519_ephemeral: [7u8; 32],
            x25519_static: [8u8; 32],
            mlkem_shared: [9u8; 32],
        };
        let keys_a = SessionKeys::derive(
            SUITE_X25519_MLKEM768_ED25519,
            true,
            1,
            2,
            secrets_a,
            b"i1",
            b"r1",
        );
        let keys_exit = SessionKeys::derive(
            SUITE_X25519_MLKEM768_ED25519,
            true,
            3,
            4,
            secrets_exit,
            b"i2",
            b"r2",
        );
        let ep_a: SocketAddr = "127.0.0.1:51001".parse().unwrap();
        let ep_exit: SocketAddr = "127.0.0.1:51002".parse().unwrap();

        let table = TxFastTable::from_entries(
            vec![
                TxFastEntry {
                    allowed_ips: vec!["100.64.0.2/32".parse().unwrap()],
                    endpoint: ep_a,
                    tx: keys_a.tx_handle(),
                    tx_bytes: Arc::new(AtomicU64::new(0)),
                    tx_packets: Arc::new(AtomicU64::new(0)),
                    last_tx_ms: Arc::new(AtomicU64::new(0)),
                },
                TxFastEntry {
                    allowed_ips: vec!["100.64.0.3/32".parse().unwrap()],
                    endpoint: ep_exit,
                    tx: keys_exit.tx_handle(),
                    tx_bytes: Arc::new(AtomicU64::new(0)),
                    tx_packets: Arc::new(AtomicU64::new(0)),
                    last_tx_ms: Arc::new(AtomicU64::new(0)),
                },
            ],
            Some(1),
        );

        assert_eq!(
            table
                .lookup("100.64.0.2".parse().unwrap())
                .unwrap()
                .endpoint,
            ep_a
        );
        assert_eq!(
            table.lookup("1.1.1.1".parse().unwrap()).unwrap().endpoint,
            ep_exit
        );
        assert!(table.lookup("127.0.0.1".parse().unwrap()).is_none());
        assert!(table.lookup("100.64.0.99".parse().unwrap()).is_none());
        assert!(table
            .lookup("2606:4700:4700::1111".parse().unwrap())
            .is_none());
    }
}
