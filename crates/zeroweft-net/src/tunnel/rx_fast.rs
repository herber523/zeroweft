//! Dedicated concurrent RX fast-path task and wait-free session lookup snapshot.
//!
//! On Linux, drives pure `recvmmsg` via `socket.readable().await` (eliminating
//! the 1:1 `recvfrom` syscall so packet 0 lands in the same GRO batch), decrypts
//! steady-state `0x02 DataFrame` packets in place directly into recycled
//! `TUN_GRO_BUF_CAP` buffers, validates inbound source IP + ACLs, and flushes
//! each batch via a single `tun.write_packets(..., TUN_HEADROOM)`.
//!
//! Non-`0x02` packets (handshakes, cookies, keepalives, gossip, `0x06 PeerRelay`),
//! unknown `receiver_index`, and endpoint-roaming packets (`src != expected_endpoint`)
//! are forwarded over a bounded channel to the main loop unchanged.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use ipnet::IpNet;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, watch};
use zeroweft_core::{DataFrameHeader, PacketType, RxSessionHandle};
use zeroweft_tun::{extract_src_ip, AsyncTun, TUN_GRO_BUF_CAP, TUN_HEADROOM};

use crate::acl::{allow_packet, AclRule};

#[cfg(not(target_os = "linux"))]
use super::{normalize_addr, UDP_BUF_SIZE};
use super::{IO_BATCH_SIZE, TUN_BUF_SIZE, TUN_TX_POOL_CAP};

/// Capacity of the fast-path RX -> main-loop fallback channel (control, roaming, unknown index).
pub(super) const SLOW_RX_CHANNEL_CAP: usize = 1024;

/// Slots reserved exclusively for non-`0x02` control/handshake/cookie/keepalive/gossip packets
/// so a spoofed `0x02` flood cannot starve control traffic.
const SLOW_RX_CONTROL_RESERVE: usize = 128;

/// Minimum interval (ms) between rate-limited slow-path RX drop warnings.
const SLOW_RX_WARN_INTERVAL_MS: u64 = 5_000;

/// Pre-resolved direct RX entry stored inside [`RxFastTable`].
pub(super) struct RxFastEntry {
    pub(super) expected_endpoint: SocketAddr,
    pub(super) allowed_ips: Vec<IpNet>,
    pub(super) acl_rules: Vec<AclRule>,
    pub(super) rx: RxSessionHandle,
    pub(super) rx_bytes: Arc<AtomicU64>,
    pub(super) rx_packets: Arc<AtomicU64>,
    /// Monotonic ms since tunnel start + 1 (`0` = no fast-path RX yet).
    pub(super) last_rx_ms: Arc<AtomicU64>,
}

/// Immutable snapshot of established direct RX sessions keyed by `receiver_index`,
/// shared via `tokio::sync::watch`.
///
/// Readers clone the `Arc` wait-free with zero locking and zero writer starvation;
/// writers publish a fresh snapshot only on handshake completion, rekey, endpoint
/// change, revocation, or roster sync.
#[derive(Default)]
pub(super) struct RxFastTable {
    entries: HashMap<u32, RxFastEntry>,
}

impl RxFastTable {
    pub(super) fn from_entries(entries: HashMap<u32, RxFastEntry>) -> Self {
        Self { entries }
    }

    fn get(&self, receiver_index: u32) -> Option<&RxFastEntry> {
        self.entries.get(&receiver_index)
    }
}

/// Context passed into [`run_rx_loop`] to keep the task signature compact.
pub(super) struct RxLoopArgs<T: AsyncTun + 'static> {
    pub(super) tun: Arc<T>,
    pub(super) socket: Arc<UdpSocket>,
    pub(super) table_rx: watch::Receiver<Arc<RxFastTable>>,
    pub(super) slow_rx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    pub(super) slow_rx_drops: Arc<AtomicU64>,
    pub(super) started_at: Instant,
    pub(super) stop: oneshot::Receiver<()>,
    pub(super) err_tx: oneshot::Sender<io::Error>,
}

/// Runs the dedicated RX data-plane loop until `stop` resolves or a fatal socket/TUN error occurs.
pub(super) async fn run_rx_loop<T: AsyncTun + 'static>(args: RxLoopArgs<T>) {
    let RxLoopArgs {
        tun,
        socket,
        table_rx,
        slow_rx,
        slow_rx_drops,
        started_at,
        mut stop,
        err_tx,
    } = args;

    let use_batch_tun = tun.supports_batch_io();
    let target_buf_cap = if use_batch_tun {
        TUN_GRO_BUF_CAP
    } else {
        TUN_BUF_SIZE
    };
    let mut tun_tx_scratch: Vec<Vec<u8>> = Vec::with_capacity(TUN_TX_POOL_CAP);
    let mut tun_tx_pool: Vec<Vec<u8>> = Vec::with_capacity(TUN_TX_POOL_CAP);
    let mut last_drop_warn_ms: Option<u64> = None;

    #[cfg(target_os = "linux")]
    let mut udp_batch = super::udp_batch::UdpBatchIo::new();
    #[cfg(target_os = "linux")]
    let use_udp_gro = super::udp_gro_enabled(&socket);
    #[cfg(not(target_os = "linux"))]
    let mut udp_buf = vec![0u8; UDP_BUF_SIZE];

    loop {
        #[cfg(target_os = "linux")]
        {
            let readable = tokio::select! {
                _ = &mut stop => return,
                res = socket.readable() => res,
            };
            if let Err(e) = readable {
                tracing::warn!(error = %e, "udp socket readable wait failed; stopping rx task");
                let _ = err_tx.send(e);
                return;
            }
            if use_udp_gro {
                let table = table_rx.borrow().clone();
                let now_ms = started_at.elapsed().as_millis() as u64;
                let mut ctx = DecryptCtx {
                    table: &table,
                    now_ms,
                    target_buf_cap,
                    pool: &mut tun_tx_pool,
                    out: &mut tun_tx_scratch,
                    slow_rx: &slow_rx,
                    slow_rx_drops: &slow_rx_drops,
                    last_drop_warn_ms: &mut last_drop_warn_ms,
                };
                for _ in 0..IO_BATCH_SIZE {
                    match udp_batch.recv_gro(&socket) {
                        Ok(0) => continue,
                        Ok(_) => {
                            let meta = std::mem::take(&mut udp_batch.rx_meta);
                            let buf = std::mem::take(&mut udp_batch.gro_rx_buf);
                            for (off, len, src) in meta.iter() {
                                if let Some(pkt) = buf.get(*off..off.saturating_add(*len)) {
                                    ctx.process_one(pkt, *src);
                                }
                            }
                            udp_batch.rx_meta = meta;
                            udp_batch.gro_rx_buf = buf;
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted
                            ) =>
                        {
                            continue;
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "udp recvmsg(GRO) failed; stopping rx task");
                            let _ = err_tx.send(e);
                            return;
                        }
                    }
                }
            } else {
                match udp_batch.recv_batch(&socket) {
                    Ok(0) => continue,
                    Ok(_) => {
                        let table = table_rx.borrow().clone();
                        let now_ms = started_at.elapsed().as_millis() as u64;
                        let mut ctx = DecryptCtx {
                            table: &table,
                            now_ms,
                            target_buf_cap,
                            pool: &mut tun_tx_pool,
                            out: &mut tun_tx_scratch,
                            slow_rx: &slow_rx,
                            slow_rx_drops: &slow_rx_drops,
                            last_drop_warn_ms: &mut last_drop_warn_ms,
                        };
                        let meta = std::mem::take(&mut udp_batch.rx_meta);
                        let bufs = std::mem::take(&mut udp_batch.rx_bufs);
                        for (idx, len, src) in meta.iter() {
                            ctx.process_one(&bufs[*idx][..*len], *src);
                        }
                        udp_batch.rx_meta = meta;
                        udp_batch.rx_bufs = bufs;
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock
                                | io::ErrorKind::ConnectionReset
                                | io::ErrorKind::Interrupted
                        ) =>
                    {
                        continue;
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "udp recvmmsg failed; stopping rx task");
                        let _ = err_tx.send(e);
                        return;
                    }
                }
            }
        }

        #[cfg(not(target_os = "linux"))]
        {
            let first = tokio::select! {
                _ = &mut stop => return,
                res = socket.recv_from(&mut udp_buf) => res,
            };
            match first {
                Ok((n, src)) => {
                    let table = table_rx.borrow().clone();
                    let now_ms = started_at.elapsed().as_millis() as u64;
                    let mut ctx = DecryptCtx {
                        table: &table,
                        now_ms,
                        target_buf_cap,
                        pool: &mut tun_tx_pool,
                        out: &mut tun_tx_scratch,
                        slow_rx: &slow_rx,
                        slow_rx_drops: &slow_rx_drops,
                        last_drop_warn_ms: &mut last_drop_warn_ms,
                    };
                    ctx.process_one(&udp_buf[..n], normalize_addr(src));
                    let mut fatal_err: Option<io::Error> = None;
                    for _ in 1..IO_BATCH_SIZE {
                        match socket.try_recv_from(&mut udp_buf) {
                            Ok((len, addr)) => {
                                ctx.process_one(&udp_buf[..len], normalize_addr(addr));
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted
                                ) =>
                            {
                                continue;
                            }
                            Err(e) => {
                                fatal_err = Some(e);
                                break;
                            }
                        }
                    }
                    if let Some(e) = fatal_err {
                        if let Err(te) = flush_tun_batch(
                            &tun,
                            use_batch_tun,
                            &mut tun_tx_scratch,
                            &mut tun_tx_pool,
                        )
                        .await
                        {
                            tracing::warn!(error = %te, "tun flush failed while exiting rx task");
                        }
                        tracing::warn!(error = %e, "udp recv failed; stopping rx task");
                        let _ = err_tx.send(e);
                        return;
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => {
                    tracing::warn!(error = %e, "udp recv_from failed; stopping rx task");
                    let _ = err_tx.send(e);
                    return;
                }
            }
        }

        if let Err(e) =
            flush_tun_batch(&tun, use_batch_tun, &mut tun_tx_scratch, &mut tun_tx_pool).await
        {
            tracing::warn!(error = %e, "fatal tun write error; stopping rx task");
            let _ = err_tx.send(e);
            return;
        }
    }
}

async fn flush_tun_batch<T: AsyncTun>(
    tun: &Arc<T>,
    use_batch_tun: bool,
    scratch: &mut Vec<Vec<u8>>,
    pool: &mut Vec<Vec<u8>>,
) -> io::Result<()> {
    if scratch.is_empty() {
        return Ok(());
    }
    let mut fatal: Option<io::Error> = None;
    if use_batch_tun {
        if let Err(e) = tun.write_packets(scratch, TUN_HEADROOM).await {
            tracing::warn!(error = %e, count = scratch.len(), "fast-path tun write_packets failed");
            if is_fatal_tun_error(&e) {
                fatal = Some(e);
            }
        }
    } else {
        for pkt in scratch.iter() {
            if let Some(payload) = pkt.get(TUN_HEADROOM..) {
                if let Err(e) = tun.write_packet(payload).await {
                    tracing::warn!(error = %e, "fast-path tun write_packet failed");
                    if is_fatal_tun_error(&e) {
                        fatal = Some(e);
                        break;
                    }
                }
            }
        }
    }
    for mut buf in scratch.drain(..) {
        buf.clear();
        if pool.len() < TUN_TX_POOL_CAP {
            pool.push(buf);
        }
    }
    match fatal {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn is_fatal_tun_error(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::BrokenPipe | io::ErrorKind::NotConnected
    )
}

struct DecryptCtx<'a> {
    table: &'a RxFastTable,
    now_ms: u64,
    target_buf_cap: usize,
    pool: &'a mut Vec<Vec<u8>>,
    out: &'a mut Vec<Vec<u8>>,
    slow_rx: &'a mpsc::Sender<(SocketAddr, Vec<u8>)>,
    slow_rx_drops: &'a AtomicU64,
    last_drop_warn_ms: &'a mut Option<u64>,
}

impl DecryptCtx<'_> {
    fn process_one(&mut self, pkt: &[u8], src: SocketAddr) {
        let Some(&first) = pkt.first() else {
            return;
        };
        if first != PacketType::DataFrame as u8 {
            enqueue_slow_rx(
                self.slow_rx,
                self.slow_rx_drops,
                src,
                pkt,
                false,
                self.last_drop_warn_ms,
                self.now_ms,
            );
            return;
        }
        let Ok((hdr, aad, ct)) = DataFrameHeader::decode(pkt) else {
            return;
        };
        let Some(entry) = self.table.get(hdr.receiver_index) else {
            enqueue_slow_rx(
                self.slow_rx,
                self.slow_rx_drops,
                src,
                pkt,
                true,
                self.last_drop_warn_ms,
                self.now_ms,
            );
            return;
        };
        if src != entry.expected_endpoint {
            enqueue_slow_rx(
                self.slow_rx,
                self.slow_rx_drops,
                src,
                pkt,
                true,
                self.last_drop_warn_ms,
                self.now_ms,
            );
            return;
        }

        let mut framed = self
            .pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(self.target_buf_cap));
        framed.clear();
        if framed.capacity() < self.target_buf_cap {
            framed.reserve(self.target_buf_cap - framed.len());
        }
        if !entry
            .rx
            .decrypt_data_into(hdr.counter, aad, ct, TUN_HEADROOM, &mut framed)
        {
            framed.clear();
            if self.pool.len() < TUN_TX_POOL_CAP {
                self.pool.push(framed);
            }
            return;
        }

        entry
            .rx_bytes
            .fetch_add(pkt.len() as u64, Ordering::Relaxed);
        entry.rx_packets.fetch_add(1, Ordering::Relaxed);
        entry
            .last_rx_ms
            .fetch_max(self.now_ms.saturating_add(1), Ordering::Relaxed);

        let allowed = framed.get(TUN_HEADROOM..).is_some_and(|plaintext| {
            extract_src_ip(plaintext)
                .is_some_and(|src_ip| entry.allowed_ips.iter().any(|net| net.contains(&src_ip)))
                && allow_packet(&entry.acl_rules, plaintext)
        });
        if allowed {
            self.out.push(framed);
        } else {
            framed.clear();
            if self.pool.len() < TUN_TX_POOL_CAP {
                self.pool.push(framed);
            }
        }
    }
}

fn enqueue_slow_rx(
    slow_rx: &mpsc::Sender<(SocketAddr, Vec<u8>)>,
    drops: &AtomicU64,
    src: SocketAddr,
    pkt: &[u8],
    is_data_fallback: bool,
    last_warn_ms: &mut Option<u64>,
    now_ms: u64,
) {
    if is_data_fallback && slow_rx.capacity() <= SLOW_RX_CONTROL_RESERVE {
        record_slow_rx_drop(drops, last_warn_ms, now_ms);
        return;
    }
    match slow_rx.try_reserve() {
        Ok(permit) => permit.send((src, pkt.to_vec())),
        Err(_) => record_slow_rx_drop(drops, last_warn_ms, now_ms),
    }
}

fn record_slow_rx_drop(drops: &AtomicU64, last_warn_ms: &mut Option<u64>, now_ms: u64) {
    let total = drops.fetch_add(1, Ordering::Relaxed) + 1;
    let should_warn =
        last_warn_ms.is_none_or(|prev| now_ms.saturating_sub(prev) >= SLOW_RX_WARN_INTERVAL_MS);
    if should_warn {
        *last_warn_ms = Some(now_ms);
        tracing::warn!(
            total_drops = total,
            "slow-path RX channel full; dropping packet"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;
    use zeroweft_core::{Identity, ReceiveEvent, SessionEngine};

    fn establish_pair() -> (SessionEngine, SessionEngine) {
        let id_a = Identity::generate(&mut OsRng);
        let id_b = Identity::generate(&mut OsRng);
        let mut a = SessionEngine::new(id_a.clone(), id_b.public_config());
        let mut b = SessionEngine::new(id_b, id_a.public_config());

        let init = a.initiate_handshake(1_000_000_000, &mut OsRng);
        let mut resp = Vec::new();
        for chunk in init {
            let out = b.receive_packet(&chunk, 10, &mut OsRng);
            resp.extend(out.outbound);
        }
        for chunk in resp {
            let _ = a.receive_packet(&chunk, 20, &mut OsRng);
        }
        assert!(a.is_established() && b.is_established());
        (a, b)
    }

    fn make_ipv4_packet(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(28u16).to_be_bytes());
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&dst);
        pkt
    }

    fn make_rx_table(
        b: &SessionEngine,
        endpoint: SocketAddr,
        allowed_cidr: &str,
    ) -> (RxFastTable, Arc<AtomicU64>, Arc<AtomicU64>, Arc<AtomicU64>) {
        let rx_bytes = Arc::new(AtomicU64::new(0));
        let rx_packets = Arc::new(AtomicU64::new(0));
        let last_rx_ms = Arc::new(AtomicU64::new(0));
        let mut entries = HashMap::new();
        for rx in b.rx_handles() {
            entries.insert(
                rx.local_index,
                RxFastEntry {
                    expected_endpoint: endpoint,
                    allowed_ips: vec![allowed_cidr.parse().unwrap()],
                    acl_rules: Vec::new(),
                    rx,
                    rx_bytes: Arc::clone(&rx_bytes),
                    rx_packets: Arc::clone(&rx_packets),
                    last_rx_ms: Arc::clone(&last_rx_ms),
                },
            );
        }
        (
            RxFastTable::from_entries(entries),
            rx_bytes,
            rx_packets,
            last_rx_ms,
        )
    }

    #[test]
    fn fast_path_rx_decrypts_in_place_and_rejects_bad_tag_and_replay() {
        let (mut a, mut b) = establish_pair();
        let peer_ep: SocketAddr = "127.0.0.1:51877".parse().unwrap();
        let (table, rx_bytes, rx_packets, last_rx_ms) = make_rx_table(&b, peer_ep, "100.64.0.1/32");
        let plaintext = make_ipv4_packet([100, 64, 0, 1], [100, 64, 0, 2]);
        let frame = a.encrypt_data(&plaintext).unwrap();

        let (slow_tx, mut slow_rx) = mpsc::channel(4);
        let drops = AtomicU64::new(0);
        let mut pool = Vec::new();
        let mut out = Vec::new();
        let mut last_warn = None;
        let mut ctx = DecryptCtx {
            table: &table,
            now_ms: 99,
            target_buf_cap: TUN_GRO_BUF_CAP,
            pool: &mut pool,
            out: &mut out,
            slow_rx: &slow_tx,
            slow_rx_drops: &drops,
            last_drop_warn_ms: &mut last_warn,
        };

        // 1. Corrupt AEAD tag must fail closed and NOT advance the replay window.
        let mut bad = frame.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        ctx.process_one(&bad, peer_ep);
        assert!(ctx.out.is_empty());
        assert_eq!(rx_packets.load(Ordering::Relaxed), 0);
        assert_eq!(last_rx_ms.load(Ordering::Relaxed), 0);
        assert!(slow_rx.try_recv().is_err());

        // 2. Authentic frame with the same counter must still succeed after bad tag.
        ctx.process_one(&frame, peer_ep);
        assert_eq!(ctx.out.len(), 1);
        assert_eq!(&ctx.out[0][TUN_HEADROOM..], plaintext.as_slice());
        assert_eq!(rx_packets.load(Ordering::Relaxed), 1);
        assert_eq!(rx_bytes.load(Ordering::Relaxed), frame.len() as u64);
        assert_eq!(last_rx_ms.load(Ordering::Relaxed), 100); // now_ms + 1

        // 3. Duplicate counter on fast path is rejected.
        ctx.process_one(&frame, peer_ep);
        assert_eq!(ctx.out.len(), 1);
        assert_eq!(rx_packets.load(Ordering::Relaxed), 1);

        // 4. Shared replay window prevents slow-path SessionEngine from double-accepting.
        let slow_outcome = b.receive_packet(&frame, 100, &mut OsRng);
        assert!(matches!(slow_outcome.event, ReceiveEvent::None));
        assert!(slow_rx.try_recv().is_err());
    }

    #[test]
    fn fast_path_rx_routes_non_data_roaming_and_unknown_to_slow_rx() {
        let (mut a, b) = establish_pair();
        let expected_ep: SocketAddr = "127.0.0.1:51877".parse().unwrap();
        let roaming_ep: SocketAddr = "127.0.0.1:59999".parse().unwrap();
        let (table, _rx_bytes, rx_packets, _last_rx_ms) =
            make_rx_table(&b, expected_ep, "100.64.0.1/32");

        let keepalive = a.make_keepalive().unwrap();
        let data = a
            .encrypt_data(&make_ipv4_packet([100, 64, 0, 1], [100, 64, 0, 2]))
            .unwrap();
        let mut unknown = data.clone();
        unknown[1..5].copy_from_slice(&0xdead_beef_u32.to_be_bytes());

        let (slow_tx, mut slow_rx) = mpsc::channel(SLOW_RX_CONTROL_RESERVE + 8);
        let drops = AtomicU64::new(0);
        let mut pool = Vec::new();
        let mut out = Vec::new();
        let mut last_warn = None;
        let mut ctx = DecryptCtx {
            table: &table,
            now_ms: 10,
            target_buf_cap: TUN_GRO_BUF_CAP,
            pool: &mut pool,
            out: &mut out,
            slow_rx: &slow_tx,
            slow_rx_drops: &drops,
            last_drop_warn_ms: &mut last_warn,
        };

        ctx.process_one(&keepalive, expected_ep);
        ctx.process_one(&data, roaming_ep);
        ctx.process_one(&unknown, expected_ep);

        assert!(out.is_empty());
        assert_eq!(rx_packets.load(Ordering::Relaxed), 0);
        assert_eq!(drops.load(Ordering::Relaxed), 0);

        let (s1, p1) = slow_rx.try_recv().expect("keepalive forwarded");
        assert_eq!((s1, p1.as_slice()), (expected_ep, keepalive.as_slice()));
        let (s2, p2) = slow_rx.try_recv().expect("roaming data forwarded");
        assert_eq!((s2, p2.as_slice()), (roaming_ep, data.as_slice()));
        let (s3, p3) = slow_rx.try_recv().expect("unknown index forwarded");
        assert_eq!((s3, p3.as_slice()), (expected_ep, unknown.as_slice()));
        assert!(slow_rx.try_recv().is_err());
    }

    #[test]
    fn slow_rx_reserves_headroom_for_control_packets() {
        let cap = SLOW_RX_CONTROL_RESERVE + 4;
        let (tx, mut rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(cap);
        let drops = AtomicU64::new(0);
        let mut last_warn = None;
        let src: SocketAddr = "127.0.0.1:51877".parse().unwrap();
        let spoofed_data = vec![PacketType::DataFrame as u8; 32];
        let control_pkt = vec![PacketType::Keepalive as u8; 16];

        // Flood with spoofed 0x02 fallback packets: only 4 should enter, leaving 128 reserved.
        for i in 0..200u64 {
            enqueue_slow_rx(&tx, &drops, src, &spoofed_data, true, &mut last_warn, i);
        }
        assert_eq!(drops.load(Ordering::Relaxed), 196);
        assert_eq!(tx.capacity(), SLOW_RX_CONTROL_RESERVE);

        // All 128 reserved control slots must still accept non-0x02 packets without starvation.
        for i in 0..SLOW_RX_CONTROL_RESERVE as u64 {
            enqueue_slow_rx(
                &tx,
                &drops,
                src,
                &control_pkt,
                false,
                &mut last_warn,
                200 + i,
            );
        }
        assert_eq!(drops.load(Ordering::Relaxed), 196);
        assert_eq!(tx.capacity(), 0);

        // Next control packet when truly full is dropped and counted without allocating.
        enqueue_slow_rx(&tx, &drops, src, &control_pkt, false, &mut last_warn, 400);
        assert_eq!(drops.load(Ordering::Relaxed), 197);

        let mut received_data = 0usize;
        let mut received_ctrl = 0usize;
        while let Ok((_, pkt)) = rx.try_recv() {
            if pkt[0] == PacketType::DataFrame as u8 {
                received_data += 1;
            } else {
                received_ctrl += 1;
            }
        }
        assert_eq!(received_data, 4);
        assert_eq!(received_ctrl, SLOW_RX_CONTROL_RESERVE);
    }
}
