//! Safe Linux `recvmmsg` / `sendmmsg` UDP batch I/O helpers built on `nix`.

use std::io::{self, IoSlice, IoSliceMut};
use std::net::SocketAddr;
use std::os::fd::AsRawFd;

use nix::cmsg_space;
use nix::errno::Errno;
use nix::sys::socket::{
    recvmmsg, recvmsg, sendmmsg, sendmsg, ControlMessage, ControlMessageOwned, MsgFlags,
    MultiHeaders, SockaddrStorage,
};
use tokio::io::Interest;
use tokio::net::UdpSocket;

use super::{map_target_for_family, normalize_addr, UDP_BUF_SIZE};

/// Maximum UDP datagrams received or transmitted per `recvmmsg` / `sendmmsg` syscall.
pub(super) const UDP_BATCH_SIZE: usize = 64;

/// Maximum per-segment UDP payload eligible for Linux `UDP_SEGMENT` (UDP GSO).
const MAX_GSO_SEGMENT_LEN: usize = 1472;

/// Maximum total concatenated UDP GSO/GRO datagram payload size.
const MAX_GSO_TOTAL_BYTES: usize = 65_535;

/// Receive buffer size for a single coalesced Linux `UDP_GRO` super-datagram.
const MAX_GRO_RX_BYTES: usize = 65_536;

/// Splits a coalesced UDP GRO payload into `(start, end)` segment byte ranges.
/// When `gso_size` is `Some(sz)` with `0 < sz < total_len`, emits contiguous `sz`-byte
/// ranges (trailing range may be shorter). Otherwise emits one `(0, total_len)` range.
fn for_each_gro_segment(
    total_len: usize,
    gso_size: Option<usize>,
    mut f: impl FnMut(usize, usize),
) {
    if total_len == 0 {
        return;
    }
    match gso_size {
        Some(sz) if sz > 0 && sz < total_len => {
            let mut off = 0usize;
            while off < total_len {
                let end = off.saturating_add(sz).min(total_len);
                f(off, end);
                off = end;
            }
        }
        _ => f(0, total_len),
    }
}

/// Reusable pre-allocated state for Linux `recvmmsg` / `sendmmsg` / `UDP_SEGMENT` / `UDP_GRO` I/O.
///
/// `MultiHeaders` contains raw pointers and is `!Send`, so headers are
/// allocated per synchronous `try_io` call rather than stored on `Tunnel`.
pub(super) struct UdpBatchIo {
    tx_addrs: Vec<Option<SockaddrStorage>>,
    gso_buf: Vec<u8>,
    gso_disabled: bool,
    pub(super) rx_bufs: Vec<Vec<u8>>,
    pub(super) rx_meta: Vec<(usize, usize, SocketAddr)>,
    pub(super) gro_rx_buf: Vec<u8>,
    gro_cmsg: Vec<u8>,
}

fn _assert_send<T: Send>() {}
const _: fn() = _assert_send::<UdpBatchIo>;

impl UdpBatchIo {
    pub(super) fn new() -> Self {
        Self {
            tx_addrs: Vec::with_capacity(UDP_BATCH_SIZE),
            gso_buf: Vec::with_capacity(MAX_GSO_TOTAL_BYTES),
            gso_disabled: false,
            rx_bufs: (0..UDP_BATCH_SIZE)
                .map(|_| vec![0u8; UDP_BUF_SIZE])
                .collect(),
            rx_meta: Vec::with_capacity(UDP_BATCH_SIZE),
            gro_rx_buf: vec![0u8; MAX_GRO_RX_BYTES],
            gro_cmsg: vec![0u8; cmsg_space!(i32).max(64)],
        }
    }

    /// Receives one possibly coalesced `UDP_GRO` super-datagram via non-blocking `recvmsg`.
    ///
    /// Populates `self.rx_meta` with `(start_offset, len, normalized_src)` indexing
    /// `self.gro_rx_buf`. Non-coalesced packets (no `UdpGroSegments` cmsg) emit a single entry.
    pub(super) fn recv_gro(&mut self, socket: &UdpSocket) -> io::Result<usize> {
        self.rx_meta.clear();
        let fd = socket.as_raw_fd();
        let gro_rx_buf = &mut self.gro_rx_buf;
        let gro_cmsg = &mut self.gro_cmsg;
        let rx_meta = &mut self.rx_meta;

        socket.try_io(Interest::READABLE, || {
            let mut iovs = [IoSliceMut::new(gro_rx_buf.as_mut_slice())];
            let msg = recvmsg::<SockaddrStorage>(
                fd,
                &mut iovs,
                Some(gro_cmsg.as_mut_slice()),
                MsgFlags::MSG_DONTWAIT,
            )
            .map_err(io::Error::from)?;
            let bytes = msg.bytes;
            let Some(ref storage) = msg.address else {
                return Ok(0);
            };
            let Some(addr) = storage_to_socket_addr(storage) else {
                return Ok(0);
            };
            let src = normalize_addr(addr);
            let mut gso_size: Option<usize> = None;
            for cmsg in msg.cmsgs().map_err(io::Error::from)? {
                if let ControlMessageOwned::UdpGroSegments(sz) = cmsg {
                    if sz > 0 {
                        gso_size = Some(sz as usize);
                    }
                }
            }
            for_each_gro_segment(bytes, gso_size, |start, end| {
                rx_meta.push((start, end - start, src));
            });
            Ok(rx_meta.len())
        })
    }

    /// Receives up to `UDP_BATCH_SIZE` datagrams in a single non-blocking `recvmmsg` syscall.
    ///
    /// Populates `self.rx_meta` with `(len, normalized_src)` indexing `self.rx_bufs[i]`.
    pub(super) fn recv_batch(&mut self, socket: &UdpSocket) -> io::Result<usize> {
        self.rx_meta.clear();
        let fd = socket.as_raw_fd();
        let rx_bufs = &mut self.rx_bufs;
        let rx_meta = &mut self.rx_meta;

        socket.try_io(Interest::READABLE, || {
            let mut rx_headers = MultiHeaders::<SockaddrStorage>::preallocate(rx_bufs.len(), None);
            let mut iovs: Vec<[IoSliceMut<'_>; 1]> = rx_bufs
                .iter_mut()
                .map(|b| [IoSliceMut::new(b.as_mut_slice())])
                .collect();
            let results = recvmmsg(fd, &mut rx_headers, &mut iovs, MsgFlags::MSG_DONTWAIT, None)
                .map_err(io::Error::from)?;
            let mut raw_count = 0usize;
            for (i, msg) in results.enumerate() {
                raw_count += 1;
                if let Some(ref storage) = msg.address {
                    if let Some(addr) = storage_to_socket_addr(storage) {
                        rx_meta.push((i, msg.bytes, normalize_addr(addr)));
                    }
                }
            }
            if raw_count == 0 {
                // Ensure `try_io` clears tokio's readiness bit so callers waiting on
                // `socket.readable().await` never busy-spin on an empty `Ok(0)` return.
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
            Ok(rx_meta.len())
        })
    }

    /// Sends all queued `(target, payload)` datagrams using chunked non-blocking `sendmmsg`.
    ///
    /// Preserves buffer capacity on `pending` by clearing after flushing.
    pub(super) fn send_batch(
        &mut self,
        socket: &UdpSocket,
        is_ipv6: bool,
        pending: &mut [(SocketAddr, Vec<u8>)],
    ) -> io::Result<usize> {
        if pending.is_empty() {
            return Ok(0);
        }
        let fd = socket.as_raw_fd();
        let mut total_sent = 0usize;
        let mut start = 0usize;
        let empty_cmsgs: [ControlMessage<'_>; 0] = [];

        while start < pending.len() {
            let end = (start + UDP_BATCH_SIZE).min(pending.len());
            let chunk = &pending[start..end];

            // Fast path: coalesce same-destination uniform-size bursts into one UDP_SEGMENT sendmsg.
            if !self.gso_disabled {
                if let Some((target, seg_len)) = gso_segment_size(chunk) {
                    self.gso_buf.clear();
                    for (_, buf) in chunk {
                        self.gso_buf.extend_from_slice(buf);
                    }
                    let mapped = SockaddrStorage::from(map_target_for_family(is_ipv6, target));
                    let gso_buf = &self.gso_buf;
                    let gso_res = socket.try_io(Interest::WRITABLE, || {
                        let iov = [IoSlice::new(gso_buf.as_slice())];
                        let cmsgs = [ControlMessage::UdpGsoSegments(&seg_len)];
                        sendmsg(fd, &iov, &cmsgs, MsgFlags::MSG_DONTWAIT, Some(&mapped))
                            .map_err(io::Error::from)
                    });
                    match gso_res {
                        Ok(_) => {
                            total_sent += chunk.len();
                            start += chunk.len();
                            continue;
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e)
                            if matches!(
                                e.raw_os_error().map(Errno::from_raw),
                                Some(
                                    Errno::EINVAL
                                        | Errno::EIO
                                        | Errno::EOPNOTSUPP
                                        | Errno::EMSGSIZE
                                        | Errno::ENOBUFS
                                )
                            ) =>
                        {
                            self.gso_disabled = true;
                        }
                        Err(_) => {
                            // Fall through to sendmmsg on transient GSO errors.
                        }
                    }
                }
            }

            self.tx_addrs.clear();
            for (target, _) in chunk {
                let mapped = map_target_for_family(is_ipv6, *target);
                self.tx_addrs.push(Some(SockaddrStorage::from(mapped)));
            }
            let tx_addrs = &self.tx_addrs;

            let sent = socket.try_io(Interest::WRITABLE, || {
                let mut tx_headers =
                    MultiHeaders::<SockaddrStorage>::preallocate(chunk.len(), None);
                let iovs: Vec<[IoSlice<'_>; 1]> = chunk
                    .iter()
                    .map(|(_, buf)| [IoSlice::new(buf.as_slice())])
                    .collect();
                let results = sendmmsg(
                    fd,
                    &mut tx_headers,
                    &iovs,
                    tx_addrs.as_slice(),
                    empty_cmsgs,
                    MsgFlags::MSG_DONTWAIT,
                )
                .map_err(io::Error::from)?;
                let mut count = 0usize;
                for _ in results {
                    count += 1;
                }
                Ok(count)
            });

            match sent {
                Ok(0) => {
                    tracing::warn!(
                        dropped = pending.len() - start,
                        "udp sendmmsg returned 0; dropping unsent datagrams"
                    );
                    break;
                }
                Ok(n) => {
                    total_sent += n;
                    start += n;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    tracing::warn!(
                        dropped = pending.len() - start,
                        "udp sendmmsg hit WouldBlock; dropping unsent datagrams"
                    );
                    break;
                }
                Err(e) => {
                    return Err(e);
                }
            }
        }
        Ok(total_sent)
    }
}

fn gso_segment_size(chunk: &[(SocketAddr, Vec<u8>)]) -> Option<(SocketAddr, u16)> {
    if chunk.len() < 2 {
        return None;
    }
    let target = chunk[0].0;
    let seg_len = chunk[0].1.len();
    if seg_len == 0 || seg_len > MAX_GSO_SEGMENT_LEN {
        return None;
    }
    let mut total = 0usize;
    let last_idx = chunk.len() - 1;
    for (i, (addr, buf)) in chunk.iter().enumerate() {
        if *addr != target {
            return None;
        }
        let len = buf.len();
        if i < last_idx {
            if len != seg_len {
                return None;
            }
        } else if len == 0 || len > seg_len {
            return None;
        }
        total += len;
        if total > MAX_GSO_TOTAL_BYTES {
            return None;
        }
    }
    Some((target, seg_len as u16))
}

fn storage_to_socket_addr(storage: &SockaddrStorage) -> Option<SocketAddr> {
    if let Some(v4) = storage.as_sockaddr_in() {
        Some(SocketAddr::from(*v4))
    } else {
        storage.as_sockaddr_in6().map(|v6| SocketAddr::from(*v6))
    }
}

#[cfg(test)]
mod tests {
    use super::for_each_gro_segment;

    #[test]
    fn gro_segment_splitting_handles_coalesced_and_single() {
        let mut segs = Vec::new();
        for_each_gro_segment(3000, Some(1280), |s, e| segs.push((s, e)));
        assert_eq!(segs, vec![(0, 1280), (1280, 2560), (2560, 3000)]);

        segs.clear();
        for_each_gro_segment(900, None, |s, e| segs.push((s, e)));
        assert_eq!(segs, vec![(0, 900)]);

        segs.clear();
        for_each_gro_segment(900, Some(1280), |s, e| segs.push((s, e)));
        assert_eq!(segs, vec![(0, 900)]);

        segs.clear();
        for_each_gro_segment(0, Some(1280), |s, e| segs.push((s, e)));
        assert!(segs.is_empty());
    }
}
