#![deny(unsafe_code)]

//! Async L3 TUN interface abstraction for `zeroweft`.
//!
//! Provides the [`AsyncTun`] trait implemented for both real `tun-rs` devices
//! ([`RealTun`]) and an in-memory channel-backed [`MockTun`] for rootless tests.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex as StdMutex};

use ipnet::IpNet;
use tokio::sync::{mpsc, Mutex};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use tun_rs::{AsyncDevice, DeviceBuilder};

/// Default tunnel MTU (matches IPv6 minimum MTU to avoid outer fragmentation).
pub const DEFAULT_MTU: u16 = 1280;

/// Leading headroom reserved before each L3 packet in batch buffers so Linux
/// `IFF_VNET_HDR` (`virtio_net_hdr`, 10 bytes) can be prepended in-place.
pub const TUN_HEADROOM: usize = 16;

/// Minimum buffer capacity required by `tun-rs` GRO (`coalesce_tcp_packets` /
/// `coalesce_udp_packets`) to coalesce up to a 64 KB super-packet without
/// returning `CoalesceResult::InsufficientCap`.
pub const TUN_GRO_BUF_CAP: usize = 65_536 + 2 * TUN_HEADROOM;

/// Buffer count for batched TUN reads/writes (`> 65535 / MTU` on Linux).
pub const TUN_BATCH_SIZE: usize = 128;

#[cfg(target_os = "linux")]
const _: () = assert!(TUN_HEADROOM >= tun_rs::VIRTIO_NET_HDR_LEN);

/// Configuration for creating a real OS TUN interface.
#[derive(Debug, Clone)]
pub struct TunConfig {
    pub name: Option<String>,
    pub mtu: u16,
    pub addresses: Vec<IpNet>,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            name: None,
            mtu: DEFAULT_MTU,
            addresses: Vec::new(),
        }
    }
}

/// Async L3 packet device interface using caller-provided buffers.
pub trait AsyncTun: Send + Sync {
    /// Reads the next L3 IP packet into `buf`, returning its byte length.
    fn read_packet(&self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;

    /// Writes a single L3 IP packet from `buf` to the interface.
    fn write_packet(&self, buf: &[u8]) -> impl Future<Output = io::Result<usize>> + Send;

    /// Attempts a non-blocking read of the next L3 IP packet into `buf`.
    ///
    /// Returns `Err(io::ErrorKind::WouldBlock)` when no packet is immediately ready.
    /// Implementations without non-blocking draining may keep this default.
    fn try_read_packet(&self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::ErrorKind::WouldBlock.into())
    }

    /// Returns `true` when the device supports batched GSO/GRO offload I/O.
    fn supports_batch_io(&self) -> bool {
        false
    }

    /// Reads one or more L3 packets into `bufs[..n]` (lengths in `sizes[..n]`),
    /// placing each packet at `offset` bytes from the start of `bufs[i]`.
    fn read_packets(
        &self,
        _raw_buf: &mut [u8],
        bufs: &mut [Vec<u8>],
        sizes: &mut [usize],
        offset: usize,
    ) -> impl Future<Output = io::Result<usize>> + Send {
        async move {
            let Some(first) = bufs.first_mut().and_then(|b| b.get_mut(offset..)) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid batch buffer or offset",
                ));
            };
            let n = self.read_packet(first).await?;
            if let Some(slot) = sizes.first_mut() {
                *slot = n.min(first.len());
            }
            Ok(1)
        }
    }

    /// Non-blocking variant of [`read_packets`](Self::read_packets).
    fn try_read_packets(
        &self,
        _raw_buf: &mut [u8],
        bufs: &mut [Vec<u8>],
        sizes: &mut [usize],
        offset: usize,
    ) -> io::Result<usize> {
        let Some(first) = bufs.first_mut().and_then(|b| b.get_mut(offset..)) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid batch buffer or offset",
            ));
        };
        let n = self.try_read_packet(first)?;
        if let Some(slot) = sizes.first_mut() {
            *slot = n.min(first.len());
        }
        Ok(1)
    }

    /// Writes a batch of L3 packets to the interface. Each packet starts at `offset`
    /// bytes from the start of its buffer (headroom reserved for `virtio_net_hdr`
    /// when Linux GRO offload is active).
    fn write_packets(
        &self,
        bufs: &mut [Vec<u8>],
        offset: usize,
    ) -> impl Future<Output = io::Result<usize>> + Send {
        async move {
            let mut written = 0;
            for buf in bufs.iter() {
                if buf.len() > offset {
                    self.write_packet(&buf[offset..]).await?;
                    written += 1;
                }
            }
            Ok(written)
        }
    }
}

/// Real OS TUN interface backed by `tun-rs`. Desktop only: mobile platforms
/// hand over a configured fd instead (see [`FdTun`]).
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub struct RealTun {
    device: AsyncDevice,
    #[cfg(target_os = "linux")]
    offload_enabled: bool,
    #[cfg(target_os = "linux")]
    gro_table: Mutex<tun_rs::GROTable>,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl RealTun {
    /// Creates and configures a new async TUN interface using `tun-rs`.
    ///
    /// On Linux, enables `IFF_VNET_HDR` GSO/GRO offload with graceful fallback when
    /// the kernel rejects offload. When both IPv4 and IPv6 addresses are configured
    /// and the host OS rejects IPv6 address assignment, falls back cleanly to IPv4-only.
    pub fn create(config: &TunConfig) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            match Self::build_device_linux(config, true) {
                Ok((device, offload_enabled)) => Ok(Self {
                    device,
                    offload_enabled,
                    gro_table: Mutex::new(tun_rs::GROTable::new()),
                }),
                Err(err) if config.addresses.iter().any(|a| matches!(a, IpNet::V6(_))) => {
                    eprintln!(
                        "warning: TUN dual-stack IPv6 setup failed ({err}); falling back to IPv4-only"
                    );
                    let (device, offload_enabled) = Self::build_device_linux(config, false)?;
                    Ok(Self {
                        device,
                        offload_enabled,
                        gro_table: Mutex::new(tun_rs::GROTable::new()),
                    })
                }
                Err(err) => Err(err),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            match Self::build_device(config, true) {
                Ok(device) => Ok(Self { device }),
                Err(err) if config.addresses.iter().any(|a| matches!(a, IpNet::V6(_))) => {
                    eprintln!(
                        "warning: TUN dual-stack IPv6 setup failed ({err}); falling back to IPv4-only"
                    );
                    let device = Self::build_device(config, false)?;
                    Ok(Self { device })
                }
                Err(err) => Err(err),
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn build_device_linux(
        config: &TunConfig,
        include_ipv6: bool,
    ) -> io::Result<(AsyncDevice, bool)> {
        match Self::build_device(config, include_ipv6, true) {
            Ok(device) => Ok((device, true)),
            Err(err) => {
                eprintln!(
                    "warning: TUN offload setup failed ({err}); falling back to single-packet I/O"
                );
                Ok((Self::build_device(config, include_ipv6, false)?, false))
            }
        }
    }

    fn build_device(
        config: &TunConfig,
        include_ipv6: bool,
        #[cfg(target_os = "linux")] enable_offload: bool,
    ) -> io::Result<AsyncDevice> {
        let mut builder = DeviceBuilder::new().mtu(config.mtu);
        if let Some(ref name) = config.name {
            builder = builder.name(name);
        }
        #[cfg(target_os = "linux")]
        if enable_offload {
            builder = builder.offload(true);
        }

        for addr in &config.addresses {
            match addr {
                IpNet::V4(v4) => {
                    builder = builder.ipv4(v4.addr(), v4.netmask(), None);
                }
                IpNet::V6(v6) if include_ipv6 => {
                    builder = builder.ipv6(v6.addr(), v6.netmask());
                }
                IpNet::V6(_) => {}
            }
        }

        builder.build_async()
    }

    /// Returns the OS interface name assigned to this TUN device.
    pub fn name(&self) -> io::Result<String> {
        self.device.name()
    }

    /// Returns `true` if Linux `IFF_VNET_HDR` GSO/GRO offload is active on this device.
    pub fn offload_enabled(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.offload_enabled
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl AsyncTun for RealTun {
    async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        #[cfg(target_os = "linux")]
        if self.offload_enabled {
            let mut framed = vec![0u8; TUN_HEADROOM + buf.len()];
            let n = self.device.recv(&mut framed).await?;
            if n <= tun_rs::VIRTIO_NET_HDR_LEN {
                return Err(io::Error::other("short virtio_net_hdr packet from TUN"));
            }
            let payload_len = n - tun_rs::VIRTIO_NET_HDR_LEN;
            buf[..payload_len].copy_from_slice(&framed[tun_rs::VIRTIO_NET_HDR_LEN..n]);
            return Ok(payload_len);
        }
        self.device.recv(buf).await
    }

    async fn write_packet(&self, buf: &[u8]) -> io::Result<usize> {
        #[cfg(target_os = "linux")]
        if self.offload_enabled {
            if !has_valid_l3_header(buf) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed L3 packet header rejected before GRO",
                ));
            }
            let mut framed = vec![0u8; TUN_HEADROOM + buf.len()];
            framed[TUN_HEADROOM..].copy_from_slice(buf);
            let mut gro = self.gro_table.lock().await;
            let mut batch = [framed];
            return self
                .device
                .send_multiple(&mut gro, &mut batch, TUN_HEADROOM)
                .await;
        }
        self.device.send(buf).await
    }

    fn try_read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        #[cfg(target_os = "linux")]
        if self.offload_enabled {
            let mut framed = vec![0u8; TUN_HEADROOM + buf.len()];
            let n = self.device.try_recv(&mut framed)?;
            if n <= tun_rs::VIRTIO_NET_HDR_LEN {
                return Err(io::Error::other("short virtio_net_hdr packet from TUN"));
            }
            let payload_len = n - tun_rs::VIRTIO_NET_HDR_LEN;
            if payload_len > buf.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "TUN packet exceeds caller buffer",
                ));
            }
            buf[..payload_len].copy_from_slice(&framed[tun_rs::VIRTIO_NET_HDR_LEN..n]);
            return Ok(payload_len);
        }
        self.device.try_recv(buf)
    }

    fn supports_batch_io(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.offload_enabled
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    #[cfg(target_os = "linux")]
    async fn read_packets(
        &self,
        raw_buf: &mut [u8],
        bufs: &mut [Vec<u8>],
        sizes: &mut [usize],
        offset: usize,
    ) -> io::Result<usize> {
        let count = self
            .device
            .recv_multiple(raw_buf, bufs, sizes, offset)
            .await?;
        Ok(clamp_packet_sizes(bufs, sizes, count, offset))
    }

    #[cfg(target_os = "linux")]
    fn try_read_packets(
        &self,
        raw_buf: &mut [u8],
        bufs: &mut [Vec<u8>],
        sizes: &mut [usize],
        offset: usize,
    ) -> io::Result<usize> {
        let count = self
            .device
            .try_recv_multiple(raw_buf, bufs, sizes, offset)?;
        Ok(clamp_packet_sizes(bufs, sizes, count, offset))
    }

    #[cfg(target_os = "linux")]
    async fn write_packets(&self, bufs: &mut [Vec<u8>], offset: usize) -> io::Result<usize> {
        // Validate L3 header lengths (IPv4 IHL >= 5, IPv6 >= 40) before passing to GROTable.
        let mut valid_count = 0usize;
        for i in 0..bufs.len() {
            let ok = bufs[i].get(offset..).is_some_and(has_valid_l3_header);
            if ok {
                if i != valid_count {
                    bufs.swap(i, valid_count);
                }
                valid_count += 1;
            }
        }
        if valid_count == 0 {
            return Ok(0);
        }
        let mut gro = self.gro_table.lock().await;
        self.device
            .send_multiple(&mut gro, &mut bufs[..valid_count], offset)
            .await
    }
}

/// Validates that `pkt` has a complete, non-truncated IPv4 (`IHL >= 5`) or IPv6
/// (`>= 40` bytes) header before handing it to Linux `GROTable`.
pub fn has_valid_l3_header(pkt: &[u8]) -> bool {
    let Some(&first) = pkt.first() else {
        return false;
    };
    match first >> 4 {
        4 => {
            let ihl = usize::from(first & 0x0f);
            ihl >= 5 && pkt.len() >= ihl * 4
        }
        6 => pkt.len() >= 40,
        _ => false,
    }
}

#[cfg(target_os = "linux")]
fn clamp_packet_sizes(bufs: &[Vec<u8>], sizes: &mut [usize], count: usize, offset: usize) -> usize {
    let safe_count = count.min(bufs.len()).min(sizes.len());
    for (buf, size) in bufs.iter().zip(sizes.iter_mut()).take(safe_count) {
        let max_len = buf.len().saturating_sub(offset);
        if *size > max_len {
            *size = max_len;
        }
    }
    safe_count
}

/// Channel-backed in-memory TUN device for rootless integration testing.
pub struct MockTun {
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    tx: mpsc::Sender<Vec<u8>>,
    injected_error: Arc<StdMutex<Option<io::ErrorKind>>>,
}

/// Test-side handle paired with a [`MockTun`].
pub struct MockTunHandle {
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<Vec<u8>>,
    injected_error: Arc<StdMutex<Option<io::ErrorKind>>>,
}

impl MockTun {
    /// Creates a connected `(MockTun, MockTunHandle)` pair with the given queue capacity.
    pub fn pair(capacity: usize) -> (Self, MockTunHandle) {
        let (in_tx, in_rx) = mpsc::channel(capacity);
        let (out_tx, out_rx) = mpsc::channel(capacity);
        let injected_error = Arc::new(StdMutex::new(None));
        (
            Self {
                rx: Mutex::new(in_rx),
                tx: out_tx,
                injected_error: Arc::clone(&injected_error),
            },
            MockTunHandle {
                tx: in_tx,
                rx: out_rx,
                injected_error,
            },
        )
    }
}

impl MockTunHandle {
    /// Injects an outbound L3 packet as if the OS routed it into the TUN device.
    pub async fn inject(&self, packet: Vec<u8>) -> io::Result<()> {
        self.tx
            .send(packet)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "mock tun closed"))
    }

    /// Injects an I/O error to be returned by the next [`MockTun::read_packet`] call.
    pub async fn inject_error(&self, kind: io::ErrorKind) -> io::Result<()> {
        if let Ok(mut guard) = self.injected_error.lock() {
            *guard = Some(kind);
        }
        // Wake any pending read_packet() call.
        let _ = self.tx.send(Vec::new()).await;
        Ok(())
    }

    /// Receives an inbound L3 packet written by the tunnel into the TUN device.
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        self.rx.recv().await
    }
}

impl AsyncTun for MockTun {
    async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        if let Ok(mut guard) = self.injected_error.lock() {
            if let Some(kind) = guard.take() {
                return Err(io::Error::from(kind));
            }
        }
        let mut rx = self.rx.lock().await;
        let pkt = rx
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "mock tun closed"))?;
        if let Ok(mut guard) = self.injected_error.lock() {
            if let Some(kind) = guard.take() {
                return Err(io::Error::from(kind));
            }
        }
        if pkt.len() > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "packet exceeds caller buffer",
            ));
        }
        buf[..pkt.len()].copy_from_slice(&pkt);
        Ok(pkt.len())
    }

    async fn write_packet(&self, buf: &[u8]) -> io::Result<usize> {
        self.tx
            .send(buf.to_vec())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "mock tun closed"))?;
        Ok(buf.len())
    }
}

/// Extracts the source IP address from a raw IPv4 or IPv6 packet header.
pub fn extract_src_ip(packet: &[u8]) -> Option<IpAddr> {
    let version = packet.first()? >> 4;
    match version {
        4 if packet.len() >= 20 => {
            let octets: [u8; 4] = packet[12..16].try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        6 if packet.len() >= 40 => {
            let octets: [u8; 16] = packet[8..24].try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

/// Extracts the destination IP address from a raw IPv4 or IPv6 packet header.
pub fn extract_dst_ip(packet: &[u8]) -> Option<IpAddr> {
    let version = packet.first()? >> 4;
    match version {
        4 if packet.len() >= 20 => {
            let octets: [u8; 4] = packet[16..20].try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        6 if packet.len() >= 40 => {
            let octets: [u8; 16] = packet[24..40].try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

/// TUN device adopted from an externally configured file descriptor
/// (Android `VpnService` / iOS `NEPacketTunnelProvider`).
///
/// The platform owns address/route/MTU configuration; this type only does
/// L3 packet I/O. No GSO/GRO offload: packets are plain IP, one per read.
#[cfg(unix)]
pub struct FdTun {
    inner: tokio::io::unix::AsyncFd<std::fs::File>,
}

#[cfg(unix)]
impl FdTun {
    /// Adopts `fd`, taking ownership (it is closed on drop). The descriptor
    /// is switched to non-blocking mode.
    ///
    /// # Safety
    /// `fd` must be a valid, open TUN descriptor whose ownership is
    /// transferred to this value (e.g. Android `ParcelFileDescriptor.detachFd()`).
    /// It must not be used or closed elsewhere afterwards.
    #[allow(unsafe_code)]
    pub unsafe fn from_raw_fd(fd: std::os::fd::RawFd) -> io::Result<Self> {
        use std::os::fd::FromRawFd;
        // SAFETY: caller guarantees ownership transfer of a valid TUN fd.
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        Self::from_file(file)
    }

    /// Adopts an already-owned TUN `File`, switching it to non-blocking mode.
    #[allow(unsafe_code)]
    pub fn from_file(file: std::fs::File) -> io::Result<Self> {
        use std::os::fd::AsRawFd;
        set_nonblocking(file.as_raw_fd())?;
        // SAFETY: `file` is owned here and not duplicated elsewhere; the
        // AsyncFd registration lives exactly as long as the file.
        let inner = unsafe { tokio::io::unix::AsyncFd::register(file)? };
        Ok(Self { inner })
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn set_nonblocking(fd: std::os::fd::RawFd) -> io::Result<()> {
    // SAFETY: fcntl on a caller-validated fd; flags read-modify-write only.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
impl AsyncTun for FdTun {
    async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        use std::io::Read;
        loop {
            let mut guard = self.inner.readable().await?;
            match guard.try_io(|inner| inner.get_ref().read(buf)) {
                Ok(result) => return result,
                Err(_would_block) => continue,
            }
        }
    }

    async fn write_packet(&self, buf: &[u8]) -> io::Result<usize> {
        use std::io::Write;
        loop {
            let mut guard = self.inner.writable().await?;
            match guard.try_io(|inner| inner.get_ref().write(buf)) {
                Ok(result) => return result,
                Err(_would_block) => continue,
            }
        }
    }

    fn try_read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        use std::io::Read;
        self.inner.get_ref().read(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn fd_tun_round_trips_packets_over_socketpair() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        let (mut peer, mine) = UnixStream::pair().unwrap();
        use std::os::fd::IntoRawFd;
        // SAFETY: socketpair fd ownership moves into FdTun.
        #[allow(unsafe_code)]
        let tun = unsafe { FdTun::from_raw_fd(mine.into_raw_fd()) }.unwrap();
        peer.write_all(&[0x45, 0, 0, 20]).unwrap();
        let mut buf = [0u8; 64];
        let n = tun.read_packet(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &[0x45, 0, 0, 20]);
        tun.write_packet(&[0x60, 1, 2]).await.unwrap();
        let mut out = [0u8; 8];
        let n = peer.read(&mut out).unwrap();
        assert_eq!(&out[..n], &[0x60, 1, 2]);
    }

    #[test]
    fn l3_header_validation_rejects_short_ipv4_ihl() {
        assert!(!has_valid_l3_header(&[]));
        // IPv4 with IHL = 4 (< 5, invalid)
        let mut bad_ihl = [0u8; 20];
        bad_ihl[0] = 0x44;
        assert!(!has_valid_l3_header(&bad_ihl));
        // IPv4 with IHL = 6 (24 bytes) but only 20 bytes present
        let mut truncated_opts = [0u8; 20];
        truncated_opts[0] = 0x46;
        assert!(!has_valid_l3_header(&truncated_opts));
        // Valid minimal IPv4 (IHL = 5, 20 bytes)
        let mut valid_v4 = [0u8; 20];
        valid_v4[0] = 0x45;
        assert!(has_valid_l3_header(&valid_v4));
        // IPv6 truncated vs valid
        let mut short_v6 = [0u8; 39];
        short_v6[0] = 0x60;
        assert!(!has_valid_l3_header(&short_v6));
        let mut valid_v6 = [0u8; 40];
        valid_v6[0] = 0x60;
        assert!(has_valid_l3_header(&valid_v6));
    }
}
