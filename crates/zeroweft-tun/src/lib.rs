#![forbid(unsafe_code)]

//! Async L3 TUN interface abstraction for `zeroweft`.
//!
//! Provides the [`AsyncTun`] trait implemented for both real `tun-rs` devices
//! ([`RealTun`]) and an in-memory channel-backed [`MockTun`] for rootless tests.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use tokio::sync::{mpsc, Mutex};
use tun_rs::{AsyncDevice, DeviceBuilder};

/// Default tunnel MTU (matches IPv6 minimum MTU to avoid outer fragmentation).
pub const DEFAULT_MTU: u16 = 1280;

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
}

/// Real OS TUN interface backed by `tun-rs`.
pub struct RealTun {
    device: AsyncDevice,
}

impl RealTun {
    /// Creates and configures a new async TUN interface using `tun-rs`.
    ///
    /// When both IPv4 and IPv6 addresses are configured and the host OS rejects
    /// IPv6 address assignment (e.g., IPv6 disabled), falls back cleanly to IPv4-only.
    pub fn create(config: &TunConfig) -> io::Result<Self> {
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

    fn build_device(config: &TunConfig, include_ipv6: bool) -> io::Result<AsyncDevice> {
        let mut builder = DeviceBuilder::new().mtu(config.mtu);
        if let Some(ref name) = config.name {
            builder = builder.name(name);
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
}

impl AsyncTun for RealTun {
    async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.device.recv(buf).await
    }

    async fn write_packet(&self, buf: &[u8]) -> io::Result<usize> {
        self.device.send(buf).await
    }

    fn try_read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.device.try_recv(buf)
    }
}

/// Channel-backed in-memory TUN device for rootless integration testing.
pub struct MockTun {
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    tx: mpsc::Sender<Vec<u8>>,
}

/// Test-side handle paired with a [`MockTun`].
pub struct MockTunHandle {
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<Vec<u8>>,
}

impl MockTun {
    /// Creates a connected `(MockTun, MockTunHandle)` pair with the given queue capacity.
    pub fn pair(capacity: usize) -> (Self, MockTunHandle) {
        let (in_tx, in_rx) = mpsc::channel(capacity);
        let (out_tx, out_rx) = mpsc::channel(capacity);
        (
            Self {
                rx: Mutex::new(in_rx),
                tx: out_tx,
            },
            MockTunHandle {
                tx: in_tx,
                rx: out_rx,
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

    /// Receives an inbound L3 packet written by the tunnel into the TUN device.
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        self.rx.recv().await
    }
}

impl AsyncTun for MockTun {
    async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut rx = self.rx.lock().await;
        let pkt = rx
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "mock tun closed"))?;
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
