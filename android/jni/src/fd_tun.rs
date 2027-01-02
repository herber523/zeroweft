//! TUN device adopted from the Android `VpnService` fd. Lives in the JNI
//! crate so `zeroweft-tun` keeps `#![forbid(unsafe_code)]`; the unsafe
//! surface is confined here with audited allows.

use std::io;
use zeroweft_tun::AsyncTun;

/// TUN device adopted from an externally configured file descriptor
/// (Android `VpnService` / iOS `NEPacketTunnelProvider`).
///
/// The platform owns address/route/MTU configuration; this type only does
/// L3 packet I/O. No GSO/GRO offload: packets are plain IP, one per read.
pub struct FdTun {
    inner: tokio::io::unix::AsyncFd<std::fs::File>,
}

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

