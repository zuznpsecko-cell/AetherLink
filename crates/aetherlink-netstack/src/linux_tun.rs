//! Linux `/dev/net/tun` L3 packet-atomic adapter (`IFF_TUN | IFF_NO_PI`).
//!
//! Each `read(2)` on `/dev/net/tun` yields at most one complete L3 packet and
//! each `write(2)` injects exactly one complete L3 packet into the kernel
//! network stack (unlike a stream socket, partial writes would inject truncated
//! packets, so `send_packet` always writes the full datagram in one syscall).

use std::io;
use std::time::{Duration, Instant};

use crate::tun::TunPackets;
use crate::{NetstackError, Result};

const MAX_PACKET: usize = 65_535;
const SEND_WAIT: Duration = Duration::from_secs(1);

/// OS seam for packet-atomic TUN descriptor I/O so L0 tests can exercise
/// framing, `WouldBlock`/`Interrupted` recovery, and teardown without root.
pub trait TunFdOps: Send {
    fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize>;
    fn write_packet(&mut self, buf: &[u8]) -> io::Result<usize>;
    fn wait_writable(&mut self, timeout: Duration) -> io::Result<()>;
    fn close(&mut self);
}

/// Non-blocking packet-atomic TUN wrapper over a [`TunFdOps`] backend.
pub struct LinuxTun<F: TunFdOps = DefaultTunFd> {
    ops: F,
    closed: bool,
    scratch: Vec<u8>,
}

#[cfg(target_os = "linux")]
pub type DefaultTunFd = RealLinuxTunFd;

#[cfg(not(target_os = "linux"))]
pub type DefaultTunFd = UnsupportedTunFd;

/// Placeholder backend on non-Linux hosts so generic defaults type-check.
#[cfg(not(target_os = "linux"))]
pub struct UnsupportedTunFd;

#[cfg(not(target_os = "linux"))]
impl TunFdOps for UnsupportedTunFd {
    fn read_packet(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Linux /dev/net/tun is not available on this OS",
        ))
    }

    fn write_packet(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Linux /dev/net/tun is not available on this OS",
        ))
    }

    fn wait_writable(&mut self, _timeout: Duration) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Linux /dev/net/tun is not available on this OS",
        ))
    }

    fn close(&mut self) {}
}

impl<F: TunFdOps> LinuxTun<F> {
    /// Wrap an already-configured non-blocking TUN backend.
    pub fn with_ops(ops: F) -> Self {
        Self {
            ops,
            closed: false,
            scratch: vec![0u8; MAX_PACKET],
        }
    }

    /// Explicitly close the underlying TUN descriptor (idempotent).
    pub fn close_now(&mut self) {
        if !self.closed {
            self.closed = true;
            self.ops.close();
        }
    }
}

impl<F: TunFdOps> Drop for LinuxTun<F> {
    fn drop(&mut self) {
        self.close_now();
    }
}

impl<F: TunFdOps> TunPackets for LinuxTun<F> {
    fn try_recv(&mut self) -> Result<Option<Vec<u8>>> {
        if self.closed {
            return Err(NetstackError::TunError("tun closed".to_string()));
        }
        loop {
            match self.ops.read_packet(&mut self.scratch) {
                Ok(0) => {
                    return Err(NetstackError::TunError(
                        "tun descriptor closed (EOF)".to_string(),
                    ));
                }
                Ok(n) if n < 20 => {
                    return Err(NetstackError::InvalidPacket(format!(
                        "short tun packet: {n}B"
                    )));
                }
                Ok(n) => {
                    let ver = self.scratch[0] >> 4;
                    if ver == 4 {
                        let declared =
                            u16::from_be_bytes([self.scratch[2], self.scratch[3]]) as usize;
                        if !(20..=n).contains(&declared) {
                            return Err(NetstackError::InvalidPacket(format!(
                                "ipv4 total_len {declared} invalid for {n}B tun read"
                            )));
                        }
                    }
                    return Ok(Some(self.scratch[..n].to_vec()));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                Err(e) => return Err(NetstackError::TunError(format!("tun recv: {e}"))),
            }
        }
    }

    fn send_packet(&mut self, pkt: &[u8]) -> Result<()> {
        if self.closed {
            return Err(NetstackError::TunError("tun closed".to_string()));
        }
        if pkt.is_empty() {
            return Ok(());
        }
        let deadline = Instant::now() + SEND_WAIT;
        loop {
            match self.ops.write_packet(pkt) {
                Ok(n) if n == pkt.len() => return Ok(()),
                Ok(n) => {
                    return Err(NetstackError::TunError(format!(
                        "partial tun write: {n}/{}B",
                        pkt.len()
                    )));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(NetstackError::TunError(
                            "tun send stalled (tx queue full)".to_string(),
                        ));
                    }
                    self.ops
                        .wait_writable(deadline - now)
                        .map_err(|w| NetstackError::TunError(format!("tun poll: {w}")))?;
                }
                Err(e) => return Err(NetstackError::TunError(format!("tun send: {e}"))),
            }
        }
    }
}

#[cfg(target_os = "linux")]
const IFF_TUN: libc::c_short = 0x0001;
#[cfg(target_os = "linux")]
const IFF_NO_PI: libc::c_short = 0x1000;
#[cfg(target_os = "linux")]
const TUNSETIFF: libc::Ioctl = 0x4004_54ca;

#[cfg(target_os = "linux")]
#[repr(C)]
struct IfReq {
    ifr_name: [libc::c_char; libc::IFNAMSIZ],
    ifr_flags: libc::c_short,
    _pad: [u8; 24],
}

/// Real `/dev/net/tun` file descriptor backend on Linux.
#[cfg(target_os = "linux")]
pub struct RealLinuxTunFd {
    fd: libc::c_int,
}

#[cfg(target_os = "linux")]
impl RealLinuxTunFd {
    /// Open `/dev/net/tun`, attach transient L3 device `name` (`IFF_TUN | IFF_NO_PI`),
    /// and switch the descriptor to `O_NONBLOCK`.
    pub fn open(name: &str) -> Result<Self> {
        if name.is_empty() || name.len() >= libc::IFNAMSIZ || name.contains('\0') {
            return Err(NetstackError::TunError(format!(
                "invalid Linux TUN interface name '{name}' (must be 1..{} ASCII bytes)",
                libc::IFNAMSIZ - 1
            )));
        }

        // SAFETY: static NUL-terminated path "/dev/net/tun\0".
        let fd = unsafe {
            libc::open(
                b"/dev/net/tun\0".as_ptr().cast::<libc::c_char>(),
                libc::O_RDWR | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let err = io::Error::last_os_error();
            return Err(NetstackError::TunError(format!(
                "open /dev/net/tun for '{name}' needs root or CAP_NET_ADMIN privilege: {err}"
            )));
        }

        let mut ifr = IfReq {
            ifr_name: [0; libc::IFNAMSIZ],
            ifr_flags: IFF_TUN | IFF_NO_PI,
            _pad: [0; 24],
        };
        for (dst, &src) in ifr.ifr_name.iter_mut().zip(name.as_bytes()) {
            *dst = src as libc::c_char;
        }

        // SAFETY: `fd` is a valid `/dev/net/tun` descriptor and `ifr` matches
        // the kernel `struct ifreq` layout (`IFNAMSIZ` name + `short` flags).
        let rc = unsafe { libc::ioctl(fd, TUNSETIFF, &mut ifr) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            // SAFETY: `fd` was just opened above and will not be used again.
            unsafe {
                libc::close(fd);
            }
            return Err(NetstackError::TunError(format!(
                "TUNSETIFF '{name}' needs root or CAP_NET_ADMIN privilege: {err}"
            )));
        }

        // SAFETY: `fd` is owned exclusively here.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            let err = io::Error::last_os_error();
            unsafe {
                libc::close(fd);
            }
            return Err(NetstackError::TunError(format!(
                "fcntl O_NONBLOCK on '{name}': {err}"
            )));
        }

        Ok(Self { fd })
    }
}

#[cfg(target_os = "linux")]
impl TunFdOps for RealLinuxTunFd {
    fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // SAFETY: `buf` is valid writable memory for `buf.len()` bytes.
        let n = unsafe { libc::read(self.fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    fn write_packet(&mut self, buf: &[u8]) -> io::Result<usize> {
        // SAFETY: `buf` is valid readable memory for `buf.len()` bytes.
        let n = unsafe { libc::write(self.fd, buf.as_ptr().cast(), buf.len()) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    fn wait_writable(&mut self, timeout: Duration) -> io::Result<()> {
        let mut pfd = libc::pollfd {
            fd: self.fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let ms = timeout.as_millis().min(i32::MAX as u128) as libc::c_int;
        // SAFETY: single stack `pollfd`.
        let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                return Ok(());
            }
            return Err(err);
        }
        if rc == 0 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "tun not writable before deadline",
            ));
        }
        Ok(())
    }

    fn close(&mut self) {
        if self.fd >= 0 {
            // SAFETY: `close` sets `fd = -1` so the descriptor is closed at most once.
            unsafe {
                libc::close(self.fd);
            }
            self.fd = -1;
        }
    }
}

/// Resolve a Linux network interface name to its kernel `ifindex`.
#[cfg(target_os = "linux")]
pub fn nametoindex(name: &str) -> Result<u32> {
    let cname = std::ffi::CString::new(name)
        .map_err(|_| NetstackError::TunError(format!("NUL in interface name '{name}'")))?;
    // SAFETY: `cname` is NUL-terminated.
    let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if idx == 0 {
        let err = io::Error::last_os_error();
        Err(NetstackError::TunError(format!(
            "if_nametoindex '{name}': {err}"
        )))
    } else {
        Ok(idx)
    }
}
