#![allow(unsafe_code)]

//! Isolated platform syscall layer for beam.
//!
//! Android shares the Linux kernel ABI, so most modules build for Linux and
//! Android alike. `netlink` stays Linux-only, and Windows builds the `windows`
//! module instead of the Linux primitive modules. Every `unsafe` block in this
//! crate must carry a safety comment that explains the invariants the caller
//! must uphold.

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "windows")))]
compile_error!(
    "beam-sys supports only Linux, Android and Windows targets; other platforms have no syscall layer"
);

#[cfg(any(target_os = "linux", target_os = "android"))]
use std::io;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::time::Duration;

/// Snapshot of Linux 6.1 / Android common 6.1 `struct tcp_info` fields.
///
/// `tcp_info` is append-only across kernel versions, so callers request the
/// 232-byte Linux 6.1 layout and parse only the bytes the kernel actually
/// returned. Fields whose bytes were not returned are zero (and
/// `delivery_rate_app_limited` is `false`); `complete` reports whether the
/// full 232-byte layout was present.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TcpInfoSnapshot {
    /// Number of bytes the kernel returned, clamped to the 232-byte layout.
    pub returned_len: usize,
    /// True when the kernel returned the full 232-byte Linux 6.1 layout.
    pub complete: bool,
    /// TCP state (`tcpi_state`, e.g. `TCP_ESTABLISHED = 1`).
    pub state: u8,
    /// Congestion-avoidance state (`tcpi_ca_state`).
    pub ca_state: u8,
    /// Send window scaling shift (`tcpi_snd_wscale`).
    pub snd_wscale: u8,
    /// Receive window scaling shift (`tcpi_rcv_wscale`).
    pub rcv_wscale: u8,
    /// Delivery-rate estimate was application-limited.
    pub delivery_rate_app_limited: bool,
    /// Send maximum segment size in bytes (`tcpi_snd_mss`).
    pub snd_mss: u32,
    /// Unacknowledged segments (`tcpi_unacked`).
    pub unacked: u32,
    /// Segments marked lost (`tcpi_lost`).
    pub lost: u32,
    /// Segments retransmitted in the current recovery (`tcpi_retrans`).
    pub retrans: u32,
    /// Total retransmissions (`tcpi_total_retrans`).
    pub total_retrans: u32,
    /// Smoothed round-trip time in microseconds (`tcpi_rtt`).
    pub rtt_us: u32,
    /// Minimum observed round-trip time in microseconds (`tcpi_min_rtt`).
    pub min_rtt_us: u32,
    /// Slow-start threshold in segments (`tcpi_snd_ssthresh`).
    pub snd_ssthresh: u32,
    /// Congestion window in segments (`tcpi_snd_cwnd`).
    pub snd_cwnd: u32,
    /// Bytes acknowledged (`tcpi_bytes_acked`).
    pub bytes_acked: u64,
    /// Bytes sent (`tcpi_bytes_sent`).
    pub bytes_sent: u64,
    /// Bytes retransmitted (`tcpi_bytes_retrans`).
    pub bytes_retrans: u64,
    /// Delivery rate in bytes per second (`tcpi_delivery_rate`).
    pub delivery_rate: u64,
    /// Pacing rate in bytes per second (`tcpi_pacing_rate`).
    pub pacing_rate: u64,
    /// Maximum pacing rate in bytes per second (`tcpi_max_pacing_rate`),
    /// with `~0` meaning unlimited.
    pub max_pacing_rate: u64,
    /// Bytes written by user space but not yet sent (`tcpi_notsent_bytes`).
    pub notsent_bytes: u32,
    /// Peer-advertised receive window after scaling (`tcpi_snd_wnd`).
    pub snd_wnd: u32,
    /// Time busy sending data in microseconds (`tcpi_busy_time`).
    pub busy_time_us: u64,
    /// Time limited by the receive window in microseconds (`tcpi_rwnd_limited`).
    pub rwnd_limited_us: u64,
    /// Time limited by the send buffer in microseconds (`tcpi_sndbuf_limited`).
    pub sndbuf_limited_us: u64,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod eventfd;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod fd;
pub mod ktls;
#[cfg(target_os = "linux")]
pub mod netlink;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod poll;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod protect;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod socket;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod splice;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod tun;
#[cfg(target_os = "windows")]
pub mod windows;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use eventfd::EventFd;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use fd::{set_cloexec, set_nonblocking};
pub use ktls::{
    KtlsCipher, KtlsError, KtlsKeys, attach_tls_ulp, install_tls13_ktls, install_tls13_ktls_keys,
    probe_ktls_support,
};
#[cfg(target_os = "linux")]
pub use netlink::NetlinkRouteWatcher;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use poll::{PollEvents, PollFd, poll};
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use protect::CachedProtect;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use socket::{
    AcceptError, bdp_cap_bytes, decode_tcp_info, get_ipv6_v6only, get_tcp_congestion, get_tcp_info,
    get_tcp_keepalive, get_tcp_keepcnt, get_tcp_max_pacing_rate, get_tcp_maxseg,
    get_tcp_notsent_lowat, get_tcp_user_timeout, get_udp_recv_buffer, get_udp_send_buffer,
    set_reuse_addr, set_socket_recv_buffer, set_socket_send_buffer, set_tcp_congestion,
    set_tcp_keepalive, set_tcp_keepcnt, set_tcp_max_pacing_rate, set_tcp_maxseg, set_tcp_nodelay,
    set_tcp_notsent_lowat, set_tcp_user_timeout, set_udp_recv_buffer, set_udp_send_buffer,
};
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use splice::{SpliceFlags, pipe, splice};
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use tun::{LinuxTun, MAX_IFNAME_LEN, validate_ifname};
#[cfg(target_os = "windows")]
pub use windows::{
    MAX_IFNAME_LEN, bind_socket_to_interface_v4, bind_socket_to_interface_v6, boottime_offset,
    get_tcp_congestion, get_tcp_info, get_tcp_max_pacing_rate, get_tcp_notsent_lowat,
    set_tcp_congestion, set_tcp_keepalive, set_tcp_keepcnt, set_tcp_max_pacing_rate,
    set_tcp_maxseg, set_tcp_nodelay, set_tcp_notsent_lowat, set_tcp_user_timeout, validate_ifname,
};

/// Trims freed heap pages back to the OS on Linux/glibc targets.
///
/// Returns `true` when glibc released memory to the kernel. On every
/// other target (Android, musl, Windows) this is a no-op returning
/// `false`: those allocators expose no safe trim entry point.
#[must_use]
pub fn trim_allocator_heap() -> bool {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        // SAFETY: `malloc_trim(0)` takes no pointers, operates only on
        // process-global glibc allocator state, and is thread-safe. A
        // `pad` of 0 asks glibc to release all completely free top-of-heap
        // pages; arenas other threads are actively using are skipped by
        // glibc itself, so no caller-held allocation is affected.
        if unsafe { libc::malloc_trim(0) } != 0 {
            return true;
        }
    }
    false
}

/// Resizes the kernel buffer of a pipe.
///
/// The kernel rounds the request up to a whole number of pages and caps it at
/// `/proc/sys/fs/pipe-max-size`. Returns the size actually granted.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn set_pipe_size(fd: RawFd, size: usize) -> io::Result<usize> {
    let size = libc::c_int::try_from(size).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "pipe size does not fit in c_int",
        )
    })?;
    if size <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "pipe size must be positive",
        ));
    }

    // SAFETY: `F_SETPIPE_SZ` consumes the integer argument by value and does
    // not dereference a user pointer. The kernel validates the descriptor and
    // the requested size, reporting invalid values as an error.
    let result = unsafe { libc::fcntl(fd, libc::F_SETPIPE_SZ, size) };
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result as usize)
    }
}

/// Queries the kernel page size via `sysconf(_SC_PAGESIZE)`, returning `None`
/// if the query fails or returns a non-positive value.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[must_use]
pub fn query_page_size() -> Option<u64> {
    // SAFETY: `sysconf(_SC_PAGESIZE)` takes no pointer arguments and returns
    // the page size or -1 on error.
    let value = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    (value > 0).then_some(value as u64)
}

/// Returns the kernel page size used by pipe and splice accounting, falling
/// back to 4 KiB if `sysconf(_SC_PAGESIZE)` fails.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[must_use]
pub fn page_size() -> u64 {
    query_page_size().unwrap_or(4096)
}

/// Reads the per-user soft limit on pipe pages.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[must_use]
pub fn pipe_user_pages_soft() -> Option<u64> {
    std::fs::read_to_string("/proc/sys/fs/pipe-user-pages-soft")
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// Reads the host TCP listen backlog ceiling (`net.core.somaxconn`).
#[cfg(any(target_os = "linux", target_os = "android"))]
#[must_use]
pub fn tcp_somaxconn() -> Option<u32> {
    let raw = std::fs::read_to_string("/proc/sys/net/core/somaxconn").ok()?;
    parse_positive_u32(&raw)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn parse_positive_u32(raw: &str) -> Option<u32> {
    raw.trim().parse::<u32>().ok().filter(|&value| value > 0)
}

/// Returns the soft `RLIMIT_NOFILE` limit. `None` means unlimited.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn open_file_limit() -> io::Result<Option<u64>> {
    let mut limit = std::mem::MaybeUninit::<libc::rlimit>::uninit();
    // SAFETY: `getrlimit` initializes the provided `rlimit` structure on
    // success. The pointer is valid for the duration of the call and the
    // kernel writes at most one structure.
    let result = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr()) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `getrlimit` returned success, so it initialized the structure.
    let limit = unsafe { limit.assume_init() };
    Ok((limit.rlim_cur != libc::RLIM_INFINITY).then_some(limit.rlim_cur))
}

/// Duplicates a descriptor with close-on-exec set.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn try_clone_fd(fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: `F_DUPFD_CLOEXEC` only reads the integer descriptor and returns a
    // new descriptor owned by the caller. It does not dereference a pointer.
    let result = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `result` is a newly duplicated descriptor owned by this call.
    Ok(unsafe { OwnedFd::from_raw_fd(result) })
}

/// Shuts down the write half of a connected socket.
///
/// The read half stays usable, which is what a relay needs after its source
/// reaches EOF. `ENOTCONN` is treated as success because a socket whose peer is
/// already gone has nothing left to shut down.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn shutdown_write(fd: RawFd) -> io::Result<()> {
    // SAFETY: `shutdown` only reads the descriptor and the `how` argument. The
    // kernel validates the descriptor; no user pointer is dereferenced and
    // nothing is retained after the call.
    let result = unsafe { libc::shutdown(fd, libc::SHUT_WR) };
    if result == -1 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENOTCONN) {
            return Ok(());
        }
        return Err(error);
    }
    Ok(())
}

/// Returns the cumulative time the system has spent suspended, computed as
/// `CLOCK_BOOTTIME - CLOCK_MONOTONIC` (saturating at zero).
///
/// Both clocks are monotonic and unaffected by NTP or wall-clock jumps, so
/// their difference advances only across system suspend/resume transitions.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn boottime_offset() -> io::Result<Duration> {
    let boottime = read_clock(libc::CLOCK_BOOTTIME)?;
    let monotonic = read_clock(libc::CLOCK_MONOTONIC)?;
    Ok(boottime.saturating_sub(monotonic))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_clock(clock_id: libc::clockid_t) -> io::Result<Duration> {
    let mut ts = std::mem::MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: `clock_gettime` initializes `ts` on success and does not retain
    // the pointer beyond the syscall.
    let result = unsafe { libc::clock_gettime(clock_id, ts.as_mut_ptr()) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `clock_gettime` returned 0, so `ts` is fully initialized.
    let ts = unsafe { ts.assume_init() };
    let secs = u64::try_from(ts.tv_sec).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "clock_gettime returned negative seconds",
        )
    })?;
    let nanos = u32::try_from(ts.tv_nsec)
        .ok()
        .filter(|&n| n < 1_000_000_000)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "clock_gettime returned out-of-range nanoseconds",
            )
        })?;
    Ok(Duration::new(secs, nanos))
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;

    #[test]
    fn trim_allocator_heap_links_and_runs_without_panicking() {
        // One call only proves the symbol links and the call is safe to
        // make; whether glibc had free pages to release is host-dependent.
        let _ = trim_allocator_heap();
    }

    #[test]
    fn try_clone_fd_returns_distinct_cloexec_fd_and_keeps_original_usable() {
        let (read_end, write_end) = pipe().unwrap();
        let orig_fd = write_end.as_raw_fd();
        let cloned = try_clone_fd(orig_fd).unwrap();
        let cloned_fd = cloned.as_raw_fd();

        assert_ne!(cloned_fd, orig_fd, "clone must be a distinct descriptor");

        // SAFETY: `F_GETFD` takes no pointer argument and queries descriptor
        // flags on the live owned `cloned_fd`.
        let flags = unsafe { libc::fcntl(cloned_fd, libc::F_GETFD) };
        assert_ne!(flags, -1, "F_GETFD failed: {}", io::Error::last_os_error());
        assert_ne!(
            flags & libc::FD_CLOEXEC,
            0,
            "cloned descriptor must have FD_CLOEXEC set"
        );

        // Dropping the clone must not close or invalidate the original.
        drop(cloned);
        let mut writer = File::from(write_end);
        writer.write_all(b"still open").unwrap();
        drop(writer);

        let mut reader = File::from(read_end);
        let mut received = Vec::new();
        reader.read_to_end(&mut received).unwrap();
        assert_eq!(received, b"still open");
    }

    #[test]
    fn try_clone_fd_stays_usable_after_original_is_dropped() {
        let (read_end, write_end) = pipe().unwrap();
        let cloned = try_clone_fd(write_end.as_raw_fd()).unwrap();

        // Dropping the original must not close or invalidate the clone.
        drop(write_end);
        let mut writer = File::from(cloned);
        writer.write_all(b"clone alive").unwrap();
        drop(writer);

        let mut reader = File::from(read_end);
        let mut received = Vec::new();
        reader.read_to_end(&mut received).unwrap();
        assert_eq!(received, b"clone alive");
    }

    #[test]
    fn try_clone_fd_rejects_invalid_descriptor() {
        let error = try_clone_fd(-1).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EBADF));
    }

    #[test]
    fn shutdown_write_treats_unconnected_socket_as_success() {
        // An unconnected TCP socket causes `shutdown(2)` to return ENOTCONN.
        // SAFETY: `socket` takes no pointers and returns a new fd or -1.
        let raw_fd =
            unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        assert!(
            raw_fd >= 0,
            "socket creation failed: {}",
            io::Error::last_os_error()
        );
        // SAFETY: `raw_fd` was just returned by `socket` and is uniquely owned.
        let sock = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        shutdown_write(sock.as_raw_fd()).expect("ENOTCONN must be treated as success");
    }

    #[test]
    fn shutdown_write_treats_disconnected_tcp_socket_as_success() {
        use std::net::{Ipv4Addr, TcpListener, TcpStream};

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(address).unwrap();
        let (server, _) = listener.accept().unwrap();

        // Force an immediate RST on close so the client socket transitions to
        // a disconnected state where `shutdown(SHUT_WR)` returns ENOTCONN.
        let linger = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        // SAFETY: `linger` is a live `libc::linger` value and its exact byte
        // size is passed to `setsockopt` for `SO_LINGER`.
        let set = unsafe {
            libc::setsockopt(
                server.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                (&raw const linger).cast::<libc::c_void>(),
                std::mem::size_of::<libc::linger>() as libc::socklen_t,
            )
        };
        assert_eq!(set, 0, "SO_LINGER failed: {}", io::Error::last_os_error());
        drop(server);

        // Observe the reset so the kernel marks the client socket disconnected.
        let mut byte = [0_u8; 1];
        let _ = client.read(&mut byte);

        shutdown_write(client.as_raw_fd())
            .expect("disconnected TCP socket must be treated as success");
    }

    #[test]
    fn shutdown_write_propagates_invalid_descriptor_error() {
        let error = shutdown_write(-1).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EBADF));
    }

    #[test]
    fn set_pipe_size_resizes_and_reports_effective_capacity() {
        let (_read_end, write_end) = pipe().unwrap();
        let fd = write_end.as_raw_fd();
        let page = usize::try_from(page_size()).unwrap_or(4096);
        let pipe_max = std::fs::read_to_string("/proc/sys/fs/pipe-max-size")
            .ok()
            .and_then(|raw| raw.trim().parse::<usize>().ok());
        // Request two pages (or one page if the host cap is smaller) so the
        // resize stays well within ordinary unprivileged limits.
        let requested = match pipe_max {
            Some(max) if max < page.saturating_mul(2) => page.min(max).max(1),
            _ => page.saturating_mul(2),
        };
        let required = std::env::var_os("BEAM_REQUIRE_PIPE_RESIZE_TEST").is_some();

        match set_pipe_size(fd, requested) {
            Ok(actual) => {
                assert!(
                    actual >= requested,
                    "granted pipe size {actual} must be at least requested {requested}"
                );
            }
            Err(error)
                if !required
                    && matches!(error.raw_os_error(), Some(libc::EPERM | libc::ENOMEM)) =>
            {
                // Host pipe limits prevented resizing on an unprivileged host;
                // eligible runners set BEAM_REQUIRE_PIPE_RESIZE_TEST=1.
            }
            Err(error) => {
                panic!("set_pipe_size({requested}) failed unexpectedly: {error}");
            }
        }
    }

    #[test]
    fn parse_positive_u32_validates_sysctl_values() {
        assert_eq!(parse_positive_u32("4096\n"), Some(4096));
        assert_eq!(parse_positive_u32("0\n"), None);
        assert_eq!(parse_positive_u32("-1\n"), None);
        assert_eq!(parse_positive_u32("not-a-number"), None);
    }

    #[test]
    fn boottime_offset_succeeds_and_is_stable() {
        let first = boottime_offset().unwrap();
        let second = boottime_offset().unwrap();
        let diff = first.abs_diff(second);
        assert!(
            diff < Duration::from_secs(1),
            "back-to-back boottime_offset calls diverged by {diff:?}"
        );
    }
}
