//! Socket option helpers.

use std::io;
use std::mem::size_of;
use std::os::fd::RawFd;
use std::time::Duration;

use crate::TcpInfoSnapshot;

/// Byte length of the Linux 6.1 / Android common 6.1 `struct tcp_info`.
const TCP_INFO_V61_LEN: usize = 232;
/// Longest congestion-control algorithm name, excluding its NUL terminator.
const TCP_CA_NAME_MAX: usize = 15;
/// `SO_MAX_PACING_RATE` is not exported by libc 0.2.191 for Android.
const SO_MAX_PACING_RATE: libc::c_int = 47;
/// `TCP_FASTOPEN_CONNECT` is 30 on Linux since 4.11; keep the value local so
/// every supported libc version agrees.
const TCP_FASTOPEN_CONNECT: libc::c_int = 30;

const _: () = {
    assert!(libc::TCP_INFO == 11);
    assert!(libc::TCP_QUICKACK == 12);
    assert!(libc::TCP_CONGESTION == 13);
    assert!(libc::TCP_USER_TIMEOUT == 18);
    assert!(libc::TCP_FASTOPEN == 23);
    assert!(libc::TCP_NOTSENT_LOWAT == 25);
    assert!(TCP_FASTOPEN_CONNECT == 30);
    assert!(SO_MAX_PACING_RATE == 47);
};

/// Linux 6.1 / Android common 6.1 `struct tcp_info` layout.
///
/// Used only for compile-time layout assertions; parsing goes through checked
/// byte-slice helpers so a shorter kernel response or a different host layout
/// cannot cause an out-of-bounds read or unaligned access.
#[repr(C)]
#[allow(dead_code)]
struct RawTcpInfoV61 {
    tcpi_state: u8,
    tcpi_ca_state: u8,
    tcpi_retransmits: u8,
    tcpi_probes: u8,
    tcpi_backoff: u8,
    tcpi_options: u8,
    tcpi_wscale: u8,
    tcpi_delivery_rate_flags: u8,
    tcpi_rto: u32,
    tcpi_ato: u32,
    tcpi_snd_mss: u32,
    tcpi_rcv_mss: u32,
    tcpi_unacked: u32,
    tcpi_sacked: u32,
    tcpi_lost: u32,
    tcpi_retrans: u32,
    tcpi_fackets: u32,
    tcpi_last_data_sent: u32,
    tcpi_last_ack_sent: u32,
    tcpi_last_data_recv: u32,
    tcpi_last_ack_recv: u32,
    tcpi_pmtu: u32,
    tcpi_rcv_ssthresh: u32,
    tcpi_rtt: u32,
    tcpi_rttvar: u32,
    tcpi_snd_ssthresh: u32,
    tcpi_snd_cwnd: u32,
    tcpi_advmss: u32,
    tcpi_reordering: u32,
    tcpi_rcv_rtt: u32,
    tcpi_rcv_space: u32,
    tcpi_total_retrans: u32,
    tcpi_pacing_rate: u64,
    tcpi_max_pacing_rate: u64,
    tcpi_bytes_acked: u64,
    tcpi_bytes_received: u64,
    tcpi_segs_out: u32,
    tcpi_segs_in: u32,
    tcpi_notsent_bytes: u32,
    tcpi_min_rtt: u32,
    tcpi_data_segs_in: u32,
    tcpi_data_segs_out: u32,
    tcpi_delivery_rate: u64,
    tcpi_busy_time: u64,
    tcpi_rwnd_limited: u64,
    tcpi_sndbuf_limited: u64,
    tcpi_delivered: u32,
    tcpi_delivered_ce: u32,
    tcpi_bytes_sent: u64,
    tcpi_bytes_retrans: u64,
    tcpi_dsack_dups: u32,
    tcpi_reord_seen: u32,
    tcpi_rcv_ooopack: u32,
    tcpi_snd_wnd: u32,
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<RawTcpInfoV61>() == TCP_INFO_V61_LEN);
    assert!(offset_of!(RawTcpInfoV61, tcpi_unacked) == 24);
    assert!(offset_of!(RawTcpInfoV61, tcpi_lost) == 32);
    assert!(offset_of!(RawTcpInfoV61, tcpi_retrans) == 36);
    assert!(offset_of!(RawTcpInfoV61, tcpi_rtt) == 68);
    assert!(offset_of!(RawTcpInfoV61, tcpi_snd_ssthresh) == 76);
    assert!(offset_of!(RawTcpInfoV61, tcpi_snd_cwnd) == 80);
    assert!(offset_of!(RawTcpInfoV61, tcpi_total_retrans) == 100);
    assert!(offset_of!(RawTcpInfoV61, tcpi_pacing_rate) == 104);
    assert!(offset_of!(RawTcpInfoV61, tcpi_max_pacing_rate) == 112);
    assert!(offset_of!(RawTcpInfoV61, tcpi_bytes_acked) == 120);
    assert!(offset_of!(RawTcpInfoV61, tcpi_notsent_bytes) == 144);
    assert!(offset_of!(RawTcpInfoV61, tcpi_min_rtt) == 148);
    assert!(offset_of!(RawTcpInfoV61, tcpi_delivery_rate) == 160);
    assert!(offset_of!(RawTcpInfoV61, tcpi_busy_time) == 168);
    assert!(offset_of!(RawTcpInfoV61, tcpi_rwnd_limited) == 176);
    assert!(offset_of!(RawTcpInfoV61, tcpi_sndbuf_limited) == 184);
    assert!(offset_of!(RawTcpInfoV61, tcpi_bytes_sent) == 200);
    assert!(offset_of!(RawTcpInfoV61, tcpi_bytes_retrans) == 208);
    assert!(offset_of!(RawTcpInfoV61, tcpi_snd_wnd) == 228);
};

/// Classifies a listener `accept` error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcceptError {
    /// The process or the system is short of a resource (`EMFILE`, `ENFILE`,
    /// `ENOBUFS`, `ENOMEM`). A retry cannot succeed until something is freed.
    ResourceShortage,
    /// The failure applies to one connection (`ECONNABORTED`) or the call was
    /// interrupted. The listener is still usable.
    Transient,
}

impl AcceptError {
    /// Classifies an `accept` error.
    #[must_use]
    pub fn classify(error: &io::Error) -> Self {
        match error.raw_os_error() {
            Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM) => {
                Self::ResourceShortage
            }
            _ => Self::Transient,
        }
    }

    /// Returns a stable label for logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ResourceShortage => "resource_shortage",
            Self::Transient => "transient",
        }
    }
}

/// Enables `TCP_NODELAY` on `fd`.
pub fn set_tcp_nodelay(fd: RawFd) -> io::Result<()> {
    setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1)
}

/// Enables `TCP_FASTOPEN` on a listening socket with a pending-SYN queue of at
/// least one.
///
/// `qlen` is clamped to `>= 1` before the kernel sees it; the kernel may clamp
/// it further. Best-effort: a kernel or sandbox without Fast Open returns an
/// I/O error and the caller continues with normal accept behavior.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn set_tcp_fastopen(fd: RawFd, qlen: i32) -> io::Result<()> {
    setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_FASTOPEN, qlen.max(1))
}

/// Enables asynchronous Fast Open (`TCP_FASTOPEN_CONNECT`) on an active TCP
/// socket.
///
/// With a cached Fast Open cookie, `connect` returns immediately and the SYN
/// is deferred until the first write; without a cookie or without kernel
/// support, the connection behaves like normal TCP (or reports the unsupported
/// option as an I/O error). Call before `connect`.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn set_tcp_fastopen_connect(fd: RawFd, enable: bool) -> io::Result<()> {
    let value = libc::c_int::from(u8::from(enable));
    setsockopt_int(fd, libc::IPPROTO_TCP, TCP_FASTOPEN_CONNECT, value)
}

/// Enables or disables `TCP_QUICKACK` on `fd`.
///
/// Quick ACK is not a sticky option: setting it switches the next ACK to
/// immediate, and the kernel can later return to delayed ACKs on its own.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn set_tcp_quickack(fd: RawFd, enable: bool) -> io::Result<()> {
    let value = libc::c_int::from(u8::from(enable));
    setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_QUICKACK, value)
}

/// Unsupported-platform stub: `TCP_FASTOPEN` is Linux/Android-only.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn set_tcp_fastopen(_fd: RawFd, _qlen: i32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP_FASTOPEN is only supported on Linux and Android",
    ))
}

/// Unsupported-platform stub: `TCP_FASTOPEN_CONNECT` is Linux/Android-only.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn set_tcp_fastopen_connect(_fd: RawFd, _enable: bool) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP_FASTOPEN_CONNECT is only supported on Linux and Android",
    ))
}

/// Unsupported-platform stub: `TCP_QUICKACK` is Linux/Android-only.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn set_tcp_quickack(_fd: RawFd, _enable: bool) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP_QUICKACK is only supported on Linux and Android",
    ))
}

/// Enables TCP keepalive on `fd` with the given idle time and probe interval.
///
/// Both durations are in whole seconds. Durations that do not fit in a
/// `c_int` are rejected before any socket option is changed. Timing options
/// are applied before activation, so an error leaves keepalive disabled.
pub fn set_tcp_keepalive(fd: RawFd, idle: Duration, interval: Duration) -> io::Result<()> {
    let idle = duration_secs(idle, "keepalive idle")?;
    let interval = duration_secs(interval, "keepalive interval")?;

    setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, idle)?;
    setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, interval)?;
    setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1)
}

/// Sets `TCP_KEEPCNT`, the number of unanswered keepalive probes after which
/// the kernel drops the connection.
///
/// The count is applied only as a tuning hint: keepalive stays disabled until
/// [`set_tcp_keepalive`] enables `SO_KEEPALIVE`. A zero count is rejected.
pub fn set_tcp_keepcnt(fd: RawFd, count: u32) -> io::Result<()> {
    let count = libc::c_int::try_from(count).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP keepalive count does not fit in c_int",
        )
    })?;
    if count <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP keepalive count must be positive",
        ));
    }
    setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT, count)
}

/// Returns whether `SO_KEEPALIVE` is currently enabled on `fd`.
pub fn get_tcp_keepalive(fd: RawFd) -> io::Result<bool> {
    Ok(getsockopt_int(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE)? != 0)
}

/// Returns the current `TCP_KEEPCNT` value for `fd`.
pub fn get_tcp_keepcnt(fd: RawFd) -> io::Result<u32> {
    let value = getsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT)?;
    u32::try_from(value).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "kernel returned a negative TCP keepalive count",
        )
    })
}

/// Sets `TCP_USER_TIMEOUT` on `fd`.
///
/// The timeout is expressed in milliseconds as a positive `c_int`. Zero
/// (sub-millisecond) durations and values that overflow `c_int` are rejected
/// before any socket option is changed.
pub fn set_tcp_user_timeout(fd: RawFd, timeout: Duration) -> io::Result<()> {
    let millis = duration_millis(timeout, "TCP user timeout")?;
    setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT, millis)
}

/// Returns the current `TCP_USER_TIMEOUT` value for `fd`.
pub fn get_tcp_user_timeout(fd: RawFd) -> io::Result<Duration> {
    let value = getsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT)?;
    u64::try_from(value)
        .map(Duration::from_millis)
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "kernel returned a negative TCP user timeout",
            )
        })
}

fn decode_u8(bytes: &[u8], offset: usize) -> u8 {
    bytes.get(offset).copied().unwrap_or(0)
}

fn decode_u32(bytes: &[u8], offset: usize) -> u32 {
    let Some(end) = offset.checked_add(4) else {
        return 0;
    };
    let Some([b0, b1, b2, b3]) = bytes.get(offset..end) else {
        return 0;
    };
    u32::from_ne_bytes([*b0, *b1, *b2, *b3])
}

fn decode_u64(bytes: &[u8], offset: usize) -> u64 {
    let Some(end) = offset.checked_add(8) else {
        return 0;
    };
    let Some([b0, b1, b2, b3, b4, b5, b6, b7]) = bytes.get(offset..end) else {
        return 0;
    };
    u64::from_ne_bytes([*b0, *b1, *b2, *b3, *b4, *b5, *b6, *b7])
}

/// Decodes the bytes returned by `getsockopt(TCP_INFO)` using the Linux 6.1
/// layout.
///
/// Only bytes present in `bytes` (up to the 232-byte layout) are parsed;
/// fields whose bytes are missing stay zero and `complete` is false. No
/// out-of-bounds access or unaligned dereference is performed.
#[must_use]
pub fn decode_tcp_info(bytes: &[u8]) -> TcpInfoSnapshot {
    let returned_len = bytes.len().min(TCP_INFO_V61_LEN);
    let Some(bytes) = bytes.get(..returned_len) else {
        return TcpInfoSnapshot::default();
    };
    let wscale = decode_u8(bytes, 6);
    let flags = decode_u8(bytes, 7);
    TcpInfoSnapshot {
        returned_len,
        complete: returned_len >= TCP_INFO_V61_LEN,
        state: decode_u8(bytes, 0),
        ca_state: decode_u8(bytes, 1),
        snd_wscale: wscale & 0x0f,
        rcv_wscale: (wscale >> 4) & 0x0f,
        delivery_rate_app_limited: (flags & 0x01) != 0,
        snd_mss: decode_u32(bytes, 16),
        unacked: decode_u32(bytes, 24),
        lost: decode_u32(bytes, 32),
        retrans: decode_u32(bytes, 36),
        total_retrans: decode_u32(bytes, 100),
        rtt_us: decode_u32(bytes, 68),
        min_rtt_us: decode_u32(bytes, 148),
        snd_ssthresh: decode_u32(bytes, 76),
        snd_cwnd: decode_u32(bytes, 80),
        bytes_acked: decode_u64(bytes, 120),
        bytes_sent: decode_u64(bytes, 200),
        bytes_retrans: decode_u64(bytes, 208),
        delivery_rate: decode_u64(bytes, 160),
        pacing_rate: decode_u64(bytes, 104),
        max_pacing_rate: decode_u64(bytes, 112),
        notsent_bytes: decode_u32(bytes, 144),
        snd_wnd: decode_u32(bytes, 228),
        busy_time_us: decode_u64(bytes, 168),
        rwnd_limited_us: decode_u64(bytes, 176),
        sndbuf_limited_us: decode_u64(bytes, 184),
    }
}

/// Computes an adaptive socket buffer cap of 1.25 times the BDP in bytes.
///
/// The BDP uses `min_rtt_us` when it is nonzero and falls back to `rtt_us`
/// otherwise. Throughput is in bytes per second. Arithmetic saturates; a zero
/// RTT or zero throughput returns zero.
#[must_use]
pub fn bdp_cap_bytes(min_rtt_us: u32, rtt_us: u32, bytes_per_second: u64) -> u64 {
    let rtt_us = if min_rtt_us > 0 { min_rtt_us } else { rtt_us };
    if rtt_us == 0 || bytes_per_second == 0 {
        return 0;
    }
    let bdp = u128::from(bytes_per_second).saturating_mul(u128::from(rtt_us)) / 1_000_000;
    let target = bdp.saturating_mul(5) / 4;
    u64::try_from(target).unwrap_or(u64::MAX)
}

/// Reads a `TCP_INFO` snapshot for `fd` using the Linux 6.1 232-byte layout.
///
/// The kernel may return fewer bytes on older kernels or append fields on
/// newer ones; the returned length is clamped to the 232-byte request and
/// `complete` reports whether the full layout was present.
pub fn get_tcp_info(fd: RawFd) -> io::Result<TcpInfoSnapshot> {
    let mut buffer = [0u8; TCP_INFO_V61_LEN];
    let mut length = TCP_INFO_V61_LEN as libc::socklen_t;

    // SAFETY: `buffer` is a live stack array of exactly `TCP_INFO_V61_LEN`
    // bytes and `length` describes its size. `getsockopt` writes at most
    // `length` bytes into `buffer`, updates `length` with the bytes written,
    // and retains no pointer after the call. The kernel validates the
    // descriptor and option name.
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&raw mut buffer).cast::<libc::c_void>(),
            &mut length,
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    let returned_len = usize::try_from(length)
        .unwrap_or(buffer.len())
        .min(buffer.len());
    let bytes = buffer.get(..returned_len).unwrap_or(&[]);
    Ok(decode_tcp_info(bytes))
}

fn positive_u32_option(value: u32, name: &str) -> io::Result<libc::c_int> {
    if value == 0 || value > libc::c_int::MAX as u32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name} must be in 1..={}", libc::c_int::MAX),
        ));
    }
    libc::c_int::try_from(value).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name} does not fit in c_int"),
        )
    })
}

/// Sets `TCP_NOTSENT_LOWAT` on `fd`.
///
/// The value bounds bytes written by user space but not yet sent. Values
/// outside `1..=i32::MAX` are rejected before any socket option is changed.
pub fn set_tcp_notsent_lowat(fd: RawFd, bytes: u32) -> io::Result<()> {
    let value = positive_u32_option(bytes, "TCP_NOTSENT_LOWAT")?;
    setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_NOTSENT_LOWAT, value)
}

/// Returns the current `TCP_NOTSENT_LOWAT` value for `fd`.
pub fn get_tcp_notsent_lowat(fd: RawFd) -> io::Result<u32> {
    let value = getsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_NOTSENT_LOWAT)?;
    u32::try_from(value).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "kernel returned a negative TCP_NOTSENT_LOWAT",
        )
    })
}

/// Sets `TCP_CONGESTION` on `fd` to `name`.
///
/// Names must be ASCII, non-empty, at most 15 bytes, and NUL-free. The exact
/// name bytes are passed to the kernel, which copies and NUL-terminates them.
/// Unknown algorithms and host policy errors are reported as I/O errors and
/// leave the current algorithm unchanged.
pub fn set_tcp_congestion(fd: RawFd, name: &str) -> io::Result<()> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > TCP_CA_NAME_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("TCP congestion control name must be 1..={TCP_CA_NAME_MAX} bytes"),
        ));
    }
    if bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP congestion control name must not contain NUL",
        ));
    }
    if !name.is_ascii() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP congestion control name must be ASCII",
        ));
    }
    let length = libc::socklen_t::try_from(bytes.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP congestion control name is too long",
        )
    })?;

    // SAFETY: `bytes` is the live byte slice behind `name` and `length` is
    // exactly `bytes.len()`. `setsockopt` reads at most `length` bytes from
    // the pointer, copies the name into the kernel without retaining the
    // pointer, and validates the descriptor and option.
    let result = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_CONGESTION,
            bytes.as_ptr().cast::<libc::c_void>(),
            length,
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Returns the current `TCP_CONGESTION` name for `fd`.
///
/// The returned name is bounded to 15 ASCII bytes and allocated on the heap
/// from a 16-byte stack buffer.
pub fn get_tcp_congestion(fd: RawFd) -> io::Result<String> {
    let mut buffer = [0u8; TCP_CA_NAME_MAX + 1];
    let mut length = buffer.len() as libc::socklen_t;

    // SAFETY: `buffer` is a live stack array of exactly `buffer.len()` bytes
    // and `length` describes its size. `getsockopt` writes at most `length`
    // bytes into `buffer`, updates `length` with the bytes written, and
    // retains no pointer after the call. The kernel validates the descriptor
    // and option name.
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_CONGESTION,
            (&raw mut buffer).cast::<libc::c_void>(),
            &mut length,
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    let returned_len = usize::try_from(length)
        .unwrap_or(buffer.len())
        .min(buffer.len());
    let bytes = buffer.get(..returned_len).unwrap_or(&[]);
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    let name = bytes.get(..end).unwrap_or(&[]);
    if name.is_empty() || name.len() > TCP_CA_NAME_MAX || !name.is_ascii() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "kernel returned an invalid TCP congestion control name",
        ));
    }
    String::from_utf8(name.to_vec()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "kernel returned a non-UTF-8 TCP congestion control name",
        )
    })
}

/// Sets `SO_MAX_PACING_RATE` on `fd`, in bytes per second.
///
/// Values outside `1..=i32::MAX` are rejected before any socket option is
/// changed, so the option is never set to zero or `~0U`.
pub fn set_tcp_max_pacing_rate(fd: RawFd, bytes_per_second: u32) -> io::Result<()> {
    let value = positive_u32_option(bytes_per_second, "SO_MAX_PACING_RATE")?;
    setsockopt_int(fd, libc::SOL_SOCKET, SO_MAX_PACING_RATE, value)
}

/// Returns the current `SO_MAX_PACING_RATE` value for `fd`, in bytes per
/// second.
///
/// `u64::MAX` is the unlimited sentinel, matching the kernel's `~0U` default.
pub fn get_tcp_max_pacing_rate(fd: RawFd) -> io::Result<u64> {
    let value = getsockopt_int(fd, libc::SOL_SOCKET, SO_MAX_PACING_RATE)?;
    match u64::try_from(value) {
        Ok(rate) => Ok(rate),
        Err(_) => Ok(u64::MAX),
    }
}

/// Sets the TCP maximum segment size for `fd`.
///
/// On Linux this must be called before `connect` to change the MSS advertised
/// in the SYN and the maximum payload used for local sends. The kernel clamps
/// the value to its supported range.
pub fn set_tcp_maxseg(fd: RawFd, mss: u16) -> io::Result<()> {
    if mss == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP maximum segment size must be positive",
        ));
    }
    setsockopt_int(
        fd,
        libc::IPPROTO_TCP,
        libc::TCP_MAXSEG,
        libc::c_int::from(mss),
    )
}

/// Returns the current TCP maximum segment size for `fd`.
pub fn get_tcp_maxseg(fd: RawFd) -> io::Result<u16> {
    let value = getsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_MAXSEG)?;
    u16::try_from(value).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "TCP maximum segment size does not fit in u16",
        )
    })
}

/// Enables `SO_REUSEADDR` on `fd`.
pub fn set_reuse_addr(fd: RawFd) -> io::Result<()> {
    setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)
}

/// Returns whether `IPV6_V6ONLY` is enabled on an IPv6 socket descriptor.
pub fn get_ipv6_v6only(fd: RawFd) -> io::Result<bool> {
    getsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY).map(|value| value != 0)
}

/// Sets the receive buffer for any socket type.
///
/// The kernel may clamp the request to `net.core.rmem_max` and doubles the
/// stored value. The caller should treat a success as a best-effort tuning
/// hint, not as a guaranteed buffer size.
pub fn set_socket_recv_buffer(fd: RawFd, bytes: usize) -> io::Result<()> {
    let size = libc::c_int::try_from(bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "receive buffer size does not fit in c_int",
        )
    })?;
    if size <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "receive buffer size must be positive",
        ));
    }
    setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, size)
}

/// Sets the send buffer for any socket type.
///
/// The kernel may clamp the request to `net.core.wmem_max` and doubles the
/// stored value. The caller should treat a success as a best-effort tuning
/// hint, not as a guaranteed buffer size.
pub fn set_socket_send_buffer(fd: RawFd, bytes: usize) -> io::Result<()> {
    let size = libc::c_int::try_from(bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "send buffer size does not fit in c_int",
        )
    })?;
    if size <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "send buffer size must be positive",
        ));
    }
    setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, size)
}

/// Sets the receive buffer for a UDP socket.
///
/// The kernel may clamp the request to `net.core.rmem_max` and doubles the
/// stored value. The caller should treat a success as a best-effort tuning
/// hint, not as a guaranteed buffer size.
pub fn set_udp_recv_buffer(fd: RawFd, bytes: usize) -> io::Result<()> {
    let size = libc::c_int::try_from(bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDP receive buffer size does not fit in c_int",
        )
    })?;
    if size <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDP receive buffer size must be positive",
        ));
    }
    setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, size)
}

/// Sets the send buffer for a socket.
///
/// The kernel may clamp the request to `net.core.wmem_max` and doubles the
/// stored value. The caller should treat a success as a best-effort tuning
/// hint, not as a guaranteed buffer size.
pub fn set_udp_send_buffer(fd: RawFd, bytes: usize) -> io::Result<()> {
    let size = libc::c_int::try_from(bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDP send buffer size does not fit in c_int",
        )
    })?;
    if size <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDP send buffer size must be positive",
        ));
    }
    setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, size)
}

/// Returns the current `SO_SNDBUF` value for `fd`.
///
/// The kernel reports twice the value passed to [`set_udp_send_buffer`],
/// clamped to its minimum and maximum, so a small effective value proves
/// the cap was applied.
pub fn get_udp_send_buffer(fd: RawFd) -> io::Result<usize> {
    let value = getsockopt_int(fd, libc::SOL_SOCKET, libc::SO_SNDBUF)?;
    usize::try_from(value).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "kernel returned a negative send buffer size",
        )
    })
}

/// Returns the current `SO_RCVBUF` value for `fd`.
///
/// The kernel reports twice the value passed to [`set_udp_recv_buffer`],
/// clamped to its minimum and maximum, so the result is an effective size
/// rather than the exact value that was requested.
pub fn get_udp_recv_buffer(fd: RawFd) -> io::Result<usize> {
    let value = getsockopt_int(fd, libc::SOL_SOCKET, libc::SO_RCVBUF)?;
    usize::try_from(value).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "kernel returned a negative receive buffer size",
        )
    })
}

fn duration_millis(value: Duration, name: &str) -> io::Result<libc::c_int> {
    let millis = value.as_millis();
    if millis == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name} duration must be at least one millisecond"),
        ));
    }

    libc::c_int::try_from(millis).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name} duration does not fit in c_int"),
        )
    })
}

fn duration_secs(value: Duration, name: &str) -> io::Result<libc::c_int> {
    let seconds = value.as_secs();
    if seconds == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name} duration must be at least one second"),
        ));
    }

    libc::c_int::try_from(seconds).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name} duration does not fit in c_int"),
        )
    })
}

/// Decodes a `c_int` socket option from exactly `size_of::<c_int>()` bytes.
///
/// A short or long kernel return is an `InvalidData` error, never a
/// partially written value read as if it were complete.
fn decode_sockopt_int(bytes: &[u8]) -> io::Result<libc::c_int> {
    let raw: [u8; size_of::<libc::c_int>()] = bytes.try_into().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "kernel returned an unexpected socket option length",
        )
    })?;
    Ok(libc::c_int::from_ne_bytes(raw))
}

fn getsockopt_int(fd: RawFd, level: libc::c_int, name: libc::c_int) -> io::Result<libc::c_int> {
    let mut buffer = [0u8; size_of::<libc::c_int>()];
    let mut length = buffer.len() as libc::socklen_t;

    // SAFETY: `buffer` is a live byte array and `length` describes exactly
    // its size. `getsockopt` writes at most that many bytes, updates
    // `length` with the bytes written, and does not retain the pointer.
    // The kernel validates the descriptor and option name.
    let result = unsafe {
        libc::getsockopt(
            fd,
            level,
            name,
            buffer.as_mut_ptr().cast::<libc::c_void>(),
            &mut length,
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    let returned = usize::try_from(length).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "kernel returned an unexpected socket option length",
        )
    })?;
    if returned != buffer.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "kernel returned an unexpected socket option length",
        ));
    }
    decode_sockopt_int(&buffer)
}

fn setsockopt_int(
    fd: RawFd,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    let length = size_of::<libc::c_int>() as libc::socklen_t;

    // SAFETY: `value` is a live `c_int` and `length` describes exactly its
    // size. `setsockopt` reads at most that many bytes and does not retain
    // the pointer. The kernel validates the descriptor and option name.
    let result = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&raw const value).cast::<libc::c_void>(),
            length,
        )
    };

    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AcceptError, bdp_cap_bytes, decode_sockopt_int, decode_tcp_info, get_ipv6_v6only,
        get_tcp_congestion, get_tcp_info, get_tcp_keepcnt, get_tcp_max_pacing_rate, get_tcp_maxseg,
        get_tcp_notsent_lowat, get_tcp_user_timeout, get_udp_recv_buffer, getsockopt_int,
        set_reuse_addr, set_tcp_congestion, set_tcp_fastopen, set_tcp_fastopen_connect,
        set_tcp_keepalive, set_tcp_keepcnt, set_tcp_max_pacing_rate, set_tcp_maxseg,
        set_tcp_nodelay, set_tcp_notsent_lowat, set_tcp_quickack, set_tcp_user_timeout,
        set_udp_recv_buffer,
    };
    use std::io;
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::time::Duration;

    /// `TCP_ESTABLISHED` from `<linux/tcp.h>` (not exported by libc).
    const TCP_ESTABLISHED: u8 = 1;

    fn rmem_max() -> Option<libc::c_int> {
        std::fs::read_to_string("/proc/sys/net/core/rmem_max")
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    fn loopback_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    fn tolerate_unsupported_option(result: io::Result<()>, option: &str) {
        if let Err(error) = result {
            assert!(
                matches!(
                    error.raw_os_error(),
                    Some(libc::EOPNOTSUPP | libc::ENOPROTOOPT)
                ),
                "{option} failed unexpectedly: {error}"
            );
        }
    }

    fn unconnected_tcp_socket() -> OwnedFd {
        // SAFETY: `socket` takes no pointers and returns a new descriptor or -1.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        assert!(
            fd >= 0,
            "socket creation failed: {}",
            io::Error::last_os_error()
        );
        // SAFETY: `fd` is a newly created descriptor uniquely owned here.
        unsafe { OwnedFd::from_raw_fd(fd) }
    }

    fn put_u32(bytes: &mut [u8; super::TCP_INFO_V61_LEN], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
    }

    fn put_u64(bytes: &mut [u8; super::TCP_INFO_V61_LEN], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_ne_bytes());
    }

    #[test]
    fn bdp_cap_is_one_and_a_quarter_bdp_with_fallbacks() {
        assert_eq!(bdp_cap_bytes(1_000_000, 2_000_000, 1_000_000), 1_250_000);
        assert_eq!(bdp_cap_bytes(0, 2_000_000, 100_000), 250_000);
        assert_eq!(bdp_cap_bytes(1_000_000, 2_000_000, 100_000), 125_000);
        assert_eq!(bdp_cap_bytes(0, 0, 1_000_000), 0);
        assert_eq!(bdp_cap_bytes(1_000_000, 0, 0), 0);
        // Saturation must not panic on extreme RTT/throughput values.
        assert_eq!(bdp_cap_bytes(u32::MAX, 0, u64::MAX), u64::MAX);
        assert_eq!(bdp_cap_bytes(0, u32::MAX, u64::MAX), u64::MAX);
        assert!(bdp_cap_bytes(1, 0, u64::MAX) > 0);
    }

    #[test]
    fn sockopt_int_decoding_rejects_short_and_long_kernel_returns() {
        let value: libc::c_int = -7;
        assert_eq!(
            decode_sockopt_int(&value.to_ne_bytes()).unwrap(),
            value,
            "an exact-width return decodes"
        );
        for bad in [&[][..], &[1][..], &[1, 2, 3][..], &[1, 2, 3, 4, 5][..]] {
            let error = decode_sockopt_int(bad).unwrap_err();
            assert_eq!(
                error.kind(),
                io::ErrorKind::InvalidData,
                "{}-byte return must be rejected",
                bad.len()
            );
        }
    }

    #[test]
    fn tcp_info_layout_matches_linux_6_1_uapi() {
        use std::mem::{offset_of, size_of};
        type Raw = super::RawTcpInfoV61;
        assert_eq!(size_of::<Raw>(), 232);
        assert_eq!(offset_of!(Raw, tcpi_snd_wnd), 228);
        assert_eq!(offset_of!(Raw, tcpi_snd_cwnd), 80);
        assert_eq!(offset_of!(Raw, tcpi_rtt), 68);
        assert_eq!(offset_of!(Raw, tcpi_notsent_bytes), 144);
        assert_eq!(offset_of!(Raw, tcpi_min_rtt), 148);
        assert_eq!(offset_of!(Raw, tcpi_delivery_rate), 160);

        let mut raw = [0u8; super::TCP_INFO_V61_LEN];
        raw[0] = TCP_ESTABLISHED;
        raw[1] = 2;
        raw[6] = 0x53;
        raw[7] = 0x01;
        put_u32(&mut raw, 16, 1400);
        put_u32(&mut raw, 24, 7);
        put_u32(&mut raw, 32, 3);
        put_u32(&mut raw, 36, 2);
        put_u32(&mut raw, 68, 12_345);
        put_u32(&mut raw, 76, 32);
        put_u32(&mut raw, 80, 11);
        put_u32(&mut raw, 100, 9);
        put_u64(&mut raw, 104, 1_000_000);
        put_u64(&mut raw, 112, 2_000_000);
        put_u64(&mut raw, 120, 4_000_000);
        put_u32(&mut raw, 144, 65_536);
        put_u32(&mut raw, 148, 8_000);
        put_u64(&mut raw, 160, 500_000);
        put_u64(&mut raw, 168, 12_000);
        put_u64(&mut raw, 176, 3_000);
        put_u64(&mut raw, 184, 4_000);
        put_u64(&mut raw, 200, 5_000_000);
        put_u64(&mut raw, 208, 50_000);
        put_u32(&mut raw, 228, 128_000);

        let full = decode_tcp_info(&raw);
        assert_eq!(full.returned_len, 232);
        assert!(full.complete);
        assert_eq!(full.state, TCP_ESTABLISHED);
        assert_eq!(full.ca_state, 2);
        assert_eq!(full.snd_wscale, 3);
        assert_eq!(full.rcv_wscale, 5);
        assert!(full.delivery_rate_app_limited);
        assert_eq!(full.snd_mss, 1400);
        assert_eq!(full.unacked, 7);
        assert_eq!(full.lost, 3);
        assert_eq!(full.retrans, 2);
        assert_eq!(full.total_retrans, 9);
        assert_eq!(full.rtt_us, 12_345);
        assert_eq!(full.min_rtt_us, 8_000);
        assert_eq!(full.snd_ssthresh, 32);
        assert_eq!(full.snd_cwnd, 11);
        assert_eq!(full.bytes_acked, 4_000_000);
        assert_eq!(full.bytes_sent, 5_000_000);
        assert_eq!(full.bytes_retrans, 50_000);
        assert_eq!(full.delivery_rate, 500_000);
        assert_eq!(full.pacing_rate, 1_000_000);
        assert_eq!(full.max_pacing_rate, 2_000_000);
        assert_eq!(full.notsent_bytes, 65_536);
        assert_eq!(full.snd_wnd, 128_000);
        assert_eq!(full.busy_time_us, 12_000);
        assert_eq!(full.rwnd_limited_us, 3_000);
        assert_eq!(full.sndbuf_limited_us, 4_000);

        let empty = decode_tcp_info(&[]);
        assert_eq!(empty.returned_len, 0);
        assert!(!empty.complete);
        assert_eq!(empty, super::TcpInfoSnapshot::default());

        let one = decode_tcp_info(&raw[..1]);
        assert_eq!(one.returned_len, 1);
        assert!(!one.complete);
        assert_eq!(one.state, TCP_ESTABLISHED);
        assert_eq!(one.ca_state, 0);
        assert!(!one.delivery_rate_app_limited);

        let truncated = decode_tcp_info(&raw[..176]);
        assert_eq!(truncated.returned_len, 176);
        assert!(!truncated.complete);
        assert_eq!(truncated.snd_mss, 1400);
        assert_eq!(truncated.snd_cwnd, 11);
        assert_eq!(truncated.rtt_us, 12_345);
        assert_eq!(truncated.notsent_bytes, 65_536);
        assert_eq!(truncated.min_rtt_us, 8_000);
        assert_eq!(truncated.delivery_rate, 500_000);
        assert_eq!(truncated.busy_time_us, 12_000);
        assert_eq!(truncated.bytes_sent, 0);
        assert_eq!(truncated.rwnd_limited_us, 0);
        assert_eq!(truncated.sndbuf_limited_us, 0);
        assert_eq!(truncated.snd_wnd, 0);

        let partial_field = decode_tcp_info(&raw[..177]);
        assert_eq!(partial_field.returned_len, 177);
        assert!(!partial_field.complete);
        assert_eq!(partial_field.rwnd_limited_us, 0);

        let oversize = decode_tcp_info(&[0xff; 300]);
        assert_eq!(oversize.returned_len, 232);
        assert!(oversize.complete);
    }

    #[test]
    fn tcp_info_loopback_snapshot_is_complete() {
        use std::io::{Read, Write};
        let (mut client, mut server) = loopback_pair();
        client.write_all(b"ping").unwrap();
        let mut received = [0u8; 4];
        server.read_exact(&mut received).unwrap();
        assert_eq!(&received, b"ping");

        let snapshot = get_tcp_info(client.as_raw_fd()).unwrap();
        assert!(snapshot.complete, "snapshot: {snapshot:?}");
        assert!(snapshot.returned_len >= 232);
        assert_eq!(snapshot.state, TCP_ESTABLISHED);
        assert!(
            snapshot.snd_mss > 0,
            "loopback snd_mss must be plausible, got {}",
            snapshot.snd_mss
        );
        assert!(
            snapshot.snd_cwnd > 0,
            "loopback snd_cwnd must be plausible, got {}",
            snapshot.snd_cwnd
        );
    }

    #[test]
    fn tcp_notsent_lowat_round_trips_and_validates() {
        let (client, _server) = loopback_pair();
        let fd = client.as_raw_fd();

        set_tcp_notsent_lowat(fd, 64 * 1024).unwrap();
        assert_eq!(get_tcp_notsent_lowat(fd).unwrap(), 64 * 1024);

        for bad in [0, u32::try_from(i32::MAX).unwrap() + 1, u32::MAX] {
            let error = set_tcp_notsent_lowat(fd, bad).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "bad={bad}");
        }
        assert_eq!(get_tcp_notsent_lowat(fd).unwrap(), 64 * 1024);
    }

    #[test]
    fn tcp_congestion_round_trips_and_rejects_invalid_names() {
        let (client, _server) = loopback_pair();
        let fd = client.as_raw_fd();

        let current = get_tcp_congestion(fd).unwrap();
        assert!(!current.is_empty());
        assert!(current.len() <= 15);
        assert!(current.is_ascii());
        set_tcp_congestion(fd, &current).unwrap();
        assert_eq!(get_tcp_congestion(fd).unwrap(), current);

        for bad in ["", "1234567890123456", "cubic\0x", "\u{00e9}"] {
            let error = set_tcp_congestion(fd, bad).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "bad={bad:?}");
            assert_eq!(get_tcp_congestion(fd).unwrap(), current);
        }

        let error = set_tcp_congestion(fd, "no_such_cc").unwrap_err();
        assert_ne!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.raw_os_error().is_some());
        assert_eq!(get_tcp_congestion(fd).unwrap(), current);
    }

    #[test]
    fn max_pacing_rate_round_trips() {
        let (client, _server) = loopback_pair();
        let fd = client.as_raw_fd();

        assert_eq!(get_tcp_max_pacing_rate(fd).unwrap(), u64::MAX);
        set_tcp_max_pacing_rate(fd, 2_500_000).unwrap();
        assert_eq!(get_tcp_max_pacing_rate(fd).unwrap(), 2_500_000);

        for bad in [0, u32::MAX, u32::try_from(i32::MAX).unwrap() + 1] {
            let error = set_tcp_max_pacing_rate(fd, bad).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "bad={bad}");
        }
        assert_eq!(get_tcp_max_pacing_rate(fd).unwrap(), 2_500_000);
    }

    #[test]
    fn tcp_nodelay_succeeds_on_loopback_stream() {
        let (client, server) = loopback_pair();

        set_tcp_nodelay(client.as_raw_fd()).unwrap();
        set_tcp_nodelay(server.as_raw_fd()).unwrap();
    }

    #[test]
    fn tcp_fastopen_sets_listener_queue_and_clamps_to_one() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let fd = listener.as_raw_fd();
        // Values below one are clamped to one instead of being rejected.
        for qlen in [0, -7, 1, 256] {
            tolerate_unsupported_option(set_tcp_fastopen(fd, qlen), "TCP_FASTOPEN");
        }
    }

    #[test]
    fn tcp_fastopen_connect_accepts_unconnected_stream_socket() {
        let socket = unconnected_tcp_socket();
        for enable in [true, false] {
            tolerate_unsupported_option(
                set_tcp_fastopen_connect(socket.as_raw_fd(), enable),
                "TCP_FASTOPEN_CONNECT",
            );
        }
    }

    #[test]
    fn tcp_quickack_accepts_connected_stream_socket() {
        let (client, server) = loopback_pair();
        for enable in [true, false, true] {
            tolerate_unsupported_option(
                set_tcp_quickack(client.as_raw_fd(), enable),
                "TCP_QUICKACK",
            );
        }
        tolerate_unsupported_option(set_tcp_quickack(server.as_raw_fd(), true), "TCP_QUICKACK");
    }

    #[test]
    fn tcp_maxseg_round_trips_before_connect() {
        // The dial path sets the option on an unconnected socket, which is the
        // only point where Linux uses it for the SYN and the local send limit.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();

        set_tcp_maxseg(listener.as_raw_fd(), 1400).unwrap();
        let observed = get_tcp_maxseg(listener.as_raw_fd()).unwrap();
        // Linux 6.5 and later report the value that was set on an unconnected
        // socket. Older kernels report `mss_cache` (536) until connect, so the
        // requested value is only observable on the newer kernels.
        assert!(
            observed == 1400 || observed == 536,
            "an unconnected socket reports the requested size or the pre-6.5 default, got {observed}"
        );
    }

    #[test]
    fn tcp_maxseg_accepts_loopback_stream_and_rejects_zero() {
        let (client, _server) = loopback_pair();

        // A connected socket keeps the MSS its handshake negotiated: a later
        // set does not lower it, so `dial` sets the option before `connect`.
        let negotiated = get_tcp_maxseg(client.as_raw_fd()).unwrap();
        assert!(negotiated >= 48, "a connected socket reports an MSS");
        set_tcp_maxseg(client.as_raw_fd(), 1400).unwrap();
        assert_eq!(get_tcp_maxseg(client.as_raw_fd()).unwrap(), negotiated);

        let error = set_tcp_maxseg(client.as_raw_fd(), 0).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn keepalive_succeeds_on_loopback_stream() {
        let (client, server) = loopback_pair();

        set_tcp_keepalive(
            client.as_raw_fd(),
            Duration::from_secs(30),
            Duration::from_secs(5),
        )
        .unwrap();
        set_tcp_keepalive(
            server.as_raw_fd(),
            Duration::from_secs(30),
            Duration::from_secs(5),
        )
        .unwrap();
    }

    #[test]
    fn keepcnt_round_trips_and_rejects_zero() {
        let (client, _server) = loopback_pair();

        set_tcp_keepcnt(client.as_raw_fd(), 4).unwrap();
        let observed =
            getsockopt_int(client.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_KEEPCNT).unwrap();
        assert_eq!(observed, 4);

        let error = set_tcp_keepcnt(client.as_raw_fd(), 0).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn reuse_addr_succeeds_on_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();

        set_reuse_addr(listener.as_raw_fd()).unwrap();
    }

    #[test]
    fn udp_recv_buffer_reports_the_effective_size() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let requested = 32 * 1024;
        set_udp_recv_buffer(socket.as_raw_fd(), requested).unwrap();

        let effective =
            getsockopt_int(socket.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF).unwrap();
        let reported = get_udp_recv_buffer(socket.as_raw_fd()).unwrap();
        assert!(reported > 0, "the receive buffer reports a positive size");
        assert_eq!(reported, usize::try_from(effective).unwrap());
        let doubled = libc::c_int::try_from(requested * 2).unwrap();
        assert!(
            effective <= doubled,
            "the kernel must not report more than twice the request"
        );
        match rmem_max() {
            // Linux stores twice the request, clamped to `rmem_max` before the
            // doubling, so a cap at or above the request yields an exact value.
            Some(cap) if cap >= libc::c_int::try_from(requested).unwrap() => assert_eq!(
                effective, doubled,
                "a receive buffer below rmem_max reads back doubled"
            ),
            // The buffer may be capped below the request, or `/proc` may be
            // unreadable and the cap unknown; the bound above is the only
            // assertable part.
            _ => {}
        }

        let error = set_udp_recv_buffer(socket.as_raw_fd(), 0).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn keepalive_stays_disabled_when_a_timing_option_is_rejected() {
        // A UDP socket accepts SO_KEEPALIVE but rejects the TCP timing
        // options, so the option order is observable without a faulty host.
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();

        let error = set_tcp_keepalive(
            socket.as_raw_fd(),
            Duration::from_secs(30),
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(
            error.raw_os_error().is_some(),
            "a real socket error is reported"
        );
        assert_eq!(
            getsockopt_int(socket.as_raw_fd(), libc::SOL_SOCKET, libc::SO_KEEPALIVE).unwrap(),
            0
        );
    }

    #[test]
    fn keepalive_rejects_zero_duration() {
        let (client, _server) = loopback_pair();

        let error = set_tcp_keepalive(
            client.as_raw_fd(),
            Duration::from_millis(500),
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            getsockopt_int(client.as_raw_fd(), libc::SOL_SOCKET, libc::SO_KEEPALIVE).unwrap(),
            0
        );
    }

    #[test]
    fn accept_errors_separate_a_resource_shortage_from_one_bad_connection() {
        for errno in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
            let error = io::Error::from_raw_os_error(errno);
            assert_eq!(
                AcceptError::classify(&error),
                AcceptError::ResourceShortage,
                "errno {errno} is a resource shortage"
            );
        }
        for error in [
            io::Error::from_raw_os_error(libc::ECONNABORTED),
            io::Error::from_raw_os_error(libc::EINVAL),
            io::Error::new(io::ErrorKind::Interrupted, "signal"),
        ] {
            assert_eq!(AcceptError::classify(&error), AcceptError::Transient);
        }
        assert_eq!(AcceptError::ResourceShortage.as_str(), "resource_shortage");
        assert_eq!(AcceptError::Transient.as_str(), "transient");
    }

    #[test]
    fn keepalive_rejects_durations_larger_than_c_int() {
        let (client, _server) = loopback_pair();
        let too_large = Duration::from_secs(libc::c_int::MAX as u64 + 1);

        let idle_error =
            set_tcp_keepalive(client.as_raw_fd(), too_large, Duration::from_secs(5)).unwrap_err();
        assert_eq!(idle_error.kind(), io::ErrorKind::InvalidInput);

        let interval_error =
            set_tcp_keepalive(client.as_raw_fd(), Duration::from_secs(30), too_large).unwrap_err();
        assert_eq!(interval_error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            getsockopt_int(client.as_raw_fd(), libc::SOL_SOCKET, libc::SO_KEEPALIVE).unwrap(),
            0
        );
    }

    #[test]
    fn ipv6_v6only_reports_effective_socket_mode() {
        let required = std::env::var_os("BEAM_REQUIRE_IPV6_TESTS").is_some();
        let loopback = match TcpListener::bind("[::1]:0") {
            Ok(listener) => listener,
            Err(error)
                if !required
                    && matches!(
                        error.raw_os_error(),
                        Some(libc::EAFNOSUPPORT | libc::EADDRNOTAVAIL)
                    ) =>
            {
                return;
            }
            Err(error) => panic!("IPv6 loopback bind failed: {error}"),
        };
        // Linux forces IPV6_V6ONLY=1 on non-wildcard IPv6 binds such as ::1.
        assert!(get_ipv6_v6only(loopback.as_raw_fd()).unwrap());

        // A wildcard [::] bind inherits the host net.ipv6.bindv6only default.
        if let Ok(wildcard) = TcpListener::bind("[::]:0") {
            let effective = get_ipv6_v6only(wildcard.as_raw_fd()).unwrap();
            if let Ok(raw) = std::fs::read_to_string("/proc/sys/net/ipv6/bindv6only")
                && let Ok(sysctl) = raw.trim().parse::<u8>()
            {
                assert_eq!(effective, sysctl != 0);
            }
        }
    }

    #[test]
    fn tcp_user_timeout_round_trips_and_validates_bounds() {
        let (client, _server) = loopback_pair();

        set_tcp_user_timeout(client.as_raw_fd(), Duration::from_secs(30)).unwrap();
        assert_eq!(
            get_tcp_user_timeout(client.as_raw_fd()).unwrap(),
            Duration::from_secs(30)
        );
        set_tcp_keepcnt(client.as_raw_fd(), 4).unwrap();
        assert_eq!(get_tcp_keepcnt(client.as_raw_fd()).unwrap(), 4);

        let zero_err = set_tcp_user_timeout(client.as_raw_fd(), Duration::ZERO).unwrap_err();
        assert_eq!(zero_err.kind(), io::ErrorKind::InvalidInput);

        let sub_ms_err =
            set_tcp_user_timeout(client.as_raw_fd(), Duration::from_micros(500)).unwrap_err();
        assert_eq!(sub_ms_err.kind(), io::ErrorKind::InvalidInput);

        let overflow = Duration::from_millis(libc::c_int::MAX as u64 + 1);
        let overflow_err = set_tcp_user_timeout(client.as_raw_fd(), overflow).unwrap_err();
        assert_eq!(overflow_err.kind(), io::ErrorKind::InvalidInput);
    }
}
