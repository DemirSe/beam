//! Async Linux `/dev/net/tun` adapter implementing `beam_tun::TunDevice`,
//! plus rollback-safe Linux IPv4/IPv6 route management (`LinuxRouteGuard`).

#[cfg(test)]
use std::cell::Cell;
use std::collections::{BTreeSet, VecDeque};
use std::io::{self, Read as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{LazyLock, OnceLock};
use std::time::{Duration, Instant};

use beam_sys::LinuxTun;
use beam_sys::tun::{
    VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_ECN, VIRTIO_NET_HDR_GSO_NONE,
    VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_GSO_TCPV6, VIRTIO_NET_HDR_LEN, VirtioNetHdr,
};
use beam_tun::{IpNet, RateLimiter, TUN_TX_WRITABLE_TIMEOUT, TUN_V6_NET, TunDevice};
use tokio::io::unix::AsyncFd;
use tracing::{debug, info, warn};

/// Default runtime state file tracking bypass routes installed by this daemon
/// so `ExecStopPost=/usr/local/bin/beam-client --cleanup-routes` can remove
/// orphaned routes after a `SIGKILL`/OOM crash.
pub const DEFAULT_ROUTES_STATE_PATH: &str = "/run/beam-client/routes.state";

const MAX_DYNAMIC_BYPASS_IPS: usize = 256;
/// Bounded `EINTR` retries for TUN reads/writes: the 17th interrupted
/// attempt surfaces an error instead of spinning on one packet forever.
const MAX_INTERRUPTED: u32 = 16;
const DYNAMIC_BYPASS_TTL: Duration = Duration::from_secs(3600);
const MAX_PERSISTED_ROUTES: usize = 1024;
/// Maximum `routes.state` size read during cleanup: 256 KiB, matching
/// `beam_core::bounded_read`. Real state files are far below it.
const MAX_ROUTES_STATE_BYTES: u64 = 256 * 1024;
/// Transmit queue length for the TUN interface. The kernel default (500)
/// is shallow for a burst-oriented tunnel interface; 1000 packets of
/// headroom absorbs scheduler jitter without pinning meaningful memory
/// (the queue only holds packets the reader has not consumed yet).
const TUN_TXQUEUELEN: usize = 1000;
const IP_CHILD_DEADLINE: Duration = Duration::from_millis(500);
/// `resolvectl` talks to systemd-resolved over D-Bus and can stall far
/// longer than a local `ip` call, so it gets a longer child deadline.
const RESOLVECTL_DEADLINE: Duration = Duration::from_secs(2);
const IP_CHILD_POLL_INTERVAL: Duration = Duration::from_millis(10);
const MAX_IP_OUTPUT_BYTES: u64 = 64 * 1024;
/// Keep the whole shutdown/cleanup sequence below `TimeoutStopSec=45s`.
const SHUTDOWN_IP_BUDGET: Duration = Duration::from_secs(30);
/// At most one `warn!` for a full dynamic-bypass table per interval and address
/// family, so a busy host with `bypass.domains` cannot flood the journal and an
/// IPv4 warning does not silence IPv6.
const DYNAMIC_BYPASS_CAP_WARN_INTERVAL: Duration = Duration::from_secs(600);
static DYNAMIC_BYPASS_CAP_WARNED_V4_AT: std::sync::Mutex<Option<Instant>> =
    std::sync::Mutex::new(None);
static DYNAMIC_BYPASS_CAP_WARNED_V6_AT: std::sync::Mutex<Option<Instant>> =
    std::sync::Mutex::new(None);

/// At most 3 exact-route lookup warnings per 60 s window.
static ROUTE_CHECK_LOG: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(3, Duration::from_secs(60)));
/// At most 1 routes-state write warning per 30 s window.
static ROUTES_STATE_WRITE_LOG: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(1, Duration::from_secs(30)));
/// At most 2 `resolvectl` per-link DNS warnings per 10 min window, so periodic
/// 60 s re-applies never flood the journal when `systemd-resolved` is absent or
/// unhealthy.
static RESOLVED_DNS_WARN_LOG: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(2, Duration::from_secs(600)));
/// At most 3 vnet-header RX drop warnings per 60 s window.
static VNET_RX_DROP_LOG: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(3, Duration::from_secs(60)));
/// Resolved `ip` (iproute2) path, cached only on success so a package installed
/// after startup is still picked up on the next call.
static IP_BINARY: OnceLock<&'static str> = OnceLock::new();

#[cfg(test)]
std::thread_local! {
    static TEST_IP_BINARY: Cell<Option<&'static str>> = const { Cell::new(None) };
}

/// Returns `true` when the cap warning is due, so it fires once per interval.
fn cap_warn_due(last: Option<Instant>, now: Instant) -> bool {
    last.is_none_or(|t| now.saturating_duration_since(t) >= DYNAMIC_BYPASS_CAP_WARN_INTERVAL)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IpFamily {
    V4,
    V6,
}

impl IpFamily {
    fn as_str(self) -> &'static str {
        match self {
            Self::V4 => "ipv4",
            Self::V6 => "ipv6",
        }
    }
}

fn warn_dynamic_bypass_cap(family: IpFamily) {
    let now = Instant::now();
    let slot = match family {
        IpFamily::V4 => &DYNAMIC_BYPASS_CAP_WARNED_V4_AT,
        IpFamily::V6 => &DYNAMIC_BYPASS_CAP_WARNED_V6_AT,
    };
    let Ok(mut last) = slot.lock() else {
        return;
    };
    if !cap_warn_due(*last, now) {
        return;
    }
    *last = Some(now);
    warn!(
        family = family.as_str(),
        cap = MAX_DYNAMIC_BYPASS_IPS,
        "dynamic bypass.domains route table is full; evicting the oldest route"
    );
}

/// Detected physical IPv4 and IPv6 default gateways `(optional_gw_ip, dev)`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PhysicalGateways {
    pub v4: Option<(Option<String>, String)>,
    pub v6: Option<(Option<String>, String)>,
}

/// Async wrapper around [`beam_sys::LinuxTun`].
pub struct AsyncLinuxTun {
    inner: AsyncFd<LinuxTun>,
    mtu: usize,
    /// Total writability wait budget for one packet (or one batch flush).
    /// Tests widen it so scheduling jitter cannot race the 50 ms default.
    tx_writable_timeout: Duration,
    /// Whether the kernel device carries `virtio_net_hdr` prefixes
    /// (GRO receive / GSO transmit). False for the plain and detached-fd
    /// paths, which keep the historical bare-IP packet format.
    vnet_hdr: bool,
    /// Reusable 65535+10-byte read scratch for vnet-header devices.
    rx_scratch: Vec<u8>,
    /// Bounded queue of GRO segments split from one superpacket.
    rx_queue: VecDeque<Vec<u8>>,
    rx_queue_bytes: usize,
    /// Reusable frame scratch for GSO/passthrough vnet-header writes.
    tx_scratch: Vec<u8>,
    /// Latched once the kernel rejects GSO superpackets three times in a
    /// row; every later batch then goes out plain instead of paying a
    /// rejected superpacket write per batch.
    gso_disabled: bool,
    /// Consecutive kernel GSO rejects since the last successful superpacket.
    gso_reject_streak: u32,
}

/// Scratch size for one vnet-header read: a maximum IPv4 packet plus prefix.
const VNET_RX_BUF_LEN: usize = 65535 + VIRTIO_NET_HDR_LEN;
/// Maximum segments one GRO superpacket may split into. A 64 KiB superpacket
/// at any realistic MSS needs far fewer; the cap bounds a hostile `gso_size`.
const MAX_GRO_SEGMENTS: usize = 128;
const MAX_RX_QUEUE_SEGMENTS: usize = 128;
const MAX_RX_QUEUE_BYTES: usize = 256 * 1024;
/// Maximum packets coalesced into one GSO superpacket per `send_batch` run.
const MAX_GSO_RUN: usize = 128;
/// Maximum dropped/oversize datagrams one `try_recv` call skips while
/// looking for the next deliverable packet, so a hostile GRO stream cannot
/// keep one poll spinning forever.
const MAX_VNET_RX_DROPS_PER_TRY_RECV: usize = 128;
/// Consecutive kernel GSO rejects that latch GSO off for this device.
const GSO_MAX_CONSECUTIVE_REJECTS: u32 = 3;

const TCP_FLAG_FIN: u8 = 0x01;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_RST: u8 = 0x04;
const TCP_FLAG_PSH: u8 = 0x08;
const TCP_FLAG_URG: u8 = 0x20;
const TCP_FLAG_ECE: u8 = 0x40;
const TCP_FLAG_CWR: u8 = 0x80;
/// Segments carrying URG or ECE never join a GSO run: the kernel template
/// cannot reproduce the urgent pointer or per-segment ECN bits.
const TCP_FLAG_GSO_EXCLUDED: u8 = TCP_FLAG_URG | TCP_FLAG_ECE;
/// Flags allowed to differ between GSO-coalesced segments: the kernel sets
/// FIN/PSH on the final segment only and CWR on the first only.
const TCP_FLAG_GSO_VARIABLE: u8 = TCP_FLAG_CWR | TCP_FLAG_PSH | TCP_FLAG_FIN;

// Linux asm-generic errnos for a rejected GSO superpacket write.
const ERRNO_EINVAL: i32 = 22;
const ERRNO_EMSGSIZE: i32 = 90;
const ERRNO_EOPNOTSUPP: i32 = 95;

/// Whether a GSO superpacket write failed in a way a plain retry can fix.
fn gso_write_fallback(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(ERRNO_EINVAL | ERRNO_EMSGSIZE | ERRNO_EOPNOTSUPP)
    )
}

impl AsyncLinuxTun {
    /// Opens a Linux TUN interface and wraps it in Tokio's `AsyncFd`.
    pub fn open(name: &str, mtu: usize) -> io::Result<Self> {
        let tun = LinuxTun::open(name)?;
        let vnet_hdr = tun.has_vnet_hdr();
        info!(dev = %tun.name(), vnet_hdr, mtu, "opened Linux TUN device");
        // `LinuxTun` owns its `OwnedFd` for its full lifetime, satisfying
        // Tokio's I/O safety invariant while keeping `beam-client` free of
        // `unsafe` (`AsyncFd::register` requires `unsafe`).
        #[allow(deprecated)]
        let inner = AsyncFd::new(tun)?;
        Ok(Self {
            inner,
            mtu,
            tx_writable_timeout: TUN_TX_WRITABLE_TIMEOUT,
            vnet_hdr,
            rx_scratch: Vec::new(),
            rx_queue: VecDeque::new(),
            rx_queue_bytes: 0,
            tx_scratch: Vec::new(),
            gso_disabled: false,
            gso_reject_streak: 0,
        })
    }

    /// Returns the kernel-assigned interface name.
    pub fn name(&self) -> &str {
        self.inner.get_ref().name()
    }

    fn ensure_rx_scratch(&mut self) {
        if self.rx_scratch.len() != VNET_RX_BUF_LEN {
            self.rx_scratch.resize(VNET_RX_BUF_LEN, 0);
        }
    }

    /// Pops the next queued GRO segment into `buf`. A segment larger than
    /// the caller's buffer is dropped (and logged), never surfaced as an
    /// error: the engine treats a `recv` error as fatal, and one jumbo
    /// GRO segment must not kill the tunnel. Dropped bytes are left to
    /// the sender's retransmission.
    fn pop_rx_queue(&mut self, buf: &mut [u8]) -> Option<io::Result<usize>> {
        loop {
            let segment = self.rx_queue.pop_front()?;
            self.rx_queue_bytes -= segment.len();
            if segment.len() > buf.len() {
                debug!(
                    len = segment.len(),
                    buf = buf.len(),
                    "dropping GRO segment larger than receive buffer"
                );
                continue;
            }
            buf[..segment.len()].copy_from_slice(&segment);
            return Some(Ok(segment.len()));
        }
    }

    /// Classifies one raw vnet-header read already sitting in `rx_scratch`.
    /// GRO superpackets are split into the bounded segment queue; every
    /// other packet passes through with its 10-byte prefix stripped.
    fn handle_vnet_raw(&mut self, n: usize) -> VnetRx {
        let Some(hdr) = VirtioNetHdr::decode(&self.rx_scratch[..n]) else {
            debug!(len = n, "dropping short vnet_hdr packet");
            return VnetRx::Dropped;
        };
        let gso_type = hdr.gso_type & !VIRTIO_NET_HDR_GSO_ECN;
        if gso_type != VIRTIO_NET_HDR_GSO_TCPV4 && gso_type != VIRTIO_NET_HDR_GSO_TCPV6 {
            return VnetRx::Passthrough;
        }
        if hdr.gso_size == 0 {
            debug!("dropping GRO superpacket with zero gso_size");
            return VnetRx::Dropped;
        }
        // Hand the splitter the remaining queue budget so a full queue
        // stops the split instead of allocating segments nobody can keep.
        let remaining_segments = MAX_RX_QUEUE_SEGMENTS.saturating_sub(self.rx_queue.len());
        let remaining_bytes = MAX_RX_QUEUE_BYTES.saturating_sub(self.rx_queue_bytes);
        let Some(segments) = split_gro_superpacket(
            &hdr,
            &self.rx_scratch[VIRTIO_NET_HDR_LEN..n],
            remaining_segments,
            remaining_bytes,
        ) else {
            debug!("dropping malformed GRO superpacket");
            return VnetRx::Dropped;
        };
        let mut pushed = false;
        for segment in segments {
            if self.rx_queue.len() >= MAX_RX_QUEUE_SEGMENTS
                || self.rx_queue_bytes.saturating_add(segment.len()) > MAX_RX_QUEUE_BYTES
            {
                debug!("rx segment queue full; dropping remainder of GRO superpacket");
                break;
            }
            self.rx_queue_bytes += segment.len();
            self.rx_queue.push_back(segment);
            pushed = true;
        }
        if pushed {
            VnetRx::Queued
        } else {
            VnetRx::Dropped
        }
    }

    /// Reads one datagram into `rx_scratch`, waiting for readiness like
    /// [`TunDevice::recv`] does for the caller's buffer on the plain path.
    async fn read_rx_scratch(&mut self) -> io::Result<usize> {
        let mut interrupted = 0u32;
        loop {
            match self.inner.get_ref().read_packet(&mut self.rx_scratch) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "TUN device returned EOF",
                    ));
                }
                Ok(n) => return Ok(n),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                    interrupted += 1;
                    if interrupted > MAX_INTERRUPTED {
                        return Err(err);
                    }
                    continue;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => return Err(err),
            }
        }
        interrupted = 0;
        loop {
            let mut guard = self.inner.readable().await?;
            match guard.try_io(|inner| inner.get_ref().read_packet(&mut self.rx_scratch)) {
                Ok(Ok(0)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "TUN device returned EOF",
                    ));
                }
                Ok(Ok(n)) => return Ok(n),
                Ok(Err(err)) if err.kind() == io::ErrorKind::Interrupted => {
                    interrupted += 1;
                    if interrupted > MAX_INTERRUPTED {
                        return Err(err);
                    }
                    continue;
                }
                Ok(Err(err)) => return Err(err),
                Err(_would_block) => continue,
            }
        }
    }

    async fn recv_vnet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.ensure_rx_scratch();
        if let Some(result) = self.pop_rx_queue(buf) {
            return result;
        }
        loop {
            let n = self.read_rx_scratch().await?;
            match self.handle_vnet_raw(n) {
                VnetRx::Queued => {
                    if let Some(result) = self.pop_rx_queue(buf) {
                        return result;
                    }
                }
                VnetRx::Passthrough => {
                    let packet_len = n - VIRTIO_NET_HDR_LEN;
                    if packet_len > buf.len() {
                        debug!(
                            len = packet_len,
                            buf = buf.len(),
                            "dropping packet larger than receive buffer"
                        );
                        continue;
                    }
                    buf[..packet_len].copy_from_slice(&self.rx_scratch[VIRTIO_NET_HDR_LEN..n]);
                    return Ok(packet_len);
                }
                // Each drop consumed one datagram, so looping always makes
                // progress toward the next readable packet or EOF.
                VnetRx::Dropped => continue,
            }
        }
    }

    fn try_recv_vnet(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        self.ensure_rx_scratch();
        if let Some(result) = self.pop_rx_queue(buf) {
            return result.map(Some);
        }
        let mut interrupted = 0u32;
        // A dropped or oversize datagram must not end the poll as
        // `WouldBlock`: the next valid packet may already be queued behind
        // it, so keep reading (bounded) and deliver it in this same call.
        let mut drops = 0usize;
        loop {
            match self.inner.get_ref().read_packet(&mut self.rx_scratch) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "TUN device returned EOF",
                    ));
                }
                Ok(n) => {
                    match self.handle_vnet_raw(n) {
                        VnetRx::Queued => {
                            if let Some(result) = self.pop_rx_queue(buf) {
                                return result.map(Some);
                            }
                            // Every queued segment was oversize for `buf`
                            // and dropped inside `pop_rx_queue`.
                        }
                        VnetRx::Passthrough => {
                            let packet_len = n - VIRTIO_NET_HDR_LEN;
                            if packet_len <= buf.len() {
                                buf[..packet_len]
                                    .copy_from_slice(&self.rx_scratch[VIRTIO_NET_HDR_LEN..n]);
                                return Ok(Some(packet_len));
                            }
                            debug!(
                                len = packet_len,
                                buf = buf.len(),
                                "dropping packet larger than receive buffer"
                            );
                        }
                        VnetRx::Dropped => {}
                    }
                    drops += 1;
                    if let Some(suppressed) = VNET_RX_DROP_LOG.allow() {
                        warn!(
                            drops,
                            suppressed,
                            "dropping vnet-header RX datagrams in try_recv; continuing to next packet"
                        );
                    }
                    if drops >= MAX_VNET_RX_DROPS_PER_TRY_RECV {
                        return Ok(None);
                    }
                    continue;
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                    interrupted += 1;
                    if interrupted > MAX_INTERRUPTED {
                        return Err(err);
                    }
                    continue;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                Err(err) => return Err(err),
            }
        }
    }

    /// Writes one packet against a fresh [`TUN_TX_WRITABLE_TIMEOUT`] budget.
    async fn write_packet_wait(&self, packet: &[u8]) -> io::Result<()> {
        let deadline = tokio::time::Instant::now() + self.tx_writable_timeout;
        self.write_packet_until(packet, deadline).await
    }

    /// Writes one packet, awaiting writability only when the descriptor reports
    /// `WouldBlock`, until `deadline` elapses. A burst therefore costs no
    /// readiness registration per packet; only a full queue parks the task,
    /// and only until the shared deadline. `send_batch` passes one deadline
    /// for the whole flush so a stalled batch costs ~one budget, not one
    /// budget per packet.
    async fn write_packet_until(
        &self,
        packet: &[u8],
        write_deadline: tokio::time::Instant,
    ) -> io::Result<()> {
        // Bounded `Interrupted` retries (mirrors the Android TUN write):
        // a signal flood surfaces an error so the caller drops this packet
        // instead of spinning on it forever.
        let mut interrupted = 0u32;
        let mut attempted = false;
        loop {
            // `timeout_at` alone is a soft deadline: Tokio polls the inner
            // future before the delay, and the `Interrupted` retry below
            // breaks back to a direct write with stale readiness. Check the
            // deadline explicitly before every retry and at the top of the
            // wait loop. The descriptor is non-blocking, so the first direct
            // write is one syscall that lands instantly or fails
            // `WouldBlock` without parking: attempt it even when the
            // deadline has already passed (a stale shared batch deadline),
            // and let the deadline govern any wait beyond that attempt.
            if attempted && tokio::time::Instant::now() >= write_deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "TUN device not writable before the TX deadline",
                ));
            }
            attempted = true;
            match self.inner.get_ref().write_packet(packet) {
                Ok(n) if n == packet.len() => return Ok(()),
                // Short write: the packet was not fully queued, so it must
                // surface as an unsent packet (batch index not advanced),
                // never as a truncated packet counted as sent.
                Ok(n) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        format!("short TUN write: {n} of {} bytes", packet.len()),
                    ));
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                    interrupted += 1;
                    if interrupted > MAX_INTERRUPTED {
                        return Err(err);
                    }
                    continue;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) => return Err(err),
            }
            loop {
                if tokio::time::Instant::now() >= write_deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "TUN device not writable before the TX deadline",
                    ));
                }
                let mut guard =
                    match tokio::time::timeout_at(write_deadline, self.inner.writable()).await {
                        Ok(Ok(guard)) => guard,
                        Ok(Err(err)) => return Err(err),
                        Err(_) => {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "TUN device not writable before the TX deadline",
                            ));
                        }
                    };
                match guard.try_io(|inner| inner.get_ref().write_packet(packet)) {
                    Ok(Ok(n)) if n == packet.len() => return Ok(()),
                    Ok(Ok(n)) => {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            format!("short TUN write: {n} of {} bytes", packet.len()),
                        ));
                    }
                    // `try_io` maps a `WouldBlock` from the closure to
                    // `Err(TryIoError)` (and clears readiness), so an
                    // `Ok(Err(WouldBlock))` here is unreachable in practice;
                    // keep it as a defensive break back to the direct write,
                    // whose loop-top deadline check bounds the retry.
                    Ok(Err(err)) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Ok(Err(err)) if err.kind() == io::ErrorKind::Interrupted => {
                        interrupted += 1;
                        if interrupted > MAX_INTERRUPTED {
                            return Err(err);
                        }
                        break;
                    }
                    Ok(Err(err)) => return Err(err),
                    Err(_try_io) => continue,
                }
            }
        }
    }
}

/// Outcome of classifying one raw vnet-header read.
enum VnetRx {
    Passthrough,
    Queued,
    Dropped,
}

/// Adds the big-endian 16-bit words of `data` to a ones-complement sum.
/// `wrapping_add` keeps a maximum-length input panic-free in debug builds;
/// the final fold is unaffected because 2^32 is 1 mod 65535.
fn csum_add(sum: u32, data: &[u8]) -> u32 {
    let mut sum = sum;
    let (words, remainder) = data.as_chunks::<2>();
    for word in words {
        sum = sum.wrapping_add(u16::from_be_bytes(*word) as u32);
    }
    if let Some(&last) = remainder.first() {
        sum = sum.wrapping_add((last as u32) << 8);
    }
    sum
}

fn csum_fold(mut sum: u32) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff).wrapping_add(sum >> 16);
    }
    sum as u16
}

fn internet_checksum(data: &[u8]) -> u16 {
    let value = !csum_fold(csum_add(0, data));
    if value == 0 { 0xffff } else { value }
}

/// Ones-complement sum (not folded, not inverted) of a TCP pseudo-header.
fn pseudo_header_sum(src: &[u8], dst: &[u8], l4_len: usize) -> u32 {
    let mut sum = csum_add(0, src);
    sum = csum_add(sum, dst);
    sum = sum.wrapping_add(l4_len as u16 as u32);
    sum.wrapping_add(6)
}

/// Parsed TCP packet layout shared by the GRO splitter and GSO coalescer.
#[derive(Clone, Copy)]
struct TcpPacketInfo {
    is_v6: bool,
    ip_hlen: usize,
    tcp_hlen: usize,
    addr_len: usize,
    seq: u32,
    ack: u32,
    flags: u8,
    payload_len: usize,
}

impl TcpPacketInfo {
    fn header_len(&self) -> usize {
        self.ip_hlen + self.tcp_hlen
    }
    fn src_range(&self) -> (usize, usize) {
        if self.is_v6 { (8, 24) } else { (12, 16) }
    }
    fn dst_range(&self) -> (usize, usize) {
        let (_src_start, src_end) = self.src_range();
        (src_end, src_end + self.addr_len)
    }
}

/// Parses an unfragmented IPv4/IPv6 TCP packet whose IP length fields match
/// its slice length. Anything else (truncated, fragmented, non-TCP, IPv6
/// extension headers) returns `None` so callers drop or skip it.
fn parse_tcp_packet(pkt: &[u8]) -> Option<TcpPacketInfo> {
    let first = *pkt.first()?;
    let (is_v6, ip_hlen, addr_len) = match first >> 4 {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = (first & 0x0f) as usize;
            if ihl < 5 || u16::from_be_bytes([pkt[2], pkt[3]]) as usize != pkt.len() {
                return None;
            }
            // MF set or a fragment offset means this is not a whole segment.
            if pkt[6] & 0x20 != 0 || pkt[6] & 0x1f != 0 || pkt[7] != 0 {
                return None;
            }
            if pkt[9] != 6 {
                return None;
            }
            (false, ihl * 4, 4)
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            if u16::from_be_bytes([pkt[4], pkt[5]]) as usize != pkt.len() - 40 {
                return None;
            }
            if pkt[6] != 6 {
                return None;
            }
            (true, 40, 16)
        }
        _ => return None,
    };
    let tcp_off = ip_hlen;
    if pkt.len() < tcp_off + 20 {
        return None;
    }
    let data_offset = (pkt[tcp_off + 12] >> 4) as usize;
    if data_offset < 5 {
        return None;
    }
    let tcp_hlen = data_offset * 4;
    if tcp_off + tcp_hlen > pkt.len() {
        return None;
    }
    Some(TcpPacketInfo {
        is_v6,
        ip_hlen,
        tcp_hlen,
        addr_len,
        seq: u32::from_be_bytes(pkt[tcp_off + 4..tcp_off + 8].try_into().ok()?),
        ack: u32::from_be_bytes(pkt[tcp_off + 8..tcp_off + 12].try_into().ok()?),
        flags: pkt[tcp_off + 13],
        payload_len: pkt.len() - tcp_off - tcp_hlen,
    })
}

/// Splits one GRO `superpacket` (bare IP packet, prefix already stripped)
/// into standard MTU segments. Per segment: IPv4 length/ID/checksum and
/// IPv6 payload length are fixed up, TCP sequence advances by the bytes
/// already emitted, CWR survives only on the first segment, and FIN/PSH
/// only on the last. The TCP checksum is cleared, not recomputed:
/// `beam-tun`'s `parse_tcp` never verifies inbound TCP checksums, so a
/// scalar sum over every payload byte would be pure waste. Splitting
/// stops at `max_segments`/`max_bytes` (the caller's remaining receive
/// queue budget) before allocating a segment that cannot be queued;
/// flag placement still uses the true segment count, so a truncated
/// tail keeps no FIN/PSH. Returns `None` on any malformed or over-bound
/// input instead of panicking or allocating past [`MAX_GRO_SEGMENTS`].
fn split_gro_superpacket(
    hdr: &VirtioNetHdr,
    packet: &[u8],
    max_segments: usize,
    max_bytes: usize,
) -> Option<Vec<Vec<u8>>> {
    let info = parse_tcp_packet(packet)?;
    match (hdr.gso_type & !VIRTIO_NET_HDR_GSO_ECN, info.is_v6) {
        (VIRTIO_NET_HDR_GSO_TCPV4, false) | (VIRTIO_NET_HDR_GSO_TCPV6, true) => {}
        _ => return None,
    }
    let gso_size = hdr.gso_size as usize;
    if gso_size == 0 || info.header_len() + gso_size > u16::MAX as usize {
        return None;
    }
    let header_len = info.header_len();
    let payload = &packet[header_len..];
    let segment_count = if payload.is_empty() {
        1
    } else {
        payload.len().div_ceil(gso_size)
    };
    if segment_count > MAX_GRO_SEGMENTS {
        return None;
    }
    let tcp_off = info.ip_hlen;
    let orig_id = if info.is_v6 {
        0
    } else {
        u16::from_be_bytes([packet[4], packet[5]])
    };
    let mut segments = Vec::with_capacity(segment_count.min(max_segments));
    let mut emitted_bytes = 0usize;
    let mut offset = 0usize;
    for index in 0..segment_count {
        let chunk_end = (offset + gso_size).min(payload.len());
        let chunk = &payload[offset..chunk_end];
        let segment_len = header_len + chunk.len();
        if segment_len > u16::MAX as usize {
            return None;
        }
        if segments.len() >= max_segments || emitted_bytes.saturating_add(segment_len) > max_bytes {
            break;
        }
        let mut segment = Vec::with_capacity(segment_len);
        segment.extend_from_slice(&packet[..header_len]);
        segment.extend_from_slice(chunk);

        let seq = info.seq.wrapping_add(offset as u32);
        segment[tcp_off + 4..tcp_off + 8].copy_from_slice(&seq.to_be_bytes());
        let mut flags = info.flags;
        if index > 0 {
            flags &= !TCP_FLAG_CWR;
        }
        if index + 1 < segment_count {
            flags &= !(TCP_FLAG_FIN | TCP_FLAG_PSH);
        }
        segment[tcp_off + 13] = flags;

        if info.is_v6 {
            let payload_len = (segment_len - 40) as u16;
            segment[4..6].copy_from_slice(&payload_len.to_be_bytes());
        } else {
            segment[2..4].copy_from_slice(&(segment_len as u16).to_be_bytes());
            let id = orig_id.wrapping_add(index as u16);
            segment[4..6].copy_from_slice(&id.to_be_bytes());
            segment[10..12].copy_from_slice(&[0, 0]);
            let check = internet_checksum(&segment[..info.ip_hlen]);
            segment[10..12].copy_from_slice(&check.to_be_bytes());
        }
        // Cleared, not recomputed (see doc comment): the copied
        // superpacket checksum is stale for a split segment.
        segment[tcp_off + 16..tcp_off + 18].copy_from_slice(&[0, 0]);
        emitted_bytes += segment_len;
        segments.push(segment);
        offset = chunk_end;
    }
    Some(segments)
}

/// Coalescing facts for one validated GSO run.
#[derive(Clone, Copy)]
struct GsoRunInfo {
    is_v6: bool,
    ip_hlen: usize,
    tcp_hlen: usize,
    mss: usize,
    total_payload: usize,
}

/// Finds the maximal GSO-coalesceable run starting at `start`. Returns the
/// run length (0 or 1 mean "send plain") and facts when the length is at
/// least 2. A run needs same-flow contiguous segments with one MSS, equal
/// headers apart from per-segment fields, no SYN/RST, and FIN only on the
/// final segment; the whole superpacket fits the 16-bit IP length fields.
fn coalesce_prefix(packets: &[Vec<u8>], start: usize) -> (usize, Option<GsoRunInfo>) {
    let Some(first) = packets.get(start) else {
        return (0, None);
    };
    let Some(first_info) = parse_tcp_packet(first) else {
        return (0, None);
    };
    if first_info.payload_len == 0
        || first_info.flags & (TCP_FLAG_SYN | TCP_FLAG_RST | TCP_FLAG_FIN) != 0
        || first_info.flags & TCP_FLAG_GSO_EXCLUDED != 0
    {
        return (0, None);
    }
    let mss = first_info.payload_len;
    let mut total_payload = mss;
    let mut run = 1usize;
    let limit = packets.len().min(start.saturating_add(MAX_GSO_RUN));
    for pkt in packets.iter().take(limit).skip(start + 1) {
        let Some(info) = parse_tcp_packet(pkt) else {
            break;
        };
        if !gso_segment_matches(first, &first_info, pkt, &info) {
            break;
        }
        let expected_seq = first_info.seq.wrapping_add(total_payload as u32);
        if info.seq != expected_seq
            || info.payload_len == 0
            || info.payload_len > mss
            || info.flags & (TCP_FLAG_SYN | TCP_FLAG_RST) != 0
            || info.flags & TCP_FLAG_GSO_EXCLUDED != 0
        {
            break;
        }
        if first_info.header_len() + total_payload + info.payload_len > u16::MAX as usize {
            break;
        }
        total_payload += info.payload_len;
        run += 1;
        if info.payload_len < mss || info.flags & TCP_FLAG_FIN != 0 {
            break;
        }
    }
    if run < 2 {
        return (run, None);
    }
    (
        run,
        Some(GsoRunInfo {
            is_v6: first_info.is_v6,
            ip_hlen: first_info.ip_hlen,
            tcp_hlen: first_info.tcp_hlen,
            mss,
            total_payload,
        }),
    )
}

/// Same-flow/header equality for two coalesce candidates, ignoring the
/// fields the kernel rewrites per segment (IP length/ID/checksum, TCP
/// sequence/checksum) and the FIN/PSH/CWR bits it re-derives.
fn gso_segment_matches(
    first: &[u8],
    first_info: &TcpPacketInfo,
    pkt: &[u8],
    info: &TcpPacketInfo,
) -> bool {
    if first_info.is_v6 != info.is_v6
        || first_info.ip_hlen != info.ip_hlen
        || first_info.tcp_hlen != info.tcp_hlen
        || first_info.ack != info.ack
    {
        return false;
    }
    let (fs, fe) = first_info.src_range();
    let (s, e) = info.src_range();
    let (fd, fde) = first_info.dst_range();
    let (d, de) = info.dst_range();
    if first[fs..fe] != pkt[s..e] || first[fd..fde] != pkt[d..de] {
        return false;
    }
    // Ports and window/options ride along in the masked header compare;
    // the flag byte compares with the GSO-variable bits masked out.
    if first_info.flags & !TCP_FLAG_GSO_VARIABLE != info.flags & !TCP_FLAG_GSO_VARIABLE {
        return false;
    }
    let tcp_off = first_info.ip_hlen;
    let mutable = |i: usize| {
        (if first_info.is_v6 {
            (4..6).contains(&i)
        } else {
            (2..6).contains(&i) || (10..12).contains(&i)
        }) || (tcp_off + 4..tcp_off + 8).contains(&i)
            || i == tcp_off + 13
            || (tcp_off + 16..tcp_off + 18).contains(&i)
    };
    (0..first_info.header_len()).all(|i| mutable(i) || first[i] == pkt[i])
}

/// Builds one GSO frame for a validated run into `out`: a
/// `VIRTIO_NET_HDR_F_NEEDS_CSUM` header, the first segment's IP/TCP header
/// with superpacket lengths (and IPv4 header checksum) fixed up, the
/// pseudo-header checksum placeholder in the TCP checksum field, and all
/// payloads concatenated. `info` is the `GsoRunInfo` the caller's
/// `coalesce_prefix` scan already produced, so building the frame never
/// rescans the run. Returns `None` for a run shorter than two packets or
/// a first packet the scan facts do not describe.
fn build_gso_frame_into(
    run_packets: &[Vec<u8>],
    info: &GsoRunInfo,
    out: &mut Vec<u8>,
) -> Option<()> {
    if run_packets.len() < 2 {
        return None;
    }
    let first = &run_packets[0];
    let first_info = parse_tcp_packet(first)?;
    let header_len = first_info.header_len();
    out.clear();
    out.resize(VIRTIO_NET_HDR_LEN, 0);
    out.extend_from_slice(&first[..header_len]);
    for pkt in run_packets {
        out.extend_from_slice(&pkt[header_len..]);
    }
    let ip_start = VIRTIO_NET_HDR_LEN;
    let tcp_field = ip_start + info.ip_hlen + 16;
    if info.is_v6 {
        let payload_len = (info.tcp_hlen + info.total_payload) as u16;
        out[ip_start + 4..ip_start + 6].copy_from_slice(&payload_len.to_be_bytes());
    } else {
        let total_len = (header_len + info.total_payload) as u16;
        out[ip_start + 2..ip_start + 4].copy_from_slice(&total_len.to_be_bytes());
        out[ip_start + 10..ip_start + 12].copy_from_slice(&[0, 0]);
        let check = internet_checksum(&out[ip_start..ip_start + info.ip_hlen]);
        out[ip_start + 10..ip_start + 12].copy_from_slice(&check.to_be_bytes());
    }
    // The kernel stamps FIN/PSH on the final segment only when the
    // template header carries them; OR the last segment's bits in so a
    // FIN/PSH there is not silently dropped.
    let last_flags = parse_tcp_packet(run_packets.last()?)?.flags;
    out[ip_start + info.ip_hlen + 13] |= last_flags & (TCP_FLAG_FIN | TCP_FLAG_PSH);
    let (src_lo, src_hi) = first_info.src_range();
    let (dst_lo, dst_hi) = first_info.dst_range();
    let psum = pseudo_header_sum(
        &out[ip_start + src_lo..ip_start + src_hi],
        &out[ip_start + dst_lo..ip_start + dst_hi],
        info.tcp_hlen + info.total_payload,
    );
    // Kernel CHECKSUM_PARTIAL completion combines this inverted pseudo sum
    // with the header+payload sum (the WireGuard TUN GSO convention).
    let placeholder = !csum_fold(psum);
    out[tcp_field..tcp_field + 2].copy_from_slice(&placeholder.to_be_bytes());
    let hdr = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: if info.is_v6 {
            VIRTIO_NET_HDR_GSO_TCPV6
        } else {
            VIRTIO_NET_HDR_GSO_TCPV4
        },
        hdr_len: header_len as u16,
        gso_size: info.mss as u16,
        csum_start: info.ip_hlen as u16,
        csum_offset: 16,
    };
    if !hdr.encode(&mut out[..VIRTIO_NET_HDR_LEN]) {
        return None;
    }
    Some(())
}

/// Builds a plain (GSO_NONE) vnet-header frame into `out`.
fn build_plain_frame_into(packet: &[u8], out: &mut Vec<u8>) {
    out.clear();
    out.resize(VIRTIO_NET_HDR_LEN, 0);
    let plain = VirtioNetHdr {
        gso_type: VIRTIO_NET_HDR_GSO_NONE,
        ..VirtioNetHdr::default()
    };
    let _ = plain.encode(&mut out[..VIRTIO_NET_HDR_LEN]);
    out.extend_from_slice(packet);
}

impl TunDevice for AsyncLinuxTun {
    fn mtu(&self) -> usize {
        self.mtu
    }

    fn tx_gso(&self) -> bool {
        // Cached from `LinuxTun::has_vnet_hdr()` at open; the same flag
        // gates every vnet-header path in this adapter.
        self.vnet_hdr
    }

    async fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.vnet_hdr {
            return self.recv_vnet(buf).await;
        }
        // Bounded `Interrupted` retries (mirrors the TUN write): a signal
        // flood surfaces an error instead of spinning on this packet forever.
        let mut interrupted = 0u32;
        loop {
            match self.inner.get_ref().read_packet(buf) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "TUN device returned EOF",
                    ));
                }
                Ok(n) => return Ok(n),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                    interrupted += 1;
                    if interrupted > MAX_INTERRUPTED {
                        return Err(err);
                    }
                    continue;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => return Err(err),
            }
        }
        // Transition from direct non-blocking read to readiness wait: start
        // the wait phase with a fresh EINTR budget, but do NOT reset inside
        // the loop (an unconsumed packet keeps the fd readable, so resetting
        // per iteration would defeat the bound under a signal flood).
        interrupted = 0;
        loop {
            let mut guard = self.inner.readable().await?;
            match guard.try_io(|inner| inner.get_ref().read_packet(buf)) {
                Ok(Ok(0)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "TUN device returned EOF",
                    ));
                }
                Ok(Ok(n)) => return Ok(n),
                Ok(Err(err)) if err.kind() == io::ErrorKind::Interrupted => {
                    interrupted += 1;
                    if interrupted > MAX_INTERRUPTED {
                        return Err(err);
                    }
                    continue;
                }
                Ok(Err(err)) => return Err(err),
                Err(_would_block) => continue,
            }
        }
    }

    fn try_recv_into(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        if self.vnet_hdr {
            return self.try_recv_vnet(buf);
        }
        let mut interrupted = 0u32;
        loop {
            match self.inner.get_ref().read_packet(buf) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "TUN device returned EOF",
                    ));
                }
                Ok(n) => return Ok(Some(n)),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                    interrupted += 1;
                    if interrupted > MAX_INTERRUPTED {
                        return Err(err);
                    }
                    continue;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                Err(err) => return Err(err),
            }
        }
    }

    async fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        if self.vnet_hdr {
            build_plain_frame_into(packet, &mut self.tx_scratch);
            return self.write_packet_wait(&self.tx_scratch).await;
        }
        self.write_packet_wait(packet).await
    }

    async fn send_batch(&mut self, packets: &[Vec<u8>]) -> (usize, Option<io::Error>) {
        if self.vnet_hdr {
            return self.send_batch_vnet(packets).await;
        }
        // One shared deadline for the whole flush: a stalled device costs
        // ~one budget total. Each packet still makes its first instant
        // direct attempt even past the deadline (see `write_packet_until`);
        // a `WouldBlock` there surfaces `TimedOut` immediately with no
        // extra wait, and the caller drops/counts the remainder.
        let deadline = tokio::time::Instant::now() + self.tx_writable_timeout;
        for (index, packet) in packets.iter().enumerate() {
            if let Err(err) = self.write_packet_until(packet, deadline).await {
                return (index, Some(err));
            }
        }
        (packets.len(), None)
    }
}

impl AsyncLinuxTun {
    /// Vnet-header `send_batch`: coalesceable TCP runs go out as one GSO
    /// superpacket write; every other packet gets a `GSO_NONE` prefix. The
    /// returned index counts input packets, so a failed superpacket write
    /// reports the run's first packet and the caller retries from there.
    async fn send_batch_vnet(&mut self, packets: &[Vec<u8>]) -> (usize, Option<io::Error>) {
        let deadline = tokio::time::Instant::now() + self.tx_writable_timeout;
        // Once the kernel rejects one GSO superpacket, every remaining
        // packet in this batch goes out plain instead of retrying (and
        // failing) the same way per run. Across batches the reject streak
        // latches `gso_disabled` on the device after
        // `GSO_MAX_CONSECUTIVE_REJECTS` consecutive rejects, so a kernel
        // without GSO stops costing one failed superpacket per batch.
        let mut batch_gso_disabled = self.gso_disabled;
        let mut index = 0usize;
        while index < packets.len() {
            let (run, info) = if batch_gso_disabled {
                (0, None)
            } else {
                coalesce_prefix(packets, index)
            };
            if let Some(info) = info
                && run >= 2
            {
                let framed =
                    build_gso_frame_into(&packets[index..index + run], &info, &mut self.tx_scratch);
                if framed.is_some() {
                    match self.write_packet_until(&self.tx_scratch, deadline).await {
                        Ok(()) => {
                            self.gso_reject_streak = 0;
                            index += run;
                            continue;
                        }
                        Err(err) if gso_write_fallback(&err) => {
                            // Nothing was queued for the rejected
                            // superpacket; retry the whole run plain
                            // below so zero packets are dropped.
                            batch_gso_disabled = true;
                            self.gso_reject_streak = self.gso_reject_streak.saturating_add(1);
                            if self.gso_reject_streak >= GSO_MAX_CONSECUTIVE_REJECTS {
                                self.gso_disabled = true;
                            }
                        }
                        Err(err) => return (index, Some(err)),
                    }
                }
                // The frame build disagreed with the run scan
                // (unreachable in practice), or GSO was just rejected:
                // fall through and send this packet plain; the loop
                // replays the rest.
            }
            build_plain_frame_into(&packets[index], &mut self.tx_scratch);
            match self.write_packet_until(&self.tx_scratch, deadline).await {
                Ok(()) => index += 1,
                Err(err) => return (index, Some(err)),
            }
        }
        (packets.len(), None)
    }
}

/// Configures IP address, MTU, link UP, optional default split-routes
/// (`0.0.0.0/1`, `128.0.0.0/1`, IPv6 `::/1`, `8000::/1`), bypass routes for
/// the `beam` server, local DNS upstream, and `[bypass]` CIDRs/domains on Linux.
///
/// Tracks every route it installs so both partial `setup()` failures and clean
/// shutdowns roll back **only** the routes installed by this guard.
pub struct LinuxRouteGuard {
    ifname: String,
    auto_route: bool,
    routes_state_path: PathBuf,
    tun_v4_net: Option<IpNet>,
    /// Every server candidate IP; one host bypass route is tracked per
    /// entry in the parallel `server_bypass_routes` /
    /// `server_bypass_preexisting` vecs.
    server_ips: Vec<IpAddr>,
    local_dns_ip: Option<IpAddr>,
    /// TUN peer re-applied as per-link DNS on every gateway reconcile, so a
    /// systemd-resolved restart cannot silently drop it.
    tun_dns_peer: Option<Ipv4Addr>,
    configured_bypass_v4: Vec<String>,
    configured_bypass_v6: Vec<String>,
    dynamic_bypass_v4: VecDeque<(Ipv4Addr, Instant)>,
    dynamic_bypass_v6: VecDeque<(Ipv6Addr, Instant)>,
    current_gw: PhysicalGateways,
    installed_v4_low: bool,
    installed_v4_high: bool,
    installed_v6_low: bool,
    installed_v6_high: bool,
    server_bypass_routes: Vec<Option<(IpAddr, Option<String>, String)>>,
    server_bypass_preexisting: Vec<bool>,
    local_dns_bypass_route: Option<(IpAddr, Option<String>, String)>,
    local_dns_bypass_preexisting: bool,
    extra_bypass_v4: Vec<(String, Option<String>, String)>,
    extra_bypass_v6: Vec<(String, Option<String>, String)>,
}

/// A single bypass route persisted to `/run/beam-client/routes.state` for
/// crash-recovery cleanup (`--cleanup-routes`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistedRoute {
    /// Address family: `4` (IPv4) or `6` (IPv6).
    pub family: u8,
    /// Prefix in CIDR notation (e.g. `203.0.113.10/32`).
    pub prefix: String,
    /// Optional gateway IP (`via <gw>`).
    pub gateway: Option<String>,
    /// Output network device (`dev <dev>`).
    pub dev: String,
}

impl LinuxRouteGuard {
    /// Brings up `ifname` with `cidr` and `mtu`. When `auto_route` is `true`,
    /// installs bypass routes first, then routes IPv4 (`0.0.0.0/1`, `128.0.0.0/1`)
    /// and IPv6 (`::/1`, `8000::/1`) through `ifname`.
    ///
    /// Fail-closed: if no physical default gateway exists at startup, TUN split
    /// routes are still installed so traffic never leaks in the clear.
    #[allow(clippy::too_many_arguments)]
    pub fn setup(
        ifname: &str,
        cidr: &str,
        mtu: usize,
        auto_route: bool,
        server_ips: Vec<IpAddr>,
        local_dns_ip: Option<IpAddr>,
        tun_dns_peer: Option<Ipv4Addr>,
        bypass_cidrs: &[String],
    ) -> io::Result<Self> {
        Self::setup_with_state(
            ifname,
            cidr,
            mtu,
            auto_route,
            server_ips,
            local_dns_ip,
            tun_dns_peer,
            bypass_cidrs,
            PathBuf::from(DEFAULT_ROUTES_STATE_PATH),
        )
    }

    /// Same as [`Self::setup`] with an explicit route-state path, so a test can
    /// exercise a partial failure without touching the host filesystem.
    #[allow(clippy::too_many_arguments)]
    pub fn setup_with_state(
        ifname: &str,
        cidr: &str,
        mtu: usize,
        auto_route: bool,
        server_ips: Vec<IpAddr>,
        local_dns_ip: Option<IpAddr>,
        tun_dns_peer: Option<Ipv4Addr>,
        bypass_cidrs: &[String],
        routes_state_path: PathBuf,
    ) -> io::Result<Self> {
        run_ip(&["addr", "replace", cidr, "dev", ifname])?;
        run_ip(&["link", "set", "dev", ifname, "mtu", &mtu.to_string(), "up"])?;
        // Best-effort: a healthy txqueuelen keeps bursts from hitting the
        // 500-packet default and paying writability waits, but a kernel or
        // iproute2 build that rejects it must not fail TUN setup — the
        // default queue still works, just with more backpressure.
        if let Err(err) = run_ip(&[
            "link",
            "set",
            "dev",
            ifname,
            "txqueuelen",
            &TUN_TXQUEUELEN.to_string(),
        ]) {
            debug!(
                dev = %ifname,
                error = %err,
                txqueuelen = TUN_TXQUEUELEN,
                "could not set TUN txqueuelen; keeping the kernel default"
            );
        }

        let configured_bypass_v4: Vec<String> = bypass_cidrs
            .iter()
            .filter(|c| is_ipv4_cidr(c))
            .map(|c| canonical_cidr(c).unwrap_or_else(|| c.clone()))
            .collect();
        let configured_bypass_v6: Vec<String> = bypass_cidrs
            .iter()
            .filter(|c| is_ipv6_cidr(c))
            .map(|c| canonical_cidr(c).unwrap_or_else(|| c.clone()))
            .collect();

        let mut guard = Self {
            ifname: ifname.to_owned(),
            auto_route,
            routes_state_path,
            tun_v4_net: IpNet::parse_cidr(cidr),
            server_bypass_routes: vec![None; server_ips.len()],
            server_bypass_preexisting: vec![false; server_ips.len()],
            server_ips,
            local_dns_ip,
            tun_dns_peer,
            configured_bypass_v4,
            configured_bypass_v6,
            dynamic_bypass_v4: VecDeque::new(),
            dynamic_bypass_v6: VecDeque::new(),
            current_gw: PhysicalGateways::default(),
            installed_v4_low: false,
            installed_v4_high: false,
            installed_v6_low: false,
            installed_v6_high: false,
            local_dns_bypass_route: None,
            local_dns_bypass_preexisting: false,
            extra_bypass_v4: Vec::new(),
            extra_bypass_v6: Vec::new(),
        };

        if auto_route {
            // Reclaim any orphaned bypass routes left behind by an unclean exit
            // outside systemd before probing pre-existing routes.
            let _ = cleanup_persisted_routes(&guard.routes_state_path);
            let detected_gw = match detect_physical_gateways_excluding(ifname) {
                Ok(gw) => gw,
                Err(err) => {
                    warn!(error = %err, "physical gateway detection failed at startup; running fail-closed until the monitor retries");
                    PhysicalGateways::default()
                }
            };
            if detected_gw.v4.is_none() && detected_gw.v6.is_none() {
                warn!(
                    "no physical default gateway detected at startup; running fail-closed until network comes up"
                );
            }
            // Re-apply is part of every reconcile; it runs here, before
            // `update_bypass_gateway` takes its route decisions, so the
            // monitor can do the same before locking the guard.
            guard.reapply_resolved_link_dns();
            if !guard.update_bypass_gateway(&detected_gw, local_dns_ip) {
                warn!(
                    "initial bypass route reconcile incomplete due to ip lookup error; TUN split routes stay installed and monitor will retry"
                );
            }

            run_ip(&["route", "replace", "0.0.0.0/1", "dev", ifname])?;
            guard.installed_v4_low = true;
            run_ip(&["route", "replace", "128.0.0.0/1", "dev", ifname])?;
            guard.installed_v4_high = true;
            info!(dev = %ifname, "installed IPv4 TUN split routes (0.0.0.0/1, 128.0.0.0/1)");

            // Route IPv6 into the TUN as well so dual-stack hosts do not leak
            // IPv6 outside the tunnel; ignore on IPv4-only kernels.
            match run_ip(&["-6", "addr", "replace", "fd00:be:a::1/126", "dev", ifname]) {
                Ok(()) => {
                    run_ip(&["-6", "route", "replace", "::/1", "dev", ifname])?;
                    guard.installed_v6_low = true;
                    run_ip(&["-6", "route", "replace", "8000::/1", "dev", ifname])?;
                    guard.installed_v6_high = true;
                    info!(dev = %ifname, "installed IPv6 TUN split routes (::/1, 8000::/1)");
                }
                Err(err) => {
                    debug!(
                        dev = %ifname,
                        error = %err,
                        "IPv6 TUN address unavailable; skipping IPv6 split routes"
                    );
                }
            }

            // When built-in DNS interception is enabled on a systemd-resolved
            // desktop, point per-link DNS at the TUN peer IP so queries enter
            // `beamtun0` instead of leaking over the LAN router's /24 route.
            // systemd-resolved automatically reverts per-link DNS when the TUN closes.
            if tun_dns_peer.is_some() {
                // The `reapply_resolved_link_dns` above applied the per-link
                // DNS; every later health reconcile re-applies it before
                // locking this guard.
                // A global systemd-resolved drop-in that sets `DNS=` and
                // `Domains=~.` is also queried alongside the per-link DNS set
                // above, and removing it needs root, so name the files instead
                // of leaking silently.
                if let Some(warning) = resolved_global_dns_warning_default(auto_route) {
                    warn!("{warning}");
                }
            }
        }

        Ok(guard)
    }

    /// Returns `true` if `ip` lies inside the TUN IPv4 or IPv6 subnet.
    fn is_in_tun_subnet(&self, ip: IpAddr) -> bool {
        self.tun_v4_net.is_some_and(|net| net.contains(ip)) || TUN_V6_NET.contains(ip)
    }

    /// Returns `true` if every tracked bypass route is installed (or
    /// preserved as a pre-existing host route) and present in the kernel
    /// routing table.
    ///
    /// A lookup that cannot be completed ([`RouteCheck::Error`]) counts as
    /// missing (fail-closed): the monitor keeps retrying, while the rate-limited
    /// warning from the route snapshot carries the reason once per window.
    pub fn bypass_routes_installed(&self) -> bool {
        if !self.auto_route {
            return true;
        }
        let snapshot = RouteSnapshot::load(&self.current_gw);
        self.bypass_routes_installed_with(&self.current_gw, self.local_dns_ip, |flag, prefix| {
            snapshot.check(flag, prefix)
        })
        .is_installed()
    }

    fn bypass_routes_installed_with<F>(
        &self,
        gw: &PhysicalGateways,
        local_dns: Option<IpAddr>,
        mut check: F,
    ) -> BypassRouteState
    where
        F: FnMut(&str, &str) -> RouteCheck,
    {
        if !self.auto_route {
            return BypassRouteState::Installed;
        }
        let mut state = BypassRouteState::Installed;
        let mut checked = |flag: &str, prefix: &str| {
            let result = check(flag, prefix);
            if let Some(err) = result.error() {
                debug!(prefix = %prefix, error = %err, "bypass route lookup unresolved");
            }
            result
        };
        for (idx, ip) in self.server_ips.iter().enumerate() {
            if !ip.is_loopback() && gateway_for_ip(gw, *ip).is_some() {
                let tracked = self
                    .server_bypass_routes
                    .get(idx)
                    .is_some_and(|route| route.is_some());
                let preexisting = self
                    .server_bypass_preexisting
                    .get(idx)
                    .copied()
                    .unwrap_or(false);
                if !tracked && !preexisting {
                    state = state.merge(BypassRouteState::Absent);
                } else {
                    let (flag, prefix) = host_route_args(*ip);
                    state = state.merge(checked(flag, &prefix).into());
                }
            }
        }
        if let Some(dns_ip) = local_dns
            && !dns_ip.is_loopback()
            && !self.server_ips.contains(&dns_ip)
            && !self.is_in_tun_subnet(dns_ip)
            && gateway_for_ip(gw, dns_ip).is_some()
        {
            if self.local_dns_bypass_route.is_none() && !self.local_dns_bypass_preexisting {
                state = state.merge(BypassRouteState::Absent);
            } else {
                let (flag, prefix) = host_route_args(dns_ip);
                state = state.merge(checked(flag, &prefix).into());
            }
        }
        if gw.v4.is_some() {
            for cidr in &self.configured_bypass_v4 {
                state = state.merge(checked("-4", cidr).into());
            }
            for &(ip, _) in &self.dynamic_bypass_v4 {
                let prefix = format!("{ip}/32");
                state = state.merge(checked("-4", &prefix).into());
            }
        }
        if gw.v6.is_some() {
            for cidr in &self.configured_bypass_v6 {
                state = state.merge(checked("-6", cidr).into());
            }
            for &(ip, _) in &self.dynamic_bypass_v6 {
                let prefix = format!("{ip}/128");
                state = state.merge(checked("-6", &prefix).into());
            }
        }
        state
    }

    /// Expires tracked dynamic bypass routes on a quiet host. DNS hits still
    /// re-stamp their timestamp; this only applies the same bounded TTL eviction.
    pub fn sweep_expired_dynamic_bypass(&mut self) {
        let now = Instant::now();
        self.evict_v4(now, false);
        self.evict_v6(now, false);
    }

    /// Re-applies the TUN peer as per-link DNS on systemd-resolved.
    ///
    /// Idempotent: a systemd-resolved restart drops per-link DNS, and the
    /// periodic health tick calls this so recovery does not wait for a
    /// gateway change. No-op when no TUN DNS peer is configured.
    pub fn reapply_resolved_link_dns(&self) {
        if let Some(peer) = self.tun_dns_peer {
            configure_resolved_link_dns(&self.ifname, peer);
        }
    }

    /// Immutable `(ifname, TUN DNS peer)` for lock-free re-apply: the
    /// health monitor copies this under a brief lock, drops the lock, and
    /// runs `resolvectl` via [`reapply_resolved_link_dns_for`] before
    /// locking the guard for route work.
    pub fn resolved_link_dns_target(&self) -> Option<(String, Ipv4Addr)> {
        self.tun_dns_peer.map(|peer| (self.ifname.clone(), peer))
    }

    /// Migrates server, local-DNS, and bypass CIDR/domain routes to `new_gw`
    /// while keeping TUN split routes active (fail-closed kill-switch) and
    /// preserving any pre-existing exact routes in the main table.
    ///
    /// Tuple-aware: one snapshot supplies the actual `(via, dev)` of every
    /// kernel route. A route that already matches the desired tuple is left
    /// completely alone (no `route del` blackhole window); a route still
    /// carrying our tracked stale tuple is moved with one atomic
    /// `route replace`; only a route missing from the snapshot takes the
    /// delete-tracked-then-recheck path, and a foreign tuple is preserved
    /// untouched. A failed lookup (`ip` missing, transient non-zero exit, or
    /// a `linkdown` route) is never treated as "route absent": that route
    /// keeps its last-known tracked state.
    ///
    /// Returns whether every required bypass route is installed after this
    /// reconcile, computed from the reconcile outcome itself (no second
    /// snapshot), so callers schedule their retry from this value alone.
    pub fn update_bypass_gateway(
        &mut self,
        new_gw: &PhysicalGateways,
        new_local_dns: Option<IpAddr>,
    ) -> bool {
        if !self.auto_route {
            return true;
        }
        let snapshot = RouteSnapshot::load(new_gw);
        let state = self.bypass_routes_installed_with(new_gw, new_local_dns, |flag, prefix| {
            snapshot.check(flag, prefix)
        });
        // A genuine miss authorizes the reinstall. When any route is an error
        // or unusable, keep the last-known routes and let the caller retry.
        if state == BypassRouteState::Error {
            return false;
        }

        let old_local_dns = self.local_dns_ip;
        let now = Instant::now();
        self.dynamic_bypass_v4
            .retain(|(_, ts)| now.saturating_duration_since(*ts) < DYNAMIC_BYPASS_TTL);
        self.dynamic_bypass_v6
            .retain(|(_, ts)| now.saturating_duration_since(*ts) < DYNAMIC_BYPASS_TTL);

        let mut complete = true;
        let mut recheck: Option<RouteSnapshot> = None;

        // Tracked extras whose prefix is no longer required (expired dynamic
        // route, or a family that lost its gateway) are removed by their
        // tracked tuple. A failed removal keeps the entry tracked so
        // `persist_routes_state` and `Drop` retry it instead of orphaning it
        // behind a stale `routes.state`.
        let required_v4: Vec<String> = if new_gw.v4.is_some() {
            let mut required = self.configured_bypass_v4.clone();
            required.extend(
                self.dynamic_bypass_v4
                    .iter()
                    .map(|(ip, _)| format!("{ip}/32")),
            );
            required
        } else {
            Vec::new()
        };
        let mut kept_v4 = Vec::new();
        for entry in self.extra_bypass_v4.drain(..) {
            if required_v4.contains(&entry.0) {
                kept_v4.push(entry);
            } else if remove_v4_bypass(&entry.0, entry.1.as_deref(), &entry.2).is_err() {
                complete = false;
                kept_v4.push(entry);
            }
        }
        self.extra_bypass_v4 = kept_v4;
        let required_v6: Vec<String> = if new_gw.v6.is_some() {
            let mut required = self.configured_bypass_v6.clone();
            required.extend(
                self.dynamic_bypass_v6
                    .iter()
                    .map(|(ip, _)| format!("{ip}/128")),
            );
            required
        } else {
            Vec::new()
        };
        let mut kept_v6 = Vec::new();
        for entry in self.extra_bypass_v6.drain(..) {
            if required_v6.contains(&entry.0) {
                kept_v6.push(entry);
            } else if remove_v6_bypass(&entry.0, entry.1.as_deref(), &entry.2).is_err() {
                complete = false;
                kept_v6.push(entry);
            }
        }
        self.extra_bypass_v6 = kept_v6;

        // Zip the candidate with its parallel slots: a desynced vector
        // truncates instead of panicking a route-monitor tick.
        for ((ip, slot), preexisting) in self
            .server_ips
            .clone()
            .into_iter()
            .zip(self.server_bypass_routes.iter_mut())
            .zip(self.server_bypass_preexisting.iter_mut())
        {
            if ip.is_loopback() {
                continue;
            }
            let Some((maybe_gw, dev)) = gateway_for_ip(new_gw, ip) else {
                // No gateway for this family: drop our tracked route by its
                // own tuple; a foreign route is never matched by that del.
                if let Some(route) = slot.take()
                    && remove_host_bypass(route.0, route.1.as_deref(), &route.2).is_err()
                {
                    complete = false;
                    *slot = Some(route);
                }
                continue;
            };
            let tracked = slot
                .as_ref()
                .map(|(_, tracked_gw, tracked_dev)| (tracked_gw.clone(), tracked_dev.clone()));
            let (flag, prefix) = host_route_args(ip);
            let outcome = reconcile_bypass_route(
                flag,
                &prefix,
                maybe_gw.as_deref(),
                dev,
                tracked.as_ref(),
                &snapshot,
                &mut recheck,
                new_gw,
            );
            match outcome {
                ReconcileOutcome::DesiredExisting => {
                    if slot.is_some() {
                        *slot = Some((ip, maybe_gw.clone(), dev.clone()));
                    } else {
                        *preexisting = true;
                    }
                }
                ReconcileOutcome::Installed => {
                    *preexisting = false;
                    *slot = Some((ip, maybe_gw.clone(), dev.clone()));
                }
                ReconcileOutcome::Preserved => {
                    info!(ip = %ip, "preserving pre-existing exact route for beam server");
                    *slot = None;
                    *preexisting = true;
                }
                ReconcileOutcome::FailedKeep => complete = false,
                ReconcileOutcome::FailedRemoved => {
                    complete = false;
                    *slot = None;
                    *preexisting = false;
                }
            }
        }

        // A tracked local-DNS route for a superseded DNS address is stale:
        // remove it by its own tuple before reconciling the new address.
        // Peek before `take()`: taking unconditionally dropped the tracked
        // route on every unchanged-DNS reconcile.
        let mut superseded_dns_removal_pending = false;
        if self
            .local_dns_bypass_route
            .as_ref()
            .is_some_and(|route| Some(route.0) != new_local_dns)
            && let Some(route) = self.local_dns_bypass_route.take()
        {
            if remove_host_bypass(route.0, route.1.as_deref(), &route.2).is_err() {
                complete = false;
                self.local_dns_bypass_route = Some(route);
                superseded_dns_removal_pending = true;
            } else {
                self.local_dns_bypass_preexisting = false;
            }
        }

        // Unchanged local DNS with no gateway for its family: drop the
        // tracked route by its own tuple (mirrors the server branch) so a
        // dead-gateway route does not persist.
        if old_local_dns == new_local_dns
            && let Some(dns_ip) = new_local_dns
            && !dns_ip.is_loopback()
            && !self.server_ips.contains(&dns_ip)
            && !self.is_in_tun_subnet(dns_ip)
            && gateway_for_ip(new_gw, dns_ip).is_none()
            && let Some(route) = self.local_dns_bypass_route.take()
        {
            if remove_host_bypass(route.0, route.1.as_deref(), &route.2).is_err() {
                complete = false;
                self.local_dns_bypass_route = Some(route);
            } else {
                self.local_dns_bypass_preexisting = false;
            }
        }

        // A failed superseded-DNS removal restores the old tracked route;
        // reconciling the new address now would overwrite or drop that
        // tracked slot and orphan the old kernel route. Skip until a later
        // reconcile removes the superseded route cleanly.
        if !superseded_dns_removal_pending
            && let Some(dns_ip) = new_local_dns
            && !dns_ip.is_loopback()
            && !self.server_ips.contains(&dns_ip)
            && !self.is_in_tun_subnet(dns_ip)
            && let Some((maybe_gw, dev)) = gateway_for_ip(new_gw, dns_ip)
        {
            // Only a tracked route for this very address may classify as
            // tracked-stale; a restored superseded route's tuple must not
            // match (and replace) a foreign route on the new prefix.
            let tracked = self
                .local_dns_bypass_route
                .as_ref()
                .filter(|(route_ip, _, _)| *route_ip == dns_ip)
                .map(|(_, tracked_gw, tracked_dev)| (tracked_gw.clone(), tracked_dev.clone()));
            let (flag, prefix) = host_route_args(dns_ip);
            let outcome = reconcile_bypass_route(
                flag,
                &prefix,
                maybe_gw.as_deref(),
                dev,
                tracked.as_ref(),
                &snapshot,
                &mut recheck,
                new_gw,
            );
            match outcome {
                ReconcileOutcome::DesiredExisting => {
                    if self.local_dns_bypass_route.is_some() {
                        self.local_dns_bypass_route = Some((dns_ip, maybe_gw.clone(), dev.clone()));
                    } else {
                        self.local_dns_bypass_preexisting = true;
                    }
                }
                ReconcileOutcome::Installed => {
                    self.local_dns_bypass_preexisting = false;
                    self.local_dns_bypass_route = Some((dns_ip, maybe_gw.clone(), dev.clone()));
                }
                ReconcileOutcome::Preserved => {
                    debug!(ip = %dns_ip, "preserving pre-existing exact route for local DNS");
                    self.local_dns_bypass_route = None;
                    self.local_dns_bypass_preexisting = true;
                }
                ReconcileOutcome::FailedKeep => complete = false,
                ReconcileOutcome::FailedRemoved => {
                    complete = false;
                    self.local_dns_bypass_route = None;
                    self.local_dns_bypass_preexisting = false;
                }
            }
        }

        if let Some((maybe_gw, dev)) = new_gw.v4.as_ref() {
            let mut prefixes: Vec<String> = self.configured_bypass_v4.clone();
            prefixes.extend(
                self.dynamic_bypass_v4
                    .iter()
                    .map(|(ip, _)| format!("{ip}/32")),
            );
            for prefix in &prefixes {
                let tracked = self
                    .extra_bypass_v4
                    .iter()
                    .find(|(p, _, _)| p == prefix)
                    .map(|(_, tracked_gw, tracked_dev)| (tracked_gw.clone(), tracked_dev.clone()));
                let outcome = reconcile_bypass_route(
                    "-4",
                    prefix,
                    maybe_gw.as_deref(),
                    dev,
                    tracked.as_ref(),
                    &snapshot,
                    &mut recheck,
                    new_gw,
                );
                match outcome {
                    ReconcileOutcome::DesiredExisting => {
                        if let Some(entry) = self
                            .extra_bypass_v4
                            .iter_mut()
                            .find(|(p, _, _)| p == prefix)
                        {
                            entry.1 = maybe_gw.clone();
                            entry.2 = dev.clone();
                        }
                    }
                    ReconcileOutcome::Installed => {
                        self.extra_bypass_v4.retain(|(p, _, _)| p != prefix);
                        self.extra_bypass_v4
                            .push((prefix.clone(), maybe_gw.clone(), dev.clone()));
                    }
                    ReconcileOutcome::Preserved => {
                        debug!(cidr = %prefix, "preserving pre-existing exact IPv4 route");
                        self.extra_bypass_v4.retain(|(p, _, _)| p != prefix);
                    }
                    ReconcileOutcome::FailedKeep => complete = false,
                    ReconcileOutcome::FailedRemoved => {
                        complete = false;
                        self.extra_bypass_v4.retain(|(p, _, _)| p != prefix);
                    }
                }
            }
        }

        if let Some((maybe_gw, dev)) = new_gw.v6.as_ref() {
            let mut prefixes: Vec<String> = self.configured_bypass_v6.clone();
            prefixes.extend(
                self.dynamic_bypass_v6
                    .iter()
                    .map(|(ip, _)| format!("{ip}/128")),
            );
            for prefix in &prefixes {
                let tracked = self
                    .extra_bypass_v6
                    .iter()
                    .find(|(p, _, _)| p == prefix)
                    .map(|(_, tracked_gw, tracked_dev)| (tracked_gw.clone(), tracked_dev.clone()));
                let outcome = reconcile_bypass_route(
                    "-6",
                    prefix,
                    maybe_gw.as_deref(),
                    dev,
                    tracked.as_ref(),
                    &snapshot,
                    &mut recheck,
                    new_gw,
                );
                match outcome {
                    ReconcileOutcome::DesiredExisting => {
                        if let Some(entry) = self
                            .extra_bypass_v6
                            .iter_mut()
                            .find(|(p, _, _)| p == prefix)
                        {
                            entry.1 = maybe_gw.clone();
                            entry.2 = dev.clone();
                        }
                    }
                    ReconcileOutcome::Installed => {
                        self.extra_bypass_v6.retain(|(p, _, _)| p != prefix);
                        self.extra_bypass_v6
                            .push((prefix.clone(), maybe_gw.clone(), dev.clone()));
                    }
                    ReconcileOutcome::Preserved => {
                        debug!(cidr = %prefix, "preserving pre-existing exact IPv6 route");
                        self.extra_bypass_v6.retain(|(p, _, _)| p != prefix);
                    }
                    ReconcileOutcome::FailedKeep => complete = false,
                    ReconcileOutcome::FailedRemoved => {
                        complete = false;
                        self.extra_bypass_v6.retain(|(p, _, _)| p != prefix);
                    }
                }
            }
        }

        self.current_gw = new_gw.clone();
        // Do not advance past a pending superseded-DNS removal: the next
        // reconcile retries it (the tracked IP still differs from the new
        // DNS address) before installing the new address.
        if !superseded_dns_removal_pending {
            self.local_dns_ip = new_local_dns;
        }
        self.persist_routes_state();
        complete
    }

    /// Dynamically installs a `/32` or `/128` bypass route for an IP resolved
    /// from a configured `bypass.domains` entry (TTL-bounded and capped at
    /// [`MAX_DYNAMIC_BYPASS_IPS`] with FIFO eviction; preserves any pre-existing
    /// exact route and logs every installed route at `info` level for auditability).
    pub fn install_dynamic_bypass_ip(&mut self, ip: IpAddr) {
        if !self.auto_route
            || ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
            || self.server_ips.contains(&ip)
            || self.is_in_tun_subnet(ip)
        {
            return;
        }
        let now = Instant::now();
        match ip {
            IpAddr::V4(v4) => {
                if v4.is_link_local() || v4.is_broadcast() {
                    return;
                }
                let was_tracked =
                    if let Some(pos) = self.dynamic_bypass_v4.iter().position(|(a, _)| *a == v4) {
                        self.dynamic_bypass_v4.remove(pos);
                        self.dynamic_bypass_v4.push_back((v4, now));
                        true
                    } else {
                        false
                    };
                // Private RFC1918 destinations are only dynamically bypassed
                // when an active physical IPv4 gateway exists (and pre-existing
                // exact routes are never overwritten).
                let Some((maybe_gw, dev)) = self.current_gw.v4.clone() else {
                    if v4.is_private() {
                        debug!(%v4, "skipping private dynamic bypass.domains IP without IPv4 gateway");
                        return;
                    }
                    if !was_tracked {
                        self.evict_v4(now, true);
                        self.dynamic_bypass_v4.push_back((v4, now));
                    }
                    return;
                };
                self.evict_v4(now, !was_tracked);
                let host = format!("{v4}/32");
                match has_exact_route("-4", &host) {
                    RouteCheck::Absent => {}
                    RouteCheck::Present | RouteCheck::Unusable => {
                        debug!(prefix = %host, "preserving pre-existing exact route for bypass.domains IP");
                        return;
                    }
                    RouteCheck::Error(_) => {
                        debug!(prefix = %host, "route state unknown; deferring bypass.domains install to the retry path");
                        if !was_tracked {
                            self.dynamic_bypass_v4.push_back((v4, now));
                        }
                        return;
                    }
                }
                match install_v4_bypass(&host, maybe_gw.as_deref(), &dev) {
                    Ok(()) => {
                        info!(prefix = %host, via = ?maybe_gw, dev = %dev, "installed dynamic bypass.domains route");
                        if !was_tracked {
                            self.dynamic_bypass_v4.push_back((v4, now));
                        }
                        // A kept failed-eviction entry for this prefix must
                        // not duplicate or shadow the fresh install.
                        self.extra_bypass_v4.retain(|(p, _, _)| p != &host);
                        self.extra_bypass_v4.push((host, maybe_gw, dev));
                        self.persist_routes_state();
                    }
                    Err(err) => {
                        warn!(prefix = %host, dev = %dev, error = %err, "failed to install dynamic bypass.domains route");
                    }
                }
            }
            IpAddr::V6(v6) => {
                if v6.is_unicast_link_local() {
                    return;
                }
                let was_tracked =
                    if let Some(pos) = self.dynamic_bypass_v6.iter().position(|(a, _)| *a == v6) {
                        self.dynamic_bypass_v6.remove(pos);
                        self.dynamic_bypass_v6.push_back((v6, now));
                        true
                    } else {
                        false
                    };
                let Some((maybe_gw, dev)) = self.current_gw.v6.clone() else {
                    if v6.is_unique_local() {
                        debug!(%v6, "skipping ULA dynamic bypass.domains IP without IPv6 gateway");
                        return;
                    }
                    if !was_tracked {
                        self.evict_v6(now, true);
                        self.dynamic_bypass_v6.push_back((v6, now));
                    }
                    return;
                };
                self.evict_v6(now, !was_tracked);
                let host = format!("{v6}/128");
                match has_exact_route("-6", &host) {
                    RouteCheck::Absent => {}
                    RouteCheck::Present | RouteCheck::Unusable => {
                        debug!(prefix = %host, "preserving pre-existing exact route for bypass.domains IP");
                        return;
                    }
                    RouteCheck::Error(_) => {
                        debug!(prefix = %host, "route state unknown; deferring bypass.domains install to the retry path");
                        if !was_tracked {
                            self.dynamic_bypass_v6.push_back((v6, now));
                        }
                        return;
                    }
                }
                match install_v6_bypass(&host, maybe_gw.as_deref(), &dev) {
                    Ok(()) => {
                        info!(prefix = %host, via = ?maybe_gw, dev = %dev, "installed dynamic bypass.domains route");
                        if !was_tracked {
                            self.dynamic_bypass_v6.push_back((v6, now));
                        }
                        self.extra_bypass_v6.retain(|(p, _, _)| p != &host);
                        self.extra_bypass_v6.push((host, maybe_gw, dev));
                        self.persist_routes_state();
                    }
                    Err(err) => {
                        warn!(prefix = %host, dev = %dev, error = %err, "failed to install dynamic bypass.domains route");
                    }
                }
            }
        }
    }

    fn evict_v4(&mut self, now: Instant, enforce_cap: bool) {
        // Retry retained extras whose dynamic entry was already popped by
        // an earlier eviction whose delete failed. Without this they would
        // only be retried by a full gateway drain or `Drop`.
        let dynamic_prefixes: Vec<String> = self
            .dynamic_bypass_v4
            .iter()
            .map(|(ip, _)| format!("{ip}/32"))
            .collect();
        let configured = &self.configured_bypass_v4;
        let mut retried_orphan = false;
        self.extra_bypass_v4.retain(|(prefix, maybe_gw, dev)| {
            if configured.contains(prefix) || dynamic_prefixes.contains(prefix) {
                return true;
            }
            retried_orphan = true;
            remove_v4_bypass(prefix, maybe_gw.as_deref(), dev).is_err()
        });
        if retried_orphan {
            self.persist_routes_state();
        }
        let mut evicted_prefixes = Vec::new();
        while let Some(&(ip, ts)) = self.dynamic_bypass_v4.front() {
            let evict_at_cap =
                enforce_cap && self.dynamic_bypass_v4.len() >= MAX_DYNAMIC_BYPASS_IPS;
            if evict_at_cap {
                warn_dynamic_bypass_cap(IpFamily::V4);
            }
            if now.saturating_duration_since(ts) >= DYNAMIC_BYPASS_TTL || evict_at_cap {
                self.dynamic_bypass_v4.pop_front();
                evicted_prefixes.push(format!("{ip}/32"));
            } else {
                break;
            }
        }
        if !evicted_prefixes.is_empty() {
            let configured = &self.configured_bypass_v4;
            self.extra_bypass_v4.retain(|(prefix, maybe_gw, dev)| {
                if evicted_prefixes.contains(prefix) && !configured.contains(prefix) {
                    // Keep the entry tracked when the delete fails, so
                    // `persist_routes_state` and `Drop` retry it.
                    remove_v4_bypass(prefix, maybe_gw.as_deref(), dev).is_err()
                } else {
                    true
                }
            });
            self.persist_routes_state();
        }
    }

    fn evict_v6(&mut self, now: Instant, enforce_cap: bool) {
        // Retry retained extras whose dynamic entry was already popped by
        // an earlier eviction whose delete failed (see `evict_v4`).
        let dynamic_prefixes: Vec<String> = self
            .dynamic_bypass_v6
            .iter()
            .map(|(ip, _)| format!("{ip}/128"))
            .collect();
        let configured = &self.configured_bypass_v6;
        let mut retried_orphan = false;
        self.extra_bypass_v6.retain(|(prefix, maybe_gw, dev)| {
            if configured.contains(prefix) || dynamic_prefixes.contains(prefix) {
                return true;
            }
            retried_orphan = true;
            remove_v6_bypass(prefix, maybe_gw.as_deref(), dev).is_err()
        });
        if retried_orphan {
            self.persist_routes_state();
        }
        let mut evicted_prefixes = Vec::new();
        while let Some(&(ip, ts)) = self.dynamic_bypass_v6.front() {
            let evict_at_cap =
                enforce_cap && self.dynamic_bypass_v6.len() >= MAX_DYNAMIC_BYPASS_IPS;
            if evict_at_cap {
                warn_dynamic_bypass_cap(IpFamily::V6);
            }
            if now.saturating_duration_since(ts) >= DYNAMIC_BYPASS_TTL || evict_at_cap {
                self.dynamic_bypass_v6.pop_front();
                evicted_prefixes.push(format!("{ip}/128"));
            } else {
                break;
            }
        }
        if !evicted_prefixes.is_empty() {
            let configured = &self.configured_bypass_v6;
            self.extra_bypass_v6.retain(|(prefix, maybe_gw, dev)| {
                if evicted_prefixes.contains(prefix) && !configured.contains(prefix) {
                    remove_v6_bypass(prefix, maybe_gw.as_deref(), dev).is_err()
                } else {
                    true
                }
            });
            self.persist_routes_state();
        }
    }

    fn collect_persisted_routes(&self) -> Vec<PersistedRoute> {
        let mut out = Vec::new();
        for route in self.server_bypass_routes.iter().flatten() {
            let (ip, maybe_gw, dev) = route;
            out.push(host_persisted_route(*ip, maybe_gw.clone(), dev.clone()));
        }
        if let Some((ip, maybe_gw, dev)) = self.local_dns_bypass_route.as_ref() {
            out.push(host_persisted_route(*ip, maybe_gw.clone(), dev.clone()));
        }
        for (prefix, maybe_gw, dev) in &self.extra_bypass_v4 {
            out.push(PersistedRoute {
                family: 4,
                prefix: prefix.clone(),
                gateway: maybe_gw.clone(),
                dev: dev.clone(),
            });
        }
        for (prefix, maybe_gw, dev) in &self.extra_bypass_v6 {
            out.push(PersistedRoute {
                family: 6,
                prefix: prefix.clone(),
                gateway: maybe_gw.clone(),
                dev: dev.clone(),
            });
        }
        out
    }

    fn persist_routes_state(&self) {
        let routes = self.collect_persisted_routes();
        write_routes_state_atomic(&self.routes_state_path, &routes);
    }
}

impl Drop for LinuxRouteGuard {
    fn drop(&mut self) {
        // When `AsyncLinuxTun` already closed the TUN fd before this guard
        // drops, the kernel atomically purges all routes bound to `self.ifname`.
        // Skip `dev <ifname>` deletions when the interface is gone so shutdown
        // emits zero spurious `Cannot find device` errors or extra forks.
        let iface_exists = Path::new("/sys/class/net").join(&self.ifname).exists();
        let deadline = Instant::now() + SHUTDOWN_IP_BUDGET;
        let mut complete = true;
        if iface_exists {
            if self.installed_v4_low
                && run_ip_with_deadline(
                    &["route", "del", "0.0.0.0/1", "dev", &self.ifname],
                    deadline,
                )
                .is_err()
            {
                complete = false;
            }
            if self.installed_v4_high
                && run_ip_with_deadline(
                    &["route", "del", "128.0.0.0/1", "dev", &self.ifname],
                    deadline,
                )
                .is_err()
            {
                complete = false;
            }
            if self.installed_v6_low
                && run_ip_with_deadline(
                    &["-6", "route", "del", "::/1", "dev", &self.ifname],
                    deadline,
                )
                .is_err()
            {
                complete = false;
            }
            if self.installed_v6_high
                && run_ip_with_deadline(
                    &["-6", "route", "del", "8000::/1", "dev", &self.ifname],
                    deadline,
                )
                .is_err()
            {
                complete = false;
            }
        }
        for (cidr_entry, maybe_gw, dev) in &self.extra_bypass_v4 {
            if remove_v4_bypass_with_deadline(cidr_entry, maybe_gw.as_deref(), dev, deadline)
                .is_err()
            {
                complete = false;
            }
        }
        for (cidr_entry, maybe_gw, dev) in &self.extra_bypass_v6 {
            if remove_v6_bypass_with_deadline(cidr_entry, maybe_gw.as_deref(), dev, deadline)
                .is_err()
            {
                complete = false;
            }
        }
        if let Some((ip, maybe_gw, dev)) = self.local_dns_bypass_route.as_ref()
            && remove_host_bypass_with_deadline(*ip, maybe_gw.as_deref(), dev, deadline).is_err()
        {
            complete = false;
        }
        for route in self.server_bypass_routes.iter().flatten() {
            let (ip, maybe_gw, dev) = route;
            if let Err(err) =
                remove_host_bypass_with_deadline(*ip, maybe_gw.as_deref(), dev, deadline)
            {
                warn!(%ip, error = %err, "failed to remove server bypass route on shutdown");
                complete = false;
            }
        }
        if complete {
            let _ = std::fs::remove_file(&self.routes_state_path);
        } else {
            warn!(
                path = %self.routes_state_path.display(),
                "kept routes.state after incomplete shutdown cleanup; ExecStopPost will retry"
            );
        }
    }
}

fn host_persisted_route(ip: IpAddr, gateway: Option<String>, dev: String) -> PersistedRoute {
    match ip {
        IpAddr::V4(v4) => PersistedRoute {
            family: 4,
            prefix: format!("{v4}/32"),
            gateway,
            dev,
        },
        IpAddr::V6(v6) => PersistedRoute {
            family: 6,
            prefix: format!("{v6}/128"),
            gateway,
            dev,
        },
    }
}

/// Formats persisted bypass routes as tab-separated lines
/// (`<4|6>\t<prefix>\t<gw_or_dash>\t<dev>`).
pub fn format_routes_state(routes: &[PersistedRoute]) -> String {
    let mut out = String::new();
    for route in routes.iter().take(MAX_PERSISTED_ROUTES) {
        let gw = route.gateway.as_deref().unwrap_or("-");
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\n",
            route.family, route.prefix, gw, route.dev
        ));
    }
    out
}

/// Parses and strictly validates persisted bypass routes from state file text.
/// Malformed lines are skipped; output is bounded to [`MAX_PERSISTED_ROUTES`].
pub fn parse_routes_state(text: &str) -> Vec<PersistedRoute> {
    let mut routes = Vec::new();
    for line in text.lines() {
        if routes.len() >= MAX_PERSISTED_ROUTES {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split('\t');
        let (Some(fam_str), Some(prefix), Some(gw_str), Some(dev), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            continue;
        };
        let family: u8 = match fam_str {
            "4" => 4,
            "6" => 6,
            _ => continue,
        };
        let Some(net) = IpNet::parse_cidr(prefix) else {
            continue;
        };
        let family_matches = matches!((family, net), (4, IpNet::V4 { .. }) | (6, IpNet::V6 { .. }));
        if !family_matches {
            continue;
        }
        let gateway = if gw_str == "-" {
            None
        } else {
            let Ok(ip) = gw_str.parse::<IpAddr>() else {
                continue;
            };
            let gw_matches = matches!((family, ip), (4, IpAddr::V4(_)) | (6, IpAddr::V6(_)));
            if !gw_matches {
                continue;
            }
            Some(gw_str.to_owned())
        };
        if dev.starts_with('-') || beam_sys::validate_ifname(dev).is_err() {
            continue;
        }
        routes.push(PersistedRoute {
            family,
            prefix: prefix.to_owned(),
            gateway,
            dev: dev.to_owned(),
        });
    }
    routes
}

/// Atomically writes `routes` to `path` when its parent directory exists.
///
/// Every failure step is reported at rate-limited `warn` level instead of
/// being dropped silently: a lost write breaks crash recovery for the newest
/// routes.
pub fn write_routes_state_atomic(path: &Path, routes: &[PersistedRoute]) {
    use std::io::Write as _;

    let body = format_routes_state(routes);
    let (tmp, mut file) = match crate::win_ipc::create_temp_sibling(path) {
        Ok(pair) => pair,
        Err(err) => {
            if let Some(suppressed) = ROUTES_STATE_WRITE_LOG.allow() {
                warn!(path = %path.display(), stage = "create", error = %err, suppressed, "failed to persist routes.state");
            }
            return;
        }
    };
    let written = file
        .write_all(body.as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = written {
        if let Some(suppressed) = ROUTES_STATE_WRITE_LOG.allow() {
            warn!(path = %path.display(), stage = "write", error = %err, suppressed, "failed to persist routes.state");
        }
        let _ = std::fs::remove_file(&tmp);
        return;
    }
    if let Err(err) = std::fs::rename(&tmp, path) {
        if let Some(suppressed) = ROUTES_STATE_WRITE_LOG.allow() {
            warn!(path = %path.display(), stage = "rename", error = %err, suppressed, "failed to persist routes.state");
        }
        let _ = std::fs::remove_file(&tmp);
    }
}

/// Reads `path` (if present), removes any persisted bypass routes best-effort,
/// and keeps a bounded state file for routes that still need removal. Used by
/// `beam-client --cleanup-routes` in `ExecStopPost` after a `SIGKILL`/OOM crash.
pub fn cleanup_persisted_routes(path: &Path) -> io::Result<usize> {
    let content = match beam_core::bounded_read::read_bounded_text(
        path,
        MAX_ROUTES_STATE_BYTES,
        "routes state file is larger than the 256 KiB bound",
    ) {
        Ok(text) => text,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(err),
    };
    let routes = parse_routes_state(&content);
    let deadline = Instant::now() + SHUTDOWN_IP_BUDGET;
    let mut removed = 0usize;
    let mut remaining = Vec::new();
    let mut first_err: Option<io::Error> = None;
    for route in &routes {
        let res = if route.family == 4 {
            remove_v4_bypass_with_deadline(
                &route.prefix,
                route.gateway.as_deref(),
                &route.dev,
                deadline,
            )
        } else {
            remove_v6_bypass_with_deadline(
                &route.prefix,
                route.gateway.as_deref(),
                &route.dev,
                deadline,
            )
        };
        match res {
            Ok(()) => removed += 1,
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
                remaining.push(route.clone());
            }
        }
    }
    if remaining.is_empty() {
        let _ = std::fs::remove_file(path);
    } else {
        warn!(
            remaining = remaining.len(),
            "kept unreached bypass routes in routes.state for retry"
        );
        write_routes_state_atomic(path, &remaining);
    }
    // Mirror the Windows cleanup: a kept state file is a failed cleanup, so
    // `ExecStopPost` must not record a clean stop.
    match first_err {
        Some(err) => Err(err),
        None => Ok(removed),
    }
}

fn gateway_for_ip(gw: &PhysicalGateways, ip: IpAddr) -> Option<&(Option<String>, String)> {
    match ip {
        IpAddr::V4(_) => gw.v4.as_ref(),
        IpAddr::V6(_) => gw.v6.as_ref(),
    }
}

/// Canonicalizes a CIDR so it can be compared word-for-word with the kernel
/// routing table, which prints lowercase and compressed IPv6 prefixes.
fn canonical_cidr(cidr: &str) -> Option<String> {
    Some(match IpNet::parse_cidr(cidr)? {
        IpNet::V4 { net, mask } => format!("{}/{}", Ipv4Addr::from(net), mask.count_ones()),
        IpNet::V6 { net, mask } => format!("{}/{}", Ipv6Addr::from(net), mask.count_ones()),
    })
}

fn is_ipv4_cidr(cidr: &str) -> bool {
    cidr.split_once('/')
        .is_some_and(|(ip, _)| ip.parse::<Ipv4Addr>().is_ok())
}

fn is_ipv6_cidr(cidr: &str) -> bool {
    cidr.split_once('/')
        .is_some_and(|(ip, _)| ip.parse::<Ipv6Addr>().is_ok())
}

/// Outcome of reconciling one bypass prefix against the snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReconcileOutcome {
    /// The kernel route already was the desired route.
    DesiredExisting,
    /// This reconcile installed/replaced the desired route.
    Installed,
    /// A foreign (or post-delete reappearing) route is preserved untouched.
    Preserved,
    /// Unresolved lookup, or the atomic replace failed: keep tracked state.
    FailedKeep,
    /// The tracked route was deleted, then the recheck/install failed:
    /// drop the tracked state (the kernel route is gone).
    FailedRemoved,
}

fn install_bypass_prefix(
    family_flag: &str,
    prefix: &str,
    gw: Option<&str>,
    dev: &str,
) -> io::Result<()> {
    if family_flag == "-6" {
        install_v6_bypass(prefix, gw, dev)
    } else {
        install_v4_bypass(prefix, gw, dev)
    }
}

fn remove_bypass_prefix(
    family_flag: &str,
    prefix: &str,
    gw: Option<&str>,
    dev: &str,
) -> io::Result<()> {
    if family_flag == "-6" {
        remove_v6_bypass(prefix, gw, dev)
    } else {
        remove_v4_bypass(prefix, gw, dev)
    }
}

/// Reconciles one prefix from the tuple snapshot. `route replace` is atomic,
/// so a stale tracked tuple moves with no delete (no blackhole window) and
/// a desired tuple is not touched at all. Only a snapshot-absent route pays
/// a tracked-tuple delete plus one lazily loaded recheck snapshot, which
/// keeps a route that appeared (or a failed recheck) from being overwritten.
#[allow(clippy::too_many_arguments)]
fn reconcile_bypass_route(
    family_flag: &str,
    prefix: &str,
    desired_gw: Option<&str>,
    desired_dev: &str,
    tracked: Option<&(Option<String>, String)>,
    snapshot: &RouteSnapshot,
    recheck: &mut Option<RouteSnapshot>,
    new_gw: &PhysicalGateways,
) -> ReconcileOutcome {
    match snapshot.check_tuple(family_flag, prefix) {
        RouteTupleCheck::Error(err) => {
            debug!(prefix = %prefix, error = %err, "tuple route lookup failed; keeping tracked route");
            ReconcileOutcome::FailedKeep
        }
        RouteTupleCheck::Unusable => ReconcileOutcome::FailedKeep,
        RouteTupleCheck::Present(tuples) => {
            match classify_route_tuples(&tuples, desired_gw, desired_dev, tracked) {
                TupleRelation::Desired => ReconcileOutcome::DesiredExisting,
                TupleRelation::TrackedStale => {
                    match install_bypass_prefix(family_flag, prefix, desired_gw, desired_dev) {
                        Ok(()) => {
                            info!(prefix = %prefix, via = ?desired_gw, dev = %desired_dev, "installed bypass route via atomic replace");
                            ReconcileOutcome::Installed
                        }
                        Err(err) => {
                            warn!(prefix = %prefix, dev = %desired_dev, error = %err, "failed to install bypass route");
                            ReconcileOutcome::FailedKeep
                        }
                    }
                }
                TupleRelation::Foreign => ReconcileOutcome::Preserved,
            }
        }
        RouteTupleCheck::Absent => {
            let mut del_failed = false;
            if let Some((tracked_gw, tracked_dev)) = tracked
                && remove_bypass_prefix(family_flag, prefix, tracked_gw.as_deref(), tracked_dev)
                    .is_err()
            {
                del_failed = true;
            }
            let recheck_snapshot = recheck.get_or_insert_with(|| RouteSnapshot::load(new_gw));
            match recheck_snapshot.check_tuple(family_flag, prefix) {
                RouteTupleCheck::Present(_) => {
                    if del_failed {
                        ReconcileOutcome::FailedKeep
                    } else {
                        ReconcileOutcome::Preserved
                    }
                }
                RouteTupleCheck::Absent => {
                    match install_bypass_prefix(family_flag, prefix, desired_gw, desired_dev) {
                        Ok(()) => {
                            info!(prefix = %prefix, via = ?desired_gw, dev = %desired_dev, "installed bypass route");
                            ReconcileOutcome::Installed
                        }
                        Err(err) => {
                            warn!(prefix = %prefix, dev = %desired_dev, error = %err, "failed to install bypass route");
                            if del_failed {
                                ReconcileOutcome::FailedKeep
                            } else {
                                ReconcileOutcome::FailedRemoved
                            }
                        }
                    }
                }
                RouteTupleCheck::Unusable | RouteTupleCheck::Error(_) => {
                    if del_failed {
                        ReconcileOutcome::FailedKeep
                    } else {
                        ReconcileOutcome::FailedRemoved
                    }
                }
            }
        }
    }
}

fn remove_host_bypass(ip: IpAddr, gw: Option<&str>, dev: &str) -> io::Result<()> {
    remove_host_bypass_with_deadline(ip, gw, dev, Instant::now() + IP_CHILD_DEADLINE)
}

fn remove_host_bypass_with_deadline(
    ip: IpAddr,
    gw: Option<&str>,
    dev: &str,
    deadline: Instant,
) -> io::Result<()> {
    match ip {
        IpAddr::V4(v4) => remove_v4_bypass_with_deadline(&format!("{v4}/32"), gw, dev, deadline),
        IpAddr::V6(v6) => remove_v6_bypass_with_deadline(&format!("{v6}/128"), gw, dev, deadline),
    }
}

fn install_v4_bypass(prefix: &str, gw: Option<&str>, dev: &str) -> io::Result<()> {
    if let Some(gw) = gw {
        run_ip(&["-4", "route", "replace", prefix, "via", gw, "dev", dev])
    } else {
        run_ip(&["-4", "route", "replace", prefix, "dev", dev])
    }
}

fn remove_v4_bypass(prefix: &str, gw: Option<&str>, dev: &str) -> io::Result<()> {
    remove_v4_bypass_with_deadline(prefix, gw, dev, Instant::now() + IP_CHILD_DEADLINE)
}

fn remove_v4_bypass_with_deadline(
    prefix: &str,
    gw: Option<&str>,
    dev: &str,
    deadline: Instant,
) -> io::Result<()> {
    if let Some(gw) = gw {
        run_ip_with_deadline(
            &["-4", "route", "del", prefix, "via", gw, "dev", dev],
            deadline,
        )
    } else {
        run_ip_with_deadline(&["-4", "route", "del", prefix, "dev", dev], deadline)
    }
}

fn install_v6_bypass(prefix: &str, gw: Option<&str>, dev: &str) -> io::Result<()> {
    if let Some(gw) = gw {
        run_ip(&["-6", "route", "replace", prefix, "via", gw, "dev", dev])
    } else {
        run_ip(&["-6", "route", "replace", prefix, "dev", dev])
    }
}

fn remove_v6_bypass(prefix: &str, gw: Option<&str>, dev: &str) -> io::Result<()> {
    remove_v6_bypass_with_deadline(prefix, gw, dev, Instant::now() + IP_CHILD_DEADLINE)
}

fn remove_v6_bypass_with_deadline(
    prefix: &str,
    gw: Option<&str>,
    dev: &str,
    deadline: Instant,
) -> io::Result<()> {
    if let Some(gw) = gw {
        run_ip_with_deadline(
            &["-6", "route", "del", prefix, "via", gw, "dev", dev],
            deadline,
        )
    } else {
        run_ip_with_deadline(&["-6", "route", "del", prefix, "dev", dev], deadline)
    }
}

const IP_BINARY_CANDIDATES: [&str; 4] = ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"];

/// Resolves `ip` (iproute2) from the fixed system paths.
///
/// Deliberately never falls back to a bare `"ip"` `PATH` lookup: a privileged
/// daemon must not run an operator-writable binary from `PATH`.
fn find_ip_binary(candidates: &[&'static str]) -> io::Result<&'static str> {
    for candidate in candidates {
        if Path::new(candidate).is_file() {
            return Ok(candidate);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "iproute2 `ip` not found in {}; install iproute2",
            candidates.join(", ")
        ),
    ))
}

fn ip_binary() -> io::Result<&'static str> {
    #[cfg(test)]
    if let Some(bin) = TEST_IP_BINARY.get() {
        return Ok(bin);
    }
    resolve_ip_binary(&IP_BINARY, &IP_BINARY_CANDIDATES)
}

/// Returns the cached `ip` path, resolving it once.
///
/// Only `Ok` results are cached: a missing `iproute2` install is retried on the
/// next call instead of being remembered forever.
fn resolve_ip_binary(
    cache: &OnceLock<&'static str>,
    candidates: &[&'static str],
) -> io::Result<&'static str> {
    if let Some(cached) = cache.get() {
        return Ok(cached);
    }
    let found = find_ip_binary(candidates)?;
    let _ = cache.set(found);
    Ok(found)
}

struct BoundedChildOutput {
    bytes: Vec<u8>,
    truncated: bool,
}

fn read_bounded_child_output<R: io::Read + Send + 'static>(
    reader: R,
) -> std::thread::JoinHandle<BoundedChildOutput> {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let read = reader.take(MAX_IP_OUTPUT_BYTES + 1).read_to_end(&mut bytes);
        BoundedChildOutput {
            truncated: read.is_ok_and(|n| n as u64 > MAX_IP_OUTPUT_BYTES),
            bytes,
        }
    })
}

/// Spawns one child, polls it without spinning, and kills and reaps it
/// when `deadline` passes. Both pipes are drained by bounded reader threads.
fn spawn_child_with_deadline(bin: &str, args: &[&str], deadline: Instant) -> io::Result<Output> {
    // Label errors by program name (`ip`, `resolvectl`), not the full path.
    let program = Path::new(bin)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(bin);
    let cmd = format!("{program} {}", args.join(" "));
    if Instant::now() >= deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("`{cmd}` deadline exhausted"),
        ));
    }
    let mut busy = 0;
    let mut child = loop {
        match Command::new(bin)
            .args(args)
            .env("LC_ALL", "C")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(child) => break child,
            // A concurrent write or upgrade can make the binary briefly busy.
            Err(err) if err.kind() == io::ErrorKind::ExecutableFileBusy && busy < 2 => {
                busy += 1;
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => return Err(err),
        }
    };
    let stdout = child.stdout.take().map(read_bounded_child_output);
    let stderr = child.stderr.take().map(read_bounded_child_output);

    let status = loop {
        let polled = match child.try_wait() {
            Ok(status) => status,
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(reader) = stdout {
                    let _ = reader.join();
                }
                if let Some(reader) = stderr {
                    let _ = reader.join();
                }
                return Err(err);
            }
        };
        match polled {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(reader) = stdout {
                    let _ = reader.join();
                }
                if let Some(reader) = stderr {
                    let _ = reader.join();
                }
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("`{cmd}` timed out"),
                ));
            }
            None => std::thread::sleep(IP_CHILD_POLL_INTERVAL),
        }
    };
    let stdout = stdout.and_then(|reader| reader.join().ok());
    let stderr = stderr.and_then(|reader| reader.join().ok());
    if stdout.as_ref().is_some_and(|out| out.truncated)
        || stderr.as_ref().is_some_and(|out| out.truncated)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("`{cmd}` output exceeded {MAX_IP_OUTPUT_BYTES} bytes"),
        ));
    }
    Ok(Output {
        status,
        stdout: stdout.map(|out| out.bytes).unwrap_or_default(),
        stderr: stderr.map(|out| out.bytes).unwrap_or_default(),
    })
}

fn run_ip(args: &[&str]) -> io::Result<()> {
    run_ip_with_deadline(args, Instant::now() + IP_CHILD_DEADLINE)
}

fn child_deadline(deadline: Instant) -> Instant {
    std::cmp::min(deadline, Instant::now() + IP_CHILD_DEADLINE)
}

fn ip_delete_already_removed(args: &[&str], stderr: &str) -> bool {
    if !args.contains(&"del") {
        return false;
    }
    let detail = stderr.to_ascii_lowercase();
    detail.contains("no such process")
        || detail.contains("esrch")
        || detail.contains("no such device")
        || detail.contains("enodev")
}

fn run_ip_with_deadline(args: &[&str], deadline: Instant) -> io::Result<()> {
    let deadline = child_deadline(deadline);
    let output = spawn_child_with_deadline(ip_binary()?, args, deadline)?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let detail = stderr.trim();
    // A route that is already gone is the desired end state during cleanup.
    if ip_delete_already_removed(args, detail) {
        debug!(command = %args.join(" "), detail, "route was already removed");
        return Ok(());
    }
    if detail.is_empty() {
        Err(io::Error::other(format!(
            "`ip {}` exited with {}",
            args.join(" "),
            output.status
        )))
    } else {
        Err(io::Error::other(format!(
            "`ip {}` exited with {}: {detail}",
            args.join(" "),
            output.status
        )))
    }
}

fn host_route_args(ip: IpAddr) -> (&'static str, String) {
    match ip {
        IpAddr::V4(v4) => ("-4", format!("{v4}/32")),
        IpAddr::V6(v6) => ("-6", format!("{v6}/128")),
    }
}

/// Distinguishes a known missing bypass route from an unresolved lookup, so a
/// transient `ip` failure cannot be mistaken for a real miss.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BypassRouteState {
    Installed,
    Absent,
    Error,
}

impl BypassRouteState {
    fn is_installed(self) -> bool {
        matches!(self, Self::Installed)
    }

    /// An unresolved lookup wins over a known miss; otherwise a miss wins.
    fn merge(self, other: Self) -> Self {
        use BypassRouteState as State;
        match (self, other) {
            (State::Error, _) | (_, State::Error) => State::Error,
            (State::Absent, _) | (_, State::Absent) => State::Absent,
            (State::Installed, State::Installed) => State::Installed,
        }
    }
}

impl From<RouteCheck> for BypassRouteState {
    fn from(check: RouteCheck) -> Self {
        match check {
            RouteCheck::Present => Self::Installed,
            // A linkdown route belongs to the host: it must not be replaced,
            // and the monitor must keep retrying while it is unusable.
            RouteCheck::Unusable | RouteCheck::Error(_) => Self::Error,
            RouteCheck::Absent => Self::Absent,
        }
    }
}

/// One `ip route show` snapshot per family, used for all bypass checks in a
/// reconcile pass so the number of `ip` calls does not grow with table size.
enum RouteTable {
    Loaded(String),
    /// The table exceeded the bounded read; exact lookups still work.
    Truncated,
    Failed(String),
}

struct RouteSnapshot {
    v4: RouteTable,
    v6: RouteTable,
}

impl RouteSnapshot {
    fn load(gw: &PhysicalGateways) -> Self {
        Self {
            v4: if gw.v4.is_some() {
                Self::load_family("-4")
            } else {
                RouteTable::Loaded(String::new())
            },
            v6: if gw.v6.is_some() {
                Self::load_family("-6")
            } else {
                RouteTable::Loaded(String::new())
            },
        }
    }

    fn load_family(family_flag: &str) -> RouteTable {
        let bin = match ip_binary() {
            Ok(bin) => bin,
            Err(err) => return RouteTable::Failed(err.to_string()),
        };
        let output = match spawn_child_with_deadline(
            bin,
            &[family_flag, "route", "show"],
            Instant::now() + IP_CHILD_DEADLINE,
        ) {
            Ok(output) => output,
            Err(err) if err.kind() == io::ErrorKind::InvalidData => return RouteTable::Truncated,
            Err(err) => return RouteTable::Failed(err.to_string()),
        };
        if output.status.success() {
            return RouteTable::Loaded(String::from_utf8_lossy(&output.stdout).into_owned());
        }
        let detail = String::from_utf8_lossy(&output.stderr);
        let detail = detail.trim();
        RouteTable::Failed(if detail.is_empty() {
            format!(
                "`ip {family_flag} route show` exited with {}",
                output.status
            )
        } else {
            format!(
                "`ip {family_flag} route show` exited with {}: {detail}",
                output.status
            )
        })
    }

    fn check(&self, family_flag: &str, prefix: &str) -> RouteCheck {
        let table = if family_flag == "-4" {
            &self.v4
        } else {
            &self.v6
        };
        match table {
            RouteTable::Loaded(output) => route_snapshot_check(output, prefix),
            RouteTable::Truncated => has_exact_route(family_flag, prefix),
            RouteTable::Failed(err) => route_check_error(prefix, io::Error::other(err.clone())),
        }
    }

    /// Tuple-aware twin of [`Self::check`]: a present route carries the
    /// `(via, dev)` tuples parsed from its matching lines, so reconcile can
    /// tell "already the route we want" from "our stale route" and "a
    /// foreign host route" without a second snapshot.
    fn check_tuple(&self, family_flag: &str, prefix: &str) -> RouteTupleCheck {
        let table = if family_flag == "-4" {
            &self.v4
        } else {
            &self.v6
        };
        match table {
            RouteTable::Loaded(output) => route_snapshot_check_tuple(output, prefix),
            RouteTable::Truncated => exact_route_tuple_check(family_flag, prefix),
            RouteTable::Failed(err) => RouteTupleCheck::Error(io::Error::other(err.clone())),
        }
    }
}

fn parse_route_prefix(word: &str, family_flag: &str) -> Option<IpNet> {
    if word == "default" {
        return IpNet::parse_cidr(if family_flag == "-6" {
            "::/0"
        } else {
            "0.0.0.0/0"
        });
    }
    if word.contains('/') {
        return IpNet::parse_cidr(word);
    }
    match word.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => IpNet::parse_cidr(&format!("{word}/32")),
        Ok(IpAddr::V6(_)) => IpNet::parse_cidr(&format!("{word}/128")),
        Err(_) => None,
    }
}

fn route_snapshot_check(output: &str, prefix: &str) -> RouteCheck {
    let family_flag = if prefix.contains(':') { "-6" } else { "-4" };
    let Some(wanted) = parse_route_prefix(prefix, family_flag) else {
        return RouteCheck::Absent;
    };
    let mut saw_route = false;
    let mut any_usable = false;
    let mut matches_prefix = false;
    let mut route_usable = false;
    for line in output.lines() {
        // Indented `nexthop` lines inherit the preceding destination's prefix.
        if line.split_whitespace().next() == Some("nexthop") {
            if matches_prefix && route_line_has_linkdown(line) {
                route_usable = false;
            }
            continue;
        }
        if matches_prefix {
            saw_route = true;
            any_usable |= route_usable;
        }
        matches_prefix = false;
        route_usable = false;
        let mut words = line.split_whitespace();
        let first = words.next();
        let blocked_type = first.is_some_and(|word| BLOCKED_ROUTE_TYPES.contains(&word));
        let Some(destination) = (if blocked_type { words.next() } else { first }) else {
            continue;
        };
        if parse_route_prefix(destination, family_flag).is_some_and(|net| net == wanted) {
            matches_prefix = true;
            route_usable = !route_line_is_unusable(line);
        }
    }
    if matches_prefix {
        saw_route = true;
        any_usable |= route_usable;
    }
    if any_usable {
        RouteCheck::Present
    } else if saw_route {
        RouteCheck::Unusable
    } else {
        RouteCheck::Absent
    }
}

/// One parsed `(via, dev)` pair from a route line.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RouteTuple {
    via: Option<String>,
    dev: Option<String>,
}

/// Parses the `via`/`dev` pair from one `ip route` line.
fn parse_route_tuple(line: &str) -> RouteTuple {
    let words: Vec<&str> = line.split_whitespace().collect();
    let mut tuple = RouteTuple {
        via: None,
        dev: None,
    };
    let mut i = 0;
    while i + 1 < words.len() {
        match words[i] {
            "via" => tuple.via = Some(words[i + 1].to_owned()),
            "dev" => tuple.dev = Some(words[i + 1].to_owned()),
            _ => {}
        }
        i += 1;
    }
    tuple
}

/// Result of a tuple-aware exact-route lookup.
#[derive(Debug)]
enum RouteTupleCheck {
    /// Usable route(s) exist; carries every parsed `(via, dev)` tuple.
    Present(Vec<RouteTuple>),
    /// The route exists but is unusable (`linkdown`/blocked type).
    Unusable,
    /// The lookup succeeded and found no route.
    Absent,
    /// The lookup could not be completed.
    Error(io::Error),
}

/// Tuple-aware twin of [`route_snapshot_check`] over one loaded table.
/// Indented `nexthop` lines contribute their own tuple to the preceding
/// destination, mirroring the multipath layout `ip` prints.
fn route_snapshot_check_tuple(output: &str, prefix: &str) -> RouteTupleCheck {
    let family_flag = if prefix.contains(':') { "-6" } else { "-4" };
    let Some(wanted) = parse_route_prefix(prefix, family_flag) else {
        return RouteTupleCheck::Absent;
    };
    let mut saw_route = false;
    let mut usable: Vec<RouteTuple> = Vec::new();
    let mut matches_prefix = false;
    let mut route_usable = false;
    let mut tuples: Vec<RouteTuple> = Vec::new();
    for line in output.lines() {
        if line.split_whitespace().next() == Some("nexthop") {
            if matches_prefix {
                if route_line_has_linkdown(line) {
                    route_usable = false;
                }
                tuples.push(parse_route_tuple(line));
            }
            continue;
        }
        if matches_prefix {
            saw_route = true;
            if route_usable {
                usable.append(&mut tuples);
            } else {
                tuples.clear();
            }
        }
        matches_prefix = false;
        route_usable = false;
        tuples.clear();
        let mut words = line.split_whitespace();
        let first = words.next();
        let blocked_type = first.is_some_and(|word| BLOCKED_ROUTE_TYPES.contains(&word));
        let Some(destination) = (if blocked_type { words.next() } else { first }) else {
            continue;
        };
        if parse_route_prefix(destination, family_flag).is_some_and(|net| net == wanted) {
            matches_prefix = true;
            route_usable = !route_line_is_unusable(line);
            tuples.push(parse_route_tuple(line));
        }
    }
    if matches_prefix {
        saw_route = true;
        if route_usable {
            usable.append(&mut tuples);
        }
    }
    if !usable.is_empty() {
        RouteTupleCheck::Present(usable)
    } else if saw_route {
        RouteTupleCheck::Unusable
    } else {
        RouteTupleCheck::Absent
    }
}

/// Runs `ip route show exact <prefix>` for the tuple-aware path used when
/// the loaded table was truncated.
fn exact_route_tuple_check(family_flag: &str, prefix: &str) -> RouteTupleCheck {
    let ip = match ip_binary() {
        Ok(ip) => ip,
        Err(err) => return RouteTupleCheck::Error(err),
    };
    let args = [family_flag, "route", "show", "exact", prefix];
    let output = match spawn_child_with_deadline(ip, &args, Instant::now() + IP_CHILD_DEADLINE) {
        Ok(output) => output,
        Err(err) => return RouteTupleCheck::Error(err),
    };
    if !output.status.success() {
        return RouteTupleCheck::Error(io::Error::other(format!(
            "`ip route show exact {prefix}` exited with {}",
            output.status
        )));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut tuples = Vec::new();
    let mut saw_route = false;
    for line in stdout.lines() {
        if line.trim().is_empty() {
            continue;
        }
        saw_route = true;
        if !route_line_is_unusable(line) {
            tuples.push(parse_route_tuple(line));
        }
    }
    if !tuples.is_empty() {
        RouteTupleCheck::Present(tuples)
    } else if saw_route {
        RouteTupleCheck::Unusable
    } else {
        RouteTupleCheck::Absent
    }
}

/// How the kernel's route for one prefix relates to the desired and the
/// tracked `(via, dev)` tuples.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TupleRelation {
    /// The kernel route already is the desired route.
    Desired,
    /// The kernel route still is our tracked route, but the desired
    /// gateway/dev changed: an atomic `route replace` finishes the move.
    TrackedStale,
    /// A usable route exists that is neither desired nor ours: a foreign
    /// host route to preserve untouched.
    Foreign,
}

/// Classifies usable kernel tuples against the desired tuple and the
/// optionally tracked stale tuple.
fn classify_route_tuples(
    tuples: &[RouteTuple],
    desired_gw: Option<&str>,
    desired_dev: &str,
    tracked: Option<&(Option<String>, String)>,
) -> TupleRelation {
    let matches = |via: Option<&str>, dev: &str| {
        tuples
            .iter()
            .any(|tuple| tuple.via.as_deref() == via && tuple.dev.as_deref() == Some(dev))
    };
    if matches(desired_gw, desired_dev) {
        return TupleRelation::Desired;
    }
    if let Some((tracked_gw, tracked_dev)) = tracked
        && matches(tracked_gw.as_deref(), tracked_dev)
    {
        return TupleRelation::TrackedStale;
    }
    TupleRelation::Foreign
}

const BLOCKED_ROUTE_TYPES: &[&str] = &[
    "blackhole",
    "unreachable",
    "prohibit",
    "throw",
    "local",
    "broadcast",
];

fn route_line_has_linkdown(line: &str) -> bool {
    line.split_whitespace().any(|word| word == "linkdown")
}

/// Non-unicast routes exist but cannot carry bypass traffic.
fn route_line_is_unusable(line: &str) -> bool {
    line.split_whitespace()
        .next()
        .is_some_and(|word| BLOCKED_ROUTE_TYPES.contains(&word))
        || route_line_has_linkdown(line)
}

/// Result of an exact-route lookup, distinguishing a missing route from a
/// failed lookup instead of silently treating `ip` errors as absent routes.
#[derive(Debug)]
pub enum RouteCheck {
    /// The route exists in the main table.
    Present,
    /// The route exists but carries `linkdown`, so it cannot carry traffic.
    Unusable,
    /// The lookup succeeded and found no route.
    Absent,
    /// The lookup could not be completed (`ip` missing, exited non-zero, ...).
    Error(io::Error),
}

impl RouteCheck {
    /// Returns `true` only for [`RouteCheck::Present`].
    #[cfg(test)]
    pub const fn is_present(&self) -> bool {
        matches!(self, Self::Present)
    }

    /// Returns `true` only for [`RouteCheck::Unusable`].
    #[cfg(test)]
    const fn is_unusable(&self) -> bool {
        matches!(self, Self::Unusable)
    }

    /// Returns the lookup error, if any.
    pub const fn error(&self) -> Option<&io::Error> {
        match self {
            Self::Error(err) => Some(err),
            _ => None,
        }
    }
}

/// Runs `ip -<family> route show exact <prefix>` and classifies the result.
fn has_exact_route(family_flag: &str, prefix: &str) -> RouteCheck {
    let ip = match ip_binary() {
        Ok(ip) => ip,
        Err(err) => return route_check_error(prefix, err),
    };
    let args = [family_flag, "route", "show", "exact", prefix];
    let output = match spawn_child_with_deadline(ip, &args, Instant::now() + IP_CHILD_DEADLINE) {
        Ok(output) => output,
        Err(err) => return route_check_error(prefix, err),
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    classify_exact_route_output(
        prefix,
        output.status.success(),
        &output.status.to_string(),
        &stdout,
    )
}

/// Classifies one completed `ip ... route show exact <prefix>` invocation.
fn classify_exact_route_output(
    prefix: &str,
    success: bool,
    status: &str,
    stdout: &str,
) -> RouteCheck {
    if !success {
        return route_check_error(
            prefix,
            io::Error::other(format!(
                "`ip route show exact {prefix}` exited with {status}"
            )),
        );
    }
    parse_exact_route_check(stdout)
}

/// Logs a failed route lookup at rate-limited `warn` level and returns it.
fn route_check_error(prefix: &str, err: io::Error) -> RouteCheck {
    debug!(prefix = %prefix, error = %err, kind = ?err.kind(), "exact route lookup failed");
    if let Some(suppressed) = ROUTE_CHECK_LOG.allow() {
        warn!(
            prefix = %prefix,
            error = %err,
            kind = ?err.kind(),
            suppressed,
            "exact route lookup failed; route state is unknown"
        );
    }
    RouteCheck::Error(err)
}

/// Classifies `ip route show exact <prefix>` output as present, unusable, or
/// absent.
fn parse_exact_route_check(stdout: &str) -> RouteCheck {
    let mut present = false;
    let mut any_usable = false;
    for line in stdout.lines() {
        if line.trim().is_empty() {
            continue;
        }
        present = true;
        any_usable |= !route_line_is_unusable(line);
    }
    match (present, any_usable) {
        (_, true) => RouteCheck::Present,
        (true, false) => RouteCheck::Unusable,
        (false, false) => RouteCheck::Absent,
    }
}

/// The drop-in that the helper writes. It moves a host file of the same name
/// aside and writes [`BEAM_OWN_MARKER`] beside its own file. Only the marker
/// proves ownership: a file of the same name without it belongs to the host.
const BEAM_OWN_DROP_IN: &str = "99-beam.conf";
const BEAM_OWN_MARKER: &str = "99-beam.conf.beam-own";
/// Directory that holds the systemd-resolved drop-ins; injectable for tests.
const RESOLVED_DROP_IN_DIR: &str = "/etc/systemd/resolved.conf.d";
/// Scan bounds: entries read from the directory, files parsed, and the size of
/// one file.
const MAX_DROP_IN_ENTRIES: usize = 256;
const MAX_DROP_IN_FILES: usize = 64;
const MAX_DROP_IN_BYTES: u64 = 16 * 1024;
/// Routing domain that makes a global server answer for every name.
const WILDCARD_DOMAIN: &str = "~.";

/// Returns the drop-ins in `dir` that leave systemd-resolved with a global
/// non-empty `DNS=` and a `Domains=~.` wildcard, so it queries them alongside
/// the TUN per-link DNS. Files are replayed in lexicographical order, because
/// that is the order systemd-resolved applies the drop-ins. An empty
/// assignment clears the files collected so far, as it does for the resolver.
/// The result is empty when either side has no contributor.
///
/// At most [`MAX_DROP_IN_ENTRIES`] directory entries, [`MAX_DROP_IN_FILES`]
/// `.conf` files, and [`MAX_DROP_IN_BYTES`] per file are read. Unreadable,
/// non-regular, broken, oversized, and non-UTF-8 entries are skipped without
/// an error.
fn conflicting_resolved_drop_ins(dir: &Path) -> Vec<PathBuf> {
    let own_marked = dir.join(BEAM_OWN_MARKER).exists();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .take(MAX_DROP_IN_ENTRIES)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "conf"))
        .collect();
    files.sort();
    files.truncate(MAX_DROP_IN_FILES);

    let mut dns_files = BTreeSet::new();
    let mut domain_files = BTreeSet::new();
    for path in files {
        if own_marked && path.file_name().and_then(|name| name.to_str()) == Some(BEAM_OWN_DROP_IN) {
            continue;
        }
        let Some(text) = read_drop_in(&path) else {
            continue;
        };
        apply_resolve_directives(&text, &path, &mut dns_files, &mut domain_files);
    }
    if dns_files.is_empty() || domain_files.is_empty() {
        return Vec::new();
    }
    let mut conflicts: Vec<PathBuf> = dns_files.into_iter().chain(domain_files).collect();
    conflicts.sort();
    conflicts.dedup();
    conflicts
}

/// Reads one drop-in as UTF-8, or `None` when it is unreadable, not a regular
/// file, broken, oversized, or not UTF-8, so one damaged entry cannot stop the
/// scan. A FIFO or device node named `*.conf` must never block startup or
/// `--check`.
fn read_drop_in(path: &Path) -> Option<String> {
    if !std::fs::metadata(path).ok()?.is_file() {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_DROP_IN_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_DROP_IN_BYTES {
        return None;
    }
    String::from_utf8(bytes).ok()
}

/// Applies one drop-in's `[Resolve]` `DNS=` and `Domains=` values in file
/// order, with the whitespace around `=` removed. A trailing backslash joins
/// the next non-comment line and becomes a space, and comment lines inside a
/// continuation are ignored, as `systemd.syntax(7)` specifies. Other sections
/// and other keys are ignored.
fn apply_resolve_directives(
    text: &str,
    path: &Path,
    dns_files: &mut BTreeSet<PathBuf>,
    domain_files: &mut BTreeSet<PathBuf>,
) {
    fn apply_line(
        line: &str,
        path: &Path,
        in_resolve: &mut bool,
        dns_files: &mut BTreeSet<PathBuf>,
        domain_files: &mut BTreeSet<PathBuf>,
    ) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            return;
        }
        if line.starts_with('[') {
            *in_resolve = line == "[Resolve]";
            return;
        }
        if !*in_resolve {
            return;
        }
        let Some((key, value)) = line.split_once('=') else {
            return;
        };
        match (key.trim_end(), value.trim()) {
            ("DNS", "") => dns_files.clear(),
            ("DNS", _) => {
                dns_files.insert(path.to_path_buf());
            }
            ("Domains", "") => domain_files.clear(),
            ("Domains", value) if has_wildcard_domain(value) => {
                domain_files.insert(path.to_path_buf());
            }
            _ => {}
        }
    }

    let mut in_resolve = false;
    let mut logical = String::new();
    let mut continuing = false;
    for raw in text.lines() {
        let trimmed = raw.trim();
        // Comment lines are ignored everywhere, also inside a continuation.
        if trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        // A blank line ends a continuation; it is not part of the value.
        if trimmed.is_empty() {
            if continuing {
                apply_line(&logical, path, &mut in_resolve, dns_files, domain_files);
                logical.clear();
                continuing = false;
            }
            continue;
        }
        // Only a literal trailing backslash continues the line; trailing
        // spaces after it make it an ordinary value.
        if let Some(prefix) = raw.strip_suffix('\\') {
            logical.push_str(prefix);
            logical.push(' ');
            continuing = true;
            continue;
        }
        logical.push_str(raw);
        apply_line(&logical, path, &mut in_resolve, dns_files, domain_files);
        logical.clear();
        continuing = false;
    }
    // A trailing continuation ends at EOF; keep the value it accumulated.
    if !logical.is_empty() {
        apply_line(&logical, path, &mut in_resolve, dns_files, domain_files);
    }
}

/// Returns `true` when one `Domains=` token is the `~.` wildcard.
fn has_wildcard_domain(value: &str) -> bool {
    value
        .split_whitespace()
        .any(|token| token == WILDCARD_DOMAIN)
}

/// Returns the warning for a global systemd-resolved drop-in that competes with
/// the TUN per-link DNS, or `None` when no drop-in leaves both `DNS=` and
/// `Domains=~.`. The sentence is stable: startup, `--check`, and the tests
/// quote it.
fn resolved_global_dns_warning(dir: &Path) -> Option<String> {
    let files = conflicting_resolved_drop_ins(dir);
    if files.is_empty() {
        return None;
    }
    let paths = files
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    Some(format!(
        "systemd-resolved global DNS drop-in {paths} sets DNS= and Domains=~., so \
         systemd-resolved will also query it alongside the TUN per-link DNS while the tunnel \
         runs; disable or move that drop-in and reload systemd-resolved while connected"
    ))
}

/// [`resolved_global_dns_warning`] gated on auto-route, shared by startup and
/// `--check`. Only an auto-routed tunnel with DNS interception is also queried
/// through a global drop-in.
fn resolved_setup_warning(auto_route: bool, dir: &Path) -> Option<String> {
    if !auto_route {
        return None;
    }
    resolved_global_dns_warning(dir)
}

/// [`resolved_setup_warning`] against the host drop-in directory.
pub(crate) fn resolved_global_dns_warning_default(auto_route: bool) -> Option<String> {
    resolved_setup_warning(auto_route, Path::new(RESOLVED_DROP_IN_DIR))
}

/// Lock-free twin of [`LinuxRouteGuard::reapply_resolved_link_dns`] for
/// callers holding only a copied [`LinuxRouteGuard::resolved_link_dns_target`].
pub fn reapply_resolved_link_dns_for(ifname: &str, peer_ip: Ipv4Addr) {
    configure_resolved_link_dns(ifname, peer_ip);
}

fn configure_resolved_link_dns(ifname: &str, peer_ip: Ipv4Addr) {
    let bin = if Path::new("/usr/bin/resolvectl").is_file() {
        "/usr/bin/resolvectl"
    } else if Path::new("/bin/resolvectl").is_file() {
        "/bin/resolvectl"
    } else {
        if let Some(suppressed) = RESOLVED_DNS_WARN_LOG.allow() {
            warn!(dev = %ifname, dns = %peer_ip, suppressed, "systemd-resolved per-link DNS skipped: resolvectl not found");
        }
        return;
    };
    let ip_str = peer_ip.to_string();
    // Per-call outcome: each resolvectl call warns (rate-limited) on its own
    // failure so a dropped per-link DNS is visible without flooding the journal.
    let apply = |call: &'static str, args: &[&str]| -> bool {
        match spawn_child_with_deadline(bin, args, Instant::now() + RESOLVECTL_DEADLINE) {
            Ok(output) if output.status.success() => true,
            Ok(output) => {
                if let Some(suppressed) = RESOLVED_DNS_WARN_LOG.allow() {
                    warn!(dev = %ifname, dns = %peer_ip, call, status = %output.status, suppressed, "systemd-resolved per-link DNS configuration failed");
                }
                false
            }
            Err(err) => {
                if let Some(suppressed) = RESOLVED_DNS_WARN_LOG.allow() {
                    warn!(dev = %ifname, dns = %peer_ip, call, error = %err, suppressed, "systemd-resolved per-link DNS configuration failed");
                }
                false
            }
        }
    };
    let dns_ok = apply("dns", &["dns", ifname, &ip_str]);
    let dom_ok = apply("domain", &["domain", ifname, "~."]);
    if dns_ok && dom_ok {
        debug!(dev = %ifname, dns = %peer_ip, "configured systemd-resolved per-link DNS on TUN");
    }
}

/// Detects the current physical default IPv4 and IPv6 gateways, skipping
/// `exclude_ifname` and any route carrying the `linkdown` flag.
///
/// Tri-state: `Ok` gateways may legitimately be `None` for a family, while
/// a transient `ip` failure (spawn, timeout, non-zero exit, non-UTF-8
/// output) is an `Err`, so callers keep their last-known gateways instead
/// of mistaking it for "no default route".
///
/// # Errors
/// Returns the first family detection error; no partial result is used.
pub fn detect_physical_gateways_excluding(
    exclude_ifname: &str,
) -> Result<PhysicalGateways, io::Error> {
    Ok(PhysicalGateways {
        v4: detect_default_gateway("-4", exclude_ifname)?,
        v6: detect_default_gateway("-6", exclude_ifname)?,
    })
}

fn detect_default_gateway(
    family_flag: &str,
    exclude_ifname: &str,
) -> Result<Option<(Option<String>, String)>, io::Error> {
    let args = [family_flag, "route", "show", "default"];
    let output =
        spawn_child_with_deadline(ip_binary()?, &args, Instant::now() + IP_CHILD_DEADLINE)?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "`ip {family_flag} route show default` exited with {}",
            output.status
        )));
    }
    let text = String::from_utf8(output.stdout).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("`ip {family_flag} route show default` produced non-UTF-8 output: {err}"),
        )
    })?;
    Ok(parse_default_route_output(&text, exclude_ifname))
}

fn parse_default_route_output(
    text: &str,
    exclude_ifname: &str,
) -> Option<(Option<String>, String)> {
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        if words.contains(&"linkdown") {
            continue;
        }
        let mut gw = None;
        let mut dev = None;
        let mut i = 0;
        while i < words.len() {
            match words[i] {
                "via" if i + 1 < words.len() => {
                    gw = Some(words[i + 1].to_owned());
                    i += 2;
                }
                "dev" if i + 1 < words.len() => {
                    dev = Some(words[i + 1].to_owned());
                    i += 2;
                }
                _ => i += 1,
            }
        }
        if let Some(dev_name) = dev
            && dev_name != exclude_ifname
        {
            return Some((gw, dev_name));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);
    // Fake `ip` tests fork children; running them in parallel under load can
    // make the spawn fail transiently, so serialize them.
    static FAKE_IP_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct FakeIp {
        dir: PathBuf,
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    fn test_dir(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "beam-fake-ip-{}-{}-{}",
            std::process::id(),
            name,
            TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed)
        ))
    }

    impl FakeIp {
        fn new_in(dir: PathBuf, script: &str) -> Self {
            let guard = FAKE_IP_LOCK.lock().unwrap_or_else(|err| err.into_inner());
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("fake ip dir");
            let path = dir.join("ip");
            let tmp = dir.join("ip.tmp");
            std::fs::write(&tmp, script).expect("write fake ip");
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700))
                .expect("make fake ip executable");
            // Publish atomically so a concurrent exec never sees a writable file.
            std::fs::rename(&tmp, &path).expect("publish fake ip");
            let leaked = Box::leak(path.to_string_lossy().into_owned().into_boxed_str());
            TEST_IP_BINARY.set(Some(leaked));
            Self { dir, _lock: guard }
        }

        fn log_path(&self) -> PathBuf {
            self.dir.join("ip.log")
        }
    }

    impl Drop for FakeIp {
        fn drop(&mut self) {
            TEST_IP_BINARY.set(None);
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn read_fake_ip_log(path: &Path) -> String {
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if let Ok(text) = std::fs::read_to_string(path) {
                return text;
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        std::fs::read_to_string(path).expect("read fake ip log")
    }

    fn route_guard_for_tests() -> LinuxRouteGuard {
        LinuxRouteGuard {
            ifname: "beamtun0".to_owned(),
            auto_route: true,
            routes_state_path: PathBuf::from("/nonexistent/routes.state"),
            tun_v4_net: IpNet::parse_cidr("172.19.0.1/30"),
            server_ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            local_dns_ip: None,
            tun_dns_peer: None,
            configured_bypass_v4: Vec::new(),
            configured_bypass_v6: Vec::new(),
            dynamic_bypass_v4: VecDeque::new(),
            dynamic_bypass_v6: VecDeque::new(),
            current_gw: PhysicalGateways {
                v4: Some((Some("192.168.1.1".to_owned()), "eth0".to_owned())),
                v6: None,
            },
            installed_v4_low: false,
            installed_v4_high: false,
            installed_v6_low: false,
            installed_v6_high: false,
            server_bypass_routes: vec![None],
            server_bypass_preexisting: vec![false],
            local_dns_bypass_route: None,
            local_dns_bypass_preexisting: false,
            extra_bypass_v4: Vec::new(),
            extra_bypass_v6: Vec::new(),
        }
    }

    #[test]
    fn skips_linkdown_and_tun_default_routes() {
        let output = "\
default via 192.168.1.1 dev eth0 proto dhcp metric 100 linkdown
default via 172.19.0.2 dev beamtun0 metric 150
default via 192.168.88.1 dev wlan0 proto dhcp metric 600
";
        assert_eq!(
            parse_default_route_output(output, "beamtun0"),
            Some((Some("192.168.88.1".to_owned()), "wlan0".to_owned()))
        );
    }

    #[test]
    fn exact_route_output_detection() {
        assert!(!parse_exact_route_check("").is_present());
        assert!(!parse_exact_route_check("   \n\t\n").is_present());
        assert!(
            parse_exact_route_check(
                "172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1 linkdown\n"
            )
            .is_unusable()
        );
        assert!(parse_exact_route_check("203.0.113.10 via 192.168.1.1 dev wlan0\n").is_present());
        // One usable sibling wins over a linkdown line, whatever the order.
        assert!(
            parse_exact_route_check(
                "172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1 linkdown\n\
                 172.17.0.0/16 dev eth0 proto kernel scope link src 172.17.0.2\n"
            )
            .is_present()
        );
    }

    #[test]
    fn linkdown_route_is_not_overwritten_or_deleted() {
        let dir = test_dir("linkdown-route");
        let log = dir.join("ip.log");
        let _fake = FakeIp::new_in(
            dir,
            &format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> \"{}\"\n\
                 case \"$*\" in\n\
                   *\"route show\"*) printf '%s\\n' '172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1 linkdown' ;;\n\
                 esac\n\
                 exit 0\n",
                log.display(),
            ),
        );
        let cidr = "172.17.0.0/16";
        let mut guard = route_guard_for_tests();
        guard.configured_bypass_v4.push(cidr.to_owned());
        guard.extra_bypass_v4.push((
            cidr.to_owned(),
            Some("192.168.1.1".to_owned()),
            "eth0".to_owned(),
        ));
        let gw = guard.current_gw.clone();

        assert!(
            !guard.bypass_routes_installed(),
            "a linkdown route is not a usable bypass route"
        );
        assert!(
            !guard.update_bypass_gateway(&gw, None),
            "a host-owned linkdown route must stop the reconcile"
        );
        let log = read_fake_ip_log(&_fake.log_path());
        assert!(!log.contains("route del"), "linkdown route deleted: {log}");
        assert!(
            !log.contains("route replace"),
            "linkdown route overwritten: {log}"
        );
        assert_eq!(guard.extra_bypass_v4.len(), 1);
    }

    #[test]
    fn unchanged_gateway_reconcile_skips_route_delete() {
        let dir = test_dir("unchanged-gateway-no-del");
        let log = dir.join("ip.log");
        let fake = FakeIp::new_in(
            dir,
            &format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> \"{}\"\n\
                 case \"$*\" in\n\
                   *\"route show\"*) printf '%s\\n' '203.0.113.10 via 192.168.1.1 dev eth0 proto static metric 100' ;;\n\
                 esac\n\
                 exit 0\n",
                log.display(),
            ),
        );
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let mut guard = route_guard_for_tests();
        guard.server_ips = vec![ip];
        guard.server_bypass_routes = vec![Some((
            ip,
            Some("192.168.1.1".to_owned()),
            "eth0".to_owned(),
        ))];
        guard.server_bypass_preexisting = vec![false];
        let gw = guard.current_gw.clone();

        assert!(
            guard.update_bypass_gateway(&gw, None),
            "unchanged gateways with the desired route in place are installed"
        );
        let log = read_fake_ip_log(&fake.log_path());
        assert!(
            !log.contains("route del 203.0.113.10/32"),
            "unchanged gateway must emit zero route del for the server prefix: {log}"
        );
        assert!(
            !log.contains("route replace 203.0.113.10/32"),
            "already-desired route must not be reinstalled: {log}"
        );
        assert_eq!(
            guard.server_bypass_routes[0],
            Some((ip, Some("192.168.1.1".to_owned()), "eth0".to_owned()))
        );
    }

    #[test]
    fn local_dns_route_survives_unchanged_reconcile_and_failed_supersede_retries() {
        let dir = test_dir("local-dns-superseded-retry");
        let log = dir.join("ip.log");
        let fail_del = dir.join("fail-del");
        let fake = FakeIp::new_in(
            dir.clone(),
            &format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> \"{}\"\n\
                 case \"$*\" in\n\
                   *\"route show\"*) printf '%s\\n' '192.168.1.53 via 192.168.1.1 dev eth0 proto static metric 100' '192.168.1.54 via 192.168.1.1 dev eth0 proto static metric 100' ;;\n\
                   *\"route del\"*) if [ -e \"{}\" ]; then echo del-failed >&2; exit 2; fi ;;\n\
                 esac\n\
                 exit 0\n",
                log.display(),
                fail_del.display(),
            ),
        );
        let old_dns = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 53));
        let new_dns = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 54));
        let tracked_old = (old_dns, Some("192.168.1.1".to_owned()), "eth0".to_owned());
        let mut guard = route_guard_for_tests();
        guard.local_dns_ip = Some(old_dns);
        guard.local_dns_bypass_route = Some(tracked_old.clone());
        let gw = guard.current_gw.clone();

        // (a) Unchanged DNS: the tracked route must survive the reconcile
        // untouched (no take-and-drop, no `route del`).
        assert!(guard.update_bypass_gateway(&gw, Some(old_dns)));
        assert_eq!(guard.local_dns_bypass_route, Some(tracked_old.clone()));
        assert_eq!(guard.local_dns_ip, Some(old_dns));
        let log = read_fake_ip_log(&fake.log_path());
        assert!(
            !log.contains("route del 192.168.1.53/32"),
            "unchanged DNS must not delete the tracked route: {log}"
        );

        // (b) Superseded DNS with a failing removal: the old tracked route
        // is retained, the new DNS address is not reconciled over it, and
        // `local_dns_ip` does not advance past the pending removal.
        std::fs::write(&fail_del, "").expect("write fail-del flag");
        assert!(!guard.update_bypass_gateway(&gw, Some(new_dns)));
        assert_eq!(guard.local_dns_bypass_route, Some(tracked_old));
        assert_eq!(guard.local_dns_ip, Some(old_dns));
        let log = read_fake_ip_log(&fake.log_path());
        assert_eq!(
            log.matches("route del 192.168.1.53/32 via 192.168.1.1 dev eth0")
                .count(),
            1,
            "superseded removal attempted once: {log}"
        );
        assert!(
            !log.contains("route replace 192.168.1.54/32"),
            "new DNS must not be installed over the pending removal: {log}"
        );

        // The next reconcile retries the superseded removal (tracked IP
        // still differs from the new DNS) and only then advances.
        std::fs::remove_file(&fail_del).expect("clear fail-del flag");
        assert!(guard.update_bypass_gateway(&gw, Some(new_dns)));
        assert_eq!(guard.local_dns_ip, Some(new_dns));
        assert_ne!(
            guard.local_dns_bypass_route.as_ref().map(|route| route.0),
            Some(old_dns),
            "old tracked route must be gone after the retry"
        );
        let log = read_fake_ip_log(&fake.log_path());
        assert_eq!(
            log.matches("route del 192.168.1.53/32 via 192.168.1.1 dev eth0")
                .count(),
            2,
            "superseded removal retried on the next reconcile: {log}"
        );
    }

    #[test]
    fn foreign_server_route_is_preserved_with_zero_del_replace() {
        let dir = test_dir("foreign-route-preserved");
        let log = dir.join("ip.log");
        let fake = FakeIp::new_in(
            dir,
            &format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> \"{}\"\n\
                 case \"$*\" in\n\
                   *\"route show\"*) printf '%s\\n' '203.0.113.10 via 192.168.1.99 dev wlan0 proto static metric 100' ;;\n\
                 esac\n\
                 exit 0\n",
                log.display(),
            ),
        );
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let mut guard = route_guard_for_tests();
        guard.server_ips = vec![ip];
        // The tracked tuple is our old route; the kernel route matches
        // neither it nor the desired gateway, so it is foreign.
        guard.server_bypass_routes = vec![Some((
            ip,
            Some("192.168.1.254".to_owned()),
            "eth0".to_owned(),
        ))];
        guard.server_bypass_preexisting = vec![false];
        let gw = guard.current_gw.clone();

        assert!(guard.update_bypass_gateway(&gw, None));
        let log = read_fake_ip_log(&fake.log_path());
        assert!(!log.contains("route del"), "foreign route deleted: {log}");
        assert!(
            !log.contains("route replace"),
            "foreign route replaced: {log}"
        );
        assert_eq!(guard.server_bypass_routes[0], None);
        assert!(guard.server_bypass_preexisting[0]);
    }

    #[test]
    fn changed_gateway_replaces_tracked_route_without_delete() {
        let dir = test_dir("changed-gateway-replace");
        let log = dir.join("ip.log");
        let fake = FakeIp::new_in(
            dir.clone(),
            &format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> \"{}\"\n\
                 case \"$*\" in\n\
                   *\"route show\"*) printf '%s\\n' '203.0.113.10 via 192.168.1.254 dev eth0 proto static metric 100' ;;\n\
                 esac\n\
                 exit 0\n",
                log.display(),
            ),
        );
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let mut guard = route_guard_for_tests();
        guard.routes_state_path = dir.join("routes.state");
        guard.server_ips = vec![ip];
        guard.server_bypass_routes = vec![Some((
            ip,
            Some("192.168.1.254".to_owned()),
            "eth0".to_owned(),
        ))];
        guard.server_bypass_preexisting = vec![false];
        // Kernel still carries the tracked route via the old gateway;
        // the desired gateway is the guard's current one (192.168.1.1).
        let gw = guard.current_gw.clone();

        assert!(guard.update_bypass_gateway(&gw, None));
        let log = read_fake_ip_log(&fake.log_path());
        assert!(
            log.contains("route replace 203.0.113.10/32 via 192.168.1.1 dev eth0"),
            "a moved gateway must use atomic replace: {log}"
        );
        assert!(
            !log.contains("route del"),
            "a moved gateway must not delete first (blackhole window): {log}"
        );
        assert_eq!(
            guard.server_bypass_routes[0],
            Some((ip, Some("192.168.1.1".to_owned()), "eth0".to_owned()))
        );
    }

    #[test]
    fn transient_gateway_detection_failure_is_error_not_empty() {
        // Transient `ip` failure surfaces as `Err` (never empty gateways)
        // and emits no route deletion, so health keeps `last_gw` intact.
        let dir = test_dir("detect-transient-failure");
        let log = dir.join("ip.log");
        let fake = FakeIp::new_in(
            dir,
            &format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> \"{}\"\n\
                 case \"$*\" in\n\
                   *\"route show default\"*) echo transient >&2; exit 2 ;;\n\
                 esac\n\
                 exit 0\n",
                log.display(),
            ),
        );
        assert!(
            detect_physical_gateways_excluding("beamtun0").is_err(),
            "a failing `ip` must not read as \"no default route\""
        );
        let log = read_fake_ip_log(&fake.log_path());
        assert!(!log.contains("route del"), "detection deleted: {log}");
        drop(fake);

        // A successful lookup with no default route stays `Ok(empty)`.
        let dir = test_dir("detect-no-default-route");
        let _fake = FakeIp::new_in(dir, "#!/bin/sh\nexit 0\n");
        assert_eq!(
            detect_physical_gateways_excluding("beamtun0")
                .expect("empty lookup is a legitimate Ok"),
            PhysicalGateways::default()
        );
    }

    #[test]
    fn routes_state_roundtrip_and_rejects_malformed_lines() {
        let routes = vec![
            PersistedRoute {
                family: 4,
                prefix: "203.0.113.10/32".to_owned(),
                gateway: Some("192.168.1.1".to_owned()),
                dev: "wlan0".to_owned(),
            },
            PersistedRoute {
                family: 4,
                prefix: "198.51.100.0/24".to_owned(),
                gateway: None,
                dev: "eth0".to_owned(),
            },
            PersistedRoute {
                family: 6,
                prefix: "2001:db8::1/128".to_owned(),
                gateway: Some("fe80::1".to_owned()),
                dev: "wlan0".to_owned(),
            },
        ];
        let encoded = format_routes_state(&routes);
        let with_noise = format!(
            "{encoded}\n\
             bad line\n\
             5\t1.2.3.4/32\t-\teth0\n\
             4\t2001:db8::/32\t-\teth0\n\
             4\t1.2.3.4/32\tfe80::1\teth0\n\
             4\t1.2.3.4/32\t-\t--bad-ifname\n"
        );
        let parsed = parse_routes_state(&with_noise);
        assert_eq!(parsed, routes);

        let dir =
            std::env::temp_dir().join(format!("beam-routes-state-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("routes.state");
        write_routes_state_atomic(&path, &routes);
        let on_disk = std::fs::read_to_string(&path).expect("read routes.state");
        assert_eq!(parse_routes_state(&on_disk), routes);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bypass_routes_installed_ignores_missing_gateway_family() {
        let guard = LinuxRouteGuard {
            ifname: "beamtun0".to_owned(),
            auto_route: true,
            routes_state_path: PathBuf::from("/nonexistent/routes.state"),
            tun_v4_net: IpNet::parse_cidr("172.19.0.1/30"),
            server_ips: vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))],
            local_dns_ip: None,
            tun_dns_peer: None,
            configured_bypass_v4: Vec::new(),
            configured_bypass_v6: Vec::new(),
            dynamic_bypass_v4: VecDeque::new(),
            dynamic_bypass_v6: VecDeque::new(),
            // IPv6-only host with an IPv4 server: no matching v4 gateway exists.
            current_gw: PhysicalGateways {
                v4: None,
                v6: Some((Some("fe80::1".to_owned()), "wlan0".to_owned())),
            },
            installed_v4_low: false,
            installed_v4_high: false,
            installed_v6_low: false,
            installed_v6_high: false,
            server_bypass_routes: vec![None],
            server_bypass_preexisting: vec![false],
            local_dns_bypass_route: None,
            local_dns_bypass_preexisting: false,
            extra_bypass_v4: Vec::new(),
            extra_bypass_v6: Vec::new(),
        };
        assert!(guard.bypass_routes_installed());
    }

    #[test]
    fn dynamic_bypass_refresh_preserves_lru_order_and_static_cidrs() {
        let mut guard = LinuxRouteGuard {
            ifname: "beamtun0".to_owned(),
            auto_route: true,
            routes_state_path: PathBuf::from("/nonexistent/routes.state"),
            tun_v4_net: IpNet::parse_cidr("172.19.0.1/30"),
            server_ips: vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))],
            local_dns_ip: None,
            tun_dns_peer: None,
            configured_bypass_v4: vec!["198.51.100.1/32".to_owned()],
            configured_bypass_v6: Vec::new(),
            dynamic_bypass_v4: VecDeque::new(),
            dynamic_bypass_v6: VecDeque::new(),
            current_gw: PhysicalGateways::default(),
            installed_v4_low: false,
            installed_v4_high: false,
            installed_v6_low: false,
            installed_v6_high: false,
            server_bypass_routes: vec![None],
            server_bypass_preexisting: vec![false],
            local_dns_bypass_route: None,
            local_dns_bypass_preexisting: false,
            extra_bypass_v4: vec![(
                "198.51.100.1/32".to_owned(),
                Some("192.168.1.1".to_owned()),
                "eth0".to_owned(),
            )],
            extra_bypass_v6: Vec::new(),
        };

        let a = Ipv4Addr::new(198, 51, 100, 1);
        let b = Ipv4Addr::new(198, 51, 100, 2);
        let now = Instant::now();
        let old = now
            .checked_sub(DYNAMIC_BYPASS_TTL + Duration::from_secs(10))
            .unwrap_or(now);

        // Insert `a` first, then `b`, then refresh `a` so `b` is now oldest.
        guard.dynamic_bypass_v4.push_back((a, old));
        guard.dynamic_bypass_v4.push_back((b, old));
        guard.install_dynamic_bypass_ip(IpAddr::V4(a));

        assert_eq!(guard.dynamic_bypass_v4.front().map(|(ip, _)| *ip), Some(b));
        assert_eq!(guard.dynamic_bypass_v4.back().map(|(ip, _)| *ip), Some(a));

        // Evicting at `now` removes expired `b`, keeps fresh `a`.
        guard.evict_v4(now, true);
        assert_eq!(guard.dynamic_bypass_v4.len(), 1);
        assert_eq!(guard.dynamic_bypass_v4.front().map(|(ip, _)| *ip), Some(a));

        // Even when `a` expires later, static `configured_bypass_v4` entry in
        // `extra_bypass_v4` is NOT removed by dynamic eviction.
        guard.dynamic_bypass_v4[0].1 = old;
        guard.evict_v4(now, true);
        assert!(guard.dynamic_bypass_v4.is_empty());
        assert_eq!(guard.extra_bypass_v4.len(), 1);
        assert_eq!(guard.extra_bypass_v4[0].0, "198.51.100.1/32");
    }

    #[test]
    fn dynamic_bypass_lookup_error_defers_install() {
        let dir = test_dir("dynamic-lookup-error");
        let log = dir.join("ip.log");
        let fake = FakeIp::new_in(
            dir,
            &format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> \"{}\"\n\
                 case \"$*\" in\n\
                   *\"route show exact\"*) echo transient >&2; exit 2 ;;\n\
                 esac\n\
                 exit 0\n",
                log.display(),
            ),
        );
        let mut guard = route_guard_for_tests();
        let ip = Ipv4Addr::new(203, 0, 113, 77);

        guard.install_dynamic_bypass_ip(IpAddr::V4(ip));

        let log = read_fake_ip_log(&fake.log_path());
        assert!(
            !log.contains("route replace"),
            "an unknown route state must not be overwritten: {log}"
        );
        assert!(
            guard.dynamic_bypass_v4.iter().any(|(a, _)| *a == ip),
            "the unresolved IP must stay tracked for the retry path"
        );
        assert!(guard.extra_bypass_v4.is_empty());
    }

    #[test]
    fn dynamic_bypass_refresh_retries_deferred_install() {
        let dir = test_dir("dynamic-lookup-retry");
        let log = dir.join("ip.log");
        let error = dir.join("error");
        let fake = FakeIp::new_in(
            dir,
            &format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> \"{}\"\n\
                 case \"$*\" in\n\
                   *\"route show exact\"*) [ -f \"{}\" ] && {{ echo transient >&2; exit 2; }}; exit 0 ;;\n\
                 esac\n\
                 exit 0\n",
                log.display(),
                error.display(),
            ),
        );
        std::fs::write(&error, b"1").expect("mark lookup errors");
        let mut guard = route_guard_for_tests();
        let ip = Ipv4Addr::new(203, 0, 113, 77);

        guard.install_dynamic_bypass_ip(IpAddr::V4(ip));
        assert_eq!(
            guard
                .dynamic_bypass_v4
                .iter()
                .filter(|(a, _)| *a == ip)
                .count(),
            1,
            "the unresolved IP must stay tracked once"
        );

        std::fs::remove_file(&error).expect("clear lookup error");
        guard.install_dynamic_bypass_ip(IpAddr::V4(ip));

        let log = read_fake_ip_log(&fake.log_path());
        assert!(
            log.contains("route replace 203.0.113.77/32"),
            "a DNS refresh must retry the deferred install: {log}"
        );
        assert_eq!(
            guard
                .dynamic_bypass_v4
                .iter()
                .filter(|(a, _)| *a == ip)
                .count(),
            1,
            "the retry must not duplicate the tracked IP"
        );
        assert_eq!(guard.dynamic_bypass_v4.len(), 1);
    }

    #[test]
    fn dynamic_bypass_refresh_at_cap_does_not_evict_another_entry() {
        let dir = test_dir("dynamic-bypass-cap-refresh");
        let log = dir.join("ip.log");
        let _fake = FakeIp::new_in(
            dir,
            &format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> \"{}\"\n\
                 exit 0\n",
                log.display(),
            ),
        );
        let mut guard = route_guard_for_tests();
        let base = u32::from(Ipv4Addr::new(198, 51, 100, 0));
        let now = Instant::now();
        for i in 0..MAX_DYNAMIC_BYPASS_IPS {
            guard
                .dynamic_bypass_v4
                .push_back((Ipv4Addr::from(base + i as u32), now));
        }
        assert_eq!(guard.dynamic_bypass_v4.len(), MAX_DYNAMIC_BYPASS_IPS);
        let oldest = Ipv4Addr::from(base);
        let refreshed = Ipv4Addr::from(base + (MAX_DYNAMIC_BYPASS_IPS - 1) as u32);

        // Refreshing an already-tracked IP at the cap must not evict `oldest`.
        guard.install_dynamic_bypass_ip(IpAddr::V4(refreshed));
        assert_eq!(guard.dynamic_bypass_v4.len(), MAX_DYNAMIC_BYPASS_IPS);
        assert!(
            guard.dynamic_bypass_v4.iter().any(|(ip, _)| *ip == oldest),
            "refresh at cap must keep the oldest valid entry"
        );
        assert_eq!(
            guard
                .dynamic_bypass_v4
                .iter()
                .filter(|(ip, _)| *ip == refreshed)
                .count(),
            1,
            "refresh must not duplicate the tracked IP"
        );

        // A genuinely new IP at the cap still evicts the oldest entry.
        let new_ip = Ipv4Addr::from(base + MAX_DYNAMIC_BYPASS_IPS as u32);
        guard.install_dynamic_bypass_ip(IpAddr::V4(new_ip));
        assert_eq!(guard.dynamic_bypass_v4.len(), MAX_DYNAMIC_BYPASS_IPS);
        assert!(!guard.dynamic_bypass_v4.iter().any(|(ip, _)| *ip == oldest));
        assert!(guard.dynamic_bypass_v4.iter().any(|(ip, _)| *ip == new_ip));
    }

    #[test]
    fn all_error_tick_skips_drain_and_a_real_miss_reinstalls() {
        let dir = test_dir("route-snapshot");
        let log = dir.join("ip.log");
        let error = dir.join("error");
        let fake = FakeIp::new_in(
            dir,
            &format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> \"{}\"\n\
                 case \"$*\" in\n\
                   *\"route show\"*) [ -f \"{}\" ] && exit 2 ;;\n\
                 esac\n\
                 exit 0\n",
                log.display(),
                error.display(),
            ),
        );
        std::fs::write(&error, b"1").expect("mark lookup errors");

        let cidr = "198.51.100.0/24";
        let mut guard = route_guard_for_tests();
        guard.configured_bypass_v4.push(cidr.to_owned());
        guard.extra_bypass_v4.push((
            cidr.to_owned(),
            Some("192.168.1.1".to_owned()),
            "eth0".to_owned(),
        ));
        guard.server_bypass_routes = vec![Some((
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Some("192.168.1.1".to_owned()),
            "eth0".to_owned(),
        ))];
        let gw = guard.current_gw.clone();

        assert!(!guard.bypass_routes_installed(), "error is not a real miss");
        assert!(
            !guard.update_bypass_gateway(&gw, None),
            "an all-error tick must leave the retry pending"
        );
        let first = read_fake_ip_log(&fake.log_path());
        assert!(
            !first.contains("route del"),
            "all-error tick drained: {first}"
        );
        assert!(
            !first.contains("route replace 198.51.100.0/24"),
            "all-error tick reinstalled: {first}"
        );
        assert_eq!(guard.extra_bypass_v4.len(), 1);
        assert!(guard.server_bypass_routes.iter().any(Option::is_some));

        std::fs::remove_file(&error).expect("clear lookup error");
        assert!(
            !guard.bypass_routes_installed(),
            "an empty snapshot is a real miss"
        );
        assert!(guard.update_bypass_gateway(&gw, None));
        let all = read_fake_ip_log(&fake.log_path());
        let reinstall = &all[first.len().min(all.len())..];
        assert!(
            reinstall.contains("route del 198.51.100.0/24"),
            "a real miss must drain the tracked route: {reinstall}"
        );
        assert!(
            reinstall.contains("route replace 198.51.100.0/24"),
            "a real miss must reinstall: {reinstall}"
        );
        assert!(
            guard
                .extra_bypass_v4
                .iter()
                .any(|(prefix, _, _)| prefix == cidr)
        );
    }

    #[test]
    fn route_snapshot_matches_canonical_prefixes() {
        assert_eq!(
            canonical_cidr("2001:0DB8:0001::/64").as_deref(),
            Some("2001:db8:1::/64")
        );
        assert_eq!(
            canonical_cidr("10.20.0.0/16").as_deref(),
            Some("10.20.0.0/16")
        );
        let table = "2001:db8:1::/64 dev eth0 proto static metric 100\n\
                     198.18.0.0/24 via 10.0.0.1 dev eth0";
        assert!(route_snapshot_check(table, "2001:db8:1::/64").is_present());
        assert!(route_snapshot_check(table, "198.18.0.0/24").is_present());
        assert!(!route_snapshot_check(table, "2001:db8:2::/64").is_present());
    }

    #[test]
    fn route_snapshot_bounds_ip_calls_for_large_tables() {
        let dir = test_dir("snapshot-bound");
        let log = dir.join("ip.log");
        let fake = FakeIp::new_in(
            dir,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\nexit 0\n",
                log.display()
            ),
        );
        let mut guard = route_guard_for_tests();
        guard.current_gw.v6 = Some((Some("fe80::1".to_owned()), "eth0".to_owned()));
        for i in 0..256 {
            guard.configured_bypass_v4.push(format!("198.18.{i}.0/24"));
            guard
                .configured_bypass_v6
                .push(format!("2001:db8:{i:x}::/64"));
        }

        assert!(!guard.bypass_routes_installed());
        let log = read_fake_ip_log(&fake.log_path());
        let shows = log
            .lines()
            .filter(|line| line.contains("route show"))
            .count();
        assert_eq!(shows, 2, "one snapshot per family, not per CIDR: {log}");
    }

    #[test]
    fn route_snapshot_marks_non_unicast_routes_unusable() {
        let table = "\
default via 192.168.1.1 dev eth0 proto dhcp metric 100\n\
153.56.184.142 via 10.61.135.13 dev enp0s20f0u5\n\
2001:db8:abcd::1 via fe80::1 dev eth0 proto static metric 100 src 2001:db8:abcd::2\n\
198.51.100.0/24 via 10.0.0.1 dev eth0 proto static metric 100\n\
    nexthop via 10.0.0.2 dev eth1 weight 1\n\
    nexthop via 10.0.0.3 dev eth2 weight 1\n\
blackhole 203.0.113.9/32\n\
unreachable 203.0.113.8/32\n\
prohibit 203.0.113.7/32\n\
throw 203.0.113.6/32\n\
local 127.0.0.1/32 dev lo proto kernel scope host src 127.0.0.1\n\
broadcast 192.168.1.255/32 dev eth0 proto kernel scope link src 192.168.1.10\n\
198.51.100.1/32 dev eth0 proto static linkdown\n";
        assert!(route_snapshot_check(table, "153.56.184.142/32").is_present());
        assert!(route_snapshot_check(table, "2001:db8:abcd::1/128").is_present());
        assert!(route_snapshot_check(table, "2001:0DB8:ABCD::1/128").is_present());
        assert!(route_snapshot_check(table, "198.51.100.0/24").is_present());
        assert!(route_snapshot_check(table, "203.0.113.9/32").is_unusable());
        assert!(route_snapshot_check(table, "203.0.113.8/32").is_unusable());
        assert!(route_snapshot_check(table, "203.0.113.7/32").is_unusable());
        assert!(route_snapshot_check(table, "203.0.113.6/32").is_unusable());
        assert!(route_snapshot_check(table, "127.0.0.1/32").is_unusable());
        assert!(route_snapshot_check(table, "192.168.1.255/32").is_unusable());
        assert!(route_snapshot_check(table, "198.51.100.1/32").is_unusable());
    }

    #[test]
    fn truncated_snapshot_is_lookup_error() {
        let dir = test_dir("truncated-snapshot");
        let fake = FakeIp::new_in(
            dir,
            "#!/bin/sh\n\
             case \"$*\" in\n\
               *\"route show\"*) yes x | head -c 70000; exit 0 ;;\n\
             esac\n\
             exit 0\n",
        );
        let snapshot = RouteSnapshot::load(&route_guard_for_tests().current_gw);
        assert!(
            matches!(
                snapshot.check("-4", "198.51.100.1/32"),
                RouteCheck::Error(_)
            ),
            "a cut table must not be read as an absent route"
        );
        drop(fake);
    }

    #[test]
    fn route_snapshot_matches_default_routes() {
        let v4 = "default via 192.168.1.1 dev eth0 proto static\n";
        let v6 = "default via fe80::1 dev eth0 proto static\n";
        assert!(route_snapshot_check(v4, "0.0.0.0/0").is_present());
        assert!(route_snapshot_check(v6, "::/0").is_present());
    }

    #[test]
    fn multipath_linkdown_nexthop_is_unusable() {
        let table = "\
198.51.100.0/24 proto static\n\
    nexthop via 10.0.0.2 dev eth1 weight 1\n\
    nexthop via 10.0.0.3 dev eth2 weight 1 linkdown\n";
        assert!(route_snapshot_check(table, "198.51.100.0/24").is_unusable());
    }

    #[test]
    fn one_up_route_makes_linkdown_sibling_prefix_present() {
        let table = "\
172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1 linkdown\n\
172.17.0.0/16 via 192.168.1.1 dev eth0 proto static metric 100\n";
        assert!(route_snapshot_check(table, "172.17.0.0/16").is_present());

        let all_down = "\
172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1 linkdown\n\
172.17.0.0/16 dev docker1 proto kernel scope link src 172.17.1.1 linkdown\n";
        assert!(route_snapshot_check(all_down, "172.17.0.0/16").is_unusable());
    }

    #[test]
    fn blackhole_route_is_unusable_in_both_parsers() {
        let table = "blackhole 203.0.113.9/32\n";
        assert!(
            route_snapshot_check(table, "203.0.113.9/32").is_unusable(),
            "a blackhole route must not be read as an absent route"
        );
        assert!(
            parse_exact_route_check(table).is_unusable(),
            "an exact lookup must not read a blackhole route as usable"
        );
    }

    #[test]
    fn truncated_snapshot_falls_back_to_exact_lookup() {
        let dir = test_dir("truncated-fallback");
        let log = dir.join("ip.log");
        let fake = FakeIp::new_in(
            dir,
            &format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> \"{}\"\n\
                 case \"$*\" in\n\
                   *\"route show exact\"*) echo '198.51.100.7 via 192.168.1.1 dev eth0'; exit 0 ;;\n\
                   *\"route show\"*) yes x | head -c 70000; exit 0 ;;\n\
                 esac\n\
                 exit 0\n",
                log.display(),
            ),
        );
        let snapshot = RouteSnapshot::load(&route_guard_for_tests().current_gw);
        assert!(
            snapshot.check("-4", "198.51.100.7/32").is_present(),
            "a large table must use exact lookups instead of failing forever"
        );
        let log = read_fake_ip_log(&fake.log_path());
        assert!(log.contains("route show exact 198.51.100.7/32"), "{log}");
    }

    #[test]
    fn every_ip_child_uses_c_locale() {
        let dir = test_dir("c-locale");
        let log = dir.join("ip.log");
        let fake = FakeIp::new_in(
            dir,
            &format!(
                "#!/bin/sh\nprintf 'LC_ALL=%s %s\\n' \"$LC_ALL\" \"$*\" >> \"{}\"\nexit 0\n",
                log.display(),
            ),
        );
        let gw = PhysicalGateways {
            v4: Some((Some("192.168.1.1".to_owned()), "eth0".to_owned())),
            v6: None,
        };
        let _ = RouteSnapshot::load(&gw);
        let _ = has_exact_route("-4", "203.0.113.1/32");
        let _ = run_ip(&["route", "del", "203.0.113.1/32", "dev", "eth0"]);

        let log = read_fake_ip_log(&fake.log_path());
        assert!(log.lines().count() >= 3, "unexpected ip calls: {log}");
        for line in log.lines() {
            assert!(
                line.starts_with("LC_ALL=C "),
                "no C locale on ip child: {line}"
            );
        }
    }

    #[test]
    fn enodev_delete_counts_as_removed() {
        let dir = test_dir("enodev-delete");
        let state = dir.join("routes.state");
        let fake = FakeIp::new_in(
            dir,
            "#!/bin/sh\n\
             case \"$*\" in\n\
               *\"route del\"*) echo 'RTNETLINK answers: No such device' >&2; exit 2 ;;\n\
             esac\n\
             exit 0\n",
        );
        write_routes_state_atomic(
            &state,
            &[PersistedRoute {
                family: 4,
                prefix: "203.0.113.5/32".to_owned(),
                gateway: None,
                dev: "eth0".to_owned(),
            }],
        );
        assert_eq!(cleanup_persisted_routes(&state).expect("cleanup"), 1);
        assert!(
            !state.exists(),
            "ENODEV is the desired end state, so routes.state must not be retained"
        );
        drop(fake);
    }

    #[test]
    fn snapshot_skips_family_without_gateway() {
        let dir = test_dir("snapshot-no-gw-family");
        let log = dir.join("ip.log");
        let fake = FakeIp::new_in(
            dir,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\nexit 0\n",
                log.display()
            ),
        );
        let gw = PhysicalGateways {
            v4: Some((Some("192.168.1.1".to_owned()), "eth0".to_owned())),
            v6: None,
        };
        let _ = RouteSnapshot::load(&gw);
        let log = read_fake_ip_log(&fake.log_path());
        assert_eq!(log.lines().count(), 1, "unexpected ip calls: {log}");
        assert!(log.contains("-4 route show"), "{log}");
        assert!(!log.contains("-6 route show"), "{log}");
        drop(fake);
    }

    #[test]
    fn error_state_blocks_reconcile_when_other_family_misses() {
        assert_eq!(
            BypassRouteState::Absent.merge(BypassRouteState::Error),
            BypassRouteState::Error
        );
        assert_eq!(
            BypassRouteState::Error.merge(BypassRouteState::Absent),
            BypassRouteState::Error
        );

        let dir = test_dir("mixed-family-error");
        let log = dir.join("ip.log");
        let fake = FakeIp::new_in(
            dir,
            &format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> \"{}\"\n\
                 case \"$*\" in\n\
                   *\"-6 route show\"*) echo transient >&2; exit 2 ;;\n\
                 esac\n\
                 exit 0\n",
                log.display()
            ),
        );
        let mut guard = route_guard_for_tests();
        let v6_cidr = "2001:db8:1::/64".to_owned();
        guard.current_gw.v6 = Some((Some("fe80::1".to_owned()), "eth0".to_owned()));
        guard.configured_bypass_v6.push(v6_cidr.clone());
        guard.extra_bypass_v4.push((
            "198.51.100.0/24".to_owned(),
            Some("192.168.1.1".to_owned()),
            "eth0".to_owned(),
        ));
        guard.extra_bypass_v6.push((
            v6_cidr.clone(),
            Some("fe80::1".to_owned()),
            "eth0".to_owned(),
        ));
        let gw = guard.current_gw.clone();

        assert!(
            !guard.update_bypass_gateway(&gw, None),
            "an IPv6 error must survive an IPv4 miss"
        );
        let log = read_fake_ip_log(&fake.log_path());
        assert!(!log.contains("route del"), "an error drained routes: {log}");
        assert_eq!(guard.extra_bypass_v4.len(), 1);
        assert_eq!(guard.extra_bypass_v6.len(), 1);
    }

    #[test]
    fn recheck_error_does_not_replace_existing_route() {
        let dir = test_dir("recheck-error");
        let log = dir.join("ip.log");
        let checked = dir.join("checked");
        let fake = FakeIp::new_in(
            dir,
            &format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> \"{}\"\n\
                 case \"$*\" in\n\
                   *\"-4 route show\"*) [ -f \"{}\" ] && {{ echo transient >&2; exit 2; }}; : > \"{}\"; exit 0 ;;\n\
                 esac\n\
                 exit 0\n",
                log.display(),
                checked.display(),
                checked.display(),
            ),
        );
        let mut guard = route_guard_for_tests();
        let cidr = "198.51.100.0/24".to_owned();
        guard.configured_bypass_v4.push(cidr.clone());
        guard.extra_bypass_v4.push((
            cidr.clone(),
            Some("192.168.1.1".to_owned()),
            "eth0".to_owned(),
        ));
        let gw = guard.current_gw.clone();

        assert!(
            !guard.update_bypass_gateway(&gw, None),
            "an unresolved recheck must keep the retry pending"
        );
        let log = read_fake_ip_log(&fake.log_path());
        assert!(
            !log.contains("route replace"),
            "an unresolved recheck must not overwrite a route: {log}"
        );
    }

    #[test]
    fn recheck_error_after_drain_returns_false() {
        let dir = test_dir("recheck-error-after-drain");
        let log = dir.join("ip.log");
        let checked = dir.join("checked");
        let fake = FakeIp::new_in(
            dir,
            &format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> \"{}\"\n\
                 case \"$*\" in\n\
                   *\"-4 route show\"*) [ -f \"{}\" ] && {{ echo transient >&2; exit 2; }}; : > \"{}\"; exit 0 ;;\n\
                 esac\n\
                 exit 0\n",
                log.display(),
                checked.display(),
                checked.display(),
            ),
        );
        let mut guard = route_guard_for_tests();
        let cidr = "198.51.100.0/24".to_owned();
        guard.configured_bypass_v4.push(cidr.clone());
        guard.extra_bypass_v4.push((
            cidr.clone(),
            Some("192.168.1.1".to_owned()),
            "eth0".to_owned(),
        ));
        let gw = guard.current_gw.clone();

        assert!(
            !guard.update_bypass_gateway(&gw, None),
            "a failed recheck after drain must leave the retry pending"
        );
        let log = read_fake_ip_log(&fake.log_path());
        assert!(
            log.contains(&format!("route del {cidr}")),
            "the owned route should have been drained: {log}"
        );
        assert!(
            !log.contains(&format!("route replace {cidr}")),
            "an unresolved recheck must not reinstall: {log}"
        );
        assert!(guard.extra_bypass_v4.is_empty());
    }

    #[test]
    fn fresh_route_at_cap_survives_quiet_sweep() {
        let mut guard = route_guard_for_tests();
        for i in 0..MAX_DYNAMIC_BYPASS_IPS {
            guard
                .dynamic_bypass_v4
                .push_back((Ipv4Addr::new(198, 18, 0, i as u8), Instant::now()));
        }
        guard.sweep_expired_dynamic_bypass();
        assert_eq!(
            guard.dynamic_bypass_v4.len(),
            MAX_DYNAMIC_BYPASS_IPS,
            "a quiet sweep must not evict a fresh route just because the table is full"
        );
    }

    #[test]
    fn esrch_delete_counts_as_removed() {
        let dir = test_dir("esrch-delete");
        let state = dir.join("routes.state");
        let fake = FakeIp::new_in(
            dir,
            "#!/bin/sh\n\
             case \"$*\" in\n\
               *\"route del\"*) echo 'RTNETLINK answers: No such process' >&2; exit 2 ;;\n\
             esac\n\
             exit 0\n",
        );
        write_routes_state_atomic(
            &state,
            &[PersistedRoute {
                family: 4,
                prefix: "203.0.113.5/32".to_owned(),
                gateway: None,
                dev: "eth0".to_owned(),
            }],
        );
        assert_eq!(cleanup_persisted_routes(&state).expect("cleanup"), 1);
        assert!(
            !state.exists(),
            "ESRCH is the desired end state, so routes.state must not be retained"
        );
        drop(fake);
    }

    #[test]
    fn quiet_sweep_removes_only_expired_daemon_dynamic_routes() {
        let dir = test_dir("sweep");
        let log = dir.join("ip.log");
        let fake = FakeIp::new_in(
            dir,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\nexit 0\n",
                log.display()
            ),
        );
        let mut guard = route_guard_for_tests();
        let now = Instant::now();
        let old = now
            .checked_sub(DYNAMIC_BYPASS_TTL + Duration::from_secs(10))
            .unwrap_or(now);
        let expired = Ipv4Addr::new(198, 51, 100, 9);
        let fresh = Ipv4Addr::new(198, 51, 100, 10);
        let configured = "203.0.113.0/24".to_owned();
        guard.configured_bypass_v4.push(configured.clone());
        guard.dynamic_bypass_v4.push_back((expired, old));
        guard.dynamic_bypass_v4.push_back((fresh, now));
        guard.extra_bypass_v4 = vec![
            ("198.51.100.9/32".to_owned(), None, "eth0".to_owned()),
            (
                configured.clone(),
                Some("192.168.1.1".to_owned()),
                "eth0".to_owned(),
            ),
        ];
        guard.server_bypass_routes = vec![Some((
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
            Some("192.168.1.1".to_owned()),
            "eth0".to_owned(),
        ))];
        assert!(
            ip_binary().expect("fake ip").contains("beam-fake-ip"),
            "test must use the fake ip binary"
        );

        guard.sweep_expired_dynamic_bypass();

        assert_eq!(
            guard
                .dynamic_bypass_v4
                .iter()
                .map(|(ip, _)| *ip)
                .collect::<Vec<_>>(),
            vec![fresh]
        );
        assert_eq!(
            guard
                .extra_bypass_v4
                .iter()
                .map(|(prefix, _, _)| prefix.as_str())
                .collect::<Vec<_>>(),
            vec![configured.as_str()]
        );
        let log = read_fake_ip_log(&fake.log_path());
        assert!(log.contains("route del 198.51.100.9/32"), "{log}");
        assert!(!log.contains("route del 203.0.113.0/24"), "{log}");
        assert!(!log.contains("route del 198.51.100.10/32"), "{log}");
        assert!(!log.contains("route del 203.0.113.1/32"), "{log}");
    }

    #[test]
    fn hanging_ip_child_is_killed_and_reaped() {
        let dir = test_dir("deadline");
        let pid_path = dir.join("pid");
        let fake = FakeIp::new_in(
            dir,
            &format!(
                "#!/bin/sh\necho $$ > \"{}\"\nexec sleep 30\n",
                pid_path.display()
            ),
        );
        let start = Instant::now();
        let err = spawn_child_with_deadline(
            ip_binary().expect("fake ip"),
            &["route", "show", "default"],
            Instant::now() + Duration::from_millis(200),
        )
        .expect_err("hanging ip child must time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() >= Duration::from_millis(150));
        assert!(start.elapsed() < Duration::from_secs(2));

        let pid = std::fs::read_to_string(&pid_path)
            .expect("child pid")
            .trim()
            .parse::<u32>()
            .expect("numeric pid");
        assert!(
            !Path::new("/proc").join(pid.to_string()).exists(),
            "timed-out child must be reaped"
        );
        drop(fake);
    }

    #[test]
    fn failed_del_in_reconcile_keeps_tracked_bypass_route() {
        let dir = test_dir("failed-del-reconcile");
        let log = dir.join("ip.log");
        let fake = FakeIp::new_in(
            dir.clone(),
            &format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> \"{}\"\n\
                 case \"$*\" in\n\
                   *\"route show\"*) printf '%s\\n' '198.51.100.0/24 via 192.168.1.1 dev eth0' ;;\n\
                   *\"route del\"*) echo 'RTNETLINK answers: Operation not permitted' >&2; exit 2 ;;\n\
                 esac\n\
                 exit 0\n",
                log.display(),
            ),
        );
        let cidr = "198.51.100.0/24";
        let mut guard = route_guard_for_tests();
        guard.routes_state_path = dir.join("routes.state");
        guard.configured_bypass_v4.push(cidr.to_owned());
        guard.extra_bypass_v4.push((
            cidr.to_owned(),
            Some("192.168.1.1".to_owned()),
            "eth0".to_owned(),
        ));
        let gw = guard.current_gw.clone();
        assert!(guard.update_bypass_gateway(&gw, None));
        assert_eq!(
            guard.extra_bypass_v4.len(),
            1,
            "a failed route del must keep the route tracked for persist and Drop"
        );
        let state = std::fs::read_to_string(&guard.routes_state_path)
            .expect("routes.state after failed del");
        assert!(state.contains(cidr), "routes.state lost the route: {state}");
        drop(fake);
    }

    #[test]
    fn failed_del_in_evict_keeps_tracked_bypass_route() {
        let dir = test_dir("failed-del-evict");
        let log = dir.join("ip.log");
        let fake = FakeIp::new_in(
            dir.clone(),
            &format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> \"{}\"\n\
                 case \"$*\" in\n\
                   *\"route del\"*) echo 'RTNETLINK answers: Operation not permitted' >&2; exit 2 ;;\n\
                 esac\n\
                 exit 0\n",
                log.display(),
            ),
        );
        let mut guard = route_guard_for_tests();
        guard.routes_state_path = dir.join("routes.state");
        let now = Instant::now();
        let old = now
            .checked_sub(DYNAMIC_BYPASS_TTL + Duration::from_secs(10))
            .unwrap_or(now);
        guard
            .dynamic_bypass_v4
            .push_back((Ipv4Addr::new(198, 51, 100, 9), old));
        guard.extra_bypass_v4.push((
            "198.51.100.9/32".to_owned(),
            Some("192.168.1.1".to_owned()),
            "eth0".to_owned(),
        ));
        guard.sweep_expired_dynamic_bypass();
        assert_eq!(
            guard.extra_bypass_v4.len(),
            1,
            "a failed eviction del must keep the route tracked"
        );
        drop(fake);
    }

    #[test]
    fn failed_del_in_evict_is_retried_on_next_sweep() {
        let dir = test_dir("failed-del-evict-retry");
        let log = dir.join("ip.log");
        let fail = dir.join("fail-del");
        let fake = FakeIp::new_in(
            dir.clone(),
            &format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> \"{}\"\n\
                 case \"$*\" in\n\
                   *\"route del\"*) [ -f \"{}\" ] && {{ echo 'RTNETLINK answers: Operation not permitted' >&2; exit 2; }} ;;\n\
                 esac\n\
                 exit 0\n",
                log.display(),
                fail.display(),
            ),
        );
        std::fs::write(&fail, b"1").expect("mark del failures");
        let mut guard = route_guard_for_tests();
        guard.routes_state_path = dir.join("routes.state");
        let now = Instant::now();
        let old = now
            .checked_sub(DYNAMIC_BYPASS_TTL + Duration::from_secs(10))
            .unwrap_or(now);
        guard
            .dynamic_bypass_v4
            .push_back((Ipv4Addr::new(198, 51, 100, 9), old));
        guard.extra_bypass_v4.push((
            "198.51.100.9/32".to_owned(),
            Some("192.168.1.1".to_owned()),
            "eth0".to_owned(),
        ));
        guard.sweep_expired_dynamic_bypass();
        assert_eq!(
            guard.extra_bypass_v4.len(),
            1,
            "failed del keeps the route tracked"
        );
        assert!(
            guard.dynamic_bypass_v4.is_empty(),
            "dynamic entry is popped"
        );

        std::fs::remove_file(&fail).expect("clear del failures");
        guard.sweep_expired_dynamic_bypass();
        assert!(
            guard.extra_bypass_v4.is_empty(),
            "the next sweep must retry the retained orphaned route"
        );
        let log = read_fake_ip_log(&fake.log_path());
        assert!(
            log.matches("route del 198.51.100.9/32").count() >= 2,
            "both sweeps must attempt the delete: {log}"
        );
        drop(fake);
    }

    #[test]
    fn reinstall_after_failed_evict_dedupes_extra_entry() {
        let dir = test_dir("failed-del-evict-reinstall");
        let log = dir.join("ip.log");
        let fail = dir.join("fail-del");
        let fake = FakeIp::new_in(
            dir.clone(),
            &format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> \"{}\"\n\
                 case \"$*\" in\n\
                   *\"route del\"*) [ -f \"{}\" ] && {{ echo 'RTNETLINK answers: Operation not permitted' >&2; exit 2; }} ;;\n\
                 esac\n\
                 exit 0\n",
                log.display(),
                fail.display(),
            ),
        );
        std::fs::write(&fail, b"1").expect("mark del failures");
        let mut guard = route_guard_for_tests();
        guard.routes_state_path = dir.join("routes.state");
        let now = Instant::now();
        let old = now
            .checked_sub(DYNAMIC_BYPASS_TTL + Duration::from_secs(10))
            .unwrap_or(now);
        guard
            .dynamic_bypass_v4
            .push_back((Ipv4Addr::new(198, 51, 100, 9), old));
        guard.extra_bypass_v4.push((
            "198.51.100.9/32".to_owned(),
            Some("192.168.1.1".to_owned()),
            "eth0".to_owned(),
        ));
        guard.sweep_expired_dynamic_bypass();
        assert_eq!(guard.extra_bypass_v4.len(), 1);
        assert!(guard.dynamic_bypass_v4.is_empty());

        // The delete still fails, but the route check reports the route
        // absent (externally removed), so the reinstall must replace the
        // kept tuple instead of duplicating it.
        guard.install_dynamic_bypass_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)));
        assert_eq!(
            guard
                .extra_bypass_v4
                .iter()
                .filter(|(p, _, _)| p == "198.51.100.9/32")
                .count(),
            1,
            "reinstall must not duplicate the extra entry"
        );
        assert_eq!(guard.extra_bypass_v4.len(), 1);
        assert_eq!(
            guard
                .dynamic_bypass_v4
                .iter()
                .filter(|(a, _)| *a == Ipv4Addr::new(198, 51, 100, 9))
                .count(),
            1,
            "the reinstalled IP must be tracked once"
        );
        drop(fake);
    }

    #[test]
    fn write_routes_state_atomic_rename_failure_removes_temp() {
        let dir = test_dir("routes-state-rename-fails");
        std::fs::create_dir_all(&dir).expect("create temp dir");
        // The target is an existing directory, so the final rename of the
        // synced temp file onto it must fail and leave no temp behind.
        let target = dir.join("routes.state");
        std::fs::create_dir_all(&target).expect("create target dir");
        write_routes_state_atomic(
            &target,
            &[PersistedRoute {
                family: 4,
                prefix: "203.0.113.5/32".to_owned(),
                gateway: Some("192.168.1.1".to_owned()),
                dev: "eth0".to_owned(),
            }],
        );
        assert!(target.is_dir(), "failed rename must not replace the target");
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .expect("read dir")
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp."))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp file must be removed: {leftovers:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cleanup_persisted_routes_failing_ip_returns_error_and_keeps_state() {
        let dir = test_dir("cleanup-failing-ip");
        let fake = FakeIp::new_in(
            dir.clone(),
            "#!/bin/sh\n\
             case \"$*\" in\n\
               *\"route del\"*) echo 'RTNETLINK answers: Operation not permitted' >&2; exit 2 ;;\n\
             esac\n\
             exit 0\n",
        );
        let state = dir.join("routes.state");
        write_routes_state_atomic(
            &state,
            &[PersistedRoute {
                family: 4,
                prefix: "203.0.113.5/32".to_owned(),
                gateway: Some("192.168.1.1".to_owned()),
                dev: "eth0".to_owned(),
            }],
        );
        let err =
            cleanup_persisted_routes(&state).expect_err("cleanup must fail while routes remain");
        assert!(!err.to_string().is_empty());
        assert!(state.exists(), "routes.state must be kept for retry");
        let kept = parse_routes_state(&std::fs::read_to_string(&state).expect("read state"));
        assert_eq!(kept.len(), 1);
        drop(fake);
    }

    #[test]
    fn cleanup_persisted_routes_missing_file_is_noop() {
        let path = std::env::temp_dir().join(format!(
            "beam-nonexistent-routes-{}.state",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        assert_eq!(cleanup_persisted_routes(&path).expect("noop"), 0);
    }

    #[test]
    fn cleanup_persisted_routes_oversized_file_is_rejected_and_kept() {
        let dir = test_dir("cap-cleanup");
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("routes.state");
        std::fs::write(&path, "x".repeat(MAX_ROUTES_STATE_BYTES as usize + 1))
            .expect("write oversized state");
        let error = cleanup_persisted_routes(&path).expect_err("oversized state must fail");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(
            path.exists(),
            "oversized state file must be kept for inspection"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cleanup_child_is_capped_below_the_total_deadline() {
        let dir = test_dir("cleanup-child-cap");
        let fake = FakeIp::new_in(dir, "#!/bin/sh\nexec sleep 30\n");
        let start = Instant::now();
        let err = run_ip_with_deadline(
            &["route", "del", "198.51.100.1/32", "dev", "eth0"],
            Instant::now() + SHUTDOWN_IP_BUDGET,
        )
        .expect_err("a hung cleanup child must time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "one child must not consume the whole shutdown budget: {:?}",
            start.elapsed()
        );
        drop(fake);
    }

    #[test]
    fn ip_lookup_never_falls_back_to_path() {
        let err = find_ip_binary(&["/nonexistent/beam/ip", "/nonexistent/beam/ip2"])
            .expect_err("missing candidates must fail");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(err.to_string().contains("iproute2"), "{err}");

        // A present candidate is returned as-is, without a `PATH` search.
        let missing = find_ip_binary(&["/nonexistent/beam/ip"]).expect_err("missing");
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
        assert_eq!(find_ip_binary(&["/bin/sh"]).expect("found"), "/bin/sh");
    }

    #[test]
    fn route_check_is_tri_state() {
        // Present: `ip` printed a route.
        let present = classify_exact_route_output(
            "198.51.100.1/32",
            true,
            "exit status: 0",
            "198.51.100.1 via 192.168.1.1 dev wlan0\n",
        );
        assert!(present.is_present());
        assert!(present.error().is_none());

        // Absent: `ip` succeeded but printed nothing.
        let absent = classify_exact_route_output("198.51.100.2/32", true, "exit status: 0", "\n");
        assert!(!absent.is_present());
        assert!(absent.error().is_none());

        // Error: a failing `ip` invocation is not silently treated as absent.
        let failed = classify_exact_route_output("198.51.100.3/32", false, "exit status: 2", "");
        assert!(!failed.is_present());
        let err = failed.error().expect("lookup error is reported");
        assert!(err.to_string().contains("198.51.100.3/32"), "{err}");
    }

    #[test]
    fn ip_binary_caches_only_successful_lookups() {
        let cache: OnceLock<&'static str> = OnceLock::new();
        assert!(resolve_ip_binary(&cache, &["/nonexistent/beam/ip"]).is_err());
        assert!(
            cache.get().is_none(),
            "a missing iproute2 install must not be cached, so a late install is picked up"
        );

        let found = resolve_ip_binary(&cache, &["/nonexistent/beam/ip", "/bin/sh"]).expect("found");
        assert_eq!(found, "/bin/sh");
        assert_eq!(cache.get().copied(), Some("/bin/sh"));
        // Cached: a later lookup ignores the candidate list.
        assert_eq!(
            resolve_ip_binary(&cache, &["/nonexistent/beam/other"]).expect("cached"),
            "/bin/sh"
        );
    }

    #[test]
    fn dynamic_bypass_cap_warning_is_rate_limited() {
        let now = Instant::now();
        assert!(cap_warn_due(None, now));
        assert!(!cap_warn_due(Some(now), now + Duration::from_secs(1)));
        assert!(cap_warn_due(
            Some(now),
            now + DYNAMIC_BYPASS_CAP_WARN_INTERVAL
        ));
    }

    /// One fresh drop-in directory per case under a shared temp root, so a test
    /// removes the whole tree at the end.
    fn resolved_case(root: &Path, name: &str) -> PathBuf {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).expect("resolved drop-in dir");
        dir
    }

    #[test]
    fn resolved_drop_in_reports_a_global_dns_and_wildcard_domain() {
        let root = test_dir("resolved-drop-in");
        let _ = std::fs::remove_dir_all(&root);

        let empty = resolved_case(&root, "empty");
        assert!(conflicting_resolved_drop_ins(&empty).is_empty());
        assert!(resolved_global_dns_warning(&empty).is_none());

        // The fixture name carries no product name, so a hard-coded one fails.
        let matched = resolved_case(&root, "match");
        std::fs::write(
            matched.join("20-custom-dns.conf"),
            "[Resolve]\nDNS = 127.0.0.1:5301\nDomains= ~. example.net\n",
        )
        .expect("write custom drop-in");
        let warning = resolved_global_dns_warning(&matched).expect("global drop-in warns");
        assert!(warning.contains("20-custom-dns.conf"), "{warning}");
        assert!(
            warning.starts_with("systemd-resolved global DNS drop-in "),
            "{warning}"
        );
        assert!(
            warning.ends_with(
                "sets DNS= and Domains=~., so systemd-resolved will also query it alongside the \
                 TUN per-link DNS while the tunnel runs; disable or move that drop-in and reload \
                 systemd-resolved while connected"
            ),
            "{warning}"
        );
        assert!(!warning.to_lowercase().contains("ctrld"), "{warning}");
        assert!(
            resolved_setup_warning(true, &matched).is_some(),
            "an auto-routed tunnel with a global drop-in warns"
        );
        assert!(
            resolved_setup_warning(false, &matched).is_none(),
            "the auto-route gate wins over a match"
        );

        // One key alone does not make a global conflict.
        let dns_only = resolved_case(&root, "dns-only");
        std::fs::write(dns_only.join("10-dns.conf"), "[Resolve]\nDNS=127.0.0.1\n")
            .expect("write dns-only drop-in");
        assert!(resolved_global_dns_warning(&dns_only).is_none());
        let domain_only = resolved_case(&root, "domain-only");
        std::fs::write(
            domain_only.join("10-domain.conf"),
            "[Resolve]\nDomains=~.\n",
        )
        .expect("write domain-only drop-in");
        assert!(resolved_global_dns_warning(&domain_only).is_none());

        // A later empty assignment clears both lists, as the resolver does.
        let replay = resolved_case(&root, "replay");
        std::fs::write(
            replay.join("10-a.conf"),
            "[Resolve]\nDNS=127.0.0.1\nDomains=~.\n",
        )
        .expect("write first drop-in");
        std::fs::write(replay.join("20-b.conf"), "[Resolve]\nDNS=\nDomains=\n")
            .expect("write resetting drop-in");
        assert!(resolved_global_dns_warning(&replay).is_none());

        // Comment lines and other sections do not count.
        let ignored = resolved_case(&root, "comments");
        std::fs::write(
            ignored.join("30-comments.conf"),
            "# DNS=1.1.1.1\n; Domains=~.\n[Resolve]\n#DNS=1.1.1.1\n[Other]\nDNS=1.1.1.1\n",
        )
        .expect("write commented drop-in");
        assert!(resolved_global_dns_warning(&ignored).is_none());

        // Every file name is read, including one that sorts after 99-beam.conf.
        let late = resolved_case(&root, "late");
        std::fs::write(late.join("99-beam.conf"), "[Resolve]\nDNS=10.0.0.1\n")
            .expect("write host 99-beam.conf");
        std::fs::write(
            late.join("zz-after.conf"),
            "[Resolve]\nDNS=10.0.0.2\nDomains=~.\n",
        )
        .expect("write late drop-in");
        let warning = resolved_global_dns_warning(&late).expect("late drop-in warns");
        assert!(warning.contains("zz-after.conf"), "{warning}");

        // A continuation joins with a space and ignores comments in between,
        // as systemd reads them; the wildcard arrives on the second line.
        let continued = resolved_case(&root, "continued");
        std::fs::write(
            continued.join("40-continued.conf"),
            "[Resolve]\nDomains=example.net\\\n# ignored\\\n; ignored too\n~.\nDNS=127.0.0.1\n",
        )
        .expect("write continued drop-in");
        assert!(
            resolved_global_dns_warning(&continued).is_some(),
            "a continued Domains line must be joined before the wildcard check"
        );

        // A comment ending in a backslash does not swallow the next directive.
        let comment = resolved_case(&root, "comment-backslash");
        std::fs::write(
            comment.join("50-comment.conf"),
            "[Resolve]\n# comment \\\nDNS=127.0.0.1\nDomains=~.\n",
        )
        .expect("write comment drop-in");
        assert!(
            resolved_global_dns_warning(&comment).is_some(),
            "a comment must not continue into the next directive"
        );

        // A blank line ends a continuation, so the next directive is separate.
        let blank = resolved_case(&root, "blank-line");
        std::fs::write(
            blank.join("60-blank.conf"),
            "[Resolve]\nDomains=~.\\\n\nDNS=127.0.0.1\n",
        )
        .expect("write blank-line drop-in");
        assert!(
            resolved_global_dns_warning(&blank).is_some(),
            "a blank line must end the continuation"
        );

        // Trailing spaces after the backslash make it an ordinary value, so
        // `DNS=\` is set and the following Domains line still counts.
        let spaced = resolved_case(&root, "trailing-space");
        std::fs::write(
            spaced.join("70-spaced.conf"),
            "[Resolve]\nDNS=\\   \nDomains=~.\n",
        )
        .expect("write trailing-space drop-in");
        assert!(
            resolved_global_dns_warning(&spaced).is_some(),
            "a backslash followed by spaces does not continue the line"
        );

        // A continuation at EOF keeps its value.
        let eof = resolved_case(&root, "eof-continuation");
        std::fs::write(
            eof.join("80-eof.conf"),
            "[Resolve]\nDomains=~.\nDNS=127.0.0.1\\\n",
        )
        .expect("write eof drop-in");
        assert!(
            resolved_global_dns_warning(&eof).is_some(),
            "a trailing continuation must be flushed at EOF"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn resolved_drop_in_skips_own_file_and_damaged_entries() {
        let root = test_dir("resolved-drop-in-own");
        let _ = std::fs::remove_dir_all(&root);

        // The marker makes the 99-beam.conf beside it helper-owned state.
        let own = resolved_case(&root, "own");
        std::fs::write(
            own.join("99-beam.conf"),
            "[Resolve]\nDNS=127.0.0.1\nDomains=~.\n",
        )
        .expect("write helper drop-in");
        std::fs::write(own.join("99-beam.conf.beam-own"), "").expect("write ownership marker");
        assert!(resolved_global_dns_warning(&own).is_none());

        // Without the marker the same name belongs to the host and warns.
        std::fs::remove_file(own.join("99-beam.conf.beam-own")).expect("remove marker");
        let warning = resolved_global_dns_warning(&own).expect("host-owned file warns");
        assert!(warning.contains("99-beam.conf"), "{warning}");

        // A symlink is followed, and each damaged entry is skipped.
        let mixed = resolved_case(&root, "mixed");
        std::fs::write(
            mixed.join("real.conf"),
            "[Resolve]\nDNS=127.0.0.1\nDomains=~.\n",
        )
        .expect("write link target");
        std::os::unix::fs::symlink("real.conf", mixed.join("40-link.conf"))
            .expect("write drop-in symlink");
        std::os::unix::fs::symlink("missing.conf", mixed.join("50-broken.conf"))
            .expect("write broken symlink");
        std::fs::write(
            mixed.join("60-binary.conf"),
            b"[Resolve]\nDNS=127.0.0.1\nDomains=~.\n\xff",
        )
        .expect("write non-UTF-8 drop-in");
        std::fs::write(
            mixed.join("70-large.conf"),
            format!(
                "[Resolve]\nDNS=127.0.0.1\nDomains=~.\n# {}\n",
                "x".repeat(16 * 1024)
            ),
        )
        .expect("write oversized drop-in");
        // A device node and FIFOs must be skipped, never opened as a stream.
        std::os::unix::fs::symlink("/dev/null", mixed.join("80-device.conf"))
            .expect("write device symlink");
        let fifo = mixed.join("90-fifo.conf");
        let fifo_status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("run mkfifo");
        assert!(fifo_status.success(), "mkfifo failed");
        std::os::unix::fs::symlink(&fifo, mixed.join("91-fifo-link.conf"))
            .expect("write fifo symlink");
        let warning = resolved_global_dns_warning(&mixed).expect("linked drop-in warns");
        assert!(warning.contains("40-link.conf"), "{warning}");
        for skipped in [
            "50-broken.conf",
            "60-binary.conf",
            "70-large.conf",
            "80-device.conf",
            "90-fifo.conf",
            "91-fifo-link.conf",
        ] {
            assert!(!warning.contains(skipped), "{skipped} in {warning}");
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn partial_setup_failure_rolls_back_installed_routes() {
        let dir = test_dir("partial-setup-rollback");
        let log = dir.join("ip.log");
        let state_dir = dir.join("run");
        std::fs::create_dir_all(&state_dir).expect("state dir");
        let state_path = state_dir.join("routes.state");
        // Answer the IPv4 default route only, report an empty route table, and
        // fail the second split route so `setup` returns early.
        let _fake = FakeIp::new_in(
            dir,
            &format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> \"{}\"\n\
                 case \"$1\" in -6) exit 0 ;; esac\n\
                 case \"$*\" in\n\
                   *\"route replace 128.0.0.0/1\"*) exit 1 ;;\n\
                   *\"route show default\"*) printf '%s\\n' 'default via 192.168.1.1 dev eth0' ;;\n\
                 esac\n\
                 exit 0\n",
                log.display(),
            ),
        );

        let result = LinuxRouteGuard::setup_with_state(
            "lo",
            "172.19.0.1/30",
            1500,
            true,
            vec![
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
            ],
            None,
            None,
            &["198.18.0.0/15".to_owned()],
            state_path.clone(),
        );
        assert!(result.is_err(), "a failed split route must fail setup");

        let log = read_fake_ip_log(&_fake.log_path());
        assert!(
            log.contains("link set dev lo txqueuelen 1000"),
            "setup must raise the TUN txqueuelen above the 500 default: {log}"
        );
        assert!(
            log.contains("route del 0.0.0.0/1 dev lo"),
            "installed split route survived: {log}"
        );
        assert!(
            log.contains("route del 203.0.113.10/32"),
            "first server bypass route survived: {log}"
        );
        assert!(
            log.contains("route del 198.51.100.20/32"),
            "second server bypass route survived: {log}"
        );
        assert!(
            log.contains("route replace 198.51.100.20/32"),
            "second candidate never got its own host bypass: {log}"
        );
        assert!(
            log.contains("route del 198.18.0.0/15"),
            "bypass CIDR route survived: {log}"
        );
        assert!(
            !log.contains("route del 128.0.0.0/1"),
            "removed a route that was never installed: {log}"
        );
        assert!(!state_path.exists(), "routes.state survived the rollback");
    }

    /// Builds a TUN over one end of a datagram socket pair, standing in for a
    /// real `/dev/net/tun` descriptor without root.
    fn socketpair_tun() -> (AsyncLinuxTun, std::os::unix::net::UnixDatagram) {
        use std::os::fd::IntoRawFd as _;

        let (local, peer) = std::os::unix::net::UnixDatagram::pair().expect("socketpair");
        let tun = LinuxTun::from_detached_fd(local.into_raw_fd(), "tun0").expect("detached fd");
        #[allow(deprecated)]
        let inner = AsyncFd::new(tun).expect("registered TUN");
        (
            AsyncLinuxTun {
                inner,
                mtu: 1500,
                tx_writable_timeout: TUN_TX_WRITABLE_TIMEOUT,
                vnet_hdr: false,
                rx_scratch: Vec::new(),
                rx_queue: VecDeque::new(),
                rx_queue_bytes: 0,
                tx_scratch: Vec::new(),
                gso_disabled: false,
                gso_reject_streak: 0,
            },
            peer,
        )
    }

    /// Caps the TUN end's send buffer before the queue-full test fills it, so
    /// `WouldBlock` arrives after a packet or two on any host. Without the
    /// cap, a host whose `wmem_default` is at least 16 MiB accepts the full
    /// 4096-packet filler cap without ever refusing, and the fill queues
    /// that much kernel memory before failing. The kernel doubles the
    /// request, so the effective value is checked rather than assumed.
    fn limit_send_buffer(tun: &AsyncLinuxTun) {
        use std::os::fd::AsRawFd as _;

        let fd = tun.inner.get_ref().as_raw_fd();
        beam_sys::set_udp_send_buffer(fd, 4096).expect("cap TUN send buffer");
        let effective = beam_sys::get_udp_send_buffer(fd).expect("read TUN send buffer");
        assert!(
            effective > 0 && effective <= 16_384,
            "send buffer cap did not take effect: effective {effective}"
        );
    }

    /// Fills the TUN send queue until the descriptor itself refuses with
    /// `WouldBlock` and returns how many filler packets were queued. Any
    /// other outcome (the 4096 cap, or a different error) means the queue
    /// was never demonstrably full and a writability wait would not be
    /// exercised.
    fn fill_until_would_block(tun: &AsyncLinuxTun) -> usize {
        let filler = [0_u8; 4096];
        let mut queued: usize = 0;
        let hit_would_block = loop {
            match tun.inner.get_ref().write_packet(&filler) {
                Ok(_) => {
                    queued += 1;
                    if queued >= 4096 {
                        break false;
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break true,
                Err(err) => panic!("filler write failed unexpectedly: {err}"),
            }
        };
        assert!(
            hit_would_block,
            "filler never hit WouldBlock after {queued} packets; the queue \
             was not demonstrably full"
        );
        assert!(
            queued > 0 && queued < 4096,
            "queued {queued} filler packets, expected 1..4096"
        );
        queued
    }

    /// Returns a payload larger than a default Unix-datagram send buffer, so the
    /// socket rejects it with `EMSGSIZE` instead of queueing it.
    fn oversized_packet() -> Vec<u8> {
        let wmem_default = std::fs::read_to_string("/proc/sys/net/core/wmem_default")
            .ok()
            .and_then(|text| text.trim().parse::<usize>().ok())
            .unwrap_or(212_992);
        vec![0_u8; wmem_default.saturating_mul(2).saturating_add(65_536)]
    }

    #[tokio::test]
    async fn send_batch_writes_every_packet_in_order() {
        let (mut tun, peer) = socketpair_tun();
        let packets = vec![
            b"packet-1".to_vec(),
            b"packet-2".to_vec(),
            b"packet-3".to_vec(),
        ];

        let (sent, err) = tun.send_batch(&packets).await;
        assert_eq!(sent, 3);
        assert!(err.is_none());

        let mut buf = [0_u8; 64];
        for expected in &packets {
            let n = peer.recv(&mut buf).expect("peer recv");
            assert_eq!(&buf[..n], expected.as_slice());
        }
    }

    #[tokio::test]
    async fn send_batch_waits_for_writability_when_the_queue_is_full() {
        let (mut tun, peer) = socketpair_tun();
        limit_send_buffer(&tun);
        let queued = fill_until_would_block(&tun);

        // The batch's first write hits a full queue, and this drain only frees
        // space afterwards, so the batch must park on writability rather than
        // fail. Widen the per-batch budget so the drain task's wakeup cannot
        // race the 50 ms production deadline under load.
        tun.tx_writable_timeout = Duration::from_secs(5);
        peer.set_nonblocking(true).expect("nonblocking peer");
        let peer = tokio::net::UnixDatagram::from_std(peer).expect("async peer");
        let packets = vec![b"burst-1".to_vec(), b"burst-2".to_vec()];
        let expected = packets.clone();
        let drain = tokio::spawn(async move {
            let mut buf = [0_u8; 8192];
            let mut drained = Vec::new();
            for _ in 0..queued + expected.len() {
                let n = peer.recv(&mut buf).await.expect("peer recv");
                drained.push(buf[..n].to_vec());
            }
            drained
        });

        let (sent, err) = tokio::time::timeout(Duration::from_secs(5), tun.send_batch(&packets))
            .await
            .expect("send_batch timed out waiting for writability");
        assert_eq!(sent, 2);
        assert!(err.is_none());

        let drained = tokio::time::timeout(Duration::from_secs(5), drain)
            .await
            .expect("drain task timed out")
            .expect("drain task");
        assert_eq!(&drained[queued..], packets.as_slice());
    }

    #[tokio::test]
    async fn send_batch_reports_the_failing_packet_index() {
        let (mut tun, peer) = socketpair_tun();
        let packets = vec![b"delivered".to_vec(), oversized_packet()];

        let (sent, err) = tun.send_batch(&packets).await;
        assert_eq!(sent, 1, "the first packet was written");
        let err = err.expect("the oversized packet must fail");
        // Linux uses the asm-generic `EMSGSIZE` for this rejection.
        const EMSGSIZE: i32 = 90;
        assert_eq!(err.raw_os_error(), Some(EMSGSIZE), "{err}");

        let mut buf = [0_u8; 64];
        let n = peer.recv(&mut buf).expect("peer recv");
        assert_eq!(&buf[..n], b"delivered");
    }

    #[tokio::test]
    async fn gso_reject_latch_engages_after_three_kernel_rejects() {
        let (mut tun, peer) = socketpair_tun();
        // Cap the datagram buffer far below one coalesced superpacket
        // (8 x 4000-byte payloads) but above one plain frame, so the
        // superpacket write fails EMSGSIZE while each plain retry lands.
        limit_send_buffer(&tun);
        tun.tx_writable_timeout = Duration::from_secs(5);
        peer.set_nonblocking(true).expect("nonblocking peer");
        let peer = tokio::net::UnixDatagram::from_std(peer).expect("async peer");
        // Each batch tries one GSO superpacket first, then falls back to
        // plain frames; drain exactly the plain frames of all 3 batches.
        let drain = tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            let mut lens = Vec::new();
            for _ in 0..24 {
                let n = peer.recv(&mut buf).await.expect("peer recv");
                lens.push(n);
            }
            lens
        });

        let packets: Vec<Vec<u8>> = (0..8)
            .map(|i| {
                build_tcp4(
                    1000 + i as u32 * 4000,
                    7000,
                    0x10,
                    20 + i as u16,
                    &vec![3u8; 4000],
                )
            })
            .collect();
        assert_eq!(coalesce_prefix(&packets, 0).0, 8, "one coalesceable run");
        assert!(coalesce_prefix(&packets, 0).1.is_some());

        for streak in 1..=3u32 {
            let (sent, err) = tun.send_batch_vnet(&packets).await;
            assert_eq!(sent, 8, "batch {streak}: plain retry delivers all");
            assert!(err.is_none(), "batch {streak}: {err:?}");
            assert_eq!(tun.gso_reject_streak, streak);
            assert_eq!(tun.gso_disabled, streak == 3, "latch after batch {streak}");
        }

        let lens = tokio::time::timeout(Duration::from_secs(5), drain)
            .await
            .expect("drain timed out")
            .expect("drain task");
        assert_eq!(lens.len(), 24);
        assert!(
            lens.iter().all(|&n| n == 4050),
            "plain frames only, no superpacket: {lens:?}"
        );
    }

    #[tokio::test]
    async fn send_to_stalled_tun_times_out_instead_of_hanging() {
        let (mut tun, _peer) = socketpair_tun();
        limit_send_buffer(&tun);
        let _queued = fill_until_would_block(&tun);

        // The peer never drains, so this send must surface the bounded-wait
        // error promptly instead of parking on writability forever.
        let start = Instant::now();
        let err = tun
            .send(b"stalled-packet")
            .await
            .expect_err("send to a stalled TUN must fail");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(40),
            "stalled send gave up before the 50 ms budget: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "stalled send took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn send_batch_to_stalled_tun_times_out_within_one_shared_budget() {
        let (mut tun, _peer) = socketpair_tun();
        limit_send_buffer(&tun);
        let _queued = fill_until_would_block(&tun);

        // The peer never drains. One shared batch deadline must bound the
        // whole flush to ~50 ms, not 50 ms per packet (8 x 50 ms = 400 ms).
        let packets: Vec<Vec<u8>> = (0..8).map(|_| b"stalled".to_vec()).collect();
        let start = Instant::now();
        let (sent, err) = tun.send_batch(&packets).await;
        let err = err.expect("a stalled batch must fail");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
        assert_eq!(sent, 0, "no packet fits a full queue");
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(40),
            "stalled batch gave up before the shared 50 ms budget: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(300),
            "stalled batch took {elapsed:?}; expected ~one shared 50 ms \
             budget, not one budget per packet"
        );
    }

    #[tokio::test]
    async fn expired_deadline_still_attempts_one_instant_write() {
        let expired = tokio::time::Instant::now() - Duration::from_secs(1);

        // Instantly writable: the first attempt lands even though the
        // (shared batch) deadline already passed, with no parking.
        let (tun, peer) = socketpair_tun();
        tun.write_packet_until(b"past-deadline", expired)
            .await
            .expect("first instant write past the deadline must land");
        let mut buf = [0_u8; 64];
        let n = peer.recv(&mut buf).expect("peer recv");
        assert_eq!(&buf[..n], b"past-deadline");

        // Full queue: the first attempt fails WouldBlock and the expired
        // deadline surfaces TimedOut immediately, without waiting.
        let (tun, _peer) = socketpair_tun();
        limit_send_buffer(&tun);
        let _queued = fill_until_would_block(&tun);
        let start = Instant::now();
        let err = tun
            .write_packet_until(b"stalled", expired)
            .await
            .expect_err("a full queue past the deadline must time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "expired-deadline write waited instead of failing fast: {:?}",
            start.elapsed()
        );
    }

    // ---- vnet_hdr GRO/GSO pure-logic tests (no root, no device) ----

    /// Independent test-side checksum, written separately from the
    /// production helpers so a shared bug cannot validate itself.
    fn test_sum(data: &[u8]) -> u32 {
        let mut sum = 0u32;
        for pair in data.chunks(2) {
            sum += if pair.len() == 2 {
                u16::from_be_bytes([pair[0], pair[1]]) as u32
            } else {
                (pair[0] as u32) << 8
            };
        }
        sum
    }

    fn test_fold(mut sum: u32) -> u16 {
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum as u16
    }

    fn test_ipv4_header_checksum_valid(pkt: &[u8]) -> bool {
        let ihl = (pkt[0] & 0x0f) as usize * 4;
        test_fold(test_sum(&pkt[..ihl])) == 0xffff
    }

    fn test_pseudo_placeholder(pkt: &[u8], tcp_len: usize) -> u16 {
        let is_v6 = pkt[0] >> 4 == 6;
        let mut pseudo = Vec::new();
        if is_v6 {
            pseudo.extend_from_slice(&pkt[8..40]);
            pseudo.extend_from_slice(&(tcp_len as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, 6]);
        } else {
            pseudo.extend_from_slice(&pkt[12..20]);
            pseudo.extend_from_slice(&[0, 6]);
            pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
        }
        !test_fold(test_sum(&pseudo))
    }

    fn build_tcp4(seq: u32, ack: u32, flags: u8, id: u16, payload: &[u8]) -> Vec<u8> {
        let mut pkt = vec![0u8; 40 + payload.len()];
        pkt[0] = 0x45;
        let total_len = pkt.len() as u16;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[4..6].copy_from_slice(&id.to_be_bytes());
        pkt[6] = 0x40; // DF
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
        pkt[20..22].copy_from_slice(&12345u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&80u16.to_be_bytes());
        pkt[24..28].copy_from_slice(&seq.to_be_bytes());
        pkt[28..32].copy_from_slice(&ack.to_be_bytes());
        pkt[32] = 5 << 4;
        pkt[33] = flags;
        pkt[34..36].copy_from_slice(&4096u16.to_be_bytes());
        pkt[40..].copy_from_slice(payload);
        let ip_check = {
            let value = !test_fold(test_sum(&pkt[..20]));
            if value == 0 { 0xffff } else { value }
        };
        pkt[10..12].copy_from_slice(&ip_check.to_be_bytes());
        let tcp_check = {
            let segment = &pkt[20..];
            let pseudo_len = segment.len();
            let mut pseudo = Vec::new();
            pseudo.extend_from_slice(&pkt[12..20]);
            pseudo.extend_from_slice(&[0, 6]);
            pseudo.extend_from_slice(&(pseudo_len as u16).to_be_bytes());
            let value = !test_fold(test_sum(&pseudo) + test_sum(segment));
            if value == 0 { 0xffff } else { value }
        };
        pkt[36..38].copy_from_slice(&tcp_check.to_be_bytes());
        pkt
    }

    fn build_tcp6(seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut pkt = vec![0u8; 60 + payload.len()];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        pkt[6] = 6;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        pkt[24..40].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        pkt[40..42].copy_from_slice(&12345u16.to_be_bytes());
        pkt[42..44].copy_from_slice(&443u16.to_be_bytes());
        pkt[44..48].copy_from_slice(&seq.to_be_bytes());
        pkt[48..52].copy_from_slice(&ack.to_be_bytes());
        pkt[52] = 5 << 4;
        pkt[53] = flags;
        pkt[54..56].copy_from_slice(&4096u16.to_be_bytes());
        pkt[60..].copy_from_slice(payload);
        let tcp_check = {
            let segment = &pkt[40..];
            let mut pseudo = Vec::new();
            pseudo.extend_from_slice(&pkt[8..40]);
            pseudo.extend_from_slice(&(segment.len() as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, 6]);
            let value = !test_fold(test_sum(&pseudo) + test_sum(segment));
            if value == 0 { 0xffff } else { value }
        };
        pkt[56..58].copy_from_slice(&tcp_check.to_be_bytes());
        pkt
    }

    fn build_udp4(payload: &[u8]) -> Vec<u8> {
        let mut pkt = vec![0u8; 28 + payload.len()];
        pkt[0] = 0x45;
        let total_len = pkt.len() as u16;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
        pkt[20..22].copy_from_slice(&12345u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&53u16.to_be_bytes());
        pkt[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        pkt[28..].copy_from_slice(payload);
        pkt
    }

    fn test_gro_frame(hdr: &VirtioNetHdr, packet: &[u8]) -> Vec<u8> {
        let mut frame = vec![0u8; VIRTIO_NET_HDR_LEN];
        assert!(hdr.encode(&mut frame));
        frame.extend_from_slice(packet);
        frame
    }

    #[test]
    fn gro_split_ipv4_superpacket() {
        let payload: Vec<u8> = (0..3000).map(|i| (i % 251) as u8).collect();
        let packet = build_tcp4(1000, 9000, 0x10 | 0x08 | 0x80 | 0x01, 7, &payload);
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 1000,
            ..VirtioNetHdr::default()
        };
        let segments =
            split_gro_superpacket(&hdr, &packet, MAX_RX_QUEUE_SEGMENTS, MAX_RX_QUEUE_BYTES)
                .expect("valid GRO split");
        assert_eq!(segments.len(), 3);
        let mut reassembled = Vec::new();
        for (i, seg) in segments.iter().enumerate() {
            assert_eq!(seg.len(), 1040, "segment {i} length");
            assert_eq!(u16::from_be_bytes([seg[2], seg[3]]), 1040, "total_len {i}");
            assert_eq!(u16::from_be_bytes([seg[4], seg[5]]), 7 + i as u16, "id {i}");
            assert!(test_ipv4_header_checksum_valid(seg), "ip cksum {i}");
            // TCP checksum is cleared, not recomputed: `beam-tun` never
            // verifies inbound checksums.
            assert_eq!(&seg[36..38], &[0, 0], "tcp cksum cleared {i}");
            assert_eq!(
                u32::from_be_bytes(seg[24..28].try_into().unwrap()),
                1000 + 1000 * i as u32,
                "seq {i}"
            );
            let flags = seg[33];
            assert_eq!(flags & 0x80 != 0, i == 0, "CWR only on first: {i}");
            assert_eq!(
                flags & 0x09,
                if i == 2 { 0x09 } else { 0 },
                "FIN/PSH only on last: {i}"
            );
            reassembled.extend_from_slice(&seg[40..]);
        }
        assert_eq!(reassembled, payload);
    }

    #[test]
    fn gro_split_ipv6_superpacket() {
        let payload: Vec<u8> = (0..2500).map(|i| (i % 241) as u8).collect();
        let packet = build_tcp6(5000, 7000, 0x10 | 0x08 | 0x80, &payload);
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV6,
            hdr_len: 60,
            gso_size: 1000,
            ..VirtioNetHdr::default()
        };
        let segments =
            split_gro_superpacket(&hdr, &packet, MAX_RX_QUEUE_SEGMENTS, MAX_RX_QUEUE_BYTES)
                .expect("valid GRO split");
        assert_eq!(segments.len(), 3);
        let mut reassembled = Vec::new();
        let expected_lens = [1060usize, 1060, 560];
        for (i, seg) in segments.iter().enumerate() {
            assert_eq!(seg.len(), expected_lens[i], "segment {i} length");
            assert_eq!(
                u16::from_be_bytes([seg[4], seg[5]]) as usize,
                seg.len() - 40,
                "payload_len {i}"
            );
            assert_eq!(&seg[56..58], &[0, 0], "tcp cksum cleared {i}");
            assert_eq!(
                u32::from_be_bytes(seg[44..48].try_into().unwrap()),
                5000 + 1000 * i as u32,
                "seq {i}"
            );
            let flags = seg[53];
            assert_eq!(flags & 0x80 != 0, i == 0, "CWR only on first: {i}");
            assert_eq!(flags & 0x08 != 0, i == 2, "PSH only on last: {i}");
            reassembled.extend_from_slice(&seg[60..]);
        }
        assert_eq!(reassembled, payload);
    }

    #[test]
    fn gro_split_rejects_malformed_without_panic() {
        let payload = vec![7u8; 3000];
        let packet4 = build_tcp4(1000, 9000, 0x10, 7, &payload);
        let packet6 = build_tcp6(5000, 7000, 0x10, &payload);
        let base = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 1000,
            ..VirtioNetHdr::default()
        };
        assert_eq!(
            split_gro_superpacket(&base, &[], MAX_RX_QUEUE_SEGMENTS, MAX_RX_QUEUE_BYTES),
            None
        );
        assert_eq!(
            split_gro_superpacket(
                &base,
                &packet4[..30],
                MAX_RX_QUEUE_SEGMENTS,
                MAX_RX_QUEUE_BYTES
            ),
            None
        );
        assert_eq!(
            split_gro_superpacket(
                &VirtioNetHdr {
                    gso_size: 0,
                    ..base
                },
                &packet4,
                MAX_RX_QUEUE_SEGMENTS,
                MAX_RX_QUEUE_BYTES
            ),
            None
        );
        assert_eq!(
            split_gro_superpacket(
                &VirtioNetHdr {
                    gso_type: VIRTIO_NET_HDR_GSO_NONE,
                    ..base
                },
                &packet4,
                MAX_RX_QUEUE_SEGMENTS,
                MAX_RX_QUEUE_BYTES
            ),
            None
        );
        assert_eq!(
            split_gro_superpacket(
                &VirtioNetHdr {
                    gso_size: 1,
                    ..base
                },
                &packet4,
                MAX_RX_QUEUE_SEGMENTS,
                MAX_RX_QUEUE_BYTES
            ),
            None,
            "segment-count bound"
        );
        assert_eq!(
            split_gro_superpacket(&base, &packet6, MAX_RX_QUEUE_SEGMENTS, MAX_RX_QUEUE_BYTES),
            None,
            "family mismatch"
        );
        let mut corrupt = packet4.clone();
        corrupt[3] = corrupt[3].wrapping_add(1);
        assert_eq!(
            split_gro_superpacket(&base, &corrupt, MAX_RX_QUEUE_SEGMENTS, MAX_RX_QUEUE_BYTES),
            None,
            "length mismatch"
        );
    }

    #[test]
    fn gro_split_accepts_ecn_and_respects_queue_budget() {
        let payload = vec![9u8; 2500];
        let packet = build_tcp4(1000, 9000, 0x10 | 0x08 | 0x01, 7, &payload);
        // ECN-marked superpacket (`0x81`) splits like a plain TCPV4 one.
        let ecn_hdr = VirtioNetHdr {
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4 | VIRTIO_NET_HDR_GSO_ECN,
            gso_size: 1000,
            ..VirtioNetHdr::default()
        };
        let segments =
            split_gro_superpacket(&ecn_hdr, &packet, MAX_RX_QUEUE_SEGMENTS, MAX_RX_QUEUE_BYTES)
                .expect("ECN superpacket splits");
        assert_eq!(segments.len(), 3);
        // Segment budget truncates before allocating the tail; FIN/PSH stay
        // on the true last segment, so truncated segments carry neither.
        let capped =
            split_gro_superpacket(&ecn_hdr, &packet, 2, usize::MAX).expect("budget-capped split");
        assert_eq!(capped.len(), 2);
        assert_eq!(capped[1][33] & (TCP_FLAG_FIN | TCP_FLAG_PSH), 0);
        // Byte budget fits exactly one 1040-byte segment.
        let by_bytes = split_gro_superpacket(&ecn_hdr, &packet, MAX_RX_QUEUE_SEGMENTS, 1040)
            .expect("byte-capped split");
        assert_eq!(by_bytes.len(), 1);
        // No queue room at all: an empty split, no allocation beyond the vec.
        let none = split_gro_superpacket(&ecn_hdr, &packet, 0, 0).expect("empty split");
        assert!(none.is_empty());
    }

    #[test]
    fn gso_write_fallback_matches_only_unsupported_errnos() {
        for errno in [ERRNO_EINVAL, ERRNO_EMSGSIZE, ERRNO_EOPNOTSUPP] {
            let err = io::Error::from_raw_os_error(errno);
            assert!(gso_write_fallback(&err), "errno {errno} must fall back");
        }
        for errno in [11, 32, 110] {
            // EAGAIN, EPIPE, ETIMEDOUT: never a plain-retry signal.
            let err = io::Error::from_raw_os_error(errno);
            assert!(
                !gso_write_fallback(&err),
                "errno {errno} must not fall back"
            );
        }
        assert!(!gso_write_fallback(&io::Error::new(
            io::ErrorKind::TimedOut,
            "x"
        )));
    }

    #[test]
    fn gso_coalesces_contiguous_ipv4_run() {
        let packets = vec![
            build_tcp4(500, 7000, 0x10, 10, &[1u8; 100]),
            build_tcp4(600, 7000, 0x10 | 0x08, 11, &[2u8; 100]),
            build_tcp4(700, 7000, 0x10 | 0x08 | 0x01, 12, &[3u8; 50]),
        ];
        let (run, info) = coalesce_prefix(&packets, 0);
        assert_eq!(run, 3);
        let info = info.expect("coalesceable run");
        assert_eq!(info.mss, 100);
        assert_eq!(info.total_payload, 250);
        let mut frame = Vec::new();
        build_gso_frame_into(&packets, &info, &mut frame).expect("build GSO frame");
        let hdr = VirtioNetHdr::decode(&frame).expect("decode frame header");
        assert_eq!(hdr.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
        assert_eq!(hdr.gso_type, VIRTIO_NET_HDR_GSO_TCPV4);
        assert_eq!(hdr.hdr_len, 40);
        assert_eq!(hdr.gso_size, 100);
        assert_eq!(hdr.csum_start, 20);
        assert_eq!(hdr.csum_offset, 16);
        assert_eq!(frame.len(), 10 + 40 + 250);
        let ip = &frame[VIRTIO_NET_HDR_LEN..];
        assert_eq!(u16::from_be_bytes([ip[2], ip[3]]), 290);
        assert!(test_ipv4_header_checksum_valid(ip));
        assert_eq!(
            u16::from_be_bytes([ip[36], ip[37]]),
            test_pseudo_placeholder(ip, 20 + 250),
            "pseudo-header placeholder"
        );
        assert_eq!(u32::from_be_bytes(ip[24..28].try_into().unwrap()), 500);
        // The template must carry the last segment's FIN|PSH so the kernel
        // stamps them on the final segment instead of dropping them.
        assert_eq!(
            ip[33] & (TCP_FLAG_FIN | TCP_FLAG_PSH),
            TCP_FLAG_FIN | TCP_FLAG_PSH,
            "template flags carry FIN|PSH"
        );
        let mut expected_payload = vec![1u8; 100];
        expected_payload.extend_from_slice(&[2u8; 100]);
        expected_payload.extend_from_slice(&[3u8; 50]);
        assert_eq!(&ip[40..], expected_payload.as_slice());
    }

    #[test]
    fn gso_coalesces_contiguous_ipv6_run() {
        let packets = vec![
            build_tcp6(500, 7000, 0x10, &[4u8; 80]),
            build_tcp6(580, 7000, 0x10 | 0x08, &[5u8; 80]),
        ];
        let (_, info) = coalesce_prefix(&packets, 0);
        let info = info.expect("coalesceable run");
        let mut frame = Vec::new();
        build_gso_frame_into(&packets, &info, &mut frame).expect("build GSO frame");
        let hdr = VirtioNetHdr::decode(&frame).expect("decode frame header");
        assert_eq!(hdr.gso_type, VIRTIO_NET_HDR_GSO_TCPV6);
        assert_eq!(hdr.csum_start, 40);
        assert_eq!(hdr.csum_offset, 16);
        assert_eq!(hdr.gso_size, 80);
        assert_eq!(hdr.hdr_len, 60);
        let ip = &frame[VIRTIO_NET_HDR_LEN..];
        assert_eq!(u16::from_be_bytes([ip[4], ip[5]]), 180);
        assert_eq!(
            u16::from_be_bytes([ip[56], ip[57]]),
            test_pseudo_placeholder(ip, 20 + 160)
        );
    }

    #[test]
    fn gso_rejects_non_coalesceable_runs() {
        let ack = 0x10u8;
        // Sequence gap.
        let gap = vec![
            build_tcp4(500, 7000, ack, 10, &[1u8; 100]),
            build_tcp4(601, 7000, ack, 11, &[2u8; 100]),
        ];
        assert!(coalesce_prefix(&gap, 0).1.is_none(), "seq gap");
        // Different flow (destination port byte mutated; parse realigns).
        let mut other_flow = build_tcp4(600, 7000, ack, 11, &[2u8; 100]);
        other_flow[23] = 81;
        let flow = vec![build_tcp4(500, 7000, ack, 10, &[1u8; 100]), other_flow];
        assert!(coalesce_prefix(&flow, 0).1.is_none(), "different flow");
        // Different ACK number.
        let ack_diff = vec![
            build_tcp4(500, 7000, ack, 10, &[1u8; 100]),
            build_tcp4(600, 7001, ack, 11, &[2u8; 100]),
        ];
        assert!(coalesce_prefix(&ack_diff, 0).1.is_none(), "ack differs");
        // SYN and RST segments never coalesce.
        let syn = vec![
            build_tcp4(500, 7000, ack, 10, &[1u8; 100]),
            build_tcp4(600, 7000, ack | 0x02, 11, &[2u8; 100]),
        ];
        assert!(coalesce_prefix(&syn, 0).1.is_none(), "SYN");
        let rst_first = vec![
            build_tcp4(500, 7000, ack | 0x04, 10, &[1u8; 100]),
            build_tcp4(600, 7000, ack, 11, &[2u8; 100]),
        ];
        assert!(coalesce_prefix(&rst_first, 0).1.is_none(), "RST first");
        // UDP is never a TCP GSO candidate.
        let udp = vec![build_udp4(&[9u8; 40]), build_udp4(&[9u8; 40])];
        assert!(coalesce_prefix(&udp, 0).1.is_none(), "UDP");
        // Second segment larger than the MSS the first established.
        let widening = vec![
            build_tcp4(500, 7000, ack, 10, &[1u8; 90]),
            build_tcp4(590, 7000, ack, 11, &[2u8; 100]),
        ];
        assert!(coalesce_prefix(&widening, 0).1.is_none(), "larger than mss");
        // FIN on the first segment leaves nothing to append after it.
        let fin_first = vec![
            build_tcp4(500, 7000, ack | 0x01, 10, &[1u8; 100]),
            build_tcp4(600, 7000, ack, 11, &[2u8; 100]),
        ];
        assert!(coalesce_prefix(&fin_first, 0).1.is_none(), "FIN first");
        // URG and ECE segments never coalesce (first or later).
        let urg_first = vec![
            build_tcp4(500, 7000, ack | TCP_FLAG_URG, 10, &[1u8; 100]),
            build_tcp4(600, 7000, ack, 11, &[2u8; 100]),
        ];
        assert!(coalesce_prefix(&urg_first, 0).1.is_none(), "URG first");
        let ece_second = vec![
            build_tcp4(500, 7000, ack, 10, &[1u8; 100]),
            build_tcp4(600, 7000, ack | TCP_FLAG_ECE, 11, &[2u8; 100]),
        ];
        assert!(coalesce_prefix(&ece_second, 0).1.is_none(), "ECE second");
        let urg_second = vec![
            build_tcp4(500, 7000, ack, 10, &[1u8; 100]),
            build_tcp4(600, 7000, ack | TCP_FLAG_URG, 11, &[2u8; 100]),
        ];
        assert!(coalesce_prefix(&urg_second, 0).1.is_none(), "URG second");
        // Empty payload first segment.
        let empty = vec![
            build_tcp4(500, 7000, ack, 10, &[]),
            build_tcp4(500, 7000, ack, 11, &[2u8; 100]),
        ];
        assert!(coalesce_prefix(&empty, 0).1.is_none(), "empty payload");
    }

    #[tokio::test]
    async fn vnet_recv_strips_plain_header_and_splits_gro() {
        let (mut tun, peer) = socketpair_tun();
        tun.vnet_hdr = true;
        let mut buf = [0u8; 4096];

        // Plain passthrough: GSO_NONE prefix stripped, packet delivered.
        let plain = build_tcp4(1, 2, 0x10, 3, b"hello");
        let mut frame = Vec::new();
        build_plain_frame_into(&plain, &mut frame);
        peer.send(&frame).expect("peer send plain");
        let n = tun.recv(&mut buf).await.expect("recv plain");
        assert_eq!(&buf[..n], plain.as_slice());

        // GRO superpacket: recv yields segment one, try_recv the rest with
        // zero extra device reads.
        let payload: Vec<u8> = (0..2500).map(|i| (i % 251) as u8).collect();
        let packet = build_tcp4(1000, 7000, 0x10 | 0x08 | 0x80, 7, &payload);
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 1000,
            ..VirtioNetHdr::default()
        };
        let expected =
            split_gro_superpacket(&hdr, &packet, MAX_RX_QUEUE_SEGMENTS, MAX_RX_QUEUE_BYTES)
                .expect("split");
        peer.send(&test_gro_frame(&hdr, &packet))
            .expect("peer send gro");
        let n = tun.recv(&mut buf).await.expect("recv gro first");
        assert_eq!(&buf[..n], expected[0].as_slice());
        for segment in &expected[1..] {
            let n = tun
                .try_recv_into(&mut buf)
                .expect("try_recv gro")
                .expect("queued gro segment");
            assert_eq!(&buf[..n], segment.as_slice());
        }
        assert_eq!(tun.try_recv_into(&mut buf).expect("drained"), None);
    }

    #[tokio::test]
    async fn vnet_recv_drops_oversize_segment_instead_of_erroring() {
        let (mut tun, peer) = socketpair_tun();
        tun.vnet_hdr = true;
        let payload = vec![3u8; 2500];
        let packet = build_tcp4(1000, 7000, 0x10, 7, &payload);
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 1000,
            ..VirtioNetHdr::default()
        };
        peer.send(&test_gro_frame(&hdr, &packet))
            .expect("peer send gro");
        // Queue a valid packet right behind the oversize GRO datagram: the
        // same `try_recv` call must skip the oversize segments and deliver
        // this packet instead of reporting `WouldBlock` (`None`).
        let plain = build_tcp4(1, 2, 0x10, 3, b"alive");
        let mut frame = Vec::new();
        build_plain_frame_into(&plain, &mut frame);
        peer.send(&frame).expect("peer send plain");
        let mut small = [0u8; 512];
        // 1040-byte segments do not fit; they are dropped, not an error,
        // and the next valid packet arrives in this same call.
        let n = tun
            .try_recv_into(&mut small)
            .expect("no error")
            .expect("next valid packet in same try_recv");
        assert_eq!(&small[..n], plain.as_slice());
        assert_eq!(tun.try_recv_into(&mut small).expect("drained"), None);
    }

    #[tokio::test]
    async fn vnet_send_batch_coalesces_run_and_prefixes_plain() {
        let (mut tun, peer) = socketpair_tun();
        assert!(!tun.tx_gso(), "plain device reports no TX GSO");
        tun.vnet_hdr = true;
        assert!(tun.tx_gso(), "vnet_hdr device reports TX GSO");
        let packets = vec![
            build_tcp4(500, 7000, 0x10, 10, &[1u8; 100]),
            build_tcp4(600, 7000, 0x10, 11, &[2u8; 100]),
            build_udp4(&[9u8; 20]),
        ];
        let (sent, err) = tun.send_batch(&packets).await;
        assert_eq!(sent, 3);
        assert!(err.is_none());
        let mut buf = [0u8; 8192];
        let n = peer.recv(&mut buf).expect("peer recv gso");
        let hdr = VirtioNetHdr::decode(&buf[..n]).expect("gso header");
        assert_eq!(hdr.gso_type, VIRTIO_NET_HDR_GSO_TCPV4);
        assert_eq!(hdr.gso_size, 100);
        assert_eq!(n, 10 + 40 + 200, "one superpacket datagram");
        let n = peer.recv(&mut buf).expect("peer recv plain");
        let hdr = VirtioNetHdr::decode(&buf[..n]).expect("plain header");
        assert_eq!(hdr.gso_type, VIRTIO_NET_HDR_GSO_NONE);
        assert_eq!(&buf[10..n], packets[2].as_slice());
    }
}
