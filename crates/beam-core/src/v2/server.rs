//! Beam v2 TCP + TLS 1.3 server connection handler.
//!
//! Connections are upgraded with TLS 1.3, authenticated with one
//! [`Frame::AuthHello`], then run a bounded channel loop. All outbound frames
//! share bounded single-writer `mpsc` channels so a slow peer cannot cause
//! unbounded memory use. Unauthenticated and replayed peers close silently.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io::IoSlice;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(windows)]
use std::os::windows::io::AsRawSocket;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, split};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::sync::{Notify, Semaphore, mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::address::is_private_egress_ip;
use crate::v2::auth::{AuthResult, IdentityStore, ReplayCache};
use crate::v2::direct::HugeTargetTable;
use crate::v2::frame::{
    AuthCode, ChannelKind, CloseCode, Frame, MAX_TLS_ALIGNED_STREAM_PAYLOAD, TargetAddr,
    encode_frame_prefixed_vectored, read_frame_max, read_frame_with_buf, write_frame,
};
use crate::v2::keepalive::DEFAULT_MAX_CONSECUTIVE_HIGH;
use crate::v2::mux::{UdpClass, UdpPriorityTracker};
use crate::v2::{MAX_FRAME_PAYLOAD, MAX_REPLAY_ENTRIES, PROTOCOL_VERSION, REPLAY_WINDOW_SECS};

/// Tight upper bound for pre-auth `AuthHello` frames.
const MAX_AUTH_FRAME_LEN: usize = 128;

/// Bounded capacity of the low-priority outbound `StreamData` channel.
///
/// 4 × 16 KiB = 64 KiB buffered per connection keeps peak multi-flow RSS lower
/// while still filling 64 KiB TLS write batches.
const OUTBOUND_CAPACITY: usize = 4;
/// Bounded capacity of the dedicated control outbound lane (`Pong`,
/// `StreamClose`, rejections) so control frames never wait behind UDP replies.
const CONTROL_OUTBOUND_CAPACITY: usize = 16;
/// Maximum queued UDP reply frames across both UDP classes; the bounded UDP
/// lanes drop replies above it.
const UDP_QUEUE_LIMIT: usize = 56;
/// Priority UDP reply slots within [`UDP_QUEUE_LIMIT`].
const UDP_PRIORITY_QUEUE_LIMIT: usize = 24;
/// Bulk UDP reply slots within [`UDP_QUEUE_LIMIT`].
const UDP_BULK_QUEUE_LIMIT: usize = UDP_QUEUE_LIMIT - UDP_PRIORITY_QUEUE_LIMIT;
/// Maximum demux control frames waiting while the control lane is full.
const CONTROL_OFFLOAD_CAPACITY: usize = 64;
/// Maximum datagrams held for one UDP stream while its initial bind runs off-loop.
const UDP_PENDING_BIND_CAPACITY: usize = 8;
/// Maximum number of already-queued frames coalesced into one TLS write+flush on `Bulk`.
const MAX_WRITE_BATCH: usize = 4;
/// Smaller write batch on `Control` so `Pong`/`UdpDatagram` wait at most ~32 KiB behind TCP.
const CONTROL_WRITE_BATCH: usize = 2;
/// Bounded capacity of each per-stream target-writer channel (32 × 16 KiB = 512 KiB).
const STREAM_WRITE_CAPACITY: usize = 32;
/// Bounded per-stream overflow queue depth when the target writer queue is full.
const STREAM_OVERFLOW_CAPACITY: usize = 256;
/// Maximum bytes buffered in one stream's overflow queue.
const STREAM_OVERFLOW_MAX_BYTES: usize = 4 * 1024 * 1024;
/// Maximum bytes buffered across all streams of one connection's overflow queues.
const CONNECTION_OVERFLOW_MAX_BYTES: usize = 4 * 1024 * 1024;
/// Maximum queued target data frames coalesced into one target write.
const MAX_STREAM_WRITE_FRAMES: usize = 8;
/// Maximum bytes coalesced into one target write.
const MAX_STREAM_WRITE_BYTES: usize = 64 * 1024;
/// Maximum interval between idle deadline refreshes so large timeouts stay accurate.
const MAX_IDLE_RESET_INTERVAL: Duration = Duration::from_secs(1);
/// Maximum resolved addresses tried for one target.
const MAX_RESOLVED_ADDRS: usize = 8;

/// Default per-user cap for dedicated `Direct` connections.
pub const DEFAULT_MAX_DIRECT_PER_USER: usize = 64;
/// Hard upper bound for [`V2ServerConfig::max_direct_per_user`].
pub const MAX_DIRECT_PER_USER: usize = 512;
/// Default global cap for active UDP streams across one server config.
pub const DEFAULT_MAX_UDP_STREAMS_GLOBAL: usize = 256;
/// Hard upper bound for [`V2ServerConfig::max_udp_streams_global`].
pub const MAX_UDP_STREAMS_GLOBAL: usize = 2048;
/// Default per-user cap for active UDP streams.
pub const DEFAULT_MAX_UDP_STREAMS_PER_USER: usize = 128;
/// Hard upper bound for [`V2ServerConfig::max_udp_streams_per_user`].
pub const MAX_UDP_STREAMS_PER_USER: usize = 512;
/// Default shared byte budget for UDP receive buffers and pending datagrams.
pub const DEFAULT_UDP_RECEIVE_BUFFER_BYTES: usize = 8 * 1024 * 1024;
/// Hard upper bound for [`V2ServerConfig::max_udp_receive_buffer_bytes`].
pub const MAX_UDP_RECEIVE_BUFFER_BYTES: usize = 64 * 1024 * 1024;
/// Default global cap for active TCP streams across one server config.
pub const DEFAULT_MAX_TCP_STREAMS_GLOBAL: usize = 1024;
/// Hard upper bound for [`V2ServerConfig::max_tcp_streams_global`].
pub const MAX_TCP_STREAMS_GLOBAL: usize = 4096;
/// Default per-user cap for active TCP streams.
pub const DEFAULT_MAX_TCP_STREAMS_PER_USER: usize = 512;
/// Hard upper bound for [`V2ServerConfig::max_tcp_streams_per_user`].
pub const MAX_TCP_STREAMS_PER_USER: usize = 2048;
/// Default global cap for concurrent target TCP dials.
pub const DEFAULT_MAX_TCP_DIALS_GLOBAL: usize = 256;
/// Hard upper bound for [`V2ServerConfig::max_tcp_dials_global`].
pub const MAX_TCP_DIALS_GLOBAL: usize = 1024;
/// Default per-user cap for concurrent target TCP dials.
pub const DEFAULT_MAX_TCP_DIALS_PER_USER: usize = 128;
/// Hard upper bound for [`V2ServerConfig::max_tcp_dials_per_user`].
pub const MAX_TCP_DIALS_PER_USER: usize = 256;

const DEFAULT_MAX_STREAMS_PER_CONN: usize = 128;
/// Hard upper bound for [`V2ServerConfig::max_streams_per_conn`].
pub const MAX_STREAMS_PER_CONN: usize = 512;
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(180);
const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// Idle deadline for per-stream UDP reply sockets so stale flows are reclaimed.
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Per-stream cache TTL for resolved UDP domain destinations.
const UDP_TARGET_CACHE_TTL: Duration = Duration::from_secs(30);
/// Maximum concurrent off-loop UDP DNS-resolution or WouldBlock send tasks per connection.
const MAX_IN_FLIGHT_UDP_OPS: usize = 16;
/// Maximum cached UDP destinations per stream.
const UDP_TARGET_CACHE_MAX: usize = 16;
/// Bounded wait when forwarding client TCP upload data to a temporarily full target queue.
const STREAM_SEND_TIMEOUT: Duration = Duration::from_secs(10);
/// Bounded wait to enqueue a critical control frame (`Pong`, `StreamClose`).
const CONTROL_SEND_TIMEOUT: Duration = STREAM_SEND_TIMEOUT;
/// Maximum time to flush queued outbound frames and TLS close_notify on exit.
const WRITER_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Minimum TCP stream idle timeout for well-known mobile push destinations
/// (4 hours).
const PUSH_PORT_MIN_IDLE_TIMEOUT: Duration = Duration::from_millis(14_400_000);

/// Destination TCP keepalive tuning.
const TARGET_TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(30);
const TARGET_TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
const TARGET_TCP_KEEPALIVE_COUNT: u32 = 4;
const TARGET_TCP_USER_TIMEOUT: Duration = Duration::from_secs(60);

#[cfg(any(target_os = "linux", target_os = "android"))]
static TARGET_MAXSEG_WARNED: AtomicBool = AtomicBool::new(false);
static TARGET_NODELAY_WARNED: AtomicBool = AtomicBool::new(false);
#[cfg(any(target_os = "linux", target_os = "android"))]
static TARGET_QUICKACK_WARNED: AtomicBool = AtomicBool::new(false);
static TARGET_KEEPALIVE_WARNED: AtomicBool = AtomicBool::new(false);
static TARGET_KEEPCNT_WARNED: AtomicBool = AtomicBool::new(false);
static TARGET_USER_TIMEOUT_WARNED: AtomicBool = AtomicBool::new(false);

fn warn_target_option_once(warned: &AtomicBool, error: &std::io::Error, option: &'static str) {
    if warned.swap(true, Ordering::Relaxed) {
        tracing::debug!(%error, option, "could not apply a destination socket option");
    } else {
        tracing::warn!(
            %error,
            option,
            "could not apply a destination socket option; relay tuning is degraded"
        );
    }
}

/// Default idle time before probing an idle push-port target socket.
const PUSH_KEEPALIVE_DEFAULT_IDLE_SECS: u64 = 180;

/// Interval between push-port keepalive probes.
const PUSH_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);

/// Unanswered push-port keepalive probes before the kernel drops the socket.
const PUSH_KEEPALIVE_COUNT: u32 = 3;

/// Environment override for the push-port keepalive idle time, in seconds.
///
/// `0` disables keepalive. Other values clamp to `60..=3600`; unset or
/// unparsable values use the default.
const PUSH_KEEPALIVE_IDLE_ENV: &str = "BEAM_PUSH_KEEPALIVE_IDLE_SECS";

/// Whether `port` is a well-known mobile push destination.
const fn is_push_port(port: u16) -> bool {
    matches!(port, 5222 | 5223 | 5228..=5230 | 8883 | 1883)
}

/// TCP stream idle timeout for `port`: push ports get a 4-hour floor.
pub(crate) fn tcp_stream_idle_timeout_for_port(configured: Duration, port: u16) -> Duration {
    if is_push_port(port) {
        configured.max(PUSH_PORT_MIN_IDLE_TIMEOUT)
    } else {
        configured
    }
}

/// Parses [`PUSH_KEEPALIVE_IDLE_ENV`]: `None` disables keepalive, `Some`
/// carries the clamped idle duration.
fn parse_push_keepalive_idle_secs(raw: Option<&str>) -> Option<Duration> {
    let Some(raw) = raw else {
        return Some(Duration::from_secs(PUSH_KEEPALIVE_DEFAULT_IDLE_SECS));
    };
    match raw.trim().parse::<u64>() {
        Ok(0) => None,
        Ok(secs) => Some(Duration::from_secs(secs.clamp(60, 3600))),
        Err(_) => Some(Duration::from_secs(PUSH_KEEPALIVE_DEFAULT_IDLE_SECS)),
    }
}

/// `TCP_USER_TIMEOUT` needed for the configured keepalive probes to all run.
fn push_keepalive_user_timeout(idle: Duration) -> Duration {
    idle.saturating_add(
        PUSH_KEEPALIVE_INTERVAL.saturating_mul(PUSH_KEEPALIVE_COUNT.saturating_sub(1)),
    )
}

static PUSH_KEEPALIVE_WARNED: AtomicBool = AtomicBool::new(false);

fn warn_push_keepalive_once(error: &std::io::Error) {
    if PUSH_KEEPALIVE_WARNED.swap(true, Ordering::Relaxed) {
        tracing::debug!(%error, "could not apply push-port TCP keepalive");
    } else {
        tracing::warn!(
            %error,
            "could not apply push-port TCP keepalive; push sockets rely on the idle floor alone"
        );
    }
}

#[cfg(unix)]
type KeepaliveHandle = std::os::fd::RawFd;
#[cfg(windows)]
type KeepaliveHandle = std::os::windows::io::RawSocket;

fn tcp_stream_handle(socket: &TcpStream) -> KeepaliveHandle {
    #[cfg(unix)]
    {
        socket.as_raw_fd()
    }
    #[cfg(windows)]
    {
        socket.as_raw_socket()
    }
}

/// Applies the destination socket tuning to a connected target.
fn apply_target_destination_tuning(stream: &TcpStream) {
    if let Err(error) = stream.set_nodelay(true) {
        warn_target_option_once(&TARGET_NODELAY_WARNED, &error, "TCP_NODELAY");
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Err(error) = beam_sys::socket::set_tcp_quickack(stream.as_raw_fd(), true) {
        warn_target_option_once(&TARGET_QUICKACK_WARNED, &error, "TCP_QUICKACK");
    }
    let handle = tcp_stream_handle(stream);
    if let Err(error) = beam_sys::set_tcp_keepcnt(handle, TARGET_TCP_KEEPALIVE_COUNT) {
        warn_target_option_once(&TARGET_KEEPCNT_WARNED, &error, "TCP_KEEPCNT");
    }
    if let Err(error) = beam_sys::set_tcp_keepalive(
        handle,
        TARGET_TCP_KEEPALIVE_IDLE,
        TARGET_TCP_KEEPALIVE_INTERVAL,
    ) {
        warn_target_option_once(&TARGET_KEEPALIVE_WARNED, &error, "TCP keepalive");
    }
    if let Err(error) = beam_sys::set_tcp_user_timeout(handle, TARGET_TCP_USER_TIMEOUT) {
        warn_target_option_once(&TARGET_USER_TIMEOUT_WARNED, &error, "TCP_USER_TIMEOUT");
    }
}

/// Applies the push-port keepalive settings to a dialed target socket.
pub(crate) fn apply_push_keepalive(socket: &TcpStream, port: u16) {
    if !is_push_port(port) {
        return;
    }
    let Some(idle) =
        parse_push_keepalive_idle_secs(std::env::var(PUSH_KEEPALIVE_IDLE_ENV).ok().as_deref())
    else {
        return;
    };
    enable_push_keepalive(tcp_stream_handle(socket), idle);
}

fn enable_push_keepalive(handle: KeepaliveHandle, idle: Duration) {
    let keepalive_enabled = match beam_sys::set_tcp_keepalive(handle, idle, PUSH_KEEPALIVE_INTERVAL)
    {
        Ok(()) => true,
        Err(error) => {
            warn_push_keepalive_once(&error);
            false
        }
    };
    if let Err(error) = beam_sys::set_tcp_keepcnt(handle, PUSH_KEEPALIVE_COUNT) {
        warn_push_keepalive_once(&error);
    }
    // Only widen the socket's user timeout once keepalive is actually enabled.
    if keepalive_enabled
        && let Err(error) =
            beam_sys::set_tcp_user_timeout(handle, push_keepalive_user_timeout(idle))
    {
        warn_push_keepalive_once(&error);
    }
}

/// Server configuration for Beam v2 TCP + TLS 1.3 connections.
pub struct V2ServerConfig {
    /// TLS 1.3 server configuration.
    pub tls: Arc<rustls::ServerConfig>,
    /// Configured client identities.
    pub identities: Arc<IdentityStore>,
    /// Shared replay cache for accepted handshake nonces.
    pub replay: Arc<ReplayCache>,
    /// Whether outbound TCP/UDP may use non-global addresses (default false).
    pub allow_private_egress: bool,
    /// Whether Linux Direct connections may upgrade to kTLS (default true).
    pub ktls: bool,
    /// Deadline for TLS accept and the authentication frame exchange.
    pub handshake_timeout: Duration,
    /// Inactivity deadline for the authenticated channel loop.
    pub idle_timeout: Duration,
    /// Deadline for target resolution, TCP connect, and UDP sends.
    pub dial_timeout: Duration,
    /// Maximum concurrently tracked TCP and UDP streams per connection.
    pub max_streams_per_conn: usize,
    /// Maximum concurrent dedicated `Direct` connections per identity.
    pub max_direct_per_user: usize,
    /// Maximum active UDP streams across one server config.
    pub max_udp_streams_global: usize,
    /// Maximum active UDP streams per identity.
    pub max_udp_streams_per_user: usize,
    /// Shared byte budget for UDP pending-bind datagrams and reply buffers.
    pub max_udp_receive_buffer_bytes: usize,
    /// Maximum active TCP streams across one server config.
    pub max_tcp_streams_global: usize,
    /// Maximum active TCP streams per identity.
    pub max_tcp_streams_per_user: usize,
    /// Maximum concurrent target TCP dials across one server config.
    pub max_tcp_dials_global: usize,
    /// Maximum concurrent target TCP dials per identity.
    pub max_tcp_dials_per_user: usize,
    direct_limiter: Arc<DirectUserLimiter>,
    udp_limiter: Arc<StreamLimiter>,
    tcp_active_limiter: Arc<StreamLimiter>,
    tcp_dial_limiter: Arc<StreamLimiter>,
    udp_receive_budget: Arc<UdpReceiveBudget>,
    direct_splice_limiter: Option<Arc<Semaphore>>,
    direct_splice_pipe_size: usize,
    /// Bounded temporary huge-target marks from Direct kTLS caps.
    pub(crate) huge_targets: HugeTargetTable,
    /// Test-only override allowing one loopback destination for UDP flows.
    #[cfg(test)]
    allowed_private_udp_target: Option<Ipv4Addr>,
}

impl V2ServerConfig {
    /// Builds a fail-closed configuration with a fresh shared replay cache.
    pub fn new(tls: Arc<rustls::ServerConfig>, identities: Arc<IdentityStore>) -> Self {
        Self {
            tls,
            identities,
            replay: Arc::new(ReplayCache::new(REPLAY_WINDOW_SECS, MAX_REPLAY_ENTRIES)),
            allow_private_egress: false,
            ktls: true,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            dial_timeout: DEFAULT_DIAL_TIMEOUT,
            max_streams_per_conn: DEFAULT_MAX_STREAMS_PER_CONN,
            max_direct_per_user: DEFAULT_MAX_DIRECT_PER_USER,
            max_udp_streams_global: DEFAULT_MAX_UDP_STREAMS_GLOBAL,
            max_udp_streams_per_user: DEFAULT_MAX_UDP_STREAMS_PER_USER,
            max_udp_receive_buffer_bytes: DEFAULT_UDP_RECEIVE_BUFFER_BYTES,
            max_tcp_streams_global: DEFAULT_MAX_TCP_STREAMS_GLOBAL,
            max_tcp_streams_per_user: DEFAULT_MAX_TCP_STREAMS_PER_USER,
            max_tcp_dials_global: DEFAULT_MAX_TCP_DIALS_GLOBAL,
            max_tcp_dials_per_user: DEFAULT_MAX_TCP_DIALS_PER_USER,
            direct_limiter: Arc::new(DirectUserLimiter::default()),
            udp_limiter: Arc::new(StreamLimiter::new()),
            tcp_active_limiter: Arc::new(StreamLimiter::new()),
            tcp_dial_limiter: Arc::new(StreamLimiter::new()),
            udp_receive_budget: Arc::new(UdpReceiveBudget::new(DEFAULT_UDP_RECEIVE_BUFFER_BYTES)),
            direct_splice_limiter: None,
            direct_splice_pipe_size: 0,
            huge_targets: HugeTargetTable::new(),
            #[cfg(test)]
            allowed_private_udp_target: None,
        }
    }

    /// Sets whether outbound TCP/UDP egress may target private addresses.
    pub fn with_allow_private_egress(mut self, allow: bool) -> Self {
        self.allow_private_egress = allow;
        self
    }

    /// Enables or disables Linux Direct kTLS upgrades (default enabled).
    pub fn with_ktls(mut self, ktls: bool) -> Self {
        self.ktls = ktls;
        self
    }

    /// Sets the maximum concurrently tracked streams per connection, clamped
    /// to [`MAX_STREAMS_PER_CONN`]. A value of 0 rejects new streams.
    pub fn with_max_streams_per_conn(mut self, max_streams_per_conn: usize) -> Self {
        self.max_streams_per_conn = max_streams_per_conn.min(MAX_STREAMS_PER_CONN);
        self
    }

    /// Sets the per-identity direct connection cap, clamped to
    /// [`MAX_DIRECT_PER_USER`]. A value of 0 rejects direct opens with
    /// `DirectAck::Limit`.
    pub fn with_max_direct_per_user(mut self, max_direct_per_user: usize) -> Self {
        self.max_direct_per_user = max_direct_per_user.min(MAX_DIRECT_PER_USER);
        self
    }

    /// Shares one splice permit pool and pipe-size budget.
    ///
    /// Each Direct kTLS upgrade reserves two permits non-blocking for both
    /// relay directions. The configured pipe size is capped at 128 KiB and
    /// rounded down to a valid power of two. Without this budget Direct uses
    /// its bounded local pipe-page pool.
    pub fn with_direct_splice_budget(mut self, permits: Arc<Semaphore>, pipe_size: usize) -> Self {
        self.direct_splice_limiter = Some(permits);
        self.direct_splice_pipe_size = pipe_size;
        self
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn direct_splice_budget(&self) -> Option<(&Arc<Semaphore>, usize)> {
        self.direct_splice_limiter
            .as_ref()
            .map(|permits| (permits, self.direct_splice_pipe_size))
    }

    /// Sets the global active UDP stream cap, clamped to
    /// [`MAX_UDP_STREAMS_GLOBAL`]. A value of 0 rejects new UDP streams.
    pub fn with_max_udp_streams_global(mut self, max_udp_streams_global: usize) -> Self {
        self.max_udp_streams_global = max_udp_streams_global.min(MAX_UDP_STREAMS_GLOBAL);
        self
    }

    /// Sets the per-identity active UDP stream cap, clamped to
    /// [`MAX_UDP_STREAMS_PER_USER`]. A value of 0 rejects new UDP streams.
    pub fn with_max_udp_streams_per_user(mut self, max_udp_streams_per_user: usize) -> Self {
        self.max_udp_streams_per_user = max_udp_streams_per_user.min(MAX_UDP_STREAMS_PER_USER);
        self
    }

    /// Sets the shared UDP receive buffer budget in bytes, clamped to
    /// [`MAX_UDP_RECEIVE_BUFFER_BYTES`].
    pub fn with_udp_receive_buffer_bytes(mut self, bytes: usize) -> Self {
        let clamped = bytes.min(MAX_UDP_RECEIVE_BUFFER_BYTES);
        self.max_udp_receive_buffer_bytes = clamped;
        self.udp_receive_budget = Arc::new(UdpReceiveBudget::new(clamped));
        self
    }

    /// Sets the global active TCP stream cap, clamped to
    /// [`MAX_TCP_STREAMS_GLOBAL`]. A value of 0 rejects new streams.
    pub fn with_max_tcp_streams_global(mut self, max_tcp_streams_global: usize) -> Self {
        self.max_tcp_streams_global = max_tcp_streams_global.min(MAX_TCP_STREAMS_GLOBAL);
        self
    }

    /// Sets the per-identity active TCP stream cap, clamped to
    /// [`MAX_TCP_STREAMS_PER_USER`]. A value of 0 rejects new streams.
    pub fn with_max_tcp_streams_per_user(mut self, max_tcp_streams_per_user: usize) -> Self {
        self.max_tcp_streams_per_user = max_tcp_streams_per_user.min(MAX_TCP_STREAMS_PER_USER);
        self
    }

    /// Sets the global concurrent target TCP dial cap, clamped to
    /// [`MAX_TCP_DIALS_GLOBAL`]. A value of 0 rejects new streams.
    pub fn with_max_tcp_dials_global(mut self, max_tcp_dials_global: usize) -> Self {
        self.max_tcp_dials_global = max_tcp_dials_global.min(MAX_TCP_DIALS_GLOBAL);
        self
    }

    /// Sets the per-identity concurrent target TCP dial cap, clamped to
    /// [`MAX_TCP_DIALS_PER_USER`]. A value of 0 rejects new streams.
    pub fn with_max_tcp_dials_per_user(mut self, max_tcp_dials_per_user: usize) -> Self {
        self.max_tcp_dials_per_user = max_tcp_dials_per_user.min(MAX_TCP_DIALS_PER_USER);
        self
    }

    /// Effective per-connection stream cap after applying [`MAX_STREAMS_PER_CONN`].
    fn stream_limit(&self) -> usize {
        self.max_streams_per_conn.min(MAX_STREAMS_PER_CONN)
    }

    /// Reserves one direct connection slot for `user_name` when below the cap.
    pub(crate) fn try_acquire_direct_slot(&self, user_name: &str) -> Option<DirectSlotGuard> {
        let limit = self.max_direct_per_user.min(MAX_DIRECT_PER_USER);
        if limit == 0 {
            return None;
        }
        let mut counts = self
            .direct_limiter
            .counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let count = counts.entry(user_name.to_owned()).or_insert(0);
        if *count >= limit {
            return None;
        }
        *count += 1;
        Some(DirectSlotGuard {
            limiter: Arc::clone(&self.direct_limiter),
            user_name: user_name.to_owned(),
        })
    }

    fn try_acquire_udp_stream(&self, user_name: &str) -> Option<StreamSlotGuard> {
        self.udp_limiter.try_acquire(
            user_name,
            self.max_udp_streams_global.min(MAX_UDP_STREAMS_GLOBAL),
            self.max_udp_streams_per_user.min(MAX_UDP_STREAMS_PER_USER),
        )
    }

    fn try_acquire_tcp_stream(&self, user_name: &str) -> Option<StreamSlotGuard> {
        self.tcp_active_limiter.try_acquire(
            user_name,
            self.max_tcp_streams_global.min(MAX_TCP_STREAMS_GLOBAL),
            self.max_tcp_streams_per_user.min(MAX_TCP_STREAMS_PER_USER),
        )
    }

    fn try_acquire_tcp_dial(&self, user_name: &str) -> Option<StreamSlotGuard> {
        self.tcp_dial_limiter.try_acquire(
            user_name,
            self.max_tcp_dials_global.min(MAX_TCP_DIALS_GLOBAL),
            self.max_tcp_dials_per_user.min(MAX_TCP_DIALS_PER_USER),
        )
    }
}

/// Shared global and per-user active/resource limiter.
struct StreamLimiter {
    global: AtomicUsize,
    per_user: Mutex<HashMap<String, usize>>,
}

impl StreamLimiter {
    fn new() -> Self {
        Self {
            global: AtomicUsize::new(0),
            per_user: Mutex::new(HashMap::new()),
        }
    }

    fn try_acquire(
        self: &Arc<Self>,
        user_name: &str,
        global_limit: usize,
        per_user_limit: usize,
    ) -> Option<StreamSlotGuard> {
        if global_limit == 0 || per_user_limit == 0 {
            return None;
        }
        let mut current = self.global.load(Ordering::Acquire);
        loop {
            if current >= global_limit {
                return None;
            }
            match self.global.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
        let mut counts = self.per_user.lock().unwrap_or_else(PoisonError::into_inner);
        match counts.get_mut(user_name) {
            Some(count) if *count >= per_user_limit => {
                drop(counts);
                self.global.fetch_sub(1, Ordering::AcqRel);
                return None;
            }
            Some(count) => *count += 1,
            None => {
                counts.insert(user_name.to_owned(), 1);
            }
        }
        drop(counts);
        Some(StreamSlotGuard {
            inner: Arc::new(StreamSlotReservation {
                limiter: Arc::clone(self),
                user_name: user_name.to_owned(),
                released: AtomicBool::new(false),
            }),
        })
    }

    #[cfg(test)]
    fn global_count(&self) -> usize {
        self.global.load(Ordering::Acquire)
    }
}

/// Shared reservation of one global/per-user stream or dial slot.
struct StreamSlotReservation {
    limiter: Arc<StreamLimiter>,
    user_name: String,
    released: AtomicBool,
}

/// RAII handle to a [`StreamSlotReservation`].
///
/// The reservation releases on the first handle drop so removal and task abort
/// both free capacity promptly; remaining clones are then no-ops.
#[derive(Clone)]
struct StreamSlotGuard {
    inner: Arc<StreamSlotReservation>,
}

impl StreamSlotGuard {
    fn release(&self) {
        if self.inner.released.swap(true, Ordering::AcqRel) {
            return;
        }
        self.inner.limiter.global.fetch_sub(1, Ordering::AcqRel);
        let mut counts = self
            .inner
            .limiter
            .per_user
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = counts.get_mut(&self.inner.user_name) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.inner.user_name);
            }
        }
    }
}

impl Drop for StreamSlotGuard {
    fn drop(&mut self) {
        self.release();
    }
}

#[derive(Default)]
struct DirectUserLimiter {
    counts: Mutex<HashMap<String, usize>>,
}

/// RAII reservation of one per-user direct connection slot.
pub(crate) struct DirectSlotGuard {
    limiter: Arc<DirectUserLimiter>,
    user_name: String,
}

impl Drop for DirectSlotGuard {
    fn drop(&mut self) {
        let mut counts = self
            .limiter
            .counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = counts.get_mut(&self.user_name) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.user_name);
            }
        }
    }
}

/// Result of handling one accepted Beam v2 connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionOutcome {
    /// Handshake authenticated an identity and the connection finished cleanly.
    Accepted {
        /// Authenticated identity name.
        user_name: String,
        /// Channel kind carried by the connection.
        channel: ChannelKind,
    },
    /// The connection was not authenticated or failed before the first hello.
    Rejected,
    /// The peer authenticated with a key but used an unsupported version.
    VersionMismatch {
        /// Protocol version sent by the peer.
        got: u8,
    },
}

/// Errors returned by [`handle_connection`]. Messages are static and never
/// contain secrets, identities, targets, or payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum V2ServerError {
    /// TLS 1.3 accept failed and the connection was dropped.
    #[error("tls handshake failed")]
    TlsHandshake,
    /// TLS 1.3 accept exceeded the configured handshake deadline.
    #[error("tls handshake timed out")]
    HandshakeTimeout,
    /// Writing the authentication acknowledgement failed.
    #[error("handshake write failed")]
    HandshakeWriteFailed,
    /// Writing the authentication acknowledgement timed out.
    #[error("handshake write timed out")]
    HandshakeWriteTimeout,
}

/// Internal target resolution or dial failure mapped to a wire close code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TargetError {
    EgressBlocked,
    Timeout,
    Rejected,
}

impl TargetError {
    const fn close_code(self) -> CloseCode {
        match self {
            Self::EgressBlocked => CloseCode::EgressBlocked,
            Self::Timeout => CloseCode::Timeout,
            Self::Rejected => CloseCode::Rejected,
        }
    }
}

/// One cached UDP destination target for a stream.
#[derive(Clone)]
struct CachedUdpTarget {
    dest: SocketAddr,
    /// `None` for literal IPv4 targets; `Some(deadline)` for resolved domains.
    expires_at: Option<tokio::time::Instant>,
    /// True while one cold-DNS lookup is already in flight for this target.
    resolving: bool,
    /// Per-entry token so stale lookup completions cannot overwrite newer state.
    token: u64,
}

struct UdpStreamState {
    /// False once the stream is removed or the channel loop shuts down.
    alive: bool,
    next_token: u64,
    /// Bounded per-stream cache keyed by wire target.
    targets: HashMap<TargetAddr, CachedUdpTarget>,
}

impl UdpStreamState {
    fn new() -> Self {
        Self {
            alive: true,
            next_token: 1,
            targets: HashMap::new(),
        }
    }

    fn fresh_token(&mut self) -> u64 {
        let token = self.next_token;
        self.next_token = self.next_token.wrapping_add(1).max(1);
        token
    }
}

#[derive(Clone, Copy)]
struct UdpEgressPolicy {
    allow_private_egress: bool,
    #[cfg(test)]
    allowed_private_udp_target: Option<Ipv4Addr>,
}

impl UdpEgressPolicy {
    fn from_config(config: &V2ServerConfig) -> Self {
        Self {
            allow_private_egress: config.allow_private_egress,
            #[cfg(test)]
            allowed_private_udp_target: config.allowed_private_udp_target,
        }
    }

    fn allows_ipv4(self, ip: Ipv4Addr) -> bool {
        if self.allow_private_egress {
            return true;
        }
        #[cfg(test)]
        if self.allowed_private_udp_target == Some(ip) {
            return true;
        }
        !is_private_egress_ip(IpAddr::V4(ip))
    }
}

fn udp_egress_allows(config: &V2ServerConfig, ip: Ipv4Addr) -> bool {
    UdpEgressPolicy::from_config(config).allows_ipv4(ip)
}

/// Shared byte budget for UDP pending-bind datagrams and reply buffers.
struct UdpReceiveBudget {
    limit: usize,
    used: AtomicUsize,
}

impl UdpReceiveBudget {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            used: AtomicUsize::new(0),
        }
    }

    fn try_reserve(&self, bytes: usize) -> bool {
        if bytes == 0 {
            return true;
        }
        let mut current = self.used.load(Ordering::Acquire);
        loop {
            let Some(next) = current.checked_add(bytes) else {
                return false;
            };
            if next > self.limit {
                return false;
            }
            match self.used.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    fn release(&self, bytes: usize) {
        if bytes > 0 {
            let _ = self
                .used
                .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                    current.checked_sub(bytes)
                });
        }
    }

    #[cfg(test)]
    fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }
}

struct UdpReceiveChargeInner {
    budget: Arc<UdpReceiveBudget>,
    bytes: usize,
    released: AtomicBool,
}

/// Shared RAII byte reservation in a [`UdpReceiveBudget`].
///
/// The first handle drop releases the bytes; remaining clones are no-ops.
#[derive(Clone)]
struct UdpReceiveCharge {
    inner: Arc<UdpReceiveChargeInner>,
}

impl UdpReceiveCharge {
    fn try_new(budget: &Arc<UdpReceiveBudget>, bytes: usize) -> Option<Self> {
        budget.try_reserve(bytes).then(|| Self {
            inner: Arc::new(UdpReceiveChargeInner {
                budget: Arc::clone(budget),
                bytes,
                released: AtomicBool::new(false),
            }),
        })
    }
}

impl Drop for UdpReceiveCharge {
    fn drop(&mut self) {
        if !self.inner.released.swap(true, Ordering::AcqRel) {
            self.inner.budget.release(self.inner.bytes);
        }
    }
}

struct UdpPendingDatagram {
    target: TargetAddr,
    data: Bytes,
    _charge: UdpReceiveCharge,
}

struct UdpSocketSlotState {
    socket: Option<Arc<UdpSocket>>,
    pending: VecDeque<UdpPendingDatagram>,
}

enum UdpSlotQueue {
    Ready(Arc<UdpSocket>),
    Queued,
    Full,
}

/// Socket for a UDP stream plus datagrams queued during the initial bind.
///
/// The socket and the pending queue share one lock so a bind completion cannot
/// miss a datagram that the demux loop queues concurrently.
struct UdpSocketSlot {
    state: Mutex<UdpSocketSlotState>,
    receive_budget: Arc<UdpReceiveBudget>,
}

impl UdpSocketSlot {
    fn pending(receive_budget: Arc<UdpReceiveBudget>) -> Self {
        Self {
            state: Mutex::new(UdpSocketSlotState {
                socket: None,
                pending: VecDeque::new(),
            }),
            receive_budget,
        }
    }

    #[cfg(test)]
    fn ready(socket: Arc<UdpSocket>) -> Self {
        let slot = Self::pending(Arc::new(UdpReceiveBudget::new(
            DEFAULT_UDP_RECEIVE_BUFFER_BYTES,
        )));
        slot.install(socket);
        slot
    }

    /// Publishes the bound socket and returns all datagrams queued before it.
    fn install(&self, socket: Arc<UdpSocket>) -> VecDeque<UdpPendingDatagram> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.socket = Some(socket);
        std::mem::take(&mut guard.pending)
    }

    /// Returns the bound socket or queues the datagram under the same lock.
    fn get_or_queue(&self, target: &TargetAddr, data: &Bytes) -> UdpSlotQueue {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(socket) = guard.socket.as_ref() {
            return UdpSlotQueue::Ready(Arc::clone(socket));
        }
        if guard.pending.len() >= UDP_PENDING_BIND_CAPACITY {
            return UdpSlotQueue::Full;
        }
        let Some(charge) = UdpReceiveCharge::try_new(&self.receive_budget, data.len()) else {
            return UdpSlotQueue::Full;
        };
        guard.pending.push_back(UdpPendingDatagram {
            target: target.clone(),
            data: data.clone(),
            _charge: charge,
        });
        UdpSlotQueue::Queued
    }
}

fn lock_udp_state(state: &Mutex<UdpStreamState>) -> MutexGuard<'_, UdpStreamState> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

fn prune_expired_udp_targets(state: &mut UdpStreamState, now: tokio::time::Instant) {
    state
        .targets
        .retain(|_, entry| entry.resolving || entry.expires_at.is_none_or(|expires| now < expires));
}

/// Ensures one cache slot is free for a new target, lazily dropping expired
/// domains first and then evicting a non-resolving entry when full. Returns
/// false when every slot holds an in-flight lookup.
fn ensure_udp_target_capacity(state: &mut UdpStreamState, now: tokio::time::Instant) -> bool {
    if state.targets.len() < UDP_TARGET_CACHE_MAX {
        return true;
    }
    prune_expired_udp_targets(state, now);
    if state.targets.len() < UDP_TARGET_CACHE_MAX {
        return true;
    }
    let victim = state
        .targets
        .iter()
        .filter(|(_, entry)| !entry.resolving)
        .min_by_key(|(_, entry)| (entry.expires_at.is_some(), entry.expires_at))
        .map(|(target, _)| target.clone());
    match victim {
        Some(target) => {
            state.targets.remove(&target);
            true
        }
        None => false,
    }
}

/// Caches a literal IPv4 destination with no TTL, returning its entry token.
fn cache_literal_udp_target(
    state: &mut UdpStreamState,
    target: &TargetAddr,
    dest: SocketAddr,
    now: tokio::time::Instant,
) -> Option<u64> {
    prune_expired_udp_targets(state, now);
    if let Some(entry) = state.targets.get_mut(target) {
        entry.dest = dest;
        entry.expires_at = None;
        entry.resolving = false;
        return Some(entry.token);
    }
    if !ensure_udp_target_capacity(state, now) {
        return None;
    }
    let token = state.fresh_token();
    state.targets.insert(
        target.clone(),
        CachedUdpTarget {
            dest,
            expires_at: None,
            resolving: false,
            token,
        },
    );
    Some(token)
}

/// Applies a DNS completion only when the stream is alive and the target entry
/// still holds the same pending lookup token. `None` removes the entry after a
/// failed lookup so a later datagram can retry.
fn complete_udp_dns_lookup(
    state: &mut UdpStreamState,
    target: &TargetAddr,
    token: u64,
    resolved: Option<(SocketAddr, tokio::time::Instant)>,
) -> bool {
    if !state.alive {
        return false;
    }
    let matches = state
        .targets
        .get(target)
        .is_some_and(|entry| entry.resolving && entry.token == token);
    if !matches {
        return false;
    }
    match resolved {
        Some((dest, expires_at)) => {
            if let Some(entry) = state.targets.get_mut(target) {
                entry.dest = dest;
                entry.expires_at = Some(expires_at);
                entry.resolving = false;
            }
            true
        }
        None => {
            state.targets.remove(target);
            true
        }
    }
}

fn udp_cache_hit(
    state: &UdpStreamState,
    target: &TargetAddr,
    now: tokio::time::Instant,
) -> Option<SocketAddr> {
    if !state.alive {
        return None;
    }
    let entry = state.targets.get(target)?;
    (!entry.resolving && entry.expires_at.is_none_or(|expires| now < expires)).then_some(entry.dest)
}

enum TargetInput {
    Data(UploadData),
    HalfClose,
}

impl TargetInput {
    fn data_len(&self) -> usize {
        match self {
            Self::Data(data) => data.len(),
            Self::HalfClose => 0,
        }
    }

    #[cfg(test)]
    fn data(bytes: impl Into<Bytes>) -> Self {
        let data = bytes.into();
        let budget = Arc::new(OverflowBudget::new());
        assert!(budget.try_reserve(data.len()));
        Self::Data(UploadData {
            charge: UploadCharge::new(budget, data.len()),
            data,
        })
    }

    #[cfg(test)]
    fn charged_data(budget: &Arc<OverflowBudget>, bytes: impl Into<Bytes>) -> Option<Self> {
        let data = bytes.into();
        budget.try_reserve(data.len()).then(|| {
            Self::Data(UploadData {
                charge: UploadCharge::new(Arc::clone(budget), data.len()),
                data,
            })
        })
    }
}

/// Reservation of bytes queued for one target upload.
///
/// The charge is released exactly once when the queued data is consumed or
/// dropped, so channel frames, overflow entries, and coalescing buffers all
/// count against the shared connection budget.
struct UploadCharge {
    budget: Arc<OverflowBudget>,
    bytes: usize,
}

impl UploadCharge {
    fn new(budget: Arc<OverflowBudget>, bytes: usize) -> Self {
        Self { budget, bytes }
    }
}

impl Drop for UploadCharge {
    fn drop(&mut self) {
        self.budget.release(self.bytes);
    }
}

struct UploadData {
    data: Bytes,
    charge: UploadCharge,
}

impl UploadData {
    fn len(&self) -> usize {
        self.data.len()
    }

    fn into_parts(self) -> (Bytes, UploadCharge) {
        let Self { data, charge } = self;
        (data, charge)
    }
}

impl std::ops::Deref for UploadData {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.data
    }
}

impl AsRef<[u8]> for UploadData {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

/// Bounded per-connection byte budget shared by stream overflow queues.
struct OverflowBudget {
    used: AtomicUsize,
}

impl OverflowBudget {
    fn new() -> Self {
        Self {
            used: AtomicUsize::new(0),
        }
    }

    fn try_reserve(&self, bytes: usize) -> bool {
        if bytes == 0 {
            return true;
        }
        let mut current = self.used.load(Ordering::Acquire);
        loop {
            let Some(next) = current.checked_add(bytes) else {
                return false;
            };
            if next > CONNECTION_OVERFLOW_MAX_BYTES {
                return false;
            }
            match self.used.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    fn release(&self, bytes: usize) {
        if bytes > 0 {
            self.used.fetch_sub(bytes, Ordering::AcqRel);
        }
    }

    #[cfg(test)]
    fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }
}

/// Bounded per-stream overflow while the target writer channel is full.
///
/// `alive` is also the single-owner close claim: whichever component marks it
/// false first owns the terminal close (or suppression on removal/shutdown).
struct StreamOverflow {
    alive: bool,
    forwarding: bool,
    queue: VecDeque<TargetInput>,
    bytes: usize,
}

impl StreamOverflow {
    fn new() -> Self {
        Self {
            alive: true,
            forwarding: false,
            queue: VecDeque::new(),
            bytes: 0,
        }
    }

    fn clear_queue(&mut self) {
        self.queue.clear();
        self.bytes = 0;
        self.forwarding = false;
    }

    fn enqueue(&mut self, input: TargetInput) -> bool {
        // Allow one zero-byte half-close past the data-frame cap so a full
        // data queue cannot turn a clean upload FIN into a reset.
        let capacity = match input {
            TargetInput::Data(_) => STREAM_OVERFLOW_CAPACITY,
            TargetInput::HalfClose => STREAM_OVERFLOW_CAPACITY + 1,
        };
        let bytes = self.bytes.saturating_add(input.data_len());
        if self.queue.len() >= capacity || bytes > STREAM_OVERFLOW_MAX_BYTES {
            return false;
        }
        self.queue.push_back(input);
        self.bytes = bytes;
        true
    }

    fn pop_front(&mut self) -> Option<TargetInput> {
        let input = self.queue.pop_front()?;
        self.bytes = self.bytes.saturating_sub(input.data_len());
        Some(input)
    }

    fn claim_close(&mut self) -> bool {
        if !self.alive {
            return false;
        }
        self.alive = false;
        self.clear_queue();
        true
    }

    fn kill(&mut self) {
        self.alive = false;
        self.clear_queue();
    }
}

/// Overflow state plus a lock-free gate for the upload fast path.
///
/// `fast_path_ready` starts true and is cleared whenever overflow/drain is
/// active or the stream is closed. The upload fast path may call `try_send`
/// only after an Acquire load sees `true`. The drain restores it with Release
/// ordering only after every queued item has been accepted by the target
/// channel.
struct SharedOverflow {
    fast_path_ready: AtomicBool,
    budget: Arc<OverflowBudget>,
    state: Mutex<StreamOverflow>,
}

impl SharedOverflow {
    fn new(budget: Arc<OverflowBudget>) -> Self {
        Self {
            fast_path_ready: AtomicBool::new(true),
            budget,
            state: Mutex::new(StreamOverflow::new()),
        }
    }

    fn charge_data(&self, data: Bytes) -> Option<UploadData> {
        self.budget.try_reserve(data.len()).then(|| UploadData {
            charge: UploadCharge::new(Arc::clone(&self.budget), data.len()),
            data,
        })
    }

    fn fast_path_ready(&self) -> bool {
        self.fast_path_ready.load(Ordering::Acquire)
    }

    fn block_fast_path(&self) {
        self.fast_path_ready.store(false, Ordering::Release);
    }

    fn allow_fast_path(&self) {
        self.fast_path_ready.store(true, Ordering::Release);
    }
}

fn lock_stream_overflow(overflow: &SharedOverflow) -> MutexGuard<'_, StreamOverflow> {
    overflow
        .state
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

enum StreamKind {
    Tcp {
        to_target: mpsc::Sender<TargetInput>,
        overflow: Arc<SharedOverflow>,
    },
    Udp {
        socket: Arc<UdpSocketSlot>,
        state: Arc<Mutex<UdpStreamState>>,
        activity_tx: mpsc::Sender<()>,
    },
}

struct ActiveStream {
    token: u64,
    kind: StreamKind,
    task: JoinHandle<()>,
    _slot: Option<StreamSlotGuard>,
    _receive_charge: Option<UdpReceiveCharge>,
}

#[derive(Clone, Copy)]
struct StreamCleanup<'a> {
    tx: &'a mpsc::Sender<(u32, u64)>,
    shutdown: &'a mpsc::Sender<()>,
    token: u64,
}

/// Tracks active push-port TCP streams so lane idle does not cut their 4-hour floor.
struct PushIdleState {
    active: AtomicUsize,
    changed: watch::Sender<usize>,
}

#[derive(Clone)]
struct PushIdleTracker(Arc<PushIdleState>);

struct PushIdleGuard {
    tracker: PushIdleTracker,
}

impl PushIdleTracker {
    fn new() -> (Self, watch::Receiver<usize>) {
        let (changed, receiver) = watch::channel(0usize);
        (
            Self(Arc::new(PushIdleState {
                active: AtomicUsize::new(0),
                changed,
            })),
            receiver,
        )
    }

    fn is_active(&self) -> bool {
        self.0.active.load(Ordering::Acquire) > 0
    }

    fn track_push_port(&self, port: u16) -> Option<PushIdleGuard> {
        if !is_push_port(port) {
            return None;
        }
        let previous = self.0.active.fetch_add(1, Ordering::AcqRel);
        self.0.changed.send_replace(previous.saturating_add(1));
        Some(PushIdleGuard {
            tracker: self.clone(),
        })
    }
}

impl Drop for PushIdleGuard {
    fn drop(&mut self) {
        let previous = self.tracker.0.active.fetch_sub(1, Ordering::AcqRel);
        self.tracker
            .0
            .changed
            .send_replace(previous.saturating_sub(1));
    }
}

/// Bounded FIFO queue for control frames the demux loop must not await on.
struct DemuxControl {
    control: mpsc::Sender<Frame>,
    pending: VecDeque<Frame>,
    in_flight: bool,
}

impl DemuxControl {
    fn new(control: mpsc::Sender<Frame>) -> Self {
        Self {
            control,
            pending: VecDeque::new(),
            in_flight: false,
        }
    }

    fn send(&mut self, frame: Frame) -> bool {
        if self.pending.is_empty() && !self.in_flight {
            match self.control.try_send(frame) {
                Ok(()) => return true,
                Err(mpsc::error::TrySendError::Full(frame)) => {
                    self.pending.push_back(frame);
                    return true;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => return false,
            }
        }
        if self.pending.len() + usize::from(self.in_flight) >= CONTROL_OFFLOAD_CAPACITY {
            return false;
        }
        self.pending.push_back(frame);
        true
    }

    fn send_close(&mut self, stream_id: u32, code: CloseCode) -> bool {
        self.send(Frame::StreamClose { stream_id, code })
    }

    fn take_next(&mut self) -> Option<Frame> {
        let frame = self.pending.pop_front()?;
        self.in_flight = true;
        Some(frame)
    }

    fn finish_in_flight(&mut self) {
        self.in_flight = false;
    }
}

type ControlSendFuture = Pin<Box<dyn Future<Output = bool> + Send>>;

fn control_send_future(control: &mpsc::Sender<Frame>, frame: Frame) -> ControlSendFuture {
    let control = control.clone();
    Box::pin(async move {
        match timeout(CONTROL_SEND_TIMEOUT, control.reserve_owned()).await {
            Ok(Ok(permit)) => {
                permit.send(frame);
                true
            }
            Ok(Err(_)) | Err(_) => false,
        }
    })
}

/// Accounts for slots and bytes occupied by queued UDP reply frames.
///
/// A UDP reply reserves a slot and its payload bytes before enqueueing and the
/// writer releases them when it pops the frame, bounding the UDP lane at
/// [`UDP_QUEUE_LIMIT`] and charging reply memory to the shared receive budget.
#[derive(Clone)]
struct UdpQueueBudget {
    inner: Arc<UdpQueueBudgetInner>,
}

struct UdpQueueBudgetInner {
    queued: AtomicUsize,
    queued_bytes: AtomicUsize,
    receive_budget: Arc<UdpReceiveBudget>,
}

impl Drop for UdpQueueBudgetInner {
    fn drop(&mut self) {
        let remaining = self.queued_bytes.swap(0, Ordering::AcqRel);
        self.receive_budget.release(remaining);
    }
}

impl UdpQueueBudget {
    #[cfg(test)]
    fn new() -> Self {
        Self::with_receive_budget(Arc::new(UdpReceiveBudget::new(
            DEFAULT_UDP_RECEIVE_BUFFER_BYTES,
        )))
    }

    fn with_receive_budget(receive_budget: Arc<UdpReceiveBudget>) -> Self {
        Self {
            inner: Arc::new(UdpQueueBudgetInner {
                queued: AtomicUsize::new(0),
                queued_bytes: AtomicUsize::new(0),
                receive_budget,
            }),
        }
    }

    fn try_reserve(&self) -> bool {
        let mut current = self.inner.queued.load(Ordering::Acquire);
        loop {
            if current >= UDP_QUEUE_LIMIT {
                return false;
            }
            match self.inner.queued.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    fn release(&self) {
        let mut current = self.inner.queued.load(Ordering::Acquire);
        loop {
            let Some(next) = current.checked_sub(1) else {
                return;
            };
            match self.inner.queued.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => current = actual,
            }
        }
    }

    fn try_reserve_bytes(&self, bytes: usize) -> bool {
        if !self.inner.receive_budget.try_reserve(bytes) {
            return false;
        }
        self.inner.queued_bytes.fetch_add(bytes, Ordering::AcqRel);
        true
    }

    fn release_bytes(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let released = self
            .inner
            .queued_bytes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current.checked_sub(bytes)
            })
            .is_ok();
        if released {
            self.inner.receive_budget.release(bytes);
        }
    }

    #[cfg(test)]
    fn queued(&self) -> usize {
        self.inner.queued.load(Ordering::Acquire)
    }
}

/// Outcome of enqueueing one classified UDP reply frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UdpEnqueueOutcome {
    Sent,
    Dropped,
    Closed,
}

/// Bounded per-class UDP reply senders with one shared slot/byte budget.
#[derive(Clone)]
struct UdpOutbound {
    priority: mpsc::Sender<Frame>,
    bulk: mpsc::Sender<Frame>,
    budget: UdpQueueBudget,
}

impl UdpOutbound {
    fn is_closed(&self) -> bool {
        self.priority.is_closed() || self.bulk.is_closed()
    }

    fn enqueue(&self, frame: Frame, class: UdpClass) -> UdpEnqueueOutcome {
        let len = match &frame {
            Frame::UdpDatagram { data, .. } => data.len(),
            _ => 0,
        };
        if !self.budget.try_reserve() {
            return UdpEnqueueOutcome::Dropped;
        }
        if !self.budget.try_reserve_bytes(len) {
            self.budget.release();
            return UdpEnqueueOutcome::Dropped;
        }
        let sender = match class {
            UdpClass::Priority => &self.priority,
            UdpClass::Bulk => &self.bulk,
        };
        match sender.try_send(frame) {
            Ok(()) => UdpEnqueueOutcome::Sent,
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.budget.release();
                self.budget.release_bytes(len);
                UdpEnqueueOutcome::Dropped
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.budget.release();
                self.budget.release_bytes(len);
                UdpEnqueueOutcome::Closed
            }
        }
    }
}

#[derive(Clone)]
struct Outbound {
    /// Control frames (`Pong`, `StreamClose`, rejections); strict writer priority.
    control: mpsc::Sender<Frame>,
    /// Classified UDP reply lanes with one shared bounded budget.
    udp: UdpOutbound,
    /// Ordered stream frames (`StreamData` and stream-task `StreamClose` EOF/reset).
    low: mpsc::Sender<Frame>,
}

type TlsIo = TlsStream<TcpStream>;

#[cfg(any(target_os = "linux", target_os = "android"))]
static OUTER_NOTSENT_LOWAT_WARNED: AtomicBool = AtomicBool::new(false);

/// Applies best-effort outer TCP send-queue tuning to an accepted connection.
///
/// A shallow unsent queue keeps a small probe response from waiting behind a
/// large unsent burst on the same mux connection. Linux/Android only.
fn apply_outer_tcp_tuning(stream: &TcpStream, channel: ChannelKind) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let lowat = match channel {
            ChannelKind::Control => 32 * 1024,
            ChannelKind::Bulk | ChannelKind::Direct => 64 * 1024,
        };
        if let Err(error) = beam_sys::set_tcp_notsent_lowat(stream.as_raw_fd(), lowat)
            && !OUTER_NOTSENT_LOWAT_WARNED.swap(true, Ordering::Relaxed)
        {
            tracing::debug!(%error, "failed to set outer TCP_NOTSENT_LOWAT");
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (stream, channel);
    }
}

/// Handles one accepted TCP connection.
///
/// The TLS accept and first authentication frame are bounded by
/// `handshake_timeout`. A valid handshake enters a channel loop bounded by
/// `idle_timeout`; all spawned stream tasks stop when the loop exits.
pub async fn handle_connection(
    stream: TcpStream,
    config: Arc<V2ServerConfig>,
) -> Result<ConnectionOutcome, V2ServerError> {
    handle_connection_with_on_auth(stream, config, || {}).await
}

/// Like [`handle_connection`], invoking `on_auth` once authentication succeeds
/// so the listener can immediately release its pre-auth permit before entering
/// the long-lived channel loop.
pub async fn handle_connection_with_on_auth<F: FnOnce()>(
    stream: TcpStream,
    config: Arc<V2ServerConfig>,
    on_auth: F,
) -> Result<ConnectionOutcome, V2ServerError> {
    let _ = stream.set_nodelay(true);
    let acceptor = TlsAcceptor::from(Arc::clone(&config.tls));
    let mut tls_stream = match timeout(config.handshake_timeout, acceptor.accept(stream)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(_)) => return Err(V2ServerError::TlsHandshake),
        Err(_) => return Err(V2ServerError::HandshakeTimeout),
    };

    // Beam v2 is TLS 1.3 only; drop silently on any other negotiated version.
    if tls_stream.get_ref().1.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
        return Ok(ConnectionOutcome::Rejected);
    }

    // First frame must be AuthHello; anything else closes without a response.
    let first = match timeout(
        config.handshake_timeout,
        read_frame_max(&mut tls_stream, MAX_AUTH_FRAME_LEN),
    )
    .await
    {
        Ok(Ok(Some(frame))) => frame,
        _ => return Ok(ConnectionOutcome::Rejected),
    };
    let Frame::AuthHello {
        version,
        channel,
        timestamp_secs,
        nonce,
        mac,
    } = first
    else {
        return Ok(ConnectionOutcome::Rejected);
    };

    match config.identities.verify_hello(
        &config.replay,
        now_unix_secs(),
        version,
        channel as u8,
        timestamp_secs,
        &nonce,
        &mac,
    ) {
        AuthResult::Reject => Ok(ConnectionOutcome::Rejected),
        AuthResult::VersionMismatch { expected, got } => {
            let ack = Frame::AuthAck {
                version: expected,
                ok: false,
                code: AuthCode::VersionMismatch,
            };
            write_handshake_frame(&mut tls_stream, &ack, config.handshake_timeout).await?;
            // Best-effort TLS shutdown after the ack; outcome is already fixed.
            let _ = timeout(config.handshake_timeout, tls_stream.shutdown()).await;
            Ok(ConnectionOutcome::VersionMismatch { got })
        }
        AuthResult::Accepted { user_name } => {
            on_auth();
            apply_outer_tcp_tuning(tls_stream.get_ref().0, channel);
            let ack = Frame::AuthAck {
                version: PROTOCOL_VERSION,
                ok: true,
                code: AuthCode::Ok,
            };
            write_handshake_frame(&mut tls_stream, &ack, config.handshake_timeout).await?;

            if channel == ChannelKind::Direct {
                crate::v2::direct::run_direct_connection(
                    tls_stream,
                    Arc::clone(&config),
                    &user_name,
                )
                .await;
                return Ok(ConnectionOutcome::Accepted { user_name, channel });
            }

            let (reader, writer) = split(tls_stream);
            let (control_tx, control_rx) = mpsc::channel::<Frame>(CONTROL_OUTBOUND_CAPACITY);
            let (udp_priority_tx, udp_priority_rx) =
                mpsc::channel::<Frame>(UDP_PRIORITY_QUEUE_LIMIT);
            let (udp_bulk_tx, udp_bulk_rx) = mpsc::channel::<Frame>(UDP_BULK_QUEUE_LIMIT);
            let (low_tx, low_rx) = mpsc::channel::<Frame>(OUTBOUND_CAPACITY);
            let udp_budget =
                UdpQueueBudget::with_receive_budget(Arc::clone(&config.udp_receive_budget));
            let outbound = Outbound {
                control: control_tx,
                udp: UdpOutbound {
                    priority: udp_priority_tx,
                    bulk: udp_bulk_tx,
                    budget: udp_budget.clone(),
                },
                low: low_tx,
            };
            let (activity_tx, activity_rx) = mpsc::channel::<()>(1);
            let activity = ConnectionActivity::new();
            let writer_task = spawn_writer(
                writer,
                control_rx,
                udp_priority_rx,
                udp_bulk_rx,
                low_rx,
                udp_budget,
                channel,
                config.idle_timeout,
                activity.clone(),
                activity_tx,
            );

            run_channel_loop(
                reader,
                outbound,
                Arc::clone(&config),
                &user_name,
                channel,
                activity,
                activity_rx,
            )
            .await;

            let mut writer_task = writer_task;
            if timeout(WRITER_DRAIN_TIMEOUT, &mut writer_task)
                .await
                .is_err()
            {
                writer_task.abort();
                let _ = writer_task.await;
            }
            Ok(ConnectionOutcome::Accepted { user_name, channel })
        }
    }
}

/// Writes and flushes one handshake frame within the handshake deadline.
async fn write_handshake_frame(
    stream: &mut TlsIo,
    frame: &Frame,
    handshake_timeout: Duration,
) -> Result<(), V2ServerError> {
    match timeout(handshake_timeout, write_frame(&mut *stream, frame)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(V2ServerError::HandshakeWriteFailed),
        Err(_) => Err(V2ServerError::HandshakeWriteTimeout),
    }
}

/// Returns how often activity may refresh an idle deadline.
///
/// Refreshes are throttled to `idle_timeout / 16` so high frame rates do not
/// reset the timer wheel per 16 KiB frame. Zero or sub-16 ns timeouts keep the
/// exact per-event refresh. The interval is capped at one second so long idle
/// timeouts still expire close to the configured value.
fn idle_reset_interval(idle_timeout: Duration) -> Duration {
    let interval = idle_timeout / 16;
    if interval.is_zero() {
        Duration::ZERO
    } else {
        interval.min(MAX_IDLE_RESET_INTERVAL)
    }
}

/// Tracks when an idle `Sleep` was last refreshed so high-rate activity does
/// not touch the timer wheel on every frame.
struct IdleReset {
    timeout: Duration,
    interval: Duration,
    last: tokio::time::Instant,
}

impl IdleReset {
    fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            interval: idle_reset_interval(timeout),
            last: tokio::time::Instant::now(),
        }
    }

    /// Returns a new deadline when a refresh is due, or `None` when the
    /// existing deadline is still close enough to `now + timeout`.
    fn refresh(&mut self) -> Option<tokio::time::Instant> {
        let now = tokio::time::Instant::now();
        if !self.interval.is_zero() && now.saturating_duration_since(self.last) < self.interval {
            return None;
        }
        let next = now.checked_add(self.timeout);
        if next.is_some() {
            self.last = now;
        }
        next
    }
}

/// Writer progress timestamp shared with the reader without channel wakeups.
#[derive(Clone)]
struct ConnectionActivity {
    origin: tokio::time::Instant,
    writer_progress_ns: Arc<AtomicU64>,
}

impl ConnectionActivity {
    fn new() -> Self {
        Self {
            origin: tokio::time::Instant::now(),
            writer_progress_ns: Arc::new(AtomicU64::new(0)),
        }
    }

    fn now_ns(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    fn record_writer_progress(&self) {
        self.writer_progress_ns
            .store(self.now_ns(), Ordering::Release);
    }

    fn writer_progress_ns(&self) -> u64 {
        self.writer_progress_ns.load(Ordering::Acquire)
    }

    fn idle_deadline_remaining(&self, idle_timeout: Duration) -> Option<Duration> {
        let idle_ns = u64::try_from(idle_timeout.as_nanos()).unwrap_or(u64::MAX);
        let elapsed_ns = self.now_ns().saturating_sub(self.writer_progress_ns());
        (elapsed_ns < idle_ns).then(|| Duration::from_nanos(idle_ns - elapsed_ns))
    }
}

/// Writer lanes in strict delivery-priority order.
#[derive(Clone, Copy, PartialEq, Eq)]
enum WriterLane {
    Control,
    UdpPriority,
    UdpBulk,
    Low,
}

/// Single writer task for every outbound frame on a connection.
///
/// Uses a biased four-lane priority queue: normally `control_rx` (`Pong`,
/// `StreamClose`, rejections) drains first, then priority UDP replies, then
/// bulk UDP replies, then `low_rx` ordered `StreamData`/stream-task closes.
/// Once high-class frames hit [`DEFAULT_MAX_CONSECUTIVE_HIGH`], one lane-pure
/// `low_rx` batch is forced ahead of control and UDP so continuous control or
/// UDP traffic cannot starve stream data; control frames still stay ahead of
/// UDP replies. Encodes headers into one small reused buffer and sends frame
/// payloads with vectored writes so no per-connection wire buffer is retained.
/// Coalescing is capped at [`CONTROL_WRITE_BATCH`] on `Control` vs
/// [`MAX_WRITE_BATCH`] on `Bulk`, and each batch contains frames from one lane
/// only so control frames never follow UDP frames in a write.
#[allow(clippy::too_many_arguments)]
fn spawn_writer<W>(
    mut writer: W,
    mut control_rx: mpsc::Receiver<Frame>,
    mut udp_priority_rx: mpsc::Receiver<Frame>,
    mut udp_bulk_rx: mpsc::Receiver<Frame>,
    mut low_rx: mpsc::Receiver<Frame>,
    udp_budget: UdpQueueBudget,
    channel: ChannelKind,
    idle_timeout: Duration,
    activity: ConnectionActivity,
    activity_tx: mpsc::Sender<()>,
) -> JoinHandle<()>
where
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let max_batch = match channel {
        ChannelKind::Control => CONTROL_WRITE_BATCH,
        ChannelKind::Bulk | ChannelKind::Direct => MAX_WRITE_BATCH,
    };
    const MAX_PARTS: usize = MAX_WRITE_BATCH * 2;
    tokio::spawn(async move {
        // Retain the sender only so the reader sees `None` when the writer exits.
        let liveness = activity_tx;
        let mut headers = Vec::with_capacity(256);
        let mut batch: Vec<Frame> = Vec::with_capacity(max_batch);
        let mut header_ranges = [(0usize, 0usize); MAX_WRITE_BATCH];
        let mut write_deadline = std::pin::pin!(tokio::time::sleep(idle_timeout));
        let mut write_reset = IdleReset::new(idle_timeout);
        let mut control_open = true;
        let mut udp_priority_open = true;
        let mut udp_bulk_open = true;
        let mut low_open = true;
        let mut consecutive_high = 0usize;
        while control_open || udp_priority_open || udp_bulk_open || low_open {
            let prefer_low = consecutive_high >= DEFAULT_MAX_CONSECUTIVE_HIGH && low_open;
            let (first, lane) = if prefer_low {
                tokio::select! {
                    biased;
                    frame = low_rx.recv(), if low_open => match frame {
                        Some(frame) => (frame, WriterLane::Low),
                        None => { low_open = false; continue; }
                    },
                    frame = control_rx.recv(), if control_open => match frame {
                        Some(frame) => (frame, WriterLane::Control),
                        None => { control_open = false; continue; }
                    },
                    frame = udp_priority_rx.recv(), if udp_priority_open => match frame {
                        Some(frame) => (frame, WriterLane::UdpPriority),
                        None => { udp_priority_open = false; continue; }
                    },
                    frame = udp_bulk_rx.recv(), if udp_bulk_open => match frame {
                        Some(frame) => (frame, WriterLane::UdpBulk),
                        None => { udp_bulk_open = false; continue; }
                    },
                }
            } else {
                tokio::select! {
                    biased;
                    frame = control_rx.recv(), if control_open => match frame {
                        Some(frame) => (frame, WriterLane::Control),
                        None => { control_open = false; continue; }
                    },
                    frame = udp_priority_rx.recv(), if udp_priority_open => match frame {
                        Some(frame) => (frame, WriterLane::UdpPriority),
                        None => { udp_priority_open = false; continue; }
                    },
                    frame = udp_bulk_rx.recv(), if udp_bulk_open => match frame {
                        Some(frame) => (frame, WriterLane::UdpBulk),
                        None => { udp_bulk_open = false; continue; }
                    },
                    frame = low_rx.recv(), if low_open => match frame {
                        Some(frame) => (frame, WriterLane::Low),
                        None => { low_open = false; continue; }
                    },
                }
            };
            match lane {
                WriterLane::Control | WriterLane::UdpPriority | WriterLane::UdpBulk => {
                    consecutive_high = consecutive_high.saturating_add(1);
                }
                WriterLane::Low => consecutive_high = 0,
            }
            batch.clear();
            batch.push(first);
            for _ in 1..max_batch {
                let next = match lane {
                    WriterLane::Control if control_open => match control_rx.try_recv() {
                        Ok(frame) => {
                            consecutive_high = consecutive_high.saturating_add(1);
                            Some(frame)
                        }
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            control_open = false;
                            None
                        }
                        Err(mpsc::error::TryRecvError::Empty) => None,
                    },
                    WriterLane::UdpPriority
                        if udp_priority_open
                            && (consecutive_high < DEFAULT_MAX_CONSECUTIVE_HIGH || !low_open) =>
                    {
                        match udp_priority_rx.try_recv() {
                            Ok(frame) => {
                                consecutive_high = consecutive_high.saturating_add(1);
                                Some(frame)
                            }
                            Err(mpsc::error::TryRecvError::Disconnected) => {
                                udp_priority_open = false;
                                None
                            }
                            Err(mpsc::error::TryRecvError::Empty) => None,
                        }
                    }
                    WriterLane::UdpBulk
                        if udp_bulk_open
                            && (consecutive_high < DEFAULT_MAX_CONSECUTIVE_HIGH || !low_open) =>
                    {
                        match udp_bulk_rx.try_recv() {
                            Ok(frame) => {
                                consecutive_high = consecutive_high.saturating_add(1);
                                Some(frame)
                            }
                            Err(mpsc::error::TryRecvError::Disconnected) => {
                                udp_bulk_open = false;
                                None
                            }
                            Err(mpsc::error::TryRecvError::Empty) => None,
                        }
                    }
                    WriterLane::Low if low_open => match low_rx.try_recv() {
                        Ok(frame) => {
                            consecutive_high = 0;
                            Some(frame)
                        }
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            low_open = false;
                            None
                        }
                        Err(mpsc::error::TryRecvError::Empty) => None,
                    },
                    _ => None,
                };
                let Some(next) = next else {
                    break;
                };
                batch.push(next);
            }
            for frame in &batch {
                if let Frame::UdpDatagram { data, .. } = frame {
                    udp_budget.release();
                    udp_budget.release_bytes(data.len());
                }
            }
            headers.clear();
            let mut payloads: [&[u8]; MAX_WRITE_BATCH] = [&[]; MAX_WRITE_BATCH];
            for (index, frame) in batch.iter().enumerate() {
                let start = headers.len();
                match encode_frame_prefixed_vectored(frame, &mut headers) {
                    Ok(Some(payload)) => payloads[index] = payload,
                    Ok(None) => {}
                    Err(_) => return,
                }
                header_ranges[index] = (start, headers.len());
            }
            let mut parts: [&[u8]; MAX_PARTS] = [&[]; MAX_PARTS];
            let mut part_count = 0usize;
            for index in 0..batch.len() {
                let (start, end) = header_ranges[index];
                if end > start {
                    parts[part_count] = &headers[start..end];
                    part_count += 1;
                }
                if !payloads[index].is_empty() {
                    parts[part_count] = payloads[index];
                    part_count += 1;
                }
            }
            if let Some(next) = write_reset.refresh() {
                write_deadline.as_mut().reset(next);
            }
            let single_inline = batch.len() == 1 && payloads[0].is_empty();
            let write = async {
                if single_inline {
                    writer.write_all(parts[0]).await?;
                } else {
                    let mut part_index = 0usize;
                    let mut part_offset = 0usize;
                    while part_index < part_count {
                        let slice_count = part_count - part_index;
                        let slices: [IoSlice<'_>; MAX_PARTS] = std::array::from_fn(|offset| {
                            if offset < slice_count {
                                if offset == 0 {
                                    IoSlice::new(&parts[part_index][part_offset..])
                                } else {
                                    IoSlice::new(parts[part_index + offset])
                                }
                            } else {
                                IoSlice::new(&[])
                            }
                        });
                        let written = writer.write_vectored(&slices[..slice_count]).await?;
                        if written == 0 {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::WriteZero,
                                "v2 writer wrote zero bytes",
                            ));
                        }
                        let mut left = written;
                        while left > 0 && part_index < part_count {
                            let available = parts[part_index].len() - part_offset;
                            if left >= available {
                                left -= available;
                                part_index += 1;
                                part_offset = 0;
                            } else {
                                part_offset += left;
                                left = 0;
                            }
                        }
                    }
                }
                writer.flush().await
            };
            tokio::select! {
                biased;
                result = write => {
                    if result.is_err() {
                        return;
                    }
                    activity.record_writer_progress();
                }
                () = &mut write_deadline => return,
            }
        }
        let _ = timeout(idle_timeout, writer.shutdown()).await;
        drop(liveness);
    })
}

/// Reads and dispatches authenticated frames until close or idle timeout.
async fn run_channel_loop(
    reader: ReadHalf<TlsStream<TcpStream>>,
    outbound: Outbound,
    config: Arc<V2ServerConfig>,
    user_name: &str,
    channel: ChannelKind,
    activity: ConnectionActivity,
    mut activity_rx: mpsc::Receiver<()>,
) {
    let mut reader = reader;
    let mut streams: HashMap<u32, ActiveStream> = HashMap::new();
    let (cleanup_tx, mut cleanup_rx) = mpsc::channel::<(u32, u64)>(OUTBOUND_CAPACITY);
    let (shutdown_tx, mut shutdown_rx) = mpsc::channel::<()>(1);
    let overflow_budget = Arc::new(OverflowBudget::new());
    let udp_ops = Arc::new(Semaphore::new(MAX_IN_FLIGHT_UDP_OPS));
    let (push_idle, mut push_idle_rx) = PushIdleTracker::new();
    let mut control = DemuxControl::new(outbound.control.clone());
    let mut control_future: Option<ControlSendFuture> = None;
    let mut next_token: u64 = 0;
    let mut read_buf = Vec::with_capacity(128);
    let idle = tokio::time::sleep(config.idle_timeout);
    tokio::pin!(idle);
    let mut idle_reset = IdleReset::new(config.idle_timeout);

    loop {
        let read_future = read_frame_with_buf(&mut reader, &mut read_buf);
        tokio::pin!(read_future);
        let frame = loop {
            if control_future.is_none()
                && let Some(frame) = control.take_next()
            {
                control_future = Some(control_send_future(&outbound.control, frame));
            }
            tokio::select! {
                biased;
                shutdown = shutdown_rx.recv() => {
                    let _ = shutdown;
                    break None;
                }
                cleanup = cleanup_rx.recv() => {
                    if let Some((stream_id, token)) = cleanup
                        && streams
                            .get(&stream_id)
                            .is_some_and(|entry| entry.token == token)
                    {
                        remove_stream(&mut streams, stream_id);
                    }
                }
                signal = activity_rx.recv() => match signal {
                    Some(()) => {
                        if let Some(next) = idle_reset.refresh() {
                            idle.as_mut().reset(next);
                        }
                    }
                    // The connection writer exited, so no outbound close can be
                    // sent; finish promptly instead of holding the reader open.
                    None => break None,
                },
                push_change = push_idle_rx.changed() => {
                    if push_change.is_ok() && !push_idle.is_active() {
                        let Some(next) = tokio::time::Instant::now()
                            .checked_add(config.idle_timeout)
                        else {
                            break None;
                        };
                        idle.as_mut().reset(next);
                        idle_reset = IdleReset::new(config.idle_timeout);
                    }
                }
                sent = async {
                    match control_future.as_mut() {
                        Some(future) => future.await,
                        None => std::future::pending::<bool>().await,
                    }
                }, if control_future.is_some() => {
                    control_future = None;
                    control.finish_in_flight();
                    if !sent {
                        break None;
                    }
                    continue;
                }
                result = &mut read_future => break match result {
                    Ok(Some(frame)) => Some(frame),
                    _ => None,
                },
                () = &mut idle => {
                    if push_idle.is_active() {
                        let delay = if config.idle_timeout.is_zero() {
                            MAX_IDLE_RESET_INTERVAL
                        } else {
                            config.idle_timeout
                        };
                        let Some(next) = tokio::time::Instant::now().checked_add(delay) else {
                            break None;
                        };
                        idle.as_mut().reset(next);
                    } else {
                        let Some(remaining) =
                            activity.idle_deadline_remaining(config.idle_timeout)
                        else {
                            break None;
                        };
                        let Some(next) = tokio::time::Instant::now().checked_add(remaining) else {
                            break None;
                        };
                        idle.as_mut().reset(next);
                    }
                }
            }
        };
        let Some(frame) = frame else {
            break;
        };
        if frame.validate_for_channel(channel).is_err() {
            break;
        }

        next_token = next_token.wrapping_add(1);
        let token = next_token;
        let keep_open = match frame {
            Frame::Ping { seq } => control.send(Frame::Pong { seq }),
            Frame::Pong { .. } => true,
            Frame::StreamOpen { stream_id, target } => open_tcp_stream(
                &mut streams,
                &cleanup_tx,
                &outbound,
                &mut control,
                &push_idle,
                &config,
                user_name,
                &overflow_budget,
                stream_id,
                target,
                token,
                &shutdown_tx,
            ),
            Frame::StreamData { stream_id, data } => forward_stream_data(
                &mut streams,
                &mut control,
                &cleanup_tx,
                &shutdown_tx,
                stream_id,
                data,
            ),
            Frame::StreamHalfClose { stream_id } => forward_stream_half_close(
                &mut streams,
                &mut control,
                &cleanup_tx,
                &shutdown_tx,
                stream_id,
            ),
            Frame::StreamClose { stream_id, .. } => {
                remove_stream(&mut streams, stream_id);
                true
            }
            Frame::UdpDatagram {
                stream_id,
                target,
                data,
            } => {
                // UDP is allowed only on the control channel.
                channel == ChannelKind::Control
                    && handle_udp_datagram(
                        &mut streams,
                        StreamCleanup {
                            tx: &cleanup_tx,
                            shutdown: &shutdown_tx,
                            token,
                        },
                        &mut control,
                        &outbound.udp,
                        &config,
                        user_name,
                        &udp_ops,
                        stream_id,
                        target,
                        data,
                    )
            }
            // Auth frames and Direct-only frames are not valid here; close.
            Frame::AuthHello { .. }
            | Frame::AuthAck { .. }
            | Frame::DirectOpen { .. }
            | Frame::DirectAck { .. } => false,
        };
        if !keep_open {
            break;
        }
        if let Some(next) = idle_reset.refresh() {
            idle.as_mut().reset(next);
        }
    }

    finish_channel_loop(streams);
}

/// Aborts all tracked stream tasks and marks UDP streams dead before dropping them.
fn finish_channel_loop(streams: HashMap<u32, ActiveStream>) {
    for (_, entry) in streams {
        match &entry.kind {
            StreamKind::Tcp { overflow, .. } => {
                lock_stream_overflow(overflow).kill();
                overflow.block_fast_path();
            }
            StreamKind::Udp { state, .. } => lock_udp_state(state).alive = false,
        }
        entry.task.abort();
    }
}

/// Opens one TCP stream without awaiting target dial inside the demux loop.
///
/// Stream cap and duplicate checks run synchronously, then a dedicated task
/// dials the target within `config.dial_timeout` and pumps traffic so a
/// blackholed destination cannot stall `Ping` or other streams.
#[allow(clippy::too_many_arguments)]
fn open_tcp_stream(
    streams: &mut HashMap<u32, ActiveStream>,
    cleanup_tx: &mpsc::Sender<(u32, u64)>,
    outbound: &Outbound,
    control: &mut DemuxControl,
    push_idle: &PushIdleTracker,
    config: &Arc<V2ServerConfig>,
    user_name: &str,
    overflow_budget: &Arc<OverflowBudget>,
    stream_id: u32,
    target: TargetAddr,
    token: u64,
    shutdown_tx: &mpsc::Sender<()>,
) -> bool {
    if streams.contains_key(&stream_id) || streams.len() >= config.stream_limit() {
        return control.send_close(stream_id, CloseCode::Rejected);
    }
    let Some(active_slot) = config.try_acquire_tcp_stream(user_name) else {
        return control.send_close(stream_id, CloseCode::Rejected);
    };
    let Some(dial_slot) = config.try_acquire_tcp_dial(user_name) else {
        drop(active_slot);
        return control.send_close(stream_id, CloseCode::Rejected);
    };

    let (to_target, to_target_rx) = mpsc::channel::<TargetInput>(STREAM_WRITE_CAPACITY);
    let overflow = Arc::new(SharedOverflow::new(Arc::clone(overflow_budget)));
    let task = tokio::spawn(dial_and_run_tcp_stream(
        target,
        Arc::clone(config),
        stream_id,
        token,
        cleanup_tx.clone(),
        to_target_rx,
        Arc::clone(&overflow),
        outbound.low.clone(),
        outbound.control.clone(),
        shutdown_tx.clone(),
        push_idle.clone(),
        active_slot.clone(),
        dial_slot,
    ));
    streams.insert(
        stream_id,
        ActiveStream {
            token,
            kind: StreamKind::Tcp {
                to_target,
                overflow,
            },
            task,
            _slot: Some(active_slot),
            _receive_charge: None,
        },
    );
    true
}

/// Dials a target TCP stream asynchronously and hands it off to [`run_tcp_stream`].
#[allow(clippy::too_many_arguments)]
async fn dial_and_run_tcp_stream(
    target: TargetAddr,
    config: Arc<V2ServerConfig>,
    stream_id: u32,
    token: u64,
    cleanup_tx: mpsc::Sender<(u32, u64)>,
    to_target_rx: mpsc::Receiver<TargetInput>,
    overflow: Arc<SharedOverflow>,
    low_tx: mpsc::Sender<Frame>,
    control_tx: mpsc::Sender<Frame>,
    shutdown_tx: mpsc::Sender<()>,
    push_idle: PushIdleTracker,
    _active_slot: StreamSlotGuard,
    dial_slot: StreamSlotGuard,
) {
    let target_port = match &target {
        TargetAddr::Ipv4(_, port) | TargetAddr::Domain(_, port) => *port,
    };
    // Hold the push floor from before dial so a slow dial cannot be reaped
    // by the lane idle timer before the stream task starts.
    let _push_guard = push_idle.track_push_port(target_port);
    let dial_result = {
        let _dial_slot = dial_slot;
        dial_tcp(&target, &config).await
    };
    let target_stream = match dial_result {
        Ok(stream) => stream,
        Err(error) => {
            let claimed = {
                let mut guard = lock_stream_overflow(&overflow);
                let claimed = guard.claim_close();
                overflow.block_fast_path();
                claimed
            };
            if claimed && !send_close(&control_tx, stream_id, error.close_code()).await {
                signal_shutdown(&shutdown_tx);
            }
            let _ = cleanup_tx.send((stream_id, token)).await;
            return;
        }
    };
    apply_push_keepalive(&target_stream, target_port);
    let idle_timeout = tcp_stream_idle_timeout_for_port(config.idle_timeout, target_port);
    run_tcp_stream(
        target_stream,
        stream_id,
        token,
        cleanup_tx,
        to_target_rx,
        overflow,
        low_tx,
        idle_timeout,
    )
    .await;
}

/// Forwards client stream bytes to the target writer with bounded backpressure.
///
/// Uses a lock-free non-blocking `try_send` fast path while overflow is idle.
/// When the per-stream queue is full, the frame is appended to a bounded
/// per-stream overflow queue drained by one task so the demux loop never
/// awaits target backpressure.
fn forward_stream_data(
    streams: &mut HashMap<u32, ActiveStream>,
    control: &mut DemuxControl,
    cleanup_tx: &mpsc::Sender<(u32, u64)>,
    shutdown_tx: &mpsc::Sender<()>,
    stream_id: u32,
    data: Bytes,
) -> bool {
    forward_to_target(
        streams,
        control,
        cleanup_tx,
        shutdown_tx,
        stream_id,
        PendingTargetInput::Data(data),
    )
}

/// Queues a client half-close behind preceding data on the same per-stream
/// channel so the target sees buffered bytes before EOF.
fn forward_stream_half_close(
    streams: &mut HashMap<u32, ActiveStream>,
    control: &mut DemuxControl,
    cleanup_tx: &mpsc::Sender<(u32, u64)>,
    shutdown_tx: &mpsc::Sender<()>,
    stream_id: u32,
) -> bool {
    forward_to_target(
        streams,
        control,
        cleanup_tx,
        shutdown_tx,
        stream_id,
        PendingTargetInput::HalfClose,
    )
}

enum PendingTargetInput {
    Data(Bytes),
    HalfClose,
}

fn forward_to_target(
    streams: &mut HashMap<u32, ActiveStream>,
    control: &mut DemuxControl,
    cleanup_tx: &mpsc::Sender<(u32, u64)>,
    shutdown_tx: &mpsc::Sender<()>,
    stream_id: u32,
    input: PendingTargetInput,
) -> bool {
    let Some(entry) = streams.get(&stream_id) else {
        return control.send_close(stream_id, CloseCode::Reset);
    };
    let StreamKind::Tcp {
        to_target,
        overflow,
    } = &entry.kind
    else {
        return control.send_close(stream_id, CloseCode::Rejected);
    };
    let token = entry.token;
    let to_target = to_target.clone();
    let overflow = Arc::clone(overflow);
    let mut input = match input {
        PendingTargetInput::HalfClose => TargetInput::HalfClose,
        PendingTargetInput::Data(data) => {
            let Some(data) = overflow.charge_data(data) else {
                let claimed = {
                    let mut overflow_guard = lock_stream_overflow(&overflow);
                    if !overflow_guard.alive {
                        overflow.block_fast_path();
                        return true;
                    }
                    overflow_guard.kill();
                    overflow.block_fast_path();
                    true
                };
                if claimed {
                    remove_stream(streams, stream_id);
                    return control.send_close(stream_id, CloseCode::Timeout);
                }
                return true;
            };
            TargetInput::Data(data)
        }
    };

    if overflow.fast_path_ready() {
        match to_target.try_send(input) {
            Ok(()) => return true,
            Err(mpsc::error::TrySendError::Full(returned)) => input = returned,
            Err(mpsc::error::TrySendError::Closed(_)) => {
                // The stream task exited after queueing its own close frame; drop
                // the stale map entry without sending a duplicate close.
                {
                    let mut overflow_guard = lock_stream_overflow(&overflow);
                    overflow_guard.kill();
                }
                overflow.block_fast_path();
                remove_stream(streams, stream_id);
                return true;
            }
        }
    }

    let (remove, close_code, start_drain) = {
        let mut overflow_guard = lock_stream_overflow(&overflow);
        if !overflow_guard.alive {
            overflow.block_fast_path();
            return true;
        }
        if overflow_guard.forwarding || !overflow_guard.queue.is_empty() {
            if overflow_guard.enqueue(input) {
                overflow.block_fast_path();
                (false, None, false)
            } else {
                overflow_guard.kill();
                overflow.block_fast_path();
                (true, Some(CloseCode::Timeout), false)
            }
        } else {
            match to_target.try_send(input) {
                Ok(()) => return true,
                Err(mpsc::error::TrySendError::Full(input)) => {
                    if overflow_guard.enqueue(input) {
                        overflow_guard.forwarding = true;
                        overflow.block_fast_path();
                        (false, None, true)
                    } else {
                        overflow_guard.kill();
                        overflow.block_fast_path();
                        (true, Some(CloseCode::Timeout), false)
                    }
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    // The stream task exited after queueing its own close frame; drop
                    // the stale map entry without sending a duplicate close.
                    overflow_guard.kill();
                    overflow.block_fast_path();
                    (true, None, false)
                }
            }
        }
    };
    if remove {
        remove_stream(streams, stream_id);
    }
    if let Some(code) = close_code {
        return control.send_close(stream_id, code);
    }
    if start_drain {
        spawn_overflow_drain(
            to_target,
            overflow,
            control.control.clone(),
            cleanup_tx.clone(),
            shutdown_tx.clone(),
            stream_id,
            token,
        );
    }
    true
}

/// Drains one stream's bounded overflow queue in FIFO order.
#[allow(clippy::too_many_arguments)]
fn spawn_overflow_drain(
    to_target: mpsc::Sender<TargetInput>,
    overflow: Arc<SharedOverflow>,
    out_tx: mpsc::Sender<Frame>,
    cleanup_tx: mpsc::Sender<(u32, u64)>,
    shutdown_tx: mpsc::Sender<()>,
    stream_id: u32,
    token: u64,
) {
    tokio::spawn(async move {
        loop {
            let input = {
                let mut guard = lock_stream_overflow(&overflow);
                if !guard.alive {
                    guard.clear_queue();
                    overflow.block_fast_path();
                    return;
                }
                let Some(input) = guard.pop_front() else {
                    guard.forwarding = false;
                    overflow.allow_fast_path();
                    return;
                };
                input
            };
            match timeout(STREAM_SEND_TIMEOUT, to_target.send(input)).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => {
                    // The stream task exited after queueing its own close frame;
                    // drop pending work without sending a duplicate close.
                    let should_cleanup = {
                        let mut guard = lock_stream_overflow(&overflow);
                        let was_alive = guard.alive;
                        guard.kill();
                        overflow.block_fast_path();
                        was_alive
                    };
                    if should_cleanup {
                        let _ = cleanup_tx.send((stream_id, token)).await;
                    }
                    return;
                }
                Err(_) => {
                    let claimed = {
                        let mut guard = lock_stream_overflow(&overflow);
                        let claimed = guard.claim_close();
                        overflow.block_fast_path();
                        claimed
                    };
                    if claimed {
                        if !send_close(&out_tx, stream_id, CloseCode::Timeout).await {
                            signal_shutdown(&shutdown_tx);
                        }
                        let _ = cleanup_tx.send((stream_id, token)).await;
                    }
                    return;
                }
            }
        }
    });
}

/// Sends one UDP datagram while re-checking stream liveness before each
/// non-blocking send attempt. Cancellation follows only stream liveness so
/// cache changes for other targets never cancel a retry.
async fn send_udp_gated(
    state: &Arc<Mutex<UdpStreamState>>,
    socket: &UdpSocket,
    data: &[u8],
    dest: SocketAddr,
    dial_timeout: Duration,
) -> UdpSendOutcome {
    let send = async {
        loop {
            let attempt = {
                let guard = lock_udp_state(state);
                if !guard.alive {
                    return UdpSendOutcome::Cancelled;
                }
                socket.try_send_to(data, dest)
            };
            match attempt {
                Ok(_) => return UdpSendOutcome::Sent,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    if socket.writable().await.is_err() {
                        return UdpSendOutcome::Failed;
                    }
                }
                Err(_) => return UdpSendOutcome::Failed,
            }
        }
    };
    match timeout(dial_timeout, send).await {
        Ok(outcome) => outcome,
        Err(_) => UdpSendOutcome::Timeout,
    }
}

/// Claims the stream under the state lock when it is alive, then awaits a
/// bounded close enqueue so a temporarily full queue delays the close instead
/// of shutting down unrelated flows.
#[allow(clippy::too_many_arguments)]
async fn close_udp_stream_if_alive(
    state: &Arc<Mutex<UdpStreamState>>,
    out_tx: &mpsc::Sender<Frame>,
    cleanup_tx: &mpsc::Sender<(u32, u64)>,
    shutdown_tx: &mpsc::Sender<()>,
    stream_id: u32,
    token: u64,
    code: CloseCode,
) {
    let Ok(permit) = cleanup_tx.reserve().await else {
        return;
    };
    {
        let mut guard = lock_udp_state(state);
        if !guard.alive {
            return;
        }
        guard.alive = false;
    }
    if send_close(out_tx, stream_id, code).await {
        permit.send((stream_id, token));
    } else {
        signal_shutdown(shutdown_tx);
    }
}

enum UdpSendOutcome {
    Sent,
    Cancelled,
    Timeout,
    Failed,
}

enum UdpDispatchOutcome {
    /// The datagram was sent or queued for a bounded retry.
    Accepted,
    /// A bounded domain lookup started; activity refreshes on success.
    Pending,
    /// The datagram was rejected or dropped without closing the stream.
    Dropped,
    /// Fatal stream-local failure requiring a close frame.
    Close(CloseCode),
}

#[derive(Clone)]
struct UdpStreamContext {
    stream_id: u32,
    token: u64,
    cleanup_tx: mpsc::Sender<(u32, u64)>,
    out_tx: mpsc::Sender<Frame>,
    shutdown_tx: mpsc::Sender<()>,
    config: Arc<V2ServerConfig>,
    udp_ops: Arc<Semaphore>,
    activity_tx: mpsc::Sender<()>,
}

/// Performs the non-blocking fast-path send for an allowed destination and
/// falls back to one bounded off-loop retry on `WouldBlock`.
fn send_udp_ready(
    socket: &Arc<UdpSocket>,
    state: &Arc<Mutex<UdpStreamState>>,
    data: Bytes,
    dest: SocketAddr,
    ctx: &UdpStreamContext,
) -> UdpDispatchOutcome {
    let send_result = {
        let guard = lock_udp_state(state);
        if !guard.alive {
            return UdpDispatchOutcome::Dropped;
        }
        socket.try_send_to(&data, dest)
    };
    match send_result {
        Ok(_) => UdpDispatchOutcome::Accepted,
        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
            if let Ok(permit) = Arc::clone(&ctx.udp_ops).try_acquire_owned() {
                let state = Arc::clone(state);
                let socket = Arc::clone(socket);
                let ctx = ctx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let dial_timeout = ctx.config.dial_timeout;
                    match send_udp_gated(&state, &socket, &data, dest, dial_timeout).await {
                        UdpSendOutcome::Sent | UdpSendOutcome::Cancelled => {}
                        UdpSendOutcome::Failed => {
                            close_udp_stream_if_alive(
                                &state,
                                &ctx.out_tx,
                                &ctx.cleanup_tx,
                                &ctx.shutdown_tx,
                                ctx.stream_id,
                                ctx.token,
                                CloseCode::Reset,
                            )
                            .await;
                        }
                        UdpSendOutcome::Timeout => {
                            close_udp_stream_if_alive(
                                &state,
                                &ctx.out_tx,
                                &ctx.cleanup_tx,
                                &ctx.shutdown_tx,
                                ctx.stream_id,
                                ctx.token,
                                CloseCode::Timeout,
                            )
                            .await;
                        }
                    }
                });
            }
            UdpDispatchOutcome::Accepted
        }
        Err(_) => UdpDispatchOutcome::Close(CloseCode::Reset),
    }
}

/// Sends one UDP datagram on a bound socket without awaiting in the demux loop.
///
/// Literal and cached destinations use a non-blocking `try_send_to` fast path.
/// Domain cache misses and `WouldBlock` sends acquire a permit from `udp_ops`
/// (dropping on saturation). The per-stream target cache is bounded, literal
/// entries have no TTL, domain entries expire lazily after 30 seconds, and at
/// most one lookup is in flight per target. When `initial` is true, a domain
/// resolution failure closes the new stream with the mapped close code; for an
/// existing stream it drops only the datagram.
fn dispatch_udp_datagram(
    socket: &Arc<UdpSocket>,
    state: &Arc<Mutex<UdpStreamState>>,
    target: &TargetAddr,
    data: Bytes,
    ctx: &UdpStreamContext,
    initial: bool,
) -> UdpDispatchOutcome {
    let now = tokio::time::Instant::now();
    let mut ready_dest = None;
    let mut domain_miss = false;
    {
        let mut guard = lock_udp_state(state);
        if !guard.alive {
            return UdpDispatchOutcome::Dropped;
        }
        prune_expired_udp_targets(&mut guard, now);
        match target {
            TargetAddr::Ipv4(ip, port) => {
                if !udp_egress_allows(&ctx.config, *ip) {
                    return UdpDispatchOutcome::Dropped;
                }
                let dest = SocketAddr::from((*ip, *port));
                if cache_literal_udp_target(&mut guard, target, dest, now).is_none() {
                    return UdpDispatchOutcome::Dropped;
                }
                ready_dest = Some(dest);
            }
            TargetAddr::Domain(_, _) => {
                if let Some(dest) = udp_cache_hit(&guard, target, now) {
                    ready_dest = Some(dest);
                } else if guard
                    .targets
                    .get(target)
                    .is_some_and(|entry| entry.resolving)
                {
                    return UdpDispatchOutcome::Dropped;
                } else {
                    domain_miss = true;
                }
            }
        }
    }
    if let Some(dest) = ready_dest {
        return send_udp_ready(socket, state, data, dest, ctx);
    }
    if !domain_miss {
        return UdpDispatchOutcome::Dropped;
    }

    // Domain cache miss: single-flight bounded resolution off the demux loop.
    let Ok(permit) = Arc::clone(&ctx.udp_ops).try_acquire_owned() else {
        return UdpDispatchOutcome::Dropped;
    };
    let lookup = {
        let mut guard = lock_udp_state(state);
        if !guard.alive {
            return UdpDispatchOutcome::Dropped;
        }
        prune_expired_udp_targets(&mut guard, now);
        let existing = guard
            .targets
            .get(target)
            .map(|entry| (entry.resolving, entry.dest));
        match existing {
            Some((true, _)) => Err(None),
            Some((false, dest)) => Err(Some(dest)),
            None => {
                if !ensure_udp_target_capacity(&mut guard, now) {
                    Err(None)
                } else {
                    let token = guard.fresh_token();
                    guard.targets.insert(
                        target.clone(),
                        CachedUdpTarget {
                            dest: SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
                            expires_at: None,
                            resolving: true,
                            token,
                        },
                    );
                    Ok(token)
                }
            }
        }
    };
    let token = match lookup {
        Ok(token) => token,
        Err(Some(dest)) => {
            drop(permit);
            return send_udp_ready(socket, state, data, dest, ctx);
        }
        Err(None) => return UdpDispatchOutcome::Dropped,
    };
    let target = target.clone();
    let ctx = ctx.clone();
    let state = Arc::clone(state);
    let socket = Arc::clone(socket);
    tokio::spawn(async move {
        let _permit = permit;
        match resolve_target(&target, &ctx.config).await {
            Ok(addresses) => match addresses.first().copied() {
                Some(dest) => {
                    let now = tokio::time::Instant::now();
                    let expires = now.checked_add(UDP_TARGET_CACHE_TTL).unwrap_or(now);
                    let applied = {
                        let mut guard = lock_udp_state(&state);
                        complete_udp_dns_lookup(&mut guard, &target, token, Some((dest, expires)))
                    };
                    if !applied {
                        return;
                    }
                    match send_udp_gated(&state, &socket, &data, dest, ctx.config.dial_timeout)
                        .await
                    {
                        UdpSendOutcome::Sent => {
                            let _ = ctx.activity_tx.try_send(());
                        }
                        UdpSendOutcome::Cancelled => {}
                        UdpSendOutcome::Failed => {
                            close_udp_stream_if_alive(
                                &state,
                                &ctx.out_tx,
                                &ctx.cleanup_tx,
                                &ctx.shutdown_tx,
                                ctx.stream_id,
                                ctx.token,
                                CloseCode::Reset,
                            )
                            .await;
                        }
                        UdpSendOutcome::Timeout => {
                            close_udp_stream_if_alive(
                                &state,
                                &ctx.out_tx,
                                &ctx.cleanup_tx,
                                &ctx.shutdown_tx,
                                ctx.stream_id,
                                ctx.token,
                                CloseCode::Timeout,
                            )
                            .await;
                        }
                    }
                }
                None => {
                    finish_udp_lookup_failure(
                        &state,
                        &target,
                        token,
                        initial,
                        CloseCode::Rejected,
                        &ctx,
                    )
                    .await;
                }
            },
            Err(error) => {
                finish_udp_lookup_failure(
                    &state,
                    &target,
                    token,
                    initial,
                    error.close_code(),
                    &ctx,
                )
                .await;
            }
        }
    });
    UdpDispatchOutcome::Pending
}

async fn finish_udp_lookup_failure(
    state: &Arc<Mutex<UdpStreamState>>,
    target: &TargetAddr,
    token: u64,
    initial: bool,
    code: CloseCode,
    ctx: &UdpStreamContext,
) {
    let should_close = {
        let mut guard = lock_udp_state(state);
        if !guard.alive {
            return;
        }
        complete_udp_dns_lookup(&mut guard, target, token, None);
        initial
    };
    if should_close {
        close_udp_stream_if_alive(
            state,
            &ctx.out_tx,
            &ctx.cleanup_tx,
            &ctx.shutdown_tx,
            ctx.stream_id,
            ctx.token,
            code,
        )
        .await;
    }
}

/// Binds one UDP stream off the demux loop, then runs its send/reply lifecycle.
#[allow(clippy::too_many_arguments)]
async fn run_pending_udp_stream(
    stream_id: u32,
    token: u64,
    cleanup_tx: mpsc::Sender<(u32, u64)>,
    control_tx: mpsc::Sender<Frame>,
    udp: UdpOutbound,
    shutdown_tx: mpsc::Sender<()>,
    config: Arc<V2ServerConfig>,
    udp_ops: Arc<Semaphore>,
    state: Arc<Mutex<UdpStreamState>>,
    socket_slot: Arc<UdpSocketSlot>,
    activity_tx: mpsc::Sender<()>,
    activity_rx: mpsc::Receiver<()>,
    target: TargetAddr,
    data: Bytes,
    _udp_slot: StreamSlotGuard,
    _reply_buffer_charge: UdpReceiveCharge,
) {
    let ctx = UdpStreamContext {
        stream_id,
        token,
        cleanup_tx: cleanup_tx.clone(),
        out_tx: control_tx.clone(),
        shutdown_tx: shutdown_tx.clone(),
        config: Arc::clone(&config),
        udp_ops: Arc::clone(&udp_ops),
        activity_tx,
    };
    let socket = match bind_udp_socket(config.dial_timeout).await {
        Ok(socket) => Arc::new(socket),
        Err(error) => {
            let send = {
                let mut guard = lock_udp_state(&state);
                if guard.alive {
                    guard.alive = false;
                    true
                } else {
                    false
                }
            };
            if send {
                if !send_close(&control_tx, stream_id, error.close_code()).await {
                    signal_shutdown(&shutdown_tx);
                }
                let _ = cleanup_tx.send((stream_id, token)).await;
            }
            return;
        }
    };
    if !lock_udp_state(&state).alive {
        return;
    }
    let mut close_outcome = None;
    match dispatch_udp_datagram(&socket, &state, &target, data, &ctx, true) {
        UdpDispatchOutcome::Accepted
        | UdpDispatchOutcome::Pending
        | UdpDispatchOutcome::Dropped => {}
        UdpDispatchOutcome::Close(code) => close_outcome = Some(code),
    }
    if close_outcome.is_none() {
        for pending in socket_slot.install(Arc::clone(&socket)) {
            let UdpPendingDatagram {
                target: pending_target,
                data: pending_data,
                _charge,
            } = pending;
            match dispatch_udp_datagram(&socket, &state, &pending_target, pending_data, &ctx, false)
            {
                UdpDispatchOutcome::Accepted => {
                    let _ = ctx.activity_tx.try_send(());
                }
                UdpDispatchOutcome::Pending | UdpDispatchOutcome::Dropped => {}
                UdpDispatchOutcome::Close(code) => {
                    close_outcome = Some(code);
                    break;
                }
            }
        }
    }
    if let Some(code) = close_outcome {
        let send = {
            let mut guard = lock_udp_state(&state);
            if guard.alive {
                guard.alive = false;
                true
            } else {
                false
            }
        };
        if send {
            if !send_close(&control_tx, stream_id, code).await {
                signal_shutdown(&shutdown_tx);
            }
            let _ = cleanup_tx.send((stream_id, token)).await;
        }
        return;
    }
    run_udp_reply_loop(
        socket,
        stream_id,
        token,
        cleanup_tx,
        control_tx,
        udp,
        shutdown_tx,
        activity_rx,
        UdpEgressPolicy::from_config(&config),
        UDP_IDLE_TIMEOUT,
    )
    .await;
}

/// Processes one UDP datagram and lazily starts a per-stream IPv4 socket bind.
///
/// The demux loop only does synchronous validation and a non-blocking send on
/// an already-bound socket. The initial bind, domain lookup, and blocked sends
/// run in bounded tasks so one slow UDP flow cannot stall `Ping` or other
/// streams.
#[allow(clippy::too_many_arguments)]
fn handle_udp_datagram(
    streams: &mut HashMap<u32, ActiveStream>,
    cleanup: StreamCleanup<'_>,
    control: &mut DemuxControl,
    udp: &UdpOutbound,
    config: &Arc<V2ServerConfig>,
    user_name: &str,
    udp_ops: &Arc<Semaphore>,
    stream_id: u32,
    target: TargetAddr,
    data: Bytes,
) -> bool {
    let existing = match streams.get(&stream_id) {
        Some(ActiveStream {
            token: entry_token,
            kind:
                StreamKind::Udp {
                    socket,
                    state,
                    activity_tx,
                },
            ..
        }) => Some((
            *entry_token,
            Arc::clone(socket),
            Arc::clone(state),
            activity_tx.clone(),
        )),
        Some(_) => return control.send_close(stream_id, CloseCode::Rejected),
        None => None,
    };

    let Some((stream_token, socket_slot, state, activity_tx)) = existing else {
        if streams.len() >= config.stream_limit() {
            return control.send_close(stream_id, CloseCode::Rejected);
        }
        // Literal IPv4 egress check runs synchronously with zero I/O.
        if let TargetAddr::Ipv4(ip, _) = &target
            && !udp_egress_allows(config, *ip)
        {
            return control.send_close(stream_id, CloseCode::EgressBlocked);
        }
        let Some(udp_slot) = config.try_acquire_udp_stream(user_name) else {
            return control.send_close(stream_id, CloseCode::Rejected);
        };
        let Some(reply_buffer_charge) =
            UdpReceiveCharge::try_new(&config.udp_receive_budget, MAX_FRAME_PAYLOAD)
        else {
            drop(udp_slot);
            return control.send_close(stream_id, CloseCode::Rejected);
        };
        let state = Arc::new(Mutex::new(UdpStreamState::new()));
        let socket_slot = Arc::new(UdpSocketSlot::pending(Arc::clone(
            &config.udp_receive_budget,
        )));
        let (activity_tx, activity_rx) = mpsc::channel::<()>(1);
        let token = cleanup.token;
        let task = tokio::spawn(run_pending_udp_stream(
            stream_id,
            token,
            cleanup.tx.clone(),
            control.control.clone(),
            udp.clone(),
            cleanup.shutdown.clone(),
            Arc::clone(config),
            Arc::clone(udp_ops),
            Arc::clone(&state),
            Arc::clone(&socket_slot),
            activity_tx.clone(),
            activity_rx,
            target,
            data,
            udp_slot.clone(),
            reply_buffer_charge.clone(),
        ));
        streams.insert(
            stream_id,
            ActiveStream {
                token,
                kind: StreamKind::Udp {
                    socket: socket_slot,
                    state,
                    activity_tx,
                },
                task,
                _slot: Some(udp_slot),
                _receive_charge: Some(reply_buffer_charge),
            },
        );
        return true;
    };

    if let TargetAddr::Ipv4(ip, _) = &target
        && !udp_egress_allows(config, *ip)
    {
        return true;
    }
    let socket = match socket_slot.get_or_queue(&target, &data) {
        UdpSlotQueue::Ready(socket) => socket,
        UdpSlotQueue::Queued => {
            if matches!(&target, TargetAddr::Ipv4(_, _)) {
                let _ = activity_tx.try_send(());
            }
            return true;
        }
        UdpSlotQueue::Full => return true,
    };
    let ctx = UdpStreamContext {
        stream_id,
        token: stream_token,
        cleanup_tx: cleanup.tx.clone(),
        out_tx: control.control.clone(),
        shutdown_tx: cleanup.shutdown.clone(),
        config: Arc::clone(config),
        udp_ops: Arc::clone(udp_ops),
        activity_tx,
    };
    match dispatch_udp_datagram(&socket, &state, &target, data, &ctx, false) {
        UdpDispatchOutcome::Accepted => {
            let _ = ctx.activity_tx.try_send(());
            true
        }
        UdpDispatchOutcome::Pending | UdpDispatchOutcome::Dropped => true,
        UdpDispatchOutcome::Close(code) => {
            remove_stream(streams, stream_id);
            control.send_close(stream_id, code)
        }
    }
}

struct StreamRelayState {
    origin: tokio::time::Instant,
    last_activity_ns: AtomicU64,
    client_done: AtomicBool,
    target_done: AtomicBool,
    upload_op_pending: AtomicBool,
    upload_op_done: Notify,
}

struct UploadOpGuard<'a> {
    state: &'a StreamRelayState,
}

impl Drop for UploadOpGuard<'_> {
    fn drop(&mut self) {
        self.state.upload_op_pending.store(false, Ordering::Release);
        self.state.upload_op_done.notify_one();
    }
}

impl StreamRelayState {
    fn new() -> Self {
        Self {
            origin: tokio::time::Instant::now(),
            last_activity_ns: AtomicU64::new(0),
            client_done: AtomicBool::new(false),
            target_done: AtomicBool::new(false),
            upload_op_pending: AtomicBool::new(false),
            upload_op_done: Notify::new(),
        }
    }

    fn now_ns(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    fn touch(&self) {
        self.last_activity_ns
            .store(self.now_ns(), Ordering::Release);
    }

    fn begin_upload_op(&self) -> UploadOpGuard<'_> {
        self.upload_op_pending.store(true, Ordering::Release);
        self.touch();
        UploadOpGuard { state: self }
    }

    fn remaining(&self, idle_timeout: Duration) -> Option<Duration> {
        let idle_ns = u64::try_from(idle_timeout.as_nanos()).unwrap_or(u64::MAX);
        let elapsed = self
            .now_ns()
            .saturating_sub(self.last_activity_ns.load(Ordering::Acquire));
        (elapsed < idle_ns).then(|| Duration::from_nanos(idle_ns - elapsed))
    }
}

enum UploadOutcome {
    ClientDone,
    Closed,
    Error(CloseCode),
}

enum DownloadOutcome {
    TargetEof,
    Closed,
    Error(CloseCode),
}

async fn relay_upload(
    mut target_write: impl AsyncWrite + Unpin,
    mut outbound: mpsc::Receiver<TargetInput>,
    state: Arc<StreamRelayState>,
) -> UploadOutcome {
    let mut write_buf = Vec::new();
    let mut charges: Vec<UploadCharge> = Vec::with_capacity(MAX_STREAM_WRITE_FRAMES);
    let mut pending: Option<TargetInput> = None;
    let mut client_done = false;
    loop {
        let input = if let Some(input) = pending.take() {
            input
        } else {
            match outbound.recv().await {
                Some(input) => input,
                None => return UploadOutcome::Closed,
            }
        };
        match input {
            TargetInput::Data(data) => {
                if client_done {
                    return UploadOutcome::Error(CloseCode::Reset);
                }
                charges.clear();
                let (data, charge) = data.into_parts();
                write_buf.clear();
                write_buf.extend_from_slice(&data);
                charges.push(charge);
                let mut frames = 1usize;
                while frames < MAX_STREAM_WRITE_FRAMES {
                    match outbound.try_recv() {
                        Ok(TargetInput::Data(next))
                            if write_buf.len().saturating_add(next.len())
                                <= MAX_STREAM_WRITE_BYTES =>
                        {
                            let (next_data, next_charge) = next.into_parts();
                            write_buf.extend_from_slice(&next_data);
                            charges.push(next_charge);
                            frames += 1;
                        }
                        Ok(input) => {
                            pending = Some(input);
                            break;
                        }
                        Err(_) => break,
                    }
                }
                let _op = state.begin_upload_op();
                let result = timeout(STREAM_SEND_TIMEOUT, target_write.write_all(&write_buf)).await;
                charges.clear();
                match result {
                    Ok(Ok(())) => state.touch(),
                    Ok(Err(_)) => return UploadOutcome::Error(CloseCode::Reset),
                    Err(_) => return UploadOutcome::Error(CloseCode::Timeout),
                }
            }
            TargetInput::HalfClose => {
                if client_done {
                    continue;
                }
                let _op = state.begin_upload_op();
                match timeout(STREAM_SEND_TIMEOUT, target_write.shutdown()).await {
                    Ok(Ok(())) => {
                        client_done = true;
                        state.client_done.store(true, Ordering::Release);
                        state.touch();
                        if state.target_done.load(Ordering::Acquire) {
                            return UploadOutcome::ClientDone;
                        }
                    }
                    Ok(Err(_)) => return UploadOutcome::Error(CloseCode::Reset),
                    Err(_) => return UploadOutcome::Error(CloseCode::Timeout),
                }
            }
        }
    }
}

async fn relay_download(
    mut target_read: impl AsyncRead + Unpin,
    out_tx: mpsc::Sender<Frame>,
    stream_id: u32,
    state: Arc<StreamRelayState>,
) -> DownloadOutcome {
    let mut buf = BytesMut::with_capacity(MAX_TLS_ALIGNED_STREAM_PAYLOAD);
    loop {
        if buf.capacity() < MAX_TLS_ALIGNED_STREAM_PAYLOAD {
            buf.reserve(MAX_TLS_ALIGNED_STREAM_PAYLOAD);
        }
        let mut limited_read = (&mut target_read).take(MAX_TLS_ALIGNED_STREAM_PAYLOAD as u64);
        match limited_read.read_buf(&mut buf).await {
            Ok(0) => {
                if out_tx
                    .send(Frame::StreamHalfClose { stream_id })
                    .await
                    .is_err()
                {
                    return DownloadOutcome::Closed;
                }
                state.target_done.store(true, Ordering::Release);
                state.touch();
                return DownloadOutcome::TargetEof;
            }
            Ok(_) => {
                state.touch();
                let data = if buf.len() <= MAX_TLS_ALIGNED_STREAM_PAYLOAD / 2 {
                    let data = Bytes::copy_from_slice(&buf);
                    buf.clear();
                    data
                } else {
                    buf.split().freeze()
                };
                if out_tx
                    .send(Frame::StreamData { stream_id, data })
                    .await
                    .is_err()
                {
                    return DownloadOutcome::Closed;
                }
            }
            Err(_) => return DownloadOutcome::Error(CloseCode::Reset),
        }
    }
}

/// Pumps bytes between one client stream id and its connected TCP target.
///
/// The upload and download directions run concurrently so target write
/// backpressure cannot stall target-to-client reads. Client `StreamHalfClose`
/// shuts down only the target write half; target EOF sends `StreamHalfClose`
/// and stops target reads while client writes continue. A terminal
/// `StreamClose` is sent once both directions finish or on error, and idle
/// targets close with `Normal` after `idle_timeout`.
#[allow(clippy::too_many_arguments)]
async fn run_tcp_stream(
    stream: TcpStream,
    stream_id: u32,
    token: u64,
    cleanup_tx: mpsc::Sender<(u32, u64)>,
    outbound: mpsc::Receiver<TargetInput>,
    overflow: Arc<SharedOverflow>,
    out_tx: mpsc::Sender<Frame>,
    idle_timeout: Duration,
) {
    let (target_read, target_write) = stream.into_split();
    let state = Arc::new(StreamRelayState::new());
    let mut upload = Box::pin(relay_upload(target_write, outbound, Arc::clone(&state)));
    let mut download = Box::pin(relay_download(
        target_read,
        out_tx.clone(),
        stream_id,
        Arc::clone(&state),
    ));
    let mut upload_active = true;
    let mut download_active = true;
    let close_code = loop {
        if state.client_done.load(Ordering::Acquire) && state.target_done.load(Ordering::Acquire) {
            break Some(CloseCode::Normal);
        }
        if !upload_active && !download_active {
            break Some(CloseCode::Normal);
        }
        let remaining = if state.upload_op_pending.load(Ordering::Acquire) {
            STREAM_SEND_TIMEOUT
        } else {
            let Some(remaining) = state.remaining(idle_timeout) else {
                break Some(CloseCode::Normal);
            };
            remaining
        };
        let idle = tokio::time::sleep(remaining);
        tokio::pin!(idle);
        let upload_done = state.upload_op_done.notified();
        tokio::pin!(upload_done);
        tokio::select! {
            () = &mut upload_done => continue,
            () = &mut idle => {
                if !state.upload_op_pending.load(Ordering::Acquire)
                    && state.remaining(idle_timeout).is_none()
                {
                    break Some(CloseCode::Normal);
                }
            }
            outcome = &mut upload, if upload_active => {
                upload_active = false;
                match outcome {
                    UploadOutcome::ClientDone => {
                        if state.target_done.load(Ordering::Acquire) {
                            break Some(CloseCode::Normal);
                        }
                    }
                    UploadOutcome::Closed => break None,
                    UploadOutcome::Error(code) => break Some(code),
                }
            }
            outcome = &mut download, if download_active => {
                download_active = false;
                match outcome {
                    DownloadOutcome::TargetEof => {
                        if state.client_done.load(Ordering::Acquire) {
                            break Some(CloseCode::Normal);
                        }
                    }
                    DownloadOutcome::Closed => break None,
                    DownloadOutcome::Error(code) => break Some(code),
                }
            }
        }
    };
    drop(upload);
    drop(download);
    let claimed_close = {
        let mut guard = lock_stream_overflow(&overflow);
        let claimed = match close_code {
            Some(_) => guard.claim_close(),
            None => {
                guard.kill();
                false
            }
        };
        overflow.block_fast_path();
        claimed
    };
    if claimed_close && let Some(code) = close_code {
        let _ = out_tx.send(Frame::StreamClose { stream_id, code }).await;
    }
    let _ = cleanup_tx.send((stream_id, token)).await;
}

/// Forwards reply datagrams from a per-stream UDP socket back to the client.
///
/// Labels each reply with the actual IPv4 `peer` returned by `recv_from`,
/// resets the idle deadline on client datagrams or upstream replies, closes
/// timed-out streams with [`CloseCode::Timeout`], and drops a single reply
/// datagram on transient outbound saturation rather than tearing down the flow.
/// When private egress is disabled, replies from private peer addresses are
/// dropped before activity refresh or enqueue. Replies go to the bounded UDP
/// lane and control notifications go to the dedicated control lane so a full
/// UDP queue never delays a close or `Pong`.
#[allow(clippy::too_many_arguments)]
async fn run_udp_reply_loop(
    socket: Arc<UdpSocket>,
    stream_id: u32,
    token: u64,
    cleanup_tx: mpsc::Sender<(u32, u64)>,
    control_tx: mpsc::Sender<Frame>,
    udp: UdpOutbound,
    shutdown_tx: mpsc::Sender<()>,
    mut activity_rx: mpsc::Receiver<()>,
    egress: UdpEgressPolicy,
    idle_timeout: Duration,
) {
    let mut buf = vec![0u8; MAX_FRAME_PAYLOAD];
    let mut priority = UdpPriorityTracker::default();
    let mut activity_open = true;
    let idle = tokio::time::sleep(idle_timeout);
    tokio::pin!(idle);
    let mut idle_reset = IdleReset::new(idle_timeout);
    loop {
        let received = {
            let recv = socket.recv_from(&mut buf);
            tokio::pin!(recv);
            loop {
                tokio::select! {
                    result = &mut recv => break Some(result),
                    () = &mut idle => break None,
                    activity = activity_rx.recv(), if activity_open => match activity {
                        Some(()) => {
                            if let Some(next) = idle_reset.refresh() {
                                idle.as_mut().reset(next);
                            }
                        }
                        None => activity_open = false,
                    },
                }
            }
        };
        let Some(result) = received else {
            if !send_close(&control_tx, stream_id, CloseCode::Timeout).await {
                signal_shutdown(&shutdown_tx);
            }
            break;
        };
        let Ok((read, peer)) = result else {
            if !send_close(&control_tx, stream_id, CloseCode::Reset).await {
                signal_shutdown(&shutdown_tx);
            }
            break;
        };
        let SocketAddr::V4(v4) = peer else {
            continue;
        };
        if !egress.allows_ipv4(*v4.ip()) {
            continue;
        }
        if let Some(next) = idle_reset.refresh() {
            idle.as_mut().reset(next);
        }
        if control_tx.is_closed() || udp.is_closed() {
            break;
        }
        let class = priority.classify(Instant::now(), v4.port(), read);
        let frame = Frame::UdpDatagram {
            stream_id,
            target: TargetAddr::Ipv4(*v4.ip(), v4.port()),
            data: Bytes::copy_from_slice(&buf[..read]),
        };
        // The writer releases the reservation when it dequeues the frame.
        match udp.enqueue(frame, class) {
            UdpEnqueueOutcome::Sent | UdpEnqueueOutcome::Dropped => {}
            UdpEnqueueOutcome::Closed => break,
        }
    }
    let _ = cleanup_tx.send((stream_id, token)).await;
}

/// Resolves a target to bounded IPv4 addresses while enforcing egress policy.
async fn resolve_target(
    target: &TargetAddr,
    config: &V2ServerConfig,
) -> Result<Vec<SocketAddr>, TargetError> {
    match target {
        TargetAddr::Ipv4(ip, port) => {
            if !config.allow_private_egress && is_private_egress_ip(IpAddr::V4(*ip)) {
                return Err(TargetError::EgressBlocked);
            }
            Ok(vec![SocketAddr::from((*ip, *port))])
        }
        TargetAddr::Domain(domain, port) => {
            let deadline = match tokio::time::Instant::now().checked_add(config.dial_timeout) {
                Some(deadline) => deadline,
                None => return Err(TargetError::Timeout),
            };
            let entries =
                match crate::dns::lookup_host_until(domain.as_str(), *port, deadline).await {
                    Ok(entries) => entries,
                    Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
                        return Err(TargetError::Timeout);
                    }
                    Err(_) => return Err(TargetError::Rejected),
                };

            let mut addresses = Vec::new();
            let mut blocked = false;
            for address in entries {
                if !matches!(address, SocketAddr::V4(_)) {
                    continue;
                }
                if !config.allow_private_egress && is_private_egress_ip(address.ip()) {
                    blocked = true;
                    continue;
                }
                addresses.push(address);
                if addresses.len() >= MAX_RESOLVED_ADDRS {
                    break;
                }
            }
            if addresses.is_empty() {
                return Err(if blocked {
                    TargetError::EgressBlocked
                } else {
                    TargetError::Rejected
                });
            }
            Ok(addresses)
        }
    }
}

/// Creates and tunes one outbound destination TCP socket.
async fn connect_target_socket(address: SocketAddr) -> std::io::Result<TcpStream> {
    let socket = match address {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Err(error) = beam_sys::set_tcp_maxseg(socket.as_raw_fd(), crate::socket::TARGET_MSS) {
        warn_target_option_once(&TARGET_MAXSEG_WARNED, &error, "TCP_MAXSEG");
    }
    let stream = socket.connect(address).await?;
    apply_target_destination_tuning(&stream);
    Ok(stream)
}

/// Resolves and connects a target TCP stream within a single shared dial deadline.
pub(crate) async fn dial_tcp(
    target: &TargetAddr,
    config: &V2ServerConfig,
) -> Result<TcpStream, TargetError> {
    let deadline = tokio::time::Instant::now().checked_add(config.dial_timeout);
    let addresses = resolve_target(target, config).await?;
    let total = addresses.len().max(1);
    let mut saw_timeout = false;

    for (index, address) in addresses.into_iter().enumerate() {
        let remaining = match deadline {
            Some(deadline) => match deadline.checked_duration_since(tokio::time::Instant::now()) {
                Some(remaining) if !remaining.is_zero() => remaining,
                _ => return Err(TargetError::Timeout),
            },
            None => config.dial_timeout,
        };
        let attempts_left = total.saturating_sub(index).max(1);
        let mut attempt = remaining / u32::try_from(attempts_left).unwrap_or(u32::MAX);
        if attempt.is_zero() {
            attempt = remaining.min(Duration::from_millis(1));
        }
        if attempts_left > 1 {
            attempt = attempt.min(Duration::from_secs(2));
        }
        match timeout(attempt, connect_target_socket(address)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(_)) => {}
            Err(_) => {
                saw_timeout = true;
            }
        }
    }
    if saw_timeout {
        Err(TargetError::Timeout)
    } else {
        Err(TargetError::Rejected)
    }
}

/// Binds an ephemeral IPv4 UDP socket lazily for a stream.
async fn bind_udp_socket(dial_timeout: Duration) -> Result<UdpSocket, TargetError> {
    let bind_addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
    match timeout(dial_timeout, UdpSocket::bind(bind_addr)).await {
        Ok(Ok(socket)) => Ok(socket),
        Ok(Err(_)) => Err(TargetError::Rejected),
        Err(_) => Err(TargetError::Timeout),
    }
}

/// Removes a stream entry, marks UDP streams dead, drops writer sender, and aborts its task.
fn remove_stream(streams: &mut HashMap<u32, ActiveStream>, stream_id: u32) {
    if let Some(entry) = streams.remove(&stream_id) {
        match &entry.kind {
            StreamKind::Tcp { overflow, .. } => {
                lock_stream_overflow(overflow).kill();
                overflow.block_fast_path();
            }
            StreamKind::Udp { state, .. } => lock_udp_state(state).alive = false,
        }
        entry.task.abort();
    }
}

/// Enqueues a critical control frame, waiting at most [`CONTROL_SEND_TIMEOUT`]
/// for a free control-lane slot when the bounded control queue is full.
///
/// Returns `false` only when the writer is closed or the bounded wait expires.
async fn send_control_frame(out_tx: &mpsc::Sender<Frame>, frame: Frame) -> bool {
    match out_tx.try_send(frame) {
        Ok(()) => true,
        Err(mpsc::error::TrySendError::Full(frame)) => matches!(
            timeout(CONTROL_SEND_TIMEOUT, out_tx.send(frame)).await,
            Ok(Ok(()))
        ),
        Err(mpsc::error::TrySendError::Closed(_)) => false,
    }
}

/// Enqueues a `StreamClose` control frame; returns false when the connection
/// must close because the writer is closed or the bounded wait expired.
async fn send_close(out_tx: &mpsc::Sender<Frame>, stream_id: u32, code: CloseCode) -> bool {
    send_control_frame(out_tx, Frame::StreamClose { stream_id, code }).await
}

/// Requests connection shutdown; capacity 1 coalesces concurrent requests.
fn signal_shutdown(shutdown_tx: &mpsc::Sender<()>) {
    let _ = shutdown_tx.try_send(());
}

/// Current Unix time in seconds, saturating to zero before the epoch.
fn now_unix_secs() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_secs(),
        Err(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::AsyncWrite;

    use crate::v2::AUTH_KEY_LEN;
    use crate::v2::auth::{IdentityStore, UserIdentity};
    use zeroize::Zeroizing;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn outer_tcp_tuning_sets_channel_lowats() {
        for (channel, expected) in [
            (ChannelKind::Control, 32 * 1024),
            (ChannelKind::Bulk, 64 * 1024),
            (ChannelKind::Direct, 64 * 1024),
        ] {
            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind listener");
            let addr = listener.local_addr().expect("listener addr");
            let accept = tokio::spawn(async move { listener.accept().await.expect("accept").0 });
            let _client = TcpStream::connect(addr).await.expect("connect");
            let server = accept.await.expect("accept task");
            apply_outer_tcp_tuning(&server, channel);
            assert_eq!(
                beam_sys::get_tcp_notsent_lowat(server.as_raw_fd()).expect("read lowat"),
                expected
            );
        }
    }

    struct MockWriter {
        delay: Option<Duration>,
        sleep: Option<Pin<Box<tokio::time::Sleep>>>,
        writes: Arc<AtomicUsize>,
        shutdowns: Arc<AtomicUsize>,
    }

    impl MockWriter {
        fn stalled() -> (Self, Arc<AtomicUsize>, Arc<AtomicUsize>) {
            let writes = Arc::new(AtomicUsize::new(0));
            let shutdowns = Arc::new(AtomicUsize::new(0));
            (
                Self {
                    delay: None,
                    sleep: None,
                    writes: Arc::clone(&writes),
                    shutdowns: Arc::clone(&shutdowns),
                },
                writes,
                shutdowns,
            )
        }

        fn delayed(delay: Duration) -> (Self, Arc<AtomicUsize>, Arc<AtomicUsize>) {
            let writes = Arc::new(AtomicUsize::new(0));
            let shutdowns = Arc::new(AtomicUsize::new(0));
            (
                Self {
                    delay: Some(delay),
                    sleep: None,
                    writes: Arc::clone(&writes),
                    shutdowns: Arc::clone(&shutdowns),
                },
                writes,
                shutdowns,
            )
        }
    }

    impl AsyncWrite for MockWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            let Some(delay) = this.delay else {
                return Poll::Pending;
            };
            {
                let sleep = this
                    .sleep
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(delay)));
                if sleep.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
            }
            this.sleep = None;
            this.writes.fetch_add(1, Ordering::SeqCst);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.shutdowns.fetch_add(1, Ordering::SeqCst);
            Poll::Ready(Ok(()))
        }
    }

    fn test_identity_key() -> Zeroizing<[u8; AUTH_KEY_LEN]> {
        let mut key_bytes = [0u8; AUTH_KEY_LEN];
        for (index, byte) in key_bytes.iter_mut().enumerate() {
            *byte = (index as u8).wrapping_mul(7).wrapping_add(0x11);
        }
        Zeroizing::new(key_bytes)
    }

    fn test_server_config_and_client_tls() -> (V2ServerConfig, Arc<rustls::ClientConfig>) {
        let (cert, key) =
            crate::v2::tls::generate_self_signed("whatsapp.net").expect("self-signed cert");
        let tls = crate::v2::tls::build_server_config(cert.clone(), key).expect("server tls");
        let client_tls = crate::v2::tls::build_client_config_pinned(cert).expect("client tls");
        let identities = Arc::new(
            IdentityStore::from_identities(vec![UserIdentity {
                name: "test".to_owned(),
                key: test_identity_key(),
            }])
            .expect("identity store"),
        );
        let mut config = V2ServerConfig::new(tls, identities);
        config.allow_private_egress = true;
        (config, client_tls)
    }

    fn test_server_config() -> Arc<V2ServerConfig> {
        Arc::new(test_server_config_and_client_tls().0)
    }

    fn test_udp_egress_allow_private() -> UdpEgressPolicy {
        UdpEgressPolicy {
            allow_private_egress: true,
            allowed_private_udp_target: None,
        }
    }

    fn test_udp_outbound() -> (UdpOutbound, mpsc::Receiver<Frame>, mpsc::Receiver<Frame>) {
        let (priority_tx, priority_rx) = mpsc::channel(UDP_PRIORITY_QUEUE_LIMIT);
        let (bulk_tx, bulk_rx) = mpsc::channel(UDP_BULK_QUEUE_LIMIT);
        (
            UdpOutbound {
                priority: priority_tx,
                bulk: bulk_tx,
                budget: UdpQueueBudget::new(),
            },
            priority_rx,
            bulk_rx,
        )
    }

    fn test_udp_outbound_with_budget(
        budget: UdpQueueBudget,
    ) -> (UdpOutbound, mpsc::Receiver<Frame>, mpsc::Receiver<Frame>) {
        let (priority_tx, priority_rx) = mpsc::channel(UDP_PRIORITY_QUEUE_LIMIT);
        let (bulk_tx, bulk_rx) = mpsc::channel(UDP_BULK_QUEUE_LIMIT);
        (
            UdpOutbound {
                priority: priority_tx,
                bulk: bulk_tx,
                budget,
            },
            priority_rx,
            bulk_rx,
        )
    }

    async fn start_loopback_v2_server(
        config: Arc<V2ServerConfig>,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind server");
        let addr = listener.local_addr().expect("server addr");
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let config = Arc::clone(&config);
                tokio::spawn(async move {
                    let _ = handle_connection(stream, config).await;
                });
            }
        });
        (addr, task)
    }

    async fn open_test_session(
        server_addr: SocketAddr,
        client_tls: Arc<rustls::ClientConfig>,
    ) -> crate::v2::client::V2Session {
        use crate::v2::client::{V2ClientConfig, V2Session};
        let client_config = V2ClientConfig::new(client_tls, "whatsapp.net", test_identity_key());
        V2Session::connect(server_addr, &client_config, ChannelKind::Control)
            .await
            .expect("connect session")
    }

    #[test]
    fn server_stream_cap_is_bounded_and_zero_is_preserved() {
        let (config, _) = test_server_config_and_client_tls();
        assert_eq!(config.max_streams_per_conn, DEFAULT_MAX_STREAMS_PER_CONN);
        assert_eq!(config.stream_limit(), DEFAULT_MAX_STREAMS_PER_CONN);

        let config = config.with_max_streams_per_conn(384);
        assert_eq!(config.max_streams_per_conn, 384);
        assert_eq!(config.stream_limit(), 384);

        let config = config.with_max_streams_per_conn(usize::MAX);
        assert_eq!(config.max_streams_per_conn, MAX_STREAMS_PER_CONN);
        assert_eq!(config.stream_limit(), MAX_STREAMS_PER_CONN);

        let config = config.with_max_streams_per_conn(0);
        assert_eq!(config.stream_limit(), 0);

        let mut config = config.with_max_streams_per_conn(1);
        config.max_streams_per_conn = usize::MAX;
        assert_eq!(config.stream_limit(), MAX_STREAMS_PER_CONN);
    }

    #[test]
    fn direct_cap_is_bounded_and_slots_release() {
        let (config, _) = test_server_config_and_client_tls();
        assert_eq!(config.max_direct_per_user, DEFAULT_MAX_DIRECT_PER_USER);

        let config = config.with_max_direct_per_user(7);
        assert_eq!(config.max_direct_per_user, 7);
        let config = config.with_max_direct_per_user(usize::MAX);
        assert_eq!(config.max_direct_per_user, MAX_DIRECT_PER_USER);

        let config = config.with_max_direct_per_user(1);
        let slot = config
            .try_acquire_direct_slot("alice")
            .expect("first direct slot");
        assert!(config.try_acquire_direct_slot("alice").is_none());
        assert!(config.try_acquire_direct_slot("bob").is_some());
        drop(slot);
        assert!(config.try_acquire_direct_slot("alice").is_some());

        let config = config.with_max_direct_per_user(0);
        assert!(config.try_acquire_direct_slot("alice").is_none());
    }

    #[test]
    fn direct_splice_budget_defaults_none_and_builder_shares_permits() {
        let (config, _) = test_server_config_and_client_tls();
        assert!(config.direct_splice_budget().is_none());

        let permits = Arc::new(Semaphore::new(7));
        let config = config.with_direct_splice_budget(Arc::clone(&permits), 64 * 1024);
        let (stored, pipe_size) = config
            .direct_splice_budget()
            .expect("shared direct splice budget");
        assert!(Arc::ptr_eq(stored, &permits));
        assert_eq!(pipe_size, 64 * 1024);
    }

    #[test]
    fn overflow_budget_enforces_connection_limit_and_releases() {
        let budget = OverflowBudget::new();
        assert!(budget.try_reserve(CONNECTION_OVERFLOW_MAX_BYTES));
        assert!(!budget.try_reserve(1));
        assert_eq!(budget.used(), CONNECTION_OVERFLOW_MAX_BYTES);
        budget.release(1234);
        assert_eq!(budget.used(), CONNECTION_OVERFLOW_MAX_BYTES - 1234);
        assert!(budget.try_reserve(1234));
        assert!(!budget.try_reserve(1));
        budget.release(CONNECTION_OVERFLOW_MAX_BYTES);
        assert_eq!(budget.used(), 0);
        assert!(budget.try_reserve(CONNECTION_OVERFLOW_MAX_BYTES));
    }

    #[test]
    fn two_stream_overflow_queues_share_connection_budget() {
        let budget = Arc::new(OverflowBudget::new());
        let mut first = StreamOverflow::new();
        let mut second = StreamOverflow::new();
        let frame = Bytes::from(vec![0u8; MAX_FRAME_PAYLOAD]);
        for _ in 0..128 {
            let input = TargetInput::charged_data(&budget, frame.clone()).expect("charge");
            assert!(first.enqueue(input));
        }
        for _ in 0..128 {
            let input = TargetInput::charged_data(&budget, frame.clone()).expect("charge");
            assert!(second.enqueue(input));
        }
        assert_eq!(
            budget.used(),
            2 * 128 * MAX_FRAME_PAYLOAD,
            "both streams account to the shared budget"
        );
        assert!(
            TargetInput::charged_data(&budget, frame.clone()).is_none(),
            "a further frame must fail closed at the connection budget"
        );
        assert!(first.alive && second.alive);

        first.kill();
        assert_eq!(budget.used(), 128 * MAX_FRAME_PAYLOAD);
        let input = TargetInput::charged_data(&budget, frame.clone()).expect("charge");
        assert!(second.enqueue(input));
        let popped = second.pop_front().expect("queued frame");
        assert_eq!(popped.data_len(), MAX_FRAME_PAYLOAD);
        assert_eq!(
            budget.used(),
            129 * MAX_FRAME_PAYLOAD,
            "popped frame stays charged until consumed"
        );
        drop(popped);
        assert_eq!(budget.used(), 128 * MAX_FRAME_PAYLOAD);
        second.kill();
        assert_eq!(budget.used(), 0);
    }

    fn test_overflow() -> Arc<SharedOverflow> {
        Arc::new(SharedOverflow::new(Arc::new(OverflowBudget::new())))
    }

    fn domain_state(resolving: bool, token: u64) -> UdpStreamState {
        let mut state = UdpStreamState::new();
        state.targets.insert(
            TargetAddr::Domain("example.com".to_owned(), 53),
            CachedUdpTarget {
                dest: SocketAddr::from(([192, 0, 2, 1], 53)),
                expires_at: Some(tokio::time::Instant::now() + Duration::from_secs(30)),
                resolving,
                token,
            },
        );
        state
    }

    #[test]
    fn udp_target_cache_is_bounded_with_no_ttl_literals_and_lazy_domain_expiry() {
        let now = tokio::time::Instant::now();
        let mut state = UdpStreamState::new();
        for index in 0..UDP_TARGET_CACHE_MAX {
            let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 1000 + index as u16);
            let dest = SocketAddr::from(([127, 0, 0, 1], 1000 + index as u16));
            assert!(cache_literal_udp_target(&mut state, &target, dest, now).is_some());
        }
        assert_eq!(state.targets.len(), UDP_TARGET_CACHE_MAX);
        let extra = TargetAddr::Ipv4(Ipv4Addr::new(127, 0, 0, 2), 2000);
        let extra_dest = SocketAddr::from(([127, 0, 0, 2], 2000));
        assert!(cache_literal_udp_target(&mut state, &extra, extra_dest, now).is_some());
        assert_eq!(state.targets.len(), UDP_TARGET_CACHE_MAX);
        assert_eq!(
            udp_cache_hit(&state, &extra, now + Duration::from_secs(3600)),
            Some(extra_dest)
        );

        let mut state = UdpStreamState::new();
        let domain = TargetAddr::Domain("expired.example".to_owned(), 53);
        let domain_dest = SocketAddr::from(([192, 0, 2, 5], 53));
        let expires = now + Duration::from_millis(10);
        let token = state.fresh_token();
        state.targets.insert(
            domain.clone(),
            CachedUdpTarget {
                dest: domain_dest,
                expires_at: Some(expires),
                resolving: false,
                token,
            },
        );
        assert_eq!(udp_cache_hit(&state, &domain, now), Some(domain_dest));
        assert_eq!(udp_cache_hit(&state, &domain, expires), None);
        prune_expired_udp_targets(&mut state, expires);
        assert!(!state.targets.contains_key(&domain));

        let mut pending = UdpStreamState::new();
        for index in 0..UDP_TARGET_CACHE_MAX {
            let target = TargetAddr::Domain(format!("pending-{index}.example"), 53);
            let token = pending.fresh_token();
            pending.targets.insert(
                target,
                CachedUdpTarget {
                    dest: SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
                    expires_at: None,
                    resolving: true,
                    token,
                },
            );
        }
        let extra_literal = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 9999);
        assert!(
            cache_literal_udp_target(
                &mut pending,
                &extra_literal,
                SocketAddr::from((Ipv4Addr::LOCALHOST, 9999)),
                now,
            )
            .is_none()
        );
        assert_eq!(pending.targets.len(), UDP_TARGET_CACHE_MAX);
    }

    #[test]
    fn stale_dns_completion_requires_matching_token() {
        let now = tokio::time::Instant::now();
        let mut state = domain_state(true, 4);
        let domain = TargetAddr::Domain("example.com".to_owned(), 53);
        let literal = TargetAddr::Ipv4(Ipv4Addr::new(127, 0, 0, 1), 5353);
        let literal_dest = SocketAddr::from(([127, 0, 0, 1], 5353));
        assert!(cache_literal_udp_target(&mut state, &literal, literal_dest, now).is_some());
        let stale_dest = SocketAddr::from(([192, 0, 2, 2], 53));
        let expires = now + Duration::from_secs(30);

        assert!(!complete_udp_dns_lookup(
            &mut state,
            &domain,
            999,
            Some((stale_dest, expires))
        ));
        let entry = state.targets.get(&domain).expect("domain entry");
        assert!(entry.resolving);
        assert_eq!(entry.token, 4);
        assert!(complete_udp_dns_lookup(
            &mut state,
            &domain,
            4,
            Some((stale_dest, expires))
        ));
        let entry = state.targets.get(&domain).expect("domain entry");
        assert!(!entry.resolving);
        assert_eq!(entry.dest, stale_dest);
        assert_eq!(entry.expires_at, Some(expires));
        assert_eq!(udp_cache_hit(&state, &literal, now), Some(literal_dest));

        let mut state = domain_state(true, 7);
        assert!(complete_udp_dns_lookup(&mut state, &domain, 7, None));
        assert!(!state.targets.contains_key(&domain));

        let mut dead = domain_state(true, 3);
        dead.alive = false;
        assert!(!complete_udp_dns_lookup(
            &mut dead,
            &domain,
            3,
            Some((stale_dest, expires))
        ));
        assert!(dead.targets.get(&domain).expect("domain entry").resolving);
    }

    #[tokio::test]
    async fn dead_stream_suppresses_dns_cache_and_close_side_effects() {
        let dead = Arc::new(Mutex::new(domain_state(true, 3)));
        let (out_tx, mut out_rx) = mpsc::channel(4);
        let (cleanup_tx, mut cleanup_rx) = mpsc::channel(4);
        let (shutdown_tx, mut shutdown_rx) = mpsc::channel(1);
        let domain = TargetAddr::Domain("example.com".to_owned(), 53);
        lock_udp_state(&dead).alive = false;

        {
            let mut guard = lock_udp_state(&dead);
            let applied = complete_udp_dns_lookup(
                &mut guard,
                &domain,
                3,
                Some((
                    SocketAddr::from(([192, 0, 2, 9], 53)),
                    tokio::time::Instant::now(),
                )),
            );
            assert!(!applied);
            assert!(guard.targets.get(&domain).expect("domain entry").resolving);
        }
        close_udp_stream_if_alive(
            &dead,
            &out_tx,
            &cleanup_tx,
            &shutdown_tx,
            7,
            11,
            CloseCode::Reset,
        )
        .await;
        assert!(out_rx.try_recv().is_err());
        assert!(cleanup_rx.try_recv().is_err());
        assert!(shutdown_rx.try_recv().is_err());

        let live = Arc::new(Mutex::new(domain_state(false, 5)));
        close_udp_stream_if_alive(
            &live,
            &out_tx,
            &cleanup_tx,
            &shutdown_tx,
            7,
            11,
            CloseCode::Reset,
        )
        .await;
        assert_eq!(
            out_rx.try_recv().expect("close frame queued"),
            Frame::StreamClose {
                stream_id: 7,
                code: CloseCode::Reset,
            }
        );
        assert_eq!(cleanup_rx.try_recv().expect("cleanup queued"), (7, 11));
        assert!(shutdown_rx.try_recv().is_err());

        close_udp_stream_if_alive(
            &live,
            &out_tx,
            &cleanup_tx,
            &shutdown_tx,
            7,
            11,
            CloseCode::Reset,
        )
        .await;
        assert!(out_rx.try_recv().is_err());
        assert!(cleanup_rx.try_recv().is_err());
        assert!(shutdown_rx.try_recv().is_err());
    }

    #[test]
    fn udp_queue_budget_bounds_udp_lane() {
        assert_eq!(CONTROL_OUTBOUND_CAPACITY, 16);
        assert_eq!(UDP_QUEUE_LIMIT, 56);
        assert_eq!(UDP_PRIORITY_QUEUE_LIMIT, 24);
        assert_eq!(UDP_BULK_QUEUE_LIMIT, 32);
        assert_eq!(
            UDP_PRIORITY_QUEUE_LIMIT + UDP_BULK_QUEUE_LIMIT,
            UDP_QUEUE_LIMIT
        );
        let budget = UdpQueueBudget::new();
        for _ in 0..UDP_QUEUE_LIMIT {
            assert!(budget.try_reserve());
        }
        assert_eq!(budget.queued(), UDP_QUEUE_LIMIT);
        assert!(!budget.try_reserve());
        budget.release();
        assert_eq!(budget.queued(), UDP_QUEUE_LIMIT - 1);
        assert!(budget.try_reserve());
        assert_eq!(budget.queued(), UDP_QUEUE_LIMIT);

        let empty = UdpQueueBudget::new();
        empty.release();
        assert_eq!(empty.queued(), 0);
    }

    #[tokio::test]
    async fn closed_writer_reports_control_send_failure() {
        let (out_tx, out_rx) = mpsc::channel(1);
        drop(out_rx);
        assert!(!send_control_frame(&out_tx, Frame::Pong { seq: 1 }).await);
        assert!(!send_close(&out_tx, 9, CloseCode::Normal).await);
    }

    #[tokio::test]
    async fn udp_cleanup_on_full_queue_waits_without_shutting_down_connection() {
        let live = Arc::new(Mutex::new(domain_state(false, 5)));
        let (out_tx, mut out_rx) = mpsc::channel(1);
        out_tx
            .try_send(Frame::Pong { seq: 1 })
            .expect("prefill outbound");
        let (cleanup_tx, mut cleanup_rx) = mpsc::channel(4);
        let (shutdown_tx, mut shutdown_rx) = mpsc::channel(1);
        let task = tokio::spawn({
            let live = Arc::clone(&live);
            let out_tx = out_tx.clone();
            let cleanup_tx = cleanup_tx.clone();
            let shutdown_tx = shutdown_tx.clone();
            async move {
                close_udp_stream_if_alive(
                    &live,
                    &out_tx,
                    &cleanup_tx,
                    &shutdown_tx,
                    7,
                    11,
                    CloseCode::Reset,
                )
                .await;
            }
        });

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !task.is_finished(),
            "close must wait for bounded queue space instead of returning"
        );
        assert!(
            shutdown_rx.try_recv().is_err(),
            "full queue must not shut down the whole connection"
        );
        assert!(cleanup_rx.try_recv().is_err());

        let preserved = out_rx.recv().await.expect("prefilled frame");
        assert_eq!(preserved, Frame::Pong { seq: 1 });
        let frame = timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("close frame timed out")
            .expect("outbound closed");
        assert_eq!(
            frame,
            Frame::StreamClose {
                stream_id: 7,
                code: CloseCode::Reset,
            }
        );
        let cleanup = timeout(Duration::from_secs(2), cleanup_rx.recv())
            .await
            .expect("cleanup timed out")
            .expect("cleanup closed");
        assert_eq!(cleanup, (7, 11));
        assert!(shutdown_rx.try_recv().is_err());
        timeout(Duration::from_secs(2), task)
            .await
            .expect("close task timed out")
            .expect("close task join");
    }

    #[tokio::test]
    async fn udp_reply_loop_idle_timeout_on_full_queue_waits_without_shutdown() {
        let socket = Arc::new(
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind udp"),
        );
        let (cleanup_tx, mut cleanup_rx) = mpsc::channel(4);
        let (control_tx, mut out_rx) = mpsc::channel(1);
        control_tx
            .try_send(Frame::Pong { seq: 1 })
            .expect("prefill outbound");
        let (udp, _udp_priority_rx, _udp_bulk_rx) = test_udp_outbound();
        let (shutdown_tx, mut shutdown_rx) = mpsc::channel(1);
        let (_activity_tx, activity_rx) = mpsc::channel(1);
        let handle = tokio::spawn(run_udp_reply_loop(
            socket,
            7,
            9,
            cleanup_tx,
            control_tx,
            udp,
            shutdown_tx,
            activity_rx,
            test_udp_egress_allow_private(),
            Duration::from_millis(60),
        ));

        tokio::time::sleep(Duration::from_millis(180)).await;
        assert!(
            shutdown_rx.try_recv().is_err(),
            "idle timeout close must not shut down the connection on a full queue"
        );
        assert_eq!(
            out_rx.recv().await.expect("prefilled frame"),
            Frame::Pong { seq: 1 }
        );
        let frame = timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("timeout close timed out")
            .expect("outbound closed");
        assert_eq!(
            frame,
            Frame::StreamClose {
                stream_id: 7,
                code: CloseCode::Timeout,
            }
        );
        let cleanup = timeout(Duration::from_secs(2), cleanup_rx.recv())
            .await
            .expect("cleanup timed out")
            .expect("cleanup closed");
        assert_eq!(cleanup, (7, 9));
        assert!(shutdown_rx.try_recv().is_err());
        handle.await.expect("reply loop join");
    }

    #[tokio::test]
    async fn udp_cleanup_closed_writer_signals_shutdown() {
        let live = Arc::new(Mutex::new(domain_state(false, 5)));
        let (out_tx, out_rx) = mpsc::channel(1);
        drop(out_rx);
        let (cleanup_tx, mut cleanup_rx) = mpsc::channel(4);
        let (shutdown_tx, mut shutdown_rx) = mpsc::channel(1);

        close_udp_stream_if_alive(
            &live,
            &out_tx,
            &cleanup_tx,
            &shutdown_tx,
            7,
            11,
            CloseCode::Reset,
        )
        .await;

        assert_eq!(shutdown_rx.try_recv(), Ok(()));
        assert!(cleanup_rx.try_recv().is_err());
        assert!(!lock_udp_state(&live).alive);
    }

    #[tokio::test]
    async fn udp_reply_loop_idle_timeout_closes_stream_and_cleans_up() {
        let socket = Arc::new(
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind udp"),
        );
        let (cleanup_tx, mut cleanup_rx) = mpsc::channel(4);
        let (control_tx, mut out_rx) = mpsc::channel(4);
        let (udp, _udp_priority_rx, _udp_bulk_rx) = test_udp_outbound();
        let (shutdown_tx, mut shutdown_rx) = mpsc::channel(1);
        let (_activity_tx, activity_rx) = mpsc::channel(1);
        let handle = tokio::spawn(run_udp_reply_loop(
            socket,
            7,
            9,
            cleanup_tx,
            control_tx,
            udp,
            shutdown_tx,
            activity_rx,
            test_udp_egress_allow_private(),
            Duration::from_millis(80),
        ));

        let frame = timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("idle close timed out")
            .expect("outbound closed");
        assert_eq!(
            frame,
            Frame::StreamClose {
                stream_id: 7,
                code: CloseCode::Timeout,
            }
        );
        let cleanup = timeout(Duration::from_secs(2), cleanup_rx.recv())
            .await
            .expect("cleanup timed out")
            .expect("cleanup closed");
        assert_eq!(cleanup, (7, 9));
        assert!(shutdown_rx.try_recv().is_err());
        handle.await.expect("reply loop join");
    }

    #[tokio::test]
    async fn udp_reply_loop_client_activity_resets_idle_timeout() {
        let socket = Arc::new(
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind udp"),
        );
        let (cleanup_tx, mut cleanup_rx) = mpsc::channel(4);
        let (control_tx, mut out_rx) = mpsc::channel(4);
        let (udp, _udp_priority_rx, _udp_bulk_rx) = test_udp_outbound();
        let (shutdown_tx, _shutdown_rx) = mpsc::channel(1);
        let (activity_tx, activity_rx) = mpsc::channel(1);
        let handle = tokio::spawn(run_udp_reply_loop(
            socket,
            7,
            9,
            cleanup_tx,
            control_tx,
            udp,
            shutdown_tx,
            activity_rx,
            test_udp_egress_allow_private(),
            Duration::from_millis(250),
        ));

        for _ in 0..8 {
            tokio::time::sleep(Duration::from_millis(40)).await;
            activity_tx.try_send(()).expect("activity queued");
        }
        assert!(
            out_rx.try_recv().is_err(),
            "activity must keep the UDP stream open past one idle period"
        );
        drop(activity_tx);

        let frame = timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("idle close timed out")
            .expect("outbound closed");
        assert_eq!(
            frame,
            Frame::StreamClose {
                stream_id: 7,
                code: CloseCode::Timeout,
            }
        );
        let cleanup = timeout(Duration::from_secs(2), cleanup_rx.recv())
            .await
            .expect("cleanup timed out")
            .expect("cleanup closed");
        assert_eq!(cleanup, (7, 9));
        handle.await.expect("reply loop join");
    }

    #[tokio::test]
    async fn rejected_secondary_udp_target_does_not_refresh_activity() {
        let (mut config, _) = test_server_config_and_client_tls();
        config.allow_private_egress = false;
        let config = Arc::new(config);
        let socket = Arc::new(
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind udp"),
        );
        let state = Arc::new(Mutex::new(UdpStreamState::new()));
        let (activity_tx, mut activity_rx) = mpsc::channel(1);
        let (cleanup_tx, _cleanup_rx) = mpsc::channel(4);
        let (shutdown_tx, _shutdown_rx) = mpsc::channel(1);
        let (out_tx, mut out_rx) = mpsc::channel(4);
        let mut control = DemuxControl::new(out_tx);
        let (udp, _udp_priority_rx, _udp_bulk_rx) = test_udp_outbound();
        let udp_ops = Arc::new(Semaphore::new(1));
        let task = tokio::spawn(std::future::pending::<()>());
        let mut streams = HashMap::new();
        streams.insert(
            7,
            ActiveStream {
                token: 5,
                kind: StreamKind::Udp {
                    socket: Arc::new(UdpSocketSlot::ready(socket)),
                    state,
                    activity_tx,
                },
                task,
                _slot: None,
                _receive_charge: None,
            },
        );

        let keep = handle_udp_datagram(
            &mut streams,
            StreamCleanup {
                tx: &cleanup_tx,
                shutdown: &shutdown_tx,
                token: 5,
            },
            &mut control,
            &udp,
            &config,
            "test",
            &udp_ops,
            7,
            TargetAddr::Ipv4(Ipv4Addr::new(10, 1, 2, 3), 9),
            Bytes::from_static(b"blocked"),
        );
        assert!(keep);
        assert!(activity_rx.try_recv().is_err());
        assert!(
            out_rx.try_recv().is_err(),
            "blocked secondary target must not enqueue a close frame"
        );
        remove_stream(&mut streams, 7);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn udp_private_egress_guard_drops_secondary_target_and_keeps_stream_alive() {
        let (mut config, client_tls) = test_server_config_and_client_tls();
        config.allow_private_egress = false;
        config.allowed_private_udp_target = Some(Ipv4Addr::LOCALHOST);
        let config = Arc::new(config);
        let (server_addr, server_task) = start_loopback_v2_server(config).await;

        let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind udp echo");
        let echo_port = echo.local_addr().expect("echo addr").port();
        let target_a = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo_port);
        let target_b = TargetAddr::Ipv4(Ipv4Addr::new(10, 1, 2, 3), 9);
        let mut session = open_test_session(server_addr, client_tls).await;
        let stream_id = 11u32;
        let mut buf = [0u8; 32];

        session
            .send(&Frame::UdpDatagram {
                stream_id,
                target: target_a.clone(),
                data: Bytes::from_static(b"first"),
            })
            .await
            .expect("send first datagram");
        let (len, peer) = timeout(Duration::from_secs(2), echo.recv_from(&mut buf))
            .await
            .expect("echo recv timeout")
            .expect("echo recv");
        assert_eq!(&buf[..len], b"first");
        echo.send_to(&buf[..len], peer).await.expect("echo reply");
        let reply = timeout(Duration::from_secs(2), session.recv())
            .await
            .expect("reply timeout")
            .expect("reply recv")
            .expect("reply frame");
        assert_eq!(
            reply,
            Frame::UdpDatagram {
                stream_id,
                target: target_a.clone(),
                data: Bytes::from_static(b"first"),
            }
        );

        session
            .send(&Frame::UdpDatagram {
                stream_id,
                target: target_b,
                data: Bytes::from_static(b"blocked"),
            })
            .await
            .expect("send blocked datagram");
        session
            .send(&Frame::UdpDatagram {
                stream_id,
                target: target_a.clone(),
                data: Bytes::from_static(b"second"),
            })
            .await
            .expect("send second datagram");
        let (len, peer) = timeout(Duration::from_secs(2), echo.recv_from(&mut buf))
            .await
            .expect("echo recv timeout")
            .expect("echo recv");
        assert_eq!(&buf[..len], b"second");
        echo.send_to(&buf[..len], peer).await.expect("echo reply");
        let next = timeout(Duration::from_secs(2), session.recv())
            .await
            .expect("second reply timeout")
            .expect("second reply recv")
            .expect("second reply frame");
        assert_eq!(
            next,
            Frame::UdpDatagram {
                stream_id,
                target: target_a,
                data: Bytes::from_static(b"second"),
            },
            "blocked secondary datagram must not close the stream"
        );
        session.shutdown().await.expect("shutdown session");
        server_task.abort();
        let _ = server_task.await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn udp_stream_id_multi_target_shares_socket_and_preserves_peer() {
        let (config, client_tls) = test_server_config_and_client_tls();
        let config = Arc::new(config);
        let (server_addr, server_task) = start_loopback_v2_server(config).await;
        let echo_a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind echo a");
        let echo_b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind echo b");
        let addr_a = echo_a.local_addr().expect("a addr");
        let addr_b = echo_b.local_addr().expect("b addr");
        let target_a = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, addr_a.port());
        let target_b = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, addr_b.port());
        let mut session = open_test_session(server_addr, client_tls).await;
        let stream_id = 9u32;
        let mut buf = [0u8; 32];

        session
            .send(&Frame::UdpDatagram {
                stream_id,
                target: target_a.clone(),
                data: Bytes::from_static(b"to-a"),
            })
            .await
            .expect("send to a");
        let (len, peer_a) = timeout(Duration::from_secs(2), echo_a.recv_from(&mut buf))
            .await
            .expect("a recv timeout")
            .expect("a recv");
        assert_eq!(&buf[..len], b"to-a");
        echo_a.send_to(&buf[..len], peer_a).await.expect("a reply");
        let reply_a = timeout(Duration::from_secs(2), session.recv())
            .await
            .expect("a reply timeout")
            .expect("a reply recv")
            .expect("a reply frame");
        assert_eq!(
            reply_a,
            Frame::UdpDatagram {
                stream_id,
                target: target_a,
                data: Bytes::from_static(b"to-a"),
            }
        );

        session
            .send(&Frame::UdpDatagram {
                stream_id,
                target: target_b.clone(),
                data: Bytes::from_static(b"to-b"),
            })
            .await
            .expect("send to b");
        let (len, peer_b) = timeout(Duration::from_secs(2), echo_b.recv_from(&mut buf))
            .await
            .expect("b recv timeout")
            .expect("b recv");
        assert_eq!(&buf[..len], b"to-b");
        echo_b.send_to(&buf[..len], peer_b).await.expect("b reply");
        let reply_b = timeout(Duration::from_secs(2), session.recv())
            .await
            .expect("b reply timeout")
            .expect("b reply recv")
            .expect("b reply frame");
        assert_eq!(
            reply_b,
            Frame::UdpDatagram {
                stream_id,
                target: target_b,
                data: Bytes::from_static(b"to-b"),
            }
        );
        assert_eq!(
            peer_a, peer_b,
            "same stream_id must share one UDP socket and source port"
        );
        session.shutdown().await.expect("shutdown session");
        server_task.abort();
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn udp_reply_loop_drops_private_reply_source_when_egress_blocked() {
        let socket = Arc::new(
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind reply socket"),
        );
        let reply_addr = socket.local_addr().expect("reply addr");
        let (cleanup_tx, mut cleanup_rx) = mpsc::channel(4);
        let (control_tx, mut out_rx) = mpsc::channel(4);
        let (udp, mut _udp_priority_rx, _udp_bulk_rx) = test_udp_outbound();
        let (shutdown_tx, mut shutdown_rx) = mpsc::channel(1);
        let (_activity_tx, activity_rx) = mpsc::channel(1);
        let egress = UdpEgressPolicy {
            allow_private_egress: false,
            allowed_private_udp_target: None,
        };
        let handle = tokio::spawn(run_udp_reply_loop(
            Arc::clone(&socket),
            7,
            9,
            cleanup_tx,
            control_tx,
            udp,
            shutdown_tx,
            activity_rx,
            egress,
            Duration::from_millis(120),
        ));
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind sender");
        sender
            .send_to(b"blocked", reply_addr)
            .await
            .expect("send blocked reply");
        let frame = timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("idle close timeout")
            .expect("outbound closed");
        assert_eq!(
            frame,
            Frame::StreamClose {
                stream_id: 7,
                code: CloseCode::Timeout,
            }
        );
        assert!(
            _udp_priority_rx.try_recv().is_err(),
            "private reply must be dropped before enqueue"
        );
        let cleanup = timeout(Duration::from_secs(2), cleanup_rx.recv())
            .await
            .expect("cleanup timeout")
            .expect("cleanup closed");
        assert_eq!(cleanup, (7, 9));
        assert!(shutdown_rx.try_recv().is_err());
        handle.await.expect("reply loop join");
    }

    #[tokio::test]
    async fn client_udp_datagram_signals_stream_activity() {
        let config = test_server_config();
        let target = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind udp target");
        let target_port = target.local_addr().expect("target addr").port();
        let target_spec = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, target_port);
        let socket = Arc::new(
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind udp"),
        );
        let state = Arc::new(Mutex::new(UdpStreamState::new()));
        let (activity_tx, mut activity_rx) = mpsc::channel(1);
        let (cleanup_tx, _cleanup_rx) = mpsc::channel(4);
        let (shutdown_tx, _shutdown_rx) = mpsc::channel(1);
        let (out_tx, _out_rx) = mpsc::channel(4);
        let mut control = DemuxControl::new(out_tx);
        let (udp, _udp_priority_rx, _udp_bulk_rx) = test_udp_outbound();
        let udp_ops = Arc::new(Semaphore::new(1));
        let task = tokio::spawn(std::future::pending::<()>());
        let mut streams = HashMap::new();
        streams.insert(
            7,
            ActiveStream {
                token: 5,
                kind: StreamKind::Udp {
                    socket: Arc::new(UdpSocketSlot::ready(socket)),
                    state,
                    activity_tx,
                },
                task,
                _slot: None,
                _receive_charge: None,
            },
        );

        let keep = handle_udp_datagram(
            &mut streams,
            StreamCleanup {
                tx: &cleanup_tx,
                shutdown: &shutdown_tx,
                token: 5,
            },
            &mut control,
            &udp,
            &config,
            "test",
            &udp_ops,
            7,
            target_spec,
            Bytes::from_static(b"ping"),
        );
        assert!(keep);
        assert_eq!(activity_rx.try_recv(), Ok(()));

        let mut buf = [0u8; 16];
        let (read, _) = timeout(Duration::from_secs(2), target.recv_from(&mut buf))
            .await
            .expect("target recv timed out")
            .expect("target recv");
        assert_eq!(&buf[..read], b"ping");
        remove_stream(&mut streams, 7);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn writer_activity_keeps_connection_alive_past_idle_timeout() {
        use crate::v2::client::{V2ClientConfig, V2Session};
        use tokio::io::AsyncWriteExt;

        timeout(Duration::from_secs(8), async {
            let (mut config, client_tls) = test_server_config_and_client_tls();
            config.idle_timeout = Duration::from_millis(400);
            let config = Arc::new(config);

            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind server");
            let server_addr = listener.local_addr().expect("server addr");
            let server_task = tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let config = Arc::clone(&config);
                    tokio::spawn(async move {
                        let _ = handle_connection(stream, config).await;
                    });
                }
            });

            let target_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind target");
            let target_port = target_listener.local_addr().expect("target addr").port();
            let target_task = tokio::spawn(async move {
                let (mut target, _) = target_listener.accept().await.expect("accept target");
                for _ in 0..12 {
                    if target.write_all(b"x").await.is_err() {
                        break;
                    }
                    let _ = target.flush().await;
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            });

            let client_config =
                V2ClientConfig::new(client_tls, "whatsapp.net", test_identity_key());
            let mut session = V2Session::connect(server_addr, &client_config, ChannelKind::Control)
                .await
                .expect("connect");
            session
                .open_stream(1, TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, target_port))
                .await
                .expect("open stream");

            let started = tokio::time::Instant::now();
            let mut received = 0usize;
            while received < 12 {
                match timeout(Duration::from_secs(2), session.recv())
                    .await
                    .expect("download frame timed out")
                    .expect("download recv")
                {
                    Some(Frame::StreamData { stream_id: 1, data }) => received += data.len(),
                    Some(Frame::StreamHalfClose { stream_id: 1 })
                    | Some(Frame::StreamClose { stream_id: 1, .. })
                    | None => break,
                    Some(other) => panic!("unexpected frame: {other:?}"),
                }
            }
            let elapsed = started.elapsed();
            assert_eq!(received, 12, "download stopped after {elapsed:?}");
            assert!(
                elapsed >= Duration::from_millis(800),
                "download did not span multiple idle periods: {elapsed:?}"
            );

            // Once the target stops writing, idle timeout closes the session cleanly.
            let close_or_eof = timeout(Duration::from_secs(3), async {
                loop {
                    match session.recv().await {
                        Ok(Some(Frame::StreamHalfClose { stream_id: 1 }))
                        | Ok(Some(Frame::StreamClose { stream_id: 1, .. })) => continue,
                        other => return other,
                    }
                }
            })
            .await
            .expect("idle close timed out");
            assert!(
                matches!(close_or_eof, Ok(None)),
                "expected clean EOF after idle timeout, got {close_or_eof:?}"
            );
            target_task.abort();
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn channel_loop_ping_on_full_control_queue_waits_for_space_and_stays_alive() {
        use rustls::pki_types::ServerName;
        use tokio_rustls::TlsConnector;

        timeout(Duration::from_secs(5), async {
            let (cert, key) =
                crate::v2::tls::generate_self_signed("whatsapp.net").expect("self-signed cert");
            let server_tls =
                crate::v2::tls::build_server_config(cert.clone(), key).expect("server tls");
            let client_tls = crate::v2::tls::build_client_config_pinned(cert).expect("client tls");
            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind server");
            let addr = listener.local_addr().expect("server addr");
            let accept = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.expect("accept tcp");
                TlsAcceptor::from(server_tls)
                    .accept(tcp)
                    .await
                    .expect("tls accept")
            });
            let tcp = TcpStream::connect(addr).await.expect("connect tcp");
            let server_name = ServerName::try_from("whatsapp.net".to_owned()).expect("server name");
            let mut client = TlsConnector::from(client_tls)
                .connect(server_name, tcp)
                .await
                .expect("tls connect");
            write_frame(&mut client, &Frame::Ping { seq: 1000 })
                .await
                .expect("write ping");
            let server_stream = accept.await.expect("accept join");
            let (reader, _writer) = split(server_stream);

            let (control_tx, mut control_rx) = mpsc::channel(CONTROL_OUTBOUND_CAPACITY);
            for seq in 0..CONTROL_OUTBOUND_CAPACITY as u64 {
                control_tx
                    .try_send(Frame::Pong { seq })
                    .expect("prefill control queue");
            }
            let (udp, _udp_priority_rx, _udp_bulk_rx) = test_udp_outbound();
            let (low_tx, _low_rx) = mpsc::channel(OUTBOUND_CAPACITY);
            let outbound = Outbound {
                control: control_tx,
                udp,
                low: low_tx,
            };
            let (_activity_tx, activity_rx) = mpsc::channel(1);
            let config = test_server_config();
            let loop_task = tokio::spawn(run_channel_loop(
                reader,
                outbound,
                config,
                "test",
                ChannelKind::Control,
                ConnectionActivity::new(),
                activity_rx,
            ));

            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(
                !loop_task.is_finished(),
                "Ping on a full control queue must not close the connection"
            );

            let released = control_rx.recv().await.expect("prefilled frame");
            assert!(matches!(released, Frame::Pong { .. }));
            let mut drained = Vec::new();
            for _ in 0..CONTROL_OUTBOUND_CAPACITY {
                let frame = timeout(Duration::from_secs(2), control_rx.recv())
                    .await
                    .expect("pong enqueue timed out")
                    .expect("control lane closed");
                drained.push(frame);
            }
            assert_eq!(
                drained.last(),
                Some(&Frame::Pong { seq: 1000 }),
                "Pong must stay behind frames already queued"
            );

            write_frame(&mut client, &Frame::Ping { seq: 1001 })
                .await
                .expect("write second ping");
            let second = timeout(Duration::from_secs(2), control_rx.recv())
                .await
                .expect("second pong timed out")
                .expect("control lane closed");
            assert_eq!(second, Frame::Pong { seq: 1001 });

            loop_task.abort();
            let _ = loop_task.await;
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn udp_reply_burst_cannot_delay_pong_and_stays_alive() {
        use rustls::pki_types::ServerName;
        use tokio_rustls::TlsConnector;

        timeout(Duration::from_secs(5), async {
            let (cert, key) =
                crate::v2::tls::generate_self_signed("whatsapp.net").expect("self-signed cert");
            let server_tls =
                crate::v2::tls::build_server_config(cert.clone(), key).expect("server tls");
            let client_tls = crate::v2::tls::build_client_config_pinned(cert).expect("client tls");
            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind server");
            let addr = listener.local_addr().expect("server addr");
            let accept = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.expect("accept tcp");
                TlsAcceptor::from(server_tls)
                    .accept(tcp)
                    .await
                    .expect("tls accept")
            });
            let tcp = TcpStream::connect(addr).await.expect("connect tcp");
            let server_name = ServerName::try_from("whatsapp.net".to_owned()).expect("server name");
            let mut client = TlsConnector::from(client_tls)
                .connect(server_name, tcp)
                .await
                .expect("tls connect");
            let server_stream = accept.await.expect("accept join");
            let (reader, _writer) = split(server_stream);

            let (control_tx, mut control_rx) = mpsc::channel(CONTROL_OUTBOUND_CAPACITY);
            let (udp_priority_tx, _udp_priority_rx) = mpsc::channel(UDP_PRIORITY_QUEUE_LIMIT);
            let (udp_bulk_tx, _udp_bulk_rx) = mpsc::channel(UDP_BULK_QUEUE_LIMIT);
            let udp_budget = UdpQueueBudget::new();
            let udp = UdpOutbound {
                priority: udp_priority_tx.clone(),
                bulk: udp_bulk_tx.clone(),
                budget: udp_budget.clone(),
            };
            let (low_tx, _low_rx) = mpsc::channel(OUTBOUND_CAPACITY);
            let outbound = Outbound {
                control: control_tx.clone(),
                udp: udp.clone(),
                low: low_tx,
            };
            let (_activity_tx, activity_rx) = mpsc::channel(1);
            let config = test_server_config();
            let loop_task = tokio::spawn(run_channel_loop(
                reader,
                outbound,
                config,
                "test",
                ChannelKind::Control,
                ConnectionActivity::new(),
                activity_rx,
            ));

            let (cleanup_tx, _cleanup_rx) = mpsc::channel(64);
            let (shutdown_tx, mut shutdown_rx) = mpsc::channel(1);
            let streams = 4usize;
            let per_stream = (UDP_PRIORITY_QUEUE_LIMIT / streams).max(1);
            let mut reply_sockets = Vec::new();
            let mut reply_tasks = Vec::new();
            for index in 0..streams {
                let socket = Arc::new(
                    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                        .await
                        .expect("bind reply socket"),
                );
                reply_sockets.push(socket.local_addr().expect("reply socket addr"));
                let (_activity_tx, activity_rx) = mpsc::channel(1);
                reply_tasks.push(tokio::spawn(run_udp_reply_loop(
                    Arc::clone(&socket),
                    100 + index as u32,
                    1,
                    cleanup_tx.clone(),
                    control_tx.clone(),
                    udp.clone(),
                    shutdown_tx.clone(),
                    activity_rx,
                    test_udp_egress_allow_private(),
                    Duration::from_secs(30),
                )));
            }
            let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind sender");
            for socket_addr in &reply_sockets {
                for index in 0..per_stream {
                    sender
                        .send_to(&[index as u8; 32], socket_addr)
                        .await
                        .expect("send priority reply trigger");
                }
            }
            let bulk_per_stream = (UDP_BULK_QUEUE_LIMIT / streams + 2).max(1);
            for socket_addr in &reply_sockets {
                for _ in 0..bulk_per_stream {
                    sender
                        .send_to(&[0x5au8; 1024], socket_addr)
                        .await
                        .expect("send bulk reply trigger");
                }
            }

            timeout(Duration::from_secs(2), async {
                while udp_priority_tx.capacity() != 0 || udp_bulk_tx.capacity() != 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("UDP burst must fill both bounded UDP lanes");
            assert_eq!(udp_budget.queued(), UDP_QUEUE_LIMIT);

            write_frame(&mut client, &Frame::Ping { seq: 7 })
                .await
                .expect("write ping");
            let pong = timeout(Duration::from_secs(1), control_rx.recv())
                .await
                .expect("Pong timed out behind saturated UDP queue")
                .expect("control lane closed");
            assert_eq!(pong, Frame::Pong { seq: 7 });
            assert_eq!(
                udp_priority_tx.capacity(),
                0,
                "priority UDP lane must stay saturated"
            );
            assert_eq!(
                udp_bulk_tx.capacity(),
                0,
                "bulk UDP lane must stay saturated"
            );
            assert_eq!(udp_budget.queued(), UDP_QUEUE_LIMIT);

            write_frame(&mut client, &Frame::Ping { seq: 8 })
                .await
                .expect("write second ping");
            let second = timeout(Duration::from_secs(1), control_rx.recv())
                .await
                .expect("second pong timed out")
                .expect("control lane closed");
            assert_eq!(second, Frame::Pong { seq: 8 });
            assert_eq!(
                udp_priority_tx.capacity(),
                0,
                "priority UDP lane must stay saturated"
            );
            assert_eq!(
                udp_bulk_tx.capacity(),
                0,
                "bulk UDP lane must stay saturated"
            );
            assert!(!loop_task.is_finished());
            assert!(shutdown_rx.try_recv().is_err());

            for task in reply_tasks {
                task.abort();
            }
            loop_task.abort();
            let _ = loop_task.await;
        })
        .await
        .expect("test timed out");
    }

    #[test]
    fn dns_completions_keep_multiple_targets_independent() {
        let target_a = TargetAddr::Domain("example.com".to_owned(), 53);
        let target_b = TargetAddr::Domain("b.example".to_owned(), 53);
        let dest_a = SocketAddr::from(([192, 0, 2, 3], 53));
        let dest_b = SocketAddr::from(([192, 0, 2, 2], 53));
        let expires = tokio::time::Instant::now() + Duration::from_secs(30);
        let now = tokio::time::Instant::now();

        let mut state = domain_state(true, 7);
        let token_b = state.fresh_token();
        state.targets.insert(
            target_b.clone(),
            CachedUdpTarget {
                dest: SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
                expires_at: None,
                resolving: true,
                token: token_b,
            },
        );
        assert!(complete_udp_dns_lookup(
            &mut state,
            &target_b,
            token_b,
            Some((dest_b, expires))
        ));
        assert_eq!(state.targets.get(&target_b).expect("target b").dest, dest_b);
        assert_eq!(udp_cache_hit(&state, &target_a, now), None);
        assert!(complete_udp_dns_lookup(
            &mut state,
            &target_a,
            7,
            Some((dest_a, expires))
        ));
        assert_eq!(udp_cache_hit(&state, &target_b, now), Some(dest_b));
        assert_eq!(udp_cache_hit(&state, &target_a, now), Some(dest_a));

        let literal = TargetAddr::Ipv4(Ipv4Addr::new(127, 0, 0, 1), 5353);
        let literal_dest = SocketAddr::from(([127, 0, 0, 1], 5353));
        assert!(cache_literal_udp_target(&mut state, &literal, literal_dest, now).is_some());
        assert_eq!(udp_cache_hit(&state, &literal, now), Some(literal_dest));
        assert_eq!(udp_cache_hit(&state, &target_b, now), Some(dest_b));
    }

    #[test]
    fn push_ports_get_four_hour_floor() {
        let five_min = Duration::from_millis(300_000);
        let four_hours = Duration::from_millis(14_400_000);
        for port in [5222_u16, 5223, 5228, 5229, 5230, 8883, 1883] {
            assert!(is_push_port(port), "port {port} must be a push port");
            assert_eq!(
                tcp_stream_idle_timeout_for_port(five_min, port),
                four_hours,
                "push port {port} must floor at 4 hours"
            );
        }
        for port in [443_u16, 5221, 5224, 5227, 5231, 8882, 8884, 1882, 1884] {
            assert!(!is_push_port(port), "port {port} must not be a push port");
            assert_eq!(
                tcp_stream_idle_timeout_for_port(five_min, port),
                five_min,
                "non-push port {port} must keep its configured timeout"
            );
        }
        // Longer configured values win, and extremes never panic or overflow.
        let five_hours = Duration::from_secs(5 * 3600);
        assert_eq!(
            tcp_stream_idle_timeout_for_port(five_hours, 5222),
            five_hours
        );
        assert_eq!(
            tcp_stream_idle_timeout_for_port(Duration::ZERO, 5228),
            four_hours
        );
        assert_eq!(
            tcp_stream_idle_timeout_for_port(Duration::MAX, 8883),
            Duration::MAX
        );
        assert_eq!(
            tcp_stream_idle_timeout_for_port(Duration::MAX, 443),
            Duration::MAX
        );
    }

    #[test]
    fn push_keepalive_idle_env_parses_and_clamps() {
        assert_eq!(
            parse_push_keepalive_idle_secs(None),
            Some(Duration::from_secs(180))
        );
        assert_eq!(
            parse_push_keepalive_idle_secs(Some("junk")),
            Some(Duration::from_secs(180))
        );
        assert_eq!(parse_push_keepalive_idle_secs(Some("0")), None);
        assert_eq!(
            parse_push_keepalive_idle_secs(Some("120")),
            Some(Duration::from_secs(120))
        );
        assert_eq!(
            parse_push_keepalive_idle_secs(Some(" 60 ")),
            Some(Duration::from_secs(60))
        );
        assert_eq!(
            parse_push_keepalive_idle_secs(Some("30")),
            Some(Duration::from_secs(60))
        );
        assert_eq!(
            parse_push_keepalive_idle_secs(Some("7200")),
            Some(Duration::from_secs(3600))
        );
    }

    #[test]
    fn push_keepalive_user_timeout_allows_all_probes() {
        assert_eq!(
            push_keepalive_user_timeout(Duration::from_secs(180)),
            Duration::from_secs(180 + 2 * 15)
        );
        assert_eq!(
            push_keepalive_user_timeout(Duration::from_secs(60)),
            Duration::from_secs(60 + 2 * 15)
        );
        assert_eq!(
            push_keepalive_user_timeout(Duration::from_secs(3600)),
            Duration::from_secs(3600 + 2 * 15)
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn push_keepalive_enables_keepalive_and_user_timeout_on_loopback() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind loopback");
        let address = listener.local_addr().expect("loopback address");
        let accept = tokio::spawn(async move { listener.accept().await });
        let _client = TcpStream::connect(address).await.expect("connect loopback");
        let (server, _) = accept.await.expect("accept join").expect("accept loopback");
        let handle = server.as_raw_fd();

        assert!(!beam_sys::get_tcp_keepalive(handle).expect("read initial SO_KEEPALIVE"));
        apply_push_keepalive(&server, 443);
        assert!(
            !beam_sys::get_tcp_keepalive(handle).expect("read SO_KEEPALIVE"),
            "non-push ports must not enable keepalive"
        );

        enable_push_keepalive(handle, Duration::from_secs(180));

        assert!(
            beam_sys::get_tcp_keepalive(handle).expect("read SO_KEEPALIVE"),
            "push-port keepalive must be enabled"
        );
        assert_eq!(
            beam_sys::get_tcp_keepcnt(handle).expect("read TCP_KEEPCNT"),
            PUSH_KEEPALIVE_COUNT
        );
        assert_eq!(
            beam_sys::get_tcp_user_timeout(handle).expect("read TCP_USER_TIMEOUT"),
            Duration::from_secs(210)
        );
    }

    #[tokio::test]
    async fn closed_target_queue_does_not_duplicate_timeout_close() {
        let (low_tx, mut low_rx) = mpsc::channel(4);
        low_tx
            .try_send(Frame::StreamClose {
                stream_id: 5,
                code: CloseCode::Timeout,
            })
            .expect("queue low close");
        let (high_tx, mut high_rx) = mpsc::channel(4);
        let (cleanup_tx, _cleanup_rx) = mpsc::channel(4);
        let (shutdown_tx, _shutdown_rx) = mpsc::channel(1);
        let (to_target, to_target_rx) = mpsc::channel::<TargetInput>(1);
        drop(to_target_rx);
        let task = tokio::spawn(std::future::pending::<()>());
        let mut streams = HashMap::new();
        streams.insert(
            5,
            ActiveStream {
                token: 1,
                kind: StreamKind::Tcp {
                    to_target,
                    overflow: test_overflow(),
                },
                task,
                _slot: None,
                _receive_charge: None,
            },
        );

        let mut control = DemuxControl::new(high_tx.clone());
        let keep = forward_stream_data(
            &mut streams,
            &mut control,
            &cleanup_tx,
            &shutdown_tx,
            5,
            Bytes::from_static(b"late"),
        );

        assert!(keep);
        assert!(streams.is_empty());
        assert!(high_rx.try_recv().is_err(), "no duplicate Normal close");
        assert_eq!(
            low_rx.try_recv().expect("timeout close preserved"),
            Frame::StreamClose {
                stream_id: 5,
                code: CloseCode::Timeout,
            }
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn udp_reply_loop_recv_error_sends_reset_close() {
        let socket = Arc::new(
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind udp"),
        );
        let closed_port = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind temp udp")
            .local_addr()
            .expect("temp addr")
            .port();
        socket
            .connect((Ipv4Addr::LOCALHOST, closed_port))
            .await
            .expect("connect udp");
        assert!(socket.send(b"probe").await.is_ok());
        let (cleanup_tx, mut cleanup_rx) = mpsc::channel(4);
        let (control_tx, mut out_rx) = mpsc::channel(4);
        let (udp, _udp_priority_rx, _udp_bulk_rx) = test_udp_outbound();
        let (shutdown_tx, mut shutdown_rx) = mpsc::channel(1);
        let (_activity_tx, activity_rx) = mpsc::channel(1);
        let handle = tokio::spawn(run_udp_reply_loop(
            socket,
            7,
            9,
            cleanup_tx,
            control_tx,
            udp,
            shutdown_tx,
            activity_rx,
            test_udp_egress_allow_private(),
            Duration::from_secs(30),
        ));

        let frame = timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("recv error close timed out")
            .expect("outbound closed");
        assert_eq!(
            frame,
            Frame::StreamClose {
                stream_id: 7,
                code: CloseCode::Reset,
            }
        );
        let cleanup = timeout(Duration::from_secs(2), cleanup_rx.recv())
            .await
            .expect("cleanup timed out")
            .expect("cleanup closed");
        assert_eq!(cleanup, (7, 9));
        assert!(shutdown_rx.try_recv().is_err());
        handle.await.expect("reply loop join");
    }

    #[tokio::test]
    async fn writer_releases_udp_budget_for_queued_udp_frames() {
        let budget = UdpQueueBudget::new();
        for _ in 0..UDP_QUEUE_LIMIT {
            assert!(budget.try_reserve());
        }
        let (writer, writes, _shutdowns) = MockWriter::delayed(Duration::from_millis(1));
        let (control_tx, control_rx) = mpsc::channel(CONTROL_OUTBOUND_CAPACITY);
        let (udp, udp_priority_rx, udp_bulk_rx) = test_udp_outbound_with_budget(budget.clone());
        let (low_tx, low_rx) = mpsc::channel(OUTBOUND_CAPACITY);
        for _ in 0..UDP_PRIORITY_QUEUE_LIMIT {
            udp.priority
                .try_send(Frame::UdpDatagram {
                    stream_id: 1,
                    target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 53),
                    data: Bytes::from_static(b"x"),
                })
                .expect("queue priority udp frame");
        }
        for _ in 0..UDP_BULK_QUEUE_LIMIT {
            udp.bulk
                .try_send(Frame::UdpDatagram {
                    stream_id: 1,
                    target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443),
                    data: Bytes::from_static(b"y"),
                })
                .expect("queue bulk udp frame");
        }
        drop(control_tx);
        drop(udp);
        drop(low_tx);
        let (activity_tx, _activity_rx) = mpsc::channel(1);
        let task = spawn_writer(
            writer,
            control_rx,
            udp_priority_rx,
            udp_bulk_rx,
            low_rx,
            budget.clone(),
            ChannelKind::Control,
            Duration::from_secs(30),
            ConnectionActivity::new(),
            activity_tx,
        );
        timeout(Duration::from_secs(2), task)
            .await
            .expect("writer timed out")
            .expect("writer join");
        assert_eq!(budget.queued(), 0);
        assert!(writes.load(Ordering::SeqCst) > 0);
    }

    #[tokio::test]
    async fn writer_delivers_pong_before_saturated_udp_replies() {
        struct GatedWriter {
            started: Arc<Notify>,
            first_write: Arc<Mutex<Vec<u8>>>,
        }

        impl AsyncWrite for GatedWriter {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let this = self.get_mut();
                {
                    let mut first = lock_test_bytes(&this.first_write);
                    if first.is_empty() {
                        first.extend_from_slice(buf);
                        this.started.notify_one();
                    }
                }
                Poll::Pending
            }

            fn poll_write_vectored(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                bufs: &[io::IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                let this = self.get_mut();
                {
                    let mut first = lock_test_bytes(&this.first_write);
                    if first.is_empty() {
                        for buf in bufs {
                            first.extend_from_slice(buf);
                        }
                        this.started.notify_one();
                    }
                }
                Poll::Pending
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        fn lock_test_bytes(bytes: &Mutex<Vec<u8>>) -> MutexGuard<'_, Vec<u8>> {
            bytes.lock().unwrap_or_else(PoisonError::into_inner)
        }

        let budget = UdpQueueBudget::new();
        for _ in 0..UDP_QUEUE_LIMIT {
            assert!(budget.try_reserve());
        }
        let (control_tx, control_rx) = mpsc::channel(CONTROL_OUTBOUND_CAPACITY);
        let (udp, udp_priority_rx, udp_bulk_rx) = test_udp_outbound_with_budget(budget.clone());
        let (_low_tx, low_rx) = mpsc::channel(OUTBOUND_CAPACITY);
        for _ in 0..UDP_PRIORITY_QUEUE_LIMIT {
            udp.priority
                .try_send(Frame::UdpDatagram {
                    stream_id: 1,
                    target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 53),
                    data: Bytes::from_static(b"udp"),
                })
                .expect("queue priority udp frame");
        }
        for _ in 0..UDP_BULK_QUEUE_LIMIT {
            udp.bulk
                .try_send(Frame::UdpDatagram {
                    stream_id: 1,
                    target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443),
                    data: Bytes::from_static(b"bulk"),
                })
                .expect("queue bulk udp frame");
        }
        control_tx
            .try_send(Frame::Pong { seq: 42 })
            .expect("queue pong");
        let started = Arc::new(Notify::new());
        let first_write = Arc::new(Mutex::new(Vec::new()));
        let writer = GatedWriter {
            started: Arc::clone(&started),
            first_write: Arc::clone(&first_write),
        };
        let (activity_tx, _activity_rx) = mpsc::channel(1);
        let task = spawn_writer(
            writer,
            control_rx,
            udp_priority_rx,
            udp_bulk_rx,
            low_rx,
            budget.clone(),
            ChannelKind::Control,
            Duration::from_secs(30),
            ConnectionActivity::new(),
            activity_tx,
        );

        timeout(Duration::from_secs(1), started.notified())
            .await
            .expect("Pong must reach the writer promptly while UDP is saturated");
        let first = lock_test_bytes(&first_write).clone();
        assert!(!first.is_empty(), "writer must reach the socket write");
        let mut slice = first.as_slice();
        let frame = read_frame_max(&mut slice, 1024)
            .await
            .expect("decode first written frame")
            .expect("first frame present");
        assert_eq!(frame, Frame::Pong { seq: 42 });
        assert_eq!(
            udp.priority.capacity(),
            0,
            "priority UDP lane must remain saturated"
        );
        assert_eq!(
            udp.bulk.capacity(),
            0,
            "bulk UDP lane must remain saturated"
        );
        assert_eq!(budget.queued(), UDP_QUEUE_LIMIT);
        assert!(
            control_tx.capacity() == CONTROL_OUTBOUND_CAPACITY,
            "control queue must be drained first"
        );
        task.abort();
        let _ = task.await;
    }

    #[tokio::test]
    async fn writer_forces_low_turn_under_control_pressure_and_control_precedes_udp() {
        struct RecordingWriter {
            bytes: Arc<Mutex<Vec<u8>>>,
        }

        impl AsyncWrite for RecordingWriter {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let this = self.get_mut();
                this.bytes
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let control_count = DEFAULT_MAX_CONSECUTIVE_HIGH * 2;
        let control_capacity = control_count + MAX_WRITE_BATCH;
        let (control_tx, control_rx) = mpsc::channel(control_capacity);
        let budget = UdpQueueBudget::new();
        let (udp, udp_priority_rx, udp_bulk_rx) = test_udp_outbound_with_budget(budget.clone());
        let (low_tx, low_rx) = mpsc::channel(OUTBOUND_CAPACITY);
        for seq in 0..control_count as u64 {
            control_tx
                .try_send(Frame::Pong { seq })
                .expect("prefill control queue");
        }
        assert!(budget.try_reserve());
        udp.priority
            .try_send(Frame::UdpDatagram {
                stream_id: 1,
                target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 53),
                data: Bytes::from_static(b"udp"),
            })
            .expect("queue udp frame");
        low_tx
            .try_send(Frame::StreamData {
                stream_id: 7,
                data: Bytes::from_static(b"low"),
            })
            .expect("queue low frame");
        drop(control_tx);
        drop(udp);
        drop(low_tx);

        let bytes = Arc::new(Mutex::new(Vec::new()));
        let writer = RecordingWriter {
            bytes: Arc::clone(&bytes),
        };
        let (activity_tx, _activity_rx) = mpsc::channel(1);
        let task = spawn_writer(
            writer,
            control_rx,
            udp_priority_rx,
            udp_bulk_rx,
            low_rx,
            budget.clone(),
            ChannelKind::Control,
            Duration::from_secs(30),
            ConnectionActivity::new(),
            activity_tx,
        );
        timeout(Duration::from_secs(2), task)
            .await
            .expect("writer timed out")
            .expect("writer join");
        assert_eq!(budget.queued(), 0);

        let bytes = bytes.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let mut frames = Vec::new();
        let mut cursor = bytes.as_slice();
        while !cursor.is_empty() {
            let frame = read_frame_max(&mut cursor, MAX_FRAME_PAYLOAD)
                .await
                .expect("decode written frame")
                .expect("written frame present");
            frames.push(frame);
        }
        assert_eq!(frames.len(), control_count + 2);
        let low_index = frames
            .iter()
            .position(|frame| {
                matches!(
                    frame,
                    Frame::StreamData { stream_id: 7, data } if data.as_ref() == b"low"
                )
            })
            .expect("low StreamData must be written");
        assert!(
            low_index <= DEFAULT_MAX_CONSECUTIVE_HIGH,
            "low lane must get an anti-starvation turn while control stays queued: {low_index}"
        );
        let udp_index = frames
            .iter()
            .position(|frame| matches!(frame, Frame::UdpDatagram { .. }))
            .expect("UDP frame must be written");
        assert_eq!(
            udp_index,
            frames.len() - 1,
            "control frames must precede UDP outside the low anti-starvation turn"
        );
        assert_eq!(
            frames
                .iter()
                .filter(|frame| matches!(frame, Frame::Pong { .. }))
                .count(),
            control_count,
            "every control frame must be delivered"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn writer_idle_deadline_reaps_stalled_writer() {
        let idle = Duration::from_millis(200);
        let (writer, writes, _shutdowns) = MockWriter::stalled();
        let (control_tx, control_rx) = mpsc::channel(8);
        let (_udp_priority_tx, udp_priority_rx) = mpsc::channel(8);
        let (_udp_bulk_tx, udp_bulk_rx) = mpsc::channel(8);
        let (_low_tx, low_rx) = mpsc::channel(8);
        let (activity_tx, mut activity_rx) = mpsc::channel(1);
        let task = spawn_writer(
            writer,
            control_rx,
            udp_priority_rx,
            udp_bulk_rx,
            low_rx,
            UdpQueueBudget::new(),
            ChannelKind::Control,
            idle,
            ConnectionActivity::new(),
            activity_tx,
        );
        control_tx
            .try_send(Frame::Ping { seq: 1 })
            .expect("queue frame");
        timeout(idle * 2, task)
            .await
            .expect("writer must be reaped by idle deadline")
            .expect("writer join");
        assert_eq!(writes.load(Ordering::SeqCst), 0);
        match activity_rx.try_recv() {
            Ok(()) => panic!("stalled writer sent an activity notification"),
            Err(mpsc::error::TryRecvError::Empty | mpsc::error::TryRecvError::Disconnected) => {}
        }
    }

    #[tokio::test(start_paused = true)]
    async fn writer_idle_deadline_resets_on_progress() {
        let idle = Duration::from_millis(200);
        let delay = Duration::from_millis(50);
        let (writer, writes, shutdowns) = MockWriter::delayed(delay);
        let (control_tx, control_rx) = mpsc::channel(8);
        let (udp_priority_tx, udp_priority_rx) = mpsc::channel(8);
        let (udp_bulk_tx, udp_bulk_rx) = mpsc::channel(8);
        let (low_tx, low_rx) = mpsc::channel(8);
        let (activity_tx, mut activity_rx) = mpsc::channel(1);
        let activity = ConnectionActivity::new();
        let task = spawn_writer(
            writer,
            control_rx,
            udp_priority_rx,
            udp_bulk_rx,
            low_rx,
            UdpQueueBudget::new(),
            ChannelKind::Control,
            idle,
            activity.clone(),
            activity_tx,
        );
        let start = tokio::time::Instant::now();
        let frames = 5usize;
        let mut last_progress = 0u64;
        for seq in 0..frames as u64 {
            control_tx
                .send(Frame::Ping { seq })
                .await
                .expect("queue frame");
            timeout(idle, async {
                while writes.load(Ordering::SeqCst) <= seq as usize {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .expect("write progress timeout");
            let progress = activity.writer_progress_ns();
            assert!(
                progress > last_progress,
                "writer progress timestamp must advance"
            );
            last_progress = progress;
        }
        assert!(
            matches!(
                activity_rx.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ),
            "writer must not wake the activity channel per batch"
        );
        assert!(
            start.elapsed() > idle,
            "elapsed must exceed one idle window"
        );
        assert_eq!(writes.load(Ordering::SeqCst), frames);
        assert!(!task.is_finished(), "writer must stay alive across writes");
        drop(control_tx);
        drop(udp_priority_tx);
        drop(udp_bulk_tx);
        drop(low_tx);
        timeout(idle, task)
            .await
            .expect("writer must exit after channels close")
            .expect("writer join");
        assert_eq!(shutdowns.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn channel_loop_exits_promptly_when_writer_fails() {
        use rustls::pki_types::ServerName;
        use tokio_rustls::TlsConnector;

        timeout(Duration::from_secs(8), async {
            let (mut config, client_tls) = test_server_config_and_client_tls();
            config.idle_timeout = Duration::from_secs(30);
            let config = Arc::new(config);
            let server_tls = Arc::clone(&config.tls);
            let server_name = ServerName::try_from("whatsapp.net".to_owned()).expect("server name");

            let listener_a = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind reader listener");
            let addr_a = listener_a.local_addr().expect("reader addr");
            let accept_a = tokio::spawn(async move {
                let (tcp, _) = listener_a.accept().await.expect("accept reader");
                TlsAcceptor::from(server_tls)
                    .accept(tcp)
                    .await
                    .expect("tls accept reader")
            });
            let tcp_a = TcpStream::connect(addr_a).await.expect("connect reader");
            let _client_a = TlsConnector::from(Arc::clone(&client_tls))
                .connect(server_name.clone(), tcp_a)
                .await
                .expect("tls connect reader");
            let server_a = accept_a.await.expect("reader join");
            let (reader, _writer_a) = split(server_a);

            let listener_b = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind writer listener");
            let addr_b = listener_b.local_addr().expect("writer addr");
            let server_tls_b = Arc::clone(&config.tls);
            let accept_b = tokio::spawn(async move {
                let (tcp, _) = listener_b.accept().await.expect("accept writer");
                TlsAcceptor::from(server_tls_b)
                    .accept(tcp)
                    .await
                    .expect("tls accept writer")
            });
            let tcp_b = TcpStream::connect(addr_b).await.expect("connect writer");
            let client_b = TlsConnector::from(Arc::clone(&client_tls))
                .connect(server_name, tcp_b)
                .await
                .expect("tls connect writer");
            let server_b = accept_b.await.expect("writer join");
            let (_reader_b, writer_b) = split(server_b);
            drop(client_b);

            let (writer_control_tx, writer_control_rx) = mpsc::channel(8);
            let (_writer_udp_priority_tx, writer_udp_priority_rx) = mpsc::channel(8);
            let (_writer_udp_bulk_tx, writer_udp_bulk_rx) = mpsc::channel(8);
            let (_writer_low_tx, writer_low_rx) = mpsc::channel(1);
            let (activity_tx, activity_rx) = mpsc::channel(1);
            let activity = ConnectionActivity::new();
            let writer_task = spawn_writer(
                writer_b,
                writer_control_rx,
                writer_udp_priority_rx,
                writer_udp_bulk_rx,
                writer_low_rx,
                UdpQueueBudget::new(),
                ChannelKind::Control,
                Duration::from_secs(30),
                activity.clone(),
                activity_tx,
            );
            let pump = tokio::spawn(async move {
                let mut seq = 0u64;
                loop {
                    match writer_control_tx.try_send(Frame::Pong { seq }) {
                        Ok(()) => seq = seq.wrapping_add(1),
                        Err(mpsc::error::TrySendError::Full(_)) => {}
                        Err(mpsc::error::TrySendError::Closed(_)) => break,
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            });

            let (control_tx, _control_rx) = mpsc::channel(4);
            let (udp, _udp_priority_rx, _udp_bulk_rx) = test_udp_outbound();
            let (low_tx, _low_rx) = mpsc::channel(4);
            let outbound = Outbound {
                control: control_tx,
                udp,
                low: low_tx,
            };
            timeout(
                Duration::from_secs(3),
                run_channel_loop(
                    reader,
                    outbound,
                    Arc::clone(&config),
                    "test",
                    ChannelKind::Control,
                    activity,
                    activity_rx,
                ),
            )
            .await
            .expect("channel loop must exit when writer fails");
            timeout(Duration::from_secs(1), writer_task)
                .await
                .expect("writer must exit")
                .expect("writer join");
            pump.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn full_target_queue_with_closed_receiver_does_not_duplicate_normal_close() {
        let (low_tx, mut low_rx) = mpsc::channel(4);
        low_tx
            .try_send(Frame::StreamClose {
                stream_id: 5,
                code: CloseCode::Timeout,
            })
            .expect("queue low close");
        let (high_tx, mut high_rx) = mpsc::channel(4);
        let (cleanup_tx, mut cleanup_rx) = mpsc::channel(4);
        let (shutdown_tx, _shutdown_rx) = mpsc::channel(1);
        let (to_target, to_target_rx) = mpsc::channel::<TargetInput>(1);
        to_target
            .try_send(TargetInput::data(Bytes::from_static(b"queued")))
            .expect("fill target queue");
        let task = tokio::spawn(std::future::pending::<()>());
        let overflow = test_overflow();
        let mut streams = HashMap::new();
        streams.insert(
            5,
            ActiveStream {
                token: 1,
                kind: StreamKind::Tcp {
                    to_target,
                    overflow: Arc::clone(&overflow),
                },
                task,
                _slot: None,
                _receive_charge: None,
            },
        );

        let mut control = DemuxControl::new(high_tx.clone());
        let keep = forward_stream_data(
            &mut streams,
            &mut control,
            &cleanup_tx,
            &shutdown_tx,
            5,
            Bytes::from_static(b"blocked"),
        );
        assert!(keep);
        drop(to_target_rx);

        let cleanup = timeout(Duration::from_secs(1), cleanup_rx.recv())
            .await
            .expect("cleanup timed out")
            .expect("cleanup closed");
        assert_eq!(cleanup, (5, 1));
        remove_stream(&mut streams, 5);
        assert!(streams.is_empty());
        assert!(high_rx.try_recv().is_err(), "no duplicate Normal close");
        assert_eq!(
            low_rx.try_recv().expect("timeout close preserved"),
            Frame::StreamClose {
                stream_id: 5,
                code: CloseCode::Timeout,
            }
        );
    }

    #[cfg(unix)]
    fn datagram_target_pair() -> (TcpStream, std::os::unix::net::UnixDatagram) {
        let (server, peer) = std::os::unix::net::UnixDatagram::pair().expect("datagram pair");
        server.set_nonblocking(true).expect("nonblocking target");
        let std_stream = std::net::TcpStream::from(std::os::fd::OwnedFd::from(server));
        let stream = TcpStream::from_std(std_stream).expect("register datagram target");
        (stream, peer)
    }

    #[cfg(unix)]
    fn read_queued_datagrams(peer: &std::os::unix::net::UnixDatagram) -> Vec<Vec<u8>> {
        peer.set_nonblocking(true).expect("nonblocking target peer");
        let mut buf = vec![0u8; MAX_STREAM_WRITE_BYTES + 1];
        let mut datagrams = Vec::new();
        loop {
            match peer.recv(&mut buf) {
                Ok(len) => datagrams.push(buf[..len].to_vec()),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("recv target datagram: {error}"),
            }
        }
        datagrams
    }

    #[tokio::test(start_paused = true)]
    async fn connection_activity_tracks_writer_idle_deadline() {
        let idle = Duration::from_millis(400);
        let activity = ConnectionActivity::new();
        assert_eq!(activity.idle_deadline_remaining(idle), Some(idle));
        tokio::time::advance(Duration::from_millis(300)).await;
        activity.record_writer_progress();
        tokio::time::advance(Duration::from_millis(100)).await;
        assert_eq!(
            activity.idle_deadline_remaining(idle),
            Some(Duration::from_millis(300))
        );
        tokio::time::advance(Duration::from_millis(300)).await;
        assert_eq!(activity.idle_deadline_remaining(idle), None);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_reset_is_throttled_and_capped() {
        assert_eq!(idle_reset_interval(Duration::ZERO), Duration::ZERO);
        assert_eq!(
            idle_reset_interval(Duration::from_millis(100)),
            Duration::from_micros(6_250)
        );
        assert_eq!(
            idle_reset_interval(Duration::from_secs(180)),
            MAX_IDLE_RESET_INTERVAL
        );
        let mut reset = IdleReset::new(Duration::from_millis(100));
        assert!(reset.refresh().is_none());
        tokio::time::advance(Duration::from_millis(3)).await;
        assert!(reset.refresh().is_none());
        tokio::time::advance(Duration::from_millis(4)).await;
        let next = reset.refresh().expect("refresh due after idle / 16");
        assert_eq!(
            next,
            tokio::time::Instant::now() + Duration::from_millis(100)
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn tcp_stream_coalesces_queued_data_up_to_frame_cap() {
        let (stream, peer) = datagram_target_pair();
        let (to_target, to_target_rx) = mpsc::channel(STREAM_WRITE_CAPACITY);
        for byte in b'a'..=b'j' {
            to_target
                .try_send(TargetInput::data(Bytes::copy_from_slice(&[byte])))
                .expect("queue data");
        }
        to_target
            .try_send(TargetInput::HalfClose)
            .expect("queue half-close");
        drop(to_target);
        let (cleanup_tx, mut cleanup_rx) = mpsc::channel(4);
        let (out_tx, _out_rx) = mpsc::channel(4);
        let task = tokio::spawn(run_tcp_stream(
            stream,
            1,
            9,
            cleanup_tx,
            to_target_rx,
            test_overflow(),
            out_tx,
            Duration::from_secs(30),
        ));
        timeout(Duration::from_secs(2), task)
            .await
            .expect("tcp stream timed out")
            .expect("tcp stream join");
        assert_eq!(cleanup_rx.try_recv(), Ok((1, 9)));
        assert_eq!(
            read_queued_datagrams(&peer),
            vec![b"abcdefgh".to_vec(), b"ij".to_vec()]
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn tcp_stream_coalesces_queued_data_up_to_byte_cap() {
        let (stream, peer) = datagram_target_pair();
        let (to_target, to_target_rx) = mpsc::channel(STREAM_WRITE_CAPACITY);
        let mut expected_first = Vec::new();
        let mut expected_second = Vec::new();
        for index in 0..5u8 {
            let data = vec![b'a' + index; MAX_FRAME_PAYLOAD];
            if index < 4 {
                expected_first.extend_from_slice(&data);
            } else {
                expected_second = data.clone();
            }
            to_target
                .try_send(TargetInput::data(Bytes::from(data)))
                .expect("queue data");
        }
        to_target
            .try_send(TargetInput::HalfClose)
            .expect("queue half-close");
        drop(to_target);
        let (cleanup_tx, mut cleanup_rx) = mpsc::channel(4);
        let (out_tx, _out_rx) = mpsc::channel(4);
        let task = tokio::spawn(run_tcp_stream(
            stream,
            2,
            10,
            cleanup_tx,
            to_target_rx,
            test_overflow(),
            out_tx,
            Duration::from_secs(30),
        ));
        timeout(Duration::from_secs(2), task)
            .await
            .expect("tcp stream timed out")
            .expect("tcp stream join");
        assert_eq!(cleanup_rx.try_recv(), Ok((2, 10)));
        assert_eq!(
            read_queued_datagrams(&peer),
            vec![expected_first, expected_second]
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn tcp_stream_preserves_pending_half_close_order() {
        let (stream, peer) = datagram_target_pair();
        let (to_target, to_target_rx) = mpsc::channel(STREAM_WRITE_CAPACITY);
        to_target
            .try_send(TargetInput::data(Bytes::from_static(b"abc")))
            .expect("queue data");
        to_target
            .try_send(TargetInput::data(Bytes::from_static(b"def")))
            .expect("queue data");
        to_target
            .try_send(TargetInput::HalfClose)
            .expect("queue half-close");
        to_target
            .try_send(TargetInput::data(Bytes::from_static(b"late")))
            .expect("queue late data");
        drop(to_target);
        let (cleanup_tx, mut cleanup_rx) = mpsc::channel(4);
        let (out_tx, mut out_rx) = mpsc::channel(4);
        let task = tokio::spawn(run_tcp_stream(
            stream,
            3,
            11,
            cleanup_tx,
            to_target_rx,
            test_overflow(),
            out_tx,
            Duration::from_secs(30),
        ));
        let frame = timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("close frame timed out")
            .expect("outbound closed");
        assert_eq!(
            frame,
            Frame::StreamClose {
                stream_id: 3,
                code: CloseCode::Reset,
            }
        );
        assert_eq!(cleanup_rx.try_recv(), Ok((3, 11)));
        timeout(Duration::from_secs(2), task)
            .await
            .expect("tcp stream timed out")
            .expect("tcp stream join");
        assert_eq!(read_queued_datagrams(&peer), vec![b"abcdef".to_vec()]);
    }

    #[cfg(unix)]
    fn full_datagram_target_pair() -> (TcpStream, std::os::unix::net::UnixDatagram) {
        let (server, peer) = std::os::unix::net::UnixDatagram::pair().expect("datagram pair");
        server.set_nonblocking(true).expect("nonblocking target");
        let payload = [0u8; 1024];
        let mut sent = 0usize;
        loop {
            match server.send(&payload) {
                Ok(_) => {
                    sent += 1;
                    assert!(sent < 4096, "datagram buffer did not fill");
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("fill datagram buffer: {error}"),
            }
        }
        assert!(sent > 0);
        let std_stream = std::net::TcpStream::from(std::os::fd::OwnedFd::from(server));
        let stream = TcpStream::from_std(std_stream).expect("register datagram target");
        (stream, peer)
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn tcp_stream_short_idle_defers_to_write_timeout() {
        let (stream, _peer) = full_datagram_target_pair();
        let (to_target, to_target_rx) = mpsc::channel(4);
        to_target
            .try_send(TargetInput::data(Bytes::from(vec![
                b'x';
                MAX_FRAME_PAYLOAD
            ])))
            .expect("queue data");
        drop(to_target);
        let (cleanup_tx, mut cleanup_rx) = mpsc::channel(4);
        let (out_tx, mut out_rx) = mpsc::channel(4);
        let task = tokio::spawn(run_tcp_stream(
            stream,
            14,
            22,
            cleanup_tx,
            to_target_rx,
            test_overflow(),
            out_tx,
            Duration::from_millis(200),
        ));
        let frame = timeout(Duration::from_secs(30), out_rx.recv())
            .await
            .expect("write timeout close timed out")
            .expect("outbound closed");
        assert_eq!(
            frame,
            Frame::StreamClose {
                stream_id: 14,
                code: CloseCode::Timeout,
            }
        );
        assert_eq!(cleanup_rx.try_recv(), Ok((14, 22)));
        timeout(Duration::from_secs(5), task)
            .await
            .expect("tcp stream timed out")
            .expect("tcp stream join");
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn tcp_stream_upload_completion_recomputes_short_idle_timeout() {
        let (stream, peer) = full_datagram_target_pair();
        let (to_target, to_target_rx) = mpsc::channel(4);
        to_target
            .try_send(TargetInput::data(Bytes::from(vec![
                b'x';
                MAX_FRAME_PAYLOAD
            ])))
            .expect("queue blocked write");
        let (cleanup_tx, mut cleanup_rx) = mpsc::channel(4);
        let (out_tx, mut out_rx) = mpsc::channel(4);
        let task = tokio::spawn(run_tcp_stream(
            stream,
            15,
            23,
            cleanup_tx,
            to_target_rx,
            test_overflow(),
            out_tx,
            Duration::from_millis(200),
        ));
        tokio::time::advance(Duration::from_millis(300)).await;
        let _ = read_queued_datagrams(&peer);
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        tokio::time::advance(Duration::from_millis(250)).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            out_rx
                .try_recv()
                .expect("idle close after completed upload"),
            Frame::StreamClose {
                stream_id: 15,
                code: CloseCode::Normal,
            }
        );
        assert_eq!(cleanup_rx.try_recv(), Ok((15, 23)));
        drop(to_target);
        timeout(Duration::from_secs(2), task)
            .await
            .expect("tcp stream timed out")
            .expect("tcp stream join");
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn tcp_stream_write_timeout_closes_with_timeout_code() {
        let (stream, _peer) = full_datagram_target_pair();
        let (to_target, to_target_rx) = mpsc::channel(4);
        to_target
            .try_send(TargetInput::data(Bytes::from(vec![
                b'x';
                MAX_FRAME_PAYLOAD
            ])))
            .expect("queue data");
        drop(to_target);
        let (cleanup_tx, mut cleanup_rx) = mpsc::channel(4);
        let (out_tx, mut out_rx) = mpsc::channel(4);
        let task = tokio::spawn(run_tcp_stream(
            stream,
            4,
            12,
            cleanup_tx,
            to_target_rx,
            test_overflow(),
            out_tx,
            Duration::from_secs(60),
        ));
        let frame = timeout(Duration::from_secs(30), out_rx.recv())
            .await
            .expect("write timeout close timed out")
            .expect("outbound closed");
        assert_eq!(
            frame,
            Frame::StreamClose {
                stream_id: 4,
                code: CloseCode::Timeout,
            }
        );
        assert_eq!(cleanup_rx.try_recv(), Ok((4, 12)));
        timeout(Duration::from_secs(5), task)
            .await
            .expect("tcp stream timed out")
            .expect("tcp stream join");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn tcp_stream_write_error_closes_with_reset_code() {
        let (stream, peer) = datagram_target_pair();
        drop(peer);
        let (to_target, to_target_rx) = mpsc::channel(4);
        to_target
            .try_send(TargetInput::data(Bytes::from_static(b"data")))
            .expect("queue data");
        drop(to_target);
        let (cleanup_tx, mut cleanup_rx) = mpsc::channel(4);
        let (out_tx, mut out_rx) = mpsc::channel(4);
        let task = tokio::spawn(run_tcp_stream(
            stream,
            5,
            13,
            cleanup_tx,
            to_target_rx,
            test_overflow(),
            out_tx,
            Duration::from_secs(30),
        ));
        let frame = timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("write error close timed out")
            .expect("outbound closed");
        assert_eq!(
            frame,
            Frame::StreamClose {
                stream_id: 5,
                code: CloseCode::Reset,
            }
        );
        assert_eq!(cleanup_rx.try_recv(), Ok((5, 13)));
        timeout(Duration::from_secs(2), task)
            .await
            .expect("tcp stream timed out")
            .expect("tcp stream join");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn tcp_stream_write_progress_resets_idle_timeout_and_closes_normal() {
        let (stream, peer) = datagram_target_pair();
        let (to_target, to_target_rx) = mpsc::channel(8);
        let (cleanup_tx, mut cleanup_rx) = mpsc::channel(4);
        let (out_tx, mut out_rx) = mpsc::channel(4);
        let task = tokio::spawn(run_tcp_stream(
            stream,
            6,
            14,
            cleanup_tx,
            to_target_rx,
            test_overflow(),
            out_tx,
            Duration::from_millis(300),
        ));
        for _ in 0..8 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            to_target
                .try_send(TargetInput::data(Bytes::from_static(b"x")))
                .expect("queue progress write");
            assert!(
                out_rx.try_recv().is_err(),
                "idle timeout closed before progress writes finished"
            );
        }
        let frame = timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("idle close timed out")
            .expect("outbound closed");
        assert_eq!(
            frame,
            Frame::StreamClose {
                stream_id: 6,
                code: CloseCode::Normal,
            }
        );
        assert_eq!(cleanup_rx.try_recv(), Ok((6, 14)));
        timeout(Duration::from_secs(2), task)
            .await
            .expect("tcp stream timed out")
            .expect("tcp stream join");
        assert_eq!(read_queued_datagrams(&peer).concat(), b"xxxxxxxx");
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn tcp_stream_write_deadline_resets_between_writes() {
        let (stream, control, peer) = {
            let (server, peer) = std::os::unix::net::UnixDatagram::pair().expect("datagram pair");
            server.set_nonblocking(true).expect("nonblocking server");
            let control = server.try_clone().expect("clone datagram server");
            let std_stream = std::net::TcpStream::from(std::os::fd::OwnedFd::from(server));
            let stream = TcpStream::from_std(std_stream).expect("register datagram target");
            (stream, control, peer)
        };
        let (to_target, to_target_rx) = mpsc::channel(4);
        let (cleanup_tx, mut cleanup_rx) = mpsc::channel(4);
        let (out_tx, mut out_rx) = mpsc::channel(4);
        let task = tokio::spawn(run_tcp_stream(
            stream,
            7,
            15,
            cleanup_tx,
            to_target_rx,
            test_overflow(),
            out_tx,
            Duration::from_secs(60),
        ));
        peer.set_nonblocking(true).expect("nonblocking target peer");
        let mut buf = vec![0u8; MAX_STREAM_WRITE_BYTES + 1];
        to_target
            .try_send(TargetInput::data(Bytes::from_static(b"first")))
            .expect("queue first write");
        let mut received_first = false;
        for _ in 0..100 {
            match peer.recv(&mut buf) {
                Ok(len) if &buf[..len] == b"first" => {
                    received_first = true;
                    break;
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    tokio::task::yield_now().await;
                }
                Err(error) => panic!("recv target datagram: {error}"),
            }
        }
        assert!(received_first, "first write not observed");
        tokio::time::advance(STREAM_SEND_TIMEOUT + Duration::from_secs(1)).await;
        control.set_nonblocking(true).expect("nonblocking control");
        let fill = [0u8; 1024];
        let mut filled = 0usize;
        loop {
            match control.send(&fill) {
                Ok(_) => {
                    filled += 1;
                    assert!(filled < 4096, "datagram buffer did not fill");
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("fill datagram buffer: {error}"),
            }
        }
        assert!(filled > 0);
        let second = vec![b'y'; MAX_FRAME_PAYLOAD];
        to_target
            .try_send(TargetInput::data(Bytes::from(second.clone())))
            .expect("queue second write");
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert!(
            out_rx.try_recv().is_err(),
            "stale write deadline fired on progress"
        );
        loop {
            match peer.recv(&mut buf) {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("drain target datagrams: {error}"),
            }
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
        to_target
            .try_send(TargetInput::HalfClose)
            .expect("queue half-close");
        drop(to_target);
        let cleanup = timeout(Duration::from_secs(5), cleanup_rx.recv())
            .await
            .expect("cleanup timed out")
            .expect("cleanup closed");
        assert_eq!(cleanup, (7, 15));
        assert!(
            out_rx.try_recv().is_err(),
            "no timeout close frame expected"
        );
        timeout(Duration::from_secs(5), task)
            .await
            .expect("tcp stream timed out")
            .expect("tcp stream join");
        assert_eq!(read_queued_datagrams(&peer), vec![second]);
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn full_target_queue_does_not_block_demux_ping_or_second_stream() {
        use crate::v2::client::{V2ClientConfig, V2Session};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        timeout(Duration::from_secs(10), async {
            let (mut config, client_tls) = test_server_config_and_client_tls();
            config.idle_timeout = Duration::from_secs(30);
            let config = Arc::new(config);
            let client_config =
                V2ClientConfig::new(client_tls, "whatsapp.net", test_identity_key());

            let blocked_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind blocked target");
            let blocked_port = blocked_listener
                .local_addr()
                .expect("blocked target addr")
                .port();
            let (blocked_ready_tx, blocked_ready_rx) = tokio::sync::oneshot::channel();
            let blocked_accept = tokio::spawn(async move {
                let (stream, _) = blocked_listener
                    .accept()
                    .await
                    .expect("accept blocked target");
                beam_sys::set_udp_send_buffer(stream.as_raw_fd(), 4096)
                    .expect("shrink blocked target send buffer");
                let _held = stream;
                let _ = blocked_ready_tx.send(());
                std::future::pending::<()>().await;
            });

            let echo_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind echo target");
            let echo_port = echo_listener.local_addr().expect("echo target addr").port();
            let echo_task = tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = echo_listener.accept().await else {
                        break;
                    };
                    tokio::spawn(async move {
                        let mut buf = [0u8; 1024];
                        loop {
                            match stream.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(len) => {
                                    if stream.write_all(&buf[..len]).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    });
                }
            });

            let server_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind server");
            let server_addr = server_listener.local_addr().expect("server addr");
            let server_task = tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = server_listener.accept().await else {
                        break;
                    };
                    let config = Arc::clone(&config);
                    tokio::spawn(async move {
                        let _ = handle_connection(stream, config).await;
                    });
                }
            });

            let mut session = V2Session::connect(server_addr, &client_config, ChannelKind::Control)
                .await
                .expect("connect");
            session
                .open_stream(1, TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, blocked_port))
                .await
                .expect("open blocked stream");
            session
                .open_stream(2, TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo_port))
                .await
                .expect("open echo stream");
            timeout(Duration::from_secs(2), blocked_ready_rx)
                .await
                .expect("blocked target accept timed out")
                .expect("blocked target ready");

            let payload = Bytes::from(vec![b'x'; MAX_FRAME_PAYLOAD]);
            let flood_frames = STREAM_WRITE_CAPACITY + MAX_STREAM_WRITE_FRAMES + 8;
            for _ in 0..flood_frames {
                session
                    .send(&Frame::StreamData {
                        stream_id: 1,
                        data: payload.clone(),
                    })
                    .await
                    .expect("send flood frame");
            }

            let echoed_seq = session
                .ping(7, Duration::from_secs(1))
                .await
                .expect("demux loop must answer Ping while target is blocked");
            assert_eq!(echoed_seq, 7);

            session
                .send(&Frame::StreamData {
                    stream_id: 2,
                    data: Bytes::from_static(b"echo"),
                })
                .await
                .expect("send second stream data");
            let mut echoed = Vec::new();
            timeout(Duration::from_secs(2), async {
                loop {
                    match session.recv().await.expect("recv frame") {
                        Some(Frame::StreamData { stream_id: 2, data }) => {
                            echoed.extend_from_slice(&data);
                            if echoed == b"echo" {
                                break;
                            }
                        }
                        Some(Frame::StreamData { stream_id: 1, .. }) => {}
                        Some(Frame::StreamClose { stream_id: 1, .. }) => {
                            panic!("blocked stream closed unexpectedly")
                        }
                        Some(other) => panic!("unexpected frame: {other:?}"),
                        None => panic!("connection closed before second stream echo"),
                    }
                }
            })
            .await
            .expect("second stream echo timed out");

            echo_task.abort();
            blocked_accept.abort();
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn upload_fast_path_waits_for_overflow_and_resumes_after_drain() {
        let (high_tx, mut high_rx) = mpsc::channel(4);
        let (cleanup_tx, mut cleanup_rx) = mpsc::channel(4);
        let (shutdown_tx, _shutdown_rx) = mpsc::channel(1);
        let (to_target, mut to_target_rx) = mpsc::channel::<TargetInput>(1);
        to_target
            .try_send(TargetInput::data(Bytes::from_static(b"one")))
            .expect("fill target queue");
        let overflow = test_overflow();
        let task = tokio::spawn(std::future::pending::<()>());
        let mut streams = HashMap::new();
        streams.insert(
            1,
            ActiveStream {
                token: 2,
                kind: StreamKind::Tcp {
                    to_target: to_target.clone(),
                    overflow: Arc::clone(&overflow),
                },
                task,
                _slot: None,
                _receive_charge: None,
            },
        );
        let mut control = DemuxControl::new(high_tx.clone());

        assert!(forward_stream_data(
            &mut streams,
            &mut control,
            &cleanup_tx,
            &shutdown_tx,
            1,
            Bytes::from_static(b"two"),
        ));
        assert!(!overflow.fast_path_ready());
        timeout(Duration::from_secs(1), async {
            loop {
                let drained = {
                    let guard = lock_stream_overflow(&overflow);
                    guard.queue.is_empty() && guard.forwarding
                };
                if drained {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("drain did not pop queued data");

        // While the drain is active, new upload data must stay behind it.
        assert!(forward_stream_data(
            &mut streams,
            &mut control,
            &cleanup_tx,
            &shutdown_tx,
            1,
            Bytes::from_static(b"three"),
        ));
        assert_eq!(lock_stream_overflow(&overflow).queue.len(), 1);

        let mut received = Vec::new();
        for _ in 0..3 {
            let input = timeout(Duration::from_secs(1), to_target_rx.recv())
                .await
                .expect("target recv timed out")
                .expect("target channel closed");
            match input {
                TargetInput::Data(data) => received.extend_from_slice(&data),
                _ => panic!("unexpected non-data input"),
            }
        }
        assert_eq!(received, b"onetwothree");
        timeout(Duration::from_secs(1), async {
            while !overflow.fast_path_ready() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("drain did not clear active gate");

        assert!(forward_stream_data(
            &mut streams,
            &mut control,
            &cleanup_tx,
            &shutdown_tx,
            1,
            Bytes::from_static(b"four"),
        ));
        let fourth = timeout(Duration::from_secs(1), to_target_rx.recv())
            .await
            .expect("post-drain data timed out")
            .expect("target channel closed");
        assert!(matches!(fourth, TargetInput::Data(data) if data.as_ref() == b"four"));
        assert!(high_rx.try_recv().is_err(), "no close expected");
        assert!(cleanup_rx.try_recv().is_err(), "no cleanup expected");
        remove_stream(&mut streams, 1);
        assert!(!overflow.fast_path_ready());
    }

    #[tokio::test]
    async fn overflow_preserves_data_then_half_close_order() {
        let (high_tx, mut high_rx) = mpsc::channel(4);
        let (cleanup_tx, mut cleanup_rx) = mpsc::channel(4);
        let (shutdown_tx, _shutdown_rx) = mpsc::channel(1);
        let (to_target, mut to_target_rx) = mpsc::channel::<TargetInput>(1);
        to_target
            .try_send(TargetInput::data(Bytes::from_static(b"first")))
            .expect("fill target queue");
        let overflow = test_overflow();
        let task = tokio::spawn(std::future::pending::<()>());
        let mut streams = HashMap::new();
        streams.insert(
            1,
            ActiveStream {
                token: 2,
                kind: StreamKind::Tcp {
                    to_target: to_target.clone(),
                    overflow: Arc::clone(&overflow),
                },
                task,
                _slot: None,
                _receive_charge: None,
            },
        );
        let mut control = DemuxControl::new(high_tx.clone());

        assert!(forward_stream_data(
            &mut streams,
            &mut control,
            &cleanup_tx,
            &shutdown_tx,
            1,
            Bytes::from_static(b"second"),
        ));
        assert!(forward_stream_half_close(
            &mut streams,
            &mut control,
            &cleanup_tx,
            &shutdown_tx,
            1
        ));

        let first = timeout(Duration::from_secs(1), to_target_rx.recv())
            .await
            .expect("first data timed out")
            .expect("target channel closed");
        let second = timeout(Duration::from_secs(1), to_target_rx.recv())
            .await
            .expect("second data timed out")
            .expect("target channel closed");
        let half_close = timeout(Duration::from_secs(1), to_target_rx.recv())
            .await
            .expect("half-close timed out")
            .expect("target channel closed");
        assert!(matches!(first, TargetInput::Data(data) if data.as_ref() == b"first"));
        assert!(matches!(second, TargetInput::Data(data) if data.as_ref() == b"second"));
        assert!(matches!(half_close, TargetInput::HalfClose));
        assert!(to_target_rx.try_recv().is_err(), "frame duplicated");
        assert!(high_rx.try_recv().is_err(), "no close expected");
        assert!(cleanup_rx.try_recv().is_err(), "no cleanup expected");

        remove_stream(&mut streams, 1);
    }

    #[tokio::test]
    async fn overflow_half_close_at_data_capacity_is_queued_before_close() {
        let (high_tx, mut high_rx) = mpsc::channel(4);
        let (cleanup_tx, mut cleanup_rx) = mpsc::channel(4);
        let (shutdown_tx, _shutdown_rx) = mpsc::channel(1);
        let (to_target, mut to_target_rx) = mpsc::channel::<TargetInput>(1);
        to_target
            .try_send(TargetInput::data(Bytes::from_static(b"queued")))
            .expect("fill target queue");
        let overflow = test_overflow();
        let task = tokio::spawn(std::future::pending::<()>());
        let mut streams = HashMap::new();
        streams.insert(
            9,
            ActiveStream {
                token: 10,
                kind: StreamKind::Tcp {
                    to_target: to_target.clone(),
                    overflow: Arc::clone(&overflow),
                },
                task,
                _slot: None,
                _receive_charge: None,
            },
        );
        let mut control = DemuxControl::new(high_tx.clone());
        for _ in 0..STREAM_OVERFLOW_CAPACITY {
            assert!(forward_stream_data(
                &mut streams,
                &mut control,
                &cleanup_tx,
                &shutdown_tx,
                9,
                Bytes::from_static(b"x"),
            ));
        }
        assert!(forward_stream_half_close(
            &mut streams,
            &mut control,
            &cleanup_tx,
            &shutdown_tx,
            9,
        ));
        assert!(
            streams.contains_key(&9),
            "half-close must not kill the stream"
        );
        assert!(high_rx.try_recv().is_err(), "no timeout close expected");
        assert!(cleanup_rx.try_recv().is_err(), "no cleanup expected");

        let mut data_frames = 0usize;
        loop {
            let input = timeout(Duration::from_secs(1), to_target_rx.recv())
                .await
                .expect("target input timed out")
                .expect("target channel closed");
            match input {
                TargetInput::Data(_) => data_frames += 1,
                TargetInput::HalfClose => break,
            }
        }
        assert_eq!(data_frames, STREAM_OVERFLOW_CAPACITY + 1);
        assert!(high_rx.try_recv().is_err(), "no late close expected");

        remove_stream(&mut streams, 9);
    }

    #[tokio::test]
    async fn overflow_cap_closes_stream_once_and_cleans_up() {
        let (high_tx, mut high_rx) = mpsc::channel(4);
        let (cleanup_tx, mut cleanup_rx) = mpsc::channel(4);
        let (shutdown_tx, _shutdown_rx) = mpsc::channel(1);
        let (to_target, _to_target_rx) = mpsc::channel::<TargetInput>(1);
        to_target
            .try_send(TargetInput::data(Bytes::from_static(b"queued")))
            .expect("fill target queue");
        let budget = Arc::new(OverflowBudget::new());
        let overflow = Arc::new(SharedOverflow::new(Arc::clone(&budget)));
        let task = tokio::spawn(std::future::pending::<()>());
        let mut streams = HashMap::new();
        streams.insert(
            3,
            ActiveStream {
                token: 4,
                kind: StreamKind::Tcp {
                    to_target: to_target.clone(),
                    overflow: Arc::clone(&overflow),
                },
                task,
                _slot: None,
                _receive_charge: None,
            },
        );

        let mut control = DemuxControl::new(high_tx.clone());
        for _ in 0..STREAM_OVERFLOW_CAPACITY {
            assert!(forward_stream_data(
                &mut streams,
                &mut control,
                &cleanup_tx,
                &shutdown_tx,
                3,
                Bytes::from_static(b"x"),
            ));
        }
        assert!(forward_stream_data(
            &mut streams,
            &mut control,
            &cleanup_tx,
            &shutdown_tx,
            3,
            Bytes::from_static(b"overflow"),
        ));

        assert!(streams.is_empty());
        assert_eq!(
            high_rx.try_recv().expect("timeout close missing"),
            Frame::StreamClose {
                stream_id: 3,
                code: CloseCode::Timeout,
            }
        );
        assert!(high_rx.try_recv().is_err(), "duplicate close");
        assert!(cleanup_rx.try_recv().is_err(), "unexpected cleanup");
        {
            let guard = lock_stream_overflow(&overflow);
            assert!(!guard.alive);
            assert!(guard.queue.is_empty());
            assert_eq!(guard.bytes, 0);
            assert_eq!(budget.used(), 0);
        }
        tokio::task::yield_now().await;
        assert!(high_rx.try_recv().is_err(), "stale close after cap");
        assert!(cleanup_rx.try_recv().is_err(), "stale cleanup after cap");
    }

    #[tokio::test(start_paused = true)]
    async fn overflow_timeout_closes_stream_once_and_signals_cleanup() {
        let (high_tx, mut high_rx) = mpsc::channel(4);
        let (cleanup_tx, mut cleanup_rx) = mpsc::channel(4);
        let (shutdown_tx, mut shutdown_rx) = mpsc::channel(1);
        let (to_target, _to_target_rx) = mpsc::channel::<TargetInput>(1);
        to_target
            .try_send(TargetInput::data(Bytes::from_static(b"queued")))
            .expect("fill target queue");
        let budget = Arc::new(OverflowBudget::new());
        let overflow = Arc::new(SharedOverflow::new(Arc::clone(&budget)));
        let task = tokio::spawn(std::future::pending::<()>());
        let mut streams = HashMap::new();
        streams.insert(
            5,
            ActiveStream {
                token: 6,
                kind: StreamKind::Tcp {
                    to_target: to_target.clone(),
                    overflow: Arc::clone(&overflow),
                },
                task,
                _slot: None,
                _receive_charge: None,
            },
        );

        let mut control = DemuxControl::new(high_tx.clone());
        assert!(forward_stream_data(
            &mut streams,
            &mut control,
            &cleanup_tx,
            &shutdown_tx,
            5,
            Bytes::from_static(b"blocked"),
        ));
        for _ in 0..10 {
            tokio::task::yield_now().await;
            let popped = {
                let guard = lock_stream_overflow(&overflow);
                guard.queue.is_empty() && guard.forwarding
            };
            if popped {
                break;
            }
        }
        {
            let guard = lock_stream_overflow(&overflow);
            assert!(guard.queue.is_empty() && guard.forwarding);
        }

        tokio::time::advance(STREAM_SEND_TIMEOUT + Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        let frame = timeout(Duration::from_secs(1), high_rx.recv())
            .await
            .expect("timeout close timed out")
            .expect("high queue closed");
        assert_eq!(
            frame,
            Frame::StreamClose {
                stream_id: 5,
                code: CloseCode::Timeout,
            }
        );
        let cleanup = timeout(Duration::from_secs(1), cleanup_rx.recv())
            .await
            .expect("cleanup timed out")
            .expect("cleanup channel closed");
        assert_eq!(cleanup, (5, 6));
        assert!(high_rx.try_recv().is_err(), "duplicate close");
        assert!(shutdown_rx.try_recv().is_err());
        {
            let guard = lock_stream_overflow(&overflow);
            assert!(!guard.alive);
            assert!(guard.queue.is_empty());
            assert_eq!(guard.bytes, 0);
            assert_eq!(budget.used(), 0);
        }

        remove_stream(&mut streams, 5);
        assert!(streams.is_empty());
        tokio::time::advance(STREAM_SEND_TIMEOUT).await;
        tokio::task::yield_now().await;
        assert!(high_rx.try_recv().is_err(), "stale close after timeout");
    }

    #[tokio::test]
    async fn removal_and_finish_drop_pending_without_extra_closes() {
        let (high_tx, mut high_rx) = mpsc::channel(4);
        let (cleanup_tx, mut cleanup_rx) = mpsc::channel(4);
        let (shutdown_tx, _shutdown_rx) = mpsc::channel(1);
        let (to_target, to_target_rx) = mpsc::channel::<TargetInput>(1);
        to_target
            .try_send(TargetInput::data(Bytes::from_static(b"queued")))
            .expect("fill target queue");
        let holder = tokio::spawn(async move {
            let _held = to_target_rx;
            std::future::pending::<()>().await;
        });
        let budget = Arc::new(OverflowBudget::new());
        let overflow = Arc::new(SharedOverflow::new(Arc::clone(&budget)));
        let mut streams = HashMap::new();
        streams.insert(
            7,
            ActiveStream {
                token: 8,
                kind: StreamKind::Tcp {
                    to_target: to_target.clone(),
                    overflow: Arc::clone(&overflow),
                },
                task: holder,
                _slot: None,
                _receive_charge: None,
            },
        );
        let mut control = DemuxControl::new(high_tx.clone());
        assert!(forward_stream_data(
            &mut streams,
            &mut control,
            &cleanup_tx,
            &shutdown_tx,
            7,
            Bytes::from_static(b"pending"),
        ));
        assert!(forward_stream_half_close(
            &mut streams,
            &mut control,
            &cleanup_tx,
            &shutdown_tx,
            7
        ));

        remove_stream(&mut streams, 7);
        assert!(streams.is_empty());
        {
            let guard = lock_stream_overflow(&overflow);
            assert!(!guard.alive);
            assert!(guard.queue.is_empty());
            assert_eq!(guard.bytes, 0);
            assert_eq!(budget.used(), 0);
        }
        tokio::task::yield_now().await;
        assert!(high_rx.try_recv().is_err(), "close after removal");
        assert!(cleanup_rx.try_recv().is_err(), "cleanup after removal");

        let (to_target, to_target_rx) = mpsc::channel::<TargetInput>(1);
        to_target
            .try_send(TargetInput::data(Bytes::from_static(b"queued")))
            .expect("fill second target queue");
        let holder = tokio::spawn(async move {
            let _held = to_target_rx;
            std::future::pending::<()>().await;
        });
        let budget2 = Arc::new(OverflowBudget::new());
        let overflow = Arc::new(SharedOverflow::new(Arc::clone(&budget2)));
        let mut streams = HashMap::new();
        streams.insert(
            9,
            ActiveStream {
                token: 10,
                kind: StreamKind::Tcp {
                    to_target: to_target.clone(),
                    overflow: Arc::clone(&overflow),
                },
                task: holder,
                _slot: None,
                _receive_charge: None,
            },
        );
        assert!(forward_stream_data(
            &mut streams,
            &mut control,
            &cleanup_tx,
            &shutdown_tx,
            9,
            Bytes::from_static(b"pending"),
        ));
        finish_channel_loop(streams);
        {
            let guard = lock_stream_overflow(&overflow);
            assert!(!guard.alive);
            assert!(guard.queue.is_empty());
            assert_eq!(guard.bytes, 0);
            assert_eq!(budget2.used(), 0);
        }
        tokio::task::yield_now().await;
        assert!(high_rx.try_recv().is_err(), "close after finish");
        assert!(cleanup_rx.try_recv().is_err(), "cleanup after finish");
    }

    #[test]
    fn push_idle_tracker_only_protects_push_ports_and_notifies_end() {
        let (tracker, mut changed) = PushIdleTracker::new();
        assert!(!tracker.is_active());
        assert!(tracker.track_push_port(443).is_none());
        assert!(!tracker.is_active());

        let guard = tracker.track_push_port(5222).expect("push guard");
        let second = tracker.track_push_port(5230).expect("second guard");
        assert!(tracker.is_active());
        assert!(changed.has_changed().expect("watch open"));
        let _ = changed.borrow_and_update();
        drop(second);
        assert!(tracker.is_active());
        assert!(changed.has_changed().expect("watch open"));
        let _ = changed.borrow_and_update();
        drop(guard);
        assert!(!tracker.is_active());
        assert_eq!(*changed.borrow_and_update(), 0);
    }

    #[test]
    fn demux_control_bounds_queue_and_preserves_fifo_order() {
        let (high_tx, mut high_rx) = mpsc::channel(1);
        high_tx
            .try_send(Frame::Pong { seq: 0 })
            .expect("prefill high lane");
        let mut control = DemuxControl::new(high_tx);
        for seq in 1..=CONTROL_OFFLOAD_CAPACITY as u64 {
            assert!(control.send(Frame::Pong { seq }));
        }
        assert!(
            !control.send(Frame::Pong { seq: 999 }),
            "control backlog must have a hard bound"
        );
        assert_eq!(
            high_rx.try_recv().expect("prefilled"),
            Frame::Pong { seq: 0 }
        );
        let mut seen = Vec::new();
        while let Some(frame) = control.take_next() {
            control.finish_in_flight();
            if let Frame::Pong { seq } = frame {
                seen.push(seq);
            }
        }
        assert_eq!(
            seen,
            (1..=CONTROL_OFFLOAD_CAPACITY as u64).collect::<Vec<_>>()
        );
        drop(high_rx);
        assert!(!control.send(Frame::Pong { seq: 1000 }));
    }

    #[tokio::test]
    async fn udp_socket_slot_installs_and_drains_pending_atomically() {
        let socket = Arc::new(
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind test socket"),
        );
        let receive_budget = Arc::new(UdpReceiveBudget::new(1024));
        let slot = UdpSocketSlot::pending(Arc::clone(&receive_budget));
        for index in 0..UDP_PENDING_BIND_CAPACITY {
            let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 1000 + index as u16);
            let data = Bytes::from(vec![index as u8]);
            assert!(matches!(
                slot.get_or_queue(&target, &data),
                UdpSlotQueue::Queued
            ));
        }
        assert_eq!(receive_budget.used(), UDP_PENDING_BIND_CAPACITY);
        let overflow_target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 2000);
        let overflow_data = Bytes::from_static(b"overflow");
        assert!(matches!(
            slot.get_or_queue(&overflow_target, &overflow_data),
            UdpSlotQueue::Full
        ));

        let pending = slot.install(Arc::clone(&socket));
        assert_eq!(pending.len(), UDP_PENDING_BIND_CAPACITY);
        for (index, pending) in pending.into_iter().enumerate() {
            let UdpPendingDatagram {
                target,
                data,
                _charge,
            } = pending;
            assert_eq!(
                target,
                TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 1000 + index as u16)
            );
            assert_eq!(data.as_ref(), &[index as u8]);
        }
        assert_eq!(receive_budget.used(), 0);

        // A datagram that arrives after install gets the socket immediately and
        // cannot be stranded behind an empty drain.
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 3000);
        let data = Bytes::from_static(b"after-bind");
        match slot.get_or_queue(&target, &data) {
            UdpSlotQueue::Ready(ready) => assert!(Arc::ptr_eq(&ready, &socket)),
            UdpSlotQueue::Queued | UdpSlotQueue::Full => {
                panic!("installed socket must be returned immediately")
            }
        }
        assert!(slot.install(Arc::clone(&socket)).is_empty());
    }

    #[tokio::test]
    async fn push_dial_releases_guard_on_dial_error() {
        let (mut config, _) = test_server_config_and_client_tls();
        config.allow_private_egress = false;
        let config = Arc::new(config);
        let (tracker, _changed) = PushIdleTracker::new();
        let (cleanup_tx, mut cleanup_rx) = mpsc::channel(4);
        let (shutdown_tx, _shutdown_rx) = mpsc::channel(1);
        let (low_tx, _low_rx) = mpsc::channel(OUTBOUND_CAPACITY);
        let (high_tx, mut high_rx) = mpsc::channel(OUTBOUND_CAPACITY);
        let (_to_target, to_target_rx) = mpsc::channel(STREAM_WRITE_CAPACITY);
        let active_slot = config.try_acquire_tcp_stream("test").expect("active slot");
        let dial_slot = config.try_acquire_tcp_dial("test").expect("dial slot");
        let task = tokio::spawn(dial_and_run_tcp_stream(
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 5222),
            Arc::clone(&config),
            3,
            7,
            cleanup_tx,
            to_target_rx,
            test_overflow(),
            low_tx,
            high_tx,
            shutdown_tx,
            tracker.clone(),
            active_slot,
            dial_slot,
        ));
        let cleanup = timeout(Duration::from_secs(2), cleanup_rx.recv())
            .await
            .expect("cleanup timed out")
            .expect("cleanup closed");
        assert_eq!(cleanup, (3, 7));
        assert!(!tracker.is_active(), "push guard must drop on dial error");
        assert_eq!(
            high_rx.try_recv().expect("close frame"),
            Frame::StreamClose {
                stream_id: 3,
                code: CloseCode::EgressBlocked,
            }
        );
        timeout(Duration::from_secs(2), task)
            .await
            .expect("dial task timed out")
            .expect("dial task join");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn channel_loop_keeps_lane_alive_for_push_stream_floor() {
        use rustls::pki_types::ServerName;
        use tokio_rustls::TlsConnector;

        timeout(Duration::from_secs(10), async {
            let mut bound = None;
            for port in [5222u16, 5223, 5228, 5229, 5230, 8883, 1883] {
                if let Ok(listener) =
                    tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await
                {
                    bound = Some((listener, port));
                    break;
                }
            }
            let (push_listener, push_port) = bound.expect("one push port must bind on loopback");
            let (mut config, client_tls) = test_server_config_and_client_tls();
            config.idle_timeout = Duration::from_millis(150);
            let server_tls = Arc::clone(&config.tls);
            let config = Arc::new(config);
            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind server");
            let addr = listener.local_addr().expect("server addr");
            let accept = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.expect("accept tcp");
                TlsAcceptor::from(server_tls)
                    .accept(tcp)
                    .await
                    .expect("tls accept")
            });
            let tcp = TcpStream::connect(addr).await.expect("connect tcp");
            let server_name = ServerName::try_from("whatsapp.net".to_owned()).expect("server name");
            let mut client = TlsConnector::from(client_tls)
                .connect(server_name, tcp)
                .await
                .expect("tls connect");
            let server_stream = accept.await.expect("accept join");
            let (reader, _writer) = split(server_stream);
            let (control_tx, _control_rx) = mpsc::channel(CONTROL_OUTBOUND_CAPACITY);
            let (udp, _udp_priority_rx, _udp_bulk_rx) = test_udp_outbound();
            let (low_tx, _low_rx) = mpsc::channel(OUTBOUND_CAPACITY);
            let outbound = Outbound {
                control: control_tx,
                udp,
                low: low_tx,
            };
            let (_activity_tx, activity_rx) = mpsc::channel(1);
            let mut loop_task = tokio::spawn(run_channel_loop(
                reader,
                outbound,
                Arc::clone(&config),
                "test",
                ChannelKind::Control,
                ConnectionActivity::new(),
                activity_rx,
            ));
            write_frame(
                &mut client,
                &Frame::StreamOpen {
                    stream_id: 1,
                    target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, push_port),
                },
            )
            .await
            .expect("write stream open");
            let (_target, _) = timeout(Duration::from_secs(2), push_listener.accept())
                .await
                .expect("push target accept timed out")
                .expect("accept push target");
            tokio::time::sleep(Duration::from_millis(40)).await;
            tokio::time::sleep(config.idle_timeout * 3).await;
            assert!(
                !loop_task.is_finished(),
                "lane idle must not close while a push stream is active"
            );
            write_frame(
                &mut client,
                &Frame::StreamClose {
                    stream_id: 1,
                    code: CloseCode::Normal,
                },
            )
            .await
            .expect("write stream close");
            timeout(Duration::from_secs(2), &mut loop_task)
                .await
                .expect("lane must close after the push stream ends")
                .expect("channel loop join");
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn channel_loop_offloads_rejection_and_ping_when_control_queue_full() {
        use rustls::pki_types::ServerName;
        use tokio_rustls::TlsConnector;

        timeout(Duration::from_secs(8), async {
            let (mut config, client_tls) = test_server_config_and_client_tls();
            config.max_streams_per_conn = 0;
            config.idle_timeout = Duration::from_secs(30);
            let server_tls = Arc::clone(&config.tls);
            let config = Arc::new(config);
            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind server");
            let addr = listener.local_addr().expect("server addr");
            let accept = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.expect("accept tcp");
                TlsAcceptor::from(server_tls)
                    .accept(tcp)
                    .await
                    .expect("tls accept")
            });
            let tcp = TcpStream::connect(addr).await.expect("connect tcp");
            let server_name = ServerName::try_from("whatsapp.net".to_owned()).expect("server name");
            let mut client = TlsConnector::from(client_tls)
                .connect(server_name, tcp)
                .await
                .expect("tls connect");
            let server_stream = accept.await.expect("accept join");
            let (reader, _writer) = split(server_stream);
            let (control_tx, mut high_rx) = mpsc::channel(CONTROL_OUTBOUND_CAPACITY);
            for seq in 0..CONTROL_OUTBOUND_CAPACITY as u64 {
                control_tx
                    .try_send(Frame::Pong { seq })
                    .expect("prefill control queue");
            }
            let (udp, _udp_priority_rx, _udp_bulk_rx) = test_udp_outbound();
            let (low_tx, _low_rx) = mpsc::channel(OUTBOUND_CAPACITY);
            let outbound = Outbound {
                control: control_tx,
                udp,
                low: low_tx,
            };
            let (_activity_tx, activity_rx) = mpsc::channel(1);
            let loop_task = tokio::spawn(run_channel_loop(
                reader,
                outbound,
                config,
                "test",
                ChannelKind::Control,
                ConnectionActivity::new(),
                activity_rx,
            ));
            write_frame(
                &mut client,
                &Frame::StreamOpen {
                    stream_id: 1,
                    target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 9),
                },
            )
            .await
            .expect("write rejected open");
            write_frame(&mut client, &Frame::Ping { seq: 777 })
                .await
                .expect("write ping");
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(
                !loop_task.is_finished(),
                "demux must stay alive while control queue is full"
            );
            let mut close_seen = false;
            let mut pong_seen = false;
            while !(close_seen && pong_seen) {
                let frame = timeout(Duration::from_secs(2), high_rx.recv())
                    .await
                    .expect("deferred control frame timed out")
                    .expect("control lane closed");
                match frame {
                    Frame::StreamClose {
                        stream_id: 1,
                        code: CloseCode::Rejected,
                    } => {
                        assert!(!pong_seen, "close must stay ahead of the later Pong");
                        close_seen = true;
                    }
                    Frame::Pong { seq: 777 } => {
                        assert!(close_seen, "Pong must stay behind the earlier close");
                        pong_seen = true;
                    }
                    Frame::Pong { .. } => {}
                    other => panic!("unexpected deferred frame: {other:?}"),
                }
            }
            assert!(!loop_task.is_finished());
            loop_task.abort();
            let _ = loop_task.await;
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn handle_udp_datagram_offloads_initial_bind_and_sends() {
        let config = test_server_config();
        let target = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind udp target");
        let target_port = target.local_addr().expect("target addr").port();
        let (cleanup_tx, mut cleanup_rx) = mpsc::channel(4);
        let (shutdown_tx, _shutdown_rx) = mpsc::channel(1);
        let (out_tx, _out_rx) = mpsc::channel(CONTROL_OUTBOUND_CAPACITY);
        let mut control = DemuxControl::new(out_tx);
        let (udp, _udp_priority_rx, _udp_bulk_rx) = test_udp_outbound();
        let udp_ops = Arc::new(Semaphore::new(1));
        let mut streams = HashMap::new();

        let keep = handle_udp_datagram(
            &mut streams,
            StreamCleanup {
                tx: &cleanup_tx,
                shutdown: &shutdown_tx,
                token: 9,
            },
            &mut control,
            &udp,
            &config,
            "test",
            &udp_ops,
            44,
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, target_port),
            Bytes::from_static(b"hello"),
        );
        assert!(keep);
        assert_eq!(streams.len(), 1);
        let mut buf = [0u8; 16];
        let (len, _) = timeout(Duration::from_secs(2), target.recv_from(&mut buf))
            .await
            .expect("udp target recv timed out")
            .expect("udp target recv");
        assert_eq!(&buf[..len], b"hello");
        assert!(cleanup_rx.try_recv().is_err());
        remove_stream(&mut streams, 44);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn tcp_stream_download_flows_while_upload_write_is_blocked() {
        let (stream, peer) = full_datagram_target_pair();
        let (to_target, to_target_rx) = mpsc::channel(2);
        let (cleanup_tx, _cleanup_rx) = mpsc::channel(4);
        let (out_tx, mut out_rx) = mpsc::channel(8);
        let task = tokio::spawn(run_tcp_stream(
            stream,
            8,
            16,
            cleanup_tx,
            to_target_rx,
            test_overflow(),
            out_tx,
            Duration::from_secs(30),
        ));
        to_target
            .try_send(TargetInput::data(Bytes::from(vec![
                b'x';
                MAX_FRAME_PAYLOAD
            ])))
            .expect("queue blocked upload");
        tokio::time::sleep(Duration::from_millis(50)).await;
        peer.send(b"download-while-blocked")
            .expect("send download to blocked target");
        let frame = timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("download frame timed out while upload was blocked")
            .expect("outbound closed");
        match frame {
            Frame::StreamData { stream_id: 8, data } => {
                assert_eq!(data.as_ref(), b"download-while-blocked");
            }
            other => panic!("unexpected frame: {other:?}"),
        }
        task.abort();
        let _ = task.await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tcp_stream_split_directions_flow_and_half_close_cleanly() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        timeout(Duration::from_secs(8), async {
            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind listener");
            let addr = listener.local_addr().expect("listener addr");
            let stream = TcpStream::connect(addr).await.expect("connect");
            let (mut peer, _) = listener.accept().await.expect("accept");
            let (to_target, to_target_rx) = mpsc::channel(8);
            let (cleanup_tx, mut cleanup_rx) = mpsc::channel(4);
            let (out_tx, mut out_rx) = mpsc::channel(16);
            let task = tokio::spawn(run_tcp_stream(
                stream,
                12,
                24,
                cleanup_tx,
                to_target_rx,
                test_overflow(),
                out_tx,
                Duration::from_secs(5),
            ));
            to_target
                .send(TargetInput::data(Bytes::from_static(b"upload")))
                .await
                .expect("queue upload");
            peer.write_all(b"download").await.expect("write download");
            let mut upload = [0u8; 6];
            timeout(Duration::from_secs(2), peer.read_exact(&mut upload))
                .await
                .expect("upload read timed out")
                .expect("read upload");
            assert_eq!(&upload, b"upload");
            let mut downloaded = Vec::new();
            while downloaded.len() < 8 {
                let frame = timeout(Duration::from_secs(2), out_rx.recv())
                    .await
                    .expect("download frame timed out")
                    .expect("outbound closed");
                match frame {
                    Frame::StreamData {
                        stream_id: 12,
                        data,
                    } => {
                        downloaded.extend_from_slice(&data);
                    }
                    other => panic!("unexpected frame: {other:?}"),
                }
            }
            assert_eq!(downloaded, b"download");
            to_target
                .send(TargetInput::HalfClose)
                .await
                .expect("queue half-close");
            let mut byte = [0u8; 1];
            assert_eq!(
                timeout(Duration::from_secs(2), peer.read(&mut byte))
                    .await
                    .expect("target EOF read timed out")
                    .expect("read target EOF"),
                0,
                "target must see the client half-close"
            );
            assert!(
                out_rx.try_recv().is_err(),
                "stream must stay open until the target EOF"
            );
            peer.shutdown().await.expect("shutdown target write half");
            let mut half_close = false;
            let mut closed = false;
            while !(half_close && closed) {
                let frame = timeout(Duration::from_secs(2), out_rx.recv())
                    .await
                    .expect("close frames timed out")
                    .expect("outbound closed");
                match frame {
                    Frame::StreamHalfClose { stream_id: 12 } => {
                        assert!(!half_close, "duplicate StreamHalfClose");
                        half_close = true;
                    }
                    Frame::StreamClose {
                        stream_id: 12,
                        code: CloseCode::Normal,
                    } => {
                        assert!(!closed, "duplicate StreamClose");
                        closed = true;
                    }
                    other => panic!("unexpected frame: {other:?}"),
                }
            }
            let cleanup = timeout(Duration::from_secs(2), cleanup_rx.recv())
                .await
                .expect("cleanup timed out")
                .expect("cleanup closed");
            assert_eq!(cleanup, (12, 24));
            assert!(cleanup_rx.try_recv().is_err());
            timeout(Duration::from_secs(2), task)
                .await
                .expect("tcp stream timed out")
                .expect("tcp stream join");
        })
        .await
        .expect("test timed out");
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn dial_tcp_applies_destination_tuning_on_loopback() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind listener");
        let port = listener.local_addr().expect("listener addr").port();
        let accept = tokio::spawn(async move { listener.accept().await });
        let config = test_server_config();
        let stream = dial_tcp(&TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, port), &config)
            .await
            .expect("dial loopback");
        let _ = timeout(Duration::from_secs(2), accept)
            .await
            .expect("accept timed out")
            .expect("accept join")
            .expect("accept");
        let handle = stream.as_raw_fd();
        let mss = beam_sys::get_tcp_maxseg(handle).expect("read TCP_MAXSEG");
        assert!(
            mss == crate::socket::TARGET_MSS || mss == crate::socket::TARGET_MSS - 12,
            "unexpected negotiated MSS: {mss}"
        );
        assert!(stream.nodelay().expect("read TCP_NODELAY"));
        assert!(beam_sys::get_tcp_keepalive(handle).expect("read SO_KEEPALIVE"));
        assert_eq!(
            beam_sys::get_tcp_keepcnt(handle).expect("read TCP_KEEPCNT"),
            TARGET_TCP_KEEPALIVE_COUNT
        );
        assert_eq!(
            beam_sys::get_tcp_user_timeout(handle).expect("read TCP_USER_TIMEOUT"),
            TARGET_TCP_USER_TIMEOUT
        );
    }
    #[tokio::test]
    async fn many_slow_tcp_streams_share_strict_upload_byte_cap() {
        let (high_tx, mut high_rx) = mpsc::channel(64);
        let (cleanup_tx, _cleanup_rx) = mpsc::channel(64);
        let (shutdown_tx, _shutdown_rx) = mpsc::channel(1);
        let budget = Arc::new(OverflowBudget::new());
        let mut control = DemuxControl::new(high_tx);
        let mut streams = HashMap::new();
        let mut receivers = Vec::new();
        for stream_id in 1..=16u32 {
            let (to_target, to_target_rx) = mpsc::channel::<TargetInput>(STREAM_WRITE_CAPACITY);
            receivers.push(to_target_rx);
            let overflow = Arc::new(SharedOverflow::new(Arc::clone(&budget)));
            let task = tokio::spawn(std::future::pending::<()>());
            streams.insert(
                stream_id,
                ActiveStream {
                    token: u64::from(stream_id),
                    kind: StreamKind::Tcp {
                        to_target,
                        overflow,
                    },
                    task,
                    _slot: None,
                    _receive_charge: None,
                },
            );
        }
        let frame = Bytes::from(vec![0u8; MAX_FRAME_PAYLOAD]);
        let mut accepted = 0usize;
        let mut rejected_stream = None;
        'outer: for stream_id in 1..=16u32 {
            for _ in 0..STREAM_WRITE_CAPACITY {
                let keep = forward_stream_data(
                    &mut streams,
                    &mut control,
                    &cleanup_tx,
                    &shutdown_tx,
                    stream_id,
                    frame.clone(),
                );
                assert!(keep);
                if streams.contains_key(&stream_id) {
                    accepted += 1;
                } else {
                    rejected_stream = Some(stream_id);
                    break 'outer;
                }
            }
        }
        assert_eq!(accepted * MAX_FRAME_PAYLOAD, CONNECTION_OVERFLOW_MAX_BYTES);
        assert_eq!(budget.used(), CONNECTION_OVERFLOW_MAX_BYTES);
        assert_eq!(rejected_stream, Some(9));
        assert_eq!(
            high_rx.try_recv().expect("timeout close missing"),
            Frame::StreamClose {
                stream_id: 9,
                code: CloseCode::Timeout,
            }
        );
        assert!(high_rx.try_recv().is_err(), "duplicate close");
        finish_channel_loop(streams);
        drop(receivers);
        assert_eq!(budget.used(), 0, "teardown must release all upload bytes");
    }

    #[tokio::test]
    async fn upload_budget_releases_when_stream_receiver_is_aborted() {
        let budget = Arc::new(OverflowBudget::new());
        let frame = Bytes::from(vec![0u8; MAX_FRAME_PAYLOAD]);
        let (to_target, to_target_rx) = mpsc::channel(STREAM_WRITE_CAPACITY);
        for _ in 0..4 {
            let input = TargetInput::charged_data(&budget, frame.clone()).expect("charged input");
            to_target.try_send(input).expect("queue upload");
        }
        assert_eq!(budget.used(), 4 * MAX_FRAME_PAYLOAD);
        let holder = tokio::spawn(async move {
            let _held = to_target_rx;
            std::future::pending::<()>().await;
        });
        let overflow = Arc::new(SharedOverflow::new(Arc::clone(&budget)));
        let mut streams = HashMap::new();
        streams.insert(
            1,
            ActiveStream {
                token: 1,
                kind: StreamKind::Tcp {
                    to_target,
                    overflow,
                },
                task: holder,
                _slot: None,
                _receive_charge: None,
            },
        );
        remove_stream(&mut streams, 1);
        timeout(Duration::from_secs(1), async {
            while budget.used() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("aborted stream must release queued upload bytes");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn upload_budget_releases_after_fast_stream_drain_and_half_close() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        timeout(Duration::from_secs(8), async {
            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind listener");
            let addr = listener.local_addr().expect("listener addr");
            let stream = TcpStream::connect(addr).await.expect("connect");
            let (mut peer, _) = listener.accept().await.expect("accept");
            let budget = Arc::new(OverflowBudget::new());
            let (to_target, to_target_rx) = mpsc::channel(STREAM_WRITE_CAPACITY);
            for part in [&b"fast"[..], &b"-stream"[..]] {
                let input = TargetInput::charged_data(&budget, Bytes::from_static(part))
                    .expect("charge upload");
                to_target.try_send(input).expect("queue upload");
            }
            assert_eq!(budget.used(), 11);
            to_target
                .try_send(TargetInput::HalfClose)
                .expect("queue half-close");
            drop(to_target);
            let overflow = Arc::new(SharedOverflow::new(Arc::clone(&budget)));
            let (cleanup_tx, mut cleanup_rx) = mpsc::channel(4);
            let (out_tx, _out_rx) = mpsc::channel(16);
            let task = tokio::spawn(run_tcp_stream(
                stream,
                5,
                6,
                cleanup_tx,
                to_target_rx,
                overflow,
                out_tx,
                Duration::from_secs(5),
            ));
            let mut upload = [0u8; 11];
            timeout(Duration::from_secs(2), peer.read_exact(&mut upload))
                .await
                .expect("upload read timed out")
                .expect("read upload");
            assert_eq!(&upload, b"fast-stream");
            let mut eof = [0u8; 1];
            assert_eq!(
                timeout(Duration::from_secs(2), peer.read(&mut eof))
                    .await
                    .expect("target EOF read timed out")
                    .expect("read target EOF"),
                0,
                "half-close must reach the target"
            );
            assert_eq!(budget.used(), 0, "drained upload charges must be released");
            peer.shutdown().await.expect("shutdown target write half");
            let cleanup = timeout(Duration::from_secs(2), cleanup_rx.recv())
                .await
                .expect("cleanup timed out")
                .expect("cleanup closed");
            assert_eq!(cleanup, (5, 6));
            timeout(Duration::from_secs(2), task)
                .await
                .expect("tcp stream timed out")
                .expect("tcp stream join");
            assert_eq!(budget.used(), 0);
        })
        .await
        .expect("test timed out");
    }

    #[test]
    fn limiter_defaults_cover_client_single_user_caps_and_small_caps_release() {
        // Client v2 allows 128 lane streams; UDP reserves 32 for Control.
        let (config, _) = test_server_config_and_client_tls();
        assert!(config.max_udp_streams_per_user >= 96);
        assert!(config.max_tcp_dials_per_user >= 128);
        assert_eq!(config.max_udp_streams_per_user, 128);
        let udp_slots: Vec<_> = (0..config.max_udp_streams_per_user)
            .map(|_| {
                config
                    .try_acquire_udp_stream("alice")
                    .expect("default UDP slot must cover the client per-user cap")
            })
            .collect();
        assert!(
            config.try_acquire_udp_stream("alice").is_none(),
            "default per-user UDP cap must still bound a single user"
        );
        drop(udp_slots);
        assert_eq!(config.udp_limiter.global_count(), 0);

        assert_eq!(config.max_tcp_dials_per_user, 128);
        let dial_slots: Vec<_> = (0..config.max_tcp_dials_per_user)
            .map(|_| {
                config
                    .try_acquire_tcp_dial("alice")
                    .expect("default dial slot must cover the client lane cap")
            })
            .collect();
        assert!(
            config.try_acquire_tcp_dial("alice").is_none(),
            "default per-user dial cap must still bound a single user"
        );
        drop(dial_slots);
        assert_eq!(config.tcp_dial_limiter.global_count(), 0);

        let (base, _) = test_server_config_and_client_tls();
        let small_udp = base.with_max_udp_streams_per_user(2);
        let first = small_udp
            .try_acquire_udp_stream("alice")
            .expect("first small UDP slot");
        let second = small_udp
            .try_acquire_udp_stream("alice")
            .expect("second small UDP slot");
        assert!(
            small_udp.try_acquire_udp_stream("alice").is_none(),
            "explicit small UDP cap must reject over-cap streams"
        );
        drop(first);
        let third = small_udp
            .try_acquire_udp_stream("alice")
            .expect("small UDP slot must release");
        drop(second);
        drop(third);
        assert_eq!(small_udp.udp_limiter.global_count(), 0);

        let (base, _) = test_server_config_and_client_tls();
        let small_dials = base.with_max_tcp_dials_per_user(2);
        let first = small_dials
            .try_acquire_tcp_dial("alice")
            .expect("first small dial slot");
        let second = small_dials
            .try_acquire_tcp_dial("alice")
            .expect("second small dial slot");
        assert!(
            small_dials.try_acquire_tcp_dial("alice").is_none(),
            "explicit small dial cap must reject over-cap dials"
        );
        drop(first);
        let third = small_dials
            .try_acquire_tcp_dial("alice")
            .expect("small dial slot must release");
        drop(second);
        drop(third);
        assert_eq!(small_dials.tcp_dial_limiter.global_count(), 0);
    }

    #[test]
    fn udp_stream_caps_are_bounded_and_per_user_and_global() {
        let (config, _) = test_server_config_and_client_tls();
        assert_eq!(
            config.max_udp_streams_global,
            DEFAULT_MAX_UDP_STREAMS_GLOBAL
        );
        assert_eq!(
            config.max_udp_streams_per_user,
            DEFAULT_MAX_UDP_STREAMS_PER_USER
        );
        assert_eq!(
            config.max_udp_receive_buffer_bytes,
            DEFAULT_UDP_RECEIVE_BUFFER_BYTES
        );

        let bounded = config
            .with_max_udp_streams_global(usize::MAX)
            .with_max_udp_streams_per_user(usize::MAX)
            .with_udp_receive_buffer_bytes(usize::MAX);
        assert_eq!(bounded.max_udp_streams_global, MAX_UDP_STREAMS_GLOBAL);
        assert_eq!(bounded.max_udp_streams_per_user, MAX_UDP_STREAMS_PER_USER);
        assert_eq!(
            bounded.max_udp_receive_buffer_bytes,
            MAX_UDP_RECEIVE_BUFFER_BYTES
        );
        assert_eq!(
            bounded.udp_receive_budget.limit,
            MAX_UDP_RECEIVE_BUFFER_BYTES
        );

        let (base, _) = test_server_config_and_client_tls();
        let config = base
            .with_max_udp_streams_global(2)
            .with_max_udp_streams_per_user(1);
        let alice = config.try_acquire_udp_stream("alice").expect("alice slot");
        assert!(config.try_acquire_udp_stream("alice").is_none());
        let bob = config.try_acquire_udp_stream("bob").expect("bob slot");
        assert!(
            config.try_acquire_udp_stream("carol").is_none(),
            "global cap must reject a third user"
        );
        assert_eq!(config.udp_limiter.global_count(), 2);
        drop(alice);
        let alice_again = config
            .try_acquire_udp_stream("alice")
            .expect("released slot");
        assert_eq!(config.udp_limiter.global_count(), 2);
        drop(bob);
        drop(alice_again);
        assert_eq!(config.udp_limiter.global_count(), 0);

        let zero = config.with_max_udp_streams_per_user(0);
        assert!(zero.try_acquire_udp_stream("alice").is_none());
        let zero = zero.with_max_udp_streams_per_user(1);
        let zero = zero.with_max_udp_streams_global(0);
        assert!(zero.try_acquire_udp_stream("alice").is_none());
    }

    #[tokio::test]
    async fn udp_creation_enforces_cap_and_releases_slot_and_reply_budget() {
        let (config, _) = test_server_config_and_client_tls();
        let config = Arc::new(
            config
                .with_max_udp_streams_global(1)
                .with_max_udp_streams_per_user(1),
        );
        let target = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind udp target");
        let port = target.local_addr().expect("target addr").port();
        let (cleanup_tx, _cleanup_rx) = mpsc::channel(4);
        let (shutdown_tx, _shutdown_rx) = mpsc::channel(1);
        let (out_tx, mut out_rx) = mpsc::channel(CONTROL_OUTBOUND_CAPACITY);
        let mut control = DemuxControl::new(out_tx);
        let (udp, _udp_priority_rx, _udp_bulk_rx) = test_udp_outbound();
        let udp_ops = Arc::new(Semaphore::new(1));
        let mut streams = HashMap::new();
        let target_addr = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, port);

        let keep = handle_udp_datagram(
            &mut streams,
            StreamCleanup {
                tx: &cleanup_tx,
                shutdown: &shutdown_tx,
                token: 1,
            },
            &mut control,
            &udp,
            &config,
            "alice",
            &udp_ops,
            1,
            target_addr.clone(),
            Bytes::from_static(b"first"),
        );
        assert!(keep);
        assert_eq!(streams.len(), 1);
        assert_eq!(config.udp_limiter.global_count(), 1);
        assert_eq!(config.udp_receive_budget.used(), MAX_FRAME_PAYLOAD);

        let keep = handle_udp_datagram(
            &mut streams,
            StreamCleanup {
                tx: &cleanup_tx,
                shutdown: &shutdown_tx,
                token: 2,
            },
            &mut control,
            &udp,
            &config,
            "alice",
            &udp_ops,
            2,
            target_addr.clone(),
            Bytes::from_static(b"second"),
        );
        assert!(keep);
        assert_eq!(streams.len(), 1, "rejected stream must not be tracked");
        assert_eq!(config.udp_limiter.global_count(), 1);
        assert_eq!(
            out_rx.try_recv().expect("rejection close missing"),
            Frame::StreamClose {
                stream_id: 2,
                code: CloseCode::Rejected,
            }
        );

        remove_stream(&mut streams, 1);
        assert!(streams.is_empty());
        assert_eq!(config.udp_limiter.global_count(), 0);
        assert_eq!(config.udp_receive_budget.used(), 0);

        let keep = handle_udp_datagram(
            &mut streams,
            StreamCleanup {
                tx: &cleanup_tx,
                shutdown: &shutdown_tx,
                token: 3,
            },
            &mut control,
            &udp,
            &config,
            "bob",
            &udp_ops,
            3,
            target_addr,
            Bytes::from_static(b"third"),
        );
        assert!(keep);
        assert_eq!(streams.len(), 1);
        let streams = std::mem::take(&mut streams);
        finish_channel_loop(streams);
        assert_eq!(config.udp_limiter.global_count(), 0);
        assert_eq!(config.udp_receive_budget.used(), 0);
    }

    #[tokio::test]
    async fn udp_reply_buffer_budget_rejects_new_streams_and_releases() {
        let (config, _) = test_server_config_and_client_tls();
        let config = Arc::new(config.with_udp_receive_buffer_bytes(MAX_FRAME_PAYLOAD));
        let target = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind udp target");
        let port = target.local_addr().expect("target addr").port();
        let (cleanup_tx, _cleanup_rx) = mpsc::channel(4);
        let (shutdown_tx, _shutdown_rx) = mpsc::channel(1);
        let (out_tx, mut out_rx) = mpsc::channel(CONTROL_OUTBOUND_CAPACITY);
        let mut control = DemuxControl::new(out_tx);
        let (udp, _udp_priority_rx, _udp_bulk_rx) = test_udp_outbound();
        let udp_ops = Arc::new(Semaphore::new(1));
        let mut streams = HashMap::new();
        let target_addr = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, port);

        let keep = handle_udp_datagram(
            &mut streams,
            StreamCleanup {
                tx: &cleanup_tx,
                shutdown: &shutdown_tx,
                token: 1,
            },
            &mut control,
            &udp,
            &config,
            "alice",
            &udp_ops,
            1,
            target_addr.clone(),
            Bytes::from_static(b"first"),
        );
        assert!(keep);
        assert_eq!(streams.len(), 1);
        assert_eq!(config.udp_receive_budget.used(), MAX_FRAME_PAYLOAD);

        let keep = handle_udp_datagram(
            &mut streams,
            StreamCleanup {
                tx: &cleanup_tx,
                shutdown: &shutdown_tx,
                token: 2,
            },
            &mut control,
            &udp,
            &config,
            "alice",
            &udp_ops,
            2,
            target_addr.clone(),
            Bytes::from_static(b"second"),
        );
        assert!(keep);
        assert_eq!(streams.len(), 1);
        assert_eq!(
            out_rx.try_recv().expect("budget rejection missing"),
            Frame::StreamClose {
                stream_id: 2,
                code: CloseCode::Rejected,
            }
        );
        remove_stream(&mut streams, 1);
        assert_eq!(config.udp_receive_budget.used(), 0);

        let keep = handle_udp_datagram(
            &mut streams,
            StreamCleanup {
                tx: &cleanup_tx,
                shutdown: &shutdown_tx,
                token: 3,
            },
            &mut control,
            &udp,
            &config,
            "alice",
            &udp_ops,
            3,
            target_addr,
            Bytes::from_static(b"third"),
        );
        assert!(keep);
        assert_eq!(streams.len(), 1);
        assert_eq!(config.udp_receive_budget.used(), MAX_FRAME_PAYLOAD);
        let streams = std::mem::take(&mut streams);
        finish_channel_loop(streams);
        assert_eq!(config.udp_receive_budget.used(), 0);
    }

    #[test]
    fn udp_receive_budget_bounds_pending_datagrams_and_reply_bytes() {
        let pending_budget = Arc::new(UdpReceiveBudget::new(2));
        let slot = UdpSocketSlot::pending(Arc::clone(&pending_budget));
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 53);
        assert!(matches!(
            slot.get_or_queue(&target, &Bytes::from_static(b"ab")),
            UdpSlotQueue::Queued
        ));
        assert_eq!(pending_budget.used(), 2);
        assert!(matches!(
            slot.get_or_queue(&target, &Bytes::from_static(b"c")),
            UdpSlotQueue::Full
        ));
        assert_eq!(pending_budget.used(), 2);
        drop(slot);
        assert_eq!(pending_budget.used(), 0);

        let receive = Arc::new(UdpReceiveBudget::new(4));
        let queue = UdpQueueBudget::with_receive_budget(Arc::clone(&receive));
        assert!(queue.try_reserve());
        assert!(queue.try_reserve_bytes(4));
        assert_eq!(receive.used(), 4);
        assert!(!queue.try_reserve_bytes(1));
        queue.release_bytes(4);
        queue.release();
        assert_eq!(receive.used(), 0);

        let queue = UdpQueueBudget::with_receive_budget(Arc::clone(&receive));
        assert!(queue.try_reserve_bytes(4));
        assert_eq!(receive.used(), 4);
        drop(queue);
        assert_eq!(
            receive.used(),
            0,
            "queued reply bytes must be refunded on teardown"
        );
    }

    #[test]
    fn tcp_stream_and_dial_caps_are_bounded_and_per_user_and_global() {
        let (config, _) = test_server_config_and_client_tls();
        assert_eq!(
            config.max_tcp_streams_global,
            DEFAULT_MAX_TCP_STREAMS_GLOBAL
        );
        assert_eq!(
            config.max_tcp_streams_per_user,
            DEFAULT_MAX_TCP_STREAMS_PER_USER
        );
        assert_eq!(config.max_tcp_dials_global, DEFAULT_MAX_TCP_DIALS_GLOBAL);
        assert_eq!(
            config.max_tcp_dials_per_user,
            DEFAULT_MAX_TCP_DIALS_PER_USER
        );

        let bounded = config
            .with_max_tcp_streams_global(usize::MAX)
            .with_max_tcp_streams_per_user(usize::MAX)
            .with_max_tcp_dials_global(usize::MAX)
            .with_max_tcp_dials_per_user(usize::MAX);
        assert_eq!(bounded.max_tcp_streams_global, MAX_TCP_STREAMS_GLOBAL);
        assert_eq!(bounded.max_tcp_streams_per_user, MAX_TCP_STREAMS_PER_USER);
        assert_eq!(bounded.max_tcp_dials_global, MAX_TCP_DIALS_GLOBAL);
        assert_eq!(bounded.max_tcp_dials_per_user, MAX_TCP_DIALS_PER_USER);

        let (base, _) = test_server_config_and_client_tls();
        let config = base
            .with_max_tcp_streams_global(2)
            .with_max_tcp_streams_per_user(1);
        let alice = config.try_acquire_tcp_stream("alice").expect("alice slot");
        assert!(config.try_acquire_tcp_stream("alice").is_none());
        let bob = config.try_acquire_tcp_stream("bob").expect("bob slot");
        assert!(
            config.try_acquire_tcp_stream("carol").is_none(),
            "global cap must reject a third user"
        );
        assert_eq!(config.tcp_active_limiter.global_count(), 2);
        drop(alice);
        let alice_again = config
            .try_acquire_tcp_stream("alice")
            .expect("released slot");
        assert_eq!(config.tcp_active_limiter.global_count(), 2);
        drop(bob);
        drop(alice_again);
        assert_eq!(config.tcp_active_limiter.global_count(), 0);

        let (base, _) = test_server_config_and_client_tls();
        let dials = base
            .with_max_tcp_dials_global(2)
            .with_max_tcp_dials_per_user(1);
        let alice = dials.try_acquire_tcp_dial("alice").expect("alice dial");
        assert!(dials.try_acquire_tcp_dial("alice").is_none());
        let bob = dials.try_acquire_tcp_dial("bob").expect("bob dial");
        assert!(
            dials.try_acquire_tcp_dial("carol").is_none(),
            "global dial cap must reject a third user"
        );
        assert_eq!(dials.tcp_dial_limiter.global_count(), 2);
        drop(alice);
        let alice_again = dials.try_acquire_tcp_dial("alice").expect("released dial");
        assert_eq!(dials.tcp_dial_limiter.global_count(), 2);
        drop(bob);
        drop(alice_again);
        assert_eq!(dials.tcp_dial_limiter.global_count(), 0);

        let zero = config.with_max_tcp_streams_per_user(0);
        assert!(zero.try_acquire_tcp_stream("alice").is_none());
        let zero = dials.with_max_tcp_dials_per_user(0);
        assert!(zero.try_acquire_tcp_dial("alice").is_none());
    }

    #[tokio::test]
    async fn tcp_open_enforces_dial_and_active_limits_without_spawning() {
        let (config, _) = test_server_config_and_client_tls();
        let config = Arc::new(
            config
                .with_max_tcp_streams_global(2)
                .with_max_tcp_streams_per_user(1)
                .with_max_tcp_dials_global(2)
                .with_max_tcp_dials_per_user(1),
        );
        let (control_tx, mut control_rx) = mpsc::channel(CONTROL_OUTBOUND_CAPACITY);
        let (udp, _udp_priority_rx, _udp_bulk_rx) = test_udp_outbound_with_budget(
            UdpQueueBudget::with_receive_budget(Arc::clone(&config.udp_receive_budget)),
        );
        let (low_tx, _low_rx) = mpsc::channel(OUTBOUND_CAPACITY);
        let outbound = Outbound {
            control: control_tx.clone(),
            udp,
            low: low_tx,
        };
        let mut control = DemuxControl::new(control_tx);
        let (cleanup_tx, _cleanup_rx) = mpsc::channel(4);
        let (shutdown_tx, _shutdown_rx) = mpsc::channel(1);
        let (push_idle, _push_rx) = PushIdleTracker::new();
        let overflow_budget = Arc::new(OverflowBudget::new());
        let mut streams = HashMap::new();
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 9);

        let dial_guard = config.try_acquire_tcp_dial("alice").expect("dial guard");
        assert!(open_tcp_stream(
            &mut streams,
            &cleanup_tx,
            &outbound,
            &mut control,
            &push_idle,
            &config,
            "alice",
            &overflow_budget,
            1,
            target.clone(),
            1,
            &shutdown_tx,
        ));
        assert!(streams.is_empty(), "dial cap must reject before spawn");
        assert_eq!(
            control_rx.try_recv().expect("dial rejection close missing"),
            Frame::StreamClose {
                stream_id: 1,
                code: CloseCode::Rejected,
            }
        );
        assert_eq!(config.tcp_dial_limiter.global_count(), 1);
        assert_eq!(config.tcp_active_limiter.global_count(), 0);
        drop(dial_guard);

        let active_guard = config
            .try_acquire_tcp_stream("alice")
            .expect("active guard");
        assert!(open_tcp_stream(
            &mut streams,
            &cleanup_tx,
            &outbound,
            &mut control,
            &push_idle,
            &config,
            "alice",
            &overflow_budget,
            2,
            target,
            2,
            &shutdown_tx,
        ));
        assert!(streams.is_empty(), "active cap must reject before spawn");
        assert_eq!(
            control_rx
                .try_recv()
                .expect("active rejection close missing"),
            Frame::StreamClose {
                stream_id: 2,
                code: CloseCode::Rejected,
            }
        );
        assert_eq!(
            config.tcp_dial_limiter.global_count(),
            0,
            "active cap rejection must not acquire a dial permit"
        );
        assert_eq!(config.tcp_active_limiter.global_count(), 1);
        drop(active_guard);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tcp_open_releases_dial_and_active_permits_on_success_error_and_abort() {
        timeout(Duration::from_secs(10), async {
            let (config, _) = test_server_config_and_client_tls();
            let config = Arc::new(
                config
                    .with_max_tcp_streams_per_user(1)
                    .with_max_tcp_dials_per_user(1),
            );
            let (control_tx, mut control_rx) = mpsc::channel(CONTROL_OUTBOUND_CAPACITY);
            let (udp, _udp_priority_rx, _udp_bulk_rx) = test_udp_outbound_with_budget(
                UdpQueueBudget::with_receive_budget(Arc::clone(&config.udp_receive_budget)),
            );
            let (low_tx, _low_rx) = mpsc::channel(OUTBOUND_CAPACITY);
            let outbound = Outbound {
                control: control_tx.clone(),
                udp,
                low: low_tx,
            };
            let mut control = DemuxControl::new(control_tx);
            let (cleanup_tx, mut cleanup_rx) = mpsc::channel(4);
            let (shutdown_tx, _shutdown_rx) = mpsc::channel(1);
            let (push_idle, _push_rx) = PushIdleTracker::new();
            let overflow_budget = Arc::new(OverflowBudget::new());
            let mut streams = HashMap::new();

            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind listener");
            let port = listener.local_addr().expect("listener addr").port();
            let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, port);
            assert!(open_tcp_stream(
                &mut streams,
                &cleanup_tx,
                &outbound,
                &mut control,
                &push_idle,
                &config,
                "alice",
                &overflow_budget,
                1,
                target,
                11,
                &shutdown_tx,
            ));
            assert_eq!(streams.len(), 1);
            let (peer, _) = timeout(Duration::from_secs(2), listener.accept())
                .await
                .expect("accept timed out")
                .expect("accept");
            timeout(Duration::from_secs(2), async {
                while config.tcp_dial_limiter.global_count() != 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("dial permit must release after dial");
            assert_eq!(config.tcp_active_limiter.global_count(), 1);

            remove_stream(&mut streams, 1);
            assert_eq!(
                config.tcp_active_limiter.global_count(),
                0,
                "removal/abort must release the active stream permit"
            );
            assert!(streams.is_empty());
            drop(peer);

            let closed_port = {
                let probe = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                    .await
                    .expect("bind closed-port probe");
                probe.local_addr().expect("probe addr").port()
            };
            let failed_target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, closed_port);
            assert!(open_tcp_stream(
                &mut streams,
                &cleanup_tx,
                &outbound,
                &mut control,
                &push_idle,
                &config,
                "alice",
                &overflow_budget,
                2,
                failed_target,
                22,
                &shutdown_tx,
            ));
            // Windows retries loopback SYNs for ~2 s before returning WSAECONNREFUSED.
            let close = timeout(Duration::from_secs(5), control_rx.recv())
                .await
                .expect("dial error close timed out")
                .expect("control lane closed");
            assert_eq!(
                close,
                Frame::StreamClose {
                    stream_id: 2,
                    code: CloseCode::Rejected,
                }
            );
            let cleanup = loop {
                let cleanup = timeout(Duration::from_secs(2), cleanup_rx.recv())
                    .await
                    .expect("cleanup timed out")
                    .expect("cleanup channel closed");
                if cleanup == (1, 11) {
                    continue;
                }
                break cleanup;
            };
            assert_eq!(cleanup, (2, 22));
            assert_eq!(config.tcp_dial_limiter.global_count(), 0);
            timeout(Duration::from_secs(2), async {
                while config.tcp_active_limiter.global_count() != 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("dial error must release active stream permit");
            remove_stream(&mut streams, 2);
            assert_eq!(config.tcp_active_limiter.global_count(), 0);
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn udp_reply_loop_classifies_priority_and_bulk_replies() {
        let socket = Arc::new(
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind reply socket"),
        );
        let reply_addr = socket.local_addr().expect("reply addr");
        let (cleanup_tx, _cleanup_rx) = mpsc::channel(4);
        let (control_tx, _control_rx) = mpsc::channel(4);
        let (udp, mut priority_rx, mut bulk_rx) = test_udp_outbound();
        let (shutdown_tx, _shutdown_rx) = mpsc::channel(1);
        let (_activity_tx, activity_rx) = mpsc::channel(1);
        let handle = tokio::spawn(run_udp_reply_loop(
            Arc::clone(&socket),
            7,
            9,
            cleanup_tx,
            control_tx,
            udp,
            shutdown_tx,
            activity_rx,
            test_udp_egress_allow_private(),
            Duration::from_secs(30),
        ));
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind sender");
        sender
            .send_to(&[0x11u8; 64], reply_addr)
            .await
            .expect("send small reply");
        let small = timeout(Duration::from_secs(2), priority_rx.recv())
            .await
            .expect("priority reply timeout")
            .expect("priority reply missing");
        match small {
            Frame::UdpDatagram { data, .. } => assert_eq!(data.len(), 64),
            other => panic!("unexpected priority frame: {other:?}"),
        }
        sender
            .send_to(&[0x22u8; 1024], reply_addr)
            .await
            .expect("send large reply");
        let large = timeout(Duration::from_secs(2), bulk_rx.recv())
            .await
            .expect("bulk reply timeout")
            .expect("bulk reply missing");
        match large {
            Frame::UdpDatagram { data, .. } => assert_eq!(data.len(), 1024),
            other => panic!("unexpected bulk frame: {other:?}"),
        }
        assert!(priority_rx.try_recv().is_err());
        assert!(bulk_rx.try_recv().is_err());
        handle.abort();
    }

    #[tokio::test]
    async fn writer_prioritizes_priority_udp_over_bulk_udp_and_low_stream_data() {
        struct RecordingWriter {
            bytes: Arc<Mutex<Vec<u8>>>,
        }

        impl AsyncWrite for RecordingWriter {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.get_mut()
                    .bytes
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let budget = UdpQueueBudget::new();
        let (control_tx, control_rx) = mpsc::channel(CONTROL_OUTBOUND_CAPACITY);
        let (udp, udp_priority_rx, udp_bulk_rx) = test_udp_outbound_with_budget(budget.clone());
        let (low_tx, low_rx) = mpsc::channel(OUTBOUND_CAPACITY);
        assert!(budget.try_reserve());
        udp.priority
            .try_send(Frame::UdpDatagram {
                stream_id: 1,
                target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 53),
                data: Bytes::from_static(b"dns"),
            })
            .expect("queue priority udp");
        assert!(budget.try_reserve());
        udp.bulk
            .try_send(Frame::UdpDatagram {
                stream_id: 2,
                target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443),
                data: Bytes::from_static(b"quic-bulk"),
            })
            .expect("queue bulk udp");
        low_tx
            .try_send(Frame::StreamData {
                stream_id: 3,
                data: Bytes::from_static(b"low-data"),
            })
            .expect("queue low data");
        drop(control_tx);
        drop(udp);
        drop(low_tx);
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let (activity_tx, _activity_rx) = mpsc::channel(1);
        let task = spawn_writer(
            RecordingWriter {
                bytes: Arc::clone(&bytes),
            },
            control_rx,
            udp_priority_rx,
            udp_bulk_rx,
            low_rx,
            budget.clone(),
            ChannelKind::Control,
            Duration::from_secs(30),
            ConnectionActivity::new(),
            activity_tx,
        );
        timeout(Duration::from_secs(2), task)
            .await
            .expect("writer timeout")
            .expect("writer join");
        assert_eq!(budget.queued(), 0);
        let raw = bytes.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let mut frames = Vec::new();
        let mut cursor = raw.as_slice();
        while !cursor.is_empty() {
            frames.push(
                read_frame_max(&mut cursor, MAX_FRAME_PAYLOAD)
                    .await
                    .expect("decode frame")
                    .expect("frame present"),
            );
        }
        let index = |pred: &dyn Fn(&Frame) -> bool| frames.iter().position(pred).expect("present");
        let priority = index(
            &|frame| matches!(frame, Frame::UdpDatagram { data, .. } if data.as_ref() == b"dns"),
        );
        let bulk = index(
            &|frame| matches!(frame, Frame::UdpDatagram { data, .. } if data.as_ref() == b"quic-bulk"),
        );
        let low = index(
            &|frame| matches!(frame, Frame::StreamData { data, .. } if data.as_ref() == b"low-data"),
        );
        assert!(priority < bulk, "priority UDP must precede bulk UDP");
        assert!(priority < low, "priority UDP must precede low StreamData");
        assert!(bulk < low, "bulk UDP must precede low StreamData");
    }

    #[tokio::test]
    async fn writer_forces_low_turn_under_priority_udp_pressure() {
        struct RecordingWriter {
            bytes: Arc<Mutex<Vec<u8>>>,
        }

        impl AsyncWrite for RecordingWriter {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.get_mut()
                    .bytes
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let udp_count = DEFAULT_MAX_CONSECUTIVE_HIGH + 8;
        let budget = UdpQueueBudget::new();
        let (control_tx, control_rx) = mpsc::channel(4);
        drop(control_tx);
        let (udp_priority_tx, udp_priority_rx) = mpsc::channel(udp_count);
        let (udp_bulk_tx, udp_bulk_rx) = mpsc::channel(4);
        let (low_tx, low_rx) = mpsc::channel(OUTBOUND_CAPACITY);
        for seq in 0..udp_count {
            assert!(budget.try_reserve());
            udp_priority_tx
                .try_send(Frame::UdpDatagram {
                    stream_id: 1,
                    target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 53),
                    data: Bytes::from(vec![seq as u8; 32]),
                })
                .expect("queue priority udp");
        }
        low_tx
            .try_send(Frame::StreamData {
                stream_id: 7,
                data: Bytes::from_static(b"low"),
            })
            .expect("queue low frame");
        drop(udp_priority_tx);
        drop(udp_bulk_tx);
        drop(low_tx);
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let (activity_tx, _activity_rx) = mpsc::channel(1);
        let task = spawn_writer(
            RecordingWriter {
                bytes: Arc::clone(&bytes),
            },
            control_rx,
            udp_priority_rx,
            udp_bulk_rx,
            low_rx,
            budget.clone(),
            ChannelKind::Control,
            Duration::from_secs(30),
            ConnectionActivity::new(),
            activity_tx,
        );
        timeout(Duration::from_secs(2), task)
            .await
            .expect("writer timeout")
            .expect("writer join");
        assert_eq!(budget.queued(), 0);
        let raw = bytes.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let mut frames = Vec::new();
        let mut cursor = raw.as_slice();
        while !cursor.is_empty() {
            frames.push(
                read_frame_max(&mut cursor, MAX_FRAME_PAYLOAD)
                    .await
                    .expect("decode frame")
                    .expect("frame present"),
            );
        }
        assert_eq!(frames.len(), udp_count + 1);
        let low_index = frames
            .iter()
            .position(|frame| {
                matches!(frame, Frame::StreamData { stream_id: 7, data } if data.as_ref() == b"low")
            })
            .expect("low frame present");
        assert!(
            low_index <= DEFAULT_MAX_CONSECUTIVE_HIGH,
            "M8 must force a low batch after 32 high frames: {low_index}"
        );
        assert_eq!(
            frames
                .iter()
                .filter(|frame| matches!(frame, Frame::UdpDatagram { .. }))
                .count(),
            udp_count
        );
    }
}
