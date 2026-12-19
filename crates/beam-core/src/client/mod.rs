//! Client-side VLESS + REALITY + Vision + XUDP connector.
//!
//! Connects to a `beam` (or stock Xray) server over REALITY/TLS 1.3 and
//! provides:
//! - [`dial_tcp`]: Vision-framed TCP streams with raw Direct handoff.
//! - [`XudpClient`]: multiplexed UDP sessions over VLESS `Command::Mux`.

pub mod link;
pub mod pool;
pub mod resume;
mod upstream_tcp;
pub mod xudp;

use std::fmt;
use std::io;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::fd::{AsRawFd, RawFd};
#[cfg(windows)]
use std::os::windows::io::{AsRawSocket, RawSocket};
use std::pin::Pin;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::sync::atomic::{AtomicBool, AtomicU32};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use rand::SeedableRng;
use rand::rngs::SmallRng;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::{Instant, timeout_at};

use crate::address::NetLocation;
use crate::reality::{RealityClientConfig, RealityClientError, build_client_connection};
use crate::tls::stream::{RawTlsHandoff, TlsStream, TlsStreamError};
use crate::vision::VisionStream;
use crate::vless::{
    Addons, Command, MAX_REQUEST_HEADER_LEN, RequestHeader, ResponseHeader, VLESS_VERSION,
    VlessError,
};

pub use link::{ClientLinkError, ParsedClientLink, parse_client_link};
pub use pool::{
    RealityPool, WarmGuard, connect_tcp_vision_pooled, connect_tcp_vision_pooled_with_initial,
    connect_vless_pooled,
};
pub use resume::{
    PROMOTE_TIMEOUT, ResumableTcpStream, ResumeCapabilityCache, connect_tcp_resumable_or_vision,
    connect_tcp_resumable_or_vision_with_promote_hook,
};
pub use upstream_tcp::{
    ADAPTIVE_LOWAT_MAX, ADAPTIVE_LOWAT_MIN, ADAPTIVE_LOWAT_SAMPLE_BYTES,
    ADAPTIVE_LOWAT_TARGET_DIVISOR, AdaptiveNotsentLowat, compute_adaptive_notsent_lowat,
};
pub use xudp::{XudpClient, XudpClientConfig, XudpClientError, XudpReply, XudpSession};

/// Binds a socket descriptor to the VPN transport before it connects.
///
/// Android VPN services must protect every outgoing socket, or its traffic
/// loops back into the tunnel. The hook receives the raw descriptor of the
/// unconnected socket, so it can run `VpnService.protect` through JNI. Other
/// targets leave [`BeamClientConfig::socket_protector`] as `None`.
#[cfg(unix)]
pub type SocketProtector = Arc<dyn Fn(std::os::fd::RawFd) -> io::Result<()> + Send + Sync>;
/// Same hook on Windows, where a socket is identified by a `SOCKET` handle.
#[cfg(windows)]
pub type SocketProtector =
    Arc<dyn Fn(std::os::windows::io::RawSocket) -> io::Result<()> + Send + Sync>;

/// Returns the platform handle of `socket` for the protector and the socket
/// tuning calls in [`dial_reality_tls`].
#[cfg(unix)]
fn raw_socket<S: AsRawFd>(socket: &S) -> RawFd {
    socket.as_raw_fd()
}

/// Returns the platform handle of `socket` for the protector and the socket
/// tuning calls in [`dial_reality_tls`].
#[cfg(windows)]
fn raw_socket<S: AsRawSocket>(socket: &S) -> RawSocket {
    socket.as_raw_socket()
}

const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// Upstream TCP maximum segment size on Android, clamped before connect so
/// carrier/mobile PMTU blackholes do not stall the tunnel (matches server
/// `TARGET_MSS`). Desktop Linux keeps kernel PMTU discovery to avoid a
/// permanent ~4% packet-count tax on standard 1500-MTU links.
#[cfg(any(target_os = "android", all(test, target_os = "linux")))]
const UPSTREAM_TCP_MSS: u16 = 1400;
pub(crate) const DEFAULT_KEEPALIVE_IDLE: Duration = Duration::from_secs(30);
const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
const DEFAULT_KEEPALIVE_COUNT: u32 = 4;

/// Once-per-process diagnostics for best-effort upstream socket options.
#[cfg(any(target_os = "linux", target_os = "android"))]
static UPSTREAM_TCP_FASTOPEN_CONNECT_LOGGED: AtomicBool = AtomicBool::new(false);
#[cfg(any(target_os = "linux", target_os = "android"))]
static UPSTREAM_TCP_QUICKACK_LOGGED: AtomicBool = AtomicBool::new(false);

/// Consecutive TFO-enabled dial timeouts that trip the Fast Open breaker.
#[cfg(any(target_os = "linux", target_os = "android"))]
const TFO_TIMEOUT_TRIP_THRESHOLD: u32 = 2;
/// How long `TCP_FASTOPEN_CONNECT` stays disabled after the breaker trips.
/// A TFO-blackholing middlebox must not flap the breaker back on at the next
/// non-TFO success, so only this cooldown (or process restart) re-arms it.
#[cfg(any(target_os = "linux", target_os = "android"))]
const TFO_COOLDOWN_MS: u64 = 10 * 60 * 1000;
/// Consecutive TFO-enabled dial timeouts (TCP connect or REALITY handshake).
#[cfg(any(target_os = "linux", target_os = "android"))]
static TFO_CONSECUTIVE_TIMEOUTS: AtomicU32 = AtomicU32::new(0);
/// Epoch milliseconds until which TFO is disabled; zero means armed.
#[cfg(any(target_os = "linux", target_os = "android"))]
static TFO_DISABLED_UNTIL_MS: AtomicU64 = AtomicU64::new(0);
/// Handshake budget for a primary candidate that won the race on a cached
/// TFO cookie (instant `connect` return) while fallback candidates remain
/// unlaunched: roughly four Happy Eyeballs staggers. A healthy REALITY
/// handshake is one RTT after the already-instant connect, so 1 s is
/// generous on weak 5G; a primary that hangs during the handshake is
/// abandoned at this bound and the race falls back instead of stalling
/// until the full dial deadline.
#[cfg(any(target_os = "linux", target_os = "android"))]
const TFO_PRIMARY_HANDSHAKE_BUDGET: Duration = Duration::from_millis(1_000);

/// Handshake stage names, shared by [`ClientError::Timeout`] and
/// [`ClientError::Io`] so callers classify a failure by stage instead of by
/// guessing from the error variant.
pub const STAGE_TCP_CONNECT: &str = "TCP connect";
/// REALITY TLS handshake stage.
pub const STAGE_REALITY_HANDSHAKE: &str = "REALITY TLS handshake";
/// VLESS request write stage.
pub const STAGE_VLESS_WRITE: &str = "VLESS request write";
/// VLESS request flush stage.
pub const STAGE_VLESS_FLUSH: &str = "VLESS request flush";
/// Maximum already-buffered first-payload bytes coalesced with the VLESS
/// request header in one outer TLS plaintext record. The header bound
/// ([`MAX_REQUEST_HEADER_LEN`]) is reserved so the combined write stays within
/// a single 16 KiB TLS record; any remainder is written after it in order.
pub const MAX_COALESCED_INITIAL_BYTES: usize = 16 * 1024 - MAX_REQUEST_HEADER_LEN;

/// Configuration for connecting to a `beam` server.
#[derive(Clone)]
pub struct BeamClientConfig {
    /// Server TCP address (`ip:port`).
    pub server_addr: SocketAddr,
    /// Additional server candidates beyond [`Self::server_addr`], raced with
    /// RFC 8305 Happy Eyeballs. Empty (the default) keeps the single-address
    /// fast path. Duplicates of `server_addr` are deduplicated at dial time.
    pub server_addrs: Vec<SocketAddr>,
    /// Optional dynamically updated whole candidate list (primary first),
    /// shared across tasks (e.g. Android Wi-Fi IPv4 <-> 5G IPv6/NAT64
    /// transitions for hostname profiles). One lock holds the entire
    /// snapshot, so readers never observe a torn primary/extras pair;
    /// when set and non-empty it replaces `server_addr` + `server_addrs`.
    pub server_candidates_override: Option<Arc<RwLock<Vec<SocketAddr>>>>,
    /// REALITY client parameters (public key, short id, cover SNI).
    pub reality: RealityClientConfig,
    /// Raw 16-byte VLESS user UUID.
    pub user_id: [u8; 16],
    /// Deadline for TCP connect + REALITY TLS handshake + VLESS request write.
    pub handshake_timeout: Duration,
    /// Idle timeout for established streams and XUDP sessions.
    pub idle_timeout: Duration,
    /// Hook that protects the socket before it connects. `None` dials directly.
    pub socket_protector: Option<SocketProtector>,
    /// IPv6 variant of [`Self::socket_protector`]: on Windows the bind hook
    /// is family-specific (`IP_UNICAST_IF` vs `IPV6_UNICAST_IF`), so the
    /// IPv6 hook wins for IPv6 candidates when set. Family-agnostic hooks
    /// (Android `VpnService.protect`) leave this `None` and serve both.
    pub socket_protector_v6: Option<SocketProtector>,
    /// TCP keepalive idle time, or `None` to leave keepalive disabled.
    pub keepalive_idle: Option<Duration>,
    /// TCP keepalive probe interval, or `None` to leave keepalive disabled.
    pub keepalive_interval: Option<Duration>,
    /// Unanswered keepalive probes before the kernel drops the connection.
    /// `None` keeps the kernel default.
    pub keepalive_count: Option<u32>,
    /// Upstream TCP `TCP_USER_TIMEOUT`: how long unacknowledged data may stay
    /// unanswered before the kernel aborts the connection. Default 30 s; the
    /// Android config overrides it to 60 s. When keepalive is enabled the
    /// effective value is raised to at least
    /// `keepalive_idle + (keepalive_count - 1) * keepalive_interval`
    /// (60 s at the defaults), so it cannot kill a flow before keepalive
    /// dead-detection finishes; see
    /// [`upstream_tcp::effective_user_timeout`].
    pub upstream_tcp_user_timeout: Duration,
    /// Optional upstream TCP `TCP_NOTSENT_LOWAT` cap in bytes. `None` leaves
    /// the kernel default (desktop/Windows); `Some(64 * 1024)` bounds the
    /// unsent queue on mobile. Only applied on Linux/Android.
    pub upstream_tcp_notsent_lowat: Option<u32>,
    /// Optional upstream `SO_MAX_PACING_RATE` ceiling in bits per second.
    /// `None` leaves the kernel default (unlimited). When set, the value is
    /// rounded down to whole bytes per second for the kernel option. Only
    /// applied on Linux/Android and gated off by default.
    pub upstream_tcp_max_pacing_rate_bps: Option<u32>,
}

impl BeamClientConfig {
    /// Creates a client configuration with default timeouts (10 s handshake, 300 s idle).
    pub fn new(server_addr: SocketAddr, reality: RealityClientConfig, user_id: [u8; 16]) -> Self {
        Self {
            server_addr,
            server_addrs: Vec::new(),
            server_candidates_override: None,
            reality,
            user_id,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            socket_protector: None,
            socket_protector_v6: None,
            keepalive_idle: Some(DEFAULT_KEEPALIVE_IDLE),
            keepalive_interval: Some(DEFAULT_KEEPALIVE_INTERVAL),
            keepalive_count: Some(DEFAULT_KEEPALIVE_COUNT),
            upstream_tcp_user_timeout: upstream_tcp::DEFAULT_UPSTREAM_TCP_USER_TIMEOUT,
            upstream_tcp_notsent_lowat: None,
            upstream_tcp_max_pacing_rate_bps: None,
        }
    }

    /// Returns the active (primary) server address: element 0 of
    /// [`Self::resolved_server_addrs`].
    pub fn resolved_server_addr(&self) -> SocketAddr {
        self.resolved_server_addrs()
            .first()
            .copied()
            .unwrap_or(self.server_addr)
    }

    /// Returns every server candidate to race, capped at
    /// [`crate::happy_eyeballs::MAX_DIAL_CANDIDATES`] entries (1 primary +
    /// extras) so a `pub`-field caller cannot hand the dial path (or the
    /// TUN engine's exclude-set builder) an unbounded list. Deduplication
    /// and family interleaving happen in
    /// [`crate::happy_eyeballs::dial_addresses_with`].
    pub fn resolved_server_addrs(&self) -> Vec<SocketAddr> {
        const MAX: usize = crate::happy_eyeballs::MAX_DIAL_CANDIDATES;
        if let Some(slot) = &self.server_candidates_override {
            let list = slot.read().unwrap_or_else(|poisoned| poisoned.into_inner());
            if !list.is_empty() {
                return list.iter().take(MAX).copied().collect();
            }
        }
        let mut candidates = Vec::with_capacity(1 + self.server_addrs.len().min(MAX - 1));
        candidates.push(self.server_addr);
        candidates.extend(self.server_addrs.iter().take(MAX - 1).copied());
        candidates
    }
}

impl fmt::Debug for BeamClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BeamClientConfig")
            .field("server_addr", &self.resolved_server_addr())
            .field("server_addrs", &self.resolved_server_addrs())
            .field("reality", &self.reality)
            .field("user_id", &"<redacted>")
            .field("handshake_timeout", &self.handshake_timeout)
            .field("idle_timeout", &self.idle_timeout)
            .field(
                "socket_protector",
                &self.socket_protector.as_ref().map(|_| "<socket_protector>"),
            )
            .field(
                "socket_protector_v6",
                &self
                    .socket_protector_v6
                    .as_ref()
                    .map(|_| "<socket_protector>"),
            )
            .field("keepalive_idle", &self.keepalive_idle)
            .field("keepalive_interval", &self.keepalive_interval)
            .field("keepalive_count", &self.keepalive_count)
            .field("upstream_tcp_user_timeout", &self.upstream_tcp_user_timeout)
            .field(
                "upstream_tcp_notsent_lowat",
                &self.upstream_tcp_notsent_lowat,
            )
            .field(
                "upstream_tcp_max_pacing_rate_bps",
                &self.upstream_tcp_max_pacing_rate_bps,
            )
            .finish()
    }
}

/// Errors returned when dialing or operating a `beam` client connection.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// A handshake stage exceeded `handshake_timeout`.
    #[error("client handshake timed out during {stage}")]
    Timeout {
        /// Handshake stage that timed out.
        stage: &'static str,
    },

    /// Underlying socket I/O error in one handshake stage.
    #[error("I/O error during {stage}: {source}")]
    Io {
        /// Handshake stage that failed.
        stage: &'static str,
        /// Underlying socket error.
        #[source]
        source: io::Error,
    },

    /// REALITY ClientHello / configuration error.
    #[error("REALITY error: {0}")]
    Reality(#[from] RealityClientError),

    /// TLS handshake or record framing error.
    #[error("TLS error: {0}")]
    Tls(#[from] TlsStreamError),

    /// VLESS header encoding or response parsing error.
    #[error("VLESS error: {0}")]
    Vless(#[from] VlessError),
}

/// A proxied TCP stream over a REALITY TLS connection: either the
/// stock Vision-framed stream, or a `beam-resume-v1` resumable stream
/// whose single-owner driver survives outer-transport loss.
pub enum BeamTcpStream {
    /// Stock `xtls-rprx-vision` stream (bulk and fallback flows).
    Vision(Box<VisionStream<VlessClientStream<TlsStream>>>),
    /// Selective `beam-resume-v1` stream (push/SSH-class flows).
    Resumable(Box<ResumableTcpStream>),
}

impl BeamTcpStream {
    /// Returns `true` when this is a resumable (`beam-resume-v1`)
    /// stream whose local flow state survives a network handover.
    pub const fn is_resumable(&self) -> bool {
        matches!(self, Self::Resumable(_))
    }

    /// Returns `true` when the Vision read side switched to raw Direct.
    /// Resumable streams never switch (framing stays until promotion).
    pub fn read_is_raw(&self) -> bool {
        match self {
            Self::Vision(stream) => stream.read_is_raw(),
            Self::Resumable(_) => false,
        }
    }

    /// Returns `true` when the Vision write side switched to raw Direct.
    /// Resumable streams never switch (framing stays until promotion).
    pub fn write_is_raw(&self) -> bool {
        match self {
            Self::Vision(stream) => stream.write_is_raw(),
            Self::Resumable(_) => false,
        }
    }

    /// Returns the underlying TCP socket descriptor on Unix.
    ///
    /// Valid only while this stream is alive; the relay tasks that use it
    /// join before the stream drops in the same scope. Returns `None`
    /// for [`BeamTcpStream::Resumable`] (the driver owns a changing
    /// outer transport, so no single descriptor is stable) and on
    /// non-Unix targets, which have no `RawFd` socket layer here.
    #[cfg(unix)]
    pub fn raw_fd(&self) -> Option<RawFd> {
        match self {
            Self::Vision(stream) => Some(AsRawFd::as_raw_fd(stream.as_ref())),
            Self::Resumable(_) => None,
        }
    }

    /// Returns the underlying TCP socket descriptor on Unix.
    ///
    /// Non-Unix targets have no `RawFd` socket layer here, so this is `None`.
    #[cfg(not(unix))]
    pub fn raw_fd(&self) -> Option<std::os::raw::c_int> {
        None
    }
}

impl From<VisionStream<VlessClientStream<TlsStream>>> for BeamTcpStream {
    fn from(stream: VisionStream<VlessClientStream<TlsStream>>) -> Self {
        Self::Vision(Box::new(stream))
    }
}

impl AsyncRead for BeamTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Vision(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
            Self::Resumable(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for BeamTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Vision(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
            Self::Resumable(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Vision(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
            Self::Resumable(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Vision(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
            Self::Resumable(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Connects to the `beam` server, performs the REALITY TLS 1.3 handshake, sends
/// a VLESS TCP + Vision request for `destination`, and returns a [`BeamTcpStream`].
pub async fn dial_tcp(
    config: &BeamClientConfig,
    destination: NetLocation,
) -> Result<BeamTcpStream, ClientError> {
    dial_tcp_at(
        config,
        destination,
        Instant::now() + config.handshake_timeout,
    )
    .await
}

/// Like [`dial_tcp`] but under a caller-supplied shared deadline, so a pooled
/// fallback cannot reset the timeout budget and each stage reports its own
/// timeout instead of an outer wrapper mislabeling it as TCP connect.
pub(crate) async fn dial_tcp_at(
    config: &BeamClientConfig,
    destination: NetLocation,
    deadline: Instant,
) -> Result<BeamTcpStream, ClientError> {
    let vless = dial_vless_at(
        config,
        Command::Tcp,
        Addons::vision(),
        Some(destination),
        deadline,
    )
    .await?;
    let rng = SmallRng::seed_from_u64(vision_seed());
    Ok(BeamTcpStream::Vision(Box::new(VisionStream::new(
        vless,
        config.user_id,
        Vec::new(),
        rng,
    ))))
}

/// Performs TCP connect, socket tuning, and the REALITY TLS 1.3 handshake.
///
/// This is the pre-warm half of [`dial_vless`]: TCP connect (with
/// `TCP_NODELAY`, Android `UPSTREAM_TCP_MSS`, keepalive, `TCP_USER_TIMEOUT`,
/// and `socket_protector`) plus the REALITY TLS 1.3 handshake with the cover
/// SNI unchanged. The returned [`TlsStream`] has sent no VLESS bytes yet, so
/// it can be parked in a [`pool::RealityPool`] and finished later with
/// [`open_vless_on_tls`].
pub async fn dial_reality_tls(config: &BeamClientConfig) -> Result<TlsStream, ClientError> {
    dial_reality_tls_at(config, Instant::now() + config.handshake_timeout).await
}

/// Connects one candidate socket with the full per-socket setup: the
/// pre-connect MSS clamp, `socket_protector` hook, and best-effort
/// `TCP_FASTOPEN_CONNECT` (only when `enable_tcp_fastopen` — the primary
/// candidate with the breaker armed), then post-connect `TCP_NODELAY`,
/// `TCP_QUICKACK`, keepalive, `TCP_USER_TIMEOUT`, and the optional upstream
/// lowat/BBR/pacing tuning. Every Happy Eyeballs attempt runs this, so
/// racing never skips protection or tuning.
async fn connect_candidate(
    addr: SocketAddr,
    protector: Option<SocketProtector>,
    enable_tcp_fastopen: bool,
    keepalive_idle: Option<Duration>,
    keepalive_interval: Option<Duration>,
    keepalive_count: Option<u32>,
    upstream_tcp: upstream_tcp::UpstreamTcpOptions,
) -> io::Result<TcpStream> {
    let tcp_socket = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4(),
        SocketAddr::V6(_) => TcpSocket::new_v6(),
    }?;
    #[cfg(any(target_os = "android", all(test, target_os = "linux")))]
    if let Err(err) = beam_sys::set_tcp_maxseg(raw_socket(&tcp_socket), UPSTREAM_TCP_MSS) {
        tracing::debug!(error = %err, mss = UPSTREAM_TCP_MSS, "failed to set upstream TCP_MAXSEG");
    }
    // The protector must run before `connect`, or the connect leaves the VPN
    // through the tunnel it is meant to serve.
    if let Some(protector) = &protector {
        protector(raw_socket(&tcp_socket))?;
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = enable_tcp_fastopen;
    // Best-effort Fast Open: with a cached kernel cookie, `connect` returns
    // immediately and defers the SYN until the REALITY ClientHello write;
    // without support the option is ignored and normal TCP connect applies.
    // The caller sets it only on the primary candidate with the breaker
    // armed (see `tfo_allowed_at` and `tfo_for_candidate`); the bounded
    // primary-handshake budget in `dial_reality_tls_at` keeps an instant
    // cookie return from defeating Happy Eyeballs fallback when the
    // primary hangs during the handshake.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if enable_tcp_fastopen
        && let Err(err) = beam_sys::socket::set_tcp_fastopen_connect(raw_socket(&tcp_socket), true)
    {
        log_upstream_option_once(
            &UPSTREAM_TCP_FASTOPEN_CONNECT_LOGGED,
            &err,
            "TCP_FASTOPEN_CONNECT",
        );
    }

    let socket = tcp_socket.connect(addr).await?;
    if let Err(err) = socket.set_nodelay(true) {
        tracing::debug!(error = %err, "failed to set upstream TCP_NODELAY");
    }
    let fd = raw_socket(&socket);
    // ACK the server's ServerHello + Certificate + Finished flight immediately
    // instead of waiting out the 40 ms delayed-ACK timer.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Err(err) = beam_sys::socket::set_tcp_quickack(fd, true) {
        log_upstream_option_once(&UPSTREAM_TCP_QUICKACK_LOGGED, &err, "TCP_QUICKACK");
    }
    if let Some(count) = keepalive_count
        && let Err(err) = beam_sys::set_tcp_keepcnt(fd, count)
    {
        tracing::debug!(error = %err, count, "failed to set upstream TCP_KEEPCNT");
    }
    if let (Some(idle), Some(interval)) = (keepalive_idle, keepalive_interval)
        && let Err(err) = beam_sys::set_tcp_keepalive(fd, idle, interval)
    {
        tracing::debug!(error = %err, "failed to set upstream TCP keepalive");
    }
    upstream_tcp::apply_post_connect_tuning(fd, &upstream_tcp);
    Ok(socket)
}

/// Logs a best-effort upstream socket option failure once per process.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn log_upstream_option_once(logged: &AtomicBool, error: &io::Error, option: &'static str) {
    if !logged.swap(true, Ordering::Relaxed) {
        tracing::debug!(%error, option, "could not apply upstream socket option; continuing");
    }
}

/// Whether this dial's breaker is armed at `now_ms` for a dial over
/// `candidate_count` candidates: only while the breaker is armed. The
/// caller applies the result to the primary candidate only (see
/// `tfo_for_candidate`); every other candidate dials normally, so Happy
/// Eyeballs' 250 ms stagger for fallback candidates is unchanged. An
/// expired cooldown re-arms the breaker and clears the count.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn tfo_allowed_at(
    consecutive_timeouts: &AtomicU32,
    disabled_until_ms: &AtomicU64,
    candidate_count: usize,
    now_ms: u64,
) -> bool {
    if candidate_count == 0 {
        return false;
    }
    let until = disabled_until_ms.load(Ordering::Acquire);
    if now_ms < until {
        return false;
    }
    if until != 0 {
        disabled_until_ms.store(0, Ordering::Release);
        consecutive_timeouts.store(0, Ordering::Release);
    }
    true
}

/// Records one TFO-enabled dial timeout at `now_ms`. Returns `true` only for
/// the timeout that trips the breaker, so the caller logs the trip once.
/// A TFO blackhole surfaces as a connect timeout without a cached cookie
/// and as a handshake timeout with one (the SYN is deferred to first write).
#[cfg(any(target_os = "linux", target_os = "android"))]
fn record_tfo_timeout_at(
    consecutive_timeouts: &AtomicU32,
    disabled_until_ms: &AtomicU64,
    now_ms: u64,
) -> bool {
    let count = consecutive_timeouts
        .fetch_add(1, Ordering::AcqRel)
        .saturating_add(1);
    if count < TFO_TIMEOUT_TRIP_THRESHOLD {
        return false;
    }
    disabled_until_ms.store(now_ms.saturating_add(TFO_COOLDOWN_MS), Ordering::Release);
    count == TFO_TIMEOUT_TRIP_THRESHOLD
}

/// Clears the consecutive-timeout count after a TFO-enabled dial succeeds.
/// Only TFO successes reach this, so a non-TFO success during cooldown can
/// never flap the breaker back on.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn record_tfo_success_at(consecutive_timeouts: &AtomicU32) {
    consecutive_timeouts.store(0, Ordering::Release);
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn tfo_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

/// Whether `addr` may set `TCP_FASTOPEN_CONNECT`: only the primary
/// candidate, and only while the breaker is armed for this dial. All
/// other candidates connect normally, preserving their stagger.
fn tfo_for_candidate(breaker_armed: bool, primary: Option<SocketAddr>, addr: SocketAddr) -> bool {
    breaker_armed && primary == Some(addr)
}

/// Whether this dial's TFO breaker is armed (`false` off Linux/Android).
fn tfo_enabled_for_dial(candidate_count: usize) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        tfo_allowed_at(
            &TFO_CONSECUTIVE_TIMEOUTS,
            &TFO_DISABLED_UNTIL_MS,
            candidate_count,
            tfo_now_ms(),
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = candidate_count;
        false
    }
}

/// Records a timeout of a TFO-enabled dial, tripping (and logging once) the
/// breaker at [`TFO_TIMEOUT_TRIP_THRESHOLD`] consecutive timeouts.
fn record_tfo_dial_timeout() {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if record_tfo_timeout_at(
        &TFO_CONSECUTIVE_TIMEOUTS,
        &TFO_DISABLED_UNTIL_MS,
        tfo_now_ms(),
    ) {
        tracing::warn!(
            cooldown_secs = TFO_COOLDOWN_MS / 1000,
            threshold = TFO_TIMEOUT_TRIP_THRESHOLD,
            "disabling TCP_FASTOPEN_CONNECT for the cooldown after consecutive TFO dial timeouts; continuing with normal connect"
        );
    }
}

/// Records a successful TFO-enabled dial, clearing the consecutive count.
fn record_tfo_dial_success() {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    record_tfo_success_at(&TFO_CONSECUTIVE_TIMEOUTS);
}

/// Picks the socket protector for one candidate: the IPv6 hook for IPv6
/// candidates when set, else the family-agnostic/main hook. Windows binds
/// are family-specific, so a cross-family candidate must never receive the
/// other family's hook (its `setsockopt` would fail before connect).
fn protector_for_addr(config: &BeamClientConfig, addr: SocketAddr) -> Option<SocketProtector> {
    if addr.is_ipv6() && config.socket_protector_v6.is_some() {
        config.socket_protector_v6.clone()
    } else {
        config.socket_protector.clone()
    }
}

async fn dial_reality_tls_at(
    config: &BeamClientConfig,
    deadline: Instant,
) -> Result<TlsStream, ClientError> {
    if config.keepalive_idle.is_some() != config.keepalive_interval.is_some() {
        tracing::debug!(
            idle = ?config.keepalive_idle,
            interval = ?config.keepalive_interval,
            "partial TCP keepalive config; keepalive stays disabled unless idle and interval are both set",
        );
    }
    // One candidate (the IP-literal default) takes the helper's inline fast
    // path; several race with a 250 ms stagger under this same deadline.
    // The REALITY handshake below runs only on the winning stream, so the
    // server sees exactly one ClientHello.
    let candidates = config.resolved_server_addrs();
    let keepalive_idle = config.keepalive_idle;
    let keepalive_interval = config.keepalive_interval;
    let keepalive_count = config.keepalive_count;
    let tcp_options = upstream_tcp::UpstreamTcpOptions::from_config(config);
    let ordered = crate::happy_eyeballs::interleave_address_families(&candidates);
    // TFO on the primary candidate only, with the breaker armed. A cached
    // cookie makes that `connect` return instantly and win the race before
    // the stagger launches a fallback; the bounded handshake budget below
    // (and the fallback on handshake failure/timeout) keeps that from
    // defeating Happy Eyeballs when the primary hangs mid-handshake.
    let tfo_breaker_armed = tfo_enabled_for_dial(candidates.len());
    let primary_addr = ordered.first().copied();
    // Every candidate the race actually launched, so a handshake failure
    // can fall back to candidates that never got a TCP attempt.
    let attempted: Arc<Mutex<Vec<SocketAddr>>> = Arc::new(Mutex::new(Vec::new()));
    let socket = crate::happy_eyeballs::dial_addresses_with(
        &candidates,
        deadline,
        crate::happy_eyeballs::HAPPY_EYEBALLS_DELAY,
        |addr| {
            let protector = protector_for_addr(config, addr);
            let attempted = Arc::clone(&attempted);
            let candidate_tfo = tfo_for_candidate(tfo_breaker_armed, primary_addr, addr);
            async move {
                attempted
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(addr);
                connect_candidate(
                    addr,
                    protector,
                    candidate_tfo,
                    keepalive_idle,
                    keepalive_interval,
                    keepalive_count,
                    tcp_options,
                )
                .await
                .map(|stream| (addr, stream))
            }
        },
    )
    .await
    .map_err(|err| match err {
        crate::happy_eyeballs::HappyEyeballsError::Timeout => {
            if tfo_breaker_armed {
                record_tfo_dial_timeout();
            }
            ClientError::Timeout {
                stage: STAGE_TCP_CONNECT,
            }
        }
        crate::happy_eyeballs::HappyEyeballsError::Io(source) => ClientError::Io {
            stage: STAGE_TCP_CONNECT,
            source,
        },
        crate::happy_eyeballs::HappyEyeballsError::Empty => ClientError::Io {
            stage: STAGE_TCP_CONNECT,
            source: io::Error::new(io::ErrorKind::AddrNotAvailable, "no server address"),
        },
    })?;

    // REALITY handshake on the TCP winner. If that endpoint accepts TCP
    // but fails or stalls the handshake (wrong/stale endpoint, or a
    // TFO-cookie primary blackholing after its instant connect return),
    // fall back to candidates the race never launched, still under this
    // deadline. Candidates already connect-attempted (and aborted) are
    // not retried.
    let mut winner_addr = socket.0;
    let mut stream = socket.1;
    loop {
        let winner_uses_tfo = tfo_for_candidate(tfo_breaker_armed, primary_addr, winner_addr);
        let attempted_snapshot: Vec<SocketAddr> = attempted
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let has_fallback_candidate = ordered
            .iter()
            .any(|addr| !attempted_snapshot.contains(addr));
        // A TFO-cookie primary won instantly, possibly before the stagger
        // launched any fallback. Cap its handshake so a hang falls back
        // with time to spare instead of consuming the whole deadline.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let handshake_deadline = if winner_uses_tfo && has_fallback_candidate {
            deadline.min(Instant::now() + TFO_PRIMARY_HANDSHAKE_BUDGET)
        } else {
            deadline
        };
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let handshake_deadline = deadline;
        let client_conn = build_client_connection(&config.reality)?;
        let failure: ClientError =
            match timeout_at(handshake_deadline, TlsStream::connect(stream, client_conn)).await {
                Ok(Ok(tls)) => {
                    if winner_uses_tfo {
                        record_tfo_dial_success();
                    }
                    return Ok(tls);
                }
                Ok(Err(error)) => ClientError::Tls(error),
                Err(_) => {
                    if winner_uses_tfo {
                        record_tfo_dial_timeout();
                    }
                    ClientError::Timeout {
                        stage: STAGE_REALITY_HANDSHAKE,
                    }
                }
            };
        // Next never-launched candidate, if any and time remains.
        let mut fallback: Option<(SocketAddr, TcpStream)> = None;
        for addr in ordered
            .iter()
            .filter(|addr| !attempted_snapshot.contains(addr))
        {
            attempted
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(*addr);
            let candidate_tfo = tfo_for_candidate(tfo_breaker_armed, primary_addr, *addr);
            match timeout_at(
                deadline,
                connect_candidate(
                    *addr,
                    protector_for_addr(config, *addr),
                    candidate_tfo,
                    keepalive_idle,
                    keepalive_interval,
                    keepalive_count,
                    tcp_options,
                ),
            )
            .await
            {
                Ok(Ok(s)) => {
                    fallback = Some((*addr, s));
                    break;
                }
                Ok(Err(_)) => continue,
                Err(_) => return Err(failure),
            }
        }
        match fallback {
            Some((addr, s)) => {
                winner_addr = addr;
                stream = s;
            }
            None => return Err(failure),
        }
    }
}

/// Encodes, writes, and flushes the VLESS request header on an
/// already-established [`TlsStream`].
///
/// This is the use half of [`dial_vless`]: it finishes a stream produced by
/// [`dial_reality_tls`] (fresh or pooled) under `config.handshake_timeout`. A
/// pooled stream the server already closed fails here, so the caller can
/// transparently fall back to a fresh dial.
pub async fn open_vless_on_tls(
    tls: TlsStream,
    config: &BeamClientConfig,
    command: Command,
    addons: Addons<'_>,
    destination: Option<NetLocation>,
) -> Result<VlessClientStream<TlsStream>, ClientError> {
    open_vless_on_tls_with_initial(tls, config, command, addons, destination, &[]).await
}

/// Like [`open_vless_on_tls`], but coalesces optional already-buffered first
/// payload bytes with the VLESS request header into one
/// `TlsStream::write_all` call (one outer TLS record and one socket write)
/// when `initial` is non-empty. The wire order is exactly the request header
/// followed by `initial` (at most [`MAX_COALESCED_INITIAL_BYTES`] per write,
/// any remainder follows in order). Empty `initial` is byte-identical to
/// [`open_vless_on_tls`] and never waits for payload bytes.
pub async fn open_vless_on_tls_with_initial(
    tls: TlsStream,
    config: &BeamClientConfig,
    command: Command,
    addons: Addons<'_>,
    destination: Option<NetLocation>,
    initial: &[u8],
) -> Result<VlessClientStream<TlsStream>, ClientError> {
    open_vless_on_tls_with_initial_at(
        tls,
        config,
        command,
        addons,
        destination,
        initial,
        Instant::now() + config.handshake_timeout,
    )
    .await
}

async fn open_vless_on_tls_at(
    tls: TlsStream,
    config: &BeamClientConfig,
    command: Command,
    addons: Addons<'_>,
    destination: Option<NetLocation>,
    deadline: Instant,
) -> Result<VlessClientStream<TlsStream>, ClientError> {
    open_vless_on_tls_with_initial_at(tls, config, command, addons, destination, &[], deadline)
        .await
}

/// Writes the VLESS request header plus optional initial payload onto `tls`
/// under `deadline`, coalescing both into a single `write_all` when possible.
async fn open_vless_on_tls_with_initial_at(
    mut tls: TlsStream,
    config: &BeamClientConfig,
    command: Command,
    addons: Addons<'_>,
    destination: Option<NetLocation>,
    initial: &[u8],
    deadline: Instant,
) -> Result<VlessClientStream<TlsStream>, ClientError> {
    let header = RequestHeader {
        version: VLESS_VERSION,
        user_id: config.user_id,
        addons,
        command,
        destination,
    };
    let coalesced_len = initial.len().min(MAX_COALESCED_INITIAL_BYTES);
    let mut encoded = Vec::with_capacity(64 + coalesced_len);
    header.encode(&mut encoded)?;
    write_vless_request_with_initial(&mut tls, encoded, initial, deadline).await?;
    Ok(VlessClientStream::new(tls))
}

/// Writes `encoded` (the VLESS request header) followed by optional initial
/// payload bytes: one `write_all` over the coalesced prefix, any remainder
/// after [`MAX_COALESCED_INITIAL_BYTES`], then one flush under `deadline`.
async fn write_vless_request_with_initial<W: AsyncWrite + Unpin>(
    writer: &mut W,
    mut encoded: Vec<u8>,
    initial: &[u8],
    deadline: Instant,
) -> Result<(), ClientError> {
    let coalesced_len = initial.len().min(MAX_COALESCED_INITIAL_BYTES);
    encoded.extend_from_slice(&initial[..coalesced_len]);
    timeout_at(deadline, writer.write_all(&encoded))
        .await
        .map_err(|_| ClientError::Timeout {
            stage: STAGE_VLESS_WRITE,
        })?
        .map_err(|err| ClientError::Io {
            stage: STAGE_VLESS_WRITE,
            source: err,
        })?;
    let remainder = &initial[coalesced_len..];
    if !remainder.is_empty() {
        timeout_at(deadline, writer.write_all(remainder))
            .await
            .map_err(|_| ClientError::Timeout {
                stage: STAGE_VLESS_WRITE,
            })?
            .map_err(|err| ClientError::Io {
                stage: STAGE_VLESS_WRITE,
                source: err,
            })?;
    }
    timeout_at(deadline, writer.flush())
        .await
        .map_err(|_| ClientError::Timeout {
            stage: STAGE_VLESS_FLUSH,
        })?
        .map_err(|err| ClientError::Io {
            stage: STAGE_VLESS_FLUSH,
            source: err,
        })?;
    Ok(())
}

/// Encodes the VLESS request header for `config`/`command`/`addons`/
/// `destination` and wraps `tls` so the header is emitted on the first write
/// instead of immediately. The first payload write then carries both in one
/// outer TLS record. Callers must write payload promptly (or flush), because
/// the request header has not reached the peer yet.
pub(crate) fn open_vless_deferred_at(
    tls: TlsStream,
    config: &BeamClientConfig,
    command: Command,
    addons: Addons<'_>,
    destination: Option<NetLocation>,
) -> Result<VlessClientStream<TlsStream>, ClientError> {
    let header = RequestHeader {
        version: VLESS_VERSION,
        user_id: config.user_id,
        addons,
        command,
        destination,
    };
    let mut encoded = Vec::with_capacity(64);
    header.encode(&mut encoded)?;
    Ok(VlessClientStream::with_pending_write_prefix(tls, encoded))
}

/// Connects to the `beam` server, completes the REALITY TLS 1.3 handshake, and
/// sends a VLESS request header.
pub(crate) async fn dial_vless(
    config: &BeamClientConfig,
    command: Command,
    addons: Addons<'_>,
    destination: Option<NetLocation>,
) -> Result<VlessClientStream<TlsStream>, ClientError> {
    // One shared deadline covers both halves, preserving the combined dial's
    // timeout behavior exactly.
    let deadline = Instant::now() + config.handshake_timeout;
    dial_vless_at(config, command, addons, destination, deadline).await
}

/// Like [`dial_vless`] but under a caller-supplied shared deadline.
pub(crate) async fn dial_vless_at(
    config: &BeamClientConfig,
    command: Command,
    addons: Addons<'_>,
    destination: Option<NetLocation>,
    deadline: Instant,
) -> Result<VlessClientStream<TlsStream>, ClientError> {
    let tls = dial_reality_tls_at(config, deadline).await?;
    open_vless_on_tls_at(tls, config, command, addons, destination, deadline).await
}

/// Strips the VLESS response header (`version(1)=0 | addons_len(1) | addons`)
/// lazily on the first read, then passes all subsequent bytes and
/// [`RawTlsHandoff`] calls directly through to the inner stream.
pub struct VlessClientStream<S> {
    inner: S,
    response_parsed: bool,
    header_buf: Vec<u8>,
    leftover: Vec<u8>,
    leftover_offset: usize,
    /// Deferred VLESS request header bytes emitted before the first write so
    /// the request header and first payload share one outer TLS record.
    pending_write_prefix: Vec<u8>,
    pending_write_offset: usize,
    /// Reusable combined buffer for that coalesced first write.
    coalesce_buf: Vec<u8>,
}

impl<S> VlessClientStream<S> {
    /// Wraps `inner`, expecting a VLESS response header at the start of the
    /// read stream.
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            response_parsed: false,
            header_buf: Vec::new(),
            leftover: Vec::new(),
            leftover_offset: 0,
            pending_write_prefix: Vec::new(),
            pending_write_offset: 0,
            coalesce_buf: Vec::new(),
        }
    }

    /// Wraps `inner` with `prefix` deferred until the first write, coalescing
    /// the encoded VLESS request header with the first payload write.
    pub(crate) fn with_pending_write_prefix(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            response_parsed: false,
            header_buf: Vec::new(),
            leftover: Vec::new(),
            leftover_offset: 0,
            pending_write_prefix: prefix,
            pending_write_offset: 0,
            coalesce_buf: Vec::new(),
        }
    }

    /// Returns a reference to the underlying stream.
    pub fn inner(&self) -> &S {
        &self.inner
    }
}

#[cfg(unix)]
impl<S: AsRawFd> AsRawFd for VlessClientStream<S> {
    fn as_raw_fd(&self) -> RawFd {
        self.inner.as_raw_fd()
    }
}

impl<S: RawTlsHandoff> RawTlsHandoff for VlessClientStream<S> {
    fn switch_read_to_raw(&mut self) {
        self.inner.switch_read_to_raw();
    }

    fn switch_write_to_raw(&mut self) {
        self.inner.switch_write_to_raw();
    }

    fn take_plaintext(&mut self) -> Result<Vec<u8>, TlsStreamError> {
        let mut out = Vec::new();
        if self.leftover_offset < self.leftover.len() {
            out.extend_from_slice(&self.leftover[self.leftover_offset..]);
            self.leftover.clear();
            self.leftover_offset = 0;
        }
        let inner_bytes = self.inner.take_plaintext()?;
        out.extend_from_slice(&inner_bytes);
        Ok(out)
    }

    fn enable_bulk_reads(&mut self) {
        self.inner.enable_bulk_reads();
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VlessClientStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        while !this.response_parsed {
            let mut chunk = [0u8; 258];
            let mut read_buf = ReadBuf::new(&mut chunk);
            match Pin::new(&mut this.inner).poll_read(cx, &mut read_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {
                    let filled = read_buf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "EOF before VLESS response header",
                        )));
                    }
                    this.header_buf.extend_from_slice(filled);
                    match ResponseHeader::parse(&this.header_buf) {
                        Ok((_, trailing)) => {
                            if !trailing.is_empty() {
                                this.leftover.extend_from_slice(trailing);
                            }
                            this.header_buf.clear();
                            this.response_parsed = true;
                        }
                        Err(err) if err.is_truncated() => {
                            if this.header_buf.len() > 2 + 255 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "VLESS response header exceeded maximum size",
                                )));
                            }
                        }
                        Err(err) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                err,
                            )));
                        }
                    }
                }
            }
        }

        if this.leftover_offset < this.leftover.len() {
            let available = &this.leftover[this.leftover_offset..];
            let count = available.len().min(buf.remaining());
            buf.put_slice(&available[..count]);
            this.leftover_offset += count;
            if this.leftover_offset == this.leftover.len() {
                this.leftover.clear();
                this.leftover_offset = 0;
            }
            return Poll::Ready(Ok(()));
        }

        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VlessClientStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        loop {
            if this.pending_write_offset >= this.pending_write_prefix.len() {
                if !this.pending_write_prefix.is_empty() {
                    this.pending_write_prefix.clear();
                    this.coalesce_buf.clear();
                }
                return Pin::new(&mut this.inner).poll_write(cx, buf);
            }
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let Self {
                inner,
                pending_write_prefix,
                pending_write_offset,
                coalesce_buf,
                ..
            } = this;
            let prefix_remaining = pending_write_prefix.len() - *pending_write_offset;
            coalesce_buf.clear();
            coalesce_buf.extend_from_slice(&pending_write_prefix[*pending_write_offset..]);
            coalesce_buf.extend_from_slice(buf);
            match Pin::new(inner).poll_write(cx, coalesce_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VLESS stream accepted zero bytes",
                    )));
                }
                Poll::Ready(Ok(written)) => {
                    let written = written.min(prefix_remaining.saturating_add(buf.len()));
                    if written < prefix_remaining {
                        *pending_write_offset = (*pending_write_offset).saturating_add(written);
                        continue;
                    }
                    *pending_write_offset = pending_write_prefix.len();
                    let accepted = written - prefix_remaining;
                    if accepted == 0 {
                        continue;
                    }
                    return Poll::Ready(Ok(accepted.min(buf.len())));
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        let Self {
            inner,
            pending_write_prefix,
            pending_write_offset,
            coalesce_buf,
            ..
        } = this;
        while *pending_write_offset < pending_write_prefix.len() {
            let remaining = &pending_write_prefix[*pending_write_offset..];
            match Pin::new(&mut *inner).poll_write(cx, remaining) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VLESS stream accepted zero header bytes",
                    )));
                }
                Poll::Ready(Ok(count)) => {
                    *pending_write_offset =
                        (*pending_write_offset).saturating_add(count.min(remaining.len()));
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
        pending_write_prefix.clear();
        coalesce_buf.clear();
        Pin::new(inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        let Self {
            inner,
            pending_write_prefix,
            pending_write_offset,
            ..
        } = this;
        while *pending_write_offset < pending_write_prefix.len() {
            let remaining = &pending_write_prefix[*pending_write_offset..];
            match Pin::new(&mut *inner).poll_write(cx, remaining) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VLESS stream accepted zero header bytes",
                    )));
                }
                Poll::Ready(Ok(count)) => {
                    *pending_write_offset =
                        (*pending_write_offset).saturating_add(count.min(remaining.len()));
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
        pending_write_prefix.clear();
        Pin::new(inner).poll_shutdown(cx)
    }
}

/// Returns a fresh Vision padding RNG seed from the system CSPRNG, so the
/// padding of one connection does not predict the next. A failed RNG read
/// falls back to the system clock and counter instead of panicking.
pub(crate) fn vision_seed() -> u64 {
    static RNG: std::sync::OnceLock<&'static dyn rustls::crypto::SecureRandom> =
        std::sync::OnceLock::new();
    let rng = *RNG.get_or_init(|| rustls::crypto::aws_lc_rs::default_provider().secure_random);
    let mut buf = [0u8; 8];
    if rng.fill(&mut buf).is_ok() {
        return u64::from_be_bytes(buf);
    }
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let count = COUNTER.fetch_add(1, Ordering::Relaxed);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    now ^ count.wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

#[cfg(test)]
mod tests {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    use super::UPSTREAM_TCP_MSS;
    #[cfg(unix)]
    use super::protector_for_addr;
    use super::{
        Addons, BeamClientConfig, Command, DEFAULT_KEEPALIVE_COUNT, DEFAULT_KEEPALIVE_IDLE,
        DEFAULT_KEEPALIVE_INTERVAL, MAX_COALESCED_INITIAL_BYTES, RequestHeader, VLESS_VERSION,
        VlessClientStream, dial_vless, upstream_tcp, vision_seed, write_vless_request_with_initial,
    };
    use crate::address::{Address, NetLocation};
    #[cfg(any(target_os = "linux", target_os = "android"))]
    use crate::tls::server::TARGET_MSS;
    use std::io;
    use std::net::{Ipv4Addr, SocketAddr};
    #[cfg(unix)]
    use std::os::fd::AsRawFd;
    use std::pin::Pin;
    use std::sync::Arc;
    #[cfg(unix)]
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    use crate::reality::RealityClientConfig;
    use crate::tls::stream::RawTlsHandoff;

    const USER_ID: [u8; 16] = [0xaa; 16];

    fn config(server_addr: SocketAddr) -> BeamClientConfig {
        let reality = RealityClientConfig::new([0x37; 32], "0123456789abcdef", "whatsapp.net")
            .expect("test reality config");
        let mut config = BeamClientConfig::new(server_addr, reality, USER_ID);
        config.handshake_timeout = Duration::from_secs(2);
        config
    }

    async fn loopback_listener() -> TcpListener {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind loopback listener")
    }

    // Asserting on a Unix descriptor number is Unix only; the hook itself is
    // exercised on every target by the tests below.
    #[cfg(unix)]
    #[tokio::test]
    async fn socket_protector_runs_before_connect_with_a_valid_fd() {
        let listener = loopback_listener().await;
        let server_addr = listener.local_addr().expect("listener address");

        let events = Arc::new(Mutex::new(Vec::<(&'static str, i32)>::new()));
        let accept_events = Arc::clone(&events);
        let accept_task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept protected dial");
            accept_events
                .lock()
                .expect("events lock")
                .push(("accept", socket.as_raw_fd()));
            // Closing right away makes the REALITY handshake fail fast.
        });

        let protect_events = Arc::clone(&events);
        let mut client = config(server_addr);
        client.socket_protector = Some(Arc::new(move |fd| {
            assert!(
                fd > 2,
                "protector must see a live socket descriptor, got {fd}"
            );
            protect_events
                .lock()
                .expect("events lock")
                .push(("protect", fd));
            Ok(())
        }));

        let _ = dial_vless(&client, Command::Tcp, Addons::vision(), None).await;
        accept_task.await.expect("accept task join");

        let events = events.lock().expect("events lock").clone();
        // A correct implementation records `protect` synchronously before it
        // calls `connect`, and no accept can precede the connect call.
        assert_eq!(events.len(), 2, "unexpected events: {events:?}");
        assert_eq!(events[0].0, "protect", "unexpected events: {events:?}");
        assert_eq!(events[1].0, "accept", "unexpected events: {events:?}");
    }

    #[tokio::test]
    async fn protector_failure_aborts_before_connect() {
        let listener = loopback_listener().await;
        let server_addr = listener.local_addr().expect("listener address");

        let mut client = config(server_addr);
        client.socket_protector = Some(Arc::new(|_fd| {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "blocked"))
        }));

        let error = dial_vless(&client, Command::Tcp, Addons::vision(), None)
            .await
            .err()
            .expect("a failing protector must abort the dial");
        match error {
            super::ClientError::Io { stage, source } => {
                assert_eq!(stage, super::STAGE_TCP_CONNECT);
                assert_eq!(source.kind(), io::ErrorKind::PermissionDenied);
            }
            other => panic!("unexpected error: {other:?}"),
        }

        // The protector failed before `connect`, so nothing reached the listener.
        assert!(
            timeout(Duration::from_millis(200), listener.accept())
                .await
                .is_err(),
            "the dial must not connect after a failed protector"
        );
    }

    #[test]
    fn default_config_enables_keepalive_and_has_no_protector() {
        let client = config(SocketAddr::from((Ipv4Addr::LOCALHOST, 443)));
        assert!(client.socket_protector.is_none());
        assert_eq!(client.keepalive_idle, Some(DEFAULT_KEEPALIVE_IDLE));
        assert_eq!(client.keepalive_interval, Some(DEFAULT_KEEPALIVE_INTERVAL));
        assert_eq!(client.keepalive_count, Some(DEFAULT_KEEPALIVE_COUNT));
    }

    #[test]
    fn default_config_keeps_desktop_safe_upstream_tcp_fields() {
        let client = config(SocketAddr::from((Ipv4Addr::LOCALHOST, 443)));
        assert_eq!(client.upstream_tcp_user_timeout, Duration::from_secs(30));
        assert_eq!(client.upstream_tcp_notsent_lowat, None);
        assert_eq!(client.upstream_tcp_max_pacing_rate_bps, None);
        let rendered = format!("{client:?}");
        assert!(
            rendered.contains("upstream_tcp_user_timeout: 30s"),
            "{rendered}"
        );
        assert!(
            rendered.contains("upstream_tcp_notsent_lowat: None"),
            "{rendered}"
        );
        assert!(
            rendered.contains("upstream_tcp_max_pacing_rate_bps: None"),
            "{rendered}"
        );
    }

    #[test]
    fn effective_user_timeout_covers_keepalive_probe_window() {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
        let effective = |client: &BeamClientConfig| {
            upstream_tcp::UpstreamTcpOptions::from_config(client).user_timeout
        };
        // Defaults: 30 s idle + 3 * 10 s probes = 60 s, above the 30 s field.
        assert_eq!(effective(&config(addr)), Duration::from_secs(60));
        // A larger configured value stands.
        let mut larger = config(addr);
        larger.upstream_tcp_user_timeout = Duration::from_secs(120);
        assert_eq!(effective(&larger), Duration::from_secs(120));
        // Keepalive disabled: the configured value stands unchanged.
        let mut disabled = config(addr);
        disabled.keepalive_idle = None;
        disabled.keepalive_interval = None;
        disabled.keepalive_count = None;
        assert_eq!(effective(&disabled), Duration::from_secs(30));
        // No count: the floor is the idle window alone.
        let mut no_count = config(addr);
        no_count.upstream_tcp_user_timeout = Duration::from_secs(10);
        no_count.keepalive_count = None;
        assert_eq!(effective(&no_count), Duration::from_secs(30));
        // Count 0 or 1 adds no probe beyond the idle window.
        for count in [0, 1] {
            let mut few = config(addr);
            few.upstream_tcp_user_timeout = Duration::from_secs(10);
            few.keepalive_count = Some(count);
            assert_eq!(effective(&few), Duration::from_secs(30), "count={count}");
        }
    }

    #[test]
    fn debug_prints_the_protector_without_its_closure() {
        let mut client = config(SocketAddr::from((Ipv4Addr::LOCALHOST, 443)));
        assert!(format!("{client:?}").contains("socket_protector: None"));
        client.socket_protector = Some(Arc::new(|_fd| Ok(())));
        let rendered = format!("{client:?}");
        assert!(
            rendered.contains("socket_protector: Some(\"<socket_protector>\")"),
            "{rendered}"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn upstream_mss_matches_the_server_target() {
        // The dial path clamps this pre-connect; keep it at the server TARGET_MSS.
        assert_eq!(UPSTREAM_TCP_MSS, TARGET_MSS);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn upstream_mss_clamp_is_observed_after_connect() {
        // Exercise the real dial path (`dial_vless` -> `dial_reality_tls_at`),
        // whose pre-connect clamp is gated on for Linux test builds (see
        // `UPSTREAM_TCP_MSS` / the clamp in `dial_reality_tls_at`), so
        // deleting that production clamp fails this test. The listener's
        // accepted socket reports the MSS negotiated from the client's SYN:
        // the `TARGET_MSS` clamp, or `TARGET_MSS - 12` when the kernel
        // reserves 12 bytes for the timestamp SYN option (the ~1388 in
        // COMPATIBILITY.md). An unclamped loopback socket negotiates a far
        // larger MSS, so neither accepted value is a no-op pass.
        let listener = loopback_listener().await;
        let server_addr = listener.local_addr().expect("listener address");
        let observed_mss = Arc::new(Mutex::new(None::<u16>));
        let accept_mss = Arc::clone(&observed_mss);
        let accept_task = tokio::spawn(async move {
            if let Ok(Ok((socket, _))) = timeout(Duration::from_secs(2), listener.accept()).await
                && let Ok(mss) = beam_sys::get_tcp_maxseg(socket.as_raw_fd())
            {
                *accept_mss.lock().expect("observed MSS lock") = Some(mss);
            }
            // Dropping the accepted socket closes it, so the REALITY
            // handshake fails fast instead of waiting out the timeout.
        });
        let client = config(server_addr);
        let _ = dial_vless(&client, Command::Tcp, Addons::vision(), None).await;
        accept_task.await.expect("accept task join");
        let observed = observed_mss
            .lock()
            .expect("observed MSS lock")
            .expect("accepted socket must report its negotiated MSS");
        assert!(
            observed == TARGET_MSS || observed == TARGET_MSS - 12,
            "a dial-path socket clamped pre-connect must negotiate the clamp \
             ({TARGET_MSS}, or {} with TCP timestamps), got {observed}",
            TARGET_MSS - 12
        );
    }

    #[test]
    fn single_address_config_keeps_the_fast_path_shape() {
        let addr = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 10), 443));
        let client = config(addr);
        assert!(client.server_addrs.is_empty());
        assert!(client.server_candidates_override.is_none());
        assert!(client.socket_protector_v6.is_none());
        assert_eq!(client.resolved_server_addrs(), vec![addr]);
        assert_eq!(
            crate::happy_eyeballs::interleave_address_families(&client.resolved_server_addrs()),
            vec![addr],
            "a lone candidate must stay a single inline dial"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn tfo_breaker_trips_after_two_consecutive_timeouts_and_cools_down() {
        use super::{
            TFO_COOLDOWN_MS, record_tfo_success_at, record_tfo_timeout_at, tfo_allowed_at,
            tfo_for_candidate,
        };
        use std::sync::atomic::{AtomicU32, AtomicU64};

        let consecutive = AtomicU32::new(0);
        let disabled_until = AtomicU64::new(0);
        let now = 1_000_000;
        // An armed breaker allows TFO at any candidate count, but the
        // caller applies it to the primary candidate only: fallbacks keep
        // connecting normally, so their 250 ms stagger is never defeated
        // by an immediate cached-cookie `connect` return.
        assert!(tfo_allowed_at(&consecutive, &disabled_until, 1, now));
        assert!(tfo_allowed_at(&consecutive, &disabled_until, 2, now));
        assert!(tfo_allowed_at(&consecutive, &disabled_until, 3, now));
        assert!(!tfo_allowed_at(&consecutive, &disabled_until, 0, now));
        let primary = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
        let fallback = SocketAddr::from((Ipv4Addr::LOCALHOST, 8443));
        assert!(tfo_for_candidate(true, Some(primary), primary));
        assert!(!tfo_for_candidate(true, Some(primary), fallback));
        assert!(!tfo_for_candidate(false, Some(primary), primary));
        assert!(!tfo_for_candidate(true, None, primary));
        // One timeout does not trip; a success clears the consecutive count.
        assert!(!record_tfo_timeout_at(&consecutive, &disabled_until, now));
        assert!(tfo_allowed_at(&consecutive, &disabled_until, 1, now));
        record_tfo_success_at(&consecutive);
        assert!(!record_tfo_timeout_at(&consecutive, &disabled_until, now));
        assert!(tfo_allowed_at(&consecutive, &disabled_until, 1, now));
        // The second consecutive timeout trips the breaker for the cooldown.
        assert!(record_tfo_timeout_at(&consecutive, &disabled_until, now));
        assert!(!tfo_allowed_at(&consecutive, &disabled_until, 1, now));
        assert!(!tfo_allowed_at(
            &consecutive,
            &disabled_until,
            1,
            now + TFO_COOLDOWN_MS - 1
        ));
        // After the cooldown the breaker re-arms with a cleared count, so
        // one fresh timeout does not re-trip it.
        assert!(tfo_allowed_at(
            &consecutive,
            &disabled_until,
            1,
            now + TFO_COOLDOWN_MS
        ));
        assert!(!record_tfo_timeout_at(
            &consecutive,
            &disabled_until,
            now + TFO_COOLDOWN_MS
        ));
        assert!(tfo_allowed_at(
            &consecutive,
            &disabled_until,
            1,
            now + TFO_COOLDOWN_MS
        ));
    }

    #[test]
    fn candidates_override_replaces_static_candidates_as_one_snapshot() {
        let primary = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 10), 443));
        let static_extra = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 11), 443));
        let fresh = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 7), 8443));
        let secondary = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 8), 8443));
        let mut client = config(primary);
        client.server_addrs = vec![static_extra];
        // One lock holds the whole list: primary element 0, extras after.
        client.server_candidates_override =
            Some(Arc::new(std::sync::RwLock::new(vec![fresh, secondary])));
        assert_eq!(client.resolved_server_addrs(), vec![fresh, secondary]);
        assert_eq!(client.resolved_server_addr(), fresh);
    }

    #[test]
    fn resolved_candidates_are_capped_at_sixteen() {
        let primary = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
        let mut client = config(primary);
        client.server_addrs = (0..100u16)
            .map(|port| SocketAddr::from((Ipv4Addr::LOCALHOST, 10_000 + port)))
            .collect();
        assert_eq!(
            client.resolved_server_addrs().len(),
            crate::happy_eyeballs::MAX_DIAL_CANDIDATES
        );
    }

    #[cfg(unix)]
    #[test]
    fn v6_candidate_gets_the_v6_protector_when_set() {
        let mut client = config(SocketAddr::from((Ipv4Addr::LOCALHOST, 443)));
        client.socket_protector = Some(Arc::new(|_fd| Err(io::Error::other("v4-hook"))));
        client.socket_protector_v6 = Some(Arc::new(|_fd| Err(io::Error::other("v6-hook"))));
        let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
        let v6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 443));
        let v4_err = protector_for_addr(&client, v4).expect("v4 hook")(-1);
        let v6_err = protector_for_addr(&client, v6).expect("v6 hook")(-1);
        assert_eq!(v4_err.expect_err("v4 hook errors").to_string(), "v4-hook");
        assert_eq!(v6_err.expect_err("v6 hook errors").to_string(), "v6-hook");
        // Without a v6 hook, IPv6 falls back to the main hook.
        client.socket_protector_v6 = None;
        let fallback = protector_for_addr(&client, v6).expect("fallback hook")(-1);
        assert_eq!(
            fallback.expect_err("fallback errors").to_string(),
            "v4-hook"
        );
    }

    #[tokio::test]
    async fn duplicate_extra_candidate_dedups_to_one_protected_attempt() {
        let listener = loopback_listener().await;
        let server_addr = listener.local_addr().expect("listener address");
        let accept_task = tokio::spawn(async move {
            let _ = timeout(Duration::from_secs(2), listener.accept()).await;
        });
        let calls = Arc::new(AtomicUsize::new(0));
        let mut client = config(server_addr);
        // The same address again must not spawn a second racing attempt.
        client.server_addrs = vec![server_addr, server_addr];
        let protect_calls = Arc::clone(&calls);
        client.socket_protector = Some(Arc::new(move |_fd| {
            protect_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }));
        // The listener accepts then drops, so the REALITY handshake fails
        // fast; only the protector count is asserted here.
        let _ = dial_vless(&client, Command::Tcp, Addons::vision(), None).await;
        accept_task.await.expect("accept task join");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "duplicate candidates must collapse to the single-address fast path"
        );
    }

    #[tokio::test]
    async fn blackholed_first_candidate_races_to_the_live_second() {
        let listener = loopback_listener().await;
        let live = listener.local_addr().expect("listener address");
        let accepted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let accept_flag = Arc::clone(&accepted);
        let accept_task = tokio::spawn(async move {
            if let Ok(Ok((socket, _))) = timeout(Duration::from_secs(5), listener.accept()).await {
                accept_flag.store(true, Ordering::SeqCst);
                drop(socket);
            }
        });
        // TEST-NET-1: documentation range, no responder; the SYN stalls or
        // fails unreachable, never completes. The live loopback must win
        // near the 250 ms stagger, far below the 5 s handshake budget.
        let blackholed = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 443));
        let calls = Arc::new(AtomicUsize::new(0));
        let protect_calls = Arc::clone(&calls);
        let mut client = config(blackholed);
        client.handshake_timeout = Duration::from_secs(5);
        client.server_addrs = vec![live];
        client.socket_protector = Some(Arc::new(move |_fd| {
            protect_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }));

        let start = tokio::time::Instant::now();
        // The listener drops the accepted socket, so the REALITY handshake
        // on the winning stream fails; reaching it proves the race won.
        let result = dial_vless(&client, Command::Tcp, Addons::vision(), None).await;
        let elapsed = start.elapsed();
        accept_task.await.expect("accept task join");

        assert!(result.is_err(), "dropped winner must fail the handshake");
        assert!(
            accepted.load(Ordering::SeqCst),
            "the live second candidate must receive the winning connection"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "every racing attempt must run the socket protector before connect"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "race must beat the 5 s budget, took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn handshake_failure_falls_back_to_a_never_launched_candidate() {
        // Both listeners accept TCP then drop it, so the REALITY handshake
        // fails fast on each. The first candidate wins the race instantly;
        // the second is never launched by the race, so only the handshake
        // fallback can reach its listener.
        let first_listener = loopback_listener().await;
        let first_addr = first_listener.local_addr().expect("first address");
        let second_listener = loopback_listener().await;
        let second_addr = second_listener.local_addr().expect("second address");
        let second_accepted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = Arc::clone(&second_accepted);
        let second_task = tokio::spawn(async move {
            if let Ok(Ok((socket, _))) =
                timeout(Duration::from_secs(2), second_listener.accept()).await
            {
                flag.store(true, Ordering::SeqCst);
                drop(socket);
            }
        });
        let first_task = tokio::spawn(async move {
            if let Ok(Ok((socket, _))) =
                timeout(Duration::from_secs(2), first_listener.accept()).await
            {
                drop(socket);
            }
        });
        let mut client = config(first_addr);
        client.server_addrs = vec![second_addr];
        let result = dial_vless(&client, Command::Tcp, Addons::vision(), None).await;
        first_task.await.expect("first accept task");
        second_task.await.expect("second accept task");
        assert!(result.is_err(), "both endpoints drop the handshake");
        assert!(
            second_accepted.load(Ordering::SeqCst),
            "handshake fallback must dial the never-launched second candidate"
        );
    }

    #[test]
    fn vision_seed_is_not_constant_across_connections() {
        let first = vision_seed();
        let mut distinct = 0;
        for _ in 0..64 {
            if vision_seed() != first {
                distinct += 1;
            }
        }
        assert!(
            distinct >= 32,
            "vision seed looks constant: {distinct}/64 differ"
        );
    }

    /// Async writer that records each `poll_write` call separately.
    #[derive(Default)]
    struct RecordingWriter {
        writes: Vec<Vec<u8>>,
        flushes: usize,
    }

    impl AsyncWrite for RecordingWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes.push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flushes += 1;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn encoded_test_header(config: &BeamClientConfig, destination: NetLocation) -> Vec<u8> {
        let header = RequestHeader {
            version: VLESS_VERSION,
            user_id: config.user_id,
            addons: Addons::empty(),
            command: Command::Tcp,
            destination: Some(destination),
        };
        let mut encoded = Vec::new();
        header.encode(&mut encoded).expect("encode header");
        encoded
    }

    #[tokio::test]
    async fn vless_header_and_initial_payload_coalesce_into_one_write() {
        let client = config(SocketAddr::from((Ipv4Addr::LOCALHOST, 443)));
        let destination = NetLocation {
            address: Address::Ipv4(Ipv4Addr::new(203, 0, 113, 5)),
            port: 443,
        };
        let encoded = encoded_test_header(&client, destination);
        let initial = b"already-buffered-first-bytes";
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);

        let mut writer = RecordingWriter::default();
        write_vless_request_with_initial(&mut writer, encoded.clone(), initial, deadline)
            .await
            .expect("coalesced write");
        assert_eq!(
            writer.writes.len(),
            1,
            "the VLESS header and initial payload must share one write call"
        );
        let mut expected = encoded.clone();
        expected.extend_from_slice(initial);
        assert_eq!(writer.writes[0], expected, "exact wire order must hold");
        assert_eq!(writer.flushes, 1);

        // Empty initial is the exact header-only wire shape, in one write.
        let mut writer = RecordingWriter::default();
        write_vless_request_with_initial(&mut writer, encoded.clone(), &[], deadline)
            .await
            .expect("header-only write");
        assert_eq!(writer.writes.len(), 1);
        assert_eq!(writer.writes[0], encoded);

        // An oversized initial payload coalesces only up to the single-record
        // bound, then writes the remainder in order.
        let oversized = vec![0x5a_u8; MAX_COALESCED_INITIAL_BYTES + 37];
        let mut writer = RecordingWriter::default();
        write_vless_request_with_initial(&mut writer, encoded.clone(), &oversized, deadline)
            .await
            .expect("oversized write");
        assert_eq!(
            writer.writes.len(),
            2,
            "remainder follows the coalesced write"
        );
        let mut expected = encoded.clone();
        expected.extend_from_slice(&oversized[..MAX_COALESCED_INITIAL_BYTES]);
        assert_eq!(writer.writes[0], expected);
        assert_eq!(writer.writes[1], &oversized[MAX_COALESCED_INITIAL_BYTES..]);
    }

    #[tokio::test]
    async fn coalesced_vless_response_header_is_read_with_bulk_reads() {
        use crate::tls::stream::TlsStream;
        use crate::tls::test_support::{test_client_config, test_server_config};
        use rustls::{ClientConnection, ServerConnection};
        use tokio::net::TcpStream;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("loopback addr");
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept pair");
            let conn = ServerConnection::new(test_server_config()).expect("server connection");
            let mut tls = TlsStream::accept(socket, conn, Vec::new())
                .await
                .expect("server handshake");
            // Coalesce the 2-byte VLESS response header with a 4 KiB payload
            // in one response write (one outer TLS record).
            let mut response = vec![0x00, 0x00];
            response.extend((0..4096usize).map(|i| (i % 251) as u8));
            tls.write_all(&response).await.expect("write coalesced");
            tls.flush().await.expect("flush coalesced");
            let _ = release_rx.await;
        });
        let socket = TcpStream::connect(addr).await.expect("client connect");
        let conn = ClientConnection::new(
            test_client_config(),
            "localhost".try_into().expect("server name"),
        )
        .expect("client connection");
        let tls = TlsStream::connect(socket, conn)
            .await
            .expect("client handshake");
        let mut stream = VlessClientStream::new(tls);
        stream.enable_bulk_reads();
        assert!(
            stream.inner().bulk_reads_enabled(),
            "bulk reads must reach the inner TLS stream"
        );
        let expected: Vec<u8> = (0..4096usize).map(|i| (i % 251) as u8).collect();
        let mut received = vec![0u8; expected.len()];
        timeout(Duration::from_secs(5), stream.read_exact(&mut received))
            .await
            .expect("read timeout")
            .expect("read coalesced header + payload");
        assert_eq!(received, expected);
        let _ = release_tx.send(());
        server.await.expect("server join");
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn tcp_fastopen_loopback_reality_vless_roundtrip_and_refused_port() {
        use super::{dial_reality_tls, open_vless_on_tls};
        use crate::tls::TlsStreamError;
        use crate::tls::server::{TlsServerConfig, handle_connection};
        use crate::tls::{MAX_RECORD_LEN, TLS_RECORD_HEADER_LEN};

        const SERVER_SECRET: [u8; 32] = [0x37; 32];
        const SHORT_ID_HEX: &str = "0123456789abcdef";
        const COVER_SNI: &str = "whatsapp.net";

        fn error_io_kind(error: &super::ClientError) -> Option<io::ErrorKind> {
            match error {
                super::ClientError::Io { source, .. } => Some(source.kind()),
                super::ClientError::Tls(TlsStreamError::Io(source)) => Some(source.kind()),
                _ => None,
            }
        }

        // Echo destination for the VLESS TCP roundtrip.
        let echo_listener = loopback_listener().await;
        let echo_addr = echo_listener.local_addr().expect("echo address");
        let echo_task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = echo_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buffer = [0u8; 4096];
                    loop {
                        match socket.read(&mut buffer).await {
                            Ok(0) | Err(_) => break,
                            Ok(count) => {
                                if socket.write_all(&buffer[..count]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        let public_key = crate::reality::auth::x25519_public_key(&SERVER_SECRET)
            .expect("test server public key");
        let server_config = Arc::new(
            TlsServerConfig::new(
                SERVER_SECRET,
                vec![SHORT_ID_HEX.to_string()],
                vec![COVER_SNI.to_string()],
                [0, 0, 0],
                [255, 255, 255],
                Some(Duration::from_secs(300)),
                NetLocation {
                    address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                    port: 1,
                },
                Duration::from_secs(5),
                TLS_RECORD_HEADER_LEN + MAX_RECORD_LEN,
                USER_ID,
            )
            .expect("loopback REALITY server config"),
        );
        let reality_listener = loopback_listener().await;
        let server_addr = reality_listener.local_addr().expect("listen address");
        // Best-effort listener TFO: kernels without support still exercise the
        // plain TCP fallback.
        let _ = beam_sys::socket::set_tcp_fastopen(reality_listener.as_raw_fd(), 256);
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((socket, _peer)) = reality_listener.accept().await else {
                    break;
                };
                let _ = beam_sys::socket::set_tcp_quickack(socket.as_raw_fd(), true);
                let config = Arc::clone(&server_config);
                tokio::spawn(async move {
                    let _ = handle_connection(socket, config).await;
                });
            }
        });

        let reality = RealityClientConfig::new(public_key, SHORT_ID_HEX, COVER_SNI)
            .expect("reality client config");
        let mut client = BeamClientConfig::new(server_addr, reality.clone(), USER_ID);
        client.handshake_timeout = Duration::from_secs(5);
        let destination = NetLocation {
            address: Address::Ipv4(Ipv4Addr::LOCALHOST),
            port: echo_addr.port(),
        };

        // Several dials exercise both first contact (no TFO cookie) and later
        // deferred-SYN connections once the kernel caches a cookie.
        for attempt in 0..3 {
            let start = tokio::time::Instant::now();
            let tls = timeout(Duration::from_secs(2), dial_reality_tls(&client))
                .await
                .unwrap_or_else(|_| panic!("dial {attempt} timed out"))
                .unwrap_or_else(|error| panic!("dial {attempt} failed: {error}"));
            let mut stream = timeout(
                Duration::from_secs(2),
                open_vless_on_tls(
                    tls,
                    &client,
                    Command::Tcp,
                    Addons::empty(),
                    Some(destination.clone()),
                ),
            )
            .await
            .unwrap_or_else(|_| panic!("VLESS open {attempt} timed out"))
            .unwrap_or_else(|error| panic!("VLESS open {attempt} failed: {error}"));
            let payload = format!("tfo-loopback-{attempt}").into_bytes();
            timeout(Duration::from_secs(2), stream.write_all(&payload))
                .await
                .unwrap_or_else(|_| panic!("roundtrip {attempt} write timed out"))
                .unwrap_or_else(|error| panic!("roundtrip {attempt} write failed: {error}"));
            let mut echoed = vec![0u8; payload.len()];
            timeout(Duration::from_secs(2), stream.read_exact(&mut echoed))
                .await
                .unwrap_or_else(|_| panic!("roundtrip {attempt} read timed out"))
                .unwrap_or_else(|error| panic!("roundtrip {attempt} read failed: {error}"));
            assert_eq!(echoed, payload, "roundtrip {attempt} must be byte-exact");
            let elapsed = start.elapsed();
            assert!(
                elapsed < Duration::from_secs(1),
                "TFO loopback roundtrip {attempt} took {elapsed:?}"
            );
            let _ = stream.shutdown().await;
        }

        // Closed loopback port: with a cached TFO cookie the SYN is deferred
        // until the ClientHello write, so refusal surfaces during the
        // handshake. It must fail promptly instead of hanging.
        let closed_listener = loopback_listener().await;
        let closed_addr = closed_listener.local_addr().expect("closed address");
        drop(closed_listener);
        let mut refused_client = BeamClientConfig::new(closed_addr, reality, USER_ID);
        refused_client.handshake_timeout = Duration::from_secs(5);
        let start = tokio::time::Instant::now();
        let result = timeout(Duration::from_secs(2), dial_reality_tls(&refused_client)).await;
        let elapsed = start.elapsed();
        match result {
            Err(_) => panic!("connection-refused TFO dial hung for {elapsed:?}"),
            Ok(Ok(_)) => panic!("connection-refused TFO dial must not succeed"),
            Ok(Err(error)) => assert_eq!(
                error_io_kind(&error),
                Some(io::ErrorKind::ConnectionRefused),
                "unexpected connection-refused error: {error:?}"
            ),
        }
        assert!(
            elapsed < Duration::from_secs(1),
            "connection-refused TFO dial took {elapsed:?}"
        );

        server_task.abort();
        echo_task.abort();
    }
}
