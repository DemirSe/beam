//! Main async TUN engine loop connecting [`TunDevice`], [`RoutePolicy`],
//! [`NetStack`], and the Beam v2 transport.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, Semaphore, mpsc, watch};
use tokio::time::timeout;
use tracing::{debug, info, warn};

use crate::device::TunDevice;
use crate::dns::{DnsConfig, DnsInterceptor};
use crate::packet::{
    IP_PROTO_TCP, IP_PROTO_UDP, IpPacketView, build_icmp_frag_needed, build_icmp_port_unreachable,
    build_icmpv6_packet_too_big, build_tcp_rst_for_packet, is_fragment, parse_ip,
    parse_ipv4_fragment, parse_ipv6_fragment, parse_tcp, parse_udp,
};
use crate::proxy_tcp::is_protected_push_port;
use crate::ratelimit::RateLimiter;
use crate::reassembly::{Reassembled, Reassembler};
use crate::router::{ExcludeIps, RouteDecision, RoutePolicy, TUN_V6_ADDR};
use crate::stack::{
    AcceptedTcpStream, InFlightCredit, NetStack, RelayBufPool, TrySendChunkError, TunTcpReader,
    TunTcpWriter, UploadChunk, release_credits,
};
use crate::stats::{DnsCounters, DnsSnapshot, DropCounters, DropSnapshot};
use crate::udp::UdpBridgeConfig;
use crate::v2_transport::{V2EngineConfig, V2Transport, V2UdpNatBridge};

const MAX_PACKET_BUF: usize = 65_536;
const TUN_TX_CHANNEL_CAP: usize = 512;
const RX_BATCH_MAX: usize = 128;
/// Pending UDP/DNS/ICMP replies drained per loop iteration before the engine
/// returns to `device.recv`. Match the inbound batch limit so a synchronous
/// reject flood cannot enqueue more replies than one drain removes.
const TUN_RX_DRAIN_MAX: usize = RX_BATCH_MAX;
const _: () = assert!(TUN_RX_DRAIN_MAX >= RX_BATCH_MAX);
const _: () = assert!(TUN_RX_DRAIN_MAX <= TUN_TX_CHANNEL_CAP);
const C2S_COALESCE_TARGET: usize = 64 * 1024;
// Android reads upstream replies in 64 KiB chunks (matching desktop) so
// Tokio wakes 4x less often per byte than the old 16 KiB chunk; the bounded
// 192 KiB per-flow reply queue caps the transient RSS cost.
#[cfg(target_os = "android")]
const S2C_READ_BUF_BYTES: usize = 64 * 1024;
#[cfg(not(target_os = "android"))]
const S2C_READ_BUF_BYTES: usize = 64 * 1024;
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
/// Upper bound on simultaneous upstream v2 handshakes so an outage or
/// burst of new flows cannot starve active relay tasks on small worker pools.
/// Sized so a cold browser page load (one dial per origin) fits in a single
/// round instead of queueing behind a 16-permit pool.
const MAX_CONCURRENT_DIALS: usize = 32;
/// Queue budget for excess dials, independent of the whole handshake timeout.
const DIAL_QUEUE_WAIT: Duration = Duration::from_secs(2);
/// Consecutive dial failures within [`FAILURE_STREAK_WINDOW`] that engage
/// outage fast-fail backoff (probing with exponential delay 1 s -> 5 s).
pub(crate) const OUTAGE_BACKOFF_STREAK: u64 = 5;
const OUTAGE_PROBE_INITIAL_MS: u64 = 1_000;
const OUTAGE_PROBE_MAX_MS: u64 = 5_000;
/// Gap after which a new dial failure starts a fresh streak instead of reviving
/// an ancient one, so one blip never keeps the link degraded for minutes.
pub const FAILURE_STREAK_WINDOW: Duration = Duration::from_secs(30);

/// At most 3 upstream dial-failure warnings per 10 s window.
static DIAL_FAILURE_LOG: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(3, Duration::from_secs(10)));
/// At most 3 relay I/O warnings per 10 s window.
static RELAY_IO_LOG: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(3, Duration::from_secs(10)));
/// At most 2 connection-limit RST warnings per 10 s window.
static TCP_LIMIT_LOG: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(2, Duration::from_secs(10)));
/// At most 2 transient TUN send warnings per 10 s window.
static TUN_SEND_LOG: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(2, Duration::from_secs(10)));
/// One fragmentation-needed reply per source and second; a sender needs very
/// few of them to learn the path MTU, and this is an amplification surface.
const ICMP_FRAG_SOURCE_WINDOW: Duration = Duration::from_secs(1);
/// Global cap on fragmentation-needed replies per second.
const ICMP_FRAG_GLOBAL_MAX: u32 = 32;
/// Bound on tracked sources, so spoofed source addresses cannot grow the table.
const ICMP_FRAG_MAX_SOURCES: usize = 256;

/// Bounds ICMP fragmentation-needed replies per source and globally.
#[derive(Debug)]
struct IcmpFragLimit {
    global: RateLimiter,
    per_source: HashMap<IpAddr, Instant>,
}

impl IcmpFragLimit {
    fn new() -> Self {
        Self {
            global: RateLimiter::new(ICMP_FRAG_GLOBAL_MAX, ICMP_FRAG_SOURCE_WINDOW),
            per_source: HashMap::new(),
        }
    }

    /// Returns `true` when one reply for `src` may be sent at `now`.
    ///
    /// The common case (a known source) does a single map lookup: a fresh
    /// entry returns early and a stale one is refreshed in place instead of a
    /// `get` followed by an `insert`.
    fn allow(&mut self, src: IpAddr, now: Instant) -> bool {
        if let Some(last) = self.per_source.get_mut(&src) {
            if now.saturating_duration_since(*last) < ICMP_FRAG_SOURCE_WINDOW {
                return false;
            }
            *last = now;
        } else {
            if self.per_source.len() >= ICMP_FRAG_MAX_SOURCES {
                self.per_source
                    .retain(|_, at| now.saturating_duration_since(*at) < ICMP_FRAG_SOURCE_WINDOW);
                if self.per_source.len() >= ICMP_FRAG_MAX_SOURCES {
                    return false;
                }
            }
            self.per_source.insert(src, now);
        }
        self.global.allow().is_some()
    }
}

/// Configuration for [`run_tun_engine`].
#[derive(Clone, Debug)]
pub struct TunEngineConfig {
    /// Beam v2 transport configuration and server candidates.
    pub transport: Arc<V2EngineConfig>,
    /// Packet routing policy (`reject_quic`, excluded server IP).
    pub route: RoutePolicy,
    /// Maximum concurrent proxied TCP connections.
    pub max_tcp_connections: usize,
    /// Optional idle timeout for the *reads* of the established TCP relay loops.
    ///
    /// `None` removes only the relay read cap, so 15-minute FCM/MTalk push
    /// sockets stay alive under `ProxyTcpStack::idle_timeout_ms` plus upstream
    /// keepalive/`TCP_USER_TIMEOUT`. Relay writes always keep a bounded
    /// deadline: `None` falls back to
    /// [`V2EngineConfig::idle_timeout`], so a peer that stops draining can
    /// never wedge a relay task. `Some(dur)` bounds reads and writes with
    /// `dur`, the classic per-direction cap, except that any TCP segment the
    /// stack processes for a flow (data, pure ACKs, keepalive probes) also
    /// refreshes the shared relay *read* clock, so a live but
    /// application-idle flow is not reaped while its local peer keeps
    /// signalling liveness. Segment refresh touches only the read clock:
    /// writes always keep absolute budgets (a per-step `dur` deadline plus
    /// the total write budget), and a flow whose segments keep arriving has
    /// no absolute read cap while that signalling continues.
    pub tcp_relay_idle_timeout: Option<Duration>,
    /// UDP NAT bridge configuration.
    pub udp: UdpBridgeConfig,
    /// Optional built-in DNS interceptor (tunneled DoH, UDP/53 and TCP/53 on
    /// the TUN DNS peer).
    pub dns: Option<DnsConfig>,
    /// Optional path-epoch counter incremented on a real physical
    /// network/gateway switch or wake-from-sleep: resets active TCP flows
    /// (`RST`), the v2 mux, and the local DNS cache.
    /// Server candidate updates use the separate candidate epoch of
    /// [`run_tun_engine_with_telemetry_and_candidate_epoch`] and reset
    /// nothing. Callers without that entry point keep `None` here for the
    /// candidate epoch and are unaffected.
    pub network_reset: Option<watch::Receiver<u64>>,
}

impl TunEngineConfig {
    /// Returns the configured v2 server candidates in dial order.
    pub fn server_candidates(&self) -> Vec<SocketAddr> {
        self.transport.server_candidates()
    }

    /// Returns deduplicated candidate IPs for route exclusion.
    pub fn server_candidate_ips(&self) -> Vec<IpAddr> {
        self.transport.server_candidate_ips()
    }
}

/// Stage of a failed upstream dial, used to tell a bare TCP connect failure
/// from a TLS handshake or upstream failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialFailureStage {
    /// TCP connect to the server failed or timed out.
    TcpConnect,
    /// TLS 1.3 and authentication handshake failed after TCP connected.
    TlsHandshake,
    /// Upstream request/response handling failed after the TLS session was up.
    Upstream,
}

impl DialFailureStage {
    /// Stable short name for logs and the status file.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TcpConnect => "tcp_connect",
            Self::TlsHandshake => "tls_handshake",
            Self::Upstream => "upstream",
        }
    }

    const fn code(self) -> u64 {
        match self {
            Self::TcpConnect => 1,
            Self::TlsHandshake => 2,
            Self::Upstream => 3,
        }
    }

    const fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::TcpConnect),
            2 => Some(Self::TlsHandshake),
            3 => Some(Self::Upstream),
            _ => None,
        }
    }
}

/// Coarse classification of the most recent dial failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialFailureKind {
    /// TCP connect or handshake deadline elapsed.
    Timeout,
    /// Connection refused by the server.
    Refused,
    /// Connection reset or aborted mid-handshake.
    Reset,
    /// Network or host unreachable.
    Unreachable,
    /// Address not available for the configured family.
    AddrNotAvailable,
    /// Any other error (TLS/protocol, permission, ...).
    Other,
}

impl DialFailureKind {
    /// Stable short name for logs and the status file.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Refused => "refused",
            Self::Reset => "reset",
            Self::Unreachable => "unreachable",
            Self::AddrNotAvailable => "addr_not_available",
            Self::Other => "other",
        }
    }

    fn from_io_error(err: &io::Error) -> Self {
        match err.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Self::Timeout,
            io::ErrorKind::ConnectionRefused => Self::Refused,
            io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted => Self::Reset,
            io::ErrorKind::NetworkUnreachable | io::ErrorKind::HostUnreachable => Self::Unreachable,
            io::ErrorKind::AddrNotAvailable => Self::AddrNotAvailable,
            _ => Self::Other,
        }
    }

    const fn code(self) -> u64 {
        match self {
            Self::Timeout => 1,
            Self::Refused => 2,
            Self::Reset => 3,
            Self::Unreachable => 4,
            Self::AddrNotAvailable => 5,
            Self::Other => 6,
        }
    }

    const fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Timeout),
            2 => Some(Self::Refused),
            3 => Some(Self::Reset),
            4 => Some(Self::Unreachable),
            5 => Some(Self::AddrNotAvailable),
            6 => Some(Self::Other),
            _ => None,
        }
    }
}

/// Last recorded dial failure (stage plus coarse error kind).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DialFailure {
    /// Failing handshake stage.
    pub stage: DialFailureStage,
    /// Coarse error classification.
    pub kind: DialFailureKind,
}

impl DialFailure {
    /// Classifies a plain I/O failure at a known stage (e.g. the DoH TLS
    /// handshake over an already-opened `beam` stream).
    pub(crate) fn from_io_error(err: &io::Error, stage: DialFailureStage) -> Self {
        Self {
            stage,
            kind: DialFailureKind::from_io_error(err),
        }
    }
}

/// Snapshot carried by the interactivity watch channel. `off_generation`
/// increases on every screen-off event, so a waiter that captured the
/// generation when it started still resolves after a transient
/// off-then-on flap that ends interactive again (and a plain bool watch
/// would have coalesced into the final `true`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InteractiveState {
    interactive: bool,
    off_generation: u64,
}

/// Lock-free tracker of recent tunnel dial liveness, dial failures, and packet
/// drop counters.
///
/// Updated on every upstream `dial_tcp` attempt so health monitors can observe
/// live tunnel liveness without extra probes, and can distinguish "the server
/// accepts TCP but authenticated dials fail" from a healthy tunnel.
#[derive(Debug)]
pub struct TunnelActivity {
    origin: Instant,
    /// Elapsed milliseconds since `origin` + 1 (`0` means no dial recorded yet).
    last_success_ms_plus_one: AtomicU64,
    /// Last recorded dial RTT in milliseconds.
    last_rtt_ms: AtomicU64,
    /// Total failed upstream dials since process start.
    dial_failures: AtomicU64,
    /// Consecutive failed dials since the last success.
    consecutive_failures: AtomicU64,
    /// Elapsed milliseconds since `origin` + 1 of the last failure (`0` = none).
    last_failure_ms_plus_one: AtomicU64,
    /// [`DialFailureStage::code`] of the last failure (`0` = none).
    last_failure_stage: AtomicU64,
    /// [`DialFailureKind::code`] of the last failure (`0` = none).
    last_failure_kind: AtomicU64,
    /// Number of currently active proxied TCP relay tasks.
    active_tcp_flows: AtomicU64,
    /// Number of currently active proxied UDP NAT sessions.
    active_udp_sessions: Arc<AtomicU64>,
    /// Total proxied TCP payload bytes written upstream (client -> server).
    bytes_tx: AtomicU64,
    /// Total proxied TCP payload bytes read from upstream (server -> client).
    bytes_rx: AtomicU64,
    /// Proxied TCP flows whose best-effort upstream half-close hit
    /// [`SHUTDOWN_TIMEOUT`] instead of finishing, so the final FIN may be lost.
    upstream_shutdown_timeouts: AtomicU64,
    /// Drop counters shared with the TUN engine, attached once at start.
    drops: OnceLock<Arc<DropCounters>>,
    /// Wakes a waiting health monitor when a dial succeeds or fails so it can
    /// transition out of `idle` or into `reconnecting` without waiting for the
    /// next periodic probe timer.
    activity_notify: Notify,
    /// Whether the device/UI is currently interactive (screen on). On mobile,
    /// `ACTION_SCREEN_OFF` flips this to `false` so v2 mux keepalive and
    /// background push behavior follow the device state.
    interactive: AtomicBool,
    /// Whether the host battery-saver mode is active (e.g. Android
    /// `PowerManager.isPowerSaveMode`). While active, speculative v2 warm
    /// reconnects are suppressed; user dials are unaffected. Unlike
    /// [`Self::interactive`], toggling this never bumps the screen-off
    /// generation.
    battery_saver: AtomicBool,
    /// Monotonic count of screen-off events. Bumped in
    /// [`Self::set_interactive`] and mirrored into every [`InteractiveState`]
    /// sent on `interactive_tx`, so a transient off-then-on flap still
    /// advances it.
    screen_off_generation: AtomicU64,
    /// Change notification mirroring [`Self::interactive`] so an in-flight
    /// warm reconnect can cancel promptly on screen-off. Updated with
    /// `send_replace` on every [`Self::set_interactive`] call, so it stays
    /// correct even while no receiver is subscribed.
    interactive_tx: watch::Sender<InteractiveState>,
    /// DNS interceptor whose idle keep-alive pools (DoH / local UDP)
    /// are cleared on screen-off, so idle outer TLS sockets do
    /// not sit in RAM overnight.
    screen_off_dns: ScreenOffDns,
    /// Relay buffer pool whose spare buffers screen-off drops, so retained
    /// relay capacity does not sit in RAM overnight.
    screen_off_relay_pool: ScreenOffRelayPool,
}

/// Weak handle to the DNS interceptor whose idle keep-alive pools
/// [`TunnelActivity::set_interactive`] clears on screen-off.
#[derive(Default)]
struct ScreenOffDns(Mutex<Option<Weak<DnsInterceptor>>>);

impl std::fmt::Debug for ScreenOffDns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let attached = match self.0.lock() {
            Ok(guard) => guard.is_some(),
            Err(poisoned) => poisoned.into_inner().is_some(),
        };
        f.debug_tuple("ScreenOffDns").field(&attached).finish()
    }
}

impl ScreenOffDns {
    fn attach(&self, dns: &Arc<DnsInterceptor>) {
        let downgraded = Arc::downgrade(dns);
        match self.0.lock() {
            Ok(mut guard) => *guard = Some(downgraded),
            Err(poisoned) => *poisoned.into_inner() = Some(downgraded),
        }
    }

    fn clear_pools(&self) {
        let weak = match self.0.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        if let Some(dns) = weak.and_then(|weak| weak.upgrade()) {
            dns.clear_keepalive_pools();
        }
    }
}

/// Weak handle to the stack relay buffer pool that
/// [`TunnelActivity::set_interactive`] clears on screen-off.
#[derive(Default)]
struct ScreenOffRelayPool(Mutex<Option<Weak<RelayBufPool>>>);

impl std::fmt::Debug for ScreenOffRelayPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let attached = match self.0.lock() {
            Ok(guard) => guard.is_some(),
            Err(poisoned) => poisoned.into_inner().is_some(),
        };
        f.debug_tuple("ScreenOffRelayPool")
            .field(&attached)
            .finish()
    }
}

impl ScreenOffRelayPool {
    fn attach(&self, pool: &Arc<RelayBufPool>) {
        let downgraded = Arc::downgrade(pool);
        match self.0.lock() {
            Ok(mut guard) => *guard = Some(downgraded),
            Err(poisoned) => *poisoned.into_inner() = Some(downgraded),
        }
    }

    fn clear(&self) {
        let weak = match self.0.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        if let Some(pool) = weak.and_then(|weak| weak.upgrade()) {
            pool.clear();
        }
    }
}

impl TunnelActivity {
    /// Creates an empty [`TunnelActivity`] tracker with no recorded dials.
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
            last_success_ms_plus_one: AtomicU64::new(0),
            last_rtt_ms: AtomicU64::new(0),
            dial_failures: AtomicU64::new(0),
            consecutive_failures: AtomicU64::new(0),
            last_failure_ms_plus_one: AtomicU64::new(0),
            last_failure_stage: AtomicU64::new(0),
            last_failure_kind: AtomicU64::new(0),
            active_tcp_flows: AtomicU64::new(0),
            active_udp_sessions: Arc::new(AtomicU64::new(0)),
            bytes_tx: AtomicU64::new(0),
            bytes_rx: AtomicU64::new(0),
            upstream_shutdown_timeouts: AtomicU64::new(0),
            drops: OnceLock::new(),
            activity_notify: Notify::new(),
            interactive: AtomicBool::new(true),
            battery_saver: AtomicBool::new(false),
            screen_off_generation: AtomicU64::new(0),
            interactive_tx: watch::channel(InteractiveState {
                interactive: true,
                off_generation: 0,
            })
            .0,
            screen_off_dns: ScreenOffDns::default(),
            screen_off_relay_pool: ScreenOffRelayPool::default(),
        }
    }

    /// Updates whether the host is interactive (e.g. Android screen on/off).
    ///
    /// Screen-off also clears the attached DNS interceptor's idle keep-alive
    /// pools and drops the attached relay buffer pool's spare buffers, so
    /// parked DNS and relay sockets are closed right away instead of holding
    /// idle FDs while nothing speculative is dialed.
    pub fn set_interactive(&self, interactive: bool) {
        self.interactive.store(interactive, Ordering::Release);
        let off_generation = if interactive {
            self.screen_off_generation.load(Ordering::Acquire)
        } else {
            // Bump before notifying/invalidating so a waiter woken by the
            // watch (or re-checking the atomic) always sees the advance.
            self.screen_off_generation
                .fetch_add(1, Ordering::AcqRel)
                .saturating_add(1)
        };
        let _ = self.interactive_tx.send_replace(InteractiveState {
            interactive,
            off_generation,
        });
        if !interactive {
            self.screen_off_dns.clear_pools();
            self.screen_off_relay_pool.clear();
        }
    }

    /// Attaches the DNS interceptor whose idle keep-alive pools screen-off
    /// must clear. Each attach replaces the previous interceptor.
    pub fn attach_dns_interceptor(&self, dns: &Arc<DnsInterceptor>) {
        self.screen_off_dns.attach(dns);
    }

    /// Attaches the stack relay buffer pool whose spare buffers screen-off
    /// must drop. Each attach replaces the previous pool.
    pub fn attach_relay_buf_pool(&self, pool: &Arc<RelayBufPool>) {
        self.screen_off_relay_pool.attach(pool);
    }

    /// Returns `true` when the host is interactive (default `true`).
    pub fn is_interactive(&self) -> bool {
        self.interactive.load(Ordering::Acquire)
    }

    /// Updates whether the host battery-saver mode is active. Only stores
    /// the flag: it never invalidates the pool and never touches
    /// interactive state or the screen-off generation, so parked warms
    /// stay usable and user dials are unaffected.
    pub fn set_battery_saver(&self, battery_saver: bool) {
        self.battery_saver.store(battery_saver, Ordering::Release);
    }

    /// Returns `true` when battery-saver mode is active (default `false`).
    pub fn is_battery_saver(&self) -> bool {
        self.battery_saver.load(Ordering::Acquire)
    }

    /// Subscribes to interactivity changes for tasks that must cancel promptly
    /// when the host stops being interactive (screen-off).
    pub(crate) fn subscribe_interactive(&self) -> watch::Receiver<InteractiveState> {
        self.interactive_tx.subscribe()
    }

    /// Monotonic count of screen-off events so far. A task that captures
    /// this at spawn cancels if it has advanced, even when the host is
    /// interactive again by the time it re-checks.
    pub(crate) fn screen_off_generation(&self) -> u64 {
        self.screen_off_generation.load(Ordering::Acquire)
    }

    /// Returns a future that resolves when a dial success or failure is recorded.
    pub fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.activity_notify.notified()
    }

    /// Records a successful upstream tunnel dial with its observed RTT in ms.
    pub fn record_dial_success(&self, rtt_ms: u64) {
        let elapsed_ms = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX - 1);
        self.last_rtt_ms.store(rtt_ms, Ordering::Relaxed);
        self.consecutive_failures.store(0, Ordering::Relaxed);
        self.last_success_ms_plus_one
            .store(elapsed_ms.saturating_add(1), Ordering::Release);
        self.activity_notify.notify_one();
    }

    /// Forgets the last successful dial so a pre-reset success cannot be read
    /// as a fresh signal after a network change.
    pub fn clear_dial_success(&self) {
        self.last_success_ms_plus_one.store(0, Ordering::Release);
    }

    /// Records a failed upstream tunnel dial and its failing stage.
    pub fn record_dial_failure(&self, failure: DialFailure) {
        let elapsed_ms = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX - 1);
        let previous = self.last_failure_ms_plus_one.load(Ordering::Relaxed);
        self.dial_failures.fetch_add(1, Ordering::Relaxed);
        // A failure long after the previous one starts a fresh streak instead of
        // adding to an ancient one, so a brief blip never stays "degraded".
        if failure_streak_is_stale(previous, elapsed_ms, FAILURE_STREAK_WINDOW) {
            self.consecutive_failures.store(1, Ordering::Relaxed);
        } else {
            self.consecutive_failures.fetch_add(1, Ordering::Relaxed);
        }
        self.last_failure_stage
            .store(failure.stage.code(), Ordering::Relaxed);
        self.last_failure_kind
            .store(failure.kind.code(), Ordering::Relaxed);
        self.last_failure_ms_plus_one
            .store(elapsed_ms.saturating_add(1), Ordering::Release);
        self.activity_notify.notify_one();
    }

    /// Returns the most recently recorded dial RTT in ms if a dial succeeded
    /// within `max_age`, or `None` otherwise.
    pub fn recent_rtt(&self, max_age: Duration) -> Option<u64> {
        let recorded = self.last_success_ms_plus_one.load(Ordering::Acquire);
        if recorded == 0 {
            return None;
        }
        let recorded_ms = recorded - 1;
        let now_ms = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        let age_ms = now_ms.saturating_sub(recorded_ms);
        let max_age_ms = u64::try_from(max_age.as_millis()).unwrap_or(u64::MAX);
        if age_ms <= max_age_ms {
            Some(self.last_rtt_ms.load(Ordering::Relaxed))
        } else {
            None
        }
    }

    /// Total failed upstream dials since process start.
    pub fn dial_failure_count(&self) -> u64 {
        self.dial_failures.load(Ordering::Relaxed)
    }

    /// Consecutive failed upstream dials since the last success.
    pub fn consecutive_failure_count(&self) -> u64 {
        self.consecutive_failures.load(Ordering::Relaxed)
    }

    /// Clears the consecutive failure streak explicitly.
    ///
    /// A network reset deliberately does NOT call this: the reset handler
    /// clears only the [`DialGate`] outage backoff, so the first fresh dial
    /// proceeds immediately as a probe while a pre-reset degraded streak stays
    /// visible until that fresh dial succeeds ([`Self::record_dial_success`]).
    pub fn reset_failure_streak(&self) {
        self.consecutive_failures.store(0, Ordering::Relaxed);
    }

    /// Number of currently active proxied TCP relay flows.
    pub fn active_tcp_flows(&self) -> u64 {
        self.active_tcp_flows.load(Ordering::Relaxed)
    }

    /// Number of currently active proxied UDP NAT sessions.
    pub fn active_udp_sessions(&self) -> u64 {
        self.active_udp_sessions.load(Ordering::Relaxed)
    }

    pub(crate) fn udp_session_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.active_udp_sessions)
    }

    /// Total proxied TCP payload bytes sent upstream (client -> server).
    pub fn bytes_tx(&self) -> u64 {
        self.bytes_tx.load(Ordering::Relaxed)
    }

    /// Total proxied TCP payload bytes received from upstream (server -> client).
    pub fn bytes_rx(&self) -> u64 {
        self.bytes_rx.load(Ordering::Relaxed)
    }

    /// Adds `n` upstream-sent payload bytes.
    pub fn record_bytes_tx(&self, n: u64) {
        self.bytes_tx.fetch_add(n, Ordering::Relaxed);
    }

    /// Adds `n` upstream-received payload bytes.
    pub fn record_bytes_rx(&self, n: u64) {
        self.bytes_rx.fetch_add(n, Ordering::Relaxed);
    }

    /// Number of upstream half-closes that timed out instead of completing.
    pub fn upstream_shutdown_timeout_count(&self) -> u64 {
        self.upstream_shutdown_timeouts.load(Ordering::Relaxed)
    }

    /// Records one upstream half-close that exceeded [`SHUTDOWN_TIMEOUT`].
    pub fn record_upstream_shutdown_timeout(&self) {
        self.upstream_shutdown_timeouts
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the active TCP flow counter; returns an RAII guard that
    /// decrements it when the relay task finishes or is cancelled.
    fn enter_tcp_flow(self: &Arc<Self>) -> ActiveTcpFlowGuard {
        self.active_tcp_flows.fetch_add(1, Ordering::Relaxed);
        ActiveTcpFlowGuard {
            activity: Arc::clone(self),
        }
    }

    /// Returns the most recent [`DialFailure`] regardless of age, or `None`
    /// when no dial ever failed.
    pub fn last_failure(&self) -> Option<DialFailure> {
        // Load the timestamp first with `Acquire`: the writer publishes stage
        // and kind before its `Release` store, so a fresh timestamp is never
        // paired with a stale stage or kind.
        if self.last_failure_ms_plus_one.load(Ordering::Acquire) == 0 {
            return None;
        }
        let stage = DialFailureStage::from_code(self.last_failure_stage.load(Ordering::Relaxed))?;
        let kind = DialFailureKind::from_code(self.last_failure_kind.load(Ordering::Relaxed))?;
        Some(DialFailure { stage, kind })
    }

    /// Returns the most recent [`DialFailure`] if it happened within `max_age`.
    pub fn recent_failure(&self, max_age: Duration) -> Option<DialFailure> {
        // One `Acquire` load of the timestamp: the writer publishes stage and
        // kind before its `Release` store, so a fresh timestamp is never
        // paired with a stale stage or kind. Stage/kind follow with `Relaxed`
        // loads under that `Acquire`, with no second timestamp load.
        let recorded = self.last_failure_ms_plus_one.load(Ordering::Acquire);
        if recorded == 0 {
            return None;
        }
        let stage = DialFailureStage::from_code(self.last_failure_stage.load(Ordering::Relaxed))?;
        let kind = DialFailureKind::from_code(self.last_failure_kind.load(Ordering::Relaxed))?;
        let failure = DialFailure { stage, kind };
        let now_ms = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        let age_ms = now_ms.saturating_sub(recorded - 1);
        let max_age_ms = u64::try_from(max_age.as_millis()).unwrap_or(u64::MAX);
        (age_ms <= max_age_ms).then_some(failure)
    }

    /// Returns how long ago the last dial succeeded, or `None` when no dial
    /// ever succeeded.
    pub fn last_success_age(&self) -> Option<Duration> {
        let recorded = self.last_success_ms_plus_one.load(Ordering::Acquire);
        if recorded == 0 {
            return None;
        }
        Some(
            self.origin
                .elapsed()
                .saturating_sub(Duration::from_millis(recorded - 1)),
        )
    }

    /// Returns the consecutive failure streak when the last failure is no older
    /// than `max_age`, or `0` when the tunnel recovered or the streak is stale.
    ///
    /// A non-zero result means authenticated dials are failing, so a bare TCP
    /// connect probe must not report the link as healthy.
    pub fn recent_failure_streak(&self, max_age: Duration) -> u64 {
        if self.recent_failure(max_age).is_none() {
            return 0;
        }
        self.consecutive_failure_count()
    }

    /// Attaches the engine drop counters so diagnostics can read them later.
    pub fn attach_drop_counters(&self, counters: Arc<DropCounters>) {
        let _ = self.drops.set(counters);
    }

    /// Returns a drop-counter snapshot, or an all-zero snapshot when the engine
    /// has not attached its counters yet.
    pub fn drop_snapshot(&self) -> DropSnapshot {
        self.drops
            .get()
            .map(|counters| counters.snapshot())
            .unwrap_or_default()
    }
}

impl Default for TunnelActivity {
    fn default() -> Self {
        Self::new()
    }
}

/// Errors returned by [`run_tun_engine`].
#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    /// Underlying TUN device I/O error.
    #[error("TUN device I/O error: {0}")]
    Device(#[from] io::Error),
}

/// Runs the TUN packet engine until `shutdown` becomes `true` or the TUN device
/// returns an error/EOF.
pub async fn run_tun_engine<D, S>(
    device: D,
    stack: S,
    config: TunEngineConfig,
    shutdown: watch::Receiver<bool>,
) -> Result<(), EngineError>
where
    D: TunDevice,
    S: NetStack,
{
    run_tun_engine_with_activity(device, stack, config, shutdown, None).await
}

/// Runs the TUN packet engine with an optional [`TunnelActivity`] tracker that
/// records upstream dial RTTs on every successful v2 connect.
///
/// `activity: None` disables every warm-reconnect activity gate (interactive /
/// screen-off and the outage failure streak). Production callers pass a
/// tracker; `None` is for tests and benches.
pub async fn run_tun_engine_with_activity<D, S>(
    device: D,
    stack: S,
    config: TunEngineConfig,
    shutdown: watch::Receiver<bool>,
    activity: Option<Arc<TunnelActivity>>,
) -> Result<(), EngineError>
where
    D: TunDevice,
    S: NetStack,
{
    let drops = Arc::new(DropCounters::default());
    run_engine_inner(device, stack, config, shutdown, activity, drops, None, None).await
}

/// Pure-Rust live health handle for Android UI and notification polling.
///
/// Clone the handle before [`run_tun_engine_with_telemetry`] and call
/// [`EngineTelemetry::snapshot`] from any thread. It reads the same lock-free
/// counters the engine updates, so polling never touches the Linux
/// `/run/beam-client/status` file.
#[derive(Clone, Debug)]
pub struct EngineTelemetry {
    /// Upstream dial liveness tracker shared with the engine relay tasks.
    pub activity: Arc<TunnelActivity>,
    /// Packet drop counters shared with the engine, stack, and UDP bridge.
    pub drops: Arc<DropCounters>,
    /// DNS outcome counters shared with the DNS interceptor when the engine
    /// runs with DNS enabled. Build the handle with
    /// [`EngineTelemetry::with_dns`] so the snapshot carries DNS health.
    pub dns: Option<Arc<DnsCounters>>,
}

impl EngineTelemetry {
    /// Creates a telemetry handle without DNS counters.
    pub fn new() -> Self {
        Self {
            activity: Arc::new(TunnelActivity::new()),
            drops: Arc::new(DropCounters::default()),
            dns: None,
        }
    }

    /// Creates a telemetry handle with DNS counters attached.
    pub fn with_dns() -> Self {
        Self {
            activity: Arc::new(TunnelActivity::new()),
            drops: Arc::new(DropCounters::default()),
            dns: Some(Arc::new(DnsCounters::default())),
        }
    }

    /// Takes a point-in-time health snapshot for UI display.
    pub fn snapshot(&self) -> TelemetrySnapshot {
        TelemetrySnapshot {
            drops: self.drops.snapshot(),
            dns: self.dns.as_ref().map(|counters| counters.snapshot()),
            last_dial_success_age: self.activity.last_success_age(),
            consecutive_dial_failures: self.activity.consecutive_failure_count(),
            last_dial_failure: self.activity.last_failure(),
            upstream_shutdown_timeouts: self.activity.upstream_shutdown_timeout_count(),
        }
    }
}

impl Default for EngineTelemetry {
    fn default() -> Self {
        Self::new()
    }
}

/// Point-in-time tunnel health for Android UI and notification display.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TelemetrySnapshot {
    /// Packet drop counters.
    pub drops: DropSnapshot,
    /// DNS outcome counters, present whenever the handle was built with
    /// [`EngineTelemetry::with_dns`]. The counters stay at zero when the engine
    /// ran with `dns: None`.
    pub dns: Option<DnsSnapshot>,
    /// Age of the last successful upstream dial, if any dial succeeded.
    pub last_dial_success_age: Option<Duration>,
    /// Consecutive failed upstream dials since the last success.
    pub consecutive_dial_failures: u64,
    /// Most recent dial failure, if any dial ever failed.
    pub last_dial_failure: Option<DialFailure>,
    /// Upstream half-closes that hit [`SHUTDOWN_TIMEOUT`] and were abandoned.
    /// A rising value means the peer stopped reading, so the final FIN may be
    /// lost; it is internal telemetry and never enters the client status file.
    pub upstream_shutdown_timeouts: u64,
}

/// Runs the TUN packet engine with a shared [`EngineTelemetry`] handle.
///
/// Behaves exactly like [`run_tun_engine_with_activity`] with the handle's
/// activity tracker attached, and additionally shares the handle's drop and
/// DNS counters with the engine instead of allocating fresh ones, so
/// [`EngineTelemetry::snapshot`] observes live values while the engine runs.
pub async fn run_tun_engine_with_telemetry<D, S>(
    device: D,
    stack: S,
    config: TunEngineConfig,
    shutdown: watch::Receiver<bool>,
    telemetry: EngineTelemetry,
) -> Result<(), EngineError>
where
    D: TunDevice,
    S: NetStack,
{
    run_tun_engine_with_telemetry_and_candidate_epoch(
        device, stack, config, shutdown, telemetry, None,
    )
    .await
}

/// Runs the TUN packet engine with telemetry and a candidate epoch.
///
/// `candidate_change` bumps when only the server dial candidates changed
/// (post-handover re-resolution): the engine swaps `route.exclude_ips` to
/// the current candidates for future dials and resets nothing (no flow
/// RST, no DNS/mux reset, no warm refill). `config.network_reset`
/// remains the path epoch and keeps its full reset semantics. Desktop
/// callers keep using [`run_tun_engine_with_telemetry`] with `None` here.
pub async fn run_tun_engine_with_telemetry_and_candidate_epoch<D, S>(
    device: D,
    stack: S,
    config: TunEngineConfig,
    shutdown: watch::Receiver<bool>,
    telemetry: EngineTelemetry,
    candidate_change: Option<watch::Receiver<u64>>,
) -> Result<(), EngineError>
where
    D: TunDevice,
    S: NetStack,
{
    run_engine_inner(
        device,
        stack,
        config,
        shutdown,
        Some(Arc::clone(&telemetry.activity)),
        Arc::clone(&telemetry.drops),
        telemetry.dns.clone(),
        candidate_change,
    )
    .await
}

/// Builds the engine DNS interceptor, sharing `dns_counters` when attached.
fn new_engine_dns_interceptor(
    transport: V2Transport,
    dns_config: &DnsConfig,
    tun_tx: &mpsc::Sender<Vec<u8>>,
    dns_counters: Option<&Arc<DnsCounters>>,
) -> DnsInterceptor {
    match dns_counters {
        Some(counters) => DnsInterceptor::with_counters(
            transport,
            dns_config.clone(),
            tun_tx.clone(),
            Arc::clone(counters),
        ),
        None => DnsInterceptor::new(transport, dns_config.clone(), tun_tx.clone()),
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_engine_inner<D, S>(
    mut device: D,
    mut stack: S,
    mut config: TunEngineConfig,
    mut shutdown: watch::Receiver<bool>,
    activity: Option<Arc<TunnelActivity>>,
    drops: Arc<DropCounters>,
    dns_counters: Option<Arc<DnsCounters>>,
    mut candidate_change: Option<watch::Receiver<u64>>,
) -> Result<(), EngineError>
where
    D: TunDevice,
    S: NetStack,
{
    let start = Instant::now();
    if dns_counters.is_some() && config.dns.is_none() {
        debug!(
            "telemetry DNS counters are attached but the engine runs without DNS; the UI DNS section stays at zero",
        );
    }
    let stack_waker = stack.waker();
    // Only built when relay reads carry an idle cap: with `None` there is no
    // clock to refresh and the engine loop must not pay a lookup per segment.
    let relay_activity_registry = config
        .tcp_relay_idle_timeout
        .map(|_| Arc::new(RelayActivityRegistry::new()));
    // Engine-loop-local flow->clock cache: segment touches hit the registry
    // lock at most once per flow per `RELAY_TOUCH_CACHE_TTL` instead of once
    // per segment (see `RelayActivityTouchCache`).
    let mut relay_touch_cache = RelayActivityTouchCache::default();
    let tcp_permits = Arc::new(Semaphore::new(config.max_tcp_connections.max(1)));
    let dial_gate = Arc::new(DialGate::new(
        dial_concurrency(config.max_tcp_connections),
        start,
    ));
    let v2_transport = Arc::new(V2Transport::new_with_gate(
        Arc::clone(&config.transport),
        activity.clone(),
        Arc::clone(&drops),
        Some(Arc::clone(&dial_gate)),
    ));
    let warm_gate = Arc::new(WarmBurstGate::new(start));
    let (tun_tx, mut tun_rx) = mpsc::channel::<Vec<u8>>(TUN_TX_CHANNEL_CAP);
    stack.set_drop_counters(Arc::clone(&drops));
    if let Some(tracker) = activity.as_ref() {
        tracker.attach_drop_counters(Arc::clone(&drops));
        if let Some(relay_pool) = stack.relay_buf_pool() {
            tracker.attach_relay_buf_pool(&relay_pool);
        }
    }
    let mut udp_bridge = V2UdpNatBridge::new(
        v2_transport.as_ref().clone(),
        config.udp,
        tun_tx.clone(),
        Arc::clone(&stack_waker),
        Arc::clone(&drops),
        activity
            .as_ref()
            .map(|tracker| tracker.udp_session_counter()),
    );
    let dns_interceptor = config.dns.as_ref().map(|dns_cfg| {
        let interceptor = new_engine_dns_interceptor(
            v2_transport.as_ref().clone(),
            dns_cfg,
            &tun_tx,
            dns_counters.as_ref(),
        );
        Arc::new(interceptor.with_reply_pool(udp_bridge.reply_pool()))
    });
    if let (Some(tracker), Some(dns)) = (activity.as_ref(), dns_interceptor.as_ref()) {
        tracker.attach_dns_interceptor(dns);
    }
    let tun_dns_peer = config.dns.as_ref().and_then(|dns| dns.tun_dns_peer);
    let mut network_reset = config.network_reset.clone();
    // The server candidate IPs currently excluded from tunneling; a handover
    // swaps the whole set so every new endpoint stays out of the tunnel.
    let mut active_server_ips = v2_transport.server_candidate_ips();

    let mut recv_buf = vec![0u8; device.mtu().clamp(2048, MAX_PACKET_BUF)];
    // Largest inner IP packet this tunnel accepts unfragmented; reported as the
    // path MTU when a sender fragments at the TUN interface instead.
    let tun_mtu = u16::try_from(device.mtu()).unwrap_or(u16::MAX);
    let mut icmp_frag = IcmpFragLimit::new();
    let mut fragments = Reassembler::default();
    let mut tx_batch: Vec<Vec<u8>> = Vec::with_capacity(64);
    let mut accepted: Vec<AcceptedTcpStream> = Vec::with_capacity(16);
    let mut next_udp_sweep_at: Option<Instant> = None;
    // One pinned timer for the whole engine loop: resetting it is much cheaper
    // than registering and dropping a fresh `sleep` on every iteration.
    let mut timer_deadline: Option<Instant> = None;
    let mut timer_sleep = std::pin::pin!(tokio::time::sleep_until(tokio::time::Instant::now()));
    // Screen-off pool trim: the relay pool clears synchronously in
    // `set_interactive`; the stack-owned TX packet pool clears here on the
    // engine loop (its only `&mut` owner) when the screen-off generation
    // advances. The watch receiver wakes this loop promptly on screen-off;
    // no timer is armed for it.
    // Snapshot the generation BEFORE subscribing: a screen-off landing
    // between subscribe and snapshot would otherwise be captured as the
    // baseline and its TX-pool trim missed. Snapshot first means any
    // screen-off after this point advances the generation past the
    // baseline and the loop trims on its next pass.
    let mut last_screen_off_gen = activity
        .as_ref()
        .map_or(0, |tracker| tracker.screen_off_generation());
    let mut interactive_rx = activity
        .as_ref()
        .map(|tracker| tracker.subscribe_interactive());
    if let Some(tracker) = activity.as_ref() {
        v2_transport.set_interactive(tracker.is_interactive());
    }
    // One-shot idle spare-pool reclaim state (see `IdlePoolReclaim`):
    // desktop never goes screen-off, so this is the only path that drops
    // burst-peak spare TX/relay capacity after a burst. The engine loop
    // drives the deadline through `next_timer_ms`; the stack arms no
    // timer of its own.
    let mut idle_pool_reclaim = IdlePoolReclaim::new();
    let mut last_idle_reclaim_check_ms: u64 = 0;

    info!(
        mtu = device.mtu(),
        max_tcp = config.max_tcp_connections,
        max_udp = config.udp.max_sessions,
        reject_quic = config.route.reject_quic,
        "beam-tun engine started"
    );

    loop {
        if *shutdown.borrow() {
            break;
        }

        let now = Instant::now();
        let now_ms = now.saturating_duration_since(start).as_millis() as i64;
        if let Some(tracker) = activity.as_ref() {
            let generation = tracker.screen_off_generation();
            if generation != last_screen_off_gen {
                last_screen_off_gen = generation;
                stack.clear_spare_pools();
            }
        }
        udp_bridge.poll_connect();
        stack.poll(now_ms, &mut tx_batch, &mut accepted);

        // Drain interactive UDP/DNS/ICMP reply packets before bulk TCP segments
        // so voice/gaming/DNS traffic does not wait behind a full download burst,
        // bounded so a sustained reply stream cannot postpone TUN reads.
        drain_reply_queue(&mut device, &mut tun_rx, &drops, &udp_bridge).await?;

        let did_tx_await = !tx_batch.is_empty();
        if did_tx_await {
            send_tun_batch(&mut device, &tx_batch, &drops).await?;
            for pkt in tx_batch.drain(..) {
                stack.recycle_tx_buf(pkt);
            }
        }

        for conn in accepted.drain(..) {
            if is_tun_dns_tcp_target(conn.dst, tun_dns_peer)
                && let Some(dns) = dns_interceptor.clone()
            {
                spawn_dns_tcp_stream(
                    conn,
                    dns,
                    Arc::clone(&tcp_permits),
                    network_reset.clone(),
                    shutdown.clone(),
                );
                continue;
            }
            spawn_tcp_relay(
                conn,
                Arc::clone(&tcp_permits),
                Arc::clone(&dial_gate),
                network_reset.clone(),
                activity.clone(),
                Arc::clone(&drops),
                config.tcp_relay_idle_timeout,
                relay_activity_registry.clone(),
                Arc::clone(&v2_transport),
                shutdown.clone(),
            );
        }

        let after_poll = Instant::now();
        // One-shot idle spare-pool reclaim: observe this iteration's
        // quiet state (no TCP flow active within the reclaim window,
        // spare pools non-empty) and, at the 60 s deadline, drop the
        // spare pools exactly once for this idle epoch. Always check when
        // no timer is armed so the loop can never sleep forever without
        // arming the reclaim epoch.
        let elapsed_ms = u64::try_from(after_poll.saturating_duration_since(start).as_millis())
            .unwrap_or(u64::MAX);
        if idle_pool_reclaim.idle_since_ms.is_some()
            || !did_tx_await
            || elapsed_ms.saturating_sub(last_idle_reclaim_check_ms) >= 1_000
        {
            last_idle_reclaim_check_ms = elapsed_ms;
            let blocking_flows = idle_reclaim_blocking_flows(&stack, elapsed_ms);
            let has_spare_buffers = blocking_flows == 0
                && idle_reclaim_has_spare_buffers(&stack, &udp_bridge, dns_interceptor.as_deref());
            if idle_pool_reclaim.observe(elapsed_ms, blocking_flows, has_spare_buffers) {
                clear_idle_spare_pools(&mut stack, &udp_bridge, dns_interceptor.as_deref());
                // Trim here, at the one-shot reclaim site only, so the
                // screen-off and network-reset clears above stay free of
                // trim latency.
                let trimmed = beam_sys::trim_allocator_heap();
                debug!(trimmed, "reclaimed idle spare pools");
            }
        }
        let idle_reclaim_delay = idle_pool_reclaim.next_delay_ms(elapsed_ms);
        let tcp_delay = stack.poll_delay_ms(elapsed_ms as i64);
        // Sweep due NAT entries before the biased select: a continuously ready
        // device branch would otherwise starve the timer branch below it.
        let (swept, udp_delay_ms) = udp_bridge.sweep_if_due();
        let udp_delay =
            update_udp_sweep_after_scan(&mut next_udp_sweep_at, swept, udp_delay_ms, after_poll);
        let reassembly_delay = fragments.next_deadline().map(|deadline| {
            u64::try_from(deadline.saturating_duration_since(after_poll).as_millis())
                .unwrap_or(u64::MAX)
        });
        let next_timer_ms = [tcp_delay, udp_delay, reassembly_delay, idle_reclaim_delay]
            .into_iter()
            .flatten()
            .min()
            .map(|delay_ms| delay_ms.max(1));

        if timer_deadline.is_some_and(|deadline| deadline <= after_poll) {
            timer_deadline = None;
        }
        if let Some(deadline) = rearm_deadline(timer_deadline, after_poll, next_timer_ms) {
            timer_sleep
                .as_mut()
                .reset(tokio::time::Instant::from_std(deadline));
            timer_deadline = Some(deadline);
        }

        tokio::select! {
            biased;
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            Ok(()) = async {
                match network_reset.as_mut() {
                    Some(rx) => rx.changed().await,
                    None => std::future::pending().await,
                }
            } => {
                let generation = network_reset.as_ref().map(|rx| *rx.borrow()).unwrap_or(0);
                let candidates = v2_transport.config().server_candidates();
                sync_server_candidate_excludes(
                    &mut config.route.exclude_ips,
                    &mut active_server_ips,
                    &candidates,
                );
                info!(generation, "network transition detected; resetting TCP flows, v2 mux, and local DNS cache");
                stack.reset_all(&mut tx_batch);
                let reset_total = tx_batch.len();
                let mut reset_attempted = 0usize;
                for pkt in tx_batch.drain(..) {
                    reset_attempted += 1;
                    let stalled = send_tun_packet(&mut device, &pkt, &drops).await?;
                    stack.recycle_tx_buf(pkt);
                    if stalled {
                        // Stalled device: drop the rest of this reset flush
                        // instead of re-waiting one TX budget per packet.
                        // `send_tun_packet` already counted the failed packet;
                        // count the undrained remainder exactly like
                        // `send_tun_batch` does for a TimedOut batch, then
                        // breaking drops it via the drain iterator without
                        // double-counting the attempted packets.
                        let remaining = reset_total.saturating_sub(reset_attempted);
                        if remaining > 0 {
                            drops.tun_tx_full.add(remaining as u64);
                        }
                        break;
                    }
                }
                udp_bridge.reset();
                dial_gate.record_success();
                // Deliberately do NOT reset the consecutive dial-failure
                // streak here: clearing the outage backoff above (and
                // invalidating the pool) lets the first fresh dial proceed
                // immediately as a probe, but a tunnel that was degraded
                // before the reset must stay degraded until that fresh
                // dial succeeds. Pooled successes cannot clear it (the
                // pool was just invalidated anyway); only
                // `record_dial_success` on a fresh handshake does.
                if let Some(dns) = dns_interceptor.as_ref() {
                    dns.on_network_change();
                }
                v2_transport.reset().await;
                maybe_spawn_v2_warm_on_network_change(
                    Arc::clone(&v2_transport),
                    Arc::clone(&dial_gate),
                    Arc::clone(&warm_gate),
                    activity.clone(),
                    network_reset.clone(),
                    shutdown.clone(),
                );
            }
            Ok(()) = async {
                match candidate_change.as_mut() {
                    Some(rx) => rx.changed().await,
                    None => std::future::pending().await,
                }
            } => {
                // Candidate-only update (post-handover server
                // re-resolution): swap the dial candidates and
                // `exclude_ips` for future dials. No flow reset, no
                // DNS/mux reset, and no warm refill: active
                // flows and the DNS cache stay untouched.
                let candidates = v2_transport.config().server_candidates();
                sync_server_candidate_excludes(
                    &mut config.route.exclude_ips,
                    &mut active_server_ips,
                    &candidates,
                );
            }
            read_res = device.recv(&mut recv_buf) => {
                let mut n = read_res?;
                for batch_idx in 0..RX_BATCH_MAX {
                    if n > 0 {
                        // A fragmented inner IPv4 datagram is buffered until every
                        // fragment is present; the completed packet then takes the
                        // same path as an unfragmented one.
                        let mut completed = None;
                        let mut raw = &recv_buf[..n];
                        let mut parsed = parse_ip(raw);
                        let mut quiet = false;
                        let mut quote = None;
                        if parsed.is_none() && is_fragment(raw) {
                            match fragments.push(raw, Instant::now(), &drops) {
                                Reassembled::Complete(pkt) => completed = Some(pkt),
                                Reassembled::Incomplete => quiet = true,
                                Reassembled::Rejected(stored) => {
                                    quiet = true;
                                    quote = stored;
                                }
                                Reassembled::Fallback => {}
                            }
                        }
                        if let Some(pkt) = completed.as_deref() {
                            raw = pkt;
                            parsed = parse_ip(raw);
                        }
                        if let Some(ip) = parsed {
                            let decision = if is_tun_dns_tcp_packet(&ip, tun_dns_peer) {
                                // The peer is a private address, so the normal
                                // private-drop policy would blackhole the
                                // stub's TCP retry before the stack sees it.
                                RouteDecision::ProxyTcp
                            } else if is_tun_dns_dot_packet(&ip, tun_dns_peer) {
                                // DoT to the configured TUN DNS peer: RST at
                                // once so the Private DNS probe fails over
                                // instead of stalling on the private drop.
                                // The default peer address is also rejected
                                // inside `RoutePolicy::classify`.
                                RouteDecision::RejectTcpRst
                            } else {
                                config.route.classify(&ip)
                            };
                            match decision {
                                RouteDecision::ProxyTcp => {
                                    // The relay clock only sees data moving
                                    // through the relay; a segment the stack
                                    // is about to process (pure ACK, keepalive
                                    // probe, ...) still proves this flow's
                                    // local peer is alive, so it refreshes
                                    // the clock — but only when the stack
                                    // actually queued the segment. A segment
                                    // discarded on receive-queue overflow
                                    // never reaches the stack and must not
                                    // extend the flow.
                                    if stack.push_ip_tcp(ip.raw)
                                        && let Some(registry) =
                                            relay_activity_registry.as_ref()
                                    {
                                        relay_touch_cache.touch_segment(registry, &ip, now);
                                    }
                                }
                                RouteDecision::ProxyUdp => {
                                    if let Some(udp) = parse_udp(ip.payload) {
                                        let src = SocketAddr::new(ip.src_ip, udp.src_port);
                                        let dst = SocketAddr::new(ip.dst_ip, udp.dst_port);
                                        udp_bridge.handle_datagram(src, dst, udp.payload);
                                    } else {
                                        drops.ip_parse.incr();
                                    }
                                }
                                RouteDecision::InterceptDns => {
                                    if let Some(udp) = parse_udp(ip.payload) {
                                        let src = SocketAddr::new(ip.src_ip, udp.src_port);
                                        let dst = SocketAddr::new(ip.dst_ip, udp.dst_port);
                                        if let Some(dns) = dns_interceptor.as_ref() {
                                            dns.handle_query(src, dst, udp.payload);
                                        } else if ip.dst_ip.is_ipv4()
                                            && !beam_core::address::is_private_egress_ip(
                                                ip.dst_ip,
                                            )
                                        {
                                            udp_bridge.handle_datagram(src, dst, udp.payload);
                                        } else {
                                            drops.ip_parse.incr();
                                        }
                                    } else {
                                        drops.ip_parse.incr();
                                    }
                                }
                                RouteDecision::RejectTcpRst => match tun_tx.try_reserve() {
                                    Ok(permit) => {
                                        if let Some(rst) = build_tcp_rst_for_packet(&ip) {
                                            permit.send(rst);
                                        }
                                    }
                                    Err(_) => drops.tun_tx_full.incr(),
                                },
                                RouteDecision::RejectIcmpUnreachable => match tun_tx.try_reserve() {
                                    Ok(permit) => {
                                        if let Some(icmp) = build_icmp_port_unreachable(&ip) {
                                            permit.send(icmp);
                                        }
                                    }
                                    Err(_) => drops.tun_tx_full.incr(),
                                },
                                RouteDecision::Drop => drops.route.incr(),
                            }
                        } else if quiet {
                            // The fragment table already counted the drop; answer
                            // a too-large datagram with the existing ICMP reply.
                            let reply = quote.as_deref().and_then(|stored| {
                                frag_needed_reply(stored, &config.route, tun_mtu, &mut icmp_frag)
                            });
                            if let Some(reply) = reply {
                                match tun_tx.try_reserve() {
                                    Ok(permit) => permit.send(reply),
                                    Err(_) => drops.tun_tx_full.incr(),
                                }
                            }
                        } else if is_fragment(raw) {
                            drops.fragment.incr();
                            let reply =
                                frag_needed_reply(raw, &config.route, tun_mtu, &mut icmp_frag);
                            if let Some(reply) = reply {
                                match tun_tx.try_reserve() {
                                    Ok(permit) => permit.send(reply),
                                    Err(_) => drops.tun_tx_full.incr(),
                                }
                            }
                        } else {
                            drops.ip_parse.incr();
                        }
                    }
                    if batch_idx + 1 == RX_BATCH_MAX {
                        break;
                    }
                    match device.try_recv_into(&mut recv_buf) {
                        Ok(Some(next_n)) => n = next_n,
                        Ok(None) => break,
                        Err(err) => return Err(EngineError::Device(err)),
                    }
                }
            }
            // Kept below `device.recv` so queued replies never starve TUN reads.
            Some(reply_pkt) = tun_rx.recv() => {
                send_tun_packet(&mut device, &reply_pkt, &drops).await?;
                udp_bridge.recycle_reply_buf(reply_pkt);
            }
            // Interactivity wake: the loop top clears the stack TX pool
            // when the screen-off generation advanced. A false -> true
            // transition additionally triggers the guarded network-change
            // warm refill (screen-on only, healthy streaks, spare permit,
            // 3 s cooldown stamped inside the tasks), so a host that
            // woke from screen-off does not pay cold dials for its first
            // burst. Duplicate `true` broadcasts are filtered by the
            // previous-state comparison inside the helper.
            Ok(()) = async {
                match interactive_rx.as_mut() {
                    Some(rx) => rx.changed().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(rx) = interactive_rx.as_mut() {
                    let current = *rx.borrow();
                    v2_transport.set_interactive(current.interactive);
                }
            }
            () = stack_waker.notified() => {}
            () = async {
                match timer_deadline {
                    Some(_) => (&mut timer_sleep).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                timer_deadline = None;
                let now = Instant::now();
                fragments.expire(now, &drops);
                if next_udp_sweep_at.is_some_and(|deadline| now >= deadline) {
                    udp_bridge.sweep_idle();
                    next_udp_sweep_at = None;
                }
            }
        }
    }

    v2_transport.reset().await;
    info!("beam-tun engine stopped");
    Ok(())
}

trait ReplyPoolBridge {
    fn recycle_reply_buf(&self, buf: Vec<u8>);
    fn has_reply_pool_buffers(&self) -> bool;
    fn clear_reply_pool(&self);
}

impl ReplyPoolBridge for V2UdpNatBridge {
    fn recycle_reply_buf(&self, buf: Vec<u8>) {
        V2UdpNatBridge::recycle_reply_buf(self, buf);
    }

    fn has_reply_pool_buffers(&self) -> bool {
        V2UdpNatBridge::has_reply_pool_buffers(self)
    }

    fn clear_reply_pool(&self) {
        V2UdpNatBridge::clear_reply_pool(self);
    }
}

/// Drains at most [`TUN_RX_DRAIN_MAX`] queued replies before the engine reads
/// more packets, keeping the loop bounded by [`TUN_TX_CHANNEL_CAP`].
///
/// The drained packets go out as one `send_tun_batch`, so a stalled device
/// costs one shared TX writability budget for the whole drain instead of a
/// fresh per-packet budget; on a stall the batch path counts and drops the
/// undrained remainder (like the main TX batch) instead of re-waiting on
/// the next engine iteration. Buffers are recycled after the flush.
async fn drain_reply_queue<D: TunDevice, B: ReplyPoolBridge + ?Sized>(
    device: &mut D,
    tun_rx: &mut mpsc::Receiver<Vec<u8>>,
    drops: &DropCounters,
    udp_bridge: &B,
) -> Result<(), EngineError> {
    let mut batch: Vec<Vec<u8>> = Vec::new();
    for _ in 0..TUN_RX_DRAIN_MAX {
        match tun_rx.try_recv() {
            Ok(pkt) => batch.push(pkt),
            Err(_) => break,
        }
    }
    if batch.is_empty() {
        return Ok(());
    }
    send_tun_batch(device, &batch, drops).await?;
    for pkt in batch {
        udp_bridge.recycle_reply_buf(pkt);
    }
    Ok(())
}

/// Builds the ICMP error for one fragmented inner datagram: ICMPv4 Type 3 Code
/// 4 (Fragmentation Needed) for IPv4, ICMPv6 Type 2 (Packet Too Big) for IPv6,
/// or `None` when the tunnel must stay silent.
///
/// Silent for anything but a first fragment (so an ICMP error can never trigger
/// another ICMP), for a destination the route policy drops, and once the
/// per-source or global reply budget is spent.
fn frag_needed_reply(
    raw: &[u8],
    route: &RoutePolicy,
    tun_mtu: u16,
    limit: &mut IcmpFragLimit,
) -> Option<Vec<u8>> {
    match raw.first().map(|first| first >> 4) {
        Some(4) => frag_needed_reply_v4(raw, route, tun_mtu, limit),
        Some(6) => frag_needed_reply_v6(raw, route, tun_mtu, limit),
        _ => None,
    }
}

/// IPv4 half of [`frag_needed_reply`]: one reply for a first UDP fragment.
fn frag_needed_reply_v4(
    raw: &[u8],
    route: &RoutePolicy,
    tun_mtu: u16,
    limit: &mut IcmpFragLimit,
) -> Option<Vec<u8>> {
    let frag = parse_ipv4_fragment(raw)?;
    if frag.protocol != IP_PROTO_UDP || frag.fragment_offset != 0 || !frag.more_fragments {
        return None;
    }
    if route.is_silently_dropped_destination(IpAddr::V4(frag.dst_ip)) {
        return None;
    }
    if !limit.allow(IpAddr::V4(frag.src_ip), Instant::now()) {
        return None;
    }
    build_icmp_frag_needed(&frag, tun_mtu)
}

/// IPv6 half of [`frag_needed_reply`]: one ICMPv6 Packet Too Big for a first
/// fragment, sourced from the TUN's own address so the sender can route it.
///
/// A fragmented ICMPv6 error stays silent inside
/// [`build_icmpv6_packet_too_big`], and a multicast, unspecified, or loopback
/// source gets no reply at all (RFC 4443 § 2.4).
fn frag_needed_reply_v6(
    raw: &[u8],
    route: &RoutePolicy,
    tun_mtu: u16,
    limit: &mut IcmpFragLimit,
) -> Option<Vec<u8>> {
    let frag = parse_ipv6_fragment(raw)?;
    if frag.fragment_offset != 0 || !frag.more_fragments {
        return None;
    }
    if route.is_silently_dropped_destination(IpAddr::V6(frag.dst_ip)) {
        return None;
    }
    if frag.src_ip.is_multicast() || frag.src_ip.is_unspecified() || frag.src_ip.is_loopback() {
        return None;
    }
    if !limit.allow(IpAddr::V6(frag.src_ip), Instant::now()) {
        return None;
    }
    build_icmpv6_packet_too_big(&frag, tun_mtu, TUN_V6_ADDR)
}

/// Emits a rate-limited warning for an upstream relay I/O failure while the
/// per-connection detail stays at `debug` level.
fn warn_relay_io(dst: SocketAddr, op: &'static str, err: &io::Error) {
    debug!(%dst, op, error = %err, kind = ?err.kind(), "upstream relay I/O error");
    if let Some(suppressed) = RELAY_IO_LOG.allow() {
        warn!(
            %dst,
            op,
            error = %err,
            kind = ?err.kind(),
            suppressed,
            "upstream relay I/O error; closing flow"
        );
    }
}

/// Emits a rate-limited warning for an upstream relay I/O timeout.
fn warn_relay_timeout(dst: SocketAddr, op: &'static str, idle: Duration) {
    debug!(%dst, op, ?idle, "upstream relay I/O timed out");
    if let Some(suppressed) = RELAY_IO_LOG.allow() {
        warn!(
            %dst,
            op,
            idle_ms = idle.as_millis(),
            suppressed,
            "upstream relay I/O timed out; closing flow"
        );
    }
}

/// Runs `fut` with a deadline when `Some`, or awaits it directly when `None`.
///
/// Relay writes pass `Some` in both modes so a peer that stops draining can
/// never wedge a task. Relay reads use [`RelayIdle`] instead; see
/// [`spawn_tcp_relay`].
async fn with_relay_idle<T>(
    idle: Option<Duration>,
    fut: impl std::future::Future<Output = T>,
) -> Result<T, ()> {
    match idle {
        Some(budget) => timeout(budget, fut).await.map_err(|_| ()),
        None => Ok(fut.await),
    }
}

/// Relay write deadline: always bounded, so `None` falls back to the client
/// idle timeout.
fn relay_write_idle(relay_idle: Option<Duration>, client_idle: Duration) -> Duration {
    relay_idle.unwrap_or(client_idle)
}

/// A single relay write may use at most this many idle budgets in total. A
/// trickle sink that accepts one byte per step would otherwise hold its relay
/// slot for hours; eight budgets still carry a slow but steady upload.
const WRITE_TOTAL_BUDGET_IDLES: u32 = 8;

/// Writes `buf` in `write` steps, each bounded by `idle`, and refreshes the
/// shared relay clock after every step that made progress. The whole buffer
/// also has a total budget of [`WRITE_TOTAL_BUDGET_IDLES`] idle periods.
///
/// One deadline over the whole buffer would kill a slow but steadily draining
/// upload, which is not an idle sink. The outer `Err` means the step or the
/// total budget ran out; the inner one is the I/O error. `Ok(0)` ends the
/// direction exactly as [`AsyncWriteExt::write_all`] does.
async fn write_all_with_progress<W: AsyncWriteExt + Unpin>(
    w: &mut W,
    mut rest: &[u8],
    idle: Duration,
    activity: Option<&RelayIdle>,
) -> Result<io::Result<()>, ()> {
    // `checked_add` like `RelayIdle::deadline_at_ms`: an absurd direct-API
    // idle saturates the multiplication and `Instant + Duration` would
    // panic on overflow; a far-future fallback keeps the write bounded
    // by the step timeout alone instead.
    let deadline = tokio::time::Instant::now()
        .checked_add(idle.saturating_mul(WRITE_TOTAL_BUDGET_IDLES))
        .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(31_536_000));
    while !rest.is_empty() {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(());
        }
        // Non-blocking fast path avoids registering/cancelling a Tokio timer
        // wheel entry when the upstream socket accepts the write immediately.
        let immediate =
            std::future::poll_fn(
                |cx| match std::pin::Pin::new(&mut *w).poll_write(cx, rest) {
                    std::task::Poll::Ready(res) => std::task::Poll::Ready(Some(res)),
                    std::task::Poll::Pending => std::task::Poll::Ready(None),
                },
            )
            .await;
        let write_res = match immediate {
            Some(res) => Ok(res),
            None => timeout(remaining.min(idle), w.write(rest)).await,
        };
        match write_res {
            Ok(Ok(0)) => {
                return Ok(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole buffer",
                )));
            }
            Ok(Ok(n)) => {
                rest = &rest[n.min(rest.len())..];
                touch_relay(activity);
            }
            Ok(Err(err)) => return Ok(Err(err)),
            Err(_) => return Err(()),
        }
    }
    Ok(Ok(()))
}

/// One idle timestamp shared by both directions of a TCP relay. Any successful
/// read or write in either direction refreshes it, so a quiet download does not
/// kill a flow whose upload is still active. The engine loop also refreshes it
/// for every TCP segment the stack processes for the flow (see
/// [`RelayActivityRegistry`]), covering pure ACKs and keepalive probes that
/// never become relay chunks. `touch` does not wake the idle direction; each
/// read checks the timestamp only when its sleep expires.
#[derive(Clone)]
struct RelayIdle {
    idle_ms: u64,
    origin: tokio::time::Instant,
    last_activity_ms: Arc<AtomicU64>,
}

impl RelayIdle {
    fn new(idle: Duration) -> Self {
        Self {
            idle_ms: u64::try_from(idle.as_millis()).unwrap_or(u64::MAX),
            origin: tokio::time::Instant::now(),
            last_activity_ms: Arc::new(AtomicU64::new(0)),
        }
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn touch(&self) {
        // `fetch_max` (not `store`): a writer preempted after computing its
        // timestamp must never regress a newer timestamp another writer
        // already published.
        let _ = self
            .last_activity_ms
            .fetch_max(self.now_ms(), Ordering::AcqRel);
    }

    /// Segment-driven refresh, throttled to at most one store per
    /// `idle / 16` window. Bulk transfers deliver a pure ACK with nearly
    /// every segment, so an unthrottled store per segment pays a clock read
    /// and an atomic store at packet rate on the engine hot path for no
    /// benefit: the read deadline only needs the timestamp refreshed well
    /// within one idle budget. The stored time can lag real activity by
    /// less than `idle / 16`, so a flow may expire up to that much earlier
    /// than an exact touch would allow; relay data-path touches stay exact.
    ///
    /// Throttling is disabled when `idle_ms < 16`: there `idle / 16`
    /// truncates to 0 and `.max(1)` would degenerate the throttle interval
    /// to the whole idle budget (or a sub-ms `idle_ms` truncates to 0/1),
    /// so a segment arriving inside the budget could fail to refresh the
    /// clock at all. Small direct-API configs store on every touch;
    /// production idles (>= 1 s) keep the `idle / 16` throttle.
    fn touch_throttled(&self) {
        let now_ms = self.now_ms();
        if self.idle_ms >= 16 {
            let last = self.last_activity_ms.load(Ordering::Acquire);
            let min_interval_ms = (self.idle_ms / 16).max(1);
            if now_ms.saturating_sub(last) < min_interval_ms {
                return;
            }
        }
        // `fetch_max` as in `touch`: a throttled writer preempted between
        // its load/check and this update cannot regress a newer timestamp.
        let _ = self.last_activity_ms.fetch_max(now_ms, Ordering::AcqRel);
    }

    /// `origin + target_ms` without panic on absurd direct-API idles:
    /// `target_ms` saturates at `u64::MAX` when `idle` (plus last activity)
    /// overflows, and `Instant + Duration` panics on overflow. `checked_add`
    /// falls back to a far-future deadline (~1 year from now), which is
    /// unreachable during any real run for such configs, instead of
    /// expiring them spuriously or panicking.
    fn deadline_at_ms(&self, target_ms: u64) -> tokio::time::Instant {
        self.origin
            .checked_add(Duration::from_millis(target_ms))
            .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(31_536_000))
    }

    #[cfg(test)]
    async fn read<T>(&self, fut: impl std::future::Future<Output = T>) -> Result<T, ()> {
        let mut sleep = std::pin::pin!(tokio::time::sleep_until(tokio::time::Instant::now()));
        let mut armed = false;
        self.read_with_sleep(&mut sleep, &mut armed, fut).await
    }

    async fn read_with_sleep<T>(
        &self,
        sleep: &mut std::pin::Pin<&mut tokio::time::Sleep>,
        armed: &mut bool,
        fut: impl std::future::Future<Output = T>,
    ) -> Result<T, ()> {
        let mut fut = std::pin::pin!(fut);
        loop {
            let last = self.last_activity_ms.load(Ordering::Acquire);
            if !*armed {
                let target_ms = last.saturating_add(self.idle_ms);
                sleep.as_mut().reset(self.deadline_at_ms(target_ms));
                *armed = true;
            }
            tokio::select! {
                biased;
                out = &mut fut => return Ok(out),
                _ = sleep.as_mut() => {
                    let mut current_last = self.last_activity_ms.load(Ordering::Acquire);
                    let mut target_ms = current_last.saturating_add(self.idle_ms);
                    if current_last == last && self.now_ms() >= target_ms {
                        // A touch landing between the load above and this
                        // decision must not be lost to the expiry. Bounded
                        // recheck loop: a `compare_exchange(last, last)`
                        // claim-check ordered against writers' `fetch_max`,
                        // followed by a fresh load as the last step before
                        // any expiry return. A touch landing before the CAS
                        // makes it fail / the load differ; one landing
                        // between CAS and load is seen by the load.
                        // Residual race (documented, not eliminated): a
                        // touch whose `fetch_max` lands after the final
                        // load but before the `Err` return can still be
                        // lost. Closing that window requires synchronizing
                        // touch with expiry (a lock or claim state), which
                        // is a registry/clock redesign out of scope here;
                        // the window is now a single load-to-return.
                        let mut attempts = 0u32;
                        loop {
                            attempts += 1;
                            let _ = self.last_activity_ms.compare_exchange(
                                last,
                                last,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            );
                            let rechecked = self.last_activity_ms.load(Ordering::Acquire);
                            if rechecked != last {
                                current_last = rechecked;
                                target_ms = current_last.saturating_add(self.idle_ms);
                                break;
                            }
                            if attempts >= 3 {
                                return Err(());
                            }
                            std::hint::spin_loop();
                        }
                    }
                    sleep.as_mut().reset(self.deadline_at_ms(target_ms));
                }
            }
        }
    }
}

/// Four-tuple identifying one proxied TCP flow: `(src_ip, src_port, dst_ip, dst_port)`.
type TcpFlowKey = (IpAddr, u16, IpAddr, u16);

/// Maps live TCP flows to their shared [`RelayIdle`] clock so the engine loop
/// can refresh a flow's idle timestamp when the stack processes any segment
/// for it. Relay reads/writes already touch the clock on data movement, but
/// pure ACKs and keepalive probes from the local peer are consumed inside
/// the TCP stack and never surface as relay chunks; without this registry
/// they would not keep an application-idle flow alive past the relay idle
/// cap, even though the stack itself counts them as activity. Any parseable
/// segment refreshes the read clock, so a peer that keeps signalling
/// liveness at any cadence keeps its flow alive indefinitely (there is no
/// absolute read cap); a genuinely silent peer sends no segment and still
/// expires.
///
/// Bounded by construction: an entry exists only while the relay task that
/// registered it runs, and that task holds one TCP flow permit, so the map
/// never holds more entries than `max_tcp_connections`.
struct RelayActivityRegistry {
    flows: Mutex<HashMap<TcpFlowKey, RelayIdle>>,
}

impl RelayActivityRegistry {
    fn new() -> Self {
        Self {
            flows: Mutex::new(HashMap::new()),
        }
    }

    /// Registers `clock` for `key` until the returned guard is dropped.
    fn register(self: &Arc<Self>, key: TcpFlowKey, clock: RelayIdle) -> RelayActivityRegistration {
        self.flows
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(key, clock.clone());
        RelayActivityRegistration {
            registry: Arc::clone(self),
            key,
            clock,
        }
    }

    /// Refreshes the idle clock of the flow this segment belongs to, if a
    /// relay for it is registered. Mirrors the stack's own activity rule:
    /// any parseable TCP header for a known flow counts, no payload needed.
    /// The store itself is throttled (see [`RelayIdle::touch_throttled`]);
    /// the lookup still costs one lock and hash per call, so the engine hot
    /// path goes through [`RelayActivityTouchCache`]; production cache
    /// misses use [`Self::clock_for_key`] directly.
    #[cfg(test)]
    fn touch_segment(&self, ip: &IpPacketView<'_>) {
        let Some(seg) = parse_tcp(ip.payload) else {
            return;
        };
        let key = (ip.src_ip, seg.src_port, ip.dst_ip, seg.dst_port);
        if let Some(clock) = self.clock_for_key(key) {
            clock.touch_throttled();
        }
    }

    /// Returns the registered clock for `key`, cloning the shared handle so
    /// the registry lock is released before the caller touches it.
    fn clock_for_key(&self, key: TcpFlowKey) -> Option<RelayIdle> {
        self.flows
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&key)
            .cloned()
    }
}

/// How long one engine-loop-local cache entry skips the registry lookup.
/// Production relay idle budgets are minutes, so a 1 s identity-refresh
/// window cannot change stall detection; the per-hit
/// [`RelayIdle::touch_throttled`] store still applies its own `idle / 16`
/// throttle on top.
const RELAY_TOUCH_CACHE_TTL: Duration = Duration::from_secs(1);
/// Upper bound on cached flow touches. Distinct flows seen since the last
/// clear; at the bound the cache clears wholesale and relearns lazily,
/// which only costs one registry lookup per live flow.
const RELAY_TOUCH_CACHE_MAX_ENTRIES: usize = 1024;

/// Engine-loop-local `flow -> RelayIdle` cache in front of
/// [`RelayActivityRegistry`].
///
/// Bulk transfers deliver a segment for the same flow at packet rate, and
/// the registry lookup (global lock + hash + handle clone) dominated that
/// path for no benefit: the clock store is already throttled. A cache hit
/// inside [`RELAY_TOUCH_CACHE_TTL`] touches the cached clock directly with
/// no lock; a miss or an expired entry takes the registry lock once and
/// refreshes the entry. A reused four-tuple whose previous registration
/// ended inside the TTL window may touch the old (orphaned) clock until
/// the window expires — harmless, because the old relay is gone and the
/// new clock starts fresh; after the window the lookup refreshes the
/// identity, so stall detection for the new flow is exact from then on.
#[derive(Default)]
struct RelayActivityTouchCache {
    entries: HashMap<TcpFlowKey, (RelayIdle, Instant)>,
}

impl RelayActivityTouchCache {
    /// Refreshes the idle clock for the flow this segment belongs to,
    /// consulting the registry lock only on a cache miss or TTL expiry.
    /// Invalid segments and unregistered flows are silent no-ops, exactly
    /// like [`RelayActivityRegistry::touch_segment`].
    fn touch_segment(
        &mut self,
        registry: &RelayActivityRegistry,
        ip: &IpPacketView<'_>,
        now: Instant,
    ) {
        let Some(seg) = parse_tcp(ip.payload) else {
            return;
        };
        let key = (ip.src_ip, seg.src_port, ip.dst_ip, seg.dst_port);
        if let Some((clock, last_lookup)) = self.entries.get(&key)
            && now.saturating_duration_since(*last_lookup) < RELAY_TOUCH_CACHE_TTL
        {
            clock.touch_throttled();
            return;
        }
        match registry.clock_for_key(key) {
            Some(clock) => {
                clock.touch_throttled();
                if self.entries.len() >= RELAY_TOUCH_CACHE_MAX_ENTRIES {
                    self.entries.clear();
                }
                self.entries.insert(key, (clock, now));
            }
            None => {
                self.entries.remove(&key);
            }
        }
    }
}

/// Removes one [`RelayActivityRegistry`] entry when the owning relay ends.
struct RelayActivityRegistration {
    registry: Arc<RelayActivityRegistry>,
    key: TcpFlowKey,
    clock: RelayIdle,
}

impl Drop for RelayActivityRegistration {
    fn drop(&mut self) {
        let mut flows = self
            .registry
            .flows
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // A re-used four-tuple may already have registered a newer clock;
        // only remove the entry this guard owns.
        if flows
            .get(&self.key)
            .is_some_and(|clock| Arc::ptr_eq(&clock.last_activity_ms, &self.clock.last_activity_ms))
        {
            flows.remove(&self.key);
        }
    }
}

/// Drains client bytes into the upstream socket until EOF or a write failure.
/// Write failures only wake the download half. Local EOF and read timeout make
/// the bounded half-close attempt here, while the flow permit is still held;
/// the final path releases the permit first and skips a claimed attempt.
#[allow(clippy::too_many_arguments)]
async fn relay_c2s<W: AsyncWriteExt + Unpin>(
    mut tun_r: TunTcpReader,
    up_w: &mut W,
    dst: SocketAddr,
    relay_idle: Option<Duration>,
    relay_activity: Option<&RelayIdle>,
    tracker: Option<Arc<TunnelActivity>>,
    write_idle: Duration,
    c2s_aborted: &Notify,
    upstream_shutdown: &mut UpstreamShutdown,
) {
    // Reused across iterations so coalescing never grows a fresh Vec per
    // write; stays empty (zero allocation) when no coalescing is needed.
    let mut scratch: Vec<u8> = Vec::new();
    // Reused across iterations so a batch never allocates a fresh credit
    // queue; cleared after every batch release.
    let mut credits: VecDeque<InFlightCredit> = VecDeque::new();
    let mut idle_sleep = std::pin::pin!(tokio::time::sleep_until(tokio::time::Instant::now()));
    let mut idle_armed = false;
    loop {
        let chunk = match relay_read_with_sleep(
            relay_activity,
            &mut idle_sleep,
            &mut idle_armed,
            tun_r.recv_chunk(),
        )
        .await
        {
            Ok(Some(chunk)) => chunk,
            Ok(None) => {
                upstream_shutdown.once(up_w).await;
                break;
            }
            Err(_) => {
                if let Some(budget) = relay_idle {
                    warn_relay_timeout(dst, "read", budget);
                }
                upstream_shutdown.once(up_w).await;
                break;
            }
        };
        touch_relay(relay_activity);
        // Coalesce immediately-queued small chunks up to C2S_COALESCE_TARGET
        // so multi-flow uploads write full TLS records with fewer syscalls.
        // The batch keeps each chunk's in-flight credit in byte order until
        // the upstream writer accepts the whole batch.
        let C2sBatch { direct } = coalesce_c2s(chunk, &mut scratch, &mut tun_r, &mut credits);
        let direct = direct.map(|buf| DirectBatchBuf::new(&tun_r, buf));
        let out: &[u8] = match direct.as_ref().and_then(DirectBatchBuf::as_slice) {
            Some(buf) => buf,
            None => scratch.as_slice(),
        };
        let written_len = out.len() as u64;
        let write_result = write_all_with_progress(up_w, out, write_idle, relay_activity).await;
        // Release the whole batch's receive-window credit in one shared
        // counter update and stack wake; on a write error/timeout this
        // releases all remaining credit so the flow can be torn down. Dropping
        // the guard returns the direct chunk buffer to the relay pool even when
        // this future is cancelled at the write await.
        release_credits(&mut credits);
        drop(direct);
        match write_result {
            Ok(Ok(())) => {
                if let Some(tracker) = tracker.as_ref() {
                    tracker.record_bytes_tx(written_len);
                }
            }
            Ok(Err(err)) => {
                warn_relay_io(dst, "write", &err);
                c2s_aborted.notify_one();
                break;
            }
            Err(_) => {
                warn_relay_timeout(dst, "write", write_idle);
                c2s_aborted.notify_one();
                break;
            }
        }
        // Do not retain more than one coalescing window after an oversize
        // chunk grew the scratch buffer.
        if scratch.capacity() > C2S_COALESCE_TARGET {
            scratch.shrink_to(C2S_COALESCE_TARGET);
        }
        // Flush only when no further chunk is already queued, preserving
        // 0 ms interactive latency while avoiding per-chunk flush stalls
        // during bulk uploads.
        if tun_r.has_queued() {
            continue;
        }
        let immediate_flush =
            std::future::poll_fn(|cx| match std::pin::Pin::new(&mut *up_w).poll_flush(cx) {
                std::task::Poll::Ready(res) => std::task::Poll::Ready(Some(res)),
                std::task::Poll::Pending => std::task::Poll::Ready(None),
            })
            .await;
        let flush_res = match immediate_flush {
            Some(res) => Ok(res),
            None => with_relay_idle(Some(write_idle), up_w.flush()).await,
        };
        match flush_res {
            Ok(Ok(())) => touch_relay(relay_activity),
            Ok(Err(err)) => {
                warn_relay_io(dst, "flush", &err);
                c2s_aborted.notify_one();
                break;
            }
            Err(_) => {
                warn_relay_timeout(dst, "flush", write_idle);
                c2s_aborted.notify_one();
                break;
            }
        }
    }
}

/// Drains upstream bytes into the TUN socket until EOF or a failure.
/// A clean upstream EOF ends the write half with FIN; every failure exit
/// (read error/timeout, send error/timeout, aborted upload direction) ends
/// it with RST via [`TunTcpWriter::abort`], so truncation never looks like
/// a clean EOF to the local application. A locally closed TUN socket is
/// not a failure: it ends with FIN, like the `tun_w.closed()` arm. One
/// read error is not a failure:
/// `UnexpectedEof` is a bare FIN without TLS `close_notify`, which is how
/// a peer closes an idle established flow (the server relay treats it the
/// same way), so it also ends with FIN.
#[allow(clippy::too_many_arguments)]
async fn relay_s2c<R: AsyncReadExt + Unpin>(
    mut tun_w: TunTcpWriter,
    mut up_r: R,
    dst: SocketAddr,
    relay_idle: Option<Duration>,
    relay_activity: Option<&RelayIdle>,
    tracker: Option<Arc<TunnelActivity>>,
    write_idle: Duration,
    c2s_aborted: &Notify,
) {
    let mut failed = false;
    let mut idle_sleep = std::pin::pin!(tokio::time::sleep_until(tokio::time::Instant::now()));
    let mut idle_armed = false;
    // Outcome of the greedy extra reads after the blocking read below:
    // buffered bytes flush first, then EOF/error endings apply. Assigned
    // on every path that reaches the send below; error paths break first.
    let mut after_flush: S2cCoalesce;
    loop {
        // Read directly into a pooled buffer's uninitialized spare
        // capacity (`read_buf`) and move it into the stack channel so
        // high-throughput downloads avoid both an extra memcpy and a
        // per-read zero-fill memset.
        let mut buf = tun_w.take_buf(S2C_READ_BUF_BYTES);
        let read_res = tokio::select! {
            biased;
            () = tun_w.closed() => {
                tun_w.return_buf(buf);
                break;
            }
            // The upload direction failed for good: no reply can reach
            // the peer any more, so stop waiting for one.
            () = c2s_aborted.notified() => {
                tun_w.return_buf(buf);
                failed = true;
                break;
            }
            res = relay_read_with_sleep(
                relay_activity,
                &mut idle_sleep,
                &mut idle_armed,
                up_r.read_buf(&mut buf),
            ) => res,
        };
        let n = match read_res {
            Ok(Ok(0)) => {
                tun_w.return_buf(buf);
                break;
            }
            Ok(Ok(_n)) => {
                touch_relay(relay_activity);
                // Coalesce immediately-ready upstream records (raw TLS
                // delivers <=16 KiB per read) into this one pooled buffer
                // instead of one channel send and engine poll per record.
                // The extra polls never wait: interactive bytes still
                // flush at once on Pending.
                after_flush = coalesce_s2c_extra_reads(&mut up_r, &mut buf).await;
                touch_relay(relay_activity);
                buf.len()
            }
            Ok(Err(err)) => {
                tun_w.return_buf(buf);
                if err.kind() == io::ErrorKind::UnexpectedEof {
                    // Bare FIN without `close_notify` on an established flow:
                    // every complete record read so far was already
                    // forwarded, so end with FIN instead of an RST that
                    // would put push/idle sockets into reconnect backoff.
                    break;
                }
                warn_relay_io(dst, "read", &err);
                failed = true;
                break;
            }
            Err(_) => {
                tun_w.return_buf(buf);
                if let Some(budget) = relay_idle {
                    warn_relay_timeout(dst, "read", budget);
                }
                failed = true;
                break;
            }
        };
        // Non-blocking fast path skips `tokio::time::timeout` timer
        // registration whenever the bounded reply channel has room.
        // A closed TUN socket is a clean local close, not an upstream
        // failure: mirror the `tun_w.closed()` arm above (debug only,
        // `failed` stays false) instead of warning and RST-aborting.
        match tun_w.try_send_chunk(buf) {
            Ok(()) => {
                if let Some(tracker) = tracker.as_ref() {
                    tracker.record_bytes_rx(n as u64);
                }
                touch_relay(relay_activity);
            }
            Err(TrySendChunkError::Closed) => {
                debug!(%dst, "TUN TCP socket closed locally; ending relay cleanly");
                break;
            }
            Err(TrySendChunkError::Full(buf)) => {
                // Push ports during Doze/screen-off are exempt from the 60 s
                // TUN reply backpressure abort: the TUN writer stalls while
                // the device sleeps, and aborting would RST a live
                // WhatsApp/FCM socket whose peer is only queued behind sleep.
                // The wait stays bounded by channel close / flow reset.
                let push_exempt = is_protected_push_port(dst.port())
                    && tracker
                        .as_ref()
                        .is_some_and(|activity| !activity.is_interactive());
                let budget = if push_exempt { None } else { Some(write_idle) };
                match with_relay_idle(budget, tun_w.send_chunk(buf)).await {
                    Ok(Ok(())) => {
                        if let Some(tracker) = tracker.as_ref() {
                            tracker.record_bytes_rx(n as u64);
                        }
                        touch_relay(relay_activity);
                    }
                    // `send_chunk` only fails with `BrokenPipe` when the
                    // local TUN socket closed ("TUN TCP socket closed").
                    Ok(Err(err)) if err.kind() == io::ErrorKind::BrokenPipe => {
                        debug!(%dst, error = %err, "TUN TCP socket closed locally; ending relay cleanly");
                        break;
                    }
                    Ok(Err(err)) => {
                        warn_relay_io(dst, "send_chunk", &err);
                        failed = true;
                        break;
                    }
                    Err(_) => {
                        warn_relay_timeout(dst, "send_chunk", write_idle);
                        failed = true;
                        break;
                    }
                }
            }
        }
        // The coalesced bytes are flushed above; only now apply the EOF
        // or error ending the greedy reads ran into. `UnexpectedEof`
        // keeps the clean FIN ending, like the first-read error arm.
        match after_flush {
            S2cCoalesce::Pending | S2cCoalesce::Progress => {}
            S2cCoalesce::Eof => break,
            S2cCoalesce::Failed(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                break;
            }
            S2cCoalesce::Failed(err) => {
                warn_relay_io(dst, "read", &err);
                failed = true;
                break;
            }
        }
    }
    if failed {
        tun_w.abort();
    } else {
        tun_w.shutdown();
    }
}

/// Bounded extra upstream reads allowed per S2C send: at most eight
/// immediately-ready records coalesce into one pooled buffer before it
/// must flush, so a fast peer cannot pin the relay task in reads.
const S2C_COALESCE_MAX_EXTRA_READS: usize = 8;

/// How a greedy S2C coalesce pass stopped. `Pending` (reader not
/// immediately ready, buffer full, or the bounded read count spent)
/// means flush now and keep relaying; the other variants flush the
/// buffered bytes first and then end the relay.
enum S2cCoalesce {
    Pending,
    /// One extra read landed bytes; internal to the coalesce loop
    /// (the caller only sees it once the bounded count is spent).
    Progress,
    Eof,
    Failed(io::Error),
}

/// Polls additional non-blocking reads into the partly filled pooled
/// buffer. Each poll is a single attempt: the `poll_fn` closure maps an
/// underlying `Pending` to a ready `Pending` outcome, so this never
/// waits for more data and interactive latency is unchanged. A full
/// buffer stops the pass before a zero-length read could fake EOF.
async fn coalesce_s2c_extra_reads<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> S2cCoalesce {
    for _ in 0..S2C_COALESCE_MAX_EXTRA_READS {
        if buf.len() >= buf.capacity() {
            return S2cCoalesce::Pending;
        }
        let outcome = std::future::poll_fn(|cx| {
            let mut fut = std::pin::pin!(reader.read_buf(buf));
            match fut.as_mut().poll(cx) {
                std::task::Poll::Ready(Ok(0)) => std::task::Poll::Ready(S2cCoalesce::Eof),
                std::task::Poll::Ready(Ok(_)) => std::task::Poll::Ready(S2cCoalesce::Progress),
                std::task::Poll::Ready(Err(err)) => {
                    std::task::Poll::Ready(S2cCoalesce::Failed(err))
                }
                std::task::Poll::Pending => std::task::Poll::Ready(S2cCoalesce::Pending),
            }
        })
        .await;
        match outcome {
            S2cCoalesce::Progress => continue,
            other => return other,
        }
    }
    S2cCoalesce::Pending
}

/// Sends one bounded upstream half-close, even when several relay exits race.
#[derive(Default)]
struct UpstreamShutdown {
    done: bool,
    /// Counts a half-close that hits [`SHUTDOWN_TIMEOUT`]; absent when the
    /// engine runs without a telemetry handle.
    tracker: Option<Arc<TunnelActivity>>,
}

impl UpstreamShutdown {
    fn new(tracker: Option<Arc<TunnelActivity>>) -> Self {
        Self {
            tracker,
            ..Self::default()
        }
    }

    async fn once<W: AsyncWriteExt + Unpin>(&mut self, up_w: &mut W) {
        if self.done {
            return;
        }
        // Claim the shutdown before awaiting it so cancellation cannot leave a
        // second shutdown behind.
        self.done = true;
        // A timeout is not retried: the flow is done, but the lost FIN is worth
        // counting so a peer that stops reading is visible in telemetry.
        if timeout(SHUTDOWN_TIMEOUT, up_w.shutdown()).await.is_err()
            && let Some(tracker) = self.tracker.as_ref()
        {
            tracker.record_upstream_shutdown_timeout();
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TcpRelayExit {
    Complete,
    Shutdown,
    NetworkReset,
}

/// Releases the flow permit, then makes one bounded upstream half-close
/// attempt for `Complete` and `Shutdown` exits. The attempt is a no-op if an
/// earlier exit already claimed it; `NetworkReset` skips it.
async fn finish_tcp_relay<W: AsyncWriteExt + Unpin>(
    permit: tokio::sync::OwnedSemaphorePermit,
    exit: TcpRelayExit,
    upstream_shutdown: &mut UpstreamShutdown,
    up_w: &mut W,
) {
    drop(permit);
    if matches!(exit, TcpRelayExit::Complete | TcpRelayExit::Shutdown) {
        upstream_shutdown.once(up_w).await;
    }
}

fn touch_relay(clock: Option<&RelayIdle>) {
    if let Some(clock) = clock {
        clock.touch();
    }
}

/// Applies the shared relay idle clock to a read when one is configured,
/// reusing one pinned `Sleep` across reads to avoid per-chunk timer churn.
async fn relay_read_with_sleep<T>(
    clock: Option<&RelayIdle>,
    sleep: &mut std::pin::Pin<&mut tokio::time::Sleep>,
    armed: &mut bool,
    fut: impl std::future::Future<Output = T>,
) -> Result<T, ()> {
    match clock {
        Some(clock) => clock.read_with_sleep(sleep, armed, fut).await,
        None => Ok(fut.await),
    }
}

/// Test helper preserving the 2-argument signature for unit tests.
#[cfg(test)]
async fn relay_read<T>(
    clock: Option<&RelayIdle>,
    fut: impl std::future::Future<Output = T>,
) -> Result<T, ()> {
    match clock {
        Some(clock) => clock.read(fut).await,
        None => Ok(fut.await),
    }
}

/// Returns `true` when a TUN write error means the interface or descriptor is
/// permanently gone (`EBADF`, `ENXIO`, `ENODEV`, broken pipe, EOF). Transient
/// errors such as `ENOMEM`, `ENOBUFS`, or `EAGAIN` are counted and dropped so
/// brief memory/queue pressure cannot kill the whole tunnel.
fn is_fatal_tun_send_error(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::BrokenPipe | io::ErrorKind::UnexpectedEof | io::ErrorKind::NotConnected
    ) {
        return true;
    }
    #[cfg(unix)]
    {
        const ENXIO: i32 = 6;
        const EBADF: i32 = 9;
        const ENODEV: i32 = 19;
        if matches!(err.raw_os_error(), Some(ENXIO | EBADF | ENODEV)) {
            return true;
        }
    }
    #[cfg(windows)]
    {
        if err
            .raw_os_error()
            .is_some_and(is_fatal_windows_tun_send_code)
        {
            return true;
        }
    }
    false
}

/// Returns `true` when a Win32 error code from `WintunAllocateSendPacket` means
/// the WinTun session handle is permanently closed or detached.
///
/// `ERROR_BUFFER_OVERFLOW` (111) is deliberately excluded: WinTun returns it
/// when the TX ring is transiently full (backpressure, like `ENOBUFS`).
#[cfg(any(windows, test))]
fn is_fatal_windows_tun_send_code(code: i32) -> bool {
    const ERROR_INVALID_HANDLE: i32 = 6;
    const ERROR_HANDLE_EOF: i32 = 38;
    const ERROR_BROKEN_PIPE: i32 = 109;
    const ERROR_DEVICE_NOT_CONNECTED: i32 = 1167;
    matches!(
        code,
        ERROR_INVALID_HANDLE | ERROR_HANDLE_EOF | ERROR_BROKEN_PIPE | ERROR_DEVICE_NOT_CONNECTED
    )
}

async fn send_tun_batch<D: TunDevice>(
    device: &mut D,
    packets: &[Vec<u8>],
    drops: &DropCounters,
) -> Result<(), EngineError> {
    let mut offset = 0;
    while offset < packets.len() {
        let (sent, err) = device.send_batch(&packets[offset..]).await;
        // Saturating/capped so a contract-violating `(len, Some(err))` (or
        // oversized `sent`) cannot underflow/overflow the accounting below.
        offset = offset.saturating_add(sent).min(packets.len());
        let Some(err) = err else {
            break;
        };
        if is_fatal_tun_send_error(&err) {
            return Err(EngineError::Device(err));
        }
        drops.tun_tx_full.incr();
        if let Some(suppressed) = TUN_SEND_LOG.allow() {
            warn!(
                error = %err,
                kind = ?err.kind(),
                suppressed,
                "transient TUN send error; dropping packet"
            );
        }
        if err.kind() == io::ErrorKind::TimedOut {
            // The device stayed unwritable for a whole TX budget, so the
            // remainder of this flush would only re-wait per packet
            // (128 packets x budget) before the engine loop could notice
            // shutdown. Drop the remainder now, counted like the failed
            // packet, and return to the loop top.
            let remaining = packets.len().saturating_sub(offset).saturating_sub(1);
            if remaining > 0 {
                drops.tun_tx_full.add(remaining as u64);
            }
            break;
        }
        offset += 1;
    }
    Ok(())
}

/// Sends one packet, returning `Ok(true)` when a `TimedOut` transient drop
/// means the device is stalled and callers should stop draining further
/// packets into it this round.
async fn send_tun_packet<D: TunDevice>(
    device: &mut D,
    pkt: &[u8],
    drops: &DropCounters,
) -> Result<bool, EngineError> {
    match device.send(pkt).await {
        Ok(()) => Ok(false),
        Err(err) if is_fatal_tun_send_error(&err) => Err(EngineError::Device(err)),
        Err(err) => {
            let timed_out = err.kind() == io::ErrorKind::TimedOut;
            drops.tun_tx_full.incr();
            if let Some(suppressed) = TUN_SEND_LOG.allow() {
                warn!(
                    error = %err,
                    kind = ?err.kind(),
                    suppressed,
                    "transient TUN send error; dropping packet"
                );
            }
            Ok(timed_out)
        }
    }
}

struct ActiveTcpFlowGuard {
    activity: Arc<TunnelActivity>,
}

impl Drop for ActiveTcpFlowGuard {
    fn drop(&mut self) {
        self.activity
            .active_tcp_flows
            .fetch_sub(1, Ordering::Relaxed);
    }
}

/// Concurrent upstream handshakes a stack with `max_tcp_connections` local
/// sockets may run: desktop profiles (>128 flows) allow up to 32 concurrent
/// dials so cold-load bursts finish in one round; mobile profiles (<=128 flows)
/// stay capped at 16 to avoid CPU/RAM spikes on low-RAM phones.
fn dial_concurrency(max_tcp_connections: usize) -> usize {
    let cap = if max_tcp_connections <= 128 {
        16
    } else {
        MAX_CONCURRENT_DIALS
    };
    max_tcp_connections.clamp(1, cap)
}

/// Bounds concurrent upstream handshakes (queuing normal bursts rather than
/// RSTing them) and fast-fails excess dials during sustained server outages.
///
/// The failure streak itself lives in [`TunnelActivity`]; this gate only
/// owns the probe clock (`next_probe_ms`) and the handshake permits.
pub(crate) struct DialGate {
    permits: Arc<Semaphore>,
    next_probe_ms: AtomicU64,
    engine_start: Instant,
}

/// Admission decision for a fresh dial that must not queue behind healthy
/// bursts (tunneled DNS): `Allowed(None)` in the healthy state costs no
/// permit and no wait, `Allowed(Some(permit))` is the single outage probe
/// (permit held for the dial's duration), and `Rejected` fast-fails.
pub(crate) enum DialAdmission {
    Allowed(Option<tokio::sync::OwnedSemaphorePermit>),
    Rejected,
}

/// A dial permit acquired through [`DialGate::acquire`], tagged with whether
/// it is the single outage probe so the v2 transport can enforce one gate
/// decision across its connect lock.
pub(crate) struct DialPermit {
    _permit: tokio::sync::OwnedSemaphorePermit,
    outage_probe: bool,
}

impl DialPermit {
    fn normal(permit: tokio::sync::OwnedSemaphorePermit) -> Self {
        Self {
            _permit: permit,
            outage_probe: false,
        }
    }

    fn probe(permit: tokio::sync::OwnedSemaphorePermit) -> Self {
        Self {
            _permit: permit,
            outage_probe: true,
        }
    }

    /// Returns `true` when this permit is the single outage probe.
    pub(crate) fn is_outage_probe(&self) -> bool {
        self.outage_probe
    }
}

impl DialGate {
    pub(crate) fn new(max_concurrent: usize, engine_start: Instant) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(max_concurrent.max(1))),
            next_probe_ms: AtomicU64::new(0),
            engine_start,
        }
    }

    fn outage_backoff_ms(streak: u64) -> u64 {
        let shift = streak.saturating_sub(OUTAGE_BACKOFF_STREAK).min(3) as u32;
        OUTAGE_PROBE_INITIAL_MS
            .saturating_mul(1_u64 << shift)
            .min(OUTAGE_PROBE_MAX_MS)
    }

    /// Takes the single outage-probe permit when the backoff window has
    /// elapsed, advancing `next_probe_ms` so concurrent dials fast-fail
    /// until the window passes or a fresh handshake succeeds.
    fn try_outage_probe(&self, streak: u64) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let now_ms = u64::try_from(self.engine_start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let next = self.next_probe_ms.load(Ordering::Relaxed);
        if now_ms < next {
            return None;
        }
        // Acquire the semaphore permit before advancing `next_probe_ms` so
        // an exhausted pool cannot burn the outage-probe slot.
        let permit = Arc::clone(&self.permits).try_acquire_owned().ok()?;
        let next_deadline = now_ms.saturating_add(Self::outage_backoff_ms(streak));
        if self
            .next_probe_ms
            .compare_exchange(next, next_deadline, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            drop(permit);
            return None;
        }
        Some(permit)
    }

    fn recent_streak(activity: Option<&TunnelActivity>) -> u64 {
        activity
            .map(|tracker| tracker.recent_failure_streak(FAILURE_STREAK_WINDOW))
            .unwrap_or(0)
    }

    /// Acquires a dial concurrency permit. Normal bursts above
    /// `MAX_CONCURRENT_DIALS` queue cleanly (bounded by `wait_budget`). During
    /// a sustained outage, only one probe per backoff interval is permitted and
    /// excess flows fast-fail without piling up v2 handshakes.
    async fn acquire(
        &self,
        activity: Option<&TunnelActivity>,
        wait_budget: Duration,
    ) -> Option<DialPermit> {
        let streak = Self::recent_streak(activity);
        if streak >= OUTAGE_BACKOFF_STREAK {
            return self.try_outage_probe(streak).map(DialPermit::probe);
        }
        let permit = timeout(wait_budget, Arc::clone(&self.permits).acquire_owned())
            .await
            .ok()?
            .ok()?;
        // Re-check after the wait: a flow that queued while healthy must not
        // keep dialing after the outage threshold was reached. Drop the normal
        // permit before trying the outage probe so the conversion never holds
        // two permits or bypasses the single-probe backoff.
        let streak = Self::recent_streak(activity);
        if streak >= OUTAGE_BACKOFF_STREAK {
            drop(permit);
            return self.try_outage_probe(streak).map(DialPermit::probe);
        }
        Some(DialPermit::normal(permit))
    }

    /// Returns `true` while the recent failure streak has reached the outage
    /// threshold, so a pre-admitted normal dial must re-check before dialing.
    pub(crate) fn outage_active(&self, activity: Option<&TunnelActivity>) -> bool {
        Self::recent_streak(activity) >= OUTAGE_BACKOFF_STREAK
    }

    /// Admits a fresh dial without queueing: healthy dials take no permit
    /// (zero latency and no contention with relay handshakes), while during
    /// a sustained outage only the single due probe is admitted and every
    /// other dial is rejected at once. The caller holds the returned permit
    /// for the dial's duration and records the outcome: a fresh-handshake
    /// success via [`Self::record_success`] plus `record_dial_success`, a
    /// failure via `record_dial_failure` (which rebuilds the streak that
    /// keeps this gate in outage). A rejected dial records nothing, so
    /// throttled attempts cannot renew the streak.
    pub(crate) fn admit_fresh_dial(&self, activity: Option<&TunnelActivity>) -> DialAdmission {
        let streak = Self::recent_streak(activity);
        if streak < OUTAGE_BACKOFF_STREAK {
            return DialAdmission::Allowed(None);
        }
        match self.try_outage_probe(streak) {
            Some(permit) => DialAdmission::Allowed(Some(permit)),
            None => DialAdmission::Rejected,
        }
    }

    pub(crate) fn record_success(&self) {
        self.next_probe_ms.store(0, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn available_permits(&self) -> usize {
        self.permits.available_permits()
    }
}

/// Acquires a dial permit with the short queue budget and counts only queue
/// rejections here, separately from the local TCP connection limit.
async fn acquire_dial_permit(
    gate: &DialGate,
    activity: Option<&TunnelActivity>,
    drops: &DropCounters,
) -> Option<DialPermit> {
    let permit = gate.acquire(activity, DIAL_QUEUE_WAIT).await;
    if permit.is_none() {
        drops.dial_throttled.incr();
    }
    permit
}

/// Resolves when the engine shuts down, or when its shutdown channel is gone
/// (nothing can ever signal a graceful stop then), so a detached relay task
/// never outlives the engine that spawned it.
pub(crate) async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// Resolves when the host stops being interactive, when the screen-off
/// generation captured at spawn (`baseline_off_generation`) has advanced —
/// including a transient off-then-on flap that ended interactive again,
/// which a plain bool watch would coalesce away — or when the
/// interactivity channel closes. Mirrors [`wait_shutdown`] for screen-off
/// cancellation.
pub(crate) async fn wait_interactive_off(
    rx: &mut watch::Receiver<InteractiveState>,
    baseline_off_generation: u64,
) {
    loop {
        let state = *rx.borrow();
        if !state.interactive || state.off_generation != baseline_off_generation {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// Returns `true` only for the derived TUN DNS peer on port 53.
fn is_tun_dns_tcp_target(dst: SocketAddr, peer: Option<Ipv4Addr>) -> bool {
    dst.port() == 53 && peer.is_some_and(|peer| dst.ip() == IpAddr::V4(peer))
}

/// Returns `true` only for TCP packets addressed to the derived DNS peer on
/// port 53, so the local TCP stack can complete the stub's handshake.
fn is_tun_dns_tcp_packet(ip: &IpPacketView<'_>, peer: Option<Ipv4Addr>) -> bool {
    // No DNS peer configured: skip the TCP parse entirely (runs per packet).
    if peer.is_none() {
        return false;
    }
    ip.protocol == IP_PROTO_TCP
        && parse_tcp(ip.payload).is_some_and(|tcp| {
            is_tun_dns_tcp_target(SocketAddr::new(ip.dst_ip, tcp.dst_port), peer)
        })
}

/// Returns `true` only for TCP packets addressed to the configured DNS peer
/// on port 853 (DNS-over-TLS), so the engine can RST the probe at once
/// instead of letting the private-destination drop stall it.
fn is_tun_dns_dot_packet(ip: &IpPacketView<'_>, peer: Option<Ipv4Addr>) -> bool {
    // No DNS peer configured: skip the TCP parse entirely (runs per packet).
    let Some(peer) = peer else {
        return false;
    };
    ip.protocol == IP_PROTO_TCP
        && ip.dst_ip == IpAddr::V4(peer)
        && parse_tcp(ip.payload).is_some_and(|tcp| tcp.dst_port == 853)
}

/// Serves an accepted local stream on the DNS interceptor instead of dialing
/// the tunnel. The stream still takes one TCP connection permit.
fn spawn_dns_tcp_stream(
    mut conn: AcceptedTcpStream,
    dns: Arc<DnsInterceptor>,
    permits: Arc<Semaphore>,
    mut network_reset: Option<watch::Receiver<u64>>,
    mut shutdown: watch::Receiver<bool>,
) {
    let Ok(permit) = permits.try_acquire_owned() else {
        debug!(dst = %conn.dst, "TUN DNS TCP connection limit reached; aborting with RST");
        conn.stream.abort();
        return;
    };

    tokio::spawn(async move {
        let _permit = permit;
        if *shutdown.borrow() {
            conn.stream.abort();
            return;
        }
        let mut serve = std::pin::pin!(dns.serve_tcp_stream(conn.src, conn.dst, conn.stream));
        tokio::select! {
            biased;
            () = wait_shutdown(&mut shutdown) => {}
            Ok(()) = async {
                match network_reset.as_mut() {
                    Some(rx) => rx.changed().await,
                    None => std::future::pending().await,
                }
            } => {}
            () = &mut serve => {}
        }
    });
}

/// Deduplicated IPs of the current Happy Eyeballs server candidates, in
/// candidate order. This is the set a network-change handover swaps in
/// `route.exclude_ips`.
fn server_candidate_ips(candidates: &[SocketAddr]) -> Vec<IpAddr> {
    let mut ips: Vec<IpAddr> = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        let ip = candidate.ip();
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    ips
}

/// Swaps `exclude_ips` (and the tracked active set) to `candidates` when
/// the set changed, preserving unrelated exclusions. Returns whether the
/// set changed. This is the whole candidate-epoch reaction: it touches no
/// flow, session, cache, or pool state.
fn sync_server_candidate_excludes(
    exclude_ips: &mut ExcludeIps,
    active_server_ips: &mut Vec<IpAddr>,
    candidates: &[SocketAddr],
) -> bool {
    let new_server_ips = server_candidate_ips(candidates);
    if new_server_ips == *active_server_ips {
        return false;
    }
    exclude_ips.replace_set(active_server_ips, &new_server_ips);
    *active_server_ips = new_server_ips;
    true
}

/// One-shot idle spare-pool reclaim delay: when no TCP flow has been
/// active within this window and the stack's spare TX/relay buffer
/// pools stay non-empty for this long, the engine loop drops the spare
/// pools once (see `IdlePoolReclaim`). Desktop never goes screen-off,
/// so without this the pools would retain burst-peak capacity
/// indefinitely.
const IDLE_POOL_RECLAIM_AFTER_MS: u64 = 60_000;

/// One-shot-per-idle-epoch spare-pool reclaim state.
///
/// The engine loop feeds every iteration's `(now_ms, blocking_flows,
/// has_spare_buffers)` snapshot here (see `idle_reclaim_blocking_flows`
/// for the quiet-window gate behind `blocking_flows`). The first idle
/// observation (no blocking flow, spare pools non-empty) opens an
/// epoch; [`Self::observe`] returns `true` exactly once when the epoch
/// has lasted [`IDLE_POOL_RECLAIM_AFTER_MS`], and the caller then
/// clears the spare pools. Clearing empties the pools, so the next
/// observation disarms the timer: no periodic wakeup is armed after
/// reclaim. A new epoch (and timer) opens only when pool activity
/// makes a spare pool non-empty again. A flow active within the
/// window resets the epoch, so activity before the deadline exempts
/// the pools from reclaim and the full delay must elapse again
/// afterwards. Pools draining to empty mid-epoch keep the epoch
/// running, so the deadline still fires a trim-only reclaim.
#[derive(Debug, Default)]
struct IdlePoolReclaim {
    /// Elapsed-ms start of the current idle epoch (`None` = disarmed).
    idle_since_ms: Option<u64>,
    /// A spare pool held buffers since the last firing. Lets an epoch
    /// that opened on non-empty pools still fire its (trim-only)
    /// reclaim after the pools drain mid-epoch, instead of losing
    /// the trim; cleared at firing so no periodic wakeup survives it.
    saw_spare_buffers: bool,
}

impl IdlePoolReclaim {
    fn new() -> Self {
        Self::default()
    }

    /// Records one loop observation; `true` exactly once per idle epoch,
    /// when the caller must clear the spare pools now.
    fn observe(&mut self, now_ms: u64, active_tcp_flows: usize, has_spare_buffers: bool) -> bool {
        if active_tcp_flows > 0 {
            self.idle_since_ms = None;
            self.saw_spare_buffers = false;
            return false;
        }
        self.saw_spare_buffers |= has_spare_buffers;
        if !has_spare_buffers && self.idle_since_ms.is_none() && !self.saw_spare_buffers {
            return false;
        }
        let since = *self.idle_since_ms.get_or_insert(now_ms);
        if now_ms.saturating_sub(since) >= IDLE_POOL_RECLAIM_AFTER_MS {
            self.idle_since_ms = None;
            self.saw_spare_buffers = false;
            true
        } else {
            false
        }
    }

    /// Milliseconds until the reclaim deadline, or `None` when disarmed
    /// (no idle epoch running, so the engine loop arms no timer for it).
    fn next_delay_ms(&self, now_ms: u64) -> Option<u64> {
        self.idle_since_ms
            .map(|since| IDLE_POOL_RECLAIM_AFTER_MS.saturating_sub(now_ms.saturating_sub(since)))
    }
}

/// Flow count fed to [`IdlePoolReclaim::observe`]: `1` while any TCP
/// flow was active within [`IDLE_POOL_RECLAIM_AFTER_MS`] of `now_ms`,
/// else `0`. A long-lived but silent flow (browser keep-alive,
/// websocket, push) therefore stops blocking spare-pool reclaim after
/// 60 s of quiet, while a recently active flow still resets the epoch.
/// Stacks that cannot report per-flow activity keep the conservative
/// [`NetStack::has_tcp_flow_active_within`] default (any known flow
/// blocks), so they are never reclaimed from under.
fn idle_reclaim_blocking_flows<S: NetStack + ?Sized>(stack: &S, now_ms: u64) -> usize {
    usize::from(stack.has_tcp_flow_active_within(now_ms, IDLE_POOL_RECLAIM_AFTER_MS))
}

/// Spare-buffer verdict for idle reclaim: any spare pool (TCP stack,
/// UDP reply pool, idle DNS keep-alive pools) counts, so a
/// reply-pool-only spare still opens an idle epoch.
fn idle_reclaim_has_spare_buffers<S: NetStack + ?Sized, B: ReplyPoolBridge + ?Sized>(
    stack: &S,
    udp_bridge: &B,
    dns_interceptor: Option<&DnsInterceptor>,
) -> bool {
    stack.has_spare_pool_buffers()
        || udp_bridge.has_reply_pool_buffers()
        || dns_interceptor.is_some_and(|dns| dns.has_idle_keepalive_pools())
}

/// Clears every spare pool at the idle-reclaim deadline. DNS drops only
/// idle pooled sockets; in-flight queries keep theirs (the pool
/// generation rejects their return).
fn clear_idle_spare_pools<S: NetStack + ?Sized, B: ReplyPoolBridge + ?Sized>(
    stack: &mut S,
    udp_bridge: &B,
    dns_interceptor: Option<&DnsInterceptor>,
) {
    stack.clear_spare_pools();
    udp_bridge.clear_reply_pool();
    if let Some(dns) = dns_interceptor {
        dns.clear_keepalive_pools();
    }
}

/// Minimum gap between two network-change v2 warm reconnects. Bounds
/// network-flap storms to one attempt per window.
const WARM_COOLDOWN_MS: u64 = 3_000;

/// Which event may trigger a speculative v2 warm reconnect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WarmTrigger {
    /// The network changed and the reset transport wants a warm Control dial.
    NetworkChange,
}

/// Lock-free cooldown and failure-streak gate for v2 warm reconnects.
struct WarmBurstGate {
    /// Elapsed ms since `engine_start` + 1 of the last warm stamp (`0` = never).
    last_warm_ms_plus_one: AtomicU64,
    /// Consecutive speculative warm failures, kept separate from
    /// `TunnelActivity`'s user-dial streak: warm failures suppress only
    /// further warming, never user dials.
    warm_failure_streak: AtomicU64,
    /// Elapsed ms + 1 of the last warm failure (`0` = none yet).
    warm_last_failure_ms_plus_one: AtomicU64,
    #[cfg(test)]
    spawned_warms: AtomicU64,
    engine_start: Instant,
}

impl WarmBurstGate {
    fn new(engine_start: Instant) -> Self {
        Self {
            last_warm_ms_plus_one: AtomicU64::new(0),
            warm_failure_streak: AtomicU64::new(0),
            warm_last_failure_ms_plus_one: AtomicU64::new(0),
            #[cfg(test)]
            spawned_warms: AtomicU64::new(0),
            engine_start,
        }
    }

    fn cooldown_ms_for(&self, _trigger: WarmTrigger) -> u64 {
        WARM_COOLDOWN_MS
    }

    fn warm_cooldown_elapsed_for(&self, trigger: WarmTrigger) -> bool {
        let now_ms = u64::try_from(self.engine_start.elapsed().as_millis()).unwrap_or(u64::MAX - 1);
        let stamp = self.last_warm_ms_plus_one.load(Ordering::Acquire);
        stamp == 0 || now_ms.saturating_sub(stamp - 1) >= self.cooldown_ms_for(trigger)
    }

    /// Atomically stamps the warm cooldown when it has elapsed. Stamping is
    /// the admission itself, so racing warm tasks cannot exceed the window.
    fn try_stamp_warm(&self, trigger: WarmTrigger) -> bool {
        let now_ms = u64::try_from(self.engine_start.elapsed().as_millis()).unwrap_or(u64::MAX - 1);
        let cooldown_ms = self.cooldown_ms_for(trigger);
        let stamp = now_ms.saturating_add(1);
        loop {
            let previous = self.last_warm_ms_plus_one.load(Ordering::Acquire);
            if previous != 0 && now_ms.saturating_sub(previous - 1) < cooldown_ms {
                return false;
            }
            if self
                .last_warm_ms_plus_one
                .compare_exchange(previous, stamp, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return true;
            }
        }
    }

    /// Records one speculative warm failure in the warm-only streak.
    fn record_warm_failure(&self) {
        let now_ms = u64::try_from(self.engine_start.elapsed().as_millis()).unwrap_or(u64::MAX - 1);
        let previous = self.warm_last_failure_ms_plus_one.load(Ordering::Relaxed);
        if failure_streak_is_stale(previous, now_ms, FAILURE_STREAK_WINDOW) {
            self.warm_failure_streak.store(1, Ordering::Relaxed);
        } else {
            self.warm_failure_streak.fetch_add(1, Ordering::Relaxed);
        }
        self.warm_last_failure_ms_plus_one
            .store(now_ms.saturating_add(1), Ordering::Release);
    }

    /// A successful warm clears only the warm streak, never the user one.
    fn record_warm_success(&self) {
        self.warm_failure_streak.store(0, Ordering::Relaxed);
    }

    /// Warm-only recent streak, `0` once the last failure aged out.
    fn warm_failure_streak_recent(&self) -> u64 {
        let last = self.warm_last_failure_ms_plus_one.load(Ordering::Relaxed);
        if last == 0 {
            return 0;
        }
        let now_ms = u64::try_from(self.engine_start.elapsed().as_millis()).unwrap_or(u64::MAX);
        if failure_streak_is_stale(last, now_ms, FAILURE_STREAK_WINDOW) {
            return 0;
        }
        self.warm_failure_streak.load(Ordering::Relaxed)
    }

    /// `true` when warm failures alone have earned a warming pause.
    fn warm_outage_suppressed(&self) -> bool {
        self.warm_failure_streak_recent() >= OUTAGE_BACKOFF_STREAK
    }
}

/// Spawns one guarded warm v2 Control reconnect after a network reset.
///
/// Matches the network-change warm guards (screen-on, no battery saver,
/// healthy failure streaks, spare dial permit, 3 s network-change cooldown
/// stamped inside the task) and adds a reset-generation check before the
/// stamp plus in the wait, so shutdown, a newer network reset, or a newer
/// transport generation cancels the task before a stale mux can be installed.
/// Screen-off mid-dial also cancels the dial. Warm failures feed only the
/// warm-only streak, never the user-dial failure streak.
#[allow(clippy::too_many_arguments)]
fn maybe_spawn_v2_warm_on_network_change(
    transport: Arc<V2Transport>,
    dial_gate: Arc<DialGate>,
    warm_gate: Arc<WarmBurstGate>,
    activity: Option<Arc<TunnelActivity>>,
    network_reset: Option<watch::Receiver<u64>>,
    shutdown: watch::Receiver<bool>,
) {
    if *shutdown.borrow() {
        return;
    }
    if activity
        .as_deref()
        .is_some_and(|tracker| tracker.is_battery_saver())
    {
        return;
    }
    let baseline_off_generation = activity
        .as_deref()
        .map(|tracker| tracker.screen_off_generation());
    if activity
        .as_deref()
        .is_some_and(|tracker| !tracker.is_interactive())
    {
        debug!("skipping v2 warm reconnect: host is not interactive");
        return;
    }
    if activity.as_deref().is_some_and(|tracker| {
        tracker.recent_failure_streak(FAILURE_STREAK_WINDOW) >= OUTAGE_BACKOFF_STREAK
    }) {
        debug!("skipping v2 warm reconnect: upstream dial failure streak");
        return;
    }
    if warm_gate.warm_outage_suppressed() {
        debug!("skipping v2 warm reconnect: warm dial failure streak");
        return;
    }
    if !warm_gate.warm_cooldown_elapsed_for(WarmTrigger::NetworkChange) {
        debug!("skipping v2 warm reconnect: warm cooldown has not elapsed");
        return;
    }
    let Ok(dial_permit) = Arc::clone(&dial_gate.permits).try_acquire_owned() else {
        return;
    };
    if dial_gate.permits.available_permits() < 1 {
        return;
    }
    let expected_generation = transport.generation();
    let mut interactive_rx = activity
        .as_ref()
        .map(|tracker| tracker.subscribe_interactive());
    #[cfg(test)]
    warm_gate.spawned_warms.fetch_add(1, Ordering::Relaxed);
    let mut generation_rx = transport.subscribe_generation();
    tokio::spawn(async move {
        let _dial_permit = dial_permit;
        if activity.as_deref().is_some_and(|tracker| {
            !tracker.is_interactive()
                || tracker.is_battery_saver()
                || baseline_off_generation
                    .is_some_and(|baseline| tracker.screen_off_generation() != baseline)
        }) {
            return;
        }
        if activity.as_deref().is_some_and(|tracker| {
            tracker.recent_failure_streak(FAILURE_STREAK_WINDOW) >= OUTAGE_BACKOFF_STREAK
        }) || warm_gate.warm_outage_suppressed()
        {
            return;
        }
        // A newer reset may have landed before this task ran; return before
        // stamping so a stale task never burns the cooldown of the new reset.
        if *generation_rx.borrow() != expected_generation {
            return;
        }
        if !warm_gate.try_stamp_warm(WarmTrigger::NetworkChange) {
            return;
        }
        let mut network_reset = network_reset;
        let mut shutdown = shutdown;
        tokio::select! {
            biased;
            () = async {
                match interactive_rx.as_mut() {
                    Some(rx) => {
                        wait_interactive_off(rx, baseline_off_generation.unwrap_or(0)).await
                    }
                    None => std::future::pending::<()>().await,
                }
            } => {}
            () = wait_shutdown(&mut shutdown) => {}
            Ok(()) = async {
                match network_reset.as_mut() {
                    Some(rx) => rx.changed().await,
                    None => std::future::pending().await,
                }
            } => {}
            () = async {
                loop {
                    if *generation_rx.borrow() != expected_generation {
                        return;
                    }
                    if generation_rx.changed().await.is_err() {
                        return;
                    }
                }
            } => {}
            res = transport.warm_connect(expected_generation) => match res {
                Ok(()) => {
                    warm_gate.record_warm_success();
                    debug!("beam v2 warm Control reconnect succeeded");
                }
                Err(err) => {
                    if transport.generation() == expected_generation {
                        warm_gate.record_warm_failure();
                    }
                    debug!(error = %err, "beam v2 warm Control reconnect failed");
                }
            },
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn spawn_tcp_relay(
    mut conn: AcceptedTcpStream,
    permits: Arc<Semaphore>,
    dial_gate: Arc<DialGate>,
    mut network_reset: Option<watch::Receiver<u64>>,
    activity: Option<Arc<TunnelActivity>>,
    drops: Arc<DropCounters>,
    relay_idle: Option<Duration>,
    relay_activity_registry: Option<Arc<RelayActivityRegistry>>,
    v2_transport: Arc<V2Transport>,
    mut shutdown: watch::Receiver<bool>,
) {
    let Ok(permit) = permits.try_acquire_owned() else {
        debug!(dst = %conn.dst, "TCP connection limit reached; aborting with RST");
        if let Some(suppressed) = TCP_LIMIT_LOG.allow() {
            warn!(
                dst = %conn.dst,
                suppressed,
                "TCP connection limit reached; resetting new flow"
            );
        }
        drops.tcp_limit.incr();
        conn.stream.abort();
        return;
    };

    tokio::spawn(async move {
        let permit = permit;
        // The engine can stop between the spawn and this first poll; abort the
        // local flow instead of leaving a detached task behind.
        if *shutdown.borrow() {
            conn.stream.abort();
            return;
        }
        let dial_permit = tokio::select! {
            biased;
            () = wait_shutdown(&mut shutdown) => {
                conn.stream.abort();
                return;
            }
            Ok(()) = async {
                match network_reset.as_mut() {
                    Some(rx) => rx.changed().await,
                    None => std::future::pending().await,
                }
            } => {
                conn.stream.abort();
                return;
            }
            slot = acquire_dial_permit(&dial_gate, activity.as_deref(), &drops) => {
                match slot {
                    Some(slot) => slot,
                    None => {
                        debug!(
                            dst = %conn.dst,
                            "upstream dial throttled by outage backoff or timeout; resetting flow"
                        );
                        conn.stream.abort();
                        return;
                    }
                }
            }
        };
        // Split before dialing so cancellation can abort the local write half.
        let (tun_r, mut tun_w) = conn.stream.into_split();
        let admission = if dial_permit.is_outage_probe() {
            crate::v2_transport::V2GateAdmission::OutageProbe
        } else {
            crate::v2_transport::V2GateAdmission::Normal
        };
        let res = tokio::select! {
            biased;
            () = wait_shutdown(&mut shutdown) => {
                drop(dial_permit);
                tun_w.abort();
                return;
            }
            Ok(()) = async {
                match network_reset.as_mut() {
                    Some(rx) => rx.changed().await,
                    None => std::future::pending().await,
                }
            } => {
                drop(dial_permit);
                tun_w.abort();
                return;
            }
            res = v2_transport.open_tcp_admitted(conn.dst, admission) => res,
        };
        drop(dial_permit);
        let (upstream, write_idle) = match res {
            Ok(stream) => {
                let write_idle = relay_write_idle(relay_idle, v2_transport.config().idle_timeout());
                (stream, write_idle)
            }
            Err(err) => {
                debug!(dst = %conn.dst, error = %err, "v2 upstream stream open failed");
                if let Some(suppressed) = DIAL_FAILURE_LOG.allow() {
                    warn!(
                        dst = %conn.dst,
                        error = %err,
                        suppressed,
                        "v2 upstream stream open failed; resetting local flow"
                    );
                }
                tun_w.abort();
                return;
            }
        };

        let _flow_guard = activity.as_ref().map(TunnelActivity::enter_tcp_flow);
        let c2s_tracker = activity.clone();
        let s2c_tracker = activity.clone();

        // Push-safe mode unbounds reads only; otherwise one clock covers both
        // directions. Writes keep a bounded deadline in both modes.
        let relay_activity = relay_idle.map(RelayIdle::new);
        // Let the engine loop refresh this flow's clock for stack segments
        // (pure ACKs, keepalive probes) that never become relay chunks. The
        // guard unregisters when this task ends.
        let relay_activity_registration =
            match (relay_activity_registry.as_ref(), relay_activity.as_ref()) {
                (Some(registry), Some(clock)) => Some(registry.register(
                    (
                        conn.src.ip(),
                        conn.src.port(),
                        conn.dst.ip(),
                        conn.dst.port(),
                    ),
                    clock.clone(),
                )),
                _ => None,
            };
        let (up_r, mut up_w) = tokio::io::split(upstream);

        // Fires only on an abnormal client-to-server exit (write/flush error or
        // write timeout), so a normal client EOF still drains the download
        // direction and keeps TCP half-close working.
        let c2s_aborted = Notify::new();
        let mut upstream_shutdown = UpstreamShutdown::new(activity.clone());

        let c2s = relay_c2s(
            tun_r,
            &mut up_w,
            conn.dst,
            relay_idle,
            relay_activity.as_ref(),
            c2s_tracker,
            write_idle,
            &c2s_aborted,
            &mut upstream_shutdown,
        );

        let s2c = relay_s2c(
            tun_w,
            up_r,
            conn.dst,
            relay_idle,
            relay_activity.as_ref(),
            s2c_tracker,
            write_idle,
            &c2s_aborted,
        );

        let exit = tokio::select! {
            biased;
            () = wait_shutdown(&mut shutdown) => TcpRelayExit::Shutdown,
            Ok(()) = async {
                match network_reset.as_mut() {
                    Some(rx) => rx.changed().await,
                    None => std::future::pending().await,
                }
            } => TcpRelayExit::NetworkReset,
            _ = async { tokio::join!(c2s, s2c) } => TcpRelayExit::Complete,
        };
        // Unregister before the bounded half-close so a segment arriving
        // during shutdown cannot extend a relay that has already decided to
        // end, and the entry is gone before the permit is released below.
        drop(relay_activity_registration);
        finish_tcp_relay(permit, exit, &mut upstream_shutdown, &mut up_w).await;
    });
}

/// One client-to-server upload batch built from the first received chunk and
/// any immediately queued chunks.
struct C2sBatch {
    /// First chunk's owned buffer when the batch was not coalesced into
    /// `scratch`; `None` means `scratch` holds the coalesced bytes.
    direct: Option<Vec<u8>>,
}

/// Keeps a direct chunk buffer in a guard so cancellation at the upstream
/// write await also recycles it into the relay pool.
struct DirectBatchBuf<'a> {
    reader: &'a TunTcpReader,
    buf: Option<Vec<u8>>,
}

impl<'a> DirectBatchBuf<'a> {
    fn new(reader: &'a TunTcpReader, buf: Vec<u8>) -> Self {
        Self {
            reader,
            buf: Some(buf),
        }
    }

    fn as_slice(&self) -> Option<&[u8]> {
        self.buf.as_deref()
    }
}

impl Drop for DirectBatchBuf<'_> {
    fn drop(&mut self) {
        if let Some(buf) = self.buf.take() {
            self.reader.return_buf(buf);
        }
    }
}

/// Copies a chunk into `scratch`, returns its buffer to the relay pool, and
/// keeps its credit span in byte order.
fn append_coalesced_chunk(
    chunk: UploadChunk,
    scratch: &mut Vec<u8>,
    reader: &TunTcpReader,
    credits: &mut VecDeque<InFlightCredit>,
) {
    let (buf, credit) = chunk.into_parts();
    scratch.extend_from_slice(&buf);
    reader.return_buf(buf);
    credits.push_back(credit);
}

/// Builds one upload batch from `first` and any immediately queued chunks up
/// to [`C2S_COALESCE_TARGET`].
///
/// Returns a direct batch (leaving `scratch` empty) when `first` alone already
/// fills a whole window or no second chunk is queued, so single-chunk writes go
/// out directly from the caller's buffer without an extra copy. Otherwise
/// copies every included chunk into `scratch`, returns those buffers to the
/// relay pool, and retains their credits in byte order. The bound is checked on
/// the accumulated length, never on `first` alone.
fn coalesce_c2s(
    first: UploadChunk,
    scratch: &mut Vec<u8>,
    reader: &mut TunTcpReader,
    credits: &mut VecDeque<InFlightCredit>,
) -> C2sBatch {
    scratch.clear();
    credits.clear();
    if first.len() >= C2S_COALESCE_TARGET {
        let (data, credit) = first.into_parts();
        credits.push_back(credit);
        return C2sBatch { direct: Some(data) };
    }
    let Some(second) = reader.try_recv_chunk() else {
        let (data, credit) = first.into_parts();
        credits.push_back(credit);
        return C2sBatch { direct: Some(data) };
    };
    append_coalesced_chunk(first, scratch, reader, credits);
    append_coalesced_chunk(second, scratch, reader, credits);
    while scratch.len() < C2S_COALESCE_TARGET {
        let Some(chunk) = reader.try_recv_chunk() else {
            break;
        };
        append_coalesced_chunk(chunk, scratch, reader, credits);
    }
    C2sBatch { direct: None }
}

/// Returns `true` when a failure recorded at `previous_ms_plus_one` is too old
/// to extend the current streak, so the new failure must start a fresh one.
fn failure_streak_is_stale(previous_ms_plus_one: u64, now_ms: u64, window: Duration) -> bool {
    if previous_ms_plus_one == 0 {
        return true;
    }
    now_ms.saturating_sub(previous_ms_plus_one - 1)
        > u64::try_from(window.as_millis()).unwrap_or(u64::MAX)
}

/// Returns the absolute deadline the engine timer must be reset to, or `None`
/// while the armed timer is already the earliest wakeup.
fn rearm_deadline(armed: Option<Instant>, now: Instant, delay_ms: Option<u64>) -> Option<Instant> {
    // Absurd direct-API deadlines can saturate the delay at `u64::MAX`;
    // adding it overflows the timer wheel's range, so clamp the arm to
    // about a year out (device/stack wakeups still drive the loop, and
    // the next pass re-arms from the then-current deadline).
    let deadline = now + Duration::from_millis(delay_ms?.min(31_536_000_000));
    match armed {
        Some(armed) if armed <= deadline => None,
        _ => Some(deadline),
    }
}

/// Applies one UDP scan result to the sticky sweep deadline.
fn update_udp_sweep_after_scan(
    next_udp_sweep_at: &mut Option<Instant>,
    swept: bool,
    interval_ms: Option<u64>,
    now: Instant,
) -> Option<u64> {
    if swept {
        *next_udp_sweep_at = None;
    }
    update_udp_sweep_deadline(next_udp_sweep_at, interval_ms, now)
}

/// Updates the sticky UDP sweep deadline, shortening it whenever a more urgent
/// wakeup interval (such as a UDP reconnect backoff retry) is requested. A
/// deadline already due is replaced, not kept, so it cannot re-arm a 1 ms timer.
fn update_udp_sweep_deadline(
    next_udp_sweep_at: &mut Option<Instant>,
    interval_ms: Option<u64>,
    now: Instant,
) -> Option<u64> {
    match interval_ms {
        Some(interval_ms) => {
            let candidate = now + Duration::from_millis(interval_ms);
            let deadline = match *next_udp_sweep_at {
                // A deadline already due was not swept (for example, an active
                // session refreshed its idle clock); keep the fresh candidate.
                Some(existing) if existing > now => existing.min(candidate),
                _ => candidate,
            };
            *next_udp_sweep_at = Some(deadline);
            Some(deadline.saturating_duration_since(now).as_millis() as u64)
        }
        None => {
            *next_udp_sweep_at = None;
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::MemoryTun;
    use crate::packet::build_ip_tcp_packet_slices;
    use crate::stack::{FlowWaker, RelayBufPool, TunTcpStream};
    use crate::udp::ReplyBufPool;
    use std::net::Ipv6Addr;
    use std::sync::atomic::AtomicUsize;

    fn test_failure() -> DialFailure {
        DialFailure {
            stage: DialFailureStage::TcpConnect,
            kind: DialFailureKind::Refused,
        }
    }

    const TEST_V2_LINK: &str = "beam2://\
AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dw@203.0.113.10:8443?sni=whatsapp.net&\
pin=ERERERERERERERERERERERERERERERERERERERERERE";

    fn test_v2_transport() -> V2Transport {
        let parsed = beam_core::v2::link::parse(TEST_V2_LINK).expect("test v2 link");
        let config = Arc::new(
            V2EngineConfig::from_link(
                &parsed,
                [SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1)],
                None,
            )
            .expect("v2 engine config"),
        );
        V2Transport::new(config, None, Arc::new(DropCounters::default()))
    }

    /// A v2 UDP NAT bridge with no server to dial, for reply-drain tests.
    fn test_udp_bridge() -> (V2UdpNatBridge, mpsc::Receiver<Vec<u8>>) {
        let (tun_tx, tun_rx) = mpsc::channel(8);
        let bridge = V2UdpNatBridge::new(
            test_v2_transport(),
            UdpBridgeConfig::default(),
            tun_tx,
            Arc::new(Notify::new()),
            Arc::new(DropCounters::default()),
            None,
        );
        (bridge, tun_rx)
    }

    struct PollCounter(Arc<AtomicU64>);

    impl std::future::Future for PollCounter {
        type Output = ();

        fn poll(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<()> {
            self.0.fetch_add(1, Ordering::Relaxed);
            std::task::Poll::Pending
        }
    }

    struct PendingShutdownSink {
        calls: Arc<AtomicU64>,
        armed: Arc<AtomicU64>,
    }

    impl PendingShutdownSink {
        fn new(calls: Arc<AtomicU64>) -> Self {
            Self {
                calls,
                armed: Arc::new(AtomicU64::new(1)),
            }
        }

        fn arm(&self) {
            self.armed.store(1, Ordering::Release);
        }
    }

    impl tokio::io::AsyncWrite for PendingShutdownSink {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            if self.armed.swap(0, Ordering::AcqRel) == 1 {
                self.calls.fetch_add(1, Ordering::Relaxed);
            }
            std::task::Poll::Pending
        }
    }

    #[test]
    fn tun_dns_tcp_predicate_matches_only_the_configured_peer_port() {
        let peer = Ipv4Addr::new(172, 19, 0, 2);
        let other = Ipv4Addr::new(172, 19, 0, 3);
        assert!(is_tun_dns_tcp_target(
            SocketAddr::new(IpAddr::V4(peer), 53),
            Some(peer)
        ));
        assert!(!is_tun_dns_tcp_target(
            SocketAddr::new(IpAddr::V4(peer), 54),
            Some(peer)
        ));
        assert!(!is_tun_dns_tcp_target(
            SocketAddr::new(IpAddr::V4(other), 53),
            Some(peer)
        ));
        assert!(!is_tun_dns_tcp_target(
            SocketAddr::new(IpAddr::V4(peer), 53),
            None
        ));
    }

    #[test]
    fn tun_dns_tcp_packet_predicate_allows_only_the_peer_syn() {
        let peer = Ipv4Addr::new(172, 19, 0, 2);
        let src = IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1));
        let packet = |dst: Ipv4Addr, port: u16| {
            build_ip_tcp_packet_slices(
                src,
                54_000,
                IpAddr::V4(dst),
                port,
                1,
                0,
                0x02,
                65_535,
                &[],
                &[],
                &[],
            )
            .expect("test TCP packet")
        };
        let raw = packet(peer, 53);
        assert!(is_tun_dns_tcp_packet(
            &parse_ip(&raw).expect("test IP packet"),
            Some(peer)
        ));
        let raw = packet(peer, 54);
        assert!(!is_tun_dns_tcp_packet(
            &parse_ip(&raw).expect("test IP packet"),
            Some(peer)
        ));
        let raw = packet(Ipv4Addr::new(172, 19, 0, 3), 53);
        assert!(!is_tun_dns_tcp_packet(
            &parse_ip(&raw).expect("test IP packet"),
            Some(peer)
        ));
        let raw = packet(peer, 53);
        assert!(!is_tun_dns_tcp_packet(
            &parse_ip(&raw).expect("test IP packet"),
            None
        ));
    }

    #[test]
    fn tun_dns_dot_packet_predicate_matches_only_the_configured_peer_853() {
        let peer = Ipv4Addr::new(172, 19, 0, 2);
        let src = IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1));
        let packet = |dst: Ipv4Addr, port: u16| {
            build_ip_tcp_packet_slices(
                src,
                54_000,
                IpAddr::V4(dst),
                port,
                1,
                0,
                0x02,
                65_535,
                &[],
                &[],
                &[],
            )
            .expect("test TCP packet")
        };
        let raw = packet(peer, 853);
        assert!(is_tun_dns_dot_packet(
            &parse_ip(&raw).expect("test IP packet"),
            Some(peer)
        ));
        let raw = packet(peer, 443);
        assert!(!is_tun_dns_dot_packet(
            &parse_ip(&raw).expect("test IP packet"),
            Some(peer)
        ));
        let raw = packet(Ipv4Addr::new(172, 19, 0, 3), 853);
        assert!(!is_tun_dns_dot_packet(
            &parse_ip(&raw).expect("test IP packet"),
            Some(peer)
        ));
        let raw = packet(peer, 853);
        assert!(!is_tun_dns_dot_packet(
            &parse_ip(&raw).expect("test IP packet"),
            None
        ));
    }

    #[tokio::test]
    async fn reply_drain_matches_a_sustained_reject_enqueue_rate() {
        let (_peer, mut device) = MemoryTun::pair(1500, TUN_TX_CHANNEL_CAP * 2);
        let (tx, mut rx) = mpsc::channel(TUN_TX_CHANNEL_CAP);
        let (udp_bridge, _tun_rx) = test_udp_bridge();
        let iterations = 8;
        let drops = DropCounters::default();
        for tick in 0..iterations {
            for i in 0..RX_BATCH_MAX {
                tx.try_send(vec![(tick * RX_BATCH_MAX + i) as u8])
                    .expect("one inbound batch fits the bounded reply queue");
            }
            drain_reply_queue(&mut device, &mut rx, &drops, &udp_bridge)
                .await
                .expect("drain");
        }

        assert!(
            rx.try_recv().is_err(),
            "one drain per inbound batch must empty the reply queue"
        );
        assert_eq!(drops.snapshot().tun_tx_full, 0, "no reply may drop");
    }

    fn guarded_test_stream(
        chunks: Vec<Vec<u8>>,
    ) -> (
        TunTcpReader,
        TunTcpWriter,
        Arc<AtomicUsize>,
        Arc<RelayBufPool>,
    ) {
        guarded_test_stream_with_flow_waker(chunks, None)
    }

    fn guarded_test_stream_with_flow_waker(
        chunks: Vec<Vec<u8>>,
        flow_waker: Option<Arc<dyn FlowWaker>>,
    ) -> (
        TunTcpReader,
        TunTcpWriter,
        Arc<AtomicUsize>,
        Arc<RelayBufPool>,
    ) {
        let (stack_tx, stack_rx) = mpsc::channel::<Vec<u8>>(chunks.len().max(1));
        let (to_stack_tx, _to_stack_rx) = mpsc::channel::<Vec<u8>>(4);
        let counter = Arc::new(AtomicUsize::new(0));
        for chunk in chunks {
            counter.fetch_add(chunk.len(), Ordering::AcqRel);
            stack_tx
                .try_send(chunk)
                .expect("test chunk must fit the bounded test channel");
        }
        drop(stack_tx);
        let pool = RelayBufPool::new();
        let stream = TunTcpStream::new_with_accounting(
            stack_rx,
            to_stack_tx,
            Arc::new(Notify::new()),
            flow_waker,
            Some(Arc::clone(&counter)),
            None,
            Arc::clone(&pool),
        );
        let (reader, writer) = stream.into_split();
        (reader, writer, counter, pool)
    }

    fn guarded_chunk(byte: u8, len: usize) -> Vec<u8> {
        let mut buf = Vec::with_capacity(4096);
        buf.resize(len, byte);
        buf
    }

    struct CountingFlowWaker(AtomicUsize);

    impl FlowWaker for CountingFlowWaker {
        fn wake(&self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    struct CreditTrackingSink {
        step: usize,
        tick: Duration,
        sleep: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
        written: usize,
        accepted: Vec<u8>,
        counter: Arc<AtomicUsize>,
        observations: Vec<(usize, usize)>,
    }

    impl CreditTrackingSink {
        fn new(counter: Arc<AtomicUsize>, step: usize, tick: Duration) -> Self {
            Self {
                step,
                tick,
                sleep: None,
                written: 0,
                accepted: Vec::new(),
                counter,
                observations: Vec::new(),
            }
        }
    }

    impl tokio::io::AsyncWrite for CreditTrackingSink {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            let this = self.get_mut();
            if buf.is_empty() {
                return std::task::Poll::Ready(Ok(0));
            }
            let tick = this.tick;
            let sleep = this
                .sleep
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(tick)));
            if std::future::Future::poll(sleep.as_mut(), cx).is_pending() {
                return std::task::Poll::Pending;
            }
            this.sleep = None;
            let observed = this.counter.load(Ordering::Acquire);
            this.observations.push((this.written, observed));
            let n = buf.len().min(this.step);
            this.accepted.extend_from_slice(&buf[..n]);
            this.written += n;
            std::task::Poll::Ready(Ok(n))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn c2s_coalescing_stops_once_the_target_is_reached() {
        let chunk_len = C2S_COALESCE_TARGET / 2;
        let chunks = vec![
            guarded_chunk(0x11, 1024),
            guarded_chunk(0xab, chunk_len),
            guarded_chunk(0xcd, chunk_len),
            guarded_chunk(0xef, 1024),
        ];
        let (mut reader, _writer, counter, _pool) = guarded_test_stream(chunks);
        let first = reader.recv_chunk().await.expect("first chunk");
        let mut scratch = Vec::new();
        let mut credits = VecDeque::new();
        let C2sBatch { direct } = coalesce_c2s(first, &mut scratch, &mut reader, &mut credits);

        assert!(direct.is_none(), "small chunks must be copied into scratch");
        assert!(scratch.starts_with(&[0x11u8; 1024]));
        assert_eq!(
            scratch.len(),
            1024 + 2 * chunk_len,
            "the bound must be checked on the accumulated length, not on the first chunk"
        );
        let credit_lens: Vec<usize> = credits.iter().map(InFlightCredit::remaining).collect();
        assert_eq!(
            credit_lens,
            vec![1024, chunk_len, chunk_len],
            "credits must stay in byte order"
        );
        assert!(
            reader.has_queued(),
            "coalescing must stop once the target is reached"
        );
        release_credits(&mut credits);
        assert_eq!(
            counter.load(Ordering::Acquire),
            1024,
            "releasing the batch leaves only the queued chunk's credit"
        );
        let mut rest = reader.recv_chunk().await.expect("remaining chunk");
        assert_eq!(rest.len(), 1024);
        assert_eq!(rest.accept(1024), 1024);
        assert_eq!(counter.load(Ordering::Acquire), 0);

        // A chunk that already fills a window is written without a copy or a pull.
        let chunks = vec![
            guarded_chunk(0x77, C2S_COALESCE_TARGET),
            guarded_chunk(0x88, 1024),
        ];
        let (mut reader, _writer, counter, _pool) = guarded_test_stream(chunks);
        let big = reader.recv_chunk().await.expect("big chunk");
        let mut scratch = Vec::new();
        let mut credits = VecDeque::new();
        let C2sBatch { direct } = coalesce_c2s(big, &mut scratch, &mut reader, &mut credits);
        let direct = direct.expect("oversize chunk must be written directly");
        assert_eq!(direct.len(), C2S_COALESCE_TARGET);
        assert!(scratch.is_empty());
        assert_eq!(credits.len(), 1);
        assert!(
            reader.has_queued(),
            "an oversize chunk must not pull more data"
        );
        release_credits(&mut credits);
        let rest = reader.recv_chunk().await.expect("queued second chunk");
        assert_eq!(rest.len(), 1024);
        assert_eq!(
            counter.load(Ordering::Acquire),
            1024,
            "only the second chunk stays charged"
        );
        drop(rest);
        assert_eq!(counter.load(Ordering::Acquire), 0);

        // An empty queue leaves the first chunk alone without copying into `scratch`.
        let chunks = vec![guarded_chunk(0x55, 1024)];
        let (mut reader, _writer, counter, _pool) = guarded_test_stream(chunks);
        let first = reader.recv_chunk().await.expect("first chunk");
        let mut scratch = Vec::new();
        let mut credits = VecDeque::new();
        let C2sBatch { direct } = coalesce_c2s(first, &mut scratch, &mut reader, &mut credits);
        assert_eq!(direct.expect("single chunk direct").len(), 1024);
        assert!(scratch.is_empty());
        assert_eq!(credits.len(), 1);
        release_credits(&mut credits);
        assert_eq!(counter.load(Ordering::Acquire), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn relay_c2s_releases_credit_as_upstream_accepts() {
        const CHUNK: usize = 1024;
        let data = vec![0x5au8; CHUNK];
        let (tun_r, _writer, counter, _pool) = guarded_test_stream(vec![data.clone()]);
        let write_idle = Duration::from_millis(50);
        let mut sink = CreditTrackingSink::new(Arc::clone(&counter), 128, Duration::from_millis(5));
        let c2s_aborted = Notify::new();
        let mut shutdown = UpstreamShutdown::default();
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        timeout(
            Duration::from_secs(5),
            relay_c2s(
                tun_r,
                &mut sink,
                dst,
                None,
                None,
                None,
                write_idle,
                &c2s_aborted,
                &mut shutdown,
            ),
        )
        .await
        .expect("relay must finish");
        assert_eq!(sink.written, CHUNK);
        assert_eq!(sink.accepted, data);
        assert!(!sink.observations.is_empty());
        for &(written_before, observed) in &sink.observations {
            assert!(
                observed >= CHUNK - written_before,
                "credit must never be released ahead of write acceptance before written={written_before}"
            );
        }
        assert_eq!(
            counter.load(Ordering::Acquire),
            0,
            "all credit must be released after the write completes"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn relay_c2s_coalesces_multiple_guarded_chunks_preserving_credit_order() {
        let chunks = vec![
            guarded_chunk(0x11, 100),
            guarded_chunk(0x22, 200),
            guarded_chunk(0x33, 300),
        ];
        let total: usize = chunks.iter().map(Vec::len).sum();
        let mut expected = Vec::with_capacity(total);
        for chunk in &chunks {
            expected.extend_from_slice(chunk);
        }
        let (tun_r, _writer, counter, pool) = guarded_test_stream(chunks);
        let write_idle = Duration::from_millis(50);
        // 64 bytes per step crosses both coalesced chunk boundaries (100, 300).
        let mut sink = CreditTrackingSink::new(Arc::clone(&counter), 64, Duration::from_millis(5));
        let c2s_aborted = Notify::new();
        let mut shutdown = UpstreamShutdown::default();
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        timeout(
            Duration::from_secs(5),
            relay_c2s(
                tun_r,
                &mut sink,
                dst,
                None,
                None,
                None,
                write_idle,
                &c2s_aborted,
                &mut shutdown,
            ),
        )
        .await
        .expect("relay must finish");
        assert_eq!(sink.written, total);
        assert_eq!(sink.accepted, expected);
        assert!(!sink.observations.is_empty());
        for &(written_before, observed) in &sink.observations {
            assert!(
                observed >= total - written_before,
                "credit must never be released ahead of write acceptance before written={written_before}"
            );
        }
        assert_eq!(counter.load(Ordering::Acquire), 0);
        let mut returned = 0usize;
        while pool.take_at_least(4096).is_some() {
            returned += 1;
        }
        assert_eq!(
            returned, 3,
            "coalesced chunk buffers must return to the relay pool"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn relay_c2s_wakes_stack_once_per_upload_batch() {
        let data = vec![0x5au8; 1024];
        let waker = Arc::new(CountingFlowWaker(AtomicUsize::new(0)));
        let flow_waker: Arc<dyn FlowWaker> = Arc::clone(&waker) as Arc<dyn FlowWaker>;
        let (tun_r, _writer, counter, _pool) =
            guarded_test_stream_with_flow_waker(vec![data], Some(flow_waker));
        let write_idle = Duration::from_millis(50);
        let mut sink = CreditTrackingSink::new(Arc::clone(&counter), 128, Duration::from_millis(5));
        let c2s_aborted = Notify::new();
        let mut shutdown = UpstreamShutdown::default();
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        timeout(
            Duration::from_secs(5),
            relay_c2s(
                tun_r,
                &mut sink,
                dst,
                None,
                None,
                None,
                write_idle,
                &c2s_aborted,
                &mut shutdown,
            ),
        )
        .await
        .expect("relay must finish");
        assert_eq!(
            sink.observations.len(),
            8,
            "one 1024-byte batch, 128 bytes per step"
        );
        assert_eq!(
            waker.0.load(Ordering::Relaxed),
            1,
            "every write step of one batch must coalesce into one stack wake"
        );
        assert_eq!(counter.load(Ordering::Acquire), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_relay_c2s_releases_credit_and_returns_direct_buffer() {
        let (tun_r, _writer, counter, pool) = guarded_test_stream(vec![guarded_chunk(0x66, 512)]);
        let write_idle = Duration::from_millis(50);
        let calls = Arc::new(AtomicU64::new(0));
        let mut sink = StalledUpstream::new(calls);
        let c2s_aborted = Notify::new();
        let mut shutdown = UpstreamShutdown::default();
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        let cancelled = timeout(
            Duration::from_millis(10),
            relay_c2s(
                tun_r,
                &mut sink,
                dst,
                None,
                None,
                None,
                write_idle,
                &c2s_aborted,
                &mut shutdown,
            ),
        )
        .await;
        assert!(
            cancelled.is_err(),
            "the stalled write must still be pending when the relay is cancelled"
        );
        assert_eq!(
            counter.load(Ordering::Acquire),
            0,
            "cancelling the relay must drop the batch's remaining credit"
        );
        assert!(
            pool.take_at_least(4096).is_some(),
            "cancelling the relay must return the direct batch buffer to the pool"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn relay_c2s_timeout_releases_remaining_credit_and_aborts() {
        let (tun_r, _writer, counter, pool) = guarded_test_stream(vec![guarded_chunk(0x44, 512)]);
        let write_idle = Duration::from_millis(50);
        let calls = Arc::new(AtomicU64::new(0));
        let mut sink = StalledUpstream::new(Arc::clone(&calls));
        let c2s_aborted = Notify::new();
        let mut shutdown = UpstreamShutdown::default();
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        timeout(
            Duration::from_secs(5),
            relay_c2s(
                tun_r,
                &mut sink,
                dst,
                None,
                None,
                None,
                write_idle,
                &c2s_aborted,
                &mut shutdown,
            ),
        )
        .await
        .expect("stalled relay must abort at the write timeout");
        assert_eq!(
            counter.load(Ordering::Acquire),
            0,
            "write timeout must release remaining credit"
        );
        timeout(Duration::from_millis(1), c2s_aborted.notified())
            .await
            .expect("write timeout must notify c2s_aborted");
        assert!(
            pool.take_at_least(4096).is_some(),
            "direct chunk buffer must return to the relay pool on timeout"
        );
    }

    #[test]
    fn failure_streak_ages_out_after_the_window() {
        let window = FAILURE_STREAK_WINDOW;
        // No previous failure always starts a fresh streak.
        assert!(failure_streak_is_stale(0, 5_000, window));
        // Within the window the streak keeps growing (boundary included).
        assert!(!failure_streak_is_stale(1_001, 2_000, window));
        assert!(!failure_streak_is_stale(1_001, 31_000, window));
        assert!(failure_streak_is_stale(1_001, 31_001, window));

        // An aged activity resets the counter instead of reviving the old streak.
        let aged = TunnelActivity {
            origin: Instant::now() - window - Duration::from_secs(1),
            ..TunnelActivity::new()
        };
        aged.record_dial_failure(test_failure());
        assert_eq!(aged.consecutive_failure_count(), 1);
        // Pretend the last failure was the very first millisecond of the process.
        aged.last_failure_ms_plus_one.store(1, Ordering::Relaxed);
        aged.record_dial_failure(test_failure());
        assert_eq!(
            aged.consecutive_failure_count(),
            1,
            "a failure over the streak window old must not extend the streak"
        );
        assert_eq!(aged.dial_failure_count(), 2);

        // Back-to-back failures still accumulate and report the latest stage.
        let activity = TunnelActivity::new();
        activity.record_dial_failure(test_failure());
        activity.record_dial_failure(DialFailure {
            stage: DialFailureStage::TlsHandshake,
            kind: DialFailureKind::Other,
        });
        assert_eq!(activity.consecutive_failure_count(), 2);
        assert_eq!(
            activity.recent_failure(Duration::from_secs(5)),
            Some(DialFailure {
                stage: DialFailureStage::TlsHandshake,
                kind: DialFailureKind::Other,
            })
        );
    }

    #[test]
    fn udp_sweep_deadline_shrinks_when_backoff_interval_is_shorter() {
        let now = Instant::now();
        let mut deadline = None;

        // Initial idle session sweep sets a 5s deadline.
        let d1 = update_udp_sweep_deadline(&mut deadline, Some(5_000), now);
        assert_eq!(d1, Some(5_000));

        // A 250ms UDP reconnect backoff arrives 10ms later; deadline must shrink.
        let t1 = now + Duration::from_millis(10);
        let d2 = update_udp_sweep_deadline(&mut deadline, Some(250), t1);
        assert_eq!(d2, Some(250));
        assert_eq!(deadline, Some(t1 + Duration::from_millis(250)));

        // A later larger interval must not push an earlier deadline forward.
        let t2 = t1 + Duration::from_millis(50);
        let d3 = update_udp_sweep_deadline(&mut deadline, Some(5_000), t2);
        assert_eq!(d3, Some(200));

        // Clearing when idle resets the sticky deadline.
        assert_eq!(update_udp_sweep_deadline(&mut deadline, None, t2), None);
        assert_eq!(deadline, None);
    }

    #[test]
    fn udp_sweep_deadline_is_not_stale_after_a_sweep() {
        let now = Instant::now();
        let mut deadline = Some(now - Duration::from_secs(1));

        assert_eq!(
            update_udp_sweep_after_scan(&mut deadline, true, Some(5_000), now),
            Some(5_000),
            "a swept flow must not re-arm the old deadline every tick"
        );
        assert_eq!(deadline, Some(now + Duration::from_secs(5)));
    }

    #[test]
    fn udp_sweep_deadline_replaces_a_past_deadline_when_a_session_refreshes() {
        let now = Instant::now();
        let mut deadline = None;

        // A session one millisecond from expiry arms a near deadline.
        assert_eq!(
            update_udp_sweep_after_scan(&mut deadline, false, Some(1), now),
            Some(1)
        );

        // Continuous TUN traffic refreshes the session past that deadline; the
        // next scan reports the full idle timeout instead of one millisecond.
        let later = now + Duration::from_millis(5);
        let delay = update_udp_sweep_after_scan(&mut deadline, false, Some(5_000), later);
        assert_eq!(
            delay,
            Some(5_000),
            "a stale deadline must not keep re-arming a 1 ms timer"
        );
        assert_eq!(deadline, Some(later + Duration::from_secs(5)));
    }

    #[test]
    fn rearm_deadline_keeps_the_armed_timer_and_only_resets_for_earlier_wakeups() {
        let now = Instant::now();
        assert_eq!(rearm_deadline(None, now, None), None, "no wakeup, no arm");

        let armed = rearm_deadline(None, now, Some(5)).expect("armed");
        assert_eq!(armed, now + Duration::from_millis(5));

        // Time passing re-computes a later deadline: keep the armed timer.
        assert_eq!(
            rearm_deadline(Some(armed), now + Duration::from_millis(1), Some(5)),
            None
        );

        // A shrinking deadline must re-arm to the earlier instant.
        let sooner =
            rearm_deadline(Some(armed), now + Duration::from_millis(1), Some(2)).expect("re-armed");
        assert_eq!(sooner, now + Duration::from_millis(3));
    }

    #[test]
    fn rearm_deadline_with_absurd_delay_does_not_panic() {
        let now = Instant::now();
        let armed = rearm_deadline(None, now, Some(u64::MAX)).expect("far-future arm");
        assert!(armed > now, "absurd delay must arm in the future");
        assert!(
            armed <= now + Duration::from_secs(31_536_000 + 1),
            "absurd delay must clamp near one year out, not overflow"
        );
    }

    #[tokio::test]
    async fn write_all_with_progress_with_absurd_idle_does_not_panic() {
        let mut sink = tokio::io::sink();
        let res = write_all_with_progress(&mut sink, b"payload", Duration::MAX, None).await;
        assert!(matches!(res, Ok(Ok(()))), "absurd idle must still write");
    }

    #[test]
    fn clearing_dial_success_hides_a_pre_reset_dial() {
        let activity = TunnelActivity::new();
        activity.record_dial_success(21);
        assert_eq!(activity.recent_rtt(Duration::from_secs(1)), Some(21));
        activity.clear_dial_success();
        assert_eq!(activity.recent_rtt(Duration::from_secs(1)), None);
    }

    #[tokio::test]
    async fn tunnel_activity_notifies_on_dial_success_and_failure() {
        let activity = Arc::new(TunnelActivity::new());

        let waiter = {
            let activity = Arc::clone(&activity);
            tokio::spawn(async move { activity.notified().await })
        };
        tokio::task::yield_now().await;
        activity.record_dial_success(15);
        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("dial success must wake notified")
            .expect("waiter task ok");

        let waiter = {
            let activity = Arc::clone(&activity);
            tokio::spawn(async move { activity.notified().await })
        };
        tokio::task::yield_now().await;
        activity.record_dial_failure(DialFailure {
            stage: DialFailureStage::TcpConnect,
            kind: DialFailureKind::Refused,
        });
        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("dial failure must wake notified")
            .expect("waiter task ok");
    }

    #[test]
    fn tunnel_activity_tracks_recent_dial_rtt_and_expires() {
        let activity = TunnelActivity::new();
        assert_eq!(activity.recent_rtt(Duration::from_secs(10)), None);

        activity.record_dial_success(42);
        assert_eq!(activity.recent_rtt(Duration::from_secs(10)), Some(42));

        activity.record_dial_success(17);
        assert_eq!(activity.recent_rtt(Duration::from_secs(10)), Some(17));

        std::thread::sleep(Duration::from_millis(15));
        assert_eq!(activity.recent_rtt(Duration::from_millis(5)), None);
        assert_eq!(activity.recent_rtt(Duration::from_secs(10)), Some(17));
    }

    #[test]
    fn relay_write_deadline_is_always_bounded() {
        let client_idle = Duration::from_secs(300);
        assert_eq!(relay_write_idle(None, client_idle), client_idle);
        assert_eq!(
            relay_write_idle(Some(Duration::from_secs(45)), client_idle),
            Duration::from_secs(45)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn relay_idle_clock_resets_from_either_direction_and_reaps_dead_flows() {
        let clock = RelayIdle::new(Duration::from_millis(50));
        let (_upload_tx, mut upload_rx) = mpsc::channel::<u8>(1);
        let (download_tx, mut download_rx) = mpsc::channel::<u8>(1);
        let upload_clock = clock.clone();
        let upload =
            tokio::spawn(async move { relay_read(Some(&upload_clock), upload_rx.recv()).await });
        let download_clock = clock.clone();
        let download =
            tokio::spawn(
                async move { relay_read(Some(&download_clock), download_rx.recv()).await },
            );

        tokio::time::advance(Duration::from_millis(40)).await;
        // Traffic in one direction resets the deadline seen by both reads.
        clock.touch();
        download_tx.send(7u8).await.expect("download frame");
        let got = timeout(Duration::from_millis(20), download)
            .await
            .expect("download must arrive within the shared deadline")
            .expect("download task");
        assert_eq!(got, Ok(Some(7)));
        assert!(
            !upload.is_finished(),
            "one-way traffic must keep the other direction alive"
        );

        let idle = timeout(Duration::from_millis(60), upload)
            .await
            .expect("a dead flow must still be reaped")
            .expect("upload task");
        assert_eq!(idle, Err(()));
    }

    #[tokio::test(start_paused = true)]
    async fn relay_idle_touch_does_not_wake_the_idle_direction() {
        let clock = RelayIdle::new(Duration::from_millis(50));
        let (active_tx, mut active_rx) = mpsc::channel::<u8>(1);
        let idle_polls = Arc::new(AtomicU64::new(0));
        let idle_polls_in_task = Arc::clone(&idle_polls);
        let idle_clock = clock.clone();
        let idle = tokio::spawn(async move {
            relay_read(Some(&idle_clock), PollCounter(idle_polls_in_task)).await
        });
        let active_clock = clock.clone();
        let active =
            tokio::spawn(async move { relay_read(Some(&active_clock), active_rx.recv()).await });

        tokio::time::advance(Duration::from_millis(40)).await;
        clock.touch();
        active_tx.send(7u8).await.expect("active frame");
        let got = timeout(Duration::from_millis(20), active)
            .await
            .expect("active frame must arrive")
            .expect("active task");
        assert_eq!(got, Ok(Some(7)));

        tokio::time::advance(Duration::from_millis(1)).await;
        assert_eq!(
            idle_polls.load(Ordering::Relaxed),
            1,
            "touch must not wake the idle direction"
        );
        assert!(
            !idle.is_finished(),
            "one-way traffic must keep the flow alive"
        );

        let expired = timeout(Duration::from_millis(60), idle)
            .await
            .expect("idle direction must still be reaped")
            .expect("idle task");
        assert_eq!(expired, Err(()));
    }

    #[tokio::test(start_paused = true)]
    async fn relay_idle_clock_refreshes_on_stack_segment_activity_and_reaps_silent_flows() {
        let registry = Arc::new(RelayActivityRegistry::new());
        let src = IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        // A payload-free ACK segment (the shape of a keepalive probe/ack):
        // the stack consumes it without producing a relay chunk.
        let keepalive = build_ip_tcp_packet_slices(
            src,
            54_000,
            dst,
            22,
            999,
            1_000,
            0x10,
            65_535,
            &[],
            &[],
            &[],
        )
        .expect("test TCP packet");

        let keepalive_clock = RelayIdle::new(Duration::from_millis(50));
        let silent_clock = RelayIdle::new(Duration::from_millis(50));
        let keepalive_registration =
            registry.register((src, 54_000, dst, 22), keepalive_clock.clone());
        let silent_registration = registry.register((src, 54_001, dst, 22), silent_clock.clone());

        let keepalive_task_clock = keepalive_clock.clone();
        let keepalive_task = tokio::spawn(async move {
            relay_read(
                Some(&keepalive_task_clock),
                std::future::pending::<Option<u8>>(),
            )
            .await
        });
        let silent_task_clock = silent_clock.clone();
        let silent_task = tokio::spawn(async move {
            relay_read(
                Some(&silent_task_clock),
                std::future::pending::<Option<u8>>(),
            )
            .await
        });

        tokio::time::advance(Duration::from_millis(40)).await;
        // Segment activity for the keepalive flow only.
        registry.touch_segment(&parse_ip(&keepalive).expect("test IP packet"));
        tokio::time::advance(Duration::from_millis(40)).await;

        // 80 ms past origin: past the silent flow's deadline, but only
        // 40 ms since the keepalive segment refreshed its clock.
        let silent_expired = timeout(Duration::from_millis(20), silent_task)
            .await
            .expect("silent flow must still be reaped")
            .expect("silent task");
        assert_eq!(silent_expired, Err(()));
        assert!(
            !keepalive_task.is_finished(),
            "segment activity must keep the flow alive past the original deadline"
        );

        // With no further segment, the refreshed flow expires too.
        let keepalive_expired = timeout(Duration::from_millis(60), keepalive_task)
            .await
            .expect("flow must expire once segment activity stops")
            .expect("keepalive task");
        assert_eq!(keepalive_expired, Err(()));

        drop(keepalive_registration);
        drop(silent_registration);
        assert!(
            registry
                .flows
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_empty(),
            "relay guards must unregister their flows"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn relay_segment_for_wrong_tuple_does_not_refresh_the_clock() {
        let registry = Arc::new(RelayActivityRegistry::new());
        let src = IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let clock = RelayIdle::new(Duration::from_millis(50));
        let _registration = registry.register((src, 54_000, dst, 22), clock.clone());
        // Same addresses, wrong source port: a different flow's segment.
        let wrong = build_ip_tcp_packet_slices(
            src,
            54_001,
            dst,
            22,
            999,
            1_000,
            0x10,
            65_535,
            &[],
            &[],
            &[],
        )
        .expect("test TCP packet");

        let task_clock = clock.clone();
        let task = tokio::spawn(async move {
            relay_read(Some(&task_clock), std::future::pending::<Option<u8>>()).await
        });

        tokio::time::advance(Duration::from_millis(40)).await;
        registry.touch_segment(&parse_ip(&wrong).expect("test IP packet"));
        tokio::time::advance(Duration::from_millis(40)).await;

        // 80 ms past origin with no segment for this flow: expired on time.
        let expired = timeout(Duration::from_millis(20), task)
            .await
            .expect("flow must expire when only wrong-tuple segments arrive")
            .expect("task");
        assert_eq!(expired, Err(()));
        assert_eq!(
            clock.last_activity_ms.load(Ordering::Acquire),
            0,
            "a wrong-tuple segment must not touch the registered clock"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn relay_reregistered_tuple_survives_the_old_guard_drop() {
        let registry = Arc::new(RelayActivityRegistry::new());
        let src = IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let key = (src, 54_000, dst, 22);
        let segment = build_ip_tcp_packet_slices(
            src,
            54_000,
            dst,
            22,
            999,
            1_000,
            0x10,
            65_535,
            &[],
            &[],
            &[],
        )
        .expect("test TCP packet");

        let old_clock = RelayIdle::new(Duration::from_millis(50));
        let new_clock = RelayIdle::new(Duration::from_millis(50));
        let old_guard = registry.register(key, old_clock.clone());
        let new_guard = registry.register(key, new_clock.clone());

        // The superseded flow's guard drops first (same four-tuple reused);
        // it must not evict the newer registration.
        drop(old_guard);
        {
            let flows = registry
                .flows
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            assert!(
                flows.get(&key).is_some_and(|clock| Arc::ptr_eq(
                    &clock.last_activity_ms,
                    &new_clock.last_activity_ms
                )),
                "dropping the old guard removed the re-registered entry"
            );
        }

        tokio::time::advance(Duration::from_millis(40)).await;
        registry.touch_segment(&parse_ip(&segment).expect("test IP packet"));
        assert_eq!(
            new_clock.last_activity_ms.load(Ordering::Acquire),
            40,
            "segment activity must refresh the new registration"
        );
        assert_eq!(
            old_clock.last_activity_ms.load(Ordering::Acquire),
            0,
            "segment activity must not refresh the replaced clock"
        );

        drop(new_guard);
        assert!(
            registry
                .flows
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_empty(),
            "the last guard for the tuple must unregister it"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn relay_touch_cache_skips_registry_within_ttl_and_refreshes_after() {
        let registry = Arc::new(RelayActivityRegistry::new());
        let src = IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let key = (src, 54_000, dst, 22);
        let segment = build_ip_tcp_packet_slices(
            src,
            54_000,
            dst,
            22,
            999,
            1_000,
            0x10,
            65_535,
            &[],
            &[],
            &[],
        )
        .expect("test TCP packet");
        let ip = parse_ip(&segment).expect("test IP packet");
        let mut cache = RelayActivityTouchCache::default();
        let t0 = Instant::now();

        // First touch misses the cache, takes the registry lock, touches.
        let clock = RelayIdle::new(Duration::from_millis(100));
        let guard = registry.register(key, clock.clone());
        tokio::time::advance(Duration::from_millis(10)).await;
        cache.touch_segment(&registry, &ip, t0);
        assert_eq!(clock.last_activity_ms.load(Ordering::Acquire), 10);

        // The registration ends, but inside the TTL the cached handle still
        // receives the touch with no registry lookup (the entry is gone, so
        // a lookup would be a no-op and the timestamp would not move).
        drop(guard);
        tokio::time::advance(Duration::from_millis(10)).await;
        cache.touch_segment(&registry, &ip, t0 + Duration::from_millis(500));
        assert_eq!(
            clock.last_activity_ms.load(Ordering::Acquire),
            20,
            "cache hit within TTL must touch without consulting the registry"
        );

        // After the TTL the cache re-looks-up, finds no registration, and
        // stops touching the orphaned clock.
        tokio::time::advance(Duration::from_millis(10)).await;
        cache.touch_segment(&registry, &ip, t0 + Duration::from_millis(1_500));
        assert_eq!(clock.last_activity_ms.load(Ordering::Acquire), 20);

        // A re-registered tuple is picked up again on the next touch.
        let new_clock = RelayIdle::new(Duration::from_millis(100));
        let _new_guard = registry.register(key, new_clock.clone());
        tokio::time::advance(Duration::from_millis(10)).await;
        cache.touch_segment(&registry, &ip, t0 + Duration::from_millis(1_600));
        assert_eq!(
            new_clock.last_activity_ms.load(Ordering::Acquire),
            10,
            "expired cache entries must refresh to the new registration"
        );
        assert_eq!(clock.last_activity_ms.load(Ordering::Acquire), 20);
    }

    #[tokio::test]
    async fn aborting_the_task_that_owns_a_registration_unregisters_its_flow() {
        let registry = Arc::new(RelayActivityRegistry::new());
        let key = (
            IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)),
            54_000,
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            22,
        );
        let (registered_tx, registered_rx) = tokio::sync::oneshot::channel::<()>();
        let task_registry = Arc::clone(&registry);
        let task = tokio::spawn(async move {
            let _guard = task_registry.register(key, RelayIdle::new(Duration::from_secs(60)));
            let _ = registered_tx.send(());
            std::future::pending::<()>().await;
        });
        registered_rx.await.expect("task registers its flow");
        assert_eq!(
            registry
                .flows
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .len(),
            1,
            "the spawned task must hold the registration"
        );

        task.abort();
        let err = task.await.expect_err("aborted task must not complete");
        assert!(err.is_cancelled(), "abort must cancel the owning task");
        assert!(
            registry
                .flows
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_empty(),
            "aborting the owner must drop its guard and unregister the flow"
        );
    }

    #[tokio::test]
    async fn relay_idle_none_never_times_out_an_idle_flow() {
        // An idle wait longer than the classic 300 s relay cap still completes.
        let slow = with_relay_idle(None, async {
            tokio::time::sleep(Duration::from_millis(150)).await;
            7u32
        })
        .await;
        assert_eq!(slow, Ok(7));

        // With an explicit budget the same wait fails fast instead of hanging.
        let capped = with_relay_idle(Some(Duration::from_millis(20)), async {
            tokio::time::sleep(Duration::from_millis(200)).await;
        })
        .await;
        assert_eq!(capped, Err(()));
    }

    #[tokio::test(start_paused = true)]
    async fn relay_idle_touch_never_regresses_a_newer_timestamp() {
        // Simulate a newer timestamp already published by another writer:
        // a preempted older writer must not regress it (fetch_max).
        let clock = RelayIdle::new(Duration::from_millis(50));
        clock.last_activity_ms.store(1_000, Ordering::Release);
        tokio::time::advance(Duration::from_millis(5)).await;
        clock.touch();
        assert_eq!(
            clock.last_activity_ms.load(Ordering::Acquire),
            1_000,
            "touch must be monotonic (fetch_max), not a plain store"
        );

        // The throttled path shares the same fetch_max update; with a
        // sub-16ms idle throttling is disabled so the update always runs.
        let small = RelayIdle::new(Duration::from_millis(8));
        small.last_activity_ms.store(1_000, Ordering::Release);
        small.touch_throttled();
        assert_eq!(
            small.last_activity_ms.load(Ordering::Acquire),
            1_000,
            "touch_throttled must be monotonic (fetch_max), not a plain store"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn relay_idle_touch_throttled_stores_every_touch_for_sub_16ms_idle() {
        let clock = RelayIdle::new(Duration::from_millis(4));
        let task_clock = clock.clone();
        let task = tokio::spawn(async move {
            relay_read(Some(&task_clock), std::future::pending::<Option<u8>>()).await
        });

        // Segments every 3 ms keep refreshing the 4 ms idle clock, so the
        // flow survives well past its initial deadline; with no further
        // segment it expires.
        for step in 1..=3u64 {
            tokio::time::advance(Duration::from_millis(3)).await;
            clock.touch_throttled();
            assert_eq!(
                clock.last_activity_ms.load(Ordering::Acquire),
                step * 3,
                "sub-16ms idle must store on every touch"
            );
            assert!(
                !task.is_finished(),
                "segment activity inside the idle budget must keep the flow alive"
            );
        }

        let expired = timeout(Duration::from_millis(60), task)
            .await
            .expect("task must expire once segment activity stops")
            .expect("relay task");
        assert_eq!(expired, Err(()));
    }

    #[tokio::test(start_paused = true)]
    async fn relay_idle_absurd_idle_does_not_overflow_the_deadline() {
        let clock = RelayIdle::new(Duration::MAX);
        // Direct overflow probe: saturating target computation must not panic.
        let _ = clock.deadline_at_ms(u64::MAX);
        let task_clock = clock.clone();
        let task = tokio::spawn(async move {
            relay_read(Some(&task_clock), std::future::pending::<Option<u8>>()).await
        });
        tokio::time::advance(Duration::from_millis(10)).await;
        assert!(
            !task.is_finished(),
            "an absurd idle must park far in the future, not panic or expire"
        );
    }

    /// Fake TUN whose `send_batch` reports a scripted `(sent, TimedOut)`.
    struct ScriptedBatchTun {
        sent: usize,
    }

    impl TunDevice for ScriptedBatchTun {
        fn mtu(&self) -> usize {
            1500
        }

        async fn recv(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::UnexpectedEof, "scripted tun"))
        }

        async fn send(&mut self, _packet: &[u8]) -> io::Result<()> {
            Ok(())
        }

        async fn send_batch(&mut self, packets: &[Vec<u8>]) -> (usize, Option<io::Error>) {
            (
                self.sent.min(packets.len()),
                Some(io::Error::new(io::ErrorKind::TimedOut, "stalled")),
            )
        }
    }

    #[tokio::test]
    async fn send_tun_batch_timed_out_counts_failed_packet_plus_remainder() {
        let packets = vec![vec![0u8; 1]; 4];
        let drops = DropCounters::default();
        let mut device = ScriptedBatchTun { sent: 1 };
        send_tun_batch(&mut device, &packets, &drops)
            .await
            .expect("transient TimedOut is not fatal");
        assert_eq!(
            drops.snapshot().tun_tx_full,
            3,
            "one sent, then the failed packet plus the two-packet remainder"
        );
    }

    #[tokio::test]
    async fn send_tun_batch_contract_violating_sent_len_with_error_does_not_underflow() {
        // `(len, Some(TimedOut))` violates the send_batch contract (the
        // failed packet is packets[len], which does not exist); accounting
        // must saturate instead of underflowing `len - offset - 1`.
        let packets = vec![vec![0u8; 1]; 2];
        let drops = DropCounters::default();
        let mut device = ScriptedBatchTun { sent: usize::MAX };
        send_tun_batch(&mut device, &packets, &drops)
            .await
            .expect("transient TimedOut is not fatal");
        assert_eq!(
            drops.snapshot().tun_tx_full,
            1,
            "only the (phantom) failed packet is counted, remainder saturates to 0"
        );
    }

    #[test]
    fn telemetry_snapshot_reports_dial_health_and_drops() {
        let telemetry = EngineTelemetry::with_dns();
        assert!(telemetry.snapshot().last_dial_success_age.is_none());
        assert!(telemetry.snapshot().last_dial_failure.is_none());

        telemetry.activity.record_dial_success(9);
        let snap = telemetry.snapshot();
        assert!(snap.last_dial_success_age.is_some());
        assert_eq!(snap.consecutive_dial_failures, 0);

        telemetry.activity.record_dial_failure(test_failure());
        let snap = telemetry.snapshot();
        assert_eq!(snap.consecutive_dial_failures, 1);
        assert_eq!(snap.last_dial_failure, Some(test_failure()));
        assert!(snap.dns.is_some());
        assert!(snap.drops.is_empty());

        // Without DNS counters the snapshot carries no DNS section.
        assert!(EngineTelemetry::new().snapshot().dns.is_none());
    }

    #[test]
    fn fatal_tun_send_error_classifies_transient_vs_permanent() {
        assert!(is_fatal_tun_send_error(&io::Error::from(
            io::ErrorKind::BrokenPipe
        )));
        assert!(is_fatal_tun_send_error(&io::Error::from(
            io::ErrorKind::UnexpectedEof
        )));
        assert!(!is_fatal_tun_send_error(&io::Error::from(
            io::ErrorKind::WouldBlock
        )));
        assert!(!is_fatal_tun_send_error(&io::Error::from(
            io::ErrorKind::OutOfMemory
        )));
        #[cfg(unix)]
        {
            assert!(is_fatal_tun_send_error(&io::Error::from_raw_os_error(9))); // EBADF
            assert!(is_fatal_tun_send_error(&io::Error::from_raw_os_error(19))); // ENODEV
            assert!(!is_fatal_tun_send_error(&io::Error::from_raw_os_error(12))); // ENOMEM
        }
        // Fatal Win32 codes: ERROR_INVALID_HANDLE (6), ERROR_HANDLE_EOF (38),
        // ERROR_BROKEN_PIPE (109), ERROR_DEVICE_NOT_CONNECTED (1167).
        // Transient: ERROR_NOT_ENOUGH_MEMORY (8), ERROR_INVALID_DATA (13),
        // ERROR_BUFFER_OVERFLOW (111, WinTun TX ring full), ERROR_NO_MORE_ITEMS (259).
        assert!(is_fatal_windows_tun_send_code(6));
        assert!(is_fatal_windows_tun_send_code(38));
        assert!(is_fatal_windows_tun_send_code(109));
        assert!(is_fatal_windows_tun_send_code(1167));
        assert!(!is_fatal_windows_tun_send_code(8));
        assert!(!is_fatal_windows_tun_send_code(13));
        assert!(!is_fatal_windows_tun_send_code(111));
        assert!(!is_fatal_windows_tun_send_code(259));
        #[cfg(windows)]
        {
            assert!(is_fatal_tun_send_error(&io::Error::from_raw_os_error(6)));
            assert!(is_fatal_tun_send_error(&io::Error::from_raw_os_error(38)));
            assert!(is_fatal_tun_send_error(&io::Error::from_raw_os_error(109)));
            assert!(is_fatal_tun_send_error(&io::Error::from_raw_os_error(1167)));
            assert!(!is_fatal_tun_send_error(&io::Error::from_raw_os_error(8)));
            assert!(!is_fatal_tun_send_error(&io::Error::from_raw_os_error(111)));
            assert!(!is_fatal_tun_send_error(&io::Error::from_raw_os_error(259)));
        }
    }

    #[test]
    fn dial_concurrency_clamps_to_the_local_connection_limit() {
        assert_eq!(dial_concurrency(256), MAX_CONCURRENT_DIALS);
        assert_eq!(dial_concurrency(129), MAX_CONCURRENT_DIALS);
        assert_eq!(dial_concurrency(128), 16);
        assert_eq!(dial_concurrency(64), 16);
        assert_eq!(dial_concurrency(8), 8);
        assert_eq!(
            dial_concurrency(0),
            1,
            "a disabled stack still needs one dial"
        );
    }

    #[test]
    fn screen_off_clears_attached_relay_buf_pool_and_stays_usable() {
        let activity = TunnelActivity::new();
        let pool = RelayBufPool::new();
        pool.put(vec![0u8; 8192]);
        activity.attach_relay_buf_pool(&pool);

        activity.set_interactive(false);
        assert!(
            pool.take_at_least(1).is_none(),
            "screen-off drops pooled relay buffers"
        );

        activity.set_interactive(true);
        pool.put(vec![0u8; 8192]);
        assert!(
            pool.take_at_least(8192).is_some(),
            "pool stays usable after the screen-off clear"
        );
    }

    #[test]
    fn idle_pool_reclaim_fires_once_at_sixty_seconds_and_rearms_on_activity() {
        assert_eq!(IDLE_POOL_RECLAIM_AFTER_MS, 60_000);
        let mut reclaim = IdlePoolReclaim::new();
        // Empty pools arm nothing.
        assert!(!reclaim.observe(0, 0, false));
        assert_eq!(reclaim.next_delay_ms(0), None);
        // Pool activity opens the idle epoch; before 60 s the pools are
        // retained and the deadline stays armed.
        assert!(!reclaim.observe(1_000, 0, true));
        assert_eq!(reclaim.next_delay_ms(1_000), Some(60_000));
        assert!(!reclaim.observe(60_999, 0, true));
        assert_eq!(reclaim.next_delay_ms(60_999), Some(1));
        // At 60 s the caller reclaims; the cleared (empty) pools then
        // disarm the timer, so no periodic wakeup survives the reclaim.
        assert!(reclaim.observe(61_000, 0, true));
        assert!(!reclaim.observe(61_000, 0, false));
        assert_eq!(reclaim.next_delay_ms(61_000), None);
        assert!(!reclaim.observe(300_000, 0, false));
        assert_eq!(reclaim.next_delay_ms(300_000), None);
        // New pool activity re-arms a fresh one-shot epoch.
        assert!(!reclaim.observe(300_000, 0, true));
        assert_eq!(reclaim.next_delay_ms(300_000), Some(60_000));
        assert!(reclaim.observe(360_000, 0, true));
    }

    #[test]
    fn idle_pool_reclaim_active_flow_exempts_and_resets_the_epoch() {
        let mut reclaim = IdlePoolReclaim::new();
        assert!(!reclaim.observe(0, 0, true));
        // An active flow before the deadline exempts the pools and
        // resets the epoch: the full 60 s must elapse again afterwards.
        assert!(!reclaim.observe(30_000, 1, true));
        assert_eq!(reclaim.next_delay_ms(30_000), None);
        assert!(!reclaim.observe(30_000, 0, true));
        assert!(!reclaim.observe(89_999, 0, true));
        assert!(reclaim.observe(90_000, 0, true));
        // Pools draining to empty mid-epoch keep the epoch running:
        // the deadline fires a trim-only reclaim, then disarms.
        let mut reclaim = IdlePoolReclaim::new();
        assert!(!reclaim.observe(0, 0, true));
        assert!(!reclaim.observe(10_000, 0, false));
        assert_eq!(reclaim.next_delay_ms(10_000), Some(50_000));
        assert!(!reclaim.observe(59_999, 0, false));
        assert!(reclaim.observe(60_000, 0, false));
        assert!(!reclaim.observe(60_000, 0, false));
        assert_eq!(reclaim.next_delay_ms(60_000), None);
        // Active flow also clears the saw-spare latch: after activity,
        // pools draining empty must not inherit a phantom epoch that
        // fires a trim-only reclaim 60 s after the drain.
        let mut reclaim = IdlePoolReclaim::new();
        assert!(!reclaim.observe(0, 0, true));
        assert!(!reclaim.observe(10_000, 1, false));
        assert_eq!(reclaim.next_delay_ms(10_000), None);
        assert!(!reclaim.observe(20_000, 0, false));
        assert_eq!(reclaim.next_delay_ms(20_000), None);
        assert!(!reclaim.observe(80_000, 0, false));
        assert!(!reclaim.observe(1_000_000, 0, false));
        assert_eq!(reclaim.next_delay_ms(1_000_000), None);
    }

    /// Minimal stack for the idle-reclaim quiet gate: reports a fixed
    /// per-flow activity verdict and spare-pool flag, and counts clears.
    /// `active_tcp_flow_count` stays at the trait default (`usize::MAX`,
    /// unknown), so only the quiet-window verdict can drive the gate.
    struct QuietGateStack {
        active_within: bool,
        spare: bool,
        cleared: Arc<AtomicUsize>,
        last_window_ms: Arc<AtomicU64>,
    }

    impl NetStack for QuietGateStack {
        fn push_ip_tcp(&mut self, _packet: &[u8]) -> bool {
            false
        }

        fn poll(
            &mut self,
            _now_ms: i64,
            _tx_out: &mut Vec<Vec<u8>>,
            _accepted: &mut Vec<AcceptedTcpStream>,
        ) {
        }

        fn poll_delay_ms(&mut self, _now_ms: i64) -> Option<u64> {
            None
        }

        fn waker(&self) -> Arc<Notify> {
            Arc::new(Notify::new())
        }

        fn clear_spare_pools(&mut self) {
            self.cleared.fetch_add(1, Ordering::Relaxed);
        }

        fn has_tcp_flow_active_within(&self, _now_ms: u64, window_ms: u64) -> bool {
            self.last_window_ms.store(window_ms, Ordering::Relaxed);
            self.active_within
        }

        fn has_spare_pool_buffers(&self) -> bool {
            self.spare
        }
    }

    #[test]
    fn idle_reclaim_quiet_gate_lets_silent_flows_reclaim_and_fires_once() {
        // Stacks on the trait default (unknown flow count) stay
        // conservative: the default quiet verdict counts as active, so
        // they are never reclaimed from under.
        let unknown = RecordingNetStack::new(
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
        );
        assert_eq!(idle_reclaim_blocking_flows(&unknown, 61_000), 1);
        let cleared = Arc::new(AtomicUsize::new(0));
        let last_window_ms = Arc::new(AtomicU64::new(0));
        let mut stack = QuietGateStack {
            active_within: false,
            spare: true,
            cleared: Arc::clone(&cleared),
            last_window_ms: Arc::clone(&last_window_ms),
        };
        let mut reclaim = IdlePoolReclaim::new();
        // (a) A live flow silent for >= 60 s no longer blocks reclaim:
        // the gate feeds 0 blocking flows with the 60 s window.
        assert_eq!(idle_reclaim_blocking_flows(&stack, 1_000), 0);
        assert_eq!(
            last_window_ms.load(Ordering::Relaxed),
            IDLE_POOL_RECLAIM_AFTER_MS,
            "the gate must judge activity against the 60 s reclaim window"
        );
        assert!(!reclaim.observe(
            1_000,
            idle_reclaim_blocking_flows(&stack, 1_000),
            stack.spare
        ));
        assert!(!reclaim.observe(
            60_999,
            idle_reclaim_blocking_flows(&stack, 60_999),
            stack.spare
        ));
        assert!(reclaim.observe(
            61_000,
            idle_reclaim_blocking_flows(&stack, 61_000),
            stack.spare
        ));
        stack.clear_spare_pools();
        assert_eq!(cleared.load(Ordering::Relaxed), 1);
        // (c) One-shot: cleared (empty) pools disarm the timer until new
        // pool activity re-arms a fresh epoch.
        stack.spare = false;
        assert!(!reclaim.observe(
            61_000,
            idle_reclaim_blocking_flows(&stack, 61_000),
            stack.spare
        ));
        assert_eq!(reclaim.next_delay_ms(61_000), None);
        stack.spare = true;
        assert!(!reclaim.observe(
            300_000,
            idle_reclaim_blocking_flows(&stack, 300_000),
            stack.spare
        ));
        assert!(reclaim.observe(
            360_000,
            idle_reclaim_blocking_flows(&stack, 360_000),
            stack.spare
        ));
        stack.clear_spare_pools();
        assert_eq!(cleared.load(Ordering::Relaxed), 2);

        // (b) A flow active within < 60 s blocks reclaim and resets the
        // epoch: the full delay must elapse again after it goes quiet.
        let mut stack = QuietGateStack {
            active_within: false,
            spare: true,
            cleared: Arc::clone(&cleared),
            last_window_ms: Arc::clone(&last_window_ms),
        };
        let mut reclaim = IdlePoolReclaim::new();
        assert!(!reclaim.observe(0, idle_reclaim_blocking_flows(&stack, 0), stack.spare));
        stack.active_within = true;
        assert_eq!(idle_reclaim_blocking_flows(&stack, 30_000), 1);
        assert!(!reclaim.observe(
            30_000,
            idle_reclaim_blocking_flows(&stack, 30_000),
            stack.spare
        ));
        assert_eq!(reclaim.next_delay_ms(30_000), None);
        stack.active_within = false;
        assert!(!reclaim.observe(
            30_000,
            idle_reclaim_blocking_flows(&stack, 30_000),
            stack.spare
        ));
        assert!(!reclaim.observe(
            89_999,
            idle_reclaim_blocking_flows(&stack, 89_999),
            stack.spare
        ));
        assert!(reclaim.observe(
            90_000,
            idle_reclaim_blocking_flows(&stack, 90_000),
            stack.spare
        ));
    }

    #[test]
    fn idle_reclaim_reply_pool_only_spare_fires_and_clears_via_engine_helpers() {
        // Tightest seam without a full engine-loop harness: the same
        // verdict/clear helpers the loop calls. Deleting the reply-pool
        // clause or the `clear_reply_pool()` call inside them fails here;
        // deleting the loop's call to the helper would not.
        let (bridge, _tun_rx) = test_udp_bridge();
        bridge.recycle_reply_buf(vec![0u8; 1500]);
        assert!(bridge.has_reply_pool_buffers());
        let cleared = Arc::new(AtomicUsize::new(0));
        let mut stack = QuietGateStack {
            active_within: false,
            spare: false,
            cleared: Arc::clone(&cleared),
            last_window_ms: Arc::new(AtomicU64::new(0)),
        };
        let mut reclaim = IdlePoolReclaim::new();
        // Reply-pool-only spare (stack spare=false) still counts and
        // opens an epoch that fires at the deadline.
        assert!(idle_reclaim_has_spare_buffers(&stack, &bridge, None));
        assert!(!reclaim.observe(
            0,
            idle_reclaim_blocking_flows(&stack, 0),
            idle_reclaim_has_spare_buffers(&stack, &bridge, None)
        ));
        assert!(reclaim.observe(
            IDLE_POOL_RECLAIM_AFTER_MS,
            idle_reclaim_blocking_flows(&stack, IDLE_POOL_RECLAIM_AFTER_MS),
            idle_reclaim_has_spare_buffers(&stack, &bridge, None)
        ));
        clear_idle_spare_pools(&mut stack, &bridge, None);
        assert!(
            !bridge.has_reply_pool_buffers(),
            "engine-path clear must drop the reply pool"
        );
        assert_eq!(cleared.load(Ordering::Relaxed), 1);
    }

    fn test_dns_client_and_config() -> (V2Transport, DnsConfig) {
        let transport = test_v2_transport();
        let dns_cfg = DnsConfig::new(crate::dns::DnsUpstream::Doh {
            host: "1.1.1.1".to_owned(),
            port: 443,
            path: "/dns-query".to_owned(),
        });
        (transport, dns_cfg)
    }

    #[tokio::test]
    async fn idle_reclaim_dns_keepalive_only_spare_fires_and_clears_via_engine_helpers() {
        let (transport, dns_cfg) = test_dns_client_and_config();
        let (tun_tx, _tun_rx) = mpsc::channel(8);
        let dns = DnsInterceptor::new(transport, dns_cfg, tun_tx);
        let generation = dns.seed_idle_doh_pool_for_test();
        // Seed a second idle stream so one can be checked out as in flight
        // while another idle entry still drives idle reclaim.
        let _ = dns.seed_idle_doh_pool_for_test();
        let inflight_generation = dns
            .checkout_doh_stream_for_test()
            .expect("seeded idle DoH stream");
        assert_eq!(inflight_generation, generation);
        assert!(dns.has_idle_keepalive_pools());

        let (bridge, _bridge_rx) = test_udp_bridge();
        assert!(!bridge.has_reply_pool_buffers());
        let cleared = Arc::new(AtomicUsize::new(0));
        let mut stack = QuietGateStack {
            active_within: false,
            spare: false,
            cleared: Arc::clone(&cleared),
            last_window_ms: Arc::new(AtomicU64::new(0)),
        };
        assert!(
            !idle_reclaim_has_spare_buffers(&stack, &bridge, None),
            "empty stack and reply pool must not count as spare"
        );
        assert!(
            idle_reclaim_has_spare_buffers(&stack, &bridge, Some(&dns)),
            "idle DNS keepalive pool alone must count as spare"
        );
        let mut reclaim = IdlePoolReclaim::new();
        assert!(!reclaim.observe(
            0,
            idle_reclaim_blocking_flows(&stack, 0),
            idle_reclaim_has_spare_buffers(&stack, &bridge, Some(&dns))
        ));
        assert!(reclaim.observe(
            IDLE_POOL_RECLAIM_AFTER_MS,
            idle_reclaim_blocking_flows(&stack, IDLE_POOL_RECLAIM_AFTER_MS),
            idle_reclaim_has_spare_buffers(&stack, &bridge, Some(&dns))
        ));
        clear_idle_spare_pools(&mut stack, &bridge, Some(&dns));
        assert!(
            !dns.has_idle_keepalive_pools(),
            "engine-path clear must drop idle DNS keepalive pools"
        );
        assert!(!bridge.has_reply_pool_buffers());
        assert_eq!(cleared.load(Ordering::Relaxed), 1);
        assert!(
            !dns.return_doh_stream_for_test(inflight_generation),
            "in-flight DoH stream return after clear must be rejected"
        );
        assert!(!dns.has_idle_keepalive_pools());
    }

    #[test]
    fn engine_dns_interceptor_shares_udp_bridge_reply_pool() {
        let (transport, dns_cfg) = test_dns_client_and_config();
        let (tun_tx, _tun_rx) = mpsc::channel(8);
        let (bridge, _bridge_rx) = test_udp_bridge();
        let bridge_pool = bridge.reply_pool();
        let interceptor = new_engine_dns_interceptor(transport, &dns_cfg, &tun_tx, None)
            .with_reply_pool(bridge.reply_pool());
        assert!(
            interceptor.shares_reply_pool(&bridge_pool),
            "engine DNS interceptor must share the UDP bridge reply pool"
        );
        assert!(
            !interceptor.shares_reply_pool(&Arc::new(ReplyBufPool::default())),
            "sharing must be pointer identity, not any pool"
        );
    }

    #[test]
    fn battery_saver_flag_defaults_off_and_toggles_alone() {
        let activity = TunnelActivity::new();
        assert!(!activity.is_battery_saver());
        assert!(activity.is_interactive());
        let generation = activity.screen_off_generation();
        activity.set_battery_saver(true);
        assert!(activity.is_battery_saver());
        assert!(activity.is_interactive());
        assert_eq!(activity.screen_off_generation(), generation);
        activity.set_interactive(false);
        activity.set_battery_saver(false);
        assert!(!activity.is_battery_saver());
        assert!(!activity.is_interactive());
        assert_eq!(
            activity.screen_off_generation(),
            generation + 1,
            "only the screen-off edge bumps the generation"
        );
    }

    #[tokio::test]
    async fn transient_screen_off_on_still_cancels_interactive_waiter() {
        let activity = TunnelActivity::new();
        let mut rx = activity.subscribe_interactive();
        let baseline = rx.borrow().off_generation;

        // No flap: the waiter stays pending while interactive.
        assert!(
            timeout(
                Duration::from_millis(50),
                wait_interactive_off(&mut rx, baseline)
            )
            .await
            .is_err(),
            "waiter must not resolve while the generation is unchanged"
        );

        // Transient off-then-on: interactive again, but the generation has
        // advanced, so the waiter must still resolve (a bool watch would
        // have coalesced back to `true` and missed the flap entirely).
        activity.set_interactive(false);
        activity.set_interactive(true);
        assert!(activity.is_interactive());
        assert_ne!(activity.screen_off_generation(), baseline);
        timeout(
            Duration::from_secs(2),
            wait_interactive_off(&mut rx, baseline),
        )
        .await
        .expect("transient off-then-on must cancel the waiter");

        // A plain persistent screen-off also resolves, for a waiter that
        // captured the newer baseline.
        let mut rx = activity.subscribe_interactive();
        let baseline = rx.borrow().off_generation;
        activity.set_interactive(false);
        timeout(
            Duration::from_secs(2),
            wait_interactive_off(&mut rx, baseline),
        )
        .await
        .expect("persistent screen-off must cancel the waiter");
    }

    #[tokio::test]
    async fn reset_keeps_failure_streak_until_fresh_dial_succeeds() {
        // Mirrors the engine-loop network-reset handler after Wave 1: it
        // calls `dial_gate.record_success()` (clearing only the outage
        // backoff timer) and invalidates the pool, but must not call
        // `reset_failure_streak`.
        let activity = TunnelActivity::new();
        let gate = DialGate::new(2, Instant::now());
        for _ in 0..OUTAGE_BACKOFF_STREAK {
            activity.record_dial_failure(test_failure());
        }
        assert_eq!(activity.consecutive_failure_count(), OUTAGE_BACKOFF_STREAK);

        gate.record_success();

        assert_eq!(
            activity.consecutive_failure_count(),
            OUTAGE_BACKOFF_STREAK,
            "reset-while-degraded stays degraded until a fresh dial succeeds"
        );
        let probe = gate
            .acquire(Some(&activity), Duration::from_millis(200))
            .await
            .expect("first fresh dial after a reset proceeds immediately");
        drop(probe);

        activity.record_dial_success(9);
        assert_eq!(activity.consecutive_failure_count(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn cold_load_burst_of_32_dials_runs_in_one_round_without_queueing() {
        let gate = Arc::new(DialGate::new(dial_concurrency(256), Instant::now()));
        let mut permits = Vec::with_capacity(MAX_CONCURRENT_DIALS);
        // A cold page load dials every origin at once. Each dial must get a
        // permit on the first attempt, without waiting for another to finish.
        for _ in 0..MAX_CONCURRENT_DIALS {
            let permit = timeout(
                Duration::from_millis(1),
                gate.acquire(None, DIAL_QUEUE_WAIT),
            )
            .await
            .expect("a cold-load burst must not queue into a second round")
            .expect("dial permit");
            permits.push(permit);
        }
        // The next dial waits for a completing handshake instead of being RST.
        let queued = tokio::time::timeout(
            Duration::from_millis(10),
            gate.acquire(None, DIAL_QUEUE_WAIT),
        )
        .await;
        assert!(queued.is_err(), "a 33rd dial must queue, not fail");
        drop(permits);

        // Once the burst finishes, the pool serves new dials again.
        let permit = timeout(
            Duration::from_millis(1),
            gate.acquire(None, DIAL_QUEUE_WAIT),
        )
        .await
        .expect("permits are returned")
        .expect("dial permit");
        drop(permit);
    }

    #[tokio::test(start_paused = true)]
    async fn dial_queue_budget_is_short_and_counted_separately() {
        let gate = Arc::new(DialGate::new(1, Instant::now()));
        let held = gate
            .acquire(None, DIAL_QUEUE_WAIT)
            .await
            .expect("first dial holds the only permit");
        let drops = Arc::new(DropCounters::default());
        let started = tokio::time::Instant::now();

        let queued = timeout(
            Duration::from_secs(5),
            acquire_dial_permit(&gate, None, &drops),
        )
        .await
        .expect("queue wait must be bounded")
        .is_none();

        assert!(
            queued,
            "a stalled dial must fail rather than wait indefinitely"
        );
        assert!(
            started.elapsed() >= DIAL_QUEUE_WAIT,
            "the short queue budget must actually elapse"
        );
        assert_eq!(drops.snapshot().dial_throttled, 1);
        assert_eq!(
            drops.snapshot().tcp_limit,
            0,
            "dial throttling must not be reported as a local connection-limit RST"
        );
        drop(held);
    }

    #[tokio::test]
    async fn dial_gate_queues_normal_bursts_and_throttles_during_outage() {
        let gate = Arc::new(DialGate::new(2, Instant::now()));
        let p1 = gate
            .acquire(None, Duration::from_millis(200))
            .await
            .expect("first permit");
        let p2 = gate
            .acquire(None, Duration::from_millis(200))
            .await
            .expect("second permit");

        // A 3rd normal burst dial queues instead of immediately failing, and
        // succeeds as soon as one of the first two releases.
        let gate_clone = Arc::clone(&gate);
        let waiter =
            tokio::spawn(async move { gate_clone.acquire(None, Duration::from_millis(500)).await });
        tokio::time::sleep(Duration::from_millis(15)).await;
        drop(p1);
        let p3 = waiter.await.expect("join").expect("queued burst permit");
        drop(p2);
        drop(p3);

        let activity = TunnelActivity::new();
        for _ in 0..OUTAGE_BACKOFF_STREAK {
            activity.record_dial_failure(test_failure());
        }
        assert_eq!(DialGate::outage_backoff_ms(OUTAGE_BACKOFF_STREAK), 1_000);
        assert_eq!(
            DialGate::outage_backoff_ms(OUTAGE_BACKOFF_STREAK + 1),
            2_000
        );
        assert_eq!(
            DialGate::outage_backoff_ms(OUTAGE_BACKOFF_STREAK + 3),
            5_000
        );

        // First call during outage gets the single probe permit; immediate second fast-fails.
        let probe = gate
            .acquire(Some(&activity), Duration::from_millis(200))
            .await
            .expect("initial outage probe");
        assert!(
            gate.acquire(Some(&activity), Duration::from_millis(200))
                .await
                .is_none(),
            "subsequent dials fast-fail during outage backoff window"
        );
        drop(probe);

        // Once a dial succeeds, backoff clears immediately.
        activity.record_dial_success(15);
        gate.record_success();
        assert!(
            gate.acquire(Some(&activity), Duration::from_millis(200))
                .await
                .is_some()
        );

        // A network reset clears only the outage backoff without waiting
        // for an old outage probe window to expire. It must NOT clear the
        // consecutive failure streak: a pre-reset degraded tunnel stays
        // degraded until a fresh post-reset dial succeeds.
        for _ in 0..OUTAGE_BACKOFF_STREAK {
            activity.record_dial_failure(test_failure());
        }
        let probe2 = gate
            .acquire(Some(&activity), Duration::from_millis(200))
            .await
            .expect("second outage probe");
        assert!(
            gate.acquire(Some(&activity), Duration::from_millis(200))
                .await
                .is_none()
        );
        drop(probe2);

        gate.record_success();
        assert_eq!(
            activity.consecutive_failure_count(),
            OUTAGE_BACKOFF_STREAK,
            "network reset must preserve the consecutive failure streak"
        );
        let fresh_probe = gate
            .acquire(Some(&activity), Duration::from_millis(200))
            .await
            .expect("network reset must immediately allow a fresh probe dial");
        assert!(
            gate.acquire(Some(&activity), Duration::from_millis(200))
                .await
                .is_none(),
            "only the first post-reset probe is immediate"
        );
        drop(fresh_probe);
        activity.record_dial_success(15);
        assert_eq!(
            activity.consecutive_failure_count(),
            0,
            "a fresh post-reset dial success clears the streak"
        );
    }

    #[tokio::test]
    async fn queued_flow_rechecks_outage_streak_after_permit_wait() {
        let gate = Arc::new(DialGate::new(1, Instant::now()));
        let activity = Arc::new(TunnelActivity::new());
        let held = gate
            .acquire(Some(&activity), DIAL_QUEUE_WAIT)
            .await
            .expect("healthy permit");
        assert!(!held.is_outage_probe());

        // A flow queues behind the healthy burst while the streak is still zero.
        let gate_waiter = Arc::clone(&gate);
        let activity_waiter = Arc::clone(&activity);
        let waiter = tokio::spawn(async move {
            gate_waiter
                .acquire(Some(activity_waiter.as_ref()), Duration::from_secs(2))
                .await
        });
        tokio::time::sleep(Duration::from_millis(15)).await;

        for _ in 0..OUTAGE_BACKOFF_STREAK {
            activity.record_dial_failure(test_failure());
        }
        drop(held);

        let probe = timeout(Duration::from_secs(2), waiter)
            .await
            .expect("queued flow must finish")
            .expect("join")
            .expect("queued flow must become the outage probe");
        assert!(
            probe.is_outage_probe(),
            "a flow queued while healthy must not keep a normal permit after the outage threshold"
        );
        assert!(
            gate.acquire(Some(&activity), Duration::from_millis(50))
                .await
                .is_none(),
            "the queued flow's probe must consume the single outage slot"
        );
        drop(probe);

        // Two healthy-started waiters: after the threshold only one probe may
        // be admitted, the other must be rejected instead of dialing normally.
        let gate = Arc::new(DialGate::new(1, Instant::now()));
        let activity = Arc::new(TunnelActivity::new());
        let held = gate
            .acquire(Some(&activity), DIAL_QUEUE_WAIT)
            .await
            .expect("healthy setup permit");
        let gate_one = Arc::clone(&gate);
        let activity_one = Arc::clone(&activity);
        let one = tokio::spawn(async move {
            gate_one
                .acquire(Some(activity_one.as_ref()), Duration::from_secs(2))
                .await
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        let gate_two = Arc::clone(&gate);
        let activity_two = Arc::clone(&activity);
        let two = tokio::spawn(async move {
            gate_two
                .acquire(Some(activity_two.as_ref()), Duration::from_secs(2))
                .await
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        for _ in 0..OUTAGE_BACKOFF_STREAK {
            activity.record_dial_failure(test_failure());
        }
        drop(held);
        let first = timeout(Duration::from_secs(2), one)
            .await
            .expect("first queued flow must finish")
            .expect("join");
        let second = timeout(Duration::from_secs(2), two)
            .await
            .expect("second queued flow must finish")
            .expect("join");
        let results = [first, second];
        let admitted = results.iter().filter(|slot| slot.is_some()).count();
        let probes = results
            .iter()
            .filter(|slot| slot.as_ref().is_some_and(|permit| permit.is_outage_probe()))
            .count();
        assert_eq!(admitted, 1, "only one queued flow may dial during outage");
        assert_eq!(
            probes, 1,
            "the admitted queued flow must be the outage probe"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_outage_probe_is_not_consumed_by_a_second_transport_gate() {
        timeout(Duration::from_secs(10), async {
            let (_addr, v2_config, server_task) =
                crate::v2_transport::test_support::start_test_v2_server().await;
            let activity = Arc::new(TunnelActivity::new());
            for _ in 0..OUTAGE_BACKOFF_STREAK {
                activity.record_dial_failure(test_failure());
            }
            let drops = Arc::new(DropCounters::default());
            let gate = Arc::new(DialGate::new(1, Instant::now()));
            let transport = V2Transport::new_with_gate(
                v2_config,
                Some(Arc::clone(&activity)),
                Arc::clone(&drops),
                Some(Arc::clone(&gate)),
            );

            let dial_permit = acquire_dial_permit(&gate, Some(&activity), &drops)
                .await
                .expect("first outage probe is admitted");
            assert_eq!(gate.permits.available_permits(), 0);

            // The engine holds the only dial permit; the transport must not
            // take a second admission permit for the same v2 dial.
            let stream = timeout(
                Duration::from_secs(2),
                transport.open_tcp_admitted(
                    SocketAddr::from(([127, 0, 0, 1], 9)),
                    crate::v2_transport::V2GateAdmission::OutageProbe,
                ),
            )
            .await
            .expect("permitted v2 dial must not stall")
            .expect("permitted v2 probe must not be rejected by a second gate");
            assert_eq!(gate.permits.available_permits(), 0);
            drop(dial_permit);
            assert_eq!(gate.permits.available_permits(), 1);
            assert_eq!(drops.snapshot().dial_throttled, 0);
            assert_eq!(activity.consecutive_failure_count(), 0);
            assert!(activity.last_success_age().is_some());

            drop(stream);
            transport.reset().await;
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_warm_reconnect_after_reset_warms_and_cancels_on_shutdown_or_generation() {
        tokio::time::timeout(Duration::from_secs(15), async {
            let (_addr, config, server_task) =
                crate::v2_transport::test_support::start_test_v2_server().await;
            let activity = Arc::new(TunnelActivity::new());
            // A pre-existing recent failure stays visible: a warm reconnect
            // proves reachability but must not clear the user-dial streak.
            activity.record_dial_failure(test_failure());
            let gate = Arc::new(DialGate::new(4, Instant::now()));
            let transport = Arc::new(V2Transport::new_with_gate(
                config,
                Some(Arc::clone(&activity)),
                Arc::new(DropCounters::default()),
                Some(Arc::clone(&gate)),
            ));
            let warm_gate = Arc::new(WarmBurstGate::new(Instant::now()));
            let (_network_tx, network_rx) = watch::channel(0u64);
            let (shutdown_tx, shutdown_rx) = watch::channel(false);

            transport.reset().await;
            assert!(!transport.is_connected().await);
            maybe_spawn_v2_warm_on_network_change(
                Arc::clone(&transport),
                Arc::clone(&gate),
                Arc::clone(&warm_gate),
                Some(Arc::clone(&activity)),
                Some(network_rx.clone()),
                shutdown_rx.clone(),
            );
            assert_eq!(
                warm_gate.spawned_warms.load(Ordering::Relaxed),
                1,
                "healthy screen-on reset must spawn one warm reconnect"
            );
            timeout(Duration::from_secs(5), async {
                while !transport.is_connected().await {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("warm Control reconnect must install a mux");
            assert_eq!(
                activity.consecutive_failure_count(),
                1,
                "warm success must not clear the user failure streak"
            );
            assert_eq!(
                activity.dial_failure_count(),
                1,
                "warm success must not record another user dial"
            );
            timeout(Duration::from_secs(2), async {
                while gate.available_permits() != 4 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("warm reconnect must release its spare dial permit");

            // Superseding reset generation cancels a queued warm reconnect.
            transport.reset().await;
            let superseded_gate = Arc::new(WarmBurstGate::new(Instant::now()));
            let connect_guard = transport.lock_connect_for_test().await;
            maybe_spawn_v2_warm_on_network_change(
                Arc::clone(&transport),
                Arc::clone(&gate),
                Arc::clone(&superseded_gate),
                Some(Arc::clone(&activity)),
                Some(network_rx.clone()),
                shutdown_rx.clone(),
            );
            assert_eq!(
                superseded_gate.spawned_warms.load(Ordering::Relaxed),
                1,
                "precondition: superseded warm task spawned"
            );
            tokio::time::sleep(Duration::from_millis(30)).await;
            transport.reset().await;
            drop(connect_guard);
            timeout(Duration::from_secs(2), async {
                while gate.available_permits() != 4 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("superseded warm reconnect must cancel and release its permit");
            assert!(
                !transport.is_connected().await,
                "superseded warm reconnect must not install a mux"
            );

            // Shutdown also cancels a queued warm reconnect cleanly.
            let shutdown_warm_gate = Arc::new(WarmBurstGate::new(Instant::now()));
            let connect_guard = transport.lock_connect_for_test().await;
            maybe_spawn_v2_warm_on_network_change(
                Arc::clone(&transport),
                Arc::clone(&gate),
                Arc::clone(&shutdown_warm_gate),
                Some(Arc::clone(&activity)),
                Some(network_rx.clone()),
                shutdown_rx.clone(),
            );
            assert_eq!(
                shutdown_warm_gate.spawned_warms.load(Ordering::Relaxed),
                1,
                "precondition: shutdown warm task spawned"
            );
            tokio::time::sleep(Duration::from_millis(30)).await;
            shutdown_tx.send_replace(true);
            drop(connect_guard);
            timeout(Duration::from_secs(2), async {
                while gate.available_permits() != 4 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("shutdown must cancel warm reconnect and release its permit");
            assert!(
                !transport.is_connected().await,
                "shutdown-cancelled warm reconnect must not install a mux"
            );
            assert_eq!(
                activity.dial_failure_count(),
                1,
                "cancelled warm reconnects must not record user dial failures"
            );

            transport.reset().await;
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn v2_warm_stale_generation_does_not_burn_cooldown() {
        tokio::time::timeout(Duration::from_secs(15), async {
            let (_addr, config, server_task) =
                crate::v2_transport::test_support::start_test_v2_server().await;
            let activity = Arc::new(TunnelActivity::new());
            let gate = Arc::new(DialGate::new(4, Instant::now()));
            let transport = Arc::new(V2Transport::new_with_gate(
                config,
                Some(Arc::clone(&activity)),
                Arc::new(DropCounters::default()),
                Some(Arc::clone(&gate)),
            ));
            let warm_gate = Arc::new(WarmBurstGate::new(Instant::now()));
            let (_network_tx, network_rx) = watch::channel(0u64);
            let (_shutdown_tx, shutdown_rx) = watch::channel(false);

            let stale_generation = transport.generation();
            maybe_spawn_v2_warm_on_network_change(
                Arc::clone(&transport),
                Arc::clone(&gate),
                Arc::clone(&warm_gate),
                Some(Arc::clone(&activity)),
                Some(network_rx.clone()),
                shutdown_rx.clone(),
            );
            assert_eq!(
                warm_gate.spawned_warms.load(Ordering::Relaxed),
                1,
                "precondition: stale-generation warm task spawned"
            );
            // The newer reset lands before the spawned task runs on this
            // single-thread runtime.
            transport.reset().await;
            assert_ne!(transport.generation(), stale_generation);
            timeout(Duration::from_secs(2), async {
                while gate.available_permits() != 4 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("stale warm task must finish and release its permit");
            assert!(
                warm_gate.warm_cooldown_elapsed_for(WarmTrigger::NetworkChange),
                "stale-generation warm must not burn the newer reset's cooldown"
            );

            // The new generation still reconnects immediately inside the
            // cooldown window.
            maybe_spawn_v2_warm_on_network_change(
                Arc::clone(&transport),
                Arc::clone(&gate),
                Arc::clone(&warm_gate),
                Some(Arc::clone(&activity)),
                Some(network_rx.clone()),
                shutdown_rx.clone(),
            );
            assert_eq!(
                warm_gate.spawned_warms.load(Ordering::Relaxed),
                2,
                "newer reset must spawn its own warm reconnect"
            );
            timeout(Duration::from_secs(5), async {
                while !transport.is_connected().await {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("newer reset's warm reconnect must install a mux");

            transport.reset().await;
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_warm_reconnect_cancels_on_screen_off_mid_dial() {
        tokio::time::timeout(Duration::from_secs(15), async {
            let (_addr, config, server_task) =
                crate::v2_transport::test_support::start_test_v2_server().await;
            let activity = Arc::new(TunnelActivity::new());
            let gate = Arc::new(DialGate::new(4, Instant::now()));
            let transport = Arc::new(V2Transport::new_with_gate(
                config,
                Some(Arc::clone(&activity)),
                Arc::new(DropCounters::default()),
                Some(Arc::clone(&gate)),
            ));
            let warm_gate = Arc::new(WarmBurstGate::new(Instant::now()));
            let (_network_tx, network_rx) = watch::channel(0u64);
            let (_shutdown_tx, shutdown_rx) = watch::channel(false);

            transport.reset().await;
            let connect_guard = transport.lock_connect_for_test().await;
            maybe_spawn_v2_warm_on_network_change(
                Arc::clone(&transport),
                Arc::clone(&gate),
                Arc::clone(&warm_gate),
                Some(Arc::clone(&activity)),
                Some(network_rx.clone()),
                shutdown_rx.clone(),
            );
            assert_eq!(
                warm_gate.spawned_warms.load(Ordering::Relaxed),
                1,
                "precondition: screen-off warm task spawned"
            );
            // Wait until the task passes its startup guards and stamps the
            // cooldown, so it is blocked inside warm_connect on the held
            // connect lock.
            timeout(Duration::from_secs(2), async {
                while warm_gate.warm_cooldown_elapsed_for(WarmTrigger::NetworkChange) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("warm task must enter its dial");
            assert_eq!(gate.available_permits(), 3);

            // Screen-off during the dial cancels the handshake and releases
            // the spare permit.
            activity.set_interactive(false);
            timeout(Duration::from_secs(2), async {
                while gate.available_permits() != 4 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("screen-off must cancel the mid-dial warm reconnect");

            drop(connect_guard);
            assert!(
                !transport.is_connected().await,
                "cancelled warm dial must not install a mux"
            );

            transport.reset().await;
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_relay_rechecks_outage_on_connect_lock_and_probe_recovers() {
        timeout(Duration::from_secs(10), async {
            let (_addr, v2_config, server_task) =
                crate::v2_transport::test_support::start_test_v2_server().await;
            let activity = Arc::new(TunnelActivity::new());
            let drops = Arc::new(DropCounters::default());
            let gate = Arc::new(DialGate::new(1, Instant::now()));
            let transport = V2Transport::new_with_gate(
                v2_config,
                Some(Arc::clone(&activity)),
                Arc::clone(&drops),
                Some(Arc::clone(&gate)),
            );
            let tcp_permits = Arc::new(Semaphore::new(4));
            let (shutdown_tx, shutdown_rx) = watch::channel(false);

            let spawn_v2_flow = |src_port: u16,
                                 gate: &Arc<DialGate>,
                                 activity: &Arc<TunnelActivity>,
                                 drops: &Arc<DropCounters>,
                                 transport: &V2Transport,
                                 shutdown_rx: watch::Receiver<bool>|
             -> (mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
                let (tx_in, rx_in) = mpsc::channel::<Vec<u8>>(4);
                let (tx_out, rx_out) = mpsc::channel::<Vec<u8>>(4);
                let stream = TunTcpStream::new_with_accounting(
                    rx_in,
                    tx_out,
                    Arc::new(Notify::new()),
                    None,
                    None,
                    None,
                    RelayBufPool::new(),
                );
                let conn = AcceptedTcpStream {
                    src: SocketAddr::from((Ipv4Addr::LOCALHOST, src_port)),
                    dst: SocketAddr::from((Ipv4Addr::LOCALHOST, 9)),
                    stream,
                };
                spawn_tcp_relay(
                    conn,
                    Arc::clone(&tcp_permits),
                    Arc::clone(gate),
                    None,
                    Some(Arc::clone(activity)),
                    Arc::clone(drops),
                    None,
                    None,
                    Arc::new(transport.clone()),
                    shutdown_rx,
                );
                (tx_in, rx_out)
            };

            // A flow takes its normal permit while healthy, then queues on the
            // v2 connect lock when the outage starts.
            let connect_guard = transport.lock_connect_for_test().await;
            let _flow1 = spawn_v2_flow(
                47_510,
                &gate,
                &activity,
                &drops,
                &transport,
                shutdown_rx.clone(),
            );
            timeout(Duration::from_secs(2), async {
                loop {
                    if gate.permits.available_permits() == 0 {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("flow must acquire its normal dial permit while healthy");
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(
                !transport.is_connected().await,
                "flow must be waiting on the connect lock"
            );
            for _ in 0..OUTAGE_BACKOFF_STREAK {
                activity.record_dial_failure(test_failure());
            }
            drop(connect_guard);

            timeout(Duration::from_secs(2), async {
                loop {
                    if drops.snapshot().dial_throttled >= 1 && gate.permits.available_permits() == 1
                    {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("queued normal flow must be rejected and release its permit");
            assert!(
                !transport.is_connected().await,
                "a rejected normal flow must not dial the server"
            );
            assert_eq!(
                activity.recent_failure_streak(FAILURE_STREAK_WINDOW),
                OUTAGE_BACKOFF_STREAK
            );

            // The single outage probe is admitted once, connects, and clears
            // the outage streak.
            let _flow2 = spawn_v2_flow(
                47_511,
                &gate,
                &activity,
                &drops,
                &transport,
                shutdown_rx.clone(),
            );
            timeout(Duration::from_secs(5), async {
                loop {
                    if transport.is_connected().await
                        && gate.permits.available_permits() == 1
                        && activity.recent_failure_streak(FAILURE_STREAK_WINDOW) == 0
                    {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("outage probe flow must connect and clear the streak");
            assert_eq!(
                drops.snapshot().dial_throttled,
                1,
                "the outage probe itself must not be throttled"
            );
            assert!(
                activity.last_success_age().is_some(),
                "probe connect must record a fresh success"
            );

            // The recovered server admits a fresh normal dial immediately and
            // the next relay flow connects without throttling.
            let recovered = timeout(
                Duration::from_millis(200),
                gate.acquire(Some(&activity), Duration::from_millis(200)),
            )
            .await
            .expect("recovered server must admit immediately")
            .expect("normal permit after probe success");
            assert!(!recovered.is_outage_probe());
            drop(recovered);
            let _flow3 = spawn_v2_flow(
                47_512,
                &gate,
                &activity,
                &drops,
                &transport,
                shutdown_rx.clone(),
            );
            timeout(Duration::from_secs(2), async {
                loop {
                    if activity.active_tcp_flows() >= 2 && gate.permits.available_permits() == 1 {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("recovered server must serve a fresh flow immediately");
            assert_eq!(drops.snapshot().dial_throttled, 1);

            let _ = shutdown_tx.send(true);
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[test]
    fn tunnel_activity_tracks_active_flows_and_bytes() {
        let activity = Arc::new(TunnelActivity::new());
        assert_eq!(activity.active_tcp_flows(), 0);
        assert_eq!(activity.bytes_tx(), 0);
        assert_eq!(activity.bytes_rx(), 0);

        {
            let _g1 = activity.enter_tcp_flow();
            let _g2 = activity.enter_tcp_flow();
            assert_eq!(activity.active_tcp_flows(), 2);
            activity.record_bytes_tx(1_500);
            activity.record_bytes_rx(4_096);
        }
        assert_eq!(activity.active_tcp_flows(), 0);
        assert_eq!(activity.bytes_tx(), 1_500);
        assert_eq!(activity.bytes_rx(), 4_096);
    }

    #[tokio::test]
    async fn upstream_half_close_runs_once_on_relay_exit() {
        struct ShutdownRecorder(Arc<AtomicU64>);

        impl tokio::io::AsyncWrite for ShutdownRecorder {
            fn poll_write(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                buf: &[u8],
            ) -> std::task::Poll<io::Result<usize>> {
                std::task::Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                self.0.fetch_add(1, Ordering::Relaxed);
                std::task::Poll::Ready(Ok(()))
            }
        }

        let calls = Arc::new(AtomicU64::new(0));
        let mut sink = ShutdownRecorder(Arc::clone(&calls));
        let mut shutdown = UpstreamShutdown::default();
        shutdown.once(&mut sink).await;
        shutdown.once(&mut sink).await;
        assert_eq!(
            calls.load(Ordering::Relaxed),
            1,
            "an EOF half-close must not be repeated at the common exit"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn upstream_shutdown_timeout_is_counted() {
        let activity = Arc::new(TunnelActivity::new());

        // A half-close that completes inside the deadline is not counted.
        let mut quick = UpstreamShutdown::new(Some(Arc::clone(&activity)));
        quick.once(&mut tokio::io::sink()).await;
        assert_eq!(activity.upstream_shutdown_timeout_count(), 0);

        let calls = Arc::new(AtomicU64::new(0));
        let mut sink = PendingShutdownSink::new(Arc::clone(&calls));
        sink.arm();
        let mut shutdown = UpstreamShutdown::new(Some(Arc::clone(&activity)));
        let half_close = tokio::spawn(async move {
            shutdown.once(&mut sink).await;
        });
        tokio::time::advance(SHUTDOWN_TIMEOUT).await;
        half_close.await.expect("half-close task");
        assert_eq!(calls.load(Ordering::Relaxed), 1, "one bounded shutdown");
        assert_eq!(
            activity.upstream_shutdown_timeout_count(),
            1,
            "a half-close that hits the deadline must be counted"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_upstream_shutdown_is_not_retried() {
        let calls = Arc::new(AtomicU64::new(0));
        let mut sink = PendingShutdownSink::new(Arc::clone(&calls));
        let mut shutdown = UpstreamShutdown::default();

        tokio::select! {
            () = shutdown.once(&mut sink) => panic!("mock shutdown must hang"),
            () = tokio::time::sleep(Duration::from_millis(1)) => {}
        }
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        sink.arm();
        timeout(Duration::from_millis(1), shutdown.once(&mut sink))
            .await
            .expect("a second call must not wait for the shutdown timeout");
        assert_eq!(
            calls.load(Ordering::Relaxed),
            1,
            "a cancelled shutdown must not be attempted twice"
        );
    }

    struct StalledUpstream {
        calls: Arc<AtomicU64>,
        armed: AtomicU64,
    }

    impl StalledUpstream {
        fn new(calls: Arc<AtomicU64>) -> Self {
            Self {
                calls,
                armed: AtomicU64::new(1),
            }
        }
    }

    impl tokio::io::AsyncWrite for StalledUpstream {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            std::task::Poll::Pending
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            if self.armed.swap(0, Ordering::AcqRel) == 1 {
                self.calls.fetch_add(1, Ordering::Relaxed);
            }
            std::task::Poll::Pending
        }
    }

    #[tokio::test(start_paused = true)]
    async fn c2s_write_timeout_releases_permit_before_upstream_shutdown() {
        let write_idle = Duration::from_millis(50);
        let (stack_tx, stack_rx) = mpsc::channel(4);
        stack_tx
            .try_send(vec![0x11; 16])
            .expect("one test chunk fits the channel");
        let (to_stack_tx, _to_stack_rx) = mpsc::channel(4);
        let stream = TunTcpStream::new_with_accounting(
            stack_rx,
            to_stack_tx,
            Arc::new(Notify::new()),
            None,
            None,
            None,
            RelayBufPool::new(),
        );
        let (tun_r, _tun_w) = stream.into_split();

        let permits = Arc::new(Semaphore::new(1));
        let permit = permits.clone().acquire_owned().await.expect("test permit");
        let calls = Arc::new(AtomicU64::new(0));
        let mut sink = StalledUpstream::new(Arc::clone(&calls));
        let c2s_aborted = Notify::new();
        let mut shutdown = UpstreamShutdown::default();
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        let relay = tokio::spawn(async move {
            relay_c2s(
                tun_r,
                &mut sink,
                dst,
                None,
                None,
                None,
                write_idle,
                &c2s_aborted,
                &mut shutdown,
            )
            .await;
            finish_tcp_relay(permit, TcpRelayExit::Complete, &mut shutdown, &mut sink).await;
        });
        tokio::task::yield_now().await;
        tokio::time::advance(write_idle + Duration::from_millis(1)).await;
        tokio::task::yield_now().await;

        assert!(
            permits.try_acquire().is_ok(),
            "c2s write timeout must release the permit without awaiting shutdown"
        );
        tokio::time::advance(SHUTDOWN_TIMEOUT).await;
        timeout(Duration::from_millis(1), relay)
            .await
            .expect("final shutdown must finish within the bounded timeout")
            .expect("relay task");
        assert_eq!(
            calls.load(Ordering::Relaxed),
            1,
            "the final path must close upstream once"
        );
    }

    /// Upstream reader whose first read always fails, like an upstream reset
    /// mid-download.
    struct FailingUpstreamReader;

    impl tokio::io::AsyncRead for FailingUpstreamReader {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "upstream reset",
            )))
        }
    }

    fn s2c_test_writer(aborted: Arc<AtomicBool>) -> (TunTcpWriter, mpsc::Receiver<Vec<u8>>) {
        let (_tx_in, rx_in) = mpsc::channel(4);
        let (tx_out, rx_out) = mpsc::channel(4);
        let stream = TunTcpStream::new_with_accounting(
            rx_in,
            tx_out,
            Arc::new(Notify::new()),
            None,
            None,
            Some(aborted),
            RelayBufPool::new(),
        );
        (stream.into_split().1, rx_out)
    }

    #[tokio::test]
    async fn s2c_upstream_read_error_aborts_with_rst_not_fin() {
        let aborted = Arc::new(AtomicBool::new(false));
        let (tun_w, _rx_out) = s2c_test_writer(Arc::clone(&aborted));
        let c2s_aborted = Notify::new();
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        relay_s2c(
            tun_w,
            FailingUpstreamReader,
            dst,
            None,
            None,
            None,
            Duration::from_secs(30),
            &c2s_aborted,
        )
        .await;
        assert!(
            aborted.load(Ordering::Acquire),
            "an upstream read error must abort (RST), not clean-FIN"
        );
    }

    #[tokio::test]
    async fn s2c_clean_upstream_eof_still_ends_with_fin() {
        let aborted = Arc::new(AtomicBool::new(false));
        let (tun_w, _rx_out) = s2c_test_writer(Arc::clone(&aborted));
        let c2s_aborted = Notify::new();
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        relay_s2c(
            tun_w,
            tokio::io::empty(),
            dst,
            None,
            None,
            None,
            Duration::from_secs(30),
            &c2s_aborted,
        )
        .await;
        assert!(
            !aborted.load(Ordering::Acquire),
            "a clean upstream EOF must keep the FIN ending"
        );
    }

    /// Reader with several immediately-ready chunks, then `Pending`
    /// forever (no wake): a coalescing relay must flush the chunks as
    /// one send on Pending instead of waiting for more data.
    struct ChunkThenPendingReader {
        chunks: std::collections::VecDeque<Vec<u8>>,
    }

    impl tokio::io::AsyncRead for ChunkThenPendingReader {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            let this = self.get_mut();
            let Some(chunk) = this.chunks.pop_front() else {
                return std::task::Poll::Pending;
            };
            let n = chunk.len().min(buf.remaining());
            buf.put_slice(&chunk[..n]);
            if n < chunk.len() {
                this.chunks.push_front(chunk[n..].to_vec());
            }
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn s2c_coalesces_ready_chunks_and_flushes_on_pending() {
        let aborted = Arc::new(AtomicBool::new(false));
        let (tun_w, mut rx_out) = s2c_test_writer(Arc::clone(&aborted));
        let c2s_aborted = Notify::new();
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        let reader = ChunkThenPendingReader {
            chunks: [1u8, 2, 3].into_iter().map(|b| vec![b; 4 * 1024]).collect(),
        };
        let handle = tokio::spawn(async move {
            relay_s2c(
                tun_w,
                reader,
                dst,
                None,
                None,
                None,
                Duration::from_secs(30),
                &c2s_aborted,
            )
            .await;
        });
        // All three ready chunks arrive as ONE send, delivered while the
        // reader sits in Pending: the partial data flushed immediately.
        let chunk = timeout(Duration::from_secs(5), rx_out.recv())
            .await
            .expect("coalesced chunk arrives without waiting for more data")
            .expect("relay channel open");
        assert_eq!(chunk.len(), 12 * 1024, "three 4 KiB reads coalesce");
        assert!(chunk[..4096].iter().all(|&b| b == 1));
        assert!(chunk[4096..8192].iter().all(|&b| b == 2));
        assert!(chunk[8192..].iter().all(|&b| b == 3));
        assert!(
            timeout(Duration::from_millis(100), rx_out.recv())
                .await
                .is_err(),
            "no second send while the reader is pending"
        );
        drop(rx_out);
        timeout(Duration::from_secs(5), handle)
            .await
            .expect("relay finishes after receiver drop")
            .expect("relay task");
        assert!(!aborted.load(Ordering::Acquire), "clean ending, not RST");
    }

    /// Reader with several immediately-ready chunks, then a scripted
    /// ending on every later read: clean EOF (`ending: None`, `Ok(0)`),
    /// `UnexpectedEof`, or another error kind.
    struct ChunkThenEndingReader {
        chunks: std::collections::VecDeque<Vec<u8>>,
        ending: Option<io::ErrorKind>,
    }

    impl tokio::io::AsyncRead for ChunkThenEndingReader {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            let this = self.get_mut();
            if let Some(chunk) = this.chunks.pop_front() {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    this.chunks.push_front(chunk[n..].to_vec());
                }
                return std::task::Poll::Ready(Ok(()));
            }
            match this.ending {
                Some(kind) => {
                    std::task::Poll::Ready(Err(io::Error::new(kind, "scripted upstream ending")))
                }
                None => std::task::Poll::Ready(Ok(())),
            }
        }
    }

    /// Runs `relay_s2c` over two ready chunks followed by `ending` and
    /// returns the coalesced chunk the relay sent plus its abort flag.
    async fn relay_chunk_then_ending(ending: Option<io::ErrorKind>) -> (Vec<u8>, bool) {
        let aborted = Arc::new(AtomicBool::new(false));
        let (tun_w, mut rx_out) = s2c_test_writer(Arc::clone(&aborted));
        let c2s_aborted = Notify::new();
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        let reader = ChunkThenEndingReader {
            chunks: [vec![1u8; 4096], vec![2u8; 4096]].into_iter().collect(),
            ending,
        };
        relay_s2c(
            tun_w,
            reader,
            dst,
            None,
            None,
            None,
            Duration::from_secs(30),
            &c2s_aborted,
        )
        .await;
        let chunk = timeout(Duration::from_secs(5), rx_out.recv())
            .await
            .expect("coalesced chunk arrives")
            .expect("relay channel open");
        assert!(
            timeout(Duration::from_secs(5), rx_out.recv())
                .await
                .expect("recv resolves once the relay drops its writer")
                .is_none(),
            "the relay ends after sending the coalesced chunk"
        );
        (chunk, aborted.load(Ordering::Acquire))
    }

    fn assert_two_chunk_coalesce(chunk: &[u8]) {
        assert_eq!(
            chunk.len(),
            8192,
            "both ready chunks coalesce into one send"
        );
        assert!(chunk[..4096].iter().all(|&b| b == 1));
        assert!(chunk[4096..].iter().all(|&b| b == 2));
    }

    #[tokio::test]
    async fn s2c_coalesced_chunk_flushes_before_eof_fin() {
        let (chunk, aborted) = relay_chunk_then_ending(None).await;
        assert_two_chunk_coalesce(&chunk);
        assert!(
            !aborted,
            "a clean EOF after coalescing keeps the FIN ending"
        );
    }

    #[tokio::test]
    async fn s2c_coalesced_chunk_flushes_before_unexpected_eof_fin() {
        let (chunk, aborted) = relay_chunk_then_ending(Some(io::ErrorKind::UnexpectedEof)).await;
        assert_two_chunk_coalesce(&chunk);
        assert!(
            !aborted,
            "UnexpectedEof after coalescing keeps the clean FIN ending"
        );
    }

    #[tokio::test]
    async fn s2c_coalesced_chunk_flushes_before_error_rst() {
        let (chunk, aborted) = relay_chunk_then_ending(Some(io::ErrorKind::ConnectionReset)).await;
        assert_two_chunk_coalesce(&chunk);
        assert!(
            aborted,
            "a read error after coalescing flushes the bytes, then aborts (RST)"
        );
    }

    #[tokio::test]
    async fn s2c_coalesce_stops_after_eight_extra_reads() {
        let mut buf = Vec::with_capacity(64 * 1024);
        buf.extend_from_slice(&[0u8; 4]);
        let mut reader = ChunkThenEndingReader {
            chunks: (1..=12u8).map(|b| vec![b; 4]).collect(),
            ending: None,
        };
        let outcome = coalesce_s2c_extra_reads(&mut reader, &mut buf).await;
        assert!(
            matches!(outcome, S2cCoalesce::Pending),
            "spending the bounded extra reads flushes as Pending"
        );
        assert_eq!(buf.len(), 4 + S2C_COALESCE_MAX_EXTRA_READS * 4);
        assert_eq!(
            reader.chunks.len(),
            12 - S2C_COALESCE_MAX_EXTRA_READS,
            "no read past the cap may be polled"
        );
        assert_eq!(reader.chunks.front(), Some(&vec![9u8; 4]));
    }

    #[tokio::test]
    async fn s2c_coalesce_stops_at_full_buffer_without_more_reads() {
        let mut buf = Vec::with_capacity(12);
        buf.extend_from_slice(&[0u8; 4]);
        let mut reader = ChunkThenEndingReader {
            chunks: (1..=4u8).map(|b| vec![b; 4]).collect(),
            // Polled past the full buffer this would fail the pass; the
            // full-buffer cap must stop before that read.
            ending: Some(io::ErrorKind::ConnectionReset),
        };
        let outcome = coalesce_s2c_extra_reads(&mut reader, &mut buf).await;
        assert!(
            matches!(outcome, S2cCoalesce::Pending),
            "a full buffer flushes as Pending, never a zero-length fake EOF"
        );
        let mut expected = vec![0u8; 4];
        expected.extend_from_slice(&[1u8; 4]);
        expected.extend_from_slice(&[2u8; 4]);
        assert_eq!(buf, expected);
        assert_eq!(reader.chunks.len(), 2, "no read past the full buffer");
    }

    /// Peer closed the TLS stream without `close_notify` (bare TCP FIN):
    /// the read fails with `UnexpectedEof` instead of returning `Ok(0)`.
    struct EofWithoutCloseNotifyReader;

    impl tokio::io::AsyncRead for EofWithoutCloseNotifyReader {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "bare FIN without close_notify",
            )))
        }
    }

    #[tokio::test]
    async fn s2c_eof_without_close_notify_ends_with_fin_not_rst() {
        let aborted = Arc::new(AtomicBool::new(false));
        let (tun_w, _rx_out) = s2c_test_writer(Arc::clone(&aborted));
        let c2s_aborted = Notify::new();
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5228);
        relay_s2c(
            tun_w,
            EofWithoutCloseNotifyReader,
            dst,
            None,
            None,
            None,
            Duration::from_secs(30),
            &c2s_aborted,
        )
        .await;
        assert!(
            !aborted.load(Ordering::Acquire),
            "a bare FIN without close_notify must end with FIN, not RST"
        );
    }

    /// Reader that drops the TUN receiver during its first read, then
    /// returns data. The relay's `try_send_chunk` then reports `Closed`,
    /// which must end the flow cleanly (FIN), mirroring the
    /// `tun_w.closed()` arm. The drop must happen mid-read: dropping the
    /// receiver before the relay starts would instead trip that branch.
    struct DropReceiverReader {
        rx: Option<mpsc::Receiver<Vec<u8>>>,
        payload: &'static [u8],
        sent: bool,
    }

    impl tokio::io::AsyncRead for DropReceiverReader {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            let this = self.get_mut();
            drop(this.rx.take());
            if this.sent {
                return std::task::Poll::Ready(Ok(()));
            }
            this.sent = true;
            buf.put_slice(this.payload);
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn s2c_closed_send_ends_cleanly_with_fin() {
        let aborted = Arc::new(AtomicBool::new(false));
        let (tun_w, rx_out) = s2c_test_writer(Arc::clone(&aborted));
        let c2s_aborted = Notify::new();
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        let reader = DropReceiverReader {
            rx: Some(rx_out),
            payload: b"hello",
            sent: false,
        };
        relay_s2c(
            tun_w,
            reader,
            dst,
            None,
            None,
            None,
            Duration::from_secs(30),
            &c2s_aborted,
        )
        .await;
        assert!(
            !aborted.load(Ordering::Acquire),
            "a closed send is a clean local close (FIN), not an RST abort"
        );
    }

    #[tokio::test]
    async fn s2c_aborted_upload_direction_aborts_with_rst() {
        let aborted = Arc::new(AtomicBool::new(false));
        let (tun_w, _rx_out) = s2c_test_writer(Arc::clone(&aborted));
        let c2s_aborted = Notify::new();
        c2s_aborted.notify_one();
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        relay_s2c(
            tun_w,
            tokio::io::empty(),
            dst,
            None,
            None,
            None,
            Duration::from_secs(30),
            &c2s_aborted,
        )
        .await;
        assert!(
            aborted.load(Ordering::Acquire),
            "a failed upload direction must abort (RST), not clean-FIN"
        );
    }

    /// Push-port regression: with the screen off (Doze), a full TUN reply
    /// channel must not abort the flow at `write_idle`; the send waits
    /// until the channel drains and then finishes cleanly, not with RST.
    #[tokio::test(start_paused = true)]
    async fn s2c_push_port_send_backpressure_is_exempt_during_screen_off() {
        struct OneChunkReader {
            sent: bool,
        }
        impl tokio::io::AsyncRead for OneChunkReader {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                let this = self.get_mut();
                if this.sent {
                    return std::task::Poll::Pending;
                }
                this.sent = true;
                buf.put_slice(b"push-data");
                std::task::Poll::Ready(Ok(()))
            }
        }

        let aborted = Arc::new(AtomicBool::new(false));
        let (mut tun_w, mut rx_out) = s2c_test_writer(Arc::clone(&aborted));
        for _ in 0..4 {
            assert!(
                tun_w.try_send_chunk(vec![0xEE; 8]).is_ok(),
                "filler must fit"
            );
        }
        let tracker = Arc::new(TunnelActivity::new());
        tracker.set_interactive(false);
        let c2s_aborted = Notify::new();
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5228);
        let handle = tokio::spawn(async move {
            relay_s2c(
                tun_w,
                OneChunkReader { sent: false },
                dst,
                None,
                None,
                Some(tracker),
                Duration::from_secs(30),
                &c2s_aborted,
            )
            .await;
        });
        // Let the relay read its chunk and block on the full channel, then
        // jump far past the 30 s backpressure budget: a push flow in Doze
        // must survive instead of being RST-aborted.
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        tokio::time::advance(Duration::from_secs(3600)).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(
            !handle.is_finished(),
            "push send must wait out Doze backpressure"
        );
        assert!(!aborted.load(Ordering::Acquire), "no RST while waiting");

        // Draining one slot lets the queued chunk through; dropping the
        // receiver then ends the relay cleanly (FIN, never RST). Yield so
        // the pending send lands in the channel before the receiver drops
        // (dropping first would close the send and lose the chunk).
        assert!(rx_out.recv().await.is_some());
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        drop(rx_out);
        timeout(Duration::from_secs(10), handle)
            .await
            .expect("relay finishes after drain")
            .expect("relay task");
        assert!(
            !aborted.load(Ordering::Acquire),
            "clean drain must keep the FIN ending"
        );
    }

    /// `TrySendChunkError::Full` fallback: dropping the receiver while
    /// `relay_s2c` is blocked in `send_chunk` surfaces `BrokenPipe` from
    /// `send_chunk`, which must end the relay cleanly (FIN), not RST.
    #[tokio::test]
    async fn s2c_send_chunk_broken_pipe_after_receiver_drop_ends_cleanly() {
        struct OneChunkReader {
            sent: bool,
        }
        impl tokio::io::AsyncRead for OneChunkReader {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                let this = self.get_mut();
                if this.sent {
                    return std::task::Poll::Pending;
                }
                this.sent = true;
                buf.put_slice(b"blocked-data");
                std::task::Poll::Ready(Ok(()))
            }
        }

        let aborted = Arc::new(AtomicBool::new(false));
        let (mut tun_w, rx_out) = s2c_test_writer(Arc::clone(&aborted));
        for _ in 0..4 {
            assert!(
                tun_w.try_send_chunk(vec![0xEE; 8]).is_ok(),
                "filler must fit"
            );
        }
        let c2s_aborted = Notify::new();
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        let handle = tokio::spawn(async move {
            relay_s2c(
                tun_w,
                OneChunkReader { sent: false },
                dst,
                None,
                None,
                None,
                Duration::from_secs(30),
                &c2s_aborted,
            )
            .await;
        });
        // Let the relay read its chunk, hit `Full`, and block in
        // `send_chunk`. It cannot be blocked reading: a second read only
        // happens after the queued chunk is sent, which the full channel
        // prevents.
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(
            !handle.is_finished(),
            "relay must be blocked in send_chunk on the full channel"
        );
        drop(rx_out);
        timeout(Duration::from_secs(5), handle)
            .await
            .expect("relay finishes after receiver drop")
            .expect("relay task");
        assert!(
            !aborted.load(Ordering::Acquire),
            "BrokenPipe from send_chunk is a clean local close (FIN), not an RST abort"
        );
    }

    /// Accepts `step` bytes per `tick` and re-arms a `Sleep` between steps, so
    /// `write_all` sees steady progress that is much slower than a flat write
    /// deadline while the paused clock still advances.
    struct TrickleUpstream {
        written: Arc<AtomicU64>,
        step: usize,
        tick: Duration,
        sleep: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    }

    impl TrickleUpstream {
        fn new(written: Arc<AtomicU64>, step: usize, tick: Duration) -> Self {
            Self {
                written,
                step,
                tick,
                sleep: None,
            }
        }
    }

    impl tokio::io::AsyncWrite for TrickleUpstream {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            let this = self.get_mut();
            if buf.is_empty() {
                return std::task::Poll::Ready(Ok(0));
            }
            let tick = this.tick;
            let sleep = this
                .sleep
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(tick)));
            if std::future::Future::poll(sleep.as_mut(), cx).is_pending() {
                return std::task::Poll::Pending;
            }
            this.sleep = None;
            let n = buf.len().min(this.step);
            this.written.fetch_add(n as u64, Ordering::Relaxed);
            std::task::Poll::Ready(Ok(n))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn slow_progressing_c2s_write_is_not_aborted_by_a_flat_deadline() {
        const CHUNK: usize = C2S_COALESCE_TARGET;
        let write_idle = Duration::from_millis(50);
        let (stack_tx, stack_rx) = mpsc::channel(4);
        stack_tx
            .try_send(vec![0x11; CHUNK])
            .expect("one test chunk fits the channel");
        let (to_stack_tx, _to_stack_rx) = mpsc::channel(4);
        let stream = TunTcpStream::new_with_accounting(
            stack_rx,
            to_stack_tx,
            Arc::new(Notify::new()),
            None,
            None,
            None,
            RelayBufPool::new(),
        );
        let (tun_r, _tun_w) = stream.into_split();
        drop(stack_tx);

        // 1 KiB per 5 ms tick: the whole chunk needs 320 ms of write time,
        // more than six times `write_idle`, but no single step stalls.
        let written = Arc::new(AtomicU64::new(0));
        let mut sink = TrickleUpstream::new(Arc::clone(&written), 1024, Duration::from_millis(5));
        let c2s_aborted = Notify::new();
        let mut shutdown = UpstreamShutdown::default();
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        let relay = tokio::spawn(async move {
            relay_c2s(
                tun_r,
                &mut sink,
                dst,
                None,
                None,
                None,
                write_idle,
                &c2s_aborted,
                &mut shutdown,
            )
            .await;
        });
        timeout(Duration::from_secs(600), relay)
            .await
            .expect("a steadily progressing write must not be aborted at write_idle")
            .expect("relay task");
        assert_eq!(
            written.load(Ordering::Relaxed),
            CHUNK as u64,
            "every byte must reach an upstream that keeps accepting data"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn one_byte_per_step_trickle_ends_at_the_total_write_budget() {
        let idle = Duration::from_millis(50);
        let written = Arc::new(AtomicU64::new(0));
        // One byte per (idle - 5 ms): every step progresses, so only a total
        // budget can end it, and the full 64 KiB would need 49 minutes.
        let mut sink =
            TrickleUpstream::new(Arc::clone(&written), 1, idle - Duration::from_millis(5));
        let start = tokio::time::Instant::now();
        let result =
            write_all_with_progress(&mut sink, &vec![0x33; C2S_COALESCE_TARGET], idle, None).await;
        assert!(
            result.is_err(),
            "a one-byte-per-step trickle must end at the total write budget"
        );
        assert_eq!(
            written.load(Ordering::Relaxed),
            u64::from(WRITE_TOTAL_BUDGET_IDLES),
            "the total budget is {WRITE_TOTAL_BUDGET_IDLES} idle periods"
        );
        assert!(
            start.elapsed() <= idle * WRITE_TOTAL_BUDGET_IDLES + Duration::from_millis(10),
            "the direction must end within the total budget: {:?}",
            start.elapsed()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn progress_refreshed_write_keeps_the_shared_relay_clock_recent() {
        let idle = Duration::from_millis(50);
        let activity = RelayIdle::new(idle);
        let written = Arc::new(AtomicU64::new(0));
        let mut sink = TrickleUpstream::new(Arc::clone(&written), 1024, Duration::from_millis(5));
        write_all_with_progress(
            &mut sink,
            &vec![0x22; C2S_COALESCE_TARGET],
            idle,
            Some(&activity),
        )
        .await
        .expect("a progressing write must not time out")
        .expect("no I/O error");
        assert_eq!(written.load(Ordering::Relaxed), C2S_COALESCE_TARGET as u64);

        // The write took 320 ms, over six times `idle`. The shared clock must be
        // recent, so the next read waits a full idle instead of failing on a
        // timestamp the write left behind.
        let start = tokio::time::Instant::now();
        assert!(activity.read(std::future::pending::<()>()).await.is_err());
        assert!(
            start.elapsed() >= idle - Duration::from_millis(10),
            "the next read must wait a full idle, not fail at once: {:?}",
            start.elapsed()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn relay_idle_reuses_pinned_sleep_across_reads_and_expires_when_idle() {
        let idle = Duration::from_millis(100);
        let activity = RelayIdle::new(idle);
        let mut sleep = std::pin::pin!(tokio::time::sleep_until(tokio::time::Instant::now()));
        let mut armed = false;

        // First read arms the pinned sleep and succeeds immediately.
        let v = activity
            .read_with_sleep(&mut sleep, &mut armed, async { 1u8 })
            .await
            .expect("first read");
        assert_eq!(v, 1);
        assert!(armed);

        // Activity halfway through the window keeps the subsequent read alive
        // past the original 100 ms deadline by re-arming once the sleep fires.
        tokio::time::advance(Duration::from_millis(60)).await;
        activity.touch();
        let v2 = activity
            .read_with_sleep(&mut sleep, &mut armed, async {
                tokio::time::sleep(Duration::from_millis(70)).await;
                2u8
            })
            .await
            .expect("second read after touch must not time out early");
        assert_eq!(v2, 2);

        // Once traffic stops, the reused sleep expires after `idle`.
        activity.touch();
        let start = tokio::time::Instant::now();
        assert!(
            activity
                .read_with_sleep(&mut sleep, &mut armed, std::future::pending::<()>())
                .await
                .is_err()
        );
        assert!(
            start.elapsed() >= idle - Duration::from_millis(10),
            "idle expiry fired too early: {:?}",
            start.elapsed()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn network_reset_releases_tcp_permit_without_upstream_shutdown() {
        let permits = Arc::new(Semaphore::new(1));
        let permit = permits.clone().acquire_owned().await.expect("test permit");
        let calls = Arc::new(AtomicU64::new(0));
        let mut sink = PendingShutdownSink::new(Arc::clone(&calls));
        let mut shutdown = UpstreamShutdown::default();

        let cleanup = tokio::spawn(async move {
            finish_tcp_relay(permit, TcpRelayExit::NetworkReset, &mut shutdown, &mut sink).await;
        });
        let acquired = timeout(Duration::from_millis(1), permits.clone().acquire_owned())
            .await
            .expect("network reset must not hold the permit during shutdown")
            .expect("permit must be available");
        timeout(Duration::from_millis(1), cleanup)
            .await
            .expect("network reset cleanup must finish promptly")
            .expect("cleanup task");
        assert_eq!(
            calls.load(Ordering::Relaxed),
            0,
            "network reset must skip the best-effort upstream shutdown"
        );
        drop(acquired);
    }

    #[test]
    fn candidate_sync_swaps_excludes_and_preserves_unrelated_entries() {
        // The candidate-epoch reaction in the engine loop is exactly this
        // helper: it swaps the excluded server set for future dials and
        // touches no flow/session/cache state, so a candidate-only update
        // cannot RST active flows (unlike the path-epoch branch).
        let old: IpAddr = "203.0.113.7".parse().expect("old candidate");
        let new_ip: IpAddr = "198.51.100.9".parse().expect("new candidate");
        let unrelated: IpAddr = "192.0.2.1".parse().expect("unrelated exclusion");
        let mut excludes = ExcludeIps::new(&[old, unrelated]);
        let mut active = vec![old];
        // Duplicate IPs across ports collapse to one excluded IP.
        let candidates = [SocketAddr::new(new_ip, 443), SocketAddr::new(new_ip, 8443)];
        assert!(sync_server_candidate_excludes(
            &mut excludes,
            &mut active,
            &candidates
        ));
        assert!(excludes.contains(new_ip), "new candidate must be excluded");
        assert!(!excludes.contains(old), "stale candidate must be dropped");
        assert!(
            excludes.contains(unrelated),
            "unrelated exclusions must survive a candidate swap"
        );
        assert_eq!(active, vec![new_ip]);
        // An unchanged candidate set is a no-op (no churn on repeat bumps).
        assert!(!sync_server_candidate_excludes(
            &mut excludes,
            &mut active,
            &candidates
        ));
        assert!(excludes.contains(new_ip));
    }

    /// A [`NetStack`] that only records pushed destinations and `reset_all`
    /// calls, for loop-level epoch tests.
    struct RecordingNetStack {
        resets: Arc<AtomicUsize>,
        pushed: Arc<Mutex<Vec<IpAddr>>>,
        waker: Arc<Notify>,
    }

    impl RecordingNetStack {
        fn new(resets: Arc<AtomicUsize>, pushed: Arc<Mutex<Vec<IpAddr>>>) -> Self {
            Self {
                resets,
                pushed,
                waker: Arc::new(Notify::new()),
            }
        }
    }

    impl NetStack for RecordingNetStack {
        fn push_ip_tcp(&mut self, packet: &[u8]) -> bool {
            if let Some(ip) = parse_ip(packet) {
                self.pushed.lock().expect("pushed lock").push(ip.dst_ip);
                true
            } else {
                false
            }
        }

        fn poll(
            &mut self,
            _now_ms: i64,
            _tx_out: &mut Vec<Vec<u8>>,
            _accepted: &mut Vec<AcceptedTcpStream>,
        ) {
        }

        fn poll_delay_ms(&mut self, _now_ms: i64) -> Option<u64> {
            None
        }

        fn waker(&self) -> Arc<Notify> {
            Arc::clone(&self.waker)
        }

        fn reset_all(&mut self, _tx_out: &mut Vec<Vec<u8>>) {
            self.resets.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn candidate_epoch_swaps_excludes_without_resetting_flows() {
        // Loop-level proof for the candidate-epoch branch: bumping it must
        // swap `exclude_ips` in the running engine while leaving active
        // flows untouched. The path branch is the only one that calls
        // `reset_all`, so observing none of those here (with the path epoch
        // as a positive control at the end) covers the whole reset wave.
        let old_ip: IpAddr = "127.0.0.1".parse().expect("old candidate");
        let new_ip: IpAddr = "127.0.0.2".parse().expect("new candidate");
        let control_ip: IpAddr = "127.0.0.3".parse().expect("control destination");
        let parsed = beam_core::v2::link::parse(TEST_V2_LINK).expect("test v2 link");
        let v2_config = Arc::new(
            V2EngineConfig::from_link(&parsed, [SocketAddr::new(old_ip, 443)], None)
                .expect("v2 engine config"),
        );
        let config_transport = Arc::clone(&v2_config);
        let (network_tx, network_rx) = watch::channel(0_u64);
        let (candidate_tx, candidate_rx) = watch::channel(0_u64);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let config = TunEngineConfig {
            transport: v2_config,
            route: RoutePolicy {
                reject_quic: false,
                drop_private_destinations: false,
                exclude_ips: ExcludeIps::new(&[old_ip]),
                intercept_dns: false,
            },
            max_tcp_connections: 8,
            tcp_relay_idle_timeout: None,
            udp: UdpBridgeConfig::default(),
            dns: None,
            network_reset: Some(network_rx),
        };
        let (device, mut peer) = MemoryTun::pair(1500, 16);
        let resets = Arc::new(AtomicUsize::new(0));
        let pushed = Arc::new(Mutex::new(Vec::new()));
        let stack = RecordingNetStack::new(Arc::clone(&resets), Arc::clone(&pushed));
        let telemetry = EngineTelemetry::new();
        // The engine future is not `Send` (the UDP bridge holds a `Cell`
        // across an await), so drive it on a `LocalSet`.
        let local = tokio::task::LocalSet::new();
        local
            .run_until(async move {
                let engine =
                    tokio::task::spawn_local(run_tun_engine_with_telemetry_and_candidate_epoch(
                        device,
                        stack,
                        config,
                        shutdown_rx,
                        telemetry.clone(),
                        Some(candidate_rx),
                    ));
                tokio::time::sleep(Duration::from_millis(20)).await;

                let tcp_packet = |dst: IpAddr| {
                    build_ip_tcp_packet_slices(
                        IpAddr::V4(INNER_SRC),
                        54_000,
                        dst,
                        443,
                        1,
                        0,
                        0x02,
                        65_535,
                        &[],
                        &[],
                        &[],
                    )
                    .expect("tcp packet")
                };
                // The initial candidate starts excluded and a control destination
                // does not. The TUN queue is FIFO, so once the control packet is
                // pushed the earlier candidate packet was already classified.
                peer.send(&tcp_packet(old_ip)).await.expect("peer send");
                peer.send(&tcp_packet(control_ip)).await.expect("peer send");
                let deadline = Instant::now() + Duration::from_secs(2);
                while !pushed.lock().expect("pushed lock").contains(&control_ip) {
                    assert!(
                        Instant::now() < deadline,
                        "engine did not process queued packets"
                    );
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                assert!(
                    !pushed.lock().expect("pushed lock").contains(&old_ip),
                    "initial candidate must start excluded"
                );
                // Candidate-only bump: new candidates, no path epoch.
                assert!(
                    config_transport.update_server_candidates(vec![SocketAddr::new(new_ip, 443)])
                );
                candidate_tx.send_modify(|generation| {
                    *generation = generation.wrapping_add(1);
                });
                peer.send(&tcp_packet(new_ip)).await.expect("peer send");
                peer.send(&tcp_packet(old_ip)).await.expect("peer send");
                let deadline = Instant::now() + Duration::from_secs(2);
                while !pushed.lock().expect("pushed lock").contains(&old_ip) {
                    assert!(
                        Instant::now() < deadline,
                        "candidate swap never took effect in the engine loop"
                    );
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                assert!(
                    !pushed.lock().expect("pushed lock").contains(&new_ip),
                    "new candidate must be excluded after the epoch bump"
                );
                assert_eq!(
                    resets.load(Ordering::Relaxed),
                    0,
                    "candidate epoch must not reset active flows"
                );
                assert!(
                    peer.try_recv().is_none(),
                    "candidate epoch must not emit reset packets"
                );

                // Positive control: the path epoch still resets flows, so the
                // zero above is a real observation and not a dead counter.
                network_tx.send_modify(|generation| {
                    *generation = generation.wrapping_add(1);
                });
                let deadline = Instant::now() + Duration::from_secs(2);
                while resets.load(Ordering::Relaxed) == 0 {
                    assert!(
                        Instant::now() < deadline,
                        "path epoch did not reset flows (control)"
                    );
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                shutdown_tx.send(true).expect("shutdown send");
                timeout(Duration::from_secs(2), engine)
                    .await
                    .expect("engine must exit on shutdown")
                    .expect("engine task")
                    .expect("engine run");
            })
            .await;
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_exit_releases_permit_then_half_closes_once() {
        let permits = Arc::new(Semaphore::new(1));
        let permit = permits.clone().acquire_owned().await.expect("test permit");
        let calls = Arc::new(AtomicU64::new(0));
        let mut sink = PendingShutdownSink::new(Arc::clone(&calls));
        let mut shutdown = UpstreamShutdown::default();

        let cleanup = tokio::spawn(async move {
            finish_tcp_relay(permit, TcpRelayExit::Shutdown, &mut shutdown, &mut sink).await;
        });
        let acquired = timeout(Duration::from_millis(1), permits.clone().acquire_owned())
            .await
            .expect("engine shutdown must release the permit before the half-close")
            .expect("permit must be available");
        tokio::task::yield_now().await;
        assert_eq!(
            calls.load(Ordering::Relaxed),
            1,
            "engine shutdown must attempt the upstream half-close"
        );
        assert!(
            !cleanup.is_finished(),
            "the half-close must stay pending on the sink"
        );
        tokio::time::advance(SHUTDOWN_TIMEOUT).await;
        timeout(Duration::from_millis(1), cleanup)
            .await
            .expect("half-close must finish within the bounded timeout")
            .expect("cleanup task");
        assert_eq!(
            calls.load(Ordering::Relaxed),
            1,
            "the half-close must not be retried"
        );
        drop(acquired);
    }

    #[tokio::test]
    async fn relay_shutdown_wakes_promptly_without_waiting_for_an_idle_timeout() {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let relay = tokio::spawn(async move {
            // Stands in for a relay parked on a 30-minute idle timeout.
            tokio::select! {
                biased;
                () = wait_shutdown(&mut shutdown_rx) => "shutdown",
                () = tokio::time::sleep(Duration::from_secs(1_800)) => "idle",
            }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !relay.is_finished(),
            "shutdown must not fire while the engine is running"
        );
        let _ = shutdown_tx.send(true);
        let won = timeout(Duration::from_millis(200), relay)
            .await
            .expect("relay must observe shutdown at once")
            .expect("relay task");
        assert_eq!(won, "shutdown");
    }

    const INNER_SRC: Ipv4Addr = Ipv4Addr::new(172, 19, 0, 1);
    const INNER_DST: Ipv4Addr = Ipv4Addr::new(142, 250, 1, 1);

    /// Builds the first fragment of an oversized inner UDP datagram exactly as
    /// the sender kernel emits it: same header, `MF=1`, offset 0, TUN MTU bytes.
    fn first_fragment(payload_len: usize, mtu: usize) -> Vec<u8> {
        let pkt = crate::packet::build_ip_udp_packet(
            IpAddr::V4(INNER_SRC),
            40_000,
            IpAddr::V4(INNER_DST),
            443,
            &vec![0x22; payload_len],
        )
        .expect("udp packet");
        assert!(pkt.len() > mtu, "datagram must not fit the TUN MTU");
        let mut frag = pkt[..mtu].to_vec();
        frag[2..4].copy_from_slice(&(mtu as u16).to_be_bytes());
        frag[6..8].copy_from_slice(&0x2000u16.to_be_bytes()); // MF=1, offset 0
        frag
    }

    #[test]
    fn fragmented_udp_gets_one_frag_needed_reply_with_the_tun_mtu() {
        let route = RoutePolicy::default();
        let mut limit = IcmpFragLimit::new();
        let frag = first_fragment(1473, 1500);

        let reply = frag_needed_reply(&frag, &route, 1400, &mut limit).expect("frag needed");
        let ip = parse_ip(&reply).expect("icmp ip");
        assert_eq!(ip.protocol, crate::packet::IP_PROTO_ICMP);
        assert_eq!(ip.dst_ip, IpAddr::V4(INNER_SRC));
        assert_eq!((ip.payload[0], ip.payload[1]), (3, 4));
        assert_eq!(u16::from_be_bytes([ip.payload[6], ip.payload[7]]), 1400);

        // The same source inside the window is rate-limited; the sender already
        // has the MTU.
        assert!(frag_needed_reply(&frag, &route, 1400, &mut limit).is_none());
    }

    #[test]
    fn a_datagram_that_fits_and_a_private_destination_stay_silent() {
        let route = RoutePolicy::default();
        let mut limit = IcmpFragLimit::new();

        // 1472 payload bytes fill exactly 1500 bytes and never fragment.
        let fits = crate::packet::build_ip_udp_packet(
            IpAddr::V4(INNER_SRC),
            40_000,
            IpAddr::V4(INNER_DST),
            443,
            &[0x11; 1472],
        )
        .expect("fits");
        assert_eq!(fits.len(), 1500);
        assert!(frag_needed_reply(&fits, &route, 1500, &mut limit).is_none());

        // A private destination stays a silent policy drop.
        let mut lan = crate::packet::build_ip_udp_packet(
            IpAddr::V4(INNER_SRC),
            40_000,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            443,
            &[0x33; 1473],
        )
        .expect("lan udp");
        lan.truncate(1500);
        lan[2..4].copy_from_slice(&1500u16.to_be_bytes());
        lan[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        assert!(frag_needed_reply(&lan, &route, 1500, &mut limit).is_none());
    }

    #[test]
    fn frag_needed_replies_are_capped_globally_across_sources() {
        let route = RoutePolicy::default();
        let mut limit = IcmpFragLimit::new();
        // One fresh source address per datagram, all inside one limiter window.
        let mut sent = 0usize;
        for host in 1..=40u8 {
            let pkt = crate::packet::build_ip_udp_packet(
                IpAddr::V4(Ipv4Addr::new(172, 19, host, 1)),
                40_000,
                IpAddr::V4(INNER_DST),
                443,
                &[0x44; 1473],
            )
            .expect("udp");
            let mut frag = pkt[..1500].to_vec();
            frag[2..4].copy_from_slice(&1500u16.to_be_bytes());
            frag[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
            if frag_needed_reply(&frag, &route, 1500, &mut limit).is_some() {
                sent += 1;
            }
        }
        assert_eq!(sent, ICMP_FRAG_GLOBAL_MAX as usize, "global cap must hold");
    }

    /// Builds a first IPv6 fragment carrying a UDP header plus `payload_len`
    /// bytes: fragment offset 0, more-fragments set.
    fn first_fragment_v6(src: Ipv6Addr, payload_len: usize) -> Vec<u8> {
        let dst: Ipv6Addr = "2606:4700:4700::1111".parse().expect("v6 dst");
        let body_len = 8 + 8 + payload_len;
        let mut pkt = vec![0u8; 40 + body_len];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(body_len as u16).to_be_bytes());
        pkt[6] = 44; // fragment header
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40] = 17; // UDP behind the fragment header
        pkt[42..44].copy_from_slice(&1u16.to_be_bytes()); // offset 0, MF
        pkt[44..48].copy_from_slice(&0xabcd_u32.to_be_bytes());
        pkt[48..50].copy_from_slice(&40_000u16.to_be_bytes());
        pkt[50..52].copy_from_slice(&443u16.to_be_bytes());
        pkt[52..54].copy_from_slice(&((8 + payload_len) as u16).to_be_bytes());
        pkt
    }

    #[test]
    fn fragmented_ipv6_gets_one_packet_too_big_with_the_tun_mtu() {
        let route = RoutePolicy::default();
        let mut limit = IcmpFragLimit::new();
        let src: Ipv6Addr = "fd00:be:a::2".parse().expect("v6 src");
        let frag = first_fragment_v6(src, 1440);

        let reply = frag_needed_reply(&frag, &route, 1400, &mut limit).expect("packet too big");
        let ip = parse_ip(&reply).expect("icmp ip");
        assert_eq!(ip.protocol, crate::packet::IP_PROTO_ICMPV6);
        assert_eq!(ip.src_ip, IpAddr::V6(TUN_V6_ADDR));
        assert_eq!(ip.dst_ip, IpAddr::V6(src));
        assert_eq!((ip.payload[0], ip.payload[1]), (2, 0));
        assert_eq!(
            u32::from_be_bytes([ip.payload[4], ip.payload[5], ip.payload[6], ip.payload[7]]),
            1400
        );

        // The same source inside the window is rate-limited.
        assert!(frag_needed_reply(&frag, &route, 1400, &mut limit).is_none());
    }

    #[test]
    fn packet_too_big_replies_are_capped_globally_across_ipv6_sources() {
        let route = RoutePolicy::default();
        let mut limit = IcmpFragLimit::new();
        let mut sent = 0usize;
        for host in 1..=40u16 {
            let src = Ipv6Addr::new(0xfd00, 0xbe, 0xa, 0, 0, 0, 0, host);
            if frag_needed_reply(&first_fragment_v6(src, 64), &route, 1500, &mut limit).is_some() {
                sent += 1;
            }
        }
        assert_eq!(sent, ICMP_FRAG_GLOBAL_MAX as usize, "global cap must hold");
    }

    #[test]
    fn stale_source_reopens_the_window_and_refreshes_its_timestamp() {
        let mut limit = IcmpFragLimit::new();
        let src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        let t0 = Instant::now();
        assert!(limit.allow(src, t0), "first reply passes");
        assert!(!limit.allow(src, t0), "immediate retry is limited");
        let later = t0 + ICMP_FRAG_SOURCE_WINDOW + Duration::from_millis(1);
        assert!(limit.allow(src, later), "a stale source may send again");
        assert!(
            !limit.allow(src, later),
            "the re-admission must refresh the timestamp"
        );
    }

    #[test]
    fn a_fragmented_icmpv6_error_gets_no_reply_from_the_engine() {
        let route = RoutePolicy::default();
        let mut limit = IcmpFragLimit::new();
        let src: Ipv6Addr = "fd00:be:a::2".parse().expect("v6 src");
        let mut frag = first_fragment_v6(src, 32);
        // Type 1: an ICMPv6 error must never be answered with another error.
        frag[40] = crate::packet::IP_PROTO_ICMPV6;
        frag[48] = 1;
        frag[49] = 4;
        assert!(frag_needed_reply(&frag, &route, 1400, &mut limit).is_none());
    }

    #[tokio::test]
    async fn wait_shutdown_returns_for_an_already_stopped_engine_or_a_dropped_sender() {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(true);
        timeout(Duration::from_millis(50), wait_shutdown(&mut shutdown_rx))
            .await
            .expect("an already-true flag returns at once");
        drop(shutdown_tx);

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        drop(shutdown_tx);
        timeout(Duration::from_millis(50), wait_shutdown(&mut shutdown_rx))
            .await
            .expect("a dropped shutdown sender must not hang the relay task");
    }
}
