//! Non-blocking UDP NAT bridge translating TUN IPv4/IPv6 UDP packets into
//! `beam-core` XUDP sessions and synthesizing IPv4/IPv6 UDP reply packets
//! (preserving full-cone source addresses).
//!
//! XUDP mux (re)connection runs in a background task so it never blocks the
//! main TUN packet loop or stalls active TCP flows.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::ops::Deref;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use beam_core::address::{Address, NetLocation};
use beam_core::client::{
    BeamClientConfig, RealityPool, XudpClient, XudpClientConfig, XudpClientError, XudpSession,
};
use beam_core::xudp::MAX_PAYLOAD_LEN;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::engine::{DialFailure, DialFailureKind, DialFailureStage, TunnelActivity};
use crate::packet::{
    IP_PROTO_UDP, IPV4_MIN_HEADER_LEN, IPV6_HEADER_LEN, UDP_HEADER_LEN, sum_bytes,
};
use crate::ratelimit::RateLimiter;
use crate::stats::DropCounters;

/// Default number of lazy XUDP mux shards on desktop. Each shard is one
/// underlying TCP mux connection, so a loss stall on one mux cannot
/// head-of-line block UDP sessions pinned to another shard. Shards open
/// only as concurrent NAT sessions arrive; zero muxes exist at idle.
pub const DEFAULT_XUDP_SHARDS: usize = 4;
/// Shard count for the mobile profile (`UdpBridgeConfig::mobile`): shards
/// are lazy (a mux opens only when a session pins to it), so four shards
/// cost nothing at idle and a loss stall on one mux cannot head-of-line
/// block sessions on the other three.
pub const MOBILE_XUDP_SHARDS: usize = 4;
/// Hard upper bound for [`UdpNatBridge::with_max_shards`].
pub const MAX_XUDP_SHARDS: usize = 8;

fn clamp_shards(max_shards: usize) -> usize {
    max_shards.clamp(1, MAX_XUDP_SHARDS)
}

const DEFAULT_MAX_UDP_SESSIONS: usize = 256;
const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const PER_SESSION_SEND_QUEUE: usize = 32;
const MAX_PENDING_CONNECT_DATAGRAMS: usize = 64;
const INITIAL_CONNECT_BACKOFF_MS: u64 = 250;
const MAX_CONNECT_BACKOFF_MS: u64 = 10_000;
/// Upper bound on how long a cached idle-sweep deadline may stay unrecomputed.
/// A session task that finishes is reaped within this window, and the engine's
/// per-iteration delay query never rescans the session table.
const SWEEP_CACHE_REFRESH_MS: u64 = 250;
/// Bounded spare-buffer pool for synthesized TUN reply packets (UDP replies and
/// DNS answers alike). The engine returns each buffer after writing it to the
/// device, so a reply stream reuses one allocation per datagram.
const REPLY_BUF_POOL_MAX: usize = 32;
/// Upper capacity bound for a pooled reply buffer: a reply is at most one MTU
/// (8192 B on the Android TUN, plus `Vec` growth overshoot).
const REPLY_BUF_RETAIN_CAP: usize = 16384;

/// At most one session-limit line per 30 s window, so a datagram flood cannot
/// flood the journal with identical lines.
static UDP_SESSION_LIMIT_LOG: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(1, Duration::from_secs(30)));
/// At most one XUDP mux connect-failure line per 30 s window; reconnect
/// backoff retries would otherwise flood the journal during an outage.
static UDP_MUX_CONNECT_LOG: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(1, Duration::from_secs(30)));
/// At most one generic XUDP session-send failure line per 30 s window.
static UDP_SESSION_SEND_LOG: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(1, Duration::from_secs(30)));

/// Maps a failed XUDP mux connect onto the engine dial-failure taxonomy.
fn mux_connect_failure(err: &XudpClientError) -> DialFailure {
    match err {
        XudpClientError::Connect(client_err) => DialFailure::from_client_error(client_err),
        _ => DialFailure {
            stage: DialFailureStage::Upstream,
            kind: DialFailureKind::Other,
        },
    }
}

/// Counts one rejected datagram against `udp_session_table_full` and reports it
/// at most once per window. Returns `true` when the operator line was emitted.
fn note_session_limit(drops: &DropCounters, max_sessions: usize, limiter: &RateLimiter) -> bool {
    drops.udp_session_table_full.incr();
    match limiter.allow() {
        Some(suppressed) => {
            info!(
                max_sessions,
                suppressed, "UDP NAT session table full; dropping datagrams"
            );
            true
        }
        None => false,
    }
}

/// Tuning parameters for [`UdpNatBridge`].
#[derive(Clone, Copy, Debug)]
pub struct UdpBridgeConfig {
    /// Maximum concurrent `(src_ip, src_port)` NAT entries.
    pub max_sessions: usize,
    /// Idle expiry for a NAT session with no outbound or inbound traffic.
    pub idle_timeout: Duration,
    /// Maximum number of lazy XUDP mux shards (clamped to `1..=8` when the
    /// bridge is built). Desktop default 4, mobile default 4.
    pub max_shards: usize,
}

impl Default for UdpBridgeConfig {
    fn default() -> Self {
        Self {
            max_sessions: DEFAULT_MAX_UDP_SESSIONS,
            idle_timeout: DEFAULT_UDP_IDLE_TIMEOUT,
            max_shards: DEFAULT_XUDP_SHARDS,
        }
    }
}

impl UdpBridgeConfig {
    /// Low-RAM always-on profile for Android `VpnService`: 128 NAT sessions
    /// with a 60 s idle expiry, so an idle phone holds no UDP timer wakeups.
    pub fn mobile() -> Self {
        Self {
            max_sessions: 128,
            idle_timeout: Duration::from_secs(60),
            max_shards: MOBILE_XUDP_SHARDS,
        }
    }
}

#[cfg(test)]
mod mobile_tests {
    use super::*;

    #[test]
    fn mobile_profile_bounds_sessions_and_expiry() {
        let cfg = UdpBridgeConfig::mobile();
        assert_eq!(cfg.max_sessions, 128);
        assert_eq!(cfg.idle_timeout, Duration::from_secs(60));
        assert_eq!(cfg.max_shards, MOBILE_XUDP_SHARDS);
        assert_eq!(MOBILE_XUDP_SHARDS, 4, "mobile shards stay pinned at 4");
        assert_eq!(UdpBridgeConfig::default().max_shards, DEFAULT_XUDP_SHARDS);
    }

    #[test]
    fn active_udp_session_guard_tracks_lifecycle() {
        let counter = Arc::new(AtomicU64::new(0));
        {
            let _g1 = ActiveUdpSessionGuard::enter(Some(&counter));
            assert_eq!(counter.load(Ordering::Relaxed), 1);
            {
                let _g2 = ActiveUdpSessionGuard::enter(Some(&counter));
                assert_eq!(counter.load(Ordering::Relaxed), 2);
            }
            assert_eq!(counter.load(Ordering::Relaxed), 1);
        }
        assert_eq!(counter.load(Ordering::Relaxed), 0);
    }
}

struct NatEntry {
    tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    last_active_ms: Arc<AtomicU64>,
    finished: Arc<AtomicBool>,
    task: JoinHandle<()>,
    /// Shard this session is pinned to for its whole lifetime.
    shard_idx: usize,
}

/// Fires `dropped` when the last `Arc<MuxLastHolder>` drops. Every
/// [`MuxHandle`] clone holds one guard Arc alongside its mux Arc clone,
/// so the guard drops exactly when the last session handle drops.
struct MuxLastHolder {
    dropped: Arc<Notify>,
}

impl Drop for MuxLastHolder {
    fn drop(&mut self) {
        self.dropped.notify_one();
    }
}

/// A shard mux plus its last-holder guard. Clones always carry both Arcs
/// together, which lets `spawn_graceful_close` wait on a `Notify` instead
/// of polling the mux `Arc` strong count: the waiter keeps no guard ref,
/// so the final session handle dropping wakes it immediately.
#[derive(Clone)]
struct MuxHandle {
    client: Arc<XudpClient>,
    _last: Arc<MuxLastHolder>,
}

impl MuxHandle {
    #[cfg(test)]
    fn new(client: XudpClient) -> Self {
        Self::from_arc(Arc::new(client))
    }

    fn from_arc(client: Arc<XudpClient>) -> Self {
        Self {
            client,
            _last: Arc::new(MuxLastHolder {
                dropped: Arc::new(Notify::new()),
            }),
        }
    }
}

impl Deref for MuxHandle {
    type Target = XudpClient;

    fn deref(&self) -> &Self::Target {
        &self.client
    }
}

/// One lazy underlying XUDP mux connection plus its connect state.
/// A shard owns no connection until a NAT session is assigned to it.
struct XudpShard {
    mux: Option<MuxHandle>,
    connecting: Option<oneshot::Receiver<Option<Arc<XudpClient>>>>,
    connect_task: Option<JoinHandle<()>>,
    connect_backoff_ms: u64,
    next_connect_allowed_ms: u64,
    /// Initial datagrams queued while this shard's mux connects.
    /// Bounded per shard by [`MAX_PENDING_CONNECT_DATAGRAMS`].
    pending_initial: VecDeque<(SocketAddr, SocketAddr, Vec<u8>)>,
}

impl Default for XudpShard {
    fn default() -> Self {
        Self::new()
    }
}

impl XudpShard {
    fn new() -> Self {
        Self {
            mux: None,
            connecting: None,
            connect_task: None,
            connect_backoff_ms: 0,
            next_connect_allowed_ms: 0,
            pending_initial: VecDeque::with_capacity(MAX_PENDING_CONNECT_DATAGRAMS),
        }
    }

    #[cfg(test)]
    fn is_active(&self) -> bool {
        self.mux.as_ref().is_some_and(|m| m.is_open())
            || self.connecting.is_some()
            || !self.pending_initial.is_empty()
    }
}

/// Cached absolute idle-sweep deadline, so the engine's per-iteration delay
/// query (`sweep_if_due` -> `next_sweep_delay_ms`) does not scan every NAT
/// session. Recomputed on any session-table mutation, once the cached deadline
/// arrives, and at least every [`SWEEP_CACHE_REFRESH_MS`].
///
/// [`UdpNatBridge::sweep_idle`] stays authoritative: a stale cache can only
/// make a sweep run early (which expires nothing) or late by at most
/// [`SWEEP_CACHE_REFRESH_MS`].
#[derive(Clone, Copy, Default)]
struct SweepDeadlineCache {
    /// Absolute bridge-clock deadline; `None` when no session needs a sweep.
    deadline_ms: Option<u64>,
    /// Bridge clock of the last computation.
    computed_ms: u64,
    valid: bool,
}

impl SweepDeadlineCache {
    /// Marks the cache stale after a session-table mutation.
    fn invalidate(&mut self) {
        self.valid = false;
    }

    fn needs_refresh(&self, now_ms: u64) -> bool {
        !self.valid || now_ms >= self.computed_ms.saturating_add(SWEEP_CACHE_REFRESH_MS)
    }

    /// `true` when the cached deadline has arrived and a sweep must run.
    fn is_due(&self, now_ms: u64) -> bool {
        self.valid && self.deadline_ms.is_some_and(|deadline| deadline <= now_ms)
    }

    fn delay_ms(&self, now_ms: u64) -> Option<u64> {
        self.deadline_ms
            .map(|deadline| deadline.saturating_sub(now_ms))
    }
}

struct ActiveUdpSessionGuard {
    counter: Option<Arc<AtomicU64>>,
    entry_finished: Option<Arc<AtomicBool>>,
    bridge_finished: Option<Arc<AtomicBool>>,
    waker: Option<Arc<Notify>>,
}

impl ActiveUdpSessionGuard {
    #[cfg(test)]
    fn enter(counter: Option<&Arc<AtomicU64>>) -> Self {
        Self::enter_with_notify(counter, None, None, None)
    }

    fn enter_with_notify(
        counter: Option<&Arc<AtomicU64>>,
        entry_finished: Option<Arc<AtomicBool>>,
        bridge_finished: Option<Arc<AtomicBool>>,
        waker: Option<Arc<Notify>>,
    ) -> Self {
        let counter = counter.map(|c| {
            c.fetch_add(1, Ordering::Relaxed);
            Arc::clone(c)
        });
        Self {
            counter,
            entry_finished,
            bridge_finished,
            waker,
        }
    }
}

impl Drop for ActiveUdpSessionGuard {
    fn drop(&mut self) {
        if let Some(counter) = self.counter.as_ref() {
            counter.fetch_sub(1, Ordering::Relaxed);
        }
        if let Some(flag) = self.entry_finished.as_ref() {
            flag.store(true, Ordering::Release);
        }
        if let Some(flag) = self.bridge_finished.as_ref() {
            flag.store(true, Ordering::Release);
        }
        if let Some(waker) = self.waker.as_ref() {
            waker.notify_one();
        }
    }
}

/// Bridges TUN UDP packets (IPv4 and IPv6) over 1..=8 lazy
/// [`XudpClient`] mux shards, reconnecting each shard asynchronously in
/// the background if it closes. A NAT session is pinned to its shard for
/// its lifetime, and a new session goes to the least-loaded shard
/// (preferring an unused shard), so loss on one TCP mux stalls only the
/// sessions on that shard. No wire change: the server already accepts
/// concurrent mux streams from the single user.
pub struct UdpNatBridge {
    start: Instant,
    client_config: BeamClientConfig,
    bridge_config: UdpBridgeConfig,
    tun_tx: mpsc::Sender<Vec<u8>>,
    waker: Arc<Notify>,
    /// Fixed shard slots; index is a session's pin. Slots hold no
    /// connection until assigned a session. Length is the shard cap
    /// (always within `1..=MAX_XUDP_SHARDS`).
    shards: Vec<XudpShard>,
    /// Reentrancy guard for [`UdpNatBridge::poll_connect`]: the flush path
    /// re-enters via `handle_datagram_inner`, and nested passes must not
    /// flush later shards mid-flush of an earlier one.
    polling: bool,
    /// Shard currently flushing its queued datagrams, excluded from the
    /// empty-shard close in a capacity sweep during that flush (B1).
    flushing_shard: Option<usize>,
    /// Key for deriving per-flow XUDP `GlobalID`s, generated once at
    /// construction and kept for the bridge's whole life: a shard reconnect
    /// after a blip or handover derives the same id for the same local
    /// `SocketAddr`, so the server reattaches the global session. Never
    /// logged.
    global_id_key: [u8; 32],
    /// Optional shared REALITY warm pool; when set, new shard muxes dial via
    /// [`XudpClient::connect_pooled`] with cold fallback.
    reality_pool: Option<Arc<RealityPool>>,
    /// Optional engine tracker recording XUDP mux connect outcomes, so a
    /// UDP-only outage stays visible in the tunnel status.
    activity: Option<Arc<TunnelActivity>>,
    /// Number of shards with an in-flight background XUDP connect. Lets the
    /// per-datagram path skip scanning shards for completed connects.
    connecting_shards: usize,
    sessions: HashMap<SocketAddr, NatEntry>,
    drops: Arc<DropCounters>,
    active_sessions: Option<Arc<AtomicU64>>,
    reply_pool: Arc<ReplyBufPool>,
    sweep_cache: SweepDeadlineCache,
    /// Flipped by [`ActiveUdpSessionGuard::drop`] whenever a session task exits
    /// so [`sweep_if_due`] and [`next_sweep_delay_ms`] invalidate the cached
    /// sweep deadline immediately without periodic polling wakeups.
    finished_sessions: Arc<AtomicBool>,
    #[cfg(test)]
    sweep_scans: std::cell::Cell<u64>,
    #[cfg(test)]
    poll_connect_scans: std::cell::Cell<u64>,
}

impl UdpNatBridge {
    /// Creates a new UDP NAT bridge that writes synthesized IPv4/IPv6 UDP reply
    /// packets into `tun_tx` and notifies `waker` when a background XUDP mux
    /// connect finishes.
    pub fn new(
        client_config: BeamClientConfig,
        bridge_config: UdpBridgeConfig,
        tun_tx: mpsc::Sender<Vec<u8>>,
        waker: Arc<Notify>,
        drops: Arc<DropCounters>,
    ) -> Self {
        Self::with_session_counter(client_config, bridge_config, tun_tx, waker, drops, None)
    }

    /// Creates a new UDP NAT bridge with an optional lock-free active session
    /// counter updated via an RAII guard on each session task.
    pub fn with_session_counter(
        client_config: BeamClientConfig,
        bridge_config: UdpBridgeConfig,
        tun_tx: mpsc::Sender<Vec<u8>>,
        waker: Arc<Notify>,
        drops: Arc<DropCounters>,
        active_sessions: Option<Arc<AtomicU64>>,
    ) -> Self {
        let shard_count = clamp_shards(bridge_config.max_shards);
        Self {
            start: Instant::now(),
            client_config,
            bridge_config,
            tun_tx,
            waker,
            shards: (0..shard_count).map(|_| XudpShard::new()).collect(),
            global_id_key: XudpClient::generate_global_id_key(),
            polling: false,
            flushing_shard: None,
            reality_pool: None,
            activity: None,
            connecting_shards: 0,
            sessions: HashMap::new(),
            drops,
            active_sessions,
            reply_pool: Arc::new(ReplyBufPool::default()),
            sweep_cache: SweepDeadlineCache::default(),
            finished_sessions: Arc::new(AtomicBool::new(false)),
            #[cfg(test)]
            sweep_scans: std::cell::Cell::new(0),
            #[cfg(test)]
            poll_connect_scans: std::cell::Cell::new(0),
        }
    }

    /// Builder: caps the number of lazy XUDP mux shards at `max_shards`,
    /// clamped to `1..=MAX_XUDP_SHARDS`. Opens no connections; call before
    /// the first datagram (later calls only affect future assignments).
    /// The count is initialized from `UdpBridgeConfig::max_shards`; this
    /// builder remains an override.
    pub fn with_max_shards(mut self, max_shards: usize) -> Self {
        self.set_max_shards(max_shards);
        self
    }

    /// Builder: route new shard XUDP mux connects through `pool`, reusing
    /// warmed REALITY streams (cold fallback on pool miss or failed open) so a
    /// shard's first UDP packet skips the outer TCP + REALITY handshake RTTs.
    pub fn with_reality_pool(mut self, pool: Arc<RealityPool>) -> Self {
        self.reality_pool = Some(pool);
        self
    }

    /// Builder: record background XUDP mux connect success/failure into
    /// `activity` via [`TunnelActivity::record_dial_success`] /
    /// [`TunnelActivity::record_dial_failure`]. `None` keeps the bridge
    /// silent, as before.
    pub fn with_tunnel_activity(mut self, activity: Option<Arc<TunnelActivity>>) -> Self {
        self.activity = activity;
        self
    }

    /// Statement-style form of [`UdpNatBridge::with_max_shards`]. Shrinking
    /// aborts removed shards' connect tasks, counts their queued pending
    /// datagrams as dropped, and gracefully closes their muxes. Sessions
    /// already pinned to a removed index keep running on the mux their
    /// task owns until they idle out; they are no longer load-counted.
    pub fn set_max_shards(&mut self, max_shards: usize) {
        let n = clamp_shards(max_shards);
        if n < self.shards.len() {
            // Abort removed shards' connect tasks instead of detaching
            // them by dropping their handles. Sessions already pinned to a
            // removed index keep running on the mux their task owns.
            for mut shard in self.shards.drain(n..) {
                if let Some(handle) = shard.connect_task.take() {
                    handle.abort();
                }
                if !shard.pending_initial.is_empty() {
                    self.drops
                        .udp_pending_full
                        .add(shard.pending_initial.len() as u64);
                    shard.pending_initial.clear();
                }
                if let Some(mux) = shard.mux.take() {
                    spawn_graceful_close(mux);
                }
            }
        }
        self.shards.resize_with(n, XudpShard::new);
        self.connecting_shards = self
            .shards
            .iter()
            .filter(|shard| shard.connecting.is_some())
            .count();
    }

    /// Current shard cap (`1..=MAX_XUDP_SHARDS`).
    pub fn max_shards(&self) -> usize {
        self.shards.len()
    }

    /// Returns a TUN reply packet buffer (UDP reply or DNS answer) to the
    /// bridge's bounded spare-buffer pool after the engine wrote it out.
    pub fn recycle_reply_buf(&self, buf: Vec<u8>) {
        self.reply_pool.put(buf);
    }

    /// Shares the reply buffer pool with another reply producer (DNS).
    pub(crate) fn reply_pool(&self) -> Arc<ReplyBufPool> {
        Arc::clone(&self.reply_pool)
    }

    /// Drops retained reply buffers (idle reclaim; see
    /// [`ReplyBufPool::clear`]).
    pub(crate) fn clear_reply_pool(&self) {
        self.reply_pool.clear();
    }

    /// `true` when the reply pool retains any buffer worth reclaiming.
    pub(crate) fn has_reply_pool_buffers(&self) -> bool {
        !self.reply_pool.is_empty()
    }

    /// Aborts active XUDP mux & NAT sessions and clears reconnect backoff
    /// (called on network/gateway transitions or wake-from-sleep).
    ///
    /// Counter note: per-session queued datagrams are counted below, but
    /// frames already accepted into a shard mux's outbound queue are
    /// discarded uncounted when the mux drops abort its writer. Exact
    /// drain counting would need a drain-count API on `XudpClient`; the
    /// undercount is bounded by the scaled outbound queue per shard.
    pub fn reset(&mut self) {
        for shard in &mut self.shards {
            if let Some(handle) = shard.connect_task.take() {
                handle.abort();
            }
            shard.connecting = None;
            shard.mux = None;
            shard.connect_backoff_ms = 0;
            shard.next_connect_allowed_ms = 0;
            if !shard.pending_initial.is_empty() {
                self.drops
                    .udp_pending_full
                    .add(shard.pending_initial.len() as u64);
                shard.pending_initial.clear();
            }
        }
        self.connecting_shards = 0;
        // Snapshot queued datagrams per session before aborting, via the
        // shared helper so reset and sweep/drop accounting stay in sync.
        for entry in self.sessions.values() {
            count_session_abort_drops(&entry.tx, &self.drops);
        }
        for (_, entry) in self.sessions.drain() {
            entry.task.abort();
        }
        self.invalidate_sweep_cache();
    }

    /// Inserts one NAT entry and drops the cached sweep deadline.
    fn insert_session(&mut self, src: SocketAddr, entry: NatEntry) {
        self.sessions.insert(src, entry);
        self.invalidate_sweep_cache();
    }

    /// Removes one NAT entry and drops the cached sweep deadline.
    fn remove_session(&mut self, src: SocketAddr) -> Option<NatEntry> {
        let removed = self.sessions.remove(&src);
        if removed.is_some() {
            self.invalidate_sweep_cache();
        }
        removed
    }

    fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    /// Polls every shard's in-flight background XUDP mux connection,
    /// triggers a new connect attempt once that shard's reconnect backoff
    /// elapses while datagrams are queued, and flushes each connected
    /// shard's queued initial datagrams onto that same shard. Per-shard:
    /// one shard's failure neither clears nor delays another's queue.
    /// Non-blocking.
    pub fn poll_connect(&mut self) {
        // The flush path re-enters via `handle_datagram_inner`; a nested
        // pass would flush later shards mid-flush of an earlier one and
        // made the B1 reconnect loop reachable from several interleavings.
        // The outer pass reaches those shards on its own iterations.
        if self.polling {
            return;
        }
        self.polling = true;
        self.poll_connect_inner();
        self.polling = false;
    }

    fn poll_connect_inner(&mut self) {
        #[cfg(test)]
        self.poll_connect_scans
            .set(self.poll_connect_scans.get() + 1);
        let mut idx = 0;
        while idx < self.shards.len() {
            if self.shards[idx].connecting.is_none() {
                if !self.shards[idx].pending_initial.is_empty()
                    && self.shards[idx].mux.as_ref().is_none_or(|m| !m.is_open())
                {
                    self.shards[idx].mux = None;
                    self.start_background_connect(idx);
                }
                idx += 1;
                continue;
            }
            let result = match self.shards[idx].connecting.as_mut() {
                Some(rx) => rx.try_recv(),
                None => Err(oneshot::error::TryRecvError::Empty),
            };
            match result {
                Ok(Some(client)) => {
                    self.shards[idx].mux = Some(MuxHandle::from_arc(client));
                    self.shards[idx].connecting = None;
                    self.shards[idx].connect_task = None;
                    self.shards[idx].connect_backoff_ms = 0;
                    self.shards[idx].next_connect_allowed_ms = 0;
                    let queued = std::mem::take(&mut self.shards[idx].pending_initial);
                    // Exclude this shard from empty-close during any
                    // flush-driven capacity sweep: its pending now lives
                    // only in `queued`, so it looks empty and the sweep
                    // would close the mux connected microseconds ago (B1).
                    self.flushing_shard = Some(idx);
                    for (src, dst, payload) in queued {
                        self.handle_datagram_on_shard(idx, src, dst, &payload);
                    }
                    self.flushing_shard = None;
                    // A flush that inserted no session (all datagrams
                    // dropped at capacity) must not leave an orphaned mux
                    // open until the mux reader idle timeout reaps it.
                    self.close_shard_if_idle(idx);
                }
                Ok(None) | Err(oneshot::error::TryRecvError::Closed) => {
                    self.shards[idx].connecting = None;
                    self.shards[idx].connect_task = None;
                    if !self.shards[idx].pending_initial.is_empty() {
                        let cleared = self.shards[idx].pending_initial.len() as u64;
                        self.drops.udp_pending_full.add(cleared);
                        self.shards[idx].pending_initial.clear();
                    }
                    let next_backoff = if self.shards[idx].connect_backoff_ms == 0 {
                        INITIAL_CONNECT_BACKOFF_MS
                    } else {
                        (self.shards[idx].connect_backoff_ms * 2).min(MAX_CONNECT_BACKOFF_MS)
                    };
                    self.shards[idx].connect_backoff_ms = next_backoff;
                    self.shards[idx].next_connect_allowed_ms =
                        self.now_ms().saturating_add(next_backoff);
                }
                Err(oneshot::error::TryRecvError::Empty) => {}
            }
            idx += 1;
        }
        self.connecting_shards = self
            .shards
            .iter()
            .filter(|shard| shard.connecting.is_some())
            .count();
    }

    /// Gracefully closes shard `idx`'s mux when nothing is pinned to it,
    /// nothing is queued, and no connect is in flight.
    fn close_shard_if_idle(&mut self, idx: usize) {
        let Some(shard) = self.shards.get(idx) else {
            return;
        };
        if shard.connecting.is_some() || !shard.pending_initial.is_empty() {
            return;
        }
        if self.sessions.values().any(|e| e.shard_idx == idx) {
            return;
        }
        if let Some(mux) = self.shards[idx].mux.take() {
            spawn_graceful_close(mux);
        }
    }

    /// Load of one shard: live pinned sessions plus distinct queued
    /// initial sources. Scans the bounded session table; only runs when a
    /// new session is created, never on the per-datagram fast path.
    fn shard_load(&self, idx: usize) -> usize {
        let live = self
            .sessions
            .values()
            .filter(|entry| entry.shard_idx == idx)
            .count();
        let mut pending_sources: Vec<SocketAddr> = Vec::new();
        for (src, _, _) in &self.shards[idx].pending_initial {
            if !pending_sources.contains(src) {
                pending_sources.push(*src);
            }
        }
        live + pending_sources.len()
    }

    fn shard_in_backoff(&self, idx: usize, now_ms: u64) -> bool {
        let shard = &self.shards[idx];
        shard.connecting.is_none()
            && shard.mux.as_ref().is_none_or(|m| !m.is_open())
            && now_ms < shard.next_connect_allowed_ms
    }

    /// Picks the shard for a new NAT session: least-loaded first, which
    /// prefers an unused shard (load 0) while one exists. Shards in
    /// reconnect backoff are skipped unless every shard is in backoff.
    /// Ties go to the lowest index, so the first empty-but-open shard is
    /// reused before paying for a new handshake.
    fn pick_shard(&self) -> usize {
        let now_ms = self.now_ms();
        let mut best_idx = 0;
        let mut best_load = usize::MAX;
        for pass in 0..2 {
            for idx in 0..self.shards.len() {
                if pass == 0 && self.shard_in_backoff(idx, now_ms) {
                    continue;
                }
                let load = self.shard_load(idx);
                if load < best_load {
                    best_load = load;
                    best_idx = idx;
                    if load == 0 {
                        return best_idx;
                    }
                }
            }
            if best_load != usize::MAX {
                break;
            }
        }
        best_idx
    }

    /// Handles one outbound UDP datagram from `src` to `dst` without blocking
    /// the TUN event loop. Existing sessions stay pinned to their shard;
    /// a new session is assigned to the least-loaded shard.
    pub fn handle_datagram(&mut self, src: SocketAddr, dst: SocketAddr, payload: &[u8]) {
        self.handle_datagram_inner(src, dst, payload, None);
    }

    /// [`UdpNatBridge::handle_datagram`] for a datagram flushed from a
    /// shard's pending queue: a new session must land on that same shard.
    fn handle_datagram_on_shard(
        &mut self,
        shard_idx: usize,
        src: SocketAddr,
        dst: SocketAddr,
        payload: &[u8],
    ) {
        self.handle_datagram_inner(src, dst, payload, Some(shard_idx));
    }

    fn handle_datagram_inner(
        &mut self,
        src: SocketAddr,
        dst: SocketAddr,
        payload: &[u8],
        forced_shard: Option<usize>,
    ) {
        if payload.is_empty() || payload.len() > MAX_PAYLOAD_LEN {
            self.drops.udp_payload_invalid.incr();
            return;
        }
        // Complete/flush in-flight shard connects before routing this
        // datagram, but skip the shard scan when no shard is connecting;
        // the engine loop still calls `poll_connect` every tick.
        if self.connecting_shards > 0 {
            self.poll_connect();
        }

        let now_ms = self.now_ms();
        if let Some(entry) = self.sessions.get_mut(&src) {
            if !entry.tx.is_closed()
                && !entry.task.is_finished()
                && !entry.finished.load(Ordering::Acquire)
            {
                // Stamp activity only on a successful send: an undelivered
                // datagram must not refresh the idle clock.
                match entry.tx.try_send((dst, queued_payload(payload))) {
                    Ok(()) => entry.last_active_ms.store(now_ms, Ordering::Release),
                    Err(_) => self.drops.udp_session_queue_full.incr(),
                }
                return;
            }
            if let Some(dead) = self.remove_session(src) {
                count_session_abort_drops(&dead.tx, &self.drops);
                dead.task.abort();
            }
        }

        if self.sessions.len() >= self.bridge_config.max_sessions {
            self.sweep_idle();
            if self.sessions.len() >= self.bridge_config.max_sessions {
                note_session_limit(
                    &self.drops,
                    self.bridge_config.max_sessions,
                    &UDP_SESSION_LIMIT_LOG,
                );
                return;
            }
        }

        let shard_idx = match forced_shard {
            Some(idx) if idx < self.shards.len() => idx,
            _ => self.pick_shard(),
        };
        let mux = match self.shards.get(shard_idx).and_then(|s| s.mux.as_ref()) {
            Some(existing) if existing.is_open() => existing.clone(),
            _ => {
                if let Some(shard) = self.shards.get_mut(shard_idx) {
                    shard.mux = None;
                }
                self.start_background_connect(shard_idx);
                self.queue_pending(shard_idx, src, dst, payload);
                return;
            }
        };

        let task_mux = mux.clone();
        let first_dest = socket_to_netloc(dst);
        // The `GlobalID` derives from the local source only, so the same
        // flow keeps the same id across mux reconnects. Datagrams queued in
        // `pending_initial` already carry `src`, so a queued `New` frame
        // derives the identical id when its shard finally connects.
        let global_id = XudpClient::derive_global_id(&self.global_id_key, src);
        let mut session = match mux.open_session_with_global_id(first_dest, Some(global_id)) {
            Ok(session) => session,
            Err(err) => {
                debug!(%src, error = %err, "failed to open XUDP session");
                if !mux.is_open() {
                    // Only clear the slot if it still holds this dead mux.
                    if let Some(shard) = self.shards.get_mut(shard_idx)
                        && shard
                            .mux
                            .as_ref()
                            .is_some_and(|m| Arc::ptr_eq(&m.client, &mux.client))
                    {
                        shard.mux = None;
                    }
                    self.start_background_connect(shard_idx);
                    self.queue_pending(shard_idx, src, dst, payload);
                } else if matches!(err, XudpClientError::OutboundQueueFull) {
                    self.drops.udp_mux_q.incr();
                } else {
                    self.drops.udp_session_table_full.incr();
                }
                return;
            }
        };

        let (tx, mut rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(PER_SESSION_SEND_QUEUE);
        if tx.try_send((dst, queued_payload(payload))).is_err() {
            // The channel was just created with capacity, so this only happens
            // if it is already closed; count it like any other queue drop.
            self.drops.udp_session_queue_full.incr();
        }

        let tun_tx = self.tun_tx.clone();
        let task_drops = Arc::clone(&self.drops);
        let last_active_ms = Arc::new(AtomicU64::new(now_ms));
        let task_active = Arc::clone(&last_active_ms);
        let start = self.start;
        let finished = Arc::new(AtomicBool::new(false));
        let session_guard = ActiveUdpSessionGuard::enter_with_notify(
            self.active_sessions.as_ref(),
            Some(Arc::clone(&finished)),
            Some(Arc::clone(&self.finished_sessions)),
            Some(Arc::clone(&self.waker)),
        );

        let reply_pool = Arc::clone(&self.reply_pool);
        let task = tokio::spawn(async move {
            let _session_guard = session_guard;
            let mut last_dst = dst;
            // One pooled buffer per reply: the engine returns it after writing
            // the packet, so a reply stream stops allocating per datagram.
            let mut reply_buf = reply_pool.take();
            // No idle timer here: `sweep_idle` expires the session and aborts
            // this task, so per-datagram timer churn is not needed.
            'session: loop {
                tokio::select! {
                    maybe_out = rx.recv() => {
                        let Some((mut target, mut data)) = maybe_out else {
                            count_session_end_drops(&mut rx, task_drops.as_ref());
                            break;
                        };
                        // Drain already-queued datagrams from this session's
                        // bounded channel without waiting, so a burst is
                        // encoded and queued back-to-back for the mux writer
                        // to coalesce into one write batch.
                        loop {
                            if !data.is_empty() && data.len() <= MAX_PAYLOAD_LEN {
                                last_dst = target;
                                task_active.store(
                                    start.elapsed().as_millis() as u64,
                                    Ordering::Release,
                                );
                                // Never await the shared mux queue here: a full
                                // outbound queue would stop this task from
                                // draining inbound replies.
                                match session.try_send_owned(socket_to_netloc(target), data) {
                                    Ok(()) => {}
                                    Err(XudpClientError::OutboundQueueFull) => {
                                        task_drops.udp_mux_q.incr();
                                    }
                                    Err(XudpClientError::Closed) => {
                                        task_drops
                                            .udp_dropped
                                            .add(1u64.saturating_add(rx.len() as u64));
                                        // Drain so a later abort during `close()`
                                        // cannot recount the same datagrams.
                                        while rx.try_recv().is_ok() {}
                                        debug!(%target, "xudp session ended; dropping datagrams");
                                        break 'session;
                                    }
                                    Err(err) => {
                                        task_drops
                                            .udp_dropped
                                            .add(1u64.saturating_add(rx.len() as u64));
                                        while rx.try_recv().is_ok() {}
                                        if let Some(suppressed) = UDP_SESSION_SEND_LOG.allow() {
                                            warn!(%target, error = %err, suppressed, "xudp session send_to failed");
                                        }
                                        break 'session;
                                    }
                                }
                            }
                            match rx.try_recv() {
                                Ok((next_target, next_data)) => {
                                    target = next_target;
                                    data = next_data;
                                }
                                Err(_) => break,
                            }
                        }
                    }
                    maybe_reply = session.recv() => {
                        let Some(reply) = maybe_reply else {
                            count_session_end_drops(&mut rx, task_drops.as_ref());
                            break;
                        };
                        task_active.store(start.elapsed().as_millis() as u64, Ordering::Release);
                        let (src_ip, src_port) = match reply.source {
                            Some(NetLocation { address: Address::Ipv4(ip), port }) => (IpAddr::V4(ip), port),
                            Some(NetLocation { address: Address::Ipv6(ip), port }) => (IpAddr::V6(ip), port),
                            _ => (last_dst.ip(), last_dst.port()),
                        };
                        if build_ip_udp_packet_into(
                            &mut reply_buf,
                            src_ip,
                            src_port,
                            src.ip(),
                            src.port(),
                            &reply.payload,
                        )
                        .is_some()
                        {
                            match tun_tx.try_send(std::mem::take(&mut reply_buf)) {
                                Ok(()) => reply_buf = reply_pool.take(),
                                Err(err) => {
                                    task_drops.tun_tx_full.incr();
                                    reply_buf = err.into_inner();
                                    if reply_buf.capacity() > REPLY_BUF_RETAIN_CAP {
                                        reply_buf = reply_pool.take();
                                    }
                                }
                            }
                        } else {
                            task_drops.udp_dropped.incr();
                        }
                        sync_mux_drops(&session, &task_mux, &task_drops);
                    }
                }
            }
            sync_mux_drops(&session, &task_mux, &task_drops);
            let _ = session.close().await;
        });

        self.insert_session(
            src,
            NatEntry {
                tx,
                last_active_ms,
                finished,
                task,
                shard_idx,
            },
        );
    }

    /// Queues one datagram for the next mux connect on `shard_idx`,
    /// dropping it (and counting the drop) when that shard's bounded
    /// queue is full or the index is stale. Datagrams queue FIFO up to
    /// [`MAX_PENDING_CONNECT_DATAGRAMS`] per shard, including repeats
    /// from one source: overwriting a queued datagram would discard
    /// distinct payloads sent in a burst before the connect completes.
    fn queue_pending(
        &mut self,
        shard_idx: usize,
        src: SocketAddr,
        dst: SocketAddr,
        payload: &[u8],
    ) {
        let Some(shard) = self.shards.get_mut(shard_idx) else {
            self.drops.udp_pending_full.incr();
            return;
        };
        if shard.pending_initial.len() < MAX_PENDING_CONNECT_DATAGRAMS {
            shard
                .pending_initial
                .push_back((src, dst, queued_payload(payload)));
        } else {
            self.drops.udp_pending_full.incr();
        }
    }

    /// Removes expired or finished NAT entries (checking both outbound and
    /// inbound activity timestamps).
    pub fn sweep_idle(&mut self) {
        self.sweep_idle_excluding(self.flushing_shard);
    }

    /// [`UdpNatBridge::sweep_idle`] with one shard excluded from the
    /// empty-shard close (the shard currently flushing, see B1).
    fn sweep_idle_excluding(&mut self, exclude: Option<usize>) {
        let now_ms = self.now_ms();
        let idle_ms = self.bridge_config.idle_timeout.as_millis() as u64;
        let drops = Arc::clone(&self.drops);
        self.sessions.retain(|_, entry| {
            let last = entry.last_active_ms.load(Ordering::Acquire);
            let alive = !entry.finished.load(Ordering::Acquire)
                && !entry.task.is_finished()
                && now_ms.saturating_sub(last) < idle_ms;
            if !alive {
                count_session_abort_drops(&entry.tx, &drops);
                entry.task.abort();
            }
            alive
        });
        // A sweep reads every activity clock, so the next delay query must
        // recompute instead of reusing a deadline this sweep just proved stale.
        self.invalidate_sweep_cache();
        // Drop each shard's XUDP mux as soon as that shard has no live NAT
        // sessions and nothing queued, so its reader/writer tasks and
        // upstream socket close at the NAT idle boundary instead of holding
        // an idle timer. Other shards stay open. The graceful close runs
        // in a bounded waiter (see `spawn_graceful_close`): session tasks
        // aborted in this same pass still hold their mux Arc until the
        // runtime next polls them, so an immediate `try_unwrap` here would
        // almost always skip the flush and lose the queued frames.
        for idx in 0..self.shards.len() {
            if Some(idx) == exclude {
                continue;
            }
            let has_live = self.sessions.values().any(|e| e.shard_idx == idx);
            if has_live
                || !self.shards[idx].pending_initial.is_empty()
                || self.shards[idx].connecting.is_some()
            {
                continue;
            }
            if let Some(mux) = self.shards[idx].mux.take() {
                spawn_graceful_close(mux);
            }
        }
    }

    /// Marks the sweep deadline cache stale after a session-table mutation.
    fn invalidate_sweep_cache(&mut self) {
        self.sweep_cache.invalidate();
    }

    /// Runs one bounded idle sweep when the cached deadline is due. The engine
    /// calls this once per tick before its biased select, so continuous TUN
    /// traffic cannot starve NAT cleanup.
    pub fn sweep_if_due(&mut self) -> (bool, Option<u64>) {
        if self.finished_sessions.swap(false, Ordering::AcqRel) {
            self.sweep_cache.invalidate();
        }
        let now_ms = self.now_ms();
        if !self.sweep_cache.is_due(now_ms) && self.sweep_cache.needs_refresh(now_ms) {
            self.refresh_sweep_cache(now_ms);
        }
        if self.sweep_cache.is_due(self.now_ms()) {
            self.sweep_idle();
            return (true, self.next_sweep_delay_ms());
        }
        (false, self.next_sweep_delay_ms())
    }

    /// Recomputes the cached idle-sweep deadline with one session scan.
    fn refresh_sweep_cache(&mut self, now_ms: u64) {
        let deadline_ms = self.scan_sweep_deadline_ms(now_ms);
        self.sweep_cache = SweepDeadlineCache {
            deadline_ms,
            computed_ms: now_ms,
            valid: true,
        };
    }

    /// Returns the next timer delay needed for idle UDP session sweeping or
    /// XUDP reconnect backoff retry when datagrams are queued, or `None` when
    /// idle (allowing the TUN engine to sleep with zero idle wakeups).
    ///
    /// Reads (and populates on miss) the cached sweep deadline, so repeated
    /// calls between mutations never rescan the session table. When a session
    /// task exits while the cache is warm, [`ActiveUdpSessionGuard::drop`]
    /// flips `finished_sessions` and wakes the engine via `waker`, so reaping
    /// happens immediately without waking the CPU periodically while idle.
    pub fn next_sweep_delay_ms(&mut self) -> Option<u64> {
        if self.finished_sessions.swap(false, Ordering::AcqRel) {
            self.sweep_cache.invalidate();
        }
        let now_ms = self.now_ms();
        let session_delay = if self.sweep_cache.valid {
            self.sweep_cache.delay_ms(now_ms)
        } else {
            self.refresh_sweep_cache(now_ms);
            self.sweep_cache.delay_ms(now_ms)
        };
        let mut backoff_delay: Option<u64> = None;
        for shard in &self.shards {
            if !shard.pending_initial.is_empty()
                && shard.connecting.is_none()
                && shard.mux.as_ref().is_none_or(|m| !m.is_open())
            {
                let delay = shard.next_connect_allowed_ms.saturating_sub(now_ms);
                backoff_delay = Some(backoff_delay.map_or(delay, |min| min.min(delay)));
            }
        }
        match (session_delay, backoff_delay) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        }
    }

    /// Returns the absolute bridge-clock deadline of the next idle sweep, or
    /// `None` when no session needs one.
    ///
    /// Single pass: a finished session task is reaped by the next sweep, so it
    /// forces an immediate deadline instead of keeping its slot until the idle
    /// timeout. Otherwise the earliest real expiry wins.
    fn scan_sweep_deadline_ms(&self, now_ms: u64) -> Option<u64> {
        #[cfg(test)]
        self.sweep_scans.set(self.sweep_scans.get() + 1);
        let idle_ms = self.bridge_config.idle_timeout.as_millis() as u64;
        let mut deadline_ms: Option<u64> = None;
        for entry in self.sessions.values() {
            if entry.finished.load(Ordering::Acquire) || entry.task.is_finished() {
                return Some(now_ms);
            }
            let last = entry.last_active_ms.load(Ordering::Acquire);
            let deadline = last.saturating_add(idle_ms);
            deadline_ms = Some(deadline_ms.map_or(deadline, |min| min.min(deadline)));
        }
        deadline_ms
    }

    fn start_background_connect(&mut self, shard_idx: usize) {
        let Some(shard) = self.shards.get(shard_idx) else {
            return;
        };
        if shard.connecting.is_some() {
            return;
        }
        if self.now_ms() < shard.next_connect_allowed_ms {
            return;
        }
        // No Tokio runtime (sync-context caller of the pub API): leave
        // `connecting` unset so the datagram stays queued and a later
        // async `poll_connect` retries, instead of panicking in `spawn`.
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let (tx, rx) = oneshot::channel();
        let client_cfg = self.client_config.clone();
        let xudp_cfg = XudpClientConfig {
            max_sessions: self.bridge_config.max_sessions,
            outbound_queue: scaled_outbound_queue(self.shards.len()),
            ..XudpClientConfig::default()
        };
        let reality_pool = self.reality_pool.clone();
        let activity = self.activity.clone();
        let waker = Arc::clone(&self.waker);
        let handle = tokio::spawn(async move {
            let started = Instant::now();
            let result = match reality_pool {
                Some(pool) => XudpClient::connect_pooled(&client_cfg, xudp_cfg, &pool).await,
                None => XudpClient::connect(&client_cfg, xudp_cfg).await,
            };
            let result = match result {
                Ok(client) => {
                    if let Some(tracker) = activity.as_ref() {
                        tracker.record_dial_success(
                            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                        );
                    }
                    Some(Arc::new(client))
                }
                Err(err) => {
                    if let Some(tracker) = activity.as_ref() {
                        tracker.record_dial_failure(mux_connect_failure(&err));
                    }
                    if let Some(suppressed) = UDP_MUX_CONNECT_LOG.allow() {
                        warn!(error = %err, suppressed, "failed to connect XUDP mux to beam server");
                    }
                    None
                }
            };
            let _ = tx.send(result);
            waker.notify_one();
        });
        self.shards[shard_idx].connecting = Some(rx);
        self.shards[shard_idx].connect_task = Some(handle);
        self.connecting_shards = self.connecting_shards.saturating_add(1);
    }
}

impl Drop for UdpNatBridge {
    fn drop(&mut self) {
        for shard in &mut self.shards {
            if let Some(handle) = shard.connect_task.take() {
                handle.abort();
            }
        }
        for (_, entry) in self.sessions.drain() {
            // Same snapshot-before-abort accounting as reset/sweep, so
            // teardown does not silently undercount queued datagrams.
            count_session_abort_drops(&entry.tx, &self.drops);
            entry.task.abort();
        }
    }
}

/// Bounded wait for a closing mux's last other Arc holder (a session task
/// aborted in the same sweep) to release it, mirroring the 2 s flush bound
/// inside `XudpClient::close`.
const CLOSE_WAIT_TIMEOUT: Duration = Duration::from_secs(2);

/// Gracefully closes `handle`'s mux once it is the only Arc holder left:
/// flushes queued frames and sends `close_notify`. Session tasks aborted
/// in the sweep that took the slot still hold a handle clone until the
/// runtime polls them, so an immediate `try_unwrap` would skip the flush.
/// The waiter holds no last-holder guard ref (see [`MuxHandle`]), so the
/// final session handle dropping fires its `Notify` and wakes this waiter
/// with zero polling; after at most [`CLOSE_WAIT_TIMEOUT`] it drops its
/// ref instead (the client then drops abruptly when the last holder
/// releases, discarding any still-queued frames uncounted). With no Tokio
/// runtime the ref is dropped immediately as the same fallback.
fn spawn_graceful_close(handle: MuxHandle) {
    let MuxHandle { client, _last } = handle;
    let dropped = Arc::clone(&_last.dropped);
    // Dropping our guard ref here means the guard fires when the last
    // session handle drops — or right now, storing a `Notify` permit for
    // the waiter below, when this handle was already the last one.
    drop(_last);
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    runtime.spawn(async move {
        let drained = async {
            loop {
                if Arc::strong_count(&client) == 1 {
                    return;
                }
                dropped.notified().await;
            }
        };
        if tokio::time::timeout(CLOSE_WAIT_TIMEOUT, drained)
            .await
            .is_err()
        {
            return;
        }
        // No await since the count check, so no new Arc can have appeared.
        if let Ok(client) = Arc::try_unwrap(client) {
            client.close().await;
        }
    });
}

/// Per-shard outbound queue scaled so total mux buffering is invariant
/// under sharding (256 frames across all shards, at least 16 per shard).
fn scaled_outbound_queue(shards: usize) -> usize {
    XudpClientConfig::default()
        .outbound_queue
        .div_ceil(shards.max(1))
        .max(16)
}

/// Copies one datagram into a queue buffer with XUDP frame-header headroom so
/// `XudpSession::send_owned` can prepend the header without a second allocation.
fn queued_payload(payload: &[u8]) -> Vec<u8> {
    let mut buf = XudpSession::alloc_payload(payload.len());
    buf.extend_from_slice(payload);
    buf
}

/// Bounded, passive pool of synthesized TUN reply packet buffers.
///
/// Every UDP reply and DNS answer is a fresh `Vec` today. The engine returns
/// each buffer here after writing it, so the next reply reuses that allocation
/// instead of calling the allocator per datagram. The pool holds at most
/// [`REPLY_BUF_POOL_MAX`] buffers and has no background task or timer.
#[derive(Debug, Default)]
pub(crate) struct ReplyBufPool {
    free: Mutex<Vec<Vec<u8>>>,
}

impl ReplyBufPool {
    /// Takes one spare buffer, or an empty one when the pool has none.
    pub(crate) fn take(&self) -> Vec<u8> {
        match self.free.lock() {
            Ok(mut free) => free.pop().unwrap_or_default(),
            Err(_) => Vec::new(),
        }
    }

    /// Drops every retained buffer so burst-peak capacity returns to the
    /// allocator on idle reclaim. The [`REPLY_BUF_POOL_MAX`] bound in
    /// [`Self::put`] is unchanged; later replies reallocate on demand.
    pub(crate) fn clear(&self) {
        if let Ok(mut free) = self.free.lock() {
            free.clear();
            free.shrink_to_fit();
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.free.lock().map(|free| free.is_empty()).unwrap_or(true)
    }

    /// Returns `buf` unless it is empty, oversized, or the pool is full.
    pub(crate) fn put(&self, mut buf: Vec<u8>) {
        if buf.capacity() == 0 || buf.capacity() > REPLY_BUF_RETAIN_CAP {
            return;
        }
        let Ok(mut free) = self.free.lock() else {
            return;
        };
        if free.len() >= REPLY_BUF_POOL_MAX {
            return;
        }
        buf.clear();
        free.push(buf);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.free.lock().map(|free| free.len()).unwrap_or(0)
    }
}

/// Folds a ones-complement sum and inverts it, exactly as
/// `packet::fold_checksum` does for the shared builders.
fn fold_checksum(mut sum: u64) -> u16 {
    sum = (sum & 0xffff_ffff) + (sum >> 32);
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    !(sum as u16)
}

fn l4_udp_checksum(src_ip: IpAddr, dst_ip: IpAddr, segment: &[u8]) -> u16 {
    // The UDP pseudo-header is the source address, the destination address, a
    // zero pad byte, the protocol, and the UDP length.
    let mut sum = match (src_ip, dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => sum_bytes(&s.octets()) + sum_bytes(&d.octets()),
        (IpAddr::V6(s), IpAddr::V6(d)) => sum_bytes(&s.octets()) + sum_bytes(&d.octets()),
        _ => 0,
    };
    sum += u64::from(IP_PROTO_UDP);
    sum += segment.len() as u64;
    sum += sum_bytes(segment);
    fold_checksum(sum)
}

/// Writes one IPv4 or IPv6 UDP packet with valid checksums into `buf`, reusing
/// its allocation instead of allocating a fresh packet per datagram.
///
/// The wire layout matches `packet::build_ip_udp_packet` byte for byte;
/// `build_ip_udp_packet_into_matches_the_shared_builder` pins the two together.
/// Returns `None` when the addresses are mixed-family or the packet does not
/// fit the 16-bit IP length field.
pub(crate) fn build_ip_udp_packet_into(
    buf: &mut Vec<u8>,
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    payload: &[u8],
) -> Option<()> {
    let udp_len = UDP_HEADER_LEN.checked_add(payload.len())?;
    let udp_len_u16 = u16::try_from(udp_len).ok()?;
    let (header_len, ipv4_total_len) = match (src_ip, dst_ip) {
        (IpAddr::V4(_), IpAddr::V4(_)) => {
            let total = u16::try_from(IPV4_MIN_HEADER_LEN.checked_add(udp_len)?).ok()?;
            (IPV4_MIN_HEADER_LEN, Some(total))
        }
        (IpAddr::V6(_), IpAddr::V6(_)) => (IPV6_HEADER_LEN, None),
        _ => return None,
    };
    let total_bytes = header_len.checked_add(udp_len)?;
    buf.clear();
    // Only the IP and UDP headers are zero-filled; the payload is appended, so
    // a full datagram is never written twice.
    let header_total = header_len.checked_add(UDP_HEADER_LEN)?;
    buf.reserve(total_bytes);
    buf.resize(header_total, 0);

    match (src_ip, dst_ip) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let total_len = ipv4_total_len?;
            let ip = &mut buf[..IPV4_MIN_HEADER_LEN];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&total_len.to_be_bytes());
            ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
            ip[8] = 64;
            ip[9] = IP_PROTO_UDP;
            ip[12..16].copy_from_slice(&src.octets());
            ip[16..20].copy_from_slice(&dst.octets());
            let ip_cksum = fold_checksum(sum_bytes(ip));
            ip[10..12].copy_from_slice(&ip_cksum.to_be_bytes());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let ip = &mut buf[..IPV6_HEADER_LEN];
            ip[0] = 0x60;
            ip[4..6].copy_from_slice(&udp_len_u16.to_be_bytes());
            ip[6] = IP_PROTO_UDP;
            ip[7] = 64;
            ip[8..24].copy_from_slice(&src.octets());
            ip[24..40].copy_from_slice(&dst.octets());
        }
        _ => return None,
    }

    // The payload is appended rather than copied into a pre-zeroed region, so a
    // full datagram is written once.
    buf.extend_from_slice(payload);
    let udp = &mut buf[header_len..];
    udp[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len_u16.to_be_bytes());
    let cksum = l4_udp_checksum(src_ip, dst_ip, udp);
    // RFC 768: a computed zero checksum field means "no checksum".
    udp[6..8].copy_from_slice(&(if cksum == 0 { 0xffff } else { cksum }).to_be_bytes());
    Some(())
}

/// Moves mux-level reply and writer-timeout drops into the status counters.
fn sync_mux_drops(session: &XudpSession, mux: &XudpClient, drops: &DropCounters) {
    let dropped = session.take_dropped_replies();
    if dropped > 0 {
        drops.udp_mux_q.add(dropped);
    }
    let writer_dropped = mux.take_dropped_frames();
    if writer_dropped > 0 {
        drops.udp_dropped.add(writer_dropped);
    }
}

/// Counts datagrams still queued for a session whose task is about to be
/// aborted (the graceful end-of-session path never runs for an abort).
///
/// Approximate on this path: the count is a snapshot taken before `abort()`
/// runs, so a task that receives a datagram in between can be counted for a
/// datagram it then sends. The error is bounded by the 32-datagram queue and
/// touches only the `udp_dropped` counter. Task-end counting drains the
/// queue, so the same datagrams are not counted twice there.
fn count_session_abort_drops(tx: &mpsc::Sender<(SocketAddr, Vec<u8>)>, drops: &DropCounters) {
    let queued = tx.max_capacity().saturating_sub(tx.capacity()) as u64;
    if queued > 0 {
        drops.udp_dropped.add(queued);
    }
}

fn count_session_end_drops(rx: &mut mpsc::Receiver<(SocketAddr, Vec<u8>)>, drops: &DropCounters) {
    // Drain while counting: this task will never send these datagrams, and
    // draining keeps a later abort-during-close from recounting them.
    let mut queued = 0u64;
    while rx.try_recv().is_ok() {
        queued += 1;
    }
    drops.udp_dropped.add(queued);
}

fn socket_to_netloc(addr: SocketAddr) -> NetLocation {
    let address = match addr.ip() {
        IpAddr::V4(v4) => Address::Ipv4(v4),
        IpAddr::V6(v6) => Address::Ipv6(v6),
    };
    NetLocation {
        address,
        port: addr.port(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn dummy_drops() -> Arc<DropCounters> {
        Arc::new(DropCounters::default())
    }

    fn dummy_client_config() -> BeamClientConfig {
        let reality = beam_core::reality::RealityClientConfig::new(
            [1u8; 32],
            "0123456789abcdef",
            "whatsapp.net",
        )
        .expect("reality");
        BeamClientConfig::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
            reality,
            [2u8; 16],
        )
    }

    fn nat_src(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), port)
    }

    fn nat_dst() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)
    }

    fn pending_total(bridge: &UdpNatBridge) -> usize {
        bridge.shards.iter().map(|s| s.pending_initial.len()).sum()
    }

    fn active_shard_count(bridge: &UdpNatBridge) -> usize {
        bridge.shards.iter().filter(|s| s.is_active()).count()
    }

    fn shard_of(bridge: &UdpNatBridge, src: SocketAddr) -> Option<usize> {
        bridge.sessions.get(&src).map(|e| e.shard_idx)
    }

    fn test_bridge(
        max_shards: usize,
        max_sessions: usize,
        idle_timeout: Duration,
    ) -> (UdpNatBridge, mpsc::Receiver<Vec<u8>>) {
        let (tun_tx, tun_rx) = mpsc::channel(64);
        let bridge = UdpNatBridge::new(
            dummy_client_config(),
            UdpBridgeConfig {
                max_shards,
                max_sessions,
                idle_timeout,
            },
            tun_tx,
            Arc::new(Notify::new()),
            dummy_drops(),
        );
        (bridge, tun_rx)
    }

    fn install_test_mux(
        bridge: &mut UdpNatBridge,
        idx: usize,
        max_sessions: usize,
        reply_queue: usize,
        outbound_queue: usize,
    ) -> mpsc::Receiver<Vec<u8>> {
        let (client, outbound_rx) =
            XudpClient::new_for_test(max_sessions, reply_queue, outbound_queue);
        bridge.shards[idx].mux = Some(MuxHandle::new(client));
        outbound_rx
    }

    /// Aborts a shard's spawned connect task and completes its connect
    /// with `client` through the real `poll_connect` flush path.
    fn complete_shard_connect(bridge: &mut UdpNatBridge, idx: usize, client: XudpClient) {
        if let Some(handle) = bridge.shards[idx].connect_task.take() {
            handle.abort();
        }
        let (tx, rx) = oneshot::channel();
        bridge.shards[idx].connecting = Some(rx);
        let _ = tx.send(Some(Arc::new(client)));
        bridge.poll_connect();
    }

    async fn recv_frame(rx: &mut mpsc::Receiver<Vec<u8>>, what: &str) -> Vec<u8> {
        tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap_or_else(|_| panic!("{what}: timed out waiting for a mux frame"))
            .unwrap_or_else(|| panic!("{what}: mux outbound queue closed"))
    }

    fn frame_has(frame: &[u8], marker: &[u8]) -> bool {
        frame.windows(marker.len()).any(|window| window == marker)
    }

    fn insert_fake_entry(
        bridge: &mut UdpNatBridge,
        src: SocketAddr,
        last_active_ms: u64,
    ) -> mpsc::Receiver<(SocketAddr, Vec<u8>)> {
        insert_fake_entry_on_shard(bridge, src, last_active_ms, 0)
    }

    fn insert_fake_entry_on_shard(
        bridge: &mut UdpNatBridge,
        src: SocketAddr,
        last_active_ms: u64,
        shard_idx: usize,
    ) -> mpsc::Receiver<(SocketAddr, Vec<u8>)> {
        let (tx, rx) = mpsc::channel(PER_SESSION_SEND_QUEUE);
        let finished = Arc::new(AtomicBool::new(false));
        let task_guard = ActiveUdpSessionGuard::enter_with_notify(
            None,
            Some(Arc::clone(&finished)),
            Some(Arc::clone(&bridge.finished_sessions)),
            Some(Arc::clone(&bridge.waker)),
        );
        let task = tokio::spawn(async move {
            let _guard = task_guard;
            std::future::pending::<()>().await;
        });
        bridge.insert_session(
            src,
            NatEntry {
                tx,
                last_active_ms: Arc::new(AtomicU64::new(last_active_ms)),
                finished,
                task,
                shard_idx,
            },
        );
        rx
    }

    #[test]
    fn build_ip_udp_packet_into_matches_the_shared_builder() {
        use crate::packet::build_ip_udp_packet;
        let v4_src = IpAddr::V4(std::net::Ipv4Addr::new(172, 19, 0, 1));
        let v4_dst = IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1));
        let v6_src = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
        let v6_dst = IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let payloads: [&[u8]; 5] = [b"", b"x", b"dns-v4", &[0xab; 512], &[0x5a; 1233]];
        let mut buf = Vec::new();
        // Prime with the largest packet so every later build fits in place.
        build_ip_udp_packet_into(&mut buf, v6_src, 40_000, v6_dst, 53, &[0x5a; 1233])
            .expect("prime the pooled buffer");
        let (primed_ptr, primed_cap) = (buf.as_ptr(), buf.capacity());

        for payload in payloads {
            for (src, dst) in [(v4_src, v4_dst), (v6_src, v6_dst)] {
                let expected =
                    build_ip_udp_packet(src, 40_000, dst, 53, payload).expect("shared builder");
                build_ip_udp_packet_into(&mut buf, src, 40_000, dst, 53, payload)
                    .expect("pooled builder");
                assert_eq!(buf, expected, "wire bytes must match the shared builder");
            }
        }
        assert_eq!(
            (buf.as_ptr(), buf.capacity()),
            (primed_ptr, primed_cap),
            "a reused buffer must keep its allocation between packets"
        );
        // Mixed families cannot be encoded into one IP packet.
        assert!(
            build_ip_udp_packet_into(&mut buf, v4_src, 1, v6_dst, 2, b"x").is_none(),
            "a mixed-family packet must be rejected"
        );
    }

    #[test]
    fn reply_buf_pool_reuses_buffers_and_stays_bounded() {
        let pool = ReplyBufPool::default();
        assert_eq!(pool.len(), 0);
        assert_eq!(pool.take().capacity(), 0);

        for _ in 0..(REPLY_BUF_POOL_MAX + 4) {
            pool.put(Vec::with_capacity(1500));
        }
        assert_eq!(pool.len(), REPLY_BUF_POOL_MAX, "the pool must stay bounded");

        let buf = pool.take();
        assert!(buf.is_empty(), "pooled buffers are returned cleared");
        assert!(buf.capacity() >= 1500);

        // Zero-capacity and oversized buffers are not retained.
        let before = pool.len();
        pool.put(Vec::new());
        pool.put(Vec::with_capacity(REPLY_BUF_RETAIN_CAP + 1));
        assert_eq!(pool.len(), before);

        // Idle reclaim drops every retained buffer; the pool stays usable
        // and bounded afterwards.
        pool.clear();
        assert_eq!(pool.len(), 0, "clear must drop retained buffers");
        assert!(pool.is_empty());
        pool.put(Vec::with_capacity(1500));
        assert_eq!(pool.len(), 1);
        assert!(pool.take().capacity() >= 1500);
    }

    #[test]
    fn session_limit_line_is_rate_limited_under_a_burst() {
        let drops = DropCounters::default();
        let limiter = RateLimiter::new(1, Duration::from_millis(50));
        let fired = (0..6)
            .filter(|_| note_session_limit(&drops, 8, &limiter))
            .count();
        assert_eq!(
            drops.udp_session_table_full.get(),
            6,
            "every rejected datagram is counted"
        );
        assert_eq!(fired, 1, "one line per window under a burst");
    }

    #[test]
    fn mux_connect_failure_maps_connect_and_other_errors() {
        use beam_core::client::ClientError;
        // `Connect` delegates to `DialFailure::from_client_error`, so a
        // TCP-connect timeout keeps its stage and kind instead of the
        // generic fallback below.
        let connect_err = XudpClientError::Connect(ClientError::Timeout {
            stage: beam_core::client::STAGE_TCP_CONNECT,
        });
        assert_eq!(
            mux_connect_failure(&connect_err),
            DialFailure {
                stage: DialFailureStage::TcpConnect,
                kind: DialFailureKind::Timeout,
            }
        );
        // Every non-`Connect` error maps to the generic upstream failure.
        for err in [
            XudpClientError::Closed,
            XudpClientError::SessionLimit,
            XudpClientError::InvalidPayloadLength { length: 0, max: 1 },
            XudpClientError::OutboundQueueFull,
            XudpClientError::Frame(beam_core::xudp::XudpError::MissingDestination),
        ] {
            let failure = mux_connect_failure(&err);
            assert_eq!(failure.stage, DialFailureStage::Upstream, "{err:?}");
            assert_eq!(failure.kind, DialFailureKind::Other, "{err:?}");
        }
    }

    #[tokio::test]
    async fn next_sweep_delay_reaps_a_finished_session_task_at_once() {
        let (tun_tx, _tun_rx) = mpsc::channel(8);
        let mut bridge = UdpNatBridge::new(
            dummy_client_config(),
            UdpBridgeConfig {
                max_shards: DEFAULT_XUDP_SHARDS,
                max_sessions: 4,
                idle_timeout: Duration::from_secs(60),
            },
            tun_tx,
            Arc::new(Notify::new()),
            dummy_drops(),
        );

        // A session task that already exited must not linger for 60s.
        let task = tokio::spawn(async {});
        for _ in 0..8 {
            if task.is_finished() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            task.is_finished(),
            "short-lived session task did not finish"
        );
        let (tx, _rx) = mpsc::channel(PER_SESSION_SEND_QUEUE);
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 40_100);
        bridge.insert_session(
            src,
            NatEntry {
                tx,
                last_active_ms: Arc::new(AtomicU64::new(bridge.now_ms())),
                finished: Arc::new(AtomicBool::new(false)),
                task,
                shard_idx: 0,
            },
        );
        assert_eq!(
            bridge.next_sweep_delay_ms(),
            Some(0),
            "a finished session task must schedule an immediate sweep"
        );
        bridge.sweep_idle();
        assert!(bridge.sessions.is_empty(), "the finished session is reaped");
    }

    #[tokio::test]
    async fn finished_session_wakes_and_invalidates_a_warm_sweep_cache() {
        let (tun_tx, _tun_rx) = mpsc::channel(8);
        let waker = Arc::new(Notify::new());
        let mut bridge = UdpNatBridge::new(
            dummy_client_config(),
            UdpBridgeConfig {
                max_shards: DEFAULT_XUDP_SHARDS,
                max_sessions: 4,
                idle_timeout: Duration::from_secs(300),
            },
            tun_tx,
            Arc::clone(&waker),
            dummy_drops(),
        );
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 42_000);
        let now_ms = bridge.now_ms();
        let _rx = insert_fake_entry(&mut bridge, src, now_ms);

        // Warm the cache with a full 300s deadline so an idle engine sleeps
        // with zero periodic wakeups while the session stays alive.
        let delay = bridge.next_sweep_delay_ms().expect("a sweep deadline");
        assert!(bridge.sweep_cache.valid, "the cache is warm");
        assert!(
            (299_000..=300_000).contains(&delay),
            "idle session must sleep for full timeout without periodic wakeups, got {delay}ms"
        );

        // Arm the engine's waker, then exit the session task while the cached
        // deadline is still minutes out.
        let woken = waker.notified();
        bridge.sessions.get_mut(&src).expect("session").task.abort();
        tokio::time::timeout(Duration::from_millis(200), woken)
            .await
            .expect("session exit must wake the engine immediately");

        // Without advancing the clock, the next sweep sees the invalidation
        // flag and reaps the finished session immediately.
        let (swept, next_delay) = bridge.sweep_if_due();
        assert!(swept, "the finished session must be reaped immediately");
        assert_eq!(next_delay, None, "no sessions remain");
        assert!(
            bridge.sessions.is_empty(),
            "no dead session may linger after task exit"
        );
    }

    #[tokio::test]
    async fn zero_delay_sweep_runs_inline_even_when_the_device_stays_ready() {
        let (tun_tx, _tun_rx) = mpsc::channel(8);
        let mut bridge = UdpNatBridge::new(
            dummy_client_config(),
            UdpBridgeConfig::default(),
            tun_tx,
            Arc::new(Notify::new()),
            dummy_drops(),
        );
        let task = tokio::spawn(async {});
        for _ in 0..8 {
            if task.is_finished() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(task.is_finished(), "the fake session task must finish");
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40_100);
        let (tx, _rx) = mpsc::channel(PER_SESSION_SEND_QUEUE);
        bridge.insert_session(
            src,
            NatEntry {
                tx,
                last_active_ms: Arc::new(AtomicU64::new(bridge.now_ms())),
                finished: Arc::new(AtomicBool::new(false)),
                task,
                shard_idx: 0,
            },
        );
        assert_eq!(bridge.next_sweep_delay_ms(), Some(0));

        let mut sweeps = 0;
        for _ in 0..3 {
            let (swept, delay) = bridge.sweep_if_due();
            if swept {
                sweeps += 1;
                assert_eq!(delay, None, "empty bridge has no next sweep");
            }
            // A continuously ready device branch wins this biased select, as
            // it does on a busy tunnel; cleanup already ran before it.
            tokio::select! {
                biased;
                _ = std::future::ready(()) => {}
            }
        }
        assert_eq!(sweeps, 1, "one tick may sweep at most once");
        assert!(bridge.sessions.is_empty(), "finished session was reaped");
    }

    #[tokio::test]
    async fn next_sweep_delay_ms_tracks_the_earliest_session_expiry() {
        let (tun_tx, _tun_rx) = mpsc::channel(8);
        let waker = Arc::new(Notify::new());
        let mut bridge = UdpNatBridge::new(
            dummy_client_config(),
            UdpBridgeConfig {
                max_shards: DEFAULT_XUDP_SHARDS,
                max_sessions: 4,
                idle_timeout: Duration::from_secs(60),
            },
            tun_tx,
            Arc::clone(&waker),
            dummy_drops(),
        );
        assert_eq!(
            bridge.next_sweep_delay_ms(),
            None,
            "idle bridge must not wake"
        );

        // A fresh session schedules its real 60s expiry without periodic
        // wakeups; task exit invalidates the cache via `waker`.
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 40_000);
        // Pretend the bridge has been up for 70s so session ages are meaningful.
        bridge.start = Instant::now() - Duration::from_secs(70);
        let now_ms = bridge.now_ms();
        let _rx = insert_fake_entry(&mut bridge, src, now_ms);
        let delay = bridge
            .next_sweep_delay_ms()
            .expect("an active session schedules a sweep");
        assert!(
            (59_000..=60_000).contains(&delay),
            "expected about 60000ms (unclamped), got {delay}ms"
        );

        // An older session shortens the delay to its own expiry.
        let older = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 40_001);
        let _rx_older = insert_fake_entry(&mut bridge, older, now_ms.saturating_sub(5_000));
        let delay = bridge
            .next_sweep_delay_ms()
            .expect("the earliest expiry wins");
        assert!(
            (54_000..=55_000).contains(&delay),
            "expected about 55000ms, got {delay}ms"
        );

        // A session that is already past its idle timeout reports zero delay so
        // the sweep runs on the next engine iteration.
        let expired = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 40_002);
        let _rx_expired = insert_fake_entry(&mut bridge, expired, 0);
        assert_eq!(bridge.next_sweep_delay_ms(), Some(0));
    }

    #[tokio::test]
    async fn sweep_deadline_is_cached_and_still_exact() {
        let (tun_tx, _tun_rx) = mpsc::channel(8);
        let mut bridge = UdpNatBridge::new(
            dummy_client_config(),
            UdpBridgeConfig {
                max_shards: DEFAULT_XUDP_SHARDS,
                max_sessions: 8,
                idle_timeout: Duration::from_secs(60),
            },
            tun_tx,
            Arc::new(Notify::new()),
            dummy_drops(),
        );
        bridge.start = Instant::now() - Duration::from_secs(70);
        let now_ms = bridge.now_ms();
        for i in 0..8u16 {
            let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 41_000 + i);
            let _rx = insert_fake_entry(&mut bridge, src, now_ms);
        }

        // One scan computes the deadline; the delay is the exact earliest expiry.
        let (swept, delay) = bridge.sweep_if_due();
        assert!(!swept, "nothing has expired yet");
        assert!(
            (59_000..=60_000).contains(&delay.expect("a sweep deadline")),
            "expected about 60000ms, got {delay:?}"
        );
        let scans = bridge.sweep_scans.get();
        assert_eq!(scans, 1, "the first tick computes the deadline once");

        // Steady-state iterations must read the cache, not rescan 8 sessions.
        for _ in 0..16 {
            let (swept, delay) = bridge.sweep_if_due();
            assert!(!swept);
            assert!((59_000..=60_000).contains(&delay.expect("a sweep deadline")));
        }
        assert_eq!(
            bridge.sweep_scans.get(),
            scans,
            "a cached deadline must not rescan the session table per iteration"
        );
        let _ = bridge.next_sweep_delay_ms();
        assert_eq!(
            bridge.sweep_scans.get(),
            scans,
            "next_sweep_delay_ms must read the cache too"
        );

        // A session-table mutation invalidates the cache and is visible at once.
        let older = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 41_100);
        let _rx = insert_fake_entry(&mut bridge, older, now_ms.saturating_sub(58_000));
        let (swept, delay) = bridge.sweep_if_due();
        assert!(!swept, "2s of idle time is not an expiry");
        let delay = delay.expect("a sweep deadline");
        assert!(
            (1_900..=2_000).contains(&delay),
            "the inserted session shortens the delay, got {delay}ms"
        );
        assert!(
            bridge.sweep_scans.get() > scans,
            "the insert rescan is required"
        );

        // The cached deadline expiring reaps the expired session and recomputes.
        let expired = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 41_101);
        let _rx_expired = insert_fake_entry(&mut bridge, expired, 0);
        let (swept, delay) = bridge.sweep_if_due();
        assert!(swept, "an already expired session is reaped at once");
        assert!(!bridge.sessions.contains_key(&expired));
        assert_eq!(
            bridge.sessions.len(),
            9,
            "only the expired session was reaped"
        );
        // The recomputed deadline still tracks the youngest expiring session.
        let delay = delay.expect("a sweep deadline");
        assert!(
            (1_900..=2_000).contains(&delay),
            "the sweep must recompute, not reuse, its deadline, got {delay}ms"
        );
    }

    #[tokio::test]
    async fn handle_datagram_skips_sweep_on_fast_path_and_sweeps_lazily_at_capacity() {
        let (tun_tx, _tun_rx) = mpsc::channel(8);
        let waker = Arc::new(Notify::new());
        let mut bridge = UdpNatBridge::new(
            dummy_client_config(),
            UdpBridgeConfig {
                max_shards: DEFAULT_XUDP_SHARDS,
                max_sessions: 2,
                idle_timeout: Duration::from_millis(20),
            },
            tun_tx,
            waker,
            dummy_drops(),
        );

        let src_active = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 50_001);
        let src_expired = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 50_002);
        let src_new = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 50_003);
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);

        // Ensure `now_ms()` exceeds `idle_timeout` so `last_active_ms = 0` is expired.
        tokio::time::sleep(Duration::from_millis(30)).await;
        let now_ms = bridge.now_ms();
        let mut rx_active = insert_fake_entry(&mut bridge, src_active, now_ms);
        let _rx_expired = insert_fake_entry(&mut bridge, src_expired, 0);
        assert_eq!(bridge.sessions.len(), 2);

        // Steady-state packet for an existing session stays O(1) and does NOT sweep.
        bridge.handle_datagram(src_active, dst, b"ping");
        let (got_dst, got_payload) = rx_active.try_recv().expect("forwarded to existing session");
        assert_eq!(got_dst, dst);
        assert_eq!(got_payload, b"ping");
        assert_eq!(
            bridge.sessions.len(),
            2,
            "fast path must not run O(N) sweep_idle on every datagram"
        );

        // New source at capacity triggers lazy sweep, reclaiming `src_expired`
        // and allowing the new datagram past the capacity gate.
        bridge.handle_datagram(src_new, dst, b"new-flow");
        assert_eq!(
            bridge.sessions.len(),
            1,
            "lazy sweep at capacity must reclaim expired entry"
        );
        assert!(bridge.sessions.contains_key(&src_active));
        assert!(!bridge.sessions.contains_key(&src_expired));
        assert_eq!(
            pending_total(&bridge),
            1,
            "new datagram should be queued after reclaiming expired slot"
        );

        // When all slots are genuinely active (non-expired), a new source is dropped.
        let src_active2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 50_004);
        let src_dropped = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 50_005);
        let active2_ms = bridge.now_ms();
        let _rx_active2 = insert_fake_entry(&mut bridge, src_active2, active2_ms);
        for shard in &mut bridge.shards {
            shard.pending_initial.clear();
        }
        bridge.handle_datagram(src_dropped, dst, b"overflow");
        assert_eq!(bridge.sessions.len(), 2);
        assert!(
            pending_total(&bridge) == 0,
            "datagram must be dropped when table remains full after lazy sweep"
        );
    }

    #[tokio::test]
    async fn backoff_queues_datagrams_reports_remaining_delay_and_retries_after_expiry() {
        let (tun_tx, _tun_rx) = mpsc::channel(8);
        let waker = Arc::new(Notify::new());
        // Single-shard bridge: backoff timing below is shard 0's alone.
        let mut bridge = UdpNatBridge::new(
            dummy_client_config(),
            UdpBridgeConfig {
                max_shards: DEFAULT_XUDP_SHARDS,
                max_sessions: 4,
                idle_timeout: Duration::from_secs(5),
            },
            tun_tx,
            waker,
            dummy_drops(),
        )
        .with_max_shards(1);

        // Simulate a failed initial XUDP connect to enter reconnect backoff.
        let (tx, rx) = oneshot::channel();
        let _ = tx.send(None);
        bridge.shards[0].connecting = Some(rx);
        bridge.poll_connect();
        assert_eq!(
            bridge.shards[0].connect_backoff_ms,
            INITIAL_CONNECT_BACKOFF_MS
        );
        assert!(bridge.shards[0].next_connect_allowed_ms > bridge.now_ms());
        assert_eq!(
            bridge.next_sweep_delay_ms(),
            None,
            "idle bridge in backoff with no queued datagrams must not wake"
        );

        // Incoming datagram during backoff must be queued rather than dropped.
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 51_001);
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);
        bridge.handle_datagram(src, dst, b"queued-during-backoff");
        assert!(bridge.shards[0].connecting.is_none());
        assert_eq!(bridge.shards[0].pending_initial.len(), 1);
        let delay = bridge
            .next_sweep_delay_ms()
            .expect("queued datagram during backoff must schedule retry wakeup");
        assert!(
            delay <= INITIAL_CONNECT_BACKOFF_MS,
            "delay {delay}ms should not exceed backoff window"
        );

        // With an active session whose sweep interval is 5_000ms, the shorter
        // backoff delay must still win.
        let active_src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 51_002);
        let now_ms = bridge.now_ms();
        let _rx = insert_fake_entry(&mut bridge, active_src, now_ms);
        let combined_delay = bridge
            .next_sweep_delay_ms()
            .expect("active session + backoff delay");
        assert!(
            combined_delay <= INITIAL_CONNECT_BACKOFF_MS,
            "backoff delay ({combined_delay}ms) must take precedence over 5000ms session sweep"
        );

        // Once backoff elapses, `poll_connect()` must automatically start a
        // background reconnect while keeping the queued datagram for flushing.
        bridge.shards[0].next_connect_allowed_ms = bridge.now_ms();
        bridge.poll_connect();
        assert!(
            bridge.shards[0].connecting.is_some(),
            "poll_connect must trigger background connect after backoff expires"
        );
        assert_eq!(bridge.shards[0].pending_initial.len(), 1);
        bridge.reset();
    }

    #[tokio::test]
    async fn drop_counters_track_payload_queue_table_and_pending_drops() {
        let (tun_tx, _tun_rx) = mpsc::channel(8);
        let waker = Arc::new(Notify::new());
        let drops = dummy_drops();
        let mut bridge = UdpNatBridge::new(
            dummy_client_config(),
            UdpBridgeConfig {
                max_shards: DEFAULT_XUDP_SHARDS,
                max_sessions: 1,
                idle_timeout: Duration::from_secs(60),
            },
            tun_tx,
            waker,
            Arc::clone(&drops),
        );

        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 60_001);

        // Empty and oversize payloads are rejected and counted.
        bridge.handle_datagram(src, dst, b"");
        bridge.handle_datagram(src, dst, &vec![0u8; MAX_PAYLOAD_LEN + 1]);
        assert_eq!(drops.snapshot().udp_payload_invalid, 2);

        // A session whose queue is already full drops the datagram.
        let (tx, _rx) = mpsc::channel(1);
        let task = tokio::spawn(async {
            std::future::pending::<()>().await;
        });
        tx.try_send((dst, vec![1u8])).expect("fill session queue");
        bridge.insert_session(
            src,
            NatEntry {
                tx,
                last_active_ms: Arc::new(AtomicU64::new(bridge.now_ms())),
                finished: Arc::new(AtomicBool::new(false)),
                task,
                shard_idx: 0,
            },
        );
        bridge.handle_datagram(src, dst, b"queue-full");
        assert_eq!(drops.snapshot().udp_session_queue_full, 1);

        // The table is bounded: a second source with no mux is dropped after the
        // lazy sweep cannot reclaim the live session.
        let other = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 60_002);
        bridge.handle_datagram(other, dst, b"table-full");
        assert_eq!(drops.snapshot().udp_session_table_full, 1);

        // Clearing the pending queue during a failed reconnect is counted.
        bridge.sessions.clear();
        bridge.handle_datagram(other, dst, b"pending");
        let queued = pending_total(&bridge);
        assert_eq!(queued, 1, "a datagram queued while offline stays pending");
        let pending_drops_before = drops.snapshot().udp_pending_full;
        let (tx, rx) = oneshot::channel();
        let _ = tx.send(None);
        bridge.shards[0].connecting = Some(rx);
        bridge.poll_connect();
        assert!(
            pending_total(&bridge) == 0,
            "a failed connect must clear the pending queue"
        );
        bridge.reset();
        assert!(
            drops.snapshot().udp_pending_full >= pending_drops_before + queued as u64,
            "every cleared pending datagram must be counted"
        );
    }

    #[tokio::test]
    async fn reset_counts_every_queued_datagram_as_dropped() {
        let (tun_tx, _tun_rx) = mpsc::channel(8);
        let drops = dummy_drops();
        let mut bridge = UdpNatBridge::new(
            dummy_client_config(),
            UdpBridgeConfig::default(),
            tun_tx,
            Arc::new(Notify::new()),
            Arc::clone(&drops),
        );
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);
        let mut receivers = Vec::new();
        for i in 0..2u16 {
            let (tx, rx) = mpsc::channel(PER_SESSION_SEND_QUEUE);
            tx.try_send((dst, vec![i as u8])).expect("queued datagram");
            receivers.push(rx);
            let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 60_100 + i);
            let task = tokio::spawn(std::future::pending::<()>());
            bridge.insert_session(
                src,
                NatEntry {
                    tx,
                    last_active_ms: Arc::new(AtomicU64::new(bridge.now_ms())),
                    finished: Arc::new(AtomicBool::new(false)),
                    task,
                    shard_idx: 0,
                },
            );
        }

        bridge.reset();

        assert!(bridge.sessions.is_empty());
        drop(receivers);
        assert_eq!(
            drops.snapshot().udp_dropped,
            2,
            "each aborted session queue loses one datagram"
        );
    }

    #[tokio::test]
    async fn session_send_failure_counts_datagrams_queued_during_select() {
        let (tun_tx, _tun_rx) = mpsc::channel(8);
        let drops = dummy_drops();
        let mut bridge = UdpNatBridge::new(
            dummy_client_config(),
            UdpBridgeConfig::default(),
            tun_tx,
            Arc::new(Notify::new()),
            Arc::clone(&drops),
        );
        let (client, mut outbound_rx) = XudpClient::new_for_test(4, 4, 8);
        bridge.shards[0].mux = Some(MuxHandle::new(client));
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 61_000);
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);
        bridge.handle_datagram(src, dst, b"first");
        tokio::time::timeout(Duration::from_millis(100), outbound_rx.recv())
            .await
            .expect("first datagram must reach the mux")
            .expect("mux queue stays open");
        tokio::task::yield_now().await;
        {
            let entry = bridge.sessions.get_mut(&src).expect("session");
            for _ in 0..3 {
                entry.tx.try_send((dst, vec![1u8])).expect("queued");
            }
        }
        let sent = 1u64.saturating_add(outbound_rx.len() as u64);
        drop(outbound_rx);
        let entry = bridge.remove_session(src).expect("session");
        let _ = entry.task.await;
        assert_eq!(
            drops.snapshot().udp_dropped,
            4u64.saturating_sub(sent),
            "the failed datagram and all later arrivals must be counted"
        );
    }

    #[test]
    fn session_end_counts_datagrams_left_in_the_queue() {
        let (tx, mut rx) = mpsc::channel(4);
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);
        for _ in 0..3 {
            tx.try_send((dst, vec![1u8])).expect("queued");
        }
        let drops = dummy_drops();
        count_session_end_drops(&mut rx, &drops);
        assert_eq!(
            drops.snapshot().udp_dropped,
            3,
            "session end must count every unsent queued datagram"
        );
        // Drained while counting, so a later abort during close() cannot
        // recount the same datagrams.
        count_session_end_drops(&mut rx, &drops);
        assert_eq!(
            drops.snapshot().udp_dropped,
            3,
            "second count must add nothing"
        );
    }

    #[tokio::test]
    async fn backoff_queue_is_bounded_by_max_pending_connect_datagrams() {
        let (tun_tx, _tun_rx) = mpsc::channel(8);
        let waker = Arc::new(Notify::new());
        // Single shard, so the bound below is the per-shard queue bound.
        let mut bridge = UdpNatBridge::new(
            dummy_client_config(),
            UdpBridgeConfig::default(),
            tun_tx,
            waker,
            dummy_drops(),
        )
        .with_max_shards(1);

        // Hold bridge in backoff so no background connect spawns.
        bridge.shards[0].connect_backoff_ms = MAX_CONNECT_BACKOFF_MS;
        bridge.shards[0].next_connect_allowed_ms = bridge.now_ms().saturating_add(60_000);

        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53);
        for i in 0..(MAX_PENDING_CONNECT_DATAGRAMS + 25) {
            let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 52_000 + i as u16);
            bridge.handle_datagram(src, dst, format!("pkt-{i}").as_bytes());
        }

        assert!(bridge.shards[0].connecting.is_none());
        assert_eq!(
            bridge.shards[0].pending_initial.len(),
            MAX_PENDING_CONNECT_DATAGRAMS
        );
        assert_eq!(bridge.shards[0].pending_initial[0].2, b"pkt-0");
        assert_eq!(
            bridge.shards[0].pending_initial[MAX_PENDING_CONNECT_DATAGRAMS - 1].2,
            format!("pkt-{}", MAX_PENDING_CONNECT_DATAGRAMS - 1).as_bytes()
        );
    }

    #[tokio::test]
    async fn queue_full_datagram_does_not_refresh_idle_stamp() {
        let (tun_tx, _tun_rx) = mpsc::channel(8);
        let mut bridge = UdpNatBridge::new(
            dummy_client_config(),
            UdpBridgeConfig::default(),
            tun_tx,
            Arc::new(Notify::new()),
            dummy_drops(),
        );
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 62_000);
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);
        let mut rx = insert_fake_entry(&mut bridge, src, 12345);
        {
            let entry = bridge.sessions.get_mut(&src).expect("session");
            for _ in 0..PER_SESSION_SEND_QUEUE {
                entry.tx.try_send((dst, vec![1u8])).expect("fill queue");
            }
        }
        bridge.handle_datagram(src, dst, b"dropped");
        let stamp = bridge.sessions[&src].last_active_ms.load(Ordering::Acquire);
        assert_eq!(
            stamp, 12345,
            "undelivered datagram must not refresh idle stamp"
        );
        let _ = rx.try_recv().expect("queued datagram");
        bridge.handle_datagram(src, dst, b"delivered");
        let stamp = bridge.sessions[&src].last_active_ms.load(Ordering::Acquire);
        assert_ne!(stamp, 12345, "delivered datagram must refresh idle stamp");
        assert!(stamp <= bridge.now_ms());
    }

    #[tokio::test]
    async fn sweep_and_dead_entry_aborts_count_queued_drops() {
        let (tun_tx, _tun_rx) = mpsc::channel(8);
        let drops = dummy_drops();
        let mut bridge = UdpNatBridge::new(
            dummy_client_config(),
            UdpBridgeConfig {
                max_shards: DEFAULT_XUDP_SHARDS,
                max_sessions: 8,
                idle_timeout: Duration::from_millis(1),
            },
            tun_tx,
            Arc::new(Notify::new()),
            Arc::clone(&drops),
        );
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);
        // Expired session with two queued datagrams: sweep counts them.
        let src_expired = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 62_100);
        let _rx = insert_fake_entry(&mut bridge, src_expired, 0);
        {
            let entry = bridge.sessions.get_mut(&src_expired).expect("session");
            entry.tx.try_send((dst, vec![1u8])).expect("queued");
            entry.tx.try_send((dst, vec![2u8])).expect("queued");
        }
        tokio::time::timeout(
            Duration::from_secs(5),
            tokio::time::sleep(Duration::from_millis(10)),
        )
        .await
        .expect("sleep bounded");
        bridge.sweep_idle();
        assert!(!bridge.sessions.contains_key(&src_expired));
        assert_eq!(drops.snapshot().udp_dropped, 2, "sweep abort counts queued");
        // Dead entry (finished flag set) replaced via handle_datagram counts.
        let src_dead = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 62_101);
        let now_ms = bridge.now_ms();
        let _rx2 = insert_fake_entry(&mut bridge, src_dead, now_ms);
        {
            let entry = bridge.sessions.get_mut(&src_dead).expect("session");
            entry.tx.try_send((dst, vec![3u8])).expect("queued");
            entry.finished.store(true, Ordering::Release);
        }
        bridge.handle_datagram(src_dead, dst, b"replacement");
        assert_eq!(
            drops.snapshot().udp_dropped,
            3,
            "dead-entry abort counts queued"
        );
    }

    #[test]
    fn shard_constants_clamp_and_default() {
        assert_eq!(DEFAULT_XUDP_SHARDS, 4);
        assert_eq!(MOBILE_XUDP_SHARDS, 4);
        assert_eq!(MAX_XUDP_SHARDS, 8);
        // `new` defaults to 4 shards and opens none of them.
        let (tun_tx, _tun_rx) = mpsc::channel(8);
        let bridge = UdpNatBridge::new(
            dummy_client_config(),
            UdpBridgeConfig::default(),
            tun_tx,
            Arc::new(Notify::new()),
            dummy_drops(),
        );
        assert_eq!(bridge.max_shards(), DEFAULT_XUDP_SHARDS);
        assert_eq!(active_shard_count(&bridge), 0, "no mux at idle");
        // Clamped to 1..=8.
        let (bridge, _rx) = test_bridge(0, 8, Duration::from_secs(60));
        assert_eq!(bridge.max_shards(), 1);
        let (bridge, _rx) = test_bridge(99, 8, Duration::from_secs(60));
        assert_eq!(bridge.max_shards(), MAX_XUDP_SHARDS);
        let (bridge, _rx) = test_bridge(MOBILE_XUDP_SHARDS, 8, Duration::from_secs(60));
        assert_eq!(bridge.max_shards(), 4);
    }

    #[tokio::test]
    async fn shards_are_lazy_and_open_only_for_concurrent_sessions() {
        let (mut bridge, _tun_rx) = test_bridge(4, 64, Duration::from_secs(60));
        assert_eq!(active_shard_count(&bridge), 0);
        for shard in &bridge.shards {
            assert!(shard.mux.is_none() && shard.connecting.is_none());
            assert!(shard.pending_initial.is_empty());
        }
        // No await between datagrams, so spawned connects cannot run yet:
        // each new concurrent source must claim the next unused shard.
        for i in 0..4u16 {
            bridge.handle_datagram(nat_src(53_000 + i), nat_dst(), b"first");
            assert_eq!(
                active_shard_count(&bridge),
                usize::from(i) + 1,
                "session {} must open shard {}",
                i + 1,
                i + 1
            );
            assert_eq!(bridge.shards[i as usize].pending_initial.len(), 1);
        }
        assert!(bridge.sessions.is_empty(), "pending is not a session yet");
        // A fifth concurrent source reuses the least-loaded shard (all at
        // load 1, tie to shard 0) instead of opening a fifth mux.
        bridge.handle_datagram(nat_src(53_004), nat_dst(), b"fifth");
        assert_eq!(active_shard_count(&bridge), 4);
        assert_eq!(pending_total(&bridge), 5);
        assert_eq!(bridge.shards[0].pending_initial.len(), 2);
        bridge.reset();
        assert_eq!(active_shard_count(&bridge), 0);
        assert_eq!(pending_total(&bridge), 0);
    }

    #[tokio::test]
    async fn new_sessions_spread_least_loaded_and_stay_pinned() {
        let (mut bridge, _tun_rx) = test_bridge(2, 64, Duration::from_secs(60));
        let mut out0 = install_test_mux(&mut bridge, 0, 16, 16, 16);
        let mut out1 = install_test_mux(&mut bridge, 1, 16, 16, 16);
        let srcs = [
            nat_src(60_000),
            nat_src(60_001),
            nat_src(60_002),
            nat_src(60_003),
        ];
        let markers = [b"alpha-0".as_slice(), b"bravo-0", b"carol-0", b"delta-0"];
        for (src, marker) in srcs.iter().zip(markers) {
            bridge.handle_datagram(*src, nat_dst(), marker);
        }
        assert_eq!(
            srcs.iter()
                .map(|s| shard_of(&bridge, *s))
                .collect::<Vec<_>>(),
            vec![Some(0), Some(1), Some(0), Some(1)],
            "least-loaded spread with unused-shard preference"
        );
        for marker in [b"alpha-0".as_slice(), b"carol-0"] {
            let frame = recv_frame(&mut out0, "shard 0 first wave").await;
            assert!(
                frame_has(&frame, marker),
                "shard 0 frame must carry {marker:?}"
            );
        }
        for marker in [b"bravo-0".as_slice(), b"delta-0"] {
            let frame = recv_frame(&mut out1, "shard 1 first wave").await;
            assert!(
                frame_has(&frame, marker),
                "shard 1 frame must carry {marker:?}"
            );
        }
        // Repeated packets (including a new destination) stay on the pin.
        let dst2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53);
        for round in 0..3 {
            for (src, name) in srcs.iter().zip(["alpha", "bravo", "carol", "delta"]) {
                bridge.handle_datagram(*src, dst2, format!("{name}-r{round}").as_bytes());
            }
        }
        assert_eq!(
            srcs.iter()
                .map(|s| shard_of(&bridge, *s))
                .collect::<Vec<_>>(),
            vec![Some(0), Some(1), Some(0), Some(1)],
            "pins must not move"
        );
        for _ in 0..6 {
            let frame0 = recv_frame(&mut out0, "shard 0 repeats").await;
            assert!(
                frame_has(&frame0, b"alpha-") || frame_has(&frame0, b"carol-"),
                "shard 0 must never carry another shard's session"
            );
            let frame1 = recv_frame(&mut out1, "shard 1 repeats").await;
            assert!(
                frame_has(&frame1, b"bravo-") || frame_has(&frame1, b"delta-"),
                "shard 1 must never carry another shard's session"
            );
        }
        assert!(out0.try_recv().is_err() && out1.try_recv().is_err());
        bridge.reset();
    }

    #[tokio::test]
    async fn pending_flush_lands_on_its_assigned_shard() {
        let (mut bridge, _tun_rx) = test_bridge(2, 64, Duration::from_secs(60));
        let src_a = nat_src(62_000);
        let src_b = nat_src(62_001);
        bridge.handle_datagram(src_a, nat_dst(), b"alpha-first");
        bridge.handle_datagram(src_b, nat_dst(), b"bravo-first");
        assert_eq!(bridge.shards[0].pending_initial.len(), 1);
        assert_eq!(bridge.shards[1].pending_initial.len(), 1);
        assert!(bridge.sessions.is_empty());
        // Shard 1 connects first: only its queued datagram flushes, onto 1.
        let (client1, mut out1) = XudpClient::new_for_test(16, 16, 16);
        complete_shard_connect(&mut bridge, 1, client1);
        assert_eq!(shard_of(&bridge, src_b), Some(1));
        assert_eq!(shard_of(&bridge, src_a), None);
        assert_eq!(bridge.shards[0].pending_initial.len(), 1);
        let frame = recv_frame(&mut out1, "shard 1 flush").await;
        assert!(frame_has(&frame, b"bravo-first"));
        // Shard 0 connects next: its datagram flushes onto 0, not onto 1.
        let (client0, mut out0) = XudpClient::new_for_test(16, 16, 16);
        complete_shard_connect(&mut bridge, 0, client0);
        assert_eq!(shard_of(&bridge, src_a), Some(0));
        let frame = recv_frame(&mut out0, "shard 0 flush").await;
        assert!(frame_has(&frame, b"alpha-first"));
        bridge.reset();
    }

    #[tokio::test]
    async fn shard_in_backoff_is_skipped_for_new_sessions() {
        let (mut bridge, _tun_rx) = test_bridge(2, 64, Duration::from_secs(60));
        bridge.handle_datagram(nat_src(63_000), nat_dst(), b"first");
        assert!(bridge.shards[0].connecting.is_some());
        // Fail shard 0's connect deterministically and enter its backoff.
        if let Some(handle) = bridge.shards[0].connect_task.take() {
            handle.abort();
        }
        let (tx, rx) = oneshot::channel();
        bridge.shards[0].connecting = Some(rx);
        let _ = tx.send(None);
        bridge.poll_connect();
        assert_eq!(
            bridge.shards[0].connect_backoff_ms,
            INITIAL_CONNECT_BACKOFF_MS
        );
        assert_eq!(pending_total(&bridge), 0, "failure clears shard 0 queue");
        // A new session starts shard 1 instead of queueing behind backoff.
        bridge.handle_datagram(nat_src(63_001), nat_dst(), b"second");
        assert!(bridge.shards[1].connecting.is_some());
        assert_eq!(bridge.shards[1].pending_initial.len(), 1);
        assert!(bridge.shards[0].pending_initial.is_empty());
        bridge.reset();
    }

    #[tokio::test]
    async fn empty_shard_closes_while_other_shard_stays_alive() {
        let (mut bridge, _tun_rx) = test_bridge(2, 64, Duration::from_secs(60));
        let mut out0 = install_test_mux(&mut bridge, 0, 16, 16, 16);
        let mut out1 = install_test_mux(&mut bridge, 1, 16, 16, 16);
        let src_a = nat_src(61_000);
        let src_b = nat_src(61_001);
        bridge.handle_datagram(src_a, nat_dst(), b"alpha-first");
        bridge.handle_datagram(src_b, nat_dst(), b"bravo-first");
        assert_eq!(shard_of(&bridge, src_a), Some(0));
        assert_eq!(shard_of(&bridge, src_b), Some(1));
        let _ = recv_frame(&mut out0, "shard 0 first").await;
        let _ = recv_frame(&mut out1, "shard 1 first").await;
        // Expire only shard 0's session, then sweep.
        bridge.start = Instant::now() - Duration::from_secs(70);
        bridge.sessions[&src_a]
            .last_active_ms
            .store(0, Ordering::Release);
        let now_ms = bridge.now_ms();
        bridge.sessions[&src_b]
            .last_active_ms
            .store(now_ms, Ordering::Release);
        bridge.sweep_idle();
        assert!(!bridge.sessions.contains_key(&src_a));
        assert!(bridge.sessions.contains_key(&src_b));
        assert!(
            bridge.shards[0].mux.is_none(),
            "empty shard 0 mux must close"
        );
        assert!(
            bridge.shards[1].mux.is_some(),
            "live shard 1 mux must stay open"
        );
        // The surviving session still forwards over shard 1.
        bridge.handle_datagram(src_b, nat_dst(), b"bravo-alive");
        let frame = recv_frame(&mut out1, "shard 1 after sweep").await;
        assert!(frame_has(&frame, b"bravo-alive"));
        // The freed shard is least-loaded, so a new session reopens it.
        let src_c = nat_src(61_002);
        bridge.handle_datagram(src_c, nat_dst(), b"carol-reopen");
        assert!(bridge.shards[0].connecting.is_some());
        assert_eq!(bridge.shards[0].pending_initial.len(), 1);
        assert_eq!(shard_of(&bridge, src_c), None, "pending, not yet a session");
        bridge.reset();
    }

    #[tokio::test]
    async fn reset_closes_every_shard() {
        let (mut bridge, _tun_rx) = test_bridge(3, 64, Duration::from_secs(60));
        let mut out0 = install_test_mux(&mut bridge, 0, 16, 16, 16);
        let mut out1 = install_test_mux(&mut bridge, 1, 16, 16, 16);
        bridge.handle_datagram(nat_src(64_000), nat_dst(), b"alpha-first");
        bridge.handle_datagram(nat_src(64_001), nat_dst(), b"bravo-first");
        // Third concurrent source claims shard 2 and queues pending.
        bridge.handle_datagram(nat_src(64_002), nat_dst(), b"carol-pending");
        assert_eq!(active_shard_count(&bridge), 3);
        let _ = recv_frame(&mut out0, "shard 0 first").await;
        let _ = recv_frame(&mut out1, "shard 1 first").await;
        bridge.reset();
        assert!(bridge.sessions.is_empty());
        assert_eq!(pending_total(&bridge), 0);
        for shard in &bridge.shards {
            assert!(shard.mux.is_none() && shard.connecting.is_none());
            assert!(shard.connect_task.is_none());
            assert_eq!(shard.connect_backoff_ms, 0);
            assert_eq!(shard.next_connect_allowed_ms, 0);
        }
        assert_eq!(
            bridge.drops.snapshot().udp_pending_full,
            1,
            "the one pending datagram is counted on reset"
        );
        // Idempotent: a second reset changes nothing and cannot panic.
        bridge.reset();
        assert_eq!(bridge.drops.snapshot().udp_pending_full, 1);
    }

    #[tokio::test]
    async fn global_session_cap_is_enforced_across_shards() {
        let (mut bridge, _tun_rx) = test_bridge(4, 3, Duration::from_secs(60));
        let mut outs: Vec<mpsc::Receiver<Vec<u8>>> = (0..4)
            .map(|idx| install_test_mux(&mut bridge, idx, 16, 16, 16))
            .collect();
        let srcs = [nat_src(65_000), nat_src(65_001), nat_src(65_002)];
        for src in srcs {
            bridge.handle_datagram(src, nat_dst(), b"first");
        }
        assert_eq!(bridge.sessions.len(), 3);
        assert_eq!(
            srcs.iter()
                .map(|s| shard_of(&bridge, *s))
                .collect::<Vec<_>>(),
            vec![Some(0), Some(1), Some(2)],
            "three sessions spread over three shards"
        );
        for (idx, out) in outs.iter_mut().take(3).enumerate() {
            let _ = recv_frame(out, "first wave").await;
            let _ = idx;
        }
        // Fourth distinct source exceeds the global cap even though shard 3
        // mux is idle: the cap is bridge-wide, not per shard.
        let late = nat_src(65_003);
        bridge.handle_datagram(late, nat_dst(), b"overflow");
        assert_eq!(bridge.sessions.len(), 3);
        assert_eq!(shard_of(&bridge, late), None);
        assert_eq!(pending_total(&bridge), 0);
        assert_eq!(bridge.drops.snapshot().udp_session_table_full, 1);
        bridge.reset();
    }

    #[tokio::test]
    async fn stalled_shard_does_not_block_other_shard() {
        let (mut bridge, _tun_rx) = test_bridge(2, 64, Duration::from_secs(60));
        // Shard 0 outbound queue holds only 2 frames; we never drain it.
        let mut out0 = install_test_mux(&mut bridge, 0, 16, 16, 2);
        let mut out1 = install_test_mux(&mut bridge, 1, 16, 16, 16);
        let src_a = nat_src(56_000);
        let src_b = nat_src(56_001);
        bridge.handle_datagram(src_a, nat_dst(), b"alpha-first");
        bridge.handle_datagram(src_b, nat_dst(), b"bravo-first");
        let _ = recv_frame(&mut out0, "shard 0 first").await;
        let _ = recv_frame(&mut out1, "shard 1 first").await;
        for i in 0..8 {
            bridge.handle_datagram(src_a, nat_dst(), format!("stall-{i}").as_bytes());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(shard_of(&bridge, src_a), Some(0));
        assert!(
            bridge.drops.snapshot().udp_mux_q > 0,
            "shard 0 must actually be stalled (outbound queue full)"
        );
        bridge.handle_datagram(src_b, nat_dst(), b"bravo-independent");
        let frame = tokio::time::timeout(Duration::from_millis(500), out1.recv())
            .await
            .expect("shard 1 packet must not wait on stalled shard 0")
            .expect("shard 1 queue stays open");
        assert!(frame_has(&frame, b"bravo-independent"));
        bridge.reset();
    }

    #[tokio::test]
    async fn flush_at_capacity_with_live_session_counts_drop_without_reconnect() {
        // B1 regression: flushing shard 1 at global capacity must count
        // the drop once and must not respawn a connect or requeue.
        let (mut bridge, _tun_rx) = test_bridge(2, 1, Duration::from_secs(60));
        let src_a = nat_src(47_000);
        let src_b = nat_src(47_001);
        bridge.handle_datagram(src_a, nat_dst(), b"alpha-first");
        bridge.handle_datagram(src_b, nat_dst(), b"bravo-first");
        assert_eq!(bridge.shards[0].pending_initial.len(), 1);
        assert_eq!(bridge.shards[1].pending_initial.len(), 1);
        let (client0, mut out0) = XudpClient::new_for_test(16, 16, 16);
        complete_shard_connect(&mut bridge, 0, client0);
        assert_eq!(shard_of(&bridge, src_a), Some(0));
        let _ = recv_frame(&mut out0, "shard 0 flush").await;
        // Table is now full (1/1) with a live session on shard 0.
        let (client1, _out1) = XudpClient::new_for_test(16, 16, 16);
        complete_shard_connect(&mut bridge, 1, client1);
        assert_eq!(
            bridge.drops.snapshot().udp_session_table_full,
            1,
            "flushed datagram at capacity is counted once"
        );
        assert!(
            bridge.shards[1].pending_initial.is_empty(),
            "datagram must not be requeued"
        );
        assert!(
            bridge.shards[1].connecting.is_none(),
            "no reconnect may be spawned (B1 loop)"
        );
        assert_eq!(bridge.sessions.len(), 1);
        assert!(bridge.sessions.contains_key(&src_a));
        bridge.reset();
    }

    #[tokio::test]
    async fn flush_at_capacity_reuses_freed_slot_without_closing_flushing_shard() {
        // B1 core: the capacity sweep frees a slot by expiring shard 0's
        // session, but must not empty-close the flushing shard 1 whose
        // pending datagrams now live only in the flush loop's local deque.
        let (mut bridge, _tun_rx) = test_bridge(2, 1, Duration::from_secs(60));
        let src_a = nat_src(47_100);
        let src_b = nat_src(47_101);
        bridge.handle_datagram(src_a, nat_dst(), b"alpha-first");
        bridge.handle_datagram(src_b, nat_dst(), b"bravo-first");
        let (client0, _out0) = XudpClient::new_for_test(16, 16, 16);
        complete_shard_connect(&mut bridge, 0, client0);
        assert_eq!(shard_of(&bridge, src_a), Some(0));
        // Expire shard 0's session so the flush sweep frees the only slot.
        bridge.start = Instant::now() - Duration::from_secs(70);
        bridge.sessions[&src_a]
            .last_active_ms
            .store(0, Ordering::Release);
        let (client1, mut out1) = XudpClient::new_for_test(16, 16, 16);
        complete_shard_connect(&mut bridge, 1, client1);
        assert_eq!(
            shard_of(&bridge, src_b),
            Some(1),
            "datagram lands on the flushing shard whose mux survived the sweep"
        );
        let frame = recv_frame(&mut out1, "shard 1 flush after sweep").await;
        assert!(frame_has(&frame, b"bravo-first"));
        assert!(bridge.shards[1].connecting.is_none());
        assert_eq!(pending_total(&bridge), 0);
        assert!(bridge.shards[1].mux.is_some(), "flushing mux stays open");
        assert_eq!(bridge.drops.snapshot().udp_session_table_full, 0);
        bridge.reset();
    }

    #[tokio::test]
    async fn set_max_shards_shrink_counts_pending_drops() {
        let (mut bridge, _tun_rx) = test_bridge(2, 64, Duration::from_secs(60));
        bridge.handle_datagram(nat_src(47_200), nat_dst(), b"alpha-first");
        bridge.handle_datagram(nat_src(47_201), nat_dst(), b"bravo-first");
        assert_eq!(bridge.shards[1].pending_initial.len(), 1);
        bridge.set_max_shards(1);
        assert_eq!(bridge.max_shards(), 1);
        assert_eq!(
            bridge.drops.snapshot().udp_pending_full,
            1,
            "pending datagrams on drained shards are counted, not lost"
        );
        bridge.reset();
    }

    #[test]
    fn mobile_config_passed_directly_yields_two_shards() {
        let (tun_tx, _tun_rx) = mpsc::channel(8);
        let bridge = UdpNatBridge::new(
            dummy_client_config(),
            UdpBridgeConfig::mobile(),
            tun_tx,
            Arc::new(Notify::new()),
            dummy_drops(),
        );
        assert_eq!(
            bridge.max_shards(),
            MOBILE_XUDP_SHARDS,
            "constructor must honor UdpBridgeConfig.max_shards"
        );
    }

    #[test]
    fn scaled_outbound_queue_is_invariant_under_sharding() {
        assert_eq!(scaled_outbound_queue(1), 256);
        assert_eq!(scaled_outbound_queue(2), 128);
        assert_eq!(scaled_outbound_queue(4), 64);
        assert_eq!(scaled_outbound_queue(8), 32);
        assert_eq!(scaled_outbound_queue(0), 256);
        for shards in [1usize, 2, 4, 8] {
            assert_eq!(scaled_outbound_queue(shards) * shards, 256);
        }
        assert_eq!(scaled_outbound_queue(99), 16, "per-shard floor is 16");
    }

    #[test]
    fn start_connect_without_runtime_queues_without_panicking() {
        // Plain #[test]: no Tokio runtime is installed on this thread.
        let (tun_tx, _tun_rx) = mpsc::channel(8);
        let mut bridge = UdpNatBridge::new(
            dummy_client_config(),
            UdpBridgeConfig::default(),
            tun_tx,
            Arc::new(Notify::new()),
            dummy_drops(),
        )
        .with_max_shards(1);
        bridge.handle_datagram(nat_src(47_300), nat_dst(), b"sync-caller");
        assert!(
            bridge.shards[0].connecting.is_none(),
            "no connect may spawn outside a runtime"
        );
        assert_eq!(
            bridge.shards[0].pending_initial.len(),
            1,
            "datagram stays queued for a later async poll"
        );
    }

    #[tokio::test]
    async fn pending_repeats_from_one_source_preserve_fifo_order() {
        let (mut bridge, _tun_rx) = test_bridge(1, 64, Duration::from_secs(60));
        bridge.shards[0].connect_backoff_ms = MAX_CONNECT_BACKOFF_MS;
        bridge.shards[0].next_connect_allowed_ms = bridge.now_ms().saturating_add(60_000);
        let src_x = nat_src(47_400);
        let src_y = nat_src(47_401);
        bridge.handle_datagram(src_x, nat_dst(), b"v1");
        bridge.handle_datagram(src_x, nat_dst(), b"v2");
        bridge.handle_datagram(src_y, nat_dst(), b"other");
        bridge.handle_datagram(src_x, nat_dst(), b"v3");
        let queued: Vec<&[u8]> = bridge.shards[0]
            .pending_initial
            .iter()
            .map(|e| e.2.as_slice())
            .collect();
        assert_eq!(
            queued,
            vec![
                b"v1".as_slice(),
                b"v2".as_slice(),
                b"other".as_slice(),
                b"v3".as_slice()
            ],
            "repeats from one source queue FIFO instead of overwriting"
        );
        assert_eq!(
            bridge.shard_load(0),
            2,
            "load still counts distinct sources"
        );
        // The per-shard cap still binds: filling the remaining slots and
        // pushing one past it counts exactly one pending-full drop.
        let drops_before = bridge.drops.snapshot().udp_pending_full;
        let queued_count = bridge.shards[0].pending_initial.len();
        for i in 0..(MAX_PENDING_CONNECT_DATAGRAMS - queued_count + 1) {
            bridge.handle_datagram(src_x, nat_dst(), format!("fill-{i}").as_bytes());
        }
        assert_eq!(
            bridge.shards[0].pending_initial.len(),
            MAX_PENDING_CONNECT_DATAGRAMS
        );
        assert_eq!(
            bridge.drops.snapshot().udp_pending_full,
            drops_before + 1,
            "only overflow past the cap is counted as pending-full"
        );
        bridge.reset();
    }

    #[tokio::test]
    async fn single_source_burst_preserves_all_pending_datagrams_across_shards() {
        let (mut bridge, _tun_rx) = test_bridge(4, 64, Duration::from_secs(60));
        // Hold every shard in backoff so no connect spawns or flushes.
        let retry_ms = bridge.now_ms().saturating_add(60_000);
        for shard in &mut bridge.shards {
            shard.connect_backoff_ms = MAX_CONNECT_BACKOFF_MS;
            shard.next_connect_allowed_ms = retry_ms;
        }
        let src = nat_src(47_402);
        let expected: Vec<Vec<u8>> = (0..32).map(|i| format!("burst-{i}").into_bytes()).collect();
        for payload in &expected {
            bridge.handle_datagram(src, nat_dst(), payload);
        }
        assert_eq!(
            pending_total(&bridge),
            32,
            "single-source burst must queue every datagram, not overwrite"
        );
        let mut queued: Vec<Vec<u8>> = bridge
            .shards
            .iter()
            .flat_map(|s| s.pending_initial.iter().map(|e| e.2.clone()))
            .collect();
        let mut expected_sorted = expected.clone();
        queued.sort();
        expected_sorted.sort();
        assert_eq!(
            queued, expected_sorted,
            "all 32 distinct payloads preserved"
        );
        assert_eq!(bridge.drops.snapshot().udp_pending_full, 0);
        assert!(bridge.shards.iter().all(|s| s.connecting.is_none()));
        bridge.reset();
    }

    #[tokio::test]
    async fn pending_flood_is_bounded_and_counted_at_flush() {
        let (mut bridge, _tun_rx) = test_bridge(1, 8, Duration::from_secs(60));
        bridge.shards[0].connect_backoff_ms = MAX_CONNECT_BACKOFF_MS;
        bridge.shards[0].next_connect_allowed_ms = bridge.now_ms().saturating_add(60_000);
        let total = MAX_PENDING_CONNECT_DATAGRAMS + 25;
        for i in 0..total {
            let src = nat_src(52_000 + i as u16);
            bridge.handle_datagram(src, nat_dst(), format!("pkt-{i}").as_bytes());
        }
        assert_eq!(
            bridge.shards[0].pending_initial.len(),
            MAX_PENDING_CONNECT_DATAGRAMS
        );
        assert_eq!(
            bridge.drops.snapshot().udp_pending_full,
            25,
            "overflow beyond the per-shard bound is counted"
        );
        let (client, _out) = XudpClient::new_for_test(16, 16, 16);
        complete_shard_connect(&mut bridge, 0, client);
        assert_eq!(bridge.sessions.len(), 8, "global cap binds at flush");
        assert_eq!(
            bridge.drops.snapshot().udp_session_table_full,
            (MAX_PENDING_CONNECT_DATAGRAMS - 8) as u64,
            "every flushed datagram past the cap is counted once"
        );
        assert_eq!(pending_total(&bridge), 0);
        assert!(bridge.shards[0].connecting.is_none());
        bridge.reset();
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn graceful_close_after_sweep_completes_on_real_server() {
        use beam_core::tls::server::ConnectionOutcome;
        const SECRET: [u8; 32] = [0x37; 32];
        const USER_ID: [u8; 16] = [0xaa; 16];
        let beam_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind beam");
        let beam_addr = beam_listener.local_addr().expect("beam addr");
        let server_config = Arc::new(
            beam_core::tls::TlsServerConfig::new(
                SECRET,
                vec!["0123456789abcdef".to_string()],
                vec!["whatsapp.net".to_string()],
                [0, 0, 0],
                [255, 255, 255],
                Some(Duration::from_secs(300)),
                NetLocation {
                    address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                    port: 1,
                },
                Duration::from_secs(5),
                beam_core::tls::TLS_RECORD_HEADER_LEN + beam_core::tls::MAX_RECORD_LEN,
                USER_ID,
            )
            .expect("server config")
            .with_allow_private_egress(true),
        );
        let server_task = tokio::spawn(async move {
            let (sock, _) = beam_listener.accept().await.expect("accept beam");
            beam_core::tls::handle_connection(sock, server_config).await
        });
        let key = aws_lc_rs::agreement::PrivateKey::from_private_key(
            &aws_lc_rs::agreement::X25519,
            &SECRET,
        )
        .expect("test server key");
        let public: [u8; 32] = key
            .compute_public_key()
            .expect("test server public")
            .as_ref()
            .try_into()
            .expect("32-byte public key");
        let reality = beam_core::reality::RealityClientConfig::new(
            public,
            "0123456789abcdef",
            "whatsapp.net",
        )
        .expect("reality");
        let mut client_cfg = BeamClientConfig::new(beam_addr, reality, USER_ID);
        client_cfg.handshake_timeout = Duration::from_secs(5);
        let client = XudpClient::connect(&client_cfg, XudpClientConfig::default())
            .await
            .expect("real mux connect");
        let (mut bridge, _tun_rx) = test_bridge(1, 4, Duration::from_secs(60));
        bridge.client_config = client_cfg;
        bridge.shards[0].mux = Some(MuxHandle::new(client));
        let src = nat_src(47_500);
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53);
        bridge.handle_datagram(src, dst, b"graceful-first");
        assert_eq!(shard_of(&bridge, src), Some(0));
        tokio::time::sleep(Duration::from_millis(50)).await;
        // Expire the session and sweep synchronously: the aborted session
        // task still holds its mux Arc at this instant, so the graceful
        // close must wait for it instead of being skipped.
        bridge.start = Instant::now() - Duration::from_secs(70);
        bridge.sessions[&src]
            .last_active_ms
            .store(0, Ordering::Release);
        bridge.sweep_idle();
        assert!(bridge.shards[0].mux.is_none(), "slot taken at sweep");
        assert!(!bridge.sessions.contains_key(&src));
        let outcome = tokio::time::timeout(Duration::from_secs(5), server_task)
            .await
            .expect("server must observe the mux close")
            .expect("server task join")
            .expect("server must end cleanly after graceful close");
        assert_eq!(
            outcome,
            ConnectionOutcome::Authenticated {
                command: beam_core::vless::Command::Mux
            }
        );
        bridge.reset();
    }

    #[tokio::test]
    async fn datagram_path_skips_connect_scan_when_no_shard_is_connecting() {
        let (mut bridge, _tun_rx) = test_bridge(2, 16, Duration::from_secs(60));
        let _out0 = install_test_mux(&mut bridge, 0, 16, 16, 16);

        // A datagram routed to an already-connected shard must not scan all
        // shards through `poll_connect`.
        bridge.handle_datagram(nat_src(47_600), nat_dst(), b"on-mux");
        assert_eq!(
            bridge.poll_connect_scans.get(),
            0,
            "no shard is connecting, so the datagram path must skip poll_connect"
        );

        // A second source lands on the empty shard, which starts a background
        // connect and raises the connecting-shard count.
        bridge.handle_datagram(nat_src(47_601), nat_dst(), b"starts-connect");
        assert_eq!(bridge.connecting_shards, 1);
        assert_eq!(bridge.poll_connect_scans.get(), 0);

        // The next datagram sees an in-flight connect and polls it to
        // completion before routing.
        bridge.handle_datagram(nat_src(47_602), nat_dst(), b"polls-connect");
        assert!(
            bridge.poll_connect_scans.get() >= 1,
            "a datagram must poll in-flight shard connects"
        );
        bridge.reset();
    }

    #[tokio::test]
    async fn session_send_drains_queued_burst_in_order() {
        let (mut bridge, _tun_rx) = test_bridge(1, 8, Duration::from_secs(60));
        let mut out = install_test_mux(&mut bridge, 0, 16, 16, 16);
        let src = nat_src(47_700);
        let dst = nat_dst();
        bridge.handle_datagram(src, dst, b"burst-0");
        let frame = recv_frame(&mut out, "burst-0").await;
        assert!(frame_has(&frame, b"burst-0"));

        // Queue a burst synchronously into the session channel, then verify
        // every datagram reaches the mux in order.
        for i in 1..5u8 {
            bridge.handle_datagram(src, dst, format!("burst-{i}").as_bytes());
        }
        for i in 1..5u8 {
            let frame = recv_frame(&mut out, "burst frame").await;
            assert!(
                frame_has(&frame, format!("burst-{i}").as_bytes()),
                "burst frame {i} must arrive in order"
            );
        }
        bridge.reset();
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn pooled_shard_connect_consumes_warm_stream_and_falls_back_cold() {
        use beam_core::client::dial_reality_tls;
        use beam_core::client::pool::DEFAULT_POOL_TTL;
        const SECRET: [u8; 32] = [0x37; 32];
        const USER_ID: [u8; 16] = [0xaa; 16];
        let beam_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind beam");
        let beam_addr = beam_listener.local_addr().expect("beam addr");
        let server_config = Arc::new(
            beam_core::tls::TlsServerConfig::new(
                SECRET,
                vec!["0123456789abcdef".to_string()],
                vec!["whatsapp.net".to_string()],
                [0, 0, 0],
                [255, 255, 255],
                Some(Duration::from_secs(300)),
                NetLocation {
                    address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                    port: 1,
                },
                Duration::from_secs(5),
                beam_core::tls::TLS_RECORD_HEADER_LEN + beam_core::tls::MAX_RECORD_LEN,
                USER_ID,
            )
            .expect("server config")
            .with_allow_private_egress(true),
        );
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = beam_listener.accept().await else {
                    break;
                };
                let cfg = Arc::clone(&server_config);
                tokio::spawn(async move {
                    let _ = beam_core::tls::handle_connection(sock, cfg).await;
                });
            }
        });
        let key = aws_lc_rs::agreement::PrivateKey::from_private_key(
            &aws_lc_rs::agreement::X25519,
            &SECRET,
        )
        .expect("test server key");
        let public: [u8; 32] = key
            .compute_public_key()
            .expect("test server public")
            .as_ref()
            .try_into()
            .expect("32-byte public key");
        let reality = beam_core::reality::RealityClientConfig::new(
            public,
            "0123456789abcdef",
            "whatsapp.net",
        )
        .expect("reality");
        let mut client_cfg = BeamClientConfig::new(beam_addr, reality, USER_ID);
        client_cfg.handshake_timeout = Duration::from_secs(5);

        let pool = Arc::new(RealityPool::new(4, DEFAULT_POOL_TTL));
        let tls = dial_reality_tls(&client_cfg)
            .await
            .expect("warm REALITY TLS");
        pool.try_claim_warm().expect("warm claim").finish(tls);

        let (tun_tx, _tun_rx) = mpsc::channel(8);
        let mut bridge = UdpNatBridge::new(
            client_cfg.clone(),
            UdpBridgeConfig {
                max_shards: 1,
                max_sessions: 8,
                idle_timeout: Duration::from_secs(60),
            },
            tun_tx,
            Arc::new(Notify::new()),
            dummy_drops(),
        )
        .with_reality_pool(Arc::clone(&pool));
        let src = nat_src(49_000);
        bridge.handle_datagram(src, nat_dst(), b"pooled-first");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            bridge.poll_connect();
            if bridge.shards[0].mux.is_some() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "pooled shard connect must complete"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            pool.warm_consumed(),
            1,
            "the first shard connect must reuse the warmed REALITY stream"
        );
        assert_eq!(pool.idle_len(), 0);
        assert_eq!(shard_of(&bridge, src), Some(0));

        // Reset with an empty pool: the next shard connect must cold-dial and
        // still establish the mux.
        bridge.reset();
        assert_eq!(pool.warm_consumed(), 1);
        let src2 = nat_src(49_001);
        bridge.handle_datagram(src2, nat_dst(), b"cold-fallback");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            bridge.poll_connect();
            if bridge.shards[0].mux.is_some() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "cold fallback shard connect must complete"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            pool.warm_consumed(),
            1,
            "a pool miss must cold-dial without consuming a warmed stream"
        );
        assert_eq!(pool.warm_open_failed(), 0);
        assert_eq!(shard_of(&bridge, src2), Some(0));
        bridge.reset();
        server_task.abort();
    }

    #[tokio::test]
    async fn global_id_is_preserved_across_mux_reconnect_for_same_src() {
        use beam_core::xudp::{GLOBAL_ID_LEN, SessionStatus, parse_frame};

        let (mut bridge, _tun_rx) = test_bridge(1, 64, Duration::from_secs(60));
        let src = nat_src(61_000);
        let expected = XudpClient::derive_global_id(&bridge.global_id_key, src);
        assert_ne!(expected, [0u8; GLOBAL_ID_LEN]);

        // First mux: the `New` frame carries the derived id.
        let mut out = install_test_mux(&mut bridge, 0, 16, 16, 16);
        bridge.handle_datagram(src, nat_dst(), b"first-packet");
        let frame = recv_frame(&mut out, "first New frame").await;
        let (parsed, _) = parse_frame(&frame)
            .expect("parse first")
            .expect("complete first");
        assert_eq!(parsed.status, SessionStatus::New);
        assert_eq!(parsed.global_id, Some(expected));
        assert_eq!(parsed.payload, &b"first-packet"[..]);
        drop(parsed);

        // Mux blip: `reset` aborts the session and drops the mux, but the
        // bridge key survives. The next datagram queues as pending (it
        // carries `src`) until a reconnected shard flushes it.
        drop(out);
        bridge.reset();
        bridge.handle_datagram(src, nat_dst(), b"queued-while-down");
        assert_eq!(
            pending_total(&bridge),
            1,
            "datagram must queue until the shard reconnects"
        );
        let (client, mut out2) = XudpClient::new_for_test(16, 16, 16);
        complete_shard_connect(&mut bridge, 0, client);
        let frame = recv_frame(&mut out2, "reconnect New frame").await;
        let (parsed, _) = parse_frame(&frame)
            .expect("parse reconnect")
            .expect("complete reconnect");
        assert_eq!(parsed.status, SessionStatus::New);
        assert_eq!(
            parsed.global_id,
            Some(expected),
            "the same local source must reattach with the same GlobalID"
        );
        assert_eq!(parsed.payload, &b"queued-while-down"[..]);
        drop(parsed);

        // A different local source on the same mux derives a different id.
        bridge.handle_datagram(nat_src(61_001), nat_dst(), b"other-flow");
        let frame = recv_frame(&mut out2, "other New frame").await;
        let (parsed, _) = parse_frame(&frame)
            .expect("parse other")
            .expect("complete other");
        assert_eq!(parsed.status, SessionStatus::New);
        assert_ne!(parsed.global_id, Some(expected));
        bridge.reset();
    }
}
