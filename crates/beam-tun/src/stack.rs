//! Pluggable Layer 3 -> Layer 4 TCP stack abstraction (`NetStack`) and its
//! async stream bridge (`TunTcpStream`, `TunTcpReader`, `TunTcpWriter`).

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc};

use crate::stats::DropCounters;

const DEFAULT_MAX_TCP_CONNECTIONS: usize = 256;
const DEFAULT_TCP_BUFFER_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_HANDSHAKE_TIMEOUT_MS: u64 = 10_000;
const DEFAULT_IDLE_TIMEOUT_MS: u64 = 300_000;
#[cfg(target_os = "android")]
const RELAY_BUF_POOL_MAX: usize = 24;
#[cfg(not(target_os = "android"))]
const RELAY_BUF_POOL_MAX: usize = 64;
/// Upper capacity bound for buffers retained in [`RelayBufPool`], preventing an
/// oversized caller buffer from pinning memory in the pool.
const RELAY_BUF_MAX_RETAIN_CAP: usize = 64 * 1024;
/// Lower capacity bound for buffers retained in [`RelayBufPool`]. A smaller
/// buffer would only occupy a slot a large-buffer `take_at_least` needs.
const RELAY_BUF_MIN_RETAIN_CAP: usize = 4096;

/// Bounded, passive pool of relay read buffers shared by the TCP relay task and
/// the stack's server-to-client drain path.
///
/// The relay reads into an owned buffer and hands it to the stack; the stack
/// returns it here after copying the bytes into the TCP TX queue. Steady-state
/// downloads therefore stop allocating a fresh buffer per read chunk. The pool
/// holds at most [`RELAY_BUF_POOL_MAX`] buffers and has no background timer.
#[derive(Debug, Default)]
pub struct RelayBufPool {
    free: Mutex<Vec<Vec<u8>>>,
}

impl RelayBufPool {
    /// Creates a shared, empty pool.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    #[cfg(test)]
    fn take(&self) -> Option<Vec<u8>> {
        self.free.lock().ok()?.pop()
    }

    pub(crate) fn take_at_least(&self, min_cap: usize) -> Option<Vec<u8>> {
        let mut free = self.free.lock().ok()?;
        let idx = free.iter().rposition(|b| b.capacity() >= min_cap)?;
        Some(free.swap_remove(idx))
    }

    /// Takes a pooled buffer whose capacity is in `[min_cap, max_cap]`, leaving
    /// oversized buffers pooled for large callers instead of pinning them as
    /// small replacements (C-12). Returns `None` when no pooled buffer fits.
    pub(crate) fn take_at_least_bounded(&self, min_cap: usize, max_cap: usize) -> Option<Vec<u8>> {
        let mut free = self.free.lock().ok()?;
        let idx = free
            .iter()
            .rposition(|b| b.capacity() >= min_cap && b.capacity() <= max_cap)?;
        Some(free.swap_remove(idx))
    }

    /// Returns `buf` to the pool unless it is tiny, oversized, or the pool is
    /// full. Tiny buffers are dropped so they cannot fill the slots that a
    /// large-buffer lookup needs.
    pub fn put(&self, mut buf: Vec<u8>) {
        if !(RELAY_BUF_MIN_RETAIN_CAP..=RELAY_BUF_MAX_RETAIN_CAP).contains(&buf.capacity()) {
            return;
        }
        let Ok(mut free) = self.free.lock() else {
            return;
        };
        if free.len() >= RELAY_BUF_POOL_MAX {
            return;
        }
        buf.clear();
        free.push(buf);
    }

    /// Drops every pooled buffer, freeing their allocations at once.
    /// Called on screen-off so retained relay capacity does not sit in RAM
    /// overnight; later takes allocate fresh buffers as needed.
    pub fn clear(&self) {
        if let Ok(mut free) = self.free.lock() {
            free.clear();
        }
    }

    /// `true` when no buffer is currently pooled. The engine loop polls
    /// this (with the stack's active-flow count) to time its one-shot
    /// idle spare-pool reclaim; the stack itself arms no timer for it.
    pub(crate) fn is_empty(&self) -> bool {
        self.free.lock().map(|f| f.is_empty()).unwrap_or(true)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.free.lock().map(|f| f.len()).unwrap_or(0)
    }
}

#[cfg(test)]
mod pool_tests {
    use super::*;

    #[test]
    fn relay_buf_pool_reuses_buffers_and_stays_bounded() {
        let pool = RelayBufPool::new();
        assert_eq!(pool.len(), 0);
        assert!(pool.take().is_none());

        for size in RELAY_BUF_MIN_RETAIN_CAP..(RELAY_BUF_MIN_RETAIN_CAP + RELAY_BUF_POOL_MAX + 4) {
            pool.put(vec![0u8; size]);
        }
        assert_eq!(pool.len(), RELAY_BUF_POOL_MAX, "pool must stay bounded");

        let buf = pool.take().expect("pooled buffer");
        assert!(buf.is_empty(), "returned buffers are cleared");
        assert!(buf.capacity() > 0);
        assert_eq!(pool.len(), RELAY_BUF_POOL_MAX - 1);
    }

    #[test]
    fn relay_buf_pool_clear_drops_buffers_and_stays_usable() {
        let pool = RelayBufPool::new();
        pool.put(vec![0u8; RELAY_BUF_MIN_RETAIN_CAP]);
        pool.put(vec![0u8; RELAY_BUF_MAX_RETAIN_CAP]);
        assert_eq!(pool.len(), 2);

        pool.clear();
        assert_eq!(pool.len(), 0, "clear drops every pooled buffer");
        assert!(pool.take().is_none());

        pool.clear();
        assert_eq!(pool.len(), 0, "clearing an empty pool is a no-op");

        pool.put(vec![0u8; RELAY_BUF_MIN_RETAIN_CAP]);
        let buf = pool.take().expect("pool stays usable after clear");
        assert!(buf.is_empty(), "returned buffers are cleared");
        assert!(buf.capacity() >= RELAY_BUF_MIN_RETAIN_CAP);
    }

    #[test]
    fn writer_take_buf_and_return_buf_reuse_without_losing_small_buffers() {
        let (_tx_in, rx_in) = mpsc::channel::<Vec<u8>>(4);
        let (tx_out, _rx_out) = mpsc::channel::<Vec<u8>>(4);
        let pool = RelayBufPool::new();
        let stream = TunTcpStream::new_with_accounting(
            rx_in,
            tx_out,
            Arc::new(Notify::new()),
            None,
            None,
            None,
            Arc::clone(&pool),
        );
        let (_reader, writer) = stream.into_split();

        let small = Vec::with_capacity(RELAY_BUF_MIN_RETAIN_CAP);
        writer.return_buf(small);
        assert_eq!(pool.len(), 1);

        // Requesting a larger buffer keeps the undersized one in the pool.
        let large = writer.take_buf(RELAY_BUF_MAX_RETAIN_CAP);
        assert!(large.capacity() >= RELAY_BUF_MAX_RETAIN_CAP);
        assert_eq!(pool.len(), 1);

        // Returning the large buffer then a small buffer must still let
        // `take_buf` find the large buffer (no LIFO head-of-line poisoning).
        let large_ptr = large.as_ptr();
        writer.return_buf(large);
        writer.return_buf(Vec::with_capacity(RELAY_BUF_MIN_RETAIN_CAP));
        assert_eq!(pool.len(), 3);

        let reused = writer.take_buf(RELAY_BUF_MAX_RETAIN_CAP);
        assert_eq!(reused.as_ptr(), large_ptr);
        assert!(reused.is_empty());

        // Zero-capacity, tiny, and oversized buffers must not be retained.
        let before = pool.len();
        writer.return_buf(Vec::new());
        writer.return_buf(Vec::with_capacity(RELAY_BUF_MIN_RETAIN_CAP - 1));
        writer.return_buf(Vec::with_capacity(RELAY_BUF_MAX_RETAIN_CAP + 1));
        assert_eq!(pool.len(), before);
    }

    #[tokio::test]
    async fn try_send_chunk_reports_ok_full_and_closed_with_wake() {
        let (_tx_in, rx_in) = mpsc::channel::<Vec<u8>>(1);
        let (tx_out, mut rx_out) = mpsc::channel::<Vec<u8>>(1);
        let waker = Arc::new(Notify::new());
        let stream = TunTcpStream::new_with_accounting(
            rx_in,
            tx_out,
            Arc::clone(&waker),
            None,
            None,
            None,
            RelayBufPool::new(),
        );
        let (_reader, mut writer) = stream.into_split();

        let notified = waker.notified();
        assert!(writer.try_send_chunk(vec![1, 2, 3]).is_ok());
        // Successful fast-path send must wake the stack.
        notified.await;

        // Second send hits Full and returns the buffer intact.
        match writer.try_send_chunk(vec![4, 5]) {
            Err(TrySendChunkError::Full(buf)) => assert_eq!(buf, vec![4, 5]),
            _ => panic!("expected Full(buf)"),
        }

        assert_eq!(rx_out.recv().await, Some(vec![1, 2, 3]));
        drop(rx_out);

        // Once the stack drops its receiver, try_send_chunk reports Closed.
        assert!(matches!(
            writer.try_send_chunk(vec![6]),
            Err(TrySendChunkError::Closed)
        ));
    }
}

/// Tuning parameters for a [`NetStack`] implementation.
#[derive(Clone, Copy, Debug)]
pub struct TcpStackConfig {
    /// Interface MTU in bytes (typically 1500).
    pub mtu: usize,
    /// Maximum concurrent TCP sockets tracked by the stack.
    pub max_connections: usize,
    /// Per-socket TCP receive/send buffer ceiling in bytes. A new flow
    /// starts at a 64 KiB per-direction cap (or this value when smaller)
    /// and saturated flows auto-grow toward it (at most 4 MiB per
    /// direction), bounded globally by [`Self::global_buf_budget`].
    pub socket_buffer_bytes: usize,
    /// Timeout in milliseconds for completing the initial TCP 3-way handshake.
    pub handshake_timeout_ms: u64,
    /// Idle timeout in milliseconds before established/close-wait sockets are reclaimed.
    pub idle_timeout_ms: u64,
}

impl Default for TcpStackConfig {
    fn default() -> Self {
        Self {
            mtu: 1500,
            max_connections: DEFAULT_MAX_TCP_CONNECTIONS,
            socket_buffer_bytes: DEFAULT_TCP_BUFFER_BYTES,
            handshake_timeout_ms: DEFAULT_HANDSHAKE_TIMEOUT_MS,
            idle_timeout_ms: DEFAULT_IDLE_TIMEOUT_MS,
        }
    }
}

impl TcpStackConfig {
    /// Global ceiling for auto-tuned per-flow TCP buffer reservations:
    /// `max_connections * socket_buffer_bytes * 2` (both directions), e.g.
    /// 256 MiB for 256 desktop flows at 512 KiB per direction. Saturating
    /// arithmetic keeps absurd configs bounded instead of overflowing.
    pub fn global_buf_budget(&self) -> usize {
        (self.max_connections as u64)
            .saturating_mul(self.socket_buffer_bytes as u64)
            .saturating_mul(2)
            .min(usize::MAX as u64) as usize
    }

    /// Low-RAM always-on profile for Android `VpnService`.
    ///
    /// Worst case is 128 flows times 128 KiB times two directions (32 MiB),
    /// plus the bounded relay reply queue (`S2C_STREAM_CHANNEL_CAP` queued
    /// 64 KiB chunks: 3 per flow on Android, 192 KiB per flow, 24 MiB in
    /// total, and 1 per flow elsewhere),
    /// plus up to 64 KiB of retained bulk-upload coalesce capacity per flow
    /// (8 MiB in total). The 30-minute idle timeout keeps 15-minute FCM/MTalk
    /// push sockets alive with zero relay wakeups while idle (push ports
    /// carry a further 4-hour floor in the TCP stack).
    pub fn mobile() -> Self {
        Self {
            // Android VpnService TUN MTU (local interface only; the Android
            // config overrides this from `mtu`, kept in sync as the default).
            mtu: 8192,
            max_connections: 128,
            socket_buffer_bytes: 128 * 1024,
            handshake_timeout_ms: 10_000,
            idle_timeout_ms: 1_800_000,
        }
    }
}

#[cfg(test)]
mod mobile_tests {
    use super::*;
    use crate::proxy_tcp::{
        S2C_DESKTOP_QUEUE_BYTES_PER_FLOW, S2C_DESKTOP_STREAM_CHANNEL_CAP, S2C_QUEUE_BYTES_PER_FLOW,
        S2C_READ_CHUNK_BYTES, S2C_STREAM_CHANNEL_CAP,
    };

    #[test]
    fn default_profile_bounds_socket_and_relay_queue_bytes() {
        let cfg = TcpStackConfig::default();
        assert_eq!(cfg.max_connections, 256);
        assert_eq!(
            S2C_STREAM_CHANNEL_CAP * S2C_READ_CHUNK_BYTES,
            S2C_QUEUE_BYTES_PER_FLOW,
            "mobile relay queue depth must be derived from the read chunk size"
        );
        assert_eq!(
            S2C_DESKTOP_STREAM_CHANNEL_CAP * S2C_READ_CHUNK_BYTES,
            S2C_DESKTOP_QUEUE_BYTES_PER_FLOW,
            "desktop relay queue depth must be derived from the read chunk size"
        );
        // `beam-client` derives 512 KiB per direction at the default 256 flows.
        let socket_bytes_per_direction = 512 * 1024;
        let per_flow = socket_bytes_per_direction * 2 + S2C_DESKTOP_QUEUE_BYTES_PER_FLOW;
        let total = per_flow * cfg.max_connections;
        assert!(
            total <= 384 * 1024 * 1024,
            "default TCP memory {total} bytes exceeds MemoryHigh=384M"
        );
    }

    #[test]
    fn mobile_profile_fits_android_ram_and_keeps_push_sockets_alive() {
        let cfg = TcpStackConfig::mobile();
        assert_eq!(cfg.mtu, 8192, "mobile profile carries the Android TUN MTU");
        // Worst case counts both directions per flow.
        let socket_budget = cfg.max_connections as u64 * cfg.socket_buffer_bytes as u64 * 2;
        assert!(
            socket_budget <= 32 * 1024 * 1024,
            "mobile buffer budget {socket_budget} bytes exceeds 32 MiB"
        );
        // The bounded reply queue adds at most `S2C_QUEUE_BYTES_PER_FLOW`
        // per flow on top of the socket buffers: 192 KiB on Android
        // (3 queued 64 KiB chunks), 64 KiB elsewhere.
        let reply_budget = cfg.max_connections as u64 * S2C_QUEUE_BYTES_PER_FLOW as u64;
        let reply_limit = if cfg!(target_os = "android") {
            32 * 1024 * 1024
        } else {
            8 * 1024 * 1024
        };
        assert!(
            reply_budget <= reply_limit,
            "mobile relay reply queue budget {reply_budget} bytes exceeds {reply_limit}"
        );
        assert_eq!(
            S2C_QUEUE_BYTES_PER_FLOW / S2C_READ_CHUNK_BYTES,
            S2C_STREAM_CHANNEL_CAP,
            "mobile reply queue depth must derive from the queue byte budget"
        );
        if cfg!(target_os = "android") {
            assert_eq!(
                S2C_STREAM_CHANNEL_CAP, 3,
                "Android reply queue stays 3 chunks deep (192 KiB)"
            );
            assert_eq!(S2C_QUEUE_BYTES_PER_FLOW, 192 * 1024);
        }
        // Bulk-upload flows can retain one 64 KiB coalesce window after a full flush.
        let coalesce_budget = cfg.max_connections as u64 * (64 * 1024);
        let total_limit = reply_limit + 40 * 1024 * 1024;
        assert!(
            socket_budget + reply_budget + coalesce_budget <= total_limit,
            "mobile total budget {} bytes exceeds {total_limit}",
            socket_budget + reply_budget + coalesce_budget
        );
        assert!(
            cfg.idle_timeout_ms >= 1_800_000,
            "mobile idle timeout must cover 15-minute push sockets"
        );
    }

    #[test]
    fn mobile_high_ram_256_flow_worst_case_s2c_budget() {
        // High-RAM tier: the mobile profile with the flow cap raised to the
        // 256-flow maximum (`MAX_MOBILE_TCP_CONNECTIONS` on Android).
        let cfg = TcpStackConfig {
            max_connections: 256,
            ..TcpStackConfig::mobile()
        };
        assert_eq!(cfg.max_connections, 256);
        assert_eq!(cfg.socket_buffer_bytes, 128 * 1024);

        // Worst-case server-to-client bytes held per flow: the bounded
        // reply channel slots, plus one chunk held by `relay_s2c` while it
        // waits for channel room, plus one `relay_pending` chunk held by
        // the stack while its send buffer is full.
        let held_chunks = S2C_STREAM_CHANNEL_CAP as u64 + 2;
        let per_flow = held_chunks * S2C_READ_CHUNK_BYTES as u64;
        let expected_per_flow: u64 = if cfg!(target_os = "android") {
            5 * 64 * 1024 // 3 channel + relay-held + relay_pending = 320 KiB
        } else {
            3 * 64 * 1024 // 1 channel + relay-held + relay_pending = 192 KiB
        };
        assert_eq!(
            per_flow, expected_per_flow,
            "256-flow worst-case s2c bytes per flow must stay documented"
        );
        let s2c_total = per_flow * cfg.max_connections as u64;
        let expected_s2c_total: u64 = if cfg!(target_os = "android") {
            80 * 1024 * 1024
        } else {
            48 * 1024 * 1024
        };
        assert_eq!(s2c_total, expected_s2c_total);

        // Total worst case: both socket buffer directions, the s2c held
        // chunks above, and one retained 64 KiB bulk-upload coalesce
        // window per flow.
        let socket_total = cfg.max_connections as u64 * cfg.socket_buffer_bytes as u64 * 2;
        let coalesce_total = cfg.max_connections as u64 * (64 * 1024);
        let total = socket_total + s2c_total + coalesce_total;
        let limit: u64 = if cfg!(target_os = "android") {
            160 * 1024 * 1024 // 64 MiB sockets + 80 MiB s2c + 16 MiB coalesce
        } else {
            128 * 1024 * 1024 // 64 MiB sockets + 48 MiB s2c + 16 MiB coalesce
        };
        assert!(
            total <= limit,
            "256-flow mobile worst-case budget {total} bytes exceeds {limit}"
        );
        assert_eq!(total, limit, "256-flow budget must stay accounted exactly");
    }
}

/// Per-flow dirty notification callback used by [`NetStack`] implementations
/// to avoid O(N) scans across idle connections on wakeup.
pub(crate) trait FlowWaker: Send + Sync {
    fn wake(&self);
}

#[inline]
fn wake_stack(waker: &Arc<Notify>, flow_waker: Option<&Arc<dyn FlowWaker>>) {
    if let Some(fw) = flow_waker {
        fw.wake();
    } else {
        waker.notify_one();
    }
}

/// An accepted TCP connection emitted by a [`NetStack`].
pub struct AcceptedTcpStream {
    /// Client source address inside the TUN.
    pub src: SocketAddr,
    /// Intended remote destination address.
    pub dst: SocketAddr,
    /// Bidirectional async stream bridged to the stack's TCP state machine.
    pub stream: TunTcpStream,
}

impl AcceptedTcpStream {
    /// Marks this flow actively resumable (only after resume `OPEN_OK`).
    pub fn mark_resumable(&self) {
        self.stream.mark_resumable();
    }

    /// Clears resumable marking (Vision fallback or failure).
    pub fn clear_resumable(&self) {
        self.stream.clear_resumable();
    }

    /// `true` while this flow is marked actively resumable.
    pub fn is_resumable(&self) -> bool {
        self.stream.is_resumable()
    }
}

/// Pluggable Layer 3 -> Layer 4 TCP stack interface.
pub trait NetStack: Send + 'static {
    /// Feeds one incoming IPv4 or IPv6 TCP packet from the TUN device into the stack.
    ///
    /// Returns `true` when the packet was queued for processing, `false`
    /// when it was dropped (for example on receive-queue overflow). Callers
    /// that treat segment arrival as flow liveness must only count
    /// `true` results.
    #[must_use = "callers that treat segment arrival as flow liveness must only count queued (true) segments"]
    fn push_ip_tcp(&mut self, packet: &[u8]) -> bool;

    /// Advances timers, drains relay <-> TCP buffers, emits newly accepted
    /// connections into `accepted`, and appends outbound IPv4 packets to `tx_out`.
    fn poll(
        &mut self,
        now_ms: i64,
        tx_out: &mut Vec<Vec<u8>>,
        accepted: &mut Vec<AcceptedTcpStream>,
    );

    /// Returns the number of milliseconds until the next scheduled stack timer,
    /// or `None` if no timer is pending.
    fn poll_delay_ms(&mut self, now_ms: i64) -> Option<u64>;

    /// Returns a handle notified whenever a relay writes to or closes a
    /// [`TunTcpStream`], allowing the engine loop to wake immediately.
    fn waker(&self) -> Arc<Notify>;

    /// Resets all active TCP flows (emitting `TCP RST` packets into `tx_out`
    /// and closing relay channels) on network/gateway transitions so local
    /// applications reconnect immediately instead of hanging on dead sockets.
    fn reset_all(&mut self, _tx_out: &mut Vec<Vec<u8>>) {}

    /// Resets only flows not marked resumable, preserving resumable flows
    /// (local TCP state intact) for resume handshakes. Default resets all
    /// flows so mock/test stacks keep the old behavior.
    fn reset_non_resumable(&mut self, tx_out: &mut Vec<Vec<u8>>) {
        self.reset_all(tx_out);
    }

    /// Attaches the engine drop counters so the stack can report silent drops
    /// (for example an overflowing receive queue). Implementations that cannot
    /// drop silently keep the default no-op.
    fn set_drop_counters(&mut self, _drops: Arc<DropCounters>) {}

    /// Returns a transmitted packet buffer from `tx_out` back to the stack for
    /// reuse so high-throughput paths avoid per-packet heap allocations.
    fn recycle_tx_buf(&mut self, _buf: Vec<u8>) {}

    /// Drops spare/recycled buffers (relay pool, TX packet pool) so retained
    /// capacity does not sit in RAM while the host is idle or the screen is
    /// off. Event-driven only; implementations must not arm timers for it.
    /// Default no-op for stacks that hold no spare pool.
    fn clear_spare_pools(&mut self) {}

    /// Number of active TCP flows the stack currently tracks. The engine
    /// loop's one-shot idle spare-pool reclaim requires an exact count,
    /// so the default is `usize::MAX` (unknown): stacks that do not
    /// report a count are never reclaimed from under.
    fn active_tcp_flow_count(&self) -> usize {
        usize::MAX
    }

    /// `true` when any tracked TCP flow showed activity within the last
    /// `window_ms` (relative to `now_ms`, in the stack's own millisecond
    /// clock). The engine loop's idle spare-pool reclaim uses this
    /// quiet-window gate instead of a raw flow count, so a long-lived
    /// flow that stays silent (browser keep-alive, websocket, push)
    /// does not block reclaim forever. The default falls back to the
    /// raw count, which for stacks that do not report one (`usize::MAX`)
    /// conservatively counts as active.
    fn has_tcp_flow_active_within(&self, now_ms: u64, window_ms: u64) -> bool {
        let _ = (now_ms, window_ms);
        self.active_tcp_flow_count() > 0
    }

    /// `true` when a spare/recycled buffer pool currently retains any
    /// buffer worth reclaiming once idle. Default `false`: stacks
    /// without spare pools (or without reporting) arm no reclaim timer.
    fn has_spare_pool_buffers(&self) -> bool {
        false
    }

    /// Shared relay buffer pool, when the stack owns one that callers may
    /// attach for screen-off clearing. Default `None`.
    fn relay_buf_pool(&self) -> Option<Arc<RelayBufPool>> {
        None
    }
}

type WriteReserveFuture = Pin<
    Box<
        dyn std::future::Future<
                Output = Result<mpsc::OwnedPermit<Vec<u8>>, mpsc::error::SendError<()>>,
            > + Send,
    >,
>;

/// Async TCP stream bridged to a [`NetStack`] socket.
pub struct TunTcpStream {
    from_stack: mpsc::Receiver<Vec<u8>>,
    read_buf: Vec<u8>,
    read_offset: usize,
    to_stack: Option<mpsc::Sender<Vec<u8>>>,
    write_reserve: Option<WriteReserveFuture>,
    waker: Arc<Notify>,
    flow_waker: Option<Arc<dyn FlowWaker>>,
    in_flight_relay: Option<Arc<AtomicUsize>>,
    aborted: Option<Arc<AtomicBool>>,
    resumable: Option<Arc<AtomicBool>>,
    pool: Arc<RelayBufPool>,
}

/// In-flight receive-window credit for one upload chunk queued for the relay.
///
/// The stack charges `in_flight_relay` when it hands a chunk to the relay
/// channel. Reading a guarded chunk does not release that charge; the credit
/// guard releases the bytes the upstream writer accepted (or all remaining
/// bytes when dropped on an aborted upload), and [`release_credits`] coalesces
/// a whole upload batch's release into one shared counter update and wake. A
/// pre-split `pending` remainder carries a credit with no counter or waker:
/// its bytes were already released by `TunTcpStream::poll_read`, but the span
/// still keeps byte order exact when batches mix carried and channel chunks.
pub struct InFlightCredit {
    counter: Option<Arc<AtomicUsize>>,
    remaining: usize,
    waker: Option<Arc<Notify>>,
    flow_waker: Option<Arc<dyn FlowWaker>>,
}

impl InFlightCredit {
    /// Bytes still charged to the receive window in this credit span.
    pub fn remaining(&self) -> usize {
        self.remaining
    }

    /// Releases `n` bytes (clamped to the remaining span), wakes the stack so
    /// pending window updates are emitted promptly, and returns the number of
    /// bytes actually released. Extra calls after the span is exhausted are
    /// harmless no-ops.
    pub fn accept(&mut self, n: usize) -> usize {
        let released = n.min(self.remaining);
        if released == 0 {
            return 0;
        }
        self.remaining -= released;
        if let Some(counter) = self.counter.as_ref() {
            release_in_flight(counter, released);
        }
        if let Some(waker) = self.waker.as_ref() {
            wake_stack(waker, self.flow_waker.as_ref());
        }
        released
    }
}

impl Drop for InFlightCredit {
    fn drop(&mut self) {
        let remaining = std::mem::take(&mut self.remaining);
        if remaining == 0 {
            return;
        }
        if let Some(counter) = self.counter.as_ref() {
            release_in_flight(counter, remaining);
        }
        if let Some(waker) = self.waker.as_ref() {
            wake_stack(waker, self.flow_waker.as_ref());
        }
    }
}

/// Releases up to `bytes` from `counter` without ever underflowing.
///
/// A terminal reader drop swaps the counter to zero while checked-out
/// [`InFlightCredit`]s may still exist; their later accepts or drops must
/// clamp at zero instead of wrapping the `AtomicUsize`.
fn release_in_flight(counter: &AtomicUsize, bytes: usize) {
    let _ = counter.try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
        Some(current.saturating_sub(bytes))
    });
}

/// Releases every remaining byte held by a queued upload batch in one shared
/// counter update and one stack wake, then empties `credits` while keeping its
/// allocation for reuse.
///
/// Every counter-bearing span in one batch comes from the same reader, so the
/// counter and waker are identical; pre-split `pending` spans carry neither and
/// are simply cleared. An exhausted span is a no-op.
pub(crate) fn release_credits(credits: &mut VecDeque<InFlightCredit>) {
    let mut counter_bytes = 0usize;
    let mut owner_idx = None;
    for (idx, credit) in credits.iter_mut().enumerate() {
        let remaining = std::mem::take(&mut credit.remaining);
        if remaining == 0 {
            continue;
        }
        if credit.counter.is_some() {
            counter_bytes = counter_bytes.saturating_add(remaining);
            if owner_idx.is_none() {
                owner_idx = Some(idx);
            }
        }
    }
    if counter_bytes > 0
        && let Some(owner) = owner_idx.and_then(|idx| credits.get(idx))
    {
        if let Some(counter) = owner.counter.as_ref() {
            release_in_flight(counter, counter_bytes);
        }
        if let Some(waker) = owner.waker.as_ref() {
            wake_stack(waker, owner.flow_waker.as_ref());
        }
    }
    credits.clear();
}

/// Chunk received from the TUN TCP stack together with its receive-window
/// credit. The credit stays charged until [`Self::accept`] releases it, so the
/// advertised window cannot reopen merely because the relay task read the
/// chunk.
pub struct UploadChunk {
    data: Vec<u8>,
    credit: InFlightCredit,
}

impl UploadChunk {
    /// Bytes in this chunk.
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Length of this chunk in bytes.
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// `true` when this chunk carries no bytes.
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Releases up to `n` bytes of receive-window credit after the upstream
    /// writer accepted those bytes. Returns the number of bytes released.
    pub fn accept(&mut self, n: usize) -> usize {
        self.credit.accept(n)
    }

    /// Bytes still charged to the receive window for this chunk.
    pub fn credit_remaining(&self) -> usize {
        self.credit.remaining()
    }

    /// Splits the chunk into its owned buffer and its remaining credit guard,
    /// so the caller can return the buffer to the relay pool while keeping the
    /// credit charged until upstream write acceptance.
    pub fn into_parts(self) -> (Vec<u8>, InFlightCredit) {
        let UploadChunk { data, credit } = self;
        debug_assert_eq!(
            credit.remaining(),
            data.len(),
            "accept() must not precede into_parts() on an upload chunk"
        );
        (data, credit)
    }
}

/// Owned read half of a [`TunTcpStream`].
pub struct TunTcpReader {
    from_stack: mpsc::Receiver<Vec<u8>>,
    /// Remainder of a chunk `poll_read` already credited to
    /// `in_flight_relay` but only partly copied into the caller's buffer
    /// before `into_split`. Delivered first with a no-op credit span, so its
    /// bytes keep batch alignment without a second charge.
    pending: Vec<u8>,
    waker: Arc<Notify>,
    flow_waker: Option<Arc<dyn FlowWaker>>,
    in_flight_relay: Option<Arc<AtomicUsize>>,
    resumable: Option<Arc<AtomicBool>>,
    pool: Arc<RelayBufPool>,
}

impl TunTcpReader {
    /// Marks this flow actively resumable (only after resume `OPEN_OK`).
    pub fn mark_resumable(&self) {
        if let Some(flag) = self.resumable.as_ref() {
            flag.store(true, Ordering::Release);
        }
    }

    /// Clears resumable marking (Vision fallback or failure).
    pub fn clear_resumable(&self) {
        if let Some(flag) = self.resumable.as_ref() {
            flag.store(false, Ordering::Release);
        }
    }

    /// `true` while this flow is marked actively resumable.
    pub fn is_resumable(&self) -> bool {
        self.resumable
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    }

    /// Returns a consumed upload chunk buffer back to the shared relay pool
    /// so steady-state uploads stop allocating a fresh 64 KiB buffer per chunk.
    pub fn return_buf(&self, buf: Vec<u8>) {
        self.pool.put(buf);
    }

    fn pending_chunk(&mut self) -> UploadChunk {
        let data = std::mem::take(&mut self.pending);
        let remaining = data.len();
        UploadChunk {
            data,
            credit: InFlightCredit {
                counter: None,
                remaining,
                waker: None,
                flow_waker: None,
            },
        }
    }

    fn guarded_chunk(&self, data: Vec<u8>) -> UploadChunk {
        let remaining = data.len();
        UploadChunk {
            data,
            credit: InFlightCredit {
                counter: self.in_flight_relay.clone(),
                remaining,
                waker: Some(Arc::clone(&self.waker)),
                flow_waker: self.flow_waker.clone(),
            },
        }
    }

    /// Receives the next chunk from the TUN TCP socket, or `None` on EOF.
    ///
    /// The returned chunk holds its receive-window credit until accepted by
    /// the upstream writer or dropped.
    pub async fn recv_chunk(&mut self) -> Option<UploadChunk> {
        if !self.pending.is_empty() {
            // Already credited by `poll_read` before the split: deliver the
            // carried remainder without subtracting `in_flight_relay` again.
            return Some(self.pending_chunk());
        }
        let chunk = self.from_stack.recv().await?;
        Some(self.guarded_chunk(chunk))
    }

    /// Non-blocking receive of an already-queued chunk from the TUN TCP socket.
    pub fn try_recv_chunk(&mut self) -> Option<UploadChunk> {
        if !self.pending.is_empty() {
            return Some(self.pending_chunk());
        }
        let chunk = self.from_stack.try_recv().ok()?;
        Some(self.guarded_chunk(chunk))
    }

    /// Returns `true` if another chunk is already buffered in the channel
    /// or carried over from a partially read chunk before the split.
    pub fn has_queued(&self) -> bool {
        !self.pending.is_empty() || !self.from_stack.is_empty()
    }
}

/// Releases the in-flight accounting of chunks that were queued for a relay but
/// will never be read, so dropping a relay cannot leave the advertised TCP
/// receive window shrunken for the rest of the flow.
///
/// Both call sites are terminal drops of the reader half. After `close()` and
/// draining, the counter is swapped to zero so queued chunks do not stay
/// charged. A Tokio `Permit` reserved just before `close()` can still send and
/// charge after this swap (a narrow pre-existing race); the saturating release
/// in [`InFlightCredit`] only prevents atomic underflow, not that leak.
fn release_queued_in_flight(
    from_stack: &mut mpsc::Receiver<Vec<u8>>,
    in_flight_relay: Option<&Arc<AtomicUsize>>,
) -> bool {
    let Some(counter) = in_flight_relay else {
        return false;
    };
    // Close before draining so a concurrent send cannot succeed after the drain
    // and leave bytes charged for a chunk that nobody will ever read.
    from_stack.close();
    while from_stack.try_recv().is_ok() {}
    let freed = counter.swap(0, Ordering::AcqRel);
    freed > 0
}

impl Drop for TunTcpReader {
    fn drop(&mut self) {
        if release_queued_in_flight(&mut self.from_stack, self.in_flight_relay.as_ref()) {
            wake_stack(&self.waker, self.flow_waker.as_ref());
        }
    }
}

/// Owned write half of a [`TunTcpStream`] with spin-free async backpressure.
pub struct TunTcpWriter {
    to_stack: Option<mpsc::Sender<Vec<u8>>>,
    waker: Arc<Notify>,
    flow_waker: Option<Arc<dyn FlowWaker>>,
    aborted: Option<Arc<AtomicBool>>,
    resumable: Option<Arc<AtomicBool>>,
    pool: Arc<RelayBufPool>,
}

/// Outcome of a non-blocking [`TunTcpWriter::try_send_chunk`] attempt.
pub enum TrySendChunkError {
    /// Channel is currently full; returns the buffer so the caller can await
    /// backpressure via [`TunTcpWriter::send_chunk`].
    Full(Vec<u8>),
    /// TUN TCP socket closed.
    Closed,
}

impl TunTcpWriter {
    /// Marks this flow actively resumable (only after resume `OPEN_OK`).
    pub fn mark_resumable(&self) {
        if let Some(flag) = self.resumable.as_ref() {
            flag.store(true, Ordering::Release);
        }
    }

    /// Clears resumable marking (Vision fallback or failure).
    pub fn clear_resumable(&self) {
        if let Some(flag) = self.resumable.as_ref() {
            flag.store(false, Ordering::Release);
        }
    }

    /// `true` while this flow is marked actively resumable.
    pub fn is_resumable(&self) -> bool {
        self.resumable
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    }

    /// Non-blocking fast path for sending a chunk to the TUN TCP socket.
    ///
    /// Returns `Ok(())` without registering any async waiter or timeout when
    /// the bounded reply channel has room, and returns `Err(Full(data))` when
    /// the caller must fall back to [`Self::send_chunk`].
    pub fn try_send_chunk(&mut self, data: Vec<u8>) -> Result<(), TrySendChunkError> {
        let Some(tx) = self.to_stack.as_ref() else {
            return Err(TrySendChunkError::Closed);
        };
        match tx.try_send(data) {
            Ok(()) => {
                wake_stack(&self.waker, self.flow_waker.as_ref());
                Ok(())
            }
            Err(mpsc::error::TrySendError::Full(data)) => Err(TrySendChunkError::Full(data)),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(TrySendChunkError::Closed),
        }
    }

    /// Sends a chunk to the TUN TCP socket, awaiting backpressure without spinning.
    pub async fn send_chunk(&mut self, data: Vec<u8>) -> io::Result<()> {
        let Some(tx) = self.to_stack.as_ref() else {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TUN TCP stream already shut down",
            ));
        };
        tx.send(data)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "TUN TCP socket closed"))?;
        wake_stack(&self.waker, self.flow_waker.as_ref());
        Ok(())
    }

    /// Takes a cleared buffer with at least `min_cap` capacity from the shared
    /// relay pool, allocating a fresh one only when no pooled buffer fits.
    pub fn take_buf(&self, min_cap: usize) -> Vec<u8> {
        match self.pool.take_at_least(min_cap) {
            Some(mut buf) => {
                buf.clear();
                buf
            }
            None => Vec::with_capacity(min_cap),
        }
    }

    /// Returns an unused buffer back to the shared relay pool (for example on
    /// EOF, read error, or shutdown before sending).
    pub fn return_buf(&self, buf: Vec<u8>) {
        self.pool.put(buf);
    }

    /// Waits until the TUN TCP socket closes the write channel (e.g. peer RST
    /// or `NetStack::reset_all`).
    pub async fn closed(&self) {
        if let Some(tx) = self.to_stack.as_ref() {
            tx.closed().await;
        }
    }

    /// Closes the write half (triggers TCP FIN on the TUN socket).
    pub fn shutdown(&mut self) {
        self.to_stack.take();
        wake_stack(&self.waker, self.flow_waker.as_ref());
    }

    /// Aborts the write half, signaling the stack to emit TCP `RST` instead of `FIN`.
    pub fn abort(&mut self) {
        if let Some(flag) = self.aborted.as_ref() {
            flag.store(true, Ordering::Release);
        }
        self.to_stack.take();
        wake_stack(&self.waker, self.flow_waker.as_ref());
    }
}

impl Drop for TunTcpWriter {
    fn drop(&mut self) {
        if self.to_stack.take().is_some() {
            wake_stack(&self.waker, self.flow_waker.as_ref());
        }
    }
}

impl TunTcpStream {
    /// Constructs a [`TunTcpStream`] with optional atomic in-flight byte accounting,
    /// abort flag, and per-flow dirty waker.
    pub(crate) fn new_with_accounting(
        from_stack: mpsc::Receiver<Vec<u8>>,
        to_stack: mpsc::Sender<Vec<u8>>,
        waker: Arc<Notify>,
        flow_waker: Option<Arc<dyn FlowWaker>>,
        in_flight_relay: Option<Arc<AtomicUsize>>,
        aborted: Option<Arc<AtomicBool>>,
        pool: Arc<RelayBufPool>,
    ) -> Self {
        Self {
            from_stack,
            read_buf: Vec::new(),
            read_offset: 0,
            to_stack: Some(to_stack),
            write_reserve: None,
            waker,
            flow_waker,
            in_flight_relay,
            aborted,
            resumable: None,
            pool,
        }
    }

    /// Attaches the stack-owned resumable flag so relay/engine code can mark
    /// this flow actively resumable only once resume `OPEN_OK` succeeds.
    pub(crate) fn with_resumable_handle(mut self, resumable: Arc<AtomicBool>) -> Self {
        self.resumable = Some(resumable);
        self
    }

    /// Marks this flow actively resumable. `NetStack::reset_non_resumable`
    /// then preserves its local TCP state across network transitions.
    pub fn mark_resumable(&self) {
        if let Some(flag) = self.resumable.as_ref() {
            flag.store(true, Ordering::Release);
        }
    }

    /// Clears resumable marking (Vision fallback or failure) so the next
    /// selective reset RSTs this flow like any bulk flow.
    pub fn clear_resumable(&self) {
        if let Some(flag) = self.resumable.as_ref() {
            flag.store(false, Ordering::Release);
        }
    }

    /// `true` while this flow is marked actively resumable.
    pub fn is_resumable(&self) -> bool {
        self.resumable
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    }

    /// Shared resumable flag: the same `Arc<AtomicBool>` the stack's
    /// `TcpConn` holds and `reset_non_resumable` reads, so storing
    /// `false` through the returned clone clears this flow's resumable
    /// marking immediately, even while the flow sits idle. Stacks that
    /// never attach a flag (`None`) yield a detached flag whose stores
    /// affect nothing.
    pub fn resumable_flag(&self) -> Arc<AtomicBool> {
        self.resumable
            .clone()
            .unwrap_or_else(|| Arc::new(AtomicBool::new(false)))
    }

    /// Aborts the stream, signaling the stack to emit TCP `RST` instead of `FIN`.
    pub fn abort(&mut self) {
        if let Some(flag) = self.aborted.as_ref() {
            flag.store(true, Ordering::Release);
        }
        self.to_stack.take();
        wake_stack(&self.waker, self.flow_waker.as_ref());
    }

    /// Splits this stream into spin-free chunked read and write halves.
    pub fn into_split(mut self) -> (TunTcpReader, TunTcpWriter) {
        let (_, dummy_rx) = mpsc::channel(1);
        let from_stack = std::mem::replace(&mut self.from_stack, dummy_rx);
        let to_stack = self.to_stack.take();
        let waker = Arc::clone(&self.waker);
        let flow_waker = self.flow_waker.take();
        let in_flight_relay = self.in_flight_relay.take();
        let aborted = self.aborted.take();
        let resumable = self.resumable.take();
        let pool = Arc::clone(&self.pool);
        // Carry any partially read remainder into the reader instead of
        // dropping it: poll_read already credited those bytes, so losing
        // them would vanish stream data with no window signal left.
        let pending = if self.read_offset < self.read_buf.len() {
            self.read_buf[self.read_offset..].to_vec()
        } else {
            Vec::new()
        };
        (
            TunTcpReader {
                from_stack,
                pending,
                waker: Arc::clone(&waker),
                flow_waker: flow_waker.clone(),
                in_flight_relay,
                resumable: resumable.clone(),
                pool: Arc::clone(&pool),
            },
            TunTcpWriter {
                to_stack,
                waker,
                flow_waker,
                aborted,
                resumable,
                pool,
            },
        )
    }
}

impl AsyncRead for TunTcpStream {
    /// Pre-split compatibility path: releases the whole chunk's in-flight
    /// credit when the chunk is pulled from the channel, even when only part
    /// of it fits `buf` (the remainder is stashed and carried through
    /// `into_split` with a no-op credit span). Relay uploads split the stream
    /// first and read guarded chunks through [`TunTcpReader`] so credit stays
    /// charged until the upstream writer accepts a batch; intercepted
    /// DNS-over-TCP uses this `AsyncRead` path, so its credit is released on
    /// read instead.
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if this.read_offset < this.read_buf.len() {
            let avail = &this.read_buf[this.read_offset..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.read_offset += n;
            if this.read_offset == this.read_buf.len() {
                this.read_buf.clear();
                this.read_offset = 0;
            }
            wake_stack(&this.waker, this.flow_waker.as_ref());
            return Poll::Ready(Ok(()));
        }

        match this.from_stack.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Ready(Some(chunk)) => {
                if let Some(counter) = this.in_flight_relay.as_ref() {
                    release_in_flight(counter, chunk.len());
                }
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    this.read_buf = chunk;
                    this.read_offset = n;
                }
                wake_stack(&this.waker, this.flow_waker.as_ref());
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for TunTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Some(tx) = this.to_stack.as_ref() else {
            this.write_reserve = None;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TUN TCP stream already shut down",
            )));
        };

        let chunk_len = buf.len().min(64 * 1024);
        // Build the reserve future here, in the Full arm, so the poll below
        // always has one: no absent-future fallback (a wake-and-Pending
        // fallback would spin instead of parking on the reserve).
        let fut = match this.write_reserve.as_mut() {
            Some(fut) => fut,
            None => match tx.try_reserve() {
                Ok(permit) => {
                    permit.send(buf[..chunk_len].to_vec());
                    wake_stack(&this.waker, this.flow_waker.as_ref());
                    return Poll::Ready(Ok(chunk_len));
                }
                Err(mpsc::error::TrySendError::Closed(())) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "TUN TCP socket closed",
                    )));
                }
                Err(mpsc::error::TrySendError::Full(())) => {
                    wake_stack(&this.waker, this.flow_waker.as_ref());
                    this.write_reserve
                        .insert(Box::pin(tx.clone().reserve_owned()))
                }
            },
        };
        match fut.as_mut().poll(cx) {
            Poll::Ready(Ok(permit)) => {
                this.write_reserve = None;
                permit.send(buf[..chunk_len].to_vec());
                wake_stack(&this.waker, this.flow_waker.as_ref());
                Poll::Ready(Ok(chunk_len))
            }
            Poll::Ready(Err(_)) => {
                this.write_reserve = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "TUN TCP socket closed",
                )))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        wake_stack(&self.waker, self.flow_waker.as_ref());
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.write_reserve = None;
        this.to_stack.take();
        wake_stack(&this.waker, this.flow_waker.as_ref());
        Poll::Ready(Ok(()))
    }
}

impl Drop for TunTcpStream {
    fn drop(&mut self) {
        let mut woken = self.to_stack.take().is_some();
        if release_queued_in_flight(&mut self.from_stack, self.in_flight_relay.as_ref()) {
            woken = true;
        }
        if woken {
            wake_stack(&self.waker, self.flow_waker.as_ref());
        }
    }
}

#[cfg(test)]
mod accounting_tests {
    use super::*;
    use std::time::Duration;

    fn test_stream(
        chunks: Vec<Vec<u8>>,
        counter: Arc<AtomicUsize>,
        waker: Arc<Notify>,
    ) -> (TunTcpReader, TunTcpWriter) {
        let (tx_in, rx_in) = mpsc::channel::<Vec<u8>>(chunks.len().max(1) + 1);
        let (tx_out, _rx_out) = mpsc::channel::<Vec<u8>>(4);
        for chunk in chunks {
            counter.fetch_add(chunk.len(), Ordering::AcqRel);
            tx_in
                .try_send(chunk)
                .expect("test chunk must fit the bounded test channel");
        }
        let stream = TunTcpStream::new_with_accounting(
            rx_in,
            tx_out,
            waker,
            None,
            Some(Arc::clone(&counter)),
            None,
            RelayBufPool::new(),
        );
        let (reader, writer) = stream.into_split();
        (reader, writer)
    }

    #[test]
    fn dropping_the_relay_reader_never_loses_in_flight_bytes() {
        // Terminal drops swap the counter to zero, so even a Tokio `Permit`
        // reserved before `close()` cannot leave permanently charged bytes.
        // The racing thread below charges and releases bytes with a net
        // change of zero, so any lost release leaves a non-zero residue.
        for round in 0..500 {
            let (tx, rx) = mpsc::channel::<Vec<u8>>(8);
            let counter = Arc::new(AtomicUsize::new(0));
            for _ in 0..4 {
                counter.fetch_add(512, Ordering::AcqRel);
                assert!(tx.try_send(vec![0u8; 512]).is_ok(), "round {round}");
            }
            let stream = TunTcpStream::new_with_accounting(
                rx,
                tx.clone(),
                Arc::new(Notify::new()),
                None,
                Some(Arc::clone(&counter)),
                None,
                RelayBufPool::new(),
            );
            let (reader, _writer) = stream.into_split();

            let racer_counter = Arc::clone(&counter);
            let racer = std::thread::spawn(move || {
                for _ in 0..64 {
                    racer_counter.fetch_add(1, Ordering::AcqRel);
                    racer_counter.fetch_sub(1, Ordering::AcqRel);
                    std::thread::yield_now();
                }
            });

            // Wait for any concurrent reader-side activity to finish before
            // the terminal drop (in production only the dropped reader ever
            // subtracts from `in_flight_relay`).
            racer.join().expect("racer thread");
            drop(reader);

            assert_eq!(
                counter.load(Ordering::Acquire),
                0,
                "round {round}: queued bytes must be fully released"
            );
        }
    }

    #[tokio::test]
    async fn into_split_carries_partially_read_buffer_without_double_credit() {
        use tokio::io::AsyncReadExt as _;
        let (tx_in, rx_in) = mpsc::channel::<Vec<u8>>(4);
        let (tx_out, _rx_out) = mpsc::channel::<Vec<u8>>(4);
        let counter = Arc::new(AtomicUsize::new(0));
        counter.fetch_add(100, Ordering::AcqRel);
        tx_in
            .try_send(vec![7u8; 100])
            .expect("one test chunk fits the channel");
        let mut stream = TunTcpStream::new_with_accounting(
            rx_in,
            tx_out,
            Arc::new(Notify::new()),
            None,
            Some(Arc::clone(&counter)),
            None,
            RelayBufPool::new(),
        );

        // Read only part of the buffered chunk; poll_read credits all 100
        // bytes back to in_flight_relay and stashes the remaining 90.
        let mut buf = [0u8; 10];
        let n = stream.read(&mut buf).await.expect("partial read");
        assert_eq!(n, 10);
        assert_eq!(counter.load(Ordering::Acquire), 0);

        let (mut reader, _writer) = stream.into_split();
        assert!(
            reader.has_queued(),
            "split must keep the buffered remainder"
        );
        let mut rest = reader
            .try_recv_chunk()
            .expect("buffered remainder must survive into_split");
        assert_eq!(rest.len(), 90);
        assert!(rest.data().iter().all(|&b| b == 7));
        assert_eq!(
            counter.load(Ordering::Acquire),
            0,
            "the carried remainder must not be credited a second time"
        );
        assert_eq!(rest.credit_remaining(), 90);
        assert_eq!(rest.accept(90), 90);
        assert_eq!(
            counter.load(Ordering::Acquire),
            0,
            "the carried remainder's credit span is a no-op"
        );
        drop(rest);
        assert!(reader.try_recv_chunk().is_none());
    }

    #[test]
    fn terminal_drop_zeroes_reserved_permit_residue() {
        // Simulates a `try_reserve` permit taken before `close()`: the counter
        // holds charged bytes with no chunk left in the channel. A terminal
        // drop must still swap to zero.
        let (_tx, rx) = mpsc::channel::<Vec<u8>>(8);
        let counter = Arc::new(AtomicUsize::new(0));
        counter.fetch_add(1024, Ordering::AcqRel);
        let stream = TunTcpStream::new_with_accounting(
            rx,
            _tx,
            Arc::new(Notify::new()),
            None,
            Some(Arc::clone(&counter)),
            None,
            RelayBufPool::new(),
        );
        let (reader, _writer) = stream.into_split();
        drop(reader);
        assert_eq!(counter.load(Ordering::Acquire), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn guarded_recv_holds_credit_until_accept() {
        let counter = Arc::new(AtomicUsize::new(0));
        let waker = Arc::new(Notify::new());
        let (mut reader, _writer) = test_stream(
            vec![vec![0xabu8; 100]],
            Arc::clone(&counter),
            Arc::clone(&waker),
        );

        let mut chunk = reader.recv_chunk().await.expect("guarded chunk");
        assert_eq!(chunk.len(), 100);
        assert_eq!(chunk.credit_remaining(), 100);
        assert_eq!(
            counter.load(Ordering::Acquire),
            100,
            "receiving a chunk must not release its credit"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(1), waker.notified())
                .await
                .is_err(),
            "receiving a chunk must not wake the stack"
        );

        let notified = waker.notified();
        assert_eq!(chunk.accept(40), 40);
        assert_eq!(counter.load(Ordering::Acquire), 60);
        tokio::time::timeout(Duration::from_millis(10), notified)
            .await
            .expect("accept must wake the stack");

        let notified = waker.notified();
        drop(chunk);
        assert_eq!(
            counter.load(Ordering::Acquire),
            0,
            "dropping the chunk releases the remaining credit"
        );
        tokio::time::timeout(Duration::from_millis(10), notified)
            .await
            .expect("drop must wake the stack");
    }

    #[tokio::test(start_paused = true)]
    async fn partial_credit_release_across_steps() {
        let counter = Arc::new(AtomicUsize::new(0));
        let waker = Arc::new(Notify::new());
        let (mut reader, _writer) =
            test_stream(vec![vec![0x11u8; 100]], Arc::clone(&counter), waker);

        let mut chunk = reader.recv_chunk().await.expect("guarded chunk");
        assert_eq!(chunk.accept(30), 30);
        assert_eq!(counter.load(Ordering::Acquire), 70);
        assert_eq!(chunk.accept(30), 30);
        assert_eq!(counter.load(Ordering::Acquire), 40);
        assert_eq!(chunk.accept(40), 40);
        assert_eq!(counter.load(Ordering::Acquire), 0);
        assert_eq!(chunk.credit_remaining(), 0);

        assert_eq!(
            chunk.accept(10),
            0,
            "extra full-span accept calls must be no-ops"
        );
        assert_eq!(counter.load(Ordering::Acquire), 0);
        drop(chunk);
        assert_eq!(counter.load(Ordering::Acquire), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn terminal_drop_with_checked_out_credits_never_underflows() {
        let counter = Arc::new(AtomicUsize::new(0));
        let waker = Arc::new(Notify::new());
        let (mut reader, _writer) =
            test_stream(vec![vec![0x22u8; 100]], Arc::clone(&counter), waker);

        let mut chunk = reader.recv_chunk().await.expect("guarded chunk");
        drop(reader);
        assert_eq!(
            counter.load(Ordering::Acquire),
            0,
            "terminal reader drop zeroes the counter"
        );

        assert_eq!(chunk.accept(40), 40);
        assert_eq!(
            counter.load(Ordering::Acquire),
            0,
            "checked-out accept must clamp at zero"
        );
        drop(chunk);
        assert_eq!(
            counter.load(Ordering::Acquire),
            0,
            "checked-out drop must clamp at zero"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn aborted_upload_credit_drop_reopens_window() {
        let counter = Arc::new(AtomicUsize::new(0));
        let waker = Arc::new(Notify::new());
        let (mut reader, _writer) = test_stream(
            vec![vec![0x33u8; 100]],
            Arc::clone(&counter),
            Arc::clone(&waker),
        );

        let chunk = reader.recv_chunk().await.expect("guarded chunk");
        let notified = waker.notified();
        drop(chunk);
        assert_eq!(
            counter.load(Ordering::Acquire),
            0,
            "an aborted upload must release its credit"
        );
        tokio::time::timeout(Duration::from_millis(10), notified)
            .await
            .expect("aborted upload credit drop must wake the stack");
    }
}
