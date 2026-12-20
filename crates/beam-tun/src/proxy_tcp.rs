//! Lightweight, proxy-oriented IPv4 + IPv6 TCP/IP stack with RFC 7323 Window
//! Scaling, zero-copy `VecDeque::as_slices()` TX segmentation, lossless
//! bounded receive backpressure, zero-window persist, OOO FIN handling, and
//! cumulative ACK coalescing.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use tokio::sync::{Notify, mpsc};
use tracing::warn;

use crate::packet::{
    IP_PROTO_TCP, SackBlock, TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN,
    build_ip_tcp_packet_slices, build_ip_tcp_packet_slices_into, parse_ip, parse_tcp,
    parse_tcp_sack_blocks, parse_tcp_syn_options,
};
use crate::ratelimit::RateLimiter;
use crate::stack::{
    AcceptedTcpStream, FlowWaker, NetStack, RelayBufPool, TcpStackConfig, TunTcpStream,
};
use crate::stats::DropCounters;

const OUR_WSCALE: u8 = 7; // 128x multiplier -> up to ~8 MiB window; capped at max_rcv_buf
const MIN_TCP_BUF: usize = 64 * 1024;
const MAX_TCP_BUF: usize = 8 * 1024 * 1024;
/// Flow count above which mobile high-RAM profiles halve the initial per-flow
/// buffer cap so worst-case native RSS stays bounded.
const ADAPTIVE_BUF_HALVE_FLOW_THRESHOLD: usize = 128;
/// Per-direction auto-tuned ceiling: no single flow direction may grow past
/// 4 MiB, and never past a quarter of the global buffer budget.
const MAX_FLOW_BUF_CAP: usize = 4 * 1024 * 1024;
const MAX_OOO_SEGMENTS: usize = 256;
const STREAM_CHANNEL_CAP: usize = 16;
/// Upper bound on relay -> stack reply bytes queued per flow on mobile profiles
/// (`socket_buffer_bytes <= 128 KiB`). This is charged on top of the two socket buffers.
/// Android queues 192 KiB (3 x 64 KiB chunks) so upstream reads wake Tokio
/// 4x less often than the old 16 KiB chunk / 64 KiB queue; other targets keep
/// the 64 KiB queue (`S2C_STREAM_CHANNEL_CAP` derives the depth either way).
/// Counting the chunk held in `relay_s2c` and the one `relay_pending` chunk
/// in the stack, the Android worst case is 5 chunks (320 KiB) per flow,
/// down from 6 chunks (384 KiB).
#[cfg(target_os = "android")]
pub(crate) const S2C_QUEUE_BYTES_PER_FLOW: usize = 192 * 1024;
#[cfg(not(target_os = "android"))]
pub(crate) const S2C_QUEUE_BYTES_PER_FLOW: usize = 64 * 1024;
/// Upper bound on relay -> stack reply bytes queued per flow on desktop profiles
/// (`socket_buffer_bytes > 128 KiB`), giving 4 pipelined 64 KiB chunks so the
/// upstream reader never stalls in lockstep with the TUN packet engine.
pub(crate) const S2C_DESKTOP_QUEUE_BYTES_PER_FLOW: usize = 256 * 1024;
/// Relay read chunk size. Keep in sync with `engine::S2C_READ_BUF_BYTES`.
#[cfg(target_os = "android")]
pub(crate) const S2C_READ_CHUNK_BYTES: usize = 64 * 1024;
#[cfg(not(target_os = "android"))]
pub(crate) const S2C_READ_CHUNK_BYTES: usize = 64 * 1024;
/// Depth of the per-flow relay -> stack reply queue on mobile profiles.
pub(crate) const S2C_STREAM_CHANNEL_CAP: usize = S2C_QUEUE_BYTES_PER_FLOW / S2C_READ_CHUNK_BYTES;
/// Depth of the per-flow relay -> stack reply queue on desktop profiles.
pub(crate) const S2C_DESKTOP_STREAM_CHANNEL_CAP: usize =
    S2C_DESKTOP_QUEUE_BYTES_PER_FLOW / S2C_READ_CHUNK_BYTES;
const RELAY_COALESCE_BYTES: usize = 64 * 1024;
/// Replacement capacity a small coalesced upload chunk asks from the relay
/// pool, so an interactive write keeps a reusable buffer instead of dropping
/// the coalesce capacity on every poll.
const RELAY_SMALL_BUF_BYTES: usize = 4 * 1024;
/// Floor for releasing coalesce-chunk capacity in `queue_coalesce_chunk`:
/// buffers at or below this stay pooled untouched so small chunks never
/// pay a shrink-and-regrow cycle.
const RELAY_COALESCE_SHRINK_FLOOR_BYTES: usize = 16 * 1024;
/// Upper bound on data segments one flow may emit in a single `poll()`.
const FLOW_TX_SEGMENTS_PER_POLL: usize = 128;
/// Upper bound on data bytes one flow may emit in a single `poll()`.
const FLOW_TX_BYTES_PER_POLL: usize = 256 * 1024;
/// Flows that transferred fewer bytes than this keep Tier-1 (interactive)
/// priority; at or past it a flow is sustained bulk (Tier 2).
const INTERACTIVE_FLOW_BYTE_LIMIT: u64 = 64 * 1024;
/// Idle gap after which `total_bytes_transferred` resets in `poll()`
/// before classification, so resumed sparse bursts return to Tier 1.
const INTERACTIVE_IDLE_DECAY_MS: i64 = 5_000;
/// Tightened Tier-2 per-poll byte budget (one relay chunk) while any
/// Tier-0/Tier-1 flow actually emits in the batch, so bulk bursts cannot
/// delay interactive traffic locally.
const FLOW_TX_BYTES_PER_POLL_TIER2_TIGHT: usize = 64 * 1024;
/// Upper bound on recycled outbound IP/TCP packet buffers held by [`ProxyTcpStack`].
/// Android keeps 128 entries; desktop keeps 1024 entries so multi-flow
/// high-BDP bursts never churn heap allocations.
#[cfg(target_os = "android")]
const TX_BUF_POOL_MAX: usize = 128;
#[cfg(not(target_os = "android"))]
const TX_BUF_POOL_MAX: usize = 1024;
/// Do not retain oversized buffers in `tx_buf_pool`. Must cover a full
/// 8192 B-MTU packet plus `Vec` growth overshoot: `reserve` on a smaller
/// pooled buffer can double its capacity past 8192, and retaining only
/// `<= 8192` would drop exactly those buffers and allocate per packet.
/// The entry cap above bounds retained memory (Android: <= 2 MiB).
const TX_BUF_MAX_RETAIN_CAP: usize = 16384;
const INITIAL_RTO_MS: i64 = 200;
/// RFC 6298 retransmission timeout floor for the local TUN path. 200 ms
/// matches the Linux local-peer `TCP_RTO_MIN`, so a 40 ms delayed ACK can
/// never trigger a spurious retransmit on loopback-class RTTs.
const MIN_RTO_MS: i64 = 200;
/// RFC 6298 estimator ceiling: an RTT-derived RTO never exceeds 3 s, so one
/// long sample cannot inflate the adaptive estimate.
const MAX_ESTIMATED_RTO_MS: i64 = 3_000;
/// Exponential-backoff ceiling, kept separate from the estimator ceiling:
/// repeated RTO expiry doubles `rto_ms` only up to 10 s, so 20 retransmits
/// RST a dead local flow in ~153 s instead of ~12.7 min at a 60 s ceiling.
const MAX_BACKOFF_RTO_MS: i64 = 10_000;
/// Zero-window persist probes keep the older 4 s spacing cap: a peer that
/// holds the window closed must not stretch probe spacing to the 60 s data
/// RTO ceiling.
const MAX_PERSIST_MS: i64 = 4_000;
/// Bounded SACK scoreboard ranges per connection (RFC 6675 style).
const MAX_SACK_RANGES: usize = 16;
/// Segments one SACK-driven fast retransmit may emit per ACK.
const MAX_SACK_RETRANSMIT_SEGMENTS: usize = 4;
/// Sacked segments beyond an unsacked hole that justify SACK fast retransmit.
const SACK_FAST_RETRANSMIT_SEGMENTS: usize = 3;
/// Data retransmit ceiling: 200 ms doubling to the 10 s backoff cap, 20
/// retransmits cover ~153 s of flap or handover without RSTing a live flow.
const MAX_RETRIES: u8 = 20;
/// Zero-window persist probe ceiling: 225 probes at the 4 s cap cover about
/// 15 min, so a peer that answers every probe with `window = 0` cannot pin a
/// TCP slot forever.
const MAX_PERSIST_PROBES: u16 = 225;
const CLOSING_TIMEOUT_MS: i64 = 5_000;
/// Shrink an empty `TcpConn::tx_buf` once it has been idle for this long so
/// long-lived keep-alive/push sockets release burst capacity with zero timers.
const IDLE_TX_BUF_SHRINK_THRESHOLD: usize = 16 * 1024;
const IDLE_BUF_SHRINK_AFTER_MS: i64 = 5_000;
/// Minimum age before a half-open `SynReceived` flow can be evicted under table pressure.
const SOFT_EVICT_SYN_MIN_AGE_MS: i64 = 3_000;
/// Minimum idle duration before a quiescent `Established` flow can be evicted as a last resort.
const SOFT_EVICT_ESTABLISHED_IDLE_MS: i64 = 180_000;

/// At most 2 connection-limit warnings per 10 s window, so a SYN flood cannot
/// flood the journal with identical lines.
static TCP_CONN_LIMIT_LOG: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(2, Duration::from_secs(10)));

/// Counts one connection-limit rejection against `tcp_limit` and warns at most
/// twice per window. Returns `true` when the operator warning was emitted.
fn note_conn_limit(
    drops: Option<&DropCounters>,
    max_connections: usize,
    limiter: &RateLimiter,
) -> bool {
    if let Some(drops) = drops {
        drops.tcp_limit.incr();
    }
    match limiter.allow() {
        Some(suppressed) => {
            warn!(
                max_connections,
                suppressed, "TCP connection limit reached; resetting new flows"
            );
            true
        }
        None => false,
    }
}

/// Well-known mobile push / messaging ports exempt from Tier-3 idle eviction so
/// Google Play Services FCM (`5228..=5230`), WhatsApp/XMPP (`5222`/`5223`), and
/// MQTT (`1883` plain, `8883` TLS) never receive spurious RSTs or enter
/// reconnect backoff.
pub(crate) const fn is_protected_push_port(dst_port: u16) -> bool {
    matches!(dst_port, 5222 | 5223 | 5228 | 5229 | 5230 | 8883 | 1883)
}

/// Default resumable destination ports for seamless mobility: protected
/// push ports plus SSH. Bulk ports (e.g. `443`) stay non-resumable here.
pub fn is_default_resumable_port(port: u16) -> bool {
    port == 22 || is_protected_push_port(port)
}

/// `true` when `port` is a default resumable port or an operator-added
/// extra resumable port from configuration.
pub fn is_resumable_port(port: u16, extra_ports: &[u16]) -> bool {
    is_default_resumable_port(port) || extra_ports.contains(&port)
}
/// Idle floor for protected push ports: 4 hours instead of the profile's
/// 30-minute mobile idle timeout, so a silent WhatsApp/FCM/MQTT socket is
/// never reaped locally while server keepalives and CGNAT mappings live.
const PUSH_IDLE_FLOOR_MS: i64 = 14_400_000;

/// Initial per-direction buffer cap for a new flow: honors the configured
/// `socket_buffer_bytes` (including the mobile high-RAM >128-flow halving)
/// and scales down gracefully to `MIN_TCP_BUF` if earlier saturated flows
/// currently hold most of the global auto-window budget.
fn initial_buf_cap_for_flow(
    config: &TcpStackConfig,
    live_conns: usize,
    remaining_budget: usize,
) -> usize {
    let base_buf = config.socket_buffer_bytes.clamp(MIN_TCP_BUF, MAX_TCP_BUF);
    let configured = if live_conns >= ADAPTIVE_BUF_HALVE_FLOW_THRESHOLD
        && config.max_connections > ADAPTIVE_BUF_HALVE_FLOW_THRESHOLD
        && config.socket_buffer_bytes <= 128 * 1024
    {
        (base_buf / 2).max(MIN_TCP_BUF)
    } else {
        base_buf
    };
    let budget_half = remaining_budget / 2;
    if budget_half >= MIN_TCP_BUF {
        configured.min(budget_half)
    } else {
        configured
    }
}

/// Reserves `delta` bytes against the global auto-window budget. Returns
/// `false` (reserving nothing) when the delta would exceed the budget.
fn reserve_window_budget(reserved: &mut usize, budget: usize, delta: usize) -> bool {
    if delta == 0 {
        return true;
    }
    match reserved.checked_add(delta) {
        Some(total) if total <= budget => {
            *reserved = total;
            true
        }
        _ => false,
    }
}

/// Releases `bytes` of window reservation. Every growth is reserved through
/// [`reserve_window_budget`] and every removal releases the exact
/// `max_snd_buf + max_rcv_buf` sum, so `bytes <= *reserved` must hold; the
/// saturating subtraction keeps release paths panic-free regardless.
fn release_window_budget(reserved: &mut usize, bytes: usize) {
    debug_assert!(
        bytes <= *reserved,
        "window budget release {bytes} exceeds reserved {reserved}"
    );
    *reserved = reserved.saturating_sub(bytes);
}

type FlowKey = (IpAddr, u16, IpAddr, u16);

fn handshake_timeout_ms(config: &TcpStackConfig) -> i64 {
    i64::try_from(config.handshake_timeout_ms)
        .unwrap_or(i64::MAX)
        .max(1)
}

struct DirtyFlowQueue {
    queue: Mutex<VecDeque<FlowKey>>,
    waker: Arc<Notify>,
}

struct FlowDirtyHandle {
    flow: FlowKey,
    queued: AtomicBool,
    dirty: Arc<DirtyFlowQueue>,
}

impl FlowDirtyHandle {
    fn new(flow: FlowKey, dirty: Arc<DirtyFlowQueue>) -> Self {
        Self {
            flow,
            queued: AtomicBool::new(false),
            dirty,
        }
    }

    fn clear_queued(&self) {
        self.queued.store(false, Ordering::SeqCst);
    }
}

impl FlowWaker for FlowDirtyHandle {
    fn wake(&self) {
        if !self.queued.swap(true, Ordering::SeqCst) {
            self.dirty
                .queue
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push_back(self.flow);
        }
        self.dirty.waker.notify_one();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpState {
    SynReceived,
    Established,
    CloseWait,
    FinWait1,
    FinWait2,
    Closing,
    LastAck,
    Closed,
}

impl TcpState {
    /// `true` after the handshake completed, where a fresh pure SYN for the same
    /// 4-tuple means the local peer restarted instead of resending its SYN.
    fn is_synchronized(self) -> bool {
        matches!(
            self,
            TcpState::Established
                | TcpState::CloseWait
                | TcpState::FinWait1
                | TcpState::FinWait2
                | TcpState::Closing
                | TcpState::LastAck
        )
    }
}

/// `true` when sequence number `a` is strictly after `b` in TCP sequence space.
fn seq_after(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

struct TcpConn {
    flow: FlowKey,
    state: TcpState,
    mss: usize,
    peer_wscale: u8,
    our_wscale: u8,
    // Receive state (peer -> proxy)
    /// ISN from the SYN that created this flow, so a late duplicate SYN can be
    /// told apart from a new connection reusing the same 4-tuple.
    rcv_isn: u32,
    rcv_nxt: u32,
    rcv_coalesce: Vec<u8>,
    pending_to_relay: VecDeque<Vec<u8>>,
    pending_to_relay_bytes: usize,
    ooo: BTreeMap<u32, Vec<u8>>,
    ooo_bytes: usize,
    /// Bytes handed to the relay channel whose receive-window credit has not
    /// yet been accepted by the upstream writer. Reading a chunk from the
    /// channel does not release this charge.
    in_flight_relay: Arc<AtomicUsize>,
    max_rcv_buf: usize,
    last_advertised_wnd: u32,
    need_ack: bool,
    peer_fin_received: bool,
    /// Sequence number of an out-of-order FIN waiting for missing preceding data.
    peer_fin_seq: Option<u32>,
    // Send state (proxy -> peer)
    snd_una: u32,
    snd_nxt: u32,
    snd_wnd: u32,
    /// SEG.SEQ of the segment that last updated `snd_wnd` (RFC 793 SND.WL1).
    snd_wl1: u32,
    /// SEG.ACK of the segment that last updated `snd_wnd` (RFC 793 SND.WL2).
    snd_wl2: u32,
    tx_buf: VecDeque<u8>,
    max_snd_buf: usize,
    /// Per-direction cap this flow started with; idle decay returns grown
    /// caps toward this floor and releases the difference to the budget.
    initial_buf_cap: usize,
    /// Right edge (`rcv_nxt + advertised window`) of the latest window
    /// advertisement, so idle receive-cap decay never shrinks it.
    last_advertised_right_edge: u32,
    /// `in_flight_relay` snapshot taken at the last poll of this flow; a
    /// drop since then proves the relay accepted bytes (upload draining).
    last_poll_in_flight_relay: usize,
    /// Total payload bytes this flow has transferred, saturating-added
    /// once when upload bytes are accepted into the relay path and when
    /// `flush_tx` sends download bytes (never on relay drain, which would
    /// double-count). Drives Tier-1/Tier-2 classification; zero allocation.
    total_bytes_transferred: u64,
    fin_sent: bool,
    fin_seq: u32,
    dup_acks: u8,
    /// RFC 6675 recovery point: `snd_nxt` when the latest fast retransmit
    /// fired. Duplicate hole retransmits stay suppressed until the
    /// cumulative ACK passes this sequence or the RTO fires.
    recovery_until_seq: Option<u32>,
    /// RFC 2018 SACK negotiated: the peer offered SACK-Permitted in its SYN
    /// and our SYN-ACK confirmed it, so ACK-carried SACK blocks are parsed.
    sack_enabled: bool,
    /// Bounded SACK scoreboard: non-overlapping half-open ranges within
    /// `[snd_una, snd_nxt)` the peer reported as received, sorted by sequence.
    sack_scoreboard: [Option<(u32, u32)>; MAX_SACK_RANGES],
    /// RFC 6298 smoothed RTT and variation in milliseconds.
    srtt_ms: Option<f64>,
    rttvar_ms: Option<f64>,
    /// End sequence of the one segment being timed (Karn's algorithm).
    rtt_seq: Option<u32>,
    /// Send time of the segment being timed.
    rtt_sent_at_ms: Option<i64>,
    rto_ms: i64,
    rto_deadline_ms: Option<i64>,
    /// Zero-window persist timer when `snd_wnd == 0` and `tx_buf` has unsent bytes.
    persist_ms: i64,
    persist_deadline_ms: Option<i64>,
    /// Zero-window probes sent since `snd_wnd` was last open, capped by
    /// [`MAX_PERSIST_PROBES`]. Kept separate from `retries`.
    persist_probes: u16,
    retries: u8,
    state_deadline_ms: Option<i64>,
    last_activity_ms: i64,
    /// Earliest deadline currently pushed to `ProxyTcpStack::timers` for this flow.
    heap_deadline_ms: Option<i64>,
    /// Deduplication guard while building the per-poll dirty batch.
    in_poll_batch: bool,
    // Async relay channels
    accepted: bool,
    dirty_handle: Option<Arc<FlowDirtyHandle>>,
    to_relay: Option<mpsc::Sender<Vec<u8>>>,
    from_relay: Option<mpsc::Receiver<Vec<u8>>>,
    /// Relay chunk bytes and offset when only part of a chunk fits `tx_buf`.
    relay_pending: Option<(Vec<u8>, usize)>,
    relay_eof: bool,
    aborted: Arc<AtomicBool>,
    /// Set only via the accepted stream handle once resume `OPEN_OK`
    /// succeeds; cleared on Vision fallback/failure. Preserved by
    /// `reset_non_resumable` so the relay can resume after a handover.
    resumable: Arc<AtomicBool>,
    relay_pool: Arc<RelayBufPool>,
}

impl TcpConn {
    /// `true` while the relay marked this flow actively resumable.
    fn is_resumable(&self) -> bool {
        self.resumable.load(Ordering::Acquire)
    }

    /// Interactive-first scheduler tier, computed once per dirty flow per
    /// `poll()`: Tier 0 immediate (push port, control-only state, or a pure
    /// ACK with no unsent payload), Tier 1 interactive (under 64 KiB
    /// transferred), Tier 2 sustained bulk.
    fn scheduler_tier(&self) -> u8 {
        if is_protected_push_port(self.flow.3)
            || !matches!(self.state, TcpState::Established | TcpState::CloseWait)
            || (self.need_ack
                && (self.snd_nxt.wrapping_sub(self.snd_una) as usize) >= self.tx_buf.len())
        {
            return 0;
        }
        if self.total_bytes_transferred < INTERACTIVE_FLOW_BYTE_LIMIT {
            1
        } else {
            2
        }
    }

    fn in_order_rcv_bytes(&self) -> usize {
        self.in_flight_relay
            .load(Ordering::Acquire)
            .saturating_add(self.pending_to_relay_bytes)
            .saturating_add(self.rcv_coalesce.len())
    }

    fn rcv_wnd_bytes(&self) -> u32 {
        let used = self.in_order_rcv_bytes().saturating_add(self.ooo_bytes);
        let avail = self.max_rcv_buf.saturating_sub(used);
        let max_scaled = (u32::from(u16::MAX)) << self.our_wscale;
        u32::try_from(avail).unwrap_or(max_scaled).min(max_scaled)
    }

    /// `true` when eviction would discard bytes that are still queued.
    fn has_buffered_data(&self) -> bool {
        !self.tx_buf.is_empty()
            || !self.pending_to_relay.is_empty()
            || !self.rcv_coalesce.is_empty()
            || !self.ooo.is_empty()
            || self.in_flight_relay.load(Ordering::Acquire) > 0
            || self.from_relay.as_ref().is_some_and(|rx| !rx.is_empty())
            || self.relay_pending.is_some()
    }

    /// Scales an already computed receive window for the wire, so a burst of
    /// segments costs one window computation instead of one per segment.
    fn advertised_window_for(&self, rcv_wnd_bytes: u32) -> u16 {
        let wnd = rcv_wnd_bytes >> self.our_wscale;
        u16::try_from(wnd).unwrap_or(u16::MAX)
    }

    /// Records the window being put on the wire together with its right
    /// edge (`rcv_nxt + window`), the invariant idle decay must preserve.
    fn note_advertised_window(&mut self, advertised_wnd_bytes: u32) {
        self.last_advertised_wnd = advertised_wnd_bytes;
        self.last_advertised_right_edge = self.rcv_nxt.wrapping_add(advertised_wnd_bytes);
    }

    #[allow(clippy::too_many_arguments)]
    fn build_packet_slices_pooled(
        &mut self,
        flags: u8,
        options: &[u8],
        payload_a: &[u8],
        payload_b: &[u8],
        seq: u32,
        rcv_wnd_bytes: u32,
        mut tx_pool: Option<&mut Vec<Vec<u8>>>,
    ) -> Option<Vec<u8>> {
        let wnd_scaled = self.advertised_window_for(rcv_wnd_bytes);
        self.note_advertised_window(u32::from(wnd_scaled) << self.our_wscale);
        let mut pkt = tx_pool
            .as_deref_mut()
            .and_then(Vec::pop)
            .unwrap_or_default();
        if build_ip_tcp_packet_slices_into(
            &mut pkt,
            self.flow.2,
            self.flow.3,
            self.flow.0,
            self.flow.1,
            seq,
            self.rcv_nxt,
            flags,
            wnd_scaled,
            options,
            payload_a,
            payload_b,
        ) {
            Some(pkt)
        } else {
            if let Some(pool) = tx_pool
                && pkt.capacity() > 0
                && pool.len() < TX_BUF_POOL_MAX
                && pkt.capacity() <= TX_BUF_MAX_RETAIN_CAP
            {
                pool.push(pkt);
            }
            None
        }
    }

    fn build_packet_slices(
        &mut self,
        flags: u8,
        options: &[u8],
        payload_a: &[u8],
        payload_b: &[u8],
        seq: u32,
    ) -> Option<Vec<u8>> {
        let rcv_wnd_bytes = self.rcv_wnd_bytes();
        self.build_packet_slices_pooled(
            flags,
            options,
            payload_a,
            payload_b,
            seq,
            rcv_wnd_bytes,
            None,
        )
    }

    /// Emits a TCP segment slicing `tx_buf[offset..offset+len]` directly via
    /// `VecDeque::as_slices()` with zero intermediate payload allocation.
    ///
    /// Returns the number of bytes actually sent (`0` when the range does not
    /// fit in `tx_buf`), so the caller never advances `snd_nxt` past sent bytes.
    #[allow(clippy::too_many_arguments)]
    fn emit_tx_segment(
        &mut self,
        offset: usize,
        len: usize,
        flags: u8,
        seq: u32,
        rcv_wnd_bytes: u32,
        tx_out: &mut Vec<Vec<u8>>,
        mut tx_pool: Option<&mut Vec<Vec<u8>>>,
    ) -> usize {
        if len == 0
            || !offset
                .checked_add(len)
                .is_some_and(|end| end <= self.tx_buf.len())
        {
            return 0;
        }
        let (s1, s2) = self.tx_buf.as_slices();
        let (part_a, part_b) = if offset < s1.len() {
            let a_len = (s1.len() - offset).min(len);
            let a = &s1[offset..offset + a_len];
            let rem = len - a_len;
            let b = if rem > 0 {
                &s2[..rem.min(s2.len())]
            } else {
                &[]
            };
            (a, b)
        } else {
            let s2_off = offset - s1.len();
            let b = &s2[s2_off..(s2_off + len).min(s2.len())];
            (&[][..], b)
        };
        debug_assert_eq!(
            part_a.len() + part_b.len(),
            len,
            "TX segment must resolve exactly len bytes from tx_buf"
        );
        let wnd_scaled = self.advertised_window_for(rcv_wnd_bytes);
        // Field writes (not `note_advertised_window`): `part_a`/`part_b`
        // still borrow `tx_buf` slices below.
        self.last_advertised_wnd = u32::from(wnd_scaled) << self.our_wscale;
        self.last_advertised_right_edge = self.rcv_nxt.wrapping_add(self.last_advertised_wnd);
        let mut pkt = tx_pool
            .as_deref_mut()
            .and_then(Vec::pop)
            .unwrap_or_default();
        if build_ip_tcp_packet_slices_into(
            &mut pkt,
            self.flow.2,
            self.flow.3,
            self.flow.0,
            self.flow.1,
            seq,
            self.rcv_nxt,
            flags,
            wnd_scaled,
            &[],
            part_a,
            part_b,
        ) {
            tx_out.push(pkt);
            return len;
        }
        if let Some(pool) = tx_pool
            && pkt.capacity() > 0
            && pool.len() < TX_BUF_POOL_MAX
            && pkt.capacity() <= TX_BUF_MAX_RETAIN_CAP
        {
            pool.push(pkt);
        }
        0
    }

    fn send_syn_ack(&mut self, now_ms: i64, tx_out: &mut Vec<Vec<u8>>) {
        let mss_bytes = (self.mss as u16).to_be_bytes();
        // Fixed stack buffer: SYN|ACK is the first packet of every flow, so it
        // must not allocate an options `Vec`. Layout is MSS (4 B), optional
        // NOP+Window-Scale (4 B), optional SACK-Permitted padded with NOPs
        // to 4-byte alignment (4 B), per RFC 2018/7323.
        let mut options_buf = [0u8; 12];
        options_buf[..4].copy_from_slice(&[2, 4, mss_bytes[0], mss_bytes[1]]);
        let mut options_len = 4usize;
        if self.our_wscale > 0 {
            options_buf[4..8].copy_from_slice(&[1, 3, 3, self.our_wscale]);
            options_len = 8;
        }
        if self.sack_enabled {
            options_buf[options_len..options_len + 4].copy_from_slice(&[4, 2, 1, 1]);
            options_len += 4;
        }
        let options: &[u8] = &options_buf[..options_len];
        // RFC 7323 §2.2: the Window field in a SYN / SYN+ACK segment MUST NOT be scaled.
        let unscaled_wnd = self.rcv_wnd_bytes().min(u32::from(u16::MAX)) as u16;
        self.note_advertised_window(u32::from(unscaled_wnd));
        if let Some(pkt) = build_ip_tcp_packet_slices(
            self.flow.2,
            self.flow.3,
            self.flow.0,
            self.flow.1,
            self.snd_una,
            self.rcv_nxt,
            TCP_SYN | TCP_ACK,
            unscaled_wnd,
            options,
            &[],
            &[],
        ) {
            tx_out.push(pkt);
        }
        self.snd_nxt = self.snd_una.wrapping_add(1);
        self.rto_deadline_ms = Some(now_ms + self.rto_ms);
    }

    /// RFC 6298 adaptive RTO from the current SRTT/RTTVAR estimate, or the
    /// initial RTO before the first measurement.
    fn computed_rto_ms(&self) -> i64 {
        match (self.srtt_ms, self.rttvar_ms) {
            (Some(srtt), Some(rttvar)) => {
                let candidate = srtt + (4.0 * rttvar).max(1.0);
                candidate
                    .clamp(MIN_RTO_MS as f64, MAX_ESTIMATED_RTO_MS as f64)
                    .round() as i64
            }
            _ => INITIAL_RTO_MS,
        }
    }

    /// Folds one RTT sample into SRTT/RTTVAR per RFC 6298 (alpha 1/8,
    /// beta 1/4) and refreshes `rto_ms` from the new estimate.
    fn note_rtt_sample(&mut self, sample_ms: i64) {
        // Outlier rejection: a sample past the estimator ceiling is a
        // stall/handover artifact, not a path RTT; folding it in would
        // pin the estimate at the ceiling for many subsequent samples.
        if !(0..=MAX_ESTIMATED_RTO_MS).contains(&sample_ms) {
            return;
        }
        let r = sample_ms.max(1) as f64;
        match (self.srtt_ms, self.rttvar_ms) {
            (Some(srtt), Some(rttvar)) => {
                let err = r - srtt;
                self.srtt_ms = Some(srtt + err / 8.0);
                self.rttvar_ms = Some(rttvar + (err.abs() - rttvar) / 4.0);
            }
            _ => {
                self.srtt_ms = Some(r);
                self.rttvar_ms = Some(r / 2.0);
            }
        }
        self.rto_ms = self.computed_rto_ms();
    }

    /// Drops the in-flight RTT measurement. Retransmitted segments are never
    /// sampled (Karn's algorithm, RFC 6298 section 5), so every retransmit
    /// path clears the pending sample.
    fn clear_rtt_sample(&mut self) {
        self.rtt_seq = None;
        self.rtt_sent_at_ms = None;
    }

    fn clear_sack_scoreboard(&mut self) {
        self.sack_scoreboard = [None; MAX_SACK_RANGES];
    }

    fn sack_scoreboard_empty(&self) -> bool {
        self.sack_scoreboard.iter().all(Option::is_none)
    }

    /// Drops scoreboard ranges the cumulative ACK has passed and clips the
    /// survivors to the new `snd_una`.
    fn prune_sack_scoreboard(&mut self) {
        for slot in &mut self.sack_scoreboard {
            if let Some((left, right)) = *slot {
                if !seq_after(right, self.snd_una) {
                    *slot = None;
                } else if seq_after(self.snd_una, left) {
                    *slot = Some((self.snd_una, right));
                }
            }
        }
    }

    /// Merges peer-reported SACK blocks into the bounded scoreboard, clipped
    /// to `[snd_una, snd_nxt)`. Returns `true` when the scoreboard changed.
    fn record_sack_blocks(&mut self, blocks: &[SackBlock]) -> bool {
        let before = self.sack_scoreboard;
        // Candidate ranges as offsets from `snd_una` (in-flight data is far
        // below 2^31 bytes, so offset order matches sequence order).
        let mut ranges = [(0u32, 0u32); MAX_SACK_RANGES + 1];
        let mut n = 0usize;
        for slot in self.sack_scoreboard.iter().flatten() {
            ranges[n] = (
                slot.0.wrapping_sub(self.snd_una),
                slot.1.wrapping_sub(self.snd_una),
            );
            n += 1;
        }
        for block in blocks.iter().take(4) {
            let mut left = block.left_edge;
            let mut right = block.right_edge;
            if (right.wrapping_sub(left) as i32) <= 0 {
                continue;
            }
            // Pure DSACK below `snd_una` (duplicate segment already
            // cumulatively ACKed) carries no new information.
            if !seq_after(right, self.snd_una) {
                continue;
            }
            if seq_after(self.snd_una, left) {
                left = self.snd_una;
            }
            if seq_after(right, self.snd_nxt) {
                right = self.snd_nxt;
            }
            if (right.wrapping_sub(left) as i32) <= 0 {
                continue;
            }
            if n >= ranges.len() {
                break;
            }
            ranges[n] = (
                left.wrapping_sub(self.snd_una),
                right.wrapping_sub(self.snd_una),
            );
            n += 1;
        }
        // Insertion sort (n <= 9) by left offset, then merge overlaps.
        for i in 1..n {
            let mut j = i;
            while j > 0 && ranges[j - 1].0 > ranges[j].0 {
                ranges.swap(j - 1, j);
                j -= 1;
            }
        }
        let mut merged_offsets = [(0u32, 0u32); MAX_SACK_RANGES];
        let mut m = 0usize;
        for &(left, right) in ranges.iter().take(n) {
            if m > 0 && left <= merged_offsets[m - 1].1 {
                let prev = merged_offsets[m - 1];
                merged_offsets[m - 1] = (prev.0, prev.1.max(right));
                continue;
            }
            if m >= MAX_SACK_RANGES {
                break;
            }
            merged_offsets[m] = (left, right);
            m += 1;
        }
        let mut merged: [Option<(u32, u32)>; MAX_SACK_RANGES] = [None; MAX_SACK_RANGES];
        for (slot, &(left, right)) in merged.iter_mut().zip(merged_offsets.iter().take(m)) {
            *slot = Some((
                self.snd_una.wrapping_add(left),
                self.snd_una.wrapping_add(right),
            ));
        }
        self.sack_scoreboard = merged;
        self.sack_scoreboard != before
    }

    /// End sequence of sent-but-unacked data bytes (excludes a trailing FIN).
    fn data_in_flight_end(&self) -> u32 {
        let in_flight = self.snd_nxt.wrapping_sub(self.snd_una) as i32;
        if in_flight <= 0 {
            return self.snd_una;
        }
        let mut end_offset = in_flight as usize;
        if self.fin_sent {
            let fin_off = self.fin_seq.wrapping_sub(self.snd_una) as i32;
            if fin_off >= 0 {
                end_offset = end_offset.min(fin_off as usize);
            }
        }
        end_offset = end_offset.min(self.tx_buf.len());
        self.snd_una.wrapping_add(end_offset as u32)
    }

    /// Unsacked holes within the sent data range, in sequence order.
    /// Returns `(holes, count)`; the array is bounded by the scoreboard size.
    fn sack_holes(&self) -> ([(u32, u32); MAX_SACK_RANGES + 1], usize) {
        let mut holes = [(0u32, 0u32); MAX_SACK_RANGES + 1];
        let mut count = 0usize;
        let data_end = self.data_in_flight_end();
        let mut cursor = self.snd_una;
        for slot in self.sack_scoreboard.iter().flatten() {
            let (left, right) = *slot;
            if !seq_after(right, cursor) {
                continue;
            }
            if seq_after(left, cursor) && count < holes.len() {
                holes[count] = (cursor, left);
                count += 1;
            }
            if seq_after(right, cursor) {
                cursor = right;
            }
        }
        if seq_after(data_end, cursor) && count < holes.len() {
            holes[count] = (cursor, data_end);
            count += 1;
        }
        (holes, count)
    }

    /// Whole MSS-sized segments the peer sacked beyond the first hole.
    fn sacked_segments_beyond_hole(&self) -> usize {
        let (holes, count) = self.sack_holes();
        if count == 0 {
            return 0;
        }
        let hole_start = holes[0].0;
        let mut beyond = 0usize;
        for slot in self.sack_scoreboard.iter().flatten() {
            let (left, right) = *slot;
            if !seq_after(right, hole_start) {
                continue;
            }
            let start = if seq_after(hole_start, left) {
                hole_start
            } else {
                left
            };
            let len = right.wrapping_sub(start) as i32;
            if len > 0 {
                beyond = beyond.saturating_add(len as usize);
            }
        }
        beyond / self.mss.max(1)
    }

    /// Retransmits unsacked holes only (never SACKed ranges), bounded to
    /// `limit` segments. Returns segments emitted.
    fn retransmit_sack_holes(
        &mut self,
        now_ms: i64,
        tx_out: &mut Vec<Vec<u8>>,
        tx_pool: &mut Vec<Vec<u8>>,
        limit: usize,
    ) -> usize {
        let (holes, count) = self.sack_holes();
        let rcv_wnd_bytes = self.rcv_wnd_bytes();
        let mut emitted = 0usize;
        for &(hole_start, hole_end) in holes.iter().take(count) {
            let mut offset = hole_start.wrapping_sub(self.snd_una) as usize;
            let mut remaining = hole_end.wrapping_sub(hole_start) as usize;
            while remaining > 0 && emitted < limit {
                let len = remaining
                    .min(self.mss)
                    .min(self.tx_buf.len().saturating_sub(offset));
                if len == 0 {
                    break;
                }
                let seq = self.snd_una.wrapping_add(offset as u32);
                let sent = self.emit_tx_segment(
                    offset,
                    len,
                    TCP_ACK | TCP_PSH,
                    seq,
                    rcv_wnd_bytes,
                    tx_out,
                    Some(tx_pool),
                );
                if sent == 0 {
                    break;
                }
                emitted += 1;
                offset = offset.saturating_add(sent);
                remaining = remaining.saturating_sub(sent);
            }
            if emitted >= limit {
                break;
            }
        }
        if emitted > 0 {
            // Karn's algorithm: a retransmitted segment must not be sampled.
            self.clear_rtt_sample();
            self.rto_deadline_ms = Some(now_ms.saturating_add(self.rto_ms));
        }
        emitted
    }

    /// `true` when an empty per-flow buffer still exceeds its idle-shrink
    /// threshold. `next_deadline_ms` arms a one-shot deadline at
    /// `last_activity + IDLE_BUF_SHRINK_AFTER_MS` for such buffers; once
    /// shrunk this turns `false`, so no further wakeup is scheduled.
    fn needs_idle_buf_shrink(&self) -> bool {
        (self.tx_buf.is_empty() && self.tx_buf.capacity() > IDLE_TX_BUF_SHRINK_THRESHOLD)
            || (self.rcv_coalesce.is_empty() && self.rcv_coalesce.capacity() > 0)
    }

    /// Releases oversized empty per-flow buffers once the connection has been
    /// quiet past `IDLE_BUF_SHRINK_AFTER_MS`. Runs at most once per burst:
    /// `next_deadline_ms` arms the one-shot deadline while
    /// [`Self::needs_idle_buf_shrink`] holds and stops after the shrink.
    fn shrink_idle_bufs(&mut self, now_ms: i64) {
        if self.needs_idle_buf_shrink()
            && now_ms.saturating_sub(self.last_activity_ms) >= IDLE_BUF_SHRINK_AFTER_MS
        {
            if self.tx_buf.is_empty() && self.tx_buf.capacity() > IDLE_TX_BUF_SHRINK_THRESHOLD {
                self.tx_buf.shrink_to(0);
            }
            if self.rcv_coalesce.is_empty() && self.rcv_coalesce.capacity() > 0 {
                self.rcv_coalesce.shrink_to(0);
            }
        }
        if self.pending_to_relay.is_empty() && self.pending_to_relay.capacity() > 16 {
            self.pending_to_relay.shrink_to(0);
        }
    }

    fn send_rst(&mut self, seq: u32, tx_out: &mut Vec<Vec<u8>>) {
        if let Some(pkt) = build_ip_tcp_packet_slices(
            self.flow.2,
            self.flow.3,
            self.flow.0,
            self.flow.1,
            seq,
            self.rcv_nxt,
            TCP_RST | TCP_ACK,
            0,
            &[],
            &[],
            &[],
        ) {
            tx_out.push(pkt);
        }
        self.state = TcpState::Closed;
        self.to_relay.take();
        self.from_relay.take();
        self.relay_pending = None;
        self.pending_to_relay.clear();
        self.pending_to_relay_bytes = 0;
    }

    fn on_segment(
        &mut self,
        seg: &crate::packet::TcpSegmentView<'_>,
        now_ms: i64,
        tx_out: &mut Vec<Vec<u8>>,
        tx_pool: &mut Vec<Vec<u8>>,
    ) {
        if (seg.flags & TCP_RST) != 0 {
            // RFC 5961: only an RST exactly at rcv_nxt is accepted. An
            // in-window RST at any other sequence gets a challenge ACK and
            // the flow stays open, so a blind spoofed RST cannot kill a live
            // connection. An out-of-window RST is dropped silently. The
            // challenge ACK goes through `need_ack`, so a burst of RSTs in
            // one poll coalesces to a single ACK.
            if seg.seq == self.rcv_nxt {
                self.state = TcpState::Closed;
                self.to_relay.take();
                self.from_relay.take();
                self.relay_pending = None;
                self.pending_to_relay.clear();
                self.pending_to_relay_bytes = 0;
            } else {
                let rel = seg.seq.wrapping_sub(self.rcv_nxt) as i32;
                let wnd = i32::try_from(self.rcv_wnd_bytes()).unwrap_or(i32::MAX);
                if rel > 0 && rel < wnd {
                    self.need_ack = true;
                }
            }
            return;
        }

        // Stamp activity only after the RST branch: a rejected (blind) RST
        // must not refresh the idle clock, or a burst of injected RSTs would
        // keep an idle flow alive past its timeout. An accepted RST closes
        // the flow, so it needs no stamp.
        self.last_activity_ms = now_ms;

        if (seg.flags & TCP_SYN) != 0 && (seg.flags & TCP_ACK) == 0 {
            // A pure SYN repeating the flow's ISN is a duplicate of the
            // original SYN: re-send SYN|ACK. A pure SYN with a different ISN
            // is a new connection attempt and is replaced in `poll` before it
            // can reach here.
            if self.state == TcpState::SynReceived && seg.seq == self.rcv_isn {
                self.send_syn_ack(now_ms, tx_out);
            } else if self.state.is_synchronized() && seg.seq == self.rcv_isn {
                // RFC 5961: a SYN that repeats the ISN of the live connection is
                // a late or reordered duplicate, not a new connection. Challenge
                // it with an ACK and keep the flow instead of resetting it.
                if let Some(pkt) = self.build_packet_slices(TCP_ACK, &[], &[], &[], self.snd_nxt) {
                    tx_out.push(pkt);
                }
            }
            return;
        }

        if (seg.flags & TCP_ACK) != 0 {
            // A retransmitted peer FIN that also ACKs our FIN closes the
            // flow in `process_ack` (Closing|LastAck -> Closed) before the
            // FIN branch below can ACK it, and `poll` drops Closed flows
            // without emitting `need_ack`. Capture that case here and ACK
            // the FIN directly (as FinWait2's consume path does) before
            // returning.
            let ack_closes_peer_fin_retransmit = (seg.flags & TCP_FIN) != 0
                && matches!(self.state, TcpState::Closing | TcpState::LastAck)
                && self.peer_fin_received
                && self.fin_sent
                && seg.ack == self.fin_seq.wrapping_add(1)
                && seg.seq.wrapping_add(seg.payload.len() as u32) == self.rcv_nxt.wrapping_sub(1);
            self.process_ack(
                seg.seq,
                seg.ack,
                seg.window,
                seg.options,
                now_ms,
                tx_out,
                tx_pool,
            );
            if ack_closes_peer_fin_retransmit && self.state == TcpState::Closed {
                if let Some(pkt) = self.build_packet_slices(TCP_ACK, &[], &[], &[], self.snd_nxt) {
                    tx_out.push(pkt);
                }
                self.need_ack = false;
                return;
            }
        }

        if self.state == TcpState::Closed {
            return;
        }

        // A zero-window persist probe uses the peer's send / our receive
        // sequence space: `seq = rcv_nxt - 1` from our side. Answer it once when
        // our window has reopened, even below the ordinary update threshold, so
        // the peer does not stay stalled after a small drain.
        if self.last_advertised_wnd == 0
            && seg.seq == self.rcv_nxt.wrapping_sub(1)
            && seg.payload.is_empty()
            && self.rcv_wnd_bytes() > 0
        {
            self.need_ack = true;
        }

        let mut emit_dup_ack = false;
        if !seg.payload.is_empty() {
            if matches!(
                self.state,
                TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2
            ) {
                if self.process_data(seg.seq, seg.payload) {
                    emit_dup_ack = true;
                } else {
                    self.need_ack = true;
                }
            } else if matches!(self.state, TcpState::CloseWait | TcpState::LastAck) {
                // Peer already sent FIN; emit a cumulative ACK for duplicate or
                // retransmitted bytes to avoid peer retransmit storms.
                self.need_ack = true;
            }
        }

        // Handle in-order or out-of-order FIN.
        if (seg.flags & TCP_FIN) != 0 {
            if matches!(
                self.state,
                TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2
            ) {
                let fin_seq = seg.seq.wrapping_add(seg.payload.len() as u32);
                if fin_seq == self.rcv_nxt {
                    self.consume_peer_fin(now_ms, tx_out);
                } else if (fin_seq.wrapping_sub(self.rcv_nxt) as i32) > 0 {
                    // Record OOO FIN so it triggers once preceding data arrives.
                    self.peer_fin_seq = Some(fin_seq);
                    emit_dup_ack = true;
                }
            } else if matches!(
                self.state,
                TcpState::CloseWait | TcpState::LastAck | TcpState::Closing
            ) {
                // A retransmitted peer FIN in Closing still needs its ACK;
                // our own FIN retransmit (RTO arm) covers the lost-FIN case.
                self.need_ack = true;
            }
        }

        // Check if `drain_ooo()` advanced `rcv_nxt` up to a recorded OOO FIN.
        if let Some(fin_seq) = self.peer_fin_seq
            && fin_seq == self.rcv_nxt
            && !self.peer_fin_received
        {
            self.peer_fin_seq = None;
            self.consume_peer_fin(now_ms, tx_out);
        }

        if emit_dup_ack && self.state != TcpState::Closed {
            // RFC 5681: emit an immediate duplicate ACK for every out-of-order
            // segment/FIN so the local OS triggers Fast Retransmit in 0 ms.
            if let Some(pkt) = self.build_packet_slices(TCP_ACK, &[], &[], &[], self.snd_nxt) {
                tx_out.push(pkt);
            }
            self.need_ack = false;
        }
    }

    fn consume_peer_fin(&mut self, now_ms: i64, tx_out: &mut Vec<Vec<u8>>) {
        self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
        self.need_ack = true;
        self.peer_fin_received = true;
        self.flush_rcv_to_relay();
        match self.state {
            TcpState::Established => {
                self.state = TcpState::CloseWait;
            }
            TcpState::FinWait1 => {
                self.state = TcpState::Closing;
                self.state_deadline_ms = Some(now_ms + CLOSING_TIMEOUT_MS);
            }
            TcpState::FinWait2 => {
                if let Some(pkt) = self.build_packet_slices(TCP_ACK, &[], &[], &[], self.snd_nxt) {
                    tx_out.push(pkt);
                }
                self.need_ack = false;
                self.state = TcpState::Closed;
            }
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn process_ack(
        &mut self,
        seg_seq: u32,
        ack: u32,
        raw_window: u16,
        options: &[u8],
        now_ms: i64,
        tx_out: &mut Vec<Vec<u8>>,
        tx_pool: &mut Vec<Vec<u8>>,
    ) {
        // An ACK beyond snd_nxt acknowledges data never sent: skip the window
        // update entirely so it cannot poison SND.WL2 and wedge the flow at
        // window 0 (the advance guard below already rejects it for data).
        let ack_beyond_snd_nxt = (ack.wrapping_sub(self.snd_nxt) as i32) > 0;
        // RFC 793 §3.9 SND.WL1 / SND.WL2: only a segment newer than the one that
        // last updated the window may change `snd_wnd`, so a reordered stale ACK
        // cannot rewind the send window or re-arm the persist timer.
        if !ack_beyond_snd_nxt
            && (seq_after(seg_seq, self.snd_wl1)
                || (seg_seq == self.snd_wl1 && !seq_after(self.snd_wl2, ack)))
        {
            self.snd_wnd = u32::from(raw_window) << self.peer_wscale;
            self.snd_wl1 = seg_seq;
            self.snd_wl2 = ack;
            if self.snd_wnd > 0 {
                self.persist_deadline_ms = None;
                self.persist_ms = INITIAL_RTO_MS;
                self.persist_probes = 0;
            }
        }

        if self.state == TcpState::SynReceived {
            if ack == self.snd_nxt {
                self.snd_una = ack;
                self.state = TcpState::Established;
                self.state_deadline_ms = None;
                self.rto_deadline_ms = None;
                self.rto_ms = INITIAL_RTO_MS;
                self.retries = 0;
                self.clear_rtt_sample();
                self.clear_sack_scoreboard();
                self.recovery_until_seq = None;
            }
            return;
        }

        let advance = ack.wrapping_sub(self.snd_una) as i32;
        let in_flight = self.snd_nxt.wrapping_sub(self.snd_una) as i32;
        // Recovery was entered by an earlier fast/RTO retransmit whose
        // segment has not been cumulatively ACKed yet. An advancing ACK
        // in this state means that retransmit landed and the cumulative
        // ACK now stops at the next hole; no further dup ACKs will arrive
        // for it (nothing new is in flight), so the trigger below may
        // retransmit that hole at once instead of waiting out the epoch.
        let recovery_was_active = self
            .recovery_until_seq
            .is_some_and(|end| seq_after(end, self.snd_una));
        let mut ack_advanced = false;

        if advance > 0 && advance <= in_flight {
            ack_advanced = true;
            // Captured before `note_rtt_sample` refreshes `rto_ms` from the
            // estimator, so a partial ACK can keep the backed-off value.
            let rto_before_ack = self.rto_ms;
            // RFC 6298 measurement: the timed segment counts only once the
            // cumulative ACK reaches its end sequence. Retransmitted
            // segments never reach this branch with a live sample because
            // every retransmit path clears it (Karn's algorithm).
            if let (Some(rtt_seq), Some(sent_at)) = (self.rtt_seq, self.rtt_sent_at_ms)
                && !seq_after(rtt_seq, ack)
            {
                self.clear_rtt_sample();
                self.note_rtt_sample(now_ms.saturating_sub(sent_at));
            }
            let mut acked = advance as usize;
            let data_acked = acked.min(self.tx_buf.len());
            self.tx_buf.drain(..data_acked);
            acked -= data_acked;

            self.snd_una = ack;
            self.dup_acks = 0;
            // Backoff reset rule: only an ACK that acknowledges every
            // in-flight byte (`snd_una == snd_nxt`) discards exponential
            // backoff. A partial ACK keeps the backed-off RTO (never below
            // the fresh estimate), so a peer that ACKs one segment per RTO
            // cannot keep the timer pinned at the floor while loss persists.
            let computed_rto = self.computed_rto_ms();
            if self.snd_una == self.snd_nxt {
                self.rto_ms = computed_rto;
                self.retries = 0;
            } else {
                self.rto_ms = rto_before_ack.max(computed_rto);
            }
            self.prune_sack_scoreboard();
            // Leaving the RFC 6675 recovery epoch: the cumulative ACK has
            // reached the recovery point recorded at fast retransmit time.
            if let Some(recovery_end) = self.recovery_until_seq
                && !seq_after(recovery_end, self.snd_una)
            {
                self.recovery_until_seq = None;
            }

            if self.snd_una == self.snd_nxt {
                self.rto_deadline_ms = None;
            } else {
                self.rto_deadline_ms = Some(now_ms.saturating_add(self.rto_ms));
            }

            if self.fin_sent && acked > 0 && ack == self.fin_seq.wrapping_add(1) {
                match self.state {
                    TcpState::FinWait1 => {
                        self.state = TcpState::FinWait2;
                        self.state_deadline_ms = Some(now_ms + CLOSING_TIMEOUT_MS);
                    }
                    TcpState::Closing | TcpState::LastAck => {
                        self.state = TcpState::Closed;
                    }
                    _ => {}
                }
            }
        } else if advance == 0 && in_flight > 0 && !self.tx_buf.is_empty() {
            self.dup_acks = self.dup_acks.saturating_add(1);
        }

        // RFC 2018: fold any SACK blocks into the scoreboard. A segment may
        // advance `snd_una` and carry SACK blocks past a hole in one ACK.
        let mut sack_changed = false;
        if self.sack_enabled && (ack.wrapping_sub(self.snd_nxt) as i32) <= 0 {
            let (blocks, count) = parse_tcp_sack_blocks(options);
            if count > 0 {
                self.prune_sack_scoreboard();
                sack_changed = self.record_sack_blocks(&blocks[..count]);
            }
        }

        let sack_trigger = self.sack_enabled
            && sack_changed
            && self.sacked_segments_beyond_hole() >= SACK_FAST_RETRANSMIT_SEGMENTS;
        // RFC 6675 recovery gate: inside a recovery epoch (until the
        // cumulative ACK passes `recovery_until_seq` or the RTO fires) a
        // trigger must not re-emit holes already retransmitted by this
        // epoch, however the peer toggles its SACK blocks per ACK. The
        // one exception is ACK progress itself: when the cumulative ACK
        // advances past the retransmitted segment, it stops at the next
        // hole, whose retransmit cannot be dup-ACK/SACK triggered (the
        // surviving SACK block is unchanged and no new segments arrive),
        // so progress re-arms the trigger for that next hole only: one
        // segment per advancing ACK, never a burst over every current
        // hole (the scoreboard carries no already-retransmitted
        // marking, so a wider emission would re-send holes this epoch
        // already resent). Each emission re-enters recovery below, so
        // the chain stays driven by advancing ACKs and the RTO.
        let recovery_active = self
            .recovery_until_seq
            .is_some_and(|end| seq_after(end, self.snd_una));
        let recovery_progress = recovery_was_active && ack_advanced;
        if recovery_progress || (!recovery_active && (self.dup_acks >= 3 || sack_trigger)) {
            let mut emitted = 0usize;
            if self.sack_enabled && !self.sack_scoreboard_empty() {
                // Hole(s) only; already-SACKed ranges stay unsent. An
                // ACK-progress trigger emits only the next hole's first
                // segment; a fresh dup-ACK/SACK trigger may emit up to
                // MAX_SACK_RETRANSMIT_SEGMENTS over all current holes.
                let limit = if recovery_progress {
                    1
                } else {
                    MAX_SACK_RETRANSMIT_SEGMENTS
                };
                emitted = self.retransmit_sack_holes(now_ms, tx_out, tx_pool, limit);
            }
            // The fallback may only retransmit bytes already in flight:
            // when the ACK advanced snd_una all the way to snd_nxt,
            // tx_buf holds unsent new data, and emitting its head here
            // would duplicate flush_tx's new-data segment (which this
            // does not advance past) while bypassing the send window.
            // The same clamp applies to a partial final segment: the
            // length is bounded by the in-flight remainder, never by
            // tx_buf alone, or never-sent tail bytes ride along.
            let in_flight_bytes = self.snd_nxt.wrapping_sub(self.snd_una) as i32;
            if emitted == 0
                && in_flight_bytes > 0
                && (self.dup_acks >= 3 || recovery_progress)
                && !self.tx_buf.is_empty()
            {
                let len = self
                    .tx_buf
                    .len()
                    .min(self.mss)
                    .min(in_flight_bytes as usize);
                let rcv_wnd_bytes = self.rcv_wnd_bytes();
                let sent = self.emit_tx_segment(
                    0,
                    len,
                    TCP_ACK | TCP_PSH,
                    self.snd_una,
                    rcv_wnd_bytes,
                    tx_out,
                    Some(tx_pool),
                );
                if sent > 0 {
                    emitted = 1;
                    self.clear_rtt_sample();
                    self.rto_deadline_ms = Some(now_ms.saturating_add(self.rto_ms));
                }
            }
            if emitted > 0 {
                // Enter recovery and restart duplicate counting, so a lost
                // retransmit (or a second loss) needs three fresh dup ACKs
                // plus RTO expiry of this epoch before it fires again.
                self.recovery_until_seq = Some(self.snd_nxt);
                self.dup_acks = 0;
            }
        }
    }

    /// Returns `true` if the segment arrived ahead of `rcv_nxt` (out-of-order).
    fn process_data(&mut self, seq: u32, payload: &[u8]) -> bool {
        let rel = seq.wrapping_sub(self.rcv_nxt) as i32;
        if rel <= 0 {
            // Use `wrapping_sub` (not `-rel`) to avoid overflow on `rel == i32::MIN`.
            let skip = self.rcv_nxt.wrapping_sub(seq) as usize;
            if skip >= payload.len() {
                return false;
            }
            let avail = self.rcv_wnd_bytes() as usize;
            if avail == 0 {
                // Receive buffer is full; do not advance `rcv_nxt` or grow buffers.
                return false;
            }
            let fresh = &payload[skip..];
            let accept = fresh.len().min(avail);
            self.rcv_coalesce.extend_from_slice(&fresh[..accept]);
            self.rcv_nxt = self.rcv_nxt.wrapping_add(accept as u32);
            if self.rcv_coalesce.len() >= RELAY_COALESCE_BYTES {
                self.queue_coalesce_chunk();
            }
            if accept < fresh.len() {
                // Beyond-window tail: re-queue at the new rcv_nxt (parity with
                // drain_ooo) instead of discarding fresh bytes, but only
                // while the strict bound still holds. Unlike drain_ooo's
                // re-queue, these bytes were not counted yet, so the tail
                // may grow `ooo_bytes` past the window edge (accept filled
                // it). When the advertised window was capped by scaling
                // rather than by the buffer, true headroom remains and the
                // tail fits; otherwise drop it and let the peer retransmit.
                // A full map with no entry at this key also drops the tail.
                let rest = &fresh[accept..];
                let existing = self.ooo.get(&self.rcv_nxt).map_or(0, Vec::len);
                let delta = rest.len().saturating_sub(existing);
                let total_after = self
                    .in_order_rcv_bytes()
                    .saturating_add(self.ooo_bytes)
                    .saturating_add(delta);
                if total_after <= self.max_rcv_buf
                    && (self.ooo.len() < MAX_OOO_SEGMENTS || self.ooo.contains_key(&self.rcv_nxt))
                {
                    let entry = self.ooo.entry(self.rcv_nxt).or_default();
                    if rest.len() > entry.len() {
                        self.ooo_bytes = self.ooo_bytes.saturating_add(delta);
                        *entry = rest.to_vec();
                    }
                }
            }
            self.drain_ooo();
            false
        } else {
            let existing = self.ooo.get(&seq).map_or(0, Vec::len);
            let delta = payload.len().saturating_sub(existing);
            // `rcv_wnd_bytes()` already subtracts `ooo_bytes`, so bounding the
            // *growth* by it keeps `in_order + ooo_bytes <= max_rcv_buf` exactly,
            // without counting the queued bytes twice.
            if self.ooo.len() < MAX_OOO_SEGMENTS && delta <= self.rcv_wnd_bytes() as usize {
                let entry = self.ooo.entry(seq).or_default();
                if payload.len() > entry.len() {
                    self.ooo_bytes = self.ooo_bytes.saturating_add(delta);
                    *entry = payload.to_vec();
                }
            }
            true
        }
    }

    fn drain_ooo(&mut self) {
        // A queued segment `k` is ready iff `(k.wrapping_sub(rcv_nxt) as i32) <= 0`,
        // i.e. `k` lies in the wrapping half-space `[rcv_nxt - 2^31, rcv_nxt]`.
        // Splitting that interval at `u32::MAX` gives at most two numeric ranges
        // in `BTreeMap`, so we always pop the oldest ready segment in wrapping
        // sequence order in O(log n).
        while let Some(seq) = self.next_ready_ooo_seq() {
            // The key was just found in the same map, so the removal cannot
            // miss; `break` keeps the loop terminating regardless.
            let Some(seg) = self.ooo.remove(&seq) else {
                break;
            };
            self.ooo_bytes = self.ooo_bytes.saturating_sub(seg.len());
            let skip = self.rcv_nxt.wrapping_sub(seq) as usize;
            if skip >= seg.len() {
                // Fully stale: every byte is already delivered, so drop it.
                continue;
            }
            let avail = self.rcv_wnd_bytes() as usize;
            if avail == 0 {
                // Receive window is full: keep the bytes queued so a window
                // update delivers them instead of waiting for a retransmit.
                self.ooo_bytes = self.ooo_bytes.saturating_add(seg.len());
                self.ooo.insert(seq, seg);
                break;
            }
            let fresh_len = seg.len() - skip;
            let accept = fresh_len.min(avail);
            if accept > 0 {
                self.rcv_coalesce
                    .extend_from_slice(&seg[skip..skip + accept]);
                self.rcv_nxt = self.rcv_nxt.wrapping_add(accept as u32);
                if self.rcv_coalesce.len() >= RELAY_COALESCE_BYTES {
                    self.queue_coalesce_chunk();
                }
            }
            if accept < fresh_len {
                // Only part of the segment fit: re-queue the remainder at the
                // new `rcv_nxt` instead of discarding fresh bytes. A segment
                // already queued at that key is kept unless the remainder is
                // longer, so `ooo_bytes` stays the exact map footprint.
                let rest = seg[skip + accept..].to_vec();
                let entry = self.ooo.entry(self.rcv_nxt).or_default();
                if rest.len() > entry.len() {
                    self.ooo_bytes = self.ooo_bytes.saturating_add(rest.len() - entry.len());
                    *entry = rest;
                }
                break;
            }
        }
    }

    fn next_ready_ooo_seq(&self) -> Option<u32> {
        let lo = self.rcv_nxt.wrapping_sub(0x8000_0000);
        if lo <= self.rcv_nxt {
            self.ooo.range(lo..=self.rcv_nxt).next().map(|(&k, _)| k)
        } else {
            self.ooo
                .range(lo..=u32::MAX)
                .next()
                .or_else(|| self.ooo.range(0..=self.rcv_nxt).next())
                .map(|(&k, _)| k)
        }
    }

    fn queue_coalesce_chunk(&mut self) {
        if self.rcv_coalesce.is_empty() {
            return;
        }
        // Both branches take their replacement from the shared relay pool, so a
        // small interactive chunk keeps a reusable buffer instead of dropping
        // the coalesce capacity on every poll. The small branch only reuses
        // pooled buffers at most twice the small class: a pooled 64 KiB bulk
        // buffer left in the pool serves the next bulk chunk instead of
        // pinning 64 KiB per flow as a small replacement (C-12).
        let (min_cap, pooled) = if self.rcv_coalesce.len() >= RELAY_COALESCE_BYTES {
            (
                RELAY_COALESCE_BYTES,
                self.relay_pool.take_at_least(RELAY_COALESCE_BYTES),
            )
        } else {
            (
                RELAY_SMALL_BUF_BYTES,
                self.relay_pool.take_at_least_bounded(
                    RELAY_SMALL_BUF_BYTES,
                    RELAY_SMALL_BUF_BYTES.saturating_mul(2),
                ),
            )
        };
        let next_buf = pooled.unwrap_or_else(|| Vec::with_capacity(min_cap));
        let mut chunk = std::mem::replace(&mut self.rcv_coalesce, next_buf);
        // A stalled chunk sits in `pending_to_relay` until the relay drains,
        // so release burst capacity far above the bytes it carries — but
        // only above the 16 KiB floor: a pooled 4 KiB small-chunk buffer
        // would otherwise shrink-and-regrow on every small chunk.
        if chunk.capacity() > RELAY_COALESCE_SHRINK_FLOOR_BYTES
            && chunk.capacity() > chunk.len().saturating_mul(2)
        {
            chunk.shrink_to_fit();
        }
        self.pending_to_relay_bytes = self.pending_to_relay_bytes.saturating_add(chunk.len());
        self.pending_to_relay.push_back(chunk);
    }

    /// Losslessly delivers queued in-order receive chunks to the upstream relay
    /// channel. Clears pending buffers immediately if `to_relay` is closed.
    fn flush_rcv_to_relay(&mut self) {
        self.queue_coalesce_chunk();
        let mut closed = self.to_relay.is_none();
        if let Some(tx) = self.to_relay.as_ref() {
            while let Some(front) = self.pending_to_relay.front() {
                let len = front.len();
                match tx.try_reserve() {
                    Ok(permit) => {
                        if let Some(chunk) = self.pending_to_relay.pop_front() {
                            self.pending_to_relay_bytes =
                                self.pending_to_relay_bytes.saturating_sub(len);
                            self.in_flight_relay.fetch_add(len, Ordering::AcqRel);
                            self.total_bytes_transferred =
                                self.total_bytes_transferred.saturating_add(len as u64);
                            permit.send(chunk);
                        }
                    }
                    Err(mpsc::error::TrySendError::Full(())) => break,
                    Err(mpsc::error::TrySendError::Closed(())) => {
                        closed = true;
                        break;
                    }
                }
            }
        }
        if closed {
            self.pending_to_relay.clear();
            self.pending_to_relay_bytes = 0;
            self.to_relay.take();
        }
        if self.peer_fin_received && self.pending_to_relay.is_empty() {
            self.to_relay.take();
        }
    }

    fn drain_from_relay(&mut self, now_ms: i64, pool: &RelayBufPool) {
        let Some(rx) = self.from_relay.as_mut() else {
            return;
        };
        while self.tx_buf.len() < self.max_snd_buf {
            if let Some((chunk, offset)) = self.relay_pending.take() {
                let room = self.max_snd_buf.saturating_sub(self.tx_buf.len());
                let take = chunk.len().saturating_sub(offset).min(room);
                self.tx_buf
                    .extend(&chunk[offset..offset.saturating_add(take)]);
                let next = offset.saturating_add(take);
                if next < chunk.len() {
                    self.relay_pending = Some((chunk, next));
                    break;
                }
                pool.put(chunk);
                continue;
            }

            match rx.try_recv() {
                Ok(chunk) => {
                    self.last_activity_ms = now_ms;
                    let room = self.max_snd_buf.saturating_sub(self.tx_buf.len());
                    if chunk.len() > room {
                        self.relay_pending = Some((chunk, 0));
                        continue;
                    }
                    // `tx_buf` is a `VecDeque`, so this is the bulk slice form
                    // (`extend_from_slice` exists only on `Vec`).
                    self.tx_buf.extend(chunk.as_slice());
                    // Recycle the relay buffer so steady-state downloads stop
                    // allocating one chunk allocation per read (#168).
                    pool.put(chunk);
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    self.from_relay.take();
                    self.relay_eof = true;
                    break;
                }
            }
        }
    }

    fn flush_tx(
        &mut self,
        now_ms: i64,
        tx_out: &mut Vec<Vec<u8>>,
        tx_pool: &mut Vec<Vec<u8>>,
        byte_budget: usize,
    ) {
        if !matches!(self.state, TcpState::Established | TcpState::CloseWait) {
            return;
        }

        // One window computation per burst: every segment in this loop
        // advertises the same receive window.
        let rcv_wnd_bytes = self.rcv_wnd_bytes();
        let mut sent_segments = 0usize;
        let mut sent_bytes = 0usize;
        let mut capped = false;
        loop {
            // Bound what one flow may emit per poll: a full window must leave
            // room for TUN reads, ACKs of inbound data, and other flows instead
            // of draining the whole `tx_buf` in a single pass.
            if sent_segments >= FLOW_TX_SEGMENTS_PER_POLL || sent_bytes >= byte_budget {
                capped = true;
                break;
            }
            let in_flight = self.snd_nxt.wrapping_sub(self.snd_una) as usize;
            if in_flight >= self.tx_buf.len() {
                break;
            }
            let wnd_avail = (self.snd_wnd as usize).saturating_sub(in_flight);
            if wnd_avail == 0 {
                // Zero-window persist: if nothing is in flight but data is queued,
                // arm persist timer to probe for window updates.
                if in_flight == 0 && self.persist_deadline_ms.is_none() {
                    self.persist_deadline_ms = Some(now_ms + self.persist_ms);
                }
                break;
            }
            self.persist_deadline_ms = None;
            let unsent = self.tx_buf.len() - in_flight;
            let seg_len = unsent.min(wnd_avail).min(self.mss);
            if seg_len == 0 {
                break;
            }
            let flags = if in_flight + seg_len >= self.tx_buf.len() {
                TCP_ACK | TCP_PSH
            } else {
                TCP_ACK
            };
            let seq = self.snd_nxt;
            let sent = self.emit_tx_segment(
                in_flight,
                seg_len,
                flags,
                seq,
                rcv_wnd_bytes,
                tx_out,
                Some(tx_pool),
            );
            if sent == 0 {
                break;
            }
            sent_segments += 1;
            sent_bytes = sent_bytes.saturating_add(sent);
            // Arm the single RFC 6298 measurement on the first new segment
            // sent while none is in flight; later segments in this burst
            // share it (the ACK reaching this end sequence samples it).
            if self.rtt_seq.is_none() {
                self.rtt_seq = Some(seq.wrapping_add(sent as u32));
                self.rtt_sent_at_ms = Some(now_ms);
            }
            self.snd_nxt = self.snd_nxt.wrapping_add(sent as u32);
            self.need_ack = false;
            if self.rto_deadline_ms.is_none() {
                self.rto_deadline_ms = Some(now_ms + self.rto_ms);
            }
        }
        self.total_bytes_transferred = self
            .total_bytes_transferred
            .saturating_add(sent_bytes as u64);
        if capped {
            // Data is still queued: wake the engine so the next poll continues
            // instead of waiting for an ACK or the RTO timer.
            if let Some(handle) = self.dirty_handle.as_ref() {
                handle.wake();
            }
        }

        if self.relay_eof
            && !self.fin_sent
            && (self.snd_nxt.wrapping_sub(self.snd_una) as usize) >= self.tx_buf.len()
        {
            let seq = self.snd_nxt;
            if let Some(pkt) = self.build_packet_slices_pooled(
                TCP_FIN | TCP_ACK,
                &[],
                &[],
                &[],
                seq,
                rcv_wnd_bytes,
                Some(tx_pool),
            ) {
                tx_out.push(pkt);
            }
            self.fin_sent = true;
            self.fin_seq = seq;
            self.snd_nxt = self.snd_nxt.wrapping_add(1);
            self.need_ack = false;
            self.rto_deadline_ms = Some(now_ms + self.rto_ms);
            // Do NOT arm `CLOSING_TIMEOUT_MS` while `tx_buf` still has unacked
            // bytes (`rto_deadline_ms` bounds unacked data). Arm it only on
            // `LastAck` or once `FinWait1 -> FinWait2`.
            self.state = match self.state {
                TcpState::Established => TcpState::FinWait1,
                TcpState::CloseWait => {
                    if self.tx_buf.is_empty() {
                        self.state_deadline_ms = Some(now_ms + CLOSING_TIMEOUT_MS);
                    }
                    TcpState::LastAck
                }
                other => other,
            };
        }
    }

    /// Idle timeout for this flow: protected push ports keep a 4-hour floor
    /// so Doze-silent push sockets are not reaped at the profile timeout.
    fn effective_idle_timeout_ms(&self, idle_timeout_ms: i64) -> i64 {
        if is_protected_push_port(self.flow.3) {
            idle_timeout_ms.max(PUSH_IDLE_FLOOR_MS)
        } else {
            idle_timeout_ms
        }
    }

    fn next_deadline_ms(&self, idle_timeout_ms: i64) -> Option<i64> {
        if self.state == TcpState::Closed {
            return None;
        }
        let idle_deadline = matches!(self.state, TcpState::Established | TcpState::CloseWait)
            .then_some(
                self.last_activity_ms
                    .saturating_add(self.effective_idle_timeout_ms(idle_timeout_ms)),
            );
        // One-shot idle-shrink deadline: armed only while an empty buffer
        // exceeds its shrink threshold, so a bursty flow wakes once at the
        // 5 s mark and never periodically afterwards.
        let shrink_deadline = self.needs_idle_buf_shrink().then_some(
            self.last_activity_ms
                .saturating_add(IDLE_BUF_SHRINK_AFTER_MS),
        );
        [
            self.rto_deadline_ms,
            self.persist_deadline_ms,
            self.state_deadline_ms,
            shrink_deadline,
            idle_deadline,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    fn check_timers(
        &mut self,
        now_ms: i64,
        idle_timeout_ms: i64,
        tx_out: &mut Vec<Vec<u8>>,
        tx_pool: &mut Vec<Vec<u8>>,
    ) {
        if let Some(deadline) = self.state_deadline_ms
            && now_ms >= deadline
        {
            self.state = TcpState::Closed;
            self.to_relay.take();
            self.from_relay.take();
            self.relay_pending = None;
            self.pending_to_relay.clear();
            self.pending_to_relay_bytes = 0;
            return;
        }

        // Bound idle `Established` / `CloseWait` connections so abandoned flows
        // cannot leak indefinitely. Push ports use the 4-hour floor instead.
        if matches!(self.state, TcpState::Established | TcpState::CloseWait)
            && now_ms.saturating_sub(self.last_activity_ms)
                >= self.effective_idle_timeout_ms(idle_timeout_ms)
        {
            self.send_rst(self.snd_nxt, tx_out);
            return;
        }

        // Zero-window persist probe. Probes are spaced by at most `MAX_PERSIST_MS`
        // and never touch the data retransmit counter, so a long zero-window
        // stall cannot exhaust the data RTO budget. They stop after
        // `MAX_PERSIST_PROBES` so a peer that keeps answering with `window = 0`
        // cannot pin the socket forever.
        if let Some(persist_at) = self.persist_deadline_ms
            && now_ms >= persist_at
        {
            if self.persist_probes >= MAX_PERSIST_PROBES {
                self.send_rst(self.snd_nxt, tx_out);
                return;
            }
            self.persist_probes += 1;
            self.persist_ms = (self.persist_ms * 2).min(MAX_PERSIST_MS);
            self.persist_deadline_ms = Some(now_ms + self.persist_ms);
            // Send a zero-window probe ACK (`seq = snd_una - 1`) to elicit a
            // window update from the peer without advancing `snd_nxt`.
            let probe_seq = self.snd_una.wrapping_sub(1);
            if let Some(pkt) = self.build_packet_slices(TCP_ACK, &[], &[], &[], probe_seq) {
                tx_out.push(pkt);
            }
        }

        if let Some(rto_at) = self.rto_deadline_ms
            && now_ms >= rto_at
        {
            if self.retries >= MAX_RETRIES {
                self.send_rst(self.snd_nxt, tx_out);
                return;
            }
            self.retries += 1;
            // Exponential backoff toward the 10 s backoff ceiling (the 3 s
            // estimator ceiling does not apply here). The peer may have
            // reneged on SACK (RFC 6675), so the scoreboard and the
            // recovery epoch are dropped and the retransmit below starts
            // again from `snd_una`; Karn's algorithm also drops any
            // pending RTT sample.
            self.rto_ms = self
                .rto_ms
                .saturating_mul(2)
                .clamp(MIN_RTO_MS, MAX_BACKOFF_RTO_MS);
            self.clear_sack_scoreboard();
            self.recovery_until_seq = None;
            self.clear_rtt_sample();
            self.rto_deadline_ms = Some(now_ms.saturating_add(self.rto_ms));

            match self.state {
                TcpState::SynReceived => {
                    self.send_syn_ack(now_ms, tx_out);
                }
                TcpState::Established
                | TcpState::CloseWait
                | TcpState::FinWait1
                | TcpState::Closing
                | TcpState::LastAck => {
                    // Same in-flight clamp as the ACK-progress fallback:
                    // never emit never-sent tail bytes as a retransmit.
                    let in_flight_bytes = self.snd_nxt.wrapping_sub(self.snd_una) as i32;
                    if in_flight_bytes > 0 && !self.tx_buf.is_empty() {
                        let len = self
                            .tx_buf
                            .len()
                            .min(self.mss)
                            .min(in_flight_bytes as usize);
                        let rcv_wnd_bytes = self.rcv_wnd_bytes();
                        let sent = self.emit_tx_segment(
                            0,
                            len,
                            TCP_ACK | TCP_PSH,
                            self.snd_una,
                            rcv_wnd_bytes,
                            tx_out,
                            Some(tx_pool),
                        );
                        if sent > 0 {
                            // Enter recovery like a fast retransmit: if this
                            // segment lands, the ACK progress that follows
                            // retransmits the next hole at once (see
                            // `process_ack`) instead of paying another
                            // backed-off RTO per hole.
                            self.recovery_until_seq = Some(self.snd_nxt);
                        }
                    } else if self.fin_sent
                        && self.snd_una == self.fin_seq
                        && let Some(pkt) =
                            self.build_packet_slices(TCP_FIN | TCP_ACK, &[], &[], &[], self.fin_seq)
                    {
                        tx_out.push(pkt);
                    }
                }
                _ => {}
            }
        }
    }
}

/// Custom proxy-oriented [`NetStack`] implementation supporting IPv4 + IPv6,
/// RFC 7323 Window Scaling, zero-copy TX segmentation, and ACK coalescing.
pub struct ProxyTcpStack {
    config: TcpStackConfig,
    /// Global auto-window budget (`max_connections * socket_buffer_bytes * 2`);
    /// summed per-flow `max_snd_buf + max_rcv_buf` reservations never exceed it.
    global_buf_budget: usize,
    /// Sum of live per-flow buffer reservations (`max_snd_buf +
    /// max_rcv_buf` per connection). Every insert reserves, every removal
    /// releases the exact sum, so this returns to zero when all flows close.
    reserved_budget_bytes: usize,
    conns: HashMap<FlowKey, TcpConn>,
    /// Packets emitted while processing segments in `push_ip_tcp` (SYN|ACK,
    /// RST, dup ACKs). Drained into the caller's `tx_out` at the next
    /// `poll`, preserving the emit order of the old queue-then-poll path.
    /// Bounded by the engine's per-iteration receive batch plus direct
    /// callers that push without polling.
    pending_tx: Vec<Vec<u8>>,
    /// `now_ms` of the most recent `poll`; the clock `push_ip_tcp` stamps
    /// segment activity with. The engine polls at the top of every loop
    /// iteration and pushes segments later in that same iteration, so this
    /// is never more than one iteration stale on the production path.
    last_now_ms: i64,
    dirty: Arc<DirtyFlowQueue>,
    timers: BinaryHeap<Reverse<(i64, FlowKey)>>,
    poll_batch: Vec<FlowKey>,
    /// Retained tier-partition scratch for `poll()`: drained empty after
    /// every pass, so capacity is reused with zero allocation after
    /// warm-up and never exceeds the deduplicated batch (`max_connections`).
    poll_scratch_tier0: Vec<FlowKey>,
    poll_scratch_tier1: Vec<FlowKey>,
    poll_scratch_tier2: Vec<FlowKey>,
    relay_pool: Arc<RelayBufPool>,
    tx_buf_pool: Vec<Vec<u8>>,
    drops: Option<Arc<DropCounters>>,
    #[cfg(test)]
    last_poll_count: usize,
    #[cfg(test)]
    last_evict_candidates: usize,
}

impl ProxyTcpStack {
    /// RSTs every non-resumable flow (identical to `reset_all` for them)
    /// and leaves resumable flows untouched: local TCP state stays intact
    /// so the relay can pause, dial `RESUME_REQ` on the new network, and
    /// resume without the app seeing a disconnect. Later resume failure
    /// still aborts cleanly via the stream's `abort()` RST path.
    pub fn reset_non_resumable(&mut self, tx_out: &mut Vec<Vec<u8>>) {
        <Self as NetStack>::reset_non_resumable(self, tx_out);
    }

    /// Creates a new custom proxy TCP stack.
    pub fn new(config: TcpStackConfig) -> Self {
        let global_buf_budget = config.global_buf_budget();
        let scratch_cap = config.max_connections.clamp(1, 256);
        Self {
            config,
            global_buf_budget,
            reserved_budget_bytes: 0,
            conns: HashMap::new(),
            pending_tx: Vec::with_capacity(64),
            last_now_ms: 0,
            dirty: Arc::new(DirtyFlowQueue {
                queue: Mutex::new(VecDeque::with_capacity(64)),
                waker: Arc::new(Notify::new()),
            }),
            timers: BinaryHeap::new(),
            poll_batch: Vec::with_capacity(64),
            poll_scratch_tier0: Vec::with_capacity(scratch_cap),
            poll_scratch_tier1: Vec::with_capacity(scratch_cap),
            poll_scratch_tier2: Vec::with_capacity(scratch_cap),
            relay_pool: RelayBufPool::new(),
            tx_buf_pool: Vec::with_capacity(64),
            drops: None,
            #[cfg(test)]
            last_poll_count: 0,
            #[cfg(test)]
            last_evict_candidates: 0,
        }
    }

    /// Reclaims peak-grown spare capacity no live flow needs: the drained
    /// poll scratch tiers and both spare buffer pools. Safe with live flows
    /// (scratch refills on the next poll; pooled buffers reallocate on
    /// demand), so selective reset can call it too.
    fn reclaim_spare_capacity(&mut self) {
        for scratch in [
            &mut self.poll_scratch_tier0,
            &mut self.poll_scratch_tier1,
            &mut self.poll_scratch_tier2,
        ] {
            scratch.clear();
            scratch.shrink_to_fit();
        }
        self.clear_spare_pools();
        self.tx_buf_pool.shrink_to_fit();
    }

    fn idle_timeout_ms(&self) -> i64 {
        i64::try_from(self.config.idle_timeout_ms)
            .unwrap_or(i64::MAX)
            .max(1)
    }

    fn schedule_conn_timer(
        timers: &mut BinaryHeap<Reverse<(i64, FlowKey)>>,
        flow: FlowKey,
        conn: &mut TcpConn,
        idle_timeout_ms: i64,
    ) {
        if let Some(actual) = conn.next_deadline_ms(idle_timeout_ms) {
            let need_push = match conn.heap_deadline_ms {
                None => true,
                Some(h) => actual < h,
            };
            if need_push {
                conn.heap_deadline_ms = Some(actual);
                timers.push(Reverse((actual, flow)));
            }
        }
    }

    /// Per-direction growth ceiling for one flow: 4 MiB, at most a quarter
    /// of the global budget, and never below the flow's initial cap (tiny
    /// budgets simply disable growth instead of shrinking the start cap).
    fn per_flow_buf_cap(global_buf_budget: usize, initial_buf_cap: usize) -> usize {
        MAX_FLOW_BUF_CAP
            .min(global_buf_budget / 4)
            .max(initial_buf_cap)
    }

    /// Doubles the send cap toward the per-flow ceiling when the global
    /// budget can reserve the full delta; reserves nothing otherwise.
    fn try_grow_snd_buf(
        reserved: &mut usize,
        global_buf_budget: usize,
        conn: &mut TcpConn,
    ) -> bool {
        let desired = conn
            .max_snd_buf
            .saturating_mul(2)
            .min(Self::per_flow_buf_cap(
                global_buf_budget,
                conn.initial_buf_cap,
            ));
        if desired <= conn.max_snd_buf {
            return false;
        }
        let delta = desired - conn.max_snd_buf;
        if !reserve_window_budget(reserved, global_buf_budget, delta) {
            return false;
        }
        conn.max_snd_buf = desired;
        true
    }

    /// Receive-direction twin of [`Self::try_grow_snd_buf`].
    fn try_grow_rcv_buf(
        reserved: &mut usize,
        global_buf_budget: usize,
        conn: &mut TcpConn,
    ) -> bool {
        let desired = conn
            .max_rcv_buf
            .saturating_mul(2)
            .min(Self::per_flow_buf_cap(
                global_buf_budget,
                conn.initial_buf_cap,
            ));
        if desired <= conn.max_rcv_buf {
            return false;
        }
        let delta = desired - conn.max_rcv_buf;
        if !reserve_window_budget(reserved, global_buf_budget, delta) {
            return false;
        }
        conn.max_rcv_buf = desired;
        true
    }

    /// Idle decay (5 s): halves grown caps back toward the initial cap and
    /// releases each delta to the global budget. The send cap decays to at
    /// most the queued-byte floor; the receive cap decays only when the
    /// receive buffer is completely empty and the shrunk right window edge
    /// (`rcv_nxt + new cap`) still reaches the last advertised edge, so an
    /// already-advertised window is never shrunk from under the peer.
    fn decay_idle_window_caps(reserved: &mut usize, conn: &mut TcpConn, now_ms: i64) {
        if now_ms.saturating_sub(conn.last_activity_ms) < IDLE_BUF_SHRINK_AFTER_MS {
            return;
        }
        if conn.max_snd_buf > conn.initial_buf_cap {
            let mut desired = (conn.max_snd_buf / 2).max(conn.initial_buf_cap);
            if desired < conn.tx_buf.len() {
                desired = conn.tx_buf.len().min(conn.max_snd_buf);
            }
            if desired < conn.max_snd_buf {
                let delta = conn.max_snd_buf - desired;
                conn.max_snd_buf = desired;
                release_window_budget(reserved, delta);
            }
        }
        let rcv_empty = conn.in_order_rcv_bytes() == 0 && conn.ooo_bytes == 0;
        if rcv_empty && conn.max_rcv_buf > conn.initial_buf_cap {
            let desired = (conn.max_rcv_buf / 2).max(conn.initial_buf_cap);
            let max_scaled = usize::from(u16::MAX) << conn.our_wscale;
            let effective = desired.min(max_scaled);
            let candidate_edge = conn.rcv_nxt.wrapping_add(effective as u32);
            if !seq_after(conn.last_advertised_right_edge, candidate_edge)
                && desired < conn.max_rcv_buf
            {
                let delta = conn.max_rcv_buf - desired;
                conn.max_rcv_buf = desired;
                release_window_budget(reserved, delta);
            }
        }
    }

    /// Tiered soft eviction when the TCP table is full so closing/stale flows
    /// yield their slot before a new SYN is rejected with `tcp_limit`:
    /// 1. Oldest closing flow (`FinWait1`/`FinWait2`/`Closing`/`LastAck`/
    ///    `CloseWait`) with empty buffers idle for at least
    ///    `SOFT_EVICT_ESTABLISHED_IDLE_MS`.
    /// 2. Oldest half-open `SynReceived` flow idle for at least `SOFT_EVICT_SYN_MIN_AGE_MS`.
    /// 3. Oldest quiescent `Established` flow with empty buffers idle for at
    ///    least `SOFT_EVICT_ESTABLISHED_IDLE_MS`.
    ///
    /// A fresh closing flow or a buffered half-closed transfer is not a victim,
    /// so an old idle `Established` flow yields its slot instead.
    ///
    /// Cost is bounded by the connection table itself: one pass over at most
    /// `max_connections` flows, and only for a SYN that arrives at capacity. The
    /// pass is deterministic, so an idle victim is always found on the first
    /// SYN instead of waiting for a rotating candidate window to reach it.
    /// Returns `(evicted, candidates examined)`.
    fn evict_one_stale_conn(
        conns: &mut HashMap<FlowKey, TcpConn>,
        reserved_budget_bytes: &mut usize,
        now_ms: i64,
        tx_out: &mut Vec<Vec<u8>>,
    ) -> (bool, usize) {
        let mut best_closing: Option<(i64, FlowKey)> = None;
        let mut best_syn: Option<(i64, FlowKey)> = None;
        let mut best_idle: Option<(i64, FlowKey)> = None;
        let mut examined = 0usize;

        fn inspect_candidate(
            flow: FlowKey,
            conn: &TcpConn,
            now_ms: i64,
            examined: &mut usize,
            best_closing: &mut Option<(i64, FlowKey)>,
            best_syn: &mut Option<(i64, FlowKey)>,
            best_idle: &mut Option<(i64, FlowKey)>,
        ) {
            *examined += 1;
            let age_ms = now_ms.saturating_sub(conn.last_activity_ms);
            match conn.state {
                TcpState::FinWait1
                | TcpState::FinWait2
                | TcpState::Closing
                | TcpState::LastAck
                | TcpState::CloseWait
                    if age_ms >= SOFT_EVICT_ESTABLISHED_IDLE_MS
                        && !conn.has_buffered_data()
                        && best_closing.is_none_or(|(ts, _)| conn.last_activity_ms < ts) =>
                {
                    *best_closing = Some((conn.last_activity_ms, flow));
                }
                TcpState::SynReceived if age_ms >= SOFT_EVICT_SYN_MIN_AGE_MS => {
                    if best_syn.is_none_or(|(ts, _)| conn.last_activity_ms < ts) {
                        *best_syn = Some((conn.last_activity_ms, flow));
                    }
                }
                TcpState::Established
                    if age_ms >= SOFT_EVICT_ESTABLISHED_IDLE_MS
                        && !is_protected_push_port(flow.3)
                        && !conn.has_buffered_data()
                        && best_idle.is_none_or(|(ts, _)| conn.last_activity_ms < ts) =>
                {
                    *best_idle = Some((conn.last_activity_ms, flow));
                }
                _ => {}
            }
        }

        for (&flow, conn) in conns.iter() {
            inspect_candidate(
                flow,
                conn,
                now_ms,
                &mut examined,
                &mut best_closing,
                &mut best_syn,
                &mut best_idle,
            );
        }

        let Some((_, victim_flow)) = best_closing.or(best_syn).or(best_idle) else {
            return (false, examined);
        };
        if let Some(mut victim) = conns.remove(&victim_flow) {
            let reservation = victim.max_snd_buf.saturating_add(victim.max_rcv_buf);
            victim.aborted.store(true, Ordering::Release);
            victim.send_rst(victim.snd_nxt, tx_out);
            release_window_budget(reserved_budget_bytes, reservation);
            // No batch surgery: the poll pass skips a batch entry whose flow is
            // gone or already polled, so eviction stays O(1) instead of O(batch).
            // Dropping `victim` closes `to_relay`/`from_relay`, waking and
            // tearing down any attached Tokio relay task and upstream socket.
            drop(victim);
            return (true, examined);
        }
        (false, examined)
    }

    /// Answers a rejected SYN with `RST|ACK` (table full or budget spent).
    fn push_syn_reject_rst(
        ip: &crate::packet::IpPacketView<'_>,
        seg: &crate::packet::TcpSegmentView<'_>,
        tx_out: &mut Vec<Vec<u8>>,
    ) {
        if let Some(rst) = build_ip_tcp_packet_slices(
            ip.dst_ip,
            seg.dst_port,
            ip.src_ip,
            seg.src_port,
            0,
            seg.seq.wrapping_add(1),
            TCP_RST | TCP_ACK,
            0,
            &[],
            &[],
            &[],
        ) {
            tx_out.push(rst);
        }
    }

    /// Creates a socket for a pure SYN, or answers `RST|ACK` when the connection
    /// table is full. Returns `(inserted, eviction candidates examined)`.
    #[allow(clippy::too_many_arguments)]
    fn insert_new_conn(
        config: &TcpStackConfig,
        conns: &mut HashMap<FlowKey, TcpConn>,
        reserved_budget_bytes: &mut usize,
        flow: FlowKey,
        ip: &crate::packet::IpPacketView<'_>,
        seg: &crate::packet::TcpSegmentView<'_>,
        now_ms: i64,
        tx_out: &mut Vec<Vec<u8>>,
        drops: Option<&DropCounters>,
        relay_pool: &Arc<RelayBufPool>,
    ) -> (bool, usize) {
        let mut evict_examined = 0usize;
        if conns.len() >= config.max_connections {
            let (evicted, examined) =
                Self::evict_one_stale_conn(conns, reserved_budget_bytes, now_ms, tx_out);
            evict_examined = examined;
            if !evicted {
                note_conn_limit(drops, config.max_connections, &TCP_CONN_LIMIT_LOG);
                Self::push_syn_reject_rst(ip, seg, tx_out);
                return (false, evict_examined);
            }
        }
        let (peer_mss, peer_wscale, peer_sack_permitted) = parse_tcp_syn_options(seg.options);
        let header_overhead = match ip.src_ip {
            IpAddr::V4(_) => 40,
            IpAddr::V6(_) => 60,
        };
        // Local TUN MSS only: derived from the TUN MTU (8152 for an 8192 B
        // IPv4 TUN) so large local segments cut TUN syscalls. The outer
        // socket to the server keeps the physical interface's MSS.
        let max_mss = config.mtu.saturating_sub(header_overhead).max(536);
        let mss = peer_mss
            .map(|m| usize::from(m).clamp(536, max_mss))
            .unwrap_or(max_mss);
        let (our_wscale, negotiated_peer_wscale) = match peer_wscale {
            Some(ws) => (OUR_WSCALE, ws),
            None => (0, 0),
        };
        let iss = next_iss();
        let budget = config.global_buf_budget();
        let remaining_budget = budget.saturating_sub(*reserved_budget_bytes);
        let mut max_buf = initial_buf_cap_for_flow(config, conns.len(), remaining_budget);
        let mut reservation = max_buf.saturating_mul(2);
        if !reserve_window_budget(reserved_budget_bytes, budget, reservation) {
            // One idle-decay pass before RSTing: grown caps on flows idle
            // at least IDLE_BUF_SHRINK_AFTER_MS halve back toward their
            // initial caps and release the delta to the global pool, so
            // a new SYN reclaims idle reservations instead of dying.
            for conn in conns.values_mut() {
                Self::decay_idle_window_caps(reserved_budget_bytes, conn, now_ms);
            }
            let remaining_budget = budget.saturating_sub(*reserved_budget_bytes);
            max_buf = initial_buf_cap_for_flow(config, conns.len(), remaining_budget);
            reservation = max_buf.saturating_mul(2);
            if !reserve_window_budget(reserved_budget_bytes, budget, reservation) {
                Self::push_syn_reject_rst(ip, seg, tx_out);
                return (false, evict_examined);
            }
        }
        let mut conn = TcpConn {
            flow,
            state: TcpState::SynReceived,
            mss,
            peer_wscale: negotiated_peer_wscale,
            our_wscale,
            rcv_isn: seg.seq,
            rcv_nxt: seg.seq.wrapping_add(1),
            rcv_coalesce: Vec::new(),
            pending_to_relay: VecDeque::new(),
            pending_to_relay_bytes: 0,
            ooo: BTreeMap::new(),
            ooo_bytes: 0,
            in_flight_relay: Arc::new(AtomicUsize::new(0)),
            max_rcv_buf: max_buf,
            last_advertised_wnd: max_buf.min(usize::from(u16::MAX)) as u32,
            need_ack: false,
            peer_fin_received: false,
            peer_fin_seq: None,
            snd_una: iss,
            snd_nxt: iss,
            snd_wnd: u32::from(seg.window),
            snd_wl1: seg.seq,
            snd_wl2: seg.ack,
            tx_buf: VecDeque::new(),
            max_snd_buf: max_buf,
            initial_buf_cap: max_buf,
            last_advertised_right_edge: seg
                .seq
                .wrapping_add(1)
                .wrapping_add(max_buf.min(usize::from(u16::MAX)) as u32),
            last_poll_in_flight_relay: 0,
            total_bytes_transferred: 0,
            fin_sent: false,
            fin_seq: 0,
            dup_acks: 0,
            recovery_until_seq: None,
            sack_enabled: peer_sack_permitted,
            sack_scoreboard: [None; MAX_SACK_RANGES],
            srtt_ms: None,
            rttvar_ms: None,
            rtt_seq: None,
            rtt_sent_at_ms: None,
            rto_ms: INITIAL_RTO_MS,
            rto_deadline_ms: None,
            persist_ms: INITIAL_RTO_MS,
            persist_deadline_ms: None,
            persist_probes: 0,
            retries: 0,
            state_deadline_ms: Some(now_ms.saturating_add(handshake_timeout_ms(config))),
            last_activity_ms: now_ms,
            heap_deadline_ms: None,
            in_poll_batch: false,
            accepted: false,
            dirty_handle: None,
            to_relay: None,
            from_relay: None,
            relay_pending: None,
            relay_eof: false,
            aborted: Arc::new(AtomicBool::new(false)),
            resumable: Arc::new(AtomicBool::new(false)),
            relay_pool: Arc::clone(relay_pool),
        };
        conn.send_syn_ack(now_ms, tx_out);
        conns.insert(flow, conn);
        (true, evict_examined)
    }

    /// Processes one incoming IP packet immediately, against the caller's
    /// already-parsed TUN receive slice: no copy into an incoming queue and
    /// no second parse at `poll` time. Packets emitted here (SYN|ACK, RST,
    /// immediate dup ACKs) collect in `pending_tx` and drain into `tx_out`
    /// at the next `poll`; cumulative ACKs still coalesce through
    /// `need_ack` in the poll batch, and accepted streams are still created
    /// only there. Unparseable and non-TCP packets are silently ignored,
    /// exactly as the old queued-then-polled path ignored them.
    fn process_tcp_packet(&mut self, packet: &[u8], now_ms: i64) {
        let Some(ip) = parse_ip(packet) else {
            return;
        };
        if ip.protocol != IP_PROTO_TCP {
            return;
        }
        let Some(seg) = parse_tcp(ip.payload) else {
            return;
        };
        let flow: FlowKey = (ip.src_ip, seg.src_port, ip.dst_ip, seg.dst_port);
        let pure_syn = (seg.flags & TCP_SYN) != 0 && (seg.flags & TCP_ACK) == 0;

        // A pure SYN for a 4-tuple that is already tracked (`SynReceived`
        // or synchronized) and carries a different ISN than the live flow
        // is a new connection attempt: the local peer restarted and its
        // old socket is gone. Reset the stale flow and accept the new SYN
        // instead of dropping the handshake. This assumes a local TUN
        // peer, which keeps one socket per 4-tuple, so a repeated ISN can
        // only be a duplicate of the original SYN (which re-sends
        // SYN|ACK via `on_segment`).
        if pure_syn
            && self.conns.get(&flow).is_some_and(|conn| {
                (conn.state.is_synchronized() || conn.state == TcpState::SynReceived)
                    && seg.seq != conn.rcv_isn
            })
            && let Some(mut stale) = self.conns.remove(&flow)
        {
            let reservation = stale.max_snd_buf.saturating_add(stale.max_rcv_buf);
            stale.send_rst(stale.snd_nxt, &mut self.pending_tx);
            release_window_budget(&mut self.reserved_budget_bytes, reservation);
        }

        if let Some(conn) = self.conns.get_mut(&flow) {
            conn.on_segment(&seg, now_ms, &mut self.pending_tx, &mut self.tx_buf_pool);
            if !conn.in_poll_batch {
                conn.in_poll_batch = true;
                self.poll_batch.push(flow);
            }
        } else if pure_syn {
            let (inserted, evict_candidates) = Self::insert_new_conn(
                &self.config,
                &mut self.conns,
                &mut self.reserved_budget_bytes,
                flow,
                &ip,
                &seg,
                now_ms,
                &mut self.pending_tx,
                self.drops.as_deref(),
                &self.relay_pool,
            );
            #[cfg(test)]
            {
                self.last_evict_candidates = evict_candidates;
            }
            #[cfg(not(test))]
            let _ = evict_candidates;
            if inserted && let Some(conn) = self.conns.get_mut(&flow) {
                conn.in_poll_batch = true;
                self.poll_batch.push(flow);
            }
        } else if (seg.flags & TCP_RST) == 0 {
            let rst_seq = if (seg.flags & TCP_ACK) != 0 {
                seg.ack
            } else {
                0
            };
            if let Some(rst) = build_ip_tcp_packet_slices(
                ip.dst_ip,
                seg.dst_port,
                ip.src_ip,
                seg.src_port,
                rst_seq,
                seg.seq.wrapping_add(seg.payload.len() as u32),
                TCP_RST | TCP_ACK,
                0,
                &[],
                &[],
                &[],
            ) {
                self.pending_tx.push(rst);
            }
        }
    }
}

impl NetStack for ProxyTcpStack {
    fn push_ip_tcp(&mut self, packet: &[u8]) -> bool {
        // Process in place from the caller's slice; nothing is queued, so
        // there is no receive-queue overflow case to report. The engine
        // bounds work per iteration (the next `poll` drains `pending_tx`
        // and runs the poll batch before more segments arrive), so `true`
        // keeps meaning "this segment reached the stack" for callers that
        // refresh a relay clock only for queued segments.
        self.process_tcp_packet(packet, self.last_now_ms);
        true
    }

    fn set_drop_counters(&mut self, drops: Arc<DropCounters>) {
        self.drops = Some(drops);
    }

    fn recycle_tx_buf(&mut self, mut buf: Vec<u8>) {
        if buf.capacity() > 0
            && self.tx_buf_pool.len() < TX_BUF_POOL_MAX
            && buf.capacity() <= TX_BUF_MAX_RETAIN_CAP
        {
            buf.clear();
            self.tx_buf_pool.push(buf);
        }
    }

    fn relay_buf_pool(&self) -> Option<Arc<RelayBufPool>> {
        Some(Arc::clone(&self.relay_pool))
    }

    fn clear_spare_pools(&mut self) {
        // Shrink after clearing so the pool's peak-grown capacity is
        // actually released instead of being kept for reuse; the next
        // recycled buffer reallocates on demand. No flow state is
        // touched, so this emits no RST and is safe with live flows.
        self.tx_buf_pool.clear();
        self.tx_buf_pool.shrink_to_fit();
        self.relay_pool.clear();
        // Shrink only EMPTY flow containers: a non-empty one (silent
        // long-lived flows, queued packets) keeps its capacity, so this
        // cannot churn under load; an empty one's peak backing is freed
        // and regrows on the next burst, as in `reset_all`.
        if self.conns.is_empty() {
            self.conns.shrink_to_fit();
        }
        if self.timers.is_empty() {
            self.timers.shrink_to_fit();
        }
        if self.pending_tx.is_empty() {
            self.pending_tx.shrink_to_fit();
        }
        if self.poll_batch.is_empty() {
            self.poll_batch.shrink_to_fit();
        }
        if self.poll_scratch_tier0.is_empty() {
            self.poll_scratch_tier0.shrink_to_fit();
        }
        if self.poll_scratch_tier1.is_empty() {
            self.poll_scratch_tier1.shrink_to_fit();
        }
        if self.poll_scratch_tier2.is_empty() {
            self.poll_scratch_tier2.shrink_to_fit();
        }
    }

    fn active_tcp_flow_count(&self) -> usize {
        self.conns.len()
    }

    fn has_tcp_flow_active_within(&self, now_ms: u64, window_ms: u64) -> bool {
        // A flow counts as active only when its last activity is strictly
        // inside the window: silent for exactly `window_ms` or longer
        // already permits the engine's idle reclaim (which touches no
        // flow state, so the silent flow itself is never disturbed).
        self.conns.values().any(|conn| {
            let last_activity_ms = u64::try_from(conn.last_activity_ms).unwrap_or(0);
            now_ms.saturating_sub(last_activity_ms) < window_ms
        })
    }

    fn has_spare_pool_buffers(&self) -> bool {
        !self.tx_buf_pool.is_empty() || !self.relay_pool.is_empty()
    }

    fn poll(
        &mut self,
        now_ms: i64,
        tx_out: &mut Vec<Vec<u8>>,
        accepted: &mut Vec<AcceptedTcpStream>,
    ) {
        let idle_timeout_ms = self.idle_timeout_ms();
        // No `poll_batch.clear()` here: `push_ip_tcp` now populates the
        // batch before `poll` runs. The batch loop below drains it via
        // `mem::take` and restores the empty vec, so it starts empty.
        self.last_now_ms = now_ms;
        // Segments processed in `push_ip_tcp` since the last poll already
        // emitted their SYN|ACK/RST/dup-ACK packets into `pending_tx`;
        // drain them first so TX order matches the old queue-then-poll path.
        tx_out.append(&mut self.pending_tx);

        // Drain flows dirtied by async relay tasks (`TunTcpStream` / Reader / Writer).
        {
            let mut q = self.dirty.queue.lock().unwrap_or_else(|e| e.into_inner());
            while let Some(flow) = q.pop_front() {
                if let Some(conn) = self.conns.get_mut(&flow) {
                    if let Some(handle) = conn.dirty_handle.as_ref() {
                        handle.clear_queued();
                    }
                    if !conn.in_poll_batch {
                        conn.in_poll_batch = true;
                        self.poll_batch.push(flow);
                    }
                }
            }
        }

        // Pop flows whose timer deadline is due (`<= now_ms`), lazily rescheduling
        // flows whose true deadline moved forward since insertion.
        while let Some(&Reverse((deadline, flow))) = self.timers.peek() {
            if deadline > now_ms {
                break;
            }
            self.timers.pop();
            let Some(conn) = self.conns.get_mut(&flow) else {
                continue;
            };
            if conn.heap_deadline_ms != Some(deadline) {
                continue;
            }
            conn.heap_deadline_ms = None;
            if let Some(actual) = conn.next_deadline_ms(idle_timeout_ms) {
                if actual <= now_ms {
                    if !conn.in_poll_batch {
                        conn.in_poll_batch = true;
                        self.poll_batch.push(flow);
                    }
                } else {
                    conn.heap_deadline_ms = Some(actual);
                    self.timers.push(Reverse((actual, flow)));
                }
            }
        }

        #[cfg(test)]
        {
            self.last_poll_count = self.poll_batch.len();
        }

        let mut poll_batch = std::mem::take(&mut self.poll_batch);
        // Stable-partition the batch into Tier 0 -> Tier 1 -> Tier 2,
        // classifying each flow once here; retained scratch keeps the
        // steady state allocation-free. A flow that vanished before the
        // partition lands in Tier 2, where the drain loop skips it.
        let mut tier0 = std::mem::take(&mut self.poll_scratch_tier0);
        let mut tier1 = std::mem::take(&mut self.poll_scratch_tier1);
        let mut tier2 = std::mem::take(&mut self.poll_scratch_tier2);
        tier0.clear();
        tier1.clear();
        tier2.clear();
        for &flow in &poll_batch {
            // Idle decay before classifying: a flow quiet for
            // `INTERACTIVE_IDLE_DECAY_MS` restarts as interactive, so a
            // long-lived chat/SSH/API socket does not stay bulk after idle.
            let tier = match self.conns.get_mut(&flow) {
                Some(conn) => {
                    if now_ms.saturating_sub(conn.last_activity_ms) >= INTERACTIVE_IDLE_DECAY_MS {
                        conn.total_bytes_transferred = 0;
                    }
                    conn.scheduler_tier()
                }
                None => 2,
            };
            match tier {
                0 => tier0.push(flow),
                1 => tier1.push(flow),
                _ => tier2.push(flow),
            }
        }
        // Set only when a Tier-0/1 flow actually emits a packet below, so a
        // woken silent interactive flow cannot tighten the solo Tier-2 quantum.
        let mut batch_has_interactive = false;
        poll_batch.clear();
        for (flow, tier) in tier0
            .drain(..)
            .map(|flow| (flow, 0u8))
            .chain(tier1.drain(..).map(|flow| (flow, 1u8)))
            .chain(tier2.drain(..).map(|flow| (flow, 2u8)))
        {
            let tx_before_flow = tx_out.len();
            let mut keep = false;
            let mut reservation_to_release = 0usize;
            if let Some(conn) = self.conns.get_mut(&flow) {
                // A flow evicted or re-inserted during this poll can leave a
                // stale batch entry; `in_poll_batch` marks the live one.
                if !conn.in_poll_batch {
                    continue;
                }
                conn.in_poll_batch = false;
                if let Some(handle) = conn.dirty_handle.as_ref() {
                    handle.clear_queued();
                }

                if !conn.accepted
                    && matches!(conn.state, TcpState::Established | TcpState::CloseWait)
                {
                    // Decoupled from the 64 KiB initial buffer cap: the
                    // profile's socket buffer selects 1-deep mobile or
                    // 4-deep desktop (4 x 64 KiB chunks) relay pipelining.
                    let s2c_cap = if self.config.socket_buffer_bytes <= 128 * 1024 {
                        S2C_STREAM_CHANNEL_CAP
                    } else {
                        S2C_DESKTOP_STREAM_CHANNEL_CAP
                    };
                    let (to_relay_tx, to_relay_rx) = mpsc::channel(STREAM_CHANNEL_CAP);
                    let (from_relay_tx, from_relay_rx) = mpsc::channel(s2c_cap);
                    let handle = Arc::new(FlowDirtyHandle::new(flow, Arc::clone(&self.dirty)));
                    let flow_waker: Arc<dyn FlowWaker> = Arc::clone(&handle) as Arc<dyn FlowWaker>;
                    conn.accepted = true;
                    conn.dirty_handle = Some(handle);
                    conn.to_relay = Some(to_relay_tx);
                    conn.from_relay = Some(from_relay_rx);
                    accepted.push(AcceptedTcpStream {
                        src: SocketAddr::new(conn.flow.0, conn.flow.1),
                        dst: SocketAddr::new(conn.flow.2, conn.flow.3),
                        stream: TunTcpStream::new_with_accounting(
                            to_relay_rx,
                            from_relay_tx,
                            Arc::clone(&self.dirty.waker),
                            Some(flow_waker),
                            Some(Arc::clone(&conn.in_flight_relay)),
                            Some(Arc::clone(&conn.aborted)),
                            Arc::clone(&self.relay_pool),
                        )
                        .with_resumable_handle(Arc::clone(&conn.resumable)),
                    });
                }

                if conn.aborted.load(Ordering::Acquire) {
                    if conn.state != TcpState::Closed {
                        conn.send_rst(conn.snd_nxt, tx_out);
                    }
                } else {
                    // Auto-window evidence, snapshotted before this poll's
                    // flush moves bytes: the relay accepted upstream bytes
                    // since the last poll, and the receive buffer is full.
                    let relay_draining = conn.in_flight_relay.load(Ordering::Acquire)
                        < conn.last_poll_in_flight_relay;
                    let rcv_saturated = conn.in_order_rcv_bytes().saturating_add(conn.ooo_bytes)
                        >= conn.max_rcv_buf;
                    conn.flush_rcv_to_relay();
                    if !conn.ooo.is_empty()
                        && !conn.peer_fin_received
                        && matches!(
                            conn.state,
                            TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2
                        )
                        && conn.in_order_rcv_bytes() < conn.max_rcv_buf
                    {
                        let rcv_before = conn.rcv_nxt;
                        conn.drain_ooo();
                        if conn.rcv_nxt != rcv_before {
                            if let Some(fin_seq) = conn.peer_fin_seq
                                && fin_seq == conn.rcv_nxt
                                && !conn.peer_fin_received
                            {
                                conn.peer_fin_seq = None;
                                conn.consume_peer_fin(now_ms, tx_out);
                            }
                            if conn.state != TcpState::Closed {
                                conn.need_ack = true;
                            }
                            conn.flush_rcv_to_relay();
                        }
                    }
                    if relay_draining && rcv_saturated {
                        Self::try_grow_rcv_buf(
                            &mut self.reserved_budget_bytes,
                            self.global_buf_budget,
                            conn,
                        );
                    }
                    conn.drain_from_relay(now_ms, &self.relay_pool);
                    // Saturated download: the send buffer is full while the
                    // relay still holds data. Grow x2 (budget permitting)
                    // and drain again; the loop is bounded by the 4 MiB
                    // per-flow ceiling (at most ~6 doublings from 64 KiB).
                    for _ in 0..8 {
                        let relay_waiting = conn.relay_pending.is_some()
                            || conn.from_relay.as_ref().is_some_and(|rx| !rx.is_empty());
                        if conn.tx_buf.len() < conn.max_snd_buf || !relay_waiting {
                            break;
                        }
                        if !Self::try_grow_snd_buf(
                            &mut self.reserved_budget_bytes,
                            self.global_buf_budget,
                            conn,
                        ) {
                            break;
                        }
                        conn.drain_from_relay(now_ms, &self.relay_pool);
                    }
                    // Pure-ACK priority: a flow owing an ACK with no unsent
                    // payload emits it before `flush_tx`, so download ACKs
                    // never wait behind bulk segments (or the FIN below).
                    if conn.need_ack
                        && conn.state != TcpState::Closed
                        && (conn.snd_nxt.wrapping_sub(conn.snd_una) as usize) >= conn.tx_buf.len()
                        && let Some(pkt) = conn.build_packet_slices_pooled(
                            TCP_ACK,
                            &[],
                            &[],
                            &[],
                            conn.snd_nxt,
                            conn.rcv_wnd_bytes(),
                            Some(&mut self.tx_buf_pool),
                        )
                    {
                        tx_out.push(pkt);
                        conn.need_ack = false;
                    }
                    // Dynamic Tier-2 quantum: full 256 KiB when this batch
                    // has no Tier-0/1 flow, tightened to one relay chunk
                    // while interactive traffic shares the batch. A flow
                    // capped by either budget re-wakes to the dirty tail in
                    // `flush_tx`, so tightening cannot starve it.
                    let byte_budget = if tier == 2 && batch_has_interactive {
                        FLOW_TX_BYTES_PER_POLL_TIER2_TIGHT
                    } else {
                        FLOW_TX_BYTES_PER_POLL
                    };
                    conn.flush_tx(now_ms, tx_out, &mut self.tx_buf_pool, byte_budget);

                    // Emit a Window Update ACK promptly when:
                    // 1. Reopening from a low/zero advertised window to >= reopen_threshold, OR
                    // 2. Available receive window has grown by >= growth_step above
                    //    `last_advertised_wnd` (RFC 1122 / Linux tcp_select_window).
                    // Thresholds are derived from `effective_max_wnd` so peers without
                    // RFC 7323 Window Scale (`our_wscale == 0`, max 65_535) still reopen.
                    // Comparisons use the quantized wire window (`advertised_wnd`) so a
                    // value just below one scaled MSS does not emit a sub-MSS update
                    // and then repeat it on every later flow poll.
                    let effective_max_wnd =
                        (conn.max_rcv_buf as u32).min(u32::from(u16::MAX) << conn.our_wscale);
                    let window_quantum = 1u32 << conn.our_wscale;
                    let current_wnd = conn.rcv_wnd_bytes();
                    let advertised_wnd =
                        u32::from(conn.advertised_window_for(current_wnd)) << conn.our_wscale;
                    let reopen_threshold =
                        (conn.mss as u32).max(window_quantum).min(effective_max_wnd);
                    let growth_step = (effective_max_wnd / 8)
                        .max((conn.mss as u32).saturating_mul(2))
                        .min(effective_max_wnd)
                        .max(1);
                    if !conn.need_ack
                        && matches!(
                            conn.state,
                            TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2
                        )
                        && ((conn.last_advertised_wnd < reopen_threshold
                            && advertised_wnd >= reopen_threshold)
                            || advertised_wnd.saturating_sub(conn.last_advertised_wnd)
                                >= growth_step)
                    {
                        conn.need_ack = true;
                    }

                    if conn.need_ack
                        && conn.state != TcpState::Closed
                        && let Some(pkt) = conn.build_packet_slices_pooled(
                            TCP_ACK,
                            &[],
                            &[],
                            &[],
                            conn.snd_nxt,
                            current_wnd,
                            Some(&mut self.tx_buf_pool),
                        )
                    {
                        tx_out.push(pkt);
                        conn.need_ack = false;
                    }

                    conn.check_timers(now_ms, idle_timeout_ms, tx_out, &mut self.tx_buf_pool);
                    keep = conn.state != TcpState::Closed;
                    if keep {
                        conn.shrink_idle_bufs(now_ms);
                        Self::decay_idle_window_caps(&mut self.reserved_budget_bytes, conn, now_ms);
                        conn.last_poll_in_flight_relay =
                            conn.in_flight_relay.load(Ordering::Acquire);
                        Self::schedule_conn_timer(&mut self.timers, flow, conn, idle_timeout_ms);
                    }
                }
                if !keep {
                    reservation_to_release = conn.max_snd_buf.saturating_add(conn.max_rcv_buf);
                }
            }
            if tier < 2 && tx_out.len() > tx_before_flow {
                batch_has_interactive = true;
            }
            if !keep {
                release_window_budget(&mut self.reserved_budget_bytes, reservation_to_release);
                self.conns.remove(&flow);
            }
        }
        self.poll_batch = poll_batch;
        self.poll_scratch_tier0 = tier0;
        self.poll_scratch_tier1 = tier1;
        self.poll_scratch_tier2 = tier2;

        // Keep the timer heap strictly bounded against stale entries.
        let max_heap_entries = self.conns.len().saturating_mul(4).saturating_add(64);
        if self.timers.len() > max_heap_entries {
            self.timers.clear();
            for (&flow, conn) in &mut self.conns {
                conn.heap_deadline_ms = conn.next_deadline_ms(idle_timeout_ms);
                if let Some(d) = conn.heap_deadline_ms {
                    self.timers.push(Reverse((d, flow)));
                }
            }
        }
    }

    fn poll_delay_ms(&mut self, now_ms: i64) -> Option<u64> {
        let idle_timeout_ms = self.idle_timeout_ms();
        while let Some(&Reverse((deadline, flow))) = self.timers.peek() {
            let Some(conn) = self.conns.get_mut(&flow) else {
                self.timers.pop();
                continue;
            };
            if conn.heap_deadline_ms != Some(deadline) {
                self.timers.pop();
                continue;
            }
            match conn.next_deadline_ms(idle_timeout_ms) {
                None => {
                    conn.heap_deadline_ms = None;
                    self.timers.pop();
                }
                Some(actual) if actual > deadline => {
                    self.timers.pop();
                    conn.heap_deadline_ms = Some(actual);
                    self.timers.push(Reverse((actual, flow)));
                }
                Some(actual) => {
                    return Some(actual.saturating_sub(now_ms).max(1) as u64);
                }
            }
        }
        None
    }

    fn waker(&self) -> Arc<Notify> {
        Arc::clone(&self.dirty.waker)
    }

    fn reset_non_resumable(&mut self, tx_out: &mut Vec<Vec<u8>>) {
        let mut to_reset: Vec<FlowKey> = Vec::new();
        for (&flow, conn) in &self.conns {
            if !conn.is_resumable() {
                to_reset.push(flow);
            }
        }
        for flow in to_reset {
            if let Some(mut conn) = self.conns.remove(&flow) {
                let reservation = conn.max_snd_buf.saturating_add(conn.max_rcv_buf);
                conn.send_rst(conn.snd_nxt, tx_out);
                release_window_budget(&mut self.reserved_budget_bytes, reservation);
                // Dropping `conn` closes relay channels, waking any relay
                // task attached to the reset flow (as in `reset_all`).
                drop(conn);
            }
        }
        self.reclaim_spare_capacity();
    }

    fn reset_all(&mut self, tx_out: &mut Vec<Vec<u8>>) {
        for (_, mut conn) in self.conns.drain() {
            let reservation = conn.max_snd_buf.saturating_add(conn.max_rcv_buf);
            conn.send_rst(conn.snd_nxt, tx_out);
            release_window_budget(&mut self.reserved_budget_bytes, reservation);
        }
        debug_assert_eq!(
            self.reserved_budget_bytes, 0,
            "reset_all must reconcile the whole window budget"
        );
        self.pending_tx.clear();
        self.timers.clear();
        self.poll_batch.clear();
        {
            let mut queue = self.dirty.queue.lock().unwrap_or_else(|e| e.into_inner());
            queue.clear();
            queue.shrink_to_fit();
        }
        // Reclaim burst high-water capacity so a handover/VPN reset returns
        // the native heap to baseline instead of retaining peak containers
        // (and pooled packet buffers) for the process lifetime. Every shrink
        // runs on an empty container, so each is a single free; later polls
        // and connections regrow on demand.
        self.conns.shrink_to_fit();
        self.pending_tx.shrink_to_fit();
        self.timers.shrink_to_fit();
        self.poll_batch.shrink_to_fit();
        self.reclaim_spare_capacity();
    }
}

/// Returns a fresh TCP initial sequence number from the system CSPRNG, so the
/// ISN of one connection does not predict the ISN of the next. A failed RNG
/// read falls back to the system clock and counter instead of panicking.
fn next_iss() -> u32 {
    static RNG: std::sync::OnceLock<&'static dyn rustls::crypto::SecureRandom> =
        std::sync::OnceLock::new();
    let rng = *RNG.get_or_init(|| rustls::crypto::aws_lc_rs::default_provider().secure_random);
    let mut buf = [0u8; 4];
    if rng.fill(&mut buf).is_ok() {
        return u32::from_be_bytes(buf);
    }
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    (now ^ n.wrapping_mul(0x9e37_79b9_7f4a_7c15)) as u32
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod mtu8192_tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const SRC_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1));
    const DST_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));

    fn seg(seq: u32, ack: u32, flags: u8, window: u16, opts: &[u8], payload: &[u8]) -> Vec<u8> {
        build_ip_tcp_packet_slices(
            SRC_IP,
            40_000,
            DST_IP,
            443,
            seq,
            ack,
            flags,
            window,
            opts,
            payload,
            &[],
        )
        .expect("build tcp seg")
    }

    /// An 8192 B TUN MTU must negotiate an 8152 B MSS, carry full-MTU segments
    /// in both directions, and keep the TX buffer pool recycling the grown
    /// 8192 B packet buffers instead of allocating per packet.
    #[tokio::test]
    async fn mtu_8192_round_trip_and_tx_pool_recycles_grown_buffers() {
        let config = TcpStackConfig {
            mtu: 8192,
            ..TcpStackConfig::mobile()
        };
        let mut stack = ProxyTcpStack::new(config);

        // Peer (app kernel behind the 8192 B TUN) advertises MSS 8152 + WScale 6.
        let mss_bytes = 8152u16.to_be_bytes();
        let opts = [2, 4, mss_bytes[0], mss_bytes[1], 1, 3, 3, 6];
        let _ = stack.push_ip_tcp(&seg(1000, 0, TCP_SYN, 65535, &opts, &[]));
        let mut tx = Vec::new();
        let mut accepted = Vec::new();
        stack.poll(10, &mut tx, &mut accepted);
        assert_eq!(tx.len(), 1);
        let syn_ack = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
        assert_eq!(syn_ack.flags, TCP_SYN | TCP_ACK);
        assert_eq!(&syn_ack.options[..4], &[2, 4, mss_bytes[0], mss_bytes[1]]);
        let srv_isn = syn_ack.seq;
        let conn = stack.conns.values().next().expect("conn");
        assert_eq!(conn.mss, 8152, "8192 B MTU - 40 B headers");

        let _ = stack.push_ip_tcp(&seg(
            1001,
            srv_isn.wrapping_add(1),
            TCP_ACK,
            65535,
            &[],
            &[],
        ));
        tx.clear();
        stack.poll(20, &mut tx, &mut accepted);
        assert_eq!(accepted.len(), 1);
        let (mut reader, _writer) = accepted.pop().expect("accepted").stream.into_split();

        // Inbound: one full-MTU segment arrives intact at the relay reader.
        let payload_in: Vec<u8> = (0..8152u32).map(|i| (i % 251) as u8).collect();
        let _ = stack.push_ip_tcp(&seg(
            1001,
            srv_isn.wrapping_add(1),
            TCP_ACK,
            65535,
            &[],
            &payload_in,
        ));
        tx.clear();
        stack.poll(30, &mut tx, &mut accepted);
        let chunk = reader.recv_chunk().await.expect("inbound chunk");
        assert_eq!(chunk.data(), payload_in.as_slice());
        drop(chunk);

        // Outbound: queued reply data leaves as exactly one 8192 B packet,
        // byte-identical to a fresh build (valid checksums included).
        let payload_out: Vec<u8> = (0..8152u32).map(|i| 0xa5u8 ^ (i % 251) as u8).collect();
        stack
            .conns
            .values_mut()
            .next()
            .expect("conn")
            .tx_buf
            .extend(payload_out.iter().copied());
        let _ = stack.push_ip_tcp(&seg(
            1001 + 8152,
            srv_isn.wrapping_add(1),
            TCP_ACK,
            65535,
            &[],
            &[],
        ));
        tx.clear();
        stack.poll(40, &mut tx, &mut accepted);
        let idx = tx
            .iter()
            .position(|pkt| {
                parse_ip(pkt)
                    .and_then(|ip| parse_tcp(ip.payload))
                    .is_some_and(|seg| seg.payload.len() == 8152)
            })
            .expect("full-MTU data segment");
        let pkt = tx.remove(idx);
        assert_eq!(pkt.len(), 8192);
        let ip = parse_ip(&pkt).expect("ip");
        assert_eq!(ip.raw.len(), 8192);
        let out_seg = parse_tcp(ip.payload).expect("tcp");
        assert_eq!(out_seg.payload, payload_out.as_slice());
        let fresh = build_ip_tcp_packet_slices(
            DST_IP,
            443,
            SRC_IP,
            40_000,
            out_seg.seq,
            out_seg.ack,
            out_seg.flags,
            out_seg.window,
            &[],
            &payload_out,
            &[],
        )
        .expect("fresh packet");
        assert_eq!(pkt, fresh);

        // Recycling: the emitted 8192 B buffer returns to the pool and the
        // next build reuses the same allocation (zero-alloc steady state).
        let ptr = pkt.as_ptr();
        assert!(pkt.capacity() >= 8192);
        stack.recycle_tx_buf(pkt);
        assert_eq!(stack.tx_buf_pool.len(), 1, "8192 B buffer must be retained");
        let mut pooled = stack.tx_buf_pool.pop().expect("pooled buffer");
        assert_eq!(pooled.as_ptr(), ptr);
        assert!(build_ip_tcp_packet_slices_into(
            &mut pooled,
            DST_IP,
            443,
            SRC_IP,
            40_000,
            7000,
            8000,
            TCP_ACK | TCP_PSH,
            1024,
            &[],
            &payload_out,
            &[],
        ));
        assert_eq!(pooled.as_ptr(), ptr, "pooled allocation reused");
        assert_eq!(pooled.len(), 8192);

        // Growth overshoot: a buffer whose capacity grew past 8192 (e.g. a
        // 10000 B allocation reused for an 8192 B packet) must also be retained.
        let mut grown = Vec::with_capacity(10000);
        assert!(build_ip_tcp_packet_slices_into(
            &mut grown,
            DST_IP,
            443,
            SRC_IP,
            40_000,
            7000,
            8000,
            TCP_ACK | TCP_PSH,
            1024,
            &[],
            &payload_out,
            &[],
        ));
        assert_eq!(grown.len(), 8192);
        assert!(
            grown.capacity() > 8192,
            "overshoot case: {}",
            grown.capacity()
        );
        stack.recycle_tx_buf(grown);
        assert_eq!(stack.tx_buf_pool.len(), 1, "grown buffer must be retained");

        // IPv6 at the same MTU: 8132 B payload fills an 8192 B packet and
        // reuses a grown buffer without reallocating.
        let src6 = IpAddr::V6("2001:db8::2".parse::<Ipv6Addr>().expect("v6"));
        let dst6 = IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().expect("v6"));
        let payload6 = vec![0xcdu8; 8132];
        let mut dirty6 = Vec::with_capacity(10000);
        let ptr6 = dirty6.as_ptr();
        assert!(build_ip_tcp_packet_slices_into(
            &mut dirty6,
            src6,
            443,
            dst6,
            50_001,
            3000,
            4000,
            TCP_ACK | TCP_PSH,
            2048,
            &[],
            &payload6,
            &[],
        ));
        assert_eq!(dirty6.len(), 8192);
        assert_eq!(dirty6.as_ptr(), ptr6);
        let fresh6 = build_ip_tcp_packet_slices(
            src6,
            443,
            dst6,
            50_001,
            3000,
            4000,
            TCP_ACK | TCP_PSH,
            2048,
            &[],
            &payload6,
            &[],
        )
        .expect("fresh ipv6 packet");
        assert_eq!(dirty6, fresh6);
    }
}

#[cfg(test)]
mod push_idle_floor_tests {
    use super::*;
    use std::net::Ipv4Addr;

    const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 19, 0, 1));
    const SERVER: IpAddr = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));

    fn seg(dst_port: u16, seq: u32, ack: u32, flags: u8) -> Vec<u8> {
        build_ip_tcp_packet_slices(
            CLIENT,
            42_000,
            SERVER,
            dst_port,
            seq,
            ack,
            flags,
            65_535,
            &[],
            &[],
            &[],
        )
        .expect("seg")
    }

    fn established(dst_port: u16) -> (ProxyTcpStack, FlowKey, AcceptedTcpStream) {
        let mut stack = ProxyTcpStack::new(TcpStackConfig::mobile());
        let mut tx = Vec::new();
        let mut accepted = Vec::new();
        let _ = stack.push_ip_tcp(&seg(dst_port, 1000, 0, TCP_SYN));
        stack.poll(10, &mut tx, &mut accepted);
        let syn_ack = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
        let srv_isn = syn_ack.seq;
        let _ = stack.push_ip_tcp(&seg(dst_port, 1001, srv_isn.wrapping_add(1), TCP_ACK));
        stack.poll(20, &mut tx, &mut accepted);
        // The accepted stream must stay alive: dropping it half-closes the
        // flow into FinWait1, which the idle clock no longer governs. The
        // ACK segment stamps activity at the last poll time (10 ms).
        let stream = accepted.pop().expect("accepted stream");
        (stack, (CLIENT, 42_000, SERVER, dst_port), stream)
    }

    #[test]
    fn push_ports_get_four_hour_idle_floor_https_keeps_profile_timeout() {
        for port in [5222_u16, 5223, 5228, 5229, 5230, 8883, 1883] {
            assert!(
                is_protected_push_port(port),
                "port {port} must be a push port"
            );
        }
        for port in [443_u16, 1884, 5224, 5231] {
            assert!(
                !is_protected_push_port(port),
                "port {port} must not be a push port"
            );
        }
        // Mobile profile idle timeout is 1_800_000 ms (30 min).
        let (mut push, push_flow, _push_stream) = established(5228);
        let mut tx = Vec::new();
        let mut accepted = Vec::new();
        push.poll(10 + 1_800_000, &mut tx, &mut accepted);
        assert!(
            push.conns.contains_key(&push_flow),
            "5228 must survive the 30 min profile timeout"
        );
        push.poll(10 + PUSH_IDLE_FLOOR_MS - 1, &mut tx, &mut accepted);
        assert!(
            push.conns.contains_key(&push_flow),
            "5228 must survive until the 4 h floor"
        );
        push.poll(10 + PUSH_IDLE_FLOOR_MS, &mut tx, &mut accepted);
        assert!(
            !push.conns.contains_key(&push_flow),
            "5228 must expire at the 4 h floor"
        );

        let (mut https, https_flow, _https_stream) = established(443);
        https.poll(10 + 1_800_000 - 1, &mut tx, &mut accepted);
        assert!(
            https.conns.contains_key(&https_flow),
            "443 alive just before profile timeout"
        );
        https.poll(10 + 1_800_000, &mut tx, &mut accepted);
        assert!(
            !https.conns.contains_key(&https_flow),
            "443 keeps the 30 min profile timeout"
        );
    }
}

#[cfg(test)]
mod scheduler_tests {
    use super::*;
    use std::net::Ipv4Addr;

    const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1));
    const SERVER: IpAddr = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));

    fn seg(
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        build_ip_tcp_packet_slices(
            CLIENT,
            src_port,
            SERVER,
            dst_port,
            seq,
            ack,
            flags,
            window,
            &[],
            payload,
            &[],
        )
        .expect("build seg")
    }

    fn flow_key(src_port: u16, dst_port: u16) -> FlowKey {
        (CLIENT, src_port, SERVER, dst_port)
    }

    /// Establishes one flow (MSS 1460 + WScale 6 offer, wide peer window)
    /// and returns the accepted stream, which the caller must keep alive.
    fn establish(
        stack: &mut ProxyTcpStack,
        src_port: u16,
        dst_port: u16,
        client_isn: u32,
        now_ms: i64,
    ) -> AcceptedTcpStream {
        let mss_bytes = 1460u16.to_be_bytes();
        let syn = build_ip_tcp_packet_slices(
            CLIENT,
            src_port,
            SERVER,
            dst_port,
            client_isn,
            0,
            TCP_SYN,
            65_535,
            &[2, 4, mss_bytes[0], mss_bytes[1], 1, 3, 3, 6],
            &[],
            &[],
        )
        .expect("build SYN");
        let _ = stack.push_ip_tcp(&syn);
        let mut tx = Vec::new();
        let mut accepted = Vec::new();
        stack.poll(now_ms, &mut tx, &mut accepted);
        let syn_ack = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
        assert_eq!(syn_ack.flags, TCP_SYN | TCP_ACK);
        let srv_isn = syn_ack.seq;
        let _ = stack.push_ip_tcp(&seg(
            src_port,
            dst_port,
            client_isn.wrapping_add(1),
            srv_isn.wrapping_add(1),
            TCP_ACK,
            65_535,
            &[],
        ));
        stack.poll(now_ms + 10, &mut tx, &mut accepted);
        assert_eq!(accepted.len(), 1, "flow must be accepted");
        accepted.pop().expect("accepted stream")
    }

    fn wake_flow(stack: &ProxyTcpStack, flow: FlowKey) {
        stack
            .conns
            .get(&flow)
            .expect("flow")
            .dirty_handle
            .as_ref()
            .expect("dirty handle")
            .wake();
    }

    fn tx_dst_ports(tx: &[Vec<u8>]) -> Vec<u16> {
        tx.iter()
            .map(|pkt| {
                parse_tcp(parse_ip(pkt).expect("ip").payload)
                    .expect("tcp")
                    .dst_port
            })
            .collect()
    }

    fn payload_bytes_for(tx: &[Vec<u8>], client_src_port: u16) -> usize {
        tx.iter()
            .map(|pkt| parse_tcp(parse_ip(pkt).expect("ip").payload).expect("tcp"))
            .filter(|seg| seg.dst_port == client_src_port)
            .map(|seg| seg.payload.len())
            .sum()
    }

    #[test]
    fn tier0_drains_ahead_of_tier1_ahead_of_tier2_in_one_poll() {
        const TIER2_PORT: u16 = 40_001;
        const TIER1_PORT: u16 = 40_002;
        const TIER0_ACK_PORT: u16 = 40_003;
        const TIER0_PUSH_PORT: u16 = 40_004;
        let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
        let keep = [
            establish(&mut stack, TIER2_PORT, 443, 1000, 10),
            establish(&mut stack, TIER1_PORT, 443, 5000, 100),
            establish(&mut stack, TIER0_ACK_PORT, 443, 9000, 200),
            establish(&mut stack, TIER0_PUSH_PORT, 5228, 13_000, 300),
        ];
        assert_eq!(keep.len(), 4);

        // Tier 2: at the 64 KiB boundary with unsent bulk queued.
        let conn = stack
            .conns
            .get_mut(&flow_key(TIER2_PORT, 443))
            .expect("tier2");
        conn.total_bytes_transferred = INTERACTIVE_FLOW_BYTE_LIMIT;
        conn.tx_buf.extend(vec![0xb2; 512]);
        // Tier 1: fresh flow with a small reply queued.
        let conn = stack
            .conns
            .get_mut(&flow_key(TIER1_PORT, 443))
            .expect("tier1");
        conn.tx_buf.extend(vec![0x11; 512]);
        // Tier 0 via pure ACK: sustained total, but owing an ACK, nothing unsent.
        let conn = stack
            .conns
            .get_mut(&flow_key(TIER0_ACK_PORT, 443))
            .expect("tier0 ack");
        conn.total_bytes_transferred = 200_000;
        conn.need_ack = true;
        // Tier 0 via protected push port.
        let conn = stack
            .conns
            .get_mut(&flow_key(TIER0_PUSH_PORT, 5228))
            .expect("tier0 push");
        conn.tx_buf.extend(vec![0x50; 512]);

        // Dirty the queue in exact reverse priority order.
        wake_flow(&stack, flow_key(TIER2_PORT, 443));
        wake_flow(&stack, flow_key(TIER1_PORT, 443));
        wake_flow(&stack, flow_key(TIER0_ACK_PORT, 443));
        wake_flow(&stack, flow_key(TIER0_PUSH_PORT, 5228));

        let mut tx = Vec::new();
        let mut accepted = Vec::new();
        stack.poll(1000, &mut tx, &mut accepted);
        assert_eq!(
            tx_dst_ports(&tx),
            vec![TIER0_ACK_PORT, TIER0_PUSH_PORT, TIER1_PORT, TIER2_PORT],
            "Tier 0 (stable wake order), then Tier 1, then Tier 2"
        );
        assert_eq!(tx.len(), 4);
    }

    #[test]
    fn tier2_quantum_tightens_only_with_interactive_present_and_completes() {
        // Only Tier 2 in the batch: the full 256 KiB quantum applies.
        let mut solo = ProxyTcpStack::new(TcpStackConfig::default());
        let keep_solo = establish(&mut solo, 41_001, 443, 1000, 10);
        let conn = solo.conns.get_mut(&flow_key(41_001, 443)).expect("bulk");
        conn.mss = 8192;
        conn.total_bytes_transferred = 1 << 20;
        conn.tx_buf.extend(vec![0xbb; 2 * FLOW_TX_BYTES_PER_POLL]);
        wake_flow(&solo, flow_key(41_001, 443));
        let mut tx = Vec::new();
        let mut accepted = Vec::new();
        solo.poll(1000, &mut tx, &mut accepted);
        assert_eq!(
            payload_bytes_for(&tx, 41_001),
            FLOW_TX_BYTES_PER_POLL,
            "solo Tier-2 keeps the 256 KiB quantum"
        );
        drop(keep_solo);

        // Tier 1 present: Tier 2 tightens to 64 KiB, then its capped
        // re-wake drains the remainder without starvation.
        let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
        let _keep = [
            establish(&mut stack, 42_001, 443, 1000, 10),
            establish(&mut stack, 42_002, 443, 5000, 100),
        ];
        let conn = stack.conns.get_mut(&flow_key(42_001, 443)).expect("bulk");
        conn.mss = 8192;
        conn.total_bytes_transferred = 1 << 20;
        conn.tx_buf.extend(vec![0xbb; 2 * FLOW_TX_BYTES_PER_POLL]);
        let conn = stack
            .conns
            .get_mut(&flow_key(42_002, 443))
            .expect("interactive");
        conn.tx_buf.extend(vec![0x11; 8192]);
        wake_flow(&stack, flow_key(42_001, 443));
        wake_flow(&stack, flow_key(42_002, 443));

        let mut tx = Vec::new();
        let mut accepted = Vec::new();
        stack.poll(1000, &mut tx, &mut accepted);
        assert_eq!(
            payload_bytes_for(&tx, 42_002),
            8192,
            "interactive flow drains"
        );
        let mut bulk_seen = payload_bytes_for(&tx, 42_001);
        assert_eq!(
            bulk_seen, FLOW_TX_BYTES_PER_POLL_TIER2_TIGHT,
            "Tier-2 quantum tightens to 64 KiB beside Tier-1 traffic"
        );
        for step in 1..=6i64 {
            if bulk_seen >= 2 * FLOW_TX_BYTES_PER_POLL {
                break;
            }
            tx.clear();
            // No new wake: the capped flow re-queued itself to the dirty tail.
            stack.poll(1000 + 10 * step, &mut tx, &mut accepted);
            bulk_seen += payload_bytes_for(&tx, 42_001);
        }
        assert_eq!(
            bulk_seen,
            2 * FLOW_TX_BYTES_PER_POLL,
            "capped Tier-2 flow completes without starvation"
        );
    }

    #[test]
    fn pure_ack_emits_before_flush_tx_when_no_unsent_data() {
        let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
        let _keep = establish(&mut stack, 43_001, 443, 1000, 10);
        let flow = flow_key(43_001, 443);
        let conn = stack.conns.get_mut(&flow).expect("conn");
        assert!(conn.tx_buf.is_empty(), "setup: nothing unsent");
        conn.need_ack = true;
        // `flush_tx` would emit its FIN here; the pure ACK must precede it.
        conn.relay_eof = true;
        wake_flow(&stack, flow);

        let mut tx = Vec::new();
        let mut accepted = Vec::new();
        stack.poll(1000, &mut tx, &mut accepted);
        assert_eq!(tx.len(), 2, "pure ACK then FIN, nothing else");
        let first = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
        assert_eq!(first.flags, TCP_ACK, "first packet is the pure ACK");
        assert!(first.payload.is_empty());
        let second = parse_tcp(parse_ip(&tx[1]).expect("ip").payload).expect("tcp");
        assert_ne!(
            second.flags & TCP_FIN,
            0,
            "second packet is the FIN from flush_tx"
        );
        let conn = stack.conns.get(&flow).expect("conn");
        assert!(conn.fin_sent);
        assert_eq!(conn.state, TcpState::FinWait1);
    }

    #[test]
    fn tier_classification_boundaries_and_byte_counters() {
        let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
        let _keep = establish(&mut stack, 44_001, 443, 1000, 10);
        let flow = flow_key(44_001, 443);
        let conn = stack.conns.get_mut(&flow).expect("conn");
        conn.total_bytes_transferred = INTERACTIVE_FLOW_BYTE_LIMIT - 1;
        assert_eq!(
            conn.scheduler_tier(),
            1,
            "one byte under the limit is Tier 1"
        );
        conn.total_bytes_transferred = INTERACTIVE_FLOW_BYTE_LIMIT;
        assert_eq!(conn.scheduler_tier(), 2, "at the limit is Tier 2");
        conn.need_ack = true;
        assert_eq!(
            conn.scheduler_tier(),
            0,
            "pure ACK with nothing unsent is Tier 0"
        );
        conn.tx_buf.extend(vec![1u8; 16]);
        assert_eq!(
            conn.scheduler_tier(),
            2,
            "unsent payload demotes the ACK case"
        );
        conn.state = TcpState::SynReceived;
        assert_eq!(conn.scheduler_tier(), 0, "control state is Tier 0");
        conn.state = TcpState::Established;
        conn.tx_buf.clear();
        conn.need_ack = false;
        conn.total_bytes_transferred = 0;

        // `flush_tx` counts sent payload bytes.
        conn.tx_buf.extend(vec![3u8; 1000]);
        let mut tx = Vec::new();
        let mut tx_pool: Vec<Vec<u8>> = Vec::new();
        conn.flush_tx(100, &mut tx, &mut tx_pool, FLOW_TX_BYTES_PER_POLL);
        assert_eq!(payload_bytes_for(&tx, 44_001), 1000);
        assert_eq!(conn.total_bytes_transferred, 1000);

        // `drain_from_relay` must not count download bytes: `flush_tx`
        // counts them once when sent, otherwise 32 KiB would count twice
        // and hit the 64 KiB limit at half the real transfer.
        let (relay_tx, relay_rx) = mpsc::channel(4);
        conn.from_relay = Some(relay_rx);
        conn.max_snd_buf = conn.tx_buf.len() + 10;
        relay_tx
            .try_send(vec![7u8; 100])
            .expect("queued relay chunk");
        let pool = RelayBufPool::new();
        conn.drain_from_relay(110, &pool);
        assert_eq!(
            conn.total_bytes_transferred, 1000,
            "draining into tx_buf does not count download bytes"
        );
        assert!(conn.relay_pending.is_some(), "remainder retained");
        conn.max_snd_buf = 4096;
        conn.drain_from_relay(120, &pool);
        assert_eq!(
            conn.total_bytes_transferred, 1000,
            "accepted remainder still counts only when flush_tx sends it"
        );
        assert!(conn.relay_pending.is_none());
    }

    #[test]
    fn bulk_upload_counts_once_and_transitions_to_tier2() {
        let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
        let _keep = establish(&mut stack, 45_001, 443, 1000, 10);
        let flow = flow_key(45_001, 443);
        let conn = stack.conns.get_mut(&flow).expect("conn");
        assert_eq!(conn.scheduler_tier(), 1, "starts interactive");
        let (to_relay_tx, mut to_relay_rx) = mpsc::channel(4);
        conn.to_relay = Some(to_relay_tx);
        conn.rcv_coalesce
            .extend(vec![0x5au8; INTERACTIVE_FLOW_BYTE_LIMIT as usize]);
        conn.flush_rcv_to_relay();
        assert_eq!(
            conn.total_bytes_transferred, INTERACTIVE_FLOW_BYTE_LIMIT,
            "upload counted once at relay acceptance"
        );
        assert_eq!(conn.scheduler_tier(), 2, "bulk upload is Tier 2");
        let chunk = to_relay_rx.try_recv().expect("upload chunk in relay");
        assert_eq!(chunk.len() as u64, INTERACTIVE_FLOW_BYTE_LIMIT);
        conn.flush_rcv_to_relay();
        assert_eq!(
            conn.total_bytes_transferred, INTERACTIVE_FLOW_BYTE_LIMIT,
            "an empty flush does not recount"
        );
    }

    #[test]
    fn idle_decay_restores_tier1_after_five_seconds_idle() {
        let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
        let _keep = establish(&mut stack, 46_001, 443, 1000, 10);
        let flow = flow_key(46_001, 443);
        let conn = stack.conns.get_mut(&flow).expect("conn");
        conn.total_bytes_transferred = INTERACTIVE_FLOW_BYTE_LIMIT;
        conn.last_activity_ms = 1000;
        wake_flow(&stack, flow);
        let mut tx = Vec::new();
        let mut accepted = Vec::new();
        stack.poll(1000 + INTERACTIVE_IDLE_DECAY_MS - 1, &mut tx, &mut accepted);
        let conn = stack.conns.get(&flow).expect("conn");
        assert_eq!(
            conn.total_bytes_transferred, INTERACTIVE_FLOW_BYTE_LIMIT,
            "no decay before the idle threshold"
        );
        assert_eq!(conn.scheduler_tier(), 2);
        wake_flow(&stack, flow);
        tx.clear();
        stack.poll(1000 + INTERACTIVE_IDLE_DECAY_MS, &mut tx, &mut accepted);
        let conn = stack.conns.get(&flow).expect("conn");
        assert_eq!(conn.total_bytes_transferred, 0, "idle gap resets the total");
        assert_eq!(conn.scheduler_tier(), 1, "resumed burst is Tier 1 again");
    }

    #[test]
    fn idle_buf_shrink_deadline_is_one_shot() {
        let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
        let _keep = establish(&mut stack, 48_001, 443, 1000, 10);
        let conn = stack.conns.get_mut(&flow_key(48_001, 443)).expect("conn");

        // Empty but oversized buffers after a burst: the shrink deadline is
        // armed at last activity + 5 s, ahead of the idle timeout.
        conn.tx_buf
            .extend(vec![0u8; IDLE_TX_BUF_SHRINK_THRESHOLD + 1]);
        conn.tx_buf.clear();
        conn.rcv_coalesce.reserve(4096);
        assert!(conn.needs_idle_buf_shrink());
        let last = conn.last_activity_ms;
        assert_eq!(
            conn.next_deadline_ms(300_000),
            Some(last + IDLE_BUF_SHRINK_AFTER_MS),
            "shrink deadline must be scheduled while empty+oversized"
        );

        // Shrinking at the deadline disarms it: only the idle timeout
        // remains, so an idle flow gets no periodic wakeups.
        conn.shrink_idle_bufs(last + IDLE_BUF_SHRINK_AFTER_MS);
        assert!(!conn.needs_idle_buf_shrink());
        assert_eq!(conn.next_deadline_ms(300_000), Some(last + 300_000));
    }

    #[test]
    fn clear_spare_pools_drops_tx_and_relay_buffers_and_stays_usable() {
        let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
        stack.recycle_tx_buf(vec![0u8; 8192]);
        stack.relay_pool.put(vec![0u8; 8192]);
        assert_eq!(stack.tx_buf_pool.len(), 1);

        stack.clear_spare_pools();
        assert!(stack.tx_buf_pool.is_empty(), "tx packet pool dropped");
        assert_eq!(
            stack.tx_buf_pool.capacity(),
            0,
            "tx pool capacity is released, not merely emptied"
        );
        assert!(stack.relay_pool.is_empty(), "relay pool dropped");
        assert!(
            stack.relay_pool.take_at_least(1).is_none(),
            "relay pool dropped"
        );

        // Both pools keep working after the clear.
        stack.recycle_tx_buf(vec![0u8; 8192]);
        assert_eq!(stack.tx_buf_pool.len(), 1);
        stack.relay_pool.put(vec![0u8; 8192]);
        let buf = stack
            .relay_pool
            .take_at_least(8192)
            .expect("relay pool usable after clear");
        assert!(buf.is_empty() && buf.capacity() >= 8192);

        // Empty flow containers release peak capacity on clear and
        // regrow on demand; non-empty ones are untouched (covered by
        // `quiet_flow_gate_uses_last_activity_and_clear_preserves_silent_flow`).
        stack.conns.reserve(512);
        stack.timers.reserve(512);
        stack.pending_tx.reserve(512);
        stack.poll_batch.reserve(512);
        stack.poll_scratch_tier0.reserve(512);
        stack.poll_scratch_tier1.reserve(512);
        stack.poll_scratch_tier2.reserve(512);
        stack.clear_spare_pools();
        assert_eq!(stack.conns.capacity(), 0);
        assert_eq!(stack.timers.capacity(), 0);
        assert_eq!(stack.pending_tx.capacity(), 0);
        assert_eq!(stack.poll_batch.capacity(), 0);
        assert_eq!(stack.poll_scratch_tier0.capacity(), 0);
        assert_eq!(stack.poll_scratch_tier1.capacity(), 0);
        assert_eq!(stack.poll_scratch_tier2.capacity(), 0);
        stack.poll_batch.push(flow_key(47_102, 443));
        assert_eq!(stack.poll_batch.len(), 1);
    }

    #[test]
    fn quiet_flow_gate_uses_last_activity_and_clear_preserves_silent_flow() {
        let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
        let _stream = establish(&mut stack, 47_101, 443, 1000, 10);
        let key = flow_key(47_101, 443);
        let last = stack.conns[&key].last_activity_ms;
        let last_u = u64::try_from(last).expect("activity stamp is non-negative");
        // (b) Active within < 60 s: the flow still blocks reclaim.
        assert!(stack.has_tcp_flow_active_within(last_u, 60_000));
        assert!(stack.has_tcp_flow_active_within(last_u + 59_999, 60_000));
        // (a) Silent for >= 60 s: the flow no longer blocks reclaim,
        // even though it is still tracked as an active flow.
        assert!(!stack.has_tcp_flow_active_within(last_u + 60_000, 60_000));
        assert!(!stack.has_tcp_flow_active_within(last_u + 120_000, 60_000));
        assert_eq!(stack.active_tcp_flow_count(), 1);
        // Reclaiming the spare pools touches no flow state: the silent
        // flow survives with its activity stamp intact (no RST/reset).
        // Grow every flow container past baseline and keep each
        // non-empty: an unconditional `shrink_to_fit` on any of them
        // would drop its capacity and fail the equality below.
        stack.conns.reserve(512);
        stack.timers.reserve(512);
        stack.timers.push(Reverse((1, key)));
        stack.pending_tx.reserve(512);
        stack.pending_tx.push(vec![0u8; 16]);
        stack.poll_batch.reserve(512);
        stack.poll_batch.push(key);
        stack.poll_scratch_tier0.reserve(512);
        stack.poll_scratch_tier0.push(key);
        stack.poll_scratch_tier1.reserve(512);
        stack.poll_scratch_tier1.push(key);
        stack.poll_scratch_tier2.reserve(512);
        stack.poll_scratch_tier2.push(key);
        let capacities_before = (
            stack.conns.capacity(),
            stack.timers.capacity(),
            stack.pending_tx.capacity(),
            stack.poll_batch.capacity(),
            stack.poll_scratch_tier0.capacity(),
            stack.poll_scratch_tier1.capacity(),
            stack.poll_scratch_tier2.capacity(),
        );
        assert!(
            capacities_before.0 >= 512 && capacities_before.4 >= 512,
            "containers grew to peak before clear"
        );
        stack.recycle_tx_buf(vec![0u8; 8192]);
        assert!(stack.has_spare_pool_buffers());
        stack.clear_spare_pools();
        assert_eq!(
            (
                stack.conns.capacity(),
                stack.timers.capacity(),
                stack.pending_tx.capacity(),
                stack.poll_batch.capacity(),
                stack.poll_scratch_tier0.capacity(),
                stack.poll_scratch_tier1.capacity(),
                stack.poll_scratch_tier2.capacity(),
            ),
            capacities_before,
            "non-empty flow containers must keep capacity (no unconditional shrink)"
        );
        assert!(
            stack.conns.contains_key(&key),
            "silent flow must survive spare-pool reclaim"
        );
        assert_eq!(stack.conns[&key].last_activity_ms, last);
        // A stack with no flows at all never counts as active.
        let empty = ProxyTcpStack::new(TcpStackConfig::default());
        assert!(!empty.has_tcp_flow_active_within(0, 60_000));
    }

    #[test]
    fn silent_tier1_does_not_tighten_solo_tier2_quantum() {
        let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
        let _keep = [
            establish(&mut stack, 47_001, 443, 1000, 10),
            establish(&mut stack, 47_002, 443, 5000, 100),
        ];
        let conn = stack.conns.get_mut(&flow_key(47_001, 443)).expect("bulk");
        conn.mss = 8192;
        conn.total_bytes_transferred = 1 << 20;
        conn.tx_buf.extend(vec![0xbb; 2 * FLOW_TX_BYTES_PER_POLL]);
        // 47_002 is Tier 1 but silent: woken, it emits nothing this poll.
        wake_flow(&stack, flow_key(47_002, 443));
        wake_flow(&stack, flow_key(47_001, 443));
        let mut tx = Vec::new();
        let mut accepted = Vec::new();
        stack.poll(1000, &mut tx, &mut accepted);
        assert!(
            tx_dst_ports(&tx).iter().all(|&port| port == 47_001),
            "only the bulk flow emits"
        );
        assert_eq!(
            payload_bytes_for(&tx, 47_001),
            FLOW_TX_BYTES_PER_POLL,
            "full 256 KiB quantum retained beside a silent Tier-1 flow"
        );
    }
}

#[cfg(test)]
mod resumable_tests {
    use super::*;
    use std::net::Ipv4Addr;

    const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1));
    const SERVER: IpAddr = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));

    fn seg(src_port: u16, dst_port: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        build_ip_tcp_packet_slices(
            CLIENT,
            src_port,
            SERVER,
            dst_port,
            seq,
            ack,
            flags,
            65_535,
            &[],
            payload,
            &[],
        )
        .expect("build seg")
    }

    fn flow_key(src_port: u16, dst_port: u16) -> FlowKey {
        (CLIENT, src_port, SERVER, dst_port)
    }

    fn establish(
        stack: &mut ProxyTcpStack,
        src_port: u16,
        dst_port: u16,
        client_isn: u32,
        now_ms: i64,
    ) -> (AcceptedTcpStream, u32) {
        let mss_bytes = 1460u16.to_be_bytes();
        let syn = build_ip_tcp_packet_slices(
            CLIENT,
            src_port,
            SERVER,
            dst_port,
            client_isn,
            0,
            TCP_SYN,
            65_535,
            &[2, 4, mss_bytes[0], mss_bytes[1], 1, 3, 3, 6],
            &[],
            &[],
        )
        .expect("build SYN");
        let _ = stack.push_ip_tcp(&syn);
        let mut tx = Vec::new();
        let mut accepted = Vec::new();
        stack.poll(now_ms, &mut tx, &mut accepted);
        let syn_ack = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
        let srv_isn = syn_ack.seq;
        let _ = stack.push_ip_tcp(&seg(
            src_port,
            dst_port,
            client_isn.wrapping_add(1),
            srv_isn.wrapping_add(1),
            TCP_ACK,
            &[],
        ));
        stack.poll(now_ms + 10, &mut tx, &mut accepted);
        assert_eq!(accepted.len(), 1, "flow must be accepted");
        (accepted.pop().expect("accepted stream"), srv_isn)
    }

    fn rst_count(tx: &[Vec<u8>], src_port: u16) -> usize {
        tx.iter()
            .filter_map(|pkt| parse_tcp(parse_ip(pkt).expect("ip").payload))
            .filter(|segment| segment.dst_port == src_port && segment.flags & TCP_RST != 0)
            .count()
    }

    fn payload_for(tx: &[Vec<u8>], src_port: u16) -> Vec<u8> {
        let mut out = Vec::new();
        for pkt in tx {
            let segment = parse_tcp(parse_ip(pkt).expect("ip").payload).expect("tcp");
            if segment.dst_port == src_port {
                out.extend_from_slice(segment.payload);
            }
        }
        out
    }

    #[test]
    fn default_resumable_ports_are_push_ports_plus_ssh() {
        for port in [5222_u16, 5223, 5228, 5229, 5230, 8883, 1883, 22] {
            assert!(
                is_default_resumable_port(port),
                "port {port} must be resumable"
            );
            assert!(
                is_resumable_port(port, &[]),
                "port {port} must be resumable"
            );
        }
        for port in [443_u16, 80, 53] {
            assert!(
                !is_default_resumable_port(port),
                "port {port} must not default"
            );
            assert!(
                !is_resumable_port(port, &[]),
                "port {port} must not be resumable"
            );
        }
        assert!(is_resumable_port(8443, &[8443]), "extra allowlist port");
        assert!(!is_resumable_port(8443, &[]), "8443 needs the allowlist");
        assert!(
            !is_resumable_port(443, &[8443]),
            "allowlist must not widen 443"
        );
    }

    #[test]
    fn reset_non_resumable_preserves_marked_flow_and_abort_still_rsts() {
        let mut stack = ProxyTcpStack::new(TcpStackConfig::mobile());
        let (bulk, _srv_bulk) = establish(&mut stack, 43_001, 443, 1000, 10);
        let (push, srv_push) = establish(&mut stack, 43_002, 5222, 5000, 30);
        assert!(!push.is_resumable(), "new flows start non-resumable");
        push.mark_resumable();
        assert!(push.is_resumable());
        assert!(stack.conns[&flow_key(43_002, 5222)].is_resumable());

        let (mut reader, mut writer) = push.stream.into_split();
        assert!(
            writer.is_resumable(),
            "split halves share the resumable flag"
        );

        let mut tx = Vec::new();
        stack.reset_non_resumable(&mut tx);
        assert_eq!(rst_count(&tx, 43_001), 1, "non-resumable 443 must RST");
        assert_eq!(rst_count(&tx, 43_002), 0, "resumable 5222 must survive");
        assert!(!stack.conns.contains_key(&flow_key(43_001, 443)));
        assert!(stack.conns.contains_key(&flow_key(43_002, 5222)));
        assert_eq!(stack.conns.len(), 1);

        // Peer-to-proxy data still flows on the preserved connection.
        let _ = stack.push_ip_tcp(&seg(
            43_002,
            5222,
            5001,
            srv_push.wrapping_add(1),
            TCP_ACK | TCP_PSH,
            b"hello",
        ));
        let mut accepted = Vec::new();
        stack.poll(100, &mut tx, &mut accepted);
        let mut chunk = reader.try_recv_chunk().expect("preserved flow delivers");
        assert_eq!(chunk.data(), b"hello");
        assert_eq!(chunk.accept(5), 5);

        // Proxy-to-peer data still flows too.
        tx.clear();
        assert!(writer.try_send_chunk(b"pong".to_vec()).is_ok());
        stack.poll(110, &mut tx, &mut accepted);
        assert_eq!(payload_for(&tx, 43_002), b"pong");

        // Clearing the mark makes the next selective reset RST the flow.
        writer.clear_resumable();
        assert!(!writer.is_resumable());
        tx.clear();
        stack.reset_non_resumable(&mut tx);
        assert_eq!(rst_count(&tx, 43_002), 1, "cleared flow must RST");
        assert!(stack.conns.is_empty());
        drop(reader);
        drop(writer);

        // `abort()` on a still-resumable flow emits RST on the next poll.
        let (ssh, _srv_ssh) = establish(&mut stack, 43_003, 22, 9000, 200);
        ssh.mark_resumable();
        let (_ssh_reader, mut ssh_writer) = ssh.stream.into_split();
        ssh_writer.abort();
        tx.clear();
        stack.poll(300, &mut tx, &mut accepted);
        assert_eq!(
            rst_count(&tx, 43_003),
            1,
            "abort must RST the resumable flow"
        );
        assert!(!stack.conns.contains_key(&flow_key(43_003, 22)));
        drop(bulk);
    }

    #[test]
    fn reset_all_reclaims_peak_capacity_and_stack_stays_usable() {
        let mut stack = ProxyTcpStack::new(TcpStackConfig::mobile());
        let _keep = [
            establish(&mut stack, 44_001, 443, 1000, 10).0,
            establish(&mut stack, 44_002, 443, 5000, 30).0,
        ];
        // Grow every peak-retained container past its baseline capacity.
        stack.conns.reserve(512);
        for i in 0..256 {
            stack.timers.push(Reverse((i, flow_key(44_001, 443))));
        }
        stack.pending_tx.push(vec![0u8; 4096]);
        stack.poll_batch.reserve(512);
        stack.poll_batch.push(flow_key(44_001, 443));
        stack.poll_scratch_tier0.reserve(512);
        stack.poll_scratch_tier1.reserve(512);
        stack.poll_scratch_tier2.reserve(512);
        stack
            .dirty
            .queue
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .reserve(128);
        for _ in 0..4 {
            stack.recycle_tx_buf(vec![0u8; 8192]);
        }
        stack.relay_pool.put(vec![0u8; 8192]);
        assert!(stack.conns.capacity() >= 512, "conns grew to peak");
        assert!(stack.timers.capacity() >= 256, "timers grew to peak");
        assert!(stack.poll_batch.capacity() >= 512, "poll batch grew");
        assert!(stack.poll_scratch_tier0.capacity() >= 512);
        assert!(stack.poll_scratch_tier1.capacity() >= 512);
        assert!(stack.poll_scratch_tier2.capacity() >= 512);
        assert!(
            stack
                .dirty
                .queue
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .capacity()
                >= 128,
            "dirty queue grew to peak"
        );
        assert_eq!(stack.tx_buf_pool.len(), 4);

        let mut tx = Vec::new();
        stack.reset_all(&mut tx);
        assert_eq!(rst_count(&tx, 44_001), 1, "reset RSTs the first flow");
        assert_eq!(rst_count(&tx, 44_002), 1, "reset RSTs the second flow");
        assert!(
            stack.conns.is_empty() && stack.conns.capacity() == 0,
            "conns capacity reclaimed"
        );
        assert!(
            stack.timers.is_empty() && stack.timers.capacity() == 0,
            "timer heap capacity reclaimed"
        );
        assert!(
            stack.pending_tx.is_empty() && stack.pending_tx.capacity() == 0,
            "pending TX capacity reclaimed"
        );
        assert_eq!(stack.poll_batch.capacity(), 0, "poll batch reclaimed");
        assert_eq!(stack.poll_scratch_tier0.capacity(), 0);
        assert_eq!(stack.poll_scratch_tier1.capacity(), 0);
        assert_eq!(stack.poll_scratch_tier2.capacity(), 0);
        assert_eq!(
            stack
                .dirty
                .queue
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .capacity(),
            0,
            "dirty queue capacity reclaimed"
        );
        assert!(
            stack.tx_buf_pool.is_empty() && stack.tx_buf_pool.capacity() == 0,
            "spare TX packet buffers reclaimed"
        );
        assert!(
            stack.relay_pool.take_at_least(1).is_none(),
            "spare relay buffers reclaimed"
        );
        assert_eq!(stack.reserved_budget_bytes, 0);

        // The stack stays reusable: a fresh handshake completes afterward
        // and the pools refill on demand.
        let (_reused, _isn) = establish(&mut stack, 44_003, 443, 9000, 500);
        stack.recycle_tx_buf(vec![0u8; 8192]);
        assert_eq!(stack.tx_buf_pool.len(), 1);
        drop(_keep);
    }
}

#[cfg(test)]
mod idle_window_reclaim_tests {
    use super::*;
    use std::net::Ipv4Addr;

    const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1));
    const SERVER: IpAddr = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));

    fn syn(src_port: u16, seq: u32) -> Vec<u8> {
        build_ip_tcp_packet_slices(
            CLIENT,
            src_port,
            SERVER,
            443,
            seq,
            0,
            TCP_SYN,
            65_535,
            &[],
            &[],
            &[],
        )
        .expect("build SYN")
    }

    fn rst_for(tx: &[Vec<u8>], dst_port: u16) -> usize {
        tx.iter()
            .filter_map(|pkt| parse_tcp(parse_ip(pkt).expect("ip").payload))
            .filter(|seg| seg.dst_port == dst_port && seg.flags & TCP_RST != 0)
            .count()
    }

    /// A SYN that finds the global window budget exhausted by grown caps
    /// reclaims idle (>=5 s) reservations in `insert_new_conn` and is
    /// admitted, instead of being RST while idle flows keep the bytes.
    #[test]
    fn new_syn_reclaims_idle_grown_window_reservations_instead_of_rst() {
        let config = TcpStackConfig {
            max_connections: 8,
            socket_buffer_bytes: MIN_TCP_BUF,
            ..TcpStackConfig::default()
        };
        let budget = config.global_buf_budget();
        assert_eq!(budget, 8 * MIN_TCP_BUF * 2);
        let mut stack = ProxyTcpStack::new(config);
        let mut tx = Vec::new();
        let mut accepted = Vec::new();
        for (port, seq) in [(50_001u16, 1000u32), (50_002u16, 2000u32)] {
            let _ = stack.push_ip_tcp(&syn(port, seq));
            stack.poll(100, &mut tx, &mut accepted);
        }
        tx.clear();
        assert_eq!(stack.conns.len(), 2);

        // Grow both directions of both flows to the per-flow cap
        // (budget/4) through the production growth reservers.
        let mut reserved = std::mem::take(&mut stack.reserved_budget_bytes);
        for conn in stack.conns.values_mut() {
            while ProxyTcpStack::try_grow_snd_buf(&mut reserved, budget, conn) {}
            while ProxyTcpStack::try_grow_rcv_buf(&mut reserved, budget, conn) {}
        }
        stack.reserved_budget_bytes = reserved;
        for conn in stack.conns.values() {
            assert_eq!(conn.max_snd_buf, budget / 4, "grown to cap");
            assert_eq!(conn.max_rcv_buf, budget / 4, "grown to cap");
        }
        assert_eq!(stack.reserved_budget_bytes, budget, "budget exhausted");

        // Idle both flows past the 5 s decay threshold. Clear their timer
        // heap entries so the intervening poll cannot wake and decay them
        // itself; only the SYN insertion pass below can then reclaim.
        stack.timers.clear();
        for conn in stack.conns.values_mut() {
            conn.last_activity_ms = 100;
            conn.heap_deadline_ms = None;
            conn.rto_deadline_ms = None;
        }
        let now_ms = 100 + IDLE_BUF_SHRINK_AFTER_MS + 1_000;
        stack.poll(now_ms, &mut tx, &mut accepted);
        tx.clear();
        assert_eq!(
            stack.reserved_budget_bytes, budget,
            "poll alone did not reclaim"
        );

        let _ = stack.push_ip_tcp(&syn(50_003, 3000));
        stack.poll(now_ms, &mut tx, &mut accepted);
        let new_flow: FlowKey = (CLIENT, 50_003, SERVER, 443);
        assert!(
            stack.conns.contains_key(&new_flow),
            "new SYN must be admitted after idle reclamation"
        );
        assert_eq!(rst_for(&tx, 50_003), 0, "new SYN must not be RST");
        for port in [50_001u16, 50_002u16] {
            let old = stack
                .conns
                .get(&(CLIENT, port, SERVER, 443))
                .expect("old flow");
            assert_eq!(old.max_snd_buf, budget / 8, "idle send cap halved");
            assert_eq!(old.max_rcv_buf, budget / 8, "idle receive cap halved");
        }
    }
}
