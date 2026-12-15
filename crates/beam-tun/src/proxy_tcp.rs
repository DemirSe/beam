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
    IP_PROTO_TCP, TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, build_ip_tcp_packet_slices,
    build_ip_tcp_packet_slices_into, parse_ip, parse_tcp, parse_tcp_syn_options,
};
use crate::ratelimit::RateLimiter;
use crate::stack::{
    AcceptedTcpStream, FlowWaker, NetStack, RelayBufPool, TcpStackConfig, TunTcpStream,
};
use crate::stats::DropCounters;

const OUR_WSCALE: u8 = 7; // 128x multiplier -> up to ~8 MiB window; capped at max_rcv_buf
const MIN_TCP_BUF: usize = 64 * 1024;
const MAX_TCP_BUF: usize = 8 * 1024 * 1024;
const MAX_OOO_SEGMENTS: usize = 256;
const STREAM_CHANNEL_CAP: usize = 16;
/// Upper bound on relay -> stack reply bytes queued per flow on mobile profiles
/// (`socket_buffer_bytes <= 128 KiB`). This is charged on top of the two socket buffers.
pub(crate) const S2C_QUEUE_BYTES_PER_FLOW: usize = 64 * 1024;
/// Upper bound on relay -> stack reply bytes queued per flow on desktop profiles
/// (`socket_buffer_bytes > 128 KiB`), giving 4 pipelined 64 KiB chunks so the
/// upstream reader never stalls in lockstep with the TUN packet engine.
pub(crate) const S2C_DESKTOP_QUEUE_BYTES_PER_FLOW: usize = 256 * 1024;
/// Relay read chunk size. Keep in sync with `engine::S2C_READ_BUF_BYTES`.
#[cfg(target_os = "android")]
pub(crate) const S2C_READ_CHUNK_BYTES: usize = 16 * 1024;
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
/// Upper bound on recycled outbound IP/TCP packet buffers held by [`ProxyTcpStack`].
/// Android keeps 128 entries (<= 512 KiB worst case); desktop keeps 1024 entries
/// (~1.5 MiB at 1500 B MTU) so multi-flow high-BDP bursts never churn heap allocations.
#[cfg(target_os = "android")]
const TX_BUF_POOL_MAX: usize = 128;
#[cfg(not(target_os = "android"))]
const TX_BUF_POOL_MAX: usize = 1024;
/// Do not retain oversized buffers in `tx_buf_pool`.
const TX_BUF_MAX_RETAIN_CAP: usize = 4096;
const INITIAL_RTO_MS: i64 = 200;
const MAX_RTO_MS: i64 = 4_000;
/// Data retransmit ceiling: 200 ms doubling to the 4 s cap, 20 retransmits
/// cover about 66 s, so a brief network flap or handover does not RST a flow
/// that is still being used.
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
/// Mobile adaptive buffer threshold: flows admitted above 128 on high-RAM mobile
/// profiles use half the per-socket buffer (64 KiB) to preserve the native RAM ceiling.
const ADAPTIVE_BUF_HALVE_FLOW_THRESHOLD: usize = 128;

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
/// MQTT TLS (`8883`) never receive spurious RSTs or enter reconnect backoff.
const fn is_protected_push_port(dst_port: u16) -> bool {
    matches!(dst_port, 5222 | 5223 | 5228 | 5229 | 5230 | 8883)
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
    fin_sent: bool,
    fin_seq: u32,
    dup_acks: u8,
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
    relay_pool: Arc<RelayBufPool>,
}

impl TcpConn {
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
        self.last_advertised_wnd = u32::from(wnd_scaled) << self.our_wscale;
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
        self.last_advertised_wnd = u32::from(wnd_scaled) << self.our_wscale;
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
        // must not allocate an options `Vec`.
        let mut options_buf = [0u8; 8];
        options_buf[..4].copy_from_slice(&[2, 4, mss_bytes[0], mss_bytes[1]]);
        if self.our_wscale > 0 {
            options_buf[4..].copy_from_slice(&[1, 3, 3, self.our_wscale]);
        }
        let options: &[u8] = if self.our_wscale > 0 {
            &options_buf
        } else {
            &options_buf[..4]
        };
        // RFC 7323 §2.2: the Window field in a SYN / SYN+ACK segment MUST NOT be scaled.
        let unscaled_wnd = self.rcv_wnd_bytes().min(u32::from(u16::MAX)) as u16;
        self.last_advertised_wnd = u32::from(unscaled_wnd);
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

    /// Releases oversized empty per-flow buffers once the connection has been
    /// quiet past `IDLE_BUF_SHRINK_AFTER_MS`. Opportunistic only — never arms a
    /// timer or causes a Doze wakeup.
    fn shrink_idle_bufs(&mut self, now_ms: i64) {
        if self.tx_buf.is_empty()
            && self.tx_buf.capacity() > IDLE_TX_BUF_SHRINK_THRESHOLD
            && now_ms.saturating_sub(self.last_activity_ms) >= IDLE_BUF_SHRINK_AFTER_MS
        {
            self.tx_buf.shrink_to(0);
        }
        if self.pending_to_relay.is_empty() && self.pending_to_relay.capacity() > 16 {
            self.pending_to_relay.shrink_to(0);
        }
        if self.rcv_coalesce.is_empty()
            && self.rcv_coalesce.capacity() > 0
            && now_ms.saturating_sub(self.last_activity_ms) >= IDLE_BUF_SHRINK_AFTER_MS
        {
            self.rcv_coalesce.shrink_to(0);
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
            self.process_ack(seg.seq, seg.ack, seg.window, now_ms, tx_out, tx_pool);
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

    fn process_ack(
        &mut self,
        seg_seq: u32,
        ack: u32,
        raw_window: u16,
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
            }
            return;
        }

        let advance = ack.wrapping_sub(self.snd_una) as i32;
        let in_flight = self.snd_nxt.wrapping_sub(self.snd_una) as i32;

        if advance > 0 && advance <= in_flight {
            let mut acked = advance as usize;
            let data_acked = acked.min(self.tx_buf.len());
            self.tx_buf.drain(..data_acked);
            acked -= data_acked;

            self.snd_una = ack;
            self.dup_acks = 0;
            self.rto_ms = INITIAL_RTO_MS;
            self.retries = 0;

            if self.snd_una == self.snd_nxt {
                self.rto_deadline_ms = None;
            } else {
                self.rto_deadline_ms = Some(now_ms + self.rto_ms);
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
            if self.dup_acks == 3 {
                let len = self.tx_buf.len().min(self.mss);
                let rcv_wnd_bytes = self.rcv_wnd_bytes();
                self.emit_tx_segment(
                    0,
                    len,
                    TCP_ACK | TCP_PSH,
                    self.snd_una,
                    rcv_wnd_bytes,
                    tx_out,
                    Some(tx_pool),
                );
                self.rto_deadline_ms = Some(now_ms + self.rto_ms);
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

    fn flush_tx(&mut self, now_ms: i64, tx_out: &mut Vec<Vec<u8>>, tx_pool: &mut Vec<Vec<u8>>) {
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
            if sent_segments >= FLOW_TX_SEGMENTS_PER_POLL || sent_bytes >= FLOW_TX_BYTES_PER_POLL {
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
            self.snd_nxt = self.snd_nxt.wrapping_add(sent as u32);
            self.need_ack = false;
            if self.rto_deadline_ms.is_none() {
                self.rto_deadline_ms = Some(now_ms + self.rto_ms);
            }
        }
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

    fn next_deadline_ms(&self, idle_timeout_ms: i64) -> Option<i64> {
        if self.state == TcpState::Closed {
            return None;
        }
        let idle_deadline = matches!(self.state, TcpState::Established | TcpState::CloseWait)
            .then_some(self.last_activity_ms.saturating_add(idle_timeout_ms));
        [
            self.rto_deadline_ms,
            self.persist_deadline_ms,
            self.state_deadline_ms,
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
        // cannot leak indefinitely.
        if matches!(self.state, TcpState::Established | TcpState::CloseWait)
            && now_ms.saturating_sub(self.last_activity_ms) >= idle_timeout_ms
        {
            self.send_rst(self.snd_nxt, tx_out);
            return;
        }

        // Zero-window persist probe. Probes are spaced by at most `MAX_RTO_MS`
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
            self.persist_ms = (self.persist_ms * 2).min(MAX_RTO_MS);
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
            self.rto_ms = (self.rto_ms * 2).min(MAX_RTO_MS);
            self.rto_deadline_ms = Some(now_ms + self.rto_ms);

            match self.state {
                TcpState::SynReceived => {
                    self.send_syn_ack(now_ms, tx_out);
                }
                TcpState::Established
                | TcpState::CloseWait
                | TcpState::FinWait1
                | TcpState::Closing
                | TcpState::LastAck => {
                    if !self.tx_buf.is_empty() {
                        let len = self.tx_buf.len().min(self.mss);
                        let rcv_wnd_bytes = self.rcv_wnd_bytes();
                        self.emit_tx_segment(
                            0,
                            len,
                            TCP_ACK | TCP_PSH,
                            self.snd_una,
                            rcv_wnd_bytes,
                            tx_out,
                            Some(tx_pool),
                        );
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
    relay_pool: Arc<RelayBufPool>,
    tx_buf_pool: Vec<Vec<u8>>,
    drops: Option<Arc<DropCounters>>,
    #[cfg(test)]
    last_poll_count: usize,
    #[cfg(test)]
    last_evict_candidates: usize,
}

impl ProxyTcpStack {
    /// Creates a new custom proxy TCP stack.
    pub fn new(config: TcpStackConfig) -> Self {
        Self {
            config,
            conns: HashMap::new(),
            pending_tx: Vec::with_capacity(64),
            last_now_ms: 0,
            dirty: Arc::new(DirtyFlowQueue {
                queue: Mutex::new(VecDeque::with_capacity(64)),
                waker: Arc::new(Notify::new()),
            }),
            timers: BinaryHeap::new(),
            poll_batch: Vec::with_capacity(64),
            relay_pool: RelayBufPool::new(),
            tx_buf_pool: Vec::with_capacity(64),
            drops: None,
            #[cfg(test)]
            last_poll_count: 0,
            #[cfg(test)]
            last_evict_candidates: 0,
        }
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
            victim.aborted.store(true, Ordering::Release);
            victim.send_rst(victim.snd_nxt, tx_out);
            // No batch surgery: the poll pass skips a batch entry whose flow is
            // gone or already polled, so eviction stays O(1) instead of O(batch).
            // Dropping `victim` closes `to_relay`/`from_relay`, waking and
            // tearing down any attached Tokio relay task and upstream socket.
            drop(victim);
            return (true, examined);
        }
        (false, examined)
    }

    /// Creates a socket for a pure SYN, or answers `RST|ACK` when the connection
    /// table is full. Returns `(inserted, eviction candidates examined)`.
    #[allow(clippy::too_many_arguments)]
    fn insert_new_conn(
        config: &TcpStackConfig,
        conns: &mut HashMap<FlowKey, TcpConn>,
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
            let (evicted, examined) = Self::evict_one_stale_conn(conns, now_ms, tx_out);
            evict_examined = examined;
            if !evicted {
                note_conn_limit(drops, config.max_connections, &TCP_CONN_LIMIT_LOG);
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
                return (false, evict_examined);
            }
        }
        let (peer_mss, peer_wscale) = parse_tcp_syn_options(seg.options);
        let header_overhead = match ip.src_ip {
            IpAddr::V4(_) => 40,
            IpAddr::V6(_) => 60,
        };
        let max_mss = config.mtu.saturating_sub(header_overhead).clamp(536, 1460);
        let mss = peer_mss
            .map(|m| usize::from(m).clamp(536, max_mss))
            .unwrap_or(max_mss);
        let (our_wscale, negotiated_peer_wscale) = match peer_wscale {
            Some(ws) => (OUR_WSCALE, ws),
            None => (0, 0),
        };
        let iss = next_iss();
        let base_buf = config.socket_buffer_bytes.clamp(MIN_TCP_BUF, MAX_TCP_BUF);
        // On high-RAM mobile profiles (>128 flows, <=128 KiB base buffer), halve
        // the per-flow buffer above 128 concurrent flows so worst-case native RSS
        // stays tightly bounded without sacrificing local-TUN throughput (~1 Gbps).
        let max_buf = if conns.len() >= ADAPTIVE_BUF_HALVE_FLOW_THRESHOLD
            && config.max_connections > ADAPTIVE_BUF_HALVE_FLOW_THRESHOLD
            && config.socket_buffer_bytes <= 128 * 1024
        {
            (base_buf / 2).max(MIN_TCP_BUF)
        } else {
            base_buf
        };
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
            fin_sent: false,
            fin_seq: 0,
            dup_acks: 0,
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
            stale.send_rst(stale.snd_nxt, &mut self.pending_tx);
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
        for flow in poll_batch.drain(..) {
            let mut keep = false;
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
                        ),
                    });
                }

                if conn.aborted.load(Ordering::Acquire) {
                    if conn.state != TcpState::Closed {
                        conn.send_rst(conn.snd_nxt, tx_out);
                    }
                } else {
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
                    conn.drain_from_relay(now_ms, &self.relay_pool);
                    conn.flush_tx(now_ms, tx_out, &mut self.tx_buf_pool);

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

                    if conn.need_ack && conn.state != TcpState::Closed {
                        if let Some(pkt) = conn.build_packet_slices_pooled(
                            TCP_ACK,
                            &[],
                            &[],
                            &[],
                            conn.snd_nxt,
                            current_wnd,
                            Some(&mut self.tx_buf_pool),
                        ) {
                            tx_out.push(pkt);
                        }
                        conn.need_ack = false;
                    }

                    conn.check_timers(now_ms, idle_timeout_ms, tx_out, &mut self.tx_buf_pool);
                    keep = conn.state != TcpState::Closed;
                    if keep {
                        conn.shrink_idle_bufs(now_ms);
                        Self::schedule_conn_timer(&mut self.timers, flow, conn, idle_timeout_ms);
                    }
                }
            }
            if !keep {
                self.conns.remove(&flow);
            }
        }
        self.poll_batch = poll_batch;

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

    fn reset_all(&mut self, tx_out: &mut Vec<Vec<u8>>) {
        for (_, mut conn) in self.conns.drain() {
            conn.send_rst(conn.snd_nxt, tx_out);
        }
        self.pending_tx.clear();
        self.timers.clear();
        self.poll_batch.clear();
        self.dirty
            .queue
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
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
