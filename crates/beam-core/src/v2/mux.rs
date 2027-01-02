//! Multiplexed Beam v2 client wrapping [`V2Session`] and [`HybridChannelTracker`].
//!
//! Provides a reusable transport boundary for desktop and Android clients:
//! - One `Control` lane carries interactive TCP, UDP, and `Ping`/`Pong`.
//! - A lazy `Bulk` lane is opened on demand for high-throughput TCP streams so
//!   bulk transfers never compete with interactive traffic.
//! - Every queue, stream map, and pending ping map is strictly bounded.
//! - TCP writes apply async backpressure instead of returning `WouldBlock`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf, split};
use tokio::net::TcpStream;
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_rustls::client::TlsStream;

use super::client::{V2ClientConfig, V2ClientError, V2Session};
use super::direct::{DirectError, V2DirectTcpStream, open_direct_tcp_candidates};
use super::frame::{
    ChannelKind, CloseCode, Frame, MAX_TLS_ALIGNED_STREAM_PAYLOAD, TargetAddr,
    encode_frame_prefixed_vectored, read_frame_with_buf,
};
use super::keepalive::{
    AdaptiveKeepalive, DEFAULT_MAX_CONSECUTIVE_HIGH, HybridChannelTracker, PowerState,
};
use super::socket_budget::SocketBudgetGuard;
use super::{BULK_THRESHOLD_BYTES, MAX_FRAME_PAYLOAD, MAX_TARGET_LEN};

/// Bounded outbound frame queue capacity per priority lane.
///
/// 16 frames (256 KiB at the maximum frame size) batches one control write
/// without buffering a megabyte ahead of small interactive bytes on the same
/// lane.
const OUTBOUND_QUEUE: usize = 16;
/// Maximum frames encoded into one writer batch.
const WRITER_BATCH_MAX_FRAMES: usize = 16;
/// Soft byte cap for one writer batch before draining stops.
const WRITER_BATCH_MAX_BYTES: usize = 64 * 1024;
/// Bounded inbound TCP frame queue per stream.
const STREAM_RX_QUEUE: usize = 32;
/// Maximum time the lane reader waits for a full TCP stream inbound queue to
/// drain before resetting only that stream.
const STREAM_RX_BACKPRESSURE_DEADLINE: Duration = Duration::from_secs(1);
/// Re-check interval while waiting on a full TCP stream queue so a removed or
/// closed stream is noticed without waiting for the full deadline.
const STREAM_RX_BACKPRESSURE_RECHECK: Duration = Duration::from_millis(5);
/// Bounded inbound UDP reply queue per UDP stream.
const UDP_RX_QUEUE: usize = 64;
/// Maximum concurrent in-flight pings.
const MAX_PENDING_PINGS: usize = 32;
/// Control-lane stream slots reserved for DoH and interactive traffic.
pub const CONTROL_RESERVED_STREAMS: usize = 32;
/// Minimum automatic ping interval so a tiny `io_timeout` cannot hot-loop.
const MIN_AUTO_PING_INTERVAL: Duration = Duration::from_millis(10);
/// Minimum automatic pong deadline.
const MIN_AUTO_PING_TIMEOUT: Duration = Duration::from_millis(10);
/// Number of ping intervals tolerated before a pong deadline expires.
const KEEPALIVE_TIMEOUT_INTERVALS: u32 = 3;
/// Short backoff after a failed lazy `Bulk` connect so queued waiters fail
/// fast instead of running serial handshakes during an outage.
const BULK_CONNECT_FAILURE_BACKOFF: Duration = Duration::from_secs(1);
/// Coarse byte batching threshold for Control-routed TCP tracker updates.
const CONTROL_BYTES_FLUSH_THRESHOLD: usize = 16 * 1024;
/// Maximum pending coalesced `StreamClose` entries per lane.
///
/// At the cap the newest close is rejected; the server's idle timeout
/// reclaims any stream whose close is never delivered.
const CLOSE_DELIVERY_BACKLOG_MAX: usize = 256;
/// Maximum wait for writer space before re-checking lane state.
const CLOSE_DELIVERY_RETRY_WAIT: Duration = Duration::from_secs(1);
/// Control-routed TCP bytes that trigger one speculative Direct pre-open.
pub const DIRECT_PREOPEN_THRESHOLD_BYTES: usize = 192 * 1024;
/// Minimum observed Control-flow rate for a speculative Direct pre-open.
pub const DIRECT_PREOPEN_RATE_BYTES_PER_SEC: usize = 1024 * 1024;
/// Maximum priority UDP payload for a low-rate stream.
pub(crate) const UDP_PRIORITY_SMALL_PAYLOAD_MAX: usize = 512;
/// Maximum low-rate stream bytes in one second before UDP becomes bulk.
pub(crate) const UDP_PRIORITY_RATE_LIMIT_BYTES: usize = 256 * 1024;
/// Fixed rate window for UDP priority classification.
pub(crate) const UDP_PRIORITY_RATE_WINDOW: Duration = Duration::from_secs(1);
/// DNS and STUN UDP ports that stay priority while a stream is low-rate.
pub(crate) const UDP_PRIORITY_PORTS: [u16; 3] = [53, 3478, 5349];

/// Returns whether `bytes` over `elapsed` reaches the pre-open rate threshold.
pub fn direct_preopen_rate_high(bytes: usize, elapsed: Duration) -> bool {
    if bytes < DIRECT_PREOPEN_THRESHOLD_BYTES {
        return false;
    }
    if elapsed.is_zero() {
        return true;
    }
    let bytes_ns = u128::try_from(bytes)
        .unwrap_or(u128::MAX)
        .saturating_mul(1_000_000_000);
    let rate_ns = u128::try_from(DIRECT_PREOPEN_RATE_BYTES_PER_SEC)
        .unwrap_or(u128::MAX)
        .saturating_mul(elapsed.as_nanos());
    bytes_ns >= rate_ns
}

/// Deterministic UDP scheduling class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UdpClass {
    Priority,
    Bulk,
}

/// Bounded O(1) per-stream UDP classifier: only target port and payload length
/// are read. A fixed one-second byte window resets after idle.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct UdpPriorityTracker {
    window_start: Option<Instant>,
    window_bytes: usize,
}

impl UdpPriorityTracker {
    /// Classifies one datagram and updates the stream's bounded rate window.
    pub(crate) fn classify(&mut self, now: Instant, port: u16, len: usize) -> UdpClass {
        let start = *self.window_start.get_or_insert(now);
        if now.saturating_duration_since(start) >= UDP_PRIORITY_RATE_WINDOW {
            self.window_start = Some(now);
            self.window_bytes = 0;
        }
        let within_rate = self.window_bytes.saturating_add(len) <= UDP_PRIORITY_RATE_LIMIT_BYTES;
        self.window_bytes = self.window_bytes.saturating_add(len);
        let known_port = UDP_PRIORITY_PORTS.contains(&port);
        let small = len <= UDP_PRIORITY_SMALL_PAYLOAD_MAX;
        if within_rate && (known_port || small) {
            UdpClass::Priority
        } else {
            UdpClass::Bulk
        }
    }
}

fn target_port(target: &TargetAddr) -> u16 {
    match target {
        TargetAddr::Ipv4(_, port) | TargetAddr::Domain(_, port) => *port,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct KeepaliveTiming {
    interval: Duration,
    timeout: Duration,
    screen_off_interval: Duration,
}

/// Returns the next writer deadline, capped like Tokio timers.
fn writer_deadline(io_timeout: Duration) -> tokio::time::Instant {
    tokio::time::Instant::now() + io_timeout.min(Duration::from_secs(86_400 * 365 * 30))
}

/// Derives bounded automatic keepalive timing from the keepalive policy and
/// the configured I/O deadline.
fn keepalive_timing(io_timeout: Duration) -> KeepaliveTiming {
    let keepalive = AdaptiveKeepalive::default();
    let preferred_interval = keepalive.interval_for(PowerState::Active);
    let interval = if io_timeout.is_zero() {
        preferred_interval
    } else {
        preferred_interval
            .min(io_timeout / 2)
            .max(MIN_AUTO_PING_INTERVAL)
    };
    let timeout = interval
        .saturating_mul(KEEPALIVE_TIMEOUT_INTERVALS)
        .min(keepalive.timeout())
        .max(MIN_AUTO_PING_TIMEOUT);
    let screen_off_interval = keepalive.interval_for(PowerState::ScreenOff);
    KeepaliveTiming {
        interval,
        timeout,
        screen_off_interval,
    }
}

/// Shared keepalive power mode for the lanes of a v2 mux.
///
/// Active mode keeps the desktop timing unchanged. Screen-off mode uses the
/// long keepalive interval and never closes a lane on a pong timeout.
#[derive(Debug)]
pub struct KeepalivePower {
    screen_off: watch::Sender<bool>,
}

impl Default for KeepalivePower {
    fn default() -> Self {
        Self::new()
    }
}

impl KeepalivePower {
    /// Creates an active (screen-on) keepalive mode.
    pub fn new() -> Self {
        let (screen_off, _) = watch::channel(false);
        Self { screen_off }
    }

    /// Sets whether the host screen is off.
    pub fn set_screen_off(&self, screen_off: bool) {
        self.screen_off.send_if_modified(|current| {
            if *current == screen_off {
                false
            } else {
                *current = screen_off;
                true
            }
        });
    }

    /// Returns true while the host screen is off.
    pub fn is_screen_off(&self) -> bool {
        *self.screen_off.borrow()
    }

    fn subscribe(&self) -> watch::Receiver<bool> {
        self.screen_off.subscribe()
    }
}

type StreamMap = Arc<Mutex<HashMap<u32, StreamEntry>>>;
type ReserveFuture = Pin<
    Box<dyn Future<Output = Result<mpsc::OwnedPermit<Frame>, mpsc::error::SendError<()>>> + Send>,
>;
/// Callback fired once when a Control-routed TCP flow crosses the pre-open
/// threshold at a high enough rate.
pub type ControlFlowHook = Arc<dyn Fn(TargetAddr) + Send + Sync>;

/// Errors returned by [`V2MuxClient`].
#[derive(Debug, thiserror::Error)]
pub enum V2MuxError {
    /// Underlying session connect or handshake failure.
    #[error(transparent)]
    Client(#[from] V2ClientError),
    /// The lane is closed.
    #[error("v2 mux lane closed")]
    Closed,
    /// Active stream or pending ping capacity reached.
    #[error("v2 mux limit reached")]
    LimitReached,
    /// Outbound frame queue is temporarily full.
    #[error("v2 mux outbound queue full")]
    QueueFull,
    /// Ping deadline elapsed.
    #[error("v2 mux ping timed out")]
    Timeout,
    /// IPv6 targets are not supported by Beam v2.
    #[error("v2 target IPv6 is not supported")]
    Ipv6Unsupported,
    /// Target port is zero or otherwise invalid.
    #[error("v2 target is invalid")]
    InvalidTarget,
    /// Frame payload exceeds the protocol limit.
    #[error("v2 payload too large")]
    PayloadTooLarge,
}

/// One UDP reply datagram received on the control lane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2UdpReply {
    /// Client stream identifier echoed by the server.
    pub stream_id: u32,
    /// Peer address reported by the server.
    pub target: TargetAddr,
    /// Datagram payload bytes.
    pub data: Bytes,
}

impl TryFrom<SocketAddr> for TargetAddr {
    type Error = V2MuxError;

    fn try_from(addr: SocketAddr) -> Result<Self, Self::Error> {
        match addr {
            SocketAddr::V4(v4) if v4.port() != 0 => Ok(TargetAddr::Ipv4(*v4.ip(), v4.port())),
            SocketAddr::V4(_) => Err(V2MuxError::InvalidTarget),
            SocketAddr::V6(_) => Err(V2MuxError::Ipv6Unsupported),
        }
    }
}

/// Applies Control reservation only when the lane limit leaves room above it.
/// A tiny configured limit keeps working instead of rejecting all opens.
fn effective_control_reserve(limit: usize, reserve_slots: usize) -> usize {
    if limit > reserve_slots {
        reserve_slots
    } else {
        0
    }
}

fn validate_target_addr(target: &TargetAddr) -> Result<(), V2MuxError> {
    match target {
        TargetAddr::Ipv4(_, port) => {
            if *port == 0 {
                Err(V2MuxError::InvalidTarget)
            } else {
                Ok(())
            }
        }
        TargetAddr::Domain(domain, port) => {
            let invalid_domain = domain.is_empty()
                || domain.len() > MAX_TARGET_LEN
                || domain
                    .chars()
                    .any(|ch| ch.is_whitespace() || ch.is_control());
            if *port == 0 || invalid_domain {
                Err(V2MuxError::InvalidTarget)
            } else {
                Ok(())
            }
        }
    }
}

#[derive(Clone)]
enum StreamEvent {
    Data(Bytes),
    HalfClose,
    Udp(V2UdpReply),
    Close(CloseCode),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StreamKind {
    Tcp,
    Udp,
}

#[derive(Clone)]
struct StreamEntry {
    kind: StreamKind,
    tx: mpsc::Sender<StreamEvent>,
    closed: Arc<AtomicBool>,
    close_code: Arc<OnceLock<CloseCode>>,
}

impl StreamEntry {
    fn record_close(&self, code: CloseCode) {
        let _ = self.close_code.set(code);
    }
}

/// Removes a newly inserted TCP stream from its lane map unless disarmed.
struct StreamMapGuard {
    streams: StreamMap,
    stream_id: u32,
    armed: bool,
}

impl StreamMapGuard {
    fn new(streams: StreamMap, stream_id: u32) -> Self {
        Self {
            streams,
            stream_id,
            armed: true,
        }
    }

    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for StreamMapGuard {
    fn drop(&mut self) {
        if self.armed
            && let Ok(mut map) = self.streams.lock()
        {
            map.remove(&self.stream_id);
        }
    }
}

/// Tracks queued `StreamData` frames per stream so ordered control frames can
/// wait for their own stream's data without blocking the high-priority lane.
#[derive(Default)]
struct OutboundTracker {
    pending_data: Mutex<HashMap<u32, usize>>,
}

impl OutboundTracker {
    fn data_queued(&self, stream_id: u32) {
        let mut map = self
            .pending_data
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let count = map.entry(stream_id).or_insert(0);
        *count = count.saturating_add(1);
    }

    fn data_emitted(&self, stream_id: u32) {
        let mut map = self
            .pending_data
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let remove = match map.get_mut(&stream_id) {
            Some(count) if *count > 1 => {
                *count -= 1;
                false
            }
            Some(_) => true,
            None => false,
        };
        if remove {
            map.remove(&stream_id);
        }
    }

    fn has_pending_data(&self, stream_id: u32) -> bool {
        self.pending_data
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&stream_id)
            .is_some_and(|count| *count > 0)
    }
}

/// Sender side of the client lane's four-class outbound queues.
///
/// Control frames (`Ping`/`Pong`, `StreamOpen`, `StreamHalfClose`,
/// `StreamClose`) use `high`. Low-rate small/DNS/STUN UDP datagrams use
/// `udp_priority`; bulk-class UDP uses `udp_bulk`; `StreamData` uses `bulk`.
/// Each queue is bounded and keeps async backpressure.
#[derive(Clone)]
struct OutboundSender {
    high: mpsc::Sender<Frame>,
    udp_priority: mpsc::Sender<Frame>,
    udp_bulk: mpsc::Sender<Frame>,
    bulk: mpsc::Sender<Frame>,
    tracker: Arc<OutboundTracker>,
}

impl OutboundSender {
    fn is_closed(&self) -> bool {
        self.high.is_closed()
            || self.udp_priority.is_closed()
            || self.udp_bulk.is_closed()
            || self.bulk.is_closed()
    }

    fn try_send(&self, frame: Frame) -> Result<(), mpsc::error::TrySendError<Frame>> {
        match &frame {
            Frame::StreamData { stream_id, .. } => {
                let stream_id = *stream_id;
                self.tracker.data_queued(stream_id);
                match self.bulk.try_send(frame) {
                    Ok(()) => Ok(()),
                    Err(error) => {
                        self.tracker.data_emitted(stream_id);
                        Err(error)
                    }
                }
            }
            Frame::UdpDatagram { .. } => self.try_send_udp(frame, UdpClass::Priority),
            _ => self.high.try_send(frame),
        }
    }

    fn try_send_udp(
        &self,
        frame: Frame,
        class: UdpClass,
    ) -> Result<(), mpsc::error::TrySendError<Frame>> {
        let Frame::UdpDatagram { stream_id, .. } = &frame else {
            return self.try_send(frame);
        };
        let stream_id = *stream_id;
        self.tracker.data_queued(stream_id);
        let sender = match class {
            UdpClass::Priority => &self.udp_priority,
            UdpClass::Bulk => &self.udp_bulk,
        };
        match sender.try_send(frame) {
            Ok(()) => Ok(()),
            Err(error) => {
                self.tracker.data_emitted(stream_id);
                Err(error)
            }
        }
    }

    async fn send(&self, frame: Frame) -> Result<(), mpsc::error::SendError<Frame>> {
        if let Frame::StreamData { stream_id, .. } = &frame {
            let stream_id = *stream_id;
            return match self.bulk.reserve().await {
                Ok(permit) => {
                    self.tracker.data_queued(stream_id);
                    permit.send(frame);
                    Ok(())
                }
                Err(_) => Err(mpsc::error::SendError(frame)),
            };
        }
        if let Frame::UdpDatagram { stream_id, .. } = &frame {
            let stream_id = *stream_id;
            return match self.udp_priority.reserve().await {
                Ok(permit) => {
                    self.tracker.data_queued(stream_id);
                    permit.send(frame);
                    Ok(())
                }
                Err(_) => Err(mpsc::error::SendError(frame)),
            };
        }
        self.high.send(frame).await
    }

    fn bulk_capacity(&self) -> usize {
        self.bulk.capacity()
    }

    fn try_reserve_bulk(&self) -> Result<mpsc::Permit<'_, Frame>, mpsc::error::TrySendError<()>> {
        self.bulk.try_reserve()
    }

    fn reserve_bulk_owned(
        &self,
    ) -> impl Future<Output = Result<mpsc::OwnedPermit<Frame>, mpsc::error::SendError<()>>>
    + Send
    + 'static {
        let bulk = self.bulk.clone();
        async move { bulk.reserve_owned().await }
    }

    fn reserve_high_owned(
        &self,
    ) -> impl Future<Output = Result<mpsc::OwnedPermit<Frame>, mpsc::error::SendError<()>>>
    + Send
    + 'static {
        let high = self.high.clone();
        async move { high.reserve_owned().await }
    }

    fn send_data_permit(&self, stream_id: u32, permit: mpsc::Permit<'_, Frame>, data: Bytes) {
        self.tracker.data_queued(stream_id);
        permit.send(Frame::StreamData { stream_id, data });
    }

    fn send_data_owned_permit(
        &self,
        stream_id: u32,
        permit: mpsc::OwnedPermit<Frame>,
        data: Bytes,
    ) {
        self.tracker.data_queued(stream_id);
        permit.send(Frame::StreamData { stream_id, data });
    }
}

/// Receiver side of the client lane's outbound queues with biased priority
/// and bounded anti-starvation matching the server writer.
struct OutboundRx {
    high: mpsc::Receiver<Frame>,
    udp_priority: mpsc::Receiver<Frame>,
    udp_bulk: mpsc::Receiver<Frame>,
    bulk: mpsc::Receiver<Frame>,
    tracker: Arc<OutboundTracker>,
    high_open: bool,
    udp_priority_open: bool,
    udp_bulk_open: bool,
    bulk_open: bool,
    staged_high: Option<Frame>,
    staged_udp_priority: Option<Frame>,
    staged_udp_bulk: Option<Frame>,
    staged_bulk: Option<Frame>,
    /// Ordered high frames waiting for their own stream's queued payload.
    deferred: Vec<Frame>,
    /// Streams whose `StreamOpen` was emitted (or that only appear in tests).
    opened: HashSet<u32>,
    consecutive_high: usize,
    prefer_udp_bulk_turn: bool,
}

impl OutboundRx {
    fn new(
        high: mpsc::Receiver<Frame>,
        udp_priority: mpsc::Receiver<Frame>,
        udp_bulk: mpsc::Receiver<Frame>,
        bulk: mpsc::Receiver<Frame>,
        tracker: Arc<OutboundTracker>,
    ) -> Self {
        Self {
            high,
            udp_priority,
            udp_bulk,
            bulk,
            tracker,
            high_open: true,
            udp_priority_open: true,
            udp_bulk_open: true,
            bulk_open: true,
            staged_high: None,
            staged_udp_priority: None,
            staged_udp_bulk: None,
            staged_bulk: None,
            deferred: Vec::new(),
            opened: HashSet::new(),
            consecutive_high: 0,
            prefer_udp_bulk_turn: false,
        }
    }

    fn fill_staged(&mut self) {
        if self.staged_high.is_none() && self.high_open {
            match self.high.try_recv() {
                Ok(frame) => self.staged_high = Some(frame),
                Err(mpsc::error::TryRecvError::Empty) => {}
                Err(mpsc::error::TryRecvError::Disconnected) => self.high_open = false,
            }
        }
        if self.staged_udp_priority.is_none() && self.udp_priority_open {
            match self.udp_priority.try_recv() {
                Ok(frame) => self.staged_udp_priority = Some(frame),
                Err(mpsc::error::TryRecvError::Empty) => {}
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    self.udp_priority_open = false;
                }
            }
        }
        if self.staged_udp_bulk.is_none() && self.udp_bulk_open {
            match self.udp_bulk.try_recv() {
                Ok(frame) => self.staged_udp_bulk = Some(frame),
                Err(mpsc::error::TryRecvError::Empty) => {}
                Err(mpsc::error::TryRecvError::Disconnected) => self.udp_bulk_open = false,
            }
        }
        if self.staged_bulk.is_none() && self.bulk_open {
            match self.bulk.try_recv() {
                Ok(frame) => self.staged_bulk = Some(frame),
                Err(mpsc::error::TryRecvError::Empty) => {}
                Err(mpsc::error::TryRecvError::Disconnected) => self.bulk_open = false,
            }
        }
    }

    fn ordered_ready(&self, frame: &Frame) -> bool {
        match frame {
            Frame::StreamHalfClose { stream_id } | Frame::StreamClose { stream_id, .. } => {
                !self.tracker.has_pending_data(*stream_id)
            }
            _ => true,
        }
    }

    fn should_defer(&self, frame: &Frame) -> bool {
        !self.ordered_ready(frame)
    }

    fn commit_frame(&mut self, frame: Frame) -> Frame {
        match &frame {
            Frame::StreamOpen { stream_id, .. } => {
                self.opened.insert(*stream_id);
            }
            Frame::StreamData { stream_id, .. } => {
                self.tracker.data_emitted(*stream_id);
                self.opened.insert(*stream_id);
            }
            Frame::UdpDatagram { stream_id, .. } => {
                self.tracker.data_emitted(*stream_id);
            }
            Frame::StreamClose { stream_id, .. } => {
                self.opened.remove(stream_id);
            }
            _ => {}
        }
        frame
    }

    fn commit(&mut self, frame: Frame, from_high: bool) -> Frame {
        if from_high {
            self.consecutive_high = self.consecutive_high.saturating_add(1);
        } else {
            self.consecutive_high = 0;
        }
        self.commit_frame(frame)
    }

    fn commit_bulk_turn(&mut self, frame: Frame) -> Frame {
        self.consecutive_high = 0;
        self.commit_frame(frame)
    }

    fn try_next(&mut self) -> Option<Frame> {
        loop {
            self.fill_staged();
            if let Some(index) = self
                .deferred
                .iter()
                .position(|frame| self.ordered_ready(frame))
            {
                let frame = self.deferred.remove(index);
                return Some(self.commit(frame, true));
            }
            let high_ready = self.staged_high.is_some();
            let priority_ready = self.staged_udp_priority.is_some();
            let udp_bulk_ready = self.staged_udp_bulk.is_some();
            let bulk_ready = self.staged_bulk.is_some();
            if !high_ready && !priority_ready && !udp_bulk_ready && !bulk_ready {
                return None;
            }
            let any_high = high_ready || priority_ready || udp_bulk_ready;
            let bulk_emit_ready = self.staged_bulk.as_ref().is_none_or(|frame| match frame {
                Frame::StreamData { stream_id, .. } => self.opened.contains(stream_id),
                _ => true,
            });
            let stream_bulk_ready = bulk_ready && bulk_emit_ready;
            if self.consecutive_high >= DEFAULT_MAX_CONSECUTIVE_HIGH
                && (stream_bulk_ready || udp_bulk_ready)
            {
                let take_stream = match (stream_bulk_ready, udp_bulk_ready) {
                    (true, false) => true,
                    (false, true) => false,
                    (true, true) => !self.prefer_udp_bulk_turn,
                    (false, false) => false,
                };
                self.prefer_udp_bulk_turn = take_stream;
                if take_stream {
                    if let Some(frame) = self.staged_bulk.take() {
                        return Some(self.commit(frame, false));
                    }
                } else if let Some(frame) = self.staged_udp_bulk.take() {
                    return Some(self.commit_bulk_turn(frame));
                }
                continue;
            }
            if stream_bulk_ready && !any_high {
                if let Some(frame) = self.staged_bulk.take() {
                    return Some(self.commit(frame, false));
                }
                continue;
            }
            if high_ready {
                if let Some(frame) = self.staged_high.take() {
                    if self.should_defer(&frame) {
                        self.deferred.push(frame);
                        continue;
                    }
                    return Some(self.commit(frame, true));
                }
                continue;
            }
            if priority_ready {
                if let Some(frame) = self.staged_udp_priority.take() {
                    return Some(self.commit(frame, true));
                }
                continue;
            }
            if udp_bulk_ready {
                if let Some(frame) = self.staged_udp_bulk.take() {
                    return Some(self.commit(frame, true));
                }
                continue;
            }
            // Only bulk is staged and its stream was never opened explicitly
            // (manual tests); real streams always enqueue StreamOpen first.
            if let Some(frame) = self.staged_bulk.take() {
                return Some(self.commit(frame, false));
            }
            return None;
        }
    }

    fn all_closed(&self) -> bool {
        !self.high_open && !self.udp_priority_open && !self.udp_bulk_open && !self.bulk_open
    }

    fn try_recv(&mut self) -> Result<Frame, mpsc::error::TryRecvError> {
        match self.try_next() {
            Some(frame) => Ok(frame),
            None if self.all_closed() => Err(mpsc::error::TryRecvError::Disconnected),
            None => Err(mpsc::error::TryRecvError::Empty),
        }
    }

    async fn recv(&mut self) -> Option<Frame> {
        loop {
            if let Some(frame) = self.try_next() {
                return Some(frame);
            }
            if self.all_closed() {
                return None;
            }
            tokio::select! {
                biased;
                frame = self.high.recv(), if self.high_open => match frame {
                    Some(frame) => self.staged_high = Some(frame),
                    None => self.high_open = false,
                },
                frame = self.udp_priority.recv(), if self.udp_priority_open => match frame {
                    Some(frame) => self.staged_udp_priority = Some(frame),
                    None => self.udp_priority_open = false,
                },
                frame = self.udp_bulk.recv(), if self.udp_bulk_open => match frame {
                    Some(frame) => self.staged_udp_bulk = Some(frame),
                    None => self.udp_bulk_open = false,
                },
                frame = self.bulk.recv(), if self.bulk_open => match frame {
                    Some(frame) => self.staged_bulk = Some(frame),
                    None => self.bulk_open = false,
                },
            }
        }
    }
}

fn outbound_channel(capacity: usize) -> (OutboundSender, OutboundRx) {
    let tracker = Arc::new(OutboundTracker::default());
    let (high_tx, high_rx) = mpsc::channel(capacity);
    let (udp_priority_tx, udp_priority_rx) = mpsc::channel(capacity);
    let (udp_bulk_tx, udp_bulk_rx) = mpsc::channel(capacity);
    let (bulk_tx, bulk_rx) = mpsc::channel(capacity);
    (
        OutboundSender {
            high: high_tx,
            udp_priority: udp_priority_tx,
            udp_bulk: udp_bulk_tx,
            bulk: bulk_tx,
            tracker: Arc::clone(&tracker),
        },
        OutboundRx::new(high_rx, udp_priority_rx, udp_bulk_rx, bulk_rx, tracker),
    )
}

/// One coalesced pending `StreamClose` in the bounded backlog.
#[derive(Clone, Copy)]
struct PendingClose {
    stream_id: u32,
    code: CloseCode,
}

#[derive(Default)]
struct CloseDeliveryState {
    pending: VecDeque<PendingClose>,
    draining: bool,
}

/// Delivers `StreamClose` frames without blocking callers.
///
/// The outbound queue is the fast path. On `Full`, the close enters a bounded
/// per-lane backlog that coalesces duplicates by stream id (keeping the first
/// close code). A single lazy drain task retries with bounded waits and exits
/// when the backlog is empty or the lane stops. Backlog saturation rejects the
/// newest close and never closes the lane; the server's idle timeout reclaims
/// any stream whose close was not delivered.
///
/// The Tokio runtime handle is captured at construction, with a `try_current`
/// fallback at enqueue time. If no handle exists (synchronous-only test
/// helpers), the bounded pending entry is kept without a drain task and without
/// panic; the server's idle timeout reclaims that stream.
#[derive(Clone)]
struct CloseDelivery {
    outbound: OutboundSender,
    state: Arc<Mutex<CloseDeliveryState>>,
    closed: Arc<AtomicBool>,
    shutdown: Arc<watch::Sender<bool>>,
    runtime: Option<tokio::runtime::Handle>,
}

impl CloseDelivery {
    fn new(
        outbound: OutboundSender,
        closed: Arc<AtomicBool>,
        shutdown: Arc<watch::Sender<bool>>,
    ) -> Self {
        Self {
            outbound,
            state: Arc::new(Mutex::new(CloseDeliveryState::default())),
            closed,
            shutdown,
            runtime: tokio::runtime::Handle::try_current().ok(),
        }
    }

    fn send_close(&self, stream_id: u32, code: CloseCode) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state
            .pending
            .iter()
            .any(|queued| queued.stream_id == stream_id)
        {
            // Duplicate pending closes coalesce and keep the first close code.
            return;
        }
        let frame = Frame::StreamClose { stream_id, code };
        match self.outbound.try_send(frame) {
            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => return,
            Err(mpsc::error::TrySendError::Full(_)) => {}
        }
        if state.pending.len() >= CLOSE_DELIVERY_BACKLOG_MAX {
            // Backlog cap reached: reject the newest close. The server's idle
            // timeout reclaims the stream if this close is never delivered.
            return;
        }
        state.pending.push_back(PendingClose { stream_id, code });
        if state.draining {
            return;
        }
        let Some(handle) = self
            .runtime
            .clone()
            .or_else(|| tokio::runtime::Handle::try_current().ok())
        else {
            return;
        };
        state.draining = true;
        let drain_state = Arc::clone(&self.state);
        let outbound = self.outbound.clone();
        let closed = Arc::clone(&self.closed);
        let shutdown = Arc::clone(&self.shutdown);
        handle.spawn(drain_pending_closes(
            drain_state,
            outbound,
            closed,
            shutdown,
        ));
    }

    fn close_lane(&self, reason: &'static str) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            tracing::warn!("v2 mux {reason}; closing lane");
        }
        self.shutdown.send_replace(true);
    }
}

fn finish_close_delivery(state: &Mutex<CloseDeliveryState>) {
    let mut state = state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    state.pending.clear();
    state.draining = false;
}

async fn drain_pending_closes(
    state: Arc<Mutex<CloseDeliveryState>>,
    outbound: OutboundSender,
    closed: Arc<AtomicBool>,
    shutdown: Arc<watch::Sender<bool>>,
) {
    let mut shutdown_rx = shutdown.subscribe();
    loop {
        if closed.load(Ordering::Acquire) || *shutdown_rx.borrow() || outbound.is_closed() {
            finish_close_delivery(&state);
            return;
        }
        let pending = {
            let mut guard = state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match guard.pending.front().copied() {
                Some(pending) => pending,
                None => {
                    guard.draining = false;
                    return;
                }
            }
        };
        let frame = Frame::StreamClose {
            stream_id: pending.stream_id,
            code: pending.code,
        };
        match outbound.try_send(frame.clone()) {
            Ok(()) => {
                state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .pending
                    .pop_front();
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                finish_close_delivery(&state);
                return;
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                let reserve = outbound.reserve_high_owned();
                tokio::pin!(reserve);
                let sent = tokio::select! {
                    biased;
                    _ = wait_shutdown(&mut shutdown_rx) => false,
                    result = &mut reserve => match result {
                        Ok(permit) => {
                            if closed.load(Ordering::Acquire) || outbound.is_closed() {
                                false
                            } else {
                                permit.send(frame);
                                true
                            }
                        }
                        Err(_) => false,
                    },
                    _ = tokio::time::sleep(CLOSE_DELIVERY_RETRY_WAIT) => {
                        continue;
                    }
                };
                if !sent {
                    finish_close_delivery(&state);
                    return;
                }
                state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .pending
                    .pop_front();
            }
        }
    }
}

/// Best-effort close fallback if a UDP close future is cancelled mid-send.
struct UdpCloseGuard {
    closer: CloseDelivery,
    stream_id: u32,
    armed: bool,
}

impl UdpCloseGuard {
    fn new(closer: CloseDelivery, stream_id: u32) -> Self {
        Self {
            closer,
            stream_id,
            armed: true,
        }
    }

    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for UdpCloseGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.closer.send_close(self.stream_id, CloseCode::Normal);
    }
}

fn remove_pending_ping(pending_pings: &Mutex<HashMap<u64, oneshot::Sender<u64>>>, seq: u64) {
    if let Ok(mut map) = pending_pings.lock() {
        map.remove(&seq);
    }
}

/// Removes a pending ping entry on drop unless the pong path consumed it.
struct PendingPingGuard {
    pending_pings: Arc<Mutex<HashMap<u64, oneshot::Sender<u64>>>>,
    seq: u64,
    armed: bool,
}

impl PendingPingGuard {
    fn new(pending_pings: Arc<Mutex<HashMap<u64, oneshot::Sender<u64>>>>, seq: u64) -> Self {
        Self {
            pending_pings,
            seq,
            armed: true,
        }
    }

    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for PendingPingGuard {
    fn drop(&mut self) {
        if self.armed {
            remove_pending_ping(&self.pending_pings, self.seq);
        }
    }
}

fn remove_write_waiter(waiters: &Mutex<HashMap<u64, oneshot::Sender<()>>>, seq: u64) {
    if let Ok(mut map) = waiters.lock() {
        map.remove(&seq);
    }
}

/// Removes a per-sequence write confirmation entry on drop unless confirmed.
struct WriteWaiterGuard {
    waiters: Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
    seq: u64,
    armed: bool,
}

impl WriteWaiterGuard {
    fn new(waiters: Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>, seq: u64) -> Self {
        Self {
            waiters,
            seq,
            armed: true,
        }
    }

    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for WriteWaiterGuard {
    fn drop(&mut self) {
        if self.armed {
            remove_write_waiter(&self.waiters, self.seq);
        }
    }
}

async fn wait_shutdown(shutdown: &mut watch::Receiver<bool>) {
    let stopped = *shutdown.borrow();
    if stopped {
        return;
    }
    let _ = shutdown.wait_for(|stopped| *stopped).await;
}

/// Sends automatic keepalive pings and expires unanswered pongs.
async fn run_keepalive_loop(
    outbound: OutboundSender,
    pending_pings: Arc<Mutex<HashMap<u64, oneshot::Sender<u64>>>>,
    write_waiters: Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
    next_ping_seq: Arc<AtomicU64>,
    timing: KeepaliveTiming,
    power: Arc<KeepalivePower>,
    closer: CloseDelivery,
) {
    let mut shutdown = closer.shutdown.subscribe();
    let mut power_rx = power.subscribe();
    loop {
        if closer.closed.load(Ordering::Acquire) || outbound.is_closed() {
            return;
        }
        let screen_off = *power_rx.borrow_and_update();
        let interval = if screen_off {
            timing.screen_off_interval
        } else {
            timing.interval
        };
        tokio::select! {
            biased;
            _ = wait_shutdown(&mut shutdown) => return,
            changed = power_rx.changed() => {
                if changed.is_err() {
                    return;
                }
                continue;
            }
            _ = tokio::time::sleep(interval) => {}
        }
        if closer.closed.load(Ordering::Acquire) || outbound.is_closed() {
            return;
        }
        let current_screen_off = *power_rx.borrow_and_update();
        if current_screen_off != screen_off {
            continue;
        }
        let (tx, mut rx) = oneshot::channel();
        let seq = {
            let Ok(mut map) = pending_pings.lock() else {
                return;
            };
            if map.len() >= MAX_PENDING_PINGS {
                continue;
            }
            let seq = next_ping_seq.fetch_add(1, Ordering::Relaxed);
            map.insert(seq, tx);
            seq
        };
        let pending_guard = PendingPingGuard::new(Arc::clone(&pending_pings), seq);
        let written_guard = WriteWaiterGuard::new(Arc::clone(&write_waiters), seq);
        let (written_tx, mut written_rx) = oneshot::channel();
        {
            let Ok(mut waiters) = write_waiters.lock() else {
                return;
            };
            if waiters.len() >= MAX_PENDING_PINGS {
                continue;
            }
            waiters.insert(seq, written_tx);
        }
        match outbound.try_send(Frame::Ping { seq }) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => continue,
            Err(mpsc::error::TrySendError::Closed(_)) => return,
        }
        let written = tokio::select! {
            biased;
            _ = wait_shutdown(&mut shutdown) => return,
            changed = power_rx.changed() => {
                if changed.is_err() {
                    return;
                }
                continue;
            }
            result = &mut written_rx => result.is_ok(),
        };
        if !written {
            return;
        }
        written_guard.disarm();
        let pong = tokio::select! {
            biased;
            _ = wait_shutdown(&mut shutdown) => return,
            changed = power_rx.changed() => {
                if changed.is_err() {
                    return;
                }
                continue;
            }
            pong = tokio::time::timeout(timing.timeout, &mut rx) => pong,
        };
        match pong {
            Ok(Ok(_)) => pending_guard.disarm(),
            Ok(Err(_)) | Err(_) => {
                drop(pending_guard);
                if closer.closed.load(Ordering::Acquire) || outbound.is_closed() {
                    return;
                }
                if screen_off || power.is_screen_off() {
                    continue;
                }
                closer.close_lane("keepalive timeout");
                return;
            }
        }
    }
}

fn remove_closed_tcp_stream(streams: &StreamMap, stream_id: u32, closed: &Arc<AtomicBool>) {
    let Ok(mut map) = streams.lock() else {
        return;
    };
    let matches = map
        .get(&stream_id)
        .is_some_and(|entry| entry.kind == StreamKind::Tcp && Arc::ptr_eq(&entry.closed, closed));
    if matches && let Some(entry) = map.remove(&stream_id) {
        entry.closed.store(true, Ordering::Release);
    }
}

fn reset_stalled_tcp_stream(
    streams: &StreamMap,
    stream_id: u32,
    closed: &Arc<AtomicBool>,
    closer: &CloseDelivery,
) {
    let stalled = {
        let Ok(mut map) = streams.lock() else {
            return;
        };
        let matches = map.get(&stream_id).is_some_and(|entry| {
            entry.kind == StreamKind::Tcp && Arc::ptr_eq(&entry.closed, closed)
        });
        if matches {
            map.remove(&stream_id)
        } else {
            None
        }
    };
    let Some(entry) = stalled else {
        return;
    };
    if entry.closed.swap(true, Ordering::AcqRel) {
        return;
    }
    entry.record_close(CloseCode::Reset);
    let _ = entry.tx.try_send(StreamEvent::Close(CloseCode::Reset));
    closer.send_close(stream_id, CloseCode::Reset);
}

/// Queues one ordered event to a registered TCP stream. A transiently full
/// queue waits up to [`STREAM_RX_BACKPRESSURE_DEADLINE`] for the consumer to
/// drain; a queue that stays full resets only that stream. The streams mutex
/// is never held across an await, and liveness is re-checked while waiting.
/// Unknown, removed, closed, or UDP ids are ignored.
async fn route_tcp_event(
    streams: &StreamMap,
    stream_id: u32,
    event: StreamEvent,
    closer: &CloseDelivery,
) {
    let closed = {
        let Ok(map) = streams.lock() else {
            return;
        };
        let Some(entry) = map.get(&stream_id) else {
            return;
        };
        if entry.kind != StreamKind::Tcp || entry.closed.load(Ordering::Acquire) {
            return;
        }
        Arc::clone(&entry.closed)
    };
    let mut pending = Some(event);
    let deadline = tokio::time::Instant::now() + STREAM_RX_BACKPRESSURE_DEADLINE;
    loop {
        let current = {
            let Ok(map) = streams.lock() else {
                return;
            };
            let Some(entry) = map.get(&stream_id) else {
                return;
            };
            if entry.kind != StreamKind::Tcp
                || entry.closed.load(Ordering::Acquire)
                || !Arc::ptr_eq(&entry.closed, &closed)
            {
                return;
            }
            let Some(current) = pending.take() else {
                return;
            };
            (entry.tx.clone(), current)
        };
        let (tx, event) = current;
        match tx.try_send(event) {
            Ok(()) => return,
            Err(mpsc::error::TrySendError::Full(returned)) => pending = Some(returned),
            Err(mpsc::error::TrySendError::Closed(_)) => {
                remove_closed_tcp_stream(streams, stream_id, &closed);
                return;
            }
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            reset_stalled_tcp_stream(streams, stream_id, &closed, closer);
            return;
        }
        let wait = (deadline - now).min(STREAM_RX_BACKPRESSURE_RECHECK);
        tokio::select! {
            biased;
            permit = tx.reserve() => match permit {
                Ok(permit) => {
                    let live = {
                        let Ok(map) = streams.lock() else {
                            return;
                        };
                        map.get(&stream_id).is_some_and(|entry| {
                            entry.kind == StreamKind::Tcp
                                && !entry.closed.load(Ordering::Acquire)
                                && Arc::ptr_eq(&entry.closed, &closed)
                        })
                    };
                    if !live {
                        return;
                    }
                    if let Some(event) = pending.take() {
                        permit.send(event);
                    }
                    return;
                }
                Err(_) => {
                    remove_closed_tcp_stream(streams, stream_id, &closed);
                    return;
                }
            },
            () = tokio::time::sleep(wait) => {}
        }
    }
}

/// Dispatches one inbound frame. TCP events may wait boundedly when a
/// per-stream queue is transiently full; a stuck full queue resets only that
/// stream after the backpressure deadline without stalling the lane reader
/// indefinitely.
async fn handle_inbound_frame(
    frame: Frame,
    streams: &StreamMap,
    pending_pings: &Mutex<HashMap<u64, oneshot::Sender<u64>>>,
    closer: &CloseDelivery,
) {
    match frame {
        Frame::StreamData { stream_id, data } => {
            route_tcp_event(streams, stream_id, StreamEvent::Data(data), closer).await;
        }
        Frame::StreamHalfClose { stream_id } => {
            route_tcp_event(streams, stream_id, StreamEvent::HalfClose, closer).await;
        }
        Frame::StreamClose { stream_id, code } => {
            let entry = {
                let Ok(mut map) = streams.lock() else {
                    return;
                };
                let entry = map.remove(&stream_id);
                if let Some(entry) = &entry {
                    entry.closed.store(true, Ordering::Release);
                    entry.record_close(code);
                }
                entry
            };
            if let Some(entry) = entry
                && entry.kind == StreamKind::Tcp
            {
                let _ = entry.tx.try_send(StreamEvent::Close(code));
            }
        }
        Frame::Pong { seq } => {
            let waiter = pending_pings
                .lock()
                .ok()
                .and_then(|mut map| map.remove(&seq));
            if let Some(tx) = waiter {
                let _ = tx.send(seq);
            }
        }
        Frame::UdpDatagram {
            stream_id,
            target,
            data,
        } => {
            let entry = streams
                .lock()
                .ok()
                .and_then(|map| map.get(&stream_id).cloned());
            if let Some(entry) = entry
                && entry.kind == StreamKind::Udp
            {
                let _ = entry.tx.try_send(StreamEvent::Udp(V2UdpReply {
                    stream_id,
                    target,
                    data,
                }));
            }
        }
        Frame::Ping { .. }
        | Frame::StreamOpen { .. }
        | Frame::AuthHello { .. }
        | Frame::AuthAck { .. }
        | Frame::DirectOpen { .. }
        | Frame::DirectAck { .. } => {}
    }
}

fn release_socket_guard(guard: &Mutex<Option<SocketBudgetGuard>>) {
    let taken = guard
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    drop(taken);
}

struct LaneState {
    outbound: OutboundSender,
    closer: CloseDelivery,
    streams: StreamMap,
    pending_pings: Arc<Mutex<HashMap<u64, oneshot::Sender<u64>>>>,
    write_waiters: Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
    closed: Arc<AtomicBool>,
    shutdown: Arc<watch::Sender<bool>>,
    next_ping_seq: Arc<AtomicU64>,
    reader_task: JoinHandle<()>,
    writer_task: JoinHandle<()>,
    keepalive_task: JoinHandle<()>,
    socket_guard: Arc<Mutex<Option<SocketBudgetGuard>>>,
}

impl LaneState {
    fn spawn(
        stream: TlsStream<TcpStream>,
        io_timeout: Duration,
        keepalive: Arc<KeepalivePower>,
        channel: ChannelKind,
        socket_guard: Option<SocketBudgetGuard>,
    ) -> Self {
        let (reader, writer) = split(stream);
        Self::spawn_parts_with_power(reader, writer, io_timeout, keepalive, channel, socket_guard)
    }

    #[cfg(test)]
    fn spawn_parts<R, W>(reader: R, writer: W, io_timeout: Duration) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        Self::spawn_parts_with_power(
            reader,
            writer,
            io_timeout,
            Arc::new(KeepalivePower::new()),
            ChannelKind::Control,
            None,
        )
    }

    fn spawn_parts_with_power<R, W>(
        reader: R,
        mut writer: W,
        io_timeout: Duration,
        keepalive: Arc<KeepalivePower>,
        channel: ChannelKind,
        socket_guard: Option<SocketBudgetGuard>,
    ) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (outbound, mut outbound_rx) = outbound_channel(OUTBOUND_QUEUE);
        let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
        let pending_pings: Arc<Mutex<HashMap<u64, oneshot::Sender<u64>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let write_waiters: Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let (shutdown_tx, _) = watch::channel(false);
        let shutdown = Arc::new(shutdown_tx);
        let closer =
            CloseDelivery::new(outbound.clone(), Arc::clone(&closed), Arc::clone(&shutdown));
        let next_ping_seq = Arc::new(AtomicU64::new(1));
        let timing = keepalive_timing(io_timeout);

        let writer_closed = Arc::clone(&closed);
        let writer_shutdown = Arc::clone(&shutdown);
        let mut writer_shutdown_rx = writer_shutdown.subscribe();
        let writer_pings = Arc::clone(&pending_pings);
        let writer_write_waiters = Arc::clone(&write_waiters);
        let socket_guard = Arc::new(Mutex::new(socket_guard));
        let writer_socket_guard = Arc::clone(&socket_guard);
        let writer_task = tokio::spawn(async move {
            const MAX_PARTS: usize = WRITER_BATCH_MAX_FRAMES * 2;
            let mut headers = Vec::with_capacity(256);
            let mut batch: Vec<Frame> = Vec::with_capacity(WRITER_BATCH_MAX_FRAMES);
            let mut ping_seqs = Vec::with_capacity(WRITER_BATCH_MAX_FRAMES);
            let write_deadline = tokio::time::sleep(io_timeout);
            tokio::pin!(write_deadline);
            'writer: loop {
                let first = tokio::select! {
                    biased;
                    _ = wait_shutdown(&mut writer_shutdown_rx) => break,
                    frame = outbound_rx.recv() => match frame {
                        Some(frame) => frame,
                        None => break,
                    },
                };
                headers.clear();
                batch.clear();
                ping_seqs.clear();
                let mut header_ranges = [(0usize, 0usize); WRITER_BATCH_MAX_FRAMES];
                let mut batch_bytes = 0usize;
                let mut frames = 0usize;
                let mut next_frame = Some(first);
                while frames < WRITER_BATCH_MAX_FRAMES
                    && (frames == 0 || batch_bytes < WRITER_BATCH_MAX_BYTES)
                {
                    let frame = match next_frame.take() {
                        Some(frame) => frame,
                        None => match outbound_rx.try_recv() {
                            Ok(frame) => frame,
                            Err(mpsc::error::TryRecvError::Empty)
                            | Err(mpsc::error::TryRecvError::Disconnected) => break,
                        },
                    };
                    batch.push(frame);
                    let start = headers.len();
                    let result = encode_frame_prefixed_vectored(&batch[frames], &mut headers);
                    match result {
                        Ok(payload) => {
                            batch_bytes += (headers.len() - start)
                                + payload.map_or(0, |payload| payload.len());
                        }
                        Err(_) => break 'writer,
                    }
                    header_ranges[frames] = (start, headers.len());
                    if let Frame::Ping { seq } = &batch[frames] {
                        ping_seqs.push(*seq);
                    }
                    frames += 1;
                }
                let mut payloads: [&[u8]; WRITER_BATCH_MAX_FRAMES] = [&[]; WRITER_BATCH_MAX_FRAMES];
                for (index, frame) in batch.iter().enumerate() {
                    if let Frame::StreamData { data, .. } = frame {
                        payloads[index] = data.as_ref();
                    }
                }
                let mut parts: [&[u8]; MAX_PARTS] = [&[]; MAX_PARTS];
                let mut part_count = 0usize;
                let mut header_group_start = None;
                for index in 0..batch.len() {
                    let (start, end) = header_ranges[index];
                    if end > start {
                        if let Some(group_start) = header_group_start {
                            parts[part_count - 1] = &headers[group_start..end];
                        } else {
                            parts[part_count] = &headers[start..end];
                            part_count += 1;
                            header_group_start = Some(start);
                        }
                    }
                    if !payloads[index].is_empty() {
                        parts[part_count] = payloads[index];
                        part_count += 1;
                        header_group_start = None;
                    }
                }
                let write = async {
                    if part_count == 1 {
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
                                return Err(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "v2 mux writer wrote zero bytes",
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
                write_deadline.as_mut().reset(writer_deadline(io_timeout));
                let completed = tokio::select! {
                    biased;
                    result = write => result.is_ok(),
                    _ = &mut write_deadline => false,
                };
                if !completed {
                    break;
                }
                if !ping_seqs.is_empty() {
                    let Ok(mut waiters) = writer_write_waiters.lock() else {
                        break;
                    };
                    for seq in ping_seqs.drain(..) {
                        if let Some(tx) = waiters.remove(&seq) {
                            let _ = tx.send(());
                        }
                    }
                }
            }
            if let Ok(mut map) = writer_pings.lock() {
                map.clear();
            }
            if let Ok(mut map) = writer_write_waiters.lock() {
                map.clear();
            }
            writer_closed.store(true, Ordering::Release);
            writer_shutdown.send_replace(true);
            release_socket_guard(&writer_socket_guard);
        });

        let reader_streams = Arc::clone(&streams);
        let reader_pings = Arc::clone(&pending_pings);
        let reader_closed = Arc::clone(&closed);
        let reader_shutdown = Arc::clone(&shutdown);
        let mut reader_shutdown_rx = reader_shutdown.subscribe();
        let reader_closer = closer.clone();
        let reader_task = tokio::spawn(async move {
            let mut reader = reader;
            let mut read_buf = Vec::with_capacity(128);
            loop {
                let frame = tokio::select! {
                    biased;
                    _ = wait_shutdown(&mut reader_shutdown_rx) => break,
                    result = read_frame_with_buf(&mut reader, &mut read_buf) => match result {
                        Ok(Some(frame)) => frame,
                        _ => break,
                    },
                };
                if frame.validate_for_channel(channel).is_err() {
                    break;
                }
                handle_inbound_frame(frame, &reader_streams, &reader_pings, &reader_closer).await;
            }
            if let Ok(mut map) = reader_streams.lock() {
                for entry in map.values() {
                    entry.closed.store(true, Ordering::Release);
                }
                map.clear();
            }
            if let Ok(mut map) = reader_pings.lock() {
                map.clear();
            }
            reader_closed.store(true, Ordering::Release);
            reader_shutdown.send_replace(true);
        });

        let keepalive_task = tokio::spawn(run_keepalive_loop(
            outbound.clone(),
            Arc::clone(&pending_pings),
            Arc::clone(&write_waiters),
            Arc::clone(&next_ping_seq),
            timing,
            keepalive,
            closer.clone(),
        ));

        Self {
            outbound,
            closer,
            streams,
            pending_pings,
            write_waiters,
            closed,
            shutdown,
            next_ping_seq,
            reader_task,
            writer_task,
            keepalive_task,
            socket_guard,
        }
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.outbound.is_closed()
    }

    fn allocate_ping_seq(&self) -> u64 {
        self.next_ping_seq.fetch_add(1, Ordering::Relaxed)
    }

    fn abort(&self) {
        self.closed.store(true, Ordering::Release);
        self.shutdown.send_replace(true);
        self.reader_task.abort();
        self.writer_task.abort();
        self.keepalive_task.abort();
        release_socket_guard(&self.socket_guard);
        if let Ok(mut map) = self.streams.lock() {
            for entry in map.values() {
                entry.closed.store(true, Ordering::Release);
            }
            map.clear();
        }
        if let Ok(mut map) = self.pending_pings.lock() {
            map.clear();
        }
        if let Ok(mut map) = self.write_waiters.lock() {
            map.clear();
        }
    }
}

impl Drop for LaneState {
    fn drop(&mut self) {
        self.abort();
    }
}

/// Multiplexed Beam v2 client with `Control` + lazy `Bulk` lanes.
pub struct V2MuxClient {
    server_candidates: Arc<RwLock<Vec<SocketAddr>>>,
    config: Arc<V2ClientConfig>,
    keepalive: Arc<KeepalivePower>,
    control: LaneState,
    bulk: AsyncMutex<Option<Arc<LaneState>>>,
    bulk_handle: Mutex<Option<Arc<LaneState>>>,
    bulk_connect_backoff: Mutex<Option<tokio::time::Instant>>,
    bulk_epoch: AtomicU64,
    next_stream_id: AtomicU32,
    tracker: Arc<Mutex<HybridChannelTracker>>,
    control_flow_hook: OnceLock<ControlFlowHook>,
}

fn snapshot_candidates(server_candidates: &RwLock<Vec<SocketAddr>>) -> Vec<SocketAddr> {
    server_candidates
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

impl V2MuxClient {
    /// Connects the `Control` lane immediately; the `Bulk` lane is created lazily.
    pub async fn connect(
        server_addr: SocketAddr,
        config: Arc<V2ClientConfig>,
    ) -> Result<Self, V2MuxError> {
        Self::connect_candidates([server_addr], config).await
    }

    /// Connects the `Control` lane using pre-resolved candidate addresses.
    ///
    /// Candidates are tried in caller order within the shared connect deadline.
    /// The same candidate list is reused when the lazy `Bulk` lane is opened.
    pub async fn connect_candidates<I>(
        candidates: I,
        config: Arc<V2ClientConfig>,
    ) -> Result<Self, V2MuxError>
    where
        I: IntoIterator<Item = SocketAddr>,
    {
        let server_candidates = Arc::new(RwLock::new(candidates.into_iter().collect()));
        Self::connect_shared_candidates(server_candidates, config).await
    }

    /// Connects the `Control` lane from a shared candidate list and re-reads
    /// it before every lazy `Bulk` connect attempt.
    pub async fn connect_shared_candidates(
        server_candidates: Arc<RwLock<Vec<SocketAddr>>>,
        config: Arc<V2ClientConfig>,
    ) -> Result<Self, V2MuxError> {
        Self::connect_shared_candidates_with_keepalive(
            server_candidates,
            config,
            Arc::new(KeepalivePower::new()),
        )
        .await
    }

    /// Connects the `Control` lane from a shared candidate list with a shared
    /// keepalive power mode used by both lanes.
    pub async fn connect_shared_candidates_with_keepalive(
        server_candidates: Arc<RwLock<Vec<SocketAddr>>>,
        config: Arc<V2ClientConfig>,
        keepalive: Arc<KeepalivePower>,
    ) -> Result<Self, V2MuxError> {
        let initial_candidates = snapshot_candidates(&server_candidates);
        if initial_candidates.is_empty() {
            return Err(V2MuxError::Client(V2ClientError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                "no candidate addresses for beam2 server",
            ))));
        }
        let session = V2Session::connect_candidates(
            initial_candidates.iter().copied(),
            &config,
            ChannelKind::Control,
        )
        .await?;
        let (tls_stream, socket_guard) = session.into_tls_stream()?;
        let control = LaneState::spawn(
            tls_stream,
            config.io_timeout,
            Arc::clone(&keepalive),
            ChannelKind::Control,
            socket_guard,
        );
        Ok(Self {
            server_candidates,
            config,
            keepalive,
            control,
            bulk: AsyncMutex::new(None),
            bulk_handle: Mutex::new(None),
            bulk_connect_backoff: Mutex::new(None),
            bulk_epoch: AtomicU64::new(0),
            next_stream_id: AtomicU32::new(1),
            tracker: Arc::new(Mutex::new(HybridChannelTracker::default())),
            control_flow_hook: OnceLock::new(),
        })
    }

    /// Installs the one-shot Control-flow pre-open callback for this mux.
    pub fn set_control_flow_hook(&self, hook: ControlFlowHook) {
        let _ = self.control_flow_hook.set(hook);
    }

    /// Returns true when the `Control` lane is no longer usable.
    pub fn is_closed(&self) -> bool {
        self.control.is_closed()
    }

    /// Sets whether the host screen is off for both lanes of this mux.
    pub fn set_screen_off(&self, screen_off: bool) {
        self.keepalive.set_screen_off(screen_off);
    }

    /// Returns the epoch of the installed `Bulk` lane.
    ///
    /// The epoch increments after each fresh `Bulk` handshake installs a lane,
    /// so callers can detect a fresh connection across an awaited open.
    pub fn bulk_epoch(&self) -> u64 {
        self.bulk_epoch.load(Ordering::Acquire)
    }

    /// Opens an interactive TCP stream on the `Control` lane.
    pub async fn open_tcp(&self, target: TargetAddr) -> Result<V2TcpStream, V2MuxError> {
        validate_target_addr(&target)?;
        self.open_tcp_on_lane(&self.control, target).await
    }

    /// Opens an interactive TCP stream to a socket address (IPv6 fails closed).
    pub async fn open_tcp_addr(&self, target: SocketAddr) -> Result<V2TcpStream, V2MuxError> {
        self.open_tcp(TargetAddr::try_from(target)?).await
    }

    /// Opens a proxied TCP stream using Control-first destination-aware routing.
    ///
    /// A new destination starts on the `Control` lane while the destination is
    /// not heavy and the lane keeps at least [`CONTROL_RESERVED_STREAMS`] free
    /// stream slots when its stream limit is above that reserve. Limits at or
    /// below the reserve degrade safely to no reservation. Heavy destinations
    /// and flows with no Control headroom use the lazy `Bulk` lane. The boolean
    /// is true when this call created a fresh `Bulk` lane.
    pub async fn open_tcp_routed(
        &self,
        target: TargetAddr,
    ) -> Result<(V2TcpStream, bool), V2MuxError> {
        validate_target_addr(&target)?;
        if !self.is_destination_heavy(&target) {
            let stream = self
                .open_tcp_on_lane_inner(
                    &self.control,
                    target.clone(),
                    CONTROL_RESERVED_STREAMS,
                    true,
                )
                .await?;
            if let Some(stream) = stream {
                return Ok((stream, false));
            }
        }
        self.open_bulk_tcp_with_fresh(target).await
    }

    /// Returns whether `target` is currently marked heavy.
    pub fn is_destination_heavy(&self, target: &TargetAddr) -> bool {
        self.tracker.lock().map_or(true, |mut tracker| {
            tracker.is_destination_heavy(target, Instant::now())
        })
    }

    /// Number of active streams (TCP and UDP) on the `Control` lane.
    pub fn control_stream_count(&self) -> usize {
        self.control.streams.lock().map_or(0, |map| map.len())
    }

    /// Opens a high-throughput TCP stream on the lazy `Bulk` lane.
    pub async fn open_bulk_tcp(&self, target: TargetAddr) -> Result<V2TcpStream, V2MuxError> {
        self.open_bulk_tcp_with_fresh(target)
            .await
            .map(|(stream, _)| stream)
    }

    /// Opens a Bulk TCP stream and reports whether this call created a fresh
    /// Bulk lane, atomically with the open so concurrent callers cannot both
    /// claim a new handshake.
    pub async fn open_bulk_tcp_with_fresh(
        &self,
        target: TargetAddr,
    ) -> Result<(V2TcpStream, bool), V2MuxError> {
        self.open_bulk_tcp_with_fresh_and_check(target, || Ok(()))
            .await
    }

    /// Opens a Bulk TCP stream and re-checks `gate` before waiting on the Bulk
    /// lane lock and again right after acquiring it, so a queued open can be
    /// rejected when a connect outage starts while it waits.
    pub async fn open_bulk_tcp_with_fresh_and_check<F>(
        &self,
        target: TargetAddr,
        mut gate: F,
    ) -> Result<(V2TcpStream, bool), V2MuxError>
    where
        F: FnMut() -> Result<(), V2MuxError>,
    {
        validate_target_addr(&target)?;
        gate()?;
        if self.control.is_closed() {
            return Err(V2MuxError::Closed);
        }
        let mut fresh = false;
        let mut guard = self.bulk.lock().await;
        gate()?;
        if self.control.is_closed() {
            return Err(V2MuxError::Closed);
        }
        if guard.as_ref().is_none_or(|lane| lane.is_closed()) {
            if let Some(old) = guard.take() {
                if let Ok(mut slot) = self.bulk_handle.lock()
                    && slot
                        .as_ref()
                        .is_some_and(|handle| Arc::ptr_eq(handle, &old))
                {
                    *slot = None;
                }
                old.abort();
            }
            if self.bulk_connect_backoff_active() {
                return Err(V2MuxError::Closed);
            }
            let candidates = snapshot_candidates(&self.server_candidates);
            let session = match V2Session::connect_candidates(
                candidates.iter().copied(),
                &self.config,
                ChannelKind::Bulk,
            )
            .await
            {
                Ok(session) => session,
                Err(err) => {
                    self.record_bulk_connect_failure();
                    return Err(err.into());
                }
            };
            let (tls_stream, socket_guard) = match session.into_tls_stream() {
                Ok(stream) => stream,
                Err(err) => {
                    self.record_bulk_connect_failure();
                    return Err(err.into());
                }
            };
            self.clear_bulk_connect_backoff();
            let lane = Arc::new(LaneState::spawn(
                tls_stream,
                self.config.io_timeout,
                Arc::clone(&self.keepalive),
                ChannelKind::Bulk,
                socket_guard,
            ));
            {
                let Ok(mut slot) = self.bulk_handle.lock() else {
                    lane.abort();
                    return Err(V2MuxError::Closed);
                };
                if self.control.is_closed() {
                    lane.abort();
                    return Err(V2MuxError::Closed);
                }
                *slot = Some(Arc::clone(&lane));
            }
            *guard = Some(lane);
            self.bulk_epoch.fetch_add(1, Ordering::AcqRel);
            fresh = true;
        }
        let lane = guard.as_ref().ok_or(V2MuxError::Closed)?;
        let stream = self.open_tcp_on_lane(lane, target).await?;
        Ok((stream, fresh))
    }

    fn bulk_connect_backoff_active(&self) -> bool {
        let Ok(backoff) = self.bulk_connect_backoff.lock() else {
            return false;
        };
        backoff.is_some_and(|deadline| tokio::time::Instant::now() < deadline)
    }

    fn record_bulk_connect_failure(&self) {
        let Some(deadline) = tokio::time::Instant::now().checked_add(BULK_CONNECT_FAILURE_BACKOFF)
        else {
            return;
        };
        if let Ok(mut backoff) = self.bulk_connect_backoff.lock() {
            *backoff = Some(deadline);
        }
    }

    fn clear_bulk_connect_backoff(&self) {
        if let Ok(mut backoff) = self.bulk_connect_backoff.lock() {
            *backoff = None;
        }
    }

    /// Opens a high-throughput TCP stream to a socket address (IPv6 fails closed).
    pub async fn open_bulk_tcp_addr(&self, target: SocketAddr) -> Result<V2TcpStream, V2MuxError> {
        self.open_bulk_tcp(TargetAddr::try_from(target)?).await
    }

    /// Opens a dedicated `Direct` TCP stream using the mux's candidates and
    /// client configuration. Does not touch the `Control` or `Bulk` lanes.
    pub async fn open_direct_tcp(
        &self,
        target: TargetAddr,
    ) -> Result<V2DirectTcpStream, DirectError> {
        let candidates = snapshot_candidates(&self.server_candidates);
        open_direct_tcp_candidates(candidates, &self.config, target).await
    }

    async fn open_tcp_on_lane(
        &self,
        lane: &LaneState,
        target: TargetAddr,
    ) -> Result<V2TcpStream, V2MuxError> {
        self.open_tcp_on_lane_inner(lane, target, 0, false)
            .await?
            .ok_or(V2MuxError::LimitReached)
    }

    async fn open_tcp_on_lane_inner(
        &self,
        lane: &LaneState,
        target: TargetAddr,
        reserve_slots: usize,
        track_control: bool,
    ) -> Result<Option<V2TcpStream>, V2MuxError> {
        if lane.is_closed() {
            return Err(V2MuxError::Closed);
        }
        let stream_id = self.allocate_stream_id();
        let (tx, rx) = mpsc::channel::<StreamEvent>(STREAM_RX_QUEUE);
        let close_code = Arc::new(OnceLock::new());
        {
            let mut map = lane.streams.lock().map_err(|_| V2MuxError::Closed)?;
            if lane.is_closed() {
                return Err(V2MuxError::Closed);
            }
            let limit = self.config.stream_limit();
            let reserve = effective_control_reserve(limit, reserve_slots);
            if reserve_slots > 0 && map.len() >= limit.saturating_sub(reserve) {
                return Ok(None);
            }
            if map.len() >= limit {
                return Err(V2MuxError::LimitReached);
            }
            map.insert(
                stream_id,
                StreamEntry {
                    kind: StreamKind::Tcp,
                    tx,
                    closed: Arc::new(AtomicBool::new(false)),
                    close_code: Arc::clone(&close_code),
                },
            );
        }
        let control_tracking = track_control.then(|| ControlTracking {
            tracker: Arc::clone(&self.tracker),
            target: target.clone(),
            hook: self.control_flow_hook.get().cloned(),
            started_at: None,
            direct_preopen_triggered: false,
        });
        let map_guard = StreamMapGuard::new(Arc::clone(&lane.streams), stream_id);
        let open_frame = Frame::StreamOpen { stream_id, target };
        if lane.outbound.send(open_frame).await.is_err() {
            return Err(V2MuxError::Closed);
        }
        if lane.is_closed() {
            return Err(V2MuxError::Closed);
        }
        map_guard.disarm();
        Ok(Some(V2TcpStream {
            stream_id,
            outbound: lane.outbound.clone(),
            closer: lane.closer.clone(),
            streams: Arc::clone(&lane.streams),
            lane_closed: Arc::clone(&lane.closed),
            rx,
            read_buf: Bytes::new(),
            read_end: None,
            write_closed: false,
            reserve: None,
            half_close_reserve: None,
            half_close_sent: false,
            close_sent: false,
            close_code,
            control_tracking,
            pending_control_bytes: 0,
            control_bytes_total: 0,
        }))
    }

    /// Registers a UDP stream on the `Control` lane with its own bounded reply queue.
    ///
    /// UDP streams keep [`CONTROL_RESERVED_STREAMS`] Control slots free for DoH
    /// and interactive traffic when the lane stream limit is above that reserve.
    pub fn open_udp(&self, target: TargetAddr) -> Result<V2UdpStream, V2MuxError> {
        validate_target_addr(&target)?;
        if self.control.is_closed() {
            return Err(V2MuxError::Closed);
        }
        let stream_id = self.allocate_stream_id();
        let (tx, rx) = mpsc::channel::<StreamEvent>(UDP_RX_QUEUE);
        let closed = Arc::new(AtomicBool::new(false));
        let close_code = Arc::new(OnceLock::new());
        {
            let mut map = self
                .control
                .streams
                .lock()
                .map_err(|_| V2MuxError::Closed)?;
            if self.control.is_closed() {
                return Err(V2MuxError::Closed);
            }
            let limit = self.config.stream_limit();
            let reserve = effective_control_reserve(limit, CONTROL_RESERVED_STREAMS);
            if map.len() >= limit.saturating_sub(reserve) {
                return Err(V2MuxError::LimitReached);
            }
            map.insert(
                stream_id,
                StreamEntry {
                    kind: StreamKind::Udp,
                    tx,
                    closed: Arc::clone(&closed),
                    close_code: Arc::clone(&close_code),
                },
            );
        }
        Ok(V2UdpStream {
            stream_id,
            target,
            outbound: self.control.outbound.clone(),
            closer: self.control.closer.clone(),
            streams: Arc::clone(&self.control.streams),
            lane_closed: Arc::clone(&self.control.closed),
            rx,
            closed,
            close_code,
            priority: Mutex::new(UdpPriorityTracker::default()),
        })
    }

    /// Registers a UDP stream to a socket address (IPv6 fails closed).
    pub fn open_udp_addr(&self, target: SocketAddr) -> Result<V2UdpStream, V2MuxError> {
        self.open_udp(TargetAddr::try_from(target)?)
    }

    /// Closes one registered UDP stream and queues a `StreamClose(Normal)`.
    ///
    /// Unknown and TCP stream identifiers are ignored.
    pub async fn close_udp(&self, stream_id: u32) -> Result<(), V2MuxError> {
        {
            let mut map = self
                .control
                .streams
                .lock()
                .map_err(|_| V2MuxError::Closed)?;
            let Some(entry) = map.get(&stream_id) else {
                return Ok(());
            };
            if entry.kind != StreamKind::Udp {
                return Ok(());
            }
            if entry.closed.swap(true, Ordering::AcqRel) {
                return Ok(());
            }
            map.remove(&stream_id);
        }
        if self.control.is_closed() {
            return Err(V2MuxError::Closed);
        }
        let guard = UdpCloseGuard::new(self.control.closer.clone(), stream_id);
        let result = self
            .control
            .outbound
            .send(Frame::StreamClose {
                stream_id,
                code: CloseCode::Normal,
            })
            .await;
        guard.disarm();
        result.map_err(|_| V2MuxError::Closed)
    }

    fn allocate_stream_id(&self) -> u32 {
        loop {
            let id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    /// Records stream byte count in [`HybridChannelTracker`] and returns the
    /// recommended channel (`Control` or `Bulk`).
    pub fn record_stream_bytes(&self, stream_id: u32, bytes: usize) -> Option<ChannelKind> {
        self.tracker.lock().ok().map(|mut t| {
            if t.record_bytes(stream_id, bytes) {
                ChannelKind::Bulk
            } else {
                ChannelKind::Control
            }
        })
    }

    /// Sends a `Ping` on the `Control` lane and awaits its matching `Pong`.
    pub async fn ping(&self, timeout: Duration) -> Result<u64, V2MuxError> {
        if self.control.is_closed() {
            return Err(V2MuxError::Closed);
        }
        let seq = self.control.allocate_ping_seq();
        let (tx, rx) = oneshot::channel();
        {
            let mut map = self
                .control
                .pending_pings
                .lock()
                .map_err(|_| V2MuxError::Closed)?;
            if map.len() >= MAX_PENDING_PINGS {
                return Err(V2MuxError::LimitReached);
            }
            map.insert(seq, tx);
        }
        let guard = PendingPingGuard::new(Arc::clone(&self.control.pending_pings), seq);
        if self.control.is_closed() {
            return Err(V2MuxError::Closed);
        }
        if self
            .control
            .outbound
            .send(Frame::Ping { seq })
            .await
            .is_err()
        {
            return Err(V2MuxError::Closed);
        }
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(echoed)) => {
                guard.disarm();
                Ok(echoed)
            }
            Ok(Err(_)) => Err(V2MuxError::Closed),
            Err(_) => Err(V2MuxError::Timeout),
        }
    }

    /// Marks both lanes closed and aborts their reader, writer, and keepalive
    /// tasks without consuming `self`.
    pub fn abort(&self) {
        self.control.abort();
        let bulk = self
            .bulk_handle
            .lock()
            .ok()
            .and_then(|mut slot| slot.take());
        if let Some(lane) = bulk {
            lane.abort();
        }
    }

    /// Closes both `Control` and `Bulk` lanes cleanly.
    pub async fn close(self) {
        self.abort();
    }
}

struct ControlTracking {
    tracker: Arc<Mutex<HybridChannelTracker>>,
    target: TargetAddr,
    hook: Option<ControlFlowHook>,
    started_at: Option<Instant>,
    direct_preopen_triggered: bool,
}

/// Async TCP stream multiplexed over a [`V2MuxClient`] lane.
pub struct V2TcpStream {
    stream_id: u32,
    outbound: OutboundSender,
    closer: CloseDelivery,
    streams: StreamMap,
    lane_closed: Arc<AtomicBool>,
    rx: mpsc::Receiver<StreamEvent>,
    read_buf: Bytes,
    read_end: Option<ReadEnd>,
    write_closed: bool,
    reserve: Option<ReserveFuture>,
    half_close_reserve: Option<ReserveFuture>,
    half_close_sent: bool,
    close_sent: bool,
    close_code: Arc<OnceLock<CloseCode>>,
    control_tracking: Option<ControlTracking>,
    pending_control_bytes: usize,
    control_bytes_total: usize,
}

#[derive(Clone, Copy)]
enum ReadEnd {
    Eof,
    Code(CloseCode),
    LaneClosed,
}

impl V2TcpStream {
    /// Returns this stream's wire identifier.
    pub const fn stream_id(&self) -> u32 {
        self.stream_id
    }

    /// Returns true when this stream's write half is locally shut down or its
    /// lane died.
    pub fn is_closed(&self) -> bool {
        self.write_closed || self.lane_closed.load(Ordering::Acquire)
    }

    fn close_frame_code(&self) -> CloseCode {
        match self.close_code.get() {
            Some(CloseCode::Reset) => CloseCode::Reset,
            _ => CloseCode::Normal,
        }
    }

    fn record_control_bytes(&mut self, bytes: usize) {
        if bytes == 0 || self.control_tracking.is_none() {
            return;
        }
        let previous = self.control_bytes_total;
        let total = previous.saturating_add(bytes);
        self.control_bytes_total = total;
        self.pending_control_bytes = self.pending_control_bytes.saturating_add(bytes);
        let trigger = {
            let Some(tracking) = self.control_tracking.as_mut() else {
                return;
            };
            let started = *tracking.started_at.get_or_insert_with(Instant::now);
            if !tracking.direct_preopen_triggered && total >= DIRECT_PREOPEN_THRESHOLD_BYTES {
                if direct_preopen_rate_high(total, started.elapsed()) {
                    tracking.direct_preopen_triggered = true;
                    tracking
                        .hook
                        .clone()
                        .map(|hook| (hook, tracking.target.clone()))
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some((hook, target)) = trigger {
            hook(target);
        }
        if self.pending_control_bytes >= CONTROL_BYTES_FLUSH_THRESHOLD
            || (previous < BULK_THRESHOLD_BYTES && total >= BULK_THRESHOLD_BYTES)
        {
            self.flush_control_bytes();
        }
    }

    fn flush_control_bytes(&mut self) {
        if self.pending_control_bytes == 0 {
            return;
        }
        let Some(tracking) = self.control_tracking.as_ref() else {
            self.pending_control_bytes = 0;
            return;
        };
        if let Ok(mut tracker) = tracking.tracker.lock() {
            let pending = std::mem::take(&mut self.pending_control_bytes);
            tracker.record_control_bytes(self.stream_id, &tracking.target, pending, Instant::now());
        }
    }
}

impl AsyncRead for V2TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !self.read_buf.is_empty() {
                let n = buf.remaining().min(self.read_buf.len());
                buf.put_slice(&self.read_buf[..n]);
                let _ = self.read_buf.split_to(n);
                self.record_control_bytes(n);
                return Poll::Ready(Ok(()));
            }
            if let Some(end) = self.read_end {
                self.flush_control_bytes();
                return match end {
                    ReadEnd::Eof => Poll::Ready(Ok(())),
                    ReadEnd::Code(code) => Poll::Ready(Err(close_code_error(code))),
                    ReadEnd::LaneClosed => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "v2 lane closed",
                    ))),
                };
            }
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some(StreamEvent::Data(chunk))) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    self.read_buf = chunk;
                }
                Poll::Ready(Some(StreamEvent::HalfClose)) => {
                    self.read_end = Some(ReadEnd::Eof);
                }
                Poll::Ready(Some(StreamEvent::Close(code))) => {
                    self.read_end = Some(if code == CloseCode::Normal {
                        ReadEnd::Eof
                    } else {
                        ReadEnd::Code(code)
                    });
                }
                Poll::Ready(Some(StreamEvent::Udp(_))) => continue,
                Poll::Ready(None) => {
                    self.read_end = Some(match self.close_code.get().copied() {
                        Some(CloseCode::Normal) => ReadEnd::Eof,
                        Some(code) => ReadEnd::Code(code),
                        None => ReadEnd::LaneClosed,
                    });
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for V2TcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_closed
            || self.lane_closed.load(Ordering::Acquire)
            || self.rx.is_closed()
            || self.close_code.get().is_some()
        {
            self.flush_control_bytes();
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "v2 stream closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(MAX_TLS_ALIGNED_STREAM_PAYLOAD);
        if let Some(mut reserve) = self.reserve.take() {
            match reserve.as_mut().poll(cx) {
                Poll::Pending => {
                    self.reserve = Some(reserve);
                    return Poll::Pending;
                }
                Poll::Ready(Ok(permit)) => {
                    let data = Bytes::copy_from_slice(&buf[..n]);
                    self.outbound
                        .send_data_owned_permit(self.stream_id, permit, data);
                    self.record_control_bytes(n);
                    return Poll::Ready(Ok(n));
                }
                Poll::Ready(Err(_)) => {
                    self.flush_control_bytes();
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "v2 lane closed",
                    )));
                }
            }
        }
        if self.outbound.bulk_capacity() > 0 {
            let reserved = match self.outbound.try_reserve_bulk() {
                Ok(permit) => {
                    let data = Bytes::copy_from_slice(&buf[..n]);
                    self.outbound.send_data_permit(self.stream_id, permit, data);
                    Some(true)
                }
                Err(mpsc::error::TrySendError::Closed(())) => Some(false),
                Err(mpsc::error::TrySendError::Full(())) => None,
            };
            match reserved {
                Some(true) => {
                    self.record_control_bytes(n);
                    return Poll::Ready(Ok(n));
                }
                Some(false) => {
                    self.flush_control_bytes();
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "v2 lane closed",
                    )));
                }
                None => {}
            }
        }
        // Queue full: wait for capacity through an owned reservation
        // future so the task waker is registered without busy-spin.
        let mut reserve = Box::pin(self.outbound.reserve_bulk_owned()) as ReserveFuture;
        match reserve.as_mut().poll(cx) {
            Poll::Pending => {
                self.reserve = Some(reserve);
                Poll::Pending
            }
            Poll::Ready(Ok(permit)) => {
                let data = Bytes::copy_from_slice(&buf[..n]);
                self.outbound
                    .send_data_owned_permit(self.stream_id, permit, data);
                self.record_control_bytes(n);
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(_)) => {
                self.flush_control_bytes();
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "v2 lane closed",
                )))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// Sends `Frame::StreamHalfClose` on the lane with bounded backpressure,
    /// closing only the write half; reads stay open until the peer half-closes
    /// or sends a terminal `StreamClose`.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.flush_control_bytes();
        if !self.write_closed {
            self.write_closed = true;
            self.reserve = None;
        }
        if self.half_close_sent || self.close_code.get().is_some() {
            self.half_close_sent = true;
            return Poll::Ready(Ok(()));
        }
        let half_close = Frame::StreamHalfClose {
            stream_id: self.stream_id,
        };
        if let Some(mut reserve) = self.half_close_reserve.take() {
            match reserve.as_mut().poll(cx) {
                Poll::Pending => {
                    self.half_close_reserve = Some(reserve);
                    return Poll::Pending;
                }
                Poll::Ready(Ok(permit)) => {
                    permit.send(half_close);
                    self.half_close_sent = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(_)) => {
                    self.half_close_sent = true;
                    return Poll::Ready(Ok(()));
                }
            }
        }
        match self.outbound.try_send(half_close) {
            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {
                self.half_close_sent = true;
                Poll::Ready(Ok(()))
            }
            Err(mpsc::error::TrySendError::Full(half_close)) => {
                let mut reserve = Box::pin(self.outbound.reserve_high_owned()) as ReserveFuture;
                match reserve.as_mut().poll(cx) {
                    Poll::Pending => {
                        self.half_close_reserve = Some(reserve);
                        Poll::Pending
                    }
                    Poll::Ready(Ok(permit)) => {
                        permit.send(half_close);
                        self.half_close_sent = true;
                        Poll::Ready(Ok(()))
                    }
                    Poll::Ready(Err(_)) => {
                        self.half_close_sent = true;
                        Poll::Ready(Ok(()))
                    }
                }
            }
        }
    }
}

impl Drop for V2TcpStream {
    fn drop(&mut self) {
        self.write_closed = true;
        self.flush_control_bytes();
        if let Some(tracking) = self.control_tracking.as_ref()
            && let Ok(mut tracker) = tracking.tracker.lock()
        {
            tracker.remove_stream(self.stream_id);
        }
        if let Ok(mut map) = self.streams.lock() {
            map.remove(&self.stream_id);
        }
        if !self.close_sent && self.close_code.get().is_none() {
            let code = self.close_frame_code();
            self.close_sent = true;
            self.closer.send_close(self.stream_id, code);
        }
    }
}

/// Registered UDP stream on the `Control` lane with its own bounded reply queue.
pub struct V2UdpStream {
    stream_id: u32,
    target: TargetAddr,
    outbound: OutboundSender,
    closer: CloseDelivery,
    streams: StreamMap,
    lane_closed: Arc<AtomicBool>,
    rx: mpsc::Receiver<StreamEvent>,
    closed: Arc<AtomicBool>,
    close_code: Arc<OnceLock<CloseCode>>,
    priority: Mutex<UdpPriorityTracker>,
}

impl V2UdpStream {
    /// Returns this UDP stream's wire identifier.
    pub const fn stream_id(&self) -> u32 {
        self.stream_id
    }

    /// Returns this UDP stream's fixed destination target.
    pub fn target(&self) -> &TargetAddr {
        &self.target
    }

    /// Returns true when this stream is locally closed or its lane died.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
            || self.lane_closed.load(Ordering::Acquire)
            || self.rx.is_closed()
    }

    /// Sends one UDP datagram to this stream's fixed target without blocking.
    pub fn send(&self, data: Bytes) -> Result<(), V2MuxError> {
        self.send_to(self.target.clone(), data)
    }

    /// Sends one UDP datagram to a per-datagram target without blocking.
    pub fn send_to(&self, target: TargetAddr, data: Bytes) -> Result<(), V2MuxError> {
        validate_target_addr(&target)?;
        if self.is_closed() {
            return Err(V2MuxError::Closed);
        }
        if data.len() > MAX_FRAME_PAYLOAD {
            return Err(V2MuxError::PayloadTooLarge);
        }
        let class = self
            .priority
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .classify(Instant::now(), target_port(&target), data.len());
        match self.outbound.try_send_udp(
            Frame::UdpDatagram {
                stream_id: self.stream_id,
                target,
                data,
            },
            class,
        ) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => Err(V2MuxError::QueueFull),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(V2MuxError::Closed),
        }
    }

    /// Receives the next reply routed to this UDP stream.
    ///
    /// Returns `Ok(None)` on a normal close or lane shutdown and an error
    /// mapped from non-normal close codes like [`V2TcpStream`].
    pub async fn recv(&mut self) -> Result<Option<V2UdpReply>, io::Error> {
        loop {
            match self.rx.recv().await {
                Some(StreamEvent::Udp(reply)) => return Ok(Some(reply)),
                Some(StreamEvent::Close(CloseCode::Normal)) | None => {
                    return match self.close_code.get().copied() {
                        Some(code) if code != CloseCode::Normal => Err(close_code_error(code)),
                        _ => Ok(None),
                    };
                }
                Some(StreamEvent::Close(code)) => return Err(close_code_error(code)),
                Some(StreamEvent::Data(_)) | Some(StreamEvent::HalfClose) => continue,
            }
        }
    }

    /// Sends `StreamClose(Normal)` and unregisters this UDP stream.
    pub async fn close(mut self) -> Result<(), V2MuxError> {
        self.close_inner().await
    }

    async fn close_inner(&mut self) -> Result<(), V2MuxError> {
        if self.closed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        if let Ok(mut map) = self.streams.lock()
            && map
                .get(&self.stream_id)
                .is_some_and(|entry| entry.kind == StreamKind::Udp)
        {
            map.remove(&self.stream_id);
        }
        if self.lane_closed.load(Ordering::Acquire) || self.outbound.is_closed() {
            return Err(V2MuxError::Closed);
        }
        let guard = UdpCloseGuard::new(self.closer.clone(), self.stream_id);
        let result = self
            .outbound
            .send(Frame::StreamClose {
                stream_id: self.stream_id,
                code: CloseCode::Normal,
            })
            .await;
        guard.disarm();
        result.map_err(|_| V2MuxError::Closed)
    }
}

impl Drop for V2UdpStream {
    fn drop(&mut self) {
        let was_closed = self.closed.swap(true, Ordering::AcqRel);
        if let Ok(mut map) = self.streams.lock()
            && map
                .get(&self.stream_id)
                .is_some_and(|entry| entry.kind == StreamKind::Udp)
        {
            map.remove(&self.stream_id);
        }
        if !was_closed {
            self.closer.send_close(self.stream_id, CloseCode::Normal);
        }
    }
}

fn close_code_error(code: CloseCode) -> io::Error {
    match code {
        CloseCode::Normal => io::Error::new(io::ErrorKind::UnexpectedEof, "v2 stream closed"),
        CloseCode::Reset => {
            io::Error::new(io::ErrorKind::ConnectionReset, "v2 stream reset by peer")
        }
        CloseCode::Rejected => io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "v2 stream rejected by peer",
        ),
        CloseCode::EgressBlocked => {
            io::Error::new(io::ErrorKind::PermissionDenied, "v2 stream egress blocked")
        }
        CloseCode::Timeout => io::Error::new(io::ErrorKind::TimedOut, "v2 stream timed out"),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::pin::Pin;
    use std::sync::atomic::AtomicUsize;
    use std::task::{Context, Poll};

    use super::*;
    use tokio::sync::Semaphore;

    #[test]
    fn close_codes_map_to_io_error_kinds() {
        assert_eq!(
            close_code_error(CloseCode::Reset).kind(),
            io::ErrorKind::ConnectionReset
        );
        assert_eq!(
            close_code_error(CloseCode::Rejected).kind(),
            io::ErrorKind::ConnectionRefused
        );
        assert_eq!(
            close_code_error(CloseCode::EgressBlocked).kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            close_code_error(CloseCode::Timeout).kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[tokio::test]
    async fn udp_full_queue_preserves_non_normal_close_code() {
        let (tx, rx) = mpsc::channel::<StreamEvent>(UDP_RX_QUEUE);
        let close_code = Arc::new(OnceLock::new());
        let entry = StreamEntry {
            kind: StreamKind::Udp,
            tx,
            closed: Arc::new(AtomicBool::new(false)),
            close_code: Arc::clone(&close_code),
        };
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 5353);
        for _ in 0..UDP_RX_QUEUE {
            entry
                .tx
                .try_send(StreamEvent::Udp(V2UdpReply {
                    stream_id: 1,
                    target: target.clone(),
                    data: Bytes::from_static(b"queued"),
                }))
                .expect("queue should accept up to capacity");
        }
        entry.record_close(CloseCode::Reset);
        drop(entry);

        let (outbound, _outbound_rx) = outbound_channel(1);
        let closer = test_closer(outbound.clone());
        let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
        let mut stream = V2UdpStream {
            stream_id: 1,
            target,
            outbound,
            closer,
            streams,
            lane_closed: Arc::new(AtomicBool::new(false)),
            rx,
            closed: Arc::new(AtomicBool::new(false)),
            close_code,
            priority: Mutex::new(UdpPriorityTracker::default()),
        };
        for _ in 0..UDP_RX_QUEUE {
            let reply = stream
                .recv()
                .await
                .expect("queued reply should remain readable")
                .expect("queued reply present");
            assert_eq!(reply.data.as_ref(), b"queued");
        }
        let error = stream
            .recv()
            .await
            .expect_err("close code must survive a full queue");
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    }

    #[test]
    fn udp_send_to_emits_per_datagram_target() {
        let (outbound, mut outbound_rx) = outbound_channel(4);
        let closer = test_closer(outbound.clone());
        let (_tx, rx) = mpsc::channel::<StreamEvent>(1);
        let default_target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 5353);
        let stream = V2UdpStream {
            stream_id: 9,
            target: default_target.clone(),
            outbound,
            closer,
            streams: Arc::new(Mutex::new(HashMap::new())),
            lane_closed: Arc::new(AtomicBool::new(false)),
            rx,
            closed: Arc::new(AtomicBool::new(false)),
            close_code: Arc::new(OnceLock::new()),
            priority: Mutex::new(UdpPriorityTracker::default()),
        };
        let target_a = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 1001);
        let target_b = TargetAddr::Domain("example.com".to_owned(), 53);

        stream
            .send_to(target_a.clone(), Bytes::from_static(b"a"))
            .expect("send_to target a");
        stream
            .send_to(target_b.clone(), Bytes::from_static(b"b"))
            .expect("send_to target b");
        assert_eq!(
            outbound_rx.try_recv().expect("target a frame"),
            Frame::UdpDatagram {
                stream_id: 9,
                target: target_a,
                data: Bytes::from_static(b"a"),
            }
        );
        assert_eq!(
            outbound_rx.try_recv().expect("target b frame"),
            Frame::UdpDatagram {
                stream_id: 9,
                target: target_b,
                data: Bytes::from_static(b"b"),
            }
        );
        stream.send(Bytes::from_static(b"c")).expect("default send");
        assert_eq!(
            outbound_rx.try_recv().expect("default target frame"),
            Frame::UdpDatagram {
                stream_id: 9,
                target: default_target,
                data: Bytes::from_static(b"c"),
            }
        );
        assert!(matches!(
            stream.send_to(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 0), Bytes::new()),
            Err(V2MuxError::InvalidTarget)
        ));
    }

    #[test]
    fn socket_addr_target_conversion_rejects_ipv6_and_zero_port() {
        let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
        assert_eq!(
            TargetAddr::try_from(v4).expect("v4 target"),
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443)
        );
        let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, 443));
        assert!(matches!(
            TargetAddr::try_from(v6),
            Err(V2MuxError::Ipv6Unsupported)
        ));
        let zero = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        assert!(matches!(
            TargetAddr::try_from(zero),
            Err(V2MuxError::InvalidTarget)
        ));
    }

    #[test]
    fn default_client_config_keeps_active_keepalive_timing() {
        use crate::v2::client::{DEFAULT_IO_TIMEOUT, DEFAULT_MAX_STREAMS_PER_LANE};
        use crate::v2::keepalive::DEFAULT_SCREEN_OFF_INTERVAL;

        let config = test_client_config_with_timeouts(Duration::from_secs(5));
        assert_eq!(config.io_timeout, DEFAULT_IO_TIMEOUT);
        assert_eq!(config.max_streams_per_lane, DEFAULT_MAX_STREAMS_PER_LANE);
        let timing = keepalive_timing(config.io_timeout);
        assert_eq!(timing.interval, Duration::from_secs(5));
        assert_eq!(timing.timeout, Duration::from_secs(15));
        assert_eq!(timing.screen_off_interval, DEFAULT_SCREEN_OFF_INTERVAL);
        assert!(!KeepalivePower::new().is_screen_off());
    }

    #[test]
    fn keepalive_timing_bounds_interval_and_timeout() {
        use crate::v2::keepalive::{DEFAULT_ACTIVE_INTERVAL, DEFAULT_KEEPALIVE_TIMEOUT};

        use crate::v2::keepalive::DEFAULT_SCREEN_OFF_INTERVAL;

        let default = keepalive_timing(Duration::ZERO);
        assert_eq!(default.interval, DEFAULT_ACTIVE_INTERVAL);
        assert_eq!(default.timeout, DEFAULT_KEEPALIVE_TIMEOUT);
        assert_eq!(default.screen_off_interval, DEFAULT_SCREEN_OFF_INTERVAL);
        assert_eq!(keepalive_timing(Duration::from_secs(3600)), default);
        let standard = keepalive_timing(Duration::from_secs(10));
        assert_eq!(standard.interval, Duration::from_secs(5));
        assert_eq!(standard.timeout, Duration::from_secs(15));
        let mobile = keepalive_timing(Duration::from_secs(60));
        assert_eq!(mobile.interval, Duration::from_secs(25));
        assert_eq!(mobile.timeout, Duration::from_secs(45));
        assert_eq!(mobile.timeout, DEFAULT_KEEPALIVE_TIMEOUT);
        let tight = keepalive_timing(Duration::from_secs(2));
        assert_eq!(tight.interval, Duration::from_secs(1));
        assert_eq!(tight.timeout, Duration::from_secs(3));
        let tiny = keepalive_timing(Duration::from_millis(1));
        assert_eq!(tiny.interval, MIN_AUTO_PING_INTERVAL);
        assert_eq!(tiny.timeout, Duration::from_millis(30));
    }

    struct DropCount(Arc<AtomicUsize>);

    impl Drop for DropCount {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    async fn pending_task(drops: Arc<AtomicUsize>, started: mpsc::Sender<()>) {
        let _guard = DropCount(drops);
        let _ = started.send(()).await;
        std::future::pending::<()>().await;
    }

    struct LaneProbe {
        outbound_rx: OutboundRx,
        closed: Arc<AtomicBool>,
        streams: StreamMap,
        stream_closed: Arc<AtomicBool>,
        close_code: Arc<OnceLock<CloseCode>>,
        ping_rx: oneshot::Receiver<u64>,
        task_drops: Arc<AtomicUsize>,
    }

    async fn test_lane() -> (LaneState, LaneProbe) {
        let (outbound, outbound_rx) = outbound_channel(8);
        let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
        let stream_closed = Arc::new(AtomicBool::new(false));
        let close_code = Arc::new(OnceLock::new());
        let (stream_tx, _stream_rx) = mpsc::channel::<StreamEvent>(4);
        streams.lock().expect("streams lock").insert(
            1,
            StreamEntry {
                kind: StreamKind::Tcp,
                tx: stream_tx,
                closed: Arc::clone(&stream_closed),
                close_code: Arc::clone(&close_code),
            },
        );
        let pending_pings = Arc::new(Mutex::new(HashMap::new()));
        let (ping_tx, ping_rx) = oneshot::channel();
        pending_pings.lock().expect("pings lock").insert(7, ping_tx);
        let closed = Arc::new(AtomicBool::new(false));
        let (shutdown_tx, _) = watch::channel(false);
        let shutdown = Arc::new(shutdown_tx);
        let closer =
            CloseDelivery::new(outbound.clone(), Arc::clone(&closed), Arc::clone(&shutdown));
        let next_ping_seq = Arc::new(AtomicU64::new(1));
        let task_drops = Arc::new(AtomicUsize::new(0));
        let (started_tx, mut started_rx) = mpsc::channel::<()>(3);
        let reader_task = tokio::spawn(pending_task(Arc::clone(&task_drops), started_tx.clone()));
        let writer_task = tokio::spawn(pending_task(Arc::clone(&task_drops), started_tx.clone()));
        let keepalive_task = tokio::spawn(pending_task(Arc::clone(&task_drops), started_tx));
        for _ in 0..3 {
            started_rx.recv().await.expect("task started");
        }
        let lane = LaneState {
            outbound,
            closer,
            streams: Arc::clone(&streams),
            pending_pings,
            write_waiters: Arc::new(Mutex::new(HashMap::new())),
            closed: Arc::clone(&closed),
            shutdown,
            next_ping_seq,
            reader_task,
            writer_task,
            keepalive_task,
            socket_guard: Arc::new(Mutex::new(None)),
        };
        let probe = LaneProbe {
            outbound_rx,
            closed,
            streams,
            stream_closed,
            close_code,
            ping_rx,
            task_drops,
        };
        (lane, probe)
    }

    async fn wait_task_drops(counter: &AtomicUsize, expected: usize) {
        tokio::time::timeout(Duration::from_secs(2), async {
            while counter.load(Ordering::SeqCst) < expected {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "tasks did not finish: {}/{}",
                counter.load(Ordering::SeqCst),
                expected
            )
        });
    }

    #[tokio::test]
    async fn lane_abort_is_idempotent_and_cleans_streams_and_tasks() {
        let (lane, mut probe) = test_lane().await;
        assert!(!lane.is_closed());
        lane.abort();
        lane.abort();
        assert!(lane.is_closed());
        assert!(probe.closed.load(Ordering::Acquire));
        assert!(probe.stream_closed.load(Ordering::Acquire));
        assert!(probe.close_code.get().is_none());
        assert!(probe.streams.lock().expect("streams lock").is_empty());
        assert!((&mut probe.ping_rx).await.is_err());
        assert!(probe.outbound_rx.try_recv().is_err());
        wait_task_drops(&probe.task_drops, 3).await;
    }

    #[tokio::test]
    async fn lane_drop_marks_closed_and_aborts_tasks() {
        let (lane, mut probe) = test_lane().await;
        drop(lane);
        assert!(probe.closed.load(Ordering::Acquire));
        assert!(probe.stream_closed.load(Ordering::Acquire));
        assert!(probe.streams.lock().expect("streams lock").is_empty());
        assert!((&mut probe.ping_rx).await.is_err());
        wait_task_drops(&probe.task_drops, 3).await;
    }

    fn test_client_config() -> Arc<V2ClientConfig> {
        test_client_config_with_timeouts(Duration::from_secs(5))
    }

    fn test_client_config_with_timeouts(timeout: Duration) -> Arc<V2ClientConfig> {
        test_client_config_with(timeout, None)
    }

    fn test_client_config_with_limit(limit: usize) -> Arc<V2ClientConfig> {
        test_client_config_with(Duration::from_secs(5), Some(limit))
    }

    fn test_client_config_with(timeout: Duration, limit: Option<usize>) -> Arc<V2ClientConfig> {
        let (cert, _key) = crate::v2::tls::generate_self_signed("whatsapp.net")
            .expect("generate test certificate");
        let tls =
            crate::v2::tls::build_client_config_pinned(cert).expect("build pinned test TLS config");
        let mut config = V2ClientConfig::new(
            tls,
            "whatsapp.net",
            zeroize::Zeroizing::new([0x11; crate::v2::AUTH_KEY_LEN]),
        );
        if let Some(limit) = limit {
            config = config.with_max_streams_per_lane(limit);
        }
        config.connect_timeout = timeout;
        config.handshake_timeout = timeout;
        Arc::new(config)
    }

    fn test_mux_client(control: LaneState) -> V2MuxClient {
        test_mux_client_with_config(control, test_client_config())
    }

    fn test_mux_client_with_config(control: LaneState, config: Arc<V2ClientConfig>) -> V2MuxClient {
        V2MuxClient {
            server_candidates: Arc::new(RwLock::new(Vec::new())),
            config,
            keepalive: Arc::new(KeepalivePower::new()),
            control,
            bulk: AsyncMutex::new(None),
            bulk_handle: Mutex::new(None),
            bulk_connect_backoff: Mutex::new(None),
            bulk_epoch: AtomicU64::new(0),
            next_stream_id: AtomicU32::new(1),
            tracker: Arc::new(Mutex::new(HybridChannelTracker::default())),
            control_flow_hook: OnceLock::new(),
        }
    }

    fn idle_test_lane(capacity: usize) -> (LaneState, OutboundRx) {
        let (outbound, outbound_rx) = outbound_channel(capacity);
        let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
        let pending_pings = Arc::new(Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let (shutdown_tx, _) = watch::channel(false);
        let shutdown = Arc::new(shutdown_tx);
        let closer =
            CloseDelivery::new(outbound.clone(), Arc::clone(&closed), Arc::clone(&shutdown));
        let lane = LaneState {
            outbound,
            closer,
            streams,
            pending_pings,
            write_waiters: Arc::new(Mutex::new(HashMap::new())),
            closed,
            shutdown,
            next_ping_seq: Arc::new(AtomicU64::new(1)),
            reader_task: tokio::spawn(std::future::pending::<()>()),
            writer_task: tokio::spawn(std::future::pending::<()>()),
            keepalive_task: tokio::spawn(std::future::pending::<()>()),
            socket_guard: Arc::new(Mutex::new(None)),
        };
        (lane, outbound_rx)
    }

    #[tokio::test]
    async fn client_abort_closes_control_and_bulk_without_consuming() {
        let (control, mut control_probe) = test_lane().await;
        let (bulk_lane, mut bulk_probe) = test_lane().await;
        let bulk = Arc::new(bulk_lane);
        let client = V2MuxClient {
            server_candidates: Arc::new(RwLock::new(Vec::new())),
            config: test_client_config(),
            keepalive: Arc::new(KeepalivePower::new()),
            control,
            bulk: AsyncMutex::new(Some(Arc::clone(&bulk))),
            bulk_handle: Mutex::new(Some(Arc::clone(&bulk))),
            bulk_connect_backoff: Mutex::new(None),
            bulk_epoch: AtomicU64::new(0),
            next_stream_id: AtomicU32::new(1),
            tracker: Arc::new(Mutex::new(HybridChannelTracker::default())),
            control_flow_hook: OnceLock::new(),
        };
        assert!(!client.is_closed());
        client.abort();
        client.abort();
        assert!(client.is_closed());
        assert!(control_probe.closed.load(Ordering::Acquire));
        assert!(bulk_probe.closed.load(Ordering::Acquire));
        assert!(bulk.is_closed());
        assert!(matches!(
            client.open_udp(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 53)),
            Err(V2MuxError::Closed)
        ));
        assert!(matches!(
            client
                .open_tcp(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 53))
                .await,
            Err(V2MuxError::Closed)
        ));
        assert!(matches!(
            client
                .open_bulk_tcp(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 53))
                .await,
            Err(V2MuxError::Closed)
        ));
        wait_task_drops(&control_probe.task_drops, 3).await;
        wait_task_drops(&bulk_probe.task_drops, 3).await;
        assert!((&mut control_probe.ping_rx).await.is_err());
        assert!((&mut bulk_probe.ping_rx).await.is_err());
        assert!(control_probe.outbound_rx.try_recv().is_err());
        assert!(bulk_probe.outbound_rx.try_recv().is_err());
        assert!(
            control_probe
                .streams
                .lock()
                .expect("control streams")
                .is_empty()
        );
        assert!(bulk_probe.streams.lock().expect("bulk streams").is_empty());
        drop(client);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn open_bulk_tcp_increments_epoch_only_for_fresh_lane() {
        use tokio::net::TcpListener;
        use tokio::time::timeout;

        use crate::v2::auth::{IdentityStore, UserIdentity};
        use crate::v2::server::{V2ServerConfig, handle_connection};
        use crate::v2::tls::{
            build_client_config_pinned, build_server_config, generate_self_signed,
        };

        timeout(Duration::from_secs(10), async {
            let (cert, cert_key) =
                generate_self_signed("whatsapp.net").expect("generate test certificate");
            let server_tls = build_server_config(cert.clone(), cert_key).expect("build server TLS");
            let client_tls = build_client_config_pinned(cert).expect("build client TLS");
            let mut auth_key = [0u8; crate::v2::AUTH_KEY_LEN];
            for (index, byte) in auth_key.iter_mut().enumerate() {
                *byte = 0x11u8.wrapping_add((index as u8).wrapping_mul(7));
            }
            let identities = IdentityStore::from_identities(vec![UserIdentity {
                name: "test".to_owned(),
                key: zeroize::Zeroizing::new(auth_key),
            }])
            .expect("build test identities");
            let server_config = Arc::new(
                V2ServerConfig::new(server_tls, Arc::new(identities))
                    .with_allow_private_egress(true),
            );
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind test server");
            let addr = listener.local_addr().expect("test server addr");
            let server_task = tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let config = Arc::clone(&server_config);
                    tokio::spawn(async move {
                        let _ = handle_connection(stream, config).await;
                    });
                }
            });
            let config = Arc::new(V2ClientConfig::new(
                client_tls,
                "whatsapp.net",
                zeroize::Zeroizing::new(auth_key),
            ));
            let client = V2MuxClient::connect(addr, config)
                .await
                .expect("connect mux");
            let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 9);
            assert_eq!(client.bulk_epoch(), 0);

            let stream = client
                .open_bulk_tcp(target.clone())
                .await
                .expect("fresh bulk open");
            assert_eq!(client.bulk_epoch(), 1);
            let stream2 = client
                .open_bulk_tcp(target.clone())
                .await
                .expect("reused bulk open");
            assert_eq!(client.bulk_epoch(), 1);

            let lane = client
                .bulk_handle
                .lock()
                .expect("bulk handle")
                .clone()
                .expect("installed bulk lane");
            lane.abort();
            let stream3 = client
                .open_bulk_tcp(target)
                .await
                .expect("reconnected bulk open");
            assert_eq!(client.bulk_epoch(), 2);

            drop(stream3);
            drop(stream2);
            drop(stream);
            client.abort();
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn bulk_connect_failure_backoff_fails_queued_waiters_without_serial_dials() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind stalling server");
        let addr = listener.local_addr().expect("listener addr");
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_task = Arc::clone(&accepted);
        let accept_task = tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                accepted_task.fetch_add(1, Ordering::SeqCst);
                held.push(stream);
            }
        });

        let (lane, _probe) = test_lane().await;
        let mut client = test_mux_client(lane);
        client.server_candidates = Arc::new(RwLock::new(vec![addr]));
        client.config = test_client_config_with_timeouts(Duration::from_millis(150));
        let client = Arc::new(client);
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 9);

        let mut tasks = Vec::new();
        for _ in 0..4 {
            let client = Arc::clone(&client);
            let target = target.clone();
            tasks.push(tokio::spawn(
                async move { client.open_bulk_tcp(target).await },
            ));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        let results = tokio::time::timeout(Duration::from_secs(2), async {
            let mut results = Vec::new();
            for task in tasks {
                results.push(task.await.expect("task join"));
            }
            results
        })
        .await
        .expect("queued bulk opens timed out");
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "queued waiters must not start serial handshakes"
        );
        assert!(results.iter().all(Result::is_err));
        assert_eq!(client.bulk_epoch(), 0);
        client.abort();
        accept_task.abort();
    }

    #[tokio::test]
    async fn bulk_open_gate_recheck_rejects_without_dialing() {
        let (lane, _probe) = test_lane().await;
        let client = test_mux_client(lane);
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 9);
        let error = match client
            .open_bulk_tcp_with_fresh_and_check(target, || Err(V2MuxError::Timeout))
            .await
        {
            Ok(_) => panic!("gate rejection must fail the open"),
            Err(error) => error,
        };
        assert!(matches!(error, V2MuxError::Timeout));
        assert_eq!(client.bulk_epoch(), 0);
        client.abort();
    }

    fn test_closer(outbound: OutboundSender) -> CloseDelivery {
        let (shutdown_tx, _) = watch::channel(false);
        CloseDelivery::new(
            outbound,
            Arc::new(AtomicBool::new(false)),
            Arc::new(shutdown_tx),
        )
    }

    fn test_tcp_stream(
        stream_id: u32,
        outbound: OutboundSender,
        streams: StreamMap,
        rx: mpsc::Receiver<StreamEvent>,
        close_code: Arc<OnceLock<CloseCode>>,
    ) -> V2TcpStream {
        let closer = test_closer(outbound.clone());
        V2TcpStream {
            stream_id,
            outbound,
            closer,
            streams,
            lane_closed: Arc::new(AtomicBool::new(false)),
            rx,
            read_buf: Bytes::new(),
            read_end: None,
            write_closed: false,
            reserve: None,
            half_close_reserve: None,
            half_close_sent: false,
            close_sent: false,
            close_code,
            control_tracking: None,
            pending_control_bytes: 0,
            control_bytes_total: 0,
        }
    }

    #[test]
    fn control_byte_tracking_batches_and_flushes_pending_bytes() {
        let tracker = Arc::new(Mutex::new(HybridChannelTracker::default()));
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443);
        let (outbound, _outbound_rx) = outbound_channel(8);
        let (_tx, rx) = mpsc::channel::<StreamEvent>(1);
        let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
        let mut stream = test_tcp_stream(7, outbound, streams, rx, Arc::new(OnceLock::new()));
        stream.control_tracking = Some(ControlTracking {
            tracker: Arc::clone(&tracker),
            target: target.clone(),
            hook: None,
            started_at: Some(Instant::now()),
            direct_preopen_triggered: false,
        });

        stream.record_control_bytes(CONTROL_BYTES_FLUSH_THRESHOLD - 1);
        {
            let tracker = tracker.lock().expect("tracker lock");
            assert_eq!(tracker.stream_count(), 0);
            assert_eq!(tracker.destination_count(), 0);
        }
        stream.record_control_bytes(1);
        {
            let tracker = tracker.lock().expect("tracker lock");
            assert_eq!(tracker.bytes_for(7), Some(CONTROL_BYTES_FLUSH_THRESHOLD));
            assert_eq!(tracker.destination_count(), 1);
        }
        drop(stream);

        let heavy_tracker = Arc::new(Mutex::new(HybridChannelTracker::default()));
        let heavy_target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 444);
        let (outbound, _outbound_rx) = outbound_channel(8);
        let (_tx, rx) = mpsc::channel::<StreamEvent>(1);
        let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
        let mut heavy_stream = test_tcp_stream(9, outbound, streams, rx, Arc::new(OnceLock::new()));
        heavy_stream.control_tracking = Some(ControlTracking {
            tracker: Arc::clone(&heavy_tracker),
            target: heavy_target.clone(),
            hook: None,
            started_at: Some(Instant::now()),
            direct_preopen_triggered: false,
        });
        heavy_tracker
            .lock()
            .expect("tracker lock")
            .record_control_bytes(9, &heavy_target, BULK_THRESHOLD_BYTES - 1, Instant::now());
        heavy_stream.control_bytes_total = BULK_THRESHOLD_BYTES - 1;
        heavy_stream.record_control_bytes(1);
        {
            let mut tracker = heavy_tracker.lock().expect("tracker lock");
            assert!(tracker.is_bulk(9));
            assert!(tracker.is_destination_heavy(&heavy_target, Instant::now()));
        }
        drop(heavy_stream);
        assert_eq!(
            heavy_tracker.lock().expect("tracker lock").bytes_for(9),
            None
        );

        let drop_tracker = Arc::new(Mutex::new(
            HybridChannelTracker::with_limits(8, 100).expect("tracker limits"),
        ));
        let drop_target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 445);
        let (outbound, _outbound_rx) = outbound_channel(8);
        let (_tx, rx) = mpsc::channel::<StreamEvent>(1);
        let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
        let mut drop_stream = test_tcp_stream(10, outbound, streams, rx, Arc::new(OnceLock::new()));
        drop_stream.control_tracking = Some(ControlTracking {
            tracker: Arc::clone(&drop_tracker),
            target: drop_target.clone(),
            hook: None,
            started_at: Some(Instant::now()),
            direct_preopen_triggered: false,
        });
        drop_stream.record_control_bytes(120);
        assert_eq!(drop_tracker.lock().expect("tracker lock").stream_count(), 0);
        drop(drop_stream);
        let mut tracker = drop_tracker.lock().expect("tracker lock");
        assert_eq!(tracker.bytes_for(10), None);
        assert!(tracker.is_destination_heavy(&drop_target, Instant::now()));
    }

    #[tokio::test]
    async fn tcp_stream_half_close_keeps_map_and_drop_sends_terminal_close() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
        let (outbound, mut outbound_rx) = outbound_channel(8);
        let (tx, rx) = mpsc::channel::<StreamEvent>(4);
        let close_code = Arc::new(OnceLock::new());
        streams.lock().expect("streams lock").insert(
            3,
            StreamEntry {
                kind: StreamKind::Tcp,
                tx: tx.clone(),
                closed: Arc::new(AtomicBool::new(false)),
                close_code: Arc::clone(&close_code),
            },
        );
        let mut stream = test_tcp_stream(
            3,
            outbound,
            Arc::clone(&streams),
            rx,
            Arc::clone(&close_code),
        );

        stream.shutdown().await.expect("half-close write");
        assert_eq!(
            outbound_rx.recv().await.expect("half-close frame"),
            Frame::StreamHalfClose { stream_id: 3 }
        );
        assert!(streams.lock().expect("streams lock").contains_key(&3));
        let error = stream
            .write(b"late")
            .await
            .expect_err("write after half-close must fail");
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);

        tx.send(StreamEvent::Data(Bytes::from_static(b"late-response")))
            .await
            .expect("queue response after half-close");
        let mut response = [0u8; 13];
        stream
            .read_exact(&mut response)
            .await
            .expect("read after local half-close");
        assert_eq!(&response, b"late-response");

        tx.send(StreamEvent::HalfClose)
            .await
            .expect("queue peer half-close");
        let mut eof = [0u8; 1];
        assert_eq!(stream.read(&mut eof).await.expect("peer EOF"), 0);

        drop(stream);
        assert!(!streams.lock().expect("streams lock").contains_key(&3));
        assert_eq!(
            outbound_rx.recv().await.expect("terminal close frame"),
            Frame::StreamClose {
                stream_id: 3,
                code: CloseCode::Normal,
            }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn full_stalled_stream_does_not_block_other_frames() {
        use tokio::io::AsyncReadExt;

        let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
        let pending_pings: Arc<Mutex<HashMap<u64, oneshot::Sender<u64>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (outbound, mut outbound_rx) = outbound_channel(8);
        let closer = test_closer(outbound.clone());

        let (stalled_tx, stalled_rx) = mpsc::channel::<StreamEvent>(STREAM_RX_QUEUE);
        for _ in 0..STREAM_RX_QUEUE {
            stalled_tx
                .try_send(StreamEvent::Data(Bytes::from_static(b"q")))
                .expect("fill stalled queue");
        }
        let stalled_closed = Arc::new(AtomicBool::new(false));
        let stalled_code = Arc::new(OnceLock::new());
        let (other_tx, mut other_rx) = mpsc::channel::<StreamEvent>(STREAM_RX_QUEUE);
        let other_closed = Arc::new(AtomicBool::new(false));
        let other_code = Arc::new(OnceLock::new());
        let (udp_tx, mut udp_rx) = mpsc::channel::<StreamEvent>(UDP_RX_QUEUE);
        let udp_closed = Arc::new(AtomicBool::new(false));
        let udp_code = Arc::new(OnceLock::new());
        {
            let mut map = streams.lock().expect("streams lock");
            map.insert(
                1,
                StreamEntry {
                    kind: StreamKind::Tcp,
                    tx: stalled_tx,
                    closed: Arc::clone(&stalled_closed),
                    close_code: Arc::clone(&stalled_code),
                },
            );
            map.insert(
                2,
                StreamEntry {
                    kind: StreamKind::Tcp,
                    tx: other_tx,
                    closed: Arc::clone(&other_closed),
                    close_code: Arc::clone(&other_code),
                },
            );
            map.insert(
                3,
                StreamEntry {
                    kind: StreamKind::Udp,
                    tx: udp_tx,
                    closed: Arc::clone(&udp_closed),
                    close_code: Arc::clone(&udp_code),
                },
            );
        }
        let (pong_tx, mut pong_rx) = oneshot::channel();
        pending_pings
            .lock()
            .expect("pings lock")
            .insert(77, pong_tx);

        handle_inbound_frame(
            Frame::StreamData {
                stream_id: 1,
                data: Bytes::from_static(b"overflow"),
            },
            &streams,
            &pending_pings,
            &closer,
        )
        .await;
        handle_inbound_frame(Frame::Pong { seq: 77 }, &streams, &pending_pings, &closer).await;
        handle_inbound_frame(
            Frame::UdpDatagram {
                stream_id: 3,
                target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 5353),
                data: Bytes::from_static(b"u"),
            },
            &streams,
            &pending_pings,
            &closer,
        )
        .await;
        handle_inbound_frame(
            Frame::StreamData {
                stream_id: 2,
                data: Bytes::from_static(b"ok"),
            },
            &streams,
            &pending_pings,
            &closer,
        )
        .await;

        {
            let map = streams.lock().expect("streams lock");
            assert!(!map.contains_key(&1));
            assert!(map.contains_key(&2));
            assert!(map.contains_key(&3));
        }
        assert!(stalled_closed.load(Ordering::Acquire));
        assert_eq!(stalled_code.get(), Some(&CloseCode::Reset));
        assert_eq!(
            outbound_rx
                .try_recv()
                .expect("reset close sent best effort"),
            Frame::StreamClose {
                stream_id: 1,
                code: CloseCode::Reset,
            }
        );
        assert_eq!(pong_rx.try_recv().expect("pong delivered"), 77);
        assert!(matches!(
            other_rx.try_recv(),
            Ok(StreamEvent::Data(data)) if data.as_ref() == b"ok"
        ));
        assert!(matches!(
            udp_rx.try_recv(),
            Ok(StreamEvent::Udp(reply)) if reply.stream_id == 3 && reply.data.as_ref() == b"u"
        ));

        let mut stalled = test_tcp_stream(
            1,
            outbound.clone(),
            Arc::clone(&streams),
            stalled_rx,
            Arc::clone(&stalled_code),
        );
        let mut byte = [0u8; 1];
        for _ in 0..STREAM_RX_QUEUE {
            stalled
                .read_exact(&mut byte)
                .await
                .expect("queued data must remain readable");
            assert_eq!(byte, [b'q']);
        }
        let error = stalled.read(&mut byte).await.expect_err("reset error");
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    }

    #[tokio::test(start_paused = true)]
    async fn full_tcp_queue_yields_until_consumer_drains() {
        let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
        let pending_pings: Arc<Mutex<HashMap<u64, oneshot::Sender<u64>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (outbound, mut outbound_rx) = outbound_channel(4);
        let closer = test_closer(outbound);
        let (tx, mut rx) = mpsc::channel::<StreamEvent>(STREAM_RX_QUEUE);
        for _ in 0..STREAM_RX_QUEUE {
            tx.try_send(StreamEvent::Data(Bytes::from_static(b"q")))
                .expect("fill queue");
        }
        let closed = Arc::new(AtomicBool::new(false));
        let close_code = Arc::new(OnceLock::new());
        streams.lock().expect("streams lock").insert(
            5,
            StreamEntry {
                kind: StreamKind::Tcp,
                tx,
                closed: Arc::clone(&closed),
                close_code: Arc::clone(&close_code),
            },
        );
        let drain = tokio::spawn(async move {
            for _ in 0..STREAM_RX_QUEUE {
                let _ = rx.recv().await;
            }
            match rx.recv().await {
                Some(StreamEvent::Data(data)) => assert_eq!(data.as_ref(), b"overflow"),
                _ => panic!("expected overflow frame after drained queue"),
            }
        });
        tokio::time::timeout(
            Duration::from_secs(1),
            handle_inbound_frame(
                Frame::StreamData {
                    stream_id: 5,
                    data: Bytes::from_static(b"overflow"),
                },
                &streams,
                &pending_pings,
                &closer,
            ),
        )
        .await
        .expect("transiently full queue must yield and deliver");
        drain.await.expect("drain task");
        assert!(streams.lock().expect("streams lock").contains_key(&5));
        assert!(!closed.load(Ordering::Acquire));
        assert!(outbound_rx.try_recv().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn full_tcp_queue_drains_after_brief_consumer_delay_in_order() {
        let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
        let pending_pings: Arc<Mutex<HashMap<u64, oneshot::Sender<u64>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (outbound, mut outbound_rx) = outbound_channel(4);
        let closer = test_closer(outbound);
        let (tx, mut rx) = mpsc::channel::<StreamEvent>(STREAM_RX_QUEUE);
        for index in 0..STREAM_RX_QUEUE {
            tx.try_send(StreamEvent::Data(Bytes::from(vec![index as u8])))
                .expect("fill queue");
        }
        let closed = Arc::new(AtomicBool::new(false));
        let close_code = Arc::new(OnceLock::new());
        streams.lock().expect("streams lock").insert(
            6,
            StreamEntry {
                kind: StreamKind::Tcp,
                tx,
                closed: Arc::clone(&closed),
                close_code: Arc::clone(&close_code),
            },
        );
        let drain = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let mut events = Vec::with_capacity(STREAM_RX_QUEUE + 1);
            for _ in 0..=STREAM_RX_QUEUE {
                match rx.recv().await.expect("route keeps queue open") {
                    StreamEvent::Data(data) => events.push(data),
                    _ => panic!("unexpected close or half-close"),
                }
            }
            events
        });
        handle_inbound_frame(
            Frame::StreamData {
                stream_id: 6,
                data: Bytes::from_static(b"overflow"),
            },
            &streams,
            &pending_pings,
            &closer,
        )
        .await;
        assert!(streams.lock().expect("streams lock").contains_key(&6));
        assert!(!closed.load(Ordering::Acquire));
        assert!(close_code.get().is_none());
        assert!(outbound_rx.try_recv().is_err());
        let events = drain.await.expect("drain task");
        assert_eq!(events.len(), STREAM_RX_QUEUE + 1);
        for (index, data) in events[..STREAM_RX_QUEUE].iter().enumerate() {
            assert_eq!(data.as_ref(), &[index as u8]);
        }
        assert_eq!(events[STREAM_RX_QUEUE].as_ref(), b"overflow");
    }

    #[tokio::test(start_paused = true)]
    async fn full_tcp_queue_resets_stalled_stream_at_deadline() {
        let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
        let pending_pings: Arc<Mutex<HashMap<u64, oneshot::Sender<u64>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (outbound, mut outbound_rx) = outbound_channel(4);
        let closer = test_closer(outbound);
        let (tx, _rx) = mpsc::channel::<StreamEvent>(STREAM_RX_QUEUE);
        for _ in 0..STREAM_RX_QUEUE {
            tx.try_send(StreamEvent::Data(Bytes::from_static(b"q")))
                .expect("fill queue");
        }
        let closed = Arc::new(AtomicBool::new(false));
        let close_code = Arc::new(OnceLock::new());
        streams.lock().expect("streams lock").insert(
            7,
            StreamEntry {
                kind: StreamKind::Tcp,
                tx,
                closed: Arc::clone(&closed),
                close_code: Arc::clone(&close_code),
            },
        );
        let start = tokio::time::Instant::now();
        handle_inbound_frame(
            Frame::StreamData {
                stream_id: 7,
                data: Bytes::from_static(b"overflow"),
            },
            &streams,
            &pending_pings,
            &closer,
        )
        .await;
        let elapsed = start.elapsed();
        assert!(
            elapsed >= STREAM_RX_BACKPRESSURE_DEADLINE,
            "stalled queue reset before deadline: {elapsed:?}"
        );
        assert!(
            elapsed <= STREAM_RX_BACKPRESSURE_DEADLINE + STREAM_RX_BACKPRESSURE_RECHECK,
            "stalled queue reset past deadline bound: {elapsed:?}"
        );
        assert!(streams.lock().expect("streams lock").is_empty());
        assert!(closed.load(Ordering::Acquire));
        assert_eq!(close_code.get(), Some(&CloseCode::Reset));
        assert_eq!(
            outbound_rx.try_recv().expect("reset close sent"),
            Frame::StreamClose {
                stream_id: 7,
                code: CloseCode::Reset,
            }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn full_tcp_queue_handles_stream_removed_while_waiting() {
        let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
        let pending_pings: Arc<Mutex<HashMap<u64, oneshot::Sender<u64>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (outbound, mut outbound_rx) = outbound_channel(4);
        let closer = test_closer(outbound);
        let (tx, _rx) = mpsc::channel::<StreamEvent>(STREAM_RX_QUEUE);
        for _ in 0..STREAM_RX_QUEUE {
            tx.try_send(StreamEvent::Data(Bytes::from_static(b"q")))
                .expect("fill queue");
        }
        let closed = Arc::new(AtomicBool::new(false));
        let close_code = Arc::new(OnceLock::new());
        streams.lock().expect("streams lock").insert(
            8,
            StreamEntry {
                kind: StreamKind::Tcp,
                tx,
                closed: Arc::clone(&closed),
                close_code: Arc::clone(&close_code),
            },
        );
        let task_streams = Arc::clone(&streams);
        let task = tokio::spawn(async move {
            handle_inbound_frame(
                Frame::StreamData {
                    stream_id: 8,
                    data: Bytes::from_static(b"overflow"),
                },
                &task_streams,
                &pending_pings,
                &closer,
            )
            .await;
        });
        tokio::task::yield_now().await;
        assert!(
            !task.is_finished(),
            "route must be waiting on the full queue"
        );
        let removed = streams.lock().expect("streams lock").remove(&8);
        assert!(removed.is_some());
        tokio::time::timeout(Duration::from_millis(100), task)
            .await
            .expect("route must notice removal before deadline")
            .expect("route task join");
        assert!(!closed.load(Ordering::Acquire));
        assert!(close_code.get().is_none());
        assert!(outbound_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn closed_tcp_stream_entry_is_ignored_without_reset() {
        let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
        let pending_pings: Arc<Mutex<HashMap<u64, oneshot::Sender<u64>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (outbound, mut outbound_rx) = outbound_channel(4);
        let closer = test_closer(outbound);
        let (tx, _rx) = mpsc::channel::<StreamEvent>(STREAM_RX_QUEUE);
        let closed = Arc::new(AtomicBool::new(true));
        let close_code = Arc::new(OnceLock::new());
        streams.lock().expect("streams lock").insert(
            9,
            StreamEntry {
                kind: StreamKind::Tcp,
                tx,
                closed: Arc::clone(&closed),
                close_code: Arc::clone(&close_code),
            },
        );
        handle_inbound_frame(
            Frame::StreamData {
                stream_id: 9,
                data: Bytes::from_static(b"late"),
            },
            &streams,
            &pending_pings,
            &closer,
        )
        .await;
        assert!(streams.lock().expect("streams lock").contains_key(&9));
        assert!(closed.load(Ordering::Acquire));
        assert!(close_code.get().is_none());
        assert!(outbound_rx.try_recv().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn half_close_while_queue_full_resets_stalled_stream() {
        use tokio::io::AsyncReadExt;

        let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
        let pending_pings: Arc<Mutex<HashMap<u64, oneshot::Sender<u64>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (outbound, mut outbound_rx) = outbound_channel(8);
        let closer = test_closer(outbound.clone());
        let (tx, rx) = mpsc::channel::<StreamEvent>(STREAM_RX_QUEUE);
        for _ in 0..STREAM_RX_QUEUE {
            tx.try_send(StreamEvent::Data(Bytes::from_static(b"q")))
                .expect("fill queue");
        }
        let closed = Arc::new(AtomicBool::new(false));
        let close_code = Arc::new(OnceLock::new());
        streams.lock().expect("streams lock").insert(
            6,
            StreamEntry {
                kind: StreamKind::Tcp,
                tx,
                closed: Arc::clone(&closed),
                close_code: Arc::clone(&close_code),
            },
        );

        handle_inbound_frame(
            Frame::StreamHalfClose { stream_id: 6 },
            &streams,
            &pending_pings,
            &closer,
        )
        .await;

        assert!(streams.lock().expect("streams lock").is_empty());
        assert!(closed.load(Ordering::Acquire));
        assert_eq!(close_code.get(), Some(&CloseCode::Reset));
        assert_eq!(
            outbound_rx.try_recv().expect("reset close sent"),
            Frame::StreamClose {
                stream_id: 6,
                code: CloseCode::Reset,
            }
        );

        let mut stream = test_tcp_stream(6, outbound, Arc::clone(&streams), rx, close_code);
        let mut byte = [0u8; 1];
        for _ in 0..STREAM_RX_QUEUE {
            stream
                .read_exact(&mut byte)
                .await
                .expect("queued data must remain readable");
            assert_eq!(byte, [b'q']);
        }
        let error = stream.read(&mut byte).await.expect_err("reset error");
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    }

    #[tokio::test]
    async fn stream_half_close_ignores_unknown_and_udp_ids() {
        let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
        let pending_pings: Arc<Mutex<HashMap<u64, oneshot::Sender<u64>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (outbound, mut outbound_rx) = outbound_channel(4);
        let closer = test_closer(outbound);
        let (udp_tx, _udp_rx) = mpsc::channel::<StreamEvent>(4);
        let udp_closed = Arc::new(AtomicBool::new(false));
        streams.lock().expect("streams lock").insert(
            2,
            StreamEntry {
                kind: StreamKind::Udp,
                tx: udp_tx,
                closed: Arc::clone(&udp_closed),
                close_code: Arc::new(OnceLock::new()),
            },
        );

        handle_inbound_frame(
            Frame::StreamHalfClose { stream_id: 99 },
            &streams,
            &pending_pings,
            &closer,
        )
        .await;
        handle_inbound_frame(
            Frame::StreamHalfClose { stream_id: 2 },
            &streams,
            &pending_pings,
            &closer,
        )
        .await;

        let map = streams.lock().expect("streams lock");
        assert!(!map.contains_key(&99));
        assert!(map.contains_key(&2));
        assert!(!udp_closed.load(Ordering::Acquire));
        drop(map);
        assert!(outbound_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn tcp_stream_close_with_full_queue_preserves_close_code() {
        use tokio::io::AsyncReadExt;

        let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
        let pending_pings: Arc<Mutex<HashMap<u64, oneshot::Sender<u64>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (outbound, mut outbound_rx) = outbound_channel(1);
        let closer = test_closer(outbound.clone());
        let (tx, rx) = mpsc::channel::<StreamEvent>(STREAM_RX_QUEUE);
        for _ in 0..STREAM_RX_QUEUE {
            tx.try_send(StreamEvent::Data(Bytes::from_static(b"q")))
                .expect("fill queue");
        }
        let closed = Arc::new(AtomicBool::new(false));
        let close_code = Arc::new(OnceLock::new());
        streams.lock().expect("streams lock").insert(
            4,
            StreamEntry {
                kind: StreamKind::Tcp,
                tx,
                closed: Arc::clone(&closed),
                close_code: Arc::clone(&close_code),
            },
        );

        handle_inbound_frame(
            Frame::StreamClose {
                stream_id: 4,
                code: CloseCode::Reset,
            },
            &streams,
            &pending_pings,
            &closer,
        )
        .await;

        assert!(streams.lock().expect("streams lock").is_empty());
        assert!(closed.load(Ordering::Acquire));
        assert_eq!(close_code.get(), Some(&CloseCode::Reset));
        assert!(outbound_rx.try_recv().is_err());

        let mut stream = test_tcp_stream(4, outbound, Arc::clone(&streams), rx, close_code);
        let mut byte = [0u8; 1];
        for _ in 0..STREAM_RX_QUEUE {
            stream
                .read_exact(&mut byte)
                .await
                .expect("queued data must remain readable");
            assert_eq!(byte, [b'q']);
        }
        let error = stream.read(&mut byte).await.expect_err("close error");
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    }

    fn confirm_ping_written(write_waiters: &Mutex<HashMap<u64, oneshot::Sender<()>>>, seq: u64) {
        let tx = write_waiters
            .lock()
            .expect("write waiters lock")
            .remove(&seq)
            .expect("pending write waiter");
        tx.send(()).expect("confirm ping written");
    }

    #[tokio::test(start_paused = true)]
    async fn keepalive_loop_pings_and_expires_unanswered_pongs() {
        let (outbound, mut outbound_rx) = outbound_channel(4);
        let pending_pings = Arc::new(Mutex::new(HashMap::new()));
        let write_waiters = Arc::new(Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let (shutdown_tx, _) = watch::channel(false);
        let shutdown = Arc::new(shutdown_tx);
        let closer =
            CloseDelivery::new(outbound.clone(), Arc::clone(&closed), Arc::clone(&shutdown));
        let next_seq = Arc::new(AtomicU64::new(1));
        let timing = KeepaliveTiming {
            interval: Duration::from_secs(10),
            timeout: Duration::from_secs(5),
            screen_off_interval: Duration::from_secs(120),
        };
        let task = tokio::spawn(run_keepalive_loop(
            outbound,
            Arc::clone(&pending_pings),
            Arc::clone(&write_waiters),
            Arc::clone(&next_seq),
            timing,
            Arc::new(KeepalivePower::new()),
            closer,
        ));

        let first = tokio::time::timeout(Duration::from_secs(11), outbound_rx.recv())
            .await
            .expect("first ping timeout")
            .expect("outbound closed");
        assert_eq!(first, Frame::Ping { seq: 1 });
        confirm_ping_written(&write_waiters, 1);
        {
            let mut map = pending_pings.lock().expect("pings lock");
            assert_eq!(map.len(), 1);
            let tx = map.remove(&1).expect("pending ping");
            drop(map);
            tx.send(1).expect("deliver pong");
        }

        let second = tokio::time::timeout(Duration::from_secs(11), outbound_rx.recv())
            .await
            .expect("second ping timeout")
            .expect("outbound closed");
        assert_eq!(second, Frame::Ping { seq: 2 });
        confirm_ping_written(&write_waiters, 2);
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert!(
            write_waiters.lock().expect("write waiters lock").is_empty(),
            "write waiter must be removed after confirmation"
        );
        assert!(
            pending_pings.lock().expect("pings lock").is_empty(),
            "unanswered pong must be removed after timeout"
        );
        assert!(
            closed.load(Ordering::Acquire),
            "unanswered pong must close the lane"
        );
        assert!(*shutdown.borrow(), "lane shutdown must be signaled");
        assert!(
            outbound_rx.try_recv().is_err(),
            "no ping before the next interval"
        );
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("keepalive task did not stop")
            .expect("keepalive task join");
    }

    #[tokio::test(start_paused = true)]
    async fn keepalive_loop_tolerates_slow_pong_but_closes_after_timeout() {
        let (outbound, mut outbound_rx) = outbound_channel(4);
        let pending_pings = Arc::new(Mutex::new(HashMap::new()));
        let write_waiters = Arc::new(Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let (shutdown_tx, _) = watch::channel(false);
        let shutdown = Arc::new(shutdown_tx);
        let closer =
            CloseDelivery::new(outbound.clone(), Arc::clone(&closed), Arc::clone(&shutdown));
        let next_seq = Arc::new(AtomicU64::new(1));
        let timing = keepalive_timing(Duration::from_secs(10));
        assert_eq!(timing.interval, Duration::from_secs(5));
        assert_eq!(timing.timeout, Duration::from_secs(15));
        let task = tokio::spawn(run_keepalive_loop(
            outbound,
            Arc::clone(&pending_pings),
            Arc::clone(&write_waiters),
            Arc::clone(&next_seq),
            timing,
            Arc::new(KeepalivePower::new()),
            closer,
        ));

        let first = tokio::time::timeout(Duration::from_secs(6), outbound_rx.recv())
            .await
            .expect("first ping timeout")
            .expect("outbound closed");
        assert_eq!(first, Frame::Ping { seq: 1 });
        confirm_ping_written(&write_waiters, 1);

        tokio::time::sleep(Duration::from_secs(6)).await;
        assert!(
            !closed.load(Ordering::Acquire),
            "a 6s pong delay must not close the lane"
        );
        assert!(!*shutdown.borrow());
        assert_eq!(pending_pings.lock().expect("pings lock").len(), 1);

        {
            let mut map = pending_pings.lock().expect("pings lock");
            let tx = map.remove(&1).expect("pending ping");
            drop(map);
            tx.send(1).expect("deliver delayed pong");
        }
        assert!(!closed.load(Ordering::Acquire));

        let second = tokio::time::timeout(Duration::from_secs(6), outbound_rx.recv())
            .await
            .expect("second ping timeout")
            .expect("outbound closed");
        assert_eq!(second, Frame::Ping { seq: 2 });
        confirm_ping_written(&write_waiters, 2);
        tokio::time::sleep(Duration::from_secs(14)).await;
        assert!(
            !closed.load(Ordering::Acquire),
            "lane must stay open until the pong timeout"
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(
            closed.load(Ordering::Acquire),
            "sustained silence past the pong timeout must close the lane"
        );
        assert!(*shutdown.borrow());
        assert!(pending_pings.lock().expect("pings lock").is_empty());
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("keepalive task did not stop")
            .expect("keepalive task join");
    }

    #[tokio::test(start_paused = true)]
    async fn keepalive_loop_mobile_timeout_survives_cellular_stall() {
        let (outbound, mut outbound_rx) = outbound_channel(4);
        let pending_pings = Arc::new(Mutex::new(HashMap::new()));
        let write_waiters = Arc::new(Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let (shutdown_tx, _) = watch::channel(false);
        let shutdown = Arc::new(shutdown_tx);
        let closer =
            CloseDelivery::new(outbound.clone(), Arc::clone(&closed), Arc::clone(&shutdown));
        let next_seq = Arc::new(AtomicU64::new(1));
        let timing = keepalive_timing(Duration::from_secs(60));
        assert_eq!(timing.interval, Duration::from_secs(25));
        assert_eq!(timing.timeout, Duration::from_secs(45));
        let task = tokio::spawn(run_keepalive_loop(
            outbound,
            Arc::clone(&pending_pings),
            Arc::clone(&write_waiters),
            Arc::clone(&next_seq),
            timing,
            Arc::new(KeepalivePower::new()),
            closer,
        ));

        let first = tokio::time::timeout(Duration::from_secs(26), outbound_rx.recv())
            .await
            .expect("first mobile ping timeout")
            .expect("outbound closed");
        assert_eq!(first, Frame::Ping { seq: 1 });
        confirm_ping_written(&write_waiters, 1);
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert!(
            !closed.load(Ordering::Acquire),
            "a 30 s cellular stall must not close the mobile lane"
        );
        assert!(!*shutdown.borrow());
        {
            let mut map = pending_pings.lock().expect("pings lock");
            let tx = map.remove(&1).expect("pending mobile ping");
            drop(map);
            tx.send(1).expect("deliver delayed mobile pong");
        }
        assert!(!closed.load(Ordering::Acquire));

        let second = tokio::time::timeout(Duration::from_secs(26), outbound_rx.recv())
            .await
            .expect("second mobile ping timeout")
            .expect("outbound closed");
        assert_eq!(second, Frame::Ping { seq: 2 });
        confirm_ping_written(&write_waiters, 2);
        tokio::time::sleep(Duration::from_secs(44)).await;
        assert!(
            !closed.load(Ordering::Acquire),
            "lane must stay open until the 45 s mobile pong timeout"
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(
            closed.load(Ordering::Acquire),
            "silence past the 45 s mobile pong timeout must close the lane"
        );
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("keepalive task did not stop")
            .expect("keepalive task join");
    }

    #[tokio::test(start_paused = true)]
    async fn keepalive_loop_respects_max_pending_pings() {
        let (outbound, mut outbound_rx) = outbound_channel(4);
        let pending_pings = Arc::new(Mutex::new(HashMap::new()));
        let write_waiters = Arc::new(Mutex::new(HashMap::new()));
        {
            let mut map = pending_pings.lock().expect("pings lock");
            for seq in 0..MAX_PENDING_PINGS as u64 {
                let (tx, _rx) = oneshot::channel();
                map.insert(seq, tx);
            }
        }
        let closed = Arc::new(AtomicBool::new(false));
        let (shutdown_tx, _) = watch::channel(false);
        let shutdown = Arc::new(shutdown_tx);
        let closer =
            CloseDelivery::new(outbound.clone(), Arc::clone(&closed), Arc::clone(&shutdown));
        let next_seq = Arc::new(AtomicU64::new(1));
        let timing = KeepaliveTiming {
            interval: Duration::from_secs(1),
            timeout: Duration::from_millis(500),
            screen_off_interval: Duration::from_secs(120),
        };
        let task = tokio::spawn(run_keepalive_loop(
            outbound,
            Arc::clone(&pending_pings),
            Arc::clone(&write_waiters),
            Arc::clone(&next_seq),
            timing,
            Arc::new(KeepalivePower::new()),
            closer,
        ));

        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(
            outbound_rx.try_recv().is_err(),
            "full pending map must skip the ping"
        );
        assert_eq!(
            pending_pings.lock().expect("pings lock").len(),
            MAX_PENDING_PINGS
        );
        assert!(
            write_waiters.lock().expect("write waiters lock").is_empty(),
            "skipped ping must not register a write waiter"
        );
        pending_pings.lock().expect("pings lock").clear();

        let frame = tokio::time::timeout(Duration::from_secs(2), outbound_rx.recv())
            .await
            .expect("ping after map cleared timeout");
        assert_eq!(frame.expect("outbound closed"), Frame::Ping { seq: 1 });
        assert_eq!(
            write_waiters.lock().expect("write waiters lock").len(),
            1,
            "sent ping must wait for write confirmation"
        );
        shutdown.send_replace(true);
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("keepalive task did not stop")
            .expect("keepalive task join");
        assert!(
            write_waiters.lock().expect("write waiters lock").is_empty(),
            "shutdown must drop the pending write waiter"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn screen_off_uses_long_interval_and_never_closes_on_pong_timeout() {
        let (outbound, mut outbound_rx) = outbound_channel(4);
        let pending_pings = Arc::new(Mutex::new(HashMap::new()));
        let write_waiters = Arc::new(Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let (shutdown_tx, _) = watch::channel(false);
        let shutdown = Arc::new(shutdown_tx);
        let closer =
            CloseDelivery::new(outbound.clone(), Arc::clone(&closed), Arc::clone(&shutdown));
        let next_seq = Arc::new(AtomicU64::new(1));
        let timing = keepalive_timing(Duration::from_secs(10));
        assert_eq!(timing.interval, Duration::from_secs(5));
        assert_eq!(timing.timeout, Duration::from_secs(15));
        assert_eq!(timing.screen_off_interval, Duration::from_secs(120));
        let power = Arc::new(KeepalivePower::new());
        power.set_screen_off(true);
        let task = tokio::spawn(run_keepalive_loop(
            outbound,
            Arc::clone(&pending_pings),
            Arc::clone(&write_waiters),
            Arc::clone(&next_seq),
            timing,
            Arc::clone(&power),
            closer,
        ));

        tokio::time::sleep(Duration::from_secs(119)).await;
        assert!(
            outbound_rx.try_recv().is_err(),
            "screen-off must suppress the active keepalive interval"
        );
        let ping = tokio::time::timeout(Duration::from_secs(2), outbound_rx.recv())
            .await
            .expect("screen-off keepalive timeout")
            .expect("outbound closed");
        assert_eq!(ping, Frame::Ping { seq: 1 });
        confirm_ping_written(&write_waiters, 1);
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert!(
            !closed.load(Ordering::Acquire),
            "screen-off pong timeout must not close the lane"
        );
        assert!(!*shutdown.borrow());
        assert!(
            pending_pings.lock().expect("pings lock").is_empty(),
            "timed-out screen-off ping must be cleared"
        );
        assert!(
            outbound_rx.try_recv().is_err(),
            "no extra ping before the next screen-off interval"
        );
        shutdown.send_replace(true);
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("keepalive task did not stop")
            .expect("keepalive task join");
    }

    #[tokio::test(start_paused = true)]
    async fn screen_off_abandons_active_ping_and_wake_resumes_active_interval() {
        let (outbound, mut outbound_rx) = outbound_channel(4);
        let pending_pings = Arc::new(Mutex::new(HashMap::new()));
        let write_waiters = Arc::new(Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let (shutdown_tx, _) = watch::channel(false);
        let shutdown = Arc::new(shutdown_tx);
        let closer =
            CloseDelivery::new(outbound.clone(), Arc::clone(&closed), Arc::clone(&shutdown));
        let next_seq = Arc::new(AtomicU64::new(1));
        let timing = keepalive_timing(Duration::from_secs(10));
        let power = Arc::new(KeepalivePower::new());
        let task = tokio::spawn(run_keepalive_loop(
            outbound,
            Arc::clone(&pending_pings),
            Arc::clone(&write_waiters),
            Arc::clone(&next_seq),
            timing,
            Arc::clone(&power),
            closer,
        ));

        let first = tokio::time::timeout(Duration::from_secs(6), outbound_rx.recv())
            .await
            .expect("first active ping timeout")
            .expect("outbound closed");
        assert_eq!(first, Frame::Ping { seq: 1 });
        confirm_ping_written(&write_waiters, 1);

        power.set_screen_off(true);
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert!(
            !closed.load(Ordering::Acquire),
            "screen-off must not close the lane on an old pending ping"
        );
        assert!(
            pending_pings.lock().expect("pings lock").is_empty(),
            "screen-off must clear the pending ping"
        );
        assert!(
            outbound_rx.try_recv().is_err(),
            "screen-off must not send active pings"
        );

        let woke = tokio::time::Instant::now();
        power.set_screen_off(false);
        let second = tokio::time::timeout(Duration::from_secs(6), outbound_rx.recv())
            .await
            .expect("active keepalive did not resume")
            .expect("outbound closed");
        assert_eq!(second, Frame::Ping { seq: 2 });
        assert!(
            woke.elapsed() <= Duration::from_secs(5),
            "active keepalive must resume on the active interval"
        );
        confirm_ping_written(&write_waiters, 2);
        tokio::time::sleep(Duration::from_secs(16)).await;
        assert!(
            closed.load(Ordering::Acquire),
            "active pong timeout must still close the lane"
        );
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("keepalive task did not stop")
            .expect("keepalive task join");
    }

    #[tokio::test(start_paused = true)]
    async fn full_outbound_queue_delivers_stalled_stream_close_when_space_frees() {
        let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
        let pending_pings: Arc<Mutex<HashMap<u64, oneshot::Sender<u64>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (outbound, mut outbound_rx) = outbound_channel(1);
        outbound
            .try_send(Frame::Ping { seq: 9 })
            .expect("fill outbound queue");
        let (shutdown_tx, _) = watch::channel(false);
        let shutdown = Arc::new(shutdown_tx);
        let closed = Arc::new(AtomicBool::new(false));
        let closer =
            CloseDelivery::new(outbound.clone(), Arc::clone(&closed), Arc::clone(&shutdown));

        let (stalled_tx, _stalled_rx) = mpsc::channel::<StreamEvent>(STREAM_RX_QUEUE);
        for _ in 0..STREAM_RX_QUEUE {
            stalled_tx
                .try_send(StreamEvent::Data(Bytes::from_static(b"q")))
                .expect("fill stalled stream queue");
        }
        streams.lock().expect("streams lock").insert(
            1,
            StreamEntry {
                kind: StreamKind::Tcp,
                tx: stalled_tx,
                closed: Arc::new(AtomicBool::new(false)),
                close_code: Arc::new(OnceLock::new()),
            },
        );

        handle_inbound_frame(
            Frame::StreamData {
                stream_id: 1,
                data: Bytes::from_static(b"overflow"),
            },
            &streams,
            &pending_pings,
            &closer,
        )
        .await;

        assert_eq!(
            outbound_rx.try_recv().expect("queued frame remains first"),
            Frame::Ping { seq: 9 }
        );
        let close = tokio::time::timeout(Duration::from_secs(2), outbound_rx.recv())
            .await
            .expect("fallback StreamClose timeout")
            .expect("outbound receiver closed");
        assert_eq!(
            close,
            Frame::StreamClose {
                stream_id: 1,
                code: CloseCode::Reset,
            }
        );
        assert!(!closed.load(Ordering::Acquire));
        assert!(!*shutdown.borrow());
    }

    #[tokio::test]
    async fn dropped_tcp_stream_full_outbound_queue_delivers_stream_close() {
        let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
        let (outbound, mut outbound_rx) = outbound_channel(1);
        outbound
            .try_send(Frame::Ping { seq: 1 })
            .expect("fill outbound queue");
        let (_tx, rx) = mpsc::channel::<StreamEvent>(1);
        let stream = test_tcp_stream(
            5,
            outbound,
            Arc::clone(&streams),
            rx,
            Arc::new(OnceLock::new()),
        );
        drop(stream);

        assert_eq!(
            outbound_rx.try_recv().expect("queued frame remains first"),
            Frame::Ping { seq: 1 }
        );
        let close = tokio::time::timeout(Duration::from_secs(2), outbound_rx.recv())
            .await
            .expect("drop StreamClose timeout")
            .expect("outbound receiver closed");
        assert_eq!(
            close,
            Frame::StreamClose {
                stream_id: 5,
                code: CloseCode::Normal,
            }
        );
    }

    #[tokio::test]
    async fn stalled_close_delivery_burst_preserves_lane_and_coalesces_duplicates() {
        let (lane, mut outbound_rx) = idle_test_lane(OUTBOUND_QUEUE);
        let shutdown_rx = lane.shutdown.subscribe();
        let (healthy_tx, mut healthy_rx) = mpsc::channel::<StreamEvent>(STREAM_RX_QUEUE);
        let healthy_closed = Arc::new(AtomicBool::new(false));
        lane.streams.lock().expect("streams lock").insert(
            1,
            StreamEntry {
                kind: StreamKind::Tcp,
                tx: healthy_tx.clone(),
                closed: Arc::clone(&healthy_closed),
                close_code: Arc::new(OnceLock::new()),
            },
        );
        for seq in 0..OUTBOUND_QUEUE as u64 {
            lane.outbound
                .try_send(Frame::Ping { seq })
                .expect("fill high queue");
        }

        let burst: Vec<u32> = (100..196).collect();
        assert!(burst.len() > 80);
        for (index, stream_id) in burst.iter().enumerate() {
            let code = if index % 2 == 0 {
                CloseCode::Normal
            } else {
                CloseCode::Reset
            };
            lane.closer.send_close(*stream_id, code);
        }
        lane.closer.send_close(burst[0], CloseCode::Timeout);
        lane.closer.send_close(burst[0], CloseCode::Reset);

        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!lane.closed.load(Ordering::Acquire));
        assert!(!*shutdown_rx.borrow());
        assert_eq!(
            lane.closer
                .state
                .lock()
                .expect("close state lock")
                .pending
                .len(),
            burst.len(),
            "duplicate pending closes must coalesce into the bounded backlog"
        );
        {
            let map = lane.streams.lock().expect("streams lock");
            let entry = map.get(&1).expect("healthy stream must stay registered");
            assert!(!entry.closed.load(Ordering::Acquire));
        }
        assert!(!healthy_closed.load(Ordering::Acquire));
        healthy_tx
            .send(StreamEvent::Data(Bytes::from_static(b"alive")))
            .await
            .expect("healthy stream queue remains usable");
        assert!(matches!(
            healthy_rx.recv().await,
            Some(StreamEvent::Data(data)) if data.as_ref() == b"alive"
        ));

        let mut closes = HashMap::new();
        let mut pings = 0usize;
        tokio::time::timeout(Duration::from_secs(2), async {
            while closes.len() < burst.len() {
                match outbound_rx.recv().await.expect("outbound open") {
                    Frame::Ping { .. } => pings += 1,
                    Frame::StreamClose { stream_id, code } => {
                        assert!(
                            closes.insert(stream_id, code).is_none(),
                            "coalesced close must be delivered once for stream {stream_id}"
                        );
                    }
                    frame => panic!("unexpected outbound frame: {frame:?}"),
                }
            }
        })
        .await
        .expect("pending closes must drain after writer resumes");
        assert_eq!(pings, OUTBOUND_QUEUE);
        assert_eq!(closes.len(), burst.len());
        for (index, stream_id) in burst.iter().enumerate() {
            let expected = if index % 2 == 0 {
                CloseCode::Normal
            } else {
                CloseCode::Reset
            };
            assert_eq!(closes.get(stream_id), Some(&expected));
        }
        assert_eq!(closes.get(&burst[0]), Some(&CloseCode::Normal));
        tokio::task::yield_now().await;
        assert!(
            outbound_rx.try_recv().is_err(),
            "coalesced duplicate must not queue an extra frame"
        );
        assert!(!lane.closed.load(Ordering::Acquire));
        assert!(!*shutdown_rx.borrow());
        assert!(lane.streams.lock().expect("streams lock").contains_key(&1));
        assert!(!healthy_closed.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn close_delivery_backlog_cap_rejects_newest_without_closing_lane() {
        let (outbound, mut outbound_rx) = outbound_channel(1);
        outbound
            .try_send(Frame::Ping { seq: 0 })
            .expect("fill outbound queue");
        let (shutdown_tx, _) = watch::channel(false);
        let shutdown = Arc::new(shutdown_tx);
        let closed = Arc::new(AtomicBool::new(false));
        let closer =
            CloseDelivery::new(outbound.clone(), Arc::clone(&closed), Arc::clone(&shutdown));
        let total = CLOSE_DELIVERY_BACKLOG_MAX + 4;
        for index in 0..total {
            closer.send_close(1000 + index as u32, CloseCode::Normal);
        }
        assert_eq!(
            closer.state.lock().expect("close state lock").pending.len(),
            CLOSE_DELIVERY_BACKLOG_MAX
        );
        assert!(!closed.load(Ordering::Acquire));
        assert!(!*shutdown.borrow());

        assert_eq!(
            outbound_rx.try_recv().expect("queued frame remains first"),
            Frame::Ping { seq: 0 }
        );
        let mut delivered = HashSet::new();
        tokio::time::timeout(Duration::from_secs(2), async {
            while delivered.len() < CLOSE_DELIVERY_BACKLOG_MAX {
                match outbound_rx.recv().await.expect("outbound open") {
                    Frame::StreamClose { stream_id, .. } => {
                        assert!(delivered.insert(stream_id));
                    }
                    frame => panic!("unexpected frame: {frame:?}"),
                }
            }
        })
        .await
        .expect("capped backlog must drain after writer resumes");
        for index in 0..CLOSE_DELIVERY_BACKLOG_MAX {
            assert!(delivered.contains(&(1000 + index as u32)));
        }
        for index in CLOSE_DELIVERY_BACKLOG_MAX..total {
            assert!(!delivered.contains(&(1000 + index as u32)));
        }
        tokio::task::yield_now().await;
        assert!(outbound_rx.try_recv().is_err());
        assert!(!closed.load(Ordering::Acquire));
        assert!(!*shutdown.borrow());
    }

    #[tokio::test]
    async fn pending_close_coalesces_duplicate_when_outbound_space_frees() {
        let (outbound, mut outbound_rx) = outbound_channel(1);
        outbound
            .try_send(Frame::Ping { seq: 1 })
            .expect("fill outbound queue");
        let (shutdown_tx, _) = watch::channel(false);
        let shutdown = Arc::new(shutdown_tx);
        let closed = Arc::new(AtomicBool::new(false));
        let closer =
            CloseDelivery::new(outbound.clone(), Arc::clone(&closed), Arc::clone(&shutdown));
        closer.send_close(7, CloseCode::Reset);
        assert_eq!(
            closer.state.lock().expect("close state lock").pending.len(),
            1
        );
        assert_eq!(
            outbound_rx.try_recv().expect("queued frame remains first"),
            Frame::Ping { seq: 1 }
        );
        // Space is free before the drain task runs; the duplicate must still
        // coalesce with the pending close instead of taking the fast path.
        closer.send_close(7, CloseCode::Timeout);

        let close = tokio::time::timeout(Duration::from_secs(2), outbound_rx.recv())
            .await
            .expect("pending close timeout")
            .expect("outbound receiver closed");
        assert_eq!(
            close,
            Frame::StreamClose {
                stream_id: 7,
                code: CloseCode::Reset,
            }
        );
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let drained = {
                    let state = closer.state.lock().expect("close state lock");
                    state.pending.is_empty() && !state.draining
                };
                if drained {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("drain task must reset after backlog empties");
        assert!(
            outbound_rx.try_recv().is_err(),
            "duplicate close must not be delivered a second time"
        );
        assert!(!closed.load(Ordering::Acquire));
        assert!(!*shutdown.borrow());
    }

    #[test]
    fn close_delivery_uses_captured_runtime_handle_outside_context() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build test runtime");
        let (outbound, mut outbound_rx) = outbound_channel(1);
        outbound
            .try_send(Frame::Ping { seq: 1 })
            .expect("fill outbound queue");
        let (shutdown_tx, _) = watch::channel(false);
        let shutdown = Arc::new(shutdown_tx);
        let closed = Arc::new(AtomicBool::new(false));
        let closer = runtime.block_on(async {
            CloseDelivery::new(outbound.clone(), Arc::clone(&closed), Arc::clone(&shutdown))
        });
        // Outside the runtime context Handle::try_current is None; the
        // captured handle must still spawn the drain task.
        closer.send_close(8, CloseCode::Rejected);
        assert_eq!(
            closer.state.lock().expect("close state lock").pending.len(),
            1
        );
        runtime.block_on(async {
            assert_eq!(
                outbound_rx.try_recv().expect("queued frame remains first"),
                Frame::Ping { seq: 1 }
            );
            let close = tokio::time::timeout(Duration::from_secs(2), outbound_rx.recv())
                .await
                .expect("captured handle drain timeout")
                .expect("outbound receiver closed");
            assert_eq!(
                close,
                Frame::StreamClose {
                    stream_id: 8,
                    code: CloseCode::Rejected,
                }
            );
        });
        assert!(!closed.load(Ordering::Acquire));
        assert!(!*shutdown.borrow());
    }

    #[test]
    fn close_delivery_without_runtime_keeps_bounded_pending_without_panicking() {
        let (outbound, mut outbound_rx) = outbound_channel(1);
        outbound
            .try_send(Frame::Ping { seq: 1 })
            .expect("fill outbound queue");
        let (shutdown_tx, _) = watch::channel(false);
        let shutdown = Arc::new(shutdown_tx);
        let closed = Arc::new(AtomicBool::new(false));
        let closer =
            CloseDelivery::new(outbound.clone(), Arc::clone(&closed), Arc::clone(&shutdown));
        closer.send_close(9, CloseCode::Normal);
        let state = closer.state.lock().expect("close state lock");
        assert_eq!(state.pending.len(), 1);
        assert!(!state.draining);
        drop(state);
        assert_eq!(
            outbound_rx.try_recv().expect("queued frame remains first"),
            Frame::Ping { seq: 1 }
        );
        assert!(!closed.load(Ordering::Acquire));
        assert!(!*shutdown.borrow());
    }

    #[tokio::test]
    async fn dropped_udp_stream_full_outbound_queue_delivers_stream_close() {
        let (outbound, mut outbound_rx) = outbound_channel(1);
        outbound
            .try_send(Frame::Ping { seq: 2 })
            .expect("fill outbound queue");
        let closer = test_closer(outbound.clone());
        let (_tx, rx) = mpsc::channel::<StreamEvent>(1);
        let stream = V2UdpStream {
            stream_id: 6,
            target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 53),
            outbound,
            closer,
            streams: Arc::new(Mutex::new(HashMap::new())),
            lane_closed: Arc::new(AtomicBool::new(false)),
            rx,
            closed: Arc::new(AtomicBool::new(false)),
            close_code: Arc::new(OnceLock::new()),
            priority: Mutex::new(UdpPriorityTracker::default()),
        };
        drop(stream);

        assert_eq!(
            outbound_rx.try_recv().expect("queued frame remains first"),
            Frame::Ping { seq: 2 }
        );
        let close = tokio::time::timeout(Duration::from_secs(2), outbound_rx.recv())
            .await
            .expect("drop StreamClose timeout")
            .expect("outbound receiver closed");
        assert_eq!(
            close,
            Frame::StreamClose {
                stream_id: 6,
                code: CloseCode::Normal,
            }
        );
    }

    struct PendingReader;

    impl AsyncRead for PendingReader {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    struct FailingWriter;

    struct ChunkCapturingWriter {
        chunks: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl AsyncWrite for ChunkCapturingWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.chunks.lock().expect("chunks lock").push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_write_vectored(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            let total: usize = bufs.iter().map(|buf| buf.len()).sum();
            let mut chunk = Vec::with_capacity(total);
            for buf in bufs {
                chunk.extend_from_slice(buf);
            }
            self.chunks.lock().expect("chunks lock").push(chunk);
            Poll::Ready(Ok(total))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn is_write_vectored(&self) -> bool {
            true
        }
    }

    struct PartialVectoredWriter {
        written: Arc<Mutex<Vec<u8>>>,
        max_per_write: usize,
    }

    impl AsyncWrite for PartialVectoredWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let n = buf.len().min(self.max_per_write);
            self.written
                .lock()
                .expect("written lock")
                .extend_from_slice(&buf[..n]);
            Poll::Ready(Ok(n))
        }

        fn poll_write_vectored(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            let mut remaining = self.max_per_write;
            let mut total = 0usize;
            let mut written = self.written.lock().expect("written lock");
            for buf in bufs {
                if remaining == 0 {
                    break;
                }
                let n = buf.len().min(remaining);
                written.extend_from_slice(&buf[..n]);
                total += n;
                remaining -= n;
            }
            Poll::Ready(Ok(total))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn is_write_vectored(&self) -> bool {
            true
        }
    }

    struct CapturingWriter {
        written: Arc<Mutex<Vec<u8>>>,
    }

    type GatePermit = Result<tokio::sync::OwnedSemaphorePermit, tokio::sync::AcquireError>;
    type GateWait = Pin<Box<dyn Future<Output = GatePermit> + Send>>;

    struct GatedWriter {
        written: Arc<Mutex<Vec<u8>>>,
        gate: Arc<Semaphore>,
        waiting: Option<GateWait>,
    }

    impl AsyncWrite for GatedWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.waiting.is_none() {
                let gate = Arc::clone(&self.gate);
                self.waiting = Some(Box::pin(async move { gate.acquire_owned().await }));
            }
            let poll = self
                .waiting
                .as_mut()
                .expect("gate future")
                .as_mut()
                .poll(cx);
            match poll {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(permit)) => {
                    self.waiting = None;
                    permit.forget();
                    self.written
                        .lock()
                        .expect("written lock")
                        .extend_from_slice(buf);
                    Poll::Ready(Ok(buf.len()))
                }
                Poll::Ready(Err(_)) => {
                    self.waiting = None;
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "gate closed",
                    )))
                }
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for CapturingWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.written
                .lock()
                .expect("written lock")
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

    impl AsyncWrite for FailingWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "write failed",
            )))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "flush failed",
            )))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    async fn wait_lane_tasks_finished(lane: &LaneState) {
        tokio::time::timeout(Duration::from_secs(2), async {
            while !lane.reader_task.is_finished()
                || !lane.writer_task.is_finished()
                || !lane.keepalive_task.is_finished()
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("lane tasks did not stop after sibling exit");
    }

    #[tokio::test]
    async fn lane_reader_eof_stops_writer_and_keepalive() {
        let (lane_io, peer) = tokio::io::duplex(4096);
        let (reader, writer) = tokio::io::split(lane_io);
        let lane = LaneState::spawn_parts(reader, writer, Duration::from_secs(30));
        drop(peer);
        wait_lane_tasks_finished(&lane).await;
        assert!(lane.is_closed());
        lane.abort();
        lane.abort();
    }

    #[tokio::test]
    async fn lane_writer_failure_stops_reader_and_keepalive_with_sender_alive() {
        let lane = LaneState::spawn_parts(PendingReader, FailingWriter, Duration::from_secs(30));
        lane.outbound
            .try_send(Frame::Ping { seq: 1 })
            .expect("queue ping");
        wait_lane_tasks_finished(&lane).await;
        assert!(lane.is_closed());
        lane.abort();
        lane.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn lane_keepalive_timeout_closes_lane_stops_tasks_and_clears_streams() {
        let written = Arc::new(Mutex::new(Vec::new()));
        let lane = LaneState::spawn_parts(
            PendingReader,
            CapturingWriter {
                written: Arc::clone(&written),
            },
            Duration::from_millis(100),
        );
        let stream_closed = Arc::new(AtomicBool::new(false));
        let (stream_tx, _stream_rx) = mpsc::channel::<StreamEvent>(4);
        lane.streams.lock().expect("streams lock").insert(
            1,
            StreamEntry {
                kind: StreamKind::Tcp,
                tx: stream_tx,
                closed: Arc::clone(&stream_closed),
                close_code: Arc::new(OnceLock::new()),
            },
        );

        wait_lane_tasks_finished(&lane).await;

        assert!(lane.is_closed());
        assert!(*lane.shutdown.borrow());
        assert!(lane.reader_task.is_finished());
        assert!(lane.writer_task.is_finished());
        assert!(lane.keepalive_task.is_finished());
        assert!(stream_closed.load(Ordering::Acquire));
        assert!(lane.streams.lock().expect("streams lock").is_empty());
        assert!(lane.pending_pings.lock().expect("pings lock").is_empty());
        assert!(
            !written.lock().expect("written lock").is_empty(),
            "keepalive ping must be written before timeout"
        );
        lane.abort();
    }

    async fn yield_until(label: &str, mut condition: impl FnMut() -> bool) {
        for _ in 0..1000 {
            if condition() {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("{label} not reached");
    }

    #[tokio::test(start_paused = true)]
    async fn real_writer_keepalive_ping_confirmation_drives_pong_timeout() {
        let written = Arc::new(Mutex::new(Vec::new()));
        let lane = LaneState::spawn_parts(
            PendingReader,
            CapturingWriter {
                written: Arc::clone(&written),
            },
            Duration::from_millis(100),
        );
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }

        tokio::time::advance(Duration::from_millis(50)).await;
        yield_until("keepalive ping written and confirmed", || {
            !written.lock().expect("written lock").is_empty()
                && lane.pending_pings.lock().expect("pings lock").len() == 1
                && lane
                    .write_waiters
                    .lock()
                    .expect("write waiters lock")
                    .is_empty()
        })
        .await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }

        tokio::time::advance(Duration::from_millis(140)).await;
        tokio::task::yield_now().await;
        assert!(!lane.is_closed(), "pong timeout must not elapse early");

        tokio::time::advance(Duration::from_millis(20)).await;
        yield_until("keepalive pong timeout closes lane", || lane.is_closed()).await;
        yield_until("keepalive task stops after timeout", || {
            lane.keepalive_task.is_finished()
        })
        .await;
        assert!(lane.pending_pings.lock().expect("pings lock").is_empty());
        lane.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn higher_sequence_ping_write_does_not_confirm_delayed_keepalive_ping() {
        let written = Arc::new(Mutex::new(Vec::new()));
        let gate = Arc::new(Semaphore::new(1));
        let lane = LaneState::spawn_parts(
            PendingReader,
            GatedWriter {
                written: Arc::clone(&written),
                gate: Arc::clone(&gate),
                waiting: None,
            },
            Duration::from_millis(100),
        );

        lane.outbound
            .try_send(Frame::Ping { seq: 2 })
            .expect("queue manual ping");
        yield_until("manual higher-sequence ping written", || {
            !written.lock().expect("written lock").is_empty()
        })
        .await;
        let manual_len = written.lock().expect("written lock").len();

        tokio::time::advance(Duration::from_millis(50)).await;
        yield_until("keepalive ping queued", || {
            lane.pending_pings
                .lock()
                .expect("pings lock")
                .contains_key(&1)
                && lane
                    .write_waiters
                    .lock()
                    .expect("write waiters lock")
                    .contains_key(&1)
        })
        .await;

        tokio::time::advance(Duration::from_millis(70)).await;
        tokio::task::yield_now().await;
        assert!(
            !lane.is_closed(),
            "higher-sequence manual ping write must not start the keepalive pong timeout"
        );
        assert!(
            lane.pending_pings
                .lock()
                .expect("pings lock")
                .contains_key(&1)
        );
        assert!(
            lane.write_waiters
                .lock()
                .expect("write waiters lock")
                .contains_key(&1)
        );
        assert_eq!(
            written.lock().expect("written lock").len(),
            manual_len,
            "delayed keepalive ping must not be written yet"
        );

        gate.add_permits(1);
        yield_until("delayed keepalive ping written and confirmed", || {
            written.lock().expect("written lock").len() > manual_len
                && lane
                    .write_waiters
                    .lock()
                    .expect("write waiters lock")
                    .is_empty()
        })
        .await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }

        tokio::time::advance(Duration::from_millis(140)).await;
        tokio::task::yield_now().await;
        assert!(
            !lane.is_closed(),
            "pong timeout must start after write confirmation"
        );

        tokio::time::advance(Duration::from_millis(20)).await;
        yield_until("keepalive pong timeout closes lane", || lane.is_closed()).await;
        assert!(lane.pending_pings.lock().expect("pings lock").is_empty());
        lane.abort();
    }

    #[tokio::test]
    async fn writer_confirms_each_batched_ping_waiter() {
        let chunks = Arc::new(Mutex::new(Vec::new()));
        let lane = LaneState::spawn_parts(
            PendingReader,
            ChunkCapturingWriter {
                chunks: Arc::clone(&chunks),
            },
            Duration::from_secs(30),
        );
        let (tx5, rx5) = oneshot::channel();
        let (tx2, rx2) = oneshot::channel();
        let (tx3, _rx3) = oneshot::channel();
        {
            let mut waiters = lane.write_waiters.lock().expect("write waiters lock");
            waiters.insert(5, tx5);
            waiters.insert(2, tx2);
            waiters.insert(3, tx3);
        }
        lane.outbound
            .try_send(Frame::Ping { seq: 5 })
            .expect("queue first ping");
        lane.outbound
            .try_send(Frame::Ping { seq: 2 })
            .expect("queue second ping");

        let confirmations =
            tokio::time::timeout(Duration::from_secs(2), async { (rx5.await, rx2.await) })
                .await
                .expect("batched ping confirmation timeout");
        assert!(confirmations.0.is_ok(), "first batched ping must confirm");
        assert!(confirmations.1.is_ok(), "second batched ping must confirm");
        assert_eq!(
            chunks.lock().expect("chunks lock").len(),
            1,
            "both pings must be written in one batch"
        );
        assert!(
            lane.write_waiters
                .lock()
                .expect("write waiters lock")
                .contains_key(&3),
            "unwritten ping waiter must remain pending"
        );
        lane.abort();
    }

    #[tokio::test]
    async fn writer_vectored_mixed_batch_matches_scalar_encoding_with_partial_progress() {
        use crate::v2::frame::encode_frame_prefixed;

        let written = Arc::new(Mutex::new(Vec::new()));
        let lane = LaneState::spawn_parts(
            PendingReader,
            PartialVectoredWriter {
                written: Arc::clone(&written),
                max_per_write: 7,
            },
            Duration::from_secs(30),
        );
        let (tx1, rx1) = oneshot::channel();
        let (tx2, rx2) = oneshot::channel();
        {
            let mut waiters = lane.write_waiters.lock().expect("write waiters lock");
            waiters.insert(1, tx1);
            waiters.insert(2, tx2);
        }
        let queued = vec![
            Frame::Ping { seq: 1 },
            Frame::StreamOpen {
                stream_id: 3,
                target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443),
            },
            Frame::StreamData {
                stream_id: 3,
                data: Bytes::from_static(b"hello vectored world"),
            },
            Frame::StreamData {
                stream_id: 3,
                data: Bytes::new(),
            },
            Frame::UdpDatagram {
                stream_id: 4,
                target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 53),
                data: Bytes::from_static(b"dns"),
            },
            Frame::StreamHalfClose { stream_id: 3 },
            Frame::StreamClose {
                stream_id: 3,
                code: CloseCode::Normal,
            },
            Frame::Ping { seq: 2 },
        ];
        let expected_frames = vec![
            Frame::Ping { seq: 1 },
            Frame::StreamOpen {
                stream_id: 3,
                target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443),
            },
            Frame::Ping { seq: 2 },
            Frame::UdpDatagram {
                stream_id: 4,
                target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 53),
                data: Bytes::from_static(b"dns"),
            },
            Frame::StreamData {
                stream_id: 3,
                data: Bytes::from_static(b"hello vectored world"),
            },
            Frame::StreamData {
                stream_id: 3,
                data: Bytes::new(),
            },
            Frame::StreamHalfClose { stream_id: 3 },
            Frame::StreamClose {
                stream_id: 3,
                code: CloseCode::Normal,
            },
        ];
        let mut expected = Vec::new();
        for frame in &expected_frames {
            encode_frame_prefixed(frame, &mut expected).expect("reference encode");
        }
        for frame in &queued {
            lane.outbound.try_send(frame.clone()).expect("queue frame");
        }

        let confirmations =
            tokio::time::timeout(Duration::from_secs(2), async { (rx1.await, rx2.await) })
                .await
                .expect("ping confirmation timeout");
        assert!(confirmations.0.is_ok(), "batched ping waiter must confirm");
        assert!(confirmations.1.is_ok(), "batched ping waiter must confirm");
        tokio::time::timeout(Duration::from_secs(2), async {
            while written.lock().expect("written lock").len() < expected.len() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("vectored write did not complete");
        assert_eq!(*written.lock().expect("written lock"), expected);
        assert!(
            lane.write_waiters
                .lock()
                .expect("write waiters lock")
                .is_empty()
        );
        lane.abort();
    }

    #[tokio::test]
    async fn lane_writer_batches_queued_frames_in_priority_order() {
        use crate::v2::frame::decode_frame;

        let chunks = Arc::new(Mutex::new(Vec::new()));
        let lane = LaneState::spawn_parts(
            PendingReader,
            ChunkCapturingWriter {
                chunks: Arc::clone(&chunks),
            },
            Duration::from_secs(30),
        );
        let queued = vec![
            Frame::StreamOpen {
                stream_id: 1,
                target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443),
            },
            Frame::StreamData {
                stream_id: 1,
                data: Bytes::from_static(b"hello"),
            },
            Frame::StreamHalfClose { stream_id: 1 },
            Frame::StreamClose {
                stream_id: 1,
                code: CloseCode::Normal,
            },
            Frame::Ping { seq: 7 },
        ];
        let expected = vec![
            Frame::StreamOpen {
                stream_id: 1,
                target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443),
            },
            Frame::Ping { seq: 7 },
            Frame::StreamData {
                stream_id: 1,
                data: Bytes::from_static(b"hello"),
            },
            Frame::StreamHalfClose { stream_id: 1 },
            Frame::StreamClose {
                stream_id: 1,
                code: CloseCode::Normal,
            },
        ];
        for frame in &queued {
            lane.outbound.try_send(frame.clone()).expect("queue frame");
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if !chunks.lock().expect("chunks lock").is_empty() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("batch write timeout");

        let bytes = {
            let chunks_guard = chunks.lock().expect("chunks lock");
            assert_eq!(chunks_guard.len(), 1, "queued frames must share one write");
            chunks_guard[0].clone()
        };
        let mut cursor = bytes.as_slice();
        let mut decoded = Vec::new();
        while !cursor.is_empty() {
            let len = u32::from_be_bytes(cursor[..4].try_into().expect("prefix")) as usize;
            let body = &cursor[4..4 + len];
            decoded.push(decode_frame(body).expect("decode batched frame"));
            cursor = &cursor[4 + len..];
        }
        assert_eq!(decoded, expected);
        lane.abort();
    }

    #[tokio::test]
    async fn invalid_targets_reject_before_queue_and_ping_still_works() {
        let (lane, mut outbound_rx) = idle_test_lane(8);
        let client = test_mux_client(lane);
        let invalid = [
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 0),
            TargetAddr::Domain(String::new(), 443),
            TargetAddr::Domain("bad host".to_owned(), 443),
            TargetAddr::Domain("bad\ndomain".to_owned(), 443),
            TargetAddr::Domain("a".repeat(MAX_TARGET_LEN + 1), 443),
        ];
        for target in invalid {
            assert!(matches!(
                client.open_tcp(target.clone()).await,
                Err(V2MuxError::InvalidTarget)
            ));
            assert!(matches!(
                client.open_bulk_tcp_with_fresh(target.clone()).await,
                Err(V2MuxError::InvalidTarget)
            ));
            assert!(matches!(
                client.open_udp(target),
                Err(V2MuxError::InvalidTarget)
            ));
        }
        assert_eq!(client.bulk_epoch(), 0);
        assert!(
            client
                .control
                .streams
                .lock()
                .expect("streams lock")
                .is_empty()
        );
        assert!(
            outbound_rx.try_recv().is_err(),
            "invalid targets must not queue frames"
        );

        let mut ping = Box::pin(client.ping(Duration::from_secs(5)));
        let frame = tokio::select! {
            frame = outbound_rx.recv() => frame,
            result = &mut ping => panic!("ping finished before frame: {result:?}"),
        };
        let Some(Frame::Ping { seq }) = frame else {
            panic!("expected ping frame");
        };
        handle_inbound_frame(
            Frame::Pong { seq },
            &client.control.streams,
            &client.control.pending_pings,
            &client.control.closer,
        )
        .await;
        assert_eq!(ping.await.expect("ping after invalid targets"), seq);
        assert!(
            client
                .control
                .pending_pings
                .lock()
                .expect("pings lock")
                .is_empty()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_pings_release_pending_slots() {
        let (lane, mut outbound_rx) = idle_test_lane(64);
        let client = test_mux_client(lane);
        for _ in 0..MAX_PENDING_PINGS {
            let cancelled = tokio::time::timeout(
                Duration::from_millis(1),
                client.ping(Duration::from_secs(5)),
            )
            .await;
            assert!(cancelled.is_err(), "ping without pong must be cancelled");
            assert!(
                client
                    .control
                    .pending_pings
                    .lock()
                    .expect("pings lock")
                    .is_empty()
            );
            let frame = outbound_rx.try_recv().expect("cancelled ping queued frame");
            assert!(matches!(frame, Frame::Ping { .. }));
        }

        let mut ping = Box::pin(client.ping(Duration::from_secs(5)));
        let frame = tokio::select! {
            frame = outbound_rx.recv() => frame,
            result = &mut ping => panic!("ping finished before frame: {result:?}"),
        };
        let Some(Frame::Ping { seq }) = frame else {
            panic!("expected ping frame");
        };
        handle_inbound_frame(
            Frame::Pong { seq },
            &client.control.streams,
            &client.control.pending_pings,
            &client.control.closer,
        )
        .await;
        assert_eq!(ping.await.expect("ping after cancellations"), seq);
        assert!(
            client
                .control
                .pending_pings
                .lock()
                .expect("pings lock")
                .is_empty()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn keepalive_pong_timeout_starts_after_ping_is_written() {
        let (outbound, mut outbound_rx) = outbound_channel(4);
        let pending_pings = Arc::new(Mutex::new(HashMap::new()));
        let write_waiters = Arc::new(Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let (shutdown_tx, _) = watch::channel(false);
        let shutdown = Arc::new(shutdown_tx);
        let closer =
            CloseDelivery::new(outbound.clone(), Arc::clone(&closed), Arc::clone(&shutdown));
        let next_seq = Arc::new(AtomicU64::new(1));
        let timing = KeepaliveTiming {
            interval: Duration::from_secs(10),
            timeout: Duration::from_secs(5),
            screen_off_interval: Duration::from_secs(120),
        };
        let task = tokio::spawn(run_keepalive_loop(
            outbound,
            Arc::clone(&pending_pings),
            Arc::clone(&write_waiters),
            Arc::clone(&next_seq),
            timing,
            Arc::new(KeepalivePower::new()),
            closer,
        ));

        let first = tokio::time::timeout(Duration::from_secs(11), outbound_rx.recv())
            .await
            .expect("first ping timeout")
            .expect("outbound closed");
        assert_eq!(first, Frame::Ping { seq: 1 });

        tokio::time::sleep(Duration::from_secs(11)).await;
        assert!(!closed.load(Ordering::Acquire));
        assert!(!*shutdown.borrow());
        assert_eq!(
            write_waiters.lock().expect("write waiters lock").len(),
            1,
            "unwritten ping must keep its write waiter"
        );

        confirm_ping_written(&write_waiters, 1);
        {
            let mut map = pending_pings.lock().expect("pings lock");
            let tx = map.remove(&1).expect("pending ping");
            drop(map);
            tx.send(1).expect("deliver pong");
        }

        let second = tokio::time::timeout(Duration::from_secs(12), outbound_rx.recv())
            .await
            .expect("second ping timeout")
            .expect("outbound closed");
        assert_eq!(second, Frame::Ping { seq: 2 });
        confirm_ping_written(&write_waiters, 2);
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert!(pending_pings.lock().expect("pings lock").is_empty());
        assert!(closed.load(Ordering::Acquire));
        assert!(*shutdown.borrow());
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("keepalive task did not stop")
            .expect("keepalive task join");
    }

    #[tokio::test]
    async fn tcp_stream_write_waits_for_capacity_and_sends_once() {
        use tokio::io::AsyncWriteExt;

        let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
        let (outbound, mut outbound_rx) = outbound_channel(1);
        outbound
            .try_send(Frame::StreamData {
                stream_id: 9,
                data: Bytes::from_static(b"blocker"),
            })
            .expect("fill bulk outbound queue");
        let (_tx, rx) = mpsc::channel::<StreamEvent>(1);
        let stream = test_tcp_stream(
            3,
            outbound,
            Arc::clone(&streams),
            rx,
            Arc::new(OnceLock::new()),
        );
        let writer = tokio::spawn(async move {
            let mut stream = stream;
            stream
                .write_all(b"queued-payload")
                .await
                .expect("write payload");
            stream
        });
        tokio::task::yield_now().await;
        assert!(
            !writer.is_finished(),
            "poll_write must wait for bounded bulk capacity"
        );
        assert_eq!(
            outbound_rx.try_recv().expect("blocker frame"),
            Frame::StreamData {
                stream_id: 9,
                data: Bytes::from_static(b"blocker"),
            }
        );
        let stream = tokio::time::timeout(Duration::from_secs(2), writer)
            .await
            .expect("writer task timeout")
            .expect("writer join");
        let frame = tokio::time::timeout(Duration::from_secs(2), outbound_rx.recv())
            .await
            .expect("data frame timeout")
            .expect("outbound closed");
        assert_eq!(
            frame,
            Frame::StreamData {
                stream_id: 3,
                data: Bytes::from_static(b"queued-payload"),
            }
        );
        drop(stream);
        assert_eq!(
            outbound_rx.recv().await.expect("close frame"),
            Frame::StreamClose {
                stream_id: 3,
                code: CloseCode::Normal,
            }
        );
        assert!(outbound_rx.try_recv().is_err(), "payload must be sent once");
    }

    fn decode_written_frames(chunks: &[Vec<u8>]) -> Vec<Frame> {
        use crate::v2::frame::decode_frame;

        let mut bytes = Vec::new();
        for chunk in chunks {
            bytes.extend_from_slice(chunk);
        }
        let mut cursor = bytes.as_slice();
        let mut frames = Vec::new();
        while cursor.len() >= 4 {
            let len = u32::from_be_bytes(cursor[..4].try_into().expect("prefix")) as usize;
            if cursor.len() < 4 + len {
                break;
            }
            let body = &cursor[4..4 + len];
            match decode_frame(body) {
                Ok(frame) => frames.push(frame),
                Err(_) => break,
            }
            cursor = &cursor[4 + len..];
        }
        frames
    }

    async fn collect_written_frames(
        chunks: &Arc<Mutex<Vec<Vec<u8>>>>,
        expected: usize,
    ) -> Vec<Frame> {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let frames = decode_written_frames(&chunks.lock().expect("chunks lock"));
                if frames.len() >= expected {
                    return frames;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("written frames timeout")
    }

    #[tokio::test]
    async fn writer_prioritizes_ping_before_queued_stream_data() {
        let chunks = Arc::new(Mutex::new(Vec::new()));
        let lane = LaneState::spawn_parts(
            PendingReader,
            ChunkCapturingWriter {
                chunks: Arc::clone(&chunks),
            },
            Duration::from_secs(30),
        );
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443);
        lane.outbound
            .try_send(Frame::StreamOpen {
                stream_id: 1,
                target,
            })
            .expect("queue open");
        lane.outbound
            .try_send(Frame::StreamData {
                stream_id: 1,
                data: Bytes::from_static(b"first"),
            })
            .expect("queue first data");
        lane.outbound
            .try_send(Frame::StreamData {
                stream_id: 1,
                data: Bytes::from_static(b"second"),
            })
            .expect("queue second data");
        lane.outbound
            .try_send(Frame::Ping { seq: 9 })
            .expect("queue ping");

        let frames = collect_written_frames(&chunks, 4).await;
        let ping_index = frames
            .iter()
            .position(|frame| matches!(frame, Frame::Ping { seq: 9 }))
            .expect("ping written");
        let first_data_index = frames
            .iter()
            .position(|frame| matches!(frame, Frame::StreamData { stream_id: 1, data } if data.as_ref() == b"first"))
            .expect("first data written");
        assert!(
            ping_index < first_data_index,
            "ping must be written before queued TCP StreamData"
        );
        assert_eq!(frames.len(), 4);
        lane.abort();
    }

    #[tokio::test]
    async fn writer_prioritizes_udp_before_stream_data_without_losing_tcp_order() {
        let chunks = Arc::new(Mutex::new(Vec::new()));
        let lane = LaneState::spawn_parts(
            PendingReader,
            ChunkCapturingWriter {
                chunks: Arc::clone(&chunks),
            },
            Duration::from_secs(30),
        );
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443);
        lane.outbound
            .try_send(Frame::StreamOpen {
                stream_id: 1,
                target,
            })
            .expect("queue open");
        lane.outbound
            .try_send(Frame::StreamData {
                stream_id: 1,
                data: Bytes::from_static(b"tcp-1"),
            })
            .expect("queue first tcp data");
        lane.outbound
            .try_send(Frame::StreamData {
                stream_id: 1,
                data: Bytes::from_static(b"tcp-2"),
            })
            .expect("queue second tcp data");
        lane.outbound
            .try_send(Frame::UdpDatagram {
                stream_id: 2,
                target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 53),
                data: Bytes::from_static(b"dns"),
            })
            .expect("queue udp datagram");

        let frames = collect_written_frames(&chunks, 4).await;
        assert_eq!(frames.len(), 4);
        let udp_index = frames
            .iter()
            .position(|frame| matches!(frame, Frame::UdpDatagram { stream_id: 2, data, .. } if data.as_ref() == b"dns"))
            .expect("udp written");
        let data: Vec<&[u8]> = frames
            .iter()
            .filter_map(|frame| match frame {
                Frame::StreamData { stream_id: 1, data } => Some(data.as_ref()),
                _ => None,
            })
            .collect();
        assert_eq!(data, vec![b"tcp-1".as_slice(), b"tcp-2".as_slice()]);
        let first_data_index = frames
            .iter()
            .position(|frame| matches!(frame, Frame::StreamData { stream_id: 1, data } if data.as_ref() == b"tcp-1"))
            .expect("first tcp data written");
        assert!(
            udp_index < first_data_index,
            "UDP datagram must be written before queued TCP StreamData"
        );
        lane.abort();
    }

    #[tokio::test]
    async fn writer_preserves_stream_open_data_half_close_close_order() {
        let chunks = Arc::new(Mutex::new(Vec::new()));
        let lane = LaneState::spawn_parts(
            PendingReader,
            ChunkCapturingWriter {
                chunks: Arc::clone(&chunks),
            },
            Duration::from_secs(30),
        );
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443);
        let queued = vec![
            Frame::StreamOpen {
                stream_id: 1,
                target: target.clone(),
            },
            Frame::StreamData {
                stream_id: 1,
                data: Bytes::from_static(b"one"),
            },
            Frame::StreamData {
                stream_id: 1,
                data: Bytes::from_static(b"two"),
            },
            Frame::StreamHalfClose { stream_id: 1 },
            Frame::StreamClose {
                stream_id: 1,
                code: CloseCode::Normal,
            },
            Frame::Ping { seq: 5 },
            Frame::StreamOpen {
                stream_id: 2,
                target,
            },
            Frame::StreamData {
                stream_id: 2,
                data: Bytes::from_static(b"three"),
            },
            Frame::StreamClose {
                stream_id: 2,
                code: CloseCode::Normal,
            },
        ];
        for frame in queued {
            lane.outbound.try_send(frame).expect("queue frame");
        }

        let frames = collect_written_frames(&chunks, 9).await;
        assert_eq!(frames.len(), 9);
        let stream1: Vec<Frame> = frames
            .iter()
            .filter(|frame| {
                matches!(
                    frame,
                    Frame::StreamOpen { stream_id: 1, .. }
                        | Frame::StreamData { stream_id: 1, .. }
                        | Frame::StreamHalfClose { stream_id: 1 }
                        | Frame::StreamClose { stream_id: 1, .. }
                )
            })
            .cloned()
            .collect();
        assert_eq!(
            stream1,
            vec![
                Frame::StreamOpen {
                    stream_id: 1,
                    target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443),
                },
                Frame::StreamData {
                    stream_id: 1,
                    data: Bytes::from_static(b"one"),
                },
                Frame::StreamData {
                    stream_id: 1,
                    data: Bytes::from_static(b"two"),
                },
                Frame::StreamHalfClose { stream_id: 1 },
                Frame::StreamClose {
                    stream_id: 1,
                    code: CloseCode::Normal,
                },
            ]
        );
        let stream2: Vec<Frame> = frames
            .iter()
            .filter(|frame| {
                matches!(
                    frame,
                    Frame::StreamOpen { stream_id: 2, .. }
                        | Frame::StreamData { stream_id: 2, .. }
                        | Frame::StreamClose { stream_id: 2, .. }
                )
            })
            .cloned()
            .collect();
        assert_eq!(
            stream2,
            vec![
                Frame::StreamOpen {
                    stream_id: 2,
                    target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443),
                },
                Frame::StreamData {
                    stream_id: 2,
                    data: Bytes::from_static(b"three"),
                },
                Frame::StreamClose {
                    stream_id: 2,
                    code: CloseCode::Normal,
                },
            ]
        );
        lane.abort();
    }

    #[test]
    fn outbound_receiver_bounds_high_priority_burst_before_bulk_data() {
        // Use a queue large enough to hold the burst this test inspects; the
        // bounded production queue can refill between receiver commits.
        let (outbound, mut rx) = outbound_channel(DEFAULT_MAX_CONSECUTIVE_HIGH + 8);
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443);
        outbound
            .try_send(Frame::StreamOpen {
                stream_id: 1,
                target,
            })
            .expect("queue open");
        outbound
            .try_send(Frame::StreamData {
                stream_id: 1,
                data: Bytes::from_static(b"bulk"),
            })
            .expect("queue bulk data");
        let pings = DEFAULT_MAX_CONSECUTIVE_HIGH + 4;
        for seq in 0..pings as u64 {
            outbound.try_send(Frame::Ping { seq }).expect("queue ping");
        }
        let mut frames = Vec::new();
        while let Ok(frame) = rx.try_recv() {
            frames.push(frame);
        }
        assert_eq!(frames.len(), 1 + 1 + pings);
        let data_index = frames
            .iter()
            .position(|frame| matches!(frame, Frame::StreamData { stream_id: 1, .. }))
            .expect("bulk data must not be starved");
        assert_eq!(data_index, DEFAULT_MAX_CONSECUTIVE_HIGH);
        assert!(
            frames[data_index + 1..]
                .iter()
                .all(|frame| matches!(frame, Frame::Ping { .. })),
            "remaining high-priority frames continue after the bulk slot"
        );
    }

    #[tokio::test]
    async fn control_reserved_streams_protect_interactive_headroom() {
        let limit = CONTROL_RESERVED_STREAMS + 2;
        let (lane, _outbound_rx) = idle_test_lane(OUTBOUND_QUEUE);
        let client = test_mux_client_with_config(lane, test_client_config_with_limit(limit));
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443);
        let mut routed = Vec::new();
        for _ in 0..2 {
            let stream = client
                .open_tcp_on_lane_inner(
                    &client.control,
                    target.clone(),
                    CONTROL_RESERVED_STREAMS,
                    false,
                )
                .await
                .expect("routed open")
                .expect("non-reserved control slot available");
            routed.push(stream);
        }
        assert!(
            client
                .open_tcp_on_lane_inner(
                    &client.control,
                    target.clone(),
                    CONTROL_RESERVED_STREAMS,
                    false,
                )
                .await
                .expect("routed check")
                .is_none(),
            "routed TCP must stop at the reserved headroom"
        );
        assert!(matches!(
            client.open_udp(target.clone()),
            Err(V2MuxError::LimitReached)
        ));
        assert_eq!(client.control_stream_count(), 2);

        let interactive1 = client
            .open_tcp(target.clone())
            .await
            .expect("interactive open uses reserved slot");
        let interactive2 = client
            .open_tcp(target.clone())
            .await
            .expect("second interactive open uses reserved slot");
        assert_eq!(client.control_stream_count(), 4);
        assert!(matches!(
            client.open_udp(target.clone()),
            Err(V2MuxError::LimitReached)
        ));
        let interactive3 = client
            .open_tcp(target.clone())
            .await
            .expect("interactive open keeps using reserved headroom");
        assert_eq!(client.control_stream_count(), 5);

        drop(interactive1);
        drop(interactive2);
        drop(interactive3);
        assert_eq!(client.control_stream_count(), 2);
        drop(routed.pop().expect("routed stream"));
        assert_eq!(client.control_stream_count(), 1);
        let udp = client
            .open_udp(target)
            .expect("freed non-reserved slot accepts UDP");
        assert_eq!(client.control_stream_count(), 2);
        client.abort();
        drop(udp);
    }

    #[tokio::test]
    async fn control_reservation_degrades_for_limits_at_or_below_reserve() {
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443);
        for limit in [1usize, 2, CONTROL_RESERVED_STREAMS] {
            let (lane, _outbound_rx) = idle_test_lane(OUTBOUND_QUEUE);
            let client = test_mux_client_with_config(lane, test_client_config_with_limit(limit));
            if limit == 1 {
                let udp = client
                    .open_udp(target.clone())
                    .expect("UDP must still open at stream_limit 1");
                assert_eq!(client.control_stream_count(), 1);
                assert!(matches!(
                    client.open_udp(target.clone()),
                    Err(V2MuxError::LimitReached)
                ));
                drop(udp);
                client.abort();
                continue;
            }
            let routed = client
                .open_tcp_on_lane_inner(
                    &client.control,
                    target.clone(),
                    CONTROL_RESERVED_STREAMS,
                    false,
                )
                .await
                .expect("routed open");
            assert!(
                routed.is_some(),
                "routed TCP must still open when stream_limit <= reserve"
            );
            let udp = client
                .open_udp(target.clone())
                .expect("UDP must still open when stream_limit <= reserve");
            assert_eq!(client.control_stream_count(), 2);
            drop(udp);
            client.abort();
        }

        let (lane, _outbound_rx) = idle_test_lane(OUTBOUND_QUEUE);
        let client = test_mux_client_with_config(lane, test_client_config_with_limit(0));
        assert!(matches!(
            client.open_udp(target.clone()),
            Err(V2MuxError::LimitReached)
        ));
        assert!(matches!(
            client.open_tcp(target).await,
            Err(V2MuxError::LimitReached)
        ));
        client.abort();
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lane_progress_keeps_fixed_socket_caps() {
        use std::net::TcpStream;
        use std::os::fd::AsRawFd;

        use crate::v2::frame::{read_frame_with_buf, write_frame};
        use crate::v2::socket_budget::{SocketBudget, initial_lowat};
        use beam_sys::{get_tcp_notsent_lowat, get_udp_recv_buffer, get_udp_send_buffer};

        const PROGRESS_FRAMES: usize = 20;

        fn read_sysctl(name: &str) -> usize {
            std::fs::read_to_string(format!("/proc/sys/net/core/{name}"))
                .ok()
                .and_then(|value| value.trim().parse().ok())
                .unwrap_or(212_992)
        }

        fn fixed_caps(fd: std::os::fd::RawFd) -> (usize, usize, u32) {
            (
                get_udp_recv_buffer(fd).expect("read recv"),
                get_udp_send_buffer(fd).expect("read send"),
                get_tcp_notsent_lowat(fd).expect("read lowat"),
            )
        }

        let listener =
            std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind loopback");
        let addr = listener.local_addr().expect("loopback addr");
        let tcp = TcpStream::connect(addr).expect("connect loopback");
        let (_peer, _) = listener.accept().expect("accept loopback");
        let fd = tcp.as_raw_fd();
        let budget = Arc::new(SocketBudget::with_budgets(64 * 1024, 32 * 1024));
        let guard = budget
            .register(fd, ChannelKind::Bulk)
            .expect("register socket");
        let initial = fixed_caps(fd);
        let expected_recv = (64 * 1024).min(read_sysctl("rmem_max") * 2);
        let expected_send = (32 * 1024).min(read_sysctl("wmem_max") * 2);
        assert!(
            initial.0.abs_diff(expected_recv) <= 4096,
            "unexpected lane recv cap: {} vs {expected_recv}",
            initial.0
        );
        assert!(
            initial.1.abs_diff(expected_send) <= 4096,
            "unexpected lane send cap: {} vs {expected_send}",
            initial.1
        );
        assert_eq!(initial.2, initial_lowat(ChannelKind::Bulk));

        let (server_stream, mut client_stream) = tokio::io::duplex(2 * 1024 * 1024);
        let (reader, writer) = tokio::io::split(server_stream);
        let lane = LaneState::spawn_parts_with_power(
            reader,
            writer,
            Duration::from_secs(5),
            Arc::new(KeepalivePower::new()),
            ChannelKind::Bulk,
            Some(guard),
        );
        let frame_data = || Bytes::from(vec![0x5a; crate::v2::MAX_FRAME_PAYLOAD]);
        for _ in 0..PROGRESS_FRAMES {
            lane.outbound
                .send(Frame::StreamData {
                    stream_id: 1,
                    data: frame_data(),
                })
                .await
                .expect("queue outbound data");
        }
        let mut read_buf = Vec::with_capacity(128);
        tokio::time::timeout(Duration::from_secs(2), async {
            for _ in 0..PROGRESS_FRAMES {
                let frame = read_frame_with_buf(&mut client_stream, &mut read_buf)
                    .await
                    .expect("read outbound frame")
                    .expect("outbound frame present");
                assert!(matches!(frame, Frame::StreamData { .. }));
            }
        })
        .await
        .expect("writer must process more than 256 KiB");
        assert_eq!(
            fixed_caps(fd),
            initial,
            "mux writer progress must not change socket caps"
        );

        let (stream_tx, mut stream_rx) = mpsc::channel::<StreamEvent>(PROGRESS_FRAMES + 4);
        lane.streams.lock().expect("streams lock").insert(
            1,
            StreamEntry {
                kind: StreamKind::Tcp,
                tx: stream_tx,
                closed: Arc::new(AtomicBool::new(false)),
                close_code: Arc::new(OnceLock::new()),
            },
        );
        for _ in 0..PROGRESS_FRAMES {
            write_frame(
                &mut client_stream,
                &Frame::StreamData {
                    stream_id: 1,
                    data: frame_data(),
                },
            )
            .await
            .expect("write inbound frame");
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            for _ in 0..PROGRESS_FRAMES {
                match stream_rx.recv().await {
                    Some(StreamEvent::Data(data)) => {
                        assert_eq!(data.len(), crate::v2::MAX_FRAME_PAYLOAD);
                    }
                    Some(_) => panic!("expected stream data event"),
                    None => panic!("stream event channel closed"),
                }
            }
        })
        .await
        .expect("reader must process more than 256 KiB");
        assert_eq!(
            fixed_caps(fd),
            initial,
            "mux reader progress must not change socket caps"
        );
        lane.abort();
    }

    #[test]
    fn direct_preopen_rate_helper_uses_threshold_and_elapsed() {
        assert!(!direct_preopen_rate_high(
            DIRECT_PREOPEN_THRESHOLD_BYTES - 1,
            Duration::from_millis(1)
        ));
        assert!(direct_preopen_rate_high(
            DIRECT_PREOPEN_THRESHOLD_BYTES,
            Duration::from_millis(100)
        ));
        assert!(direct_preopen_rate_high(
            DIRECT_PREOPEN_THRESHOLD_BYTES,
            Duration::ZERO
        ));
        assert!(!direct_preopen_rate_high(
            DIRECT_PREOPEN_THRESHOLD_BYTES,
            Duration::from_secs(1)
        ));
        assert!(direct_preopen_rate_high(
            DIRECT_PREOPEN_RATE_BYTES_PER_SEC,
            Duration::from_secs(1)
        ));
    }

    #[test]
    fn udp_priority_classifier_uses_ports_length_and_rate_window() {
        let base = Instant::now();
        let mut tracker = UdpPriorityTracker::default();
        assert_eq!(tracker.classify(base, 53, 128), UdpClass::Priority);
        assert_eq!(
            tracker.classify(base + Duration::from_millis(10), 3478, 512),
            UdpClass::Priority
        );
        assert_eq!(
            tracker.classify(base + Duration::from_millis(20), 5349, 1200),
            UdpClass::Priority
        );
        assert_eq!(
            tracker.classify(base + Duration::from_millis(30), 443, 1024),
            UdpClass::Bulk
        );
        assert_eq!(
            tracker.classify(base + Duration::from_millis(40), 9, 100),
            UdpClass::Priority
        );

        let mut high_rate = UdpPriorityTracker::default();
        for _ in 0..512 {
            assert_eq!(high_rate.classify(base, 9, 512), UdpClass::Priority);
        }
        assert_eq!(high_rate.classify(base, 9, 512), UdpClass::Bulk);
        assert_eq!(high_rate.classify(base, 53, 64), UdpClass::Bulk);
        assert_eq!(
            high_rate.classify(base + UDP_PRIORITY_RATE_WINDOW, 53, 64),
            UdpClass::Priority,
            "idle window reset restores low-rate priority"
        );
    }

    #[tokio::test]
    async fn control_flow_hook_fires_once_at_threshold_only_when_fast() {
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443);
        let count = Arc::new(AtomicUsize::new(0));
        let hook_count = Arc::clone(&count);
        let expected_target = target.clone();
        let hook: ControlFlowHook = Arc::new(move |seen| {
            assert_eq!(seen, expected_target);
            hook_count.fetch_add(1, Ordering::AcqRel);
        });
        let tracker = Arc::new(Mutex::new(HybridChannelTracker::default()));
        let (outbound, _outbound_rx) = outbound_channel(8);
        let (_tx, rx) = mpsc::channel::<StreamEvent>(1);
        let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
        let mut fast = test_tcp_stream(11, outbound, streams, rx, Arc::new(OnceLock::new()));
        fast.control_tracking = Some(ControlTracking {
            tracker: Arc::clone(&tracker),
            target: target.clone(),
            hook: Some(hook),
            started_at: None,
            direct_preopen_triggered: false,
        });
        for _ in 0..16 {
            fast.record_control_bytes(16 * 1024);
        }
        assert_eq!(count.load(Ordering::Acquire), 1);
        drop(fast);

        let slow_count = Arc::new(AtomicUsize::new(0));
        let hook_slow_count = Arc::clone(&slow_count);
        let slow_hook: ControlFlowHook = Arc::new(move |_| {
            hook_slow_count.fetch_add(1, Ordering::AcqRel);
        });
        let slow_tracker = Arc::new(Mutex::new(HybridChannelTracker::default()));
        let (outbound, _outbound_rx) = outbound_channel(8);
        let (_tx, rx) = mpsc::channel::<StreamEvent>(1);
        let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
        let mut slow = test_tcp_stream(12, outbound, streams, rx, Arc::new(OnceLock::new()));
        slow.control_tracking = Some(ControlTracking {
            tracker: slow_tracker,
            target,
            hook: Some(slow_hook),
            started_at: Instant::now().checked_sub(Duration::from_secs(2)),
            direct_preopen_triggered: false,
        });
        for _ in 0..16 {
            slow.record_control_bytes(16 * 1024);
        }
        assert_eq!(
            slow_count.load(Ordering::Acquire),
            0,
            "slow flow must not trigger pre-open"
        );
    }

    #[tokio::test]
    async fn outbound_receiver_orders_control_priority_udp_bulk_udp_and_stream_data() {
        let (outbound, mut rx) = outbound_channel(64);
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443);
        outbound
            .try_send(Frame::StreamOpen {
                stream_id: 1,
                target: target.clone(),
            })
            .expect("queue open");
        outbound
            .try_send(Frame::StreamData {
                stream_id: 1,
                data: Bytes::from_static(b"bulk-data"),
            })
            .expect("queue stream data");
        outbound
            .try_send_udp(
                Frame::UdpDatagram {
                    stream_id: 2,
                    target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443),
                    data: Bytes::from_static(b"bulk-udp"),
                },
                UdpClass::Bulk,
            )
            .expect("queue bulk udp");
        outbound
            .try_send_udp(
                Frame::UdpDatagram {
                    stream_id: 3,
                    target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 53),
                    data: Bytes::from_static(b"dns"),
                },
                UdpClass::Priority,
            )
            .expect("queue priority udp");
        outbound
            .try_send(Frame::Ping { seq: 7 })
            .expect("queue ping");

        let mut frames = Vec::new();
        while let Ok(frame) = rx.try_recv() {
            frames.push(frame);
        }
        let position =
            |pred: &dyn Fn(&Frame) -> bool| frames.iter().position(pred).expect("present");
        let ping = position(&|frame| matches!(frame, Frame::Ping { seq: 7 }));
        let priority = position(
            &|frame| matches!(frame, Frame::UdpDatagram { data, .. } if data.as_ref() == b"dns"),
        );
        let bulk_udp = position(
            &|frame| matches!(frame, Frame::UdpDatagram { data, .. } if data.as_ref() == b"bulk-udp"),
        );
        let stream_data = position(
            &|frame| matches!(frame, Frame::StreamData { data, .. } if data.as_ref() == b"bulk-data"),
        );
        assert!(ping < priority, "control must precede priority UDP");
        assert!(
            priority < bulk_udp,
            "priority UDP must precede bulk UDP and StreamData"
        );
        assert!(
            bulk_udp < stream_data,
            "bulk UDP must precede bulk StreamData"
        );
    }

    #[tokio::test]
    async fn m8_forces_alternating_stream_data_and_bulk_udp_turns() {
        let (outbound, mut rx) = outbound_channel(256);
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443);
        outbound
            .try_send(Frame::StreamOpen {
                stream_id: 1,
                target: target.clone(),
            })
            .expect("queue open");
        outbound
            .try_send(Frame::StreamData {
                stream_id: 1,
                data: Bytes::from_static(b"stream-1"),
            })
            .expect("queue stream 1");
        outbound
            .try_send(Frame::StreamData {
                stream_id: 1,
                data: Bytes::from_static(b"stream-2"),
            })
            .expect("queue stream 2");
        for marker in [b"bulk-udp-1".as_slice(), b"bulk-udp-2".as_slice()] {
            outbound
                .try_send_udp(
                    Frame::UdpDatagram {
                        stream_id: 2,
                        target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443),
                        data: Bytes::copy_from_slice(marker),
                    },
                    UdpClass::Bulk,
                )
                .expect("queue bulk udp");
        }
        // Enough high frames for repeated M8 forced turns.
        for seq in 0..96 {
            outbound.try_send(Frame::Ping { seq }).expect("queue ping");
        }
        let mut frames = Vec::new();
        while let Ok(frame) = rx.try_recv() {
            frames.push(frame);
        }
        let pos = |needle: &[u8]| {
            frames
                .iter()
                .position(|frame| match frame {
                    Frame::StreamData { data, .. } | Frame::UdpDatagram { data, .. } => {
                        data.as_ref() == needle
                    }
                    _ => false,
                })
                .expect("ready frame must be emitted")
        };
        let order = [
            pos(b"stream-1"),
            pos(b"bulk-udp-1"),
            pos(b"stream-2"),
            pos(b"bulk-udp-2"),
        ];
        assert!(
            order.windows(2).all(|pair| pair[0] < pair[1]),
            "M8 forced turns must alternate StreamData and bulk UDP, got {order:?}"
        );
    }

    #[tokio::test]
    async fn outbound_receiver_bounds_priority_udp_burst_before_stream_data() {
        let (outbound, mut rx) = outbound_channel(DEFAULT_MAX_CONSECUTIVE_HIGH + 8);
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443);
        outbound
            .try_send(Frame::StreamOpen {
                stream_id: 1,
                target,
            })
            .expect("queue open");
        outbound
            .try_send(Frame::StreamData {
                stream_id: 1,
                data: Bytes::from_static(b"bulk"),
            })
            .expect("queue bulk data");
        let udp_burst = DEFAULT_MAX_CONSECUTIVE_HIGH + 4;
        for seq in 0..udp_burst {
            outbound
                .try_send_udp(
                    Frame::UdpDatagram {
                        stream_id: 2,
                        target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 53),
                        data: Bytes::from(vec![seq as u8; 32]),
                    },
                    UdpClass::Priority,
                )
                .expect("queue priority udp");
        }
        let mut frames = Vec::new();
        while let Ok(frame) = rx.try_recv() {
            frames.push(frame);
        }
        let data_index = frames
            .iter()
            .position(|frame| matches!(frame, Frame::StreamData { stream_id: 1, .. }))
            .expect("bulk data must not be starved");
        assert_eq!(data_index, DEFAULT_MAX_CONSECUTIVE_HIGH);
        assert!(matches!(frames[0], Frame::StreamOpen { .. }));
        assert!(
            frames[1..data_index]
                .iter()
                .all(|frame| matches!(frame, Frame::UdpDatagram { .. }))
        );
    }

    #[tokio::test]
    async fn udp_stream_moves_high_rate_small_packets_to_bulk_class() {
        let (outbound, mut rx) = outbound_channel(600);
        let closer = test_closer(outbound.clone());
        let (_tx, low_rate_rx) = mpsc::channel::<StreamEvent>(1);
        let low_rate = V2UdpStream {
            stream_id: 10,
            target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 53),
            outbound: outbound.clone(),
            closer: closer.clone(),
            streams: Arc::new(Mutex::new(HashMap::new())),
            lane_closed: Arc::new(AtomicBool::new(false)),
            rx: low_rate_rx,
            closed: Arc::new(AtomicBool::new(false)),
            close_code: Arc::new(OnceLock::new()),
            priority: Mutex::new(UdpPriorityTracker::default()),
        };
        low_rate
            .send_to(
                TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 53),
                Bytes::from_static(b"dns"),
            )
            .expect("send dns");
        let (_tx, stream_rx) = mpsc::channel::<StreamEvent>(1);
        let stream = V2UdpStream {
            stream_id: 9,
            target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 9),
            outbound,
            closer,
            streams: Arc::new(Mutex::new(HashMap::new())),
            lane_closed: Arc::new(AtomicBool::new(false)),
            rx: stream_rx,
            closed: Arc::new(AtomicBool::new(false)),
            close_code: Arc::new(OnceLock::new()),
            priority: Mutex::new(UdpPriorityTracker::default()),
        };
        let zero = Bytes::from(vec![0u8; 512]);
        for _ in 0..512 {
            stream
                .send_to(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 9), zero.clone())
                .expect("send low-rate small udp");
        }
        let unique = Bytes::from(vec![0xEEu8; 512]);
        stream
            .send_to(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 9), unique)
            .expect("send high-rate datagram");

        let mut frames = Vec::new();
        while let Ok(frame) = rx.try_recv() {
            frames.push(frame);
        }
        assert_eq!(frames.len(), 514);
        assert!(
            matches!(
                &frames[0],
                Frame::UdpDatagram {
                    target: TargetAddr::Ipv4(_, 53),
                    ..
                }
            ),
            "first low-rate DNS datagram must stay priority"
        );
        let bulk_index = frames
            .iter()
            .position(|frame| {
                matches!(frame, Frame::UdpDatagram { data, .. } if data.first() == Some(&0xEE))
            })
            .expect("high-rate datagram present");
        assert_eq!(
            bulk_index, DEFAULT_MAX_CONSECUTIVE_HIGH,
            "high-rate datagram is bulk class and M8 still forces it after 32 high frames"
        );
        assert!(
            frames[1..bulk_index].iter().all(
                |frame| matches!(frame, Frame::UdpDatagram { data, .. } if data.first() == Some(&0))
            ),
            "low-rate small datagrams remain priority ahead of bulk class"
        );
    }

    #[tokio::test]
    async fn stream_close_does_not_overtake_queued_udp_for_same_stream() {
        let (outbound, mut rx) = outbound_channel(8);
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 53);
        outbound
            .try_send_udp(
                Frame::UdpDatagram {
                    stream_id: 5,
                    target: target.clone(),
                    data: Bytes::from_static(b"priority"),
                },
                UdpClass::Priority,
            )
            .expect("queue priority udp");
        outbound
            .try_send_udp(
                Frame::UdpDatagram {
                    stream_id: 5,
                    target,
                    data: Bytes::from_static(b"bulk"),
                },
                UdpClass::Bulk,
            )
            .expect("queue bulk udp");
        outbound
            .try_send(Frame::StreamClose {
                stream_id: 5,
                code: CloseCode::Normal,
            })
            .expect("queue close");

        let mut frames = Vec::new();
        while let Ok(frame) = rx.try_recv() {
            frames.push(frame);
        }
        assert_eq!(frames.len(), 3);
        let close_index = frames
            .iter()
            .position(|frame| matches!(frame, Frame::StreamClose { stream_id: 5, .. }))
            .expect("close present");
        assert_eq!(
            close_index, 2,
            "close must follow all queued UDP for the stream"
        );
        assert!(
            matches!(&frames[0], Frame::UdpDatagram { data, .. } if data.as_ref() == b"priority")
        );
        assert!(matches!(&frames[1], Frame::UdpDatagram { data, .. } if data.as_ref() == b"bulk"));
    }
}
