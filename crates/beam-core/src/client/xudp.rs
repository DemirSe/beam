//! Client-side XUDP multiplexer over VLESS `Command::Mux`.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::BufMut;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::address::NetLocation;
use crate::tls::stream::RawTlsHandoff;
use crate::vless::{Addons, Command};
use crate::xudp::frame::{
    FrameOption, FrameSpec, GLOBAL_ID_LEN, MAX_PAYLOAD_LEN, SessionStatus, TargetNetwork,
    encode_frame, encode_frame_header, parse_frame,
};

use super::pool::connect_vless_pooled;
use super::{BeamClientConfig, ClientError, RealityPool, VlessClientStream, dial_vless};

const DEFAULT_MAX_SESSIONS: usize = 256;
const DEFAULT_OUTBOUND_QUEUE: usize = 256;
const DEFAULT_REPLY_QUEUE: usize = 64;
const READ_BUF_CAPACITY: usize = 16 * 1024;
const MAX_READ_BUF: usize = 64 * 1024;
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// One XUDP write batch may use at most this many no-progress step budgets.
const WRITE_TOTAL_BUDGET_IDLES: u32 = 8;
/// Upper bound for one coalesced `write_all` of already-encoded XUDP frames.
const WRITE_COALESCE_CAP: usize = 64 * 1024;
/// Header room reserved in a queued datagram so [`XudpSession::send_owned`] can
/// prepend the frame header without reallocating or copying the payload twice.
/// 40 bytes covers the largest IP `New` header (IPv6 destination plus an
/// 8-byte `GlobalID`) with room to spare.
pub const FRAME_HEADER_RESERVE: usize = 40;
const CLOSE_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);

/// Minimum idle timeout applied to the shared XUDP mux reader so short
/// per-session idle timeouts do not thrash the multiplexed stream.
pub const MIN_MUX_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

fn effective_mux_idle_timeout(configured: Duration) -> Duration {
    configured.max(MIN_MUX_IDLE_TIMEOUT)
}

/// Shared liveness clock for one XUDP mux.
///
/// The reader owns the idle deadline and refreshes it on every positive
/// inbound read; the writer refreshes it on every positive outbound write
/// step. Activity is monotonic milliseconds since `origin` in an `AtomicU64`.
/// Outbound progress only stores the timestamp (no wakeup), so a busy
/// upload does not wake the reader task on every write batch; when the
/// reader's idle timer fires it re-reads this clock and re-arms the timer if
/// outbound activity moved the deadline, closing only once the mux is truly
/// idle. Queueing a frame never touches this clock.
struct MuxLiveness {
    origin: tokio::time::Instant,
    last_activity_ms: AtomicU64,
}

impl MuxLiveness {
    fn new() -> Self {
        Self {
            origin: tokio::time::Instant::now(),
            last_activity_ms: AtomicU64::new(0),
        }
    }

    /// Records one positive inbound read or outbound write step.
    fn touch(&self) {
        let elapsed_ms = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_activity_ms
            .fetch_max(elapsed_ms, Ordering::AcqRel);
    }

    /// Returns the instant at which an idle mux must close.
    fn deadline(&self, idle_timeout: Duration) -> tokio::time::Instant {
        let last_ms = self.last_activity_ms.load(Ordering::Acquire);
        let activity = Duration::from_millis(last_ms);
        if let Some(target) = activity.checked_add(idle_timeout)
            && let Some(deadline) = self.origin.checked_add(target)
        {
            return deadline;
        }
        tokio::time::Instant::now() + Duration::from_secs(86_400 * 365)
    }
}

/// Tuning parameters for [`XudpClient`].
#[derive(Clone, Copy, Debug)]
pub struct XudpClientConfig {
    /// Maximum concurrent UDP sessions on this mux stream.
    pub max_sessions: usize,
    /// Bounded queue of encoded outbound XUDP frames.
    pub outbound_queue: usize,
    /// Bounded queue of inbound replies per session.
    pub reply_queue: usize,
}

impl Default for XudpClientConfig {
    fn default() -> Self {
        Self {
            max_sessions: DEFAULT_MAX_SESSIONS,
            outbound_queue: DEFAULT_OUTBOUND_QUEUE,
            reply_queue: DEFAULT_REPLY_QUEUE,
        }
    }
}

/// Errors returned by [`XudpClient`] and [`XudpSession`].
#[derive(Debug, thiserror::Error)]
pub enum XudpClientError {
    /// Dialing the underlying VLESS Mux stream failed.
    #[error("client connect failed: {0}")]
    Connect(#[from] ClientError),

    /// The mux stream has closed.
    #[error("XUDP mux stream is closed")]
    Closed,

    /// Maximum concurrent sessions on this mux reached.
    #[error("XUDP client session limit reached")]
    SessionLimit,

    /// Payload is empty or exceeds [`MAX_PAYLOAD_LEN`].
    #[error("XUDP payload length {length} is invalid (must be 1..={max})")]
    InvalidPayloadLength {
        /// Provided payload length.
        length: usize,
        /// Maximum supported payload length.
        max: usize,
    },

    /// The bounded outbound mux queue is full; the frame was not queued.
    #[error("XUDP mux outbound queue is full")]
    OutboundQueueFull,

    /// Frame encoding failed.
    #[error("XUDP frame error: {0}")]
    Frame(#[from] crate::xudp::XudpError),
}

/// A datagram received from an [`XudpSession`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XudpReply {
    /// Source address reported by the server (may differ from destination on full-cone).
    pub source: Option<NetLocation>,
    /// Datagram payload bytes.
    pub payload: Vec<u8>,
}

struct SessionTable {
    next_id: u16,
    sessions: HashMap<u16, SessionEntry>,
    max_sessions: usize,
    closed: bool,
    /// Shared with [`XudpClient`] so `is_open` needs no table lock.
    closed_flag: Arc<AtomicBool>,
}

/// One registered session: its reply queue and the drops the mux reader charged
/// to it, so `dropped_replies` is exact per session and needs no table lock.
struct SessionEntry {
    tx: mpsc::Sender<XudpReply>,
    dropped_replies: Arc<AtomicU64>,
    live: Arc<AtomicBool>,
}

impl SessionTable {
    fn new(max_sessions: usize, closed_flag: Arc<AtomicBool>) -> Self {
        Self {
            next_id: 1,
            sessions: HashMap::new(),
            max_sessions: max_sessions.max(1),
            closed: false,
            closed_flag,
        }
    }

    /// Returns the reply queue, drop counter, and liveness flag of `id` for the
    /// mux reader.
    fn reply_target(
        &self,
        id: u16,
    ) -> Option<(mpsc::Sender<XudpReply>, Arc<AtomicU64>, Arc<AtomicBool>)> {
        self.sessions.get(&id).map(|e| {
            (
                e.tx.clone(),
                Arc::clone(&e.dropped_replies),
                Arc::clone(&e.live),
            )
        })
    }

    fn allocate(
        &mut self,
        tx: mpsc::Sender<XudpReply>,
    ) -> Result<(u16, Arc<AtomicU64>, Arc<AtomicBool>), XudpClientError> {
        if self.closed {
            return Err(XudpClientError::Closed);
        }
        if self.sessions.len() >= self.max_sessions {
            return Err(XudpClientError::SessionLimit);
        }
        let dropped_replies = Arc::new(AtomicU64::new(0));
        let live = Arc::new(AtomicBool::new(true));
        for _ in 0..u16::MAX {
            let id = self.next_id;
            self.next_id = self.next_id.wrapping_add(1);
            if self.next_id == 0 {
                self.next_id = 1;
            }
            if id != 0 && !self.sessions.contains_key(&id) {
                self.sessions.insert(
                    id,
                    SessionEntry {
                        tx,
                        dropped_replies: Arc::clone(&dropped_replies),
                        live: Arc::clone(&live),
                    },
                );
                return Ok((id, dropped_replies, live));
            }
        }
        Err(XudpClientError::SessionLimit)
    }

    fn remove(&mut self, id: u16) {
        if let Some(entry) = self.sessions.remove(&id) {
            entry.live.store(false, Ordering::Release);
            // Dropping the entry closes its reply sender, so the NAT bridge
            // task waiting on `session.recv()` exits instead of lingering.
        }
    }

    /// Removes `id` only when `live` still belongs to the registered session.
    ///
    /// A session's `Drop` runs after `close()` already removed it; without this
    /// identity check that late removal could clear a *reused* id and silently
    /// kill a fresh session. Returns whether an entry was removed.
    fn remove_if_same(&mut self, id: u16, live: &Arc<AtomicBool>) -> bool {
        let same = self
            .sessions
            .get(&id)
            .is_some_and(|entry| Arc::ptr_eq(&entry.live, live));
        if !same {
            return false;
        }
        self.remove(id);
        true
    }

    fn close_all(&mut self) {
        self.closed = true;
        // Publish first: once any close path starts, `is_open` must report a
        // closed mux even while this lock is still held.
        self.closed_flag.store(true, Ordering::Release);
        for (_, entry) in self.sessions.drain() {
            entry.live.store(false, Ordering::Release);
        }
    }
}

/// Drains encoded XUDP frames from `outbound_rx` and writes them as few
/// `write_all` calls as possible.
///
/// Exposed because the mux writer task, the coalescing tests, and the
/// `xudp_writer` benchmark all drive this exact loop.
///
/// The first frame after a wakeup is written together with every frame that is
/// already queued, up to [`WRITE_COALESCE_CAP`]. Frames are never split or
/// dropped: a frame that would overflow the batch is carried to the next
/// iteration and written on its own, and a frame larger than the cap is written
/// in one call by itself. `flush` runs only when nothing else is queued, which
/// keeps interactive latency at zero while removing one syscall per queued
/// frame during bursts. Returns the number of frames lost when the writer exits
/// before all of them are written.
pub async fn run_writer<W: AsyncWriteExt + Unpin>(
    write_half: &mut W,
    outbound_rx: &mut mpsc::Receiver<Vec<u8>>,
    writer_closed_rx: &mut watch::Receiver<bool>,
) -> usize {
    run_writer_with_liveness(write_half, outbound_rx, writer_closed_rx, None).await
}

/// Writes one coalesced batch in steps with a no-progress step budget of
/// [`WRITE_TIMEOUT`] and a total budget of
/// [`WRITE_TOTAL_BUDGET_IDLES`] step budgets.
///
/// A slow but progressing batch resets the step deadline after every accepted
/// write step and touches `liveness`; a stalled sink still fails after
/// [`WRITE_TIMEOUT`], and a trickling sink is bounded by the total budget. A
/// new close/shutdown signal observed during the batch ends it promptly instead
/// of letting an up-to-80 s slow batch outlive the mux.
async fn write_all_progress<W: AsyncWriteExt + Unpin>(
    write_half: &mut W,
    mut rest: &[u8],
    liveness: Option<&MuxLiveness>,
    writer_closed_rx: &mut watch::Receiver<bool>,
) -> io::Result<()> {
    let total_budget = WRITE_TIMEOUT.saturating_mul(WRITE_TOTAL_BUDGET_IDLES);
    let total_deadline = tokio::time::Instant::now() + total_budget;
    while !rest.is_empty() {
        // A close signal that arrived while a previous immediate write step
        // was Ready must abort before the next step starts.
        if writer_closed_rx.has_changed().unwrap_or(false) && *writer_closed_rx.borrow_and_update()
        {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "XUDP writer closed during batch",
            ));
        }
        let total_remaining = total_deadline.saturating_duration_since(tokio::time::Instant::now());
        if total_remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "XUDP write exceeded the total batch budget",
            ));
        }
        let step_budget = WRITE_TIMEOUT.min(total_remaining);
        // Non-blocking fast path avoids registering a timer when the stream
        // accepts bytes immediately.
        let immediate = std::future::poll_fn(|cx| {
            match std::pin::Pin::new(&mut *write_half).poll_write(cx, rest) {
                std::task::Poll::Ready(result) => std::task::Poll::Ready(Some(result)),
                std::task::Poll::Pending => std::task::Poll::Ready(None),
            }
        })
        .await;
        let write_result = match immediate {
            Some(result) => Ok(result),
            None => {
                let write_fut = timeout(step_budget, write_half.write(rest));
                tokio::select! {
                    biased;
                    () = wait_writer_closed(writer_closed_rx) => {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "XUDP writer closed during batch",
                        ));
                    }
                    result = write_fut => result,
                }
            }
        };
        match write_result {
            Ok(Ok(0)) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole XUDP batch",
                ));
            }
            Ok(Ok(written)) => {
                let written = written.min(rest.len());
                rest = rest.get(written..).unwrap_or(&[]);
                if let Some(liveness) = liveness {
                    liveness.touch();
                }
            }
            Ok(Err(error)) => return Err(error),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "XUDP write step timed out",
                ));
            }
        }
    }
    Ok(())
}

/// Resolves once [`watch::Receiver`] carries a new `true` close/shutdown value.
///
/// A dropped sender never signals a close and resolves to pending forever so a
/// select around it can keep waiting on the write without spinning.
async fn wait_writer_closed(writer_closed_rx: &mut watch::Receiver<bool>) {
    loop {
        match writer_closed_rx.changed().await {
            Ok(()) => {
                if *writer_closed_rx.borrow_and_update() {
                    return;
                }
            }
            Err(_) => std::future::pending::<()>().await,
        }
    }
}

/// Flushes `write_half` with a non-blocking fast path: try `poll_flush` once
/// and only register the [`WRITE_TIMEOUT`] timer when the sink reports
/// `Pending`, matching the relay upload path.
async fn flush_with_timeout<W: AsyncWriteExt + Unpin>(
    write_half: &mut W,
    budget: Duration,
) -> io::Result<()> {
    let immediate =
        std::future::poll_fn(
            |cx| match std::pin::Pin::new(&mut *write_half).poll_flush(cx) {
                std::task::Poll::Ready(result) => std::task::Poll::Ready(Some(result)),
                std::task::Poll::Pending => std::task::Poll::Ready(None),
            },
        )
        .await;
    match immediate {
        Some(result) => result,
        None => match timeout(budget, write_half.flush()).await {
            Ok(result) => result,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "XUDP flush timed out",
            )),
        },
    }
}

async fn run_writer_with_liveness<W: AsyncWriteExt + Unpin>(
    write_half: &mut W,
    outbound_rx: &mut mpsc::Receiver<Vec<u8>>,
    writer_closed_rx: &mut watch::Receiver<bool>,
    liveness: Option<&MuxLiveness>,
) -> usize {
    let mut batch: Vec<u8> = Vec::with_capacity(WRITE_COALESCE_CAP);
    let mut carry: Option<Vec<u8>> = None;
    let mut closing = false;

    loop {
        let first = match carry.take() {
            Some(frame) => frame,
            // Once the close signal was observed, `changed()` will not fire
            // again for the same value, so drain by polling the queue until
            // it is empty instead of waiting for another notification.
            None if closing => match outbound_rx.try_recv() {
                Ok(frame) => frame,
                Err(_) => break,
            },
            None => tokio::select! {
                biased;
                _ = writer_closed_rx.changed() => {
                    if *writer_closed_rx.borrow() {
                        closing = true;
                        match outbound_rx.try_recv() {
                            Ok(frame) => frame,
                            Err(_) => break,
                        }
                    } else {
                        continue;
                    }
                }
                maybe = outbound_rx.recv() => {
                    let Some(frame) = maybe else {
                        break;
                    };
                    frame
                }
            },
        };

        batch.clear();
        batch.extend_from_slice(&first);
        let mut batch_frames = 1usize;
        drop(first);

        let mut disconnected = false;
        while batch.len() < WRITE_COALESCE_CAP {
            match outbound_rx.try_recv() {
                Ok(next) => {
                    if batch.len().saturating_add(next.len()) > WRITE_COALESCE_CAP {
                        carry = Some(next);
                        break;
                    }
                    batch.extend_from_slice(&next);
                    batch_frames += 1;
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    disconnected = true;
                    break;
                }
            }
        }

        if write_all_progress(write_half, &batch, liveness, writer_closed_rx)
            .await
            .is_err()
        {
            return batch_frames
                .saturating_add(usize::from(carry.is_some()))
                .saturating_add(outbound_rx.len());
        }
        // `carry` is a frame already popped from the queue, so the channel may
        // look empty while bytes are still pending.
        if carry.is_none()
            && outbound_rx.is_empty()
            && flush_with_timeout(write_half, WRITE_TIMEOUT).await.is_err()
        {
            return batch_frames.saturating_add(outbound_rx.len());
        }
        if disconnected && carry.is_none() {
            return 0;
        }
    }
    usize::from(carry.is_some()).saturating_add(outbound_rx.len())
}

/// One session's reply queue, kept so a frame burst needs one table lock.
struct CachedReplyTarget {
    session_id: u16,
    tx: mpsc::Sender<XudpReply>,
    dropped_replies: Arc<AtomicU64>,
    /// Cleared by the table on removal. Cache reuse revalidates it, but
    /// clearing is not atomic with a reply already resolved from this handle:
    /// one frame resolved just before teardown may still be enqueued during
    /// that bounded window (see [`ReplyTargetCache`]).
    live: Arc<AtomicBool>,
}

/// Holds the reply queue of the session that owns the most recent reply frame.
///
/// The mux reader would otherwise take the session-table mutex once per inbound
/// frame, contending with every session's send and teardown. Consecutive frames
/// for one session now need one lock, and a cached handle is only reused while
/// the session's `live` flag is still set: once removal clears it, the next
/// `resolve` misses, reloads under the table lock, and drops the stale handle.
///
/// That check cannot retract a handle `resolve` already returned. If teardown
/// clears `live` between the check and the reader enqueueing, that one reply
/// may still land in the captured (now removed) session's bounded reply queue
/// during the teardown window. It can never land in a session that reuses the
/// numeric id, whose `live` `Arc` differs, and it stays bounded: enqueue goes
/// through `try_reserve`, which fails closed (drop-counted when full, ignored
/// when closed) instead of allocating.
#[derive(Default)]
struct ReplyTargetCache {
    entry: Option<CachedReplyTarget>,
    #[cfg(test)]
    table_lookups: usize,
}

impl ReplyTargetCache {
    fn resolve(
        &mut self,
        table: &Mutex<SessionTable>,
        session_id: u16,
    ) -> Option<(mpsc::Sender<XudpReply>, Arc<AtomicU64>)> {
        if let Some(cached) = self.entry.as_ref()
            && cached.session_id == session_id
            && cached.live.load(Ordering::Acquire)
        {
            return Some((cached.tx.clone(), Arc::clone(&cached.dropped_replies)));
        }
        self.entry = None;
        #[cfg(test)]
        {
            self.table_lookups += 1;
        }
        let (tx, dropped_replies, live) = {
            let guard = table.lock().ok()?;
            guard.reply_target(session_id)?
        };
        self.entry = Some(CachedReplyTarget {
            session_id,
            tx: tx.clone(),
            dropped_replies: Arc::clone(&dropped_replies),
            live,
        });
        Some((tx, dropped_replies))
    }

    /// Drops the cached handle only if it matches `session_id`.
    fn forget_if(&mut self, session_id: u16) {
        if self
            .entry
            .as_ref()
            .is_some_and(|e| e.session_id == session_id)
        {
            self.entry = None;
        }
    }
}

/// Reads inbound XUDP reply frames from the mux stream and dispatches them to
/// active sessions, capping every read to `READ_BUF_CAPACITY` so spare-capacity
/// growth in `buf` can never falsely trip `MAX_READ_BUF` on valid bursts.
async fn run_mux_reader<R: AsyncRead + Unpin>(
    mut read_half: R,
    reader_table: Arc<Mutex<SessionTable>>,
    mut reader_closed_rx: watch::Receiver<bool>,
    closed_tx: watch::Sender<bool>,
    idle_timeout: Duration,
    liveness: Arc<MuxLiveness>,
) {
    let mut buf = Vec::with_capacity(READ_BUF_CAPACITY);
    let mut offset = 0usize;
    let mut reply_targets = ReplyTargetCache::default();
    // One pinned idle timer for the reader's whole life: reset it only when
    // the liveness deadline actually moves, instead of registering a fresh
    // `sleep_until` on every select iteration (cf. `beam-tun` engine loop).
    let mut idle_sleep = std::pin::pin!(tokio::time::sleep_until(tokio::time::Instant::now()));
    let mut idle_deadline: Option<tokio::time::Instant> = None;

    'read_loop: loop {
        // Keep one bounded read of spare room so each read lands directly in
        // `buf` instead of a scratch chunk that has to be copied in again.
        // Compaction stays rare: only a read that needs room moves the
        // unconsumed tail.
        if buf.capacity() - buf.len() < READ_BUF_CAPACITY {
            if offset > 0 {
                buf.drain(..offset);
                offset = 0;
            }
            buf.reserve(READ_BUF_CAPACITY);
        }
        if buf.len() - offset >= MAX_READ_BUF {
            break;
        }
        let read_res = {
            let mut limited = (&mut buf).limit(READ_BUF_CAPACITY);
            let mut read_fut = std::pin::pin!(read_half.read_buf(&mut limited));
            loop {
                let deadline = liveness.deadline(idle_timeout);
                if idle_deadline != Some(deadline) {
                    idle_sleep.as_mut().reset(deadline);
                    idle_deadline = Some(deadline);
                }
                tokio::select! {
                    biased;
                    _ = reader_closed_rx.changed() => {
                        if *reader_closed_rx.borrow() {
                            break 'read_loop;
                        }
                        continue;
                    }
                    res = read_fut.as_mut() => break res,
                    _ = &mut idle_sleep => {
                        // Outbound writes only updated the atomic clock; if
                        // they moved the deadline, re-arm the timer.
                        if liveness.deadline(idle_timeout) <= deadline {
                            break 'read_loop;
                        }
                        continue;
                    }
                }
            }
        };
        match read_res {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                liveness.touch();
                if buf.len() - offset > MAX_READ_BUF {
                    break;
                }
            }
        }

        loop {
            let slice = &buf[offset..];
            if slice.is_empty() {
                break;
            }
            match parse_frame(slice) {
                Ok(Some((frame, consumed))) => {
                    offset += consumed;
                    match frame.status {
                        SessionStatus::Keep => {
                            if !frame.payload.is_empty() {
                                let target = reply_targets.resolve(&reader_table, frame.session_id);
                                if let Some((tx, dropped_replies)) = target {
                                    // Reserve first: a full or closed reply
                                    // queue must not allocate a payload.
                                    match tx.try_reserve() {
                                        Ok(permit) => {
                                            permit.send(XudpReply {
                                                source: frame.destination,
                                                payload: frame.payload.to_vec(),
                                            });
                                        }
                                        Err(mpsc::error::TrySendError::Full(())) => {
                                            dropped_replies.fetch_add(1, Ordering::Relaxed);
                                        }
                                        Err(mpsc::error::TrySendError::Closed(())) => {}
                                    }
                                }
                            }
                        }
                        SessionStatus::End => {
                            if let Ok(mut t) = reader_table.lock() {
                                t.remove(frame.session_id);
                            }
                            reply_targets.forget_if(frame.session_id);
                        }
                        SessionStatus::New | SessionStatus::KeepAlive => {}
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    let _ = closed_tx.send(true);
                    if let Ok(mut t) = reader_table.lock() {
                        t.close_all();
                    }
                    return;
                }
            }
        }

        if offset == buf.len() {
            buf.clear();
            offset = 0;
        }
    }

    let _ = closed_tx.send(true);
    if let Ok(mut t) = reader_table.lock() {
        t.close_all();
    }
}

/// Runs the mux writer task, publishing any timed-out frames as session drops.
async fn run_mux_writer<W: AsyncWriteExt + Unpin>(
    mut write_half: W,
    mut outbound_rx: mpsc::Receiver<Vec<u8>>,
    mut writer_closed_rx: watch::Receiver<bool>,
    writer_closed_tx: watch::Sender<bool>,
    writer_table: Arc<Mutex<SessionTable>>,
    dropped_frames: Arc<AtomicU64>,
    liveness: Arc<MuxLiveness>,
) {
    let lost = run_writer_with_liveness(
        &mut write_half,
        &mut outbound_rx,
        &mut writer_closed_rx,
        Some(&liveness),
    )
    .await;
    if lost > 0 {
        dropped_frames.fetch_add(lost as u64, Ordering::Relaxed);
    }
    let _ = timeout(Duration::from_secs(1), write_half.shutdown()).await;
    let _ = writer_closed_tx.send(true);
    if let Ok(mut guard) = writer_table.lock() {
        guard.close_all();
    }
}

/// Multiplexed XUDP client running over one VLESS `Command::Mux` stream.
pub struct XudpClient {
    writer_closed_tx: Option<watch::Sender<bool>>,
    table: Arc<Mutex<SessionTable>>,
    /// Set by [`SessionTable::close_all`], the single close path, so `is_open`
    /// never waits for the session-table mutex.
    closed: Arc<AtomicBool>,
    outbound_tx: Option<mpsc::Sender<Vec<u8>>>,
    reply_queue: usize,
    reader_task: JoinHandle<()>,
    writer_task: Option<JoinHandle<()>>,
    dropped_frames: Arc<AtomicU64>,
}

impl XudpClient {
    /// Connects to the `beam` server and starts an XUDP mux stream.
    pub async fn connect(
        config: &BeamClientConfig,
        xudp_config: XudpClientConfig,
    ) -> Result<Self, XudpClientError> {
        let stream = dial_vless(config, Command::Mux, Addons::empty(), None).await?;
        Ok(Self::from_vless_stream(
            stream,
            config.idle_timeout,
            xudp_config,
        ))
    }

    /// Connects an XUDP mux stream over a warmed REALITY [`RealityPool`]
    /// stream, with cold fallback to a fresh dial on a pool miss or a failed
    /// pooled VLESS open.
    pub async fn connect_pooled(
        config: &BeamClientConfig,
        xudp_config: XudpClientConfig,
        pool: &RealityPool,
    ) -> Result<Self, XudpClientError> {
        let (stream, _used) =
            connect_vless_pooled(config, pool, Command::Mux, Addons::empty(), None).await?;
        Ok(Self::from_vless_stream(
            stream,
            config.idle_timeout,
            xudp_config,
        ))
    }

    /// Wraps an already-opened VLESS Mux stream: enables bulk reads on the
    /// client Mux stream (matching the server's non-Vision Mux path, since
    /// Mux never hands off to Vision Direct) and spawns the reader/writer
    /// tasks.
    fn from_vless_stream<S>(
        mut stream: VlessClientStream<S>,
        idle_timeout: Duration,
        xudp_config: XudpClientConfig,
    ) -> Self
    where
        S: RawTlsHandoff + AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        stream.enable_bulk_reads();
        let (read_half, write_half) = tokio::io::split(stream);

        let closed = Arc::new(AtomicBool::new(false));
        let table = Arc::new(Mutex::new(SessionTable::new(
            xudp_config.max_sessions,
            Arc::clone(&closed),
        )));
        let (outbound_tx, outbound_rx) =
            mpsc::channel::<Vec<u8>>(xudp_config.outbound_queue.max(1));
        let (closed_tx, writer_closed_rx) = watch::channel(false);
        let reader_closed_rx = closed_tx.subscribe();

        let writer_drops = Arc::new(AtomicU64::new(0));
        let liveness = Arc::new(MuxLiveness::new());
        let writer_task = tokio::spawn(run_mux_writer(
            write_half,
            outbound_rx,
            writer_closed_rx,
            closed_tx.clone(),
            Arc::clone(&table),
            Arc::clone(&writer_drops),
            Arc::clone(&liveness),
        ));

        let reader_table = Arc::clone(&table);
        let idle_timeout = effective_mux_idle_timeout(idle_timeout);
        let reader_task = tokio::spawn(run_mux_reader(
            read_half,
            reader_table,
            reader_closed_rx,
            closed_tx.clone(),
            idle_timeout,
            liveness,
        ));

        Self {
            writer_closed_tx: Some(closed_tx.clone()),
            table,
            closed,
            outbound_tx: Some(outbound_tx),
            reply_queue: xudp_config.reply_queue.max(1),
            reader_task,
            writer_task: Some(writer_task),
            dropped_frames: writer_drops,
        }
    }

    #[doc(hidden)]
    pub fn new_for_test(
        max_sessions: usize,
        reply_queue: usize,
        outbound_queue: usize,
    ) -> (Self, mpsc::Receiver<Vec<u8>>) {
        let closed = Arc::new(AtomicBool::new(false));
        let table = Arc::new(Mutex::new(SessionTable::new(
            max_sessions.max(1),
            Arc::clone(&closed),
        )));
        let (outbound_tx, outbound_rx) = mpsc::channel(outbound_queue.max(1));
        let (writer_closed_tx, _writer_closed_rx) = watch::channel(false);
        let reader_task = tokio::spawn(std::future::pending::<()>());
        (
            Self {
                writer_closed_tx: Some(writer_closed_tx),
                table,
                closed,
                outbound_tx: Some(outbound_tx),
                reply_queue: reply_queue.max(1),
                reader_task,
                writer_task: None,
                dropped_frames: Arc::new(AtomicU64::new(0)),
            },
            outbound_rx,
        )
    }

    /// Returns `true` if the underlying mux stream is still open.
    ///
    /// Lock-free on purpose: the TUN and DNS fast paths call this per datagram,
    /// and a poisoned, contended table mutex must not turn into a false close.
    pub fn is_open(&self) -> bool {
        self.outbound_tx.as_ref().is_some_and(|tx| !tx.is_closed())
            && !self.closed.load(Ordering::Acquire)
    }

    /// Generates a fresh 32-byte key for deriving XUDP `GlobalID`s with
    /// [`Self::derive_global_id`].
    ///
    /// Bytes come from the aws-lc-rs system CSPRNG, the same source
    /// `identity` uses. A failed RNG read falls back to the system clock
    /// and a counter (mirroring `vision_seed`) instead of panicking: the
    /// key only makes derived ids unpredictable, so a degraded key must
    /// never take the client down.
    pub fn generate_global_id_key() -> [u8; 32] {
        let mut key = [0u8; 32];
        let rng = rustls::crypto::aws_lc_rs::default_provider().secure_random;
        if rng.fill(&mut key).is_ok() {
            return key;
        }
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let count = COUNTER.fetch_add(1, Ordering::Relaxed);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let mut state = now
            ^ count.wrapping_mul(0x9e37_79b9_7f4a_7c15)
            ^ u64::from(std::process::id()).rotate_left(32);
        if state == 0 {
            state = 0x9e37_79b9_7f4a_7c15;
        }
        for chunk in key.chunks_mut(8) {
            // xorshift64*: cheap mixing, only reachable when the CSPRNG failed.
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            let mixed = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
            chunk.copy_from_slice(&mixed.to_be_bytes()[..chunk.len()]);
        }
        key
    }

    /// Derives the 8-byte XUDP `GlobalID` for one local source address.
    ///
    /// HMAC-SHA256 under `key` over a canonical encoding: a 1-byte address
    /// family tag, the exact IP bytes (4 for IPv4, 16 for IPv6, families
    /// stay distinct so a v4-mapped v6 address never collides with the
    /// plain v4 address), and the port in big endian. The tag is truncated
    /// to [`GLOBAL_ID_LEN`] bytes and forced nonzero, because frame
    /// validation rejects an all-zero id. The same `(key, src)` pair always
    /// derives the same id, so a reconnected mux reattaches the server-side
    /// global session for the same local flow.
    pub fn derive_global_id(key: &[u8; 32], src: SocketAddr) -> [u8; GLOBAL_ID_LEN] {
        let mut message = [0u8; 1 + 16 + 2];
        let len = match src.ip() {
            IpAddr::V4(ip) => {
                message[0] = 4;
                message[1..5].copy_from_slice(&ip.octets());
                1 + 4 + 2
            }
            IpAddr::V6(ip) => {
                message[0] = 6;
                message[1..17].copy_from_slice(&ip.octets());
                1 + 16 + 2
            }
        };
        message[len - 2..len].copy_from_slice(&src.port().to_be_bytes());
        let tag = aws_lc_rs::hmac::sign(
            &aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, key),
            &message[..len],
        );
        let mut global_id = [0u8; GLOBAL_ID_LEN];
        global_id.copy_from_slice(&tag.as_ref()[..GLOBAL_ID_LEN]);
        if global_id.iter().all(|&byte| byte == 0) {
            global_id[0] = 1;
        }
        global_id
    }

    /// Opens a new UDP session targeting `destination`.
    ///
    /// The session gets a fresh random nonzero GlobalID: frame validation
    /// rejects a `New + Data + UDP` frame whose GlobalID is absent or zero,
    /// so a session must always carry one. Unlike a derived id, this id
    /// identifies only this session object, not a reconnected local flow.
    pub fn open_session(&self, destination: NetLocation) -> Result<XudpSession, XudpClientError> {
        self.open_session_with_global_id(destination, Some(Self::fresh_global_id()))
    }

    /// Returns a fresh random nonzero GlobalID for [`Self::open_session`].
    fn fresh_global_id() -> [u8; GLOBAL_ID_LEN] {
        let key = Self::generate_global_id_key();
        let mut global_id = [0u8; GLOBAL_ID_LEN];
        global_id.copy_from_slice(&key[..GLOBAL_ID_LEN]);
        if global_id.iter().all(|&byte| byte == 0) {
            global_id[0] = 1;
        }
        global_id
    }

    /// Opens a new UDP session targeting `destination`, attached to a server
    /// global session when `global_id` is `Some`.
    ///
    /// The id is emitted only on the session's first (`New`) frame; later
    /// `Keep` and `End` frames never carry it. An all-zero id is filtered
    /// to `None`; sending then fails frame encoding, because a
    /// `New + Data + UDP` frame requires a nonzero GlobalID.
    pub fn open_session_with_global_id(
        &self,
        destination: NetLocation,
        global_id: Option<[u8; GLOBAL_ID_LEN]>,
    ) -> Result<XudpSession, XudpClientError> {
        let global_id = global_id.filter(|id| id.iter().any(|&byte| byte != 0));
        let outbound_tx = self
            .outbound_tx
            .as_ref()
            .ok_or(XudpClientError::Closed)?
            .clone();
        let (reply_tx, reply_rx) = mpsc::channel(self.reply_queue);
        let (session_id, dropped_replies, live) = {
            let mut guard = self.table.lock().map_err(|_| XudpClientError::Closed)?;
            guard.allocate(reply_tx)?
        };
        Ok(XudpSession {
            session_id,
            last_dest: destination.clone(),
            default_dest: destination,
            global_id,
            sent_new: false,
            table: Arc::clone(&self.table),
            outbound_tx,
            reply_rx,
            dropped_replies,
            live,
            header_buf: Vec::with_capacity(FRAME_HEADER_RESERVE),
        })
    }

    /// Returns and clears the frames lost to a mux writer timeout.
    pub fn take_dropped_frames(&self) -> u64 {
        self.dropped_frames.swap(0, Ordering::Relaxed)
    }

    /// Frames currently queued for the mux writer, not yet written.
    pub fn outbound_queue_len(&self) -> usize {
        self.outbound_tx
            .as_ref()
            .map_or(0, |tx| tx.max_capacity().saturating_sub(tx.capacity()))
    }

    /// Gracefully flushes queued frames and sends TLS `close_notify` before closing.
    pub async fn close(self) {
        self.close_with_timeout(CLOSE_FLUSH_TIMEOUT).await;
    }

    async fn close_with_timeout(mut self, flush_timeout: Duration) {
        self.outbound_tx.take();
        // Mark sessions closed before signalling the writer: a session that
        // sends during the drain then fails `is_live()` instead of enqueueing
        // after the writer's final drain check and vanishing uncounted.
        // Queued frames are untouched and still drain below.
        if let Ok(mut t) = self.table.lock() {
            t.close_all();
        }
        // Live sessions hold outbound sender clones, so dropping ours never
        // closes the queue. Signal the writer explicitly; it drains the
        // queued frames and its shutdown path runs before the flush bound.
        if let Some(tx) = self.writer_closed_tx.as_ref() {
            let _ = tx.send(true);
        }
        if let Some(writer) = self.writer_task.as_mut() {
            tokio::select! {
                _ = &mut *writer => {
                    self.writer_task = None;
                }
                () = tokio::time::sleep(flush_timeout) => {
                    writer.abort();
                    let _ = writer.await;
                    self.writer_task = None;
                }
            }
        }
        self.reader_task.abort();
    }
}

impl Drop for XudpClient {
    fn drop(&mut self) {
        if let Ok(mut t) = self.table.lock() {
            t.close_all();
        }
        self.reader_task.abort();
        if let Some(writer) = self.writer_task.take() {
            writer.abort();
        }
    }
}

/// A single multiplexed UDP session inside an [`XudpClient`].
pub struct XudpSession {
    session_id: u16,
    default_dest: NetLocation,
    /// Last destination sent to the server (every `New` carries it;
    /// retargeting re-sends a `New` because `Keep` destinations are rejected).
    /// Steady-state `Keep` frames omit the destination when it matches, which
    /// is resolved by the server from the session id.
    last_dest: NetLocation,
    /// Server global-session id from `open_session_with_global_id`; emitted
    /// only on the `New` frame (see `global_id_for`).
    global_id: Option<[u8; GLOBAL_ID_LEN]>,
    sent_new: bool,
    table: Arc<Mutex<SessionTable>>,
    outbound_tx: mpsc::Sender<Vec<u8>>,
    reply_rx: mpsc::Receiver<XudpReply>,
    /// Replies the mux reader dropped for this session; only this session bumps it.
    dropped_replies: Arc<AtomicU64>,
    /// Cleared by the mux when the session is removed, so liveness needs no lock.
    live: Arc<AtomicBool>,
    /// Reused by every owned send so a frame header never allocates.
    header_buf: Vec<u8>,
}

impl XudpSession {
    /// Sends a UDP datagram to the session's default destination.
    pub async fn send(&mut self, payload: &[u8]) -> Result<(), XudpClientError> {
        let dest = if self.sent_new {
            None
        } else {
            Some(self.default_dest.clone())
        };
        self.send_inner(dest, payload).await
    }

    /// Sends a UDP datagram to an explicit destination. A changed
    /// destination retargets the session with a fresh `New` frame.
    pub async fn send_to(
        &mut self,
        destination: NetLocation,
        payload: &[u8],
    ) -> Result<(), XudpClientError> {
        self.send_inner(Some(destination), payload).await
    }

    /// Sends an owned payload to an explicit destination, prepending the frame
    /// header in place.
    ///
    /// The caller should reserve [`FRAME_HEADER_RESERVE`] bytes of extra
    /// capacity (see [`Self::alloc_payload`]); then no second payload-sized
    /// allocation is needed compared with [`Self::send_to`] (only a small
    /// header buffer and one in-buffer move).
    pub async fn send_owned(
        &mut self,
        destination: NetLocation,
        payload: Vec<u8>,
    ) -> Result<(), XudpClientError> {
        if !self.is_live() {
            return Err(XudpClientError::Closed);
        }
        if payload.is_empty() || payload.len() > MAX_PAYLOAD_LEN {
            return Err(XudpClientError::InvalidPayloadLength {
                length: payload.len(),
                max: MAX_PAYLOAD_LEN,
            });
        }
        let status = self.next_status_for(Some(&destination));
        let global_id = self.global_id_for(status);
        let omit_destination = status == SessionStatus::Keep && destination == self.last_dest;
        let frame = Self::encode_frame_owned(
            &mut self.header_buf,
            self.session_id,
            status,
            (!omit_destination).then_some(&destination),
            global_id,
            payload,
        )?;
        match timeout(WRITE_TIMEOUT, self.outbound_tx.send(frame)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Err(XudpClientError::Closed),
            Err(_) => return Err(XudpClientError::OutboundQueueFull),
        }
        self.sent_new = true;
        if !omit_destination {
            self.last_dest = destination;
        }
        Ok(())
    }

    /// Non-blocking form of [`Self::send_owned`].
    ///
    /// Returns [`XudpClientError::OutboundQueueFull`] instead of waiting for the
    /// mux writer, so a caller that drains inbound replies and sends outbound
    /// datagrams in the same loop never blocks the reply path on the 256-frame
    /// outbound queue. The queue slot is reserved before the frame is encoded,
    /// so a full queue costs no payload allocation or copy.
    pub fn try_send_owned(
        &mut self,
        destination: NetLocation,
        payload: Vec<u8>,
    ) -> Result<(), XudpClientError> {
        if !self.is_live() {
            return Err(XudpClientError::Closed);
        }
        if payload.is_empty() || payload.len() > MAX_PAYLOAD_LEN {
            return Err(XudpClientError::InvalidPayloadLength {
                length: payload.len(),
                max: MAX_PAYLOAD_LEN,
            });
        }
        let permit = match self.outbound_tx.try_reserve() {
            Ok(permit) => permit,
            Err(mpsc::error::TrySendError::Full(())) => {
                return Err(XudpClientError::OutboundQueueFull);
            }
            Err(mpsc::error::TrySendError::Closed(())) => return Err(XudpClientError::Closed),
        };
        let status = self.next_status_for(Some(&destination));
        let global_id = self.global_id_for(status);
        let omit_destination = status == SessionStatus::Keep && destination == self.last_dest;
        // A dropped permit returns the reserved slot to the queue.
        let frame = Self::encode_frame_owned(
            &mut self.header_buf,
            self.session_id,
            status,
            (!omit_destination).then_some(&destination),
            global_id,
            payload,
        )?;
        permit.send(frame);
        self.sent_new = true;
        if !omit_destination {
            self.last_dest = destination;
        }
        Ok(())
    }

    /// Encodes one owned payload into a mux frame without queueing it.
    #[cfg(test)]
    fn encode_owned(
        &mut self,
        destination: NetLocation,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, XudpClientError> {
        if !self.is_live() {
            return Err(XudpClientError::Closed);
        }
        if payload.is_empty() || payload.len() > MAX_PAYLOAD_LEN {
            return Err(XudpClientError::InvalidPayloadLength {
                length: payload.len(),
                max: MAX_PAYLOAD_LEN,
            });
        }
        let status = self.next_status_for(Some(&destination));
        let global_id = self.global_id_for(status);
        let omit_destination = status == SessionStatus::Keep && destination == self.last_dest;
        let frame = Self::encode_frame_owned(
            &mut self.header_buf,
            self.session_id,
            status,
            (!omit_destination).then_some(&destination),
            global_id,
            payload,
        )?;
        if !omit_destination {
            self.last_dest = destination;
        }
        Ok(frame)
    }

    /// The `GlobalID` to emit for a frame of `status`: only `New` carries
    /// it, so steady-state `Keep` frames stay 8 bytes shorter and `End`
    /// frames never repeat it.
    fn global_id_for(&self, status: SessionStatus) -> Option<[u8; GLOBAL_ID_LEN]> {
        match status {
            SessionStatus::New => self.global_id,
            _ => None,
        }
    }

    /// `New` for the first frame and for retargets (the server rejects a
    /// destination on `Keep`); `Keep` only when the destination is unchanged.
    fn next_status_for(&self, destination: Option<&NetLocation>) -> SessionStatus {
        match destination {
            Some(dest) if self.sent_new && *dest == self.last_dest => SessionStatus::Keep,
            None if self.sent_new => SessionStatus::Keep,
            _ => SessionStatus::New,
        }
    }

    /// Prepends the frame header to an already validated owned payload.
    ///
    /// Takes its pieces instead of `&mut self` so [`Self::try_send_owned`] can
    /// hold a reserved outbound queue permit while it encodes, and so the
    /// session's header buffer is borrowed without touching the sender.
    fn encode_frame_owned(
        header_buf: &mut Vec<u8>,
        session_id: u16,
        status: SessionStatus,
        destination: Option<&NetLocation>,
        global_id: Option<[u8; GLOBAL_ID_LEN]>,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, XudpClientError> {
        let spec = FrameSpec {
            session_id,
            status,
            option: FrameOption::DATA,
            network: destination.map(|_| TargetNetwork::Udp),
            destination,
            global_id,
            payload: &[],
        };
        header_buf.clear();
        encode_frame_header(header_buf, spec, payload.len())?;
        let header_len = header_buf.len();
        let mut frame = payload;
        let body_len = frame.len();
        frame.reserve(header_len);
        frame.resize(body_len + header_len, 0);
        frame.copy_within(0..body_len, header_len);
        frame[..header_len].copy_from_slice(header_buf);
        Ok(frame)
    }

    /// Returns and clears the number of inbound replies the mux dropped for this
    /// session because its reply queue was full.
    pub fn take_dropped_replies(&self) -> u64 {
        self.dropped_replies.swap(0, Ordering::Relaxed)
    }

    /// Allocates a datagram buffer with [`FRAME_HEADER_RESERVE`] bytes of
    /// headroom so [`Self::send_owned`] can prepend the header without growing.
    pub fn alloc_payload(size: usize) -> Vec<u8> {
        Vec::with_capacity(FRAME_HEADER_RESERVE.saturating_add(size.min(MAX_PAYLOAD_LEN)))
    }

    /// Returns `true` while this session is still registered on a live mux.
    fn is_live(&self) -> bool {
        self.live.load(Ordering::Acquire)
    }

    async fn send_inner(
        &mut self,
        destination: Option<NetLocation>,
        payload: &[u8],
    ) -> Result<(), XudpClientError> {
        if !self.is_live() {
            return Err(XudpClientError::Closed);
        }
        if payload.is_empty() || payload.len() > MAX_PAYLOAD_LEN {
            return Err(XudpClientError::InvalidPayloadLength {
                length: payload.len(),
                max: MAX_PAYLOAD_LEN,
            });
        }
        let status = self.next_status_for(destination.as_ref());
        let include_destination = match destination.as_ref() {
            Some(dest) => !(status == SessionStatus::Keep && *dest == self.last_dest),
            None => false,
        };
        let destination_ref = if include_destination {
            destination.as_ref()
        } else {
            None
        };
        let network = destination_ref.map(|_| TargetNetwork::Udp);
        let spec = FrameSpec {
            session_id: self.session_id,
            status,
            option: FrameOption::DATA,
            network,
            destination: destination_ref,
            global_id: self.global_id_for(status),
            payload,
        };
        let mut encoded = Vec::with_capacity(64 + payload.len());
        encode_frame(&mut encoded, spec)?;
        match timeout(WRITE_TIMEOUT, self.outbound_tx.send(encoded)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Err(XudpClientError::Closed),
            Err(_) => return Err(XudpClientError::OutboundQueueFull),
        }
        self.sent_new = true;
        if include_destination && let Some(destination) = destination {
            self.last_dest = destination;
        }
        Ok(())
    }

    /// Receives the next UDP reply for this session, or `None` if closed.
    pub async fn recv(&mut self) -> Option<XudpReply> {
        self.reply_rx.recv().await
    }

    /// Explicitly closes the session and notifies the server with an `End` frame.
    pub async fn close(mut self) -> io::Result<()> {
        self.send_end_best_effort();
        Ok(())
    }

    fn send_end_best_effort(&mut self) {
        if let Ok(mut guard) = self.table.lock() {
            // Never removes a session that reused this id after `close()`.
            guard.remove_if_same(self.session_id, &self.live);
        }
        if self.sent_new {
            let spec = FrameSpec {
                session_id: self.session_id,
                status: SessionStatus::End,
                option: FrameOption(0),
                network: None,
                destination: None,
                global_id: None,
                payload: &[],
            };
            let mut encoded = Vec::with_capacity(8);
            if encode_frame(&mut encoded, spec).is_ok() {
                let _ = self.outbound_tx.try_send(encoded);
            }
            self.sent_new = false;
        }
    }
}

impl Drop for XudpSession {
    fn drop(&mut self) {
        self.send_end_best_effort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::{Context, Poll};

    /// Async writer that records every `poll_write` call and keeps the bytes.
    #[derive(Default)]
    struct CountingSink {
        writes: usize,
        flushes: usize,
        bytes: Vec<u8>,
    }

    impl tokio::io::AsyncWrite for CountingSink {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes += 1;
            self.bytes.extend_from_slice(buf);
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

    fn encode_test_frame(session_id: u16, status: SessionStatus, payload: &[u8]) -> Vec<u8> {
        let dest = NetLocation {
            address: crate::address::Address::Ipv4(std::net::Ipv4Addr::new(9, 9, 9, 9)),
            port: 53,
        };
        let spec = FrameSpec {
            session_id,
            status,
            option: FrameOption::DATA,
            network: (status == SessionStatus::New).then_some(TargetNetwork::Udp),
            destination: (status == SessionStatus::New).then_some(&dest),
            global_id: (status == SessionStatus::New).then_some([0x77; GLOBAL_ID_LEN]),
            payload,
        };
        let mut out = Vec::new();
        encode_frame(&mut out, spec).expect("encode frame");
        out
    }

    fn decode_all_frames(bytes: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut frames = Vec::new();
        let mut offset = 0usize;
        while offset < bytes.len() {
            let (frame, consumed) = parse_frame(&bytes[offset..])
                .expect("frame parse")
                .expect("complete frame");
            frames.push((frame.session_id, frame.payload.to_vec()));
            offset += consumed;
        }
        assert_eq!(offset, bytes.len(), "trailing bytes after the last frame");
        frames
    }

    /// Builds a detached session whose frames land in the returned receiver.
    ///
    /// A fresh table gives every session id `1`, so two sessions built this way
    /// encode identical frames for identical calls.
    fn new_test_session() -> (
        XudpSession,
        mpsc::Receiver<Vec<u8>>,
        Arc<Mutex<SessionTable>>,
    ) {
        let table = Arc::new(Mutex::new(SessionTable::new(
            4,
            Arc::new(AtomicBool::new(false)),
        )));
        let (reply_tx, reply_rx) = mpsc::channel(4);
        let (session_id, dropped_replies, live) = table
            .lock()
            .expect("session table")
            .allocate(reply_tx)
            .expect("allocate session");
        let (outbound_tx, outbound_rx) = mpsc::channel(16);
        (
            XudpSession {
                session_id,
                last_dest: test_dest(false),
                default_dest: test_dest(false),
                global_id: Some([0x5a; GLOBAL_ID_LEN]),
                sent_new: false,
                table: Arc::clone(&table),
                outbound_tx,
                reply_rx,
                dropped_replies,
                live,
                header_buf: Vec::with_capacity(FRAME_HEADER_RESERVE),
            },
            outbound_rx,
            table,
        )
    }

    fn test_dest(ipv6: bool) -> NetLocation {
        let address = if ipv6 {
            crate::address::Address::Ipv6("2001:db8::53".parse().expect("ipv6"))
        } else {
            crate::address::Address::Ipv4(std::net::Ipv4Addr::new(9, 9, 9, 9))
        };
        NetLocation {
            address,
            port: if ipv6 { 5353 } else { 53 },
        }
    }

    /// Encodes the frame both send paths must produce for the same arguments.
    fn expected_data_frame(
        status: SessionStatus,
        dest: Option<&NetLocation>,
        payload: &[u8],
    ) -> Vec<u8> {
        let spec = FrameSpec {
            session_id: 1,
            status,
            option: FrameOption::DATA,
            network: dest.map(|_| TargetNetwork::Udp),
            destination: dest,
            global_id: (status == SessionStatus::New).then_some([0x5a; GLOBAL_ID_LEN]),
            payload,
        };
        let mut out = Vec::new();
        encode_frame(&mut out, spec).expect("encode reference frame");
        out
    }

    #[tokio::test]
    async fn send_owned_produces_the_same_frames_as_send_to() {
        // Payload sizes cover the reserved headroom, a typical DNS answer, and the
        // largest accepted datagram.
        let payloads = [
            vec![0x01u8; 1],
            vec![0x02u8; 512],
            vec![0x03u8; MAX_PAYLOAD_LEN],
        ];
        for ipv6 in [false, true] {
            let dest = test_dest(ipv6);
            for payload in &payloads {
                // `New` frame (first send on the session).
                let (mut by_copy, mut copy_rx, _copy_table) = new_test_session();
                by_copy
                    .send_to(dest.clone(), payload)
                    .await
                    .expect("send_to new");
                let copied = copy_rx.try_recv().expect("send_to frame");

                let (mut by_owned, mut owned_rx, _owned_table) = new_test_session();
                by_owned
                    .send_owned(dest.clone(), alloc_owned(payload))
                    .await
                    .expect("send_owned new");
                let owned = owned_rx.try_recv().expect("send_owned frame");

                let expected = expected_data_frame(SessionStatus::New, Some(&dest), payload);
                assert_eq!(copied, expected, "send_to New frame (ipv6={ipv6})");
                assert_eq!(
                    owned,
                    expected,
                    "send_owned must be byte-identical for New frames (ipv6={ipv6}, {}-byte payload, {}-byte header)",
                    payload.len(),
                    expected.len() - payload.len()
                );

                // `Keep` frame (second send on the same session).
                let keep_payload = vec![0x04u8; 64];
                by_copy
                    .send_to(dest.clone(), &keep_payload)
                    .await
                    .expect("send_to keep");
                let copied = copy_rx.try_recv().expect("send_to keep frame");
                by_owned
                    .send_owned(dest.clone(), alloc_owned(&keep_payload))
                    .await
                    .expect("send_owned keep");
                let owned = owned_rx.try_recv().expect("send_owned keep frame");
                let expected = expected_data_frame(SessionStatus::Keep, None, &keep_payload);
                assert_eq!(copied, expected, "send_to Keep frame (ipv6={ipv6})");
                assert_eq!(
                    owned, expected,
                    "send_owned must be byte-identical for Keep frames (ipv6={ipv6})"
                );
                assert_eq!(
                    owned.len() - keep_payload.len(),
                    8,
                    "an unchanged-destination Keep carries an 8-byte header (ipv6={ipv6})"
                );

                // Both frames must decode to the original payloads.
                let decoded = decode_all_frames(&owned);
                assert_eq!(decoded.len(), 1);
                assert_eq!(decoded[0].0, 1);
                assert_eq!(decoded[0].1, keep_payload);
                let (parsed, _) = parse_frame(&owned)
                    .expect("parse keep")
                    .expect("complete keep");
                assert_eq!(parsed.status, SessionStatus::Keep);
                assert_eq!(parsed.destination, None);
            }
        }
    }

    #[tokio::test]
    async fn keep_omits_unchanged_destination_but_retargeting_still_sends_it() {
        for ipv6 in [false, true] {
            let dest = test_dest(ipv6);
            let other = if ipv6 {
                test_dest(false)
            } else {
                test_dest(true)
            };
            let (mut session, mut rx, _table) = new_test_session();

            // New always carries the destination.
            session
                .send_owned(dest.clone(), alloc_owned(b"new"))
                .await
                .expect("new");
            let new_frame = rx.try_recv().expect("new frame");
            let (parsed, _) = parse_frame(&new_frame)
                .expect("parse new")
                .expect("complete new");
            assert_eq!(parsed.destination.as_ref(), Some(&dest));

            // A Keep to the same destination omits it.
            session
                .send_owned(dest.clone(), alloc_owned(b"keep"))
                .await
                .expect("keep");
            let keep_frame = rx.try_recv().expect("keep frame");
            assert_eq!(keep_frame.len() - b"keep".len(), 8);
            let (parsed, _) = parse_frame(&keep_frame)
                .expect("parse keep")
                .expect("complete keep");
            assert_eq!(parsed.destination, None);
            assert_eq!(parsed.payload, b"keep");

            // A changed destination retargets with a fresh New (Keep
            // destinations are rejected by the server).
            session
                .send_owned(other.clone(), alloc_owned(b"move"))
                .await
                .expect("retarget");
            let retarget = rx.try_recv().expect("retarget frame");
            let (parsed, _) = parse_frame(&retarget)
                .expect("parse retarget")
                .expect("complete retarget");
            assert_eq!(parsed.status, SessionStatus::New);
            assert_eq!(parsed.destination.as_ref(), Some(&other));

            // Later Keeps to the retargeted destination omit it again.
            session
                .try_send_owned(other.clone(), alloc_owned(b"stay"))
                .expect("stay");
            let stay = rx.try_recv().expect("stay frame");
            assert_eq!(stay.len() - b"stay".len(), 8);
            let (parsed, _) = parse_frame(&stay)
                .expect("parse stay")
                .expect("complete stay");
            assert_eq!(parsed.destination, None);

            // `send_to` follows the same rule on its copy path.
            session
                .send_to(other.clone(), b"copy")
                .await
                .expect("send_to same");
            let copied = rx.try_recv().expect("send_to frame");
            assert_eq!(copied.len() - b"copy".len(), 8);
            let (parsed, _) = parse_frame(&copied)
                .expect("parse copied")
                .expect("complete copied");
            assert_eq!(parsed.destination, None);
        }
    }

    /// Fills the session outbound queue until it refuses another frame and
    /// returns how many filler frames were queued.
    fn fill_outbound_queue(session: &XudpSession) -> usize {
        let mut filled = 0;
        while session.outbound_tx.try_send(vec![0]).is_ok() {
            filled += 1;
        }
        assert!(filled > 0, "outbound queue must accept filler frames");
        filled
    }

    fn drain_outbound_queue(rx: &mut mpsc::Receiver<Vec<u8>>, filled: usize) {
        for _ in 0..filled {
            rx.try_recv().expect("filler frame");
        }
    }

    fn assert_next_frame_is_new(rx: &mut mpsc::Receiver<Vec<u8>>, payload: &[u8]) {
        let bytes = rx.try_recv().expect("queued frame");
        let (frame, consumed) = parse_frame(&bytes)
            .expect("parse frame")
            .expect("complete frame");
        assert_eq!(consumed, bytes.len());
        assert_eq!(frame.status, SessionStatus::New);
        assert_eq!(frame.payload, payload);
    }

    #[tokio::test(start_paused = true)]
    async fn queue_send_timeout_leaves_sent_new_clear_for_retry() {
        // Paused time makes the 10 s bound fire instantly (virtual clock),
        // so this proves the timeout mapping without a real 10 s wait.
        let dest = test_dest(false);

        // `send_inner` path (send/send_to).
        let (mut session, mut rx, _table) = new_test_session();
        let filled = fill_outbound_queue(&session);
        let started = tokio::time::Instant::now();
        let err = session
            .send_to(dest.clone(), b"ping")
            .await
            .expect_err("full outbound queue must time out");
        assert!(matches!(err, XudpClientError::OutboundQueueFull));
        assert_eq!(started.elapsed(), WRITE_TIMEOUT);
        assert!(
            !session.sent_new,
            "a timed-out send must not mark the New frame as sent"
        );
        drain_outbound_queue(&mut rx, filled);
        session
            .send_to(dest.clone(), b"ping")
            .await
            .expect("retry after draining must succeed");
        assert!(session.sent_new);
        assert_next_frame_is_new(&mut rx, b"ping");

        // `send_owned` path: same mapping and retry semantics.
        let (mut owned, mut owned_rx, _owned_table) = new_test_session();
        let filled = fill_outbound_queue(&owned);
        let started = tokio::time::Instant::now();
        let err = owned
            .send_owned(dest.clone(), alloc_owned(b"pong"))
            .await
            .expect_err("full outbound queue must time out");
        assert!(matches!(err, XudpClientError::OutboundQueueFull));
        assert_eq!(started.elapsed(), WRITE_TIMEOUT);
        assert!(
            !owned.sent_new,
            "a timed-out owned send must not mark the New frame as sent"
        );
        drain_outbound_queue(&mut owned_rx, filled);
        owned
            .send_owned(dest.clone(), alloc_owned(b"pong"))
            .await
            .expect("retry after draining must succeed");
        assert!(owned.sent_new);
        assert_next_frame_is_new(&mut owned_rx, b"pong");
    }

    /// Copies `payload` into a buffer with [`FRAME_HEADER_RESERVE`] headroom, the
    /// way callers of [`XudpSession::send_owned`] are expected to allocate.
    fn alloc_owned(payload: &[u8]) -> Vec<u8> {
        let mut buf = XudpSession::alloc_payload(payload.len());
        buf.extend_from_slice(payload);
        assert!(buf.capacity() >= payload.len() + FRAME_HEADER_RESERVE);
        buf
    }

    #[tokio::test]
    async fn inbound_replies_flow_while_the_outbound_queue_is_full() {
        let table = Arc::new(Mutex::new(SessionTable::new(
            4,
            Arc::new(AtomicBool::new(false)),
        )));
        let (reply_tx, reply_rx) = mpsc::channel(4);
        reply_tx
            .try_send(XudpReply {
                source: None,
                payload: b"pong".to_vec(),
            })
            .expect("queue reply");
        let (session_id, dropped_replies, live) = table
            .lock()
            .expect("session table")
            .allocate(reply_tx)
            .expect("allocate session");
        let (outbound_tx, mut outbound_rx) = mpsc::channel(1);
        outbound_tx.try_send(vec![0u8]).expect("prefill queue");
        let mut session = XudpSession {
            session_id,
            last_dest: test_dest(false),
            default_dest: test_dest(false),
            global_id: Some([0x5a; GLOBAL_ID_LEN]),
            sent_new: false,
            table,
            outbound_tx,
            reply_rx,
            dropped_replies,
            live,
            header_buf: Vec::with_capacity(FRAME_HEADER_RESERVE),
        };

        // The full mux queue must fail fast instead of stalling the caller, so
        // the same task can keep draining inbound replies.
        let err = session
            .try_send_owned(test_dest(false), alloc_owned(b"ping"))
            .expect_err("full outbound queue");
        assert!(
            matches!(err, XudpClientError::OutboundQueueFull),
            "unexpected error: {err}"
        );
        assert!(
            !session.sent_new,
            "a refused frame must not mark the session as opened"
        );
        assert!(outbound_rx.try_recv().is_ok());
        assert!(outbound_rx.try_recv().is_err(), "nothing extra was queued");

        let reply = session.recv().await.expect("inbound reply must arrive");
        assert_eq!(reply.payload, b"pong");

        // With room in the queue the same non-blocking send succeeds.
        session
            .try_send_owned(test_dest(true), alloc_owned(b"ping"))
            .expect("queued after draining");
        assert!(session.sent_new);
        assert!(outbound_rx.try_recv().is_ok());
    }

    #[test]
    fn take_dropped_replies_is_per_session_and_clears() {
        let (session, _rx, table) = new_test_session();
        let (other_reply_tx, _other_reply_rx) = mpsc::channel(4);
        let (other_id, other_dropped, _other_live) = table
            .lock()
            .expect("table")
            .allocate(other_reply_tx)
            .expect("allocate second session");
        assert_ne!(other_id, session.session_id);

        assert_eq!(session.take_dropped_replies(), 0);
        {
            let guard = table.lock().expect("table");
            let (tx, dropped, _live) = guard.reply_target(session.session_id).expect("session");
            drop(tx);
            dropped.fetch_add(2, Ordering::Relaxed);
        }
        // Another session's drops must not be attributed to this one.
        other_dropped.fetch_add(5, Ordering::Relaxed);

        assert_eq!(session.take_dropped_replies(), 2);
        assert_eq!(
            session.take_dropped_replies(),
            0,
            "the count is consumed by the reader"
        );
        assert_eq!(other_dropped.load(Ordering::Relaxed), 5);
    }

    #[tokio::test]
    async fn send_owned_rejects_empty_oversize_and_closed_sessions() {
        let (mut session, mut rx, table) = new_test_session();
        let dest = test_dest(false);

        let err = session
            .send_owned(dest.clone(), Vec::new())
            .await
            .expect_err("empty payload");
        assert!(
            matches!(err, XudpClientError::InvalidPayloadLength { length: 0, .. }),
            "unexpected error: {err}"
        );

        let err = session
            .send_owned(dest.clone(), vec![0u8; MAX_PAYLOAD_LEN + 1])
            .await
            .expect_err("oversize payload");
        assert!(
            matches!(
                err,
                XudpClientError::InvalidPayloadLength { length, max }
                    if length == MAX_PAYLOAD_LEN + 1 && max == MAX_PAYLOAD_LEN
            ),
            "unexpected error: {err}"
        );

        assert!(
            rx.try_recv().is_err(),
            "rejected payloads must not be queued"
        );

        // A closed mux table makes the session no longer live.
        table.lock().expect("table").close_all();
        let err = session
            .send_owned(dest, vec![1u8; 8])
            .await
            .expect_err("closed session");
        assert!(
            matches!(err, XudpClientError::Closed),
            "unexpected error: {err}"
        );
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn close_then_drop_keeps_a_reused_id() {
        let (session, _outbound, table) = new_test_session();
        let stale_id = session.session_id;
        let stale_live = Arc::clone(&session.live);

        // `close()` removes the id; its `Drop` repeats the removal afterwards.
        session.close().await.expect("close");

        // The mux hands the same numeric id to a fresh session.
        let (reply_tx, _reply_rx) = mpsc::channel(4);
        let reused_live = {
            let mut guard = table.lock().expect("table");
            guard.next_id = stale_id;
            let (id, _dropped, live) = guard.allocate(reply_tx).expect("reused session");
            assert_eq!(id, stale_id, "the test must reuse the same id");
            live
        };

        // A stale handle, as a late `Drop` would hold, must not touch it.
        assert!(
            !table
                .lock()
                .expect("table")
                .remove_if_same(stale_id, &stale_live),
            "a stale live handle must not remove the reused session"
        );
        assert!(
            reused_live.load(Ordering::Acquire),
            "the reused session must stay live"
        );
        assert!(
            table
                .lock()
                .expect("table")
                .remove_if_same(stale_id, &reused_live),
            "the owning handle must still remove its own session"
        );
        assert!(!reused_live.load(Ordering::Acquire));
    }

    #[test]
    fn encode_owned_reuses_one_header_buffer() {
        let (mut session, _rx, _table) = new_test_session();
        let dest4 = test_dest(false);
        let dest6 = test_dest(true);

        // First frame on the session is `New`; a changed destination
        // retargets with another `New`.
        let new_frame = session
            .encode_owned(dest4.clone(), alloc_owned(b"new"))
            .expect("encode New frame");
        let capacity = session.header_buf.capacity();
        assert!(
            (FRAME_HEADER_RESERVE..=FRAME_HEADER_RESERVE * 2).contains(&capacity),
            "the header buffer must stay within the reserved size, got {capacity}"
        );
        // `encode_owned` does not queue, so mark the session opened by hand,
        // exactly as `send_owned` does after a successful send.
        session.sent_new = true;
        let keep_frame = session
            .encode_owned(dest6.clone(), alloc_owned(b"keep"))
            .expect("encode Keep frame");
        assert_eq!(
            session.header_buf.capacity(),
            capacity,
            "a reused header buffer must not reallocate"
        );
        assert_eq!(
            session.header_buf.len(),
            keep_frame.len() - b"keep".len(),
            "the buffer holds exactly one frame header per call"
        );

        assert_eq!(
            new_frame,
            expected_data_frame(SessionStatus::New, Some(&dest4), b"new")
        );
        assert_eq!(
            keep_frame,
            expected_data_frame(SessionStatus::New, Some(&dest6), b"keep")
        );
        let decoded_new = decode_all_frames(&new_frame);
        assert_eq!(decoded_new, vec![(session.session_id, b"new".to_vec())]);
        let decoded_keep = decode_all_frames(&keep_frame);
        assert_eq!(decoded_keep, vec![(session.session_id, b"keep".to_vec())]);

        // The reserving path shares the same buffer and framing.
        session
            .try_send_owned(dest4.clone(), alloc_owned(b"perm"))
            .expect("encode with a reserved queue slot");
        assert_eq!(session.header_buf.capacity(), capacity);
    }

    #[tokio::test]
    async fn session_removal_closes_the_reply_channel() {
        let table = Arc::new(Mutex::new(SessionTable::new(
            1,
            Arc::new(AtomicBool::new(false)),
        )));
        let (reply_tx, mut reply_rx) = mpsc::channel(1);
        let (id, _dropped, _live) = table
            .lock()
            .expect("table")
            .allocate(reply_tx)
            .expect("allocate");

        table.lock().expect("table").remove(id);

        assert!(
            timeout(Duration::from_millis(50), reply_rx.recv())
                .await
                .expect("closed channel must wake the receiver")
                .is_none(),
            "the bridge task exits when the session is removed"
        );
    }

    #[test]
    fn reply_target_cache_reuses_one_table_lookup_per_frame_burst() {
        let table = Arc::new(Mutex::new(SessionTable::new(
            4,
            Arc::new(AtomicBool::new(false)),
        )));
        let (tx, _rx) = mpsc::channel(4);
        let (id, _, _) = table.lock().expect("table").allocate(tx).expect("allocate");
        let mut cache = ReplyTargetCache::default();
        for _ in 0..8 {
            assert!(
                cache.resolve(&table, id).is_some(),
                "every frame of the burst finds its session"
            );
        }
        assert_eq!(
            cache.table_lookups, 1,
            "a frame burst must take the session-table lock once, not per frame"
        );

        // A frame for another session (or an unknown id) takes one new lookup.
        assert!(cache.resolve(&table, id.wrapping_add(1)).is_none());
        assert_eq!(cache.table_lookups, 2, "a different id is one lookup");
    }

    #[test]
    fn reply_target_cache_never_delivers_to_a_removed_session() {
        let table = Arc::new(Mutex::new(SessionTable::new(
            4,
            Arc::new(AtomicBool::new(false)),
        )));
        let (tx, mut rx) = mpsc::channel(4);
        let (id, dropped_replies, _) = table.lock().expect("table").allocate(tx).expect("allocate");
        let mut cache = ReplyTargetCache::default();
        let (cached_tx, cached_drops) = cache.resolve(&table, id).expect("cached session");
        assert!(Arc::ptr_eq(&cached_drops, &dropped_replies));

        table.lock().expect("table").remove(id);
        assert!(
            cache.resolve(&table, id).is_none(),
            "a removed session must not receive a late reply"
        );
        assert!(
            rx.try_recv().is_err(),
            "nothing may be queued to the removed session"
        );
        // The stale handle itself is dropped by `resolve`, so it cannot leak a
        // queue slot once the session object goes away.
        drop(cached_tx);
    }

    #[tokio::test]
    async fn is_open_tracks_shutdown_without_the_table_lock() {
        let closed = Arc::new(AtomicBool::new(false));
        let table = Arc::new(Mutex::new(SessionTable::new(1, Arc::clone(&closed))));
        let (outbound_tx, _outbound_rx) = mpsc::channel::<Vec<u8>>(1);
        // A real reader task is not needed: exit is signalled through `closed`.
        let reader_task = tokio::spawn(std::future::pending::<()>());
        let mut client = XudpClient {
            writer_closed_tx: None,
            table: Arc::clone(&table),
            closed: Arc::clone(&closed),
            outbound_tx: Some(outbound_tx),
            reply_queue: 1,
            reader_task,
            writer_task: None,
            dropped_frames: Arc::new(AtomicU64::new(0)),
        };
        assert!(client.is_open());

        // Losing the outbound sender closes the mux on its own.
        let outbound_tx = client.outbound_tx.take();
        assert!(
            !client.is_open(),
            "is_open must be false without an outbound sender"
        );
        client.outbound_tx = outbound_tx;
        assert!(client.is_open());

        // `close_all` is the one close path; it publishes the lock-free flag.
        table.lock().expect("table").close_all();
        assert!(closed.load(Ordering::Acquire));
        assert!(!client.is_open(), "close_all must be visible to is_open");
        assert!(!client.is_open(), "repeated reads stay closed");

        // A live sender must not resurrect a client whose table is closed.
        let (live_tx, _live_rx) = mpsc::channel::<Vec<u8>>(1);
        assert!(!live_tx.is_closed());
        client.outbound_tx = Some(live_tx);
        assert!(!client.is_open());
    }

    #[test]
    fn session_liveness_flips_without_reading_the_table() {
        let (session, _rx, table) = new_test_session();
        assert!(session.is_live());
        table.lock().expect("table").remove(session.session_id);
        assert!(
            !session.is_live(),
            "removal must clear the live flag, not the table entry only"
        );
    }

    #[tokio::test]
    async fn writer_coalesces_queued_frames_without_splitting_them() {
        let (tx, mut rx) = mpsc::channel(8);
        let (closed_tx, mut closed_rx) = watch::channel(false);

        let payloads: Vec<Vec<u8>> = vec![b"one".to_vec(), b"two-two".to_vec(), vec![0x5a; 300]];
        let mut encoded = Vec::new();
        for (idx, payload) in payloads.iter().enumerate() {
            encoded.push(encode_test_frame(
                idx as u16 + 1,
                SessionStatus::New,
                payload,
            ));
        }
        for frame in &encoded {
            tx.send(frame.clone()).await.expect("queue frame");
        }
        drop(tx);

        let mut sink = CountingSink::default();
        run_writer(&mut sink, &mut rx, &mut closed_rx).await;

        assert_eq!(
            sink.writes, 1,
            "three queued frames must be coalesced into a single write"
        );
        assert_eq!(sink.flushes, 1, "flush only when the queue is empty");
        assert_eq!(
            sink.bytes.len(),
            encoded.iter().map(Vec::len).sum::<usize>()
        );
        let frames = decode_all_frames(&sink.bytes);
        assert_eq!(frames.len(), 3);
        for (idx, (session_id, payload)) in frames.iter().enumerate() {
            assert_eq!(*session_id, idx as u16 + 1);
            assert_eq!(
                payload, &payloads[idx],
                "frame {idx} payload must be intact"
            );
        }
        drop(closed_tx);
    }

    #[tokio::test]
    async fn writer_carries_a_frame_that_would_overflow_the_coalesce_cap() {
        let (tx, mut rx) = mpsc::channel(16);
        let (_closed_tx, mut closed_rx) = watch::channel(false);

        // Nine near-maximum frames exceed the 64 KiB coalesce cap.
        let frames = 9;
        let mut expected_len = 0usize;
        for idx in 0..frames {
            let payload = vec![idx as u8; 8000];
            let frame = encode_test_frame(idx as u16 + 1, SessionStatus::New, &payload);
            expected_len += frame.len();
            tx.send(frame).await.expect("queue frame");
        }
        drop(tx);

        let mut sink = CountingSink::default();
        run_writer(&mut sink, &mut rx, &mut closed_rx).await;

        assert_eq!(sink.bytes.len(), expected_len, "no frame byte may be lost");
        assert!(
            sink.writes >= 2,
            "a batch that would exceed the cap must be split, got {} writes",
            sink.writes
        );
        let decoded = decode_all_frames(&sink.bytes);
        assert_eq!(decoded.len(), frames);
        for (idx, (session_id, payload)) in decoded.iter().enumerate() {
            assert_eq!(*session_id, idx as u16 + 1);
            assert_eq!(payload.len(), 8000);
            assert!(payload.iter().all(|b| *b == idx as u8));
        }
    }

    struct DropFlag(Arc<AtomicBool>);

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn close_aborts_stalled_writer_on_timeout() {
        let writer_dropped = Arc::new(AtomicBool::new(false));
        let guard = DropFlag(Arc::clone(&writer_dropped));
        let (outbound_tx, _outbound_rx) = mpsc::channel(1);
        let closed = Arc::new(AtomicBool::new(false));
        let table = Arc::new(Mutex::new(SessionTable::new(1, Arc::clone(&closed))));

        let writer_task = tokio::spawn(async move {
            let _guard = guard;
            std::future::pending::<()>().await;
        });
        let reader_task = tokio::spawn(std::future::pending::<()>());

        let (writer_closed_tx, _writer_closed_rx) = watch::channel(false);
        let client = XudpClient {
            writer_closed_tx: Some(writer_closed_tx),
            table,
            closed,
            outbound_tx: Some(outbound_tx),
            reply_queue: 1,
            reader_task,
            writer_task: Some(writer_task),
            dropped_frames: Arc::new(AtomicU64::new(0)),
        };

        client.close_with_timeout(Duration::from_millis(20)).await;

        assert!(
            writer_dropped.load(Ordering::SeqCst),
            "stalled writer task must be aborted on close timeout rather than detached"
        );
    }

    struct StalledSink;

    impl tokio::io::AsyncWrite for StalledSink {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Sink that accepts at most `chunk_size` bytes every `interval` of
    /// virtual time, waking itself through a pinned timer.
    struct TrickleSink {
        bytes: Vec<u8>,
        chunk_size: usize,
        interval: Duration,
        next_ready: Option<tokio::time::Instant>,
        sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    }

    impl TrickleSink {
        fn new(interval: Duration, chunk_size: usize) -> Self {
            Self {
                bytes: Vec::new(),
                chunk_size,
                interval,
                next_ready: None,
                sleep: None,
            }
        }
    }

    impl tokio::io::AsyncWrite for TrickleSink {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let this = self.get_mut();
            if let Some(ready_at) = this.next_ready {
                if tokio::time::Instant::now() < ready_at {
                    let sleep = this
                        .sleep
                        .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(ready_at)));
                    if sleep.as_mut().poll(cx).is_pending() {
                        return Poll::Pending;
                    }
                }
                this.sleep = None;
                this.next_ready = None;
            }
            let count = buf.len().min(this.chunk_size);
            this.bytes.extend_from_slice(&buf[..count]);
            this.next_ready = Some(tokio::time::Instant::now() + this.interval);
            Poll::Ready(Ok(count))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_writer_counts_the_whole_lost_batch() {
        let (tx, rx) = mpsc::channel(4);
        for id in 1..=2u16 {
            tx.send(encode_test_frame(id, SessionStatus::New, b"lost"))
                .await
                .expect("queue frame");
        }
        drop(tx);

        let (closed_tx, closed_rx) = watch::channel(false);
        let table = Arc::new(Mutex::new(SessionTable::new(
            1,
            Arc::new(AtomicBool::new(false)),
        )));
        let dropped_frames = Arc::new(AtomicU64::new(0));
        let liveness = Arc::new(MuxLiveness::new());
        let writer = tokio::spawn(run_mux_writer(
            StalledSink,
            rx,
            closed_rx,
            closed_tx.clone(),
            Arc::clone(&table),
            Arc::clone(&dropped_frames),
            liveness,
        ));

        let started = tokio::time::Instant::now();
        timeout(Duration::from_secs(WRITE_TIMEOUT.as_secs() + 2), writer)
            .await
            .expect("writer must hit its bounded timeout")
            .expect("writer task");
        assert_eq!(
            started.elapsed(),
            WRITE_TIMEOUT,
            "a stalled sink must abort after one no-progress step budget"
        );
        assert_eq!(
            dropped_frames.load(Ordering::Relaxed),
            2,
            "both queued frames were lost on the write timeout"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_writer_counts_carry_and_remaining_frames() {
        let (tx, mut rx) = mpsc::channel(16);
        let payload = vec![0x5a_u8; MAX_PAYLOAD_LEN];
        let frames = 9usize;
        for id in 1..=frames as u16 {
            tx.send(encode_test_frame(id, SessionStatus::New, &payload))
                .await
                .expect("queue frame");
        }
        drop(tx);
        let (_closed_tx, mut closed_rx) = watch::channel(false);
        let mut sink = StalledSink;

        let started = tokio::time::Instant::now();
        let lost = timeout(
            Duration::from_secs(WRITE_TIMEOUT.as_secs() + 2),
            run_writer(&mut sink, &mut rx, &mut closed_rx),
        )
        .await
        .expect("writer must hit its bounded timeout");
        assert_eq!(
            started.elapsed(),
            WRITE_TIMEOUT,
            "a stalled sink must abort after one no-progress step budget"
        );
        assert_eq!(
            lost, frames,
            "carry and queued frames must be counted with the timed-out batch"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_xudp_writer_still_aborts_at_no_progress_timeout() {
        let (tx, mut rx) = mpsc::channel(16);
        let frames = 3u16;
        for id in 1..=frames {
            tx.send(encode_test_frame(id, SessionStatus::New, b"stall"))
                .await
                .expect("queue frame");
        }
        drop(tx);
        let (_closed_tx, mut closed_rx) = watch::channel(false);
        let mut sink = StalledSink;
        let started = tokio::time::Instant::now();
        let lost = run_writer(&mut sink, &mut rx, &mut closed_rx).await;
        assert_eq!(lost, usize::from(frames), "all coalesced frames are lost");
        assert_eq!(
            started.elapsed(),
            WRITE_TIMEOUT,
            "a stalled sink aborts at 10 s, not the 80 s total budget"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn slow_progressing_xudp_batch_finishes_past_10s() {
        let (tx, mut rx) = mpsc::channel(8);
        let payloads: Vec<Vec<u8>> = (0..4u8).map(|index| vec![index + 1; 4096]).collect();
        let mut expected = Vec::new();
        for (index, payload) in payloads.iter().enumerate() {
            let frame = encode_test_frame(index as u16 + 1, SessionStatus::New, payload);
            expected.extend_from_slice(&frame);
            tx.send(frame).await.expect("queue frame");
        }
        drop(tx);
        let (_closed_tx, mut closed_rx) = watch::channel(false);
        let liveness = MuxLiveness::new();
        let mut sink = TrickleSink::new(Duration::from_secs(4), 1024);
        let started = tokio::time::Instant::now();
        let lost =
            run_writer_with_liveness(&mut sink, &mut rx, &mut closed_rx, Some(&liveness)).await;
        let elapsed = started.elapsed();

        assert_eq!(lost, 0, "a progressing batch must not be dropped");
        assert_eq!(sink.bytes, expected, "all bytes must be written in order");
        let frames = decode_all_frames(&sink.bytes);
        assert_eq!(frames.len(), payloads.len());
        for (index, (session_id, payload)) in frames.iter().enumerate() {
            assert_eq!(*session_id, index as u16 + 1);
            assert_eq!(payload, &payloads[index]);
        }
        assert!(
            elapsed > WRITE_TIMEOUT,
            "the batch must outlive one write timeout, took {elapsed:?}"
        );
        assert!(
            elapsed < WRITE_TIMEOUT * WRITE_TOTAL_BUDGET_IDLES,
            "the batch must finish within the total budget, took {elapsed:?}"
        );
        assert!(
            liveness.last_activity_ms.load(Ordering::Acquire) > 0,
            "write progress must refresh the shared mux liveness"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn trickle_xudp_batch_ends_at_total_budget() {
        let (tx, mut rx) = mpsc::channel(8);
        let payload = vec![0x5a_u8; 8_000];
        let frames = 8u16;
        for id in 1..=frames {
            tx.send(encode_test_frame(id, SessionStatus::New, &payload))
                .await
                .expect("queue frame");
        }
        drop(tx);
        let (_closed_tx, mut closed_rx) = watch::channel(false);
        let liveness = MuxLiveness::new();
        let mut sink = TrickleSink::new(Duration::from_secs(9), 1);
        let started = tokio::time::Instant::now();
        let lost =
            run_writer_with_liveness(&mut sink, &mut rx, &mut closed_rx, Some(&liveness)).await;
        let elapsed = started.elapsed();

        assert_eq!(
            lost,
            usize::from(frames),
            "all coalesced frames must be reported lost"
        );
        assert_eq!(
            elapsed,
            WRITE_TIMEOUT * WRITE_TOTAL_BUDGET_IDLES,
            "a 1-byte-per-9-s trickle must end at the 80 s total budget"
        );
        assert!(
            liveness.last_activity_ms.load(Ordering::Acquire) >= 9_000,
            "slow progress must still refresh liveness during the batch"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn slow_xudp_batch_stops_promptly_on_close_signal() {
        let (tx, mut rx) = mpsc::channel(8);
        let payloads: Vec<Vec<u8>> = (0..4u8).map(|index| vec![index + 1; 4096]).collect();
        let frames = payloads.len();
        for (index, payload) in payloads.iter().enumerate() {
            tx.send(encode_test_frame(
                index as u16 + 1,
                SessionStatus::New,
                payload,
            ))
            .await
            .expect("queue frame");
        }
        drop(tx);
        let (closed_tx, mut closed_rx) = watch::channel(false);
        let liveness = MuxLiveness::new();
        let mut sink = TrickleSink::new(Duration::from_secs(9), 1);
        let closer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(15)).await;
            closed_tx.send(true).expect("signal close");
        });
        let started = tokio::time::Instant::now();
        let lost = timeout(
            Duration::from_secs(30),
            run_writer_with_liveness(&mut sink, &mut rx, &mut closed_rx, Some(&liveness)),
        )
        .await
        .expect("a close signal must end the slow batch well before the 80 s total budget");
        let elapsed = started.elapsed();
        closer.await.expect("closer");

        assert_eq!(
            lost, frames,
            "every frame remaining in the aborted batch must be reported lost"
        );
        assert!(
            elapsed >= Duration::from_secs(15) && elapsed < Duration::from_secs(20),
            "close must abort the batch promptly, took {elapsed:?}"
        );
        assert!(
            elapsed < WRITE_TIMEOUT * WRITE_TOTAL_BUDGET_IDLES,
            "the batch must not run to the 80 s total budget after close"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn inbound_only_mux_reader_is_refreshed_by_reads() {
        let idle = Duration::from_secs(3);
        let closed = Arc::new(AtomicBool::new(false));
        let table = Arc::new(Mutex::new(SessionTable::new(4, Arc::clone(&closed))));
        let (reply_tx, mut reply_rx) = mpsc::channel(16);
        let (session_id, _dropped, live) = table
            .lock()
            .expect("table")
            .allocate(reply_tx)
            .expect("allocate session");

        let liveness = Arc::new(MuxLiveness::new());
        let (mut server_io, client_io) = tokio::io::duplex(4096);
        let (closed_tx, _) = watch::channel(false);
        let reader_closed_rx = closed_tx.subscribe();
        let reader_task = tokio::spawn(run_mux_reader(
            client_io,
            Arc::clone(&table),
            reader_closed_rx,
            closed_tx.clone(),
            idle,
            Arc::clone(&liveness),
        ));

        // Download-only: valid inbound frames every 0.5 s with zero outbound
        // bytes must keep the shared mux clock alive past one idle timeout.
        for index in 0..8u8 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            server_io
                .write_all(&encode_test_frame(
                    session_id,
                    SessionStatus::Keep,
                    &[index],
                ))
                .await
                .expect("write inbound frame");
            let reply = timeout(Duration::from_secs(1), reply_rx.recv())
                .await
                .expect("inbound reply must not time out while the mux is alive")
                .expect("session reply");
            assert_eq!(reply.payload, vec![index]);
        }
        // Writes happened at 0.5 s .. 4.0 s, already past the 3 s idle timeout.
        assert!(
            live.load(Ordering::Acquire),
            "inbound reads must keep the mux alive past one idle timeout"
        );
        assert!(
            !closed.load(Ordering::Acquire),
            "the mux must still be open after 4.5 s of inbound-only progress"
        );
        assert!(
            liveness.last_activity_ms.load(Ordering::Acquire) > 0,
            "inbound reads must refresh the shared liveness clock"
        );

        // Once inbound traffic stops, the reader still expires after one idle timeout.
        tokio::time::sleep(Duration::from_millis(3_100)).await;
        assert!(
            !live.load(Ordering::Acquire),
            "a quiet download-only mux must close at the idle timeout"
        );
        assert!(closed.load(Ordering::Acquire));
        reader_task.await.expect("reader task joins");
        drop(server_io);
    }

    #[tokio::test(start_paused = true)]
    async fn upload_only_mux_reader_is_refreshed_by_outbound_write_progress() {
        let idle = Duration::from_secs(3);
        let closed = Arc::new(AtomicBool::new(false));
        let table = Arc::new(Mutex::new(SessionTable::new(4, Arc::clone(&closed))));
        let (reply_tx, _reply_rx) = mpsc::channel(4);
        let (session_id, _dropped, live) = table
            .lock()
            .expect("table")
            .allocate(reply_tx)
            .expect("allocate session");

        let liveness = Arc::new(MuxLiveness::new());
        let (reader_io, _reader_peer) = tokio::io::duplex(64);
        let (writer_io, _writer_peer) = tokio::io::duplex(4096);
        let (closed_tx, _) = watch::channel(false);
        let reader_closed_rx = closed_tx.subscribe();
        let writer_closed_rx = closed_tx.subscribe();
        let (outbound_tx, outbound_rx) = mpsc::channel(16);
        let dropped_frames = Arc::new(AtomicU64::new(0));

        let reader_task = tokio::spawn(run_mux_reader(
            reader_io,
            Arc::clone(&table),
            reader_closed_rx,
            closed_tx.clone(),
            idle,
            Arc::clone(&liveness),
        ));
        let writer_task = tokio::spawn(run_mux_writer(
            writer_io,
            outbound_rx,
            writer_closed_rx,
            closed_tx.clone(),
            Arc::clone(&table),
            Arc::clone(&dropped_frames),
            Arc::clone(&liveness),
        ));

        // Zero inbound bytes arrive; only outbound write progress keeps the
        // mux alive for longer than one idle timeout.
        for index in 0..8u8 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            outbound_tx
                .send(encode_test_frame(session_id, SessionStatus::Keep, &[index]))
                .await
                .expect("queue frame");
            tokio::task::yield_now().await;
        }
        // t = 4.0 s: past the 3 s idle timeout with progress at least every
        // 0.5 s.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(
            live.load(Ordering::Acquire),
            "outbound write progress must keep the mux alive past one idle timeout"
        );
        assert!(
            !closed.load(Ordering::Acquire),
            "the mux must still be open after 4.5 s of upload-only progress"
        );

        // Once writes stop, the mux still expires after one idle timeout.
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(
            !live.load(Ordering::Acquire),
            "a quiet mux must close after the idle timeout"
        );
        assert!(closed.load(Ordering::Acquire));
        drop(outbound_tx);
        reader_task.await.expect("reader task joins");
        writer_task.await.expect("writer task joins");
    }

    #[tokio::test(start_paused = true)]
    async fn truly_idle_mux_still_closes_at_idle_timeout() {
        let idle = Duration::from_secs(3);
        let closed = Arc::new(AtomicBool::new(false));
        let table = Arc::new(Mutex::new(SessionTable::new(4, Arc::clone(&closed))));
        let (reply_tx, _reply_rx) = mpsc::channel(4);
        let (_session_id, _dropped, live) = table
            .lock()
            .expect("table")
            .allocate(reply_tx)
            .expect("allocate session");
        let (reader_io, _reader_peer) = tokio::io::duplex(64);
        let (closed_tx, _) = watch::channel(false);
        let reader_closed_rx = closed_tx.subscribe();
        let started = tokio::time::Instant::now();
        let reader_task = tokio::spawn(run_mux_reader(
            reader_io,
            Arc::clone(&table),
            reader_closed_rx,
            closed_tx,
            idle,
            Arc::new(MuxLiveness::new()),
        ));

        tokio::time::sleep(Duration::from_millis(2_900)).await;
        assert!(
            live.load(Ordering::Acquire),
            "mux must stay open just before the idle timeout"
        );
        assert!(!closed.load(Ordering::Acquire));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !live.load(Ordering::Acquire),
            "a truly idle mux must close at the idle timeout"
        );
        assert!(closed.load(Ordering::Acquire));
        reader_task.await.expect("reader task joins");
        assert!(
            started.elapsed() >= idle,
            "closing must not happen before the idle timeout"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn queued_but_unwritten_frames_do_not_refresh_mux_liveness() {
        let idle = Duration::from_secs(3);
        let closed = Arc::new(AtomicBool::new(false));
        let table = Arc::new(Mutex::new(SessionTable::new(4, Arc::clone(&closed))));
        let (reply_tx, _reply_rx) = mpsc::channel(4);
        let (session_id, _dropped, live) = table
            .lock()
            .expect("table")
            .allocate(reply_tx)
            .expect("allocate session");

        let liveness = Arc::new(MuxLiveness::new());
        let (reader_io, _reader_peer) = tokio::io::duplex(64);
        let (closed_tx, _) = watch::channel(false);
        let reader_closed_rx = closed_tx.subscribe();
        let reader_task = tokio::spawn(run_mux_reader(
            reader_io,
            Arc::clone(&table),
            reader_closed_rx,
            closed_tx.clone(),
            idle,
            Arc::clone(&liveness),
        ));

        // Fill the outbound queue before the writer starts, then give it a sink
        // that never accepts a byte.
        let (outbound_tx, outbound_rx) = mpsc::channel(4);
        for index in 0..4u8 {
            outbound_tx
                .send(encode_test_frame(session_id, SessionStatus::Keep, &[index]))
                .await
                .expect("queue frame");
        }
        let writer_closed_rx = closed_tx.subscribe();
        let writer_task = tokio::spawn(run_mux_writer(
            StalledSink,
            outbound_rx,
            writer_closed_rx,
            closed_tx.clone(),
            Arc::clone(&table),
            Arc::new(AtomicU64::new(0)),
            Arc::clone(&liveness),
        ));
        tokio::task::yield_now().await;

        tokio::time::sleep(Duration::from_millis(2_900)).await;
        assert!(
            live.load(Ordering::Acquire),
            "mux is still within its idle window"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !live.load(Ordering::Acquire),
            "queued but unwritten frames must not refresh mux liveness"
        );
        assert!(closed.load(Ordering::Acquire));
        assert_eq!(
            liveness.last_activity_ms.load(Ordering::Acquire),
            0,
            "no positive write step happened, so liveness was never touched"
        );
        drop(outbound_tx);
        reader_task.await.expect("reader task joins");
        timeout(Duration::from_secs(1), writer_task)
            .await
            .expect("closing the reader must abort the stalled writer before its 10 s timeout")
            .expect("writer task");
    }

    #[tokio::test]
    async fn client_close_with_live_session_flushes_and_shuts_down_writer() {
        let closed = Arc::new(AtomicBool::new(false));
        let table = Arc::new(Mutex::new(SessionTable::new(4, Arc::clone(&closed))));
        let (outbound_tx, outbound_rx) = mpsc::channel::<Vec<u8>>(16);
        let (closed_tx, writer_closed_rx) = watch::channel(false);
        let (mut server_io, client_io) = tokio::io::duplex(4096);
        let dropped_frames = Arc::new(AtomicU64::new(0));
        let liveness = Arc::new(MuxLiveness::new());
        let writer_task = tokio::spawn(run_mux_writer(
            client_io,
            outbound_rx,
            writer_closed_rx,
            closed_tx.clone(),
            Arc::clone(&table),
            Arc::clone(&dropped_frames),
            liveness,
        ));
        let reader_task = tokio::spawn(std::future::pending::<()>());
        let client = XudpClient {
            writer_closed_tx: Some(closed_tx.clone()),
            table: Arc::clone(&table),
            closed: Arc::clone(&closed),
            outbound_tx: Some(outbound_tx),
            reply_queue: 4,
            reader_task,
            writer_task: Some(writer_task),
            dropped_frames: Arc::clone(&dropped_frames),
        };
        let mut session = client.open_session(test_dest(false)).expect("open session");
        session.send(b"hello").await.expect("queue frame");
        // The session stays alive and holds an outbound sender clone, so
        // dropping only the client's sender can never end the writer.
        let start = tokio::time::Instant::now();
        client.close().await;
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(1),
            "close with a live session must signal the writer, took {elapsed:?}"
        );
        let mut received = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let n = timeout(Duration::from_secs(5), server_io.read(&mut chunk))
                .await
                .expect("server read within 5s")
                .expect("server read");
            if n == 0 {
                break;
            }
            received.extend_from_slice(&chunk[..n]);
        }
        let frames = decode_all_frames(&received);
        assert_eq!(frames, vec![(session.session_id, b"hello".to_vec())]);
        assert_eq!(dropped_frames.load(Ordering::Relaxed), 0);
        drop(session);
    }

    #[test]
    fn alloc_payload_caps_huge_size() {
        let buf = XudpSession::alloc_payload(usize::MAX);
        assert!(buf.is_empty());
        assert!(
            buf.capacity() >= FRAME_HEADER_RESERVE + MAX_PAYLOAD_LEN,
            "capacity {} must cover the capped request",
            buf.capacity()
        );
        assert!(
            buf.capacity() < FRAME_HEADER_RESERVE + MAX_PAYLOAD_LEN * 2,
            "huge size must be capped, capacity {}",
            buf.capacity()
        );
    }

    #[tokio::test]
    async fn closing_writer_drains_queued_frames_then_exits() {
        let (tx, mut rx) = mpsc::channel(4);
        for id in 1..=3u16 {
            tx.send(encode_test_frame(id, SessionStatus::New, b"lost"))
                .await
                .expect("queue frame");
        }
        drop(tx);
        let (closed_tx, mut closed_rx) = watch::channel(false);
        closed_tx.send(true).expect("publish writer close");
        let mut sink = CountingSink::default();

        let lost = run_writer(&mut sink, &mut rx, &mut closed_rx).await;
        assert_eq!(lost, 0, "a closing writer drains queued frames first");
        let frames = decode_all_frames(&sink.bytes);
        assert_eq!(frames.len(), 3);
        assert!(frames.iter().all(|(_, payload)| payload == b"lost"));
    }

    #[test]
    fn mux_idle_timeout_enforces_minimum_floor() {
        assert_eq!(
            effective_mux_idle_timeout(Duration::ZERO),
            MIN_MUX_IDLE_TIMEOUT
        );
        assert_eq!(
            effective_mux_idle_timeout(Duration::from_secs(1)),
            MIN_MUX_IDLE_TIMEOUT
        );
        assert_eq!(
            effective_mux_idle_timeout(Duration::from_secs(29)),
            MIN_MUX_IDLE_TIMEOUT
        );
        assert_eq!(
            effective_mux_idle_timeout(MIN_MUX_IDLE_TIMEOUT),
            MIN_MUX_IDLE_TIMEOUT
        );
        assert_eq!(
            effective_mux_idle_timeout(Duration::from_secs(300)),
            Duration::from_secs(300)
        );
    }

    #[tokio::test]
    async fn coalesced_valid_reply_burst_after_partial_frame_keeps_client_alive() {
        let closed = Arc::new(AtomicBool::new(false));
        let table = Arc::new(Mutex::new(SessionTable::new(4, Arc::clone(&closed))));
        let (reply_tx, mut reply_rx) = mpsc::channel(128);
        let (session_id, _dropped, live) = table
            .lock()
            .expect("table")
            .allocate(reply_tx)
            .expect("alloc");

        let (mut server_io, client_io) = tokio::io::duplex(256 * 1024);
        let (closed_tx, closed_rx) = watch::channel(false);
        let reader = tokio::spawn(run_mux_reader(
            client_io,
            Arc::clone(&table),
            closed_rx,
            closed_tx,
            Duration::from_secs(5),
            Arc::new(MuxLiveness::new()),
        ));

        // Force `buf` capacity past `MAX_READ_BUF` (64 KiB) via partial frames,
        // then deliver a >80 KiB coalesced valid-frame burst in one write.
        let first_wire = encode_test_frame(session_id, SessionStatus::Keep, &[0x11_u8; 4096]);
        server_io
            .write_all(&first_wire[..2048])
            .await
            .expect("partial");
        tokio::time::sleep(Duration::from_millis(20)).await;

        let burst_count = 80usize;
        let mut burst = Vec::with_capacity(96 * 1024);
        burst.extend_from_slice(&first_wire[2048..]);
        for i in 0..burst_count {
            burst.extend_from_slice(&encode_test_frame(
                session_id,
                SessionStatus::Keep,
                &[(i as u8).wrapping_add(1); 1024],
            ));
        }
        assert!(
            burst.len() > MAX_READ_BUF,
            "burst must exceed MAX_READ_BUF to exercise the read cap"
        );
        server_io.write_all(&burst).await.expect("write burst");

        for _ in 0..=burst_count {
            let reply = timeout(Duration::from_secs(5), reply_rx.recv())
                .await
                .expect("reply timeout")
                .expect("session must stay alive during valid burst");
            assert!(!reply.payload.is_empty());
        }
        assert!(
            live.load(Ordering::Acquire),
            "session must remain live after valid burst"
        );
        drop(server_io);
        reader.await.expect("reader join");
    }

    /// In-memory `RawTlsHandoff` stream for driving the client mux without a
    /// real TLS socket.
    struct MockMuxStream {
        state: Arc<MockMuxState>,
    }

    #[derive(Default)]
    struct MockMuxState {
        incoming: Mutex<Vec<u8>>,
        incoming_offset: AtomicUsize,
        released: AtomicBool,
        waker: Mutex<Option<std::task::Waker>>,
        bulk_reads: AtomicBool,
        read_calls: AtomicUsize,
        written: Mutex<Vec<u8>>,
    }

    impl MockMuxState {
        fn release(&self) {
            self.released.store(true, Ordering::Release);
            if let Some(waker) = self.waker.lock().expect("waker").take() {
                waker.wake();
            }
        }
    }

    impl AsyncRead for MockMuxStream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let state = &self.state;
            let mut waker = state.waker.lock().expect("waker");
            if !state.released.load(Ordering::Acquire) {
                *waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            drop(waker);
            let incoming = state.incoming.lock().expect("incoming");
            let offset = state.incoming_offset.load(Ordering::Acquire);
            if offset >= incoming.len() {
                return Poll::Pending;
            }
            let count = (incoming.len() - offset).min(buf.remaining());
            buf.put_slice(&incoming[offset..offset + count]);
            state
                .incoming_offset
                .store(offset + count, Ordering::Release);
            state.read_calls.fetch_add(1, Ordering::AcqRel);
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for MockMuxStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.state
                .written
                .lock()
                .expect("written")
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

    impl RawTlsHandoff for MockMuxStream {
        fn switch_read_to_raw(&mut self) {}

        fn switch_write_to_raw(&mut self) {}

        fn take_plaintext(&mut self) -> Result<Vec<u8>, crate::tls::stream::TlsStreamError> {
            Ok(Vec::new())
        }

        fn enable_bulk_reads(&mut self) {
            self.state.bulk_reads.store(true, Ordering::Release);
        }
    }

    #[tokio::test]
    async fn client_mux_enables_bulk_reads_and_reads_coalesced_response_header() {
        let state = Arc::new(MockMuxState::default());
        // One coalesced read carries the 2-byte VLESS response header followed
        // by a complete XUDP Keep frame.
        let mut incoming = vec![0x00, 0x00];
        incoming.extend_from_slice(&encode_test_frame(
            1,
            SessionStatus::Keep,
            b"coalesced-pong",
        ));
        *state.incoming.lock().expect("incoming") = incoming;

        let stream = VlessClientStream::new(MockMuxStream {
            state: Arc::clone(&state),
        });
        let client = XudpClient::from_vless_stream(
            stream,
            Duration::from_secs(30),
            XudpClientConfig::default(),
        );
        assert!(
            state.bulk_reads.load(Ordering::Acquire),
            "client mux must enable bulk reads immediately after opening the stream"
        );
        let mut session = client.open_session(test_dest(false)).expect("open session");
        state.release();
        let reply = timeout(Duration::from_secs(2), session.recv())
            .await
            .expect("reply timeout")
            .expect("session reply");
        assert_eq!(reply.payload, b"coalesced-pong");
        assert_eq!(
            state.read_calls.load(Ordering::Acquire),
            1,
            "the response header and first frame must come from one coalesced read"
        );
        drop(session);
        drop(client);
    }

    /// Parses exactly one queued frame into owned pieces for assertions.
    fn parse_one_frame(bytes: &[u8]) -> (SessionStatus, Option<[u8; GLOBAL_ID_LEN]>, Vec<u8>) {
        let (frame, consumed) = parse_frame(bytes)
            .expect("parse frame")
            .expect("complete frame");
        assert_eq!(consumed, bytes.len(), "trailing bytes after the frame");
        (frame.status, frame.global_id, frame.payload.to_vec())
    }

    #[test]
    fn derive_global_id_is_deterministic_nonzero_and_distinct() {
        let key = [7u8; 32];
        let src = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(172, 19, 0, 1)), 5000);
        let id = XudpClient::derive_global_id(&key, src);
        assert_eq!(
            id,
            XudpClient::derive_global_id(&key, src),
            "same key and src"
        );
        assert_ne!(id, [0u8; GLOBAL_ID_LEN], "ids are never all-zero");
        for port in [0u16, 1, 65_535] {
            assert_ne!(
                XudpClient::derive_global_id(&key, SocketAddr::new(src.ip(), port),),
                [0u8; GLOBAL_ID_LEN],
                "port {port} must not derive an all-zero id"
            );
        }
        assert_ne!(
            id,
            XudpClient::derive_global_id(&[8u8; 32], src),
            "a different key derives a different id"
        );
        assert_ne!(
            id,
            XudpClient::derive_global_id(&key, SocketAddr::new(src.ip(), 5001)),
            "a different port derives a different id"
        );
        assert_ne!(
            id,
            XudpClient::derive_global_id(
                &key,
                SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(172, 19, 0, 2)), 5000),
            ),
            "a different IPv4 address derives a different id"
        );
        let src_v6 = SocketAddr::new(IpAddr::V6("2001:db8::1".parse().expect("ipv6")), 5000);
        assert_ne!(
            id,
            XudpClient::derive_global_id(&key, src_v6),
            "an IPv6 source derives a different id"
        );
        assert_eq!(
            XudpClient::derive_global_id(&key, src_v6),
            XudpClient::derive_global_id(&key, src_v6),
            "IPv6 derivation is deterministic"
        );
        let mapped = SocketAddr::new(
            IpAddr::V6("::ffff:172.19.0.1".parse().expect("v4-mapped")),
            5000,
        );
        assert_ne!(
            id,
            XudpClient::derive_global_id(&key, mapped),
            "a v4-mapped v6 source stays distinct from the plain v4 source"
        );
    }

    #[test]
    fn generate_global_id_key_returns_fresh_nonzero_bytes() {
        let first = XudpClient::generate_global_id_key();
        let second = XudpClient::generate_global_id_key();
        assert_ne!(first, [0u8; 32], "the key is never all-zero");
        assert_ne!(first, second, "each key is freshly generated");
    }

    #[tokio::test]
    async fn global_id_is_emitted_only_on_the_new_frame() {
        let (client, mut rx) = XudpClient::new_for_test(4, 4, 16);
        let global_id = [0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18];
        let dest = test_dest(false);
        let mut session = client
            .open_session_with_global_id(dest.clone(), Some(global_id))
            .expect("open session with global id");

        // `New` via the owned path carries the exact id.
        session
            .send_owned(dest.clone(), alloc_owned(b"new"))
            .await
            .expect("new");
        let (status, id, payload) = parse_one_frame(&rx.try_recv().expect("new frame"));
        assert_eq!(status, SessionStatus::New);
        assert_eq!(id, Some(global_id));
        assert_eq!(payload, b"new".to_vec());

        // `Keep` via the non-blocking owned path never repeats it.
        session
            .try_send_owned(dest.clone(), alloc_owned(b"keep"))
            .expect("keep");
        let (status, id, _) = parse_one_frame(&rx.try_recv().expect("keep frame"));
        assert_eq!(status, SessionStatus::Keep);
        assert_eq!(id, None);

        // `Keep` via the borrowed path never repeats it either.
        session.send_to(dest.clone(), b"copy").await.expect("copy");
        let (status, id, _) = parse_one_frame(&rx.try_recv().expect("copy frame"));
        assert_eq!(status, SessionStatus::Keep);
        assert_eq!(id, None);

        // The `End` frame from `close` never carries it.
        session.close().await.expect("close session");
        let (status, id, payload) = parse_one_frame(&rx.try_recv().expect("end frame"));
        assert_eq!(status, SessionStatus::End);
        assert_eq!(id, None);
        assert!(payload.is_empty());

        // An all-zero id is filtered out, and the `New` frame then fails
        // encoding instead of going on the wire without an id.
        let mut zero = client
            .open_session_with_global_id(dest.clone(), Some([0u8; GLOBAL_ID_LEN]))
            .expect("open session with zero global id");
        let zero_send = zero.send_owned(dest.clone(), alloc_owned(b"zero")).await;
        assert!(
            matches!(
                zero_send,
                Err(XudpClientError::Frame(
                    crate::xudp::XudpError::InvalidGlobalId
                ))
            ),
            "an all-zero GlobalID must fail encoding: {zero_send:?}"
        );
        assert!(
            rx.try_recv().is_err(),
            "no frame may be queued for a zero id"
        );

        // Plain `open_session` attaches a fresh random nonzero id.
        let mut plain = client
            .open_session(dest.clone())
            .expect("open plain session");
        plain
            .send_owned(dest, alloc_owned(b"plain"))
            .await
            .expect("plain new");
        let (status, id, _) = parse_one_frame(&rx.try_recv().expect("plain frame"));
        assert_eq!(status, SessionStatus::New);
        assert!(
            id.is_some_and(|id| id.iter().any(|&byte| byte != 0)),
            "open_session must send a nonzero GlobalID, got {id:?}"
        );
    }
}
