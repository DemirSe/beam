//! XUDP mux stream server.
//!
//! [`handle_mux_stream`] decodes XUDP frames from one VLESS mux stream and
//! relays their datagrams over per-session unconnected UDP sockets. Replies are
//! `Keep + Data` frames carrying the actual source address. A single writer
//! task serializes every frame, so concurrent reply tasks can never interleave
//! bytes, and its bounded queue caps pending replies.
//!
//! A malformed frame closes the stream. A per-session failure (`New` with an
//! unreachable destination, a failed send, or a socket read error) is reported
//! as `End + Error` for that session and does not take down unrelated sessions.
//! A process-wide limiter bounds active plus retained sockets across all mux
//! streams; the per-stream [`XudpConfig::max_sessions`] limit alone is not an
//! aggregate memory bound.
//!
//! The TLS adapter calls [`handle_mux_stream`] for an authenticated VLESS
//! `Command::Mux`, after writing the VLESS response header.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use bytes::BufMut;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::time::{Instant, MissedTickBehavior, interval, sleep, timeout};

use super::session::{
    ActiveSession, DEFAULT_STREAM_REPLY_BUDGET, ExpiringSession, QueuedFrame, ReplyQueueBudget,
    ResolveError, RetainedLookup, Session, SessionTable, SlotGuard, SocketFamily, XudpConfig,
    XudpConfigError, XudpSessionLimiter, apply_udp_socket_buffers, encode_end_frame,
    is_transient_reply_recv_error, lock, resolve_cached_destination, resolve_destination,
    socket_addr_to_location, spawn_reply_task,
};
use crate::address::{Address, NetLocation};
use crate::metrics::Metrics;
use crate::xudp::frame::{
    self, Frame, FrameOption, FrameSpec, GLOBAL_ID_LEN, MAX_METADATA_LEN, MAX_PAYLOAD_LEN,
    METADATA_PREFIX_LEN, SessionStatus, TargetNetwork, XudpError,
};

/// Largest valid frame: metadata prefix, metadata, payload prefix, payload.
const PAYLOAD_PREFIX_LEN: usize = 2;
const MAX_FRAME_LEN: usize =
    METADATA_PREFIX_LEN + MAX_METADATA_LEN + PAYLOAD_PREFIX_LEN + MAX_PAYLOAD_LEN;

/// One read from the mux stream. Two frames can arrive coalesced.
const READ_CHUNK_LEN: usize = 8192;

/// Hard bound for the reassembly buffer: one full frame plus one read.
const MAX_BUFFERED_LEN: usize = MAX_FRAME_LEN + READ_CHUNK_LEN;

/// Upper bound on one domain resolution in the per-mux resolver task.
///
/// Domain lookups no longer run on the shared read loop. A small bounded pool
/// prevents one slow lookup from blocking unrelated domain sessions.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum concurrent DNS lookups for one mux stream.
const MAX_CONCURRENT_RESOLUTIONS: usize = 4;

/// Upper bound on mux read inactivity.
///
/// Sessions expire independently, so this is only a backstop for a stream
/// whose peer never sends another frame. A stream with no sessions is closed
/// sooner by the idle sweeper. Stock Xray keeps an active mux stream alive
/// indefinitely; this bound is a deliberate resource-safety deviation.
const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

/// Bound on the whole stream teardown.
///
/// The reply-task joins and the writer/sender joins share one deadline, so a
/// broken task cannot multiply the shutdown budget. Timed-out tasks are
/// aborted without waiting for their cancellation to complete.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);

/// Bound on a send that could not be completed immediately.
///
/// Kept short so one congested session socket cannot head-of-line block
/// queued datagrams for other sessions (VoIP/QUIC) behind it in `send_loop`.
const SEND_WAIT: Duration = Duration::from_millis(5);

/// Bound on datagrams waiting for kernel send-buffer space per mux.
const SEND_QUEUE_CAPACITY: usize = 128;

/// One datagram waiting for a congested session socket.
struct OutboundDatagram {
    /// The session that queued the datagram. A failure must not be reported by
    /// id alone: the client can end a session and reuse its 16-bit id while the
    /// datagram is still queued.
    session: Arc<Session>,
    destination: SocketAddr,
    payload: Vec<u8>,
}

/// Bound on stopping a reply task before close queues its End.
const CLOSE_JOIN_TIMEOUT: Duration = Duration::from_millis(100);

/// Bound on concurrently pending DNS resolutions per mux stream.
const MAX_PENDING_RESOLUTIONS: usize = 64;

/// Bound on queued frames for one destination still being resolved.
const MAX_PENDING_FRAMES: usize = 64;

/// Owned form of a parsed frame, used only while a domain is resolving.
#[derive(Clone, Debug, PartialEq, Eq)]
struct OwnedFrame {
    session_id: u16,
    status: SessionStatus,
    option: FrameOption,
    network: Option<TargetNetwork>,
    destination: Option<NetLocation>,
    global_id: Option<[u8; GLOBAL_ID_LEN]>,
    payload: Vec<u8>,
}

impl OwnedFrame {
    fn from_borrowed(frame: &Frame<'_>) -> Self {
        Self {
            session_id: frame.session_id,
            status: frame.status,
            option: frame.option,
            network: frame.network,
            destination: frame.destination.clone(),
            global_id: frame.global_id,
            payload: frame.payload.to_vec(),
        }
    }

    fn as_borrowed(&self) -> Frame<'_> {
        Frame {
            session_id: self.session_id,
            status: self.status,
            option: self.option,
            network: self.network,
            destination: self.destination.clone(),
            global_id: self.global_id,
            payload: &self.payload,
        }
    }

    /// Approximate retained cost of a queued frame, computed from the borrowed
    /// frame so the budget can be reserved before the owned copy exists.
    ///
    /// The payload budget alone lets an authenticated peer queue many
    /// zero-payload domain frames without charging their metadata, address,
    /// and allocation overhead. Charge a floor for every frame as well.
    fn borrowed_budget_len(frame: &Frame<'_>) -> usize {
        let domain_len = match &frame.destination {
            Some(location) => match &location.address {
                Address::Domain(domain) => domain.len(),
                Address::Ipv4(_) | Address::Ipv6(_) => 0,
            },
            None => 0,
        };
        frame
            .payload
            .len()
            .saturating_add(domain_len)
            .saturating_add(std::mem::size_of::<Self>())
            .max(1)
    }

    fn rewrite_destination(&mut self, address: SocketAddr) {
        // Preserve the original network. A TCP New with a domain must still
        // reach handle_new's network check and be rejected, not silently
        // become a UDP flow.
        self.destination = Some(socket_addr_to_location(address));
    }
}

struct ResolutionRequest {
    generation: u64,
    destination: NetLocation,
    family: Option<SocketFamily>,
}

struct ResolutionResult {
    generation: u64,
    destination: NetLocation,
    /// Lookup semantics of the request, so the cache stores the same request.
    family: Option<SocketFamily>,
    result: Result<SocketAddr, ResolveError>,
}

struct PendingFrame {
    frame: OwnedFrame,
    _budget: tokio::sync::OwnedSemaphorePermit,
}

impl PendingFrame {
    /// Reserves the pending-frame budget before the owned copy exists, so a
    /// frame the byte budget rejects never allocates.
    fn new(frame: &Frame<'_>, limiter: &XudpSessionLimiter) -> Option<Self> {
        let budget = limiter.try_reserve_resolution(OwnedFrame::borrowed_budget_len(frame))?;
        Some(Self {
            frame: OwnedFrame::from_borrowed(frame),
            _budget: budget,
        })
    }
}

struct PendingResolution {
    /// The frame whose destination owns this lookup. It is kept separate so
    /// cancellation can invalidate the lookup without changing queue order.
    owner: Option<PendingFrame>,
    frames: VecDeque<PendingFrame>,
    /// Lookup semantics shared by every session waiting for one resolution.
    key: LookupKey,
    generation: u64,
    /// Arrival order of this pending entry. Waiters for one coalesced result
    /// run in it, so a shared answer cannot reorder two attachments that name
    /// the same destination.
    seq: u64,
}

/// In-flight lookup key: domain, port, and requested address family.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct LookupKey {
    domain: String,
    port: u16,
    family: Option<SocketFamily>,
}

/// Specific admission reason when a pending XUDP resolution frame is dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PendingRejectReason {
    ByteBudget,
    NoPendingEntry,
    PerIdFrameLimit,
    TableFull,
    RequestQueueFull,
    InvalidInput,
}

impl PendingRejectReason {
    const fn as_str(self) -> &'static str {
        match self {
            Self::ByteBudget => "byte_budget",
            Self::NoPendingEntry => "no_pending_entry",
            Self::PerIdFrameLimit => "per_id_frame_limit",
            Self::TableFull => "table_full",
            Self::RequestQueueFull => "request_queue_full",
            Self::InvalidInput => "invalid_input",
        }
    }
}

/// Moves domain lookups off the shared mux read loop.
///
/// IP destinations never enter this state. Domain frames are queued in arrival
/// order per session id, while the resolver task performs the bounded lookup.
/// Once the result arrives the read loop rewrites those frames to the resolved
/// IP and dispatches them normally. Unrelated IP sessions continue immediately.
struct ResolutionState {
    pending: HashMap<u16, PendingResolution>,
    /// One entry per lookup in flight, so sessions that ask for the same
    /// destination share it instead of starting a second lookup.
    inflight: HashMap<LookupKey, u64>,
    requests: mpsc::Sender<ResolutionRequest>,
    results: mpsc::Receiver<ResolutionResult>,
    task: tokio::task::JoinHandle<()>,
    limiter: XudpSessionLimiter,
    next_generation: u64,
    next_pending_seq: u64,
}

impl ResolutionState {
    fn new(limiter: XudpSessionLimiter) -> Self {
        let (requests, mut request_rx) =
            mpsc::channel::<ResolutionRequest>(MAX_PENDING_RESOLUTIONS);
        let (result_tx, results) = mpsc::channel(MAX_PENDING_RESOLUTIONS);
        let task = tokio::spawn(async move {
            let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_RESOLUTIONS));
            while let Some(request) = request_rx.recv().await {
                let Ok(permit) = Arc::clone(&semaphore).acquire_owned().await else {
                    break;
                };
                let result_tx = result_tx.clone();
                tokio::spawn(async move {
                    let result =
                        resolve_destination(&request.destination, request.family, RESOLVE_TIMEOUT)
                            .await;
                    // Hold the lookup slot until the result is queued. A full
                    // result channel must apply backpressure to the request
                    // queue instead of spawning unbounded tasks that wait to
                    // send after releasing their permit.
                    let _ = result_tx
                        .send(ResolutionResult {
                            generation: request.generation,
                            destination: request.destination,
                            family: request.family,
                            result,
                        })
                        .await;
                    drop(permit);
                });
            }
        });
        Self {
            pending: HashMap::new(),
            inflight: HashMap::new(),
            requests,
            results,
            task,
            limiter,
            next_generation: 0,
            next_pending_seq: 0,
        }
    }

    /// Keys in-flight coalescing by domain, port, and requested family.
    fn lookup_key(destination: &NetLocation, family: Option<SocketFamily>) -> Option<LookupKey> {
        match &destination.address {
            Address::Domain(domain) => Some(LookupKey {
                domain: domain.clone(),
                port: destination.port,
                family,
            }),
            Address::Ipv4(_) | Address::Ipv6(_) => None,
        }
    }

    fn has_pending(&self, id: u16) -> bool {
        self.pending.contains_key(&id)
    }

    fn push_frame(&mut self, id: u16, frame: &Frame<'_>) -> Result<(), PendingRejectReason> {
        let Some(frame) = PendingFrame::new(frame, &self.limiter) else {
            return Err(PendingRejectReason::ByteBudget);
        };
        let Some(pending) = self.pending.get_mut(&id) else {
            return Err(PendingRejectReason::NoPendingEntry);
        };
        if pending.frames.len() >= MAX_PENDING_FRAMES {
            return Err(PendingRejectReason::PerIdFrameLimit);
        }
        pending.frames.push_back(frame);
        Ok(())
    }

    fn start(
        &mut self,
        id: u16,
        destination: NetLocation,
        family: Option<SocketFamily>,
        frames: VecDeque<PendingFrame>,
    ) -> Result<(), PendingRejectReason> {
        if self.pending.len() >= MAX_PENDING_RESOLUTIONS {
            return Err(PendingRejectReason::TableFull);
        }
        if frames.is_empty() {
            return Err(PendingRejectReason::InvalidInput);
        }
        let Some(key) = Self::lookup_key(&destination, family) else {
            return Err(PendingRejectReason::InvalidInput);
        };
        // Reuse a lookup that is already in flight for the same semantics. The
        // result is shared after it lands in the cache; only one resolver job
        // runs, and a superseded owner cannot drop the result for everyone.
        let generation = match self.inflight.get(&key) {
            Some(generation) => *generation,
            None => {
                let generation = self.next_generation;
                self.next_generation = self.next_generation.wrapping_add(1);
                if self
                    .requests
                    .try_send(ResolutionRequest {
                        generation,
                        destination,
                        family,
                    })
                    .is_err()
                {
                    return Err(PendingRejectReason::RequestQueueFull);
                }
                self.inflight.insert(key.clone(), generation);
                generation
            }
        };
        let mut frames = frames;
        let Some(owner) = frames.pop_front() else {
            return Err(PendingRejectReason::InvalidInput);
        };
        let seq = self.next_pending_seq;
        self.next_pending_seq = self.next_pending_seq.wrapping_add(1);
        self.pending.insert(
            id,
            PendingResolution {
                owner: Some(owner),
                frames,
                key,
                generation,
                seq,
            },
        );
        Ok(())
    }

    fn cancel_global(&mut self, global_id: [u8; GLOBAL_ID_LEN]) {
        let mut remove = Vec::new();
        for (id, pending) in &mut self.pending {
            if pending.owner.as_ref().is_some_and(|frame| {
                frame.frame.status == SessionStatus::New && frame.frame.global_id == Some(global_id)
            }) {
                pending.owner = None;
            }
            pending.frames.retain(|frame| {
                !(frame.frame.status == SessionStatus::New
                    && frame.frame.global_id == Some(global_id))
            });
            if pending.owner.is_none() && pending.frames.is_empty() {
                remove.push(*id);
            }
        }
        for id in remove {
            self.pending.remove(&id);
        }
    }

    /// Removes every pending entry that waits for this lookup generation, in
    /// the order the frames arrived.
    ///
    /// The generation check keeps a result that was superseded for one
    /// session from being applied to a newer attachment of the same session.
    fn take_waiters(&mut self, key: &LookupKey, generation: u64) -> Vec<(u16, PendingResolution)> {
        let ids: Vec<u16> = self
            .pending
            .iter()
            .filter(|(_, pending)| pending.generation == generation && pending.key == *key)
            .map(|(id, _)| *id)
            .collect();
        let mut waiters: Vec<(u16, PendingResolution)> = ids
            .into_iter()
            .filter_map(|id| self.pending.remove(&id).map(|pending| (id, pending)))
            .collect();
        waiters.sort_by_key(|(_, pending)| pending.seq);
        waiters
    }
}

impl Drop for ResolutionState {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Applies one completed resolution and drains the frames queued behind it.
///
/// Every session that shared the lookup is served from one result. If a later
/// queued frame names a different uncached domain, it and the rest of the queue
/// are moved to a new pending entry instead of blocking here.
async fn apply_resolution(
    state: &MuxState,
    resolutions: &mut ResolutionState,
    result: ResolutionResult,
) -> Result<bool, MuxError> {
    let key = ResolutionState::lookup_key(&result.destination, result.family);
    // This lookup is no longer in flight. Drop the entry first so a frame
    // queued behind it can start a fresh lookup for the same semantics.
    if let Some(key) = &key {
        debug_assert!(
            resolutions
                .inflight
                .get(key)
                .is_none_or(|inflight| *inflight == result.generation),
            "a stale resolution must not remove a newer in-flight lookup"
        );
        resolutions.inflight.remove(key);
    }
    let waiters = match &key {
        Some(key) => resolutions.take_waiters(key, result.generation),
        None => Vec::new(),
    };
    let mut session_activity = false;
    for (id, pending) in waiters {
        session_activity |= apply_pending(state, resolutions, id, pending, &result).await?;
    }
    Ok(session_activity)
}

/// Applies one shared lookup result to one session waiting for it.
async fn apply_pending(
    state: &MuxState,
    resolutions: &mut ResolutionState,
    id: u16,
    pending: PendingResolution,
    result: &ResolutionResult,
) -> Result<bool, MuxError> {
    let PendingResolution {
        mut owner,
        mut frames,
        ..
    } = pending;
    // A later acceptable `New` for the same stream id starts a new attachment.
    // The lookup owner then belongs to the superseded attachment: it must not
    // create a session that the replacement has to take over, and it must not
    // be rejected with an `End` the replacement would inherit. A `New` that
    // `acceptable_new` rejects (wrong network, no destination, oversize) owns
    // no attachment, so it must not supersede the accepted owner either.
    let replacement = frames
        .iter()
        .rposition(|queued| state.acceptable_new(&queued.frame.as_borrowed()));
    let owner_superseded = replacement.is_some();
    // Use the final acceptable replacement: earlier queued replacements have
    // never opened and must not emit an End for the final attachment.
    // Frames queued before the replacement belong to the superseded attachment
    // too. While no session owns the id they can only report an unknown id or
    // reject a `New`, and the peer treats either `End` as terminal for the
    // replacement that this queue creates next, so they are dropped with the
    // attachment. A live session keeps its frames: their data and its own
    // terminal `End` still belong to it.
    let superseded_idle = owner_superseded && state.session(id).is_none();
    if let Some(boundary) = replacement {
        if superseded_idle {
            frames.drain(..boundary);
        } else if let Some(first) = frames
            .iter()
            .position(|queued| state.acceptable_new(&queued.frame.as_borrowed()))
        {
            // Preserve the live attachment's prefix, but never open an
            // intermediate attachment only to end it before the final one.
            frames.drain(first..boundary);
        }
    }
    // The owner is part of that attachment: a superseded `New` never runs, and
    // another status runs only while a live session still owns the id.
    let owner_is_stale = |status: SessionStatus| {
        (status == SessionStatus::New && owner_superseded) || superseded_idle
    };
    let mut session_activity = false;

    match &result.result {
        Ok(address) => {
            let address = *address;
            if let Some(mut frame) = owner.take() {
                if owner_is_stale(frame.frame.status) {
                    tracing::debug!(
                        session_id = id,
                        status = ?frame.frame.status,
                        "XUDP pending frame is dropped with its superseded attachment"
                    );
                } else {
                    if frame.frame.status == SessionStatus::New
                        && let Some(global_id) = frame.frame.global_id
                    {
                        resolutions.cancel_global(global_id);
                    }
                    frame.frame.rewrite_destination(address);
                    session_activity |= state
                        .handle_frame_with_session_transition(&frame.frame.as_borrowed())
                        .await?;
                }
            }
        }
        Err(error) => {
            tracing::debug!(
                session_id = id,
                %error,
                "XUDP domain resolution failed"
            );
            if let Some(frame) = owner.take()
                && !owner_is_stale(frame.frame.status)
            {
                match frame.frame.status {
                    SessionStatus::New => {
                        // The frame never reached `handle_new`, so count it here
                        // to keep the New accounting identity intact.
                        state
                            .limiter
                            .metrics()
                            .record_xudp_new(frame.frame.global_id.is_some());
                        state.limiter.metrics().record_xudp_new_failed();
                        state.try_send_reject_end(id, true);
                    }
                    SessionStatus::Keep if state.session(id).is_none() => {
                        // Match handle_keep's clean End for an unknown session.
                        state.try_send_reject_end(id, false);
                    }
                    _ => {}
                }
            }
        }
    }

    session_activity |= process_pending_frames(state, resolutions, frames).await?;
    Ok(session_activity)
}

/// Dispatches queued frames after the lookup owner has been handled.
///
/// A suffix may start with another uncached domain; that frame and the rest of
/// the queue become a new pending operation instead of blocking the read loop.
async fn process_pending_frames(
    state: &MuxState,
    resolutions: &mut ResolutionState,
    mut frames: VecDeque<PendingFrame>,
) -> Result<bool, MuxError> {
    let mut session_activity = false;
    while let Some(frame) = frames.pop_front() {
        let mut parsed = frame.frame.as_borrowed();
        if let Some((location, family)) = state.domain_resolution(&parsed) {
            if let Some(cached) = resolve_cached_destination(location, family) {
                parsed.destination = Some(socket_addr_to_location(cached));
            } else {
                let location = location.clone();
                let next_id = parsed.session_id;
                let reject = parsed.status == SessionStatus::New;
                frames.push_front(frame);
                if let Err(reason) = resolutions.start(next_id, location, family, frames) {
                    state.limiter.metrics().record_xudp_resolution_rejected();
                    tracing::debug!(
                        session_id = next_id,
                        reason = reason.as_str(),
                        "XUDP pending-resolution admission rejected; dropping queued frames"
                    );
                    state.try_send_reject_end(next_id, reject);
                }
                return Ok(session_activity);
            }
        }
        session_activity |= state.handle_frame_with_session_transition(&parsed).await?;
    }
    Ok(session_activity)
}

/// Test-only entry point for the stateful XUDP fuzz target.
///
/// Consumes a bounded sequence of frames the way the mux read loop does and
/// applies `New`/`Keep`/`End`/`KeepAlive` to a small reference model of open
/// ids. No socket, task, or DNS lookup is created, and the real session state
/// machines are not driven: the point is parser coverage across frames, not one
/// frame in isolation.
#[cfg(feature = "fuzz")]
#[doc(hidden)]
pub fn fuzz_frame_sequence(data: &[u8]) {
    use std::collections::HashMap;

    use super::frame::{MAX_PAYLOAD_LEN, parse_frame};

    /// Model bound, so a long input cannot grow the model without limit.
    const MAX_MODEL_SESSIONS: usize = 16;
    /// Frame bound, so one input cannot spend unbounded CPU.
    const MAX_MODEL_FRAMES: usize = 512;

    let mut sessions: HashMap<u16, NetLocation> = HashMap::new();
    let mut offset = 0;
    let mut frames = 0;
    while offset < data.len() && frames < MAX_MODEL_FRAMES {
        let Ok(Some((frame, used))) = parse_frame(&data[offset..]) else {
            break;
        };
        assert!(used > 0 && used <= data.len() - offset);
        offset += used;
        frames += 1;
        match frame.status {
            SessionStatus::New => {
                let usable = frame.network == Some(TargetNetwork::Udp)
                    && frame.payload.len() <= MAX_PAYLOAD_LEN
                    && sessions.len() < MAX_MODEL_SESSIONS;
                match (usable, frame.destination) {
                    (true, Some(destination)) => {
                        sessions.insert(frame.session_id, destination.clone());
                    }
                    _ => {
                        // A rejected New leaves the table alone; a live
                        // session keeps its id.
                    }
                }
            }
            SessionStatus::Keep => {
                if let Some(current) = sessions.get_mut(&frame.session_id)
                    && frame.option.has_data()
                    && !frame.payload.is_empty()
                    && let Some(destination) = frame.destination
                {
                    *current = destination.clone();
                }
            }
            SessionStatus::End => {
                sessions.remove(&frame.session_id);
            }
            SessionStatus::KeepAlive => {}
        }
        assert!(sessions.len() <= MAX_MODEL_SESSIONS);
    }
}

/// Errors returned by [`handle_mux_stream`].
#[derive(Debug, thiserror::Error)]
pub enum MuxError {
    /// The supplied configuration is invalid.
    #[error("invalid XUDP configuration: {0}")]
    Config(#[from] XudpConfigError),

    /// The peer sent a frame that can never be valid.
    #[error("malformed XUDP frame: {0}")]
    Frame(#[from] XudpError),

    /// A stream or socket operation failed.
    #[error("XUDP stream I/O error: {0}")]
    Io(#[from] io::Error),

    /// The stream ended in the middle of a frame.
    #[error("XUDP stream ended with {buffered} buffered bytes of an incomplete frame")]
    TruncatedFrame {
        /// Number of bytes that were waiting for more input.
        buffered: usize,
    },

    /// The frame reassembly buffer exceeded its invariant bound.
    #[error("XUDP frame reassembly buffer exceeded its bound at {buffered} bytes")]
    FrameTooLarge {
        /// Buffered byte count.
        buffered: usize,
    },

    /// A bounded network operation timed out.
    #[error("XUDP {stage} timed out")]
    Timeout {
        /// Operation that timed out.
        stage: &'static str,
    },

    /// The reply writer ended, so no further frames can be sent.
    #[error("XUDP mux stream writer is closed")]
    WriterClosed,

    /// An internally constructed frame could not be encoded.
    #[error("could not encode an XUDP frame")]
    Encode,
}

/// Why a session is being closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CloseReason {
    /// The client sent `End`.
    ClientEnd,
    /// A newer `New` frame replaced this active session or migrated its GlobalID.
    Replaced,
    /// The idle timeout elapsed.
    Idle,
    /// The UDP relay failed.
    RelayError,
}

impl CloseReason {
    /// Returns `true` when the close must set the error option.
    const fn is_error(self) -> bool {
        matches!(self, Self::RelayError)
    }

    /// Returns `true` when a GlobalID socket may be retained.
    const fn retains_socket(self) -> bool {
        !self.is_error()
    }
}

/// Shared state for one mux stream.
/// Releases mux state when the handler stops, however it stops.
///
/// The explicit teardown in [`handle_mux_stream`] runs on the return path only.
/// When the handler future is dropped — runtime shutdown, a cancelled task, a
/// panic — nothing else stops the reply tasks, so they would keep their
/// sessions, sockets, and global permits for the life of the process. This guard
/// is registered for the whole handler lifetime and is idempotent: the normal
/// teardown drains the table first, so it finds nothing to do. It never
/// parks an active session into the global retained pool: handler abort or
/// panic drops sessions immediately, while the explicit clean teardown in
/// [`handle_mux_stream`] is the only mux-end path that may park.
struct MuxTeardown {
    table: Arc<Mutex<SessionTable>>,
    metrics: Arc<Metrics>,
}

impl Drop for MuxTeardown {
    fn drop(&mut self) {
        let (active, retained) = {
            let mut table = lock_table(&self.table);
            let active = table.drain_active();
            (active, table.clear_expiring())
        };
        if retained > 0 {
            self.metrics.record_xudp_retained_cleared_mux(retained);
        }
        for entry in active {
            // The entry removed here owns its terminal report. A reply failure
            // that the reply task already observed keeps its error outcome.
            entry.session.mark_closed();
            if entry.session.failed() {
                self.metrics.record_xudp_closed_error();
            } else {
                self.metrics.record_xudp_closed_mux();
            }
            entry.session.stop();
            // Keep the global permit with the socket owner. The reply task is
            // aborted below and may still hold the session, so releasing the
            // permit here would leave a live socket unaccounted for.
            if let Some(task) = entry.reply_task {
                task.abort();
            }
        }
    }
}

struct MuxState {
    config: Arc<XudpConfig>,
    table: Arc<Mutex<SessionTable>>,
    outbound: mpsc::Sender<QueuedFrame>,
    /// Counted reply-queue reservations shared by data and control frames.
    queued: Arc<AtomicUsize>,
    /// Byte budget shared by every session of this mux.
    stream_reply_budget: ReplyQueueBudget,
    limiter: XudpSessionLimiter,
    /// Bounded outbound queue for congested session sockets.
    send_tx: mpsc::Sender<OutboundDatagram>,
}

/// Handles one XUDP mux stream until EOF or a protocol error.
///
/// `stream` is the VLESS body after the mux request has been authenticated.
/// The function owns the stream for its lifetime and returns when the peer
/// closes it, a malformed frame arrives, an I/O or timeout error occurs, or an
/// empty stream has been idle for `session_idle_timeout`. Every session and
/// reply task is stopped before it returns. On a clean end, a stopped
/// GlobalID session is parked in the limiter's global pool for cross-mux
/// reattach; abort and panic never park. A 24-hour read-inactivity backstop
/// also bounds a stream that keeps sessions active but never sends a frame.
///
/// `limiter` is process-wide; the per-stream `max_sessions` count does not
/// bound aggregate memory when several mux streams are open.
pub async fn handle_mux_stream<S>(
    stream: S,
    config: Arc<XudpConfig>,
    limiter: XudpSessionLimiter,
) -> Result<(), MuxError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    config.validate()?;
    let metrics = limiter.metrics();
    let _live = limiter.handler_guard();

    let (mut reader, writer) = tokio::io::split(stream);
    let (outbound, inbound) = mpsc::channel(config.max_queued_replies);
    let queued = Arc::new(AtomicUsize::new(0));
    let (send_tx, send_rx) = mpsc::channel(SEND_QUEUE_CAPACITY);
    let (send_failed, mut send_failed_rx) = mpsc::channel(16);
    let (writer_failed, mut writer_failed_rx) = watch::channel(false);
    let mut writer_task = tokio::spawn(write_loop(
        writer,
        inbound,
        config.io_timeout,
        writer_failed,
    ));
    let mut send_task = tokio::spawn(send_loop(send_rx, limiter.metrics(), send_failed));

    let table = Arc::new(Mutex::new(SessionTable::default()));
    limiter.register_table(&table);
    // Covers cancellation and panics; the explicit teardown below still runs on
    // the return path.
    let _teardown = MuxTeardown {
        table: Arc::clone(&table),
        metrics: Arc::clone(&metrics),
    };
    let state = MuxState {
        config: config.clone(),
        table: Arc::clone(&table),
        outbound,
        queued,
        stream_reply_budget: ReplyQueueBudget::new(DEFAULT_STREAM_REPLY_BUDGET),
        limiter,
        send_tx,
    };

    let result = read_loop(
        &mut reader,
        &state,
        &mut writer_failed_rx,
        &mut send_failed_rx,
    )
    .await;

    // The stream is gone or unusable; no End frames can reach the peer. Stop
    // every reply task and release every socket. Signal every task first, then
    // join them under one shared deadline so a broken task cannot multiply the
    // shutdown budget by the session limit.
    let active = lock_table(&table).drain_active();
    for entry in &active {
        // Draining the table owns the close report for every entry removed.
        // A reply failure the task already observed is reported as an error so
        // the admitted and closed counters reconcile without double counting.
        entry.session.mark_closed();
        if entry.session.failed() {
            metrics.record_xudp_closed_error();
        } else {
            metrics.record_xudp_closed_mux();
        }
        // A spawned reply task may not have been polled yet. Marking the
        // session closed makes its initial check fail even if the watch
        // notification is missed; `send_replace` also stores the stop value
        // when no receiver has subscribed.
        entry.session.stop();
    }
    let deadline = Instant::now() + SHUTDOWN_TIMEOUT;
    for entry in active {
        let mut reply_stopped = true;
        if let Some(mut task) = entry.reply_task {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if timeout(remaining, &mut task).await.is_err() {
                task.abort();
                reply_stopped = false;
            }
        }
        // Only a clean mux end (EOF or empty-mux idle close, i.e. an `Ok`
        // read loop) may park a stopped GlobalID session for cross-mux
        // reattach. Handler abort or panic never reaches this loop: the
        // `MuxTeardown` guard drops those sessions without parking. A
        // reply task that timed out and was aborted is not cleanly stopped
        // and is not parked either, so a retained socket never has two
        // readers. No table lock is held here; the pool lock is a leaf.
        if result.is_ok()
            && reply_stopped
            && !entry.session.failed()
            && !config.close_expiry.is_zero()
            && drain_retained_socket(&entry.session.socket)
            && let Some(global_id) = entry.session.global_id
        {
            let now = Instant::now();
            state.limiter.park_global_retained(
                global_id,
                ExpiringSession {
                    socket: Arc::clone(&entry.session.socket),
                    family: entry.session.family,
                    expires_at: now.checked_add(config.close_expiry).unwrap_or(now),
                    permit: entry.session.slot(),
                },
                config.close_expiry,
            );
        }
    }
    let cleared = lock_table(&table).clear_expiring();
    if cleared > 0 {
        metrics.record_xudp_retained_cleared_mux(cleared);
    }

    drop(state);
    // The writer and sender reuse the reply-join deadline, so the whole
    // teardown is bounded by one `SHUTDOWN_TIMEOUT` instead of one per task.
    // A timed-out task is aborted without awaiting its cancellation.
    let remaining = deadline.saturating_duration_since(Instant::now());
    if timeout(remaining, &mut writer_task).await.is_err() {
        writer_task.abort();
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    if timeout(remaining, &mut send_task).await.is_err() {
        send_task.abort();
    }

    result
}

/// Maximum frames coalesced into one stream write.
///
/// A DNS or QUIC burst often reaches the reply queue as several small frames.
/// Coalescing them avoids one Vision block, TLS record, and socket write per
/// datagram without waiting for more input: `try_recv` only takes frames that
/// are already queued, so a lone frame keeps its normal latency.
const MAX_WRITE_BATCH_FRAMES: usize = 32;

/// Soft byte target for one coalesced stream write. One extra frame can cross
/// the target, so the hard bound is this plus one maximum-size frame.
const MAX_WRITE_BATCH_BYTES: usize = 64 * 1024;

/// Serializes frames from the reply tasks and the read loop.
async fn write_loop<W>(
    mut writer: W,
    mut inbound: mpsc::Receiver<QueuedFrame>,
    io_timeout: Duration,
    writer_failed: watch::Sender<bool>,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    // Allocate lazily: a mux stream that never carries a reply should not pay
    // for a 64 KiB batch buffer. Capacity grows to the frame/batch bound on
    // first use and is then reused.
    let mut batch = Vec::new();
    // Keep the frames alive until the write completes so their aggregate
    // reply-budget permits are held for exactly as long as the bytes wait.
    let mut frames: Vec<QueuedFrame> = Vec::new();

    while let Some(frame) = inbound.recv().await {
        batch.clear();
        frames.clear();
        append_frame(&mut batch, &frame)?;
        frames.push(frame);

        while frames.len() < MAX_WRITE_BATCH_FRAMES && batch.len() < MAX_WRITE_BATCH_BYTES {
            match inbound.try_recv() {
                Ok(frame) => {
                    append_frame(&mut batch, &frame)?;
                    frames.push(frame);
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => break,
            }
        }

        if let Err(error) = write_frame(&mut writer, &batch, io_timeout).await {
            let _ = writer_failed.send(true);
            return Err(error);
        }
        // Release the reply-budget permits before waiting for the next frame.
        // Holding them across `recv().await` would let idle mux streams pin the
        // process-wide budget indefinitely.
        frames.clear();
        batch.clear();
    }

    timeout(io_timeout, writer.shutdown())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "XUDP stream shutdown timed out"))??;
    Ok(())
}

/// Encodes one queued frame into the writer's reusable batch.
fn append_frame(batch: &mut Vec<u8>, frame: &QueuedFrame) -> io::Result<()> {
    match &frame.reply {
        Some(reply) => {
            let spec = FrameSpec {
                session_id: reply.session_id,
                status: SessionStatus::Keep,
                option: FrameOption::DATA,
                network: Some(TargetNetwork::Udp),
                destination: Some(&reply.destination),
                global_id: None,
                payload: &reply.payload,
            };
            frame::encode_frame(batch, spec)
                .map_err(|error| io::Error::other(format!("XUDP reply encode failed: {error}")))
        }
        None => {
            batch.extend_from_slice(&frame.bytes);
            Ok(())
        }
    }
}

/// Writes and flushes one complete frame.
///
/// Poll-once fast path, mirroring the client mux writer: poll the write
/// and the flush once without registering a timer. Arm `io_timeout` only
/// when the sink reports `Pending`, or when a partial first write leaves
/// a remainder for `write_all`.
async fn write_frame<W>(writer: &mut W, frame: &[u8], io_timeout: Duration) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let timed_out = || io::Error::new(io::ErrorKind::TimedOut, "XUDP stream write timed out");
    if !frame.is_empty() {
        let immediate = std::future::poll_fn(|cx| {
            match std::pin::Pin::new(&mut *writer).poll_write(cx, frame) {
                std::task::Poll::Ready(result) => std::task::Poll::Ready(Some(result)),
                std::task::Poll::Pending => std::task::Poll::Ready(None),
            }
        })
        .await;
        match immediate {
            Some(Ok(0)) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole XUDP frame",
                ));
            }
            Some(Ok(written)) => {
                let rest = frame.get(written.min(frame.len())..).unwrap_or(&[]);
                if !rest.is_empty() {
                    timeout(io_timeout, writer.write_all(rest))
                        .await
                        .map_err(|_| timed_out())??;
                }
            }
            Some(Err(error)) => return Err(error),
            None => {
                timeout(io_timeout, writer.write_all(frame))
                    .await
                    .map_err(|_| timed_out())??;
            }
        }
    }
    let immediate =
        std::future::poll_fn(|cx| match std::pin::Pin::new(&mut *writer).poll_flush(cx) {
            std::task::Poll::Ready(result) => std::task::Poll::Ready(Some(result)),
            std::task::Poll::Pending => std::task::Poll::Ready(None),
        })
        .await;
    match immediate {
        Some(result) => result,
        None => timeout(io_timeout, writer.flush())
            .await
            .map_err(|_| timed_out())?,
    }
}

/// Reads, parses, and dispatches frames until the stream ends.
async fn read_loop<R>(
    reader: &mut R,
    state: &MuxState,
    writer_failed: &mut watch::Receiver<bool>,
    send_failed: &mut mpsc::Receiver<Arc<Session>>,
) -> Result<(), MuxError>
where
    R: AsyncRead + Unpin,
{
    let mut buffer = Vec::with_capacity(MAX_FRAME_LEN);
    let mut empty_since = Some(Instant::now());
    let mut resolutions = ResolutionState::new(state.limiter.clone());
    let mut sweep = interval(state.config.sweep_interval());
    sweep.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // The first interval tick is immediate; use the first real sweep later.
    sweep.tick().await;

    // One-shot deadline that closes an idle empty mux. It is armed only
    // while the mux is empty with no pending resolution; the periodic sweep
    // below stays disarmed (pending) in that state, so an idle empty mux
    // costs no wakeups until this deadline fires.
    let empty_deadline = sleep(Duration::from_secs(86_400));
    tokio::pin!(empty_deadline);
    let mut empty_deadline_at: Option<Instant> = None;

    // Arm the read backstop once. Rebuilding it per `select!` iteration would
    // let any ready branch (the sweep tick, in particular) restart the window.
    let read_deadline = sleep(STREAM_IDLE_TIMEOUT);
    tokio::pin!(read_deadline);

    loop {
        // Consume every complete frame before waiting for more input. This
        // handles coalesced frames and a frame split across reads equally.
        // Track a cursor and compact once: draining after every frame would
        // repeatedly move the remaining batch, which is quadratic for small
        // coalesced frames.
        let mut consumed = 0;
        let mut batch_session_activity = false;
        loop {
            match frame::parse_frame(&buffer[consumed..]) {
                Ok(Some((parsed, used))) => {
                    let id = parsed.session_id;
                    if parsed.status == SessionStatus::New
                        && let Some(global_id) = parsed.global_id
                        && state.acceptable_new(&parsed)
                    {
                        // A newer attachment for the same GlobalID supersedes
                        // any older pending domain New. Otherwise the delayed
                        // old lookup could migrate the flow backwards. A frame
                        // that is rejected here must not cancel that lookup.
                        resolutions.cancel_global(global_id);
                    }
                    if resolutions.has_pending(id) {
                        if let Err(reason) = resolutions.push_frame(id, &parsed) {
                            state.limiter.metrics().record_xudp_resolution_rejected();
                            tracing::debug!(
                                session_id = id,
                                reason = reason.as_str(),
                                "XUDP pending-resolution admission rejected; dropping frame"
                            );
                            if parsed.status == SessionStatus::New {
                                state.try_send_reject_end(id, true);
                            }
                        }
                        consumed += used;
                        debug_assert!(consumed <= buffer.len());
                        continue;
                    }

                    if let Some((destination, family)) = state.domain_resolution(&parsed) {
                        if let Some(cached) = resolve_cached_destination(destination, family) {
                            // Dispatch directly using the borrowed payload slice
                            // and resolved SocketAddr without cloning domain or
                            // payload into an owned frame.
                            let mut resolved = parsed;
                            resolved.destination = Some(socket_addr_to_location(cached));
                            batch_session_activity |= state
                                .handle_frame_with_session_transition(&resolved)
                                .await?;
                        } else {
                            let Some(frame) = PendingFrame::new(&parsed, &state.limiter) else {
                                // A frame the pending byte budget cannot hold is
                                // dropped the same way as one the table or the
                                // queue rejects.
                                state.limiter.metrics().record_xudp_resolution_rejected();
                                tracing::debug!(
                                    session_id = id,
                                    reason = PendingRejectReason::ByteBudget.as_str(),
                                    "XUDP pending-resolution admission rejected; dropping frame"
                                );
                                if parsed.status == SessionStatus::New {
                                    state.try_send_reject_end(id, true);
                                }
                                consumed += used;
                                debug_assert!(consumed <= buffer.len());
                                continue;
                            };
                            let frames = VecDeque::from([frame]);
                            if let Err(reason) =
                                resolutions.start(id, destination.clone(), family, frames)
                            {
                                state.limiter.metrics().record_xudp_resolution_rejected();
                                tracing::debug!(
                                    session_id = id,
                                    reason = reason.as_str(),
                                    "XUDP pending-resolution admission rejected; dropping frame"
                                );
                                if parsed.status == SessionStatus::New {
                                    state.try_send_reject_end(id, true);
                                }
                            }
                        }
                    } else {
                        batch_session_activity |=
                            state.handle_frame_with_session_transition(&parsed).await?;
                    }
                    debug_assert!(used > 0);
                    consumed += used;
                    debug_assert!(consumed <= buffer.len());
                }
                Ok(None) => break,
                Err(error) => return Err(MuxError::Frame(error)),
            }
        }

        // Compact before the bounds check and the read arm below. Those paths
        // must observe only bytes that are still part of an incomplete frame.
        if consumed > 0 {
            // One table check per read batch is equivalent to the old
            // per-frame check for the empty-stream timer: the timer only
            // needs to know whether the batch left any session behind.
            // A session created and closed inside the same batch must restart
            // the deadline; otherwise a coalesced New+End near the old
            // deadline closes the mux early. KeepAlive-only batches leave
            // this false and cannot extend the timer. A pending lookup never
            // pauses or restarts the deadline: only a live session does.
            if state.has_active_sessions() {
                empty_since = None;
            } else if batch_session_activity {
                empty_since = Some(Instant::now());
            } else {
                empty_since.get_or_insert_with(Instant::now);
            }
            buffer.drain(..consumed);
        }

        if buffer.len() > MAX_BUFFERED_LEN {
            return Err(MuxError::FrameTooLarge {
                buffered: buffer.len(),
            });
        }
        // Keep one bounded read of spare room so the next read lands directly in
        // the reassembly buffer instead of a scratch chunk that has to be copied
        // again. Capacity is retained across rounds, so this usually does nothing.
        if buffer.capacity() - buffer.len() < READ_CHUNK_LEN {
            buffer.reserve(READ_CHUNK_LEN);
        }

        // A session removed by the send-failure branch (not a frame batch,
        // resolution, or sweep) left `empty_since` as `None`; restart the
        // empty clock now so the one-shot deadline can close the mux.
        let has_active = state.has_active_sessions();
        if empty_since.is_none() && !has_active {
            empty_since = Some(Instant::now());
        }
        // Arm the sweep only while it has work: an active session that can
        // idle-expire or a retained socket that can expire.
        let sweep_armed = state.needs_sweep();
        let empty_at = match empty_since {
            Some(since) if !has_active && resolutions.pending.is_empty() => Some(
                since
                    .checked_add(state.config.session_idle_timeout)
                    .unwrap_or_else(|| Instant::now() + Duration::from_secs(86_400)),
            ),
            _ => None,
        };
        if empty_at != empty_deadline_at {
            empty_deadline
                .as_mut()
                .reset(empty_at.unwrap_or_else(|| Instant::now() + Duration::from_secs(86_400)));
            empty_deadline_at = empty_at;
        }

        tokio::select! {
            changed = writer_failed.changed() => {
                let _ = changed;
                return Err(MuxError::WriterClosed);
            }
            Some(session) = send_failed.recv() => {
                state.close_if_same(&session).await?;
            }
            resolved = resolutions.results.recv() => {
                let Some(result) = resolved else {
                    return Err(MuxError::Timeout {
                        stage: "XUDP resolution task",
                    });
                };
                let session_activity =
                    apply_resolution(state, &mut resolutions, result).await?;
                if state.has_active_sessions() {
                    empty_since = None;
                } else if session_activity {
                    empty_since = Some(Instant::now());
                } else {
                    // The deadline keeps its original start. A lookup that
                    // creates no session ends the mux instead of buying it a
                    // fresh idle window.
                    let since = *empty_since.get_or_insert_with(Instant::now);
                    if resolutions.pending.is_empty()
                        && since.elapsed() >= state.config.session_idle_timeout
                    {
                        return Ok(());
                    }
                }
            }
            _ = async {
                if sweep_armed {
                    sweep.tick().await;
                } else {
                    std::future::pending::<()>().await
                }
            } => {
                let had_sessions = state.has_active_sessions();
                state.sweep().await?;
                // A mux stream that has stayed empty for the session idle
                // timeout cannot carry a live session. Stock closes such a
                // worker after 60 s; match the intent without cutting an
                // active one-way flow. Losing the last session in this sweep
                // starts the clock now instead of reusing an older one.
                if state.has_active_sessions() {
                    empty_since = None;
                } else if had_sessions {
                    empty_since = Some(Instant::now());
                } else {
                    let since = *empty_since.get_or_insert_with(Instant::now);
                    // An accepted lookup may still create a session, so it
                    // defers the close without extending the deadline.
                    if resolutions.pending.is_empty()
                        && since.elapsed() >= state.config.session_idle_timeout
                    {
                        return Ok(());
                    }
                }
            }
            _ = &mut empty_deadline, if empty_deadline_at.is_some() => {
                // Armed only while empty with no pending resolution (see
                // above), so the mux stayed empty for the full idle timeout.
                return Ok(());
            }
            _ = &mut read_deadline => {
                return Err(MuxError::Timeout {
                    stage: "mux stream read",
                });
            }
            received = read_bounded(reader, &mut buffer, READ_CHUNK_LEN) => {
                match received {
                    Err(error) => return Err(MuxError::Io(error)),
                    Ok(0) => {
                        return if buffer.is_empty() {
                            Ok(())
                        } else {
                            Err(MuxError::TruncatedFrame {
                                buffered: buffer.len(),
                            })
                        };
                    }
                    Ok(_) => {
                        // Only bytes from the peer extend the window; timer,
                        // resolution, and failure branches must not.
                        read_deadline
                            .as_mut()
                            .reset(Instant::now() + STREAM_IDLE_TIMEOUT);
                        if buffer.len() > MAX_BUFFERED_LEN {
                            return Err(MuxError::FrameTooLarge {
                                buffered: buffer.len(),
                            });
                        }
                    }
                }
            }
        }
    }
}

/// Reads at most `max_bytes` directly into `buffer` without letting `Vec`
/// spare-capacity growth widen a single read past `READ_CHUNK_LEN`.
async fn read_bounded<R: AsyncRead + Unpin>(
    reader: &mut R,
    buffer: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<usize> {
    let mut limited = buffer.limit(max_bytes);
    reader.read_buf(&mut limited).await
}

/// Sends one UDP datagram without waiting on the shared mux read loop.
fn try_send_now(socket: &UdpSocket, payload: &[u8], destination: SocketAddr) -> io::Result<bool> {
    match socket.try_send_to(payload, destination) {
        Ok(_) => Ok(true),
        // Retry a transient failure once through the bounded send queue rather
        // than failing the session.
        Err(error) if is_transient_reply_recv_error(&error) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Drains congested datagrams without holding the mux read loop.
async fn send_loop(
    mut inbound: mpsc::Receiver<OutboundDatagram>,
    metrics: Arc<Metrics>,
    failures: mpsc::Sender<Arc<Session>>,
) {
    while let Some(datagram) = inbound.recv().await {
        let socket = &datagram.session.socket;
        let result = match socket.try_send_to(&datagram.payload, datagram.destination) {
            Ok(_) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                match timeout(
                    SEND_WAIT,
                    socket.send_to(&datagram.payload, datagram.destination),
                )
                .await
                {
                    Ok(result) => result.map(|_| ()),
                    // The send buffer stayed full for the short bound. UDP
                    // congestion is expected to drop datagrams, not stall the
                    // mux.
                    Err(_) => Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "XUDP send buffer stayed full",
                    )),
                }
            }
            Err(error) => Err(error),
        };
        let fatal = match &result {
            Ok(()) => false,
            // A transient send failure drops only this datagram.
            Err(error) => !is_transient_reply_recv_error(error),
        };
        if result.is_err() {
            metrics.record_xudp_send_dropped();
        }
        if fatal {
            match failures.try_send(Arc::clone(&datagram.session)) {
                Ok(()) => {}
                Err(tokio::sync::mpsc::error::TrySendError::Full(session)) => {
                    // The 16-slot failure channel is full. Wait briefly for
                    // space so this fatal session still closes promptly.
                    // The wait stays bounded: on timeout the idle sweep
                    // still expires the session, and healthy sends behind
                    // this datagram wait at most the bound.
                    match timeout(Duration::from_millis(100), failures.send(session)).await {
                        Ok(Ok(())) => {}
                        Ok(Err(_)) => {
                            tracing::debug!(
                                session_id = datagram.session.id,
                                "XUDP send-failure channel closed; leaving session to idle expiry"
                            );
                        }
                        Err(_) => {
                            tracing::debug!(
                                session_id = datagram.session.id,
                                "XUDP send-failure channel stayed full; leaving session to idle expiry"
                            );
                        }
                    }
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                    tracing::debug!(
                        session_id = datagram.session.id,
                        "XUDP send-failure channel closed; leaving session to idle expiry"
                    );
                }
            }
        }
    }
}

impl MuxState {
    /// True when `handle_new` can accept this frame at all.
    ///
    /// A frame that fails these checks is rejected without a session, so it
    /// must not supersede a pending lookup for the same GlobalID either.
    fn acceptable_new(&self, frame: &Frame<'_>) -> bool {
        frame.status == SessionStatus::New
            && frame.network == Some(TargetNetwork::Udp)
            && frame
                .destination
                .as_ref()
                .is_some_and(|destination| destination.port != 0)
            && frame.payload.len() <= self.config.max_datagram_size
    }

    /// Only resolve destinations that the frame handler can use.
    fn domain_resolution<'a>(
        &self,
        frame: &'a Frame<'_>,
    ) -> Option<(&'a NetLocation, Option<SocketFamily>)> {
        // A frame that `handle_frame` rejects must not spend a resolver slot or
        // defer the empty-mux deadline: the rejection is immediate work.
        if frame.payload.len() > self.config.max_datagram_size {
            return None;
        }
        let destination = frame.destination.as_ref()?;
        if !matches!(destination.address, Address::Domain(_)) {
            return None;
        }
        let family = match frame.status {
            SessionStatus::New if frame.network == Some(TargetNetwork::Udp) => None,
            SessionStatus::Keep if frame.option.has_data() && !frame.payload.is_empty() => {
                Some(self.session(frame.session_id)?.family)
            }
            _ => return None,
        };
        Some((destination, family))
    }

    /// Sends a datagram now, or queues it without blocking the read loop.
    fn dispatch_datagram(
        &self,
        session: &Arc<Session>,
        payload: &[u8],
        destination: SocketAddr,
    ) -> io::Result<()> {
        // Always try the socket first. Gating this on an empty queue sends
        // every datagram through the allocation/channel path under sustained
        // load, which costs more than the UDP ordering that the fast path
        // could disturb (UDP does not guarantee ordering anyway).
        match try_send_now(&session.socket, payload, destination) {
            Ok(true) => {
                session.touch();
                return Ok(());
            }
            Ok(false) => {}
            Err(error) => return Err(error),
        }
        self.enqueue_datagram(session, payload, destination)
    }

    fn enqueue_datagram(
        &self,
        session: &Arc<Session>,
        payload: &[u8],
        destination: SocketAddr,
    ) -> io::Result<()> {
        // Reserve the queue slot before copying the payload or cloning the
        // session handle, so a full queue drops the datagram without paying
        // for an allocation the send loop can never drain.
        let permit = match self.send_tx.try_reserve() {
            Ok(permit) => permit,
            Err(mpsc::error::TrySendError::Full(())) => {
                self.limiter.metrics().record_xudp_send_dropped();
                return Ok(());
            }
            Err(mpsc::error::TrySendError::Closed(())) => {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "XUDP send queue closed",
                ));
            }
        };
        permit.send(OutboundDatagram {
            session: Arc::clone(session),
            destination,
            payload: payload.to_vec(),
        });
        session.touch();
        Ok(())
    }

    /// Dispatches one parsed frame.
    async fn handle_frame(&self, parsed: &Frame<'_>) -> Result<(), MuxError> {
        if parsed.payload.len() > self.config.max_datagram_size {
            tracing::debug!(
                session_id = parsed.session_id,
                length = parsed.payload.len(),
                "XUDP datagram exceeds the configured limit; closing the session"
            );
            return self.close_with_error(parsed.session_id).await;
        }

        match parsed.status {
            SessionStatus::New => self.handle_new(parsed).await,
            SessionStatus::Keep => self.handle_keep(parsed).await,
            SessionStatus::End => self.handle_end(parsed.session_id).await,
            SessionStatus::KeepAlive => Ok(()),
        }
    }

    /// Dispatches a frame that may create or close an active session.
    ///
    /// Data frames are deliberately excluded: the batch-end active check
    /// already covers a session that stays alive, and adding a table lookup
    /// to every datagram would put the lock back on the reply hot path.
    async fn handle_frame_with_session_transition(
        &self,
        parsed: &Frame<'_>,
    ) -> Result<bool, MuxError> {
        match parsed.status {
            SessionStatus::New => {
                self.handle_frame(parsed).await?;
                Ok(self.session(parsed.session_id).is_some())
            }
            SessionStatus::End => {
                let had_session = self.session(parsed.session_id).is_some();
                self.handle_frame(parsed).await?;
                Ok(had_session)
            }
            _ => {
                self.handle_frame(parsed).await?;
                Ok(false)
            }
        }
    }

    /// Handles `New`: create or reattach a UDP session.
    async fn handle_new(&self, parsed: &Frame<'_>) -> Result<(), MuxError> {
        let id = parsed.session_id;
        self.limiter
            .metrics()
            .record_xudp_new(parsed.global_id.is_some());

        if parsed.network != Some(TargetNetwork::Udp) {
            self.limiter.metrics().record_xudp_new_failed();
            tracing::debug!(session_id = id, "XUDP New is not a UDP target; rejecting");
            self.try_send_reject_end(id, true);
            return Ok(());
        }
        let Some(destination) = parsed.destination.as_ref() else {
            self.limiter.metrics().record_xudp_new_failed();
            self.try_send_reject_end(id, true);
            return Ok(());
        };

        // Resolution happens before touching any session state: a domain that
        // cannot be resolved must not evict a retained socket.
        let resolved = match resolve_destination(
            destination,
            None,
            self.config.io_timeout.min(RESOLVE_TIMEOUT),
        )
        .await
        {
            Ok(address) => address,
            Err(error) => {
                self.limiter.metrics().record_xudp_new_failed();
                tracing::debug!(
                    session_id = id,
                    %error,
                    "XUDP New destination resolution failed"
                );
                // An older attachment for this id may still be live; it owns
                // its terminal `End`, so this rejection must not queue one.
                self.try_send_reject_end(id, true);
                return Ok(());
            }
        };
        let family = SocketFamily::of(resolved);
        let global_id = parsed.global_id;

        match self.duplicate_status(id, global_id) {
            DuplicateStatus::DifferentGlobalId => {
                // The live session keeps its id: an `End` here would tell the
                // peer to close an id that stays open, and the peer treats an
                // `End` as terminal. Drop the conflicting `New` instead; the
                // live session's own close path owns its terminal `End`.
                self.limiter.metrics().record_xudp_new_failed();
                tracing::debug!(
                    session_id = id,
                    "XUDP duplicate session id with a different GlobalID; dropping the New"
                );
                self.try_send_reject_end(id, true);
                return Ok(());
            }
            DuplicateStatus::SameGlobalId => {
                let taken = { lock_table(&self.table).take(id) };
                if let Some(active) = taken {
                    self.close_active(active, CloseReason::Replaced).await?;
                }
            }
            DuplicateStatus::None => {}
        }

        // Stock migrates a GlobalID to a new mux session id instead of leaving
        // two active attachments for one logical UDP flow.
        if let Some(global_id) = global_id {
            let old = { lock_table(&self.table).take_by_global_id(global_id) };
            if let Some(old) = old {
                self.close_active(old, CloseReason::Replaced).await?;
            }
        }

        // Every transition from retained to active must respect the same
        // per-stream active cap. Check before taking the retained socket so a
        // rejected reattach leaves it available for a later attempt.
        let active_limit = self
            .limiter
            .stream_active_limit()
            .min(self.config.max_sessions);
        if lock_table(&self.table).active_len() >= active_limit {
            self.limiter.metrics().record_xudp_rejected_per_stream();
            tracing::debug!(
                session_id = id,
                "XUDP per-stream active limit reached; rejecting New"
            );
            return self.enqueue_end(id, true);
        }

        // A clean close with a nonzero GlobalID retains its socket in the
        // limiter's global pool, so any later mux stream of this process
        // can reattach it, not only this stream. Reattach only while the
        // retention deadline has not passed; the take removes the entry
        // either way and drops an expired entry (and its permit) before
        // the slot is requested again. The deadline is sampled inside the
        // take so a descheduled caller cannot reattach an entry whose
        // deadline passed while it waited. Only parked sockets are taken:
        // a live active session on another mux is never stolen, so this
        // mux binds its own socket in that case.
        let retained = global_id.and_then(|global_id| self.take_retained(global_id));
        let reattached = matches!(
            &retained,
            Some(entry) if entry.family == family && drain_retained_socket(&entry.socket)
        );
        let (socket, fresh_permit, retained_slot) = match retained {
            Some(retained) if reattached => (retained.socket, None, Some(retained.permit)),
            retained => {
                // A family change cannot reuse the retained socket; it was
                // removed from the table and is dropped here. That releases
                // its slot unless queued work still owns the socket, so ask
                // the limiter only after the drop.
                if retained.is_some() {
                    self.limiter.metrics().record_xudp_retained_discarded();
                }
                drop(retained);
                if !self.reserve_session_slot() {
                    self.limiter.metrics().record_xudp_rejected_per_stream();
                    tracing::debug!(session_id = id, "XUDP session limit reached; rejecting New");
                    return self.enqueue_end(id, true);
                }
                let Some(permit) = self.limiter.try_acquire_or_evict() else {
                    self.limiter.metrics().record_xudp_rejected_global();
                    if self.limiter.pressure_log_due() {
                        let (active, retained) = {
                            let table = lock_table(&self.table);
                            (table.active_len(), table.retained_len())
                        };
                        let stats = self.limiter.stats();
                        tracing::info!(
                            session_id = id,
                            global_limit = self.limiter.max(),
                            stream_active = active,
                            stream_retained = retained,
                            xudp_active = stats.active,
                            xudp_retained = stats.retained,
                            xudp_used = stats.used,
                            xudp_available = stats.available,
                            xudp_high_water = stats.high_water,
                            xudp_live_tables = stats.live_tables,
                            xudp_live_handlers = stats.live_handlers,
                            xudp_unattributed = stats.unattributed,
                            "XUDP global session limit pressure"
                        );
                    }
                    tracing::debug!(
                        session_id = id,
                        global_limit = self.limiter.max(),
                        "global XUDP session limit reached; rejecting New"
                    );
                    return self.enqueue_end(id, true);
                };
                let socket = match timeout(
                    self.config.io_timeout,
                    UdpSocket::bind(family.bind_address()),
                )
                .await
                {
                    Ok(Ok(socket)) => {
                        // Symmetric receive/send buffers, best-effort: a
                        // failure or kernel clamp warns once per process.
                        apply_udp_socket_buffers(&socket, self.config.udp_recv_buffer);
                        Arc::new(socket)
                    }
                    Ok(Err(error)) => {
                        self.limiter.metrics().record_xudp_new_failed();
                        tracing::debug!(
                            session_id = id,
                            %error,
                            "XUDP session socket bind failed"
                        );
                        return self.enqueue_end(id, true);
                    }
                    Err(_) => {
                        self.limiter.metrics().record_xudp_new_failed();
                        tracing::debug!(session_id = id, "XUDP session socket bind timed out");
                        return self.enqueue_end(id, true);
                    }
                };
                (socket, Some(permit), None)
            }
        };

        let session = Arc::new(match retained_slot {
            // A reattach shares the retained socket's global slot: the permit
            // stays used while any queued work still owns the old session.
            Some(slot) => Session::reattached(id, global_id, socket, family, resolved, slot),
            None => Session::new(id, global_id, socket, family, resolved, fresh_permit),
        });
        let session_handle = Arc::clone(&session);
        let reply_task = spawn_reply_task(
            Arc::clone(&session),
            self.outbound.clone(),
            Arc::clone(&self.queued),
            Arc::clone(&self.table),
            Arc::clone(&self.config),
            self.limiter.clone(),
            self.stream_reply_budget.clone(),
        );
        let replaced = lock_table(&self.table).insert(ActiveSession {
            session,
            reply_task: Some(reply_task),
        });
        if reattached {
            self.limiter.metrics().record_xudp_admitted_reattach();
            self.limiter.metrics().record_xudp_retained_reattached();
        } else {
            self.limiter.metrics().record_xudp_admitted_fresh();
        }
        if let Some(replaced) = replaced {
            // No other path can leave an entry with this id, but never leak a
            // task or socket if the invariant is broken.
            replaced.session.stop();
            if let Some(task) = replaced.reply_task {
                task.abort();
            }
        }

        if parsed.option.has_data()
            && !parsed.payload.is_empty()
            && let Err(error) = self.dispatch_datagram(&session_handle, parsed.payload, resolved)
        {
            tracing::debug!(
                session_id = id,
                %error,
                "XUDP first datagram send failed"
            );
            if reattached {
                self.limiter.metrics().record_xudp_retained_discarded();
            }
            return self.close_if_same(&session_handle).await;
        }

        Ok(())
    }

    /// Handles `Keep`: append a datagram to an existing session.
    async fn handle_keep(&self, parsed: &Frame<'_>) -> Result<(), MuxError> {
        let id = parsed.session_id;
        let Some(session) = self.session(id) else {
            // Stock replies with a clean End for an unknown session.
            return self.enqueue_end(id, false);
        };
        if !parsed.option.has_data() || parsed.payload.is_empty() {
            return Ok(());
        }

        let destination = match parsed.destination.as_ref() {
            Some(location) => {
                match resolve_destination(
                    location,
                    Some(session.family),
                    self.config.io_timeout.min(RESOLVE_TIMEOUT),
                )
                .await
                {
                    Ok(address) => {
                        session.set_destination(address);
                        address
                    }
                    Err(error) => {
                        // A per-datagram destination that cannot be used by
                        // this socket family is dropped, like a bad UDP route.
                        tracing::debug!(
                            session_id = id,
                            %error,
                            "XUDP Keep destination rejected; dropping the datagram"
                        );
                        return Ok(());
                    }
                }
            }
            // Xray clients omit the address on later frames. Fall back to the
            // last destination this session used.
            None => session.destination(),
        };

        if let Err(error) = self.dispatch_datagram(&session, parsed.payload, destination) {
            tracing::debug!(session_id = id, %error, "XUDP relay send failed");
            if session.is_closed() {
                Ok(())
            } else {
                self.close_if_same(&session).await
            }
        } else {
            Ok(())
        }
    }

    /// Handles `End`: close a session. Unknown ids are ignored, like stock.
    async fn handle_end(&self, id: u16) -> Result<(), MuxError> {
        self.limiter.metrics().record_xudp_end();
        let taken = { lock_table(&self.table).take(id) };
        if let Some(active) = taken {
            self.close_active(active, CloseReason::ClientEnd).await
        } else {
            Ok(())
        }
    }

    /// Takes a retained socket for `global_id`, mux-local first, then global.
    ///
    /// Production parking is global, so the local table normally misses; the
    /// local check preserves entries held by a mux-local table. The two
    /// locks are taken sequentially, never nested: the table lock is
    /// released before the pool lock is acquired. An expired entry is
    /// dropped (releasing its slot) and counted either way.
    fn take_retained(&self, global_id: [u8; GLOBAL_ID_LEN]) -> Option<ExpiringSession> {
        let local = {
            let mut table = lock_table(&self.table);
            table.take_expiring(global_id, Instant::now())
        };
        match local {
            Some(RetainedLookup::Live(entry)) => return Some(entry),
            Some(RetainedLookup::Expired) => {
                self.limiter.metrics().record_xudp_retained_expired(1);
            }
            None => {}
        }
        match self.limiter.take_global_retained(global_id, Instant::now()) {
            Some(RetainedLookup::Live(entry)) => Some(entry),
            Some(RetainedLookup::Expired) => {
                self.limiter.metrics().record_xudp_retained_expired(1);
                None
            }
            None => None,
        }
    }

    /// Looks up an active session without holding the table lock.
    fn session(&self, id: u16) -> Option<Arc<Session>> {
        lock_table(&self.table)
            .active(id)
            .map(|entry| Arc::clone(&entry.session))
    }

    /// Returns `true` while any active session exists.
    ///
    /// Retained (`expiring`) sockets deliberately do not count: a GlobalID
    /// kept for reattachment must not keep an otherwise empty mux alive.
    fn has_active_sessions(&self) -> bool {
        lock_table(&self.table).active_len() > 0
    }

    /// Returns `true` while the periodic sweep has work: an active session
    /// that can idle-expire, or a retained socket that can expire. An empty
    /// mux (neither) disarms the sweep timer entirely.
    fn needs_sweep(&self) -> bool {
        let table = lock_table(&self.table);
        table.active_len() > 0 || table.retained_len() > 0
    }

    /// Returns the duplicate-ID classification for a `New`.
    fn duplicate_status(&self, id: u16, global_id: Option<[u8; GLOBAL_ID_LEN]>) -> DuplicateStatus {
        match lock_table(&self.table).active(id) {
            None => DuplicateStatus::None,
            Some(entry) if entry.session.global_id == global_id => DuplicateStatus::SameGlobalId,
            Some(_) => DuplicateStatus::DifferentGlobalId,
        }
    }

    /// Reserves a slot for a new active session.
    ///
    /// Retained GlobalID sockets are evicted first; they are optional state and
    /// must never prevent a live session from being accepted.
    fn reserve_session_slot(&self) -> bool {
        let mut table = lock_table(&self.table);
        // Do not let one mux stream consume every global session. The cap
        // leaves at least half of the global slots for other streams; retained
        // sockets are still evicted before a live flow is rejected.
        let active_limit = self
            .limiter
            .stream_active_limit()
            .min(self.config.max_sessions);
        if table.active_len() >= active_limit {
            return false;
        }
        if table.total() < self.config.max_sessions {
            return true;
        }
        let evicted = table.evict_oldest_expiring();
        if evicted {
            self.limiter.metrics().record_xudp_retained_evicted();
        }
        evicted
    }

    /// Closes a session and sends `End`.
    ///
    /// Close marks the session closed, fences the reply-enqueue gate, waits at
    /// most [`CLOSE_JOIN_TIMEOUT`] for the reply task, and aborts on timeout.
    /// A socket is retained only when the old reader stopped, so no data can
    /// follow the End and no second reader can share a retained socket.
    async fn close_active(
        &self,
        active: ActiveSession,
        reason: CloseReason,
    ) -> Result<(), MuxError> {
        let ActiveSession {
            session,
            reply_task,
        } = active;
        // The caller took this entry from the table. Only that owner can
        // report its close; the closed flag stops the reply task.
        session.mark_closed();
        session.stop();
        // Fence any reply enqueue that was already in flight, then wait only
        // briefly for the reply task. If it does not stop, abort and do not
        // retain the socket; a retained socket must never have two readers.
        {
            let _gate = session.enqueue_guard();
        }
        let mut reply_stopped = true;
        if let Some(mut task) = reply_task
            && timeout(CLOSE_JOIN_TIMEOUT, &mut task).await.is_err()
        {
            task.abort();
            reply_stopped = false;
        }

        // The reply task may have observed a socket error just before this
        // close claimed the session; report it as an error even when the
        // close itself was clean.
        let error = reason.is_error() || session.failed();
        match (error, reason) {
            (true, _) | (false, CloseReason::RelayError) => {
                self.limiter.metrics().record_xudp_closed_error();
            }
            (false, CloseReason::Idle) => self.limiter.metrics().record_xudp_closed_idle(),
            (false, CloseReason::Replaced) => self.limiter.metrics().record_xudp_closed_replaced(),
            (false, CloseReason::ClientEnd) => {
                self.limiter.metrics().record_xudp_closed_end();
            }
        }
        if reason == CloseReason::Idle {
            // A sweep can expire many sessions at once. Waiting for each idle
            // End would block the mux read loop when the peer is not reading.
            // Idle End is best-effort: the client learns the flow is gone on
            // its next Keep, while a full queue already signals pressure.
            self.try_send_end(session.id, error);
        } else {
            self.enqueue_end(session.id, error)?;
        }

        // The permit moves with the socket. A clean close with a GlobalID and
        // a stopped reply task shares the session's slot with the retained
        // entry; a session that is not retained keeps its slot until the last
        // `Arc<Session>` (which owns the socket) is dropped. A queued datagram
        // can therefore never keep a socket alive after its permit was
        // released, and an entry eviction cannot release a permit whose socket
        // is still owned by queued work.
        if reason.retains_socket()
            && reply_stopped
            && !session.failed()
            && !self.config.close_expiry.is_zero()
            && drain_retained_socket(&session.socket)
            && let Some(global_id) = session.global_id
        {
            let now = Instant::now();
            let retained = ExpiringSession {
                socket: Arc::clone(&session.socket),
                family: session.family,
                // A pathological Duration must not panic on overflow; an
                // immediately expired entry only loses optional retention.
                expires_at: now.checked_add(self.config.close_expiry).unwrap_or(now),
                permit: session.slot(),
            };
            // Park process-wide, not in this mux's table, so a later mux
            // stream can reattach the socket. No table lock is held here:
            // the pool lock is a leaf and is taken on its own. The limiter
            // counts insertion and replacement; if it refuses the entry
            // (zero expiry or an all-zero identifier, which the parser
            // already excludes), dropping `retained` releases the slot
            // with the session instead.
            if !self
                .limiter
                .park_global_retained(global_id, retained, self.config.close_expiry)
            {
                tracing::debug!(
                    session_id = session.id,
                    "XUDP retained socket was not parked"
                );
            }
        }

        Ok(())
    }

    /// Closes a session because its relay failed.
    async fn close_with_error(&self, id: u16) -> Result<(), MuxError> {
        let taken = { lock_table(&self.table).take(id) };
        if let Some(active) = taken {
            self.close_active(active, CloseReason::RelayError).await
        } else {
            self.enqueue_end(id, true)
        }
    }

    /// Closes the session only when it still owns its id.
    ///
    /// A queued datagram can fail after the client ended that session and
    /// reused the 16-bit id. Reporting the failure by id alone would close, and
    /// queue an error `End` for, an unrelated newer session; identity is the
    /// `Arc<Session>` instance, so the guard is `take_if_same`.
    ///
    /// A failure reported after the session was retained must reach the
    /// retained entry: its socket is the same kernel socket, so the entry is
    /// released with it instead of keeping a dead socket and its global permit
    /// for a later reattach.
    async fn close_if_same(&self, session: &Arc<Session>) -> Result<(), MuxError> {
        let taken = { lock_table(&self.table).take_if_same(session.id, session) };
        match taken {
            Some(active) => self.close_active(active, CloseReason::RelayError).await,
            None => {
                // The locks are taken sequentially, never nested: the table
                // lock is released before the pool lock is acquired.
                let mut retired = false;
                if let Some(global_id) = session.global_id {
                    retired = {
                        let mut table = lock_table(&self.table);
                        table.remove_expiring_if_same(global_id, &session.socket)
                    };
                    if !retired {
                        retired = self
                            .limiter
                            .remove_global_retained_if_same(global_id, &session.socket);
                    }
                }
                if retired {
                    self.limiter.metrics().record_xudp_retained_discarded();
                }
                Ok(())
            }
        }
    }

    /// Queues one `End` frame without waiting for writer capacity.
    ///
    /// A slow client must not turn a close burst into a read-loop stall. End
    /// is control information for one flow; dropping it under queue pressure
    /// is preferable to blocking unrelated DNS and QUIC sessions on the same
    /// mux.
    fn enqueue_end(&self, id: u16, error: bool) -> Result<(), MuxError> {
        let frame = encode_end_frame(id, error);
        if frame.is_empty() {
            self.limiter.metrics().record_xudp_end_dropped();
            return Err(MuxError::Encode);
        }
        let Some(slot) = SlotGuard::try_acquire(&self.queued, self.config.max_queued_replies)
        else {
            self.limiter.metrics().record_xudp_end_dropped();
            tracing::debug!(
                session_id = id,
                "XUDP End frame dropped because the control reserve is exhausted"
            );
            return Ok(());
        };
        match self
            .outbound
            .try_send(QueuedFrame::new(frame, None, Some(slot)))
        {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.limiter.metrics().record_xudp_end_dropped();
                tracing::debug!(
                    session_id = id,
                    "XUDP End frame dropped because the write queue is full"
                );
                Ok(())
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.limiter.metrics().record_xudp_end_dropped();
                Err(MuxError::WriterClosed)
            }
        }
    }

    /// Queues one `End` if capacity is immediately available.
    ///
    /// Used by idle sweeps so one slow reader cannot multiply close-path work
    /// by the number of expired sessions.
    fn try_send_end(&self, id: u16, error: bool) {
        let _ = self.enqueue_end(id, error);
    }

    /// Queues a rejection `End` unless a live session already owns the id.
    ///
    /// A frame can be rejected while an older attachment for the same stream
    /// id is still live (a replacement `New`, a frame queued behind a full
    /// resolver, or a queued `Keep`). An `End` there would tell the peer to
    /// close an id that stays open, so the rejected datagram is dropped
    /// instead; the live session's own close path owns its `End`.
    fn try_send_reject_end(&self, id: u16, error: bool) {
        if self.session(id).is_some() {
            tracing::debug!(
                session_id = id,
                error,
                "XUDP rejection End suppressed because the session is still live"
            );
            return;
        }
        self.try_send_end(id, error);
    }

    /// Expires idle sessions and retained sockets.
    ///
    /// This runs once per sweep interval, not on the per-packet path.
    #[cold]
    async fn sweep(&self) -> Result<(), MuxError> {
        let now = Instant::now();
        let (idle, local_expired) = {
            let mut table = lock_table(&self.table);
            let idle = table.take_idle(now, self.config.session_idle_timeout);
            let retained = table.expire_retained(now);
            (idle, retained)
        };
        if local_expired > 0 {
            self.limiter
                .metrics()
                .record_xudp_retained_expired(local_expired);
        }
        // The table lock was released above, so the pool lock can be taken
        // on its own. The sweep only drops already-expired parked sockets;
        // it starts no background work, and an idle mux still closes on
        // its own deadline while parked sockets remain in the pool.
        let global_expired = self.limiter.expire_global_retained(now);
        let expired = local_expired.saturating_add(global_expired);
        if expired > 0 {
            tracing::trace!(count = expired, "XUDP retained sockets expired");
        }

        let mut idle = idle.into_iter();
        while let Some(active) = idle.next() {
            tracing::debug!(session_id = active.session.id, "XUDP session expired");
            if let Err(error) = self.close_active(active, CloseReason::Idle).await {
                // The table no longer owns these sessions, so an early return
                // would detach their reply tasks and leak the sockets and
                // global permits. Stop and abort every remaining task before
                // propagating the first close error.
                tracing::debug!(
                    %error,
                    "XUDP idle-session close failed; stopping remaining sessions"
                );
                abort_sessions(idle);
                return Err(error);
            }
        }
        Ok(())
    }
}

/// Duplicate session-id classification for `New`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DuplicateStatus {
    /// No active session has this id.
    None,
    /// The active session has the same GlobalID and is replaced.
    SameGlobalId,
    /// The id is in use by a different GlobalID and must not be overwritten.
    DifferentGlobalId,
}

/// Drains a closed GlobalID socket before it is retained.
///
/// A retained socket has no reader for up to `close_expiry`; datagrams still
/// queued would otherwise consume the kernel receive buffer and be delivered
/// to a future session as stale replies. Return `false` when the socket still
/// has more than the bounded drain budget, in which case retaining it is not
/// worth the stale state.
fn drain_retained_socket(socket: &UdpSocket) -> bool {
    const DRAIN_BUDGET: usize = 64;
    let mut buffer = [0u8; 2048];
    for _ in 0..DRAIN_BUDGET {
        match socket.try_recv_from(&mut buffer) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return true,
            Err(_) => return false,
        }
    }
    matches!(
        socket.try_recv_from(&mut buffer),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock
    )
}

/// Stops reply tasks that were removed from the table but not closed.
///
/// This is only reached after a sweep close fails. Keeping it out of the hot
/// sweep path also keeps the normal expiry loop compact.
#[cold]
#[inline(never)]
fn abort_sessions(remaining: impl Iterator<Item = ActiveSession>) {
    for remaining in remaining {
        remaining.session.stop();
        if let Some(task) = remaining.reply_task {
            task.abort();
        }
    }
}

/// Locks the session table, recovering from a poisoned mutex.
fn lock_table(table: &Mutex<SessionTable>) -> MutexGuard<'_, SessionTable> {
    lock(table)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod send_failure_fallback_tests {
    use super::*;
    use std::net::Ipv4Addr;

    async fn test_session(id: u16, destination: SocketAddr) -> Arc<Session> {
        Arc::new(Session::new(
            id,
            None,
            Arc::new(
                UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                    .await
                    .expect("bind session socket"),
            ),
            SocketFamily::V4,
            destination,
            None,
        ))
    }

    #[tokio::test]
    async fn fatal_send_failure_fallback_delivers_after_space_or_times_out_bounded() {
        // An oversized payload fails `try_send_to` immediately with a fatal
        // (non-transient) error, so `send_loop` must report the session on
        // the failure channel.
        let destination = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
        let filler = test_session(1, destination).await;
        let fatal = test_session(42, destination).await;
        let fatal_again = test_session(43, destination).await;
        let (failures_tx, mut failures_rx) = mpsc::channel(16);
        for _ in 0..16 {
            failures_tx
                .try_send(Arc::clone(&filler))
                .expect("fill the failure channel");
        }
        let metrics = Arc::new(Metrics::default());
        let (send_tx, send_rx) = mpsc::channel(16);
        let refill_tx = failures_tx.clone();
        let task = tokio::spawn(send_loop(send_rx, Arc::clone(&metrics), failures_tx));
        let oversized = vec![0xabu8; 70_000];
        send_tx
            .send(OutboundDatagram {
                session: Arc::clone(&fatal),
                destination,
                payload: oversized.clone(),
            })
            .await
            .expect("queue the fatal datagram");
        // Let `send_loop` hit the full channel and park in the bounded
        // fallback, then free one slot well inside the 100 ms bound.
        sleep(Duration::from_millis(20)).await;
        let freed = timeout(Duration::from_secs(2), failures_rx.recv())
            .await
            .expect("failure channel must not stall")
            .expect("failure receiver stays open");
        assert_eq!(freed.id, filler.id);
        // The fatal session lands behind the remaining fillers (FIFO).
        let mut delivered = false;
        while let Ok(Some(session)) = timeout(Duration::from_secs(2), failures_rx.recv()).await {
            if session.id == fatal.id {
                delivered = true;
                break;
            }
        }
        assert!(
            delivered,
            "fatal session must be delivered once space opens"
        );

        // Refill the channel and never drain it: the fallback must expire
        // after its bound instead of parking `send_loop` forever.
        for _ in 0..16 {
            refill_tx
                .try_send(Arc::clone(&filler))
                .expect("refill the failure channel");
        }
        send_tx
            .send(OutboundDatagram {
                session: Arc::clone(&fatal_again),
                destination,
                payload: oversized,
            })
            .await
            .expect("queue the second fatal datagram");
        sleep(Duration::from_millis(300)).await;
        let mut drained = 0_u32;
        while let Ok(session) = failures_rx.try_recv() {
            assert_ne!(session.id, fatal_again.id, "timed-out failure must drop");
            drained += 1;
        }
        assert_eq!(drained, 16, "only the filler failures remain queued");
        assert!(!task.is_finished(), "send loop must survive the timeout");
        // A healthy datagram after the dropped fatal still sends, and only
        // the two fatal datagrams counted as dropped.
        send_tx
            .send(OutboundDatagram {
                session: Arc::clone(&filler),
                destination,
                payload: vec![1],
            })
            .await
            .expect("queue a healthy datagram");
        sleep(Duration::from_millis(20)).await;
        assert_eq!(metrics.snapshot().xudp_send_dropped, 2);
        drop(send_tx);
        timeout(Duration::from_secs(2), task)
            .await
            .expect("send loop must finish once its input closes")
            .expect("send loop task must not panic");
    }
}

#[cfg(test)]
mod write_frame_tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    #[derive(Clone, Copy)]
    enum WriteStep {
        Accept(usize),
        Zero,
        Pending,
    }

    #[derive(Clone, Copy)]
    enum FlushStep {
        Ready,
        Pending,
    }

    /// Scripted sink: each poll consumes one step, defaulting to accepting
    /// the whole buffer / flushing ready once the script runs out. Pending
    /// steps wake the waker so the timed fallback can re-poll at once.
    #[derive(Default)]
    struct ScriptedWriter {
        write_steps: VecDeque<WriteStep>,
        flush_steps: VecDeque<FlushStep>,
        written: Vec<u8>,
        flush_polls: usize,
    }

    impl AsyncWrite for ScriptedWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            match self
                .write_steps
                .pop_front()
                .unwrap_or(WriteStep::Accept(usize::MAX))
            {
                WriteStep::Accept(limit) => {
                    let n = limit.min(buf.len());
                    self.written.extend_from_slice(&buf[..n]);
                    Poll::Ready(Ok(n))
                }
                WriteStep::Zero => Poll::Ready(Ok(0)),
                WriteStep::Pending => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            }
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flush_polls += 1;
            match self.flush_steps.pop_front().unwrap_or(FlushStep::Ready) {
                FlushStep::Ready => Poll::Ready(Ok(())),
                FlushStep::Pending => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            }
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn write_frame_completes_partial_write_via_write_all() {
        let mut writer = ScriptedWriter {
            write_steps: [WriteStep::Accept(2), WriteStep::Accept(usize::MAX)]
                .into_iter()
                .collect(),
            flush_steps: [FlushStep::Ready].into_iter().collect(),
            ..Default::default()
        };
        write_frame(&mut writer, b"hello", Duration::from_secs(1))
            .await
            .expect("partial write completes through write_all");
        assert_eq!(writer.written, b"hello");
        assert_eq!(writer.flush_polls, 1);
    }

    #[tokio::test]
    async fn write_frame_reports_write_zero_without_flushing() {
        let mut writer = ScriptedWriter {
            write_steps: [WriteStep::Zero].into_iter().collect(),
            ..Default::default()
        };
        let error = write_frame(&mut writer, b"hello", Duration::from_secs(1))
            .await
            .expect_err("a zero write must fail the frame");
        assert_eq!(error.kind(), io::ErrorKind::WriteZero);
        assert!(writer.written.is_empty());
        assert_eq!(writer.flush_polls, 0, "WriteZero returns before the flush");
    }

    #[tokio::test]
    async fn write_frame_awaits_pending_flush() {
        let mut writer = ScriptedWriter {
            write_steps: [WriteStep::Accept(usize::MAX)].into_iter().collect(),
            flush_steps: [FlushStep::Pending, FlushStep::Ready].into_iter().collect(),
            ..Default::default()
        };
        write_frame(&mut writer, b"hello", Duration::from_secs(1))
            .await
            .expect("a pending flush falls back to the timed flush");
        assert_eq!(writer.written, b"hello");
        assert_eq!(writer.flush_polls, 2, "poll-once Pending, then timed flush");
    }

    #[tokio::test]
    async fn write_frame_falls_back_to_write_all_after_pending_write() {
        let mut writer = ScriptedWriter {
            write_steps: [WriteStep::Pending, WriteStep::Accept(usize::MAX)]
                .into_iter()
                .collect(),
            ..Default::default()
        };
        write_frame(&mut writer, b"hello", Duration::from_secs(1))
            .await
            .expect("a pending write falls back to write_all");
        assert_eq!(writer.written, b"hello");
    }
}
