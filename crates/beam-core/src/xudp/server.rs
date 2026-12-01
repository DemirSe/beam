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
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::time::{Instant, MissedTickBehavior, interval, sleep, timeout};

/// Warns once per process that a UDP socket buffer could not be enlarged.
///
/// The buffer is tuning, not correctness, so the socket is still used. Warning
/// on every XUDP session would flood the log when the kernel caps the request,
/// so later failures drop to debug.
static UDP_RECV_BUFFER_WARNED: AtomicBool = AtomicBool::new(false);

use super::session::{
    ActiveSession, DEFAULT_STREAM_REPLY_BUDGET, ExpiringSession, QueuedFrame, ReplyQueueBudget,
    ResolveError, RetainedLookup, Session, SessionTable, SlotGuard, SocketFamily, XudpConfig,
    XudpConfigError, XudpSessionLimiter, encode_end_frame, resolve_destination,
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
const SEND_WAIT: Duration = Duration::from_millis(100);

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

/// Bound on the per-mux resolved-destination cache.
const MAX_RESOLUTION_CACHE: usize = 256;

/// How long a resolved domain can be reused by one mux stream.
const RESOLUTION_CACHE_TTL: Duration = Duration::from_secs(300);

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

    /// Approximate retained cost of this queued frame.
    ///
    /// The payload budget alone lets an authenticated peer queue many
    /// zero-payload domain frames without charging their metadata, address,
    /// and allocation overhead. Charge a floor for every frame as well.
    fn budget_len(&self) -> usize {
        let domain_len = match &self.destination {
            Some(location) => match &location.address {
                Address::Domain(domain) => domain.len(),
                Address::Ipv4(_) | Address::Ipv6(_) => 0,
            },
            None => 0,
        };
        self.payload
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
    fn new(frame: OwnedFrame, limiter: &XudpSessionLimiter) -> Option<Self> {
        let budget = limiter.try_reserve_resolution(frame.budget_len())?;
        Some(Self {
            frame,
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

/// Cache and in-flight key: domain, port, and requested address family.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct LookupKey {
    domain: String,
    port: u16,
    family: Option<SocketFamily>,
}

/// Borrowed view used to query `HashMap<LookupKey, _>` without allocating a
/// `String` on every XUDP DNS cache lookup.
trait LookupKeyView {
    fn key_parts(&self) -> (&str, u16, Option<SocketFamily>);
}

impl LookupKeyView for LookupKey {
    fn key_parts(&self) -> (&str, u16, Option<SocketFamily>) {
        (self.domain.as_str(), self.port, self.family)
    }
}

struct BorrowedLookupKey<'a> {
    domain: &'a str,
    port: u16,
    family: Option<SocketFamily>,
}

impl LookupKeyView for BorrowedLookupKey<'_> {
    fn key_parts(&self) -> (&str, u16, Option<SocketFamily>) {
        (self.domain, self.port, self.family)
    }
}

impl<'a> std::borrow::Borrow<dyn LookupKeyView + 'a> for LookupKey {
    fn borrow(&self) -> &(dyn LookupKeyView + 'a) {
        self
    }
}

impl PartialEq for dyn LookupKeyView + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.key_parts() == other.key_parts()
    }
}

impl Eq for dyn LookupKeyView + '_ {}

impl std::hash::Hash for dyn LookupKeyView + '_ {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.key_parts().hash(state);
    }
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
    cache: HashMap<LookupKey, (SocketAddr, Instant)>,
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
            cache: HashMap::new(),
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

    /// Keys the cache by the whole lookup semantics, not only by domain and
    /// port. A family-constrained lookup and an unconstrained one are
    /// different requests: the unconstrained lookup prefers IPv4, so a hit on
    /// an entry stored for one caller must not answer the other.
    fn cache_key(destination: &NetLocation, family: Option<SocketFamily>) -> Option<LookupKey> {
        match &destination.address {
            Address::Domain(domain) => Some(LookupKey {
                domain: domain.clone(),
                port: destination.port,
                family,
            }),
            Address::Ipv4(_) | Address::Ipv6(_) => None,
        }
    }

    fn borrowed_key(
        destination: &NetLocation,
        family: Option<SocketFamily>,
    ) -> Option<BorrowedLookupKey<'_>> {
        match &destination.address {
            Address::Domain(domain) => Some(BorrowedLookupKey {
                domain: domain.as_str(),
                port: destination.port,
                family,
            }),
            Address::Ipv4(_) | Address::Ipv6(_) => None,
        }
    }

    fn cache_get(
        &mut self,
        destination: &NetLocation,
        family: Option<SocketFamily>,
    ) -> Option<SocketAddr> {
        let key = Self::borrowed_key(destination, family)?;
        let key_ref: &dyn LookupKeyView = &key;
        let (address, inserted) = self.cache.get(key_ref)?;
        if inserted.elapsed() > RESOLUTION_CACHE_TTL {
            self.cache.remove(key_ref);
            return None;
        }
        if family.is_some_and(|family| !family.matches(*address)) {
            return None;
        }
        Some(*address)
    }

    fn cache_insert(
        &mut self,
        destination: &NetLocation,
        address: SocketAddr,
        family: Option<SocketFamily>,
    ) {
        let Some(key) = Self::cache_key(destination, family) else {
            return;
        };
        if self.cache.len() >= MAX_RESOLUTION_CACHE {
            self.cache.clear();
        }
        self.cache.insert(key, (address, Instant::now()));
    }

    fn has_pending(&self, id: u16) -> bool {
        self.pending.contains_key(&id)
    }

    fn push_frame(&mut self, id: u16, frame: OwnedFrame) -> Result<(), PendingRejectReason> {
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
        let Some(key) = Self::cache_key(&destination, family) else {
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
    let key = ResolutionState::cache_key(&result.destination, result.family);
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
    // Cache the result before the waiters, even when all of them are
    // superseded: the answer is still valid, and dropping it would make the
    // replacement attachment start the same lookup again.
    if let Ok(address) = result.result {
        resolutions.cache_insert(&result.destination, address, result.family);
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
            if let Some(cached) = resolutions.cache_get(location, family) {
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
/// teardown drains the table first, so it finds nothing to do.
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
/// reply task is stopped before it returns. A 24-hour read-inactivity backstop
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
        if let Some(mut task) = entry.reply_task {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if timeout(remaining, &mut task).await.is_err() {
                task.abort();
            }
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
async fn write_frame<W>(writer: &mut W, frame: &[u8], io_timeout: Duration) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    timeout(io_timeout, async {
        writer.write_all(frame).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "XUDP stream write timed out"))?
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
    let mut chunk = vec![0u8; READ_CHUNK_LEN];
    let mut empty_since = Some(Instant::now());
    let mut resolutions = ResolutionState::new(state.limiter.clone());
    let mut sweep = interval(state.config.sweep_interval());
    sweep.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // The first interval tick is immediate; use the first real sweep later.
    sweep.tick().await;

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
                        if let Err(reason) =
                            resolutions.push_frame(id, OwnedFrame::from_borrowed(&parsed))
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
                        consumed += used;
                        debug_assert!(consumed <= buffer.len());
                        continue;
                    }

                    if let Some((destination, family)) = state.domain_resolution(&parsed) {
                        if let Some(cached) = resolutions.cache_get(destination, family) {
                            // Dispatch directly using the borrowed payload slice
                            // and resolved SocketAddr without cloning domain or
                            // payload into an owned frame.
                            let mut resolved = parsed;
                            resolved.destination = Some(socket_addr_to_location(cached));
                            batch_session_activity |= state
                                .handle_frame_with_session_transition(&resolved)
                                .await?;
                        } else {
                            let Some(frame) = PendingFrame::new(
                                OwnedFrame::from_borrowed(&parsed),
                                &state.limiter,
                            ) else {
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
            _ = sweep.tick() => {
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
            _ = &mut read_deadline => {
                return Err(MuxError::Timeout {
                    stage: "mux stream read",
                });
            }
            received = reader.read(&mut chunk) => {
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
                    Ok(count) => {
                        // Only bytes from the peer extend the window; timer,
                        // resolution, and failure branches must not.
                        read_deadline
                            .as_mut()
                            .reset(Instant::now() + STREAM_IDLE_TIMEOUT);
                        if buffer.len().saturating_add(count) > MAX_BUFFERED_LEN {
                            return Err(MuxError::FrameTooLarge {
                                buffered: buffer.len() + count,
                            });
                        }
                        buffer.extend_from_slice(&chunk[..count]);
                    }
                }
            }
        }
    }
}

/// Send failures that affect one datagram, not the session.
///
/// A full socket buffer, the bounded send deadline, and a signal interruption
/// are transient: the next datagram can still succeed, so they drop the
/// datagram instead of tearing down the session. This matches the legacy UDP
/// classifier; `Interrupted` must never be fatal.
fn is_transient_send_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

/// Sends one UDP datagram without waiting on the shared mux read loop.
fn try_send_now(socket: &UdpSocket, payload: &[u8], destination: SocketAddr) -> io::Result<bool> {
    match socket.try_send_to(payload, destination) {
        Ok(_) => Ok(true),
        // Retry a transient failure once through the bounded send queue rather
        // than failing the session.
        Err(error) if is_transient_send_error(&error) => Ok(false),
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
            Err(error) => !is_transient_send_error(error),
        };
        if result.is_err() {
            metrics.record_xudp_send_dropped();
        }
        if fatal {
            let _ = failures.send(Arc::clone(&datagram.session)).await;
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
            && frame.destination.is_some()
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
        let datagram = OutboundDatagram {
            session: Arc::clone(session),
            destination,
            payload: payload.to_vec(),
        };
        match self.send_tx.try_send(datagram) {
            Ok(()) => {
                session.touch();
                Ok(())
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.limiter.metrics().record_xudp_send_dropped();
                Ok(())
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "XUDP send queue closed",
            )),
        }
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
            return self.send_end(id, true).await;
        }

        // A clean close with a nonzero GlobalID retains its socket. Reattach
        // only while the retention deadline has not passed; `take_expiring`
        // removes the entry either way and drops an expired entry (and its
        // permit) before the slot is requested again. The deadline is sampled
        // inside the lock so a descheduled caller cannot reattach an entry
        // whose deadline passed while it waited.
        let retained = match global_id.and_then(|global_id| {
            let mut table = lock_table(&self.table);
            table.take_expiring(global_id, Instant::now())
        }) {
            Some(RetainedLookup::Live(entry)) => Some(entry),
            Some(RetainedLookup::Expired) => {
                self.limiter.metrics().record_xudp_retained_expired(1);
                None
            }
            None => None,
        };
        let reattached = matches!(&retained, Some(entry) if entry.family == family);
        let (socket, fresh_permit, retained_slot) = match retained {
            Some(retained) if retained.family == family => {
                (retained.socket, None, Some(retained.permit))
            }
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
                    return self.send_end(id, true).await;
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
                    return self.send_end(id, true).await;
                };
                let socket = match timeout(
                    self.config.io_timeout,
                    UdpSocket::bind(family.bind_address()),
                )
                .await
                {
                    Ok(Ok(socket)) => {
                        if let Err(error) = beam_sys::set_udp_recv_buffer(
                            socket.as_raw_fd(),
                            self.config.udp_recv_buffer,
                        ) {
                            if UDP_RECV_BUFFER_WARNED.swap(true, Ordering::Relaxed) {
                                tracing::debug!(
                                    session_id = id,
                                    %error,
                                    "could not enlarge the XUDP socket receive buffer"
                                );
                            } else {
                                tracing::warn!(
                                    session_id = id,
                                    %error,
                                    "could not enlarge the XUDP socket receive buffer; UDP burst tolerance is degraded"
                                );
                            }
                        }
                        Arc::new(socket)
                    }
                    Ok(Err(error)) => {
                        self.limiter.metrics().record_xudp_new_failed();
                        tracing::debug!(
                            session_id = id,
                            %error,
                            "XUDP session socket bind failed"
                        );
                        return self.send_end(id, true).await;
                    }
                    Err(_) => {
                        self.limiter.metrics().record_xudp_new_failed();
                        tracing::debug!(session_id = id, "XUDP session socket bind timed out");
                        return self.send_end(id, true).await;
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
            return self.send_end(id, false).await;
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
            self.send_end(session.id, error).await?;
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
            let replaced = lock_table(&self.table).insert_expiring(global_id, retained);
            self.limiter.metrics().record_xudp_retained_inserted();
            if replaced.is_some() {
                self.limiter.metrics().record_xudp_retained_replaced();
            }
            drop(replaced);
        }

        Ok(())
    }

    /// Closes a session because its relay failed.
    async fn close_with_error(&self, id: u16) -> Result<(), MuxError> {
        let taken = { lock_table(&self.table).take(id) };
        if let Some(active) = taken {
            self.close_active(active, CloseReason::RelayError).await
        } else {
            self.send_end(id, true).await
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
                let retired = session.global_id.is_some_and(|global_id| {
                    lock_table(&self.table).remove_expiring_if_same(global_id, &session.socket)
                });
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
    async fn send_end(&self, id: u16, error: bool) -> Result<(), MuxError> {
        self.enqueue_end(id, error)
    }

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
        let idle = {
            let mut table = lock_table(&self.table);
            let idle = table.take_idle(now, self.config.session_idle_timeout);
            let retained = table.expire_retained(now);
            if retained > 0 {
                self.limiter
                    .metrics()
                    .record_xudp_retained_expired(retained);
                tracing::trace!(count = retained, "XUDP retained sockets expired");
            }
            idle
        };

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
    match table.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

#[cfg(test)]
mod tests;
