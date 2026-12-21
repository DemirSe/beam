//! Client-side `beam-resume-v1` lane (Phase C, master plan Section C).
//!
//! [`ResumableTcpStream`] is the application-facing stream: a
//! single-owner driver task exchanges bounded resume frames with the
//! server over the outer REALITY TLS transport, retaining
//! sent-but-unacknowledged client-to-server bytes in a 32 KiB
//! [`ReplayRing`](crate::resume::ReplayRing). On a `path_epoch` bump or
//! an unexpected outer-transport error the driver suspends, dials a
//! fresh REALITY connection, sends `RESUME_REQ` with the next epoch,
//! and replays only the unacknowledged tail. A rejected resume or an
//! expired reconnect window surfaces as an `io::Error`, never a clean
//! EOF, so the TUN relay aborts the local flow with RST instead of
//! presenting truncation as FIN.
//!
//! [`connect_tcp_resumable_or_vision`] is the transparent entry point:
//! `OPEN_DENIED` or a protocol reject before `OPEN_OK` (a stock
//! Xray/sing-box server, or a beam server without resume enabled)
//! falls back once to the normal Vision dial with the buffered
//! initial payload. Only `OPEN_DENIED(Disabled)` and protocol
//! rejects negatively cache the endpoint; `SessionsFull` and
//! transient failures fall back without caching. The driver
//! installs no periodic timer while active; the only timers are
//! one-shot per-write handshake bounds and the reconnect
//! backoff/grace deadline while suspended. Dropping the stream
//! aborts the driver, whose drop aborts the transport reader, so
//! neither task nor socket leaks.
//!
//! Phase D two-phase promotion: on `PROMOTE_PREP` the driver pauses
//! accepting new application writes, flushes accepted bytes plus a
//! final `ACK`, and waits (bounded by the 5 s promotion deadline)
//! for `PROMOTE_COMMIT`, draining bytes held beyond the window
//! after every `ACK` that frees space. A drop or timeout before
//! `PROMOTE_ACK` is written aborts cleanly back to the resumable lane
//! (the replay ring, offsets, and held bytes survive, so
//! `RESUME_REQ` recovers with zero loss). After the commit arrives
//! the driver collects the read half the framed reader task returns,
//! reunites the transport halves, and validates the plaintext
//! handoff before sending `PROMOTE_ACK` (the server idles in its
//! commit wait, so that order is race-free); only then does it
//! switch the inner TLS stream to raw handoff, free the ring and
//! token, fire the optional `on_promoted` hook, and forward raw
//! bytes bidirectionally with half-close preserved and every write
//! bounded. Any failure after `PROMOTE_ACK` is written is terminal:
//! the server has freed the session by then, so no resume is tried.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::VlessClientStream;
use super::{
    BeamClientConfig, BeamTcpStream, ClientError, RealityPool,
    connect_tcp_vision_pooled_with_initial, dial_reality_tls_at, open_vless_on_tls_with_initial_at,
};
use crate::address::NetLocation;
use crate::resume::{
    DEFAULT_ORPHAN_GRACE, FrameReader, MAX_PAYLOAD_LEN, RESUME_VERSION, ReplayRing, ResumeFrame,
    ResumeIoError, encode_frame_to_vec, read_frame, write_frame,
};
use crate::tls::TLS_RECORD_HEADER_LEN;
use crate::tls::stream::{RawTlsHandoff, TlsStream};
use crate::vless::{Addons, Command};

/// Byte offset after which client-to-server `DATA` frames align to inner
/// TLS record boundaries (matching the server's default 64 KiB bulk
/// promotion threshold). Short interactive uploads keep unsplit frames,
/// while sustained TLS 1.3 uploads (16,406 B records > 16,384 B frame
/// cap) land cleanly on `c2s_boundary.at_boundary()` so Phase D
/// promotion can fire instead of stalling for ~128 MiB.
const C2S_ALIGN_AFTER_BYTES: u64 = 64 * 1024;

/// Tracks whether the client-to-server inner byte stream sits on a TLS
/// record boundary, mirroring the server's `InnerRecordBoundary`. Any
/// non-TLS byte pattern marks the stream invalid forever, so plaintext
/// and SSH flows are never split.
#[derive(Clone, Copy, Debug)]
struct InnerRecordBoundary {
    header: [u8; TLS_RECORD_HEADER_LEN],
    header_have: usize,
    body_remaining: usize,
    valid: bool,
}

impl Default for InnerRecordBoundary {
    fn default() -> Self {
        Self {
            header: [0u8; TLS_RECORD_HEADER_LEN],
            header_have: 0,
            body_remaining: 0,
            valid: true,
        }
    }
}

impl InnerRecordBoundary {
    const MAX_BODY: usize = 16_640;

    fn feed(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() && self.valid {
            if self.body_remaining == 0 {
                let take = (TLS_RECORD_HEADER_LEN - self.header_have).min(bytes.len());
                self.header[self.header_have..self.header_have + take]
                    .copy_from_slice(&bytes[..take]);
                self.header_have += take;
                bytes = &bytes[take..];
                if self.header_have == TLS_RECORD_HEADER_LEN {
                    let len = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
                    let plausible = matches!(self.header[0], 20..=23)
                        && self.header[1] == 0x03
                        && len <= Self::MAX_BODY;
                    if !plausible {
                        self.valid = false;
                        return;
                    }
                    if len == 0 {
                        self.header_have = 0;
                    } else {
                        self.body_remaining = len;
                    }
                }
            } else {
                let take = self.body_remaining.min(bytes.len());
                self.body_remaining -= take;
                bytes = &bytes[take..];
                if self.body_remaining == 0 {
                    self.header_have = 0;
                }
            }
        }
    }

    #[cfg(test)]
    const fn at_boundary(&self) -> bool {
        self.valid && self.header_have == 0
    }

    const fn bytes_to_boundary(&self) -> Option<usize> {
        if !self.valid || self.header_have == 0 {
            return None;
        }
        if self.header_have < TLS_RECORD_HEADER_LEN {
            Some(TLS_RECORD_HEADER_LEN - self.header_have)
        } else if self.body_remaining > 0 {
            Some(self.body_remaining)
        } else {
            None
        }
    }
}

/// Window requested from the server in every `OPEN` (32 KiB).
pub const REQUESTED_WINDOW: u32 = 32_768;
/// How long an endpoint stays negatively cached after a protocol
/// reject or `OPEN_DENIED(Disabled)`, so stock servers skip the
/// resume attempt. `OPEN_DENIED(SessionsFull)` and transient
/// timeouts/resets never enter the cache.
pub const DEFAULT_NEGATIVE_TTL: Duration = Duration::from_secs(300);
/// `OPEN_DENIED` reason: resume is disabled on the server.
pub const OPEN_DENIED_DISABLED: u8 = 1;
/// `OPEN_DENIED` reason: the resumable-session budget is exhausted.
pub const OPEN_DENIED_SESSIONS_FULL: u8 = 2;

const CMD_CHANNEL_CAP: usize = 8;
const DATA_CHANNEL_CAP: usize = 8;
const FRAME_CHANNEL_CAP: usize = 4;
/// Driver-side cap on application bytes accepted but not yet pushed
/// into the ring. Beyond this the command channel itself backpressures.
const MAX_PENDING_BYTES: usize = 48 * 1024;
const BACKOFF_INITIAL: Duration = Duration::from_millis(150);
const BACKOFF_MAX: Duration = Duration::from_secs(2);
const MAX_CACHED_ENDPOINTS: usize = 16;
/// Raw forwarding chunk after promotion (matches the frame payload bound).
const RAW_CHUNK: usize = 16 * 1024;
/// Total client promotion deadline after `PROMOTE_PREP`: covers the
/// server's 2 s drain plus 2 s commit phases plus margin, so the
/// client never gives up before the server has had its full window.
pub const PROMOTE_TIMEOUT: Duration = Duration::from_secs(5);

fn resume_io(kind: io::ErrorKind, message: &'static str) -> io::Error {
    io::Error::new(kind, message)
}

fn terminal_error() -> io::Error {
    resume_io(
        io::ErrorKind::ConnectionReset,
        "resumable session could not be resumed",
    )
}

/// Maps a dial [`ClientError`] to an I/O error for the reconnect loop.
/// Never `UnexpectedEof`: the TUN relay treats that kind as a clean
/// FIN, and a failed resume must abort with RST instead.
fn client_error_to_io(error: ClientError) -> io::Error {
    match error {
        ClientError::Timeout { .. } => resume_io(io::ErrorKind::TimedOut, "resume dial timed out"),
        ClientError::Io { source, .. } => {
            if source.kind() == io::ErrorKind::UnexpectedEof {
                resume_io(
                    io::ErrorKind::ConnectionReset,
                    "resume dial ended unexpectedly",
                )
            } else {
                source
            }
        }
        ClientError::Reality(_) | ClientError::Tls(_) | ClientError::Vless(_) => {
            resume_io(io::ErrorKind::InvalidData, "resume dial rejected")
        }
    }
}

/// Per-endpoint negative cache for servers that reject `beam-resume-v1`.
///
/// Bounded to [`MAX_CACHED_ENDPOINTS`] entries; expired entries are
/// pruned on access and the earliest expiry is evicted when full, so
/// the cache can never grow without bound. No timers: expiry is only
/// evaluated when a dial consults the cache.
#[derive(Debug, Default)]
pub struct ResumeCapabilityCache {
    entries: Mutex<HashMap<SocketAddr, Instant>>,
}

impl ResumeCapabilityCache {
    /// Creates an empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<SocketAddr, Instant>> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// `true` when `endpoint` rejected resume recently enough that a
    /// fresh attempt should go straight to Vision.
    pub fn is_unsupported(&self, endpoint: SocketAddr, now: Instant) -> bool {
        let mut entries = self.lock();
        match entries.get(&endpoint) {
            Some(&expiry) if expiry > now => true,
            Some(_) => {
                entries.remove(&endpoint);
                false
            }
            None => false,
        }
    }

    /// Records `endpoint` as not supporting resume until `now + ttl`.
    pub fn mark_unsupported(&self, endpoint: SocketAddr, ttl: Duration, now: Instant) {
        let expiry = now.checked_add(ttl).unwrap_or(now);
        let mut entries = self.lock();
        if !entries.contains_key(&endpoint) && entries.len() >= MAX_CACHED_ENDPOINTS {
            entries.retain(|_, exp| *exp > now);
            if entries.len() >= MAX_CACHED_ENDPOINTS
                && let Some((&oldest, _)) = entries.iter().min_by_key(|(_, exp)| *exp)
            {
                entries.remove(&oldest);
            }
        }
        entries.insert(endpoint, expiry);
    }

    /// Forgets any negative entry for `endpoint` (resume succeeded).
    pub fn mark_supported(&self, endpoint: SocketAddr) {
        self.lock().remove(&endpoint);
    }

    /// Number of cached endpoints (including not-yet-pruned expiries).
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// `true` when no endpoint is cached.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

static CAPABILITY_CACHE: LazyLock<ResumeCapabilityCache> =
    LazyLock::new(ResumeCapabilityCache::new);

/// Response classification for the frame read right after `OPEN`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum OpenResponse {
    OpenOk {
        session_id: [u8; 16],
        token: [u8; 32],
        epoch: u32,
        granted_window: u32,
    },
    Denied {
        reason: u8,
    },
    /// EOF, invalid frame, unexpected frame, or a zero window: the
    /// peer is not speaking `beam-resume-v1` (stock server).
    Reject,
    /// The transport itself failed (reset/read error) before any
    /// frame arrived: transient, says nothing about support.
    Transient,
}

/// What the dial entry point does with an [`OpenResponse`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenAction {
    UseResumable,
    FallbackVision,
}

/// Only an explicit `OPEN_DENIED(Disabled)` or a pre-`OPEN_OK`
/// protocol reject[^] poisons the negative cache.
/// `OPEN_DENIED(SessionsFull)` is transient capacity pressure and a
/// transport [`OpenResponse::Transient`] failure says nothing about
/// support, so neither is cached.
///
/// [^]: A stock server proves itself by rejecting the
/// `beam-resume-v1` flow at the VLESS check or by answering garbage,
/// a clean EOF, or an unexpected/zero-window frame instead of
/// `OPEN_OK`.
fn fallback_should_cache_negative(response: &OpenResponse) -> bool {
    match response {
        OpenResponse::Denied { reason } => *reason == OPEN_DENIED_DISABLED,
        OpenResponse::Reject => true,
        OpenResponse::OpenOk { .. } | OpenResponse::Transient => false,
    }
}

fn open_action(response: &OpenResponse) -> OpenAction {
    match response {
        OpenResponse::OpenOk { granted_window, .. } if *granted_window > 0 => {
            OpenAction::UseResumable
        }
        _ => OpenAction::FallbackVision,
    }
}

/// Reads one frame from a fresh VLESS stream (the response header is
/// stripped by [`VlessClientStream`]) and classifies it. The caller
/// owns the deadline via `timeout_at`.
async fn read_open_response<S>(transport: &mut S) -> OpenResponse
where
    S: AsyncRead + Unpin,
{
    match read_frame(transport).await {
        Ok(Some(ResumeFrame::OpenOk {
            session_id,
            token,
            epoch,
            granted_window,
        })) if epoch == 0 && granted_window > 0 => OpenResponse::OpenOk {
            session_id,
            token,
            epoch,
            granted_window,
        },
        Ok(Some(ResumeFrame::OpenDenied { reason })) => OpenResponse::Denied { reason },
        Ok(Some(_)) => OpenResponse::Reject,
        Ok(None) => OpenResponse::Reject,
        Err(ResumeIoError::Io(_)) => OpenResponse::Transient,
        Err(_) => OpenResponse::Reject,
    }
}

/// Driver tunables. Defaults mirror the server-side registry:
/// 60 s orphan grace, 150 ms -> 2 s exponential backoff, and the
/// client handshake timeout bounding each resume attempt.
#[derive(Debug, Clone, Copy)]
struct ResumeDriverConfig {
    orphan_grace: Duration,
    handshake_timeout: Duration,
    backoff_initial: Duration,
    backoff_max: Duration,
    promote_timeout: Duration,
}

impl Default for ResumeDriverConfig {
    fn default() -> Self {
        Self {
            orphan_grace: DEFAULT_ORPHAN_GRACE,
            handshake_timeout: Duration::from_secs(10),
            backoff_initial: BACKOFF_INITIAL,
            backoff_max: BACKOFF_MAX,
            promote_timeout: PROMOTE_TIMEOUT,
        }
    }
}

enum AppCommand {
    Write(Vec<u8>),
    Shutdown,
}

enum AppData {
    Data(Vec<u8>),
    Eof,
    Error(io::ErrorKind, &'static str),
}

enum ReadState {
    Open,
    Buffered(Vec<u8>, usize),
    Eof,
    Failed(io::ErrorKind, &'static str),
}

/// Application-facing resumable stream. The single-owner driver task
/// owns the outer transport and all session state; this half only
/// bridges bounded channels. Dropping the stream aborts the driver.
pub struct ResumableTcpStream {
    cmd_tx: mpsc::Sender<AppCommand>,
    data_rx: mpsc::Receiver<AppData>,
    read_state: ReadState,
    pending_write: Option<Vec<u8>>,
    shutdown_pending: bool,
    write_closed: bool,
    write_waker: Arc<Mutex<Option<Waker>>>,
    driver: Option<tokio::task::AbortHandle>,
}

impl std::fmt::Debug for ResumableTcpStream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ResumableTcpStream")
            .field("write_closed", &self.write_closed)
            .finish_non_exhaustive()
    }
}

impl ResumableTcpStream {
    /// Sends the pending write/shutdown command, parking on the
    /// shared waker slot when the bounded channel is full. The slot
    /// is registered before the send attempt so a driver receive
    /// (which wakes the slot) can never be missed.
    fn poll_send_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Ok(mut slot) = self.write_waker.lock() {
            *slot = Some(cx.waker().clone());
        }
        if let Some(item) = self.pending_write.take() {
            return match self.cmd_tx.try_send(AppCommand::Write(item)) {
                Ok(()) => Poll::Ready(Ok(())),
                Err(mpsc::error::TrySendError::Full(AppCommand::Write(bytes))) => {
                    self.pending_write = Some(bytes);
                    Poll::Pending
                }
                Err(mpsc::error::TrySendError::Full(AppCommand::Shutdown)) => Poll::Pending,
                Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(terminal_error())),
            };
        }
        if self.shutdown_pending {
            return match self.cmd_tx.try_send(AppCommand::Shutdown) {
                Ok(()) => {
                    self.shutdown_pending = false;
                    self.write_closed = true;
                    Poll::Ready(Ok(()))
                }
                Err(mpsc::error::TrySendError::Full(_)) => Poll::Pending,
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.shutdown_pending = false;
                    self.write_closed = true;
                    Poll::Ready(Ok(()))
                }
            };
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for ResumableTcpStream {
    fn drop(&mut self) {
        if let Some(handle) = self.driver.take() {
            handle.abort();
        }
    }
}

impl AsyncRead for ResumableTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            match &mut self.read_state {
                ReadState::Buffered(bytes, offset) => {
                    let avail = bytes.len().saturating_sub(*offset);
                    if avail == 0 {
                        self.read_state = ReadState::Open;
                        continue;
                    }
                    let n = avail.min(buf.remaining());
                    buf.put_slice(&bytes[*offset..*offset + n]);
                    *offset += n;
                    if *offset >= bytes.len() {
                        self.read_state = ReadState::Open;
                    }
                    return Poll::Ready(Ok(()));
                }
                ReadState::Eof => return Poll::Ready(Ok(())),
                ReadState::Failed(kind, message) => {
                    return Poll::Ready(Err(resume_io(*kind, message)));
                }
                ReadState::Open => {}
            }
            match self.data_rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    // The driver exited without an explicit EOF: that
                    // is a failure, never a clean end of stream.
                    self.read_state = ReadState::Failed(
                        io::ErrorKind::ConnectionReset,
                        "resumable driver exited",
                    );
                    return Poll::Ready(Err(terminal_error()));
                }
                Poll::Ready(Some(AppData::Eof)) => {
                    self.read_state = ReadState::Eof;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(AppData::Error(kind, message))) => {
                    self.read_state = ReadState::Failed(kind, message);
                    return Poll::Ready(Err(resume_io(kind, message)));
                }
                Poll::Ready(Some(AppData::Data(bytes))) => {
                    self.read_state = ReadState::Buffered(bytes, 0);
                }
            }
        }
    }
}

impl AsyncWrite for ResumableTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_closed {
            return Poll::Ready(Err(resume_io(
                io::ErrorKind::BrokenPipe,
                "resumable stream write half shut down",
            )));
        }
        if buf.is_empty() && self.pending_write.is_none() {
            return Poll::Ready(Ok(0));
        }
        // Flush a previously parked chunk first: its bytes precede
        // anything in `buf` on a retry, so they must land first.
        if let Some(len) = self.pending_write.as_ref().map(Vec::len) {
            return match self.poll_send_pending(cx) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(len)),
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                Poll::Pending => Poll::Pending,
            };
        }
        if self.shutdown_pending {
            return match self.poll_send_pending(cx) {
                Poll::Ready(Ok(())) => Poll::Ready(Err(resume_io(
                    io::ErrorKind::BrokenPipe,
                    "resumable stream write half shut down",
                ))),
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                Poll::Pending => Poll::Pending,
            };
        }
        let n = buf.len().min(MAX_PAYLOAD_LEN);
        self.pending_write = Some(buf[..n].to_vec());
        match self.poll_send_pending(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_send_pending(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_closed {
            return Poll::Ready(Ok(()));
        }
        if self.pending_write.is_some() {
            // Flush the parked chunk first; the shutdown future polls
            // again once it lands, then sets the shutdown flag below.
            return match self.poll_send_pending(cx) {
                Poll::Ready(Ok(())) => Poll::Pending,
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                Poll::Pending => Poll::Pending,
            };
        }
        self.shutdown_pending = true;
        self.poll_send_pending(cx)
    }
}

/// Why the driver stopped an active/reconnect phase.
enum Stop {
    Suspend,
    Exit,
    Terminal(io::ErrorKind, &'static str),
}

enum ActiveOutcome<S> {
    Suspended,
    Exit,
    Terminal(io::ErrorKind, &'static str),
    /// Promotion committed: the reunited, raw-switched transport.
    Promoted(S),
}

impl<S> From<Stop> for ActiveOutcome<S> {
    fn from(stop: Stop) -> Self {
        match stop {
            Stop::Suspend => ActiveOutcome::Suspended,
            Stop::Exit => ActiveOutcome::Exit,
            Stop::Terminal(kind, message) => ActiveOutcome::Terminal(kind, message),
        }
    }
}

enum ReconnectOutcome {
    Resumed,
    AppGone,
}

enum ResumeHandshake {
    Ok,
    Retry,
    Reject,
}

/// Session state handed to the driver at spawn.
struct DriverSeed {
    session_id: [u8; 16],
    token: [u8; 32],
    epoch: u32,
    granted_window: u32,
    ring: ReplayRing,
    client_recv_offset: u64,
    c2s_boundary: InnerRecordBoundary,
    queued: Vec<u8>,
    /// Fired once after a successful promotion to raw forwarding, so
    /// the caller can clear its resumable marking for this flow.
    on_promoted: Option<Arc<dyn Fn() + Send + Sync>>,
}

/// Single-owner driver: owns the outer transport, the replay ring,
/// and every session offset. The application halves only exchange
/// bounded channel messages with it.
struct ResumeDriver<S, F, Fut>
where
    F: Fn() -> Fut,
    Fut: Future<Output = io::Result<S>>,
{
    session_id: [u8; 16],
    token: Zeroizing<[u8; 32]>,
    epoch: u32,
    client_recv_offset: u64,
    ring: ReplayRing,
    c2s_boundary: InnerRecordBoundary,
    granted_window: u64,
    factory: F,
    _fut: PhantomData<Fut>,
    cfg: ResumeDriverConfig,
    cmd_rx: mpsc::Receiver<AppCommand>,
    data_tx: mpsc::Sender<AppData>,
    write_waker: Arc<Mutex<Option<Waker>>>,
    path_rx: Option<watch::Receiver<u64>>,
    initial_transport: Option<S>,
    write_half: Option<WriteHalf<S>>,
    frame_rx: Option<mpsc::Receiver<ResumeFrame>>,
    /// Join handle (not just an abort handle): after forwarding
    /// `PROMOTE_COMMIT` the reader task exits and returns its read
    /// half so the driver can reunite the transport for raw handoff.
    reader_handle: Option<tokio::task::JoinHandle<Option<ReadHalf<S>>>>,
    on_promoted: Option<Arc<dyn Fn() + Send + Sync>>,
    pending: Vec<u8>,
    pending_off: usize,
    /// Received application chunks not yet handed to `data_tx`.
    /// Owned by the driver (never cleared on suspend), so `handle_frame`
    /// can ACK them without awaiting a possibly saturated app channel.
    pending_app_data: VecDeque<AppData>,
    pending_app_bytes: usize,
    app_write_closed: bool,
    fin_sent: bool,
    peer_fin: bool,
    /// `AppData::Eof` queued exactly once after the peer `FIN`.
    eof_sent: bool,
    /// The transport reader ended; no more frames can arrive on it.
    frame_rx_closed: bool,
}

// Aborting the driver task drops this future without running
// `suspendify`, so the reader task must be aborted here too.
// Dropping a bare `JoinHandle` would detach and leak it (and the
// read half of the socket) forever.
impl<S, F, Fut> Drop for ResumeDriver<S, F, Fut>
where
    F: Fn() -> Fut,
    Fut: Future<Output = io::Result<S>>,
{
    fn drop(&mut self) {
        if let Some(handle) = self.reader_handle.take() {
            handle.abort();
        }
    }
}

impl<S, F, Fut> ResumeDriver<S, F, Fut>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static + RawTlsHandoff,
    F: Fn() -> Fut,
    Fut: Future<Output = io::Result<S>> + Send,
{
    fn wake_writer(&self) {
        if let Ok(mut slot) = self.write_waker.lock()
            && let Some(waker) = slot.take()
        {
            waker.wake();
        }
    }

    fn install_transport(&mut self, transport: S) {
        let (read_half, write_half) = tokio::io::split(transport);
        let (frame_tx, frame_rx) = mpsc::channel(FRAME_CHANNEL_CAP);
        let handle = tokio::spawn(async move {
            let mut read_half = read_half;
            loop {
                match read_frame(&mut read_half).await {
                    Ok(Some(frame)) => {
                        let is_commit = matches!(frame, ResumeFrame::PromoteCommit);
                        if frame_tx.send(frame).await.is_err() {
                            return None;
                        }
                        if is_commit {
                            return Some(read_half);
                        }
                    }
                    _ => return None,
                }
            }
        });
        self.write_half = Some(write_half);
        self.frame_rx = Some(frame_rx);
        self.reader_handle = Some(handle);
        self.frame_rx_closed = false;
    }

    fn suspendify(&mut self) {
        if let Some(handle) = self.reader_handle.take() {
            handle.abort();
        }
        self.write_half.take();
        self.frame_rx.take();
        // A FIN written to the dead transport may never have arrived;
        // resend it after a successful resume.
        self.fin_sent = false;
    }

    /// Every outer write (DATA/ACK/FIN/replay) is bounded by the
    /// handshake timeout. A timeout cancels the write mid-frame, so
    /// the transport is wedged/desynchronized: suspend it (dropping
    /// both halves) and renegotiate instead of blocking forever.
    async fn write_transport_frame_until(
        &mut self,
        frame: &ResumeFrame,
        deadline: Option<Instant>,
    ) -> Result<(), Stop> {
        let wait = match deadline {
            Some(dl) => self
                .cfg
                .handshake_timeout
                .min(dl.saturating_duration_since(Instant::now())),
            None => self.cfg.handshake_timeout,
        };
        match self.write_half.as_mut() {
            Some(half) => match tokio::time::timeout(wait, write_frame(half, frame)).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(_)) | Err(_) => Err(Stop::Suspend),
            },
            None => Err(Stop::Suspend),
        }
    }

    async fn write_transport_frame(&mut self, frame: &ResumeFrame) -> Result<(), Stop> {
        self.write_transport_frame_until(frame, None).await
    }

    fn app_pending_cap(&self) -> usize {
        usize::try_from(self.granted_window)
            .unwrap_or(usize::MAX)
            .max(1)
    }

    fn queue_app_data(&mut self, payload: Vec<u8>) {
        self.pending_app_bytes = self.pending_app_bytes.saturating_add(payload.len());
        self.pending_app_data.push_back(AppData::Data(payload));
    }

    /// Queues the read-EOF behind any buffered data exactly once.
    /// The write half stays alive until the app itself shuts down.
    fn queue_eof_once(&mut self) {
        if !self.eof_sent {
            self.eof_sent = true;
            self.pending_app_data.push_back(AppData::Eof);
        }
    }

    fn pending_len(&self) -> usize {
        self.pending.len().saturating_sub(self.pending_off)
    }

    fn on_app_command(&mut self, cmd: Option<AppCommand>) -> Result<(), Stop> {
        match cmd {
            Some(AppCommand::Write(bytes)) => {
                self.pending.extend_from_slice(&bytes);
                self.wake_writer();
                Ok(())
            }
            Some(AppCommand::Shutdown) => {
                self.app_write_closed = true;
                self.wake_writer();
                Ok(())
            }
            None => Err(Stop::Exit),
        }
    }

    /// Drains any buffered app data (plus EOF behind it) and returns
    /// `Stop::Exit` once mutual `FIN` has already completed.
    async fn drain_app_data_for_exit(
        &mut self,
        deadline: Instant,
        path_rx: &mut Option<watch::Receiver<u64>>,
    ) -> Result<S, Stop> {
        self.queue_eof_once();
        let data_tx = self.data_tx.clone();
        while let Some(item) = self.pending_app_data.pop_front() {
            if let AppData::Data(bytes) = &item {
                self.pending_app_bytes = self.pending_app_bytes.saturating_sub(bytes.len());
            }
            tokio::select! {
                biased;
                path_res = async {
                    match path_rx.as_mut() {
                        Some(rx) => Some(rx.changed().await),
                        None => None,
                    }
                }, if path_rx.is_some() => {
                    match path_res {
                        Some(Ok(())) => return Err(Stop::Exit),
                        Some(Err(_)) => *path_rx = None,
                        None => {}
                    }
                }
                () = tokio::time::sleep_until(deadline) => return Err(Stop::Exit),
                flush = data_tx.reserve() => match flush {
                    Ok(permit) => permit.send(item),
                    Err(_) => return Err(Stop::Exit),
                },
            }
        }
        Err(Stop::Exit)
    }

    /// Pushes queued application bytes into the ring (bounded by the
    /// granted window) and writes them as `DATA` frames.
    async fn drain_pending_until(&mut self, deadline: Option<Instant>) -> Result<(), Stop> {
        while self.pending_off < self.pending.len() {
            let sendable = self
                .granted_window
                .saturating_sub(u64::try_from(self.ring.len()).unwrap_or(u64::MAX));
            if sendable == 0 {
                break;
            }
            let remaining = self.pending.len() - self.pending_off;
            let mut n = (sendable as usize)
                .min(MAX_PAYLOAD_LEN)
                .min(remaining)
                .max(1)
                .min(remaining);
            if self.ring.end_offset() >= C2S_ALIGN_AFTER_BYTES
                && let Some(rem) = self.c2s_boundary.bytes_to_boundary()
                && rem < n
            {
                n = rem;
            }
            let chunk = self.pending[self.pending_off..self.pending_off + n].to_vec();
            self.ring
                .push(&chunk)
                .map_err(|_| Stop::Terminal(io::ErrorKind::ConnectionReset, "resume ring error"))?;
            self.c2s_boundary.feed(&chunk);
            self.pending_off += n;
            if self.pending_off >= self.pending.len() {
                self.pending.clear();
                self.pending_off = 0;
            }
            self.write_transport_frame_until(&ResumeFrame::Data { payload: chunk }, deadline)
                .await?;
        }
        Ok(())
    }

    async fn drain_pending(&mut self) -> Result<(), Stop> {
        self.drain_pending_until(None).await
    }

    async fn handle_frame(&mut self, frame: ResumeFrame) -> Result<(), Stop> {
        match frame {
            ResumeFrame::Data { payload } => {
                let len = u64::try_from(payload.len()).map_err(|_| {
                    Stop::Terminal(io::ErrorKind::ConnectionReset, "resume offset overflow")
                })?;
                self.client_recv_offset =
                    self.client_recv_offset
                        .checked_add(len)
                        .ok_or(Stop::Terminal(
                            io::ErrorKind::ConnectionReset,
                            "resume offset overflow",
                        ))?;
                // Never await the app channel here: a saturated app
                // reader must not block ACKs or FIN handling. The
                // chunk is now driver-owned (it survives a suspend
                // and is presented-then-discarded correctly via
                // `client_recv_offset`), so ACK it immediately and
                // flush it to `data_tx` from the `select!` arm.
                self.queue_app_data(payload);
                self.write_transport_frame(&ResumeFrame::Ack {
                    cumulative_accepted_offset: self.client_recv_offset,
                })
                .await
            }
            ResumeFrame::Ack {
                cumulative_accepted_offset,
            } => {
                if cumulative_accepted_offset < self.ring.base_offset() {
                    // Duplicate/stale cumulative ACK: idempotent.
                    return Ok(());
                }
                self.ring
                    .ack(cumulative_accepted_offset)
                    .map_err(|_| Stop::Suspend)?;
                Ok(())
            }
            ResumeFrame::Fin { final_offset } => {
                if final_offset != self.client_recv_offset {
                    return Err(Stop::Terminal(
                        io::ErrorKind::ConnectionReset,
                        "resume FIN offset mismatch",
                    ));
                }
                self.peer_fin = true;
                // Deliver read-EOF now (behind buffered data) while
                // the write half remains usable until `fin_sent`.
                self.queue_eof_once();
                Ok(())
            }
            // Any other frame mid-session means the outer stream is
            // desynchronized: suspend and renegotiate via resume.
            _ => Err(Stop::Suspend),
        }
    }

    /// Phase D two-phase promotion after `PROMOTE_PREP`.
    ///
    /// Pauses new application writes (no `cmd_rx` arm while waiting),
    /// flushes accepted bytes and a final `ACK`, then waits bounded
    /// for `PROMOTE_COMMIT`. Any drop, timeout, path change, or
    /// unexpected frame before `PROMOTE_ACK` is written aborts with
    /// `Stop::Suspend`: the ring, offsets, and held bytes are
    /// untouched, so the run loop resumes via `RESUME_REQ` with zero
    /// loss. After every `ACK` that frees window space the driver
    /// drains `pending` bytes held beyond the window into the ring,
    /// and `PROMOTE_ACK` is sent only once `pending` is empty and the
    /// ring is fully ACKed; a commit that arrives early keeps the
    /// bounded wait running instead of acking promotion with bytes
    /// still unacknowledged. The read half the reader task returns
    /// after forwarding the commit is collected, the halves are
    /// reunited, and the plaintext handoff is validated before
    /// `PROMOTE_ACK` is sent (the server idles in its commit wait,
    /// so this is race-free and pre-ack failures suspend safely).
    /// Any failure after `PROMOTE_ACK` is written returns
    /// `Stop::Terminal`: the server freed the session on reading the
    /// ack, so resuming it could only be rejected. On success the
    /// transport switches to raw handoff, the ring and token are
    /// freed, and `on_promoted` fires.
    async fn promote(
        &mut self,
        frame_rx: &mut Option<mpsc::Receiver<ResumeFrame>>,
        path_rx: &mut Option<watch::Receiver<u64>>,
    ) -> Result<S, Stop> {
        self.drain_pending().await?;
        self.write_transport_frame(&ResumeFrame::Ack {
            cumulative_accepted_offset: self.client_recv_offset,
        })
        .await?;
        let deadline = Instant::now() + self.cfg.promote_timeout;
        const MAX_POST_COMMIT_ACK_DELAY: Duration = Duration::from_millis(1_700);
        let mut commit_received_at: Option<Instant> = None;
        loop {
            if self.fin_sent && self.peer_fin {
                return self.drain_app_data_for_exit(deadline, path_rx).await;
            }
            if commit_received_at.is_some() {
                break;
            }
            let has_pending_app = !self.pending_app_data.is_empty();
            // Do not gate frame reads on `pending_app_bytes` during
            // promotion: ACKs and PROMOTE_COMMIT must never be starved
            // by a saturated app reader. Incoming DATA frames still
            // enforce the cap below (suspending losslessly before
            // advancing `client_recv_offset` or ACKing).
            let can_recv_frame = frame_rx.is_some() && !self.frame_rx_closed;
            let data_tx = self.data_tx.clone();
            tokio::select! {
                biased;
                path_res = async {
                    match path_rx.as_mut() {
                        Some(rx) => Some(rx.changed().await),
                        None => None,
                    }
                }, if path_rx.is_some() => {
                    match path_res {
                        Some(Ok(())) => return Err(Stop::Suspend),
                        Some(Err(_)) => *path_rx = None,
                        None => {}
                    }
                }
                () = tokio::time::sleep_until(deadline) => return Err(Stop::Suspend),
                flush = data_tx.reserve(), if has_pending_app => {
                    match flush {
                        Ok(permit) => {
                            if let Some(item) = self.pending_app_data.pop_front() {
                                if let AppData::Data(bytes) = &item {
                                    self.pending_app_bytes =
                                        self.pending_app_bytes.saturating_sub(bytes.len());
                                }
                                permit.send(item);
                            }
                        }
                        Err(_) => return Err(Stop::Exit),
                    }
                }
                frame = async {
                    match frame_rx.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                }, if can_recv_frame => {
                    match frame {
                        Some(ResumeFrame::PromoteCommit) => {
                            commit_received_at.get_or_insert_with(Instant::now);
                            self.drain_pending().await?;
                        }
                        Some(ResumeFrame::Ack { cumulative_accepted_offset }) => {
                            if cumulative_accepted_offset >= self.ring.base_offset()
                                && self.ring.ack(cumulative_accepted_offset).is_err()
                            {
                                return Err(Stop::Suspend);
                            }
                            // The ACK freed window space: push bytes
                            // held in `pending` beyond the window into
                            // the ring at once. Without this they would
                            // be stranded and lost when the ring is
                            // freed on promotion.
                            self.drain_pending().await?;
                        }
                        Some(ResumeFrame::Data { payload }) => {
                            if self.pending_app_bytes >= self.app_pending_cap() {
                                return Err(Stop::Suspend);
                            }
                            let len =
                                u64::try_from(payload.len()).map_err(|_| Stop::Suspend)?;
                            self.client_recv_offset = self
                                .client_recv_offset
                                .checked_add(len)
                                .ok_or(Stop::Suspend)?;
                            self.queue_app_data(payload);
                            self.write_transport_frame(&ResumeFrame::Ack {
                                cumulative_accepted_offset: self.client_recv_offset,
                            })
                            .await?;
                        }
                        Some(ResumeFrame::Fin { final_offset }) => {
                            if final_offset != self.client_recv_offset {
                                return Err(Stop::Terminal(
                                    io::ErrorKind::ConnectionReset,
                                    "resume FIN offset mismatch",
                                ));
                            }
                            self.peer_fin = true;
                            self.queue_eof_once();
                            if self.fin_sent {
                                return self.drain_app_data_for_exit(deadline, path_rx).await;
                            }
                        }
                        Some(ResumeFrame::PromotePrep) => {}
                        Some(_) => return Err(Stop::Suspend),
                        None => {
                            self.frame_rx_closed = true;
                            return Err(Stop::Suspend);
                        }
                    }
                }
            }
        }
        // Guard against the server's 2 s Phase-2 `PROMOTE_COMMIT_TIMEOUT`:
        // if draining took too long after `PromoteCommit` arrived, the server
        // may already have aborted back to framed mode. Suspending pre-ack is
        // lossless, whereas sending a late `PROMOTE_ACK` would close the flow.
        let Some(commit_at) = commit_received_at else {
            return Err(Stop::Suspend);
        };
        let post_commit_deadline = (commit_at + MAX_POST_COMMIT_ACK_DELAY).min(deadline);
        // Collect the reader half BEFORE sending `PROMOTE_ACK`: the reader
        // exited right after forwarding `PROMOTE_COMMIT`. Clone the abort
        // handle first so a timeout can never detach and leak the task.
        let Some(reader) = self.reader_handle.take() else {
            return Err(Stop::Suspend);
        };
        let reader_abort = reader.abort_handle();
        let mut read_half = match tokio::time::timeout_at(post_commit_deadline, reader).await {
            Ok(Ok(Some(half))) => half,
            _ => {
                reader_abort.abort();
                return Err(Stop::Suspend);
            }
        };
        // If any frame arrived after `PROMOTE_COMMIT` in the channel, abort
        // pre-ack to `Suspend` instead of dropping it.
        if frame_rx.as_mut().is_some_and(|rx| rx.try_recv().is_ok()) {
            return Err(Stop::Suspend);
        }
        // The server's Phase 2 keeps receiving in-flight `DATA` frames and
        // sends their `ACK`s *after* `PROMOTE_COMMIT`. Because the reader task
        // stopped on `PROMOTE_COMMIT`, read those post-commit `ACK`s directly
        // here via a cancellation-safe `FrameReader` while draining `pending`
        // and `ring` until nothing remains unacknowledged.
        if self.pending_off < self.pending.len() || !self.ring.is_empty() {
            let mut frame_reader = FrameReader::new(read_half);
            while self.pending_off < self.pending.len() || !self.ring.is_empty() {
                if self.fin_sent && self.peer_fin {
                    return self
                        .drain_app_data_for_exit(post_commit_deadline, path_rx)
                        .await;
                }
                let has_pending_app = !self.pending_app_data.is_empty();
                let data_tx = self.data_tx.clone();
                tokio::select! {
                    biased;
                    path_res = async {
                        match path_rx.as_mut() {
                            Some(rx) => Some(rx.changed().await),
                            None => None,
                        }
                    }, if path_rx.is_some() => {
                        match path_res {
                            Some(Ok(())) => return Err(Stop::Suspend),
                            Some(Err(_)) => *path_rx = None,
                            None => {}
                        }
                    }
                    () = tokio::time::sleep_until(post_commit_deadline) => {
                        return Err(Stop::Suspend);
                    }
                    flush = data_tx.reserve(), if has_pending_app => {
                        match flush {
                            Ok(permit) => {
                                if let Some(item) = self.pending_app_data.pop_front() {
                                    if let AppData::Data(bytes) = &item {
                                        self.pending_app_bytes =
                                            self.pending_app_bytes.saturating_sub(bytes.len());
                                    }
                                    permit.send(item);
                                }
                            }
                            Err(_) => return Err(Stop::Exit),
                        }
                    }
                    frame = std::future::poll_fn(|cx| frame_reader.poll_next_frame(cx)) => {
                        match frame {
                            Ok(Some(ResumeFrame::Ack { cumulative_accepted_offset })) => {
                                if cumulative_accepted_offset >= self.ring.base_offset()
                                    && self.ring.ack(cumulative_accepted_offset).is_err()
                                {
                                    return Err(Stop::Suspend);
                                }
                                self.drain_pending_until(Some(post_commit_deadline)).await?;
                            }
                            Ok(Some(ResumeFrame::Data { payload })) => {
                                if self.pending_app_bytes >= self.app_pending_cap() {
                                    return Err(Stop::Suspend);
                                }
                                let len =
                                    u64::try_from(payload.len()).map_err(|_| Stop::Suspend)?;
                                self.client_recv_offset = self
                                    .client_recv_offset
                                    .checked_add(len)
                                    .ok_or(Stop::Suspend)?;
                                self.queue_app_data(payload);
                                self.write_transport_frame_until(
                                    &ResumeFrame::Ack {
                                        cumulative_accepted_offset: self.client_recv_offset,
                                    },
                                    Some(post_commit_deadline),
                                )
                                .await?;
                            }
                            Ok(Some(ResumeFrame::Fin { final_offset })) => {
                                if final_offset != self.client_recv_offset {
                                    return Err(Stop::Terminal(
                                        io::ErrorKind::ConnectionReset,
                                        "resume FIN offset mismatch",
                                    ));
                                }
                                self.peer_fin = true;
                                self.queue_eof_once();
                                if self.fin_sent {
                                    return self
                                        .drain_app_data_for_exit(post_commit_deadline, path_rx)
                                        .await;
                                }
                            }
                            Ok(Some(_)) | Ok(None) | Err(_) => return Err(Stop::Suspend),
                        }
                    }
                }
            }
            read_half = frame_reader.into_inner();
        }
        if self.fin_sent && self.peer_fin {
            return self
                .drain_app_data_for_exit(post_commit_deadline, path_rx)
                .await;
        }
        // Send `PROMOTE_ACK` only with nothing stranded: no accepted
        // bytes left in `pending`, and the ring fully ACKed.
        if self.pending_off != self.pending.len() || !self.ring.is_empty() {
            return Err(Stop::Suspend);
        }
        if commit_at.elapsed() >= MAX_POST_COMMIT_ACK_DELAY {
            return Err(Stop::Suspend);
        }
        let Some(write_half) = self.write_half.take() else {
            return Err(Stop::Suspend);
        };
        let mut transport = read_half.unsplit(write_half);
        let buffered = match transport.take_plaintext() {
            Ok(buffered) => buffered,
            Err(_) => {
                reader_abort.abort();
                return Err(Stop::Suspend);
            }
        };
        if !buffered.is_empty() {
            // Before `PROMOTE_ACK` is sent the server is still in framed mode,
            // so unread TLS plaintext here can only be an unparsed frame (e.g.
            // server resumed framed delivery after commit timeout). Abort
            // pre-ack cleanly to `Suspend` instead of surfacing framed bytes
            // as raw application payload.
            return Err(Stop::Suspend);
        }
        // A failed ack write still leaves the session intact
        // server-side (it frees the session only on reading the ack),
        // so suspend/resume remains safe at this point.
        match tokio::time::timeout(
            self.cfg.handshake_timeout,
            write_frame(&mut transport, &ResumeFrame::PromoteAck),
        )
        .await
        {
            Ok(Ok(())) => {}
            _ => return Err(Stop::Suspend),
        }
        // Failures from here on are terminal, never suspend: the
        // server frees the session as soon as it reads the ack, so a
        // resume attempt could only be rejected.
        match tokio::time::timeout(self.cfg.handshake_timeout, transport.flush()).await {
            Ok(Ok(())) => {}
            _ => {
                return Err(Stop::Terminal(
                    io::ErrorKind::ConnectionReset,
                    "promoted session lost after PROMOTE_ACK",
                ));
            }
        }
        transport.switch_read_to_raw();
        transport.switch_write_to_raw();
        self.ring = ReplayRing::new();
        self.token = Zeroizing::new([0u8; 32]);
        if let Some(hook) = self.on_promoted.as_ref() {
            hook();
        }
        Ok(transport)
    }

    /// Raw bidirectional forwarding after promotion. Application
    /// writes arrive on `cmd_rx`; transport reads queue onto the
    /// same bounded app-data path as the framed lane (order and
    /// backpressure kept). Half-close is preserved: transport EOF
    /// queues one read-EOF while writes continue until the app
    /// shuts down. A transport error queues an `I/O` error behind
    /// buffered data and ends the driver, so the relay aborts the
    /// local flow with RST. Every write is bounded by the handshake
    /// timeout; there are no periodic timers.
    async fn run_raw(&mut self, transport: S) {
        let (mut read_half, mut write_half) = tokio::io::split(transport);
        let mut path_rx = self.path_rx.take();
        let mut transport_eof = self.peer_fin;
        let mut terminal = false;
        if self.pending_off < self.pending.len() {
            // Defense in depth: `promote()` guarantees `pending` is
            // drained and ACKed before `PROMOTE_ACK`, so this is empty
            // on the success path. Flush any remainder raw ahead of
            // command-channel bytes (application order) instead of
            // ever dropping accepted bytes silently.
            let remainder = self.pending[self.pending_off..].to_vec();
            self.pending.clear();
            self.pending_off = 0;
            match tokio::time::timeout(self.cfg.handshake_timeout, write_half.write_all(&remainder))
                .await
            {
                Ok(Ok(())) => {}
                _ => {
                    terminal = true;
                    self.pending_app_data.push_back(AppData::Error(
                        io::ErrorKind::ConnectionReset,
                        "promoted transport write failed",
                    ));
                }
            }
        }
        debug_assert!(self.pending.is_empty() && self.pending_off == 0);
        if !terminal && self.app_write_closed {
            // Propagate a pre-promotion application shutdown that was deferred
            // while framed writes drained.
            let _ = tokio::time::timeout(self.cfg.handshake_timeout, write_half.shutdown()).await;
        }
        let mut buf = vec![0u8; RAW_CHUNK];
        loop {
            if self.pending_app_data.is_empty()
                && (terminal || (transport_eof && self.app_write_closed))
            {
                break;
            }
            let has_pending_app = !self.pending_app_data.is_empty();
            let can_read =
                !terminal && !transport_eof && self.pending_app_bytes < self.app_pending_cap();
            let data_tx = self.data_tx.clone();
            tokio::select! {
                biased;
                path_res = async {
                    match path_rx.as_mut() {
                        Some(rx) => Some(rx.changed().await),
                        None => None,
                    }
                }, if path_rx.is_some() => {
                    match path_res {
                        Some(Ok(())) => {
                            terminal = true;
                            self.pending_app_data.push_back(AppData::Error(
                                io::ErrorKind::ConnectionReset,
                                "promoted stream reset by path change",
                            ));
                        }
                        Some(Err(_)) => path_rx = None,
                        None => {}
                    }
                }
                flush = data_tx.reserve(), if has_pending_app => {
                    match flush {
                        Ok(permit) => {
                            if let Some(item) = self.pending_app_data.pop_front() {
                                if let AppData::Data(bytes) = &item {
                                    self.pending_app_bytes =
                                        self.pending_app_bytes.saturating_sub(bytes.len());
                                }
                                permit.send(item);
                            }
                        }
                        Err(_) => break,
                    }
                }
                n = read_half.read(&mut buf), if can_read => {
                    match n {
                        Ok(0) => {
                            transport_eof = true;
                            self.queue_eof_once();
                        }
                        Ok(n) => self.queue_app_data(buf[..n].to_vec()),
                        Err(_) => {
                            terminal = true;
                            self.pending_app_data.push_back(AppData::Error(
                                io::ErrorKind::ConnectionReset,
                                "promoted transport read failed",
                            ));
                        }
                    }
                }
                cmd = self.cmd_rx.recv(), if !terminal => {
                    match cmd {
                        Some(AppCommand::Write(bytes)) => {
                            self.wake_writer();
                            let written = tokio::time::timeout(
                                self.cfg.handshake_timeout,
                                write_half.write_all(&bytes),
                            )
                            .await;
                            if !matches!(written, Ok(Ok(()))) {
                                terminal = true;
                                self.pending_app_data.push_back(AppData::Error(
                                    io::ErrorKind::ConnectionReset,
                                    "promoted transport write failed",
                                ));
                            }
                        }
                        Some(AppCommand::Shutdown) => {
                            self.app_write_closed = true;
                            self.wake_writer();
                            let _ = tokio::time::timeout(
                                self.cfg.handshake_timeout,
                                write_half.shutdown(),
                            )
                            .await;
                        }
                        None => break,
                    }
                }
            }
        }
        self.path_rx = path_rx;
        self.wake_writer();
    }

    async fn active_inner(
        &mut self,
        frame_rx: &mut Option<mpsc::Receiver<ResumeFrame>>,
        path_rx: &mut Option<watch::Receiver<u64>>,
    ) -> ActiveOutcome<S> {
        loop {
            if let Err(stop) = self.drain_pending().await {
                return stop.into();
            }
            if self.app_write_closed && self.pending_off >= self.pending.len() && !self.fin_sent {
                let fin = ResumeFrame::Fin {
                    final_offset: self.ring.end_offset(),
                };
                match self.write_transport_frame(&fin).await {
                    Ok(()) => self.fin_sent = true,
                    Err(stop) => return stop.into(),
                }
            }
            if self.peer_fin {
                self.queue_eof_once();
            }
            // Mutual half-close ends the driver only once the queued
            // EOF (behind any buffered data) has been flushed.
            if self.peer_fin && self.fin_sent && self.pending_app_data.is_empty() {
                return ActiveOutcome::Exit;
            }
            let pending_len = self.pending_len();
            let has_pending_app = !self.pending_app_data.is_empty();
            // Stop pulling frames while the driver backlog is at the
            // granted window; the bounded frame channel and the reader
            // task then apply transport backpressure instead.
            let can_recv_frame = frame_rx.is_some()
                && !self.frame_rx_closed
                && self.pending_app_bytes < self.app_pending_cap();
            // A clone, not a borrow of `self`: the reserve future
            // (and its permit output) must not keep `self` borrowed
            // while the other arms mutate driver state.
            let data_tx = self.data_tx.clone();
            tokio::select! {
                biased;
                path_res = async {
                    match path_rx.as_mut() {
                        Some(rx) => Some(rx.changed().await),
                        None => None,
                    }
                }, if path_rx.is_some() => {
                    match path_res {
                        Some(Ok(())) => return ActiveOutcome::Suspended,
                        Some(Err(_)) => *path_rx = None,
                        None => {}
                    }
                }
                // Flush driver-owned app data only when the app
                // channel has room. While this pends (saturated app),
                // every other arm keeps running, so ACKs, FIN, and
                // path changes are never blocked by app backpressure.
                flush = data_tx.reserve(), if has_pending_app => {
                    match flush {
                        Ok(permit) => {
                            if let Some(item) = self.pending_app_data.pop_front() {
                                if let AppData::Data(bytes) = &item {
                                    self.pending_app_bytes =
                                        self.pending_app_bytes.saturating_sub(bytes.len());
                                }
                                permit.send(item);
                            }
                        }
                        Err(_) => return ActiveOutcome::Exit,
                    }
                }
                frame = async {
                    match frame_rx.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                }, if can_recv_frame => {
                    match frame {
                        Some(ResumeFrame::PromotePrep) => {
                            match self.promote(frame_rx, path_rx).await {
                                Ok(transport) => return ActiveOutcome::Promoted(transport),
                                Err(stop) => return stop.into(),
                            }
                        }
                        Some(frame) => {
                            if let Err(stop) = self.handle_frame(frame).await {
                                return stop.into();
                            }
                        }
                        None => {
                            self.frame_rx_closed = true;
                            if self.peer_fin {
                                self.queue_eof_once();
                            } else {
                                return ActiveOutcome::Suspended;
                            }
                        }
                    }
                }
                cmd = self.cmd_rx.recv(), if pending_len < MAX_PENDING_BYTES => {
                    if let Err(stop) = self.on_app_command(cmd) {
                        return stop.into();
                    }
                }
            }
        }
    }

    async fn active(&mut self) -> ActiveOutcome<S> {
        let mut frame_rx = self.frame_rx.take();
        let mut path_rx = self.path_rx.take();
        let outcome = self.active_inner(&mut frame_rx, &mut path_rx).await;
        self.frame_rx = frame_rx;
        self.path_rx = path_rx;
        outcome
    }

    async fn resume_handshake(&mut self, transport: &mut S) -> ResumeHandshake {
        let Some(expected) = self.epoch.checked_add(1) else {
            return ResumeHandshake::Reject;
        };
        let req = ResumeFrame::ResumeReq {
            session_id: self.session_id,
            token: *self.token,
            epoch: expected,
            client_recv_offset: self.client_recv_offset,
        };
        // A wedged write must not hold the handshake open: on
        // timeout/error drop this transport and retry within grace.
        match tokio::time::timeout(self.cfg.handshake_timeout, write_frame(transport, &req)).await {
            Ok(Ok(())) => {}
            _ => return ResumeHandshake::Retry,
        }
        let response =
            tokio::time::timeout(self.cfg.handshake_timeout, read_frame(transport)).await;
        match response {
            Ok(Ok(Some(ResumeFrame::ResumeOk {
                new_epoch,
                new_token,
                server_recv_offset,
            }))) => {
                if new_epoch != expected
                    || server_recv_offset < self.ring.base_offset()
                    || server_recv_offset > self.ring.end_offset()
                {
                    return ResumeHandshake::Reject;
                }
                if self.ring.ack(server_recv_offset).is_err() {
                    return ResumeHandshake::Reject;
                }
                self.token = Zeroizing::new(new_token);
                self.epoch = new_epoch;
                ResumeHandshake::Ok
            }
            // Transient timeout/EOF/read error: `RESUME_OK` may be
            // lost on the network, so retry with bounded backoff
            // until the grace deadline (the reconnect loop owns it)
            // instead of failing the flow immediately. A malformed
            // frame or a well-formed but unexpected frame is a
            // definitive protocol reject and fails fast above.
            // Note: if the server already rotated its token, every
            // retry is rejected by the server and the flow surfaces
            // the grace-expiry error once the window closes.
            Ok(Err(ResumeIoError::Frame(_))) => ResumeHandshake::Reject,
            Ok(Ok(Some(_))) => ResumeHandshake::Reject,
            Ok(Err(_)) | Ok(Ok(None)) | Err(_) => ResumeHandshake::Retry,
        }
    }

    async fn replay_ring(&mut self) -> Result<(), Stop> {
        let bytes = self
            .ring
            .replay_from(self.ring.base_offset())
            .map_err(|_| Stop::Terminal(io::ErrorKind::ConnectionReset, "resume ring error"))?;
        for chunk in bytes.chunks(MAX_PAYLOAD_LEN) {
            self.write_transport_frame(&ResumeFrame::Data {
                payload: chunk.to_vec(),
            })
            .await?;
        }
        Ok(())
    }

    fn next_backoff(&self, current: Duration) -> Duration {
        current
            .checked_mul(2)
            .unwrap_or(self.cfg.backoff_max)
            .min(self.cfg.backoff_max)
    }

    fn expired_stop() -> Stop {
        Stop::Terminal(
            io::ErrorKind::ConnectionReset,
            "resume reconnect window expired",
        )
    }

    async fn reconnect_inner(
        &mut self,
        path_rx: &mut Option<watch::Receiver<u64>>,
    ) -> Result<ReconnectOutcome, Stop> {
        let deadline = Instant::now()
            .checked_add(self.cfg.orphan_grace)
            .unwrap_or_else(|| Instant::now() + Duration::from_secs(60));
        let mut backoff = self.cfg.backoff_initial;
        let mut attempt = 0u32;
        loop {
            if attempt > 0 {
                let now = Instant::now();
                if now >= deadline {
                    return Err(Self::expired_stop());
                }
                let wake_at = now.checked_add(backoff).unwrap_or(deadline).min(deadline);
                let pending_len = self.pending_len();
                tokio::select! {
                    biased;
                    _ = tokio::time::sleep_until(wake_at) => {}
                    path_res = async {
                        match path_rx.as_mut() {
                            Some(rx) => Some(rx.changed().await),
                            None => None,
                        }
                    }, if path_rx.is_some() => {
                        if matches!(path_res, Some(Err(_))) {
                            *path_rx = None;
                        }
                    }
                    cmd = self.cmd_rx.recv(), if pending_len < MAX_PENDING_BYTES => {
                        match self.on_app_command(cmd) {
                            Ok(()) => {}
                            Err(Stop::Exit) => return Ok(ReconnectOutcome::AppGone),
                            Err(stop) => return Err(stop),
                        }
                    }
                }
                if Instant::now() >= deadline {
                    return Err(Self::expired_stop());
                }
            }
            attempt = attempt.saturating_add(1);
            let mut transport = match (self.factory)().await {
                Ok(transport) => transport,
                Err(_) => {
                    if Instant::now() >= deadline {
                        return Err(Self::expired_stop());
                    }
                    backoff = self.next_backoff(backoff);
                    continue;
                }
            };
            match self.resume_handshake(&mut transport).await {
                ResumeHandshake::Ok => {
                    self.install_transport(transport);
                    match self.replay_ring().await {
                        Ok(()) => return Ok(ReconnectOutcome::Resumed),
                        Err(Stop::Suspend) => {
                            self.suspendify();
                            if Instant::now() >= deadline {
                                return Err(Self::expired_stop());
                            }
                            backoff = self.next_backoff(backoff);
                            continue;
                        }
                        Err(stop) => return Err(stop),
                    }
                }
                ResumeHandshake::Retry => {
                    if Instant::now() >= deadline {
                        return Err(Self::expired_stop());
                    }
                    backoff = self.next_backoff(backoff);
                    continue;
                }
                ResumeHandshake::Reject => {
                    return Err(Stop::Terminal(
                        io::ErrorKind::ConnectionReset,
                        "resume request rejected",
                    ));
                }
            }
        }
    }

    async fn reconnect(&mut self) -> Result<ReconnectOutcome, Stop> {
        let mut path_rx = self.path_rx.take();
        let outcome = self.reconnect_inner(&mut path_rx).await;
        self.path_rx = path_rx;
        outcome
    }

    async fn run(mut self) {
        if let Some(transport) = self.initial_transport.take() {
            self.install_transport(transport);
        }
        loop {
            if self.write_half.is_none() {
                match self.reconnect().await {
                    Ok(ReconnectOutcome::Resumed) => {}
                    Ok(ReconnectOutcome::AppGone) => break,
                    Err(Stop::Terminal(kind, message)) => {
                        let _ = tokio::time::timeout(
                            self.cfg.handshake_timeout,
                            self.data_tx.send(AppData::Error(kind, message)),
                        )
                        .await;
                        break;
                    }
                    Err(_) => break,
                }
            }
            match self.active().await {
                ActiveOutcome::Promoted(transport) => {
                    self.run_raw(transport).await;
                    break;
                }
                ActiveOutcome::Suspended => self.suspendify(),
                ActiveOutcome::Exit => break,
                ActiveOutcome::Terminal(kind, message) => {
                    let _ = tokio::time::timeout(
                        self.cfg.handshake_timeout,
                        self.data_tx.send(AppData::Error(kind, message)),
                    )
                    .await;
                    break;
                }
            }
        }
        self.wake_writer();
        self.suspendify();
    }
}

fn spawn_resumable_driver<S, F, Fut>(
    transport: S,
    seed: DriverSeed,
    factory: F,
    path_epoch: Option<watch::Receiver<u64>>,
    cfg: ResumeDriverConfig,
) -> ResumableTcpStream
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static + RawTlsHandoff,
    F: Fn() -> Fut + Send + 'static,
    Fut: Future<Output = io::Result<S>> + Send + 'static,
{
    let (cmd_tx, cmd_rx) = mpsc::channel(CMD_CHANNEL_CAP);
    let (data_tx, data_rx) = mpsc::channel(DATA_CHANNEL_CAP);
    let write_waker: Arc<Mutex<Option<Waker>>> = Arc::new(Mutex::new(None));
    let granted_window = u64::from(seed.granted_window)
        .min(u64::try_from(seed.ring.capacity()).unwrap_or(u64::MAX))
        .max(1);
    let driver = ResumeDriver {
        session_id: seed.session_id,
        token: Zeroizing::new(seed.token),
        epoch: seed.epoch,
        client_recv_offset: seed.client_recv_offset,
        ring: seed.ring,
        c2s_boundary: seed.c2s_boundary,
        granted_window,
        factory,
        _fut: PhantomData,
        cfg,
        cmd_rx,
        data_tx,
        write_waker: Arc::clone(&write_waker),
        path_rx: path_epoch,
        initial_transport: Some(transport),
        write_half: None,
        frame_rx: None,
        reader_handle: None,
        pending: seed.queued,
        pending_off: 0,
        pending_app_data: VecDeque::new(),
        pending_app_bytes: 0,
        app_write_closed: false,
        fin_sent: false,
        peer_fin: false,
        eof_sent: false,
        frame_rx_closed: false,
        on_promoted: seed.on_promoted,
    };
    let handle = tokio::spawn(driver.run());
    ResumableTcpStream {
        cmd_tx,
        data_rx,
        read_state: ReadState::Open,
        pending_write: None,
        shutdown_pending: false,
        write_closed: false,
        write_waker,
        driver: Some(handle.abort_handle()),
    }
}

struct OpenedTransport {
    transport: VlessClientStream<TlsStream>,
    session_id: [u8; 16],
    token: [u8; 32],
    granted_window: u32,
    initial_sent_len: usize,
    used_pool: bool,
}

enum TryOpen {
    Opened(Box<OpenedTransport>),
    /// Dial stock Vision once. `cache_negative` is set only for an
    /// explicit `OPEN_DENIED(Disabled)` or a pre-`OPEN_OK` protocol
    /// reject; `SessionsFull` and transient failures stay uncached.
    Fallback {
        cache_negative: bool,
    },
}

/// Attempts the `beam-resume-v1` open under one shared deadline.
///
/// A failure of the REALITY dial itself propagates as `Err` (Vision
/// would fail the same way, and a down server must not be negatively
/// cached). Every failure after the TLS session exists is `Fallback`:
/// the caller dials stock Vision once with the buffered initial
/// payload. Only `OPEN_DENIED(Disabled)` and protocol rejects
/// (including a stock server rejecting the flow at the VLESS check)
/// ask the caller to negatively cache the endpoint; `SessionsFull`,
/// a response timeout, and transport resets do not.
async fn try_open_resume(
    config: &BeamClientConfig,
    destination: &NetLocation,
    pool: &RealityPool,
    initial: &[u8],
    deadline: Instant,
) -> Result<TryOpen, ClientError> {
    let open_len = initial.len().min(MAX_PAYLOAD_LEN - 5);
    let open_frame = ResumeFrame::Open {
        version: RESUME_VERSION,
        requested_window: REQUESTED_WINDOW,
        initial_data: initial[..open_len].to_vec(),
    };
    let Ok(wire) = encode_frame_to_vec(&open_frame) else {
        return Ok(TryOpen::Fallback {
            cache_negative: false,
        });
    };

    // Fast path: reuse a warm pooled REALITY TLS stream when one is parked,
    // saving a full TCP + REALITY TLS RTT on every port-443/push dial. Bound
    // the pooled attempt to a sub-deadline so a silently blackholed parked
    // socket still leaves the majority of the handshake budget for a fresh
    // dial, and never poison `CAPABILITY_CACHE` from a pooled failure.
    if let Some(tls) = pool.take() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let pool_budget = (remaining / 3).min(Duration::from_secs(3));
        let pool_deadline = Instant::now() + pool_budget;
        match open_vless_on_tls_with_initial_at(
            tls,
            config,
            Command::Tcp,
            Addons::beam_resume_v1(),
            Some(destination.clone()),
            &wire,
            pool_deadline,
        )
        .await
        {
            Ok(mut vless) => {
                if let Ok(response) =
                    tokio::time::timeout_at(pool_deadline, read_open_response(&mut vless)).await
                {
                    match response {
                        OpenResponse::OpenOk {
                            session_id,
                            token,
                            granted_window,
                            ..
                        } => {
                            pool.record_consumed();
                            return Ok(TryOpen::Opened(Box::new(OpenedTransport {
                                transport: vless,
                                session_id,
                                token,
                                granted_window,
                                initial_sent_len: open_len,
                                used_pool: true,
                            })));
                        }
                        OpenResponse::Denied { .. } => {
                            pool.record_consumed();
                            return Ok(TryOpen::Fallback {
                                cache_negative: fallback_should_cache_negative(&response),
                            });
                        }
                        OpenResponse::Reject | OpenResponse::Transient => {
                            pool.record_open_failed();
                            tracing::debug!(
                                "pooled REALITY stream closed before OPEN_OK; retrying fresh resume dial"
                            );
                        }
                    }
                } else {
                    pool.record_open_failed();
                    tracing::debug!(
                        "pooled REALITY stream timed out before OPEN_OK; retrying fresh resume dial"
                    );
                }
            }
            Err(err) => {
                pool.record_open_failed();
                tracing::debug!(
                    error = %err,
                    "pooled REALITY stream failed resume VLESS open; retrying fresh dial"
                );
            }
        }
    }

    let tls = dial_reality_tls_at(config, deadline).await?;
    let mut vless = match open_vless_on_tls_with_initial_at(
        tls,
        config,
        Command::Tcp,
        Addons::beam_resume_v1(),
        Some(destination.clone()),
        &wire,
        deadline,
    )
    .await
    {
        Ok(vless) => vless,
        // Only a protocol-level VLESS rejection (e.g. stock server rejecting
        // `beam-resume-v1`) should poison the negative capability cache;
        // transient I/O resets and timeouts must not.
        Err(err) => {
            return Ok(TryOpen::Fallback {
                cache_negative: matches!(err, ClientError::Vless(_)),
            });
        }
    };
    let response = match tokio::time::timeout_at(deadline, read_open_response(&mut vless)).await {
        Ok(response) => response,
        // Transient: the server may simply be slow or the network
        // reset the attempt; never poison the negative cache.
        Err(_) => {
            return Ok(TryOpen::Fallback {
                cache_negative: false,
            });
        }
    };
    match open_action(&response) {
        OpenAction::FallbackVision => Ok(TryOpen::Fallback {
            cache_negative: fallback_should_cache_negative(&response),
        }),
        OpenAction::UseResumable => {
            let OpenResponse::OpenOk {
                session_id,
                token,
                granted_window,
                ..
            } = response
            else {
                return Ok(TryOpen::Fallback {
                    cache_negative: false,
                });
            };
            Ok(TryOpen::Opened(Box::new(OpenedTransport {
                transport: vless,
                session_id,
                token,
                granted_window,
                initial_sent_len: open_len,
                used_pool: false,
            })))
        }
    }
}

/// Dials `destination` through the resumable lane when the endpoint
/// supports it, otherwise transparently through stock Vision.
///
/// Equivalent to [`connect_tcp_vision_pooled_with_initial`] plus one
/// bounded resume attempt: a cached-unsupported endpoint, an
/// `OPEN_DENIED`, or a protocol reject before `OPEN_OK` all take the
/// plain Vision path with `initial` intact (exactly once). Only an
/// explicit `OPEN_DENIED(Disabled)` or a protocol reject before
/// `OPEN_OK` negatively caches the endpoint for
/// [`DEFAULT_NEGATIVE_TTL`]; `OPEN_DENIED(SessionsFull)` and
/// transient timeouts/resets fall back without caching, so the next
/// flow retries resume. `path_epoch` bumps suspend the driver
/// into its reconnect window instead of killing the flow. The
/// returned flag mirrors the Vision dial: `true` when a pooled
/// stream carried the flow, `false` for a fresh REALITY handshake.
pub async fn connect_tcp_resumable_or_vision(
    config: &BeamClientConfig,
    destination: NetLocation,
    pool: &RealityPool,
    initial: &[u8],
    path_epoch: Option<watch::Receiver<u64>>,
) -> Result<(BeamTcpStream, bool), ClientError> {
    connect_tcp_resumable_or_vision_with_promote_hook(
        config,
        destination,
        pool,
        initial,
        path_epoch,
        None,
    )
    .await
}

/// Like [`connect_tcp_resumable_or_vision`] plus a hook fired once
/// if the server promotes this flow to raw forwarding (Phase D), so
/// the caller can immediately clear its resumable marking: a later
/// handover must RST the promoted bulk flow, not spare it.
pub async fn connect_tcp_resumable_or_vision_with_promote_hook(
    config: &BeamClientConfig,
    destination: NetLocation,
    pool: &RealityPool,
    initial: &[u8],
    path_epoch: Option<watch::Receiver<u64>>,
    on_promoted: Option<Arc<dyn Fn() + Send + Sync>>,
) -> Result<(BeamTcpStream, bool), ClientError> {
    let endpoint = config.resolved_server_addr();
    if CAPABILITY_CACHE.is_unsupported(endpoint, Instant::now()) {
        return connect_tcp_vision_pooled_with_initial(config, destination, pool, initial).await;
    }
    let deadline = Instant::now() + config.handshake_timeout;
    match try_open_resume(config, &destination, pool, initial, deadline).await? {
        TryOpen::Opened(opened) => {
            let used_pool = opened.used_pool;
            CAPABILITY_CACHE.mark_supported(endpoint);
            let mut ring = ReplayRing::new();
            // `initial_sent_len` is bounded by the OPEN payload cap,
            // far below the 32 KiB ring capacity.
            let _ = ring.push(&initial[..opened.initial_sent_len]);
            let mut c2s_boundary = InnerRecordBoundary::default();
            c2s_boundary.feed(&initial[..opened.initial_sent_len]);
            let queued = initial[opened.initial_sent_len..].to_vec();
            let factory_config = config.clone();
            let factory_destination = destination.clone();
            let factory = move || {
                let factory_config = factory_config.clone();
                let factory_destination = factory_destination.clone();
                async move { factory_resume_transport(&factory_config, &factory_destination).await }
            };
            let stream = spawn_resumable_driver(
                opened.transport,
                DriverSeed {
                    session_id: opened.session_id,
                    token: opened.token,
                    epoch: 0,
                    granted_window: opened.granted_window,
                    ring,
                    client_recv_offset: 0,
                    c2s_boundary,
                    queued,
                    on_promoted,
                },
                factory,
                path_epoch,
                ResumeDriverConfig {
                    handshake_timeout: config.handshake_timeout,
                    ..ResumeDriverConfig::default()
                },
            );
            Ok((BeamTcpStream::Resumable(Box::new(stream)), used_pool))
        }
        TryOpen::Fallback { cache_negative } => {
            if cache_negative {
                CAPABILITY_CACHE.mark_unsupported(endpoint, DEFAULT_NEGATIVE_TTL, Instant::now());
            }
            super::pool::connect_tcp_vision_pooled_with_initial_at(
                config,
                destination,
                pool,
                initial,
                deadline,
            )
            .await
        }
    }
}

/// One fresh REALITY + VLESS (`beam-resume-v1`) transport for a
/// resume attempt, with errors mapped to `io` for the driver loop.
async fn factory_resume_transport(
    config: &BeamClientConfig,
    destination: &NetLocation,
) -> io::Result<VlessClientStream<TlsStream>> {
    let deadline = Instant::now() + config.handshake_timeout;
    let tls = dial_reality_tls_at(config, deadline)
        .await
        .map_err(client_error_to_io)?;
    open_vless_on_tls_with_initial_at(
        tls,
        config,
        Command::Tcp,
        Addons::beam_resume_v1(),
        Some(destination.clone()),
        &[],
        deadline,
    )
    .await
    .map_err(client_error_to_io)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resume::write_frame as server_write_frame;
    use std::collections::VecDeque;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const TOKEN: [u8; 32] = [7u8; 32];
    const SESSION: [u8; 16] = [3u8; 16];

    fn test_seed() -> DriverSeed {
        DriverSeed {
            session_id: SESSION,
            token: TOKEN,
            epoch: 0,
            granted_window: REQUESTED_WINDOW,
            ring: ReplayRing::new(),
            client_recv_offset: 0,
            c2s_boundary: InnerRecordBoundary::default(),
            queued: Vec::new(),
            on_promoted: None,
        }
    }

    fn test_config(grace: Duration) -> ResumeDriverConfig {
        ResumeDriverConfig {
            orphan_grace: grace,
            handshake_timeout: Duration::from_secs(2),
            backoff_initial: Duration::from_millis(10),
            backoff_max: Duration::from_millis(20),
            promote_timeout: Duration::from_secs(2),
        }
    }

    type FakeFactory = Arc<Mutex<VecDeque<tokio::io::DuplexStream>>>;

    fn fake_factory(
        queue: FakeFactory,
    ) -> impl Fn() -> Pin<Box<dyn Future<Output = io::Result<tokio::io::DuplexStream>> + Send>>
    {
        move || {
            let queue = Arc::clone(&queue);
            Box::pin(async move {
                queue
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .pop_front()
                    .ok_or_else(|| resume_io(io::ErrorKind::ConnectionReset, "no fake transport"))
            })
        }
    }

    /// Transport whose drop is observable, so a test can prove the
    /// split halves (and thus the reader task) are really gone.
    struct DropFlagStream {
        inner: tokio::io::DuplexStream,
        dropped: Arc<std::sync::atomic::AtomicBool>,
    }

    impl Drop for DropFlagStream {
        fn drop(&mut self) {
            self.dropped
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    impl AsyncRead for DropFlagStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for DropFlagStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    impl RawTlsHandoff for DropFlagStream {
        fn switch_read_to_raw(&mut self) {}

        fn switch_write_to_raw(&mut self) {}

        fn take_plaintext(&mut self) -> Result<Vec<u8>, crate::tls::stream::TlsStreamError> {
            Ok(Vec::new())
        }
    }

    async fn next_server_frame<S>(server: &mut S) -> ResumeFrame
    where
        S: AsyncRead + Unpin,
    {
        tokio::time::timeout(Duration::from_secs(5), read_frame(server))
            .await
            .expect("server frame within deadline")
            .expect("server frame read")
            .expect("server frame present")
    }

    /// Reads server frames until `want` matches, skipping ACKs (the
    /// driver ACKs every server DATA frame it forwards).
    async fn next_meaningful_frame<S>(server: &mut S) -> ResumeFrame
    where
        S: AsyncRead + Unpin,
    {
        loop {
            let frame = next_server_frame(server).await;
            if matches!(frame, ResumeFrame::Ack { .. }) {
                continue;
            }
            return frame;
        }
    }

    async fn read_app<S>(app: &mut S, expected: &[u8])
    where
        S: AsyncRead + Unpin,
    {
        let mut buf = vec![0u8; expected.len()];
        tokio::time::timeout(Duration::from_secs(5), app.read_exact(&mut buf))
            .await
            .expect("app read within deadline")
            .expect("app read");
        assert_eq!(buf, expected);
    }

    #[tokio::test]
    async fn open_response_classifies_denied_ok_and_reject() {
        // OPEN_DENIED -> fallback decision.
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        server_write_frame(
            &mut server,
            &ResumeFrame::OpenDenied {
                reason: OPEN_DENIED_DISABLED,
            },
        )
        .await
        .expect("write denied");
        let response = read_open_response(&mut client).await;
        assert_eq!(
            response,
            OpenResponse::Denied {
                reason: OPEN_DENIED_DISABLED
            }
        );
        assert_eq!(open_action(&response), OpenAction::FallbackVision);

        // OPEN_OK -> resumable decision, token preserved verbatim.
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        server_write_frame(
            &mut server,
            &ResumeFrame::OpenOk {
                session_id: SESSION,
                token: TOKEN,
                epoch: 0,
                granted_window: REQUESTED_WINDOW,
            },
        )
        .await
        .expect("write open ok");
        let response = read_open_response(&mut client).await;
        assert_eq!(open_action(&response), OpenAction::UseResumable);
        assert!(matches!(response, OpenResponse::OpenOk { epoch: 0, .. }));

        // Clean EOF before any frame -> reject (stock server closed).
        let (mut client, server) = tokio::io::duplex(64);
        drop(server);
        let response = read_open_response(&mut client).await;
        assert_eq!(response, OpenResponse::Reject);
        assert_eq!(open_action(&response), OpenAction::FallbackVision);

        // Garbage bytes -> reject, never a panic or a false open.
        let (mut client, mut server) = tokio::io::duplex(64);
        server
            .write_all(&[0xff, 0xee, 0xdd, 0xcc, 0xbb])
            .await
            .expect("write garbage");
        let response = read_open_response(&mut client).await;
        assert_eq!(response, OpenResponse::Reject);
        assert_eq!(open_action(&response), OpenAction::FallbackVision);
    }

    #[test]
    fn capability_cache_expires_clears_and_stays_bounded() {
        let cache = ResumeCapabilityCache::new();
        let now = Instant::now();
        let endpoint: SocketAddr = "203.0.113.10:443".parse().expect("endpoint");

        assert!(cache.is_empty());
        cache.mark_unsupported(endpoint, Duration::from_secs(60), now);
        assert!(cache.is_unsupported(endpoint, now));
        assert!(cache.is_unsupported(endpoint, now + Duration::from_secs(59)));
        assert!(!cache.is_unsupported(endpoint, now + Duration::from_secs(61)));
        assert!(cache.is_empty(), "expired entry pruned on access");

        cache.mark_unsupported(endpoint, Duration::from_secs(60), now);
        cache.mark_supported(endpoint);
        assert!(!cache.is_unsupported(endpoint, now));

        // Fill past the bound: the cache must never exceed it.
        for port in 0..(MAX_CACHED_ENDPOINTS as u16 + 8) {
            let addr: SocketAddr = format!("203.0.113.10:{port}").parse().expect("endpoint");
            cache.mark_unsupported(addr, Duration::from_secs(60), now);
        }
        assert!(cache.len() <= MAX_CACHED_ENDPOINTS, "len {}", cache.len());
    }

    #[tokio::test]
    async fn reconnect_replays_unacked_ring_bytes_and_resumes() {
        let (client1, mut server1) = tokio::io::duplex(64 * 1024);
        let (client2, mut server2) = tokio::io::duplex(64 * 1024);
        let queue: FakeFactory = Arc::new(Mutex::new(VecDeque::from([client2])));
        let (_path_tx, path_rx) = watch::channel(0u64);
        let mut app = spawn_resumable_driver(
            client1,
            test_seed(),
            fake_factory(queue),
            Some(path_rx),
            test_config(Duration::from_secs(30)),
        );

        // C->S "hello" lands in the ring and reaches server1 as DATA.
        app.write_all(b"hello").await.expect("app write hello");
        assert_eq!(
            next_meaningful_frame(&mut server1).await,
            ResumeFrame::Data {
                payload: b"hello".to_vec()
            }
        );

        // S->C "world" reaches the app; the driver ACKs offset 5.
        server_write_frame(
            &mut server1,
            &ResumeFrame::Data {
                payload: b"world".to_vec(),
            },
        )
        .await
        .expect("server data");
        read_app(&mut app, b"world").await;

        // Partial ACK(2) for C->S, then one more S->C byte: reading "!"
        // proves the ACK was processed first (frames are ordered), so
        // the ring now holds exactly "llo" unacknowledged.
        server_write_frame(
            &mut server1,
            &ResumeFrame::Ack {
                cumulative_accepted_offset: 2,
            },
        )
        .await
        .expect("server ack");
        server_write_frame(
            &mut server1,
            &ResumeFrame::Data {
                payload: b"!".to_vec(),
            },
        )
        .await
        .expect("server data bang");
        read_app(&mut app, b"!").await;

        // The outer transport dies: the driver suspends and resumes on
        // transport 2 with epoch+1, the rotated-token handshake, and
        // client_recv_offset 6 ("world" + "!").
        drop(server1);
        let req = next_server_frame(&mut server2).await;
        assert_eq!(
            req,
            ResumeFrame::ResumeReq {
                session_id: SESSION,
                token: TOKEN,
                epoch: 1,
                client_recv_offset: 6,
            }
        );
        server_write_frame(
            &mut server2,
            &ResumeFrame::ResumeOk {
                new_epoch: 1,
                new_token: [9u8; 32],
                server_recv_offset: 2,
            },
        )
        .await
        .expect("server resume ok");

        // Only the unacknowledged tail is replayed.
        assert_eq!(
            next_meaningful_frame(&mut server2).await,
            ResumeFrame::Data {
                payload: b"llo".to_vec()
            }
        );

        // New traffic flows both ways on the resumed session.
        app.write_all(b"?").await.expect("app write after resume");
        assert_eq!(
            next_meaningful_frame(&mut server2).await,
            ResumeFrame::Data {
                payload: b"?".to_vec()
            }
        );
        server_write_frame(
            &mut server2,
            &ResumeFrame::Data {
                payload: b"again".to_vec(),
            },
        )
        .await
        .expect("server data after resume");
        read_app(&mut app, b"again").await;

        // Half-close: the app FIN carries the C->S end offset (6), the
        // peer FIN (11 = 6 + 5) ends the read side with a clean EOF.
        app.shutdown().await.expect("app shutdown");
        assert_eq!(
            next_meaningful_frame(&mut server2).await,
            ResumeFrame::Fin { final_offset: 6 }
        );
        server_write_frame(&mut server2, &ResumeFrame::Fin { final_offset: 11 })
            .await
            .expect("server fin");
        let mut byte = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(5), app.read(&mut byte))
            .await
            .expect("eof within deadline")
            .expect("eof read");
        assert_eq!(n, 0, "mutual FIN ends with a clean EOF");
    }

    #[tokio::test]
    async fn failed_resume_is_io_error_never_eof() {
        let (client1, server1) = tokio::io::duplex(64 * 1024);
        let queue: FakeFactory = Arc::new(Mutex::new(VecDeque::new()));
        let mut app = spawn_resumable_driver(
            client1,
            test_seed(),
            fake_factory(queue),
            None,
            test_config(Duration::from_millis(250)),
        );
        drop(server1);

        let mut buf = [0u8; 8];
        let err = tokio::time::timeout(Duration::from_secs(5), app.read(&mut buf))
            .await
            .expect("read resolves within deadline")
            .expect_err("failed resume must be an error, never EOF");
        assert_ne!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);

        // The failure is sticky: later reads keep erroring, and writes
        // fail too (driver gone) instead of reporting a clean close.
        let err = app.read(&mut buf).await.expect_err("sticky read error");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        assert!(
            app.write_all(b"x").await.is_err(),
            "write after failure errors"
        );
    }

    #[tokio::test]
    async fn rejected_resume_fails_fast_with_error() {
        let (client1, server1) = tokio::io::duplex(64 * 1024);
        let (client2, mut server2) = tokio::io::duplex(64 * 1024);
        let queue: FakeFactory = Arc::new(Mutex::new(VecDeque::from([client2])));
        let mut app = spawn_resumable_driver(
            client1,
            test_seed(),
            fake_factory(queue),
            None,
            test_config(Duration::from_secs(30)),
        );
        drop(server1);

        // A definitive reject (a well-formed but unexpected frame
        // instead of RESUME_OK) fails fast, not after the 30 s grace
        // window. A bare EOF here is transient and retries instead;
        // see `transient_resume_eof_retries_within_grace`.
        let req = next_server_frame(&mut server2).await;
        assert!(matches!(req, ResumeFrame::ResumeReq { epoch: 1, .. }));
        server_write_frame(
            &mut server2,
            &ResumeFrame::Ack {
                cumulative_accepted_offset: 0,
            },
        )
        .await
        .expect("server definitive reject frame");

        let mut buf = [0u8; 8];
        let err = tokio::time::timeout(Duration::from_secs(5), app.read(&mut buf))
            .await
            .expect("reject resolves within deadline")
            .expect_err("rejected resume must error");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
    }

    #[tokio::test]
    async fn dropping_stream_aborts_reader_and_closes_transport() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let dropped = Arc::new(AtomicBool::new(false));
        let (client_raw, _server) = tokio::io::duplex(64 * 1024);
        let client = DropFlagStream {
            inner: client_raw,
            dropped: Arc::clone(&dropped),
        };
        let queue: Arc<Mutex<VecDeque<tokio::io::DuplexStream>>> =
            Arc::new(Mutex::new(VecDeque::new()));
        let factory_queue = Arc::clone(&queue);
        let factory = move || {
            let queue = Arc::clone(&factory_queue);
            async move {
                queue
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .pop_front()
                    .map(|inner| DropFlagStream {
                        inner,
                        dropped: Arc::new(AtomicBool::new(false)),
                    })
                    .ok_or_else(|| resume_io(io::ErrorKind::ConnectionReset, "no fake transport"))
            }
        };
        let app = spawn_resumable_driver(
            client,
            test_seed(),
            factory,
            None,
            test_config(Duration::from_secs(30)),
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!dropped.load(Ordering::SeqCst), "transport installed");
        drop(app);
        // The aborted driver drops its write half and (via its Drop
        // guard) aborts the reader task holding the read half, so the
        // underlying transport is dropped promptly. A leaked reader
        // task would keep the flag false forever.
        tokio::time::timeout(Duration::from_secs(5), async {
            while !dropped.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("transport dropped promptly after stream drop");
    }

    #[tokio::test]
    async fn peer_fin_delivers_eof_while_write_half_stays_open() {
        let (client1, mut server1) = tokio::io::duplex(64 * 1024);
        let queue: FakeFactory = Arc::new(Mutex::new(VecDeque::new()));
        let mut app = spawn_resumable_driver(
            client1,
            test_seed(),
            fake_factory(queue),
            None,
            test_config(Duration::from_secs(30)),
        );
        server_write_frame(
            &mut server1,
            &ResumeFrame::Data {
                payload: b"hi".to_vec(),
            },
        )
        .await
        .expect("server data");
        read_app(&mut app, b"hi").await;

        // Server half-close: read-EOF arrives immediately even though
        // the app has not shut down its write side.
        server_write_frame(&mut server1, &ResumeFrame::Fin { final_offset: 2 })
            .await
            .expect("server fin");
        let mut byte = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(5), app.read(&mut byte))
            .await
            .expect("eof within deadline")
            .expect("eof read");
        assert_eq!(n, 0, "peer FIN delivers read-EOF immediately");

        // The write half is still alive and carries new data.
        app.write_all(b"more").await.expect("write after peer fin");
        assert_eq!(
            next_meaningful_frame(&mut server1).await,
            ResumeFrame::Data {
                payload: b"more".to_vec()
            }
        );
        app.shutdown().await.expect("app shutdown");
        // FIN offsets are per-direction: 4 client-to-server bytes.
        assert_eq!(
            next_meaningful_frame(&mut server1).await,
            ResumeFrame::Fin { final_offset: 4 }
        );
    }

    #[tokio::test]
    async fn saturated_app_reader_does_not_block_acks() {
        let (client1, mut server1) = tokio::io::duplex(64 * 1024);
        let queue: FakeFactory = Arc::new(Mutex::new(VecDeque::new()));
        let mut app = spawn_resumable_driver(
            client1,
            test_seed(),
            fake_factory(queue),
            None,
            test_config(Duration::from_secs(30)),
        );
        // 12 one-byte DATA frames exceed the 8-slot app channel, and
        // the app deliberately does not read yet. The driver must
        // still ACK every frame (cumulative offset 12).
        for i in 0..12u8 {
            server_write_frame(
                &mut server1,
                &ResumeFrame::Data {
                    payload: vec![b'a' + i],
                },
            )
            .await
            .expect("server data");
        }
        loop {
            match next_server_frame(&mut server1).await {
                ResumeFrame::Ack {
                    cumulative_accepted_offset: 12,
                } => break,
                ResumeFrame::Ack { .. } => continue,
                other => panic!("unexpected frame while saturated: {other:?}"),
            }
        }
        let mut buf = vec![0u8; 12];
        tokio::time::timeout(Duration::from_secs(5), app.read_exact(&mut buf))
            .await
            .expect("drain within deadline")
            .expect("drain buffered app data");
        assert_eq!(buf, b"abcdefghijkl");
    }

    #[tokio::test]
    async fn transient_resume_eof_retries_within_grace() {
        let (client1, server1) = tokio::io::duplex(64 * 1024);
        let (client2, mut server2) = tokio::io::duplex(64 * 1024);
        let (client3, mut server3) = tokio::io::duplex(64 * 1024);
        let queue: FakeFactory = Arc::new(Mutex::new(VecDeque::from([client2, client3])));
        let mut app = spawn_resumable_driver(
            client1,
            test_seed(),
            fake_factory(queue),
            None,
            test_config(Duration::from_secs(30)),
        );
        drop(server1);
        let req = next_server_frame(&mut server2).await;
        assert!(matches!(req, ResumeFrame::ResumeReq { epoch: 1, .. }));
        // EOF instead of RESUME_OK is transient: retry on the next
        // transport with the same epoch and unrotated token.
        drop(server2);
        let req = next_server_frame(&mut server3).await;
        assert_eq!(
            req,
            ResumeFrame::ResumeReq {
                session_id: SESSION,
                token: TOKEN,
                epoch: 1,
                client_recv_offset: 0,
            }
        );
        server_write_frame(
            &mut server3,
            &ResumeFrame::ResumeOk {
                new_epoch: 1,
                new_token: [9u8; 32],
                server_recv_offset: 0,
            },
        )
        .await
        .expect("server resume ok");
        app.write_all(b"x").await.expect("app write after retry");
        assert_eq!(
            next_meaningful_frame(&mut server3).await,
            ResumeFrame::Data {
                payload: b"x".to_vec()
            }
        );
    }

    #[tokio::test]
    async fn promote_commit_switches_to_raw_and_fires_hook() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let promoted = Arc::new(AtomicBool::new(false));
        let hook_flag = Arc::clone(&promoted);
        let mut seed = test_seed();
        seed.on_promoted = Some(Arc::new(move || {
            hook_flag.store(true, Ordering::SeqCst);
        }));
        let (client1, mut server1) = tokio::io::duplex(64 * 1024);
        let queue: FakeFactory = Arc::new(Mutex::new(VecDeque::new()));
        let mut app = spawn_resumable_driver(
            client1,
            seed,
            fake_factory(queue),
            None,
            test_config(Duration::from_secs(30)),
        );
        app.write_all(b"hello").await.expect("app write hello");
        assert_eq!(
            next_meaningful_frame(&mut server1).await,
            ResumeFrame::Data {
                payload: b"hello".to_vec()
            }
        );
        // Server ACKs all C->S bytes, then starts promotion.
        server_write_frame(
            &mut server1,
            &ResumeFrame::Ack {
                cumulative_accepted_offset: 5,
            },
        )
        .await
        .expect("server ack");
        server_write_frame(&mut server1, &ResumeFrame::PromotePrep)
            .await
            .expect("server prep");
        // The client flushes a final ACK for everything received (0).
        assert_eq!(
            next_server_frame(&mut server1).await,
            ResumeFrame::Ack {
                cumulative_accepted_offset: 0
            }
        );
        server_write_frame(&mut server1, &ResumeFrame::PromoteCommit)
            .await
            .expect("server commit");
        assert_eq!(
            next_server_frame(&mut server1).await,
            ResumeFrame::PromoteAck
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            while !promoted.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("on_promoted fired");
        // Raw C->S: unframed bytes after promotion.
        app.write_all(b"raw-up").await.expect("raw up write");
        let mut up = [0u8; 6];
        tokio::time::timeout(Duration::from_secs(5), server1.read_exact(&mut up))
            .await
            .expect("raw up within deadline")
            .expect("raw up read");
        assert_eq!(&up, b"raw-up");
        // Raw S->C.
        server1
            .write_all(b"raw-down")
            .await
            .expect("raw down write");
        read_app(&mut app, b"raw-down").await;
        // Half-close both directions.
        app.shutdown().await.expect("app shutdown");
        let mut byte = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(5), server1.read(&mut byte))
            .await
            .expect("server eof within deadline")
            .expect("server eof read");
        assert_eq!(n, 0, "app shutdown half-closes the raw write side");
        server1.shutdown().await.expect("server shutdown");
        let n = tokio::time::timeout(Duration::from_secs(5), app.read(&mut byte))
            .await
            .expect("app eof within deadline")
            .expect("app eof read");
        assert_eq!(n, 0, "transport EOF ends the promoted read side");
    }

    #[tokio::test]
    async fn promote_abort_on_outer_drop_stays_resumable() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let promoted = Arc::new(AtomicBool::new(false));
        let hook_flag = Arc::clone(&promoted);
        let mut seed = test_seed();
        seed.on_promoted = Some(Arc::new(move || {
            hook_flag.store(true, Ordering::SeqCst);
        }));
        let (client1, mut server1) = tokio::io::duplex(64 * 1024);
        let (client2, mut server2) = tokio::io::duplex(64 * 1024);
        let queue: FakeFactory = Arc::new(Mutex::new(VecDeque::from([client2])));
        let mut app = spawn_resumable_driver(
            client1,
            seed,
            fake_factory(queue),
            None,
            test_config(Duration::from_secs(30)),
        );
        app.write_all(b"hello").await.expect("app write hello");
        assert_eq!(
            next_meaningful_frame(&mut server1).await,
            ResumeFrame::Data {
                payload: b"hello".to_vec()
            }
        );
        server_write_frame(
            &mut server1,
            &ResumeFrame::Data {
                payload: b"world".to_vec(),
            },
        )
        .await
        .expect("server data");
        read_app(&mut app, b"world").await;
        server_write_frame(&mut server1, &ResumeFrame::PromotePrep)
            .await
            .expect("server prep");
        // A final ACK for the 5 received bytes, then the outer drops
        // before any commit: promotion must abort cleanly.
        assert_eq!(
            next_server_frame(&mut server1).await,
            ResumeFrame::Ack {
                cumulative_accepted_offset: 5
            }
        );
        drop(server1);
        let req = next_server_frame(&mut server2).await;
        assert_eq!(
            req,
            ResumeFrame::ResumeReq {
                session_id: SESSION,
                token: TOKEN,
                epoch: 1,
                client_recv_offset: 5,
            }
        );
        server_write_frame(
            &mut server2,
            &ResumeFrame::ResumeOk {
                new_epoch: 1,
                new_token: [9u8; 32],
                server_recv_offset: 0,
            },
        )
        .await
        .expect("server resume ok");
        // The unacknowledged "hello" replays and the flow stays
        // resumable: new traffic flows both ways on the new transport.
        assert_eq!(
            next_meaningful_frame(&mut server2).await,
            ResumeFrame::Data {
                payload: b"hello".to_vec()
            }
        );
        assert!(
            !promoted.load(Ordering::SeqCst),
            "aborted promotion must not fire the hook"
        );
        app.write_all(b"!").await.expect("app write after resume");
        assert_eq!(
            next_meaningful_frame(&mut server2).await,
            ResumeFrame::Data {
                payload: b"!".to_vec()
            }
        );
        server_write_frame(
            &mut server2,
            &ResumeFrame::Data {
                payload: b"again".to_vec(),
            },
        )
        .await
        .expect("server data after resume");
        read_app(&mut app, b"again").await;
    }

    #[tokio::test]
    async fn promote_drains_pending_past_window_before_ack() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let promoted = Arc::new(AtomicBool::new(false));
        let hook_flag = Arc::clone(&promoted);
        let mut seed = test_seed();
        seed.on_promoted = Some(Arc::new(move || {
            hook_flag.store(true, Ordering::SeqCst);
        }));
        let window = usize::try_from(REQUESTED_WINDOW).expect("window fits usize");
        // More than the 32 KiB window: at `PROMOTE_PREP` the tail is
        // stranded in the driver's `pending` buffer, not yet sent.
        let total = window + 21_884;
        let payload: Vec<u8> = (0..total).map(|i| ((i * 31 + 7) % 256) as u8).collect();
        let (client1, mut server1) = tokio::io::duplex(128 * 1024);
        let queue: FakeFactory = Arc::new(Mutex::new(VecDeque::new()));
        let mut app = spawn_resumable_driver(
            client1,
            seed,
            fake_factory(queue),
            None,
            test_config(Duration::from_secs(30)),
        );
        app.write_all(&payload).await.expect("app write payload");
        // The first window reaches the server as DATA; the rest is
        // held in `pending` because the ring is full.
        let mut received: Vec<u8> = Vec::new();
        while received.len() < window {
            match next_server_frame(&mut server1).await {
                ResumeFrame::Data { payload: chunk } => received.extend_from_slice(&chunk),
                other => panic!("expected DATA in first window, got {other:?}"),
            }
        }
        assert_eq!(received, payload[..window], "first window bytes");
        server_write_frame(&mut server1, &ResumeFrame::PromotePrep)
            .await
            .expect("server prep");
        // The client flushes its final ACK and pauses new writes.
        assert_eq!(
            next_server_frame(&mut server1).await,
            ResumeFrame::Ack {
                cumulative_accepted_offset: 0
            }
        );
        // ACKing the first window must make the driver drain the
        // stranded `pending` tail during promotion, before any
        // commit: every remaining byte arrives as DATA now.
        server_write_frame(
            &mut server1,
            &ResumeFrame::Ack {
                cumulative_accepted_offset: u64::try_from(window).expect("window fits u64"),
            },
        )
        .await
        .expect("server ack first window");
        while received.len() < total {
            match next_server_frame(&mut server1).await {
                ResumeFrame::Data { payload: chunk } => received.extend_from_slice(&chunk),
                other => panic!("expected drained DATA, got {other:?}"),
            }
        }
        assert_eq!(
            received, payload,
            "all bytes drained via ACKs before PROMOTE_ACK, zero loss"
        );
        server_write_frame(
            &mut server1,
            &ResumeFrame::Ack {
                cumulative_accepted_offset: u64::try_from(total).expect("total fits u64"),
            },
        )
        .await
        .expect("server ack remainder");
        server_write_frame(&mut server1, &ResumeFrame::PromoteCommit)
            .await
            .expect("server commit");
        assert_eq!(
            next_server_frame(&mut server1).await,
            ResumeFrame::PromoteAck
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            while !promoted.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("on_promoted fired");
        // Raw forwarding still works in both directions afterwards.
        app.write_all(b"raw-up").await.expect("raw up write");
        let mut up = [0u8; 6];
        tokio::time::timeout(Duration::from_secs(5), server1.read_exact(&mut up))
            .await
            .expect("raw up within deadline")
            .expect("raw up read");
        assert_eq!(&up, b"raw-up");
        server1
            .write_all(b"raw-down")
            .await
            .expect("raw down write");
        read_app(&mut app, b"raw-down").await;
    }

    #[tokio::test]
    async fn promote_does_not_starve_acks_when_app_pending_buffer_full() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let promoted = Arc::new(AtomicBool::new(false));
        let hook_flag = Arc::clone(&promoted);
        let mut seed = test_seed();
        seed.on_promoted = Some(Arc::new(move || {
            hook_flag.store(true, Ordering::SeqCst);
        }));
        let window = usize::try_from(REQUESTED_WINDOW).expect("window fits usize");
        let (client1, mut server1) = tokio::io::duplex(256 * 1024);
        let queue: FakeFactory = Arc::new(Mutex::new(VecDeque::new()));
        let mut app = spawn_resumable_driver(
            client1,
            seed,
            fake_factory(queue),
            None,
            test_config(Duration::from_secs(30)),
        );

        // Client has an unacked upload chunk in the ring so post-commit
        // MUST receive the server's ACK before sending PROMOTE_ACK.
        let upload = b"hello-upload";
        app.write_all(upload).await.expect("app write upload");
        assert_eq!(
            next_server_frame(&mut server1).await,
            ResumeFrame::Data {
                payload: upload.to_vec()
            }
        );

        // Enter `promote()` first while `pending_app_data` is empty (just
        // like in production: `active_inner` stops pulling frames once
        // the backlog hits `app_pending_cap()`).
        server_write_frame(&mut server1, &ResumeFrame::PromotePrep)
            .await
            .expect("server prep");
        assert_eq!(
            next_server_frame(&mut server1).await,
            ResumeFrame::Ack {
                cumulative_accepted_offset: 0
            }
        );

        // Now, inside `promote()`, fill `data_tx` (DATA_CHANNEL_CAP = 8)
        // without reading from `app`.
        let mut expected_down = Vec::new();
        for i in 0..DATA_CHANNEL_CAP {
            let b = [u8::try_from(i).expect("small index")];
            expected_down.extend_from_slice(&b);
            server_write_frame(
                &mut server1,
                &ResumeFrame::Data {
                    payload: b.to_vec(),
                },
            )
            .await
            .expect("fill data_tx");
        }
        let mut recv_offset = u64::try_from(DATA_CHANNEL_CAP).expect("cap fits u64");
        // Fill `pending_app_data` up to `app_pending_cap()` (granted_window).
        let chunk_a = vec![0xA1u8; 16 * 1024];
        let chunk_b = vec![0xB2u8; window - chunk_a.len()];
        expected_down.extend_from_slice(&chunk_a);
        expected_down.extend_from_slice(&chunk_b);
        server_write_frame(&mut server1, &ResumeFrame::Data { payload: chunk_a })
            .await
            .expect("fill pending chunk a");
        server_write_frame(&mut server1, &ResumeFrame::Data { payload: chunk_b })
            .await
            .expect("fill pending chunk b");
        recv_offset += u64::try_from(window).expect("window fits u64");

        // Wait until the driver has ACKed all server DATA (meaning
        // `pending_app_bytes == app_pending_cap()`).
        loop {
            match next_server_frame(&mut server1).await {
                ResumeFrame::Ack {
                    cumulative_accepted_offset,
                } if cumulative_accepted_offset == recv_offset => break,
                ResumeFrame::Ack { .. } => {}
                other => panic!("expected ACK while filling pending, got {other:?}"),
            }
        }

        // Neither pre-commit `PROMOTE_COMMIT` nor post-commit delayed `ACK`
        // may be starved by the full `pending_app_data` buffer.
        let start = Instant::now();
        server_write_frame(&mut server1, &ResumeFrame::PromoteCommit)
            .await
            .expect("server commit");
        // Delayed ACK arrives after the reader task handed off to FrameReader.
        tokio::time::sleep(Duration::from_millis(50)).await;
        server_write_frame(
            &mut server1,
            &ResumeFrame::Ack {
                cumulative_accepted_offset: u64::try_from(upload.len()).expect("len fits u64"),
            },
        )
        .await
        .expect("server delayed ack");

        // Promotion must finish promptly (well under the 1.7 s post-commit limit).
        let ack = tokio::time::timeout(Duration::from_secs(1), read_frame(&mut server1))
            .await
            .expect("PROMOTE_ACK starved by full pending_app_data")
            .expect("frame read io")
            .expect("PROMOTE_ACK present");
        assert_eq!(ack, ResumeFrame::PromoteAck);
        assert!(
            start.elapsed() < Duration::from_millis(1_000),
            "promotion took too long: {:?}",
            start.elapsed()
        );
        tokio::time::timeout(Duration::from_secs(1), async {
            while !promoted.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("on_promoted fired");

        // Every buffered byte must still arrive in exact order once app reads.
        read_app(&mut app, &expected_down).await;
    }

    #[tokio::test]
    async fn promote_exits_cleanly_on_mutual_fin_and_drains_buffered_data() {
        let (client1, mut server1) = tokio::io::duplex(64 * 1024);
        let queue: FakeFactory = Arc::new(Mutex::new(VecDeque::new()));
        let queue_check = Arc::clone(&queue);
        let mut cfg = test_config(Duration::from_secs(30));
        cfg.promote_timeout = Duration::from_secs(30);
        let mut app = spawn_resumable_driver(client1, test_seed(), fake_factory(queue), None, cfg);

        let reply = b"final-reply-during-mutual-fin";
        server_write_frame(
            &mut server1,
            &ResumeFrame::Data {
                payload: reply.to_vec(),
            },
        )
        .await
        .expect("server data");
        assert_eq!(
            next_server_frame(&mut server1).await,
            ResumeFrame::Ack {
                cumulative_accepted_offset: u64::try_from(reply.len()).expect("len fits u64"),
            }
        );

        // App shuts down write half -> client sends FIN (`self.fin_sent = true`).
        app.shutdown().await.expect("app shutdown");
        assert_eq!(
            next_server_frame(&mut server1).await,
            ResumeFrame::Fin { final_offset: 0 }
        );

        // Server sends PROMOTE_PREP, then FIN (mutual FIN inside promote()).
        let start = Instant::now();
        server_write_frame(&mut server1, &ResumeFrame::PromotePrep)
            .await
            .expect("server prep");
        assert_eq!(
            next_server_frame(&mut server1).await,
            ResumeFrame::Ack {
                cumulative_accepted_offset: u64::try_from(reply.len()).expect("len fits u64"),
            }
        );
        server_write_frame(
            &mut server1,
            &ResumeFrame::Fin {
                final_offset: u64::try_from(reply.len()).expect("len fits u64"),
            },
        )
        .await
        .expect("server fin");

        // Buffered reply + clean EOF must arrive promptly without waiting for
        // `promote_timeout` (30 s) or attempting a RESUME_REQ.
        read_app(&mut app, reply).await;
        let mut eof = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(1), app.read(&mut eof))
            .await
            .expect("EOF after mutual FIN timed out")
            .expect("EOF read ok");
        assert_eq!(n, 0, "expected clean EOF after mutual FIN");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "driver stalled in promote(): {:?}",
            start.elapsed()
        );
        assert!(
            queue_check.lock().expect("queue lock").is_empty(),
            "must not attempt RESUME_REQ after mutual FIN"
        );
    }

    #[tokio::test]
    async fn sessions_full_denied_fallback_does_not_poison_negative_cache() {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        server_write_frame(
            &mut server,
            &ResumeFrame::OpenDenied {
                reason: OPEN_DENIED_SESSIONS_FULL,
            },
        )
        .await
        .expect("write sessions full");
        let response = read_open_response(&mut client).await;
        assert_eq!(
            response,
            OpenResponse::Denied {
                reason: OPEN_DENIED_SESSIONS_FULL
            }
        );
        assert_eq!(open_action(&response), OpenAction::FallbackVision);
        assert!(
            !fallback_should_cache_negative(&response),
            "SessionsFull must not poison the negative cache"
        );
        // Mirror the caller decision on a fresh cache: no entry.
        let cache = ResumeCapabilityCache::new();
        if fallback_should_cache_negative(&response) {
            cache.mark_unsupported(
                "203.0.113.10:443".parse().expect("endpoint"),
                DEFAULT_NEGATIVE_TTL,
                Instant::now(),
            );
        }
        assert!(cache.is_empty());
        // Contrast: Disabled and protocol rejects do cache, transient
        // transport failures do not.
        assert!(fallback_should_cache_negative(&OpenResponse::Denied {
            reason: OPEN_DENIED_DISABLED
        }));
        assert!(fallback_should_cache_negative(&OpenResponse::Reject));
        assert!(!fallback_should_cache_negative(&OpenResponse::Transient));
    }

    #[tokio::test]
    async fn drain_pending_aligns_tls_records_after_64kib_and_never_splits_plaintext() {
        fn tls_app_record(body_len: usize) -> Vec<u8> {
            let mut rec = Vec::with_capacity(TLS_RECORD_HEADER_LEN + body_len);
            rec.push(0x17);
            rec.extend_from_slice(&[0x03, 0x03]);
            rec.extend_from_slice(&(body_len as u16).to_be_bytes());
            rec.resize(TLS_RECORD_HEADER_LEN + body_len, 0x42);
            rec
        }

        async fn collect_frame_sizes(stream_bytes: &[u8]) -> (Vec<usize>, bool) {
            let (client_io, mut peer_io) = tokio::io::duplex(64 * 1024);
            let (read_half, write_half) = tokio::io::split(client_io);
            let (_cmd_tx, cmd_rx) = mpsc::channel(CMD_CHANNEL_CAP);
            let (data_tx, _data_rx) = mpsc::channel(DATA_CHANNEL_CAP);
            let mut driver = ResumeDriver {
                session_id: SESSION,
                token: Zeroizing::new(TOKEN),
                epoch: 0,
                client_recv_offset: 0,
                ring: ReplayRing::new(),
                c2s_boundary: InnerRecordBoundary::default(),
                granted_window: u64::from(REQUESTED_WINDOW),
                factory: || async { Err::<tokio::io::DuplexStream, _>(io::Error::other("unused")) },
                _fut: PhantomData,
                cfg: test_config(Duration::from_secs(2)),
                cmd_rx,
                data_tx,
                write_waker: Arc::new(Mutex::new(None)),
                path_rx: None,
                initial_transport: None,
                write_half: Some(write_half),
                frame_rx: None,
                reader_handle: None,
                on_promoted: None,
                pending: stream_bytes.to_vec(),
                pending_off: 0,
                pending_app_data: VecDeque::new(),
                pending_app_bytes: 0,
                app_write_closed: false,
                fin_sent: false,
                peer_fin: false,
                eof_sent: false,
                frame_rx_closed: false,
            };
            drop(read_half);

            let mut sizes = Vec::new();
            let mut tracker = InnerRecordBoundary::default();
            let mut saw_aligned_after_64k = false;
            while driver.pending_off < driver.pending.len() {
                assert!(driver.drain_pending().await.is_ok(), "drain_pending failed");
                // Read every DATA frame written by this drain step and ACK it.
                while !driver.ring.is_empty() {
                    match read_frame(&mut peer_io).await.expect("read frame") {
                        Some(ResumeFrame::Data { payload }) => {
                            let len = payload.len();
                            sizes.push(len);
                            tracker.feed(&payload);
                            if driver.ring.base_offset() + (len as u64) >= C2S_ALIGN_AFTER_BYTES
                                && tracker.at_boundary()
                            {
                                saw_aligned_after_64k = true;
                            }
                            let next_ack = driver.ring.base_offset() + len as u64;
                            driver.ring.ack(next_ack).expect("ack");
                        }
                        other => panic!("unexpected frame: {other:?}"),
                    }
                }
            }
            (sizes, saw_aligned_after_64k)
        }

        // 1. Short multi-record TLS upload (< 64 KiB): never split at record edges.
        let mut short_tls = Vec::new();
        for _ in 0..4 {
            short_tls.extend_from_slice(&tls_app_record(1_000));
        }
        let (short_sizes, _) = collect_frame_sizes(&short_tls).await;
        assert_eq!(short_sizes, vec![short_tls.len()]);

        // 2. Sustained 16,406 B TLS 1.3 records: unaligned below 64 KiB,
        //    then aligned to exact record boundaries past 64 KiB.
        let mut bulk_tls = Vec::new();
        for _ in 0..8 {
            bulk_tls.extend_from_slice(&tls_app_record(16_384 + 17));
        }
        let (bulk_sizes, saw_aligned) = collect_frame_sizes(&bulk_tls).await;
        assert!(
            saw_aligned,
            "bulk TLS 1.3 frames must align to record boundaries after 64 KiB: {bulk_sizes:?}"
        );
        assert_eq!(&bulk_sizes[..4], &[16_384, 16_384, 16_384, 16_384]);
        // Frame 5 finishes record 4 (88 B remaining), then record 5 aligns as
        // (16_384, 22), and record 6 fills the 32 KiB window as (16_274, 132)
        // because 88 + 16_384 + 22 + 16_274 == 32_768.
        assert_eq!(bulk_sizes[4], 88);
        assert_eq!(&bulk_sizes[5..9], &[16_384, 22, 16_274, 132]);
        assert_eq!(bulk_sizes.iter().sum::<usize>(), bulk_tls.len());

        // 3. Plaintext stream: never splits below MAX_PAYLOAD_LEN.
        let plaintext = vec![b'A'; 128 * 1024];
        let (plain_sizes, _) = collect_frame_sizes(&plaintext).await;
        assert!(
            plain_sizes.iter().all(|&s| s == MAX_PAYLOAD_LEN),
            "plaintext must not split below MAX_PAYLOAD_LEN: {plain_sizes:?}"
        );
    }
}

// End-to-end fallback against a real loopback beam server that does
// not speak `beam-resume-v1` yet (the stock-server shape): the resume
// attempt is rejected at the VLESS flow check, and the entry point
// must deliver the buffered initial payload over stock Vision, then
// negative-cache the endpoint so the next dial goes straight there.
#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod stock_fallback_tests {
    use super::*;
    use crate::address::Address;
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    const SERVER_SECRET: [u8; 32] = [0x37; 32];
    const USER_ID: [u8; 16] = [0xaa; 16];
    const SHORT_ID_HEX: &str = "0123456789abcdef";
    const COVER_SNI: &str = "whatsapp.net";
    const TEST_TIMEOUT: Duration = Duration::from_secs(15);

    fn server_public_key() -> [u8; 32] {
        crate::reality::auth::x25519_public_key(&SERVER_SECRET).expect("test public key")
    }

    fn test_server_config() -> Arc<crate::tls::server::TlsServerConfig> {
        Arc::new(
            crate::tls::server::TlsServerConfig::new(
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
                crate::tls::TLS_RECORD_HEADER_LEN + crate::tls::MAX_RECORD_LEN,
                USER_ID,
            )
            .expect("server config"),
        )
    }

    async fn start_beam() -> (
        SocketAddr,
        Arc<Mutex<Vec<SocketAddr>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind beam");
        let addr = listener.local_addr().expect("beam addr");
        let peers = Arc::new(Mutex::new(Vec::new()));
        let task = tokio::spawn({
            let config = test_server_config();
            let peers = Arc::clone(&peers);
            async move {
                loop {
                    let (sock, peer) = match listener.accept().await {
                        Ok(accepted) => accepted,
                        Err(_) => break,
                    };
                    peers.lock().expect("peers").push(peer);
                    let config = Arc::clone(&config);
                    tokio::spawn(async move {
                        let _ = crate::tls::server::handle_connection(sock, config).await;
                    });
                }
            }
        });
        (addr, peers, task)
    }

    async fn start_echo_target() -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind echo");
        let port = listener.local_addr().expect("echo addr").port();
        let task = tokio::spawn(async move {
            loop {
                let (mut sock, _) = match listener.accept().await {
                    Ok(accepted) => accepted,
                    Err(_) => break,
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16 * 1024];
                    loop {
                        let count = match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(count) => count,
                        };
                        if sock.write_all(&buf[..count]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (port, task)
    }

    fn client_config(server_addr: SocketAddr) -> BeamClientConfig {
        let reality =
            crate::reality::RealityClientConfig::new(server_public_key(), SHORT_ID_HEX, COVER_SNI)
                .expect("reality");
        let mut config = BeamClientConfig::new(server_addr, reality, USER_ID);
        config.handshake_timeout = Duration::from_secs(5);
        config
    }

    #[tokio::test]
    async fn stock_server_without_resume_falls_back_to_vision_with_initial() {
        timeout(TEST_TIMEOUT, async {
            let (addr, peers, server_task) = start_beam().await;
            let (echo_port, echo_task) = start_echo_target().await;
            let pool = RealityPool::new(2, super::super::pool::DEFAULT_POOL_TTL);
            let config = client_config(addr);
            let destination = NetLocation {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: echo_port,
            };
            let (_path_tx, path_rx) = watch::channel(0u64);

            let (mut stream, _) = connect_tcp_resumable_or_vision(
                &config,
                destination.clone(),
                &pool,
                b"ping-payload",
                Some(path_rx),
            )
            .await
            .expect("fallback dial");
            assert!(
                matches!(stream, BeamTcpStream::Vision(_)),
                "stock fallback must be a Vision stream"
            );
            assert!(!stream.is_resumable());

            stream.write_all(b"second").await.expect("echo write");
            let mut back = vec![0u8; 18];
            stream.read_exact(&mut back).await.expect("echo read");
            assert_eq!(
                back, b"ping-payloadsecond",
                "initial payload delivered once"
            );
            stream.shutdown().await.expect("shutdown");
            drop(stream);

            // The rejected resume attempt plus the Vision fallback =
            // two server connections so far. The endpoint is now
            // negatively cached, so the next dial adds exactly one.
            let before = peers.lock().expect("peers").len();
            assert_eq!(before, 2, "resume attempt + vision fallback: {before}");

            let (_path_tx2, path_rx2) = watch::channel(0u64);
            let (mut stream, _) = connect_tcp_resumable_or_vision(
                &config,
                destination,
                &pool,
                b"two",
                Some(path_rx2),
            )
            .await
            .expect("cached fallback dial");
            assert!(matches!(stream, BeamTcpStream::Vision(_)));
            stream.write_all(b"!").await.expect("echo write 2");
            let mut back = vec![0u8; 4];
            stream.read_exact(&mut back).await.expect("echo read 2");
            assert_eq!(back, b"two!");
            drop(stream);

            let after = peers.lock().expect("peers").len();
            assert_eq!(after, before + 1, "negative cache skips the resume attempt");

            server_task.abort();
            echo_task.abort();
        })
        .await
        .expect("test timed out");
    }
}
