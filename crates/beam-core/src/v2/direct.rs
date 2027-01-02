//! Beam v2 Bulk-Direct dedicated channel.
//!
//! A `Direct` connection authenticates with the normal `AuthHello` using
//! channel tag 3, exchanges one `DirectOpen` / `DirectAck` frame, then carries
//! a single raw TCP byte stream with no Beam frame headers. On Linux the server
//! upgrades eligible connections to kTLS and relays with `splice(2)` when the
//! shared pipe-page budget allows; when the kTLS pre-check
//! fails before touching the socket, or no pipe budget is available, it falls
//! back to a userspace TLS 1.3 relay on the same connection.

use std::collections::HashMap;
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::pin::Pin;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
#[cfg(target_os = "linux")]
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_rustls::client::TlsStream as ClientTlsStream;
use tokio_rustls::server::TlsStream as ServerTlsStream;

use super::MAX_TARGET_LEN;
use super::client::{V2ClientConfig, V2ClientError, V2Session, read_frame_record_bounded};
use super::frame::{
    ChannelKind, DirectAckCode, Frame, FrameError, MAX_ENCODED_FRAME_LEN, TargetAddr,
    encode_frame_prefixed, read_frame_max, write_frame,
};
use super::server::{
    V2ServerConfig, apply_push_keepalive, dial_tcp, tcp_stream_idle_timeout_for_port,
};
use super::socket_budget::SocketBudgetGuard;

/// Write-unit cap for client kTLS TX (exact) and each server kTLS relay
/// direction (soft cap with at most one final pipe chunk overshoot).
///
/// rustls' AES-128-GCM `confidentiality_limit` is `1 << 24` records. Keeping
/// Linux kTLS at 12,000,000 write units leaves over 4.6M units of headroom
/// below that limit even when post-limit server partial drains overshoot by
/// at most `pipe_size` write units (131,072 for a 128 KiB pipe).
/// Userspace Direct relies on rustls automatic TLS 1.3 `KeyUpdate` and has no
/// byte, record, or lifetime cap.
pub const DIRECT_KTLS_MAX_RECORDS: u64 = 12_000_000;

/// Maximum destinations remembered in the temporary huge-target table.
pub(crate) const MAX_HUGE_TARGETS: usize = 256;
/// Lifetime of a temporary huge-target mark.
pub(crate) const HUGE_TARGET_TTL: Duration = Duration::from_secs(5 * 60);

const MAX_DIRECT_OPEN_FRAME_LEN: usize = 1 + 1 + 1 + MAX_TARGET_LEN + 2;
const DIRECT_TLS_RECORD_BYTES: u64 = 16 * 1024;
const DIRECT_COPY_BUFFER: usize = 16 * 1024;
const DIRECT_SHUTDOWN_TIMEOUT_CAP: Duration = Duration::from_secs(30);

/// Bounded, timer-free table of destinations temporarily routed to `Bulk`.
///
/// Entries expire lazily after [`HUGE_TARGET_TTL`]. The table holds at most
/// [`MAX_HUGE_TARGETS`] entries and evicts the earliest expiry when full.
#[derive(Debug, Default)]
pub(crate) struct HugeTargetTable {
    entries: Mutex<HashMap<TargetAddr, Instant>>,
}

impl HugeTargetTable {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn is_huge(&self, target: &TargetAddr) -> bool {
        self.is_huge_at(target, Instant::now())
    }

    fn is_huge_at(&self, target: &TargetAddr, now: Instant) -> bool {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match entries.get(target).copied() {
            Some(expiry) if now < expiry => true,
            Some(_) => {
                entries.remove(target);
                false
            }
            None => false,
        }
    }

    pub(crate) fn mark(&self, target: &TargetAddr) {
        self.mark_at(target, Instant::now());
    }

    fn mark_at(&self, target: &TargetAddr, now: Instant) {
        let expiry = now.checked_add(HUGE_TARGET_TTL).unwrap_or(now);
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        entries.retain(|_, entry_expiry| *entry_expiry > now);
        if !entries.contains_key(target)
            && entries.len() >= MAX_HUGE_TARGETS
            && let Some(oldest) = entries
                .iter()
                .min_by_key(|(_, entry_expiry)| **entry_expiry)
                .map(|(key, _)| key.clone())
        {
            entries.remove(&oldest);
        }
        entries.insert(target.clone(), expiry);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    #[cfg(test)]
    fn clear(&self) {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
    }
}
/// Preferred splice pipe size for each direction of a Direct kTLS relay.
///
/// 128 KiB reduces per-flow buffering and measured better for multi-flow and
/// upload traffic within the pipe-page budget than 256K/512K/1M.
#[cfg(target_os = "linux")]
const DIRECT_KTLS_PIPE_SIZE: usize = 128 * 1024;

/// Pipe pages reserved for other pipes owned by the same uid, mirroring
/// `relay::pipe_size_for_budget`'s 1024-page reserve.
#[cfg(target_os = "linux")]
const DIRECT_KTLS_PIPE_RESERVE_PAGES: u64 = 1024;

/// Fallback soft pipe-page limit when sysctl read/parse fails, matching the
/// `beam` binary's `DEFAULT_PIPE_USER_PAGES_SOFT` (16384 pages).
#[cfg(target_os = "linux")]
const DIRECT_KTLS_FALLBACK_SOFT_PAGES: u64 = 16_384;

/// Process-wide Direct kTLS pipe-page budget and atomic reservation counter.
#[cfg(target_os = "linux")]
struct DirectKtlsPipePool {
    max_pages: u64,
    page_size: u64,
    reserved_pages: AtomicU64,
}

#[cfg(target_os = "linux")]
impl DirectKtlsPipePool {
    fn from_soft_pages(soft_pages: Option<u64>, page_size: u64) -> Self {
        let max_pages = match soft_pages {
            Some(0) => u64::MAX,
            None => DIRECT_KTLS_FALLBACK_SOFT_PAGES.saturating_sub(DIRECT_KTLS_PIPE_RESERVE_PAGES),
            Some(pages) => pages.saturating_sub(DIRECT_KTLS_PIPE_RESERVE_PAGES),
        };
        Self {
            max_pages,
            page_size: page_size.max(1),
            reserved_pages: AtomicU64::new(0),
        }
    }

    fn try_reserve(&self) -> Option<DirectKtlsReservation<'_>> {
        loop {
            let used = self.reserved_pages.load(Ordering::Acquire);
            let remaining = self.max_pages.saturating_sub(used);
            let (pipe_size, pages) = direct_ktls_pipe_fit(remaining, self.page_size)?;
            let next = used.checked_add(pages)?;
            if self
                .reserved_pages
                .compare_exchange_weak(used, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(DirectKtlsReservation {
                    pool: Some(self),
                    pages,
                    pipe_size,
                    _shared_permit: None,
                });
            }
        }
    }

    #[cfg(test)]
    fn max_pages(&self) -> u64 {
        self.max_pages
    }

    #[cfg(test)]
    fn reserved_pages(&self) -> u64 {
        self.reserved_pages.load(Ordering::Acquire)
    }
}

/// Selects the largest power-of-two two-direction pipe size that fits.
#[cfg(target_os = "linux")]
fn direct_ktls_pipe_fit(remaining_pages: u64, page_size: u64) -> Option<(usize, u64)> {
    let page = page_size.max(1);
    let mut pipe_size = DIRECT_KTLS_PIPE_SIZE;
    loop {
        let pipe_bytes = u64::try_from(pipe_size).ok()?;
        let pages_per_pipe = pipe_bytes.div_ceil(page).max(1);
        let paired_pages = pages_per_pipe.saturating_mul(2);
        if remaining_pages >= paired_pages {
            return Some((pipe_size, paired_pages));
        }
        if pipe_size <= crate::relay::MIN_PIPE_SIZE {
            return None;
        }
        pipe_size /= 2;
    }
}

/// Held for the kTLS relay lifetime; dropping releases the pipe reservation.
#[cfg(target_os = "linux")]
struct DirectKtlsReservation<'a> {
    pool: Option<&'a DirectKtlsPipePool>,
    pages: u64,
    pipe_size: usize,
    _shared_permit: Option<OwnedSemaphorePermit>,
}

#[cfg(target_os = "linux")]
impl DirectKtlsReservation<'_> {
    fn pipe_size(&self) -> usize {
        self.pipe_size
    }

    #[cfg(test)]
    fn pages(&self) -> u64 {
        self.pages
    }
}

#[cfg(target_os = "linux")]
impl Drop for DirectKtlsReservation<'_> {
    fn drop(&mut self) {
        if let Some(pool) = self.pool {
            let _ =
                pool.reserved_pages
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                        Some(current.saturating_sub(self.pages))
                    });
        }
    }
}

/// Uses the shared splice pipe size capped at the Direct target.
#[cfg(target_os = "linux")]
fn direct_ktls_shared_pipe_size(shared_pipe_size: usize) -> Option<usize> {
    let capped = shared_pipe_size.min(DIRECT_KTLS_PIPE_SIZE);
    let minimum = crate::relay::MIN_PIPE_SIZE;
    if capped < minimum || !minimum.is_power_of_two() {
        return None;
    }
    let mut size = minimum;
    while size <= capped / 2 {
        size *= 2;
    }
    Some(size)
}

/// Reserves the shared splice budget, or the local page pool standalone.
#[cfg(target_os = "linux")]
fn reserve_direct_ktls_budget<'a>(
    shared: Option<(&Arc<Semaphore>, usize)>,
    local_pool: &'a DirectKtlsPipePool,
) -> Option<DirectKtlsReservation<'a>> {
    if let Some((permits, shared_pipe_size)) = shared {
        let pipe_size = direct_ktls_shared_pipe_size(shared_pipe_size)?;
        let permit = Arc::clone(permits).try_acquire_many_owned(2).ok()?;
        return Some(DirectKtlsReservation {
            pool: None,
            pages: 0,
            pipe_size,
            _shared_permit: Some(permit),
        });
    }
    local_pool.try_reserve()
}

/// Returns the process-wide Direct kTLS pipe pool initialized once.
#[cfg(target_os = "linux")]
fn direct_ktls_pool() -> &'static DirectKtlsPipePool {
    static POOL: std::sync::OnceLock<DirectKtlsPipePool> = std::sync::OnceLock::new();
    POOL.get_or_init(|| {
        let soft_pages = beam_sys::pipe_user_pages_soft();
        let page_size = beam_sys::page_size();
        let pool = DirectKtlsPipePool::from_soft_pages(soft_pages, page_size);
        tracing::debug!(
            soft_pages = ?soft_pages,
            page_size,
            max_pages = pool.max_pages,
            "direct kTLS local pipe budget"
        );
        pool
    })
}

fn record_count_for_bytes(bytes: usize) -> u64 {
    if bytes == 0 {
        return 0;
    }
    u64::try_from(bytes)
        .unwrap_or(u64::MAX)
        .div_ceil(DIRECT_TLS_RECORD_BYTES)
}

fn record_write_allowance(records: u64) -> usize {
    usize::try_from(records.saturating_mul(DIRECT_TLS_RECORD_BYTES)).unwrap_or(usize::MAX)
}

/// Errors returned while opening a dedicated `Direct` stream.
#[derive(Debug, thiserror::Error)]
pub enum DirectError {
    /// The server explicitly answered `DirectAck::Unsupported`. Callers may
    /// apply the long "Direct unsupported" cooldown and fall back to the
    /// `Bulk` mux without recording an outage failure.
    #[error("direct channel unsupported")]
    Unsupported,
    /// The connection closed, reset, or rejected authentication before
    /// `AuthAck`, or closed, reset, broke pipe, or aborted before a valid
    /// `DirectAck` after `AuthAck` (a v3-like server, bad authentication, or
    /// a transient network close). Callers should fall back to the `Bulk` mux
    /// with a short cooldown. Auth failures still fail authentication on that
    /// mux.
    #[error("direct channel closed before authentication or direct acknowledgment")]
    Ambiguous,
    /// The server answered `DirectAck::Limit` (per-user direct cap or huge
    /// target after a kTLS cap), or the target was already marked huge locally
    /// before dialing. Callers mark the target huge and fall back to the
    /// `Bulk` mux, with no global cooldown or outage failure.
    #[error("direct channel limit reached or target temporarily marked huge")]
    Limit,
    /// The server rejected the target or could not dial it.
    #[error("direct target rejected")]
    Rejected,
    /// The local target address was invalid.
    #[error("invalid direct target")]
    InvalidTarget,
    /// Connection, authentication, handshake, or frame failure.
    #[error(transparent)]
    Client(#[from] V2ClientError),
}

impl DirectError {
    /// Returns whether the server explicitly does not offer Direct.
    #[must_use]
    pub const fn is_unsupported(&self) -> bool {
        matches!(self, Self::Unsupported)
    }
}

fn direct_ack_timeout(config: &V2ClientConfig) -> Duration {
    config.io_timeout.saturating_add(config.handshake_timeout)
}

fn validate_direct_target(target: &TargetAddr) -> Result<(), DirectError> {
    let mut wire = Vec::new();
    encode_frame_prefixed(
        &Frame::DirectOpen {
            target: target.clone(),
        },
        &mut wire,
    )
    .map_err(|_| DirectError::InvalidTarget)
}

fn is_handshake_close(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::ConnectionReset
            | ErrorKind::UnexpectedEof
            | ErrorKind::BrokenPipe
            | ErrorKind::ConnectionAborted
    )
}

fn map_pre_ack_error(error: V2ClientError) -> DirectError {
    match error {
        V2ClientError::Io(error) if is_handshake_close(&error) => DirectError::Ambiguous,
        V2ClientError::Frame(FrameError::Io(error)) if is_handshake_close(&error) => {
            DirectError::Ambiguous
        }
        other => DirectError::Client(other),
    }
}

fn map_pre_ack_frame_error(error: FrameError) -> DirectError {
    match error {
        FrameError::Io(error) if is_handshake_close(&error) => DirectError::Ambiguous,
        other => DirectError::Client(V2ClientError::Frame(other)),
    }
}

fn map_direct_ack_frame(frame: Frame) -> Result<(), DirectError> {
    frame
        .validate_for_channel(ChannelKind::Direct)
        .map_err(|error| DirectError::Client(V2ClientError::Frame(error)))?;
    match frame {
        Frame::DirectAck {
            ok: true,
            code: DirectAckCode::Ok,
        } => Ok(()),
        Frame::DirectAck {
            code: DirectAckCode::Unsupported,
            ..
        } => Err(DirectError::Unsupported),
        Frame::DirectAck {
            code: DirectAckCode::Limit,
            ..
        } => Err(DirectError::Limit),
        Frame::DirectAck {
            code: DirectAckCode::Rejected,
            ..
        } => Err(DirectError::Rejected),
        Frame::DirectAck {
            code: DirectAckCode::Ok,
            ..
        } => Err(DirectError::Client(V2ClientError::Frame(
            FrameError::InvalidDirectAck,
        ))),
        _ => Err(DirectError::Client(V2ClientError::UnexpectedFrame)),
    }
}

fn map_direct_connect_error(error: V2ClientError) -> DirectError {
    match error {
        V2ClientError::AuthRejected => DirectError::Ambiguous,
        other => map_pre_ack_error(other),
    }
}

/// Opens a dedicated `Direct` stream to `target` at `server_addr`.
pub async fn open_direct_tcp(
    server_addr: SocketAddr,
    config: &V2ClientConfig,
    target: TargetAddr,
) -> Result<V2DirectTcpStream, DirectError> {
    open_direct_tcp_candidates([server_addr], config, target).await
}

/// Opens a dedicated `Direct` stream using Happy Eyeballs candidate dialing.
pub async fn open_direct_tcp_candidates<I>(
    candidates: I,
    config: &V2ClientConfig,
    target: TargetAddr,
) -> Result<V2DirectTcpStream, DirectError>
where
    I: IntoIterator<Item = SocketAddr>,
{
    validate_direct_target(&target)?;
    // A target that hit the kTLS cap recently resumes through the Bulk mux.
    if config.is_huge_target(&target) {
        return Err(DirectError::Limit);
    }
    let open = Frame::DirectOpen {
        target: target.clone(),
    };
    let (mut session, extra_sent) = match V2Session::connect_candidates_pipelined(
        candidates,
        config,
        super::frame::ChannelKind::Direct,
        &open,
    )
    .await
    {
        Ok(session) => session,
        // An older v3 server rejects the unknown channel byte exactly like a
        // failed authentication: it closes silently. A peer reset, abort, or
        // EOF during the TLS handshake is also ambiguous, so the caller falls
        // back to the Bulk mux with only a short backoff. Real dial failures,
        // timeouts, and certificate/TLS protocol errors stay distinct; auth
        // rejection maps here for the v3-like silent-close fallback.
        Err(error) => return Err(map_direct_connect_error(error)),
    };
    if !extra_sent {
        session.send(&open).await.map_err(map_pre_ack_error)?;
    }

    let (mut tls_stream, ktls_ulp_attached, socket_guard) = session
        .into_direct_tls_stream()
        .map_err(DirectError::Client)?;
    let ack_result = tokio::time::timeout(direct_ack_timeout(config), async {
        let (tcp, connection) = tls_stream.get_mut();
        read_frame_record_bounded(tcp, connection, MAX_ENCODED_FRAME_LEN).await
    })
    .await
    .map_err(|_| DirectError::Client(V2ClientError::Timeout))?
    .map_err(map_pre_ack_frame_error)?;
    let Some(ack) = ack_result else {
        return Err(DirectError::Ambiguous);
    };
    match map_direct_ack_frame(ack) {
        Ok(()) => {}
        Err(DirectError::Limit) => {
            // The server capped this target (including huge-target marking)
            // or the per-user direct slot; skip Direct for this target until
            // the temporary mark expires.
            config.mark_huge_target(&target);
            return Err(DirectError::Limit);
        }
        Err(error) => return Err(error),
    }

    let stream = maybe_upgrade_client_to_ktls(tls_stream, config, ktls_ulp_attached)?;
    Ok(V2DirectTcpStream::new(
        stream,
        target,
        Arc::clone(&config.huge_targets),
        socket_guard,
    ))
}

enum ClientDirectTransport {
    Tls(Box<ClientTlsStream<TcpStream>>),
    #[cfg(target_os = "linux")]
    Ktls(TcpStream),
    Closed,
    #[cfg(all(test, target_os = "linux"))]
    PendingForTest,
}

/// Raw TCP byte stream carried by a `Direct` connection after `DirectAck::Ok`.
pub struct V2DirectTcpStream {
    stream: ClientDirectTransport,
    write_closed: bool,
    read_eof: bool,
    records_written: u64,
    ktls_record_limit: u64,
    failed: Option<&'static str>,
    target: TargetAddr,
    huge_targets: Arc<HugeTargetTable>,
    _socket_guard: Option<SocketBudgetGuard>,
}

impl std::fmt::Debug for V2DirectTcpStream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("V2DirectTcpStream")
            .field("write_closed", &self.write_closed)
            .field("read_eof", &self.read_eof)
            .finish_non_exhaustive()
    }
}

impl V2DirectTcpStream {
    fn new(
        stream: ClientDirectTransport,
        target: TargetAddr,
        huge_targets: Arc<HugeTargetTable>,
        socket_guard: Option<SocketBudgetGuard>,
    ) -> Self {
        Self {
            stream,
            write_closed: false,
            read_eof: false,
            records_written: 0,
            ktls_record_limit: DIRECT_KTLS_MAX_RECORDS,
            failed: None,
            target,
            huge_targets,
            _socket_guard: socket_guard,
        }
    }

    /// Returns true when this stream's write half is closed.
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        self.write_closed
    }

    /// Returns true when this stream uses Linux kTLS.
    #[doc(hidden)]
    #[must_use]
    pub fn uses_kernel_tls(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            matches!(self.stream, ClientDirectTransport::Ktls(_))
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    fn is_ktls(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            matches!(self.stream, ClientDirectTransport::Ktls(_))
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    fn failed_error(&self) -> Option<io::Error> {
        self.failed.map(io::Error::other)
    }

    fn ktls_record_cap_reached(&mut self) -> io::Error {
        self.huge_targets.mark(&self.target);
        self.failed = Some("direct kTLS record cap reached");
        self.write_closed = true;
        let old = std::mem::replace(&mut self.stream, ClientDirectTransport::Closed);
        self._socket_guard = None;
        #[cfg(target_os = "linux")]
        if let ClientDirectTransport::Ktls(tcp) = &old {
            let _ = tcp.set_zero_linger();
        }
        drop(old);
        io::Error::other("direct kTLS record cap reached")
    }
}

impl AsyncRead for V2DirectTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(error) = this.failed_error() {
            return Poll::Ready(Err(error));
        }
        if buf.remaining() == 0 || this.read_eof {
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        let polled = match &mut this.stream {
            ClientDirectTransport::Tls(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
            #[cfg(target_os = "linux")]
            ClientDirectTransport::Ktls(stream) => Pin::new(stream).poll_read(cx, buf),
            ClientDirectTransport::Closed => {
                Poll::Ready(Err(io::Error::other("direct stream closed")))
            }
            #[cfg(all(test, target_os = "linux"))]
            ClientDirectTransport::PendingForTest => Poll::Pending,
        };
        match polled {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                let added = buf.filled().len().saturating_sub(before);
                if added == 0 {
                    this.read_eof = true;
                }
                Poll::Ready(Ok(()))
            }
            // A kTLS server ends its write side with a bare TCP FIN and no
            // close_notify; rustls reports that FIN as UnexpectedEof.
            Poll::Ready(Err(error)) if error.kind() == ErrorKind::UnexpectedEof => {
                this.read_eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        }
    }
}

impl AsyncWrite for V2DirectTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(error) = this.failed_error() {
            return Poll::Ready(Err(error));
        }
        if this.write_closed {
            return Poll::Ready(Err(io::Error::new(
                ErrorKind::BrokenPipe,
                "direct stream write half is closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let ktls = this.is_ktls();
        if ktls && this.records_written >= this.ktls_record_limit {
            return Poll::Ready(Err(this.ktls_record_cap_reached()));
        }
        let allowed = if ktls {
            record_write_allowance(this.ktls_record_limit - this.records_written).min(buf.len())
        } else {
            buf.len()
        };
        let polled = match &mut this.stream {
            ClientDirectTransport::Tls(stream) => {
                Pin::new(stream.as_mut()).poll_write(cx, &buf[..allowed])
            }
            #[cfg(target_os = "linux")]
            ClientDirectTransport::Ktls(stream) => Pin::new(stream).poll_write(cx, &buf[..allowed]),
            ClientDirectTransport::Closed => {
                Poll::Ready(Err(io::Error::other("direct stream closed")))
            }
            #[cfg(all(test, target_os = "linux"))]
            ClientDirectTransport::PendingForTest => Poll::Pending,
        };
        match polled {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(written)) => {
                if ktls {
                    this.records_written = this
                        .records_written
                        .saturating_add(record_count_for_bytes(written));
                }
                Poll::Ready(Ok(written))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(error) = this.failed_error() {
            return Poll::Ready(Err(error));
        }
        if this.write_closed {
            return Poll::Ready(Ok(()));
        }
        match &mut this.stream {
            ClientDirectTransport::Tls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
            #[cfg(target_os = "linux")]
            ClientDirectTransport::Ktls(stream) => Pin::new(stream).poll_flush(cx),
            ClientDirectTransport::Closed => {
                Poll::Ready(Err(io::Error::other("direct stream closed")))
            }
            #[cfg(all(test, target_os = "linux"))]
            ClientDirectTransport::PendingForTest => Poll::Pending,
        }
    }

    /// Half-closes the raw TCP write side after flushing pending TLS records.
    ///
    /// Direct mode uses a bare TCP FIN instead of `close_notify`, because a
    /// Linux kTLS receive path cannot accept TLS alert records after the raw
    /// switch.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(error) = this.failed_error() {
            return Poll::Ready(Err(error));
        }
        if this.write_closed {
            return Poll::Ready(Ok(()));
        }
        let flushed = match &mut this.stream {
            ClientDirectTransport::Tls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
            #[cfg(target_os = "linux")]
            ClientDirectTransport::Ktls(stream) => Pin::new(stream).poll_flush(cx),
            ClientDirectTransport::Closed => {
                return Poll::Ready(Err(io::Error::other("direct stream closed")));
            }
            #[cfg(all(test, target_os = "linux"))]
            ClientDirectTransport::PendingForTest => Poll::Pending,
        };
        match flushed {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
        }
        let shutdown = match &mut this.stream {
            ClientDirectTransport::Tls(stream) => {
                let (tcp, _connection) = stream.as_mut().get_mut();
                Pin::new(tcp).poll_shutdown(cx)
            }
            #[cfg(target_os = "linux")]
            ClientDirectTransport::Ktls(tcp) => Pin::new(tcp).poll_shutdown(cx),
            ClientDirectTransport::Closed => {
                return Poll::Ready(Err(io::Error::other("direct stream closed")));
            }
            #[cfg(all(test, target_os = "linux"))]
            ClientDirectTransport::PendingForTest => Poll::Pending,
        };
        match shutdown {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                this.write_closed = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) if error.kind() == ErrorKind::NotConnected => {
                this.write_closed = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        }
    }
}

/// Handles one authenticated `Direct` connection on the server.
pub(crate) async fn run_direct_connection(
    mut tls_stream: ServerTlsStream<TcpStream>,
    config: std::sync::Arc<V2ServerConfig>,
    user_name: &str,
) {
    let first = match tokio::time::timeout(
        config.handshake_timeout,
        read_frame_max(&mut tls_stream, MAX_DIRECT_OPEN_FRAME_LEN),
    )
    .await
    {
        Ok(Ok(Some(frame))) => frame,
        _ => return,
    };
    let Frame::DirectOpen { target } = first else {
        return;
    };
    if config.huge_targets.is_huge(&target) {
        let _ = send_direct_ack(
            &mut tls_stream,
            DirectAckCode::Limit,
            config.handshake_timeout,
        )
        .await;
        let _ = tokio::time::timeout(config.handshake_timeout, tls_stream.shutdown()).await;
        return;
    }

    let Some(_slot) = config.try_acquire_direct_slot(user_name) else {
        let _ = send_direct_ack(
            &mut tls_stream,
            DirectAckCode::Limit,
            config.handshake_timeout,
        )
        .await;
        let _ = tokio::time::timeout(config.handshake_timeout, tls_stream.shutdown()).await;
        return;
    };

    let target_port = match &target {
        TargetAddr::Ipv4(_, port) | TargetAddr::Domain(_, port) => *port,
    };
    let target_stream = match dial_tcp(&target, &config).await {
        Ok(stream) => stream,
        Err(_) => {
            let _ = send_direct_ack(
                &mut tls_stream,
                DirectAckCode::Rejected,
                config.handshake_timeout,
            )
            .await;
            let _ = tokio::time::timeout(config.handshake_timeout, tls_stream.shutdown()).await;
            return;
        }
    };
    apply_push_keepalive(&target_stream, target_port);
    let idle_timeout = tcp_stream_idle_timeout_for_port(config.idle_timeout, target_port);

    // Upgrade before DirectAck so the peer cannot send application data or a
    // FIN before kTLS is installed. Linux rejects TCP_ULP once the socket has
    // left ESTABLISHED, which would otherwise break a fast client half-close.
    match maybe_upgrade_to_ktls(tls_stream, &config) {
        Some(DirectTransport::Tls(mut tls_stream)) => {
            if send_direct_ack(&mut tls_stream, DirectAckCode::Ok, config.handshake_timeout)
                .await
                .is_err()
            {
                return;
            }
            run_userspace_direct_relay(*tls_stream, target_stream, idle_timeout).await;
        }
        #[cfg(target_os = "linux")]
        Some(DirectTransport::Ktls(mut tcp, reservation)) => {
            if send_direct_ack_ktls(&mut tcp, DirectAckCode::Ok, config.handshake_timeout)
                .await
                .is_err()
            {
                drop(reservation);
                return;
            }
            run_ktls_direct_relay(
                tcp,
                target_stream,
                &target,
                idle_timeout,
                reservation,
                &config.huge_targets,
            )
            .await;
        }
        None => {}
    }
}

#[cfg(target_os = "linux")]
async fn send_direct_ack_ktls(
    tcp: &mut TcpStream,
    code: DirectAckCode,
    handshake_timeout: Duration,
) -> Result<(), ()> {
    let ack = Frame::DirectAck {
        ok: code == DirectAckCode::Ok,
        code,
    };
    let mut wire = Vec::with_capacity(16);
    encode_frame_prefixed(&ack, &mut wire).map_err(|_| ())?;
    match tokio::time::timeout(handshake_timeout, async {
        tcp.write_all(&wire).await?;
        tcp.flush().await
    })
    .await
    {
        Ok(Ok(())) => Ok(()),
        _ => Err(()),
    }
}

async fn send_direct_ack(
    tls_stream: &mut ServerTlsStream<TcpStream>,
    code: DirectAckCode,
    handshake_timeout: Duration,
) -> Result<(), ()> {
    let ack = Frame::DirectAck {
        ok: code == DirectAckCode::Ok,
        code,
    };
    match tokio::time::timeout(handshake_timeout, write_frame(tls_stream, &ack)).await {
        Ok(Ok(())) => Ok(()),
        _ => Err(()),
    }
}

enum DirectTransport {
    Tls(Box<ServerTlsStream<TcpStream>>),
    #[cfg(target_os = "linux")]
    Ktls(TcpStream, DirectKtlsReservation<'static>),
}

#[cfg(target_os = "linux")]
pub(crate) fn ktls_probe() -> bool {
    beam_sys::probe_ktls_support()
}

#[cfg(target_os = "linux")]
fn ktls_supported_suite(suite: rustls::CipherSuite) -> bool {
    matches!(suite, rustls::CipherSuite::TLS13_AES_128_GCM_SHA256)
}

#[cfg(target_os = "linux")]
fn ktls_client_supported_suite(suite: rustls::CipherSuite) -> bool {
    matches!(suite, rustls::CipherSuite::TLS13_AES_128_GCM_SHA256)
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug)]
struct KtlsPrecheckState {
    probe_available: bool,
    secret_extraction_enabled: bool,
    ticket_received: bool,
    handshaking: bool,
    wants_write: bool,
    suite: Option<rustls::CipherSuite>,
    plaintext_pending: bool,
    tls_output_pending: bool,
    peer_closed: bool,
    first_chunk_would_block: bool,
}

#[cfg(target_os = "linux")]
fn ktls_precheck_passes_with(
    state: KtlsPrecheckState,
    suite_supported: fn(rustls::CipherSuite) -> bool,
) -> bool {
    state.probe_available
        && state.secret_extraction_enabled
        && state.ticket_received
        && !state.handshaking
        && !state.wants_write
        && state.suite.is_some_and(suite_supported)
        && !state.plaintext_pending
        && !state.tls_output_pending
        && !state.peer_closed
        && state.first_chunk_would_block
}

#[cfg(all(test, target_os = "linux"))]
fn ktls_precheck_passes(state: KtlsPrecheckState) -> bool {
    ktls_precheck_passes_with(state, ktls_supported_suite)
}

#[cfg(all(test, target_os = "linux"))]
fn ktls_client_precheck_passes(state: KtlsPrecheckState) -> bool {
    ktls_precheck_passes_with(state, ktls_client_supported_suite)
}

#[cfg(target_os = "linux")]
fn ktls_connection_precheck<Data>(
    connection: &mut rustls::ConnectionCommon<Data>,
    probe_available: bool,
    secret_extraction_enabled: bool,
    ticket_received: bool,
    suite_supported: fn(rustls::CipherSuite) -> bool,
) -> bool {
    let handshaking = connection.is_handshaking();
    let wants_write = connection.wants_write();
    let suite = connection
        .negotiated_cipher_suite()
        .map(|suite| suite.suite());
    if !probe_available
        || !secret_extraction_enabled
        || handshaking
        || wants_write
        || !suite.is_some_and(suite_supported)
    {
        return false;
    }
    // Drain any complete buffered records before the handoff, then require no
    // pending plaintext, no queued TLS output, and no peer close. rustls
    // 0.23.46 dangerous_extract_secrets() returns the record-layer sequence
    // numbers after these decrypted records and does not inspect its private
    // deframer buffer; callers must never install kTLS after feeding a partial
    // TLS record into rustls. The Direct client reads AuthAck and DirectAck
    // with read_frame_record_bounded(), which feeds only complete records, and
    // a successful handshake leaves no bytes after Server Finished in the
    // deframer. Ciphertext still queued on the socket starts at the next record
    // boundary and is decrypted by kTLS with the extracted rx sequence.
    let Ok(state) = connection.process_new_packets() else {
        return false;
    };
    let first_chunk_would_block = matches!(
        connection.reader().into_first_chunk(),
        Err(error) if error.kind() == ErrorKind::WouldBlock
    );
    ktls_precheck_passes_with(
        KtlsPrecheckState {
            probe_available,
            secret_extraction_enabled,
            ticket_received,
            handshaking,
            wants_write,
            suite,
            plaintext_pending: state.plaintext_bytes_to_read() != 0,
            tls_output_pending: state.tls_bytes_to_write() != 0 || connection.wants_write(),
            peer_closed: state.peer_has_closed(),
            first_chunk_would_block,
        },
        suite_supported,
    )
}

#[cfg(target_os = "linux")]
fn ktls_precheck(tls_stream: &mut ServerTlsStream<TcpStream>, config: &V2ServerConfig) -> bool {
    let (_, connection) = tls_stream.get_mut();
    let connection: &mut rustls::ConnectionCommon<_> = connection;
    ktls_connection_precheck(
        connection,
        ktls_probe(),
        config.tls.enable_secret_extraction,
        true,
        ktls_supported_suite,
    )
}

#[cfg(target_os = "linux")]
fn ktls_client_precheck(
    tls_stream: &mut ClientTlsStream<TcpStream>,
    config: &V2ClientConfig,
) -> bool {
    let (_, connection) = tls_stream.get_mut();
    let ticket_received = connection.tls13_tickets_received() >= 1;
    let connection: &mut rustls::ConnectionCommon<_> = connection;
    ktls_connection_precheck(
        connection,
        ktls_probe(),
        config.tls.enable_secret_extraction,
        ticket_received,
        ktls_client_supported_suite,
    )
}

#[cfg(target_os = "linux")]
fn split_aes_gcm_iv(iv: &[u8]) -> Option<([u8; 8], [u8; 4])> {
    let bytes: [u8; 12] = iv.try_into().ok()?;
    let mut salt = [0u8; 4];
    salt.copy_from_slice(&bytes[..4]);
    let mut implicit_iv = [0u8; 8];
    implicit_iv.copy_from_slice(&bytes[4..]);
    Some((implicit_iv, salt))
}

#[cfg(target_os = "linux")]
fn ktls_cipher_from_secret(
    secret: rustls::ConnectionTrafficSecrets,
) -> Option<beam_sys::KtlsCipher> {
    match secret {
        rustls::ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
            let key: [u8; 16] = key.as_ref().try_into().ok()?;
            let (implicit_iv, salt) = split_aes_gcm_iv(iv.as_ref())?;
            Some(beam_sys::KtlsCipher::Aes128Gcm {
                key,
                iv: implicit_iv,
                salt,
            })
        }
        rustls::ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
            let key: [u8; 32] = key.as_ref().try_into().ok()?;
            let (implicit_iv, salt) = split_aes_gcm_iv(iv.as_ref())?;
            Some(beam_sys::KtlsCipher::Aes256Gcm {
                key,
                iv: implicit_iv,
                salt,
            })
        }
        rustls::ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
            let key: [u8; 32] = key.as_ref().try_into().ok()?;
            let iv: [u8; 12] = iv.as_ref().try_into().ok()?;
            Some(beam_sys::KtlsCipher::ChaCha20Poly1305 { key, iv })
        }
        _ => None,
    }
}

#[cfg(target_os = "linux")]
fn build_ktls_keys(secrets: rustls::ExtractedSecrets) -> Option<beam_sys::KtlsKeys> {
    let rx_cipher = ktls_cipher_from_secret(secrets.rx.1)?;
    let tx_cipher = ktls_cipher_from_secret(secrets.tx.1)?;
    Some(beam_sys::KtlsKeys {
        tx: tx_cipher,
        tx_seq: secrets.tx.0,
        rx: rx_cipher,
        rx_seq: secrets.rx.0,
    })
}

#[cfg(target_os = "linux")]
fn maybe_upgrade_to_ktls(
    mut tls_stream: ServerTlsStream<TcpStream>,
    config: &V2ServerConfig,
) -> Option<DirectTransport> {
    use std::os::fd::AsRawFd;

    if !config.ktls {
        return Some(DirectTransport::Tls(Box::new(tls_stream)));
    }
    let Some(reservation) =
        reserve_direct_ktls_budget(config.direct_splice_budget(), direct_ktls_pool())
    else {
        tracing::debug!("direct kTLS pipe budget unavailable; using userspace TLS");
        return Some(DirectTransport::Tls(Box::new(tls_stream)));
    };
    if !ktls_precheck(&mut tls_stream, config) {
        drop(reservation);
        return Some(DirectTransport::Tls(Box::new(tls_stream)));
    }
    let (tcp, connection) = tls_stream.into_inner();
    let secrets = match connection.dangerous_extract_secrets() {
        Ok(secrets) => secrets,
        Err(error) => {
            tracing::debug!(%error, "kTLS secret extraction failed; closing direct connection");
            return None;
        }
    };
    let Some(keys) = build_ktls_keys(secrets) else {
        tracing::debug!("unsupported kTLS cipher suite; closing direct connection");
        return None;
    };
    match beam_sys::install_tls13_ktls(tcp.as_raw_fd(), &keys) {
        Ok(()) => {
            drop(keys);
            Some(DirectTransport::Ktls(tcp, reservation))
        }
        Err(error) => {
            // A partial install (TLS_TX set, TLS_RX failed) must never fall
            // back to userspace TLS on the same socket. Dropping `tcp` closes
            // it immediately.
            tracing::debug!(%error, "kTLS install failed; closing direct connection");
            drop(keys);
            drop(tcp);
            None
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn maybe_upgrade_to_ktls(
    tls_stream: ServerTlsStream<TcpStream>,
    _config: &V2ServerConfig,
) -> Option<DirectTransport> {
    Some(DirectTransport::Tls(Box::new(tls_stream)))
}

#[cfg(target_os = "linux")]
fn install_client_ktls_or_close(
    tcp: TcpStream,
    install: impl FnOnce(std::os::fd::RawFd) -> Result<(), beam_sys::KtlsError>,
) -> Result<TcpStream, ()> {
    use std::os::fd::AsRawFd;
    match install(tcp.as_raw_fd()) {
        Ok(()) => Ok(tcp),
        Err(error) => {
            // A partial install (TLS_TX set, TLS_RX failed) must never fall
            // back to userspace TLS on the same socket. Dropping `tcp` closes
            // it immediately.
            tracing::debug!(%error, "client kTLS install failed; closing direct connection");
            drop(tcp);
            Err(())
        }
    }
}

#[cfg(target_os = "linux")]
fn maybe_upgrade_client_to_ktls(
    mut tls_stream: ClientTlsStream<TcpStream>,
    config: &V2ClientConfig,
    ktls_ulp_attached: bool,
) -> Result<ClientDirectTransport, DirectError> {
    if !config.ktls || !ktls_probe() || !config.tls.enable_secret_extraction || !ktls_ulp_attached {
        return Ok(ClientDirectTransport::Tls(Box::new(tls_stream)));
    }
    if !ktls_client_precheck(&mut tls_stream, config) {
        return Ok(ClientDirectTransport::Tls(Box::new(tls_stream)));
    }
    let (tcp, connection) = tls_stream.into_inner();
    let secrets = match connection.dangerous_extract_secrets() {
        Ok(secrets) => secrets,
        Err(error) => {
            tracing::debug!(%error, "client kTLS secret extraction failed; closing direct connection");
            drop(tcp);
            return Err(DirectError::Client(V2ClientError::Io(io::Error::other(
                "direct kTLS secret extraction failed",
            ))));
        }
    };
    let Some(keys) = build_ktls_keys(secrets) else {
        tracing::debug!("unsupported client kTLS cipher suite; closing direct connection");
        drop(tcp);
        return Err(DirectError::Client(V2ClientError::Io(io::Error::other(
            "direct kTLS cipher suite unsupported",
        ))));
    };
    let tcp = match install_client_ktls_or_close(tcp, |fd| {
        beam_sys::install_tls13_ktls_keys(fd, &keys)
    }) {
        Ok(tcp) => tcp,
        Err(()) => {
            drop(keys);
            return Err(DirectError::Client(V2ClientError::Io(io::Error::other(
                "direct kTLS install failed",
            ))));
        }
    };
    drop(keys);
    Ok(ClientDirectTransport::Ktls(tcp))
}

#[cfg(not(target_os = "linux"))]
fn maybe_upgrade_client_to_ktls(
    tls_stream: ClientTlsStream<TcpStream>,
    _config: &V2ClientConfig,
    _ktls_ulp_attached: bool,
) -> Result<ClientDirectTransport, DirectError> {
    Ok(ClientDirectTransport::Tls(Box::new(tls_stream)))
}

#[cfg(target_os = "linux")]
fn clone_splice_fds(
    source: &TcpStream,
    sink: &TcpStream,
) -> io::Result<(std::os::fd::OwnedFd, std::os::fd::OwnedFd)> {
    use std::os::fd::AsRawFd;
    let source = beam_sys::try_clone_fd(source.as_raw_fd())?;
    let sink = beam_sys::try_clone_fd(sink.as_raw_fd())?;
    Ok((source, sink))
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum KtlsRelayOutcome {
    Completed,
    RecordLimit,
}

#[cfg(target_os = "linux")]
async fn run_ktls_direct_relay(
    client: TcpStream,
    target: TcpStream,
    target_addr: &TargetAddr,
    idle_timeout: Duration,
    reservation: DirectKtlsReservation<'static>,
    huge_targets: &HugeTargetTable,
) {
    let pipe_size = reservation.pipe_size();
    let _reservation = reservation;
    run_ktls_direct_relay_with_limit(
        client,
        target,
        target_addr,
        idle_timeout,
        DIRECT_KTLS_MAX_RECORDS,
        pipe_size,
        huge_targets,
    )
    .await;
}

#[cfg(target_os = "linux")]
async fn run_ktls_direct_relay_with_limit(
    client: TcpStream,
    target: TcpStream,
    target_addr: &TargetAddr,
    idle_timeout: Duration,
    record_limit: u64,
    pipe_size: usize,
    huge_targets: &HugeTargetTable,
) -> KtlsRelayOutcome {
    use std::os::fd::AsRawFd;

    use crate::relay::{RelayActivity, RelayConfig, copy_one_way_async_with_write_limit_signal};

    enum DirectionError {
        RecordLimit,
        Io(io::Error),
    }

    let client_fd = client.as_raw_fd();
    let target_fd = target.as_raw_fd();
    let relay_config = RelayConfig::new()
        .with_idle_timeout(idle_timeout)
        .with_max_writes(Some(record_limit))
        .with_shutdown_timeout(idle_timeout.min(DIRECT_SHUTDOWN_TIMEOUT_CAP))
        .with_pipe_size(pipe_size);
    let activity = RelayActivity::new();
    let write_limit_signal = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let up = async {
        let (source, sink) = clone_splice_fds(&client, &target).map_err(DirectionError::Io)?;
        let stats = copy_one_way_async_with_write_limit_signal(
            source,
            sink,
            &relay_config,
            Some(&activity),
            &write_limit_signal,
        )
        .await
        .map_err(DirectionError::Io)?;
        if stats.write_limit_reached {
            Err(DirectionError::RecordLimit)
        } else {
            Ok(())
        }
    };
    let down = async {
        let (source, sink) = clone_splice_fds(&target, &client).map_err(DirectionError::Io)?;
        let stats = copy_one_way_async_with_write_limit_signal(
            source,
            sink,
            &relay_config,
            Some(&activity),
            &write_limit_signal,
        )
        .await
        .map_err(DirectionError::Io)?;
        if stats.write_limit_reached {
            Err(DirectionError::RecordLimit)
        } else {
            Ok(())
        }
    };

    let outcome = match tokio::try_join!(up, down) {
        Ok(_) => KtlsRelayOutcome::Completed,
        Err(DirectionError::RecordLimit) => KtlsRelayOutcome::RecordLimit,
        Err(DirectionError::Io(error)) => {
            if write_limit_signal.load(std::sync::atomic::Ordering::Acquire) {
                // A sibling error cancelled the capped direction while its
                // final drain was blocked. The cap still wins.
                tracing::debug!(%error, "direct kTLS relay sibling error after record cap");
                KtlsRelayOutcome::RecordLimit
            } else {
                // A post-Ack TLS control record appears here as a kTLS read
                // error (for example splice EINVAL), or an idle/shutdown
                // deadline elapsed. Close both sides instead of risking
                // key-state desync.
                tracing::debug!(%error, "direct kTLS relay ended with error/idle");
                let _ = beam_sys::shutdown_write(client_fd);
                let _ = beam_sys::shutdown_write(target_fd);
                KtlsRelayOutcome::Completed
            }
        }
    };
    if outcome == KtlsRelayOutcome::RecordLimit {
        huge_targets.mark(target_addr);
        tracing::debug!(
            ?target_addr,
            record_limit,
            "direct kTLS relay reached record cap; marking target huge"
        );
        // Abort both sides with RST instead of presenting a clean FIN.
        let _ = client.set_zero_linger();
        let _ = target.set_zero_linger();
    }
    outcome
}

#[cfg(any(target_os = "linux", target_os = "android"))]
type SocketHold = std::os::fd::OwnedFd;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
type SocketHold = ();

#[cfg(any(target_os = "linux", target_os = "android"))]
fn capture_raw_fd(stream: &TcpStream) -> Option<i32> {
    use std::os::fd::AsRawFd;
    Some(stream.as_raw_fd())
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn capture_raw_fd(_stream: &TcpStream) -> Option<i32> {
    None
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn hold_socket(stream: &TcpStream) -> Option<SocketHold> {
    use std::os::fd::AsRawFd;
    beam_sys::try_clone_fd(stream.as_raw_fd()).ok()
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn hold_socket(_stream: &TcpStream) -> Option<SocketHold> {
    None
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn shutdown_raw_fd(fd: Option<i32>) -> bool {
    match fd {
        Some(fd) => beam_sys::shutdown_write(fd).is_ok(),
        None => false,
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn shutdown_raw_fd(_fd: Option<i32>) -> bool {
    false
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn shutdown_held(hold: &Option<SocketHold>) {
    use std::os::fd::AsRawFd;
    if let Some(hold) = hold {
        let _ = beam_sys::shutdown_write(hold.as_raw_fd());
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn shutdown_held(_hold: &Option<SocketHold>) {}

#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::relay::RelayActivity;

#[cfg(not(any(target_os = "linux", target_os = "android")))]
struct RelayActivity {
    started: Instant,
    last_us: std::sync::atomic::AtomicU64,
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
impl RelayActivity {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            last_us: std::sync::atomic::AtomicU64::new(0),
        }
    }

    fn touch(&self) {
        let us = u64::try_from(
            Instant::now()
                .saturating_duration_since(self.started)
                .as_micros(),
        )
        .unwrap_or(u64::MAX);
        self.last_us
            .fetch_max(us, std::sync::atomic::Ordering::Release);
    }

    fn elapsed_at(&self, now: Instant) -> Option<Duration> {
        let now_us = u64::try_from(now.saturating_duration_since(self.started).as_micros())
            .unwrap_or(u64::MAX);
        let last_us = self.last_us.load(std::sync::atomic::Ordering::Acquire);
        Some(Duration::from_micros(now_us.saturating_sub(last_us)))
    }
}

async fn run_userspace_direct_relay(
    tls_stream: ServerTlsStream<TcpStream>,
    target: TcpStream,
    idle_timeout: Duration,
) {
    let client_raw_fd = capture_raw_fd(tls_stream.get_ref().0);
    let client_hold = hold_socket(tls_stream.get_ref().0);
    let target_hold = hold_socket(&target);
    let (mut client_read, mut client_write) = tokio::io::split(tls_stream);
    let (mut target_read, mut target_write) = target.into_split();
    let activity = RelayActivity::new();
    let shutdown_timeout = idle_timeout.min(DIRECT_SHUTDOWN_TIMEOUT_CAP);

    let up = async {
        copy_one_way_plain(&mut client_read, &mut target_write, idle_timeout, &activity).await?;
        shutdown_async_writer(&mut target_write, shutdown_timeout).await
    };
    let down = async {
        copy_one_way_plain(&mut target_read, &mut client_write, idle_timeout, &activity).await?;
        if !shutdown_raw_fd(client_raw_fd) {
            shutdown_async_writer(&mut client_write, shutdown_timeout).await?;
        }
        Ok::<(), io::Error>(())
    };

    match tokio::try_join!(up, down) {
        Ok(_) => {}
        Err(error) => {
            tracing::debug!(%error, "direct userspace relay ended with error/idle");
            shutdown_held(&client_hold);
            shutdown_held(&target_hold);
        }
    }
}

async fn shutdown_async_writer<W: AsyncWrite + Unpin>(
    writer: &mut W,
    shutdown_timeout: Duration,
) -> io::Result<()> {
    match tokio::time::timeout(shutdown_timeout, writer.shutdown()).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error))
            if matches!(
                error.kind(),
                ErrorKind::BrokenPipe
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::NotConnected
            ) =>
        {
            Ok(())
        }
        Ok(Err(error)) => Err(error),
        Err(_) => Err(io::Error::new(
            ErrorKind::TimedOut,
            "direct relay shutdown timed out",
        )),
    }
}

fn next_wait(idle_timeout: Duration, activity: &RelayActivity) -> io::Result<Duration> {
    let now = Instant::now();
    let elapsed = activity.elapsed_at(now).unwrap_or_default();
    if elapsed >= idle_timeout {
        return Err(io::Error::new(
            ErrorKind::TimedOut,
            "direct stream idle timeout",
        ));
    }
    let wait = idle_timeout - elapsed;
    if wait.is_zero() {
        return Err(io::Error::new(ErrorKind::TimedOut, "direct stream timeout"));
    }
    Ok(wait)
}

async fn read_with_idle<R: AsyncRead + Unpin>(
    reader: &mut R,
    buffer: &mut [u8],
    idle_timeout: Duration,
    activity: &RelayActivity,
) -> io::Result<Option<usize>> {
    loop {
        let wait = next_wait(idle_timeout, activity)?;
        match tokio::time::timeout(wait, reader.read(buffer)).await {
            Ok(Ok(0)) => return Ok(None),
            Ok(Ok(read)) => return Ok(Some(read)),
            Ok(Err(error)) if error.kind() == ErrorKind::UnexpectedEof => return Ok(None),
            Ok(Err(error)) if error.kind() == ErrorKind::Interrupted => continue,
            Ok(Err(error)) => return Err(error),
            Err(_) => continue,
        }
    }
}

async fn write_all_with_idle<W: AsyncWrite + Unpin>(
    writer: &mut W,
    mut data: &[u8],
    idle_timeout: Duration,
    activity: &RelayActivity,
) -> io::Result<()> {
    while !data.is_empty() {
        let wait = next_wait(idle_timeout, activity)?;
        match tokio::time::timeout(wait, writer.write(data)).await {
            Ok(Ok(0)) => {
                return Err(io::Error::new(
                    ErrorKind::WriteZero,
                    "direct relay write returned zero",
                ));
            }
            Ok(Ok(written)) => {
                data = &data[written..];
                activity.touch();
            }
            Ok(Err(error)) if error.kind() == ErrorKind::Interrupted => continue,
            Ok(Err(error)) => return Err(error),
            Err(_) => continue,
        }
    }
    Ok(())
}

async fn flush_with_idle<W: AsyncWrite + Unpin>(
    writer: &mut W,
    idle_timeout: Duration,
    activity: &RelayActivity,
) -> io::Result<()> {
    loop {
        let wait = next_wait(idle_timeout, activity)?;
        match tokio::time::timeout(wait, writer.flush()).await {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(error)) if error.kind() == ErrorKind::Interrupted => continue,
            Ok(Err(error)) => return Err(error),
            Err(_) => continue,
        }
    }
}

async fn copy_one_way_plain<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
    idle_timeout: Duration,
    activity: &RelayActivity,
) -> io::Result<()> {
    let mut buffer = [0u8; DIRECT_COPY_BUFFER];
    loop {
        let Some(read) = read_with_idle(reader, &mut buffer, idle_timeout, activity).await? else {
            break;
        };
        if read == 0 {
            break;
        }
        activity.touch();
        write_all_with_idle(writer, &buffer[..read], idle_timeout, activity).await?;
        activity.touch();
    }
    flush_with_idle(writer, idle_timeout, activity).await
}

#[cfg(test)]
mod huge_target_tests {
    use std::net::Ipv4Addr;
    use std::time::{Duration, Instant};

    use super::{HUGE_TARGET_TTL, HugeTargetTable, MAX_HUGE_TARGETS};
    use crate::v2::frame::TargetAddr;

    #[test]
    fn huge_table_keys_ipv4_expires_and_stays_bounded() {
        let table = HugeTargetTable::new();
        let start = Instant::now();
        let a = TargetAddr::Ipv4(Ipv4Addr::new(192, 0, 2, 1), 443);
        let b = TargetAddr::Ipv4(Ipv4Addr::new(192, 0, 2, 1), 8443);
        table.mark_at(&a, start);
        assert!(table.is_huge_at(&a, start + Duration::from_secs(1)));
        assert!(!table.is_huge_at(&b, start + Duration::from_secs(1)));
        assert!(!table.is_huge_at(&a, start + HUGE_TARGET_TTL));
        assert_eq!(table.len(), 0, "expired entry must be removed lazily");

        for index in 0..MAX_HUGE_TARGETS + 20 {
            let target = TargetAddr::Ipv4(
                Ipv4Addr::new(198, 51, 100, 1),
                1000 + u16::try_from(index).unwrap_or(0),
            );
            table.mark_at(&target, start + Duration::from_millis(index as u64));
        }
        assert_eq!(table.len(), MAX_HUGE_TARGETS);
        let first = TargetAddr::Ipv4(Ipv4Addr::new(198, 51, 100, 1), 1000);
        let last = TargetAddr::Ipv4(
            Ipv4Addr::new(198, 51, 100, 1),
            1000 + u16::try_from(MAX_HUGE_TARGETS + 19).unwrap(),
        );
        let now = start + Duration::from_millis((MAX_HUGE_TARGETS + 20) as u64);
        assert!(
            !table.is_huge_at(&first, now),
            "oldest entry must be evicted"
        );
        assert!(table.is_huge_at(&last, now));
        assert!(table.len() <= MAX_HUGE_TARGETS);
    }
}

#[cfg(test)]
mod server_huge_tests {
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use zeroize::Zeroizing;

    use super::{DirectError, open_direct_tcp};
    use crate::v2::AUTH_KEY_LEN;
    use crate::v2::auth::{IdentityStore, UserIdentity};
    use crate::v2::client::V2ClientConfig;
    use crate::v2::frame::TargetAddr;
    use crate::v2::server::{V2ServerConfig, handle_connection};
    use crate::v2::tls::{build_client_config_pinned, build_server_config, generate_self_signed};

    fn test_key(seed: u8) -> [u8; AUTH_KEY_LEN] {
        let mut key = [0u8; AUTH_KEY_LEN];
        for (index, byte) in key.iter_mut().enumerate() {
            *byte = seed.wrapping_add((index as u8).wrapping_mul(7));
        }
        key
    }

    #[tokio::test]
    async fn premarked_huge_client_target_returns_limit_before_dialing() {
        let key = test_key(0x55);
        let (cert, _private_key) = generate_self_signed("whatsapp.net").expect("cert");
        let client = V2ClientConfig::new(
            build_client_config_pinned(cert).expect("client tls"),
            "whatsapp.net",
            Zeroizing::new(key),
        );
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443);
        client.mark_huge_target(&target);
        let error = open_direct_tcp(
            "127.0.0.1:9".parse().expect("dead server addr"),
            &client,
            target.clone(),
        )
        .await
        .expect_err("pre-marked huge target must fail before dial");
        assert!(matches!(error, DirectError::Limit), "{error:?}");
        assert!(client.is_huge_target(&target));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_huge_target_gets_limit_without_dial_and_recovers_after_ttl() {
        let key = test_key(0x41);
        let (cert, private_key) = generate_self_signed("whatsapp.net").expect("cert");
        let server_tls = build_server_config(cert.clone(), private_key).expect("server tls");
        let identities = Arc::new(
            IdentityStore::from_identities(vec![UserIdentity {
                name: "alice".to_owned(),
                key: Zeroizing::new(key),
            }])
            .expect("identities"),
        );
        let server_config =
            Arc::new(V2ServerConfig::new(server_tls, identities).with_allow_private_egress(true));
        let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind target");
        let target = TargetAddr::Ipv4(
            Ipv4Addr::LOCALHOST,
            target_listener.local_addr().expect("target addr").port(),
        );
        server_config.huge_targets.mark(&target);
        let server_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind server");
        let server_addr = server_listener.local_addr().expect("server addr");
        let server_task_config = Arc::clone(&server_config);
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = server_listener.accept().await else {
                    break;
                };
                let config = Arc::clone(&server_task_config);
                tokio::spawn(async move {
                    let _ = handle_connection(stream, config).await;
                });
            }
        });

        let client = V2ClientConfig::new(
            build_client_config_pinned(cert).expect("client tls"),
            "whatsapp.net",
            Zeroizing::new(key),
        );
        let error = open_direct_tcp(server_addr, &client, target.clone())
            .await
            .expect_err("huge target must receive DirectAck(Limit)");
        assert!(matches!(error, DirectError::Limit), "{error:?}");
        assert!(client.is_huge_target(&target));
        assert!(
            tokio::time::timeout(Duration::from_millis(100), target_listener.accept())
                .await
                .is_err(),
            "huge DirectOpen must not dial the target"
        );

        // Simulate TTL expiry without subtracting from Instant::now(), which
        // panics on hosts with less than 301 s uptime.
        server_config.huge_targets.clear();
        client.huge_targets.clear();
        assert!(!server_config.huge_targets.is_huge(&target));
        assert!(!client.is_huge_target(&target));
        let target_task = tokio::spawn(async move {
            let (mut stream, _) = target_listener.accept().await.expect("target accept");
            stream.write_all(b"ok").await.expect("target write");
            stream.shutdown().await.expect("target shutdown");
        });
        let mut stream = open_direct_tcp(server_addr, &client, target.clone())
            .await
            .expect("Direct must return after huge TTL expires");
        let mut reply = [0u8; 2];
        stream.read_exact(&mut reply).await.expect("read reply");
        assert_eq!(&reply, b"ok");
        assert!(!client.is_huge_target(&target));
        drop(stream);
        target_task.await.expect("target join");
        server_task.abort();
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::time::{Duration, Instant};

    use crate::v2::frame::TargetAddr;

    use super::{
        ClientDirectTransport, DIRECT_KTLS_MAX_RECORDS, DIRECT_KTLS_PIPE_RESERVE_PAGES,
        DIRECT_KTLS_PIPE_SIZE, DirectKtlsPipePool, HugeTargetTable, KtlsPrecheckState,
        KtlsRelayOutcome, build_ktls_keys, direct_ktls_pool, direct_ktls_shared_pipe_size,
        install_client_ktls_or_close, ktls_client_precheck_passes, ktls_client_supported_suite,
        ktls_precheck_passes, ktls_supported_suite, reserve_direct_ktls_budget, split_aes_gcm_iv,
    };

    #[test]
    fn direct_ktls_pipe_size_is_valid() {
        assert!(DIRECT_KTLS_PIPE_SIZE.is_power_of_two());
        assert!(
            (crate::relay::MIN_PIPE_SIZE..=crate::relay::MAX_PIPE_SIZE)
                .contains(&DIRECT_KTLS_PIPE_SIZE)
        );
        crate::relay::RelayConfig::new()
            .with_pipe_size(DIRECT_KTLS_PIPE_SIZE)
            .validate()
            .expect("direct kTLS pipe size validates");
    }

    fn assert_valid_direct_pipe_size(size: usize) {
        assert!(size.is_power_of_two());
        assert!((crate::relay::MIN_PIPE_SIZE..=DIRECT_KTLS_PIPE_SIZE).contains(&size));
        crate::relay::RelayConfig::new()
            .with_pipe_size(size)
            .validate()
            .expect("budget-derived direct kTLS pipe size validates");
    }

    #[test]
    fn direct_ktls_pipe_pool_keeps_128k_for_default_direct_concurrency() {
        let pool = DirectKtlsPipePool::from_soft_pages(Some(16_384), 4096);
        assert_eq!(pool.max_pages(), 16_384 - DIRECT_KTLS_PIPE_RESERVE_PAGES);
        let mut reservations = Vec::new();
        for _ in 0..64 {
            let reservation = pool
                .try_reserve()
                .expect("normal budget fits 64 connections");
            assert_eq!(reservation.pipe_size(), DIRECT_KTLS_PIPE_SIZE);
            assert_eq!(reservation.pages(), 64);
            assert_valid_direct_pipe_size(reservation.pipe_size());
            reservations.push(reservation);
        }
        assert_eq!(pool.reserved_pages(), 64 * 64);
        let extra = pool
            .try_reserve()
            .expect("remaining normal budget still fits a direct stream");
        assert_eq!(extra.pipe_size(), DIRECT_KTLS_PIPE_SIZE);
        drop(extra);
        drop(reservations);
        assert_eq!(pool.reserved_pages(), 0);
    }

    #[test]
    fn direct_ktls_pipe_pool_none_falls_back_and_zero_is_unlimited() {
        let missing = DirectKtlsPipePool::from_soft_pages(None, 4096);
        assert_eq!(
            missing.max_pages(),
            super::DIRECT_KTLS_FALLBACK_SOFT_PAGES - DIRECT_KTLS_PIPE_RESERVE_PAGES
        );
        assert_eq!(
            missing.max_pages(),
            DirectKtlsPipePool::from_soft_pages(Some(16_384), 4096).max_pages()
        );
        let mut fallback_reservations = Vec::new();
        for _ in 0..64 {
            let reservation = missing
                .try_reserve()
                .expect("fallback budget fits default direct concurrency");
            assert_eq!(reservation.pipe_size(), DIRECT_KTLS_PIPE_SIZE);
            fallback_reservations.push(reservation);
        }
        drop(fallback_reservations);
        assert_eq!(missing.reserved_pages(), 0);

        let pool = DirectKtlsPipePool::from_soft_pages(Some(0), 4096);
        assert_eq!(pool.max_pages(), u64::MAX);
        let mut reservations = Vec::new();
        for _ in 0..512 {
            let reservation = pool.try_reserve().expect("unlimited budget reserves");
            assert_eq!(reservation.pipe_size(), DIRECT_KTLS_PIPE_SIZE);
            assert_valid_direct_pipe_size(reservation.pipe_size());
            reservations.push(reservation);
        }
        assert_eq!(pool.reserved_pages(), 512 * 64);
        drop(reservations);
        assert_eq!(pool.reserved_pages(), 0);
    }

    #[test]
    fn direct_ktls_pipe_pool_shrinks_and_falls_back_under_constrained_budget() {
        let pool =
            DirectKtlsPipePool::from_soft_pages(Some(DIRECT_KTLS_PIPE_RESERVE_PAGES + 100), 4096);
        let first = pool.try_reserve().expect("first reservation uses 128 KiB");
        assert_eq!(first.pipe_size(), DIRECT_KTLS_PIPE_SIZE);
        assert_eq!(first.pages(), 64);
        let second = pool
            .try_reserve()
            .expect("second reservation shrinks to 64 KiB");
        assert_eq!(second.pipe_size(), 64 * 1024);
        assert_eq!(second.pages(), 32);
        let third = pool
            .try_reserve()
            .expect("remaining budget shrinks to 8 KiB");
        assert_eq!(third.pipe_size(), 8 * 1024);
        assert_eq!(third.pages(), 4);
        assert!(pool.try_reserve().is_none());
        for reservation in [&first, &second, &third] {
            assert_valid_direct_pipe_size(reservation.pipe_size());
        }
        assert_eq!(pool.reserved_pages(), 100);
        drop(third);
        assert_eq!(pool.reserved_pages(), 96);
        let reused = pool
            .try_reserve()
            .expect("released pages can be reserved again");
        assert_eq!(reused.pipe_size(), 8 * 1024);
        assert_eq!(pool.reserved_pages(), 100);
        drop((first, second, reused));
        assert_eq!(pool.reserved_pages(), 0);
    }

    #[test]
    fn direct_ktls_pipe_pool_min_pipe_and_exhaustion() {
        let min_pool =
            DirectKtlsPipePool::from_soft_pages(Some(DIRECT_KTLS_PIPE_RESERVE_PAGES + 2), 4096);
        let only = min_pool
            .try_reserve()
            .expect("minimum pipe fits the last two pages");
        assert_eq!(only.pipe_size(), crate::relay::MIN_PIPE_SIZE);
        assert_eq!(only.pages(), 2);
        assert_valid_direct_pipe_size(only.pipe_size());
        assert!(min_pool.try_reserve().is_none());
        drop(only);
        assert_eq!(min_pool.reserved_pages(), 0);

        for soft_pages in [
            Some(1),
            Some(DIRECT_KTLS_PIPE_RESERVE_PAGES),
            Some(DIRECT_KTLS_PIPE_RESERVE_PAGES + 1),
        ] {
            let pool = DirectKtlsPipePool::from_soft_pages(soft_pages, 4096);
            assert!(
                pool.try_reserve().is_none(),
                "soft pages {soft_pages:?} must fall back to userspace TLS"
            );
            assert_eq!(pool.reserved_pages(), 0);
        }

        let large_page_pool =
            DirectKtlsPipePool::from_soft_pages(Some(DIRECT_KTLS_PIPE_RESERVE_PAGES + 4), 65_536);
        let large = large_page_pool
            .try_reserve()
            .expect("four 64 KiB pages fit a 128 KiB pipe pair");
        assert_eq!(large.pipe_size(), DIRECT_KTLS_PIPE_SIZE);
        assert_eq!(large.pages(), 4);
        assert_valid_direct_pipe_size(large.pipe_size());
        assert!(large_page_pool.try_reserve().is_none());
        assert_eq!(direct_ktls_pool().page_size, beam_sys::page_size());
        assert!(std::ptr::eq(direct_ktls_pool(), direct_ktls_pool()));
    }

    #[test]
    fn shared_direct_splice_budget_requires_two_permits_and_releases() {
        use std::sync::Arc;

        use tokio::sync::Semaphore;

        let local_pool = DirectKtlsPipePool::from_soft_pages(Some(16_384), 4096);
        for available in 0..=1 {
            let permits = Arc::new(Semaphore::new(available));
            assert!(
                reserve_direct_ktls_budget(Some((&permits, DIRECT_KTLS_PIPE_SIZE)), &local_pool)
                    .is_none(),
                "shared budget with {available} permits must yield userspace fallback"
            );
            assert_eq!(permits.available_permits(), available);
            assert_eq!(local_pool.reserved_pages(), 0);
        }
        let permits = Arc::new(Semaphore::new(3));
        let lease =
            reserve_direct_ktls_budget(Some((&permits, DIRECT_KTLS_PIPE_SIZE)), &local_pool)
                .expect("two permits are available");
        assert_eq!(permits.available_permits(), 1);
        assert_eq!(lease.pipe_size(), DIRECT_KTLS_PIPE_SIZE);
        assert_eq!(lease.pages(), 0);
        assert_eq!(local_pool.reserved_pages(), 0);
        assert_valid_direct_pipe_size(lease.pipe_size());
        drop(lease);
        assert_eq!(permits.available_permits(), 3);
        assert_eq!(local_pool.reserved_pages(), 0);

        let fallback = reserve_direct_ktls_budget(None, &local_pool)
            .expect("standalone config uses local pipe-page pool");
        assert!(fallback.pipe_size() <= DIRECT_KTLS_PIPE_SIZE);
        assert!(fallback.pages() >= 2);
        assert!(local_pool.reserved_pages() >= 2);
        assert_valid_direct_pipe_size(fallback.pipe_size());
        drop(fallback);
        assert_eq!(local_pool.reserved_pages(), 0);
    }

    #[test]
    fn shared_direct_splice_budget_caps_pipe_size() {
        use std::sync::Arc;

        use tokio::sync::Semaphore;

        assert_eq!(
            direct_ktls_shared_pipe_size(512 * 1024),
            Some(DIRECT_KTLS_PIPE_SIZE)
        );
        assert_eq!(
            direct_ktls_shared_pipe_size(DIRECT_KTLS_PIPE_SIZE),
            Some(DIRECT_KTLS_PIPE_SIZE)
        );
        assert_eq!(direct_ktls_shared_pipe_size(64 * 1024), Some(64 * 1024));
        assert_eq!(direct_ktls_shared_pipe_size(100 * 1024), Some(64 * 1024));
        assert_eq!(
            direct_ktls_shared_pipe_size(crate::relay::MIN_PIPE_SIZE),
            Some(crate::relay::MIN_PIPE_SIZE)
        );
        assert_eq!(
            direct_ktls_shared_pipe_size(crate::relay::MIN_PIPE_SIZE / 2),
            None
        );

        let local_pool = DirectKtlsPipePool::from_soft_pages(Some(16_384), 4096);
        let permits = Arc::new(Semaphore::new(2));
        let lease = reserve_direct_ktls_budget(Some((&permits, 512 * 1024)), &local_pool)
            .expect("capped shared pipe size uses two permits");
        assert_eq!(lease.pipe_size(), DIRECT_KTLS_PIPE_SIZE);
        assert_eq!(permits.available_permits(), 0);
        drop(lease);
        assert_eq!(permits.available_permits(), 2);

        let invalid = reserve_direct_ktls_budget(
            Some((&permits, crate::relay::MIN_PIPE_SIZE / 2)),
            &local_pool,
        );
        assert!(invalid.is_none());
        assert_eq!(permits.available_permits(), 2);
    }

    #[tokio::test]
    async fn direct_ktls_pipe_reservation_releases_on_cancel() {
        let pool =
            DirectKtlsPipePool::from_soft_pages(Some(DIRECT_KTLS_PIPE_RESERVE_PAGES + 64), 4096);
        let reservation = pool.try_reserve().expect("reserve full budget");
        assert_eq!(reservation.pipe_size(), DIRECT_KTLS_PIPE_SIZE);
        assert_eq!(pool.reserved_pages(), 64);
        let result = tokio::time::timeout(Duration::ZERO, async move {
            let _reservation = reservation;
            std::future::pending::<()>().await;
        })
        .await;
        assert!(result.is_err());
        assert_eq!(pool.reserved_pages(), 0);
        let reused = pool.try_reserve().expect("released budget is reusable");
        assert_eq!(reused.pipe_size(), DIRECT_KTLS_PIPE_SIZE);
        drop(reused);
        assert_eq!(pool.reserved_pages(), 0);
    }

    #[test]
    fn ktls_precheck_selects_userspace_fallback_on_any_failed_condition() {
        let ready = KtlsPrecheckState {
            probe_available: true,
            secret_extraction_enabled: true,
            ticket_received: true,
            handshaking: false,
            wants_write: false,
            suite: Some(rustls::CipherSuite::TLS13_AES_128_GCM_SHA256),
            plaintext_pending: false,
            tls_output_pending: false,
            peer_closed: false,
            first_chunk_would_block: true,
        };
        assert!(ktls_precheck_passes(ready));
        assert!(ktls_client_precheck_passes(ready));
        assert!(ktls_supported_suite(
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
        ));
        assert!(ktls_client_supported_suite(
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
        ));
        for suite in [
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
            rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            rustls::CipherSuite::TLS13_AES_128_CCM_SHA256,
        ] {
            assert!(!ktls_supported_suite(suite));
            assert!(!ktls_client_supported_suite(suite));
            let fallback = KtlsPrecheckState {
                suite: Some(suite),
                ..ready
            };
            assert!(
                !ktls_precheck_passes(fallback),
                "server must fall back to userspace TLS for {suite:?}"
            );
            assert!(
                !ktls_client_precheck_passes(fallback),
                "client must fall back to userspace TLS for {suite:?}"
            );
        }

        let fallback_cases = [
            KtlsPrecheckState {
                probe_available: false,
                ..ready
            },
            KtlsPrecheckState {
                secret_extraction_enabled: false,
                ..ready
            },
            KtlsPrecheckState {
                ticket_received: false,
                ..ready
            },
            KtlsPrecheckState {
                handshaking: true,
                ..ready
            },
            KtlsPrecheckState {
                wants_write: true,
                ..ready
            },
            KtlsPrecheckState {
                suite: None,
                ..ready
            },
            KtlsPrecheckState {
                suite: Some(rustls::CipherSuite::TLS13_AES_128_CCM_SHA256),
                ..ready
            },
            KtlsPrecheckState {
                plaintext_pending: true,
                ..ready
            },
            KtlsPrecheckState {
                tls_output_pending: true,
                ..ready
            },
            KtlsPrecheckState {
                peer_closed: true,
                ..ready
            },
            KtlsPrecheckState {
                first_chunk_would_block: false,
                ..ready
            },
        ];
        for state in fallback_cases {
            assert!(
                !ktls_precheck_passes(state),
                "expected server userspace fallback for {state:?}"
            );
            assert!(
                !ktls_client_precheck_passes(state),
                "expected client userspace fallback for {state:?}"
            );
        }
    }

    #[tokio::test]
    async fn ktls_direct_relay_times_out_quiet_sockets() {
        use tokio::net::{TcpListener, TcpStream};

        async fn pair() -> (TcpStream, TcpStream) {
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind loopback pair");
            let addr = listener.local_addr().expect("pair addr");
            let connect = TcpStream::connect(addr);
            let (connected, accepted) = tokio::join!(connect, listener.accept());
            let client = connected.expect("connect loopback pair");
            let (server, _) = accepted.expect("accept loopback pair");
            (client, server)
        }

        let wait = Duration::from_millis(40);
        let (client, _client_peer) = pair().await;
        let (target, _target_peer) = pair().await;
        let target_addr = TargetAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST, 443);
        let huge = HugeTargetTable::new();
        let start = Instant::now();
        let outcome = tokio::time::timeout(
            Duration::from_secs(1),
            super::run_ktls_direct_relay_with_limit(
                client,
                target,
                &target_addr,
                wait,
                DIRECT_KTLS_MAX_RECORDS,
                DIRECT_KTLS_PIPE_SIZE,
                &huge,
            ),
        )
        .await
        .expect("quiet kTLS relay must wake at idle deadline");
        assert_eq!(outcome, KtlsRelayOutcome::Completed);
        assert!(start.elapsed() >= wait / 2);
        assert!(!huge.is_huge(&target_addr));
    }

    #[tokio::test]
    async fn ktls_record_cap_marks_target_huge_and_resets_relay() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        async fn pair() -> (TcpStream, TcpStream) {
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind loopback pair");
            let addr = listener.local_addr().expect("pair addr");
            let connect = TcpStream::connect(addr);
            let (connected, accepted) = tokio::join!(connect, listener.accept());
            let client = connected.expect("connect loopback pair");
            let (server, _) = accepted.expect("accept loopback pair");
            (client, server)
        }

        let (client, mut client_peer) = pair().await;
        let (target, mut target_peer) = pair().await;
        let target_addr = TargetAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST, 443);
        let huge = HugeTargetTable::new();
        let writer = tokio::spawn(async move {
            let _ = client_peer.write_all(&vec![0x5a_u8; 256 * 1024]).await;
        });
        let reader = tokio::spawn(async move {
            let mut buffer = [0u8; 16 * 1024];
            let mut total = 0usize;
            loop {
                match target_peer.read(&mut buffer).await {
                    Ok(0) => return Ok(total),
                    Ok(read) => total += read,
                    Err(error) => return Err((total, error)),
                }
            }
        });
        let outcome = tokio::time::timeout(
            Duration::from_secs(2),
            super::run_ktls_direct_relay_with_limit(
                client,
                target,
                &target_addr,
                Duration::from_secs(5),
                1,
                DIRECT_KTLS_PIPE_SIZE,
                &huge,
            ),
        )
        .await
        .expect("kTLS cap relay must finish promptly");
        assert_eq!(outcome, KtlsRelayOutcome::RecordLimit);
        assert!(huge.is_huge(&target_addr));
        writer.abort();
        let reader = tokio::time::timeout(Duration::from_secs(1), reader)
            .await
            .expect("cap reader timeout")
            .expect("cap reader join");
        assert!(
            reader.is_err(),
            "cap hit must reset the peer instead of a clean EOF after {reader:?} bytes"
        );
    }

    #[tokio::test]
    async fn ktls_record_cap_target_to_client_marks_huge_and_resets_peer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        async fn pair() -> (TcpStream, TcpStream) {
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind loopback pair");
            let addr = listener.local_addr().expect("pair addr");
            let connect = TcpStream::connect(addr);
            let (connected, accepted) = tokio::join!(connect, listener.accept());
            let client = connected.expect("connect loopback pair");
            let (server, _) = accepted.expect("accept loopback pair");
            (client, server)
        }

        let (client, mut client_peer) = pair().await;
        let (target, mut target_peer) = pair().await;
        let target_addr = TargetAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST, 443);
        let huge = HugeTargetTable::new();
        let writer = tokio::spawn(async move {
            let _ = target_peer.write_all(&vec![0x5a_u8; 256 * 1024]).await;
        });
        let reader = tokio::spawn(async move {
            let mut buffer = [0u8; 16 * 1024];
            let mut total = 0usize;
            loop {
                match client_peer.read(&mut buffer).await {
                    Ok(0) => return Ok(total),
                    Ok(read) => total += read,
                    Err(error) => return Err((total, error)),
                }
            }
        });
        let outcome = tokio::time::timeout(
            Duration::from_secs(2),
            super::run_ktls_direct_relay_with_limit(
                client,
                target,
                &target_addr,
                Duration::from_secs(5),
                1,
                DIRECT_KTLS_PIPE_SIZE,
                &huge,
            ),
        )
        .await
        .expect("kTLS reverse cap relay must finish promptly");
        assert_eq!(outcome, KtlsRelayOutcome::RecordLimit);
        assert!(huge.is_huge(&target_addr));
        writer.abort();
        let reader = tokio::time::timeout(Duration::from_secs(1), reader)
            .await
            .expect("reverse cap reader timeout")
            .expect("reverse cap reader join");
        assert!(
            reader.is_err(),
            "reverse cap hit must reset the client peer instead of clean EOF after {reader:?} bytes"
        );
    }

    #[tokio::test]
    async fn ktls_record_cap_wins_over_sibling_error_and_marks_huge() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::{TcpListener, TcpStream};

        async fn pair() -> (TcpStream, TcpStream) {
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind loopback pair");
            let addr = listener.local_addr().expect("pair addr");
            let connect = TcpStream::connect(addr);
            let (connected, accepted) = tokio::join!(connect, listener.accept());
            let client = connected.expect("connect loopback pair");
            let (server, _) = accepted.expect("accept loopback pair");
            (client, server)
        }

        use std::os::fd::AsRawFd;

        let (client, mut client_peer) = pair().await;
        let (target, mut target_peer) = pair().await;
        // Keep the capped target->client direction blocked in its final drain:
        // its send buffer and the peer's receive buffer are both small, and
        // the peer never reads.
        beam_sys::set_socket_send_buffer(client.as_raw_fd(), 4 * 1024).unwrap();
        beam_sys::set_socket_recv_buffer(client_peer.as_raw_fd(), 4 * 1024).unwrap();
        let target_addr = TargetAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST, 443);
        let huge = HugeTargetTable::new();

        // Feed the target->client direction until it reaches the cap and
        // blocks, then reset the target peer. The capped direction has
        // read_done=true and only waits on its sink, so it stays blocked.
        let (reset_tx, reset_rx) = tokio::sync::oneshot::channel::<()>();
        let writer = tokio::spawn(async move {
            let chunk = [0x5a_u8; 64 * 1024];
            let reset = reset_rx;
            tokio::pin!(reset);
            loop {
                tokio::select! {
                    _ = &mut reset => {
                        let _ = target_peer.set_zero_linger();
                        drop(target_peer);
                        return true;
                    }
                    result = target_peer.write_all(&chunk) => {
                        if result.is_err() {
                            return false;
                        }
                    }
                }
            }
        });

        let relay = super::run_ktls_direct_relay_with_limit(
            client,
            target,
            &target_addr,
            Duration::from_secs(5),
            1,
            128 * 1024,
            &huge,
        );
        let trigger = async {
            tokio::time::sleep(Duration::from_millis(150)).await;
            reset_tx.send(()).expect("writer reset channel");
            assert!(
                writer.await.expect("writer task"),
                "writer must reset target peer"
            );
            // Wake the uncapped client->target direction so its splice to the
            // reset target fails with an I/O error while the capped direction
            // is still blocked on the client sink.
            client_peer
                .write_all(&[0x01])
                .await
                .expect("client trigger byte");
        };
        let relay_done = async {
            let relay_start = std::time::Instant::now();
            let outcome = relay.await;
            (outcome, relay_start.elapsed())
        };
        let ((outcome, relay_elapsed), ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(relay_done, trigger)
        })
        .await
        .expect("sibling-error relay must finish promptly");
        assert_eq!(outcome, KtlsRelayOutcome::RecordLimit);
        assert!(huge.is_huge(&target_addr));
        assert!(
            relay_elapsed >= Duration::from_millis(140),
            "capped drain must remain blocked until the sibling target reset: {relay_elapsed:?}"
        );
        assert!(
            relay_elapsed < Duration::from_secs(1),
            "sibling error must trigger RecordLimit before the 5 s shutdown timeout: {relay_elapsed:?}"
        );
    }

    #[tokio::test]
    async fn client_ktls_record_cap_marks_target_and_errors_both_directions() {
        use std::sync::Arc;

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("listener addr");
        let client = TcpStream::connect(addr).await.expect("connect loopback");
        let (mut peer, _) = listener.accept().await.expect("accept loopback");
        let target = TargetAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST, 443);
        let huge = Arc::new(HugeTargetTable::new());
        let mut stream = super::V2DirectTcpStream::new(
            ClientDirectTransport::Ktls(client),
            target.clone(),
            Arc::clone(&huge),
            None,
        );
        stream.ktls_record_limit = 1;
        stream
            .write_all(&vec![0x5a_u8; 16 * 1024])
            .await
            .expect("first kTLS record");
        let error = stream
            .write_all(b"x")
            .await
            .expect_err("kTLS record cap must fail the write");
        assert!(error.to_string().contains("record cap"), "{error}");
        assert!(huge.is_huge(&target));
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut byte))
            .await
            .expect("failed read must not hang")
            .expect_err("failed stream must also error reads");
        assert!(read.to_string().contains("record cap"), "{read}");
        let mut saw_reset = false;
        let mut drained = 0usize;
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut buf = [0u8; 1024];
            loop {
                match peer.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(read) => drained += read,
                    Err(_) => {
                        saw_reset = true;
                        break;
                    }
                }
            }
        })
        .await
        .expect("peer must observe reset promptly");
        assert!(
            saw_reset,
            "cap hit must reset the peer instead of clean EOF after {drained} bytes"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn userspace_client_stream_has_no_ktls_record_cap_or_timer() {
        use std::sync::Arc;

        let target = TargetAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST, 443);
        let huge = Arc::new(HugeTargetTable::new());
        let mut stream = super::V2DirectTcpStream::new(
            ClientDirectTransport::PendingForTest,
            target.clone(),
            Arc::clone(&huge),
            None,
        );
        stream.records_written = DIRECT_KTLS_MAX_RECORDS + 100;
        // Paused time jumps past the old 24 h lifetime deadline. A pending
        // write must only hit the 25 h test timeout, never a lifetime error.
        let result = tokio::time::timeout(
            Duration::from_secs(25 * 60 * 60),
            tokio::io::AsyncWriteExt::write(&mut stream, b"x"),
        )
        .await;
        assert!(
            result.is_err(),
            "userspace Direct must stay pending past 24 h with no record cap/timer"
        );
        assert!(!huge.is_huge(&target));
    }

    #[tokio::test]
    async fn client_ktls_install_failure_closes_socket() {
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpStream;

        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("listener addr");
        let client = TcpStream::connect(addr).await.expect("connect loopback");
        let (mut peer, _) = listener.accept().await.expect("accept loopback");

        let result =
            install_client_ktls_or_close(client, |_fd| Err(beam_sys::KtlsError::Unsupported));
        assert!(result.is_err(), "install failure must not return a socket");
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(5), peer.read(&mut byte))
            .await
            .expect("peer read timeout")
            .expect("peer read");
        assert_eq!(read, 0, "failed install must close the socket immediately");
    }

    #[test]
    fn aes_gcm_iv_splits_salt_first_then_implicit_iv() {
        let iv = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let (implicit_iv, salt) = split_aes_gcm_iv(&iv).expect("split iv");
        assert_eq!(salt, [1, 2, 3, 4]);
        assert_eq!(implicit_iv, [5, 6, 7, 8, 9, 10, 11, 12]);
        assert!(split_aes_gcm_iv(&iv[..11]).is_none());
    }

    #[test]
    fn rustls_secret_conversion_preserves_sequence_numbers() {
        use rustls::crypto::cipher::{AeadKey, Iv};
        use rustls::{ConnectionTrafficSecrets, ExtractedSecrets};

        let key = AeadKey::from([0x33u8; 32]);
        let iv = Iv::from([0x44u8; 12]);
        let secrets = ExtractedSecrets {
            tx: (
                7,
                ConnectionTrafficSecrets::Chacha20Poly1305 {
                    key: AeadKey::from([0x11u8; 32]),
                    iv: Iv::from([0x22u8; 12]),
                },
            ),
            rx: (9, ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv }),
        };
        let keys = build_ktls_keys(secrets).expect("convert keys");
        assert_eq!(keys.tx_seq, 7);
        assert_eq!(keys.rx_seq, 9);
        assert!(matches!(
            keys.tx,
            beam_sys::KtlsCipher::ChaCha20Poly1305 { .. }
        ));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn client_uses_ktls_transport_with_server_extraction_disabled() {
        use std::sync::Arc;

        use crate::v2::AUTH_KEY_LEN;
        use crate::v2::auth::{IdentityStore, UserIdentity};
        use crate::v2::client::V2ClientConfig;
        use crate::v2::server::{V2ServerConfig, handle_connection};
        use crate::v2::tls::{
            build_client_config_pinned, build_server_config, generate_self_signed,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use zeroize::Zeroizing;

        if !beam_sys::probe_ktls_support() {
            eprintln!("skipping client kTLS transport test: TLS ULP is not available");
            return;
        }
        let mut key = [0u8; AUTH_KEY_LEN];
        for (index, byte) in key.iter_mut().enumerate() {
            *byte = 0x11_u8.wrapping_add((index as u8).wrapping_mul(7));
        }
        let (cert, private_key) = generate_self_signed("whatsapp.net").expect("cert");
        let mut server_tls =
            (*build_server_config(cert.clone(), private_key).expect("server tls")).clone();
        server_tls.enable_secret_extraction = false;
        let identities = Arc::new(
            IdentityStore::from_identities(vec![UserIdentity {
                name: "alice".to_owned(),
                key: Zeroizing::new(key),
            }])
            .expect("identities"),
        );
        let server_config = Arc::new(
            V2ServerConfig::new(Arc::new(server_tls), identities).with_allow_private_egress(true),
        );
        let server_listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind server");
        let server_addr = server_listener.local_addr().expect("server addr");
        let server_task = tokio::spawn(async move {
            let (stream, _) = server_listener.accept().await.expect("accept server");
            let _ = handle_connection(stream, server_config).await;
        });

        let echo_listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind echo");
        let echo_port = echo_listener.local_addr().expect("echo addr").port();
        let echo_task = tokio::spawn(async move {
            let (mut stream, _) = echo_listener.accept().await.expect("accept echo");
            let mut buf = [0u8; 32];
            let read = stream.read(&mut buf).await.expect("echo read");
            stream.write_all(&buf[..read]).await.expect("echo write");
            stream.shutdown().await.expect("echo shutdown");
        });

        let client_tls = build_client_config_pinned(cert).expect("client tls");
        let client = V2ClientConfig::new(client_tls, "whatsapp.net", Zeroizing::new(key));
        let target = crate::v2::frame::TargetAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST, echo_port);
        let mut stream = super::open_direct_tcp(server_addr, &client, target)
            .await
            .expect("open direct");
        assert!(
            matches!(stream.stream, ClientDirectTransport::Ktls(_)),
            "client Direct transport must use kTLS when server extraction is disabled"
        );
        stream.write_all(b"ktls").await.expect("write");
        let mut reply = [0u8; 4];
        stream.read_exact(&mut reply).await.expect("read echo");
        assert_eq!(&reply, b"ktls");
        drop(stream);
        echo_task.await.expect("echo join");
        server_task.await.expect("server join");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ktls_false_skips_server_and_client_upgrade() {
        use std::sync::Arc;

        use crate::v2::AUTH_KEY_LEN;
        use crate::v2::auth::{IdentityStore, UserIdentity};
        use crate::v2::client::V2ClientConfig;
        use crate::v2::server::{V2ServerConfig, handle_connection};
        use crate::v2::tls::{
            build_client_config_pinned, build_server_config, generate_self_signed,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};
        use zeroize::Zeroizing;

        let mut key = [0u8; AUTH_KEY_LEN];
        for (index, byte) in key.iter_mut().enumerate() {
            *byte = 0x31_u8.wrapping_add((index as u8).wrapping_mul(5));
        }
        let (cert, private_key) = generate_self_signed("whatsapp.net").expect("cert");
        let server_tls = build_server_config(cert.clone(), private_key).expect("server tls");
        let identities = Arc::new(
            IdentityStore::from_identities(vec![UserIdentity {
                name: "alice".to_owned(),
                key: Zeroizing::new(key),
            }])
            .expect("identities"),
        );
        let server_config = Arc::new(
            V2ServerConfig::new(Arc::clone(&server_tls), identities)
                .with_allow_private_egress(true)
                .with_ktls(false),
        );

        // Prove the server selects userspace transport when ktls=false.
        let probe_listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind probe listener");
        let probe_addr = probe_listener.local_addr().expect("probe addr");
        let probe_config = Arc::clone(&server_config);
        let probe_task = tokio::spawn(async move {
            let (stream, _) = probe_listener.accept().await.expect("accept probe");
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::clone(&probe_config.tls));
            let tls = acceptor.accept(stream).await.expect("probe tls accept");
            let transport =
                super::maybe_upgrade_to_ktls(tls, &probe_config).expect("server transport");
            assert!(
                matches!(transport, super::DirectTransport::Tls(_)),
                "server ktls=false must stay userspace"
            );
        });
        let client_probe_tls = build_client_config_pinned(cert.clone()).expect("client tls");
        let connector = tokio_rustls::TlsConnector::from(client_probe_tls);
        let probe_tcp = TcpStream::connect(probe_addr).await.expect("connect probe");
        let _probe_conn = connector
            .connect(
                rustls::pki_types::ServerName::try_from("whatsapp.net".to_owned())
                    .expect("server name"),
                probe_tcp,
            )
            .await
            .expect("probe tls connect");
        probe_task.await.expect("probe join");

        let echo_listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind echo");
        let echo_port = echo_listener.local_addr().expect("echo addr").port();
        let echo_task = tokio::spawn(async move {
            let (mut stream, _) = echo_listener.accept().await.expect("accept echo");
            let mut buf = [0u8; 32];
            let read = stream.read(&mut buf).await.expect("echo read");
            stream.write_all(&buf[..read]).await.expect("echo write");
            stream.shutdown().await.expect("echo shutdown");
        });
        let server_listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind server");
        let server_addr = server_listener.local_addr().expect("server addr");
        let server_task = tokio::spawn(async move {
            let (stream, _) = server_listener.accept().await.expect("accept server");
            let _ = handle_connection(stream, server_config).await;
        });
        let client = V2ClientConfig::new(
            build_client_config_pinned(cert).expect("client tls"),
            "whatsapp.net",
            Zeroizing::new(key),
        )
        .with_ktls(false);
        let target = TargetAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST, echo_port);
        let mut stream = super::open_direct_tcp(server_addr, &client, target)
            .await
            .expect("open direct with ktls=false");
        assert!(
            !stream.uses_kernel_tls(),
            "client ktls=false must stay userspace"
        );
        stream.write_all(b"userspace").await.expect("write");
        let mut reply = [0u8; 9];
        stream.read_exact(&mut reply).await.expect("read");
        assert_eq!(&reply, b"userspace");
        drop(stream);
        echo_task.await.expect("echo join");
        server_task.await.expect("server join");
    }
}

#[cfg(test)]
mod pre_ack_tests {
    use std::io::{self, ErrorKind};

    use super::{
        DirectError, map_direct_ack_frame, map_direct_connect_error, map_pre_ack_error,
        map_pre_ack_frame_error,
    };
    use crate::v2::client::V2ClientError;
    use crate::v2::frame::{DirectAckCode, Frame, FrameError};

    #[test]
    fn pre_ack_close_errors_map_to_ambiguous() {
        for kind in [
            ErrorKind::UnexpectedEof,
            ErrorKind::ConnectionReset,
            ErrorKind::BrokenPipe,
            ErrorKind::ConnectionAborted,
        ] {
            let io_error = || io::Error::new(kind, "peer closed");
            assert!(matches!(
                map_pre_ack_error(V2ClientError::Io(io_error())),
                DirectError::Ambiguous
            ));
            assert!(matches!(
                map_pre_ack_error(V2ClientError::Frame(FrameError::Io(io_error()))),
                DirectError::Ambiguous
            ));
            assert!(matches!(
                map_pre_ack_frame_error(FrameError::Io(io_error())),
                DirectError::Ambiguous
            ));
        }
        assert!(matches!(
            map_direct_connect_error(V2ClientError::AuthRejected),
            DirectError::Ambiguous
        ));
    }

    #[test]
    fn pre_ack_timeout_protocol_and_other_io_stay_client() {
        assert!(matches!(
            map_pre_ack_error(V2ClientError::Timeout),
            DirectError::Client(V2ClientError::Timeout)
        ));
        for error in [
            V2ClientError::Io(io::Error::new(ErrorKind::InvalidData, "tls protocol")),
            V2ClientError::Frame(FrameError::Io(io::Error::new(
                ErrorKind::WriteZero,
                "full write",
            ))),
            V2ClientError::Frame(FrameError::Truncated),
        ] {
            assert!(matches!(map_pre_ack_error(error), DirectError::Client(_)));
        }
        for error in [
            FrameError::Truncated,
            FrameError::InvalidLength,
            FrameError::Io(io::Error::new(ErrorKind::InvalidData, "tls protocol")),
        ] {
            assert!(matches!(
                map_pre_ack_frame_error(error),
                DirectError::Client(_)
            ));
        }
    }

    #[test]
    fn explicit_direct_ack_mapping_is_unchanged() {
        assert!(
            map_direct_ack_frame(Frame::DirectAck {
                ok: true,
                code: DirectAckCode::Ok,
            })
            .is_ok()
        );
        for (code, expected) in [
            (DirectAckCode::Unsupported, "unsupported"),
            (DirectAckCode::Limit, "limit"),
            (DirectAckCode::Rejected, "rejected"),
        ] {
            let result = map_direct_ack_frame(Frame::DirectAck { ok: false, code });
            assert!(
                matches!(
                    (result, expected),
                    (Err(DirectError::Unsupported), "unsupported")
                        | (Err(DirectError::Limit), "limit")
                        | (Err(DirectError::Rejected), "rejected")
                ),
                "explicit DirectAck code {code:?} changed mapping"
            );
        }
        assert!(matches!(
            map_direct_ack_frame(Frame::DirectAck {
                ok: false,
                code: DirectAckCode::Ok,
            }),
            Err(DirectError::Client(V2ClientError::Frame(
                FrameError::InvalidDirectAck
            )))
        ));
        assert!(matches!(
            map_direct_ack_frame(Frame::DirectOpen {
                target: crate::v2::frame::TargetAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST, 443),
            }),
            Err(DirectError::Client(V2ClientError::UnexpectedFrame))
        ));
    }
}

#[cfg(test)]
mod record_cap_tests {
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    #[cfg(target_os = "linux")]
    use super::DIRECT_KTLS_PIPE_SIZE;
    use super::{
        DIRECT_KTLS_MAX_RECORDS, DIRECT_TLS_RECORD_BYTES, RelayActivity, copy_one_way_plain,
        record_count_for_bytes, record_write_allowance, write_all_with_idle,
    };
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};

    #[test]
    fn ktls_record_cap_is_below_tls13_confidentiality_limit() {
        assert_eq!(DIRECT_KTLS_MAX_RECORDS, 12_000_000);
        const {
            assert!(DIRECT_KTLS_MAX_RECORDS < (1 << 24));
            let headroom = (1 << 24) - DIRECT_KTLS_MAX_RECORDS;
            // Worst-case soft-cap overshoot is one pipe chunk in write units.
            #[cfg(target_os = "linux")]
            assert!(headroom - DIRECT_KTLS_PIPE_SIZE as u64 >= 4_646_144);
            #[cfg(not(target_os = "linux"))]
            assert!(headroom >= 4_646_144);
        }
        let suite = rustls::crypto::aws_lc_rs::default_provider()
            .cipher_suites
            .into_iter()
            .find(|suite| suite.suite() == rustls::CipherSuite::TLS13_AES_128_GCM_SHA256)
            .and_then(|suite| suite.tls13())
            .expect("TLS13_AES_128_GCM_SHA256 must exist");
        assert_eq!(suite.common.confidentiality_limit, 1 << 24);
        assert_eq!(record_count_for_bytes(0), 0);
        assert_eq!(record_count_for_bytes(1), 1);
        assert_eq!(record_count_for_bytes(16_384), 1);
        assert_eq!(record_count_for_bytes(16_385), 2);
        assert_eq!(
            u64::try_from(record_write_allowance(1)).unwrap_or(u64::MAX),
            DIRECT_TLS_RECORD_BYTES
        );
        assert_eq!(record_write_allowance(0), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn userspace_direct_relay_has_no_24h_lifetime_cutoff() {
        use std::net::Ipv4Addr;

        use rustls::pki_types::ServerName;
        use tokio::net::{TcpListener, TcpStream};
        use tokio_rustls::{TlsAcceptor, TlsConnector};

        use crate::v2::tls::{
            build_client_config_pinned, build_server_config, generate_self_signed,
        };

        let (cert, key) = generate_self_signed("whatsapp.net").expect("self-signed cert");
        let server_tls = build_server_config(cert.clone(), key).expect("server tls");
        let client_tls = build_client_config_pinned(cert).expect("client tls");
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind tls listener");
        let addr = listener.local_addr().expect("tls addr");
        let client_handshake = tokio::spawn(async move {
            let tcp = TcpStream::connect(addr).await.expect("connect tls");
            let connector = TlsConnector::from(client_tls);
            let name = ServerName::try_from("whatsapp.net".to_owned()).expect("server name");
            connector.connect(name, tcp).await.expect("client tls")
        });
        let (tcp, _) = listener.accept().await.expect("accept tls");
        let server_stream = TlsAcceptor::from(server_tls)
            .accept(tcp)
            .await
            .expect("server tls");
        let mut client_stream = client_handshake.await.expect("handshake join");

        let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind target");
        let target_addr = target_listener.local_addr().expect("target addr");
        let target_task = tokio::spawn(async move {
            let mut peer = TcpStream::connect(target_addr)
                .await
                .expect("target connect");
            let mut msg = [0u8; 4];
            peer.read_exact(&mut msg).await.expect("target read");
            assert_eq!(&msg, b"ping");
            peer.write_all(b"pong").await.expect("target write");
            peer
        });
        let (target_stream, _) = target_listener.accept().await.expect("target accept");
        let mut relay = tokio::spawn(super::run_userspace_direct_relay(
            server_stream,
            target_stream,
            Duration::from_secs(48 * 60 * 60),
        ));
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(25 * 60 * 60)).await;
        tokio::time::resume();
        assert!(
            !relay.is_finished(),
            "userspace Direct relay must not expire at 24 h"
        );
        client_stream
            .write_all(b"ping")
            .await
            .expect("client write");
        let _peer = target_task.await.expect("target join");
        let mut reply = [0u8; 4];
        client_stream
            .read_exact(&mut reply)
            .await
            .expect("client read");
        assert_eq!(&reply, b"pong");
        drop(client_stream);
        let _ = tokio::time::timeout(Duration::from_secs(5), &mut relay).await;
    }

    #[tokio::test]
    async fn plain_copy_relays_all_bytes_without_limits() {
        let (mut source_tx, mut source_rx) = tokio::io::duplex(512 * 1024);
        let payload = vec![0x5a_u8; 256 * 1024];
        let writer = tokio::spawn(async move {
            source_tx.write_all(&payload).await.expect("write source");
            source_tx.shutdown().await.expect("shutdown source");
        });
        let (mut sink_tx, mut sink_rx) = tokio::io::duplex(512 * 1024);
        let activity = super::RelayActivity::new();
        copy_one_way_plain(
            &mut source_rx,
            &mut sink_tx,
            Duration::from_secs(5),
            &activity,
        )
        .await
        .expect("unlimited plain copy");
        sink_tx.shutdown().await.expect("shutdown sink");
        let mut received = Vec::new();
        sink_rx.read_to_end(&mut received).await.expect("read sink");
        assert_eq!(received.len(), 256 * 1024);
        assert!(received.iter().all(|&byte| byte == 0x5a));
        writer.await.expect("writer join");
    }

    struct PendingWriter;

    impl AsyncWrite for PendingWriter {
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

    #[tokio::test]
    async fn plain_copy_quiet_socket_wakes_at_idle_deadline() {
        let wait = Duration::from_millis(40);
        let (_source_tx, mut source_rx) = tokio::io::duplex(64);
        let (mut sink_tx, _sink_rx) = tokio::io::duplex(64);
        let activity = RelayActivity::new();
        let start = std::time::Instant::now();
        let error = tokio::time::timeout(
            Duration::from_secs(1),
            copy_one_way_plain(&mut source_rx, &mut sink_tx, wait, &activity),
        )
        .await
        .expect("quiet copy must wake at idle deadline")
        .expect_err("quiet copy must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() >= wait / 2);
    }

    #[tokio::test]
    async fn plain_write_pending_sink_wakes_at_idle_deadline() {
        let wait = Duration::from_millis(40);
        let activity = RelayActivity::new();
        let mut writer = PendingWriter;
        let start = std::time::Instant::now();
        let error = tokio::time::timeout(
            Duration::from_secs(1),
            write_all_with_idle(&mut writer, b"data", wait, &activity),
        )
        .await
        .expect("pending write must wake at idle deadline")
        .expect_err("pending write must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() >= wait / 2);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod socket_budget_tests {
    use std::os::fd::AsRawFd;
    use std::sync::Arc;

    use beam_sys::{get_tcp_notsent_lowat, get_udp_recv_buffer, get_udp_send_buffer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::{ClientDirectTransport, HugeTargetTable, V2DirectTcpStream};
    use crate::v2::frame::{ChannelKind, TargetAddr};
    use crate::v2::socket_budget::{SocketBudget, initial_lowat};

    const PROGRESS_BYTES: usize = 256 * 1024 + 1024;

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

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_stream_progress_keeps_fixed_socket_caps() {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("loopback addr");
        let client = TcpStream::connect(addr).await.expect("connect loopback");
        let (mut peer, _) = listener.accept().await.expect("accept loopback");
        let fd = client.as_raw_fd();
        let budget = Arc::new(SocketBudget::with_budgets(64 * 1024, 32 * 1024));
        let guard = budget
            .register(fd, ChannelKind::Direct)
            .expect("register direct socket");
        let initial = fixed_caps(fd);
        let expected_recv = (64 * 1024).min(read_sysctl("rmem_max") * 2);
        let expected_send = (32 * 1024).min(read_sysctl("wmem_max") * 2);
        assert!(
            initial.0.abs_diff(expected_recv) <= 4096,
            "unexpected Direct recv cap: {} vs {expected_recv}",
            initial.0
        );
        assert!(
            initial.1.abs_diff(expected_send) <= 4096,
            "unexpected Direct send cap: {} vs {expected_send}",
            initial.1
        );
        assert_eq!(initial.2, initial_lowat(ChannelKind::Direct));

        let target = TargetAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST, 443);
        let mut stream = V2DirectTcpStream::new(
            ClientDirectTransport::Ktls(client),
            target,
            Arc::new(HugeTargetTable::new()),
            Some(guard),
        );
        let payload = vec![0x5a_u8; PROGRESS_BYTES];
        let peer_task = tokio::spawn(async move {
            let mut received = vec![0u8; PROGRESS_BYTES];
            peer.read_exact(&mut received).await.expect("peer read");
            let reply = vec![0x33u8; PROGRESS_BYTES];
            peer.write_all(&reply).await.expect("peer write");
            peer
        });
        stream.write_all(&payload).await.expect("stream write");
        assert_eq!(
            fixed_caps(fd),
            initial,
            "Direct write progress must not change socket caps"
        );
        let mut received = vec![0u8; PROGRESS_BYTES];
        stream.read_exact(&mut received).await.expect("stream read");
        assert_eq!(
            fixed_caps(fd),
            initial,
            "Direct read progress must not change socket caps"
        );
        let _peer = peer_task.await.expect("peer task");
    }
}
