//! Multiplexed Beam v2 client wrapping [`V2Session`] and [`HybridChannelTracker`].
//!
//! Provides a reusable transport boundary for desktop and Android clients:
//! - One `Control` lane carries interactive TCP, UDP, and `Ping`/`Pong`.
//! - A lazy `Bulk` lane is opened on demand for high-throughput TCP streams so
//!   bulk transfers never compete with interactive traffic.
//! - Every queue, stream map, and pending ping map is strictly bounded.
//! - TCP writes apply async backpressure instead of returning `WouldBlock`.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, BufReader, ReadBuf, split};
use tokio::net::TcpStream;
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_rustls::client::TlsStream;

use super::MAX_FRAME_PAYLOAD;
use super::client::{V2ClientConfig, V2ClientError, V2Session};
use super::frame::{
    ChannelKind, CloseCode, Frame, TargetAddr, read_frame_with_buf, write_frame_with_buf,
};
use super::keepalive::HybridChannelTracker;

/// Bounded outbound frame queue per lane.
const OUTBOUND_QUEUE: usize = 64;
/// Bounded inbound TCP frame queue per stream.
const STREAM_RX_QUEUE: usize = 32;
/// Bounded inbound UDP reply queue per UDP stream.
const UDP_RX_QUEUE: usize = 64;
/// Maximum concurrent in-flight pings.
const MAX_PENDING_PINGS: usize = 32;
/// TLS reader coalesce buffer capacity.
const TLS_READ_BUF_CAPACITY: usize = 32 * 1024;

type StreamMap = Arc<Mutex<HashMap<u32, StreamEntry>>>;
type ReserveFuture = Pin<
    Box<dyn Future<Output = Result<mpsc::OwnedPermit<Frame>, mpsc::error::SendError<()>>> + Send>,
>;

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

#[derive(Clone)]
enum StreamEvent {
    Data(Bytes),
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
    close_code: Option<Arc<OnceLock<CloseCode>>>,
}

impl StreamEntry {
    fn record_udp_close(&self, code: CloseCode) {
        if let Some(slot) = &self.close_code {
            let _ = slot.set(code);
        }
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

/// Best-effort close fallback if a UDP close future is cancelled mid-send.
struct UdpCloseGuard {
    closed: Arc<AtomicBool>,
    outbound: mpsc::Sender<Frame>,
    stream_id: u32,
    armed: bool,
}

impl UdpCloseGuard {
    fn new(closed: Arc<AtomicBool>, outbound: mpsc::Sender<Frame>, stream_id: u32) -> Self {
        Self {
            closed,
            outbound,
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
        if matches!(
            self.outbound.try_send(Frame::StreamClose {
                stream_id: self.stream_id,
                code: CloseCode::Normal,
            }),
            Err(mpsc::error::TrySendError::Full(_))
        ) {
            self.closed.store(false, Ordering::Release);
        }
    }
}

struct LaneState {
    outbound: mpsc::Sender<Frame>,
    streams: StreamMap,
    pending_pings: Arc<Mutex<HashMap<u64, oneshot::Sender<u64>>>>,
    closed: Arc<AtomicBool>,
    reader_task: JoinHandle<()>,
    writer_task: JoinHandle<()>,
}

impl LaneState {
    fn spawn(stream: TlsStream<TcpStream>, io_timeout: Duration) -> Self {
        let (reader, mut writer) = split(stream);
        let (outbound, mut outbound_rx) = mpsc::channel::<Frame>(OUTBOUND_QUEUE);
        let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
        let pending_pings: Arc<Mutex<HashMap<u64, oneshot::Sender<u64>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));

        let writer_closed = Arc::clone(&closed);
        let writer_task = tokio::spawn(async move {
            let mut wire = Vec::with_capacity(1024);
            while let Some(frame) = outbound_rx.recv().await {
                let res = tokio::time::timeout(
                    io_timeout,
                    write_frame_with_buf(&mut writer, &frame, &mut wire),
                )
                .await;
                if !matches!(res, Ok(Ok(()))) {
                    break;
                }
            }
            writer_closed.store(true, Ordering::Release);
        });

        let reader_streams = Arc::clone(&streams);
        let reader_pings = Arc::clone(&pending_pings);
        let reader_closed = Arc::clone(&closed);
        let reader_task = tokio::spawn(async move {
            let mut reader = BufReader::with_capacity(TLS_READ_BUF_CAPACITY, reader);
            let mut read_buf = Vec::with_capacity(128);
            while let Ok(Some(frame)) = read_frame_with_buf(&mut reader, &mut read_buf).await {
                match frame {
                    Frame::StreamData { stream_id, data } => {
                        let entry = reader_streams
                            .lock()
                            .ok()
                            .and_then(|map| map.get(&stream_id).cloned());
                        if let Some(entry) = entry
                            && entry.kind == StreamKind::Tcp
                            && entry.tx.send(StreamEvent::Data(data)).await.is_err()
                            && let Ok(mut map) = reader_streams.lock()
                        {
                            map.remove(&stream_id);
                        }
                    }
                    Frame::StreamClose { stream_id, code } => {
                        let entry = reader_streams.lock().ok().and_then(|mut map| {
                            let entry = map.remove(&stream_id)?;
                            entry.closed.store(true, Ordering::Release);
                            Some(entry)
                        });
                        if let Some(entry) = entry {
                            match entry.kind {
                                StreamKind::Tcp => {
                                    let _ = entry.tx.send(StreamEvent::Close(code)).await;
                                }
                                StreamKind::Udp => {
                                    // Record out of band before dropping tx so a full
                                    // reply queue cannot lose the close code.
                                    entry.record_udp_close(code);
                                }
                            }
                        }
                    }
                    Frame::Pong { seq } => {
                        let waiter = reader_pings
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
                        let entry = reader_streams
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
                    | Frame::AuthAck { .. } => {}
                }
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
        });

        Self {
            outbound,
            streams,
            pending_pings,
            closed,
            reader_task,
            writer_task,
        }
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.outbound.is_closed()
    }

    fn abort(self) {
        self.closed.store(true, Ordering::Release);
        self.reader_task.abort();
        self.writer_task.abort();
    }
}

/// Multiplexed Beam v2 client with `Control` + lazy `Bulk` lanes.
pub struct V2MuxClient {
    server_candidates: Vec<SocketAddr>,
    config: Arc<V2ClientConfig>,
    control: LaneState,
    bulk: AsyncMutex<Option<LaneState>>,
    next_stream_id: AtomicU32,
    next_ping_seq: AtomicU64,
    tracker: Mutex<HybridChannelTracker>,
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
        let server_candidates: Vec<SocketAddr> = candidates.into_iter().collect();
        if server_candidates.is_empty() {
            return Err(V2MuxError::Client(V2ClientError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                "no candidate addresses for beam2 server",
            ))));
        }
        let session = V2Session::connect_candidates(
            server_candidates.iter().copied(),
            &config,
            ChannelKind::Control,
        )
        .await?;
        let tls_stream = session.into_tls_stream()?;
        let control = LaneState::spawn(tls_stream, config.io_timeout);
        Ok(Self {
            server_candidates,
            config,
            control,
            bulk: AsyncMutex::new(None),
            next_stream_id: AtomicU32::new(1),
            next_ping_seq: AtomicU64::new(1),
            tracker: Mutex::new(HybridChannelTracker::default()),
        })
    }

    /// Returns true when the `Control` lane is no longer usable.
    pub fn is_closed(&self) -> bool {
        self.control.is_closed()
    }

    /// Opens an interactive TCP stream on the `Control` lane.
    pub async fn open_tcp(&self, target: TargetAddr) -> Result<V2TcpStream, V2MuxError> {
        self.open_tcp_on_lane(&self.control, target).await
    }

    /// Opens an interactive TCP stream to a socket address (IPv6 fails closed).
    pub async fn open_tcp_addr(&self, target: SocketAddr) -> Result<V2TcpStream, V2MuxError> {
        self.open_tcp(TargetAddr::try_from(target)?).await
    }

    /// Opens a high-throughput TCP stream on the lazy `Bulk` lane.
    pub async fn open_bulk_tcp(&self, target: TargetAddr) -> Result<V2TcpStream, V2MuxError> {
        let mut guard = self.bulk.lock().await;
        if guard.as_ref().is_none_or(LaneState::is_closed) {
            let session = V2Session::connect_candidates(
                self.server_candidates.iter().copied(),
                &self.config,
                ChannelKind::Bulk,
            )
            .await?;
            let tls_stream = session.into_tls_stream()?;
            *guard = Some(LaneState::spawn(tls_stream, self.config.io_timeout));
        }
        let lane = guard.as_ref().ok_or(V2MuxError::Closed)?;
        self.open_tcp_on_lane(lane, target).await
    }

    /// Opens a high-throughput TCP stream to a socket address (IPv6 fails closed).
    pub async fn open_bulk_tcp_addr(&self, target: SocketAddr) -> Result<V2TcpStream, V2MuxError> {
        self.open_bulk_tcp(TargetAddr::try_from(target)?).await
    }

    async fn open_tcp_on_lane(
        &self,
        lane: &LaneState,
        target: TargetAddr,
    ) -> Result<V2TcpStream, V2MuxError> {
        if lane.is_closed() {
            return Err(V2MuxError::Closed);
        }
        let stream_id = self.allocate_stream_id();
        let (tx, rx) = mpsc::channel::<StreamEvent>(STREAM_RX_QUEUE);
        {
            let mut map = lane.streams.lock().map_err(|_| V2MuxError::Closed)?;
            if map.len() >= self.config.max_streams_per_lane {
                return Err(V2MuxError::LimitReached);
            }
            map.insert(
                stream_id,
                StreamEntry {
                    kind: StreamKind::Tcp,
                    tx,
                    closed: Arc::new(AtomicBool::new(false)),
                    close_code: None,
                },
            );
        }
        let map_guard = StreamMapGuard::new(Arc::clone(&lane.streams), stream_id);
        let open_frame = Frame::StreamOpen { stream_id, target };
        if lane.outbound.send(open_frame).await.is_err() {
            return Err(V2MuxError::Closed);
        }
        map_guard.disarm();
        Ok(V2TcpStream {
            stream_id,
            outbound: lane.outbound.clone(),
            streams: Arc::clone(&lane.streams),
            lane_closed: Arc::clone(&lane.closed),
            rx,
            read_buf: Bytes::new(),
            read_end: None,
            closed: false,
            reserve: None,
            close_reserve: None,
            close_sent: false,
        })
    }

    /// Registers a UDP stream on the `Control` lane with its own bounded reply queue.
    pub fn open_udp(&self, target: TargetAddr) -> Result<V2UdpStream, V2MuxError> {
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
            if map.len() >= self.config.max_streams_per_lane {
                return Err(V2MuxError::LimitReached);
            }
            map.insert(
                stream_id,
                StreamEntry {
                    kind: StreamKind::Udp,
                    tx,
                    closed: Arc::clone(&closed),
                    close_code: Some(Arc::clone(&close_code)),
                },
            );
        }
        Ok(V2UdpStream {
            stream_id,
            target,
            outbound: self.control.outbound.clone(),
            streams: Arc::clone(&self.control.streams),
            lane_closed: Arc::clone(&self.control.closed),
            rx,
            closed,
            close_code,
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
        let closed = {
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
            let closed = Arc::clone(&entry.closed);
            if closed.swap(true, Ordering::AcqRel) {
                return Ok(());
            }
            map.remove(&stream_id);
            closed
        };
        if self.control.closed.load(Ordering::Acquire) || self.control.outbound.is_closed() {
            return Err(V2MuxError::Closed);
        }
        let guard = UdpCloseGuard::new(closed, self.control.outbound.clone(), stream_id);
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
        let seq = self.next_ping_seq.fetch_add(1, Ordering::Relaxed);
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
        if self
            .control
            .outbound
            .send(Frame::Ping { seq })
            .await
            .is_err()
        {
            if let Ok(mut map) = self.control.pending_pings.lock() {
                map.remove(&seq);
            }
            return Err(V2MuxError::Closed);
        }
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(echoed)) => Ok(echoed),
            Ok(Err(_)) => Err(V2MuxError::Closed),
            Err(_) => {
                if let Ok(mut map) = self.control.pending_pings.lock() {
                    map.remove(&seq);
                }
                Err(V2MuxError::Timeout)
            }
        }
    }

    /// Closes both `Control` and `Bulk` lanes cleanly.
    pub async fn close(self) {
        self.control.abort();
        if let Some(bulk) = self.bulk.into_inner() {
            bulk.abort();
        }
    }
}

/// Async TCP stream multiplexed over a [`V2MuxClient`] lane.
pub struct V2TcpStream {
    stream_id: u32,
    outbound: mpsc::Sender<Frame>,
    streams: StreamMap,
    lane_closed: Arc<AtomicBool>,
    rx: mpsc::Receiver<StreamEvent>,
    read_buf: Bytes,
    read_end: Option<ReadEnd>,
    closed: bool,
    reserve: Option<ReserveFuture>,
    close_reserve: Option<ReserveFuture>,
    close_sent: bool,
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

    /// Returns true when this stream is locally shut down or its lane died.
    pub fn is_closed(&self) -> bool {
        self.closed || self.lane_closed.load(Ordering::Acquire)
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
                return Poll::Ready(Ok(()));
            }
            if let Some(end) = self.read_end {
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
                Poll::Ready(Some(StreamEvent::Close(code))) => {
                    self.read_end = Some(if code == CloseCode::Normal {
                        ReadEnd::Eof
                    } else {
                        ReadEnd::Code(code)
                    });
                }
                Poll::Ready(Some(StreamEvent::Udp(_))) => continue,
                Poll::Ready(None) => {
                    self.read_end = Some(ReadEnd::LaneClosed);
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
        if self.closed || self.lane_closed.load(Ordering::Acquire) || self.rx.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "v2 stream closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(MAX_FRAME_PAYLOAD);
        if let Some(mut reserve) = self.reserve.take() {
            match reserve.as_mut().poll(cx) {
                Poll::Pending => {
                    self.reserve = Some(reserve);
                    return Poll::Pending;
                }
                Poll::Ready(Ok(permit)) => {
                    let data = Bytes::copy_from_slice(&buf[..n]);
                    permit.send(Frame::StreamData {
                        stream_id: self.stream_id,
                        data,
                    });
                    return Poll::Ready(Ok(n));
                }
                Poll::Ready(Err(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "v2 lane closed",
                    )));
                }
            }
        }
        let data = Bytes::copy_from_slice(&buf[..n]);
        match self.outbound.try_send(Frame::StreamData {
            stream_id: self.stream_id,
            data,
        }) {
            Ok(()) => Poll::Ready(Ok(n)),
            Err(mpsc::error::TrySendError::Full(_)) => {
                // Queue full: wait for capacity through an owned reservation
                // future so the task waker is registered without busy-spin.
                let mut reserve = Box::pin(self.outbound.clone().reserve_owned()) as ReserveFuture;
                match reserve.as_mut().poll(cx) {
                    Poll::Pending => {
                        self.reserve = Some(reserve);
                        Poll::Pending
                    }
                    Poll::Ready(Ok(permit)) => {
                        let data = Bytes::copy_from_slice(&buf[..n]);
                        permit.send(Frame::StreamData {
                            stream_id: self.stream_id,
                            data,
                        });
                        Poll::Ready(Ok(n))
                    }
                    Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "v2 lane closed",
                    ))),
                }
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "v2 lane closed",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// Sends a full `Frame::StreamClose { stream_id, code: Normal }` on the
    /// lane before completing, waiting for queue capacity when necessary.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.closed {
            self.closed = true;
            self.reserve = None;
            if let Ok(mut map) = self.streams.lock() {
                map.remove(&self.stream_id);
            }
        }
        if self.close_sent {
            return Poll::Ready(Ok(()));
        }
        let close = Frame::StreamClose {
            stream_id: self.stream_id,
            code: CloseCode::Normal,
        };
        if let Some(mut reserve) = self.close_reserve.take() {
            match reserve.as_mut().poll(cx) {
                Poll::Pending => {
                    self.close_reserve = Some(reserve);
                    return Poll::Pending;
                }
                Poll::Ready(Ok(permit)) => {
                    permit.send(close);
                    self.close_sent = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(_)) => {
                    self.close_sent = true;
                    return Poll::Ready(Ok(()));
                }
            }
        }
        match self.outbound.try_send(close) {
            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {
                self.close_sent = true;
                Poll::Ready(Ok(()))
            }
            Err(mpsc::error::TrySendError::Full(close)) => {
                let mut reserve = Box::pin(self.outbound.clone().reserve_owned()) as ReserveFuture;
                match reserve.as_mut().poll(cx) {
                    Poll::Pending => {
                        self.close_reserve = Some(reserve);
                        Poll::Pending
                    }
                    Poll::Ready(Ok(permit)) => {
                        permit.send(close);
                        self.close_sent = true;
                        Poll::Ready(Ok(()))
                    }
                    Poll::Ready(Err(_)) => {
                        self.close_sent = true;
                        Poll::Ready(Ok(()))
                    }
                }
            }
        }
    }
}

impl Drop for V2TcpStream {
    fn drop(&mut self) {
        if !self.closed
            && let Ok(mut map) = self.streams.lock()
        {
            map.remove(&self.stream_id);
        }
        if !self.close_sent {
            let _ = self.outbound.try_send(Frame::StreamClose {
                stream_id: self.stream_id,
                code: CloseCode::Normal,
            });
        }
    }
}

/// Registered UDP stream on the `Control` lane with its own bounded reply queue.
pub struct V2UdpStream {
    stream_id: u32,
    target: TargetAddr,
    outbound: mpsc::Sender<Frame>,
    streams: StreamMap,
    lane_closed: Arc<AtomicBool>,
    rx: mpsc::Receiver<StreamEvent>,
    closed: Arc<AtomicBool>,
    close_code: Arc<OnceLock<CloseCode>>,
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

    /// Sends one UDP datagram without blocking.
    pub fn send(&self, data: Bytes) -> Result<(), V2MuxError> {
        if self.is_closed() {
            return Err(V2MuxError::Closed);
        }
        if data.len() > MAX_FRAME_PAYLOAD {
            return Err(V2MuxError::PayloadTooLarge);
        }
        match self.outbound.try_send(Frame::UdpDatagram {
            stream_id: self.stream_id,
            target: self.target.clone(),
            data,
        }) {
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
                Some(StreamEvent::Data(_)) => continue,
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
        let guard = UdpCloseGuard::new(
            Arc::clone(&self.closed),
            self.outbound.clone(),
            self.stream_id,
        );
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
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Ok(mut map) = self.streams.lock()
            && map
                .get(&self.stream_id)
                .is_some_and(|entry| entry.kind == StreamKind::Udp)
        {
            map.remove(&self.stream_id);
        }
        let _ = self.outbound.try_send(Frame::StreamClose {
            stream_id: self.stream_id,
            code: CloseCode::Normal,
        });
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

    use super::*;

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
            close_code: Some(Arc::clone(&close_code)),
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
        entry.record_udp_close(CloseCode::Reset);
        drop(entry);

        let (outbound, _outbound_rx) = mpsc::channel(1);
        let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
        let mut stream = V2UdpStream {
            stream_id: 1,
            target,
            outbound,
            streams,
            lane_closed: Arc::new(AtomicBool::new(false)),
            rx,
            closed: Arc::new(AtomicBool::new(false)),
            close_code,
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
}
