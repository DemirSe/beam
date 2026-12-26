//! Multiplexed Beam v2 client wrapping [`V2Session`] and [`HybridChannelTracker`].
//!
//! Provides a reusable transport boundary for desktop and Android clients:
//! - One `Control` lane carries interactive TCP, UDP, and `Ping`/`Pong`.
//! - A lazy `Bulk` lane is opened on demand for high-throughput TCP streams so
//!   bulk transfers never compete with interactive traffic.
//! - Every queue, stream map, and pending ping map is strictly bounded.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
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
/// Bounded inbound UDP reply queue on the control lane.
const UDP_RX_QUEUE: usize = 64;
/// Maximum concurrently tracked streams per lane.
const MAX_ACTIVE_STREAMS: usize = 128;
/// Maximum concurrent in-flight pings.
const MAX_PENDING_PINGS: usize = 32;
/// TLS reader coalesce buffer capacity.
const TLS_READ_BUF_CAPACITY: usize = 32 * 1024;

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

struct LaneState {
    outbound: mpsc::Sender<Frame>,
    streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Bytes>>>>,
    pending_pings: Arc<Mutex<HashMap<u64, oneshot::Sender<u64>>>>,
    reader_task: JoinHandle<()>,
    writer_task: JoinHandle<()>,
}

impl LaneState {
    fn spawn(
        stream: TlsStream<TcpStream>,
        io_timeout: Duration,
        udp_tx: Option<mpsc::Sender<V2UdpReply>>,
    ) -> Self {
        let (reader, mut writer) = split(stream);
        let (outbound, mut outbound_rx) = mpsc::channel::<Frame>(OUTBOUND_QUEUE);
        let streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Bytes>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let pending_pings: Arc<Mutex<HashMap<u64, oneshot::Sender<u64>>>> =
            Arc::new(Mutex::new(HashMap::new()));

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
        });

        let reader_streams = Arc::clone(&streams);
        let reader_pings = Arc::clone(&pending_pings);
        let reader_task = tokio::spawn(async move {
            let mut reader = BufReader::with_capacity(TLS_READ_BUF_CAPACITY, reader);
            let mut read_buf = Vec::with_capacity(128);
            while let Ok(Some(frame)) = read_frame_with_buf(&mut reader, &mut read_buf).await {
                match frame {
                    Frame::StreamData { stream_id, data } => {
                        let sender = reader_streams
                            .lock()
                            .ok()
                            .and_then(|map| map.get(&stream_id).cloned());
                        if let Some(tx) = sender
                            && tx.send(data).await.is_err()
                            && let Ok(mut map) = reader_streams.lock()
                        {
                            map.remove(&stream_id);
                        }
                    }
                    Frame::StreamClose { stream_id, .. } => {
                        if let Ok(mut map) = reader_streams.lock() {
                            map.remove(&stream_id);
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
                        if let Some(tx) = &udp_tx {
                            let _ = tx.try_send(V2UdpReply {
                                stream_id,
                                target,
                                data,
                            });
                        }
                    }
                    Frame::Ping { .. }
                    | Frame::StreamOpen { .. }
                    | Frame::AuthHello { .. }
                    | Frame::AuthAck { .. } => {}
                }
            }
            if let Ok(mut map) = reader_streams.lock() {
                map.clear();
            }
            if let Ok(mut map) = reader_pings.lock() {
                map.clear();
            }
        });

        Self {
            outbound,
            streams,
            pending_pings,
            reader_task,
            writer_task,
        }
    }

    fn abort(self) {
        self.reader_task.abort();
        self.writer_task.abort();
    }
}

/// Multiplexed Beam v2 client with `Control` + lazy `Bulk` lanes.
pub struct V2MuxClient {
    server_addr: SocketAddr,
    config: Arc<V2ClientConfig>,
    control: LaneState,
    bulk: AsyncMutex<Option<LaneState>>,
    udp_rx: AsyncMutex<mpsc::Receiver<V2UdpReply>>,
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
        let session = V2Session::connect(server_addr, &config, ChannelKind::Control).await?;
        let tls_stream = session.into_tls_stream()?;
        let (udp_tx, udp_rx) = mpsc::channel::<V2UdpReply>(UDP_RX_QUEUE);
        let control = LaneState::spawn(tls_stream, config.io_timeout, Some(udp_tx));
        Ok(Self {
            server_addr,
            config,
            control,
            bulk: AsyncMutex::new(None),
            udp_rx: AsyncMutex::new(udp_rx),
            next_stream_id: AtomicU32::new(1),
            next_ping_seq: AtomicU64::new(1),
            tracker: Mutex::new(HybridChannelTracker::default()),
        })
    }

    /// Opens an interactive TCP stream on the `Control` lane.
    pub async fn open_tcp(&self, target: TargetAddr) -> Result<V2TcpStream, V2MuxError> {
        self.open_tcp_on_lane(&self.control, target).await
    }

    /// Opens a high-throughput TCP stream on the lazy `Bulk` lane.
    pub async fn open_bulk_tcp(&self, target: TargetAddr) -> Result<V2TcpStream, V2MuxError> {
        let mut guard = self.bulk.lock().await;
        if guard.is_none() || guard.as_ref().is_some_and(|l| l.outbound.is_closed()) {
            let session =
                V2Session::connect(self.server_addr, &self.config, ChannelKind::Bulk).await?;
            let tls_stream = session.into_tls_stream()?;
            *guard = Some(LaneState::spawn(tls_stream, self.config.io_timeout, None));
        }
        let lane = guard.as_ref().ok_or(V2MuxError::Closed)?;
        self.open_tcp_on_lane(lane, target).await
    }

    async fn open_tcp_on_lane(
        &self,
        lane: &LaneState,
        target: TargetAddr,
    ) -> Result<V2TcpStream, V2MuxError> {
        let stream_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let (rx_tx, rx) = mpsc::channel::<Bytes>(STREAM_RX_QUEUE);
        {
            let mut map = lane.streams.lock().map_err(|_| V2MuxError::Closed)?;
            if map.len() >= MAX_ACTIVE_STREAMS {
                return Err(V2MuxError::LimitReached);
            }
            map.insert(stream_id, rx_tx);
        }
        let open_frame = Frame::StreamOpen { stream_id, target };
        if lane.outbound.send(open_frame).await.is_err() {
            if let Ok(mut map) = lane.streams.lock() {
                map.remove(&stream_id);
            }
            return Err(V2MuxError::Closed);
        }
        Ok(V2TcpStream {
            stream_id,
            outbound: lane.outbound.clone(),
            streams: Arc::clone(&lane.streams),
            rx,
            read_buf: Bytes::new(),
            closed: false,
        })
    }

    /// Sends a UDP datagram on the `Control` lane without blocking.
    pub fn send_udp(
        &self,
        stream_id: u32,
        target: TargetAddr,
        data: Bytes,
    ) -> Result<(), V2MuxError> {
        match self.control.outbound.try_send(Frame::UdpDatagram {
            stream_id,
            target,
            data,
        }) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => Err(V2MuxError::QueueFull),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(V2MuxError::Closed),
        }
    }

    /// Receives the next UDP reply datagram from the `Control` lane.
    pub async fn recv_udp(&self) -> Option<V2UdpReply> {
        self.udp_rx.lock().await.recv().await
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
    streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Bytes>>>>,
    rx: mpsc::Receiver<Bytes>,
    read_buf: Bytes,
    closed: bool,
}

impl V2TcpStream {
    /// Returns this stream's wire identifier.
    pub const fn stream_id(&self) -> u32 {
        self.stream_id
    }
}

impl AsyncRead for V2TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_buf.is_empty() {
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some(chunk)) => self.read_buf = chunk,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
        let n = buf.remaining().min(self.read_buf.len());
        buf.put_slice(&self.read_buf[..n]);
        let _ = self.read_buf.split_to(n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for V2TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "v2 stream closed",
            )));
        }
        let n = buf.len().min(MAX_FRAME_PAYLOAD);
        let data = Bytes::copy_from_slice(&buf[..n]);
        match self.outbound.try_send(Frame::StreamData {
            stream_id: self.stream_id,
            data,
        }) {
            Ok(()) => Poll::Ready(Ok(n)),
            Err(mpsc::error::TrySendError::Full(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "v2 outbound queue full",
            ))),
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "v2 lane closed",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.closed {
            self.closed = true;
            let _ = self.outbound.try_send(Frame::StreamClose {
                stream_id: self.stream_id,
                code: CloseCode::Normal,
            });
            if let Ok(mut map) = self.streams.lock() {
                map.remove(&self.stream_id);
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for V2TcpStream {
    fn drop(&mut self) {
        if !self.closed {
            let _ = self.outbound.try_send(Frame::StreamClose {
                stream_id: self.stream_id,
                code: CloseCode::Normal,
            });
            if let Ok(mut map) = self.streams.lock() {
                map.remove(&self.stream_id);
            }
        }
    }
}
