//! Beam v2 TCP + TLS 1.3 server connection handler.
//!
//! Connections are upgraded with TLS 1.3, authenticated with one
//! [`Frame::AuthHello`], then run a bounded channel loop. All outbound frames
//! share one bounded single-writer `mpsc` channel so a slow peer cannot cause
//! unbounded memory use. Unauthenticated and replayed peers close silently.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader, ReadHalf, WriteHalf, split};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::tls::server::is_private_egress_ip;
use crate::v2::auth::{AuthResult, IdentityStore, ReplayCache};
use crate::v2::frame::{
    AuthCode, ChannelKind, CloseCode, Frame, TargetAddr, encode_frame_prefixed, read_frame_max,
    read_frame_with_buf, write_frame,
};
use crate::v2::keepalive::DEFAULT_MAX_CONSECUTIVE_HIGH;
use crate::v2::{MAX_FRAME_PAYLOAD, MAX_REPLAY_ENTRIES, PROTOCOL_VERSION, REPLAY_WINDOW_SECS};

/// Tight upper bound for pre-auth `AuthHello` frames.
const MAX_AUTH_FRAME_LEN: usize = 128;

/// Bounded capacity of the low-priority outbound `StreamData` channel.
///
/// 8 × 16 KiB = 128 KiB buffered per connection balances Peak RSS (~7.5 MiB)
/// with peak single-flow (6+ Gbps) and 4-flow (11+ Gbps) TLS 1.3 batching.
const OUTBOUND_CAPACITY: usize = 8;
/// Bounded capacity of the high-priority outbound channel (`Pong`, `UdpDatagram`,
/// immediate `StreamClose` rejections) so interactive traffic bypasses TCP bursts.
const HIGH_OUTBOUND_CAPACITY: usize = 32;
/// Maximum number of already-queued frames coalesced into one TLS write+flush on `Bulk`.
const MAX_WRITE_BATCH: usize = 8;
/// Smaller write batch on `Control` so `Pong`/`UdpDatagram` wait at most ~32 KiB behind TCP.
const CONTROL_WRITE_BATCH: usize = 2;
/// Bounded capacity of each per-stream target-writer channel (32 × 16 KiB = 512 KiB).
const STREAM_WRITE_CAPACITY: usize = 32;
/// Read buffer capacity wrapping the TLS stream to coalesce 4-byte prefix + body reads.
const TLS_READ_BUF_CAPACITY: usize = 32 * 1024;
/// Maximum resolved addresses tried for one target.
const MAX_RESOLVED_ADDRS: usize = 8;

const DEFAULT_MAX_STREAMS_PER_CONN: usize = 128;
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(180);
const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// Idle deadline for per-stream UDP reply sockets so stale flows are reclaimed.
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Per-stream cache TTL for resolved UDP domain destinations.
const UDP_TARGET_CACHE_TTL: Duration = Duration::from_secs(30);
/// Maximum concurrent off-loop UDP DNS-resolution or WouldBlock send tasks per connection.
const MAX_IN_FLIGHT_UDP_OPS: usize = 16;
/// Bounded wait when forwarding client TCP upload data to a temporarily full target queue.
const STREAM_SEND_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum time to flush queued outbound frames and TLS close_notify on exit.
const WRITER_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Server configuration for Beam v2 TCP + TLS 1.3 connections.
pub struct V2ServerConfig {
    /// TLS 1.3 server configuration.
    pub tls: Arc<rustls::ServerConfig>,
    /// Configured client identities.
    pub identities: Arc<IdentityStore>,
    /// Shared replay cache for accepted handshake nonces.
    pub replay: Arc<ReplayCache>,
    /// Whether outbound TCP/UDP may use non-global addresses (default false).
    pub allow_private_egress: bool,
    /// Deadline for TLS accept and the authentication frame exchange.
    pub handshake_timeout: Duration,
    /// Inactivity deadline for the authenticated channel loop.
    pub idle_timeout: Duration,
    /// Deadline for target resolution, TCP connect, and UDP sends.
    pub dial_timeout: Duration,
    /// Maximum concurrently tracked TCP and UDP streams per connection.
    pub max_streams_per_conn: usize,
}

impl V2ServerConfig {
    /// Builds a fail-closed configuration with a fresh shared replay cache.
    pub fn new(tls: Arc<rustls::ServerConfig>, identities: Arc<IdentityStore>) -> Self {
        Self {
            tls,
            identities,
            replay: Arc::new(ReplayCache::new(REPLAY_WINDOW_SECS, MAX_REPLAY_ENTRIES)),
            allow_private_egress: false,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            dial_timeout: DEFAULT_DIAL_TIMEOUT,
            max_streams_per_conn: DEFAULT_MAX_STREAMS_PER_CONN,
        }
    }

    /// Sets whether outbound TCP/UDP egress may target private addresses.
    pub fn with_allow_private_egress(mut self, allow: bool) -> Self {
        self.allow_private_egress = allow;
        self
    }
}

/// Result of handling one accepted Beam v2 connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionOutcome {
    /// Handshake authenticated an identity and the connection finished cleanly.
    Accepted {
        /// Authenticated identity name.
        user_name: String,
        /// Channel kind carried by the connection.
        channel: ChannelKind,
    },
    /// The connection was not authenticated or failed before the first hello.
    Rejected,
    /// The peer authenticated with a key but used an unsupported version.
    VersionMismatch {
        /// Protocol version sent by the peer.
        got: u8,
    },
}

/// Errors returned by [`handle_connection`]. Messages are static and never
/// contain secrets, identities, targets, or payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum V2ServerError {
    /// TLS 1.3 accept failed and the connection was dropped.
    #[error("tls handshake failed")]
    TlsHandshake,
    /// TLS 1.3 accept exceeded the configured handshake deadline.
    #[error("tls handshake timed out")]
    HandshakeTimeout,
    /// Writing the authentication acknowledgement failed.
    #[error("handshake write failed")]
    HandshakeWriteFailed,
    /// Writing the authentication acknowledgement timed out.
    #[error("handshake write timed out")]
    HandshakeWriteTimeout,
}

/// Internal target resolution or dial failure mapped to a wire close code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetError {
    EgressBlocked,
    Timeout,
    Rejected,
}

impl TargetError {
    const fn close_code(self) -> CloseCode {
        match self {
            Self::EgressBlocked => CloseCode::EgressBlocked,
            Self::Timeout => CloseCode::Timeout,
            Self::Rejected => CloseCode::Rejected,
        }
    }
}

#[derive(Clone)]
struct CachedUdpTarget {
    target: TargetAddr,
    dest: SocketAddr,
    /// `None` for literal IPv4 targets; `Some(deadline)` for resolved domains.
    expires_at: Option<tokio::time::Instant>,
    /// True while one cold-DNS lookup is already in flight for this stream.
    resolving: bool,
}

enum StreamKind {
    Tcp {
        to_target: mpsc::Sender<Bytes>,
    },
    Udp {
        socket: Arc<UdpSocket>,
        cached_target: Arc<std::sync::Mutex<CachedUdpTarget>>,
        alive: Arc<AtomicBool>,
    },
}

struct ActiveStream {
    token: u64,
    kind: StreamKind,
    task: JoinHandle<()>,
}

#[derive(Clone, Copy)]
struct StreamCleanup<'a> {
    tx: &'a mpsc::Sender<(u32, u64)>,
    token: u64,
}

#[derive(Clone)]
struct Outbound {
    /// Interactive frames (`Pong`, `UdpDatagram`, immediate `StreamClose` rejections).
    high: mpsc::Sender<Frame>,
    /// Ordered stream frames (`StreamData` and stream-task `StreamClose` EOF/reset).
    low: mpsc::Sender<Frame>,
}

type TlsIo = TlsStream<TcpStream>;

/// Handles one accepted TCP connection.
///
/// The TLS accept and first authentication frame are bounded by
/// `handshake_timeout`. A valid handshake enters a channel loop bounded by
/// `idle_timeout`; all spawned stream tasks stop when the loop exits.
pub async fn handle_connection(
    stream: TcpStream,
    config: Arc<V2ServerConfig>,
) -> Result<ConnectionOutcome, V2ServerError> {
    handle_connection_with_on_auth(stream, config, || {}).await
}

/// Like [`handle_connection`], invoking `on_auth` once authentication succeeds
/// so the listener can immediately release its pre-auth permit before entering
/// the long-lived channel loop.
pub async fn handle_connection_with_on_auth<F: FnOnce()>(
    stream: TcpStream,
    config: Arc<V2ServerConfig>,
    on_auth: F,
) -> Result<ConnectionOutcome, V2ServerError> {
    let _ = stream.set_nodelay(true);
    let acceptor = TlsAcceptor::from(Arc::clone(&config.tls));
    let mut tls_stream = match timeout(config.handshake_timeout, acceptor.accept(stream)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(_)) => return Err(V2ServerError::TlsHandshake),
        Err(_) => return Err(V2ServerError::HandshakeTimeout),
    };

    // Beam v2 is TLS 1.3 only; drop silently on any other negotiated version.
    if tls_stream.get_ref().1.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
        return Ok(ConnectionOutcome::Rejected);
    }

    // First frame must be AuthHello; anything else closes without a response.
    let first = match timeout(
        config.handshake_timeout,
        read_frame_max(&mut tls_stream, MAX_AUTH_FRAME_LEN),
    )
    .await
    {
        Ok(Ok(Some(frame))) => frame,
        _ => return Ok(ConnectionOutcome::Rejected),
    };
    let Frame::AuthHello {
        version,
        channel,
        timestamp_secs,
        nonce,
        mac,
    } = first
    else {
        return Ok(ConnectionOutcome::Rejected);
    };

    match config.identities.verify_hello(
        &config.replay,
        now_unix_secs(),
        version,
        channel as u8,
        timestamp_secs,
        &nonce,
        &mac,
    ) {
        AuthResult::Reject => Ok(ConnectionOutcome::Rejected),
        AuthResult::VersionMismatch { expected, got } => {
            let ack = Frame::AuthAck {
                version: expected,
                ok: false,
                code: AuthCode::VersionMismatch,
            };
            write_handshake_frame(&mut tls_stream, &ack, config.handshake_timeout).await?;
            // Best-effort TLS shutdown after the ack; outcome is already fixed.
            let _ = timeout(config.handshake_timeout, tls_stream.shutdown()).await;
            Ok(ConnectionOutcome::VersionMismatch { got })
        }
        AuthResult::Accepted { user_name } => {
            on_auth();
            let ack = Frame::AuthAck {
                version: PROTOCOL_VERSION,
                ok: true,
                code: AuthCode::Ok,
            };
            write_handshake_frame(&mut tls_stream, &ack, config.handshake_timeout).await?;

            let (reader, writer) = split(tls_stream);
            let (high_tx, high_rx) = mpsc::channel::<Frame>(HIGH_OUTBOUND_CAPACITY);
            let (low_tx, low_rx) = mpsc::channel::<Frame>(OUTBOUND_CAPACITY);
            let outbound = Outbound {
                high: high_tx,
                low: low_tx,
            };
            let writer_task = spawn_writer(writer, high_rx, low_rx, channel, config.idle_timeout);

            run_channel_loop(reader, outbound, Arc::clone(&config), channel).await;

            let mut writer_task = writer_task;
            if timeout(WRITER_DRAIN_TIMEOUT, &mut writer_task)
                .await
                .is_err()
            {
                writer_task.abort();
                let _ = writer_task.await;
            }
            Ok(ConnectionOutcome::Accepted { user_name, channel })
        }
    }
}

/// Writes and flushes one handshake frame within the handshake deadline.
async fn write_handshake_frame(
    stream: &mut TlsIo,
    frame: &Frame,
    handshake_timeout: Duration,
) -> Result<(), V2ServerError> {
    match timeout(handshake_timeout, write_frame(&mut *stream, frame)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(V2ServerError::HandshakeWriteFailed),
        Err(_) => Err(V2ServerError::HandshakeWriteTimeout),
    }
}

/// Single writer task for every outbound frame on a connection.
///
/// Uses a biased 2-lane priority queue (`high_rx` for `Pong`, `UdpDatagram`,
/// and immediate `StreamClose` rejections; `low_rx` for ordered `StreamData`
/// and stream-task EOF/reset closes) so interactive traffic is never stalled
/// behind a TCP burst on a `Control` connection. Reuses one contiguous wire
/// buffer (grown lazily from 128 bytes) and caps coalescing at
/// [`CONTROL_WRITE_BATCH`] on `Control` vs [`MAX_WRITE_BATCH`] on `Bulk`.
fn spawn_writer(
    mut writer: WriteHalf<TlsStream<TcpStream>>,
    mut high_rx: mpsc::Receiver<Frame>,
    mut low_rx: mpsc::Receiver<Frame>,
    channel: ChannelKind,
    idle_timeout: Duration,
) -> JoinHandle<()> {
    let max_batch = match channel {
        ChannelKind::Control => CONTROL_WRITE_BATCH,
        ChannelKind::Bulk => MAX_WRITE_BATCH,
    };
    tokio::spawn(async move {
        let mut wire = Vec::with_capacity(128);
        let mut high_open = true;
        let mut low_open = true;
        let mut consecutive_high = 0usize;
        while high_open || low_open {
            let prefer_low = consecutive_high >= DEFAULT_MAX_CONSECUTIVE_HIGH && low_open;
            let (first, from_high) = if prefer_low {
                match low_rx.try_recv() {
                    Ok(frame) => (frame, false),
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        low_open = false;
                        continue;
                    }
                    Err(mpsc::error::TryRecvError::Empty) => tokio::select! {
                        biased;
                        frame = high_rx.recv(), if high_open => match frame {
                            Some(frame) => (frame, true),
                            None => { high_open = false; continue; }
                        },
                        frame = low_rx.recv(), if low_open => match frame {
                            Some(frame) => (frame, false),
                            None => { low_open = false; continue; }
                        },
                    },
                }
            } else {
                tokio::select! {
                    biased;
                    frame = high_rx.recv(), if high_open => match frame {
                        Some(frame) => (frame, true),
                        None => { high_open = false; continue; }
                    },
                    frame = low_rx.recv(), if low_open => match frame {
                        Some(frame) => (frame, false),
                        None => { low_open = false; continue; }
                    },
                }
            };
            if from_high {
                consecutive_high = consecutive_high.saturating_add(1);
            } else {
                consecutive_high = 0;
            }
            wire.clear();
            if encode_frame_prefixed(&first, &mut wire).is_err() {
                return;
            }
            for _ in 1..max_batch {
                let next = if high_open
                    && (consecutive_high < DEFAULT_MAX_CONSECUTIVE_HIGH || !low_open)
                {
                    match high_rx.try_recv() {
                        Ok(frame) => {
                            consecutive_high = consecutive_high.saturating_add(1);
                            Some(frame)
                        }
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            high_open = false;
                            None
                        }
                        Err(mpsc::error::TryRecvError::Empty) => None,
                    }
                } else {
                    None
                };
                let next = next.or_else(|| {
                    if low_open {
                        match low_rx.try_recv() {
                            Ok(frame) => {
                                consecutive_high = 0;
                                Some(frame)
                            }
                            Err(mpsc::error::TryRecvError::Disconnected) => {
                                low_open = false;
                                None
                            }
                            Err(mpsc::error::TryRecvError::Empty) => None,
                        }
                    } else {
                        None
                    }
                });
                let Some(next) = next else {
                    break;
                };
                if encode_frame_prefixed(&next, &mut wire).is_err() {
                    return;
                }
            }
            let write = async {
                writer.write_all(&wire).await?;
                writer.flush().await
            };
            match timeout(idle_timeout, write).await {
                Ok(Ok(())) => {}
                _ => return,
            }
        }
        let _ = timeout(idle_timeout, writer.shutdown()).await;
    })
}

/// Reads and dispatches authenticated frames until close or idle timeout.
async fn run_channel_loop(
    reader: ReadHalf<TlsStream<TcpStream>>,
    outbound: Outbound,
    config: Arc<V2ServerConfig>,
    channel: ChannelKind,
) {
    let mut reader = BufReader::with_capacity(TLS_READ_BUF_CAPACITY, reader);
    let mut streams: HashMap<u32, ActiveStream> = HashMap::new();
    let (cleanup_tx, mut cleanup_rx) = mpsc::channel::<(u32, u64)>(OUTBOUND_CAPACITY);
    let udp_ops = Arc::new(Semaphore::new(MAX_IN_FLIGHT_UDP_OPS));
    let mut next_token: u64 = 0;
    let mut read_buf = Vec::with_capacity(128);

    loop {
        let read_future = timeout(
            config.idle_timeout,
            read_frame_with_buf(&mut reader, &mut read_buf),
        );
        tokio::pin!(read_future);
        let frame = loop {
            tokio::select! {
                result = &mut read_future => break match result {
                    Ok(Ok(Some(frame))) => Some(frame),
                    _ => None,
                },
                cleanup = cleanup_rx.recv() => {
                    if let Some((stream_id, token)) = cleanup
                        && streams
                            .get(&stream_id)
                            .is_some_and(|entry| entry.token == token)
                    {
                        remove_stream(&mut streams, stream_id);
                    }
                }
            }
        };
        let Some(frame) = frame else {
            break;
        };

        next_token = next_token.wrapping_add(1);
        let token = next_token;
        let keep_open = match frame {
            Frame::Ping { seq } => try_send_frame(&outbound.high, Frame::Pong { seq }),
            Frame::Pong { .. } => true,
            Frame::StreamOpen { stream_id, target } => open_tcp_stream(
                &mut streams,
                &cleanup_tx,
                &outbound,
                &config,
                stream_id,
                target,
                token,
            ),
            Frame::StreamData { stream_id, data } => {
                forward_stream_data(&mut streams, &outbound.high, stream_id, data).await
            }
            Frame::StreamClose { stream_id, .. } => {
                remove_stream(&mut streams, stream_id);
                true
            }
            Frame::UdpDatagram {
                stream_id,
                target,
                data,
            } => {
                // UDP is allowed only on the control channel.
                channel == ChannelKind::Control
                    && handle_udp_datagram(
                        &mut streams,
                        StreamCleanup {
                            tx: &cleanup_tx,
                            token,
                        },
                        &outbound.high,
                        &config,
                        &udp_ops,
                        stream_id,
                        target,
                        data,
                    )
                    .await
            }
            // Auth frames are not valid after the handshake; close the tunnel.
            Frame::AuthHello { .. } | Frame::AuthAck { .. } => false,
        };
        if !keep_open {
            break;
        }
    }

    finish_channel_loop(streams);
}

/// Aborts all tracked stream tasks and marks UDP streams dead before dropping them.
fn finish_channel_loop(streams: HashMap<u32, ActiveStream>) {
    for (_, entry) in streams {
        if let StreamKind::Udp { alive, .. } = &entry.kind {
            alive.store(false, Ordering::Release);
        }
        entry.task.abort();
    }
}

/// Opens one TCP stream without awaiting target dial inside the demux loop.
///
/// Stream cap and duplicate checks run synchronously, then a dedicated task
/// dials the target within `config.dial_timeout` and pumps traffic so a
/// blackholed destination cannot stall `Ping` or other streams.
fn open_tcp_stream(
    streams: &mut HashMap<u32, ActiveStream>,
    cleanup_tx: &mpsc::Sender<(u32, u64)>,
    outbound: &Outbound,
    config: &Arc<V2ServerConfig>,
    stream_id: u32,
    target: TargetAddr,
    token: u64,
) -> bool {
    if streams.contains_key(&stream_id) || streams.len() >= config.max_streams_per_conn {
        return send_close(&outbound.high, stream_id, CloseCode::Rejected);
    }

    let (to_target, to_target_rx) = mpsc::channel::<Bytes>(STREAM_WRITE_CAPACITY);
    let task = tokio::spawn(dial_and_run_tcp_stream(
        target,
        Arc::clone(config),
        stream_id,
        token,
        cleanup_tx.clone(),
        to_target_rx,
        outbound.low.clone(),
        outbound.high.clone(),
    ));
    streams.insert(
        stream_id,
        ActiveStream {
            token,
            kind: StreamKind::Tcp { to_target },
            task,
        },
    );
    true
}

/// Dials a target TCP stream asynchronously and hands it off to [`run_tcp_stream`].
#[allow(clippy::too_many_arguments)]
async fn dial_and_run_tcp_stream(
    target: TargetAddr,
    config: Arc<V2ServerConfig>,
    stream_id: u32,
    token: u64,
    cleanup_tx: mpsc::Sender<(u32, u64)>,
    to_target_rx: mpsc::Receiver<Bytes>,
    low_tx: mpsc::Sender<Frame>,
    high_tx: mpsc::Sender<Frame>,
) {
    let target_stream = match dial_tcp(&target, &config).await {
        Ok(stream) => stream,
        Err(error) => {
            let _ = high_tx.try_send(Frame::StreamClose {
                stream_id,
                code: error.close_code(),
            });
            let _ = cleanup_tx.send((stream_id, token)).await;
            return;
        }
    };
    run_tcp_stream(
        target_stream,
        stream_id,
        token,
        cleanup_tx,
        to_target_rx,
        low_tx,
        config.idle_timeout,
    )
    .await;
}

/// Forwards client stream bytes to the target writer with bounded backpressure.
///
/// Uses a non-blocking `try_send` fast path and falls back to a bounded async
/// send when the per-stream queue is temporarily full so fast client uploads do
/// not spuriously reset the stream.
async fn forward_stream_data(
    streams: &mut HashMap<u32, ActiveStream>,
    out_tx: &mpsc::Sender<Frame>,
    stream_id: u32,
    data: Bytes,
) -> bool {
    let Some(entry) = streams.get(&stream_id) else {
        return send_close(out_tx, stream_id, CloseCode::Reset);
    };
    let StreamKind::Tcp { to_target } = &entry.kind else {
        return send_close(out_tx, stream_id, CloseCode::Rejected);
    };
    let sender = to_target.clone();
    match sender.try_send(data) {
        Ok(()) => true,
        Err(mpsc::error::TrySendError::Full(data)) => {
            match timeout(STREAM_SEND_TIMEOUT, sender.send(data)).await {
                Ok(Ok(())) => true,
                Ok(Err(_)) => {
                    remove_stream(streams, stream_id);
                    send_close(out_tx, stream_id, CloseCode::Normal)
                }
                Err(_) => {
                    remove_stream(streams, stream_id);
                    send_close(out_tx, stream_id, CloseCode::Timeout)
                }
            }
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            remove_stream(streams, stream_id);
            send_close(out_tx, stream_id, CloseCode::Normal)
        }
    }
}

/// Processes one UDP datagram and lazily binds a per-stream IPv4 socket.
///
/// Cached and literal IPv4 destinations use a non-blocking `try_send_to` fast
/// path inside the demux loop. Domain cache misses and `WouldBlock` sends
/// acquire a permit from `udp_ops` (dropping on saturation), coalesce to one
/// in-flight lookup per stream, and check `alive` before sending or closing.
#[allow(clippy::too_many_arguments)]
async fn handle_udp_datagram(
    streams: &mut HashMap<u32, ActiveStream>,
    cleanup: StreamCleanup<'_>,
    out_tx: &mpsc::Sender<Frame>,
    config: &Arc<V2ServerConfig>,
    udp_ops: &Arc<Semaphore>,
    stream_id: u32,
    target: TargetAddr,
    data: Bytes,
) -> bool {
    let now = tokio::time::Instant::now();
    let (existing, cached_dest) = match streams.get(&stream_id) {
        Some(ActiveStream {
            token: entry_token,
            kind:
                StreamKind::Udp {
                    socket,
                    cached_target,
                    alive,
                },
            ..
        }) => {
            let hit = cached_target.lock().ok().and_then(|guard| {
                (guard.target == target && guard.expires_at.is_none_or(|exp| now < exp))
                    .then_some(guard.dest)
            });
            (
                Some((
                    *entry_token,
                    Arc::clone(socket),
                    Arc::clone(cached_target),
                    Arc::clone(alive),
                )),
                hit,
            )
        }
        Some(_) => return send_close(out_tx, stream_id, CloseCode::Rejected),
        None => (None, None),
    };
    if existing.is_none() && streams.len() >= config.max_streams_per_conn {
        return send_close(out_tx, stream_id, CloseCode::Rejected);
    }

    // Literal IPv4 egress check runs synchronously with zero I/O.
    let immediate_dest = match cached_dest {
        Some(dest) => Some(dest),
        None => match &target {
            TargetAddr::Ipv4(ip, port) => {
                if !config.allow_private_egress && is_private_egress_ip(IpAddr::V4(*ip)) {
                    remove_stream(streams, stream_id);
                    return send_close(out_tx, stream_id, CloseCode::EgressBlocked);
                }
                Some(SocketAddr::from((*ip, *port)))
            }
            TargetAddr::Domain(_, _) => None,
        },
    };

    let (stream_token, socket, cache_slot, alive) = match existing {
        Some((entry_token, socket, cache_slot, alive)) => {
            if let Some(dest) = immediate_dest
                && cached_dest.is_none()
                && let Ok(mut guard) = cache_slot.lock()
            {
                *guard = CachedUdpTarget {
                    target: target.clone(),
                    dest,
                    expires_at: None,
                    resolving: false,
                };
            }
            (entry_token, socket, cache_slot, alive)
        }
        None => {
            let initial_dest =
                immediate_dest.unwrap_or_else(|| SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)));
            let initial_expires = immediate_dest.is_none().then_some(now);
            let cache_slot = Arc::new(std::sync::Mutex::new(CachedUdpTarget {
                target: target.clone(),
                dest: initial_dest,
                expires_at: initial_expires,
                resolving: false,
            }));
            let alive = Arc::new(AtomicBool::new(true));
            let socket = match bind_udp_socket(config.dial_timeout).await {
                Ok(socket) => Arc::new(socket),
                Err(error) => return send_close(out_tx, stream_id, error.close_code()),
            };
            let task = tokio::spawn(run_udp_reply_loop(
                Arc::clone(&socket),
                stream_id,
                cleanup.token,
                cleanup.tx.clone(),
                out_tx.clone(),
            ));
            streams.insert(
                stream_id,
                ActiveStream {
                    token: cleanup.token,
                    kind: StreamKind::Udp {
                        socket: Arc::clone(&socket),
                        cached_target: Arc::clone(&cache_slot),
                        alive: Arc::clone(&alive),
                    },
                    task,
                },
            );
            (cleanup.token, socket, cache_slot, alive)
        }
    };

    if let Some(dest) = immediate_dest {
        return match socket.try_send_to(&data, dest) {
            Ok(_) => true,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                let Ok(permit) = Arc::clone(udp_ops).try_acquire_owned() else {
                    return true;
                };
                let dial_timeout = config.dial_timeout;
                let out_tx = out_tx.clone();
                let cleanup_tx = cleanup.tx.clone();
                let token = stream_token;
                tokio::spawn(async move {
                    let _permit = permit;
                    if !alive.load(Ordering::Acquire) {
                        return;
                    }
                    match timeout(dial_timeout, socket.send_to(&data, dest)).await {
                        Ok(Ok(_)) => {}
                        Ok(Err(_)) => {
                            if alive.load(Ordering::Acquire) {
                                let _ = out_tx.try_send(Frame::StreamClose {
                                    stream_id,
                                    code: CloseCode::Reset,
                                });
                                let _ = cleanup_tx.send((stream_id, token)).await;
                            }
                        }
                        Err(_) => {
                            if alive.load(Ordering::Acquire) {
                                let _ = out_tx.try_send(Frame::StreamClose {
                                    stream_id,
                                    code: CloseCode::Timeout,
                                });
                                let _ = cleanup_tx.send((stream_id, token)).await;
                            }
                        }
                    }
                });
                true
            }
            Err(_) => {
                remove_stream(streams, stream_id);
                send_close(out_tx, stream_id, CloseCode::Reset)
            }
        };
    }

    // Domain cache miss: single-flight bounded resolution off the demux loop.
    {
        let Ok(mut guard) = cache_slot.lock() else {
            return true;
        };
        if guard.resolving {
            return true;
        }
        guard.resolving = true;
    }
    let Ok(permit) = Arc::clone(udp_ops).try_acquire_owned() else {
        if let Ok(mut guard) = cache_slot.lock() {
            guard.resolving = false;
        }
        return true;
    };
    let config = Arc::clone(config);
    let out_tx = out_tx.clone();
    let cleanup_tx = cleanup.tx.clone();
    let token = stream_token;
    tokio::spawn(async move {
        let _permit = permit;
        let addresses = match resolve_target(&target, &config).await {
            Ok(addresses) => addresses,
            Err(error) => {
                if let Ok(mut guard) = cache_slot.lock() {
                    guard.resolving = false;
                }
                if alive.load(Ordering::Acquire) {
                    let _ = out_tx.try_send(Frame::StreamClose {
                        stream_id,
                        code: error.close_code(),
                    });
                    let _ = cleanup_tx.send((stream_id, token)).await;
                }
                return;
            }
        };
        if !alive.load(Ordering::Acquire) {
            return;
        }
        let Some(dest) = addresses.first().copied() else {
            if let Ok(mut guard) = cache_slot.lock() {
                guard.resolving = false;
            }
            if alive.load(Ordering::Acquire) {
                let _ = out_tx.try_send(Frame::StreamClose {
                    stream_id,
                    code: CloseCode::Rejected,
                });
                let _ = cleanup_tx.send((stream_id, token)).await;
            }
            return;
        };
        let expires = tokio::time::Instant::now()
            .checked_add(UDP_TARGET_CACHE_TTL)
            .unwrap_or_else(tokio::time::Instant::now);
        if let Ok(mut guard) = cache_slot.lock() {
            *guard = CachedUdpTarget {
                target,
                dest,
                expires_at: Some(expires),
                resolving: false,
            };
        }
        match timeout(config.dial_timeout, socket.send_to(&data, dest)).await {
            Ok(Ok(_)) => {}
            Ok(Err(_)) => {
                if alive.load(Ordering::Acquire) {
                    let _ = out_tx.try_send(Frame::StreamClose {
                        stream_id,
                        code: CloseCode::Reset,
                    });
                    let _ = cleanup_tx.send((stream_id, token)).await;
                }
            }
            Err(_) => {
                if alive.load(Ordering::Acquire) {
                    let _ = out_tx.try_send(Frame::StreamClose {
                        stream_id,
                        code: CloseCode::Timeout,
                    });
                    let _ = cleanup_tx.send((stream_id, token)).await;
                }
            }
        }
    });
    true
}

/// Pumps bytes between one client stream id and its connected TCP target,
/// closing half-open idle targets after `idle_timeout`.
async fn run_tcp_stream(
    stream: TcpStream,
    stream_id: u32,
    token: u64,
    cleanup_tx: mpsc::Sender<(u32, u64)>,
    mut outbound: mpsc::Receiver<Bytes>,
    out_tx: mpsc::Sender<Frame>,
    idle_timeout: Duration,
) {
    let (mut target_read, mut target_write) = stream.into_split();
    let mut buf = BytesMut::with_capacity(MAX_FRAME_PAYLOAD);
    let idle = tokio::time::sleep(idle_timeout);
    tokio::pin!(idle);

    loop {
        if buf.capacity() < MAX_FRAME_PAYLOAD {
            buf.reserve(MAX_FRAME_PAYLOAD);
        }
        let mut limited_read = (&mut target_read).take(MAX_FRAME_PAYLOAD as u64);
        tokio::select! {
            () = &mut idle => {
                let _ = out_tx
                    .send(Frame::StreamClose {
                        stream_id,
                        code: CloseCode::Timeout,
                    })
                    .await;
                break;
            }
            maybe_data = outbound.recv() => match maybe_data {
                Some(data) => {
                    match timeout(STREAM_SEND_TIMEOUT, target_write.write_all(&data)).await {
                        Ok(Ok(())) => {
                            if let Some(next) = tokio::time::Instant::now().checked_add(idle_timeout) {
                                idle.as_mut().reset(next);
                            }
                        }
                        Ok(Err(_)) => {
                            let _ = out_tx
                                .send(Frame::StreamClose {
                                    stream_id,
                                    code: CloseCode::Reset,
                                })
                                .await;
                            break;
                        }
                        Err(_) => {
                            let _ = out_tx
                                .send(Frame::StreamClose {
                                    stream_id,
                                    code: CloseCode::Timeout,
                                })
                                .await;
                            break;
                        }
                    }
                }
                None => break,
            },
            read_result = limited_read.read_buf(&mut buf) => match read_result {
                Ok(0) => {
                    let _ = out_tx
                        .send(Frame::StreamClose {
                            stream_id,
                            code: CloseCode::Normal,
                        })
                        .await;
                    break;
                }
                Ok(_) => {
                    if let Some(next) = tokio::time::Instant::now().checked_add(idle_timeout) {
                        idle.as_mut().reset(next);
                    }
                    let data = if buf.len() <= MAX_FRAME_PAYLOAD / 2 {
                        let data = Bytes::copy_from_slice(&buf);
                        buf.clear();
                        data
                    } else {
                        buf.split().freeze()
                    };
                    if out_tx
                        .send(Frame::StreamData { stream_id, data })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(_) => {
                    let _ = out_tx
                        .send(Frame::StreamClose {
                            stream_id,
                            code: CloseCode::Reset,
                        })
                        .await;
                    break;
                }
            },
        }
    }
    let _ = cleanup_tx.send((stream_id, token)).await;
}

/// Forwards reply datagrams from a per-stream UDP socket back to the client.
///
/// Labels each reply with the actual IPv4 `peer` returned by `recv_from`,
/// reclaims idle sockets after [`UDP_IDLE_TIMEOUT`], and drops a single reply
/// datagram on transient outbound saturation rather than tearing down the flow.
async fn run_udp_reply_loop(
    socket: Arc<UdpSocket>,
    stream_id: u32,
    token: u64,
    cleanup_tx: mpsc::Sender<(u32, u64)>,
    out_tx: mpsc::Sender<Frame>,
) {
    let mut buf = vec![0u8; MAX_FRAME_PAYLOAD];
    const UDP_CONTROL_HEADROOM: usize = 8;
    loop {
        let (read, peer) = match timeout(UDP_IDLE_TIMEOUT, socket.recv_from(&mut buf)).await {
            Ok(Ok((read, peer))) => (read, peer),
            Ok(Err(_)) | Err(_) => break,
        };
        if out_tx.is_closed() {
            break;
        }
        // Keep headroom in outbound.high so UDP bursts never drop Pong/StreamClose.
        if out_tx.capacity() <= UDP_CONTROL_HEADROOM {
            continue;
        }
        let SocketAddr::V4(v4) = peer else {
            continue;
        };
        let frame = Frame::UdpDatagram {
            stream_id,
            target: TargetAddr::Ipv4(*v4.ip(), v4.port()),
            data: Bytes::copy_from_slice(&buf[..read]),
        };
        match out_tx.try_send(frame) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
            Err(mpsc::error::TrySendError::Closed(_)) => break,
        }
    }
    let _ = cleanup_tx.send((stream_id, token)).await;
}

/// Resolves a target to bounded IPv4 addresses while enforcing egress policy.
async fn resolve_target(
    target: &TargetAddr,
    config: &V2ServerConfig,
) -> Result<Vec<SocketAddr>, TargetError> {
    match target {
        TargetAddr::Ipv4(ip, port) => {
            if !config.allow_private_egress && is_private_egress_ip(IpAddr::V4(*ip)) {
                return Err(TargetError::EgressBlocked);
            }
            Ok(vec![SocketAddr::from((*ip, *port))])
        }
        TargetAddr::Domain(domain, port) => {
            let deadline = match tokio::time::Instant::now().checked_add(config.dial_timeout) {
                Some(deadline) => deadline,
                None => return Err(TargetError::Timeout),
            };
            let entries =
                match crate::dns::lookup_host_until(domain.as_str(), *port, deadline).await {
                    Ok(entries) => entries,
                    Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
                        return Err(TargetError::Timeout);
                    }
                    Err(_) => return Err(TargetError::Rejected),
                };

            let mut addresses = Vec::new();
            let mut blocked = false;
            for address in entries {
                if !matches!(address, SocketAddr::V4(_)) {
                    continue;
                }
                if !config.allow_private_egress && is_private_egress_ip(address.ip()) {
                    blocked = true;
                    continue;
                }
                addresses.push(address);
                if addresses.len() >= MAX_RESOLVED_ADDRS {
                    break;
                }
            }
            if addresses.is_empty() {
                return Err(if blocked {
                    TargetError::EgressBlocked
                } else {
                    TargetError::Rejected
                });
            }
            Ok(addresses)
        }
    }
}

/// Resolves and connects a target TCP stream within a single shared dial deadline.
async fn dial_tcp(target: &TargetAddr, config: &V2ServerConfig) -> Result<TcpStream, TargetError> {
    let deadline = tokio::time::Instant::now().checked_add(config.dial_timeout);
    let addresses = resolve_target(target, config).await?;
    let total = addresses.len().max(1);
    let mut saw_timeout = false;

    for (index, address) in addresses.into_iter().enumerate() {
        let remaining = match deadline {
            Some(deadline) => match deadline.checked_duration_since(tokio::time::Instant::now()) {
                Some(remaining) if !remaining.is_zero() => remaining,
                _ => return Err(TargetError::Timeout),
            },
            None => config.dial_timeout,
        };
        let attempts_left = total.saturating_sub(index).max(1);
        let mut attempt = remaining / u32::try_from(attempts_left).unwrap_or(u32::MAX);
        if attempt.is_zero() {
            attempt = remaining.min(Duration::from_millis(1));
        }
        if attempts_left > 1 {
            attempt = attempt.min(Duration::from_secs(2));
        }
        match timeout(attempt, TcpStream::connect(address)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(_)) => {}
            Err(_) => {
                saw_timeout = true;
            }
        }
    }
    if saw_timeout {
        Err(TargetError::Timeout)
    } else {
        Err(TargetError::Rejected)
    }
}

/// Binds an ephemeral IPv4 UDP socket lazily for a stream.
async fn bind_udp_socket(dial_timeout: Duration) -> Result<UdpSocket, TargetError> {
    let bind_addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
    match timeout(dial_timeout, UdpSocket::bind(bind_addr)).await {
        Ok(Ok(socket)) => Ok(socket),
        Ok(Err(_)) => Err(TargetError::Rejected),
        Err(_) => Err(TargetError::Timeout),
    }
}

/// Removes a stream entry, marks UDP streams dead, drops writer sender, and aborts its task.
fn remove_stream(streams: &mut HashMap<u32, ActiveStream>, stream_id: u32) {
    if let Some(entry) = streams.remove(&stream_id) {
        if let StreamKind::Udp { alive, .. } = &entry.kind {
            alive.store(false, Ordering::Release);
        }
        entry.task.abort();
    }
}

/// Attempts to enqueue an outbound frame without blocking.
///
/// Returns `false` only when the outbound writer channel is closed so a
/// transient queue-full burst never tears down healthy multiplexed streams.
fn try_send_frame(out_tx: &mpsc::Sender<Frame>, frame: Frame) -> bool {
    !matches!(
        out_tx.try_send(frame),
        Err(mpsc::error::TrySendError::Closed(_))
    )
}

/// Attempts to send a StreamClose; returns false when the connection must close.
fn send_close(out_tx: &mpsc::Sender<Frame>, stream_id: u32, code: CloseCode) -> bool {
    try_send_frame(out_tx, Frame::StreamClose { stream_id, code })
}

/// Current Unix time in seconds, saturating to zero before the epoch.
fn now_unix_secs() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_secs(),
        Err(_) => 0,
    }
}
