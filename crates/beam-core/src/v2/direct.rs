//! Beam v2 Bulk-Direct dedicated channel.
//!
//! A `Direct` connection authenticates with the normal `AuthHello` using
//! channel tag 3, exchanges one `DirectOpen` / `DirectAck` frame, then carries
//! a single raw TCP byte stream with no Beam frame headers. On Linux the server
//! upgrades eligible connections to kTLS and relays with `splice(2)`; when the
//! kTLS pre-check fails before touching the socket, it falls back to a
//! userspace TLS 1.3 relay on the same connection.

use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream as ClientTlsStream;
use tokio_rustls::server::TlsStream as ServerTlsStream;

use super::MAX_TARGET_LEN;
use super::client::{V2ClientConfig, V2ClientError, V2Session, read_frame_record_bounded};
use super::frame::{
    DirectAckCode, Frame, FrameError, MAX_ENCODED_FRAME_LEN, TargetAddr, encode_frame_prefixed,
    read_frame_max, write_frame,
};
use super::server::{
    V2ServerConfig, apply_push_keepalive, dial_tcp, tcp_stream_idle_timeout_for_port,
};

/// Maximum plaintext bytes relayed in one direction of a single direct stream.
///
/// Used together with [`MAX_DIRECT_RECORDS`], this bounds large transfers.
/// The record cap bounds tiny writes that would otherwise reach the TLS 1.3
/// AES-GCM `KeyUpdate` limit first.
pub const MAX_DIRECT_STREAM_BYTES: u64 = 32 * 1024 * 1024 * 1024;

/// Maximum TLS records/writes emitted per direction of one direct stream.
///
/// rustls' AES-GCM `confidentiality_limit` is `1 << 24` records, not bytes.
/// Keeping each direct direction at `1 << 22` records leaves a 4x margin, so
/// `KeyUpdate` cannot trigger before the stream closes with a clean FIN.
pub const MAX_DIRECT_RECORDS: u64 = 1 << 22;

/// Maximum lifetime of one direct stream.
pub const MAX_DIRECT_STREAM_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

const MAX_DIRECT_OPEN_FRAME_LEN: usize = 1 + 1 + 1 + MAX_TARGET_LEN + 2;
const DIRECT_TLS_RECORD_BYTES: u64 = 16 * 1024;
const DIRECT_COPY_BUFFER: usize = 16 * 1024;
const DIRECT_SHUTDOWN_TIMEOUT_CAP: Duration = Duration::from_secs(30);
/// Splice pipe size for each direction of a Direct kTLS relay.
///
/// 128 KiB reduces per-flow buffering and measured better for multi-flow and
/// upload traffic within the pipe-page budget than 256K/512K/1M.
#[cfg(target_os = "linux")]
const DIRECT_KTLS_PIPE_SIZE: usize = 128 * 1024;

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
    /// The connection closed, reset, truncated, or rejected authentication
    /// before `AuthAck` (a v3-like server, bad authentication, or a transient
    /// network close). Callers should fall back to the `Bulk` mux with only a
    /// short backoff. Auth failures still fail authentication on that mux.
    #[error("direct channel closed before authentication acknowledgment")]
    Ambiguous,
    /// The server answered `DirectAck::Limit`: the per-user direct connection
    /// cap was reached. Callers should fall back to the `Bulk` mux for this
    /// flow only, with no global cooldown or outage failure.
    #[error("direct channel connection limit reached")]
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

fn map_direct_connect_error(error: V2ClientError) -> DirectError {
    match error {
        V2ClientError::AuthRejected => DirectError::Ambiguous,
        V2ClientError::Io(error) if is_handshake_close(&error) => DirectError::Ambiguous,
        V2ClientError::Frame(FrameError::Io(error)) if is_handshake_close(&error) => {
            DirectError::Ambiguous
        }
        other => DirectError::Client(other),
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
    let open = Frame::DirectOpen { target };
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
        session.send(&open).await?;
    }

    let (mut tls_stream, ktls_ulp_attached) = session
        .into_direct_tls_stream()
        .map_err(DirectError::Client)?;
    let ack_result = tokio::time::timeout(direct_ack_timeout(config), async {
        let (tcp, connection) = tls_stream.get_mut();
        read_frame_record_bounded(tcp, connection, MAX_ENCODED_FRAME_LEN).await
    })
    .await
    .map_err(|_| DirectError::Client(V2ClientError::Timeout))?
    .map_err(|error| DirectError::Client(V2ClientError::Frame(error)))?;
    let ack = match ack_result {
        Some(ack) => ack,
        None => {
            return Err(DirectError::Client(V2ClientError::Io(io::Error::new(
                ErrorKind::UnexpectedEof,
                "direct connection closed before DirectAck",
            ))));
        }
    };
    ack.validate_for_channel(super::frame::ChannelKind::Direct)
        .map_err(|error| DirectError::Client(V2ClientError::Frame(error)))?;
    match ack {
        Frame::DirectAck {
            ok: true,
            code: DirectAckCode::Ok,
        } => {}
        Frame::DirectAck {
            code: DirectAckCode::Unsupported,
            ..
        } => return Err(DirectError::Unsupported),
        Frame::DirectAck {
            code: DirectAckCode::Limit,
            ..
        } => return Err(DirectError::Limit),
        Frame::DirectAck {
            code: DirectAckCode::Rejected,
            ..
        } => return Err(DirectError::Rejected),
        Frame::DirectAck {
            code: DirectAckCode::Ok,
            ..
        } => {
            return Err(DirectError::Client(V2ClientError::Frame(
                FrameError::InvalidDirectAck,
            )));
        }
        _ => return Err(DirectError::Client(V2ClientError::UnexpectedFrame)),
    }

    let stream = maybe_upgrade_client_to_ktls(tls_stream, config, ktls_ulp_attached)?;
    Ok(V2DirectTcpStream {
        stream,
        write_closed: false,
        read_eof: false,
        bytes_read: 0,
        bytes_written: 0,
        records_written: 0,
        deadline: Instant::now()
            .checked_add(MAX_DIRECT_STREAM_LIFETIME)
            .unwrap_or_else(Instant::now),
    })
}

enum ClientDirectTransport {
    Tls(Box<ClientTlsStream<TcpStream>>),
    #[cfg(target_os = "linux")]
    Ktls(TcpStream),
}

/// Raw TCP byte stream carried by a `Direct` connection after `DirectAck::Ok`.
pub struct V2DirectTcpStream {
    stream: ClientDirectTransport,
    write_closed: bool,
    read_eof: bool,
    bytes_read: u64,
    bytes_written: u64,
    records_written: u64,
    deadline: Instant,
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

    fn finish_write_limit(
        &mut self,
        cx: &mut Context<'_>,
        message: &'static str,
    ) -> Poll<io::Result<usize>> {
        match Pin::new(self).poll_shutdown(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Err(io::Error::other(message))),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        }
    }
}

impl AsyncRead for V2DirectTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 || this.read_eof {
            return Poll::Ready(Ok(()));
        }
        if Instant::now() >= this.deadline {
            return Poll::Ready(Err(io::Error::new(
                ErrorKind::TimedOut,
                "direct stream lifetime expired",
            )));
        }
        let before = buf.filled().len();
        let polled = match &mut this.stream {
            ClientDirectTransport::Tls(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
            #[cfg(target_os = "linux")]
            ClientDirectTransport::Ktls(stream) => Pin::new(stream).poll_read(cx, buf),
        };
        match polled {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                let added = buf.filled().len().saturating_sub(before);
                if added == 0 {
                    this.read_eof = true;
                } else {
                    this.bytes_read = this.bytes_read.saturating_add(added as u64);
                    if this.bytes_read > MAX_DIRECT_STREAM_BYTES {
                        return Poll::Ready(Err(io::Error::other(
                            "direct stream byte limit exceeded",
                        )));
                    }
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
        if this.write_closed {
            return Poll::Ready(Err(io::Error::new(
                ErrorKind::BrokenPipe,
                "direct stream write half is closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if Instant::now() >= this.deadline {
            return Poll::Ready(Err(io::Error::new(
                ErrorKind::TimedOut,
                "direct stream lifetime expired",
            )));
        }
        if this.bytes_written >= MAX_DIRECT_STREAM_BYTES {
            return this.finish_write_limit(cx, "direct stream byte limit exceeded");
        }
        if this.records_written >= MAX_DIRECT_RECORDS {
            return this.finish_write_limit(cx, "direct stream record limit exceeded");
        }
        let remaining = MAX_DIRECT_STREAM_BYTES - this.bytes_written;
        let allowed = usize::try_from(remaining)
            .unwrap_or(usize::MAX)
            .min(record_write_allowance(
                MAX_DIRECT_RECORDS - this.records_written,
            ))
            .min(buf.len());
        let polled = match &mut this.stream {
            ClientDirectTransport::Tls(stream) => {
                Pin::new(stream.as_mut()).poll_write(cx, &buf[..allowed])
            }
            #[cfg(target_os = "linux")]
            ClientDirectTransport::Ktls(stream) => Pin::new(stream).poll_write(cx, &buf[..allowed]),
        };
        match polled {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(written)) => {
                this.bytes_written = this.bytes_written.saturating_add(written as u64);
                this.records_written = this
                    .records_written
                    .saturating_add(record_count_for_bytes(written));
                Poll::Ready(Ok(written))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_closed {
            return Poll::Ready(Ok(()));
        }
        if Instant::now() >= this.deadline {
            return Poll::Ready(Err(io::Error::new(
                ErrorKind::TimedOut,
                "direct stream lifetime expired",
            )));
        }
        match &mut this.stream {
            ClientDirectTransport::Tls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
            #[cfg(target_os = "linux")]
            ClientDirectTransport::Ktls(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    /// Half-closes the raw TCP write side after flushing pending TLS records.
    ///
    /// Direct mode uses a bare TCP FIN instead of `close_notify`, because a
    /// Linux kTLS receive path cannot accept TLS alert records after the raw
    /// switch.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_closed {
            return Poll::Ready(Ok(()));
        }
        if Instant::now() >= this.deadline {
            return Poll::Ready(Err(io::Error::new(
                ErrorKind::TimedOut,
                "direct stream lifetime expired",
            )));
        }
        let flushed = match &mut this.stream {
            ClientDirectTransport::Tls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
            #[cfg(target_os = "linux")]
            ClientDirectTransport::Ktls(stream) => Pin::new(stream).poll_flush(cx),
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
        Some(DirectTransport::Ktls(mut tcp)) => {
            if send_direct_ack_ktls(&mut tcp, DirectAckCode::Ok, config.handshake_timeout)
                .await
                .is_err()
            {
                return;
            }
            run_ktls_direct_relay(tcp, target_stream, idle_timeout).await;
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
    Ktls(TcpStream),
}

#[cfg(target_os = "linux")]
pub(crate) fn ktls_probe() -> bool {
    beam_sys::probe_ktls_support()
}

#[cfg(target_os = "linux")]
fn ktls_supported_suite(suite: rustls::CipherSuite) -> bool {
    matches!(
        suite,
        rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
            | rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
            | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
    )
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

    if !ktls_precheck(&mut tls_stream, config) {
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
            Some(DirectTransport::Ktls(tcp))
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
    if !ktls_probe() || !config.tls.enable_secret_extraction || !ktls_ulp_attached {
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
async fn run_ktls_direct_relay(client: TcpStream, target: TcpStream, idle_timeout: Duration) {
    use std::os::fd::AsRawFd;

    use crate::relay::{RelayActivity, RelayConfig, copy_one_way_async};

    let client_fd = client.as_raw_fd();
    let target_fd = target.as_raw_fd();
    let relay_config = RelayConfig::new()
        .with_idle_timeout(idle_timeout)
        .with_max_bytes(Some(MAX_DIRECT_STREAM_BYTES))
        .with_max_writes(Some(MAX_DIRECT_RECORDS))
        .with_shutdown_timeout(idle_timeout.min(DIRECT_SHUTDOWN_TIMEOUT_CAP))
        .with_pipe_size(DIRECT_KTLS_PIPE_SIZE);
    let activity = RelayActivity::new();

    let up = async {
        let (source, sink) = clone_splice_fds(&client, &target)?;
        copy_one_way_async(source, sink, &relay_config, Some(&activity))
            .await
            .map(|_| ())
    };
    let down = async {
        let (source, sink) = clone_splice_fds(&target, &client)?;
        copy_one_way_async(source, sink, &relay_config, Some(&activity))
            .await
            .map(|_| ())
    };

    let lifetime_deadline = Instant::now()
        .checked_add(MAX_DIRECT_STREAM_LIFETIME)
        .unwrap_or_else(Instant::now);
    let result =
        tokio::time::timeout_at(tokio::time::Instant::from_std(lifetime_deadline), async {
            tokio::try_join!(up, down)
        })
        .await;

    match result {
        Ok(Ok(_)) => {}
        Ok(Err(error)) if error.kind() == ErrorKind::TimedOut => {
            let _ = beam_sys::shutdown_write(client_fd);
            let _ = beam_sys::shutdown_write(target_fd);
        }
        Ok(Err(error)) => {
            // A post-Ack TLS control record appears here as a kTLS read error
            // (for example splice EINVAL). Close both sides instead of risking
            // a key-state desync.
            tracing::debug!(%error, "direct kTLS relay ended with error");
            let _ = beam_sys::shutdown_write(client_fd);
            let _ = beam_sys::shutdown_write(target_fd);
        }
        Err(_) => {
            tracing::debug!("direct kTLS relay reached lifetime cap");
            let _ = beam_sys::shutdown_write(client_fd);
            let _ = beam_sys::shutdown_write(target_fd);
        }
    }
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
    let lifetime_deadline = Instant::now()
        .checked_add(MAX_DIRECT_STREAM_LIFETIME)
        .unwrap_or_else(Instant::now);
    let shutdown_timeout = idle_timeout.min(DIRECT_SHUTDOWN_TIMEOUT_CAP);

    let up = async {
        copy_one_way_plain(
            &mut client_read,
            &mut target_write,
            idle_timeout,
            &activity,
            MAX_DIRECT_STREAM_BYTES,
            MAX_DIRECT_RECORDS,
            lifetime_deadline,
        )
        .await?;
        shutdown_async_writer(&mut target_write, shutdown_timeout).await
    };
    let down = async {
        copy_one_way_plain(
            &mut target_read,
            &mut client_write,
            idle_timeout,
            &activity,
            MAX_DIRECT_STREAM_BYTES,
            MAX_DIRECT_RECORDS,
            lifetime_deadline,
        )
        .await?;
        flush_with_idle(
            &mut client_write,
            idle_timeout,
            &activity,
            lifetime_deadline,
        )
        .await?;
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

fn next_wait(
    idle_timeout: Duration,
    activity: &RelayActivity,
    lifetime_deadline: Instant,
) -> io::Result<Duration> {
    let now = Instant::now();
    if now >= lifetime_deadline {
        return Err(io::Error::new(
            ErrorKind::TimedOut,
            "direct stream lifetime expired",
        ));
    }
    let elapsed = activity.elapsed_at(now).unwrap_or_default();
    if elapsed >= idle_timeout {
        return Err(io::Error::new(
            ErrorKind::TimedOut,
            "direct stream idle timeout",
        ));
    }
    let wait = (idle_timeout - elapsed).min(lifetime_deadline - now);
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
    lifetime_deadline: Instant,
) -> io::Result<Option<usize>> {
    loop {
        let wait = next_wait(idle_timeout, activity, lifetime_deadline)?;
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
    lifetime_deadline: Instant,
    records: &mut u64,
    max_records: u64,
) -> io::Result<usize> {
    let total = data.len();
    while !data.is_empty() && *records < max_records {
        let wait = next_wait(idle_timeout, activity, lifetime_deadline)?;
        match tokio::time::timeout(wait, writer.write(data)).await {
            Ok(Ok(0)) => {
                return Err(io::Error::new(
                    ErrorKind::WriteZero,
                    "direct relay write returned zero",
                ));
            }
            Ok(Ok(written)) => {
                *records = records.saturating_add(record_count_for_bytes(written));
                data = &data[written..];
                activity.touch();
            }
            Ok(Err(error)) if error.kind() == ErrorKind::Interrupted => continue,
            Ok(Err(error)) => return Err(error),
            Err(_) => continue,
        }
    }
    Ok(total - data.len())
}

async fn flush_with_idle<W: AsyncWrite + Unpin>(
    writer: &mut W,
    idle_timeout: Duration,
    activity: &RelayActivity,
    lifetime_deadline: Instant,
) -> io::Result<()> {
    loop {
        let wait = next_wait(idle_timeout, activity, lifetime_deadline)?;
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
    max_bytes: u64,
    max_records: u64,
    lifetime_deadline: Instant,
) -> io::Result<()> {
    let mut buffer = [0u8; DIRECT_COPY_BUFFER];
    let mut moved = 0u64;
    let mut records = 0u64;
    while moved < max_bytes && records < max_records {
        let read_limit = usize::try_from(max_bytes - moved)
            .unwrap_or(usize::MAX)
            .min(buffer.len());
        if read_limit == 0 {
            break;
        }
        let Some(read) = read_with_idle(
            reader,
            &mut buffer[..read_limit],
            idle_timeout,
            activity,
            lifetime_deadline,
        )
        .await?
        else {
            break;
        };
        if read == 0 {
            break;
        }
        activity.touch();
        let written = write_all_with_idle(
            writer,
            &buffer[..read],
            idle_timeout,
            activity,
            lifetime_deadline,
            &mut records,
            max_records,
        )
        .await?;
        activity.touch();
        moved = moved.saturating_add(written as u64);
        if written < read {
            break;
        }
    }
    flush_with_idle(writer, idle_timeout, activity, lifetime_deadline).await
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::time::Duration;

    use super::{
        ClientDirectTransport, DIRECT_KTLS_PIPE_SIZE, KtlsPrecheckState, build_ktls_keys,
        install_client_ktls_or_close, ktls_client_precheck_passes, ktls_client_supported_suite,
        ktls_precheck_passes, ktls_supported_suite, split_aes_gcm_iv,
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
        for suite in [
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
            rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        ] {
            assert!(ktls_supported_suite(suite));
        }
        assert!(!ktls_supported_suite(
            rustls::CipherSuite::TLS13_AES_128_CCM_SHA256
        ));
        assert!(ktls_client_supported_suite(
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
        ));
        for suite in [
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
            rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        ] {
            assert!(!ktls_client_supported_suite(suite));
            let client_fallback = KtlsPrecheckState {
                suite: Some(suite),
                ..ready
            };
            assert!(ktls_precheck_passes(client_fallback));
            assert!(
                !ktls_client_precheck_passes(client_fallback),
                "client must fall back to userspace TLS for {suite:?}"
            );
        }
        assert!(!ktls_client_supported_suite(
            rustls::CipherSuite::TLS13_AES_128_CCM_SHA256
        ));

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
}

#[cfg(test)]
mod record_cap_tests {
    use super::{
        DIRECT_TLS_RECORD_BYTES, MAX_DIRECT_RECORDS, MAX_DIRECT_STREAM_BYTES, copy_one_way_plain,
        record_count_for_bytes, record_write_allowance,
    };
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn record_cap_is_below_tls13_confidentiality_limit() {
        assert_eq!(MAX_DIRECT_RECORDS, 1 << 22);
        const {
            assert!(MAX_DIRECT_RECORDS < (1 << 24));
        }
        assert!(
            MAX_DIRECT_STREAM_BYTES.div_ceil(DIRECT_TLS_RECORD_BYTES) < MAX_DIRECT_RECORDS,
            "byte cap must imply fewer than MAX_DIRECT_RECORDS 16 KiB TLS records"
        );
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

    #[tokio::test]
    async fn plain_copy_stops_at_record_limit_and_flushes() {
        let (mut source_tx, mut source_rx) = tokio::io::duplex(64 * 1024);
        let payload = vec![0x5a_u8; 64 * 1024];
        let writer = tokio::spawn(async move {
            source_tx.write_all(&payload).await.expect("write source");
            source_tx.shutdown().await.expect("shutdown source");
        });
        let (mut sink_tx, mut sink_rx) = tokio::io::duplex(128 * 1024);
        let activity = super::RelayActivity::new();
        let deadline = Instant::now()
            .checked_add(Duration::from_secs(30))
            .expect("deadline");
        copy_one_way_plain(
            &mut source_rx,
            &mut sink_tx,
            Duration::from_secs(5),
            &activity,
            u64::MAX,
            3,
            deadline,
        )
        .await
        .expect("copy within record limit");
        sink_tx.shutdown().await.expect("shutdown sink");
        let mut received = Vec::new();
        sink_rx.read_to_end(&mut received).await.expect("read sink");
        assert_eq!(received.len(), 3 * 16 * 1024);
        assert!(received.iter().all(|&byte| byte == 0x5a));
        writer.await.expect("writer join");
    }

    #[tokio::test]
    async fn plain_copy_stops_at_byte_limit_without_over_reading() {
        let (mut source_tx, mut source_rx) = tokio::io::duplex(256);
        source_tx
            .write_all(&[0x5a_u8; 100])
            .await
            .expect("write source");
        source_tx.shutdown().await.expect("shutdown source");
        let (mut sink_tx, mut sink_rx) = tokio::io::duplex(256);
        let activity = super::RelayActivity::new();
        let deadline = Instant::now()
            .checked_add(Duration::from_secs(30))
            .expect("deadline");
        copy_one_way_plain(
            &mut source_rx,
            &mut sink_tx,
            Duration::from_secs(5),
            &activity,
            64,
            u64::MAX,
            deadline,
        )
        .await
        .expect("copy at byte limit");
        sink_tx.shutdown().await.expect("shutdown sink");
        let mut received = Vec::new();
        sink_rx.read_to_end(&mut received).await.expect("read sink");
        assert_eq!(received, vec![0x5a_u8; 64]);
        let mut rest = Vec::new();
        source_rx
            .read_to_end(&mut rest)
            .await
            .expect("read remaining source");
        assert_eq!(rest.len(), 36, "copy must not read past the byte cap");
    }

    #[tokio::test]
    async fn plain_copy_zero_byte_limit_flushes_without_reading() {
        let (mut source_tx, mut source_rx) = tokio::io::duplex(64);
        source_tx.write_all(b"data").await.expect("write source");
        let (mut sink_tx, mut sink_rx) = tokio::io::duplex(64);
        let activity = super::RelayActivity::new();
        let deadline = Instant::now()
            .checked_add(Duration::from_secs(30))
            .expect("deadline");
        copy_one_way_plain(
            &mut source_rx,
            &mut sink_tx,
            Duration::from_secs(5),
            &activity,
            0,
            u64::MAX,
            deadline,
        )
        .await
        .expect("zero-byte limit copy");
        sink_tx.shutdown().await.expect("shutdown sink");
        let mut received = Vec::new();
        sink_rx.read_to_end(&mut received).await.expect("read sink");
        assert!(received.is_empty(), "zero byte cap must relay nothing");
        let mut rest = [0u8; 4];
        source_rx
            .read_exact(&mut rest)
            .await
            .expect("read unread source");
        assert_eq!(&rest, b"data");
    }

    #[tokio::test]
    async fn plain_copy_record_limit_leaves_excess_source_unread() {
        let (mut source_tx, mut source_rx) = tokio::io::duplex(64 * 1024);
        source_tx
            .write_all(&vec![0x33_u8; 20 * 1024])
            .await
            .expect("write source");
        source_tx.shutdown().await.expect("shutdown source");
        let (mut sink_tx, mut sink_rx) = tokio::io::duplex(64 * 1024);
        let activity = super::RelayActivity::new();
        let deadline = Instant::now()
            .checked_add(Duration::from_secs(30))
            .expect("deadline");
        copy_one_way_plain(
            &mut source_rx,
            &mut sink_tx,
            Duration::from_secs(5),
            &activity,
            u64::MAX,
            1,
            deadline,
        )
        .await
        .expect("copy at record limit");
        sink_tx.shutdown().await.expect("shutdown sink");
        let mut received = Vec::new();
        sink_rx.read_to_end(&mut received).await.expect("read sink");
        assert_eq!(received.len(), 16 * 1024);
        let mut rest = Vec::new();
        source_rx
            .read_to_end(&mut rest)
            .await
            .expect("read remaining source");
        assert_eq!(rest.len(), 4 * 1024);
    }
}
