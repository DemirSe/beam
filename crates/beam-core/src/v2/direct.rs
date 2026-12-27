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
use std::sync::OnceLock;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream as ClientTlsStream;
use tokio_rustls::server::TlsStream as ServerTlsStream;

use super::MAX_TARGET_LEN;
use super::client::{V2ClientConfig, V2ClientError, V2Session};
use super::frame::{
    DirectAckCode, Frame, FrameError, TargetAddr, encode_frame_prefixed, read_frame_max,
    write_frame,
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
    /// Only a pre-`AuthAck` close or rejection of the unknown `Direct` channel
    /// (a v3-like server), `DirectAck::Unsupported`, or `DirectAck::Limit`
    /// maps here. Post-`AuthAck` EOF, resets, and protocol errors return
    /// [`Self::Client`]. Callers should fall back to the `Bulk` mux without
    /// recording an outage failure.
    #[error("direct channel unavailable")]
    Unsupported,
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
    /// Returns whether this error means the server does not offer Direct.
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
        // failed authentication: it closes silently. Treat it as unsupported
        // so the caller can fall back to the Bulk mux.
        Err(V2ClientError::AuthRejected) => return Err(DirectError::Unsupported),
        Err(error) => return Err(DirectError::Client(error)),
    };
    if !extra_sent {
        session.send(&open).await?;
    }

    let ack = match session.recv_timeout(direct_ack_timeout(config)).await? {
        Some(ack) => ack,
        None => {
            return Err(DirectError::Client(V2ClientError::Io(io::Error::new(
                ErrorKind::UnexpectedEof,
                "direct connection closed before DirectAck",
            ))));
        }
    };
    match ack {
        Frame::DirectAck {
            ok: true,
            code: DirectAckCode::Ok,
        } => {}
        Frame::DirectAck {
            code: DirectAckCode::Unsupported | DirectAckCode::Limit,
            ..
        } => return Err(DirectError::Unsupported),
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

    let stream = session.into_tls_stream().map_err(DirectError::Client)?;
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

/// Raw TCP byte stream carried by a `Direct` connection after `DirectAck::Ok`.
pub struct V2DirectTcpStream {
    stream: ClientTlsStream<TcpStream>,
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
        match Pin::new(&mut this.stream).poll_read(cx, buf) {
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
        match Pin::new(&mut this.stream).poll_write(cx, &buf[..allowed]) {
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
        Pin::new(&mut this.stream).poll_flush(cx)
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
        match Pin::new(&mut this.stream).poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
        }
        let (tcp, _connection) = this.stream.get_mut();
        match Pin::new(tcp).poll_shutdown(cx) {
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
fn ktls_probe() -> bool {
    static PROBE: OnceLock<bool> = OnceLock::new();
    *PROBE.get_or_init(beam_sys::probe_ktls_support)
}

#[cfg(target_os = "linux")]
fn ktls_precheck(tls_stream: &mut ServerTlsStream<TcpStream>, config: &V2ServerConfig) -> bool {
    if !ktls_probe() || !config.tls.enable_secret_extraction {
        return false;
    }
    let (_, connection) = tls_stream.get_mut();
    if connection.is_handshaking() || connection.wants_write() {
        return false;
    }
    let Some(suite) = connection.negotiated_cipher_suite() else {
        return false;
    };
    if !matches!(
        suite.suite(),
        rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
            | rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
            | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
    ) {
        return false;
    }
    // Drain any complete buffered records before the handoff, then require no
    // pending plaintext, no queued TLS output, and no peer close.
    let state = match connection.process_new_packets() {
        Ok(state) => state,
        Err(_) => return false,
    };
    if state.plaintext_bytes_to_read() != 0
        || state.tls_bytes_to_write() != 0
        || state.peer_has_closed()
        || connection.wants_write()
    {
        return false;
    }
    // Both directions must be drained before `setsockopt`. rustls 0.23 does
    // not expose its deframer's remaining ciphertext byte count, so a partial
    // TLS record already consumed from the socket cannot be observed here;
    // `into_first_chunk` still rejects pending plaintext, close, and EOF.
    matches!(
        connection.reader().into_first_chunk(),
        Err(error) if error.kind() == ErrorKind::WouldBlock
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

async fn run_userspace_direct_relay(
    tls_stream: ServerTlsStream<TcpStream>,
    target: TcpStream,
    idle_timeout: Duration,
) {
    use crate::relay::RelayActivity;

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
    activity: &crate::relay::RelayActivity,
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
    activity: &crate::relay::RelayActivity,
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
    activity: &crate::relay::RelayActivity,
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
    activity: &crate::relay::RelayActivity,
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
    activity: &crate::relay::RelayActivity,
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
    use super::{DIRECT_KTLS_PIPE_SIZE, build_ktls_keys, split_aes_gcm_iv};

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
}

#[cfg(test)]
mod record_cap_tests {
    use super::{
        DIRECT_TLS_RECORD_BYTES, MAX_DIRECT_RECORDS, copy_one_way_plain, record_count_for_bytes,
        record_write_allowance,
    };
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn record_cap_is_below_tls13_confidentiality_limit() {
        assert_eq!(MAX_DIRECT_RECORDS, 1 << 22);
        const {
            assert!(MAX_DIRECT_RECORDS < (1 << 24));
        }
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
        let activity = crate::relay::RelayActivity::new();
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
}
