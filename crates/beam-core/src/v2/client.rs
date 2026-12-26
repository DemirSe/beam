//! Beam v2 TCP + TLS 1.3 client session.
//!
//! Wraps a pinned TLS stream in a minimal authenticated frame session. Every
//! connect, handshake, receive, and ping is bounded by a timeout, and error
//! messages never contain keys, nonces, or payload bytes.

use std::fmt;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::pki_types::ServerName;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::{TcpSocket, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use zeroize::Zeroizing;

use super::auth::compute_auth_mac;
use super::frame::{
    AuthCode, ChannelKind, Frame, FrameError, TargetAddr, read_frame_max, read_frame_with_buf,
    write_frame, write_frame_with_buf,
};
use super::{AUTH_KEY_LEN, NONCE_LEN, PROTOCOL_VERSION};
pub use crate::client::SocketProtector;

/// Tight upper bound for pre-auth `AuthAck` frames.
const MAX_AUTH_FRAME_LEN: usize = 128;

/// Default TCP connect timeout (matches the 3-5 s reconnect goal).
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default TLS and authentication handshake timeout.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Default deadline for client frame writes and TLS shutdown.
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Default maximum concurrently tracked streams per lane (matches the server).
pub const DEFAULT_MAX_STREAMS_PER_LANE: usize = 128;

/// Errors returned by Beam v2 client operations.
///
/// Messages contain only static text and numeric protocol fields.
#[derive(Debug, thiserror::Error)]
pub enum V2ClientError {
    /// Server rejected the client protocol version.
    #[error(
        "server rejected client version; please update Beam (server {server_version}, client {client_version})"
    )]
    VersionMismatch {
        /// Protocol version reported by the server.
        server_version: u8,
        /// Protocol version requested by the client.
        client_version: u8,
    },
    /// Server refused authentication or closed during the handshake.
    #[error("authentication rejected")]
    AuthRejected,
    /// A connect, handshake, receive, I/O, or ping deadline elapsed.
    #[error("operation timed out")]
    Timeout,
    /// Server sent an unexpected frame while a Pong reply was awaited.
    #[error("unexpected frame while awaiting pong")]
    UnexpectedFrame,
    /// Frame encoding, decoding, or stream I/O failure.
    #[error(transparent)]
    Frame(#[from] FrameError),
    /// Underlying TCP or TLS I/O failure.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// Configured SNI is not a valid DNS hostname.
    #[error("invalid SNI")]
    InvalidSni,
    /// `beam2://` link omitted the required SHA-256 certificate pin.
    #[error("beam2 link is missing required certificate pin")]
    MissingPin,
    /// `beam2://` link contained an invalid SHA-256 certificate pin.
    #[error("invalid certificate pin")]
    InvalidPin,
}

/// Client configuration for one Beam v2 identity.
pub struct V2ClientConfig {
    /// Pinned TLS 1.3 client configuration.
    pub tls: Arc<rustls::ClientConfig>,
    /// TLS server name (SNI) to send and verify against.
    pub sni: String,
    /// Shared authentication key for this identity.
    pub key: Zeroizing<[u8; AUTH_KEY_LEN]>,
    /// TCP connect timeout.
    pub connect_timeout: Duration,
    /// TLS and authentication handshake timeout.
    pub handshake_timeout: Duration,
    /// Deadline for frame writes and TLS shutdown.
    pub io_timeout: Duration,
    /// Hook that protects the socket before it connects. `None` dials directly.
    pub socket_protector: Option<SocketProtector>,
    /// IPv6 variant of [`Self::socket_protector`].
    pub socket_protector_v6: Option<SocketProtector>,
    /// Maximum concurrently tracked streams per lane.
    pub max_streams_per_lane: usize,
}

impl V2ClientConfig {
    /// Builds a configuration with the default connect and handshake timeouts.
    pub fn new(
        tls: Arc<rustls::ClientConfig>,
        sni: impl Into<String>,
        key: Zeroizing<[u8; AUTH_KEY_LEN]>,
    ) -> Self {
        Self {
            tls,
            sni: sni.into(),
            key,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            io_timeout: DEFAULT_IO_TIMEOUT,
            socket_protector: None,
            socket_protector_v6: None,
            max_streams_per_lane: DEFAULT_MAX_STREAMS_PER_LANE,
        }
    }

    /// Sets the pre-connect socket protector hook.
    pub fn with_socket_protector(mut self, protector: SocketProtector) -> Self {
        self.socket_protector = Some(protector);
        self
    }

    /// Sets the maximum concurrently tracked streams per lane.
    pub fn with_max_streams_per_lane(mut self, max_streams_per_lane: usize) -> Self {
        self.max_streams_per_lane = max_streams_per_lane;
        self
    }

    /// Builds a fail-closed pinned TLS 1.3 client configuration from a parsed
    /// `beam2://` link. Refuses links without a valid 43-char SHA-256 `pin=`.
    pub fn from_link(link: &super::link::BeamV2Link) -> Result<Self, V2ClientError> {
        let pin_str = link.pin.as_deref().ok_or(V2ClientError::MissingPin)?;
        let pin = super::tls::decode_cert_pin(pin_str).map_err(|_| V2ClientError::InvalidPin)?;
        let tls = super::tls::build_client_config_pinned_sha256(pin)
            .map_err(|_| V2ClientError::InvalidPin)?;
        Ok(Self::new(tls, link.sni.clone(), link.key.clone()))
    }
}

impl fmt::Debug for V2ClientConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("V2ClientConfig")
            .field("tls", &"<rustls::ClientConfig>")
            .field("sni", &self.sni)
            .field("key", &"<redacted>")
            .field("connect_timeout", &self.connect_timeout)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("io_timeout", &self.io_timeout)
            .field(
                "socket_protector",
                &self.socket_protector.as_ref().map(|_| "<socket_protector>"),
            )
            .field(
                "socket_protector_v6",
                &self
                    .socket_protector_v6
                    .as_ref()
                    .map(|_| "<socket_protector>"),
            )
            .field("max_streams_per_lane", &self.max_streams_per_lane)
            .finish()
    }
}

/// Authenticated Beam v2 session over a TLS 1.3 TCP stream.
pub struct V2Session {
    stream: BufReader<TlsStream<TcpStream>>,
    io_timeout: Duration,
    read_buf: Vec<u8>,
    write_buf: Vec<u8>,
    poisoned: bool,
}

impl fmt::Debug for V2Session {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("V2Session").finish_non_exhaustive()
    }
}

impl V2Session {
    /// Connects, performs TLS 1.3 and authenticated handshakes, and returns a
    /// session using the current [`PROTOCOL_VERSION`].
    pub async fn connect(
        server_addr: SocketAddr,
        config: &V2ClientConfig,
        channel: ChannelKind,
    ) -> Result<Self, V2ClientError> {
        Self::connect_with_version(server_addr, config, channel, PROTOCOL_VERSION).await
    }

    /// Connects using pre-resolved candidate addresses within one shared
    /// connect deadline, preferring the caller's order.
    pub async fn connect_candidates<I>(
        candidates: I,
        config: &V2ClientConfig,
        channel: ChannelKind,
    ) -> Result<Self, V2ClientError>
    where
        I: IntoIterator<Item = SocketAddr>,
    {
        Self::connect_candidates_with_version(candidates, config, channel, PROTOCOL_VERSION).await
    }

    /// Resolves `link.host:link.port` with a bounded deadline (preferring IPv4)
    /// and connects using the link's mandatory SHA-256 certificate pin.
    pub async fn connect_from_link(
        link: &super::link::BeamV2Link,
        channel: ChannelKind,
    ) -> Result<Self, V2ClientError> {
        let config = V2ClientConfig::from_link(link)?;
        let deadline = tokio::time::Instant::now()
            .checked_add(config.connect_timeout)
            .ok_or(V2ClientError::Timeout)?;
        let mut addrs = crate::dns::lookup_host_until(&link.host, link.port, deadline)
            .await
            .map_err(|err| {
                if err.kind() == ErrorKind::TimedOut {
                    V2ClientError::Timeout
                } else {
                    V2ClientError::Io(err)
                }
            })?;
        addrs.sort_by_key(|addr| !addr.is_ipv4());
        Self::connect_candidates_until(addrs, &config, channel, PROTOCOL_VERSION, deadline).await
    }

    /// Connects like [`Self::connect`] but advertises an explicit protocol
    /// `version`, which is useful for testing version mismatch handling.
    pub async fn connect_with_version(
        server_addr: SocketAddr,
        config: &V2ClientConfig,
        channel: ChannelKind,
        version: u8,
    ) -> Result<Self, V2ClientError> {
        Self::connect_candidates_with_version([server_addr], config, channel, version).await
    }

    async fn connect_candidates_with_version<I>(
        candidates: I,
        config: &V2ClientConfig,
        channel: ChannelKind,
        version: u8,
    ) -> Result<Self, V2ClientError>
    where
        I: IntoIterator<Item = SocketAddr>,
    {
        let deadline = tokio::time::Instant::now()
            .checked_add(config.connect_timeout)
            .ok_or(V2ClientError::Timeout)?;
        Self::connect_candidates_until(candidates, config, channel, version, deadline).await
    }

    async fn connect_candidates_until<I>(
        candidates: I,
        config: &V2ClientConfig,
        channel: ChannelKind,
        version: u8,
        deadline: tokio::time::Instant,
    ) -> Result<Self, V2ClientError>
    where
        I: IntoIterator<Item = SocketAddr>,
    {
        let server_name = parse_sni(&config.sni)?;
        let addrs: Vec<SocketAddr> = candidates.into_iter().collect();
        if addrs.is_empty() {
            return Err(V2ClientError::Io(std::io::Error::new(
                ErrorKind::NotFound,
                "no candidate addresses for beam2 server",
            )));
        }
        let mut last_err = None;
        let total_addrs = addrs.len();
        for (idx, addr) in addrs.into_iter().enumerate() {
            let Some(remaining) = deadline
                .checked_duration_since(tokio::time::Instant::now())
                .filter(|d| !d.is_zero())
            else {
                return Err(V2ClientError::Timeout);
            };
            let has_more = idx + 1 < total_addrs;
            let attempt = if has_more {
                remaining.min(Duration::from_secs(2))
            } else {
                remaining
            };
            match tokio::time::timeout(attempt, connect_tcp_candidate(addr, config)).await {
                Ok(Ok(tcp)) => {
                    return Self::finish_handshake(tcp, server_name, config, channel, version)
                        .await;
                }
                Ok(Err(CandidateError::Protect(err))) => {
                    return Err(V2ClientError::Io(err));
                }
                Ok(Err(CandidateError::Io(err))) => last_err = Some(err),
                Err(_) if has_more => {
                    last_err = Some(std::io::Error::new(
                        ErrorKind::TimedOut,
                        "connect attempt timed out",
                    ));
                }
                Err(_) => return Err(V2ClientError::Timeout),
            }
        }
        Err(V2ClientError::Io(last_err.unwrap_or_else(|| {
            std::io::Error::new(
                ErrorKind::NotFound,
                "no addresses resolved for beam2 server",
            )
        })))
    }

    async fn finish_handshake(
        tcp: TcpStream,
        server_name: ServerName<'static>,
        config: &V2ClientConfig,
        channel: ChannelKind,
        version: u8,
    ) -> Result<Self, V2ClientError> {
        let _ = tcp.set_nodelay(true);

        let connector = TlsConnector::from(Arc::clone(&config.tls));
        let stream = tokio::time::timeout(config.handshake_timeout, async {
            let mut stream = connector.connect(server_name, tcp).await?;
            let hello = build_auth_hello(config, channel, version)?;
            write_frame(&mut stream, &hello).await?;

            let ack = match read_frame_max(&mut stream, MAX_AUTH_FRAME_LEN).await {
                Ok(frame) => frame,
                Err(FrameError::Truncated) => return Err(V2ClientError::AuthRejected),
                Err(FrameError::Io(error))
                    if matches!(
                        error.kind(),
                        ErrorKind::UnexpectedEof
                            | ErrorKind::ConnectionReset
                            | ErrorKind::BrokenPipe
                    ) =>
                {
                    return Err(V2ClientError::AuthRejected);
                }
                Err(other) => return Err(V2ClientError::Frame(other)),
            };

            let Some(Frame::AuthAck {
                version: server_version,
                ok,
                code,
            }) = ack
            else {
                return Err(V2ClientError::AuthRejected);
            };

            if code == AuthCode::VersionMismatch || server_version != version {
                return Err(V2ClientError::VersionMismatch {
                    server_version,
                    client_version: version,
                });
            }
            if !ok {
                return Err(V2ClientError::AuthRejected);
            }
            Ok(stream)
        })
        .await
        .map_err(|_| V2ClientError::Timeout)??;

        Ok(Self {
            stream: BufReader::with_capacity(32 * 1024, stream),
            io_timeout: config.io_timeout,
            read_buf: Vec::with_capacity(128),
            write_buf: Vec::with_capacity(128),
            poisoned: false,
        })
    }

    fn ensure_healthy(&self) -> Result<(), V2ClientError> {
        if self.poisoned {
            return Err(V2ClientError::Io(std::io::Error::new(
                ErrorKind::BrokenPipe,
                "v2 session poisoned after interrupted frame i/o",
            )));
        }
        Ok(())
    }

    /// Writes one frame to the TLS stream, bounded by the configured I/O deadline.
    pub async fn send(&mut self, frame: &Frame) -> Result<(), V2ClientError> {
        self.ensure_healthy()?;
        self.poisoned = true;
        let io_timeout = self.io_timeout;
        match tokio::time::timeout(
            io_timeout,
            write_frame_with_buf(self.stream.get_mut(), frame, &mut self.write_buf),
        )
        .await
        {
            Ok(Ok(())) => {
                self.poisoned = false;
                Ok(())
            }
            Ok(Err(err)) => {
                self.poisoned = true;
                Err(V2ClientError::Frame(err))
            }
            Err(_) => {
                self.poisoned = true;
                Err(V2ClientError::Timeout)
            }
        }
    }

    /// Reads the next frame, or `None` on clean EOF at a frame boundary.
    pub async fn recv(&mut self) -> Result<Option<Frame>, V2ClientError> {
        self.ensure_healthy()?;
        self.poisoned = true;
        match read_frame_with_buf(&mut self.stream, &mut self.read_buf).await {
            Ok(frame) => {
                self.poisoned = false;
                Ok(frame)
            }
            Err(err) => {
                self.poisoned = true;
                Err(V2ClientError::Frame(err))
            }
        }
    }

    /// Reads the next frame, bounded by `timeout`.
    pub async fn recv_timeout(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<Frame>, V2ClientError> {
        self.ensure_healthy()?;
        self.poisoned = true;
        match tokio::time::timeout(
            timeout,
            read_frame_with_buf(&mut self.stream, &mut self.read_buf),
        )
        .await
        {
            Ok(Ok(frame)) => {
                self.poisoned = false;
                Ok(frame)
            }
            Ok(Err(err)) => {
                self.poisoned = true;
                Err(V2ClientError::Frame(err))
            }
            Err(_) => {
                self.poisoned = true;
                Err(V2ClientError::Timeout)
            }
        }
    }

    /// Sends `Ping(seq)` and waits for the matching `Pong`, returning the
    /// echoed sequence number.
    pub async fn ping(&mut self, seq: u64, timeout: Duration) -> Result<u64, V2ClientError> {
        self.ensure_healthy()?;
        self.poisoned = true;
        let result = tokio::time::timeout(timeout, async {
            write_frame_with_buf(
                self.stream.get_mut(),
                &Frame::Ping { seq },
                &mut self.write_buf,
            )
            .await
            .map_err(V2ClientError::Frame)?;
            match read_frame_with_buf(&mut self.stream, &mut self.read_buf).await? {
                Some(Frame::Pong { seq: echoed }) if echoed == seq => Ok(echoed),
                Some(_) => Err(V2ClientError::UnexpectedFrame),
                None => Err(V2ClientError::Io(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "connection closed while awaiting pong",
                ))),
            }
        })
        .await;
        match result {
            Ok(Ok(echoed)) => {
                self.poisoned = false;
                Ok(echoed)
            }
            Ok(Err(err)) => {
                if matches!(err, V2ClientError::UnexpectedFrame) {
                    self.poisoned = false;
                }
                Err(err)
            }
            Err(_) => {
                self.poisoned = true;
                Err(V2ClientError::Timeout)
            }
        }
    }

    /// Requests that the server open a TCP stream to `target`.
    pub async fn open_stream(
        &mut self,
        stream_id: u32,
        target: TargetAddr,
    ) -> Result<(), V2ClientError> {
        self.send(&Frame::StreamOpen { stream_id, target }).await
    }

    /// Sends a TLS close_notify and closes the session within the I/O deadline.
    pub async fn shutdown(mut self) -> Result<(), V2ClientError> {
        let io_timeout = self.io_timeout;
        tokio::time::timeout(io_timeout, async {
            self.stream.get_mut().shutdown().await?;
            Ok(())
        })
        .await
        .map_err(|_| V2ClientError::Timeout)?
    }

    /// Consumes a healthy session and returns its underlying TLS stream for
    /// split reader/writer multiplexing inside `v2::mux`.
    pub(crate) fn into_tls_stream(self) -> Result<TlsStream<TcpStream>, V2ClientError> {
        self.ensure_healthy()?;
        Ok(self.stream.into_inner())
    }
}

enum CandidateError {
    Protect(std::io::Error),
    Io(std::io::Error),
}

/// Connects one candidate socket after running the pre-connect protector hook.
async fn connect_tcp_candidate(
    addr: SocketAddr,
    config: &V2ClientConfig,
) -> Result<TcpStream, CandidateError> {
    let socket = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4(),
        SocketAddr::V6(_) => TcpSocket::new_v6(),
    }
    .map_err(CandidateError::Io)?;
    // The protector must run before `connect`, or the connect leaves the VPN
    // through the tunnel it is meant to serve.
    if let Some(protector) = protector_for_addr(config, addr) {
        protector(raw_socket(&socket)).map_err(CandidateError::Protect)?;
    }
    socket.connect(addr).await.map_err(CandidateError::Io)
}

fn protector_for_addr(config: &V2ClientConfig, addr: SocketAddr) -> Option<SocketProtector> {
    if addr.is_ipv6() && config.socket_protector_v6.is_some() {
        config.socket_protector_v6.clone()
    } else {
        config.socket_protector.clone()
    }
}

#[cfg(unix)]
fn raw_socket<S: std::os::fd::AsRawFd>(socket: &S) -> std::os::fd::RawFd {
    socket.as_raw_fd()
}

#[cfg(windows)]
fn raw_socket<S: std::os::windows::io::AsRawSocket>(socket: &S) -> std::os::windows::io::RawSocket {
    socket.as_raw_socket()
}

/// Parses a DNS-only SNI into a static rustls server name.
fn parse_sni(sni: &str) -> Result<ServerName<'static>, V2ClientError> {
    let name = ServerName::try_from(sni.to_owned()).map_err(|_| V2ClientError::InvalidSni)?;
    match name {
        ServerName::DnsName(_) => Ok(name),
        _ => Err(V2ClientError::InvalidSni),
    }
}

/// Builds an [`Frame::AuthHello`] with a current timestamp and fresh nonce.
fn build_auth_hello(
    config: &V2ClientConfig,
    channel: ChannelKind,
    version: u8,
) -> Result<Frame, V2ClientError> {
    let timestamp_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| V2ClientError::Io(std::io::Error::other("system clock before unix epoch")))?
        .as_secs();

    let mut nonce = [0u8; NONCE_LEN];
    aws_lc_rs::rand::fill(&mut nonce)
        .map_err(|_| V2ClientError::Io(std::io::Error::other("secure random source failed")))?;

    let mac = compute_auth_mac(&config.key, version, channel as u8, timestamp_secs, &nonce);
    Ok(Frame::AuthHello {
        version,
        channel,
        timestamp_secs,
        nonce,
        mac,
    })
}
