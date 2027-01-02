//! Beam v2 TCP + TLS 1.3 client session.
//!
//! Wraps a pinned TLS stream in a minimal authenticated frame session. Every
//! connect, handshake, frame write, frame read, ping, and TLS shutdown is
//! bounded by a timeout, and error messages never contain keys, nonces, or
//! payload bytes.

use std::fmt;
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::Notify;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use zeroize::Zeroizing;

use super::auth::compute_auth_mac;
use super::direct::HugeTargetTable;
use super::frame::{
    AuthCode, ChannelKind, Frame, FrameError, MAX_ENCODED_FRAME_LEN, TargetAddr, decode_frame,
    encode_frame_prefixed, read_frame_max, read_frame_with_buf, write_frame, write_frame_with_buf,
};
#[cfg(any(target_os = "linux", target_os = "android"))]
use super::socket_budget::initial_lowat;
use super::socket_budget::{SocketBudget, SocketBudgetGuard};
use super::{AUTH_KEY_LEN, NONCE_LEN, PROTOCOL_VERSION};
pub use crate::socket::SocketProtector;

/// Tight upper bound for pre-auth `AuthAck` frames.
const MAX_AUTH_FRAME_LEN: usize = 128;

/// Default TCP connect timeout (matches the 3-5 s reconnect goal).
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default TLS and authentication handshake timeout.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Default deadline for client frame writes, frame reads, and TLS shutdown.
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Default maximum concurrently tracked streams per lane (matches the server).
pub const DEFAULT_MAX_STREAMS_PER_LANE: usize = 128;

/// Hard upper bound for [`V2ClientConfig::max_streams_per_lane`].
pub const MAX_STREAMS_PER_LANE: usize = 512;

/// Pre-connect upstream MSS clamp for Android production and Linux tests.
#[cfg(any(target_os = "android", all(test, target_os = "linux")))]
const UPSTREAM_TCP_MSS: u16 = 1400;

/// Default upstream `TCP_USER_TIMEOUT`.
const UPSTREAM_TCP_USER_TIMEOUT: Duration = Duration::from_secs(30);

/// Once-per-process diagnostics for best-effort v2 socket option failures.
#[cfg(any(target_os = "linux", target_os = "android"))]
static V2_TCP_FASTOPEN_CONNECT_LOGGED: AtomicBool = AtomicBool::new(false);
#[cfg(any(target_os = "linux", target_os = "android"))]
static V2_TCP_QUICKACK_LOGGED: AtomicBool = AtomicBool::new(false);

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

impl V2ClientError {
    /// Returns whether another candidate can succeed after this error.
    ///
    /// Configuration errors repeat on every candidate, so failover stops
    /// immediately. Socket-protection errors are handled separately before
    /// dialing and also stop immediately.
    fn should_try_next_candidate(&self) -> bool {
        !matches!(self, Self::InvalidSni | Self::MissingPin | Self::InvalidPin)
    }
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
    /// Deadline for frame writes, frame reads (`recv`/session), and TLS
    /// shutdown.
    pub io_timeout: Duration,
    /// Upstream `TCP_USER_TIMEOUT` applied after connect on Linux and Android.
    pub upstream_tcp_user_timeout: Duration,
    /// Hook that protects the socket before it connects. `None` dials directly.
    pub socket_protector: Option<SocketProtector>,
    /// IPv6 variant of [`Self::socket_protector`].
    pub socket_protector_v6: Option<SocketProtector>,
    /// Maximum concurrently tracked streams per lane.
    pub max_streams_per_lane: usize,
    /// Whether Linux Direct connections may upgrade to kTLS (default true).
    pub ktls: bool,
    /// Shared outer-socket buffer budget for Bulk and Direct lanes.
    pub(crate) socket_budget: Arc<SocketBudget>,
    /// Bounded temporary huge-target marks from Direct kTLS caps or limits.
    pub(crate) huge_targets: Arc<HugeTargetTable>,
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
            upstream_tcp_user_timeout: UPSTREAM_TCP_USER_TIMEOUT,
            socket_protector: None,
            socket_protector_v6: None,
            max_streams_per_lane: DEFAULT_MAX_STREAMS_PER_LANE,
            ktls: true,
            socket_budget: Arc::new(SocketBudget::new()),
            huge_targets: Arc::new(HugeTargetTable::new()),
        }
    }

    /// Enables or disables Linux Direct kTLS upgrades (default enabled).
    pub fn with_ktls(mut self, ktls: bool) -> Self {
        self.ktls = ktls;
        self
    }

    /// Returns whether `target` is temporarily marked as a huge target.
    #[must_use]
    pub fn is_huge_target(&self, target: &TargetAddr) -> bool {
        self.huge_targets.is_huge(target)
    }

    /// Temporarily marks `target` to use the Bulk lane instead of Direct.
    pub fn mark_huge_target(&self, target: &TargetAddr) {
        self.huge_targets.mark(target);
    }

    /// Sets the pre-connect socket protector hook.
    pub fn with_socket_protector(mut self, protector: SocketProtector) -> Self {
        self.socket_protector = Some(protector);
        self
    }

    /// Sets the deadline for frame writes, frame reads, and TLS shutdown.
    pub fn with_io_timeout(mut self, io_timeout: Duration) -> Self {
        self.io_timeout = io_timeout;
        self
    }

    /// Sets the upstream `TCP_USER_TIMEOUT` applied after connect.
    pub fn with_upstream_tcp_user_timeout(mut self, timeout: Duration) -> Self {
        self.upstream_tcp_user_timeout = timeout;
        self
    }

    /// Sets the maximum concurrently tracked streams per lane, clamped to
    /// [`MAX_STREAMS_PER_LANE`]. A value of 0 rejects new streams.
    pub fn with_max_streams_per_lane(mut self, max_streams_per_lane: usize) -> Self {
        self.max_streams_per_lane = max_streams_per_lane.min(MAX_STREAMS_PER_LANE);
        self
    }

    /// Effective per-lane stream cap after applying [`MAX_STREAMS_PER_LANE`].
    pub(crate) fn stream_limit(&self) -> usize {
        self.max_streams_per_lane.min(MAX_STREAMS_PER_LANE)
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
            .field("upstream_tcp_user_timeout", &self.upstream_tcp_user_timeout)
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
            .field("ktls", &self.ktls)
            .finish()
    }
}

/// Authenticated Beam v2 session over a TLS 1.3 TCP stream.
pub struct V2Session {
    stream: TlsStream<TcpStream>,
    channel: ChannelKind,
    io_timeout: Duration,
    read_buf: Vec<u8>,
    write_buf: Vec<u8>,
    poisoned: bool,
    /// True when the Direct TCP socket already has the Linux kTLS ULP
    /// attached without keys. See `prepare_direct_ktls_ulp`.
    ktls_ulp_attached: bool,
    /// Shared outer-socket budget registration for this lane.
    socket_guard: Option<SocketBudgetGuard>,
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
        Self::connect_candidates_until(addrs, &config, channel, PROTOCOL_VERSION, deadline, None)
            .await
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
        Self::connect_candidates_until(candidates, config, channel, version, deadline, None).await
    }

    /// Connects and, for a single unique candidate after family ordering and
    /// deduplication, pipelines `extra_frame` in the same write as `AuthHello`
    /// before awaiting `AuthAck`. Returns the session and whether `extra_frame`
    /// was pipelined.
    pub(crate) async fn connect_candidates_pipelined<I>(
        candidates: I,
        config: &V2ClientConfig,
        channel: ChannelKind,
        extra_frame: &Frame,
    ) -> Result<(Self, bool), V2ClientError>
    where
        I: IntoIterator<Item = SocketAddr>,
    {
        extra_frame
            .validate_for_channel(channel)
            .map_err(V2ClientError::Frame)?;
        let deadline = tokio::time::Instant::now()
            .checked_add(config.connect_timeout)
            .ok_or(V2ClientError::Timeout)?;
        let addrs: Vec<SocketAddr> = candidates.into_iter().collect();
        let single_candidate =
            crate::happy_eyeballs::interleave_address_families(&addrs).len() == 1;
        let extra_frame = single_candidate.then(|| Arc::new(extra_frame.clone()));
        let session = Self::connect_candidates_until(
            addrs,
            config,
            channel,
            PROTOCOL_VERSION,
            deadline,
            extra_frame,
        )
        .await?;
        Ok((session, single_candidate))
    }

    async fn connect_candidates_until<I>(
        candidates: I,
        config: &V2ClientConfig,
        channel: ChannelKind,
        version: u8,
        deadline: tokio::time::Instant,
        extra_frame: Option<Arc<Frame>>,
    ) -> Result<Self, V2ClientError>
    where
        I: IntoIterator<Item = SocketAddr>,
    {
        // Invalid SNI is a configuration error: fail before dialing any candidate.
        let server_name = parse_sni(&config.sni)?;
        let addrs: Vec<SocketAddr> = candidates.into_iter().collect();
        if addrs.is_empty() {
            return Err(V2ClientError::Io(std::io::Error::new(
                ErrorKind::NotFound,
                "no candidate addresses for beam2 server",
            )));
        }

        let primary_addr = crate::happy_eyeballs::interleave_address_families(&addrs)
            .first()
            .copied();
        let tfo_breaker_armed =
            channel != ChannelKind::Direct && crate::socket::tfo_enabled_for_dial(addrs.len());
        let attempt_config = Arc::new(AttemptConfig::from_client_config(
            config,
            primary_addr,
            tfo_breaker_armed,
        ));
        let tfo_timeout_recorded = Arc::new(AtomicBool::new(false));
        let primary_attempt_finished = Arc::new(AtomicBool::new(false));
        let fatal_error: Arc<Mutex<Option<V2ClientError>>> = Arc::new(Mutex::new(None));
        let last_error: Arc<Mutex<Option<V2ClientError>>> = Arc::new(Mutex::new(None));
        let fatal_notify = Arc::new(Notify::new());

        let dial_result = {
            let dial = crate::happy_eyeballs::dial_addresses_with(
                &addrs,
                deadline,
                crate::happy_eyeballs::HAPPY_EYEBALLS_DELAY,
                |addr| {
                    let server_name = server_name.clone();
                    let attempt_config = Arc::clone(&attempt_config);
                    let fatal_error = Arc::clone(&fatal_error);
                    let last_error = Arc::clone(&last_error);
                    let fatal_notify = Arc::clone(&fatal_notify);
                    let tfo_timeout_recorded = Arc::clone(&tfo_timeout_recorded);
                    let primary_attempt_finished = Arc::clone(&primary_attempt_finished);
                    let extra_frame = extra_frame.clone();
                    let candidate_tfo = crate::socket::tfo_for_candidate(
                        attempt_config.tfo_breaker_armed,
                        attempt_config.primary_addr,
                        addr,
                    );
                    let is_primary_addr = attempt_config.primary_addr == Some(addr);
                    async move {
                        if fatal_error
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .is_some()
                        {
                            return Err(std::io::Error::new(
                                ErrorKind::PermissionDenied,
                                "candidate attempt aborted",
                            ));
                        }
                        let result = Self::attempt_candidate(
                            addr,
                            server_name,
                            &attempt_config,
                            channel,
                            version,
                            extra_frame.as_deref(),
                            deadline,
                        )
                        .await;
                        if is_primary_addr {
                            primary_attempt_finished.store(true, Ordering::Release);
                        }
                        match result {
                            Ok(session) => Ok((addr, session)),
                            Err(AttemptError::Fatal(error)) => {
                                let mut slot = fatal_error
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                if slot.is_none() {
                                    *slot = Some(error);
                                }
                                drop(slot);
                                fatal_notify.notify_one();
                                Err(std::io::Error::new(
                                    ErrorKind::PermissionDenied,
                                    "candidate attempt aborted",
                                ))
                            }
                            Err(AttemptError::Retryable(error)) => {
                                if candidate_tfo
                                    && is_timeout_error(&error)
                                    && !tfo_timeout_recorded.swap(true, Ordering::AcqRel)
                                {
                                    crate::socket::record_tfo_dial_timeout();
                                }
                                *last_error
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                    Some(error);
                                Err(std::io::Error::other("candidate attempt failed"))
                            }
                        }
                    }
                },
            );
            tokio::pin!(dial);
            tokio::select! {
                biased;
                () = fatal_notify.notified() => {
                    let fatal = fatal_error
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take();
                    return Err(fatal.unwrap_or_else(|| {
                        V2ClientError::Io(std::io::Error::new(
                            ErrorKind::PermissionDenied,
                            "candidate attempt aborted",
                        ))
                    }));
                }
                result = &mut dial => result,
            }
        };

        match dial_result {
            Ok((winner_addr, session)) => {
                if crate::socket::tfo_for_candidate(tfo_breaker_armed, primary_addr, winner_addr) {
                    crate::socket::record_tfo_dial_success();
                } else if should_record_pending_tfo_timeout(
                    tfo_breaker_armed,
                    &primary_attempt_finished,
                    &tfo_timeout_recorded,
                ) {
                    crate::socket::record_tfo_dial_timeout();
                }
                Ok(session)
            }
            Err(crate::happy_eyeballs::HappyEyeballsError::Timeout) => {
                if tfo_breaker_armed && !tfo_timeout_recorded.swap(true, Ordering::AcqRel) {
                    crate::socket::record_tfo_dial_timeout();
                }
                Err(V2ClientError::Timeout)
            }
            Err(crate::happy_eyeballs::HappyEyeballsError::Empty) => {
                Err(V2ClientError::Io(std::io::Error::new(
                    ErrorKind::NotFound,
                    "no candidate addresses for beam2 server",
                )))
            }
            Err(crate::happy_eyeballs::HappyEyeballsError::Io(error)) => {
                if let Some(fatal) = fatal_error
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                {
                    return Err(fatal);
                }
                if let Some(last) = last_error
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                {
                    return Err(last);
                }
                Err(V2ClientError::Io(error))
            }
        }
    }

    async fn attempt_candidate(
        addr: SocketAddr,
        server_name: ServerName<'static>,
        config: &AttemptConfig,
        channel: ChannelKind,
        version: u8,
        extra_frame: Option<&Frame>,
        deadline: tokio::time::Instant,
    ) -> Result<Self, AttemptError> {
        let tcp = connect_tcp_candidate(addr, config, channel).await?;
        let handshake_deadline =
            match tokio::time::Instant::now().checked_add(config.handshake_timeout) {
                Some(limit) => limit.min(deadline),
                None => deadline,
            };
        Self::finish_handshake(
            tcp,
            server_name,
            config,
            channel,
            version,
            extra_frame,
            handshake_deadline,
        )
        .await
        .map_err(|error| {
            if error.should_try_next_candidate() {
                AttemptError::Retryable(error)
            } else {
                AttemptError::Fatal(error)
            }
        })
    }

    async fn finish_handshake(
        tcp: TcpStream,
        server_name: ServerName<'static>,
        config: &AttemptConfig,
        channel: ChannelKind,
        version: u8,
        extra_frame: Option<&Frame>,
        deadline: tokio::time::Instant,
    ) -> Result<Self, V2ClientError> {
        let ktls_ulp_attached = prepare_direct_ktls_ulp(&tcp, config, channel);

        let connector = TlsConnector::from(Arc::clone(&config.tls));
        let stream = tokio::time::timeout_at(deadline, async {
            let mut stream = connector.connect(server_name, tcp).await?;
            let hello = build_auth_hello(config, channel, version)?;
            if let Some(extra_frame) = extra_frame {
                let mut wire = Vec::with_capacity(512);
                encode_frame_prefixed(&hello, &mut wire).map_err(V2ClientError::Frame)?;
                encode_frame_prefixed(extra_frame, &mut wire).map_err(V2ClientError::Frame)?;
                stream.write_all(&wire).await.map_err(FrameError::Io)?;
                stream.flush().await.map_err(FrameError::Io)?;
            } else {
                write_frame(&mut stream, &hello).await?;
            }

            let ack_result = if channel == ChannelKind::Direct {
                let (tcp, connection) = stream.get_mut();
                read_frame_record_bounded(tcp, connection, MAX_AUTH_FRAME_LEN).await
            } else {
                read_frame_max(&mut stream, MAX_AUTH_FRAME_LEN).await
            };
            let ack = match ack_result {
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

        #[cfg(any(target_os = "linux", target_os = "android"))]
        let socket_guard = {
            let fd = raw_socket(stream.get_ref().0);
            config.socket_budget.register(fd, channel)
        };
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let socket_guard = {
            let _ = (&config.socket_budget, channel);
            None
        };
        Ok(Self {
            stream,
            channel,
            io_timeout: config.io_timeout,
            read_buf: Vec::with_capacity(128),
            write_buf: Vec::with_capacity(128),
            poisoned: false,
            ktls_ulp_attached,
            socket_guard,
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
        frame
            .validate_for_channel(self.channel)
            .map_err(V2ClientError::Frame)?;
        self.write_buf.clear();
        encode_frame_prefixed(frame, &mut self.write_buf).map_err(V2ClientError::Frame)?;
        let io_timeout = self.io_timeout;
        let stream = &mut self.stream;
        let write_buf = &self.write_buf;
        self.poisoned = true;
        match tokio::time::timeout(io_timeout, async move {
            stream.write_all(write_buf).await?;
            stream.flush().await
        })
        .await
        {
            Ok(Ok(())) => {
                self.poisoned = false;
                Ok(())
            }
            Ok(Err(err)) => {
                self.poisoned = true;
                Err(V2ClientError::Frame(FrameError::Io(err)))
            }
            Err(_) => {
                self.poisoned = true;
                Err(V2ClientError::Timeout)
            }
        }
    }

    /// Reads the next frame, bounded by the configured I/O deadline, or `None`
    /// on clean EOF at a frame boundary.
    pub async fn recv(&mut self) -> Result<Option<Frame>, V2ClientError> {
        self.ensure_healthy()?;
        let io_timeout = self.io_timeout;
        self.poisoned = true;
        match tokio::time::timeout(
            io_timeout,
            read_frame_with_buf(&mut self.stream, &mut self.read_buf),
        )
        .await
        {
            Ok(Ok(frame)) => {
                if let Some(frame) = &frame
                    && let Err(error) = frame.validate_for_channel(self.channel)
                {
                    self.poisoned = true;
                    return Err(V2ClientError::Frame(error));
                }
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
                if let Some(frame) = &frame
                    && let Err(error) = frame.validate_for_channel(self.channel)
                {
                    self.poisoned = true;
                    return Err(V2ClientError::Frame(error));
                }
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
            write_frame_with_buf(&mut self.stream, &Frame::Ping { seq }, &mut self.write_buf)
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
            self.stream.shutdown().await?;
            Ok(())
        })
        .await
        .map_err(|_| V2ClientError::Timeout)?
    }

    /// Consumes a healthy session and returns its underlying TLS stream for
    /// split reader/writer multiplexing inside `v2::mux`.
    pub(crate) fn into_tls_stream(
        self,
    ) -> Result<(TlsStream<TcpStream>, Option<SocketBudgetGuard>), V2ClientError> {
        self.ensure_healthy()?;
        Ok((self.stream, self.socket_guard))
    }

    /// Consumes a healthy Direct session and reports whether the Linux kTLS
    /// ULP was already attached to its TCP socket before the TLS handshake.
    pub(crate) fn into_direct_tls_stream(
        self,
    ) -> Result<(TlsStream<TcpStream>, bool, Option<SocketBudgetGuard>), V2ClientError> {
        self.ensure_healthy()?;
        Ok((self.stream, self.ktls_ulp_attached, self.socket_guard))
    }
}

/// Attaches the Linux kTLS ULP to a Direct TCP socket while it is still in
/// `ESTABLISHED` state, before the TLS handshake sends any bytes.
///
/// This keeps `TCP_ULP` from racing a later peer FIN. Installing TLS_TX/TLS_RX
/// keys after `DirectAck` then works even when target data or a FIN has already
/// arrived, instead of failing with `ENOTCONN`. Returns false when kTLS is
/// unavailable, secret extraction is disabled, or the attach fails; the
/// connection then stays on the ordinary userspace TLS path.
fn prepare_direct_ktls_ulp(tcp: &TcpStream, config: &AttemptConfig, channel: ChannelKind) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;

        if channel != ChannelKind::Direct
            || !config.ktls
            || !config.tls.enable_secret_extraction
            || !super::direct::ktls_probe()
        {
            return false;
        }
        match beam_sys::attach_tls_ulp(tcp.as_raw_fd()) {
            Ok(()) => true,
            Err(error) => {
                tracing::debug!(%error, "client kTLS ULP attach failed; using userspace TLS");
                false
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (tcp, config.ktls, channel);
        false
    }
}

const MAX_TLS_RECORD_PAYLOAD: usize = 16_384 + 2048;

enum PlainFill {
    Full,
    NeedMore,
    Eof,
}

fn fill_plain_from_connection(
    connection: &mut rustls::client::ClientConnection,
    buffer: &mut [u8],
    filled: &mut usize,
    allow_clean_eof: bool,
) -> Result<PlainFill, FrameError> {
    use std::io::Read as _;

    while *filled < buffer.len() {
        let mut reader = connection.reader();
        match reader.read(&mut buffer[*filled..]) {
            Ok(0) => {
                if *filled == 0 && allow_clean_eof {
                    return Ok(PlainFill::Eof);
                }
                return Err(FrameError::Truncated);
            }
            Ok(read) => {
                *filled = filled.checked_add(read).ok_or(FrameError::Truncated)?;
                if *filled > buffer.len() {
                    return Err(FrameError::Truncated);
                }
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(PlainFill::NeedMore),
            Err(error) => return Err(FrameError::Io(error)),
        }
    }
    Ok(PlainFill::Full)
}

async fn read_tcp_exact_or_eof(tcp: &mut TcpStream, buffer: &mut [u8]) -> Result<bool, io::Error> {
    let mut filled = 0usize;
    while filled < buffer.len() {
        match tcp.read(&mut buffer[filled..]).await {
            Ok(0) => {
                if filled == 0 {
                    return Ok(false);
                }
                return Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "truncated TLS record",
                ));
            }
            Ok(read) => filled += read,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(true)
}

async fn read_and_feed_tls_record(
    tcp: &mut TcpStream,
    connection: &mut rustls::client::ClientConnection,
) -> Result<(), FrameError> {
    let mut header = [0u8; 5];
    if !read_tcp_exact_or_eof(tcp, &mut header)
        .await
        .map_err(FrameError::Io)?
    {
        let mut empty: &[u8] = &[];
        let _ = connection.read_tls(&mut empty);
        return Ok(());
    }
    let payload_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if payload_len == 0 || payload_len > MAX_TLS_RECORD_PAYLOAD {
        return Err(FrameError::Io(io::Error::new(
            ErrorKind::InvalidData,
            "invalid TLS record length",
        )));
    }
    let mut record = vec![0u8; 5 + payload_len];
    record[..5].copy_from_slice(&header);
    if !read_tcp_exact_or_eof(tcp, &mut record[5..])
        .await
        .map_err(FrameError::Io)?
    {
        return Err(FrameError::Io(io::Error::new(
            ErrorKind::UnexpectedEof,
            "truncated TLS record",
        )));
    }
    let mut cursor: &[u8] = &record;
    while !cursor.is_empty() {
        let read = connection.read_tls(&mut cursor).map_err(FrameError::Io)?;
        if read == 0 {
            return Err(FrameError::Io(io::Error::new(
                ErrorKind::InvalidData,
                "TLS record was not accepted",
            )));
        }
        connection
            .process_new_packets()
            .map_err(|error| FrameError::Io(io::Error::new(ErrorKind::InvalidData, error)))?;
    }
    Ok(())
}

/// Reads one frame without consuming ciphertext beyond its TLS record.
///
/// Direct handoff to kTLS needs the socket to stay at a TLS record boundary.
/// This reader feeds one complete TLS record at a time into rustls and reads
/// only the plaintext bytes of one frame, leaving later records in the socket.
pub(crate) async fn read_frame_record_bounded(
    tcp: &mut TcpStream,
    connection: &mut rustls::client::ClientConnection,
    max_len: usize,
) -> Result<Option<Frame>, FrameError> {
    let mut prefix = [0u8; 4];
    let mut prefix_filled = 0usize;
    loop {
        match fill_plain_from_connection(connection, &mut prefix, &mut prefix_filled, true)? {
            PlainFill::Full => break,
            PlainFill::Eof => return Ok(None),
            PlainFill::NeedMore => read_and_feed_tls_record(tcp, connection).await?,
        }
    }
    let raw_len = u32::from_be_bytes(prefix);
    if raw_len == 0 {
        return Err(FrameError::InvalidLength);
    }
    let len = usize::try_from(raw_len).map_err(|_| FrameError::FrameTooLarge(usize::MAX))?;
    let limit = max_len.min(MAX_ENCODED_FRAME_LEN);
    if len > limit {
        return Err(FrameError::FrameTooLarge(len));
    }
    let mut body = vec![0u8; len];
    let mut body_filled = 0usize;
    while body_filled < len {
        match fill_plain_from_connection(connection, &mut body, &mut body_filled, false)? {
            PlainFill::Full => break,
            PlainFill::NeedMore => read_and_feed_tls_record(tcp, connection).await?,
            PlainFill::Eof => return Err(FrameError::Truncated),
        }
    }
    decode_frame(&body).map(Some)
}

struct AttemptConfig {
    tls: Arc<rustls::ClientConfig>,
    key: Zeroizing<[u8; AUTH_KEY_LEN]>,
    io_timeout: Duration,
    upstream_tcp_user_timeout: Duration,
    handshake_timeout: Duration,
    ktls: bool,
    socket_protector: Option<SocketProtector>,
    socket_protector_v6: Option<SocketProtector>,
    primary_addr: Option<SocketAddr>,
    tfo_breaker_armed: bool,
    socket_budget: Arc<SocketBudget>,
}

impl AttemptConfig {
    fn from_client_config(
        config: &V2ClientConfig,
        primary_addr: Option<SocketAddr>,
        tfo_breaker_armed: bool,
    ) -> Self {
        Self {
            tls: Arc::clone(&config.tls),
            key: Zeroizing::new(*config.key),
            io_timeout: config.io_timeout,
            upstream_tcp_user_timeout: config.upstream_tcp_user_timeout,
            handshake_timeout: config.handshake_timeout,
            ktls: config.ktls,
            socket_protector: config.socket_protector.clone(),
            socket_protector_v6: config.socket_protector_v6.clone(),
            primary_addr,
            tfo_breaker_armed,
            socket_budget: Arc::clone(&config.socket_budget),
        }
    }
}

#[derive(Debug)]
enum AttemptError {
    Fatal(V2ClientError),
    Retryable(V2ClientError),
}

/// Whether a non-TFO fallback won while the armed TFO primary attempt is
/// still pending. Returns true at most once per dial.
fn should_record_pending_tfo_timeout(
    tfo_breaker_armed: bool,
    primary_attempt_finished: &AtomicBool,
    tfo_timeout_recorded: &AtomicBool,
) -> bool {
    tfo_breaker_armed
        && !primary_attempt_finished.load(Ordering::Acquire)
        && !tfo_timeout_recorded.swap(true, Ordering::AcqRel)
}

/// Whether `error` is a connect or handshake timeout for the TFO breaker.
fn is_timeout_error(error: &V2ClientError) -> bool {
    matches!(error, V2ClientError::Timeout)
        || matches!(error, V2ClientError::Io(err) if err.kind() == ErrorKind::TimedOut)
        || matches!(
            error,
            V2ClientError::Frame(FrameError::Io(err)) if err.kind() == ErrorKind::TimedOut
        )
}

/// Connects one candidate socket with best-effort outer TCP tuning. The
/// protector hook runs before `connect`.
async fn connect_tcp_candidate(
    addr: SocketAddr,
    config: &AttemptConfig,
    channel: ChannelKind,
) -> Result<TcpStream, AttemptError> {
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = channel;
    let socket = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4(),
        SocketAddr::V6(_) => TcpSocket::new_v6(),
    }
    .map_err(|err| AttemptError::Retryable(V2ClientError::Io(err)))?;
    #[cfg(any(target_os = "android", all(test, target_os = "linux")))]
    if let Err(err) = beam_sys::set_tcp_maxseg(raw_socket(&socket), UPSTREAM_TCP_MSS) {
        tracing::debug!(error = %err, mss = UPSTREAM_TCP_MSS, "failed to set v2 TCP_MAXSEG");
    }
    // The protector must run before `connect`, or the connect leaves the VPN
    // through the tunnel it is meant to serve.
    if let Some(protector) = protector_for_addr(config, addr) {
        protector(raw_socket(&socket))
            .map_err(|err| AttemptError::Fatal(V2ClientError::Io(err)))?;
    }
    // Only the primary candidate uses TFO, preserving Happy Eyeballs stagger.
    // Direct needs a connected socket before attaching the kTLS ULP.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let enable_tcp_fastopen = channel != ChannelKind::Direct
        && crate::socket::tfo_for_candidate(config.tfo_breaker_armed, config.primary_addr, addr);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if enable_tcp_fastopen
        && let Err(err) = beam_sys::socket::set_tcp_fastopen_connect(raw_socket(&socket), true)
    {
        log_v2_option_once(
            &V2_TCP_FASTOPEN_CONNECT_LOGGED,
            &err,
            "TCP_FASTOPEN_CONNECT",
        );
    }
    let stream = socket
        .connect(addr)
        .await
        .map_err(|err| AttemptError::Retryable(V2ClientError::Io(err)))?;
    apply_post_connect_tuning(&stream, config.upstream_tcp_user_timeout, channel);
    Ok(stream)
}

/// Applies best-effort upstream TCP tuning after `connect`.
fn apply_post_connect_tuning(
    stream: &TcpStream,
    upstream_tcp_user_timeout: Duration,
    channel: ChannelKind,
) {
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = channel;
    if let Err(err) = stream.set_nodelay(true) {
        tracing::debug!(error = %err, "failed to set v2 TCP_NODELAY");
    }
    let fd = raw_socket(stream);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Err(err) = beam_sys::socket::set_tcp_quickack(fd, true) {
        log_v2_option_once(&V2_TCP_QUICKACK_LOGGED, &err, "TCP_QUICKACK");
    }
    if let Err(err) = beam_sys::set_tcp_user_timeout(fd, upstream_tcp_user_timeout) {
        tracing::debug!(
            error = %err,
            timeout = ?upstream_tcp_user_timeout,
            "failed to set v2 TCP_USER_TIMEOUT"
        );
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Err(err) = beam_sys::set_tcp_notsent_lowat(fd, initial_lowat(channel)) {
        super::socket_budget::log_lowat_option_error(&err);
    }
}

/// Logs one best-effort socket option failure per process at `debug`.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn log_v2_option_once(logged: &AtomicBool, error: &io::Error, option: &'static str) {
    if !logged.swap(true, Ordering::Relaxed) {
        tracing::debug!(%error, option, "could not apply v2 TCP socket option; continuing");
    }
}

fn protector_for_addr(config: &AttemptConfig, addr: SocketAddr) -> Option<SocketProtector> {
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
    config: &AttemptConfig,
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

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    use std::os::fd::AsRawFd;

    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    use super::*;
    use crate::v2::auth::{IdentityStore, UserIdentity};
    use crate::v2::server::{V2ServerConfig, handle_connection};
    #[cfg(any(target_os = "linux", target_os = "android"))]
    use crate::v2::socket_budget::{
        CONTROL_RECV_BUFFER, CONTROL_SEND_BUFFER, initial_lowat, lane_lowat_range,
    };
    use crate::v2::tls::{build_client_config_pinned, build_server_config, generate_self_signed};

    const TEST_SNI: &str = "whatsapp.net";

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn read_sysctl(name: &str) -> usize {
        std::fs::read_to_string(format!("/proc/sys/net/core/{name}"))
            .ok()
            .and_then(|value| value.trim().parse().ok())
            .unwrap_or(212_992)
    }

    fn test_key(seed: u8) -> [u8; AUTH_KEY_LEN] {
        let mut key = [0u8; AUTH_KEY_LEN];
        for (index, byte) in key.iter_mut().enumerate() {
            *byte = seed.wrapping_add((index as u8).wrapping_mul(7));
        }
        key
    }

    fn tls_material() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
        let (cert, key) = generate_self_signed(TEST_SNI).expect("generate test certificate");
        let server = build_server_config(cert.clone(), key).expect("build test server TLS");
        let client = build_client_config_pinned(cert).expect("build test client TLS");
        (server, client)
    }

    fn client_config(client_tls: Arc<rustls::ClientConfig>, seed: u8) -> V2ClientConfig {
        V2ClientConfig::new(client_tls, TEST_SNI, Zeroizing::new(test_key(seed)))
    }

    fn server_config(server_tls: Arc<rustls::ServerConfig>, seed: u8) -> Arc<V2ServerConfig> {
        let identities = IdentityStore::from_identities(vec![UserIdentity {
            name: "alice".to_owned(),
            key: Zeroizing::new(test_key(seed)),
        }])
        .expect("build test identities");
        Arc::new(V2ServerConfig::new(server_tls, Arc::new(identities)))
    }

    async fn spawn_server(
        config: Arc<V2ServerConfig>,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind test server");
        let addr = listener.local_addr().expect("test server addr");
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let config = Arc::clone(&config);
                tokio::spawn(async move {
                    let _ = handle_connection(stream, config).await;
                });
            }
        });
        (addr, task)
    }

    #[test]
    fn candidate_error_classification() {
        assert!(V2ClientError::AuthRejected.should_try_next_candidate());
        assert!(V2ClientError::Timeout.should_try_next_candidate());
        assert!(
            V2ClientError::VersionMismatch {
                server_version: 1,
                client_version: PROTOCOL_VERSION,
            }
            .should_try_next_candidate()
        );
        assert!(V2ClientError::Frame(FrameError::Truncated).should_try_next_candidate());
        assert!(
            V2ClientError::Io(std::io::Error::other("tls failure")).should_try_next_candidate()
        );
        assert!(!V2ClientError::InvalidSni.should_try_next_candidate());
        assert!(!V2ClientError::MissingPin.should_try_next_candidate());
        assert!(!V2ClientError::InvalidPin.should_try_next_candidate());
    }

    #[test]
    fn stream_cap_is_bounded_and_zero_is_preserved() {
        let (_server_tls, client_tls) = tls_material();
        let cfg = client_config(client_tls, 0x11);
        assert_eq!(cfg.max_streams_per_lane, DEFAULT_MAX_STREAMS_PER_LANE);
        assert_eq!(cfg.stream_limit(), DEFAULT_MAX_STREAMS_PER_LANE);

        let cfg = cfg.with_max_streams_per_lane(384);
        assert_eq!(cfg.max_streams_per_lane, 384);
        assert_eq!(cfg.stream_limit(), 384);

        let cfg = cfg.with_max_streams_per_lane(usize::MAX);
        assert_eq!(cfg.max_streams_per_lane, MAX_STREAMS_PER_LANE);
        assert_eq!(cfg.stream_limit(), MAX_STREAMS_PER_LANE);

        let cfg = cfg.with_max_streams_per_lane(0);
        assert_eq!(cfg.stream_limit(), 0);

        let mut cfg = cfg.with_max_streams_per_lane(1);
        cfg.max_streams_per_lane = usize::MAX;
        assert_eq!(cfg.stream_limit(), MAX_STREAMS_PER_LANE);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn v2_tfo_breaker_disables_after_timeouts_and_rearms_after_cooldown() {
        use std::sync::atomic::{AtomicU32, AtomicU64};

        use crate::socket::{
            TFO_COOLDOWN_MS, record_tfo_success_at, record_tfo_timeout_at, tfo_allowed_at,
            tfo_for_candidate,
        };

        let consecutive = AtomicU32::new(0);
        let disabled_until = AtomicU64::new(0);
        let now = 1_000_000;
        let primary = SocketAddr::from((Ipv4Addr::LOCALHOST, 8443));
        let fallback = SocketAddr::from((Ipv4Addr::LOCALHOST, 9443));

        // TFO applies to the primary candidate only while the breaker is armed.
        assert!(tfo_allowed_at(&consecutive, &disabled_until, 2, now));
        assert!(tfo_for_candidate(true, Some(primary), primary));
        assert!(!tfo_for_candidate(true, Some(primary), fallback));

        // One timeout does not trip, and a TFO success clears the count.
        assert!(!record_tfo_timeout_at(&consecutive, &disabled_until, now));
        assert!(tfo_allowed_at(&consecutive, &disabled_until, 2, now));
        record_tfo_success_at(&consecutive);

        // Two consecutive TFO timeouts disable TFO for the 10-minute cooldown.
        assert!(!record_tfo_timeout_at(&consecutive, &disabled_until, now));
        assert!(record_tfo_timeout_at(&consecutive, &disabled_until, now));
        let armed = tfo_allowed_at(&consecutive, &disabled_until, 2, now + 1);
        assert!(!armed);
        assert!(!tfo_for_candidate(armed, Some(primary), primary));
        assert!(!tfo_allowed_at(
            &consecutive,
            &disabled_until,
            2,
            now + TFO_COOLDOWN_MS - 1
        ));

        // After the cooldown, TFO re-arms with a cleared consecutive count.
        let armed = tfo_allowed_at(&consecutive, &disabled_until, 2, now + TFO_COOLDOWN_MS);
        assert!(armed);
        assert!(tfo_for_candidate(armed, Some(primary), primary));
        assert!(!record_tfo_timeout_at(
            &consecutive,
            &disabled_until,
            now + TFO_COOLDOWN_MS
        ));
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn fallback_win_while_primary_pending_records_one_timeout_and_trips_breaker() {
        use std::sync::atomic::{AtomicU32, AtomicU64};

        use crate::socket::{
            TFO_COOLDOWN_MS, record_tfo_timeout_at, tfo_allowed_at, tfo_for_candidate,
        };

        let consecutive = AtomicU32::new(0);
        let disabled_until = AtomicU64::new(0);
        let now = 1_000_000;
        let primary = SocketAddr::from((Ipv4Addr::LOCALHOST, 8443));
        let fallback = SocketAddr::from((Ipv4Addr::LOCALHOST, 9443));
        assert!(!tfo_for_candidate(true, Some(primary), fallback));

        // First fallback win while the TFO primary is pending records one
        // timeout and is one-shot for the dial.
        let primary_finished = AtomicBool::new(false);
        let timeout_recorded = AtomicBool::new(false);
        assert!(should_record_pending_tfo_timeout(
            true,
            &primary_finished,
            &timeout_recorded
        ));
        assert!(!should_record_pending_tfo_timeout(
            true,
            &primary_finished,
            &timeout_recorded
        ));
        assert!(!record_tfo_timeout_at(&consecutive, &disabled_until, now));
        assert!(tfo_allowed_at(&consecutive, &disabled_until, 2, now));

        // A primary attempt that finished normally does not add a pending timeout.
        let finished = AtomicBool::new(true);
        let fresh_timeout_recorded = AtomicBool::new(false);
        assert!(!should_record_pending_tfo_timeout(
            true,
            &finished,
            &fresh_timeout_recorded
        ));

        // A second consecutive fallback win while the primary is pending trips
        // the breaker for the existing cooldown.
        let primary_finished = AtomicBool::new(false);
        let timeout_recorded = AtomicBool::new(false);
        assert!(should_record_pending_tfo_timeout(
            true,
            &primary_finished,
            &timeout_recorded
        ));
        assert!(record_tfo_timeout_at(&consecutive, &disabled_until, now));
        let armed = tfo_allowed_at(&consecutive, &disabled_until, 2, now + 1);
        assert!(!armed);
        assert!(!tfo_for_candidate(armed, Some(primary), primary));
        assert!(!tfo_allowed_at(
            &consecutive,
            &disabled_until,
            2,
            now + TFO_COOLDOWN_MS - 1
        ));
        assert!(tfo_allowed_at(
            &consecutive,
            &disabled_until,
            2,
            now + TFO_COOLDOWN_MS
        ));
    }

    #[cfg(any(target_os = "android", all(test, target_os = "linux")))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connect_tcp_candidate_applies_upstream_socket_tuning() {
        timeout(Duration::from_secs(5), async {
            let (_server_tls, client_tls) = tls_material();
            let cfg = client_config(client_tls, 0x11);
            let attempt = AttemptConfig::from_client_config(&cfg, None, false);
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind listener");
            let addr = listener.local_addr().expect("listener addr");
            let accept_task = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.expect("accept");
                let mss = beam_sys::get_tcp_maxseg(socket.as_raw_fd()).expect("read MSS");
                (socket, mss)
            });

            // Disable TFO here: with TFO the SYN waits for the first write, and
            // this test awaits accept before writing.
            let stream = connect_tcp_candidate(addr, &attempt, ChannelKind::Control)
                .await
                .expect("connect tuned candidate");
            let (accepted, mss) = accept_task.await.expect("accept task");
            assert!(
                mss == UPSTREAM_TCP_MSS || mss == UPSTREAM_TCP_MSS - 12,
                "unexpected negotiated MSS {mss}"
            );
            assert!(stream.nodelay().expect("read TCP_NODELAY"));
            let fd = stream.as_raw_fd();
            assert_eq!(
                beam_sys::get_tcp_user_timeout(fd).expect("read user timeout"),
                UPSTREAM_TCP_USER_TIMEOUT
            );
            let (lowat_min, lowat_max) = lane_lowat_range(ChannelKind::Control);
            let lowat = beam_sys::get_tcp_notsent_lowat(fd).expect("read notsent lowat");
            assert_eq!(lowat, initial_lowat(ChannelKind::Control));
            assert!((lowat_min..=lowat_max).contains(&lowat));
            drop((stream, accepted));
        })
        .await
        .expect("test timed out");
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connect_tcp_candidate_applies_configured_upstream_user_timeout() {
        timeout(Duration::from_secs(5), async {
            let (_server_tls, client_tls) = tls_material();
            let default_cfg = client_config(client_tls, 0x12);
            assert_eq!(
                default_cfg.upstream_tcp_user_timeout,
                UPSTREAM_TCP_USER_TIMEOUT
            );
            let cfg = default_cfg.with_upstream_tcp_user_timeout(Duration::from_secs(60));
            let attempt = AttemptConfig::from_client_config(&cfg, None, false);
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind listener");
            let addr = listener.local_addr().expect("listener addr");
            let accept_task = tokio::spawn(async move { listener.accept().await.expect("accept") });

            let stream = connect_tcp_candidate(addr, &attempt, ChannelKind::Control)
                .await
                .expect("connect with configured user timeout");
            let (accepted, _) = accept_task.await.expect("accept task");
            let fd = stream.as_raw_fd();
            assert_eq!(
                beam_sys::get_tcp_user_timeout(fd).expect("read user timeout"),
                Duration::from_secs(60)
            );
            drop((stream, accepted));
        })
        .await
        .expect("test timed out");
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connect_candidates_keeps_tuning_through_tls_session() {
        timeout(Duration::from_secs(5), async {
            let (server_tls, client_tls) = tls_material();
            let (addr, server_task) = spawn_server(server_config(server_tls, 0x11)).await;
            let cfg = client_config(client_tls, 0x11);
            let mut session = V2Session::connect_candidates([addr], &cfg, ChannelKind::Control)
                .await
                .expect("tuned v2 connect");
            let stream = session.stream.get_ref().0;
            let fd = stream.as_raw_fd();
            assert!(stream.nodelay().expect("read TCP_NODELAY"));
            assert_eq!(
                beam_sys::get_tcp_user_timeout(fd).expect("read user timeout"),
                UPSTREAM_TCP_USER_TIMEOUT
            );
            let (lowat_min, lowat_max) = lane_lowat_range(ChannelKind::Control);
            let lowat = beam_sys::get_tcp_notsent_lowat(fd).expect("read notsent lowat");
            assert_eq!(lowat, initial_lowat(ChannelKind::Control));
            assert!((lowat_min..=lowat_max).contains(&lowat));
            let recv = beam_sys::get_udp_recv_buffer(fd).expect("read SO_RCVBUF");
            let send = beam_sys::get_udp_send_buffer(fd).expect("read SO_SNDBUF");
            let expected_recv = CONTROL_RECV_BUFFER.min(read_sysctl("rmem_max").saturating_mul(2));
            let expected_send = CONTROL_SEND_BUFFER.min(read_sysctl("wmem_max").saturating_mul(2));
            assert!(
                recv.abs_diff(expected_recv) <= 8192,
                "Control recv mismatch: {recv} vs {expected_recv}"
            );
            assert!(
                send.abs_diff(expected_send) <= 8192,
                "Control send mismatch: {send} vs {expected_send}"
            );
            assert_eq!(
                session
                    .ping(10, Duration::from_secs(2))
                    .await
                    .expect("ping"),
                10
            );
            session.shutdown().await.expect("shutdown");
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bulk_session_applies_shared_socket_budget() {
        timeout(Duration::from_secs(5), async {
            let (server_tls, client_tls) = tls_material();
            let (addr, server_task) = spawn_server(server_config(server_tls, 0x11)).await;
            let mut cfg = client_config(client_tls, 0x11);
            cfg.socket_budget = Arc::new(SocketBudget::with_budgets(64 * 1024, 32 * 1024));
            let session = V2Session::connect_candidates([addr], &cfg, ChannelKind::Bulk)
                .await
                .expect("bulk session");
            let fd = session.stream.get_ref().0.as_raw_fd();
            let recv = beam_sys::get_udp_recv_buffer(fd).expect("read SO_RCVBUF");
            let send = beam_sys::get_udp_send_buffer(fd).expect("read SO_SNDBUF");
            let expected_recv = (64 * 1024).min(read_sysctl("rmem_max").saturating_mul(2));
            let expected_send = (32 * 1024).min(read_sysctl("wmem_max").saturating_mul(2));
            assert!(
                recv.abs_diff(expected_recv) <= 8192,
                "bulk recv budget mismatch: {recv} vs {expected_recv}"
            );
            assert!(
                send.abs_diff(expected_send) <= 8192,
                "bulk send budget mismatch: {send} vs {expected_send}"
            );
            let (lowat_min, lowat_max) = lane_lowat_range(ChannelKind::Bulk);
            let lowat = beam_sys::get_tcp_notsent_lowat(fd).expect("read notsent lowat");
            assert_eq!(lowat, initial_lowat(ChannelKind::Bulk));
            assert!((lowat_min..=lowat_max).contains(&lowat));
            drop(session);
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn failover_retries_after_tls_handshake_failure() {
        timeout(Duration::from_secs(10), async {
            let (server_tls, client_tls) = tls_material();
            let (good_addr, good_task) = spawn_server(server_config(server_tls, 0x11)).await;

            let bad_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind TLS-failing listener");
            let bad_addr = bad_listener.local_addr().expect("bad listener addr");
            let bad_task = tokio::spawn(async move {
                if let Ok((socket, _)) = bad_listener.accept().await {
                    drop(socket);
                }
            });

            let cfg = client_config(client_tls, 0x11);
            let mut session =
                V2Session::connect_candidates([bad_addr, good_addr], &cfg, ChannelKind::Control)
                    .await
                    .expect("fallback after TLS failure");
            assert_eq!(
                session.ping(7, Duration::from_secs(2)).await.expect("ping"),
                7
            );
            session.shutdown().await.expect("shutdown");
            bad_task.await.expect("bad listener task");
            good_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn failover_retries_after_auth_rejection() {
        timeout(Duration::from_secs(10), async {
            let (server_tls, client_tls) = tls_material();
            let (bad_addr, bad_task) =
                spawn_server(server_config(Arc::clone(&server_tls), 0x99)).await;
            let (good_addr, good_task) = spawn_server(server_config(server_tls, 0x11)).await;

            let cfg = client_config(client_tls, 0x11);
            let mut session =
                V2Session::connect_candidates([bad_addr, good_addr], &cfg, ChannelKind::Control)
                    .await
                    .expect("fallback after auth rejection");
            assert_eq!(
                session.ping(8, Duration::from_secs(2)).await.expect("ping"),
                8
            );
            session.shutdown().await.expect("shutdown");
            bad_task.abort();
            good_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn happy_eyeballs_fails_over_blackholed_first_candidate_under_one_second() {
        timeout(Duration::from_secs(10), async {
            let (server_tls, client_tls) = tls_material();
            let (good_addr, good_task) = spawn_server(server_config(server_tls, 0x11)).await;

            let stall_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind stalled TLS listener");
            let stall_addr = stall_listener.local_addr().expect("stall listener addr");
            let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
            let stall_task = tokio::spawn(async move {
                let Ok((mut socket, _)) = stall_listener.accept().await else {
                    return false;
                };
                let _ = accepted_tx.send(());
                let mut buf = [0u8; 4096];
                loop {
                    match timeout(Duration::from_secs(2), socket.read(&mut buf)).await {
                        Ok(Ok(0)) | Ok(Err(_)) => return true,
                        Ok(Ok(_)) => continue,
                        Err(_) => return false,
                    }
                }
            });

            let mut cfg = client_config(client_tls, 0x11);
            cfg.connect_timeout = Duration::from_secs(10);
            cfg.handshake_timeout = Duration::from_secs(30);
            let started = std::time::Instant::now();
            let mut session =
                V2Session::connect_candidates([stall_addr, good_addr], &cfg, ChannelKind::Control)
                    .await
                    .expect("failover after stalled TLS handshake");
            let elapsed = started.elapsed();

            timeout(Duration::from_secs(1), accepted_rx)
                .await
                .expect("first candidate must accept TCP")
                .expect("accept signal");
            assert!(
                elapsed < cfg.handshake_timeout,
                "failover waited for the full handshake timeout: {elapsed:?}"
            );
            assert!(
                elapsed < Duration::from_secs(1),
                "failover must beat the old 2 s candidate budget: {elapsed:?}"
            );
            assert_eq!(
                session.ping(9, Duration::from_secs(2)).await.expect("ping"),
                9
            );
            session.shutdown().await.expect("shutdown");
            let loser_closed = timeout(Duration::from_secs(1), stall_task)
                .await
                .expect("stalled candidate task timed out")
                .expect("stalled candidate task join");
            assert!(
                loser_closed,
                "losing dial must be aborted and close its socket"
            );
            good_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn finish_handshake_respects_shared_deadline() {
        timeout(Duration::from_secs(5), async {
            let (_server_tls, client_tls) = tls_material();
            let stall_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind stalled TLS listener");
            let stall_addr = stall_listener.local_addr().expect("stall listener addr");
            let stall_task = tokio::spawn(async move {
                if let Ok((_socket, _)) = stall_listener.accept().await {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
            });

            let mut cfg = client_config(client_tls, 0x11);
            cfg.connect_timeout = Duration::from_millis(500);
            cfg.handshake_timeout = Duration::from_secs(10);
            let started = std::time::Instant::now();
            let error = V2Session::connect(stall_addr, &cfg, ChannelKind::Control)
                .await
                .expect_err("stalled handshake must time out");
            assert!(
                matches!(error, V2ClientError::Timeout),
                "unexpected error: {error:?}"
            );
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "handshake exceeded shared deadline: {:?}",
                started.elapsed()
            );
            stall_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn protect_failure_aborts_without_trying_next_candidate() {
        timeout(Duration::from_secs(5), async {
            let (_server_tls, client_tls) = tls_material();
            let first = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind first candidate");
            let first_addr = first.local_addr().expect("first candidate addr");
            let second = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind second candidate");
            let second_addr = second.local_addr().expect("second candidate addr");

            let mut cfg = client_config(client_tls, 0x11);
            cfg.socket_protector = Some(Arc::new(|_| {
                Err(std::io::Error::new(ErrorKind::PermissionDenied, "blocked"))
            }));
            let error = V2Session::connect_candidates(
                [first_addr, second_addr],
                &cfg,
                ChannelKind::Control,
            )
            .await
            .expect_err("protect failure must abort");
            match error {
                V2ClientError::Io(error) => {
                    assert_eq!(error.kind(), ErrorKind::PermissionDenied)
                }
                other => panic!("unexpected error: {other:?}"),
            }
            assert!(
                timeout(Duration::from_millis(100), second.accept())
                    .await
                    .is_err(),
                "protect failure must not try the next candidate"
            );
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn recv_times_out_on_stalled_peer() {
        timeout(Duration::from_secs(5), async {
            let (server_tls, client_tls) = tls_material();
            let (addr, server_task) = spawn_server(server_config(server_tls, 0x11)).await;
            let mut cfg = client_config(client_tls, 0x11);
            cfg.io_timeout = Duration::from_millis(100);
            let mut session = V2Session::connect(addr, &cfg, ChannelKind::Control)
                .await
                .expect("connect");

            let started = std::time::Instant::now();
            let error = session
                .recv()
                .await
                .expect_err("stalled recv must time out");
            assert!(
                matches!(error, V2ClientError::Timeout),
                "unexpected error: {error:?}"
            );
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "recv timeout took too long: {:?}",
                started.elapsed()
            );
            let poison = session
                .recv()
                .await
                .expect_err("poisoned recv must fail closed");
            assert!(
                matches!(&poison, V2ClientError::Io(err) if err.kind() == ErrorKind::BrokenPipe),
                "unexpected poisoned recv error: {poison:?}"
            );
            let send_poison = session
                .send(&Frame::Ping { seq: 1 })
                .await
                .expect_err("poisoned send must fail closed");
            assert!(
                matches!(&send_poison, V2ClientError::Io(err) if err.kind() == ErrorKind::BrokenPipe),
                "unexpected poisoned send error: {send_poison:?}"
            );
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn send_validation_error_does_not_poison_session() {
        use bytes::Bytes;

        timeout(Duration::from_secs(10), async {
            let (server_tls, client_tls) = tls_material();
            let (addr, server_task) = spawn_server(server_config(server_tls, 0x11)).await;
            let cfg = client_config(client_tls, 0x11);
            let mut session = V2Session::connect(addr, &cfg, ChannelKind::Control)
                .await
                .expect("connect");

            let port_error = session
                .send(&Frame::StreamOpen {
                    stream_id: 1,
                    target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 0),
                })
                .await
                .expect_err("zero port must fail validation");
            assert!(
                matches!(port_error, V2ClientError::Frame(FrameError::InvalidPort)),
                "unexpected error: {port_error:?}"
            );

            let domain_error = session
                .send(&Frame::StreamOpen {
                    stream_id: 1,
                    target: TargetAddr::Domain(String::new(), 443),
                })
                .await
                .expect_err("empty domain must fail validation");
            assert!(
                matches!(
                    domain_error,
                    V2ClientError::Frame(FrameError::InvalidDomain)
                ),
                "unexpected error: {domain_error:?}"
            );

            let payload_error = session
                .send(&Frame::StreamData {
                    stream_id: 1,
                    data: Bytes::from(vec![0u8; crate::v2::MAX_FRAME_PAYLOAD + 1]),
                })
                .await
                .expect_err("oversized payload must fail validation");
            assert!(
                matches!(
                    payload_error,
                    V2ClientError::Frame(FrameError::PayloadTooLarge(_))
                ),
                "unexpected error: {payload_error:?}"
            );

            session
                .send(&Frame::Ping { seq: 42 })
                .await
                .expect("valid send after validation errors");
            assert_eq!(
                session.recv().await.expect("valid recv"),
                Some(Frame::Pong { seq: 42 })
            );
            assert_eq!(
                session
                    .ping(43, Duration::from_secs(2))
                    .await
                    .expect("ping after validation errors"),
                43
            );
            session.shutdown().await.expect("shutdown");
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pipelined_connect_sends_extra_frame_before_auth_ack() {
        timeout(Duration::from_secs(5), async {
            let (server_tls, client_tls) = tls_material();
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind pipelined mock");
            let addr = listener.local_addr().expect("pipelined mock addr");
            let mock_task = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.expect("accept pipelined");
                let acceptor = tokio_rustls::TlsAcceptor::from(server_tls);
                let mut tls = acceptor.accept(tcp).await.expect("mock tls accept");
                let hello = read_frame_max(&mut tls, MAX_AUTH_FRAME_LEN)
                    .await
                    .expect("read auth hello")
                    .expect("hello present");
                assert!(matches!(
                    hello,
                    Frame::AuthHello {
                        channel: ChannelKind::Direct,
                        ..
                    }
                ));
                let extra = read_frame_max(&mut tls, 512)
                    .await
                    .expect("read pipelined frame")
                    .expect("pipelined frame present");
                assert_eq!(
                    extra,
                    Frame::DirectOpen {
                        target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443),
                    }
                );
                write_frame(
                    &mut tls,
                    &Frame::AuthAck {
                        version: PROTOCOL_VERSION,
                        ok: true,
                        code: AuthCode::Ok,
                    },
                )
                .await
                .expect("write auth ack");
            });

            let cfg = client_config(client_tls, 0x11);
            let extra = Frame::DirectOpen {
                target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443),
            };
            let (session, extra_sent) =
                V2Session::connect_candidates_pipelined([addr], &cfg, ChannelKind::Direct, &extra)
                    .await
                    .expect("pipelined connect");
            assert!(extra_sent, "single candidate must pipeline DirectOpen");
            drop(session);
            mock_task.await.expect("mock task join");
        })
        .await
        .expect("test timed out");
    }
}
