//! Legacy VLESS UDP relay and packetaddr sessions.
//!
//! A VLESS `Command::Udp` request fixes one destination in the request header.
//! Its body is a sequence of `length(2 BE) | payload` datagrams in both
//! directions. [`handle_udp_stream`] binds one unconnected UDP socket in the
//! destination family, sends every request with `send_to`, and frames every
//! reply with its two-byte length.
//!
//! When the header destination is [`PACKETADDR_MAGIC_DOMAIN`], one connection
//! is a multi-destination packetaddr session. Each datagram starts with an
//! inner address:
//!
//! ```text
//! ATYP(1) | address | port(2 BE) | payload
//! ```
//!
//! `ATYP 1` is IPv4 and `ATYP 2` is IPv6. Domain names are not part of the
//! packetaddr format. Replies are stamped with the actual `recv_from` source
//! in the same format.
//!
//! # Limits and socket model
//!
//! - A decoded datagram payload is capped by
//!   [`LegacyUdpConfig::max_datagram_size`] and by the largest length that
//!   stock legacy framing can emit (`8190` bytes). A larger declared length is
//!   a protocol error and closes the connection.
//! - A packetaddr connection may contact many inner destinations. The distinct
//!   destinations are remembered in a bounded table so the session cannot be
//!   used to retain unbounded per-destination state. A datagram for a new
//!   destination is dropped after the table is full; destinations already in
//!   the table keep working. Only destinations whose address family has a
//!   bound socket are admitted, so a family that failed to bind cannot consume
//!   slots or starve the family that did bind.
//! - Both relay modes use unconnected sockets and forward the actual reply
//!   source, matching stock Xray. There is no source allowlist.
//! - Every stream, socket, and shutdown operation is bounded by a timeout. The
//!   idle timer covers both directions and is reset by requests and replies.
//! - A stream EOF exactly between datagrams is a clean close. EOF inside a
//!   length prefix or payload is reported as [`UdpError::Truncated`]. Legacy
//!   UDP has no half-close message, so the connection is not kept alive after
//!   the peer closes its write side.

use std::collections::HashSet;
use std::future;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::ops::Range;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::os::fd::AsRawFd;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::{Instant, sleep, timeout};

use crate::address::{Address, NetLocation};

/// Magic VLESS destination that selects packetaddr framing.
///
/// sing-box matches this FQDN byte-for-byte. The port in the VLESS header is
/// zero and is not used.
pub const PACKETADDR_MAGIC_DOMAIN: &str = "sp.packet-addr.v2fly.arpa";

/// Hard upper bound for one UDP datagram payload.
pub const MAX_DATAGRAM_SIZE: usize = 8192;

/// Largest payload stock legacy framing can carry: `length + 2 <= 8192`.
const MAX_FRAMED_DATAGRAM_SIZE: usize = MAX_DATAGRAM_SIZE - 2;

/// Two-byte big-endian length prefix.
const LENGTH_PREFIX_LEN: usize = 2;

/// One stream read.
const READ_CHUNK_LEN: usize = 8192;

/// Symmetric UDP socket buffer requested for legacy relay sockets, in
/// bytes. Matches the XUDP default receive-buffer request.
const UDP_SOCKET_BUFFER_LEN: usize = 128 * 1024;

/// Packetaddr inner address header sizes: `ATYP | address | port`.
const PACKETADDR_V4_HEADER_LEN: usize = 1 + 4 + 2;
const MAX_PACKETADDR_HEADER_LEN: usize = 1 + 16 + 2;

const PACKETADDR_ATYP_IPV4: u8 = 1;
const PACKETADDR_ATYP_IPV6: u8 = 2;

/// Default per-datagram payload limit.
pub const DEFAULT_MAX_DATAGRAM_SIZE: usize = MAX_DATAGRAM_SIZE;

/// Default timeout for a socket bind/send/receive and a stream write.
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Default idle timeout for a legacy UDP connection.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Default bound on distinct packetaddr destinations per connection.
pub const DEFAULT_MAX_PACKETADDR_DESTINATIONS: usize = 1024;

/// A datagram send must not block the read/receive loop for the TCP handshake
/// timeout. The socket either accepts the datagram quickly or the datagram is
/// dropped; this matches the bounded XUDP send wait.
const MAX_SEND_TIMEOUT: Duration = Duration::from_millis(100);

/// Backoff after a transient receive error; the idle deadline still bounds retries.
const RECV_RETRY_BACKOFF: Duration = Duration::from_millis(1);

/// The shared transient set: a full socket buffer (`WouldBlock`), a local
/// deadline (`TimedOut`), or a signal interruption (`Interrupted`). One body
/// backs both the send and receive classifiers so the sets cannot drift.
fn is_transient_io_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

/// Send failures that affect one datagram, not the association.
///
/// A transient send error must not tear down a fixed-destination legacy
/// session; the next datagram can still succeed.
fn is_transient_send_error(error: &io::Error) -> bool {
    is_transient_io_error(error)
}

/// Receive failures that affect one read, not the association.
///
/// A transient read error must not close an otherwise healthy session. Other
/// errors mean the stream or socket state is no longer trustworthy.
fn is_transient_recv_error(error: &io::Error) -> bool {
    is_transient_io_error(error)
}

/// Pause briefly before retrying so repeated transient errors cannot spin.
async fn backoff_after_transient_recv(error: &io::Error) {
    tracing::trace!(%error, "transient UDP receive error; retrying");
    sleep(RECV_RETRY_BACKOFF).await;
}

/// Warns once per process per direction that a UDP socket buffer request
/// failed or was clamped by the kernel. Buffer tuning must never fail the
/// socket, and per-socket warnings would flood the log.
#[cfg(any(target_os = "linux", target_os = "android"))]
static UDP_RECV_BUFFER_WARNED: AtomicBool = AtomicBool::new(false);
#[cfg(any(target_os = "linux", target_os = "android"))]
static UDP_SEND_BUFFER_WARNED: AtomicBool = AtomicBool::new(false);

/// Applies a symmetric `SO_RCVBUF`/`SO_SNDBUF` request to one UDP socket,
/// best-effort. A failure or kernel clamp warns once per process per
/// direction; the socket is used as-is. The `beam-sys` socket helpers
/// exist only on Linux and Android, so other targets keep the kernel
/// default buffer.
fn apply_udp_socket_buffers(socket: &UdpSocket, requested: usize) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        apply_udp_buffer(
            socket,
            requested,
            &UDP_RECV_BUFFER_WARNED,
            "receive",
            beam_sys::set_udp_recv_buffer,
            beam_sys::get_udp_recv_buffer,
        );
        apply_udp_buffer(
            socket,
            requested,
            &UDP_SEND_BUFFER_WARNED,
            "send",
            beam_sys::set_udp_send_buffer,
            beam_sys::get_udp_send_buffer,
        );
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (socket, requested);
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(clippy::too_many_arguments)]
fn apply_udp_buffer(
    socket: &UdpSocket,
    requested: usize,
    warned: &'static AtomicBool,
    kind: &'static str,
    set: fn(std::os::fd::RawFd, usize) -> io::Result<()>,
    get: fn(std::os::fd::RawFd) -> io::Result<usize>,
) {
    let fd = socket.as_raw_fd();
    if let Err(error) = set(fd, requested) {
        if warned.swap(true, Ordering::Relaxed) {
            tracing::debug!(kind, %error, requested, "could not apply the requested UDP buffer");
        } else {
            tracing::warn!(kind, %error, requested, "could not apply the requested UDP buffer; UDP burst tolerance is degraded");
        }
        return;
    }
    // The kernel reports twice the requested value, clamped to its own
    // limits. A report below twice the request means the kernel clamped it.
    if let Ok(effective) = get(fd)
        && effective < requested.saturating_mul(2)
    {
        if warned.swap(true, Ordering::Relaxed) {
            tracing::debug!(
                kind,
                requested,
                effective,
                "kernel clamped the requested UDP buffer"
            );
        } else {
            tracing::warn!(
                kind,
                requested,
                effective,
                "kernel clamped the requested UDP buffer; UDP burst tolerance is degraded"
            );
        }
    }
}

/// Outcome of one datagram send.
enum SendOutcome {
    /// The socket accepted the datagram.
    Sent,
    /// One datagram failed transiently; the association can continue.
    Dropped(io::Error),
    /// The failure affects the association, not only one datagram.
    Failed(io::Error),
}

/// Sends one datagram, trying the non-blocking path first.
///
/// `try_send_to` removes a timer round trip when the socket has room. Only a
/// full socket buffer falls back to the awaited send, so the 100 ms drop
/// deadline stays identical.
async fn send_datagram(
    socket: &UdpSocket,
    payload: &[u8],
    target: SocketAddr,
    io_timeout: Duration,
) -> SendOutcome {
    match socket.try_send_to(payload, target) {
        Ok(_) => return SendOutcome::Sent,
        Err(error) if error.kind() != io::ErrorKind::WouldBlock => {
            return classify_send_error(error);
        }
        Err(_) => {}
    }
    match timeout(send_timeout(io_timeout), socket.send_to(payload, target)).await {
        Ok(Ok(_)) => SendOutcome::Sent,
        Ok(Err(error)) => classify_send_error(error),
        // The buffer stayed full for the whole bound: drop one datagram.
        Err(_) => SendOutcome::Dropped(io::Error::from(io::ErrorKind::TimedOut)),
    }
}

fn classify_send_error(error: io::Error) -> SendOutcome {
    if is_transient_send_error(&error) {
        SendOutcome::Dropped(error)
    } else {
        SendOutcome::Failed(error)
    }
}

/// A stream write is bounded independently from DNS/bind setup. A slow client
/// must not stop the opposite direction from being polled for seconds.
const MAX_WRITE_TIMEOUT: Duration = Duration::from_secs(1);

/// Shutdown is best-effort and must not consume the full TCP idle budget.
const MAX_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Bound one drain batch so the outer select can poll replies, idle expiry,
/// and stream input even when many datagrams arrive coalesced.
const MAX_FRAMES_PER_BATCH: usize = 32;

/// Soft bound on the reply bytes coalesced into one stream write. The cap is
/// checked before draining, so a batch never drops a reply it already took from
/// the socket: the buffer stays bounded at this value plus one datagram.
const MAX_REPLY_BATCH_BYTES: usize = 64 * 1024;

/// Largest value accepted for either timeout.
const MAX_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

/// Largest accepted packetaddr destination table.
const MAX_PACKETADDR_DESTINATIONS: usize = 65_536;

/// Limits for legacy VLESS UDP and packetaddr.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyUdpConfig {
    /// Maximum datagram payload in either direction, at most
    /// [`MAX_DATAGRAM_SIZE`]. Framing can only carry 8190 bytes.
    pub max_datagram_size: usize,
    /// Timeout for one bind, send, receive, or stream write.
    pub io_timeout: Duration,
    /// Close the connection after this long without a request or reply.
    pub idle_timeout: Duration,
    /// Maximum distinct packetaddr inner destinations tracked per connection.
    pub max_packetaddr_destinations: usize,
}

impl Default for LegacyUdpConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl LegacyUdpConfig {
    /// Creates the production defaults.
    pub const fn new() -> Self {
        Self {
            max_datagram_size: DEFAULT_MAX_DATAGRAM_SIZE,
            io_timeout: DEFAULT_IO_TIMEOUT,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            max_packetaddr_destinations: DEFAULT_MAX_PACKETADDR_DESTINATIONS,
        }
    }

    /// Validates every limit and timeout.
    pub fn validate(&self) -> Result<(), LegacyUdpConfigError> {
        if self.max_datagram_size == 0 || self.max_datagram_size > MAX_DATAGRAM_SIZE {
            return Err(LegacyUdpConfigError::MaxDatagramSize);
        }
        if self.io_timeout.is_zero() || self.io_timeout > MAX_TIMEOUT {
            return Err(LegacyUdpConfigError::IoTimeout);
        }
        if self.idle_timeout.is_zero() || self.idle_timeout > MAX_TIMEOUT {
            return Err(LegacyUdpConfigError::IdleTimeout);
        }
        if self.max_packetaddr_destinations == 0
            || self.max_packetaddr_destinations > MAX_PACKETADDR_DESTINATIONS
        {
            return Err(LegacyUdpConfigError::MaxPacketaddrDestinations);
        }
        Ok(())
    }
}

/// An invalid [`LegacyUdpConfig`] value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LegacyUdpConfigError {
    /// `max_datagram_size` was zero or above [`MAX_DATAGRAM_SIZE`].
    #[error("legacy UDP max_datagram_size must be between 1 and {MAX_DATAGRAM_SIZE}")]
    MaxDatagramSize,
    /// `io_timeout` was zero or unreasonably large.
    #[error("legacy UDP io_timeout must be between 1 ns and 24 hours")]
    IoTimeout,
    /// `idle_timeout` was zero or unreasonably large.
    #[error("legacy UDP idle_timeout must be between 1 ns and 24 hours")]
    IdleTimeout,
    /// `max_packetaddr_destinations` was zero or too large.
    #[error("legacy UDP max_packetaddr_destinations must be between 1 and 65536")]
    MaxPacketaddrDestinations,
}

/// How a legacy UDP stream ended normally.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UdpClose {
    /// The peer closed its write side after a complete datagram.
    PeerClosed,
    /// No traffic arrived before the idle deadline. This is a normal close,
    /// not a failed stage.
    Idle,
}

/// Errors returned while relaying a legacy UDP connection.
#[derive(Debug, thiserror::Error)]
pub enum UdpError {
    /// The supplied configuration is invalid.
    #[error("invalid legacy UDP configuration: {0}")]
    Config(#[from] LegacyUdpConfigError),

    /// The destination cannot be used for a UDP relay.
    #[error("invalid legacy UDP destination: {reason}")]
    InvalidDestination {
        /// Why the destination was rejected.
        reason: &'static str,
    },

    /// A stream or socket operation failed.
    #[error("legacy UDP {stage} I/O error: {source}")]
    Io {
        /// The operation that failed.
        stage: &'static str,
        /// The error the operation returned.
        source: io::Error,
    },

    /// A bounded operation timed out.
    #[error("legacy UDP {stage} timed out")]
    Timeout {
        /// Operation that timed out.
        stage: &'static str,
    },

    /// The declared datagram length exceeds the accepted bound.
    #[error("legacy UDP datagram length {length} exceeds the {max}-byte limit")]
    DatagramTooLarge {
        /// Declared payload length.
        length: usize,
        /// Accepted payload limit.
        max: usize,
    },

    /// The stream ended inside a length prefix or payload.
    #[error("legacy UDP stream ended with {buffered} buffered bytes of an incomplete datagram")]
    Truncated {
        /// Bytes that were waiting for more input.
        buffered: usize,
    },

    /// The frame reassembly buffer exceeded its invariant bound.
    #[error("legacy UDP reassembly buffer exceeded its bound at {buffered} bytes")]
    BufferOverflow {
        /// Buffered byte count.
        buffered: usize,
    },

    /// A packetaddr datagram had no usable inner address.
    #[error("malformed packetaddr address: {reason}")]
    MalformedPacketAddr {
        /// Why the inner address was rejected.
        reason: &'static str,
    },

    /// Neither an IPv4 nor an IPv6 socket could be bound.
    #[error("could not bind an IPv4 or IPv6 UDP socket")]
    NoSocket,
}

impl UdpError {
    /// Wraps an I/O error with the operation that failed.
    fn io(stage: &'static str, error: io::Error) -> Self {
        Self::Io {
            stage,
            source: error,
        }
    }
}

/// Relays one VLESS UDP body until the peer closes or a protocol error occurs.
///
/// `destination` is the VLESS request destination. A magic packetaddr domain
/// selects the multi-destination packetaddr format; every other destination is
/// a fixed address, possibly a domain that is resolved once.
pub async fn handle_udp_stream<S>(
    stream: S,
    destination: NetLocation,
    config: &LegacyUdpConfig,
) -> Result<UdpClose, UdpError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    config.validate()?;
    if is_packetaddr_destination(&destination) {
        handle_packetaddr(stream, config).await
    } else {
        handle_fixed(stream, &destination, config).await
    }
}

/// Returns `true` if `destination` selects packetaddr framing.
pub fn is_packetaddr_destination(destination: &NetLocation) -> bool {
    matches!(
        &destination.address,
        Address::Domain(domain) if domain == PACKETADDR_MAGIC_DOMAIN
    )
}

/// Relays a fixed-destination legacy UDP session.
async fn handle_fixed<S>(
    stream: S,
    destination: &NetLocation,
    config: &LegacyUdpConfig,
) -> Result<UdpClose, UdpError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let resolved = resolve_fixed(destination, config.io_timeout).await?;
    let family = Family::of(resolved);
    let socket = timeout(config.io_timeout, UdpSocket::bind(family.bind_address()))
        .await
        .map_err(|_| UdpError::Timeout {
            stage: "socket bind",
        })?
        .map_err(|error| UdpError::io("socket bind", error))?;
    apply_udp_socket_buffers(&socket, UDP_SOCKET_BUFFER_LEN);

    let (mut reader, mut writer) = tokio::io::split(stream);
    let payload_limit = framed_payload_limit(config.max_datagram_size);
    let mut decoder = FrameDecoder::new(payload_limit);
    let mut chunk = vec![0u8; READ_CHUNK_LEN];
    let mut incoming = vec![0u8; config.max_datagram_size.saturating_add(1)];
    // Defer reply-buffer allocation until the first reply arrives; sessions
    // that receive small or zero replies avoid reserving ~8 KiB upfront at the
    // cost of a one-time growth if a large reply arrives later.
    let mut reply = Vec::new();
    let idle = sleep(config.idle_timeout);
    tokio::pin!(idle);

    let outcome = 'session: loop {
        let batch_started = Instant::now();
        let mut batch = 0;
        while let Some(frame) = decoder.next_frame()? {
            if batch >= MAX_FRAMES_PER_BATCH
                || (batch > 0 && batch_budget_exceeded(batch_started, config.io_timeout))
            {
                break;
            }
            batch += 1;
            let payload = &decoder.buffer[frame.clone()];
            match send_datagram(&socket, payload, resolved, config.io_timeout).await {
                SendOutcome::Sent => {}
                SendOutcome::Dropped(error) => {
                    tracing::debug!(%error, "legacy UDP send failed; dropping datagram");
                    decoder.consume(frame.end);
                    continue;
                }
                SendOutcome::Failed(error) => break 'session Err(UdpError::io("UDP send", error)),
            }
            decoder.consume(frame.end);
            idle.as_mut().reset(next_deadline(config.idle_timeout));
        }

        let more_frames = decoder.has_complete_frame()?;
        tokio::select! {
            _ = std::future::ready(()), if more_frames => {
                continue;
            }
            _ = &mut idle => {
                // A peer that stalls inside a length-prefixed datagram did not
                // close cleanly: only a datagram boundary is a normal idle
                // close, and only that path may send close_notify.
                if decoder.buffered() > 0 {
                    break Err(UdpError::Truncated {
                        buffered: decoder.buffered(),
                    });
                }
                break Ok(UdpClose::Idle);
            }
            read = reader.read(&mut chunk) => {
                match read {
                    Ok(0) => {
                        if decoder.buffered() == 0 {
                            break Ok(UdpClose::PeerClosed);
                        }
                        break Err(UdpError::Truncated {
                            buffered: decoder.buffered(),
                        });
                    }
                    Ok(count) => {
                        if let Err(error) = decoder.push(&chunk[..count]) {
                            break Err(error);
                        }
                    }
                    Err(error) if is_transient_recv_error(&error) => {
                        backoff_after_transient_recv(&error).await;
                        continue 'session;
                    }
                    Err(error) => break Err(UdpError::io("stream read", error)),
                }
            }
            received = socket.recv_from(&mut incoming) => {
                let first = match received {
                    Ok((length, _source)) => length,
                    Err(error) if is_transient_recv_error(&error) => {
                        backoff_after_transient_recv(&error).await;
                        continue 'session;
                    }
                    Err(error) => break Err(UdpError::io("UDP receive", error)),
                };
                match write_fixed_replies(
                    &mut writer,
                    &socket,
                    &mut incoming,
                    first,
                    payload_limit,
                    config,
                    &mut reply,
                )
                .await
                {
                    // Only a batch that admitted and wrote a valid reply is
                    // session activity.
                    Ok(true) => idle.as_mut().reset(next_deadline(config.idle_timeout)),
                    Ok(false) => {}
                    Err(error) => break Err(error),
                }
            }
        }
    };

    // A peer half-close and an idle expiry are both normal closes and both
    // flush the buffered reply and send `close_notify`. A failed stage drops
    // the stream without writing to it: its state is unknown.
    if let Ok(close) = &outcome {
        match shutdown_writer(&mut writer, shutdown_timeout(config.io_timeout)).await {
            Ok(()) => {}
            // The idle close is already decided; a peer that is gone must not
            // turn it into a failure.
            Err(error) if *close == UdpClose::Idle => {
                tracing::debug!(%error, "legacy UDP idle close could not shut the stream down");
            }
            Err(error) => return Err(error),
        }
    }
    outcome
}

/// Relays a packetaddr session with one socket per address family.
async fn handle_packetaddr<S>(stream: S, config: &LegacyUdpConfig) -> Result<UdpClose, UdpError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let v4 = bind_optional(Family::V4, config.io_timeout).await;
    let v6 = bind_optional(Family::V6, config.io_timeout).await;
    if v4.is_none() && v6.is_none() {
        return Err(UdpError::NoSocket);
    }
    handle_packetaddr_bound(stream, config, v4, v6).await
}

/// Relays a packetaddr session over sockets that are already bound.
async fn handle_packetaddr_bound<S>(
    stream: S,
    config: &LegacyUdpConfig,
    v4: Option<UdpSocket>,
    v6: Option<UdpSocket>,
) -> Result<UdpClose, UdpError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let payload_limit = framed_payload_limit(config.max_datagram_size);
    let mut decoder = FrameDecoder::new(payload_limit);
    let mut table = DestinationTable::new(config.max_packetaddr_destinations);
    let mut chunk = vec![0u8; READ_CHUNK_LEN];
    let mut v4_incoming = vec![0u8; config.max_datagram_size.saturating_add(1)];
    let mut v6_incoming = vec![0u8; config.max_datagram_size.saturating_add(1)];
    // Defer reply-buffer allocation until the first reply arrives so silent or
    // small-reply packetaddr streams avoid reserving ~8 KiB upfront.
    let mut reply = Vec::new();
    let idle = sleep(config.idle_timeout);
    tokio::pin!(idle);

    let outcome = loop {
        let batch_started = Instant::now();
        let mut batch = 0;
        while let Some(frame) = decoder.next_frame()? {
            if batch >= MAX_FRAMES_PER_BATCH
                || (batch > 0 && batch_budget_exceeded(batch_started, config.io_timeout))
            {
                break;
            }
            batch += 1;
            let (destination, payload) = parse_packetaddr(&decoder.buffer[frame.clone()])?;
            let destination = normalize_address(destination);

            let socket = match destination {
                SocketAddr::V4(_) => v4.as_ref(),
                SocketAddr::V6(_) => v6.as_ref(),
            };
            let Some(socket) = socket else {
                tracing::trace!(
                    %destination,
                    "packetaddr destination family has no socket; dropping the datagram"
                );
                decoder.consume(frame.end);
                continue;
            };

            if !table.can_send(destination) {
                tracing::trace!(
                    %destination,
                    max = config.max_packetaddr_destinations,
                    "packetaddr destination table is full; dropping the datagram"
                );
                decoder.consume(frame.end);
                continue;
            }

            let sent = send_datagram(socket, payload, destination, config.io_timeout).await;
            match &sent {
                SendOutcome::Sent => {}
                SendOutcome::Dropped(error) | SendOutcome::Failed(error) => {
                    // Packetaddr is deliberately multi-destination. One bad
                    // inner destination (broadcast, unreachable family, or a
                    // transient route error) must not tear down every other
                    // datagram on this VLESS UDP connection.
                    tracing::debug!(%destination, %error, "packetaddr send failed; dropping datagram");
                }
            }
            decoder.consume(frame.end);
            if matches!(sent, SendOutcome::Sent) {
                table.entries.insert(destination);
                idle.as_mut().reset(next_deadline(config.idle_timeout));
            }
        }

        let more_frames = decoder.has_complete_frame()?;
        tokio::select! {
            _ = std::future::ready(()), if more_frames => {
                continue;
            }
            _ = &mut idle => {
                // A peer that stalls inside a length-prefixed datagram did not
                // close cleanly: only a datagram boundary is a normal idle
                // close, and only that path may send close_notify.
                if decoder.buffered() > 0 {
                    break Err(UdpError::Truncated {
                        buffered: decoder.buffered(),
                    });
                }
                break Ok(UdpClose::Idle);
            }
            read = reader.read(&mut chunk) => {
                match read {
                    Ok(0) => {
                        if decoder.buffered() == 0 {
                            break Ok(UdpClose::PeerClosed);
                        }
                        break Err(UdpError::Truncated {
                            buffered: decoder.buffered(),
                        });
                    }
                    Ok(count) => {
                        if let Err(error) = decoder.push(&chunk[..count]) {
                            break Err(error);
                        }
                    }
                    Err(error) if is_transient_recv_error(&error) => {
                        backoff_after_transient_recv(&error).await;
                        continue;
                    }
                    Err(error) => break Err(UdpError::io("stream read", error)),
                }
            }
            received = recv_optional(v4.as_ref(), &mut v4_incoming) => {
                match relay_packetaddr_replies(
                    &mut writer,
                    received,
                    v4.as_ref(),
                    &mut v4_incoming,
                    config,
                    &mut reply,
                )
                .await
                {
                    Ok(true) => idle.as_mut().reset(next_deadline(config.idle_timeout)),
                    Ok(false) => {}
                    Err(error) => break Err(error),
                }
            }
            received = recv_optional(v6.as_ref(), &mut v6_incoming) => {
                match relay_packetaddr_replies(
                    &mut writer,
                    received,
                    v6.as_ref(),
                    &mut v6_incoming,
                    config,
                    &mut reply,
                )
                .await
                {
                    Ok(true) => idle.as_mut().reset(next_deadline(config.idle_timeout)),
                    Ok(false) => {}
                    Err(error) => break Err(error),
                }
            }
        }
    };

    // A peer half-close and an idle expiry are both normal closes and both
    // flush the buffered reply and send `close_notify`. A failed stage drops
    // the stream without writing to it: its state is unknown.
    if let Ok(close) = &outcome {
        match shutdown_writer(&mut writer, shutdown_timeout(config.io_timeout)).await {
            Ok(()) => {}
            // The idle close is already decided; a peer that is gone must not
            // turn it into a failure.
            Err(error) if *close == UdpClose::Idle => {
                tracing::debug!(%error, "legacy UDP idle close could not shut the stream down");
            }
            Err(error) => return Err(error),
        }
    }
    outcome
}

/// Address family of a UDP socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    V4,
    V6,
}

impl Family {
    fn of(address: SocketAddr) -> Self {
        if address.is_ipv4() {
            Self::V4
        } else {
            Self::V6
        }
    }

    fn bind_address(self) -> SocketAddr {
        match self {
            Self::V4 => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            Self::V6 => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
        }
    }
}

/// Resolves the fixed destination and rejects unusable values.
async fn resolve_fixed(
    destination: &NetLocation,
    io_timeout: Duration,
) -> Result<SocketAddr, UdpError> {
    if destination.port == 0 {
        return Err(UdpError::InvalidDestination {
            reason: "port must be non-zero",
        });
    }

    match &destination.address {
        Address::Ipv4(address) => Ok(SocketAddr::from((*address, destination.port))),
        Address::Ipv6(address) => Ok(SocketAddr::from((*address, destination.port))),
        Address::Domain(domain) => {
            // The shared lookup keeps its admission permit until the blocking
            // resolver job finishes, even when this deadline elapses first.
            let addresses = crate::dns::lookup_host_until(
                domain.as_str(),
                destination.port,
                Instant::now() + io_timeout,
            )
            .await
            .map_err(|error| match error.kind() {
                io::ErrorKind::TimedOut => UdpError::Timeout {
                    stage: "destination resolution",
                },
                _ => UdpError::io("destination resolution", error),
            })?;

            let mut fallback = None;
            for address in addresses {
                if address.is_ipv4() {
                    return Ok(address);
                }
                fallback.get_or_insert(address);
            }
            fallback.ok_or(UdpError::InvalidDestination {
                reason: "domain has no address",
            })
        }
    }
}

/// Binds a family socket, returning `None` when that family is unavailable.
async fn bind_optional(family: Family, io_timeout: Duration) -> Option<UdpSocket> {
    match timeout(io_timeout, UdpSocket::bind(family.bind_address())).await {
        Ok(Ok(socket)) => {
            apply_udp_socket_buffers(&socket, UDP_SOCKET_BUFFER_LEN);
            Some(socket)
        }
        Ok(Err(error)) => {
            tracing::debug!(
                family = ?family,
                %error,
                "packetaddr socket bind failed; that family is unavailable"
            );
            None
        }
        Err(_) => {
            tracing::debug!(
                family = ?family,
                "packetaddr socket bind timed out; that family is unavailable"
            );
            None
        }
    }
}

/// Waits for a datagram on an optional socket.
///
/// `future::pending` keeps the branch alive when the family has no socket.
async fn recv_optional(
    socket: Option<&UdpSocket>,
    buffer: &mut [u8],
) -> io::Result<(usize, SocketAddr)> {
    match socket {
        Some(socket) => socket.recv_from(buffer).await,
        None => future::pending::<io::Result<(usize, SocketAddr)>>().await,
    }
}

/// Writes the first fixed-destination reply plus every already-queued reply
/// from the same socket with one stream write.
///
/// `first` is the length `recv_from` already reported. A transient
/// `try_recv_from` failure ends the batch instead of failing the session, so
/// the replies that were already collected are still written. Returns whether
/// at least one valid reply was admitted and written: zero-length, oversize,
/// and encoding-dropped datagrams never count as activity.
async fn write_fixed_replies<W>(
    writer: &mut W,
    socket: &UdpSocket,
    incoming: &mut [u8],
    first: usize,
    payload_limit: usize,
    config: &LegacyUdpConfig,
    reply: &mut Vec<u8>,
) -> Result<bool, UdpError>
where
    W: AsyncWrite + Unpin,
{
    reply.clear();
    let mut length = first;
    for index in 0..MAX_FRAMES_PER_BATCH {
        if length == 0 || length > payload_limit {
            tracing::trace!(
                length,
                limit = payload_limit,
                "legacy UDP reply dropped by the datagram limit"
            );
        } else {
            append_fixed_reply(&incoming[..length], reply);
        }
        if index + 1 >= MAX_FRAMES_PER_BATCH || reply.len() >= MAX_REPLY_BATCH_BYTES {
            break;
        }
        match socket.try_recv_from(incoming) {
            Ok((next, _source)) => length = next,
            Err(error) if is_transient_recv_error(&error) => break,
            Err(error) => {
                tracing::trace!(%error, "legacy UDP reply drain stopped");
                break;
            }
        }
    }
    if reply.is_empty() {
        return Ok(false);
    }
    write_batch(writer, reply, write_timeout(config.io_timeout)).await?;
    Ok(true)
}

/// Writes a coalesced reply batch and flushes it once.
async fn write_batch<W>(writer: &mut W, reply: &[u8], io_timeout: Duration) -> Result<(), UdpError>
where
    W: AsyncWrite + Unpin,
{
    match timeout(io_timeout, async {
        writer.write_all(reply).await?;
        writer.flush().await
    })
    .await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(UdpError::io("stream write", error)),
        Err(_) => Err(UdpError::Timeout {
            stage: "stream write",
        }),
    }
}

/// Encodes exactly one `length | payload` frame.
///
/// This is the reference encoding the coalesced batch must reproduce; it is
/// test-only because the relay always appends into one reusable buffer.
#[cfg(any(test, feature = "fuzz"))]
fn encode_fixed_reply(payload: &[u8], out: &mut Vec<u8>) -> bool {
    out.clear();
    append_fixed_reply(payload, out)
}

/// Appends `length | payload` to `out` without clearing it.
///
/// The appended bytes are exactly the bytes the single-frame encoder produces
/// on its own, so a coalesced batch decodes as the same sequence of frames.
fn append_fixed_reply(payload: &[u8], out: &mut Vec<u8>) -> bool {
    let Ok(length) = u16::try_from(payload.len()) else {
        return false;
    };
    if LENGTH_PREFIX_LEN + payload.len() > MAX_DATAGRAM_SIZE {
        return false;
    }
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(payload);
    true
}

/// Forwards one received packetaddr datagram plus every already-queued datagram
/// from the same socket to the stream with one write.
///
/// Returns whether the batch counted as session activity. A transient receive
/// error backs off and a datagram the stream cannot frame is dropped: one bad
/// inner destination must not end the session.
async fn relay_packetaddr_replies<W>(
    writer: &mut W,
    received: io::Result<(usize, SocketAddr)>,
    socket: Option<&UdpSocket>,
    incoming: &mut [u8],
    config: &LegacyUdpConfig,
    reply: &mut Vec<u8>,
) -> Result<bool, UdpError>
where
    W: AsyncWrite + Unpin,
{
    let (mut length, mut source) = match received {
        Ok(value) => value,
        Err(error) if is_transient_recv_error(&error) => {
            backoff_after_transient_recv(&error).await;
            return Ok(false);
        }
        Err(error) => return Err(UdpError::io("UDP receive", error)),
    };

    reply.clear();
    for index in 0..MAX_FRAMES_PER_BATCH {
        let reply_limit = packetaddr_reply_limit(config.max_datagram_size, source);
        if length == 0 || length > reply_limit {
            tracing::trace!(
                length,
                limit = reply_limit,
                "packetaddr reply dropped by the datagram limit"
            );
        } else if !append_packetaddr_reply(source, &incoming[..length], reply) {
            // The payload passed the per-socket limit but cannot fit after the
            // packetaddr source header. This is a dropped reply, not activity.
            tracing::trace!(length, "packetaddr reply dropped by the frame limit");
        }
        if index + 1 >= MAX_FRAMES_PER_BATCH || reply.len() >= MAX_REPLY_BATCH_BYTES {
            break;
        }
        let Some(socket) = socket else {
            break;
        };
        match socket.try_recv_from(incoming) {
            Ok((next_length, next_source)) => {
                length = next_length;
                source = next_source;
            }
            Err(error) if is_transient_recv_error(&error) => break,
            Err(error) => {
                tracing::trace!(%error, "packetaddr reply drain stopped");
                break;
            }
        }
    }

    if reply.is_empty() {
        return Ok(false);
    }
    write_batch(writer, reply, write_timeout(config.io_timeout)).await?;
    Ok(true)
}

/// Encodes exactly one `length | inner address | payload` frame.
///
/// This is the reference encoding the coalesced batch must reproduce; it is
/// test-only because the relay always appends into one reusable buffer.
#[cfg(any(test, feature = "fuzz"))]
fn encode_packetaddr_reply(source: SocketAddr, payload: &[u8], out: &mut Vec<u8>) -> bool {
    out.clear();
    append_packetaddr_reply(source, payload, out)
}

/// Appends `length | inner address | payload` to `out` without clearing it.
fn append_packetaddr_reply(source: SocketAddr, payload: &[u8], out: &mut Vec<u8>) -> bool {
    let source = normalize_address(source);
    let total = LENGTH_PREFIX_LEN
        .saturating_add(packetaddr_header_len(source))
        .saturating_add(payload.len());
    if total > MAX_DATAGRAM_SIZE {
        return false;
    }
    let Ok(length) = u16::try_from(total - LENGTH_PREFIX_LEN) else {
        return false;
    };

    let start = out.len();
    out.resize(start + LENGTH_PREFIX_LEN, 0);
    encode_packetaddr_address(source, out);
    out.extend_from_slice(payload);
    out[start..start + LENGTH_PREFIX_LEN].copy_from_slice(&length.to_be_bytes());
    true
}

/// Parses a packetaddr inner address and returns it with the payload.
fn parse_packetaddr(payload: &[u8]) -> Result<(SocketAddr, &[u8]), UdpError> {
    let (&address_type, rest) = payload
        .split_first()
        .ok_or(malformed_packetaddr("missing address type"))?;

    match address_type {
        PACKETADDR_ATYP_IPV4 => {
            let (address, rest) = rest
                .split_first_chunk::<4>()
                .ok_or(malformed_packetaddr("truncated IPv4 address"))?;
            let (port, rest) = rest
                .split_first_chunk::<2>()
                .ok_or(malformed_packetaddr("missing IPv4 port"))?;
            let port = u16::from_be_bytes(*port);
            if port == 0 {
                return Err(malformed_packetaddr("IPv4 port must be non-zero"));
            }
            Ok((SocketAddr::from((Ipv4Addr::from(*address), port)), rest))
        }
        PACKETADDR_ATYP_IPV6 => {
            let (address, rest) = rest
                .split_first_chunk::<16>()
                .ok_or(malformed_packetaddr("truncated IPv6 address"))?;
            let (port, rest) = rest
                .split_first_chunk::<2>()
                .ok_or(malformed_packetaddr("missing IPv6 port"))?;
            let port = u16::from_be_bytes(*port);
            if port == 0 {
                return Err(malformed_packetaddr("IPv6 port must be non-zero"));
            }
            Ok((SocketAddr::from((Ipv6Addr::from(*address), port)), rest))
        }
        _ => Err(malformed_packetaddr("unsupported address type")),
    }
}

fn malformed_packetaddr(reason: &'static str) -> UdpError {
    UdpError::MalformedPacketAddr { reason }
}

fn packetaddr_header_len(address: SocketAddr) -> usize {
    match address {
        SocketAddr::V4(_) => PACKETADDR_V4_HEADER_LEN,
        SocketAddr::V6(_) => MAX_PACKETADDR_HEADER_LEN,
    }
}

fn encode_packetaddr_address(address: SocketAddr, out: &mut Vec<u8>) {
    match address {
        SocketAddr::V4(address) => {
            out.push(PACKETADDR_ATYP_IPV4);
            out.extend_from_slice(&address.ip().octets());
            out.extend_from_slice(&address.port().to_be_bytes());
        }
        SocketAddr::V6(address) => {
            out.push(PACKETADDR_ATYP_IPV6);
            out.extend_from_slice(&address.ip().octets());
            out.extend_from_slice(&address.port().to_be_bytes());
        }
    }
}

/// Converts a v4-mapped IPv6 source to IPv4.
fn normalize_address(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(address) => match address.ip().to_ipv4_mapped() {
            Some(ip) => SocketAddr::V4(SocketAddrV4::new(ip, address.port())),
            None => SocketAddr::V6(address),
        },
        address => address,
    }
}

/// Returns the largest payload the stream codec accepts for this config.
fn framed_payload_limit(configured: usize) -> usize {
    configured.min(MAX_FRAMED_DATAGRAM_SIZE)
}

/// Largest reply payload that the actual source family can encode.
///
/// This matches [`encode_packetaddr_reply`], which stamps the normalized
/// source header before framing the payload.
fn packetaddr_reply_limit(configured: usize, source: SocketAddr) -> usize {
    framed_payload_limit(configured)
        .saturating_sub(packetaddr_header_len(normalize_address(source)))
}

fn send_timeout(io_timeout: Duration) -> Duration {
    io_timeout.min(MAX_SEND_TIMEOUT)
}

/// Whether a send batch has used its time budget (one send wait).
///
/// A batch of already-buffered frames must return to the outer select after
/// at most one send wait, so a congested destination cannot stall reply and
/// idle polling for a whole batch of timed-out sends. Callers apply this only
/// after the first frame (`batch > 0`): with a sub-microsecond `io_timeout`
/// the elapsed check fires before frame one, and breaking there would loop
/// break-then-resume without ever consuming a frame.
fn batch_budget_exceeded(started: Instant, io_timeout: Duration) -> bool {
    started.elapsed() >= send_timeout(io_timeout)
}

fn write_timeout(io_timeout: Duration) -> Duration {
    io_timeout.min(MAX_WRITE_TIMEOUT)
}

fn shutdown_timeout(io_timeout: Duration) -> Duration {
    io_timeout.min(MAX_SHUTDOWN_TIMEOUT)
}

fn next_deadline(timeout: Duration) -> Instant {
    Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(Instant::now)
}

async fn shutdown_writer<W>(writer: &mut W, io_timeout: Duration) -> Result<(), UdpError>
where
    W: AsyncWrite + Unpin,
{
    match timeout(io_timeout, writer.shutdown()).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) if is_peer_closed(&error) => Ok(()),
        Ok(Err(error)) => Err(UdpError::io("stream shutdown", error)),
        Err(_) => Err(UdpError::Timeout {
            stage: "stream shutdown",
        }),
    }
}

fn is_peer_closed(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
    )
}

/// Exercises chunked frame reassembly (compaction + carry-over across reads),
/// packetaddr parsing, and bounded reply-encoding round trips across IPv4,
/// IPv6, and IPv4-mapped IPv6 source addresses.
#[cfg(any(feature = "fuzz", test))]
fn fuzz_legacy_model(data: &[u8]) {
    // 1. Single-push decode + raw packetaddr parse.
    let mut decoder = FrameDecoder::new(MAX_FRAMED_DATAGRAM_SIZE);
    if decoder.push(data).is_ok() {
        while let Ok(Some(frame)) = decoder.next_frame() {
            decoder.consume(frame.end);
        }
    }
    let _ = parse_packetaddr(data);

    // 2. Bounded multi-chunk pushes into one decoder to exercise compaction
    //    and carry-over state across successive reads.
    const MAX_CHUNKS: usize = 32;
    let mut chunked = FrameDecoder::new(MAX_FRAMED_DATAGRAM_SIZE);
    let mut rest = data;
    for _ in 0..MAX_CHUNKS {
        let Some((&len_hint, tail)) = rest.split_first() else {
            break;
        };
        let take = usize::from(len_hint).min(tail.len());
        let (piece, next) = tail.split_at(take);
        rest = next;
        if chunked.push(piece).is_err() {
            break;
        }
        while let Ok(Some(frame)) = chunked.next_frame() {
            chunked.consume(frame.end);
        }
    }
    if !rest.is_empty() && chunked.push(rest).is_ok() {
        while let Ok(Some(frame)) = chunked.next_frame() {
            chunked.consume(frame.end);
        }
    }

    // 3. Round-trip fixed and packetaddr reply encoding across IPv4, IPv6, and
    //    v4-mapped IPv6 sources, asserting normalized source preservation.
    let payload = &data[..data.len().min(MAX_FRAMED_DATAGRAM_SIZE)];
    let mut out = Vec::new();
    if !payload.is_empty() && encode_fixed_reply(payload, &mut out) {
        let mut check = FrameDecoder::new(MAX_FRAMED_DATAGRAM_SIZE);
        if check.push(&out).is_ok()
            && let Ok(Some(frame)) = check.next_frame()
        {
            assert_eq!(&check.buffer[frame], payload);
        }
    }

    let port = data
        .get(..2)
        .map(|b| u16::from_be_bytes([b[0], b[1]]).max(1))
        .unwrap_or(53);
    let v4_octets = [
        data.first().copied().unwrap_or(192),
        data.get(1).copied().unwrap_or(0),
        data.get(2).copied().unwrap_or(2),
        data.get(3).copied().unwrap_or(1),
    ];
    let mut v6_octets = [0u8; 16];
    for (idx, slot) in v6_octets.iter_mut().enumerate() {
        *slot = data.get(idx).copied().unwrap_or(idx as u8);
    }
    // Ensure v6_octets is not v4-mapped for the pure IPv6 case.
    v6_octets[0] = 0x20;
    v6_octets[1] = 0x01;
    let sources = [
        SocketAddr::from((Ipv4Addr::from(v4_octets), port)),
        SocketAddr::from((Ipv6Addr::from(v6_octets), port)),
        SocketAddr::from((Ipv4Addr::from(v4_octets).to_ipv6_mapped(), port)),
    ];
    for source in sources {
        let limit = packetaddr_reply_limit(MAX_FRAMED_DATAGRAM_SIZE, source);
        let bounded = &payload[..payload.len().min(limit)];
        if encode_packetaddr_reply(source, bounded, &mut out) {
            let mut check = FrameDecoder::new(MAX_FRAMED_DATAGRAM_SIZE);
            if check.push(&out).is_ok()
                && let Ok(Some(frame)) = check.next_frame()
                && let Ok((decoded_source, decoded_payload)) =
                    parse_packetaddr(&check.buffer[frame])
            {
                assert_eq!(decoded_source, normalize_address(source));
                assert_eq!(decoded_payload, bounded);
            }
        }
    }
}

/// Test-only entry point for the legacy UDP parser fuzz target.
///
/// This is compiled only with the `fuzz` feature and is not part of the
/// production API. It exercises multi-read frame reassembly, packetaddr
/// parsing, and IPv4/IPv6 reply round-tripping without opening a socket.
#[cfg(feature = "fuzz")]
#[doc(hidden)]
pub fn fuzz_legacy_parser(data: &[u8]) {
    fuzz_legacy_model(data);
}

/// Bounded packetaddr destination table.
struct DestinationTable {
    entries: HashSet<SocketAddr>,
    max: usize,
}

impl DestinationTable {
    fn new(max: usize) -> Self {
        Self {
            entries: HashSet::new(),
            max,
        }
    }

    fn can_send(&self, destination: SocketAddr) -> bool {
        self.entries.len() < self.max || self.entries.contains(&destination)
    }
}

/// Bounded reassembly of `length(2 BE) | payload` frames.
struct FrameDecoder {
    buffer: Vec<u8>,
    offset: usize,
    max_payload: usize,
}

impl FrameDecoder {
    fn new(max_payload: usize) -> Self {
        Self {
            buffer: Vec::with_capacity(LENGTH_PREFIX_LEN + max_payload),
            offset: 0,
            max_payload,
        }
    }

    fn buffered(&self) -> usize {
        self.buffer.len().saturating_sub(self.offset)
    }

    /// Appends stream bytes while keeping the reassembly bound.
    ///
    /// Compaction happens once per read batch, not once per parsed frame. A
    /// batch of thousands of tiny frames therefore costs one tail move, not
    /// one memmove per frame.
    fn push(&mut self, bytes: &[u8]) -> Result<(), UdpError> {
        let bound = READ_CHUNK_LEN
            .saturating_add(LENGTH_PREFIX_LEN)
            .saturating_add(self.max_payload);
        let buffered = self.buffered().saturating_add(bytes.len());
        if buffered > bound {
            return Err(UdpError::BufferOverflow { buffered });
        }
        if self.offset > 0 {
            self.buffer.drain(..self.offset);
            self.offset = 0;
        }
        self.buffer.extend_from_slice(bytes);
        Ok(())
    }

    /// Returns the range of the next complete payload.
    ///
    /// Zero-length datagrams are dropped like stock Xray writers do. A
    /// declared length above the configured limit is rejected instead of
    /// being buffered.
    fn next_frame(&mut self) -> Result<Option<Range<usize>>, UdpError> {
        loop {
            let start = self.offset;
            let Some(header) = self
                .buffer
                .get(start..start.saturating_add(LENGTH_PREFIX_LEN))
            else {
                return Ok(None);
            };
            let length = usize::from(u16::from_be_bytes([header[0], header[1]]));
            if length == 0 {
                self.offset = start.saturating_add(LENGTH_PREFIX_LEN);
                continue;
            }
            if length > self.max_payload {
                return Err(UdpError::DatagramTooLarge {
                    length,
                    max: self.max_payload,
                });
            }
            let Some(end) = start
                .checked_add(LENGTH_PREFIX_LEN)
                .and_then(|start| start.checked_add(length))
            else {
                return Err(UdpError::DatagramTooLarge {
                    length,
                    max: self.max_payload,
                });
            };
            if self.buffer.len() < end {
                return Ok(None);
            }
            return Ok(Some((start + LENGTH_PREFIX_LEN)..end));
        }
    }

    /// Returns true when a complete non-empty frame is available.
    fn has_complete_frame(&mut self) -> Result<bool, UdpError> {
        self.next_frame().map(|frame| frame.is_some())
    }

    /// Advances the cursor without moving the unread tail.
    fn consume(&mut self, end: usize) {
        if end >= self.buffer.len() {
            self.buffer.clear();
            self.offset = 0;
        } else {
            self.offset = end;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        FrameDecoder, LegacyUdpConfig, LegacyUdpConfigError, MAX_DATAGRAM_SIZE,
        MAX_FRAMED_DATAGRAM_SIZE, MAX_PACKETADDR_HEADER_LEN, PACKETADDR_MAGIC_DOMAIN, UdpClose,
        UdpError, handle_packetaddr_bound, handle_udp_stream, parse_packetaddr,
    };
    use crate::address::{Address, NetLocation};
    use crate::tls::stream::TlsStream;
    use crate::tls::test_support::{PendingWriter, test_client_config, test_server_config};
    use proptest::prelude::*;
    use std::io::{self, ErrorKind};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::{Context, Poll};
    use std::time::Duration;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};
    use tokio::task::JoinHandle;
    use tokio::time::timeout;
    use tokio_rustls::TlsConnector;

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);

    #[test]
    fn transient_udp_send_errors_drop_only_the_datagram() {
        for kind in [
            std::io::ErrorKind::WouldBlock,
            std::io::ErrorKind::TimedOut,
            std::io::ErrorKind::Interrupted,
        ] {
            assert!(super::is_transient_send_error(&std::io::Error::from(kind)));
        }
        for kind in [
            std::io::ErrorKind::ConnectionRefused,
            std::io::ErrorKind::NetworkUnreachable,
            std::io::ErrorKind::PermissionDenied,
        ] {
            assert!(!super::is_transient_send_error(&std::io::Error::from(kind)));
        }
    }

    #[test]
    fn transient_udp_recv_errors_are_classified() {
        for kind in [
            ErrorKind::WouldBlock,
            ErrorKind::TimedOut,
            ErrorKind::Interrupted,
        ] {
            assert!(super::is_transient_recv_error(&io::Error::from(kind)));
        }
        for kind in [
            ErrorKind::ConnectionReset,
            ErrorKind::BrokenPipe,
            ErrorKind::InvalidData,
            ErrorKind::PermissionDenied,
        ] {
            assert!(!super::is_transient_recv_error(&io::Error::from(kind)));
        }
    }

    /// Records stream write calls so a coalesced batch can be proven to use a
    /// single write.
    struct CountingWriter {
        inner: Vec<u8>,
        writes: usize,
    }

    impl CountingWriter {
        fn new() -> Self {
            Self {
                inner: Vec::new(),
                writes: 0,
            }
        }
    }

    impl AsyncWrite for CountingWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes += 1;
            self.inner.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Queues `payloads` on `socket` from one peer and returns the first length
    /// as `recv_from` reports it.
    ///
    /// Loopback UDP copies every datagram into the receive queue before
    /// `send_to` returns, so the remaining datagrams are queued when the first
    /// `recv_from` completes and the drain batch is deterministic.
    async fn queue_datagrams(
        socket: &UdpSocket,
        payloads: &[&[u8]],
        incoming: &mut [u8],
    ) -> (usize, SocketAddr) {
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("peer bind");
        let target = socket.local_addr().expect("relay address");
        for payload in payloads {
            peer.send_to(payload, target).await.expect("peer send");
        }
        timeout(TEST_TIMEOUT, socket.recv_from(incoming))
            .await
            .expect("timed out receiving the first datagram")
            .expect("first datagram")
    }

    #[tokio::test]
    async fn a_queued_reply_burst_is_written_as_one_batch() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("relay bind");
        let payloads: [&[u8]; 3] = [b"ping", b"pong", b"a longer third reply"];
        let mut incoming = vec![0u8; MAX_DATAGRAM_SIZE];
        let (first, _source) = queue_datagrams(&socket, &payloads, &mut incoming).await;

        let mut writer = CountingWriter::new();
        let mut reply = Vec::new();
        let wrote = super::write_fixed_replies(
            &mut writer,
            &socket,
            &mut incoming,
            first,
            MAX_FRAMED_DATAGRAM_SIZE,
            &test_config(MAX_DATAGRAM_SIZE),
            &mut reply,
        )
        .await
        .expect("the batch write must succeed");
        assert!(wrote, "an admitted reply batch counts as activity");

        let mut expected = Vec::new();
        for payload in payloads {
            let mut frame = Vec::new();
            assert!(super::encode_fixed_reply(payload, &mut frame));
            expected.extend_from_slice(&frame);
        }
        assert_eq!(
            writer.inner, expected,
            "coalesced bytes must equal the single-frame encoding"
        );
        assert_eq!(writer.writes, 1, "a queued burst must use one poll_write");
    }

    #[tokio::test]
    async fn a_queued_packetaddr_reply_burst_is_written_as_one_batch() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("relay bind");
        let payloads: [&[u8]; 3] = [b"a", b"bb", b"ccc"];
        let mut incoming = vec![0u8; MAX_DATAGRAM_SIZE];
        let (first, source) = queue_datagrams(&socket, &payloads, &mut incoming).await;

        let mut writer = CountingWriter::new();
        let mut reply = Vec::new();
        let wrote = super::relay_packetaddr_replies(
            &mut writer,
            Ok((first, source)),
            Some(&socket),
            &mut incoming,
            &test_config(MAX_DATAGRAM_SIZE),
            &mut reply,
        )
        .await
        .expect("the batch write must succeed");
        assert!(wrote, "an admitted reply batch counts as activity");

        let mut expected = Vec::new();
        for payload in payloads {
            let mut frame = Vec::new();
            assert!(super::encode_packetaddr_reply(source, payload, &mut frame));
            expected.extend_from_slice(&frame);
        }
        assert_eq!(
            writer.inner, expected,
            "coalesced bytes must equal the single-frame encoding"
        );
        assert_eq!(writer.writes, 1, "a queued burst must use one poll_write");
    }

    #[tokio::test]
    async fn a_burst_past_the_batch_cap_loses_no_fixed_reply() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("relay bind");
        let count = super::MAX_FRAMES_PER_BATCH + 2;
        let owned: Vec<Vec<u8>> = (0..count)
            .map(|index| format!("pkt-{index:02}").into_bytes())
            .collect();
        let payloads: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
        let mut incoming = vec![0u8; MAX_DATAGRAM_SIZE];
        let (first, _source) = queue_datagrams(&socket, &payloads, &mut incoming).await;

        let config = test_config(MAX_DATAGRAM_SIZE);
        let mut writer = CountingWriter::new();
        let mut reply = Vec::new();
        assert!(
            super::write_fixed_replies(
                &mut writer,
                &socket,
                &mut incoming,
                first,
                MAX_FRAMED_DATAGRAM_SIZE,
                &config,
                &mut reply,
            )
            .await
            .expect("first batch must succeed")
        );
        let (next, _source) = timeout(Duration::from_secs(1), socket.recv_from(&mut incoming))
            .await
            .expect("remaining datagrams must stay queued on the socket")
            .expect("second recv_from");
        assert!(
            super::write_fixed_replies(
                &mut writer,
                &socket,
                &mut incoming,
                next,
                MAX_FRAMED_DATAGRAM_SIZE,
                &config,
                &mut reply,
            )
            .await
            .expect("second batch must succeed")
        );

        let mut expected = Vec::new();
        for payload in payloads {
            let mut frame = Vec::new();
            assert!(super::encode_fixed_reply(payload, &mut frame));
            expected.extend_from_slice(&frame);
        }
        assert_eq!(
            writer.inner, expected,
            "datagrams past MAX_FRAMES_PER_BATCH must not be dropped"
        );
        assert_eq!(writer.writes, 2, "34 queued frames must take two batches");
    }

    #[tokio::test]
    async fn a_burst_past_the_batch_cap_loses_no_packetaddr_reply() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("relay bind");
        let count = super::MAX_FRAMES_PER_BATCH + 2;
        let owned: Vec<Vec<u8>> = (0..count)
            .map(|index| format!("pa-{index:02}").into_bytes())
            .collect();
        let payloads: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
        let mut incoming = vec![0u8; MAX_DATAGRAM_SIZE];
        let (first, source) = queue_datagrams(&socket, &payloads, &mut incoming).await;

        let config = test_config(MAX_DATAGRAM_SIZE);
        let mut writer = CountingWriter::new();
        let mut reply = Vec::new();
        assert!(
            super::relay_packetaddr_replies(
                &mut writer,
                Ok((first, source)),
                Some(&socket),
                &mut incoming,
                &config,
                &mut reply,
            )
            .await
            .expect("first batch must succeed")
        );
        let next = timeout(Duration::from_secs(1), socket.recv_from(&mut incoming))
            .await
            .expect("remaining datagrams must stay queued on the socket");
        assert!(
            super::relay_packetaddr_replies(
                &mut writer,
                next,
                Some(&socket),
                &mut incoming,
                &config,
                &mut reply,
            )
            .await
            .expect("second batch must succeed")
        );

        let mut expected = Vec::new();
        for payload in payloads {
            let mut frame = Vec::new();
            assert!(super::encode_packetaddr_reply(source, payload, &mut frame));
            expected.extend_from_slice(&frame);
        }
        assert_eq!(
            writer.inner, expected,
            "packetaddr datagrams past MAX_FRAMES_PER_BATCH must not be dropped"
        );
        assert_eq!(writer.writes, 2, "34 queued frames must take two batches");
    }

    #[test]
    fn send_batch_budget_is_one_send_wait() {
        // Loopback UDP sends never surface `WouldBlock`, so a filled-buffer
        // timing test cannot reproduce the stall here. The budget predicate
        // both loops share is therefore pinned directly: one send wait.
        let io_timeout = Duration::from_millis(10);
        assert!(!super::batch_budget_exceeded(
            tokio::time::Instant::now(),
            io_timeout
        ));
        let started = tokio::time::Instant::now() - Duration::from_millis(20);
        assert!(super::batch_budget_exceeded(started, io_timeout));

        // The budget is capped at MAX_SEND_TIMEOUT even for large timeouts.
        let started = tokio::time::Instant::now() - Duration::from_millis(50);
        assert!(!super::batch_budget_exceeded(
            started,
            Duration::from_secs(30)
        ));
        let started = tokio::time::Instant::now() - Duration::from_millis(150);
        assert!(super::batch_budget_exceeded(
            started,
            Duration::from_secs(30)
        ));
    }

    #[tokio::test]
    async fn tiny_io_timeout_still_sends_queued_fixed_frames() {
        // Regression (loop level): with a 1 ns io_timeout the budget check
        // fired before frame one of every batch, so the handler looped
        // break -> resume -> break without consuming a frame and spun until
        // idle expiry. Each batch must admit at least one frame.
        let echo = spawn_ipv4_echo().await;
        let mut config = test_config(MAX_DATAGRAM_SIZE);
        config.io_timeout = Duration::from_nanos(1);
        assert!(config.validate().is_ok(), "1 ns is a valid io_timeout");
        let (mut client, task) = start(net_location(echo.address), config);

        let payloads: [&[u8]; 3] = [b"one", b"two", b"three"];
        let mut coalesced = Vec::new();
        for payload in payloads {
            let length = u16::try_from(payload.len()).expect("test payload fits");
            coalesced.extend_from_slice(&length.to_be_bytes());
            coalesced.extend_from_slice(payload);
        }
        timeout(TEST_TIMEOUT, client.write_all(&coalesced))
            .await
            .expect("queued frames must be writable")
            .expect("stream write failed");
        for payload in payloads {
            assert_eq!(read_frame(&mut client).await, payload);
        }
        finish_clean(client, task).await;
    }

    #[tokio::test]
    async fn tiny_io_timeout_still_sends_queued_packetaddr_frames() {
        let echo = spawn_ipv4_echo().await;
        let mut config = test_config(MAX_DATAGRAM_SIZE);
        config.io_timeout = Duration::from_nanos(1);
        assert!(config.validate().is_ok(), "1 ns is a valid io_timeout");
        let (mut client, task) = start(packetaddr_destination(), config);

        let payloads: [&[u8]; 3] = [b"one", b"two", b"three"];
        let mut coalesced = Vec::new();
        for payload in payloads {
            let frame = packetaddr_datagram(echo.address, payload);
            let length = u16::try_from(frame.len()).expect("test payload fits");
            coalesced.extend_from_slice(&length.to_be_bytes());
            coalesced.extend_from_slice(&frame);
        }
        timeout(TEST_TIMEOUT, client.write_all(&coalesced))
            .await
            .expect("queued frames must be writable")
            .expect("stream write failed");
        for payload in payloads {
            let reply = read_frame(&mut client).await;
            let (source, echoed) = parse_packetaddr_reply(&reply);
            assert_eq!(source, echo.address);
            assert_eq!(echoed, payload);
        }
        finish_clean(client, task).await;
    }

    #[tokio::test]
    async fn write_batch_times_out_on_a_slow_reader() {
        let mut writer = PendingWriter;
        let result = super::write_batch(&mut writer, b"reply", Duration::from_millis(10)).await;
        assert!(
            matches!(
                &result,
                Err(UdpError::Timeout {
                    stage: "stream write"
                })
            ),
            "a stalled writer must hit the stream-write timeout: {result:?}"
        );
    }

    struct InjectedReadError<S> {
        inner: S,
        remaining: usize,
        kind: ErrorKind,
    }

    impl<S> InjectedReadError<S> {
        fn new(inner: S, kind: ErrorKind) -> Self {
            Self {
                inner,
                remaining: 1,
                kind,
            }
        }
    }

    impl<S: AsyncRead + Unpin> AsyncRead for InjectedReadError<S> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if this.remaining > 0 {
                this.remaining -= 1;
                return Poll::Ready(Err(io::Error::from(this.kind)));
            }
            Pin::new(&mut this.inner).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for InjectedReadError<S> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    struct ShutdownRecorder<S> {
        inner: S,
        shutdowns: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl<S> ShutdownRecorder<S> {
        fn new(inner: S, shutdowns: Arc<std::sync::atomic::AtomicUsize>) -> Self {
            Self { inner, shutdowns }
        }
    }

    impl<S: AsyncRead + Unpin> AsyncRead for ShutdownRecorder<S> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for ShutdownRecorder<S> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            this.shutdowns
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Pin::new(&mut this.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn fixed_udp_rejects_a_zero_port() {
        // Only the packetaddr sentinel may carry port zero.
        let (client, task) = start(
            NetLocation {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: 0,
            },
            test_config(MAX_DATAGRAM_SIZE),
        );
        let error = finish_with_error(client, task).await;
        assert!(
            matches!(
                error,
                UdpError::InvalidDestination {
                    reason: "port must be non-zero"
                }
            ),
            "unexpected error: {error:?}"
        );
    }

    #[tokio::test]
    async fn idle_close_shuts_the_stream_down_once() {
        // The idle exit runs the same bounded shutdown as a peer close, so the
        // TLS layer below can send close_notify.
        let echo = spawn_ipv4_echo().await;
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let shutdowns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server = ShutdownRecorder::new(server, Arc::clone(&shutdowns));
        let mut config = test_config(MAX_DATAGRAM_SIZE);
        config.idle_timeout = Duration::from_millis(100);
        let task = tokio::spawn(async move {
            handle_udp_stream(server, net_location(echo.address), &config).await
        });

        write_frame(&mut client, b"start").await;
        let result = timeout(TEST_TIMEOUT, task)
            .await
            .expect("legacy idle timeout did not fire")
            .expect("legacy handler panicked");
        assert!(matches!(result, Ok(UdpClose::Idle)), "{result:?}");
        assert_eq!(
            shutdowns.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "an idle close must shut the stream down"
        );
        drop(client);
    }

    #[tokio::test]
    async fn a_partial_datagram_at_idle_is_not_a_normal_close() {
        // A peer that stalls inside a length-prefixed datagram did not close
        // cleanly. The idle clock must not turn that into a normal Idle close,
        // which would also send close_notify.
        let echo = spawn_ipv4_echo().await;
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let mut config = test_config(MAX_DATAGRAM_SIZE);
        config.idle_timeout = Duration::from_millis(100);
        let task = tokio::spawn(async move {
            handle_udp_stream(server, net_location(echo.address), &config).await
        });

        // The length prefix announces 8 bytes; only 3 arrive before the stall.
        client
            .write_all(&8u16.to_be_bytes())
            .await
            .expect("length prefix");
        client.write_all(b"abc").await.expect("partial payload");

        let result = timeout(TEST_TIMEOUT, task)
            .await
            .expect("legacy idle timeout did not fire")
            .expect("legacy handler panicked");
        match result {
            Err(UdpError::Truncated { buffered }) => assert!(buffered > 0),
            other => panic!("mid-datagram idle must be an error, got {other:?}"),
        }
    }

    /// Drives the idle close through a real TLS writer and reads the client
    /// side with rustls, so a clean EOF proves that a `close_notify` record
    /// reached the wire and not only that `shutdown` was called.
    async fn assert_idle_close_sends_close_notify(destination: NetLocation) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        let mut config = test_config(MAX_DATAGRAM_SIZE);
        config.idle_timeout = Duration::from_millis(100);
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept");
            let connection =
                rustls::ServerConnection::new(test_server_config()).expect("server connection");
            let stream = TlsStream::accept(socket, connection, Vec::new())
                .await
                .expect("server handshake");
            handle_udp_stream(stream, destination, &config).await
        });

        let socket = TcpStream::connect(address).await.expect("client connect");
        let connector = TlsConnector::from(test_client_config());
        let name = rustls::pki_types::ServerName::try_from("localhost").expect("server name");
        let mut client = connector
            .connect(name, socket)
            .await
            .expect("client handshake");
        let mut end = [0u8; 1];
        let count = timeout(TEST_TIMEOUT, client.read(&mut end))
            .await
            .expect("the idle close must not hang")
            .expect("an idle close must send close_notify before the TCP close");
        assert_eq!(count, 0, "close_notify is a clean EOF");

        let result = timeout(TEST_TIMEOUT, server)
            .await
            .expect("legacy idle timeout did not fire")
            .expect("legacy handler panicked");
        assert!(matches!(result, Ok(UdpClose::Idle)), "{result:?}");
    }

    #[tokio::test]
    async fn an_idle_close_sends_close_notify_on_the_wire() {
        let fixed = net_location(SocketAddr::from((Ipv4Addr::LOCALHOST, 9)));
        assert_idle_close_sends_close_notify(fixed).await;
        assert_idle_close_sends_close_notify(packetaddr_destination()).await;
    }

    #[tokio::test]
    async fn transient_stream_read_errors_do_not_close_fixed_session() {
        let echo = spawn_ipv4_echo().await;
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server = InjectedReadError::new(server, ErrorKind::Interrupted);
        let task = tokio::spawn(async move {
            handle_udp_stream(
                server,
                net_location(echo.address),
                &test_config(MAX_DATAGRAM_SIZE),
            )
            .await
        });

        let mut client = client;
        write_frame(&mut client, b"ping").await;
        assert_eq!(read_frame(&mut client).await, b"ping");
        finish_clean(client, task).await;
    }

    #[tokio::test]
    async fn transient_stream_read_errors_do_not_close_packetaddr_session() {
        let echo = spawn_ipv4_echo().await;
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server = InjectedReadError::new(server, ErrorKind::WouldBlock);
        let task = tokio::spawn(async move {
            handle_udp_stream(
                server,
                packetaddr_destination(),
                &test_config(MAX_DATAGRAM_SIZE),
            )
            .await
        });

        let mut client = client;
        write_frame(&mut client, &packetaddr_datagram(echo.address, b"ping")).await;
        let reply = read_frame(&mut client).await;
        let (source, payload) = parse_packetaddr_reply(&reply);
        assert_eq!(source, echo.address);
        assert_eq!(payload, b"ping");
        finish_clean(client, task).await;
    }

    #[tokio::test]
    async fn fatal_stream_read_error_closes_fixed_session() {
        let echo = spawn_ipv4_echo().await;
        let (client, server) = tokio::io::duplex(64 * 1024);
        let shutdowns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server = ShutdownRecorder::new(server, Arc::clone(&shutdowns));
        let server = InjectedReadError::new(server, ErrorKind::ConnectionReset);
        let task = tokio::spawn(async move {
            handle_udp_stream(
                server,
                net_location(echo.address),
                &test_config(MAX_DATAGRAM_SIZE),
            )
            .await
        });

        let error = finish_with_error(client, task).await;
        assert!(
            matches!(
                error,
                UdpError::Io {
                    stage: "stream read",
                    ref source,
                } if source.kind() == ErrorKind::ConnectionReset
            ),
            "unexpected error: {error:?}"
        );
        assert_eq!(
            shutdowns.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "a failed stage must not be written to"
        );
    }

    #[test]
    fn packetaddr_reply_limits_match_encoded_boundaries() {
        let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
        let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, 9));
        let mapped = SocketAddr::V6(std::net::SocketAddrV6::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 1),
            9,
            0,
            0,
        ));
        let v4_limit = MAX_FRAMED_DATAGRAM_SIZE - super::PACKETADDR_V4_HEADER_LEN;
        let v6_limit = MAX_FRAMED_DATAGRAM_SIZE - MAX_PACKETADDR_HEADER_LEN;
        assert_eq!(
            super::packetaddr_reply_limit(MAX_DATAGRAM_SIZE, v4),
            v4_limit
        );
        assert_eq!(
            super::packetaddr_reply_limit(MAX_DATAGRAM_SIZE, v6),
            v6_limit
        );
        assert_eq!(
            super::packetaddr_reply_limit(MAX_DATAGRAM_SIZE, mapped),
            v4_limit
        );
        assert_eq!(super::packetaddr_reply_limit(32, v4), 25);

        let mut out = Vec::new();
        for (source, limit) in [(v4, v4_limit), (v6, v6_limit)] {
            assert!(super::encode_packetaddr_reply(
                source,
                &vec![0x5a; limit],
                &mut out
            ));
            assert_eq!(out.len(), MAX_DATAGRAM_SIZE);
            assert!(!super::encode_packetaddr_reply(
                source,
                &vec![0x5a; limit + 1],
                &mut out
            ));
        }
    }

    #[test]
    fn cancellation_timeouts_are_bounded() {
        assert_eq!(
            super::send_timeout(Duration::from_secs(30)),
            super::MAX_SEND_TIMEOUT
        );
        assert_eq!(
            super::write_timeout(Duration::from_secs(30)),
            super::MAX_WRITE_TIMEOUT
        );
        assert_eq!(
            super::shutdown_timeout(Duration::from_secs(30)),
            super::MAX_SHUTDOWN_TIMEOUT
        );
        assert_eq!(
            super::send_timeout(Duration::from_millis(10)),
            Duration::from_millis(10)
        );
    }

    fn test_config(max_datagram_size: usize) -> LegacyUdpConfig {
        LegacyUdpConfig {
            max_datagram_size,
            io_timeout: Duration::from_secs(2),
            idle_timeout: Duration::from_secs(5),
            max_packetaddr_destinations: 1024,
        }
    }

    fn start(
        destination: NetLocation,
        config: LegacyUdpConfig,
    ) -> (DuplexStream, JoinHandle<Result<UdpClose, UdpError>>) {
        let (client, server) = tokio::io::duplex(256 * 1024);
        let task =
            tokio::spawn(async move { handle_udp_stream(server, destination, &config).await });
        (client, task)
    }

    fn net_location(address: SocketAddr) -> NetLocation {
        match address {
            SocketAddr::V4(address) => NetLocation {
                address: Address::Ipv4(*address.ip()),
                port: address.port(),
            },
            SocketAddr::V6(address) => NetLocation {
                address: Address::Ipv6(*address.ip()),
                port: address.port(),
            },
        }
    }

    fn packetaddr_destination() -> NetLocation {
        NetLocation {
            address: Address::Domain(PACKETADDR_MAGIC_DOMAIN.to_owned()),
            port: 0,
        }
    }

    struct Echo {
        address: SocketAddr,
        task: JoinHandle<()>,
    }

    impl Drop for Echo {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn try_spawn_echo(bind: SocketAddr) -> Option<Echo> {
        let socket = UdpSocket::bind(bind).await.ok()?;
        let address = socket.local_addr().ok()?;
        let task = tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_DATAGRAM_SIZE];
            while let Ok((length, peer)) = socket.recv_from(&mut buffer).await {
                let _ = socket.send_to(&buffer[..length], peer).await;
            }
        });
        let echo = Echo { address, task };
        let probe_bind = if address.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let probe = UdpSocket::bind(probe_bind).await.ok()?;
        probe.send_to(b"probe", address).await.ok()?;
        let mut reply = [0; 5];
        let (length, peer) = timeout(Duration::from_secs(1), probe.recv_from(&mut reply))
            .await
            .ok()?
            .ok()?;
        if peer != address || &reply[..length] != b"probe" {
            return None;
        }
        Some(echo)
    }

    async fn spawn_ipv4_echo() -> Echo {
        try_spawn_echo(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("IPv4 echo socket must bind")
    }

    async fn write_frame(client: &mut DuplexStream, payload: &[u8]) {
        let length = u16::try_from(payload.len()).expect("test payload fits");
        let mut frame = Vec::with_capacity(2 + payload.len());
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(payload);
        timeout(TEST_TIMEOUT, client.write_all(&frame))
            .await
            .expect("timed out writing a frame")
            .expect("stream write failed");
    }

    async fn write_frame_slowly(client: &mut DuplexStream, payload: &[u8]) {
        let length = u16::try_from(payload.len()).expect("test payload fits");
        let mut frame = Vec::new();
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(payload);
        for byte in frame {
            timeout(TEST_TIMEOUT, client.write_all(std::slice::from_ref(&byte)))
                .await
                .expect("timed out writing a split frame")
                .expect("stream write failed");
            tokio::task::yield_now().await;
        }
    }

    async fn read_frame(client: &mut DuplexStream) -> Vec<u8> {
        let mut header = [0u8; 2];
        timeout(TEST_TIMEOUT, client.read_exact(&mut header))
            .await
            .expect("timed out reading a reply length")
            .expect("reply length read failed");
        let length = usize::from(u16::from_be_bytes(header));
        let mut payload = vec![0u8; length];
        timeout(TEST_TIMEOUT, client.read_exact(&mut payload))
            .await
            .expect("timed out reading a reply payload")
            .expect("reply payload read failed");
        payload
    }

    async fn finish_clean(client: DuplexStream, task: JoinHandle<Result<UdpClose, UdpError>>) {
        drop(client);
        let result = timeout(TEST_TIMEOUT, task)
            .await
            .expect("legacy UDP handler did not finish")
            .expect("legacy UDP handler panicked");
        assert!(result.is_ok(), "legacy UDP handler failed: {result:?}");
    }

    async fn finish_with_error(
        client: DuplexStream,
        task: JoinHandle<Result<UdpClose, UdpError>>,
    ) -> UdpError {
        drop(client);
        let result = timeout(TEST_TIMEOUT, task)
            .await
            .expect("legacy UDP handler did not finish")
            .expect("legacy UDP handler panicked");
        match result {
            Ok(close) => panic!("legacy UDP handler unexpectedly closed: {close:?}"),
            Err(error) => error,
        }
    }

    fn packetaddr_datagram(destination: SocketAddr, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        match destination {
            SocketAddr::V4(destination) => {
                out.push(1);
                out.extend_from_slice(&destination.ip().octets());
                out.extend_from_slice(&destination.port().to_be_bytes());
            }
            SocketAddr::V6(destination) => {
                out.push(2);
                out.extend_from_slice(&destination.ip().octets());
                out.extend_from_slice(&destination.port().to_be_bytes());
            }
        }
        out.extend_from_slice(payload);
        out
    }

    fn parse_packetaddr_reply(payload: &[u8]) -> (SocketAddr, Vec<u8>) {
        match parse_packetaddr(payload) {
            Ok((address, data)) => (address, data.to_vec()),
            Err(error) => panic!("malformed packetaddr reply: {error}"),
        }
    }

    #[test]
    fn defaults_and_validation() {
        let config = LegacyUdpConfig::default();
        assert_eq!(config.max_datagram_size, MAX_DATAGRAM_SIZE);
        assert!(config.io_timeout > Duration::ZERO);
        assert!(config.idle_timeout > Duration::ZERO);
        config.validate().expect("defaults must be valid");

        for (config, expected) in [
            (
                LegacyUdpConfig {
                    max_datagram_size: 0,
                    ..LegacyUdpConfig::default()
                },
                LegacyUdpConfigError::MaxDatagramSize,
            ),
            (
                LegacyUdpConfig {
                    max_datagram_size: MAX_DATAGRAM_SIZE + 1,
                    ..LegacyUdpConfig::default()
                },
                LegacyUdpConfigError::MaxDatagramSize,
            ),
            (
                LegacyUdpConfig {
                    io_timeout: Duration::ZERO,
                    ..LegacyUdpConfig::default()
                },
                LegacyUdpConfigError::IoTimeout,
            ),
            (
                LegacyUdpConfig {
                    idle_timeout: Duration::ZERO,
                    ..LegacyUdpConfig::default()
                },
                LegacyUdpConfigError::IdleTimeout,
            ),
            (
                LegacyUdpConfig {
                    max_packetaddr_destinations: 0,
                    ..LegacyUdpConfig::default()
                },
                LegacyUdpConfigError::MaxPacketaddrDestinations,
            ),
        ] {
            assert_eq!(config.validate(), Err(expected));
        }
    }

    #[test]
    fn detects_packetaddr_destination() {
        assert!(super::is_packetaddr_destination(&packetaddr_destination()));
        assert!(!super::is_packetaddr_destination(&NetLocation {
            address: Address::Domain("sp.packet-addr.v2fly.arpa.".to_owned()),
            port: 0,
        }));
        assert!(!super::is_packetaddr_destination(&NetLocation {
            address: Address::Domain(PACKETADDR_MAGIC_DOMAIN.to_uppercase()),
            port: 0,
        }));
    }

    #[test]
    fn frame_decoder_consumes_zero_length_and_coalesced_frames() {
        let mut decoder = FrameDecoder::new(16);
        decoder
            .push(&[0, 0, 0, 1, b'a', 0, 0, 0, 0])
            .expect("buffer fits");
        let frame = decoder.next_frame().expect("frame parse").expect("frame");
        assert_eq!(&decoder.buffer[frame.clone()], b"a");
        decoder.consume(frame.end);
        assert_eq!(decoder.next_frame().expect("tail parse"), None);
        assert_eq!(decoder.buffered(), 0);
    }

    // Linux truncates oversize datagrams in `recv_from`; Windows returns WSAEMSGSIZE (10040).
    #[cfg(unix)]
    #[tokio::test]
    async fn dropped_legacy_replies_do_not_refresh_idle_clock() {
        let responder = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("responder socket");
        let address = responder.local_addr().expect("responder address");
        let mut config = test_config(MAX_DATAGRAM_SIZE);
        config.idle_timeout = Duration::from_millis(300);

        let responder_task = tokio::spawn(async move {
            let mut buffer = [0u8; 64];
            let (_, peer) = responder
                .recv_from(&mut buffer)
                .await
                .expect("initial datagram");
            loop {
                let _ = responder.send_to(&[], peer).await;
                let _ = responder
                    .send_to(&vec![0xaa; MAX_DATAGRAM_SIZE + 100], peer)
                    .await;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });

        let (mut client, task) = start(net_location(address), config);
        write_frame(&mut client, b"start").await;
        let result = timeout(TEST_TIMEOUT, task)
            .await
            .expect("legacy idle timeout did not fire")
            .expect("legacy handler panicked");
        assert!(
            matches!(result, Ok(UdpClose::Idle)),
            "dropped replies refreshed the idle clock: {result:?}"
        );
        drop(client);
        responder_task.abort();
    }

    #[tokio::test]
    async fn dropped_packetaddr_replies_do_not_refresh_idle_clock() {
        let responder = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("responder socket");
        let address = responder.local_addr().expect("responder address");
        let mut config = test_config(MAX_DATAGRAM_SIZE);
        config.idle_timeout = Duration::from_millis(300);

        let responder_task = tokio::spawn(async move {
            let mut buffer = [0u8; 64];
            let (_, peer) = responder
                .recv_from(&mut buffer)
                .await
                .expect("initial datagram");
            let oversize = vec![0xaa; MAX_DATAGRAM_SIZE - 8];
            loop {
                // The packetaddr source header pushes this reply over the
                // 8192-byte output bound, beyond the family receive limit.
                let _ = responder.send_to(&oversize, peer).await;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });

        let (mut client, task) = start(packetaddr_destination(), config);
        write_frame(&mut client, &packetaddr_datagram(address, b"start")).await;
        let result = timeout(TEST_TIMEOUT, task)
            .await
            .expect("packetaddr idle timeout did not fire")
            .expect("packetaddr handler panicked");
        assert!(
            matches!(result, Ok(UdpClose::Idle)),
            "dropped packetaddr replies refreshed the idle clock: {result:?}"
        );
        drop(client);
        responder_task.abort();
    }

    #[tokio::test]
    async fn fixed_ipv4_echoes_coalesced_and_split_datagrams() {
        let echo = spawn_ipv4_echo().await;
        let (mut client, task) = start(net_location(echo.address), test_config(MAX_DATAGRAM_SIZE));
        let mut coalesced = Vec::new();
        coalesced.extend_from_slice(&3u16.to_be_bytes());
        coalesced.extend_from_slice(b"one");
        coalesced.extend_from_slice(&3u16.to_be_bytes());
        coalesced.extend_from_slice(b"two");
        timeout(TEST_TIMEOUT, client.write_all(&coalesced))
            .await
            .expect("write")
            .expect("write failed");

        assert_eq!(read_frame(&mut client).await, b"one");
        assert_eq!(read_frame(&mut client).await, b"two");

        write_frame_slowly(&mut client, b"split").await;
        assert_eq!(read_frame(&mut client).await, b"split");

        drop(client);
        let result = timeout(TEST_TIMEOUT, task)
            .await
            .expect("legacy UDP handler did not finish")
            .expect("legacy UDP handler panicked");
        assert!(result.is_ok(), "handler failed: {result:?}");
    }

    #[tokio::test]
    async fn fixed_ipv6_echo() {
        let Some(echo) = try_spawn_echo(SocketAddr::from((Ipv6Addr::LOCALHOST, 0))).await else {
            assert!(
                std::env::var_os("BEAM_REQUIRE_IPV6_TESTS").is_none(),
                "IPv6 loopback unavailable"
            );
            return;
        };
        let (mut client, task) = start(net_location(echo.address), test_config(MAX_DATAGRAM_SIZE));
        write_frame(&mut client, b"v6").await;
        assert_eq!(read_frame(&mut client).await, b"v6");
        finish_clean(client, task).await;
    }

    #[tokio::test]
    async fn fixed_domain_destination_resolves() {
        let v4 = spawn_ipv4_echo().await;
        let port = v4.address.port();
        let _v6 = try_spawn_echo(SocketAddr::from((Ipv6Addr::LOCALHOST, port))).await;
        let destination = NetLocation {
            address: Address::Domain("localhost".to_owned()),
            port,
        };

        let (mut client, task) = start(destination, test_config(MAX_DATAGRAM_SIZE));
        write_frame(&mut client, b"domain").await;
        assert_eq!(read_frame(&mut client).await, b"domain");
        finish_clean(client, task).await;
    }

    #[tokio::test]
    async fn fixed_eof_between_datagrams_is_clean() {
        let echo = spawn_ipv4_echo().await;
        let (mut client, task) = start(net_location(echo.address), test_config(MAX_DATAGRAM_SIZE));
        write_frame(&mut client, b"before-eof").await;
        assert_eq!(read_frame(&mut client).await, b"before-eof");
        finish_clean(client, task).await;
    }

    #[tokio::test]
    async fn fixed_eof_inside_a_length_prefix_is_truncated() {
        let echo = spawn_ipv4_echo().await;
        let (mut client, task) = start(net_location(echo.address), test_config(MAX_DATAGRAM_SIZE));
        timeout(TEST_TIMEOUT, client.write_all(&[0x00]))
            .await
            .expect("write")
            .expect("write failed");
        let error = finish_with_error(client, task).await;
        assert!(matches!(error, UdpError::Truncated { buffered: 1 }));
    }

    #[tokio::test]
    async fn fixed_eof_inside_a_payload_is_truncated() {
        let echo = spawn_ipv4_echo().await;
        let (mut client, task) = start(net_location(echo.address), test_config(MAX_DATAGRAM_SIZE));
        timeout(TEST_TIMEOUT, client.write_all(&[0x00, 0x04, 0xaa, 0xbb]))
            .await
            .expect("write")
            .expect("write failed");
        let error = finish_with_error(client, task).await;
        assert!(matches!(error, UdpError::Truncated { buffered: 4 }));
    }

    #[tokio::test]
    async fn fixed_oversize_datagram_is_rejected() {
        let echo = spawn_ipv4_echo().await;
        let (mut client, task) = start(net_location(echo.address), test_config(32));
        timeout(TEST_TIMEOUT, client.write_all(&[0x00, 0x21]))
            .await
            .expect("write")
            .expect("write failed");
        let error = finish_with_error(client, task).await;
        assert!(matches!(
            error,
            UdpError::DatagramTooLarge {
                length: 33,
                max: 32
            }
        ));
    }

    // Linux truncates oversize datagrams in `recv_from`; Windows returns WSAEMSGSIZE (10040).
    #[cfg(unix)]
    #[tokio::test]
    async fn fixed_oversize_reply_is_dropped_without_closing() {
        let responder = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("responder socket");
        let address = responder.local_addr().expect("responder address");
        let responder_task = tokio::spawn(async move {
            let mut buffer = [0u8; 64];
            let (length, peer) = responder
                .recv_from(&mut buffer)
                .await
                .expect("first receive");
            assert_eq!(&buffer[..length], b"one");
            responder
                .send_to(&vec![0xaa; MAX_DATAGRAM_SIZE + 100], peer)
                .await
                .expect("oversize send");
            let (length, peer) = responder
                .recv_from(&mut buffer)
                .await
                .expect("second receive");
            assert_eq!(&buffer[..length], b"two");
            responder.send_to(b"ok", peer).await.expect("normal send");
        });

        let (mut client, task) = start(net_location(address), test_config(MAX_DATAGRAM_SIZE));
        write_frame(&mut client, b"one").await;
        write_frame(&mut client, b"two").await;
        assert_eq!(read_frame(&mut client).await, b"ok");
        responder_task.await.expect("responder task");
        finish_clean(client, task).await;
    }

    #[tokio::test]
    async fn fixed_zero_length_datagram_is_dropped() {
        let echo = spawn_ipv4_echo().await;
        let (mut client, task) = start(net_location(echo.address), test_config(MAX_DATAGRAM_SIZE));
        write_frame(&mut client, b"").await;
        write_frame(&mut client, b"after-zero").await;
        assert_eq!(read_frame(&mut client).await, b"after-zero");
        finish_clean(client, task).await;
    }

    #[tokio::test]
    async fn packetaddr_send_failure_drops_only_that_datagram() {
        let echo = spawn_ipv4_echo().await;
        let config = LegacyUdpConfig {
            max_packetaddr_destinations: 1,
            ..test_config(MAX_DATAGRAM_SIZE)
        };
        let (mut client, task) = start(packetaddr_destination(), config);

        // An unconnected socket cannot send to the limited broadcast address
        // without SO_BROADCAST. The packetaddr session must survive and still
        // relay the next valid destination.
        write_frame(
            &mut client,
            &packetaddr_datagram(SocketAddr::from((Ipv4Addr::BROADCAST, 9)), b"bad"),
        )
        .await;
        write_frame(&mut client, &packetaddr_datagram(echo.address, b"good")).await;

        let reply = read_frame(&mut client).await;
        let (source, payload) = parse_packetaddr_reply(&reply);
        assert_eq!(source, echo.address);
        assert_eq!(payload, b"good");

        finish_clean(client, task).await;
    }

    #[tokio::test]
    async fn packetaddr_ipv4_echo_stamps_the_source() {
        let echo = spawn_ipv4_echo().await;
        let (mut client, task) = start(packetaddr_destination(), test_config(MAX_DATAGRAM_SIZE));

        let datagram = packetaddr_datagram(echo.address, b"packetaddr-v4");
        write_frame(&mut client, &datagram).await;

        let reply = read_frame(&mut client).await;
        let (source, payload) = parse_packetaddr_reply(&reply);
        assert_eq!(source, echo.address);
        assert_eq!(payload, b"packetaddr-v4");
        finish_clean(client, task).await;
    }

    #[tokio::test]
    async fn packetaddr_ipv6_echo_stamps_the_source() {
        let Some(echo) = try_spawn_echo(SocketAddr::from((Ipv6Addr::LOCALHOST, 0))).await else {
            assert!(
                std::env::var_os("BEAM_REQUIRE_IPV6_TESTS").is_none(),
                "IPv6 loopback unavailable"
            );
            return;
        };
        let (mut client, task) = start(packetaddr_destination(), test_config(MAX_DATAGRAM_SIZE));

        let datagram = packetaddr_datagram(echo.address, b"packetaddr-v6");
        write_frame(&mut client, &datagram).await;

        let reply = read_frame(&mut client).await;
        let (source, payload) = parse_packetaddr_reply(&reply);
        assert_eq!(source, echo.address);
        assert_eq!(payload, b"packetaddr-v6");
        finish_clean(client, task).await;
    }

    #[tokio::test]
    async fn packetaddr_mixed_families_share_one_session() {
        let v4 = spawn_ipv4_echo().await;
        let Some(v6) = try_spawn_echo(SocketAddr::from((Ipv6Addr::LOCALHOST, 0))).await else {
            assert!(
                std::env::var_os("BEAM_REQUIRE_IPV6_TESTS").is_none(),
                "IPv6 loopback unavailable"
            );
            return;
        };
        let (mut client, task) = start(packetaddr_destination(), test_config(MAX_DATAGRAM_SIZE));

        write_frame(&mut client, &packetaddr_datagram(v4.address, b"four")).await;
        let reply = read_frame(&mut client).await;
        let (source, payload) = parse_packetaddr_reply(&reply);
        assert_eq!(source, v4.address);
        assert_eq!(payload, b"four");

        write_frame(&mut client, &packetaddr_datagram(v6.address, b"six")).await;
        let reply = read_frame(&mut client).await;
        let (source, payload) = parse_packetaddr_reply(&reply);
        assert_eq!(source, v6.address);
        assert_eq!(payload, b"six");

        finish_clean(client, task).await;
    }

    #[tokio::test]
    async fn packetaddr_reply_carries_the_actual_responder() {
        // The destination never answers. A different socket sends the reply,
        // so the stamped source must be the responder.
        let destination = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("destination socket");
        let responder = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("responder socket");
        let destination_address = destination.local_addr().expect("destination address");
        let responder_address = responder.local_addr().expect("responder address");
        let responder_task = tokio::spawn(async move {
            let mut buffer = [0u8; 64];
            let (length, peer) = destination
                .recv_from(&mut buffer)
                .await
                .expect("destination receive");
            responder
                .send_to(&buffer[..length], peer)
                .await
                .expect("responder send");
        });

        let (mut client, task) = start(packetaddr_destination(), test_config(MAX_DATAGRAM_SIZE));
        write_frame(
            &mut client,
            &packetaddr_datagram(destination_address, b"source"),
        )
        .await;
        let reply = read_frame(&mut client).await;
        let (source, payload) = parse_packetaddr_reply(&reply);
        assert_eq!(source, responder_address);
        assert_eq!(payload, b"source");

        responder_task.await.expect("responder task");
        finish_clean(client, task).await;
    }

    #[tokio::test]
    async fn packetaddr_rejects_malformed_inner_addresses() {
        // A zero-length outer datagram is dropped before packetaddr parsing,
        // so every malformed inner address needs at least one byte.
        let cases: &[&[u8]] = &[
            &[0],
            &[3, 0, 0, 0, 0, 0, 0],
            &[1, 127, 0, 0],
            &[1, 127, 0, 0, 1, 0],
            &[2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            &[1, 127, 0, 0, 1, 0, 0],
        ];

        for case in cases {
            let (mut client, task) =
                start(packetaddr_destination(), test_config(MAX_DATAGRAM_SIZE));
            write_frame(&mut client, case).await;
            let error = finish_with_error(client, task).await;
            assert!(
                matches!(error, UdpError::MalformedPacketAddr { .. }),
                "unexpected error for {case:?}: {error:?}"
            );
        }
    }

    #[tokio::test]
    async fn packetaddr_oversize_datagram_is_rejected() {
        let echo = spawn_ipv4_echo().await;
        let (mut client, task) = start(packetaddr_destination(), test_config(32));
        let datagram = packetaddr_datagram(echo.address, &[0x5a; 26]);
        assert_eq!(datagram.len(), 33);
        write_frame(&mut client, &datagram).await;
        let error = finish_with_error(client, task).await;
        assert!(matches!(
            error,
            UdpError::DatagramTooLarge {
                length: 33,
                max: 32
            }
        ));
    }

    #[tokio::test]
    async fn packetaddr_v4_accepts_only_the_encodable_reply_size() {
        let responder = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("responder socket");
        let address = responder.local_addr().expect("responder address");
        let limit = super::packetaddr_reply_limit(MAX_DATAGRAM_SIZE, address);
        let responder_task = tokio::spawn(async move {
            let mut buffer = [0u8; 64];
            for (request, reply_size) in
                [(b"one".as_slice(), limit), (b"two".as_slice(), limit + 1)]
            {
                let (length, peer) = responder
                    .recv_from(&mut buffer)
                    .await
                    .expect("request receive");
                assert_eq!(&buffer[..length], request);
                responder
                    .send_to(&vec![0xaa; reply_size], peer)
                    .await
                    .expect("reply send");
            }
            let (length, peer) = responder
                .recv_from(&mut buffer)
                .await
                .expect("final request receive");
            assert_eq!(&buffer[..length], b"three");
            responder.send_to(b"after", peer).await.expect("final send");
        });

        let (mut client, task) = start(packetaddr_destination(), test_config(MAX_DATAGRAM_SIZE));
        write_frame(&mut client, &packetaddr_datagram(address, b"one")).await;
        let reply = read_frame(&mut client).await;
        assert_eq!(reply.len(), MAX_FRAMED_DATAGRAM_SIZE);
        let (source, payload) = parse_packetaddr_reply(&reply);
        assert_eq!(source, address);
        assert_eq!(payload.len(), limit);

        write_frame(&mut client, &packetaddr_datagram(address, b"two")).await;
        write_frame(&mut client, &packetaddr_datagram(address, b"three")).await;
        let reply = read_frame(&mut client).await;
        let (_, payload) = parse_packetaddr_reply(&reply);
        assert_eq!(payload, b"after");

        responder_task.await.expect("responder task");
        finish_clean(client, task).await;
    }

    #[tokio::test]
    async fn packetaddr_unbound_family_does_not_consume_destination_slots() {
        let echo = spawn_ipv4_echo().await;
        let v4 = UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
            .await
            .unwrap();
        let config = LegacyUdpConfig {
            max_packetaddr_destinations: 2,
            ..test_config(MAX_DATAGRAM_SIZE)
        };
        let (mut client, server) = tokio::io::duplex(4096);
        let task =
            tokio::spawn(
                async move { handle_packetaddr_bound(server, &config, Some(v4), None).await },
            );

        // Two distinct IPv6 destinations have no bound socket and must not
        // occupy the two table slots.
        write_frame(
            &mut client,
            &packetaddr_datagram(SocketAddr::from((Ipv6Addr::LOCALHOST, 9)), b"x"),
        )
        .await;
        write_frame(
            &mut client,
            &packetaddr_datagram(SocketAddr::from((Ipv6Addr::LOCALHOST, 10)), b"y"),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        // The IPv4 destination must still be admitted and echoed.
        write_frame(&mut client, &packetaddr_datagram(echo.address, b"four")).await;
        let reply = read_frame(&mut client).await;
        let (_, payload) = parse_packetaddr_reply(&reply);
        assert_eq!(payload, b"four");

        finish_clean(client, task).await;
    }

    #[tokio::test]
    async fn packetaddr_destination_table_is_bounded() {
        let first = spawn_ipv4_echo().await;
        let second = spawn_ipv4_echo().await;
        let config = LegacyUdpConfig {
            max_packetaddr_destinations: 1,
            ..test_config(MAX_DATAGRAM_SIZE)
        };
        let (mut client, task) = start(packetaddr_destination(), config);

        write_frame(&mut client, &packetaddr_datagram(first.address, b"one")).await;
        let reply = read_frame(&mut client).await;
        let (_, payload) = parse_packetaddr_reply(&reply);
        assert_eq!(payload, b"one");

        // A second destination is not admitted. No reply may arrive.
        write_frame(&mut client, &packetaddr_datagram(second.address, b"two")).await;
        let mut header = [0u8; 2];
        let absent = timeout(Duration::from_millis(250), client.read_exact(&mut header)).await;
        assert!(
            absent.is_err(),
            "the bounded table admitted a new destination"
        );

        // The known destination still works, and the connection stays open.
        write_frame(&mut client, &packetaddr_datagram(first.address, b"three")).await;
        let reply = read_frame(&mut client).await;
        let (source, payload) = parse_packetaddr_reply(&reply);
        assert_eq!(source, first.address);
        assert_eq!(payload, b"three");

        finish_clean(client, task).await;
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn arbitrary_frame_bytes_never_panic(data in prop::collection::vec(any::<u8>(), 0..=20_000)) {
            let mut decoder = FrameDecoder::new(64);
            let _ = decoder.push(&data);
            while let Ok(Some(frame)) = decoder.next_frame() {
                let _ = &decoder.buffer[frame.clone()];
                decoder.consume(frame.end);
            }
        }

        #[test]
        fn arbitrary_packetaddr_bytes_never_panic(data in prop::collection::vec(any::<u8>(), 0..=128)) {
            let _ = parse_packetaddr(&data);
        }
    }

    #[test]
    fn fuzz_legacy_model_covers_chunked_compaction_and_reply_roundtrips() {
        // Multi-frame payload fed through chunked decoding + reply encoding
        // across IPv4, IPv6, and v4-mapped IPv6 sources.
        let mut framed = Vec::new();
        for payload in [
            b"one".as_slice(),
            b"two-bytes".as_slice(),
            b"three".as_slice(),
        ] {
            framed.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            framed.extend_from_slice(payload);
        }
        // Prefix length hints so the chunked loop splits mid-frame and triggers compaction.
        let mut chunked_input = vec![3];
        chunked_input.extend_from_slice(&framed[..3]);
        chunked_input.push(4);
        chunked_input.extend_from_slice(&framed[3..7]);
        chunked_input.push(framed.len() as u8);
        chunked_input.extend_from_slice(&framed[7..]);
        super::fuzz_legacy_model(&chunked_input);
        super::fuzz_legacy_model(b"");
        super::fuzz_legacy_model(b"x");
    }
}
