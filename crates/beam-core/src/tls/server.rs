//! REALITY TLS server adapter.
//!
//! One TLS record is read before rustls is involved. The record is parsed and
//! authenticated as a REALITY ClientHello. Authenticated connections are handed
//! to rustls through a [`ReplayStream`] that replays the original record.
//! Unauthenticated connections are forwarded byte-for-byte to the configured
//! cover. The adapter implements the TLS handshake, a minimal TCP VLESS path,
//! and XTLS Vision framing, including the raw inner-TLS handoff on Vision
//! Direct. XUDP mux streams are relayed through [`crate::xudp`], and reverse
//! streams remain out of scope.

use std::cmp::Reverse;
use std::collections::hash_map::RandomState;
use std::collections::{BinaryHeap, HashMap};
use std::fmt;
use std::hash::BuildHasher;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
#[cfg(any(test, feature = "fuzz"))]
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::{agreement, hmac};
use rand::SeedableRng;
use rand::rngs::SmallRng;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, SubjectPublicKeyInfoDer};
use rustls::sign::{CertifiedKey, Signer, SigningKey, SingleCertAndKey};
use rustls::{SignatureAlgorithm, SignatureScheme};
use subtle::ConstantTimeEq;
#[cfg(any(test, feature = "fuzz"))]
use tokio::io::ReadBuf;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::{Sleep, timeout, timeout_at};
use zeroize::Zeroizing;

use crate::address::{Address, NetLocation};
use crate::admission::{IpLimiter, IpPermit};
use crate::metrics::{AuthFailureReason, Metrics};
use crate::prepend_stream::PrependStream;
use crate::reality::auth::decode_short_id;
use crate::reality::{Auth, AuthError, RealityAuthConfig, authenticate};
use crate::relay::{
    DEFAULT_PIPE_SIZE, RelayActivity, RelayConfig, copy_one_way_async_with_metrics,
};
use crate::tls::stream::{TlsStream, TlsStreamError};
use crate::tls::{
    ClientHello, MAX_CLIENT_HELLO_RECORDS, MAX_RECORD_LEN, TLS_HANDSHAKE_HEADER_LEN,
    TLS_RECORD_HEADER_LEN, client_hello_message_len,
};
use crate::vision::VisionStream;
use crate::vless::{Command, MAX_REQUEST_HEADER_LEN, RequestHeader, ResponseHeader, VlessError};
use crate::xudp::{
    DEFAULT_MAX_GLOBAL_SESSIONS, MuxError, XudpConfig, XudpSessionLimiter, handle_mux_stream,
};

/// Idle timeout for each relay read, write, and shutdown.
const RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Minimum relay idle timeout for well-known mobile push destinations.
///
/// WhatsApp/FCM/MQTT push sockets (`5222`, `5223`, `5228..=5230`, `8883`,
/// `1883`)
/// stay silent for long stretches under Doze; a 5-minute idle timeout kills
/// them and wakes the radio on every reconnect. Push ports therefore get at
/// least 4 hours even on conservative configs. The matching server-side
/// keepalive ([`apply_push_keepalive`]) keeps the carrier CGNAT mapping for
/// the client socket alive across the same window.
const PUSH_PORT_MIN_IDLE_TIMEOUT: Duration = Duration::from_millis(14_400_000);

/// Default idle time before the server probes a push-port client socket.
const PUSH_KEEPALIVE_DEFAULT_IDLE_SECS: u64 = 180;

/// Interval between push-port keepalive probes.
const PUSH_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);

/// Unanswered push-port keepalive probes before the kernel drops the socket.
const PUSH_KEEPALIVE_COUNT: u32 = 3;

/// Environment override for the push-port keepalive idle time, in seconds.
///
/// `0` disables the keepalive. Any other value clamps to `60..=3600`; an
/// unset or unparsable value uses the 180 s default.
const PUSH_KEEPALIVE_IDLE_ENV: &str = "BEAM_PUSH_KEEPALIVE_IDLE_SECS";

/// Whether `port` is a well-known mobile push destination.
const fn is_push_port(port: u16) -> bool {
    matches!(port, 5222 | 5223 | 5228..=5230 | 8883 | 1883)
}

/// Relay idle timeout for one destination port: push ports get a 4-hour floor.
fn relay_idle_timeout_for_port(configured: Duration, port: u16) -> Duration {
    if is_push_port(port) {
        configured.max(PUSH_PORT_MIN_IDLE_TIMEOUT)
    } else {
        configured
    }
}

/// Parses [`PUSH_KEEPALIVE_IDLE_ENV`]: `None` disables keepalive, `Some`
/// carries the clamped idle duration.
fn parse_push_keepalive_idle_secs(raw: Option<&str>) -> Option<Duration> {
    let Some(raw) = raw else {
        return Some(Duration::from_secs(PUSH_KEEPALIVE_DEFAULT_IDLE_SECS));
    };
    match raw.trim().parse::<u64>() {
        Ok(0) => None,
        Ok(secs) => Some(Duration::from_secs(secs.clamp(60, 3600))),
        Err(_) => Some(Duration::from_secs(PUSH_KEEPALIVE_DEFAULT_IDLE_SECS)),
    }
}

/// `TCP_USER_TIMEOUT` needed for the configured keepalive probes to all run.
///
/// Linux's `tcp_keepalive_timer` lets `TCP_USER_TIMEOUT` take precedence over
/// `TCP_KEEPCNT` once a probe is outstanding. The accepted socket starts with
/// a 45 s `TCP_USER_TIMEOUT`, so leaving it in place would abort after the
/// first 180 s probe instead of sending the remaining two. Aligning it to
/// `idle + (count - 1) * interval` lets all three probes fire before the
/// kernel gives up.
fn push_keepalive_user_timeout(idle: Duration) -> Duration {
    idle.saturating_add(
        PUSH_KEEPALIVE_INTERVAL.saturating_mul(PUSH_KEEPALIVE_COUNT.saturating_sub(1)),
    )
}

static PUSH_KEEPALIVE_WARNED: AtomicBool = AtomicBool::new(false);

fn warn_push_keepalive_once(error: &io::Error) {
    if PUSH_KEEPALIVE_WARNED.swap(true, Ordering::Relaxed) {
        tracing::debug!(%error, "could not apply push-port TCP keepalive");
    } else {
        tracing::warn!(
            %error,
            "could not apply push-port TCP keepalive; push sockets rely on the idle floor alone"
        );
    }
}

/// Applies lightweight TCP keepalive to the accepted client socket when the
/// authenticated destination is a push port.
///
/// The probes (180 s idle, one probe every 15 s, 3 probes by default) keep
/// 5G carrier CGNAT mappings alive during deep Android Doze. Only push-port
/// sockets get them, so idle non-push clients are never woken. The socket's
/// `TCP_USER_TIMEOUT` is aligned with the probes so the 45 s accepted-socket
/// default cannot cut the keepalive short. A failure logs once and the relay
/// continues on the push idle floor alone.
#[cfg(unix)]
fn apply_push_keepalive(fd: RawFd, port: u16) {
    if !is_push_port(port) {
        return;
    }
    let Some(idle) =
        parse_push_keepalive_idle_secs(std::env::var(PUSH_KEEPALIVE_IDLE_ENV).ok().as_deref())
    else {
        return;
    };
    let keepalive_enabled = match beam_sys::set_tcp_keepalive(fd, idle, PUSH_KEEPALIVE_INTERVAL) {
        Ok(()) => true,
        Err(error) => {
            warn_push_keepalive_once(&error);
            false
        }
    };
    if let Err(error) = beam_sys::set_tcp_keepcnt(fd, PUSH_KEEPALIVE_COUNT) {
        warn_push_keepalive_once(&error);
    }
    // Only widen the accepted socket's 45 s `TCP_USER_TIMEOUT` once keepalive
    // is actually enabled; if enabling it failed, keep the shorter bound.
    if keepalive_enabled
        && let Err(error) = beam_sys::set_tcp_user_timeout(fd, push_keepalive_user_timeout(idle))
    {
        warn_push_keepalive_once(&error);
    }
}

#[cfg(test)]
mod push_port_idle_tests {
    use super::*;

    #[test]
    fn push_ports_get_a_four_hour_idle_floor() {
        let five_min = Duration::from_millis(300_000);
        for port in [5222_u16, 5223, 5228, 5229, 5230, 8883, 1883] {
            assert!(is_push_port(port), "port {port} must be a push port");
            assert_eq!(
                relay_idle_timeout_for_port(five_min, port),
                Duration::from_millis(14_400_000),
                "push port {port} must floor at 4 hours"
            );
        }
        assert!(!is_push_port(443));
        assert!(!is_push_port(5224));
        assert!(!is_push_port(5231));
        assert!(!is_push_port(1884));
        // A longer configured timeout wins; non-push ports are unchanged.
        let five_hours = Duration::from_secs(5 * 3600);
        assert_eq!(relay_idle_timeout_for_port(five_hours, 5222), five_hours);
        assert_eq!(relay_idle_timeout_for_port(five_min, 443), five_min);
        assert_eq!(relay_idle_timeout_for_port(five_min, 5224), five_min);
        assert_eq!(relay_idle_timeout_for_port(five_min, 5231), five_min);
    }

    #[test]
    fn push_keepalive_idle_env_parses_and_clamps() {
        // Unset or unparsable uses the 180 s default; 0 disables.
        assert_eq!(
            parse_push_keepalive_idle_secs(None),
            Some(Duration::from_secs(180))
        );
        assert_eq!(
            parse_push_keepalive_idle_secs(Some("junk")),
            Some(Duration::from_secs(180))
        );
        assert_eq!(parse_push_keepalive_idle_secs(Some("0")), None);
        // In-range values pass through; out-of-range values clamp to 60..=3600.
        assert_eq!(
            parse_push_keepalive_idle_secs(Some("120")),
            Some(Duration::from_secs(120))
        );
        assert_eq!(
            parse_push_keepalive_idle_secs(Some(" 60 ")),
            Some(Duration::from_secs(60))
        );
        assert_eq!(
            parse_push_keepalive_idle_secs(Some("30")),
            Some(Duration::from_secs(60))
        );
        assert_eq!(
            parse_push_keepalive_idle_secs(Some("7200")),
            Some(Duration::from_secs(3600))
        );
    }

    #[test]
    fn push_keepalive_user_timeout_allows_all_probes() {
        assert_eq!(
            push_keepalive_user_timeout(Duration::from_secs(180)),
            Duration::from_secs(180 + 2 * 15)
        );
        assert_eq!(
            push_keepalive_user_timeout(Duration::from_secs(60)),
            Duration::from_secs(60 + 2 * 15)
        );
        assert_eq!(
            push_keepalive_user_timeout(Duration::from_secs(3600)),
            Duration::from_secs(3600 + 2 * 15)
        );
        assert_eq!(
            push_keepalive_user_timeout(Duration::from_secs(180)),
            Duration::from_secs(
                180 + u64::from(PUSH_KEEPALIVE_COUNT - 1) * PUSH_KEEPALIVE_INTERVAL.as_secs()
            )
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn apply_push_keepalive_sets_keepalive_and_user_timeout_on_loopback() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let address = listener.local_addr().expect("loopback address");
        let accept = tokio::spawn(async move { listener.accept().await });
        let _client = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect loopback");
        let (server, _) = accept.await.expect("accept join").expect("accept loopback");
        let fd = server.as_raw_fd();

        apply_push_keepalive(fd, 5228);

        assert!(
            beam_sys::get_tcp_keepalive(fd).expect("read SO_KEEPALIVE"),
            "push-port keepalive must be enabled"
        );
        assert_eq!(
            beam_sys::get_tcp_keepcnt(fd).expect("read TCP_KEEPCNT"),
            PUSH_KEEPALIVE_COUNT,
            "push-port keepalive must use the configured probe count"
        );
        let idle =
            parse_push_keepalive_idle_secs(std::env::var(PUSH_KEEPALIVE_IDLE_ENV).ok().as_deref())
                .expect("the test expects keepalive to be enabled");
        assert_eq!(
            beam_sys::get_tcp_user_timeout(fd).expect("read TCP_USER_TIMEOUT"),
            push_keepalive_user_timeout(idle),
            "TCP_USER_TIMEOUT must match the keepalive probe window"
        );
        if std::env::var_os(PUSH_KEEPALIVE_IDLE_ENV).is_none() {
            assert_eq!(idle, Duration::from_secs(180));
            assert_eq!(
                beam_sys::get_tcp_user_timeout(fd).expect("read TCP_USER_TIMEOUT"),
                Duration::from_secs(210)
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn apply_push_keepalive_skips_non_push_ports() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let address = listener.local_addr().expect("loopback address");
        let accept = tokio::spawn(async move { listener.accept().await });
        let _client = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect loopback");
        let (server, _) = accept.await.expect("accept join").expect("accept loopback");
        let fd = server.as_raw_fd();
        let before = beam_sys::get_tcp_user_timeout(fd).expect("read initial TCP_USER_TIMEOUT");

        apply_push_keepalive(fd, 443);

        assert!(
            !beam_sys::get_tcp_keepalive(fd).expect("read SO_KEEPALIVE"),
            "non-push ports must not enable keepalive"
        );
        assert_eq!(
            beam_sys::get_tcp_user_timeout(fd).expect("read TCP_USER_TIMEOUT"),
            before,
            "non-push ports must keep the existing TCP_USER_TIMEOUT"
        );
    }
}

#[cfg(test)]
mod relay_idle_close_tests {
    use super::*;

    struct IdleSpyStream {
        shutdowns: Arc<AtomicUsize>,
        shutdown_pending: bool,
    }

    impl AsyncRead for IdleSpyStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for IdleSpyStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.shutdowns.fetch_add(1, Ordering::AcqRel);
            if self.shutdown_pending {
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn idle_relay_attempts_a_clean_shutdown_of_both_writers() {
        let left_shutdowns = Arc::new(AtomicUsize::new(0));
        let right_shutdowns = Arc::new(AtomicUsize::new(0));
        let left = IdleSpyStream {
            shutdowns: Arc::clone(&left_shutdowns),
            shutdown_pending: false,
        };
        let right = IdleSpyStream {
            shutdowns: Arc::clone(&right_shutdowns),
            shutdown_pending: false,
        };

        let result = relay_bidirectional(left, right, Duration::from_millis(50), None).await;

        assert!(
            matches!(
                result,
                Err(TlsServerError::Timeout {
                    stage: "relay read" | "relay write"
                })
            ),
            "an idle relay must report its timeout, got {result:?}"
        );
        assert_eq!(
            left_shutdowns.load(Ordering::Acquire),
            1,
            "the client TLS writer must get one clean shutdown attempt"
        );
        assert_eq!(
            right_shutdowns.load(Ordering::Acquire),
            1,
            "the target writer must get one clean shutdown attempt"
        );
    }

    #[tokio::test]
    async fn idle_relay_clean_shutdown_is_bounded() {
        let left_shutdowns = Arc::new(AtomicUsize::new(0));
        let right_shutdowns = Arc::new(AtomicUsize::new(0));
        let left = IdleSpyStream {
            shutdowns: Arc::clone(&left_shutdowns),
            shutdown_pending: true,
        };
        let right = IdleSpyStream {
            shutdowns: Arc::clone(&right_shutdowns),
            shutdown_pending: true,
        };
        let started = Instant::now();

        let result = timeout(
            Duration::from_secs(5),
            relay_bidirectional(left, right, Duration::from_millis(50), None),
        )
        .await
        .expect("a pending idle shutdown must finish at its bound");
        let elapsed = started.elapsed();

        assert!(
            matches!(
                result,
                Err(TlsServerError::Timeout {
                    stage: "relay read" | "relay write"
                })
            ),
            "an idle relay must keep its timeout error, got {result:?}"
        );
        assert!(left_shutdowns.load(Ordering::Acquire) >= 1);
        assert!(right_shutdowns.load(Ordering::Acquire) >= 1);
        assert!(
            elapsed >= RELAY_IDLE_SHUTDOWN_TIMEOUT,
            "a pending shutdown must be waited out only up to its bound: {elapsed:?}"
        );
        assert!(
            elapsed <= RELAY_IDLE_SHUTDOWN_TIMEOUT + Duration::from_secs(1),
            "a pending shutdown must not outlive its bound: {elapsed:?}"
        );
    }
}

/// Cap for the final shutdown of one async relay direction after a half-close.
///
/// The idle timeout budgets inactivity, not teardown: a peer that half-closes
/// and then never drains must not pin the relay task and its sockets for the
/// full idle budget. Matches the splice path's shutdown bound.
const RELAY_SHUTDOWN_TIMEOUT_CAP: Duration = Duration::from_secs(30);

/// Idle timeout for unauthenticated cover relays.
///
/// Cover connections are not authenticated and must not pin a relay task
/// or cover slot for the full VPN idle timeout. A slow cover handshake or an
/// idle probe is closed after this bound.
const COVER_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum lifetime of one unauthenticated cover relay.
///
/// The idle timeout only ends a quiet relay, so a probe that keeps both
/// directions busy could otherwise hold a cover permit and its sockets for an
/// unbounded time. The relay is cut at this age regardless of activity, which
/// bounds unauthenticated admission retention without a new config key. The
/// first-half-close release still ends a gone probe earlier.
const COVER_MAX_LIFETIME: Duration = Duration::from_secs(120);

/// Maximum number of unauthenticated cover relays in flight at once.
///
/// A cover flood must not be able to hold every unauthenticated socket, relay
/// buffer, and task. The limit is global because the deployment intentionally
/// does not filter by client address; the per-source bound exists only as a
/// guard for a future increase of this cap and must never be the reachable
/// ceiling.
///
/// This is the cover half of the observable ceiling only. The pre-auth per-IP
/// cap (`limits.max_preauth_per_ip`, clamped to the pre-auth slot count) is
/// checked before a ClientHello is read, so a smaller value there closes a
/// burst before the cover cap is reached and becomes the real ceiling. The two
/// are published together as the effective cover ceiling at startup and by
/// `--check`.
pub const COVER_MAX_CONCURRENCY: usize = 32;

/// Maximum unauthenticated cover relays from one source address.
///
/// Equal to the global cap on purpose. A lower per-source cap is itself a
/// fingerprint: a real cover under the same load answers every probe from one
/// address, so closing a source below the global bound is observable. Keeping
/// both equal makes the global cap the only ceiling a probe can reach.
const COVER_MAX_PER_IP: u32 = COVER_MAX_CONCURRENCY as u32;

// A single source must be able to use the whole global cover bound. Lowering
// the per-source cap below it reintroduces the fingerprinted ceiling.
const _: () = assert!(COVER_MAX_PER_IP as usize >= COVER_MAX_CONCURRENCY);

/// Fatal TLS alert written when the cover pool is exhausted and the probe sent
/// a complete ClientHello.
///
/// `internal_error` (80) is the RFC 8446 code for a local condition that makes
/// the handshake impossible, which is what an exhausted cover pool is. A real
/// overloaded TLS listener answers inside the TLS layer, so a bare FIN with no
/// bytes is a limiter signature; this alert removes that signature without
/// granting a permit. It is a record-layer alert (`0x15`) under TLS 1.2 record
/// version `0x0303`, two-byte body, fatal level (`0x02`).
const COVER_LIMIT_ALERT: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x50];

/// Maximum time a connection may hold a pre-auth slot for its ClientHello.
///
/// This is intentionally shorter than the full TLS/VLESS handshake timeout: an
/// unauthenticated peer should not be able to pin admission capacity for the
/// deployment's 60 s default handshake budget.
const PREAUTH_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Upper bound on the handshake timeout.
///
/// Matches the config-layer bound (`handshake_timeout_ms` max 86_400_000).
/// An unbounded value would overflow `Instant::now() + handshake_timeout`
/// on the first authenticated connection.
const MAX_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(86_400);

/// Upper bound on a destination TCP dial. The server is normally a datacenter
/// hop away from the target; a blackholed address should not hold a permit for
/// the full client handshake budget.
const MAX_DIAL_TIMEOUT: Duration = Duration::from_secs(5);

/// Clamps a cover dial/write to the same bound as an authenticated dial.
fn cover_timeout(configured: Duration) -> Duration {
    configured.min(MAX_DIAL_TIMEOUT)
}

/// TCP maximum segment size used for destination connections.
///
/// The production path to some CDN prefixes has a 1460-byte PMTU but
/// advertises a 1500-byte MSS and drops larger packets without returning ICMP
/// fragmentation-needed. Setting this before connect limits both the MSS
/// advertised in our SYN and the local send size, so downloads and uploads
/// stay below that path MTU. 1400 leaves room for TCP timestamps and the
/// IP/TCP headers.
pub(crate) const TARGET_MSS: u16 = 1400;

/// Bound on remembered authenticated ClientHello session ids before the
/// production capacity override.
const REPLAY_CACHE_CAPACITY: usize = 4_096;

/// Retention for one replay-cache entry when no timestamp window is configured.
const REPLAY_CACHE_TTL: Duration = Duration::from_secs(300);

/// Extra retention beyond the timestamp window to cover the accepted boundary.
const REPLAY_RETENTION_SLACK: Duration = Duration::from_secs(1);

/// Maximum possible retention. With a window, a timestamp up to `window` in the
/// future is accepted, so the worst case is `2 * window + slack`.
fn replay_max_retention(window: Option<Duration>) -> Duration {
    window.map_or(REPLAY_CACHE_TTL, |window| {
        window
            .saturating_mul(2)
            .saturating_add(REPLAY_RETENTION_SLACK)
    })
}

/// Hard upper bound for a caller-supplied timestamp window. Production uses
/// 300 s; this keeps retention arithmetic and the fail-closed cache bounded.
const MAX_TIMESTAMP_WINDOW: Duration = Duration::from_secs(86_400);

/// Maximum concurrent handshakes allowed for one exact replay id. The
/// completion cache still rejects all later copies; this only prevents one
/// captured ClientHello from occupying the global connection permit pool
/// before the TLS Finished insert happens.
const REPLAY_MAX_IN_FLIGHT_PER_ID: usize = 4;

/// One exact-replay id's phase. `states` stores only `InFlight` and `Settled`;
/// `Unseen` and `Expired` are read results, never stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplayPhase {
    Unseen,
    InFlight { reservations: u8 },
    Settled { deadline: Instant, reservations: u8 },
    Expired,
}

/// Result of recording a completed handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplayInsert {
    Inserted,
    Duplicate,
    Full,
}

/// Snapshot of the replay cache for the periodic counter line.
///
/// `entries` is the number of settled ids after sweeping expiry; `in_flight` is
/// the number of distinct ids currently holding at least one reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayStats {
    pub entries: usize,
    pub in_flight: usize,
    pub capacity: usize,
}

fn wall_clock_seconds() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|elapsed| elapsed.as_secs())
}

/// Retain until a replay of this envelope would be rejected by
/// `reality::auth::check_timestamp`, i.e. real time > timestamp + window.
/// `check_timestamp` accepts `difference == window`, hence the +1 s slack.
fn replay_deadline(
    timestamp: u32,
    now: Instant,
    now_wall: Option<u64>,
    window: Option<Duration>,
) -> Instant {
    let Some(window) = window else {
        return now + REPLAY_CACHE_TTL;
    };
    let max = replay_max_retention(Some(window));
    let Some(now_wall) = now_wall else {
        return now
            .checked_add(max)
            .unwrap_or_else(|| now + REPLAY_CACHE_TTL);
    };
    let timestamp = u64::from(timestamp);
    let seconds = if timestamp >= now_wall {
        timestamp
            .saturating_sub(now_wall)
            .saturating_add(window.as_secs())
            .saturating_add(REPLAY_RETENTION_SLACK.as_secs())
    } else {
        window
            .as_secs()
            .saturating_sub(now_wall - timestamp)
            .saturating_add(REPLAY_RETENTION_SLACK.as_secs())
    };
    let retention = Duration::from_secs(seconds.min(max.as_secs()));
    now.checked_add(retention)
        .unwrap_or_else(|| now + REPLAY_CACHE_TTL)
}

/// Number of replay-cache shards (must be a power of two).
///
/// Sixteen keeps one shard's map small while staying far below the number of
/// concurrent handshakes a busy server serves.
const REPLAY_SHARDS: usize = 16;
const _: () = assert!(REPLAY_SHARDS.is_power_of_two());

/// Initial preallocation hint per shard so `with_capacity` does not
/// over-allocate `REPLAY_SHARDS × total` up front.
fn initial_shard_hint(total: usize) -> usize {
    (total / REPLAY_SHARDS).min(4096)
}

/// Decrements the global settled count without risking wraparound.
fn dec_total_settled(total_settled: &AtomicUsize) {
    let _ = total_settled.try_update(Ordering::AcqRel, Ordering::Acquire, |c| c.checked_sub(1));
}

/// One shard of the bounded exact-replay filter.
///
/// The key is the encrypted 32-byte REALITY session id. It is not a secret and
/// is not logged; the shard never stores a ClientHello, key share, or auth key.
///
/// Phase transitions:
/// `Unseen -> InFlight(1)` on reserve; `InFlight(n) -> InFlight(n+1)` below the
/// in-flight cap; `InFlight -> Unseen` when the last reservation is released;
/// `InFlight -> Settled(deadline)` on the first completed handshake; `Settled`
/// stays `Settled` and rejects duplicates; `Settled -> Expired -> Unseen` when
/// the deadline passes. A full cache rejects a new id without changing its
/// `InFlight` phase, so the reservation drop can release it.
struct ReplayShard {
    states: HashMap<[u8; 32], ReplayPhase>,
    deadlines: BinaryHeap<Reverse<(Instant, [u8; 32])>>,
    settled: usize,
    in_flight: usize,
    window: Option<Duration>,
}

impl ReplayShard {
    fn with_capacity_hint(window: Option<Duration>, hint: usize) -> Self {
        Self {
            states: HashMap::with_capacity(hint),
            deadlines: BinaryHeap::with_capacity(hint),
            settled: 0,
            in_flight: 0,
            window,
        }
    }

    fn expire(&mut self, now: Instant, total_settled: &AtomicUsize) {
        while let Some(&Reverse((deadline, id))) = self.deadlines.peek() {
            if deadline > now {
                break;
            }
            self.deadlines.pop();
            let current = match self.states.get(&id) {
                Some(ReplayPhase::Settled {
                    deadline: stored,
                    reservations,
                }) => Some((*stored, *reservations)),
                _ => None,
            };
            if let Some((stored, reservations)) = current
                && stored == deadline
                && reservations == 0
            {
                self.states.remove(&id);
                debug_assert!(self.settled > 0);
                self.settled = self.settled.saturating_sub(1);
                dec_total_settled(total_settled);
            }
            // A settled entry with outstanding reservations stays until the
            // last reservation is released, even after its timestamp
            // deadline; that preserves first-wins for copies already
            // admitted. Its heap entry is consumed here.
        }
    }

    fn expire_one(&mut self, id: [u8; 32], total_settled: &AtomicUsize) {
        if matches!(
            self.states.get(&id),
            Some(ReplayPhase::Settled {
                reservations: 0,
                ..
            })
        ) {
            self.states.remove(&id);
            debug_assert!(self.settled > 0);
            self.settled = self.settled.saturating_sub(1);
            dec_total_settled(total_settled);
        }
    }

    fn phase(&self, id: [u8; 32], now: Instant) -> ReplayPhase {
        match self.states.get(&id) {
            Some(ReplayPhase::Settled {
                deadline,
                reservations: 0,
            }) if *deadline <= now => ReplayPhase::Expired,
            Some(phase) => *phase,
            None => ReplayPhase::Unseen,
        }
    }

    /// Reserves one in-flight handshake for an authenticated ClientHello.
    fn try_reserve(&mut self, id: [u8; 32], total_settled: &AtomicUsize) -> bool {
        self.try_reserve_at(id, Instant::now(), total_settled)
    }

    fn try_reserve_at(&mut self, id: [u8; 32], now: Instant, total_settled: &AtomicUsize) -> bool {
        self.expire(now, total_settled);
        match self.phase(id, now) {
            ReplayPhase::Settled { .. } => false,
            ReplayPhase::InFlight { reservations } => {
                if usize::from(reservations) >= REPLAY_MAX_IN_FLIGHT_PER_ID {
                    false
                } else {
                    if let Some(ReplayPhase::InFlight { reservations }) = self.states.get_mut(&id) {
                        *reservations = reservations.saturating_add(1);
                    }
                    true
                }
            }
            ReplayPhase::Unseen => {
                self.states
                    .insert(id, ReplayPhase::InFlight { reservations: 1 });
                self.in_flight = self.in_flight.saturating_add(1);
                true
            }
            ReplayPhase::Expired => {
                self.expire_one(id, total_settled);
                self.states
                    .insert(id, ReplayPhase::InFlight { reservations: 1 });
                self.in_flight = self.in_flight.saturating_add(1);
                true
            }
        }
    }

    fn release(&mut self, id: [u8; 32], total_settled: &AtomicUsize) {
        self.release_at(id, Instant::now(), total_settled);
    }

    fn release_at(&mut self, id: [u8; 32], now: Instant, total_settled: &AtomicUsize) {
        match self.states.get(&id).copied() {
            Some(ReplayPhase::InFlight { reservations }) if reservations > 1 => {
                if let Some(ReplayPhase::InFlight { reservations }) = self.states.get_mut(&id) {
                    *reservations = reservations.saturating_sub(1);
                }
            }
            Some(ReplayPhase::InFlight { .. }) => {
                self.states.remove(&id);
                self.in_flight = self.in_flight.saturating_sub(1);
            }
            Some(ReplayPhase::Settled { reservations, .. }) if reservations > 1 => {
                if let Some(ReplayPhase::Settled { reservations, .. }) = self.states.get_mut(&id) {
                    *reservations = reservations.saturating_sub(1);
                }
            }
            Some(ReplayPhase::Settled {
                deadline,
                reservations: 1,
            }) => {
                self.in_flight = self.in_flight.saturating_sub(1);
                if deadline <= now {
                    self.states.remove(&id);
                    debug_assert!(self.settled > 0);
                    self.settled = self.settled.saturating_sub(1);
                    dec_total_settled(total_settled);
                } else if let Some(ReplayPhase::Settled { reservations, .. }) =
                    self.states.get_mut(&id)
                {
                    *reservations = 0;
                }
            }
            _ => {}
        }
    }

    /// Records the first completed handshake for an id.
    ///
    /// A duplicate returns `Duplicate`; a full cache returns `Full`. Both leave
    /// any `InFlight` phase and count unchanged so the caller's
    /// `ReplayReservation::drop` releases exactly the reservation it holds.
    fn insert_at(
        &mut self,
        id: [u8; 32],
        timestamp: u32,
        now: Instant,
        now_wall: Option<u64>,
        total_settled: &AtomicUsize,
        total_capacity: usize,
    ) -> ReplayInsert {
        self.expire(now, total_settled);
        let phase = self.phase(id, now);
        let remaining = match phase {
            ReplayPhase::Settled { .. } => return ReplayInsert::Duplicate,
            ReplayPhase::InFlight { reservations } => reservations.saturating_sub(1),
            ReplayPhase::Unseen => 0,
            ReplayPhase::Expired => {
                self.expire_one(id, total_settled);
                0
            }
        };
        if total_settled
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current < total_capacity).then_some(current + 1)
            })
            .is_err()
        {
            return ReplayInsert::Full;
        }
        let deadline = replay_deadline(timestamp, now, now_wall, self.window);
        if matches!(phase, ReplayPhase::InFlight { .. }) && remaining == 0 {
            self.in_flight = self.in_flight.saturating_sub(1);
        }
        self.states.insert(
            id,
            ReplayPhase::Settled {
                deadline,
                reservations: remaining,
            },
        );
        self.deadlines.push(Reverse((deadline, id)));
        self.settled = self.settled.saturating_add(1);
        ReplayInsert::Inserted
    }

    fn stats(&mut self, now: Instant, total_settled: &AtomicUsize) -> (usize, usize) {
        self.expire(now, total_settled);
        (self.settled, self.in_flight)
    }
}

/// Sharded exact-replay filter for authenticated ClientHellos.
///
/// Sixteen shards indexed by a per-instance keyed hash replace the single
/// global map so concurrent REALITY handshakes only serialize within one shard
/// and an attacker cannot grind a chosen shard prefix. Admission is enforced
/// globally via `total_settled`, so the exact configured `capacity` holds for
/// every `capacity >= 1` regardless of shard distribution.
struct ReplayCache {
    shards: [Mutex<ReplayShard>; REPLAY_SHARDS],
    shard_hasher: RandomState,
    total_settled: AtomicUsize,
    capacity: usize,
}

impl ReplayCache {
    #[cfg(test)]
    fn new(window: Option<Duration>) -> Self {
        Self::with_capacity(window, REPLAY_CACHE_CAPACITY)
    }

    fn with_capacity(window: Option<Duration>, capacity: usize) -> Self {
        let capacity = capacity.max(1);
        let hint = initial_shard_hint(capacity);
        Self {
            shards: std::array::from_fn(|_| {
                Mutex::new(ReplayShard::with_capacity_hint(window, hint))
            }),
            shard_hasher: RandomState::new(),
            total_settled: AtomicUsize::new(0),
            capacity,
        }
    }

    fn shard_index(&self, id: &[u8; 32]) -> usize {
        (self.shard_hasher.hash_one(id) as usize) & (REPLAY_SHARDS - 1)
    }

    fn shard(&self, id: [u8; 32]) -> std::sync::MutexGuard<'_, ReplayShard> {
        self.shards[self.shard_index(&id)]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[cfg(test)]
    fn expire(&self, now: Instant) {
        for shard in &self.shards {
            shard
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .expire(now, &self.total_settled);
        }
    }

    #[cfg(test)]
    fn phase(&self, id: [u8; 32], now: Instant) -> ReplayPhase {
        self.shard(id).phase(id, now)
    }

    /// Reserves one in-flight handshake for an authenticated ClientHello.
    fn try_reserve(&self, id: [u8; 32]) -> bool {
        self.shard(id).try_reserve(id, &self.total_settled)
    }

    #[cfg(test)]
    fn try_reserve_at(&self, id: [u8; 32], now: Instant) -> bool {
        self.shard(id).try_reserve_at(id, now, &self.total_settled)
    }

    fn release(&self, id: [u8; 32]) {
        self.shard(id).release(id, &self.total_settled);
    }

    #[cfg(test)]
    fn release_at(&self, id: [u8; 32], now: Instant) {
        self.shard(id).release_at(id, now, &self.total_settled);
    }

    /// Records the first completed handshake for an id.
    ///
    /// A duplicate returns `Duplicate`; a full cache returns `Full`. Both leave
    /// any `InFlight` phase and count unchanged so the caller's
    /// `ReplayReservation::drop` releases exactly the reservation it holds.
    fn insert(&self, id: [u8; 32], timestamp: u32) -> ReplayInsert {
        self.insert_at(id, timestamp, Instant::now(), wall_clock_seconds())
    }

    fn insert_at(
        &self,
        id: [u8; 32],
        timestamp: u32,
        now: Instant,
        now_wall: Option<u64>,
    ) -> ReplayInsert {
        let first = self.shard(id).insert_at(
            id,
            timestamp,
            now,
            now_wall,
            &self.total_settled,
            self.capacity,
        );
        if first != ReplayInsert::Full {
            return first;
        }
        // Cold full-cache retry path: only reached after a `Full` above, so
        // the hot path pays nothing. Expire shards before reporting `Full`,
        // guaranteeing a slot freed solely by expiry in a sibling shard is
        // found instead of being throttled away. Stop as soon as expiry
        // frees a slot while bounding the sweep: the own-shard retry below
        // re-expires its shard and re-checks capacity atomically, so an
        // early break still attempts the insert rather than reporting
        // `Full`. One shard lock at a time in index order, as in `stats`,
        // so no two locks are held.
        for shard in &self.shards {
            shard
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .expire(now, &self.total_settled);
            if self.total_settled.load(Ordering::Acquire) < self.capacity {
                break;
            }
        }
        if self.total_settled.load(Ordering::Acquire) >= self.capacity {
            return ReplayInsert::Full;
        }
        self.shard(id).insert_at(
            id,
            timestamp,
            now,
            now_wall,
            &self.total_settled,
            self.capacity,
        )
    }

    fn stats(&self, now: Instant) -> ReplayStats {
        let mut entries = 0;
        let mut in_flight = 0;
        // One shard at a time, in index order: no path ever holds two shard
        // locks, so the counter line cannot deadlock a handshake.
        for shard in &self.shards {
            let mut guard = shard
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let (shard_entries, shard_in_flight) = guard.stats(now, &self.total_settled);
            entries += shard_entries;
            in_flight += shard_in_flight;
        }
        ReplayStats {
            entries,
            in_flight,
            capacity: self.capacity,
        }
    }

    /// Total deadline-heap entries across shards, for tests.
    #[cfg(test)]
    fn heap_len(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| {
                shard
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .deadlines
                    .len()
            })
            .sum()
    }

    /// Ids currently holding an `InFlight` phase across shards, for tests.
    #[cfg(test)]
    fn in_flight_states(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| {
                shard
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .states
                    .values()
                    .filter(|phase| matches!(phase, ReplayPhase::InFlight { .. }))
                    .count()
            })
            .sum()
    }
}

#[derive(Clone, Copy)]
enum ReservationState {
    Pending,
    Committed,
}

struct ReplayReservation<'a> {
    cache: &'a ReplayCache,
    id: [u8; 32],
    state: ReservationState,
}

impl ReplayReservation<'_> {
    fn commit(mut self) {
        self.state = ReservationState::Committed;
    }
}

impl Drop for ReplayReservation<'_> {
    fn drop(&mut self) {
        if matches!(self.state, ReservationState::Committed) {
            return;
        }
        // Locks only this id's shard, not the whole cache.
        self.cache.release(self.id);
    }
}

/// Relay buffer large enough for one maximum-size inner TLS record, including
/// its five-byte header.
const RELAY_BUFFER_LEN: usize = 16_384 + 256 + 5;
/// Room every relay direction starts with.
///
/// Idle keep-alive sockets, small exchanges, and cover probes (a scanner opens
/// many) relay less than this in total, so they never need the full buffer. A
/// direction grows to [`RELAY_BUFFER_LEN`] once the bytes it has relayed reach
/// this starting size — segment-paced arrivals (no single read filling this
/// buffer) must not pin a bulk direction at the small size, and the small
/// size must be left behind within the first flight, not after a full record.
const RELAY_BUFFER_START: usize = 4_096;
/// Copy buffer for a post-raw Vision direction that stays on the async copy.
///
/// The direction grows to this size once after it relays
/// [`RAW_FALLBACK_GROW_THRESHOLD`] bytes. Tiny flows never grow. The worst
/// case stays bounded by the connection semaphore: at most two directions
/// per admitted connection, so two times `max_connections` times 64 KiB.
const RAW_FALLBACK_RELAY_BUFFER_LEN: usize = 64 * 1024;
/// Bytes a post-raw fallback direction relays before it grows to
/// [`RAW_FALLBACK_RELAY_BUFFER_LEN`].
const RAW_FALLBACK_GROW_THRESHOLD: u64 = 16 * 1024;
/// Raw post-handoff bytes one Vision direction must transfer before it is
/// promoted from async copy to an async `splice(2)` loop.
///
/// Idle keep-alive HTTPS connections and short exchanges stay on the async
/// path without consuming a splice permit, kernel pipe, or duplicated
/// descriptors. Bulk streams promote once they cross this threshold, and
/// one-way downloads only promote the download direction.
const SPLICE_PROMOTION_BYTES: u64 = 16 * 1024;
/// Bytes between splice-permit retries on the async copy after a missed
/// promotion.
///
/// A long-lived bulk flow that found no permit at promotion keeps copying
/// through the async path, but retries acquisition at this stride so it
/// promotes to `splice(2)` as soon as a permit frees instead of staying on
/// the copy path for the life of the flow.
const SPLICE_PROMOTION_RETRY_BYTES: u64 = 1024 * 1024;
/// Shortest interval between splice-permit retries on the async copy.
///
/// A slow flow that never reaches [`SPLICE_PROMOTION_RETRY_BYTES`] between
/// retries still promotes promptly: after a write, the copy retries when
/// this interval passed since the last try and bytes moved since. The
/// byte stride above remains the primary trigger for bulk flows.
const SPLICE_PROMOTION_RETRY_INTERVAL: Duration = Duration::from_millis(500);
/// Consecutive failed raw descriptor duplications before a Vision
/// direction demotes to the plain async copy for its remainder.
///
/// Transient failures (for example a brief `EMFILE`) still recover through
/// the promotion retry below. Persistent failures stop re-entering that
/// retry per chunk, which would otherwise churn fd duplication, logging,
/// and permit acquisition for the life of the direction.
const MAX_CONSECUTIVE_SPLICE_FD_ERRORS: u32 = 3;

/// Result of one accepted connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionOutcome {
    /// The connection was not authenticated and was forwarded to the cover.
    CoverForwarded,
    /// The peer closed or sent nothing before a plausible ClientHello.
    /// No cover connection was dialed.
    ClosedBeforeHello,
    /// The connection was not authenticated and was closed because the global
    /// cover concurrency limit was reached. The cover was not dialed and the
    /// probe receives no bytes.
    CoverLimited,
    /// The REALITY handshake succeeded but the authenticated connection limit
    /// was already in use.
    ConnectionLimited,
    /// The REALITY handshake succeeded and the VLESS command was observed.
    Authenticated {
        /// The VLESS command from the request.
        command: Command,
    },
    /// The relay reached its inactivity deadline and closed normally.
    ///
    /// This is not a failure: an unauthenticated cover probe that says
    /// nothing is expected to end this way.
    IdleClosed {
        /// Relay path that expired: `"cover"`.
        path: &'static str,
    },
}

/// Errors returned by the TLS server adapter.
#[derive(Debug, thiserror::Error)]
pub enum TlsServerError {
    /// The server configuration is invalid.
    #[error("invalid TLS server configuration: {reason}")]
    InvalidConfig {
        /// Why the configuration was rejected.
        reason: &'static str,
    },

    /// A bounded buffer could not be allocated.
    #[error("TLS server buffer allocation failed")]
    Allocation,

    /// The temporary Ed25519 certificate could not be generated or parsed.
    #[error("temporary REALITY certificate generation failed")]
    Certificate,

    /// HMAC initialization or output conversion failed.
    #[error("REALITY certificate HMAC failed")]
    Hmac,

    /// A network operation timed out.
    #[error("{stage} timed out")]
    Timeout {
        /// The operation that timed out.
        stage: &'static str,
    },

    /// An authenticated TCP request had no destination.
    #[error("authenticated VLESS TCP request has no destination")]
    MissingDestination,

    /// A TCP destination cannot be dialed.
    #[error("invalid TCP destination: {reason}")]
    InvalidDestination {
        /// Why the destination was rejected.
        reason: &'static str,
    },

    /// The VLESS user id did not match the configured user.
    #[error("VLESS user id is not authorized")]
    UnauthorizedUser,

    /// Another handshake with the same ClientHello completed first.
    #[error("authenticated ClientHello replay")]
    ReplayRejected,

    /// rustls rejected a configuration or handshake.
    #[error("rustls error: {0}")]
    Rustls(#[from] rustls::Error),

    /// The record-bounded TLS stream failed.
    #[error("TLS stream error: {0}")]
    TlsStream(#[from] TlsStreamError),

    /// A network or TLS stream I/O operation failed.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    /// The VLESS request was malformed or truncated.
    #[error("VLESS request error: {0}")]
    Vless(#[from] VlessError),

    /// The XUDP mux stream failed.
    #[error("XUDP mux error: {0}")]
    Xudp(#[from] MuxError),
}

/// Process-lifetime REALITY TLS server configuration.
pub struct TlsServerConfig {
    /// REALITY static X25519 private key, parsed once at startup. The raw
    /// seed is not retained: one representation cannot drift out of sync.
    static_key: agreement::PrivateKey,
    /// Configured REALITY short ids, decoded and zero-padded to 8 bytes.
    pub short_ids: Vec<[u8; 8]>,
    /// Accepted REALITY server names.
    pub server_names: Vec<String>,
    /// Minimum accepted client version.
    pub min_client_version: [u8; 3],
    /// Maximum accepted client version.
    pub max_client_version: [u8; 3],
    /// Optional client timestamp window.
    pub max_time_diff: Option<Duration>,
    /// Cover destination for unauthenticated connections.
    pub cover: NetLocation,
    /// Whether outbound TCP and XUDP dials may use loopback, private,
    /// link-local, unspecified, or otherwise non-global addresses. Defaults to
    /// false (fail-closed).
    pub allow_private_egress: bool,
    /// Timeout for ClientHello reads, cover setup, and the TLS handshake.
    pub handshake_timeout: Duration,
    /// Inactivity timeout for authenticated TCP relays.
    pub relay_idle_timeout: Duration,
    /// Kernel pipe capacity for each Vision splice direction.
    pub relay_pipe_size: usize,
    /// Maximum total ClientHello record size, including its five-byte header.
    pub max_client_hello_bytes: usize,
    /// The only authorized VLESS user id.
    pub user_id: [u8; 16],
    /// XUDP mux/UDP relay limits.
    pub xudp: XudpConfig,
    /// Process-wide XUDP session limiter shared by every mux stream.
    xudp_limiter: XudpSessionLimiter,
    provider: Arc<CryptoProvider>,
    session_storage: Arc<dyn rustls::server::StoresServerSessions>,
    certificate: TemporaryCertificate,
    /// Global cap on authenticated connections. The accept loop bounds
    /// unauthenticated handshakes separately, so a pre-auth flood cannot
    /// exhaust this permit pool.
    connection_permits: Arc<Semaphore>,
    /// Process-wide cap on blocking Vision splice tasks.
    ///
    /// `spawn_blocking` has no queue deadline; once Tokio's blocking pool is
    /// full, a handoff waits forever and the connection silently stops
    /// forwarding. Keep a reserve for cover relays and DNS, and fall back to
    /// the async copy path when this cap is reached.
    splice_permits: Arc<Semaphore>,
    /// Global and per-source cap on unauthenticated cover relays.
    cover_limiter: Arc<IpLimiter>,
    /// Process-wide admission counters.
    metrics: Arc<Metrics>,
    /// Sharded exact-replay filter for authenticated ClientHellos; each shard
    /// carries its own lock so handshakes only serialize within one shard.
    replay_cache: ReplayCache,
}

impl TlsServerConfig {
    /// Builds a server configuration and generates the process-lifetime
    /// Ed25519 certificate.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        private_key: [u8; 32],
        short_ids: Vec<String>,
        server_names: Vec<String>,
        min_client_version: [u8; 3],
        max_client_version: [u8; 3],
        max_time_diff: Option<Duration>,
        cover: NetLocation,
        handshake_timeout: Duration,
        max_client_hello_bytes: usize,
        user_id: [u8; 16],
    ) -> Result<Self, TlsServerError> {
        // N1: wipe this stack copy on every exit path (incl. the validation
        // returns below); only the parsed `static_key` copy is retained.
        let private_key = Zeroizing::new(private_key);
        if handshake_timeout.is_zero() {
            return Err(TlsServerError::InvalidConfig {
                reason: "handshake timeout must be non-zero",
            });
        }
        if handshake_timeout > MAX_HANDSHAKE_TIMEOUT {
            return Err(TlsServerError::InvalidConfig {
                reason: "handshake timeout exceeds the supported bound",
            });
        }
        if server_names.is_empty() {
            return Err(TlsServerError::InvalidConfig {
                reason: "server_names must be non-empty",
            });
        }
        if short_ids.is_empty() {
            return Err(TlsServerError::InvalidConfig {
                reason: "short_ids must be non-empty",
            });
        }
        // Array order is lexicographic, matching the big-endian numeric
        // order `version_value` uses during authentication.
        if min_client_version > max_client_version {
            return Err(TlsServerError::InvalidConfig {
                reason: "minimum client version exceeds the maximum",
            });
        }
        if max_time_diff.is_some_and(|window| window > MAX_TIMESTAMP_WINDOW) {
            return Err(TlsServerError::InvalidConfig {
                reason: "timestamp window exceeds the supported bound",
            });
        }
        if max_time_diff.is_some_and(|window| window.subsec_nanos() != 0) {
            return Err(TlsServerError::InvalidConfig {
                reason: "timestamp window must use whole seconds",
            });
        }
        if !(TLS_RECORD_HEADER_LEN..=TLS_RECORD_HEADER_LEN + MAX_RECORD_LEN)
            .contains(&max_client_hello_bytes)
        {
            return Err(TlsServerError::InvalidConfig {
                reason: "max ClientHello size is outside the TLS record bounds",
            });
        }
        if cover.port == 0 {
            return Err(TlsServerError::InvalidConfig {
                reason: "cover port must be non-zero",
            });
        }

        // Short ids are decoded once here so a malformed entry cannot make
        // every handshake fail after the process has started.
        let short_ids = short_ids
            .iter()
            .map(|short_id| decode_short_id(short_id.as_str()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| TlsServerError::InvalidConfig {
                reason: "short ids must be 2 to 16 hexadecimal characters",
            })?;

        let static_key =
            crate::reality::auth::parse_x25519_secret(&private_key[..]).map_err(|_| {
                TlsServerError::InvalidConfig {
                    reason: "REALITY private key is invalid",
                }
            })?;

        Ok(Self {
            static_key,
            short_ids,
            server_names,
            min_client_version,
            max_client_version,
            max_time_diff,
            cover,
            allow_private_egress: false,
            handshake_timeout,
            relay_idle_timeout: RELAY_IDLE_TIMEOUT,
            relay_pipe_size: DEFAULT_PIPE_SIZE,
            max_client_hello_bytes,
            user_id,
            xudp: XudpConfig::default(),
            xudp_limiter: XudpSessionLimiter::new(DEFAULT_MAX_GLOBAL_SESSIONS),
            provider: Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
            session_storage: Arc::new(rustls::server::NoServerSessionStorage {}),
            certificate: TemporaryCertificate::generate()?,
            connection_permits: Arc::new(Semaphore::new(Semaphore::MAX_PERMITS)),
            splice_permits: Arc::new(Semaphore::new(Semaphore::MAX_PERMITS)),
            cover_limiter: Arc::new(IpLimiter::new(COVER_MAX_CONCURRENCY, COVER_MAX_PER_IP)),
            metrics: Arc::new(Metrics::default()),
            replay_cache: ReplayCache::with_capacity(max_time_diff, REPLAY_CACHE_CAPACITY),
        })
    }

    /// Overrides the XUDP mux limits used for `Command::Mux` connections.
    #[must_use]
    pub fn with_xudp(mut self, xudp: XudpConfig) -> Self {
        self.xudp = xudp;
        self
    }

    /// Allows or denies loopback, private, link-local, unspecified, and other
    /// non-global target dials for TCP and XUDP. Private egress is disabled by
    /// default (fail-closed).
    #[must_use]
    pub fn with_allow_private_egress(mut self, allow_private_egress: bool) -> Self {
        self.allow_private_egress = allow_private_egress;
        self
    }

    /// Returns the process-wide admission counters.
    #[must_use]
    pub fn metrics(&self) -> Arc<Metrics> {
        Arc::clone(&self.metrics)
    }

    /// Returns the process-wide XUDP limiter for diagnostics.
    #[must_use]
    pub fn xudp_limiter(&self) -> XudpSessionLimiter {
        self.xudp_limiter.clone()
    }

    /// Overrides the authenticated connection limiter.
    ///
    /// The accept loop holds a separate, smaller pre-auth permit until the
    /// REALITY ClientHello is classified. This semaphore is acquired only
    /// after authentication, so unauthenticated half-open connections cannot
    /// consume the VPN's data-path capacity.
    #[must_use]
    pub fn with_connection_limiter(mut self, permits: Arc<Semaphore>) -> Self {
        self.connection_permits = permits;
        self
    }

    /// Overrides the process-wide blocking splice task limit.
    #[must_use]
    pub fn with_splice_limiter(mut self, permits: Arc<Semaphore>) -> Self {
        self.splice_permits = permits;
        self
    }

    /// Overrides the bounded exact-replay cache capacity.
    #[must_use]
    pub fn with_replay_capacity(mut self, capacity: usize) -> Self {
        self.replay_cache = ReplayCache::with_capacity(self.max_time_diff, capacity);
        self
    }

    /// Overrides the process-wide XUDP session limiter.
    #[must_use]
    pub fn with_xudp_limiter(mut self, limiter: XudpSessionLimiter) -> Self {
        self.xudp_limiter = limiter;
        self
    }

    /// Overrides the inactivity timeout for authenticated TCP relays.
    ///
    /// The value is stored as given: a zero timeout is not clamped here, so
    /// a relay built with it expires immediately. Production config rejects
    /// `idle_timeout_ms` below 1000 ms before this builder is reached; only
    /// direct (test) callers can pass a smaller value.
    #[must_use]
    pub fn with_relay_idle_timeout(mut self, timeout: Duration) -> Self {
        self.relay_idle_timeout = timeout;
        self
    }

    /// Overrides the kernel pipe capacity for Vision splice directions.
    #[must_use]
    pub fn with_relay_pipe_size(mut self, pipe_size: usize) -> Self {
        self.relay_pipe_size = pipe_size;
        self
    }

    fn reality_config(&self) -> RealityAuthConfig<'_> {
        RealityAuthConfig {
            static_key: &self.static_key,
            short_ids: &self.short_ids,
            server_names: &self.server_names,
            min_client_version: self.min_client_version,
            max_client_version: self.max_client_version,
            max_time_diff: self.max_time_diff,
        }
    }

    /// Returns the number of unauthenticated cover relays still in flight.
    #[must_use]
    pub fn cover_inflight(&self) -> usize {
        COVER_MAX_CONCURRENCY.saturating_sub(self.cover_limiter.available_permits())
    }

    fn replay_reserve(&self, id: [u8; 32]) -> Option<ReplayReservation<'_>> {
        if !self.replay_cache.try_reserve(id) {
            return None;
        }
        Some(ReplayReservation {
            cache: &self.replay_cache,
            id,
            state: ReservationState::Pending,
        })
    }

    /// Returns the outcome of recording this completed ClientHello.
    fn replay_insert(&self, id: [u8; 32], timestamp: u32) -> ReplayInsert {
        self.replay_cache.insert(id, timestamp)
    }

    /// Returns a consistent snapshot of the replay cache for the counter line.
    #[must_use]
    pub fn replay_stats(&self) -> ReplayStats {
        self.replay_cache.stats(Instant::now())
    }

    fn signed_certificate(&self, auth_key: &[u8; 32]) -> Result<Vec<u8>, TlsServerError> {
        let mut certificate = self.certificate.certificate_der.clone();
        let signature_offset = certificate
            .len()
            .checked_sub(64)
            .ok_or(TlsServerError::Certificate)?;
        let signature = hmac_signature(auth_key, &self.certificate.public_key)?;
        certificate[signature_offset..].copy_from_slice(&signature);
        Ok(certificate)
    }

    fn build_server_config(
        &self,
        auth_key: &[u8; 32],
    ) -> Result<rustls::ServerConfig, TlsServerError> {
        let certificate = self.signed_certificate(auth_key)?;
        let chain = vec![CertificateDer::from(certificate)];
        // The Ed25519 key and certificate are generated together once at
        // startup. Only the certificate signature changes per connection, so
        // reusing the parsed signing key avoids a private-key parse and an
        // Ed25519 sign/verify `keys_match` on every handshake.
        let certified = CertifiedKey::new(chain, Arc::clone(&self.certificate.signing_key));

        let mut config = rustls::ServerConfig::builder_with_provider(self.provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(TlsServerError::Rustls)?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
        // Stock REALITY does not issue TLS 1.3 session tickets. Disabling them
        // avoids extra post-handshake records and keeps the authenticated
        // flight closer to the cover; replacing the default 256-entry session
        // cache avoids keeping an unused cache alive for every connection.
        config.send_tls13_tickets = 0;
        config.session_storage = Arc::clone(&self.session_storage);
        Ok(config)
    }
}

/// Ed25519 signing key that ignores the client's `signature_algorithms` list.
///
/// The native client fingerprint does not offer Ed25519, but REALITY still
/// sends an Ed25519 temporary certificate and accepts its CertificateVerify
/// signature. Rustls normally rejects this with
/// `NoSignatureSchemesInCommon`, so force the scheme.
#[derive(Debug)]
struct RealitySigningKey {
    inner: Arc<dyn SigningKey>,
}

impl SigningKey for RealitySigningKey {
    fn choose_scheme(&self, _offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        self.inner.choose_scheme(&[SignatureScheme::ED25519])
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        self.inner.public_key()
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.inner.algorithm()
    }
}

impl fmt::Debug for TlsServerConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TlsServerConfig")
            .field("private_key", &"<redacted>")
            .field("short_ids", &"<redacted>")
            .field("server_names", &self.server_names)
            .field("min_client_version", &self.min_client_version)
            .field("max_client_version", &self.max_client_version)
            .field("max_time_diff", &self.max_time_diff)
            .field("cover", &self.cover)
            .field("allow_private_egress", &self.allow_private_egress)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("relay_idle_timeout", &self.relay_idle_timeout)
            .field("relay_pipe_size", &self.relay_pipe_size)
            .field("max_client_hello_bytes", &self.max_client_hello_bytes)
            .field("xudp", &self.xudp)
            .field("xudp_limiter", &self.xudp_limiter)
            .field("cover_max_concurrency", &COVER_MAX_CONCURRENCY)
            .field("cover_max_per_ip", &COVER_MAX_PER_IP)
            .field("splice_available", &self.splice_permits.available_permits())
            .finish()
    }
}

struct TemporaryCertificate {
    certificate_der: Vec<u8>,
    public_key: [u8; 32],
    signing_key: Arc<dyn SigningKey>,
}

impl TemporaryCertificate {
    fn generate() -> Result<Self, TlsServerError> {
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)
            .map_err(|_| TlsServerError::Certificate)?;
        let params = rcgen::CertificateParams::new(Vec::<String>::new())
            .map_err(|_| TlsServerError::Certificate)?;
        let certificate = params
            .self_signed(&key_pair)
            .map_err(|_| TlsServerError::Certificate)?;
        let public_key = key_pair
            .public_key_raw()
            .try_into()
            .map_err(|_| TlsServerError::Certificate)?;
        let private_key_der = Zeroizing::new(key_pair.serialize_der());
        let parsed = PrivatePkcs8KeyDer::from(private_key_der.to_vec());
        let inner = rustls::crypto::aws_lc_rs::sign::any_eddsa_type(&parsed)
            .map_err(TlsServerError::Rustls)?;

        Ok(Self {
            certificate_der: certificate.der().to_vec(),
            public_key,
            signing_key: Arc::new(RealitySigningKey { inner }),
        })
    }
}

// Accepted residual (review B1; AGENTS.md golden-rule deviation recorded):
// aws-lc-rs 1.18's safe HMAC API has no fallible path -- `Key::try_new` and
// `Context::try_sign` are private, and `sign_to_buffer` still requires a
// `Key` built by the panicking `Key::new` plus the panicking
// `Context::update`. So `Key::new`/`sign` panic if HMAC_Init_ex/Update/Final
// fails, where the removed `hmac` crate returned `Err`. Input cannot trigger
// that here: the algorithm is the constant HMAC_SHA512, `auth_key` is typed
// `[u8; 32]` (the HKDF output from `authenticate`), and the message is the
// fixed 32-byte temporary-certificate public key. Only a local aws-lc
// failure (e.g. allocation/init) panics, unwinding one handshake task; the
// workspace sets no `panic = "abort"`. `TlsServerError::Hmac` below now only
// covers the tag conversion, unreachable for a 64-byte SHA-512 tag. The
// client verify site (`reality/client.rs`) carries the mirror note.
fn hmac_signature(auth_key: &[u8; 32], public_key: &[u8; 32]) -> Result<[u8; 64], TlsServerError> {
    let key = hmac::Key::new(hmac::HMAC_SHA512, auth_key);
    hmac::sign(&key, public_key)
        .as_ref()
        .try_into()
        .map_err(|_| TlsServerError::Hmac)
}

/// A stream that serves a prefix buffer before reading from the underlying
/// socket. Used to replay the already-consumed ClientHello record to rustls.
pub type ReplayStream = PrependStream<TcpStream>;

/// Handles one accepted TCP connection without a pre-auth permit.
///
/// This is the compatibility entry point used by tests and embedders. The
/// production accept loop uses [`handle_connection_admitted`] so a pre-auth
/// flood is bounded separately from authenticated capacity.
pub async fn handle_connection(
    stream: TcpStream,
    config: Arc<TlsServerConfig>,
) -> Result<ConnectionOutcome, TlsServerError> {
    handle_connection_admitted(stream, config, None).await
}

/// Handles one accepted TCP connection.
///
/// `preauth` is held until the ClientHello is classified *and* the next permit
/// is acquired: an authenticated connection takes a connection permit first, an
/// unauthenticated probe takes the cover permit before releasing `preauth`, and
/// a probe that closed before sending anything releases it without a dial. The
/// drain loop can therefore never observe the pre-auth count at zero while a
/// cover relay is about to start.
pub async fn handle_connection_admitted(
    mut stream: TcpStream,
    config: Arc<TlsServerConfig>,
    preauth: Option<IpPermit>,
) -> Result<ConnectionOutcome, TlsServerError> {
    let read = read_client_hello_record(&mut stream, &config).await?;
    let payload = match read {
        ClientHelloRead::SingleRecord(record) => ClientHelloPayload::Single(record),
        ClientHelloRead::Complete { record, wire } => {
            ClientHelloPayload::Assembled { record, wire }
        }
        ClientHelloRead::Forward {
            prefix,
            complete_hello,
        } => {
            if prefix.is_empty() {
                drop(preauth);
                return Ok(ConnectionOutcome::ClosedBeforeHello);
            }
            return forward_to_cover(stream, &prefix, complete_hello, preauth, &config).await;
        }
    };
    let auth = match ClientHello::parse(payload.record()) {
        Ok(hello) => match authenticate(&hello, &config.reality_config()) {
            Ok(auth) => match config.replay_reserve(auth.session_id) {
                Some(reservation) => Some((auth, reservation)),
                None => {
                    // A client that reuses ClientHello material lands here, and
                    // it is the case an operator needs to see: the tunnel looks
                    // down while the server only logs that the probe went to the
                    // cover. Guessing a valid session id is infeasible, so this
                    // is not scanning noise.
                    config.metrics.record_replay_rejected();
                    tracing::debug!("authenticated ClientHello replay; forwarding to cover");
                    None
                }
            },
            Err(error) => {
                record_auth_error(&config.metrics, &error);
                tracing::debug!(%error, "REALITY authentication failed; forwarding to cover");
                None
            }
        },
        Err(error) => {
            config
                .metrics
                .record_auth_failure(AuthFailureReason::ParseFailed);
            tracing::debug!(%error, "ClientHello parse failed; forwarding to cover");
            None
        }
    };

    match auth {
        Some((auth, reservation)) => {
            let permit = match Arc::clone(&config.connection_permits).try_acquire_owned() {
                Ok(permit) => permit,
                Err(_) => {
                    config.metrics.record_connection_limit();
                    tracing::debug!("authenticated connection limit reached; closing");
                    return Ok(ConnectionOutcome::ConnectionLimited);
                }
            };
            drop(preauth);
            handle_authenticated(
                stream,
                payload.into_record(),
                auth,
                &config,
                permit,
                reservation,
            )
            .await
        }
        None => {
            let wire = payload.into_wire();
            forward_to_cover(stream, &wire, true, preauth, &config).await
        }
    }
}

/// Maps an `AuthError` to its low-cardinality counter reason. Internal
/// crypto/config errors land in `Other`; nothing peer-controlled is logged.
fn auth_failure_reason(error: &AuthError) -> AuthFailureReason {
    match error {
        AuthError::Tls13Required => AuthFailureReason::Tls13Required,
        AuthError::ServerNameMismatch => AuthFailureReason::ServerNameMismatch,
        AuthError::InvalidSessionId => AuthFailureReason::InvalidSessionId,
        AuthError::MissingKeyShare | AuthError::InvalidKeyShareLength { .. } => {
            AuthFailureReason::KeyShareInvalid
        }
        AuthError::KeyAgreement => AuthFailureReason::KeyAgreementFailed,
        AuthError::DecryptFailed | AuthError::InvalidPlaintext => AuthFailureReason::DecryptFailed,
        AuthError::UnsupportedClientVersion => AuthFailureReason::UnsupportedClientVersion,
        AuthError::Clock | AuthError::TimestampOutOfRange => AuthFailureReason::TimestampOutOfRange,
        AuthError::UnknownShortId => AuthFailureReason::UnknownShortId,
        AuthError::InvalidClientHello => AuthFailureReason::ParseFailed,
        AuthError::KeyDerivation
        | AuthError::CipherInit
        | AuthError::Allocation
        | AuthError::InvalidConfig => AuthFailureReason::Other,
    }
}

fn record_auth_error(metrics: &Metrics, error: &AuthError) {
    metrics.record_auth_failure(auth_failure_reason(error));
}

/// Owns the ClientHello bytes until authentication decides between the TLS
/// handshake and cover forwarding, avoiding a buffer clone on the common
/// single-record path.
enum ClientHelloPayload {
    Single(Vec<u8>),
    Assembled { record: Vec<u8>, wire: Vec<u8> },
}

impl ClientHelloPayload {
    fn record(&self) -> &[u8] {
        match self {
            Self::Single(record) => record,
            Self::Assembled { record, .. } => record,
        }
    }

    fn into_record(self) -> Vec<u8> {
        match self {
            Self::Single(record) => record,
            Self::Assembled { record, .. } => record,
        }
    }

    fn into_wire(self) -> Vec<u8> {
        match self {
            Self::Single(wire) => wire,
            Self::Assembled { wire, .. } => wire,
        }
    }
}

/// Result of reading the initial bytes from a connection.
enum ClientHelloRead {
    /// A single TLS record carried the complete ClientHello. The same buffer
    /// serves parsing, rustls, or cover forwarding with no clone.
    SingleRecord(Vec<u8>),
    /// A fragmented ClientHello was assembled across multiple records.
    /// `record` is a normalized single-record form for the parser/rustls;
    /// `wire` is the original bytes to forward byte-for-byte if authentication
    /// fails.
    Complete { record: Vec<u8>, wire: Vec<u8> },
    /// The peer did not send a plausible, complete ClientHello. Forward the
    /// bytes already read (possibly only the five-byte header) to the cover,
    /// then relay the rest byte-for-byte.
    ///
    /// The prefix may be empty, which means the peer closed or sent nothing
    /// before a plausible ClientHello; the caller then returns
    /// [`ConnectionOutcome::ClosedBeforeHello`] without dialing the cover.
    ///
    /// `complete_hello` is set only when the assembled handshake message is
    /// complete but carries trailing bytes. The caller passes it as the
    /// cover-limit alert gate, so a fragmented complete ClientHello answers
    /// exactly like the single-record form.
    Forward {
        prefix: Vec<u8>,
        complete_hello: bool,
    },
}

impl ClientHelloRead {
    fn forward_incomplete(prefix: Vec<u8>) -> Self {
        Self::Forward {
            prefix,
            complete_hello: false,
        }
    }

    fn forward_complete(prefix: Vec<u8>) -> Self {
        Self::Forward {
            prefix,
            complete_hello: true,
        }
    }
}

fn is_plausible_tls_record_header(header: &[u8; TLS_RECORD_HEADER_LEN]) -> bool {
    header[0] == 0x16 && header[1] == 0x03 && matches!(header[2], 0x01 | 0x03)
}

/// Reads the initial TLS record.
///
/// A non-TLS prefix or an over-limit record is returned immediately so a
/// prober sees the cover respond instead of beam waiting for a body that will
/// never arrive. If the peer stalls or closes mid-record, the bytes already
/// received are forwarded to the cover too.
enum NextRecordRead {
    Complete(Vec<u8>),
    Partial(Vec<u8>),
}

/// Reads one complete TLS record under the shared pre-auth deadline.
///
/// A timeout, EOF, invalid header, or over-limit record returns the bytes read
/// so far as `Partial`; the caller forwards them to the cover.
async fn read_next_record<R>(
    stream: &mut R,
    deadline: Instant,
    max_total: usize,
) -> Result<NextRecordRead, TlsServerError>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; TLS_RECORD_HEADER_LEN];
    let mut filled = 0usize;
    while filled < header.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(NextRecordRead::Partial(header[..filled].to_vec()));
        }
        let read = match timeout(remaining, stream.read(&mut header[filled..])).await {
            Err(_) => return Ok(NextRecordRead::Partial(header[..filled].to_vec())),
            Ok(read) => read,
        };
        match read {
            Ok(0) => return Ok(NextRecordRead::Partial(header[..filled].to_vec())),
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(TlsServerError::Io(error)),
        }
    }

    let record_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    let total = TLS_RECORD_HEADER_LEN.saturating_add(record_len);
    if !is_plausible_tls_record_header(&header) || record_len > MAX_RECORD_LEN || total > max_total
    {
        return Ok(NextRecordRead::Partial(header.to_vec()));
    }

    let mut record = Vec::new();
    record
        .try_reserve_exact(total)
        .map_err(|_| TlsServerError::Allocation)?;
    record.extend_from_slice(&header);
    record.resize(total, 0);
    let mut filled = TLS_RECORD_HEADER_LEN;
    while filled < total {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            record.truncate(filled);
            return Ok(NextRecordRead::Partial(record));
        }
        let read = match timeout(remaining, stream.read(&mut record[filled..])).await {
            Err(_) => {
                record.truncate(filled);
                return Ok(NextRecordRead::Partial(record));
            }
            Ok(read) => read,
        };
        match read {
            Ok(0) => {
                record.truncate(filled);
                return Ok(NextRecordRead::Partial(record));
            }
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(TlsServerError::Io(error)),
        }
    }
    Ok(NextRecordRead::Complete(record))
}

async fn read_client_hello_record<R>(
    stream: &mut R,
    config: &TlsServerConfig,
) -> Result<ClientHelloRead, TlsServerError>
where
    R: AsyncRead + Unpin,
{
    // One absolute deadline covers both the five-byte header and the declared
    // body. Per-read timeouts would let a patient peer hold a pre-auth slot for
    // twice the configured handshake budget.
    let deadline = Instant::now() + config.handshake_timeout.min(PREAUTH_HANDSHAKE_TIMEOUT);
    read_client_hello_record_with_limits(stream, deadline, config.max_client_hello_bytes).await
}

async fn read_client_hello_record_with_limits<R>(
    stream: &mut R,
    deadline: Instant,
    max_client_hello_bytes: usize,
) -> Result<ClientHelloRead, TlsServerError>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; TLS_RECORD_HEADER_LEN];
    let mut filled = 0usize;

    while filled < header.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(ClientHelloRead::forward_incomplete(
                header[..filled].to_vec(),
            ));
        }
        let read = match timeout(remaining, stream.read(&mut header[filled..])).await {
            Err(_) => {
                return Ok(ClientHelloRead::forward_incomplete(
                    header[..filled].to_vec(),
                ));
            }
            Ok(read) => read,
        };
        match read {
            Ok(0) => {
                return Ok(ClientHelloRead::forward_incomplete(
                    header[..filled].to_vec(),
                ));
            }
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(TlsServerError::Io(error)),
        }
    }

    // HTTP, SSH, random junk, and records too large for the configured bound
    // are not ClientHellos. Give the cover the header now; the client may
    // already have sent more bytes and the splice will carry them.
    let record_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    let total = TLS_RECORD_HEADER_LEN.saturating_add(record_len);
    if !is_plausible_tls_record_header(&header) || total > max_client_hello_bytes {
        return Ok(ClientHelloRead::forward_incomplete(header.to_vec()));
    }

    let mut record = Vec::new();
    record
        .try_reserve_exact(total)
        .map_err(|_| TlsServerError::Allocation)?;
    record.extend_from_slice(&header);
    record.resize(total, 0);
    filled = TLS_RECORD_HEADER_LEN;

    while filled < total {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            record.truncate(filled);
            return Ok(ClientHelloRead::forward_incomplete(record));
        }
        let read = match timeout(remaining, stream.read(&mut record[filled..])).await {
            Err(_) => {
                record.truncate(filled);
                return Ok(ClientHelloRead::forward_incomplete(record));
            }
            Ok(read) => read,
        };
        match read {
            Ok(0) => {
                record.truncate(filled);
                return Ok(ClientHelloRead::forward_incomplete(record));
            }
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(TlsServerError::Io(error)),
        }
    }

    let first_body_len = record.len() - TLS_RECORD_HEADER_LEN;
    // Fast path: the common one-record ClientHello needs no assembly or copy.
    if first_body_len >= TLS_HANDSHAKE_HEADER_LEN
        && let Ok(message_len) = client_hello_message_len(&record[TLS_RECORD_HEADER_LEN..])
        && first_body_len >= message_len
    {
        return Ok(ClientHelloRead::SingleRecord(record));
    }

    // A ClientHello may span several TLS records, and even its four-byte
    // handshake header may be split. Assemble under the same absolute
    // deadline, with independent logical-message and wire bounds.
    let wire_limit = max_client_hello_bytes
        .saturating_add(MAX_CLIENT_HELLO_RECORDS.saturating_sub(1) * TLS_RECORD_HEADER_LEN);
    let mut wire = record;
    let mut handshake = wire[TLS_RECORD_HEADER_LEN..].to_vec();
    let mut records_seen = 1usize;
    let mut target_len = TLS_HANDSHAKE_HEADER_LEN;

    loop {
        while handshake.len() < target_len {
            if records_seen >= MAX_CLIENT_HELLO_RECORDS {
                return Ok(ClientHelloRead::forward_incomplete(wire));
            }
            let max_total = wire_limit.saturating_sub(wire.len());
            match read_next_record(stream, deadline, max_total).await? {
                NextRecordRead::Complete(next) => {
                    handshake.extend_from_slice(&next[TLS_RECORD_HEADER_LEN..]);
                    wire.extend_from_slice(&next);
                    records_seen += 1;
                }
                NextRecordRead::Partial(partial) => {
                    wire.extend_from_slice(&partial);
                    return Ok(ClientHelloRead::forward_incomplete(wire));
                }
            }
        }

        if target_len == TLS_HANDSHAKE_HEADER_LEN {
            let Ok(message_len) = client_hello_message_len(&handshake) else {
                return Ok(ClientHelloRead::forward_incomplete(wire));
            };
            // The normalized record must fit the configured logical bound.
            if TLS_RECORD_HEADER_LEN.saturating_add(message_len) > max_client_hello_bytes {
                return Ok(ClientHelloRead::forward_incomplete(wire));
            }
            target_len = message_len;
        }

        if handshake.len() > target_len {
            // Extra bytes after the ClientHello are not silently discarded.
            // The handshake message itself is complete, so this counts as a
            // complete ClientHello for the cover-limit alert gate.
            return Ok(ClientHelloRead::forward_complete(wire));
        }
        if handshake.len() == target_len {
            break;
        }
    }

    let mut normalized = Vec::new();
    normalized
        .try_reserve_exact(TLS_RECORD_HEADER_LEN.saturating_add(target_len))
        .map_err(|_| TlsServerError::Allocation)?;
    normalized.extend_from_slice(&wire[..3]);
    normalized.extend_from_slice(&(target_len as u16).to_be_bytes());
    normalized.extend_from_slice(&handshake[..target_len]);

    Ok(ClientHelloRead::Complete {
        record: normalized,
        wire,
    })
}

/// Slice-backed reader used by the ClientHello assembler fuzz target.
#[cfg(feature = "fuzz")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FuzzReadMode {
    Slice,
    StallHeader,
    StallBody,
}

#[cfg(feature = "fuzz")]
struct FuzzReader<'a> {
    data: &'a [u8],
    offset: usize,
    mode: FuzzReadMode,
}

#[cfg(feature = "fuzz")]
impl AsyncRead for FuzzReader<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.mode {
            FuzzReadMode::StallHeader if this.offset == 0 => Poll::Pending,
            FuzzReadMode::StallBody if this.offset == TLS_RECORD_HEADER_LEN => Poll::Pending,
            _ => {
                let remaining = this.data.len().saturating_sub(this.offset);
                let count = remaining.min(buf.remaining());
                buf.put_slice(&this.data[this.offset..this.offset + count]);
                this.offset += count;
                Poll::Ready(Ok(()))
            }
        }
    }
}

/// Test-only entry point for the ClientHello assembler fuzz target.
///
/// This is compiled only with the `fuzz` feature and is not part of the
/// production API. It exercises multi-record assembly, the cover-prefix
/// invariants, and both header and body read timeouts without opening a
/// socket. Every input runs twice: once with the budget the record header
/// suggests, and once at the production cap, so the cap path is not left to
/// the derived value.
#[cfg(feature = "fuzz")]
#[doc(hidden)]
pub fn fuzz_client_hello_assembler(data: &[u8]) {
    thread_local! {
        static RUNTIME: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("fuzz runtime");
    }

    let mode = if data.first() == Some(&0xfe) {
        FuzzReadMode::StallHeader
    } else if data.len() >= 6
        && data[0] == 0x16
        && data[1] == 0x03
        && matches!(data[2], 0x01 | 0x03)
        && u16::from_be_bytes([data[3], data[4]]) > 0
        && data[5] == 0xfe
    {
        FuzzReadMode::StallBody
    } else {
        FuzzReadMode::Slice
    };

    let declared = data.get(..2).map_or(0, |bytes| {
        usize::from(u16::from_be_bytes([bytes[0], bytes[1]]))
    });
    let max_client_hello_bytes = TLS_RECORD_HEADER_LEN + declared % (MAX_RECORD_LEN + 1);
    let deadline = if mode == FuzzReadMode::Slice {
        Instant::now() + PREAUTH_HANDSHAKE_TIMEOUT
    } else {
        // One millisecond is enough for the tokio timer to fire; the fuzz
        // target spends this time only for inputs carrying a stall marker.
        Instant::now() + Duration::from_millis(1)
    };

    RUNTIME.with(|runtime| {
        for budget in [
            max_client_hello_bytes,
            TLS_RECORD_HEADER_LEN + MAX_RECORD_LEN,
        ] {
            let mut reader = FuzzReader {
                data,
                offset: 0,
                mode,
            };
            let result = runtime.block_on(read_client_hello_record_with_limits(
                &mut reader,
                deadline,
                budget,
            ));
            match result {
                Ok(ClientHelloRead::SingleRecord(wire))
                | Ok(ClientHelloRead::Complete { wire, .. }) => {
                    assert!(
                        data.starts_with(&wire),
                        "complete wire must be an input prefix"
                    );
                }
                Ok(ClientHelloRead::Forward { prefix, .. }) => {
                    assert!(
                        data.starts_with(&prefix),
                        "forward prefix must be an input prefix"
                    );
                }
                Err(_) => {}
            }
        }
    });
}

/// Returns whether a VLESS flow value is supported.
///
/// Stock accepts an absent or explicitly empty flow (no Vision) and rejects
/// unknown non-empty values.
fn is_supported_flow(flow: Option<&str>) -> bool {
    flow.is_none_or(|flow| flow.is_empty() || flow == crate::vless::VISION_FLOW)
}

/// Returns the account UUID used for lookup.
///
/// Bytes 6-7 of the wire UUID carry `vlessRoute` and are zeroed before
/// matching the account; they are not part of the identity. The raw bytes
/// are still used as the Vision request prefix.
fn account_id(user_id: &[u8; 16]) -> [u8; 16] {
    let mut account = *user_id;
    account[6] = 0;
    account[7] = 0;
    account
}

async fn handle_authenticated(
    stream: TcpStream,
    record: Vec<u8>,
    auth: Auth,
    config: &TlsServerConfig,
    _connection_permit: OwnedSemaphorePermit,
    reservation: ReplayReservation<'_>,
) -> Result<ConnectionOutcome, TlsServerError> {
    // One absolute deadline covers TLS, VLESS request parsing, response
    // writes, the initial body write, and the destination dial. Per-stage
    // timeouts let a slow client hold a connection permit for several times
    // the configured handshake budget.
    let deadline = tokio::time::Instant::now() + config.handshake_timeout;
    let server_config = Arc::new(config.build_server_config(&auth.auth_key)?);
    let connection =
        rustls::ServerConnection::new(server_config).map_err(TlsServerError::Rustls)?;
    let mut tls = timeout_at(deadline, TlsStream::accept(stream, connection, record))
        .await
        .map_err(|_| TlsServerError::Timeout {
            stage: "TLS handshake",
        })??;

    // Record the replay only after the TLS Finished proves the peer holds the
    // client's keys. Insertion is first-wins: concurrent copies may pass the
    // reservation gate, but only the handshake that reaches Finished first is
    // served. This preserves the legitimate client's race while rejecting a
    // duplicate that also completed before the cache insert.
    match config.replay_insert(auth.session_id, auth.timestamp) {
        ReplayInsert::Inserted => {
            reservation.commit();
        }
        ReplayInsert::Duplicate => {
            // The only post-handshake duplicate signal an operator can act on:
            // a ClientHello that completed TLS but lost the first-wins race.
            // Pre-reservation duplicates are forwarded to the cover and are not
            // counted here.
            config.metrics.record_replay_rejected();
            tracing::debug!("authenticated ClientHello replay after handshake");
            return Err(TlsServerError::ReplayRejected);
        }
        ReplayInsert::Full => {
            // The cache is at its configured bound. This is a capacity event,
            // not evidence that the client reused a handshake; count it
            // separately so an operator can tell the two apart.
            config.metrics.record_replay_rejected();
            config.metrics.record_replay_cache_full();
            tracing::debug!("replay cache full; closing authenticated connection");
            return Err(TlsServerError::ReplayRejected);
        }
    }

    let request = timeout_at(deadline, read_vless_request(&mut tls))
        .await
        .map_err(|_| TlsServerError::Timeout {
            stage: "VLESS request read",
        })??;
    if !bool::from(account_id(&request.user_id).ct_eq(&account_id(&config.user_id))) {
        return Err(TlsServerError::UnauthorizedUser);
    }
    // Stock rejects an unknown flow instead of silently treating the body as
    // unframed bytes. A typo would otherwise corrupt every destination read.
    if !request.flow_allowed {
        return Err(VlessError::UnsupportedFlow.into());
    }
    match request.command {
        Command::Tcp => {
            let destination = request
                .destination
                .ok_or(TlsServerError::MissingDestination)?;
            // Push destinations keep the client socket alive with server-side
            // keepalive probes so carrier CGNAT state survives deep Doze.
            #[cfg(unix)]
            apply_push_keepalive(tls.as_raw_fd(), destination.port);
            let dial_budget = deadline
                .saturating_duration_since(tokio::time::Instant::now())
                .min(MAX_DIAL_TIMEOUT);
            let target = dial(&destination, dial_budget, config.allow_private_egress).await?;

            timeout_at(deadline, tls.write_all(&ResponseHeader::new().to_bytes()))
                .await
                .map_err(|_| TlsServerError::Timeout {
                    stage: "VLESS response write",
                })??;

            let relay_idle_timeout =
                relay_idle_timeout_for_port(config.relay_idle_timeout, destination.port);
            if request.vision {
                let rng = SmallRng::seed_from_u64(vision_seed());
                let vision = VisionStream::new(tls, request.user_id, request.body, rng);
                relay_vision(
                    vision,
                    target,
                    relay_idle_timeout,
                    config.relay_pipe_size,
                    Arc::clone(&config.splice_permits),
                    Arc::clone(&config.metrics),
                )
                .await?;
            } else {
                tls.enable_bulk_reads();
                let mut target = target;
                if !request.body.is_empty() {
                    timeout_at(deadline, target.write_all(&request.body))
                        .await
                        .map_err(|_| TlsServerError::Timeout {
                            stage: "initial VLESS body write",
                        })??;
                }
                relay_bidirectional(
                    tls,
                    target,
                    relay_idle_timeout,
                    Some(config.metrics.as_ref()),
                )
                .await?;
            }

            Ok(ConnectionOutcome::Authenticated {
                command: Command::Tcp,
            })
        }
        Command::Udp => {
            // Legacy VLESS UDP (`Command::Udp`) is not served. A zero-port
            // destination never reaches this arm: the header parser rejects
            // it as an invalid destination. Like `Command::Rvs` below,
            // answer the documented response and close instead of leaving
            // the peer to time out on a missing reply; clients use XUDP mux
            // streams for UDP.
            timeout_at(deadline, tls.write_all(&ResponseHeader::new().to_bytes()))
                .await
                .map_err(|_| TlsServerError::Timeout {
                    stage: "VLESS response write",
                })??;
            tracing::debug!(
                "authenticated VLESS UDP (legacy) is unsupported; answered and closing"
            );
            Ok(ConnectionOutcome::Authenticated {
                command: Command::Udp,
            })
        }
        Command::Mux => {
            timeout_at(deadline, tls.write_all(&ResponseHeader::new().to_bytes()))
                .await
                .map_err(|_| TlsServerError::Timeout {
                    stage: "VLESS response write",
                })??;

            let mut xudp_config = config.xudp.clone();
            xudp_config.allow_private_egress = config.allow_private_egress;
            let xudp = Arc::new(xudp_config);
            if request.vision {
                let rng = SmallRng::seed_from_u64(vision_seed());
                let vision = VisionStream::new(tls, request.user_id, request.body, rng);
                handle_mux_stream(vision, xudp, config.xudp_limiter.clone()).await?;
            } else {
                tls.enable_bulk_reads();
                let stream = PrependStream::new(tls, request.body);
                handle_mux_stream(stream, xudp, config.xudp_limiter.clone()).await?;
            }

            Ok(ConnectionOutcome::Authenticated {
                command: Command::Mux,
            })
        }
        Command::Rvs => {
            // Rvs is a valid command, but reverse streams are out of scope and
            // clients never send it. The request is authenticated, so answer
            // the documented response and close instead of leaving the peer to
            // time out on a missing reply.
            timeout_at(deadline, tls.write_all(&ResponseHeader::new().to_bytes()))
                .await
                .map_err(|_| TlsServerError::Timeout {
                    stage: "VLESS response write",
                })??;
            tracing::debug!("authenticated VLESS Rvs is unsupported; answered and closing");
            Ok(ConnectionOutcome::Authenticated {
                command: Command::Rvs,
            })
        }
    }
}

/// Returns a per-connection seed for Vision padding.
///
/// Padding lengths are traffic shaping, not authentication material. The seed
/// mixes the wall clock with a process counter so two connections do not share
/// the same padding sequence.
fn vision_seed() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let count = COUNTER.fetch_add(1, Ordering::Relaxed);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0);
    now ^ count.wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

async fn forward_to_cover(
    mut client: TcpStream,
    record: &[u8],
    client_hello_read: bool,
    preauth: Option<IpPermit>,
    config: &TlsServerConfig,
) -> Result<ConnectionOutcome, TlsServerError> {
    // Fail fast rather than queueing an unbounded number of cover relays. The
    // permit is held through the relay so a cover connection cannot outlive
    // the cap. The per-source bound equals the global bound, so this arm is
    // only reachable while the global cap is exhausted; a source below the
    // global cap is never closed here. Dialing the cover without a permit
    // would remove the only bound on unauthenticated sockets, buffers, and
    // tasks, so the rejected probe is answered at the TLS layer and closed.
    let peer = client.peer_addr().map_err(TlsServerError::Io)?;
    let _cover_permit = match config.cover_limiter.try_acquire(peer.ip()) {
        Ok(permit) => permit,
        Err(reject) => {
            config.metrics.record_cover_limit(reject);
            tracing::debug!(%peer, ?reject, "cover limit reached; answering and closing probe");
            // A complete ClientHello means a real TLS listener would answer
            // inside TLS. Send the same class of answer and close: a probe that
            // instead sees a bare FIN can tell the limiter from an overloaded
            // server. The alert is best effort and bounded, a probe that
            // stopped reading must not hold this task, and a failed write only
            // means it is already gone. Its bytes are constant, so they carry
            // nothing about the probe's authentication result and create no
            // oracle. A junk or truncated prefix gets no alert, because a TLS
            // listener would not answer non-record bytes either.
            if client_hello_read {
                // No cover relay starts on this arm, so pre-auth is not needed
                // to cover the permit handoff. Drop it before the bounded write.
                drop(preauth);
                let _ = timeout(
                    cover_timeout(config.handshake_timeout),
                    client.write_all(&COVER_LIMIT_ALERT),
                )
                .await;
            }
            return Ok(ConnectionOutcome::CoverLimited);
        }
    };
    // Keep pre-auth until the cover permit is held: on this path the cover
    // permit is held through the dial and relay, so the shutdown drain cannot
    // observe pre-auth released with no cover relay in flight. The rejection
    // arm above starts no relay and drops pre-auth on return.
    drop(preauth);

    let mut cover = dial(
        &config.cover,
        cover_timeout(config.handshake_timeout),
        config.allow_private_egress,
    )
    .await?;
    timeout(
        cover_timeout(config.handshake_timeout),
        cover.write_all(record),
    )
    .await
    .map_err(|_| TlsServerError::Timeout {
        stage: "cover ClientHello write",
    })??;
    // Cover is deliberately async: an unauthenticated probe must not hold a
    // detached blocking splice task or a splice permit for up to 30 seconds.
    // Dropping this future on shutdown cancels the relay promptly, and the
    // relay ends on the first half-close so a disconnected probe cannot pin a
    // cover slot until the idle timeout.
    relay_cover_bidirectional(
        client,
        cover,
        COVER_IDLE_TIMEOUT,
        COVER_MAX_LIFETIME,
        Some(config.metrics.as_ref()),
    )
    .await
}

struct OwnedRequest {
    user_id: [u8; 16],
    command: Command,
    destination: Option<NetLocation>,
    vision: bool,
    /// Resolved from the addons flow while the header is still borrowed, so no
    /// per-connection `String` is allocated just to compare it once.
    flow_allowed: bool,
    body: Vec<u8>,
}

async fn read_vless_request<R>(stream: &mut R) -> Result<OwnedRequest, TlsServerError>
where
    R: AsyncRead + Unpin,
{
    let mut buffer = [0u8; MAX_REQUEST_HEADER_LEN];
    let mut filled = 0usize;

    // The caller wraps this read in its absolute handshake deadline. A
    // per-chunk timer here would always expire after that deadline, so the
    // read runs directly under the caller's bound.
    loop {
        let count = stream.read(&mut buffer[filled..]).await?;
        if count == 0 {
            return Err(VlessError::Truncated {
                offset: filled,
                needed: 1,
                remaining: 0,
            }
            .into());
        }
        filled += count;

        match RequestHeader::parse(&buffer[..filled]) {
            Ok((header, body)) => {
                return Ok(OwnedRequest {
                    user_id: header.user_id,
                    command: header.command,
                    destination: header.destination,
                    vision: header.addons.is_vision(),
                    flow_allowed: is_supported_flow(header.addons.flow),
                    body: body.to_vec(),
                });
            }
            Err(error) if error.is_truncated() && filled < MAX_REQUEST_HEADER_LEN => continue,
            Err(error) => return Err(error.into()),
        }
    }
}

/// Returns true when `ip` is not globally routable and is rejected by the
/// default server egress policy.
///
/// IPv4: loopback (`127/8`), unspecified (`0/8`), RFC 1918 private (`10/8`,
/// `172.16/12`, `192.168/16`), link-local/metadata (`169.254/16`), CGNAT
/// (`100.64/10`), IETF protocol assignments (`192.0.0/24`), TEST-NETs
/// (`192.0.2/24`, `198.51.100/24`, `203.0.113/24`), deprecated 6to4 relay
/// (`192.88.99/24`), benchmarking (`198.18/15`), multicast (`224/4`), and
/// reserved/broadcast (`240/4`).
///
/// IPv6: unspecified, loopback, unique-local (`fc00::/7`), link-local
/// (`fe80::/10`), deprecated site-local (`fec0::/10`), multicast (`ff00::/8`),
/// discard (`100::/64`), local-use NAT64 (`64:ff9b:1::/48`), benchmarking
/// (`2001:2::/48`), ORCHID (`2001:10::/28`, `2001:20::/28`), and documentation
/// (`2001:db8::/32`, `3fff::/20`).
/// IPv4-mapped (`::ffff:a.b.c.d`) and IPv4-compatible forms are normalized to
/// IPv4 so a mapped non-global address cannot bypass the check.
pub fn is_private_egress_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ipv4) => is_private_egress_ipv4(ipv4),
        IpAddr::V6(ipv6) => {
            if ipv6.is_loopback() || ipv6.is_unspecified() {
                return true;
            }
            if let Some(ipv4) = ipv6.to_ipv4_mapped() {
                return is_private_egress_ipv4(ipv4);
            }
            let segments = ipv6.segments();
            if segments[..6] == [0u16; 6] {
                let embedded = Ipv4Addr::from(
                    ((u32::from(segments[6]) << 16) | u32::from(segments[7])).to_be_bytes(),
                );
                return is_private_egress_ipv4(embedded);
            }
            // Unique-local fc00::/7, link-local fe80::/10, deprecated site-local
            // fec0::/10, multicast ff00::/8, discard 100::/64, local-use
            // NAT64 64:ff9b:1::/48, benchmarking 2001:2::/48, ORCHID
            // 2001:10::/28 and 2001:20::/28, and documentation 2001:db8::/32
            // and 3fff::/20.
            (segments[0] & 0xfe00) == 0xfc00
                || (segments[0] & 0xffc0) == 0xfe80
                || (segments[0] & 0xffc0) == 0xfec0
                || (segments[0] & 0xff00) == 0xff00
                || (segments[0] == 0x0100
                    && segments[1] == 0
                    && segments[2] == 0
                    && segments[3] == 0)
                || (segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2] == 0x0001)
                || (segments[0] == 0x2001 && segments[1] == 0x0002 && segments[2] == 0)
                || (segments[0] == 0x2001 && (segments[1] & 0xfff0) == 0x0010)
                || (segments[0] == 0x2001 && (segments[1] & 0xfff0) == 0x0020)
                || (segments[0] == 0x2001 && segments[1] == 0x0db8)
                || (segments[0] == 0x3fff && (segments[1] & 0xf000) == 0)
        }
    }
}

fn is_private_egress_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    a == 0 // 0.0.0.0/8 unspecified
        || a == 10 // 10.0.0.0/8 private
        || (a == 100 && (b & 0xc0) == 64) // 100.64.0.0/10 CGNAT
        || a == 127 // 127.0.0.0/8 loopback
        || (a == 169 && b == 254) // 169.254.0.0/16 link-local/metadata
        || (a == 172 && (b & 0xf0) == 16) // 172.16.0.0/12 private
        || (a == 192 && b == 0 && c == 0) // 192.0.0.0/24 IETF protocol assignments
        || (a == 192 && b == 0 && c == 2) // 192.0.2.0/24 TEST-NET-1
        || (a == 192 && b == 88 && c == 99) // 192.88.99.0/24 deprecated 6to4 relay
        || (a == 192 && b == 168) // 192.168.0.0/16 private
        || (a == 198 && (b & 0xfe) == 18) // 198.18.0.0/15 benchmarking
        || (a == 198 && b == 51 && c == 100) // 198.51.100.0/24 TEST-NET-2
        || (a == 203 && b == 0 && c == 113) // 203.0.113.0/24 TEST-NET-3
        || a >= 224 // 224.0.0.0/4 multicast, 240.0.0.0/4 reserved/broadcast
}

fn egress_rejected() -> TlsServerError {
    TlsServerError::InvalidDestination {
        reason: "destination address is not globally routable",
    }
}

async fn dial(
    destination: &NetLocation,
    dial_timeout: Duration,
    allow_private_egress: bool,
) -> Result<TcpStream, TlsServerError> {
    // Port zero is not a routable TCP destination.
    if destination.port == 0 {
        return Err(TlsServerError::InvalidDestination {
            reason: "port must be non-zero",
        });
    }
    let deadline = tokio::time::Instant::now() + dial_timeout;
    match &destination.address {
        Address::Ipv4(address) => {
            let target = SocketAddr::from((*address, destination.port));
            if !allow_private_egress && is_private_egress_ip(target.ip()) {
                return Err(egress_rejected());
            }
            dial_addresses(&[target], deadline).await
        }
        Address::Ipv6(address) => {
            let target = SocketAddr::from((*address, destination.port));
            if !allow_private_egress && is_private_egress_ip(target.ip()) {
                return Err(egress_rejected());
            }
            dial_addresses(&[target], deadline).await
        }
        Address::Domain(domain) => {
            // The shared lookup keeps its admission permit until the blocking
            // resolver job finishes, even when this deadline elapses first.
            let addresses =
                crate::dns::lookup_host_until(domain.as_str(), destination.port, deadline)
                    .await
                    .map_err(|error| match error.kind() {
                        io::ErrorKind::TimedOut => TlsServerError::Timeout {
                            stage: "destination dial",
                        },
                        _ => TlsServerError::Io(error),
                    })?;
            if addresses.is_empty() {
                return Err(TlsServerError::Io(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "destination resolved to no addresses",
                )));
            }
            let addresses: Vec<SocketAddr> = addresses
                .into_iter()
                .filter(|address| allow_private_egress || !is_private_egress_ip(address.ip()))
                .collect();
            if addresses.is_empty() {
                return Err(egress_rejected());
            }
            dial_addresses(&addresses, deadline).await
        }
    }
}

/// Outbound TCP keepalive idle delay before probing an idle destination.
const TARGET_TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(30);

/// Interval between consecutive outbound TCP keepalive probes.
const TARGET_TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// Unanswered keepalive probes before declaring an idle destination dead when
/// `TCP_USER_TIMEOUT` is unavailable (`30 s + 4 * 10 s = 70 s`).
const TARGET_TCP_KEEPALIVE_COUNT: u32 = 4;

/// Maximum time unacknowledged data may sit in an outbound destination socket's
/// send buffer before the kernel aborts the connection (instead of Linux's
/// default ~15-minute retransmission backoff).
///
/// Sized to `idle + (count - 1) * interval = 60 s` so Linux's
/// `tcp_keepalive_timer` (where `TCP_USER_TIMEOUT` takes precedence over
/// `TCP_KEEPCNT` once `probes_out > 0`) still sends 3 keepalive probes at
/// 30 s, 40 s, and 50 s before aborting at 60 s, tolerating transient packet
/// loss instead of killing an idle socket on the first dropped probe.
const TARGET_TCP_USER_TIMEOUT: Duration = Duration::from_secs(60);

/// Warns once per process about a destination socket option that failed.
///
/// The options tune the outbound socket, so the connection continues. A
/// warning per dial would flood the log when the kernel or a sandbox rejects
/// the option for every destination. Each option has its own flag, so one
/// failing option does not demote a different option that fails later.
static TCP_MAXSEG_WARNED: AtomicBool = AtomicBool::new(false);
static TCP_NODELAY_WARNED: AtomicBool = AtomicBool::new(false);
static TCP_KEEPCNT_WARNED: AtomicBool = AtomicBool::new(false);
static TCP_KEEPALIVE_WARNED: AtomicBool = AtomicBool::new(false);
static TCP_USER_TIMEOUT_WARNED: AtomicBool = AtomicBool::new(false);
static TCP_QUICKACK_WARNED: AtomicBool = AtomicBool::new(false);

fn warn_destination_option_once(warned: &AtomicBool, error: &io::Error, option: &'static str) {
    if warned.swap(true, Ordering::Relaxed) {
        tracing::debug!(%error, option, "could not apply a destination socket option");
    } else {
        tracing::warn!(
            %error,
            option,
            "could not apply a destination socket option; relay tuning is degraded"
        );
    }
}

async fn connect_target_socket(address: SocketAddr) -> io::Result<TcpStream> {
    let socket = match address.is_ipv4() {
        true => TcpSocket::new_v4(),
        false => TcpSocket::new_v6(),
    }?;
    // This must happen before connect: Linux uses TCP_MAXSEG for both the
    // MSS option in the SYN and the local send limit only when it is set
    // while the socket is still unconnected.
    if let Err(error) = beam_sys::set_tcp_maxseg(socket.as_raw_fd(), TARGET_MSS) {
        warn_destination_option_once(&TCP_MAXSEG_WARNED, &error, "TCP_MAXSEG");
    }
    let stream = socket.connect(address).await?;
    // Small request headers and interactive replies must not wait for
    // Nagle/delayed-ACK interaction on the outbound socket. The accepted
    // client socket already sets this in `main`.
    if let Err(error) = stream.set_nodelay(true) {
        warn_destination_option_once(&TCP_NODELAY_WARNED, &error, "TCP_NODELAY");
    }
    // Send ACKs immediately for small interactive destination replies
    // instead of waiting out the delayed-ACK timer. Best-effort tuning.
    if let Err(error) = beam_sys::socket::set_tcp_quickack(stream.as_raw_fd(), true) {
        warn_destination_option_once(&TCP_QUICKACK_WARNED, &error, "TCP_QUICKACK");
    }
    if let Err(error) = beam_sys::set_tcp_keepcnt(stream.as_raw_fd(), TARGET_TCP_KEEPALIVE_COUNT) {
        warn_destination_option_once(&TCP_KEEPCNT_WARNED, &error, "TCP_KEEPCNT");
    }
    if let Err(error) = beam_sys::set_tcp_keepalive(
        stream.as_raw_fd(),
        TARGET_TCP_KEEPALIVE_IDLE,
        TARGET_TCP_KEEPALIVE_INTERVAL,
    ) {
        warn_destination_option_once(&TCP_KEEPALIVE_WARNED, &error, "TCP keepalive");
    }
    if let Err(error) = beam_sys::set_tcp_user_timeout(stream.as_raw_fd(), TARGET_TCP_USER_TIMEOUT)
    {
        warn_destination_option_once(&TCP_USER_TIMEOUT_WARNED, &error, "TCP_USER_TIMEOUT");
    }
    Ok(stream)
}

async fn dial_addresses(
    addresses: &[SocketAddr],
    deadline: tokio::time::Instant,
) -> Result<TcpStream, TlsServerError> {
    crate::happy_eyeballs::dial_addresses_with(
        addresses,
        deadline,
        crate::happy_eyeballs::HAPPY_EYEBALLS_DELAY,
        connect_target_socket,
    )
    .await
    .map_err(|err| match err {
        crate::happy_eyeballs::HappyEyeballsError::Timeout => TlsServerError::Timeout {
            stage: "destination dial",
        },
        crate::happy_eyeballs::HappyEyeballsError::Io(error) => TlsServerError::Io(error),
        crate::happy_eyeballs::HappyEyeballsError::Empty => TlsServerError::Io(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no destination address",
        )),
    })
}

async fn relay_bidirectional<A, B>(
    left: A,
    right: B,
    idle_timeout: Duration,
    metrics: Option<&Metrics>,
) -> Result<(), TlsServerError>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut left_read, mut left_write) = tokio::io::split(left);
    let (mut right_read, mut right_write) = tokio::io::split(right);
    let activity = Arc::new(RelayActivity::new());

    // Idle is a property of the whole connection, not of each direction. A
    // download-only or upload-only transfer must not be torn down because the
    // opposite direction has nothing to send, and a blocked write is retried
    // while the other direction is recent. The splice relay shares this clock.
    let result = {
        let left_to_right = copy_direction(
            &mut left_read,
            &mut right_write,
            idle_timeout,
            Some(&activity),
            metrics,
        );
        let right_to_left = copy_direction(
            &mut right_read,
            &mut left_write,
            idle_timeout,
            Some(&activity),
            metrics,
        );
        tokio::try_join!(left_to_right, right_to_left)
    };
    match result {
        Ok(_) => Ok(()),
        Err(error) => {
            if is_relay_idle_timeout(&error) {
                shutdown_idle_relay(&mut left_write, &mut right_write).await;
            }
            Err(error)
        }
    }
}

/// Bound for the best-effort clean shutdown after a relay idle timeout.
///
/// The connection is already over; this only gives `close_notify` (or a raw
/// FIN) a chance to reach the peer without letting a stalled peer pin the
/// relay task past the idle deadline.
const RELAY_IDLE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// Whether `error` is a whole-connection idle timeout rather than an I/O
/// failure or a failed shutdown.
fn is_relay_idle_timeout(error: &TlsServerError) -> bool {
    match error {
        TlsServerError::Timeout {
            stage: "relay read" | "relay write",
        } => true,
        // A Vision splice idle timeout surfaces as an I/O `TimedOut` error.
        TlsServerError::Io(error) => error.kind() == io::ErrorKind::TimedOut,
        _ => false,
    }
}

/// Attempts a clean, bounded shutdown of both relay writers after idle expiry.
///
/// For a non-raw TLS writer this sends `close_notify` before FIN; a Vision
/// writer that already switched to raw skips `close_notify` and ends with a
/// raw FIN. Idle expiry is already final, so a shutdown error or timeout is
/// logged at `debug` and dropped instead of replacing the idle-timeout error.
async fn shutdown_idle_relay<C, T>(client: &mut C, target: &mut T)
where
    C: AsyncWrite + Unpin,
    T: AsyncWrite + Unpin,
{
    let deadline = tokio::time::Instant::now() + RELAY_IDLE_SHUTDOWN_TIMEOUT;
    let client_result = timeout_at(deadline, client.shutdown());
    let target_result = timeout_at(deadline, target.shutdown());
    let (client_result, target_result) = tokio::join!(client_result, target_result);
    for result in [client_result, target_result] {
        match result {
            Ok(Ok(())) => {}
            Ok(Err(error)) if is_peer_closed(&error) => {}
            Ok(Err(error)) => {
                tracing::debug!(%error, "relay idle close could not shut a stream down");
            }
            Err(_) => {
                tracing::debug!("relay idle close shutdown timed out");
            }
        }
    }
}

/// Relays an unauthenticated cover connection.
///
/// Unlike an authenticated relay, a cover probe is over as soon as either
/// peer half-closes. Waiting for the opposite direction would let a probe
/// that already disconnected pin a cover permit and its two sockets for the
/// full cover idle timeout, which makes slot saturation observable by a
/// scanner with a handful of source addresses.
///
/// This is a deliberate parity tradeoff: a response the cover would send
/// after the probe's FIN is not forwarded, and a cover-first close cancels
/// the remaining upload. FIN is not proof that the peer stopped reading, but
/// an unauthenticated peer must not pin cover capacity after it is gone. The
/// authenticated relay keeps its half-close semantics unchanged.
///
/// `max_lifetime` bounds a relay that stays active, because the idle timeout
/// alone never fires while a probe keeps both directions busy.
///
/// Returns [`ConnectionOutcome::CoverForwarded`] when a direction finished,
/// [`ConnectionOutcome::IdleClosed`] when the inactivity deadline ended it, and
/// the relay error otherwise.
async fn relay_cover_bidirectional<A, B>(
    left: A,
    right: B,
    idle_timeout: Duration,
    max_lifetime: Duration,
    metrics: Option<&Metrics>,
) -> Result<ConnectionOutcome, TlsServerError>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut left_read, mut left_write) = tokio::io::split(left);
    let (mut right_read, mut right_write) = tokio::io::split(right);
    let activity = Arc::new(RelayActivity::new());

    tokio::select! {
        result = copy_direction(
            &mut left_read,
            &mut right_write,
            idle_timeout,
            Some(&activity),
            metrics,
        ) => cover_outcome(result),
        result = copy_direction(
            &mut right_read,
            &mut left_write,
            idle_timeout,
            Some(&activity),
            metrics,
        ) => cover_outcome(result),
        () = tokio::time::sleep(max_lifetime) => {
            tracing::debug!(?max_lifetime, "cover relay reached its maximum lifetime; closing");
            Ok(ConnectionOutcome::CoverForwarded)
        }
    }
}

/// Classifies one finished cover direction.
///
/// A half-close ends the relay normally. A read that only stopped because the
/// inactivity deadline elapsed is an idle close, not a failure. Any other
/// error keeps its stage for the connection log: a write or shutdown timeout
/// usually means the peer stopped reading mid-record, so the probe was
/// truncated. The `select!` is unbiased, so a `relay read` timeout can win the
/// race against a stalled write on an idle connection and report `IdleClosed`.
fn cover_outcome(result: Result<u64, TlsServerError>) -> Result<ConnectionOutcome, TlsServerError> {
    match result {
        Ok(_) => Ok(ConnectionOutcome::CoverForwarded),
        Err(TlsServerError::Timeout {
            stage: "relay read",
        }) => Ok(ConnectionOutcome::IdleClosed { path: "cover" }),
        Err(error) => Err(error),
    }
}

/// Relays a Vision stream, handing each raw direction to its own one-way
/// splice as soon as that direction is ready.
///
/// The upload and download halves are independent. A client can receive the
/// server's Direct block without having more upload data (download-only), or
/// send Direct upload data while the server writer is still framed. Waiting for
/// both directions before using `splice(2)` leaves one bulk direction on the
/// copy path in either case.
///
/// When both directions are raw, beam keeps two independent one-way relays
/// with one shared [`RelayActivity`] deadline. It does not switch to a single
/// bidirectional relay, so neither direction has to wait for the other to
/// finish.
///
/// The client and target descriptors are duplicated only after a direction's
/// raw handoff is published and its splice permit is held. A connection that
/// never reaches Vision Direct therefore keeps no duplicate descriptors.
async fn relay_vision(
    vision: VisionStream<TlsStream>,
    target: TcpStream,
    idle_timeout: Duration,
    pipe_size: usize,
    splice_permits: Arc<Semaphore>,
    metrics: Arc<Metrics>,
) -> Result<(), TlsServerError> {
    let activity = Arc::new(RelayActivity::new());
    let mut write_direct = vision.write_direct_watch();
    let mut read_handoff = vision.read_handoff_watch();
    // The split halves own the originals until both direction futures finish.
    // Each direction duplicates these descriptors only at its raw handoff.
    let client_fd = vision.raw_fd();
    let target_fd = target.as_raw_fd();

    let (mut vision_read, mut vision_write) = tokio::io::split(vision);
    let (mut target_read, mut target_write) = target.into_split();

    let result = {
        let up = async {
            let mut stop_guard = RelayStopGuard::new(activity.as_ref());
            let result: Result<(), TlsServerError> = async {
                let (copied_up, raw_read) = copy_direction_until_handoff(
                    &mut vision_read,
                    &mut target_write,
                    idle_timeout,
                    &mut read_handoff,
                    Some(activity.as_ref()),
                    Some(metrics.as_ref()),
                )
                .await?;
                if !raw_read {
                    tracing::debug!(copied_up, "Vision relay finished without a raw read");
                    return Ok(());
                }

                let (pre_splice_up, promote_up) = copy_direction_bounded(
                    &mut vision_read,
                    &mut target_write,
                    idle_timeout,
                    Some(activity.as_ref()),
                    Some(SPLICE_PROMOTION_BYTES),
                    Some(metrics.as_ref()),
                )
                .await?;
                let copied_up = copied_up.saturating_add(pre_splice_up);
                if !promote_up {
                    tracing::debug!(
                        copied_up,
                        "Vision upload finished below splice promotion threshold"
                    );
                    return Ok(());
                }

                finish_raw_vision_direction(
                    &mut vision_read,
                    &mut target_write,
                    idle_timeout,
                    activity.as_ref(),
                    metrics.as_ref(),
                    &splice_permits,
                    client_fd,
                    target_fd,
                    pipe_size,
                    copied_up,
                    "upload",
                )
                .await?;
                Ok(())
            }
            .await;
            stop_guard.disarm();
            result
        };

        let down = async {
            let mut stop_guard = RelayStopGuard::new(activity.as_ref());
            let result: Result<(), TlsServerError> = async {
                let (copied_down, raw_write) = copy_direction_until_handoff(
                    &mut target_read,
                    &mut vision_write,
                    idle_timeout,
                    &mut write_direct,
                    Some(activity.as_ref()),
                    Some(metrics.as_ref()),
                )
                .await?;
                if !raw_write {
                    tracing::debug!(copied_down, "Vision relay finished without a raw write");
                    return Ok(());
                }

                let (pre_splice_down, promote_down) = copy_direction_bounded(
                    &mut target_read,
                    &mut vision_write,
                    idle_timeout,
                    Some(activity.as_ref()),
                    Some(SPLICE_PROMOTION_BYTES),
                    Some(metrics.as_ref()),
                )
                .await?;
                let copied_down = copied_down.saturating_add(pre_splice_down);
                if !promote_down {
                    tracing::debug!(
                        copied_down,
                        "Vision download finished below splice promotion threshold"
                    );
                    return Ok(());
                }

                finish_raw_vision_direction(
                    &mut target_read,
                    &mut vision_write,
                    idle_timeout,
                    activity.as_ref(),
                    metrics.as_ref(),
                    &splice_permits,
                    target_fd,
                    client_fd,
                    pipe_size,
                    copied_down,
                    "download",
                )
                .await?;
                Ok(())
            }
            .await;
            stop_guard.disarm();
            result
        };

        tokio::try_join!(up, down)
    };
    match result {
        Ok(_) => Ok(()),
        Err(error) => {
            if is_relay_idle_timeout(&error) {
                shutdown_idle_relay(&mut vision_write, &mut target_write).await;
            }
            Err(error)
        }
    }
}

/// Copies on the async path while retrying splice-permit acquisition at
/// bounded checkpoints.
///
/// Returns the bytes copied by this call, whether a retry checkpoint handed
/// the direction over, and the permit acquired at that checkpoint (`Some`
/// exactly when the handover occurred). The caller owns the follow-up: it
/// either finishes on the async copy or takes the live sockets over for
/// `splice`. A failed descriptor duplication re-enters this same retry copy
/// instead of demoting the direction for its whole lifetime.
async fn copy_direction_with_splice_retry<R, W>(
    reader: &mut R,
    writer: &mut W,
    idle_timeout: Duration,
    activity: &RelayActivity,
    metrics: &Metrics,
    splice_permits: &Arc<Semaphore>,
) -> Result<(u64, bool, Option<OwnedSemaphorePermit>), TlsServerError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut slot: Option<OwnedSemaphorePermit> = None;
    let (copied, promote) = copy_direction_inner(
        reader,
        writer,
        idle_timeout,
        Some(activity),
        RelaySwitch {
            metrics: Some(metrics),
            allow_large_raw_buffer: true,
            splice_permits: Some(Arc::clone(splice_permits)),
            permit_slot: Some(&mut slot),
            promotion_retry_bytes: Some(SPLICE_PROMOTION_RETRY_BYTES),
            promotion_retry_interval: Some(SPLICE_PROMOTION_RETRY_INTERVAL),
            ..RelaySwitch::default()
        },
    )
    .await?;
    Ok((copied, promote, slot))
}

/// Copies one demoted post-raw Vision direction to EOF on the async copy.
///
/// This runs only inside `finish_raw_vision_direction`, after a splice
/// promotion fell back to the async copy. It sets
/// [`RelaySwitch::allow_large_raw_buffer`] so a bulk direction grows to
/// the 64 KiB fallback buffer. Pre-raw, cover, and generic
/// relays keep the flag unset and stay capped at [`RELAY_BUFFER_LEN`].
async fn copy_direction_raw_fallback<R, W>(
    reader: &mut R,
    writer: &mut W,
    idle_timeout: Duration,
    activity: &RelayActivity,
    metrics: &Metrics,
) -> Result<u64, TlsServerError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (relayed, _) = copy_direction_inner(
        reader,
        writer,
        idle_timeout,
        Some(activity),
        RelaySwitch {
            metrics: Some(metrics),
            allow_large_raw_buffer: true,
            ..RelaySwitch::default()
        },
    )
    .await?;
    Ok(relayed)
}

/// Finishes one raw Vision direction: splice when a permit is held, the
/// async copy otherwise.
///
/// The first permit attempt happens here, at the promotion threshold. On a
/// miss the exhausted counter records that first miss once, and the async
/// copy retries acquisition at bounded checkpoints inside
/// [`copy_direction_inner`] ([`SPLICE_PROMOTION_RETRY_BYTES`] copied, or
/// [`SPLICE_PROMOTION_RETRY_INTERVAL`] between writes with progress). A
/// retry that wins a permit hands the live sockets to `splice` mid-flow, so
/// a long-lived bulk direction promotes as soon as capacity frees instead
/// of staying on the copy path for its whole lifetime. The async copy
/// never shuts the writer down on a handover, so the splice takes over
/// exactly where the copy stopped. A failed descriptor duplication drops
/// the permit and re-enters the same retry copy, so a later checkpoint can
/// still promote this direction. After
/// [`MAX_CONSECUTIVE_SPLICE_FD_ERRORS`] consecutive duplications fail, the
/// direction finishes on the plain async copy instead of retrying forever.
#[allow(clippy::too_many_arguments)]
async fn finish_raw_vision_direction<R, W>(
    reader: &mut R,
    writer: &mut W,
    idle_timeout: Duration,
    activity: &RelayActivity,
    metrics: &Metrics,
    splice_permits: &Arc<Semaphore>,
    source_fd: RawFd,
    sink_fd: RawFd,
    pipe_size: usize,
    copied: u64,
    direction: &'static str,
) -> Result<(), TlsServerError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut copied = copied;
    let mut splice_permit = match Arc::clone(splice_permits).try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            metrics.record_splice_permit_exhausted();
            tracing::debug!(
                copied,
                direction,
                "Vision splice task limit reached; retrying promotion on the async copy"
            );
            let (async_copied, promote, slot) = copy_direction_with_splice_retry(
                reader,
                writer,
                idle_timeout,
                activity,
                metrics,
                splice_permits,
            )
            .await?;
            copied = copied.saturating_add(async_copied);
            if !promote {
                tracing::debug!(
                    copied,
                    direction,
                    "Vision direction finished on the async copy without a splice permit"
                );
                return Ok(());
            }
            match slot {
                Some(permit) => permit,
                None => {
                    // A retry handover always carries its permit; without
                    // one the only safe finish is the plain async copy.
                    tracing::debug!(
                        copied,
                        direction,
                        "Vision promotion retry handed over without a permit; using async copy"
                    );
                    copy_direction_raw_fallback(reader, writer, idle_timeout, activity, metrics)
                        .await?;
                    return Ok(());
                }
            }
        }
    };

    let mut consecutive_fd_errors: u32 = 0;
    let (source_dup, sink_dup) = loop {
        match clone_splice_fds(source_fd, sink_fd) {
            Ok(descriptors) => break descriptors,
            Err(error) => {
                consecutive_fd_errors += 1;
                drop(splice_permit);
                metrics.record_splice_fd_error();
                if consecutive_fd_errors >= MAX_CONSECUTIVE_SPLICE_FD_ERRORS {
                    tracing::debug!(
                        %error,
                        copied,
                        direction,
                        "could not duplicate raw Vision sockets repeatedly; finishing on the plain async copy"
                    );
                    copy_direction_raw_fallback(reader, writer, idle_timeout, activity, metrics)
                        .await?;
                    return Ok(());
                }
                tracing::debug!(
                    %error,
                    copied,
                    direction,
                    "could not duplicate raw Vision sockets; retrying promotion on the async copy"
                );
                let (async_copied, promote, slot) = copy_direction_with_splice_retry(
                    reader,
                    writer,
                    idle_timeout,
                    activity,
                    metrics,
                    splice_permits,
                )
                .await?;
                copied = copied.saturating_add(async_copied);
                if !promote {
                    tracing::debug!(
                        copied,
                        direction,
                        "Vision direction finished on the async copy without a splice permit"
                    );
                    return Ok(());
                }
                splice_permit = match slot {
                    Some(permit) => permit,
                    None => {
                        // A retry handover always carries its permit; without
                        // one the only safe finish is the plain async copy.
                        tracing::debug!(
                            copied,
                            direction,
                            "Vision promotion retry handed over without a permit; using async copy"
                        );
                        copy_direction_raw_fallback(
                            reader,
                            writer,
                            idle_timeout,
                            activity,
                            metrics,
                        )
                        .await?;
                        return Ok(());
                    }
                };
            }
        }
    };

    tracing::debug!(
        copied,
        direction,
        "Vision direction switched to raw; starting one-way splice"
    );
    let config = splice_config(idle_timeout, pipe_size);
    let _splice_permit = splice_permit;
    let result = Box::pin(copy_one_way_async_with_metrics(
        source_dup,
        sink_dup,
        &config,
        Some(activity),
        Some(metrics),
    ))
    .await;
    match result {
        Ok(stats) => tracing::debug!(
            copied,
            direction,
            bytes = stats.bytes_a_to_b,
            splice_calls = stats.splice_calls,
            polls = stats.polls,
            "one-way Vision splice finished"
        ),
        Err(error) if is_peer_closed(&error) => {
            tracing::debug!(%error, copied, direction, "one-way Vision splice peer closed");
        }
        Err(error) => return Err(TlsServerError::Io(error)),
    }
    Ok(())
}

/// Copies either direction until its raw handoff is ready.
/// Returns the copied byte count and whether the handoff occurred.
/// Upload publishes only after ordered Vision and TLS prefixes are drained;
/// download publishes only after pending writes are drained.
async fn copy_direction_until_handoff<R, W>(
    reader: &mut R,
    writer: &mut W,
    idle_timeout: Duration,
    handoff: &mut watch::Receiver<bool>,
    activity_clock: Option<&RelayActivity>,
    metrics: Option<&Metrics>,
) -> Result<(u64, bool), TlsServerError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    copy_direction_inner(
        reader,
        writer,
        idle_timeout,
        activity_clock,
        RelaySwitch {
            handoff: Some(handoff),
            promotion_bytes: None,
            metrics,
            ..RelaySwitch::default()
        },
    )
    .await
}

/// Duplicates the client and target descriptors for one async splice.
///
/// The returned descriptors are owned so `copy_one_way_async` can register them
/// with Tokio's `AsyncFd` without colliding with the `TcpStream` reactor
/// registrations on the original descriptors, and so they stay open until the
/// splice future finishes or drops. Callers duplicate only after a direction's
/// raw handoff is published and a splice permit is held.
fn clone_splice_fds(client_fd: RawFd, target_fd: RawFd) -> io::Result<(OwnedFd, OwnedFd)> {
    let client = beam_sys::try_clone_fd(client_fd)?;
    let target = beam_sys::try_clone_fd(target_fd)?;
    Ok((client, target))
}

fn splice_config(idle_timeout: Duration, pipe_size: usize) -> RelayConfig {
    RelayConfig::new()
        .with_idle_timeout(idle_timeout)
        .with_pipe_size(pipe_size)
        // A half-closed direction no longer needs the full VPN idle budget.
        // Bound it so a finished mobile flow releases its splice permit and
        // kernel pipe promptly instead of lingering for five minutes.
        .with_shutdown_timeout(RELAY_SHUTDOWN_TIMEOUT_CAP)
}

/// Stops the sibling relay if this future is dropped or fails.
///
/// Both directions disarm before returning. When one direction fails,
/// `try_join!` drops the other future while its guard is still armed, and that
/// drop stops the shared activity so any sibling future wakes immediately.
struct RelayStopGuard<'a> {
    activity: &'a RelayActivity,
    armed: bool,
}

impl<'a> RelayStopGuard<'a> {
    fn new(activity: &'a RelayActivity) -> Self {
        Self {
            activity,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for RelayStopGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.activity.stop();
        }
    }
}

/// Copies one direction of an authenticated relay.
///
/// Reads, writes, and the final shutdown follow whole-connection idleness: a
/// direction with nothing to read or a sink that stops accepting bytes is
/// retried while the opposite direction is recent, so a download-only or
/// upload-only stream is not torn down. See [`write_relay_chunk`].
async fn copy_direction<R, W>(
    reader: &mut R,
    writer: &mut W,
    idle_timeout: Duration,
    activity_clock: Option<&RelayActivity>,
    metrics: Option<&Metrics>,
) -> Result<u64, TlsServerError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (relayed, _) = copy_direction_inner(
        reader,
        writer,
        idle_timeout,
        activity_clock,
        RelaySwitch {
            metrics,
            ..RelaySwitch::default()
        },
    )
    .await?;
    Ok(relayed)
}

/// Copies one direction of an authenticated relay, optionally stopping without
/// shutting down `writer` once `promotion_bytes` have been forwarded so the
/// caller can promote the live direction to `splice(2)`.
async fn copy_direction_bounded<R, W>(
    reader: &mut R,
    writer: &mut W,
    idle_timeout: Duration,
    activity_clock: Option<&RelayActivity>,
    promotion_bytes: Option<u64>,
    metrics: Option<&Metrics>,
) -> Result<(u64, bool), TlsServerError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    copy_direction_inner(
        reader,
        writer,
        idle_timeout,
        activity_clock,
        RelaySwitch {
            promotion_bytes,
            metrics,
            ..RelaySwitch::default()
        },
    )
    .await
}

/// Early handover of [`copy_direction_inner`] to its caller.
#[derive(Default)]
struct RelaySwitch<'a> {
    /// Vision raw-handoff flag, armed only for the pre-handoff copy.
    handoff: Option<&'a mut watch::Receiver<bool>>,
    /// Hand over after this many forwarded bytes; `None` never promotes.
    promotion_bytes: Option<u64>,
    /// Splice permits for the periodic promotion retry on the async copy.
    ///
    /// Set only after the caller already missed a permit at the first
    /// promotion attempt. [`copy_direction_inner`] then retries acquisition
    /// at each checkpoint below and hands over with the acquired permit in
    /// `permit_slot`; the caller takes the live sockets over for `splice`.
    splice_permits: Option<Arc<Semaphore>>,
    /// Receives the permit acquired at a promotion-retry checkpoint.
    /// `Some` only together with `splice_permits`.
    permit_slot: Option<&'a mut Option<OwnedSemaphorePermit>>,
    /// Bytes between permit-retry checkpoints; `None` disables the byte
    /// trigger (the interval trigger can still fire).
    promotion_retry_bytes: Option<u64>,
    /// Minimum interval between permit-retry checkpoints, measured between
    /// writes that moved bytes since the last try.
    promotion_retry_interval: Option<Duration>,
    /// Sink for the relay-shutdown timeout counter; `None` where no metrics
    /// handle is threaded through (unit-test entry points).
    metrics: Option<&'a Metrics>,
    /// Grow to the 64 KiB post-raw fallback buffer after 16 KiB relayed.
    ///
    /// Set only by the post-raw fallback entries in
    /// `finish_raw_vision_direction`. Every other relay keeps the
    /// [`RELAY_BUFFER_LEN`] cap.
    allow_large_raw_buffer: bool,
}

impl RelaySwitch<'_> {
    /// Returns `true` when the caller takes the live socket over, so this
    /// direction must stop without shutting the writer down.
    fn handover(&self) -> bool {
        self.handoff
            .as_deref()
            .is_some_and(|handoff| *handoff.borrow())
    }
}

/// Wake condition of one [`copy_direction_inner`] iteration.
enum RelayReady {
    /// The reader returned or failed. Idleness is enforced by the shared
    /// deadline timer, not by a per-read timeout.
    Read(io::Result<usize>),
    /// The handoff flag changed; `false` means its sender was dropped.
    Handoff(bool),
    /// The direction's idle deadline fired; both clocks must be rechecked.
    Deadline,
}

/// Bounds the final shutdown of one async relay direction.
///
/// A half-close has already ended the data phase, so the shutdown gets at
/// most [`RELAY_SHUTDOWN_TIMEOUT_CAP`] instead of the full idle budget; a
/// shorter idle timeout keeps its own (smaller) bound.
fn relay_shutdown_timeout(idle_timeout: Duration) -> Duration {
    idle_timeout.min(RELAY_SHUTDOWN_TIMEOUT_CAP)
}

/// Shuts one relay writer down within `shutdown_timeout`.
///
/// A peer that already closed is tolerated, as before; a shutdown that does
/// not complete in time counts one `relay_shutdown_timeout` (when a metrics
/// sink is threaded through) and fails with the `relay shutdown` stage.
async fn shutdown_relay_writer<W>(
    writer: &mut W,
    shutdown_timeout: Duration,
    metrics: Option<&Metrics>,
) -> Result<(), TlsServerError>
where
    W: AsyncWrite + Unpin,
{
    match timeout(shutdown_timeout, writer.shutdown()).await {
        Err(_) => {
            if let Some(metrics) = metrics {
                metrics.record_relay_shutdown_timeout();
            }
            Err(TlsServerError::Timeout {
                stage: "relay shutdown",
            })
        }
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) if is_peer_closed(&error) => Ok(()),
        // A writer that reports TimedOut itself (rather than being cut off by
        // the deadline above) is the same relay-shutdown timeout, not a
        // generic I/O error.
        Ok(Err(error)) if error.kind() == io::ErrorKind::TimedOut => {
            if let Some(metrics) = metrics {
                metrics.record_relay_shutdown_timeout();
            }
            Err(TlsServerError::Timeout {
                stage: "relay shutdown",
            })
        }
        Ok(Err(error)) => Err(TlsServerError::Io(error)),
    }
}

/// Copies one direction until the reader ends, the relay stops, or the caller
/// takes the socket over.
///
/// The three copies of an authenticated relay share this loop. A read that
/// completes before a handover is always written first, and only a copy that
/// ends without a handover shuts `writer` down.
async fn copy_direction_inner<R, W>(
    reader: &mut R,
    writer: &mut W,
    idle_timeout: Duration,
    activity_clock: Option<&RelayActivity>,
    mut switch: RelaySwitch<'_>,
) -> Result<(u64, bool), TlsServerError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0u8; RELAY_BUFFER_START];
    let mut relayed = 0_u64;
    // Promotion-retry checkpoint state, used only when `switch` carries
    // splice permits. The first checkpoint fires after the configured byte
    // stride (or interval); each failed try pushes the next byte checkpoint
    // one stride past the bytes relayed at the try.
    let mut next_retry_bytes = switch
        .promotion_retry_bytes
        .map_or(u64::MAX, |stride| stride.max(1));
    let mut last_retry_at = Instant::now();
    let mut relayed_at_last_retry = 0_u64;
    // One timer-wheel entry per direction. Reads and writes share it: progress
    // only moves `last_local_activity`, and the wheel is reset solely when the
    // deadline fires while either this direction or its sibling is still active.
    let mut last_local_activity = Instant::now();
    let timer = tokio::time::sleep(idle_timeout);
    tokio::pin!(timer);
    loop {
        if switch.handover() {
            return Ok((relayed, true));
        }
        // `RelayActivity::stop` is only called when a direction future is
        // dropped, so this keeps one loop instead of a dead second path.
        if activity_clock.is_some_and(RelayActivity::is_stopped) {
            break;
        }

        // A completed read must be written before a simultaneous handover.
        let ready = tokio::select! {
            biased;
            read = reader.read(&mut buffer) => RelayReady::Read(read),
            changed = handoff_change(switch.handoff.as_deref_mut()) => {
                RelayReady::Handoff(changed.is_ok())
            }
            () = timer.as_mut() => RelayReady::Deadline,
        };
        let count = match ready {
            RelayReady::Handoff(true) => {
                if switch.handover() {
                    return Ok((relayed, true));
                }
                continue;
            }
            // The sender is gone, so no handover can arrive any more.
            RelayReady::Handoff(false) => break,
            RelayReady::Read(Ok(count)) => count,
            RelayReady::Read(Err(error)) if error.kind() == io::ErrorKind::UnexpectedEof => {
                // A bare TCP FIN is a half-close, not a fatal relay error.
                // Let the opposite direction finish and half-close normally.
                break;
            }
            RelayReady::Read(Err(error)) => return Err(TlsServerError::Io(error)),
            RelayReady::Deadline => {
                if activity_clock.is_some_and(RelayActivity::is_stopped) {
                    break;
                }
                match idle_retry_remaining(last_local_activity, activity_clock, idle_timeout) {
                    Some(remaining) => {
                        timer
                            .as_mut()
                            .reset(tokio::time::Instant::now() + remaining);
                        continue;
                    }
                    None => {
                        return Err(TlsServerError::Timeout {
                            stage: "relay read",
                        });
                    }
                }
            }
        };
        if count == 0 {
            break;
        }
        last_local_activity = Instant::now();

        if write_relay_chunk(
            writer,
            &buffer[..count],
            &mut timer,
            &mut last_local_activity,
            idle_timeout,
            activity_clock,
        )
        .await?
            == ChunkWrite::Closed
        {
            break;
        }
        relayed = relayed.saturating_add(u64::try_from(count).unwrap_or(u64::MAX));

        // Once this direction has relayed the starting size in total it
        // carries bulk data. Grow it once so later reads hold a whole TLS
        // record; requiring one read to fill the starting buffer would pin
        // segment-paced bulk directions at the small size by lottery.
        if buffer.len() < RELAY_BUFFER_LEN && relayed >= RELAY_BUFFER_START as u64 {
            buffer.resize(RELAY_BUFFER_LEN, 0);
        }
        if switch.allow_large_raw_buffer
            && buffer.len() < RAW_FALLBACK_RELAY_BUFFER_LEN
            && relayed >= RAW_FALLBACK_GROW_THRESHOLD
        {
            buffer.resize(RAW_FALLBACK_RELAY_BUFFER_LEN, 0);
        }

        if switch.handover() {
            return Ok((relayed, true));
        }
        if switch.promotion_bytes.is_some_and(|limit| relayed >= limit) {
            return Ok((relayed, true));
        }
        // Bounded periodic promotion retry (missed-permit fallback only):
        // try to take a splice permit at each checkpoint and hand over with
        // it in the slot. The caller already counted the first miss, so a
        // failed retry here stays silent and the async copy continues.
        if switch.splice_permits.is_some() && switch.permit_slot.is_some() {
            let now = Instant::now();
            let bytes_due = relayed >= next_retry_bytes;
            let time_due = switch.promotion_retry_interval.is_some_and(|interval| {
                relayed > relayed_at_last_retry
                    && now.saturating_duration_since(last_retry_at) >= interval
            });
            if bytes_due || time_due {
                relayed_at_last_retry = relayed;
                last_retry_at = now;
                next_retry_bytes = relayed.saturating_add(
                    switch
                        .promotion_retry_bytes
                        .map_or(u64::MAX, |stride| stride.max(1)),
                );
                if let Some(permits) = &switch.splice_permits
                    && let Ok(permit) = permits.clone().try_acquire_owned()
                    && let Some(slot) = switch.permit_slot.as_deref_mut()
                {
                    *slot = Some(permit);
                    return Ok((relayed, true));
                }
            }
        }
    }

    shutdown_relay_writer(writer, relay_shutdown_timeout(idle_timeout), switch.metrics).await?;
    Ok((relayed, false))
}

/// Waits until the handoff flag changes, or never without a handoff flag.
async fn handoff_change(
    handoff: Option<&mut watch::Receiver<bool>>,
) -> Result<(), watch::error::RecvError> {
    match handoff {
        Some(handoff) => handoff.changed().await,
        None => std::future::pending().await,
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

/// Result of writing one relay chunk.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ChunkWrite {
    /// The whole chunk reached the sink.
    Written,
    /// The direction ended without an error: the peer is gone or the relay was
    /// stopped. The caller treats it as a half-close.
    Closed,
}

/// Applies one fired relay deadline.
///
/// Returns the remaining budget when this direction or its sibling moved
/// recently, so the caller re-arms the wheel and keeps relaying. Returns
/// `None` when the whole connection is idle and the caller must fail with
/// its own stage. Both clocks are sampled once against the same `now`.
fn idle_retry_remaining(
    last_local_activity: Instant,
    activity_clock: Option<&RelayActivity>,
    idle_timeout: Duration,
) -> Option<Duration> {
    let now = Instant::now();
    let local_elapsed = now.saturating_duration_since(last_local_activity);
    let shared_elapsed = activity_clock.and_then(|clock| clock.elapsed_at(now));
    let elapsed = shared_elapsed.map_or(local_elapsed, |shared| shared.min(local_elapsed));
    if elapsed >= idle_timeout {
        None
    } else {
        Some(idle_timeout - elapsed)
    }
}

/// Writes one relay chunk, retrying a blocked write only while the connection
/// is alive in its other direction.
///
/// Idle is a property of the whole connection (issue #89). The direction's
/// shared deadline fires while the sink stalls; the wait resumes only while
/// this direction or its sibling keeps a clock recent, which is the same
/// policy `copy_one_way_async` applies to a blocked splice. The retry is
/// bounded: the wheel is re-armed to the remaining budget, a retry still
/// requires a clock tick inside that window, a partial write is progress, and
/// a zero-length write cannot spin. Without a shared clock a fired deadline
/// stays fatal, as before.
async fn write_relay_chunk<W>(
    writer: &mut W,
    chunk: &[u8],
    timer: &mut Pin<&mut Sleep>,
    last_local_activity: &mut Instant,
    idle_timeout: Duration,
    activity_clock: Option<&RelayActivity>,
) -> Result<ChunkWrite, TlsServerError>
where
    W: AsyncWrite + Unpin,
{
    let mut written = 0usize;
    while written < chunk.len() {
        tokio::select! {
            biased;
            result = writer.write(&chunk[written..]) => match result {
                Ok(0) => {
                    return Err(TlsServerError::Io(io::Error::from(
                        io::ErrorKind::WriteZero,
                    )));
                }
                Ok(count) => {
                    written += count;
                    *last_local_activity = Instant::now();
                    if let Some(clock) = activity_clock {
                        clock.touch_at(*last_local_activity);
                    }
                }
                Err(error) if is_peer_closed(&error) => return Ok(ChunkWrite::Closed),
                Err(error) => return Err(TlsServerError::Io(error)),
            },
            () = timer.as_mut() => {
                if activity_clock.is_some_and(RelayActivity::is_stopped) {
                    return Ok(ChunkWrite::Closed);
                }
                match idle_retry_remaining(
                    *last_local_activity,
                    activity_clock,
                    idle_timeout,
                ) {
                    Some(remaining) => {
                        timer
                            .as_mut()
                            .reset(tokio::time::Instant::now() + remaining);
                    }
                    None => {
                        return Err(TlsServerError::Timeout {
                            stage: "relay write",
                        });
                    }
                }
            },
        }
    }
    Ok(ChunkWrite::Written)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod auth_failure_tests {
    use super::*;

    fn all_auth_errors() -> [(AuthError, AuthFailureReason); 16] {
        use AuthFailureReason as R;
        [
            (AuthError::Tls13Required, R::Tls13Required),
            (AuthError::ServerNameMismatch, R::ServerNameMismatch),
            (AuthError::MissingKeyShare, R::KeyShareInvalid),
            (
                AuthError::InvalidKeyShareLength {
                    group: 0x001d,
                    length: 3,
                },
                R::KeyShareInvalid,
            ),
            (AuthError::KeyAgreement, R::KeyAgreementFailed),
            (AuthError::KeyDerivation, R::Other),
            (AuthError::CipherInit, R::Other),
            (AuthError::InvalidSessionId, R::InvalidSessionId),
            (AuthError::InvalidClientHello, R::ParseFailed),
            (AuthError::Allocation, R::Other),
            (AuthError::DecryptFailed, R::DecryptFailed),
            (AuthError::InvalidPlaintext, R::DecryptFailed),
            (
                AuthError::UnsupportedClientVersion,
                R::UnsupportedClientVersion,
            ),
            (AuthError::Clock, R::TimestampOutOfRange),
            (AuthError::TimestampOutOfRange, R::TimestampOutOfRange),
            (AuthError::UnknownShortId, R::UnknownShortId),
        ]
    }

    #[test]
    fn every_auth_error_maps_to_a_counter_reason() {
        for (error, reason) in all_auth_errors() {
            assert_eq!(auth_failure_reason(&error), reason, "{error:?}");
        }
        // The one variant left in Other's group: config errors never reach
        // this path per-connection, but must still map somewhere.
        assert_eq!(
            auth_failure_reason(&AuthError::InvalidConfig),
            AuthFailureReason::Other
        );
    }

    #[test]
    fn record_auth_error_increments_the_mapped_counter() {
        let metrics = Metrics::default();
        for (error, _) in all_auth_errors() {
            record_auth_error(&metrics, &error);
        }
        record_auth_error(&metrics, &AuthError::InvalidConfig);
        let s = metrics.snapshot();
        assert_eq!(s.auth_failures, 17);
        assert_eq!(s.auth_parse_failed, 1);
        assert_eq!(s.auth_tls13_required, 1);
        assert_eq!(s.auth_server_name_mismatch, 1);
        assert_eq!(s.auth_invalid_session_id, 1);
        assert_eq!(s.auth_key_share_invalid, 2);
        assert_eq!(s.auth_key_agreement_failed, 1);
        assert_eq!(s.auth_decrypt_failed, 2);
        assert_eq!(s.auth_unsupported_client_version, 1);
        assert_eq!(s.auth_timestamp_out_of_range, 2);
        assert_eq!(s.auth_unknown_short_id, 1);
        assert_eq!(s.auth_other_failed, 4);
    }

    #[test]
    fn parse_failure_increments_the_parse_counter() {
        let metrics = Metrics::default();
        metrics.record_auth_failure(AuthFailureReason::ParseFailed);
        assert_eq!(metrics.snapshot().auth_parse_failed, 1);
        assert_eq!(metrics.snapshot().auth_failures, 1);
    }
}

#[cfg(test)]
mod relay_shutdown_tests {
    use super::*;

    enum ShutdownOutcome {
        Pending,
        Fail(io::ErrorKind),
    }

    /// Writer that accepts writes but whose shutdown follows `outcome`.
    struct ScriptedShutdownWriter {
        outcome: ShutdownOutcome,
    }

    impl AsyncWrite for ScriptedShutdownWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match self.outcome {
                ShutdownOutcome::Pending => Poll::Pending,
                ShutdownOutcome::Fail(kind) => Poll::Ready(Err(io::Error::from(kind))),
            }
        }
    }

    /// Copies an immediately-empty reader into `writer` at a short idle
    /// timeout, so the final shutdown runs through `copy_direction` itself
    /// (its bound is `min(idle, cap)` = the short idle timeout here).
    async fn copy_to_shutdown(
        writer: &mut ScriptedShutdownWriter,
        metrics: &Metrics,
    ) -> Result<u64, TlsServerError> {
        let mut reader = tokio::io::empty();
        copy_direction(
            &mut reader,
            writer,
            Duration::from_millis(10),
            None,
            Some(metrics),
        )
        .await
    }

    /// Reader that yields each queued chunk once, then EOF.
    struct ChunkReader {
        chunks: std::collections::VecDeque<Vec<u8>>,
    }

    impl AsyncRead for ChunkReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match self.chunks.pop_front() {
                Some(mut chunk) => {
                    let n = chunk.len().min(buf.remaining());
                    let rest = chunk.split_off(n);
                    buf.put_slice(&chunk);
                    if !rest.is_empty() {
                        self.chunks.push_front(rest);
                    }
                    Poll::Ready(Ok(()))
                }
                None => Poll::Ready(Ok(())),
            }
        }
    }

    /// Reader that records the largest buffer the copy loop offers.
    struct MaxBufReader {
        data: Vec<u8>,
        pos: usize,
        max_buf: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl AsyncRead for MaxBufReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.max_buf
                .fetch_max(buf.remaining(), std::sync::atomic::Ordering::SeqCst);
            if self.pos >= self.data.len() {
                return Poll::Ready(Ok(()));
            }
            let n = (self.data.len() - self.pos).min(buf.remaining());
            buf.put_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Poll::Ready(Ok(()))
        }
    }

    /// Writer that collects every accepted byte for an exact comparison.
    struct CollectingWriter {
        bytes: Arc<std::sync::Mutex<Vec<u8>>>,
    }

    impl AsyncWrite for CollectingWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.bytes
                .lock()
                .expect("collecting writer lock must not be poisoned")
                .extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn relay_shutdown_timeout_caps_at_thirty_seconds() {
        assert_eq!(
            relay_shutdown_timeout(Duration::from_secs(300)),
            Duration::from_secs(30)
        );
        assert_eq!(
            relay_shutdown_timeout(Duration::from_secs(5)),
            Duration::from_secs(5)
        );
        // Boundaries: exactly at the cap stays at the cap; zero stays zero.
        assert_eq!(
            relay_shutdown_timeout(Duration::from_secs(30)),
            Duration::from_secs(30)
        );
        assert_eq!(relay_shutdown_timeout(Duration::ZERO), Duration::ZERO);
    }

    #[tokio::test]
    async fn copy_direction_pending_shutdown_bounds_without_metrics() {
        // metrics=None (the unit-test / unthreaded entry points) must still
        // bound the pending shutdown promptly; only the counting is skipped.
        let mut writer = ScriptedShutdownWriter {
            outcome: ShutdownOutcome::Pending,
        };
        let mut reader = tokio::io::empty();
        let started = Instant::now();
        let result = copy_direction(
            &mut reader,
            &mut writer,
            Duration::from_millis(10),
            None,
            None,
        )
        .await;
        assert!(
            matches!(
                result,
                Err(TlsServerError::Timeout {
                    stage: "relay shutdown"
                })
            ),
            "a pending shutdown must time out without metrics, got {result:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "the capped shutdown must bound promptly without metrics, took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn chained_vision_phases_count_shutdown_timeout_once() {
        // until-handoff (already handed over) -> bounded (promotes at its
        // byte limit) -> fallback (runs to EOF and the pending shutdown).
        // Only the phase that attempts the final shutdown may count, and
        // only once.
        let metrics = Metrics::default();
        let mut writer = ScriptedShutdownWriter {
            outcome: ShutdownOutcome::Pending,
        };
        let (_tx, mut rx) = watch::channel(true);
        let mut idle_reader = tokio::io::empty();
        let (relayed, handed) = copy_direction_until_handoff(
            &mut idle_reader,
            &mut writer,
            Duration::from_millis(10),
            &mut rx,
            None,
            Some(&metrics),
        )
        .await
        .expect("an already-handed-over phase returns without shutting down");
        assert_eq!((relayed, handed), (0, true));

        let mut chunk_reader = ChunkReader {
            chunks: std::collections::VecDeque::from([b"ab".to_vec()]),
        };
        let (relayed, promoted) = copy_direction_bounded(
            &mut chunk_reader,
            &mut writer,
            Duration::from_millis(10),
            None,
            Some(1),
            Some(&metrics),
        )
        .await
        .expect("the bounded phase promotes without shutting down");
        assert_eq!((relayed, promoted), (2, true));
        assert_eq!(metrics.snapshot().relay_shutdown_timeout, 0);

        let mut tail_reader = tokio::io::empty();
        let result = copy_direction(
            &mut tail_reader,
            &mut writer,
            Duration::from_millis(10),
            None,
            Some(&metrics),
        )
        .await;
        assert!(
            matches!(
                result,
                Err(TlsServerError::Timeout {
                    stage: "relay shutdown"
                })
            ),
            "the fallback phase must time out at shutdown, got {result:?}"
        );
        assert_eq!(metrics.snapshot().relay_shutdown_timeout, 1);
    }

    #[tokio::test]
    async fn copy_direction_pending_shutdown_times_out_and_counts_once() {
        let metrics = Metrics::default();
        let mut writer = ScriptedShutdownWriter {
            outcome: ShutdownOutcome::Pending,
        };
        let started = Instant::now();
        let result = copy_to_shutdown(&mut writer, &metrics).await;

        assert!(
            matches!(
                result,
                Err(TlsServerError::Timeout {
                    stage: "relay shutdown"
                })
            ),
            "a pending shutdown must time out, got {result:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "the capped shutdown must bound promptly, took {:?}",
            started.elapsed()
        );
        assert_eq!(metrics.snapshot().relay_shutdown_timeout, 1);
    }

    #[tokio::test]
    async fn copy_direction_broken_pipe_shutdown_is_tolerated() {
        let metrics = Metrics::default();
        let mut writer = ScriptedShutdownWriter {
            outcome: ShutdownOutcome::Fail(io::ErrorKind::BrokenPipe),
        };
        let copied = copy_to_shutdown(&mut writer, &metrics)
            .await
            .expect("a peer-closed shutdown is a clean half-close");
        assert_eq!(copied, 0);
        assert_eq!(metrics.snapshot().relay_shutdown_timeout, 0);
    }

    #[tokio::test]
    async fn copy_direction_self_reported_timed_out_is_a_shutdown_timeout() {
        let metrics = Metrics::default();
        let mut writer = ScriptedShutdownWriter {
            outcome: ShutdownOutcome::Fail(io::ErrorKind::TimedOut),
        };
        let result = copy_to_shutdown(&mut writer, &metrics).await;
        assert!(
            matches!(
                result,
                Err(TlsServerError::Timeout {
                    stage: "relay shutdown"
                })
            ),
            "a self-reported TimedOut shutdown must classify as a timeout, got {result:?}"
        );
        assert_eq!(metrics.snapshot().relay_shutdown_timeout, 1);
    }

    #[tokio::test]
    async fn copy_direction_other_shutdown_error_stays_io() {
        let metrics = Metrics::default();
        let mut writer = ScriptedShutdownWriter {
            outcome: ShutdownOutcome::Fail(io::ErrorKind::PermissionDenied),
        };
        let result = copy_to_shutdown(&mut writer, &metrics).await;
        assert!(
            matches!(
                &result,
                Err(TlsServerError::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied
            ),
            "a non-timeout shutdown error must stay Io, got {result:?}"
        );
        assert_eq!(metrics.snapshot().relay_shutdown_timeout, 0);
    }

    /// Reader that supplies bytes only while the written count stays below
    /// `allowed`, then stays pending (never EOF) with an immediate wake.
    ///
    /// The gate keeps the copy task from consuming the whole supply before
    /// the test task can release the held permit: an always-ready reader
    /// would starve the current-thread executor and every permit checkpoint
    /// would miss before the release. The test raises `allowed` after
    /// dropping the held permit.
    struct GatedSupplyReader {
        remaining: usize,
        written: Arc<std::sync::atomic::AtomicU64>,
        allowed: Arc<std::sync::atomic::AtomicU64>,
    }

    impl AsyncRead for GatedSupplyReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.remaining == 0 {
                return Poll::Pending;
            }
            if self.written.load(std::sync::atomic::Ordering::SeqCst)
                >= self.allowed.load(std::sync::atomic::Ordering::SeqCst)
            {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let n = self.remaining.min(buf.remaining());
            let chunk = vec![0xabu8; n];
            buf.put_slice(&chunk);
            self.remaining -= n;
            Poll::Ready(Ok(()))
        }
    }

    /// Writer that accepts everything and counts the accepted bytes.
    struct CountingWriter {
        written: Arc<std::sync::atomic::AtomicU64>,
    }

    impl AsyncWrite for CountingWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.written
                .fetch_add(buf.len() as u64, std::sync::atomic::Ordering::SeqCst);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn splice_permit_retry_promotes_after_a_permit_frees() {
        // The flow starts with no permit available, so the first retry
        // checkpoint must miss. Once the held permit is released, a later
        // checkpoint must win it and hand over with the permit in the slot:
        // promotion strictly after the first missed checkpoint.
        const STRIDE: u64 = 64 * 1024;
        let permits = Arc::new(Semaphore::new(1));
        let held = Arc::clone(&permits)
            .try_acquire_owned()
            .expect("the single test permit starts free");
        let written = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let allowed = Arc::new(std::sync::atomic::AtomicU64::new(2 * STRIDE));

        let retry_permits = Arc::clone(&permits);
        let counting_written = Arc::clone(&written);
        let reader_allowed = Arc::clone(&allowed);
        let handle = tokio::spawn(async move {
            let mut reader = GatedSupplyReader {
                remaining: (16 * STRIDE) as usize,
                written: Arc::clone(&counting_written),
                allowed: reader_allowed,
            };
            let mut writer = CountingWriter {
                written: counting_written,
            };
            let mut slot: Option<OwnedSemaphorePermit> = None;
            let result = copy_direction_inner(
                &mut reader,
                &mut writer,
                Duration::from_secs(30),
                None,
                RelaySwitch {
                    splice_permits: Some(retry_permits),
                    permit_slot: Some(&mut slot),
                    promotion_retry_bytes: Some(STRIDE),
                    promotion_retry_interval: Some(Duration::from_secs(3600)),
                    ..RelaySwitch::default()
                },
            )
            .await;
            (result, slot)
        });

        // Wait until the gate stops the supply at two strides. The writer
        // counts a chunk before the copy loop accounts it (lag under one
        // 16 KiB buffer), and the reader can overshoot the gate by one
        // chunk, but the first checkpoint at STRIDE certainly missed while
        // the permit was held. Then release the permit and open the gate.
        let mut spins = 0_u32;
        while written.load(std::sync::atomic::Ordering::SeqCst) < 2 * STRIDE {
            spins += 1;
            assert!(
                spins < 1_000_000,
                "copy did not reach two strides while the permit was held"
            );
            tokio::task::yield_now().await;
        }
        drop(held);
        allowed.store(16 * STRIDE, std::sync::atomic::Ordering::SeqCst);

        let (result, slot) = tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("promotion retry did not finish")
            .expect("promotion retry task panicked");
        let (relayed, promoted) = result.expect("retry copy must succeed");
        assert!(promoted, "the retry must hand over after the permit frees");
        assert!(
            relayed > STRIDE,
            "promotion at {relayed} bytes proves nothing past the first missed checkpoint"
        );
        assert!(
            relayed <= 16 * STRIDE,
            "relayed {relayed} exceeds the supplied bytes"
        );
        assert!(
            slot.is_some(),
            "the handover must carry the acquired permit"
        );
        assert_eq!(
            permits.available_permits(),
            0,
            "the promoted direction must hold the only permit"
        );
    }

    #[tokio::test]
    async fn splice_permit_retry_without_a_permit_finishes_on_async_copy() {
        // With the permit never released, every checkpoint misses and the
        // direction still finishes cleanly at EOF on the async copy: no
        // handover, no permit in the slot, no bytes lost.
        const STRIDE: u64 = 64 * 1024;
        let permits = Arc::new(Semaphore::new(1));
        let _held = Arc::clone(&permits)
            .try_acquire_owned()
            .expect("the single test permit starts free");
        let written = Arc::new(std::sync::atomic::AtomicU64::new(0));

        let total = 3 * STRIDE;
        let mut reader = ChunkReader {
            chunks: std::collections::VecDeque::from([vec![0xabu8; total as usize]]),
        };
        let mut writer = CountingWriter {
            written: Arc::clone(&written),
        };
        let mut slot: Option<OwnedSemaphorePermit> = None;
        let (relayed, promoted) = copy_direction_inner(
            &mut reader,
            &mut writer,
            Duration::from_secs(30),
            None,
            RelaySwitch {
                splice_permits: Some(Arc::clone(&permits)),
                permit_slot: Some(&mut slot),
                promotion_retry_bytes: Some(STRIDE),
                promotion_retry_interval: Some(Duration::from_secs(3600)),
                ..RelaySwitch::default()
            },
        )
        .await
        .expect("async copy must finish cleanly at EOF");
        assert_eq!(relayed, total);
        assert!(!promoted);
        assert!(slot.is_none());
        assert_eq!(written.load(std::sync::atomic::Ordering::SeqCst), total);
        assert_eq!(permits.available_permits(), 0, "the held permit stays held");
    }

    #[tokio::test]
    async fn splice_promotion_boundary_at_threshold() {
        // One byte below the real threshold stays on the async copy to EOF;
        // exactly the threshold hands over to splice promotion.
        let below =
            usize::try_from(SPLICE_PROMOTION_BYTES - 1).expect("promotion threshold fits in usize");
        let mut reader = ChunkReader {
            chunks: std::collections::VecDeque::from([vec![0xab_u8; below]]),
        };
        let mut writer = CountingWriter {
            written: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        };
        let (relayed, promoted) = copy_direction_bounded(
            &mut reader,
            &mut writer,
            Duration::from_secs(30),
            None,
            Some(SPLICE_PROMOTION_BYTES),
            None,
        )
        .await
        .expect("below-threshold copy must finish cleanly");
        assert_eq!(relayed, SPLICE_PROMOTION_BYTES - 1);
        assert!(!promoted, "threshold - 1 bytes must not promote to splice");

        let at =
            usize::try_from(SPLICE_PROMOTION_BYTES).expect("promotion threshold fits in usize");
        let mut reader = ChunkReader {
            chunks: std::collections::VecDeque::from([vec![0xab_u8; at]]),
        };
        let mut writer = CountingWriter {
            written: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        };
        let (relayed, promoted) = copy_direction_bounded(
            &mut reader,
            &mut writer,
            Duration::from_secs(30),
            None,
            Some(SPLICE_PROMOTION_BYTES),
            None,
        )
        .await
        .expect("at-threshold copy must hand over cleanly");
        assert_eq!(relayed, SPLICE_PROMOTION_BYTES);
        assert!(promoted, "threshold bytes must promote to splice");
    }

    #[tokio::test]
    async fn splice_fd_errors_bound_the_retry_and_finish_on_copy() {
        // An invalid descriptor fails every duplication. Two failures still
        // recover through the promotion retry; the third demotes the
        // direction to the plain async copy, which drains the rest.
        let total = 8 * 1024 * 1024_u64;
        let permits = Arc::new(Semaphore::new(1));
        let metrics = Metrics::default();
        let activity = RelayActivity::new();
        let written = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut reader = ChunkReader {
            chunks: std::collections::VecDeque::from([vec![0xabu8; total as usize]]),
        };
        let mut writer = CountingWriter {
            written: Arc::clone(&written),
        };
        finish_raw_vision_direction(
            &mut reader,
            &mut writer,
            Duration::from_secs(30),
            &activity,
            &metrics,
            &permits,
            -1,
            -1,
            64 * 1024,
            0,
            "test",
        )
        .await
        .expect("repeated fd failures must finish cleanly on the async copy");
        assert_eq!(written.load(std::sync::atomic::Ordering::SeqCst), total);
        assert_eq!(
            metrics.snapshot().splice_fd_error,
            u64::from(MAX_CONSECUTIVE_SPLICE_FD_ERRORS)
        );
        assert_eq!(
            permits.available_permits(),
            1,
            "the demoted direction must not keep the splice permit"
        );
    }

    #[tokio::test]
    async fn raw_fallback_buffer_grows_to_64_kib_only_when_flagged() {
        // The flagged copy grows past RELAY_BUFFER_LEN to 64 KiB once at
        // least 16 KiB is relayed. The unflagged copy stays capped at
        // RELAY_BUFFER_LEN. Both relay the same bytes without change.
        assert_eq!(RAW_FALLBACK_RELAY_BUFFER_LEN, 64 * 1024);
        assert_eq!(RAW_FALLBACK_GROW_THRESHOLD, 16 * 1024);
        let data: Vec<u8> = (0..128 * 1024_u32)
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        for allow_large_raw_buffer in [true, false] {
            let expected_max = if allow_large_raw_buffer {
                RAW_FALLBACK_RELAY_BUFFER_LEN
            } else {
                RELAY_BUFFER_LEN
            };
            let max_buf = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let collected = Arc::new(std::sync::Mutex::new(Vec::new()));
            let mut reader = MaxBufReader {
                data: data.clone(),
                pos: 0,
                max_buf: Arc::clone(&max_buf),
            };
            let mut writer = CollectingWriter {
                bytes: Arc::clone(&collected),
            };
            let (relayed, handed_over) = copy_direction_inner(
                &mut reader,
                &mut writer,
                Duration::from_secs(30),
                None,
                RelaySwitch {
                    allow_large_raw_buffer,
                    ..RelaySwitch::default()
                },
            )
            .await
            .expect("the copy must finish cleanly at EOF");
            assert_eq!(relayed, data.len() as u64);
            assert!(!handed_over);
            assert_eq!(
                max_buf.load(std::sync::atomic::Ordering::SeqCst),
                expected_max,
                "allow_large_raw_buffer={allow_large_raw_buffer} must cap reads at {expected_max}"
            );
            assert_eq!(
                *collected
                    .lock()
                    .expect("collecting writer lock must not be poisoned"),
                data,
                "allow_large_raw_buffer={allow_large_raw_buffer} must relay byte-exact data"
            );
        }
    }
}
