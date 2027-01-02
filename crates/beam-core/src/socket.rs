//! Shared socket helpers for the Beam v2 client and server paths.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Binds a socket descriptor to the VPN transport before it connects.
///
/// Android VPN services must protect every outgoing socket, or its traffic
/// loops back into the tunnel. The hook receives the raw descriptor of the
/// unconnected socket, so it can run `VpnService.protect` through JNI. Other
/// targets leave [`crate::v2::client::V2ClientConfig::socket_protector`] as `None`.
#[cfg(unix)]
pub type SocketProtector = Arc<dyn Fn(std::os::fd::RawFd) -> io::Result<()> + Send + Sync>;
/// Same hook on Windows, where a socket is identified by a `SOCKET` handle.
#[cfg(windows)]
pub type SocketProtector =
    Arc<dyn Fn(std::os::windows::io::RawSocket) -> io::Result<()> + Send + Sync>;

/// Pre-connect TCP maximum segment size.
///
/// Mobile carriers can advertise a 1500-byte MSS and drop larger packets
/// without returning ICMP fragmentation-needed. Setting this before connect
/// limits both the MSS advertised in our SYN and the local send size, so
/// downloads and uploads stay below that path MTU. 1400 leaves room for TCP
/// timestamps and the IP/TCP headers.
pub const TARGET_MSS: u16 = 1400;

/// Consecutive TFO-enabled dial timeouts that trip the Fast Open breaker.
#[cfg(any(target_os = "linux", target_os = "android"))]
const TFO_TIMEOUT_TRIP_THRESHOLD: u32 = 2;
/// How long `TCP_FASTOPEN_CONNECT` stays disabled after the breaker trips.
/// A TFO-blackholing middlebox must not flap the breaker back on at the next
/// non-TFO success, so only this cooldown (or process restart) re-arms it.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) const TFO_COOLDOWN_MS: u64 = 10 * 60 * 1000;
/// Consecutive TFO-enabled dial timeouts (TCP connect or handshake).
#[cfg(any(target_os = "linux", target_os = "android"))]
static TFO_CONSECUTIVE_TIMEOUTS: AtomicU32 = AtomicU32::new(0);
/// Epoch milliseconds until which TFO is disabled; zero means armed.
#[cfg(any(target_os = "linux", target_os = "android"))]
static TFO_DISABLED_UNTIL_MS: AtomicU64 = AtomicU64::new(0);

/// Whether this dial's breaker is armed at `now_ms` for a dial over
/// `candidate_count` candidates: only while the breaker is armed. The
/// caller applies the result to the primary candidate only (see
/// `tfo_for_candidate`); every other candidate dials normally, so Happy
/// Eyeballs' 250 ms stagger for fallback candidates is unchanged. An
/// expired cooldown re-arms the breaker and clears the count.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn tfo_allowed_at(
    consecutive_timeouts: &AtomicU32,
    disabled_until_ms: &AtomicU64,
    candidate_count: usize,
    now_ms: u64,
) -> bool {
    if candidate_count == 0 {
        return false;
    }
    let until = disabled_until_ms.load(Ordering::Acquire);
    if now_ms < until {
        return false;
    }
    if until != 0 {
        disabled_until_ms.store(0, Ordering::Release);
        consecutive_timeouts.store(0, Ordering::Release);
    }
    true
}

/// Records one TFO-enabled dial timeout at `now_ms`. Returns `true` only for
/// the timeout that trips the breaker, so the caller logs the trip once.
/// A TFO blackhole surfaces as a connect timeout without a cached cookie
/// and as a handshake timeout with one (the SYN is deferred to first write).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn record_tfo_timeout_at(
    consecutive_timeouts: &AtomicU32,
    disabled_until_ms: &AtomicU64,
    now_ms: u64,
) -> bool {
    let count = consecutive_timeouts
        .fetch_add(1, Ordering::AcqRel)
        .saturating_add(1);
    if count < TFO_TIMEOUT_TRIP_THRESHOLD {
        return false;
    }
    disabled_until_ms.store(now_ms.saturating_add(TFO_COOLDOWN_MS), Ordering::Release);
    count == TFO_TIMEOUT_TRIP_THRESHOLD
}

/// Clears the consecutive-timeout count after a TFO-enabled dial succeeds.
/// Only TFO successes reach this, so a non-TFO success during cooldown can
/// never flap the breaker back on.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn record_tfo_success_at(consecutive_timeouts: &AtomicU32) {
    consecutive_timeouts.store(0, Ordering::Release);
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn tfo_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

/// Whether `addr` may set `TCP_FASTOPEN_CONNECT`: only the primary
/// candidate, and only while the breaker is armed for this dial. All
/// other candidates connect normally, preserving their stagger.
pub(crate) fn tfo_for_candidate(
    breaker_armed: bool,
    primary: Option<SocketAddr>,
    addr: SocketAddr,
) -> bool {
    breaker_armed && primary == Some(addr)
}

/// Whether this dial's TFO breaker is armed (`false` off Linux/Android).
pub(crate) fn tfo_enabled_for_dial(candidate_count: usize) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        tfo_allowed_at(
            &TFO_CONSECUTIVE_TIMEOUTS,
            &TFO_DISABLED_UNTIL_MS,
            candidate_count,
            tfo_now_ms(),
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = candidate_count;
        false
    }
}

/// Records a timeout of a TFO-enabled dial, tripping (and logging once) the
/// breaker at [`TFO_TIMEOUT_TRIP_THRESHOLD`] consecutive timeouts.
pub(crate) fn record_tfo_dial_timeout() {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if record_tfo_timeout_at(
        &TFO_CONSECUTIVE_TIMEOUTS,
        &TFO_DISABLED_UNTIL_MS,
        tfo_now_ms(),
    ) {
        tracing::warn!(
            cooldown_secs = TFO_COOLDOWN_MS / 1000,
            threshold = TFO_TIMEOUT_TRIP_THRESHOLD,
            "disabling TCP_FASTOPEN_CONNECT for the cooldown after consecutive TFO dial timeouts; continuing with normal connect"
        );
    }
}

/// Records a successful TFO-enabled dial, clearing the consecutive count.
pub(crate) fn record_tfo_dial_success() {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    record_tfo_success_at(&TFO_CONSECUTIVE_TIMEOUTS);
}

#[cfg(test)]
mod tests {
    #[test]
    fn target_mss_is_1400() {
        assert_eq!(super::TARGET_MSS, 1400);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn tfo_breaker_trips_after_two_consecutive_timeouts_and_cools_down() {
        use super::{
            TFO_COOLDOWN_MS, record_tfo_success_at, record_tfo_timeout_at, tfo_allowed_at,
            tfo_for_candidate,
        };
        use std::net::{Ipv4Addr, SocketAddr};
        use std::sync::atomic::{AtomicU32, AtomicU64};

        let consecutive = AtomicU32::new(0);
        let disabled_until = AtomicU64::new(0);
        let now = 1_000_000;
        // An armed breaker allows TFO at any candidate count, but the
        // caller applies it to the primary candidate only: fallbacks keep
        // connecting normally, so their 250 ms stagger is never defeated
        // by an immediate cached-cookie `connect` return.
        assert!(tfo_allowed_at(&consecutive, &disabled_until, 1, now));
        assert!(tfo_allowed_at(&consecutive, &disabled_until, 2, now));
        assert!(tfo_allowed_at(&consecutive, &disabled_until, 3, now));
        assert!(!tfo_allowed_at(&consecutive, &disabled_until, 0, now));
        let primary = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
        let fallback = SocketAddr::from((Ipv4Addr::LOCALHOST, 8443));
        assert!(tfo_for_candidate(true, Some(primary), primary));
        assert!(!tfo_for_candidate(true, Some(primary), fallback));
        assert!(!tfo_for_candidate(false, Some(primary), primary));
        assert!(!tfo_for_candidate(true, None, primary));
        // One timeout does not trip; a success clears the consecutive count.
        assert!(!record_tfo_timeout_at(&consecutive, &disabled_until, now));
        assert!(tfo_allowed_at(&consecutive, &disabled_until, 1, now));
        record_tfo_success_at(&consecutive);
        assert!(!record_tfo_timeout_at(&consecutive, &disabled_until, now));
        assert!(tfo_allowed_at(&consecutive, &disabled_until, 1, now));
        // The second consecutive timeout trips the breaker for the cooldown.
        assert!(record_tfo_timeout_at(&consecutive, &disabled_until, now));
        assert!(!tfo_allowed_at(&consecutive, &disabled_until, 1, now));
        assert!(!tfo_allowed_at(
            &consecutive,
            &disabled_until,
            1,
            now + TFO_COOLDOWN_MS - 1
        ));
        // After the cooldown the breaker re-arms with a cleared count, so
        // one fresh timeout does not re-trip it.
        assert!(tfo_allowed_at(
            &consecutive,
            &disabled_until,
            1,
            now + TFO_COOLDOWN_MS
        ));
        assert!(!record_tfo_timeout_at(
            &consecutive,
            &disabled_until,
            now + TFO_COOLDOWN_MS
        ));
        assert!(tfo_allowed_at(
            &consecutive,
            &disabled_until,
            1,
            now + TFO_COOLDOWN_MS
        ));
    }
}
