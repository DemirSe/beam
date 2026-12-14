//! Bounded RFC 8305 Happy Eyeballs dialing, shared by the server-side
//! destination dial and the client-side server dial.
//!
//! Candidates are deduplicated, address families interleaved, and capped.
//! Attempts start staggered by [`HAPPY_EYEBALLS_DELAY`]; a fast failure
//! starts the next candidate immediately. At most
//! [`MAX_CONCURRENT_DIAL_ATTEMPTS`] attempts run at once, all under one
//! shared deadline. The first success wins and the [`JoinSet`] drop aborts
//! every losing attempt, so losers never send protocol bytes.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::time::Duration;

use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until, timeout_at};

/// Stagger delay between parallel connect attempts (RFC 8305 §5).
pub const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);

/// Maximum resolved candidate addresses considered for one dial.
pub const MAX_DIAL_CANDIDATES: usize = 16;

/// Maximum connect attempts in flight simultaneously for one dial.
pub const MAX_CONCURRENT_DIAL_ATTEMPTS: usize = 4;

/// Errors returned by [`dial_addresses_with`].
#[derive(Debug)]
pub enum HappyEyeballsError {
    /// The shared deadline expired before any attempt succeeded.
    Timeout,
    /// Every candidate failed; carries the last attempt's error.
    Io(io::Error),
    /// No candidate address was supplied.
    Empty,
}

impl std::fmt::Display for HappyEyeballsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout => write!(f, "dial timed out"),
            Self::Io(error) => write!(f, "dial failed: {error}"),
            Self::Empty => write!(f, "no dial candidate address"),
        }
    }
}

impl std::error::Error for HappyEyeballsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Timeout | Self::Empty => None,
        }
    }
}

/// Reorders `addresses` per RFC 8305 §4: the first address's family stays
/// preferred, families then alternate, duplicates drop out, and the result
/// is capped at [`MAX_DIAL_CANDIDATES`].
///
/// The scan is bounded: each family keeps at most [`MAX_DIAL_CANDIDATES`]
/// entries (enough to fill the interleaved output), and the scan stops once
/// both families are full, so a huge caller-supplied list costs a linear
/// scan over short (<= 16) dedup lists instead of quadratic time and
/// unbounded allocation.
pub fn interleave_address_families(addresses: &[SocketAddr]) -> Vec<SocketAddr> {
    let Some(&first) = addresses.first() else {
        return Vec::new();
    };
    let prefer_v6 = first.is_ipv6();
    let mut primary: Vec<SocketAddr> = Vec::new();
    let mut secondary: Vec<SocketAddr> = Vec::new();
    for &addr in addresses {
        if primary.len() >= MAX_DIAL_CANDIDATES && secondary.len() >= MAX_DIAL_CANDIDATES {
            break;
        }
        // An address's family alone decides its vec, so it can never be a
        // duplicate of an entry in the other family's vec.
        let target = if addr.is_ipv6() == prefer_v6 {
            &mut primary
        } else {
            &mut secondary
        };
        if target.len() < MAX_DIAL_CANDIDATES && !target.contains(&addr) {
            target.push(addr);
        }
    }

    let mut ordered =
        Vec::with_capacity((primary.len() + secondary.len()).min(MAX_DIAL_CANDIDATES));
    let mut p_iter = primary.into_iter();
    let mut s_iter = secondary.into_iter();
    while ordered.len() < MAX_DIAL_CANDIDATES {
        let mut progressed = false;
        if let Some(addr) = p_iter.next() {
            ordered.push(addr);
            progressed = true;
            if ordered.len() == MAX_DIAL_CANDIDATES {
                break;
            }
        }
        if let Some(addr) = s_iter.next() {
            ordered.push(addr);
            progressed = true;
        }
        if !progressed {
            break;
        }
    }
    ordered
}

/// Resolves `host:port` to the bounded, interleaved candidate list.
///
/// An IP-literal `host` returns exactly one candidate without touching the
/// resolver, preserving the single-address fast path. Blocking: callers
/// resolve before any tunnel owns the default route (config build time).
pub fn resolve_candidates_blocking(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    // Bound the materialization: stop once 16 unique addresses per family
    // have been seen (enough to fill the interleaved output), instead of
    // collecting the whole resolver result first.
    let mut resolved: Vec<SocketAddr> = Vec::new();
    let mut unique_v4 = 0usize;
    let mut unique_v6 = 0usize;
    for addr in (host, port).to_socket_addrs()? {
        if unique_v4 >= MAX_DIAL_CANDIDATES && unique_v6 >= MAX_DIAL_CANDIDATES {
            break;
        }
        if resolved.contains(&addr) {
            continue;
        }
        match addr {
            SocketAddr::V4(_) if unique_v4 < MAX_DIAL_CANDIDATES => unique_v4 += 1,
            SocketAddr::V6(_) if unique_v6 < MAX_DIAL_CANDIDATES => unique_v6 += 1,
            _ => continue,
        }
        resolved.push(addr);
    }
    let ordered = interleave_address_families(&resolved);
    if ordered.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "host resolved to no usable address",
        ));
    }
    Ok(ordered)
}

/// Races TCP connect attempts over `addresses` under one shared `deadline`.
///
/// At most [`MAX_CONCURRENT_DIAL_ATTEMPTS`] attempts are in flight; a
/// candidate beyond that cap launches only when a slot frees. Candidates
/// that stall until the deadline therefore keep later candidates
/// unattempted within this dial (each fresh dial repeats the race).
///
/// `connect` builds one attempt per candidate and must apply every
/// per-socket setup (protection hook, socket options) itself, before
/// connecting. A single unique candidate dials inline with no spawned
/// tasks, exactly like a plain connect under `deadline`.
pub async fn dial_addresses_with<T, F, Fut>(
    addresses: &[SocketAddr],
    deadline: Instant,
    stagger: Duration,
    mut connect: F,
) -> Result<T, HappyEyeballsError>
where
    T: Send + 'static,
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = io::Result<T>> + Send + 'static,
{
    let ordered = interleave_address_families(addresses);
    if ordered.is_empty() {
        return Err(HappyEyeballsError::Empty);
    }
    if Instant::now() >= deadline {
        return Err(HappyEyeballsError::Timeout);
    }

    // Single-address fast path (IP literals and single-record hostnames):
    // avoid spawning a JoinSet task when there is nothing to race.
    if ordered.len() == 1 {
        let addr = match ordered.first() {
            Some(addr) => *addr,
            None => return Err(HappyEyeballsError::Empty),
        };
        return match timeout_at(deadline, connect(addr)).await {
            Ok(Ok(stream)) => Ok(stream),
            Ok(Err(error)) => Err(HappyEyeballsError::Io(error)),
            Err(_) => Err(HappyEyeballsError::Timeout),
        };
    }

    let mut in_flight: JoinSet<io::Result<T>> = JoinSet::new();
    let mut next_index = 0usize;
    let mut last_error: Option<io::Error> = None;

    // Launch the first candidate immediately.
    let Some(first) = ordered.get(next_index).copied() else {
        return Err(HappyEyeballsError::Empty);
    };
    next_index += 1;
    in_flight.spawn(connect(first));
    let mut next_attempt_at = Instant::now() + stagger;

    loop {
        if Instant::now() >= deadline {
            return Err(HappyEyeballsError::Timeout);
        }

        // If every prior attempt failed fast, launch the next candidate
        // without waiting for the stagger timer (RFC 8305 §5).
        if in_flight.is_empty() {
            match ordered.get(next_index).copied() {
                Some(addr) => {
                    next_index += 1;
                    in_flight.spawn(connect(addr));
                    next_attempt_at = Instant::now() + stagger;
                }
                None => {
                    return Err(HappyEyeballsError::Io(last_error.unwrap_or_else(|| {
                        io::Error::new(io::ErrorKind::AddrNotAvailable, "no dial candidate")
                    })));
                }
            }
        }

        let can_launch_more =
            next_index < ordered.len() && in_flight.len() < MAX_CONCURRENT_DIAL_ATTEMPTS;

        if can_launch_more {
            let wake_at = next_attempt_at.min(deadline);
            tokio::select! {
                biased;
                Some(joined) = in_flight.join_next() => {
                    match joined {
                        Ok(Ok(stream)) => return Ok(stream),
                        Ok(Err(error)) => last_error = Some(error),
                        Err(error) => last_error = Some(io::Error::other(error.to_string())),
                    }
                    // A failure freed an in-flight slot: pull the next
                    // launch to now instead of waiting out the stagger
                    // anchored at the last launch (bounded by the cap).
                    if in_flight.len() < MAX_CONCURRENT_DIAL_ATTEMPTS {
                        next_attempt_at = Instant::now();
                    }
                }
                () = sleep_until(wake_at) => {
                    if Instant::now() >= deadline {
                        return Err(HappyEyeballsError::Timeout);
                    }
                    if let Some(addr) = ordered.get(next_index).copied() {
                        next_index += 1;
                        in_flight.spawn(connect(addr));
                        next_attempt_at = Instant::now() + stagger;
                    }
                }
            }
        } else {
            tokio::select! {
                biased;
                Some(joined) = in_flight.join_next() => {
                    match joined {
                        Ok(Ok(stream)) => return Ok(stream),
                        Ok(Err(error)) => last_error = Some(error),
                        Err(error) => last_error = Some(io::Error::other(error.to_string())),
                    }
                    if in_flight.len() < MAX_CONCURRENT_DIAL_ATTEMPTS {
                        next_attempt_at = Instant::now();
                    }
                }
                () = sleep_until(deadline) => {
                    return Err(HappyEyeballsError::Timeout);
                }
            }
        }
    }
    // Returning drops `in_flight`, aborting every losing attempt.
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;
    use tokio::time::timeout;

    fn v6(host: u16) -> SocketAddr {
        SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, host), 443))
    }

    fn v4(host: u8) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::new(192, 0, 2, host), 443))
    }

    #[test]
    fn interleave_alternates_preserves_preference_dedups_and_caps() {
        assert_eq!(
            interleave_address_families(&[v6(1), v6(2), v6(1), v6(3), v4(1), v4(2), v4(1)]),
            vec![v6(1), v4(1), v6(2), v4(2), v6(3)]
        );
        assert_eq!(
            interleave_address_families(&[v4(1), v4(2), v6(1)]),
            vec![v4(1), v6(1), v4(2)]
        );
        assert!(interleave_address_families(&[]).is_empty());
        assert_eq!(interleave_address_families(&[v4(1), v4(1)]), vec![v4(1)]);

        let many: Vec<SocketAddr> = (1..=32u16)
            .map(|port| SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
            .collect();
        assert_eq!(
            interleave_address_families(&many).len(),
            MAX_DIAL_CANDIDATES
        );
    }

    #[test]
    fn interleave_huge_input_stays_bounded() {
        // 100k distinct ports: without the per-family cap this scan is
        // quadratic; with it only the first 16 per family are kept.
        let many: Vec<SocketAddr> = (0..100_000u32)
            .map(|port| {
                SocketAddr::from((
                    Ipv4Addr::LOCALHOST,
                    u16::try_from(port % 60_000).expect("port"),
                ))
            })
            .collect();
        assert_eq!(
            interleave_address_families(&many).len(),
            MAX_DIAL_CANDIDATES
        );
    }

    #[tokio::test(start_paused = true)]
    async fn failure_with_slot_free_pulls_next_launch_before_stagger() {
        // A1 stalls past the stagger, A2 launches at +250 ms and fails at
        // +260 ms while A1 is still in flight. The freed slot must launch
        // A3 immediately, not at the +500 ms stagger anchored at A2.
        // All IPv4 so interleaving keeps this exact launch order.
        let a1 = SocketAddr::from((Ipv4Addr::LOCALHOST, 10041));
        let a2 = SocketAddr::from((Ipv4Addr::LOCALHOST, 10042));
        let a3 = SocketAddr::from((Ipv4Addr::LOCALHOST, 10043));
        let start = Instant::now();
        let winner = dial_addresses_with(
            &[a1, a2, a3],
            start + Duration::from_secs(3),
            Duration::from_millis(250),
            |addr| async move {
                match addr {
                    a if a == a1 => {
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        Err(io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            "slow fail",
                        ))
                    }
                    a if a == a2 => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        Err(io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            "fast fail",
                        ))
                    }
                    a => Ok(a),
                }
            },
        )
        .await
        .expect("third candidate must win");
        assert_eq!(winner, a3);
        assert!(
            start.elapsed() < Duration::from_millis(400),
            "freed slot must not wait for the +500 ms stagger: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn resolve_blocking_keeps_ip_literal_single_and_bounded() {
        assert_eq!(
            resolve_candidates_blocking("203.0.113.10", 443).expect("v4 literal"),
            vec![SocketAddr::from((Ipv4Addr::new(203, 0, 113, 10), 443))]
        );
        assert_eq!(
            resolve_candidates_blocking("2001:db8::1", 8443).expect("v6 literal"),
            vec![SocketAddr::from((
                "2001:db8::1".parse::<Ipv6Addr>().expect("v6 literal"),
                8443,
            ))]
        );

        let resolved = resolve_candidates_blocking("localhost", 443).expect("localhost");
        assert!(!resolved.is_empty(), "localhost must resolve");
        assert!(
            resolved.len() <= MAX_DIAL_CANDIDATES,
            "candidates capped: {}",
            resolved.len()
        );
        assert!(
            resolved.iter().any(|addr| addr.ip().is_loopback()),
            "localhost candidates must include a loopback address: {resolved:?}"
        );
    }

    struct DropNotify(Arc<Notify>);

    impl Drop for DropNotify {
        fn drop(&mut self) {
            self.0.notify_one();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_first_fails_over_at_stagger_and_cancels_loser() {
        let dropped = Arc::new(Notify::new());
        let attempts = Arc::new(AtomicUsize::new(0));
        // Interleaving puts the healthy v4 second, after one stagger.
        let addrs = [
            SocketAddr::from((Ipv6Addr::LOCALHOST, 10001)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, 10002)),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 10003)),
        ];
        let start = Instant::now();
        let deadline = start + Duration::from_secs(3);

        let winner = dial_addresses_with(&addrs, deadline, HAPPY_EYEBALLS_DELAY, |addr| {
            let attempts = Arc::clone(&attempts);
            let dropped = Arc::clone(&dropped);
            async move {
                attempts.fetch_add(1, Ordering::SeqCst);
                if addr.is_ipv6() {
                    let _guard = DropNotify(dropped);
                    std::future::pending::<io::Result<SocketAddr>>().await
                } else {
                    Ok(addr)
                }
            }
        })
        .await
        .expect("healthy fallback must win");

        assert_eq!(winner, addrs[2]);
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert_eq!(
            start.elapsed(),
            HAPPY_EYEBALLS_DELAY,
            "failover must happen at the stagger, not the full timeout"
        );
        timeout(Duration::from_secs(1), dropped.notified())
            .await
            .expect("losing stalled attempt must be cancelled and dropped");
    }

    #[tokio::test(start_paused = true)]
    async fn fast_failure_skips_the_stagger() {
        let refused = SocketAddr::from((Ipv6Addr::LOCALHOST, 10011));
        let healthy = SocketAddr::from((Ipv4Addr::LOCALHOST, 10012));
        let start = Instant::now();

        let winner = dial_addresses_with(
            &[refused, healthy],
            start + Duration::from_secs(3),
            Duration::from_millis(500),
            |addr| async move {
                if addr.is_ipv6() {
                    Err(io::Error::new(io::ErrorKind::ConnectionRefused, "refused"))
                } else {
                    Ok(addr)
                }
            },
        )
        .await
        .expect("healthy fallback must win");

        assert_eq!(winner, healthy);
        assert!(
            start.elapsed() < Duration::from_millis(50),
            "fast failure must not wait out the stagger: {:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn healthy_primary_never_dials_secondary() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let primary = SocketAddr::from((Ipv6Addr::LOCALHOST, 10021));
        let secondary = SocketAddr::from((Ipv4Addr::LOCALHOST, 10022));

        let winner = dial_addresses_with(
            &[primary, secondary],
            Instant::now() + Duration::from_secs(2),
            HAPPY_EYEBALLS_DELAY,
            |addr| {
                let attempts = Arc::clone(&attempts);
                async move {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    Ok(addr)
                }
            },
        )
        .await
        .expect("primary must succeed");

        assert_eq!(winner, primary);
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn in_flight_attempts_are_bounded_and_share_the_deadline() {
        struct ActiveGuard(Arc<AtomicUsize>);
        impl Drop for ActiveGuard {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(AtomicUsize::new(0));
        let addrs: Vec<SocketAddr> = (1..=8u16)
            .map(|port| SocketAddr::from((Ipv4Addr::LOCALHOST, 20000 + port)))
            .collect();
        let start = Instant::now();

        let err = dial_addresses_with(
            &addrs,
            start + Duration::from_millis(120),
            Duration::from_millis(10),
            |_addr| {
                let active = Arc::clone(&active);
                let peak = Arc::clone(&peak);
                let started = Arc::clone(&started);
                async move {
                    started.fetch_add(1, Ordering::SeqCst);
                    let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(current, Ordering::SeqCst);
                    let _guard = ActiveGuard(active);
                    std::future::pending::<io::Result<SocketAddr>>().await
                }
            },
        )
        .await
        .expect_err("all stalled candidates must time out");

        assert!(matches!(err, HappyEyeballsError::Timeout), "got {err:?}");
        assert_eq!(
            peak.load(Ordering::SeqCst),
            MAX_CONCURRENT_DIAL_ATTEMPTS,
            "in-flight attempts must stop at the bound"
        );
        // Pinned truncation: with every slot stalled until the deadline,
        // candidates 5-8 are never launched in this dial.
        assert_eq!(
            started.load(Ordering::SeqCst),
            MAX_CONCURRENT_DIAL_ATTEMPTS,
            "stalled slots must not launch later candidates"
        );
        assert_eq!(start.elapsed(), Duration::from_millis(120));
    }

    #[tokio::test]
    async fn all_failures_return_last_io_error_and_empty_is_typed() {
        let addrs = [
            SocketAddr::from((Ipv6Addr::LOCALHOST, 10031)),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 10032)),
        ];
        let err = dial_addresses_with(
            &addrs,
            Instant::now() + Duration::from_secs(2),
            Duration::from_millis(10),
            |_addr| async move {
                Err::<SocketAddr, _>(io::Error::new(io::ErrorKind::ConnectionRefused, "no"))
            },
        )
        .await
        .expect_err("all candidates refused");
        assert!(
            matches!(&err, HappyEyeballsError::Io(e) if e.kind() == io::ErrorKind::ConnectionRefused),
            "got {err:?}"
        );

        let err = dial_addresses_with(
            &[],
            Instant::now() + Duration::from_secs(1),
            Duration::from_millis(10),
            |addr| async move { Ok(addr) },
        )
        .await
        .expect_err("no candidates");
        assert!(matches!(err, HappyEyeballsError::Empty), "got {err:?}");
    }
}
