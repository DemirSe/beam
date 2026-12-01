//! Bounded DNS lookups with a short-lived positive cache and in-flight
//! coalescing, shared by the TCP dial, XUDP, and legacy UDP paths.
//!
//! `tokio::net::lookup_host` runs `getaddrinfo` on the blocking pool. A caller
//! timeout cancels only the caller's wait: the blocking job keeps running
//! until the resolver returns. During a resolver outage those orphaned jobs
//! compete with relay work for the same pool. Each lookup therefore holds a
//! process-wide admission permit inside its own task, and the permit is
//! released only when the blocking job finishes, so one outage is bounded at
//! [`MAX_CONCURRENT_JOBS`] jobs instead of the blocking-pool size.
//!
//! Successful lookups are cached briefly ([`CACHE_TTL`]) in a bounded table
//! ([`MAX_CACHE_ENTRIES`]) and concurrent cold lookups for the same hostname
//! are coalesced so a browser's parallel connection burst triggers one
//! `getaddrinfo` job instead of dozens. Errors and empty results are never
//! cached.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use tokio::net::lookup_host;
use tokio::sync::{Semaphore, watch};
use tokio::time::{Instant, timeout_at};

/// Blocking resolver jobs allowed to run at the same time process-wide.
///
/// The TCP dial, XUDP, and legacy UDP share this budget. It is small enough
/// that a resolver outage leaves blocking threads for relay work, and large
/// enough for a browser's parallel connection burst.
const MAX_CONCURRENT_JOBS: usize = 32;

/// How long a positive DNS result is reused across connections.
///
/// Short enough to follow CDN rotations and DNS failover quickly, while
/// eliminating repeated `getaddrinfo` calls during page loads and active use.
const CACHE_TTL: Duration = Duration::from_secs(30);

/// Maximum number of hostnames retained in the positive DNS cache.
const MAX_CACHE_ENTRIES: usize = 512;

/// Maximum number of distinct hostnames tracked for in-flight coalescing.
const MAX_IN_FLIGHT_LOOKUPS: usize = 128;

/// Maximum hostname length eligible for caching (RFC 1035 max domain length).
const MAX_CACHED_HOST_LEN: usize = 255;

/// Maximum resolved IP addresses stored per cached hostname.
const MAX_CACHED_ADDRS_PER_HOST: usize = 16;

type LookupOutcome = Result<Vec<IpAddr>, (io::ErrorKind, String)>;

#[derive(Clone)]
struct CacheEntry {
    ips: Vec<IpAddr>,
    expires_at: Instant,
}

struct CacheState {
    entries: HashMap<String, CacheEntry>,
    in_flight: HashMap<String, watch::Receiver<Option<LookupOutcome>>>,
}

struct DnsCache {
    ttl: Duration,
    max_entries: usize,
    state: Mutex<CacheState>,
}

struct InFlightGuard {
    cache: Arc<DnsCache>,
    key: String,
    active: bool,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if self.active {
            let mut state = self
                .cache
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.in_flight.remove(&self.key);
        }
    }
}

impl DnsCache {
    fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            ttl,
            max_entries,
            state: Mutex::new(CacheState {
                entries: HashMap::new(),
                in_flight: HashMap::new(),
            }),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, CacheState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn insert_positive(state: &mut CacheState, max_entries: usize, key: String, entry: CacheEntry) {
        if max_entries == 0 || entry.ips.is_empty() {
            return;
        }
        let now = Instant::now();
        if !state.entries.contains_key(&key) && state.entries.len() >= max_entries {
            state
                .entries
                .retain(|_, existing| existing.expires_at > now);
            if state.entries.len() >= max_entries
                && let Some(oldest_key) = state
                    .entries
                    .iter()
                    .min_by_key(|(_, existing)| existing.expires_at)
                    .map(|(existing_key, _)| existing_key.clone())
            {
                state.entries.remove(&oldest_key);
            }
        }
        state.entries.insert(key, entry);
    }

    async fn lookup_with<F, Fut>(
        self: &Arc<Self>,
        host: &str,
        port: u16,
        deadline: Instant,
        resolve: F,
    ) -> io::Result<Vec<SocketAddr>>
    where
        F: Fn(String, u16, Instant) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'static,
    {
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        if host.len() > MAX_CACHED_HOST_LEN {
            return resolve(host.to_owned(), port, deadline).await;
        }

        let resolve = Arc::new(resolve);
        let key = host.to_ascii_lowercase();

        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(timed_out());
            }

            let rx_to_await: Option<watch::Receiver<Option<LookupOutcome>>>;
            let leader_tx: Option<watch::Sender<Option<LookupOutcome>>>;

            {
                let mut state = self.lock_state();
                if let Some(entry) = state.entries.get(&key) {
                    if entry.expires_at > now {
                        return Ok(entry
                            .ips
                            .iter()
                            .map(|&ip| SocketAddr::new(ip, port))
                            .collect());
                    }
                    state.entries.remove(&key);
                }

                if let Some(existing_rx) = state.in_flight.get(&key) {
                    rx_to_await = Some(existing_rx.clone());
                    leader_tx = None;
                } else if state.in_flight.len() < MAX_IN_FLIGHT_LOOKUPS {
                    let (tx, rx) = watch::channel(None);
                    state.in_flight.insert(key.clone(), rx.clone());
                    rx_to_await = Some(rx);
                    leader_tx = Some(tx);
                } else {
                    rx_to_await = None;
                    leader_tx = None;
                }
            }

            let Some(mut rx) = rx_to_await else {
                return resolve(host.to_owned(), port, deadline).await;
            };

            let is_leader = leader_tx.is_some();
            if let Some(tx) = leader_tx {
                let cache = Arc::clone(self);
                let host_owned = host.to_owned();
                let guard_key = key.clone();
                let resolve = Arc::clone(&resolve);
                tokio::spawn(async move {
                    let mut guard = InFlightGuard {
                        cache: Arc::clone(&cache),
                        key: guard_key,
                        active: true,
                    };
                    let outcome: LookupOutcome = match resolve(host_owned, port, deadline).await {
                        Ok(addrs) => {
                            let mut ips =
                                Vec::with_capacity(addrs.len().min(MAX_CACHED_ADDRS_PER_HOST));
                            for addr in addrs {
                                if ips.len() < MAX_CACHED_ADDRS_PER_HOST
                                    && !ips.contains(&addr.ip())
                                {
                                    ips.push(addr.ip());
                                }
                            }
                            Ok(ips)
                        }
                        Err(error) => Err((error.kind(), error.to_string())),
                    };

                    {
                        let mut state = cache.lock_state();
                        if let Ok(ref ips) = outcome
                            && !ips.is_empty()
                        {
                            Self::insert_positive(
                                &mut state,
                                cache.max_entries,
                                guard.key.clone(),
                                CacheEntry {
                                    ips: ips.clone(),
                                    expires_at: Instant::now() + cache.ttl,
                                },
                            );
                        }
                        state.in_flight.remove(&guard.key);
                        guard.active = false;
                    }
                    let _ = tx.send(Some(outcome));
                });
            }

            let wait_result = timeout_at(deadline, async {
                loop {
                    if let Some(outcome) = rx.borrow().clone() {
                        return Ok(outcome);
                    }
                    if rx.changed().await.is_err() {
                        return Err(io::Error::other("DNS lookup task failed"));
                    }
                }
            })
            .await;

            match wait_result {
                Ok(Ok(Ok(ips))) => {
                    return Ok(ips
                        .into_iter()
                        .map(|ip| SocketAddr::new(ip, port))
                        .collect());
                }
                Ok(Ok(Err((io::ErrorKind::TimedOut, _))))
                    if !is_leader && Instant::now() < deadline =>
                {
                    // A shorter-deadline leader timed out before our own
                    // deadline; retry with our remaining budget instead of
                    // inheriting the leader's timeout.
                    continue;
                }
                Ok(Ok(Err((kind, message)))) => return Err(io::Error::new(kind, message)),
                Ok(Err(error)) => return Err(error),
                Err(_) => return Err(timed_out()),
            }
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.lock_state().entries.len()
    }
}

fn limiter() -> &'static Arc<Semaphore> {
    static LIMITER: OnceLock<Arc<Semaphore>> = OnceLock::new();
    LIMITER.get_or_init(|| Arc::new(Semaphore::new(MAX_CONCURRENT_JOBS)))
}

fn cache() -> &'static Arc<DnsCache> {
    static CACHE: OnceLock<Arc<DnsCache>> = OnceLock::new();
    CACHE.get_or_init(|| Arc::new(DnsCache::new(CACHE_TTL, MAX_CACHE_ENTRIES)))
}

/// Resolves `host:port` before `deadline` and holds a DNS admission permit
/// until the blocking job really finishes.
///
/// A numeric literal returns directly: it needs no `getaddrinfo`, so a full
/// admission budget (or a resolver outage) must never delay an IP target.
/// Positive domain lookups are reused for [`CACHE_TTL`] and concurrent cold
/// lookups for the same hostname share one blocking job.
///
/// A [`io::ErrorKind::TimedOut`] error releases the caller, not the job: the
/// job keeps its permit and exits on its own, so many slow lookups
/// backpressure new ones instead of growing the blocking pool. Resolver
/// failures keep their own error kind.
pub async fn lookup_host_until(
    host: &str,
    port: u16,
    deadline: Instant,
) -> io::Result<Vec<SocketAddr>> {
    if let Ok(address) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(address, port)]);
    }
    cache()
        .lookup_with(host, port, deadline, |host, port, deadline| async move {
            admitted_lookup(Arc::clone(limiter()), deadline, move || async move {
                lookup_host((host.as_str(), port))
                    .await
                    .map(|addresses| addresses.collect::<Vec<_>>())
            })
            .await
        })
        .await
}

/// Runs one resolver job under an admission permit.
///
/// The spawned task owns the permit, so a caller that gives up cannot release
/// it while the job is still running. The job is a parameter so tests can
/// synchronize one instead of depending on a real stalled resolver.
async fn admitted_lookup<F, Fut>(
    limiter: Arc<Semaphore>,
    deadline: Instant,
    job: F,
) -> io::Result<Vec<SocketAddr>>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'static,
{
    let permit = timeout_at(deadline, limiter.acquire_owned())
        .await
        .map_err(|_| timed_out())?
        .map_err(|_| io::Error::other("DNS admission limiter closed"))?;
    let mut job = tokio::spawn(async move {
        let _permit = permit;
        job().await
    });
    match timeout_at(deadline, &mut job).await {
        Ok(joined) => joined.map_err(|error| io::Error::other(error.to_string()))?,
        Err(_) => Err(timed_out()),
    }
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "DNS lookup deadline elapsed")
}

/// Holds every admission permit so a test can prove a path bypasses the
/// limiter. The permit is released when the caller drops it.
#[cfg(test)]
pub(crate) async fn hold_all_permits_for_test() -> tokio::sync::OwnedSemaphorePermit {
    Arc::clone(limiter())
        .acquire_many_owned(MAX_CONCURRENT_JOBS as u32)
        .await
        .expect("the DNS admission limiter is open")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn resolves_a_local_name_before_the_deadline() {
        let deadline = Instant::now() + Duration::from_secs(5);
        let addresses = lookup_host_until("localhost", 80, deadline)
            .await
            .expect("localhost must resolve");
        assert!(!addresses.is_empty(), "a resolved name has an address");
    }

    #[tokio::test]
    async fn an_exhausted_budget_reports_a_timeout() {
        // Hold every permit so an uncached lookup waits instead of resolving.
        let held = hold_all_permits_for_test().await;
        let deadline = Instant::now() + Duration::from_millis(20);
        let error = lookup_host_until("uncached-budget-check.invalid", 80, deadline)
            .await
            .expect_err("a full DNS budget must not resolve an uncached name");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        drop(held);
    }

    #[tokio::test]
    async fn numeric_literals_bypass_an_exhausted_budget() {
        let held = hold_all_permits_for_test().await;
        let deadline = Instant::now() + Duration::from_millis(20);
        assert_eq!(
            lookup_host_until("127.0.0.1", 443, deadline)
                .await
                .expect("an IPv4 literal needs no resolver job"),
            vec![SocketAddr::from(([127, 0, 0, 1], 443))]
        );
        assert_eq!(
            lookup_host_until("::1", 443, deadline)
                .await
                .expect("an IPv6 literal needs no resolver job"),
            vec![SocketAddr::from((Ipv6Addr::LOCALHOST, 443))]
        );
        drop(held);
    }

    #[tokio::test]
    async fn cached_domain_bypasses_an_exhausted_budget() {
        // Warm the cache for localhost first, then exhaust every DNS permit.
        let warm_deadline = Instant::now() + Duration::from_secs(5);
        let warm = lookup_host_until("localhost", 443, warm_deadline)
            .await
            .expect("warm lookup must resolve");
        assert!(!warm.is_empty());

        let held = hold_all_permits_for_test().await;
        let tight_deadline = Instant::now() + Duration::from_millis(20);
        let hit = lookup_host_until("localhost", 8443, tight_deadline)
            .await
            .expect("cached domain must serve without acquiring a DNS permit");
        assert!(hit.iter().all(|addr| addr.port() == 8443));
        drop(held);
    }

    #[tokio::test(start_paused = true)]
    async fn cache_reuses_positive_entry_normalizes_case_and_expires_after_ttl() {
        let cache = Arc::new(DnsCache::new(Duration::from_secs(30), 16));
        let calls = Arc::new(AtomicUsize::new(0));

        let resolve = |calls: Arc<AtomicUsize>| {
            move |_host: String, port: u16, _deadline: Instant| {
                let calls = Arc::clone(&calls);
                async move {
                    let n = calls.fetch_add(1, Ordering::SeqCst);
                    Ok(vec![SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::new(192, 0, 2, (n + 1) as u8)),
                        port,
                    )])
                }
            }
        };

        let first = cache
            .lookup_with(
                "Example.COM",
                443,
                Instant::now() + Duration::from_secs(2),
                resolve(Arc::clone(&calls)),
            )
            .await
            .expect("initial lookup");
        assert_eq!(first, vec![SocketAddr::from(([192, 0, 2, 1], 443))]);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Same host with different case and different port must hit cache.
        let second = cache
            .lookup_with(
                "example.com",
                80,
                Instant::now() + Duration::from_secs(2),
                resolve(Arc::clone(&calls)),
            )
            .await
            .expect("cached lookup");
        assert_eq!(second, vec![SocketAddr::from(([192, 0, 2, 1], 80))]);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Advance past the 30s TTL: next lookup must re-resolve.
        tokio::time::advance(Duration::from_secs(31)).await;
        let third = cache
            .lookup_with(
                "example.com",
                443,
                Instant::now() + Duration::from_secs(2),
                resolve(Arc::clone(&calls)),
            )
            .await
            .expect("post-ttl lookup");
        assert_eq!(third, vec![SocketAddr::from(([192, 0, 2, 2], 443))]);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn cache_never_stores_errors_or_empty_results() {
        let cache = Arc::new(DnsCache::new(Duration::from_secs(30), 16));
        let calls = Arc::new(AtomicUsize::new(0));

        // 1. Error must not be cached.
        let err = cache
            .lookup_with(
                "flaky.example",
                443,
                Instant::now() + Duration::from_secs(2),
                {
                    let calls = Arc::clone(&calls);
                    move |_, _, _| {
                        let calls = Arc::clone(&calls);
                        async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            Err(io::Error::new(io::ErrorKind::NotFound, "nxdomain"))
                        }
                    }
                },
            )
            .await
            .expect_err("first lookup fails");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);

        // 2. Empty result must not be cached.
        let empty = cache
            .lookup_with(
                "flaky.example",
                443,
                Instant::now() + Duration::from_secs(2),
                {
                    let calls = Arc::clone(&calls);
                    move |_, _, _| {
                        let calls = Arc::clone(&calls);
                        async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            Ok(Vec::new())
                        }
                    }
                },
            )
            .await
            .expect("empty lookup");
        assert!(empty.is_empty());
        assert_eq!(cache.len(), 0);

        // 3. Subsequent success must run the resolver and populate the cache.
        let ok = cache
            .lookup_with(
                "flaky.example",
                443,
                Instant::now() + Duration::from_secs(2),
                {
                    let calls = Arc::clone(&calls);
                    move |_, port, _| {
                        let calls = Arc::clone(&calls);
                        async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            Ok(vec![SocketAddr::from(([192, 0, 2, 9], port))])
                        }
                    }
                },
            )
            .await
            .expect("third lookup succeeds");
        assert_eq!(ok, vec![SocketAddr::from(([192, 0, 2, 9], 443))]);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(cache.len(), 1);
    }

    #[tokio::test]
    async fn cache_evicts_oldest_entries_at_capacity_bound() {
        let cache = Arc::new(DnsCache::new(Duration::from_secs(30), 8));
        for i in 0..20u8 {
            let host = format!("host-{i}.example");
            let res = cache
                .lookup_with(
                    &host,
                    443,
                    Instant::now() + Duration::from_secs(2),
                    move |_, port, _| async move {
                        Ok(vec![SocketAddr::from(([192, 0, 2, i + 1], port))])
                    },
                )
                .await
                .expect("lookup");
            assert_eq!(res.len(), 1);
        }
        assert_eq!(cache.len(), 8, "cache size must never exceed max_entries");
    }

    #[tokio::test(start_paused = true)]
    async fn concurrent_cold_lookups_coalesce_into_a_single_resolver_job() {
        let cache = Arc::new(DnsCache::new(Duration::from_secs(30), 16));
        let calls = Arc::new(AtomicUsize::new(0));

        const BURST: usize = 20;
        let start = Instant::now();
        let mut handles = Vec::with_capacity(BURST);
        for i in 0..BURST {
            let cache = Arc::clone(&cache);
            let calls = Arc::clone(&calls);
            let port = 443 + (i as u16 % 2);
            handles.push(tokio::spawn(async move {
                cache
                    .lookup_with(
                        "burst.example",
                        port,
                        Instant::now() + Duration::from_secs(2),
                        move |_, p, _| {
                            let calls = Arc::clone(&calls);
                            async move {
                                calls.fetch_add(1, Ordering::SeqCst);
                                tokio::time::sleep(Duration::from_millis(50)).await;
                                Ok(vec![SocketAddr::from(([192, 0, 2, 42], p))])
                            }
                        },
                    )
                    .await
            }));
        }

        for (i, handle) in handles.into_iter().enumerate() {
            let expected_port = 443 + (i as u16 % 2);
            let addrs = handle
                .await
                .expect("worker join")
                .expect("coalesced lookup must succeed");
            assert_eq!(
                addrs,
                vec![SocketAddr::from(([192, 0, 2, 42], expected_port))]
            );
        }
        let elapsed = start.elapsed();

        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "20 concurrent cold lookups for one domain must trigger exactly 1 resolver job"
        );
        assert_eq!(
            elapsed,
            Duration::from_millis(50),
            "all 20 callers must complete together when the single resolver job finishes"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn short_deadline_leader_does_not_fail_longer_deadline_follower() {
        let cache = Arc::new(DnsCache::new(Duration::from_secs(30), 16));
        let calls = Arc::new(AtomicUsize::new(0));

        let make_resolver = |calls: Arc<AtomicUsize>| {
            move |_host: String, port: u16, deadline: Instant| {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    timeout_at(deadline, tokio::time::sleep(Duration::from_millis(50)))
                        .await
                        .map_err(|_| timed_out())?;
                    Ok(vec![SocketAddr::from(([192, 0, 2, 77], port))])
                }
            }
        };

        // Already-expired deadline must fail immediately without calling resolve.
        let expired = cache
            .lookup_with(
                "race.example",
                443,
                Instant::now(),
                make_resolver(Arc::clone(&calls)),
            )
            .await
            .expect_err("already-expired deadline must time out immediately");
        assert_eq!(expired.kind(), io::ErrorKind::TimedOut);
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // Short-deadline leader (20 ms) + longer-deadline follower (200 ms) on a 50 ms lookup.
        let leader_cache = Arc::clone(&cache);
        let leader_calls = Arc::clone(&calls);
        let leader = tokio::spawn(async move {
            leader_cache
                .lookup_with(
                    "race.example",
                    443,
                    Instant::now() + Duration::from_millis(20),
                    make_resolver(leader_calls),
                )
                .await
        });

        // Let the leader register in `in_flight`, then launch the follower.
        tokio::time::sleep(Duration::from_millis(5)).await;
        let follower = cache
            .lookup_with(
                "race.example",
                8443,
                Instant::now() + Duration::from_millis(200),
                make_resolver(Arc::clone(&calls)),
            )
            .await
            .expect("longer-deadline follower must retry and succeed after leader times out");

        let leader_err = leader
            .await
            .expect("leader join")
            .expect_err("short-deadline leader must time out");
        assert_eq!(leader_err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(follower, vec![SocketAddr::from(([192, 0, 2, 77], 8443))]);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "leader timed out at 20 ms, follower retried once and succeeded"
        );
    }

    #[tokio::test]
    async fn a_cancelled_caller_keeps_the_permit_until_the_job_ends() {
        let limiter = Arc::new(Semaphore::new(1));
        let (release, wait) = tokio::sync::oneshot::channel::<()>();
        let caller = tokio::spawn(admitted_lookup(
            Arc::clone(&limiter),
            Instant::now() + Duration::from_secs(30),
            move || async move {
                let _ = wait.await;
                Ok(vec![SocketAddr::from(([127, 0, 0, 1], 53))])
            },
        ));
        // Let the job acquire the permit and block.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(limiter.available_permits(), 0);
        caller.abort();
        let _ = caller.await;
        assert_eq!(
            limiter.available_permits(),
            0,
            "cancelling the caller must not release the job's permit"
        );
        release.send(()).expect("the job is still waiting");
        timeout_at(Instant::now() + Duration::from_secs(5), async {
            while limiter.available_permits() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the permit returns only after the job ends");
    }

    #[tokio::test]
    async fn a_timed_out_caller_keeps_the_permit_until_the_job_ends() {
        let limiter = Arc::new(Semaphore::new(1));
        let (release, wait) = tokio::sync::oneshot::channel::<()>();
        let deadline = Instant::now() + Duration::from_millis(20);
        let error = admitted_lookup(Arc::clone(&limiter), deadline, move || async move {
            let _ = wait.await;
            Ok(vec![SocketAddr::from(([127, 0, 0, 1], 53))])
        })
        .await
        .expect_err("the caller deadline elapses before the job ends");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            limiter.available_permits(),
            0,
            "the blocking job still owns the admission permit"
        );
        release.send(()).expect("the job is still waiting");
        timeout_at(Instant::now() + Duration::from_secs(5), async {
            while limiter.available_permits() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the permit returns only after the job ends");
    }
}
