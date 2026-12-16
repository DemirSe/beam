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

mod stub;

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

/// How long a positive DNS result is served fresh without background refresh.
///
/// Short enough to follow CDN rotations and DNS failover quickly, while
/// eliminating repeated `getaddrinfo` calls during page loads and active use.
const CACHE_TTL: Duration = Duration::from_secs(30);

/// Additional window after [`CACHE_TTL`] during which a cached entry is served
/// immediately while a single background lookup refreshes it
/// (stale-while-revalidate).
///
/// Active domains stay warm without ever paying a synchronous `getaddrinfo`
/// stall at the 30 s boundary, while entries unused past `CACHE_TTL +
/// CACHE_STALE_TTL` expire and resolve synchronously on next use.
const CACHE_STALE_TTL: Duration = Duration::from_secs(90);

/// Deadline for one background stale-while-revalidate refresh job.
const BACKGROUND_REFRESH_TIMEOUT: Duration = Duration::from_secs(2);

/// Cooldown before retrying a failed or timed-out background SWR refresh for
/// the same stale entry, preventing refresh storms and admission-permit
/// exhaustion during a resolver outage.
const BACKGROUND_REFRESH_FAILURE_COOLDOWN: Duration = Duration::from_secs(5);

/// Maximum number of hostnames retained in the positive DNS cache.
const MAX_CACHE_ENTRIES: usize = 512;

/// Maximum number of distinct hostnames tracked for in-flight coalescing.
const MAX_IN_FLIGHT_LOOKUPS: usize = 128;

/// Maximum hostname length eligible for caching (RFC 1035 max domain length).
const MAX_CACHED_HOST_LEN: usize = 255;

/// Maximum resolved IP addresses stored per cached hostname.
const MAX_CACHED_ADDRS_PER_HOST: usize = 16;

type LookupOutcome = Result<Vec<IpAddr>, (io::ErrorKind, String)>;
type LookupSender = watch::Sender<Option<LookupOutcome>>;
type LookupReceiver = watch::Receiver<Option<LookupOutcome>>;

#[derive(Clone)]
struct CacheEntry {
    ips: Vec<IpAddr>,
    fresh_until: Instant,
    stale_until: Instant,
    next_refresh_at: Instant,
}

struct CacheState {
    entries: HashMap<String, CacheEntry>,
    in_flight: HashMap<String, LookupReceiver>,
}

struct DnsCache {
    ttl: Duration,
    stale_ttl: Duration,
    refresh_timeout: Duration,
    refresh_failure_cooldown: Duration,
    max_entries: usize,
    state: Mutex<CacheState>,
}

struct InFlightGuard {
    cache: Arc<DnsCache>,
    key: String,
    active: bool,
}

impl InFlightGuard {
    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if self.active {
            let mut state = self
                .cache
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(entry) = state.entries.get_mut(&self.key) {
                entry.next_refresh_at = Instant::now() + self.cache.refresh_failure_cooldown;
            }
            state.in_flight.remove(&self.key);
        }
    }
}

impl DnsCache {
    #[cfg(test)]
    fn new(ttl: Duration, max_entries: usize) -> Self {
        Self::with_stale(
            ttl,
            Duration::ZERO,
            BACKGROUND_REFRESH_TIMEOUT,
            BACKGROUND_REFRESH_FAILURE_COOLDOWN,
            max_entries,
        )
    }

    fn with_stale(
        ttl: Duration,
        stale_ttl: Duration,
        refresh_timeout: Duration,
        refresh_failure_cooldown: Duration,
        max_entries: usize,
    ) -> Self {
        Self {
            ttl,
            stale_ttl,
            refresh_timeout,
            refresh_failure_cooldown,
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
                .retain(|_, existing| existing.stale_until > now);
            if state.entries.len() >= max_entries
                && let Some(oldest_key) = state
                    .entries
                    .iter()
                    .min_by_key(|(_, existing)| existing.fresh_until)
                    .map(|(existing_key, _)| existing_key.clone())
            {
                state.entries.remove(&oldest_key);
            }
        }
        state.entries.insert(key, entry);
    }

    fn spawn_lookup_job<F, Fut>(
        self: &Arc<Self>,
        tx: watch::Sender<Option<LookupOutcome>>,
        host_owned: String,
        key: String,
        port: u16,
        deadline: Instant,
        resolve: Arc<F>,
    ) where
        F: Fn(String, u16, Instant) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = io::Result<stub::ResolvedIps>> + Send + 'static,
    {
        let cache = Arc::clone(self);
        let mut guard = InFlightGuard {
            cache: Arc::clone(&cache),
            key,
            active: true,
        };
        tokio::spawn(async move {
            let (outcome, ttl): (LookupOutcome, Duration) =
                match resolve(host_owned, port, deadline).await {
                    Ok(resolved) => {
                        let mut ips =
                            Vec::with_capacity(resolved.ips.len().min(MAX_CACHED_ADDRS_PER_HOST));
                        for ip in resolved.ips {
                            if ips.len() < MAX_CACHED_ADDRS_PER_HOST && !ips.contains(&ip) {
                                ips.push(ip);
                            }
                        }
                        (Ok(ips), resolved.ttl)
                    }
                    Err(error) => (Err((error.kind(), error.to_string())), cache.ttl),
                };

            {
                let mut state = cache.lock_state();
                let now = Instant::now();
                if let Ok(ref ips) = outcome
                    && !ips.is_empty()
                {
                    let fresh_until = now + ttl;
                    let stale_until = fresh_until + cache.stale_ttl;
                    Self::insert_positive(
                        &mut state,
                        cache.max_entries,
                        guard.key.clone(),
                        CacheEntry {
                            ips: ips.clone(),
                            fresh_until,
                            stale_until,
                            next_refresh_at: fresh_until,
                        },
                    );
                } else if let Some(entry) = state.entries.get_mut(&guard.key) {
                    // Back off failed or empty refreshes so repeated stale hits
                    // during a resolver outage cannot trigger a refresh storm.
                    entry.next_refresh_at = now + cache.refresh_failure_cooldown;
                }
                state.in_flight.remove(&guard.key);
                guard.disarm();
            }
            let _ = tx.send(Some(outcome));
        });
    }

    /// Synchronous cache lookup that returns fresh or stale-while-revalidate
    /// entries without awaiting. Stale hits trigger a background refresh using
    /// `resolve` when no refresh is already in flight.
    fn lookup_cached_with<F, Fut>(
        self: &Arc<Self>,
        host: &str,
        port: u16,
        resolve: F,
    ) -> Option<Vec<SocketAddr>>
    where
        F: Fn(String, u16, Instant) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = io::Result<stub::ResolvedIps>> + Send + 'static,
    {
        if host.len() > MAX_CACHED_HOST_LEN {
            return None;
        }
        let key = host.to_ascii_lowercase();
        let now = Instant::now();
        let rt_handle = tokio::runtime::Handle::try_current().ok();
        let stale_hit: Option<(Vec<IpAddr>, Option<LookupSender>)>;

        {
            let mut state = self.lock_state();
            let entry = state.entries.get(&key)?;
            if entry.fresh_until > now {
                return Some(
                    entry
                        .ips
                        .iter()
                        .map(|&ip| SocketAddr::new(ip, port))
                        .collect(),
                );
            }
            if entry.stale_until > now {
                let ips = entry.ips.clone();
                let bg_tx = if rt_handle.is_some()
                    && now >= entry.next_refresh_at
                    && !state.in_flight.contains_key(&key)
                    && state.in_flight.len() < MAX_IN_FLIGHT_LOOKUPS
                {
                    let (tx, rx) = watch::channel(None);
                    state.in_flight.insert(key.clone(), rx);
                    Some(tx)
                } else {
                    None
                };
                stale_hit = Some((ips, bg_tx));
            } else {
                state.entries.remove(&key);
                return None;
            }
        }

        let (ips, bg_tx) = stale_hit?;
        if let (Some(handle), Some(tx)) = (rt_handle, bg_tx) {
            let _enter = handle.enter();
            let refresh_deadline = Instant::now() + self.refresh_timeout;
            self.spawn_lookup_job(
                tx,
                host.to_owned(),
                key,
                port,
                refresh_deadline,
                Arc::new(resolve),
            );
        }
        Some(
            ips.into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect(),
        )
    }

    #[cfg(test)]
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
        let ttl = self.ttl;
        let resolve = Arc::new(resolve);
        self.lookup_with_ttl(host, port, deadline, move |host, port, deadline| {
            let resolve = Arc::clone(&resolve);
            async move {
                let addrs = resolve(host, port, deadline).await?;
                Ok(stub::ResolvedIps {
                    ips: addrs.into_iter().map(|a| a.ip()).collect(),
                    ttl,
                })
            }
        })
        .await
    }

    async fn lookup_with_ttl<F, Fut>(
        self: &Arc<Self>,
        host: &str,
        port: u16,
        deadline: Instant,
        resolve: F,
    ) -> io::Result<Vec<SocketAddr>>
    where
        F: Fn(String, u16, Instant) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = io::Result<stub::ResolvedIps>> + Send + 'static,
    {
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        if host.len() > MAX_CACHED_HOST_LEN {
            return resolve(host.to_owned(), port, deadline)
                .await
                .map(|resolved| {
                    resolved
                        .ips
                        .into_iter()
                        .map(|ip| SocketAddr::new(ip, port))
                        .collect()
                });
        }

        let resolve = Arc::new(resolve);
        let key = host.to_ascii_lowercase();

        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(timed_out());
            }

            let rx_to_await: Option<LookupReceiver>;
            let leader_tx: Option<LookupSender>;
            let mut stale_hit: Option<(Vec<IpAddr>, Option<LookupSender>)> = None;

            {
                let mut state = self.lock_state();
                if let Some(entry) = state.entries.get(&key) {
                    if entry.fresh_until > now {
                        return Ok(entry
                            .ips
                            .iter()
                            .map(|&ip| SocketAddr::new(ip, port))
                            .collect());
                    }
                    if entry.stale_until > now {
                        let ips = entry.ips.clone();
                        let bg_tx = if now >= entry.next_refresh_at
                            && !state.in_flight.contains_key(&key)
                            && state.in_flight.len() < MAX_IN_FLIGHT_LOOKUPS
                        {
                            let (tx, rx) = watch::channel(None);
                            state.in_flight.insert(key.clone(), rx);
                            Some(tx)
                        } else {
                            None
                        };
                        stale_hit = Some((ips, bg_tx));
                        rx_to_await = None;
                        leader_tx = None;
                    } else {
                        state.entries.remove(&key);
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
                } else if let Some(existing_rx) = state.in_flight.get(&key) {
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

            if let Some((ips, bg_tx)) = stale_hit {
                if let Some(tx) = bg_tx {
                    let refresh_deadline = Instant::now() + self.refresh_timeout;
                    self.spawn_lookup_job(
                        tx,
                        host.to_owned(),
                        key,
                        port,
                        refresh_deadline,
                        Arc::clone(&resolve),
                    );
                }
                return Ok(ips
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect());
            }

            let Some(mut rx) = rx_to_await else {
                return resolve(host.to_owned(), port, deadline)
                    .await
                    .map(|resolved| {
                        resolved
                            .ips
                            .into_iter()
                            .map(|ip| SocketAddr::new(ip, port))
                            .collect()
                    });
            };

            let is_leader = leader_tx.is_some();
            if let Some(tx) = leader_tx {
                self.spawn_lookup_job(
                    tx,
                    host.to_owned(),
                    key.clone(),
                    port,
                    deadline,
                    Arc::clone(&resolve),
                );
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
    CACHE.get_or_init(|| {
        Arc::new(DnsCache::with_stale(
            CACHE_TTL,
            CACHE_STALE_TTL,
            BACKGROUND_REFRESH_TIMEOUT,
            BACKGROUND_REFRESH_FAILURE_COOLDOWN,
            MAX_CACHE_ENTRIES,
        ))
    })
}

async fn resolve_domain(
    host: String,
    port: u16,
    deadline: Instant,
) -> io::Result<stub::ResolvedIps> {
    if let Some(config) = stub::system_resolv_config() {
        return admitted_async_lookup(
            Arc::clone(limiter()),
            deadline,
            Box::pin(async move { stub::resolve_with_config(&config, &host, deadline).await }),
        )
        .await;
    }

    // Fallback for platforms without `/etc/resolv.conf` (e.g. Windows/Android)
    // or hosts with no configured nameservers.
    let addrs = admitted_lookup(Arc::clone(limiter()), deadline, move || async move {
        lookup_host((host.as_str(), port))
            .await
            .map(|addresses| addresses.collect::<Vec<_>>())
    })
    .await?;
    Ok(stub::ResolvedIps {
        ips: addrs.into_iter().map(|addr| addr.ip()).collect(),
        ttl: stub::DEFAULT_RECORD_TTL,
    })
}

/// Returns cached addresses for `host:port` without blocking or awaiting.
///
/// IP literals and `/etc/hosts` entries return immediately. Fresh and
/// stale-while-revalidate entries in the unified DNS cache return immediately
/// (with stale entries triggering a background refresh).
pub fn lookup_cached(host: &str, port: u16) -> Option<Vec<SocketAddr>> {
    if let Ok(address) = host.parse::<IpAddr>() {
        return Some(vec![SocketAddr::new(address, port)]);
    }
    if let Some(ips) = stub::lookup_etc_hosts(host) {
        return Some(
            ips.into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect(),
        );
    }
    cache().lookup_cached_with(host, port, resolve_domain)
}

/// Resolves `host:port` before `deadline` using the native async DNS stub
/// resolver (with `/etc/hosts` and `/etc/resolv.conf`) and unified TTL-aware
/// stale-while-revalidate cache.
///
/// Numeric literals and `/etc/hosts` entries return directly without acquiring
/// a concurrency permit. Native async stub lookups cancel immediately on
/// timeout and release their permit without occupying blocking threads. On
/// platforms without `/etc/resolv.conf`, falls back to bounded `getaddrinfo`.
pub async fn lookup_host_until(
    host: &str,
    port: u16,
    deadline: Instant,
) -> io::Result<Vec<SocketAddr>> {
    if let Ok(address) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(address, port)]);
    }
    if let Some(ips) = stub::lookup_etc_hosts(host) {
        return Ok(ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect());
    }
    cache()
        .lookup_with_ttl(host, port, deadline, resolve_domain)
        .await
}

/// Runs one cancellable native async resolver job under an admission permit.
///
/// Dropping this future on timeout or caller cancellation drops the underlying
/// sockets and releases the semaphore permit immediately, avoiding permit
/// starvation during resolver outages.
async fn admitted_async_lookup<Fut>(
    limiter: Arc<Semaphore>,
    deadline: Instant,
    job: Fut,
) -> io::Result<stub::ResolvedIps>
where
    Fut: Future<Output = io::Result<stub::ResolvedIps>>,
{
    let _permit = timeout_at(deadline, limiter.acquire_owned())
        .await
        .map_err(|_| timed_out())?
        .map_err(|_| io::Error::other("DNS admission limiter closed"))?;
    timeout_at(deadline, job).await.map_err(|_| timed_out())?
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

/// Inserts a positive entry directly into the unified DNS cache for isolated
/// tests.
#[cfg(all(test, unix))]
pub(crate) fn insert_cached_for_test(host: &str, ips: Vec<IpAddr>) {
    let c = cache();
    let mut state = c.lock_state();
    let now = Instant::now();
    let fresh_until = now + c.ttl;
    let stale_until = fresh_until + c.stale_ttl;
    DnsCache::insert_positive(
        &mut state,
        c.max_entries,
        host.to_ascii_lowercase(),
        CacheEntry {
            ips,
            fresh_until,
            stale_until,
            next_refresh_at: fresh_until,
        },
    );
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

    #[tokio::test(start_paused = true)]
    async fn stale_entry_returns_immediately_and_coalesces_single_background_refresh() {
        let cache = Arc::new(DnsCache::with_stale(
            Duration::from_secs(30),
            Duration::from_secs(90),
            Duration::from_secs(2),
            Duration::from_secs(5),
            16,
        ));
        let calls = Arc::new(AtomicUsize::new(0));

        let make_resolver = |calls: Arc<AtomicUsize>| {
            move |_host: String, port: u16, _deadline: Instant| {
                let calls = Arc::clone(&calls);
                async move {
                    let n = calls.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    Ok(vec![SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::new(192, 0, 2, (n + 1) as u8)),
                        port,
                    )])
                }
            }
        };

        // Cold lookup populates the cache with 192.0.2.1.
        let initial = cache
            .lookup_with(
                "swr.example",
                443,
                Instant::now() + Duration::from_secs(2),
                make_resolver(Arc::clone(&calls)),
            )
            .await
            .expect("initial lookup");
        assert_eq!(initial, vec![SocketAddr::from(([192, 0, 2, 1], 443))]);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Move past the 30 s fresh TTL into the stale-while-revalidate window.
        tokio::time::advance(Duration::from_secs(31)).await;

        // A 16-request burst must all return the stale IP in 0 ms without
        // waiting on the 150 ms resolver, and spawn exactly 1 background job.
        let burst_start = Instant::now();
        let mut handles = Vec::with_capacity(16);
        for _ in 0..16 {
            let cache = Arc::clone(&cache);
            let calls = Arc::clone(&calls);
            handles.push(tokio::spawn(async move {
                cache
                    .lookup_with(
                        "swr.example",
                        443,
                        Instant::now() + Duration::from_secs(2),
                        make_resolver(calls),
                    )
                    .await
            }));
        }
        for handle in handles {
            let addrs = handle.await.expect("join").expect("stale hit");
            assert_eq!(addrs, vec![SocketAddr::from(([192, 0, 2, 1], 443))]);
        }
        assert_eq!(
            burst_start.elapsed(),
            Duration::ZERO,
            "stale-while-revalidate burst must not block on the 150 ms resolver"
        );

        // Let the single background refresh complete.
        tokio::time::advance(Duration::from_millis(200)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "16 stale-window callers must trigger exactly 1 background refresh"
        );

        // Subsequent lookup immediately sees the refreshed IP without resolving.
        let refreshed_start = Instant::now();
        let refreshed = cache
            .lookup_with(
                "swr.example",
                443,
                Instant::now() + Duration::from_secs(2),
                make_resolver(Arc::clone(&calls)),
            )
            .await
            .expect("refreshed lookup");
        assert_eq!(refreshed, vec![SocketAddr::from(([192, 0, 2, 2], 443))]);
        assert_eq!(refreshed_start.elapsed(), Duration::ZERO);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn failed_background_refresh_preserves_stale_entry_until_hard_expiry() {
        let cache = Arc::new(DnsCache::with_stale(
            Duration::from_secs(30),
            Duration::from_secs(90),
            Duration::from_secs(2),
            Duration::from_secs(5),
            16,
        ));
        let calls = Arc::new(AtomicUsize::new(0));

        // 1. Seed cache.
        let first = cache
            .lookup_with(
                "flaky-swr.example",
                443,
                Instant::now() + Duration::from_secs(2),
                {
                    let calls = Arc::clone(&calls);
                    move |_, port, _| {
                        let calls = Arc::clone(&calls);
                        async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            Ok(vec![SocketAddr::from(([192, 0, 2, 10], port))])
                        }
                    }
                },
            )
            .await
            .expect("initial lookup");
        assert_eq!(first, vec![SocketAddr::from(([192, 0, 2, 10], 443))]);

        // 2. Enter stale window; background refresh fails.
        tokio::time::advance(Duration::from_secs(31)).await;
        let stale = cache
            .lookup_with(
                "flaky-swr.example",
                443,
                Instant::now() + Duration::from_secs(2),
                {
                    let calls = Arc::clone(&calls);
                    move |_, _, _| {
                        let calls = Arc::clone(&calls);
                        async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            Err(io::Error::other("transient resolver outage"))
                        }
                    }
                },
            )
            .await
            .expect("stale hit must still return cached IP");
        assert_eq!(stale, vec![SocketAddr::from(([192, 0, 2, 10], 443))]);
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // 3. Entry is still preserved inside the stale window.
        assert_eq!(cache.len(), 1);

        // 4. Advance past hard stale expiry (30 + 90 = 120 s total): must resolve synchronously.
        tokio::time::advance(Duration::from_secs(95)).await;
        let fresh = cache
            .lookup_with(
                "flaky-swr.example",
                443,
                Instant::now() + Duration::from_secs(2),
                {
                    let calls = Arc::clone(&calls);
                    move |_, port, _| {
                        let calls = Arc::clone(&calls);
                        async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            Ok(vec![SocketAddr::from(([192, 0, 2, 20], port))])
                        }
                    }
                },
            )
            .await
            .expect("post-hard-expiry lookup");
        assert_eq!(fresh, vec![SocketAddr::from(([192, 0, 2, 20], 443))]);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn expired_entry_coalesces_onto_in_flight_background_refresh() {
        let cache = Arc::new(DnsCache::with_stale(
            Duration::from_secs(30),
            Duration::from_secs(10),
            Duration::from_secs(2),
            Duration::from_secs(5),
            16,
        ));
        let calls = Arc::new(AtomicUsize::new(0));

        // Seed entry (fresh until t=30s, stale until t=40s).
        let _ = cache
            .lookup_with(
                "overlap.example",
                443,
                Instant::now() + Duration::from_secs(2),
                {
                    let calls = Arc::clone(&calls);
                    move |_, port, _| {
                        let calls = Arc::clone(&calls);
                        async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            Ok(vec![SocketAddr::from(([192, 0, 2, 1], port))])
                        }
                    }
                },
            )
            .await
            .expect("seed");

        // At t=39.9s (100 ms before hard expiry), trigger a 200 ms background refresh.
        tokio::time::advance(Duration::from_millis(39_900)).await;
        let stale = cache
            .lookup_with(
                "overlap.example",
                443,
                Instant::now() + Duration::from_secs(2),
                {
                    let calls = Arc::clone(&calls);
                    move |_, port, _| {
                        let calls = Arc::clone(&calls);
                        async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_millis(200)).await;
                            Ok(vec![SocketAddr::from(([192, 0, 2, 2], port))])
                        }
                    }
                },
            )
            .await
            .expect("stale hit");
        assert_eq!(stale, vec![SocketAddr::from(([192, 0, 2, 1], 443))]);

        // Advance 150 ms so hard expiry (t=40s) passes while background refresh is still running.
        tokio::time::advance(Duration::from_millis(150)).await;
        let joined = cache
            .lookup_with(
                "overlap.example",
                8443,
                Instant::now() + Duration::from_secs(2),
                {
                    let calls = Arc::clone(&calls);
                    move |_, port, _| {
                        let calls = Arc::clone(&calls);
                        async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            Ok(vec![SocketAddr::from(([192, 0, 2, 99], port))])
                        }
                    }
                },
            )
            .await
            .expect("must coalesce onto in-flight background refresh");
        assert_eq!(joined, vec![SocketAddr::from(([192, 0, 2, 2], 8443))]);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "expired lookup must join the already-running background refresh"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn failed_background_refresh_applies_cooldown_preventing_refresh_storm() {
        let cache = Arc::new(DnsCache::with_stale(
            Duration::from_secs(30),
            Duration::from_secs(90),
            Duration::from_secs(2),
            Duration::from_secs(5),
            16,
        ));
        let calls = Arc::new(AtomicUsize::new(0));

        // 1. Seed cache.
        let _ = cache
            .lookup_with(
                "storm.example",
                443,
                Instant::now() + Duration::from_secs(2),
                {
                    let calls = Arc::clone(&calls);
                    move |_, port, _| {
                        let calls = Arc::clone(&calls);
                        async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            Ok(vec![SocketAddr::from(([192, 0, 2, 1], port))])
                        }
                    }
                },
            )
            .await
            .expect("seed");
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 2. Enter stale window and fail the first background refresh.
        tokio::time::advance(Duration::from_secs(31)).await;
        let _ = cache
            .lookup_with(
                "storm.example",
                443,
                Instant::now() + Duration::from_secs(2),
                {
                    let calls = Arc::clone(&calls);
                    move |_, _, _| {
                        let calls = Arc::clone(&calls);
                        async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            Err(io::Error::other("fast resolver failure"))
                        }
                    }
                },
            )
            .await
            .expect("stale hit");
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // 3. 20 sequential stale hits inside the 5 s cooldown must trigger 0
        //    additional background refreshes.
        for _ in 0..20 {
            tokio::time::advance(Duration::from_millis(100)).await;
            let hit = cache
                .lookup_with(
                    "storm.example",
                    443,
                    Instant::now() + Duration::from_secs(2),
                    {
                        let calls = Arc::clone(&calls);
                        move |_, _, _| {
                            let calls = Arc::clone(&calls);
                            async move {
                                calls.fetch_add(1, Ordering::SeqCst);
                                Err(io::Error::other("fast resolver failure"))
                            }
                        }
                    },
                )
                .await
                .expect("stale hit during cooldown");
            assert_eq!(hit, vec![SocketAddr::from(([192, 0, 2, 1], 443))]);
            tokio::task::yield_now().await;
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "stale hits inside failure cooldown must not spawn more background refreshes"
        );

        // 4. Once the 5 s cooldown elapses, the next stale hit retries once and
        //    refreshes the cache when the resolver recovers.
        tokio::time::advance(Duration::from_secs(4)).await;
        let _ = cache
            .lookup_with(
                "storm.example",
                443,
                Instant::now() + Duration::from_secs(2),
                {
                    let calls = Arc::clone(&calls);
                    move |_, port, _| {
                        let calls = Arc::clone(&calls);
                        async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            Ok(vec![SocketAddr::from(([192, 0, 2, 2], port))])
                        }
                    }
                },
            )
            .await
            .expect("stale hit after cooldown");
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        let updated = cache
            .lookup_with(
                "storm.example",
                443,
                Instant::now() + Duration::from_secs(2),
                move |_, _, _| async move { panic!("fresh entry must not resolve") },
            )
            .await
            .expect("refreshed hit");
        assert_eq!(updated, vec![SocketAddr::from(([192, 0, 2, 2], 443))]);
    }

    /// Offset just past the question section (name + qtype + qclass).
    ///
    /// Stub queries end with an EDNS0 OPT record after the question, so
    /// fixtures must not read the qtype from the packet tail or echo the
    /// whole query tail as the question.
    fn query_question_end(query: &[u8]) -> usize {
        let mut offset = 12;
        loop {
            let len = usize::from(*query.get(offset).expect("query name label"));
            offset += 1;
            if len == 0 {
                break;
            }
            offset += len;
        }
        offset + 4
    }

    fn query_qtype(query: &[u8]) -> u16 {
        let end = query_question_end(query);
        u16::from_be_bytes([query[end - 4], query[end - 3]])
    }

    fn build_dns_answer(query: &[u8], flags: u16, answers: &[(u16, u32, &[u8])]) -> Vec<u8> {
        let mut resp = Vec::new();
        // Echo transaction ID from query.
        resp.extend_from_slice(&query[..2]);
        resp.extend_from_slice(&flags.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        resp.extend_from_slice(&(answers.len() as u16).to_be_bytes()); // ANCOUNT
        resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
        // Echo original question section (not the trailing EDNS0 OPT).
        resp.extend_from_slice(&query[12..query_question_end(query)]);
        for &(rtype, ttl, rdata) in answers {
            // Compression pointer to QNAME at offset 12 (0xc00c).
            resp.extend_from_slice(&[0xc0, 0x0c]);
            resp.extend_from_slice(&rtype.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
            resp.extend_from_slice(&ttl.to_be_bytes());
            resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            resp.extend_from_slice(rdata);
        }
        resp
    }

    #[tokio::test]
    async fn native_async_lookup_releases_permit_immediately_on_timeout_and_cancel() {
        // Bind a blackhole UDP socket that never replies.
        let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind blackhole");
        let ns_addr = blackhole.local_addr().expect("blackhole addr");
        let cfg = stub::ResolvConfig {
            nameservers: vec![ns_addr],
            search: Vec::new(),
            ndots: 1,
            timeout: Duration::from_secs(5),
            attempts: 1,
        };

        let limiter = Arc::new(Semaphore::new(1));
        let deadline = Instant::now() + Duration::from_millis(30);
        let cfg_clone = cfg.clone();
        let err = admitted_async_lookup(Arc::clone(&limiter), deadline, async move {
            stub::resolve_with_config(&cfg_clone, "stalled.example", deadline).await
        })
        .await
        .expect_err("stalled UDP resolver must time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            limiter.available_permits(),
            1,
            "native async timeout must immediately release its permit with zero starvation"
        );

        // Caller cancellation must also release the permit immediately.
        let limiter_cancel = Arc::clone(&limiter);
        let handle = tokio::spawn(async move {
            let dl = Instant::now() + Duration::from_secs(30);
            admitted_async_lookup(limiter_cancel, dl, async move {
                stub::resolve_with_config(&cfg, "stalled.example", dl).await
            })
            .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(limiter.available_permits(), 0);
        handle.abort();
        let _ = handle.await;
        assert_eq!(
            limiter.available_permits(),
            1,
            "aborting a native async lookup must release its permit immediately"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn cache_honors_per_record_dns_ttl() {
        let cache = Arc::new(DnsCache::new(Duration::from_secs(30), 16));
        let calls = Arc::new(AtomicUsize::new(0));

        // Short 10 s TTL record.
        let first = cache
            .lookup_with_ttl(
                "short-ttl.example",
                443,
                Instant::now() + Duration::from_secs(2),
                {
                    let calls = Arc::clone(&calls);
                    move |_, _, _| {
                        let calls = Arc::clone(&calls);
                        async move {
                            let n = calls.fetch_add(1, Ordering::SeqCst);
                            Ok(stub::ResolvedIps {
                                ips: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, (n + 1) as u8))],
                                ttl: Duration::from_secs(10),
                            })
                        }
                    }
                },
            )
            .await
            .expect("initial short-ttl lookup");
        assert_eq!(first, vec![SocketAddr::from(([192, 0, 2, 1], 443))]);

        // Long 120 s TTL record.
        let _ = cache
            .lookup_with_ttl(
                "long-ttl.example",
                443,
                Instant::now() + Duration::from_secs(2),
                move |_, _, _| async move {
                    Ok(stub::ResolvedIps {
                        ips: vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))],
                        ttl: Duration::from_secs(120),
                    })
                },
            )
            .await
            .expect("initial long-ttl lookup");

        // Advance 15 s: short-ttl expired, long-ttl still fresh!
        tokio::time::advance(Duration::from_secs(15)).await;
        let short_refreshed = cache
            .lookup_with_ttl(
                "short-ttl.example",
                443,
                Instant::now() + Duration::from_secs(2),
                {
                    let calls = Arc::clone(&calls);
                    move |_, _, _| {
                        let calls = Arc::clone(&calls);
                        async move {
                            let n = calls.fetch_add(1, Ordering::SeqCst);
                            Ok(stub::ResolvedIps {
                                ips: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, (n + 1) as u8))],
                                ttl: Duration::from_secs(10),
                            })
                        }
                    }
                },
            )
            .await
            .expect("refreshed short-ttl");
        assert_eq!(
            short_refreshed,
            vec![SocketAddr::from(([192, 0, 2, 2], 443))]
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        let long_cached = cache
            .lookup_with_ttl(
                "long-ttl.example",
                443,
                Instant::now() + Duration::from_secs(2),
                move |_, _, _| async move { panic!("120s TTL entry must still be fresh at 15s") },
            )
            .await
            .expect("long-ttl cache hit");
        assert_eq!(
            long_cached,
            vec![SocketAddr::from(([198, 51, 100, 1], 443))]
        );
    }

    #[tokio::test]
    async fn stub_resolves_a_and_aaaa_with_min_ttl_and_tcp_truncation_fallback() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Bind UDP + TCP on the same loopback port so TC=1 falls back to TCP.
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind udp");
        let addr = udp.local_addr().expect("udp addr");
        let tcp = tokio::net::TcpListener::bind(addr)
            .await
            .expect("bind tcp on same port");

        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let (n, peer) = udp.recv_from(&mut buf).await.expect("udp recv");
                let qtype = query_qtype(&buf[..n]);
                let resp = if qtype == 1 {
                    // Return TC=1 (truncated) for A query so stub must retry over TCP.
                    build_dns_answer(&buf[..n], 0x8380, &[])
                } else {
                    // Return AAAA over UDP with TTL=90.
                    build_dns_answer(
                        &buf[..n],
                        0x8180,
                        &[(28, 90, &Ipv6Addr::LOCALHOST.octets())],
                    )
                };
                udp.send_to(&resp, peer).await.expect("udp send");
            }
        });

        let tcp_task = tokio::spawn(async move {
            let (mut stream, _) = tcp.accept().await.expect("tcp accept");
            let mut len_buf = [0u8; 2];
            stream.read_exact(&mut len_buf).await.expect("tcp len");
            let qlen = usize::from(u16::from_be_bytes(len_buf));
            let mut query = vec![0u8; qlen];
            stream.read_exact(&mut query).await.expect("tcp query");
            // Return A over TCP with TTL=42.
            let resp = build_dns_answer(&query, 0x8180, &[(1, 42, &[203, 0, 113, 7])]);
            let rlen = (resp.len() as u16).to_be_bytes();
            stream.write_all(&rlen).await.expect("tcp write len");
            stream.write_all(&resp).await.expect("tcp write resp");
        });

        let cfg = stub::ResolvConfig {
            nameservers: vec![addr],
            search: Vec::new(),
            ndots: 1,
            timeout: Duration::from_secs(2),
            attempts: 1,
        };
        let resolved = stub::resolve_with_config(
            &cfg,
            "dual.example",
            Instant::now() + Duration::from_secs(3),
        )
        .await
        .expect("stub must resolve A over TCP fallback and AAAA over UDP");

        assert_eq!(
            resolved.ips,
            vec![
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ]
        );
        assert_eq!(
            resolved.ttl,
            Duration::from_secs(42),
            "effective TTL must be the minimum across A (42s) and AAAA (90s)"
        );

        udp_task.await.expect("udp task");
        tcp_task.await.expect("tcp task");
    }

    #[tokio::test]
    async fn stub_fails_over_from_servfail_nameserver_to_healthy_secondary() {
        let bad_ns = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind bad ns");
        let good_ns = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind good ns");
        let bad_addr = bad_ns.local_addr().expect("bad addr");
        let good_addr = good_ns.local_addr().expect("good addr");

        let bad_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let (n, peer) = bad_ns.recv_from(&mut buf).await.expect("bad recv");
                // RCODE=2 (SERVFAIL)
                let resp = build_dns_answer(&buf[..n], 0x8182, &[]);
                bad_ns.send_to(&resp, peer).await.expect("bad send");
            }
        });
        let good_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let (n, peer) = good_ns.recv_from(&mut buf).await.expect("good recv");
                let qtype = query_qtype(&buf[..n]);
                let resp = if qtype == 1 {
                    build_dns_answer(&buf[..n], 0x8180, &[(1, 1, &[198, 51, 100, 9])])
                } else {
                    build_dns_answer(&buf[..n], 0x8180, &[])
                };
                good_ns.send_to(&resp, peer).await.expect("good send");
            }
        });

        let cfg = stub::ResolvConfig {
            nameservers: vec![bad_addr, good_addr],
            search: Vec::new(),
            ndots: 1,
            timeout: Duration::from_secs(2),
            attempts: 1,
        };
        let resolved = stub::resolve_with_config(
            &cfg,
            "failover.example",
            Instant::now() + Duration::from_secs(3),
        )
        .await
        .expect("must fail over to second nameserver");
        assert_eq!(
            resolved.ips,
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))]
        );
        assert_eq!(
            resolved.ttl,
            stub::MIN_RECORD_TTL,
            "1s record TTL must be clamped to MIN_RECORD_TTL"
        );

        bad_task.await.expect("bad task");
        good_task.await.expect("good task");
    }

    #[tokio::test]
    async fn stub_rejects_answer_with_mismatched_question() {
        // Server echoes the id/flags but answers for `other.example` with a
        // large TTL. The stub must not accept it for `victim.example`.
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind server");
        let addr = server.local_addr().expect("server addr");
        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let (n, peer) = server.recv_from(&mut buf).await.expect("recv query");
                let query = &buf[..n];
                let qtype = query_qtype(query);
                let mut resp = Vec::new();
                resp.extend_from_slice(&query[..2]);
                resp.extend_from_slice(&0x8180u16.to_be_bytes());
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                for label in ["other", "example"] {
                    resp.push(label.len() as u8);
                    resp.extend_from_slice(label.as_bytes());
                }
                resp.push(0);
                resp.extend_from_slice(&qtype.to_be_bytes());
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&[0xc0, 0x0c]);
                resp.extend_from_slice(&qtype.to_be_bytes());
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&300u32.to_be_bytes());
                if qtype == 1 {
                    resp.extend_from_slice(&4u16.to_be_bytes());
                    resp.extend_from_slice(&[6, 6, 6, 6]);
                } else {
                    resp.extend_from_slice(&16u16.to_be_bytes());
                    resp.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
                }
                server.send_to(&resp, peer).await.expect("send answer");
            }
        });
        let cfg = stub::ResolvConfig {
            nameservers: vec![addr],
            search: Vec::new(),
            ndots: 1,
            timeout: Duration::from_secs(2),
            attempts: 1,
        };
        let result = stub::resolve_with_config(
            &cfg,
            "victim.example",
            Instant::now() + Duration::from_secs(3),
        )
        .await;
        server_task.await.expect("server task");
        assert!(
            result.is_err(),
            "mismatched-question answer must be rejected, got {result:?}"
        );
    }

    #[test]
    fn stub_parsers_reject_malformed_and_cyclic_dns_packets_without_panicking() {
        // Truncated header.
        assert!(stub::parse_response(&[0, 1, 2], 1, "example.com", 1).is_err());
        // Transaction ID mismatch.
        assert!(
            stub::parse_response(
                &[0, 2, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0],
                1,
                "example.com",
                1
            )
            .is_err()
        );
        // Self-referential compression pointer loop at offset 12 (0xc0 0x0c).
        let cyclic = [
            0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x0c,
            0x00, 0x01, 0x00, 0x01,
        ];
        assert!(stub::parse_response(&cyclic, 1, "example.com", 1).is_err());

        // resolv.conf and hosts parsing.
        let cfg = stub::parse_resolv_conf(
            "# comment\nnameserver 1.1.1.1\nnameserver 2606:4700:4700::1111\nsearch corp.local\noptions ndots:2 timeout:3 attempts:2\n",
        );
        assert_eq!(cfg.nameservers.len(), 2);
        assert_eq!(cfg.search, vec!["corp.local"]);
        assert_eq!(cfg.ndots, 2);
        assert_eq!(cfg.timeout, Duration::from_secs(3));
        assert_eq!(cfg.attempts, 2);

        let hosts =
            stub::parse_etc_hosts("127.0.0.1 localhost mybox.local # inline\n::1 localhost\n");
        assert_eq!(
            hosts.get("localhost"),
            Some(&vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            ])
        );
        assert_eq!(
            hosts.get("mybox.local"),
            Some(&vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
        );
    }

    #[test]
    fn lookup_cached_on_stale_entry_outside_tokio_runtime_does_not_panic() {
        let cache = Arc::new(DnsCache::with_stale(
            Duration::from_secs(1),
            Duration::from_secs(60),
            Duration::from_secs(2),
            Duration::from_secs(5),
            16,
        ));
        let past = Instant::now() - Duration::from_secs(5);
        {
            let mut state = cache.lock_state();
            DnsCache::insert_positive(
                &mut state,
                16,
                "stale-no-rt.example".to_owned(),
                CacheEntry {
                    ips: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55))],
                    fresh_until: past,
                    stale_until: Instant::now() + Duration::from_secs(30),
                    next_refresh_at: past,
                },
            );
        }

        let hit = cache.lookup_cached_with("stale-no-rt.example", 443, |_, _, _| async {
            panic!("must not spawn outside a Tokio runtime")
        });
        assert_eq!(hit, Some(vec![SocketAddr::from(([192, 0, 2, 55], 443))]));
    }
}
