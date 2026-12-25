//! Activity-gated, zero-idle-battery pre-warmed REALITY TLS connection pool.
//!
//! The pool parks fully handshaked [`TlsStream`]s (TCP + REALITY TLS 1.3 done,
//! no VLESS bytes sent yet) so a follow-up TCP flow can skip the outer
//! handshake and go straight to [`super::open_vless_on_tls`]. This skips the
//! outer-handshake latency while preserving the cover SNI and Vision Direct zero-copy
//! `splice` path, because the pooled stream is byte-identical to a fresh dial.
//!
//! Zero idle wakeups: a pooled stream is only created when activity explicitly
//! claims a [`WarmGuard`], and at most `max_idle` sockets may rest parked until
//! next use, [`RealityPool::invalidate`], or shutdown. The only background task
//! is a one-shot reaper armed by the first parked stream: it sleeps until the
//! earliest expiry, drops expired sockets, and exits disarmed once the pool is
//! empty (outside a Tokio runtime nothing is spawned and expiry stays lazy).
//! Entries expire by `ttl`
//! (default 30 s; the live server's `handshake_timeout_ms` is 60 s, so a
//! parked stream stays usable for the full TTL on mobile, where keepalive
//! is disabled and parked sockets emit no probes), are pruned under lock on
//! every pool access, and are also probed with
//! [`TlsStream::is_peer_gone_at_rest`] before reuse so a
//! server-side FIN or RST (including a server `handshake_timeout_ms` shorter
//! than the TTL) triggers a fresh dial instead of a broken write. The
//! fallback is transparent for correctness, but not free: the warm handshake
//! was already spent, and [`WarmPoolStats`] counts it (see
//! [`WarmPoolStats::warm_wasted`]). The wasted-warm ratio
//! (`warm_wasted / warm_spawned`) is observable via
//! `beam_tun::EngineTelemetry::snapshot` and Android `telemetry_json`.

use std::collections::VecDeque;
use std::ops::Deref;
use std::sync::{
    Arc, Mutex, Weak,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};

use rand::SeedableRng;
use rand::rngs::SmallRng;
use tokio::io::AsyncWriteExt;
use tokio::time::timeout_at;

use super::{
    BeamClientConfig, BeamTcpStream, ClientError, STAGE_VLESS_FLUSH, STAGE_VLESS_WRITE,
    VlessClientStream, dial_reality_tls_at, open_vless_deferred_at, open_vless_on_tls_at,
    vision_seed,
};
use crate::address::NetLocation;
use crate::tls::stream::TlsStream;
use crate::vision::VisionStream;
use crate::vless::{Addons, Command};

/// Default pooled-stream time to live: 30 s, inside the live server's
/// 60 s `handshake_timeout_ms` budget, so parked streams stay usable for
/// the full TTL. Desktop keepalive idle equals this TTL, so a parked
/// desktop socket can emit at most one boundary probe as it expires;
/// mobile disables keepalive (`None`), so parked mobile sockets emit no
/// probes and cause no radio wakeups. A server may still close a parked
/// stream earlier (its `handshake_timeout_ms` can be shorter than this
/// TTL); combined with [`TlsStream::is_peer_gone_at_rest`] at `take()` and
/// the VLESS-open fallback in [`connect_tcp_vision_pooled`], that falls
/// back cleanly on FIN/RST. Callers may pass any other `ttl` to
/// [`RealityPool::new`].
///
/// Precondition: the client keepalive idle must exceed this TTL (or be
/// disabled with `None`, as Android does). An embedder that sets
/// `keepalive_idle` below the TTL reintroduces parked-socket keepalive
/// probes. The binding server-side budget is the server's VLESS-wait
/// deadline (`limits.handshake_timeout_ms`), which must exceed the TTL
/// plus a handshake RTT for a parked stream to stay usable.
pub const DEFAULT_POOL_TTL: Duration = Duration::from_secs(30);

/// Default cap on concurrent in-flight warms. Bounded by `max_idle`; four
/// lets a burst refill the small parked pool in one wave while staying
/// bounded.
pub const DEFAULT_MAX_IN_FLIGHT_WARMS: usize = 4;

/// One parked, fully handshaked REALITY TLS stream awaiting its VLESS header.
struct PooledTls {
    stream: TlsStream,
    created_at: Instant,
    generation: u64,
}

/// Warm-pool efficiency counters since pool creation.
///
/// `warm_attempted` counts successful [`RealityPool::try_claim_warm`] calls
/// (the only pool-level attempt signal; engine tasks that abort before a
/// claim never reach it). `warm_spawned` counts streams actually parked by
/// [`WarmGuard::finish`]. `warm_consumed` counts parked streams whose VLESS
/// open succeeded (incremented by [`connect_vless_pooled`] via
/// [`RealityPool::record_consumed`], not at `take()` handout). Every spawned
/// stream ends as exactly one of: consumed, `warm_expired` (TTL elapsed),
/// `warm_peer_gone` (peer FIN/RST seen at `take()`), `warm_invalidated`
/// (cleared by [`RealityPool::invalidate`]), `warm_open_failed` (handed out
/// but the VLESS open failed), or still parked. The wasted-warm ratio is
/// [`WarmPoolStats::warm_wasted`] / `warm_spawned`.
/// `warm_finish_dropped` counts dialed streams [`WarmGuard::finish`] refused
/// to park (stale generation or full pool); those were never spawned and are
/// excluded from the ratio numerator.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WarmPoolStats {
    /// Warm claims admitted since creation.
    pub warm_attempted: u64,
    /// Warmed streams actually parked in the pool.
    pub warm_spawned: u64,
    /// Parked streams whose VLESS open succeeded.
    pub warm_consumed: u64,
    /// Parked streams dropped because their TTL elapsed unused.
    pub warm_expired: u64,
    /// Parked streams dropped at `take()` because the peer had closed
    /// (FIN/RST), e.g. a server `handshake_timeout_ms` shorter than the TTL.
    pub warm_peer_gone: u64,
    /// Parked streams cleared by [`RealityPool::invalidate`].
    pub warm_invalidated: u64,
    /// Dialed streams `finish` dropped instead of parking (stale generation
    /// or full pool). Never spawned, so excluded from [`Self::warm_wasted`].
    pub warm_finish_dropped: u64,
    /// Parked streams handed out at `take()` whose VLESS open then failed.
    pub warm_open_failed: u64,
}

impl WarmPoolStats {
    /// Spawned streams that were parked but never consumed: TTL expiry,
    /// peer-gone at `take()`, invalidation, or a failed VLESS open after
    /// handout. The wasted-warm ratio is `warm_wasted() / warm_spawned`
    /// (for `warm_spawned > 0`).
    pub fn warm_wasted(&self) -> u64 {
        self.warm_expired
            .saturating_add(self.warm_peer_gone)
            .saturating_add(self.warm_invalidated)
            .saturating_add(self.warm_open_failed)
    }
}

#[doc(hidden)]
pub struct PoolInner {
    max_idle: usize,
    ttl: Duration,
    max_in_flight_warms: usize,
    generation: AtomicU64,
    in_flight_warms: AtomicUsize,
    warm_attempted: AtomicU64,
    warm_spawned: AtomicU64,
    warm_consumed: AtomicU64,
    warm_expired: AtomicU64,
    warm_peer_gone: AtomicU64,
    warm_invalidated: AtomicU64,
    warm_finish_dropped: AtomicU64,
    warm_open_failed: AtomicU64,
    entries: Mutex<VecDeque<PooledTls>>,
    /// `true` while the one-shot reaper task is armed (see [`run_pool_reaper`]).
    reaper_armed: AtomicBool,
}

/// Pre-warmed REALITY TLS connection pool with zero idle wakeups.
///
/// Share one instance per server (e.g. per [`BeamClientConfig`]). All methods
/// are synchronous and lock-free except for a brief mutex hold that never
/// crosses an `.await`, so the pool is safe to use from any async task. The
/// shareable state lives behind an `Arc` so the one-shot TTL reaper can hold
/// only a [`Weak`] and never keep a dropped pool (or its entries) alive.
pub struct RealityPool {
    inner: Arc<PoolInner>,
}

impl Deref for RealityPool {
    type Target = PoolInner;

    fn deref(&self) -> &PoolInner {
        &self.inner
    }
}

impl PoolInner {
    /// Locks the entries, recovering the guard if a panic poisoned the
    /// mutex (matching the rest of the codebase): a poisoned pool must not
    /// silently disable pooling forever.
    fn lock_entries(&self) -> std::sync::MutexGuard<'_, VecDeque<PooledTls>> {
        match self.entries.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// One-shot TTL reaper: sleeps until the earliest parked entry expires, prunes
/// expired entries (dropping their sockets), and repeats only while entries
/// remain. When the pool empties it clears `reaper_armed` *under the entries
/// lock* and exits, so a concurrent `finish` either is seen by this loop or
/// observes the cleared flag after inserting and arms a fresh reaper.
async fn run_pool_reaper(inner: Weak<PoolInner>) {
    loop {
        let wait = {
            let Some(pool) = inner.upgrade() else {
                return;
            };
            let mut entries = pool.lock_entries();
            let generation = pool.generation.load(Ordering::Acquire);
            let live = prune_expired(&mut entries, generation, pool.ttl, &pool.warm_expired);
            if live == 0 {
                pool.reaper_armed.store(false, Ordering::Release);
                return;
            }
            entries
                .iter()
                .map(|p| pool.ttl.saturating_sub(p.created_at.elapsed()))
                .min()
                .unwrap_or(Duration::ZERO)
        };
        // Clamp the sleep so an absurd TTL cannot overflow `Instant`
        // arithmetic inside Tokio's timer; the loop recomputes the real
        // remaining wait on each wake.
        tokio::time::sleep(wait.min(Duration::from_secs(86_400))).await;
    }
}

fn prune_expired(
    entries: &mut VecDeque<PooledTls>,
    generation: u64,
    ttl: Duration,
    expired: &AtomicU64,
) -> usize {
    // Single pass: `retain` visits each entry exactly once, so an entry
    // crossing the TTL boundary mid-prune is still counted exactly once
    // (a separate count-then-retain pass could lose it). Count only
    // current-generation TTL expirations: stale-generation entries were
    // already counted by the invalidation that retired them, not by ageing.
    let mut expired_now = 0u64;
    entries.retain(|p| {
        if p.generation != generation {
            return false;
        }
        if p.created_at.elapsed() >= ttl {
            expired_now = expired_now.saturating_add(1);
            return false;
        }
        true
    });
    if expired_now > 0 {
        expired.fetch_add(expired_now, Ordering::Relaxed);
    }
    entries.len()
}

impl RealityPool {
    /// Creates a pool holding at most `max_idle` streams, each living at most
    /// `ttl`. `max_idle == 0` disables pooling entirely. The in-flight warm
    /// cap defaults to [`DEFAULT_MAX_IN_FLIGHT_WARMS`], capped to `max_idle`.
    pub fn new(max_idle: usize, ttl: Duration) -> Self {
        Self {
            inner: Arc::new(PoolInner {
                max_idle,
                ttl,
                max_in_flight_warms: max_idle.min(DEFAULT_MAX_IN_FLIGHT_WARMS),
                generation: AtomicU64::new(0),
                in_flight_warms: AtomicUsize::new(0),
                warm_attempted: AtomicU64::new(0),
                warm_spawned: AtomicU64::new(0),
                warm_consumed: AtomicU64::new(0),
                warm_expired: AtomicU64::new(0),
                warm_peer_gone: AtomicU64::new(0),
                warm_invalidated: AtomicU64::new(0),
                warm_finish_dropped: AtomicU64::new(0),
                warm_open_failed: AtomicU64::new(0),
                entries: Mutex::new(VecDeque::new()),
                reaper_armed: AtomicBool::new(false),
            }),
        }
    }

    /// Arms the one-shot TTL reaper if it is not already armed. Outside a
    /// Tokio runtime (sync unit tests) spawning is skipped cleanly and the
    /// flag is reset, leaving lazy expiry on the next pool access.
    fn ensure_reaper(&self) {
        if self.reaper_armed.swap(true, Ordering::AcqRel) {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            self.reaper_armed.store(false, Ordering::Release);
            return;
        };
        handle.spawn(run_pool_reaper(Arc::downgrade(&self.inner)));
    }

    /// Pops the freshest (LIFO) live, non-expired entry of the current
    /// generation. Expired, stale-generation, or peer-closed (FIN/RST) entries
    /// are dropped immediately (TTL and peer-gone drops are counted).
    /// Returns `None` when no healthy stream is parked, so the caller dials
    /// fresh. Handout alone does not count as consumed: see
    /// [`Self::record_consumed`].
    pub fn take(&self) -> Option<TlsStream> {
        let mut entries = self.lock_entries();
        let generation = self.generation.load(Ordering::Acquire);
        while let Some(pooled) = entries.pop_back() {
            if pooled.generation != generation {
                continue;
            }
            if pooled.created_at.elapsed() >= self.ttl {
                self.warm_expired.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if pooled.stream.is_peer_gone_at_rest() {
                self.warm_peer_gone.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            return Some(pooled.stream);
        }
        None
    }

    /// Records one parked stream whose VLESS open succeeded after `take()`.
    /// Called by [`connect_vless_pooled`] only, so `warm_consumed`
    /// measures successful reuse, not handout. A failed open calls
    /// [`Self::record_open_failed`] instead and counts as wasted.
    pub(crate) fn record_consumed(&self) {
        self.warm_consumed.fetch_add(1, Ordering::Relaxed);
    }

    /// Records one handed-out parked stream whose VLESS open failed.
    pub(crate) fn record_open_failed(&self) {
        self.warm_open_failed.fetch_add(1, Ordering::Relaxed);
    }

    /// Claims permission to warm one stream: succeeds only when pooling is
    /// enabled, `live_idle + in-flight < max_idle`, and
    /// `in-flight < max_in_flight_warms`. The caller dials with
    /// [`dial_reality_tls`] and inserts the result via
    /// [`WarmGuard::finish`]; dropping the guard without finishing (warm
    /// cancelled or failed) releases the slot automatically.
    pub fn try_claim_warm(&self) -> Option<WarmGuard<'_>> {
        if self.max_idle == 0 {
            return None;
        }
        // Reserve an in-flight slot first so concurrent callers cannot both
        // observe the same idle count and over-admit.
        let new_in_flight = self
            .in_flight_warms
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current < self.max_in_flight_warms).then_some(current + 1)
            })
            .ok()?
            + 1;
        let mut entries = self.lock_entries();
        let generation = self.generation.load(Ordering::Acquire);
        let live_idle = prune_expired(&mut entries, generation, self.ttl, &self.warm_expired);
        if live_idle.saturating_add(new_in_flight) > self.max_idle {
            drop(entries);
            self.in_flight_warms.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        self.warm_attempted.fetch_add(1, Ordering::Relaxed);
        Some(WarmGuard {
            pool: self,
            generation,
        })
    }

    /// Drops every idle entry and rejects `finish` calls from guards claimed
    /// before this call. Use on network reset or shutdown.
    pub fn invalidate(&self) {
        let mut entries = self.lock_entries();
        self.generation.fetch_add(1, Ordering::AcqRel);
        let cleared = entries.len() as u64;
        entries.clear();
        drop(entries);
        if cleared > 0 {
            self.warm_invalidated.fetch_add(cleared, Ordering::Relaxed);
        }
    }

    /// Cheap check whether claiming a warm slot is currently possible, so
    /// callers can skip spawning a background task when the pool is full or
    /// disabled. Prunes expired entries so stale corpses never block warming.
    pub fn can_warm(&self) -> bool {
        self.warm_headroom() > 0
    }

    /// Returns how many additional warm dials can currently fit within both
    /// `max_idle` and `max_in_flight_warms`. Prunes expired entries first so
    /// callers never spawn excess warm tasks for a smaller pool (e.g., mobile).
    pub fn warm_headroom(&self) -> usize {
        if self.max_idle == 0 {
            return 0;
        }
        let in_flight = self.in_flight_warms.load(Ordering::Acquire);
        let in_flight_room = self.max_in_flight_warms.saturating_sub(in_flight);
        if in_flight_room == 0 {
            return 0;
        }
        let mut entries = self.lock_entries();
        let generation = self.generation.load(Ordering::Acquire);
        let live_idle = prune_expired(&mut entries, generation, self.ttl, &self.warm_expired);
        let idle_room = self
            .max_idle
            .saturating_sub(live_idle.saturating_add(in_flight));
        idle_room.min(in_flight_room)
    }

    /// Returns the number of live (unexpired) parked idle streams.
    pub fn idle_len(&self) -> usize {
        let mut entries = self.lock_entries();
        let generation = self.generation.load(Ordering::Acquire);
        prune_expired(&mut entries, generation, self.ttl, &self.warm_expired)
    }

    /// Point-in-time warm-pool efficiency counters; see [`WarmPoolStats`].
    ///
    /// The counters are independent atomics, so the snapshot is not atomic:
    /// it is loaded spawned-first and each spawned-derived counter is
    /// clamped to `warm_spawned`, so a snapshot never transiently shows
    /// more consumed/wasted streams than were ever spawned. Consumers must
    /// still tolerate small tearing between snapshots.
    pub fn warm_stats(&self) -> WarmPoolStats {
        let spawned = self.warm_spawned.load(Ordering::Relaxed);
        let clamp = |value: u64| value.min(spawned);
        WarmPoolStats {
            warm_attempted: self.warm_attempted.load(Ordering::Relaxed),
            warm_spawned: spawned,
            warm_consumed: clamp(self.warm_consumed.load(Ordering::Relaxed)),
            warm_expired: clamp(self.warm_expired.load(Ordering::Relaxed)),
            warm_peer_gone: clamp(self.warm_peer_gone.load(Ordering::Relaxed)),
            warm_invalidated: clamp(self.warm_invalidated.load(Ordering::Relaxed)),
            warm_finish_dropped: self.warm_finish_dropped.load(Ordering::Relaxed),
            warm_open_failed: clamp(self.warm_open_failed.load(Ordering::Relaxed)),
        }
    }

    /// Warm claims admitted since pool creation.
    pub fn warm_attempted(&self) -> u64 {
        self.warm_attempted.load(Ordering::Relaxed)
    }

    /// Warmed streams actually parked since pool creation.
    pub fn warm_spawned(&self) -> u64 {
        self.warm_spawned.load(Ordering::Relaxed)
    }

    /// Parked streams whose VLESS open succeeded since pool creation.
    pub fn warm_consumed(&self) -> u64 {
        self.warm_consumed.load(Ordering::Relaxed)
    }

    /// Parked streams dropped for exceeding the pool TTL since creation.
    pub fn warm_expired(&self) -> u64 {
        self.warm_expired.load(Ordering::Relaxed)
    }

    /// Parked streams dropped at `take()` because the peer had closed.
    pub fn warm_peer_gone(&self) -> u64 {
        self.warm_peer_gone.load(Ordering::Relaxed)
    }

    /// Parked streams cleared by `invalidate()` since creation.
    pub fn warm_invalidated(&self) -> u64 {
        self.warm_invalidated.load(Ordering::Relaxed)
    }

    /// Dialed streams `finish` dropped instead of parking since creation.
    pub fn warm_finish_dropped(&self) -> u64 {
        self.warm_finish_dropped.load(Ordering::Relaxed)
    }

    /// Handed-out parked streams whose VLESS open failed since creation.
    pub fn warm_open_failed(&self) -> u64 {
        self.warm_open_failed.load(Ordering::Relaxed)
    }
}

/// Permission to warm one pooled stream, obtained from
/// [`RealityPool::try_claim_warm`]. Dropping the guard without calling
/// [`WarmGuard::finish`] releases the in-flight slot.
pub struct WarmGuard<'a> {
    pool: &'a RealityPool,
    generation: u64,
}

impl WarmGuard<'_> {
    /// Parks `stream` in the pool when this guard's generation still matches
    /// and the pool has room; otherwise drops `stream`. Either way the
    /// in-flight slot is released when `self` drops at the end of this call.
    pub fn finish(self, stream: TlsStream) {
        let mut entries = self.pool.lock_entries();
        let current_gen = self.pool.generation.load(Ordering::Acquire);
        let parked = if self.generation == current_gen {
            let live = prune_expired(
                &mut entries,
                current_gen,
                self.pool.ttl,
                &self.pool.warm_expired,
            );
            if live < self.pool.max_idle {
                entries.push_back(PooledTls {
                    stream,
                    created_at: Instant::now(),
                    generation: self.generation,
                });
                self.pool.warm_spawned.fetch_add(1, Ordering::Relaxed);
                true
            } else {
                false
            }
        } else {
            false
        };
        drop(entries);
        if parked {
            self.pool.ensure_reaper();
        } else {
            // Stale generation or full pool: the dialed stream is dropped
            // unused. It was attempted but never spawned.
            self.pool
                .warm_finish_dropped
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl Drop for WarmGuard<'_> {
    fn drop(&mut self) {
        self.pool.in_flight_warms.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Opens a VLESS stream over a warmed REALITY [`TlsStream`], falling back to
/// a fresh dial under the same shared deadline on a pool miss or a failed
/// pooled VLESS open. The returned flag is `true` when the pooled stream was
/// reused, `false` after a fresh dial.
///
/// Used by both TCP Vision flows ([`connect_tcp_vision_pooled`]) and the
/// XUDP Mux stream ([`super::XudpClient::connect_pooled`]).
pub async fn connect_vless_pooled(
    config: &BeamClientConfig,
    pool: &RealityPool,
    command: Command,
    addons: Addons<'_>,
    destination: Option<NetLocation>,
) -> Result<(VlessClientStream<TlsStream>, bool), ClientError> {
    let deadline = tokio::time::Instant::now() + config.handshake_timeout;
    connect_vless_pooled_at(config, pool, command, addons, destination, deadline).await
}

async fn connect_vless_pooled_at(
    config: &BeamClientConfig,
    pool: &RealityPool,
    command: Command,
    addons: Addons<'_>,
    destination: Option<NetLocation>,
    deadline: tokio::time::Instant,
) -> Result<(VlessClientStream<TlsStream>, bool), ClientError> {
    if let Some(tls) = pool.take() {
        match open_vless_on_tls_at(tls, config, command, addons, destination.clone(), deadline)
            .await
        {
            Ok(vless) => {
                // Only a successful VLESS open counts as consumed; a stream
                // that dies here is counted as wasted below, not consumed.
                pool.record_consumed();
                return Ok((vless, true));
            }
            Err(err) => {
                pool.record_open_failed();
                tracing::debug!(
                    error = %err,
                    "pooled REALITY stream failed VLESS open; falling back to fresh dial"
                );
            }
        }
    }
    let tls = dial_reality_tls_at(config, deadline).await?;
    let vless = open_vless_on_tls_at(tls, config, command, addons, destination, deadline).await?;
    Ok((vless, false))
}

/// Opens a Vision TCP flow, reusing a warmed [`TlsStream`] when one is pooled.
///
/// On a pooled stream the VLESS header is written directly; if that fails
/// (e.g. the server closed the idle stream during a network blip) the stream
/// is dropped and a fresh dial under the same shared deadline is used instead,
/// so each handshake stage reports its own timeout. The returned flag is
/// `true` when the pooled stream was reused, `false` after a fresh dial.
pub async fn connect_tcp_vision_pooled(
    config: &BeamClientConfig,
    destination: NetLocation,
    pool: &RealityPool,
) -> Result<(BeamTcpStream, bool), ClientError> {
    let (vless, used) = connect_vless_pooled(
        config,
        pool,
        Command::Tcp,
        Addons::vision(),
        Some(destination),
    )
    .await?;
    let rng = SmallRng::seed_from_u64(vision_seed());
    Ok((
        BeamTcpStream::Vision(Box::new(VisionStream::new(
            vless,
            config.user_id,
            Vec::new(),
            rng,
        ))),
        used,
    ))
}

/// Like [`connect_tcp_vision_pooled`], but with already-buffered first
/// payload bytes that are coalesced with the VLESS request header.
///
/// `initial` is raw application payload: it is framed as the first Vision
/// block and written together with the deferred VLESS header in one outer
/// TLS record (one socket write) when it is non-empty. Empty `initial` takes
/// the exact [`connect_tcp_vision_pooled`] path (the header is written and
/// flushed immediately, never waiting for payload bytes).
pub async fn connect_tcp_vision_pooled_with_initial(
    config: &BeamClientConfig,
    destination: NetLocation,
    pool: &RealityPool,
    initial: &[u8],
) -> Result<(BeamTcpStream, bool), ClientError> {
    let deadline = tokio::time::Instant::now() + config.handshake_timeout;
    connect_tcp_vision_pooled_with_initial_at(config, destination, pool, initial, deadline).await
}

/// Like [`connect_tcp_vision_pooled_with_initial`], bounded by a caller-supplied
/// deadline so the caller's handshake budget is shared, not reset.
pub(crate) async fn connect_tcp_vision_pooled_with_initial_at(
    config: &BeamClientConfig,
    destination: NetLocation,
    pool: &RealityPool,
    initial: &[u8],
    deadline: tokio::time::Instant,
) -> Result<(BeamTcpStream, bool), ClientError> {
    if initial.is_empty() {
        let (vless, used) = connect_vless_pooled_at(
            config,
            pool,
            Command::Tcp,
            Addons::vision(),
            Some(destination),
            deadline,
        )
        .await?;
        let rng = SmallRng::seed_from_u64(vision_seed());
        return Ok((
            BeamTcpStream::Vision(Box::new(VisionStream::new(
                vless,
                config.user_id,
                Vec::new(),
                rng,
            ))),
            used,
        ));
    }
    if let Some(tls) = pool.take() {
        match open_vision_with_initial_at(tls, config, destination.clone(), initial, deadline).await
        {
            Ok(stream) => {
                pool.record_consumed();
                return Ok((stream, true));
            }
            Err(err) => {
                pool.record_open_failed();
                tracing::debug!(
                    error = %err,
                    "pooled REALITY stream failed VLESS open; falling back to fresh dial"
                );
            }
        }
    }
    let tls = dial_reality_tls_at(config, deadline).await?;
    let stream = open_vision_with_initial_at(tls, config, destination, initial, deadline).await?;
    Ok((stream, false))
}

/// Defers the VLESS request header until the first Vision block write so the
/// header and that block share one outer TLS record, then flushes it under
/// the caller's shared deadline.
async fn open_vision_with_initial_at(
    tls: TlsStream,
    config: &BeamClientConfig,
    destination: NetLocation,
    initial: &[u8],
    deadline: tokio::time::Instant,
) -> Result<BeamTcpStream, ClientError> {
    let vless = open_vless_deferred_at(
        tls,
        config,
        Command::Tcp,
        Addons::vision(),
        Some(destination),
    )?;
    let rng = SmallRng::seed_from_u64(vision_seed());
    let mut stream = VisionStream::new(vless, config.user_id, Vec::new(), rng);
    timeout_at(deadline, stream.write_all(initial))
        .await
        .map_err(|_| ClientError::Timeout {
            stage: STAGE_VLESS_WRITE,
        })?
        .map_err(|err| ClientError::Io {
            stage: STAGE_VLESS_WRITE,
            source: err,
        })?;
    timeout_at(deadline, stream.flush())
        .await
        .map_err(|_| ClientError::Timeout {
            stage: STAGE_VLESS_FLUSH,
        })?
        .map_err(|err| ClientError::Io {
            stage: STAGE_VLESS_FLUSH,
            source: err,
        })?;
    Ok(BeamTcpStream::Vision(Box::new(stream)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_starts_empty_and_disabled_pool_stays_empty() {
        let pool = RealityPool::new(0, DEFAULT_POOL_TTL);
        assert_eq!(pool.idle_len(), 0);
        assert!(pool.take().is_none());
        assert!(pool.try_claim_warm().is_none());
        assert_eq!(pool.warm_stats(), WarmPoolStats::default());
    }

    #[test]
    fn default_ttl_is_30s_within_the_live_server_budget() {
        assert_eq!(DEFAULT_POOL_TTL, Duration::from_secs(30));
        assert!(
            DEFAULT_POOL_TTL <= super::super::DEFAULT_KEEPALIVE_IDLE,
            "parked sockets expire no later than the desktop keepalive idle"
        );
        // The TTL stays caller-configurable via `RealityPool::new`.
        let custom = RealityPool::new(1, Duration::from_secs(5));
        assert_eq!(custom.ttl, Duration::from_secs(5));
    }

    #[test]
    fn reaper_stays_disarmed_outside_a_tokio_runtime() {
        // Sync context: no runtime to spawn on, so arming must reset cleanly.
        let pool = RealityPool::new(1, DEFAULT_POOL_TTL);
        pool.ensure_reaper();
        assert!(
            !pool.reaper_armed.load(Ordering::Acquire),
            "reaper must stay disarmed outside a Tokio runtime"
        );
    }

    #[test]
    fn warm_slots_are_released_on_cancel() {
        let pool = RealityPool::new(1, DEFAULT_POOL_TTL);
        {
            let _guard = pool.try_claim_warm().expect("first claim");
            assert!(
                pool.try_claim_warm().is_none(),
                "a second claim must fail while one warm is in flight"
            );
        }
        assert!(
            pool.try_claim_warm().is_some(),
            "dropping the guard must free its in-flight slot"
        );
        assert_eq!(pool.idle_len(), 0);
    }

    #[test]
    fn warm_claims_are_capped_below_idle_capacity() {
        assert_eq!(DEFAULT_MAX_IN_FLIGHT_WARMS, 4);
        let pool = RealityPool::new(8, DEFAULT_POOL_TTL);
        let mut guards = Vec::new();
        for _ in 0..DEFAULT_MAX_IN_FLIGHT_WARMS {
            guards.push(pool.try_claim_warm().expect("warm slot under cap"));
        }
        assert!(
            pool.try_claim_warm().is_none(),
            "in-flight warms must stay capped at {DEFAULT_MAX_IN_FLIGHT_WARMS} even with idle room left"
        );
        guards.pop();
        assert!(
            pool.try_claim_warm().is_some(),
            "dropping a claim must free its slot"
        );
        assert_eq!(pool.idle_len(), 0);
        // The in-flight cap is also bounded by `max_idle`.
        let small = RealityPool::new(2, DEFAULT_POOL_TTL);
        assert_eq!(small.max_in_flight_warms, 2);
    }

    // Portable (non-gated) coverage for `TlsStream::is_peer_gone_at_rest`:
    // `server_tests` below needs `crate::tls::server`, which is Linux/Android
    // only, so Windows CI would otherwise never exercise this probe.
    async fn plain_tls_pair(
        rst_on_close: bool,
    ) -> (TlsStream, tokio::sync::oneshot::Receiver<TlsStream>) {
        use std::net::Ipv4Addr;

        use rustls::{ClientConnection, ServerConnection};
        use tokio::net::{TcpListener, TcpStream};

        use crate::tls::test_support::{test_client_config, test_server_config};

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("loopback addr");
        let mut server_config = test_server_config();
        if let Some(config) = std::sync::Arc::get_mut(&mut server_config) {
            // No session tickets: any post-handshake bytes would look like a
            // peer-gone socket to the probe, exactly as on the beam server.
            config.send_tls13_tickets = 0;
        }
        let (server_tx, server_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept pair");
            #[cfg(unix)]
            if rst_on_close {
                socket.set_zero_linger().expect("zero linger");
            }
            #[cfg(not(unix))]
            let _ = rst_on_close;
            let conn = ServerConnection::new(server_config).expect("server connection");
            let tls = TlsStream::accept(socket, conn, Vec::new())
                .await
                .expect("server handshake");
            let _ = server_tx.send(tls);
        });
        let socket = TcpStream::connect(addr).await.expect("client connect");
        let conn = ClientConnection::new(
            test_client_config(),
            "localhost".try_into().expect("server name"),
        )
        .expect("client connection");
        let client = TlsStream::connect(socket, conn)
            .await
            .expect("client handshake");
        (client, server_rx)
    }

    async fn wait_until_peer_gone(stream: &TlsStream) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if stream.is_peer_gone_at_rest() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("peer closure must become visible promptly");
    }

    #[tokio::test]
    async fn peer_gone_probe_classifies_healthy_fin_and_rst() {
        let (client, server_rx) = plain_tls_pair(false).await;
        let _server = tokio::time::timeout(Duration::from_secs(5), server_rx)
            .await
            .expect("server handshake")
            .expect("server stream");
        assert!(
            !client.is_peer_gone_at_rest(),
            "a healthy idle peer must not look gone"
        );
        drop(_server);
        wait_until_peer_gone(&client).await;
        assert!(client.is_peer_gone_at_rest(), "a peer FIN must look gone");
        drop(client);

        #[cfg(unix)]
        {
            let (client, server_rx) = plain_tls_pair(true).await;
            let server = tokio::time::timeout(Duration::from_secs(5), server_rx)
                .await
                .expect("server handshake")
                .expect("server stream");
            assert!(
                !client.is_peer_gone_at_rest(),
                "a healthy idle peer must not look gone before the RST"
            );
            drop(server);
            wait_until_peer_gone(&client).await;
            assert!(client.is_peer_gone_at_rest(), "a peer RST must look gone");
        }
    }

    #[tokio::test]
    async fn parked_stream_is_reaped_automatically_after_ttl_without_pool_access() {
        let (client, server_rx) = plain_tls_pair(false).await;
        let server = tokio::time::timeout(Duration::from_secs(5), server_rx)
            .await
            .expect("server handshake")
            .expect("server stream");
        let pool = RealityPool::new(1, Duration::from_millis(200));
        pool.try_claim_warm().expect("claim").finish(client);
        assert!(
            pool.reaper_armed.load(Ordering::Acquire),
            "the first parked stream must arm the one-shot reaper"
        );
        assert_eq!(pool.warm_spawned(), 1);
        // No `take()`/`idle_len()`/`can_warm()` from here on: only the atomic
        // counters and the server socket may observe the reaper. The parked
        // client socket must be dropped (server sees FIN) shortly after TTL,
        // and the reaper must return `reaper_armed` to false once empty.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if server.is_peer_gone_at_rest()
                    && pool.warm_expired() == 1
                    && !pool.reaper_armed.load(Ordering::Acquire)
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("reaper must drop the parked stream after TTL without pool access");
        assert!(!pool.reaper_armed.load(Ordering::Acquire));
        assert_eq!(pool.warm_expired(), 1);
    }
}

// `crate::tls::server` is Linux/Android-only (its relay path relies on
// `splice`), so the REALITY-server integration tests below cannot build on
// Windows. The portable probe test in `mod tests` above covers
// `TlsStream::is_peer_gone_at_rest` on every target.
#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod server_tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;
    use tokio::time::{sleep, timeout};

    use crate::address::Address;
    use crate::client::{
        connect_tcp_vision_pooled_with_initial, dial_reality_tls, open_vless_on_tls_with_initial,
    };
    use crate::reality::RealityClientConfig;
    use crate::tls::server::{ConnectionOutcome, TlsServerConfig, handle_connection};
    use crate::tls::{MAX_RECORD_LEN, TLS_RECORD_HEADER_LEN};

    const SERVER_SECRET: [u8; 32] = [0x37; 32];
    const USER_ID: [u8; 16] = [0xaa; 16];
    const SHORT_ID_HEX: &str = "0123456789abcdef";
    const COVER_SNI: &str = "whatsapp.net";
    const TEST_TIMEOUT: Duration = Duration::from_secs(10);

    fn server_public_key() -> [u8; 32] {
        crate::reality::auth::x25519_public_key(&SERVER_SECRET).expect("test public key")
    }

    fn test_server_config() -> Arc<TlsServerConfig> {
        Arc::new(
            TlsServerConfig::new(
                SERVER_SECRET,
                vec![SHORT_ID_HEX.to_string()],
                vec![COVER_SNI.to_string()],
                [0, 0, 0],
                [255, 255, 255],
                Some(Duration::from_secs(300)),
                NetLocation {
                    address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                    port: 1,
                },
                Duration::from_secs(5),
                TLS_RECORD_HEADER_LEN + MAX_RECORD_LEN,
                USER_ID,
            )
            .expect("server config")
            .with_allow_private_egress(true),
        )
    }

    fn test_client_config(server_addr: SocketAddr) -> BeamClientConfig {
        let reality = RealityClientConfig::new(server_public_key(), SHORT_ID_HEX, COVER_SNI)
            .expect("reality");
        let mut config = BeamClientConfig::new(server_addr, reality, USER_ID);
        config.handshake_timeout = Duration::from_secs(5);
        config
    }

    /// Loopback REALITY server: accepts forever, logs peer addrs in accept
    /// order and one outcome per connection.
    struct BeamHarness {
        addr: SocketAddr,
        peers: Arc<Mutex<Vec<SocketAddr>>>,
        outcomes: Arc<Mutex<Vec<(SocketAddr, ConnectionOutcome)>>>,
        task: JoinHandle<()>,
    }

    impl BeamHarness {
        async fn start() -> Self {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind beam");
            let addr = listener.local_addr().expect("beam addr");
            let config = test_server_config();
            let peers = Arc::new(Mutex::new(Vec::new()));
            let outcomes = Arc::new(Mutex::new(Vec::new()));
            let task = tokio::spawn({
                let config = Arc::clone(&config);
                let peers = Arc::clone(&peers);
                let outcomes = Arc::clone(&outcomes);
                async move {
                    loop {
                        let (sock, peer) = match listener.accept().await {
                            Ok(accepted) => accepted,
                            Err(_) => break,
                        };
                        peers.lock().expect("peers").push(peer);
                        let config = Arc::clone(&config);
                        let outcomes = Arc::clone(&outcomes);
                        tokio::spawn(async move {
                            if let Ok(outcome) = handle_connection(sock, config).await {
                                outcomes.lock().expect("outcomes").push((peer, outcome));
                            }
                        });
                    }
                }
            });
            Self {
                addr,
                peers,
                outcomes,
                task,
            }
        }

        fn client_config(&self) -> BeamClientConfig {
            test_client_config(self.addr)
        }

        async fn warm(&self) -> TlsStream {
            dial_reality_tls(&self.client_config())
                .await
                .expect("warm REALITY TLS")
        }

        fn authenticated_peers(&self) -> Vec<SocketAddr> {
            self.outcomes
                .lock()
                .expect("outcomes")
                .iter()
                .filter(|(_, outcome)| {
                    *outcome
                        == (ConnectionOutcome::Authenticated {
                            command: Command::Tcp,
                        })
                })
                .map(|(peer, _)| *peer)
                .collect()
        }

        fn shutdown(self) {
            self.task.abort();
        }
    }

    async fn start_echo_target() -> (u16, JoinHandle<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind echo target");
        let port = listener.local_addr().expect("echo addr").port();
        let task = tokio::spawn(async move {
            loop {
                let (mut sock, _) = match listener.accept().await {
                    Ok(accepted) => accepted,
                    Err(_) => break,
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16 * 1024];
                    loop {
                        let count = match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(count) => count,
                        };
                        if sock.write_all(&buf[..count]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (port, task)
    }

    async fn wait_for_authenticated(harness: &BeamHarness) {
        timeout(TEST_TIMEOUT, async {
            loop {
                if !harness.authenticated_peers().is_empty() {
                    break;
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("server must authenticate the flow");
    }

    #[tokio::test]
    async fn pool_respects_max_idle() {
        timeout(TEST_TIMEOUT, async {
            let harness = BeamHarness::start().await;
            let pool = RealityPool::new(2, DEFAULT_POOL_TTL);

            for _ in 0..2 {
                let tls = harness.warm().await;
                pool.try_claim_warm().expect("claim").finish(tls);
            }
            assert_eq!(pool.idle_len(), 2);
            assert!(
                pool.try_claim_warm().is_none(),
                "claims must stop once idle reaches max_idle"
            );

            assert!(pool.take().is_some(), "take must yield a warmed stream");
            assert_eq!(pool.idle_len(), 1);
            assert!(pool.take().is_some());
            assert_eq!(pool.idle_len(), 0, "pool must rest with 0 open sockets");
            assert!(pool.take().is_none());

            harness.shutdown();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn pool_returns_freshest_entry_first() {
        timeout(TEST_TIMEOUT, async {
            let harness = BeamHarness::start().await;
            let (echo_port, echo_task) = start_echo_target().await;
            let pool = RealityPool::new(3, DEFAULT_POOL_TTL);

            // Warm A then B; the pool must hand back B first (LIFO).
            let first = harness.warm().await;
            pool.try_claim_warm().expect("claim A").finish(first);
            let second = harness.warm().await;
            pool.try_claim_warm().expect("claim B").finish(second);
            let accepted = harness.peers.lock().expect("peers").clone();
            assert_eq!(accepted.len(), 2);

            let config = harness.client_config();
            let destination = NetLocation {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: echo_port,
            };
            let (mut stream, used) = connect_tcp_vision_pooled(&config, destination, &pool)
                .await
                .expect("pooled connect");
            assert!(used, "a warmed stream must be reused");
            assert_eq!(
                pool.warm_consumed(),
                1,
                "a successful VLESS open on a pooled stream counts as consumed"
            );
            assert_eq!(pool.idle_len(), 1, "one warmed stream must remain");

            let payload: Vec<u8> = (0..32 * 1024).map(|i| (i % 251) as u8).collect();
            stream.write_all(&payload).await.expect("echo write");
            let mut back = vec![0u8; payload.len()];
            stream.read_exact(&mut back).await.expect("echo read");
            assert_eq!(back, payload, "pooled relay must be byte-exact");
            stream.shutdown().await.expect("shutdown");
            drop(stream);

            wait_for_authenticated(&harness).await;
            assert_eq!(
                harness.authenticated_peers(),
                vec![accepted[1]],
                "the last warmed connection must carry the flow"
            );

            harness.shutdown();
            echo_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn pool_parks_entry_with_long_ttl() {
        timeout(TEST_TIMEOUT, async {
            let harness = BeamHarness::start().await;
            let pool = RealityPool::new(2, DEFAULT_POOL_TTL);

            let tls = harness.warm().await;
            pool.try_claim_warm().expect("claim").finish(tls);
            assert_eq!(pool.idle_len(), 1, "the warmed stream must stay parked");
            assert!(pool.take().is_some(), "the parked stream must be reusable");
            assert_eq!(pool.idle_len(), 0);

            harness.shutdown();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn pool_drops_expired_entries() {
        timeout(TEST_TIMEOUT, async {
            let harness = BeamHarness::start().await;
            let pool = RealityPool::new(2, Duration::from_millis(50));

            let tls = harness.warm().await;
            pool.try_claim_warm().expect("claim").finish(tls);

            // Poll with a deadline instead of one fixed sleep plus an
            // immediate `idle_len == 1` assert: under CI load the parked
            // entry can pass a 50 ms TTL before a fixed-sleep assert runs.
            // The parked-with-long-TTL case is covered separately above.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while pool.idle_len() > 0 {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the expired entry must be pruned promptly"
                );
                sleep(Duration::from_millis(5)).await;
            }
            assert!(
                pool.take().is_none(),
                "entries past ttl must be dropped, not reused"
            );
            assert_eq!(pool.idle_len(), 0);
            assert_eq!(
                pool.warm_stats(),
                WarmPoolStats {
                    warm_attempted: 1,
                    warm_spawned: 1,
                    warm_expired: 1,
                    ..WarmPoolStats::default()
                },
                "pruning the expired entry must count exactly one expiry"
            );
            assert_eq!(pool.warm_stats().warm_wasted(), 1);

            harness.shutdown();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn warm_counters_track_spawned_consumed_and_take_expired() {
        timeout(TEST_TIMEOUT, async {
            let harness = BeamHarness::start().await;

            // Park two streams under the default TTL, then hand both out.
            // Raw `take()` handout alone must NOT count as consumed: only a
            // successful VLESS open does (see the pooled-connect tests).
            let pool = RealityPool::new(2, DEFAULT_POOL_TTL);
            for _ in 0..2 {
                let tls = harness.warm().await;
                pool.try_claim_warm().expect("claim").finish(tls);
            }
            assert_eq!(
                pool.warm_stats(),
                WarmPoolStats {
                    warm_attempted: 2,
                    warm_spawned: 2,
                    ..WarmPoolStats::default()
                }
            );
            assert!(pool.take().is_some());
            assert!(pool.take().is_some());
            assert_eq!(pool.warm_consumed(), 0, "handout is not consumption");
            assert_eq!(pool.warm_spawned(), 2);
            assert_eq!(pool.warm_expired(), 0);

            // An entry that expires before `take` (no intervening prune) is
            // dropped by `take` itself and counted once as expired.
            let short = RealityPool::new(1, Duration::from_millis(50));
            let tls = harness.warm().await;
            short.try_claim_warm().expect("claim").finish(tls);
            assert_eq!(short.warm_spawned(), 1);
            sleep(Duration::from_millis(80)).await;
            assert!(
                short.take().is_none(),
                "an expired entry must not be reused"
            );
            assert_eq!(
                short.warm_stats(),
                WarmPoolStats {
                    warm_attempted: 1,
                    warm_spawned: 1,
                    warm_expired: 1,
                    ..WarmPoolStats::default()
                }
            );
            // A second `take` on the drained pool must not double-count.
            assert!(short.take().is_none());
            assert_eq!(short.warm_expired(), 1);

            harness.shutdown();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn invalidate_and_stale_finish_count_as_wasted() {
        timeout(TEST_TIMEOUT, async {
            let harness = BeamHarness::start().await;
            let pool = RealityPool::new(2, DEFAULT_POOL_TTL);

            let tls = harness.warm().await;
            pool.try_claim_warm().expect("claim").finish(tls);
            assert_eq!(pool.warm_spawned(), 1);
            let stale = pool.try_claim_warm().expect("pre-invalidate claim");

            pool.invalidate();
            assert_eq!(
                pool.warm_invalidated(),
                1,
                "the parked stream cleared by invalidate must count as wasted"
            );
            assert_eq!(pool.warm_stats().warm_wasted(), 1);

            // A guard claimed before the invalidation finishes into a stale
            // generation: dropped, counted as finish-dropped, never spawned.
            let late = harness.warm().await;
            stale.finish(late);
            assert_eq!(pool.warm_finish_dropped(), 1);
            assert_eq!(
                pool.warm_spawned(),
                1,
                "a stale finish must not count as spawned"
            );

            harness.shutdown();
        })
        .await
        .expect("test timed out");
    }

    #[test]
    fn poisoned_entries_mutex_is_recovered() {
        let pool = RealityPool::new(1, DEFAULT_POOL_TTL);
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = pool.entries.lock().expect("lock before panic");
            panic!("poison the pool mutex");
        }));
        assert!(poisoned.is_err());
        // Recovery via into_inner: the pool keeps working instead of
        // silently disabling itself forever.
        assert_eq!(pool.idle_len(), 0);
        assert!(pool.can_warm(), "a poisoned pool must recover, not disable");
        assert!(pool.try_claim_warm().is_some());
        pool.invalidate();
    }

    #[tokio::test]
    async fn invalidate_drops_entries_and_rejects_stale_guards() {
        timeout(TEST_TIMEOUT, async {
            let harness = BeamHarness::start().await;
            let pool = RealityPool::new(2, DEFAULT_POOL_TTL);

            let tls = harness.warm().await;
            pool.try_claim_warm().expect("claim").finish(tls);
            assert_eq!(pool.idle_len(), 1);
            let stale = pool.try_claim_warm().expect("pre-reset claim");

            pool.invalidate();
            assert_eq!(pool.idle_len(), 0);
            assert!(pool.take().is_none());

            let warmed_after_reset = harness.warm().await;
            stale.finish(warmed_after_reset);
            assert_eq!(
                pool.idle_len(),
                0,
                "a guard claimed before invalidate must not repopulate the pool"
            );
            assert!(pool.take().is_none());

            // The pool stays usable after a reset.
            let fresh = harness.warm().await;
            pool.try_claim_warm()
                .expect("post-reset claim")
                .finish(fresh);
            assert_eq!(pool.idle_len(), 1);
            assert!(pool.take().is_some());

            harness.shutdown();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn pooled_reuse_relays_data_byte_exact() {
        timeout(TEST_TIMEOUT, async {
            let harness = BeamHarness::start().await;
            let (echo_port, echo_task) = start_echo_target().await;
            let pool = RealityPool::new(3, DEFAULT_POOL_TTL);

            let tls = harness.warm().await;
            pool.try_claim_warm().expect("claim").finish(tls);

            let config = harness.client_config();
            let destination = NetLocation {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: echo_port,
            };
            let (mut stream, used) = connect_tcp_vision_pooled(&config, destination, &pool)
                .await
                .expect("pooled connect");
            assert!(used, "the warmed TlsStream must be reused");
            assert_eq!(pool.idle_len(), 0, "reuse must drain the pool");
            assert_eq!(
                pool.warm_consumed(),
                1,
                "successful pooled reuse counts exactly one consumption"
            );

            let payload: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
            stream.write_all(&payload).await.expect("write");
            let mut back = vec![0u8; payload.len()];
            stream.read_exact(&mut back).await.expect("read");
            assert_eq!(back, payload);
            stream.shutdown().await.expect("shutdown");
            drop(stream);

            wait_for_authenticated(&harness).await;

            harness.shutdown();
            echo_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn pooled_falls_back_when_warmed_stream_dies() {
        timeout(TEST_TIMEOUT, async {
            let beam_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind beam");
            let beam_addr = beam_listener.local_addr().expect("beam addr");
            let server_config = test_server_config();
            let (echo_port, echo_task) = start_echo_target().await;
            let pool = RealityPool::new(3, DEFAULT_POOL_TTL);

            let client_config = test_client_config(beam_addr);
            let destination = NetLocation {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: echo_port,
            };

            // Healthy entry first: it sits at the bottom of the LIFO stack.
            let dial = tokio::spawn({
                let config = client_config.clone();
                async move { dial_reality_tls(&config).await }
            });
            let (healthy_sock, _) = beam_listener.accept().await.expect("accept healthy");
            tokio::spawn(handle_connection(healthy_sock, Arc::clone(&server_config)));
            let healthy = dial.await.expect("dial join").expect("warm healthy");
            pool.try_claim_warm()
                .expect("claim healthy")
                .finish(healthy);

            // Doomed entry on top, against a manually accepted connection.
            let dial = tokio::spawn({
                let config = client_config.clone();
                async move { dial_reality_tls(&config).await }
            });
            let (server_sock, _) = beam_listener.accept().await.expect("accept warm");
            server_sock.set_zero_linger().expect("RST on close");
            let doomed = tokio::spawn(handle_connection(server_sock, Arc::clone(&server_config)));
            let tls = dial.await.expect("dial join").expect("warm");
            pool.try_claim_warm().expect("claim").finish(tls);
            assert_eq!(pool.idle_len(), 2);

            // The server side dies with RST, as on a network blip; the warmed
            // stream is now unusable but the client cannot know yet.
            doomed.abort();
            sleep(Duration::from_millis(300)).await;

            // Direct take assertion before testing fallback: `take` must
            // skip the RST-dead freshest entry and return the healthy second
            // entry underneath it. Prove the returned stream is the healthy
            // one by opening VLESS on it and relaying a byte-exact echo.
            let taken = pool
                .take()
                .expect("take must return the healthy second entry");
            assert_eq!(pool.idle_len(), 0, "dead entry dropped, healthy taken");
            assert_eq!(
                pool.warm_peer_gone(),
                1,
                "the RST-dead entry must count as peer-gone waste, not vanish"
            );
            assert_eq!(
                pool.warm_consumed(),
                0,
                "raw handout must not count as consumed"
            );
            let vless = open_vless_on_tls_at(
                taken,
                &client_config,
                Command::Tcp,
                Addons::vision(),
                Some(destination.clone()),
                tokio::time::Instant::now() + client_config.handshake_timeout,
            )
            .await
            .expect("the healthy second entry must open VLESS");
            let rng = SmallRng::seed_from_u64(vision_seed());
            let mut healthy_stream =
                VisionStream::new(vless, client_config.user_id, Vec::new(), rng);
            let healthy_payload = b"healthy-second-take";
            healthy_stream
                .write_all(healthy_payload)
                .await
                .expect("healthy write");
            let mut healthy_back = vec![0u8; healthy_payload.len()];
            healthy_stream
                .read_exact(&mut healthy_back)
                .await
                .expect("healthy read");
            assert_eq!(&healthy_back, healthy_payload);
            healthy_stream.shutdown().await.expect("shutdown");
            drop(healthy_stream);

            // Fallback phase: a fresh RST-doomed entry alone in the pool.
            let dial = tokio::spawn({
                let config = client_config.clone();
                async move { dial_reality_tls(&config).await }
            });
            let (server_sock, _) = beam_listener.accept().await.expect("accept doomed");
            server_sock.set_zero_linger().expect("RST on close");
            let doomed = tokio::spawn(handle_connection(server_sock, Arc::clone(&server_config)));
            let tls = dial.await.expect("dial join").expect("warm doomed");
            pool.try_claim_warm().expect("claim doomed").finish(tls);
            assert_eq!(pool.idle_len(), 1);
            doomed.abort();
            sleep(Duration::from_millis(300)).await;

            // The fresh dial the fallback needs lands on this accept.
            let serve_fresh = tokio::spawn({
                let config = Arc::clone(&server_config);
                async move {
                    let (sock, _) = beam_listener.accept().await.expect("accept fresh");
                    handle_connection(sock, config).await
                }
            });
            let destination = NetLocation {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: echo_port,
            };
            let (mut stream, used) = connect_tcp_vision_pooled(&client_config, destination, &pool)
                .await
                .expect("fallback connect");
            assert!(!used, "the dead stream must trigger a fresh dial");

            let payload = b"fallback-echo-probe";
            stream.write_all(payload).await.expect("write");
            let mut back = vec![0u8; payload.len()];
            stream.read_exact(&mut back).await.expect("read");
            assert_eq!(&back, payload);
            stream.shutdown().await.expect("shutdown");
            drop(stream);

            let outcome = serve_fresh.await.expect("serve fresh").expect("outcome");
            assert_eq!(
                outcome,
                ConnectionOutcome::Authenticated {
                    command: Command::Tcp
                }
            );
            echo_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn pooled_falls_back_when_server_closes_idle_stream_with_fin() {
        timeout(TEST_TIMEOUT, async {
            let beam_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind beam");
            let beam_addr = beam_listener.local_addr().expect("beam addr");
            // Server closes idle pre-VLESS streams cleanly (TCP FIN, no RST)
            // after 150 ms — simulating a server handshake_timeout_ms shorter
            // than the pool's TTL.
            let short_timeout_server = Arc::new(
                TlsServerConfig::new(
                    SERVER_SECRET,
                    vec![SHORT_ID_HEX.to_string()],
                    vec![COVER_SNI.to_string()],
                    [0, 0, 0],
                    [255, 255, 255],
                    Some(Duration::from_secs(300)),
                    NetLocation {
                        address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                        port: 1,
                    },
                    Duration::from_millis(150),
                    TLS_RECORD_HEADER_LEN + MAX_RECORD_LEN,
                    USER_ID,
                )
                .expect("short-timeout server config")
                .with_allow_private_egress(true),
            );
            let normal_server = test_server_config();
            let (echo_port, echo_task) = start_echo_target().await;
            let pool = RealityPool::new(3, DEFAULT_POOL_TTL);

            let client_config = test_client_config(beam_addr);
            let dial = tokio::spawn({
                let config = client_config.clone();
                async move { dial_reality_tls(&config).await }
            });
            let (server_sock, _) = beam_listener.accept().await.expect("accept warm");
            let fin_task = tokio::spawn(handle_connection(
                server_sock,
                Arc::clone(&short_timeout_server),
            ));
            let tls = dial.await.expect("dial join").expect("warm");
            pool.try_claim_warm().expect("claim").finish(tls);
            assert_eq!(pool.idle_len(), 1);

            // Wait for the server's 150 ms VLESS header deadline to expire and
            // send a clean FIN (not RST).
            let _ = fin_task.await;
            sleep(Duration::from_millis(50)).await;

            // Direct take assertion before testing fallback: the FIN-closed
            // entry alone in the pool must be rejected by `take` itself.
            assert!(
                pool.take().is_none(),
                "a peer-FIN stream must be rejected directly by take()"
            );
            assert_eq!(pool.idle_len(), 0);
            assert_eq!(
                pool.warm_peer_gone(),
                1,
                "the FIN-closed entry must count as peer-gone waste"
            );
            assert_eq!(pool.warm_stats().warm_wasted(), 1);

            // Fallback phase: a fresh FIN-doomed entry alone in the pool.
            let dial = tokio::spawn({
                let config = client_config.clone();
                async move { dial_reality_tls(&config).await }
            });
            let (server_sock, _) = beam_listener.accept().await.expect("accept doomed");
            let fin_task = tokio::spawn(handle_connection(
                server_sock,
                Arc::clone(&short_timeout_server),
            ));
            let tls = dial.await.expect("dial join").expect("warm doomed");
            pool.try_claim_warm().expect("claim doomed").finish(tls);
            assert_eq!(pool.idle_len(), 1);
            let _ = fin_task.await;
            sleep(Duration::from_millis(50)).await;

            // Fresh dial must land here because take() detects peer FIN.
            let serve_fresh = tokio::spawn({
                let config = Arc::clone(&normal_server);
                async move {
                    let (sock, _) = beam_listener.accept().await.expect("accept fresh");
                    handle_connection(sock, config).await
                }
            });
            let destination = NetLocation {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: echo_port,
            };
            let (mut stream, used) = connect_tcp_vision_pooled(&client_config, destination, &pool)
                .await
                .expect("fallback connect after FIN");
            assert!(
                !used,
                "a stream closed with peer FIN must be rejected and dialed fresh"
            );

            let payload = b"fin-fallback-ok";
            stream.write_all(payload).await.expect("write");
            let mut back = vec![0u8; payload.len()];
            stream.read_exact(&mut back).await.expect("read");
            assert_eq!(&back, payload);
            stream.shutdown().await.expect("shutdown");
            drop(stream);

            let outcome = serve_fresh.await.expect("serve fresh").expect("outcome");
            assert_eq!(
                outcome,
                ConnectionOutcome::Authenticated {
                    command: Command::Tcp
                }
            );
            echo_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn expired_entries_are_pruned_by_idle_len_and_can_warm() {
        timeout(TEST_TIMEOUT, async {
            let beam_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind beam");
            let addr = beam_listener.local_addr().expect("beam addr");
            let server_config = test_server_config();
            let server_task = tokio::spawn(async move {
                for _ in 0..4 {
                    let Ok((sock, _)) = beam_listener.accept().await else {
                        break;
                    };
                    let cfg = Arc::clone(&server_config);
                    tokio::spawn(async move {
                        let _ = handle_connection(sock, cfg).await;
                    });
                }
            });
            let config = test_client_config(addr);

            // Parked/full assertions use a long TTL: asserting them under a
            // 60 ms TTL flaked whenever CI scheduling parked the second
            // stream past the first stream's deadline.
            let parked = RealityPool::new(2, DEFAULT_POOL_TTL);
            let s1 = dial_reality_tls(&config).await.expect("warm 1");
            let s2 = dial_reality_tls(&config).await.expect("warm 2");
            parked.try_claim_warm().expect("claim 1").finish(s1);
            parked.try_claim_warm().expect("claim 2").finish(s2);
            assert_eq!(parked.idle_len(), 2);
            assert!(!parked.can_warm());
            drop(parked);

            // Expiry pruning uses a short TTL but polls with a deadline for
            // the post-TTL state instead of trusting one fixed sleep.
            let pool = RealityPool::new(2, Duration::from_millis(50));
            let s3 = dial_reality_tls(&config).await.expect("warm 3");
            let s4 = dial_reality_tls(&config).await.expect("warm 4");
            pool.try_claim_warm().expect("claim 3").finish(s3);
            pool.try_claim_warm().expect("claim 4").finish(s4);

            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while pool.idle_len() > 0 {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "expired entries must be pruned promptly"
                );
                sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(pool.idle_len(), 0);
            assert!(pool.can_warm());
            assert!(pool.try_claim_warm().is_some());

            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn non_vision_initial_payload_coalesced_open_is_server_compatible() {
        timeout(TEST_TIMEOUT, async {
            let harness = BeamHarness::start().await;
            let (echo_port, echo_task) = start_echo_target().await;
            let config = harness.client_config();
            let destination = NetLocation {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: echo_port,
            };
            let tls = dial_reality_tls(&config).await.expect("fresh REALITY TLS");
            let initial = b"early-buffered-payload";
            let mut stream = open_vless_on_tls_with_initial(
                tls,
                &config,
                Command::Tcp,
                Addons::empty(),
                Some(destination),
                initial,
            )
            .await
            .expect("coalesced VLESS open");
            let mut back = vec![0u8; initial.len()];
            stream.read_exact(&mut back).await.expect("echo read");
            assert_eq!(
                back, initial,
                "the server must forward the coalesced initial body byte-exact"
            );
            let follow_up = b"follow-up-write";
            stream.write_all(follow_up).await.expect("follow-up write");
            let mut follow_back = vec![0u8; follow_up.len()];
            stream
                .read_exact(&mut follow_back)
                .await
                .expect("follow-up echo");
            assert_eq!(follow_back, follow_up);
            stream.shutdown().await.expect("shutdown");
            drop(stream);

            wait_for_authenticated(&harness).await;
            echo_task.abort();
            harness.shutdown();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn vision_pooled_initial_payload_is_server_compatible() {
        timeout(TEST_TIMEOUT, async {
            let harness = BeamHarness::start().await;
            let (echo_port, echo_task) = start_echo_target().await;
            let pool = RealityPool::new(3, DEFAULT_POOL_TTL);
            let config = harness.client_config();
            let destination = NetLocation {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: echo_port,
            };

            // Pooled Vision flow with already-buffered initial payload.
            let tls = harness.warm().await;
            pool.try_claim_warm().expect("claim").finish(tls);
            let initial = b"vision-first-buffered-bytes";
            let (mut stream, used) = connect_tcp_vision_pooled_with_initial(
                &config,
                destination.clone(),
                &pool,
                initial,
            )
            .await
            .expect("pooled vision connect with initial");
            assert!(used, "the warmed stream must be reused");
            assert_eq!(pool.warm_consumed(), 1);
            let mut back = vec![0u8; initial.len()];
            stream.read_exact(&mut back).await.expect("echo read");
            assert_eq!(back, initial);
            let more = b"vision-follow-up";
            stream.write_all(more).await.expect("follow-up write");
            let mut more_back = vec![0u8; more.len()];
            stream
                .read_exact(&mut more_back)
                .await
                .expect("follow-up read");
            assert_eq!(more_back, more);
            stream.shutdown().await.expect("shutdown");
            drop(stream);

            // Empty initial takes the eager header path (header written and
            // flushed without waiting for payload) and still reuses the pool.
            let tls = harness.warm().await;
            pool.try_claim_warm().expect("claim").finish(tls);
            let (mut stream, used) =
                connect_tcp_vision_pooled_with_initial(&config, destination, &pool, &[])
                    .await
                    .expect("pooled vision connect with empty initial");
            assert!(used);
            assert_eq!(pool.warm_consumed(), 2);
            let payload = b"empty-initial-flow";
            stream.write_all(payload).await.expect("write");
            let mut back = vec![0u8; payload.len()];
            stream.read_exact(&mut back).await.expect("read");
            assert_eq!(back, payload);
            stream.shutdown().await.expect("shutdown");
            drop(stream);

            wait_for_authenticated(&harness).await;
            echo_task.abort();
            harness.shutdown();
        })
        .await
        .expect("test timed out");
    }
}
