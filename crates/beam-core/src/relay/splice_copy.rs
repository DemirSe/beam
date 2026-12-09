use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use beam_sys::{PollEvents, PollFd, SpliceFlags, pipe, poll, splice};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::Notify;

/// Avoid one warning per relay if the kernel refuses the pipe-size request.
static PIPE_SIZE_WARNED: AtomicBool = AtomicBool::new(false);

fn warn_pipe_size_once(error: &io::Error, pipe_size: usize, message: &'static str) {
    if !PIPE_SIZE_WARNED.swap(true, Ordering::Relaxed) {
        tracing::warn!(%error, pipe_size, "{message}");
    } else {
        tracing::debug!(%error, pipe_size, "{message}");
    }
}

/// Default kernel pipe capacity used for each direction.
pub const DEFAULT_PIPE_SIZE: usize = 512 * 1024;

/// Smallest accepted pipe size.
pub const MIN_PIPE_SIZE: usize = 4096;

/// Largest accepted pipe size.
///
/// The architecture document starts the relay at 512 KiB. A larger value needs
/// a new measurement, so the accepted range stays deliberately small.
pub const MAX_PIPE_SIZE: usize = 1024 * 1024;

/// Pages reserved for other pipes owned by the same uid.
const RESERVE_PAGES: u64 = 1024;

/// Selects the largest power-of-two pipe size that keeps every splice permit
/// under the per-uid pipe-page soft limit.
///
/// Each permitted splice direction owns one pipe, and a fully spliced
/// connection needs two permits. A fixed reserve of 1024 pages covers other
/// pipes owned by the same uid (the Tokio signal self-pipe and short-lived
/// pipes). When the kernel refuses growth, a fresh pipe is clamped to its
/// 8 KiB allocation-time default, not 64 KiB, so staying below the limit is
/// the only way to avoid an 8x-64x splice-syscall cliff.
#[must_use]
pub fn pipe_size_for_budget(soft_pages: u64, splice_tasks: usize, page_size: u64) -> usize {
    // Linux uses zero to disable the per-uid soft pipe-page limit.
    if soft_pages == 0 || splice_tasks == 0 {
        return DEFAULT_PIPE_SIZE;
    }
    let page = page_size.max(1);
    let budget_pages = soft_pages.saturating_sub(RESERVE_PAGES);
    let per_pipe = budget_pages.saturating_mul(page) / splice_tasks as u64;
    let capped = per_pipe.min(MAX_PIPE_SIZE as u64);
    if capped < MIN_PIPE_SIZE as u64 {
        return MIN_PIPE_SIZE;
    }
    let mut size = 1_u64;
    while size * 2 <= capped {
        size *= 2;
    }
    size as usize
}

/// Maximum bytes moved before yielding back to the Tokio executor.
/// Bounds the work before the relay checks cancellation, timeouts, and sibling
/// tasks on the same worker thread.
const WORK_PER_ROUND: usize = 1024 * 1024;

/// Maximum consecutive non-waiting loop iterations before yielding to the
/// Tokio executor, bounding repeated `EINTR` or small-chunk bursts.
const MAX_ROUNDS_WITHOUT_YIELD: usize = 16;

/// Bytes after which a slow bulk direction starts batching reads.
const BATCH_THRESHOLD: u64 = 256 * 1024;

/// Directions below this measured rate start batching.
const BATCH_RATE_LIMIT: f64 = 500.0 * 1024.0 * 1024.0;

/// Paced streams below this rate must not pay the batching sleep.
///
/// Video calls and games send small datagrams every few milliseconds. Waiting
/// 500 µs to coalesce them adds latency without creating a useful burst.
const BATCH_MIN_RATE: f64 = 2.0 * 1024.0 * 1024.0;

/// A batching direction above this rate stops batching again.
const BATCH_DISABLE_RATE: f64 = 800.0 * 1024.0 * 1024.0;

/// Grace period used to accumulate source data before one splice.
const BATCH_SLEEP: Duration = Duration::from_micros(500);

/// Disable batching after this much idle time so later small responses keep
/// their normal latency.
const BATCH_RESET: Duration = Duration::from_millis(100);

/// Rate-check window used to decide whether a bulk direction is still slow.
const BATCH_RATE_WINDOW_BYTES: u64 = 2 * 1024 * 1024;
const BATCH_RATE_WINDOW_TIME: Duration = Duration::from_millis(50);

/// Relay tuning and limits.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayConfig {
    /// Kernel pipe capacity for each direction.
    ///
    /// Must be a power of two between [`MIN_PIPE_SIZE`] and [`MAX_PIPE_SIZE`].
    /// If the kernel refuses the request, the relay keeps the default pipe
    /// size and continues.
    pub pipe_size: usize,
    /// Maximum bytes read from the source, or `None` for no limit.
    ///
    /// When the limit is reached the relay stops reading, drains what it has
    /// already buffered, half-closes the destination, and returns normally.
    pub max_bytes: Option<u64>,
    /// Inactivity timeout while the source is open.
    ///
    /// Must be non-zero.
    pub idle_timeout: Duration,
    /// Inactivity timeout after the source closes or after `max_bytes` is
    /// reached.
    ///
    /// A direction that is still moving bytes is not interrupted. Must be
    /// non-zero.
    pub shutdown_timeout: Duration,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            pipe_size: DEFAULT_PIPE_SIZE,
            max_bytes: None,
            idle_timeout: Duration::from_secs(300),
            shutdown_timeout: Duration::from_secs(30),
        }
    }
}

impl RelayConfig {
    /// Returns how many splice tasks fit in `soft_pages` at [`MIN_PIPE_SIZE`].
    ///
    /// Linux uses zero to disable the soft pipe-page limit, so that case needs
    /// no clamp. The result saturates at `usize::MAX`. A soft limit that leaves
    /// no capacity above [`RESERVE_PAGES`] returns zero; a zero-permit limiter
    /// makes every direction use the async copy fallback.
    #[must_use]
    pub fn supported_splice_tasks(soft_pages: u64, page_size: u64) -> usize {
        if soft_pages == 0 {
            return usize::MAX;
        }
        let page = page_size.max(1);
        let pages_per_task = (MIN_PIPE_SIZE as u64).div_ceil(page);
        let tasks = soft_pages.saturating_sub(RESERVE_PAGES) / pages_per_task;
        usize::try_from(tasks).unwrap_or(usize::MAX)
    }

    /// Returns the default configuration.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the kernel pipe capacity for each direction.
    #[must_use]
    pub fn with_pipe_size(mut self, pipe_size: usize) -> Self {
        self.pipe_size = pipe_size;
        self
    }

    /// Sets the total byte limit.
    #[must_use]
    pub fn with_max_bytes(mut self, max_bytes: Option<u64>) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// Sets the idle timeout.
    #[must_use]
    pub fn with_idle_timeout(mut self, idle_timeout: Duration) -> Self {
        self.idle_timeout = idle_timeout;
        self
    }

    /// Sets the post-half-close inactivity timeout.
    #[must_use]
    pub fn with_shutdown_timeout(mut self, shutdown_timeout: Duration) -> Self {
        self.shutdown_timeout = shutdown_timeout;
        self
    }

    /// Checks that the pipe size and timeouts are supported.
    pub fn validate(&self) -> io::Result<()> {
        if !self.pipe_size.is_power_of_two()
            || !(MIN_PIPE_SIZE..=MAX_PIPE_SIZE).contains(&self.pipe_size)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "relay pipe size must be a power of two between {MIN_PIPE_SIZE} and \
                     {MAX_PIPE_SIZE} bytes"
                ),
            ));
        }
        if self.idle_timeout.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "relay idle timeout must be non-zero",
            ));
        }
        if self.shutdown_timeout.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "relay shutdown timeout must be non-zero",
            ));
        }
        Ok(())
    }
}

/// Counters collected by [`copy_one_way_async`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RelayStats {
    /// Bytes delivered from source to sink.
    pub bytes_a_to_b: u64,
    /// Reserved for the reverse direction; zero for a one-way relay.
    pub bytes_b_to_a: u64,
    /// `splice(2)` calls attempted, including calls that returned `EAGAIN` or
    /// observed EOF.
    pub splice_calls: u64,
    /// Async readiness waits and nonblocking readiness probes attempted.
    pub polls: u64,
    /// Source EOF observations, zero or one.
    pub eofs: u64,
    /// Successful `shutdown(SHUT_WR)` calls, zero or one.
    pub half_closes: u64,
}

impl RelayStats {
    /// Returns the total number of delivered bytes.
    #[must_use]
    pub const fn total_bytes(&self) -> u64 {
        self.bytes_a_to_b.saturating_add(self.bytes_b_to_a)
    }
}

struct Direction {
    source: AsyncFd<OwnedFd>,
    sink: AsyncFd<OwnedFd>,
    pipe_read: OwnedFd,
    pipe_write: OwnedFd,
    /// Bytes handed to the pipe by `fill` but not yet delivered by `drain`.
    in_pipe: usize,
    /// The last `fill` call found the pipe full while the source still had data.
    pipe_full: bool,
    /// No more bytes will be read from `source`.
    read_done: bool,
    /// `shutdown(SHUT_WR)` has been sent to `sink`.
    shutdown_sent: bool,
    /// Bytes delivered to `sink`.
    bytes: u64,
    /// The last `fill` call observed `WouldBlock` on an empty source.
    source_would_block: bool,
    /// The last `drain` call observed `WouldBlock` on a full sink.
    sink_would_block: bool,
    /// Start of the current rate-check window.
    rate_at: Option<Instant>,
    /// Bytes delivered at the start of the current rate-check window.
    rate_bytes: u64,
    /// Slow bulk direction: wait briefly so one splice moves a larger chunk.
    batch_enabled: bool,
}

impl Direction {
    fn new(
        source: AsyncFd<OwnedFd>,
        sink: AsyncFd<OwnedFd>,
        pipe_read: OwnedFd,
        pipe_write: OwnedFd,
    ) -> Self {
        Self {
            source,
            sink,
            pipe_read,
            pipe_write,
            in_pipe: 0,
            pipe_full: false,
            read_done: false,
            shutdown_sent: false,
            bytes: 0,
            source_would_block: false,
            sink_would_block: false,
            rate_at: None,
            rate_bytes: 0,
            batch_enabled: false,
        }
    }

    fn is_done(&self) -> bool {
        self.read_done && self.in_pipe == 0 && self.shutdown_sent
    }
}

/// Shared activity clock for the two halves of an asymmetric Vision relay.
///
/// Both directions touch this clock. An idle timeout is measured from the most
/// recent activity in either direction, which preserves the bidirectional
/// relay's idle semantics after the directions are split.
#[derive(Debug)]
pub struct RelayActivity {
    started: Instant,
    last_us: AtomicU64,
    stopped: AtomicBool,
    /// Wakes async splice relays immediately when [`Self::stop`] runs.
    stop_notify: Notify,
}

impl RelayActivity {
    /// Creates a clock starting at the current instant.
    #[must_use]
    pub fn new() -> Self {
        Self {
            started: Instant::now(),
            last_us: AtomicU64::new(0),
            stopped: AtomicBool::new(false),
            stop_notify: Notify::new(),
        }
    }

    /// Records activity at `now` without taking a lock.
    pub fn touch_at(&self, now: Instant) {
        let us = u64::try_from(now.saturating_duration_since(self.started).as_micros())
            .unwrap_or(u64::MAX);
        self.last_us.fetch_max(us, Ordering::Release);
    }

    /// Records activity now without taking a lock.
    pub fn touch(&self) {
        self.touch_at(Instant::now());
    }

    /// Returns how long ago the most recent activity happened, measured
    /// against `now` so a loop that already sampled the clock can reuse it.
    #[must_use]
    pub fn elapsed_at(&self, now: Instant) -> Option<Duration> {
        let now_us = u64::try_from(now.saturating_duration_since(self.started).as_micros())
            .unwrap_or(u64::MAX);
        let last_us = self.last_us.load(Ordering::Acquire);
        Some(Duration::from_micros(now_us.saturating_sub(last_us)))
    }

    /// Returns how long ago the most recent activity happened.
    #[must_use]
    pub fn elapsed(&self) -> Option<Duration> {
        self.elapsed_at(Instant::now())
    }

    /// Asks every relay sharing this clock to stop and wakes waiting tasks.
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        self.stop_notify.notify_waiters();
    }

    /// Returns `true` after [`Self::stop`].
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    /// Resolves as soon as [`Self::stop`] has been called.
    async fn wait_stopped(&self) {
        let notified = self.stop_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.is_stopped() {
            return;
        }
        notified.await;
    }
}

impl Default for RelayActivity {
    fn default() -> Self {
        Self::new()
    }
}

/// Copies one direction between two connected, nonblocking stream sockets using
/// Tokio's epoll reactor and zero-copy `splice(2)`.
///
/// It is used when a Vision direction has switched to raw so bulk transfers
/// move through a kernel pipe without consuming a Tokio blocking thread. It
/// shuts down the sink's write half when the source reaches EOF.
///
/// `source` and `sink` must be owned descriptors not already registered with
/// the current Tokio reactor (for example, duplicated via
/// [`beam_sys::try_clone_fd`]). Dropping the returned future immediately
/// deregisters both descriptors from epoll and closes the descriptors and pipe.
///
/// `activity_clock` is shared with the opposite direction so the idle timeout
/// measures activity in either direction. Slow bulk transfers batch source
/// reads; fast and small transfers keep the low-latency path.
pub async fn copy_one_way_async(
    source: OwnedFd,
    sink: OwnedFd,
    config: &RelayConfig,
    activity_clock: Option<&RelayActivity>,
) -> io::Result<RelayStats> {
    copy_one_way_async_with_metrics(source, sink, config, activity_clock, None).await
}

/// Like [`copy_one_way_async`], with a metrics sink for the post-EOF shutdown
/// timeout: when the shutdown phase (after the source closes but before the
/// buffered bytes drain and the sink half-closes) exceeds its capped limit,
/// one `relay_shutdown_timeout` is counted, exactly as the async-copy path
/// counts its final writer shutdown. An idle timeout while the source is
/// still open is not counted. Pass `None` where no metrics handle is threaded
/// through (benches and unit tests).
pub async fn copy_one_way_async_with_metrics(
    source: OwnedFd,
    sink: OwnedFd,
    config: &RelayConfig,
    activity_clock: Option<&RelayActivity>,
    metrics: Option<&crate::metrics::Metrics>,
) -> io::Result<RelayStats> {
    config.validate()?;

    // `OwnedFd` owns its descriptor for its full lifetime, satisfying Tokio's
    // I/O safety invariant while keeping `beam-core` free of `unsafe`
    // (`AsyncFd::register_with_interest` requires `unsafe`).
    #[allow(deprecated)]
    let source = AsyncFd::with_interest(source, Interest::READABLE)?;
    #[allow(deprecated)]
    let sink = AsyncFd::with_interest(sink, Interest::WRITABLE)?;

    let (pipe_read, pipe_write) = pipe()?;
    match beam_sys::set_pipe_size(pipe_write.as_raw_fd(), config.pipe_size) {
        Ok(actual) => tracing::debug!(requested = config.pipe_size, actual, "one-way pipe sized"),
        Err(error) => warn_pipe_size_once(
            &error,
            config.pipe_size,
            "could not resize one-way relay pipe; using the kernel default",
        ),
    }

    let mut direction = Direction::new(source, sink, pipe_read, pipe_write);
    let mut stats = RelayStats::default();
    let result =
        run_one_way_async(&mut direction, &mut stats, config, activity_clock, metrics).await;

    stats.bytes_a_to_b = direction.bytes;
    let bytes_per_splice = stats
        .bytes_a_to_b
        .checked_div(stats.splice_calls)
        .unwrap_or(0);
    tracing::debug!(
        pipe_size = config.pipe_size,
        bytes = stats.bytes_a_to_b,
        splice_calls = stats.splice_calls,
        polls = stats.polls,
        bytes_per_splice,
        batch_enabled = direction.batch_enabled,
        error = ?result.as_ref().err(),
        "one-way async relay finished"
    );

    result?;
    Ok(stats)
}

async fn run_one_way_async(
    direction: &mut Direction,
    stats: &mut RelayStats,
    config: &RelayConfig,
    activity_clock: Option<&RelayActivity>,
    metrics: Option<&crate::metrics::Metrics>,
) -> io::Result<()> {
    let mut committed = 0_u64;
    let mut last_activity = Instant::now();
    let mut shutdown_started: Option<Instant> = None;
    let mut bytes_since_yield = 0_usize;
    let mut rounds_since_yield = 0_usize;
    // Only coalesce once right after `source.readable()` wakes up, never on
    // the follow-up `EPOLLET` drain-to-`WouldBlock` iteration of the same burst.
    let mut batch_sleep_pending = false;
    let timer = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(timer);

    loop {
        if activity_clock.is_some_and(RelayActivity::is_stopped) {
            return Ok(());
        }
        let mut now = Instant::now();
        let local_elapsed = now.saturating_duration_since(last_activity);
        let idle_elapsed = activity_clock
            .and_then(|clock| clock.elapsed_at(now))
            .map_or(local_elapsed, |shared| shared.min(local_elapsed));
        let limit = inactivity_limit(config, shutdown_started.is_some());
        if idle_elapsed >= limit {
            // A shutdown that still holds undelivered bytes never sent
            // `SHUT_WR`, so the sink is stalled and the copy did not finish.
            // Reporting success here would hide the half-open sink. Count it
            // once, here, as the async-copy final-shutdown timeout is counted.
            if shutdown_started.is_some()
                && let Some(metrics) = metrics
            {
                metrics.record_relay_shutdown_timeout();
            }
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                if shutdown_started.is_some() {
                    "one-way relay shutdown timeout with undelivered bytes"
                } else {
                    "one-way relay idle timeout"
                },
            ));
        }

        if batch_sleep_pending {
            batch_sleep_pending = false;
            if direction.batch_enabled
                && direction.in_pipe == 0
                && !direction.read_done
                && !direction.source_would_block
            {
                if now.saturating_duration_since(last_activity) > BATCH_RESET {
                    direction.batch_enabled = false;
                    direction.rate_at = None;
                    direction.rate_bytes = direction.bytes;
                } else {
                    timer
                        .as_mut()
                        .reset(tokio::time::Instant::now() + BATCH_SLEEP);
                    tokio::select! {
                        biased;
                        () = wait_clock_stopped(activity_clock), if activity_clock.is_some() => {
                            return Ok(());
                        }
                        () = &mut timer => {}
                    }
                    // The batch sleep consumed part of this round, so the rate
                    // window must not end at a pre-sleep timestamp.
                    now = Instant::now();
                }
            }
        }

        let mut activity = false;

        if !direction.read_done && !direction.pipe_full && !direction.source_would_block {
            let moved = fill_async(
                direction,
                WORK_PER_ROUND,
                config.max_bytes,
                &mut committed,
                stats,
            )?;
            if moved > 0 || direction.read_done {
                activity = true;
                bytes_since_yield = bytes_since_yield.saturating_add(moved);
            }
        }
        if config.max_bytes.is_some_and(|limit| committed >= limit) {
            direction.read_done = true;
        }

        if direction.in_pipe > 0 && !direction.sink_would_block {
            let moved = drain_async(direction, WORK_PER_ROUND, stats)?;
            if moved > 0 {
                activity = true;
                bytes_since_yield = bytes_since_yield.saturating_add(moved);
            }
        }

        maybe_update_batch(direction, now);
        maybe_shutdown(direction, stats)?;

        let now = Instant::now();
        if activity {
            last_activity = now;
            if let Some(clock) = activity_clock {
                clock.touch_at(now);
            }
        }
        if shutdown_started.is_none() && direction.read_done {
            shutdown_started = Some(now);
            last_activity = now;
        }
        if direction.is_done() {
            break;
        }

        let can_fill =
            !direction.read_done && !direction.pipe_full && !direction.source_would_block;
        let can_drain = direction.in_pipe > 0 && !direction.sink_would_block;
        if can_fill || can_drain {
            rounds_since_yield = rounds_since_yield.saturating_add(1);
            if bytes_since_yield >= WORK_PER_ROUND || rounds_since_yield >= MAX_ROUNDS_WITHOUT_YIELD
            {
                bytes_since_yield = 0;
                rounds_since_yield = 0;
                tokio::task::yield_now().await;
            }
            continue;
        }

        bytes_since_yield = 0;
        rounds_since_yield = 0;
        let wait_read = !direction.read_done && !direction.pipe_full;
        let wait_write = direction.in_pipe > 0;
        let local_elapsed = now.saturating_duration_since(last_activity);
        let idle_elapsed = activity_clock
            .and_then(|clock| clock.elapsed_at(now))
            .map_or(local_elapsed, |shared| shared.min(local_elapsed));
        let remaining =
            inactivity_limit(config, shutdown_started.is_some()).saturating_sub(idle_elapsed);
        stats.polls = stats.polls.saturating_add(1);
        timer
            .as_mut()
            .reset(tokio::time::Instant::now() + remaining);

        tokio::select! {
            biased;
            () = wait_clock_stopped(activity_clock), if activity_clock.is_some() => {
                return Ok(());
            }
            result = direction.source.readable(), if wait_read => {
                let _guard = result?;
                direction.source_would_block = false;
                batch_sleep_pending = true;
            }
            result = direction.sink.writable(), if wait_write => {
                let _guard = result?;
                direction.sink_would_block = false;
            }
            () = &mut timer => {}
        }
    }

    Ok(())
}

async fn wait_clock_stopped(activity_clock: Option<&RelayActivity>) {
    match activity_clock {
        Some(clock) => clock.wait_stopped().await,
        None => std::future::pending().await,
    }
}

fn maybe_update_batch(direction: &mut Direction, now: Instant) {
    if direction.bytes < BATCH_THRESHOLD {
        return;
    }
    let Some(start) = direction.rate_at else {
        direction.rate_at = Some(now);
        direction.rate_bytes = direction.bytes;
        return;
    };
    let elapsed = now.saturating_duration_since(start);
    let bytes = direction.bytes.saturating_sub(direction.rate_bytes);
    if bytes < BATCH_RATE_WINDOW_BYTES && elapsed < BATCH_RATE_WINDOW_TIME {
        return;
    }
    let seconds = elapsed.as_secs_f64();
    if seconds > 0.0 {
        let rate = bytes as f64 / seconds;
        if direction.batch_enabled {
            if rate > BATCH_DISABLE_RATE || rate < BATCH_MIN_RATE {
                direction.batch_enabled = false;
            }
        } else if (BATCH_MIN_RATE..BATCH_RATE_LIMIT).contains(&rate) {
            direction.batch_enabled = true;
        }
    }
    direction.rate_at = Some(now);
    direction.rate_bytes = direction.bytes;
}

enum FillOutcome {
    Eof,
    Moved(usize),
    PipeFull,
    Interrupted,
}

fn fill_async(
    direction: &mut Direction,
    budget: usize,
    max_bytes: Option<u64>,
    committed: &mut u64,
    stats: &mut RelayStats,
) -> io::Result<usize> {
    if direction.read_done {
        return Ok(0);
    }

    let allowance = match max_bytes {
        Some(limit) => limit.saturating_sub(*committed),
        None => u64::MAX,
    };
    if allowance == 0 {
        direction.read_done = true;
        return Ok(0);
    }

    let len = budget.min(usize::try_from(allowance).unwrap_or(usize::MAX));
    if len == 0 {
        return Ok(0);
    }

    let pipe_write_fd = direction.pipe_write.as_raw_fd();
    let in_pipe = direction.in_pipe;

    match direction.source.try_io(Interest::READABLE, |source_fd| {
        stats.splice_calls = stats.splice_calls.saturating_add(1);
        match splice(
            source_fd.as_raw_fd(),
            pipe_write_fd,
            len,
            SpliceFlags::MOVE | SpliceFlags::NONBLOCK,
        ) {
            Ok(0) => Ok(FillOutcome::Eof),
            Ok(moved) => Ok(FillOutcome::Moved(moved)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                // `EAGAIN` can mean the source is empty or the pipe is full.
                // If the source still has data, the pipe must be full; return
                // `Ok(PipeFull)` so `AsyncFd` retains `READABLE` readiness and
                // does not miss an edge once `drain` frees pipe space.
                if in_pipe > 0 && source_has_data(source_fd.as_raw_fd(), stats)? {
                    Ok(FillOutcome::PipeFull)
                } else {
                    Err(error)
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                Ok(FillOutcome::Interrupted)
            }
            Err(error) => Err(error),
        }
    }) {
        Ok(FillOutcome::Eof) => {
            direction.read_done = true;
            stats.eofs = stats.eofs.saturating_add(1);
            Ok(0)
        }
        Ok(FillOutcome::Moved(moved)) => {
            direction.in_pipe = direction.in_pipe.saturating_add(moved);
            *committed = committed.saturating_add(u64::try_from(moved).unwrap_or(u64::MAX));
            Ok(moved)
        }
        Ok(FillOutcome::PipeFull) => {
            direction.pipe_full = true;
            Ok(0)
        }
        Ok(FillOutcome::Interrupted) => Ok(0),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            direction.source_would_block = true;
            Ok(0)
        }
        Err(error) => Err(error),
    }
}

fn source_has_data(fd: RawFd, stats: &mut RelayStats) -> io::Result<bool> {
    let mut fds = [PollFd::new(fd, PollEvents::READ)];

    stats.polls = stats.polls.saturating_add(1);
    match poll(&mut fds, Some(Duration::ZERO)) {
        // Any returned event (`POLLIN`, `POLLHUP`, `POLLERR`) means the source
        // still has pending data, EOF, or an error to observe, so we must not
        // clear `AsyncFd`'s edge-triggered `READABLE` readiness.
        Ok(ready) => Ok(ready > 0 && !fds[0].revents().is_empty()),
        // Conservatively treat `EINTR` as `pipe_full` so `AsyncFd` retains
        // `READABLE` readiness; `drain_async` will clear `pipe_full` on the
        // next write and retry `fill_async`.
        Err(error) if error.kind() == io::ErrorKind::Interrupted => Ok(true),
        Err(error) => Err(error),
    }
}

enum DrainOutcome {
    Moved(usize),
    Interrupted,
}

fn drain_async(
    direction: &mut Direction,
    budget: usize,
    stats: &mut RelayStats,
) -> io::Result<usize> {
    let mut total_moved = 0_usize;
    let mut remaining = budget;
    let pipe_read_fd = direction.pipe_read.as_raw_fd();

    while direction.in_pipe > 0 && remaining > 0 {
        let len = direction.in_pipe.min(remaining);
        match direction.sink.try_io(Interest::WRITABLE, |sink_fd| {
            stats.splice_calls = stats.splice_calls.saturating_add(1);
            match splice(
                pipe_read_fd,
                sink_fd.as_raw_fd(),
                len,
                SpliceFlags::MOVE | SpliceFlags::NONBLOCK,
            ) {
                Ok(0) => Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "relay pipe reported EOF with buffered data",
                )),
                Ok(moved) => Ok(DrainOutcome::Moved(moved)),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                    Ok(DrainOutcome::Interrupted)
                }
                Err(error) => Err(error),
            }
        }) {
            Ok(DrainOutcome::Moved(moved)) => {
                direction.in_pipe = direction.in_pipe.saturating_sub(moved);
                direction.bytes = direction
                    .bytes
                    .saturating_add(u64::try_from(moved).unwrap_or(u64::MAX));
                remaining = remaining.saturating_sub(moved);
                total_moved = total_moved.saturating_add(moved);
                direction.pipe_full = false;
            }
            Ok(DrainOutcome::Interrupted) => return Ok(total_moved),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                direction.sink_would_block = true;
                return Ok(total_moved);
            }
            Err(error) => return Err(error),
        }
    }

    Ok(total_moved)
}

fn maybe_shutdown(direction: &mut Direction, stats: &mut RelayStats) -> io::Result<()> {
    if direction.read_done && direction.in_pipe == 0 && !direction.shutdown_sent {
        beam_sys::shutdown_write(direction.sink.as_raw_fd())?;
        direction.shutdown_sent = true;
        stats.half_closes = stats.half_closes.saturating_add(1);
    }
    Ok(())
}

fn inactivity_limit(config: &RelayConfig, shutting_down: bool) -> Duration {
    if shutting_down {
        config.idle_timeout.min(config.shutdown_timeout)
    } else {
        config.idle_timeout
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DEFAULT_PIPE_SIZE, MAX_PIPE_SIZE, MIN_PIPE_SIZE, RelayActivity, RelayConfig, RelayStats,
        copy_one_way_async, copy_one_way_async_with_metrics, pipe_size_for_budget,
    };
    use crate::metrics::Metrics;
    use std::io::{self, Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    fn relay_pair() -> (UnixStream, UnixStream, UnixStream, UnixStream) {
        let (client, relay_a) = UnixStream::pair().unwrap();
        let (relay_b, target) = UnixStream::pair().unwrap();
        (client, relay_a, relay_b, target)
    }

    fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    fn config() -> RelayConfig {
        RelayConfig {
            pipe_size: 16 * 1024,
            max_bytes: None,
            idle_timeout: Duration::from_secs(5),
            shutdown_timeout: Duration::from_secs(5),
        }
    }

    fn into_nonblocking_fd<T: Into<OwnedFd>>(stream: T) -> OwnedFd {
        let fd: OwnedFd = stream.into();
        beam_sys::set_nonblocking(fd.as_raw_fd()).unwrap();
        fd
    }

    fn spawn_relay<A, B>(
        relay_a: A,
        relay_b: B,
        cfg: RelayConfig,
        activity: Option<Arc<RelayActivity>>,
    ) -> tokio::task::JoinHandle<io::Result<RelayStats>>
    where
        A: Into<OwnedFd>,
        B: Into<OwnedFd>,
    {
        let source = into_nonblocking_fd(relay_a);
        let sink = into_nonblocking_fd(relay_b);
        tokio::spawn(
            async move { copy_one_way_async(source, sink, &cfg, activity.as_deref()).await },
        )
    }

    fn spawn_relay_with_metrics<A, B>(
        relay_a: A,
        relay_b: B,
        cfg: RelayConfig,
        metrics: Arc<Metrics>,
    ) -> tokio::task::JoinHandle<io::Result<RelayStats>>
    where
        A: Into<OwnedFd>,
        B: Into<OwnedFd>,
    {
        let source = into_nonblocking_fd(relay_a);
        let sink = into_nonblocking_fd(relay_b);
        tokio::spawn(async move {
            copy_one_way_async_with_metrics(source, sink, &cfg, None, Some(&metrics)).await
        })
    }

    async fn wait_handle(
        handle: tokio::task::JoinHandle<io::Result<RelayStats>>,
    ) -> io::Result<RelayStats> {
        tokio::time::timeout(Duration::from_secs(10), handle)
            .await
            .expect("relay did not finish within the test deadline")
            .expect("relay task panicked")
    }

    #[tokio::test]
    async fn one_way_copies_and_half_closes() {
        let (client, relay_a, relay_b, mut target) = relay_pair();
        let handle = spawn_relay(relay_a, relay_b, config(), None);

        let payload = vec![0x5a; 2 * 1024 * 1024 + 17];
        let expected = payload.clone();
        let mut client_writer = client.try_clone().unwrap();
        let client_thread = thread::spawn(move || {
            client_writer.write_all(&payload).unwrap();
            client_writer.shutdown(Shutdown::Write).unwrap();
        });
        let reader_thread = thread::spawn(move || {
            let mut received = Vec::new();
            target.read_to_end(&mut received).unwrap();
            received
        });

        let stats = wait_handle(handle).await.unwrap();
        client_thread.join().unwrap();
        let received = reader_thread.join().unwrap();
        assert_eq!(received, expected);
        assert_eq!(stats.bytes_a_to_b, expected.len() as u64);
        assert_eq!(stats.bytes_b_to_a, 0);
        assert_eq!(stats.eofs, 1);
        assert_eq!(stats.half_closes, 1);
        assert!(stats.splice_calls > 0);
    }

    #[tokio::test]
    async fn stop_wakes_a_blocked_one_way_relay() {
        let (_client, relay_a, relay_b, _target) = relay_pair();
        let activity = Arc::new(RelayActivity::new());
        let cfg = RelayConfig {
            idle_timeout: Duration::from_secs(30),
            shutdown_timeout: Duration::from_secs(30),
            ..config()
        };
        let handle = spawn_relay(relay_a, relay_b, cfg, Some(Arc::clone(&activity)));

        tokio::time::sleep(Duration::from_millis(50)).await;
        let started = Instant::now();
        activity.stop();
        let result = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("stopped relay did not wake")
            .unwrap();
        assert!(result.is_ok(), "stopped relay failed: {result:?}");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "cancellation took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn stop_before_start_returns_immediately() {
        let (_client, relay_a, relay_b, _target) = relay_pair();
        let activity = Arc::new(RelayActivity::new());
        activity.stop();
        let cfg = RelayConfig {
            idle_timeout: Duration::from_secs(30),
            shutdown_timeout: Duration::from_secs(30),
            ..config()
        };
        let started = Instant::now();
        let stats = copy_one_way_async(
            into_nonblocking_fd(relay_a),
            into_nonblocking_fd(relay_b),
            &cfg,
            Some(&activity),
        )
        .await
        .unwrap();
        assert_eq!(stats.bytes_a_to_b, 0);
        assert_eq!(stats.polls, 0);
        assert!(started.elapsed() < Duration::from_millis(100));
    }

    #[tokio::test]
    async fn drop_cancels_blocked_relay_immediately() {
        let (_client, relay_a, relay_b, _target) = relay_pair();
        let cfg = RelayConfig {
            idle_timeout: Duration::from_secs(30),
            shutdown_timeout: Duration::from_secs(30),
            ..config()
        };
        let started = Instant::now();
        let result = tokio::time::timeout(
            Duration::from_millis(50),
            copy_one_way_async(
                into_nonblocking_fd(relay_a),
                into_nonblocking_fd(relay_b),
                &cfg,
                None,
            ),
        )
        .await;
        assert!(result.is_err(), "idle relay should be cancelled by timeout");
        assert!(started.elapsed() < Duration::from_millis(500));
    }

    #[tokio::test]
    async fn idle_relay_does_not_wake_periodically() {
        let (_client, relay_a, relay_b, _target) = relay_pair();
        let activity = Arc::new(RelayActivity::new());
        let cfg = RelayConfig {
            idle_timeout: Duration::from_secs(30),
            shutdown_timeout: Duration::from_secs(30),
            ..config()
        };
        let handle = spawn_relay(relay_a, relay_b, cfg, Some(Arc::clone(&activity)));

        tokio::time::sleep(Duration::from_millis(600)).await;
        let started = Instant::now();
        activity.stop();
        let stats = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("stopped relay did not wake")
            .unwrap()
            .unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "cancellation took {:?}",
            started.elapsed()
        );
        assert!(
            stats.polls <= 1,
            "idle relay woke {} times in 600 ms (expected <= 1 with async epoll)",
            stats.polls
        );
    }

    #[test]
    fn many_concurrent_relays_do_not_starve_a_tiny_blocking_pool() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();

        rt.block_on(async {
            const CONCURRENCY: usize = 64;
            let mut clients = Vec::with_capacity(CONCURRENCY);
            let mut targets = Vec::with_capacity(CONCURRENCY);
            let mut tasks = Vec::with_capacity(CONCURRENCY);

            for i in 0..CONCURRENCY {
                let (client, relay_a, relay_b, target) = relay_pair();
                let task = spawn_relay(relay_a, relay_b, config(), None);
                clients.push((i as u8, client));
                targets.push((i as u8, target));
                tasks.push(task);
            }

            // Send 1 byte through ALL 64 relays while keeping all 64 open.
            for (tag, client) in &mut clients {
                client.write_all(&[*tag]).unwrap();
            }

            let verify = tokio::time::timeout(Duration::from_secs(5), async {
                for (tag, target) in &mut targets {
                    let mut buf = [0u8; 1];
                    beam_sys::set_nonblocking(target.as_raw_fd()).unwrap();
                    loop {
                        match target.read(&mut buf) {
                            Ok(1) => {
                                assert_eq!(buf[0], *tag);
                                break;
                            }
                            Ok(_) => panic!("unexpected EOF"),
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                tokio::time::sleep(Duration::from_millis(2)).await;
                            }
                            Err(e) => panic!("read error: {e}"),
                        }
                    }
                }
            })
            .await;

            for (_, client) in clients {
                let _ = client.shutdown(Shutdown::Write);
            }
            assert!(
                verify.is_ok(),
                "concurrent relays deadlocked / starved under max_blocking_threads(1)"
            );
            for task in tasks {
                let stats = wait_handle(task).await.unwrap();
                assert_eq!(stats.bytes_a_to_b, 1);
                assert_eq!(stats.eofs, 1);
                assert_eq!(stats.half_closes, 1);
            }
        });
    }

    #[tokio::test]
    async fn shared_activity_keeps_one_way_alive() {
        let (client, relay_a, relay_b, mut target) = relay_pair();
        let activity = Arc::new(RelayActivity::new());
        let cfg = RelayConfig {
            idle_timeout: Duration::from_millis(300),
            shutdown_timeout: Duration::from_secs(1),
            ..config()
        };
        let handle = spawn_relay(relay_a, relay_b, cfg, Some(Arc::clone(&activity)));

        for _ in 0..10 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            activity.touch();
        }

        client.shutdown(Shutdown::Write).unwrap();
        let reader_thread = thread::spawn(move || {
            let mut received = Vec::new();
            target.read_to_end(&mut received).unwrap();
            received
        });

        let stats = wait_handle(handle).await.unwrap();
        let received = reader_thread.join().unwrap();
        assert!(received.is_empty());
        assert_eq!(stats.bytes_a_to_b, 0);
        assert_eq!(stats.eofs, 1);
        assert_eq!(stats.half_closes, 1);
    }

    #[tokio::test]
    async fn one_way_relays_over_tcp_loopback() {
        let (mut client, relay_a) = tcp_pair();
        let (relay_b, mut target) = tcp_pair();
        let handle = spawn_relay(relay_a, relay_b, config(), None);

        client.write_all(b"hello").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let reader_thread = thread::spawn(move || {
            let mut received = Vec::new();
            target.read_to_end(&mut received).unwrap();
            received
        });

        let stats = wait_handle(handle).await.unwrap();
        let received = reader_thread.join().unwrap();
        assert_eq!(received, b"hello");
        assert_eq!(stats.bytes_a_to_b, 5);
        assert_eq!(stats.eofs, 1);
        assert_eq!(stats.half_closes, 1);
    }

    #[tokio::test]
    async fn one_way_drains_after_a_slow_sink() {
        let (mut client, relay_a, relay_b, mut target) = relay_pair();
        let handle = spawn_relay(relay_a, relay_b, config(), None);
        let (written_tx, written_rx) = tokio::sync::oneshot::channel();
        let writer = thread::spawn(move || {
            client.write_all(&vec![0x33; 2 * 1024 * 1024]).unwrap();
            client.shutdown(Shutdown::Write).unwrap();
            let _ = written_tx.send(());
        });

        // A stalled sink fills the socket and pipe before reading resumes.
        assert!(
            tokio::time::timeout(Duration::from_millis(50), written_rx)
                .await
                .is_err()
        );
        let reader = thread::spawn(move || {
            let mut received = Vec::new();
            target.read_to_end(&mut received).unwrap();
            received
        });

        let stats = wait_handle(handle).await.unwrap();
        writer.join().unwrap();
        let received = reader.join().unwrap();
        assert_eq!(received.len(), 2 * 1024 * 1024);
        assert!(received.iter().all(|&byte| byte == 0x33));
        assert_eq!(stats.bytes_a_to_b, received.len() as u64);
        assert_eq!(stats.half_closes, 1);
    }

    #[tokio::test]
    async fn pipe_full_backpressure_drains_cleanly_in_small_chunks() {
        let (mut client, relay_a, relay_b, mut target) = relay_pair();
        // Use the smallest legal pipe size (4 KiB) to force repeated
        // `pipe_full` transitions under edge-triggered `AsyncFd`.
        let cfg = RelayConfig {
            pipe_size: MIN_PIPE_SIZE,
            ..config()
        };
        let handle = spawn_relay(relay_a, relay_b, cfg, None);

        let total = 512 * 1024;
        let expected: Vec<u8> = (0..total).map(|i| (i % 251) as u8).collect();
        let payload = expected.clone();
        let writer = thread::spawn(move || {
            client.write_all(&payload).unwrap();
            client.shutdown(Shutdown::Write).unwrap();
        });

        // Wait so the source fills the pipe and sink send buffer completely.
        tokio::time::sleep(Duration::from_millis(50)).await;

        let reader = thread::spawn(move || {
            let mut received = Vec::with_capacity(total);
            let mut chunk = [0u8; 1024];
            loop {
                match target.read(&mut chunk).unwrap() {
                    0 => break,
                    n => received.extend_from_slice(&chunk[..n]),
                }
            }
            received
        });

        let stats = wait_handle(handle).await.unwrap();
        writer.join().unwrap();
        let received = reader.join().unwrap();
        assert_eq!(received, expected);
        assert_eq!(stats.bytes_a_to_b, total as u64);
        assert_eq!(stats.eofs, 1);
        assert_eq!(stats.half_closes, 1);
    }

    #[tokio::test]
    async fn a_stalled_sink_reports_the_shutdown_deadline() {
        let (mut client, relay_a, relay_b, target) = relay_pair();
        // Pre-fill the sink's send queue so the sink cannot accept the bytes
        // the source still has. The relay then reaches EOF with data stuck in
        // its pipe and cannot send the half-close.
        relay_b.set_nonblocking(true).unwrap();
        let chunk = [0_u8; 4096];
        loop {
            match (&relay_b).write(&chunk) {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("could not fill the sink queue: {error}"),
            }
        }
        let handle = spawn_relay(
            relay_a,
            relay_b,
            RelayConfig {
                idle_timeout: Duration::from_secs(5),
                shutdown_timeout: Duration::from_millis(100),
                ..config()
            },
            None,
        );

        client.write_all(&[0x5a; 128]).unwrap();
        client.shutdown(Shutdown::Write).unwrap();

        let error = wait_handle(handle)
            .await
            .expect_err("a stalled sink must not report success");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        drop(client);
        drop(target);
    }

    #[tokio::test]
    async fn splice_relay_shutdown_timeout_counts_with_metrics() {
        let metrics = Arc::new(Metrics::default());
        let (mut client, relay_a, relay_b, target) = relay_pair();
        // Same stalled-sink setup as a_stalled_sink_reports_the_shutdown_deadline:
        // the sink queue is full, so after the source reaches EOF the buffered
        // bytes cannot drain and the half-close cannot be sent.
        relay_b.set_nonblocking(true).unwrap();
        let chunk = [0_u8; 4096];
        loop {
            match (&relay_b).write(&chunk) {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("could not fill the sink queue: {error}"),
            }
        }
        let handle = spawn_relay_with_metrics(
            relay_a,
            relay_b,
            RelayConfig {
                idle_timeout: Duration::from_secs(5),
                shutdown_timeout: Duration::from_millis(100),
                ..config()
            },
            Arc::clone(&metrics),
        );

        client.write_all(&[0x5a; 128]).unwrap();
        client.shutdown(Shutdown::Write).unwrap();

        let error = wait_handle(handle)
            .await
            .expect_err("a stalled sink must not report success");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(metrics.snapshot().relay_shutdown_timeout, 1);
        drop(client);
        drop(target);
    }

    #[tokio::test]
    async fn splice_idle_timeout_does_not_count_relay_shutdown_timeout() {
        let metrics = Arc::new(Metrics::default());
        let (client, relay_a, relay_b, target) = relay_pair();
        let started = Instant::now();
        let handle = spawn_relay_with_metrics(
            relay_a,
            relay_b,
            RelayConfig {
                idle_timeout: Duration::from_millis(50),
                ..config()
            },
            Arc::clone(&metrics),
        );

        let result = wait_handle(handle).await;
        let elapsed = started.elapsed();

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(elapsed >= Duration::from_millis(30));
        assert!(elapsed < Duration::from_secs(2));
        assert_eq!(metrics.snapshot().relay_shutdown_timeout, 0);

        drop(client);
        drop(target);
    }

    #[tokio::test]
    async fn idle_timeout_returns_timed_out() {
        let (client, relay_a, relay_b, target) = relay_pair();
        let started = Instant::now();
        let handle = spawn_relay(
            relay_a,
            relay_b,
            RelayConfig {
                idle_timeout: Duration::from_millis(50),
                ..config()
            },
            None,
        );

        let result = wait_handle(handle).await;
        let elapsed = started.elapsed();

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(elapsed >= Duration::from_millis(30));
        assert!(elapsed < Duration::from_secs(2));

        drop(client);
        drop(target);
    }

    #[tokio::test]
    async fn max_bytes_stops_the_relay_cleanly() {
        let (mut client, relay_a, relay_b, mut target) = relay_pair();
        let handle = spawn_relay(
            relay_a,
            relay_b,
            RelayConfig {
                max_bytes: Some(1024),
                ..config()
            },
            None,
        );

        let payload = vec![0x7c; 8 * 1024];
        client.write_all(&payload).unwrap();
        client.shutdown(Shutdown::Write).unwrap();

        let reader = thread::spawn(move || {
            let mut received = Vec::new();
            target.read_to_end(&mut received).unwrap();
            received
        });

        let stats = wait_handle(handle).await.unwrap();
        let received = reader.join().unwrap();
        assert_eq!(received, &payload[..1024]);
        assert_eq!(stats.bytes_a_to_b, 1024);
        assert_eq!(stats.bytes_b_to_a, 0);
        assert_eq!(stats.total_bytes(), 1024);
        assert_eq!(stats.half_closes, 1);
    }

    #[tokio::test]
    async fn broken_pipe_returns_error_promptly() {
        let (mut client, relay_a, relay_b, target) = relay_pair();
        drop(target);
        let handle = spawn_relay(relay_a, relay_b, config(), None);

        client.write_all(b"boom").unwrap();
        let error = wait_handle(handle)
            .await
            .expect_err("dropping sink peer must fail the relay");
        assert!(
            matches!(
                error.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
            ),
            "unexpected error kind: {error:?}"
        );
    }

    #[tokio::test]
    async fn invalid_pipe_sizes_are_rejected() {
        for pipe_size in [0, 1, 1000, MIN_PIPE_SIZE / 2, MAX_PIPE_SIZE * 2] {
            let (a, b) = UnixStream::pair().unwrap();
            let cfg = RelayConfig {
                pipe_size,
                ..RelayConfig::default()
            };
            let error =
                copy_one_way_async(into_nonblocking_fd(a), into_nonblocking_fd(b), &cfg, None)
                    .await
                    .unwrap_err();
            assert_eq!(
                error.kind(),
                io::ErrorKind::InvalidInput,
                "pipe size {pipe_size} was accepted"
            );
        }
    }

    #[test]
    fn boundary_pipe_sizes_validate() {
        RelayConfig::default().validate().unwrap();
        for pipe_size in [MIN_PIPE_SIZE, DEFAULT_PIPE_SIZE, MAX_PIPE_SIZE] {
            RelayConfig {
                pipe_size,
                ..RelayConfig::default()
            }
            .validate()
            .unwrap();
        }
    }

    #[test]
    fn builders_update_the_configuration() {
        let config = RelayConfig::new()
            .with_pipe_size(64 * 1024)
            .with_max_bytes(Some(4096))
            .with_idle_timeout(Duration::from_secs(10))
            .with_shutdown_timeout(Duration::from_secs(1));

        assert_eq!(config.pipe_size, 64 * 1024);
        assert_eq!(config.max_bytes, Some(4096));
        assert_eq!(config.idle_timeout, Duration::from_secs(10));
        assert_eq!(config.shutdown_timeout, Duration::from_secs(1));
    }

    #[test]
    fn zero_timeouts_are_rejected() {
        let zero_idle = RelayConfig {
            idle_timeout: Duration::ZERO,
            ..RelayConfig::default()
        };
        assert_eq!(
            zero_idle.validate().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        let zero_shutdown = RelayConfig {
            shutdown_timeout: Duration::ZERO,
            ..RelayConfig::default()
        };
        assert_eq!(
            zero_shutdown.validate().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn pipe_budget_fits_the_soft_limit() {
        assert_eq!(pipe_size_for_budget(16_384, 120, 4096), 512 * 1024);
        assert_eq!(pipe_size_for_budget(16_384, 472, 4096), 128 * 1024);
        assert_eq!(pipe_size_for_budget(4_096, 120, 4096), 64 * 1024);
        assert_eq!(pipe_size_for_budget(1_024, 120, 4096), MIN_PIPE_SIZE);
        assert_eq!(pipe_size_for_budget(0, 120, 4096), DEFAULT_PIPE_SIZE);
        assert_eq!(pipe_size_for_budget(16_384, 0, 4096), DEFAULT_PIPE_SIZE);
    }

    #[test]
    fn supported_splice_tasks_returns_zero_when_the_reserve_uses_the_budget() {
        // No capacity above the reserve: zero permits, so startup selects the
        // async fallback instead of oversubscribing the pipe-page soft limit.
        assert_eq!(RelayConfig::supported_splice_tasks(1_023, 4096), 0);
        assert_eq!(RelayConfig::supported_splice_tasks(1_024, 4096), 0);
        assert_eq!(RelayConfig::supported_splice_tasks(1_025, 4096), 1);
        assert_eq!(RelayConfig::supported_splice_tasks(1_025, 8_192), 1);
    }

    #[test]
    fn supported_splice_tasks_respects_the_pipe_budget() {
        assert_eq!(RelayConfig::supported_splice_tasks(0, 4096), usize::MAX);
        assert_eq!(RelayConfig::supported_splice_tasks(2_048, 4096), 1_024);
        assert_eq!(RelayConfig::supported_splice_tasks(2_048, 0), 0);
        assert_eq!(
            RelayConfig::supported_splice_tasks(u64::MAX, 4096),
            usize::try_from(u64::MAX - 1_024).unwrap_or(usize::MAX)
        );
        assert_eq!(RelayConfig::supported_splice_tasks(16_384, 4096), 15_360);
    }

    #[test]
    fn pipe_budget_rounds_down_to_a_valid_pipe_size() {
        let size = pipe_size_for_budget(16_384, 121, 4096);
        assert!(size.is_power_of_two());
        assert!(size <= 512 * 1024);
        assert!(size >= MIN_PIPE_SIZE);
        assert_eq!(size, 256 * 1024);
    }

    #[test]
    fn total_bytes_saturates() {
        let stats = RelayStats {
            bytes_a_to_b: u64::MAX,
            bytes_b_to_a: 1,
            ..RelayStats::default()
        };

        assert_eq!(stats.total_bytes(), u64::MAX);
    }

    #[test]
    fn continuous_bulk_splice_yields_to_peer_tasks_on_single_worker() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let (mut client, relay_a, relay_b, mut target) = relay_pair();
            // 128 KiB pipe (< 512 KiB) where a single fill+drain moves at most
            // 256 KiB; cumulative accounting must still yield on a single-worker
            // runtime so peer tasks make progress mid-transfer.
            let cfg = RelayConfig {
                pipe_size: 128 * 1024,
                ..config()
            };
            let handle = spawn_relay(relay_a, relay_b, cfg, None);

            const TOTAL: usize = 32 * 1024 * 1024;
            let writer = thread::spawn(move || {
                let buf = [0x42u8; 64 * 1024];
                let mut left = TOTAL;
                while left > 0 {
                    let n = left.min(buf.len());
                    client.write_all(&buf[..n]).unwrap();
                    left -= n;
                }
                client.shutdown(Shutdown::Write).unwrap();
            });
            let reader = thread::spawn(move || {
                let mut buf = [0u8; 64 * 1024];
                let mut total = 0_usize;
                loop {
                    let n = target.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    total += n;
                }
                total
            });

            // A peer task on the same current_thread runtime must get scheduled
            // promptly while the 32 MiB bulk splice is actively running.
            let peer = tokio::spawn(async {
                for _ in 0..8 {
                    tokio::task::yield_now().await;
                }
                42_u32
            });
            let peer_val = tokio::time::timeout(Duration::from_secs(2), peer)
                .await
                .expect("peer task was starved by bulk splice")
                .unwrap();
            assert_eq!(peer_val, 42);

            let stats = wait_handle(handle).await.unwrap();
            writer.join().unwrap();
            assert_eq!(reader.join().unwrap(), TOTAL);
            assert_eq!(stats.bytes_a_to_b, TOTAL as u64);
        });
    }

    #[tokio::test]
    async fn idle_past_shutdown_timeout_then_stalled_eof_waits_full_shutdown_timeout() {
        let (mut client, relay_a, relay_b, target) = relay_pair();
        relay_b.set_nonblocking(true).unwrap();
        let chunk = [0_u8; 4096];
        loop {
            match (&relay_b).write(&chunk) {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("could not fill the sink queue: {error}"),
            }
        }
        let handle = spawn_relay(
            relay_a,
            relay_b,
            RelayConfig {
                idle_timeout: Duration::from_secs(5),
                shutdown_timeout: Duration::from_millis(120),
                ..config()
            },
            None,
        );

        // Stay idle longer than shutdown_timeout before sending data + EOF.
        tokio::time::sleep(Duration::from_millis(180)).await;
        let eof_at = Instant::now();
        client.write_all(&[0x5a; 128]).unwrap();
        client.shutdown(Shutdown::Write).unwrap();

        let error = wait_handle(handle)
            .await
            .expect_err("stalled sink after EOF must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(
            eof_at.elapsed() >= Duration::from_millis(80),
            "shutdown timeout fired prematurely after {:?}",
            eof_at.elapsed()
        );
        drop(client);
        drop(target);
    }

    #[tokio::test]
    async fn source_eof_while_pipe_full_drains_and_half_closes() {
        let (mut client, relay_a, relay_b, mut target) = relay_pair();
        let cfg = RelayConfig {
            pipe_size: MIN_PIPE_SIZE,
            ..config()
        };
        let handle = spawn_relay(relay_a, relay_b, cfg, None);

        // Fill sink buffer + 4 KiB pipe so pipe_full == true, then immediately
        // close source while pipe_full is still set.
        let payload = vec![0x99u8; 512 * 1024];
        let expected = payload.clone();
        let writer = thread::spawn(move || {
            client.write_all(&payload).unwrap();
            client.shutdown(Shutdown::Write).unwrap();
        });
        tokio::time::sleep(Duration::from_millis(60)).await;

        let reader = thread::spawn(move || {
            let mut received = Vec::new();
            target.read_to_end(&mut received).unwrap();
            received
        });

        let stats = wait_handle(handle).await.unwrap();
        writer.join().unwrap();
        assert_eq!(reader.join().unwrap(), expected);
        assert_eq!(stats.bytes_a_to_b, expected.len() as u64);
        assert_eq!(stats.eofs, 1);
        assert_eq!(stats.half_closes, 1);
    }
}
