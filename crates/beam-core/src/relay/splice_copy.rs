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

/// Plaintext bytes in the largest TLS 1.3 record used for write accounting.
const SINK_WRITE_UNIT_BYTES: u64 = 16 * 1024;

fn sink_write_units(bytes: usize) -> u64 {
    if bytes == 0 {
        return 0;
    }
    u64::try_from(bytes)
        .unwrap_or(u64::MAX)
        .div_ceil(SINK_WRITE_UNIT_BYTES)
}

/// Adds the write units for one successful sink `splice(2)`.
fn add_sink_write_units(total: &mut u64, moved: usize) {
    *total = total.saturating_add(sink_write_units(moved));
}

/// Tracks when a non-waiting relay loop must yield to the executor.
///
/// Only drained bytes count toward `WORK_PER_ROUND`; fill bytes are already
/// buffered in the pipe and are counted again when drained. The round limit
/// still bounds yields when a blocked sink stops draining.
struct YieldBudget {
    bytes_since_yield: usize,
    rounds_since_yield: usize,
}

impl YieldBudget {
    fn new() -> Self {
        Self {
            bytes_since_yield: 0,
            rounds_since_yield: 0,
        }
    }

    fn count_drained(&mut self, moved: usize) {
        self.bytes_since_yield = self.bytes_since_yield.saturating_add(moved);
    }

    fn finish_round(&mut self) -> bool {
        self.rounds_since_yield = self.rounds_since_yield.saturating_add(1);
        let due = self.bytes_since_yield >= WORK_PER_ROUND
            || self.rounds_since_yield >= MAX_ROUNDS_WITHOUT_YIELD;
        if due {
            self.reset();
        }
        due
    }

    fn reset(&mut self) {
        self.bytes_since_yield = 0;
        self.rounds_since_yield = 0;
    }
}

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
    /// Soft maximum sink write units, or `None` for no limit.
    ///
    /// Each successful sink `splice(2)` counts as `max(1, ceil(bytes / 16 KiB))`
    /// units, summed per splice (not per drain batch). When the limit is
    /// reached the relay stops reading and drains what it already buffered;
    /// the final partial drain can overshoot by at most its own pipe chunk
    /// (at most `pipe_size` write units for tiny slices). It returns `Ok` with
    /// [`RelayStats::write_limit_reached`] set even if a later drain or
    /// shutdown wait errors, and does not half-close the destination, so the
    /// caller can mark the target and abort the stream with an error.
    pub max_writes: Option<u64>,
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
            max_writes: None,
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

    /// Sets the sink write-unit limit.
    #[must_use]
    pub fn with_max_writes(mut self, max_writes: Option<u64>) -> Self {
        self.max_writes = max_writes;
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
    /// Sink write units delivered to the destination.
    pub writes: u64,
    /// True when the configured [`RelayConfig::max_writes`] limit was reached.
    pub write_limit_reached: bool,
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
    /// Sink write units delivered to `sink`.
    writes: u64,
    /// The last `fill` call observed `WouldBlock` on an empty source.
    source_would_block: bool,
    /// The last `drain` call observed `WouldBlock` on a full sink.
    sink_would_block: bool,
    /// Actual pipe capacity granted by `set_pipe_size`; zero means unknown
    /// (the resize was refused), so fill must probe with `source_has_data`.
    pipe_capacity: usize,
}

impl Direction {
    fn new(
        source: AsyncFd<OwnedFd>,
        sink: AsyncFd<OwnedFd>,
        pipe_read: OwnedFd,
        pipe_write: OwnedFd,
        pipe_capacity: usize,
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
            writes: 0,
            source_would_block: false,
            sink_would_block: false,
            pipe_capacity,
        }
    }

    fn is_done(&self) -> bool {
        self.read_done && self.in_pipe == 0 && self.shutdown_sent
    }
}

/// Shared activity clock for the two halves of an asymmetric relay.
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
/// It moves bulk transfers through a kernel pipe without consuming a Tokio
/// blocking thread, and shuts down the sink's write half when the source
/// reaches EOF.
///
/// `source` and `sink` must be owned descriptors not already registered with
/// the current Tokio reactor (for example, duplicated via
/// [`beam_sys::try_clone_fd`]). Dropping the returned future immediately
/// deregisters both descriptors from epoll and closes the descriptors and pipe.
///
/// `activity_clock` is shared with the opposite direction so the idle timeout
/// measures activity in either direction.
pub async fn copy_one_way_async(
    source: OwnedFd,
    sink: OwnedFd,
    config: &RelayConfig,
    activity_clock: Option<&RelayActivity>,
) -> io::Result<RelayStats> {
    copy_one_way_async_inner(source, sink, config, activity_clock, None).await
}

/// Copies one direction like [`copy_one_way_async`], and sets
/// `write_limit_signal` as soon as the configured `max_writes` cap is reached
/// (even if a later drain/shutdown error delays the returned stats). Callers
/// can use one shared flag across both directions to observe a cap hit when a
/// sibling direction errors first.
pub async fn copy_one_way_async_with_write_limit_signal(
    source: OwnedFd,
    sink: OwnedFd,
    config: &RelayConfig,
    activity_clock: Option<&RelayActivity>,
    write_limit_signal: &AtomicBool,
) -> io::Result<RelayStats> {
    copy_one_way_async_inner(
        source,
        sink,
        config,
        activity_clock,
        Some(write_limit_signal),
    )
    .await
}

async fn copy_one_way_async_inner(
    source: OwnedFd,
    sink: OwnedFd,
    config: &RelayConfig,
    activity_clock: Option<&RelayActivity>,
    write_limit_signal: Option<&AtomicBool>,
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
    // Trust only the capacity the kernel actually granted. Zero means the
    // resize was refused and the granted size is unknown; fill then keeps
    // the `source_has_data` poll fallback instead of guessing a size.
    let pipe_capacity = match beam_sys::set_pipe_size(pipe_write.as_raw_fd(), config.pipe_size) {
        Ok(actual) => {
            tracing::debug!(requested = config.pipe_size, actual, "one-way pipe sized");
            actual
        }
        Err(error) => {
            warn_pipe_size_once(
                &error,
                config.pipe_size,
                "could not resize one-way relay pipe; using the kernel default",
            );
            0
        }
    };

    let mut direction = Direction::new(source, sink, pipe_read, pipe_write, pipe_capacity);
    let mut stats = RelayStats::default();
    let result = run_one_way_async(
        &mut direction,
        &mut stats,
        config,
        activity_clock,
        write_limit_signal,
    )
    .await;

    stats.bytes_a_to_b = direction.bytes;
    stats.writes = direction.writes;
    stats.write_limit_reached = config
        .max_writes
        .is_some_and(|limit| direction.writes >= limit);
    if stats.write_limit_reached
        && let Some(signal) = write_limit_signal
    {
        signal.store(true, Ordering::Release);
    }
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
        pipe_capacity = direction.pipe_capacity,
        error = ?result.as_ref().err(),
        "one-way async relay finished"
    );

    if let Err(error) = result {
        if stats.write_limit_reached {
            tracing::debug!(
                %error,
                "one-way relay reached the write limit before a later error"
            );
            return Ok(stats);
        }
        return Err(error);
    }
    Ok(stats)
}

async fn run_one_way_async(
    direction: &mut Direction,
    stats: &mut RelayStats,
    config: &RelayConfig,
    activity_clock: Option<&RelayActivity>,
    write_limit_signal: Option<&AtomicBool>,
) -> io::Result<()> {
    let mut committed = 0_u64;
    let mut last_activity = Instant::now();
    let mut shutdown_started: Option<Instant> = None;
    let mut yield_budget = YieldBudget::new();
    let timer = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(timer);
    let mut timer_armed = false;

    loop {
        if activity_clock.is_some_and(RelayActivity::is_stopped) {
            return Ok(());
        }
        let now = Instant::now();
        let local_elapsed = now.saturating_duration_since(last_activity);
        let idle_elapsed = activity_clock
            .and_then(|clock| clock.elapsed_at(now))
            .map_or(local_elapsed, |shared| shared.min(local_elapsed));
        let limit = inactivity_limit(config, shutdown_started.is_some());
        if idle_elapsed >= limit {
            // A shutdown that still holds undelivered bytes never sent
            // `SHUT_WR`, so the sink is stalled and the copy did not finish.
            // Reporting success here would hide the half-open sink.
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                if shutdown_started.is_some() {
                    "one-way relay shutdown timeout with undelivered bytes"
                } else {
                    "one-way relay idle timeout"
                },
            ));
        }

        let mut activity = false;

        if config
            .max_writes
            .is_some_and(|limit| direction.writes >= limit)
        {
            direction.read_done = true;
            if let Some(signal) = write_limit_signal {
                signal.store(true, Ordering::Release);
            }
        }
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
            }
        }
        if config.max_bytes.is_some_and(|limit| committed >= limit) {
            direction.read_done = true;
        }

        if direction.in_pipe > 0 && !direction.sink_would_block {
            let moved = drain_async(direction, WORK_PER_ROUND, stats)?;
            if moved > 0 {
                activity = true;
                yield_budget.count_drained(moved);
            }
        }
        if config
            .max_writes
            .is_some_and(|limit| direction.writes >= limit)
        {
            direction.read_done = true;
            if let Some(signal) = write_limit_signal {
                signal.store(true, Ordering::Release);
            }
        }

        maybe_shutdown(direction, stats, config)?;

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
            // Re-arm the timer so the shorter shutdown timeout takes effect promptly.
            timer_armed = false;
        }
        if direction.is_done() {
            break;
        }

        let can_fill =
            !direction.read_done && !direction.pipe_full && !direction.source_would_block;
        let can_drain = direction.in_pipe > 0 && !direction.sink_would_block;
        if can_fill || can_drain {
            if yield_budget.finish_round() {
                tokio::task::yield_now().await;
            }
            continue;
        }

        yield_budget.reset();
        let wait_read = !direction.read_done && !direction.pipe_full;
        let wait_write = direction.in_pipe > 0;
        stats.polls = stats.polls.saturating_add(1);
        if !timer_armed {
            let local_elapsed = now.saturating_duration_since(last_activity);
            let idle_elapsed = activity_clock
                .and_then(|clock| clock.elapsed_at(now))
                .map_or(local_elapsed, |shared| shared.min(local_elapsed));
            let remaining =
                inactivity_limit(config, shutdown_started.is_some()).saturating_sub(idle_elapsed);
            timer
                .as_mut()
                .reset(tokio::time::Instant::now() + remaining);
            timer_armed = true;
        }

        tokio::select! {
            biased;
            () = wait_clock_stopped(activity_clock), if activity_clock.is_some() => {
                return Ok(());
            }
            result = direction.source.readable(), if wait_read => {
                let _guard = result?;
                direction.source_would_block = false;
            }
            result = direction.sink.writable(), if wait_write => {
                let _guard = result?;
                direction.sink_would_block = false;
            }
            () = &mut timer => {
                timer_armed = false;
            }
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

/// Bytes of room left in the pipe, or `None` when the granted capacity is
/// unknown (zero). `Some(0)` is a known-full pipe: no splice or poll is needed.
/// A partial pipe below capacity still needs the `source_has_data` poll,
/// because slot fragmentation can fill a pipe below its byte capacity.
fn pipe_room(capacity: usize, in_pipe: usize) -> Option<usize> {
    if capacity == 0 {
        None
    } else {
        Some(capacity.saturating_sub(in_pipe))
    }
}

/// Outcome of one [`fill_async`] call; every variant carries the bytes the
/// call moved into the pipe so the caller accounts them exactly once.
enum FillOutcome {
    /// The source ended input after moving this many bytes.
    Eof(usize),
    /// The source blocked (or the round budget ended) after moving this many
    /// bytes.
    Moved(usize),
    /// The pipe filled after moving this many bytes.
    PipeFull(usize),
    /// A syscall was interrupted after moving this many bytes.
    Interrupted(usize),
    /// A later splice failed after moving this many bytes; the error waits in
    /// the caller's pending slot so the moved bytes are accounted first.
    Failed(usize),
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

    // A known-full pipe returns at once: a zero-length splice would read as
    // EOF, and skipping `try_io` keeps source readiness for the retry after
    // a drain. The loop below recomputes the room after every splice.
    if let Some(0) = pipe_room(direction.pipe_capacity, direction.in_pipe) {
        direction.pipe_full = true;
        return Ok(0);
    }
    if budget == 0 {
        return Ok(0);
    }

    let pipe_write_fd = direction.pipe_write.as_raw_fd();
    let in_pipe_at_start = direction.in_pipe;
    let pipe_capacity = direction.pipe_capacity;
    let committed_at_start = *committed;
    let mut pending_error: Option<io::Error> = None;

    // Loop splice-from-source until the source blocks or ends, the pipe
    // fills, or the round budget (or `max_bytes` allowance) is spent. The
    // budget is the fairness bound: the caller still yields to the executor
    // after it, via its byte and round counters. A partial splice therefore
    // costs one follow-up syscall here instead of a full reactor round trip.
    match direction.source.try_io(Interest::READABLE, |source_fd| {
        let mut total_moved = 0_usize;
        let mut in_pipe_now = in_pipe_at_start;
        loop {
            let remaining_budget = budget.saturating_sub(total_moved);
            if remaining_budget == 0 {
                return Ok(FillOutcome::Moved(total_moved));
            }
            let allowance_left = match max_bytes {
                Some(limit) => limit.saturating_sub(
                    committed_at_start
                        .saturating_add(u64::try_from(total_moved).unwrap_or(u64::MAX)),
                ),
                None => u64::MAX,
            };
            if allowance_left == 0 {
                return Ok(FillOutcome::Moved(total_moved));
            }
            let mut len =
                remaining_budget.min(usize::try_from(allowance_left).unwrap_or(usize::MAX));
            if let Some(room) = pipe_room(pipe_capacity, in_pipe_now) {
                if room == 0 {
                    return Ok(FillOutcome::PipeFull(total_moved));
                }
                len = len.min(room);
            }
            if len == 0 {
                return Ok(FillOutcome::Moved(total_moved));
            }

            stats.splice_calls = stats.splice_calls.saturating_add(1);
            match splice(
                source_fd.as_raw_fd(),
                pipe_write_fd,
                len,
                SpliceFlags::MOVE | SpliceFlags::NONBLOCK,
            ) {
                Ok(0) => return Ok(FillOutcome::Eof(total_moved)),
                Ok(moved) => {
                    total_moved = total_moved.saturating_add(moved);
                    in_pipe_now = in_pipe_now.saturating_add(moved);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    // `EAGAIN` can mean the source is empty or the pipe is
                    // full (e.g. unknown pipe capacity or slot fragmentation
                    // below the byte cap). If the source still has data, the
                    // pipe must be full; return `Ok(PipeFull(..))` so
                    // `AsyncFd` retains `READABLE` readiness and does not
                    // miss an edge once `drain` frees space.
                    if in_pipe_now > 0 {
                        match source_has_data(source_fd.as_raw_fd(), stats) {
                            Ok(true) => return Ok(FillOutcome::PipeFull(total_moved)),
                            Ok(false) => {}
                            Err(poll_error) => {
                                if total_moved == 0 {
                                    return Err(poll_error);
                                }
                                pending_error.replace(poll_error);
                                return Ok(FillOutcome::Failed(total_moved));
                            }
                        }
                    }
                    if total_moved == 0 {
                        return Err(error);
                    }
                    return Ok(FillOutcome::Moved(total_moved));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                    // An interrupt that moved nothing on an empty source is
                    // treated like `WouldBlock`: returning `Err(WouldBlock)`
                    // clears `AsyncFd` readiness, so the caller waits for
                    // the next edge instead of busy-spinning through a
                    // signal storm. With data pending, readiness is retained
                    // and the immediate retry moves it (the caller's round
                    // counters still bound the loop). `Ok(Interrupted(..))`
                    // alone would not wait: `try_io` retains readiness on
                    // `Ok`, so `readable()` would return at once.
                    if total_moved == 0 {
                        match source_has_data(source_fd.as_raw_fd(), stats) {
                            Ok(false) => {
                                return Err(io::Error::new(
                                    io::ErrorKind::WouldBlock,
                                    "splice interrupted with no source data",
                                ));
                            }
                            Ok(true) => {}
                            Err(poll_error) => return Err(poll_error),
                        }
                    }
                    return Ok(FillOutcome::Interrupted(total_moved));
                }
                Err(error) => {
                    if total_moved == 0 {
                        return Err(error);
                    }
                    pending_error.replace(error);
                    return Ok(FillOutcome::Failed(total_moved));
                }
            }
        }
    }) {
        Ok(outcome) => {
            let moved = match outcome {
                FillOutcome::Eof(moved)
                | FillOutcome::Moved(moved)
                | FillOutcome::PipeFull(moved)
                | FillOutcome::Interrupted(moved)
                | FillOutcome::Failed(moved) => moved,
            };
            direction.in_pipe = direction.in_pipe.saturating_add(moved);
            *committed = committed.saturating_add(u64::try_from(moved).unwrap_or(u64::MAX));
            match outcome {
                FillOutcome::Eof(_) => {
                    direction.read_done = true;
                    stats.eofs = stats.eofs.saturating_add(1);
                }
                FillOutcome::PipeFull(_) => direction.pipe_full = true,
                // A zero-byte interrupt on an empty source never reaches
                // here: the closure converts it to `WouldBlock` (handled
                // below like `EAGAIN`). Remaining interrupts made progress
                // or have data pending, so they retry at once.
                FillOutcome::Moved(_) | FillOutcome::Interrupted(_) | FillOutcome::Failed(_) => {}
            }
            if let Some(error) = pending_error.take() {
                return Err(error);
            }
            Ok(moved)
        }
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

fn sink_has_space(fd: RawFd, stats: &mut RelayStats) -> io::Result<bool> {
    let mut fds = [PollFd::new(fd, PollEvents::WRITE)];

    stats.polls = stats.polls.saturating_add(1);
    match poll(&mut fds, Some(Duration::ZERO)) {
        Ok(ready) => Ok(ready > 0 && !fds[0].revents().is_empty()),
        Err(error) if error.kind() == io::ErrorKind::Interrupted => Ok(true),
        Err(error) => Err(error),
    }
}

enum DrainOutcome {
    Moved(usize, u64),
    Failed(usize, u64),
}

fn drain_async(
    direction: &mut Direction,
    budget: usize,
    stats: &mut RelayStats,
) -> io::Result<usize> {
    if direction.in_pipe == 0 || budget == 0 {
        return Ok(0);
    }
    let pipe_read_fd = direction.pipe_read.as_raw_fd();
    let in_pipe_at_start = direction.in_pipe;
    let mut pending_error: Option<io::Error> = None;

    // Mirror `fill_async`: drain inside a single `try_io` wrapper so partial
    // chunks loop directly without re-entering `AsyncFd::try_io`.
    match direction.sink.try_io(Interest::WRITABLE, |sink_fd| {
        let mut total_moved = 0_usize;
        let mut total_units = 0_u64;
        let mut in_pipe_now = in_pipe_at_start;
        let mut remaining = budget;
        while in_pipe_now > 0 && remaining > 0 {
            let len = in_pipe_now.min(remaining);
            // `SPLICE_F_MORE` lets the kernel coalesce this slice with the data
            // that follows in the pipe. Never set it when this slice empties the
            // pipe: the kernel could then wait for a follow-up that is not
            // coming and delay trickle traffic. It activates whenever
            // `in_pipe > len` — a smaller per-round budget or test harnesses,
            // not only an oversized pipe.
            let mut flags = SpliceFlags::MOVE | SpliceFlags::NONBLOCK;
            if in_pipe_now > len {
                flags |= SpliceFlags::MORE;
            }
            stats.splice_calls = stats.splice_calls.saturating_add(1);
            match splice(pipe_read_fd, sink_fd.as_raw_fd(), len, flags) {
                Ok(0) => {
                    let err = io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "relay pipe reported EOF with buffered data",
                    );
                    if total_moved == 0 {
                        return Err(err);
                    }
                    pending_error = Some(err);
                    return Ok(DrainOutcome::Failed(total_moved, total_units));
                }
                Ok(moved) => {
                    in_pipe_now = in_pipe_now.saturating_sub(moved);
                    remaining = remaining.saturating_sub(moved);
                    total_moved = total_moved.saturating_add(moved);
                    add_sink_write_units(&mut total_units, moved);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if total_moved == 0 {
                        return Err(error);
                    }
                    return Ok(DrainOutcome::Moved(total_moved, total_units));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                    if total_moved == 0 {
                        match sink_has_space(sink_fd.as_raw_fd(), stats) {
                            Ok(false) => {
                                return Err(io::Error::new(
                                    io::ErrorKind::WouldBlock,
                                    "splice drain interrupted with no sink space",
                                ));
                            }
                            Ok(true) => {}
                            Err(poll_error) => return Err(poll_error),
                        }
                    }
                    return Ok(DrainOutcome::Moved(total_moved, total_units));
                }
                Err(error) => {
                    if total_moved == 0 {
                        return Err(error);
                    }
                    pending_error = Some(error);
                    return Ok(DrainOutcome::Failed(total_moved, total_units));
                }
            }
        }
        Ok(DrainOutcome::Moved(total_moved, total_units))
    }) {
        Ok(DrainOutcome::Moved(moved, units)) => {
            if moved > 0 {
                direction.in_pipe = direction.in_pipe.saturating_sub(moved);
                direction.bytes = direction
                    .bytes
                    .saturating_add(u64::try_from(moved).unwrap_or(u64::MAX));
                direction.writes = direction.writes.saturating_add(units);
                direction.pipe_full = false;
            }
            Ok(moved)
        }
        Ok(DrainOutcome::Failed(moved, units)) => {
            if moved > 0 {
                direction.in_pipe = direction.in_pipe.saturating_sub(moved);
                direction.bytes = direction
                    .bytes
                    .saturating_add(u64::try_from(moved).unwrap_or(u64::MAX));
                direction.writes = direction.writes.saturating_add(units);
                direction.pipe_full = false;
            }
            Err(pending_error.unwrap_or_else(|| io::Error::other("splice drain failed")))
        }
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            direction.sink_would_block = true;
            Ok(0)
        }
        Err(error) => Err(error),
    }
}

fn maybe_shutdown(
    direction: &mut Direction,
    stats: &mut RelayStats,
    config: &RelayConfig,
) -> io::Result<()> {
    if direction.read_done && direction.in_pipe == 0 && !direction.shutdown_sent {
        if config
            .max_writes
            .is_some_and(|limit| direction.writes >= limit)
        {
            // Leave the socket open for the caller to abort instead of
            // presenting a clean truncated FIN.
            direction.shutdown_sent = true;
            return Ok(());
        }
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
        DEFAULT_PIPE_SIZE, Direction, MAX_PIPE_SIZE, MAX_ROUNDS_WITHOUT_YIELD, MIN_PIPE_SIZE,
        RelayActivity, RelayConfig, RelayStats, WORK_PER_ROUND, YieldBudget, add_sink_write_units,
        copy_one_way_async, drain_async, fill_async, pipe_room, pipe_size_for_budget,
    };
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
            max_writes: None,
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

    async fn wait_handle(
        handle: tokio::task::JoinHandle<io::Result<RelayStats>>,
    ) -> io::Result<RelayStats> {
        tokio::time::timeout(Duration::from_secs(10), handle)
            .await
            .expect("relay did not finish within the test deadline")
            .expect("relay task panicked")
    }

    #[test]
    fn per_splice_write_units_count_multiple_partial_splices() {
        let mut total = 0_u64;
        add_sink_write_units(&mut total, 8 * 1024);
        add_sink_write_units(&mut total, 8 * 1024);
        assert_eq!(
            total, 2,
            "two 8 KiB splices must count 2 units, not one 16 KiB batch unit"
        );
        add_sink_write_units(&mut total, 20 * 1024);
        assert_eq!(total, 4);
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
    async fn max_writes_stops_the_relay_without_half_close() {
        let (mut client, relay_a, relay_b, mut target) = relay_pair();
        let handle = spawn_relay(
            relay_a,
            relay_b,
            RelayConfig {
                max_writes: Some(2),
                ..config()
            },
            None,
        );

        let payload = vec![0x7c; 64 * 1024];
        client.write_all(&payload).unwrap();
        client.shutdown(Shutdown::Write).unwrap();

        let reader = thread::spawn(move || {
            let mut received = Vec::new();
            target.read_to_end(&mut received).unwrap();
            received
        });

        let stats = wait_handle(handle).await.unwrap();
        let received = reader.join().unwrap();
        assert_eq!(received.len(), 2 * 16 * 1024);
        assert_eq!(received, &payload[..received.len()]);
        assert_eq!(stats.bytes_a_to_b, received.len() as u64);
        assert_eq!(stats.writes, 2);
        assert!(stats.write_limit_reached);
        assert_eq!(stats.half_closes, 0);
    }

    #[tokio::test]
    async fn write_limit_still_reported_after_drain_shutdown_error() {
        let (mut client, relay_a, relay_b, target) = relay_pair();
        // Shrink the sink's socket buffer so the first capped drain leaves
        // buffered data in the pipe and later drains block until the shutdown
        // timeout returns a real post-limit error.
        beam_sys::set_socket_send_buffer(relay_b.as_raw_fd(), 4 * 1024).unwrap();
        let writer = thread::spawn(move || {
            let payload = vec![0x7c; 4 * 1024 * 1024];
            let _ = client.write_all(&payload);
        });
        let start = Instant::now();
        let handle = spawn_relay(
            relay_a,
            relay_b,
            RelayConfig {
                pipe_size: 64 * 1024,
                max_writes: Some(1),
                shutdown_timeout: Duration::from_millis(50),
                ..config()
            },
            None,
        );
        let stats = wait_handle(handle)
            .await
            .expect("write-limit relay must return stats after a later drain/shutdown error");
        assert!(
            start.elapsed() >= Duration::from_millis(20),
            "test must exercise the post-limit blocked-sink shutdown timeout"
        );
        assert!(stats.write_limit_reached);
        assert!(stats.writes >= 1);
        assert_eq!(stats.half_closes, 0);
        drop(target);
        writer.join().unwrap();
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
            .with_max_writes(Some(512))
            .with_idle_timeout(Duration::from_secs(10))
            .with_shutdown_timeout(Duration::from_secs(1));

        assert_eq!(config.pipe_size, 64 * 1024);
        assert_eq!(config.max_bytes, Some(4096));
        assert_eq!(config.max_writes, Some(512));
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
    fn yield_budget_counts_only_drained_bytes() {
        let mut budget = YieldBudget::new();
        // Two rounds moving 384 KiB each: drained bytes total 768 KiB. Counting
        // the same bytes on fill as well would cross WORK_PER_ROUND on round 2.
        let chunk = 384 * 1024;
        for _ in 0..2 {
            budget.count_drained(chunk);
            assert!(!budget.finish_round());
        }
        budget.count_drained(WORK_PER_ROUND - 2 * chunk);
        assert!(budget.finish_round());
        assert!(!budget.finish_round());
    }

    #[test]
    fn yield_budget_round_limit_yields_when_only_fill_advances() {
        let mut budget = YieldBudget::new();
        for _ in 1..MAX_ROUNDS_WITHOUT_YIELD {
            assert!(!budget.finish_round());
        }
        assert!(budget.finish_round());
        assert!(!budget.finish_round());

        budget.count_drained(WORK_PER_ROUND);
        budget.reset();
        assert!(!budget.finish_round());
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

    #[allow(deprecated)]
    fn async_fd(
        stream: UnixStream,
        interest: tokio::io::Interest,
    ) -> tokio::io::unix::AsyncFd<OwnedFd> {
        tokio::io::unix::AsyncFd::with_interest(into_nonblocking_fd(stream), interest).unwrap()
    }

    fn test_direction(source: UnixStream, sink: UnixStream, pipe_capacity: usize) -> Direction {
        let (pipe_read, pipe_write) = beam_sys::pipe().unwrap();
        Direction::new(
            async_fd(source, tokio::io::Interest::READABLE),
            async_fd(sink, tokio::io::Interest::WRITABLE),
            pipe_read,
            pipe_write,
            pipe_capacity,
        )
    }

    #[test]
    fn pipe_room_covers_granted_and_unknown_capacity() {
        // Zero is the unknown sentinel: no cap applies.
        assert_eq!(pipe_room(0, 0), None);
        assert_eq!(pipe_room(0, 4096), None);
        assert_eq!(pipe_room(4096, 0), Some(4096));
        assert_eq!(pipe_room(4096, 100), Some(3996));
        assert_eq!(pipe_room(4096, 4096), Some(0));
        assert_eq!(pipe_room(4096, 8192), Some(0));
    }

    #[tokio::test]
    async fn granted_pipe_size_is_stored_capped_and_short_circuits_when_full() {
        let (mut client, relay_a, relay_b, _target) = relay_pair();
        let (pipe_read, pipe_write) = beam_sys::pipe().unwrap();
        let granted = beam_sys::set_pipe_size(pipe_write.as_raw_fd(), MIN_PIPE_SIZE).unwrap();
        assert!(granted >= MIN_PIPE_SIZE);
        // Write before registering the `AsyncFd` so its first readiness poll
        // already sees the data (no reactor runs during synchronous test code).
        client.write_all(&[0x5a; 8192]).unwrap();
        let mut direction = Direction::new(
            async_fd(relay_a, tokio::io::Interest::READABLE),
            async_fd(relay_b, tokio::io::Interest::WRITABLE),
            pipe_read,
            pipe_write,
            granted,
        );
        assert_eq!(direction.pipe_capacity, granted);
        // Let the reactor record readiness before the synchronous fill.
        tokio::time::sleep(Duration::from_millis(1)).await;

        // Fill is capped to the granted room left in the pipe.
        direction.in_pipe = granted - 100;
        let mut committed = 0_u64;
        let mut stats = RelayStats::default();
        let moved = fill_async(
            &mut direction,
            WORK_PER_ROUND,
            None,
            &mut committed,
            &mut stats,
        )
        .unwrap();
        assert_eq!(moved, 100);
        assert_eq!(direction.in_pipe, granted);

        // A known-full pipe needs no splice call and no readiness poll.
        let mut stats = RelayStats::default();
        let moved = fill_async(
            &mut direction,
            WORK_PER_ROUND,
            None,
            &mut committed,
            &mut stats,
        )
        .unwrap();
        assert_eq!(moved, 0);
        assert!(direction.pipe_full);
        assert_eq!(stats.splice_calls, 0);
        assert_eq!(stats.polls, 0);
    }

    #[tokio::test]
    async fn unknown_pipe_capacity_keeps_poll_fallback_and_never_blocks_as_full() {
        // Simulate a refused resize: the pipe is really full at 4 KiB but the
        // direction stores capacity zero. The `EAGAIN` branch must still probe
        // with `source_has_data` to learn the pipe is full.
        let (mut client, relay_a, relay_b, _target) = relay_pair();
        let (pipe_read, pipe_write) = beam_sys::pipe().unwrap();
        beam_sys::set_pipe_size(pipe_write.as_raw_fd(), MIN_PIPE_SIZE).unwrap();
        client.write_all(&[0x44; 8192]).unwrap();
        let mut filled = 0_usize;
        loop {
            match beam_sys::splice(
                relay_a.as_raw_fd(),
                pipe_write.as_raw_fd(),
                MIN_PIPE_SIZE,
                beam_sys::SpliceFlags::MOVE | beam_sys::SpliceFlags::NONBLOCK,
            ) {
                Ok(n) => filled += n,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("manual pipe fill failed: {error}"),
            }
        }
        assert!(filled > 0);
        let mut direction = Direction::new(
            async_fd(relay_a, tokio::io::Interest::READABLE),
            async_fd(relay_b, tokio::io::Interest::WRITABLE),
            pipe_read,
            pipe_write,
            0,
        );
        direction.in_pipe = filled;
        tokio::time::sleep(Duration::from_millis(1)).await;
        let mut committed = 0_u64;
        let mut stats = RelayStats::default();
        let moved = fill_async(
            &mut direction,
            WORK_PER_ROUND,
            None,
            &mut committed,
            &mut stats,
        )
        .unwrap();
        assert_eq!(moved, 0);
        assert!(direction.pipe_full);
        assert!(!direction.source_would_block);
        assert_eq!(stats.splice_calls, 1);
        assert_eq!(stats.polls, 1);

        // Unknown capacity must not cap or block a fill that has data.
        let (mut client, relay_a, relay_b, _target) = relay_pair();
        client.write_all(&[0x33; 8192]).unwrap();
        let mut direction = test_direction(relay_a, relay_b, 0);
        tokio::time::sleep(Duration::from_millis(1)).await;
        let mut committed = 0_u64;
        let mut stats = RelayStats::default();
        let moved = fill_async(
            &mut direction,
            WORK_PER_ROUND,
            None,
            &mut committed,
            &mut stats,
        )
        .unwrap();
        assert_eq!(moved, 8192);
        assert_eq!(direction.in_pipe, 8192);
    }

    #[tokio::test]
    async fn fill_async_loops_until_eof_in_one_call() {
        // One fill call must move the queued bytes and then observe EOF in
        // the same call, not return partial progress for the caller to
        // re-poll. That is the loop-until-blocked-or-done contract.
        let (mut client, relay_a, relay_b, _target) = relay_pair();
        client.write_all(&[0x5a; 4096]).unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut direction = test_direction(relay_a, relay_b, 0);
        tokio::time::sleep(Duration::from_millis(1)).await;

        let mut committed = 0_u64;
        let mut stats = RelayStats::default();
        let moved = fill_async(
            &mut direction,
            WORK_PER_ROUND,
            None,
            &mut committed,
            &mut stats,
        )
        .unwrap();
        assert_eq!(moved, 4096);
        assert_eq!(direction.in_pipe, 4096);
        assert_eq!(committed, 4096);
        assert!(direction.read_done);
        assert_eq!(stats.eofs, 1);
    }

    #[tokio::test]
    async fn drain_async_splits_at_budget_without_losing_bytes() {
        // A budget smaller than the pipe contents takes the `SPLICE_F_MORE`
        // path (more bytes remain after the slice). The observable contract
        // is exact delivery with no loss or reorder across the split.
        let (mut client, relay_a, relay_b, mut target) = relay_pair();
        client.write_all(&[0x33; 8192]).unwrap();
        let mut direction = test_direction(relay_a, relay_b, 0);
        tokio::time::sleep(Duration::from_millis(1)).await;

        let mut committed = 0_u64;
        let mut stats = RelayStats::default();
        let moved = fill_async(&mut direction, 8192, None, &mut committed, &mut stats).unwrap();
        assert_eq!(moved, 8192);
        assert_eq!(direction.in_pipe, 8192);

        // First slice: budget binds, so bytes remain in the pipe (MORE set).
        let moved = drain_async(&mut direction, 4096, &mut stats).unwrap();
        assert_eq!(moved, 4096);
        assert_eq!(direction.in_pipe, 4096);
        assert_eq!(direction.bytes, 4096);
        let mut first = [0u8; 4096];
        target.read_exact(&mut first).unwrap();
        assert!(first.iter().all(|&byte| byte == 0x33));

        // Final slice empties the pipe (MORE clear): trickle traffic must
        // not wait for a follow-up splice.
        let moved = drain_async(&mut direction, 4096, &mut stats).unwrap();
        assert_eq!(moved, 4096);
        assert_eq!(direction.in_pipe, 0);
        assert_eq!(direction.bytes, 8192);
        let mut second = [0u8; 4096];
        target.read_exact(&mut second).unwrap();
        assert!(second.iter().all(|&byte| byte == 0x33));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn drain_async_counts_each_successful_partial_splice() {
        // A tiny sink buffer plus a concurrent reader makes one drain_async
        // call perform multiple partial successful splices. Their units must
        // sum per splice, not as one ceil(total/16 KiB) batch.
        let (mut client, relay_a, relay_b, target) = relay_pair();
        beam_sys::set_socket_send_buffer(relay_b.as_raw_fd(), 4096).unwrap();
        client.write_all(&[0x5a; 64 * 1024]).unwrap();
        let mut direction = test_direction(relay_a, relay_b, 0);
        tokio::time::sleep(Duration::from_millis(1)).await;
        let mut committed = 0_u64;
        let mut stats = RelayStats::default();
        let filled = fill_async(
            &mut direction,
            WORK_PER_ROUND,
            None,
            &mut committed,
            &mut stats,
        )
        .unwrap();
        assert!(filled >= 4096, "pipe must hold enough data: {filled}");
        let reader = thread::spawn(move || {
            let mut target = target;
            let mut buf = [0u8; 4096];
            let mut total = 0usize;
            // Drain continuously until the pipe is empty; bounded so a
            // regression cannot hang the test.
            for _ in 0..10_000 {
                match target.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        total += n;
                        if total >= filled {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            total
        });
        let mut moved_total = 0usize;
        for _ in 0..64 {
            let moved = drain_async(&mut direction, WORK_PER_ROUND, &mut stats).unwrap();
            if moved == 0 {
                break;
            }
            moved_total += moved;
            if direction.in_pipe == 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        let received = reader.join().unwrap();
        assert_eq!(moved_total, filled);
        assert_eq!(received, filled);
        // With a small sink buffer and 64 KiB of pipe data, multiple partial
        // splices occur. Their units must exceed a single per-batch ceil.
        assert!(
            stats.splice_calls >= 2,
            "test must exercise multiple splices: calls={}",
            stats.splice_calls
        );
        assert!(
            direction.writes >= 2,
            "multiple partial splices must count multiple write units: {:?}",
            direction.writes
        );
        assert!(
            direction.writes
                >= u64::try_from(moved_total)
                    .unwrap_or(u64::MAX)
                    .div_ceil(16 * 1024),
            "per-splice units must not undercount batch units: writes={} moved={}",
            direction.writes,
            moved_total
        );
    }

    #[tokio::test]
    async fn paced_stream_delivers_each_chunk_without_coalescing_sleep() {
        const CHUNKS: usize = 100;
        const CHUNK: usize = 8 * 1024;
        let (mut client, relay_a, relay_b, target) = relay_pair();
        let cfg = RelayConfig {
            pipe_size: 128 * 1024,
            ..config()
        };
        let handle = spawn_relay(relay_a, relay_b, cfg, None);
        let writer = thread::spawn(move || {
            let mut sent_at = Vec::with_capacity(CHUNKS);
            for i in 0..CHUNKS {
                let buf = [(i % 251) as u8; CHUNK];
                client.write_all(&buf).unwrap();
                sent_at.push(Instant::now());
                thread::sleep(Duration::from_millis(1));
            }
            client.shutdown(Shutdown::Write).unwrap();
            sent_at
        });
        let reader = thread::spawn(move || {
            let mut target = target;
            let mut received = Vec::with_capacity(CHUNKS * CHUNK);
            let mut received_at = Vec::with_capacity(CHUNKS);
            let mut buf = [0_u8; CHUNK];
            loop {
                match target.read(&mut buf).unwrap() {
                    0 => break,
                    n => {
                        received.extend_from_slice(&buf[..n]);
                        while received.len() >= (received_at.len() + 1) * CHUNK {
                            received_at.push(Instant::now());
                        }
                    }
                }
            }
            (received, received_at)
        });

        let stats = wait_handle(handle).await.unwrap();
        let sent_at = writer.join().unwrap();
        let (received, received_at) = reader.join().unwrap();
        assert_eq!(received.len(), CHUNKS * CHUNK);
        for (i, chunk) in received.as_chunks::<CHUNK>().0.iter().enumerate() {
            assert!(
                chunk.iter().all(|&b| b == (i % 251) as u8),
                "chunk {i} corrupted"
            );
        }
        assert_eq!(received_at.len(), CHUNKS);
        let mut latencies: Vec<Duration> = sent_at
            .iter()
            .zip(&received_at)
            .map(|(sent, got)| got.saturating_duration_since(*sent))
            .collect();
        latencies.sort();
        let median = latencies[latencies.len() / 2];
        assert!(
            median < Duration::from_millis(2),
            "paced median latency {median:?}"
        );
        // No coalescing sleep: each paced wake costs about three splice calls
        // (fill, drain, empty fill), not the ~1.8 per chunk batching produced.
        assert!(
            stats.splice_calls >= 2 * CHUNKS as u64,
            "paced splice calls {} look coalesced",
            stats.splice_calls
        );
    }
}
