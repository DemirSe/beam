//! Pure Beam v2 policy helpers.
//!
//! This module contains deterministic, in-memory policy logic only: adaptive
//! keepalive timing, hybrid control/bulk stream accounting, two-lane priority
//! scheduling, and temporary debug-log expiry. It performs no I/O and never
//! depends on wall-clock time beyond the [`Instant`] values supplied by callers.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use thiserror::Error;

use crate::v2::frame::TargetAddr;
use crate::v2::{BULK_THRESHOLD_BYTES, DEBUG_LOG_TTL_SECS};

/// Default keepalive interval while the device is active.
pub const DEFAULT_ACTIVE_INTERVAL: Duration = Duration::from_secs(25);

/// Default keepalive interval while the device screen is off.
pub const DEFAULT_SCREEN_OFF_INTERVAL: Duration = Duration::from_secs(120);

/// Default maximum keepalive response timeout.
///
/// The active desktop timing (`io_timeout = 10 s`) uses a 5 s ping interval,
/// so its 3x-interval response timeout remains 15 s. A mobile profile with
/// `io_timeout = 60 s` uses a 25 s ping interval and the 45 s cap, which
/// tolerates a transient cellular radio reconfiguration without tearing down
/// both mux lanes.
pub const DEFAULT_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(45);

/// Maximum number of streams tracked by [`HybridChannelTracker`].
pub const MAX_STREAMS: usize = 4096;

/// Maximum number of destinations tracked by [`HybridChannelTracker`].
pub const MAX_DESTINATIONS: usize = 256;

/// Lifetime of a tracked destination without transferred bytes.
pub const DESTINATION_TTL: Duration = Duration::from_secs(5 * 60);

/// Minimum interval between full scans of the destination table.
const DESTINATION_PRUNE_INTERVAL: Duration = Duration::from_secs(1);

/// Default capacity of the high-priority lane in [`PriorityQueue`].
pub const DEFAULT_HIGH_CAPACITY: usize = 256;

/// Default capacity of the bulk lane in [`PriorityQueue`].
pub const DEFAULT_BULK_CAPACITY: usize = 1024;

/// Default maximum number of consecutive high-priority pops before one bulk
/// item is scheduled.
pub const DEFAULT_MAX_CONSECUTIVE_HIGH: usize = 32;

/// Power state used to select an adaptive keepalive interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum PowerState {
    /// Device is active and interactive.
    #[default]
    Active,
    /// Device screen is off; favor battery life over promptness.
    ScreenOff,
}

/// Configuration validation failure for [`AdaptiveKeepalive`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum KeepaliveConfigError {
    /// At least one interval or the timeout was zero.
    #[error("keepalive intervals and timeout must be non-zero")]
    ZeroDuration,
    /// The timeout was greater than or equal to the screen-off interval.
    #[error("keepalive timeout must be shorter than the screen-off interval")]
    TimeoutNotBelowScreenOff,
    /// The active interval was longer than the screen-off interval.
    #[error("active keepalive interval must not exceed the screen-off interval")]
    ActiveExceedsScreenOff,
}

/// Adaptive keepalive policy for active and screen-off power states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdaptiveKeepalive {
    active_interval: Duration,
    screen_off_interval: Duration,
    timeout: Duration,
}

impl Default for AdaptiveKeepalive {
    fn default() -> Self {
        Self {
            active_interval: DEFAULT_ACTIVE_INTERVAL,
            screen_off_interval: DEFAULT_SCREEN_OFF_INTERVAL,
            timeout: DEFAULT_KEEPALIVE_TIMEOUT,
        }
    }
}

impl AdaptiveKeepalive {
    /// Builds a validated keepalive configuration.
    pub fn new(
        active_interval: Duration,
        screen_off_interval: Duration,
        timeout: Duration,
    ) -> Result<Self, KeepaliveConfigError> {
        let config = Self {
            active_interval,
            screen_off_interval,
            timeout,
        };
        config.validate()?;
        Ok(config)
    }

    /// Validates all configuration invariants.
    pub fn validate(&self) -> Result<(), KeepaliveConfigError> {
        if self.active_interval.is_zero()
            || self.screen_off_interval.is_zero()
            || self.timeout.is_zero()
        {
            return Err(KeepaliveConfigError::ZeroDuration);
        }
        if self.timeout >= self.screen_off_interval {
            return Err(KeepaliveConfigError::TimeoutNotBelowScreenOff);
        }
        if self.active_interval > self.screen_off_interval {
            return Err(KeepaliveConfigError::ActiveExceedsScreenOff);
        }
        Ok(())
    }

    /// Configured active interval.
    pub const fn active_interval(&self) -> Duration {
        self.active_interval
    }

    /// Configured screen-off interval.
    pub const fn screen_off_interval(&self) -> Duration {
        self.screen_off_interval
    }

    /// Configured keepalive response timeout.
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Keepalive interval for the given power state.
    pub const fn interval_for(&self, state: PowerState) -> Duration {
        match state {
            PowerState::Active => self.active_interval,
            PowerState::ScreenOff => self.screen_off_interval,
        }
    }

    /// Deadline for the next keepalive ping sent at `sent_at`.
    ///
    /// Falls back to `sent_at` if adding the interval would overflow [`Instant`].
    pub fn deadline_from(&self, sent_at: Instant, state: PowerState) -> Instant {
        match sent_at.checked_add(self.interval_for(state)) {
            Some(deadline) => deadline,
            None => sent_at,
        }
    }

    /// Returns whether a keepalive ping is due for the given power state.
    pub fn should_send_ping(
        &self,
        last_activity: Instant,
        now: Instant,
        state: PowerState,
    ) -> bool {
        now.saturating_duration_since(last_activity) >= self.interval_for(state)
    }
}

/// Configuration validation failure for [`HybridChannelTracker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum TrackerConfigError {
    /// Maximum tracked stream count was zero.
    #[error("hybrid channel tracker stream capacity must be non-zero")]
    ZeroCapacity,
    /// Promotion threshold was zero.
    #[error("hybrid channel tracker promotion threshold must be non-zero")]
    ZeroThreshold,
    /// Maximum tracked destination count was zero.
    #[error("hybrid channel tracker destination capacity must be non-zero")]
    ZeroDestinationCapacity,
    /// Tracked destination TTL was zero.
    #[error("hybrid channel tracker destination TTL must be non-zero")]
    ZeroDestinationTtl,
}

#[derive(Debug, Clone)]
struct StreamState {
    total_bytes: usize,
    promoted: bool,
}

#[derive(Debug, Clone)]
struct DestinationState {
    total_bytes: usize,
    last_activity: Instant,
}

/// Bounded per-stream and per-destination byte tracker that promotes streams
/// and heavy destinations from the control channel to the bulk channel once
/// they cross a byte threshold.
#[derive(Debug, Clone)]
pub struct HybridChannelTracker {
    max_streams: usize,
    threshold: usize,
    streams: HashMap<u32, StreamState>,
    max_destinations: usize,
    destination_ttl: Duration,
    destinations: HashMap<TargetAddr, DestinationState>,
    next_destination_prune: Option<Instant>,
}

impl Default for HybridChannelTracker {
    fn default() -> Self {
        Self {
            max_streams: MAX_STREAMS,
            threshold: BULK_THRESHOLD_BYTES,
            streams: HashMap::new(),
            max_destinations: MAX_DESTINATIONS,
            destination_ttl: DESTINATION_TTL,
            destinations: HashMap::new(),
            next_destination_prune: None,
        }
    }
}

impl HybridChannelTracker {
    /// Builds a tracker with explicit stream capacity and promotion threshold.
    pub fn with_limits(max_streams: usize, threshold: usize) -> Result<Self, TrackerConfigError> {
        if max_streams == 0 {
            return Err(TrackerConfigError::ZeroCapacity);
        }
        if threshold == 0 {
            return Err(TrackerConfigError::ZeroThreshold);
        }
        Ok(Self {
            max_streams,
            threshold,
            streams: HashMap::new(),
            max_destinations: MAX_DESTINATIONS,
            destination_ttl: DESTINATION_TTL,
            destinations: HashMap::new(),
            next_destination_prune: None,
        })
    }

    /// Overrides the destination table capacity and TTL.
    pub fn with_destination_limits(
        mut self,
        max_destinations: usize,
        destination_ttl: Duration,
    ) -> Result<Self, TrackerConfigError> {
        if max_destinations == 0 {
            return Err(TrackerConfigError::ZeroDestinationCapacity);
        }
        if destination_ttl.is_zero() {
            return Err(TrackerConfigError::ZeroDestinationTtl);
        }
        self.max_destinations = max_destinations;
        self.destination_ttl = destination_ttl;
        self.next_destination_prune = None;
        Ok(self)
    }

    /// Configured maximum number of tracked streams.
    pub const fn max_streams(&self) -> usize {
        self.max_streams
    }

    /// Configured promotion threshold in bytes.
    pub const fn threshold(&self) -> usize {
        self.threshold
    }

    /// Number of streams currently tracked.
    pub fn stream_count(&self) -> usize {
        self.streams.len()
    }

    /// Recorded total bytes for `stream_id`, if tracked.
    pub fn bytes_for(&self, stream_id: u32) -> Option<usize> {
        self.streams.get(&stream_id).map(|state| state.total_bytes)
    }

    /// Records transferred bytes for `stream_id` in either direction.
    ///
    /// Returns `true` exactly once: when this call first crosses the promotion
    /// threshold for the stream. New streams are not tracked when the map is at
    /// capacity, in which case this returns `false`.
    pub fn record_bytes(&mut self, stream_id: u32, len: usize) -> bool {
        if len == 0 {
            return false;
        }
        let threshold = self.threshold;
        if let Some(state) = self.streams.get_mut(&stream_id) {
            state.total_bytes = state.total_bytes.saturating_add(len);
            if !state.promoted && state.total_bytes >= threshold {
                state.promoted = true;
                return true;
            }
            return false;
        }
        if self.streams.len() >= self.max_streams {
            return false;
        }
        let promoted = len >= threshold;
        self.streams.insert(
            stream_id,
            StreamState {
                total_bytes: len,
                promoted,
            },
        );
        promoted
    }

    /// Returns whether `stream_id` has been promoted to the bulk channel.
    pub fn is_bulk(&self, stream_id: u32) -> bool {
        self.streams
            .get(&stream_id)
            .is_some_and(|state| state.promoted)
    }

    /// Forgets tracking state for `stream_id`, returning whether it existed.
    pub fn remove_stream(&mut self, stream_id: u32) -> bool {
        self.streams.remove(&stream_id).is_some()
    }

    /// Configured maximum number of tracked destinations.
    pub const fn max_destinations(&self) -> usize {
        self.max_destinations
    }

    /// Configured destination TTL.
    pub const fn destination_ttl(&self) -> Duration {
        self.destination_ttl
    }

    /// Number of destinations currently tracked, including expired entries
    /// until the next prune.
    pub fn destination_count(&self) -> usize {
        self.destinations.len()
    }

    fn prune_expired_destinations(&mut self, now: Instant) {
        if self
            .next_destination_prune
            .is_some_and(|deadline| now < deadline)
        {
            return;
        }
        let ttl = self.destination_ttl;
        self.destinations
            .retain(|_, state| now.saturating_duration_since(state.last_activity) < ttl);
        self.next_destination_prune = now.checked_add(DESTINATION_PRUNE_INTERVAL);
    }

    /// Returns whether `target` is heavy within the current TTL window.
    pub fn is_destination_heavy(&mut self, target: &TargetAddr, now: Instant) -> bool {
        self.prune_expired_destinations(now);
        let ttl = self.destination_ttl;
        let threshold = self.threshold;
        self.destinations.get(target).is_some_and(|state| {
            now.saturating_duration_since(state.last_activity) < ttl
                && state.total_bytes >= threshold
        })
    }

    /// Records bytes for `target`. Returns whether the destination is heavy.
    ///
    /// New destinations are not tracked when the map is at capacity unless an
    /// expired entry can be pruned or the oldest entry can be evicted.
    pub fn record_destination_bytes(
        &mut self,
        target: &TargetAddr,
        len: usize,
        now: Instant,
    ) -> bool {
        self.prune_expired_destinations(now);
        let ttl = self.destination_ttl;
        let threshold = self.threshold;
        if len == 0 {
            return self.destinations.get(target).is_some_and(|state| {
                now.saturating_duration_since(state.last_activity) < ttl
                    && state.total_bytes >= threshold
            });
        }
        if let Some(state) = self.destinations.get_mut(target) {
            if now.saturating_duration_since(state.last_activity) < ttl {
                state.total_bytes = state.total_bytes.saturating_add(len);
            } else {
                state.total_bytes = len;
            }
            state.last_activity = now;
            return state.total_bytes >= threshold;
        }
        if self.destinations.len() >= self.max_destinations
            && let Some(oldest) = self
                .destinations
                .iter()
                .min_by_key(|(_, state)| state.last_activity)
                .map(|(key, _)| key.clone())
        {
            self.destinations.remove(&oldest);
        }
        if self.max_destinations > 0 {
            let heavy = len >= threshold;
            self.destinations.insert(
                target.clone(),
                DestinationState {
                    total_bytes: len,
                    last_activity: now,
                },
            );
            return heavy;
        }
        false
    }

    /// Records control-lane TCP bytes for a stream and its destination.
    ///
    /// Returns whether the destination is now heavy.
    pub fn record_control_bytes(
        &mut self,
        stream_id: u32,
        target: &TargetAddr,
        len: usize,
        now: Instant,
    ) -> bool {
        let _ = self.record_bytes(stream_id, len);
        self.record_destination_bytes(target, len, now)
    }
}

/// Configuration validation failure for [`PriorityQueue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PriorityQueueConfigError {
    /// One or both lane capacities were zero.
    #[error("priority queue lane capacities must be non-zero")]
    ZeroCapacity,
    /// Anti-starvation burst limit was zero.
    #[error("priority queue anti-starvation burst limit must be non-zero")]
    ZeroBurstLimit,
}

/// Bounded two-lane FIFO queue that prefers high-priority control items while
/// guaranteeing bulk traffic a slot after a bounded run of high-priority pops.
#[derive(Debug)]
pub struct PriorityQueue<T> {
    high: VecDeque<T>,
    bulk: VecDeque<T>,
    max_high: usize,
    max_bulk: usize,
    max_consecutive_high: usize,
    consecutive_high: usize,
}

impl<T> Default for PriorityQueue<T> {
    fn default() -> Self {
        Self {
            high: VecDeque::new(),
            bulk: VecDeque::new(),
            max_high: DEFAULT_HIGH_CAPACITY,
            max_bulk: DEFAULT_BULK_CAPACITY,
            max_consecutive_high: DEFAULT_MAX_CONSECUTIVE_HIGH,
            consecutive_high: 0,
        }
    }
}

impl<T> PriorityQueue<T> {
    /// Builds a queue with explicit lane capacities and the default burst cap.
    pub fn with_capacities(
        max_high: usize,
        max_bulk: usize,
    ) -> Result<Self, PriorityQueueConfigError> {
        Self::with_limits(max_high, max_bulk, DEFAULT_MAX_CONSECUTIVE_HIGH)
    }

    /// Builds a queue with explicit lane capacities and anti-starvation cap.
    pub fn with_limits(
        max_high: usize,
        max_bulk: usize,
        max_consecutive_high: usize,
    ) -> Result<Self, PriorityQueueConfigError> {
        if max_high == 0 || max_bulk == 0 {
            return Err(PriorityQueueConfigError::ZeroCapacity);
        }
        if max_consecutive_high == 0 {
            return Err(PriorityQueueConfigError::ZeroBurstLimit);
        }
        Ok(Self {
            high: VecDeque::new(),
            bulk: VecDeque::new(),
            max_high,
            max_bulk,
            max_consecutive_high,
            consecutive_high: 0,
        })
    }

    /// Configured high-priority lane capacity.
    pub const fn max_high(&self) -> usize {
        self.max_high
    }

    /// Configured bulk lane capacity.
    pub const fn max_bulk(&self) -> usize {
        self.max_bulk
    }

    /// Configured anti-starvation burst cap.
    pub const fn max_consecutive_high(&self) -> usize {
        self.max_consecutive_high
    }

    /// Number of items waiting in the high-priority lane.
    pub fn high_len(&self) -> usize {
        self.high.len()
    }

    /// Number of items waiting in the bulk lane.
    pub fn bulk_len(&self) -> usize {
        self.bulk.len()
    }

    /// Total number of queued items across both lanes.
    pub fn len(&self) -> usize {
        self.high.len().saturating_add(self.bulk.len())
    }

    /// Returns whether both lanes are empty.
    pub fn is_empty(&self) -> bool {
        self.high.is_empty() && self.bulk.is_empty()
    }

    /// Enqueues a high-priority item if the high lane has capacity.
    pub fn push_high(&mut self, item: T) -> bool {
        if self.high.len() >= self.max_high {
            return false;
        }
        self.high.push_back(item);
        true
    }

    /// Enqueues a bulk item if the bulk lane has capacity.
    pub fn push_bulk(&mut self, item: T) -> bool {
        if self.bulk.len() >= self.max_bulk {
            return false;
        }
        self.bulk.push_back(item);
        true
    }

    /// Pops the next item, preferring high priority unless the burst cap has
    /// been reached and bulk work is waiting.
    pub fn pop(&mut self) -> Option<T> {
        let burst_cap_reached = self.consecutive_high >= self.max_consecutive_high;
        let take_bulk = !self.bulk.is_empty() && (self.high.is_empty() || burst_cap_reached);
        if take_bulk {
            self.consecutive_high = 0;
            return self.bulk.pop_front();
        }
        if let Some(item) = self.high.pop_front() {
            self.consecutive_high = if self.bulk.is_empty() {
                0
            } else {
                self.consecutive_high.saturating_add(1)
            };
            return Some(item);
        }
        self.consecutive_high = 0;
        self.bulk.pop_front()
    }
}

/// Temporary verbose debug-log window that expires automatically after
/// [`DEBUG_LOG_TTL_SECS`] seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DebugLogWindow {
    enabled_at: Option<Instant>,
}

impl DebugLogWindow {
    /// Lifetime of an enabled debug-log window.
    pub const TTL: Duration = Duration::from_secs(DEBUG_LOG_TTL_SECS);

    /// Creates a disabled window.
    pub const fn new() -> Self {
        Self { enabled_at: None }
    }

    /// Enables verbose diagnostics starting at `now`, resetting any prior timer.
    pub fn enable(&mut self, now: Instant) {
        self.enabled_at = Some(now);
    }

    /// Disables verbose diagnostics immediately.
    pub fn disable(&mut self) {
        self.enabled_at = None;
    }

    /// Returns whether verbose diagnostics are currently enabled and unexpired.
    pub fn is_enabled(&self, now: Instant) -> bool {
        self.enabled_at
            .is_some_and(|enabled_at| now.saturating_duration_since(enabled_at) < Self::TTL)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2::{BULK_THRESHOLD_BYTES, DEBUG_LOG_TTL_SECS};

    fn base_time() -> Instant {
        Instant::now()
    }

    fn after(base: Instant, secs: u64) -> Instant {
        base + Duration::from_secs(secs)
    }

    fn tracker_with_limits(max_streams: usize, threshold: usize) -> HybridChannelTracker {
        let Ok(tracker) = HybridChannelTracker::with_limits(max_streams, threshold) else {
            return HybridChannelTracker::default();
        };
        tracker
    }

    fn queue_with_limits<T>(
        max_high: usize,
        max_bulk: usize,
        max_consecutive_high: usize,
    ) -> PriorityQueue<T> {
        let Ok(queue) = PriorityQueue::with_limits(max_high, max_bulk, max_consecutive_high) else {
            return PriorityQueue::default();
        };
        queue
    }

    #[test]
    fn adaptive_keepalive_defaults_are_notification_safe() {
        let keepalive = AdaptiveKeepalive::default();
        assert_eq!(keepalive.active_interval(), Duration::from_secs(25));
        assert_eq!(keepalive.screen_off_interval(), Duration::from_secs(120));
        assert_eq!(keepalive.timeout(), Duration::from_secs(45));
        assert_eq!(
            keepalive.interval_for(PowerState::Active),
            Duration::from_secs(25)
        );
        assert_eq!(
            keepalive.interval_for(PowerState::ScreenOff),
            Duration::from_secs(120)
        );
        assert_eq!(keepalive.validate(), Ok(()));
        assert_eq!(PowerState::default(), PowerState::Active);
    }

    #[test]
    fn adaptive_keepalive_deadline_uses_state_interval() {
        let keepalive = AdaptiveKeepalive::default();
        let sent = base_time();
        assert_eq!(
            keepalive.deadline_from(sent, PowerState::Active),
            after(sent, 25)
        );
        assert_eq!(
            keepalive.deadline_from(sent, PowerState::ScreenOff),
            after(sent, 120)
        );
    }

    #[test]
    fn adaptive_keepalive_should_send_ping_respects_state_and_boundaries() {
        let keepalive = AdaptiveKeepalive::default();
        let last = base_time();

        assert!(!keepalive.should_send_ping(last, last, PowerState::Active));
        assert!(!keepalive.should_send_ping(last, after(last, 24), PowerState::Active));
        assert!(keepalive.should_send_ping(last, after(last, 25), PowerState::Active));
        assert!(keepalive.should_send_ping(last, after(last, 26), PowerState::Active));

        assert!(!keepalive.should_send_ping(last, after(last, 25), PowerState::ScreenOff));
        assert!(!keepalive.should_send_ping(last, after(last, 119), PowerState::ScreenOff));
        assert!(keepalive.should_send_ping(last, after(last, 120), PowerState::ScreenOff));
        assert!(keepalive.should_send_ping(last, after(last, 121), PowerState::ScreenOff));
    }

    #[test]
    fn adaptive_keepalive_rejects_backwards_activity_window() {
        let keepalive = AdaptiveKeepalive::default();
        let now = base_time();
        let later = after(now, 10);
        assert!(!keepalive.should_send_ping(later, now, PowerState::Active));
        assert!(!keepalive.should_send_ping(later, now, PowerState::ScreenOff));
    }

    #[test]
    fn adaptive_keepalive_validates_configuration() {
        let active = Duration::from_secs(25);
        let screen_off = Duration::from_secs(120);
        let timeout = Duration::from_secs(15);

        assert_eq!(
            AdaptiveKeepalive::new(active, screen_off, timeout).map(|config| config.timeout()),
            Ok(timeout)
        );
        assert_eq!(
            AdaptiveKeepalive::new(Duration::ZERO, screen_off, timeout),
            Err(KeepaliveConfigError::ZeroDuration)
        );
        assert_eq!(
            AdaptiveKeepalive::new(active, Duration::ZERO, timeout),
            Err(KeepaliveConfigError::ZeroDuration)
        );
        assert_eq!(
            AdaptiveKeepalive::new(active, screen_off, Duration::ZERO),
            Err(KeepaliveConfigError::ZeroDuration)
        );
        assert_eq!(
            AdaptiveKeepalive::new(active, screen_off, screen_off),
            Err(KeepaliveConfigError::TimeoutNotBelowScreenOff)
        );
        assert_eq!(
            AdaptiveKeepalive::new(active, screen_off, Duration::from_secs(121)),
            Err(KeepaliveConfigError::TimeoutNotBelowScreenOff)
        );
        assert_eq!(
            AdaptiveKeepalive::new(Duration::from_secs(121), screen_off, timeout),
            Err(KeepaliveConfigError::ActiveExceedsScreenOff)
        );
        assert!(AdaptiveKeepalive::new(screen_off, screen_off, timeout).is_ok());
    }

    #[test]
    fn tracker_defaults_match_v2_protocol_constants() {
        let tracker = HybridChannelTracker::default();
        assert_eq!(tracker.max_streams(), MAX_STREAMS);
        assert_eq!(tracker.max_streams(), 4096);
        assert_eq!(tracker.threshold(), BULK_THRESHOLD_BYTES);
        assert_eq!(tracker.stream_count(), 0);
        assert!(!tracker.is_bulk(7));
        assert_eq!(tracker.bytes_for(7), None);
    }

    #[test]
    fn tracker_stays_control_below_threshold_and_promotes_once() {
        let mut tracker = tracker_with_limits(8, 100);
        assert_eq!(tracker.max_streams(), 8);
        assert_eq!(tracker.threshold(), 100);

        assert!(!tracker.record_bytes(1, 60));
        assert_eq!(tracker.bytes_for(1), Some(60));
        assert!(!tracker.is_bulk(1));

        assert!(!tracker.record_bytes(1, 39));
        assert_eq!(tracker.bytes_for(1), Some(99));
        assert!(!tracker.is_bulk(1));

        assert!(tracker.record_bytes(1, 1));
        assert!(tracker.is_bulk(1));
        assert_eq!(tracker.bytes_for(1), Some(100));

        assert!(!tracker.record_bytes(1, 1));
        assert!(!tracker.record_bytes(1, 1000));
        assert_eq!(tracker.bytes_for(1), Some(1101));
        assert!(tracker.is_bulk(1));
        assert_eq!(tracker.stream_count(), 1);
    }

    #[test]
    fn tracker_promotes_single_large_transfer_once() {
        let mut tracker = tracker_with_limits(8, 100);

        assert!(tracker.record_bytes(2, 100));
        assert!(tracker.is_bulk(2));
        assert!(!tracker.record_bytes(2, 50));

        assert!(tracker.record_bytes(3, 1000));
        assert!(tracker.is_bulk(3));
        assert!(!tracker.record_bytes(3, 1));
        assert_eq!(tracker.stream_count(), 2);
    }

    #[test]
    fn tracker_ignores_zero_length_records() {
        let mut tracker = tracker_with_limits(8, 100);
        assert!(!tracker.record_bytes(4, 0));
        assert_eq!(tracker.bytes_for(4), None);
        assert!(!tracker.is_bulk(4));
        assert_eq!(tracker.stream_count(), 0);

        assert!(!tracker.record_bytes(4, 40));
        assert!(!tracker.record_bytes(4, 0));
        assert_eq!(tracker.bytes_for(4), Some(40));
        assert!(!tracker.is_bulk(4));
    }

    #[test]
    fn tracker_remove_stream_forgets_state() {
        let mut tracker = tracker_with_limits(8, 100);
        assert!(tracker.record_bytes(5, 100));
        assert!(tracker.is_bulk(5));
        assert!(tracker.remove_stream(5));
        assert!(!tracker.is_bulk(5));
        assert_eq!(tracker.bytes_for(5), None);
        assert!(!tracker.remove_stream(5));
        assert_eq!(tracker.stream_count(), 0);

        assert!(!tracker.record_bytes(5, 50));
        assert_eq!(tracker.bytes_for(5), Some(50));
        assert!(!tracker.is_bulk(5));
    }

    #[test]
    fn tracker_bounds_stream_capacity() {
        let mut tracker = tracker_with_limits(2, 100);
        assert_eq!(tracker.max_streams(), 2);

        assert!(!tracker.record_bytes(1, 1));
        assert!(!tracker.record_bytes(2, 1));
        assert_eq!(tracker.stream_count(), 2);

        assert!(!tracker.record_bytes(3, 1));
        assert_eq!(tracker.bytes_for(3), None);
        assert_eq!(tracker.stream_count(), 2);

        assert!(!tracker.record_bytes(4, 1000));
        assert_eq!(tracker.bytes_for(4), None);
        assert_eq!(tracker.stream_count(), 2);

        assert!(tracker.record_bytes(2, 200));
        assert!(tracker.is_bulk(2));
        assert_eq!(tracker.stream_count(), 2);

        assert!(tracker.remove_stream(1));
        assert!(tracker.record_bytes(4, 1000));
        assert!(tracker.is_bulk(4));
        assert_eq!(tracker.stream_count(), 2);
    }

    #[test]
    fn tracker_byte_counts_saturate_without_overflow() {
        let mut tracker = tracker_with_limits(4, 100);
        assert!(tracker.record_bytes(1, usize::MAX));
        assert_eq!(tracker.bytes_for(1), Some(usize::MAX));
        assert!(tracker.is_bulk(1));
        assert!(!tracker.record_bytes(1, usize::MAX));
        assert_eq!(tracker.bytes_for(1), Some(usize::MAX));

        let mut max_threshold = tracker_with_limits(4, usize::MAX);
        assert_eq!(max_threshold.threshold(), usize::MAX);
        assert!(!max_threshold.record_bytes(2, usize::MAX - 1));
        assert!(max_threshold.record_bytes(2, 5));
        assert_eq!(max_threshold.bytes_for(2), Some(usize::MAX));
        assert!(max_threshold.is_bulk(2));
    }

    #[test]
    fn tracker_rejects_zero_limits() {
        assert_eq!(
            HybridChannelTracker::with_limits(0, 1).err(),
            Some(TrackerConfigError::ZeroCapacity)
        );
        assert_eq!(
            HybridChannelTracker::with_limits(1, 0).err(),
            Some(TrackerConfigError::ZeroThreshold)
        );
        let tracker = tracker_with_limits(8, 100);
        assert_eq!(
            tracker
                .clone()
                .with_destination_limits(0, Duration::from_secs(60))
                .err(),
            Some(TrackerConfigError::ZeroDestinationCapacity)
        );
        assert_eq!(
            tracker.with_destination_limits(4, Duration::ZERO).err(),
            Some(TrackerConfigError::ZeroDestinationTtl)
        );
    }

    #[test]
    fn tracker_destination_defaults_match_policy() {
        let tracker = HybridChannelTracker::default();
        assert_eq!(tracker.max_destinations(), MAX_DESTINATIONS);
        assert_eq!(tracker.max_destinations(), 256);
        assert_eq!(tracker.destination_ttl(), DESTINATION_TTL);
        assert_eq!(tracker.destination_ttl(), Duration::from_secs(300));
        assert_eq!(tracker.destination_count(), 0);
    }

    #[test]
    fn tracker_marks_destination_heavy_at_threshold_and_expires_after_ttl() {
        use std::net::Ipv4Addr;

        let mut tracker = tracker_with_limits(8, 100);
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443);
        let now = base_time();

        assert!(!tracker.is_destination_heavy(&target, now));
        assert!(!tracker.record_control_bytes(1, &target, 60, now));
        assert_eq!(tracker.bytes_for(1), Some(60));
        assert!(!tracker.record_destination_bytes(&target, 39, now));
        assert!(!tracker.is_destination_heavy(&target, now));
        assert!(tracker.record_control_bytes(1, &target, 1, now));
        assert_eq!(tracker.bytes_for(1), Some(61));
        assert!(tracker.is_destination_heavy(&target, now));

        let still_window = after(now, 299);
        assert!(tracker.is_destination_heavy(&target, still_window));
        let expired = after(now, 301);
        assert!(!tracker.is_destination_heavy(&target, expired));
        assert_eq!(tracker.destination_count(), 0);
    }

    #[test]
    fn tracker_destination_table_evicts_oldest_at_capacity() {
        use std::net::Ipv4Addr;

        let mut tracker = tracker_with_limits(8, 10)
            .with_destination_limits(3, Duration::from_secs(300))
            .expect("destination limits");
        let now = base_time();
        let destination = |port: u16| TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, port);
        let a = destination(1001);
        let b = destination(1002);
        let c = destination(1003);
        let d = destination(1004);

        assert!(tracker.record_destination_bytes(&a, 10, now));
        assert!(tracker.record_destination_bytes(&b, 10, after(now, 1)));
        assert!(tracker.record_destination_bytes(&c, 10, after(now, 2)));
        assert_eq!(tracker.destination_count(), 3);

        assert!(tracker.record_destination_bytes(&d, 10, after(now, 3)));
        assert_eq!(tracker.destination_count(), 3, "map must stay bounded");
        assert!(!tracker.is_destination_heavy(&a, after(now, 3)));
        assert!(tracker.is_destination_heavy(&b, after(now, 3)));
        assert!(tracker.is_destination_heavy(&c, after(now, 3)));
        assert!(tracker.is_destination_heavy(&d, after(now, 3)));

        for index in 0..16u16 {
            let extra = destination(2000 + index);
            let _ = tracker.record_destination_bytes(&extra, 1, after(now, 10 + u64::from(index)));
            assert!(
                tracker.destination_count() <= tracker.max_destinations(),
                "destination map must never grow past its bound"
            );
        }
        assert_eq!(tracker.destination_count(), 3);
    }

    #[test]
    fn tracker_amortizes_destination_prune_while_hiding_expired_entries() {
        use std::net::Ipv4Addr;

        let mut tracker = tracker_with_limits(8, 10)
            .with_destination_limits(8, Duration::from_millis(100))
            .expect("destination limits");
        let now = base_time();
        let a = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 1001);
        let b = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 1002);

        assert!(tracker.record_control_bytes(1, &a, 10, now));
        assert!(tracker.is_destination_heavy(&a, now));
        assert_eq!(tracker.destination_count(), 1);

        let within_interval = now + Duration::from_millis(200);
        assert!(!tracker.is_destination_heavy(&a, within_interval));
        for _ in 0..8 {
            assert!(!tracker.record_control_bytes(2, &b, 1, within_interval));
        }
        assert_eq!(
            tracker.destination_count(),
            2,
            "repeated records before the prune deadline must not scan the map"
        );

        let near_deadline = now + DESTINATION_PRUNE_INTERVAL - Duration::from_millis(50);
        assert!(!tracker.is_destination_heavy(&a, near_deadline));
        assert!(tracker.record_control_bytes(3, &b, 10, near_deadline));
        assert_eq!(
            tracker.destination_count(),
            2,
            "stale entries remain until the periodic prune deadline"
        );

        let prune_due = now + DESTINATION_PRUNE_INTERVAL;
        assert!(!tracker.is_destination_heavy(&a, prune_due));
        assert_eq!(
            tracker.destination_count(),
            1,
            "periodic prune removes expired destinations"
        );
        assert!(tracker.is_destination_heavy(&b, prune_due));
    }

    #[test]
    fn tracker_capacity_eviction_and_expired_reset_work_between_prunes() {
        use std::net::Ipv4Addr;

        let mut tracker = tracker_with_limits(8, 10)
            .with_destination_limits(2, Duration::from_millis(100))
            .expect("destination limits");
        let now = base_time();
        let destination = |port: u16| TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, port);
        let a = destination(1001);
        let b = destination(1002);
        let c = destination(1003);

        assert!(!tracker.record_destination_bytes(&a, 8, now));
        assert!(tracker.record_destination_bytes(&b, 10, now + Duration::from_millis(10)));
        assert_eq!(tracker.destination_count(), 2);

        let stale = now + Duration::from_millis(200);
        assert!(
            !tracker.record_destination_bytes(&a, 4, stale),
            "expired entry bytes must reset instead of accumulating"
        );
        assert!(!tracker.is_destination_heavy(&a, stale));
        assert_eq!(tracker.destination_count(), 2);

        let refreshed = now + Duration::from_millis(310);
        assert!(tracker.record_destination_bytes(&b, 10, refreshed));
        let within_interval = now + Duration::from_millis(320);
        assert!(!tracker.record_destination_bytes(&c, 4, within_interval));
        assert_eq!(
            tracker.destination_count(),
            2,
            "capacity stays bounded without a prune scan"
        );
        assert!(!tracker.is_destination_heavy(&a, within_interval));
        assert!(tracker.is_destination_heavy(&b, within_interval));
        assert!(tracker.record_destination_bytes(
            &c,
            7,
            within_interval + Duration::from_millis(10)
        ));
        assert!(tracker.is_destination_heavy(&c, within_interval + Duration::from_millis(10)));
        assert_eq!(tracker.destination_count(), 2);
    }

    #[test]
    fn priority_queue_defaults_and_empty_pop() {
        let mut queue: PriorityQueue<u32> = PriorityQueue::default();
        assert_eq!(queue.max_high(), DEFAULT_HIGH_CAPACITY);
        assert_eq!(queue.max_bulk(), DEFAULT_BULK_CAPACITY);
        assert_eq!(queue.max_consecutive_high(), DEFAULT_MAX_CONSECUTIVE_HIGH);
        assert_eq!(queue.max_consecutive_high(), 32);
        assert!(queue.is_empty());
        assert_eq!(queue.len(), 0);
        assert_eq!(queue.high_len(), 0);
        assert_eq!(queue.bulk_len(), 0);
        assert_eq!(queue.pop(), None);
        assert!(queue.is_empty());
    }

    #[test]
    fn priority_queue_enforces_per_lane_bounds() {
        let mut queue: PriorityQueue<u32> = queue_with_limits(2, 1, 2);
        assert_eq!(queue.max_high(), 2);
        assert_eq!(queue.max_bulk(), 1);
        assert_eq!(queue.max_consecutive_high(), 2);

        assert!(queue.push_high(1));
        assert!(queue.push_high(2));
        assert!(!queue.push_high(3));
        assert!(queue.push_bulk(10));
        assert!(!queue.push_bulk(20));
        assert_eq!(queue.high_len(), 2);
        assert_eq!(queue.bulk_len(), 1);
        assert_eq!(queue.len(), 3);
        assert!(!queue.is_empty());
    }

    #[test]
    fn priority_queue_drains_high_lane_fifo_before_bulk() {
        let mut queue: PriorityQueue<u32> = queue_with_limits(8, 8, 8);
        assert!(queue.push_bulk(100));
        assert!(queue.push_bulk(101));
        assert!(queue.push_bulk(102));
        assert!(queue.push_high(1));
        assert!(queue.push_high(2));

        assert_eq!(queue.pop(), Some(1));
        assert_eq!(queue.pop(), Some(2));
        assert_eq!(queue.pop(), Some(100));
        assert_eq!(queue.pop(), Some(101));
        assert_eq!(queue.pop(), Some(102));
        assert_eq!(queue.pop(), None);
    }

    #[test]
    fn priority_queue_prevents_bulk_starvation() {
        let mut queue: PriorityQueue<u32> = queue_with_limits(16, 16, 3);
        for item in 1..=5 {
            assert!(queue.push_high(item));
        }
        assert!(queue.push_bulk(100));
        assert!(queue.push_bulk(101));

        assert_eq!(queue.pop(), Some(1));
        assert_eq!(queue.pop(), Some(2));
        assert_eq!(queue.pop(), Some(3));
        assert_eq!(queue.pop(), Some(100));
        assert_eq!(queue.pop(), Some(4));
        assert_eq!(queue.pop(), Some(5));
        assert_eq!(queue.pop(), Some(101));
        assert_eq!(queue.pop(), None);
    }

    #[test]
    fn priority_queue_counts_alternating_high_pops_while_bulk_waits() {
        let mut queue: PriorityQueue<u32> = queue_with_limits(8, 8, 2);
        assert!(queue.push_bulk(100));

        assert!(queue.push_high(1));
        assert_eq!(queue.pop(), Some(1));
        assert!(queue.push_high(2));
        assert_eq!(queue.pop(), Some(2));

        assert!(queue.push_high(3));
        assert_eq!(queue.pop(), Some(100));
        assert_eq!(queue.pop(), Some(3));
        assert_eq!(queue.pop(), None);
    }

    #[test]
    fn priority_queue_burst_limit_of_one_alternates() {
        let mut queue: PriorityQueue<u32> = queue_with_limits(8, 8, 1);
        assert!(queue.push_high(1));
        assert!(queue.push_high(2));
        assert!(queue.push_bulk(10));

        assert_eq!(queue.pop(), Some(1));
        assert_eq!(queue.pop(), Some(10));
        assert_eq!(queue.pop(), Some(2));
        assert_eq!(queue.pop(), None);
    }

    #[test]
    fn priority_queue_resets_burst_counter_when_high_lane_empties() {
        let mut queue: PriorityQueue<u32> = queue_with_limits(8, 8, 2);
        assert!(queue.push_high(1));
        assert!(queue.push_high(2));
        assert!(queue.push_high(3));

        assert_eq!(queue.pop(), Some(1));
        assert_eq!(queue.pop(), Some(2));
        assert_eq!(queue.pop(), Some(3));

        assert!(queue.push_bulk(20));
        assert!(queue.push_high(4));
        assert_eq!(queue.pop(), Some(4));
        assert_eq!(queue.pop(), Some(20));
        assert_eq!(queue.pop(), None);
    }

    #[test]
    fn priority_queue_default_burst_cap_is_32() {
        let mut queue: PriorityQueue<u32> = PriorityQueue::default();
        for item in 0..40 {
            assert!(queue.push_high(item));
        }
        assert!(queue.push_bulk(999));

        for item in 0..32 {
            assert_eq!(queue.pop(), Some(item));
        }
        assert_eq!(queue.pop(), Some(999));
        assert_eq!(queue.pop(), Some(32));
    }

    #[test]
    fn priority_queue_rejects_invalid_configuration() {
        assert_eq!(
            PriorityQueue::<u32>::with_capacities(0, 4).err(),
            Some(PriorityQueueConfigError::ZeroCapacity)
        );
        assert_eq!(
            PriorityQueue::<u32>::with_capacities(4, 0).err(),
            Some(PriorityQueueConfigError::ZeroCapacity)
        );
        assert_eq!(
            PriorityQueue::<u32>::with_limits(4, 4, 0).err(),
            Some(PriorityQueueConfigError::ZeroBurstLimit)
        );
        assert!(PriorityQueue::<u32>::with_capacities(4, 4).is_ok());
    }

    #[test]
    fn debug_log_window_is_disabled_by_default() {
        let window = DebugLogWindow::default();
        assert!(!window.is_enabled(base_time()));
        assert_eq!(DebugLogWindow::TTL, Duration::from_secs(DEBUG_LOG_TTL_SECS));
    }

    #[test]
    fn debug_log_window_enables_and_auto_expires() {
        let start = base_time();
        let mut window = DebugLogWindow::new();
        window.enable(start);

        assert!(window.is_enabled(start));
        assert!(window.is_enabled(after(start, DEBUG_LOG_TTL_SECS - 1)));
        assert!(!window.is_enabled(after(start, DEBUG_LOG_TTL_SECS)));
        assert!(!window.is_enabled(after(start, DEBUG_LOG_TTL_SECS + 1)));
    }

    #[test]
    fn debug_log_window_disable_is_immediate() {
        let start = base_time();
        let mut window = DebugLogWindow::new();
        window.enable(start);
        assert!(window.is_enabled(after(start, 10)));
        window.disable();
        assert!(!window.is_enabled(start));
        assert!(!window.is_enabled(after(start, 10)));
        window.disable();
        assert!(!window.is_enabled(after(start, 10)));
    }

    #[test]
    fn debug_log_window_reenable_resets_ttl() {
        let start = base_time();
        let mut window = DebugLogWindow::new();
        window.enable(start);

        let later = after(start, 600);
        window.enable(later);
        assert!(window.is_enabled(after(start, DEBUG_LOG_TTL_SECS + 10)));
        assert!(!window.is_enabled(after(later, DEBUG_LOG_TTL_SECS)));
    }

    #[test]
    fn debug_log_window_can_be_reenabled_after_expiry() {
        let start = base_time();
        let mut window = DebugLogWindow::new();
        window.enable(start);
        assert!(!window.is_enabled(after(start, DEBUG_LOG_TTL_SECS)));

        let resume = after(start, DEBUG_LOG_TTL_SECS + 5);
        window.enable(resume);
        assert!(window.is_enabled(resume));
        assert!(window.is_enabled(after(resume, DEBUG_LOG_TTL_SECS - 1)));
        assert!(!window.is_enabled(after(resume, DEBUG_LOG_TTL_SECS)));
    }
}
