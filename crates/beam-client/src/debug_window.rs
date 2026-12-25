//! Pure bounded debug-log window state machine.
//!
//! The window is hard-capped at 15 minutes (900 seconds). Time is supplied by
//! the caller as whole seconds so tests are deterministic and no syscall is
//! hidden inside the state machine.
//!
//! Clock regressions fail closed: if `now` is earlier than the instant the
//! window was enabled, the window is treated as expired instead of extending
//! itself past the 900 second bound.

/// Maximum debug-log window length in minutes.
pub const MAX_DEBUG_MINUTES: u64 = 15;
/// Maximum debug-log window length in seconds.
pub const MAX_DEBUG_SECS: u64 = MAX_DEBUG_MINUTES * 60;

/// Why [`DebugLogWindow::enable`] rejected a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DebugWindowError {
    /// A zero-minute window is not a valid enable request.
    ZeroMinutes,
    /// The request exceeded [`MAX_DEBUG_MINUTES`].
    TooLong {
        /// Requested window length in minutes.
        requested: u64,
        /// Hard upper bound in minutes.
        max: u64,
    },
    /// `now` cannot represent a non-zero window without overflowing `u64`.
    ClockOverflow,
}

/// A bounded debug-log window.
///
/// Disabled by default. Enabling always starts a fresh window at `now`; a bad
/// request leaves any existing window untouched.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DebugLogWindow {
    active: Option<ActiveWindow>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ActiveWindow {
    started_at: u64,
    expires_at: u64,
}

impl ActiveWindow {
    fn is_active_at(self, now: u64) -> bool {
        now >= self.started_at && now < self.expires_at
    }
}

impl DebugLogWindow {
    /// Creates a disabled debug-log window.
    pub const fn new() -> Self {
        Self { active: None }
    }

    /// Enables the window for `minutes` starting at `now`.
    ///
    /// Rejects zero and anything above [`MAX_DEBUG_MINUTES`]. Returns the
    /// granted window length in seconds (`1..=900`).
    pub fn enable(&mut self, now: u64, minutes: u64) -> Result<u64, DebugWindowError> {
        if minutes == 0 {
            return Err(DebugWindowError::ZeroMinutes);
        }
        if minutes > MAX_DEBUG_MINUTES {
            return Err(DebugWindowError::TooLong {
                requested: minutes,
                max: MAX_DEBUG_MINUTES,
            });
        }
        let duration_secs = minutes.saturating_mul(60).min(MAX_DEBUG_SECS);
        let expires_at = now.saturating_add(duration_secs);
        let granted = expires_at.saturating_sub(now);
        if granted == 0 {
            return Err(DebugWindowError::ClockOverflow);
        }
        self.active = Some(ActiveWindow {
            started_at: now,
            expires_at,
        });
        Ok(granted)
    }

    /// Disables the window immediately.
    pub fn disable(&mut self) {
        self.active = None;
    }

    /// Reports whether the window is active at `now`.
    ///
    /// Fails closed when `now` is before the window's start time.
    pub fn is_active(&self, now: u64) -> bool {
        match self.active {
            Some(window) => window.is_active_at(now),
            None => false,
        }
    }

    /// Seconds left at `now`, bounded to `0..=MAX_DEBUG_SECS`.
    ///
    /// Returns `0` when disabled, expired, or observed with a clock earlier
    /// than the window's start.
    pub fn remaining_secs(&self, now: u64) -> u64 {
        match self.active {
            Some(window) if window.is_active_at(now) => {
                window.expires_at.saturating_sub(now).min(MAX_DEBUG_SECS)
            }
            _ => 0,
        }
    }

    /// Polls the window at `now`.
    ///
    /// Returns `true` exactly once when an enabled window has expired (or the
    /// clock moved backwards past its start), clearing the state so later
    /// polls return `false`. A poll while still active returns `false` and
    /// keeps the window enabled.
    pub fn poll(&mut self, now: u64) -> bool {
        let Some(window) = self.active else {
            return false;
        };
        if window.is_active_at(now) {
            false
        } else {
            self.active = None;
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_window_is_inactive() {
        let mut window = DebugLogWindow::new();
        assert!(!window.is_active(0));
        assert!(!window.is_active(1_000));
        assert_eq!(window.remaining_secs(1_000), 0);
        assert!(!window.poll(1_000));
    }

    #[test]
    fn enable_rejects_zero_and_over_max() {
        let mut window = DebugLogWindow::new();
        assert_eq!(window.enable(100, 0), Err(DebugWindowError::ZeroMinutes));
        assert_eq!(
            window.enable(100, MAX_DEBUG_MINUTES + 1),
            Err(DebugWindowError::TooLong {
                requested: MAX_DEBUG_MINUTES + 1,
                max: MAX_DEBUG_MINUTES,
            })
        );
        assert_eq!(
            window.enable(100, 1_000),
            Err(DebugWindowError::TooLong {
                requested: 1_000,
                max: MAX_DEBUG_MINUTES,
            })
        );
        assert!(!window.is_active(100));
        assert_eq!(window.remaining_secs(100), 0);
    }

    #[test]
    fn failed_enable_preserves_existing_window() {
        let mut window = DebugLogWindow::new();
        assert_eq!(window.enable(1_000, 5), Ok(300));
        assert!(window.enable(1_100, 16).is_err());
        assert!(window.is_active(1_100));
        assert_eq!(window.remaining_secs(1_100), 200);
    }

    #[test]
    fn active_window_counts_down_and_expires() {
        let mut window = DebugLogWindow::new();
        assert_eq!(window.enable(1_000, 5), Ok(300));
        assert!(window.is_active(1_000));
        assert_eq!(window.remaining_secs(1_000), 300);
        assert_eq!(window.remaining_secs(1_299), 1);
        assert!(!window.poll(1_299));
        assert!(window.is_active(1_299));

        assert!(!window.is_active(1_300));
        assert_eq!(window.remaining_secs(1_300), 0);
        assert!(window.poll(1_300));
        assert!(!window.poll(1_300));
        assert!(!window.poll(2_000));
        assert!(!window.is_active(1_000));
    }

    #[test]
    fn maximum_window_is_bounded_to_900_seconds() {
        let mut window = DebugLogWindow::new();
        assert_eq!(window.enable(10, MAX_DEBUG_MINUTES), Ok(MAX_DEBUG_SECS));
        assert_eq!(window.remaining_secs(10), 900);
        assert!(window.is_active(909));
        assert_eq!(window.remaining_secs(909), 1);
        assert!(!window.is_active(910));
        assert!(window.poll(910));
    }

    #[test]
    fn disable_clears_active_window() {
        let mut window = DebugLogWindow::new();
        assert_eq!(window.enable(500, 10), Ok(600));
        window.disable();
        assert!(!window.is_active(500));
        assert_eq!(window.remaining_secs(500), 0);
        assert!(!window.poll(500));
    }

    #[test]
    fn clock_backwards_fails_closed() {
        let mut window = DebugLogWindow::new();
        assert_eq!(window.enable(1_000, 5), Ok(300));
        assert!(!window.is_active(999));
        assert_eq!(window.remaining_secs(999), 0);
        assert!(window.poll(999));
        assert!(!window.is_active(1_000));
        assert!(!window.poll(1_000));
    }

    #[test]
    fn forward_clock_jump_expires_once() {
        let mut window = DebugLogWindow::new();
        assert_eq!(window.enable(100, 1), Ok(60));
        assert!(window.poll(1_000_000));
        assert!(!window.poll(1_000_001));
        assert!(!window.is_active(1_000_000));
    }

    #[test]
    fn reenable_restarts_window() {
        let mut window = DebugLogWindow::new();
        assert_eq!(window.enable(100, 1), Ok(60));
        assert_eq!(window.enable(150, 2), Ok(120));
        assert!(window.is_active(150));
        assert_eq!(window.remaining_secs(150), 120);
        assert!(window.is_active(269));
        assert_eq!(window.remaining_secs(269), 1);
        assert!(!window.is_active(270));
        assert!(window.poll(270));
    }

    #[test]
    fn near_u64_max_saturates_without_panicking() {
        let start = u64::MAX - 100;
        let mut window = DebugLogWindow::new();
        assert_eq!(window.enable(start, 15), Ok(100));
        assert!(window.is_active(start));
        assert_eq!(window.remaining_secs(start), 100);
        assert!(window.is_active(u64::MAX - 1));
        assert_eq!(window.remaining_secs(u64::MAX - 1), 1);
        assert!(!window.is_active(u64::MAX));
        assert!(window.poll(u64::MAX));
        assert_eq!(
            window.enable(u64::MAX, 15),
            Err(DebugWindowError::ClockOverflow)
        );
        assert!(!window.is_active(u64::MAX));
    }
}
