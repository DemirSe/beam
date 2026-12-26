//! Small, pure, deterministic BBR-inspired congestion pacer.
//!
//! The module performs no I/O and keeps all values bounded so callers can feed
//! untrusted sizes and RTT samples without panics or overflow.

#![allow(dead_code)]

/// Smallest MSS accepted by [`Pacer::new`].
const MIN_MSS_BYTES: usize = 64;
/// Largest MSS accepted by [`Pacer::new`].
const MAX_MSS_BYTES: usize = 65_535;
/// Upper bound for the congestion window and slow-start threshold.
const MAX_CWND_BYTES: usize = 16 * 1024 * 1024;
/// Lower bound for measured round-trip time (0.1 ms).
const MIN_RTT_US: u64 = 100;
/// Upper bound for measured round-trip time (60 s).
const MAX_RTT_US: u64 = 60_000_000;
/// RTT assumed before the first ACK when computing pacing rate (100 ms).
const DEFAULT_RTT_US: u64 = 100_000;
/// Minimum pacing rate floor (8 kbps = 1 KiB/s).
const MIN_PACING_RATE_BPS: u64 = 8_000;
/// Maximum pacing rate ceiling (10 Gbps).
const MAX_PACING_RATE_BPS: u64 = 10 * 1024 * 1024 * 1024;

/// Pure BBR-inspired pacer state for a single TCP flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pacer {
    /// Effective maximum segment size in bytes, clamped to `[MIN_MSS, MAX_MSS]`.
    pub mss_bytes: usize,
    /// Congestion window in bytes, bounded by `[2 * mss_bytes, MAX_CWND_BYTES]`.
    pub cwnd_bytes: usize,
    /// Slow-start threshold in bytes, bounded by `[2 * mss_bytes, MAX_CWND_BYTES]`.
    pub ssthresh_bytes: usize,
    /// Minimum observed RTT in microseconds; `0` means "not sampled yet".
    pub min_rtt_us: u64,
    /// Pacing rate in bits per second, bounded by
    /// `[MIN_PACING_RATE_BPS, MAX_PACING_RATE_BPS]`.
    pub pacing_rate_bps: u64,
}

impl Pacer {
    /// Create a new pacer for the given MSS (clamped to a safe range).
    ///
    /// Starts with an RFC 6928 style 10-segment initial window, slow start
    /// enabled, and a conservative pacing rate based on the default RTT.
    pub fn new(mss: usize) -> Self {
        let mss_bytes = mss.clamp(MIN_MSS_BYTES, MAX_MSS_BYTES);
        let cwnd_bytes = mss_bytes.saturating_mul(10).min(MAX_CWND_BYTES);
        let mut pacer = Self {
            mss_bytes,
            cwnd_bytes,
            ssthresh_bytes: MAX_CWND_BYTES,
            min_rtt_us: 0,
            pacing_rate_bps: MIN_PACING_RATE_BPS,
        };
        pacer.refresh_pacing_rate(2, 1);
        pacer
    }

    /// Minimum congestion window floor: two segments.
    fn cwnd_floor(&self) -> usize {
        self.mss_bytes.saturating_mul(2).min(MAX_CWND_BYTES)
    }

    /// Recompute `pacing_rate_bps` from `cwnd_bytes` and the minimum RTT.
    ///
    /// Uses integer arithmetic only: rate = cwnd * 8 * gain / rtt.
    fn refresh_pacing_rate(&mut self, gain_num: u64, gain_den: u64) {
        let rtt_us = if self.min_rtt_us == 0 {
            DEFAULT_RTT_US
        } else {
            self.min_rtt_us.clamp(MIN_RTT_US, MAX_RTT_US)
        };
        let denom = u128::from(rtt_us) * u128::from(gain_den.max(1));
        let numer = (self.cwnd_bytes as u128)
            .saturating_mul(8)
            .saturating_mul(1_000_000)
            .saturating_mul(u128::from(gain_num));
        let rate = numer / denom.max(1);
        let clamped = rate.clamp(
            u128::from(MIN_PACING_RATE_BPS),
            u128::from(MAX_PACING_RATE_BPS),
        );
        self.pacing_rate_bps = clamped as u64;
    }

    /// Process an ACK of `acked_bytes` bytes with an observed `rtt_us`.
    ///
    /// In slow start the window grows by up to one MSS per ACK; in congestion
    /// avoidance it grows additively (`mss * acked_bytes / cwnd`). A zero-byte
    /// ACK is ignored. All arithmetic saturates and results stay bounded.
    pub fn on_ack(&mut self, acked_bytes: usize, rtt_us: u64) {
        if acked_bytes == 0 {
            return;
        }

        let rtt = rtt_us.clamp(MIN_RTT_US, MAX_RTT_US);
        if self.min_rtt_us == 0 || rtt < self.min_rtt_us {
            self.min_rtt_us = rtt;
        }

        let slow_start = self.cwnd_bytes < self.ssthresh_bytes;
        let floor = self.cwnd_floor();
        if slow_start {
            let increase = acked_bytes.min(self.mss_bytes);
            self.cwnd_bytes = self
                .cwnd_bytes
                .saturating_add(increase)
                .clamp(floor, MAX_CWND_BYTES);
            self.refresh_pacing_rate(2, 1);
        } else {
            let mss = self.mss_bytes as u128;
            let acked = acked_bytes as u128;
            let cwnd = (self.cwnd_bytes.max(1)) as u128;
            let increase = (mss.saturating_mul(acked) / cwnd).max(1);
            let increase = if increase > usize::MAX as u128 {
                usize::MAX
            } else {
                increase as usize
            };
            self.cwnd_bytes = self
                .cwnd_bytes
                .saturating_add(increase)
                .clamp(floor, MAX_CWND_BYTES);
            self.refresh_pacing_rate(5, 4);
        }
    }

    /// Signal packet loss: halve the window, enter congestion avoidance, and
    /// recompute the pacing rate. The window and threshold never drop below
    /// two MSS or exceed `MAX_CWND_BYTES`.
    pub fn on_loss(&mut self) {
        let floor = self.cwnd_floor();
        let halved = (self.cwnd_bytes / 2).clamp(floor, MAX_CWND_BYTES);
        self.ssthresh_bytes = halved;
        self.cwnd_bytes = halved;
        self.refresh_pacing_rate(5, 4);
    }

    /// Bytes the sender may put in flight given `bytes_in_flight`.
    ///
    /// Returns `0` when the window is full or `bytes_in_flight` is larger than
    /// the window; the result is always bounded by `cwnd_bytes`.
    pub fn send_allowance(&self, bytes_in_flight: usize) -> usize {
        self.cwnd_bytes.saturating_sub(bytes_in_flight)
    }

    /// Pacing delay in microseconds for sending `bytes`.
    ///
    /// Returns `0` for zero bytes, at least `1` for non-zero bytes, and
    /// saturates at `u64::MAX` for enormous inputs.
    pub fn pacing_delay_us(&self, bytes: usize) -> u64 {
        if bytes == 0 {
            return 0;
        }
        let rate = self.pacing_rate_bps.max(MIN_PACING_RATE_BPS) as u128;
        let numer = (bytes as u128).saturating_mul(8).saturating_mul(1_000_000);
        let delay = (numer / rate).max(1);
        if delay > u64::MAX as u128 {
            u64::MAX
        } else {
            delay as u64
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slow_start_grows_window_and_tracks_min_rtt() {
        let mut p = Pacer::new(1500);
        assert_eq!(p.mss_bytes, 1500);
        assert_eq!(p.cwnd_bytes, 15_000);
        assert_eq!(p.ssthresh_bytes, MAX_CWND_BYTES);
        assert_eq!(p.min_rtt_us, 0);

        let initial_rate = p.pacing_rate_bps;
        p.on_ack(1500, 20_000);
        assert_eq!(p.min_rtt_us, 20_000);
        assert_eq!(p.cwnd_bytes, 16_500);
        assert!(p.pacing_rate_bps > initial_rate);

        // Slow start grows by at most one MSS per ACK even for a large ACK.
        p.on_ack(6000, 10_000);
        assert_eq!(p.cwnd_bytes, 18_000);
        assert_eq!(p.min_rtt_us, 10_000);

        // A higher RTT sample does not raise the minimum RTT.
        p.on_ack(1500, 30_000);
        assert_eq!(p.min_rtt_us, 10_000);
        assert_eq!(p.cwnd_bytes, 19_500);
    }

    #[test]
    fn congestion_avoidance_adds_one_mss_per_rtt() {
        let mut p = Pacer::new(1000);
        // Put the pacer at the threshold so ACKs use congestion avoidance.
        p.ssthresh_bytes = p.cwnd_bytes;
        assert_eq!(p.cwnd_bytes, 10_000);

        p.on_ack(1000, 20_000);
        // 1000 * 1000 / 10000 = 100 bytes.
        assert_eq!(p.cwnd_bytes, 10_100);
        assert_eq!(p.min_rtt_us, 20_000);

        p.on_ack(1000, 20_000);
        // 1000 * 1000 / 10100 = 99 bytes.
        assert_eq!(p.cwnd_bytes, 10_199);

        // The same number of ACKed bytes grows much less than slow start.
        let mut slow = Pacer::new(1000);
        slow.on_ack(1000, 20_000);
        assert_eq!(slow.cwnd_bytes, 11_000);
        assert!(slow.cwnd_bytes > p.cwnd_bytes);
    }

    #[test]
    fn loss_backoff_halves_window_and_reduces_rate() {
        let mut p = Pacer::new(1000);
        p.on_ack(1000, 10_000);
        assert_eq!(p.cwnd_bytes, 11_000);
        let rate_before_loss = p.pacing_rate_bps;

        p.on_loss();
        assert_eq!(p.ssthresh_bytes, 5_500);
        assert_eq!(p.cwnd_bytes, 5_500);
        assert!(p.pacing_rate_bps < rate_before_loss);

        // Next ACK at ssthresh uses congestion avoidance and grows slowly.
        p.on_ack(1000, 10_000);
        assert_eq!(p.cwnd_bytes, 5_681);

        // Repeated loss clamps at the two-MSS floor.
        p.on_loss();
        assert_eq!(p.cwnd_bytes, 2_840);
        p.on_loss();
        assert_eq!(p.cwnd_bytes, 2_000);
        assert_eq!(p.ssthresh_bytes, 2_000);
        p.on_loss();
        assert_eq!(p.cwnd_bytes, 2_000);
        assert_eq!(p.ssthresh_bytes, 2_000);
    }

    #[test]
    fn floors_are_clamped() {
        // Tiny MSS clamps to MIN_MSS, and loss cannot drop below 2 * MSS.
        let mut p = Pacer::new(0);
        assert_eq!(p.mss_bytes, MIN_MSS_BYTES);
        assert_eq!(p.cwnd_bytes, MIN_MSS_BYTES * 10);
        for _ in 0..32 {
            p.on_loss();
        }
        assert_eq!(p.cwnd_bytes, MIN_MSS_BYTES * 2);
        assert_eq!(p.ssthresh_bytes, MIN_MSS_BYTES * 2);

        // RTT samples clamp to the minimum floor, including zero.
        let mut rtt = Pacer::new(1000);
        rtt.on_ack(100, 0);
        assert_eq!(rtt.min_rtt_us, MIN_RTT_US);

        // Very high RTT plus a small floor window clamps pacing at the floor.
        let mut floor_rate = Pacer::new(1000);
        floor_rate.on_ack(1000, u64::MAX);
        assert_eq!(floor_rate.min_rtt_us, MAX_RTT_US);
        for _ in 0..8 {
            floor_rate.on_loss();
        }
        assert_eq!(floor_rate.cwnd_bytes, 2_000);
        assert_eq!(floor_rate.pacing_rate_bps, MIN_PACING_RATE_BPS);

        // Large MSS clamps to MAX_MSS and the window ceiling stays bounded.
        let big = Pacer::new(usize::MAX);
        assert_eq!(big.mss_bytes, MAX_MSS_BYTES);
        assert!(big.cwnd_bytes <= MAX_CWND_BYTES);
    }

    #[test]
    fn zero_and_huge_inputs_are_safe() {
        let mut p = Pacer::new(usize::MAX);
        assert_eq!(p.mss_bytes, MAX_MSS_BYTES);

        // Zero ACK is a no-op; zero RTT does not panic.
        let before = p.clone();
        p.on_ack(0, 0);
        assert_eq!(p, before);

        // Huge ACK and RTT values saturate without overflow.
        for _ in 0..10_000 {
            p.on_ack(usize::MAX, u64::MAX);
        }
        assert_eq!(p.cwnd_bytes, MAX_CWND_BYTES);
        assert_eq!(p.ssthresh_bytes, MAX_CWND_BYTES);
        assert_eq!(p.min_rtt_us, MAX_RTT_US);
        assert!(p.pacing_rate_bps >= MIN_PACING_RATE_BPS);
        assert!(p.pacing_rate_bps <= MAX_PACING_RATE_BPS);

        // In-flight accounting is bounded and never underflows.
        assert_eq!(p.send_allowance(0), MAX_CWND_BYTES);
        assert_eq!(p.send_allowance(usize::MAX), 0);
        assert_eq!(p.send_allowance(MAX_CWND_BYTES), 0);

        // A huge ACK in congestion avoidance also saturates safely.
        p.on_ack(usize::MAX, 1_000);
        assert_eq!(p.cwnd_bytes, MAX_CWND_BYTES);

        // Delay is zero for zero bytes, positive for non-zero bytes, monotonic.
        assert_eq!(p.pacing_delay_us(0), 0);
        let tiny = p.pacing_delay_us(1);
        assert!(tiny >= 1);
        let mid = p.pacing_delay_us(1500);
        let huge = p.pacing_delay_us(usize::MAX);
        assert!(tiny <= mid);
        assert!(mid <= huge);

        // At the pacing floor, enormous delay saturates at u64::MAX.
        let mut slow = Pacer::new(1000);
        slow.on_ack(1000, MAX_RTT_US);
        for _ in 0..8 {
            slow.on_loss();
        }
        assert_eq!(slow.pacing_rate_bps, MIN_PACING_RATE_BPS);
        assert_eq!(slow.pacing_delay_us(usize::MAX), u64::MAX);
    }
}
