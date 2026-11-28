package com.beam.android.vpn

/**
 * Pure decisions for [BeamVpnService]. A plain JVM test covers them: there are
 * no Android imports, and the caller passes every clock reading.
 */
object VpnServiceDecisions {

    /** A handle from nativeStart is adopted only by the attempt that still owns the generation. */
    fun adoptsHandle(currentGeneration: Long, attemptGeneration: Long): Boolean =
        currentGeneration == attemptGeneration

    /** Backoff before retry `retriesUsed + 1`, or null when the restart budget is spent. */
    fun retryBackoffMs(retriesUsed: Int, backoffMs: LongArray): Long? =
        backoffMs.getOrNull(retriesUsed)

    /** A tunnel that stayed up for [resetAfterMs] earns a fresh engine retry budget. */
    fun resetsRetryBudget(connectedSinceMs: Long, nowMs: Long, resetAfterMs: Long): Boolean =
        connectedSinceMs != 0L && nowMs - connectedSinceMs >= resetAfterMs

    /**
     * A teardown may remove the foreground notification only while it still
     * owns the current connect generation. The caller checks the
     * `stopForeground` flag first and evaluates this under `callbackLock`.
     */
    fun mayStopForeground(currentGeneration: Long, teardownGeneration: Long): Boolean =
        currentGeneration == teardownGeneration

    /**
     * Bounded engine restart budget. The caller keeps it under its existing
     * `stateLock`, so this class holds no synchronization of its own.
     */
    class EngineRetryBudget(
        private val backoffMs: LongArray,
        private val resetAfterMs: Long,
    ) {
        private var used = 0

        /** Delay before the next restart, or null when the budget is spent. */
        fun nextDelayMs(): Long? = retryBackoffMs(used, backoffMs)

        /** Counts one restart and returns its 1-based attempt number. */
        fun recordAttempt(): Int {
            used += 1
            return used
        }

        /** Grants a fresh budget after a tunnel that stayed up long enough. */
        fun resetIfStable(connectedSinceMs: Long, nowMs: Long) {
            if (resetsRetryBudget(connectedSinceMs, nowMs, resetAfterMs)) used = 0
        }

        /** Grants a fresh budget on a user or external connect. */
        fun reset() {
            used = 0
        }
    }
}
