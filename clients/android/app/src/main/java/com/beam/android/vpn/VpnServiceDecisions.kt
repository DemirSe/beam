package com.beam.android.vpn

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import kotlinx.coroutines.delay

/**
 * Pure decisions for [BeamVpnService]. A plain JVM test covers them: there are
 * no Android imports, and the caller passes every clock reading. The only
 * exception is [retryRegistration], whose bounded delay runs on the caller's
 * coroutine.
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
     * A network-switch or Doze reset applies only while both the service and
     * the live engine still belong to [expectedGeneration].
     */
    fun mayNotifyNetworkChange(
        currentGeneration: Long,
        activeEngineGeneration: Long?,
        expectedGeneration: Long,
    ): Boolean = currentGeneration == expectedGeneration &&
        activeEngineGeneration == expectedGeneration

    /**
     * Pure-JVM snapshot of the underlying network's routing/address properties.
     * Comparing all fields ensures same-handle DNS, gateway/route, interface,
     * or MTU changes still trigger a native reset while benign validation flaps
     * keep healthy flows alive.
     */
    data class NetworkFingerprint(
        val interfaceName: String?,
        val linkAddresses: List<InetAddress>,
        val dnsServers: List<InetAddress>,
        val routeSpecs: List<String>,
        val mtu: Int,
    )

    /**
     * True when a debounced network callback must reset engine flows: the first
     * observation, a different underlying network, a lost set of link
     * addresses, or a changed interface/DNS/route/MTU configuration.
     *
     * A `null` [fingerprint] indicates a transient `getLinkProperties()` lookup
     * failure rather than lost addresses; it returns `false` so a failed binder
     * lookup does not RST healthy flows (and the caller keeps the prior baseline).
     */
    fun networkResetNeeded(
        lastHandle: Long?,
        lastFingerprint: NetworkFingerprint?,
        handle: Long,
        fingerprint: NetworkFingerprint?,
        isDegraded: Boolean = false,
    ): Boolean {
        // A degraded tunnel may sit on a silently broken path on the same AP:
        // force the reset so it heals promptly instead of waiting for a move.
        if (isDegraded) return true
        if (lastHandle == null || lastHandle != handle) return true
        if (fingerprint == null) return false
        if (lastFingerprint == null) return true
        if (linkChangeNeedsReset(lastFingerprint.linkAddresses, fingerprint.linkAddresses)) return true
        return lastFingerprint.interfaceName != fingerprint.interfaceName ||
            lastFingerprint.dnsServers != fingerprint.dnsServers ||
            lastFingerprint.routeSpecs != fingerprint.routeSpecs ||
            lastFingerprint.mtu != fingerprint.mtu
    }

    /**
     * True when leaving Doze idle mode must reset engine flows: the tunnel is
     * already degraded, or the device slept long enough that flows are stale
     * AND the active network cannot be proven unchanged (no trusted baseline,
     * an unavailable lookup, or a changed handle/fingerprint). A long sleep on
     * the provably identical network with a healthy tunnel skips the reset so
     * a Doze exit does not RST every healthy flow.
     */
    fun dozeExitResetNeeded(
        isDegraded: Boolean,
        sleepMs: Long,
        minSleepMs: Long,
        lastHandle: Long?,
        lastFingerprint: NetworkFingerprint?,
        handle: Long?,
        fingerprint: NetworkFingerprint?,
    ): Boolean {
        if (isDegraded) return true
        if (sleepMs < minSleepMs) return false
        if (handle == null || fingerprint == null) return true
        return networkResetNeeded(lastHandle, lastFingerprint, handle, fingerprint)
    }

    /**
     * A detached engine/TUN may be queued for release only while the cleanup
     * queue has room. A saturated queue keeps the live tunnel instead of
     * pinning more engines and TUN descriptors.
     */
    fun canQueueRelease(pendingReleases: Int, maxPendingReleases: Int): Boolean =
        pendingReleases < maxPendingReleases

    /**
     * Runs [register] until one attempt reports success, with one bounded delay
     * from [backoffMs] between attempts, and returns whether one succeeded. The
     * caller runs this on the connect coroutine, so a cancelled connect aborts
     * the retry with it.
     */
    suspend fun retryRegistration(backoffMs: LongArray, register: () -> Boolean): Boolean {
        for (backoff in backoffMs) {
            if (register()) return true
            delay(backoff)
        }
        return register()
    }

    /**
     * True when the same default network lost an address that flows may still
     * use, so the caller must reset them: an IPv4 address that disappeared, or
     * the last IPv6 address of a `/64`. Additions, DNS or MTU changes and
     * link-local churn never reset, and a `/64` that keeps one address counts as
     * temporary-address rotation. [old] is null before the first observation.
     *
     * A narrower IPv6 prefix that shares the first 8 bytes is treated as
     * rotation: an accepted under-reset.
     */
    fun linkChangeNeedsReset(old: List<InetAddress>?, new: List<InetAddress>): Boolean {
        if (old == null) return false
        val before = old.filterNot(::isLinkLocal)
        val after = new.filterNot(::isLinkLocal)
        if (!after.containsAll(before.filterIsInstance<Inet4Address>())) return true
        val afterPrefixes = after.filterIsInstance<Inet6Address>().map(::prefix64)
        return before.filterIsInstance<Inet6Address>().any { prefix64(it) !in afterPrefixes }
    }

    private fun isLinkLocal(address: InetAddress): Boolean = address.isLinkLocalAddress

    private fun prefix64(address: Inet6Address): List<Byte> = address.address.take(8)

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
