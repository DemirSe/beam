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

    /**
     * Same-network validation loss shorter than this is a transient flap: the
     * service keeps healthy flows while re-seating the underlying network.
     * Longer or unknown-duration interruptions still reset flows.
     */
    const val VALIDATION_FLAP_RESET_AFTER_MS: Long = 5_000L

    /** A handle from nativeStart is adopted only by the attempt that still owns the generation. */
    fun adoptsHandle(currentGeneration: Long, attemptGeneration: Long): Boolean =
        currentGeneration == attemptGeneration

    /** True when AIDL callbacks need a push for a state or detail change. */
    fun shouldPublishCallbacks(
        state: Int,
        detail: String,
        lastPublishedState: Int,
        lastPublishedDetail: String,
    ): Boolean = state != lastPublishedState || detail != lastPublishedDetail

    /**
     * True when the notification must be reconciled to [state] even if the
     * callback state/detail cache appears unchanged (a stale startForeground
     * can leave the posted notification out of sync).
     */
    fun shouldReconcileNotification(state: Int, lastNotifiedState: Int): Boolean =
        state != lastNotifiedState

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
     * True when a path-reset wave already delivered for this handover (the
     * `onNetworkLost` notify) makes the following switch or doze-exit wave
     * redundant, so one handover emits at most one reset wave. A degraded
     * tunnel or a still-pending (undelivered) reset always redelivers
     * conservatively instead of suppressing.
     */
    fun handoverResetAlreadyDelivered(
        lostResetDelivered: Boolean,
        pendingReset: Boolean,
        isDegraded: Boolean,
    ): Boolean = lostResetDelivered && !pendingReset && !isDegraded

    /**
     * True when a successful candidate-only apply must make one explicit
     * path-notify redelivery attempt for a still-latched [pendingReset]:
     * the candidate update itself resets no flow and must not discharge
     * the latch by implication, yet a stable network may emit no further
     * switch/doze callback to redeliver it, so waiting would strand the
     * reset indefinitely. Only a delivered candidate apply on a still-
     * current switch qualifies; a superseded attempt leaves redelivery
     * to the superseding switch.
     */
    fun shouldRedeliverPendingPathReset(
        candidateApplied: Boolean,
        pendingReset: Boolean,
        stillCurrent: Boolean,
    ): Boolean = candidateApplied && pendingReset && stillCurrent

    /**
     * Pure-JVM snapshot of the underlying network's routing/address properties.
     * Interface and link-address changes drive flow resets; DNS, route, and MTU
     * are captured for observation but same-handle churn in them keeps healthy
     * flows alive (common during 5G <-> 4G handovers).
     */
    data class NetworkFingerprint(
        val interfaceName: String?,
        val linkAddresses: List<InetAddress>,
        val dnsServers: List<InetAddress>,
        val routeSpecs: List<String>,
        val mtu: Int,
    )

    /**
     * True when a same-handle validation loss/regain must reset engine flows:
     * [pathInterrupted] is set and either the measured [validationLossMs]
     * (clamped to at least 0) reached [graceMs] or the duration is unknown
     * (`null`, conservative reset). An uninterrupted path never resets here,
     * and a loss shorter than [graceMs] is a brief validation flap that keeps
     * flows.
     */
    fun validationFlapNeedsReset(
        pathInterrupted: Boolean,
        validationLossMs: Long?,
        graceMs: Long,
    ): Boolean {
        if (!pathInterrupted) return false
        val lossMs = validationLossMs?.coerceAtLeast(0L) ?: return true
        return lossMs >= graceMs
    }

    /**
     * Pure state for same-handle validation-loss tracking. [lostAtMs] is the
     * elapsed-realtime stamp when validation was lost and stays null when the
     * loss had no measured start, which reports as an unknown duration
     * (conservative reset) at regain. The caller supplies every clock reading
     * so this stays JVM-testable.
     */
    data class ValidationLossState(
        val lastValidated: Boolean = false,
        val lost: Boolean = false,
        val lostAtMs: Long? = null,
    ) {
        /**
         * Applies one capability observation on the same handle. Returns null
         * when validation stayed true (no switch callback), otherwise the next
         * state and whether to emit a switch callback; a validated transition
         * reports whether validation was interrupted and its measured duration.
         */
        fun observe(validated: Boolean, nowMs: Long): Observation? {
            if (!validated) {
                if (lastValidated) {
                    return Observation(
                        copy(lastValidated = false, lost = true, lostAtMs = nowMs),
                        emitSwitch = false,
                    )
                }
                // Repeated unvalidated callbacks must not overwrite the start
                // stamp of an ongoing loss.
                return Observation(copy(lastValidated = false), emitSwitch = false)
            }
            if (lastValidated) return null
            val interrupted = lost
            val lossMs = if (interrupted && lostAtMs != null) {
                (nowMs - lostAtMs).coerceAtLeast(0L)
            } else {
                null
            }
            return Observation(
                copy(lastValidated = true, lost = false, lostAtMs = null),
                emitSwitch = true,
                pathInterrupted = interrupted,
                validationLossMs = lossMs,
            )
        }

        /** Result of one capability observation: the next state and switch metadata. */
        data class Observation(
            val next: ValidationLossState,
            val emitSwitch: Boolean,
            val pathInterrupted: Boolean = false,
            val validationLossMs: Long? = null,
        )
    }

    /**
     * Pure coalescing state for callbacks queued in the 300 ms network-switch
     * debounce. Any flap sticks, an unknown validation-loss duration is sticky
     * and overrides later measured brief losses, measured durations keep the
     * maximum, and the newest non-null fingerprint wins.
     */
    data class PendingNetworkSwitch(
        val pathInterrupted: Boolean = false,
        val validationLossUnknown: Boolean = false,
        val validationLossMs: Long? = null,
        val fingerprint: NetworkFingerprint? = null,
    ) {
        /** Merges one callback's metadata into this queued switch. */
        fun merge(
            pathInterrupted: Boolean,
            validationLossMs: Long?,
            fingerprint: NetworkFingerprint?,
        ): PendingNetworkSwitch {
            val interrupted = this.pathInterrupted || pathInterrupted
            val unknown = validationLossUnknown || (pathInterrupted && validationLossMs == null)
            val measured = when {
                unknown -> null
                pathInterrupted -> {
                    val prior = this.validationLossMs
                    when {
                        prior == null -> validationLossMs
                        validationLossMs == null -> prior
                        else -> maxOf(prior, validationLossMs)
                    }
                }
                else -> this.validationLossMs
            }
            return PendingNetworkSwitch(
                pathInterrupted = interrupted,
                validationLossUnknown = unknown,
                validationLossMs = measured,
                fingerprint = fingerprint ?: this.fingerprint,
            )
        }

        /** Duration handed to the service: null when unknown or not interrupted. */
        fun reportedValidationLossMs(): Long? =
            if (!pathInterrupted || validationLossUnknown) null else validationLossMs
    }

    /**
     * True when a debounced network callback must reset engine flows: the first
     * observation, a different underlying network, a changed interface, a lost
     * or replaced link address, degradation, or a pending redelivery. Same-handle
     * DNS, route, and MTU-only changes keep flows: 5G <-> 4G churn commonly
     * rewrites them without invalidating existing TCP/XUDP sockets.
     *
     * [pathInterrupted] means a *prolonged* validation interruption, already
     * filtered through [validationFlapNeedsReset] so a brief same-network flap
     * does not reset flows; an unknown duration on an interrupted path still
     * arrives as true and resets conservatively.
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
        lastFingerprintUnknown: Boolean = false,
        pathInterrupted: Boolean = false,
        pendingReset: Boolean = false,
    ): Boolean {
        // A degraded tunnel may sit on a silently broken path on the same AP:
        // force the reset so it heals promptly instead of waiting for a move.
        // A prolonged validation interruption ([pathInterrupted], already
        // filtered through [validationFlapNeedsReset] so brief flaps do not
        // qualify) means the path went away and came back on the same
        // handle/fingerprint, and a [pendingReset] is a reset an earlier
        // callback failed or was superseded before delivering; both force a
        // (re)delivery even when handle and fingerprint match.
        if (isDegraded || pathInterrupted || pendingReset) return true
        if (lastHandle == null || lastHandle != handle) return true
        if (fingerprint == null) return false
        // No baseline fingerprint: only reset when no reset was already applied
        // for this handle with an unknown fingerprint. When the earlier reset
        // ran against a transiently null lookup, the first valid fingerprint
        // just records the baseline instead of RSTing flows a second time.
        if (lastFingerprint == null) return !lastFingerprintUnknown
        if (linkChangeNeedsReset(lastFingerprint.linkAddresses, fingerprint.linkAddresses)) return true
        return lastFingerprint.interfaceName != fingerprint.interfaceName
    }

    /**
     * True when a [NetworkMonitor] callback for [callbackHandle] targets the
     * already-tracked physical network [lastHandle] and its validation state is
     * unchanged: [callbackValidated] equals [trackedValidated], or is null when
     * the callback carries no capability observation (onLinkPropertiesChanged).
     * Such a callback can be handled without activeNetworkSnapshot() binder
     * IPCs. Any handle mismatch or validation transition still takes the
     * snapshot path so physical switches, loss, VPN rejection, and validation
     * transitions stay reliable.
     */
    fun isTrackedNetworkCallback(
        callbackHandle: Long,
        lastHandle: Long?,
        callbackValidated: Boolean?,
        trackedValidated: Boolean,
    ): Boolean = lastHandle != null &&
        callbackHandle == lastHandle &&
        (callbackValidated == null || callbackValidated == trackedValidated)

    /**
     * The physical network handle selected from an active-network lookup, or
     * null when it must be rejected: no active network, or a VPN active
     * network (a failed self-exclusion or an OEM surfacing the tunnel's own
     * network). Beam self-excludes its UID from its VPN, so a non-VPN active
     * network is the live physical network.
     */
    fun physicalNetworkHandle(activeHandle: Long?, activeIsVpn: Boolean): Long? =
        if (activeIsVpn) null else activeHandle

    /**
     * Outcome of one ConnectivityManager network callback after inspecting the
     * live active network for the self-excluded Beam UID.
     */
    enum class PhysicalNetworkEvent {
        /** No usable active physical network for this callback; take no action. */
        IGNORE,

        /** The callback belongs to the already-tracked live physical network. */
        SAME_NETWORK,

        /** A different live physical network is active; debounce a switch to it. */
        SWITCH_TO_ACTIVE,

        /** The lost callback leaves no usable active physical network; debounce loss. */
        DEBOUNCE_LOSS,
    }

    /**
     * Decides what a physical-network callback should do from the live
     * active-network lookup. [callbackHandle] is the network the framework
     * callback carried, [activeHandle]/[activeIsVpn] are the current
     * activeNetwork lookup (rejected when null/VPN by
     * [physicalNetworkHandle]), and [lastHandle] is the tracked baseline.
     *
     * A non-lost callback applies only when it targets the live active
     * physical network; secondary networks are ignored so their lifecycle
     * does not drive resets. A lost callback for the tracked active network,
     * or with no usable active physical network left, schedules loss; if the
     * active network already moved to another live physical network (a fast
     * handoff), it switches to that network instead. Returning to a physical
     * network after a loss always reports [PhysicalNetworkEvent.SWITCH_TO_ACTIVE].
     */
    fun physicalNetworkEvent(
        callbackLost: Boolean,
        callbackHandle: Long,
        activeHandle: Long?,
        activeIsVpn: Boolean,
        lastHandle: Long?,
    ): PhysicalNetworkEvent {
        val active = physicalNetworkHandle(activeHandle, activeIsVpn)
        if (!callbackLost) {
            if (active == null || callbackHandle != active) return PhysicalNetworkEvent.IGNORE
            return if (lastHandle == active) {
                PhysicalNetworkEvent.SAME_NETWORK
            } else {
                PhysicalNetworkEvent.SWITCH_TO_ACTIVE
            }
        }
        if (active != null) {
            if (lastHandle != active) return PhysicalNetworkEvent.SWITCH_TO_ACTIVE
            // The active lookup still names the tracked network while it is
            // reported lost (a stale lookup race): honor the loss callback.
            return if (callbackHandle == active) {
                PhysicalNetworkEvent.DEBOUNCE_LOSS
            } else {
                PhysicalNetworkEvent.IGNORE
            }
        }
        return if (lastHandle == null) {
            PhysicalNetworkEvent.IGNORE
        } else {
            PhysicalNetworkEvent.DEBOUNCE_LOSS
        }
    }

    /**
     * Applies the underlying networks through [applySetUnderlyingNetworks]
     * and returns its boolean result unchanged. Always passes null: Beam
     * never calls Network.bindSocket(), so pinning a Network[] freezes the
     * engine on a stale transport across 5G/Wi-Fi handoffs; null lets AOSP
     * resolve the live system default network on every capability update.
     */
    fun <N> applyUnderlyingNetworks(applySetUnderlyingNetworks: (Array<N>?) -> Boolean): Boolean =
        applySetUnderlyingNetworks(null)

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
        lastFingerprintUnknown: Boolean = false,
        isVpnNetwork: Boolean = false,
        pendingReset: Boolean = false,
    ): Boolean {
        // A pending (failed/superseded) reset must be redelivered on Doze exit
        // even after a short sleep, like the degraded fast path below.
        if (isDegraded || pendingReset) return true
        if (sleepMs < minSleepMs) return false
        // A VPN active network is unverifiable as an underlying network:
        // reset conservatively, and the caller must not store its
        // handle/fingerprint as the reset baseline.
        if (isVpnNetwork || handle == null || fingerprint == null) return true
        return networkResetNeeded(
            lastHandle,
            lastFingerprint,
            handle,
            fingerprint,
            lastFingerprintUnknown = lastFingerprintUnknown,
        )
    }

    /** Reset baseline after one observation; see [advanceResetBaseline]. */
    data class ResetBaseline(
        val handle: Long?,
        val fingerprint: NetworkFingerprint?,
        val fingerprintUnknown: Boolean,
    )

    /**
     * Computes the next reset baseline after observing [handle]/[fingerprint].
     * A valid fingerprint always becomes the baseline and clears the unknown
     * flag. A transiently null fingerprint on the same handle retains the prior
     * baseline untouched. On a handle change with a null fingerprint, the old
     * fingerprint is cleared and [ResetBaseline.fingerprintUnknown] records
     * whether a reset was already applied for the new handle, so the first
     * valid fingerprint on that handle does not trigger a second reset.
     */
    fun advanceResetBaseline(
        lastHandle: Long?,
        lastFingerprint: NetworkFingerprint?,
        lastFingerprintUnknown: Boolean,
        handle: Long,
        fingerprint: NetworkFingerprint?,
        resetApplied: Boolean,
    ): ResetBaseline {
        if (fingerprint != null) return ResetBaseline(handle, fingerprint, false)
        return if (lastHandle != handle) {
            ResetBaseline(handle, null, resetApplied)
        } else {
            ResetBaseline(lastHandle, lastFingerprint, lastFingerprintUnknown)
        }
    }

    /**
     * The reset baseline to seed from the initial network observation at
     * connect time, or null when seeding must be skipped: a missing
     * fingerprint (transient lookup failure) or one without any link address
     * proves nothing about the path, so the first real callback stays the
     * first observation and resets conservatively. The caller keeps the
     * `TRANSPORT_VPN` guard (the tunnel's own network is never seeded) and
     * deliberately does not seed the resolved-handle marker from this: the
     * pre-connect server resolve is not bound to this [Network], so the next
     * switch callback still resolves once against it.
     */
    fun initialResetBaseline(handle: Long, fingerprint: NetworkFingerprint?): ResetBaseline? =
        if (fingerprint == null || fingerprint.linkAddresses.isEmpty()) {
            null
        } else {
            ResetBaseline(handle, fingerprint, fingerprintUnknown = false)
        }

    /**
     * True when the server IP must be (re)resolved for [handle]. Tracked
     * separately from the reset baseline: even a callback that needs no flow
     * reset still resolves when this handle was never successfully resolved.
     * A degraded tunnel ([isDegraded], captured before its reset) re-resolves
     * even on the same handle: the address that resolved before the break may
     * be the stale one, and the caller runs the bounded hostname backoff loop.
     */
    fun needsServerResolve(lastResolvedHandle: Long?, handle: Long, isDegraded: Boolean = false): Boolean =
        isDegraded || lastResolvedHandle != handle

    /**
     * The resolved-handle marker after a resolve attempt: advances only on
     * success (a successful resolve/apply or an IP-literal host), never on
     * failure, so a later callback retries resolution for the same handle.
     */
    fun resolvedHandleAfterResolve(
        lastResolvedHandle: Long?,
        handle: Long,
        succeeded: Boolean,
    ): Long? = if (succeeded) handle else lastResolvedHandle

    /** True when [resolvedIp] is already the active server IP, so no native push is needed. */
    fun serverIpAlreadyApplied(activeServerIp: String?, resolvedIp: String): Boolean =
        activeServerIp == resolvedIp

    /**
     * The active server IP after an apply attempt: advances to [resolvedIp]
     * only when delivery to native succeeded ([applied]). A failed apply
     * retains [currentServerIp], so a later callback retries delivery instead
     * of treating the IP as already applied and marking the handle resolved.
     */
    fun activeServerIpAfterApply(
        currentServerIp: String?,
        resolvedIp: String,
        applied: Boolean,
    ): String? = if (applied) resolvedIp else currentServerIp

    /**
     * Outcome of one step of the serialized server-IP apply sequence in
     * `BeamVpnService.applyResolvedServerIp`: whether to make the native
     * call, the applied-IP marker to store, and whether the caller may mark
     * the network handle resolved. The caller evaluates this twice under its
     * apply lock: once before the native call (with placeholder
     * [nativeDelivered] / [supersededDuring] false values; only [deliver]
     * is meaningful then) and once after it with the real outcome.
     */
    data class ServerIpApplyDecision(
        val deliver: Boolean,
        val markerIp: String?,
        val markResolved: Boolean,
    )

    /**
     * Decides one step of the serialized apply sequence from the entry
     * snapshot ([alreadyApplied], [genCurrent]) and the post-call outcome
     * ([nativeDelivered], [supersededDuring]). A superseded attempt never
     * delivers and never marks the handle resolved. An already-applied IP
     * short-circuits without delivery but may mark resolved. A failed
     * delivery retains [currentMarkerIp] so the next attempt redelivers.
     * A successful delivery always advances the marker to [resolvedIp] --
     * even when superseded during the call -- so the marker equals what
     * native holds; only resolved-marking is withheld in that case, leaving
     * it to the superseding switch. The caller stores the marker only while
     * the delivering engine handle is still active; a handle change means a
     * new engine owns the marker via its adopt/detach path.
     */
    fun serverIpApplyDecision(
        alreadyApplied: Boolean,
        genCurrent: Boolean,
        nativeDelivered: Boolean,
        supersededDuring: Boolean,
        resolvedIp: String,
        currentMarkerIp: String?,
    ): ServerIpApplyDecision {
        if (!genCurrent) return ServerIpApplyDecision(false, currentMarkerIp, false)
        if (alreadyApplied) return ServerIpApplyDecision(false, resolvedIp, true)
        if (!nativeDelivered) return ServerIpApplyDecision(true, currentMarkerIp, false)
        return ServerIpApplyDecision(
            deliver = true,
            markerIp = resolvedIp,
            markResolved = !supersededDuring,
        )
    }

    /** True only while both the connect and network-switch generations are current. */
    fun isSwitchCurrent(
        currentConnectGeneration: Long,
        expectedConnectGeneration: Long,
        currentSwitchGeneration: Long,
        expectedSwitchGeneration: Long,
    ): Boolean = currentConnectGeneration == expectedConnectGeneration &&
        currentSwitchGeneration == expectedSwitchGeneration

    /** True when the cached native-state observation is at least [staleMs] old. */
    fun isStateRefreshStale(lastRefreshAtMs: Long, nowMs: Long, staleMs: Long): Boolean =
        nowMs - lastRefreshAtMs >= staleMs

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
