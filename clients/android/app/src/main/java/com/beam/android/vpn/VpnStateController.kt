package com.beam.android.vpn

/**
 * Pure, thread-safe state machine for the Android VPN lifecycle.
 *
 * All state mutation enters through [transition], which is synchronized on this
 * controller. Every connect or disconnect request issues a new monotonic
 * [Snapshot.epoch]; asynchronous engine/network callbacks carry the epoch they
 * were started for, so a stale callback from an older attempt is rejected and
 * can never overwrite a newer state.
 *
 * The controller is plain JVM code: callers pass any clock reading they use
 * (elapsed-realtime milliseconds) so tests stay deterministic and no Android
 * types leak into the state machine.
 */
class VpnStateController(
    private val keepalive: AdaptiveKeepalive = AdaptiveKeepalive(),
    private val networkCoalesceMs: Long = DEFAULT_NETWORK_COALESCE_MS,
) {
    init {
        require(networkCoalesceMs >= 0L) { "networkCoalesceMs must be non-negative" }
    }

    companion object {
        /** Adaptive keepalive interval while the device is interactive. */
        const val ACTIVE_KEEPALIVE_INTERVAL_MS: Long = 25_000L

        /** Adaptive keepalive interval while the screen is off. */
        const val SCREEN_OFF_KEEPALIVE_INTERVAL_MS: Long = 120_000L

        /** Maximum keepalive response timeout, mirrored from the Rust policy. */
        const val KEEPALIVE_TIMEOUT_MS: Long = 45_000L

        /** Default window for coalescing rapid physical-network switches. */
        const val DEFAULT_NETWORK_COALESCE_MS: Long = 300L
    }

    /**
     * Adaptive keepalive policy. Mirrors the validated Rust policy in
     * `beam-core/src/v2/keepalive.rs`: positive durations, the timeout must be
     * shorter than the screen-off interval, and the active interval must not
     * exceed the screen-off interval.
     */
    data class AdaptiveKeepalive(
        val activeIntervalMs: Long = ACTIVE_KEEPALIVE_INTERVAL_MS,
        val screenOffIntervalMs: Long = SCREEN_OFF_KEEPALIVE_INTERVAL_MS,
        val timeoutMs: Long = KEEPALIVE_TIMEOUT_MS,
    ) {
        init {
            require(
                activeIntervalMs > 0L && screenOffIntervalMs > 0L && timeoutMs > 0L,
            ) { "keepalive intervals and timeout must be non-zero" }
            require(timeoutMs < screenOffIntervalMs) {
                "keepalive timeout must be shorter than the screen-off interval"
            }
            require(activeIntervalMs <= screenOffIntervalMs) {
                "active keepalive interval must not exceed the screen-off interval"
            }
        }

        /** Keepalive interval selected by screen interactivity. */
        fun intervalMs(interactive: Boolean): Long = if (interactive) activeIntervalMs else screenOffIntervalMs
    }

    /**
     * Immutable state published after every transition.
     *
     * [networkSequence] only increases when a network change is actually
     * emitted (not when it is coalesced); callers can use it to detect a stale
     * in-flight network apply. [coalescedNetworkChanges] counts switch events
     * absorbed into the current emission window. Battery-saver state is tracked
     * for the native push; the adaptive interval follows screen interactivity.
     */
    data class Snapshot(
        val state: Int = VpnState.DISCONNECTED,
        val detail: String = "",
        val epoch: Long = 0L,
        val interactive: Boolean = true,
        val batterySaver: Boolean = false,
        val keepaliveIntervalMs: Long = ACTIVE_KEEPALIVE_INTERVAL_MS,
        val keepaliveTimeoutMs: Long = KEEPALIVE_TIMEOUT_MS,
        val networkKey: String = "",
        val networkSequence: Long = 0L,
        val coalescedNetworkChanges: Int = 0,
        val latestPathInterrupted: Boolean = false,
    )

    sealed interface Event {
        /** User/service asks to connect; issues a fresh epoch and enters CONNECTING. */
        data class ConnectRequested(
            val detail: String = "",
        ) : Event

        /** Engine reports a live tunnel for [epoch]. */
        data class Connected(
            val epoch: Long,
            val detail: String = "",
        ) : Event

        /** Engine reports validation loss/retrying for [epoch]; state becomes DEGRADED. */
        data class Degraded(
            val epoch: Long,
            val detail: String = "",
        ) : Event

        /** Engine reports termination or failed connect for [epoch]; settles DISCONNECTED. */
        data class Disconnected(
            val epoch: Long,
            val detail: String = "",
        ) : Event

        /** User/service asks to disconnect; issues a fresh epoch and enters DISCONNECTING. */
        data class DisconnectRequested(
            val detail: String = "",
        ) : Event

        /**
         * Physical network changed for [epoch]. Rapid switches inside the
         * coalesce window update the latest key/counters without emitting a
         * second network notification.
         */
        data class NetworkChanged(
            val epoch: Long,
            val networkKey: String = "",
            val pathInterrupted: Boolean = false,
        ) : Event

        /** Screen interactive state changed. */
        data class InteractiveChanged(
            val interactive: Boolean,
        ) : Event

        /** Battery-saver mode changed. */
        data class BatterySaverChanged(
            val batterySaver: Boolean,
        ) : Event
    }

    enum class Rejection {
        NONE,

        /** Callback epoch did not match the current epoch (stale or unknown). */
        STALE_EPOCH,

        /** Callback epoch matched, but the transition is illegal in this state. */
        INVALID_STATE,
    }

    data class Transition(
        val snapshot: Snapshot,
        val accepted: Boolean,
        val rejection: Rejection = Rejection.NONE,
        val stateChanged: Boolean = false,
        val flagsChanged: Boolean = false,
        val notifyNetworkChange: Boolean = false,
    )

    @Volatile
    private var current: Snapshot =
        Snapshot(
            keepaliveIntervalMs = keepalive.intervalMs(interactive = true),
            keepaliveTimeoutMs = keepalive.timeoutMs,
        )

    /** Guarded by the monitor of [transition]; clock of the last emitted network change. */
    private var lastNetworkNotifyAtMs: Long? = null

    /** Guarded by the monitor of [transition]; true when a coalesced switch awaits trailing flush. */
    private var pendingNetworkNotify: Boolean = false

    /** Latest published snapshot; safe to call from any thread without locking. */
    fun snapshot(): Snapshot = current

    /**
     * Single synchronized state transition entry point. [nowMs] is only used
     * to coalesce [Event.NetworkChanged] events; it should be a monotonic
     * elapsed-realtime reading.
     */
    @Synchronized
    fun transition(
        event: Event,
        nowMs: Long,
    ): Transition {
        val before = current
        return when (event) {
            is Event.ConnectRequested -> {
                lastNetworkNotifyAtMs = null
                pendingNetworkNotify = false
                val next =
                    before.copy(
                        state = VpnState.CONNECTING,
                        detail = event.detail,
                        epoch = before.epoch + 1L,
                        networkKey = "",
                        coalescedNetworkChanges = 0,
                        latestPathInterrupted = false,
                    )
                publish(
                    next,
                    accepted = true,
                    stateChanged = next.state != before.state || next.detail != before.detail,
                )
            }

            is Event.Connected -> {
                if (event.epoch != before.epoch) {
                    reject(before, Rejection.STALE_EPOCH)
                } else if (before.state != VpnState.CONNECTING &&
                    before.state != VpnState.CONNECTED &&
                    before.state != VpnState.DEGRADED
                ) {
                    reject(before, Rejection.INVALID_STATE)
                } else {
                    val next = before.copy(state = VpnState.CONNECTED, detail = event.detail)
                    publish(
                        next,
                        accepted = true,
                        stateChanged = next.state != before.state || next.detail != before.detail,
                    )
                }
            }

            is Event.Degraded -> {
                if (event.epoch != before.epoch) {
                    reject(before, Rejection.STALE_EPOCH)
                } else if (before.state != VpnState.CONNECTING &&
                    before.state != VpnState.CONNECTED &&
                    before.state != VpnState.DEGRADED
                ) {
                    reject(before, Rejection.INVALID_STATE)
                } else {
                    val next = before.copy(state = VpnState.DEGRADED, detail = event.detail)
                    publish(
                        next,
                        accepted = true,
                        stateChanged = next.state != before.state || next.detail != before.detail,
                    )
                }
            }

            is Event.Disconnected -> {
                if (event.epoch != before.epoch) {
                    reject(before, Rejection.STALE_EPOCH)
                } else {
                    lastNetworkNotifyAtMs = null
                    pendingNetworkNotify = false
                    val next =
                        before.copy(
                            state = VpnState.DISCONNECTED,
                            detail = event.detail,
                            networkKey = "",
                            coalescedNetworkChanges = 0,
                            latestPathInterrupted = false,
                        )
                    publish(
                        next,
                        accepted = true,
                        stateChanged = next.state != before.state || next.detail != before.detail,
                    )
                }
            }

            is Event.DisconnectRequested -> {
                lastNetworkNotifyAtMs = null
                pendingNetworkNotify = false
                val next =
                    before.copy(
                        state =
                            if (before.state == VpnState.DISCONNECTED) {
                                VpnState.DISCONNECTED
                            } else {
                                VpnState.DISCONNECTING
                            },
                        detail = event.detail,
                        epoch = before.epoch + 1L,
                        networkKey = "",
                        coalescedNetworkChanges = 0,
                        latestPathInterrupted = false,
                    )
                publish(
                    next,
                    accepted = true,
                    stateChanged = next.state != before.state || next.detail != before.detail,
                )
            }

            is Event.NetworkChanged -> {
                if (event.epoch != before.epoch) {
                    reject(before, Rejection.STALE_EPOCH)
                } else if (before.state != VpnState.CONNECTING &&
                    before.state != VpnState.CONNECTED &&
                    before.state != VpnState.DEGRADED
                ) {
                    reject(before, Rejection.INVALID_STATE)
                } else {
                    val last = lastNetworkNotifyAtMs
                    val coalesced =
                        last != null &&
                            nowMs >= last &&
                            nowMs - last < networkCoalesceMs
                    if (coalesced) {
                        pendingNetworkNotify = true
                        val next =
                            before.copy(
                                networkKey = event.networkKey,
                                coalescedNetworkChanges = before.coalescedNetworkChanges + 1,
                                latestPathInterrupted = event.pathInterrupted,
                            )
                        publish(next, accepted = true, notifyNetworkChange = false)
                    } else {
                        pendingNetworkNotify = false
                        lastNetworkNotifyAtMs = nowMs
                        val next =
                            before.copy(
                                networkKey = event.networkKey,
                                networkSequence = before.networkSequence + 1L,
                                coalescedNetworkChanges = 0,
                                latestPathInterrupted = event.pathInterrupted,
                            )
                        publish(
                            next,
                            accepted = true,
                            notifyNetworkChange = true,
                        )
                    }
                }
            }

            is Event.InteractiveChanged -> {
                val next =
                    before.copy(
                        interactive = event.interactive,
                        keepaliveIntervalMs = keepalive.intervalMs(event.interactive),
                    )
                publish(
                    next,
                    accepted = true,
                    flagsChanged = next.interactive != before.interactive,
                )
            }

            is Event.BatterySaverChanged -> {
                val next = before.copy(batterySaver = event.batterySaver)
                publish(
                    next,
                    accepted = true,
                    flagsChanged = next.batterySaver != before.batterySaver,
                )
            }
        }
    }

    /**
     * Emits a coalesced trailing-edge network switch once the coalesce window has
     * elapsed (or if the clock moved backwards). Returns `null` when nothing is
     * pending or the window is still active.
     */
    @Synchronized
    fun flushPendingNetworkChange(nowMs: Long): Transition? {
        if (!pendingNetworkNotify) {
            return null
        }
        val before = current
        if (before.state != VpnState.CONNECTING &&
            before.state != VpnState.CONNECTED &&
            before.state != VpnState.DEGRADED
        ) {
            pendingNetworkNotify = false
            return null
        }
        val last = lastNetworkNotifyAtMs
        if (last != null && nowMs >= last && nowMs - last < networkCoalesceMs) {
            return null
        }
        pendingNetworkNotify = false
        lastNetworkNotifyAtMs = nowMs
        val next =
            before.copy(
                networkSequence = before.networkSequence + 1L,
                coalescedNetworkChanges = 0,
            )
        return publish(next, accepted = true, notifyNetworkChange = true)
    }

    private fun reject(
        before: Snapshot,
        rejection: Rejection,
    ): Transition = Transition(snapshot = before, accepted = false, rejection = rejection)

    private fun publish(
        next: Snapshot,
        accepted: Boolean,
        stateChanged: Boolean = false,
        flagsChanged: Boolean = false,
        notifyNetworkChange: Boolean = false,
    ): Transition {
        current = next
        return Transition(
            snapshot = next,
            accepted = accepted,
            stateChanged = stateChanged,
            flagsChanged = flagsChanged,
            notifyNetworkChange = notifyNetworkChange,
        )
    }
}
