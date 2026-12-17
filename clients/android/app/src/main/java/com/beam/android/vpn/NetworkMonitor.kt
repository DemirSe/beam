package com.beam.android.vpn

import android.annotation.SuppressLint
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.util.Log
import com.beam.android.vpn.VpnServiceDecisions.PhysicalNetworkEvent
import java.net.InetAddress

/**
 * Debounced (300 ms) physical-network callback registered with an explicit
 * non-VPN NetworkRequest. On switch: re-seats setUnderlyingNetworks(null) so
 * AOSP resolves the live system default and pokes the Rust engine
 * (network_reset++). On loss: lets the service reseat and reset flows so the
 * engine cannot keep a dead underlying network. Every callback inspects the
 * live active physical network for the self-excluded Beam UID. No polling, no
 * timers while idle. Same-handle capability/link callbacks on the already
 * tracked physical network with an unchanged validation state skip the
 * activeNetworkSnapshot() binder IPCs; switches, loss, and validation
 * transitions still inspect the live active network.
 */
class NetworkMonitor(
    private val connectivityManager: ConnectivityManager,
    /**
     * @param pathInterrupted true when this handle lost and regained
     * `NET_CAPABILITY_VALIDATED` since the last delivered switch: the path
     * was interrupted even if handle and link properties now match again.
     * @param validationLossMs how long validation was missing before it
     * returned, in milliseconds, or null when no duration was measured (the
     * service treats an unknown duration on an interrupted path as prolonged).
     * @param fingerprint the latest observed link properties, or null when no
     * properties callback supplied one; passing it avoids a binder re-fetch
     * (and a possible transient null) in the service.
     */
    private val onNetworkSwitch: (
        Network,
        Boolean,
        Long?,
        VpnServiceDecisions.NetworkFingerprint?,
    ) -> Unit,
    private val onNetworkLost: () -> Unit,
    private val onInitialNetwork: (
        Network,
        VpnServiceDecisions.NetworkFingerprint?,
    ) -> Unit = { _, _ -> },
) : ConnectivityManager.NetworkCallback() {

    companion object {
        const val DEBOUNCE_MS = 300L
        /** Shorter debounce for loss so real Wi-Fi <-> 5G drops reseat promptly. */
        const val LOSS_DEBOUNCE_MS = 75L
        private const val TAG = "NetworkMonitor"

        /**
         * NetworkCapabilities.NET_CAPABILITY_NOT_VCN_MANAGED is @SystemApi
         * (value 28) and absent from the public SDK stubs; request it by
         * value so OEM VCN-managed networks never look like physical default
         * networks.
         */
        private const val NET_CAPABILITY_NOT_VCN_MANAGED = 28

        /**
         * Matches physical internet networks only: never the VPN's own network
         * and never a VCN-managed (OEM proxy) network. Default-network callbacks
         * can stop surfacing physical changes while our VPN is the system
         * default, so physical networks are observed explicitly.
         */
        @SuppressLint("WrongConstant") // @SystemApi constant absent from public SDK stubs.
        private fun physicalNetworkRequest(): NetworkRequest =
            NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NET_CAPABILITY_NOT_VCN_MANAGED)
                .build()
    }

    private val handler = Handler(Looper.getMainLooper())
    private val callbackLock = Any()
    private var pending: Runnable? = null
    private var pendingLoss: Runnable? = null
    @Volatile private var stopped: Boolean = false
    @Volatile private var registered: Boolean = false
    @Volatile private var lastNetworkHandle: Long? = null
    /**
     * Same-handle validation loss/regain tracker: latches a loss after a
     * validated state and preserves its start stamp across repeated
     * unvalidated callbacks so regain reports the full duration (or null when
     * the loss had no measurable start).
     */
    @Volatile private var validationLoss: VpnServiceDecisions.ValidationLossState =
        VpnServiceDecisions.ValidationLossState()
    /** Addresses of [lastNetworkHandle]; null means no baseline for the current network. */
    @Volatile private var lastLinkAddrs: List<InetAddress>? = null
    /** Full link-properties snapshot of [lastNetworkHandle]; null means none observed yet. */
    @Volatile private var lastFingerprint: VpnServiceDecisions.NetworkFingerprint? = null
    /** Coalesced validation-flap metadata for the queued switch in [pending]. */
    @Volatile private var pendingSwitch: VpnServiceDecisions.PendingNetworkSwitch =
        VpnServiceDecisions.PendingNetworkSwitch()

    /**
     * Registers the physical-network callback and seeds the switch baseline.
     * Returns false when registration failed, so the caller can report and
     * retry instead of following a dead network until flows time out.
     */
    fun start(): Boolean {
        stopped = false
        // Seed baseline from the already-active physical network so the immediate
        // onAvailable()/onCapabilitiesChanged() replay from registerNetworkCallback()
        // does not fire a spurious network_reset ~300 ms after every VPN connect.
        val snap = activeNetworkSnapshot()
        val active = snap.network
        // Defensive guard: addDisallowedApplication(packageName) normally keeps the
        // physical network as our default, but if self-exclude fails or an OEM/work
        // profile surfaces a VPN network, never seed or hand it to the engine.
        if (active != null &&
            VpnServiceDecisions.physicalNetworkHandle(snap.handle, snap.isVpn) != null
        ) {
            lastNetworkHandle = snap.handle
            validationLoss = VpnServiceDecisions.ValidationLossState(
                lastValidated = snap.validated,
            )
            lastLinkAddrs = linkAddresses(active)
            val lp = runCatching { connectivityManager.getLinkProperties(active) }.getOrNull()
            lastFingerprint = lp?.let(::fingerprintOf)
            onInitialNetwork(active, lastFingerprint)
        }
        val result = runCatching {
            connectivityManager.registerNetworkCallback(physicalNetworkRequest(), this)
        }
            .onSuccess { registered = true }
            .onFailure { Log.w(TAG, "registerNetworkCallback failed", it) }
        return result.isSuccess
    }

    fun markStopped() {
        synchronized(callbackLock) {
            stopped = true
            pending?.let(handler::removeCallbacks)
            pending = null
            pendingLoss?.let(handler::removeCallbacks)
            pendingLoss = null
            lastNetworkHandle = null
            validationLoss = VpnServiceDecisions.ValidationLossState()
            lastLinkAddrs = null
            lastFingerprint = null
            clearPendingSwitchLocked()
        }
    }

    fun unregister() {
        if (!registered) return
        registered = false
        try {
            connectivityManager.unregisterNetworkCallback(this)
        } catch (_: Exception) {
            // Already unregistered.
        }
    }

    fun stop() {
        markStopped()
        unregister()
    }

    override fun onAvailable(network: Network) {
        val snap = activeNetworkSnapshot()
        synchronized(callbackLock) {
            if (stopped) return
            when (VpnServiceDecisions.physicalNetworkEvent(
                callbackLost = false,
                callbackHandle = network.networkHandle,
                activeHandle = snap.handle,
                activeIsVpn = snap.isVpn,
                lastHandle = lastNetworkHandle,
            )) {
                PhysicalNetworkEvent.IGNORE, PhysicalNetworkEvent.DEBOUNCE_LOSS -> return
                PhysicalNetworkEvent.SAME_NETWORK -> {
                    // Network came back before loss debounce fired; cancel the loss.
                    pendingLoss?.let(handler::removeCallbacks)
                    pendingLoss = null
                    return
                }
                PhysicalNetworkEvent.SWITCH_TO_ACTIVE -> {
                    val active = snap.network ?: return
                    lastNetworkHandle = snap.handle
                    validationLoss = VpnServiceDecisions.ValidationLossState(
                        lastValidated = snap.validated,
                    )
                    // A new handle discards coalesced metadata from the departing network.
                    clearPendingSwitchLocked()
                    // onLinkPropertiesChanged() for this network follows onAvailable().
                    lastLinkAddrs = null
                    lastFingerprint = null
                    debounceLocked(active)
                }
            }
        }
    }

    /**
     * A default network can change its link properties without a new handle:
     * a DHCP lease drop, an IPv6 prefix renumbering, or a DNS/route/MTU or
     * interface change. Every observed change is forwarded (with the new
     * fingerprint) to the debounced switch callback; the service decides
     * whether a reset is needed, so an address addition still re-seats the
     * underlying network and re-resolves without RSTing flows.
     */
    override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
        // Battery fast path: a link-properties callback for the already-tracked
        // physical handle with a stable validation state cannot be a real
        // physical switch, so handle it without activeNetworkSnapshot()'s
        // binder IPCs. A callback for another handle, a lost/unvalidated path,
        // or a concurrent stop still takes the snapshot path.
        val fastPath = synchronized(callbackLock) {
            if (stopped) return
            if (VpnServiceDecisions.isTrackedNetworkCallback(
                    callbackHandle = network.networkHandle,
                    lastHandle = lastNetworkHandle,
                    callbackValidated = null,
                    trackedValidated = validationLoss.lastValidated,
                ) && !validationLoss.lost
            ) {
                handleSameNetworkLinkPropertiesLocked(network, linkProperties)
                true
            } else {
                false
            }
        }
        if (fastPath) return
        val snap = activeNetworkSnapshot()
        synchronized(callbackLock) {
            if (stopped) return
            when (VpnServiceDecisions.physicalNetworkEvent(
                callbackLost = false,
                callbackHandle = network.networkHandle,
                activeHandle = snap.handle,
                activeIsVpn = snap.isVpn,
                lastHandle = lastNetworkHandle,
            )) {
                PhysicalNetworkEvent.IGNORE, PhysicalNetworkEvent.DEBOUNCE_LOSS -> return
                PhysicalNetworkEvent.SWITCH_TO_ACTIVE -> {
                    val active = snap.network ?: return
                    val next = fingerprintOf(linkProperties)
                    lastNetworkHandle = snap.handle
                    validationLoss = VpnServiceDecisions.ValidationLossState(
                        lastValidated = snap.validated,
                    )
                    clearPendingSwitchLocked()
                    lastLinkAddrs = next.linkAddresses
                    lastFingerprint = next
                    debounceLocked(active, fingerprint = next)
                }
                PhysicalNetworkEvent.SAME_NETWORK -> {
                    handleSameNetworkLinkPropertiesLocked(network, linkProperties)
                }
            }
        }
    }

    override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
        if (isVpnNetwork(caps)) return
        val validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        // Battery fast path: a capability callback for the already-tracked
        // physical handle whose validated state is unchanged cannot emit a
        // switch (the slow path would observe a no-op on SAME_NETWORK). Skip
        // activeNetworkSnapshot()'s binder IPCs so cellular signal/bandwidth
        // churn does not wake system_server.
        val fastPath = synchronized(callbackLock) {
            if (stopped) return
            VpnServiceDecisions.isTrackedNetworkCallback(
                callbackHandle = network.networkHandle,
                lastHandle = lastNetworkHandle,
                callbackValidated = validated,
                trackedValidated = validationLoss.lastValidated,
            )
        }
        if (fastPath) return
        val snap = activeNetworkSnapshot()
        synchronized(callbackLock) {
            if (stopped) return
            when (VpnServiceDecisions.physicalNetworkEvent(
                callbackLost = false,
                callbackHandle = network.networkHandle,
                activeHandle = snap.handle,
                activeIsVpn = snap.isVpn,
                lastHandle = lastNetworkHandle,
            )) {
                PhysicalNetworkEvent.IGNORE, PhysicalNetworkEvent.DEBOUNCE_LOSS -> return
                PhysicalNetworkEvent.SAME_NETWORK -> {
                    // Latch validation loss so the captive-portal revalidation that
                    // follows is reported as an interrupted path, not a no-op;
                    // signal/bandwidth fluctuations on an already-validated
                    // network do not emit a switch callback.
                    val observation = validationLoss.observe(
                        validated,
                        SystemClock.elapsedRealtime(),
                    ) ?: return
                    validationLoss = observation.next
                    if (!observation.emitSwitch) return
                    debounceLocked(
                        network,
                        pathInterrupted = observation.pathInterrupted,
                        validationLossMs = observation.validationLossMs,
                    )
                }
                PhysicalNetworkEvent.SWITCH_TO_ACTIVE -> {
                    val active = snap.network ?: return
                    lastNetworkHandle = snap.handle
                    validationLoss = VpnServiceDecisions.ValidationLossState(
                        lastValidated = validated,
                    )
                    clearPendingSwitchLocked()
                    lastLinkAddrs = null
                    lastFingerprint = null
                    debounceLocked(active)
                }
            }
        }
    }

    override fun onLost(network: Network) {
        val snap = activeNetworkSnapshot()
        synchronized(callbackLock) {
            if (stopped) return
            when (VpnServiceDecisions.physicalNetworkEvent(
                callbackLost = true,
                callbackHandle = network.networkHandle,
                activeHandle = snap.handle,
                activeIsVpn = snap.isVpn,
                lastHandle = lastNetworkHandle,
            )) {
                PhysicalNetworkEvent.IGNORE, PhysicalNetworkEvent.SAME_NETWORK -> return
                PhysicalNetworkEvent.SWITCH_TO_ACTIVE -> {
                    val active = snap.network ?: return
                    lastNetworkHandle = snap.handle
                    validationLoss = VpnServiceDecisions.ValidationLossState(
                        lastValidated = snap.validated,
                    )
                    clearPendingSwitchLocked()
                    lastLinkAddrs = null
                    lastFingerprint = null
                    debounceLocked(active)
                }
                PhysicalNetworkEvent.DEBOUNCE_LOSS -> {
                    // A queued switch to the lost network must not apply afterwards.
                    pending?.let(handler::removeCallbacks)
                    pending = null
                    clearPendingSwitchLocked()
                    // Drop the loss start stamp but keep the latched loss flag: a
                    // revalidation after a cancelled loss reports an unknown duration
                    // Debounce loss briefly so sub-75ms flaps coalesce while real drops reseat fast.
                    // Keep `validationLoss.lostAtMs` intact until the loss runnable actually fires
                    // so a cancelled sub-75ms flap still benefits from the 5s validation grace.
                    pendingLoss?.let(handler::removeCallbacks)
                    val r = Runnable {
                        synchronized(callbackLock) {
                            pendingLoss = null
                            if (stopped) return@Runnable
                            lastNetworkHandle = null
                            validationLoss = VpnServiceDecisions.ValidationLossState()
                            lastLinkAddrs = null
                            lastFingerprint = null
                        }
                        onNetworkLost()
                    }
                    pendingLoss = r
                    handler.postDelayed(r, LOSS_DEBOUNCE_MS)
                }
            }
        }
    }

    private fun isVpnNetwork(caps: NetworkCapabilities?): Boolean =
        caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true

    /**
     * Applies a same-handle link-properties observation; callers hold
     * [callbackLock] and have already established the callback targets the
     * tracked physical network.
     */
    private fun handleSameNetworkLinkPropertiesLocked(
        network: Network,
        linkProperties: LinkProperties,
    ) {
        val next = fingerprintOf(linkProperties)
        val previousAddrs = lastLinkAddrs
        val previous = lastFingerprint
        lastLinkAddrs = next.linkAddresses
        lastFingerprint = next
        val changed = previous == null ||
            previous != next ||
            VpnServiceDecisions.linkChangeNeedsReset(previousAddrs, next.linkAddresses)
        if (changed) debounceLocked(network, fingerprint = next)
    }

    private data class ActiveNetworkSnapshot(
        val network: Network?,
        val handle: Long?,
        val isVpn: Boolean,
        val validated: Boolean,
    )

    /**
     * Point-in-time activeNetwork lookup for the self-excluded Beam UID. The
     * raw handle and VPN-transport state are returned together so the callback
     * decisions can reject null/VPN active networks; the system IPC runs
     * outside callbackLock.
     */
    private fun activeNetworkSnapshot(): ActiveNetworkSnapshot {
        val active = runCatching { connectivityManager.activeNetwork }.getOrNull()
        val caps = active?.let {
            runCatching { connectivityManager.getNetworkCapabilities(it) }.getOrNull()
        }
        return ActiveNetworkSnapshot(
            network = active,
            handle = active?.networkHandle,
            isVpn = isVpnNetwork(caps),
            validated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true,
        )
    }

    /** Clears coalesced switch metadata; callers hold [callbackLock]. */
    private fun clearPendingSwitchLocked() {
        pendingSwitch = VpnServiceDecisions.PendingNetworkSwitch()
    }

    private fun linkAddresses(network: Network): List<InetAddress>? = runCatching {
        connectivityManager.getLinkProperties(network)?.linkAddresses?.map { it.address }
    }.getOrNull()

    /**
     * The same sorting [BeamVpnService] applies to its binder-fetched
     * fingerprints, so an observed fingerprint compares equal to a fetched
     * snapshot of the same link properties.
     */
    private fun fingerprintOf(linkProperties: LinkProperties): VpnServiceDecisions.NetworkFingerprint =
        VpnServiceDecisions.NetworkFingerprint(
            interfaceName = linkProperties.interfaceName,
            linkAddresses = linkProperties.linkAddresses
                .map { it.address }
                .sortedBy { it.hostAddress ?: "" },
            dnsServers = linkProperties.dnsServers.sortedBy { it.hostAddress ?: "" },
            routeSpecs = linkProperties.routes.map { it.toString() }.sorted(),
            mtu = linkProperties.mtu,
        )

    private fun debounceLocked(
        network: Network,
        pathInterrupted: Boolean = false,
        validationLossMs: Long? = null,
        fingerprint: VpnServiceDecisions.NetworkFingerprint? = null,
    ) {
        if (stopped) return
        pendingLoss?.let(handler::removeCallbacks)
        pendingLoss = null
        pending?.let(handler::removeCallbacks)
        // Coalesced callbacks merge: any flap sticks, an unknown duration stays
        // sticky and conservative, the longest observed validation loss wins,
        // and the newest observed fingerprint wins over an earlier placeholder.
        pendingSwitch = pendingSwitch.merge(pathInterrupted, validationLossMs, fingerprint)
        val r = Runnable {
            val interrupted: Boolean
            val lossMs: Long?
            val observed: VpnServiceDecisions.NetworkFingerprint?
            synchronized(callbackLock) {
                pending = null
                if (stopped) return@Runnable
                val coalesced = pendingSwitch
                clearPendingSwitchLocked()
                interrupted = coalesced.pathInterrupted
                lossMs = coalesced.reportedValidationLossMs()
                observed = coalesced.fingerprint
            }
            onNetworkSwitch(network, interrupted, lossMs, observed)
        }
        pending = r
        handler.postDelayed(r, DEBOUNCE_MS)
    }
}
