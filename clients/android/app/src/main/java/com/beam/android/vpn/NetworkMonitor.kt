package com.beam.android.vpn

import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.util.Log
import java.net.InetAddress

/**
 * Debounced (300 ms) default-network callback. On switch: updates
 * setUnderlyingNetworks() and pokes the Rust engine (network_reset++).
 * On loss: clears the underlying network so the engine cannot keep a dead one.
 * No polling, no timers while idle.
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
        private const val TAG = "NetworkMonitor"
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
     * Registers the default-network callback and seeds the switch baseline.
     * Returns false when registration failed, so the caller can report and
     * retry instead of following a dead network until flows time out.
     */
    fun start(): Boolean {
        stopped = false
        // Seed baseline from the already-active default network so the immediate
        // onAvailable()/onCapabilitiesChanged() delivered by registerDefaultNetworkCallback()
        // does not fire a spurious network_reset ~300 ms after every VPN connect.
        val active = runCatching { connectivityManager.activeNetwork }.getOrNull()
        val caps = if (active != null) {
            runCatching { connectivityManager.getNetworkCapabilities(active) }.getOrNull()
        } else {
            null
        }
        // Defensive guard: addDisallowedApplication(packageName) normally keeps the
        // physical network as our default, but if self-exclude fails or an OEM/work
        // profile surfaces a VPN network, never seed or hand it to the engine.
        if (active != null && !isVpnNetwork(caps)) {
            lastNetworkHandle = active.networkHandle
            validationLoss = VpnServiceDecisions.ValidationLossState(
                lastValidated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true,
            )
            lastLinkAddrs = linkAddresses(active)
            val lp = runCatching { connectivityManager.getLinkProperties(active) }.getOrNull()
            lastFingerprint = lp?.let(::fingerprintOf)
            onInitialNetwork(active, lastFingerprint)
        }
        val result = runCatching { connectivityManager.registerDefaultNetworkCallback(this) }
            .onSuccess { registered = true }
            .onFailure { Log.w(TAG, "registerDefaultNetworkCallback failed", it) }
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
        // Never let the VPN's own network become the underlying network.
        val caps = runCatching { connectivityManager.getNetworkCapabilities(network) }.getOrNull()
        if (isVpnNetwork(caps)) return
        synchronized(callbackLock) {
            if (stopped) return
            val handle = network.networkHandle
            val previous = lastNetworkHandle
            if (previous == handle) {
                // Network came back before loss debounce fired; cancel the loss.
                pendingLoss?.let(handler::removeCallbacks)
                pendingLoss = null
                return
            }
            lastNetworkHandle = handle
            validationLoss = VpnServiceDecisions.ValidationLossState()
            // A new handle discards coalesced metadata from the departing network.
            clearPendingSwitchLocked()
            // onLinkPropertiesChanged() for this network follows onAvailable().
            lastLinkAddrs = null
            lastFingerprint = null
            debounceLocked(network)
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
        // Never take the VPN's own addresses as the underlying link.
        val caps = runCatching { connectivityManager.getNetworkCapabilities(network) }.getOrNull()
        if (isVpnNetwork(caps)) return
        val next = fingerprintOf(linkProperties)
        synchronized(callbackLock) {
            if (stopped) return
            if (network.networkHandle != lastNetworkHandle) {
                // Properties callback for a non-current handle (either an
                // incoming switch before onAvailable() or a late callback from
                // the departing network): leave the current handle's baseline
                // untouched; onAvailable()/onCapabilitiesChanged() carries it.
                return
            }
            val previousAddrs = lastLinkAddrs
            val previous = lastFingerprint
            lastLinkAddrs = next.linkAddresses
            lastFingerprint = next
            val changed = previous == null ||
                previous != next ||
                VpnServiceDecisions.linkChangeNeedsReset(previousAddrs, next.linkAddresses)
            if (changed) debounceLocked(network, fingerprint = next)
        }
    }

    override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
        if (isVpnNetwork(caps)) return
        val handle = network.networkHandle
        val validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        val needsDefaultCheck = synchronized(callbackLock) {
            if (stopped) return
            val sameNetwork = (lastNetworkHandle == handle)
            if (sameNetwork) {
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
                return
            }
            if (lastNetworkHandle == null) {
                lastNetworkHandle = handle
                validationLoss = VpnServiceDecisions.ValidationLossState(lastValidated = validated)
                clearPendingSwitchLocked()
                lastLinkAddrs = null
                lastFingerprint = null
                debounceLocked(network)
                return
            }
            true
        }
        if (!needsDefaultCheck) return
        // Read activeNetwork outside callbackLock so a system_server IPC never blocks markStopped().
        val currentDefault = runCatching {
            connectivityManager.activeNetwork?.networkHandle
        }.getOrNull()
        if (currentDefault != null && currentDefault != handle) return
        synchronized(callbackLock) {
            if (stopped) return
            if (lastNetworkHandle == handle) return
            lastNetworkHandle = handle
            validationLoss = VpnServiceDecisions.ValidationLossState(lastValidated = validated)
            clearPendingSwitchLocked()
            lastLinkAddrs = null
            lastFingerprint = null
            debounceLocked(network)
        }
    }

    override fun onLost(network: Network) {
        synchronized(callbackLock) {
            if (stopped) return
            if (lastNetworkHandle != network.networkHandle) return
            // A queued switch to the lost network must not apply afterwards.
            pending?.let(handler::removeCallbacks)
            pending = null
            clearPendingSwitchLocked()
            // Drop the loss start stamp but keep the latched loss flag: a
            // revalidation after a cancelled loss reports an unknown duration
            // conservatively.
            validationLoss = validationLoss.copy(lostAtMs = null)
            // Debounce loss so a rapid Wi-Fi <-> 5G handoff doesn't reset twice.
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
            handler.postDelayed(r, DEBOUNCE_MS)
        }
    }

    private fun isVpnNetwork(caps: NetworkCapabilities?): Boolean =
        caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true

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
