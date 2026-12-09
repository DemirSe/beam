package com.beam.android.vpn

import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Handler
import android.os.Looper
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
     * @param fingerprint the latest observed link properties, or null when no
     * properties callback supplied one; passing it avoids a binder re-fetch
     * (and a possible transient null) in the service.
     */
    private val onNetworkSwitch: (Network, Boolean, VpnServiceDecisions.NetworkFingerprint?) -> Unit,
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
    @Volatile private var lastValidated: Boolean = false
    /**
     * Latched when [lastNetworkHandle] loses validation after having had it;
     * consumed by the revalidation switch as `pathInterrupted`. A network
     * that was never validated does not latch: gaining validation for the
     * first time is a plain switch, not an interruption.
     */
    @Volatile private var validationLost: Boolean = false
    /** Addresses of [lastNetworkHandle]; null means no baseline for the current network. */
    @Volatile private var lastLinkAddrs: List<InetAddress>? = null
    /** Full link-properties snapshot of [lastNetworkHandle]; null means none observed yet. */
    @Volatile private var lastFingerprint: VpnServiceDecisions.NetworkFingerprint? = null
    /** Coalesced validation-flap flag for the queued switch in [pending]. */
    @Volatile private var pendingPathInterrupted: Boolean = false
    /** Latest observed fingerprint for the queued switch in [pending]. */
    @Volatile private var pendingFingerprint: VpnServiceDecisions.NetworkFingerprint? = null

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
            lastValidated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
            validationLost = false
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
            lastValidated = false
            validationLost = false
            lastLinkAddrs = null
            lastFingerprint = null
            pendingPathInterrupted = false
            pendingFingerprint = null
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
            lastValidated = false
            validationLost = false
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
                // follows is reported as an interrupted path, not a no-op.
                if (!validated) {
                    if (lastValidated) validationLost = true
                    lastValidated = false
                    return
                }
                // Signal/bandwidth fluctuations on an already-validated network must not RST flows.
                if (lastValidated) return
                lastValidated = true
                val interrupted = validationLost
                validationLost = false
                debounceLocked(network, pathInterrupted = interrupted)
                return
            }
            if (lastNetworkHandle == null) {
                lastNetworkHandle = handle
                lastValidated = validated
                validationLost = false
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
            lastValidated = validated
            validationLost = false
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
            pendingPathInterrupted = false
            pendingFingerprint = null
            // Debounce loss so a rapid Wi-Fi <-> 5G handoff doesn't reset twice.
            pendingLoss?.let(handler::removeCallbacks)
            val r = Runnable {
                synchronized(callbackLock) {
                    pendingLoss = null
                    if (stopped) return@Runnable
                    lastNetworkHandle = null
                    lastValidated = false
                    validationLost = false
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
        fingerprint: VpnServiceDecisions.NetworkFingerprint? = null,
    ) {
        if (stopped) return
        pendingLoss?.let(handler::removeCallbacks)
        pendingLoss = null
        pending?.let(handler::removeCallbacks)
        // Coalesced callbacks merge: any flap in the window sticks, and the
        // newest observed fingerprint wins over an earlier placeholder.
        pendingPathInterrupted = pendingPathInterrupted || pathInterrupted
        if (fingerprint != null) pendingFingerprint = fingerprint
        val r = Runnable {
            val interrupted: Boolean
            val observed: VpnServiceDecisions.NetworkFingerprint?
            synchronized(callbackLock) {
                pending = null
                if (stopped) return@Runnable
                interrupted = pendingPathInterrupted
                observed = pendingFingerprint
                pendingPathInterrupted = false
                pendingFingerprint = null
            }
            onNetworkSwitch(network, interrupted, observed)
        }
        pending = r
        handler.postDelayed(r, DEBOUNCE_MS)
    }
}
