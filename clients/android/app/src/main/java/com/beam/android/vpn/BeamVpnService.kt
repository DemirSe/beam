package com.beam.android.vpn

import android.app.ActivityManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.RemoteCallbackList
import android.os.SystemClock
import android.util.Log
import androidx.core.content.ContextCompat
import com.beam.android.R
import com.beam.android.ipc.IBeamStateCallback
import com.beam.android.ipc.IBeamVpnService
import com.beam.android.ipc.VpnStateSnapshot
import com.beam.android.storage.EncryptedProfileStore
import com.beam.android.storage.SettingsStore
import com.beam.android.storage.SettingsValidator
import java.util.concurrent.ExecutorService
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Always-on capable VPN service running in the isolated `:vpn` process.
 * Zero WakeLocks, zero idle timers; notification updates only on transitions.
 */
class BeamVpnService : VpnService() {

    companion object {
        private const val TAG = "BeamVpnService"
        const val ACTION_START = "com.beam.android.action.START"
        const val ACTION_STOP = "com.beam.android.action.STOP"
        const val EXTRA_PROFILE_ID = "profile_id"
        private const val EXTRA_KEEP_ALIVE_ONLY = "keep_alive_only"
        private const val EXTRA_GENERATION = "connect_generation"

        /** DNS must never hold up the foreground service start. */
        private const val RESOLVE_TIMEOUT_MS = 5_000L

        /** Backoff delays between hostname re-resolution retries on network switch. */
        private val NETWORK_SWITCH_RESOLVE_BACKOFF_MS = longArrayOf(1_500L, 3_000L, 6_000L)

        /** Backoff delays for restarting an engine that exited without a user disconnect. */
        private val ENGINE_RETRY_BACKOFF_MS = longArrayOf(2_000L, 5_000L)

        /** A tunnel that stayed up this long earns a fresh engine retry budget. */
        private const val ENGINE_RETRY_RESET_AFTER_MS = 30_000L

        /** Doze freezes monotonic clocks; a longer gap means the flows are stale. */
        private const val DOZE_RECOVERY_MIN_SLEEP_MS = 120_000L

        /** Backoff delays between default-network callback registration attempts. */
        private val NETWORK_MONITOR_RETRY_BACKOFF_MS = longArrayOf(1_000L, 2_000L)

        /** Backoff delays between idle-exit receiver registration attempts. */
        private val IDLE_RECEIVER_RETRY_BACKOFF_MS = longArrayOf(1_000L, 2_000L)

        /** Bound on queued engine/TUN releases; saturation keeps the live tunnel. */
        private const val MAX_PENDING_RELEASES = 8

        /** Max staleness before a binder state getter re-polls native refresh_state. */
        private const val STATE_REFRESH_STALE_MS = 5_000L

        private fun isStoppingState(state: Int): Boolean =
            state == VpnState.DISCONNECTED || state == VpnState.DISCONNECTING
    }

    private data class ActiveEngine(val handle: Long, val generation: Long)

    private data class StateSnapshot(val state: Int, val detail: String)

    private enum class ForegroundPromotion { CURRENT, STALE, STOPPING, FAILED }

    private class DnsResolutionException(message: String) : IllegalStateException(message)

    @Volatile private var stateSnapshot: StateSnapshot = StateSnapshot(VpnState.DISCONNECTED, "")
    private val state: Int get() = stateSnapshot.state
    private val stateDetail: String get() = stateSnapshot.detail
    /** Guarded by [callbackLock]; tracks the last state/detail pushed to callbacks. */
    private var lastPublishedState: Int = VpnState.DISCONNECTED
    private var lastPublishedDetail: String = ""
    /** Guarded by [callbackLock]; tracks the last state posted to NotificationManager. */
    private var lastNotifiedState: Int = VpnState.DISCONNECTED
    /** Set under [callbackLock]; volatile so [stateLock] holders can also read it. */
    @Volatile private var destroyed: Boolean = false
    @Volatile private var activeProfileId: String? = null
    @Volatile private var pendingProfileId: String? = null
    @Volatile private var activeServerHost: String? = null
    /** Resolved address the engine currently dials, compared on network switch. */
    @Volatile private var activeServerIp: String? = null
    /** Guarded by [stateLock]; network/link baseline of the last native flow reset. */
    private var lastResetNetworkHandle: Long? = null
    private var lastResetFingerprint: VpnServiceDecisions.NetworkFingerprint? = null
    /**
     * Guarded by [stateLock]; true when a reset was already applied for
     * [lastResetNetworkHandle] while its fingerprint was unknown (transient
     * null lookup), so the first valid fingerprint on that handle records the
     * baseline without a redundant second reset.
     */
    private var lastResetFingerprintUnknown: Boolean = false
    /**
     * Guarded by [stateLock]; handle whose server IP was last successfully
     * resolved/applied. Decoupled from the reset baseline above: advanced ONLY
     * after a successful resolve, an IP-literal host, or a successful apply,
     * never on resolve failure.
     */
    private var lastResolvedNetworkHandle: Long? = null
    /**
     * Guarded by [stateLock] (volatile for the cheap main-thread reads):
     * true when a network-change reset was attempted but its native notify
     * failed or was superseded before delivery. Set in
     * [notifyNativeNetworkChange] on failure/suppression and cleared only
     * when a notify actually succeeds, so the next switch/doze callback
     * redelivers the reset instead of trusting the untouched baseline.
     */
    @Volatile private var pendingReset: Boolean = false
    /**
     * Guarded by [stateLock]; stamped by the `onNetworkLost` path
     * immediately before its notify (and cleared again when that notify
     * fails) for the current handover, so a switch/doze decision arriving
     * during the notify already sees it. The next switch/doze decision
     * consumes it and suppresses its own wave (see
     * [VpnServiceDecisions.handoverResetAlreadyDelivered]), so one
     * handover emits at most one RST wave.
     */
    private var lostResetDelivered: Boolean = false
    /** Serialises initial and broadcast interactive pushes to native. */
    private val interactiveLock = Any()
    /** Elapsed-realtime ms of the last native state observation (callback or refresh). */
    @Volatile private var lastStateRefreshAtMs: Long = 0L
    @Volatile private var activeEngine: ActiveEngine? = null
    /** Grows while the device sleeps; a long gap means the engine's flows are stale. */
    @Volatile private var lastSleepOffsetMs: Long = currentSleepOffset()

    private var tun: ParcelFileDescriptor? = null
    private var monitor: NetworkMonitor? = null
    /** Guarded by [stateLock]; the doze-exit receiver while the tunnel is up. */
    private var idleReceiver: BroadcastReceiver? = null
    private lateinit var notifications: VpnNotificationManager
    private val callbacks = RemoteCallbackList<IBeamStateCallback>()
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    /** Bounded cleanup pool so rapid profile switches do not serialize 2 s shutdowns. */
    private val cleanupThreadCounter = AtomicInteger(1)
    private val cleanupThreadFactory = ThreadFactory { runnable ->
        Thread(runnable, "beam-cleanup-${cleanupThreadCounter.getAndIncrement()}").apply {
            isDaemon = true
        }
    }
    private val cleanupExecutor: ExecutorService = ThreadPoolExecutor(
        2,
        2,
        60L,
        TimeUnit.SECONDS,
        LinkedBlockingQueue<Runnable>(MAX_PENDING_RELEASES),
        cleanupThreadFactory,
    )
    /** One reused daemon thread with a bounded queue for releases rejected by [cleanupExecutor]. */
    private val cleanupSpillExecutor: ExecutorService = ThreadPoolExecutor(
        1,
        1,
        60L,
        TimeUnit.SECONDS,
        LinkedBlockingQueue<Runnable>(MAX_PENDING_RELEASES),
        cleanupThreadFactory,
    )
    /** Queued releases that have not finished [releaseResources]; gates new detaches. */
    private val pendingReleases = AtomicInteger(0)

    /** Serialises state transitions and detach() against teardown(). */
    private val stateLock = Any()

    /**
     * Claims the [maybeRefreshStaleState] throttle slot: the stale check and
     * the timestamp update run as one step so concurrent binder polls cannot
     * both pass the check and double-refresh native state.
     */
    private val stateRefreshLock = Any()

    /** Serialises the blocking establish() calls; never held with [stateLock]. */
    private val establishLock = Any()

    /** Serialises [publishCurrentState] and `RemoteCallbackList` lifecycle across IO/binder/JNI threads. */
    private val callbackLock = Any()

    /**
     * Serialises the whole check -> native delivery -> applied-marker
     * sequence in [applyResolvedServerIp] so no concurrent switch job can
     * interleave a stale delivery between the check and the marker update.
     */
    private val serverIpApplyLock = Any()

    /**
     * Serialises every [setUnderlyingNetworks] reseat; generation checks run
     * inside it so a superseded switch cannot reseat after a newer one.
     */
    private val reseatUnderlyingLock = Any()

    /** Bumped by every connect()/disconnect()/onRevoke()/onDestroy(); stale attempts abort. */
    private val connectGeneration = AtomicLong(0L)
    /** Guarded by [stateLock]; bounded restart budget for an engine that exits on its own. */
    private val engineRetryBudget = VpnServiceDecisions.EngineRetryBudget(
        ENGINE_RETRY_BACKOFF_MS,
        ENGINE_RETRY_RESET_AFTER_MS,
    )
    /** Guarded by [stateLock]; [SystemClock.elapsedRealtime] when the engine became active. */
    private var connectedSinceMs = 0L
    /** Monotonic counter ordering concurrent network-switch re-resolutions. */
    private val networkSwitchGeneration = AtomicLong(0L)
    private var connectJob: Job? = null
    private var networkSwitchJob: Job? = null

    private val binder = object : IBeamVpnService.Stub() {
        override fun connect(profileId: String) {
            this@BeamVpnService.connect(profileId, allowActiveProfileSwitch = true)
        }

        override fun reconnect(profileId: String) {
            this@BeamVpnService.connect(
                profileId,
                forceReconnect = true,
                allowActiveProfileSwitch = true,
            )
        }

        override fun disconnect() {
            this@BeamVpnService.disconnect()
        }

        // Serves the cached snapshot in the common case, but heals missed
        // callbacks or backgrounded STATE_DEGRADED transitions at most once
        // every STATE_REFRESH_STALE_MS.
        override fun getState(): Int {
            this@BeamVpnService.maybeRefreshStaleState()
            return this@BeamVpnService.state
        }

        override fun getStateDetail(): String = this@BeamVpnService.stateDetail

        override fun getActiveProfileId(): String? = this@BeamVpnService.activeProfileId

        override fun getStateSnapshot(): VpnStateSnapshot {
            this@BeamVpnService.maybeRefreshStaleState()
            return synchronized(stateLock) {
                val snap = this@BeamVpnService.stateSnapshot
                VpnStateSnapshot(snap.state, snap.detail, this@BeamVpnService.activeProfileId)
            }
        }

        override fun getTelemetryJson(): String = this@BeamVpnService.pollTelemetry()

        override fun registerCallback(cb: IBeamStateCallback) {
            callbacks.register(cb)
        }

        override fun unregisterCallback(cb: IBeamStateCallback) {
            callbacks.unregister(cb)
        }
    }

    override fun onCreate() {
        super.onCreate()
        notifications = VpnNotificationManager(this)
    }

    /**
     * Always-on VPN binds with [SERVICE_INTERFACE] and needs the framework
     * binder; only the app binds to our own AIDL interface. Returning our
     * binder for the framework intent silently breaks Always-on VPN.
     */
    override fun onBind(intent: Intent?): IBinder? =
        if (intent?.action == SERVICE_INTERFACE) super.onBind(intent) else binder

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                // Capture stopGen on main immediately. disconnect() itself never
                // blocks: it detaches state under stateLock and hands nativeStop()
                // (up to 2 s) plus the TUN close to cleanupExecutor, and a stale
                // stop still cannot tear down a newer connect().
                val stopGen = connectGeneration.incrementAndGet()
                disconnect(expectedGen = stopGen)
            }
            // ACTION_START, null action, or SERVICE_INTERFACE (Always-on VPN): connect.
            else -> {
                if (intent?.getBooleanExtra(EXTRA_KEEP_ALIVE_ONLY, false) == true) {
                    val keepAliveGen = intent?.getLongExtra(EXTRA_GENERATION, -1L) ?: -1L
                    if (keepAliveGen != connectGeneration.get() || isStoppingState(state)) {
                        // The connect attempt that started this keep-alive request is
                        // gone or stopping. Satisfy the startForeground contract for
                        // the startForegroundService() call, then stop if nothing owns
                        // the service, so a delayed start cannot leave it headless.
                        when (promoteForeground(keepAliveGen)) {
                            ForegroundPromotion.CURRENT,
                            ForegroundPromotion.STALE,
                            -> Unit
                            ForegroundPromotion.STOPPING,
                            ForegroundPromotion.FAILED,
                            -> stopServiceIfIdle(startId = startId)
                        }
                    }
                    return START_NOT_STICKY
                }
                val startGen = connectGeneration.get()
                // startForegroundService() callers are killed when the foreground
                // notification is late, so post it before the profile lookup.
                if (state == VpnState.DISCONNECTED || state == VpnState.DISCONNECTING) {
                    // Serialised with releaseResources() under callbackLock so a
                    // concurrent teardown cannot remove the notification we just posted.
                    when (promoteForeground(startGen, startingFromStopped = true)) {
                        ForegroundPromotion.FAILED -> {
                            if (connectGeneration.get() == startGen) {
                                synchronized(stateLock) {
                                    updateStateLocked(
                                        VpnState.DISCONNECTED,
                                        getString(R.string.vpn_error_generic),
                                    )
                                }
                                publishCurrentState()
                                stopSelfResult(startId)
                            } else {
                                stopServiceIfIdle(startId)
                            }
                            return START_NOT_STICKY
                        }
                        ForegroundPromotion.STOPPING -> {
                            stopServiceIfIdle(startId = startId)
                            return START_NOT_STICKY
                        }
                        ForegroundPromotion.STALE -> return START_NOT_STICKY
                        ForegroundPromotion.CURRENT -> Unit
                    }
                }
                serviceScope.launch {
                    if (startGen != connectGeneration.get()) {
                        stopSelfIfIdle(startGen, startId)
                        return@launch
                    }
                    val id = intent?.getStringExtra(EXTRA_PROFILE_ID)
                        ?: runCatching {
                            EncryptedProfileStore(this@BeamVpnService).getActiveProfileId()
                        }.getOrNull()
                    if (startGen != connectGeneration.get()) {
                        stopSelfIfIdle(startGen, startId)
                        return@launch
                    }
                    if (id != null) {
                        connect(
                            id,
                            startId = startId,
                            allowActiveProfileSwitch = false,
                        )
                    } else {
                        // Nothing to connect to: stop instead of idling in foreground.
                        val released = synchronized(stateLock) {
                            if (startGen != connectGeneration.get()) return@launch
                            detachResources()
                        }
                        releaseResources(released)
                        synchronized(stateLock) {
                            if (startGen != connectGeneration.get()) return@launch
                            updateStateLocked(VpnState.DISCONNECTED, "")
                        }
                        // Always reconcile the placeholder CONNECTING notification
                        // posted before the profile lookup.
                        publishCurrentState()
                        synchronized(stateLock) {
                            if (startGen == connectGeneration.get()) {
                                stopSelfResult(startId)
                            }
                        }
                    }
                }
            }
        }
        // Never resurrect the service without an explicit start intent.
        return START_NOT_STICKY
    }

    /**
     * Starts a connect attempt. Never blocks the caller: everything slow
     * (Keystore, DNS, establish, JNI) runs on [serviceScope] so a quick
     * disconnect() can cancel it.
     *
     * Must stay non-suspending: the immediate-exit retry path invokes [connect]
     * from inside [connectJob] and relies on synchronous self-cancellation
     * completing through the new [connectJob] assignment.
     */
    private fun connect(
        profileId: String,
        retryGen: Long? = null,
        forceReconnect: Boolean = false,
        startId: Int? = null,
        allowActiveProfileSwitch: Boolean,
    ) {
        // Never detach an engine/TUN into a full cleanup queue: keeping the live
        // tunnel is better than pinning more descriptors and threads. The pool
        // queue itself stays the hard bound when two callers pass this check.
        if (!VpnServiceDecisions.canQueueRelease(pendingReleases.get(), MAX_PENDING_RELEASES)) {
            Log.w(TAG, "cleanup queue saturated; keeping the current tunnel")
            if (retryGen != null) {
                // Never strand CONNECTING behind a refused restart.
                disconnect(expectedGen = retryGen, detail = getString(R.string.vpn_error_native))
            } else {
                val changed = synchronized(stateLock) {
                    updateStateLocked(state, getString(R.string.vpn_error_generic))
                }
                if (changed) publishCurrentState()
            }
            return
        }
        // Explicit connects capture the selection they accepted before any
        // async work; retries/background connects never switch the selection.
        val expectedActiveId = if (allowActiveProfileSwitch) {
            runCatching { EncryptedProfileStore(this).getActiveProfileId() }
                .onFailure { Log.w(TAG, "failed to read active profile id", it) }
                .getOrNull()
        } else {
            null
        }
        val myGen: Long
        val keepOldTunnel: Boolean
        synchronized(stateLock) {
            if (retryGen != null) {
                // Bounded engine restart: only disconnect(), onRevoke(), onDestroy()
                // or a newer connect() can have bumped the generation since.
                if (connectGeneration.get() != retryGen) return
            } else {
                if (!forceReconnect &&
                    (pendingProfileId == profileId ||
                        (activeProfileId == profileId &&
                            (state == VpnState.CONNECTING || state == VpnState.CONNECTED ||
                                state == VpnState.DEGRADED)))
                ) {
                    return
                }
                // A user or external connect starts with a full restart budget.
                engineRetryBudget.reset()
            }
            myGen = connectGeneration.incrementAndGet()
            connectJob?.cancel()
            connectJob = null
            // Resolve/validate the new profile before detaching a healthy old
            // engine/TUN; runConnect swaps only after resolution succeeds.
            keepOldTunnel = activeEngine != null || tun != null
            // Track pending attempt separately so getActiveProfileId() only
            // publishes a profile once the tunnel is actually established.
            pendingProfileId = profileId
            if (!keepOldTunnel) {
                updateStateLocked(VpnState.CONNECTING, "")
            }
        }
        // Claim a started-service reference BEFORE startForeground() so API 34+
        // never sees startForeground() on a bound-only stopped service, and
        // unbinding MainActivity / TileService never tears down an active tunnel.
        // EXTRA_KEEP_ALIVE_ONLY prevents onStartCommand from re-entering connect().
        // Use startForegroundService() rather than startService(): on Android 12+,
        // startService() throws in the background even when an FGS exemption
        // applies (such as an active tunnel restarting itself or a TileService
        // start). If no exemption applies, startForegroundService() throws
        // ForegroundServiceStartNotAllowedException and abortConnect() cleans up.
        val keepAlive = runCatching {
            ContextCompat.startForegroundService(
                this,
                Intent(this, BeamVpnService::class.java)
                    .setAction(ACTION_START)
                    .putExtra(EXTRA_PROFILE_ID, profileId)
                    .putExtra(EXTRA_KEEP_ALIVE_ONLY, true)
                    .putExtra(EXTRA_GENERATION, myGen),
            )
        }
        if (keepAlive.isFailure) {
            Log.e(TAG, "startForegroundService failed", keepAlive.exceptionOrNull())
            abortConnect(myGen, startId, markError = true)
            return
        }
        when (promoteForeground(myGen)) {
            ForegroundPromotion.FAILED -> {
                abortConnect(myGen, startId, markError = true)
                return
            }
            ForegroundPromotion.STOPPING,
            ForegroundPromotion.STALE,
            -> {
                abortConnect(myGen, startId, markError = false)
                return
            }
            ForegroundPromotion.CURRENT -> Unit
        }
        publishCurrentState()
        synchronized(stateLock) {
            if (connectGeneration.get() == myGen) {
                connectJob = serviceScope.launch {
                    runConnect(
                        profileId,
                        myGen,
                        expectedActiveId,
                        allowActiveProfileSwitch,
                    )
                }
            }
        }
    }

    /**
     * Aborts a connect attempt that could not claim the foreground service.
     * Clears the pending profile, keeps any existing tunnel alive, and stops
     * the service when this attempt still owns an empty tunnel.
     */
    private fun abortConnect(myGen: Long, startId: Int?, markError: Boolean) {
        var changed = false
        var shouldStop = false
        synchronized(stateLock) {
            if (connectGeneration.get() == myGen) {
                val oldGeneration = activeEngine?.generation
                if (activeEngine != null && oldGeneration != null && oldGeneration != myGen &&
                    !connectGeneration.compareAndSet(myGen, oldGeneration)
                ) {
                    // A newer request took over concurrently; leave it alone.
                    return
                }
                pendingProfileId = null
                if (activeEngine == null && tun == null) {
                    if (markError) {
                        changed = updateStateLocked(
                            VpnState.DISCONNECTED,
                            getString(R.string.vpn_error_generic),
                        )
                    }
                    shouldStop = true
                }
            } else {
                shouldStop = activeEngine == null && tun == null &&
                    isStoppingState(stateSnapshot.state)
            }
        }
        if (changed) publishCurrentState()
        if (shouldStop) stopServiceIfIdle(startId)
    }

    private suspend fun runConnect(
        profileId: String,
        myGen: Long,
        expectedActiveId: String?,
        allowActiveProfileSwitch: Boolean,
    ) {
        var swapped = false
        try {
            val store = EncryptedProfileStore(this)
            val profile = store.getProfile(profileId)
                ?: throw IllegalArgumentException("unknown profile")
            val settings = SettingsStore(this).load()

            // Resolve before establish(): once the TUN is up, a platform lookup
            // could stall behind the new route. ServerResolver uses Android's
            // async DnsResolver + CancellationSignal so timeout cancels cleanly.
            // Every candidate rides along comma-joined (the same wire format
            // as the network-change notify): the initial `exclude_ips` and
            // Happy Eyeballs race cover the whole set from the first
            // connect, and `activeServerIp` below stores the joined string
            // so a same-set first network switch compares already-applied.
            val serverIp = if (SettingsValidator.isIpLiteral(profile.serverHost)) {
                profile.serverHost.trim().removePrefix("[").removeSuffix("]")
            } else {
                withTimeoutOrNull(RESOLVE_TIMEOUT_MS) {
                    ServerResolver.resolveAll(profile.serverHost, ipv4Only = true)
                        ?.joinToString(",")
                }?.takeIf { it.isNotEmpty() }
                    ?: throw DnsResolutionException("server host could not be resolved")
            }
            if (connectGeneration.get() != myGen) return
            // A profile deleted mid-resolve is caught by persistActiveProfileIdIfExists
            // post-establish instead of adding another store read before establish.

            val (dohUrl, dohFellBack) = VpnConfigBuilder.sanitizeDohUrl(settings.dohUrl)
            if (dohFellBack) Log.w(TAG, "invalid stored DoH URL; using the default")
            val tunDnsIpv4 = VpnConfigBuilder.tunDnsIpv4(profile.uri, dohUrl)

            // A bypass CIDR that covers the TUN /30 or active TUN DNS would leak DNS.
            val rawBypass = settings.bypassCidrs
            val bypass = VpnConfigBuilder.sanitizeBypassCidrs(
                rawBypass,
                allowIpv6 = Build.VERSION.SDK_INT >= 33,
                dnsIpv4 = tunDnsIpv4,
            )
            if (bypass.size != rawBypass.size) {
                Log.w(TAG, "dropped ${rawBypass.size - bypass.size} unsupported bypass CIDRs")
            }
            val configJson = VpnConfigBuilder.buildConfigJson(
                vlessUri = profile.uri,
                dohUrl = dohUrl,
                rejectQuic = settings.rejectQuic,
                serverIp = serverIp,
                maxTcpConnections = recommendedMaxTcpConnections(),
            )

            // Only detach the healthy old engine/TUN after the new profile has
            // validated and resolved; a failed resolve keeps the old tunnel up.
            val released = synchronized(stateLock) {
                if (connectGeneration.get() != myGen) return
                val detached = detachResources(keepForeground = true)
                pendingProfileId = profileId
                updateStateLocked(VpnState.CONNECTING, "")
                swapped = true
                detached
            }
            scheduleRelease(released)
            publishCurrentState()

            // Narrow establishLock: hold it only for establish(), release before
            // nativeStart() so onDestroy()/disconnect() on the main thread can never
            // ANR behind JNI startup while two attempts stay serialised.
            val pfd = synchronized(establishLock) {
                if (connectGeneration.get() != myGen) return
                buildTunBuilder(
                    bypass,
                    settings.treatAsUnmetered,
                    tunDnsIpv4,
                ).establish()
                    ?: throw IllegalStateException("establish() returned null")
            }
            // Re-check after blocking establish(): a concurrent disconnect/onRevoke/onDestroy
            // bumps connectGeneration, so abort before starting Rust.
            if (connectGeneration.get() != myGen) {
                runCatching { pfd.close() }
                return
            }
            val fd = pfd.detachFd()
            val handle = try {
                BeamNativeBridge.nativeStart(
                    fd, configJson, this,
                    object : NativeStateListener {
                        override fun onNativeStateChanged(s: Int, detail: String) {
                            // Ignore callbacks from a torn-down or superseded engine so
                            // teardown(keepForeground = true) never cancels the FGS notification.
                            var shouldDisconnect = false
                            val changed = synchronized(stateLock) {
                                if (myGen != connectGeneration.get()) return@synchronized false
                                val active = activeEngine
                                // Defer the synchronous CONNECTED push from inside nativeStart()
                                // until activeEngine and activeProfileId are published below.
                                if (active == null || myGen != active.generation) {
                                    return@synchronized false
                                }
                                if (s == VpnState.DISCONNECTED) {
                                    shouldDisconnect = true
                                    return@synchronized false
                                }
                                // Reserve stateDetail for user-facing errors, not raw state labels.
                                updateStateLocked(s, "", fromNative = true)
                            }
                            if (shouldDisconnect) {
                                // Unexpected engine exit (e.g. fatal TUN error).
                                serviceScope.launch { handleUnexpectedEngineExit(myGen) }
                                return
                            }
                            if (changed) publishCurrentState()
                        }
                    },
                )
            } catch (e: LinkageError) {
                // nativeStart was never entered, so Rust never took the fd:
                // closing it here is the only owner, exactly once. For any
                // post-entry throw, Rust's LinuxTun::from_detached_fd already
                // adopted and closed the fd on error.
                runCatching { ParcelFileDescriptor.adoptFd(fd).close() }
                throw e
            }

            var staleRelease: ReleasedResources? = null
            synchronized(stateLock) {
                if (!VpnServiceDecisions.adoptsHandle(connectGeneration.get(), myGen)) {
                    staleRelease = ReleasedResources(
                        handle = handle,
                        tun = pfd,
                        stopForeground = false,
                        generation = myGen,
                    )
                } else {
                    tun = pfd
                    activeEngine = ActiveEngine(handle, myGen)
                    activeProfileId = profileId
                    activeServerHost = profile.serverHost
                    activeServerIp = serverIp
                    connectedSinceMs = SystemClock.elapsedRealtime()
                    pendingProfileId = null
                }
            }
            if (staleRelease != null) {
                scheduleRelease(staleRelease!!)
                return
            }

            // Now that activeEngine and activeProfileId are published, query the
            // live state so CONNECTED reaches the UI with valid handle/profile.
            val liveState = BeamNativeBridge.nativeRefreshState(handle)
            if (liveState == VpnState.DISCONNECTED) {
                // An engine that exits immediately is a failure, not a user stop:
                // go through the bounded restart instead of a silent teardown.
                handleUnexpectedEngineExit(myGen)
                return
            }
            // Re-check generation and active handle under stateLock so a concurrent
            // onDestroy()/disconnect() cannot have CONNECTED re-posted after teardown.
            var liveChanged = false
            val stillOwner = synchronized(stateLock) {
                if (connectGeneration.get() == myGen && activeEngine?.handle == handle) {
                    liveChanged = updateStateLocked(liveState, "", fromNative = true)
                    true
                } else {
                    false
                }
            }
            if (!stillOwner) return
            if (liveChanged) publishCurrentState()

            val cm = getSystemService(ConnectivityManager::class.java)
            val newMonitor = installNetworkMonitor(cm, myGen)

            val keepMonitor = synchronized(stateLock) {
                if (connectGeneration.get() == myGen) {
                    monitor = newMonitor
                    true
                } else {
                    false
                }
            }
            if (!keepMonitor) {
                newMonitor?.stop()
                return
            }
            registerIdleExitReceiver(myGen)

            // Only persist active profile if this attempt still owns the tunnel,
            // the profile still exists, and the stored selection permits it:
            // explicit connects may switch an unchanged selection, while
            // retries/background connects only fill an empty selection or keep id.
            // Transient Keystore/I/O errors here are advisory and must not tear
            // down a healthy tunnel.
            if (connectGeneration.get() != myGen) return
            val persistResult = runCatching {
                store.persistActiveProfileIdIfExists(
                    profile.id,
                    expectedActiveId,
                    allowActiveProfileSwitch,
                ) { connectGeneration.get() == myGen }
            }.onFailure { Log.w(TAG, "failed to persist active profile id", it) }.getOrNull()
            if (persistResult == EncryptedProfileStore.ActiveProfilePersistResult.PROFILE_MISSING) {
                disconnect(expectedGen = myGen)
                return
            }
        } catch (c: CancellationException) {
            // A cancelling connect()/disconnect() owns the cleanup of whatever
            // was already established.
            throw c
        } catch (t: Throwable) {
            // Stale attempt: a newer connect() or disconnect() already owns the lifecycle.
            if (connectGeneration.get() != myGen) return
            // Throwable, not Exception: a missing or stale libbeam_android.so
            // surfaces as LinkageError/ExceptionInInitializerError.
            Log.e(TAG, "connect failed", t)
            if (!swapped) {
                // The old tunnel (if any) was never detached. Restore its
                // generation (CAS against any newer request) so its monitor,
                // idle receiver and native listener keep matching the active
                // tunnel instead of staying paused behind the failed attempt.
                var keptOld = false
                var staleAttempt = false
                synchronized(stateLock) {
                    val oldGeneration = activeEngine?.generation
                    if (oldGeneration != null) {
                        if (connectGeneration.compareAndSet(myGen, oldGeneration)) {
                            pendingProfileId = null
                            keptOld = true
                        } else {
                            staleAttempt = true
                        }
                    } else if (tun != null) {
                        if (connectGeneration.get() == myGen) {
                            pendingProfileId = null
                            keptOld = true
                        } else {
                            staleAttempt = true
                        }
                    } else {
                        if (connectGeneration.get() != myGen) {
                            staleAttempt = true
                        } else {
                            pendingProfileId = null
                            updateStateLocked(VpnState.DISCONNECTED, userFacingError(t))
                        }
                    }
                }
                if (keptOld) {
                    Log.w(TAG, "keeping existing tunnel after reconnect failure", t)
                    return
                }
                if (staleAttempt) return
                publishCurrentState()
                synchronized(stateLock) {
                    if (connectGeneration.get() == myGen) stopSelf()
                }
                return
            }
            val released = synchronized(stateLock) {
                if (connectGeneration.get() != myGen) return
                detachResources()
            }
            releaseResources(released)
            val errChanged = synchronized(stateLock) {
                if (connectGeneration.get() != myGen) return
                updateStateLocked(VpnState.DISCONNECTED, userFacingError(t))
            }
            if (errChanged) publishCurrentState()
            synchronized(stateLock) {
                if (connectGeneration.get() == myGen) {
                    stopSelf()
                }
            }
        }
    }

    /**
     * Builds and registers the physical-network callback, retrying a failed
     * registration a bounded number of times on the connect coroutine so that a
     * disconnect cancels it. Returns null when the tunnel must run without
     * monitoring; the caller still brings the tunnel up.
     */
    private suspend fun installNetworkMonitor(
        cm: ConnectivityManager,
        myGen: Long,
    ): NetworkMonitor? {
        var candidate: NetworkMonitor? = null
        val registered = VpnServiceDecisions.retryRegistration(NETWORK_MONITOR_RETRY_BACKOFF_MS) {
            val next = NetworkMonitor(
                cm,
                onInitialNetwork = { network, fingerprint ->
                    // Seed the reset baseline from this first observation so
                    // the immediate post-connect callbacks on the same network
                    // do not RST healthy flows. reseatUnderlyingNetworks
                    // rechecks the connect generation inside
                    // reseatUnderlyingLock, so a superseded attempt cannot
                    // reseat after a newer connect()/disconnect().
                    seedResetBaseline(network, fingerprint, myGen)
                    reseatUnderlyingNetworks(expectedGen = myGen)
                },
                onNetworkSwitch = { network, pathInterrupted, validationLossMs, fingerprint ->
                    if (connectGeneration.get() == myGen) {
                        synchronized(stateLock) {
                            if (connectGeneration.get() == myGen) {
                                val switchGen = networkSwitchGeneration.incrementAndGet()
                                networkSwitchJob?.cancel()
                                networkSwitchJob = serviceScope.launch {
                                    handleNetworkSwitch(
                                        network,
                                        myGen,
                                        switchGen,
                                        pathInterrupted,
                                        validationLossMs,
                                        fingerprint,
                                    )
                                }
                            }
                        }
                    }
                },
                onNetworkLost = {
                    if (connectGeneration.get() == myGen) {
                        synchronized(stateLock) {
                            if (connectGeneration.get() == myGen) {
                                val lostGen = networkSwitchGeneration.incrementAndGet()
                                networkSwitchJob?.cancel()
                                // Off the network callback thread: setUnderlyingNetworks()
                                // and the JNI call must never stall the framework callback.
                                networkSwitchJob = serviceScope.launch {
                                    // Both helpers recheck generations under
                                    // their locks; a superseded lost job does
                                    // neither. No baseline is recorded here, so
                                    // a suppressed/failed notify keeps the old
                                    // baseline, latches pendingReset inside
                                    // notifyNativeNetworkChange, and the next
                                    // callback redelivers the reset.
                                    reseatUnderlyingNetworks(myGen, lostGen)
                                    // Stamp the loss wave BEFORE the notify,
                                    // verified against both generations under
                                    // stateLock: a switch/doze decision that
                                    // preempts between the stamp and the
                                    // native call already sees the token and
                                    // coalesces its wave, so one handover
                                    // emits at most one RST wave and no stale
                                    // token survives the preemption.
                                    synchronized(stateLock) {
                                        if (VpnServiceDecisions.isSwitchCurrent(
                                                connectGeneration.get(),
                                                myGen,
                                                networkSwitchGeneration.get(),
                                                lostGen,
                                            )
                                        ) {
                                            lostResetDelivered = true
                                        }
                                    }
                                    val delivered =
                                        notifyNativeNetworkChange(myGen, lostGen)
                                    // A failed/suppressed notify delivered no
                                    // wave: clear the stamp (same connect and
                                    // lost generations only, so a newer loss
                                    // stamp is never erased) and let the
                                    // pendingReset latch inside the notify
                                    // redeliver on the next callback.
                                    if (!delivered) {
                                        synchronized(stateLock) {
                                            if (connectGeneration.get() == myGen &&
                                                networkSwitchGeneration.get() == lostGen
                                            ) {
                                                lostResetDelivered = false
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                },
            )
            candidate = next
            next.start().also { started -> if (!started) next.stop() }
        }
        if (!registered) {
            Log.w(TAG, "physical-network callback unavailable; continuing without monitoring")
            return null
        }
        return candidate
    }

    /**
     * Seeds the reset baseline from the initial network observation. Skips
     * empty-address/missing fingerprints (see
     * [VpnServiceDecisions.initialResetBaseline]); the monitor's
     * `TRANSPORT_VPN` guard already kept the tunnel's own network out. The
     * resolved-handle marker is deliberately NOT seeded: the pre-connect
     * server resolve in `runConnect` is not bound to this `Network`, so the
     * next switch callback must still resolve against it once.
     */
    private fun seedResetBaseline(
        network: Network,
        fingerprint: VpnServiceDecisions.NetworkFingerprint?,
        expectedGen: Long,
    ) {
        val baseline = VpnServiceDecisions.initialResetBaseline(
            network.networkHandle,
            fingerprint,
        ) ?: return
        synchronized(stateLock) {
            if (connectGeneration.get() != expectedGen) return
            lastResetNetworkHandle = baseline.handle
            lastResetFingerprint = baseline.fingerprint
            lastResetFingerprintUnknown = baseline.fingerprintUnknown
        }
    }

    /**
     * Live-refreshes native state on the caller's (IO) thread and returns the
     * live state, or null when no current engine exists. Must run before any
     * degraded-based switch/doze decision: `refresh_state` in Rust delivers
     * the transition through the state listener synchronously, and the caller
     * captures `isDegraded` from this BEFORE triggering a reset that may heal
     * the tunnel. Never called under [stateLock] (the listener takes it).
     */
    private fun refreshLiveState(expectedGen: Long): Int? {
        val handle = synchronized(stateLock) {
            if (connectGeneration.get() != expectedGen) return null
            activeEngine?.takeIf { it.generation == expectedGen }?.handle ?: return null
        }
        val live = runCatching { BeamNativeBridge.nativeRefreshState(handle) }
            .onFailure { Log.w(TAG, "nativeRefreshState failed", it) }
            .getOrNull() ?: return null
        val stillCurrent = synchronized(stateLock) {
            connectGeneration.get() == expectedGen && activeEngine?.handle == handle
        }
        if (!stillCurrent) return null
        lastStateRefreshAtMs = SystemClock.elapsedRealtime()
        return live
    }

    private fun recommendedMaxTcpConnections(): Int = runCatching {
        val am = getSystemService(ActivityManager::class.java)
        val info = ActivityManager.MemoryInfo()
        am.getMemoryInfo(info)
        VpnConfigBuilder.recommendedMaxTcpConnections(info.totalMem)
    }.getOrDefault(VpnConfigBuilder.DEFAULT_MAX_TCP_CONNECTIONS)

    private fun userFacingError(t: Throwable): String = when {
        t is IllegalArgumentException && t.message?.contains("profile", ignoreCase = true) == true ->
            getString(R.string.vpn_error_profile)
        t is DnsResolutionException ->
            getString(R.string.vpn_error_dns)
        t is IllegalStateException && t.message?.contains("establish()", ignoreCase = true) == true ->
            getString(R.string.vpn_error_consent)
        t is LinkageError || t is IllegalStateException ->
            getString(R.string.vpn_error_native)
        else -> getString(R.string.vpn_error_generic)
    }

    /** Builds the TUN parameters; the caller holds [establishLock] for establish(). */
    private fun buildTunBuilder(
        bypass: List<String>,
        treatAsUnmetered: Boolean,
        dnsServer: String,
    ): Builder =
        TunBuilder.configure(Builder(), packageName, bypass, treatAsUnmetered, dnsServer)

    /**
     * Doze freezes every flow without telling the engine. On leaving idle mode
     * after a long sleep, or when the tunnel is already degraded, reset the
     * engine's flows once. A fresh instance per connect keeps an old release
     * from unregistering the newer registration.
     */
    private fun newIdleExitReceiver(expectedGen: Long): BroadcastReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (connectGeneration.get() != expectedGen) return
            when (intent.action) {
                Intent.ACTION_SCREEN_OFF, Intent.ACTION_SCREEN_ON -> {
                    val interactive = intent.action == Intent.ACTION_SCREEN_ON
                    // Same lock as the initial push in registerIdleExitReceiver:
                    // a broadcast queued behind the initial read still lands
                    // after it instead of being overwritten by a stale read.
                    val deliveredInteractive = synchronized(interactiveLock) {
                        val handle = activeEngine
                            ?.takeIf { it.generation == expectedGen }?.handle
                            ?: return@synchronized false
                        runCatching { BeamNativeBridge.nativeSetInteractive(handle, interactive) }
                            .onFailure { Log.w(TAG, "nativeSetInteractive failed", it) }
                        true
                    }
                    if (!interactive || !deliveredInteractive) return
                    // Screen-on after a long sleep can leave the same stale
                    // flows idle-exit handles, and the broadcast usually
                    // arrives before (or instead of) the idle-mode change.
                    // Advance the offset here so a following idle-exit does
                    // not double-count the same sleep, then evaluate stale
                    // flows off the main thread.
                    val nowOffset = currentSleepOffset()
                    val sleepDelta = nowOffset - lastSleepOffsetMs
                    lastSleepOffsetMs = nowOffset
                    if (sleepDelta < DOZE_RECOVERY_MIN_SLEEP_MS &&
                        state != VpnState.DEGRADED && !pendingReset
                    ) {
                        return
                    }
                    handleDozeExit(expectedGen, sleepDelta)
                    return
                }
                PowerManager.ACTION_POWER_SAVE_MODE_CHANGED -> {
                    val power = getSystemService(PowerManager::class.java) ?: return
                    synchronized(interactiveLock) {
                        val handle = activeEngine
                            ?.takeIf { it.generation == expectedGen }?.handle
                            ?: return@synchronized
                        runCatching {
                            BeamNativeBridge.nativeSetBatterySaver(handle, power.isPowerSaveMode)
                        }.onFailure { Log.w(TAG, "nativeSetBatterySaver failed", it) }
                    }
                    return
                }
                PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED -> {}
                else -> return
            }
            val power = getSystemService(PowerManager::class.java) ?: return
            if (power.isDeviceIdleMode) return
            val nowOffset = currentSleepOffset()
            val sleepDelta = nowOffset - lastSleepOffsetMs
            lastSleepOffsetMs = nowOffset
            if (sleepDelta < DOZE_RECOVERY_MIN_SLEEP_MS &&
                state != VpnState.DEGRADED && !pendingReset
            ) {
                return
            }
            handleDozeExit(expectedGen, sleepDelta)
        }
    }

    /**
     * Evaluates stale flows after Doze/screen-on off the main thread.
     * Compares the live network against the last reset baseline: a long sleep
     * on the unchanged network keeps healthy flows instead of RSTing them,
     * while a degraded tunnel, a pending (undelivered) reset, or a
     * changed/unverifiable network still resets once.
     */
    private fun handleDozeExit(expectedGen: Long, sleepDeltaMs: Long) {
        serviceScope.launch {
            // Snapshot the switch generation at sample time: a concurrent
            // handleNetworkSwitch must win, so recheck it under stateLock
            // before advancing the baseline or notifying native.
            val expectedSwitchGen = networkSwitchGeneration.get()
            // Live-refresh before the degraded decision, and capture
            // degradation BEFORE any reset below can heal it.
            val liveState = refreshLiveState(expectedGen)
            if (liveState == VpnState.DISCONNECTED) return@launch
            val cm = getSystemService(ConnectivityManager::class.java)
            val active: Network? = cm?.activeNetwork
            // Same TRANSPORT_VPN guard as NetworkMonitor: the tunnel's own
            // network is never an underlying baseline. Treat it as
            // unverifiable (conservative reset) and store nothing.
            val isVpnNetwork = active != null && runCatching {
                cm?.getNetworkCapabilities(active)
                    ?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
            }.getOrDefault(false)
            val currentHandle: Long? = if (isVpnNetwork) null else active?.networkHandle
            val currentFingerprint = runCatching {
                if (active == null || isVpnNetwork) {
                    null
                } else {
                    cm?.getLinkProperties(active)?.let { lp ->
                        VpnServiceDecisions.NetworkFingerprint(
                            interfaceName = lp.interfaceName,
                            linkAddresses = lp.linkAddresses
                                .map { it.address }
                                .sortedBy { it.hostAddress ?: "" },
                            dnsServers = lp.dnsServers.sortedBy { it.hostAddress ?: "" },
                            routeSpecs = lp.routes.map { it.toString() }.sorted(),
                            mtu = lp.mtu,
                        )
                    }
                }
            }.getOrNull()
            val (shouldReset, suppressReset) = synchronized(stateLock) {
                if (!VpnServiceDecisions.isSwitchCurrent(
                        connectGeneration.get(),
                        expectedGen,
                        networkSwitchGeneration.get(),
                        expectedSwitchGen,
                    )
                ) {
                    return@synchronized false to false
                }
                val wasDegraded = liveState == VpnState.DEGRADED ||
                    stateSnapshot.state == VpnState.DEGRADED
                val needed = VpnServiceDecisions.dozeExitResetNeeded(
                    isDegraded = wasDegraded,
                    sleepMs = sleepDeltaMs,
                    minSleepMs = DOZE_RECOVERY_MIN_SLEEP_MS,
                    lastHandle = lastResetNetworkHandle,
                    lastFingerprint = lastResetFingerprint,
                    handle = currentHandle,
                    fingerprint = currentFingerprint,
                    lastFingerprintUnknown = lastResetFingerprintUnknown,
                    isVpnNetwork = isVpnNetwork,
                    pendingReset = pendingReset,
                )
                // Same loss->observation coalescing as the switch path:
                // a wave delivered on onNetworkLost before the sleep
                // satisfies a doze-exit reset for this handover. The
                // token is consumed by this decision either way.
                val alreadyDelivered = VpnServiceDecisions.handoverResetAlreadyDelivered(
                    lostResetDelivered,
                    pendingReset,
                    wasDegraded,
                )
                lostResetDelivered = false
                needed to (needed && alreadyDelivered)
            }
            // Advance the baseline only after a delivered reset (or when
            // no reset is needed, to record the fresh observation). A
            // suppressed/failed notify leaves the baseline untouched so
            // the next callback redelivers the reset. A VPN active
            // network is never stored as the baseline.
            val effectiveReset = shouldReset && !suppressReset
            val delivered = effectiveReset &&
                notifyNativeNetworkChange(expectedGen, expectedSwitchGen)
            if (!effectiveReset || delivered) {
                synchronized(stateLock) {
                    if (isSwitchCurrentNow(expectedGen, expectedSwitchGen) &&
                        !isVpnNetwork && currentHandle != null
                    ) {
                        val baseline = VpnServiceDecisions.advanceResetBaseline(
                            lastResetNetworkHandle,
                            lastResetFingerprint,
                            lastResetFingerprintUnknown,
                            currentHandle,
                            currentFingerprint,
                            resetApplied = (effectiveReset && delivered) || suppressReset,
                        )
                        lastResetNetworkHandle = baseline.handle
                        lastResetFingerprint = baseline.fingerprint
                        lastResetFingerprintUnknown = baseline.fingerprintUnknown
                    }
                }
            }
        }
    }

    private suspend fun registerIdleExitReceiver(expectedGen: Long) {
        val receiver = newIdleExitReceiver(expectedGen)
        lastSleepOffsetMs = currentSleepOffset()
        val filter = IntentFilter().apply {
            addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
            addAction(PowerManager.ACTION_POWER_SAVE_MODE_CHANGED)
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
        }
        // Bounded retry mirroring installNetworkMonitor, before falling back
        // to the non-interactive push below.
        val registered = VpnServiceDecisions.retryRegistration(IDLE_RECEIVER_RETRY_BACKOFF_MS) {
            runCatching {
                ContextCompat.registerReceiver(
                    this,
                    receiver,
                    filter,
                    ContextCompat.RECEIVER_NOT_EXPORTED,
                )
            }.onFailure { Log.w(TAG, "idle receiver registration failed", it) }
                .isSuccess
        }
        // Capture the live engine handle even when registration failed: the
        // initial interactivity push below must still reach native.
        val activeHandle = synchronized(stateLock) {
            if (connectGeneration.get() == expectedGen && activeEngine != null && idleReceiver == null) {
                if (registered) idleReceiver = receiver
                activeEngine?.handle
            } else {
                null
            }
        }
        if (activeHandle == null) {
            if (registered) runCatching { unregisterReceiver(receiver) }
            return
        }
        if (registered) {
            // Read isInteractive and push under interactiveLock, the same lock
            // the SCREEN_ON/OFF handler takes, so a fresher broadcast cannot
            // be overwritten by this initial read.
            synchronized(interactiveLock) {
                val interactive = runCatching {
                    getSystemService(PowerManager::class.java)?.isInteractive ?: true
                }.getOrDefault(true)
                runCatching { BeamNativeBridge.nativeSetInteractive(activeHandle, interactive) }
                    .onFailure { Log.w(TAG, "initial nativeSetInteractive failed", it) }
                val powerSaveMode = runCatching {
                    getSystemService(PowerManager::class.java)?.isPowerSaveMode ?: false
                }.getOrDefault(false)
                runCatching { BeamNativeBridge.nativeSetBatterySaver(activeHandle, powerSaveMode) }
                    .onFailure { Log.w(TAG, "initial nativeSetBatterySaver failed", it) }
            }
        } else {
            // Fail-safe: without SCREEN_OFF observations the engine must never
            // speculatively warm on screen-off, so report non-interactive.
            runCatching { BeamNativeBridge.nativeSetInteractive(activeHandle, false) }
                .onFailure { Log.w(TAG, "initial nativeSetInteractive failed", it) }
        }
    }

    /** Grows while the device sleeps: [SystemClock.elapsedRealtime] keeps counting in Doze. */
    private fun currentSleepOffset(): Long =
        SystemClock.elapsedRealtime() - SystemClock.uptimeMillis()

    private suspend fun handleNetworkSwitch(
        network: Network,
        expectedGen: Long,
        expectedSwitchGen: Long,
        pathInterrupted: Boolean = false,
        validationLossMs: Long? = null,
        observedFingerprint: VpnServiceDecisions.NetworkFingerprint? = null,
    ) {
        if (connectGeneration.get() != expectedGen || networkSwitchGeneration.get() != expectedSwitchGen) {
            return
        }
        // A short same-handle validation loss is a normal cellular flap: keep
        // healthy flows and only re-seat the underlying network. Prolonged or
        // unknown-duration interruptions still reset flows conservatively.
        val prolongedInterruption = VpnServiceDecisions.validationFlapNeedsReset(
            pathInterrupted,
            validationLossMs,
            VpnServiceDecisions.VALIDATION_FLAP_RESET_AFTER_MS,
        )
        // Live-refresh native state on this IO thread BEFORE the degraded
        // decision, and capture degradation before any reset below can heal
        // the tunnel: a same-handle degraded switch must still run the
        // bounded hostname re-resolve loop after its reset.
        val liveState = refreshLiveState(expectedGen)
        if (liveState == VpnState.DISCONNECTED) return
        // A debounced callback can fire without any real change (validation or
        // signal churn on the same network). Reseating the underlying network
        // is always safe, but RSTing every healthy flow is not: skip the native
        // reset when the network handle and link properties are unchanged, or
        // when `getLinkProperties()` transiently returns null.
        // Prefer the fingerprint the monitor already observed (no binder
        // re-fetch, no transient null); fetch only when none was supplied.
        val fingerprint = observedFingerprint ?: runCatching {
            getSystemService(ConnectivityManager::class.java)
                ?.getLinkProperties(network)
                ?.let { lp ->
                    VpnServiceDecisions.NetworkFingerprint(
                        interfaceName = lp.interfaceName,
                        linkAddresses = lp.linkAddresses
                            .map { it.address }
                            .sortedBy { it.hostAddress ?: "" },
                        dnsServers = lp.dnsServers.sortedBy { it.hostAddress ?: "" },
                        routeSpecs = lp.routes.map { it.toString() }.sorted(),
                        mtu = lp.mtu,
                    )
                }
        }.getOrNull()
        // Recheck the switch generation under stateLock, and keep resolve
        // tracking decoupled from the reset baseline: a callback needing no
        // reset may still need a (re)resolution. The baseline is NOT advanced
        // yet: a needed reset records it only after a delivered notify, so a
        // suppressed/failed notify is redelivered by the next callback.
        val (needsReset, needsResolve, suppressReset) = synchronized(stateLock) {
            if (!VpnServiceDecisions.isSwitchCurrent(
                    connectGeneration.get(),
                    expectedGen,
                    networkSwitchGeneration.get(),
                    expectedSwitchGen,
                )
            ) {
                return
            }
            // Captured before the reset below: live-refresh may have delivered
            // DEGRADED synchronously, and the snapshot may lag it.
            val wasDegraded = liveState == VpnState.DEGRADED ||
                stateSnapshot.state == VpnState.DEGRADED
            val needed = VpnServiceDecisions.networkResetNeeded(
                lastResetNetworkHandle,
                lastResetFingerprint,
                network.networkHandle,
                fingerprint,
                isDegraded = wasDegraded,
                lastFingerprintUnknown = lastResetFingerprintUnknown,
                pathInterrupted = prolongedInterruption,
                pendingReset = pendingReset,
            )
            val resolveNeeded = VpnServiceDecisions.needsServerResolve(
                lastResolvedNetworkHandle,
                network.networkHandle,
                isDegraded = wasDegraded,
            )
            // Coalesce loss -> switch: a wave already delivered on
            // onNetworkLost satisfies this handover's reset, so this
            // switch must not RST flows a second time. The token is
            // consumed by this decision either way (degraded/pending
            // still redeliver below); a superseded switch returns
            // above before consuming it.
            val alreadyDelivered = VpnServiceDecisions.handoverResetAlreadyDelivered(
                lostResetDelivered,
                pendingReset,
                wasDegraded,
            )
            lostResetDelivered = false
            Triple(needed, resolveNeeded, needed && alreadyDelivered)
        }
        // Reseat under reseatUnderlyingLock with the generation check inside
        // the lock immediately before the framework call.
        reseatUnderlyingNetworks(expectedGen, expectedSwitchGen)
        val effectiveNeedsReset = needsReset && !suppressReset
        val delivered = if (effectiveNeedsReset) {
            // Reset stale TCP flows from the old network now instead of leaving them
            // stalled until DNS resolves; server_ip is refreshed below when it changed.
            // notifyNativeNetworkChange rechecks both generations under stateLock.
            notifyNativeNetworkChange(expectedGen, expectedSwitchGen)
        } else {
            if (suppressReset) {
                Log.i(
                    TAG,
                    "handover reset already delivered on network loss; switch wave coalesced",
                )
            } else if (pathInterrupted && !prolongedInterruption) {
                Log.i(
                    TAG,
                    "brief validation flap (${validationLossMs} ms) kept flows without RST; reseating network",
                )
            } else {
                Log.i(TAG, "network callback with unchanged addresses; flows kept")
            }
            false
        }
        // Advance the baseline on a delivered reset (or a reset already
        // delivered on loss and coalesced here), or on a no-reset
        // observation to record its fingerprint; never before delivery.
        if (!effectiveNeedsReset || delivered) {
            synchronized(stateLock) {
                if (isSwitchCurrentNow(expectedGen, expectedSwitchGen)) {
                    val baseline = VpnServiceDecisions.advanceResetBaseline(
                        lastResetNetworkHandle,
                        lastResetFingerprint,
                        lastResetFingerprintUnknown,
                        network.networkHandle,
                        fingerprint,
                        resetApplied = (effectiveNeedsReset && delivered) || suppressReset,
                    )
                    lastResetNetworkHandle = baseline.handle
                    lastResetFingerprint = baseline.fingerprint
                    lastResetFingerprintUnknown = baseline.fingerprintUnknown
                }
            }
        }
        if (!needsResolve) return
        val host = activeServerHost ?: return
        if (SettingsValidator.isIpLiteral(host)) {
            markServerResolved(expectedGen, expectedSwitchGen, network.networkHandle)
            return
        }
        // The marker string carries the whole comma-separated candidate
        // list: applyResolvedServerIp compares it opaquely and the native
        // side parses every entry into its Happy Eyeballs candidate set.
        val firstIp = withTimeoutOrNull(RESOLVE_TIMEOUT_MS) {
            ServerResolver.resolveAll(host, ipv4Only = true, network = network)?.joinToString(",")
        }?.takeIf { it.isNotEmpty() }
        if (connectGeneration.get() != expectedGen || networkSwitchGeneration.get() != expectedSwitchGen) {
            return
        }
        if (firstIp != null && applyResolvedServerIp(expectedGen, expectedSwitchGen, firstIp)) {
            markServerResolved(expectedGen, expectedSwitchGen, network.networkHandle)
            return
        }
        // Unresolved, or delivery failed while this switch is still current:
        // fall into the bounded backoff loop (re-resolve + re-apply) instead
        // of giving up. A superseded switch exits here or in the loop checks.
        if (!isSwitchCurrentNow(expectedGen, expectedSwitchGen)) return
        for (backoffMs in NETWORK_SWITCH_RESOLVE_BACKOFF_MS) {
            delay(backoffMs)
            if (connectGeneration.get() != expectedGen ||
                networkSwitchGeneration.get() != expectedSwitchGen
            ) {
                return
            }
            val retriedIp = withTimeoutOrNull(RESOLVE_TIMEOUT_MS) {
                ServerResolver.resolveAll(host, ipv4Only = true, network = network)?.joinToString(",")
            }?.takeIf { it.isNotEmpty() }
            if (connectGeneration.get() != expectedGen ||
                networkSwitchGeneration.get() != expectedSwitchGen
            ) {
                return
            }
            if (retriedIp != null) {
                if (applyResolvedServerIp(expectedGen, expectedSwitchGen, retriedIp)) {
                    markServerResolved(expectedGen, expectedSwitchGen, network.networkHandle)
                    return
                }
                if (!isSwitchCurrentNow(expectedGen, expectedSwitchGen)) return
                // Delivery failed while still current: continue the bounded
                // loop to re-resolve and re-apply after the next backoff.
            }
        }
        // Resolve failed after bounded retries: leave lastResolvedNetworkHandle
        // untouched so the next callback for this handle resolves again.
    }

    /** Advances the resolved marker under [stateLock] only while this switch is current. */
    private fun markServerResolved(expectedGen: Long, expectedSwitchGen: Long, handle: Long) {
        synchronized(stateLock) {
            if (!VpnServiceDecisions.isSwitchCurrent(
                    connectGeneration.get(),
                    expectedGen,
                    networkSwitchGeneration.get(),
                    expectedSwitchGen,
                )
            ) {
                return
            }
            lastResolvedNetworkHandle = VpnServiceDecisions.resolvedHandleAfterResolve(
                lastResolvedNetworkHandle,
                handle,
                succeeded = true,
            )
        }
    }

    /**
     * Pokes the engine with a new server address only when it changed for this
     * generation. The whole check -> native delivery -> applied-marker
     * sequence runs under [serverIpApplyLock], so no concurrent switch job
     * can interleave a stale delivery. A delivered IP is always recorded in
     * the marker (so the marker equals what native holds) even when this
     * switch was superseded during the call; false then only withholds
     * resolved-marking from the caller. Returns true only when this switch
     * is still current (including the unchanged-IP case), so the caller may
     * advance the resolved marker.
     */
    private fun applyResolvedServerIp(
        expectedGen: Long,
        expectedSwitchGen: Long,
        serverIp: String,
    ): Boolean {
        synchronized(serverIpApplyLock) {
            var handle: Long? = null
            var genCurrent = false
            var alreadyApplied = false
            var markerAtEntry: String? = null
            synchronized(stateLock) {
                handle = activeEngine?.handle
                genCurrent = VpnServiceDecisions.mayNotifyNetworkChange(
                    connectGeneration.get(),
                    activeEngine?.generation,
                    expectedGen,
                ) && networkSwitchGeneration.get() == expectedSwitchGen &&
                    handle != null
                alreadyApplied = VpnServiceDecisions.serverIpAlreadyApplied(
                    activeServerIp,
                    serverIp,
                )
                markerAtEntry = activeServerIp
            }
            val entryDecision = VpnServiceDecisions.serverIpApplyDecision(
                alreadyApplied = alreadyApplied,
                genCurrent = genCurrent,
                nativeDelivered = false,
                supersededDuring = false,
                resolvedIp = serverIp,
                currentMarkerIp = markerAtEntry,
            )
            if (!entryDecision.deliver) {
                // Already-applied candidates need no native call, but a
                // latched pending path reset still owes one redelivery
                // (see the delivered path below).
                val redeliver = synchronized(stateLock) {
                    VpnServiceDecisions.shouldRedeliverPendingPathReset(
                        candidateApplied = entryDecision.markResolved,
                        pendingReset = pendingReset,
                        stillCurrent = genCurrent,
                    )
                }
                if (redeliver) notifyNativeNetworkChange(expectedGen, expectedSwitchGen)
                return entryDecision.markResolved
            }
            val engineHandle = handle ?: return false
            val delivered = try {
                // Candidate-only update: serverIp may be a comma-separated
                // candidate list; the native parser accepts a single IP in
                // the same field. This bumps only the candidate epoch, so
                // post-handover re-resolution cannot fire a second RST
                // wave after the handover's path reset. False means native
                // holds no live engine for this handle.
                BeamNativeBridge.nativeUpdateServerIps(engineHandle, serverIp)
            } catch (t: Throwable) {
                Log.w(TAG, "nativeUpdateServerIps failed", t)
                false
            }
            // Record the outcome under stateLock. When native delivered, the
            // marker advances to the delivered IP even if this switch was
            // superseded during the call (marker == native), while
            // markResolved stays false so the superseding switch owns the
            // resolved marking. The marker is written only while the
            // delivering engine is still active; after a handle change the
            // new engine owns the marker via its adopt/detach path. A failed
            // delivery retains the marker, so a retry redelivers the IP.
            var markResolved = false
            var redeliverPendingReset = false
            synchronized(stateLock) {
                val sameEngine = activeEngine?.handle == engineHandle
                val stillCurrent = sameEngine &&
                    VpnServiceDecisions.mayNotifyNetworkChange(
                        connectGeneration.get(),
                        activeEngine?.generation,
                        expectedGen,
                    ) && networkSwitchGeneration.get() == expectedSwitchGen
                val decision = VpnServiceDecisions.serverIpApplyDecision(
                    alreadyApplied = alreadyApplied,
                    genCurrent = genCurrent,
                    nativeDelivered = delivered,
                    supersededDuring = !stillCurrent,
                    resolvedIp = serverIp,
                    currentMarkerIp = activeServerIp,
                )
                if (sameEngine) {
                    activeServerIp = decision.markerIp
                }
                markResolved = decision.markResolved
                // A candidate-only delivery is NOT itself a path reset and
                // must not discharge a latched pendingReset by implication.
                // But on a stable network no further switch/doze callback
                // may ever arrive to redeliver it, so a successful apply
                // while still current makes exactly one explicit path-notify
                // attempt below; that notify (not the candidate update) is
                // what clears the latch on success.
                redeliverPendingReset =
                    VpnServiceDecisions.shouldRedeliverPendingPathReset(
                        candidateApplied = delivered,
                        pendingReset = pendingReset,
                        stillCurrent = stillCurrent,
                    )
            }
            if (redeliverPendingReset) {
                notifyNativeNetworkChange(expectedGen, expectedSwitchGen)
            }
            return markResolved
        }
    }

    private data class ReleasedResources(
        val handle: Long,
        val tun: ParcelFileDescriptor?,
        val monitor: NetworkMonitor? = null,
        val idleReceiver: BroadcastReceiver? = null,
        val stopForeground: Boolean,
        val generation: Long,
    )

    /** True when [releaseResources] has anything to do. */
    private val ReleasedResources.hasWork: Boolean
        get() = handle != 0L || tun != null || monitor != null || idleReceiver != null ||
            stopForeground

    /** Bounded engine restart after the native engine exited on its own. */
    private data class EngineRetry(
        val profileId: String,
        val attempt: Int,
        val backoffMs: Long,
        val released: ReleasedResources,
    )

    private fun stopSelfIfIdle(expectedGen: Long, startId: Int) {
        var stop = false
        synchronized(stateLock) {
            if (connectGeneration.get() != expectedGen && state == VpnState.DISCONNECTED) {
                stop = true
            }
        }
        if (!stop) return
        publishCurrentState()
        synchronized(stateLock) {
            if (connectGeneration.get() != expectedGen && state == VpnState.DISCONNECTED) {
                stopSelfResult(startId)
            }
        }
    }

    private fun disconnect(expectedGen: Long? = null, detail: String = "") {
        val myGen = if (expectedGen != null) {
            if (connectGeneration.get() != expectedGen) return
            expectedGen
        } else {
            // Bump first: an in-flight connect() must not establish behind our back.
            connectGeneration.incrementAndGet()
        }
        val released: ReleasedResources
        val disconnectingChanged: Boolean
        synchronized(stateLock) {
            if (connectGeneration.get() != myGen) return
            connectJob?.cancel()
            connectJob = null
            disconnectingChanged = if (state != VpnState.DISCONNECTED) {
                updateStateLocked(VpnState.DISCONNECTING, "")
            } else {
                false
            }
            released = detachResources()
        }
        if (disconnectingChanged) publishCurrentState()
        // Release native engine (up to 2 s shutdown) and TUN off the caller's
        // binder thread so UI/tile toggles never stall behind nativeStop().
        scheduleRelease(released) { finalizeDisconnect(myGen, detail) }
    }

    private fun finalizeDisconnect(myGen: Long, detail: String = "") {
        val changed = synchronized(stateLock) {
            if (connectGeneration.get() == myGen) {
                if (state != VpnState.DISCONNECTED) {
                    updateStateLocked(VpnState.DISCONNECTED, detail)
                } else {
                    false
                }
            } else {
                false
            }
        }
        if (changed) publishCurrentState()
        synchronized(stateLock) {
            if (connectGeneration.get() == myGen) {
                stopSelf()
            }
        }
    }

    override fun onRevoke() {
        val stopGen = connectGeneration.incrementAndGet()
        // Same non-blocking teardown as ACTION_STOP: state is cleared under
        // stateLock and nativeStop() runs on cleanupExecutor.
        disconnect(expectedGen = stopGen)
    }

    override fun onDestroy() {
        connectGeneration.incrementAndGet()
        serviceScope.cancel()
        val released = synchronized(stateLock) {
            connectJob?.cancel()
            connectJob = null
            detachResources()
        }
        // Never run nativeStop() (up to 2 s) synchronously on the main thread.
        scheduleRelease(released)
        // Graceful shutdown (not shutdownNow) so queued engine releases finish
        // nativeStop() + tun.close() off the main thread.
        cleanupExecutor.shutdown()
        cleanupSpillExecutor.shutdown()
        synchronized(callbackLock) {
            destroyed = true
            callbacks.kill()
        }
        super.onDestroy()
    }

    private fun scheduleRelease(
        released: ReleasedResources,
        onDone: (() -> Unit)? = null,
    ) {
        if (!released.hasWork) {
            onDone?.invoke()
            return
        }
        // Counted here and only here: this is the only point that fills the queue,
        // so [pendingReleases] stays exact even when a release is rejected.
        pendingReleases.incrementAndGet()
        val task = Runnable {
            try {
                releaseResources(released)
            } finally {
                pendingReleases.decrementAndGet()
                onDone?.invoke()
            }
        }
        if (cleanupExecutor.isShutdown) {
            spillRelease(task)
            return
        }
        runCatching { cleanupExecutor.execute(task) }.onFailure { spillRelease(task) }
    }

    /**
     * Absorbs a release the bounded cleanup queue rejected on one reused daemon
     * thread instead of a new thread per call. A last-resort thread still covers
     * the post-[onDestroy] case, where it is bounded by a single lifecycle.
     */
    private fun spillRelease(task: Runnable) {
        val executed = !cleanupSpillExecutor.isShutdown &&
            runCatching { cleanupSpillExecutor.execute(task) }.isSuccess
        if (executed) return
        Log.e(TAG, "cleanup executors are shut down; releasing on a last-resort thread")
        Thread(task, "beam-cleanup-fallback").apply {
            isDaemon = true
        }.start()
    }

    /**
     * Detaches the TUN and engine handle under [stateLock] without blocking on
     * native shutdown so main-thread lifecycle calls cannot ANR behind the lock.
     */
    private fun detachResources(keepForeground: Boolean = false): ReleasedResources {
        networkSwitchGeneration.incrementAndGet()
        networkSwitchJob?.cancel()
        networkSwitchJob = null
        val oldMonitor = monitor
        monitor = null
        oldMonitor?.markStopped()
        val oldIdleReceiver = idleReceiver
        idleReceiver = null
        pendingProfileId = null
        activeProfileId = null
        activeServerHost = null
        activeServerIp = null
        lastResetNetworkHandle = null
        lastResetFingerprint = null
        lastResetFingerprintUnknown = false
        lastResolvedNetworkHandle = null
        pendingReset = false
        lostResetDelivered = false
        connectedSinceMs = 0L
        val h = activeEngine?.handle ?: 0L
        activeEngine = null
        val pfd = tun
        tun = null
        return ReleasedResources(
            handle = h,
            tun = pfd,
            monitor = oldMonitor,
            idleReceiver = oldIdleReceiver,
            stopForeground = !keepForeground,
            generation = connectGeneration.get(),
        )
    }

    private fun releaseResources(released: ReleasedResources) {
        released.monitor?.unregister()
        released.idleReceiver?.let { receiver ->
            runCatching { unregisterReceiver(receiver) }
        }
        if (released.handle != 0L) {
            try {
                BeamNativeBridge.nativeStop(released.handle)
            } catch (t: Throwable) {
                Log.w(TAG, "nativeStop failed", t)
            }
        }
        try {
            released.tun?.close()
        } catch (_: Throwable) {
        }
        // Only remove the foreground notification if no newer connect() superseded
        // this teardown; callbackLock orders this against startForeground().
        if (released.stopForeground) {
            synchronized(callbackLock) {
                if (VpnServiceDecisions.mayStopForeground(connectGeneration.get(), released.generation)) {
                    runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
                        .onSuccess { lastNotifiedState = VpnState.DISCONNECTED }
                }
            }
        }
    }

    /**
     * The native engine exited without a user disconnect. Restart it a bounded
     * number of times with a short backoff while the foreground service stays
     * up, then fall back to a full teardown.
     */
    private suspend fun handleUnexpectedEngineExit(myGen: Long) {
        val retry = synchronized(stateLock) {
            if (connectGeneration.get() != myGen || destroyed) return
            val profileId = activeProfileId ?: return
            // A tunnel that stayed up long enough earns a fresh retry budget.
            val now = SystemClock.elapsedRealtime()
            engineRetryBudget.resetIfStable(connectedSinceMs, now)
            val backoffMs = engineRetryBudget.nextDelayMs()
            if (backoffMs == null) {
                null
            } else {
                val attempt = engineRetryBudget.recordAttempt()
                // Release the dead engine and TUN, but keep the notification up.
                val released = detachResources(keepForeground = true)
                updateStateLocked(VpnState.CONNECTING, "")
                EngineRetry(profileId, attempt, backoffMs, released)
            }
        } ?: run {
            // Restart budget exhausted: surface why the tunnel is gone.
            disconnect(expectedGen = myGen, detail = getString(R.string.vpn_error_native))
            return
        }
        Log.i(TAG, "engine exited; retry ${retry.attempt} in ${retry.backoffMs} ms")
        publishCurrentState()
        scheduleRelease(retry.released)
        delay(retry.backoffMs)
        // connect() re-checks myGen under stateLock, so a user disconnect(),
        // onRevoke(), onDestroy() or a newer connect() cancels this retry.
        connect(retry.profileId, retryGen = myGen, allowActiveProfileSwitch = false)
    }

    private fun pollTelemetry(): String {
        val active = activeEngine ?: return "{}"
        val json = try {
            // nativePollTelemetry() already runs refresh_state() in Rust and
            // invokes NativeStateListener on transitions, avoiding a second JSON parse here.
            BeamNativeBridge.nativePollTelemetry(active.handle) ?: "{}"
        } catch (t: Throwable) {
            Log.w(TAG, "telemetry poll failed", t)
            "{}"
        }
        // The engine may have been detached/replaced during the poll: a stale
        // engine's counters must not be presented as the current tunnel's.
        return if (activeEngine?.handle == active.handle) json else "{}"
    }

    /** True only while both generations still match [expectedGen]/[expectedSwitchGen]. */
    private fun isSwitchCurrentNow(expectedGen: Long, expectedSwitchGen: Long): Boolean =
        VpnServiceDecisions.isSwitchCurrent(
            connectGeneration.get(),
            expectedGen,
            networkSwitchGeneration.get(),
            expectedSwitchGen,
        )

    /**
     * Re-seats the underlying networks under [reseatUnderlyingLock], checking
     * generation currency inside the lock immediately before the call, so a
     * superseded switch/lost job cannot reseat after a newer one. With a
     * null [expectedSwitchGen] only the connect generation is checked (the
     * initial-network site has no switch generation). Always passes null:
     * Beam never calls Network.bindSocket(), so pinning a Network[] freezes
     * the engine on a stale transport across 5G/Wi-Fi handoffs; null lets
     * AOSP resolve the live system default network on every capability
     * update. Returns false when superseded, when the framework call threw,
     * or when setUnderlyingNetworks() returned false.
     */
    private fun reseatUnderlyingNetworks(
        expectedGen: Long,
        expectedSwitchGen: Long? = null,
    ): Boolean {
        synchronized(reseatUnderlyingLock) {
            val current = if (expectedSwitchGen == null) {
                connectGeneration.get() == expectedGen
            } else {
                isSwitchCurrentNow(expectedGen, expectedSwitchGen)
            }
            if (!current) return false
            val applied = VpnServiceDecisions.applyUnderlyingNetworks<Network> { networks ->
                runCatching { setUnderlyingNetworks(networks) }
                    .onFailure { Log.w(TAG, "setUnderlyingNetworks failed", it) }
                    .getOrDefault(false)
            }
            if (!applied) {
                Log.w(TAG, "setUnderlyingNetworks(null) refused; continuing without pinning")
            }
            return applied
        }
    }

    /**
     * Notifies native of a network change (flow reset) for the expected
     * generations. Returns true only when the native call was actually
     * delivered; callers must advance the reset baseline only on true so a
     * suppressed or failed notify is redelivered by the next callback.
     * A failed/suppressed notify latches [pendingReset]; a delivered one
     * clears it.
     */
    private fun notifyNativeNetworkChange(
        expectedGen: Long,
        expectedSwitchGen: Long? = null,
    ): Boolean {
        val handle = synchronized(stateLock) {
            val sameConnectGen = connectGeneration.get() == expectedGen
            if (!VpnServiceDecisions.mayNotifyNetworkChange(
                    connectGeneration.get(),
                    activeEngine?.generation,
                    expectedGen,
                ) || (expectedSwitchGen != null &&
                    networkSwitchGeneration.get() != expectedSwitchGen)
            ) {
                // Superseded within the same tunnel generation: the reset is
                // still owed, so latch it for the next callback instead of
                // dropping it. Never leak a zombie latch onto a successor tunnel.
                if (sameConnectGen) pendingReset = true
                return false
            }
            activeEngine?.handle ?: run {
                pendingReset = true
                return false
            }
        }
        return try {
            BeamNativeBridge.nativeNotifyNetworkChangeWithServerIp(handle, null)
            synchronized(stateLock) {
                val stillCurrent = connectGeneration.get() == expectedGen &&
                    activeEngine?.handle == handle
                if (stillCurrent) {
                    pendingReset = false
                    true
                } else {
                    false
                }
            }
        } catch (t: Throwable) {
            Log.w(TAG, "nativeNotifyNetworkChange failed", t)
            synchronized(stateLock) {
                if (connectGeneration.get() == expectedGen) pendingReset = true
            }
            false
        }
    }

    /** Refreshes native state at most once per [STATE_REFRESH_STALE_MS] on binder polls. */
    private fun maybeRefreshStaleState() {
        val current = activeEngine ?: return
        // Claim the throttle slot atomically: check-and-stamp under one lock
        // so concurrent binder polls cannot both pass and double-refresh.
        val claimed = synchronized(stateRefreshLock) {
            val now = SystemClock.elapsedRealtime()
            if (!VpnServiceDecisions.isStateRefreshStale(
                    lastStateRefreshAtMs,
                    now,
                    STATE_REFRESH_STALE_MS,
                )
            ) {
                false
            } else {
                lastStateRefreshAtMs = now
                true
            }
        }
        if (!claimed) return
        val liveState = runCatching { BeamNativeBridge.nativeRefreshState(current.handle) }.getOrNull()
            ?: return
        if (liveState == VpnState.DISCONNECTED) {
            // Never apply DISCONNECTED directly here: route through the
            // bounded restart/teardown path, matching the native callback.
            // Recheck the captured handle first: the engine may have been
            // detached/replaced while the refresh was in flight, and a stale
            // handle must not tear down its successor.
            val stillCurrent = synchronized(stateLock) {
                activeEngine?.handle == current.handle &&
                    connectGeneration.get() == current.generation
            }
            if (stillCurrent) {
                serviceScope.launch { handleUnexpectedEngineExit(current.generation) }
            }
            return
        }
        val changed = synchronized(stateLock) {
            if (activeEngine?.handle != current.handle) return@synchronized false
            if (stateSnapshot.state == liveState) return@synchronized false
            updateStateLocked(liveState, "", fromNative = true)
        }
        if (changed) publishCurrentState()
    }

    /**
     * Updates [stateSnapshot] while holding [stateLock]; call [publishCurrentState] outside.
     * Only native observations advance the refresh baseline: Kotlin-originated
     * transitions must not postpone the next native refresh by another 5 s.
     */
    private fun updateStateLocked(s: Int, detail: String, fromNative: Boolean = false): Boolean {
        val prev = stateSnapshot
        val changed = (s != prev.state) || (detail != prev.detail)
        if (changed) stateSnapshot = StateSnapshot(s, detail)
        if (fromNative) lastStateRefreshAtMs = SystemClock.elapsedRealtime()
        return changed
    }

    /**
     * Starts the foreground notification for an attempt that already called
     * startForegroundService(). Android 12+ kills the service if startForeground
     * is skipped, so it always runs here first; the generation and stopping
     * state are rechecked before and after to detect a superseding request.
     */
    private fun promoteForeground(
        expectedGen: Long,
        startingFromStopped: Boolean = false,
    ): ForegroundPromotion {
        var outcome = ForegroundPromotion.CURRENT
        synchronized(callbackLock) {
            val snap = stateSnapshot
            val wasCurrent = connectGeneration.get() == expectedGen && !destroyed &&
                (startingFromStopped || !isStoppingState(snap.state))
            val buildState = if (startingFromStopped && isStoppingState(snap.state)) {
                VpnState.CONNECTING
            } else {
                snap.state
            }
            val buildDetail = if (buildState == snap.state) snap.detail else ""
            val promoted = runCatching {
                startForeground(
                    VpnNotificationManager.NOTIFICATION_ID,
                    notifications.build(buildState, buildDetail),
                )
            }
            if (promoted.isFailure) {
                Log.e(TAG, "startForeground failed", promoted.exceptionOrNull())
                outcome = ForegroundPromotion.FAILED
            } else {
                lastNotifiedState = buildState
                val currentSnap = stateSnapshot
                val currentGen = connectGeneration.get()
                val sameGen = currentGen == expectedGen
                val stateStopping = isStoppingState(currentSnap.state) || destroyed
                if (wasCurrent && sameGen && !destroyed &&
                    (startingFromStopped || !stateStopping)
                ) {
                    outcome = ForegroundPromotion.CURRENT
                } else if (destroyed ||
                    (stateStopping && (!startingFromStopped || !sameGen))
                ) {
                    runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
                    lastNotifiedState = VpnState.DISCONNECTED
                    outcome = ForegroundPromotion.STOPPING
                } else {
                    // Superseded by a newer active attempt/tunnel: align the
                    // notification with the snapshot that now owns it.
                    if (currentSnap.state != lastNotifiedState) {
                        lastNotifiedState = currentSnap.state
                        if (currentSnap.state == VpnState.DISCONNECTED) {
                            notifications.cancel()
                        } else {
                            notifications.notify(currentSnap.state, currentSnap.detail)
                        }
                    }
                    outcome = ForegroundPromotion.STALE
                }
            }
        }
        return outcome
    }

    /** Stops the service only when no tunnel or active attempt owns it. */
    private fun stopServiceIfIdle(startId: Int? = null) {
        synchronized(stateLock) {
            if (activeEngine != null || tun != null) return
            if (!isStoppingState(stateSnapshot.state) && !destroyed) return
            if (startId != null) {
                stopSelfResult(startId)
            } else {
                stopSelf()
            }
        }
    }

    /**
     * Publishes the latest [stateSnapshot] to AIDL callbacks on state/detail
     * changes and always reconciles the notification when its state differs
     * from the last posted state under [callbackLock], never while holding
     * [stateLock]. Reading a single immutable volatile snapshot inside
     * [callbackLock] avoids torn pairs and preserves transition order when
     * threads release [stateLock] concurrently.
     */
    private fun publishCurrentState() {
        synchronized(callbackLock) {
            if (destroyed) return
            val snap = stateSnapshot
            val s = snap.state
            val detail = snap.detail
            val stateChanged = VpnServiceDecisions.shouldPublishCallbacks(
                s,
                detail,
                lastPublishedState,
                lastPublishedDetail,
            )
            if (stateChanged) {
                lastPublishedState = s
                lastPublishedDetail = detail
                val n = callbacks.beginBroadcast()
                try {
                    for (i in 0 until n) {
                        try {
                            callbacks.getBroadcastItem(i).onStateChanged(s, detail)
                        } catch (_: Exception) {
                        }
                    }
                } finally {
                    callbacks.finishBroadcast()
                }
            }
            // Notification ONLY on state transitions not already posted (e.g. by startForeground).
            // Reconcile even when callbacks were unchanged: a stale startForeground or rapid
            // toggle can differ from lastPublishedState while state/detail match the cache.
            if (VpnServiceDecisions.shouldReconcileNotification(s, lastNotifiedState)) {
                lastNotifiedState = s
                if (s == VpnState.DISCONNECTED) {
                    notifications.cancel()
                } else {
                    notifications.notify(s, detail)
                }
            }
        }
    }
}
