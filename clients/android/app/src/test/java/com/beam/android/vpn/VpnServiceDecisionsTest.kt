package com.beam.android.vpn

import com.beam.android.vpn.VpnServiceDecisions.PhysicalNetworkEvent
import java.net.InetAddress
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnServiceDecisionsTest {

    /** The engine restart backoff the service passes in. */
    private val backoffMs = longArrayOf(2_000L, 5_000L)

    /** The uptime after which the service grants a fresh retry budget. */
    private val resetAfterMs = 30_000L

    @Test
    fun `a handle is adopted only by the current generation`() {
        assertTrue(VpnServiceDecisions.adoptsHandle(7L, 7L))
        // A stale attempt must release the handle instead of adopting it.
        assertFalse(VpnServiceDecisions.adoptsHandle(8L, 7L))
    }

    @Test
    fun `retry backoff stops after two attempts`() {
        assertEquals(2_000L, VpnServiceDecisions.retryBackoffMs(0, backoffMs))
        assertEquals(5_000L, VpnServiceDecisions.retryBackoffMs(1, backoffMs))
        assertNull(VpnServiceDecisions.retryBackoffMs(2, backoffMs))
    }

    @Test
    fun `a fresh retry budget needs thirty seconds of uptime`() {
        assertFalse(VpnServiceDecisions.resetsRetryBudget(1_000L, 30_999L, resetAfterMs))
        assertTrue(VpnServiceDecisions.resetsRetryBudget(1_000L, 31_000L, resetAfterMs))
        // Zero uptime means the tunnel never became active.
        assertFalse(VpnServiceDecisions.resetsRetryBudget(0L, 60_000L, resetAfterMs))
    }

    @Test
    fun `a teardown stops the notification only for the current generation`() {
        assertTrue(VpnServiceDecisions.mayStopForeground(4L, 4L))
        // A newer connect() superseded this teardown.
        assertFalse(VpnServiceDecisions.mayStopForeground(5L, 4L))
    }

    @Test
    fun `network change applies only when both service and active engine match expected generation`() {
        assertTrue(VpnServiceDecisions.mayNotifyNetworkChange(7L, 7L, 7L))
        // A newer connect() superseded the callback's generation.
        assertFalse(VpnServiceDecisions.mayNotifyNetworkChange(8L, 8L, 7L))
        // Engine has not been adopted yet or was detached.
        assertFalse(VpnServiceDecisions.mayNotifyNetworkChange(7L, null, 7L))
        // Active engine belongs to a different generation.
        assertFalse(VpnServiceDecisions.mayNotifyNetworkChange(7L, 6L, 7L))
    }

    @Test
    fun `notification reconciles even when callbacks are unchanged`() {
        assertFalse(
            VpnServiceDecisions.shouldPublishCallbacks(VpnState.CONNECTED, "", VpnState.CONNECTED, ""),
        )
        assertTrue(
            VpnServiceDecisions.shouldPublishCallbacks(VpnState.CONNECTED, "x", VpnState.CONNECTED, ""),
        )
        // A stale startForeground posted CONNECTING while state was already
        // DISCONNECTED: the next publish must still cancel the notification.
        assertTrue(
            VpnServiceDecisions.shouldReconcileNotification(
                VpnState.DISCONNECTED,
                VpnState.CONNECTING,
            ),
        )
        assertFalse(
            VpnServiceDecisions.shouldReconcileNotification(
                VpnState.CONNECTED,
                VpnState.CONNECTED,
            ),
        )
    }

    @Test
    fun `the active physical network handle rejects null and VPN networks`() {
        assertEquals(7L, VpnServiceDecisions.physicalNetworkHandle(7L, activeIsVpn = false))
        assertNull(VpnServiceDecisions.physicalNetworkHandle(null, activeIsVpn = false))
        assertNull(VpnServiceDecisions.physicalNetworkHandle(7L, activeIsVpn = true))
        assertNull(VpnServiceDecisions.physicalNetworkHandle(null, activeIsVpn = true))
    }

    @Test
    fun `physical 5g loss debounces loss and return switches instead of being ignored`() {
        // The self-excluded Beam UID sees the live physical handle (5G) as active.
        val live = VpnServiceDecisions.physicalNetworkHandle(7L, activeIsVpn = false)
        assertEquals(7L, live)
        // Capability callback for the live physical network takes the same-network path.
        assertEquals(
            PhysicalNetworkEvent.SAME_NETWORK,
            VpnServiceDecisions.physicalNetworkEvent(
                callbackLost = false,
                callbackHandle = 7L,
                activeHandle = live,
                activeIsVpn = false,
                lastHandle = 7L,
            ),
        )
        // 5G drops: the activeNetwork lookup becomes null, so the lost callback
        // must drive onNetworkLost instead of being dropped as a VPN callback.
        assertEquals(
            PhysicalNetworkEvent.DEBOUNCE_LOSS,
            VpnServiceDecisions.physicalNetworkEvent(
                callbackLost = true,
                callbackHandle = 7L,
                activeHandle = null,
                activeIsVpn = false,
                lastHandle = 7L,
            ),
        )
        // A VPN network surfacing as active is also rejected as no physical network.
        assertEquals(
            PhysicalNetworkEvent.DEBOUNCE_LOSS,
            VpnServiceDecisions.physicalNetworkEvent(
                callbackLost = true,
                callbackHandle = 7L,
                activeHandle = 7L,
                activeIsVpn = true,
                lastHandle = 7L,
            ),
        )
        // After loss clears the tracked handle, 5G returning (new handle 8) is a
        // switch to the live physical network rather than an ignored VPN callback.
        assertEquals(
            PhysicalNetworkEvent.SWITCH_TO_ACTIVE,
            VpnServiceDecisions.physicalNetworkEvent(
                callbackLost = false,
                callbackHandle = 8L,
                activeHandle = VpnServiceDecisions.physicalNetworkHandle(8L, activeIsVpn = false),
                activeIsVpn = false,
                lastHandle = null,
            ),
        )
        // Subsequent capability updates on the returned network are same-network.
        assertEquals(
            PhysicalNetworkEvent.SAME_NETWORK,
            VpnServiceDecisions.physicalNetworkEvent(
                callbackLost = false,
                callbackHandle = 8L,
                activeHandle = 8L,
                activeIsVpn = false,
                lastHandle = 8L,
            ),
        )
    }

    @Test
    fun `physical network events ignore secondary callbacks and follow live handoffs`() {
        // Secondary cellular available/lost while Wi-Fi remains active is ignored.
        assertEquals(
            PhysicalNetworkEvent.IGNORE,
            VpnServiceDecisions.physicalNetworkEvent(
                callbackLost = false,
                callbackHandle = 8L,
                activeHandle = 7L,
                activeIsVpn = false,
                lastHandle = 7L,
            ),
        )
        assertEquals(
            PhysicalNetworkEvent.IGNORE,
            VpnServiceDecisions.physicalNetworkEvent(
                callbackLost = true,
                callbackHandle = 8L,
                activeHandle = 7L,
                activeIsVpn = false,
                lastHandle = 7L,
            ),
        )
        // Wi-Fi lost after activeNetwork already moved to cellular switches to it.
        assertEquals(
            PhysicalNetworkEvent.SWITCH_TO_ACTIVE,
            VpnServiceDecisions.physicalNetworkEvent(
                callbackLost = true,
                callbackHandle = 7L,
                activeHandle = 8L,
                activeIsVpn = false,
                lastHandle = 7L,
            ),
        )
        // A stale active lookup still naming the lost tracked network honors the loss.
        assertEquals(
            PhysicalNetworkEvent.DEBOUNCE_LOSS,
            VpnServiceDecisions.physicalNetworkEvent(
                callbackLost = true,
                callbackHandle = 7L,
                activeHandle = 7L,
                activeIsVpn = false,
                lastHandle = 7L,
            ),
        )
        // Already-lost state does not fire a duplicate loss on later lost callbacks.
        assertEquals(
            PhysicalNetworkEvent.IGNORE,
            VpnServiceDecisions.physicalNetworkEvent(
                callbackLost = true,
                callbackHandle = 7L,
                activeHandle = null,
                activeIsVpn = false,
                lastHandle = null,
            ),
        )
        // A VPN active network is never adopted on a non-loss callback.
        assertEquals(
            PhysicalNetworkEvent.IGNORE,
            VpnServiceDecisions.physicalNetworkEvent(
                callbackLost = false,
                callbackHandle = 7L,
                activeHandle = 7L,
                activeIsVpn = true,
                lastHandle = null,
            ),
        )
    }

    @Test
    fun `underlying networks are always cleared to null and the framework result is checked`() {
        var calls = 0
        var received: Array<String>? = null
        val accepted = VpnServiceDecisions.applyUnderlyingNetworks<String> { networks ->
            calls += 1
            received = networks
            true
        }
        assertEquals(1, calls)
        assertNull(received)
        assertTrue(accepted)
        // A refused framework call is surfaced as false so the service can log it.
        val refused = VpnServiceDecisions.applyUnderlyingNetworks<String> { networks ->
            assertNull(networks)
            false
        }
        assertFalse(refused)
    }

    @Test
    fun `the retry budget counts attempts and then stops`() {
        val budget = VpnServiceDecisions.EngineRetryBudget(backoffMs, resetAfterMs)
        assertEquals(2_000L, budget.nextDelayMs())
        assertEquals(1, budget.recordAttempt())
        assertEquals(5_000L, budget.nextDelayMs())
        assertEquals(2, budget.recordAttempt())
        assertNull(budget.nextDelayMs())
        // Thirty seconds of uptime grants a fresh budget.
        budget.resetIfStable(1_000L, 31_000L)
        assertEquals(2_000L, budget.nextDelayMs())
        budget.recordAttempt()
        // A user connect resets it too.
        budget.reset()
        assertEquals(2_000L, budget.nextDelayMs())
    }

    @Test
    fun `the cleanup queue refuses a release only when it is full`() {
        assertTrue(VpnServiceDecisions.canQueueRelease(0, 8))
        assertTrue(VpnServiceDecisions.canQueueRelease(7, 8))
        // An unbounded queue accepted both; a bounded one must refuse them.
        assertFalse(VpnServiceDecisions.canQueueRelease(8, 8))
        assertFalse(VpnServiceDecisions.canQueueRelease(9, 8))
    }

    @Test
    fun `a failed registration is retried and then reported`() = runBlocking {
        val backoffMs = longArrayOf(1L, 1L)
        var attempts = 0
        // The old start() swallowed the failure and kept the tunnel unmonitored.
        assertFalse(
            VpnServiceDecisions.retryRegistration(backoffMs) {
                attempts += 1
                false
            },
        )
        assertEquals(backoffMs.size + 1, attempts)

        attempts = 0
        assertTrue(
            VpnServiceDecisions.retryRegistration(backoffMs) {
                attempts += 1
                attempts == 2
            },
        )
        assertEquals(2, attempts)

        attempts = 0
        assertTrue(VpnServiceDecisions.retryRegistration(backoffMs) { attempts += 1; true })
        assertEquals(1, attempts)
    }

    @Test
    fun `a network reset is needed only on a real network or link-address change`() {
        val v4A = InetAddress.getByName("192.0.2.10")
        val v4B = InetAddress.getByName("192.0.2.11")
        val dns1 = InetAddress.getByName("1.1.1.1")
        val dns2 = InetAddress.getByName("8.8.8.8")
        fun fp(
            addrs: List<InetAddress> = listOf(v4A),
            dns: List<InetAddress> = listOf(dns1),
            routes: List<String> = listOf("0.0.0.0/0 -> 192.0.2.1"),
            iface: String? = "wlan0",
            mtu: Int = 1500,
        ) = VpnServiceDecisions.NetworkFingerprint(iface, addrs, dns, routes, mtu)

        val base = fp()
        // No baseline yet: the first observation resets, even if LinkProperties is null.
        assertTrue(VpnServiceDecisions.networkResetNeeded(null, null, 7L, base))
        assertTrue(VpnServiceDecisions.networkResetNeeded(null, null, 7L, null))
        // Transient null LinkProperties lookup on the SAME handle never resets healthy flows.
        assertFalse(VpnServiceDecisions.networkResetNeeded(7L, base, 7L, null))
        // A different handle ALWAYS resets, even when LinkProperties lookup fails transiently.
        assertTrue(VpnServiceDecisions.networkResetNeeded(7L, base, 8L, null))
        // Same network handle with unchanged or grown addresses keeps flows.
        assertFalse(VpnServiceDecisions.networkResetNeeded(7L, base, 7L, fp()))
        assertFalse(
            VpnServiceDecisions.networkResetNeeded(7L, base, 7L, fp(addrs = listOf(v4A, v4B))),
        )
        // A new handle always resets, even with identical properties.
        assertTrue(VpnServiceDecisions.networkResetNeeded(7L, base, 8L, fp()))
        // Same handle but a lost address resets.
        assertTrue(VpnServiceDecisions.networkResetNeeded(7L, base, 7L, fp(addrs = emptyList())))
        assertTrue(
            VpnServiceDecisions.networkResetNeeded(
                7L, fp(addrs = listOf(v4A, v4B)), 7L, fp(addrs = listOf(v4B)),
            ),
        )
        // Same handle with DNS, route, or MTU-only churn keeps flows: common
        // 5G <-> 4G changes must not RST every healthy TCP/XUDP flow.
        assertFalse(VpnServiceDecisions.networkResetNeeded(7L, base, 7L, fp(dns = listOf(dns2))))
        assertFalse(
            VpnServiceDecisions.networkResetNeeded(
                7L, base, 7L, fp(routes = listOf("0.0.0.0/0 -> 192.0.2.254")),
            ),
        )
        assertFalse(VpnServiceDecisions.networkResetNeeded(7L, base, 7L, fp(mtu = 1400)))
        assertFalse(
            VpnServiceDecisions.networkResetNeeded(
                7L,
                base,
                7L,
                fp(
                    dns = listOf(dns2),
                    routes = listOf("0.0.0.0/0 -> 192.0.2.254"),
                    mtu = 1400,
                ),
            ),
        )
        // Same handle with an interface change resets.
        assertTrue(VpnServiceDecisions.networkResetNeeded(7L, base, 7L, fp(iface = "rmnet0")))
        // Same handle with an IPv4 address replacement resets.
        assertTrue(VpnServiceDecisions.networkResetNeeded(7L, base, 7L, fp(addrs = listOf(v4B))))
    }

    @Test
    fun `tracked callback fast path skips snapshots only for same handle and validation state`() {
        assertTrue(
            VpnServiceDecisions.isTrackedNetworkCallback(
                callbackHandle = 7L,
                lastHandle = 7L,
                callbackValidated = true,
                trackedValidated = true,
            ),
        )
        assertTrue(
            VpnServiceDecisions.isTrackedNetworkCallback(
                callbackHandle = 7L,
                lastHandle = 7L,
                callbackValidated = false,
                trackedValidated = false,
            ),
        )
        // Link-properties callbacks carry no capability observation.
        assertTrue(
            VpnServiceDecisions.isTrackedNetworkCallback(
                callbackHandle = 7L,
                lastHandle = 7L,
                callbackValidated = null,
                trackedValidated = true,
            ),
        )
        assertTrue(
            VpnServiceDecisions.isTrackedNetworkCallback(
                callbackHandle = 7L,
                lastHandle = 7L,
                callbackValidated = null,
                trackedValidated = false,
            ),
        )
        // Real physical switches and validation transitions still inspect the
        // live active network.
        assertFalse(
            VpnServiceDecisions.isTrackedNetworkCallback(
                callbackHandle = 8L,
                lastHandle = 7L,
                callbackValidated = true,
                trackedValidated = true,
            ),
        )
        assertFalse(
            VpnServiceDecisions.isTrackedNetworkCallback(
                callbackHandle = 7L,
                lastHandle = null,
                callbackValidated = true,
                trackedValidated = true,
            ),
        )
        assertFalse(
            VpnServiceDecisions.isTrackedNetworkCallback(
                callbackHandle = 7L,
                lastHandle = 7L,
                callbackValidated = false,
                trackedValidated = true,
            ),
        )
        assertFalse(
            VpnServiceDecisions.isTrackedNetworkCallback(
                callbackHandle = 7L,
                lastHandle = 7L,
                callbackValidated = true,
                trackedValidated = false,
            ),
        )
    }

    @Test
    fun `a lost link address resets only when flows cannot keep using one`() {
        val v4A = InetAddress.getByName("192.0.2.10")
        val v4B = InetAddress.getByName("192.0.2.11")
        val v6A = InetAddress.getByName("2001:db8:1:1::a")
        val v6B = InetAddress.getByName("2001:db8:1:1::b")
        val v6Renumbered = InetAddress.getByName("2001:db8:2:2::a")
        val linkLocal6 = InetAddress.getByName("fe80::1")
        val linkLocal4 = InetAddress.getByName("169.254.1.1")

        // The first observation only records a baseline.
        assertFalse(VpnServiceDecisions.linkChangeNeedsReset(null, listOf(v4A)))
        assertFalse(VpnServiceDecisions.linkChangeNeedsReset(emptyList(), emptyList()))
        // Additions, an unchanged set and link-local churn must never reset.
        assertFalse(VpnServiceDecisions.linkChangeNeedsReset(listOf(v4A), listOf(v4A, v4B)))
        assertFalse(VpnServiceDecisions.linkChangeNeedsReset(listOf(v4A), listOf(v4A)))
        assertFalse(
            VpnServiceDecisions.linkChangeNeedsReset(
                listOf(v4A, linkLocal6, linkLocal4),
                listOf(v4A),
            ),
        )
        // One address left in the same /64 is temporary-address rotation.
        assertFalse(VpnServiceDecisions.linkChangeNeedsReset(listOf(v6A, v6B), listOf(v6B)))
        // Adding an IPv6 prefix is not a loss.
        assertFalse(VpnServiceDecisions.linkChangeNeedsReset(listOf(v6A), listOf(v6A, v6Renumbered)))
        // Losing the last address of a /64, an IPv6 renumbering, every address gone,
        // and any IPv4 removal or replacement must reset.
        assertTrue(VpnServiceDecisions.linkChangeNeedsReset(listOf(v6A, v6B), emptyList()))
        assertTrue(VpnServiceDecisions.linkChangeNeedsReset(listOf(v6A), listOf(v6Renumbered)))
        assertTrue(VpnServiceDecisions.linkChangeNeedsReset(listOf(v4A), emptyList()))
        assertTrue(VpnServiceDecisions.linkChangeNeedsReset(listOf(v4A, v4B), listOf(v4B)))
        assertTrue(VpnServiceDecisions.linkChangeNeedsReset(listOf(v4A), listOf(v4B)))
        assertTrue(VpnServiceDecisions.linkChangeNeedsReset(listOf(v4A), listOf(v6A)))
    }

    @Test
    fun `a degraded tunnel always resets network flows`() {
        val v4A = InetAddress.getByName("192.0.2.10")
        val dns1 = InetAddress.getByName("1.1.1.1")
        val base = VpnServiceDecisions.NetworkFingerprint(
            "wlan0",
            listOf(v4A),
            listOf(dns1),
            listOf("0.0.0.0/0 -> 192.0.2.1"),
            1500,
        )
        // Identical handle and fingerprint still reset while DEGRADED.
        assertTrue(VpnServiceDecisions.networkResetNeeded(7L, base, 7L, base, isDegraded = true))
        // ... even when the LinkProperties lookup transiently failed.
        assertTrue(VpnServiceDecisions.networkResetNeeded(7L, base, 7L, null, isDegraded = true))
        // Without degradation the identical baseline keeps flows.
        assertFalse(VpnServiceDecisions.networkResetNeeded(7L, base, 7L, base))
    }

    @Test
    fun `a validation flap forces a reset on the same handle and fingerprint`() {
        val base = fp()
        val grace = VpnServiceDecisions.VALIDATION_FLAP_RESET_AFTER_MS
        // validated -> unvalidated -> validated on one handle: identical
        // handle/fingerprint, but the path was interrupted mid-window. A loss
        // at or beyond the grace (or of unknown duration) resets as before.
        assertTrue(
            VpnServiceDecisions.networkResetNeeded(
                7L,
                base,
                7L,
                base,
                pathInterrupted = VpnServiceDecisions.validationFlapNeedsReset(
                    pathInterrupted = true,
                    validationLossMs = grace,
                    graceMs = grace,
                ),
            ),
        )
        assertTrue(
            VpnServiceDecisions.networkResetNeeded(
                7L,
                base,
                7L,
                base,
                pathInterrupted = VpnServiceDecisions.validationFlapNeedsReset(
                    pathInterrupted = true,
                    validationLossMs = null,
                    graceMs = grace,
                ),
            ),
        )
        // Even a transiently null fingerprint lookup cannot suppress it.
        assertTrue(
            VpnServiceDecisions.networkResetNeeded(7L, base, 7L, null, pathInterrupted = true),
        )
        // Without the flap the identical baseline keeps flows.
        assertFalse(VpnServiceDecisions.networkResetNeeded(7L, base, 7L, base))
    }

    @Test
    fun `a brief validation flap keeps flows on the same handle`() {
        val base = fp()
        val grace = VpnServiceDecisions.VALIDATION_FLAP_RESET_AFTER_MS
        // A same-handle validation loss shorter than the grace is a transient
        // flap: the gate filters it out so no flow reset is requested.
        for (lossMs in listOf(0L, 1L, 4_999L)) {
            val interrupted = VpnServiceDecisions.validationFlapNeedsReset(
                pathInterrupted = true,
                validationLossMs = lossMs,
                graceMs = grace,
            )
            assertFalse("lossMs=$lossMs must be treated as brief", interrupted)
            assertFalse(
                VpnServiceDecisions.networkResetNeeded(
                    7L,
                    base,
                    7L,
                    base,
                    pathInterrupted = interrupted,
                ),
            )
        }
        // Same handle with a transiently null fingerprint lookup keeps flows.
        assertFalse(
            VpnServiceDecisions.networkResetNeeded(7L, base, 7L, null, pathInterrupted = false),
        )
        // A baseline recorded with an unknown fingerprint also keeps flows
        // when the flap was brief (only the first valid fingerprint is skipped).
        assertFalse(
            VpnServiceDecisions.networkResetNeeded(
                7L,
                null,
                7L,
                base,
                lastFingerprintUnknown = true,
                pathInterrupted = false,
            ),
        )
        // Boundary: exactly at the grace the interruption is prolonged.
        val atBoundary = VpnServiceDecisions.validationFlapNeedsReset(
            pathInterrupted = true,
            validationLossMs = 5_000L,
            graceMs = grace,
        )
        assertTrue(atBoundary)
        assertTrue(
            VpnServiceDecisions.networkResetNeeded(
                7L,
                base,
                7L,
                base,
                pathInterrupted = atBoundary,
            ),
        )
    }

    @Test
    fun `validationFlapNeedsReset gates brief flaps and resets prolonged or unknown losses`() {
        val grace = VpnServiceDecisions.VALIDATION_FLAP_RESET_AFTER_MS
        assertEquals(5_000L, grace)
        // An uninterrupted path never resets here, whatever the duration.
        assertFalse(VpnServiceDecisions.validationFlapNeedsReset(false, null, grace))
        assertFalse(VpnServiceDecisions.validationFlapNeedsReset(false, 0L, grace))
        assertFalse(VpnServiceDecisions.validationFlapNeedsReset(false, 5_000L, grace))
        assertFalse(VpnServiceDecisions.validationFlapNeedsReset(false, Long.MAX_VALUE, grace))
        // An unknown duration on an interrupted path is conservative: reset.
        assertTrue(VpnServiceDecisions.validationFlapNeedsReset(true, null, grace))
        // Brief losses stay under the grace; the boundary and above reset.
        assertFalse(VpnServiceDecisions.validationFlapNeedsReset(true, 0L, grace))
        assertFalse(VpnServiceDecisions.validationFlapNeedsReset(true, 4_999L, grace))
        assertTrue(VpnServiceDecisions.validationFlapNeedsReset(true, 5_000L, grace))
        assertTrue(VpnServiceDecisions.validationFlapNeedsReset(true, Long.MAX_VALUE, grace))
        // Negative durations are clamped to 0 at the clock and stay brief.
        assertFalse(VpnServiceDecisions.validationFlapNeedsReset(true, -1L, grace))
        assertFalse(VpnServiceDecisions.validationFlapNeedsReset(true, Long.MIN_VALUE, grace))
        // A zero grace resets on any measured or unknown interruption.
        assertTrue(VpnServiceDecisions.validationFlapNeedsReset(true, 0L, 0L))
        assertTrue(VpnServiceDecisions.validationFlapNeedsReset(true, -1L, 0L))
        assertTrue(VpnServiceDecisions.validationFlapNeedsReset(true, null, 0L))
    }

    @Test
    fun `validation loss state times the loss across repeated unvalidated callbacks`() {
        var state = VpnServiceDecisions.ValidationLossState(lastValidated = true)
        val lost = state.observe(validated = false, nowMs = 1_000L)
        assertTrue(lost != null)
        assertFalse(lost!!.emitSwitch)
        state = lost.next
        assertTrue(state.lost)
        assertEquals(1_000L, state.lostAtMs)

        // Repeated unvalidated callbacks must not overwrite the start stamp.
        val stillUnvalidated = state.observe(validated = false, nowMs = 2_500L)!!
        assertFalse(stillUnvalidated.emitSwitch)
        state = stillUnvalidated.next
        assertTrue(state.lost)
        assertEquals(1_000L, state.lostAtMs)

        val regained = state.observe(validated = true, nowMs = 6_000L)!!
        assertTrue(regained.emitSwitch)
        assertTrue(regained.pathInterrupted)
        assertEquals(5_000L, regained.validationLossMs)
        assertFalse(regained.next.lost)
        assertNull(regained.next.lostAtMs)
        assertTrue(regained.next.lastValidated)
        // Already validated: no switch callback.
        assertNull(regained.next.observe(validated = true, nowMs = 7_000L))
        // Starting unvalidated and gaining validation is a plain switch.
        val first = VpnServiceDecisions.ValidationLossState()
            .observe(validated = true, nowMs = 10_000L)!!
        assertTrue(first.emitSwitch)
        assertFalse(first.pathInterrupted)
        assertNull(first.validationLossMs)
    }

    @Test
    fun `validation loss state reports unknown duration when the start stamp was cleared`() {
        // `onLost` clears the stamp while keeping the latched loss flag; a
        // same-handle revalidation then reports an unknown duration.
        val latched = VpnServiceDecisions.ValidationLossState(lost = true, lostAtMs = null)
        val regained = latched.observe(validated = true, nowMs = 10_000L)!!
        assertTrue(regained.emitSwitch)
        assertTrue(regained.pathInterrupted)
        assertNull(regained.validationLossMs)
        assertFalse(regained.next.lost)
        assertNull(regained.next.lostAtMs)
    }

    @Test
    fun `pending switch coalescing keeps an unknown validation loss sticky`() {
        val fpA = VpnServiceDecisions.NetworkFingerprint(
            interfaceName = "wlan0",
            linkAddresses = emptyList(),
            dnsServers = emptyList(),
            routeSpecs = emptyList(),
            mtu = 1500,
        )
        val fpB = fpA.copy(interfaceName = "rmnet0")

        // Unknown duration followed by a measured brief loss in the same
        // debounce window must stay unknown (conservative reset), not downgrade.
        var pending = VpnServiceDecisions.PendingNetworkSwitch()
        pending = pending.merge(
            pathInterrupted = true,
            validationLossMs = null,
            fingerprint = null,
        )
        assertTrue(pending.pathInterrupted)
        assertTrue(pending.validationLossUnknown)
        assertNull(pending.reportedValidationLossMs())
        pending = pending.merge(
            pathInterrupted = true,
            validationLossMs = 50L,
            fingerprint = fpA,
        )
        assertTrue(pending.pathInterrupted)
        assertTrue(pending.validationLossUnknown)
        assertNull(pending.reportedValidationLossMs())
        assertEquals(fpA, pending.fingerprint)

        // Reverse order: measured then unknown also collapses to unknown.
        var reverse = VpnServiceDecisions.PendingNetworkSwitch().merge(
            pathInterrupted = true,
            validationLossMs = 50L,
            fingerprint = null,
        )
        assertEquals(50L, reverse.reportedValidationLossMs())
        reverse = reverse.merge(
            pathInterrupted = true,
            validationLossMs = null,
            fingerprint = null,
        )
        assertTrue(reverse.pathInterrupted)
        assertTrue(reverse.validationLossUnknown)
        assertNull(reverse.reportedValidationLossMs())

        // Longest measured duration wins, interruption sticks, newest fingerprint wins.
        var measured = VpnServiceDecisions.PendingNetworkSwitch().merge(
            pathInterrupted = true,
            validationLossMs = 120L,
            fingerprint = fpA,
        )
        measured = measured.merge(
            pathInterrupted = true,
            validationLossMs = 50L,
            fingerprint = fpB,
        )
        assertTrue(measured.pathInterrupted)
        assertFalse(measured.validationLossUnknown)
        assertEquals(120L, measured.reportedValidationLossMs())
        assertEquals(fpB, measured.fingerprint)

        // A plain callback never invents an interruption, and clearing on a
        // new handle drops all coalesced metadata.
        val plain = VpnServiceDecisions.PendingNetworkSwitch().merge(
            pathInterrupted = false,
            validationLossMs = null,
            fingerprint = fpA,
        )
        assertFalse(plain.pathInterrupted)
        assertNull(plain.reportedValidationLossMs())
        val cleared = VpnServiceDecisions.PendingNetworkSwitch().merge(
            pathInterrupted = false,
            validationLossMs = null,
            fingerprint = null,
        )
        assertFalse(cleared.pathInterrupted)
        assertFalse(cleared.validationLossUnknown)
        assertNull(cleared.validationLossMs)
        assertNull(cleared.fingerprint)
    }

    @Test
    fun `real network changes still reset during or beside a transient flap`() {
        val v4A = InetAddress.getByName("192.0.2.10")
        val v6A = InetAddress.getByName("2001:db8:1:1::a")
        val v6B = InetAddress.getByName("2001:db8:1:1::b")
        val v6Renumbered = InetAddress.getByName("2001:db8:2:2::a")
        val dns1 = InetAddress.getByName("1.1.1.1")
        val dns2 = InetAddress.getByName("8.8.8.8")
        fun fp(
            addrs: List<InetAddress> = listOf(v4A, v6A, v6B),
            dns: List<InetAddress> = listOf(dns1),
            routes: List<String> = listOf("0.0.0.0/0 -> 192.0.2.1"),
            iface: String? = "wlan0",
            mtu: Int = 1500,
        ) = VpnServiceDecisions.NetworkFingerprint(iface, addrs, dns, routes, mtu)
        val base = fp()
        // Different network handle resets even when the flap gate cleared the flag.
        assertTrue(
            VpnServiceDecisions.networkResetNeeded(7L, base, 8L, base, pathInterrupted = false),
        )
        // Lost IPv4 resets.
        assertTrue(
            VpnServiceDecisions.networkResetNeeded(
                7L,
                base,
                7L,
                fp(addrs = listOf(v6A, v6B)),
                pathInterrupted = false,
            ),
        )
        // Lost last IPv6 address of a /64 (renumbering) resets.
        assertTrue(
            VpnServiceDecisions.networkResetNeeded(
                7L,
                base,
                7L,
                fp(addrs = listOf(v4A, v6Renumbered)),
                pathInterrupted = false,
            ),
        )
        // DNS, route, and MTU-only changes on the same handle keep flows.
        assertFalse(
            VpnServiceDecisions.networkResetNeeded(
                7L,
                base,
                7L,
                fp(dns = listOf(dns2)),
                pathInterrupted = false,
            ),
        )
        assertFalse(
            VpnServiceDecisions.networkResetNeeded(
                7L,
                base,
                7L,
                fp(routes = listOf("0.0.0.0/0 -> 192.0.2.254")),
                pathInterrupted = false,
            ),
        )
        assertFalse(
            VpnServiceDecisions.networkResetNeeded(
                7L,
                base,
                7L,
                fp(mtu = 1400),
                pathInterrupted = false,
            ),
        )
        // Interface change still resets.
        assertTrue(
            VpnServiceDecisions.networkResetNeeded(
                7L,
                base,
                7L,
                fp(iface = "rmnet0"),
                pathInterrupted = false,
            ),
        )
        // Degradation and pending-reset checks stay immediate.
        assertTrue(
            VpnServiceDecisions.networkResetNeeded(
                7L,
                base,
                7L,
                base,
                isDegraded = true,
                pathInterrupted = false,
            ),
        )
        assertTrue(
            VpnServiceDecisions.networkResetNeeded(
                7L,
                base,
                7L,
                base,
                pathInterrupted = false,
                pendingReset = true,
            ),
        )
    }

    @Test
    fun `a pending reset forces redelivery on switch and doze exit`() {
        val base = fp()
        // An earlier lost/switch/doze notify failed or was superseded: the
        // next callback must redeliver even on an identical baseline.
        assertTrue(
            VpnServiceDecisions.networkResetNeeded(7L, base, 7L, base, pendingReset = true),
        )
        assertTrue(
            VpnServiceDecisions.networkResetNeeded(7L, base, 7L, null, pendingReset = true),
        )
        assertFalse(VpnServiceDecisions.networkResetNeeded(7L, base, 7L, base, pendingReset = false))
        // Doze exit with a pending reset redelivers even after a short sleep,
        // on the provably unchanged network.
        assertTrue(
            VpnServiceDecisions.dozeExitResetNeeded(
                isDegraded = false,
                sleepMs = 0L,
                minSleepMs = 120_000L,
                lastHandle = 7L,
                lastFingerprint = base,
                handle = 7L,
                fingerprint = base,
                pendingReset = true,
            ),
        )
        assertTrue(
            VpnServiceDecisions.dozeExitResetNeeded(
                isDegraded = false,
                sleepMs = 120_000L,
                minSleepMs = 120_000L,
                lastHandle = 7L,
                lastFingerprint = base,
                handle = 7L,
                fingerprint = base,
                pendingReset = true,
            ),
        )
    }

    @Test
    fun `handover reset already delivered suppresses only the redundant wave`() {
        // Loss wave delivered, healthy tunnel, nothing pending: the
        // following switch wave is redundant and must be suppressed.
        assertTrue(
            VpnServiceDecisions.handoverResetAlreadyDelivered(
                lostResetDelivered = true,
                pendingReset = false,
                isDegraded = false,
            ),
        )
        // No delivered loss wave: nothing to coalesce into.
        assertFalse(
            VpnServiceDecisions.handoverResetAlreadyDelivered(
                lostResetDelivered = false,
                pendingReset = false,
                isDegraded = false,
            ),
        )
        // A degraded tunnel redelivers conservatively (existing heal path).
        assertFalse(
            VpnServiceDecisions.handoverResetAlreadyDelivered(
                lostResetDelivered = true,
                pendingReset = false,
                isDegraded = true,
            ),
        )
        // A still-pending (undelivered) reset stays owed and redelivers.
        assertFalse(
            VpnServiceDecisions.handoverResetAlreadyDelivered(
                lostResetDelivered = true,
                pendingReset = true,
                isDegraded = false,
            ),
        )
    }

    @Test
    fun `pending path reset redelivers once after a successful candidate apply`() {
        // Candidate applied, an earlier path notify failed (pending), and
        // this switch is still current: one explicit redelivery attempt,
        // so the reset cannot strand on a stable network.
        assertTrue(
            VpnServiceDecisions.shouldRedeliverPendingPathReset(
                candidateApplied = true,
                pendingReset = true,
                stillCurrent = true,
            ),
        )
        // Nothing pending: no redundant second reset wave.
        assertFalse(
            VpnServiceDecisions.shouldRedeliverPendingPathReset(
                candidateApplied = true,
                pendingReset = false,
                stillCurrent = true,
            ),
        )
        // Candidate delivery failed: the retry loop owns redelivery.
        assertFalse(
            VpnServiceDecisions.shouldRedeliverPendingPathReset(
                candidateApplied = false,
                pendingReset = true,
                stillCurrent = true,
            ),
        )
        // Superseded during the apply: the superseding switch owns it.
        assertFalse(
            VpnServiceDecisions.shouldRedeliverPendingPathReset(
                candidateApplied = true,
                pendingReset = true,
                stillCurrent = false,
            ),
        )
    }

    @Test
    fun `loss then switch then resolve emits a single reset wave`() {
        val base = fp()
        var waves = 0
        var candidateUpdates = 0

        // onNetworkLost: the path notify delivers exactly one wave.
        waves += 1
        var lostResetDelivered = true
        var pendingReset = false

        // onNetworkSwitch to the new handle (8): a reset is nominally
        // needed (handle changed), but it is coalesced into the loss wave.
        val needed = VpnServiceDecisions.networkResetNeeded(7L, base, 8L, base)
        assertTrue(needed)
        val suppress = VpnServiceDecisions.handoverResetAlreadyDelivered(
            lostResetDelivered,
            pendingReset,
            isDegraded = false,
        )
        if (needed && !suppress) waves += 1
        lostResetDelivered = false
        assertEquals(1, waves)

        // resolveServerIp on the new network: resolution is needed, but
        // the apply is candidate-only (nativeUpdateServerIps), never a
        // reset wave.
        assertTrue(VpnServiceDecisions.needsServerResolve(7L, 8L))
        candidateUpdates += 1
        assertEquals(1, waves)
        assertEquals(1, candidateUpdates)

        // Degraded exception: the switch redelivers its own wave, so the
        // handover emits two waves conservatively (heal over coalescing).
        var degradedWaves = 1
        val degradedSuppress = VpnServiceDecisions.handoverResetAlreadyDelivered(
            lostResetDelivered = true,
            pendingReset = false,
            isDegraded = true,
        )
        if (needed && !degradedSuppress) degradedWaves += 1
        assertEquals(2, degradedWaves)

        // Pending-reset exception: an undelivered reset is still owed.
        pendingReset = true
        var pendingWaves = 1
        val pendingSuppress = VpnServiceDecisions.handoverResetAlreadyDelivered(
            lostResetDelivered = true,
            pendingReset = pendingReset,
            isDegraded = false,
        )
        if (needed && !pendingSuppress) pendingWaves += 1
        assertEquals(2, pendingWaves)
    }

    @Test
    fun `a degraded same-handle switch re-resolves the server`() {
        // Same handle was already resolved, but degradation (captured before
        // the reset) forces a fresh hostname resolution through the bounded
        // backoff loop instead of trusting the stale address.
        assertTrue(VpnServiceDecisions.needsServerResolve(7L, 7L, isDegraded = true))
        assertFalse(VpnServiceDecisions.needsServerResolve(7L, 7L, isDegraded = false))
        assertFalse(VpnServiceDecisions.needsServerResolve(7L, 7L))
        // Handle change still resolves without degradation.
        assertTrue(VpnServiceDecisions.needsServerResolve(6L, 7L))
        assertTrue(VpnServiceDecisions.needsServerResolve(null, 7L, isDegraded = true))
    }

    @Test
    fun `initial seeding records a real fingerprint and skips empty ones`() {
        val base = fp()
        val seeded = VpnServiceDecisions.initialResetBaseline(7L, base)
        assertEquals(7L, seeded?.handle)
        assertEquals(base, seeded?.fingerprint)
        assertFalse(seeded!!.fingerprintUnknown)
        // The seeded baseline suppresses the spurious post-connect reset on
        // the identical network, but a later real change still resets.
        assertFalse(
            VpnServiceDecisions.networkResetNeeded(seeded.handle, seeded.fingerprint, 7L, base),
        )
        // Same-handle DNS churn keeps flows even against a seeded baseline.
        assertFalse(
            VpnServiceDecisions.networkResetNeeded(
                seeded.handle,
                seeded.fingerprint,
                7L,
                fp(InetAddress.getByName("8.8.8.8")),
            ),
        )
        // An interface change still resets.
        assertTrue(
            VpnServiceDecisions.networkResetNeeded(
                seeded.handle,
                seeded.fingerprint,
                7L,
                fp().copy(interfaceName = "rmnet0"),
            ),
        )
        // Empty-address and missing fingerprints seed nothing: the first real
        // callback stays a first observation and resets conservatively.
        val empty = VpnServiceDecisions.NetworkFingerprint(
            "wlan0",
            emptyList(),
            listOf(InetAddress.getByName("1.1.1.1")),
            listOf("0.0.0.0/0 -> 192.0.2.1"),
            1500,
        )
        assertNull(VpnServiceDecisions.initialResetBaseline(7L, empty))
        assertNull(VpnServiceDecisions.initialResetBaseline(7L, null))
        assertTrue(VpnServiceDecisions.networkResetNeeded(null, null, 7L, base))
    }

    @Test
    fun `a doze exit resets only degraded or changed networks after a long sleep`() {
        val v4A = InetAddress.getByName("192.0.2.10")
        val v4B = InetAddress.getByName("192.0.2.11")
        val dns1 = InetAddress.getByName("1.1.1.1")
        val dns2 = InetAddress.getByName("8.8.8.8")
        fun fp(
            dns: List<InetAddress> = listOf(dns1),
            iface: String = "wlan0",
            addrs: List<InetAddress> = listOf(v4A),
        ) = VpnServiceDecisions.NetworkFingerprint(
            iface,
            addrs,
            dns,
            listOf("0.0.0.0/0 -> 192.0.2.1"),
            1500,
        )
        val minSleepMs = 120_000L
        val base = fp()
        // Healthy tunnel on the provably unchanged network: no flow-RST storm.
        assertFalse(
            VpnServiceDecisions.dozeExitResetNeeded(
                isDegraded = false,
                sleepMs = minSleepMs,
                minSleepMs = minSleepMs,
                lastHandle = 7L,
                lastFingerprint = base,
                handle = 7L,
                fingerprint = base,
            ),
        )
        // A short nap never resets a healthy tunnel.
        assertFalse(
            VpnServiceDecisions.dozeExitResetNeeded(
                isDegraded = false,
                sleepMs = minSleepMs - 1,
                minSleepMs = minSleepMs,
                lastHandle = 7L,
                lastFingerprint = base,
                handle = 8L,
                fingerprint = fp(dns = listOf(dns2)),
            ),
        )
        // DEGRADED resets even on the identical network after a short nap.
        assertTrue(
            VpnServiceDecisions.dozeExitResetNeeded(
                isDegraded = true,
                sleepMs = 0L,
                minSleepMs = minSleepMs,
                lastHandle = 7L,
                lastFingerprint = base,
                handle = 7L,
                fingerprint = base,
            ),
        )
        // A changed handle, interface, or address resets after a long sleep.
        assertTrue(
            VpnServiceDecisions.dozeExitResetNeeded(
                isDegraded = false,
                sleepMs = minSleepMs,
                minSleepMs = minSleepMs,
                lastHandle = 7L,
                lastFingerprint = base,
                handle = 8L,
                fingerprint = base,
            ),
        )
        assertTrue(
            VpnServiceDecisions.dozeExitResetNeeded(
                isDegraded = false,
                sleepMs = minSleepMs,
                minSleepMs = minSleepMs,
                lastHandle = 7L,
                lastFingerprint = base,
                handle = 7L,
                fingerprint = fp(iface = "rmnet0"),
            ),
        )
        assertTrue(
            VpnServiceDecisions.dozeExitResetNeeded(
                isDegraded = false,
                sleepMs = minSleepMs,
                minSleepMs = minSleepMs,
                lastHandle = 7L,
                lastFingerprint = base,
                handle = 7L,
                fingerprint = fp(addrs = listOf(v4B)),
            ),
        )
        // Same-handle DNS churn keeps flows even after a long sleep.
        assertFalse(
            VpnServiceDecisions.dozeExitResetNeeded(
                isDegraded = false,
                sleepMs = minSleepMs,
                minSleepMs = minSleepMs,
                lastHandle = 7L,
                lastFingerprint = base,
                handle = 7L,
                fingerprint = fp(dns = listOf(dns2)),
            ),
        )
        // An unverifiable network after a long sleep resets.
        assertTrue(
            VpnServiceDecisions.dozeExitResetNeeded(
                isDegraded = false,
                sleepMs = minSleepMs,
                minSleepMs = minSleepMs,
                lastHandle = 7L,
                lastFingerprint = base,
                handle = null,
                fingerprint = null,
            ),
        )
        assertTrue(
            VpnServiceDecisions.dozeExitResetNeeded(
                isDegraded = false,
                sleepMs = minSleepMs,
                minSleepMs = minSleepMs,
                lastHandle = 7L,
                lastFingerprint = base,
                handle = 7L,
                fingerprint = null,
            ),
        )
    }

    private fun fp(
        dns: InetAddress = InetAddress.getByName("1.1.1.1"),
    ) = VpnServiceDecisions.NetworkFingerprint(
        "wlan0",
        listOf(InetAddress.getByName("192.0.2.10")),
        listOf(dns),
        listOf("0.0.0.0/0 -> 192.0.2.1"),
        1500,
    )

    @Test
    fun `advance baseline retains prior fingerprint on transient null same handle`() {
        val base = fp()
        val next = VpnServiceDecisions.advanceResetBaseline(
            lastHandle = 7L,
            lastFingerprint = base,
            lastFingerprintUnknown = false,
            handle = 7L,
            fingerprint = null,
            resetApplied = false,
        )
        assertEquals(7L, next.handle)
        assertEquals(base, next.fingerprint)
        assertFalse(next.fingerprintUnknown)
    }

    @Test
    fun `advance baseline clears fingerprint on handle change`() {
        val base = fp()
        // Valid fingerprint on the new handle becomes the baseline.
        val valid = fp(InetAddress.getByName("8.8.8.8"))
        val next = VpnServiceDecisions.advanceResetBaseline(
            lastHandle = 7L,
            lastFingerprint = base,
            lastFingerprintUnknown = false,
            handle = 8L,
            fingerprint = valid,
            resetApplied = true,
        )
        assertEquals(8L, next.handle)
        assertEquals(valid, next.fingerprint)
        assertFalse(next.fingerprintUnknown)
        // Null fingerprint on a new handle clears the old fingerprint; the
        // unknown flag records whether the reset was already applied there.
        val applied = VpnServiceDecisions.advanceResetBaseline(
            lastHandle = 7L,
            lastFingerprint = base,
            lastFingerprintUnknown = false,
            handle = 8L,
            fingerprint = null,
            resetApplied = true,
        )
        assertEquals(8L, applied.handle)
        assertNull(applied.fingerprint)
        assertTrue(applied.fingerprintUnknown)
        val notApplied = VpnServiceDecisions.advanceResetBaseline(
            lastHandle = 7L,
            lastFingerprint = base,
            lastFingerprintUnknown = false,
            handle = 8L,
            fingerprint = null,
            resetApplied = false,
        )
        assertNull(notApplied.fingerprint)
        assertFalse(notApplied.fingerprintUnknown)
    }

    @Test
    fun `first valid fingerprint after unknown-fingerprint reset does not reset again`() {
        val base = fp()
        // Reset applied for handle 8 with a transiently null lookup.
        assertTrue(
            VpnServiceDecisions.networkResetNeeded(7L, base, 8L, null),
        )
        val baseline = VpnServiceDecisions.advanceResetBaseline(
            lastHandle = 7L,
            lastFingerprint = base,
            lastFingerprintUnknown = false,
            handle = 8L,
            fingerprint = null,
            resetApplied = true,
        )
        // First valid fingerprint on the same handle only records it...
        assertFalse(
            VpnServiceDecisions.networkResetNeeded(
                baseline.handle,
                baseline.fingerprint,
                8L,
                fp(),
                lastFingerprintUnknown = baseline.fingerprintUnknown,
            ),
        )
        // ...and advancing with it clears the unknown flag.
        val recorded = VpnServiceDecisions.advanceResetBaseline(
            lastHandle = baseline.handle,
            lastFingerprint = baseline.fingerprint,
            lastFingerprintUnknown = baseline.fingerprintUnknown,
            handle = 8L,
            fingerprint = fp(),
            resetApplied = false,
        )
        assertEquals(fp(), recorded.fingerprint)
        assertFalse(recorded.fingerprintUnknown)
        // Without the unknown marker, a missing baseline fingerprint still resets.
        assertTrue(
            VpnServiceDecisions.networkResetNeeded(8L, null, 8L, fp()),
        )
        // Doze exit on the same handle after the unknown-fingerprint reset also skips.
        assertFalse(
            VpnServiceDecisions.dozeExitResetNeeded(
                isDegraded = false,
                sleepMs = 120_000L,
                minSleepMs = 120_000L,
                lastHandle = baseline.handle,
                lastFingerprint = baseline.fingerprint,
                handle = 8L,
                fingerprint = fp(),
                lastFingerprintUnknown = baseline.fingerprintUnknown,
            ),
        )
    }

    @Test
    fun `resolve tracking is decoupled from the reset baseline`() {
        // Never resolved for this handle: resolve even when no reset is needed.
        assertTrue(VpnServiceDecisions.needsServerResolve(null, 7L))
        assertTrue(VpnServiceDecisions.needsServerResolve(6L, 7L))
        assertFalse(VpnServiceDecisions.needsServerResolve(7L, 7L))
        // The reset decision for the unchanged baseline stays false while the
        // resolve decision independently fires.
        assertFalse(VpnServiceDecisions.networkResetNeeded(7L, fp(), 7L, fp()))
        // Failure never advances the marker, so the next callback retries.
        assertEquals(6L, VpnServiceDecisions.resolvedHandleAfterResolve(6L, 7L, false))
        assertNull(VpnServiceDecisions.resolvedHandleAfterResolve(null, 7L, false))
        // Success (resolve/apply/IP-literal) advances it to this handle only.
        assertEquals(7L, VpnServiceDecisions.resolvedHandleAfterResolve(6L, 7L, true))
    }

    @Test
    fun `a failed server ip apply retains the previous ip so a retry delivers it`() {
        // The unchanged IP needs no native push and may mark the handle resolved.
        assertTrue(VpnServiceDecisions.serverIpAlreadyApplied("192.0.2.1", "192.0.2.1"))
        assertFalse(VpnServiceDecisions.serverIpAlreadyApplied("192.0.2.1", "192.0.2.2"))
        assertFalse(VpnServiceDecisions.serverIpAlreadyApplied(null, "192.0.2.2"))
        // Successful delivery advances the applied marker to the resolved IP.
        assertEquals(
            "192.0.2.2",
            VpnServiceDecisions.activeServerIpAfterApply("192.0.2.1", "192.0.2.2", applied = true),
        )
        assertEquals(
            "192.0.2.2",
            VpnServiceDecisions.activeServerIpAfterApply(null, "192.0.2.2", applied = true),
        )
        // A failed delivery retains the prior IP (or null): the next callback
        // must not short-circuit as already applied, and the resolved marker
        // must not advance either.
        val afterFailure = VpnServiceDecisions.activeServerIpAfterApply(
            "192.0.2.1",
            "192.0.2.2",
            applied = false,
        )
        assertEquals("192.0.2.1", afterFailure)
        assertFalse(VpnServiceDecisions.serverIpAlreadyApplied(afterFailure, "192.0.2.2"))
        assertNull(VpnServiceDecisions.activeServerIpAfterApply(null, "192.0.2.2", applied = false))
        assertEquals(6L, VpnServiceDecisions.resolvedHandleAfterResolve(6L, 7L, succeeded = false))
        assertEquals(7L, VpnServiceDecisions.resolvedHandleAfterResolve(6L, 7L, succeeded = true))
    }

    @Test
    fun `initial marker is the joined candidate list so a same-set first switch is already applied`() {
        // runConnect stores the comma-joined candidate list as the initial
        // marker; a first network switch resolving the same set produces
        // the identical joined string and must short-circuit as applied.
        val joined = listOf("203.0.113.10", "2001:db8::1").joinToString(",")
        assertEquals("203.0.113.10,2001:db8::1", joined)
        assertTrue(VpnServiceDecisions.serverIpAlreadyApplied(joined, joined))
        val decision = VpnServiceDecisions.serverIpApplyDecision(
            alreadyApplied = VpnServiceDecisions.serverIpAlreadyApplied(joined, joined),
            genCurrent = true,
            nativeDelivered = false,
            supersededDuring = false,
            resolvedIp = joined,
            currentMarkerIp = joined,
        )
        assertFalse(decision.deliver)
        assertEquals(joined, decision.markerIp)
        assertTrue(decision.markResolved)
        // A different candidate set still delivers.
        assertFalse(
            VpnServiceDecisions.serverIpAlreadyApplied(joined, "2001:db8::1,203.0.113.10"),
        )
    }

    @Test
    fun `delivered ip enters the marker even when superseded during apply`() {
        // Native received the IP, but a newer switch superseded this attempt
        // during the call: the marker tracks native, resolved-marking is withheld.
        val superseded = VpnServiceDecisions.serverIpApplyDecision(
            alreadyApplied = false,
            genCurrent = true,
            nativeDelivered = true,
            supersededDuring = true,
            resolvedIp = "192.0.2.2",
            currentMarkerIp = "192.0.2.1",
        )
        assertTrue(superseded.deliver)
        assertEquals("192.0.2.2", superseded.markerIp)
        assertFalse(superseded.markResolved)
        // Still current after delivery: marker advances and marking is allowed.
        val current = VpnServiceDecisions.serverIpApplyDecision(
            alreadyApplied = false,
            genCurrent = true,
            nativeDelivered = true,
            supersededDuring = false,
            resolvedIp = "192.0.2.2",
            currentMarkerIp = "192.0.2.1",
        )
        assertTrue(current.deliver)
        assertEquals("192.0.2.2", current.markerIp)
        assertTrue(current.markResolved)
    }

    @Test
    fun `failed apply retains the marker so the retry delivers again`() {
        val failed = VpnServiceDecisions.serverIpApplyDecision(
            alreadyApplied = false,
            genCurrent = true,
            nativeDelivered = false,
            supersededDuring = false,
            resolvedIp = "192.0.2.2",
            currentMarkerIp = "192.0.2.1",
        )
        assertTrue(failed.deliver)
        assertEquals("192.0.2.1", failed.markerIp)
        assertFalse(failed.markResolved)
        // The retained marker does not look applied, so the next attempt delivers.
        assertFalse(VpnServiceDecisions.serverIpAlreadyApplied(failed.markerIp, "192.0.2.2"))
        val retried = VpnServiceDecisions.serverIpApplyDecision(
            alreadyApplied = VpnServiceDecisions.serverIpAlreadyApplied(
                failed.markerIp,
                "192.0.2.2",
            ),
            genCurrent = true,
            nativeDelivered = true,
            supersededDuring = false,
            resolvedIp = "192.0.2.2",
            currentMarkerIp = failed.markerIp,
        )
        assertTrue(retried.deliver)
        assertEquals("192.0.2.2", retried.markerIp)
        assertTrue(retried.markResolved)
        // A failed delivery superseded during the call also retains the marker.
        val failedStale = VpnServiceDecisions.serverIpApplyDecision(
            alreadyApplied = false,
            genCurrent = true,
            nativeDelivered = false,
            supersededDuring = true,
            resolvedIp = "192.0.2.2",
            currentMarkerIp = null,
        )
        assertNull(failedStale.markerIp)
        assertFalse(failedStale.markResolved)
    }

    @Test
    fun `already applied ip short-circuits delivery but still marks resolved`() {
        val decision = VpnServiceDecisions.serverIpApplyDecision(
            alreadyApplied = true,
            genCurrent = true,
            nativeDelivered = false,
            supersededDuring = false,
            resolvedIp = "192.0.2.1",
            currentMarkerIp = "192.0.2.1",
        )
        assertFalse(decision.deliver)
        assertEquals("192.0.2.1", decision.markerIp)
        assertTrue(decision.markResolved)
    }

    @Test
    fun `serialized apply sequence keeps the marker equal to the last delivered ip`() {
        // The service lock serializes check -> native -> marker, so interleavings
        // reduce to this order of decisions. Job A delivers ip2 but is superseded
        // by job B during the call: A's marker still records ip2.
        val jobA = VpnServiceDecisions.serverIpApplyDecision(
            alreadyApplied = false,
            genCurrent = true,
            nativeDelivered = true,
            supersededDuring = true,
            resolvedIp = "192.0.2.2",
            currentMarkerIp = "192.0.2.1",
        )
        assertEquals("192.0.2.2", jobA.markerIp)
        assertFalse(jobA.markResolved)
        // Job B resolved the same ip2: it short-circuits against A's marker
        // and owns the resolved marking A withheld.
        val jobBSame = VpnServiceDecisions.serverIpApplyDecision(
            alreadyApplied = VpnServiceDecisions.serverIpAlreadyApplied(
                jobA.markerIp,
                "192.0.2.2",
            ),
            genCurrent = true,
            nativeDelivered = false,
            supersededDuring = false,
            resolvedIp = "192.0.2.2",
            currentMarkerIp = jobA.markerIp,
        )
        assertFalse(jobBSame.deliver)
        assertEquals("192.0.2.2", jobBSame.markerIp)
        assertTrue(jobBSame.markResolved)
        // Job B with a different ip3 delivers it after A's marker, in order.
        val jobBNew = VpnServiceDecisions.serverIpApplyDecision(
            alreadyApplied = VpnServiceDecisions.serverIpAlreadyApplied(
                jobA.markerIp,
                "192.0.2.3",
            ),
            genCurrent = true,
            nativeDelivered = true,
            supersededDuring = false,
            resolvedIp = "192.0.2.3",
            currentMarkerIp = jobA.markerIp,
        )
        assertTrue(jobBNew.deliver)
        assertEquals("192.0.2.3", jobBNew.markerIp)
        assertTrue(jobBNew.markResolved)
        // A stale job whose generation is no longer current never delivers,
        // regardless of the outcome flags it might report, and leaves the
        // marker (== native) untouched.
        val stale = VpnServiceDecisions.serverIpApplyDecision(
            alreadyApplied = false,
            genCurrent = false,
            nativeDelivered = true,
            supersededDuring = true,
            resolvedIp = "192.0.2.9",
            currentMarkerIp = jobBNew.markerIp,
        )
        assertFalse(stale.deliver)
        assertEquals("192.0.2.3", stale.markerIp)
        assertFalse(stale.markResolved)
        // A superseded stale job also withholds resolved-marking on the
        // already-applied path.
        val staleApplied = VpnServiceDecisions.serverIpApplyDecision(
            alreadyApplied = true,
            genCurrent = false,
            nativeDelivered = false,
            supersededDuring = false,
            resolvedIp = "192.0.2.3",
            currentMarkerIp = "192.0.2.3",
        )
        assertFalse(staleApplied.deliver)
        assertFalse(staleApplied.markResolved)
    }

    @Test
    fun `a switch is current only while both generations match`() {
        assertTrue(VpnServiceDecisions.isSwitchCurrent(7L, 7L, 3L, 3L))
        // Superseded by a newer network switch.
        assertFalse(VpnServiceDecisions.isSwitchCurrent(7L, 7L, 4L, 3L))
        // Superseded by a newer connect/disconnect.
        assertFalse(VpnServiceDecisions.isSwitchCurrent(8L, 7L, 3L, 3L))
        assertFalse(VpnServiceDecisions.isSwitchCurrent(8L, 7L, 4L, 3L))
    }

    @Test
    fun `a VPN active network is unverifiable on doze exit`() {
        val base = fp()
        // Long sleep with the identical baseline still resets when unverifiable...
        assertTrue(
            VpnServiceDecisions.dozeExitResetNeeded(
                isDegraded = false,
                sleepMs = 120_000L,
                minSleepMs = 120_000L,
                lastHandle = 7L,
                lastFingerprint = base,
                handle = null,
                fingerprint = null,
                isVpnNetwork = true,
            ),
        )
        // ...even if a handle/fingerprint were (incorrectly) supplied.
        assertTrue(
            VpnServiceDecisions.dozeExitResetNeeded(
                isDegraded = false,
                sleepMs = 120_000L,
                minSleepMs = 120_000L,
                lastHandle = 7L,
                lastFingerprint = base,
                handle = 7L,
                fingerprint = base,
                isVpnNetwork = true,
            ),
        )
        // Short nap on a healthy tunnel still skips.
        assertFalse(
            VpnServiceDecisions.dozeExitResetNeeded(
                isDegraded = false,
                sleepMs = 0L,
                minSleepMs = 120_000L,
                lastHandle = 7L,
                lastFingerprint = base,
                handle = null,
                fingerprint = null,
                isVpnNetwork = true,
            ),
        )
    }

    @Test
    fun `state refresh is stale only after the throttle interval`() {
        assertFalse(VpnServiceDecisions.isStateRefreshStale(1_000L, 5_999L, 5_000L))
        assertTrue(VpnServiceDecisions.isStateRefreshStale(1_000L, 6_000L, 5_000L))
        assertTrue(VpnServiceDecisions.isStateRefreshStale(0L, 5_000L, 5_000L))
        assertFalse(VpnServiceDecisions.isStateRefreshStale(6_000L, 1_000L, 5_000L))
    }
}
