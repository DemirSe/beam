package com.beam.android.vpn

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
    fun `a network reset is needed only on a real network or link-property change`() {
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
        // Same handle with DNS, route, interface, or MTU change also resets.
        assertTrue(VpnServiceDecisions.networkResetNeeded(7L, base, 7L, fp(dns = listOf(dns2))))
        assertTrue(
            VpnServiceDecisions.networkResetNeeded(
                7L, base, 7L, fp(routes = listOf("0.0.0.0/0 -> 192.0.2.254")),
            ),
        )
        assertTrue(VpnServiceDecisions.networkResetNeeded(7L, base, 7L, fp(iface = "rmnet0")))
        assertTrue(VpnServiceDecisions.networkResetNeeded(7L, base, 7L, fp(mtu = 1400)))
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
    fun `a doze exit resets only degraded or changed networks after a long sleep`() {
        val v4A = InetAddress.getByName("192.0.2.10")
        val dns1 = InetAddress.getByName("1.1.1.1")
        val dns2 = InetAddress.getByName("8.8.8.8")
        fun fp(dns: List<InetAddress> = listOf(dns1)) = VpnServiceDecisions.NetworkFingerprint(
            "wlan0",
            listOf(v4A),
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
        // A changed handle or fingerprint resets after a long sleep.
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
}
