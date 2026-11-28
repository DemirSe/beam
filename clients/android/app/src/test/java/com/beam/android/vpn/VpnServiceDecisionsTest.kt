package com.beam.android.vpn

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
}
