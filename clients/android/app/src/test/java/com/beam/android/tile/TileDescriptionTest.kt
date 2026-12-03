package com.beam.android.tile

import com.beam.android.vpn.VpnState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TileDescriptionTest {

    private val disconnected = VpnState.DISCONNECTED

    @Test
    fun `a missing profile wins over a failed connect detail`() {
        assertEquals(
            "No profile",
            tileDescription(disconnected, "Disconnected", "Server refused", "No profile"),
        )
    }

    @Test
    fun `a failed connect shows its detail instead of the label`() {
        // The service computed this reason; the tile used to drop it.
        assertEquals(
            "DNS lookup failed",
            tileDescription(disconnected, "Disconnected", "DNS lookup failed", null),
        )
    }

    @Test
    fun `a blank detail falls back to the status label`() {
        assertEquals("Disconnected", tileDescription(disconnected, "Disconnected", "", null))
        assertEquals("Disconnected", tileDescription(disconnected, "Disconnected", "  \n", null))
    }

    @Test
    fun `every other state ignores a stale detail`() {
        val states = listOf(
            VpnState.CONNECTING,
            VpnState.CONNECTED,
            VpnState.DEGRADED,
            VpnState.DISCONNECTING,
        )
        for (state in states) {
            assertEquals("label $state", tileDescription(state, "label $state", "Server refused", null))
        }
    }

    @Test
    fun `the detail is trimmed and clamped`() {
        assertEquals(
            "Server refused",
            tileDescription(disconnected, "Disconnected", "  Server refused  ", null),
        )
        assertEquals(
            "a".repeat(120),
            tileDescription(disconnected, "Disconnected", "a".repeat(500), null),
        )
    }

    @Test
    fun `tile tap is ignored while disconnecting and allowed in other states`() {
        assertFalse(tileCanToggle(VpnState.DISCONNECTING))
        assertTrue(tileCanToggle(VpnState.DISCONNECTED))
        assertTrue(tileCanToggle(VpnState.CONNECTING))
        assertTrue(tileCanToggle(VpnState.CONNECTED))
        assertTrue(tileCanToggle(VpnState.DEGRADED))
    }
}
