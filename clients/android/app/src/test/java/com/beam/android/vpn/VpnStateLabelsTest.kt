package com.beam.android.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnStateLabelsTest {
    @Test
    fun `maps every connection state to its Turkish label`() {
        assertEquals("Sunucu yok", VpnStateLabels.label(VpnState.DISCONNECTED))
        assertEquals("Tekrar deniyor", VpnStateLabels.label(VpnState.CONNECTING))
        assertEquals("Bağlı", VpnStateLabels.label(VpnState.CONNECTED))
        assertEquals("Tekrar deniyor", VpnStateLabels.label(VpnState.DEGRADED))
        assertEquals("Tekrar deniyor", VpnStateLabels.label(VpnState.DISCONNECTING))
    }

    @Test
    fun `disconnect action label is Turkish`() {
        assertEquals("Kes", VpnStateLabels.disconnectLabel)
    }

    @Test
    fun `state ordinals shared with the engine are unchanged`() {
        assertEquals(0, VpnState.DISCONNECTED)
        assertEquals(1, VpnState.CONNECTING)
        assertEquals(2, VpnState.CONNECTED)
        assertEquals(3, VpnState.DEGRADED)
        assertEquals(4, VpnState.DISCONNECTING)
    }

    @Test
    fun `active predicate covers connected connecting and degraded only`() {
        assertTrue(VpnStateLabels.isActive(VpnState.CONNECTED))
        assertTrue(VpnStateLabels.isActive(VpnState.CONNECTING))
        assertTrue(VpnStateLabels.isActive(VpnState.DEGRADED))
        assertFalse(VpnStateLabels.isActive(VpnState.DISCONNECTING))
        assertFalse(VpnStateLabels.isActive(VpnState.DISCONNECTED))
    }

    @Test
    fun `unknown state falls back to disconnected label`() {
        assertEquals("Sunucu yok", VpnStateLabels.label(Int.MAX_VALUE))
    }
}
