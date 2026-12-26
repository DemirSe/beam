package com.beam.android.vpn

import com.beam.android.R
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
        assertEquals(R.string.vpn_action_v2_disconnect, VpnStateLabels.disconnectLabelRes)
    }

    @Test
    fun `maps every connection state to its v2 Turkish string resource`() {
        assertEquals(R.string.vpn_status_v2_unreachable, VpnStateLabels.statusLabelRes(VpnState.DISCONNECTED))
        assertEquals(R.string.vpn_status_v2_retrying, VpnStateLabels.statusLabelRes(VpnState.CONNECTING))
        assertEquals(R.string.vpn_status_v2_connected, VpnStateLabels.statusLabelRes(VpnState.CONNECTED))
        assertEquals(R.string.vpn_status_v2_retrying, VpnStateLabels.statusLabelRes(VpnState.DEGRADED))
        assertEquals(R.string.vpn_status_v2_retrying, VpnStateLabels.statusLabelRes(VpnState.DISCONNECTING))
    }

    @Test
    fun `maps every connection state to its status string resource`() {
        assertEquals(R.string.status_disconnected, VpnStateLabels.statusLabel(VpnState.DISCONNECTED))
        assertEquals(R.string.status_connecting, VpnStateLabels.statusLabel(VpnState.CONNECTING))
        assertEquals(R.string.status_connected, VpnStateLabels.statusLabel(VpnState.CONNECTED))
        assertEquals(R.string.status_degraded, VpnStateLabels.statusLabel(VpnState.DEGRADED))
        assertEquals(R.string.status_disconnecting, VpnStateLabels.statusLabel(VpnState.DISCONNECTING))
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
        assertEquals(R.string.vpn_status_v2_unreachable, VpnStateLabels.statusLabelRes(Int.MAX_VALUE))
    }
}
