package com.beam.android.vpn

import androidx.annotation.StringRes
import com.beam.android.R

/** Shared state predicates and localized labels for UI, tile, and notification. */
object VpnStateLabels {

    fun isActive(state: Int): Boolean = state == VpnState.CONNECTED ||
        state == VpnState.DEGRADED ||
        state == VpnState.CONNECTING

    @StringRes
    fun statusLabel(state: Int): Int = when (state) {
        VpnState.CONNECTING -> R.string.status_connecting
        VpnState.CONNECTED -> R.string.status_connected
        VpnState.DEGRADED -> R.string.status_degraded
        VpnState.DISCONNECTING -> R.string.status_disconnecting
        else -> R.string.status_disconnected
    }
}
