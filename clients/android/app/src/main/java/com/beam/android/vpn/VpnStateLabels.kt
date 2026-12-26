package com.beam.android.vpn

import androidx.annotation.StringRes
import com.beam.android.R

/** Shared state predicates and localized labels for UI, tile, and notification. */
object VpnStateLabels {
    /** Primary disconnect action label. */
    const val disconnectLabel: String = "Kes"

    /** Primary disconnect action string resource. */
    @get:StringRes
    val disconnectLabelRes: Int
        get() = R.string.vpn_action_v2_disconnect

    fun isActive(state: Int): Boolean =
        state == VpnState.CONNECTED ||
            state == VpnState.DEGRADED ||
            state == VpnState.CONNECTING

    /** Turkish status label for the current connection state. */
    fun label(state: Int): String =
        when (state) {
            VpnState.CONNECTED -> "Bağlı"
            VpnState.CONNECTING, VpnState.DEGRADED, VpnState.DISCONNECTING -> "Tekrar deniyor"
            VpnState.DISCONNECTED -> "Sunucu yok"
            else -> "Sunucu yok"
        }

    @StringRes
    fun statusLabel(state: Int): Int =
        when (state) {
            VpnState.CONNECTING -> R.string.status_connecting
            VpnState.CONNECTED -> R.string.status_connected
            VpnState.DEGRADED -> R.string.status_degraded
            VpnState.DISCONNECTING -> R.string.status_disconnecting
            else -> R.string.status_disconnected
        }

    /** Turkish v2 status string resource for the current connection state. */
    @StringRes
    fun statusLabelRes(state: Int): Int =
        when (state) {
            VpnState.CONNECTED -> R.string.vpn_status_v2_connected
            VpnState.CONNECTING, VpnState.DEGRADED, VpnState.DISCONNECTING -> R.string.vpn_status_v2_retrying
            VpnState.DISCONNECTED -> R.string.vpn_status_v2_unreachable
            else -> R.string.vpn_status_v2_unreachable
        }
}
