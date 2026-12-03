package com.beam.android.tile

import com.beam.android.vpn.VpnState

/** Longest detail kept in the tile: the string can originate in remote error text. */
private const val MAX_DETAIL_CHARS = 120

/**
 * Tile state description for a state push. A missing profile wins, because the
 * tile must still open the app. While disconnected the service's detail wins
 * over the label, because a failed connect leaves the service disconnected.
 */
fun tileDescription(
    state: Int,
    statusText: String,
    detail: String,
    noProfileText: String?,
): String {
    if (noProfileText != null) return noProfileText
    val trimmed = detail.trim()
    if (state == VpnState.DISCONNECTED && trimmed.isNotEmpty()) {
        return trimmed.take(MAX_DETAIL_CHARS)
    }
    return statusText
}

/**
 * A tile tap is ignored while teardown is in progress so it cannot race a
 * `disconnect()` into an immediate `connect()` mid-shutdown.
 */
fun tileCanToggle(state: Int): Boolean = state != VpnState.DISCONNECTING
