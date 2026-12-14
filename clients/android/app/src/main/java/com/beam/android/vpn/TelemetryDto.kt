package com.beam.android.vpn

import org.json.JSONObject

/** Lock-free telemetry snapshot polled on demand (Dashboard polls only while STARTED). */
data class TelemetryDto(
    val activeTcpFlows: Long = 0,
    val activeUdpSessions: Long = 0,
    val bytesTx: Long? = null,
    val bytesRx: Long? = null,
    val lastRttMs: Long? = null,
    val dialFailures: Long = 0,
    val drops: Long = 0,
    // Additive counters (Wave 2 engine telemetry): absent in older payloads,
    // where they default to 0, so an old engine and a new UI stay compatible.
    val consecutiveDialFailures: Long = 0,
    val tcpLimitDrops: Long = 0,
    val dialThrottledDrops: Long = 0,
    val tunTxFullDrops: Long = 0,
    val udpDrops: Long = 0,
    val poolHits: Long = 0,
    val poolMisses: Long = 0,
    // Warm-pool counters (additive): absent in older payloads, default 0.
    val warmAttempted: Long = 0,
    val warmSpawned: Long = 0,
    val warmConsumed: Long = 0,
    val warmWasted: Long = 0,
    val poolLateFailures: Long = 0,
    val state: Int = VpnState.DISCONNECTED,
) {
    companion object {
        fun fromJson(json: String): TelemetryDto {
            if (json.isBlank()) return TelemetryDto()
            return try {
                val o = JSONObject(json)
                TelemetryDto(
                    activeTcpFlows = o.optLong("active_tcp_flows"),
                    activeUdpSessions = o.optLong("active_udp_sessions"),
                    bytesTx = o.optLongOrNull("bytes_tx"),
                    bytesRx = o.optLongOrNull("bytes_rx"),
                    lastRttMs = o.optLongOrNull("last_rtt_ms"),
                    dialFailures = o.optLong("dial_failures"),
                    drops = o.optLong("drops"),
                    consecutiveDialFailures = o.optLong("consecutive_dial_failures"),
                    tcpLimitDrops = o.optLong("tcp_limit_drops"),
                    dialThrottledDrops = o.optLong("dial_throttled_drops"),
                    tunTxFullDrops = o.optLong("tun_tx_full_drops"),
                    udpDrops = o.optLong("udp_drops"),
                    poolHits = o.optLong("pool_hits"),
                    poolMisses = o.optLong("pool_misses"),
                    warmAttempted = o.optLong("warm_attempted"),
                    warmSpawned = o.optLong("warm_spawned"),
                    warmConsumed = o.optLong("warm_consumed"),
                    warmWasted = o.optLong("warm_wasted"),
                    poolLateFailures = o.optLong("pool_late_failures"),
                    state = o.optInt("state", VpnState.DISCONNECTED),
                )
            } catch (_: Exception) {
                TelemetryDto()
            }
        }

        /** Null when the engine has no value yet, so the UI shows "—". */
        private fun JSONObject.optLongOrNull(key: String): Long? =
            if (has(key) && !isNull(key)) optLong(key) else null
    }
}
