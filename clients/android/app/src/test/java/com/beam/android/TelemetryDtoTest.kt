package com.beam.android

import com.beam.android.vpn.TelemetryDto
import com.beam.android.vpn.VpnState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class TelemetryDtoTest {

    @Test
    fun `parses full live telemetry payload`() {
        val json = """
            {
              "active_tcp_flows": 7,
              "active_udp_sessions": 2,
              "bytes_tx": 1048576,
              "bytes_rx": 8388608,
              "last_rtt_ms": 42,
              "dial_failures": 1,
              "drops": 3,
              "state": 2
            }
        """.trimIndent()
        val dto = TelemetryDto.fromJson(json)
        assertEquals(7L, dto.activeTcpFlows)
        assertEquals(2L, dto.activeUdpSessions)
        assertEquals(1048576L, dto.bytesTx)
        assertEquals(8388608L, dto.bytesRx)
        assertEquals(42L, dto.lastRttMs)
        assertEquals(1L, dto.dialFailures)
        assertEquals(3L, dto.drops)
        assertEquals(VpnState.CONNECTED, dto.state)
    }

    @Test
    fun `preserves null optional fields`() {
        val json = """
            {
              "active_tcp_flows": 0,
              "active_udp_sessions": 0,
              "bytes_tx": null,
              "bytes_rx": null,
              "last_rtt_ms": null,
              "dial_failures": 0,
              "drops": 0,
              "state": 0
            }
        """.trimIndent()
        val dto = TelemetryDto.fromJson(json)
        assertNull(dto.bytesTx)
        assertNull(dto.bytesRx)
        assertNull(dto.lastRttMs)
        assertEquals(VpnState.DISCONNECTED, dto.state)
    }

    @Test
    fun `parses additive wave two counters`() {
        val json = """
            {
              "active_tcp_flows": 3,
              "active_udp_sessions": 1,
              "bytes_tx": 10,
              "bytes_rx": 20,
              "last_rtt_ms": 9,
              "dial_failures": 4,
              "drops": 5,
              "consecutive_dial_failures": 6,
              "tcp_limit_drops": 7,
              "dial_throttled_drops": 8,
              "tun_tx_full_drops": 9,
              "udp_drops": 10,
              "pool_hits": 11,
              "pool_misses": 12,
              "warm_attempted": 13,
              "warm_spawned": 14,
              "warm_consumed": 15,
              "warm_wasted": 16,
              "pool_late_failures": 17,
              "state": 3
            }
        """.trimIndent()
        val dto = TelemetryDto.fromJson(json)
        assertEquals(6L, dto.consecutiveDialFailures)
        assertEquals(7L, dto.tcpLimitDrops)
        assertEquals(8L, dto.dialThrottledDrops)
        assertEquals(9L, dto.tunTxFullDrops)
        assertEquals(10L, dto.udpDrops)
        assertEquals(11L, dto.poolHits)
        assertEquals(12L, dto.poolMisses)
        assertEquals(13L, dto.warmAttempted)
        assertEquals(14L, dto.warmSpawned)
        assertEquals(15L, dto.warmConsumed)
        assertEquals(16L, dto.warmWasted)
        assertEquals(17L, dto.poolLateFailures)
        assertEquals(VpnState.DEGRADED, dto.state)
    }

    @Test
    fun `older payloads without the new counters default them to zero`() {
        val json = """
            {
              "active_tcp_flows": 7,
              "active_udp_sessions": 2,
              "bytes_tx": 1048576,
              "bytes_rx": 8388608,
              "last_rtt_ms": 42,
              "dial_failures": 1,
              "drops": 3,
              "state": 2
            }
        """.trimIndent()
        val dto = TelemetryDto.fromJson(json)
        assertEquals(0L, dto.consecutiveDialFailures)
        assertEquals(0L, dto.tcpLimitDrops)
        assertEquals(0L, dto.dialThrottledDrops)
        assertEquals(0L, dto.tunTxFullDrops)
        assertEquals(0L, dto.udpDrops)
        assertEquals(0L, dto.poolHits)
        assertEquals(0L, dto.poolMisses)
        assertEquals(0L, dto.warmAttempted)
        assertEquals(0L, dto.warmSpawned)
        assertEquals(0L, dto.warmConsumed)
        assertEquals(0L, dto.warmWasted)
        assertEquals(0L, dto.poolLateFailures)
        // Pre-existing fields are unaffected by the additive ones.
        assertEquals(7L, dto.activeTcpFlows)
        assertEquals(1048576L, dto.bytesTx)
        assertEquals(VpnState.CONNECTED, dto.state)
    }

    @Test
    fun `null additive counters fall back to zero`() {
        val json = """
            {
              "consecutive_dial_failures": null,
              "tcp_limit_drops": null,
              "dial_throttled_drops": null,
              "tun_tx_full_drops": null,
              "udp_drops": null,
              "pool_hits": null,
              "pool_misses": null,
              "warm_attempted": null,
              "warm_spawned": null,
              "warm_consumed": null,
              "warm_wasted": null,
              "pool_late_failures": null,
              "state": 0
            }
        """.trimIndent()
        val dto = TelemetryDto.fromJson(json)
        assertEquals(TelemetryDto(), dto)
    }

    @Test
    fun `falls back cleanly on blank or malformed json`() {
        assertEquals(TelemetryDto(), TelemetryDto.fromJson(""))
        assertEquals(TelemetryDto(), TelemetryDto.fromJson("   "))
        assertEquals(TelemetryDto(), TelemetryDto.fromJson("{not-json"))
    }
}
