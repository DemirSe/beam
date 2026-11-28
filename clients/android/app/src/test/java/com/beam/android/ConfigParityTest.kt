package com.beam.android

import com.beam.android.storage.SettingsValidator
import com.beam.android.vpn.Ipv4RouteCalculator
import com.beam.android.vpn.VpnConfigBuilder
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * Reads the same two test resources as
 * `crates/beam-android/tests/mobile_parity.rs`, so a rule or mobile limit that
 * drifts on one side fails one of the two suites.
 */
class ConfigParityTest {

    private fun resource(name: String): JSONObject =
        checkNotNull(javaClass.classLoader?.getResourceAsStream(name)) {
            "missing test resource $name"
        }.bufferedReader().use { JSONObject(it.readText()) }

    @Test
    fun `DoH corpus matches the shared validator`() {
        val cases = resource("config-corpus.json").getJSONArray("doh")
        for (i in 0 until cases.length()) {
            val case = cases.getJSONObject(i)
            val input = case.getString("input")
            val normalized = SettingsValidator.normalizeAndValidateDohUrl(input)
            if (case.getBoolean("accept")) {
                assertEquals(input, case.getString("normalized"), normalized)
            } else {
                assertNull(input, normalized)
            }
        }
    }

    @Test
    fun `CIDR corpus matches the shared parser`() {
        val cases = resource("config-corpus.json").getJSONArray("cidr")
        for (i in 0 until cases.length()) {
            val case = cases.getJSONObject(i)
            val input = case.getString("input")
            assertEquals(
                input,
                case.getBoolean("accept_ipv4_only"),
                Ipv4RouteCalculator.isValidCidr(input, allowIpv6 = false),
            )
            assertEquals(
                input,
                case.getBoolean("accept_ipv6"),
                Ipv4RouteCalculator.isValidCidr(input, allowIpv6 = true),
            )
        }
    }

    @Test
    fun `bypass corpus matches the shared sanitizer`() {
        val cases = resource("config-corpus.json").getJSONArray("bypass")
        for (i in 0 until cases.length()) {
            val case = cases.getJSONObject(i)
            val input = case.getString("input")
            val expected = if (case.getBoolean("kept")) listOf(input) else emptyList<String>()
            assertEquals(
                input,
                expected,
                VpnConfigBuilder.sanitizeBypassCidrs(listOf(input)),
            )
            // API 31-32 passes allowIpv6 = false, which drops every IPv6 prefix.
            val expectedIpv4Only = if (input.contains(':')) emptyList() else expected
            assertEquals(
                input,
                expectedIpv4Only,
                VpnConfigBuilder.sanitizeBypassCidrs(listOf(input), allowIpv6 = false),
            )
        }
    }

    @Test
    fun `constants match the shared limits table`() {
        val limits = resource("mobile-limits.json")
        val threshold = limits.getLong("high_ram_threshold_bytes")
        assertEquals(limits.getInt("mtu"), VpnConfigBuilder.MTU)
        assertEquals(
            limits.getInt("default_max_tcp_connections"),
            VpnConfigBuilder.DEFAULT_MAX_TCP_CONNECTIONS,
        )
        assertEquals(
            limits.getInt("high_ram_max_tcp_connections"),
            VpnConfigBuilder.HIGH_RAM_MAX_TCP_CONNECTIONS,
        )
        assertEquals(threshold, VpnConfigBuilder.HIGH_RAM_THRESHOLD_BYTES)
        assertEquals(limits.getInt("max_bypass_cidrs"), SettingsValidator.MAX_BYPASS_CIDRS)
        assertEquals(
            limits.getInt("default_max_tcp_connections"),
            VpnConfigBuilder.recommendedMaxTcpConnections(threshold - 1),
        )
        assertEquals(
            limits.getInt("high_ram_max_tcp_connections"),
            VpnConfigBuilder.recommendedMaxTcpConnections(threshold),
        )
    }
}
