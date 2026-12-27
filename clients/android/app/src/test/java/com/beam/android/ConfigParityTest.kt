package com.beam.android

import com.beam.android.storage.SettingsValidator
import com.beam.android.ui.LinkImport
import com.beam.android.vpn.Ipv4RouteCalculator
import com.beam.android.vpn.VpnConfigBuilder
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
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
                case.getBoolean("accept_v4_only"),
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
    fun `beam2 links keep v1 config parity and use the v2 contract`() {
        val link = "beam2://AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dw@203.0.113.10:8443?sni=whatsapp.net&name=phone&pin=ERERERERERERERERERERERERERERERERERERERERERE"
        assertTrue(LinkImport.classify(link) is LinkImport.Result.Accepted)
        val v2 = JSONObject(
            VpnConfigBuilder.buildConfigJson(
                vlessUri = link,
                dohUrl = "https://cloudflare-dns.com/dns-query",
                rejectQuic = true,
                serverIp = "203.0.113.10",
            ),
        )
        assertEquals(link, v2.getString("v2_uri"))
        assertFalse(v2.has("vless_uri"))
        assertEquals("https://cloudflare-dns.com/dns-query", v2.getString("doh_url"))
        assertEquals("198.19.0.2", v2.getString("tun_dns_ipv4"))
        assertEquals(v2.getInt("mtu"), resource("mobile-limits.json").getInt("mtu"))

        val v2NoDoh = JSONObject(
            VpnConfigBuilder.buildConfigJson(
                vlessUri = link,
                dohUrl = "",
                rejectQuic = true,
                serverIp = "203.0.113.10",
            ),
        )
        assertEquals("", v2NoDoh.getString("doh_url"))
        assertEquals("1.1.1.1", v2NoDoh.getString("tun_dns_ipv4"))

        val v1 = JSONObject(
            VpnConfigBuilder.buildConfigJson(
                vlessUri = "vless://uuid@203.0.113.10:443?security=reality",
                dohUrl = "https://cloudflare-dns.com/dns-query",
                rejectQuic = true,
                serverIp = "203.0.113.10",
            ),
        )
        assertEquals("vless://uuid@203.0.113.10:443?security=reality", v1.getString("vless_uri"))
        assertEquals("https://cloudflare-dns.com/dns-query", v1.getString("doh_url"))
        assertEquals("198.19.0.2", v1.getString("tun_dns_ipv4"))
        assertFalse(v1.has("v2_uri"))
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
