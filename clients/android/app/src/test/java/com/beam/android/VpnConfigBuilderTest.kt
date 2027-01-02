package com.beam.android

import com.beam.android.storage.AppSettings
import com.beam.android.storage.SettingsValidator
import com.beam.android.vpn.VpnConfigBuilder
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnConfigBuilderTest {
    private val link =
        "beam2://AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dw@203.0.113.10:8443?sni=whatsapp.net&name=phone&pin=ERERERERERERERERERERERERERERERERERERERERERE"
    private val legacyKey = "vle" + "ss_uri"

    @Test
    fun `build emits Rust AndroidEngineConfig schema`() {
        val json = VpnConfigBuilder.buildConfigJson(
            uri = link,
            dohUrl = "https://cloudflare-dns.com/dns-query",
            rejectQuic = true,
            serverIp = "203.0.113.10",
        )
        val o = JSONObject(json)
        assertEquals(link, o.getString("v2_uri"))
        assertFalse(o.has(legacyKey))
        assertEquals(8192, o.getInt("mtu"))
        assertFalse(o.has("tun_name"))
        assertEquals("198.19.0.1", o.getString("tun_ipv4"))
        assertEquals("198.19.0.2", o.getString("tun_dns_ipv4"))
        assertEquals("https://cloudflare-dns.com/dns-query", o.getString("doh_url"))
        assertTrue(o.getBoolean("reject_quic"))
        assertEquals("203.0.113.10", o.getString("server_ip"))
        assertEquals("info", o.getString("log_level"))
        assertEquals(300, o.getInt("dns_stale_grace_secs"))
    }

    @Test
    fun `beam2 profile emits v2_uri and DoH interceptor config`() {
        val o = JSONObject(
            VpnConfigBuilder.buildConfigJson(
                uri = link,
                dohUrl = "https://cloudflare-dns.com/dns-query",
                rejectQuic = true,
                serverIp = "203.0.113.10",
                maxTcpConnections = 128,
            ),
        )
        assertFalse(o.has(legacyKey))
        assertEquals(link, o.getString("v2_uri"))
        assertEquals("https://cloudflare-dns.com/dns-query", o.getString("doh_url"))
        assertEquals("203.0.113.10", o.getString("server_ip"))
        assertEquals(VpnConfigBuilder.MTU, o.getInt("mtu"))
        assertEquals("198.19.0.1", o.getString("tun_ipv4"))
        assertEquals("198.19.0.2", o.getString("tun_dns_ipv4"))
        assertEquals(128, o.getInt("max_tcp_connections"))
    }

    @Test
    fun `beam2 profile without DoH falls back to public dns`() {
        val o = JSONObject(
            VpnConfigBuilder.buildConfigJson(
                uri = link,
                dohUrl = "",
                rejectQuic = true,
                serverIp = "203.0.113.10",
            ),
        )
        assertEquals("", o.getString("doh_url"))
        assertEquals("1.1.1.1", o.getString("tun_dns_ipv4"))
    }

    @Test
    fun `blank DoH advertises public dns and non-blank keeps the interceptor`() {
        assertEquals("198.19.0.2", VpnConfigBuilder.tunDnsIpv4(link, AppSettings.DEFAULT_DOH_URL))
        assertEquals("1.1.1.1", VpnConfigBuilder.tunDnsIpv4(link, ""))
        assertEquals("1.1.1.1", VpnConfigBuilder.tunDnsIpv4(link, "   "))

        val blank = JSONObject(
            VpnConfigBuilder.buildConfigJson(
                uri = link,
                dohUrl = "",
                rejectQuic = true,
            ),
        )
        assertEquals("1.1.1.1", blank.getString("tun_dns_ipv4"))
        assertEquals("", blank.getString("doh_url"))
        val doh = JSONObject(
            VpnConfigBuilder.buildConfigJson(
                uri = link,
                dohUrl = AppSettings.DEFAULT_DOH_URL,
                rejectQuic = true,
            ),
        )
        assertEquals("198.19.0.2", doh.getString("tun_dns_ipv4"))
        assertEquals(AppSettings.DEFAULT_DOH_URL, doh.getString("doh_url"))
    }

    @Test
    fun `joined multi-ip serverIp is emitted verbatim`() {
        val joined = "203.0.113.10,2001:db8::1"
        val o = JSONObject(
            VpnConfigBuilder.buildConfigJson(
                uri = "beam2://example",
                dohUrl = "https://dns.nextdns.io",
                rejectQuic = false,
                serverIp = joined,
            ),
        )
        assertEquals(joined, o.getString("server_ip"))
    }

    @Test
    fun `dns stale grace bounds are enforced before native start`() {
        fun build(grace: Int) = VpnConfigBuilder.buildConfigJson(
            uri = "beam2://example",
            dohUrl = "https://dns.nextdns.io",
            rejectQuic = false,
            dnsStaleGraceSecs = grace,
        )
        assertEquals(0, JSONObject(build(0)).getInt("dns_stale_grace_secs"))
        assertEquals(86_400, JSONObject(build(86_400)).getInt("dns_stale_grace_secs"))
        org.junit.Assert.assertThrows(IllegalArgumentException::class.java) { build(-1) }
        org.junit.Assert.assertThrows(IllegalArgumentException::class.java) { build(86_401) }
    }

    @Test
    fun `dns stale grace zero disables serve-stale`() {
        val o = JSONObject(
            VpnConfigBuilder.buildConfigJson(
                uri = "beam2://example",
                dohUrl = "https://dns.nextdns.io",
                rejectQuic = false,
                dnsStaleGraceSecs = 0,
            ),
        )
        assertEquals(0, o.getInt("dns_stale_grace_secs"))
    }

    @Test
    fun `unresolved server host omits server_ip`() {
        val o = JSONObject(
            VpnConfigBuilder.buildConfigJson(
                uri = "beam2://example",
                dohUrl = "https://dns.nextdns.io",
                rejectQuic = false,
            ),
        )
        assertFalse(o.has("server_ip"))
    }

    @Test
    fun `invalid stored doh url falls back to the default`() {
        assertEquals(
            AppSettings.DEFAULT_DOH_URL to true,
            VpnConfigBuilder.sanitizeDohUrl("http://not-https.example/dns-query"),
        )
        assertEquals(
            AppSettings.DEFAULT_DOH_URL to true,
            VpnConfigBuilder.sanitizeDohUrl("sentinel.invalid"),
        )
    }

    @Test
    fun `blank doh url stays blank so dns interception stays off`() {
        assertEquals("" to false, VpnConfigBuilder.sanitizeDohUrl(""))
        assertEquals("" to false, VpnConfigBuilder.sanitizeDohUrl("   "))
        assertEquals(
            AppSettings.DOH_NEXTDNS to false,
            VpnConfigBuilder.sanitizeDohUrl("  ${AppSettings.DOH_NEXTDNS}  "),
        )
    }

    @Test
    fun `sanitize drops invalid tun overlapping and default routes`() {
        val input = listOf(
            "10.0.0.0/8",
            " 192.168.0.0/16 ",
            "not-a-cidr",
            "10.0.0.0/33",
            "198.19.0.2/32",
            "0.0.0.0/0",
            "::/0",
            "::/00",
            "fd00:be:a::/0",
            "",
        )
        assertEquals(
            listOf("10.0.0.0/8", "192.168.0.0/16"),
            VpnConfigBuilder.sanitizeBypassCidrs(input),
        )
    }

    @Test
    fun `sanitize blocks bypasses overlapping the public tun dns`() {
        val dns = VpnConfigBuilder.tunDnsIpv4(link)
        assertEquals("1.1.1.1", dns)
        val input = listOf(
            "1.1.1.1/32",
            "1.0.0.0/8",
            "1.1.0.0/16",
            "198.19.0.2/32",
            "192.168.0.0/16",
            "10.0.0.0/8",
        )
        assertEquals(
            listOf("192.168.0.0/16", "10.0.0.0/8"),
            VpnConfigBuilder.sanitizeBypassCidrs(input, dnsIpv4 = dns),
        )
    }

    @Test
    fun `sanitize keeps the existing tun subnet behavior`() {
        val dns = VpnConfigBuilder.tunDnsIpv4(link, AppSettings.DEFAULT_DOH_URL)
        assertEquals("198.19.0.2", dns)
        assertEquals(
            listOf("198.19.0.4/30", "1.1.1.1/32", "192.168.0.0/16"),
            VpnConfigBuilder.sanitizeBypassCidrs(
                listOf(
                    "198.19.0.0/30",
                    "198.19.0.2/32",
                    "198.19.0.4/30",
                    "1.1.1.1/32",
                    "192.168.0.0/16",
                ),
                dnsIpv4 = dns,
            ),
        )
    }

    @Test
    fun `sanitize caps bypass entries at the engine limit`() {
        val many = List(SettingsValidator.MAX_BYPASS_CIDRS + 5) { "10.0.0.0/8" }
        assertEquals(
            SettingsValidator.MAX_BYPASS_CIDRS,
            VpnConfigBuilder.sanitizeBypassCidrs(many).size,
        )
    }

    @Test
    fun `ipv6 bypass needs api 33 where exclude route exists`() {
        val input = listOf("10.0.0.0/8", "fd00::/8")
        assertEquals(
            listOf("10.0.0.0/8"),
            VpnConfigBuilder.sanitizeBypassCidrs(input, allowIpv6 = false),
        )
        assertEquals(input, VpnConfigBuilder.sanitizeBypassCidrs(input))
    }

    @Test
    fun `bypass dns helper catches public fallback only when DoH is blank`() {
        val cidrs = listOf("192.168.0.0/16", "1.1.1.1/32", "10.0.0.0/8")
        assertEquals("1.1.1.1/32", VpnConfigBuilder.firstBypassOverlappingDns(cidrs, link, ""))
        assertNull(VpnConfigBuilder.firstBypassOverlappingDns(cidrs, link, AppSettings.DEFAULT_DOH_URL))
    }

    @Test
    fun `recommended tcp cap scales with device ram`() {
        val gib = 1024L * 1024 * 1024
        assertEquals(128, VpnConfigBuilder.recommendedMaxTcpConnections(0L))
        assertEquals(128, VpnConfigBuilder.recommendedMaxTcpConnections(4L * gib))
        assertEquals(256, VpnConfigBuilder.recommendedMaxTcpConnections(6L * gib))
        assertEquals(256, VpnConfigBuilder.recommendedMaxTcpConnections(8L * gib))

        val json = VpnConfigBuilder.buildConfigJson(
            uri = "beam2://example",
            dohUrl = AppSettings.DEFAULT_DOH_URL,
            rejectQuic = true,
            maxTcpConnections = 256,
        )
        assertEquals(256, JSONObject(json).getInt("max_tcp_connections"))
    }
}
