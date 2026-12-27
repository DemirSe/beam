package com.beam.android.vpn

import com.beam.android.storage.AppSettings
import com.beam.android.storage.SettingsValidator
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnConfigBuilderTest {

    @Test
    fun `build emits Rust AndroidEngineConfig schema`() {
        val json = VpnConfigBuilder.buildConfigJson(
            vlessUri = "vless://uuid@example.com:443?security=reality#t",
            dohUrl = "https://cloudflare-dns.com/dns-query",
            rejectQuic = true,
            serverIp = "203.0.113.10",
        )
        val o = JSONObject(json)
        assertEquals("vless://uuid@example.com:443?security=reality#t", o.getString("vless_uri"))
        assertEquals(8192, o.getInt("mtu"))
        assertFalse(o.has("tun_name"))
        assertEquals("198.19.0.1", o.getString("tun_ipv4"))
        assertEquals("198.19.0.2", o.getString("tun_dns_ipv4"))
        assertEquals("https://cloudflare-dns.com/dns-query", o.getString("doh_url"))
        assertTrue(o.getBoolean("reject_quic"))
        assertEquals("203.0.113.10", o.getString("server_ip"))
        assertEquals("info", o.getString("log_level"))
        assertEquals(300, o.getInt("dns_stale_grace_secs"))
        assertFalse(o.has("v2_uri"))
    }

    @Test
    fun `beam2 profile emits v2_uri and DoH interceptor config`() {
        val link = "beam2://AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dw@203.0.113.10:8443?sni=whatsapp.net&name=phone&pin=ERERERERERERERERERERERERERERERERERERERERERE"
        val o = JSONObject(
            VpnConfigBuilder.buildConfigJson(
                vlessUri = link,
                dohUrl = "https://cloudflare-dns.com/dns-query",
                rejectQuic = true,
                serverIp = "203.0.113.10",
                maxTcpConnections = 128,
            ),
        )
        assertFalse(o.has("vless_uri"))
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
        val link = "beam2://AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dw@203.0.113.10:8443?sni=whatsapp.net&name=phone&pin=ERERERERERERERERERERERERERERERERERERERERERE"
        val o = JSONObject(
            VpnConfigBuilder.buildConfigJson(
                vlessUri = link,
                dohUrl = "",
                rejectQuic = true,
                serverIp = "203.0.113.10",
            ),
        )
        assertEquals("", o.getString("doh_url"))
        assertEquals("1.1.1.1", o.getString("tun_dns_ipv4"))
    }

    @Test
    fun `v1 blank DoH advertises public dns and non-blank keeps the interceptor`() {
        val v1 = "vless://uuid@example.com:443?security=reality#t"
        val v2 = "beam2://AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dw@203.0.113.10:8443?sni=whatsapp.net&name=phone&pin=ERERERERERERERERERERERERERERERERERERERERERE"
        assertEquals("198.19.0.2", VpnConfigBuilder.tunDnsIpv4(v1, AppSettings.DEFAULT_DOH_URL))
        assertEquals("1.1.1.1", VpnConfigBuilder.tunDnsIpv4(v1, ""))
        assertEquals("1.1.1.1", VpnConfigBuilder.tunDnsIpv4(v1, "   "))
        assertEquals("198.19.0.2", VpnConfigBuilder.tunDnsIpv4(v2, AppSettings.DEFAULT_DOH_URL))
        assertEquals("1.1.1.1", VpnConfigBuilder.tunDnsIpv4(v2, ""))

        val v1Blank = JSONObject(
            VpnConfigBuilder.buildConfigJson(
                vlessUri = v1,
                dohUrl = "",
                rejectQuic = true,
            ),
        )
        assertEquals("1.1.1.1", v1Blank.getString("tun_dns_ipv4"))
        assertEquals("", v1Blank.getString("doh_url"))
        val v1Doh = JSONObject(
            VpnConfigBuilder.buildConfigJson(
                vlessUri = v1,
                dohUrl = AppSettings.DEFAULT_DOH_URL,
                rejectQuic = true,
            ),
        )
        assertEquals("198.19.0.2", v1Doh.getString("tun_dns_ipv4"))
        assertEquals(AppSettings.DEFAULT_DOH_URL, v1Doh.getString("doh_url"))
    }

    @Test
    fun `joined multi-ip serverIp is emitted verbatim`() {
        // The initial-connect candidate list rides the same comma format as
        // the network-change notify; the Rust parser splits and validates it.
        val joined = "203.0.113.10,2001:db8::1"
        val o = JSONObject(
            VpnConfigBuilder.buildConfigJson(
                vlessUri = "vless://x",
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
            vlessUri = "vless://x",
            dohUrl = "https://dns.nextdns.io",
            rejectQuic = false,
            dnsStaleGraceSecs = grace,
        )
        // Both boundaries are accepted by the Rust validator.
        assertEquals(0, JSONObject(build(0)).getInt("dns_stale_grace_secs"))
        assertEquals(86_400, JSONObject(build(86_400)).getInt("dns_stale_grace_secs"))
        // Out-of-range values fail here instead of rejecting the whole
        // engine config inside `nativeStart`.
        org.junit.Assert.assertThrows(IllegalArgumentException::class.java) { build(-1) }
        org.junit.Assert.assertThrows(IllegalArgumentException::class.java) { build(86_401) }
    }

    @Test
    fun `dns stale grace zero disables serve-stale`() {
        val o = JSONObject(
            VpnConfigBuilder.buildConfigJson(
                vlessUri = "vless://x",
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
                vlessUri = "vless://x",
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
    fun `v2 sanitize blocks bypasses overlapping the public tun dns`() {
        val v2 = "beam2://AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dw@203.0.113.10:8443?sni=whatsapp.net&name=phone&pin=ERERERERERERERERERERERERERERERERERERERERERE"
        val dns = VpnConfigBuilder.tunDnsIpv4(v2)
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
    fun `v1 sanitize keeps the existing tun subnet behavior`() {
        val v1 = "vless://uuid@example.com:443?security=reality#t"
        val dns = VpnConfigBuilder.tunDnsIpv4(v1, AppSettings.DEFAULT_DOH_URL)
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
        val v1 = "vless://uuid@example.com:443?security=reality#t"
        val v2 = "beam2://AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dw@203.0.113.10:8443?sni=whatsapp.net&name=phone&pin=ERERERERERERERERERERERERERERERERERERERERERE"
        val cidrs = listOf("192.168.0.0/16", "1.1.1.1/32", "10.0.0.0/8")
        assertEquals("1.1.1.1/32", VpnConfigBuilder.firstBypassOverlappingDns(cidrs, v1, ""))
        assertEquals("1.1.1.1/32", VpnConfigBuilder.firstBypassOverlappingDns(cidrs, v2, ""))
        assertNull(VpnConfigBuilder.firstBypassOverlappingDns(cidrs, v1, AppSettings.DEFAULT_DOH_URL))
        assertNull(VpnConfigBuilder.firstBypassOverlappingDns(cidrs, v2, AppSettings.DEFAULT_DOH_URL))
    }

    @Test
    fun `recommended tcp cap scales with device ram`() {
        val gib = 1024L * 1024 * 1024
        assertEquals(128, VpnConfigBuilder.recommendedMaxTcpConnections(0L))
        assertEquals(128, VpnConfigBuilder.recommendedMaxTcpConnections(4L * gib))
        assertEquals(256, VpnConfigBuilder.recommendedMaxTcpConnections(6L * gib))
        assertEquals(256, VpnConfigBuilder.recommendedMaxTcpConnections(8L * gib))

        val json = VpnConfigBuilder.buildConfigJson(
            vlessUri = "vless://example",
            dohUrl = AppSettings.DEFAULT_DOH_URL,
            rejectQuic = true,
            maxTcpConnections = 256,
        )
        assertEquals(256, org.json.JSONObject(json).getInt("max_tcp_connections"))
    }
}

class TelemetryDtoTest {

    @Test
    fun `fromJson parses engine snapshot`() {
        val dto = TelemetryDto.fromJson(
            """{"active_tcp_flows":3,"active_udp_sessions":5,"bytes_tx":100,"bytes_rx":200,"last_rtt_ms":42,"dial_failures":1,"drops":2,"state":2}""",
        )
        assertEquals(3, dto.activeTcpFlows)
        assertEquals(5, dto.activeUdpSessions)
        assertEquals(100L, dto.bytesTx)
        assertEquals(200L, dto.bytesRx)
        assertEquals(42L, dto.lastRttMs)
        assertEquals(1, dto.dialFailures)
        assertEquals(2, dto.drops)
        assertEquals(VpnState.CONNECTED, dto.state)
    }

    @Test
    fun `fromJson parses warm pool counters and defaults them when absent`() {
        val dto = TelemetryDto.fromJson(
            """{"warm_attempted":31,"warm_spawned":32,"warm_consumed":33,"warm_wasted":34,"pool_late_failures":35,"state":2}""",
        )
        assertEquals(31L, dto.warmAttempted)
        assertEquals(32L, dto.warmSpawned)
        assertEquals(33L, dto.warmConsumed)
        assertEquals(34L, dto.warmWasted)
        assertEquals(35L, dto.poolLateFailures)
        assertEquals(VpnState.CONNECTED, dto.state)

        // Older payloads without the warm counters default them to zero.
        val older = TelemetryDto.fromJson("""{"state":2}""")
        assertEquals(0L, older.warmAttempted)
        assertEquals(0L, older.warmSpawned)
        assertEquals(0L, older.warmConsumed)
        assertEquals(0L, older.warmWasted)
        assertEquals(0L, older.poolLateFailures)
    }

    @Test
    fun `fromJson tolerates blank, garbage and null counters`() {
        assertEquals(TelemetryDto(), TelemetryDto.fromJson(""))
        assertEquals(TelemetryDto(), TelemetryDto.fromJson("not json"))
        assertNull(TelemetryDto.fromJson("{}").lastRttMs)
        val idle = TelemetryDto.fromJson(
            """{"bytes_tx":null,"bytes_rx":null,"last_rtt_ms":null,"state":0}""",
        )
        assertNull(idle.bytesTx)
        assertNull(idle.bytesRx)
        assertNull(idle.lastRttMs)
    }

    @Test
    fun `state ordinals match contract`() {
        assertEquals(0, VpnState.DISCONNECTED)
        assertEquals(1, VpnState.CONNECTING)
        assertEquals(2, VpnState.CONNECTED)
        assertEquals(3, VpnState.DEGRADED)
        assertEquals(4, VpnState.DISCONNECTING)
    }
}
