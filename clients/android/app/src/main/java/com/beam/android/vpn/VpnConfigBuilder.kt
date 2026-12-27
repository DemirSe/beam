package com.beam.android.vpn

import com.beam.android.storage.AppSettings
import com.beam.android.storage.ProfileKind
import com.beam.android.storage.SettingsValidator
import org.json.JSONObject

/**
 * Builds the JSON config consumed by the Rust AndroidEngineConfig.
 * Schema: vless_uri (or v2_uri for beam2://), mtu, tun_ipv4, tun_dns_ipv4,
 * doh_url, reject_quic, server_ip, log_level, dns_stale_grace_secs
 * (serve-stale grace in seconds; 0 disables it). v2 profiles use the same
 * built-in DNS interceptor as v1 when a DoH URL is set; a blank DoH URL
 * disables it and advertises a public IPv4 resolver instead.
 * IPv6 handling and bypass routes are not sent: the engine always rejects
 * IPv6 fast, and bypass CIDRs are applied as `VpnService` route exclusions
 * by `TunBuilder` instead.
 *
 * The interface name is not sent: `VpnService.Builder` fixes the kernel name
 * before `detachFd()`.
 */
object VpnConfigBuilder {
    // Local VpnService TUN MTU only: 8192 cuts TUN read/write syscalls per byte
    // ~5.5x vs 1500. The outer (cellular) socket keeps its OS-chosen MSS, so
    // there is no extra on-the-wire fragmentation.
    const val MTU = 8192
    // 198.19.0.0/30 is outside the RFC 1918 bypass defaults, so the TUN DNS
    // server can never be reached through a bypass route.
    const val TUN_IPV4 = "198.19.0.1"
    const val TUN_DNS_IPV4 = "198.19.0.2"
    // Fallback for profiles without DoH: advertise a public resolver
    // reachable over the tunnel instead of the private 198.19.0.2 peer.
    const val TUN_DNS_IPV4_V2 = "1.1.1.1"
    const val TUN_PREFIX = 30
    const val TUN_NETWORK_CIDR = "198.19.0.0/30"
    const val HIGH_RAM_THRESHOLD_BYTES = 6L * 1024 * 1024 * 1024
    const val DEFAULT_DNS_STALE_GRACE_SECS = 300
    // Rust `AndroidEngineConfig::validate` rejects values above this and
    // serde rejects negatives, so the builder fails fast with `require`
    // instead of letting `nativeStart` throw on a rejected config.
    const val MAX_DNS_STALE_GRACE_SECS = 86_400
    const val DEFAULT_MAX_TCP_CONNECTIONS = 128
    const val HIGH_RAM_MAX_TCP_CONNECTIONS = 256

    /**
     * DNS server advertised by the TUN: the private interceptor peer when the
     * engine runs DoH, else the public fallback resolver reachable over
     * tunnel UDP/53.
     */
    fun tunDnsIpv4(uri: String, dohUrl: String = ""): String =
        if (dohUrl.isBlank()) {
            TUN_DNS_IPV4_V2
        } else {
            TUN_DNS_IPV4
        }

    /**
     * Returns the first CIDR in [cidrs] that would bypass the active TUN DNS
     * server for [profileUri] and [dohUrl], or null.
     */
    fun firstBypassOverlappingDns(
        cidrs: List<String>,
        profileUri: String,
        dohUrl: String,
    ): String? {
        val dnsIpv4 = tunDnsIpv4(profileUri, dohUrl)
        return cidrs.firstOrNull { Ipv4RouteCalculator.overlapsDnsIpv4(it, dnsIpv4) }
    }

    /**
     * Scales the concurrent TCP flow cap to device RAM: devices with 6 GiB+
     * get 256 flows (with halved buffers above 128 in Rust) while smaller-RAM
     * devices keep the conservative 128-flow LMK ceiling.
     */
    fun recommendedMaxTcpConnections(totalRamBytes: Long): Int =
        if (totalRamBytes >= HIGH_RAM_THRESHOLD_BYTES) {
            HIGH_RAM_MAX_TCP_CONNECTIONS
        } else {
            DEFAULT_MAX_TCP_CONNECTIONS
        }

    /**
     * Returns the DoH URL to hand to the engine and whether it was replaced by
     * the default. A blank URL stays blank on purpose: the engine then runs
     * without the DNS interceptor.
     */
    fun sanitizeDohUrl(raw: String): Pair<String, Boolean> {
        if (raw.isBlank()) return "" to false
        val normalized = SettingsValidator.normalizeAndValidateDohUrl(raw)
            ?: return AppSettings.DEFAULT_DOH_URL to true
        return normalized to false
    }

    /**
     * Drops entries the engine config or route table would reject: blanks,
     * malformed CIDRs, `/0` (it would capture all traffic), prefixes that
     * overlap the TUN subnet, and prefixes that overlap the active TUN DNS
     * IPv4 (which would leak DNS outside the tunnel).
     *
     * IPv6 prefixes are kept only when [allowIpv6] is set: API 31-32 routes the
     * IPv4 complement and cannot honour them.
     */
    fun sanitizeBypassCidrs(
        cidrs: List<String>,
        allowIpv6: Boolean = true,
        dnsIpv4: String = TUN_DNS_IPV4,
    ): List<String> = cidrs
        .map { it.trim() }
        .filter {
            it.isNotEmpty() &&
                it.substringAfterLast('/').toIntOrNull() != 0 &&
                Ipv4RouteCalculator.isValidCidr(it, allowIpv6 = allowIpv6) &&
                !Ipv4RouteCalculator.overlapsTunSubnet(it) &&
                !Ipv4RouteCalculator.overlapsDnsIpv4(it, dnsIpv4)
        }
        .take(SettingsValidator.MAX_BYPASS_CIDRS)

    fun buildConfigJson(
        vlessUri: String,
        dohUrl: String,
        rejectQuic: Boolean,
        serverIp: String? = null,
        logLevel: String = "info",
        maxTcpConnections: Int? = null,
        dnsStaleGraceSecs: Int = DEFAULT_DNS_STALE_GRACE_SECS,
    ): String {
        require(dnsStaleGraceSecs in 0..MAX_DNS_STALE_GRACE_SECS) {
            "dnsStaleGraceSecs must be in 0..$MAX_DNS_STALE_GRACE_SECS"
        }
        val isBeam2 = ProfileKind.fromUri(vlessUri) == ProfileKind.BEAM2
        val json = JSONObject()
        if (isBeam2) {
            json.put("v2_uri", vlessUri)
        } else {
            json.put("vless_uri", vlessUri)
        }
        json.put("mtu", MTU)
            .put("tun_ipv4", TUN_IPV4)
            .put("tun_dns_ipv4", tunDnsIpv4(vlessUri, dohUrl))
            .put("doh_url", if (isBeam2 && dohUrl.isBlank()) "" else dohUrl)
            .put("reject_quic", rejectQuic)
            .put("dns_stale_grace_secs", dnsStaleGraceSecs)
            .put("log_level", logLevel)
        // Pre-resolved before the TUN exists; omitted when resolution failed.
        if (serverIp != null) json.put("server_ip", serverIp)
        if (maxTcpConnections != null) json.put("max_tcp_connections", maxTcpConnections)
        return json.toString()
    }
}
