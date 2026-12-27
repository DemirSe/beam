package com.beam.android.vpn

import android.net.IpPrefix
import android.net.VpnService
import android.os.Build
import android.util.Log
import java.net.InetAddress

/**
 * Configures a `VpnService.Builder` with the beam TUN addresses, routes,
 * self-exclusion, and API-appropriate bypass rules.
 */
internal object TunBuilder {

    private const val TAG = "TunBuilder"

    fun configure(
        builder: VpnService.Builder,
        packageName: String,
        bypass: List<String>,
        treatAsUnmetered: Boolean,
        dnsServer: String,
    ): VpnService.Builder {
        builder
            .setMtu(VpnConfigBuilder.MTU)
            .addAddress(VpnConfigBuilder.TUN_IPV4, VpnConfigBuilder.TUN_PREFIX)
            // Capture IPv6 so the engine fast-rejects it instead of leaking it clear.
            .addAddress("fd00:be:a::1", 126)
            .addRoute("::", 0)
            .addDnsServer(dnsServer)
            .setBlocking(false)
        if (treatAsUnmetered) {
            builder.setMetered(false)
        }
        try {
            builder.addDisallowedApplication(packageName)
        } catch (e: Exception) {
            Log.w(TAG, "self-exclude failed", e)
        }
        if (Build.VERSION.SDK_INT >= 33) {
            builder.addRoute("0.0.0.0", 0)
            for (cidr in bypass) {
                // IpPrefix takes an InetAddress and a prefix length, not a CIDR
                // string. isValidCidr keeps hostnames out of getByName.
                val text = cidr.trim()
                if (!Ipv4RouteCalculator.isValidCidr(text, allowIpv6 = true)) {
                    Log.w(TAG, "ignoring invalid bypass CIDR: $cidr")
                    continue
                }
                if (Ipv4RouteCalculator.overlapsDnsIpv4(text, dnsServer)) {
                    Log.w(TAG, "ignoring bypass CIDR overlapping TUN DNS: $cidr")
                    continue
                }
                try {
                    builder.excludeRoute(
                        IpPrefix(
                            InetAddress.getByName(text.substringBefore('/')),
                            text.substringAfter('/').toInt(),
                        ),
                    )
                } catch (_: IllegalArgumentException) {
                    Log.w(TAG, "ignoring invalid bypass CIDR: $cidr")
                }
            }
        } else {
            // API 31-32 has no excludeRoute(): route the complement instead.
            // It always covers 198.19.0.0/30 because overlapping CIDRs were
            // filtered out, and IPv6 bypass is not supported on this path.
            for ((addr, prefix) in Ipv4RouteCalculator.subtractCidrs(bypass, dnsServer)) {
                builder.addRoute(addr, prefix)
            }
        }
        return builder
    }
}
