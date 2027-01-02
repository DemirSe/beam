package com.beam.android.storage

enum class ProfileKind(val wire: String) {
    BEAM2("beam2");

    companion object {
        fun fromUri(uri: String): ProfileKind? =
            if (uri.trim().startsWith("beam2://", ignoreCase = true)) BEAM2 else null

        fun fromStored(raw: String?, uri: String): ProfileKind? {
            val byUri = fromUri(uri) ?: return null
            return when (raw?.trim()?.lowercase()) {
                null, "", BEAM2.wire -> byUri
                else -> null
            }
        }
    }
}

data class VlessProfile(
    val id: String,
    val name: String,
    val uri: String,
    val serverHost: String,
    val serverPort: Int,
    val createdAtMs: Long,
    val kind: ProfileKind = ProfileKind.BEAM2,
)

data class AppSettings(
    val dohUrl: String = DEFAULT_DOH_URL,
    val rejectQuic: Boolean = true,
    val bypassCidrs: List<String> = DEFAULT_BYPASS_CIDRS,
    val startOnBoot: Boolean = false,
    val treatAsUnmetered: Boolean = false,
) {
    companion object {
        const val DOH_CLOUDFLARE = "https://cloudflare-dns.com/dns-query"
        const val DOH_NEXTDNS = "https://dns.nextdns.io"
        const val DEFAULT_DOH_URL = DOH_CLOUDFLARE
        val DEFAULT_BYPASS_CIDRS: List<String> = listOf(
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
        )
    }
}
