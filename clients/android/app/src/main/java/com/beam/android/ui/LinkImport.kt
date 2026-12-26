package com.beam.android.ui

/**
 * Pure, bounded classifier for imported tunnel links (`vless://` or `beam2://`).
 *
 * Raw links contain secrets and must never be logged or embedded in error text.
 */
object LinkImport {
    const val MAX_LINK_LENGTH: Int = 4096
    const val SCHEME_VLESS: String = "vless://"
    const val SCHEME_BEAM2: String = "beam2://"

    enum class Kind {
        VLESS,
        BEAM2,
    }

    sealed class Result {
        data class Accepted(val kind: Kind, val uri: String) : Result()
        data class Rejected(val reason: String) : Result()
    }

    fun classify(raw: String?): Result {
        if (raw == null) {
            return Result.Rejected("Link is empty")
        }
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            return Result.Rejected("Link is empty")
        }
        if (trimmed.length > MAX_LINK_LENGTH) {
            return Result.Rejected("Link exceeds maximum length")
        }
        if (trimmed.any { it.isISOControl() || it.isWhitespace() }) {
            return Result.Rejected("Link contains invalid characters")
        }
        return when {
            trimmed.startsWith(SCHEME_VLESS) -> Result.Accepted(Kind.VLESS, trimmed)
            trimmed.startsWith(SCHEME_BEAM2) -> Result.Accepted(Kind.BEAM2, trimmed)
            else -> Result.Rejected("Unsupported link scheme")
        }
    }
}
