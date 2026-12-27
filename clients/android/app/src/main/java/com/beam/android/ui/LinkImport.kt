package com.beam.android.ui

import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.util.Base64

/**
 * Pure, bounded validator for imported tunnel links (`vless://` or `beam2://`).
 *
 * `beam2://` validation mirrors `beam_core::v2::link` on the Kotlin side and
 * requires the certificate pin that the v2 transport needs, so imports fail
 * closed even without the native parser. Raw links contain secrets and must
 * never be logged or embedded in error text.
 */
object LinkImport {
    const val MAX_LINK_LENGTH: Int = 4096
    const val MAX_BEAM2_LENGTH: Int = 1024
    const val SCHEME_VLESS: String = "vless://"
    const val SCHEME_BEAM2: String = "beam2://"
    const val DEFAULT_BEAM2_SNI: String = "whatsapp.net"

    private const val BEAM2_KEY_LENGTH = 32
    private const val MAX_BEAM2_KEY_TEXT_LENGTH = 44
    private const val BEAM2_PIN_LENGTH = 43
    private const val BEAM2_PIN_BYTES = 32
    private const val MAX_BEAM2_NAME_LENGTH = 64
    private const val MAX_BEAM2_ENCODED_NAME_LENGTH = MAX_BEAM2_NAME_LENGTH * 3
    private const val MAX_BEAM2_TARGET_LENGTH = 255
    private const val MAX_DNS_LABEL_LENGTH = 63

    enum class Kind {
        VLESS,
        BEAM2,
    }

    /** Non-secret `beam2://` display metadata; never carries the shared key. */
    data class Beam2Info(
        val name: String,
        val host: String,
        val port: Int,
        val sni: String,
        val pin: String?,
    )

    sealed class Result {
        data class Accepted(val kind: Kind, val uri: String) : Result()
        data class Rejected(val reason: String) : Result()
    }

    private sealed class Beam2Outcome {
        data class Ok(val info: Beam2Info) : Beam2Outcome()
        data class Error(val reason: String) : Beam2Outcome()
    }

    private class Beam2Reject(val reason: String) : Exception(reason)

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
            trimmed.startsWith(SCHEME_BEAM2) -> when (val outcome = parseBeam2Checked(trimmed)) {
                is Beam2Outcome.Ok -> Result.Accepted(Kind.BEAM2, trimmed)
                is Beam2Outcome.Error -> Result.Rejected(outcome.reason)
            }
            else -> Result.Rejected("Unsupported link scheme")
        }
    }

    /** Parses a `beam2://` link and returns only its non-secret metadata. */
    fun parseBeam2(raw: String?): Beam2Info? {
        if (raw == null) return null
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed.length > MAX_BEAM2_LENGTH) return null
        if (!trimmed.startsWith(SCHEME_BEAM2)) return null
        return (parseBeam2Checked(trimmed) as? Beam2Outcome.Ok)?.info
    }

    private fun parseBeam2Checked(link: String): Beam2Outcome {
        if (link.length > MAX_BEAM2_LENGTH) {
            return Beam2Outcome.Error("beam2 link exceeds maximum length")
        }
        val rest = link.removePrefix(SCHEME_BEAM2)
        if (rest.isEmpty() || rest.any { it !in '!'..'~' }) {
            return Beam2Outcome.Error("beam2 link contains an invalid character")
        }
        return try {
            val question = rest.indexOf('?')
            val authority: String
            val query: String?
            if (question >= 0) {
                authority = rest.substring(0, question)
                query = rest.substring(question + 1)
                if (query.contains('?')) reject("beam2 link has a malformed query")
            } else {
                authority = rest
                query = null
            }

            val at = authority.indexOf('@')
            if (at < 0) reject("beam2 link has a malformed authority")
            val keyText = authority.substring(0, at)
            val hostPort = authority.substring(at + 1)
            if (hostPort.contains('@')) reject("beam2 link has a malformed authority")
            if (!isValidBeam2Key(keyText)) reject("beam2 link has an invalid authentication key")

            val colon = hostPort.lastIndexOf(':')
            if (colon < 0) reject("beam2 link has an invalid port")
            val host = hostPort.substring(0, colon)
            val portText = hostPort.substring(colon + 1)
            if (host.contains(':') || host.contains('[') || host.contains(']')) {
                reject("beam2 link has an invalid host")
            }
            if (!isValidBeam2Host(host)) reject("beam2 link has an invalid host")
            val port = parseBeam2Port(portText) ?: reject("beam2 link has an invalid port")

            var sni: String? = null
            var name = ""
            var pin: String? = null
            var seenSni = false
            var seenName = false
            var seenPin = false
            if (query != null) {
                if (query.isEmpty()) reject("beam2 link has a malformed query")
                for (pair in query.split('&')) {
                    val equals = pair.indexOf('=')
                    if (equals < 0) reject("beam2 link has a malformed query")
                    val parameter = pair.substring(0, equals)
                    val value = pair.substring(equals + 1)
                    when (parameter) {
                        "sni" -> {
                            if (seenSni) reject("beam2 link repeats a query parameter")
                            if (!isValidBeam2Sni(value)) reject("beam2 link has an invalid SNI")
                            sni = value
                            seenSni = true
                        }
                        "name" -> {
                            if (seenName) reject("beam2 link repeats a query parameter")
                            name = decodeBeam2Name(value)
                            seenName = true
                        }
                        "pin" -> {
                            if (seenPin) reject("beam2 link repeats a query parameter")
                            if (!isValidBeam2Pin(value)) {
                                reject("beam2 link has an invalid certificate pin")
                            }
                            pin = value
                            seenPin = true
                        }
                        "" -> reject("beam2 link has a malformed query")
                        else -> reject("beam2 link has an unknown query parameter")
                    }
                }
            }
            val requiredPin = pin ?: reject("beam2 link is missing certificate pin")
            Beam2Outcome.Ok(
                Beam2Info(
                    name = name,
                    host = host,
                    port = port,
                    sni = sni ?: DEFAULT_BEAM2_SNI,
                    pin = requiredPin,
                ),
            )
        } catch (e: Beam2Reject) {
            Beam2Outcome.Error(e.reason)
        }
    }

    private fun reject(reason: String): Nothing = throw Beam2Reject(reason)

    private fun isValidBeam2Key(encoded: String): Boolean {
        if (encoded.isEmpty() || encoded.length > MAX_BEAM2_KEY_TEXT_LENGTH) return false
        val decoded = decodeBase64UrlNoPad(encoded) ?: return false
        if (decoded.size != BEAM2_KEY_LENGTH) return false
        val first = decoded[0]
        return decoded.any { it != first }
    }

    private fun isValidBeam2Pin(pin: String): Boolean {
        if (pin.length != BEAM2_PIN_LENGTH || pin.contains('=')) return false
        val decoded = decodeBase64UrlNoPad(pin) ?: return false
        return decoded.size == BEAM2_PIN_BYTES
    }

    private fun decodeBase64UrlNoPad(text: String): ByteArray? {
        if (text.isEmpty() || text.length % 4 == 1) return null
        if (text.any { !isBase64UrlChar(it) }) return null
        val decoded = try {
            Base64.getUrlDecoder().decode(text)
        } catch (_: IllegalArgumentException) {
            return null
        }
        val canonical = Base64.getUrlEncoder().withoutPadding().encodeToString(decoded)
        return if (canonical == text) decoded else null
    }

    private fun isBase64UrlChar(c: Char): Boolean =
        c in 'A'..'Z' || c in 'a'..'z' || c in '0'..'9' || c == '-' || c == '_'

    private fun parseBeam2Port(text: String): Int? {
        if (text.isEmpty() || text.length > 5 || text.any { it !in '0'..'9' }) return null
        val port = text.toIntOrNull() ?: return null
        return port.takeIf { it in 1..65535 }
    }

    private fun isValidBeam2Host(host: String): Boolean {
        if (host.isEmpty() || host.length > MAX_BEAM2_TARGET_LENGTH) return false
        if (isCanonicalIpv4(host)) return true
        if (looksLikeNumericHost(host)) return false
        return isDnsHostname(host)
    }

    private fun isCanonicalIpv4(host: String): Boolean {
        val parts = host.split('.')
        if (parts.size != 4) return false
        return parts.all { part ->
            part.isNotEmpty() &&
                part.length <= 3 &&
                (part.length == 1 || part[0] != '0') &&
                part.all { it in '0'..'9' } &&
                (part.toIntOrNull()?.let { it in 0..255 } == true)
        }
    }

    private fun isValidBeam2Sni(sni: String): Boolean =
        isDnsHostname(sni) && !looksLikeNumericHost(sni)

    private fun isDnsHostname(name: String): Boolean {
        if (name.isEmpty() || name.length > MAX_BEAM2_TARGET_LENGTH) return false
        return name.split('.').all { label ->
            label.isNotEmpty() &&
                label.length <= MAX_DNS_LABEL_LENGTH &&
                !label.startsWith('-') &&
                !label.endsWith('-') &&
                label.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '-' }
        }
    }

    private fun looksLikeNumericHost(host: String): Boolean {
        if (host.isEmpty()) return false
        return host.split('.').all { label ->
            val hex = when {
                label.startsWith("0x") -> label.substring(2)
                label.startsWith("0X") -> label.substring(2)
                else -> null
            }
            if (hex != null) {
                hex.isNotEmpty() && hex.all {
                    it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F'
                }
            } else {
                label.isNotEmpty() && label.all { it in '0'..'9' }
            }
        }
    }

    private fun decodeBeam2Name(input: String): String {
        if (input.length > MAX_BEAM2_ENCODED_NAME_LENGTH) {
            reject("beam2 link has an invalid name")
        }
        val bytes = ByteArray(input.length)
        var size = 0
        var index = 0
        while (index < input.length) {
            val c = input[index]
            if (c == '%') {
                if (index + 2 >= input.length) {
                    reject("beam2 link has an invalid percent escape")
                }
                val high = hexValue(input[index + 1])
                    ?: reject("beam2 link has an invalid percent escape")
                val low = hexValue(input[index + 2])
                    ?: reject("beam2 link has an invalid percent escape")
                bytes[size++] = ((high shl 4) or low).toByte()
                index += 3
            } else {
                if (!isUnreserved(c)) reject("beam2 link has an invalid name")
                bytes[size++] = c.code.toByte()
                index += 1
            }
        }
        val decoded = try {
            Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes, 0, size))
                .toString()
        } catch (_: CharacterCodingException) {
            reject("beam2 link has an invalid percent escape")
        }
        if (decoded.toByteArray(Charsets.UTF_8).size > MAX_BEAM2_NAME_LENGTH ||
            decoded.any { it.isISOControl() }
        ) {
            reject("beam2 link has an invalid name")
        }
        return decoded
    }

    private fun isUnreserved(c: Char): Boolean =
        c in 'A'..'Z' || c in 'a'..'z' || c in '0'..'9' ||
            c == '-' || c == '.' || c == '_' || c == '~'

    private fun hexValue(c: Char): Int? = when (c) {
        in '0'..'9' -> c - '0'
        in 'a'..'f' -> c - 'a' + 10
        in 'A'..'F' -> c - 'A' + 10
        else -> null
    }
}
