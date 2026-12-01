package infernics.authenticator.otp

import java.io.ByteArrayOutputStream
import java.util.Locale

/** RFC 4648 Base32 decoder; accepts optional padding, spaces and hyphens. */
object Base32 {
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    fun decode(input: String): ByteArray {
        val normalized = input
            .filterNot { it.isWhitespace() || it == '-' }
            .uppercase(Locale.ROOT)
        require(normalized.isNotEmpty()) { "Base32 secret is empty" }

        val firstPadding = normalized.indexOf('=')
        val data = if (firstPadding >= 0) {
            require(normalized.substring(firstPadding).all { it == '=' }) { "Invalid Base32 padding" }
            val raw = normalized.substring(0, firstPadding)
            val expectedPadding = when (raw.length % 8) {
                0 -> 0
                2 -> 6
                4 -> 4
                5 -> 3
                7 -> 1
                else -> throw IllegalArgumentException("Invalid Base32 length")
            }
            require(normalized.length - firstPadding == expectedPadding) { "Invalid Base32 padding length" }
            raw
        } else normalized

        require(data.isNotEmpty()) { "Base32 secret is empty" }
        require(data.all { ALPHABET.indexOf(it) >= 0 }) { "Secret contains invalid Base32 characters" }
        require(data.length % 8 !in setOf(1, 3, 6)) { "Invalid Base32 length" }

        val output = ByteArrayOutputStream(data.length * 5 / 8)
        var buffer = 0
        var bitsInBuffer = 0
        for (character in data) {
            buffer = (buffer shl 5) or ALPHABET.indexOf(character)
            bitsInBuffer += 5
            if (bitsInBuffer >= 8) {
                bitsInBuffer -= 8
                output.write((buffer ushr bitsInBuffer) and 0xFF)
            }
        }
        if (bitsInBuffer > 0) {
            val remainingMask = (1 shl bitsInBuffer) - 1
            require((buffer and remainingMask) == 0) { "Non-zero unused Base32 bits" }
        }
        return output.toByteArray()
    }

    fun encode(input: ByteArray): String {
        if (input.isEmpty()) return ""
        val output = StringBuilder((input.size * 8 + 4) / 5)
        var buffer = 0
        var bitsInBuffer = 0
        for (byte in input) {
            buffer = (buffer shl 8) or (byte.toInt() and 0xFF)
            bitsInBuffer += 8
            while (bitsInBuffer >= 5) {
                bitsInBuffer -= 5
                output.append(ALPHABET[(buffer ushr bitsInBuffer) and 0x1F])
            }
        }
        if (bitsInBuffer > 0) {
            output.append(ALPHABET[(buffer shl (5 - bitsInBuffer)) and 0x1F])
        }
        return output.toString()
    }
}
