package infernics.authenticator.otp

import java.nio.ByteBuffer
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** RFC 4226 HOTP and RFC 6238 TOTP implementation. */
object OtpEngine {
    fun generateTotp(
        secret: ByteArray,
        unixTimeSeconds: Long,
        parameters: OtpParameters = OtpParameters()
    ): String {
        require(parameters.type == OtpType.TOTP) { "Parameters are not configured for TOTP" }
        parameters.validate()
        require(unixTimeSeconds >= 0L) { "Unix time must not be negative" }
        val movingFactor = unixTimeSeconds / parameters.periodSeconds.toLong()
        return generateHotp(secret, movingFactor, parameters)
    }

    fun generateHotp(
        secret: ByteArray,
        counter: Long,
        parameters: OtpParameters = OtpParameters(type = OtpType.HOTP)
    ): String {
        require(parameters.type == OtpType.HOTP || parameters.type == OtpType.TOTP) {
            "Unsupported OTP type"
        }
        parameters.validate()
        require(secret.isNotEmpty()) { "OTP secret must not be empty" }
        require(counter >= 0L) { "OTP counter must not be negative" }

        val counterBytes = ByteBuffer.allocate(Long.SIZE_BYTES).putLong(counter).array()
        val mac = Mac.getInstance(parameters.algorithm.jcaName)
        mac.init(SecretKeySpec(secret, parameters.algorithm.jcaName))
        val hash = mac.doFinal(counterBytes)

        try {
            val offset = hash.last().toInt() and 0x0F
            val binary = ((hash[offset].toInt() and 0x7F) shl 24) or
                ((hash[offset + 1].toInt() and 0xFF) shl 16) or
                ((hash[offset + 2].toInt() and 0xFF) shl 8) or
                (hash[offset + 3].toInt() and 0xFF)
            val modulus = POWERS_OF_TEN[parameters.digits]
            val otp = binary.toLong() % modulus
            return otp.toString().padStart(parameters.digits, '0')
        } finally {
            hash.fill(0)
            counterBytes.fill(0)
        }
    }

    fun secondsRemaining(unixTimeSeconds: Long, periodSeconds: Int = 30): Int {
        require(unixTimeSeconds >= 0L) { "Unix time must not be negative" }
        require(periodSeconds in 1..3600) { "TOTP period is out of range" }
        val remainder = (unixTimeSeconds % periodSeconds).toInt()
        return if (remainder == 0) periodSeconds else periodSeconds - remainder
    }

    private val POWERS_OF_TEN = longArrayOf(1L, 10L, 100L, 1_000L, 10_000L, 100_000L, 1_000_000L, 10_000_000L, 100_000_000L)
}
