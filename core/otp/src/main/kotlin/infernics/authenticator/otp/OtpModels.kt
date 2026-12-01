package infernics.authenticator.otp

enum class OtpAlgorithm(val jcaName: String) {
    SHA1("HmacSHA1"),
    SHA256("HmacSHA256"),
    SHA512("HmacSHA512")
}

enum class OtpType {
    TOTP,
    HOTP
}

data class OtpParameters(
    val type: OtpType = OtpType.TOTP,
    val algorithm: OtpAlgorithm = OtpAlgorithm.SHA1,
    val digits: Int = 6,
    val periodSeconds: Int = 30,
    val counter: Long = 0L
) {
    fun validate() {
        require(digits == 6 || digits == 8) { "OTP digits must be 6 or 8" }
        require(periodSeconds in 1..3600) { "TOTP period is out of range" }
        require(counter >= 0L) { "HOTP counter must not be negative" }
    }
}
