package infernics.authenticator.otp

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class OtpEngineTest {
    private val secret = "12345678901234567890".toByteArray(Charsets.US_ASCII)

    @Test
    fun hotpMatchesRfc4226TestVectors() {
        val expected = listOf(
            "755224", "287082", "359152", "969429", "338314",
            "254676", "287922", "162583", "399871", "520489"
        )
        val parameters = OtpParameters(type = OtpType.HOTP)
        expected.forEachIndexed { counter, code ->
            assertEquals(code, OtpEngine.generateHotp(secret, counter.toLong(), parameters))
        }
    }

    @Test
    fun totpMatchesRfc6238TestVectorsForSha1Sha256AndSha512() {
        val sha1Secret = "12345678901234567890".toByteArray(Charsets.US_ASCII)
        val sha256Secret = "12345678901234567890123456789012".toByteArray(Charsets.US_ASCII)
        val sha512Secret = "1234567890123456789012345678901234567890123456789012345678901234".toByteArray(Charsets.US_ASCII)
        val timestamps = listOf(59L, 1_111_111_109L, 1_111_111_111L, 1_234_567_890L, 2_000_000_000L, 20_000_000_000L)
        val expectedSha1 = listOf("94287082", "07081804", "14050471", "89005924", "69279037", "65353130")
        val expectedSha256 = listOf("46119246", "68084774", "67062674", "91819424", "90698825", "77737706")
        val expectedSha512 = listOf("90693936", "25091201", "99943326", "93441116", "38618901", "47863826")

        timestamps.indices.forEach { index ->
            assertEquals(expectedSha1[index], OtpEngine.generateTotp(sha1Secret, timestamps[index], OtpParameters(algorithm = OtpAlgorithm.SHA1, digits = 8)))
            assertEquals(expectedSha256[index], OtpEngine.generateTotp(sha256Secret, timestamps[index], OtpParameters(algorithm = OtpAlgorithm.SHA256, digits = 8)))
            assertEquals(expectedSha512[index], OtpEngine.generateTotp(sha512Secret, timestamps[index], OtpParameters(algorithm = OtpAlgorithm.SHA512, digits = 8)))
        }
    }

    @Test
    fun totpUsesSixDigitsAndCorrectPeriodBoundary() {
        assertEquals("287082", OtpEngine.generateTotp(secret, 59L))
        assertEquals(1, OtpEngine.secondsRemaining(59L))
        assertEquals(30, OtpEngine.secondsRemaining(60L))
    }

    @Test
    fun rejectsInvalidInputs() {
        assertFailsWith<IllegalArgumentException> { OtpEngine.generateTotp(byteArrayOf(), 10L) }
        assertFailsWith<IllegalArgumentException> { OtpEngine.generateTotp(secret, -1L) }
        assertFailsWith<IllegalArgumentException> { OtpEngine.generateHotp(secret, -1L) }
        assertFailsWith<IllegalArgumentException> { OtpParameters(digits = 7).validate() }
    }
}
